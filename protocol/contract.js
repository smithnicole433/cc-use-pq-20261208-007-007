import { array,bytes,check,digest,hash,number,select,shape,time,token } from './format.js';
import { authenticated,publicKey,sealedContent,signed,encrypt,decrypt } from './crypto.js';

export const genesis='0'.repeat(64);
export const maxEpoch=32;
export const maxSequence=256;
export const topics=['venue','equipment','guide'];
export const notices=['ready','paused','cleared'];
export const ordering=['venue','equipment','guide'];

export function normalizeConfig(raw) {
  shape(raw,['event','authority','opensAt','endsAt','stations'],'活动登记');
  token(raw.event);
  publicKey(raw.authority);
  time(raw.opensAt);
  time(raw.endsAt);
  check(raw.endsAt>raw.opensAt&&raw.endsAt-raw.opensAt<=604800000,'window','活动最多七天');
  array(raw.stations,1,32,'工作人员站');
  const states=new Set();
  const keys=new Set([raw.authority]);
  const transports=new Set();
  for(const item of raw.stations) {
    shape(item,['id','publicKey','transportHash','channels'],'站登记');
    token(item.id);
    publicKey(item.publicKey);
    digest(item.transportHash);
    check(!states.has(item.id)&&!keys.has(item.publicKey)&&!transports.has(item.transportHash),'identity','站或签名身份重复');
    states.add(item.id);
    transports.add(item.transportHash);
    keys.add(item.publicKey);
    array(item.channels,1,topics.length,'许可频道');
    check(new Set(item.channels).size===item.channels.length,'identity','频道重复');
    for(const channel of item.channels) select(channel,topics,'频道');
  }
  return {...raw,stations:[...raw.stations].map(s=>({...s,channels:[...s.channels].sort()}))
    .sort((a,b)=>a.id.localeCompare(b.id,'en'))};
}

export function configDigest(raw) {
  return hash(normalizeConfig(raw));
}

export function station(config,name) {
  token(name);
  const entry=config.stations.find(item=>item.id===name);
  check(entry,'identity','未登记工作站');
  return entry;
}

export function checkTransport(config,name,transport) {
  bytes(transport,32,'站独享传送密钥');
  check(hash(transport)===station(config,name).transportHash,'identity','传送密钥不属于本工作站');
}

export function window(config,at) {
  time(at);
  check(at>=config.opensAt&&at<config.endsAt,'window','不在已登记活动窗口');
}

export function roster(config,topic,members) {
  select(topic,topics,'频道');
  array(members,1,config.stations.length,'成员');
  check(new Set(members).size===members.length,'roster','成员重复');
  for(const member of members) check(station(config,member).channels.includes(topic),'roster','成员超出在册频道资格');
  return [...members].sort();
}

export function parseEpoch(config,body) {
  shape(body,['event','trust','topic','epoch','previous','startedAt','members','keyHash'],'组钥代次');
  check(body.event===config.event&&body.trust===configDigest(config),'config','组钥归属不符');
  number(body.epoch,1,maxEpoch,'代次');
  digest(body.previous);
  check((body.epoch===1)===(body.previous===genesis),'continuity','首代摘要约定不符');
  window(config,body.startedAt);
  const expected=roster(config,body.topic,body.members);
  check(expected.every((m,i)=>m===body.members[i]),'roster','成员列表未规范排序');
  digest(body.keyHash);
  return body;
}

export function epochEnvelope(config,body,key) {
  parseEpoch(config,body);
  return signed('epoch',body,key,config.authority);
}

export function verifyEpoch(config,envelope) {
  const value=authenticated('epoch',envelope,config.authority);
  return parseEpoch(config,value);
}

function grantContext(manifest,name) {
  return {manifest:hash(manifest),station:name};
}

export function wrapGrant(config,manifest,name,transport,groupKey) {
  const body=verifyEpoch(config,manifest);
  check(body.members.includes(name),'roster','站不在代次成员中');
  checkTransport(config,name,transport);
  bytes(groupKey,32,'组钥');
  check(hash(groupKey)===body.keyHash,'integrity','组钥与签署摘要不符');
  return {manifest,station:name,wrapped:encrypt(transport,'grant',grantContext(manifest,name),{key:groupKey})};
}

export function unwrapGrant(config,grant,name,transport) {
  shape(grant,['manifest','station','wrapped'],'成员密钥包');
  const body=verifyEpoch(config,grant.manifest);
  check(grant.station===name&&body.members.includes(name),'roster','密钥包不属于本成员');
  checkTransport(config,name,transport);
  const material=decrypt(transport,'grant',grantContext(grant.manifest,name),grant.wrapped,128);
  shape(material,['key'],'组钥内容');
  bytes(material.key,32,'组钥');
  check(hash(material.key)===body.keyHash,'integrity','组钥摘要不符');
  return material.key;
}

export function parseMessage(config,body) {
  shape(body,['event','trust','topic','epoch','manifest','sequence','prior','at','sealed'],'通信信封');
  check(body.event===config.event&&body.trust===configDigest(config),'config','通信归属不符');
  select(body.topic,topics,'频道');
  number(body.epoch,1,maxEpoch,'代次');
  number(body.sequence,1,maxSequence,'序号');
  digest(body.manifest);
  digest(body.prior);
  check((body.sequence===1)===(body.prior===genesis),'continuity','首消息前序约定不符');
  window(config,body.at);
  sealedContent(body.sealed,1024);
  return body;
}

function messageContext(body) {
  const {sealed,...context}=body;
  return context;
}

export function prepareNotice(config,header,payload,key,groupKey) {
  validateNotice(payload);
  const body={...header,sealed:encrypt(groupKey,'notice',header,payload)};
  parseMessage(config,body);
  return signed('notice',body,key,config.authority);
}

export function verifyNotice(config,envelope) {
  return parseMessage(config,authenticated('notice',envelope,config.authority));
}

export function validateNotice(payload) {
  shape(payload,['code','reference'],'通知内容');
  select(payload.code,notices,'工作通知');
  token(payload.reference,'事项标识');
  return payload;
}

export function openNotice(config,envelope,manifest,groupKey) {
  const body=verifyNotice(config,envelope);
  const epoch=verifyEpoch(config,manifest);
  check(body.topic===epoch.topic&&body.epoch===epoch.epoch&&body.manifest===hash(manifest)&&
    body.at>=epoch.startedAt,'epoch','通知不属于该组钥代次');
  check(hash(groupKey)===epoch.keyHash,'integrity','组钥摘要不符合代次');
  return validateNotice(decrypt(groupKey,'notice',messageContext(body),body.sealed,1024));
}

export function confirmation(config,input,pem) {
  parseConfirmation(config,input);
  return signed('confirmation',input,pem,station(config,input.station).publicKey);
}

function parseConfirmation(config,body) {
  shape(body,['event','trust','station','topic','epoch','manifest','message','sequence','at'],'确认');
  check(body.event===config.event&&body.trust===configDigest(config),'config','确认归属不符');
  station(config,body.station);
  select(body.topic,topics);
  number(body.epoch,1,maxEpoch);
  number(body.sequence,1,maxSequence);
  digest(body.manifest);
  digest(body.message);
  window(config,body.at);
  return body;
}

export function verifyConfirmation(config,envelope) {
  shape(envelope,['body','signature'],'站确认签名');
  return parseConfirmation(config,authenticated('confirmation',envelope,station(config,envelope.body?.station).publicKey));
}
