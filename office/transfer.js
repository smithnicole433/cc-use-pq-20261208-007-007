import { array,check,hash,number,select,shape,time,token } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { maxEpoch,maxSequence,station,topics,verifyEpoch,verifyNotice } from '../protocol/contract.js';

function parseRequest(raw) {
  shape(raw,['station','topic','manifests','grants','packets'],'补寄请求');
  token(raw.station);
  select(raw.topic,topics,'频道');
  array(raw.manifests,0,maxEpoch,'代次原件列表');
  array(raw.grants,0,maxEpoch,'代次密钥包列表');
  array(raw.packets,0,32,'通知范围列表');
  const manifests=new Set(raw.manifests.map(n=>number(n,1,maxEpoch,'代次')));
  const grants=new Set(raw.grants.map(n=>number(n,1,maxEpoch,'代次')));
  const packets=new Map();
  for(const range of raw.packets) {
    shape(range,['epoch','from','to'],'通知范围');
    number(range.epoch,1,maxEpoch,'通知代次');
    number(range.from,1,maxSequence,'通知首序号');
    number(range.to,range.from,maxSequence,'通知末序号');
    for(let seq=range.from;seq<=range.to;seq++) {
      packets.set(range.epoch+':'+seq,{epoch:range.epoch,sequence:seq});
    }
  }
  check(manifests.size+grants.size+packets.size>0&&manifests.size+grants.size+packets.size<=128,
    'capacity','一份补寄请求须含 1 至 128 个位置');
  return {manifests:[...manifests].sort((a,b)=>a-b),grants:[...grants].sort((a,b)=>a-b),
    packets:[...packets.values()].sort((a,b)=>a.epoch-b.epoch||a.sequence-b.sequence)};
}

export function prepareTransfer(db,raw) {
  const request=parseRequest(raw);
  return atomic(db,()=>{
    const {config,trust}=localConfig(db);
    station(config,raw.station);
    const entries=[];
    const unavailable=[];
    const find=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?');
    const grant=db.prepare('SELECT document FROM grants WHERE topic=? AND epoch=? AND station=?');
    const packet=db.prepare('SELECT document,digest FROM messages WHERE topic=? AND epoch=? AND sequence=?');
    const epochs=new Set([...request.manifests,...request.grants]);
    for(const epoch of [...epochs].sort((a,b)=>a-b)) {
      const row=find.get(raw.topic,epoch);
      if(!row) {
        unavailable.push({epoch,reason:'unknown_epoch'});
        continue;
      }
      const envelope=JSON.parse(row.document);
      const body=verifyEpoch(config,envelope);
      check(hash(envelope)===row.digest,'integrity','代次原件索引异常');
      let wrapped=null;
      if(request.grants.includes(epoch)) {
        const key=grant.get(raw.topic,epoch,raw.station);
        if(body.members.includes(raw.station)&&key) wrapped=JSON.parse(key.document);
        else unavailable.push({epoch,reason:'not_member'});
      }
      entries.push({kind:'manifest',envelope,grant:wrapped});
    }
    for(const slot of request.packets) {
      const row=find.get(raw.topic,slot.epoch);
      if(!row) {
        unavailable.push({...slot,reason:'unknown_epoch'});
        continue;
      }
      const manifest=verifyEpoch(config,JSON.parse(row.document));
      if(!manifest.members.includes(raw.station)) {
        unavailable.push({...slot,reason:'not_member'});
        continue;
      }
      const found=packet.get(raw.topic,slot.epoch,slot.sequence);
      if(!found) {
        unavailable.push({...slot,reason:'unknown_notice'});
        continue;
      }
      const envelope=JSON.parse(found.document);
      verifyNotice(config,envelope);
      check(hash(envelope)===found.digest,'integrity','通知原件不符');
      entries.push({kind:'notice',envelope,grant:null});
    }
    return {transfer:{event:config.event,trust,station:raw.station,entries},unavailable};
  },true);
}
