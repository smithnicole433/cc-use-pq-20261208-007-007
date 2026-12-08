import { canonical,check,digest,hash,shape,number,select,time } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { configDigest,normalizeConfig,verifyConfirmation,verifyEpoch,verifyNotice } from '../protocol/contract.js';

function inspectPair(config,kind,original,candidate) {
  select(kind,['epoch','notice'],'分歧类型');
  const verify=kind==='epoch'?verifyEpoch:verifyNotice;
  const a=verify(config,original);
  const b=verify(config,candidate);
  check(a.topic===b.topic&&a.epoch===b.epoch&&
    (kind==='epoch'||a.sequence===b.sequence)&&hash(original)!==hash(candidate),
  'integrity','签名原件未显示同一位置分歧');
  return {topic:a.topic,epoch:a.epoch,sequence:a.sequence??0,original:hash(original),candidate:hash(candidate)};
}

export function forkEvidence(db,id) {
  digest(id);
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const row=db.prepare('SELECT * FROM forks WHERE digest=?').get(id);
    check(row,'missing','未保存此分歧');
    const stmt=row.kind==='epoch'?'SELECT document FROM epochs WHERE manifest=?':'SELECT document FROM packets WHERE digest=?';
    const stored=db.prepare(stmt).get(row.original);
    check(stored,'integrity','分歧缺少原件');
    const original=JSON.parse(stored.document);
    const candidate=JSON.parse(row.document);
    const facts=inspectPair(config,row.kind,original,candidate);
    check(facts.original===row.original&&facts.candidate===id,'integrity','分歧索引异常');
    return {kind:row.kind,original,candidate,receivedAt:row.received};
  },true);
}

export function verifyFork(raw,expected,record) {
  const config=normalizeConfig(raw);
  check(configDigest(config)===expected,'trust','外部登记摘要不符');
  shape(record,['kind','original','candidate','receivedAt'],'分歧证据');
  time(record.receivedAt);
  const facts=inspectPair(config,record.kind,record.original,record.candidate);
  const {body}=record.candidate;
  check(record.receivedAt>=(body.at??body.startedAt),'time','记录早于候选的签名时刻');
  return {verified:true,...facts};
}

export function deliveryEvidence(db,id) {
  digest(id);
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const row=db.prepare('SELECT * FROM messages WHERE digest=?').get(id);
    check(row,'unknown_notice','找不到该签发消息');
    const epoch=db.prepare('SELECT document FROM epochs WHERE topic=? AND epoch=?').get(row.topic,row.epoch);
    const envelope=JSON.parse(row.document);
    check(hash(envelope)===id,'integrity','签发原件未对应摘要');
    const manifest=JSON.parse(epoch.document);
    const confirmations=db.prepare('SELECT document FROM confirmations WHERE digest=? ORDER BY station')
      .all(id).map(row=>JSON.parse(row.document));
    const next=db.prepare('SELECT document FROM epochs WHERE topic=? AND epoch=?').get(row.topic,row.epoch+1);
    const successor=next?JSON.parse(next.document):null;
    const records={manifest,envelope,confirmations,successor};
    verifyDelivery(config,configDigest(config),records);
    return records;
  },true);
}

export function verifyDelivery(raw,expected,record) {
  const config=normalizeConfig(raw);
  check(configDigest(config)===expected,'trust','外部登记摘要不符');
  shape(record,['manifest','envelope','confirmations','successor'],'确认材料');
  const epoch=verifyEpoch(config,record.manifest);
  const message=verifyNotice(config,record.envelope);
  const id=hash(record.envelope);
  const binding=hash(record.manifest);
  check(message.topic===epoch.topic&&message.epoch===epoch.epoch&&message.manifest===binding&&message.at>=epoch.startedAt,
    'integrity','签署通知与组钥不一致');
  check(Array.isArray(record.confirmations)&&record.confirmations.length<=epoch.members.length,'confirmation','确认数量异常');
  let cutoff=null;
  if(record.successor!==null) {
    const after=verifyEpoch(config,record.successor);
    check(after.topic===epoch.topic&&after.epoch===epoch.epoch+1&&after.previous===binding&&after.startedAt>message.at,
      'integrity','后继代次未承接当前签署或窗口异常');
    cutoff=after.startedAt;
  }
  const seen=new Set();
  for(const item of record.confirmations) {
    const ack=verifyConfirmation(config,item);
    check(ack.topic===message.topic&&ack.epoch===message.epoch&&ack.sequence===message.sequence&&
      ack.manifest===binding&&ack.message===id&&ack.at>=message.at&&(cutoff===null||ack.at<cutoff)&&epoch.members.includes(ack.station)&&!seen.has(ack.station),
      'confirmation','确认不属于此通知或重复');
    seen.add(ack.station);
  }
  return {verified:true,digest:id,topic:message.topic,epoch:message.epoch,sequence:message.sequence,
    cutoff,confirmed:[...seen].sort(),awaiting:epoch.members.filter(name=>!seen.has(name))};
}
