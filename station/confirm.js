import { canonical,check,digest,hash,time } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { confirmation,openNotice,verifyNotice,window } from '../protocol/contract.js';
import { advanceClock,journal,stationHead,stationIdentity } from './control.js';

export function packetRow(db,id) {
  digest(id);
  const data=db.prepare('SELECT * FROM packets WHERE digest=?').get(id);
  check(data,'unknown_notice','没有该通知');
  return data;
}

export function readAccepted(db,id) {
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const row=packetRow(db,id);
    const head=stationHead(db,row.topic);
    check(row.state==='accepted'&&!head.forked,'not_delivered','该通知未获完整接纳或处于争议');
    const epoch=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?').get(row.topic,row.epoch);
    check(epoch?.key,'integrity','未找到合法组钥材料');
    const envelope=JSON.parse(row.document);
    check(hash(envelope)===id,'integrity','存档内容不对应摘要');
    return {digest:id,topic:row.topic,epoch:row.epoch,sequence:row.sequence,appliedAt:row.applied,
      current:head.epoch===row.epoch,payload:openNotice(config,envelope,JSON.parse(epoch.document),epoch.key)};
  },true);
}

export function confirm(db,id,now,key) {
  time(now,'确认时刻');
  return atomic(db,()=>{
    const {config,trust}=localConfig(db);
    const owner=stationIdentity(db);
    const row=packetRow(db,id);
    const head=stationHead(db,row.topic);
    const prior=db.prepare('SELECT * FROM confirmations WHERE digest=?').get(id);
    if(prior) return {digest:id,envelope:JSON.parse(prior.document),replayed:true};
    check(row.state==='accepted'&&head.epoch===row.epoch&&!head.forked&&head.member,
      'not_delivered','只能确认当前无争议的已接纳通知');
    const {manifest,at}=verifyNotice(config,JSON.parse(row.document));
    check(now>=row.applied&&now>=at,'time','确认早于消息接纳');
    window(config,now);
    advanceClock(db,head,now);
    const envelope=confirmation(config,{event:config.event,trust,station:owner.name,topic:row.topic,
      epoch:row.epoch,manifest,message:id,sequence:row.sequence,at:now},key);
    db.prepare('INSERT INTO confirmations VALUES(?,?,?)').run(id,canonical(envelope),now);
    journal(db,row.topic,now,'confirmation',{digest:id});
    return {digest:id,envelope,replayed:false};
  });
}
