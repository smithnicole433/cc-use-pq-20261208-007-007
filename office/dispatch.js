import { canonical,check,hash,number,shape,time,token,select } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { maxSequence,prepareNotice,validateNotice,verifyConfirmation,verifyNotice,window } from '../protocol/contract.js';
import { officeEpoch,officeHead } from './roster.js';

export function dispatch(db,input,authorityKey) {
  shape(input,['request','topic','at','payload'],'签发请求');
  token(input.request);
  time(input.at);
  validateNotice(input.payload);
  const intent=hash(input);
  return atomic(db,()=>{
    const {config,trust}=localConfig(db);
    const head=officeHead(db,input.topic);
    const prior=db.prepare('SELECT * FROM messages WHERE request=?').get(input.request);
    if(prior) {
      check(prior.intent===intent,'request_conflict','同请求已签其他通知');
      return {digest:prior.digest,envelope:JSON.parse(prior.document),replayed:true};
    }
    check(head.epoch>0,'unknown_epoch','尚未建立组钥');
    window(config,input.at);
    check(input.at>=head.touched,'time','通知时间早于频道前沿');
    check(head.sequence<maxSequence,'capacity','频道序号已满');
    const epoch=officeEpoch(db,input.topic,head.epoch);
    const header={event:config.event,trust,topic:input.topic,epoch:head.epoch,
      manifest:epoch.digest,sequence:head.sequence+1,prior:head.head,at:input.at};
    const envelope=prepareNotice(config,header,input.payload,authorityKey,epoch.key);
    const digest=hash(envelope);
    db.prepare('INSERT INTO messages VALUES(?,?,?,?,?,?,?)')
      .run(input.topic,head.epoch,header.sequence,digest,canonical(envelope),input.request,intent);
    db.prepare('UPDATE channels SET sequence=?,head=?,touched=? WHERE topic=?')
      .run(header.sequence,digest,input.at,input.topic);
    return {digest,envelope,replayed:false};
  });
}

export function recordConfirmation(db,envelope,now) {
  time(now);
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const body=verifyConfirmation(config,envelope);
    const epoch=officeEpoch(db,body.topic,body.epoch);
    const message=db.prepare('SELECT * FROM messages WHERE digest=?').get(body.message);
    check(message&&message.topic===body.topic&&message.epoch===body.epoch&&message.sequence===body.sequence&&
      epoch.digest===body.manifest&&epoch.manifest.body.members.includes(body.station),
      'confirmation','确认不指向该站获准的实际消息');
    const sent=verifyNotice(config,JSON.parse(message.document));
    check(body.at>=sent.at&&now>=body.at,'time','确认时点异常');
    const after=db.prepare('SELECT started FROM epochs WHERE topic=? AND epoch=?').get(body.topic,body.epoch+1);
    check(!after||body.at<after.started,'confirmation','确认时刻已经越过代次边界');
    const prior=db.prepare('SELECT document FROM confirmations WHERE digest=? AND station=?')
      .get(body.message,body.station);
    if(prior) {
      check(prior.document===canonical(envelope),'confirmation_conflict','该站已确认过另一签名内容');
      return {digest:body.message,station:body.station,replayed:true};
    }
    db.prepare('INSERT INTO confirmations VALUES(?,?,?,?)')
      .run(body.message,body.station,canonical(envelope),now);
    return {digest:body.message,station:body.station,replayed:false};
  });
}

export function packetsFor(db,topic,epoch,name,{after=0,limit=32,missing=false}={}) {
  token(name);
  number(after,0,maxSequence,'待寄游标');
  number(limit,1,128,'待寄页长');
  return atomic(db,()=>{
    localConfig(db);
    const entry=officeEpoch(db,topic,epoch);
    check(entry.manifest.body.members.includes(name),'not_member','该站不是此代原成员');
    const rows=db.prepare(`
      SELECT m.sequence,m.digest,m.document,c.document confirmed
      FROM messages m LEFT JOIN confirmations c ON m.digest=c.digest AND c.station=?
      WHERE m.topic=? AND m.epoch=? AND m.sequence>? ${missing?'AND c.document IS NULL':''}
      ORDER BY m.sequence LIMIT ?
    `).all(name,topic,epoch,after,limit+1);
    const page=rows.slice(0,limit);
    return {topic,epoch,station:name,entries:page.map(row=>({sequence:row.sequence,digest:row.digest,
      envelope:JSON.parse(row.document),confirmed:Boolean(row.confirmed)})),next:rows.length>limit?page.at(-1).sequence:null};
  },true);
}
