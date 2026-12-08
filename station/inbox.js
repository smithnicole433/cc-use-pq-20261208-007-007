import { canonical,check,hash,time,shape,ChannelError } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { openNotice,verifyNotice } from '../protocol/contract.js';
import { advanceClock,journal,receiveManifestInside,saveFork,stationHead } from './control.js';

function update(db,row,state,reason,now) {
  db.prepare('UPDATE packets SET state=?,reason=?,applied=? WHERE digest=?')
    .run(state,reason,now,row.digest);
  journal(db,row.topic,now,'classified',{digest:row.digest,epoch:row.epoch,
    sequence:row.sequence,state,reason});
}

function drain(db,config,topic,now) {
  let head=stationHead(db,topic);
  const linked=[];
  if(head.forked || !head.epoch) return linked;
  const epoch=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?').get(topic,head.epoch);
  const listPending=db.prepare("SELECT * FROM packets WHERE topic=? AND epoch=? AND state='pending' ORDER BY sequence");
  const rows=listPending.all(topic,head.epoch);
  if(!head.member) {
    for(const row of rows) update(db,row,'denied','not_member',now);
    return linked;
  }
  for(const row of rows) {
    if(row.sequence!==head.sequence+1) break;
    const envelope=JSON.parse(row.document);
    const body=verifyNotice(config,envelope);
    let reason=null;
    if(body.manifest!==head.manifest) reason='manifest_mismatch';
    else if(body.prior!==head.head) reason='discontinuous_notice';
    else if(head.sequence>0) {
      const prior=db.prepare('SELECT document FROM packets WHERE digest=?').get(head.head);
      if(body.at<JSON.parse(prior.document).body.at) reason='backdated_notice';
    }
    if(reason) {
      update(db,row,'denied',reason,now);
      break;
    }
    if(!epoch.key) break;
    try {
      openNotice(config,envelope,JSON.parse(epoch.document),epoch.key);
    } catch(error) {
      if(!(error instanceof ChannelError)) throw error;
      update(db,row,'denied',error.code,now);
      break;
    }
    update(db,row,'accepted',null,now);
    db.prepare('UPDATE channels SET sequence=?,head=? WHERE topic=?')
      .run(row.sequence,row.digest,topic);
    linked.push(row.digest);
    head=stationHead(db,topic);
  }
  return linked;
}

export function receiveManifest(db,envelope,grant,now) {
  return atomic(db,()=>{
    const result=receiveManifestInside(db,envelope,grant,now);
    const {config}=localConfig(db);
    const {topic}=envelope.body;
    return {...result,linked:result.replayed?[]:drain(db,config,topic,now)};
  });
}

export function receiveNotice(db,envelope,now) {
  time(now,'工作站收件时刻');
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const body=verifyNotice(config,envelope);
    check(now>=body.at,'future','通知签发时间尚未到达');
    const head=stationHead(db,body.topic);
    const digest=hash(envelope);
    const existing=db.prepare('SELECT * FROM packets WHERE topic=? AND epoch=? AND sequence=?')
      .get(body.topic,body.epoch,body.sequence);
    if(existing?.digest===digest) return {digest,state:existing.state,reason:existing.reason,linked:[],replayed:true};
    const alternative=db.prepare('SELECT 1 FROM forks WHERE digest=?').get(digest);
    if(alternative) return {digest,state:'forked',linked:[],replayed:true};
    advanceClock(db,head,now);
    if(existing) return {...saveFork(db,body.topic,body.epoch,body.sequence,envelope,existing.digest,'notice',now),linked:[]};
    const state=body.epoch<head.epoch?'expired':'pending';
    const reason=state==='expired'?'superseded':null;
    db.prepare('INSERT INTO packets VALUES(?,?,?,?,?,?,?,?,?)')
      .run(body.topic,body.epoch,body.sequence,digest,canonical(envelope),now,state,reason,state==='expired'?now:null);
    journal(db,body.topic,now,'notice',{digest,epoch:body.epoch,sequence:body.sequence});
    const linked=drain(db,config,body.topic,now);
    const row=db.prepare('SELECT state,reason FROM packets WHERE digest=?').get(digest);
    return {digest,...row,linked,replayed:false};
  });
}
