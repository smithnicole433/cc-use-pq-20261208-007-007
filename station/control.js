import { canonical,check,hash,time,token,select } from '../protocol/format.js';
import { atomic,bind,localConfig } from '../protocol/storage.js';
import { checkTransport,genesis,topics,unwrapGrant,verifyEpoch } from '../protocol/contract.js';

export function bindStation(db,raw,trust,name,transport) {
  token(name);
  return atomic(db,()=>{
    const {config,replayed}=bind(db,raw,trust);
    checkTransport(config,name,transport);
    if(replayed) {
      const stored=stationIdentity(db);
      check(stored.name===name&&stored.transport===transport,'identity','不能改换站身份');
    } else {
      db.prepare('INSERT INTO station_identity VALUES(1,?,?)').run(name,transport);
      for(const topic of topics) db.prepare('INSERT INTO channels VALUES(?,0,?,?,0,?,0,0)')
        .run(topic,genesis,config.opensAt,genesis);
    }
    return {event:config.event,trust,station:name,replayed};
  });
}

export function stationIdentity(db) {
  const row=db.prepare('SELECT * FROM station_identity WHERE singleton=1').get();
  check(row,'unbound','工作站尚未绑定');
  return row;
}

export function stationHead(db,topic) {
  select(topic,topics,'频道');
  const row=db.prepare('SELECT * FROM channels WHERE topic=?').get(topic);
  check(row,'unbound','没有该频道状态');
  return row;
}

export function journal(db,topic,now,action,detail) {
  db.prepare('INSERT INTO journal(topic,at,action,detail) VALUES(?,?,?,?)')
    .run(topic,now,action,canonical(detail));
}

export function advanceClock(db,head,now) {
  time(now);
  check(now>=head.touched,'time','入账时刻早于本频道前沿');
  db.prepare('UPDATE channels SET touched=? WHERE topic=?').run(now,head.topic);
}

export function saveFork(db,topic,epoch,sequence,envelope,original,kind,now) {
  const digest=hash(envelope);
  const known=db.prepare('SELECT 1 FROM forks WHERE digest=?').get(digest);
  if(known) return {state:'forked',digest,replayed:true};
  const {n}=db.prepare('SELECT count(*) n FROM forks').get();
  check(n<256,'capacity','分歧证据已达到存储上限');
  db.prepare('INSERT INTO forks VALUES(?,?,?,?,?,?,?,?)')
    .run(digest,topic,epoch,sequence,canonical(envelope),now,kind,original);
  db.prepare('UPDATE channels SET forked=1 WHERE topic=?').run(topic);
  journal(db,topic,now,'fork',{digest,original,kind,epoch,sequence});
  return {state:'forked',digest,replayed:false};
}

function applyManifest(db,config,owner,topic,now) {
  let head=stationHead(db,topic);
  if(head.forked) return [];
  const installed=[];
  while(true) {
    const row=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?').get(topic,head.epoch+1);
    if(!row) break;
    const manifest=JSON.parse(row.document);
    const body=verifyEpoch(config,manifest);
    const prior=head.epoch?db.prepare('SELECT document FROM epochs WHERE topic=? AND epoch=?').get(topic,head.epoch):null;
    if(body.previous!==head.manifest||(prior&&body.startedAt<=JSON.parse(prior.document).body.startedAt)) {
      journal(db,topic,now,'invalid-manifest',{digest:row.manifest,reason:'continuity'});
      db.prepare('UPDATE channels SET forked=1 WHERE topic=?').run(topic);
      break;
    }
    const member=body.members.includes(owner.name);
    db.prepare('UPDATE epochs SET applied=? WHERE topic=? AND epoch=?').run(now,topic,body.epoch);
    db.prepare("UPDATE packets SET state='expired',reason='superseded',applied=? WHERE topic=? AND epoch<? AND state='pending'")
      .run(now,topic,body.epoch);
    db.prepare('UPDATE channels SET epoch=?,manifest=?,sequence=0,head=?,member=? WHERE topic=?')
      .run(body.epoch,row.manifest,genesis,Number(member),topic);
    journal(db,topic,now,'installed',{epoch:body.epoch,digest:row.manifest,member,keyAvailable:Boolean(row.key)});
    installed.push(row.manifest);
    head=stationHead(db,topic);
  }
  return installed;
}

export function receiveManifestInside(db,envelope,grant,now) {
  const {config}=localConfig(db);
  const owner=stationIdentity(db);
  const body=verifyEpoch(config,envelope);
  check(body.startedAt<=now,'future','组钥尚未启用');
  const id=hash(envelope);
  let key=null;
  if(grant!==null) {
    check(hash(grant.manifest)===id,'grant','密钥包未绑定此代次');
    key=unwrapGrant(config,grant,owner.name,owner.transport);
  }
  const existing=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?').get(body.topic,body.epoch);
  const head=stationHead(db,body.topic);
  if(existing && existing.manifest===id && (existing.key||!key)) return {digest:id,state:'stored',installed:[],replayed:true};
  if(db.prepare('SELECT 1 FROM forks WHERE digest=?').get(id)) return {state:'forked',digest:id,replayed:true};
  advanceClock(db,head,now);
  if(existing && existing.manifest!==id) return saveFork(db,body.topic,body.epoch,0,envelope,existing.manifest,'epoch',now);
  if(existing) {
    db.prepare('UPDATE epochs SET key=?,grant=? WHERE topic=? AND epoch=?')
      .run(key,canonical(grant),body.topic,body.epoch);
    journal(db,body.topic,now,'grant',{digest:id,epoch:body.epoch});
  } else {
    db.prepare('INSERT INTO epochs VALUES(?,?,?,?,?,?,?,NULL)')
      .run(body.topic,body.epoch,id,canonical(envelope),key,grant?canonical(grant):null,now);
    journal(db,body.topic,now,'manifest',{digest:id,epoch:body.epoch,keyAvailable:Boolean(key)});
  }
  const installed=applyManifest(db,config,owner,body.topic,now);
  return {digest:id,state:'stored',installed,replayed:false};
}
