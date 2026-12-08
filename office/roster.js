import { array,canonical,check,hash,shape,time,token,select,number } from '../protocol/format.js';
import { secret } from '../protocol/crypto.js';
import { atomic,bind,localConfig } from '../protocol/storage.js';
import { checkTransport,epochEnvelope,genesis,maxEpoch,roster,topics,window,wrapGrant } from '../protocol/contract.js';

export function bindOffice(db,raw,trust,transports) {
  return atomic(db,()=>{
    const {config,replayed}=bind(db,raw,trust);
    array(transports,config.stations.length,config.stations.length,'站传送密钥');
    const seen=new Set();
    const groupKeys=new Set();
    for(const entry of transports) {
      shape(entry,['station','key'],'站传送密钥');
      check(!seen.has(entry.station)&&!groupKeys.has(entry.key),'identity','传送密钥重复');
      checkTransport(config,entry.station,entry.key);
      seen.add(entry.station);
      groupKeys.add(entry.key);
      const prior=db.prepare('SELECT key FROM transports WHERE station=?').get(entry.station);
      if(prior) check(prior.key===entry.key,'identity','库中传送密钥不符');
      else db.prepare('INSERT INTO transports VALUES(?,?)').run(entry.station,entry.key);
    }
    if(!replayed) for(const topic of topics)
      db.prepare('INSERT INTO channels VALUES(?,0,?,0,?,?)').run(topic,genesis,genesis,config.opensAt);
    return {event:config.event,trust,replayed};
  });
}

export function officeHead(db,topic) {
  select(topic,topics,'频道');
  const row=db.prepare('SELECT * FROM channels WHERE topic=?').get(topic);
  check(row,'unbound','频道未初始化');
  return row;
}

export function officeEpoch(db,topic,epoch) {
  const row=db.prepare('SELECT * FROM epochs WHERE topic=? AND epoch=?').get(topic,epoch);
  check(row,'unknown_epoch','没有该代次');
  return {...row,manifest:JSON.parse(row.document)};
}

export function rotate(db,input,authorityKey) {
  shape(input,['request','topic','members','startedAt'],'组钥轮换');
  token(input.request);
  time(input.startedAt);
  return atomic(db,()=>{
    const {config,trust}=localConfig(db);
    const head=officeHead(db,input.topic);
    const members=roster(config,input.topic,input.members);
    const intent=canonical({...input,members});
    const replay=db.prepare('SELECT * FROM epochs WHERE request=?').get(input.request);
    if(replay) {
      check(replay.intent===intent,'request_conflict','轮换请求内容不同');
      return {epoch:replay.epoch,manifest:JSON.parse(replay.document),digest:replay.digest,replayed:true};
    }
    window(config,input.startedAt);
    const acknowledged=db.prepare(`
      SELECT max(json_extract(c.document,'$.body.at')) at
      FROM confirmations c JOIN messages m ON m.digest=c.digest WHERE m.topic=? AND m.epoch=?
    `).get(input.topic,head.epoch).at??0;
    check((head.epoch===0?input.startedAt>=head.touched:input.startedAt>head.touched)&&input.startedAt>acknowledged,
      'time','新代次必须晚于当前启用及消息时间');
    check(head.epoch<maxEpoch,'capacity','频道代次达到上限');
    const epoch=head.epoch+1;
    const key=secret();
    const manifest=epochEnvelope(config,{
      event:config.event,trust,topic:input.topic,epoch,previous:head.manifest,
      startedAt:input.startedAt,members,keyHash:hash(key)
    },authorityKey);
    const digest=hash(manifest);
    db.prepare('INSERT INTO epochs VALUES(?,?,?,?,?,?,?,?)')
      .run(input.topic,epoch,digest,input.startedAt,canonical(manifest),key,intent,input.request);
    const insert=db.prepare('INSERT INTO grants VALUES(?,?,?,?)');
    for(const member of members) {
      const transport=db.prepare('SELECT key FROM transports WHERE station=?').get(member);
      check(transport,'identity','缺工作站独享密钥');
      const grant=wrapGrant(config,manifest,member,transport.key,key);
      insert.run(input.topic,epoch,member,canonical(grant));
    }
    db.prepare('UPDATE channels SET epoch=?,manifest=?,sequence=0,head=?,touched=? WHERE topic=?')
      .run(epoch,digest,genesis,input.startedAt,input.topic);
    return {epoch,manifest,digest,replayed:false};
  });
}

export function grantFor(db,topic,epoch,station) {
  token(station);
  return atomic(db,()=>{
    localConfig(db);
    const record=officeEpoch(db,topic,epoch);
    const grant=db.prepare('SELECT document FROM grants WHERE topic=? AND epoch=? AND station=?')
      .get(topic,epoch,station);
    check(grant,'not_member','该站不具备此代密钥包');
    return {manifest:record.manifest,grant:JSON.parse(grant.document)};
  },true);
}

export function manifestHistory(db,topic,{after=0,limit=16}={}) {
  number(after,0,maxEpoch);
  number(limit,1,maxEpoch);
  return atomic(db,()=>{
    localConfig(db);
    officeHead(db,topic);
    const rows=db.prepare('SELECT epoch,digest,document FROM epochs WHERE topic=? AND epoch>? ORDER BY epoch LIMIT ?')
      .all(topic,after,limit+1);
    const page=rows.slice(0,limit);
    return {topic,entries:page.map(row=>({epoch:row.epoch,digest:row.digest,manifest:JSON.parse(row.document)})),
      next:rows.length>limit?page.at(-1).epoch:null};
  },true);
}
