import { canonical,check,hash,time } from '../protocol/format.js';
import { atomic,localConfig,openStore } from '../protocol/storage.js';
import { genesis,openNotice,topics,unwrapGrant,verifyConfirmation,verifyEpoch,verifyNotice } from '../protocol/contract.js';
import { bindStation,advanceClock,journal,stationHead,stationIdentity } from '../station/control.js';
import { receiveManifest,receiveNotice } from '../station/inbox.js';

function projection(db,table,order) {
  return db.prepare('SELECT * FROM '+table+' ORDER BY '+order).all().map(row=>({...row}));
}
function replayConfirmation(copy,config,saved,event) {
  const item=saved.prepare('SELECT * FROM confirmations WHERE digest=?').get(event.detail.digest);
  check(item,'integrity','缺本站确认原件');
  const frame=JSON.parse(item.document);
  const body=verifyConfirmation(config,frame);
  const packet=copy.prepare('SELECT * FROM packets WHERE digest=?').get(body.message);
  const head=stationHead(copy,body.topic);
  check(body.topic===event.topic&&item.digest===body.message&&packet?.state==='accepted'&&
    body.station===stationIdentity(copy).name&&body.epoch===head.epoch&&!head.forked&&
    body.sequence===packet.sequence&&body.manifest===head.manifest&&body.at===event.at&&
    body.at===item.issued&&body.at>=packet.applied,'integrity','本站确认和当时的接纳事实不符');
  advanceClock(copy,head,body.at);
  copy.prepare('INSERT INTO confirmations VALUES(?,?,?)').run(item.digest,item.document,item.issued);
  journal(copy,body.topic,body.at,'confirmation',{digest:item.digest});
}
function redeliver(copy,saved,config,events) {
  for(const row of events) {
    const item={...row,detail:JSON.parse(row.detail)};
    const {action,at,detail}=item;
    if(action==='notice') {
      const raw=saved.prepare('SELECT document FROM packets WHERE digest=?').get(detail.digest);
      check(raw,'integrity','日志缺通知原件');
      receiveNotice(copy,JSON.parse(raw.document),at);
    } else if(action==='manifest'||action==='grant') {
      const raw=saved.prepare('SELECT document,grant FROM epochs WHERE manifest=?').get(detail.digest);
      check(raw,'integrity','日志缺组钥原件');
      const grant=action==='grant'||detail.keyAvailable?JSON.parse(raw.grant):null;
      receiveManifest(copy,JSON.parse(raw.document),grant,at);
    } else if(action==='fork') {
      const raw=saved.prepare('SELECT document FROM forks WHERE digest=?').get(detail.digest);
      check(raw,'integrity','日志缺分歧原件');
      if(detail.kind==='notice') receiveNotice(copy,JSON.parse(raw.document),at);
      else receiveManifest(copy,JSON.parse(raw.document),null,at);
    } else if(action==='confirmation') {
      replayConfirmation(copy,config,saved,item);
    }
  }
}
export function auditStation(db) {
  return atomic(db,()=>{
    const {trust,config}=localConfig(db);
    const owner=stationIdentity(db);
    const replay=openStore(':memory:',731);
    const issues=[];
    const compare={channels:'topic',epochs:'topic,epoch',packets:'topic,epoch,sequence',
      forks:'digest',confirmations:'digest',journal:'ordinal'};
    try {
      bindStation(replay,config,trust,owner.name,owner.transport);
      redeliver(replay,db,config,projection(db,'journal','ordinal'));
      for(const [table,order] of Object.entries(compare)) {
        if(canonical(projection(db,table,order))!==canonical(projection(replay,table,order))) issues.push(table+'_projection');
      }
    } catch(error) {
      issues.push(error.code??'unreadable');
    } finally {
      replay.close();
    }
    return {station:owner.name,ok:issues.length===0,issues};
  },true);
}

function checkEpoch(db,config,row,prior) {
  const manifest=JSON.parse(row.document);
  const body=verifyEpoch(config,manifest);
  check(body.topic===row.topic&&body.epoch===prior.epoch+1&&row.epoch===body.epoch&&
    row.digest===hash(manifest)&&row.started===body.startedAt&&body.previous===prior.digest&&
    body.startedAt>=prior.at&&hash(row.key)===body.keyHash,'integrity','组钥索引或代次不一致');
  const intent=canonical({request:row.request,topic:row.topic,members:body.members,startedAt:body.startedAt});
  check(intent===row.intent,'integrity','轮换请求与签署正文不符');
  const grants=db.prepare('SELECT * FROM grants WHERE topic=? AND epoch=? ORDER BY station')
    .all(row.topic,row.epoch);
  check(canonical(grants.map(item=>item.station))===canonical(body.members),'integrity','成员密钥包范围不对');
  for(const grant of grants) {
    const transport=db.prepare('SELECT key FROM transports WHERE station=?').get(grant.station);
    check(transport&&hash(JSON.parse(grant.document).manifest)===row.digest&&
      unwrapGrant(config,JSON.parse(grant.document),grant.station,transport.key)===row.key,
      'integrity','成员材料没有封装此代密钥');
  }
  return {manifest,body};
}

function checkSent(db,config,epoch,manifest,body) {
  const packets=db.prepare('SELECT * FROM messages WHERE topic=? AND epoch=? ORDER BY sequence').all(epoch.topic,epoch.epoch);
  let head=genesis,at=body.startedAt,sequence=0;
  for(const row of packets) {
    const packet=JSON.parse(row.document);
    const header=verifyNotice(config,packet);
    check(header.sequence===sequence+1&&row.sequence===header.sequence&&row.digest===hash(packet)&&
      header.manifest===epoch.digest&&header.prior===head&&header.at>=at,'integrity','签发前沿不符');
    const payload=openNotice(config,packet,manifest,epoch.key);
    check(row.intent===hash({request:row.request,topic:epoch.topic,at:header.at,payload}),'integrity','签发请求索引异常');
    const confirmations=db.prepare('SELECT * FROM confirmations WHERE digest=?').all(row.digest);
    const successor=db.prepare('SELECT started FROM epochs WHERE topic=? AND epoch=?').get(epoch.topic,epoch.epoch+1);
    for(const entry of confirmations) {
      const ack=verifyConfirmation(config,JSON.parse(entry.document));
      check(ack.message===row.digest&&ack.station===entry.station&&body.members.includes(ack.station)&&
        ack.topic===epoch.topic&&ack.epoch===epoch.epoch&&ack.sequence===row.sequence&&ack.manifest===epoch.digest&&
        ack.at>=header.at&&entry.recorded>=ack.at&&(!successor||ack.at<successor.started),
        'integrity','签收与已签发消息或生命周期不符');
    }
    head=row.digest;
    at=header.at;
    sequence++;
  }
  return {sequence,head,at};
}

export function auditOffice(db) {
  return atomic(db,()=>{
    const {config}=localConfig(db);
    const issues=[];
    const orphaned=db.prepare(`
      SELECT 'grant' kind FROM grants g LEFT JOIN epochs e USING(topic,epoch) WHERE e.topic IS NULL
      UNION ALL
      SELECT 'message' kind FROM messages m LEFT JOIN epochs e USING(topic,epoch) WHERE e.topic IS NULL
      UNION ALL
      SELECT 'confirmation' kind FROM confirmations c LEFT JOIN messages m ON c.digest=m.digest WHERE m.digest IS NULL
    `).all();
    for(const kind of new Set(orphaned.map(row=>row.kind))) issues.push({reason:'orphan_'+kind});
    for(const topic of topics) {
      try {
        const rows=db.prepare('SELECT * FROM epochs WHERE topic=? ORDER BY epoch').all(topic);
        let front={epoch:0,digest:genesis,sequence:0,head:genesis,at:config.opensAt};
        for(const row of rows) {
          const {manifest,body}=checkEpoch(db,config,row,front);
          check(row.epoch===1||row.started>front.at,'integrity','轮换发生在上一代签发前沿内');
          front={epoch:row.epoch,digest:row.digest,...checkSent(db,config,row,manifest,body)};
        }
        const local=db.prepare('SELECT * FROM channels WHERE topic=?').get(topic);
        check(local?.epoch===front.epoch&&local.manifest===front.digest&&local.sequence===front.sequence&&
          local.head===front.head&&local.touched===front.at,'integrity','调度前沿不能从签发事实复算');
      } catch(error) {
        issues.push({topic,reason:error.code??'unreadable'});
      }
    }
    return {event:config.event,ok:!issues.length,issues};
  },true);
}
