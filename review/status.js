import { array,check,number,select,token } from '../protocol/format.js';
import { atomic,localConfig } from '../protocol/storage.js';
import { maxEpoch,maxSequence,topics } from '../protocol/contract.js';
import { stationHead,stationIdentity } from '../station/control.js';
import { officeHead } from '../office/roster.js';

function gaps(present,first,last) {
  const ranges=[];
  let missing=first;
  for(const row of present) {
    if(row.sequence>missing) ranges.push({from:missing,to:row.sequence-1});
    missing=row.sequence+1;
  }
  if(missing<=last) ranges.push({from:missing,to:last});
  return ranges;
}

export function stationStatus(db,topic) {
  return atomic(db,()=>{
    const {trust,config}=localConfig(db);
    const owner=stationIdentity(db);
    const head=stationHead(db,topic);
    const rows=db.prepare('SELECT epoch,manifest,key,applied FROM epochs WHERE topic=? ORDER BY epoch').all(topic);
    const frontier=rows.find(row=>row.epoch===head.epoch);
    const pendingEpochs=rows.filter(row=>row.applied===null).map(row=>row.epoch);
    const pendingPackets=db.prepare("SELECT epoch,sequence,state,reason FROM packets WHERE topic=? AND state<>'accepted' ORDER BY epoch,sequence")
      .all(topic);
    const inEpoch=pendingPackets.filter(row=>row.epoch===head.epoch);
    const furthest=Math.max(head.epoch,...pendingEpochs,...pendingPackets.map(row=>row.epoch));
    const manifests=rows.filter(row=>row.epoch>head.epoch).map(row=>({sequence:row.epoch}));
    const counts={};
    for(const row of db.prepare('SELECT state,count(*) count FROM packets WHERE topic=? GROUP BY state').all(topic))
      counts[row.state]=row.count;
    return {event:config.event,trust,station:owner.name,topic,epoch:head.epoch,digest:head.manifest,
      sequence:head.sequence,member:Boolean(head.member),hasKey:Boolean(frontier?.key),forked:Boolean(head.forked),
      missingManifests:gaps(manifests,head.epoch+1,furthest),
      missingNotices:gaps(inEpoch.filter(row=>row.sequence>head.sequence),head.sequence+1,inEpoch.at(-1)?.sequence??0),
      pendingEpochs,counts};
  },true);
}

export function officeStatus(db,topic) {
  return atomic(db,()=>{
    const {config,trust}=localConfig(db);
    const head=officeHead(db,topic);
    const rows=db.prepare(`
      SELECT e.epoch,e.document,count(m.digest) sent
      FROM epochs e LEFT JOIN messages m ON e.topic=m.topic AND e.epoch=m.epoch
      WHERE e.topic=? GROUP BY e.epoch ORDER BY e.epoch
    `).all(topic);
    const epochs=rows.map(row=>{
      const {members}=JSON.parse(row.document).body;
      const confirmations=db.prepare(`
        SELECT station,count(*) count FROM confirmations c JOIN messages m ON c.digest=m.digest
        WHERE m.topic=? AND m.epoch=? GROUP BY station
      `).all(topic,row.epoch);
      const byStation=Object.fromEntries(confirmations.map(item=>[item.station,item.count]));
      return {epoch:row.epoch,sent:row.sent,members:members.map(station=>({station,confirmed:byStation[station]??0,
        awaiting:row.sent-(byStation[station]??0)}))};
    });
    return {event:config.event,trust,topic,epoch:head.epoch,sequence:head.sequence,epochs};
  },true);
}

export function packetHistory(db,topic,epoch,{after=0,limit=32}={}) {
  number(epoch,1,maxEpoch);
  number(after,0,maxSequence);
  number(limit,1,128);
  return atomic(db,()=>{
    stationHead(db,topic);
    const rows=db.prepare(`
      SELECT sequence,digest,received,state,reason,applied FROM packets
      WHERE topic=? AND epoch=? AND sequence>? ORDER BY sequence LIMIT ?
    `).all(topic,epoch,after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page,next:rows.length>limit?page.at(-1).sequence:null};
  },true);
}

export function journalHistory(db,topic,{after=0,limit=32}={}) {
  number(after,0,Number.MAX_SAFE_INTEGER);
  number(limit,1,128);
  return atomic(db,()=>{
    stationHead(db,topic);
    const rows=db.prepare('SELECT * FROM journal WHERE topic=? AND ordinal>? ORDER BY ordinal LIMIT ?')
      .all(topic,after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page.map(row=>({...row,detail:JSON.parse(row.detail)})),
      next:rows.length>limit?page.at(-1).ordinal:null};
  },true);
}
