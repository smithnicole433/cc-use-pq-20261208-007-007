import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {join} from 'node:path';
import {writeFileSync} from 'node:fs';
import {hash} from '../protocol/format.js';
import {genesis,confirmation} from '../protocol/contract.js';
import {openStore} from '../protocol/storage.js';
import {bindOffice,manifestHistory,officeEpoch,officeHead} from '../office/roster.js';
import {recordConfirmation,packetsFor} from '../office/dispatch.js';
import {confirm} from '../station/confirm.js';
import {prepareTransfer} from '../office/transfer.js';
import {auditOffice} from '../review/audit.js';
import {officeStatus} from '../review/status.js';
import {deliveryEvidence,verifyDelivery} from '../review/evidence.js';
import {scenario,start,topic} from './scenario.js';

test('office enrollment is atomic and does not accidentally bind a wrong store or incomplete trust',t=>{
  const s=scenario(t);
  const other=s.open('uninitialized',730);
  assert.throws(()=>bindOffice(other,s.config,s.trust,s.transport.slice(1)),{code:'format'});
  assert.equal(other.prepare('SELECT count(*) n FROM binding').get().n,0);
  const swapped=s.transport.map(item=>item.station==='east'?{...item,key:s.identities.west.transport}:item);
  assert.throws(()=>bindOffice(other,s.config,s.trust,swapped),{code:'identity'});
  assert.equal(other.prepare('SELECT count(*) n FROM transports').get().n,0);
  assert.equal(bindOffice(other,s.config,s.trust,s.transport).replayed,false);
  assert.equal(bindOffice(other,s.config,s.trust,[...s.transport].reverse()).replayed,true);
  assert.throws(()=>openStore(s.paths.office,731),{code:'database'});
});
test('rotation is bounded by the prior issued clock and stays idempotent across reopen',t=>{
  const s=scenario(t);
  const group=s.fresh();
  const firstGrant=s.grant(1,'east');
  assert.throws(()=>s.change('duplicate',['west','west'],start+2),{code:'roster'});
  assert.throws(()=>s.change('not-authorized',['library'],start+2),{code:'roster'});
  const notice=s.send('arrival',start+5);
  assert.throws(()=>s.change('at-head',['east'],start+5),{code:'time'});
  s.reopen('office');
  const resend=s.change('initial',['west','east'],start+1);
  assert.deepEqual(resend,{...group,replayed:true});
  assert.deepEqual(s.grant(1,'east'),firstGrant);
  const next=s.change('next',['east'],start+6);
  assert.equal(next.manifest.body.previous,group.digest);
  assert.notEqual(next.manifest.body.keyHash,group.manifest.body.keyHash);
  assert.throws(()=>s.grant(2,'west'),{code:'not_member'});
  const page=manifestHistory(s.office,topic,{limit:1});
  assert.equal(page.next,1);
  const other=manifestHistory(s.office,topic,{after:page.next});
  assert.equal(other.entries[0].digest,next.digest);
  assert.equal(other.next,null);
  assert.equal(officeHead(s.office,topic).head,genesis);
  assert.equal(s.send('arrival',start+5).digest,notice.digest);
});
test('sealing and replay on the sender only consume a slot for an exact new request',t=>{
  const s=scenario(t);
  assert.throws(()=>s.send('initial',start+1),{code:'unknown_epoch'});
  s.fresh();
  const first=s.send('open',start+2);
  assert.equal(s.send('open',start+2).replayed,true);
  assert.throws(()=>s.send('open',start+3),{code:'request_conflict'});
  assert.throws(()=>s.send('earlier',start+1),{code:'time'});
  assert.throws(()=>s.send('bad',start+3,'unrecognized'),{code:'format'});
  const follow=s.send('follow',start+3);
  assert.equal(follow.envelope.body.sequence,2);
  assert.equal(follow.envelope.body.prior,first.digest);
  assert.equal(packetsFor(s.office,topic,1,'east',{limit:1}).next,1);
  assert.equal(packetsFor(s.office,topic,1,'east',{after:1}).entries[0].digest,follow.digest);
  assert.equal(auditOffice(s.office).ok,true);
});
test('acknowledgment recorded before rotation blocks retroactive invalidation',t=>{
  const s=scenario(t);
  const group=s.fresh();
  s.install('east',group,s.grant(1,'east'),start+1);
  const one=s.send('ready-note',start+2);
  s.receive('east',one,start+3);
  const ack=confirm(s.get('east'),one.digest,start+10,s.identities.east.privateKey);
  assert.equal(recordConfirmation(s.office,ack.envelope,start+12).replayed,false);
  assert.throws(()=>s.change('too-old',['east'],start+9),{code:'time'});
  assert.equal(s.change('accepted-next',['east'],start+11).epoch,2);
  assert.equal(recordConfirmation(s.office,ack.envelope,start+13).replayed,true);
  const evidence=deliveryEvidence(s.office,one.digest);
  const verified=verifyDelivery(s.config,s.trust,evidence);
  assert.deepEqual(verified.confirmed,['east']);
  assert.deepEqual(verified.awaiting,['west']);
  assert.equal(verified.cutoff,start+11);
  assert.equal(auditOffice(s.office).ok,true);
});
test('an old confirmation may arrive late but cannot be signed past the later generation boundary',t=>{
  const s=scenario(t);
  const group=s.fresh();
  const item=s.send('pending',start+2);
  s.change('transfer',['west'],start+5);
  const ack=(station,at,changes={})=>confirmation(s.config,{
    event:s.config.event,trust:s.trust,station,topic,epoch:1,manifest:group.digest,
    message:item.digest,sequence:1,at,...changes},s.identities[station].privateKey);
  assert.throws(()=>recordConfirmation(s.office,ack('east',start+5),start+9),{code:'confirmation'});
  assert.throws(()=>recordConfirmation(s.office,ack('library',start+4),start+9),{code:'confirmation'});
  assert.throws(()=>recordConfirmation(s.office,ack('east',start+4,{sequence:2}),start+9),{code:'confirmation'});
  assert.throws(()=>recordConfirmation(s.office,ack('east',start+3),start+2),{code:'time'});
  assert.equal(recordConfirmation(s.office,ack('east',start+4),start+20).replayed,false);
  assert.throws(()=>recordConfirmation(s.office,ack('east',start+3),start+21),{code:'confirmation_conflict'});
  assert.equal(packetsFor(s.office,topic,1,'east',{missing:true}).entries.length,0);
  assert.equal(packetsFor(s.office,topic,1,'west',{missing:true}).entries.length,1);
  assert.equal(officeStatus(s.office,topic).epochs[0].members[0].awaiting,0);
});
test('portable delivery verification checks nested member, signature, chronology and successor',t=>{
  const s=scenario(t);
  const group=s.fresh();
  const item=s.send('note',start+2);
  s.change('rotation',['east'],start+5);
  const record=deliveryEvidence(s.office,item.digest);
  assert.throws(()=>verifyDelivery(s.config,'0'.repeat(64),record),{code:'trust'});
  assert.deepEqual(verifyDelivery(s.config,s.trust,record).awaiting,['east','west']);
  const bad={...record,successor:group.manifest};
  assert.throws(()=>verifyDelivery(s.config,s.trust,bad),{code:'integrity'});
  const ack=confirmation(s.config,{event:s.config.event,trust:s.trust,station:'east',topic,epoch:1,manifest:group.digest,
    message:item.digest,sequence:1,at:start+6},s.identities.east.privateKey);
  assert.throws(()=>verifyDelivery(s.config,s.trust,{...record,confirmations:[ack]}),{code:'confirmation'});
});
test('transfer selection keeps exact positions and only covers the targeted member',t=>{
  const s=scenario(t);
  const group=s.fresh();
  const first=s.send('a',start+2);
  const second=s.send('b',start+3);
  s.change('second',['west'],start+4);
  s.send('c',start+5);
  const request={station:'east',topic,manifests:[2,1],grants:[1,2],
    packets:[{epoch:1,from:1,to:2},{epoch:1,from:2,to:3},{epoch:2,from:1,to:1}]};
  const output=prepareTransfer(s.office,request);
  assert.deepEqual(output.transfer.entries.map(entry=>entry.kind),['manifest','manifest','notice','notice']);
  assert.equal(hash(output.transfer.entries[0].envelope),group.digest);
  assert.equal(output.transfer.entries[0].grant.station,'east');
  assert.equal(output.transfer.entries[1].grant,null);
  assert.deepEqual(output.transfer.entries.slice(2).map(entry=>hash(entry.envelope)),[first.digest,second.digest]);
  assert.deepEqual(output.unavailable,[
    {epoch:2,reason:'not_member'},{epoch:1,sequence:3,reason:'unknown_notice'},{epoch:2,sequence:1,reason:'not_member'}
  ]);
  assert.throws(()=>prepareTransfer(s.office,{...request,packets:[{epoch:1,from:1,to:256}]}),{code:'capacity'});
});
test('dispatch and roster audit detect persisted request or head edits',t=>{
  const s=scenario(t);
  s.fresh();
  const item=s.send('audit',start+2);
  s.reopen('office');
  assert.equal(auditOffice(s.office).ok,true);
  s.office.prepare("UPDATE messages SET intent='changed' WHERE digest=?").run(item.digest);
  assert.deepEqual(auditOffice(s.office).issues,[{topic,reason:'integrity'}]);
  s.office.prepare('DELETE FROM epochs WHERE topic=? AND epoch=1').run(topic);
  assert.equal(auditOffice(s.office).ok,false);
});
function compete(db,key,input) {
  return new Promise((resolve,reject)=>{
    const p=spawn(process.execPath,['cli.js','dispatch','--db',db,'--key',key,'--input',input]);
    let stdout='',stderr='';
    p.stdout.on('data',data=>{stdout+=data;});
    p.stderr.on('data',data=>{stderr+=data;});
    p.on('error',reject);
    p.on('close',code=>{
      try {
        const plain=(code?stderr:stdout).split('\n').find(line=>line.startsWith('{'));
        resolve({code,result:JSON.parse(plain)});
      } catch(error) {
        reject(error);
      }
    });
  });
}
test('concurrent different intentions atomically advance the same channel without sharing a slot',async t=>{
  const s=scenario(t);
  s.fresh();
  const key=join(s.root,'temporary-identity.json');
  writeFileSync(key,JSON.stringify({privateKey:s.signingKey}),{mode:0o600});
  const files=['one','two'].map(request=>{
    const path=join(s.root,request+'.json');
    writeFileSync(path,JSON.stringify({request,topic,at:start+2,payload:{code:'ready',reference:request}}));
    return path;
  });
  const responses=await Promise.all(files.map(input=>compete(s.paths.office,key,input)));
  assert.deepEqual(responses.map(row=>row.code),[0,0]);
  const envelopes=responses.map(row=>row.result).sort((a,b)=>a.envelope.body.sequence-b.envelope.body.sequence);
  assert.deepEqual(envelopes.map(value=>value.envelope.body.sequence),[1,2]);
  assert.equal(envelopes[1].envelope.body.prior,envelopes[0].digest);
  assert.equal(officeStatus(s.office,topic).epochs[0].sent,2);
  assert.equal(auditOffice(s.office).ok,true);
});
