import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {writeFileSync} from 'node:fs';
import {hash,canonical,readJson} from '../protocol/format.js';
import {signed,secret} from '../protocol/crypto.js';
import {configDigest,normalizeConfig,verifyEpoch,verifyNotice,unwrapGrant,wrapGrant,openNotice,
  maxSequence,confirmation,verifyConfirmation} from '../protocol/contract.js';
import {officeEpoch} from '../office/roster.js';
import {scenario,start,topic} from './scenario.js';

test('fixed identity configuration canonicalizes ordering and forbids duplicate transport credentials',t=>{
  const s=scenario(t);
  const reordered={...s.config,stations:[...s.config.stations].reverse()};
  reordered.stations=reordered.stations.map(item=>({...item,channels:[...item.channels].reverse()}));
  assert.equal(configDigest(reordered),s.trust);
  const duplicate=structuredClone(s.config);
  duplicate.stations[1].transportHash=duplicate.stations[0].transportHash;
  assert.throws(()=>normalizeConfig(duplicate),{code:'identity'});
  const pub=structuredClone(s.config);
  pub.stations[1].publicKey=pub.authority;
  assert.throws(()=>normalizeConfig(pub),{code:'identity'});
  const channel=structuredClone(s.config);
  channel.stations[1].channels=['unknown'];
  assert.throws(()=>normalizeConfig(channel),{code:'format'});
  assert.notEqual(configDigest({...s.config,event:'another-play'}),s.trust);
});
test('signing purpose, group identity and exact payload encoding are independent checks',t=>{
  const s=scenario(t);
  const epoch=s.fresh();
  const m=s.send('arrival',start+2);
  assert.equal(verifyEpoch(s.config,epoch.manifest).epoch,1);
  assert.equal(verifyNotice(s.config,m.envelope).epoch,1);
  assert.throws(()=>verifyEpoch(s.config,m.envelope),{code:'signature'});
  const wrongPurpose=signed('epoch',m.envelope.body,s.signingKey,s.config.authority);
  assert.throws(()=>verifyNotice(s.config,wrongPurpose),{code:'signature'});
  const altered=structuredClone(m.envelope);
  altered.body.sequence=2;
  assert.throws(()=>verifyNotice(s.config,altered),{code:'signature'});
  const wrongEvent=signed('notice',{...m.envelope.body,event:'outside'},s.signingKey,s.config.authority);
  assert.throws(()=>verifyNotice(s.config,wrongEvent),{code:'config'});
  const outsized=signed('notice',{...m.envelope.body,sequence:maxSequence+1},s.signingKey,s.config.authority);
  assert.throws(()=>verifyNotice(s.config,outsized),{code:'format'});
});
test('station grant can be decrypted only by its addressed station and matches the signed group secret',t=>{
  const s=scenario(t);
  const epoch=s.fresh();
  const east=s.grant(1,'east');
  const west=s.grant(1,'west');
  const key=unwrapGrant(s.config,east,'east',s.identities.east.transport);
  assert.equal(hash(key),epoch.manifest.body.keyHash);
  assert.equal(key,unwrapGrant(s.config,west,'west',s.identities.west.transport));
  assert.throws(()=>unwrapGrant(s.config,east,'west',s.identities.west.transport),{code:'roster'});
  assert.throws(()=>unwrapGrant(s.config,east,'east',s.identities.west.transport),{code:'identity'});
  assert.throws(()=>unwrapGrant(s.config,{...east,station:'west'},'west',s.identities.west.transport),{code:'integrity'});
  assert.throws(()=>wrapGrant(s.config,epoch.manifest,'east',s.identities.east.transport,secret()),{code:'integrity'});
  assert.throws(()=>wrapGrant(s.config,epoch.manifest,'library',s.identities.library.transport,key),{code:'roster'});
});
test('authenticated header and sealed body cannot be recombined into a different notice',t=>{
  const s=scenario(t);
  const group=s.fresh();
  const first=s.send('first',start+2);
  const second=s.send('second',start+3,'cleared');
  const key=officeEpoch(s.office,topic,1).key;
  assert.equal(openNotice(s.config,first.envelope,group.manifest,key).code,'ready');
  const combined={...first.envelope.body,sealed:second.envelope.body.sealed};
  const exact=signed('notice',combined,s.signingKey,s.config.authority);
  assert.throws(()=>openNotice(s.config,exact,group.manifest,key),{code:'integrity'});
  const replaced=s.change('cutover',['east'],start+5);
  assert.throws(()=>openNotice(s.config,first.envelope,replaced.manifest,officeEpoch(s.office,topic,2).key),{code:'epoch'});
  assert.throws(()=>openNotice(s.config,first.envelope,group.manifest,secret()),{code:'integrity'});
  assert.equal(canonical(first.envelope).includes('"reference"'),false);
});
test('receipt requires the station signature and observation remains tied to the exact envelope',t=>{
  const s=scenario(t);
  const epoch=s.fresh();
  const wire=s.send('one',start+2);
  const ack={event:s.config.event,trust:s.trust,station:'east',topic,epoch:1,
    manifest:epoch.digest,message:wire.digest,sequence:1,at:start+3};
  const envelope=confirmation(s.config,ack,s.identities.east.privateKey);
  assert.deepEqual(verifyConfirmation(s.config,envelope),ack);
  assert.throws(()=>confirmation(s.config,ack,s.identities.west.privateKey),{code:'identity'});
  const altered=structuredClone(envelope);
  altered.body.message='3'.repeat(64);
  assert.throws(()=>verifyConfirmation(s.config,altered),{code:'signature'});
  assert.throws(()=>confirmation(s.config,{...ack,at:s.config.endsAt},s.identities.east.privateKey),{code:'window'});
});
test('wire reader rejects duplicate decoded property names, non UTF-8 and deep structure',t=>{
  const s=scenario(t);
  const path=join(s.root,'input.json');
  writeFileSync(path,'{"record":{"name":"one","na\\u006de":"two"}}');
  assert.throws(()=>readJson(path),{code:'format'});
  writeFileSync(path,Buffer.from([0x22,0xff,0x22]));
  assert.throws(()=>readJson(path),{code:'format'});
  writeFileSync(path,'['.repeat(35)+'0'+']'.repeat(35));
  assert.throws(()=>readJson(path),{code:'format'});
  writeFileSync(path,'{"a":"组别","b":[{"name":"a"}]}');
  assert.deepEqual(readJson(path),{a:'组别',b:[{name:'a'}]});
});
