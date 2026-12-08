import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const root=mkdtempSync(join(tmpdir(),'friendly-scrimmage-'));
const fixture=JSON.parse(readFileSync(new URL('../fixtures/scrimmage.json',import.meta.url)));
const {event,start,stations}=fixture;
function cli(action,values,exit=0) {
  const args=Object.entries(values).flatMap(([key,value])=>['--'+key,String(value)]);
  const result=spawnSync(process.execPath,['cli.js',action,...args],{encoding:'utf8'});
  if(result.error) throw result.error;
  assert.equal(result.status,exit,action+': '+result.stderr);
  const output=exit===1?result.stderr.split('\n').find(line=>line.startsWith('{')):result.stdout.trim();
  return JSON.parse(output);
}
function save(name,value) {
  const path=join(root,name+'.json');
  writeFileSync(path,JSON.stringify(value));
  return path;
}
function scenario() {
  const keyrings={};
  for(const station of ['office',...stations]) {
    const paths=cli('keygen',{path:join(root,station)});
    keyrings[station]={key:paths.privatePath,
      publicKey:JSON.parse(readFileSync(paths.publicPath)).publicKey,
      transport:JSON.parse(readFileSync(paths.privatePath)).transport,
      db:join(root,station+'.sqlite')};
  }
  const configuration={
    event,authority:keyrings.office.publicKey,opensAt:start,endsAt:start+10000,
    stations:stations.map(id=>({id,publicKey:keyrings[id].publicKey,channels:['venue'],
      transportHash:createHash('sha256').update(JSON.stringify(keyrings[id].transport)).digest('hex')}))
  };
  const config=save('config',configuration);
  const {trust}=cli('trust',{config});
  const office=keyrings.office;
  const topic='venue';
  cli('office-bind',{db:office.db,config,trust,input:save('transports',stations.map(station=>
    ({station,key:keyrings[station].transport})))});
  for(const station of stations) cli('station-bind',{db:keyrings[station].db,config,trust,station,key:keyrings[station].key});
  const rotate=(request,members,startedAt)=>cli('rotate',{db:office.db,key:office.key,
    input:save(request,{request,topic,members,startedAt})});
  const install=(station,epoch,grant,now)=>cli('install',{
    db:keyrings[station].db,input:save('manifest-'+station,epoch.manifest),now,
    ...(grant?{grant:save('grant-'+station,grant)}:{})
  });
  const send=(request,at,payload)=>cli('dispatch',{db:office.db,key:office.key,input:save(request,{request,topic,at,payload})});
  const west=keyrings[stations[0]],east=keyrings[stations[1]];
  const one=rotate('opening',stations,start+1);
  const oldGrant=stations.map(station=>cli('grant',{db:office.db,station,topic,epoch:1}).grant);
  install(stations[0],one,oldGrant[0],start+1);
  install(stations[1],one,oldGrant[1],start+1);
  const first=send('first',start+2,fixture.notifications[0]);
  const second=send('second',start+3,fixture.notifications[1]);
  const receive=(desk,message,now)=>cli('receive',{db:desk.db,input:save('packet',message.envelope),now});
  assert.equal(receive(west,second,start+4).state,'pending');
  const repair=cli('repair-plan',{db:west.db,topic});
  assert.deepEqual(repair.request.packets,[{epoch:1,from:1,to:1}]);
  const transfer=cli('prepare-transfer',{db:office.db,input:save('repair',repair.request)});
  const reply=cli('collect-transfer',{db:west.db,input:save('transfer',transfer.transfer),now:start+5});
  assert.deepEqual(reply.reports[0].linked,[first.digest,second.digest]);
  assert.equal(cli('read',{db:west.db,digest:second.digest}).payload.code,'paused');
  const ack=cli('confirm',{db:west.db,digest:second.digest,key:west.key,now:start+6});
  const two=rotate('handover',[stations[0]],start+7);
  const newGrant=cli('grant',{db:office.db,station:stations[0],topic,epoch:2}).grant;
  install(stations[0],two,newGrant,start+7);
  install(stations[1],two,null,start+7);
  const next=send('third',start+8,fixture.notifications[2]);
  assert.equal(receive(east,next,start+8).reason,'not_member');
  assert.equal(receive(west,next,start+8).state,'accepted');
  assert.equal(cli('read',{db:west.db,digest:next.digest}).payload.code,'cleared');
  assert.equal(cli('record-confirmation',{db:office.db,input:save('ack',ack.envelope),now:start+9}).station,stations[0]);
  const evidence=cli('delivery-evidence',{db:office.db,digest:second.digest});
  const checked=cli('verify-delivery',{config,trust,input:save('evidence',evidence)});
  assert.deepEqual(checked.confirmed,[stations[0]]);
  assert.equal(checked.cutoff,start+7);
  assert.equal(cli('office-audit',{db:office.db}).ok,true);
  assert.equal(cli('station-audit',{db:west.db}).ok,true);
  assert.equal(cli('station-audit',{db:east.db}).ok,true);
  console.log(JSON.stringify({event,repaired:reply.reports[0].linked.length,excludedStation:'not_member',
    previousReceipt:'verified',activeEpoch:two.epoch,audit:'ok'}));
}
try {
  scenario();
} finally {
  rmSync(root,{recursive:true,force:true});
}
