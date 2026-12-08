import {parseArgs} from 'node:util';
import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {check,readJson} from './protocol/format.js';
import {secret,signingIdentity} from './protocol/crypto.js';
import {configDigest} from './protocol/contract.js';
import {openStore} from './protocol/storage.js';
import {bindOffice,rotate,grantFor,manifestHistory} from './office/roster.js';
import {prepareTransfer} from './office/transfer.js';
import {collectTransfer} from './station/bulk.js';
import {repairPlan} from './review/repair.js';
import {dispatch,recordConfirmation,packetsFor} from './office/dispatch.js';
import {bindStation} from './station/control.js';
import {receiveManifest,receiveNotice} from './station/inbox.js';
import {confirm,readAccepted} from './station/confirm.js';
import {officeStatus,stationStatus,packetHistory,journalHistory} from './review/status.js';
import {deliveryEvidence,forkEvidence,verifyDelivery,verifyFork} from './review/evidence.js';
import {auditOffice,auditStation} from './review/audit.js';

function keygen(path) {
  mkdirSync(path,{mode:0o700});
  const {publicKey,privateKey}=signingIdentity();
  const publicPath=join(path,'public.json'),privatePath=join(path,'private.json');
  writeFileSync(privatePath,JSON.stringify({privateKey,transport:secret()}),{mode:0o600,flag:'wx'});
  writeFileSync(publicPath,JSON.stringify({publicKey}),{mode:0o644,flag:'wx'});
  return {publicPath,privatePath};
}
const routes={
  'keygen':[0,['path'],[],a=>keygen(a.path)],
  'trust':[0,['config'],[],a=>({trust:configDigest(a.config)})],
  'office-bind':[730,['config','trust','input'],[],(a,d)=>bindOffice(d,a.config,a.trust,a.input)],
  'rotate':[730,['input','key'],[],(a,d)=>rotate(d,a.input,a.key.privateKey)],
  'grant':[730,['topic','epoch','station'],[],(a,d)=>grantFor(d,a.topic,a.epoch,a.station)],
  'manifests':[730,['topic'],['after','limit'],(a,d)=>manifestHistory(d,a.topic,a)],
  'dispatch':[730,['input','key'],[],(a,d)=>dispatch(d,a.input,a.key.privateKey)],
  'send-list':[730,['topic','epoch','station'],['after','limit','mode'],(a,d)=>{
    check(a.mode===undefined||['all','missing'].includes(a.mode),'usage','mode 值应为 all 或 missing');
    return packetsFor(d,a.topic,a.epoch,a.station,{...a,missing:a.mode==='missing'});
  }],
  'prepare-transfer':[730,['input'],[],(a,d)=>prepareTransfer(d,a.input)],
  'record-confirmation':[730,['input'],['now'],(a,d)=>recordConfirmation(d,a.input,a.now)],
  'office-status':[730,['topic'],[],(a,d)=>officeStatus(d,a.topic)],
  'office-audit':[730,[],[],(a,d)=>auditOffice(d)],
  'station-bind':[731,['config','trust','station','key'],[],(a,d)=>bindStation(d,a.config,a.trust,a.station,a.key.transport)],
  'install':[731,['input'],['grant','now'],(a,d)=>receiveManifest(d,a.input,a.grant??null,a.now)],
  'collect-transfer':[731,['input'],['now'],(a,d)=>collectTransfer(d,a.input,a.now)],
  'repair-plan':[731,['topic'],['limit'],(a,d)=>repairPlan(d,a.topic,a)],
  'receive':[731,['input'],['now'],(a,d)=>receiveNotice(d,a.input,a.now)],
  'read':[731,['digest'],[],(a,d)=>readAccepted(d,a.digest)],
  'confirm':[731,['digest','key'],['now'],(a,d)=>confirm(d,a.digest,a.now,a.key.privateKey)],
  'station-status':[731,['topic'],[],(a,d)=>stationStatus(d,a.topic)],
  'packet-history':[731,['topic','epoch'],['after','limit'],(a,d)=>packetHistory(d,a.topic,a.epoch,a)],
  'journal':[731,['topic'],['after','limit'],(a,d)=>journalHistory(d,a.topic,a)],
  'station-audit':[731,[],[],(a,d)=>auditStation(d)],
  'delivery-evidence':[730,['digest'],[],(a,d)=>deliveryEvidence(d,a.digest)],
  'fork-evidence':[731,['digest'],[],(a,d)=>forkEvidence(d,a.digest)],
  'verify-delivery':[0,['config','trust','input'],[],a=>verifyDelivery(a.config,a.trust,a.input)],
  'verify-fork':[0,['config','trust','input'],[],a=>verifyFork(a.config,a.trust,a.input)]
};
function fields([type,mandatory,optional]) {
  return {mandatory:type?['db',...mandatory]:mandatory,optional};
}
function run(argv) {
  const [action,...args]=argv;
  if(!action || action==='--help') {
    for(const [name,spec] of Object.entries(routes)) {
      const {mandatory,optional}=fields(spec);
      console.log([name,...mandatory.map(k=>'--'+k+' <值>'),...optional.map(k=>'[--'+k+' <值>]')].join(' '));
    }
    return;
  }
  check(Object.hasOwn(routes,action),'usage','未知操作');
  const spec=routes[action];
  const {mandatory,optional}=fields(spec);
  const options=Object.fromEntries([...mandatory,...optional].map(k=>[k,{type:'string',multiple:true}]));
  const {values}=parseArgs({options,args});
  const a=Object.create(null);
  for(const field of mandatory) check(values[field]?.length===1,'usage','缺少参数或参数重复 '+field);
  for(const [key,items] of Object.entries(values)) {
    check(items.length===1,'usage','参数重复 '+key);
    const [raw]=items;
    if(['input','key','config','grant'].includes(key)) a[key]=readJson(raw);
    else if(['now','epoch','after','limit'].includes(key)) {
      check(/^\d+$/.test(raw),'usage','必须输入十进制整数');
      a[key]=Number(raw);
    } else a[key]=raw;
  }
  if(optional.includes('now')) a.now??=Date.now();
  const db=spec[0]?openStore(a.db,spec[0]):null;
  try {
    const result=spec[3](a,db);
    console.log(JSON.stringify(result));
    if(action.endsWith('-audit')&&!result.ok) process.exitCode=2;
  } finally {
    db?.close();
  }
}
try {
  run(process.argv.slice(2));
} catch(error) {
  console.error(JSON.stringify({error:error.code??'failure',message:error.message}));
  process.exitCode=1;
}
