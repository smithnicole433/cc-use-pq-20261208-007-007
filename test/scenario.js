import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {secret,signingIdentity} from '../protocol/crypto.js';
import {configDigest,epochEnvelope,normalizeConfig,prepareNotice,genesis} from '../protocol/contract.js';
import {hash} from '../protocol/format.js';
import {openStore} from '../protocol/storage.js';
import {bindOffice,rotate,grantFor,officeEpoch} from '../office/roster.js';
import {dispatch} from '../office/dispatch.js';
import {bindStation} from '../station/control.js';
import {receiveManifest,receiveNotice} from '../station/inbox.js';

export const start=1796688000000;
export const names=['east','west','library'];
export const topic='venue';

export function scenario(t) {
  const root=mkdtempSync(join(tmpdir(),'field-test-'));
  const identities=Object.fromEntries(['office',...names].map(name=>[name,{...signingIdentity(),transport:secret()}]));
  const config=normalizeConfig({
    event:'friendship-day',authority:identities.office.publicKey,opensAt:start,endsAt:start+10000,
    stations:names.map(id=>({id,publicKey:identities[id].publicKey,transportHash:hash(identities[id].transport),
      channels:id==='library'?['guide']:['venue','equipment']}))
  });
  const trust=configDigest(config);
  const stores=new Map();
  const paths={};
  function open(name,type) {
    const path=join(root,name+'.sqlite');
    paths[name]=path;
    stores.set(name,{type,db:openStore(path,type)});
    return stores.get(name).db;
  }
  function get(name) {
    return stores.get(name).db;
  }
  function reopen(name) {
    const stored=stores.get(name);
    stored.db.close();
    stored.db=openStore(paths[name],stored.type);
    return stored.db;
  }
  const transport=names.map(station=>({station,key:identities[station].transport}));
  bindOffice(open('office',730),config,trust,transport);
  for(const name of names) bindStation(open(name,731),config,trust,name,identities[name].transport);
  t.after(()=>{
    for(const {db} of stores.values()) db.close();
    rmSync(root,{recursive:true,force:true});
  });
  const signingKey=identities.office.privateKey;
  const change=(request,members,startedAt,channel=topic)=>rotate(get('office'),{request,topic:channel,members,startedAt},signingKey);
  const send=(request,at,code='ready',channel=topic)=>dispatch(get('office'),
    {request,topic:channel,at,payload:{code,reference:request}},signingKey);
  const grant=(epoch,name,channel=topic)=>grantFor(get('office'),channel,epoch,name).grant;
  const install=(name,epoch,wrapped,now)=>receiveManifest(get(name),epoch.manifest,wrapped,now);
  const receive=(name,notice,now)=>receiveNotice(get(name),notice.envelope,now);
  const fresh=(at=start+1)=>change('initial',['east','west'],at);
  function alternative(frame,changes) {
    const {sealed,...header}=frame.envelope.body;
    const key=officeEpoch(get('office'),header.topic,header.epoch).key;
    const envelope=prepareNotice(config,{...header,...changes},{code:'cleared',reference:'alternate'},signingKey,key);
    return {envelope,digest:hash(envelope)};
  }
  function altEpoch(epoch,changes) {
    const manifest=epochEnvelope(config,{...epoch.manifest.body,...changes},signingKey);
    return {manifest,digest:hash(manifest),epoch:manifest.body.epoch};
  }
  return {root,paths,identities,config,trust,transport,signingKey,reopen,get,open,
    get office(){return get('office');},change,send,grant,install,receive,fresh,alternative,altEpoch};
}
