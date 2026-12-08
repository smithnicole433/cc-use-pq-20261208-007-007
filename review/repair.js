import { check,number } from '../protocol/format.js';
import { maxSequence } from '../protocol/contract.js';
import { stationStatus } from './status.js';

export function repairPlan(db,topic,{limit=64}={}) {
  number(limit,1,96,'单次补寄容量');
  const state=stationStatus(db,topic);
  if(state.forked) return {state:'contested',request:null,deferred:0};
  const request={station:state.station,topic,manifests:[],grants:[],packets:[]};
  let remaining=limit;
  let deferred=0;
  const reserve=()=>{
    if(remaining>0) {
      remaining--;
      return true;
    }
    deferred++;
    return false;
  };
  for(const range of state.missingManifests) {
    for(let epoch=range.from;epoch<=range.to;epoch++) if(reserve()) request.manifests.push(epoch);
  }
  if(state.epoch>0&&state.member&&!state.hasKey&&reserve()) request.grants.push(state.epoch);
  if(state.epoch>0&&state.member&&state.hasKey) {
    for(const range of state.missingNotices) {
      if(request.packets.length===32) {
        deferred+=range.to-range.from+1;
        continue;
      }
      let end=range.from-1;
      for(let seq=range.from;seq<=range.to;seq++) if(reserve()) end=seq;
      if(end>=range.from) request.packets.push({epoch:state.epoch,from:range.from,to:end});
    }
  }
  return {state:remaining===limit?'idle':'recoverable',request:remaining===limit?null:request,deferred};
}
