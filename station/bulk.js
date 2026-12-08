import { array,check,ChannelError,select,shape,time } from '../protocol/format.js';
import { localConfig } from '../protocol/storage.js';
import { stationIdentity } from './control.js';
import { receiveManifest,receiveNotice } from './inbox.js';

export function collectTransfer(db,input,now) {
  time(now,'收件时刻');
  shape(input,['event','trust','station','entries'],'补寄信封');
  array(input.entries,0,128,'补寄材料');
  const {config,trust}=localConfig(db);
  const owner=stationIdentity(db);
  check(input.event===config.event&&input.trust===trust&&input.station===owner.name,
    'transfer','补寄材料的登记或站名不符');
  const reports=[];
  for(const [index,item] of input.entries.entries()) {
    try {
      shape(item,['kind','envelope','grant'],'补寄项目');
      select(item.kind,['manifest','notice']);
      if(item.kind==='notice') check(item.grant===null,'transfer','通知不能携带组钥包');
      const result=item.kind==='manifest'
        ? receiveManifest(db,item.envelope,item.grant,now)
        : receiveNotice(db,item.envelope,now);
      reports.push({index,...result});
    } catch(error) {
      if(!(error instanceof ChannelError)) throw error;
      reports.push({index,state:'refused',reason:error.code});
    }
  }
  return {event:config.event,station:owner.name,reports};
}
