import {readdirSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';

for(const file of ['cli.js',...['protocol','office','station','review','tools','test'].flatMap(directory=>
  readdirSync(directory).filter(name=>name.endsWith('.js')).map(name=>join(directory,name)))]) {
  const run=spawnSync(process.execPath,['--check',file],{stdio:'inherit'});
  if(run.error) throw run.error;
  if(run.status!==0) process.exit(run.status??1);
}
