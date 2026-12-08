import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync } from 'node:fs';
import { canonical,check } from './format.js';
import { configDigest,normalizeConfig } from './contract.js';

const shared=`
 CREATE TABLE binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),config TEXT NOT NULL,trust TEXT NOT NULL) STRICT;
`;
const schemas={
  730:shared+`
 CREATE TABLE transports(station TEXT PRIMARY KEY,key TEXT NOT NULL) STRICT;
 CREATE TABLE channels(topic TEXT PRIMARY KEY,epoch INTEGER NOT NULL,manifest TEXT NOT NULL,
   sequence INTEGER NOT NULL,head TEXT NOT NULL,touched INTEGER NOT NULL) STRICT;
 CREATE TABLE epochs(topic TEXT NOT NULL,epoch INTEGER NOT NULL,digest TEXT NOT NULL UNIQUE,
   started INTEGER NOT NULL,document TEXT NOT NULL,key TEXT NOT NULL,intent TEXT NOT NULL,request TEXT NOT NULL UNIQUE,
   PRIMARY KEY(topic,epoch)) STRICT;
 CREATE TABLE grants(topic TEXT NOT NULL,epoch INTEGER NOT NULL,station TEXT NOT NULL,document TEXT NOT NULL,
   PRIMARY KEY(topic,epoch,station)) STRICT;
 CREATE TABLE messages(topic TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
   digest TEXT NOT NULL UNIQUE,document TEXT NOT NULL,request TEXT NOT NULL UNIQUE,intent TEXT NOT NULL,
   PRIMARY KEY(topic,epoch,sequence)) STRICT;
 CREATE TABLE confirmations(digest TEXT NOT NULL,station TEXT NOT NULL,document TEXT NOT NULL,recorded INTEGER NOT NULL,
   PRIMARY KEY(digest,station)) STRICT;
 CREATE INDEX confirmation_station ON confirmations(station,digest);
 `,
  731:shared+`
 CREATE TABLE station_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),name TEXT NOT NULL,transport TEXT NOT NULL) STRICT;
 CREATE TABLE channels(topic TEXT PRIMARY KEY,epoch INTEGER NOT NULL,manifest TEXT NOT NULL,touched INTEGER NOT NULL,
   sequence INTEGER NOT NULL,head TEXT NOT NULL,member INTEGER NOT NULL,forked INTEGER NOT NULL) STRICT;
 CREATE TABLE epochs(topic TEXT NOT NULL,epoch INTEGER NOT NULL,manifest TEXT NOT NULL UNIQUE,document TEXT NOT NULL,
   key TEXT,grant TEXT,received INTEGER NOT NULL,applied INTEGER,PRIMARY KEY(topic,epoch)) STRICT;
 CREATE TABLE packets(topic TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
   digest TEXT NOT NULL UNIQUE,document TEXT NOT NULL,received INTEGER NOT NULL,state TEXT NOT NULL,
   reason TEXT,applied INTEGER,PRIMARY KEY(topic,epoch,sequence)) STRICT;
 CREATE INDEX queued ON packets(topic,epoch,state,sequence);
 CREATE TABLE confirmations(digest TEXT PRIMARY KEY,document TEXT NOT NULL,issued INTEGER NOT NULL) STRICT;
 CREATE TABLE forks(digest TEXT PRIMARY KEY,topic TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
   document TEXT NOT NULL,received INTEGER NOT NULL,kind TEXT NOT NULL,original TEXT NOT NULL) STRICT;
 CREATE TABLE journal(ordinal INTEGER PRIMARY KEY,topic TEXT NOT NULL,at INTEGER NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL) STRICT;
 `
};

export function atomic(db,work,read=false) {
  db.exec(read?'BEGIN':'BEGIN IMMEDIATE');
  try {
    const value=work();
    db.exec('COMMIT');
    return value;
  } catch(error) {
    if(db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export function openStore(path,type) {
  check(Object.hasOwn(schemas,type),'database','未知持久库类型');
  const exists=path!==':memory:'&&existsSync(path);
  const db=new DatabaseSync(path);
  try {
    if(!exists&&path!==':memory:') chmodSync(path,0o600);
    db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF');
    atomic(db,()=>{
      const version=db.prepare('PRAGMA user_version').get().user_version;
      check(version===0||version===type,'database','文件属于另一职责');
      if(!version) {
        const {count}=db.prepare("SELECT count(*) count FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(count===0,'database','不能覆盖其他数据表');
        db.exec(schemas[type]);
        db.exec('PRAGMA user_version='+type);
      }
    });
    return db;
  } catch(error) {
    db.close();
    throw error;
  }
}

export function localConfig(db) {
  const row=db.prepare('SELECT config,trust FROM binding WHERE singleton=1').get();
  check(row,'unbound','未绑定活动登记');
  const config=normalizeConfig(JSON.parse(row.config));
  check(configDigest(config)===row.trust,'integrity','本地登记摘要不符');
  return {config,trust:row.trust};
}

export function bind(db,raw,expected) {
  const config=normalizeConfig(raw);
  const trust=configDigest(config);
  check(trust===expected,'trust','登记摘要与外部固定信任不符');
  const row=db.prepare('SELECT trust FROM binding WHERE singleton=1').get();
  if(row) check(row.trust===trust,'trust','库已绑定其他活动');
  else db.prepare('INSERT INTO binding VALUES(1,?,?)').run(canonical(config),trust);
  return {config,trust,replayed:Boolean(row)};
}
