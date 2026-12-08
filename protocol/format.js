import { createHash } from 'node:crypto';
import { constants, openSync, fstatSync, readSync, closeSync } from 'node:fs';

export class ChannelError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function check(condition, code, message) {
  if (!condition) throw new ChannelError(code,message);
}

export function shape(value, fields, label='记录') {
  check(value && Object.getPrototypeOf(value)===Object.prototype,'format',label+'须为 JSON 对象');
  check(Object.keys(value).length===fields.length && fields.every(k=>Object.hasOwn(value,k)),
    'format',label+'字段不符合约定');
  return value;
}

export function token(value, label='标识') {
  check(typeof value==='string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),'format',label+'格式异常');
  return value;
}

export function number(value,min,max,label='整数') {
  check(Number.isSafeInteger(value)&&value>=min&&value<=max,'format',label+'超出范围');
  return value;
}

export function time(value,label='时刻') {
  return number(value,1577836800000,4102444799999,label);
}

export function select(value,items,label='类型') {
  check(items.includes(value),'format',label+'无许可取值');
  return value;
}

export function array(value,min,max,label='列表') {
  check(Array.isArray(value)&&value.length>=min&&value.length<=max,'format',label+'长度异常');
  return value;
}

export function digest(value) {
  check(typeof value==='string'&&/^[0-9a-f]{64}$/.test(value),'format','摘要须为 SHA-256');
  return value;
}

export function bytes(value,length,label) {
  check(typeof value==='string'&&/^[A-Za-z0-9+/]+={0,2}$/.test(value),'format',label+'应为 Base64');
  const decoded=Buffer.from(value,'base64');
  check(decoded.length===length&&decoded.toString('base64')===value,'format',label+'编码或长度异常');
  return decoded;
}

export function canonical(value) {
  if(value===null||typeof value==='string'||typeof value==='boolean'||Number.isSafeInteger(value)) return JSON.stringify(value);
  if(Array.isArray(value)) return '['+value.map(canonical).join(',')+']';
  check(value&&Object.getPrototypeOf(value)===Object.prototype,'format','不能规范编码此数据');
  return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
}

export function hash(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}

function rejectDuplicates(source) {
  const stack=[];
  for(const match of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gsu)) {
    const token=match[0];
    if(token==='{'||token==='[') {
      stack.push(token==='{'?new Set():null);
      check(stack.length<=32,'format','JSON 嵌套超限');
    } else if(token==='}'||token===']') {
      stack.pop();
    } else {
      const keys=stack.at(-1);
      if(keys&&/^\s*:/.test(source.slice(match.index+token.length))) {
        const decoded=JSON.parse(token);
        check(!keys.has(decoded),'format','重复字段');
        keys.add(decoded);
      }
    }
  }
}

export function readJson(path) {
  const fd=openSync(path,constants.O_RDONLY|constants.O_NONBLOCK);
  try {
    const stat=fstatSync(fd);
    check(stat.isFile()&&stat.size<=4*1024*1024,'format','需要有限大小的常规文件');
    const data=Buffer.alloc(stat.size+1);
    let offset=0;
    while(offset<data.length) {
      const size=readSync(fd,data,offset,data.length-offset,null);
      if(!size) break;
      offset+=size;
    }
    check(offset<=stat.size,'format','文件大小在读取中变化');
    let raw,value;
    try {
      raw=new TextDecoder('utf8',{fatal:true}).decode(data.subarray(0,offset));
      value=JSON.parse(raw);
    } catch {
      throw new ChannelError('format','无法读取 UTF-8 JSON');
    }
    rejectDuplicates(raw);
    return value;
  } finally {
    closeSync(fd);
  }
}
