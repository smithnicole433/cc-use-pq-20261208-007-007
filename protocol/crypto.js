import { createPrivateKey,createPublicKey,generateKeyPairSync,sign,verify,randomBytes,
 createCipheriv,createDecipheriv } from 'node:crypto';
import { bytes,canonical,check,ChannelError,shape } from './format.js';

function serial(key) {
  return key.export({type:'spki',format:'der'}).toString('base64');
}

export function signingIdentity() {
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  return {publicKey:serial(publicKey),privateKey:privateKey.export({type:'pkcs8',format:'pem'})};
}

export function publicKey(raw) {
  bytes(raw,44,'Ed25519 公钥');
  let parsed;
  try {
    parsed=createPublicKey({type:'spki',format:'der',key:Buffer.from(raw,'base64')});
  } catch {
    throw new ChannelError('identity','公钥不可解析');
  }
  check(parsed.asymmetricKeyType==='ed25519'&&serial(parsed)===raw,'identity','公钥类型不符');
  return parsed;
}

function signatureMessage(purpose,body) {
  return Buffer.from('field-channel/v1/'+purpose+'\n'+canonical(body),'utf8');
}

export function signed(purpose,body,pem,expected) {
  let key;
  try {
    key=createPrivateKey(pem);
  } catch {
    throw new ChannelError('identity','私钥不可解析');
  }
  check(key.asymmetricKeyType==='ed25519'&&serial(createPublicKey(key))===expected,'identity','签名身份不符');
  return {body,signature:sign(null,signatureMessage(purpose,body),key).toString('base64')};
}

export function authenticated(purpose,envelope,key) {
  shape(envelope,['body','signature'],'签名信封');
  const signature=bytes(envelope.signature,64,'签名');
  check(verify(null,signatureMessage(purpose,envelope.body),publicKey(key),signature),'signature','签名身份或用途不符');
  return envelope.body;
}

export function secret() {
  return randomBytes(32).toString('base64');
}

function additional(purpose,context) {
  return Buffer.from('field-channel/v1/'+purpose+'\n'+canonical(context),'utf8');
}

export function encrypt(key,purpose,context,value) {
  const iv=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',bytes(key,32,'通信密钥'),iv);
  cipher.setAAD(additional(purpose,context));
  const content=Buffer.from(canonical(value),'utf8');
  const encrypted=Buffer.concat([cipher.update(content),cipher.final()]);
  return {nonce:iv.toString('base64'),ciphertext:encrypted.toString('base64'),tag:cipher.getAuthTag().toString('base64')};
}

export function sealedContent(raw,limit=4096) {
  shape(raw,['nonce','ciphertext','tag'],'密封内容');
  bytes(raw.nonce,12,'随机数');
  bytes(raw.tag,16,'认证标签');
  check(typeof raw.ciphertext==='string'&&raw.ciphertext.length<=Math.ceil(limit/3)*4,'format','密文超限');
  const encrypted=Buffer.from(raw.ciphertext,'base64');
  check(encrypted.length>0&&encrypted.length<=limit&&encrypted.toString('base64')===raw.ciphertext,'format','密文编码不规范');
  return raw;
}

export function decrypt(key,purpose,context,raw,limit=4096) {
  sealedContent(raw,limit);
  const dec=createDecipheriv('aes-256-gcm',bytes(key,32,'通信密钥'),Buffer.from(raw.nonce,'base64'));
  dec.setAAD(additional(purpose,context));
  dec.setAuthTag(Buffer.from(raw.tag,'base64'));
  let content;
  try {
    content=Buffer.concat([dec.update(Buffer.from(raw.ciphertext,'base64')),dec.final()]);
  } catch {
    throw new ChannelError('integrity','密封内容认证失败');
  }
  try {
    const text=new TextDecoder('utf8',{fatal:true}).decode(content);
    const result=JSON.parse(text);
    check(canonical(result)===text,'integrity','密封明文编码不符');
    return result;
  } catch {
    throw new ChannelError('integrity','密封明文无法验证');
  }
}
