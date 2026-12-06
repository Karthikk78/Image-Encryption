/* Lockframe crypto core: AES-256-GCM + PBKDF2. Works in browsers and Node 18+. */
(function(root){
"use strict";
const ITER=210000,MAGIC=[0x4c,0x46,0x49,0x45],VER=1,HDR=4+1+16+12;
const te=new TextEncoder(),td=new TextDecoder();
const b64u=b=>btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
async function derive(pass,salt){
  const base=await crypto.subtle.importKey("raw",te.encode(pass),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:ITER,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function encrypt(bytes,meta,pass){
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
  const head=new Uint8Array(HDR);head.set(MAGIC,0);head[4]=VER;head.set(salt,5);head.set(iv,21);
  const m=te.encode(JSON.stringify(meta)),pl=new Uint8Array(2+m.length+bytes.length);
  pl[0]=m.length>>8;pl[1]=m.length&255;pl.set(m,2);pl.set(bytes,2+m.length);
  const key=await derive(pass,salt);
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:head},key,pl));
  const out=new Uint8Array(HDR+ct.length);out.set(head);out.set(ct,HDR);return out;
}
async function decrypt(buf,pass){
  if(buf.length<HDR+16||MAGIC.some((v,i)=>buf[i]!==v))throw new Error("format");
  if(buf[4]!==VER)throw new Error("version");
  const head=buf.slice(0,HDR),key=await derive(pass,buf.slice(5,21));
  let pl;
  try{pl=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:buf.slice(21,33),additionalData:head},key,buf.slice(HDR)))}
  catch{throw new Error("integrity")}
  const n=(pl[0]<<8)|pl[1];
  return{meta:JSON.parse(td.decode(pl.slice(2,2+n))),bytes:pl.slice(2+n)};
}
const api={ITER,MAGIC,VER,HDR,b64u,encrypt,decrypt};
if(typeof module!=="undefined"&&module.exports)module.exports=api;else root.LockCrypto=api;
})(typeof self!=="undefined"?self:globalThis);
