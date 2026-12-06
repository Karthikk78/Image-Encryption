(()=>{
"use strict";
const $=id=>document.getElementById(id);
const MAX=25*1024*1024;
const {encrypt,decrypt,HDR}=window.LockCrypto;
const OK=["image/png","image/jpeg","image/webp","image/gif","image/bmp"];
let mode="enc",file=null,lastEnc=null,lastKey="",urls=[];
const b64u=b=>btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const kb=n=>n>1048576?(n/1048576).toFixed(2)+" MB":(n/1024).toFixed(1)+" KB";
const prog=p=>{$("bar").style.display="block";$("bar").firstElementChild.style.width=p+"%"};
const fail=m=>{$("err").textContent=m;$("err").className="msg bad"};
const clear=()=>{$("err").className="msg";$("result").style.display="none";$("bar").style.display="none";urls.forEach(URL.revokeObjectURL);urls=[]};
const tick=()=>new Promise(r=>setTimeout(r,30));

function setMode(m){
  mode=m;file=null;$("file").value="";clear();
  $("tab-enc").setAttribute("aria-selected",m==="enc");$("tab-dec").setAttribute("aria-selected",m==="dec");
  $("fname").textContent=m==="enc"?"Drop an image here":"Drop an encrypted .imgenc file here";
  $("fhint").textContent=m==="enc"?"PNG, JPEG, WebP, GIF or BMP, up to 25 MB":"Use the same key that was used to encrypt it";
  $("run").textContent=m==="enc"?"Encrypt image":"Decrypt image";
  $("gen").style.display=m==="enc"?"":"none";
  $("keynote").textContent=m==="enc"?"Keep the key separate from the encrypted file. Lost keys cannot be recovered.":"Enter the key exactly as it was given to you.";
  $("run").disabled=true;
}
function take(f){
  clear();file=f;$("fname").textContent=f.name;$("fhint").textContent=kb(f.size);
  $("run").disabled=!(file&&$("key").value);
}
async function validate(f){
  if(!f.size)throw"This file is empty. Choose a different image.";
  if(f.size>MAX)throw"This file is larger than 25 MB. Choose a smaller image.";
  if(!OK.includes(f.type))throw"This file type isn’t supported. Use PNG, JPEG, WebP, GIF or BMP.";
  try{(await createImageBitmap(f)).close()}catch{throw"This image can’t be read and may be corrupt. Choose a different file."}
}
function link(bytes,name,type){const u=URL.createObjectURL(new Blob([bytes],{type}));urls.push(u);return u}
function checks(list){$("checks").innerHTML=list.map(([ok,t])=>`<li><span class="t${ok?"":" x"}">${ok?"✓":"✕"}</span><span>${t}</span></li>`).join("")}
function show(o){
  $("result").style.display="block";
  $("rtitle").textContent=o.title;$("rsub").textContent=o.sub;$("rlabel").textContent=o.label;
  $("arc").style.stroke=o.good?"var(--ok)":"var(--bad)";$("rlabel").style.color=o.good?"var(--ok)":"var(--bad)";
  $("arc").style.strokeDashoffset=264;requestAnimationFrame(()=>requestAnimationFrame(()=>$("arc").style.strokeDashoffset=o.good?0:0));
  checks(o.checks);$("preview").innerHTML=o.preview;$("tamperbox").hidden=!o.tamper;
  $("result").scrollIntoView({behavior:"smooth",block:"nearest"});
}
function noise(bytes){
  const c=document.createElement("canvas");c.width=c.height=96;const x=c.getContext("2d"),d=x.createImageData(96,96);
  for(let i=0;i<96*96;i++){const v=bytes[HDR+i%(bytes.length-HDR)];d.data.set([v,v,v,255],i*4)}
  x.putImageData(d,0,0);return c;
}
async function run(){
  const pass=$("key").value;$("err").className="msg";$("run").disabled=true;prog(8);await tick();
  try{
    if(mode==="enc"){
      await validate(file);prog(25);await tick();
      const bytes=new Uint8Array(await file.arrayBuffer()),t0=performance.now();
      const out=await encrypt(bytes,{name:file.name,type:file.type},pass);prog(100);
      const ms=Math.round(performance.now()-t0);
      lastEnc=out;lastKey=pass;
      const u=link(out,"",  "application/octet-stream"),name=file.name+".imgenc";
      show({good:true,label:"Encrypted",title:"Image encrypted",sub:`${file.name} → ${name}`,tamper:true,
        checks:[[1,"Image type, size and readability validated"],[1,"AES-256-GCM with a random nonce and salt"],[1,"Header and ciphertext authenticated"],[1,`Original file left unchanged`],[1,`Encrypted in ${ms} ms · ${kb(bytes.length)} → ${kb(out.length)}`]],
        preview:`<div id="cv"></div><p class="hint">Encrypted bytes drawn as pixels. No image is visible.</p><div class="acts"><a class="btn primary" download="${name.replace(/"/g,"")}" href="${u}">Download ${"encrypted file"}</a></div>`});
      $("cv").appendChild(noise(out));
    }else{
      const buf=new Uint8Array(await file.arrayBuffer());
      if(buf.length>MAX+1024)throw"This file is larger than 25 MB.";
      prog(30);await tick();const t0=performance.now();
      const r=await decrypt(buf,pass);prog(100);const ms=Math.round(performance.now()-t0);
      const u=link(r.bytes,"",r.meta.type),name="restored-"+r.meta.name;
      show({good:true,label:"Verified",title:"Image restored",sub:r.meta.name,tamper:false,
        checks:[[1,"Format and version recognised"],[1,"Authentication tag verified before release"],[1,"Header and ciphertext unchanged"],[1,`Decrypted in ${ms} ms · ${kb(r.bytes.length)}`]],
        preview:`<img alt="Restored image preview" src="${u}"><div class="acts"><a class="btn primary" download="${name.replace(/"/g,"")}" href="${u}">Download restored image</a></div>`});
    }
  }catch(e){
    $("bar").style.display="none";
    const m=typeof e==="string"?e:e.message==="format"?"This isn’t a Lockframe encrypted file.":e.message==="version"?"This file uses an unsupported format version.":"Decryption failed. The key is wrong or the file was changed. No image was released.";
    fail(m);
  }
  setTimeout(()=>{$("bar").style.display="none"},400);$("run").disabled=false;
}
async function tamper(){
  const bad=lastEnc.slice();bad[HDR+Math.floor((bad.length-HDR)/2)]^=1;
  let msg,good=false;
  try{await decrypt(bad,lastKey);msg="Unexpected: modified file was accepted."}
  catch{good=true}
  const li=$("checks");
  li.insertAdjacentHTML("beforeend",good?`<li><span class="t">✓</span><span>Tamper test passed: one changed byte was rejected with an integrity error and no data was released.</span></li>`:`<li><span class="t x">✕</span><span>${msg}</span></li>`);
  $("tamper").disabled=true;
}
$("pick").onclick=()=>$("file").click();
$("file").onchange=e=>e.target.files[0]&&take(e.target.files[0]);
const d=$("drop");
["dragenter","dragover"].forEach(v=>d.addEventListener(v,e=>{e.preventDefault();d.classList.add("over")}));
["dragleave","drop"].forEach(v=>d.addEventListener(v,e=>{e.preventDefault();d.classList.remove("over")}));
d.addEventListener("drop",e=>e.dataTransfer.files[0]&&take(e.dataTransfer.files[0]));
$("key").oninput=()=>{$("run").disabled=!(file&&$("key").value)};
$("gen").onclick=()=>{$("key").value=b64u(crypto.getRandomValues(new Uint8Array(32)));$("key").type="text";$("show").textContent="Hide";$("run").disabled=!file;$("keynote").textContent="Copy this key now and store it apart from the encrypted file. It cannot be recovered."};
$("show").onclick=()=>{const h=$("key").type==="password";$("key").type=h?"text":"password";$("show").textContent=h?"Hide":"Show"};
$("tab-enc").onclick=()=>setMode("enc");$("tab-dec").onclick=()=>setMode("dec");
$("run").onclick=run;$("tamper").onclick=tamper;
setMode("enc");
})();
