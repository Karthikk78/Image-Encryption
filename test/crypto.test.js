// Run: node --test   (Node 18+)
const test=require("node:test"),assert=require("node:assert/strict");
const {encrypt,decrypt,HDR,MAGIC}=require("../js/crypto.js");
const KEY="correct horse battery staple";
const img=(n)=>{const b=new Uint8Array(n);for(let i=0;i<n;i++)b[i]=(i*31+(i>>8))&255;b.set([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a],0);return b};
const meta={name:"scan-secret.png",type:"image/png"};
const eq=(a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b))===0;
const rejects=async(buf,key,msg)=>assert.rejects(()=>decrypt(buf,key),{message:msg});

test("round trip restores identical bytes and metadata (FR-02/05)",async()=>{
  const src=img(200000),enc=await encrypt(src,meta,KEY),out=await decrypt(enc,KEY);
  assert.ok(eq(out.bytes,src));assert.deepEqual(out.meta,meta);
});
test("output hides the image: no PNG signature, no filename, not decodable (FR-02)",async()=>{
  const enc=await encrypt(img(50000),meta,KEY),s=Buffer.from(enc);
  assert.equal(s.indexOf(Buffer.from([0x89,0x50,0x4e,0x47])),-1);
  assert.equal(s.indexOf("scan-secret"),-1);assert.equal(s.indexOf("png"),-1);
});
test("wrong or empty key fails closed with integrity error (FR-03)",async()=>{
  const enc=await encrypt(img(1000),meta,KEY);
  await rejects(enc,"wrong key","integrity");await rejects(enc,"","integrity");await rejects(enc,KEY+" ","integrity");
});
test("flipping any byte in header or ciphertext is rejected (FR-04)",async()=>{
  const enc=await encrypt(img(3000),meta,KEY);
  const spots=[5,10,20,21,32,HDR,HDR+100,enc.length-1,enc.length-16];
  for(const i of spots){const bad=enc.slice();bad[i]^=1;await assert.rejects(()=>decrypt(bad,KEY),`byte ${i}`)}
});
test("truncation and extension are rejected (FR-04)",async()=>{
  const enc=await encrypt(img(3000),meta,KEY);
  await assert.rejects(()=>decrypt(enc.slice(0,enc.length-1),KEY));
  await assert.rejects(()=>decrypt(enc.slice(0,HDR+5),KEY));
  const ext=new Uint8Array(enc.length+1);ext.set(enc);await assert.rejects(()=>decrypt(ext,KEY));
});
test("ciphertext blocks reordered are rejected (FR-04)",async()=>{
  const enc=await encrypt(img(4096),meta,KEY),bad=enc.slice();
  const a=bad.slice(HDR,HDR+16),b=bad.slice(HDR+16,HDR+32);bad.set(b,HDR);bad.set(a,HDR+16);
  await assert.rejects(()=>decrypt(bad,KEY));
});
test("non-Lockframe files and unknown versions are refused (FR-10)",async()=>{
  await rejects(new Uint8Array(100),KEY,"format");
  const enc=await encrypt(img(500),meta,KEY),v=enc.slice();v[4]=2;await rejects(v,KEY,"version");
  const m=enc.slice();m[0]^=1;await rejects(m,KEY,"format");
});
test("fresh salt and nonce every time; outputs differ",async()=>{
  const s=img(500),a=await encrypt(s,meta,KEY),b=await encrypt(s,meta,KEY);
  assert.ok(!eq(a.slice(5,33),b.slice(5,33)));assert.ok(!eq(a,b));
});
test("header magic is LFIE and version 1",async()=>{
  const enc=await encrypt(img(10),meta,KEY);
  assert.deepEqual([...enc.slice(0,4)],MAGIC);assert.equal(enc[4],1);
});
test("performance: p95 encrypt+decrypt for 12 MP-sized files (target <2000 ms)",async()=>{
  const sizes={"~5 MB (12 MP JPEG)":5e6,"~25 MB (limit)":25e6};
  for(const [label,n] of Object.entries(sizes)){
    const src=img(n),t=[];
    for(let i=0;i<10;i++){const t0=performance.now();const e=await encrypt(src,meta,KEY);await decrypt(e,KEY);t.push(performance.now()-t0)}
    t.sort((a,b)=>a-b);const med=t[4].toFixed(0),p95=t[9].toFixed(0);
    console.log(`  ${label}: median ${med} ms, p95 ${p95} ms (encrypt + decrypt)`);
    if(n<=5e6)assert.ok(+p95<2000);
  }
});
