// Actual Chromium persistent profile with only three static assets; no relay or account.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const {chromium}=require('playwright-core');
const ORIGIN='https://muninn.pew-pew.xyz', ROOT=path.resolve(__dirname,'..');
const DB='muninn-browser-diagnostic-v1', actualDB='muninn-browser-session-v1';
const chrome=process.env.CHROME_PATH||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const profiles=[];
const contexts=[];
const requests=[],blocked=[];
const files={
 '/browser-diagnostics.html':['browser-diagnostics.html','text/html; charset=utf-8'],
 '/browser-diagnostics.js':['browser-diagnostics.js','text/javascript'],
 '/browser-diagnostics.css':['browser-diagnostics.css','text/css']
};
function profile(){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'muninn-bird01-profile-'));profiles.push(dir);return dir}
async function open(dir,opts={}){
  const ctx=await chromium.launchPersistentContext(dir,{executablePath:chrome,headless:true,viewport:{width:1100,height:850}});
  contexts.push(ctx);
  // All browser requests confined to exact local static files, including
  // subresources. Any attempted RPC/external/analytics request fails test.
  await ctx.route('**/*',async route=>{
    const r=route.request(),u=new URL(r.url());requests.push(r.url());
    if(u.origin!==ORIGIN||!files[u.pathname]||u.search||r.method()!=='GET'){
      blocked.push(r.url());return route.abort();
    }
    const [file,contentType]=files[u.pathname];
    return route.fulfill({status:200,contentType,body:fs.readFileSync(path.join(ROOT,file)),headers:
      {'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'; worker-src 'none'; frame-ancestors 'none'",'referrer-policy':'no-referrer'}});
  });
  const page=ctx.pages()[0]??await ctx.newPage();
  page.on('pageerror',err=>console.error('pageerror:',err.message));
  if(opts.blocked)await page.addInitScript(()=>{Object.defineProperty(IDBFactory.prototype,'open',{value(){throw new DOMException('blocked for test','SecurityError')}})});
  if(opts.blockedGetter)await page.addInitScript(()=>{Object.defineProperty(globalThis,'indexedDB',{get(){throw new DOMException('blocked getter for test','SecurityError')}})});
  if(opts.noCrypto)await page.addInitScript(()=>{Object.defineProperty(globalThis,'crypto',{value:undefined})});
  if(opts.noLocks)await page.addInitScript(()=>{Object.defineProperty(navigator,'locks',{value:undefined})});
  await page.goto(ORIGIN+'/browser-diagnostics.html');
  await page.waitForFunction(()=>document.getElementById('https').textContent.includes('지원'));
  return {ctx,page};
}
const value=(p,id)=>p.locator('#'+id).textContent();
async function clickState(p,id,expected){
  await p.locator('#'+id).click();
  await p.waitForFunction(s=>document.getElementById('result').dataset.state===s,expected,{timeout:10000});
  await p.waitForFunction(()=>!document.getElementById('task-b').disabled);
}
async function inputB(p,code,expected){await p.locator('#a-code').fill(code);await clickState(p,'task-b',expected)}
async function databases(p){return p.evaluate(async()=> (await indexedDB.databases()).map(d=>d.name).sort())}
async function putSentinel(p){
  await p.evaluate(async name=>{
    localStorage.setItem('synthetic-unrelated','keep-local');
    sessionStorage.setItem('synthetic-unrelated','keep-session');
    const db=await new Promise((resolve,reject)=>{const r=indexedDB.open(name,1);r.onupgradeneeded=()=>r.result.createObjectStore('device');r.onsuccess=()=>resolve(r.result);r.onerror=reject});
    await new Promise((resolve,reject)=>{const tx=db.transaction('device','readwrite');tx.objectStore('device').put({synthetic:'keep-device',counter:7},'session');tx.oncomplete=resolve;tx.onerror=reject});
    db.close();
  },actualDB);
}
async function sentinel(p){
  return p.evaluate(async name=>{
    const db=await new Promise((resolve,reject)=>{const r=indexedDB.open(name);r.onsuccess=()=>resolve(r.result);r.onerror=reject});
    const record=await new Promise(resolve=>{const q=db.transaction('device').objectStore('device').get('session');q.onsuccess=()=>resolve(q.result)});
    db.close();return {record,local:localStorage.getItem('synthetic-unrelated'),allLocal:Object.entries(localStorage)};
  },actualDB);
}
async function diagnosticRecord(p){
  return p.evaluate(async name=>{
    const db=await new Promise(resolve=>{const r=indexedDB.open(name);r.onsuccess=()=>resolve(r.result)});
    const result=await new Promise(resolve=>{const q=db.transaction('probe').objectStore('probe').get('diagnostic-only');q.onsuccess=()=>resolve(q.result)});
    let exported=false;try{await crypto.subtle.exportKey('jwk',result.privateKey);exported=true}catch{}
    db.close();return {privateExtractable:result.privateKey.extractable,exported,code:result.code,state:result.state.text};
  },DB);
}
async function corrupt(p,type){
  await p.evaluate(async ({name,type})=>{
    const db=await new Promise(resolve=>{const r=indexedDB.open(name);r.onsuccess=()=>resolve(r.result)});
    const record=await new Promise(resolve=>{const q=db.transaction('probe').objectStore('probe').get('diagnostic-only');q.onsuccess=()=>resolve(q.result)});
    if(type==='signature')record.privateKey=(await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])).privateKey;
    else record.state.marker='0'.repeat(64);
    await new Promise((resolve,reject)=>{const tx=db.transaction('probe','readwrite');tx.objectStore('probe').put(record,'diagnostic-only');tx.oncomplete=resolve;tx.onerror=reject});
    db.close();
  },{name:DB,type});
}
(async()=>{
  // Job A / persistent profile. No automatic mutation at page load.
  const a=profile();let {ctx,page}=await open(a);assert.deepEqual(await databases(page),[]);
  await putSentinel(page);const baseline=await sentinel(page);
  await clickState(page,'task-a','A_CREATE');const code=await value(page,'result-code'),challengeA=await value(page,'challenge');
  assert.match(code,/^BIRD1-[a-f0-9]{64}-[a-f0-9]{64}$/);assert.match(challengeA,/^[a-f0-9]{64}$/);
  assert.deepEqual(await databases(page),[DB,actualDB].sort());
  assert.equal((await diagnosticRecord(page)).privateExtractable,false);assert.equal((await diagnosticRecord(page)).exported,false);
  assert.deepEqual(await sentinel(page),baseline);
  assert.equal(await page.evaluate(()=>sessionStorage.getItem('synthetic-unrelated')),'keep-session');
  await clickState(page,'task-a','A_KEEP');assert.equal(await value(page,'result-code'),code);assert.notEqual(await value(page,'challenge'),challengeA);
  await page.screenshot({path:process.env.BIRD01_A_SCREENSHOT||'/tmp/bird01-a-qa.png',fullPage:true});
  await ctx.close();console.log('A explicit create, nonextractable key, repeat A preserved, sentinel unchanged');
  // Completely new browser process with the same persisted profile = B.
  ({ctx,page}=await open(a));await inputB(page,code,'B_OK');assert.equal(await value(page,'result-code'),code);
  const challengeB=await value(page,'challenge');assert.notEqual(challengeB,challengeA);
  assert.equal((await diagnosticRecord(page)).code,code);assert.deepEqual(await sentinel(page),baseline);
  await page.screenshot({path:process.env.BIRD01_B_SCREENSHOT||'/tmp/bird01-b-qa.png',fullPage:true});
  await page.setViewportSize({width:360,height:800});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await page.screenshot({path:process.env.BIRD01_MOBILE_SCREENSHOT||'/tmp/bird01-mobile-qa.png',fullPage:true});
  // Delete explicit confirm is required and removes only diagnostic storage.
  assert(await page.locator('#delete').isDisabled());await page.locator('#delete-consent').check();
  await clickState(page,'delete','DELETED');assert.deepEqual(await databases(page),[actualDB]);
  await inputB(page,code,'B_MISSING');assert.deepEqual(await databases(page),[actualDB]);
  assert.deepEqual(await sentinel(page),baseline);await ctx.close();
  console.log('B persistent restart success, fresh challenge, Confirmed delete -> B missing; actual session and localStorage sentinel unchanged');
  // A distinct browser profile: B must not create any DB or key.
  const b=profile();({ctx,page}=await open(b));
  await inputB(page,code,'B_MISSING');assert.deepEqual(await databases(page),[]);
  await page.screenshot({path:process.env.BIRD01_MISSING_SCREENSHOT||'/tmp/bird01-missing-qa.png',fullPage:true});
  await clickState(page,'task-a','A_CREATE');const distinct=await value(page,'result-code');assert.notEqual(distinct,code);
  await inputB(page,code,'B_DIFFERENT');assert.equal(await value(page,'result-code'),distinct);
  assert.equal((await diagnosticRecord(page)).code,distinct);
  await inputB(page,distinct,'B_OK');
  // State hash mismatch with same public key but comparing different state.
  await inputB(page,distinct.replace(/[a-f0-9]{64}$/, '0'.repeat(64)),'B_STATE');
  // An actual substituted key cannot sign against retained public key.
  await corrupt(page,'signature');await inputB(page,distinct,'VERIFY');
  // A cannot overwrite a damaged record.
  await clickState(page,'task-a','VERIFY');assert.equal((await diagnosticRecord(page)).code,distinct);
  await ctx.close();console.log('fresh/different profile, state mismatch, corrupted key, no overwrite');
  const blockedProfile=profile();({ctx,page}=await open(blockedProfile,{blocked:true}));
  await inputB(page,code,'STORAGE');await clickState(page,'task-a','STORAGE');assert.deepEqual(await databases(page),[]);
  await ctx.close();console.log('storage blocked fails closed without database');
  ({ctx,page}=await open(profile(),{blockedGetter:true}));await inputB(page,code,'STORAGE');assert.match(await value(page,'idb'),/접근 차단/);await ctx.close();
  ({ctx,page}=await open(profile(),{noCrypto:true}));await inputB(page,code,'CRYPTO');await clickState(page,'task-a','CRYPTO');assert.deepEqual(await databases(page),[]);await ctx.close();
  ({ctx,page}=await open(profile(),{noLocks:true}));await inputB(page,code,'LOCKS');await clickState(page,'task-a','LOCKS');assert.deepEqual(await databases(page),[]);
  assert.match(await value(page,'locks'),/미지원/);await ctx.close();console.log('Web Locks unavailable reported separately');
  assert.equal(blocked.length,0,JSON.stringify(blocked));
  assert(requests.every(url=>Object.hasOwn(files,new URL(url).pathname)));
  console.log('No network/API/remote resource attempts; exact same-origin static page assets only. PASS.');
})().catch(e=>{console.error(e);process.exitCode=1}).finally(async()=>{
  for(const ctx of contexts)try{await ctx.close()}catch{}
  for(const dir of profiles)fs.rmSync(dir,{recursive:true,force:true});
});
