// Real Chromium profile + isolated loopback synthetic relay. No production network.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const {chromium}=require('playwright-core');
const ORIGIN='https://muninn.pew-pew.xyz', ROOT=path.resolve(__dirname,'..');
const FIXTURE=process.env.MUNINN_BROWSER_TEST_FIXTURE;
assert.match(FIXTURE,/^http:\/\/127\.0\.0\.1:\d+$/);
const chrome=process.env.CHROME_PATH||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'muninn-browser-fixture-profile-'));
const fixtures=async(action,body={})=>{
  const r=await fetch(FIXTURE+'/fixture/'+action,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();assert(r.ok,JSON.stringify(j));return j;
};
const files={
  '/browser-session.html':['browser-session.html','text/html; charset=utf-8'],
  '/browser-session.js':['browser-session.js','text/javascript'],
  '/browser-session.css':['browser-session.css','text/css'],
  '/public.css':['public.css','text/css']
};
let ctx,page;
async function open(time){
  ctx=await chromium.launchPersistentContext(profile,{executablePath:chrome,headless:true,viewport:{width:850,height:900}});
  await ctx.route('**/*',async route=>{
    const req=route.request(),u=new URL(req.url());
    if(u.origin!==ORIGIN)return route.abort();
    if(files[u.pathname]&&req.method()==='GET'){
      const [f,type]=files[u.pathname];return route.fulfill({status:200,contentType:type,body:fs.readFileSync(path.join(ROOT,f))});
    }
    if(['/v1/rpc','/v1/hello','/v1/resolve'].includes(u.pathname)&&req.method()==='POST'){
      const r=await fetch(FIXTURE+u.pathname,{method:'POST',headers:{'content-type':'application/json'},body:req.postData()});
      return route.fulfill({status:r.status,contentType:'application/json',body:await r.text()});
    }
    return route.abort();
  });
  page=ctx.pages()[0]??await ctx.newPage();
  page.on('pageerror',e=>console.error('browser error:',e.message));
  await page.clock.install({time:new Date(time*1000)});
  await page.goto(ORIGIN+'/browser-session.html');
  await idle();
}
async function idle(){await page.waitForFunction(()=>document.body.getAttribute('aria-busy')==='false',{timeout:30000})}
async function click(selector){await page.locator(selector).click();await idle()}
const value=id=>page.locator('#'+id).textContent();
async function setup(name,peer,pin,url){
  await page.locator('#name').fill(name);await page.locator('#inviter').fill(peer);await page.locator('#pin').fill(pin);
  await page.locator('#invite').fill(url);await page.locator('#consent').check();await click('#start');
}
(async()=>{
  const data=await fixtures('setup');let t=data.now;await open(t);
  await page.screenshot({path:process.env.MUNINN_BROWSER_SETUP_SCREENSHOT||'/tmp/muninn-browser-setup-qa.png',fullPage:true});
  await setup('test-browser',data.peer,'0'.repeat(64),data.invite);
  assert.match(await value('feedback'),/지문/);
  assert.equal(await page.locator('#setup').isVisible(),true);
  await setup('test-browser',data.peer,data.pin,data.invite);
  assert.match(await value('phase'),/승인 대기/,await value('feedback'));
  const fingerprint=await value('fingerprint');assert.match(fingerprint,/^[a-f0-9]{64}$/);
  assert.equal(await value('peerPin'),data.pin);
  await fixtures('approve',{fingerprint});await click('#resume');
  for(let i=0;i<5;i++){await fixtures('progress');await click('#resume');if((await value('phase')).includes('왕복 확인'))break}
  assert.match(await value('phase'),/등록 및 암호화 왕복 확인/,await value('feedback'));
  assert.match(await value('roundtrip'),/PING [a-f0-9]{32} \/ PONG [a-f0-9]{32}/);
  assert.notEqual(await value('renewed'),'없음');const firstExpiry=await value('expiry');
  await page.screenshot({path:process.env.MUNINN_BROWSER_ACTIVE_SCREENSHOT||'/tmp/muninn-browser-active-qa.png',fullPage:true});
  console.log('approved and verified encrypted roundtrip, initial renewal');
  const stored=await page.evaluate(async()=>{
    const db=await new Promise((resolve,reject)=>{const q=indexedDB.open('muninn-browser-session-v1');q.onsuccess=()=>resolve(q.result);q.onerror=reject});
    const r=await new Promise(resolve=>{const q=db.transaction('device').objectStore('device').get('session');q.onsuccess=()=>resolve(q.result)});
    let exported=false;try{await crypto.subtle.exportKey('jwk',r.signer);exported=true}catch{}
    db.close();return {signer:r.signer.extractable,wrap:r.wrap.extractable,auth:r.authKey.extractable,exported,keys:Object.keys(r),local:Object.entries(localStorage)};
  });
  assert.equal(stored.signer,false);assert.equal(stored.wrap,false);assert.equal(stored.auth,false);assert.equal(stored.exported,false);
  assert.deepEqual(stored.keys.sort(),['authKey','cipher','iv','signer','version','wrap']);
  assert.deepEqual(stored.local,[['muninn-browser-session-ui','prepared']]);
  assert(!JSON.stringify(stored).includes(data.invite));
  const inbound=await fixtures('send',{peer:'test-browser.muninn.pew-pew.xyz',text:'Synthetic sponsor request <script>not HTML</script>'});
  await click('#resume');assert.match(await page.locator('#inbox').textContent(),/Synthetic sponsor request <script>not HTML<\/script>/);
  assert.equal(await page.locator('#inbox script').count(),0);
  assert.equal((await fixtures('status',{mid:inbound.accepted})).status,'acknowledged');
  await page.getByRole('button',{name:'원문에 답장',exact:true}).click();await idle();
  await page.locator('#message').fill('Synthetic exact reply');await page.locator('#compose button[type=submit]').click();await idle();
  const received=await fixtures('inbox');assert.equal(received.filter(m=>m.text==='Synthetic exact reply').length,1);assert.equal(received.find(m=>m.text==='Synthetic exact reply').reply_to,inbound.accepted);
  await click('#resume');assert.match(await page.locator('#outbox').textContent(),/수신 ACK 확인/);
  await page.locator('#auto').check();await idle();
  assert.match(await value('loop'),/자동 확인/);
  // Use the exact same real browser profile after a full browser shutdown.
  await ctx.close();await open(t);
  assert.equal(await value('fingerprint'),fingerprint);assert.equal(await value('expiry'),firstExpiry);
  assert.match(await page.locator('#inbox').textContent(),/Synthetic sponsor request/);
  assert.match(await value('loop'),/자동 확인/);
  console.log('same profile retained nonextractable keys and message history after browser restart');
  // Advance both fixture and browser clocks. Trigger the actual 5-minute timer.
  t=(await fixtures('advance',{seconds:43230})).now;await page.clock.setSystemTime(new Date(t*1000));
  await fixtures('drop-renew');
  t=(await fixtures('advance',{seconds:300})).now;await page.clock.fastForward(300000);await idle();
  await page.waitForFunction(()=>document.getElementById('failure').textContent.includes('갱신 실패 ·'),{timeout:30000});
  assert.match(await value('feedback'),/HTTP 503/);
  assert.equal(await value('expiry'),firstExpiry);console.log('actual periodic timer ran, lost renewal response detected');
  // Resume from the committed server side without creating a second renewal/key.
  await ctx.close();await open(t);
  assert.equal(await value('fingerprint'),fingerprint);assert.notEqual(await value('expiry'),firstExpiry);
  assert.equal(await value('failure'),'갱신 실패 기록 없음');console.log('same persisted next credential recovered committed renewal');
  // Offline check fails and successful retry must recover the current lease.
  await fixtures('fail',{enabled:true});await click('#resume');assert.match(await value('feedback'),/HTTP 503/);
  await fixtures('fail',{enabled:false});await click('#resume');assert.equal(await value('feedback'),'');
  const ceiling=await value('limit');assert.notEqual(ceiling,'없음');
  // At most 14 half-day steps; never renew beyond server's original 7-day cap.
  for(let i=0;i<14 && await value('expiry')!==ceiling;i++){
    t=(await fixtures('advance',{seconds:43230})).now;await page.clock.setSystemTime(new Date(t*1000));
    await click('#resume');assert.equal(await value('feedback'),'');assert.equal(await value('limit'),ceiling);
  }
  assert.equal(await value('expiry'),ceiling);
  assert.equal(await value('fingerprint'),fingerprint);
  console.log('verified renewal never extends beyond original seven-day cap');
  await page.setViewportSize({width:360,height:800});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);await page.screenshot({path:process.env.MUNINN_BROWSER_SCREENSHOT||'/tmp/muninn-browser-session-qa.png',fullPage:true});
  t=(await fixtures('advance',{seconds:86400})).now;await page.clock.setSystemTime(new Date(t*1000));
  await page.clock.fastForward(300000);await idle();
  assert.match(await value('phase'),/세션 만료/);assert.match(await value('loop'),/수동 확인/);
  await ctx.close();ctx=null;
})().catch(e=>{console.error(e);process.exitCode=1}).finally(async()=>{if(ctx)await ctx.close();fs.rmSync(profile,{recursive:true,force:true})});
