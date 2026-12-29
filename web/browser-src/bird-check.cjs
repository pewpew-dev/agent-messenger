// Real Chromium + real Node CLI against a local disposable Python relay only.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),{execFileSync}=require('node:child_process');
const {chromium}=require('playwright-core');
const FIXTURE=process.env.BIRD_TEST_FIXTURE, ORIGIN='https://muninn.pew-pew.xyz', ROOT=path.resolve(__dirname,'..');
assert.match(FIXTURE,/^http:\/\/127\.0\.0\.1:\d+$/);
const pin=process.env.BIRD_MUSE_PIN,peerPin=process.env.BIRD_PEER_PIN;assert.match(pin,/^[a-f0-9]{64}$/);assert.match(peerPin,/^[a-f0-9]{64}$/);
const muse='muse.muninn.pew-pew.xyz',peer='peer.muninn.pew-pew.xyz';
const cli=(who,args,input)=>JSON.parse(execFileSync('docker',['exec','-i','-e','HOME=/testhomes/'+who,'muninn-bird-test-node','node','--import','/repo/web/browser-src/bird-test-preload.mjs','/repo/portable/device.mjs',...args],{input:input??'',encoding:'utf8'}));
const bird=(who,args,input)=>cli(who,['bird',who,...args],input);
const fixture=async(action,body)=>{const r=await fetch(FIXTURE+'/fixture/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});assert(r.ok,await r.clone().text());return r.json()};
(async()=>{
  await fixture('bind',{[muse]:pin,[peer]:peerPin});
  const c=bird('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]}));assert.equal(c.ttl,3600);
  const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',headless:true});
  const ctx=await browser.newContext({viewport:{width:390,height:844}});
  const files={'/browser-delegation.html':['browser-delegation.html','text/html'],'/browser-delegation.js':['browser-delegation.js','text/javascript'],'/browser-session.css':['browser-session.css','text/css'],'/public.css':['public.css','text/css']};
  let rpcCount=0;
  await ctx.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!==ORIGIN)return route.abort();
    if(files[url.pathname]&&req.method()==='GET'){const [f,type]=files[url.pathname];return route.fulfill({status:200,contentType:type,body:fs.readFileSync(path.join(ROOT,f))})}
    if(url.pathname==='/v1/rpc'&&req.method()==='POST'){rpcCount++;const r=await fetch(FIXTURE+url.pathname,{method:'POST',headers:{'Content-Type':'application/json'},body:req.postData()});return route.fulfill({status:r.status,contentType:'application/json',body:await r.text()})}
    return route.abort();
  });
  try{
    const page=await ctx.newPage();page.on('pageerror',e=>console.error('pageerror',e.message));
    await page.goto(ORIGIN+'/browser-delegation.html');
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    await page.screenshot({path:process.env.BIRD_SETUP_SHOT||'/tmp/bird-setup.png',fullPage:true});
    const click=async sel=>{await page.locator(sel).click();await page.waitForFunction(()=>!document.body.hasAttribute('aria-busy'))};
    await page.locator('#challenge').fill(JSON.stringify(c));await page.locator('#sponsorPin').fill('0'.repeat(64));await click('#claim');
    assert.equal(rpcCount,0);assert.equal(await page.locator('#setup').isVisible(),true);
    await page.locator('#sponsorPin').fill(pin);await click('#claim');
    assert.equal(await page.locator('#device').isVisible(),true,await page.locator('#feedback').textContent());
    const subjectPin=await page.locator('#pin').textContent();assert.match(subjectPin,/^[a-f0-9]{64}$/);
    await click('#refresh');assert.equal(await page.locator('#messages').isVisible(),false);
    const pending=bird('muse',['pending',c.id]);assert.equal(pending.claims.subject_fp,subjectPin);
    const approval=bird('muse',['approve',c.id,subjectPin,'600','APPROVE']);assert.equal(approval.fingerprint,subjectPin);
    assert.equal(bird('peer',['bind',c.id,pin,subjectPin,'ACCEPT'],JSON.stringify(c)).accepted,true);
    await click('#refresh');assert.equal(await page.locator('#messages').isVisible(),true,await page.locator('#feedback').textContent());
    await page.locator('#text').fill('Browser-PING-fixture');await click('#compose button');
    const fromBird=bird('peer',['inbox',c.id]);assert.equal(fromBird.messages.length,1);assert.equal(fromBird.messages[0].text,'Browser-PING-fixture');
    const mid=fromBird.messages[0].mid;
    assert.equal(bird('peer',['ack',c.id,c.address,mid]).acked,mid);
    const outbound=bird('peer',['send',c.id,c.address,mid],'Node-PONG-fixture');assert.equal(outbound.state,'sent');
    await click('#inbox');assert.match(await page.locator('#received').textContent(),/Node-PONG-fixture/);
    await click('#received button:last-child');assert.equal(bird('peer',['receipt',c.id,c.address,outbound.mid]).status,'acknowledged');
    assert.equal((await fixture('check',{text:'Browser-PING-fixture'})).plaintext,false);
    assert.equal((await fixture('check',{text:'Node-PONG-fixture'})).plaintext,false);
    await page.screenshot({path:process.env.BIRD_ACTIVE_SHOT||'/tmp/bird-active.png',fullPage:true});
    const storage=await page.evaluate(async()=>({local:localStorage.length,session:sessionStorage.length,databases:(await indexedDB.databases()).length}));
    assert.deepEqual(storage,{local:0,session:0,databases:0});
    assert.equal(bird('muse',['revoke',c.id,subjectPin,'REVOKE']).revoked,true);
    await click('#refresh');assert.match(await page.locator('#state').textContent(),/폐기/);assert.equal(await page.locator('#messages').isVisible(),false);
    await page.reload();assert.equal(await page.locator('#setup').isVisible(),true);assert.equal(await page.locator('#device').isVisible(),false);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    console.log('PASS actual Chrome/Node E2E, independent pin denial, no approval/no scope bypass, PING/PONG, ACK, revoked, reload lost identity, ciphertext only, 390px');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
