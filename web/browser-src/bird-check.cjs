// Real Chromium + real Node sponsor and Node/Python peer CLI against a disposable local relay only.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),{execFileSync,execFile}=require('node:child_process');
const {chromium}=require('playwright-core');
const FIXTURE=process.env.BIRD_TEST_FIXTURE, ORIGIN='https://muninn.pew-pew.xyz', ROOT=path.resolve(__dirname,'..');
assert.match(FIXTURE,/^http:\/\/127\.0\.0\.1:\d+$/);
const pin=process.env.BIRD_MUSE_PIN,peerPin=process.env.BIRD_PEER_PIN;assert.match(pin,/^[a-f0-9]{64}$/);assert.match(peerPin,/^[a-f0-9]{64}$/);
const muse='muse.muninn.pew-pew.xyz',peer='peer.muninn.pew-pew.xyz';
const command=(who,args)=>{
  if(who==='peer'&&process.env.BIRD_PYTHON_CONTAINER)
    return ['exec','-i','-e','MUNINN_HOME=/testhomes/peer',process.env.BIRD_PYTHON_CONTAINER,
      '/repo/.venv/bin/python','-B','/repo/web/browser-src/bird-python-preload.py',...args];
  return ['exec','-i','-e','HOME=/testhomes/'+who,process.env.BIRD_NODE_CONTAINER||'muninn-bird-test-node',
    'node','--import','/repo/web/browser-src/bird-test-preload.mjs','/repo/portable/device.mjs',args[0],who,...args.slice(1)];
};
const bird=(who,args,input)=>JSON.parse(execFileSync('docker',command(who,['bird',...args]),{input:input??'',encoding:'utf8'}));
// Real CLI subprocesses preserve encrypted device homes across invocations.
const birdAsync=(who,args,input)=>new Promise((resolve,reject)=>{
  const child=execFile('docker',command(who,['bird',...args]),{encoding:'utf8'},(error,stdout)=>{
    if(error)return reject(error);try{resolve(JSON.parse(stdout))}catch(e){reject(e)}
  });
  child.stdin.end(input??'');
});


const fixture=async(action,body)=>{const r=await fetch(FIXTURE+'/fixture/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});assert(r.ok,await r.clone().text());return r.json()};
(async()=>{
  await fixture('bind',{[muse]:pin,[peer]:peerPin});
  const c=bird('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]}));assert.equal(c.ttl,3600);
  const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',headless:true});
  const ctx=await browser.newContext({viewport:{width:390,height:844}});
  const files={'/browser-delegation.html':['browser-delegation.html','text/html'],'/browser-delegation.js':['browser-delegation.js','text/javascript'],'/browser-session.css':['browser-session.css','text/css'],'/public.css':['public.css','text/css']};
  let rpcCount=0,loseSend=false,loseAck=false,loseEnd=false,loseEndStatus=false,tamperProgress=false;
  const calls=[];
  const payload=data=>JSON.parse(Buffer.from(JSON.parse(data).proof.split('.')[1],'base64url'));

  await ctx.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!==ORIGIN)return route.abort();
    if(files[url.pathname]&&req.method()==='GET'){const [f,type]=files[url.pathname];return route.fulfill({status:200,contentType:type,body:fs.readFileSync(path.join(ROOT,f))})}
    if(url.pathname==='/v1/rpc'&&req.method()==='POST'){
      rpcCount++;const proof=payload(req.postData());calls.push(proof);
      const r=await fetch(FIXTURE+url.pathname,{method:'POST',headers:{'Content-Type':'application/json'},body:req.postData()});
      // A successful relay operation with a deliberately lost response.
      if(r.ok&&proof.path==='/delegation/end'&&loseEnd){loseEnd=false;loseEndStatus=true;await r.text();return route.abort()}
      if(r.ok&&proof.path==='/delegation/status'&&loseEndStatus){loseEndStatus=false;await r.text();return route.abort()}
      if(r.ok&&proof.path==='/delegation/send'&&loseSend){loseSend=false;await r.text();return route.abort()}
      if(r.ok&&proof.path==='/delegation/ack'&&loseAck){loseAck=false;await r.text();return route.abort()}
      if(r.ok&&proof.path==='/delegation/progress-v2'&&tamperProgress){
        tamperProgress=false;const result=await r.json(),parts=result.proof.split('.');
        const claims=JSON.parse(Buffer.from(parts[1],'base64url'));claims.nonce='f'.repeat(32);
        parts[1]=Buffer.from(JSON.stringify(claims)).toString('base64url');result.proof=parts.join('.');
        return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(result)});
      }
      return route.fulfill({status:r.status,contentType:'application/json',body:await r.text()});
    }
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
    console.log('PASS actual Chrome/Node'+(process.env.BIRD_PYTHON_CONTAINER?'/Python peer':'')+' E2E, independent pin denial, no approval/no scope bypass, PING/PONG, ACK, revoked, reload lost identity, ciphertext only, 390px');
    // The first session is revoked and its browser reloaded: a fresh key
    // must be independently approved/accepted before peer-held text is sent.
    const q1=await birdAsync('peer',['queue',c.id],'offline queued A');
    const q2=await birdAsync('peer',['queue',c.id],'offline queued B');
    assert.equal(q1.expires-q1.created,3600);assert.equal(q1.state,'queued');
    assert.equal((await birdAsync('peer',['queue-list',c.id])).messages.length,2);
    await assert.rejects(birdAsync('peer',['queue',c.id,'86401'],'invalid TTL'));
    const bch=await birdAsync('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]}));
    await page.locator('#challenge').fill(JSON.stringify(bch));await page.locator('#sponsorPin').fill(pin);await click('#claim');
    const bpin=await page.locator('#pin').textContent();assert.notEqual(bpin,subjectPin);
    await assert.rejects(birdAsync('peer',['queue-flush',bch.id,bpin,'FLUSH']));
    await birdAsync('muse',['approve',bch.id,bpin,'600','APPROVE']);
    await assert.rejects(birdAsync('peer',['queue-flush',bch.id,bpin,'FLUSH']));
    assert.equal((await birdAsync('peer',['bind',bch.id,pin,bpin,'ACCEPT'],JSON.stringify(bch))).accepted,true);
    await assert.rejects(birdAsync('peer',['queue-flush',bch.id,'0'.repeat(64),'FLUSH']));
    const flush=await birdAsync('peer',['queue-flush',bch.id,bpin,'FLUSH']);
    assert.equal(flush.messages.length,2);assert(flush.messages.every(x=>x.state==='awaiting_ack'));
    const flush2=await birdAsync('peer',['queue-flush',bch.id,bpin,'FLUSH']);
    assert.deepEqual(flush2.messages.map(x=>x.mid),flush.messages.map(x=>x.mid));
    assert.equal((await fixture('check',{text:'offline queued A',sid:bch.sid})).ciphertexts,2);
    assert.equal((await fixture('check',{text:'offline queued A',sid:bch.sid})).plaintext,false);
    await click('#refresh');await click('#inbox');
    assert.match(await page.locator('#received').textContent(),/offline queued A/);
    assert.match(await page.locator('#received').textContent(),/offline queued B/);
    assert.equal(await page.locator('#received input[type=checkbox]').count(),2);
    await page.locator('#received input[type=checkbox]').first().check();await click('#batchAck');
    const partial=await birdAsync('peer',['queue-flush',bch.id,bpin,'FLUSH']);
    assert.equal(partial.messages.filter(x=>x.state==='acknowledged').length,1);
    assert.equal((await birdAsync('peer',['queue-list',bch.id])).messages.length,1);
    // Leave the other sent-but-unacked item deliberately ambiguous.
    const uncertain=(await birdAsync('peer',['queue-list',bch.id])).messages[0];
    assert.equal(uncertain.state,'awaiting_ack');
    await page.locator('summary').click();await page.locator('#batchText').fill('batch outbound one\nbatch outbound two');
    loseSend=true;await click('#batchSend');assert(await page.locator('#batchRetry').isVisible());
    await click('#batchRetry');const bmsgs=(await birdAsync('peer',['inbox',bch.id])).messages;
    assert.equal(bmsgs.length,2);assert.deepEqual(bmsgs.map(x=>x.text).sort(),['batch outbound one','batch outbound two']);
    for(const m of bmsgs)await birdAsync('peer',['ack',bch.id,bch.address,m.mid]);
    await click('#batchReceipt');assert.equal((await page.locator('#batchOut').textContent()).split('수신 ACK 확인').length-1,2);
    await page.screenshot({path:process.env.BIRD_BATCH_SHOT||'/tmp/bird-batch.png',fullPage:true});
    page.once('dialog',d=>d.accept());await click('#end');
    assert.equal((await fixture('check',{text:'offline queued A',sid:bch.sid})).ciphertexts,0);
    await page.reload();assert(await page.locator('#setup').isVisible());
    const fresh=await birdAsync('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]}));
    await page.locator('#challenge').fill(JSON.stringify(fresh));await page.locator('#sponsorPin').fill(pin);await click('#claim');
    const fpin=await page.locator('#pin').textContent();assert.notEqual(fpin,bpin);
    await birdAsync('muse',['approve',fresh.id,fpin,'600','APPROVE']);
    await birdAsync('peer',['bind',fresh.id,pin,fpin,'ACCEPT'],JSON.stringify(fresh));
    const held=await birdAsync('peer',['queue-flush',fresh.id,fpin,'FLUSH']);
    assert.equal(held.messages[0].state,'previous_session_unconfirmed');
    assert.equal((await fixture('check',{text:'offline queued A',sid:fresh.sid})).ciphertexts,0);
    const retried=await birdAsync('peer',['queue-retry',fresh.id,uncertain.queue_id,fpin,'RETRY_UNCONFIRMED']);
    assert.equal(retried.messages[0].queue_id,uncertain.queue_id);assert.notEqual(retried.messages[0].mid,uncertain.mid);
    await click('#refresh');await click('#inbox');assert.equal(await page.locator('#received li').count(),1);
    await page.locator('#received input[type=checkbox]').first().check();await click('#batchAck');
    assert.equal((await birdAsync('peer',['queue-flush',fresh.id,fpin,'FLUSH'])).messages[0].state,'acknowledged');
    assert.equal((await birdAsync('peer',['queue-list',fresh.id])).messages.length,0);
    page.once('dialog',d=>d.accept());await click('#end');
    assert.equal((await fixture('check',{text:'offline queued A',sid:fresh.sid})).ciphertexts,0);
    await page.reload();assert(await page.locator('#setup').isVisible());
    console.log('PASS Bird ephemeral new-key batch, peer queue TTL bounds, explicit fresh bind/pin, exact retry, selective ACK, unconfirmed previous session held, explicit retry, batch send/ACK, close ciphertext zero');
    // Auto mode is explicit, single chosen peer, with sponsor and peer
    // actions performed independently through the real Node CLI fixture.
    const auto=(await birdAsync('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]})));
    const autoSetup=async(c,target=peer)=>{
      await page.locator('#challenge').fill(JSON.stringify(c));
      await page.locator('#sponsorPin').fill(pin);
      await page.locator('#autoRoundtrip').check();
      await page.locator('#probePeer').fill(target);
    };
    await autoSetup(auto,'other.muninn.pew-pew.xyz');
    const rpcBeforeWrong=rpcCount;
    await click('#claim');
    assert.equal(rpcCount,rpcBeforeWrong);assert(await page.locator('#setup').isVisible());
    await page.locator('#probePeer').fill(peer);await click('#claim');
    assert(await page.locator('#probe').isVisible());assert(!await page.locator('#messages').isVisible());
    const aPin=await page.locator('#pin').textContent();assert.match(aPin,/^[a-f0-9]{64}$/);
    const afterClaim=()=>calls.filter(x=>x.iss===auto.address&&x.path==='/delegation/send');
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('뮤즈 명시 승인 대기'));
    await page.screenshot({path:process.env.BIRD_AUTO_PENDING_SHOT||'/tmp/bird-auto-pending.png',fullPage:true});
    assert.equal(afterClaim().length,0);
    const aPending=(await birdAsync('muse',['pending',auto.id]));assert.equal(aPending.claims.subject_fp,aPin);
    assert.equal((await birdAsync('muse',['approve',auto.id,aPin,'600','APPROVE'])).fingerprint,aPin);
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('상대 명시 수락 대기'),{},{timeout:20000});
    assert.equal(afterClaim().length,0);
    await page.screenshot({path:process.env.BIRD_AUTO_APPROVED_SHOT||'/tmp/bird-auto-approved.png',fullPage:true});
    loseSend=true;
    assert.equal((await birdAsync('peer',['bind',auto.id,pin,aPin,'ACCEPT'],JSON.stringify(auto))).accepted,true);
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('PING 접수'),{},{timeout:40000});
    const ap=(await birdAsync('peer',['inbox',auto.id])).messages;assert.equal(ap.length,1);
    const ping=ap[0],nonce=await page.locator('#probeNonce').textContent();
    assert.equal(ping.text,'MUNINN-BIRD-TEST PING '+nonce);
    const sendCalls=afterClaim();assert.equal(sendCalls.length,2);
    assert.deepEqual(sendCalls[0].data,sendCalls[1].data);assert.notEqual(sendCalls[0].jti,sendCalls[1].jti);
    assert.equal(await page.locator('#probePing').textContent(),ping.mid);
    const wrong=(await birdAsync('peer',['send',auto.id,auto.address,ping.mid],'MUNINN-BIRD-TEST PONG '+('0'.repeat(32))));
    const unrelated=(await birdAsync('peer',['send',auto.id,auto.address],'independent unread message'));
    const wrongParent=(await birdAsync('peer',['send',auto.id,auto.address,'f'.repeat(32)],'MUNINN-BIRD-TEST PONG '+nonce));
    const valid=(await birdAsync('peer',['send',auto.id,auto.address,ping.mid],'MUNINN-BIRD-TEST PONG '+nonce));
    // PONG before PING ACK must remain unread.
    assert.equal((await birdAsync('peer',['receipt',auto.id,auto.address,valid.mid])).status,'sent');
    loseAck=true;
    assert.equal((await birdAsync('peer',['ack',auto.id,auto.address,ping.mid])).acked,ping.mid);
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('왕복 완료'),{},{timeout:40000});
    assert.equal(await page.locator('#probePong').textContent(),valid.mid);
    assert.equal((await birdAsync('peer',['receipt',auto.id,auto.address,valid.mid])).status,'acknowledged');
    for(const m of [wrong,unrelated,wrongParent])assert.equal((await birdAsync('peer',['receipt',auto.id,auto.address,m.mid])).status,'sent');
    const ackCalls=calls.filter(x=>x.iss===auto.address&&x.path==='/delegation/ack');
    assert.equal(ackCalls.length,2);assert.deepEqual(ackCalls[0].data,ackCalls[1].data);assert.equal(ackCalls[0].data.mid,valid.mid);
    assert.deepEqual(await page.evaluate(async()=>({local:localStorage.length,session:sessionStorage.length,databases:(await indexedDB.databases()).length})),{local:0,session:0,databases:0});
    await page.screenshot({path:process.env.BIRD_AUTO_COMPLETE_SHOT||'/tmp/bird-auto-complete.png',fullPage:true});
    assert.equal((await fixture('check',{text:'MUNINN-BIRD-TEST PING '+nonce})).plaintext,false);
    assert.equal((await fixture('check',{text:'MUNINN-BIRD-TEST PONG '+nonce})).plaintext,false);
    assert(await page.locator('#end').isVisible());assert(await page.locator('#end').isEnabled());
    const beforeEnd=await fixture('check',{text:'MUNINN-BIRD-TEST PING '+nonce,sid:auto.sid});
    assert.equal(beforeEnd.ciphertexts,5);
    page.once('dialog',d=>d.dismiss());await click('#end');
    assert.equal(calls.filter(x=>x.iss===auto.address&&x.path==='/delegation/end').length,0);
    loseEnd=true;page.once('dialog',d=>d.accept());await click('#end');
    assert.match(await page.locator('#endDetail').textContent(),/종료 미확인/);
    assert(await page.locator('#end').isEnabled());
    page.once('dialog',d=>d.accept());await click('#end');
    assert.match(await page.locator('#state').textContent(),/종료됨/);
    assert(!await page.locator('#end').isVisible());assert(!await page.locator('#messages').isVisible());
    assert.equal(calls.filter(x=>x.iss===auto.address&&x.path==='/delegation/end').length,1);
    assert.equal((await fixture('check',{text:'MUNINN-BIRD-TEST PING '+nonce,sid:auto.sid})).ciphertexts,0);
    await assert.rejects(birdAsync('peer',['inbox',auto.id]));
    await assert.rejects(birdAsync('peer',['send',auto.id,auto.address],'must fail after end'));
    await page.screenshot({path:process.env.BIRD_AUTO_END_SHOT||'/tmp/bird-auto-end.png',fullPage:true});
    await page.reload();assert(await page.locator('#setup').isVisible());
    const cancel=(await birdAsync('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]})));
    await autoSetup(cancel);await click('#claim');
    const cancelPin=await page.locator('#pin').textContent();
    await page.locator('#probeCancel').click();
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('시험 중지'));
    assert.equal((await birdAsync('muse',['approve',cancel.id,cancelPin,'600','APPROVE'])).fingerprint,cancelPin);
    assert.equal((await birdAsync('peer',['bind',cancel.id,pin,cancelPin,'ACCEPT'],JSON.stringify(cancel))).accepted,true);
    assert.equal((await birdAsync('peer',['inbox',cancel.id])).messages.length,0);
    assert.equal(calls.filter(x=>x.iss===cancel.address&&x.path==='/delegation/send').length,0);
    assert.equal((await birdAsync('muse',['revoke',cancel.id,cancelPin,'REVOKE'])).revoked,true);
    await page.reload();assert(await page.locator('#setup').isVisible());
    // A syntactically valid but modified signed lifecycle proof must stop,
    // never cause an optimistic PING. Browser route only modifies test data.
    const tamper=(await birdAsync('muse',['challenge'],JSON.stringify({peers:[{address:peer,pin:peerPin}]})));
    tamperProgress=true;await autoSetup(tamper);await click('#claim');
    const tamperPin=await page.locator('#pin').textContent();
    await page.waitForFunction(()=>document.getElementById('probeState').textContent.includes('검증 또는 연결 실패'));
    assert.equal(calls.filter(x=>x.iss===tamper.address&&x.path==='/delegation/send').length,0);
    assert.equal((await birdAsync('muse',['revoke',tamper.id,tamperPin,'REVOKE'])).revoked,true);
    console.log('PASS actual Chrome/Node'+(process.env.BIRD_PYTHON_CONTAINER?'/Python peer':'')+' E2E, explicit peer, signed pending/approved/accept gate, automatic exact PING/PONG ACK, same-envelope lost send/ACK retries, unrelated unread, explicit end confirm/cancel, lost end/status response reconciliation, 0 ciphertexts, post-end denied, cancel, tamper denial, no persistence, 390px');

  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
