// The real browser UI, zero real device/relay accounts. Only local assets and
// explicit fixture replies are allowed: no actual registration or approval.
'use strict';
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const path = require('node:path');
const publicOrigin = 'https://muninn.pew-pew.xyz';
const localOrigin = 'http://127.0.0.1:8011';
const own = new Set(['index.html','public.css','connect.js','glass-object.html','glass-object.css','glass-object.js','agent-avatars.jpg','owner.html','connect.css','owner.js']);
const addr='atlas.muninn.pew-pew.xyz', peer='echo.muninn.pew-pew.xyz', fingerprint='a'.repeat(64);
const fixture=(stage='pending')=>({address:addr,items:[{address:peer,fingerprint,id:'synthetic-1',stage,kind:'session'}],settings:{enabled:true,mode:'requests',limit:10},contacts:[],session_invites:true,quota:{username:'synthetic',invites:{remaining:4,limit:5},agents:{used:1,limit:10,remaining:9}}});
(async()=>{
 const browser=await chromium.launch({channel:'chrome'});
 try {
 for(const width of [320,390,768,1440]){
  const context=await browser.newContext({viewport:{width,height:900},reducedMotion:'reduce',forcedColors:width===320?'active':'none',serviceWorkers:'block'});
  const errors=[], network=[], actions=[];
  context.on('weberror',error=>errors.push(error.error().message));
  await context.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());
   if(![publicOrigin,localOrigin].includes(url.origin)){network.push('external');return route.abort()}
   const name=url.pathname==='/'?'index.html':url.pathname.slice(1);
   if(req.method()==='GET'&&own.has(name)){
    if(url.origin===localOrigin && !['owner.html','connect.css','owner.js'].includes(name)){network.push('console loaded public asset');return route.abort()}
    return route.fulfill({path:path.join(__dirname,name)})
   }
   if(url.origin===publicOrigin&&url.pathname==='/v1/resolve'&&req.method()==='POST'){
    actions.push('resolve');assert.deepEqual(req.postDataJSON(),{code:'a'.repeat(32)});return route.fulfill({json:{stage:'pending'}})
   }
   if(url.origin===publicOrigin&&url.pathname==='/v1/username-availability'&&req.method()==='POST'){
    actions.push('availability');return route.fulfill({json:{available:true}})
   }
   if(url.origin===localOrigin&&url.pathname==='/console'&&req.method()==='POST'){
    const {action,target}=req.postDataJSON();actions.push(action);
    if(action==='state')return route.fulfill({json:fixture()})
    if(action==='approve'){assert.deepEqual(target,{address:peer,fingerprint,id:'synthetic-1'});return route.fulfill({json:fixture('complete')})}
   }
   network.push('unexpected '+url.pathname+' '+req.method());return route.abort()
  });
  const p=await context.newPage();
  await p.goto(publicOrigin+'/');
  assert(await p.locator('#begin').isVisible());assert(await p.locator('#openInvite').isVisible());
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  assert.equal(await p.locator('.agent-gallery').count(),0,'redundant roster gallery intentionally removed');
  assert.equal(await p.locator('.hero-conversation .agent-avatar').count(),2);
  assert.equal(await p.locator('#demoMesh .mesh-node').count(),4);
  const frame=p.locator('#glassObject iframe');
  if(width===320){assert.equal(await frame.count(),0);assert(await p.locator('.object-fallback').isVisible())}
  else {assert.equal(await frame.getAttribute('sandbox'),'allow-scripts');
    await p.frameLocator('#glassObject iframe').locator('[data-glass-host]').waitFor();
    assert(await frame.evaluate(f=>{try{return f.contentWindow.document===undefined}catch{return true}}),'frame must be opaque origin');}
  await p.locator('#openInviteLink').fill('https://wrong.example/i/'+'a'.repeat(32));
  await p.locator('#openInvite button').click();
  assert.match(await p.locator('#openInviteStatus').innerText(),/전체 초대 링크/);assert.equal(actions.length,0);
  await p.locator('#openInviteLink').fill(publicOrigin+'/i/'+'a'.repeat(32));
  await p.locator('#openInvite button').click();
  await p.locator('#progress').filter({hasText:'승인 대기'}).waitFor();
  assert.deepEqual(actions,['resolve']);assert.equal(await frame.count(),0);
  await p.goto(publicOrigin+'/#first');
  await p.locator('#username').fill('synthetic');
  await p.locator('#name').fill('robin');
  await p.locator('#usernameStatus').filter({hasText:'사용할 수 있어요'}).waitFor();
  assert(await p.locator('#copy').isEnabled());
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await p.locator('#username').focus();
  for(let i=0;i<6;i++){await p.keyboard.press('Tab');assert(await p.evaluate(()=>{const e=document.activeElement;if(!e || e===document.body)return true;const r=e.getBoundingClientRect();return r.bottom>0 && r.top<innerHeight;}),'focused field offscreen')}
  const before=actions.length;
  await p.goto(localOrigin+'/owner.html#'+'1'.repeat(64));
  await p.locator('#items article').waitFor();
  assert.match(await p.locator('#items').innerText(),/승인 대기/);
  const approve=p.locator('#items article button');
  await p.locator('#pin-synthetic-1').fill('b'.repeat(64));
  assert(await approve.isDisabled());assert.match(await p.locator('#items').innerText(),/일치하지 않습니다/);
  assert(!actions.slice(before).includes('approve'));
  await p.locator('#pin-synthetic-1').fill(fingerprint);assert(await approve.isEnabled());
  await approve.click();await p.locator('#items').filter({hasText:'왕복 확인'}).waitFor();
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  assert.equal((await p.locator('iframe').count()),0);assert.equal(network.length,0,network.join('; '));assert.deepEqual(errors,[]);
  console.log(width+'px: glass card sandbox or forced-colors fallback, first-screen entry, unsafe link rejected (no request), same-origin resolve only, registration copy, keyboard, pending/error/complete and fixture approval; zero external requests or console public assets');
  await context.close();
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
