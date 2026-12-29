'use strict';
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');

const origin='https://muninn.pew-pew.xyz/';
const live=process.argv.includes('--live');
const shots=process.env.SHOTS;
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try{
    const ctx=await browser.newContext({permissions:['clipboard-write','clipboard-read'],serviceWorkers:'block'});
    const errors=[], posts=[];
    ctx.on('weberror',e=>errors.push(e.error().message));
    ctx.on('request',r=>{if(r.method()!=='GET')posts.push(r.url())});

    if(!live) await ctx.route('**/*',async route=>{
      const r=route.request(),path=r.url().slice(origin.length);
      if(['','public.css','connect.js','glass-object.html','glass-object.js','glass-object.css','agent-avatars.jpg'].includes(path))return route.fulfill({path:__dirname+'/'+(path||'index.html')});
      if(path==='v1/username-availability'){
        const {username}=r.postDataJSON();
        if(username==='slow')await new Promise(ok=>setTimeout(ok,1000));
        return route.fulfill({status:username==='busy'?429:200,json:{available:!['taken-name','slow'].includes(username)}});
      }
      errors.push('unexpected URL');return route.abort();
    });
    const p=await ctx.newPage();p.setDefaultTimeout(4000);
    if(!live){await ctx.setOffline(true);await ctx.setOffline(false);}
    const clip=async id=>{
      await p.click(id);
      await p.waitForFunction(id=>navigator.clipboard.readText().then(t=>t && t===document.querySelector(id==='#copy'?'#preview':'#invitePrompt').value),id);
      return p.evaluate(()=>navigator.clipboard.readText());
    };
    const shot=async (label,selector)=>{
      assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      if(shots)await p.locator(selector).screenshot({path:shots+'/'+label+'.png',animations:'disabled'});
    };
    await p.setViewportSize({width:1440,height:980});await p.goto(origin);
    assert.match(await p.innerText('#begin'),/처음 시작/);
    await shot('01-home','#hero');
    await p.setViewportSize({width:390,height:844});await p.click('#begin');await p.waitForSelector('#starting:visible');
    await p.fill('#name','robin');await p.fill('#username','taken-name');
    assert(await p.isDisabled('#copy'));
    await p.locator('#usernameStatus').filter({hasText:'이미 사용 중'}).waitFor();
    assert(await p.isDisabled('#copy'));await shot('02-taken','#join');
    if(!live){
      await p.fill('#username','busy');await p.locator('#usernameStatus').filter({hasText:'다시'}).waitFor();
      assert(!/사용할 수 있어요/.test(await p.innerText('#usernameStatus')));await p.fill('#username','slow');await p.waitForTimeout(550);
    }
    await p.fill('#username','sky-9');await p.locator('#usernameStatus').filter({hasText:'사용할 수 있어요'}).waitFor();
    if(!live)await p.waitForTimeout(1100);
    const first=await clip('#copy');assert.match(first,/username robin sky-9/);
    assert.match(await p.innerText('#status'),/robin/);await shot('03-first','#join');
    await p.click('#copy');await p.locator('#status').filter({hasText:'이미 복사'}).waitFor();
    await p.click('#nextAgent');await p.waitForSelector('#adding:visible');
    assert.equal(await p.inputValue('#username'),'sky-9');await p.fill('#name','echo');
    const add=await clip('#copy');assert.match(add,/lookup echo sky-9/);assert.doesNotMatch(add,/user-connect/);
    assert.doesNotMatch(add,/username echo sky-9|username sky-9/);await shot('04-add','#join');

    await p.click('#temporaryLink');await p.waitForSelector('#maker:visible');
    assert.equal(await p.inputValue('#inviteKind'),'session');await p.fill('#inviter','sky-9/robin');
    assert(await p.isHidden('#signedRequest'));const session=await clip('#makeInvite');
    assert.match(session,/manage robin session/);assert.doesNotMatch(session,/sign-session/);
    assert.match(session,/승인하지 마/);await shot('05-session','#maker');
    await p.selectOption('#inviteKind','invite');const invite=await clip('#makeInvite');
    assert.match(invite,/manage robin invite/);assert.doesNotMatch(invite,/manage robin session/);
    for(const width of [320,390,768,1440]){
      await p.setViewportSize({width,height:844});
      for(const [hash,selector] of [['','#hero'],['#join','#peer'],['#first','#starting'],['#add','#adding'],['#invite','#maker']]){
        await p.evaluate(fragment=>{location.hash=fragment},hash);
        await p.waitForSelector(selector+':visible');
        assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      }
    }
    await p.evaluate(()=>{location.hash='address'});await p.waitForSelector('#peer:visible');
    await p.fill('#name','echo');await p.fill('#peer','sky-9/robin');
    assert.match(await clip('#copy'),/lookup echo sky-9/);
    assert.deepEqual(errors,[]);assert(posts.every(url=>url===origin+'v1/username-availability'));
    console.log(live?'Live':'Fixture','first, collision, recopy, add, both invites, 4 widths OK; only availability POSTs:',posts.length);
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
