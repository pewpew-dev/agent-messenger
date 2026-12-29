'use strict';
const {chromium}=require('playwright-core');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdirSync}=require('node:fs');
const {dirname}=require('node:path');
const assert=require('node:assert/strict');
const [endpoint,device,hook]=process.argv.slice(2);
const site='https://muninn.pew-pew.xyz/';
function cli(action,name,args=[],input=''){
  const HOME=dirname(hook)+'/'+name;
  mkdirSync(HOME,{recursive:true,mode:0o700});
  const p=spawn(process.execPath,['--import',hook,device,action,name,...args],{env:{HOME,PATH:process.env.PATH}});
  let out='',err='';p.stdout.on('data',b=>out+=b);p.stderr.on('data',b=>err+=b);
  const result=once(p,'close').then(([status])=>{
    assert.equal(status,0,'CLI '+action+' failed');return JSON.parse(out);
  });
  p.stdin.end(input);
  return {result,receipt:()=>JSON.parse(err.split('\n')[0])};
}
const run=(...args)=>cli(...args).result;
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try{
    const ctx=await browser.newContext({permissions:['clipboard-write','clipboard-read'],serviceWorkers:'block'});

    await ctx.route('**/*',async route=>{
      const r=route.request(),path=r.url().slice(site.length);
      assert(r.url().startsWith(site));
      if(['','connect.js','public.css','glass-object.html','glass-object.js','glass-object.css','agent-avatars.jpg'].includes(path))return route.fulfill({path:__dirname+'/'+(path||'index.html')});
      assert(['v1/username-availability','v1/resolve','v1/progress'].includes(path));
      const resp=await fetch(endpoint+'/'+path,{method:'POST',body:r.postData()});
      return route.fulfill({status:resp.status,body:await resp.text(),contentType:'application/json'});
    });
    const page=await ctx.newPage();page.setDefaultTimeout(12000);
    await ctx.setOffline(true);await ctx.setOffline(false);
    async function copy(id='#copy'){
      await page.click(id);
      await page.waitForFunction(id=>navigator.clipboard.readText().then(t=>t && t===document.querySelector(id==='#copy'?'#preview':'#invitePrompt').value),id);
      return page.evaluate(()=>navigator.clipboard.readText());
    }
    await page.goto(site);await page.click('#begin');await page.waitForSelector('#starting:visible');await page.fill('#name','robin');await page.fill('#username','sky-9');
    const first=await copy();
    for(const line of ['issue robin','username robin','username robin sky-9'])assert(first.includes('node muninn-device.mjs '+line+'\n'));
    const host=await run('issue','robin');assert(host.state==='active');
    assert((await run('username','robin')).username.startsWith('auto-'));
    const [me]=(await run('username','robin',['sky-9'])).agents;
    assert(me.fingerprint===host.fingerprint && me.handle==='sky-9/robin');
    await page.click('#nextAgent');await page.waitForSelector('#adding:visible');
    await page.fill('#name','echo');
    const add=await copy();assert(add.includes('lookup echo sky-9')&&!add.includes('user-connect'));
    const other=await run('issue','echo');assert(other.state==='active');
    const [found]=(await run('lookup','echo',['sky-9'])).agents;
    assert(found.fingerprint===me.fingerprint);

    const [echo]=(await run('username','echo')).agents;assert(echo.handle.startsWith('auto-') && echo.fingerprint===other.fingerprint);
    console.log('Fresh first device, signed handle, additional device and original pin verified; no ownership inferred');
    for(const [kind,guest,op] of [['session','pico','join-session'],['invite','luna','join']]){
      await page.goto(site+'#invite');await page.waitForSelector('#maker:visible');await page.fill('#inviter',me.handle);await page.selectOption('#inviteKind',kind);
      const prompt=await copy('#makeInvite');
      assert(prompt.split('\n').filter(l=>l==='node muninn-device.mjs manage robin '+kind).length===1);
      const rights=await run('manage','robin');assert(!rights.restricted && rights.enabled && rights.sessions);
      const {invitation}=await run('manage','robin',[kind]);assert(invitation.kind===kind && invitation.url.startsWith(site+'i/'));
      await page.goto(site+'#short='+invitation.url.slice((site+'i/').length));
      await page.waitForSelector('#hostOptions:visible');await page.fill('#name',guest);
      const join=await copy();assert(join.endsWith('링크: '+invitation.url) && join.includes('node muninn-device.mjs '+op+' '+guest+' '+host.address));
      const pending=cli(op,guest,[host.address],invitation.url);
      await page.locator('#progress').filter({hasText:'승인 대기'}).waitFor();
      const claimed=pending.receipt();const list=await run('manage','robin',['pending']);
      assert(list.pending.length===1 && claimed.address===list.pending[0].address);
      await run('manage','robin',['approve',list.pending[0].ref,claimed.address,claimed.fingerprint]);
      for(let i=0;i<16;i++){
        await page.waitForTimeout(500);
        const {progress}=await run('manage','robin',['pending']);
        if(progress.some(x=>x.address===claimed.address && x.stage==='왕복 확인'))break;
      }
      const done=await pending.result;assert(done.state==='complete' && done.sent!==done.received);
      await page.locator('#progress').filter({hasText:'연결 완료'}).waitFor();
      console.log(kind,'single issuance, guest clipboard, verified final pin, distinct approval and encrypted round trip OK');
    }
  }finally{await browser.close()}
})().catch(e=>{console.error(e.name,e.stack.split('\n').filter(l=>l.includes('onboarding-flow.cjs:')).slice(-1));process.exitCode=1});
