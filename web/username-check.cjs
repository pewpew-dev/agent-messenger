// Browser only. Even with live assets, intercept all username queries locally.
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright-core');
const {writeFileSync} = require('node:fs');
const origin = 'https://muninn.pew-pew.xyz/';
const live = process.argv[2]==='--live';
const url = origin;
const shots=process.env.SHOTS;
async function intercept(context) {
  await context.route('**/*', route => {
    const req=route.request(), path=new URL(req.url()).pathname;
    if (req.url()===url+'v1/username-availability' && req.method()==='POST') {
      const taken=new URL(req.frame().url()).hash==='#username-retry/robin/sky-9' && req.postDataJSON().username==='sky-9';
      return route.fulfill({json:{available:!taken}});
    }
    assert.equal(req.method(),'GET');
    assert.equal(new URL(req.url()).origin,new URL(url).origin);
    assert.ok(['/', '/connect.js', '/public.css', '/glass-object.html', '/glass-object.js', '/glass-object.css', '/agent-avatars.jpg'].includes(path));
    return live ? route.continue() : route.fulfill({path:__dirname+(path==='/' ? '/index.html' : path)});
  });
}
async function main(){
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const plain=await browser.newPage({javaScriptEnabled:false,serviceWorkers:'block'});
    await intercept(plain);
    await plain.goto(url);
    for (const width of [390,1440]) {
      await plain.setViewportSize({width,height:844});
      const body=await plain.innerText('body');
      for (const text of ['내 사용자명','영문 소문자로 시작 · 1~32자 · 숫자와 중간 하이픈 가능 · auto- 시작 불가','한 번 정하면 바꿀 수 없어요.']) {
        assert.ok(body.includes(text),`missing without JavaScript at ${width}px: ${text}`);
      }
      const input=plain.getByLabel('내 사용자명',{exact:true});
      assert.ok(await input.isVisible());
      assert.equal(await input.getAttribute('placeholder'),'예: sky-9');
    }
    await plain.close();
    const ctx=await browser.newContext({permissions:['clipboard-read','clipboard-write'],serviceWorkers:'block'});
    const errors=[];
    const checks=[];
    ctx.on('request',r=>{if(r.method()==='POST') checks.push(r.postDataJSON().username)});
    ctx.on('weberror',e=>errors.push(e.error().name));
    await intercept(ctx);
    const p=await ctx.newPage();p.setDefaultTimeout(5000);
    await ctx.setOffline(true); await ctx.setOffline(false);
    const copy=async()=>{
      await p.click('#copy');await p.waitForSelector('#status[data-done]');
      const value=await p.evaluate(()=>navigator.clipboard.readText());
      assert.equal(value,await p.inputValue('#preview'));
      return value;
    };
    for (const width of [320,390,768,1440]) {
      await p.setViewportSize({width,height:844});await p.goto(url);
      const shot=async label=>{
        assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${label} ${width}`);
        if(shots)await p.screenshot({path:`${shots}/${label}-${width}.png`,fullPage:true});
      };
      assert.ok(await p.isVisible('#name') && await p.isVisible('#username'));
      assert.match(await p.innerText('#hero'),/처음 시작.*내 에이전트 추가/s);
      await shot('home');
      const before=checks.length;
      await p.click('#begin');await p.waitForURL('**/#first');
      // The URL changes before the hashchange handler renders the form and focuses it.
      await p.waitForSelector('#starting:visible');
      assert.equal(await p.evaluate(()=>document.activeElement.id),'name');
      await p.fill('#name','robin');
      await p.getByLabel('내 사용자명').fill('auto-invalid');
      assert.ok(await p.isDisabled('#copy'));assert.equal(await p.inputValue('#preview'),'');
      await p.fill('#username','sky-9');
      await p.locator('#usernameStatus').filter({hasText:'사용할 수 있어요'}).waitFor();
      assert.match(await p.innerText('#usernameStatus'),/sky-9\/robin/);
      await shot('registration');
      const prompt=await copy();
      assert.deepEqual(checks.slice(before),['sky-9']);
      const used=['robin'];
      for(const name of ['luna','pico']) {
        await p.click('#nextAgent');await p.waitForURL('**/#add');
        await p.waitForSelector('#adding:visible');
        assert.equal(await p.inputValue('#username'),'sky-9');
        assert.equal(await p.inputValue('#name'),'');
        assert.ok(await p.isHidden('#peer') && await p.isDisabled('#copy'));
        for(const previous of used) {
          await p.fill('#name',previous);
          assert.ok(await p.isDisabled('#copy'));
          assert.equal(await p.inputValue('#preview'),'');
          assert.match(await p.innerText('#error'),/다른 이름/);
        }
        await p.fill('#name',name);
        const addition=await copy();
        assert.ok(addition.includes(`lookup ${name} sky-9`) && addition.includes('net lookup sky-9'));
        assert.doesNotMatch(addition,/username \S+ sky-9|net username sky-9|username-retry|user-connect/);
        for(const previous of used)assert.ok(!addition.includes(previous));
        assert.ok((await p.innerText('#nextSteps')).includes(`sky-9/${name}`));
        await shot('add-'+name);
        used.push(name);
      }
      await p.goto(url);await p.click('#addAgent');await p.waitForSelector('#adding:visible');
      assert.equal(await p.inputValue('#username'),'');
      await p.fill('#username','sky-9');await p.fill('#name','finch');
      await p.waitForTimeout(500); // Beyond the availability debounce.
      assert.match(await copy(),/lookup finch sky-9/);
      assert.deepEqual(checks.slice(before),['sky-9']);
      assert.ok(prompt.includes('node muninn-device.mjs username robin sky-9') && prompt.includes('muninn net username sky-9'));
      const retry=prompt.split('\n').find(s=>s.startsWith(origin+'#username-retry/'));
      assert.equal(retry,origin+'#username-retry/robin/sky-9');
      await p.goto(url+new URL(retry).hash);await p.waitForSelector('#name[readonly]');
      assert.equal(await p.inputValue('#name'),'robin');assert.ok(await p.isHidden('#peer'));
      assert.match(await p.innerText('#usernameStatus'),/이미 사용 중/);
      if(shots && width===390)await p.screenshot({path:shots+'/retry.png'});
      await p.fill('#username','sky-9');
      await p.locator('#usernameStatus').filter({hasText:'이미 사용 중인 사용자명'}).waitFor();
      assert.ok(await p.isDisabled('#copy'));assert.equal(await p.inputValue('#preview'),'');
      await p.fill('#username','sky-10');const corrected=await copy();
      assert.match(corrected,/username robin sky-10/);assert.doesNotMatch(corrected,/ issue |sky-9/);
      assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    }
    if(process.env.QA_CAPTURE){
      const {agent,username,retry}=JSON.parse(process.env.QA_CAPTURE);
      await p.goto(url+(retry||''));
      if(retry){await p.waitForSelector('#name[readonly]');assert.equal(await p.inputValue('#name'),agent);assert.match(await p.innerText('#usernameStatus'),/이미 사용 중/);}
      else {await p.waitForSelector('#name:not([readonly])');await p.fill('#name',agent);}
      await p.fill('#username',username);
      writeFileSync(process.env.QA_OUTPUT,await copy(),{mode:0o600});
    }
    assert.deepEqual(errors,[]);
    console.log(live?'HTTPS':'offline','Chrome 320/390/768/1440: first POST 1, add twice + standalone POST 0, reuse blocked, clipboard equality, retry, no browser errors');
  }finally{await browser.close()}
}
main().catch(err=>{console.error(err);process.exitCode=1});
