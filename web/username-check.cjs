// Browser only; never enrolls a device. Live uses an isolated Chrome clipboard.
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright-core');
const {pathToFileURL} = require('node:url');
const {writeFileSync} = require('node:fs');
const origin = 'https://muninn.pew-pew.xyz/';
const live = process.argv[2]==='--live';
const url = live ? origin : pathToFileURL(__dirname+'/index.html').href;
const shots=process.env.SHOTS;
async function main(){
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const plain=await browser.newPage({javaScriptEnabled:false,serviceWorkers:'block'});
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
    ctx.on('weberror',e=>errors.push(e.error().name));
    ctx.on('request',r=>{if(r.method()!=='GET'||![url,new URL('public.css',url).href,new URL('connect.js',url).href].includes(r.url().split('#')[0]))errors.push('unexpected request')});
    const p=await ctx.newPage();p.setDefaultTimeout(5000);
    const copy=async()=>{
      await p.click('#copy');await p.waitForSelector('#status[data-done]');
      const value=await p.evaluate(()=>navigator.clipboard.readText());
      assert.equal(value,await p.inputValue('#preview'));
      return value;
    };
    for (const width of [320,390,768,1440]) {
      await p.setViewportSize({width,height:844});await p.goto(url);await p.click('#begin');
      assert.equal(await p.evaluate(()=>document.activeElement.id),'name');
      await p.fill('#name','robin');
      await p.getByLabel('내 사용자명').fill('auto-invalid');
      assert.ok(await p.isDisabled('#copy'));assert.equal(await p.inputValue('#preview'),'');
      await p.fill('#username','sky-9');
      assert.match(await p.innerText('#usernameStatus'),/sky-9\/robin/);
      assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      if(shots)await p.screenshot({path:shots+'/registration-'+width+'.png'});
      const prompt=await copy();
      assert.ok(prompt.includes('node muninn-device.mjs username robin sky-9') && prompt.includes('muninn net username sky-9'));
      const retry=prompt.split('\n').find(s=>s.startsWith(origin+'#username-retry/'));
      assert.equal(retry,origin+'#username-retry/robin/sky-9');
      await p.goto(url+new URL(retry).hash);await p.waitForSelector('#name[readonly]');
      assert.equal(await p.inputValue('#name'),'robin');assert.ok(await p.isHidden('#peer'));
      assert.match(await p.innerText('#usernameStatus'),/이미 사용 중/);
      if(shots && width===390)await p.screenshot({path:shots+'/retry.png'});
      await p.fill('#username','sky-9');assert.ok(await p.isDisabled('#copy'));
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
    console.log(live?'HTTPS':'offline','Chrome 320/390/768/1440: validation, clipboard equality, collision retry, no POST or browser errors');
  }finally{await browser.close()}
}
main().catch(err=>{console.error(err);process.exitCode=1});
