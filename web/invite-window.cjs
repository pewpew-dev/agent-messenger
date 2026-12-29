// Chrome uses the real invite UI. All writes go to a disposable local ASGI relay.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {createInterface}=require('node:readline');
const lines=createInterface({input:process.stdin})[Symbol.asyncIterator]();
const receive=async()=>JSON.parse((await lines.next()).value);
const origin='https://muninn.pew-pew.xyz';
(async()=>{
  const {now,cases}=await receive();
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const ctx=await browser.newContext({serviceWorkers:'block'});
    let posts=0;
    await ctx.addInitScript(t=>{Date.now=()=>t*1000},now);
    await ctx.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url());
      if(url.origin!==origin)return route.abort();
      if(url.pathname==='/v1/rpc' && req.method()==='POST'){
        ++posts;
        process.stdout.write(req.postData()+'\n');
        const {status,body}=await receive();
        return route.fulfill({status,json:body});
      }
      if(req.method()!=='GET'||!['/','/connect.js','/public.css','/glass-object.html','/glass-object.js','/glass-object.css','/agent-avatars.jpg'].includes(url.pathname))return route.abort();
      const file=url.pathname==='/'?'/index.html':url.pathname;
      const body=readFileSync(__dirname+file);
      if(process.argv.includes('--live')){
        const response=await route.fetch({maxRedirects:0});
        assert.equal(response.status(),200);
        assert(body.equals(await response.body()));
        return route.fulfill({response});
      }
      return route.fulfill({path:__dirname+file});
    });
    for(const {kind,age,signature} of cases){
      const page=await ctx.newPage();
      page.setDefaultTimeout(7000);
      await page.goto(origin+'/#invite');
      await page.fill('#inviter','host');
      await page.selectOption('#inviteKind',kind);
      await page.click('#manualInvite summary');
      await page.fill('#signedRequest',signature);
      const before=posts;
      await page.click('#issueInvite');
      await page.waitForFunction(()=>!document.querySelector('#issued').hidden||document.querySelector('#issueStatus').dataset.error==='true');
      const valid=age<600;
      assert.equal(posts-before,valid?1:0);
      assert.equal(await page.isVisible('#issued'),valid);
      if(valid)assert((await page.inputValue('#issuedLink')).startsWith(origin+'/i/'));
      else assert((await page.innerText('#issueStatus')).includes('10분'));
      assert((await page.textContent('label[for=signedRequest]')).includes('10분'));
      console.error(kind,age,valid?'issued locally':'blocked before POST');
      await page.close();
    }
    process.stdout.write('done\n');
  } finally {await browser.close();}
})().catch(e=>{console.error(e.name,e.stack.split('\n').filter(s=>s.includes('invite-window.cjs')).slice(-1));process.exitCode=1}).finally(()=>process.stdin.destroy());
