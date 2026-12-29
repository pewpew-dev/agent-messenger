// Synthetic browser routes; the production deploy must apply the same explicit
// raw MIME/static HTML mapping. Never call real registration endpoints.
const {chromium}=require('playwright-core'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const ORIGIN='https://muninn.pew-pew.xyz';
const raw={start:'START.md',guide:'guide.txt',connect:'portable.txt',install:'install.txt'};
(async()=>{const browser=await chromium.launch({channel:'chrome'});try{
 for(const width of [320,360,390,768,1440]){
  const ctx=await browser.newContext({viewport:{width,height:width===1440?1000:844},permissions:['clipboard-read','clipboard-write'],reducedMotion:'reduce'});
  const blocked=[],errors=[];
  ctx.on('weberror',e=>errors.push(e.error().message));
  await ctx.route('**/*',async route=>{
   const r=route.request(),u=new URL(r.url());
   if(u.origin!==ORIGIN||r.method()!=='GET'){blocked.push(u.pathname);return route.abort()}
   const key=u.pathname.slice(1),accept=r.headers().accept??'';
   const plain=raw[key]&&!accept.includes('text/html');
   let file=raw[key]?(plain?raw[key]:key+'.html'):(key||'index.html');
   if(!/^[\w.-]+$/.test(file))return route.abort();
   const p=path.join(__dirname,file);if(!fs.existsSync(p))return route.fulfill({status:404,body:'not found'});
   const type=plain?'text/plain; charset=utf-8':{'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.jpg':'image/jpeg'}[path.extname(p)]||'application/octet-stream';
   return route.fulfill({status:200,contentType:type,body:fs.readFileSync(p),headers:raw[key]?{'vary':'Accept','cache-control':'no-store'}:{}});
  });
  const page=await ctx.newPage();await page.goto(ORIGIN+'/');
  const noOverflow=async()=>assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),width+' overflow '+page.url());
  await noOverflow();
  if(width<=390){const c=await page.locator('#begin').boundingBox();assert(c.y+c.height<844,'primary CTA below fold');}
  await page.locator('#guideCopyButton').focus();assert(await page.locator('#guideCopyButton').evaluate(el=>getComputedStyle(el).outlineStyle!=='none'));
  await page.locator('#guideCopyButton').click();assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),ORIGIN+'/guide');
  assert.match(await page.locator('#guideCopyStatus').textContent(),/복사했습니다/);
  // Clipboard denial: preserve explicit selectable source and success/failure distinction.
  await page.evaluate(()=>{Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:()=>Promise.reject(Error('test denial'))}})});
  await page.locator('#guideCopyButton').click();assert.match(await page.locator('#guideCopyStatus').textContent(),/직접 복사/);
  assert.equal(await page.evaluate(()=>getSelection().toString()),ORIGIN+'/guide');
  for(const key of Object.keys(raw)){
   await page.goto(ORIGIN+'/');const link=page.locator('nav a[href="/'+key+'"]');assert.equal(await link.count(),1);
   const nav=await Promise.all([page.waitForNavigation(),link.click()]);assert.match(nav[0].headers()['content-type'],/^text\/html/);
   assert.equal(new URL(page.url()).pathname,'/'+key);await noOverflow();
   assert.equal(await page.locator('nav a[aria-current=page]').getAttribute('href'),'/'+key);
   assert.equal(await page.locator('.raw-source code').textContent(),ORIGIN+'/'+key);
   const response=await Promise.all([page.waitForResponse(r=>r.url()===ORIGIN+'/'+key),page.locator('.raw-view-button').click()]);
   assert.match(response[0].headers()['content-type'],/^text\/plain/);
   assert.equal(response[0].request().headers().accept,'text/plain');
   assert((await response[0].body()).equals(fs.readFileSync(path.join(__dirname,raw[key]))));
   await page.locator('#raw-view').waitFor({state:'visible'});
   assert.equal(await page.locator('#raw-view').textContent(),fs.readFileSync(path.join(__dirname,raw[key]),'utf8'));
   await noOverflow();assert.equal(new URL(page.url()).pathname,'/'+key);
   if(process.env.SHOTS&&key==='guide'&&[390,1440].includes(width)){
    await page.locator('#raw-view').scrollIntoViewIfNeeded();
    await page.screenshot({path:path.join(process.env.SHOTS,'raw-view-'+width+'.png')});
   }
   await page.locator('.raw-view-button').click();assert(await page.locator('#raw-view').isHidden());
  }
  if(width===390){
   await page.goto(ORIGIN+'/guide');
   await page.route(ORIGIN+'/guide',route=>route.fulfill({status:200,contentType:'text/html',body:'<b>not plain</b>'}));
   await page.locator('.raw-view-button').click();
   await page.waitForFunction(()=>document.getElementById('raw-status').textContent.includes('확인하지 못했습니다'));
   assert(await page.locator('#raw-view').isHidden());
   await page.unroute(ORIGIN+'/guide');
  }
  for(const [fragment,selector] of [['#first','#join'],['#add','#join'],['#invite','#maker'],['#session-invite','#maker'],['#address','#join']]){
   await page.goto(ORIGIN+'/'+fragment);await page.locator(selector).waitFor({state:'visible'});await noOverflow();assert(await page.locator('#hero').isHidden());
  }
  // Browser forms: all controls inside viewport even when browser storage status is unavailable.
  for(const tool of ['browser-session.html','browser-diagnostics.html']){
   await page.goto(ORIGIN+'/'+tool);await noOverflow();
   assert(await page.evaluate(()=>[...document.querySelectorAll('input:not([type=checkbox]),textarea,button')].filter(x=>x.getClientRects().length).every(x=>{const r=x.getBoundingClientRect();return r.x>=-1&&r.right<=innerWidth+1})));
  }
  assert.deepEqual(blocked,[]);assert.deepEqual(errors,[]);await ctx.close();
 }
 console.log('PASS 5 widths, all 4 negotiated HTML navigations and explicit Accept text/plain exact raw MIME/bytes, clipboard success/fallback, keyboard focus, 5 hash modes, browser controls, zero network mutations');
}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1});
