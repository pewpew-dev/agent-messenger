// Local only: no registration, network requests, real credentials or messages.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const {pathToFileURL}=require('node:url');
const path=require('node:path');
const local=pathToFileURL(path.join(__dirname,'index.html')).href;
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try {
    for(const width of [320,360,390,768,1440]){
      const context=await browser.newContext({viewport:{width,height:900},reducedMotion:'reduce',serviceWorkers:'block'});
      const errors=[];
      context.on('weberror',e=>errors.push(e.error().message));
      await context.route('**/*',route=>route.request().url().startsWith('file:')?route.continue():route.abort());
      const page=await context.newPage(); await page.goto(local);
      assert.match(await page.locator('h1').first().innerText(),/내 AI들이 서로\s+대화하고/);
      assert.equal(await page.locator('#demoTimeline li').count(),4);
      assert(await page.getByText('시연은 가상 데이터만 사용합니다.',{exact:false}).isVisible());
      assert(!(await page.locator('#demoReplay').isVisible()));
      assert(!(await page.locator('#demoPacket').isVisible()));
      assert.equal(await page.locator('.landing-demo').getAttribute('data-phase'),'static');
      assert(await page.locator('#begin').isVisible()); assert(await page.locator('#addAgent').isVisible());
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      await page.locator('#begin').click(); await page.locator('#hero').waitFor({state:'hidden'});
      assert(await page.locator('#join').isVisible());
      await page.goto(local+'#add-retry/example-user/example-agent');
      await page.locator('#hero').waitFor({state:'hidden'}); assert(await page.locator('#join').isVisible());
      await page.goto(local+'#invite'); await page.locator('#maker').waitFor({state:'visible'});
      assert(await page.locator('#hero').isHidden());
      assert.deepEqual(errors,[]); await context.close();
    }
    const staticPage=await browser.newPage({viewport:{width:390,height:844},javaScriptEnabled:false});
    await staticPage.route('**/*',route=>route.request().url().startsWith('file:')?route.continue():route.abort());
    await staticPage.goto(local);
    assert.equal(await staticPage.locator('#demoTimeline li').count(),4);
    assert(await staticPage.locator('#demoMesh').isVisible());
    assert(await staticPage.locator('#demoReplay').isHidden());
    assert(await staticPage.locator('#demoPacket').isHidden());
    assert(await staticPage.locator('#guideCopyButton').isHidden());
    assert.equal(await staticPage.locator('#guideCopyText').textContent(),'https://muninn.pew-pew.xyz/guide');
    await staticPage.close();
    const page=await browser.newPage({viewport:{width:1440,height:900},reducedMotion:'no-preference'});
    await page.route('**/*',route=>route.request().url().startsWith('file:')?route.continue():route.abort());
    await page.addInitScript(()=>{
      let value='';
      Object.defineProperty(navigator,'clipboard',{configurable:true,value:{async writeText(v){value=v},async readText(){return value}}});
    });
    await page.goto(local); await page.locator('#begin').focus();
    assert(await page.locator('#begin').evaluate(a=>getComputedStyle(a).outlineStyle!=='none'),'keyboard focus outline required');
    const contrast=await page.evaluate(()=>{
      const rgb=(v)=>v.match(/\d+/g).slice(0,3).map(Number);
      const lum=(v)=>rgb(v).map(n=>{const c=n/255;return c<=.04045?c/12.92:((c+.055)/1.055)**2.4;}).reduce((sum,c,i)=>sum+c*[.2126,.7152,.0722][i],0);
      const ratio=(foreground,background)=>{const a=lum(foreground),b=lum(background);return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
      const panel=getComputedStyle(document.querySelector('.landing-demo')).backgroundColor;
      return ['.demo-disclaimer','.demo-label','.demo-head h2'].map(sel=>ratio(getComputedStyle(document.querySelector(sel)).color,panel));
    });
    assert(contrast.every(n=>n>=4.5),'demo text contrast: '+contrast);
    await page.locator('.landing-demo').scrollIntoViewIfNeeded();
    await page.locator('#demoReplay').click();
    await page.waitForFunction(()=>document.querySelector('#demoTimeline').classList.contains('playing'));
    const packet=page.locator('#demoPacket');
    const first=await packet.getAttribute('transform');
    await page.waitForFunction(previous=>document.querySelector('#demoPacket').getAttribute('transform')!==previous,first);
    // The moving packet follows the actual active edge of the mesh.
    assert(await page.evaluate(()=>{
      const p=document.querySelector('#demoPacket').transform.baseVal.getItem(0).matrix;
      const path=document.querySelector('#demoRoute0'), length=path.getTotalLength();
      return Array.from({length:201},(_,i)=>path.getPointAtLength(length*i/200)).some(pt=>Math.hypot(pt.x-p.e,pt.y-p.f)<2.2);
    }));
    await page.locator('#demoPause').click();
    const paused=await packet.getAttribute('transform');
    await page.waitForTimeout(250);
    assert.equal(await packet.getAttribute('transform'),paused,'manual pause must freeze position');
    await page.locator('#demoPause').click();
    await page.waitForFunction(previous=>document.querySelector('#demoPacket').getAttribute('transform')!==previous,paused);
    await page.locator('#demoReplay').click();
    assert.equal(await page.locator('.landing-demo').getAttribute('data-phase'),'0');
    await page.waitForFunction(()=>document.querySelector('.landing-demo').dataset.phase==='1',{},{timeout:4000});
    await page.waitForFunction(()=>document.querySelector('.landing-demo').dataset.phase==='2',{},{timeout:4000});
    await page.waitForFunction(()=>document.querySelector('.landing-demo').dataset.phase==='3',{},{timeout:4000});
    await page.waitForFunction(()=>document.querySelector('.landing-demo').dataset.phase==='0',{},{timeout:4000});
    await page.evaluate(()=>window.scrollTo(0,document.documentElement.scrollHeight));
    await page.waitForFunction(()=>!document.querySelector('#demoTimeline').classList.contains('playing'));
    const offscreen=await packet.getAttribute('transform');
    await page.waitForTimeout(250);
    assert.equal(await packet.getAttribute('transform'),offscreen,'offscreen pause must freeze position');
    await page.locator('.landing-demo').scrollIntoViewIfNeeded();
    await page.waitForFunction(()=>document.querySelector('#demoTimeline').classList.contains('playing'));
    await page.evaluate(()=>{
      Object.defineProperty(document,'hidden',{configurable:true,value:true});
      document.dispatchEvent(new Event('visibilitychange'));
    });
    const hidden=await packet.getAttribute('transform');
    await page.waitForTimeout(250);
    assert.equal(await packet.getAttribute('transform'),hidden,'visibilitychange pause must freeze position');
    await page.evaluate(()=>{delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))});
    await page.waitForFunction(()=>document.querySelector('#demoTimeline').classList.contains('playing'));
    await page.emulateMedia({reducedMotion:'reduce'});
    await page.waitForFunction(()=>document.querySelector('.landing-demo').dataset.phase==='static');
    assert(!(await packet.isVisible()));
    await page.locator('#guideCopyButton').click();
    assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),'https://muninn.pew-pew.xyz/guide');
    assert.match(await page.locator('#guideCopyStatus').innerText(),/복사했습니다/);
    await page.close();
    console.log('Landing: 5 widths, no-JS/static, reduced motion, packet on route, full phase loop, replay, manual/offscreen/visibility pause, copy guide, enrollment and invite deep links verified. No network requests.');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
