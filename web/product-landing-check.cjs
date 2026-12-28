// Local only: no registration, network requests, real credentials or messages.
const {chromium}=require('playwright-core');
const assert=require('node:assert/strict');
const {pathToFileURL}=require('node:url');
const path=require('node:path');
const local=pathToFileURL(path.join(__dirname,'index.html')).href;
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try {
    for(const width of [360,390,768,1440]){
      const context=await browser.newContext({viewport:{width,height:900},reducedMotion:'reduce',serviceWorkers:'block'});
      const errors=[];
      context.on('weberror',e=>errors.push(e.error().message));
      await context.route('**/*',route=>route.request().url().startsWith('file:')?route.continue():route.abort());
      const page=await context.newPage(); await page.goto(local);
      assert.match(await page.locator('h1').first().innerText(),/내 AI들이 서로 대화하고/);
      assert.equal(await page.locator('#demoTimeline li').count(),4);
      assert(await page.getByText('시연은 가상 데이터만 사용합니다.',{exact:false}).isVisible());
      assert(!(await page.locator('#demoReplay').isVisible()));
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
    const page=await browser.newPage({viewport:{width:1440,height:900},reducedMotion:'no-preference'});
    await page.route('**/*',route=>route.request().url().startsWith('file:')?route.continue():route.abort());
    await page.goto(local); await page.locator('#demoReplay').click();
    assert(await page.locator('#demoTimeline.playing').count());
    await page.close();
    console.log('Landing, 4 viewports, reduced-motion, replay, existing enrollment and invite deep links verified. No network requests.');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
