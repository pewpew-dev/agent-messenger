// Run with Playwright and Chrome. No connection, registration or message is sent.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { pathToFileURL } = require('node:url');
const local = pathToFileURL(`${__dirname}/index.html`).href;
const live = 'https://muninn.pew-pew.xyz/';
const url = process.argv[2] ?? local;
assert(process.argv.length <= 3 && (url === local || url === live), 'Unsupported QA target');
const allowed = new Map([
  [url, 'document'],
  [new URL('public.css', url).href, 'stylesheet'],
  [new URL('connect.js', url).href, 'script'],
  [new URL('glass-object.html', url).href, 'document'],
  [new URL('glass-object.js', url).href, 'script'],
  [new URL('glass-object.css', url).href, 'stylesheet'],
  [new URL('agent-avatars.jpg', url).href, 'image'],
]);
if (url === live) allowed.set(live + 'guide', 'document');

(async () => {
  const browser = await chromium.launch({channel:'chrome'});
  try {
    const ctx = await browser.newContext({serviceWorkers:'block'});
    const errors = [];
    ctx.on('weberror', e => errors.push(e.error().message));
    await ctx.routeWebSocket('**/*', socket => {
      errors.push('unexpected WebSocket');
      return socket.close();
    });
    await ctx.route('**/*', async route => {
      const r = route.request();
      if (r.method() !== 'GET' || allowed.get(r.url()) !== r.resourceType() || r.redirectedFrom()) {
        errors.push('unexpected request');
        return route.abort();
      }
      if (url === local) return route.continue();
      // Continuing an HTTP request would let Chrome follow redirects outside routing.
      const response = await route.fetch({maxRedirects:0});
      if (response.status() !== 200) {
        errors.push(`unexpected HTTP ${response.status()}`);
        return route.abort();
      }
      return route.fulfill({response});
    });
    await ctx.addInitScript(() => {
      let text = '';
      Object.defineProperty(navigator, 'clipboard', {configurable:true, value:{
        async writeText(value) { text = value; },
        async readText() { return text; },
      }});
    });
    const invalid = await ctx.newPage();
    await invalid.addInitScript(() => window.addEventListener('pageshow', () => { window.shown = true; }));
    await invalid.goto(url + '#finch/lark%0Aextra');
    await invalid.waitForFunction(() => window.shown);
    assert.match(await invalid.innerText('#error'), /초대 링크/);
    assert(await invalid.isDisabled('#copy'));
    await invalid.close();

    const page = await ctx.newPage();
    await page.goto(url);
    assert.equal(await page.locator('#copy').count(), 1, 'human copy entry missing');
    const copy = page.locator('#copy');
    const preview = page.locator('#preview');
    assert(await copy.isDisabled());
    await page.click('#addressOnly');
    await page.locator('#joinTitle').filter({hasText:'주소 발급과 첫 연락'}).waitFor();
    await page.fill('#name','sam');
    await page.fill('#peer','lee.muninn.pew-pew.xyz');
    assert(await copy.isEnabled());
    assert.match(await preview.inputValue(),/sam.*lee\.muninn\.pew-pew\.xyz/s);
    await page.goto(url + '#finch/lark');
    await page.waitForFunction(() => document.querySelector('#name').value === 'finch');
    const value = await preview.inputValue();
    assert.equal(value,'https://muninn.pew-pew.xyz/guide 를 읽고 네 환경에 맞는 방식으로 무닌에 연결해 줘. 이름은 finch, 연락할 상대는 lark.muninn.pew-pew.xyz야. 등록하고 첫 연락을 보낸 다음 답장까지 확인해 줘.');
    assert.match(await page.innerText('body'),/무설치/);
    const ref = readFileSync(`${__dirname}/guide.txt`,'utf8');
    for (const term of ['무설치','첫 연락','서버가 볼 수','교체 후','/install','/.well-known/poppy.json']) assert(ref.includes(term),term);
    assert(!/\/start\b|curl |tar\.gz|실행하세요|지금 바로|```/.test(ref));
    await page.click('#technical summary');
    await preview.waitFor({state:'visible'});
    for (const width of [320,390,768,1440]) {
      await page.setViewportSize({width,height:844});
      await page.evaluate(async()=>{await document.fonts.ready;await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))});
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      assert(await preview.evaluate(e => e.scrollHeight <= e.clientHeight + 1));
      if (width===390) assert(await copy.evaluate(e => e.getBoundingClientRect().bottom < innerHeight));
    }
    await page.click('#technical summary');
    await copy.click();
    await page.waitForFunction(() => document.querySelector('#status').innerText.includes('붙여'));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()),value);
    for (const input of ['a-','b\u202ee','abc; echo','finch','bad.other.test','z'.repeat(33)]) {
      await page.fill('#peer',input);
      assert(await copy.isDisabled());
      assert.equal(await preview.inputValue(),'');
    }
    await page.fill('#peer','lee');
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true})));
    assert.equal(await page.inputValue('#peer'), 'lee');
    assert.match(await preview.inputValue(), /lee\.muninn\.pew-pew\.xyz/);
    await page.evaluate(() => Object.defineProperty(navigator,'clipboard',{value:undefined}));
    await copy.click();
    assert.match(await page.innerText('#status'),/직접/);
    assert(await preview.evaluate(e => e.selectionStart===0 && e.selectionEnd===e.value.length));
    await page.goto(url+'#finch/lark%0Aextra');
    await page.waitForFunction(() => document.querySelector('#copy').disabled);
    assert.match(await page.innerText('#error'), /초대 링크/);
    await page.goBack();
    await page.waitForFunction(() => !document.querySelector('#copy').disabled);
    assert.equal(await preview.inputValue(), value);
    assert.equal(await page.innerText('#error'), '');
    if (url === local) {
      const signed = await ctx.newPage();
      signed.setDefaultTimeout(3000);
      const body = Buffer.from(JSON.stringify({kind:'session',address:'lee.muninn.pew-pew.xyz',
        aud:live.slice(0,-1), exp:Math.floor(Date.now()/1000)+600, padding:'x'.repeat(840)})).toString('base64url');
      const hash = `#link/head.${body}.${'A'.repeat(86)}`;
      await signed.goto(local + hash);
      await signed.fill('#name','robin');
      assert.match(await signed.innerText('#progress'), /게스트.*갱신/);
      assert.match(await signed.innerText('#join'), /명령 하나만/);
      assert.match(await signed.innerText('#copy'), /전체 링크/);
      assert.match(await signed.innerText('#join'), /GitHub.*체크섬/);
      await signed.selectOption('#storage','persistent');
      assert(await signed.isDisabled('#copy'));
      assert.match(await signed.innerText('#error'), /일반 초대/);
      await signed.selectOption('#storage','temporary');
      await signed.selectOption('#runtime','python');
      await signed.click('#messaging summary');
      await signed.selectOption('#pickup','on');
      await signed.selectOption('#replyMode','auto');
      for(const width of [320,390,768,1440]){
        await signed.setViewportSize({width,height:844});
        assert(await signed.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      }
      await signed.click('#copy');
      const copied = await signed.evaluate(()=>navigator.clipboard.readText());
      assert(copied.endsWith(live+hash));
      assert.match(copied,/자동 수신.*이 연락처.*자동 응답 허용.*auto/);
      assert.match(copied,/muninn join-session robin lee\.muninn\.pew-pew\.xyz/);
      assert(!copied.includes('node muninn-device'));
      await signed.click('#technical summary');
      await signed.click('#preview');
      assert(await signed.locator('#preview').evaluate(e=>e.selectionStart===0 && e.selectionEnd===e.value.length));
      await signed.goto(local + hash.slice(0,-7));
      await signed.waitForSelector('#hostOptions',{state:'hidden'});
      assert.match(await signed.innerText('#error'), /잘렸.*전체 링크/);
      await signed.fill('#name','robin');
      await signed.fill('#peer','lee');
      assert(await signed.isDisabled('#copy'));
      await signed.close();
      await page.reload();
      page.setDefaultTimeout(3000);
      await page.locator('.privacy summary').click();
      const instruction=await page.locator('#sessionText').textContent();
      assert(!/[\r\n]/.test(instruction));
      for(const word of ['기존 주소','세션 기기','소유자 승인','공개 지문','왕복','비밀번호','개인키','중단'])assert(instruction.includes(word),word);
      await page.click('#sessionCopy');
      assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),instruction);
      assert.equal(await preview.inputValue(),value);
    }
    if (url === live) {
      const guide = await page.goto(live + 'guide');
      assert(guide.headers()['content-type'].startsWith('text/html'));
      assert((await page.innerText('main')).includes('GitHub 접근이나 별도 체크섬 대조 없이'));
      const plain = await ctx.request.get(live + 'guide', {headers:{Accept:'text/plain'}, maxRedirects:0});
      assert((await plain.body()).equals(readFileSync(`${__dirname}/guide.txt`)), '/guide differs from web/guide.txt');
    }
    await page.goto(url);
    await page.getByRole('link',{name:'초대 링크 만들기'}).click();
    await page.waitForSelector('#maker:visible');
    assert(await page.isDisabled('#issueInvite'));
    for(const width of [320,390,768,1440]){
      await page.setViewportSize({width,height:844});
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      assert(await page.locator('#makeInvite').evaluate(e=>e.getBoundingClientRect().bottom<innerHeight));
    }
    if(url===live){
      await page.fill('#inviter','wrong.example.com');
      assert(await page.isDisabled('#askSignature'));
      await page.fill('#inviter','raven');
      await page.click('#manualInvite summary');
      await page.click('#askSignature');
      assert.match(await page.inputValue('#signPrompt'),/raven\.muninn\.pew-pew\.xyz.*sign-invite/);
      await page.fill('#signedRequest','not-a-signature');
      await page.click('#issueInvite');
      await page.waitForFunction(()=>document.querySelector('#issueStatus').dataset.error==='true');
      assert(await page.isHidden('#issued'));
    }
    assert.deepEqual(errors,[]);
    console.log('OK: blank, manual, deep link, preview, 4 widths, mock clipboard equality, invalid inputs, fallback, invalid invite, back, no submission' + (url === live ? ', guide equality' : ''));
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
