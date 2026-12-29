// All requests stay in Playwright. No account, device or system clipboard.
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright-core');
const {pathToFileURL} = require('node:url');

async function check(browser, origin) {
  const p = await browser.newPage({serviceWorkers:'block'});
  // Loopback-only namespaces can start Chrome with navigator.onLine false.
  await p.context().setOffline(true);
  await p.context().setOffline(false);
  p.setDefaultTimeout(9000);
  const requests = [], errors = [];
  p.on('pageerror', e => errors.push(e.message));
  await p.addInitScript(() => {
    window.writes = [];
    Object.defineProperty(navigator, 'clipboard', {value:{writeText:async s => writes.push(s)}});
  });
  await p.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    assert.equal(url.origin, origin);
    if (req.method() === 'GET') {
      assert.ok(['/', '/connect.js', '/public.css', '/glass-object.html', '/glass-object.js', '/glass-object.css', '/agent-avatars.jpg'].includes(url.pathname));
      return route.fulfill({path:__dirname+(url.pathname==='/' ? '/index.html' : url.pathname)});
    }
    assert.equal(req.url(), origin+'/v1/username-availability');
    assert.equal(req.method(), 'POST');
    assert.equal(await req.headerValue('cookie'), null);
    const data = req.postDataJSON();
    assert.deepEqual(Object.keys(data), ['username']);
    const name = data.username;
    requests.push(name);
    if (name === 'limited') return route.fulfill({status:429, json:{available:true}});
    if (name === 'broken') return route.fulfill({json:{available:'false'}});
    if (name === 'extra') return route.fulfill({json:{available:true, agents:[]}});
    if (name === 'invalid') return route.fulfill({contentType:'application/json', body:'{'});
    if (name === 'duplicate') return route.fulfill({contentType:'application/json', body:'{"available":false,"available":true}'});
    if (name === 'wrongtype') return route.fulfill({contentType:'text/plain', body:'{"available":true}'});
    if (name === 'down') return route.abort('internetdisconnected');
    if (name === 'slow') await new Promise(resolve => setTimeout(resolve, 1200));
    if (name === 'timeout') await new Promise(resolve => setTimeout(resolve, 5600));
    return route.fulfill({json:{available:name !== 'taken'}});
  });
  await p.context().addCookies([{name:'test', value:'ignored', url:origin}]);
  const status = text => p.locator('#usernameStatus').filter({hasText:text}).waitFor();
  const enter = text => p.fill('#username', text);
  async function blocked(reason) {
    assert.ok(await p.isDisabled('#copy'), reason);
    assert.equal(await p.inputValue('#preview'), '', reason);
    const before = await p.evaluate(() => writes.length);
    await p.dispatchEvent('#copy', 'click');
    assert.equal(await p.evaluate(() => writes.length), before, reason);
  }
  await p.goto(origin+'/');
  await p.fill('#name','robin');
  await enter('auto-x'); await blocked('invalid input');
  await enter('sk'); await enter('taken');
  await status('이미 사용 중'); await blocked('taken');
  assert.deepEqual(requests, ['taken']);
  await p.goto(origin+'/#join');
  await p.fill('#name','robin');
  await enter('free'); await blocked('pending');
  await status('사용할 수 있어요');
  await p.click('#copy');
  const success = await p.inputValue('#preview');
  assert.match(success, /username robin free/);
  assert.ok(success.startsWith(origin+'/guide '));
  assert.deepEqual(await p.evaluate(() => writes), [success]);
  await p.context().setOffline(true);
  await status('확인하지 못했어요'); await blocked('lost connection');
  await p.context().setOffline(false);
  await status('사용할 수 있어요');
  const failures = ['limited','broken','extra','invalid','duplicate','wrongtype','down','timeout'];
  for (const name of failures) {
    await enter(name); await blocked(name+' pending');
    await p.locator('#usernameStatus').filter({hasNotText:'확인 중'}).waitFor();
    await blocked(name);
    await status('확인하지 못했어요');
    assert.doesNotMatch(await p.innerText('#usernameStatus'), /사용할 수 있어요|이미 사용 중/);
  }
  await p.waitForTimeout(800); await blocked('late timeout success');
  const started = p.waitForRequest(r => r.postDataJSON()?.username === 'slow');
  await enter('slow'); await started;
  await enter('taken'); await status('이미 사용 중');
  await p.waitForTimeout(1300); await blocked('stale success');
  await enter(''); assert.ok(await p.isEnabled('#copy'));
  await enter('cancel'); await p.goto(origin+'/#invite'); await p.waitForTimeout(500);
  assert.deepEqual(requests, ['taken','free','free',...failures,'slow','taken']);
  await p.unrouteAll();
  await p.goto(pathToFileURL(__dirname+'/index.html').href);
  await p.fill('#name','robin'); await enter('offline');
  await status('확인하지 못했어요'); await blocked('file preview');
  assert.deepEqual(errors, []);
  await p.close();
  console.log(origin, 'Chrome: name only, debounce, pending, taken, free, clipboard, errors, timeout, stale result, reset, file OK');
}

async function main() {
  const browser = await chromium.launch({channel:'chrome'});
  try {
    for (const site of ['https://muninn.pew-pew.xyz','https://relay.test:9443']) await check(browser,site);
  } finally { await browser.close(); }
}
main().catch(err => { console.error(err); process.exitCode=1; });
