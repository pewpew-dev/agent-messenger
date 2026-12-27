// Run with Node alone. Only the username endpoint is simulated; no network.
'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const vm = require('node:vm');
const html = readFileSync(`${__dirname}/index.html`, 'utf8');
const script = new vm.Script(readFileSync(`${__dirname}/connect.js`, 'utf8'), {filename:'connect.js'});
const installs = [...html.matchAll(/<code>uv tool install ([^<]*)<\/code>/g)];
assert.equal(installs.length, 1, 'expected one install command');
const install = new URL(installs[0][1]);
assert.equal(install.protocol, 'https:');
const home = install.origin;
const defaultPeer = `finch.${install.hostname}`;
const origin = 'https://post.example.test:8443';

function page(location, hash = '') {
  const events = {};
  const fields = {};
  for (const [, tag, id] of html.matchAll(/<([^>]*\bid="([^"]+)"[^>]*)>/g)) {
    fields[id] = {
      value:'', textContent:'', style:{}, dataset:{}, scrollHeight:30,
      disabled:/\bdisabled\b/.test(tag), hidden:/\bhidden\b/.test(tag),
      setAttribute(key, value) { this[key] = value; },
      addEventListener(type, handler) { this[type] = handler; },
    };
  }
  fields.sessionText.textContent = html.match(/id="sessionText">([^<]+)/)[1];
  location = typeof location === 'string' ? new URL(location + hash) : {...location, hash};
  const lookups = [];
  fields.lookups = lookups;
  script.runInNewContext({
    location,
    document:{getElementById:id => fields[id]}, window:{addEventListener:(type, fn) => events[type] = fn},
    navigator:{clipboard:{writeText:async text => { fields.copied = text; }}},
    URL, atob, clearTimeout, AbortController,
    setTimeout(fn, ms) {
      if (ms === 350) lookups.push(fn);
      else return setTimeout(fn, ms);
    },
    async fetch(path, options) {
      assert.equal(path, '/v1/username-availability');
      assert.equal(options.credentials, 'omit');
      return Response.json({available:true});
    },
  });
  fields.checkName = async value => {
    fields.username.value = value; fields.username.input();
    assert.ok(fields.copy.disabled && !fields.preview.value);
    assert.equal(lookups.length, 1);
    await lookups.shift()();
  };
  fields.navigate = hash => { location.hash = hash; events.hashchange(); };
  return fields;
}

test('first registration carries username and agent in one prompt without contacting a peer', async () => {
  for (const hash of ['', '#join']) {
    const ui = page(origin, hash);
    assert.ok(ui.username && !ui.usernameFields.hidden, 'missing username field');
    ui.name.value='robin'; ui.name.input();
    await ui.checkName('sky-9');
    await ui.copy.click();
    assert.equal(ui.copied,ui.preview.value);
    assert.match(ui.copied,/issue robin\n.*username robin sky-9/s);
    assert.match(ui.copied,/net issue robin\.post\.example\.test\n.*net username sky-9/s);
    assert.match(ui.copied,/sky-9\/robin/);
    assert.match(ui.copied,/메시지는 보내지 마/);
    assert.ok(!ui.copied.includes(home));
  }
});

test('add uses signed lookup on this origin, never username registration or availability', async () => {
  const ui = page(origin, '#add');
  assert.ok(ui.peerFields.hidden && !ui.usernameFields.hidden && ui.copy.disabled);
  ui.name.value='luna'; ui.name.input();
  for (const value of ['', 'auto-x', 'Sky', 'a/b']) {
    ui.username.value=value; ui.username.input();
    assert.ok(ui.copy.disabled && !ui.preview.value);
  }
  ui.username.value='sky-9'; ui.username.input();
  assert.equal(ui.lookups.length,0);
  await ui.copy.click();
  assert.equal(ui.copied,ui.preview.value);
  assert.ok(ui.copied.startsWith(origin+'/guide '));
  assert.ok(!ui.copied.includes(home));
  assert.match(ui.copied,/net issue luna\.post\.example\.test\n/);
  assert.match(ui.copied,/^node muninn-device\.mjs lookup luna sky-9$/m);
  assert.match(ui.copied,/^muninn net lookup sky-9$/m);
  assert.doesNotMatch(ui.copied,/username luna sky-9|net username sky-9|username-retry|user-connect/);
  ui.navigate('#first');
  assert.ok(!ui.name.value && !ui.username.value && ui.copy.disabled);
  ui.name.value='robin'; ui.name.input();
  assert.ok(ui.copy.disabled && !ui.preview.value);
  await ui.checkName('sky-9');
  assert.match(ui.preview.value,/username robin sky-9/);
});

test('duplicate username: signed check and retry only the name in the original home', async () => {
  const ui = page(origin);
  ui.name.value='robin'; ui.name.input();
  await ui.checkName('sky-9');
  assert.match(ui.preview.value,/lookup robin sky-9/);
  assert.match(ui.preview.value,/net lookup sky-9/);
  assert.match(ui.preview.value,/이미 사용 중/);
  const hash='#username-retry/robin/sky-9';
  assert.ok(ui.preview.value.includes(origin+'/'+hash));
  ui.navigate(hash);
  assert.equal(ui.name.value,'robin');
  assert.ok(ui.name.readOnly && ui.copy.disabled && ui.peerFields.hidden);
  assert.match(ui.usernameStatus.textContent,/이미 사용 중/);
  // A retry fragment is not evidence that the name is still taken.
  await ui.checkName('sky-9');
  assert.match(ui.preview.value,/username robin sky-9/);
  await ui.checkName('sky-8');
  assert.match(ui.preview.value,/username robin sky-8/);
  assert.match(ui.preview.value,/net username sky-8/);
  assert.doesNotMatch(ui.preview.value,/issue |첫 연락|sky-9|join /);
  ui.navigate('#join');
  assert.ok(!ui.name.readOnly && !ui.peerFields.hidden && !ui.username.value);
  rejected('#username-retry/x%0A/sky');
});

test('username validation, optional address-only mode and navigation reset', async () => {
  const ui=page(origin);
  ui.name.value='robin'; ui.name.input();
  assert.match(ui.preview.value,/주소만 발급/);
  for(const value of ['auto-x','Sky','9bob','bob-','a/b','d'.repeat(33),'x; echo','a\u202eb']) {
    ui.username.value=value; ui.username.input();
    assert.ok(ui.copy.disabled && !ui.preview.value);
    assert.equal(ui.username['aria-invalid'],'true');
  }
  for(const value of ['a','x'.repeat(32)]) {
    await ui.checkName(value);
    assert.ok(!ui.copy.disabled && ui.preview.value.includes(value+'/robin'));
  }
  ui.peer.value='raven'; ui.peer.input();
  assert.match(ui.preview.value,/username robin .*\n.*raven\.post\.example\.test/s);
  ui.navigate(link({kind:'session'}));
  assert.ok(ui.usernameFields.hidden && !ui.username.value);
});

test('pickup and reply settings are local choices, never supplied by a link', () => {
  const ui = page(origin, '#lark/finch');
  ui.pickup.value='on'; ui.pickup.change();
  ui.replyMode.value='auto'; ui.replyMode.change();
  assert.match(ui.preview.value,/자동 수신.*이 연락처.*자동 응답.*auto/);
  ui.replyScope.value='all'; ui.replyScope.change();
  ui.replyMode.value='confirm'; ui.replyMode.change();
  assert.match(ui.preview.value,/전체.*확인 후 응답.*confirm/);
  ui.navigate('#robin/raven');
  assert.doesNotMatch(ui.preview.value,/자동 수신|확인 후 응답/);
});

test('use the page origin for instructions and only its hostname for addresses', () => {
  const ui = page(origin, '#lark/finch');
  assert.equal(ui.peer.value, 'finch.post.example.test');
  assert.equal(ui.copy.disabled, false);
  assert.ok(ui.preview.value.startsWith(origin + '/guide '));
  assert.ok(ui.preview.value.includes(ui.peer.value));
  assert.ok(ui.peer.placeholder.includes('raven.post.example.test'));
  assert.ok(ui.sessionText.textContent.startsWith(origin + '/guide '));
  ui.peer.value = 'finch.other.example.test';
  ui.peer.input();
  assert.equal(ui.preview.value, '');
  assert.equal(ui.copy.disabled, true);
  ui.peer.value = 'lee';
  ui.peer.input();
  assert.ok(ui.preview.value.includes('lee.post.example.test'));
});

test('file preview and the original HTTPS site keep the existing guide and address', async () => {
  for (const site of ['file:///index.html', home]) {
    const ui = page(site, '#lark/finch');
    assert.equal(ui.preview.value, `${home}/guide 를 읽고 네 환경에 맞는 방식으로 무닌에 연결해 줘. 이름은 lark, 연락할 상대는 ${defaultPeer}야. 등록하고 첫 연락을 보낸 다음 답장까지 확인해 줘.`);
    assert.equal(ui.peer.value, defaultPeer);
    await ui.copy.click();
    assert.equal(ui.copied, ui.preview.value);
    await ui.sessionCopy.click();
    assert.equal(ui.copied, ui.sessionText.textContent);
    assert.equal(ui.copied, `${home}/guide 를 읽고 ${html.match(/id="sessionText">([^<]+)/)[1]}`);
  }
});

const maxHost = 'a'.repeat(63) + '.' + 'b'.repeat(63) + '.' + 'c'.repeat(63) + '.' + 'd'.repeat(28);
test('accept valid DNS and port boundaries', () => {
  for (const host of ['0.a:1', 'one-2.test:65535', maxHost]) {
    assert.ok(page('https://' + host, '#a/b').preview.value.startsWith(`https://${host}/guide `));
  }
});

test('unsupported origins disable manual and session instructions instead of falling back', () => {
  const invalid = ['http://post.example.test', 'ftp://post.example.test',
    ...['localhost', '127.0.0.1', '[::1]', 'a..test', '.test', 'a.test.', 'a.2nd', '-a.test',
      'a-.test', 'a_b.test', 'a'.repeat(64) + '.test', maxHost + 'x', 'a.test:0'].map(h => 'https://' + h),
    ...['UP.test', '글.test'].map(hostname => ({protocol:'https:', origin:'https://' + hostname, hostname})),
    ...[':65536', ':abc', '/path', '@other.test'].map(s => ({protocol:'https:', origin:'https://a.test' + s, hostname:'a.test'})),
  ];
  for (const site of invalid) {
    const ui = page(site, '#lark/finch');
    assert.equal(ui.preview.value, '', site.origin || site);
    assert.equal(ui.copy.disabled, true);
    assert.equal(ui.sessionCopy.disabled, true);
    assert.ok(ui.error.textContent);
    ui.name.value = 'robin';
    ui.peer.value = 'raven';
    ui.name.input?.();
    assert.equal(ui.preview.value, '');
  }
});

// Preview fixtures only; the device, not this page, authenticates the signature.
function link(overrides = {}) {
  const claims = {kind:'invite', aud:origin, address:'raven.post.example.test',
    exp:Math.floor(Date.now() / 1000) + 600, ...overrides};
  const encode = data => Buffer.from(JSON.stringify(data)).toString('base64url');
  return `#link/${encode({alg:'EdDSA', typ:'muninn-link+jws'})}.${encode(claims)}.${'A'.repeat(86)}`;
}

test('preview invite, session and card on their own origin, including its port', () => {
  for (const kind of ['invite', 'session', 'card']) {
    const hash = link({kind});
    const ui = page(origin, hash);
    assert.equal(ui.peer.value, 'raven.post.example.test');
    assert.equal(ui.peer.readOnly, true);
    assert.equal(ui.track.hidden, kind === 'card');
    ui.name.value = 'robin';
    ui.name.input();
    assert.ok(ui.preview.value.startsWith(origin + '/guide '));
    assert.ok(ui.preview.value.endsWith(origin + '/' + hash));
    const action = kind === 'session' ? 'join-session' : 'join';
    assert.ok(ui.preview.value.includes(`node muninn-device.mjs ${action} robin raven.post.example.test`));
    assert.match(ui.preview.value, /표준입력/);
    if (kind !== 'card') {
      assert.match(ui.preview.value, /승인 대기.*확인/);
      assert.ok(ui.preview.value.includes(`muninn ${action} robin raven.post.example.test`));
    } else assert.ok(!ui.preview.value.includes('Python'));
    if (kind === 'session') assert.match(ui.preview.value, /세션.*첫 등록.*공개 지문/);
  }
});

test('only a permanent invite can add a username, after approval, keeping the last line', async () => {
  const hash=link();
  const ui=page(origin, hash);
  assert.equal(ui.usernameFields.hidden,false);
  ui.name.value='robin'; ui.name.input();
  await ui.checkName('sky-9');
  ui.runtime.value='python'; ui.runtime.change();
  assert.match(ui.preview.value,/muninn join robin .*승인.*net username sky-9/s);
  assert.doesNotMatch(ui.preview.value,/node muninn-device|net issue/);
  assert.ok(ui.preview.value.endsWith(origin+'/'+hash));
  ui.runtime.value='node'; ui.runtime.change();
  assert.match(ui.preview.value,/username robin sky-9/);
  assert.doesNotMatch(ui.preview.value,/muninn net|mjs issue/);
  ui.navigate(link({kind:'card'}));
  assert.ok(ui.usernameFields.hidden && !ui.username.value);
});

test('host choice narrows the command without changing the signed link or operation', async () => {
  for (const kind of ['invite','session','card']) {
    const hash = link({kind});
    const ui = page(origin, hash);
    assert.equal(ui.hostOptions?.hidden, false);
    ui.name.value = 'robin';
    ui.name.input();
    const args = `${kind === 'session' ? 'join-session' : 'join'} robin raven.post.example.test`;
    const storage = kind === 'session' ? 'temporary' : kind === 'invite' ? 'persistent' : 'existing';
    assert.equal(ui.storage.value, storage);
    ui.runtime.value = 'node'; ui.runtime.change();
    assert.equal(ui.command.textContent, `node muninn-device.mjs ${args}`);
    assert.ok(ui.preview.value.includes(ui.command.textContent));
    assert.doesNotMatch(ui.preview.value, /Python/);
    ui.runtime.value = 'python'; ui.runtime.change();
    if (kind === 'card') {
      assert.equal(ui.copy.disabled, true);
      assert.match(ui.error.textContent, /Node\.js/);
    } else {
      assert.equal(ui.command.textContent, `muninn ${args}`);
      await ui.copy.click();
      assert.ok(ui.copied.includes(ui.command.textContent));
      assert.ok(ui.copied.endsWith(origin + '/' + hash));
      assert.doesNotMatch(ui.copied, /node muninn-device/);
      if (kind === 'session') assert.match(ui.copied, /MUNINN_HOME/);
    }
    ui.runtime.value = 'node'; ui.runtime.change();
    ui.storage.value = kind === 'session' ? 'persistent' : 'temporary'; ui.storage.change();
    assert.equal(ui.copy.disabled, true);
    assert.equal(ui.preview.value, '');
    assert.equal(ui.command.textContent, '');
    assert.match(ui.error.textContent, kind === 'session' ? /일반 초대/ : /세션 첫 등록 초대/);
    ui.storage.value = storage; ui.storage.change();
    assert.equal(ui.copy.disabled, false);
    ui.runtime.value = 'none'; ui.runtime.change();
    assert.equal(ui.copy.disabled, true);
    assert.match(ui.error.textContent, /실행/);
    ui.navigate('#lark/finch');
    assert.equal(ui.hostOptions.hidden, true);
    assert.equal(ui.copy.disabled, false);
  }
});

function rejected(hash) {
  const ui = page(origin, link());
  ui.name.value = 'robin';
  ui.name.input();
  assert.equal(ui.copy.disabled, false);
  ui.navigate(hash);
  assert.equal(ui.name.value, '');
  assert.equal(ui.peer.value, '');
  assert.equal(ui.peer.readOnly, false);
  assert.equal(ui.copy.disabled, true);
  assert.equal(ui.preview.value, '');
  assert.equal(ui.track.hidden, true);
  assert.equal(ui.progress.textContent, '');
  assert.match(ui.error.textContent, /초대 링크/);
}

test('malformed #link fragments never become unsigned name pairs', () => {
  for (const hash of ['#link/abc', '#link/', '#link/abc/def', '#link/a.b.c', '#lark/finch%0Aextra']) rejected(hash);
});

test('reject links for another origin, a different port or an invalid peer', () => {
  for (const aud of ['https://other.example.test', 'https://post.example.test', origin + '/', 'http://post.example.test:8443']) rejected(link({aud}));
  for (const address of ['finch.other.example.test', 'raven.foo.post.example.test', 'raven.post.example.test:8443',
    'raven-.post.example.test', 'Raven.post.example.test', 'raven', null]) rejected(link({address}));
});

test('reject expired or malformed link claims', () => {
  for (const changes of [{kind:'unknown'}, {exp:1}, {exp:'9999999999'}, {exp:9999999999.5}]) rejected(link(changes));
});

test('file previews can copy default invitations without polling a server', async () => {
  const hash = link({aud:home, address:defaultPeer});
  const ui = page('file:///index.html', hash);
  assert.equal(ui.peer.value, defaultPeer);
  ui.name.value = 'lark';
  ui.name.input();
  assert.equal(ui.track.hidden, true);
  const before = ui.progress.textContent;
  await ui.copy.click();
  assert.equal(ui.copied, ui.preview.value);
  assert.equal(ui.copied.split('\n').at(-1), `링크: ${home}/${hash}`);
  assert.equal(ui.progress.textContent, before);
});

test('lookup a handle at the selected origin without treating it as proof', () => {
  const ui = page(origin, '#address');
  ui.name.value='luna'; ui.name.input();
  ui.peer.value='river/raven'; ui.peer.input();
  assert.match(ui.preview.value,/lookup luna river/);
  assert.ok(ui.preview.value.includes('지문') && !ui.preview.value.includes(home));
  ui.peer.value='river/luna'; ui.peer.input();
  assert.ok(ui.copy.disabled && !ui.preview.value);
});
