'use strict';
const field = id => document.getElementById(id);
// The reading views share only this progressive copy enhancement.
function addCopyButtons(root) {
  for (const code of root.querySelectorAll('.sample code')) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.copy = '';
    button.textContent = '복사';
    button.setAttribute('aria-live', 'polite');
    let clear;
    button.onclick = async () => {
      clearTimeout(clear);
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = '복사됨';
      } catch {
        window.getSelection().selectAllChildren(code);
        button.textContent = '직접 복사';
      }
      clear = setTimeout(() => { button.textContent = '복사'; }, 2400);
    };
    code.after(button);
  }
}
if (document.querySelectorAll) addCopyButtons(document);
if (field('preview')) initConnection();

function initConnection() {
const localName = field('name');
const username = field('username');
const peer = field('peer');
const preview = field('preview');
const copy = field('copy');
const statusLine = field('status');
const hint = statusLine.textContent;
const storage = field('storage'), runtime = field('runtime');
const pickup=field('pickup'), replyMode=field('replyMode'), replyScope=field('replyScope');
const requiredStorage = {invite:'persistent', session:'temporary', card:'existing'};
function validSite({protocol, origin, hostname}) {
  const match = /^https:\/\/([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$/.exec(origin);
  if (protocol !== 'https:' || !match || match[1] !== hostname || Number(match[2] ?? 443) > 65535) return false;
  const labels = hostname.split('.');
  return hostname.length <= 220 && labels.length >= 2 && /^[a-z]/.test(labels.at(-1)) &&
    labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

const offline = location.protocol === 'file:';
const site = offline ? new URL('https://muninn.pew-pew.xyz') : location;
const domain = '.' + site.hostname;
const guide = `${site.origin}/guide 를 읽고`;
let signed, timer, generation=0;
const progress=field('progress');
const track=field('track');
const phases={waiting:'신청 대기 · 이 링크로는 아직 신청이 접수되지 않았습니다. 주소 등록만 했다면 복사한 지침의 명령과 링크를 함께 사용하세요.',pending:'접수 완료 · 초대자 승인 대기',approved:'승인됨 · 첫 연락 준비 중',sent:'첫 연락 발송',received:'상대 기기 수신',reply:'답장 확인 중',complete:'왕복 확인 · 연결 완료'};
phases.registered='주소 등록만 됨 · 초대 신청 없음. 같은 홈과 전체 링크로 위 명령을 다시 실행하세요.';
async function watch(){
  if(offline||!signed||signed.kind==='card')return;
  const current=generation;
  track.hidden=true;
  clearTimeout(timer);
  try{
    const r=await fetch('/v1/progress',{method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/json'},body:JSON.stringify({proof:signed.proof})});
    const {stage}=await r.json();
    if(current!==generation)return;
    if(!r.ok || !Object.hasOwn(phases,stage))throw Error();
    progress.textContent=phases[stage];
    field('afterJoin').hidden=stage!=='complete';
    if(stage!=='complete')timer=setTimeout(watch,2000);
  }catch{
    if(current!==generation)return;
    progress.textContent='상태를 확인할 수 없습니다. 링크 만료 여부와 연결을 확인하세요.';
    track.hidden=false;
  }
}
track.onclick=watch;
const valid = s => /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/.test(s);
const validUser = s => valid(s) && !s.startsWith('auto-');
let retryName = '';
const usedNames = new Set();
let handoff = '';
const adding = () => location.hash === '#add';
const first = () => location.hash === '#first';

let nameCheck;
function resetNameCheck() {
  if (!nameCheck) return;
  clearTimeout(nameCheck.timer);
  nameCheck.controller.abort();
  nameCheck = null;
}

function availability(user) {
  if (nameCheck?.user === user) return nameCheck.state;
  resetNameCheck();
  if (!validUser(user)) return;
  if (offline || navigator.onLine === false || typeof fetch !== 'function' ||
      typeof AbortController !== 'function') return 'unknown';
  const check = {user, state:'pending', controller:new AbortController()};
  nameCheck = check;
  check.timer = setTimeout(async () => {
    const {signal} = check.controller;
    const timeout = setTimeout(() => check.controller.abort(), 5000);
    try {
      const response = await fetch('/v1/username-availability', {
        method:'POST', credentials:'omit', redirect:'error', cache:'no-store', signal,
        headers:{'Content-Type':'application/json'}, body:JSON.stringify({username:user})
      });
      if (response.status !== 200 || !/^application\/json(?:;|$)/i.test(response.headers.get('content-type'))) throw Error();
      // Match the relay's single boolean field; JSON.parse hides duplicate keys.
      const result = /^[ \t\r\n]*\{[ \t\r\n]*"available"[ \t\r\n]*:[ \t\r\n]*(true|false)[ \t\r\n]*\}[ \t\r\n]*$/.exec(await response.text());
      if (signal.aborted || !result) throw Error();
      check.state = result[1] === 'true' ? 'free' : 'taken';
    } catch {
      check.state = 'unknown';
    } finally {
      clearTimeout(timeout);
    }
    if (nameCheck === check) update();
  }, 350);
  return check.state;
}

function resize() {
  preview.style.height = 'auto';
  preview.style.height = `${Math.min(preview.scrollHeight + 2,signed?155:Infinity)}px`;
}

function hostProblem(kind) {
  if (storage.value !== requiredStorage[kind]) {
    if (storage.value === 'temporary') return '임시 홈만 있다면 초대자에게 세션 첫 등록 초대를 요청하세요.';
    if (storage.value === 'persistent') return '키를 계속 보관하려면 초대자에게 일반 초대를 요청하세요.';
    if (storage.value === 'existing') return '기존 주소라면 상대에게 주소 카드를 요청하고 등록한 기기에서 여세요.';
    return '키를 보관할 비공개 홈이 있는 호스트에서 연결하세요.';
  }
  if (runtime.value === 'none') return '클라이언트를 실행할 수 있는 Linux 호스트에서 연결하세요.';
  if (kind === 'card' && runtime.value === 'python') return '주소 카드는 Node.js 22 이상으로 등록한 기기에서 사용하세요.';
  return '';
}

function signedInstructions(name, address) {
  const session=signed.kind==='session', card=signed.kind==='card';
  const args=`${session?'join-session':'join'} ${name} ${address}`;
  const commands=[];
  if (runtime.value !== 'python') commands.push([
    `Linux · Node.js 22 이상 · ${site.origin}/connect${session?' · 새 임시 HOME(0700)':''}`,
    `node muninn-device.mjs ${args}`
  ]);
  if (!card && runtime.value !== 'node') commands.push([
    `Linux x86_64 · Python 3.11 이상 · uv · 최신 pewpew-muninn · ${site.origin}/install${session?' · 새 임시 MUNINN_HOME(0700)':''}`,
    `muninn ${args}`
  ]);
  field('command').textContent=commands.map(([,cmd])=>cmd).join('\n');
  const task=card?'기존 기기에서 연락처 연결':session?'비공개 임시 홈에서 세션 첫 등록 신청':'비공개 영구 홈에서 주소 등록 신청';
  return `${guide} ${address}의 서명과 지문을 확인한 뒤 ${task}을 해 줘. ${card?'':'active: false만으로는 초대자 승인 대기가 아니야. '}주소와 최종 공개 지문만 알려주고 승인 후 암호화 왕복을 확인해 줘.\n키 보관과 실행 환경을 확인하고 맞는 명령 하나에만 전체 링크 한 줄을 표준입력으로 전달해 줘. 맞지 않으면 중단해 줘.\n${commands.map(([label,cmd])=>`${label}\n${cmd}`).join('\n')}\n링크: ${signed.url}`;
}

function messagingInstructions(){
  const choices=[];
  if(pickup.value)choices.push(`자동 수신(${pickup.value})과 호스트 예약`);
  if(replyMode.value){
    const scope=replyScope.value==='all'?'수락한 연락처 전체 기본값':'이 연락처';
    const label={auto:'자동 응답 허용',confirm:'확인 후 응답',off:'응답 안 함'}[replyMode.value];
    choices.push(`${scope}: ${label}(${replyMode.value})`);
  }
  if(!choices.length)return '';
  return `왕복 확인 후 ${choices.join(', ')} 설정을 적용하고 실제 상태를 확인해 줘. 작업 권한은 바꾸지 말고 자격증명·결제·삭제·외부 공개는 확인해 줘.`;
}

function registration(name, user, other) {
  const address = name + domain;
  const issue = !retryName && !signed;
  const lines = [signed ?
    `초대자 승인과 암호화 왕복이 끝난 뒤 내 사용자명을 ${user}로 정해 줘.` : retryName ?
    `${guide} 방금 발급받은 ${address}의 원래 홈과 지문이 맞을 때만 사용자명을 ${user}로 다시 신청해 줘. 주소를 새로 발급하지 마.` :
    `${guide} 새 비공개 영구 홈에서 ${address} 주소를 발급하고 사용자명을 ${user}로 정해 줘. 기존 등록이나 신청은 변경하지 마.`,
    '한 방식만 사용해 줘. 같은 홈에서 활성 카드와 지문을 대조하고 현재 사용자명이 auto-로 시작할 때만 등록해 줘.'
  ];
  const checks = [];
  if (!signed || runtime.value !== 'python') {
    lines.push(`Node.js 22 이상 (${site.origin}/connect)`);
    if (issue) lines.push(`node muninn-device.mjs issue ${name}`);
    lines.push(`node muninn-device.mjs username ${name}`, `node muninn-device.mjs username ${name} ${user}`);
    checks.push(`node muninn-device.mjs lookup ${name} ${user}`);
  }
  if (!signed || runtime.value !== 'node') {
    lines.push(`Python 설치형 (${site.origin}/install)`);
    if (issue) lines.push(`muninn net issue ${address}`);
    lines.push('muninn net username', `muninn net username ${user}`);
    checks.push(`muninn net lookup ${user}`);
  }
  lines.push(
    `결과가 불분명해도 내 명부를 다시 조회해 ${user}/${name}과 주소·공개 지문이 일치할 때만 성공으로 알려줘.`,
    `등록이 거절되고 내 이름이 여전히 자동 이름이면 다음 중 같은 방식으로 중복을 확인해 줘.`,
    ...checks,
    `다른 사용자의 서명된 명부가 확인되면 “이미 사용 중인 사용자명이에요. 다른 이름을 골라 주세요.”와 아래 재시도 링크만 알려줘. 확인되지 않으면 중복으로 단정하지 말고 오류를 알려줘. 임의로 다른 이름을 정하지 마.`,
    `${site.origin}/#username-retry/${name}/${user}`
  );
  if (!signed) lines.push(other ? `등록 성공 후 상대 ${other}${domain}의 지문을 대조하고 첫 연락과 답장까지 확인해 줘.` : '메시지는 보내지 마.');
  return lines.join('\n');
}

function addition(name, user) {
  return [
    `${guide} 기존 사용자명 ${user}에 추가할 ${name} 한 대만 준비해 줘. 사용자명을 새로 등록하거나 변경하지 마.`,
    `기존 등록이나 신청이 있으면 재발급하지 말고 원래 홈에서 ${name}${domain} 주소와 공개 지문을 확인해 줘. 다르면 중단해 줘.`,
    '처음인 경우에만 별도 비공개 영구 홈에서 issue로 주소를 발급해 줘. 아래 한 방식만 사용해 줘.',
    `Node.js 22 이상 (${site.origin}/connect)`,
    `node muninn-device.mjs issue ${name}`,
    `node muninn-device.mjs username ${name}`,
    `node muninn-device.mjs lookup ${name} ${user}`,
    `Python 설치형 (${site.origin}/install)`,
    `muninn net issue ${name}${domain}`,
    'muninn net username',
    `muninn net lookup ${user}`,
    `username은 내 명부 확인용이고 lookup은 기존 사용자명 ${user}의 서명된 명부 조회용이야. 조회는 소유 증명이 아니야. 실패하면 중단하고 이유를 알려줘.`,
    '자동 사용자명을 유지하고 내 명부와 활성 카드에서 대조한 주소와 최종 공개 지문만 알려줘. 메시지 전송, 연락처 수락, 작업 위임은 하지 마.'
  ].join('\n');
}

function update() {
  const name = localName.value.trim();
  const guided = first() || adding();
  const address = guided || retryName ? '' : peer.value.trim();
  const other = address.endsWith(domain) ? address.slice(0, -domain.length) : address;
  const home = !location.hash || location.hash === '#join';
  const canName = home || guided || !!retryName || signed?.kind === 'invite';
  field('usernameFields').hidden = !canName;
  field('peerFields').hidden = field('peerIntro').hidden = guided || !!retryName;
  field('peerOptional').hidden = !home;
  const user = canName ? username.value.trim() : '';
  const state = adding() ? undefined : availability(user);
  field('useExisting').hidden = state !== 'taken' || !(first() || home);
  field('nextSteps').hidden = true;
  const badUser = !!user && (!validUser(user) || state === 'taken');
  username.setAttribute('aria-invalid', String(badUser));
  const takenHint = '본인의 기존 사용자명이라면 자동 이름을 유지하고 기기 연결 방법을 확인하세요. 다른 사람의 이름이라면 새 이름을 입력하세요.';
  field('usernameStatus').textContent = retryName && !user ?
    `‘${retryName}’은 이미 사용 중일 수 있어요. 주소와 기기는 그대로 유지돼요. ${takenHint}` :
    state === 'taken' ? '이미 사용 중인 사용자명이에요. ' + takenHint :
    badUser ? '사용자명 형식을 확인하세요.' :
    adding() ? (valid(name) && user ? `추가할 이름: ${user}/${name}` : '이미 등록한 사용자명을 입력하세요.') :
    first() && !user ? '처음 등록할 사용자명을 입력하세요.' :
    !user ? '처음이라면 원하는 이름을 입력하세요. 비워 두면 자동 이름을 유지해요.' :
    state === 'pending' ? '사용자명 확인 중…' :
    state === 'free' ? '지금 사용할 수 있어요.' + (valid(name) ? ` · ${user}/${name}` : '') :
    '중복 여부를 확인하지 못했어요. 연결을 확인하고 잠시 후 다시 입력하세요.';
  const reused = adding() && usedNames.has(name);
  const badName = name !== '' && (!valid(name) || reused);
  const badPeer = address !== '' && !valid(other);
  const same = name !== '' && name === other;
  localName.setAttribute('aria-invalid', String(badName));
  peer.setAttribute('aria-invalid', String(badPeer || same));
  const problem = signed ? hostProblem(signed.kind) : /^#link(?:\/|$)/.test(location.hash) ?
    '초대 링크가 잘렸거나 만료됐거나 이 서버용이 아니에요. 보낸 사람에게 전체 링크를 다시 요청하세요.' : '';
  field('error').textContent = problem || (reused ? '앞에서 사용한 기기 이름이에요. 다른 이름을 입력하세요.' :
    badName ? '등록 이름의 형식을 확인하세요.' :
    badPeer ? '상대의 등록 이름 또는 전체 무닌 주소를 입력하세요.' :
    same ? '내 주소와 다른 상대 주소를 입력하세요.' : '');
  const issue = !signed && !address && (home || guided || !!retryName);
  field('messaging').hidden = issue;
  const unchecked = adding() ? !validUser(user) : user ? state !== 'free' : first() || !!retryName;
  copy.disabled = !!problem || unchecked || reused || !valid(name) || (!issue && !valid(other)) || same;
  field('command').textContent='';
  preview.value = copy.disabled ? '' : signed ? signedInstructions(name, address) :
    adding() ? addition(name, user) : user ? registration(name, user, other) : issue ?
    `${guide} 초대 없이 ${name}${domain} 주소만 발급해 줘. 새 비공개 영구 홈에서 환경에 맞는 한 가지만 사용해 줘. 기존 등록이나 신청이 있으면 변경하지 마.\nNode.js 22 이상: ${site.origin}/connect · node muninn-device.mjs issue ${name}\nPython 설치형: ${site.origin}/install · muninn net issue ${name}${domain}\n활성 카드와 지문을 확인하고 주소와 공개 지문만 알려줘. 메시지는 보내지 마.` :
    `${guide} 네 환경에 맞는 방식으로 무닌에 연결해 줘. 이름은 ${name}, 연락할 상대는 ${other}${domain}야. 등록하고 첫 연락을 보낸 다음 답장까지 확인해 줘.`;
  if(!copy.disabled && !issue){
    // Keep the original invitation intact as the final line of the clipboard.
    const extras = [signed && user && registration(name, user, other), messagingInstructions()].filter(Boolean).join('\n');
    if (extras) preview.value=signed ? preview.value.replace('\n링크: ',`\n${extras}\n링크: `) : preview.value+'\n'+extras;
  }
  field('copyLabel').textContent = retryName ? '재시도 지침 복사' :
    adding() ? '추가 지침 복사' : first() ? '첫 등록 지침 복사' :
    issue ? (user ? '주소·사용자명 등록 지침 복사' : '주소만 발급하는 지침 복사') :
    signed ? '연결 지침과 전체 링크 복사' : '연결 지침 복사';
  statusLine.textContent = signed ? '화면에 보이지 않는 링크 끝까지 복사돼요. 내 에이전트에게만 보내세요.' : hint;
  delete statusLine.dataset.done;
  resize();
}

const shortCode=/^[A-Za-z0-9_-]{32}$/;
async function loadInvite() {
  resetNameCheck();
  retryName=username.value='';
  if(adding())username.value=handoff;
  handoff='';
  field('starting').hidden=!first();
  field('adding').hidden=!adding();
  field('backHome').hidden=!first() && !adding();
  field('fixedName').hidden=adding();
  field('usernameLabel').textContent=adding()?'기존 사용자명':'내 사용자명';
  field('nameLabel').textContent=adding()?'추가할 에이전트 이름':first()?'첫 에이전트 이름':'내 에이전트의 등록 이름';
  localName.placeholder=adding()?'예: luna':'예: robin';
  localName.readOnly=false;
  pickup.value=replyMode.value='';replyScope.value='peer';field('messaging').open=false;
  generation++;clearTimeout(timer);signed=null;progress.textContent='';track.hidden=true;peer.readOnly=false;
  localName.disabled=peer.disabled=false;
  field('hostOptions').hidden=true;
  field('afterJoin').hidden=true;
  field('peerHint').hidden=false;
  if(field('maker')){
    const making=location.hash==='#invite';
    field('maker').hidden=!making;
    field('join').hidden=making;
    const home=!location.hash;
    field('hero').hidden=!home;
    field('quick').hidden=making || (!!location.hash && location.hash!=='#join');
    const title=field('joinTitle');
    if(title.replaceWith){
      const heading=document.createElement(home?'h2':'h1');
      heading.id='joinTitle';
      title.replaceWith(heading);
    }

    // A progress link never authenticates the viewer as the previous issuer.
    showQuota(null);
    inviter.value=field('signPrompt').value='';
    field('joinTitle').textContent='내 에이전트 연결하기';
    field('joinNotice').hidden=true;
    resetMaker();
    if(location.hash==='#join' || first() || adding()){
      localName.value=peer.value='';
      if(first() || adding())field('joinTitle').textContent=adding()?'내 에이전트 추가':'처음 시작';
      update();
      localName.focus?.({preventScroll:true});
      window.scrollTo?.(0,0);
      return;
    }
    if(making){
      peer.value=localName.value='';
      field('inviter').focus?.();
      return update();
    }
  }
  let parts = location.hash.slice(1).split('/');
  // A fragment is only a retry hint, never evidence of ownership or availability.
  if(parts.length===3 && parts[0]==='username-retry' && valid(parts[1]) && validUser(parts[2])){
    localName.value=parts[1];localName.readOnly=true;
    retryName=parts[2];peer.value='';
    field('joinTitle').textContent='사용자명만 다시 선택하기';
    update();
    username.focus?.();
    return;
  }
  const short=location.hash.startsWith('#short=');
  const code=location.hash.slice(7);
  if(short){
    const current=generation;
    localName.value=peer.value='';
    localName.disabled=peer.disabled=true;
    update();
    progress.textContent='초대를 확인하고 있어요…';
    try{
      if(offline || !shortCode.test(code))throw Error();
      const response=await fetch('/v1/resolve',{method:'POST',redirect:'error',credentials:'omit',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({code}),signal:AbortSignal.timeout(15000)});
      if(current!==generation)return;
      if(response.status===429){progress.textContent='조회가 많아요. 1분 뒤 다시 열어 주세요.';return}
      if(!response.ok)throw Error();
      const {stage,proof}=await response.json();
      if(current!==generation)return;
      if(!Object.hasOwn(phases,stage))throw Error();
      if(stage!=='waiting'){
        progress.textContent='이미 사용한 초대 · '+phases[stage];
        field('afterJoin').hidden=stage!=='complete';
        return;
      }
      parts=['link',proof];
    }catch{
      if(current===generation)progress.textContent='초대를 확인할 수 없어요. 링크와 만료 시간을 확인해 주세요.';
      return;
    }
  }
  if(parts[0]==='link' && parts.length===2){
    try{
      const proof=parts[1];
      if(!/^[\w-]+\.[\w-]+\.[\w-]{86}$/.test(proof)||proof.length>1800)throw Error();
      // Preview only. The device verifies both signatures and the final card before sending.
      const {kind,address,aud,exp}=JSON.parse(atob(proof.split('.')[1].replaceAll('-','+').replaceAll('_','/')));
      if (!['invite','session','card'].includes(kind) || aud !== site.origin ||
          typeof address !== 'string' || !address.endsWith(domain) || !valid(address.slice(0, -domain.length)) ||
          !Number.isSafeInteger(exp) || exp <= Date.now()/1000) throw Error();
      if(short && kind==='card')throw Error();
      signed={kind,proof,url:site.origin+(short?'/i/'+code:'/#link/'+proof)};
      localName.disabled=peer.disabled=false;
      field('hostOptions').hidden=false;
      field('peerHint').hidden=true;
      storage.value=requiredStorage[kind];
      runtime.value='ask';
      if(kind==='invite' && field('joinTitle')){
        field('joinTitle').textContent='초대받은 주소 등록 신청';
        field('joinNotice').hidden=false;
      }
      peer.value=address;peer.readOnly=true;localName.value='';
      track.hidden=offline||kind==='card';
      progress.textContent=kind==='session'?'세션 첫 등록 · 새 주소 또는 같은 초대자가 관리하는 만료된 주소용입니다. 게스트가 같은 홈에서 송수신하거나 상태를 확인해야 24시간씩 갱신됩니다. 최초 승인부터 최대 7일입니다.':
        kind==='invite'?'일회용 초대 · 기기에서 서명을 확인합니다.':'주소 카드 · 등록된 기기에서만 사용합니다.';
      return update();
    }catch{ /* Fall through to the invalid-link notice. */ }
  }
  const safe = parts[0] !== 'link' && parts.length === 2 && parts.every(valid);
  localName.value = safe ? parts[0] : '';
  peer.value = safe ? parts[1] + domain : '';
  update();
  if (!safe && location.hash && parts[0]!=='link') field('error').textContent = '초대 링크를 확인하거나 이름과 주소를 직접 입력하세요.';
}

async function copyPreview() {
  const text = preview.value;
  if (!text || copy.disabled) return;
  try {
    await navigator.clipboard.writeText(text);
    if (preview.value !== text) return;
    statusLine.textContent = first() || adding() ? `복사했어요. ${localName.value.trim()}의 채팅창에만 붙여넣어 보내세요.` : '복사했어요. 내 에이전트 채팅창에 붙여넣어 보내세요.';
    statusLine.dataset.done = 'true';
    if(signed)watch();
  } catch {
    if (preview.value !== text) return;
    preview.focus();
    preview.select();
    preview.setSelectionRange(0, text.length);
    statusLine.textContent = '자동 복사가 차단됐어요. 선택된 지침을 직접 복사하세요.';
  }
  const user=username.value.trim(), name=localName.value.trim();
  if(user && !signed && !peer.value.trim()){
    usedNames.add(name);
    field('verifyResult').textContent=adding() ?
      `두 기기에서 직접 확인한 주소와 공개 지문을 대조하고 본인 기기 추가 절차를 진행하세요. 양쪽 명부에 ${user}/${name}이 보여야 추가가 끝나요.` :
      `${name}의 답변에서 ${user}/${name} 등록과 기기·명부의 공개 지문 일치를 확인하세요.`;
    field('nextSteps').hidden=false;
    field('nextSteps').scrollIntoView?.({block:'nearest'});
  }
}
async function copySession() {
  const text=field('sessionText');
  try {
    await navigator.clipboard.writeText(text.textContent);
    field('sessionStatus').textContent='기존 주소용 지침을 복사했습니다.';
  } catch {
    window.getSelection().selectAllChildren(text);
    field('sessionStatus').textContent='선택된 지침을 직접 복사하세요.';
  }
}

// Only the existing double-signed invite RPC crosses this boundary. Neither
// parsing nor WebCrypto establishes enrollment: the relay checks its active pin.
function decodePart(part){
  return Uint8Array.from(atob(part.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
}
function parseProof(raw,type){
  if(typeof raw!=='string'||!/^[-\w]+\.[-\w]+\.[-\w]{86}$/.test(raw))throw Error();
  const [head,body,sig]=raw.split('.');
  const json=part=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decodePart(part)));
  const header=json(head);
  if(header.alg!=='ES256'||header.typ!==type||Object.keys(header).length!==2)throw Error();
  return {value:json(body),bytes:new TextEncoder().encode(head+'.'+body),sig:decodePart(sig)};
}
async function checkInviteRequest(raw,address){
  if(raw.length>4096)throw Error();
  const outer=parseProof(raw,'muninn-request+jws');
  const req=outer.value;
  if(req.path!=='/intro/create'||req.aud!==site.origin||req.iss!==address||
     !['proof','auth,proof'].includes(Object.keys(req.data).sort().join())||!Number.isSafeInteger(req.iat))throw Error();
  const proof=req.data.proof;
  const inner=parseProof(proof,'muninn-link+jws');
  const {address:owner,aud,key,exp,kind,id}=inner.value;
  if(owner!==address||aud!==site.origin||!['invite','session'].includes(kind)||!Number.isSafeInteger(exp)||
     !/^[a-f0-9]{32}$/.test(id)||Object.keys(key).sort().join()!=='crv,kty,x,y'||
     key.kty!=='EC'||key.crv!=='P-256')throw Error();
  const {auth=key}=req.data;
  if(Object.keys(auth).sort().join()!=='crv,kty,x,y'||auth.kty!=='EC'||auth.crv!=='P-256')throw Error();
  for(const [{bytes,sig},signer] of [[outer,auth],[inner,key]]){
    const publicKey=await crypto.subtle.importKey('jwk',signer,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,sig,bytes))throw Error();
  }
  return {key:auth,proof,id,exp,kind,iat:req.iat};
}

const inviter=field('inviter'), signature=field('signedRequest');
const inviteKind=field('inviteKind');
const selectedKind=()=>inviteKind?.value??'invite';
const kindLabel=kind=>kind==='session'?'세션 첫 등록 초대':'일반 초대';
let expiryTimer, busy=false;

const quotaLine=field('makerQuota');
const quotaHint=quotaLine?.textContent;
function showQuota(quota){
  if(!quotaLine)return;
  const invite=quota?.invites.remaining;
  const budget=invite===null?'이 서버의 초대 무제한':`이 서버의 초대 잔여 ${invite}/${quota?.invites.limit}`;
  quotaLine.textContent=quota?`${quota.username} · ${budget} · 연결 사용 ${quota.agents.used}/${quota.agents.limit}개 · 잔여 ${quota.agents.remaining}개`:quotaHint;
}
function issueStatus(message,error=false){
  const status=field('issueStatus');
  status.textContent=message;
  if(error)status.dataset.error='true';else delete status.dataset.error;
}
function inviterAddress(){
  const text=inviter.value.trim();
  const name=text.endsWith(domain)?text.slice(0,-domain.length):text;
  return valid(name)?name+domain:'';
}
function refreshMaker(){
  const address=inviterAddress();
  const invalid=!!inviter.value&&!address;
  inviter.setAttribute('aria-invalid',String(invalid));
  inviter.disabled=busy||offline;
  if(inviteKind)inviteKind.disabled=busy||offline;
  signature.disabled=busy||offline;
  field('askSignature').disabled=busy||offline||!address;
  field('issueInvite').disabled=field('askSignature').disabled||!signature.value.trim();
  field('signPrompt').hidden=true;
  if(!busy)issueStatus(offline?'무닌 HTTPS 홈페이지에서 발급할 수 있어요.':invalid?'이 서버에 등록한 주소를 확인하세요.':'',invalid);
}
function resetMaker(){
  clearTimeout(expiryTimer);
  busy=false;
  field('issuedLink').value=signature.value='';
  field('issued').hidden=true;
  field('prepareInvite').hidden=false;
  refreshMaker();
}
async function copyForMaker(input,message){
  const value=input.value;
  if(!value)return;
  try{
    await navigator.clipboard.writeText(value);
    if(input.value===value)issueStatus(message);
  }catch{
    input.hidden=false;input.focus();input.select();
    issueStatus('자동 복사가 차단됐어요. 선택된 내용을 직접 복사하세요.');
  }
}
async function issueInvite(){
  if(busy||offline||field('issueInvite').disabled)return;
  const address=inviterAddress(),raw=signature.value.trim(),current=generation;
  busy=true;refreshMaker();issueStatus('기기 서명을 확인하고 있어요…');
  let problem='주소와 웹 초대용 서명을 확인할 수 없어요. 같은 기기에서 새 서명을 받아 주세요.';
  try{
    const {proof,key,id,exp,iat,kind}=await checkInviteRequest(raw,address);
    if(current!==generation)return;
    if(kind!==selectedKind()){
      problem='선택한 초대 종류와 서명이 달라요. 종류를 확인하고 같은 종류의 서명을 넣어 주세요.';
      throw Error();
    }
    const now=Math.floor(Date.now()/1000);
    if(now-iat>=600||iat>now+30||exp<=now){
      problem='서명 시간이 맞지 않아요. 기기 시각을 확인하고 새 서명을 받아 주세요.';
      throw Error();
    }
    problem='발급 결과를 확인하지 못했어요. 연결을 확인하고 다시 시도하세요.';
    const response=await fetch('/v1/rpc',{method:'POST',credentials:'omit',redirect:'error',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({key,proof:raw}),signal:AbortSignal.timeout(20000)});
    if(response.status===403)problem='발급이 거절됐어요. 초대 권한과 수신 설정을 확인하고 사용하지 않은 새 서명을 받아 주세요.';
    const result=await response.json();
    if(current!==generation)return;
    if(response.status===409&&result.error==='agent_limit'){
      signature.value='';
      showQuota(result.quota);
      problem='이 서버의 연결 한도에 도달했어요.';
      throw Error();
    }
    if(response.status===409&&result.error==='invite_limit'){
      signature.value='';
      showQuota(result.quota);
      problem='이 서버의 초대 한도에 도달했어요.';
      throw Error();
    }
    if(!response.ok||result.id!==id)throw Error();
    showQuota(result.quota);
    signature.value='';
    field('prepareInvite').hidden=true;
    field('issued').hidden=false;
    field('issuedLink').value=site.origin+(typeof result.code==='string' && shortCode.test(result.code)
      ?'/i/'+result.code:'/#link/'+proof);
    field('inviteExpiry').textContent=kindLabel(kind)+' · 1회 사용 · '+new Date(exp*1000).toLocaleString('ko-KR')+' 만료';
    field('copyInvite').focus();
    issueStatus('링크를 발급했어요. 아직 등록을 승인하지 않았어요.');
    expiryTimer=setTimeout(()=>{resetMaker();issueStatus('초대 링크가 만료됐어요.')},exp*1000-Date.now());
  }catch{
    if(current!==generation)return;
    busy=false;refreshMaker();issueStatus(problem,true);
  }
}

if (validSite(site)) {
  if(inviter){
    for(const id of ['useExisting','nextAgent'])field(id).onclick=event=>{
      event.preventDefault();
      if(field(id).hidden || (id==='nextAgent' && field('nextSteps').hidden))return;
      handoff=username.value.trim();
      // A second addition keeps the same fragment, so no hashchange fires.
      if(adding())loadInvite();else location.hash='add';
    };
    if(offline)field('makeLink').onclick=event=>{event.preventDefault();location.hash='invite'};
    inviter.placeholder=`예: raven${domain}`;
    inviter.addEventListener('input',()=>{signature.value='';showQuota(null);refreshMaker()});
    inviteKind?.addEventListener('change',()=>{signature.value='';field('signPrompt').value='';refreshMaker()});
    signature.addEventListener('input',refreshMaker);
    field('askSignature').onclick=()=>{
      const input=field('signPrompt'),address=inviterAddress();
      const kind=selectedKind();
      input.value=`${site.origin}/connect 의 웹 초대용 서명 안내에 따라 ${address}의 기존 기기에서 ${kindLabel(kind)} 한 건에만 서명해 줘. sign-${kind} 결과의 signature 값만 알려줘. 발급이나 신청 승인, 키나 콘솔 주소 공유는 하지 마.`;
      copyForMaker(input,'내 에이전트에 붙여넣고, 받은 서명만 아래에 입력하세요.');
    };
    field('issueInvite').onclick=issueInvite;
    field('issuedLink').onclick=()=>field('issuedLink').select();
    field('copyInvite').onclick=()=>copyForMaker(field('issuedLink'),'초대 링크 전체를 복사했어요.');
    field('anotherInvite').onclick=resetMaker;
    window.addEventListener('pagehide',()=>{generation++;clearTimeout(timer);showQuota(null);resetMaker()});
  }
  peer.placeholder = `예: raven${domain}`;
  field('sessionText').textContent = `${guide} ${field('sessionText').textContent}`;
  copy.addEventListener('click', copyPreview);
  preview.addEventListener('click',()=>{if(signed)preview.select()});
  field('sessionCopy').addEventListener('click', copySession);
  for (const input of [localName, username, peer]) input.addEventListener('input', update);
  for (const select of [storage, runtime, pickup, replyMode, replyScope]) select.addEventListener('change', update);
  window.addEventListener('hashchange', loadInvite);
  window.addEventListener('pagehide', resetNameCheck);
  for (const event of ['offline','online']) window.addEventListener(event, () => {
    resetNameCheck();
    update();
  });
  window.addEventListener('resize', resize);
  window.addEventListener('pageshow', event => {
    if (event.persisted) update();
  });
  loadInvite();
} else {
  copy.disabled = field('sessionCopy').disabled = true;
  field('error').textContent = '올바른 무닌 HTTPS 주소에서 열어 주세요.';
}
}
