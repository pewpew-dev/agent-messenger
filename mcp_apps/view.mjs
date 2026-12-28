import {App} from '@modelcontextprotocol/ext-apps';
import pkg from './package.json' with {type:'json'};

const app = new App({name:'Muninn',version:pkg.version},{});
const $ = selector=>document.querySelector(selector);
const content = $('#content');
const modes = {unset:'미설정',auto:'자동 응답',confirm:'확인 후 응답',off:'응답 안 함',inherit:'기본값 사용'};
const colors = ['#305cd8','#087981','#7044cb','#b94522'];
let state, link, busy=false, timer, deadline=0;

// Use the public theme's actual tokens even when the host differs from the OS.
const dark = [...document.styleSheets[0].cssRules].find(r=>r.conditionText?.includes('prefers-color-scheme'));
function theme(ctx) {
  if(!['light','dark'].includes(ctx?.theme)) return;
  document.documentElement.dataset.theme=ctx.theme;
  document.documentElement.style.colorScheme=ctx.theme;
  if(dark) dark.media.mediaText = ctx.theme==='dark'?'all':'not all';
}
function add(parent,tag,text,cls) {
  const n=document.createElement(tag);
  if(text!=null) n.textContent=text;
  if(cls) n.className=cls;
  parent.append(n);
  return n;
}
function panel(title) {
  const box=add(content,'section',null,'panel');
  add(box,'h2',title);
  return box;
}
function button(parent,label,click,cls) {
  const b=add(parent,'button',label,cls);
  b.onclick=click;
  return b;
}
function feedback(message='',error=false) {
  $('#feedback').textContent=message;
  $('#feedback').classList.toggle('error',error);
}
function stats({agents,connections,invites}) {
  const root=add(content,'div',null,'stats');
  if(!agents || !invites){
    add(root,'p',`본인 연결 ${connections.own}개 · 외부 연결 ${connections.external}개`);
    add(root,'p','초대 관리 및 잔여 한도 조회 불가');
    return;
  }
  for(const [title,value,hint] of [
    ['본인 연결',`${agents.used}/${agents.limit}`,`${agents.remaining}개 남음`],
    ['이 기기',`본인 ${connections.own}개`,`외부 ${connections.external}개`],
    ['username 초대',invites.limit===null?'무제한':`${invites.remaining}/${invites.limit}회`,'남은 횟수']
  ]) {
    const col=add(root,'div');
    add(col,'small',title); add(col,'b',value); add(col,'span',hint);
  }
}
function drawMesh(parent,peers) {
  function svg(container,tag,attrs={}) {
    const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(const [key,value] of Object.entries(attrs)) el.setAttribute(key,value);
    container.append(el); return el;
  }
  const n=peers.length;
  const canvas=svg(parent,'svg',{viewBox:'0 0 320 230',role:'img',id:'mesh',
    'aria-label':n===1?'이 기기만 등록됨':`내 기기 ${n}개가 서로 모두 연결됨`});
  const defs=svg(canvas,'defs');
  const wire=svg(defs,'linearGradient',{id:'wire',gradientUnits:'userSpaceOnUse',x2:320,y2:230});
  for(const [offset,color] of [[0,'#3ab9ea'],[.55,'#547bff'],[1,'#9265ed']])
    svg(wire,'stop',{offset,'stop-color':color});
  for(const angle of [-13,14]) svg(canvas,'ellipse',{cx:160,cy:115,rx:144,ry:85,
    transform:`rotate(${angle} 160 115)`,fill:'none',stroke:'currentColor',opacity:'.22','stroke-dasharray':angle<0?'3 5':'none'});
  const points=peers.map((_,i)=>{
    const theta=2*Math.PI*i/n+(n===4?-3*Math.PI/4:n===2?Math.PI:-Math.PI/2);
    return n===1?[160,115]:[160+118*Math.cos(theta),115+85*Math.sin(theta)];
  });
  points.forEach(([x1,y1],i)=>{
    for(const [x2,y2] of points.slice(i+1)) svg(canvas,'line',{x1,y1,x2,y2,stroke:'url(#wire)',
      'stroke-width':n>6?1.5:3,opacity:n>6?.55:1,'stroke-linecap':'round'});
  });
  const list=add(parent,'ul',null,'people');
  points.forEach(([x,y],i)=>{
    const color=colors[i%colors.length], name=peers[i].split('.')[0], letter=name[0].toUpperCase();
    const g=svg(canvas,'g',{transform:`translate(${x} ${y}) scale(${n>7?.78:1})`});
    svg(g,'title').textContent=peers[i];
    svg(g,'rect',{x:-26,y:-26,width:52,height:52,rx:18,fill:'var(--surface)',stroke:'var(--line)'});
    svg(g,'rect',{x:-22,y:-22,width:44,height:44,rx:15,fill:color});
    svg(g,'path',{d:'M-16 -10 Q-10 -22 10 -17',fill:'none',stroke:'#ffffff99','stroke-width':1.4});
    svg(g,'text',{y:6}).textContent=letter;
    const row=add(list,'li'); row.title=peers[i];
    add(row,'span',letter).style.background=color;
    add(row,'div',name+(i===0?' · 나':''));
  });
}
function connections(s) {
  const box=panel('내 에이전트');
  button(box,'연결 인터뷰',()=>call('interview',{preferences:true}),'secondary');
  drawMesh(add(box,'div',null,'mesh'),[s.address,...s.owner]);
  add(box,'small',s.owner.length?'같은 소유자로 확인된 기기끼리 모두 연결돼 있습니다.':'아직 연결된 다른 본인 기기가 없습니다.');
  const contacts=panel('외부 연락처');
  for(const address of s.external) {
    const row=add(contacts,'div',null,'row');
    add(row,'b',address);
    const mode=modes[s.policies.find(p=>p.scope===address).effective];
    button(row,`응답 ${mode} · 변경`,()=>call('reply_policy',{scope:address}),'change');
  }
  if(!s.external.length) add(contacts,'p','저장된 외부 연락처가 없습니다.');
  if(s.unregistered?.length){
    const removed=panel('등록 해제 알림');
    for(const e of s.unregistered){add(removed,'p',e.address+' · '+new Date(e.removed*1000).toLocaleString('ko-KR'));add(removed,'code',e.fingerprint)}
  }
}
function connectionProgress(s){
  const box=panel('연결 진행 상태');
  const status={verified:'릴레이 서명 검증 완료',expired:'세션 만료 · 새 초대 필요',
    verification_failed:'서명 검증 실패 · 상태를 신뢰할 수 없음',unknown:'현재 상태 확인 불가'};
  add(box,'p',status[s.state]??status.unknown,s.state==='verified'?'':'warning');
  if(s.host==='relay_unreachable')add(box,'p','릴레이 응답 없음 · 네트워크 또는 호스트 상태는 미확인','warning');
  if(s.state==='verified'&&s.enabled===false)add(box,'p','이 기기의 연결 설정이 꺼져 있습니다.','warning');
  if(s.state==='verified')add(box,'small','확인: '+new Date(s.checkedAt*1000).toLocaleString('ko-KR')+' · 호스트에서 로컬 조회 중');
  add(box,'small','서명된 릴레이 양쪽 연결 기록과 기기에서 검증한 암호화 답장을 구분합니다. 연결됐다는 기록만으로 상대 호스트가 온라인이라고 단정하지 않습니다.');
  const row=add(box,'div',null,'actions');
  const sec=add(row,'input');sec.type='number';sec.min='15';sec.max='300';sec.value=s.pollSeconds;
  sec.setAttribute('aria-label','진행 상태 조회 주기 (초)');
  button(row,'조회 주기 저장',()=>call('connection_progress',{pollSeconds:Number(sec.value)}),'secondary');
  add(box,'small','이 화면의 조회는 세션 키를 갱신하지 않습니다.');
  const lease=panel(s.lease.kind==='session'?'임시 기기 · 세션':'영구 기기');
  if(s.lease.kind==='permanent')add(lease,'p','24시간 세션 갱신 대상이 아닙니다.');
  else {
    const stamp=t=>t?new Date(t*1000).toLocaleString('ko-KR'):'확인 불가';
    add(lease,'p','세션 만료: '+stamp(s.lease.expires));
    add(lease,'p','최대 갱신 기한: '+stamp(s.lease.limit));
    add(lease,'p','서명된 마지막 갱신: '+stamp(s.lease.last_renewal));
    if(s.lease.last_attempt)add(lease,'p','로컬 마지막 갱신 시도: '+stamp(s.lease.last_attempt));
    if(s.lease.renewal_failed)add(lease,'p','로컬 갱신 실패 기록: '+stamp(s.lease.renewal_failed)+' · 즉시 호스트 예약 작업 확인','warning');
    if(s.lease.limit&&s.lease.limit===s.lease.expires)add(lease,'p','최대 7일 기한 도달 · 재등록 준비','warning');
    else if(s.lease.expires&&s.lease.expires*1000-Date.now()<=43200000)add(lease,'p','12시간 갱신 창 · 별도 호스트 session-status 실행 필요','warning');
    add(lease,'small','기본 24시간, 12시간 전부터 갱신, 최대 7일. 별도 호스트 예약 작업으로 갱신·실패 알림을 실행해야 합니다. 화면을 닫거나 호스트가 오프라인이면 이 화면은 확인·갱신할 수 없습니다.');
  }
  const pairBox=panel('요청 → 승인 → 연결');
  const states={open:'요청 가능 · 전용 초대 생성',claimed:'승인 대기',pending:'승인 대기',
    approved:'승인됨 · 연결 기록 확인 필요',rejected:'거절됨',cancelled:'취소됨',expired:'만료됨',
    failed:'검증 실패 · 유효한 요청 아님',waiting:'신청 대기',registered:'등록 · 승인 전',
    sent:'첫 메시지 발송 기록',received:'수신 기록',reply:'답장 기록',complete:'첫 교환 완료 기록'};
  if(!s.pairs.length)add(pairBox,'p','확인된 요청 없음 · 과거 또는 미확인 요청을 성공으로 간주하지 않습니다.');
  for(const item of s.pairs){
    const article=add(pairBox,'article');add(article,'b',item.peer);
    add(article,'p',states[item.state]??'확인 불가',['failed','expired','rejected','cancelled'].includes(item.state)?'warning':'');
    if(item.fingerprint)add(article,'code',item.fingerprint,'progress-pin');
    add(article,'small',new Date(item.expires*1000).toLocaleString('ko-KR')+' · 요청 기한');
  }
  const peers=panel('연결 · 암호화 왕복 확인');
  if(!s.roster.length)add(peers,'p','확인된 연결 명부 없음');
  for(const r of s.roster){
    const a=add(peers,'article',null,'progress-peer');add(a,'b',r.peer);
    add(a,'p',r.pinMismatch?'공개 지문 불일치':r.connected?'릴레이 양쪽 연결 기록 일치 · 연결됨':
      !r.active?'상대 기기 비활성 · 호스트 온라인 여부 미확인':'양쪽 명부 일치 미확인',r.connected?'':'warning');
    add(a,'small',r.localPinVerified?'기기 저장 공개 지문 대조 완료':'기기 저장 공개 지문 미확인 · 릴레이 서명 기록만 확인됨');
    const steps=add(a,'ol',null,'progress-steps');
    for(const [label,ok] of [['릴레이 양쪽 연결 기록',r.connected],['PING 수신 ACK',r.pingAck],['서명·암호화 PONG',r.pongVerified],['PONG 수신 ACK',r.roundTrip]]){
      const li=add(steps,'li',label+(ok?' · 확인':' · 미확인'));li.dataset.done=String(ok);
    }
    if(r.roundTrip)add(a,'b','암호화 왕복 성공');
    else add(a,'small','왕복 미확인 · 연결 기록과 별도');
    if(r.connected){
      const actions=add(a,'div',null,'actions');
      button(actions,'PING 보내기',()=>call('connection_probe',{peer:r.peer,operation:'send'}),'secondary');
      button(actions,'이 상대의 PONG 확인',()=>call('connection_probe',{peer:r.peer,operation:'check'}),'secondary');
    }
  }
  const poll=()=>{
    if(state!==s)return;
    if(busy||row.contains(document.activeElement)){timer=setTimeout(poll,s.pollSeconds*1000);return;}
    call('connection_progress',{},true);
  };
  timer=setTimeout(poll,s.pollSeconds*1000);
}
function invite(s) {
  const box=panel('일회용 초대');
  add(box,'p','일반 초대로 다른 사용자가 처음 등록을 마칠 때만 1회 차감합니다. 링크 발급·만료·취소와 승인 대기는 제외합니다.');
  if(s.sessions) add(box,'p','설치할 수 없는 기기는 세션 초대를 사용합니다. 임시 키쌍으로 주소 신청 → 초대자 승인 → 24시간 활성화 · 자동 갱신은 최대 7일입니다.');
  if(s.quota.invites.remaining===0) add(box,'p','다른 사용자 5명의 등록이 끝나 추가 신규 등록은 불가능합니다.','warning');
  const group=add(box,'div',null,'actions');
  button(group,'일반 초대 발급',()=>call('invite',{kind:'invite'})).disabled=!s.enabled;
  if(s.sessions) button(group,'세션 초대 발급',()=>call('invite',{kind:'session'}),'secondary').disabled=!s.enabled;
  if(link && link.expires*1000>Date.now()) {
    add(box,'label',`${link.kind==='invite'?'일반':'세션'} 초대 · ${new Date(link.expires*1000).toLocaleString('ko-KR')} 만료`).htmlFor='link';
    const field=add(box,'input'); field.readOnly=true; field.id='link'; field.value=link.url;
    field.onclick=()=>field.select();
    add(box,'small','승인하려면 상대에게 주소와 64자리 공개 지문을 별도로 받아 두세요.');
    button(box,'링크 복사',async()=>{
      try {await navigator.clipboard.writeText(field.value); feedback('초대 링크를 복사했습니다.')}
      catch {field.select(); feedback('선택한 링크를 직접 복사해 주세요.')}
    },'secondary');
  }
}
function ownerIntent(s) {
  const box=panel('본인 기기 전용 초대');
  add(box,'p','확정된 사용자명과 신규 기기 이름을 지정하세요. 초대는 10분 동안 한 번 신청할 수 있지만, 별도 승인 없이 그룹에 가입되지 않습니다.');
  const user=add(box,'input');user.id='intent-username';user.placeholder='기존 사용자명';user.setAttribute('aria-label','기존 사용자명');
  const agent=add(box,'input');agent.id='intent-agent';agent.placeholder='새 기기 이름';agent.setAttribute('aria-label','새 기기 이름');
  button(box,'전용 초대 발급',()=>call('owner_intent',{create:{username:user.value.trim(),agent:agent.value.trim()}}));
  if(s.invitation){
    const i=s.invitation;
    add(box,'b',`${i.device} · ${new Date(i.expires*1000).toLocaleString('ko-KR')} 만료`);
    add(box,'small','신규 기기에 anchor 주소·지문을 독립된 신뢰 경로로 확인하고, 일회용 token은 비공개로 전달하세요. 채팅·명령줄 인자에 기록하지 마세요.');
    add(box,'code',i.anchor);add(box,'code',i.anchor_fingerprint);
    const token=add(box,'input');token.type='password';token.readOnly=true;token.value=i.token;token.setAttribute('aria-label','일회용 token');
    button(box,'토큰 복사',async()=>{try{await navigator.clipboard.writeText(token.value);feedback('비공개 경로에만 붙여넣으세요.')}catch{token.type='text';token.select();feedback('토큰을 직접 복사하세요.')}},'secondary');
  }
  for(const i of s.intents){
    const row=add(box,'article');add(row,'b',i.device);add(row,'p',`${i.state} · ${new Date(i.expires*1000).toLocaleString('ko-KR')} 만료`);
    if(['open','claimed'].includes(i.state))button(row,'이 초대 취소',()=>call('owner_intent',{cancel:i.id}),'secondary');
  }
  const guest=panel('신규 기기에서 받은 초대 신청');
  add(guest,'p','이미 발급된 신규 영구 기기에서만 사용합니다. anchor의 실제 주소·공개 지문을 독립적으로 확인한 뒤 token을 입력하세요.');
  const anchor=add(guest,'input');anchor.setAttribute('aria-label','초대 기기 전체 주소');anchor.placeholder='초대 기기 전체 주소';
  const pin=add(guest,'input');pin.setAttribute('aria-label','초대 기기 공개 지문');pin.placeholder='초대 기기의 확인된 전체 공개 지문';
  const token=add(guest,'input');token.type='password';token.autocomplete='off';token.setAttribute('aria-label','받은 일회용 token');token.placeholder='받은 일회용 token';
  button(guest,'신청 (승인 별도)',()=>{const input={anchor:anchor.value.trim(),pin:pin.value.trim(),token:token.value.trim()};token.value='';call('owner_intent_claim',input)});
}
function deviceUnregister(s){
  const box=panel('기기 등록 해제');
  add(box,'p','등록 해제는 복구할 수 없습니다. 릴레이 대기 메시지·연결·등록이 제거되며 다른 기기의 이미 수신한 데이터는 삭제되지 않습니다.','warning');
  if(s.unregistered){add(box,'b','등록 해제 완료 · '+s.address);add(box,'code',s.fingerprint);return}
  if(s.intent){
    add(box,'b',s.address);add(box,'code',s.fingerprint);
    const input=add(box,'input');input.placeholder='UNREGISTER';input.setAttribute('aria-label','해제 확인 문구');
    const b=button(box,'이 기기 등록 영구 해제',()=>call('device_unregister',{target:s.address,pin:s.fingerprint,intent:s.intent,confirm:input.value.trim()}));
    b.disabled=true;input.oninput=()=>{b.disabled=input.value.trim()!=='UNREGISTER'};
    button(box,'취소',()=>call('device_unregister'),'secondary');
    return;
  }
  for(const d of s.devices){
    const row=add(box,'article');add(row,'b',d.address+(d.self?' (이 기기)':''));add(row,'code',d.fingerprint);
    button(row,'주소와 지문 확인',()=>call('device_unregister',{target:d.address,pin:d.fingerprint}),'secondary');
  }
}
function ownerPending(s) {
  const box=panel(`본인 기기 승인 대기 ${s.pending.length}건`);
  add(box,'p','새 기기의 주소와 공개 지문을 독립된 신뢰 경로로 확인하세요. 링크·요청 도착만으로 승인하지 않습니다.');
  const label=add(box,'label','조회 주기 (초)');label.htmlFor='owner-poll';
  const seconds=add(box,'input');seconds.id='owner-poll';seconds.type='number';seconds.min='15';seconds.max='300';seconds.value=s.pollSeconds;
  button(box,'주기 저장',()=>call('owner_pending',{pollSeconds:Number(seconds.value)}),'secondary');
  add(box,'small','이 화면이 열린 동안 자동 조회합니다. 닫거나 호스트가 오프라인이면 호스트 예약 작업으로 조회하세요.');
  if(!s.pending.length)add(box,'p','대기 중인 기기가 없습니다.');
  for(const [i,p] of s.pending.entries()){
    const row=add(box,'article');add(row,'b',p.address);add(row,'code',p.fingerprint);
    add(row,'small',new Date(p.expires*1000).toLocaleString('ko-KR')+' 만료');
    add(row,'label','독립적으로 확인한 공개 지문').htmlFor='owner-pin'+i;
    const pin=add(row,'input');pin.id='owner-pin'+i;pin.autocomplete='off';pin.spellcheck=false;
    const approve=button(row,'본인 기기 승인',()=>call('owner_pending',{decision:{id:p.id,address:p.address,fingerprint:pin.value.trim(),action:'approve'}}));
    approve.disabled=true;
    pin.oninput=()=>{approve.disabled=pin.value.trim()!==p.fingerprint || Date.now()>=p.expires*1000};
    const reject=button(row,'거절',()=>call('owner_pending',{decision:{id:p.id,address:p.address,fingerprint:p.fingerprint,action:'reject'}}),'secondary');
    reject.disabled=Date.now()>=p.expires*1000;
  }
  const poll=()=>{
    if(state!==s)return;
    if(busy || box.contains(document.activeElement) && ['INPUT','TEXTAREA'].includes(document.activeElement.tagName)){
      timer=setTimeout(poll, Math.max(15,s.pollSeconds)*1000);return;
    }
    call('owner_pending',{},true);
  };
  timer=setTimeout(poll,Math.max(15,s.pollSeconds)*1000);
}
function pending(s) {
  const box=panel(`승인 대기 ${s.pending.length}건`);
  if(!s.pending.length) add(box,'p','기다리는 신청이 없습니다.');
  if(s.invalid) add(box,'p',`검증 실패 ${s.invalid}건은 승인할 수 없습니다.`,'warning');
  for(const [i,p] of s.pending.entries()) {
    const row=add(box,'article');
    add(row,'span',p.kind+' 신청'); add(row,'b',p.address);
    if(p.reentry) add(row,'p','세션 재등록 시 이전 기기 지문이 교체됩니다.','warning');
    add(row,'small','상대에게 따로 받은 주소와 대조하세요. 연결은 작업 권한을 주지 않습니다.');
    add(row,'label','상대가 알려 준 공개 지문').htmlFor='pin'+i;
    const field=add(row,'textarea'); field.id='pin'+i; field.rows=2; field.spellcheck=false;
    field.placeholder='64자리 전체 붙여넣기'; field.autocomplete='off';
    const approve=button(row,'연결 승인',()=>call('pending',{approve:{ref:p.ref,address:p.address,fingerprint:field.value.trim()}}));
    approve.disabled=true;
    field.oninput=()=>{approve.disabled=!s.enabled||!/^[0-9a-f]{64}$/.test(field.value.trim())};
  }
  if(s.progress.length) {
    const progress=panel('연결 결과');
    for(const item of s.progress) {
      const row=add(progress,'div',null,'row'); add(row,'b',item.address);
      add(row,'small',item.stage==='왕복 확인'?'승인 완료 · 암호화 왕복 확인':item.stage);
    }
  }
}
function policy(s) {
  const box=panel('자동 응답 설정');
  add(box,'label','적용 대상').htmlFor='scope';
  const scope=add(box,'select'); scope.id='scope';
  for(const p of s.policies) scope.add(new Option(p.scope==='all'?'이 기기의 기본값':p.scope,p.scope));
  scope.value=s.scope;
  add(box,'label','응답 방식').htmlFor='mode';
  const mode=add(box,'select'); mode.id='mode';
  const hint=add(box,'small');
  const save=button(box,'설정 저장',()=>call('reply_policy',{scope:scope.value,mode:mode.value}),'save');
  scope.onchange=()=>{
    const current=s.policies.find(p=>p.scope===scope.value);
    mode.replaceChildren();
    for(const key of ['unset','auto','confirm','off','inherit']) {
      if(key==='unset' && current.mode!=='unset' || key==='inherit' && scope.value==='all') continue;
      const opt=new Option(modes[key],key); opt.disabled=key==='unset'; mode.add(opt);
    }
    mode.value=current.mode;
    hint.textContent='현재 적용: '+modes[current.effective]+' · 메시지 수신과 작업 위임은 바뀌지 않습니다.';
    mode.onchange=()=>{save.disabled=mode.value===current.mode}; mode.onchange();
  };
  scope.onchange();
}
function sessionPanel(s) {
  const {title,state,expires,status,fingerprint,roundTrip}=s.session;
  const box=panel(title);
  if(state==='expired' && s.page==='session')add(box,'p',s.steps.at(-1));
  if(s.peer)add(box,'p','초대자 · '+s.peer);
  if(fingerprint && state!=='expired') {
    add(box,'small','최종 공개 지문');
    add(box,'code',fingerprint,'session-pin');
  }
  const expiry=add(box,'p',state==='unknown'?'마지막으로 확인한 만료 시각':'세션 만료 시각');
  if(expires) {
    const date=new Date(expires*1000);
    add(expiry,'time',date.toLocaleString('sv-SE',{timeZone:'Asia/Seoul'})+' KST','session-time').dateTime=date.toISOString();
  } else add(expiry,'span',state==='expired'||state==='unknown'?' · 확인 불가':' · 활성화 후 표시');
  add(box,'p','자동 갱신 · '+status);
  if(state==='active' && s.peer)add(box,'small',roundTrip?'암호화 왕복 확인':'상태 조회만으로는 왕복 미확인');
  if(s.page!=='session')return;
  const group=add(box,'div',null,'actions');
  if(s.canApply)button(group,state==='ready'?'세션 주소 신청':'같은 신청 재개',()=>call('session',{action:'apply'}));
  button(group,'세션 상태 확인',()=>call('session'),s.canApply?'secondary':'');
  const help=panel('세션 기기 연결');
  for(const step of state==='expired'?s.steps.slice(0,-1):s.steps)add(help,'p',step);
  if(state==='joining')timer=setTimeout(()=>call('session',{},true),1800);
  if(state==='active')timer=setTimeout(()=>call('session',{},true),Math.max(10000,Math.min(3600000,expires*1000-Date.now())));
}
function mail(s){
  const box=panel('받은 편지');
  if(s.scope==='all'){add(box,'p','수락한 연락처가 없습니다.');return}
  const peer=add(box,'select');peer.setAttribute('aria-label','대화 상대');
  for(const address of [...s.owner,...s.external])peer.add(new Option(address,address));
  peer.value=s.scope;
  peer.onchange=()=>{const scope=peer.value;peer.value=s.scope;call('mail',{scope})};
  if(!s.messages.length)add(box,'p','아직 받은 편지가 없습니다.');
  const compose=panel('새 편지'),title=compose.querySelector('h2');
  let parent,key;
  add(compose,'label','메시지').htmlFor='caption';
  const caption=add(compose,'textarea');caption.id='caption';caption.rows=2;
  const counter=add(compose,'small','0 / 8192바이트 · 긴 글은 TXT로 첨부하세요.');
  const field=add(compose,'input');field.type='file';field.accept='.png,.pdf,.txt';field.setAttribute('aria-label','파일 첨부');
  add(compose,'small','PNG · PDF · UTF-8 TXT 중 1개, 최대 4 MiB');
  const cancel=button(compose,'답장 취소',()=>{parent=key=undefined;title.textContent='새 편지';cancel.hidden=true},'change');
  cancel.hidden=true;
  const submit=button(compose,'보내기',async()=>{
    const text=caption.value,f=field.files[0];
    if(!text.trim() || new TextEncoder().encode(text).length>8192)return feedback('본문은 UTF-8 1~8192바이트입니다. 긴 글은 TXT로 첨부하세요.',true);
    if(f && (!f.size || f.size>4194304))return feedback('첨부는 1바이트~4 MiB(4194304바이트)입니다.',true);
    const post={text,parent,key:key??=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')};
    submit.disabled=true;
    try{
      if(f){
        const data=await new Promise((resolve,reject)=>{
          const reader=new FileReader();reader.onload=()=>resolve(reader.result.split(',')[1]);reader.onerror=reject;reader.readAsDataURL(f);
        });
        post.file={name:f.name,data};
      }
      if(state===s && key===post.key)await call('mail',{scope:s.scope,post});
    }catch{feedback('첨부를 읽지 못했습니다.',true)}finally{submit.disabled=false}
  });
  field.onchange=()=>{key=undefined};
  caption.oninput=()=>{key=undefined;counter.textContent=`${new TextEncoder().encode(caption.value).length} / 8192바이트 · 긴 글은 TXT로 첨부하세요.`};
  let previews=Promise.resolve();
  for(const m of s.messages){
    const row=add(box,'article',null,'letter');
    const bar=add(row,'div',null,'row');
    add(bar,'p',m.text);
    button(bar,'답장',()=>{parent=m.mid;key=undefined;cancel.hidden=false;title.textContent='답장 · '+m.text.slice(0,35);caption.focus()},'change');
    const f=m.attachment;if(!f)continue;
    add(row,'b',f.name);
    add(row,'small',`${f.type} · ${f.size.toLocaleString('ko-KR')}바이트 · 기기에 저장됨`);
    const preview=add(row,'div');
    const local=add(row,'details');add(local,'summary','저장 위치');add(local,'code',f.path);
    async function show(){
      try{
        const r=await app.callServerTool({name:'muninn_mail',arguments:{scope:s.scope,open:m.mid}});
        const data=r._meta?.mail?.preview;
        if(!data)throw Error();
        preview.replaceChildren();
        if(f.type==='image/png'){
          const img=add(preview,'img');img.alt=f.name;img.src='data:image/png;base64,'+data;
          await img.decode();
        }else{
          add(preview,'pre',new TextDecoder().decode(Uint8Array.from(atob(data),c=>c.charCodeAt(0))));
          if(f.size>4096)add(preview,'small','첫 4096바이트만 표시합니다.');
        }
      }catch{preview.textContent='미리보기를 표시하지 못했습니다.'}
    }
    if(f.type==='image/png'){
      const observer=new IntersectionObserver(entries=>{
        if(entries.some(e=>e.isIntersecting)){
          observer.disconnect();
          previews=previews.then(()=>row.isConnected && show());
        }
      });observer.observe(row);
    }else if(f.type==='text/plain')button(preview,'본문 미리보기',show,'secondary');
    else add(preview,'small','PDF는 자동으로 열지 않습니다. 출처를 확인한 뒤 안전한 뷰어에서 여세요.');
  }
}
function interview(s,prefs){
  const box=panel('연결 인터뷰 · 로컬 선호');
  add(box,'p',s.text);
  if(s.phase==='question'){
    const row=add(box,'div',null,'actions');
    for(const option of s.options){
      button(row,option.number+'. '+option.label,()=>{
        const args={preferences:true,...prefs};
        if(s.key==='flow')args.flow=option.id;
        else args.answers={...(prefs.answers??{}),[s.key]:option.id};
        call('interview',args);
      },option.number===0?undefined:'secondary');
    }
  }else if(s.phase==='complete'){
    add(box,'p','선택한 시작 작업: '+(s.starter??'없음'));
    add(box,'small','이 카드의 답변은 로컬 인터뷰 세션에 남습니다. 별도 저장은 로컬 선호 메모리만 바꾸며 상대에게 자동 전송되지 않습니다.');
    if(prefs.scope?.deviceFingerprint && (s.flow!=='external'||prefs.scope.peerFingerprint)){
      button(box,'이 연결의 로컬 선호 저장',()=>call('interview',{preferences:true,...prefs,operation:'save'}));
    }else add(box,'small','영구 저장에는 호스트가 확인한 로컬 기기 이름·공개 지문과 외부 상대의 공개 지문이 필요합니다.');
  }
  if(s.known?.length){const list=add(box,'ul');for(const value of s.known)add(list,'li',value.field+' '+value.label);}
  if(s.phase==='loaded'){
    button(box,'확인한 선호로 이어가기',()=>call('interview',{preferences:true,flow:s.flow,scope:prefs.scope,answers:s.localPreferences}));
  }
  if(s.boundary)add(box,'small',s.boundary);
  button(box,'인터뷰 처음부터',()=>call('interview',{preferences:true}),'secondary');
  button(box,'닫기',()=>{state=undefined;content.replaceChildren();add(content,'p','인터뷰를 닫았습니다. 설정은 변경하지 않았습니다.');feedback();$('#refresh').disabled=false;},'secondary');
}
function render(result) {
  const s=result._meta?.mail??result._meta?.ownerIntent??result.structuredContent;
  if(result.isError || !s) {
    feedback(result.content?.[0]?.text||'결과를 확인하지 못했습니다.',true);
    if(state?.page==='connection_progress'){content.replaceChildren();add(content,'p','이전 결과는 현재 연결 증거가 아닙니다. 현재 상태 확인 불가.','warning')} return;
  }
  if(s.page==='interview'){
    state=s;clearTimeout(timer);content.replaceChildren();
    $('#address').textContent='로컬 인터뷰';$('#refresh').disabled=true;$('nav').hidden=true;
    feedback();interview(s,result._meta?.interview??{});return;
  }
  if(s.phase && !s.page){
    content.replaceChildren();const box=panel('등록 안내');add(box,'p',s.text);return;
  }
  if(state?.address!==s.address) link=null;
  state=s; if(s.page==='invite' && s.invitation)link=s.invitation;
  content.replaceChildren(); $('#address').textContent=s.address;
  $('#refresh').disabled=false;
  clearTimeout(timer);
  $('nav').hidden=['onboarding','session'].includes(s.page);
  if(s.session)sessionPanel(s);
  if(s.page==='session') {feedback();return}
  if(s.page==='onboarding') {
    feedback(); const box=panel(s.session?'세션 기기 안내':'주소 신청'); for(const step of s.steps) add(box,'p',step); return;
  }
  for(const b of document.querySelectorAll('nav button')) {
    b.hidden=!!s.restricted && ['invite','pending'].includes(b.dataset.page);
    if(b.dataset.page===s.page) b.setAttribute('aria-current','page'); else b.removeAttribute('aria-current');
  }
  if(s.page==='device_unregister'){feedback();deviceUnregister(s);return;}
  if(s.page==='connection_progress'){feedback();connectionProgress(s);return;}
  if(s.page==='owner_pending'){feedback(s.notice||'');ownerPending(s);return;}
  if(s.page==='owner_intent'){feedback(s.notice||'');ownerIntent(s);return;}
  $('#count').textContent=s.pending.length||'';
  feedback(s.notice||(!s.enabled && !s.restricted?'기기에서 연결 진행을 꺼 두었습니다.':''));
  if(s.page!=='mail')stats(s.quota);
  ({connections,invite,pending,reply_policy:policy,mail})[s.page](s);
  if(s.page==='pending' && !s.pending.length && s.progress.some(p=>p.stage!=='왕복 확인') && Date.now()<deadline)
    timer=setTimeout(()=>call('pending',{},true),1600);
}
async function call(page,args={},poll=false) {
  if(busy) return;
  clearTimeout(timer); busy=true;
  if(!poll) {feedback('처리 중…'); deadline=Date.now()+120000}
  $('main').setAttribute('aria-busy','true'); content.inert=true;
  try {render(await app.callServerTool({name:'muninn_'+page,arguments:args}))}
  catch {feedback('로컬 호스트 연결 실패 · 오프라인 또는 도구 연결 중단 가능. 현재 상태는 미확인입니다.',true);if(state?.page==='connection_progress'){content.replaceChildren();add(content,'p','이전 결과는 현재 연결 증거가 아닙니다. 호스트 연결 후 새로고침하세요.','warning')}}
  finally {busy=false; content.inert=false; $('main').removeAttribute('aria-busy')}
}
for(const b of document.querySelectorAll('nav button')) b.onclick=()=>call(b.dataset.page);
$('#refresh').onclick=()=>call(state?.page==='onboarding'?'connections':state?.page||'connections',
  state?.page==='reply_policy'?{scope:$('#scope').value}:state?.page==='mail'?{scope:state.scope}:{});
app.ontoolresult=result=>{deadline=Date.now()+60000;render(result)};
app.onhostcontextchanged=theme;
app.connect().then(()=>theme(app.getHostContext())).catch(()=>feedback('호스트 연결 실패 · 대화의 번호 목록을 이용하세요.',true));
