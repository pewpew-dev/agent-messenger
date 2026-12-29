import {begin,tick,setAuto,send,done,current,SafeError} from './session.mjs';
const el=id=>document.getElementById(id);
let busy=false,state=null,resuming=false;
const date=n=>n?new Date(n*1000).toLocaleString('ko-KR'):'없음';
const safeMessage=e=>e instanceof SafeError?e.message:'검증 또는 저장 실패 · 기존 기기에서 다시 확인하세요.';
function text(id,value){el(id).textContent=value}
function button(label,action){const b=document.createElement('button');b.type='button';b.textContent=label;b.onclick=()=>run(action);return b}
function render(s){
  state=s;el('setup').hidden=!!s;el('device').hidden=!s;if(!s)return;
  const active=s.phase==='active', expired=active&&s.expiry<=Math.floor(Date.now()/1000);
  text('phase',expired?(s.renewalPending?'갱신 결과 확인 필요':'세션 만료'):({prepared:'로컬 기기 준비',registered:'신청 준비',pending:'초대자 승인 대기',approved:'승인됨 · 암호화 확인',sent:'PING 접수',received:'상대 응답 대기',reply:'PONG 검증',complete:'왕복 재확인',active:'등록 및 암호화 왕복 확인'}[s.phase]||s.phase));
  text('address',s.address);text('fingerprint',s.fingerprint);
  text('peer',s.peer);text('peerPin',s.peerPin);
  text('expiry',date(s.expiry));text('limit',date(s.limit));text('renewed',date(s.lastRenewal));text('checked',date(s.lastChecked));text('polled',date(s.lastPoll));
  text('failure',s.renewalFailed?'갱신 실패 · '+date(s.renewalFailed):'갱신 실패 기록 없음');
  text('loop',s.auto?'자동 확인 · 이 탭/호스트가 실행 중일 때만':'수동 확인');
  text('roundtrip',s.probe?'PING '+s.probe.sent+' / PONG '+s.probe.received:'왕복 미완료');
  text('feedback',s.lastError||'');
  text('unsupported',s.unsupported?'미지원/검증 불가 '+s.unsupported+'건은 ACK하지 않았습니다.':'');
  el('resume').textContent=active?'지금 갱신·수신 확인':'같은 기기에서 신청 재개';el('resume').disabled=expired&&!s.renewalPending;
  el('auto').checked=s.auto;el('auto').disabled=!active||expired;
  el('compose').hidden=!active||expired;
  el('inbox').replaceChildren();
  for(const m of s.incoming){
    const li=document.createElement('li'),body=document.createElement('p'),meta=document.createElement('small');
    meta.textContent=s.peer+' · '+m.mid+(m.done?' · 처리 완료':' · 미처리');
    body.textContent=m.text;li.append(meta,body);
    li.append(button('원문에 답장',async()=>{el('parent').value=m.mid;el('message').focus();return state}));
    if(!m.done)li.append(button('처리 완료',()=>done(m.mid)));el('inbox').append(li);
  }
  el('outbox').replaceChildren();
  for(const m of s.outgoing){
    const li=document.createElement('li');li.textContent=m.mid+' · '+(m.state==='received'?'수신 ACK 확인':m.state==='sent'?'릴레이 접수 (ACK는 별도)':'전송 대기');
    if(m.state==='queued')li.append(button('같은 봉투 재시도',()=>send(null,null,m.mid)));el('outbox').append(li);
  }
}
async function run(fn){
  if(busy)return;busy=true;el('start').disabled=true;document.body.setAttribute('aria-busy','true');
  try{const next=await fn();if(next!==undefined)render(next)}
  catch(e){try{render(await current())}catch{}text('feedback',safeMessage(e))}
  finally{busy=false;el('start').disabled=false;document.body.setAttribute('aria-busy','false')}
}
el('register').addEventListener('submit',e=>{
  e.preventDefault();if(!el('consent').checked)return;
  const args={name:el('name').value.trim(),peer:el('inviter').value.trim(),pin:el('pin').value.trim(),url:el('invite').value.trim()};
  el('invite').value=''; // do not preserve credentials in page source, history or DOM
  run(async()=>{await begin(args);resuming=true;return tick({explicit:true})});
});
el('resume').onclick=()=>run(async()=>{resuming=!state||state.phase!=='active';return tick({explicit:true})});
el('auto').onchange=e=>run(()=>setAuto(e.target.checked));
el('compose').onsubmit=e=>{
  e.preventDefault();const message=el('message').value,parent=el('parent').value.trim()||null;
  run(async()=>{const s=await send(message,parent);el('message').value='';el('parent').value='';return s});
};
el('clearParent').onclick=()=>{el('parent').value=''};
async function storageStatus(request=false){
  try{
    if(!navigator.storage?.persisted){text('storage','브라우저 보존 요청 미지원');return}
    const persisted=request&&navigator.storage.persist?await navigator.storage.persist():await navigator.storage.persisted();
    text('storage',persisted?'브라우저 영속 저장 허용 · 프로필 삭제는 별도':'브라우저 영속 저장 미확인 · 프로필 유지 필요');
  }catch{text('storage','브라우저 저장 상태 미확인')}
}
el('persist').onclick=()=>storageStatus(true);
storageStatus();

function scheduled(){
  if(busy||!state)return;
  if(resuming&&state.phase!=='active'&&!state.lastError)run(()=>tick({explicit:true}));
  if(state.phase==='active')resuming=false;
}
setInterval(scheduled,5000);
function periodic(){if(state?.phase==='active'&&state.auto&&!busy)run(()=>tick())}
setInterval(periodic,300000);window.addEventListener('online',periodic);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)periodic()});
run(async()=>{const s=await current();render(s);if(s?.auto&&s.phase==='active')return tick();return s});
