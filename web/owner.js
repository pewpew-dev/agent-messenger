'use strict';
const el=id=>document.getElementById(id);
const feedback=text=>{el('feedback').textContent=text};
const phase={pending:'승인 대기',approved:'승인됨',sent:'첫 메시지 도착',received:'수신 확인',reply:'답장 발송',complete:'왕복 확인',invalid:'검증 실패 · 승인할 수 없음'};
const reasons={
  malformed_item:'신청 정보의 형식이나 상태가 올바르지 않습니다.',
  fingerprint_mismatch:'신청 기기의 공개 키와 지문이 일치하지 않습니다.',
  claim_invalid:'신청 서명 또는 신청 대상이 올바르지 않습니다.',
  invitation_invalid:'초대 서명 또는 초대와 신청의 연결을 확인할 수 없습니다.',
  invitation_expired:'초대가 만료됐습니다. 기기 시각을 확인하세요.',
  peer_pin_mismatch:'저장된 지문과 다르고 재등록 근거가 없습니다.',
  previous_pin_mismatch:'저장된 지문과 만료된 세션의 이전 지문이 다릅니다. 원래 초대 기기와 홈을 확인하세요.',
  outbox_pending:'이전 기기 앞으로 미전송 메시지가 남았습니다. 발신함을 확인하세요.',
  decision_mismatch:'저장된 승인 기록과 신청 내용이 다릅니다.',
  progress_failed:'승인 또는 암호화 답장 진행 상태를 확인할 수 없습니다.'
};
const session=location.hash.slice(1)||sessionStorage.getItem('pair');
history.replaceState(null,'',location.pathname);
let last,dirty=false,working=false,polling=false,removedSelf=false,removal;
async function call(action,extra={}){
  const r=await fetch('/console',{method:'POST',redirect:'error',credentials:'omit',
    headers:{'Content-Type':'application/json','X-Muninn-Session':session},body:JSON.stringify({action,...extra})});
  if(!r.ok)throw Error();
  return r.json();
}
let controls;
function showQuota(quota){
  const invite=quota?.invites.remaining;
  const budget=invite===null?'username 초대 무제한':`username 초대 ${invite}/${quota?.invites.limit}회 남음`;
  el('quota').textContent=quota?`${quota.username} · ${budget} · 본인 연결 ${quota.agents.used}/${quota.agents.limit}개 · 잔여 ${quota.agents.remaining}개`:'';
  el('card').disabled=!controls.enabled;
  el('signInvite').disabled=el('invite').disabled=!controls.enabled;
  el('signSession').disabled=el('sessionInvite').disabled=!controls.enabled||!controls.sessions;
}
function show(data){
  sessionStorage.setItem('pair',session);
  const {address,items,settings,contacts}=data;
  el('address').textContent='내 주소 · '+address;
  if(data.portable)el('card').textContent='주소 카드 링크';
  controls={enabled:settings.enabled,sessions:data.session_invites};
  showQuota(data.quota);
  el('save').disabled=false;
  if(!dirty){
    el('mode').value=settings.mode;
    el('limit').value=settings.limit;
    el('enabled').checked=settings.enabled;
  }
  el('contacts').textContent=contacts.map(c=>c.address+(c.state==='accepted'?' · 수락':' · 대기')).join(', ')||'저장된 연락처가 없습니다.';
  const key=JSON.stringify([items,settings.enabled]);
  if(last===key)return;
  last=key;
  el('items').replaceChildren();
  if(!items.length)el('items').textContent='아직 연결 요청이 없습니다. 새 요청이 여기에 자동으로 표시됩니다.';
  for(const {address,fingerprint,id,stage,kind,link,inviter,claim_hash,reentry,reason} of items){
    const row=document.createElement('article');
    function add(tag,text){const n=document.createElement(tag);n.textContent=text;row.append(n);return n}
    const title={invite:'일반',session:'세션',card:'주소 카드'}[kind];
    add('span',(title?title+' · ':'')+(stage==='registered'?'등록만 됨 · 초대 신청 없음':phase[stage]||'상태 확인 필요'));
    if(stage==='invalid'){
      add('b',Object.hasOwn(reasons,reason)?`${reasons[reason]} (${reason})`:'신청을 확인할 수 없습니다.');
      add('small','미검증 정보 · 아래 값만으로 승인하지 마세요.');
    }
    if(id)add('small','신청 ID · '+id);
    if(address)add('b','상대 · '+address);
    if(fingerprint)add('code',fingerprint);
    if(stage==='registered')add('small','승인할 수 없습니다. 상대가 같은 홈에서 전체 초대 링크로 서명 신청을 마쳐야 합니다.');
    if(stage==='pending'){
      if(reentry)add('b','만료된 세션 재등록 · 승인하면 이 주소의 이전 지문을 새 지문으로 교체합니다.');
      add('small','상대에게 따로 받은 주소가 맞는지 확인하세요.');
      const label=add('label','상대가 알려 준 공개 지문');
      const pin=add('textarea','');pin.rows=3;
      label.htmlFor=pin.id='pin-'+id;
      pin.placeholder='64자리 전체 붙여넣기';
      pin.autocomplete='off';pin.spellcheck=false;
      const hint=add('small','');
      hint.setAttribute('role','status');
      const ok=add('button',reentry?'세션 재등록 승인':kind==='session'?'세션 첫 등록 승인 · 최대 7일':'이 기기 연결 승인');
      ok.disabled=true;
      pin.oninput=()=>{
        const match=pin.value.trim()===fingerprint;
        pin.setAttribute('aria-invalid',String(!!pin.value&&!match));
        hint.textContent=!pin.value?'':match?'지문이 일치합니다.':'지문이 일치하지 않습니다. 상대에게 다시 확인하세요.';
        ok.disabled=!settings.enabled||!match;
      };
      const target={address,fingerprint,id};
      if(link)Object.assign(target,{link,kind,inviter,claim_hash});
      ok.onclick=()=>{if(pin.value.trim()===fingerprint)act('approve',{target})};
    }
    el('items').append(row);
  }
}
function share({url,expires,qr,kind}){
  el('link').value=url;
  el('expiry').textContent=(kind==='card'?'주소 카드':kind==='session'?'세션 첫 등록 초대':'일회용 초대')+' · '+new Date(expires*1000).toLocaleString('ko-KR')+' 만료';
  el('share').hidden=false;
  const canvas=el('qr');canvas.hidden=!qr;
  if(!qr)return;
  const c=canvas.getContext('2d');
  canvas.width=canvas.height=qr.length*5;
  qr.forEach((row,y)=>row.forEach((bit,x)=>{c.fillStyle=bit?'#000':'#fff';c.fillRect(5*x,5*y,5,5)}));
}
async function act(action,extra){
  if(working)return;
  working=true;
  feedback('처리 중…');
  try{
    const data=await call(action,extra);
    if(action==='settings')dirty=false;
    if(data.signature){
      el('signature').value=data.signature;
      el('signedInvite').hidden=false;
      el('share').hidden=true;
      feedback((action==='sign-session'?'세션':'일반')+' 초대에 서명했습니다. 아직 발급되지 않았습니다.');
      return;
    }
    if(data.url){el('signedInvite').hidden=true;share(data);showQuota(data.quota)}else show(data);
    feedback(action==='settings'?'설정을 저장했습니다.':action==='approve'?'승인했습니다. 자동으로 답장을 확인합니다.':'공유할 링크를 확인하세요.');
  }catch{feedback('처리를 확인하지 못했습니다. 기기 연결과 현재 상태를 확인하세요.')}
  finally{working=false}
}
async function refresh(){
  if(working||polling||removedSelf)return;
  polling=true;
  try{
    const data=await call('state');
    if(!working){if(!last||el('feedback').dataset.retry)feedback('자동 갱신 중');delete el('feedback').dataset.retry;show(data)}
  }catch{feedback('연결을 확인할 수 없습니다. 다시 시도 중…');el('feedback').dataset.retry='1'}
  finally{polling=false}
}
el('signInvite').onclick=()=>act('sign-invite');
el('signSession').onclick=()=>act('sign-session');
el('copySignature').onclick=async()=>{
  try{await navigator.clipboard.writeText(el('signature').value);feedback('서명을 복사했습니다.')}
  catch{el('signature').select();feedback('선택된 서명을 직접 복사하세요.')}
};
el('invite').onclick=()=>act('invite');
el('sessionInvite').onclick=()=>act('session');
el('card').onclick=()=>act('card');
el('copyLink').onclick=async()=>{
  try{await navigator.clipboard.writeText(el('link').value);feedback('링크를 복사했습니다.')}
  catch{el('link').select();feedback('선택된 링크를 직접 복사하세요.')}
};
const form=document.querySelector('form');
form.oninput=()=>{dirty=true};
form.onsubmit=e=>{e.preventDefault();act('settings',{settings:{enabled:el('enabled').checked,mode:el('mode').value,limit:el('limit').valueAsNumber}})};
if(/^[0-9a-f]{64}$/.test(session)){refresh();setInterval(refresh,2000)}
else feedback('이 기기에서 소유자 콘솔을 다시 열어 주세요.');

// A preview is read separately and matched to the explicitly typed address and fingerprint.
const removalFeedback=text=>{el('remove-feedback').textContent=text};
function clearRemoval(){removal=null;el('remove-confirm').hidden=true;el('remove-submit').disabled=true;el('remove-text').value=''}
for(const id of ['remove-address','remove-pin'])el(id).oninput=clearRemoval;
el('remove-preview').onclick=async()=>{
  if(working||removedSelf)return;
  clearRemoval();
  const target=el('remove-address').value.trim(),pin=el('remove-pin').value.trim();
  if(!/^[a-f0-9]{64}$/.test(pin)){removalFeedback('64자리 공개 지문을 정확히 입력하세요.');return}
  working=true;
  try{
    const result=await call('unregister-preview',{removal:{target,pin}});
    if(result.address!==target||result.fingerprint!==pin||!result.intent)throw Error();
    removal=result;el('remove-target').textContent=target+' · '+pin;
    el('remove-confirm').hidden=false;removalFeedback('5분 이내에 주소와 지문을 대조하고 확인하세요.');
  }catch{removalFeedback('등록 해제 대상 또는 권한을 확인하지 못했습니다.')}
  finally{working=false}
};
el('remove-text').oninput=()=>{el('remove-submit').disabled=el('remove-text').value.trim()!=='UNREGISTER'||!removal};
el('remove-submit').onclick=async()=>{
  if(working||!removal||el('remove-text').value.trim()!=='UNREGISTER')return;
  const request={target:removal.address,pin:removal.fingerprint,intent:removal.intent,confirm:'UNREGISTER'};
  working=true;clearRemoval();
  try{
    const result=await call('unregister',{removal:request});
    if(!result.unregistered||result.address!==request.target||result.fingerprint!==request.pin)throw Error();
    removedSelf=el('address').textContent==='내 주소 · '+result.address;
    removalFeedback('등록 해제 완료 · '+result.address+' · 로컬 파일 유지');
    if(removedSelf){
      feedback('이 기기 등록 해제 완료');for(const button of document.querySelectorAll('button'))button.disabled=true;
    }
  }catch{removalFeedback('결과 미확인. 최신 서명된 명부를 다른 본인 기기에서 확인하세요.')}
  finally{working=false}
};
