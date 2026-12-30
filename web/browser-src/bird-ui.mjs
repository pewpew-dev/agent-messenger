import {browserClaim,randomID,time} from '../../portable/bird.mjs';
import {runProbe,probeGuard,TEST_LIMIT,RpcUnavailable} from './bird-probe.mjs';
const $=id=>document.getElementById(id);
let session=null,busy=false,closed=false,pending=null,probeController=null,probeDeadline=null;
const batchOut=new Map(),batchReads=new Map();
const batchPending=()=>[...batchOut.values()].some(x=>!x.sent);
const feedback=t=>{$('feedback').textContent=t};
const origin=location.origin;
function rpcFactory(address,key,signer){
  return async (path,data)=>{
    if(!isSecureContext||!origin.startsWith('https://')||location.origin!==origin)throw Error('HTTPS required');
    if(probeController)probeGuard(probeController.signal,probeDeadline);
    const proof=await signer('muninn-request+jws',{iss:address,aud:origin,path,data,iat:time(),jti:randomID()});
    if(probeController)probeGuard(probeController.signal,probeDeadline);
    const deadline=Math.max(1,(probeDeadline-time())*1000);
    const timeout=AbortSignal.timeout(probeController?Math.min(20000,deadline):20000);
    const signal=probeController?AbortSignal.any([timeout,probeController.signal]):timeout;
    let res;
    try{
      res=await fetch('/v1/rpc',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({key,proof}),signal});
    }catch(e){
      if(probeController)probeGuard(probeController.signal,probeDeadline);
      if(e.name==='TypeError'||e.name==='TimeoutError'||e.name==='AbortError')throw new RpcUnavailable('Network unavailable');
      throw e;
    }
    if(res.status===429||res.status>=500){
      const value=res.headers.get('Retry-After'),seconds=value?Number(value):NaN;
      const ms=Number.isFinite(seconds)?seconds*1000:value?Date.parse(value)-Date.now():0;
      throw new RpcUnavailable('Relay temporarily unavailable',Number.isFinite(ms)?Math.max(0,ms):0);
    }
    if(!res.ok)throw Error('RPC failed');
    try{return await res.json()}catch(e){
      if(e.name==='TypeError'||e.name==='TimeoutError'||e.name==='AbortError')throw new RpcUnavailable('Response interrupted');
      throw e;
    }
  }
}
async function action(fn){
  if(busy)return;busy=true;document.body.setAttribute('aria-busy','true');feedback('');
  try{await fn()}catch{feedback('검증 또는 연결 실패. 승인 대기·만료·폐기·상대 수락 여부를 확인하세요. 자동 재등록하지 않습니다.')}
  finally{busy=false;document.body.removeAttribute('aria-busy')}
}
async function refresh(){
  if(!session||closed)return;
  const {cert,status}=await session.status(false);
  $('state').textContent={active:'서명된 보증 확인 · 상대의 명시 수락 필요',expired:'만료 · 새 승인 필요',revoked:'폐기 · 새 승인 필요'}[status.state];
  $('expiry').textContent=new Date(cert.exp*1000).toLocaleString('ko-KR');
  $('messages').hidden=status.state!=='active';
  $('end').hidden=status.state!=='active';
  if(status.state==='active'){
    $('peer').replaceChildren();
    for(const p of cert.scope.peers){const opt=document.createElement('option');opt.value=p.address;opt.textContent=p.address;$('peer').append(opt)}
  }
}
const phases={pending:'뮤즈 명시 승인 대기',approved:'보증 검증 완료 · 상대 명시 수락 대기',sending:'시험 PING 준비', 'ping-sent':'PING 접수 · 상대 ACK 대기','ping-ack':'PING ACK 확인 · 정확한 PONG 대기',complete:'왕복 완료 · PONG ACK 확인',cancelled:'시험 중지 · 키 폐기',timeout:'시험 시간 초과 · 키 폐기',expired:'세션 만료 · 키 폐기',revoked:'세션 폐기 · 키 폐기','peer-unavailable':'지정 상대의 상태가 변경됨 · 키 폐기',failed:'검증 또는 연결 실패 · 키 폐기'};
function showProbe(p){
  $('probeTarget').textContent=p.peer;$('probeState').textContent=phases[p.state];
  $('state').textContent=phases[p.state];$('probeTime').textContent=new Date(p.at*1000).toLocaleString('ko-KR');
  $('expiry').textContent=p.expires?new Date(p.expires*1000).toLocaleString('ko-KR'):'승인 후 표시';
  $('probeNonce').textContent=p.nonce;$('probePing').textContent=p.ping??'미발송';
  $('probePong').textContent=p.pong??'미수신';
}
async function startProbe(peer){
  const controller=probeController;
  $('probe').hidden=false;$('refresh').hidden=true;$('messages').hidden=true;
  $('probePeerPin').textContent=session.b.challenge.scope.peers.find(p=>p.address===peer).pin;
  const result=await runProbe(session,peer,{signal:controller.signal,deadline:probeDeadline,notify:showProbe});
  controller.abort();probeController=null;probeDeadline=null; // Stop polling, not the explicitly requested close RPC.
  if(result.state==='complete'){
    $('end').hidden=false; // Keep the in-memory key only for explicit termination.
  }else{closed=true;session=null;}
  $('probeCancel').disabled=true;
  $('probeDetail').textContent=result.state==='complete'
    ?'지정 상대의 PING ACK와 동일 nonce·reply_to PONG을 검증하고 ACK했습니다. 다른 편지는 그대로 남습니다. 세션 종료를 누르면 미처리 편지를 포함한 이 세션의 암호문이 정리됩니다. 종료 확인 전까지 탭을 유지하세요.'
    :'새 신청은 자동으로 만들지 않습니다. 기존 세션은 사용자가 뮤즈에서 폐기하거나 서버 만료를 기다려야 합니다.';
}
$('autoRoundtrip').onchange=()=>{
  const enabled=$('autoRoundtrip').checked;
  $('probePeerLabel').hidden=$('probePeer').hidden=!enabled;
  $('probePeer').disabled=!enabled;$('probePeer').required=enabled;
};
$('autoRoundtrip').checked=false;$('autoRoundtrip').onchange();
$('probeCancel').onclick=()=>{if(probeController&&!closed)probeController.abort()};
addEventListener('pagehide',()=>{if(probeController&&!closed)probeController.abort()});
$('claimForm').onsubmit=e=>{e.preventDefault();action(async()=>{
  if(session||closed)return;
  const c=JSON.parse($('challenge').value),pin=$('sponsorPin').value.trim();
  const auto=$('autoRoundtrip').checked,peer=$('probePeer').value.trim();
  if(auto&&(!Array.isArray(c.scope?.peers)||!c.scope.peers.some(p=>p.address===peer)))throw Error('Choose a scoped peer');
  if(auto){probeController=new AbortController();probeDeadline=time()+TEST_LIMIT}
  try{session=await browserClaim(c,pin,origin,rpcFactory)}
  catch(e){
    // An ambiguous claim can have succeeded. Never create another key for
    // this challenge automatically. Explicitly halt the automatic workflow.
    if(auto){probeController.abort();closed=true;$('claim').disabled=true}
    throw e;
  }
  $('challenge').value='';$('sponsorPin').value='';
  $('setup').hidden=true;$('device').hidden=false;
  $('address').textContent=session.b.address;$('pin').textContent=session.b.pin;$('id').textContent=session.b.id;
  feedback('신청 완료. 별도 채널로 전체 지문을 대조하고 뮤즈의 명시 승인을 받으세요.');
  if(auto)void startProbe(peer);
})};
$('refresh').onclick=()=>action(refresh);
$('compose').onsubmit=e=>{e.preventDefault();action(async()=>{
  if(pending||batchPending())throw Error('Retry exact envelope');
  const mid=await session.prepare($('peer').value,$('text').value,$('parent').value.trim()||null);
  pending=mid;
  $('text').value='';$('parent').value='';$('compose').querySelector('button').disabled=true;
  const row=document.createElement('li'),label=document.createElement('p'),retry=document.createElement('button'),receipt=document.createElement('button');
  label.textContent=mid+' · 전송 결과 미확인';retry.type=receipt.type='button';retry.textContent='같은 암호문 재시도';receipt.textContent='수신 ACK 확인';
  const peer=session.outbox.get(mid).peer;
  const send=async()=>{await session.retry(mid);pending=null;retry.disabled=true;receipt.disabled=false;label.textContent=mid+' · 릴레이 접수 (ACK 별도)';$('compose').querySelector('button').disabled=false;feedback('릴레이 접수: '+mid+' · 상대 ACK 별도 확인')};
  retry.onclick=()=>action(send);receipt.disabled=true;receipt.onclick=()=>action(async()=>{const r=await session.receipt(peer,mid);label.textContent=mid+' · '+(r.status==='acknowledged'?'수신 ACK 확인':'릴레이 접수 (ACK 대기)')});
  row.append(label,retry,receipt);$('outgoing').append(row);await send();
})};
$('inbox').onclick=()=>action(async()=>{
  const items=await session.inbox();$('received').replaceChildren();batchReads.clear();$('batchAck').hidden=items.length===0;
  for(const m of items){
    const li=document.createElement('li'),meta=document.createElement('small'),text=document.createElement('p'),ack=document.createElement('button'),reply=document.createElement('button');
    meta.textContent=m.sender+' · '+m.mid;text.textContent=m.text;
    ack.type=reply.type='button';ack.textContent='읽음 ACK';reply.textContent='답장';
    const select=document.createElement('input'),label=document.createElement('label');select.type='checkbox';
    select.setAttribute('aria-label','읽은 메시지 선택 '+m.mid);label.append(select,document.createTextNode(' 읽음 ACK 선택'));
    const record={m,select,ack};batchReads.set(m.sender+'|'+m.mid,record);
    ack.onclick=()=>action(async()=>{await session.ack(m.sender,m.mid);ack.disabled=select.disabled=true;select.checked=false;feedback('읽음 ACK 확인')});
    reply.onclick=()=>{$('peer').value=m.sender;$('parent').value=m.mid;$('text').focus()};
    li.append(meta,text,label,reply,ack);$('received').append(li);
  }
  feedback(items.length+'개 암호문 검증 완료');
});
$('end').onclick=()=>action(async()=>{
  if(!session||closed)return;
  if(!confirm('이 임시 세션을 종료할까요? 미처리 편지를 포함한 이 세션의 암호문이 정리됩니다. 새 세션에는 새 승인이 필요합니다.'))return;
  $('end').disabled=true;$('messages').hidden=true;$('refresh').disabled=true;
  $('endDetail').textContent='서명된 종료 상태 확인 중';
  try{
    const initial=await session.status(false);
    if(initial.status.state==='active'){
      // Response loss is ambiguous. Reconcile using a fresh signed status,
      // not a new identity or an optimistic success message.
      try{await session.end()}catch{}
    }
    const {status}=await session.status(false);
    if(!['expired','revoked'].includes(status.state))throw Error('Session remains active');
    closed=true;session=null;$('end').hidden=true;
    batchReads.clear();batchOut.clear();pending=null;
    for(const id of ['received','outgoing','batchOut'])$(id).replaceChildren();
    for(const id of ['text','parent','batchText'])$(id).value='';
    $('state').textContent=status.state==='expired'?'만료 확인':'종료됨';
    $('endDetail').textContent='서명된 비활성 상태 확인 · 세션 키 참조 폐기';
    if(!$('probe').hidden)$('probeDetail').textContent='왕복 확인 기록입니다. 세션은 비활성 상태이며 새 메시지를 보내지 않습니다.';
    feedback('종료 상태 확인');
  }catch{
    $('endDetail').textContent='종료 미확인. 같은 탭에서 세션 종료를 다시 눌러 확인하세요. 탭을 닫으면 키가 사라집니다.';
    $('end').disabled=false;
  }
});

// No automatic ACK or background receive. The operator selects only
// messages already decrypted and displayed in the current task.
$('batchAck').onclick=()=>action(async()=>{
  let count=0;
  for(const {m,select,ack} of batchReads.values()){
    if(!select.checked||select.disabled)continue;
    await session.ack(m.sender,m.mid);
    select.checked=false;select.disabled=ack.disabled=true;count++;
  }
  feedback(count+'건 읽음 ACK 확인');
});
function batchRender(){
  $('batchOut').replaceChildren();
  for(const [mid,x] of batchOut){
    const row=document.createElement('li');row.textContent=mid+' · '+(x.acked?'수신 ACK 확인':x.sent?'릴레이 접수 (ACK 별도)':'전송 미확인');$('batchOut').append(row);
  }
  $('batchRetry').hidden=!batchPending();$('batchReceipt').hidden=![...batchOut.values()].some(x=>x.sent);
  $('batchSend').disabled=batchPending();$('compose').querySelector('button').disabled=Boolean(pending)||batchPending();
}
async function batchTransmit(){
  for(const [mid,x] of batchOut){
    if(x.sent)continue;
    try{await session.retry(mid);x.sent=true}
    finally{batchRender()}
  }
  feedback('일괄 릴레이 접수 확인 · 읽음 ACK 별도');
}
$('batchCompose').onsubmit=e=>{e.preventDefault();action(async()=>{
  if(!session||closed||pending||batchPending())throw Error('Retry exact envelope');
  const lines=$('batchText').value.split(/\r?\n/).filter(x=>x.trim());
  if(!lines.length||lines.length>32||lines.some(x=>new TextEncoder().encode(x).length>8192)||batchOut.size+lines.length>256)throw Error('Invalid batch');
  const peer=$('peer').value, ids=[];
  try{for(const text of lines)ids.push(await session.prepare(peer,text))}
  catch(e){for(const id of ids)session.outbox.delete(id);throw e}
  for(const mid of ids)batchOut.set(mid,{peer,sent:false,acked:false});
  $('batchText').value='';batchRender();await batchTransmit();
})};
$('batchRetry').onclick=()=>action(batchTransmit);
$('batchReceipt').onclick=()=>action(async()=>{
  for(const [mid,x] of batchOut)if(x.sent&&!x.acked){const receipt=await session.receipt(x.peer,mid);x.acked=receipt.status==='acknowledged';batchRender()}
  feedback('일괄 수신 ACK 상태 확인');
});
