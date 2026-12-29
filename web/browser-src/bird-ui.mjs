import {browserClaim,randomID,time} from '../../portable/bird.mjs';
const $=id=>document.getElementById(id);
let session=null,busy=false,closed=false,pending=null;
const feedback=t=>{$('feedback').textContent=t};
const origin=location.origin;
function rpcFactory(address,key,signer){
  return async (path,data)=>{
    if(!isSecureContext||!origin.startsWith('https://')||location.origin!==origin)throw Error('HTTPS required');
    const proof=await signer('muninn-request+jws',{iss:address,aud:origin,path,data,iat:time(),jti:randomID()});
    const res=await fetch('/v1/rpc',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({key,proof}),signal:AbortSignal.timeout(20000)});
    if(!res.ok)throw Error('RPC failed');
    return res.json();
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
  if(status.state==='active'){
    $('peer').replaceChildren();
    for(const p of cert.scope.peers){const opt=document.createElement('option');opt.value=p.address;opt.textContent=p.address;$('peer').append(opt)}
  }
}
$('claimForm').onsubmit=e=>{e.preventDefault();action(async()=>{
  if(session||closed)return;
  const c=JSON.parse($('challenge').value),pin=$('sponsorPin').value.trim();
  session=await browserClaim(c,pin,origin,rpcFactory);
  $('challenge').value='';$('sponsorPin').value='';
  $('setup').hidden=true;$('device').hidden=false;
  $('address').textContent=session.b.address;$('pin').textContent=session.b.pin;$('id').textContent=session.b.id;
  feedback('신청 완료. 별도 채널로 전체 지문을 대조하고 뮤즈의 명시 승인을 받으세요.');
})};
$('refresh').onclick=()=>action(refresh);
$('compose').onsubmit=e=>{e.preventDefault();action(async()=>{
  if(pending)throw Error('Retry exact envelope');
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
  const items=await session.inbox();$('received').replaceChildren();
  for(const m of items){
    const li=document.createElement('li'),meta=document.createElement('small'),text=document.createElement('p'),ack=document.createElement('button'),reply=document.createElement('button');
    meta.textContent=m.sender+' · '+m.mid;text.textContent=m.text;
    ack.type=reply.type='button';ack.textContent='읽음 ACK';reply.textContent='답장';
    ack.onclick=()=>action(async()=>{await session.ack(m.sender,m.mid);ack.disabled=true;feedback('읽음 ACK 확인')});
    reply.onclick=()=>{$('peer').value=m.sender;$('parent').value=m.mid;$('text').focus()};
    li.append(meta,text,reply,ack);$('received').append(li);
  }
  feedback(items.length+'개 암호문 검증 완료');
});
$('end').onclick=()=>action(async()=>{if(!confirm('이 임시 세션을 종료할까요? 새 세션에는 새 승인이 필요합니다.'))return;await session.end();closed=true;session=null;$('messages').hidden=true;$('refresh').disabled=true;$('state').textContent='종료됨';feedback('종료 확인')});
