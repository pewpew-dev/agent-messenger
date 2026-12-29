// Browser-only managed session. Never expose private keys or invitation proofs to DOM/storage APIs as text.
import * as age from 'age-encryption';
import {CompactSign, compactVerify, decodeJwt, importJWK} from 'jose';

const ORIGIN='https://muninn.pew-pew.xyz';
const DOMAIN='.muninn.pew-pew.xyz', DAY=86400, HALF=DAY/2;
const LABEL=/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/, MID=/^[a-f0-9]{32}$/, PIN=/^[a-f0-9]{64}$/;
const enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
const now=()=>Math.floor(Date.now()/1000);
const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
const id=()=>hex(crypto.getRandomValues(new Uint8Array(16)));
const digest=async data=>hex(await crypto.subtle.digest('SHA-256',enc.encode(data)));
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
class SafeError extends Error {}
function check(ok,msg='검증 실패 · 입력과 기기 상태를 확인하세요.'){if(!ok)throw new SafeError(msg)}
const pub=({crv,kty,x,y})=>({crv,kty,x,y});
function validPub(k){check(k&&k.kty==='EC'&&k.crv==='P-256'&&Object.keys(k).sort().join()==='crv,kty,x,y'&&typeof k.x==='string'&&typeof k.y==='string');return pub(k)}
function addressOK(x){return typeof x==='string'&&x.endsWith(DOMAIN)&&LABEL.test(x.slice(0,-DOMAIN.length))}
async function fingerprint(address,key,recipient){check(/^age1pq1[a-z0-9]{100,3000}$/.test(recipient));return digest(JSON.stringify([address,validPub(key),recipient]))}
async function pair(){
  const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  check(!k.privateKey.extractable);
  return {privateKey:k.privateKey,publicKey:pub(await crypto.subtle.exportKey('jwk',k.publicKey))};
}
async function sign(typ,data,key){return new CompactSign(enc.encode(JSON.stringify(data))).setProtectedHeader({alg:'ES256',typ}).sign(key)}
async function verify(raw,typ,key){
  const {payload,protectedHeader:h}=await compactVerify(raw,await importJWK(validPub(key),'ES256'),{algorithms:['ES256']});
  check(h.typ===typ&&Object.keys(h).sort().join()==='alg,typ');return JSON.parse(dec.decode(payload));
}
async function card(raw,issuer,address){
  const c=await verify(raw,'postbox-card+jws',issuer);check((c.aud??ORIGIN)===ORIGIN&&c.address===address);return c;
}
function b64(bytes){return btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(''))}
function unb64(text){check(typeof text==='string'&&text.length<90000);const bytes=Uint8Array.from(atob(text),c=>c.charCodeAt(0));check(b64(bytes)===text);return bytes}
async function post(path,packet){
  check(location.origin===ORIGIN&&isSecureContext,'공식 HTTPS 출처에서만 사용할 수 있습니다.');
  check(['/v1/hello','/v1/resolve','/v1/rpc'].includes(path));
  let r;
  try{r=await fetch(path,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(packet),signal:AbortSignal.timeout(20000)})}
  catch{throw new SafeError('연결 실패 · 저장된 기기에서 다시 확인하세요.')}
  if(!r.ok){
    let detail;try{detail=await r.json()}catch{}
    const code=detail?.error;
    const e=new SafeError(code==='session_expired'?'세션 만료 · 새 초대가 필요합니다.':
      code==='address_in_use'?'주소 사용 중 · 임의로 기존 기기를 덮어쓸 수 없습니다.':
      code==='invalid_invitation'?'초대가 무효 또는 만료됐습니다.':
      '서버 요청 실패 (HTTP '+r.status+')');
    e.status=r.status;throw e;
  }
  return r.json();
}

// Atomic encrypted state and non-extractable keys are structured-cloned in IDB.
// No raw signing/age keys, proof, text, ciphertext, or unlock secret in localStorage.
const DB='muninn-browser-session-v1', STORE='device', SLOT='session';
const AAD=enc.encode(ORIGIN+'|'+DB+'|'+SLOT);
function dbOpen(){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open(DB,1);
    req.onupgradeneeded=()=>req.result.createObjectStore(STORE);
    req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(new SafeError('브라우저 저장소 사용 불가.'));
  });
}
async function readRecord(){
  const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,'readonly'), req=tx.objectStore(STORE).get(SLOT);
    req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(new SafeError('저장소 읽기 실패.'));
  })}finally{db.close()}
}
async function writeRecord(rec){
  const db=await dbOpen();try{await new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,'readwrite',{durability:'strict'});tx.objectStore(STORE).put(rec,SLOT);
    tx.oncomplete=resolve;tx.onerror=tx.onabort=()=>reject(new SafeError('기기 저장 실패 · 신청·전송을 중지합니다.'));
  })}finally{db.close()}
}
async function openRecord(){
  const rec=await readRecord(); if(!rec)return null;
  check(rec.version===1&&rec.wrap instanceof CryptoKey&&!rec.wrap.extractable&&rec.signer instanceof CryptoKey&&!rec.signer.extractable);
  const s=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:rec.iv,additionalData:AAD},rec.wrap,rec.cipher)));
  check(s.origin===ORIGIN&&addressOK(s.address)&&addressOK(s.peer)&&s.address!==s.peer&&PIN.test(s.peerPin));
  check(await age.identityToRecipient(s.identity)===s.recipient);
  // Verify the retained non-extractable signing key still matches this encrypted state's public card.
  const proof=await sign('muninn-browser-local+jws',{address:s.address,nonce:id()},rec.signer);
  const test=await verify(proof,'muninn-browser-local+jws',s.key);check(test.address===s.address);
  return {s,rec};
}
async function save({s,rec}){
  rec.iv=crypto.getRandomValues(new Uint8Array(12));
  rec.cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:rec.iv,additionalData:AAD},rec.wrap,enc.encode(JSON.stringify(s)));
  await writeRecord(rec);
}
async function lock(fn){
  check(location.origin===ORIGIN&&isSecureContext&&navigator.locks&&crypto.subtle&&indexedDB,'보안 브라우저 또는 저장 잠금이 지원되지 않습니다.');
  return navigator.locks.request(DB,{mode:'exclusive'},fn);
}
function localHint(value){try{localStorage.setItem('muninn-browser-session-ui',value)}catch{}}

async function resolveLink(url,peer,pin){
  check(addressOK(peer)&&PIN.test(pin),'초대자의 전체 주소와 별도로 확인한 전체 공개 지문을 입력하세요.');
  check(typeof url==='string'&&url.length<4500);
  let proof;
  if(url.startsWith(ORIGIN+'/i/')){
    const code=url.slice((ORIGIN+'/i/').length);check(/^[A-Za-z0-9_-]{32}$/.test(code),'올바른 세션 초대 링크를 입력하세요.');
    ({proof}=await post('/v1/resolve',{code}));check(typeof proof==='string','이미 사용된 초대입니다. 기존 브라우저에서 재개하거나 새 초대를 요청하세요.');
  }else{check(url.startsWith(ORIGIN+'/#link/'),'공식 무닌 세션 초대만 사용하세요.');proof=url.slice((ORIGIN+'/#link/').length)}
  check(proof.length<=4096);
  const link=await verify(proof,'muninn-link+jws',decodeJwt(proof).key);
  check(link.kind==='session'&&link.address===peer&&link.aud===ORIGIN&&link.fingerprint===pin&&MID.test(link.id)&&Number.isSafeInteger(link.exp)&&link.exp>now(),'세션 초대의 종류·주소·지문·만료를 확인하세요.');
  return {proof,link};
}
async function begin({name,peer,pin,url}){
  return lock(async()=>{
    check(!(await readRecord()),'이미 저장된 기기가 있습니다. 기존 기기로 재개하세요.');
    check(LABEL.test(name),'기기 이름 형식이 올바르지 않습니다.');
    const address=name+DOMAIN;check(address!==peer);
    const {proof,link}=await resolveLink(url,peer,pin);
    const identity=await age.generateHybridIdentity(), signer=await pair();
    const wrap=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    const s={origin:ORIGIN,address,peer,peerPin:pin,identity,recipient:await age.identityToRecipient(identity),
      key:signer.publicKey,proof,link,phase:'prepared',incoming:[],outgoing:[],auto:false};
    const ctx={s,rec:{version:1,wrap,signer:signer.privateKey}};
    await save(ctx); // durable before the first registration mutation
    localHint('prepared');return status(ctx);
  });
}
async function rpc(ctx,path,data=null,slot='auth'){
  const {s,rec}=ctx;
  const key=slot==='next'?rec.nextKey:slot==='device'?rec.signer:(rec.authKey??rec.signer);
  const publicKey=slot==='next'?s.nextPub:slot==='device'?s.key:(s.authPub??s.key);
  check(key instanceof CryptoKey&&!key.extractable);
  return post('/v1/rpc',{key:publicKey,proof:await sign('muninn-request+jws',
    {iss:s.address,aud:ORIGIN,path,data,iat:now(),jti:id()},key)});
}
async function ownPin(s){return fingerprint(s.address,s.key,s.recipient)}
async function verifyOwn(ctx){
  const {s}=ctx, c=await card((await rpc(ctx,'/card/'+s.address)).card,s.issuer,s.address);
  check(await fingerprint(s.address,c.signing,c.recipient)===await ownPin(s),'저장된 기기와 활성 카드 지문이 다릅니다.');
}
async function peerCard(ctx){
  const {s}=ctx, info=await rpc(ctx,'/card/'+s.peer);
  const c=await card(info.card,s.issuer,s.peer);
  check(await fingerprint(s.peer,c.signing,c.recipient)===s.peerPin&&equal(pub(c.signing),pub(s.peerKey)),'초대자 카드 지문이 변경됐습니다.');
  return {c,info};
}
async function seal(ctx,c,mid,parent,text){
  const {s,rec}=ctx;
  const signed=await sign('postbox-message+jws',{sender:s.address,recipient:s.peer,mid,reply_to:parent,text},rec.signer);
  const e=new age.Encrypter();e.addRecipient(c.recipient);
  return b64(await e.encrypt(signed));
}
async function unseal(ctx,c,row){
  const {s}=ctx;check(MID.test(row.mid));
  const d=new age.Decrypter();d.addIdentity(s.identity);
  const m=await verify(await d.decrypt(unb64(row.body),'text'),'postbox-message+jws',c.signing);
  check(Object.keys(m).sort().join()==='mid,recipient,reply_to,sender,text'&&m.sender===s.peer&&m.recipient===s.address&&m.mid===row.mid&&typeof m.text==='string'&&enc.encode(m.text).length<=8192&&m.text.length>0);
  return m;
}
function validExpiry(n){check(Number.isSafeInteger(n)&&n>now()&&n<=now()+DAY+30,'세션 유효기간을 확인할 수 없습니다.')}
async function joinStep(ctx){
  const {s}=ctx;check(s.link.exp>now(),'초대 만료 · 새 초대가 필요합니다.');
  if(!s.transfer){
    const hello=await post('/v1/hello',{address:s.address,hello:'MUNINN HELLO'});
    check(MID.test(hello.ticket));
    const rec=await rpc(ctx,'/replace',{ticket:hello.ticket,recipient:s.recipient,session:s.proof},'device');
    const claim=await verify(rec.transfer,'muninn-transfer+jws',pub(hello.temporary));
    const fp=await ownPin(s);check(claim.address===s.address&&claim.ticket===hello.ticket&&claim.fingerprint===fp&&rec.fingerprint===fp);
    s.issuer=validPub(rec.issuer);s.temporary=pub(hello.temporary);s.transfer=rec.transfer;s.phase='registered';await save(ctx);
  }else{
    const claim=await verify(s.transfer,'muninn-transfer+jws',s.temporary);check(claim.address===s.address&&claim.fingerprint===await ownPin(s)&&MID.test(claim.ticket));
  }
  const state=await rpc(ctx,'/intro/claim',{owner:s.peer,proof:s.proof,fingerprint:await ownPin(s)},'device');
  check(state.id===s.link.id&&['pending','approved','sent','received','reply','complete'].includes(state.stage));
  s.phase=state.stage;await save(ctx);
  if(state.stage==='pending')return;
  if(!s.expires){validExpiry(state.expires);await verifyOwn(ctx);s.expires=state.expires;await save(ctx)}
  s.peerKey=s.link.key;
  const {c}=await peerCard(ctx);
  if(!s.probe&&state.stage==='approved'){
    const mid=id();s.probe={mid,body:await seal(ctx,c,mid,null,'MUNINN PING '+state.id)};await save(ctx);
  }
  check(s.probe);
  if(state.stage==='approved'){
    await rpc(ctx,'/intro/send',{id:state.id,mid:s.probe.mid,body:s.probe.body},'device');return;
  }
  check(state.first===s.probe.mid);
  if(state.stage==='sent'||state.stage==='received')return;
  check(MID.test(state.reply));
  if(state.stage==='reply'){
    const m=await unseal(ctx,c,{mid:state.reply,body:state.body});check(m.reply_to===s.probe.mid&&m.text==='MUNINN PONG '+state.id);
    s.probe.verified=m.mid;await save(ctx);
    check((await rpc(ctx,'/intro/finish',{id:state.id,mid:m.mid},'device')).stage==='complete');
  }else check(s.probe.verified===state.reply);
  check((await rpc(ctx,'/contact/accept',{sender:s.peer},'device')).accepted_contact===s.peer);
  s.phase='active';delete s.proof;delete s.link;delete s.probe.body;await save(ctx);
  await renew(ctx);
}
async function commitRenew(ctx,result){
  const {s,rec}=ctx;validExpiry(result.expires);
  check(result.fingerprint===await ownPin(s)&&equal(pub(result.key),s.nextPub)&&result.expires>s.expires);
  check(Number.isSafeInteger(result.limit)&&result.expires<=result.limit&&result.limit<=now()+7*DAY+30&&(!s.limit||s.limit===result.limit));
  s.authPub=s.nextPub;rec.authKey=rec.nextKey;delete s.nextPub;delete rec.nextKey;
  s.expires=result.expires;s.limit=result.limit;s.lastRenewal=now();s.renewalFailed=null;await save(ctx);
}
async function renew(ctx){
  const {s,rec}=ctx;
  try{
    if(s.nextPub){
      let result;try{result=await rpc(ctx,'/session/lease',null,'next')}catch(e){if(e.status!==403)throw e}
      if(result)await commitRenew(ctx,result);
    }
    validExpiry(s.expires);
    if(s.authPub&&(s.expires===s.limit||now()<s.expires-HALF)){
      const lease=await rpc(ctx,'/session/lease');
      check(lease.fingerprint===await ownPin(s)&&equal(pub(lease.key),s.authPub)&&lease.expires===s.expires&&lease.limit===s.limit);
      s.renewalFailed=null;return;
    }
    if(!s.nextPub){const next=await pair();s.nextPub=next.publicKey;rec.nextKey=next.privateKey;await save(ctx)}
    s.lastAttempt=now();await save(ctx);
    const proof=await sign('muninn-session-renew+jws',{aud:ORIGIN,address:s.address,fingerprint:await ownPin(s),expires:s.expires},rec.nextKey);
    await commitRenew(ctx,await rpc(ctx,'/session/renew',{key:s.nextPub,proof}));
  }catch(e){s.renewalFailed=now();await save(ctx);throw e}
}
async function poll(ctx){
  const {s}=ctx,{c}=await peerCard(ctx);
  const rows=await rpc(ctx,'/inbox');check(Array.isArray(rows));
  let unsupported=0;
  for(const row of rows){
    if(row.sender!==s.peer||row.pending!==false){unsupported++;continue}
    let m;try{m=await unseal(ctx,c,row);check(m.reply_to===null||s.outgoing.some(o=>o.mid===m.reply_to)||m.reply_to===s.probe?.mid)}catch{unsupported++;continue}
    const old=s.incoming.find(i=>i.mid===m.mid);
    if(old){check(old.text===m.text&&old.reply_to===m.reply_to)}else{
      s.incoming.push({mid:m.mid,text:m.text,reply_to:m.reply_to,done:false});await save(ctx);
    }
    check((await rpc(ctx,'/ack',{sender:s.peer,mid:m.mid})).acked===true);
  }
  for(const out of s.outgoing.filter(o=>o.state!=='received'&&o.created+DAY>now())){
    const result=await rpc(ctx,'/status/'+out.mid);
    check(['waiting','acknowledged','unknown'].includes(result.status));
    if(result.status==='acknowledged')out.state='received';
    else if(result.status==='waiting')out.state='sent';
  }
  s.unsupported=unsupported;s.lastPoll=now();await save(ctx);
}
async function tick({explicit=false}={}){
  return lock(async()=>{
    const ctx=await openRecord();if(!ctx)return null;
    const {s}=ctx;
    try{
      if(s.phase!=='active'){if(explicit)await joinStep(ctx)}
      else if(explicit||s.auto){
        if(now()>=s.expires&&!s.nextPub){
          s.auto=false;localHint('manual');throw new SafeError('세션 만료 · 새 초대가 필요합니다.');
        }
        await renew(ctx);await poll(ctx);
      }
      if(explicit||s.auto){s.lastError=null;s.lastChecked=now();await save(ctx)}
    }catch(e){s.lastError=e instanceof SafeError?e.message:'검증 또는 저장 실패 · 기존 기기로 재확인하세요.';s.lastChecked=now();await save(ctx)}
    return status(ctx);
  });
}
async function setAuto(enabled){
  return lock(async()=>{const ctx=await openRecord();check(ctx&&ctx.s.phase==='active');ctx.s.auto=!!enabled;await save(ctx);localHint(enabled?'auto':'manual');return status(ctx)});
}
async function send(text,parent=null,retry=null){
  return lock(async()=>{
    const ctx=await openRecord();check(ctx&&ctx.s.phase==='active');const {s}=ctx;
    await renew(ctx);const {c,info}=await peerCard(ctx);check(info.approved===true,'초대자 연락처가 수락 상태가 아닙니다.');
    let row;
    if(retry){row=s.outgoing.find(o=>o.mid===retry);check(row&&row.state==='queued'&&row.created+DAY>now(),'재시도 가능한 동일 봉투가 없습니다.')}
    else{
      check(typeof text==='string'&&text.trim()&&enc.encode(text).length<=8192,'본문 UTF-8 1~8192바이트');
      check(parent===null||s.incoming.some(m=>m.mid===parent),'초대자가 보낸 원문만 답장할 수 있습니다.');
      const mid=id();row={mid,parent,text,body:await seal(ctx,c,mid,parent,text),created:now(),state:'queued'};s.outgoing.push(row);await save(ctx);
    }
    check((await rpc(ctx,'/envelopes',{recipient:s.peer,mid:row.mid,body:row.body})).accepted===row.mid);
    row.state='sent';await save(ctx);return status(ctx);
  });
}
async function done(mid){
  return lock(async()=>{const ctx=await openRecord();check(ctx);const row=ctx.s.incoming.find(m=>m.mid===mid);check(row);row.done=true;await save(ctx);return status(ctx)});
}
async function status({s}){
  return {phase:s.phase,address:s.address,fingerprint:await ownPin(s),peer:s.peer,peerPin:s.peerPin,
    expiry:s.expires??null,limit:s.limit??null,auto:s.auto,lastChecked:s.lastChecked??null,
    lastRenewal:s.lastRenewal??null,renewalFailed:s.renewalFailed??null,renewalPending:!!s.nextPub,lastError:s.lastError??null,
    lastPoll:s.lastPoll??null,unsupported:s.unsupported??0,probe:s.phase==='active'?{sent:s.probe.mid,received:s.probe.verified}:null,
    incoming:s.incoming.map(({mid,text,reply_to,done})=>({mid,text,reply_to,done})),
    outgoing:s.outgoing.map(({mid,state,parent})=>({mid,state,parent}))};
}
async function current(){return lock(async()=>{const ctx=await openRecord();return ctx?status(ctx):null})}
export {begin,tick,setAuto,send,done,current,SafeError};
