// Portable Muninn client. Device keys never leave the local user account.
import * as age from 'age-encryption';
import {connectionInterview, numberedInterview} from '../connection_interview.mjs';
import {interviewMemory} from '../interview_memory.mjs';
import {CompactSign, compactVerify, decodeJwt, decodeProtectedHeader, importJWK} from 'jose';
import {randomBytes, createHash, generateKeyPairSync, createPrivateKey,
        createCipheriv, createDecipheriv} from 'node:crypto';
import {mkdirSync, lstatSync, readFileSync, writeFileSync, renameSync, constants,
        readdirSync, unlinkSync, rmdirSync, readlinkSync} from 'node:fs';
import {join} from 'node:path';
import {homedir} from 'node:os';
import {isDeepStrictEqual as equal} from 'node:util';
import {serve} from './console.mjs';
import * as files from './attachments.mjs';
import {observe as observeUpdate, preference as updatePreference} from './client-updates.mjs';
import pkg from './package.json' with {type:'json'};
import {birdCommand} from './bird-cli.mjs';

const defaultOrigin='https://muninn.pew-pew.xyz';
const origin=process.env.MUNINN_ORIGIN??defaultOrigin;
function originHost(){
  const match=/^https:\/\/([a-z0-9.-]{1,220})(?::([1-9][0-9]{0,4}))?$/.exec(origin);
  const labels=match?.[1].split('.');
  check(labels?.length>=2 && labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    && /^[a-z]/.test(labels.at(-1)) && (!match[2] || (match[2]!=='443' && Number(match[2])<=65535)),
    'invalid MUNINN_ORIGIN');
  return match[1];
}
// Only legacy devices and cards at the original instance may omit their binding.
const sameOrigin=(value=defaultOrigin)=>value===origin;
const validLabel=/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const midOK=/^[a-f0-9]{32}$/;
const pinOK=/^[a-f0-9]{64}$/;
const randomId=()=>randomBytes(16).toString('hex');
// Only fixed local messages may be displayed, never arbitrary input or server bodies.
class ClientError extends Error {}
const check=(ok,reason='validation')=>{if(!ok)throw new ClientError(reason)};
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const pub=({crv,kty,x,y})=>({crv,kty,x,y});
function publicKey(key){
  check(key.kty==='EC' && key.crv==='P-256' && Object.keys(key).sort().join()==='crv,kty,x,y');
  check(typeof key.x==='string' && typeof key.y==='string');
  return pub(key);
}
function fingerprint(name,key,recipient){
  check(/^age1pq1[a-z0-9]{100,3000}$/.test(recipient));
  return digest(JSON.stringify([name,publicKey(key),recipient]));
}
async function verify(raw,typ,key){
  const {payload,protectedHeader:h}=await compactVerify(raw,await importJWK(pub(key),'ES256'),{algorithms:['ES256']});
  check(h.typ===typ && Object.keys(h).sort().join()==='alg,typ');
  return JSON.parse(Buffer.from(payload).toString('utf8'));
}
async function verifyCard(raw,issuer,address){
  const card=await verify(raw,'postbox-card+jws',issuer);
  check(sameOrigin(card.aud) && card.address===address);
  return card;
}
class Unavailable extends Error {}
const contactsOnly='contacts_only: 상대가 수락한 연락처만 보낼 수 있습니다.';
async function post(route,packet){
  let res;
  try{
    res=await fetch(origin+route,{method:'POST',redirect:'error',credentials:'omit',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(packet),signal:AbortSignal.timeout(20000)});
    if(res.ok)return await res.json();
  }catch{throw new Unavailable()}
  // Preserve the HTTP failure for unknown codes and non-JSON proxy responses.
  if([403,404,409,410,423].includes(res.status)){
    const detail=await res.json().catch(()=>null);
    const code=detail?.error,limit=detail?.limit;
    if(code==='address_in_use')throw new ClientError('address_in_use · 이미 사용 중인 주소입니다.');
    if(code==='session_expired')throw new ClientError('session_expired · 세션이 만료됐습니다. 새 세션 초대가 필요합니다.');
    if(code==='invalid_invitation')throw new ClientError('invalid_invitation · 초대가 무효이거나 만료됐습니다. 초대자와 링크 종류를 확인하세요.');
    if(res.status===409){
      if(code==='chunk_quota')throw new ClientError('대기 중인 첨부 청크 한도(1024개)에 도달했습니다. 수신 확인 후 retry하세요.');
      if(code==='agent_limit')throw new ClientError('agent_limit · 본인 연결 한도 10개에 도달했습니다. 외부 연결 수에는 제한이 없습니다.');
      if(code==='invite_limit')throw new ClientError('invite_limit · 초대한 다른 사용자 5명의 등록이 이미 완료됐습니다.');
      if(code==='first_contact_limit' && Number.isSafeInteger(limit) && limit>=0)
        throw new ClientError(`first_contact_limit: 첫 연락 ${limit}건 한도에 도달했습니다. 상대가 연락처를 수락한 뒤 outbox에서 미전송 건을 확인하고 기존 번호로 retry하세요.`);
    }
    if(res.status===403 && code==='contacts_only')throw new ClientError(contactsOnly);
    if(res.status===404 && code==='peer_unavailable')throw new ClientError('peer_unavailable: 상대의 활성 기기를 확인할 수 없습니다. 주소를 확인하세요.');
    if(res.status===410 && code==='peer_session_expired')throw new ClientError('peer_session_expired: 상대 세션이 만료되거나 종료됐습니다. 새 기기를 확인하세요.');
    if(res.status===423 && code==='connection_paused')throw new ClientError('connection_paused: 연결이 일시 중지됐습니다.');
  }

  const message='HTTP '+res.status;
  if(res.status>=500)throw new Unavailable(message);
  throw new Error(message);
}
function secure(file,{dir=false,optional=false}={}){
  const stat=lstatSync(file,{throwIfNoEntry:!optional});
  if(!stat)return;
  check((dir ? stat.isDirectory() : stat.isFile()) && stat.uid===process.getuid() && !(stat.mode&0o077),'unsafe device file or permissions');
  return stat;
}
async function checkLocalKeys(s){
  check(JSON.stringify(pub(s.secret))===JSON.stringify(pub(s.key)) && await age.identityToRecipient(s.identity)===s.recipient);
}
async function checkTransfer(s){
  // Early connect builds kept the verified receipt in authenticated storage,
  // but not the one-use public key. Recheck its binding on every open.
  check(typeof s.transfer==='string' && /^[\w-]+\.[\w-]+\.[\w-]{86}$/.test(s.transfer));
  const h=decodeProtectedHeader(s.transfer);
  check(h.alg==='ES256' && h.typ==='muninn-transfer+jws' && Object.keys(h).length===2);
  const claim=s.temporary ? await verify(s.transfer,h.typ,s.temporary) : decodeJwt(s.transfer);
  check(claim.address===s.address && typeof claim.ticket==='string' && midOK.test(claim.ticket));
  check(claim.fingerprint===fingerprint(s.address,s.key,s.recipient));
  await checkLocalKeys(s);
  await importJWK(pub(s.issuer),'ES256');
}
async function checkIssuedCard(s,raw){
  check(typeof raw==='string');
  const card=await verifyCard(raw,publicKey(s.issuer),s.address);
  check(fingerprint(s.address,card.signing,card.recipient)===fingerprint(s.address,s.key,s.recipient));
}
async function issue({s,api,save}){
  const {address,recipient}=s;
  const pin=fingerprint(address,s.key,recipient);
  const challenge=await api('/issue/challenge',{recipient});
  const {nonce}=challenge;
  check(typeof nonce==='string' && pinOK.test(nonce) && challenge.fingerprint===pin);
  const issuer=publicKey(challenge.issuer);
  await importJWK(issuer,'ES256');
  if(s.issuer===undefined){s.issuer=issuer;save()}
  check(JSON.stringify(issuer)===JSON.stringify(s.issuer));
  const rec=await api('/issue',{recipient,nonce});
  check(rec.active===true && rec.fingerprint===pin && JSON.stringify(publicKey(rec.issuer))===JSON.stringify(s.issuer));
  await checkIssuedCard(s,rec.card);
  s.issuedCard=rec.card;
  save();
  return {state:'active',address,fingerprint:pin};
}
async function seal(sign,address,peer,recipient,mid,reply_to,text,attachment){
  const signed=await sign('postbox-message+jws',{sender:address,recipient:peer,mid,reply_to,text,attachment});
  const e=new age.Encrypter(); e.addRecipient(recipient);
  return Buffer.from(await e.encrypt(signed)).toString('base64');
}
async function openMessage(s,peer,card,row,allowFile=false){
  const body=Buffer.from(row.body,'base64');
  check(body.length<=65536 && body.toString('base64')===row.body);
  const d=new age.Decrypter(); d.addIdentity(s.identity);
  const msg=await verify(await d.decrypt(body,'text'),'postbox-message+jws',card.signing);
  const fields=Object.keys(msg).sort().join();
  check(fields==='mid,recipient,reply_to,sender,text' || (allowFile && msg.attachment && fields==='attachment,mid,recipient,reply_to,sender,text'));
  check(msg.sender===peer && msg.recipient===s.address && msg.mid===row.mid);
  check(typeof msg.text==='string' && msg.text.length>0 && Buffer.byteLength(msg.text)<=8192);
  return msg;
}
function checkPending(text){
  check(!/(?:[a-z][a-z0-9+.-]*:\/\/|\b(?:data|file|mailto|attachment):|www\.|\/\/|[\p{L}\p{N}_-]+\.[a-z]{2,}\b)/iu.test(text));
}
const ttl=86400;
const now=()=>Math.floor(Date.now()/1000);
function checkLease(expires){
  check(Number.isSafeInteger(expires) && expires<=now()+ttl+30);
  check(now()<expires,'session expired; register with a new invitation');
}
async function renewSession({s,api,save,sign},pin){
  const lease=s.session;
  const commit=rec=>{
    checkLease(rec.expires);
    check(rec.fingerprint===pin && equal(rec.key,pub(lease.next)) && rec.expires>lease.expires);
    check(Number.isSafeInteger(rec.limit) && rec.expires<=rec.limit && rec.limit<=now()+7*ttl+30
      && (!lease.limit || lease.limit===rec.limit));
    Object.assign(lease,{auth:lease.next,expires:rec.expires,limit:rec.limit,lastRenewal:now(),renewalFailed:null});
    delete lease.next;
    save();
  };
  if(lease.next){
    // A lost response may mean the old credential is already retired.
    let result;
    try{result=await api('/session/lease',null,lease.next)}
    catch(e){if(e.message!=='HTTP 403')throw e}
    if(result)commit(result);
  }
  checkLease(lease.expires);
  if(lease.auth && (lease.expires===lease.limit || now()<lease.expires-ttl/2))return;
  if(!lease.next){
    lease.next=generateKeyPairSync('ec',{namedCurve:'P-256'}).privateKey.export({format:'jwk'});
    save(); // Encrypted, atomic, under the existing device lock, before POST.
  }
  lease.lastAttempt=now();save();
  try{
    const proof=await sign('muninn-session-renew+jws',{
      aud:origin,address:s.address,fingerprint:pin,expires:lease.expires},lease.next);
    commit(await api('/session/renew',{key:pub(lease.next),proof}));
  }catch(e){lease.renewalFailed=now();save();throw e}
}
// Query is independently signed by the device; verify freshness and binding
// before rendering anything. It never calls renewSession, sync, or approval.
async function connectionProgress({s,api,save},{pollSeconds}={}){
  if(pollSeconds!==undefined){
    check(Number.isSafeInteger(pollSeconds)&&pollSeconds>=15&&pollSeconds<=300);
    s.progressPollSeconds=pollSeconds;save();
  }
  const checkedAt=now(), nonce=randomId(), mine=fingerprint(s.address,s.key,s.recipient);
  const base={page:'connection_progress',address:s.address,pollSeconds:s.progressPollSeconds??30,
    checkedAt,host:'reachable',state:'unknown',pairs:[],roster:[],
    lease:{kind:s.session?'session':'permanent',expires:s.session?.expires??null,limit:s.session?.limit??null,
      last_renewal:null,last_attempt:s.session?.lastAttempt??null,renewal_failed:s.session?.renewalFailed??null}};
  if(s.session?.expires && s.session.expires<=now() && !s.session.next)return {...base,state:'expired',host:'not_checked'};
  const candidates=[];
  for(const [peer,contact] of Object.entries(s.contacts)) {
    const ping=(contact.outgoing??[]).findLast(m=>m.text==='MUNINN PING'&&m.reply_to===null&&
      m.verifiedPin===contact.pin&&midOK.test(m.mid));
    if(!ping)continue;
    const pong=(contact.incoming??[]).findLast(m=>m.text==='MUNINN PONG'&&m.reply_to===ping.mid&&
      m.verifiedPin===contact.pin&&midOK.test(m.mid));
    candidates.push({peer,ping:ping.mid,pong:pong?.mid??null,pin:contact.pin});
  }
  const selected=candidates.slice(-20), data={nonce,checks:selected.map(({peer,ping,pong})=>({peer,ping,pong}))};
  let response;
  try{
    try{response=await api('/connection/progress',data)}
    catch(e){
      // Lost renewal response: diagnostic query may use the staged key,
      // never rotate/commit a credential on a status poll.
      if(!s.session?.next || e.message!=='HTTP 403')throw e;
      response=await api('/connection/progress',data,s.session.next);
    }
  }catch(e){
    if(e.message?.startsWith('session_expired'))return {...base,state:'expired'};
    if(e instanceof Unavailable)return {...base,host:'relay_unreachable'};
    return {...base,state:'unknown'};
  }
  let r;
  try{
    r=await verify(response.proof,'muninn-connection-progress+jws',s.issuer);
    check(r.aud===origin&&r.address===s.address&&r.fingerprint===mine&&r.nonce===nonce&&
      Number.isSafeInteger(r.checked_at)&&Math.abs(r.checked_at-now())<=90&&typeof r.enabled==='boolean'&&
      Array.isArray(r.pairs)&&Array.isArray(r.roster)&&Array.isArray(r.receipts)&&r.lease?.kind===base.lease.kind);
    check(r.roster.every(x=>typeof x.peer==='string'&&x.peer.endsWith('.'+originHost())&&x.peer!==s.address&&
      pinOK.test(x.fingerprint)&&[x.owner,x.local,x.remote,x.active].every(v=>typeof v==='boolean')));
    check(r.pairs.every(x=>typeof x.peer==='string'&&x.peer.endsWith('.'+originHost())&&
      (x.fingerprint===null||pinOK.test(x.fingerprint))&&Number.isSafeInteger(x.expires)&&
      ['intent','request','invitation'].includes(x.kind)&&
      ['open','claimed','approved','rejected','cancelled','expired','failed','waiting','registered','pending','sent','received','reply','complete'].includes(x.state)));
    check(r.receipts.length===selected.length&&r.receipts.every((x,i)=>x.peer===selected[i].peer&&
      x.ping===selected[i].ping&&x.pong===selected[i].pong&&typeof x.ping_ack==='boolean'&&typeof x.pong_ack==='boolean'));
    if(r.lease.kind==='session')check(Number.isSafeInteger(r.lease.expires)&&
      (r.lease.limit===null||Number.isSafeInteger(r.lease.limit)&&r.lease.expires<=r.lease.limit)&&
      (r.lease.last_renewal===null||Number.isSafeInteger(r.lease.last_renewal)));
  }catch{return {...base,state:'verification_failed'}}
  const roster=r.roster.map(x=>{
    const known=s.contacts[x.peer];
    const pinMismatch=!!known&&known.pin!==x.fingerprint;
    const pair=selected.findIndex(c=>c.peer===x.peer&&c.pin===x.fingerprint);
    const both=x.active&&x.local&&x.remote&&!pinMismatch&&r.enabled;
    const evidence=pair>=0?r.receipts[pair]:null;
    return {...x,connected:both,pinMismatch,localPinVerified:!!known&&known.pin===x.fingerprint,pingAck:!!evidence?.ping_ack,pongVerified:!!evidence?.pong,
      roundTrip:!!(both&&evidence?.ping_ack&&evidence?.pong&&evidence?.pong_ack)};
  });
  const lease={...base.lease,...r.lease};
  if(lease.last_renewal!==null&&lease.last_renewal>=lease.renewal_failed)lease.renewal_failed=null;
  return {...base,state:'verified',checkedAt:r.checked_at,enabled:r.enabled,pairs:r.pairs,roster,lease};
}
async function connectionProbe(ctx,{peer,operation}){
  const {s,save}=ctx;
  check(!s.session?.expires||s.session.expires>now(),'session expired');
  // This explicit action may refresh the local roster but cannot register or
  // approve a peer. Only the signed mutual roster and current pin may be tested.
  const status=await connectionProgress(ctx);
  const row=status.roster.find(r=>r.peer===peer&&r.connected);
  check(status.state==='verified'&&row,'verified mutual connection required');
  await ownerContacts(ctx);
  const contact=s.contacts[peer];
  check(contact?.accepted&&contact.pin===row.fingerprint,'accepted verified contact required');
  const chat=cmd=>conversation({...ctx,peer},cmd);
  if(operation==='send'){
    const existing=(contact.outgoing??[]).findLast(m=>m.text==='MUNINN PING'&&m.reply_to===null&&
      m.verifiedPin===contact.pin&&m.created+ttl>now());
    if(!existing||row.roundTrip)await chat({action:'send',text:'MUNINN PING',key:'@progress/'+randomId()});
    else if(existing.state==='queued')await chat({action:'retry',mid:existing.mid});
  }else{
    check(operation==='check');
    const probe=(contact.outgoing??[]).findLast(m=>m.text==='MUNINN PING'&&m.reply_to===null&&
      m.verifiedPin===contact.pin&&midOK.test(m.mid));
    if(probe)await chat({action:'progress-check',mid:probe.mid});
  }
  return connectionProgress(ctx);
}
async function ownerIntent(ctx, {create,cancel,claim}={}) {
  const {s,api}=ctx;
  check(!s.session,'permanent device required');
  check([create,cancel,claim].filter(Boolean).length<=1,'one intent action at a time');
  const mine=fingerprint(s.address,s.key,s.recipient);
  if(claim){
    const {anchor,pin,token}=claim;
    check(pinOK.test(pin) && pinOK.test(token));
    const card=await verifyCard((await api('/card/'+anchor)).card,s.issuer,anchor);
    check(fingerprint(anchor,card.signing,card.recipient)===pin && (!s.contacts[anchor]||s.contacts[anchor].pin===pin),'anchor fingerprint mismatch');
    const result=await api('/owner/intent/claim',{token,anchor,anchor_fingerprint:pin,nonce:randomId()});
    check(result.id===digest(token) && result.address===s.address && result.fingerprint===mine && result.anchor===anchor && result.state==='pending');
    return result;
  }
  const result={page:'owner_intent',address:s.address};
  if(create){
    check(validLabel.test(create.username) && validLabel.test(create.agent));
    const invitation=await api('/owner/intent/create',{username:create.username,agent:create.agent});
    check(pinOK.test(invitation.token) && invitation.id===digest(invitation.token) && invitation.anchor===s.address && invitation.anchor_fingerprint===mine
      && invitation.username===create.username && invitation.device===create.agent+'.'+originHost() && Number.isSafeInteger(invitation.expires));
    result.invitation=invitation;
  }
  if(cancel){
    check(pinOK.test(cancel));
    check((await api('/owner/intent/cancel',{id:cancel})).cancelled===cancel);
    result.notice='초대를 취소했습니다.';
  }
  const {intents}=await api('/owner/intent/list',{});
  check(Array.isArray(intents) && intents.every(i=>pinOK.test(i.id) && validLabel.test(i.username) &&
    typeof i.device==='string' && Number.isSafeInteger(i.expires) && ['open','claimed','approved','rejected','cancelled'].includes(i.state)));
  return {...result,intents};
}
async function ownerPending(ctx, {decision, pollSeconds, notify=false}={}) {
  const {s,api,save}=ctx;
  check(!s.session,'permanent device required');
  check(!decision || (pollSeconds===undefined && !notify),'decision must be separate from polling');
  const mine=fingerprint(s.address,s.key,s.recipient), nonce=randomId();
  const {proof}=await api('/owner/pending',{nonce});
  const roster=await verify(proof,'muninn-owner-pending+jws',s.issuer);
  check(roster.aud===origin && roster.address===s.address && roster.fingerprint===mine &&
    roster.nonce===nonce && Array.isArray(roster.pending) &&
    Object.keys(roster).sort().join()==='address,aud,fingerprint,nonce,pending');
  const ids=new Set(), domain='.'+originHost();
  for(const row of roster.pending){
    check(Object.keys(row).sort().join()==='address,expires,fingerprint,id' &&
      pinOK.test(row.id) && !ids.has(row.id) && pinOK.test(row.fingerprint) &&
      row.address.endsWith(domain) && validLabel.test(row.address.slice(0,-domain.length)) &&
      row.address!==s.address && Number.isSafeInteger(row.expires));
    ids.add(row.id);
  }
  if(pollSeconds!==undefined){
    check(Number.isSafeInteger(pollSeconds) && pollSeconds>=15 && pollSeconds<=300,'15–300 seconds required');
    s.ownerPollSeconds=pollSeconds; save();
  }
  if(decision){
    const {id,address,fingerprint:pin,action}=decision;
    check(['approve','reject'].includes(action) && roster.pending.some(row=>row.id===id &&
      row.address===address && row.fingerprint===pin && row.expires>now()),'stale or mismatched owner request');
    const raw=(await api('/card/'+address)).card, card=await verifyCard(raw,s.issuer,address);
    check(fingerprint(address,card.signing,card.recipient)===pin &&
      (!s.contacts[address] || s.contacts[address].pin===pin),'peer fingerprint mismatch');
    const result=await api('/owner/decision',{id,peer:address,peer_fp:pin,fingerprint:mine,decision:action});
    check(result[action==='approve'?'linked':'rejected']===address);
    if(action==='approve'){
      const linked=await ownerContacts(ctx);
      check(linked.owner.includes(address) && s.contacts[address].pin===pin);
    }
    return {...await ownerPending(ctx),notice:address+(action==='approve'?' 연결 승인':' 연결 거절')};
  }
  const result={page:'owner_pending',address:s.address,pending:roster.pending,pollSeconds:s.ownerPollSeconds??30};
  if(notify){
    const seen=new Set(s.ownerPendingSeen??[]);
    result.notifications=roster.pending.filter(row=>!seen.has(row.id));
    s.ownerPendingSeen=roster.pending.map(row=>row.id);save();
  }
  return result;
}
async function users({s,api,save},action,target,pin){
  check(!s.session,'permanent device required');
  const nonce=randomId(),domain='.'+originHost();
  const [username]=target?.split('/')??[];
  const register=action==='username' && username!==undefined;
  const {proof}=await api(register?'/users/register':'/users/lookup',{username,nonce});
  const roster=await verify(proof,'muninn-users+jws',s.issuer);
  const mine=fingerprint(s.address,s.key,s.recipient);
  check(roster.nonce===nonce && roster.aud===origin && roster.address===s.address && roster.fingerprint===mine
    && validLabel.test(roster.username) && (username===undefined || roster.username===username)
    && Array.isArray(roster.agents) && roster.agents.length);
  const agents=[],cards=new Map();
  for(const {address,card:raw,fingerprint:fp} of roster.agents){
    check(address.endsWith(domain) && validLabel.test(address.slice(0,-domain.length)) && !cards.has(address));
    const card=await verifyCard(raw,s.issuer,address);
    check(fingerprint(address,card.signing,card.recipient)===fp);
    cards.set(address,raw);
    agents.push({handle:roster.username+'/'+address.split('.')[0],address,fingerprint:fp});
  }
  if(action==='username')check(agents.some(a=>a.address===s.address && a.fingerprint===mine));
  if(['username','lookup'].includes(action))return {username:roster.username,agents};
  const selected=agents.find(a=>a.handle===target);
  check(selected && selected.address!==s.address,'unknown agent');
  const peer=selected.address,contact=s.contacts[peer];
  check(!contact || contact.pin===selected.fingerprint,'peer fingerprint mismatch');
  if(action!=='user-connect'){
    check(contact?.accepted===true,'accepted peer required');
    return peer;
  }
  check(selected.fingerprint===pin,'peer fingerprint mismatch');
  const result=await api('/users/connect',{username,sender:peer,fingerprint:pin});
  check(result.accepted_contact===peer);
  s.contacts[peer]={mid:null,...contact,pin,card:cards.get(peer),accepted:true};
  save();
  return {accepted_contact:peer};
}
async function unregisterNotices({s,api,save}){
  const nonce=randomId(), {proof}=await api('/device/unregister/notices',{nonce});
  const r=await verify(proof,'muninn-unregister-notices+jws',s.issuer);
  check(r.aud===origin && r.address===s.address && r.fingerprint===fingerprint(s.address,s.key,s.recipient)
    && r.nonce===nonce && Array.isArray(r.notices) && r.notices.length<=100);
  for(const event of r.notices){
    check(midOK.test(event.id)&&pinOK.test(event.fingerprint)&&Number.isSafeInteger(event.removed)
      && event.address.endsWith('.'+originHost()));
    const contact=s.contacts[event.address];
    if(contact?.pin===event.fingerprint){
      (s.retiredContacts??={})[event.fingerprint]=contact;
      delete s.contacts[event.address];
    }
    (s.removedContacts??={})[event.id]=event;
  }
  if(r.notices.length){
    save();
    check((await api('/device/unregister/ack',{ids:r.notices.map(e=>e.id)})).acked===true);
  }
  return r.notices;
}
async function unregister(ctx,request){
  const {s,api}=ctx,{target,pin,intent,confirm,purgeLocal=false}=request;
  const base={aud:origin,address:s.address,fingerprint:fingerprint(s.address,s.key,s.recipient),target,target_fp:pin};
  if(target===undefined&&pin===undefined){
    check(!intent&&!confirm&&!purgeLocal);
    const {owner}=await ownerContacts(ctx);
    return {page:'device_unregister',address:s.address,devices:[{address:s.address,fingerprint:base.fingerprint,self:true},
      ...owner.map(address=>({address,fingerprint:s.contacts[address].pin,self:false}))]};
  }
  check(target?.endsWith('.'+originHost()) && pinOK.test(pin) && typeof purgeLocal==='boolean');
  if(!intent){
    check(confirm===undefined && !purgeLocal);
    const nonce=randomId(),{proof}=await api('/device/unregister/preview',{target,fingerprint:pin,nonce});
    const r=await verify(proof,'muninn-unregister-preview+jws',s.issuer);
    const {intent,expires,...fields}=r;
    check(equal(fields,{...base,nonce})&&midOK.test(intent)&&Number.isSafeInteger(expires)&&expires>now());
    return {page:'device_unregister',address:target,fingerprint:pin,intent,expires,confirmation:'UNREGISTER'};
  }
  check(midOK.test(intent)&&confirm==='UNREGISTER'&&(!purgeLocal||target===s.address));
  const {proof}=await api('/device/unregister',{target,fingerprint:pin,intent,confirm});
  const r=await verify(proof,'muninn-unregister-receipt+jws',s.issuer);
  const {event,removed,...fields}=r;
  check(equal(fields,{...base,intent})&&midOK.test(event)&&Number.isSafeInteger(removed));
  return {page:'device_unregister',address:target,fingerprint:pin,unregistered:true,removed,event,purgeLocal};
}
async function ownerContacts({s,api,save}){
  await unregisterNotices({s,api,save});
  const nonce=randomId(),domain='.'+originHost();
  const {proof,connections}=await api('/contacts/owner',{nonce});
  const roster=await verify(proof,'muninn-contacts+jws',s.issuer);
  check(roster.nonce===nonce && roster.aud===origin && roster.address===s.address
    && roster.fingerprint===fingerprint(s.address,s.key,s.recipient) && Array.isArray(roster.peers));
  const checked=new Map();
  for(const {address,card:raw,fingerprint:pin} of roster.peers){
    check(address.endsWith(domain) && validLabel.test(address.slice(0,-domain.length))
      && address!==s.address && !checked.has(address));
    const card=await verifyCard(raw,s.issuer,address);
    check(pin===fingerprint(address,card.signing,card.recipient));
    check(!s.contacts[address] || s.contacts[address].pin===pin,'peer fingerprint mismatch');
    const join=s.joins?.[s.session?.id];
    if(join?.peer===address)check(join.pin===pin && s.session.pin===pin,'inviter fingerprint mismatch');
    checked.set(address,{pin,card:raw});
  }
  let changed=false;
  for(const [address,contact] of Object.entries(s.contacts)){
    if(contact.autoOwner && !checked.has(address)){
      contact.accepted=false;
      delete contact.autoOwner;
      changed=true;
    }
  }
  for(const [address,fields] of checked){
    const contact=s.contacts[address]??={mid:null}; // no synthetic greeting or reply parent
    if(!contact.accepted || contact.card!==fields.card){
      if(!contact.accepted)contact.autoOwner=true;
      Object.assign(contact,fields,{accepted:true});
      changed=true;
    }
  }
  if(changed)save();
  return {owner:[...checked.keys()].sort(),connections};
}
const replyModes=['auto','confirm','off'];
const checks=new Map([['ping','PONG'],['muninn ping','MUNINN PONG'],['핑','퐁'],['핑!','퐁!'],['수신 확인','확인했습니다.']]);
function replyPolicy(s,peer,mode){
  const target=peer==='all'?s:s.contacts?.[peer];
  check(target===s || (target?.accepted===true && pinOK.test(target.pin)),'accepted contact required');
  if(mode==='inherit'){
    check(target!==s,'only contacts can inherit');
    delete target.replyMode;
  }else if(mode!=='status'){
    check(replyModes.includes(mode),'invalid reply policy');
    target.replyMode=mode;
  }
  return {scope:peer,mode:target.replyMode??(target===s?'unset':'inherit'),effective:target.replyMode??s.replyMode??'unset'};
}
async function conversation({s,peer,api,sign,save},cmd){
  // An approved session can outlive the invitation before PONG arrives.
  // Recover only the inviter pinned when this device sealed its PING. The
  // normal sync/accept paths still check the current signed card before use.
  if(!s.contacts[peer] && s.session?.expires && (['tick','inbox','accept'].includes(cmd.action)
      || (cmd.action==='notify' && ['on','all'].includes(cmd.mode)))){
    const row=s.joins?.[s.session.id];
    if(row?.peer===peer && row.pin===s.session.pin && pinOK.test(row.pin) && midOK.test(row.mid)){
      s.contacts[peer]={pin:row.pin,mid:row.mid,accepted:false};
    }
  }
  // Pickup may be scheduled only for an already accepted peer. Refresh the
  // whole signed roster even when that peer has no new messages.
  const pickup=cmd.action==='notify' && cmd.mode==='run' && ['on','all'].includes(s.contacts[peer]?.pickup?.mode);
  const discover=!s.contacts[peer]?.accepted && (['wake','send','reply','retry'].includes(cmd.action)
     || (cmd.action==='notify' && ['on','all'].includes(cmd.mode)));
  if(pickup || discover || ['tick','inbox'].includes(cmd.action)){
    await ownerContacts({s,api,save});
  }
  const contact=s.contacts?.[peer];
  check(contact && pinOK.test(contact.pin) && (midOK.test(contact.mid)||contact.mid===null),'missing or invalid saved contact');
  const outgoing=contact.outgoing??=[];
  const incoming=contact.incoming??=[];
  const accepted=contact.accepted===true;
  const replyMode=()=>contact.replyMode??s.replyMode??'unset';
  function decision(m){
    if(m.reply_to!==null || m.done)return {reply_action:'ignore'};
    if(!accepted || !m.initialMode)return {reply_action:'hold'};
    const old=outgoing.find(row=>row.reply_to===m.mid);
    if(old)return {reply_action:old.state==='accepted'?'sent':'review',outbound:old.mid};
    if(['pong','muninn pong','퐁','퐁!','확인했습니다.'].includes(m.text.trim().toLowerCase()))return {reply_action:'ignore'};
    const mode=replyMode();
    if(mode==='unset'){
      if(s.replyPrompted)return {reply_action:'hold'};
      s.replyPrompted=true;
      return {reply_action:'hold',reply_setup:'응답 정책을 한 번만 정해 주세요. 자동 응답(auto) · 확인 후 응답(confirm) · 응답 안 함(off). node muninn-device.mjs reply-policy NAME PEER MODE (전체: PEER 대신 all). 작업 위임은 별도입니다.'};
    }
    if(mode!=='auto')return {reply_action:mode};
    return {reply_action:m.initialMode==='auto'?'agent':'hold'};
  }
  async function respond(m){
    const result=decision(m);
    const answer=checks.get(m.text.trim().toLowerCase());
    if(result.reply_action!=='agent'||!answer)return result;
    try{
      const posted=await send(answer,m.mid,'@check/'+m.mid);
      m.done=posted.state==='sent';
      return {reply_action:m.done?'sent':'review',outbound:posted.sent};
    }catch(e){
      if(!(e instanceof ClientError || e instanceof Unavailable))throw e;
      return {reply_action:'review'};
    }
  }
  const received=mid=>incoming.find(m=>m.mid===mid);
  const sent=mid=>mid===contact.mid || outgoing.some(m=>m.mid===mid);
  // Connect may already have saved and ACKed the first verified reply.
  if(contact.reply && !received(contact.reply.mid)){
    const {mid,reply_to,text}=contact.reply;
    check(contact.reply.sender===peer && contact.reply.recipient===s.address && reply_to===contact.mid && midOK.test(mid));
    incoming.push({mid,reply_to,text,done:false});
  }
  async function checkCard(raw){
    const card=await verifyCard(raw,s.issuer,peer);
    check(fingerprint(peer,card.signing,card.recipient)===contact.pin,'peer card mismatch');
    return card;
  }
  async function accept(){
    check(cmd.pin===contact.pin,'peer fingerprint mismatch');
    const info=await api('/card/'+peer);
    await checkCard(info.card);
    check((await api('/contact/accept',{sender:peer})).accepted_contact===peer);
    contact.accepted=true;
    contact.card=info.card;
    save();
    return {state:'accepted',peer};
  }
  async function sync(onlyPong){
    let failedFiles=0;
    const card=await checkCard((await api('/card/'+peer)).card);
    const rows=await api('/inbox');
    check(Array.isArray(rows));
    for(const row of rows){
      if(row?.sender!==peer || typeof row.mid!=='string' || !midOK.test(row.mid) ||
          typeof row.body!=='string' || typeof row.pending!=='boolean')continue;
      const old=received(row.mid);
      let msg;
      try{
        msg=await openMessage(s,peer,card,row,!onlyPong && accepted && !row.pending);
        if(onlyPong && (row.pending || msg.reply_to!==onlyPong || msg.text!=='MUNINN PONG' || msg.attachment))continue;
        check(msg.reply_to===null || (typeof msg.reply_to==='string' && midOK.test(msg.reply_to) && sent(msg.reply_to)));
        if(row.pending)checkPending(msg.text);
        if(old)check(old.text===msg.text && old.reply_to===msg.reply_to && equal(old.attachment,msg.attachment));
        if(msg.attachment && !old)await files.receive(api,s.identity,peer,msg);
      }catch(e){
        if(e instanceof Unavailable || e.code==='ENOSPC')throw e;
        if(msg?.attachment)failedFiles++;
        continue;
      }
      const {mid,reply_to,text}=msg;
      if(!old){
        const initialMode=accepted && !row.pending && reply_to===null ? replyMode() : undefined;
        incoming.push({mid,reply_to,text,done:false,initialMode,attachment:msg.attachment,verifiedPin:contact.pin});
        if(contact.mid && reply_to===contact.mid && !contact.reply)contact.reply=msg;
        save(); // A crash or lost ACK can only redeliver an already stored MID.
      }
      check((await api('/ack',{sender:peer,mid})).acked===true);
      if(mid===contact.reply?.mid && !contact.acked){
        contact.acked=true;
        save();
      }
    }
    if(failedFiles)throw new ClientError(`첨부 ${failedFiles}건 검증·저장 실패 · 해당 메시지는 ACK하지 않았습니다. inbox로 재개하세요.`);
  }
  const unread=m=>!m.done && !m.read;
  // --new is a repeatable work queue (legacy cursor never consumes delivery).
  const pendingMode=['--pending','--new'].includes(cmd.filter);
  const unhandled=(rows=incoming)=>rows.filter(pendingMode ? m=>!m.done : unread).map(m=>m.mid);
  const responses=mid=>incoming.filter(m=>m.reply_to===mid).map(m=>m.mid);
  async function relayStatus(mid){
    const {status,task=null,own_session,peer_session}=await api('/status/'+mid);
    check(['waiting','acknowledged','unknown'].includes(status));
    if(task!==null){
      check(Object.keys(task).sort().join()==='accepted_at,alerted_at,started_at,state');
      check(['accepted','running','start_timeout'].includes(task.state) && Number.isSafeInteger(task.accepted_at));
      for(const t of [task.started_at,task.alerted_at])check(t===null||Number.isSafeInteger(t));
    }
    // A committed delivery can outlive its HTTP response.
    const row=outgoing.find(m=>m.mid===mid);
    if(row?.state==='queued' && status!=='unknown'){
      row.state='accepted';
      delete row.chunks;
      save();
    }
    const delivery=status==='acknowledged' ? 'received' : status==='waiting' ? 'sent' :
      row?.state==='queued' ? 'queued' : 'unknown';
    // For display only: a peer can also type a receipt label in an ordinary reply.
    // Never use it for authorization, retries, marking done or choosing an outcome.
    const labels={'수락':'accepted','시작':'started','완료':'completed','실패':'failed','보류':'held','확인 요청':'confirm'};
    const peer_reports=[];
    for(const reply of incoming){
      if(reply.reply_to!==mid)continue;
      const header=/^\[([^\]\r\n]+)\](?:\s|$)/u.exec(reply.text);
      if(header && Object.hasOwn(labels,header[1]))peer_reports.push({mid:reply.mid,phase:labels[header[1]]});
    }
    return {mid,status,delivery,task,responses:responses(mid),peer_reports,own_session,peer_session};
  }
  if(cmd.action==='progress-check'){
    check(accepted && outgoing.some(m=>m.mid===cmd.mid&&m.text==='MUNINN PING'&&m.reply_to===null&&m.verifiedPin===contact.pin));
    await sync(cmd.mid);
    return;
  }
  if(cmd.action==='status'){
    check(sent(cmd.mid),'unknown outgoing MID');
    try{await sync()}catch(e){if(!e.message.startsWith('peer_session_expired'))throw e}
    return relayStatus(cmd.mid);
  }
  if(cmd.action==='notify'){
    const config=contact.pickup??={mode:'off',cursor:null,last_run:null};
    const notifications=[];
    if(['on','all','off'].includes(cmd.mode)){
      if(cmd.reply)replyPolicy(s,cmd.scope??peer,cmd.reply);
      if(config.mode==='off'){
        config.cursor=incoming.at(-1)?.mid??null;
        config.last_run=null;
      }
      config.mode=cmd.mode;
      save();
    }else if(cmd.mode==='run' && config.mode!=='off'){
      const start=config.cursor ? incoming.findIndex(m=>m.mid===config.cursor)+1 : 0;
      check(!config.cursor || start>0,'invalid notification cursor');
      await sync();
      for(const m of incoming.slice(start).filter(unread)){
        const status=m.reply_to && ['[수락]','[시작]'].includes(m.text.trim());
        if(!status || config.mode==='all')notifications.push({sender:peer,mid:m.mid,reply_to:m.reply_to,
          level:status?'status':'message',...files.describe(peer,m),...await respond(m)});
      }
      config.cursor=incoming.at(-1)?.mid??null;
      config.last_run=now();
      save();
    }
    return {enabled:config.mode!=='off',mode:config.mode,last_run:config.last_run,notifications,reply_policy:replyMode()};
  }
  if(cmd.action==='tick'||cmd.action==='inbox'){
    // A query may sync and ACK durable encrypted storage, but it is not
    // a successful report/processing receipt. Legacy newCursor is ignored:
    // recover any unfinished row, including one consumed by the old cursor.
    // Explicit --since remains caller-owned and only advances on caller success.
    const since=cmd.since;
    const start=since ? incoming.findIndex(m=>m.mid===since)+1 : 0;
    check(!since || start>0,'unknown cursor for this peer');
    await sync();
    const cursor=incoming.at(-1)?.mid??null;
    const rows=incoming.slice(start);
    const visible=cmd.filter==='--unread' ? rows.filter(unread) : pendingMode ? rows.filter(m=>!m.done) : rows;
    const result={accepted,cursor};
    if(cmd.action==='tick')result.unhandled=unhandled(rows);
    else result.messages=visible.map(m=>({mid:m.mid,reply_to:m.reply_to,done:m.done,read:!!m.read,...files.describe(peer,m)}));
    if(accepted && !s.replyPrompted && replyMode()==='unset'){
      for(const m of visible.filter(unread)){
        const {reply_setup}=decision(m);
        if(reply_setup){result.reply_setup=reply_setup;save();break}
      }
    }
    return result;
  }
  if(cmd.action==='read'||cmd.action==='done'){
    const row=received(cmd.mid);
    check(row,'unknown incoming MID');
    const {mid,reply_to,text}=row;
    if(cmd.action==='read'){
      const policy=decision(row);
      if(!row.read || policy.reply_setup){row.read=true;save()}
      return {sender:peer,recipient:s.address,mid,reply_to,text,...(row.verifiedPin===contact.pin?{senderFingerprint:contact.pin}:{}),...files.describe(peer,row),...policy};
    }
    row.done=true;
    save();
    return {done:mid};
  }
  if(cmd.action==='wake'){
    const {wake}=await api('/wake');
    check(typeof wake==='boolean');
    return {wake};
  }
  if(cmd.action==='accept')return accept();
  if(cmd.action==='outbox')return {messages:outgoing.map(({mid,reply_to,state})=>({mid,reply_to,state}))};

  async function send(text,reply_to,key,retry,file){
    check(contact.accepted===true,'contact not accepted');
    let row;
    if(retry){
      row=outgoing.find(m=>m.mid===retry);
      check(row,'unknown outgoing MID');
    }else{
      if(reply_to!==null)check(received(reply_to),'unknown incoming MID');
      if(key!==undefined)row=outgoing.find(m=>m.key===key);
      if(row){
        check(row.reply_to===reply_to && row.text===text && row.attachment?.sha256===file?.meta.sha256 &&
          row.attachment?.name===file?.meta.name,'KEY already used for different message');
        if(row.state==='accepted')return {state:'sent',sent:row.mid,...row.leaseHints};
      }
    }
    if(row)check(row.created<=now() && now()<row.created+ttl,'outside 24h retry window');
    // A cached, signed card permits local queueing offline, never delivery
    // without rechecking the relay's current card and contact policy.
    let info;
    try{info=await api('/card/'+peer)}catch(e){if(!(e instanceof Unavailable))throw e}
    const card=await checkCard(info===undefined ? contact.card : info.card);
    if(info){
      check(['requests','contacts','open'].includes(info.first_contact) && typeof info.approved==='boolean');
      if(!info.approved){
        check(!file && !row?.attachment,'상대가 연락처를 수락한 후 첨부할 수 있습니다.');
        check(info.first_contact!=='contacts',contactsOnly);
        if(info.first_contact==='requests')checkPending(row?.text??text);
      }
    }
    if(!row){
      const mid=randomId();
      const payload=file?await files.prepare(file,card.recipient):{};
      const body=await seal(sign,s.address,peer,card.recipient,mid,reply_to,text,payload.attachment);
      check(Buffer.from(body,'base64').length<=65536,'본문 인코딩 한도 초과 · TXT로 첨부하세요.');
      row={mid,reply_to,text,key,body,...payload,created:now(),state:'queued',verifiedPin:contact.pin};
      outgoing.push(row);
      save(); // Commit the exact ciphertext and idempotency binding before POST.
    }
    const {mid,body}=row;
    check(now()<row.created+ttl);
    if(info){
      try{
        const parts=row.attachment?await files.upload(api,peer,row,()=>now()<row.created+ttl):undefined;
        check(now()<row.created+ttl);
        check((await api('/envelopes',{recipient:peer,mid,body,parts})).accepted===mid);
        delete row.chunks;
        row.leaseHints={own_session:info.own_session,peer_session:info.peer_session};
        row.state='accepted';
        save();
      }catch(e){if(!(e instanceof Unavailable))throw e}
    }
    return {state:row.state==='accepted'?'sent':'queued',sent:mid,...row.leaseHints};
  }
  if(cmd.action==='auto-reply'){
    const m=received(cmd.mid);
    check(m && decision(m).reply_action==='agent','automatic reply not allowed');
    const result=await send(cmd.text,m.mid,'@agent/'+m.mid);
    if(result.state==='sent'){m.done=true;save()}
    return result;
  }
  if(cmd.action==='send'||cmd.action==='reply'||cmd.action==='retry'){
    return send(cmd.text,cmd.action==='reply'?cmd.mid:null,cmd.key,cmd.action==='retry'?cmd.mid:null,cmd.file);
  }
  check(false);
}
const shortCode=/^[A-Za-z0-9_-]{32}$/;
async function invitation(url,peer,resume){
  const prefix=origin+'/#link/';
  let proof;
  const short=url.startsWith(origin+'/i/');
  if(short){
    const code=url.slice((origin+'/i/').length);
    check(shortCode.test(code),'invalid short invitation');
    ({proof}=await post('/v1/resolve',{code,resume}));
    if(!proof && !resume)return {retry:true};
    check(typeof proof==='string' && proof.length<=4096,'already used invitation');
  }else{
    check(url.startsWith(prefix),'expected Muninn link on stdin');
    proof=url.slice(prefix.length);
  }
  const link=await verify(proof,'muninn-link+jws',decodeJwt(proof).key);
  check(!short || link.kind!=='card');
  check(link.address===peer && link.aud===origin && ['card','invite','session'].includes(link.kind)
    && midOK.test(link.id) && pinOK.test(link.fingerprint) && Number.isSafeInteger(link.exp)
    && link.exp>now(),'invalid or expired invitation');
  return {proof,link,short};
}
async function introduce({s,peer,api,sign,save},cmd){
  const {proof,link}=cmd;
  const pin=link.fingerprint;
  check(!s.contacts[peer] || s.contacts[peer].pin===pin,'peer fingerprint mismatch');
  const fingerprintHere=fingerprint(s.address,s.key,s.recipient);
  console.error(JSON.stringify({address:s.address,fingerprint:fingerprintHere}));
  const request={owner:peer,proof,fingerprint:fingerprintHere};
  const joins=s.joins??={};
  const deadline=Math.min(link.exp,now()+300);
  let stage='waiting';
  for(;now()<deadline;await new Promise(resolve=>setTimeout(resolve,1500))){
    try{
      const state=await api('/intro/claim',request);
      const {id,first,reply}=state;
      check(['pending','approved','sent','received','reply','complete'].includes(state.stage));
      stage=state.stage;
      check(midOK.test(id) && (link.kind==='card'||link.id===id));
      if(stage==='pending')continue;
      if(s.session && !s.session.expires){
        const own=await verifyCard((await api('/card/'+s.address)).card,s.issuer,s.address);
        check(fingerprint(s.address,own.signing,own.recipient)===fingerprintHere);
        checkLease(state.expires);
        s.session.expires=state.expires;save();
      }
      const raw=(await api('/card/'+peer)).card;
      const card=await verifyCard(raw,s.issuer,peer);
      check(fingerprint(peer,card.signing,card.recipient)===pin
        && JSON.stringify(pub(link.key))===JSON.stringify(pub(card.signing)),'peer card mismatch');
      let row=joins[id];
      if(!row && stage==='approved'){
        const mid=randomId();
        const body=await seal(sign,s.address,peer,card.recipient,mid,null,'MUNINN PING '+id);
        row=joins[id]={peer,pin,mid,body};save();
      }
      check(row && row.peer===peer && row.pin===pin);
      if(stage==='approved'){
        await api('/intro/send',{id,mid:row.mid,body:row.body});
        continue;
      }
      check(first===row.mid);
      if(stage==='sent'||stage==='received')continue;
      check(midOK.test(reply));
      if(stage==='reply'){
        const msg=await openMessage(s,peer,card,{mid:reply,body:state.body});
        check(msg.reply_to===first && msg.text==='MUNINN PONG '+id);
        row.verified=reply;save();
        check((await api('/intro/finish',{id,mid:reply})).stage==='complete');
      }else check(stage==='complete' && row.verified===reply);
      // Joining is an explicit contact decision, never a work grant.
      check((await api('/contact/accept',{sender:peer})).accepted_contact===peer);
      const contact=s.contacts[peer]??={pin,mid:first};
      contact.card=raw;contact.accepted=true;
      delete row.body;save();
      return {state:'complete',address:s.address,peer,sent:first,received:reply,expires:s.session?.expires};
    }catch(e){if(!(e instanceof Unavailable))throw e}
  }
  check(now()<link.exp,'expired invitation');
  return {state:stage,address:s.address,fingerprint:fingerprintHere,resume:true};
}
function checkedSettings({enabled,mode,limit}){
  check(typeof enabled==='boolean' && ['requests','contacts','open'].includes(mode));
  check(Number.isInteger(limit) && limit>=1 && limit<=100);
  return {enabled,mode,limit};
}
async function ownerConsole({s,api,sign,save,requestProof},pin,{action,target,settings,approval,removal}){
  if(action==='unregister-preview'||action==='unregister'){
    check(removal && (action==='unregister-preview'?!removal.intent:!!removal.intent) && !removal.purgeLocal);
    return unregister({s,api,save},removal);
  }
  if(action==='settings'){
    const update=checkedSettings(settings);
    check(equal(await api('/intro/settings',update),update));
  }
  if(action==='state')await ownerContacts({s,api,save});
  const list=await api('/intro/list');
  const config=checkedSettings(list.settings);
  if(s.session){checkLease(s.session.expires);check(list.session_expires===s.session.expires)}
  if(['invite','session','card','sign-invite','sign-session'].includes(action)){
    const kind=action.replace(/^sign-/,'');
    check(config.enabled && (kind!=='session'||list.session_invites===true));
    const id=randomId(), expires=Math.min(now()+(action==='card'?30*ttl:3600),s.session?.expires??Infinity);

    const proof=await sign('muninn-link+jws',{kind,id,aud:origin,address:s.address,key:s.key,fingerprint:pin,exp:expires});
    if(action!==kind){
      const auth=s.session?pub(s.session.auth):undefined;
      return {signature:await requestProof('/intro/create',{proof,auth})};
    }
    const issued=await api('/intro/create',{proof});
    check(issued.id===id);
    let url=origin+'/#link/'+proof;
    if(kind!=='card' && issued.code!==undefined){
      check(typeof issued.code==='string' && shortCode.test(issued.code));
      url=origin+'/i/'+issued.code;
    }
    return {kind:action,expires,url,quota:issued.quota};
  }
  check(['state','settings','approve','inspect','progress'].includes(action) && Array.isArray(list.items));
  const records=s.introductions??={};
  const domain='.'+originHost();
  const validAddress=value=>typeof value==='string' && value.endsWith(domain)
    && validLabel.test(value.slice(0,-domain.length));
  function diagnostic(item){
    // Never echo raw verification errors, proofs, keys or envelope contents.
    const result={stage:'invalid',reason:'malformed_item'};
    if(typeof item?.id==='string' && midOK.test(item.id))result.id=item.id;
    if(validAddress(item?.address))result.address=item.address;
    if(typeof item?.fingerprint==='string' && pinOK.test(item.fingerprint))result.fingerprint=item.fingerprint;
    if(['invite','session','card'].includes(item?.kind))result.kind=item.kind;
    return result;
  }
  async function validate(item,issue={}){
    const {id,address,fingerprint:fp,claim,key,recipient,kind,stage}=item;
    check(typeof id==='string' && midOK.test(id) && address!==s.address && validAddress(address)
      && typeof recipient==='string' && ['invite','session','card'].includes(kind));
    check(['pending','approved','sent','received','reply','complete'].includes(stage));
    const contact=s.contacts[address];
    issue.reason='fingerprint_mismatch';
    check(fp===fingerprint(address,key,recipient));
    issue.reason='claim_invalid';
    const req=await verify(claim,'muninn-request+jws',key);
    check(req.iss===address && req.aud===origin && req.path==='/intro/claim'
      && req.data.owner===s.address && req.data.fingerprint===fp);
    issue.reason='invitation_invalid';
    const link=await verify(req.data.proof,'muninn-link+jws',s.key);
    check(link.aud===origin && link.address===s.address && link.fingerprint===pin && equal(link.key,s.key)
      && Number.isSafeInteger(link.exp) && typeof link.id==='string' && midOK.test(link.id)
      && link.kind===kind && (kind==='card'||link.id===id));
    const decision={id,address,fingerprint:fp};
    const hash=digest(claim);
    if(item.link!==undefined){
      check(item.link===link.id);
      Object.assign(decision,{link:link.id,kind,inviter:pin,claim_hash:hash});
    }
    issue.reason='invitation_expired';
    check(link.exp>now());
    if(contact && contact.pin!==fp){
      issue.reason='peer_pin_mismatch';
      check(kind==='session' && typeof item.previous==='string' && pinOK.test(item.previous));
      issue.reason='previous_pin_mismatch';
      check(contact.pin===item.previous);
      issue.reason='outbox_pending';
      check(!contact.outgoing?.some(m=>m.state==='queued' && now()<m.created+ttl));
    }
    // Legacy pilot approvals use a shorter wire target. Still bind the local click to this exact claim.
    issue.reason='decision_mismatch';
    if(records[id])check(records[id].hash===hash && equal(records[id].decision,decision));
    return {decision,hash};
  }
  let refreshQuota=false;
  async function advance(item,decision,hash){
    const {id,address:peer,fingerprint:fp,first}=item;
    let stage=item.stage;
    let row=records[id];
    if(stage==='pending'){
      if(!row || !config.enabled)return stage;
      check(row.approved && !row.response);
      check((await api('/intro/approve',decision)).stage==='approved');
      refreshQuota=true;
      stage='approved';
    }
    check(row?.approved || (item.kind==='card' && (config.mode==='open'||s.contacts[peer]?.accepted)));
    if(stage==='reply'||stage==='complete'){
      check(row?.response && row.response.parent===first);
      if(row.response.body){delete row.response.body;save()}
      return stage;
    }
    if(!config.enabled)return stage;
    const raw=(await api('/card/'+peer)).card;
    const card=await verifyCard(raw,s.issuer,peer);
    check(fingerprint(peer,card.signing,card.recipient)===fp);
    if(row?.approved && s.contacts[peer] && s.contacts[peer].pin!==fp){
      check(item.kind==='session' && item.previous===s.contacts[peer].pin);
      // Keep old receipts locally, never feed them to the new peer's conversation.
      (s.retiredContacts??={})[item.previous]=s.contacts[peer];
      row.pongMid=randomId();
      s.contacts[peer]={pin:fp,mid:row.pongMid};
    }
    if(row?.approved && !s.contacts[peer]?.accepted){
      // Approval stands even if the guest never sends PING. Reserve this introduction's PONG ID.
      if(!s.contacts[peer]){
        row.pongMid=randomId();
        s.contacts[peer]={pin:fp,mid:row.pongMid};
      }
      s.contacts[peer].card=raw;
      s.contacts[peer].accepted=true;
      save();
    }
    if(stage==='approved')return stage;
    check(typeof first==='string' && midOK.test(first));
    if(stage==='sent'){
      const msg=await openMessage(s,peer,card,{mid:first,body:item.body});
      check(msg.reply_to===null && msg.text==='MUNINN PING '+id);
      if(!row?.response){
        const mid=row?.pongMid??randomId();
        const body=await seal(sign,s.address,peer,card.recipient,mid,first,'MUNINN PONG '+id);
        row=records[id]??={decision,hash};
        row.response={id,parent:first,mid,body};
        const contact=s.contacts[peer]??={pin:fp,mid};
        contact.card=raw;
        save(); // The same signed, encrypted reply survives a lost receipt or process exit.
      }
      check(row.response.parent===first && row.response.body);
      check((await api('/intro/receive',{id,mid:first})).stage==='received');
      return 'received';
    }
    check(stage==='received' && row?.response?.parent===first && row.response.body);
    check((await api('/intro/reply',row.response)).stage==='reply');
    return 'reply';
  }
  // Even on relays with the short legacy decision, bind the menu to the exact claim.
  const reference=item=>digest(item.id+':'+item.claim);
  if(action==='approve' && approval){
    const matches=list.items.filter(item=>typeof item?.claim==='string' && reference(item)===approval.ref);
    check(matches.length===1 && matches[0].stage==='pending' && matches[0].address===approval.address &&
      matches[0].fingerprint===approval.fingerprint,'신청이 바뀌었거나 주소·기기 지문이 일치하지 않아 승인하지 않았습니다.');
    target=(await validate(matches[0])).decision;
  }
  if(action==='approve'){
    const matches=list.items.filter(item=>item?.id===target.id);
    check(config.enabled && matches.length===1 && matches[0].stage==='pending');
    const {decision,hash}=await validate(matches[0]);
    check(equal(target,decision) && !records[decision.id]);
    records[decision.id]={decision,hash,approved:true};
    save(); // Only a fresh click records intent. State polling retries this exact decision.
  }
  const items=[];
  for(const item of list.items){
    const issue=diagnostic(item);
    try{
      if(item.stage==='registered'){
        const {id,address,fingerprint:fp,kind,stage}=item;
        check(midOK.test(id) && address.endsWith(domain) && validLabel.test(address.slice(0,-domain.length))
          && fp===fingerprint(address,item.key,item.recipient));
        items.push({id,address,fingerprint:fp,kind,stage});
        continue;
      }
      const {decision,hash}=await validate(item,issue);
      issue.reason='progress_failed';
      const stage=action==='inspect'?item.stage:await advance(item,decision,hash);
      items.push({...decision,kind:item.kind,stage,reentry:!!item.previous,
        ...(action==='inspect'?{ref:reference(item)}:{})});
    }catch(e){
      if(e instanceof Unavailable || e.syscall || action==='approve' && item?.id===target.id)throw e;
      items.push(issue);
    }
  }
  const contacts=Object.entries(s.contacts).map(([address,c])=>({address,state:c.accepted?'accepted':'pending'}));
  return {address:s.address,portable:true,items,contacts,settings:config,session_invites:list.session_invites===true,
    quota:refreshQuota?(await api('/intro/list')).quota:list.quota,managed_sessions:list.managed_sessions===true};
}
// Both stdio and CLI enter here inside the existing single-device lock. No new
// key store, contact cache, quota ledger, registration or delegation path.
// Host-scheduled metadata pickup: accepted peers only, no reply decisions
// executed, no read/done marks, no configuration or registration changes.
// Verify with the original device-pinned relay issuer, never a key from the notice.
async function clientUpdate({s,api,save},args=[]){
  const state=structuredClone(s.clientUpdate??{});
  if(args.length){
    const result=updatePreference(state,args,now());s.clientUpdate=state;save();return result;
  }
  if(state.off)return {state:'off'};
  const nonce=randomId(),at=now();
  let raw;
  try{raw=await api('/client/update',{nonce})}catch{return {state:'unavailable'}}
  try{
    const c=await verify(raw.proof,'muninn-client-update+jws',s.issuer);
    check(Object.keys(c).sort().join()==='address,aud,fingerprint,issued,nonce,notice'&&
      c.aud===origin&&c.address===s.address&&c.fingerprint===fingerprint(s.address,s.key,s.recipient)&&
      c.nonce===nonce&&Number.isSafeInteger(c.issued)&&Math.abs(at-c.issued)<=90);
    const result=observeUpdate(state,c.notice,pkg.version,at);
    if(!equal(s.clientUpdate??{},state)){s.clientUpdate=state;save()}
    return {...result,source:origin===defaultOrigin?'official':'self-hosted',origin};
  }catch(e){if(e.syscall)throw e;return {state:'invalid'}}
}
async function inboxCheck(ctx){
  const {s,api,save}=ctx;
  await checkIssuedCard(s,(await api('/card/'+s.address)).card);
  await ownerContacts(ctx);
  const peers=Object.keys(s.contacts).filter(peer=>s.contacts[peer].accepted===true).sort();
  const messages=[];
  for(const peer of peers){
    const result=await conversation({...ctx,peer},{action:'inbox',filter:'--pending'});
    if(result.accepted)for(const row of result.messages)
      messages.push({peer,mid:row.mid,reply_to:row.reply_to,read:row.read});
  }
  return {page:'inbox_check',address:s.address,checkedAt:now(),peers:peers.length,messages,clientUpdate:await clientUpdate(ctx),...(s.removedContacts?{unregistered:Object.values(s.removedContacts)}:{})};
}

// A task result has no caller-supplied destination. Resolve the original
// signed initial request inside the same device lock, not the last chat opened.
async function taskResult(ctx,{mid,key,text,file}){
  const {s,api}=ctx;
  check(midOK.test(mid)&&midOK.test(key),'expected original MID and unique 32-hex KEY');
  await ownerContacts(ctx);
  const matches=Object.entries(s.contacts??{}).flatMap(([peer,c])=>
    (c.incoming??[]).filter(m=>m.mid===mid).map(m=>({peer,c,m})));
  // Never reuse a retired request, even if a re-enrolled device has that MID.
  const retired=Object.values(s.retiredContacts??{}).some(c=>(c.incoming??[]).some(m=>m.mid===mid));
  check(!retired&&matches.length===1,'unknown, retired or ambiguous original MID');
  const {peer,c,m}=matches[0];
  check(c.accepted===true&&m.reply_to===null&&m.verifiedPin===c.pin&&pinOK.test(c.pin),
    'original request must be an initial message from a current verified contact');
  const info=await api('/card/'+peer);
  const card=await verifyCard(info.card,s.issuer,peer);
  check(fingerprint(peer,card.signing,card.recipient)===c.pin,'original sender card changed');
  const taskKey='@task/'+key;
  const otherKey=Object.entries(s.contacts??{}).some(([address,contact])=>address!==peer&&
    (contact.outgoing??[]).some(m=>m.key===taskKey));
  const retiredKey=Object.values(s.retiredContacts??{}).some(contact=>(contact.outgoing??[]).some(m=>m.key===taskKey));
  check(!otherKey&&!retiredKey,'KEY already used for another task origin');
  const result=await conversation({...ctx,peer},{action:'reply',mid,key:taskKey,text,file});
  return {page:'task_result',recipient:peer,recipientFingerprint:c.pin,reply_to:mid,...result};
}

async function manage(ctx,pin,{page,kind,approve,scope='all',mode,post,open}){
  const {s,api,save}=ctx;
  await checkIssuedCard(s,(await api('/card/'+s.address)).card);
  const {owner,connections}=await ownerContacts(ctx);
  const run=request=>ownerConsole(ctx,pin,request);
  const extra=s.removedContacts?{unregistered:Object.values(s.removedContacts)}:{};
  if(page==='invite' && kind){
    const {url,expires}=await run({action:kind});
    extra.invitation={kind,url,expires};
    extra.notice='초대를 발급했습니다. 신청 승인은 별도입니다.';
  }
  if(page==='pending'){
    await run(approve?{action:'approve',approval:approve}:{action:'progress'});
    if(approve)extra.notice=approve.address+' 연결을 승인했습니다.';
  }
  // Approval may have issued a card and connected a peer. Read back
  // without advancing another step or displaying the pre-approval quota.
  let listing;
  try{listing=await run({action:'inspect'})}
  catch(e){
    // A non-sponsor may view its own verified contacts, not the inviter's ledger.
    if(e.message!=='HTTP 403' || !['connections','reply_policy','mail'].includes(page))throw e;
    listing={items:[],settings:{enabled:false},quota:{connections},restricted:true};
  }
  check(listing.quota.connections.own===owner.length,'refresh connections');
  const accepted=Object.keys(s.contacts).filter(a=>s.contacts[a].accepted).sort();
  check(scope==='all' || accepted.includes(scope),'accepted contact required');
  if(page==='mail'){
    check((!post && !open) || scope!=='all','연락처를 선택하세요.');
    if(scope==='all')scope=owner[0]??accepted[0]??'all';
    extra.messages=[];
    if(scope!=='all'){
      const chat=cmd=>conversation({...ctx,peer:scope},cmd);
      const contact=s.contacts[scope];
      if(open){
        const row=contact.incoming?.find(m=>m.mid===open);
        check(row?.attachment);
        return {preview:files.preview(scope,row)};
      }
      if(post){
        check(post.text.trim() && Buffer.byteLength(post.text)<=8192,'본문은 UTF-8 1~8192바이트입니다. 긴 글은 TXT로 첨부하세요.');
        const file=post.file && files.fileData(post.file.name,Buffer.from(post.file.data,'base64'));
        const r=await chat({action:post.parent?'reply':'send',mid:post.parent,text:post.text,key:'@app/'+post.key,file});
        extra.notice=r.state==='sent'?'전송 완료 · '+(file?.meta.name??'메시지'):'전송 대기 · CLI retry '+r.sent;
      }else await chat({action:'inbox'});
      extra.messages=(contact.incoming??[]).slice(-30).reverse().map(m=>({mid:m.mid,text:m.text,...files.describe(scope,m)}));
    }
  }
  if(page==='reply_policy' && mode){
    replyPolicy(s,scope,mode);save();extra.notice='응답 설정을 저장했습니다.';
  }
  const pending=[],progress=[];
  const stages={approved:'승인됨',sent:'첫 메시지 도착',received:'수신 확인',reply:'답장 발송',complete:'왕복 확인'};
  const kinds={invite:'일반',session:'세션',card:'주소 카드'};
  let invalid=0;
  for(const {address,ref,stage,kind,reentry} of listing.items){
    if(stage==='pending')pending.push({address,ref,kind:kinds[kind],reentry});
    else if(stage==='invalid')invalid++;
    else if(stages[stage])progress.push({address,stage:stages[stage]});
  }
  return {page,address:s.address,owner,external:accepted.filter(a=>!owner.includes(a)),quota:listing.quota,
    restricted:!!listing.restricted,enabled:listing.settings.enabled,sessions:!!listing.session_invites,
    policies:['all',...accepted].map(a=>replyPolicy(s,a,'status')),scope,pending,progress,invalid,...extra};
}
async function newDevice(address){
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'P-256'});
  const identity=await age.generateHybridIdentity();
  return {origin,address,identity,recipient:await age.identityToRecipient(identity),
    secret:privateKey.export({format:'jwk'}),key:pub(publicKey.export({format:'jwk'})),contacts:{}};
}
async function device(folder,address,peer,cmd){
  const expected=cmd.pin;
  const file=join(folder,'device.bin'), unlock=join(folder,'local.key');
  const saved=secure(file,{optional:true}), key=secure(unlock,{optional:true});
  const temporary=cmd.action==='join-session';
  const joining=cmd.action==='join'||temporary;
  const issuing=cmd.action==='issue';
  if(!issuing && cmd.action!=='connect' && !(joining && cmd.link && cmd.link.kind!=='card'))check(saved && key?.size===32,'missing or incomplete device');
  const readOnly={flag:constants.O_RDONLY|constants.O_NOFOLLOW};
  if(!key || key.size<32){
    check(!saved);
    const tmp=unlock+'.'+randomId();
    writeFileSync(tmp,randomBytes(32),{flag:'wx',mode:0o600,flush:true});
    renameSync(tmp,unlock);
  }else{
    check(key.size===32);
  }
  const wrap=readFileSync(unlock,readOnly);
  check(wrap.length===32);
  let s;
  function save(){
    const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',wrap,iv);
    const ciphertext=Buffer.concat([cipher.update(JSON.stringify(s),'utf8'),cipher.final()]);
    const tmp=file+'.'+randomId();
    writeFileSync(tmp,Buffer.concat([iv,cipher.getAuthTag(),ciphertext]),{flag:'wx',mode:0o600,flush:true});
    renameSync(tmp,file);
  }
  if(saved){
    const buf=readFileSync(file,readOnly);
    const open=createDecipheriv('aes-256-gcm',wrap,buf.subarray(0,12));
    open.setAuthTag(buf.subarray(12,28));
    s=JSON.parse(Buffer.concat([open.update(buf.subarray(28)),open.final()]).toString('utf8'));
    check(sameOrigin(s.origin),'saved device origin mismatch');
    check(s.address===address,'NAME does not match saved device');
    if(cmd.retry){
      check(s.resume?.url===digest(cmd.text.trim()) && pinOK.test(s.resume.binding),'use the original private home');
      Object.assign(cmd,await invitation(cmd.text.trim(),peer,s.resume.binding));
      check(temporary===(cmd.link.kind==='session'),'invitation type does not match command');
    }
    if(cmd.action==='connection-progress'||cmd.action==='manage'&&cmd.request.page==='connection_progress'){
      await checkLocalKeys(s);
      if(!s.issuedCard)await checkTransfer(s);
      return connectionProgress({s,api,save},cmd.request);
    }
    if(cmd.action==='session-status'){
      check(s.session && s.transfer && s.issuedCard===undefined,'transferred session required');
      await checkTransfer(s);
      if(s.session.next)await renewSession({s,api,save,sign},localPin());
      if(s.session.expires!==undefined)checkLease(s.session.expires);
      await checkIssuedCard(s,(await api('/card/'+address)).card);
      const {expires,fingerprint:pin,key}=await api('/session/lease');
      check(pin===localPin() && equal(key,s.session.auth?pub(s.session.auth):null));
      checkLease(expires);
      if(s.session.expires===undefined){s.session.expires=expires;save()}
      else check(s.session.expires===expires);
      await renewSession({s,api,save,sign},pin);
      return {state:s.session.expires-now()<=ttl/2?'approaching':'active',address,fingerprint:pin,expires:s.session.expires};
    }
    if(temporary)check(s.session?.id===cmd.link.id && s.session.pin===cmd.link.fingerprint,'use the same session link and private home');
    if(s.session){
      check(temporary || (!joining && cmd.action!=='connect' && s.session.expires),'session device cannot register again');
    }
  }
  if(issuing || s?.issuedCard!==undefined){
    if(!s){
      s=await newDevice(address);
      s.issuedCard=null; // Only an interrupted issue may resume without a card.
      save();
    }
    check(s.issuedCard!==undefined && !s.session && !s.transfer,'cannot issue on an existing registration');
    await checkLocalKeys(s);
    check(typeof s.secret.d==='string');
    await importJWK(s.secret,'ES256'); // Validate the private scalar against the public point.
    if(s.issuedCard===null)check(issuing,'resume issue first');
    else await checkIssuedCard(s,s.issuedCard);
    if(issuing)return issue({s,api,save});
  }else if(!s?.transfer && (joining || cmd.action==='connect')){
    check(!joining||cmd.link.kind!=='card','address cards require an existing device');
    const hello=await post('/v1/hello',{address,hello:'MUNINN HELLO'});
    check(midOK.test(hello.ticket));
    if(!s){
      s=await newDevice(address);
      if(temporary)s.session={id:cmd.link.id,pin:cmd.link.fingerprint};
      save();
    }
    const rec=await api('/replace',{ticket:hello.ticket,recipient:s.recipient,session:temporary?cmd.proof:undefined,
      invitation:joining&&!temporary?cmd.proof:undefined});
    const claim=await verify(rec.transfer,'muninn-transfer+jws',hello.temporary);
    check(claim.address===address && claim.ticket===hello.ticket && claim.fingerprint===localPin() && rec.fingerprint===localPin());
    s.transfer=rec.transfer;
    s.temporary=pub(hello.temporary);
    const issuer=pub(rec.issuer);
    check(s.issuer===undefined || JSON.stringify(issuer)===JSON.stringify(s.issuer));
    s.issuer=issuer;
    save();
    if(!joining)return pending(rec.stage);
  }
  function localPin(){return fingerprint(address,s.key,s.recipient)}
  function pending(stage='unknown'){
    const next=stage==='pending'?'서명 신청 접수 · 초대자 승인 대기. 같은 홈과 원래 링크로 join을 재개하세요.':
      stage==='registered'?`주소 등록만 됨. 일반 초대는 node muninn-device.mjs join ${address.split('.')[0]} ${peer} (링크는 표준입력). 세션 초대는 새 임시 홈과 새 이름으로 join-session.`:
      '원래 초대 링크에서 신청 상태를 확인하세요.';
    return {state:'pending',stage,address,fingerprint:localPin(),next};
  }
  function sign(typ,data,secret=s.secret){
    return new CompactSign(Buffer.from(JSON.stringify(data)))
      .setProtectedHeader({alg:'ES256',typ}).sign(createPrivateKey({key:secret,format:'jwk'}));
  }
  function requestProof(path,data,secret=s.session?.auth??s.secret){
    return sign('muninn-request+jws',{iss:address,aud:origin,path,data,iat:now(),jti:randomId()},secret);
  }
  async function api(path,data=null,secret=s.session?.auth??s.secret){
    return post('/v1/rpc',{key:pub(secret),proof:await requestProof(path,data,secret)});
  }
  if(cmd.action!=='connect'){
    if(!s.issuedCard)await checkTransfer(s);
    if(cmd.action==='bird')return birdCommand({s,api,sign,save,origin,localPin:localPin()},cmd);
    if(cmd.action==='unregister-preview'||cmd.action==='unregister'||cmd.action==='manage'&&cmd.request.page==='device_unregister'){
      const request=cmd.request??{target:peer,pin:cmd.pin,intent:cmd.intent,confirm:cmd.confirm,purgeLocal:cmd.purgeLocal};
      const result=await unregister({s,api,save},request);
      if(result.unregistered&&result.purgeLocal){
        try{unlinkSync(file);unlinkSync(unlock)}catch{result.purgeLocal=false;result.localPurgeError=true}
      }
      return result;
    }
    if(cmd.action==='unregister-notices'){const latest=await unregisterNotices({s,api,save});return {new:latest,history:Object.values(s.removedContacts??{})}}
    if(['send','reply','retry','accept','user-connect'].includes(cmd.action))await unregisterNotices({s,api,save});
    if(['username','lookup','user-connect'].includes(cmd.action))return users({s,api,save},cmd.action,peer,cmd.pin);
    if(['send','reply'].includes(cmd.action) && peer.includes('/'))peer=await users({s,api,save},cmd.action,peer);
    if(cmd.action==='owner-intent-create')return ownerIntent({s,api},{create:{username:cmd.username,agent:cmd.agent}});
    if(cmd.action==='owner-intent-list')return ownerIntent({s,api});
    if(cmd.action==='owner-intent-cancel')return ownerIntent({s,api},{cancel:cmd.ref});
    if(cmd.action==='owner-intent-claim')return ownerIntent({s,api},{claim:{anchor:peer,pin:cmd.pin,token:cmd.text}});
    if(cmd.action==='owner-notify')return ownerPending({s,api,save},{notify:true});
    if(['owner-pending','owner-approve','owner-reject'].includes(cmd.action))return ownerPending({s,api,save},cmd.action==='owner-pending'?{}:{decision:{id:cmd.ref,address:peer,fingerprint:cmd.pin,action:cmd.action==='owner-approve'?'approve':'reject'}});
    if(cmd.action==='owner-request'||cmd.action==='owner-confirm'){
      check(!s.session,'permanent device required');
      const raw=(await api('/card/'+peer)).card;
      const card=await verifyCard(raw,s.issuer,peer);
      check(fingerprint(peer,card.signing,card.recipient)===cmd.pin &&
        (!s.contacts[peer]||s.contacts[peer].pin===cmd.pin),'peer fingerprint mismatch');
      const data={peer,peer_fp:cmd.pin,fingerprint:localPin()};
      if(cmd.action==='owner-request'){
        const {ref,expires}=await api('/owner/request',data);
        check(typeof ref==='string' && pinOK.test(ref) && Number.isSafeInteger(expires));
        return {address,fingerprint:localPin(),ref,expires};
      }
      const result=await api('/owner/confirm',{...data,ref:cmd.ref});
      check(result.linked===peer);
      const roster=await ownerContacts({s,api,save});
      check(roster.owner.includes(peer) && s.contacts[peer].pin===cmd.pin);
      return roster;
    }
    if(cmd.action==='reply-policy'){
      const result=replyPolicy(s,peer,cmd.mode);
      if(cmd.mode!=='status')save();
      return result;
    }
    const updateCommand=cmd.action==='update-notices'||cmd.action==='manage'&&cmd.request.page==='update_notices';
    const updateArgs=cmd.updateArgs??cmd.request?.args??[];
    if(updateCommand&&(updateArgs.length||s.clientUpdate?.off))return {page:'update_notices',...await clientUpdate({s,api,save},updateArgs)};
    const localPickup=cmd.action==='notify' && (cmd.mode!=='run'||s.contacts?.[peer]?.pickup?.mode==='off'||!s.contacts?.[peer]?.pickup);
    if(s.session?.expires && !localPickup)await renewSession({s,api,save,sign},localPin());
    if(cmd.action==='manage' && cmd.request.page==='connection_probe')return connectionProbe({s,api,sign,save},cmd.request);
    if(cmd.action==='connection-probe')return connectionProbe({s,api,sign,save},{peer,operation:cmd.mode});
    if(cmd.action==='manage' && cmd.request.page==='owner_intent_claim'){
      const {anchor,pin,token}=cmd.request;
      const result=await ownerIntent({s,api},{claim:{anchor,pin,token}});
      return {page:'owner_intent',address:s.address,intents:[],notice:'신청 접수: 기존 기기의 명시 승인 대기',claim:result};
    }
    if(cmd.action==='manage' && cmd.request.page==='owner_intent')return ownerIntent({s,api},cmd.request);
    if(cmd.action==='manage' && cmd.request.page==='owner_pending')return ownerPending({s,api,save},cmd.request);
    if(updateCommand)return {page:'update_notices',...await clientUpdate({s,api,save})};
    if(cmd.action==='inbox-check'||cmd.action==='manage' && cmd.request.page==='inbox_check')return inboxCheck({s,api,sign,save});
    if(cmd.action==='task-result')return taskResult({s,api,sign,save},cmd);
    if(cmd.action==='manage'&&cmd.request.page==='task_result'){
      const {mid,key,text,file}=cmd.request;
      check(typeof text==='string'&&text.trim()&&Buffer.byteLength(text)<=8192,'invalid task result body');
      return taskResult({s,api,sign,save},{mid,key,text,file:file&&files.fileData(file.name,Buffer.from(file.data,'base64'))});
    }
    if(cmd.action==='manage')return manage({s,api,sign,save,requestProof},localPin(),cmd.request);
    if(cmd.action==='contacts'){
      const {owner,connections}=await ownerContacts({s,api,save});
      const contacts=Object.entries(s.contacts).map(([address,c])=>({address,state:c.accepted?'accepted':'pending'}));
      return {address,owner,contacts,connections,...(s.removedContacts?{unregistered:Object.values(s.removedContacts)}:{})};
    }
    if(cmd.action==='session-revoke'){
      const result=await api('/session/revoke',{address:peer,fingerprint:cmd.pin});
      check(result.closed===true);
      return {closed:true,peer};
    }
    if(['console','sign-invite','sign-session'].includes(cmd.action)){
      if(cmd.request===undefined){
        await checkIssuedCard(s,(await api('/card/'+address)).card);
        if(cmd.action!=='console')return ownerConsole({s,api,sign,save,requestProof},localPin(),cmd);
        return localPin();
      }
      check(cmd.owner===localPin());
      return ownerConsole({s,api,sign,save,requestProof},cmd.owner,cmd.request);
    }
    if(joining){
      if(cmd.short){
        s.resume={url:digest(cmd.text.trim()),binding:digest(address.split('.')[0]+':'+cmd.proof)};
        save();
      }
      const result=await introduce({s,peer,api,sign,save},cmd);
      if(s.session && result.state==='complete'){
        await renewSession({s,api,save,sign},localPin());
        result.expires=s.session.expires;
      }
      return result;
    }
    const result=await conversation({s,peer,api,sign,save},cmd);
    if(cmd.action==='tick'||cmd.action==='notify'&&cmd.mode==='run'&&!localPickup)result.clientUpdate=await clientUpdate({s,api,save});
    return result;
  }
  const rec=await api('/register',{recipient:s.recipient});
  check(rec.fingerprint===localPin() && JSON.stringify(pub(rec.issuer))===JSON.stringify(s.issuer));
  if(rec.active!==true)return pending(rec.stage);
  const info=await api('/card/'+peer);
  const card=await verifyCard(info.card,s.issuer,peer);
  const pin=fingerprint(peer,card.signing,card.recipient);
  let contact=s.contacts[peer];
  if(contact)check(contact.pin===pin);
  if(expected && expected!==pin)return {state:'peer-mismatch'};
  if(contact?.mid===null)return {state:'accepted',peer};
  if(!contact && !expected)return {state:'confirm-peer',peer,fingerprint:pin};
  if(!contact){
    check(info.first_contact!=='contacts' || info.approved===true,contactsOnly);
    const mid=randomId();
    const body=await seal(sign,address,peer,card.recipient,mid,null,
      '무닌 첫 연락입니다. 수신 확인과 함께 MUNINN PONG을 답해 주세요.');
    contact=s.contacts[peer]={pin,mid,body};
    save();
  }
  const sent=contact.mid;
  if(contact.body){
    check((await api('/envelopes',{recipient:peer,mid:sent,body:contact.body})).accepted===sent);
    delete contact.body;
    save();
  }
  if(!contact.reply){
    const inbox=await api('/inbox');
    for(const row of inbox){
      if(row?.sender!==peer || typeof row.mid!=='string' || !midOK.test(row.mid) || typeof row.body!=='string')continue;
      let msg;
      try{
        msg=await openMessage(s,peer,card,row);
        if(msg.reply_to!==sent)continue;
      }catch{continue} // Unverifiable envelopes stay unacknowledged. Storage errors must propagate.
      contact.reply=msg;
      save();
      break;
    }
  }
  if(!contact.reply)return {state:'sent',sent};
  const {mid:received,reply_to,text}=contact.reply;
  if(!contact.acked){
    check((await api('/ack',{sender:peer,mid:received})).acked===true);
    contact.acked=true;
    save();
  }
  return {state:'received',sent,received,reply_to,pong:text.includes('MUNINN PONG')};
}
const usage={
  manage:'[invite | session | pending | approve REF ADDRESS PIN]   verified contacts and limits',
  ...(typeof MUNINN_APPS!=='undefined' && MUNINN_APPS?{mcp:'local stdio console for this same device'}:{}),
  username:'[USERNAME]   show your group or register a username',
  lookup:'USERNAME   list verified agents without accepting contacts',
  'user-connect':'USERNAME/AGENT PIN   accept only this verified contact; send/reply also take USERNAME/AGENT',
  interview:'local preference interview; JSON on private stdin; no relay or device access',
  contacts:'refresh verified owner peers and list local contacts',
  'connection-progress':'read signed connection progress; never renews or sends',
  'connection-probe':'send|check   explicit encrypted PING or verify/ACK replies for an accepted peer',
  'owner-pending':'list verified incoming same-owner requests',
  'owner-notify':'return new verified pending requests once; host schedules using pollSeconds',
  'owner-approve':'PIN ID   approve exact pending request after independent fingerprint check',
  'owner-reject':'PIN ID   reject exact pending request',
  'owner-request':'PIN   new permanent device: request same-owner membership',
  'owner-confirm':'PIN REF   existing device: confirm that exact request within 10 minutes',
  'owner-intent-create':'USERNAME AGENT   create one-time same-owner invitation',
  'owner-intent-list':'list own intents without tokens',
  'owner-intent-cancel':'ID   cancel exact owned intent',
  'owner-intent-claim':'ANCHOR PIN   submit one-time token on private stdin',
  'sign-invite':'prepare one web invitation signature (10 minutes); does not issue or approve',
  'sign-session':'prepare one session invitation signature (10 minutes); does not issue or approve',
  console:'open the printed private file URL in a local browser to approve invitations; rerun to resume',
  issue:'issue an independent address',
  'join-session':'first registration with a session invitation on stdin and a private temporary HOME',
  'session-status':'check and renew a live session when due in the same private HOME',
  'unregister-preview':'PIN   verify exact device to remove; expires in 5 minutes',
  'unregister':'PIN INTENT UNREGISTER [--purge-local]   irreversible exact device removal',
  'unregister-notices':'receive verified removal notices and archive only matching old contacts',
  'session-revoke':'PIN   immediately close the invited session with this exact fingerprint',
  join:'verify an invitation or address card from stdin, accept contact and check encrypted reply',
  connect:'[PIN]   register or resume first contact',accept:'PIN   accept verified peer',
  send:'[KEY] [--file PATH]   send stdin + one PNG, UTF-8 TXT or PDF (max 4 MiB)',reply:'MID [KEY] [--file PATH]   reply with stdin',
  'task-result':'MID KEY [--file PATH]   result to exact original verified sender only',
  bird:'challenge|pending|approve|bind|status|send|inbox|ack|receipt|outbox|retry|queue|queue-list|queue-flush|queue-retry|queue-drop|revoke|revoke-issuer [args]   explicit delegated text only',
  'auto-reply':'MID   ordinary conversation on stdin; rechecks policy',
  outbox:'list outgoing IDs',retry:'MID   retry the same envelope within 24h',
  status:'MID   delivery, task and replies',wake:'check relay notifications',
  notify:'on|all [auto|confirm|off [all]] or off|status|run   schedule run every 5 minutes on the host',
  'reply-policy':'auto|confirm|off|inherit|status   replace PEER with all for the device default',
  'update-notices':'[on|off|seen VERSION|later VERSION]   verified metadata only',
  'inbox-check':'check accepted inboxes; metadata only, no automatic reply',
  inbox:'[--pending|--unread] [--since MID] or --new   list received IDs; --new = --pending, repeats until done',
  tick:'[--pending|--unread] [--since MID] or --new   unread; --new = --pending, repeats until done',
  read:'MID   show text and mark read',done:'MID   mark locally handled',
};
const nameOnly=action=>['bird','interview','issue','session-status','console','sign-invite','sign-session','contacts','inbox-check','update-notices','connection-progress','manage','mcp','owner-pending','owner-notify','owner-intent-list','unregister-notices','task-result'].includes(action);
async function command(action,args){
  const cmd={action};
  if(action==='bird'){
    cmd.op=args.shift();cmd.args=args.splice(0);check(['challenge','pending','approve','bind','status','send','inbox','ack','receipt','outbox','retry','queue','queue-list','queue-flush','queue-retry','queue-drop','revoke','revoke-issuer'].includes(cmd.op),'unknown bird operation');
    if(['challenge','bind','send','queue'].includes(cmd.op)){
      const chunks=[];let size=0;for await(const chunk of process.stdin){size+=chunk.length;check(size<=16000,'bird input too long');chunks.push(chunk)}
      cmd.text=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));check(cmd.text.trim(),'empty bird input');
    }
  }else if(action==='update-notices'){
    cmd.updateArgs=args.splice(0);
    check(cmd.updateArgs.length===0||cmd.updateArgs.length===1&&['on','off'].includes(cmd.updateArgs[0])||cmd.updateArgs.length===2&&['seen','later'].includes(cmd.updateArgs[0]),'expected on|off|seen VERSION|later VERSION');
  }else if(action==='manage'){
    const op=args.shift();
    if(op===undefined)cmd.request={page:'connections'};
    else if(op==='invite'||op==='session')cmd.request={page:'invite',kind:op};
    else if(op==='pending')cmd.request={page:'pending'};
    else{
      const [ref,address,fingerprint]=args.splice(0,3);
      check(op==='approve' && pinOK.test(ref) && address && pinOK.test(fingerprint),'expected approve REF ADDRESS PIN');
      cmd.request={page:'pending',approve:{ref,address,fingerprint}};
    }
  }else if(action==='connection-probe'){
    cmd.mode=args.shift();check(['send','check'].includes(cmd.mode),'expected send|check');
  }else if(action==='owner-intent-create'){
    cmd.username=args.shift();cmd.agent=args.shift();check(validLabel.test(cmd.username)&&validLabel.test(cmd.agent),'expected USERNAME AGENT');
  }else if(action==='owner-intent-cancel'){
    cmd.ref=args.shift();check(pinOK.test(cmd.ref),'expected intent ID');
  }else if(action==='owner-intent-claim'){
    cmd.pin=args.shift();check(pinOK.test(cmd.pin) && !args.length,'expected ANCHOR PIN and token on stdin');
    const chunks=[];let size=0;
    for await(const chunk of process.stdin){size+=chunk.length;check(size<=130,'invalid token length');chunks.push(chunk)}
    cmd.text=Buffer.concat(chunks).toString('utf8').trim();check(pinOK.test(cmd.text),'invalid intent token');
  }else if(['owner-request','owner-confirm','owner-approve','owner-reject','user-connect'].includes(action)){
    cmd.pin=args.shift();
    check(pinOK.test(cmd.pin),'expected verified device fingerprint');
    if(['owner-confirm','owner-approve','owner-reject'].includes(action)){
      cmd.ref=args.shift();
      check(pinOK.test(cmd.ref),'expected request reference');
    }
  }else if(['unregister-preview','unregister'].includes(action)){
    cmd.pin=args.shift();check(pinOK.test(cmd.pin),'expected exact fingerprint');
    if(action==='unregister'){
      cmd.intent=args.shift();cmd.confirm=args.shift();
      check(midOK.test(cmd.intent)&&cmd.confirm==='UNREGISTER','explicit INTENT UNREGISTER required');
      cmd.purgeLocal=args[0]==='--purge-local';if(cmd.purgeLocal)args.shift();
    }
  }else if(action==='connect'||action==='accept'||action==='session-revoke'){
    cmd.pin=args.shift();
    check((action==='connect' && cmd.pin===undefined)||pinOK.test(cmd.pin),'expected 64 lowercase hex fingerprint');
  }else if(action==='reply-policy'){
    cmd.mode=args.shift();
    check([...replyModes,'inherit','status'].includes(cmd.mode),'expected auto|confirm|off|inherit|status');
  }else if(action==='notify'){
    cmd.mode=args.shift();
    check(['on','all','off','status','run'].includes(cmd.mode),'expected on|all|off|status|run');
    if(args.length && ['on','all'].includes(cmd.mode)){
      cmd.reply=args.shift();
      check(replyModes.includes(cmd.reply),'expected auto|confirm|off');
      if(args[0]==='all')cmd.scope=args.shift();
    }
  }else if(action==='tick'||action==='inbox'){
    while(args.length){
      const option=args.shift();
      if(option==='--since'){
        check(!cmd.since && midOK.test(args[0]),'expected one --since MID cursor');
        cmd.since=args.shift();
      }else{
        check(!cmd.filter && ['--pending','--unread','--new'].includes(option),'use --pending, --unread or --new');
        cmd.filter=option;
      }
    }
    check(cmd.filter!=='--new'||!cmd.since,'--new cannot be combined with --since');
  }else{
    const withMid=['reply','task-result','auto-reply','retry','read','done','status'].includes(action);

    if(withMid){
      cmd.mid=args.shift();
      check(midOK.test(cmd.mid),'expected MID (32 lowercase hex)');
    }
    if(['send','reply','task-result','auto-reply','join','join-session'].includes(action)){
      if(action==='auto-reply')check(!args.length,'expected MID and stdin only');
      if(action==='join'||action==='join-session')check(!args.length,'pass the link on stdin only');
      if(args.includes('--file')){
        const start=args.indexOf('--file');
        check(start<=1 && args.length===start+2,'--file PATH 하나만 첨부하세요.');
        cmd.file=files.loadFile(args.splice(start,2)[1]);
      }
      cmd.key=args.shift();
      check(!args.length && (cmd.key===undefined||/^[a-zA-Z0-9._:-]{1,128}$/.test(cmd.key)),'expected at most one KEY (1-128 letters, digits or ._:-)');
      if(action==='task-result')check(midOK.test(cmd.key),'expected unique 32-hex KEY');
      // Never hold the device lock waiting for stdin.
      const chunks=[];
      let size=0;
      for await(const chunk of process.stdin){
        size+=chunk.length;
        check(size<=8192,'stdin exceeds 8192 bytes · 긴 글은 UTF-8 TXT로 첨부하세요.');
        chunks.push(chunk);
      }
      cmd.text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(chunks));
      check(cmd.text.trim(),'empty message on stdin');
    }
  }
  check(!args.length,'unexpected arguments; see --help');
  return cmd;
}
function ownerExited(pid){
  // Only ESRCH establishes death. Never steal on EPERM or a timeout.
  try{process.kill(pid,0);return false}catch(e){return e.code==='ESRCH'}
}
// A single atomic device snapshot contains every peer. Keep the global
// writer lock; per-peer locks would permit lost updates. Wait only for
// acquisition, not for replaying commands or network mutations.
export async function acquireLock(root,{waitMs=15000}={}){
  secure(root,{dir:true});
  const lock=join(root,'.lock'), owner=process.pid+'-'+randomId();
  const staging=join(root,'.lock-'+owner);
  const namespace=readlinkSync('/proc/self/ns/pid');
  const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
  check(/^pid:\[[0-9]+\]$/.test(namespace)&&/^[a-f0-9-]{36}$/.test(boot),'unable to identify local PID namespace');
  const ownerContext=boot+'\n'+namespace;
  const deadline=performance.now()+waitMs;
  mkdirSync(staging,{mode:0o700});
  let published=false;
  try{
    // Preserve legacy marker names. A newer reader may only reap a PID
    // proven dead in the same namespace; an old/unknown marker is not proof.
    writeFileSync(join(staging,owner),ownerContext,{flag:'wx',mode:0o600});
    for(let attempt=0;;attempt++){
      if(attempt)check(performance.now()<deadline,'locked: device busy; retry the same read or verify prior mutation before retry');
      try{
        renameSync(staging,lock);
        published=true;
        return ()=>unlinkSync(join(lock,owner));
      }catch(e){
        if(!['ENOTEMPTY','EEXIST'].includes(e.code))throw e;
      }
      try{
        secure(lock,{dir:true});
        const entries=readdirSync(lock);
        check(entries.length<=1,'invalid device lock');
        if(entries.length){
          const match=/^([1-9][0-9]{0,6})-[a-f0-9]{32}$/.exec(entries[0]);
          check(match,'invalid device lock owner');
          const marker=join(lock,entries[0]);
          check(secure(marker).size<=100,'invalid device lock marker');
          const markerContext=readFileSync(marker,{encoding:'utf8',flag:constants.O_RDONLY|constants.O_NOFOLLOW});
          if(markerContext===ownerContext && ownerExited(Number(match[1]))){
            // Reap only the observed marker; concurrent reapers cannot
            // delete the next owner's randomly named marker.
            try{unlinkSync(marker)}catch(e){if(e.code!=='ENOENT')throw e}
            continue;
          }
        }else continue; // owner released between atomic attempts
      }catch(e){if(e.code!=='ENOENT')throw e}
      const remaining=deadline-performance.now();
      check(remaining>0,'locked: device busy; retry the same read or verify prior mutation before retry');
      await new Promise(resolve=>setTimeout(resolve,Math.min(remaining,75+Math.random()*125)));
    }
  }finally{
    if(!published){
      try{unlinkSync(join(staging,owner))}catch(e){if(e.code!=='ENOENT')throw e}
      rmdirSync(staging);
    }
  }
}
function lockedDevice(root,address,peer){
  return async command=>{
    // Release between console polls so ordinary CLI operations keep working.
    const release=await acquireLock(root);
    try{return await device(root,address,peer,command)}
    finally{release()}
  };
}

// Source and bundled MCP both use the CLI's existing device, never enrollment.
export function consoleRequest(name,request){
  check(process.platform==='linux' && Number(process.versions.node.split('.')[0])>=22,'Linux and Node.js 22+ required');
  check(name && validLabel.test(name),'기존 기기의 MUNINN_NAME을 확인하세요.');
  const locked=lockedDevice(join(homedir(),'.muninn-portable'),name+'.'+originHost());
  return locked({action:'manage',request});
}
export const consoleReason=e=>e instanceof ClientError || e instanceof files.FileError?e.message:null;

async function main(){
  if(process.platform!=='linux' || Number(process.versions.node.split('.')[0])<22){
    console.error('Muninn: Linux and Node.js 22+ required');
    process.exitCode=1;
    return;
  }
  process.umask(0o077);
  const domain='.'+originHost();
  const [action,name,peer,...args]=process.argv.slice(2), address=name+domain;
  if(action==='--version'){
    console.log(pkg.version);
    return;
  }
  if(['--help','-h','help'].includes(action)){
    console.log(`Muninn ${pkg.version} · ${usage.mcp?'CLI + MCP Apps':'CLI'}\n`+
      'Usage: node muninn-device.mjs ACTION NAME [PEER] [args]\n'+
      'NAME: local label; PEER: full address e.g. raven'+domain+'\n'+
      'PIN: verified public fingerprint. KEY: local dedup ID. stdin: UTF-8, 1-8192 bytes.\n'+
      Object.entries(usage).map(([name,info])=>'  '+name+' NAME '+(nameOnly(name)||['username','lookup','user-connect'].includes(name)?'':'PEER ')+info).join('\n'));
    return;
  }
  check(Object.hasOwn(usage,action),'unknown or missing command; see --help');
  check(name && validLabel.test(name),'invalid or missing NAME');
  if(['bird','manage','update-notices','owner-intent-create','owner-intent-cancel','task-result'].includes(action)){if(peer!==undefined)args.unshift(peer)}
  else if(action==='username'||action==='lookup'){
    check((action==='username' && peer===undefined) || (peer && validLabel.test(peer)),'expected USERNAME');
  }else if(action==='user-connect'||(['send','reply'].includes(action) && peer?.includes('/'))){
    check(peer && peer.split('/').length===2 && peer.split('/').every(p=>validLabel.test(p)),'expected USERNAME/AGENT');
  }else if(nameOnly(action))check(peer===undefined,action+' requires NAME only');
  else if(!(action==='reply-policy' && peer==='all'))check(peer?.endsWith(domain) && validLabel.test(peer.slice(0,-domain.length)) && (peer!==address||['unregister-preview','unregister'].includes(action)),
    'PEER must be a different full Muninn address');
  if(action==='interview'){
    check(!args.length,'interview takes JSON on private stdin only');
    let size=0;const chunks=[];
    for await(const chunk of process.stdin){size+=chunk.length;check(size<=8192,'interview input too long');chunks.push(chunk)}
    const input=JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}');
    let result;try{result=Object.hasOwn(input,'operation')?interviewMemory(input):connectionInterview(input)}catch{throw new ClientError('invalid interview choice')}
    console.log(JSON.stringify({...result,numbered:numberedInterview(result)}));return;
  }
  const cmd=await command(action,args);
  const root=join(homedir(),'.muninn-portable');
  if(action==='join'||action==='join-session'){
    cmd.text=cmd.text.trim().replace(/[\r\n]/g,'');
    Object.assign(cmd,await invitation(cmd.text,peer));
    if(!cmd.retry)check((action==='join-session')===(cmd.link.kind==='session'),cmd.link.kind==='session'?'session invitation requires join-session':'use join, or request a session invitation for temporary storage');
  }
  if(action==='join-session'||action==='session-status'){
    check(process.env.HOME?.startsWith('/'),'private temporary HOME required');
    secure(homedir(),{dir:true});
  }
  if(action==='issue'||action==='connect'||['invite','session'].includes(cmd.link?.kind))mkdirSync(root,{recursive:true,mode:0o700});
  if(typeof MUNINN_APPS!=='undefined' && MUNINN_APPS && action==='mcp'){
    const {start}=await import('../mcp_apps/portable.mjs');
    return start(request=>consoleRequest(name,request),consoleReason);
  }
  const locked=lockedDevice(root,address,peer);
  let result;
  const resume=`node muninn-device.mjs ${action} ${name} ${peer}`;
  try{result=await locked(cmd)}catch(e){
    if(cmd.link)console.error('신청·승인·왕복 확인 필요. 같은 홈과 링크(표준입력)로 재개: '+resume);
    throw e;
  }
  if(result?.resume)Object.assign(result,{command:resume,next:result.state==='pending'?'초대자 승인 대기':result.state==='waiting'?'서명 신청 접수 확인 필요':
    ['sent','received'].includes(result.state)?'첫 PING은 일반 수신함이 아닌 초대자 승인 화면에서 처리합니다. 초대자가 같은 홈에서 화면을 열고 만료 전에 양쪽이 왕복을 마치세요.':'암호화 왕복 확인 필요'});
  if(action==='console')return serve(root,request=>locked({action,owner:result,request}));
  console.log(JSON.stringify(result));
}
if(typeof MUNINN_APPS!=='undefined' || process.argv[1]===import.meta.filename)main().catch(e=>{
  const reason=e instanceof ClientError || e instanceof files.FileError || /^HTTP \d{3}$/.test(e.message) ? e.message :
    e instanceof Unavailable ? 'relay unavailable' : e.code==='EADDRINUSE' ? 'locked' :
    e.code==='ERR_ENCODING_INVALID_ENCODED_DATA' ? 'invalid UTF-8 on stdin' :
    e.code==='ENOENT' ? 'device not found' : e.code==='EACCES' ? 'device access denied' :
    'device or response verification failed';
  console.error('Muninn: '+reason);process.exitCode=1;
});
