// Shared strict, opt-in delegation client. Ordinary inbox and owner paths
// never use these helpers. No automatic task execution or trust inheritance.
import * as age from 'age-encryption';
import {CompactSign,compactVerify,importJWK} from 'jose';
const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
export const MID=/^[a-f0-9]{32}$/, PIN=/^[a-f0-9]{64}$/;
const caps=['ack','status','text_receive','text_send'], maxTTL=86400;
const certFields='aud,challenge_id,challenge_nonce,exp,iat,iss,issuer_epoch,issuer_fp,jti,logical_agent,owner_id,scope,sid,subject_address,subject_fp,subject_recipient,subject_signing,ver';
export function check(ok){if(!ok)throw Error('Delegation verification failed')}
export const time=()=>Math.floor(Date.now()/1000);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export const randomID=()=>hex(crypto.getRandomValues(new Uint8Array(16)));
export const sha=async s=>hex(await crypto.subtle.digest('SHA-256',encoder.encode(s)));
const exact=(obj,fields)=>check(obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).sort().join()===fields);
const stable=x=>x===null||typeof x!=='object'?JSON.stringify(x):Array.isArray(x)?'['+x.map(stable).join(',')+']':'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}';
const equal=(a,b)=>stable(a)===stable(b);
function pub(k){exact(k,'crv,kty,x,y');check(k.crv==='P-256'&&k.kty==='EC'&&typeof k.x==='string'&&typeof k.y==='string');return {crv:k.crv,kty:k.kty,x:k.x,y:k.y}}
function validAddress(a,origin){try{const host=new URL(origin).hostname;return typeof a==='string'&&a.endsWith('.'+host)&&/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/.test(a.slice(0,-host.length-1));}catch{return false}}
export async function fingerprint(a,k,r){check(/^age1pq1[a-z0-9]{100,3000}$/.test(r));return sha(JSON.stringify([a,pub(k),r]))}
export async function verify(raw,typ,key){
  check(typeof raw==='string'&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(raw));
  const {payload,protectedHeader:h}=await compactVerify(raw,await importJWK(pub(key),'ES256'),{algorithms:['ES256']});
  exact(h,'alg,typ');check(h.typ===typ&&h.alg==='ES256');return JSON.parse(decoder.decode(payload));
}
export async function sign(typ,data,key){return new CompactSign(encoder.encode(JSON.stringify(data))).setProtectedHeader({alg:'ES256',typ}).sign(key)}
export async function verifyCard(raw,issuer,address,origin){
  const c=await verify(raw,'postbox-card+jws',issuer);
  check(['address,recipient,signing','address,recipient,routes,signing','address,aud,recipient,signing','address,aud,recipient,routes,signing'].includes(Object.keys(c).sort().join()));
  check(c.address===address&&validAddress(address,origin)&&(c.aud??'https://muninn.pew-pew.xyz')===origin);
  pub(c.signing);check(/^age1pq1[a-z0-9]{100,3000}$/.test(c.recipient));return c;
}
async function verifyCertificate(raw,b,now){
  check(PIN.test(b.ownerID)&&PIN.test(b.sponsorPin)&&PIN.test(b.pin)&&MID.test(b.id));
  const sponsor=await verifyCard(b.sponsorCard,b.issuer,b.sponsor,b.origin);
  check(await fingerprint(b.sponsor,sponsor.signing,sponsor.recipient)===b.sponsorPin);
  const c=await verify(raw,'muninn-bird-delegation+jws',sponsor.signing);
  exact(c,certFields);
  check(c.ver===1&&c.aud===b.origin&&c.owner_id===b.ownerID&&c.iss===b.sponsor&&c.issuer_fp===b.sponsorPin&&c.logical_agent==='bird'
    &&c.challenge_id===b.id&&MID.test(c.challenge_nonce)&&MID.test(c.sid)&&MID.test(c.jti)
    &&Number.isSafeInteger(c.issuer_epoch)&&c.issuer_epoch>=0&&Number.isSafeInteger(c.iat)&&Number.isSafeInteger(c.exp)
    &&c.iat<=now+5&&c.exp>c.iat&&c.exp-c.iat<=maxTTL&&validAddress(c.subject_address,b.origin)
    &&await fingerprint(c.subject_address,c.subject_signing,c.subject_recipient)===c.subject_fp);
  exact(c.scope,'capabilities,peers');check(equal(c.scope.capabilities,caps)&&Array.isArray(c.scope.peers)&&c.scope.peers.length>=1&&c.scope.peers.length<=8);
  for(const p of c.scope.peers){exact(p,'address,pin');check(validAddress(p.address,b.origin)&&PIN.test(p.pin)&&![c.subject_address,b.sponsor].includes(p.address))}
  check(c.scope.peers.every((p,i,a)=>i===0||a[i-1].address<p.address));
  check((b.address===c.subject_address&&b.pin===c.subject_fp)||(b.address===b.sponsor&&b.pin===b.sponsorPin)||c.scope.peers.some(p=>p.address===b.address&&p.pin===b.pin));
  return c;
}
function checkChallenge(b,c){
  if(b.challenge){
    const q=b.challenge;
    check(q.sid===c.sid&&q.nonce===c.challenge_nonce&&q.epoch===c.issuer_epoch
      &&q.address===c.subject_address&&equal(q.scope,c.scope)&&c.exp-c.iat<=q.ttl);
  }
  if(b.subjectPin)check(c.subject_fp===b.subjectPin);
}
export async function verifyStatus(result,b,nonce,{active=true,now=time()}={}){
  exact(result,'certificate,proof');check(MID.test(nonce));
  const c=await verifyCertificate(result.certificate,b,now);
  const s=await verify(result.proof,'muninn-bird-status+jws',b.issuer);
  exact(s,'address,aud,certificate_hash,iat,id,issuer_epoch,nonce,owner_id,requester,requester_fp,sid,sponsor,sponsor_pin,state,subject_fp,valid_until');
  check(s.aud===b.origin&&s.requester===b.address&&s.requester_fp===b.pin&&s.nonce===nonce&&s.id===b.id&&s.sid===c.sid&&s.address===c.subject_address&&s.subject_fp===c.subject_fp
    &&s.owner_id===b.ownerID&&s.sponsor===b.sponsor&&s.sponsor_pin===b.sponsorPin&&s.issuer_epoch===c.issuer_epoch&&s.certificate_hash===await sha(result.certificate)
    &&Number.isSafeInteger(s.iat)&&Number.isSafeInteger(s.valid_until)&&s.iat>=now-30&&s.iat<=now+5&&s.valid_until>now&&s.valid_until<=s.iat+30
    &&['active','expired','revoked'].includes(s.state));
  if(s.state==='active')check(c.exp>now&&s.valid_until<=c.exp);
  if(active)check(s.state==='active');
  return {cert:c,status:s};
}
// Separate v2 proof; never loosen the exact v1 status schema. Only this
// newly claimed browser session can use the in-page automatic test flow.
export async function verifyProgress(result,b,nonce,target,{now=time()}={}){
  exact(result,'certificate,proof');
  const q=b.challenge;
  check(q&&b.address===q.address&&b.pin===b.subjectPin&&MID.test(nonce));
  const sponsor=await verifyCard(b.sponsorCard,b.issuer,b.sponsor,b.origin);
  check(await fingerprint(b.sponsor,sponsor.signing,sponsor.recipient)===b.sponsorPin);
  const selected=q.scope.peers.find(p=>p.address===target);check(selected&&PIN.test(selected.pin));
  const s=await verify(result.proof,'muninn-bird-progress-v2+jws',b.issuer);
  exact(s,'address,aud,certificate_hash,challenge_expires,challenge_nonce,expires,iat,id,issuer_epoch,nonce,owner_id,peer,requester,requester_fp,scope,sid,sponsor,sponsor_pin,state,subject_fp,ttl,valid_until,ver');
  exact(s.peer,'accepted,address,available,pin');
  check(s.ver===2&&s.aud===b.origin&&s.requester===b.address&&s.requester_fp===b.pin&&s.nonce===nonce
    &&s.id===b.id&&s.sid===q.sid&&s.address===b.address&&s.subject_fp===b.pin&&s.owner_id===b.ownerID
    &&s.sponsor===b.sponsor&&s.sponsor_pin===b.sponsorPin&&s.issuer_epoch===q.epoch
    &&s.challenge_nonce===q.nonce&&s.challenge_expires===q.expires&&s.ttl===q.ttl&&equal(s.scope,q.scope)
    &&s.peer.address===target&&s.peer.pin===selected.pin&&typeof s.peer.available==='boolean'
    &&typeof s.peer.accepted==='boolean'&&(s.peer.accepted===(s.state==='accepted'))
    &&(!s.peer.accepted||s.peer.available)
    &&['pending','approved','accepted','expired','revoked'].includes(s.state)
    &&Number.isSafeInteger(s.iat)&&Number.isSafeInteger(s.valid_until)&&s.iat>=now-30&&s.iat<=now+5
    &&s.valid_until>now&&s.valid_until<=s.iat+30);
  let cert=null;
  if(result.certificate===null){
    check(s.certificate_hash===null&&s.expires===null&&['pending','expired','revoked'].includes(s.state));
    if(s.state==='pending')check(s.challenge_expires>now&&s.valid_until<=s.challenge_expires);
  }else{
    check(typeof result.certificate==='string'&&s.state!=='pending'
      &&s.certificate_hash===await sha(result.certificate));
    cert=await verifyCertificate(result.certificate,b,now);checkChallenge(b,cert);
    check(s.expires===cert.exp);
    if(['approved','accepted'].includes(s.state))check(cert.exp>now&&s.valid_until<=cert.exp);
  }
  return {cert,status:s};
}
export async function peerCard(raw,b,c,peer){
  const card=await verifyCard(raw,b.issuer,peer,b.origin), pin=await fingerprint(peer,card.signing,card.recipient);
  if(b.address===c.subject_address)check(c.scope.peers.some(p=>p.address===peer&&p.pin===pin));
  else check(peer===c.subject_address&&pin===c.subject_fp&&equal(card.signing,c.subject_signing)&&card.recipient===c.subject_recipient);
  return card;
}
function b64(bytes){return btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(''))}
function unb64(text){check(typeof text==='string'&&text.length<90000);const bytes=Uint8Array.from(atob(text),c=>c.charCodeAt(0));check(b64(bytes)===text&&bytes.length<=65536);return bytes}
export class TextSession{
  constructor({binding,rpc,signer,identity}){this.b=binding;this.rpc=rpc;this.signer=signer;this.identity=identity;this.outbox=new Map();this.verified=new Set()}
  async status(active=true){
    const nonce=randomID(), result=await verifyStatus(await this.rpc('/delegation/status',{id:this.b.id,nonce}),this.b,nonce,{active});
    checkChallenge(this.b,result.cert);
    return result;
  }
  async progress(peer){
    const nonce=randomID();
    return verifyProgress(await this.rpc('/delegation/progress-v2',{id:this.b.id,nonce,peer}),this.b,nonce,peer);
  }
  async card(peer,c){const r=await this.rpc('/delegation/card',{id:this.b.id,peer});exact(r,'card');return peerCard(r.card,this.b,c,peer)}
  async accept(pin){const {cert,status}=await this.status();check(this.b.address!==cert.subject_address&&pin===cert.subject_fp);return this.rpc('/delegation/accept',{id:this.b.id,fingerprint:pin,certificate_hash:status.certificate_hash,decision:'ACCEPT_DELEGATED_TEXT'})}
  async prepare(peer,text,reply_to=null){
    check(typeof text==='string'&&encoder.encode(text).length>0&&encoder.encode(text).length<=8192&&(reply_to===null||MID.test(reply_to)));
    const {cert}=await this.status(),card=await this.card(peer,cert),mid=randomID();
    const data={sender:this.b.address,recipient:peer,mid,reply_to,text};
    const e=new age.Encrypter();e.addRecipient(card.recipient);
    const signed=await this.signer('postbox-message+jws',data);
    const packet={id:this.b.id,peer,mid,body:b64(await e.encrypt(signed))};
    this.outbox.set(mid,packet);
    return mid;
  }
  async send(peer,text,reply_to=null){return this.retry(await this.prepare(peer,text,reply_to))}
  async retry(mid,expires=Infinity){
    const packet=this.outbox.get(mid);check(packet);await this.status();
    // A queued packet can expire while awaiting the signed status.
    check(time()<expires);
    const r=await this.rpc('/delegation/send',packet);check(r.accepted===mid);return mid;
  }
  async inbox({peer=null}={}){
    await this.status();
    const r=await this.rpc('/delegation/inbox',{id:this.b.id});exact(r,'messages');check(Array.isArray(r.messages)&&r.messages.length<=32);
    const result=[];
    for(const row of r.messages){
      exact(row,'body,mid,sender');check(MID.test(row.mid));
      if(peer!==null&&row.sender!==peer)continue;
      const {cert}=await this.status(),card=await this.card(row.sender,cert);
      const d=new age.Decrypter();d.addIdentity(this.identity);
      const m=await verify(await d.decrypt(unb64(row.body),'text'),'postbox-message+jws',card.signing);
      exact(m,'mid,recipient,reply_to,sender,text');check(m.sender===row.sender&&m.recipient===this.b.address&&m.mid===row.mid
        &&typeof m.text==='string'&&encoder.encode(m.text).length>0&&encoder.encode(m.text).length<=8192&&(m.reply_to===null||MID.test(m.reply_to)));
      result.push(m);this.verified.add(m.sender+'|'+m.mid);
    }
    return result;
  }
  async ack(peer,mid){check(this.verified.has(peer+'|'+mid));await this.status();return this.rpc('/delegation/ack',{id:this.b.id,peer,mid})}
  async receipt(peer,mid){await this.status();return this.rpc('/delegation/receipt',{id:this.b.id,peer,mid})}
  async end(){await this.status();return this.rpc('/delegation/end',{id:this.b.id})}
}
export async function browserClaim(challenge,sponsorPin,origin,rpcFactory){
  exact(challenge,'address,aud,epoch,expires,id,issuer,nonce,owner_id,scope,sid,sponsor,sponsor_card,sponsor_pin,ttl');
  check(challenge.aud===origin&&challenge.expires>time()&&challenge.expires<=time()+300&&sponsorPin===challenge.sponsor_pin
    &&PIN.test(sponsorPin)&&PIN.test(challenge.owner_id)&&MID.test(challenge.id)&&MID.test(challenge.nonce)&&MID.test(challenge.sid)
    &&Number.isSafeInteger(challenge.ttl)&&challenge.ttl>0&&challenge.ttl<=maxTTL&&validAddress(challenge.address,origin));
  const sponsor=await verifyCard(challenge.sponsor_card,challenge.issuer,challenge.sponsor,origin);
  check(await fingerprint(challenge.sponsor,sponsor.signing,sponsor.recipient)===sponsorPin);
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  check(!pair.privateKey.extractable);
  const exported=await crypto.subtle.exportKey('jwk',pair.publicKey),key=pub({crv:exported.crv,kty:exported.kty,x:exported.x,y:exported.y});
  const identity=await age.generateHybridIdentity(),recipient=await age.identityToRecipient(identity);
  const pin=await fingerprint(challenge.address,key,recipient);
  const signer=(typ,data)=>sign(typ,data,pair.privateKey);
  const rpc=rpcFactory(challenge.address,key,signer);
  const claim={id:challenge.id,nonce:challenge.nonce,sponsor:challenge.sponsor,sponsor_pin:sponsorPin,owner_id:challenge.owner_id,scope:challenge.scope,recipient};
  const result=await rpc('/delegation/claim',claim);
  check(result.state==='claimed'&&result.address===challenge.address&&result.fingerprint===pin&&result.id===challenge.id);
  const binding={address:challenge.address,pin,id:challenge.id,ownerID:challenge.owner_id,sponsor:challenge.sponsor,sponsorPin,sponsorCard:challenge.sponsor_card,origin,issuer:challenge.issuer,challenge,subjectPin:pin};
  return new TextSession({binding,rpc,signer,identity});
}
