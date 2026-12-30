// An explicit separate command; no automatic handling of delegated text.
import {pruneBirdQueue,queueCommand} from './bird-queue.mjs';
import {TextSession,check,MID,PIN,time,verifyCard,fingerprint,verify,verifyStatus,randomID} from './bird.mjs';
const exact=(v,fields)=>check(v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join()===fields);
const stable=x=>x===null||typeof x!=='object'?JSON.stringify(x):Array.isArray(x)?'['+x.map(stable).join(',')+']':'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}';
const same=(a,b)=>stable(a)===stable(b);
const idok=id=>check(MID.test(id));
const pinok=pin=>check(PIN.test(pin));
const ttlSeconds=x=>{const n=Number(x);check(/^[1-9][0-9]*$/.test(x)&&Number.isSafeInteger(n)&&n<=86400);return n};
export async function birdCommand({s,api,sign,save,origin,localPin},cmd){
  check(!s.session&&s.issuer&&localPin);
  pruneBirdQueue(s,save);
  const {op,args,text}=cmd, id=args[0];
  const path='/delegation/';
  if(op==='challenge'){
    check(args.length===0);
    const parsed=JSON.parse(text);check(['peers','peers,ttl'].includes(Object.keys(parsed).sort().join()));
    const r=await api(path+'challenge',parsed);
    check(r.sponsor===s.address&&r.sponsor_pin===localPin&&r.aud===origin&&same(r.issuer,s.issuer));
    return r;
  }
  if(op==='revoke-issuer'){
    check(args.length===3&&args[2]==='REVOKE');pinok(args[1]);
    return api(path+'revoke-issuer',{sponsor:args[0],pin:args[1],decision:'REVOKE_ISSUER'});
  }
  idok(id);
  if(op==='pending'){check(args.length===1);return api(path+'pending',{id})}
  if(op==='approve'){
    check(args.length===4&&args[3]==='APPROVE');
    const pin=args[1],ttl=ttlSeconds(args[2]);pinok(pin);
    const {claims,max_ttl}=await api(path+'pending',{id}), now=time();
    check(claims.challenge_id===id&&claims.iss===s.address&&claims.issuer_fp===localPin&&claims.aud===origin&&claims.subject_fp===pin&&ttl<=max_ttl);
    const certificate=await sign('muninn-bird-delegation+jws',{...claims,iat:now,exp:now+ttl});
    return api(path+'approve',{id,confirmed_fingerprint:pin,decision:'APPROVE_INDEPENDENTLY_VERIFIED',certificate});
  }
  if(op==='revoke'){
    check(args.length===3&&args[2]==='REVOKE');pinok(args[1]);
    return api(path+'revoke',{id,fingerprint:args[1],decision:'REVOKE_SESSION'});
  }
  s.bird??={};
  if(op==='bind'){
    check(args.length===4&&args[3]==='ACCEPT');pinok(args[1]);pinok(args[2]);
    const c=JSON.parse(text);
    exact(c,'address,aud,epoch,expires,id,issuer,nonce,owner_id,scope,sid,sponsor,sponsor_card,sponsor_pin,ttl');
    check(c.id===id&&c.aud===origin&&same(c.issuer,s.issuer)&&c.sponsor_pin===args[1]
      &&c.scope.peers.some(p=>p.address===s.address&&p.pin===localPin));
    const sponsor=await verifyCard(c.sponsor_card,s.issuer,c.sponsor,origin);
    check(await fingerprint(c.sponsor,sponsor.signing,sponsor.recipient)===args[1]);
    const binding={address:s.address,pin:localPin,issuer:s.issuer,origin,id,ownerID:c.owner_id,
      sponsor:c.sponsor,sponsorPin:args[1],sponsorCard:c.sponsor_card,challenge:c,subjectPin:args[2]};
    const existing=s.bird[id];
    check(!existing||same(existing.binding,binding));
    const session=new TextSession({binding,rpc:api,signer:sign,identity:s.identity});
    const result=await session.accept(args[2]);check(result.accepted===true);
    s.bird[id]??={binding,outbox:[],verified:[]};save();
    return result;
  }
  const record=s.bird[id];
  if(op==='status'&&!record){
    check(args.length===1);
    const nonce=randomID(),r=await api(path+'status',{id,nonce});
    const proof=await verify(r.proof,'muninn-bird-status+jws',s.issuer);
    check(proof.sponsor===s.address&&proof.sponsor_pin===localPin);
    const sponsorCard=(await api('/card/'+s.address)).card;
    const binding={address:s.address,pin:localPin,issuer:s.issuer,origin,id,ownerID:proof.owner_id,
      sponsor:s.address,sponsorPin:localPin,sponsorCard};
    const {cert,status}=await verifyStatus(r,binding,nonce,{active:false});
    return {state:status.state,subject:cert.subject_address,fingerprint:cert.subject_fp,expires:cert.exp,delegated:true,task_authority:false};
  }
  check(record&&record.binding.address===s.address&&record.binding.pin===localPin&&same(record.binding.issuer,s.issuer));
  const ss=new TextSession({binding:record.binding,rpc:api,signer:sign,identity:s.identity});
  ss.outbox=new Map(record.outbox);ss.verified=new Set(record.verified);
  if(op.startsWith('queue'))return queueCommand({s,ss,save,cmd,makeSession:other=>{
    const r=s.bird[other];
    return r&&r.binding.address===s.address&&r.binding.pin===localPin&&same(r.binding.issuer,s.issuer)
      ?new TextSession({binding:r.binding,rpc:api,signer:sign,identity:s.identity}):null;
  }});
  function persist(){record.outbox=[...ss.outbox.entries()];record.verified=[...ss.verified].slice(-256);save()}
  if(op==='status'){check(args.length===1);const r=await ss.status(false);return {state:r.status.state,subject:r.cert.subject_address,fingerprint:r.cert.subject_fp,expires:r.cert.exp,scope:r.cert.scope,delegated:true,task_authority:false}}
  if(op==='send'){
    check(args.length===2||args.length===3);check(ss.outbox.size<256);
    const mid=await ss.prepare(args[1],text,args[2]??null);
    persist(); // Store exact ciphertext before the first network send.
    await ss.retry(mid);return {mid,state:'sent',received:false};
  }
  if(op==='outbox'){
    check(args.length===1);return {messages:[...ss.outbox.values()].map(({mid,peer})=>({mid,peer}))};
  }
  if(op==='retry'){check(args.length===2);idok(args[1]);return {mid:await ss.retry(args[1]),state:'sent'}}
  if(op==='inbox'){check(args.length===1);const messages=await ss.inbox();persist();return {messages,delegated:true,task_authority:false}}
  if(op==='ack'||op==='receipt'){
    check(args.length===3);idok(args[2]);
    return op==='ack'?ss.ack(args[1],args[2]):ss.receipt(args[1],args[2]);
  }
  throw Error('Unknown bird command');
}
