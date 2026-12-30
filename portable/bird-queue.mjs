// Peer-owned offline queue. Only self-encrypted text and exact prepared
// packets are stored inside the existing locked/encrypted device state.
// No relay retention extension, delegated key storage or task authority.
import * as age from 'age-encryption';
import {check,MID,PIN,time,randomID} from './bird.mjs';
const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
const stable=x=>x===null||typeof x!=='object'?JSON.stringify(x):Array.isArray(x)?'['+x.map(stable).join(',')+']':'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}';
const equal=(a,b)=>stable(a)===stable(b);
const MAX=32;
const target=b=>({origin:b.origin,ownerID:b.ownerID,sponsor:b.sponsor,sponsorPin:b.sponsorPin,epoch:b.challenge.epoch,
  peer:b.address,peerPin:b.pin,scope:b.challenge.scope});
const matches=(e,b)=>equal(e.target,target(b));
const receiptOK=(r,mid)=>r&&r.mid===mid&&['acknowledged','sent'].includes(r.status);
const metadata=e=>({queue_id:e.id,created:e.created,expires:e.expires,state:e.attempt?'awaiting_ack':'queued',
  ...(e.attempt?{session:e.attempt.id,mid:e.attempt.packet.mid}: {})});
export function pruneBirdQueue(s,save,now=time()){
  if(!s.birdQueue)return;
  check(Array.isArray(s.birdQueue));
  const surviving=s.birdQueue.filter(e=>e.expires>now);
  if(surviving.length!==s.birdQueue.length){s.birdQueue=surviving;save()}
}
export async function queueCommand({s,ss,save,cmd,makeSession}){
  const {op,args,text}=cmd, b=ss.b;
  s.birdQueue??=[];
  const items=()=>s.birdQueue.filter(e=>matches(e,b));
  const remove=e=>{s.birdQueue=s.birdQueue.filter(x=>x.id!==e.id);save()};
  const eligible=async(pin)=>{
    check(PIN.test(pin)&&pin===b.subjectPin);
    const {cert}=await ss.status();
    check(cert.subject_fp===pin&&cert.subject_address!==b.address);
    // /card checks current accepted peer and exact subject key.
    await ss.card(cert.subject_address,cert);
    return cert;
  };
  if(op==='queue'){
    check(args.length===1||args.length===2);
    const ttl=args.length===2?Number(args[1]):3600;check(Number.isSafeInteger(ttl)&&ttl>0&&ttl<=86400&&
      (args.length===1||/^[1-9][0-9]*$/.test(args[1])));
    const bytes=encoder.encode(text);check(bytes.length>0&&bytes.length<=8192&&s.birdQueue.length<MAX);
    const t=time(), id=randomID(), scope=target(b);
    const encrypter=new age.Encrypter();encrypter.addRecipient(s.recipient);
    const body=Buffer.from(await encrypter.encrypt(JSON.stringify({id,target:scope,created:t,expires:t+ttl,text}))).toString('base64');
    const e={id,target:scope,created:t,expires:t+ttl,body,attempt:null};
    s.birdQueue.push(e);save();return metadata(e);
  }
  if(op==='queue-list'){check(args.length===1);return {messages:items().map(metadata)}}
  if(op==='queue-drop'){
    check(args.length===3&&MID.test(args[1])&&args[2]==='DROP');const e=items().find(x=>x.id===args[1]);check(e);remove(e);return {dropped:args[1]};
  }
  const retry=op==='queue-retry';
  check((op==='queue-flush'&&args.length===3&&args[2]==='FLUSH')||
    (retry&&args.length===4&&MID.test(args[1])&&args[3]==='RETRY_UNCONFIRMED'));
  const cert=await eligible(args[retry?2:1]);
  let selected=items();
  if(retry){
    const e=selected.find(x=>x.id===args[1]);check(e?.attempt&&e.attempt.id!==b.id);
    const old=makeSession(e.attempt.id);check(old&&matches(e,old.b));
    const oldStatus=await old.status(false);check(['expired','revoked'].includes(oldStatus.status.state));
    // Operator explicitly accepts uncertain delivery, never silently resend
    // across a new key. No change to its original queue expiration.
    // Keep the previous ambiguous attempt until a replacement packet for
    // this specifically confirmed target is prepared and atomically saved.
    selected=[e];
  }
  const results=[];
  for(const e of selected){
    if(e.expires<=time()){remove(e);continue}
    if(!retry&&e.attempt&&e.attempt.id!==b.id){
      // No re-encryption for an ambiguous old attempt without explicit retry.
      // If old ACK is still verifiable, remove it instead.
      try{
        const old=makeSession(e.attempt.id);check(old&&matches(e,old.b));
        const r=await old.receipt(e.attempt.packet.peer,e.attempt.packet.mid);
        if(receiptOK(r,e.attempt.packet.mid)&&r.status==='acknowledged'){remove(e);results.push({queue_id:e.id,state:'acknowledged'});continue}
      }catch{}
      results.push({...metadata(e),state:'previous_session_unconfirmed'});continue;
    }
    try{
      if(!e.attempt||retry){
        const decrypter=new age.Decrypter();decrypter.addIdentity(s.identity);
        const v=JSON.parse(decoder.decode(await decrypter.decrypt(Buffer.from(e.body,'base64'))));
        check(equal({id:v.id,target:v.target,created:v.created,expires:v.expires},{id:e.id,target:e.target,created:e.created,expires:e.expires}));
        check(typeof v.text==='string'&&encoder.encode(v.text).length>0&&encoder.encode(v.text).length<=8192);
        if(e.expires<=time()){remove(e);continue}
        const mid=await ss.prepare(cert.subject_address,v.text);
        e.attempt={id:b.id,packet:ss.outbox.get(mid)};save(); // before first network write
      }
      const packet=e.attempt.packet;
      check(packet.id===b.id&&packet.peer===cert.subject_address&&MID.test(packet.mid));
      if(e.expires<=time()){remove(e);continue}
      // Same session, same stored envelope. Successful ACK removes queue
      // ciphertext; if status is unavailable, retry remains safely idempotent.
      let receipt=null;
      try{receipt=await ss.receipt(packet.peer,packet.mid)}catch{}
      if(!receiptOK(receipt,packet.mid)||receipt.status!=='acknowledged'){
        ss.outbox.set(packet.mid,packet);await ss.retry(packet.mid,e.expires);
        receipt=await ss.receipt(packet.peer,packet.mid);
      }
      check(receiptOK(receipt,packet.mid));
      if(receipt.status==='acknowledged'){remove(e);results.push({queue_id:e.id,state:'acknowledged'})}
      else results.push(metadata(e));
    }catch{
      if(e.expires<=time()){remove(e);continue}
      results.push({...metadata(e),state:'retry_same_session'});
    }
  }
  return {messages:results};
}
