// Explicit one-shot, in-memory round-trip test. No general auto-reply,
// background worker, storage, re-enrollment, approval or lease renewal.
import {check,randomID,time,MID} from '../../portable/bird.mjs';
export const TEST_LIMIT=600, POLL_MS=5000;
export const pingText=nonce=>'MUNINN-BIRD-TEST PING '+nonce;
export const pongText=nonce=>'MUNINN-BIRD-TEST PONG '+nonce;
export class RpcUnavailable extends Error {
  constructor(message,retryAfterMs=0){super(message);this.retryAfterMs=retryAfterMs}
}
class Stopped extends Error {
  constructor(state){super(state);this.state=state}
}
export function wait(ms,signal){
  if(signal.aborted)return Promise.reject(new Stopped('cancelled'));
  return new Promise((resolve,reject)=>{
    const stop=()=>{clearTimeout(timer);reject(new Stopped('cancelled'))};
    const timer=setTimeout(()=>{signal.removeEventListener('abort',stop);resolve()},ms);
    signal.addEventListener('abort',stop,{once:true});
  });
}
export function probeGuard(signal,deadline,clock=time){
  if(signal.aborted)throw new Stopped('cancelled');
  if(clock()>=deadline)throw new Stopped('timeout');
}
export async function runProbe(session,peer,{signal,deadline=time()+TEST_LIMIT,clock=time,sleep=wait,notify=()=>{}}){
  check(session.b.challenge.scope.peers.some(p=>p.address===peer));
  const nonce=randomID();
  let ping=null,pong=null,sent=false,pingAck=false,retryDelay=POLL_MS,stage='pending',accepted=false,approved=false,expires=null;
  const update=(state)=>{stage=state;notify({state,peer,nonce,ping,pong,expires,at:clock()})};
  const guard=()=>probeGuard(signal,deadline,clock);
  update(stage);
  try{
    while(true){
      guard();
      try{
        const {status:s}=await session.progress(peer);guard();
        if(s.state==='revoked'||s.state==='expired')throw new Stopped(s.state);
        if(!s.peer.available)throw new Stopped('peer-unavailable');
        expires=s.expires;
        if(s.state==='pending'||s.state==='approved'){
          // A verified state never moves backwards. No send if acceptance
          // disappeared after the selected peer previously accepted.
          if(accepted||(approved&&s.state==='pending')||ping!==null||sent||pingAck||pong!==null)throw new Stopped('failed');
          if(s.state==='approved')approved=true;
          update(s.state);
        }else{
          check(s.state==='accepted'&&s.peer.accepted);approved=accepted=true;
          if(ping===null){
            update('sending');
            ping=await session.prepare(peer,pingText(nonce));guard();check(MID.test(ping));
          }
          if(!sent){
            // Exactly the prepared envelope, only the same MID and ciphertext
            // may be retried following a lost response.
            await session.retry(ping);guard();sent=true;update('ping-sent');
          }
          if(!pingAck){
            const receipt=await session.receipt(peer,ping);guard();
            check(receipt.mid===ping&&['sent','acknowledged'].includes(receipt.status));
            if(receipt.status==='acknowledged'){pingAck=true;update('ping-ack')}
          }
          if(pingAck){
            if(pong===null){
              const messages=await session.inbox({peer});guard();
              const match=messages.find(m=>m.sender===peer&&m.recipient===session.b.address
                    &&m.reply_to===ping&&m.text===pongText(nonce)&&MID.test(m.mid));
              // Other verified letters remain unacknowledged at the relay.
              if(match)pong=match.mid;
            }
            if(pong!==null){
              // Retain pong MID across a transient lost ACK response. Server
              // ACK is idempotent, including after that message leaves inbox.
              const result=await session.ack(peer,pong);guard();check(result.acked===pong);
              update('complete');return {state:stage,peer,nonce,ping,pong};
            }
          }
        }
        retryDelay=POLL_MS;
        await sleep(POLL_MS,signal);
      }catch(e){
        if(!(e instanceof RpcUnavailable))throw e;
        guard();
        // Respect Retry-After. Never bypass throttling or outlast a deadline.
        const delay=Math.max(retryDelay,e.retryAfterMs);
        if(delay>=(deadline-clock())*1000)throw new Stopped('timeout');
        await sleep(delay,signal);
        retryDelay=Math.min(retryDelay*2,30000);
      }
    }
  }catch(e){
    const state=signal.aborted?'cancelled':e instanceof Stopped?e.state:'failed';
    update(state);return {state,peer,nonce,ping,pong};
  }
}
