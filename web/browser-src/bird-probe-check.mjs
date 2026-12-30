// Pure state-machine checks only. A real Chrome/Node fixture is separate.
import assert from 'node:assert/strict';
import {runProbe, RpcUnavailable,pingText,pongText} from './bird-probe.mjs';
const peer='peer.test',self='bird.test',ping='1'.repeat(32),pong='2'.repeat(32);
const binding={address:self,challenge:{scope:{peers:[{address:peer,pin:'a'.repeat(64)}]}}};
const c=new AbortController();
const calls=[],states=[],durations=[];
let ticks=0,now=0,preparedText='',firstSend=true,firstAck=true;
const sleep=async ms=>{durations.push(ms);now+=Math.ceil(ms/1000)};
const session={
 b:binding,
 async progress(p){assert.equal(p,peer);calls.push('progress');ticks++;return {status:{peer:{available:true,accepted:ticks>2},state:ticks===1?'pending':ticks===2?'approved':'accepted',expires:200}}},
 async prepare(p,text){assert.equal(p,peer);assert.match(text,/^MUNINN-BIRD-TEST PING [a-f0-9]{32}$/);preparedText=text;calls.push('prepare');return ping},
 async retry(mid){assert.equal(mid,ping);calls.push('retry');if(firstSend){firstSend=false;throw new RpcUnavailable('lost',8000)}return mid},
 async receipt(p,mid){assert.equal(p,peer);assert.equal(mid,ping);calls.push('receipt');return {mid,status:'acknowledged'}},
 async inbox(opts){assert.deepEqual(opts,{peer});calls.push('inbox');const nonce=preparedText.split(' ').at(-1);
   const message={sender:peer,recipient:self,reply_to:ping,text:pongText(nonce),mid:pong};
   return [{...message,mid:'3'.repeat(32),sender:'other.test'},{...message,mid:'4'.repeat(32),reply_to:'0'.repeat(32)},{...message,mid:'5'.repeat(32),text:pongText('0'.repeat(32))},message]},
 async ack(p,m){assert.equal(p,peer);assert.equal(m,pong);calls.push('ack');if(firstAck){firstAck=false;throw new RpcUnavailable('lost')}return {acked:m}}
};
const r=await runProbe(session,peer,{signal:c.signal,deadline:200,clock:()=>now,sleep,notify:p=>states.push(p.state)});
assert.equal(r.state,'complete');assert.equal(r.ping,ping);assert.equal(r.pong,pong);
assert.deepEqual(calls.filter(x=>['prepare','retry','receipt','inbox','ack'].includes(x)),['prepare','retry','retry','receipt','inbox','ack','ack']);
assert(states.includes('pending')&&states.includes('approved')&&states.includes('ping-ack'));assert(durations.includes(8000));
// No new write after cancel, including cancel triggered while the async
// preparation is in progress; expiry and unavailable peers terminate.
for(const terminal of ['expired','revoked','peer-unavailable','cancelled','timeout','failed']){
  const controller=new AbortController(),trace=[];let seconds=0;
  const fake={b:binding,async progress(){
      if(terminal==='timeout')return {status:{state:'pending',peer:{available:true,accepted:false},expires:null}};
      if(terminal==='failed')throw Error('tampered');
      const state=['expired','revoked'].includes(terminal)?terminal:'accepted';
      return {status:{state,peer:{available:terminal!=='peer-unavailable',accepted:state==='accepted'},expires:100}};},
    async prepare(){trace.push('prepare');controller.abort();return ping},
    async retry(){trace.push('send');throw Error('unsafe write')},
    async receipt(){throw Error('unsafe write')},async ack(){throw Error('unsafe write')}};
  const result=await runProbe(fake,peer,{signal:controller.signal,deadline:3,clock:()=>seconds,sleep:async ms=>{seconds+=ms/1000}});
  assert.equal(result.state,terminal,terminal);assert(!trace.includes('send'));
}
console.log('PASS bounded probe state machine: correlation, unmatched unread, same MID retries, Retry-After, cancellation, timeout, revocation, expiry, fail-closed');
