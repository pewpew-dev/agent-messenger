// Pure local queue lifecycle and encryption checks; no network.
import assert from 'node:assert/strict';
import * as age from 'age-encryption';
import {queueCommand,pruneBirdQueue} from './bird-queue.mjs';
import {TextSession} from './bird.mjs';
const identity=await age.generateHybridIdentity(),recipient=await age.identityToRecipient(identity),now=Math.floor(Date.now()/1000);
const s={identity,recipient};let saves=0;
const binding={origin:'https://muninn.pew-pew.xyz',ownerID:'a'.repeat(64),sponsor:'muse.muninn.pew-pew.xyz',sponsorPin:'b'.repeat(64),
  address:'peer.muninn.pew-pew.xyz',pin:'c'.repeat(64),challenge:{epoch:1,scope:{peers:[{address:'peer.muninn.pew-pew.xyz',pin:'c'.repeat(64)}]}}};
const run=(op,args,text,b=binding)=>queueCommand({s,ss:{b},save:()=>saves++,cmd:{op,args,text},makeSession:()=>null});
const id='a'.repeat(32), message='LOCAL-SYNTHETIC-SECRET-TEXT';
const q=await run('queue',[id],message);
assert.equal(q.expires-q.created,3600);assert(!JSON.stringify(s.birdQueue).includes(message));
const d=new age.Decrypter();d.addIdentity(identity);
assert.equal(JSON.parse(await d.decrypt(Buffer.from(s.birdQueue[0].body,'base64'),'text')).text,message);
const max=await run('queue',[id,'86400'],'long');assert.equal(max.expires-max.created,86400);
await assert.rejects(run('queue',[id,'86401'],'too long'));
await assert.rejects(run('queue',[id,'0'],'invalid'));
for(const other of [{...binding,ownerID:'d'.repeat(64)},{...binding,sponsorPin:'d'.repeat(64)},{...binding,pin:'d'.repeat(64)},
  {...binding,challenge:{...binding.challenge,epoch:2}},{...binding,challenge:{...binding.challenge,scope:{peers:[]}}}]){
  assert.equal((await run('queue-list',[id],null,other)).messages.length,0);
  await assert.rejects(run('queue-drop',[id,q.queue_id,'DROP'],null,other));
}
assert.equal((await run('queue-list',[id])).messages.length,2);
pruneBirdQueue(s,()=>saves++,now+3601);assert.equal(s.birdQueue.length,1);assert.equal(s.birdQueue[0].id,max.queue_id);
assert.equal((await run('queue-drop',[id,max.queue_id,'DROP'])).dropped,max.queue_id);assert.equal(s.birdQueue.length,0);
assert(saves>=4);
// Crash/failure during preparation of an explicitly reauthorized retry
// must preserve the original ambiguous attempt, not turn it into a fresh
// unattempted item eligible for automatic cross-session delivery.
const unclear=await run('queue',[id],'unclear');
const prior={id:'b'.repeat(32),packet:{id:'b'.repeat(32),mid:'d'.repeat(32),peer:'old-bird.muninn.pew-pew.xyz',body:'synthetic'}};
s.birdQueue[0].attempt=prior;
const current={...binding,id,subjectPin:'e'.repeat(64)};
const ss={b:current,status:async()=>({cert:{subject_fp:current.subjectPin,subject_address:'new-bird.muninn.pew-pew.xyz'}}),
  card:async()=>({}),prepare:async()=>{throw Error('synthetic interrupted preparation')}};
const fail=await queueCommand({s,ss,save:()=>saves++,cmd:{op:'queue-retry',args:[id,unclear.queue_id,current.subjectPin,'RETRY_UNCONFIRMED']},
  makeSession:()=>({b:binding,status:async()=>({status:{state:'revoked'}})})});
assert.equal(fail.messages[0].state,'retry_same_session');assert.deepEqual(s.birdQueue[0].attempt,prior);

// A receipt lookup or the last status check can outlive the queue TTL.
const clock=Date.now, subject='new-bird.muninn.pew-pew.xyz';
try{
  for(const delay of ['receipt','status','none']){
    let t=unclear.expires-1, sends=0, lookups=0;
    Date.now=()=>t*1000;
    const client=new TextSession({binding:current,rpc:async(path,packet)=>{
      if(path==='/delegation/send'){sends++;return {accepted:packet.mid}}
      assert.equal(path,'/delegation/receipt');
      if(delay==='receipt')t++;
      throw Error('no receipt yet');
    }});
    client.status=async()=>{
      if(++lookups===3&&delay==='status')t++;
      return {cert:{subject_fp:current.subjectPin,subject_address:subject}};
    };
    client.card=async()=>({});
    const state={birdQueue:[{...s.birdQueue[0],attempt:{id,packet:{...prior.packet,id,peer:subject}}}]};
    await queueCommand({s:state,ss:client,save:()=>{},cmd:{op:'queue-flush',args:[id,current.subjectPin,'FLUSH']}});
    assert.equal(sends,delay==='none'?1:0,delay);
    if(delay!=='none')assert.equal(state.birdQueue.length,0);
  }
}finally{Date.now=clock}

console.log('PASS local self-encrypted queue, exact owner/sponsor/epoch/peer/scope isolation, 1h/24h TTL limits, expiry prune and explicit drop');
