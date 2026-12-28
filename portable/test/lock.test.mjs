import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtempSync,mkdirSync,readFileSync,readlinkSync,readdirSync,writeFileSync,unlinkSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {acquireLock} from '../device.mjs';

const context=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim()+'\n'+readlinkSync('/proc/self/ns/pid');
function fixture(fn){
  return async()=>{const root=mkdtempSync(join(tmpdir(),'muninn-lock-'));try{await fn(root)}finally{rmSync(root,{recursive:true,force:true})}};
}
test('waits for live lock release and serializes writers',fixture(async root=>{
  const release=await acquireLock(root);
  let entered=false;
  const waiting=acquireLock(root,{waitMs:2000}).then(next=>{entered=true;return next});
  await new Promise(r=>setTimeout(r,180));assert.equal(entered,false);
  release();
  const next=await waiting;
  assert.equal(entered,true);next();
  assert.deepEqual(readdirSync(join(root,'.lock')),[]);
}));
test('timeout never steals live owner, leaves no staging directory',fixture(async root=>{
  const release=await acquireLock(root);
  const before=readdirSync(join(root,'.lock'));
  await assert.rejects(acquireLock(root,{waitMs:100}),/locked: device busy/);
  assert.deepEqual(readdirSync(join(root,'.lock')),before);
  assert.deepEqual(readdirSync(root),['.lock']);
  release();
}));
test('dead same-context marker is recoverable; old or foreign marker is never reaped',fixture(async root=>{
  const lock=join(root,'.lock');mkdirSync(lock,{mode:0o700});
  const dead='9999999-'+'a'.repeat(32),marker=join(lock,dead);
  writeFileSync(marker,context,{mode:0o600});
  const next=await acquireLock(root,{waitMs:300});next();
  for(const unknown of ['',context.replace(/pid:\[[0-9]+\]/,'pid:[0]')]){
    writeFileSync(marker,unknown,{mode:0o600});
    await assert.rejects(acquireLock(root,{waitMs:100}),/locked: device busy/);
    assert.equal(readFileSync(marker,'utf8'),unknown);unlinkSync(marker);
  }
}));
