'use strict';
// BIRD-01: a deliberately separate, locally scoped compatibility experiment.
// This file never opens the managed session DB, calls an API, or stores an
// identity, secret, or diagnostic data in Web Storage, a URL, or telemetry.
(() => {
  const ORIGIN='https://muninn.pew-pew.xyz';
  const DB='muninn-browser-diagnostic-v1', STORE='probe', SLOT='diagnostic-only';
  const VERSION=1, CODE=/^BIRD1-[a-f0-9]{64}-[a-f0-9]{64}$/;
  const enc=new TextEncoder();
  const el=id=>document.getElementById(id);
  const text=(id,message)=>{el(id).textContent=message};
  const hex=bytes=>Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
  const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
  const sha=async bytes=>hex(await crypto.subtle.digest('SHA-256',bytes));
  const safeCode=value=>typeof value==='string'&&CODE.test(value);
  class ProbeError extends Error {constructor(code){super(code);this.code=code}}
  const fail=code=>{throw new ProbeError(code)};
  let busy=false;
  function apiState(test){try{return test()?'available':'unavailable'}catch{return 'blocked'}}
  function capabilities(){
    const idbState=apiState(()=>typeof globalThis.indexedDB?.open==='function');
    return {secure:location.origin===ORIGIN&&isSecureContext&&location.protocol==='https:',
      locks:apiState(()=>typeof navigator.locks?.request==='function')==='available',
      idb:idbState==='available',idbState,
      crypto:apiState(()=>!!globalThis.crypto?.subtle&&typeof crypto.getRandomValues==='function')==='available',
      persist:apiState(()=>typeof navigator.storage?.persisted==='function')==='available'};
  }
  function presentCaps(){
    const c=capabilities();
    text('https',c.secure?'지원 · 무닌 공식 HTTPS':'미지원 또는 다른 출처');
    text('locks',c.locks?'지원':'미지원');
    text('idb',c.idb?'API 제공 (실제 저장은 A/B에서 확인)':c.idbState==='blocked'?'API 접근 차단':'API 미지원');
    text('crypto',c.crypto?'API 제공 (실제 서명은 A/B에서 확인)':'API 미지원');
    return c;
  }
  async function persistence(){
    if(!capabilities().persist){text('persisted','미지원');return}
    try{
      const allowed=await navigator.storage.persisted();
      text('persisted',allowed?'허용됨 · 프로필 삭제와는 별개':'허용되지 않음 · A/B 결과와 별개');
    }catch{text('persisted','조회 실패 · 미확인')}
  }
  // On a read-only job B, abort a new database version transaction. This
  // leaves an empty/fresh profile without even a new diagnostic database.
  function openDb(create){
    return new Promise((resolve,reject)=>{
      let missing=false, settled=false;
      const complete=(fn,v)=>{if(!settled){settled=true;fn(v)}};
      let req;
      try{req=create?indexedDB.open(DB,VERSION):indexedDB.open(DB)}
      catch{complete(reject,new ProbeError('storage-blocked'));return}
      req.onupgradeneeded=e=>{
        if(!create){missing=e.oldVersion===0;req.transaction.abort();return}
        if(e.oldVersion!==0){req.transaction.abort();return}
        req.result.createObjectStore(STORE);
      };
      req.onsuccess=()=>{
        const db=req.result;
        if(settled){db.close();return}
        if(db.version!==VERSION||!db.objectStoreNames.contains(STORE)){db.close();complete(reject,new ProbeError('invalid-record'));return}
        db.onversionchange=()=>db.close();
        complete(resolve,db);
      };
      req.onerror=()=>complete(missing?resolve:reject,missing?null:new ProbeError('storage-blocked'));
      req.onblocked=()=>complete(reject,new ProbeError('storage-blocked'));
    });
  }
  async function read(create=false){
    const db=await openDb(create);if(!db)return null;
    try{return await new Promise((resolve,reject)=>{
      let req,tx;
      try{tx=db.transaction(STORE,'readonly');req=tx.objectStore(STORE).get(SLOT)}
      catch{reject(new ProbeError('storage-blocked'));return}
      req.onsuccess=()=>resolve(req.result??null);
      req.onerror=tx.onabort=()=>reject(new ProbeError('storage-blocked'));
    })}finally{db.close()}
  }
  async function write(record){
    const db=await openDb(true);
    try{await new Promise((resolve,reject)=>{
      let tx;
      try{tx=db.transaction(STORE,'readwrite',{durability:'strict'});tx.objectStore(STORE).add(record,SLOT)}
      catch{reject(new ProbeError('storage-blocked'));return}
      tx.oncomplete=resolve;tx.onerror=tx.onabort=()=>reject(new ProbeError('storage-blocked'));
    })}finally{db.close()}
  }
  async function remove(){
    await new Promise((resolve,reject)=>{
      let req;try{req=indexedDB.deleteDatabase(DB)}catch{reject(new ProbeError('storage-blocked'));return}
      req.onsuccess=()=>resolve();req.onerror=req.onblocked=()=>reject(new ProbeError('storage-blocked'));
    });
  }
  async function lock(action){
    const c=presentCaps();
    if(!c.secure)fail('origin');if(!c.idb)fail('storage-blocked');
    if(!c.crypto)fail('crypto-unavailable');if(!c.locks)fail('locks-unavailable');
    // Bound waiting for a lock held by another abandoned tab. No action
    // runs if acquisition times out; once acquired, storage errors stay distinct.
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
    try{return await navigator.locks.request(DB,{mode:'exclusive',signal:controller.signal},async()=>{
      clearTimeout(timer);
      try{return await action()}catch(e){if(e instanceof ProbeError)throw e;fail('verification-failed')}
    })}
    catch(e){if(e instanceof ProbeError)throw e;fail('locks-unavailable')}
    finally{clearTimeout(timer)}
  }
  function stateOK(state){
    return state?.version===VERSION&&state?.text==='MUNINN_BIRD_DIAGNOSTIC_ONLY'&&
      typeof state.marker==='string'&&/^[a-f0-9]{64}$/.test(state.marker);
  }
  async function checkRecord(record){
    // Never export the private key. The public SPKI hash and state hash are
    // safe to copy as a *public* A/B code; the new challenge is local only.
    if(record?.version!==VERSION||!stateOK(record.state)||!(record.privateKey instanceof CryptoKey)||
        !(record.publicKey instanceof CryptoKey)||record.privateKey.extractable||
        record.privateKey.type!=='private'||record.publicKey.type!=='public'||
        record.privateKey.algorithm.name!=='ECDSA'||record.privateKey.algorithm.namedCurve!=='P-256'||
        record.publicKey.algorithm.name!=='ECDSA'||record.publicKey.algorithm.namedCurve!=='P-256')fail('invalid-record');
    const stateHash=await sha(enc.encode(JSON.stringify({version:VERSION,text:record.state.text,marker:record.state.marker})));
    const fp=await sha(await crypto.subtle.exportKey('spki',record.publicKey));
    const challenge=random(),payload=enc.encode('muninn-browser-diagnostic-v1|'+challenge+'|'+stateHash);
    let good=false;
    try{
      const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},record.privateKey,payload);
      good=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},record.publicKey,signature,payload);
    }catch{fail('verification-failed')}
    if(!good)fail('verification-failed');
    const code='BIRD1-'+fp+'-'+stateHash;
    if(record.code!==code)fail('invalid-record');
    return {code,challenge};
  }
  async function createOrKeep(){
    return lock(async()=>{
      const existing=await read();if(existing){const result=await checkRecord(existing);return {kind:'preserved',...result}}
      let keys;
      try{keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])}
      catch{fail('crypto-unavailable')}
      if(keys.privateKey.extractable)fail('verification-failed');
      const state={version:VERSION,text:'MUNINN_BIRD_DIAGNOSTIC_ONLY',marker:random()};
      const fp=await sha(await crypto.subtle.exportKey('spki',keys.publicKey));
      const stateHash=await sha(enc.encode(JSON.stringify(state)));
      const record={version:VERSION,privateKey:keys.privateKey,publicKey:keys.publicKey,state,code:'BIRD1-'+fp+'-'+stateHash};
      await write(record); // explicit A only, no auto creation or overwrite
      const stored=await read();
      if(!stored)fail('storage-blocked');
      return {kind:'created',...(await checkRecord(stored))};
    });
  }
  async function verifyB(expected){
    if(!safeCode(expected))fail('expected-code');
    return lock(async()=>{
      const record=await read();if(!record)fail('missing');
      const result=await checkRecord(record);
      if(result.code!==expected){
        const [,_afp,astate]=expected.split('-'),[,_bfp,bstate]=result.code.split('-');
        if(_afp!==_bfp)return {kind:'different',...result};
        if(astate!==bstate)return {kind:'state-mismatch',...result};
        fail('verification-failed');
      }
      return {kind:'verified',...result};
    });
  }
  async function deleteOnly(){
    const c=presentCaps();if(!c.secure)fail('origin');if(!c.idb)fail('storage-blocked');if(!c.locks)fail('locks-unavailable');
    return navigator.locks.request(DB,{mode:'exclusive'},async()=>{await remove();return {kind:'deleted'}});
  }
  const states={
    created:['A_CREATE','A: 진단 키와 상태 저장 완료','공개 확인값만 복사하여 별개의 B 작업으로 전달하세요.'],
    preserved:['A_KEEP','A: 기존 진단 키 그대로 유지','새 키를 만들지 않았습니다. 기존 공개 확인값을 사용하세요.'],
    verified:['B_OK','B: 같은 진단 키와 이전 상태 확인','새 로컬 challenge 서명 검증까지 성공. 이 브라우저에서 재개 가능성을 확인했습니다. 무인 갱신은 별도입니다.'],
    different:['B_DIFFERENT','B: 공개 키가 다릅니다','별도 프로필이거나, 진단 기록을 삭제 후 다시 만든 가능성. 새로운 등록이나 키 생성은 하지 않았습니다.'],
    'state-mismatch':['B_STATE','B: 이전 상태가 다릅니다','키는 같지만 A에서 기록한 상태와 일치하지 않습니다. 자동 변경하지 않았습니다.'],
    deleted:['DELETED','진단 데이터만 삭제 완료','브라우저 임시 기기와 다른 데이터는 건드리지 않았습니다. B는 기록 없음으로 실패합니다.'],
  };
  const errors={
    origin:['ORIGIN','공식 보안 출처에서만 진단 가능','공식 HTTPS 페이지를 사용하세요.'],
    'storage-blocked':['STORAGE','IndexedDB 저장·접근 불가','브라우저 정책, 접근 제한 또는 저장 실패입니다. 새 등록을 하지 마세요.'],
    'crypto-unavailable':['CRYPTO','WebCrypto 사용 불가','안전한 비추출 키 생성/서명을 확인할 수 없습니다.'],
    'locks-unavailable':['LOCKS','Web Locks 지원 없음','다중 작업의 안전한 잠금을 확인할 수 없어 생성을 중지했습니다.'],
    'invalid-record':['VERIFY','진단 기록 검증 실패','저장된 키나 무해한 상태의 형식 또는 확인값이 일치하지 않습니다. 자동 복구·재생성하지 않았습니다.'],
    'verification-failed':['VERIFY','새 로컬 서명 검증 실패','현재 키로 새 검증에 성공하지 못했습니다. 자동 재생성하지 않았습니다.'],
    missing:['B_MISSING','B: 진단 기록 없음','새 프로필·격리 작업·데이터 삭제/소실 가능성입니다. 키를 자동 생성하거나 등록하지 않았습니다.'],
    'expected-code':['CODE','A의 공개 확인값을 입력하세요','비밀값이나 초대·인증 토큰은 넣지 마세요.'],
  };
  function show(entry,result={}){
    el('result').dataset.state=entry[0];
    text('result-title',entry[1]);text('result-detail',entry[2]);
    text('result-code',safeCode(result.code)?result.code:'—');
    text('challenge',/^[a-f0-9]{64}$/.test(result.challenge??'')?result.challenge:'—');
    el('copy-code').disabled=!safeCode(result.code);
  }
  async function run(action){
    if(busy)return;busy=true;for(const id of ['task-a','task-b','delete'])el(id).disabled=true;
    try{const r=await action();show(states[r.kind],r)}
    catch(e){show(errors[e?.code]??errors['verification-failed'])}
    finally{busy=false;for(const id of ['task-a','task-b'])el(id).disabled=false;el('delete').disabled=!el('delete-consent').checked;await persistence()}
  }
  el('task-a').onclick=()=>run(createOrKeep);
  el('task-b').onclick=()=>{const value=el('a-code').value.trim();el('a-code').value='';run(()=>verifyB(value))};
  el('copy-code').onclick=async()=>{const value=el('result-code').textContent;if(!safeCode(value))return;
    try{await navigator.clipboard.writeText(value);text('copy-status','공개 확인값 복사됨')}
    catch{text('copy-status','직접 선택하여 복사하세요.')}
  };
  el('delete-consent').onchange=()=>{el('delete').disabled=busy||!el('delete-consent').checked};
  el('delete').onclick=()=>{if(el('delete-consent').checked){el('delete-consent').checked=false;run(deleteOnly)}};
  presentCaps();persistence();
})();
