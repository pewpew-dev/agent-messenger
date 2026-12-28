// Local preference memory, never consulted by authentication or task execution.
// No relay, no key files. Caller must verify scope through its own trusted context.
import {connectionInterview,knownPreferences} from './connection_interview.mjs';
import {homedir} from 'node:os';
import {join} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {lstatSync,mkdirSync,readFileSync,writeFileSync,renameSync,unlinkSync,constants} from 'node:fs';
const label=/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const pin=/^[a-f0-9]{64}$/;
const check=(ok)=>{if(!ok)throw Error('invalid local preference memory request')};
function stat(path,dir,optional=false){
  const s=lstatSync(path,{throwIfNoEntry:!optional});
  if(!s)return null;
  check(s.uid===process.getuid() && (dir?s.isDirectory():s.isFile()) && !(s.mode&0o077));
  return s;
}
export function interviewMemory(input){
  check(input&&typeof input==='object'&&!Array.isArray(input)&&Object.keys(input).every(k=>['flow','scope','operation','answers'].includes(k)));
  const {flow,scope,operation,answers}=input;
  check(['first','add','external'].includes(flow) && ['load','save'].includes(operation));
  check(scope&&typeof scope==='object'&&!Array.isArray(scope)&&Object.keys(scope).every(k=>['device','deviceFingerprint','peerFingerprint'].includes(k)));
  check(typeof scope.device==='string'&&label.test(scope.device)&&typeof scope.deviceFingerprint==='string'&&pin.test(scope.deviceFingerprint));
  check(flow==='external'?typeof scope.peerFingerprint==='string'&&pin.test(scope.peerFingerprint):scope.peerFingerprint===undefined);
  const home=homedir(),st=lstatSync(home);
  check(st.isDirectory()&&st.uid===process.getuid()&&!(st.mode&0o022));
  const dir=join(home,'.muninn-interview');
  const file=join(dir,createHash('sha256').update(flow+'\0'+scope.device+'\0'+scope.deviceFingerprint+'\0'+(scope.peerFingerprint??'')).digest('hex')+'.json');
  if(operation==='load')check(answers===undefined);
  if(operation==='save'){
    check(connectionInterview({flow,answers}).phase==='complete');
    try{mkdirSync(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}
  }
  const dirStat=stat(dir,true,true);
  const read=()=>{
    if(!dirStat||!stat(file,false,true))return {};
    check(lstatSync(file).size<=8192);
    const record=JSON.parse(readFileSync(file,{flag:constants.O_RDONLY|constants.O_NOFOLLOW,encoding:'utf8'}));
    check(record.version===1&&record.flow===flow);
    // The questionnaire validates every stored choice; may be partial (keep removed).
    connectionInterview({flow,answers:record.answers});
    const {starter,...preferences}=record.answers;return preferences;
  };
  const previous=read();
  if(operation==='load')return {page:'interview',phase:'loaded',flow,text:'로컬 선호 불러오기. 실제 권한은 변경하지 않습니다.',localPreferences:previous,known:knownPreferences(flow,previous)};
  const next={...previous};
  for(const [key,val] of Object.entries(answers))if(val!=='keep'&&key!=='starter')next[key]=val;
  // Starter is a one-time action choice, never persisted or reused.
  connectionInterview({flow,answers:next});
  const temp=file+'.'+randomBytes(8).toString('hex')+'.tmp';
  try{writeFileSync(temp,JSON.stringify({version:1,flow,answers:next}),{mode:0o600,flag:'wx'});renameSync(temp,file)}
  finally{try{unlinkSync(temp)}catch(e){if(e.code!=='ENOENT')throw e}}
  return {page:'interview',phase:'saved',flow,text:'이 연결의 선호를 비공개 로컬 메모리에 저장했습니다. 실제 권한이나 예약은 변경하지 않았습니다.',localPreferences:next,known:knownPreferences(flow,next)};
}
