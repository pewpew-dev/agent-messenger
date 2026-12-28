// Read-only local process facts; never inspect the key bytes or pretend
// that a writable disk proves restart persistence or a scheduler daemon.
import {lstatSync,statfsSync,accessSync,constants} from 'node:fs';
import {homedir,tmpdir} from 'node:os';
import {join,resolve,sep,delimiter} from 'node:path';

const stat=path=>{try{return lstatSync(path)}catch(e){return e.code==='ENOENT'?null:undefined}};
export function probeHost(home=homedir(),environment=process.env){
  const normalized=resolve(home), local=stat(normalized);
  const privateHome=!!local?.isDirectory()&&!local.isSymbolicLink()&&
    (typeof process.getuid!=='function'||local.uid===process.getuid())&&(local.mode&0o077)===0;
  const root=join(normalized,'.muninn-portable'), rootStat=stat(root);
  let keys='unknown';
  if(privateHome && rootStat===null)keys='absent';
  if(privateHome && rootStat?.isDirectory()&&!rootStat.isSymbolicLink()&&
      (typeof process.getuid!=='function'||rootStat.uid===process.getuid())&&(rootStat.mode&0o077)===0){
    const file=stat(join(root,'device.bin')), unlock=stat(join(root,'local.key'));
    keys=(file||unlock)?'present':file===null&&unlock===null?'absent':'unknown';
  }
  let volatile=false;
  try{volatile=statfsSync(normalized).type===0x01021994}catch{}
  const tmp=resolve(tmpdir());
  volatile||=normalized===tmp||normalized.startsWith(tmp+sep);
  let cronClient=false;
  for(const part of (environment.PATH||'').split(delimiter)){
    if(!part.startsWith(sep))continue;
    try{accessSync(join(part,'crontab'),constants.X_OK);cronClient=true;break}catch{}
  }
  return {storage:volatile?'temporary':'unknown',restart:'unknown',scheduler:'unknown',runtime:'unknown',
    registration:keys==='absent'?'none':'unknown',keys,privateHome,containerMarker:!!stat('/.dockerenv'),
    cronClient,notes:'로컬 프로세스의 메타데이터만 확인했습니다. 호스트에서 재시작 유지 보장과 실제 scheduler 실행 가능성을 확인하세요. 컨테이너 여부만으로 저장소를 단정하지 않습니다. 기존 키는 서명된 원래 기기의 명부로 확인하세요.'};
}
