// Each part is an age file. Only the encrypted and signed manifest contains
// the ordered ciphertext digests, original name, media type and content hash.
import * as age from 'age-encryption';
import {createHash,randomBytes} from 'node:crypto';
import {openSync,closeSync,readSync,fstatSync,constants,lstatSync,mkdirSync,
  readFileSync,writeFileSync,renameSync,unlinkSync} from 'node:fs';
import {basename,join} from 'node:path';
import {homedir} from 'node:os';
import {isDeepStrictEqual} from 'node:util';

export class FileError extends Error {}
const check=(ok,reason='첨부 검증 실패 · 저장 또는 수신 확인을 완료하지 못했습니다.')=>{if(!ok)throw new FileError(reason)};
const partSize=60*1024, limit=4*1024*1024;
const mime={png:'image/png',txt:'text/plain',pdf:'application/pdf'};
const hash=b=>createHash('sha256').update(b).digest('hex');
const sizeOK=n=>check(Number.isSafeInteger(n)&&n>0&&n<=limit,'첨부는 1바이트~4 MiB(4194304바이트)입니다.');
function kind(name){
  check(typeof name==='string' && /^[가-힣a-zA-Z0-9_-][가-힣a-zA-Z0-9_ ()-]{0,89}\.[a-zA-Z]{3}$/.test(name),
    '파일명은 한글·영숫자·공백·_()- 90자 이내, 확장자는 PNG, TXT, PDF만 가능합니다.');
  const type=mime[name.slice(-3).toLowerCase()];
  check(type,'지원 형식: PNG, UTF-8 TXT, PDF');
  return type;
}
export function fileData(name,data){
  sizeOK(data.length);
  const type=kind(name);
  if(type==='image/png'){
    const w=data.length>=24&&data.readUInt32BE(16), h=data.length>=24&&data.readUInt32BE(20);
    check(w>0&&h>0&&w<=8192&&h<=8192&&w*h<=16000000&&data.includes('IDAT')&&!data.includes('acTL')&&
      data.subarray(0,16).toString('hex')==='89504e470d0a1a0a0000000d49484452'&&
      data.subarray(-12).toString('hex')==='0000000049454e44ae426082','정적 PNG만 지원합니다. 최대 1600만 화소, 한 변 8192px입니다.');
  }else if(type==='text/plain'){
    check(Buffer.from(data.toString('utf8')).equals(data)&&!/[\0-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(data.toString('utf8')),
      'TXT는 제어 문자 없는 UTF-8만 지원합니다.');
  }else{
    check(data.subarray(0,5).equals(Buffer.from('%PDF-')) && /%%EOF[\t\n\r\v\f ]*$/.test(data.toString('latin1')),
      'PDF 헤더 또는 끝 표시가 올바르지 않습니다.');
  }
  return {meta:{name,type,size:data.length,sha256:hash(data)},data};
}
function readRegular(path){
  let fd;
  try{
    fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    const stat=fstatSync(fd);
    check(stat.isFile(),'일반 파일만 첨부하세요.');sizeOK(stat.size);
    const data=Buffer.alloc(stat.size);
    let pos=0;
    while(pos<data.length){
      const n=readSync(fd,data,pos,data.length-pos,null);check(n>0);pos+=n;
    }
    check(fstatSync(fd).size===pos);
    return data;
  }catch(e){
    if(e instanceof FileError)throw e;
    throw new FileError('첨부 파일을 읽지 못했습니다. 심볼릭 링크는 지원하지 않습니다.');
  }finally{if(fd!==undefined)closeSync(fd)}
}
export function loadFile(path){return fileData(basename(path),readRegular(path))}
export async function prepare(file,recipient){
  const chunks=[],parts=[];
  for(let i=0;i<file.data.length;i+=partSize){
    const e=new age.Encrypter();e.addRecipient(recipient);
    const body=Buffer.from(await e.encrypt(file.data.subarray(i,i+partSize)));
    check(body.length<=65536);
    parts.push(hash(body));chunks.push(body.toString('base64'));
  }
  return {attachment:{...file.meta,parts},chunks};
}
export async function upload(api,recipient,row,valid){
  const {mid,chunks}=row,parts=row.attachment.parts.length;
  if((await api('/status/'+mid)).status==='unknown'){
    check(chunks?.length===parts);
    const {have}=await api('/chunks/have',{recipient,mid});
    for(const [part,body] of chunks.entries())if(!have.includes(part)){
      check(valid(),'24시간 재시도 기한이 지났습니다.');
      check((await api('/chunks/put',{recipient,mid,part,parts,body})).part===part);
    }
  }
  return parts;
}
function folder(){
  const dir=join(homedir(),'.muninn-portable','attachments');
  mkdirSync(dir,{recursive:true,mode:0o700});
  const stat=lstatSync(dir);
  check(stat.isDirectory() && stat.uid===process.getuid() && !(stat.mode&0o077));
  return dir;
}
function store(path,data){
  const tmp=path+'.'+randomBytes(16).toString('hex');
  writeFileSync(tmp,data,{mode:0o600,flag:'wx',flush:true});
  renameSync(tmp,path);
}
export function describe(peer,{attachment,mid}){
  if(!attachment)return {};
  const {name,size,type,sha256}=attachment;
  const path=join(folder(),hash(peer+':'+mid)+'.'+name.slice(-3).toLowerCase());
  return {attachment:{name,size,type,sha256,path}};
}
export function preview(peer,row){
  const {name,path,sha256,type}=describe(peer,row).attachment;
  const data=readRegular(path);
  check(fileData(name,data).meta.sha256===sha256);
  check(type!=='application/pdf');
  return (type==='text/plain'?data.subarray(0,4096):data).toString('base64');
}
export async function receive(api,identity,sender,msg){
  const {mid,attachment}=msg;
  const {name,size,type,parts}=attachment;
  sizeOK(size);check(kind(name)===type && Array.isArray(parts) && parts.length===Math.ceil(size/partSize));
  check(parts.every(h=>typeof h==='string' && /^[a-f0-9]{64}$/.test(h)));
  const {path}=describe(sender,msg).attachment;
  const pieces=[],cache=[];
  for(const [part,h] of parts.entries()){
    const tmp=path+'.'+part+'.part';cache.push(tmp);
    let body;
    if(lstatSync(tmp,{throwIfNoEntry:false}))body=readRegular(tmp);
    if(!body || hash(body)!==h){
      const raw=(await api('/chunks/get',{sender,mid,part})).body;
      check(typeof raw==='string' && raw.length<=87384);
      body=Buffer.from(raw,'base64');
      check(body.length<=65536 && body.toString('base64')===raw && hash(body)===h);
      store(tmp,body);
    }
    const d=new age.Decrypter();d.addIdentity(identity);
    const piece=await d.decrypt(body);
    check(piece.length===Math.min(partSize,size-part*partSize));
    pieces.push(piece);
  }
  const data=Buffer.concat(pieces);
  check(isDeepStrictEqual({...fileData(name,data).meta,parts},attachment));
  store(path,data);
  for(const tmp of cache)unlinkSync(tmp);
}
