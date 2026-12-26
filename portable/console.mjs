// Loopback transport only. The browser never loads code from the relay.
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync,rmSync} from 'node:fs';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export async function serve(folder,handle){
  const assets=MUNINN_CONSOLE_ASSETS; // Embedded by build.mjs.
  const types={'/owner.html':'text/html','/owner.js':'text/javascript','/connect.css':'text/css'};
  const session=randomBytes(32).toString('hex');
  const file=join(folder,'console-'+randomBytes(16).toString('hex')+'.html');
  let local,paired=false;
  let queue=Promise.resolve();
  const server=createServer({requestTimeout:10000},async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; img-src data:");
    const deny=()=>res.writeHead(403).end();
    try{
      if('http://'+req.headers.host!==local)return deny();
      if(req.method==='GET' && Object.hasOwn(types,req.url)){
        res.setHeader('Content-Type',types[req.url]+'; charset=utf-8');
        return res.end(assets[req.url]);
      }
      const token=req.headers['x-muninn-session'], size=Number(req.headers['content-length']);
      if(req.method!=='POST' || req.url!=='/console' || req.headers.origin!==local ||
          req.headers['content-type']!=='application/json' || !(size>0 && size<=1024) ||
          !/^[a-f0-9]{64}$/.test(token) || !timingSafeEqual(Buffer.from(token),Buffer.from(session)))return deny();
      const chunks=[];
      for await(const chunk of req)chunks.push(chunk);
      if(!paired){rmSync(file,{force:true});paired=true}
      const request=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if(typeof request?.action!=='string')return deny();
      // A click may arrive during a poll. Serialize them, even if the earlier request failed.
      const pending=queue.then(()=>handle(request));
      queue=pending.then(()=>{},()=>{});
      const result=await pending;
      res.setHeader('Content-Type','application/json');
      res.end(JSON.stringify(result));
    }catch{deny()}
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  local='http://127.0.0.1:'+server.address().port;
  try{
    // Pair via a private, single-use local file. No secrets in logs or process arguments.
    writeFileSync(file,`<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=${local}/owner.html#${session}">`,{flag:'wx',mode:0o600});
    process.once('exit',()=>{if(!paired)rmSync(file,{force:true})});
    console.log(JSON.stringify({file:pathToFileURL(file).href,local}));
  }catch(e){server.close();throw e}
}
