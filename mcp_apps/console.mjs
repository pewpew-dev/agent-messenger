import {spawnSync} from 'node:child_process';
import {join, resolve} from 'node:path';
import {serveTools} from './tools.mjs';
import {readFileSync} from 'node:fs';
import {build} from 'esbuild';


const src = resolve(process.env.MUNINN_CLIENT_DIR || join(import.meta.dirname,'..'));


function run(worker, page, args) {
  const task = spawnSync(join(src,'.venv/bin/python'), ['-IB',worker], {
    input:JSON.stringify({page,...args}), encoding:'utf8', timeout:55000, maxBuffer:16*1024*1024,
    env:{...process.env,MUNINN_CLIENT_DIR:src}
  });
  if(task.status !== 0) return {isError:true,content:[{type:'text',text:
    '처리 결과를 확인하지 못했습니다. 기기 홈·클라이언트 버전과 릴레이 연결을 확인하고, 변경을 반복하기 전에 목록을 다시 조회하세요.'}]};
  return JSON.parse(task.stdout);
}

export async function document(src) {
  const read = name=>readFileSync(join(import.meta.dirname,name),'utf8');
  const js = await build({entryPoints:[join(import.meta.dirname,'view.mjs')],
    bundle:true,write:false,minify:true,format:'iife',platform:'browser'});
  const shared = readFileSync(join(src,'web/connect.css'),'utf8');
  return read('view.html').replace('/* styles */',()=>shared+'\n'+read('view.css'))
    .replace('/* app */',()=>js.outputFiles[0].text.replace(/<\/script/gi,'<\\/script'));
}

export async function serve(worker) {
  return serveTools((page,args)=>run(worker,page,args),()=>document(src));
}
