import {build} from 'esbuild';
import {readFileSync,readdirSync} from 'node:fs';
import {resolve} from 'node:path';
const lock = JSON.parse(readFileSync('package-lock.json','utf8'));
let licenses = Object.keys(lock.packages).filter(s => s && !s.includes('esbuild')).sort().map(path => {
  const text = readFileSync(path+'/LICENSE'+(path.endsWith('/jose')?'.md':''),'utf8');
  return path+' '+lock.packages[path].version+'\n'+text;
}).join('\n');
if(!process.argv[2])throw Error('Specify a private output path');
const apps=process.argv[3]==='--apps';
const define={MUNINN_APPS:String(apps)};
let banner='// Muninn device client · Apache-2.0\n';
if(apps){
  const {document}=await import('../mcp_apps/console.mjs');
  define.MUNINN_APP_HTML=JSON.stringify(await document(resolve('..')));
  const {packages}=JSON.parse(readFileSync('../mcp_apps/package-lock.json','utf8'));
  for(const path of Object.keys(packages).sort()){
    const pkg=packages[path];
    if(!path || pkg.dev || pkg.optional || path==='node_modules/esbuild')continue;
    const dir='../mcp_apps/'+path;
    const file=readdirSync(dir).find(f=>/^licen[sc]e/i.test(f));
    if(!file)throw Error('Missing license: '+path);
    licenses+='\n'+path+' '+pkg.version+'\n'+readFileSync(dir+'/'+file,'utf8');
  }
  banner+="import {createRequire} from 'node:module';const require=createRequire(import.meta.url);";
}
const assets=Object.fromEntries(['/owner.html','/owner.js','/connect.css'].map(path=>
  [path,readFileSync('../web'+path,'utf8')]));
await build({entryPoints:['device.mjs'],outfile:process.argv[2],bundle:true,platform:'node',target:'node22',format:'esm',
  define:{...define,MUNINN_CONSOLE_ASSETS:JSON.stringify(assets)},
  minify:apps, banner:{js:banner},
  footer:{js:licenses.split(/[\r\n\u2028\u2029]/).map(l=>'// '+l).join('\n')}});
