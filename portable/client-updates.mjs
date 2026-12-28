// Metadata-only, no code execution, downloads, or automatic installation.
import {isDeepStrictEqual as equal} from 'node:util';
const versionPattern=/^(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})$/;
const assert=x=>{if(!x)throw Error('invalid update metadata')};
function parts(v){assert(typeof v==='string'&&versionPattern.test(v));return v.split('.').map(Number)}
function compare(a,b){a=parts(a);b=parts(b);return a[0]-b[0]||a[1]-b[1]||a[2]-b[2]}
const keys=(obj,expected)=>obj&&typeof obj==='object'&&Object.keys(obj).sort().join()===expected;
export function validate(n){
  assert(keys(n,'artifacts,minimum,summary,urgency,version')&&compare(n.minimum,n.version)<=0);
  assert(['security','bug','feature'].includes(n.urgency)&&typeof n.summary==='string'&&
    Buffer.byteLength(n.summary)>0&&Buffer.byteLength(n.summary)<=1200&&!/[\p{C}\p{Zl}\p{Zp}]/u.test(n.summary.replaceAll('\n','')));
  assert(keys(n.artifacts,'node,node_mcp,python')&&Object.values(n.artifacts).every(h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h)));
  return n;
}
export function observe(state,notice,installed,now){
  if(notice===null)return {state:'none'};
  validate(notice);
  if(state.latest){
    assert(compare(notice.version,state.latest.version)>=0);
    if(notice.version===state.latest.version)assert(equal(notice,state.latest));
  }
  if(!equal(state.latest,notice))Object.assign(state,{latest:notice,decision:null,until:0});
  if(compare(notice.version,installed)<=0)return {state:'current'};
  if(state.decision==='seen')return {state:'seen',version:notice.version};
  if(state.decision==='later'&&now<state.until)return {state:'deferred',version:notice.version,until:state.until};
  return {state:'available',installed,notice,belowMinimum:compare(installed,notice.minimum)<0,
    recommendation:notice.urgency==='security'?'strongly-recommend':'review',automaticInstall:false};
}
export function preference(state,args,now){
  if(args.length===1&&['on','off'].includes(args[0])){
    state.off=args[0]==='off';return {state:state.off?'off':'enabled'};
  }
  assert(args.length===2&&['seen','later'].includes(args[0])&&!state.off&&state.latest?.version===args[1]);
  state.decision=args[0];state.until=args[0]==='later'?now+86400:0;
  return {state:state.decision,version:args[1],until:state.until};
}
