// Shared, local-only questionnaire. Never imports the relay/client or writes
// credentials. The caller retains answers only in its own local policy/memory.
import data from './connection_interview.json' with {type:'json'};
const flows = Object.keys(data.flows);
const plain = x => x && typeof x === 'object' && !Array.isArray(x);
export function connectionInterview(input={}) {
  if(!plain(input)||Object.keys(input).some(k=>!['flow','answers'].includes(k)))throw Error('invalid interview input');
  const {flow,answers={}}=input;
  if(!plain(answers))throw Error('invalid interview answers');
  const base={page:'interview',boundary:data.boundary};
  const question=(key,text,opts)=>({...base,phase:'question',key,text,options:opts.map((o,i)=>({...o,number:o.id==='keep'?0:i+1})),default:'keep'});
  if(flow===undefined){
    if(Object.keys(answers).length)throw Error('choose connection kind first');
    return question('flow','어떤 연결을 준비할까요?',[
      {id:'first',label:'기본 연결 (최초 등록)'},{id:'add',label:'내 에이전트 추가'},{id:'external',label:'다른 사용자 연결'},{id:'keep',label:'지금처럼 유지 / 종료'}]);
  }
  if(flow==='keep'&&!Object.keys(answers).length)return {...base,phase:'cancelled',text:'인터뷰를 건너뛰었습니다. 기존 설정은 변경하지 않습니다.'};
  if(!flows.includes(flow))throw Error('invalid connection kind');
  const questions=data.flows[flow].map(q=>({...q,options:q.options??q.byRelation[answers.relation??'keep']}));
  for(const [key,value] of Object.entries(answers)){
    if(typeof value!=='string'||!questions.find(q=>q.key===key)?.options?.some(o=>o.id===value))throw Error('invalid choice');
  }
  for(const q of questions){
    if(!Object.hasOwn(answers,q.key))return {...question(q.key,q.text,q.options),flow};
  }
  // Only a selected starter may be considered for the next message. Never
  // include relationship, permissions, sharing or scheduling in that message.
  const starter=questions.find(q=>q.key==='starter').options.find(o=>o.id===answers.starter);
  return {...base,phase:'complete',flow,text:'인터뷰 완료. 이 선택은 현재 연결의 로컬 선호로만 유지하세요.',
    localPreferences:{...answers},starter:starter.id==='keep'?null:starter.label};
}
export function knownPreferences(flow,answers){
  return data.flows[flow].filter(q=>q.key!=='starter'&&Object.hasOwn(answers,q.key)).map(q=>({
    field:q.text,label:q.options.find(o=>o.id===answers[q.key])?.label??'지금처럼 유지'}));
}
export function numberedInterview(result){
  return [result.text,...(result.known??[]).map(k=>k.field+' '+k.label),...(result.options??[]).map(o=>o.number+'. '+o.label),...(result.phase==='complete'?['선택한 시작 작업: '+(result.starter??'없음')]:[]),(result.boundary??'로컬 선호 전용. 상대에게 전달하지 않습니다.')].join('\n');
}
