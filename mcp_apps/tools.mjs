import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {registerAppTool, registerAppResource, RESOURCE_MIME_TYPE} from '@modelcontextprotocol/ext-apps/server';
import {z} from 'zod';
import {nextInterview} from './interview.mjs';
import {connectionInterview, numberedInterview} from '../connection_interview.mjs';
import {interviewMemory} from '../interview_memory.mjs';
import {probeHost} from './host-probe.mjs';
import pkg from './package.json' with {type:'json'};

const uri = 'ui://muninn/console.html';
const menu = '번호로 답하면 직전 목록의 해당 동작을 실행하세요. 기본 메뉴: 1 → muninn_invite(kind=invite), 2 → muninn_pending(), 3 → muninn_reply_policy(). 명시적인 선택 없이 발급·승인·설정하지 마세요.';
const address = z.string().min(1).max(254);
const hex = z.string().regex(/^[a-f0-9]{64}$/);
const mid = z.string().regex(/^[a-f0-9]{32}$/);
const tools = {
  mail: ['로컬 앱의 편지함. 파일 경로 대신 사용자가 선택한 바이트만 처리합니다.',{
    scope:address.optional(),open:mid.optional(),
    post:z.strictObject({key:mid,text:z.string().min(1).max(8192),parent:mid.optional(),
      file:z.strictObject({name:z.string().max(94),data:z.string().max(5592408)}).optional()}).optional()
  }],
  connections: ['본인 메시·외부 연락처·한도 조회.', {}],
  connection_progress: ['서명된 연결 진행·양쪽 연결 명부·암호화 왕복 ACK·세션 상태 조회. UI 조회만으로 전송·등록·승인·세션 갱신하지 않습니다.', {pollSeconds:z.number().int().min(15).max(300).optional()}],
  connection_probe: ['수락된 상대의 명시적 왕복 테스트. send 또는 check(해당 테스트와 연결된 정확한 암호화 PONG만 검증 및 ACK); 연결·권한 승인이 아닙니다. 사용자 선택 후 수행.', {peer:address,operation:z.enum(['send','check'])}],
  invite: ['인자 없으면 조회, kind=invite(일반) 또는 session(임시)으로 한 번만 발급. 신청 승인은 별도.',
    {kind:z.enum(['invite','session']).optional()}],
  pending: ['인자 없으면 대기 조회 및 기존 승인 건의 암호화 왕복 진행. 승인 번호는 직전 목록의 address·ref에만 대응합니다. 상대에게 별도로 확인한 주소와 전체 공개 fingerprint가 있을 때만 approve로 제출하고, 새 목록의 같은 번호로 바꾸지 마세요.',
    {approve:z.strictObject({address,ref:hex,fingerprint:hex}).optional()}],
  owner_intent: ['기존 영구 기기의 본인 전용 초대 생성·목록·취소. 사용자 명시 선택 후 create 또는 cancel 중 하나만 제출. 토큰은 로컬 앱에서만 표시하며, 신규 기기에는 신뢰된 비공개 경로로 전달합니다.',
    {create:z.strictObject({username:z.string().regex(/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/),agent:z.string().regex(/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/)}).optional(),cancel:hex.optional()}],
  owner_intent_claim: ['로컬 앱에서만 1회용 초대를 신청합니다. 실제 anchor 주소와 전체 공개 지문을 독립적으로 확인한 뒤 입력. 연결 승인이나 자동 가입은 하지 않습니다.',
    {anchor:address,pin:hex,token:hex}],
  owner_pending: ['기존 영구 기기의 서명된 본인 기기 추가 요청 조회. 번호·ID는 직전 항목에만 대응합니다. 승인 시 별도 신뢰 경로로 대조한 전체 지문을 입력하고 사용자 명시 승인 후 decision을 제출하세요. pollSeconds는 로컬 UI 조회 주기(15~300초); 호스트가 꺼져 있으면 조회하지 못합니다.',
    {decision:z.strictObject({id:hex,address,fingerprint:hex,action:z.enum(['approve','reject'])}).optional(),
      pollSeconds:z.number().int().min(15).max(300).optional(),notify:z.boolean().optional()}],
  device_unregister: ['등록 해제는 복구 불가. 인자 없이 본인 기기 명부, target와 pin으로 정확한 주소·공개 지문 확인과 5분 preview만 실행. 사용자가 그 주소·지문을 명시 확인한 뒤 intent와 confirm=UNREGISTER를 제출하세요. purgeLocal은 자신의 해제가 검증된 후에만 선택합니다.',
    {target:address.optional(),pin:hex.optional(),intent:mid.optional(),confirm:z.literal('UNREGISTER').optional(),purgeLocal:z.boolean().optional()}],
  reply_policy: ['scope는 all(기본) 또는 연락처 전체 주소. mode 생략 시 조회. 응답 메뉴 번호 1=auto, 2=confirm, 3=off, 4=inherit(연락처만). 메시지 수신 및 작업 위임은 바꾸지 않습니다.',
    {scope:address.optional(),mode:z.enum(['auto','confirm','off','inherit']).optional()}]
};

export async function serveTools(run, document) {
  const server = new McpServer({name:'muninn',version:pkg.version});
  const ui = {csp:{resourceDomains:[],connectDomains:[]}};
  let html;
  registerAppResource(server,'무닌 연결 콘솔',uri,{mimeType:RESOURCE_MIME_TYPE,_meta:{ui}},async ()=>({
    contents:[{uri,mimeType:RESOURCE_MIME_TYPE,text:html ??= await document(),_meta:{ui}}]
  }));
  const guideUri='muninn://guide/onboarding';
  const guide='무닌 연결 안내 (정보 전용)\n' +
    '공식 스킬: https://muninn.pew-pew.xyz/SKILL.md\n가이드: https://muninn.pew-pew.xyz/guide\nCLI: https://muninn.pew-pew.xyz/connect\n' +
    '인터뷰: 기존 사용자명이 있나요? 새 기기 이름은 무엇인가요? 호스트의 실제 지속성·기존 등록·스케줄러를 점검하고 영구/임시를 확인하세요. 기존 초대가 있나요? 연결 상대는 누구인가요? ' +
    '영구 신규는 issue 후 서명된 명부 조회. 기존 사용자명 추가는 기존 기기의 owner_intent 전용 초대 발급, 신규 기기 신청 후 owner_pending 조회와 명시 승인. 독립적으로 확인한 주소와 전체 공개 지문을 대조하세요. ' +
    '임시 환경은 유효한 세션 초대로 join-session. MCP 원격 setup은 정보 제공만 하며 로컬 키로만 등록·서명합니다. 연결 후 muninn_connection_progress로 서명 명부 확인 및 명시적 PING/PONG과 실제 ACK 확인. 연결 후 1/5/15분 또는 수동 체크와 로컬 MCP/CLI 설정을 한 항목씩 선택하고 호스트의 기존 예약을 재사용, 실제 첫 조회를 검증합니다. 수신 조회·세션 갱신·응답·작업 권한은 별도입니다. 유형별 로컬 질문은 muninn_interview(preferences=true)로 진행하세요.';
  server.registerResource('무닌 온보딩 안내',guideUri,{mimeType:'text/plain'},async()=>({contents:[{uri:guideUri,mimeType:'text/plain',text:guide}]}));
  server.registerTool('muninn_host_probe',{description:'로컬 실행 호스트 메타데이터 점검. 키/파일 내용·경로는 출력하지 않으며 지속성·스케줄러는 호스트 증거를 별도 확인해야 합니다.',inputSchema:z.strictObject({})},async()=>{const facts=probeHost();return {structuredContent:facts,content:[{type:'text',text:facts.notes}]}});
  registerAppTool(server,'muninn_interview',{description:'로컬 정보 전용 연결 인터뷰. preferences=true로 유형별 질문을 한 번에 하나씩 받습니다. 답변은 로컬 정책/메모리에만 유지합니다. 입력만으로 이름 예약·등록·승인·연락·권한 부여는 하지 않습니다.',
    _meta:{ui:{resourceUri:uri,visibility:['model','app']}},
    inputSchema:z.strictObject({existing:z.boolean().optional(),username:z.string().regex(/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/).optional(),
      name:z.string().regex(/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/).optional(),persistent:z.boolean().optional(),invited:z.boolean().optional(),
      environment:z.strictObject({storage:z.enum(['persistent','temporary','unknown']),restart:z.enum(['retained','not-retained','unknown']),
        scheduler:z.enum(['native','cron','hook','none','unknown']),runtime:z.enum(['always-on','managed-session','sandbox','unknown']),
        registration:z.enum(['verified','none','unknown']),keys:z.enum(['present','absent','unknown'])}).optional(),
      intent:z.enum(['first','add','received-invite','invite-create','address-check','host-setup']).optional(),
      setupOnly:z.boolean().optional(),connectionVerified:z.boolean().optional(),pollMinutes:z.union([z.literal(0),z.literal(1),z.literal(5),z.literal(15)]).optional(),
      connector:z.enum(['local-stdio','remote-setup','cli','skip']).optional(),
      preferences:z.boolean().optional(),flow:z.enum(['first','add','external','keep']).optional(),
      answers:z.record(z.string().max(20),z.string().max(25)).optional(),
      operation:z.enum(['load','save']).optional(),scope:z.strictObject({device:z.string().regex(/^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/),deviceFingerprint:hex,peerFingerprint:hex.optional()}).optional()})},
    async args=>{
      if(args.preferences===true){
        try{
          const prefs={...(args.flow!==undefined?{flow:args.flow}:{}),...(args.scope?{scope:args.scope}:{}),answers:args.answers??{}};
          const next=args.operation?interviewMemory({flow:args.flow,scope:args.scope,operation:args.operation,...(args.answers!==undefined?{answers:args.answers}:{})}):
            connectionInterview({...(args.flow!==undefined?{flow:args.flow}:{}),answers:prefs.answers});
          // Echo the session inputs only to the local app. Numbered fallback
          // is sufficient when no app is available; caller retains answers.
          return {structuredContent:next,_meta:{interview:prefs},
            content:[{type:'text',text:numberedInterview(next)}]};
        }catch{return {isError:true,content:[{type:'text',text:'선택 또는 로컬 저장 범위를 확인하세요. 직전 질문의 번호와 검증된 기기/상대 지문만 사용합니다.'}]}}
      }
      const next=nextInterview(args);
      return {structuredContent:next,content:[{type:'text',text:next.text+'\n안내: '+guideUri+' · https://muninn.pew-pew.xyz/SKILL.md'}]};
    });
  // A host may schedule this metadata-only local stdio call; it never registers
  // a scheduler, approves, sends or executes a received instruction.
  server.registerTool('muninn_inbox_check',{description:'수락된 로컬 기기의 수신 ID 조회. 본문·파일·자동 답장·작업 실행 없음. 호스트 예약은 별도.',inputSchema:z.strictObject({})},()=>run('inbox_check',{}));
  server.registerTool('muninn_task_result',{description:'승인된 작업의 결과를 원문 MID의 검증된 최초 발신자에게만 답장합니다. 상대 주소·임의 scope 없음. 작업 권한 부여나 자동 전송 아님. 각 논리 결과에 고유 KEY를 쓰고 재시도는 같은 KEY와 내용으로만 수행.',inputSchema:z.strictObject({mid,key:mid,text:z.string().min(1).max(8192),file:z.strictObject({name:z.string().max(94),data:z.string().max(5592408)}).optional()})},args=>run('task_result',args));
  server.registerTool('muninn_update_notices',{description:'서명 검증된 클라이언트 릴리스 확인. 자동 설치 없음. 사용자에게 표시한 뒤 seen, 미루면 later, 명시 선택 시 on/off. 버전을 정확히 지정.',inputSchema:z.strictObject({mode:z.enum(['check','on','off','seen','later']).default('check'),version:z.string().regex(/^\d+\.\d+\.\d+$/).optional()})},({mode,version})=>run('update_notices',{args:mode==='check'?[]:[mode,...(version?[version]:[])]}));
  for(const [page,[description,fields]] of Object.entries(tools)) {
    registerAppTool(server,'muninn_'+page,{
      description:description+' '+menu, inputSchema:z.strictObject(fields),
      _meta:{ui:{resourceUri:uri, visibility:['mail','owner_intent_claim'].includes(page)?['app']:['model','app']}}
    }, args=>run(page,args));
  }
  await server.connect(new StdioServerTransport());
}