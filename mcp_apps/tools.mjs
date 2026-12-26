import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {registerAppTool, registerAppResource, RESOURCE_MIME_TYPE} from '@modelcontextprotocol/ext-apps/server';
import {z} from 'zod';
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
  invite: ['인자 없으면 조회, kind=invite(일반) 또는 session(임시)으로 한 번만 발급. 신청 승인은 별도.',
    {kind:z.enum(['invite','session']).optional()}],
  pending: ['인자 없으면 대기 조회 및 기존 승인 건의 암호화 왕복 진행. 승인 번호는 직전 목록의 address·ref에만 대응합니다. 상대에게 별도로 확인한 주소와 전체 공개 fingerprint가 있을 때만 approve로 제출하고, 새 목록의 같은 번호로 바꾸지 마세요.',
    {approve:z.strictObject({address,ref:hex,fingerprint:hex}).optional()}],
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
  for(const [page,[description,fields]] of Object.entries(tools)) {
    registerAppTool(server,'muninn_'+page,{
      description:description+' '+menu, inputSchema:z.strictObject(fields),
      _meta:{ui:{resourceUri:uri, visibility:page==='mail'?['app']:['model','app']}}
    }, args=>run(page,args));
  }
  await server.connect(new StdioServerTransport());
}