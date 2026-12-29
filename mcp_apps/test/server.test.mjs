import assert from 'node:assert/strict';
import {mkdtempSync, readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {after, before, test} from 'node:test';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {RESOURCE_MIME_TYPE} from '@modelcontextprotocol/ext-apps/server';

const home = mkdtempSync(join(tmpdir(), 'muninn-test-'));
const client = new Client({name:'muninn-test', version:'1'});
const transport = new StdioClientTransport({
  command:'npm', args:['--silent','start'], cwd:resolve(import.meta.dirname,'..'),
  env:{HOME:home, MUNINN_ORIGIN:'https://relay.test:18443', npm_config_offline:'true'}
});
const errors = [];
client.onerror = error => errors.push(error.message);
const uri = 'ui://muninn/console.html';
before(async ()=>client.connect(transport), {timeout:15000});
after(async ()=>{
  await client.close();
  assert.deepEqual(errors, []);
  assert.ok(!readdirSync(home).includes('.muninn-portable'));
});

test('standalone stdio initializes and advertises the console; mail stays app-only', async ()=>{
  assert.equal(client.getServerVersion().name, 'muninn');
  assert.equal(client.getServerVersion().version, '0.2.13');
  const {tools} = await client.listTools();
  assert.deepEqual(tools.map(t=>t.name).sort(), [
    'muninn_connection_probe','muninn_connection_progress','muninn_connections','muninn_device_unregister','muninn_host_probe','muninn_inbox_check','muninn_interview','muninn_invite','muninn_mail','muninn_owner_intent','muninn_owner_intent_claim','muninn_owner_pending','muninn_pending','muninn_reply_policy','muninn_task_result','muninn_update_notices'
  ]);
  for(const tool of tools){
    if(['muninn_inbox_check','muninn_host_probe','muninn_task_result','muninn_update_notices'].includes(tool.name))continue;
    assert.equal(tool._meta.ui.resourceUri, uri);
    assert.deepEqual(tool._meta.ui.visibility, ['muninn_mail','muninn_owner_intent_claim'].includes(tool.name)?['app']:['model','app']);
  }
});

test('the advertised resource contains the bundled UI, with network access disabled', async ()=>{
  const {resources} = await client.listResources();
  assert.deepEqual(resources.map(r=>r.uri).sort(), ['muninn://guide/onboarding',uri].sort());
  const guide=await client.readResource({uri:'muninn://guide/onboarding'});
  assert.match(guide.contents[0].text,/owner_pending/);
  const {contents:[page]} = await client.readResource({uri});
  assert.equal(page.mimeType, RESOURCE_MIME_TYPE);
  assert.deepEqual(page._meta.ui.csp.connectDomains, []);
  assert.match(page.text, /id="refresh"/);
  assert.match(page.text, /muninn_/);
  assert.doesNotMatch(page.text, /\/\* (app|styles) \*\//);
});

test('unconfigured console refuses device calls without enrollment or path disclosure', async ()=>{
  const result = await client.callTool({name:'muninn_connections', arguments:{}});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /MUNINN_NAME/);
  assert.ok(!JSON.stringify(result).includes(home));
  assert.equal(result.structuredContent, undefined);
});

test('owner pending cannot access an unconfigured device and poll bounds are validated',async()=>{
  const bad=await client.callTool({name:'muninn_owner_pending',arguments:{pollSeconds:1}});
  assert.equal(bad.isError,true);
  const result=await client.callTool({name:'muninn_owner_pending',arguments:{}});
  assert.equal(result.isError,true);
  assert.match(result.content[0].text,/MUNINN_NAME/);
  assert.ok(!JSON.stringify(result).includes(home));
});

test('read-only interview offers next question without device access',async()=>{
  const first=await client.callTool({name:'muninn_interview',arguments:{}});
  assert.match(first.content[0].text,/기존 무닌 사용자명/);
  const next=await client.callTool({name:'muninn_interview',arguments:{existing:true,username:'example-user',name:'sample-agent',persistent:true,invited:false,environment:{storage:'persistent',restart:'retained',scheduler:'native',runtime:'always-on',registration:'none',keys:'absent'}}});
  assert.match(next.content[0].text,/owner_pending/);
});

test('intent operations require an enrolled device; claim tool is app-only',async()=>{
  const result=await client.callTool({name:'muninn_owner_intent',arguments:{}});
  assert.equal(result.isError,true);
  assert.match(result.content[0].text,/MUNINN_NAME/);
  assert.ok(!JSON.stringify(result).includes(home));
});

test('intent token stays in local app metadata, never numbered/model result',async()=>{
  const {formatResult}=await import('../portable.mjs');
  const {randomBytes}=await import('node:crypto');
  const token=randomBytes(32).toString('hex');
  const result=formatResult('owner_intent',{page:'owner_intent',address:'sample.relay.test',intents:[],invitation:{token}});
  assert.equal(result._meta.ownerIntent.invitation.token,token);
  assert.ok(!JSON.stringify(result.structuredContent).includes(token));
  assert.ok(!JSON.stringify(result.content).includes(token));
});

test('progress and probe remain local; invalid poll range or absent device cannot enroll',async()=>{
  const malformed=await client.callTool({name:'muninn_connection_progress',arguments:{pollSeconds:1}});
  assert.equal(malformed.isError,true);
  const absent=await client.callTool({name:'muninn_connection_progress',arguments:{}});
  assert.equal(absent.isError,true);
  assert.match(absent.content[0].text,/MUNINN_NAME/);
  assert.ok(!JSON.stringify(absent).includes(home));
  const probe=await client.callTool({name:'muninn_connection_probe',arguments:{peer:'sample.relay.test',operation:'send'}});
  assert.equal(probe.isError,true);
});

const hostEvidence={storage:'persistent',restart:'retained',scheduler:'native',runtime:'always-on',registration:'none',keys:'absent'};
test('host environment classification is conservative; setup one question at a time',async()=>{
  const call=arguments_=>client.callTool({name:'muninn_interview',arguments:arguments_});
  const base={existing:false,username:'example-user',name:'sample-agent'};
  assert.equal((await call(base)).structuredContent.phase,'host-inspection');
  assert.equal((await call({...base,environment:{...hostEvidence,restart:'unknown'}})).structuredContent.phase,'persistence-unknown');
  assert.equal((await call({...base,environment:hostEvidence})).structuredContent.phase,'confirm-environment');
  const sandbox={...hostEvidence,runtime:'sandbox'};
  assert.equal((await call({...base,environment:sandbox,persistent:true})).structuredContent.phase,'environment-mismatch');
  assert.equal((await call({...base,environment:sandbox,persistent:false,invited:true})).structuredContent.phase,'temporary');
  assert.equal((await call({...base,environment:{...hostEvidence,keys:'present'}})).structuredContent.phase,'verify-existing');
  assert.equal((await call({intent:'address-check'})).structuredContent.phase,'address-check');
  assert.equal((await call({intent:'invite-create'})).structuredContent.phase,'invite-create');
  assert.equal((await call({intent:'received-invite',invited:true})).structuredContent.phase,'invite-type');
  const setup={setupOnly:true,connectionVerified:true,environment:{...hostEvidence,registration:'verified',keys:'present'}};
  assert.equal((await call({setupOnly:true})).structuredContent.phase,'verify-existing');
  assert.equal((await call(setup)).structuredContent.phase,'poll-choice');
  for(const pollMinutes of [0,1,5,15]){
    assert.equal((await call({...setup,pollMinutes})).structuredContent.phase,'connector-choice');
    const result=await call({...setup,pollMinutes,connector:'local-stdio'});
    assert.equal(result.structuredContent.phase,'host-setup');
    assert.match(result.content[0].text,/muninn_inbox_check/);
    assert.match(result.content[0].text,/실제 다음 실행 시각|수동 선택/);
  }
  assert.equal((await call({...setup,pollMinutes:2})).isError,true);
  assert.match((await call({...setup,pollMinutes:5,environment:{...setup.environment,scheduler:'none'},connector:'remote-setup'})).content[0].text,/수동.*공개 Streamable HTTP/);
  const noDevice=await client.callTool({name:'muninn_inbox_check',arguments:{}});
  assert.equal(noDevice.isError,true);
  assert.ok(!JSON.stringify(noDevice).includes(home));
});

test('host probe does not create a device, disclose home, or claim persistence',async()=>{
  const r=await client.callTool({name:'muninn_host_probe',arguments:{}});
  assert.equal(r.structuredContent.restart,'unknown');
  assert.equal(r.structuredContent.keys,'absent');
  assert.notEqual(r.structuredContent.storage,'persistent');
  assert.ok(!JSON.stringify(r).includes(home));
});

test('local preference interview: three flows, known choices, skip and isolation',async()=>{
  const scenarios=[
    ['first',{role:'work',poll:'5',receive:'metadata',reply:'confirm',work:'read',starter:'inbox'},'받은 소식 정리'],
    ['add',{role:'coordination',division:'specialist',work:'keep',poll:'manual',starter:'split'},'작업 분담 정리'],
    ['external',{relation:'friend',sharing:'joint',starter:'meet',checkin:'off'},'만남 후보 모아두기']
  ];
  const interview=args=>client.callTool({name:'muninn_interview',arguments:{preferences:true,...args}});
  const choice=await interview({});
  assert.equal(choice.structuredContent.key,'flow');
  assert.equal(choice._meta.interview.answers.constructor,Object);
  for(const [flow,expected,starter] of scenarios){
    const answers={};let step;
    for(const key of Object.keys(expected)){
      step=await interview({flow,answers});
      assert.equal(step.structuredContent.phase,'question');
      assert.equal(step.structuredContent.key,key);
      assert.equal(step.structuredContent.options.filter(o=>o.number===0).length,1);
      assert.match(step.content[0].text,/0\./);
      assert.ok(!JSON.stringify(step).includes(home));
      answers[key]=expected[key];
    }
    step=await interview({flow,answers});
    assert.equal(step.structuredContent.phase,'complete');
    assert.deepEqual(step.structuredContent.localPreferences,expected);
    assert.equal(step.structuredContent.starter,starter);
    assert.match(step.content[0].text,/자격증명·결제·삭제·외부 공개/);
  }
  const known=await interview({flow:'external',answers:{relation:'colleague',sharing:'keep'}});
  assert.equal(known.structuredContent.key,'starter');
  assert.ok(known.structuredContent.options.some(o=>o.id==='split'));
  assert.equal((await interview({flow:'external',answers:{relation:'colleague',starter:'watch'}})).isError,true);
  assert.equal((await interview({flow:'first',answers:{work:'admin'}})).isError,true);
  const skipped=await interview({flow:'external',answers:{relation:'keep',sharing:'keep',starter:'keep',checkin:'keep'}});
  assert.equal(skipped.structuredContent.starter,null);
  assert.equal((await interview({flow:'keep'})).structuredContent.phase,'cancelled');
  assert.ok(!readdirSync(home).includes('.muninn-portable'));
});

test('explicit scoped local memory only: load/save, skip, key rotation and private mode',async()=>{
  const {statSync,unlinkSync,symlinkSync,writeFileSync,readFileSync}=await import('node:fs');
  const call=args=>client.callTool({name:'muninn_interview',arguments:{preferences:true,flow:'external',...args}});
  const scope={device:'example-agent',deviceFingerprint:'c'.repeat(64),peerFingerprint:'a'.repeat(64)};
  assert.equal((await call({operation:'load',scope})).structuredContent.phase,'loaded');
  assert.ok(!readdirSync(home).includes('.muninn-interview'));
  const answers={relation:'friend',sharing:'joint',starter:'meet',checkin:'off'};
  assert.equal((await call({operation:'save',scope,answers:{relation:'friend'}})).isError,true);
  assert.equal((await call({operation:'save',scope:{device:'example-agent'},answers})).isError,true);
  const saved=await call({operation:'save',scope,answers});
  assert.equal(saved.structuredContent.phase,'saved');
  const {starter,...stored}=answers;
  assert.deepEqual(saved.structuredContent.localPreferences,stored);
  const root=join(home,'.muninn-interview');
  assert.equal(statSync(root).mode&0o777,0o700);
  for(const f of readdirSync(root))assert.equal(statSync(join(root,f)).mode&0o777,0o600);
  const changed=await call({operation:'save',scope,answers:{relation:'keep',sharing:'keep',starter:'keep',checkin:'keep'}});
  assert.deepEqual(changed.structuredContent.localPreferences,stored);
  assert.deepEqual((await call({operation:'load',scope})).structuredContent.localPreferences,stored);
  assert.deepEqual((await call({operation:'load',scope:{...scope,peerFingerprint:'b'.repeat(64)}})).structuredContent.localPreferences,{});
  assert.deepEqual((await call({operation:'load',scope:{...scope,device:'another-agent'}})).structuredContent.localPreferences,{});
  assert.deepEqual((await call({operation:'load',scope:{...scope,deviceFingerprint:'d'.repeat(64)}})).structuredContent.localPreferences,{});
  const file=join(root,readdirSync(root)[0]), unrelated=join(home,'synthetic-unrelated');
  unlinkSync(file);writeFileSync(unrelated,'preserve');symlinkSync(unrelated,file);
  assert.equal((await call({operation:'save',scope,answers})).isError,true);
  assert.equal(readFileSync(unrelated,'utf8'),'preserve');
  assert.ok(!readdirSync(home).includes('.muninn-portable'));
});

test('update notice tool is local-only and display is explicit',async()=>{
  const absent=await client.callTool({name:'muninn_update_notices',arguments:{mode:'check'}});
  assert.equal(absent.isError,true);
  assert.match(absent.content[0].text,/MUNINN_NAME/);
  const {formatResult}=await import('../portable.mjs');
  const receipt=formatResult('update_notices',{page:'update_notices',state:'available',source:'self-hosted',origin:'https://relay.test',installed:'0.2.13',belowMinimum:true,notice:{version:'0.3.0',minimum:'0.2.14',urgency:'security',summary:'Test metadata',artifacts:{node:'a'.repeat(64),node_mcp:'b'.repeat(64),python:'c'.repeat(64)}}});
  assert.match(receipt.content[0].text,/self-hosted/);
  assert.match(receipt.content[0].text,/자동 설치 금지/);
  assert.match(receipt.content[0].text,/최소 지원 버전 미달/);
  assert.match(receipt.content[0].text,/a{64}/);
});


test('task-result MCP has no recipient or scope override and requires original MID and KEY',async()=>{
  const {tools}=await client.listTools();
  const tool=tools.find(t=>t.name==='muninn_task_result');
  assert.deepEqual(Object.keys(tool.inputSchema.properties).sort(),['file','key','mid','text']);
  const args={mid:'a'.repeat(32),key:'b'.repeat(32),text:'synthetic result'};
  for(const bad of [{...args,recipient:'other.example'},{...args,scope:'all'},{...args,key:'bad'}]){
    const r=await client.callTool({name:tool.name,arguments:bad});
    assert.equal(r.isError,true);
  }
  assert.equal((await client.callTool({name:tool.name,arguments:args})).isError,true);
});
