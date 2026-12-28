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
    'muninn_connection_probe','muninn_connection_progress','muninn_connections','muninn_interview','muninn_invite','muninn_mail','muninn_owner_intent','muninn_owner_intent_claim','muninn_owner_pending','muninn_pending','muninn_reply_policy'
  ]);
  for(const tool of tools){
    if(tool.name==='muninn_interview')continue;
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
  const next=await client.callTool({name:'muninn_interview',arguments:{existing:true,username:'example-user',name:'sample-agent',persistent:true,invited:false}});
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
