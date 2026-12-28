/* Browser-only MCP host fixture; never uses a real identity/relay.
   Usage: node progress-view.cjs BUNDLED_HTML SCREENSHOT_DIR CHROME_BINARY */
const {chromium}=require('playwright-core');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const path=require('node:path');
const http=require('node:http');
const [htmlPath,out,executablePath]=process.argv.slice(2);
const addr='sample.relay.test', peer='other.relay.test', now=Math.floor(Date.now()/1000);
const fixture={page:'connection_progress',address:addr,pollSeconds:30,checkedAt:now,host:'reachable',state:'verified',
  pairs:[{peer,fingerprint:'a'.repeat(64),kind:'intent',state:'approved',expires:now+600}],
  roster:[{peer,fingerprint:'a'.repeat(64),connected:true,localPinVerified:true,pingAck:false,pongVerified:false,roundTrip:false,active:true}],
  lease:{kind:'permanent'}};
(async()=>{
  fs.mkdirSync(out,{recursive:true});
  const server=http.createServer((req,res)=>{res.setHeader('Content-Type','text/html');res.end(req.url==='/app.html'?fs.readFileSync(htmlPath):'<style>body{margin:0}</style><iframe id="app" sandbox="allow-scripts allow-same-origin" style="border:0;width:100%;height:950px"></iframe>')});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const url='http://127.0.0.1:'+server.address().port;
  const browser=await chromium.launch({executablePath,headless:true,args:['--no-sandbox']});
  try{
    for(const width of [360,768]){
      const page=await browser.newPage({viewport:{width,height:980}});
      const errors=[];page.on('pageerror',e=>errors.push(e.message));
      await page.goto(url);
      await page.evaluate(({url,initial})=>{
        let result=structuredClone(initial);let calls=[];window.calls=calls;
        const frame=document.getElementById('app');
        const notify=()=>frame.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',
          params:{content:[],structuredContent:result}},'*');
        window.fixture=(next)=>{result=structuredClone(next);notify()};
        window.addEventListener('message',e=>{
          if(e.source!==frame.contentWindow)return;
          const m=e.data;if(!m||m.jsonrpc!=='2.0')return;
          const answer=r=>frame.contentWindow.postMessage({jsonrpc:'2.0',id:m.id,result:r},'*');
          if(m.method==='ui/initialize'){
            answer({protocolVersion:m.params.protocolVersion,hostInfo:{name:'fixture',version:'1'},
              hostCapabilities:{serverTools:{}},hostContext:{theme:'light'}});
          }else if(m.method==='ui/notifications/initialized'){notify()}
          else if(m.method==='ui/notifications/size-changed'&&m.params.height){frame.style.height=Math.max(950,m.params.height)+'px'}
          else if(m.method==='tools/call'){
            calls.push(m.params);
            if(m.params.arguments.pollSeconds)result.pollSeconds=m.params.arguments.pollSeconds;
            if(m.params.arguments.operation==='send')Object.assign(result.roster[0],{pingAck:true});
            if(m.params.arguments.operation==='check')Object.assign(result.roster[0],{pongVerified:true,roundTrip:true});
            answer({content:[],structuredContent:result});
          }
        });
        frame.src=url+'/app.html';
      },{url,initial:fixture});
      const frame=page.frameLocator('#app');
      await frame.getByRole('heading',{name:'연결 진행 상태'}).waitFor({timeout:12000});
      assert.equal(await frame.getByText('왕복 미확인 · 연결 기록과 별도',{exact:true}).count(),1);
      assert.ok(await frame.locator('html').evaluate(el=>el.scrollWidth<=el.clientWidth));
      const paint=async name=>{await page.evaluate(()=>window.scrollTo(0,0));await frame.locator('body').evaluate(()=>{window.scrollTo(0,0);return new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))});await page.waitForTimeout(120);await page.screenshot({path:path.join(out,name),fullPage:true})};
      const renderMs=await frame.locator('html').evaluate(()=>Math.round(performance.now()));
      await paint(`J01-before-${width}.png`);
      await frame.getByRole('spinbutton',{name:'진행 상태 조회 주기 (초)'}).fill('45');
      await frame.getByRole('button',{name:'조회 주기 저장'}).click();
      assert.equal(await frame.getByRole('spinbutton').inputValue(),'45');
      await frame.getByRole('button',{name:'PING 보내기'}).click();
      await frame.getByText('PING 수신 ACK · 확인',{exact:true}).waitFor();
      await frame.getByRole('button',{name:'이 상대의 PONG 확인'}).click();
      await frame.getByText('암호화 왕복 성공',{exact:true}).waitFor();
      await paint(`J01-after-${width}.png`);
      await frame.getByRole('button',{name:'새로고침'}).click();
      await page.waitForFunction(()=>window.calls.length>=4);
      await frame.locator('main:not([aria-busy])').waitFor();
      await frame.getByText('암호화 왕복 성공',{exact:true}).waitFor();
      const calls=await page.evaluate(()=>window.calls.map(c=>[c.name,c.arguments]));
      assert.deepEqual(calls.slice(0,4),[['muninn_connection_progress',{pollSeconds:45}],
        ['muninn_connection_probe',{peer,operation:'send'}],['muninn_connection_probe',{peer,operation:'check'}],['muninn_connection_progress',{}]]);
      const unknown={...fixture,state:'unknown',host:'relay_unreachable',pairs:[],roster:[],
        lease:{kind:'session',expires:now+21600,limit:now+604800,last_renewal:now-400,
          last_attempt:now-10,renewal_failed:now-10}};
      await page.evaluate(x=>window.fixture(x),unknown);
      await frame.getByText('현재 상태 확인 불가',{exact:true}).waitFor();
      assert.equal(await frame.getByText('암호화 왕복 성공',{exact:true}).count(),0);
      await frame.getByText(/로컬 갱신 실패 기록/).waitFor();
      await paint(`J02-failure-${width}.png`);
      assert.deepEqual(errors,[]);
      console.log(JSON.stringify({width,passed:true,calls:calls.length,renderMs,htmlBytes:fs.statSync(htmlPath).size}));
      await page.close();
    }
  }finally{await browser.close();server.close()}
})().catch(e=>{console.error(e);process.exit(1)});
