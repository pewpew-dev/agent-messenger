/* Synthetic MCP host: actual bundled card and shared question engine, no relay.
   Usage: node interview-view.cjs BUNDLED_HTML SCREENSHOT_DIR CHROME_BINARY */
const {chromium}=require('playwright-core');
const fs=require('node:fs'),path=require('node:path'),http=require('node:http'),assert=require('node:assert/strict');
const [htmlPath,out,executablePath]=process.argv.slice(2);
(async()=>{
  const {connectionInterview}=await import('../../connection_interview.mjs');
  const result=args=>{
    const {preferences,scope,operation,...prefs}=args;
    let next;
    if(operation==='save'){
      assert.equal(scope.device,'test-agent');assert.equal(scope.peerFingerprint,'a'.repeat(64));
      assert.equal(connectionInterview(prefs).phase,'complete');
      next={page:'interview',phase:'saved',flow:prefs.flow,text:'이 연결의 선호를 비공개 로컬 메모리에 저장했습니다. 실제 권한이나 예약은 변경하지 않았습니다.'};
    }else next=connectionInterview(prefs);
    return {content:[],structuredContent:next,_meta:{interview:{...prefs,...(scope?{scope}:{})}}};
  };
  const server=http.createServer((req,res)=>{res.setHeader('Content-Type','text/html');res.end(req.url==='/app.html'?fs.readFileSync(htmlPath):'<style>body{margin:0}</style><iframe id="app" sandbox="allow-scripts allow-same-origin" style="border:0;width:100%;height:750px"></iframe>')});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const url='http://127.0.0.1:'+server.address().port;
  fs.mkdirSync(out,{recursive:true});
  const browser=await chromium.launch({executablePath,headless:true,args:['--no-sandbox']});
  try{
    for(const width of [360,768]){
      const page=await browser.newPage({viewport:{width,height:800}});
      const errors=[],calls=[];page.on('pageerror',e=>errors.push(e.message));
      await page.exposeFunction('interviewCall',params=>{
        assert.equal(params.name,'muninn_interview');calls.push(params.arguments);return result(params.arguments);
      });
      await page.goto(url);
      await page.evaluate(({url,initial})=>{
        const frame=document.getElementById('app');
        window.fixture=next=>frame.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:next},'*');
        window.addEventListener('message',async e=>{
          if(e.source!==frame.contentWindow)return;
          const m=e.data;if(!m||m.jsonrpc!=='2.0')return;
          const response=r=>frame.contentWindow.postMessage({jsonrpc:'2.0',id:m.id,result:r},'*');
          if(m.method==='ui/initialize')response({protocolVersion:m.params.protocolVersion,
            hostInfo:{name:'synthetic',version:'1'},hostCapabilities:{serverTools:{}},hostContext:{theme:'light'}});
          else if(m.method==='ui/notifications/initialized')frame.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:initial},'*');
          else if(m.method==='tools/call')response(await window.interviewCall(m.params));
        });
        frame.src=url+'/app.html';
      },{url,initial:result({preferences:true})});
      const frame=page.frameLocator('#app');
      const click=async label=>{await frame.getByRole('button',{name:label,exact:true}).click();await frame.locator('main:not([aria-busy])').waitFor()};
      const flows=[
        ['1. 기본 연결 (최초 등록)',['2. 업무·개발','2. 5분','1. 수락된 연락처의 새 메시지 목록만','1. 수신 확인 후 답변은 먼저 묻기','1. 읽기·요약만','1. 받은 소식 정리'],'받은 소식 정리'],
        ['2. 내 에이전트 추가',['4. 다른 에이전트 조율','1. 전문 분야 분담','0. 지금처럼 유지 / 건너뛰기','4. 수동','2. 작업 분담 정리'],'작업 분담 정리'],
        ['3. 다른 사용자 연결',['1. 친구·동기','2. 함께하는 일만 공유','1. 만남 후보 모아두기','2. 끄기'],'만남 후보 모아두기']
      ];
      await frame.getByText('어떤 연결을 준비할까요?',{exact:true}).waitFor();
      await page.screenshot({path:path.join(out,'type-'+width+'.png')});
      for(const [flow,answers,starter] of flows){
        await click(flow);
        for(const answer of answers){
          if(answer==='2. 함께하는 일만 공유')await page.screenshot({path:path.join(out,'sharing-'+width+'.png')});
          await click(answer);
          assert.ok(await frame.locator('html').evaluate(el=>el.scrollWidth<=el.clientWidth));
        }
        await frame.getByText('선택한 시작 작업: '+starter,{exact:true}).waitFor();
        await page.screenshot({path:path.join(out,'complete-'+starter.replaceAll(' ','-')+'-'+width+'.png')});
        await click('인터뷰 처음부터');
      }
      await click('0. 지금처럼 유지 / 종료');
      await frame.getByText('인터뷰를 건너뛰었습니다. 기존 설정은 변경하지 않습니다.',{exact:true}).waitFor();
      const scoped={flow:'external',answers:{relation:'friend',sharing:'joint',starter:'meet',checkin:'off'},scope:{device:'test-agent',deviceFingerprint:'c'.repeat(64),peerFingerprint:'a'.repeat(64)}};
      await page.evaluate(x=>window.fixture(x),result({preferences:true,...scoped}));
      await frame.getByRole('button',{name:'이 연결의 로컬 선호 저장',exact:true}).waitFor();
      await page.screenshot({path:path.join(out,'save-'+width+'.png')});
      await click('이 연결의 로컬 선호 저장');
      await frame.getByText(/이 연결의 선호를 비공개 로컬 메모리에 저장했습니다/).waitFor();
      assert.deepEqual(errors,[]);
      console.log(JSON.stringify({width,flowCount:flows.length,calls:calls.length,passed:true}));
      await page.close();
    }
  }finally{await browser.close();server.close()}
})().catch(e=>{console.error(e);process.exit(1)});
