// Information-only onboarding. The calling agent must gather and verify
// host evidence using its own trusted scheduler/filesystem/connection tools.
// An input field is never proof that a device, scheduler or connector works.
export function classifyEnvironment(e){
  if(!e)return 'unknown';
  if(e.runtime==='managed-session'||e.runtime==='sandbox'||e.storage==='temporary'||e.restart==='not-retained')return 'temporary';
  if(e.storage==='persistent'&&e.restart==='retained'&&e.runtime==='always-on')return 'permanent';
  return 'unknown';
}
const options='새 메시지를 몇 분 간격으로 확인할까요? (1분 / 5분 권장 / 15분 / 수동)';
const inspect='호스트의 비공개 HOME/디스크 지속성, 재시작 후 유지 증거, 스케줄러, 실행 환경 종류와 기존 등록·키 존재 여부를 먼저 직접 확인하세요. 파일이 있다는 사실만으로 영구 기기라고 단정하지 마세요.';
const setup='실제 등록된 동일 기기의 서명 주소·지문과 연결 또는 등록만 완료한 상태를 먼저 확인하세요. 새 등록과 PING을 반복하지 않습니다.';
const plan=(phase,text)=>({phase,text});
export function nextInterview(a){
  const e=a.environment;
  if(a.setupOnly||a.intent==='host-setup'||a.connectionVerified){
    if(!a.connectionVerified||e?.registration!=='verified')return plan('verify-existing',setup);
    if(a.pollMinutes===undefined)return plan('poll-choice',options);
    if(a.connector===undefined)return plan('connector-choice','이 호스트에 로컬 stdio MCP를 연결할까요? (로컬 MCP / 공개 설정 전용 / CLI만 / 건너뛰기)');
    const schedule=a.pollMinutes===0
      ? '수동 선택: 이 기기의 기존 무닌 수신 예약만 일시 중지/해제하고 수동 inbox-check를 1회 실행하세요.'
      : e.scheduler==='none'||e.scheduler==='unknown'
        ? '이 호스트에서 실제 예약 수단을 확인할 수 없습니다. 수동 inbox-check로 대체하고 자동 확인 불가를 알리세요.'
        : a.pollMinutes+'분마다 이 기기의 고정 ID 수신 작업 하나를 호스트 예약 기능으로 추가하거나 간격만 갱신하세요. 저장 확인 후 즉시 inbox-check 1회 실행 및 정상 결과를 대조하고 실제 다음 실행 시각을 확인하세요.';
    let connector;
    if(a.connector==='local-stdio')connector='같은 비공개 HOME과 검증된 로컬 MCP 파일/이름으로 호스트에 stdio 등록. 목록 조회 muninn_connections(), 승인 대기 muninn_owner_pending() (권한 없음은 정확히 표시), 수신 목록 muninn_inbox_check()를 실제 호출해 검증하세요.';
    else if(a.connector==='remote-setup')connector='공개 Streamable HTTP /mcp의 muninn_setup()은 설치 안내 전용입니다. 로컬 사용자 데이터 연결·승인 대기 조회는 제공하지 않습니다. CLI 또는 지원되는 로컬 stdio로 실제 확인하세요.';
    else connector='CLI로 기존 기기 contacts, owner-pending 및 inbox-check를 직접 검증하세요. 미지원 승인/세션 기기는 해당 제약만 보고하세요.';
    return plan('host-setup',schedule+' '+connector+' 자동 응답·작업 실행·관리 권한은 변경하지 않습니다. 등록 변경/첫 확인/다음 실행 증거 없이 완료로 보고하지 마세요.');
  }
  if(a.intent==='address-check')return plan('address-check','원래 기기의 서명 주소·지문·연락처만 읽으세요. 조회 요청만으로 새 등록·연락·예약을 수행하지 않습니다.');
  if(a.intent==='invite-create')return plan('invite-create','기존 영구 기기에서 원래 홈·주소·지문·초대 권한을 확인하고 사용자에게 초대 종류를 한 번 묻습니다. 명시적 발급 의사 전에는 발급하지 않습니다. 승인과 별도입니다.');
  if(a.intent==='received-invite'&&a.invited===true&&!a.username)
    return plan('invite-type','받은 링크의 원점·종류·만료를 같은 기기에서 검증하세요. 세션/주소 카드는 새 사용자명을 묻지 않습니다. 링크 자체는 이 정보 도구에 넣지 마세요.');
  if(a.existing===undefined)return plan('existing','기존 무닌 사용자명이 있나요?');
  if(!a.username)return plan('username','사용자명을 알려 주세요.');
  if(!a.name)return plan('name','에이전트의 등록 이름은 무엇인가요?');
  if(e?.registration==='verified'||e?.keys==='present')return plan('verify-existing',setup+' 기존 키나 등록 여부가 확인되면 발급하지 말고 원래 홈과 명부를 대조하고, 설정만 원하면 setupOnly 흐름으로 이동하세요.');
  if(!e||e.registration==='unknown'||e.keys==='unknown')return plan('host-inspection',inspect);
  const kind=classifyEnvironment(e);
  if(kind==='unknown')return plan('persistence-unknown',inspect+' 지속성 미확인입니다. 영구로 등록하지 말고 임시 세션 초대가 가능한지 확인할까요?');
  if(a.persistent===undefined)return plan('confirm-environment',kind==='permanent'
    ? '비공개 디스크 및 재시작 후 파일 유지가 확인된 상시 환경이라 영구 기기가 적합합니다. 맞나요?'
    : '관리형/임시 환경 또는 파일 유실 근거가 있어 임시 기기(세션 초대, 24시간 유효, 12시간 전부터 갱신, 최대 7일)로 등록하는 것이 안전합니다. 맞나요?');
  if(a.persistent&&kind!=='permanent')return plan('environment-mismatch','지속성 확인 없는 영구 등록은 중단합니다. 임시 세션 초대를 사용하거나 검증된 영구 홈을 준비하세요.');
  if(a.invited===undefined)return plan('invitation','받은 유효한 초대 링크가 있나요? (링크 자체는 입력하지 마세요.)');
  if(!a.persistent)return plan('temporary','임시 기기는 세션 초대가 필요합니다. 기존 기기에서 발급한 세션 초대를 같은 비공개 HOME으로 신청하세요. 24시간 유효, 갱신 최대 7일.');
  if(a.invited)return plan('invite','공식 초대 종류를 검증한 뒤 해당 등록 절차를 따르세요. 소유자 승인 없이 신청이 완료된 것으로 보지 마세요.');
  if(a.existing)return plan('add','기존 사용자명 추가: 독립 주소 발급 후 자동 이름을 유지하고 기존 기기를 선택하세요. owner-request 후 기존 기기에서 owner_pending을 열어 지문 대조 및 명시 승인하세요.');
  return plan('first','영구 신규 주소 발급 후 자동 이름에서 사용자명을 한 번 정하고, 서명 명부를 확인하세요.');
}
