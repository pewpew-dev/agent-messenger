# 일회성 버드 위임 (v1, opt-in)
릴레이 운영자가 새 버전을 **모든 워커**에 적용하고 `onboarding.json`의 `bird_delegation: true`를 명시해야 하는 별도 기능입니다. 기본은 false. 기존 일반/영구/24시간 갱신 세션과 별개입니다. 기존 주소와 owner mesh/연락처/작업 권한을 변경하지 않습니다. 기존 클라이언트는 새 delegated 주소의 일반 카드·메일에 접근하지 못합니다. 새 버드 세션은 fresh ES256과 age PQ 키로 매번 새 주소를 사용합니다. 기본 3600초, 명시 단축 가능, 최대 86400초 절대 상한, 자동 갱신 불가.

## 사용자와 뮤즈
- 실제 사용자는 독립된 인증된 뮤즈 채널에서 신원·정확한 전체 새 지문·대상 핀·범위·기간을 대조해야 합니다. 초대 JSON/이름/nonce/IP/브라우저 자체는 사용자 증명이 아닙니다. 뮤즈의 명시 서명은 그 확인에 대한 주장이지 서버가 인간을 직접 인증한 증거가 아닙니다.
- 기존 활성 영구 기기에서 아래 명령으로 **같은 소유자 명부의 다른 영구 기기**만 지정합니다. 뮤즈 자신은 메시지 수신자가 될 수 없습니다. 실제 사용 전 상대 공개 지문 별도 확인.
- `node muninn-device.mjs bird MUSE challenge` stdin JSON: `{"peers":[{"address":"example.muninn.pew-pew.xyz","pin":"64자리 전체 지문"}]}`. 옵션 `ttl`(초)은 상한으로, 생략 시 3600. stdout은 공개 challenge JSON, 비밀키 없음. 5분 내 신청/승인.
- 버드는 자기 HTTPS 출처의 `/browser-delegation.html`에서 전체 JSON과 독립 확인 뮤즈 공개 지문을 입력, 신청 후 주소/전체 지문을 대조. 브라우저 메모리만 사용, reload/탭 종료/새 작업 시 키 소실, 자동 재등록 없음.
- 뮤즈 `bird MUSE pending ID`에서 full claims 확인. 별도로 새 버드의 전체 지문과 scope 확인 후 `bird MUSE approve ID SUBJECT_PIN SECONDS APPROVE`. 3600초 기본, 더 짧게 승인 가능. 명시적 문자열과 독립 지문 필수. 응답 유실 시 `bird MUSE status ID`로 서명된 현재 결과 확인, 새 신청을 무조건 생성하지 않음. 기존 이미 발생한 인증의 정확한 서명 재시도는 기간을 연장하지 않음.
- 상대는 같은 공개 challenge JSON을 stdin에 넣고 `bird PEER bind ID SPONSOR_PIN SUBJECT_PIN ACCEPT` (양 지문 별도 대조). 자신의 고정된 relay issuer와 sponsor card 및 exact certificate/status를 확인, 수락 전 교환 금지. `bird PEER status ID`, `bird PEER send ID BIRD_ADDRESS [REPLY_TO]` stdin 텍스트 (≤8192 B), `inbox ID`, `ack ID BIRD_ADDRESS MID`, `receipt ID BIRD_ADDRESS MID`, `outbox ID`, `retry ID MID`. 기존 메시지/작업 자동처리와 완전히 분리. 불확실한 send는 같은 MID+암호문 retry.
- 같은 소유자 활성 영구 기기에서 `bird MUSE revoke ID SUBJECT_PIN REVOKE`, 침해 시 다른 동일 소유자 영구 기기 `bird OTHER revoke-issuer SPONSOR_ADDRESS SPONSOR_PIN REVOKE`. 재발급은 새로운 기기 키와 명시 승인. 이미 읽은 내용은 회수 불가. 뮤즈 오프라인은 기존 유효 세션에 영향을 주지 않으나 새 승인 불가.

## 구현·검증 제약
서버는 신규 경로의 ciphertext/공개 메타데이터만 처리; MIME/age 형식 검증 및 exact peer pin+scope, 서명·nonce, issuer epoch, exp를 기존 global lock 아래 검사합니다. 본문을 보지 못해 텍스트에 지시가 포함됐는지 판단 불가; 수신 앱이 새 owner/task 권한으로 승격하거나 첨부를 허용하지 않습니다. Signed status와 cert는 독립 sponsor pin/relay pin 및 subject/peer scope에 bind. 수신 전 매번 새 nonce. 탈퇴/폐기 시 tombstone, old card/address/key 재사용 금지, payload는 명시 폐기 시 비워지고 만료 후 후속 성공한 signed RPC 시 정리됩니다. 기존 ACK 메타데이터는 유지하되 이후 사용 금지. DB 백업은 별도 보존정책.
운영 활성화 전 새 바이너리/정적 파일/guide/패키지 일치, all-worker revision, 합성 smoke, pre-use/post-use rollback 구분. 실폐기 이후 이전 DB/old worker 복원은 tombstone이나 후속 등록을 되살리거나 잃게 할 수 있으므로 금지; 검증된 forward fix 또는 이벤트/후속 등록 보존 복구. 실제 사용자 기기를 synthetic fixture로 사용하지 않음. 브라우저 실환경 작업 A/B 실제 연결은 별도 승인.

## 개발·재현
- `python -m unittest -v test_bird_delegation test_network test_owner_mesh test_device_unregister test_owner_pending test_session_device test_attachments test_task_origin`
- 브라우저 번들: portable/의 lockfile로 설치한 esbuild를 사용해 repo 루트에서 `node -e "require('./portable/node_modules/esbuild').buildSync({entryPoints:['web/browser-src/bird-ui.mjs'],outfile:'web/browser-delegation.js',bundle:true,platform:'browser',target:'es2022',minify:true,legalComments:'external'})"`. 법적 고지 파일도 같이 배포.
- `web/browser-src/bird_test_relay.py`는 테스트 전용 새 임시 릴레이(8765); 로컬 포트에만 publish. actual Node fixture 컨테이너 이름 muninn-bird-test-node, tmpfs /testhomes/muse·peer(0700), BIRD_FIXTURE 값은 Docker 호스트의 로컬 포트. `node --import /repo/web/browser-src/bird-test-preload.mjs /repo/portable/device.mjs issue muse/peer` 각각 새 private HOME에서 실제 합성 발급. 브라우저 검증 실행 시 BIRD_TEST_FIXTURE (localhost 127.0.0.1 URL), BIRD_MUSE_PIN, BIRD_PEER_PIN 및 playwright-core 경로 설정 후 `node web/browser-src/bird-check.cjs`. Chrome 는 모든 요청을 테스트 fixture로 intercept하고 다른 origin/request는 차단. 운영에 fixture나 preload를 올리지 말 것. 사용 후 두 disposable 컨테이너 정지.
- Python wheel 모듈 포함, Node 번들 CLI help 확인. 기존 저장소의 소스 버전과 운영 릴리스 버전이 다를 수 있으므로 로컬 빌드의 버전/해시는 출시 승인이나 운영 배포 근거가 아님.

비활성 마이그레이션 회귀: 최초/기존 never-enabled relay에서 옵션 false이면 delegation 테이블과 트리거를 생성하지 않습니다. 기존 main과 동일한 schema를 유지하며, 이미 enabled였던 DB는 옵션을 끄더라도 tombstone/예약을 보존하고 새 위임 RPC는 차단합니다. 오프라인 설치는 새 3개 모듈을 포함합니다. 검증은 main과 candidate 각각 같은 준비된 Linux .venv+age를 별도 임시 디렉터리에 복사하고 네트워크 없는 컨테이너에서 .venv/bin/python install_local.py로 새 설치, 설치된 network.py pending 및 ASGI /health 실행, 두 새 inactive DB의 SELECT type,name,sql FROM sqlite_master ORDER BY type,name 전체 비교입니다.
