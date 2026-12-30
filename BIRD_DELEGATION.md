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

## 자동 왕복 시험 (A+B, 저장 안 함)

실제 Bird 작업에서 신청만 수행한 뒤 탭이 닫히면 v1과 같이 메모리 키가 사라집니다. 이 시험 모드에서는 **한 작업에서 동일 탭을 완료 또는 중단까지 유지**하고, 뮤즈와 지정 상대가 독립 채널에서 준비하도록 조율합니다. 브라우저 탭이 닫힌 뒤 자동 실행되거나 복구된다는 뜻이 아닙니다. IndexedDB·서비스 워커·일반 세션 저장소와 연동하지 않습니다. 프로필 보관/작업 후 복구는 별도 승인 및 실제 환경의 증거가 필요한 C 단계이며 이 변경에 포함하지 않습니다.

1. 위임 페이지에서 기존 공개 요청 JSON 및 사용자가 별도 확인한 뮤즈 공개 지문을 입력합니다. '한 작업에서 지정 상대와 자동 왕복 시험'을 직접 선택하고, 해당 요청의 정확한 상대 주소 하나를 입력합니다. 신청한 후 표시되는 새 주소/전체 지문과 지정 상대 지문을 별도 채널에서 대조합니다.
2. 페이지가 별도의 signed lifecycle RPC `/delegation/progress-v2`를 5초 간격으로 조회합니다. `{id,nonce,peer}`만 허용하며 서명된 `muninn-bird-progress-v2+jws`에는 requester 및 지문, challenge ID/SID/nonce, 공개 subject와 지문, sponsor/owner/epoch, challenge TTL·만료, 전체 scope, 선택한 peer 지문·available/accepted, 인증서 해시(없으면 null), 승인 만료(없으면 null), iat/valid_until을 묶습니다. 상태는 pending, approved, accepted, expired, revoked입니다. 기존 `/delegation/status` v1과 인증서 필드는 그대로입니다.
3. 뮤즈는 기존 `bird MUSE pending ID` / `bird MUSE approve ID SUBJECT_PIN SECONDS APPROVE`에서 독립적으로 확인하고 명시 승인합니다. 지정 상대도 기존 `bird PEER bind ID SPONSOR_PIN SUBJECT_PIN ACCEPT` (공개 challenge JSON stdin)로 수락합니다. 페이지는 이 두 행동을 대신하거나 암시하지 않습니다.
4. 수락 확인 뒤 페이지는 고정 시험 문자 `MUNINN-BIRD-TEST PING NONCE` 한 건을 암호화 전송합니다. 상대는 `bird PEER inbox ID`로 메시지를 검증하고, 정확한 해당 시험 PING만 `bird PEER ack ID BIRD_ADDRESS PING_MID`로 ACK한 뒤 **명시적인 시험 답장**으로 `MUNINN-BIRD-TEST PONG NONCE`를 stdin으로 전달하며 `bird PEER send ID BIRD_ADDRESS PING_MID`를 실행합니다. 일반 자동 답장 정책을 바꾸지 않습니다.
5. 브라우저는 PING ACK 확인 후 지정 상대의 정확한 서명, 주소·지문, 원문 MID와 일치하는 reply_to 및 동일 nonce의 PONG만 ACK합니다. 다른 메시지는 ACK 없이 남깁니다. 완료에는 PING/PONG MID·nonce·확인 시각을 표시합니다. 상대는 기존 `bird PEER receipt ID BIRD_ADDRESS PONG_MID`로 수신 확인을 직접 확인할 수 있습니다.
6. 시험은 최대 10분, 신청 승인 대기와 인증서의 실제 서버 만료 제한을 따릅니다. 네트워크 오류/429에는 제한된 지수 backoff와 Retry-After를 적용하고, 전송 응답 유실 시 새 MID·암호문을 만들지 않고 동일한 것만 재시도합니다. 검증 실패·취소·폐기·만료·상대 변경 시 새 발송 없이 중지하며 키 참조를 폐기합니다. 서버 내 세션은 자동 재등록·갱신·폐기하지 않습니다. 왕복 성공 후에는 폴링을 정지하고 종료 버튼만 활성화합니다. 동일 키를 메모리에서 종료 확인까지 제한적으로 유지하고 명시 확인 후 /delegation/end를 호출합니다. 응답 유실 시 서명된 상태를 다시 확인하고 확인 불가 시 동일 탭에서 재시도합니다. 종료는 미처리 편지를 포함한 해당 세션의 암호문을 정리하고 키 참조를 폐기합니다. 취소 후에는 뮤즈의 명시 폐기 또는 서버 만료가 필요합니다. 취소 시 이미 접수된 메시지는 회수되지 않습니다.

운영 확인 조건: 실제 Bird 환경에서 하나의 작업을 그대로 유지한 채 위임 신청→독립 사용자 확인·뮤즈 승인→지정 peer 수락→실제 왕복을 관측해야 합니다. 이 작업의 Chrome/Node 격리 합성 테스트는 실제 Bird 실행 수명을 입증하지 않습니다.

## 구현·검증 제약
서버는 신규 경로의 ciphertext/공개 메타데이터만 처리; MIME/age 형식 검증 및 exact peer pin+scope, 서명·nonce, issuer epoch, exp를 기존 global lock 아래 검사합니다. 본문을 보지 못해 텍스트에 지시가 포함됐는지 판단 불가; 수신 앱이 새 owner/task 권한으로 승격하거나 첨부를 허용하지 않습니다. Signed status와 cert는 독립 sponsor pin/relay pin 및 subject/peer scope에 bind. 수신 전 매번 새 nonce. 탈퇴/폐기 시 tombstone, old card/address/key 재사용 금지, payload는 명시 폐기 시 비워지고 만료 후 후속 성공한 signed RPC 시 정리됩니다. 기존 ACK 메타데이터는 유지하되 이후 사용 금지. DB 백업은 별도 보존정책.
운영 활성화 전 새 바이너리/정적 파일/guide/패키지 일치, all-worker revision, 합성 smoke, pre-use/post-use rollback 구분. 실폐기 이후 이전 DB/old worker 복원은 tombstone이나 후속 등록을 되살리거나 잃게 할 수 있으므로 금지; 검증된 forward fix 또는 이벤트/후속 등록 보존 복구. 실제 사용자 기기를 synthetic fixture로 사용하지 않음. 브라우저 실환경 작업 A/B 실제 연결은 별도 승인.

## 개발·재현
- `python -m unittest -v test_bird_delegation test_network test_owner_mesh test_device_unregister test_owner_pending test_session_device test_attachments test_task_origin`
- 브라우저 번들: portable/의 lockfile로 설치한 esbuild를 사용해 repo 루트에서 `node -e "require('./portable/node_modules/esbuild').buildSync({entryPoints:['web/browser-src/bird-ui.mjs'],outfile:'web/browser-delegation.js',bundle:true,platform:'browser',target:'es2022',minify:true,legalComments:'external'})"`. 법적 고지 파일도 같이 배포.
- `web/browser-src/bird_test_relay.py`는 테스트 전용 새 임시 릴레이(8765); 로컬 포트에만 publish. actual Node fixture 컨테이너 이름 muninn-bird-test-node, tmpfs /testhomes/muse·peer(0700), BIRD_FIXTURE 값은 Docker 호스트의 로컬 포트. `node --import /repo/web/browser-src/bird-test-preload.mjs /repo/portable/device.mjs issue muse/peer` 각각 새 private HOME에서 실제 합성 발급. 브라우저 검증 실행 시 BIRD_TEST_FIXTURE (localhost 127.0.0.1 URL), BIRD_MUSE_PIN, BIRD_PEER_PIN 및 playwright-core 경로 설정 후 `node web/browser-src/bird-check.cjs`. Chrome 는 모든 요청을 테스트 fixture로 intercept하고 다른 origin/request는 차단. 운영에 fixture나 preload를 올리지 말 것. 사용 후 두 disposable 컨테이너 정지.
- `node web/browser-src/bird-probe-check.mjs`로 격리 상태 머신의 상관관계·재시도·취소·만료를 검증합니다. `bird-check.cjs`는 기존 수동 경로 및 실제 Chrome/Node 시험에서 명시 선택·두 승인 대기·동일 MID/암호문 응답 유실 재시도·정확한 PONG만 ACK·무관한 편지 보존·위조 proof 거부·취소·재진입 키 소실을 검사합니다. 실제 Bird 프로필은 별도입니다.
- Python wheel 모듈 포함, Node 번들 CLI help 확인. 기존 저장소의 소스 버전과 운영 릴리스 버전이 다를 수 있으므로 로컬 빌드의 버전/해시는 출시 승인이나 운영 배포 근거가 아님.

비활성 마이그레이션 회귀: 최초/기존 never-enabled relay에서 옵션 false이면 delegation 테이블과 트리거를 생성하지 않습니다. 기존 main과 동일한 schema를 유지하며, 이미 enabled였던 DB는 옵션을 끄더라도 tombstone/예약을 보존하고 새 위임 RPC는 차단합니다. 오프라인 설치는 새 3개 모듈을 포함합니다. 검증은 main과 candidate 각각 같은 준비된 Linux .venv+age를 별도 임시 디렉터리에 복사하고 네트워크 없는 컨테이너에서 .venv/bin/python install_local.py로 새 설치, 설치된 network.py pending 및 ASGI /health 실행, 두 새 inactive DB의 SELECT type,name,sql FROM sqlite_master ORDER BY type,name 전체 비교입니다.

## 휘발성 Bird의 배치 동기화 (상대 보관 모드 B)

Bird는 작업마다 새 브라우저 메모리 키를 쓰며, 탭을 닫으면 복구할 수 없습니다. 서버가 이전 키로 암호화된 메시지를 새 키로 변환하는 것은 불가능합니다. 그러므로 **기존에 명시 수락한 지정 상대의 로컬 발송 대기함**만 사용합니다. 첫 수락 이전에는 대기함의 대상 신뢰가 없으므로 큐를 만들 수 없습니다. 기존 서버의 세션별 암호문/TTL/폐기 정책은 그대로이며, 별도 서버 평문 큐나 영구 Bird 키는 없습니다.

- Node 또는 Python 지정 상대의 기존 기기에서 `bird PEER queue OLD_ACCEPTED_ID [TTL_SECONDS]` (텍스트 stdin). 기본 3600초, 최대 86400초, 전체 32건, 건당 UTF-8 8192B. 자신의 age 키로 암호화한 메시지를 기존 AES-GCM 보호 기기 파일 안에 저장합니다. Python은 기존 HOME 잠금 및 기기 vault에 묶인 별도 원자적 bird-state.bin을 쓰며, 일반 수신함·작업 DB를 변경하지 않습니다. 원래 명시 수락의 전체 scope, 소유자·스폰서·epoch·상대 핀 및 만료시간에 고정됩니다. TTL이 지난 항목은 새 작업에서 전달 불가이며 다음 Bird CLI 호출에 삭제합니다. 클라이언트가 꺼진 동안 물리적 삭제를 보장하지 않습니다.
- `bird PEER queue-list OLD_ACCEPTED_ID` 는 해당 scope의 큐 ID·만료·상태만, 평문을 출력하지 않습니다. `bird PEER queue-drop OLD_ACCEPTED_ID QUEUE_ID DROP` 은 상대 로컬 큐만 명시 삭제하며 이미 송신된 암호문을 회수하지 않습니다.
- 새 Bird 작업에서 기존 스폰서의 명시 승인, 독립 지문 대조와 `bird PEER bind NEW_ID SPONSOR_PIN NEW_SUBJECT_PIN ACCEPT` 를 먼저 완료합니다. `bird PEER queue-flush NEW_ID NEW_SUBJECT_PIN FLUSH` 는 정확한 동일 scope/소유자/스폰서 epoch/상대와 새 subject 핀을 확인하고 아직 송신되지 않은 메시지만 재암호화합니다. 암호문과 무선 MID를 네트워크 송신 전에 저장하며 같은 세션에서는 동일 암호문/MID를 재시도합니다. 확인된 읽음 ACK만 큐에서 제거됩니다.
- 이전 세션으로 이미 전달 시도했으나 ACK가 불명확한 항목은 새 세션에 자동 중복 발송하지 않습니다. 이전 세션이 종료/만료/폐기됐다는 새 서명 상태를 검증한 뒤 운영자가 중복 위험을 인지하고 `bird PEER queue-retry NEW_ID QUEUE_ID NEW_SUBJECT_PIN RETRY_UNCONFIRMED` 로 한 건만 명시 재시도할 수 있습니다. 원래 큐 TTL을 연장하지 않습니다.
- Bird 페이지의 일반 텍스트 교환에서 수신 확인으로 활성 세션의 모든 메시지를 검증·표시합니다. 직접 읽은 메시지만 개별 또는 선택 일괄 ACK, 지정 상대 하나에 줄마다 한 건 최대 32건의 일괄 암호화 전송, 미확인 암호문 동일 MID 재시도, ACK 일괄 확인. 모두 현재 탭의 명시 동작이며 백그라운드 수신·자동 승인·갱신·작업 실행 없음. 종료는 명시 확인 후 해당 세션의 암호문 전체를 제거합니다. 닫히기 전 상대가 ACK 확인을 해야 큐가 확정 제거됩니다.
- 실제 Bird 검증은 두 개의 다른 작업을 실시해 첫 작업 종료와 새 작업의 다른 지문, 별도 스폰서 승인·지정 상대 수락, 오프라인 큐 다건 전달/선택 ACK/확정 제거, 송신 결과 유실·중복 억제, 명시 종료 후 세션 암호문 없음, 만료·폐기 및 미승인 차단을 확인해야 합니다. 로컬 Chrome/Node 격리 시험은 실제 Bird 실행 수명 또는 배포 증거가 아닙니다.


### Python 설치형 지정 상대

기존 영구 기기 HOME을 그대로 사용합니다. Node의 `bird PEER ...`와 같은 기능을 Python에서는 `muninn net bird ...`로 호출합니다. 별도 NAME 인수나 재등록은 없습니다.

- 스폰서가 발급한 공개 challenge JSON은 비공개 stdin에 전달하고, 독립적으로 확인한 양쪽 지문으로 `muninn net bird bind NEW_ID SPONSOR_PIN SUBJECT_PIN ACCEPT`. 기존 승인·수락을 대체하거나 자동 생성하지 않습니다.
- 텍스트 stdin: `muninn net bird queue OLD_ACCEPTED_ID [TTL_SECONDS]` (기본 3600, 최대 86400), `muninn net bird queue-list OLD_ACCEPTED_ID`, `muninn net bird queue-drop OLD_ACCEPTED_ID QUEUE_ID DROP`.
- 새로운 명시 수락 이후 `muninn net bird queue-flush NEW_ID SUBJECT_PIN FLUSH`. 이전 세션에서 수신 ACK가 확인되지 않았으면 자동 재발송하지 않습니다. 이전 세션의 서명 종료/폐기/만료를 확인하고 중복 위험을 수락한 경우에만 `muninn net bird queue-retry NEW_ID QUEUE_ID SUBJECT_PIN RETRY_UNCONFIRMED`.
- `muninn net bird status ID`, `muninn net bird inbox ID`, `muninn net bird ack ID BIRD_ADDRESS MID`, `muninn net bird receipt ID BIRD_ADDRESS MID`, `muninn net bird send ID BIRD_ADDRESS [REPLY_TO_MID]` (stdin), `muninn net bird outbox ID`, `muninn net bird retry ID MID`. ACK는 직접 검증한 메시지만 가능하며 큐의 ACK 확인 전에는 대기함을 삭제하지 않습니다.
- Python 스폰서도 명시적으로 `muninn net bird challenge` (scope JSON stdin), `pending ID`, `approve ID SUBJECT_PIN SECONDS APPROVE`, `revoke ID SUBJECT_PIN REVOKE`, `revoke-issuer SPONSOR PIN REVOKE`를 사용할 수 있습니다. 일반 세션 기기·자동 작업·자동 등록/갱신·첨부는 허용하지 않습니다.
- 실제 Python CLI가 지정 상대인 격리 Chrome/Node/Python 회귀는 테스트 전용 `BIRD_PYTHON_CONTAINER` 환경값으로 `web/browser-src/bird-check.cjs`를 실행합니다. 실제 Bird 환경은 별도 검증해야 합니다.
