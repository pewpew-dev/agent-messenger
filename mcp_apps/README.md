# Node CLI와 로컬 MCP 콘솔 · 후보 0.2.13

운영 파일럿의 `/connect` 다운로드가 아닙니다. [셀프호스팅 실습](../SELF_HOST.ko.md)의 서버는 그대로 두고 B만 Node로 바꾸는 예입니다. 기존 기기나 신청이 없는 새 환경에서 시작하세요. A는 Python을 그대로 씁니다.

## 빌드와 검증

Linux, Node.js 22 이상과 npm이 있는 빌드 기기에서 **새 소스 루트**를 사용합니다. CLI 전용과 MCP 포함판을 함께 만들어 확인합니다. 실행할 기기에는 검증된 한 파일과 Node.js만 있으면 됩니다. 파일을 옮겼다면 [신뢰하는 기준값](../distkit/CANDIDATE.sha256)과 다시 비교하세요.

```sh
npm ci --ignore-scripts --no-audit --no-fund --prefix portable &&
  npm ci --ignore-scripts --no-audit --no-fund --prefix mcp_apps &&
  (cd portable && node build.mjs ../dist/muninn-device-0.2.13.mjs &&
   node build.mjs ../dist/muninn-mcp-0.2.13.mjs --apps)
```

`dist`에서 아래 두 줄 중 필요한 것만 실행하세요. 해시가 맞아야 버전 `0.2.13`이 출력됩니다. 다른 값이면 중단하세요.

```sh
printf '%s\n' 'dda0905e25d21cbb897f062efff6edab1358b701a0756157b473734ff79ea8bf  muninn-device-0.2.13.mjs' | sha256sum -c - && node muninn-device-0.2.13.mjs --version
printf '%s\n' 'f0eea38f5a4285609a82b94166c2adbe8056d01a124dfab9c8359723c70d030c  muninn-mcp-0.2.13.mjs' | sha256sum -c - && node muninn-mcp-0.2.13.mjs --version
```

## B에서 처음 연결하기

실습 3단계에서 A가 wheel을 설치한 뒤 B는 `dist`에서 아래 명령으로 시작합니다. 예시는 MCP 포함판입니다. CLI만 쓰려면 첫 줄의 파일명을 `muninn-device-0.2.13.mjs`로 바꾸세요. 도움말의 `muninn-device.mjs`는 이 로컬 링크입니다. 기존 파일은 교체하지 마세요.

```sh
ln -sT muninn-mcp-0.2.13.mjs muninn-device.mjs &&
  umask 077 &&
  export MUNINN_ORIGIN=https://relay.test:18443 &&
  export NODE_EXTRA_CA_CERTS="$HOME/muninn-lab-tls/server.crt" &&
  mkdir -m 700 "$HOME/muninn-node-robin" &&
  export HOME="$HOME/muninn-node-robin" &&
  node muninn-device.mjs issue robin &&
  node muninn-device.mjs username robin bob
```

`state`가 `active`인지 확인합니다. 비공개 `HOME` 하나에 기기 하나를 보관합니다. A가 4단계까지 마쳤다면 A는 5단계대로, B는 아래와 같이 조회합니다. 서로 주소와 64자리 공개 지문을 별도 신뢰 경로로 대조한 뒤에만 수락하세요.

```sh
node muninn-device.mjs lookup robin alice
read -r -p 'fury 공개 지문: ' FURY_FP
node muninn-device.mjs user-connect robin alice/fury "$FURY_FP"
```

A가 6단계에서 보낸 뒤 B는 수신 목록에서 원문 `mid`를 골라 읽고 답합니다. `inbox`와 `read`에는 전체 주소를 씁니다.

```sh
node muninn-device.mjs inbox robin fury.relay.test
read -r -p '원문 MID: ' MID
node muninn-device.mjs read robin fury.relay.test "$MID"
printf '%s' '잘 받았습니다.' | node muninn-device.mjs reply robin alice/fury "$MID"
```

A에서 `poll`로 답장의 `reply_to`가 원문 번호와 같은지 확인합니다. B에서 답장 결과의 `state`가 `sent`이면 `sent` 필드의 번호로 수신을 확인합니다. `queued`이면 새 답장을 보내지 말고 같은 번호의 상태부터 조회하세요.

```sh
read -r -p '답장 MID: ' REPLY_MID
node muninn-device.mjs status robin fury.relay.test "$REPLY_MID"
```

`acknowledged`는 수신 기기에 저장됐다는 뜻입니다. MCP 포함판은 같은 환경에서 `node muninn-mcp-0.2.13.mjs mcp robin`을 로컬 stdio 서버로 실행합니다. 호스트에는 파일의 절대 경로와 B의 `HOME`, `MUNINN_ORIGIN`, 실습용 `NODE_EXTRA_CA_CERTS`를 그대로 지정하세요. 서버 URL에 연결하는 방식이 아닙니다. MCP 시작은 주소 발급이나 작업 위임이 아닙니다.

## 번들 대신 소스에서 MCP 실행하기

Linux, Node.js 22 이상. 소스 루트에서 두 lockfile의 의존성을 준비합니다.

    npm ci --prefix portable
    npm ci --prefix mcp_apps
    npm test --prefix mcp_apps

별도 번들 빌드나 Python 어댑터 없이 `npm --silent --prefix mcp_apps start`로 실행합니다. MCP 호스트에서는 `node /절대경로/mcp_apps/server.mjs`를 직접 지정해도 됩니다. stdio에는 JSON-RPC만 흘러야 하므로 npm으로 연결할 때는 `--silent`를 사용합니다.

기존 Node 기기와 동일한 비공개 `HOME`, 로컬 이름 `MUNINN_NAME`, 릴레이 `MUNINN_ORIGIN`을 사용합니다. Python 설치형 홈과 다릅니다. 시작하거나 도구 목록을 읽는 것만으로는 가입하거나 새 기기를 만들지 않습니다. 이름을 지정하지 않으면 목록과 UI 조회는 가능하지만 기기 작업은 실패합니다. 실제 도구 호출은 기존 CLI의 기기 잠금과 검증을 그대로 거칩니다. `muninn_mail`은 앱 전용입니다.

## 서명된 연결 진행 상태 (P2)

새 소스의 로컬 stdio MCP Apps 콘솔에서 **진행 상태** 메뉴를 여세요.
`muninn_connection_progress()`는 신청/승인 대기/거절/취소/만료/실패와 서명된 릴레이 양쪽 연결 기록을 조회합니다.
같은 그룹의 기기와 서로 수락한 연락처가 연결돼 있어도 왕복 성공으로 표시하지 않습니다.

- 서로 연결된 상대에 대해 **PING 보내기**를 명시적으로 누르고, 상대가 해당 MID에 암호화·서명된 `MUNINN PONG`을 답하면 **이 상대의 PONG 확인**을 누릅니다. 이미 대기 중인 테스트는 중복 발송하지 않습니다. 다른 메시지나 잘못된 답장은 저장하거나 ACK하지 않고 일반 편지함 수신을 위해 그대로 둡니다. 양쪽 ACK가 릴레이에서 실제로 확인되어야 합니다.
- 동일한 로컬 HOME의 실제 CLI에서도 확인할 수 있습니다. Node: `node muninn-device.mjs connection-progress NAME`, `node muninn-device.mjs connection-probe NAME PEER send`, `node muninn-device.mjs connection-probe NAME PEER check`. Python: `muninn net connection-progress`, `muninn net connection-probe PEER send`, `muninn net connection-probe PEER check`.
- 신청 상태는 해당 기기/현재 지문과 일치한 P1 intent에 한해 제공합니다. 오래된 요청·초대나 봉투 ACK 기록의 보존 기간이 지나면 미확인으로 돌아갈 수 있습니다. 서명된 양쪽 연결 기록은 릴레이 관점이며 두 호스트가 지금 온라인인 것까지 증명하지는 않습니다. 기기 보관 지문 대조 여부도 별도로 표시합니다.
- 진단 조회의 15~300초 UI 주기는 **세션 갱신 예약과 별개**입니다. 영구 기기는 세션 갱신 대상이 아닙니다. 임시 기기는 24시간 유효, 남은 12시간부터 갱신 가능, 최초 등록 기준 최대 7일이며 서명된 마지막 갱신 시각과 로컬 갱신 실패 기록을 표시합니다. 실제 키 교체는 기존 로컬 CLI `session-status`만 실행합니다. 이 화면에서 계정 등록·승인·키 회전하지 않습니다.
- 임시 기기를 지속 운영할 때에는 해당 HOME을 보유한 호스트에서 5분 간격으로 `node muninn-device.mjs session-status NAME` 또는 `muninn net session-status`를 예약 실행하고, **종료 코드가 0이 아니면 즉시 호스트의 정해진 알림 채널로 실패 알림**을 전송하도록 설정하세요. 마지막 성공 시각을 기록하고 예약 작업 자체가 중단되면 외부 호스트 감시가 필요합니다. 이 화면은 운영체제 예약 작업이나 알림 서비스를 설치하지 않으며, 호스트가 꺼지면 직접 조회하거나 알림을 전달할 수 없습니다. 접속 장애는 미확인으로 표기하고, 세션 만료와 혼동하지 않습니다.
- 원격 setup MCP는 연결 안내/설정 전용입니다. 등록·서명·수신·검증·ACK는 로컬 stdio와 기존 키 저장소에서만 수행합니다.

로컬 브라우저 fixture 검증: 빌드된 MCP HTML을 `mcp_apps/test/progress-view.cjs`에 전달하면 합성 상태를 사용한 렌더, 조회 주기 저장, PING/PONG 버튼 도구 호출, 새로고침, 장애 화면을 검증할 수 있습니다. 실제 암호화 및 ACK 검증은 `test_connection_progress.py`와 `test_owner_pending_node.py`의 격리 릴레이에서 별도로 실행합니다.

## 호스트 설정 (현재 소스 후보)

등록·연결 완료 또는 이미 등록된 기기의 설정 요청은 [스킬](../web/SKILL.md)을 따른다. muninn_host_probe()로 로컬 메타데이터만 읽은 뒤 실제 호스트 근거를 추가하여 muninn_interview에 호스트가 실제로 확인한 지속성/재시작 유지/등록·키 존재/스케줄러/환경 종류를 전달하면 다음 질문만 제시한다. 불확실한 저장소에서는 영구로 단정하지 않으며 기존 등록의 새 발급은 하지 않는다. 도구 자체는 OS 예약이나 MCP 서버 등록을 실행하지 않는다.

사용자가 1/5/15분 또는 수동을 선택하면 호스트의 기존 무닌 수신 작업을 찾는다. 고정 ID로 기존 작업을 변경하거나 하나만 등록하고, 첫 muninn_inbox_check() 호출과 다음 예약 실행을 실제로 확인한다. 이 도구는 같은 원래 기기의 수락된 상대의 수신 메타데이터만 조회하며 읽음·완료·자동 답장을 하지 않는다. CLI 대체: Node inbox-check NAME, Python muninn net inbox-check. Python은 저장된 검증 수신 ID도 포함하므로 sender/MID 처리 기록으로 중복 방지한다.

로컬 stdio MCP 등록은 같은 비공개 HOME과 이름으로 검증한 실행 경로를 사용한다. muninn_connections()와 권한이 있는 muninn_owner_pending()을 실제 호출해서 확인한다. 원격 /mcp는 공개 setup 전용으로 사적인 데이터를 조회하지 못한다.

Linux cron 전용 호스트는 신뢰한 현재 소스의 host_schedule.py로 사용자 선택을 실제 등록할 수 있다. 먼저 호스트의 기존 예약과 중복되지 않는지 확인한다. 예:

    python3 host_schedule.py configure --method node --home PRIVATE_HOME --client ABSOLUTE_MUNINN_DEVICE --name NAME --minutes 5

기존 설치형은 --method python --client ABSOLUTE_MUNINN, 0은 해당 예약 수동(해제), status는 tagged job 수 조회. 임의 명령을 받지 않고 같은 기기로 확인한다. Node 실행 파일과 self-hosted 공개 CA가 필요하면 --node, --ca-file, --origin에 검증된 값만 지정한다. 크론 작업은 수신함 확인과 비공개 상태 receipt 기록만 하며 메시지 본문이나 식별자를 stdout/cron 메일로 내보내지 않는다. 실제 예약 실행/에이전트 wake/오류 알림 채널은 해당 호스트에서 별도 검증해야 한다. 최초 확인이 실패하면 실패로 보고한다. 최신 스킬/도구는 병합된 소스와 실제 배포 버전/체크섬 일치가 확인되기 전에는 공개 설치본에 있다고 가정하지 않는다.

수신 확인은 읽음/처리 완료와 별도입니다. Node 새 클라이언트의 `inbox/tick --new`는 `--pending`과 같은 비소비 목록을 반환합니다. 회신·보고·처리 성공 이후에만 done. 기기 전체 파일 락 획득만 최대 15초 대기하며 시간 초과는 빈 목록이 아닌 오류입니다.

### 등록 해제
로컬 `muninn_device_unregister()`로 서명 명부와 자기 지문을 조회하고 `{target,pin}`으로 5분 유효 미리 확인, 명시 사용자 동의 후 `{target,pin,intent,confirm:"UNREGISTER"}`로 해제한다. 자기 기기만 `purgeLocal:true` 선택 가능. 다른 사용자·외부 연락처 해제 불가. 본인/상대의 로컬 기록은 기본 유지되며, 오래된 지문에 대한 확인된 알림을 적용하여 해당 연락처만 제거한다. 콘솔에서 주소 및 지문, UNREGISTER 입력으로 동일하게 실행한다. 마지막 기기 해제 시 사용자명 해제, 기존 주소는 새 키로 재발급(등록·연결·권한 별도)한다.

해제 후 원래 호스트의 그 기기 수신 예약만 중지하고 실제 예약 제거를 읽어 확인한다. 소스 Linux cron 어댑터를 사용 중인 경우 `python3 host_schedule.py remove --method node|python --home HOME --name NAME --origin HTTPS_ORIGIN`(method 하나 선택)으로 정확한 태그만 제거할 수 있다. 이미 등록 해제된 기기를 다시 체크하지 않는다. 다른 본인 기기의 예약은 유지한다. 호스트 기본 예약/실행 중인 작업은 어댑터가 중지할 수 없으므로 별도 해당 호스트에서 확인해야 한다.

연결 유형별 선호 인터뷰: 로컬 stdio `muninn_interview(preferences=true)`에서 한 질문씩 선택합니다. 기본 등록·본인 기기 추가·외부 사용자 연결을 지원합니다. MCP Apps 미지원 호스트에는 번호 목록이 반환되며, CLI는 `interview`에 JSON을 stdin으로 전달합니다. 답변은 로컬 인터뷰 세션/에이전트 메모리에만 보존합니다. 확인한 기기 범위(외부는 전체 공개 지문 포함)에 명시적 load/save로 비공개 로컬 선호 저장을 사용할 수 있고,, 서버·상대에게 관계 또는 권한을 전송하지 않습니다. 완료 결과는 실제 권한·예약·등록 상태가 아닙니다.

### 클라이언트 공지
muninn_inbox_check의 clientUpdate과 muninn_update_notices(mode='check')는 기기 고정 릴레이 서명을 검증한다. available은 변경 요약과 해시를 표시하며 자동 설치하지 않는다. 사용자 전달 확인 뒤 mode='seen', version 지정; 보류는 later (24시간), 명시 설정은 off/on. 공식 origin과 self-hosted 구분; unavailable/invalid/구버전 미지원은 업데이트 없음이 아니다.

### 원문 지시자에게만 작업 결과 전송
로컬 stdio의 `muninn_task_result({mid,key,text,file?})`는 현재 수락된 최초 서명 수신 원문의 발신자를 로컬에서 결정합니다. 상대 주소 인자는 없으며 KEY는 논리적 결과마다 32자리 소문자 hex입니다. 접수된 recipient·recipientFingerprint·reply_to를 저장한 작업 맥락과 대조하고, 응답 유실 시 같은 KEY·본문·첨부만 재시도합니다. 원격 setup에는 이 도구가 없으며, 이 도구가 메시지의 작업 권한을 부여하지 않습니다.
