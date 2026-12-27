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
