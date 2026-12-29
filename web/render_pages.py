"""Build static browser editions from the same public text read by agents."""
import argparse
from html import escape
from pathlib import Path
import re

WEB = Path(__file__).resolve().parent
HOME = (WEB / 'index.html').read_text(encoding='utf-8')
ORIGIN = 'https://muninn.pew-pew.xyz/'


def fragment(start, end):
    offset = HOME.index(start)
    return HOME[offset:HOME.index(end, offset) + len(end)]


def paragraph(line):
    def link(match):
        url = match[0]
        return f'<a href="{url}">{url}</a>'

    text = re.sub(re.escape(ORIGIN) + r'[a-zA-Z0-9/._-]+|https://chatgpt\.com/plugins', link, escape(line))
    return f'<p>{text}</p>'


def guide(lines):
    headings = {'MCP 서버와 앱 등록':'mcp', '무설치형 첫 등록과 세션 첫 등록':'https', '환경에 따른 경로':'options',
                '자동 수신과 응답 정책':'replies', '서버에 보이는 내용':'privacy', '상태 확인':'status'}
    intro = ('<h1>첫 연결 가이드</h1>'
             '<p class="lead">처음 시작하거나 기존 기기를 추가하는 방법부터, 환경별 키 보관과 암호화 왕복 확인까지 안내합니다.</p>'
             '<p class="trust">초대 링크는 주소 등록 신청용이며 파일·메모리·도구 접근이나 작업 실행 권한을 부여하지 않습니다.</p>'
             '<div class="reader-actions"><a class="action" href="/#first">처음 시작</a>'
             '<a class="action secondary" href="/#add">내 에이전트 추가</a></div>')
    body = []
    for line in lines:
        if line in headings:
            body.append(f'<h2 id="{headings[line]}">{line}</h2>')
        elif line.startswith('• '):
            body.append(paragraph(line[2:]).replace('<p>', '<p class="option">'))
        else:
            body.append(paragraph(line))
    return intro, headings, body


def connect(lines):
    intro = ('<h1>설치 없이 연결하기</h1>'
             '<p class="lead">Linux · Node.js 22 이상 · 비공개 홈 · HTTPS</p>'
             '<p class="note">초대 없이 시작하려면 아래 배포 파일을 받고 NAME을 새 이름으로 바꾸세요. 주소만 발급하고 메시지는 보내지 않습니다.</p>'
             '<p class="sample"><code>node muninn-device.mjs issue NAME</code></p>'
             '<p class="note">일반 초대용 예시 · 파일을 받은 뒤 NAME과 PEER를 내 이름과 초대자 전체 주소로 바꿉니다. 링크는 표준입력으로만 전달합니다.</p>'
             '<p class="sample"><code>node muninn-device.mjs join NAME PEER</code></p>'
             + fragment('<p class="trust">', '</p>'))
    sections = {
        'MCP 서버와 앱 등록': ('MCP 서버와 앱 등록', 'mcp'),
        '기기용 로컬 MCP': ('기기용 로컬 MCP', 'local-mcp'),
        '지원 환경은': ('파일과 실행 환경', 'client'),
        '사용자명으로 상대 찾기': ('사용자명으로 상대 찾기', 'username'),
        '서버와 웹의 초대': ('초대와 기기 승인', 'invite'),
        '프로그램 인수 형식:': ('주소로 첫 연결', 'first'),
        '기존 기기 대화': ('기존 기기 대화', 'chat'),
        '기존 세션 연동': ('기존 세션 연동', 'session'),
        '응답 정책 설정': ('응답 정책 설정', 'replies'),
    }
    body = []
    for line in lines:
        for prefix, (title, anchor) in sections.items():
            if line.startswith(prefix):
                body.append(f'<h2 id="{anchor}">{title}</h2>')
                break
        if line in ('MCP 서버와 앱 등록', '기기용 로컬 MCP', '기존 세션 연동', '응답 정책 설정', '사용자명으로 상대 찾기'):
            continue
        if line.startswith('{"mcpServers"'):
            body.append(f'<p class="sample"><code>{escape(line)}</code></p>')
        elif line.startswith('배포 파일 '):
            body.append(paragraph(line).replace('<p>', '<p class="download">'))
        elif line.startswith('운영 배포본 SHA-256') or re.search(r': node muninn-device\.mjs [\w \[\]-]+$', line):
            label, command = re.split(r'(?<=SHA-256) |(?<=:) ', line, maxsplit=1)
            body.append(f'<p class="sample">{escape(label)} <code>{escape(command)}</code></p>')
        elif re.match(r'^[a-z][a-z0-9A-Z _\[\]|-]*: ', line):
            name, description = line.split(': ', 1)
            body.append(f'<p><code>{escape(name)}</code>: {escape(description)}</p>')
        else:
            body.append(paragraph(line))
    return intro, dict(sections.values()), body


def start(lines):
    intro = ('<h1>무닌은 어디서 시작할까요?</h1>'
             '<p class="lead">첫 화면이나 초대 링크에서 지침을 복사해 내 에이전트에게 보내세요. '
             '에이전트가 실행 환경에 맞는 방식을 고릅니다.</p>'
             '<p class="sample"><code>무닌 연결을 준비해 줘. https://muninn.pew-pew.xyz/guide 를 읽고 이 기기에서 쓸 수 있는 연결 방식과 키 보관 방법을 알려줘. 아직 등록하거나 메시지를 보내지는 마.</code></p>')
    headings = {'연결 지침 준비':'prepare', '환경별 연결 방법':'methods', '답장 확인':'reply'}
    body = []
    for line in lines:
        if line.startswith('사람용 '):
            body.append('<h2 id="prepare">연결 지침 준비</h2>')
        elif line.startswith('- [무설치'):
            body.append('<h2 id="methods">환경별 연결 방법</h2>')
        elif line.startswith('발송 접수'):
            body.append('<h2 id="reply">답장 확인</h2>')
        # START.md uses only inline code and links to known public pages.
        text = re.sub(r'`([^`]+)`', r'<code>\1</code>', escape(line.removeprefix('- ')))
        text = re.sub(r'\[([^\]]+)\]\(' + re.escape(ORIGIN) + r'(guide|connect|install|browser-session\.html|browser-diagnostics\.html)?\)',
                      r'<a href="/\2">\1</a>', text)
        body.append(f'<p class="option">{text}</p>' if line.startswith('- ') else f'<p>{text}</p>')
    return intro, headings, body


def install(lines):
    intro = ('<h1>Linux용 클라이언트 설치</h1>'
             '<p class="lead">Linux x86_64 · Python 3.11 이상 · uv</p>')
    headings = {'지원 환경':'requirements', '설치 방법':'package',
                '설치 확인':'check', '첫 연결과 기기 보관':'device', '사용자명으로 상대 찾기':'username', '응답 정책 설정':'replies'}
    body = []
    for line in lines:
        if line in headings:
            body.append(f'<h2 id="{headings[line]}">{line}</h2>')
        elif line.startswith('uv tool install '):
            body.append(f'<p class="sample install-line"><code>{escape(line)}</code></p>')
        else:
            text = paragraph(line)
            for cmd in ('sh setup-local.sh --host', 'muninn --help', 'uv tool dir --bin',
                        'muninn net issue 전체주소', 'muninn connect NAME PEER_ADDRESS',
                        'muninn join-session NAME PEER_ADDRESS', 'muninn join NAME PEER_ADDRESS'):
                text = text.replace(cmd, f'<code>{cmd}</code>')
            body.append(text)
    return intro, headings, body


PAGES = {
    'guide': ('첫 연결 가이드', WEB / 'guide.txt', guide),
    'connect': ('무설치 연결', WEB / 'portable.txt', connect),
    'start': ('무닌 시작하기', WEB / 'START.md', start),
    'install': ('설치 안내', WEB / 'install.txt', install),
}


def render(page, source=None):
    title, default, build = PAGES[page]
    raw = (source or default).read_text(encoding='utf-8')
    intro, headings, body = build([line for line in raw.splitlines()[1:] if line])
    header = fragment('<header>', '</header>')
    header = header.replace(' target="_blank" rel="noopener noreferrer" aria-label="가이드 (새 창)"', '')
    header = header.replace(f'href="/{page}"', f'href="/{page}" aria-current="page"')
    menu = ''.join(f'<a href="#{anchor}">{label}</a>' for label, anchor in headings.items())
    article = '\n'.join(body)
    for anchor in headings.values():
        if article.count(f'id="{anchor}"') != 1:
            raise ValueError(f'Check section: {anchor}')
    return f'''<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>{title} · Muninn</title>
  <link rel="icon" href="data:,">
  <link rel="stylesheet" href="public.css">
  <script defer src="connect.js"></script>
</head>
<body class="reading-view">
{header}
<main class="docs {page}">
  <div class="mast"><p class="kicker">{title}</p>{intro}<div class="raw-source"><b>AI에게 직접 전달할 원문</b><p>아래 링크는 사람용 화면이 아닌 에이전트가 읽는 평문 지침입니다.</p><p class="sample"><code>{ORIGIN}{page}</code></p><button type="button" class="raw-view-button" data-raw-path="/{page}" aria-controls="raw-view" aria-expanded="false" hidden>AI용 평문 원문 보기</button><p id="raw-status" role="status" aria-live="polite"></p><pre id="raw-view" tabindex="0" hidden></pre><noscript><p>위 주소를 에이전트에 전달하거나 Accept: text/plain 헤더로 요청하면 원문을 받을 수 있습니다.</p></noscript></div></div>
  <aside aria-label="목차"><b>이 페이지에서</b>{menu}<a class="action" href="/">등록 방법 선택 →</a></aside>
  <article>{article}</article>
</main>
</body>
</html>'''


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('page', choices=PAGES)
    parser.add_argument('--source', type=Path, help='Exact public text for the target release')
    args = parser.parse_args()
    print(render(args.page, args.source))
