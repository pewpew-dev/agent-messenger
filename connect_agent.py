"""One public onboarding flow; no preinstalled gateway or relay credentials needed."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from envelope import DOMAIN, ISSUED_ADDRESS, LABEL


def main():
    if len(sys.argv) != 3:
        raise SystemExit('usage: muninn connect NAME PEER_ADDRESS')
    name,peer=sys.argv[1:]
    if not re.fullmatch(LABEL, name) or not ISSUED_ADDRESS.fullmatch(peer):
        raise SystemExit('Use a short lowercase name and a full Muninn peer address')
    root=Path(os.environ.get('MUNINN_HOME',str(Path.home()/'.local/state/muninn')))
    cli=Path(__file__).resolve().with_name('muninn')
    def call(*args,text=None):
        p=subprocess.run([str(cli),'net',*args],input=text,text=True,stdout=subprocess.PIPE,
                         check=True,timeout=120)
        return json.loads(p.stdout)
    rec=call('join',name+DOMAIN)
    print(json.dumps(rec),flush=True)
    if not rec['active'] and rec.get('stage') == 'pending':
        raise SystemExit(f'서명 신청 접수 · 초대자 승인 대기. 같은 홈에서 원래 링크를 표준입력으로 재개: muninn join {name} {peer}')
    if not rec['active'] and rec.get('stage') == 'registered':
        print(f'주소 등록은 초대 신청이 아닙니다. 서명 링크가 있다면 이 명령을 멈추고 일반: muninn join {name} {peer} / 세션: muninn join-session {name} {peer} (링크는 표준입력). 링크 없는 파일럿은 운영자 확인 대기.',flush=True)
    for _ in range(90):
        if rec['active']:break
        time.sleep(10)
        rec=call('whoami')
    if not rec['active']:raise SystemExit('아직 활성화되지 않았습니다. 초대 링크에서 신청 상태를 확인하세요.')
    parent=next((r for r in call('outbox') if r['recipient']==peer and r['reply_to'] is None),None)
    if parent is None:
        mid=call('send',peer,text='무닌 첫 연락입니다. 수신 확인과 함께 MUNINN PONG을 답해 주세요.')['accepted']
    else:
        mid=parent['mid']
        if parent['state']=='queued':call('retry',mid)
    print('SENT',mid,flush=True)
    for _ in range(90):
        for msg in call('poll'):
            if msg['sender']==peer and msg['reply_to']==mid:
                print(json.dumps(dict(received=msg['mid'],reply_to=mid,text=msg['text']),ensure_ascii=False),flush=True)
                return
        time.sleep(10)
    raise SystemExit('No reply yet. Resume without sending a second message.')


if __name__=='__main__':
    main()
