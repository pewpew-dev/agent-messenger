"""Private local preference memory; no authentication/task-policy use."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from connection_interview import connection_interview, known_preferences


def interview_memory(flow, scope, operation, answers=None):
    if flow not in ('first', 'add', 'external') or operation not in ('load', 'save'):
        raise ValueError('invalid local preference memory request')
    if not isinstance(scope, dict) or set(scope) - {'device', 'deviceFingerprint', 'peerFingerprint'}:
        raise ValueError('invalid scope')
    device, peer = scope.get('device'), scope.get('peerFingerprint', '')
    if not isinstance(device, str) or not re.fullmatch(r'[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?', device):
        raise ValueError('invalid local device')
    device_pin=scope.get('deviceFingerprint')
    if not isinstance(device_pin,str) or not re.fullmatch(r'[a-f0-9]{64}',device_pin):
        raise ValueError('verified local device fingerprint required')
    if flow == 'external':
        if not isinstance(peer, str) or not re.fullmatch(r'[a-f0-9]{64}', peer):
            raise ValueError('verified peer fingerprint required')
    elif 'peerFingerprint' in scope:
        raise ValueError('unexpected peer')
    home = Path.home()
    st = home.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise ValueError('unsafe home')
    root = home / '.muninn-interview'
    path = root / (hashlib.sha256(f'{flow}\0{device}\0{device_pin}\0{peer}'.encode()).hexdigest()+'.json')

    def verified(path, directory):
        try:
            s = path.lstat()
        except FileNotFoundError:
            return None
        if s.st_uid != os.getuid() or s.st_mode & 0o077 or not (
                stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)):
            raise ValueError('unsafe local preference file')
        return s

    if operation == 'load' and answers is not None:
        raise ValueError('unexpected answers')
    if operation == 'save':
        if connection_interview({'flow': flow, 'answers': answers})['phase'] != 'complete':
            raise ValueError('incomplete preferences')
        root.mkdir(mode=0o700, exist_ok=True)
    previous = {}
    if verified(root, True):
        s = verified(path, False)
        if s:
            if s.st_size > 8192:
                raise ValueError('oversized preferences')
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, encoding='utf8') as fp:
                record = json.load(fp)
            if record.get('version') != 1 or record.get('flow') != flow:
                raise ValueError('invalid preference record')
            previous = record['answers']
            connection_interview({'flow': flow, 'answers': previous})
            previous.pop('starter',None)
    if operation == 'load':
        return dict(page='interview', phase='loaded', flow=flow,
                    text='로컬 선호 불러오기. 실제 권한은 변경하지 않습니다.', localPreferences=previous,known=known_preferences(flow,previous))
    next_answers = {**previous, **{k:v for k,v in answers.items() if v != 'keep' and k != 'starter'}}
    # Starter is a one-time action choice, never persisted.
    connection_interview({'flow':flow,'answers':next_answers})
    fd, tmp = tempfile.mkstemp(dir=root,prefix='.record-')
    try:
        with os.fdopen(fd,'w',encoding='utf8') as fp:
            json.dump(dict(version=1,flow=flow,answers=next_answers),fp,ensure_ascii=False)
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return dict(page='interview',phase='saved',flow=flow,
                text='이 연결의 선호를 비공개 로컬 메모리에 저장했습니다. 실제 권한이나 예약은 변경하지 않았습니다.',
                localPreferences=next_answers,known=known_preferences(flow,next_answers))
