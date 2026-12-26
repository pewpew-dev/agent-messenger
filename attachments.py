"""Local attachments. The signed encrypted message authenticates each age file in order."""
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from device_storage import memory_fd
from envelope import age, inspect_body, require

PART = 60 * 1024
LIMIT = 4 * 1024 * 1024
TYPES = {'png':'image/png', 'txt':'text/plain', 'pdf':'application/pdf'}


class FileError(ValueError):
    """Only fixed, user-facing diagnostics."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def describe(name, size):
    if type(size) is not int or not 1 <= size <= LIMIT:
        raise FileError('첨부는 1바이트~4 MiB(4194304바이트)입니다.')
    if not isinstance(name,str) or not re.fullmatch(r'[가-힣a-zA-Z0-9_-][가-힣a-zA-Z0-9_ ()-]{0,89}\.[a-zA-Z]{3}', name):
        raise FileError('파일명은 한글·영숫자·공백·_()- 90자 이내, 확장자는 PNG, TXT, PDF만 가능합니다.')
    mime = TYPES.get(name[-3:].lower())
    if not mime:
        raise FileError('지원 형식: PNG, UTF-8 TXT, PDF')
    return dict(name=name, type=mime, size=size)


def validate(name, data):
    meta = describe(name,len(data))
    if meta['type']=='image/png':
        width,height = (int.from_bytes(data[i:i+4],'big') for i in (16,20))
        if not (data.startswith(b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR') and data.endswith(b'\0\0\0\0IEND\xaeB`\x82')
                and 0 < width <= 8192 and 0 < height <= 8192 and width*height <= 16000000
                and b'acTL' not in data and b'IDAT' in data):
            raise FileError('정적 PNG만 지원합니다. 최대 1600만 화소, 한 변 8192px입니다.')
    elif meta['type']=='application/pdf':
        if not data.startswith(b'%PDF-') or not data.rstrip().endswith(b'%%EOF'):
            raise FileError('PDF 헤더 또는 끝 표시가 올바르지 않습니다.')
    else:
        try:
            text=data.decode('utf-8')
        except UnicodeDecodeError:
            raise FileError('TXT는 UTF-8만 지원합니다.') from None
        if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]',text):
            raise FileError('TXT 제어 문자나 바이너리를 보낼 수 없습니다.')
    return dict(meta,sha256=digest(data))


def read_file(path):
    path=Path(path)
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise FileError('일반 파일만 첨부하세요.')
            describe(path.name,info.st_size)
            return path.name,f.read(LIMIT+1)
    except OSError:
        raise FileError('첨부 파일을 읽지 못했습니다. 심볼릭 링크는 지원하지 않습니다.') from None


def prepare(db, mid, recipient, file):
    name,data=file
    meta=validate(name,data)
    hashes=[]
    for pos in range(0,len(data),PART):
        body=age('age','-r',recipient,data=data[pos:pos+PART])
        inspect_body(body)
        db.execute('INSERT INTO outgoing_parts VALUES(?,?,?)',(mid,len(hashes),body))
        hashes.append(digest(body))
    return dict(meta,parts=hashes)


def upload(device, recipient, mid, expires):
    rows=device.db.execute('SELECT part,body FROM outgoing_parts WHERE mid=? ORDER BY part',(mid,)).fetchall()
    if not rows:
        return 0
    if device.status(mid)['status']=='unknown':
        key=dict(recipient=recipient,mid=mid)
        have=device.api('/chunks/have',key)['have']
        for part,body in rows:
            if part not in have:
                require(int(time.time()) < expires)
                packet=dict(key,part=part,parts=len(rows),body=base64.b64encode(body).decode())
                require(device.api('/chunks/put',packet)=={'part':part})
    return len(rows)


def check_manifest(meta):
    require(type(meta) is dict and set(meta)=={'name','size','type','sha256','parts'})
    require(describe(meta['name'],meta['size'])['type']==meta['type'])
    require(type(meta['parts']) is list and len(meta['parts'])==(meta['size']+PART-1)//PART)
    require(all(re.fullmatch('[0-9a-f]{64}',h) for h in [meta['sha256'],*meta['parts']]))


def local_file(device, sender, mid, meta):
    # Neither sender-controlled path components nor executable extensions.
    name=digest((sender+':'+mid).encode())+'.'+meta['name'][-3:].lower()
    folder=device.folder/'attachments'
    if folder.exists() or folder.is_symlink():
        require(not folder.is_symlink() and folder.is_dir() and folder.stat().st_uid==os.getuid()
                and not folder.stat().st_mode & 0o077)
    return folder/name


def receive(device, sender, mid, meta):
    check_manifest(meta)
    file=local_file(device,sender,mid,meta)
    file.parent.mkdir(mode=0o700,exist_ok=True)
    data=bytearray()
    with memory_fd(device.vault.read_key('age.key')) as fd:
        for i,h in enumerate(meta['parts']):
            row=device.db.execute('SELECT body FROM incoming_parts WHERE sender=? AND mid=? AND part=?',
                                  (sender,mid,i)).fetchone()
            if row and digest(row[0])==h:
                body=row[0]
            else:
                raw=device.api('/chunks/get',dict(sender=sender,mid=mid,part=i))['body']
                require(isinstance(raw,str) and len(raw)<=87384)
                body=base64.b64decode(raw,validate=True)
                require(digest(body)==h)
                with device.db:
                    device.db.execute('INSERT OR REPLACE INTO incoming_parts VALUES(?,?,?,?)',(sender,mid,i,body))
            inspect_body(body)
            os.lseek(fd,0,os.SEEK_SET)
            piece=age('age','-d','-i',f'/proc/self/fd/{fd}',data=body,pass_fds=(fd,))
            require(len(piece)==min(PART,meta['size']-len(data)))
            data.extend(piece)
    require(dict(validate(meta['name'],data),parts=meta['parts'])==meta)
    with tempfile.NamedTemporaryFile(dir=file.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            tmp.replace(file)
        finally:
            tmp.unlink(missing_ok=True)
    return dict(meta,path=str(file))
