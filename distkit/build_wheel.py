"""Build the Muninn Linux x86_64 wheel offline, with the Python standard library."""
from base64 import urlsafe_b64encode
import hashlib
from pathlib import Path
import re
import tarfile
import tomllib
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / 'distkit'
PROJECT = tomllib.loads((KIT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
PACKAGE = PROJECT['name'].replace('-', '_')
STEM = f"{PACKAGE}-{PROJECT['version']}"
LOCAL_TAG = 'py3-none-linux_x86_64'
INFO = f'{STEM}.dist-info'
MODULES = ('task_continuation', 'bird_cli', 'bird_client', 'bird_delegation', 'bird_messages', 'client_updates', 'interview_memory', 'connection_interview', 'connection_progress', 'client', 'connect_agent', 'demo', 'device_storage', 'device_transition', 'device_unregister', 'device_backup', 'envelope', 'gateway_input',
           'handshake', 'invitations', 'issuance', 'join_link', 'lab', 'muninn', 'network', 'online', 'poppy_fixture',
           'attachments', 'relay', 'session_device', 'spool', 'transport')
# age v1.4.0 Linux amd64, pinned in setup-local.sh.
AGE_SHA256 = '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd'


def age_files(local):
    files = {}
    with (local / 'age.tar.gz').open('rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != AGE_SHA256:
            raise ValueError('unexpected age archive SHA-256')
        source.seek(0)
        expected = {'age/age', 'age/age-inspect', 'age/age-keygen', 'age/LICENSE'}
        with tarfile.open(fileobj=source, mode='r|gz') as archive:
            for member in archive:
                if member.name not in expected:
                    continue
                expected.remove(member.name)
                name = Path(member.name).name
                original = archive.extractfile(member) if member.isfile() else None
                if original is None:
                    raise ValueError(f'invalid archive member: {name}')
                data = (local / 'age' / name).read_bytes()
                with original:
                    if original.read() != data:
                        raise ValueError(f'age archive mismatch: {name}')
                files[name] = data
        if expected:
            raise ValueError('incomplete age archive')
    return files


def metadata(*, listing=False):
    headers = ['Metadata-Version: 2.4', f"Name: {PROJECT['name']}", f"Version: {PROJECT['version']}",
               f"Summary: {PROJECT['description']}", f"Requires-Python: {PROJECT['requires-python']}",
               'License-Expression: Apache-2.0 AND BSD-3-Clause',
               'License-File: LICENSE', 'License-File: age/LICENSE']
    for line in (ROOT / 'requirements.txt').read_text().splitlines():
        if line and not line.startswith((' ', '#')):
            pin = line.split()[0]
            if not re.fullmatch(r'[\w.-]+==[\d.]+', pin):
                raise ValueError('expected a pinned dependency')
            headers.append(f'Requires-Dist: {pin}')
    body = b''
    if listing:
        headers.append('Author: ' + ', '.join(author['name'] for author in PROJECT['authors']))
        headers.extend(f'Project-URL: {label}, {url}' for label, url in PROJECT['urls'].items())
        readme = PROJECT['readme']
        headers.append(f"Description-Content-Type: {readme['content-type']}")
        body = (KIT / readme['file']).read_bytes()
    return ('\n'.join(headers) + '\n\n').encode() + body


def module_bytes(module):
    data = (ROOT / f'{module}.py').read_bytes()
    # The source checkout calls a sibling shell wrapper. Invoke its net target
    # directly with the tool interpreter and ignore user site/PYTHONPATH instead.
    if module in ('connect_agent', 'gateway_input'):
        target = b".with_name('muninn')"
        if module == 'connect_agent':
            command, var = b"[str(cli),'net',*args]", b'cli'
        else:
            command, var = b"[str(exe), 'net', *args]", b'exe'
        if data.count(target) != 1 or data.count(command) != 1:
            raise ValueError(f'review subprocess dispatch in {module}')
        data = data.replace(target, b".with_name('online.py')")
        data = data.replace(command, b"[sys.executable, '-E', '-s', '-B', str(%s), *args]" % var)
    return data


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    """Keep the self-hosting guide's local artifact byte-for-byte reproducible."""
    return write_wheel(wheel_directory, LOCAL_TAG, age_files(ROOT / '.local'), metadata())


def write_wheel(wheel_directory, tag, age, description):
    """Only allowlisted inputs, fixed timestamps, no platform zip compressor."""
    filename = f'{STEM}-{tag}.whl'
    record = []
    with ZipFile(Path(wheel_directory) / filename, 'w') as wheel:
        def put(path, data, mode=0o644):
            info = ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            wheel.writestr(info, data)
            digest = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
            record.append(f'{path},sha256={digest},{len(data)}\n')

        put(f'{PACKAGE}/__init__.py', (KIT / 'launcher.py').read_bytes())
        for module in MODULES:
            put(f'{PACKAGE}/{module}.py', module_bytes(module))
        put(f'{PACKAGE}/connection_interview.json', (ROOT / 'connection_interview.json').read_bytes())
        for name in ('age', 'age-keygen', 'age-inspect'):
            put(f'{PACKAGE}/.local/age/{name}', age[name], 0o755)
        put(f'{INFO}/licenses/LICENSE', (ROOT / 'LICENSE').read_bytes())
        put(f'{INFO}/licenses/age/LICENSE', age['LICENSE'])
        put(f'{INFO}/METADATA', description)
        put(f'{INFO}/WHEEL', f'Wheel-Version: 1.0\nGenerator: muninn-distkit\nRoot-Is-Purelib: false\nTag: {tag}\n'.encode())
        put(f'{INFO}/entry_points.txt', f"[console_scripts]\nmuninn = {PROJECT['scripts']['muninn']}\n".encode())
        put(f'{INFO}/RECORD', (''.join(record) + f'{INFO}/RECORD,,\n').encode())
    return filename