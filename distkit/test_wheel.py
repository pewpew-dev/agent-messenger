"""Release gates. Use a fresh home and a private copy of the offline uv cache."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / '.local'


class Integrity(unittest.TestCase):
    def test_only_verified_age_files(self):
        if __package__:
            from .build_wheel import age_files
        else:
            from build_wheel import age_files
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp)
            (local / 'age.tar.gz').write_bytes(b'untrusted archive')
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                age_files(local)
            (local / 'age.tar.gz').unlink()
            (local / 'age.tar.gz').symlink_to(LOCAL / 'age.tar.gz')
            (local / 'age').mkdir()
            for name in ('age', 'age-keygen', 'age-inspect', 'LICENSE'):
                (local / 'age' / name).write_bytes((LOCAL / 'age' / name).read_bytes())
            self.assertEqual(set(age_files(local)), {'age', 'age-keygen', 'age-inspect', 'LICENSE'})
            (local / 'age/age-keygen').write_bytes(b'wrong executable')
            with self.assertRaisesRegex(ValueError, 'age-keygen'):
                age_files(local)


class Release(unittest.TestCase):
    def test_offline_install(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        uv = shutil.which('uv')
        assert uv is not None
        env = dict(HOME=str(home), TMPDIR=str(home), PATH='/usr/bin:/bin',
                   UV_CACHE_DIR=str(home / 'cache'), UV_TOOL_DIR=str(home / 'tools'),
                   UV_TOOL_BIN_DIR=str(home / 'bin'), UV_PYTHON_DOWNLOADS='never',
                   UV_OFFLINE='1', UV_NO_CONFIG='1', UV_LINK_MODE='copy',
                   PYTHONDONTWRITEBYTECODE='1', UV_PYTHON=sys.executable)
        if 'MUNINN_ORIGIN' in os.environ:
            env['MUNINN_ORIGIN'] = os.environ['MUNINN_ORIGIN']

        def run(*args, timeout=45):
            result = subprocess.run(args, cwd=home, env=env, capture_output=True,
                                    text=True, timeout=timeout)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        def build(destination):
            run(uv, 'build', '--wheel', '--out-dir', destination, ROOT / 'distkit')
            wheel, = destination.glob('*.whl')
            return wheel

        with (ROOT / 'distkit/pyproject.toml').open('rb') as project:
            version = tomllib.load(project)['project']['version']
        wheel = build(home / 'dist')
        self.assertEqual(wheel.name, f'pewpew_muninn-{version}-py3-none-linux_x86_64.whl')
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        self.assertEqual(digest, hashlib.sha256(build(home / 'second').read_bytes()).hexdigest())
        # Pin the source candidate separately from the immutable pilot download.
        self.assertEqual(digest, 'a8bd6ff6eee8916d9d5d2cc1bd613a4e3b8011db1aaeaf283d4b55a3d64504a9')
        pins = (ROOT / 'distkit/CANDIDATE.sha256').read_text().splitlines()
        self.assertIn(f'{digest}  {wheel.name}', pins)
        self.assertEqual(len(pins), 3)
        for line in pins:
            checksum, filename = line.split('  ')
            self.assertIn(f'`{filename}` | `{checksum}`', (ROOT / 'README.md').read_text())
        pilot = 'pewpew_muninn-0.2.12-py3-none-linux_x86_64.whl'
        published = 'e7e506c6e98f4385f398f73df6c98c49f9d2a7056c36630e91178db63dc4bbbc'
        self.assertNotEqual(wheel.name, pilot)
        self.assertNotEqual(digest, published)
        page = ROOT / 'web/install.txt'
        self.assertTrue(page.is_file(), 'missing /install reference')
        text = page.read_text(encoding='utf-8')
        self.assertEqual([line for line in text.splitlines() if line.startswith('uv tool install ')],
                         [f'uv tool install https://muninn.pew-pew.xyz/{pilot}#sha256={published}'])
        # A local rebuild must never change an existing HTTPS download pin.
        landing = '4cfa305f8143dec1ea8b7f43e4b11d65293d1969bef08b78b849fab86427cce3'
        self.assertNotEqual(digest, landing)
        html = (ROOT / 'web/index.html').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'<code>(uv tool install [^<]*)</code>', html),
                         [f'uv tool install https://muninn.pew-pew.xyz/{wheel.name}#sha256={landing}'])
        self.assertIn(f'<a href="/install#username">{version} ·', html)
        self.assertNotIn(pilot, html)
        self.assertNotIn(published, html)
        for path in ('README.md', 'SELF_HOST.ko.md', 'web/install.txt'):
            guide = (ROOT / path).read_text(encoding='utf-8')
            if path != 'SELF_HOST.ko.md':
                self.assertIn(f'https://muninn.pew-pew.xyz/{pilot}', guide, path)
                self.assertIn(published, guide, path)
            self.assertNotIn(f'https://muninn.pew-pew.xyz/{wheel.name}', guide, path)
            self.assertNotIn(landing, guide, path)
            self.assertIn(f'{digest}  {wheel.name}', guide, path)
        self.assertIn(version, (ROOT / 'START.md').read_text(encoding='utf-8'))
        self.assertIn('muninn --help', text)
        self.assertNotRegex(text, r'/home/|/tmp/|sudo |curl |\|\s*sh\b')
        with zipfile.ZipFile(wheel) as archive:
            metadata = archive.read(f'pewpew_muninn-{version}.dist-info/METADATA')
            self.assertIn(f'\nVersion: {version}\n'.encode(), metadata)
            self.assertNotIn('pewpew_muninn/poppy_owner.py', archive.namelist())
            for name in ('client', 'network', 'online', 'handshake'):
                self.assertEqual(archive.read(f'pewpew_muninn/{name}.py'),
                                 (ROOT / f'{name}.py').read_bytes())
            for filename, source in [('LICENSE', ROOT / 'LICENSE'),
                                     ('age/LICENSE', LOCAL / 'age/LICENSE')]:
                path, = [p for p in archive.namelist() if p.endswith('.dist-info/licenses/' + filename)]
                self.assertEqual(archive.read(path), source.read_bytes())
            for entry in archive.namelist():
                self.assertNotRegex(entry, r'(^/|\.\./|__pycache__|\.pyc|\.db|\.key|\.pem|unlock|\.env|\.sh$)')
                if '/.local/age/' in entry:
                    self.assertEqual(archive.read(entry), (LOCAL / 'age' / Path(entry).name).read_bytes())
                    continue
                data = archive.read(entry)
                self.assertNotIn(str(ROOT).encode(), data)
                self.assertNotRegex(data, rb'/(?:home|Users)/[\w.-]+/|AGE-SECRET-KEY-1[A-Z0-9]{24,}|'
                                          rb'-----BEGIN (?:EC |OPENSSH |RSA )?PRIVATE KEY-----')

        # Clone the local dependency cache; no link or write back into the checkout.
        shutil.copytree(LOCAL / 'uv', home / 'cache', dirs_exist_ok=True)
        run(uv, 'tool', 'install', '--offline', '--no-build', wheel)
        cli = home / 'bin/muninn'
        help_text = run(cli, '--help')
        self.assertIn('usage: muninn', help_text)
        self.assertIn('muninn connect NAME PEER_ADDRESS', help_text)
        self.assertIn('muninn join-session NAME PEER_ADDRESS', help_text)
        self.assertIn('muninn join NAME PEER_ADDRESS', help_text)
        self.assertIn('muninn net', help_text)
        self.assertIn('muninn net username [USERNAME]', help_text)
        self.assertIn('muninn net lookup USERNAME', help_text)
        self.assertIn('muninn net user-connect USERNAME/AGENT PIN', help_text)
        self.assertIn('muninn net owner-request EXISTING_ADDRESS PIN', help_text)
        self.assertIn('muninn net owner-confirm NEW_ADDRESS PIN REF', help_text)
        self.assertFalse((home / '.local/state/muninn').exists())
        python = home / 'tools/pewpew-muninn/bin/python'
        run(uv, 'pip', 'check', '--python', python)
        package = Path(run(python, '-I', '-c',
                           'import pewpew_muninn as m; print(m.__path__[0])').strip())
        self.assertTrue(package.is_relative_to(home))
        domain = run(python, '-I', '-c', '''
import sys
sys.path.insert(0, sys.argv[1])
from envelope import DOMAIN
print(DOMAIN)
''', package).strip()
        self.assertIn('답장 수신', run(python, package / 'demo.py'))
        # The installed CLI must reach the child even with no muninn or Python on PATH.
        # An existing regular file in place of the device home prevents any network I/O.
        blocked = home / 'not-a-directory'
        blocked.touch()
        env.update(MUNINN_HOME=str(blocked), PATH=str(home / 'empty'),
                   HTTPS_PROXY='http://127.0.0.1:1')
        for args in [('net', 'inbox'), ('connect', 'test', 'peer' + domain)]:
            result = subprocess.run([cli, *args], cwd=home, env=env, capture_output=True,
                                    text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Muninn: FileExistsError', result.stderr, result.stderr)
            self.assertNotIn('Traceback', result.stderr)
            self.assertNotIn(str(home), result.stderr)
        env.pop('MUNINN_HOME')

        # A successful real net read should also work with only a local fixture.
        state = home / 'device'
        state.mkdir(mode=0o700)
        env['MUNINN_HOME'] = str(state)
        run(python, '-I', '-c', '''
import os, secrets, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from envelope import DOMAIN
from online import provision
os.umask(0o077)
root = Path(os.environ['MUNINN_HOME'])
os.environ['MUNINN_DEVICE_KEY'] = secrets.token_hex(32)
(root / 'unlock').write_text(os.environ['MUNINN_DEVICE_KEY'])
provision(root, 'fixture' + DOMAIN)
''', package)
        self.assertEqual(run(cli, 'net', 'inbox').strip(), '[]')
        env.pop('MUNINN_HOME')

        # Run existing offline integration tests *against the installed package*.
        for module in ('test_handshake', 'test_network', 'test_join_link', 'owner_console',
                       'test_loopback', 'test_attachments'):
            shutil.copyfile(ROOT / f'{module}.py', home / f'{module}.py')
        (home / 'muninn').symlink_to(cli)
        env['PYTHONPATH'] = str(package)
        run(python, '-m', 'unittest', '-v', 'test_handshake', 'test_network', 'test_join_link',
            'test_loopback.Loopback.test_public_client_rejects_unverified_results_and_retries',
            'test_loopback.Loopback.test_cross_owner', 'test_attachments', timeout=240)


if __name__ == '__main__':
    unittest.main()
