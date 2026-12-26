"""PyPI builds from the repository root, not the pinned self-hosting target."""
from email.parser import BytesParser
import hashlib
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
STEM = 'pewpew_muninn-0.2.13'
TAG = 'py3-none-manylinux_2_34_x86_64'


class Packaging(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def build(self, kind, source=ROOT):
        result = subprocess.run(['uv', 'build', '--offline', '--python', sys.executable,
                                 '--' + kind, '--out-dir', self.out, source],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_platform(self):
        self.build('wheel')
        wheel, = self.out.glob('*.whl')
        self.assertEqual(wheel.name, f'{STEM}-{TAG}.whl')
        with ZipFile(wheel) as archive:
            self.assertIn(f'Tag: {TAG}\n', archive.read(f'{STEM}.dist-info/WHEEL').decode())
            for name in ('age', 'age-inspect', 'age-keygen'):
                path = f'pewpew_muninn/.local/age/{name}'
                binary = ROOT / '.local/age' / name
                data = archive.read(path)
                self.assertTrue(data == binary.read_bytes())
                self.assertEqual(archive.getinfo(path).external_attr >> 16, 0o100755)
                headers = subprocess.check_output(['readelf', '-hlWdV', binary],
                                                  env=dict(os.environ, LC_ALL='C'), text=True)
                self.assertRegex(headers, r'Machine:\s+Advanced Micro Devices X86-64')
                self.assertNotRegex(headers, r'INTERP|DYNAMIC|NEEDED|GLIBC_')
                for setting in (b'CGO_ENABLED=0', b'GOOS=linux', b'GOARCH=amd64', b'GOAMD64=v1'):
                    self.assertTrue(b'build\t' + setting + b'\n' in data, name)

    def test_listing(self):
        self.build('wheel')
        with ZipFile(next(self.out.glob('*.whl'))) as archive:
            raw = archive.read(f'{STEM}.dist-info/METADATA')
        meta = BytesParser().parsebytes(raw)
        self.assertEqual(meta['Author'], 'Pewpew')
        self.assertEqual(set(meta.get_all('Project-URL', [])), {
            'Homepage, https://muninn.pew-pew.xyz/',
            'Repository, https://github.com/pewpew-dev/agent-messenger'})
        self.assertEqual(meta['Description-Content-Type'], 'text/markdown; charset=UTF-8')
        self.assertEqual(meta['License-Expression'], 'Apache-2.0 AND BSD-3-Clause')
        self.assertEqual(meta.get_all('License-File'), ['LICENSE', 'age/LICENSE'])
        body = raw.split(b'\n\n', 1)[1].decode()
        self.assertEqual(body, (ROOT / 'distkit/PYPI.md').read_text(encoding='utf-8'))
        links = re.findall(r'\]\(([^)]*)\)', body)
        self.assertTrue(links)
        for link in links:
            self.assertTrue(link.startswith('https://'), link)

    def test_self_contained_sdist(self):
        self.build('sdist')
        source = self.out / f'{STEM}.tar.gz'
        with tarfile.open(source) as archive:
            self.assertEqual(len(archive.getnames()), len(set(archive.getnames())))
            for item in archive:
                self.assertTrue(item.isfile() and item.name.startswith(STEM + '/'))
                self.assertNotIn('..', Path(item.name).parts)
                self.assertNotRegex(item.name, r'/\.|\.db|\.key|\.pem|unlock|__pycache__|\.pyc|\.sh$')
            for path, original in [('LICENSE', ROOT / 'LICENSE'), ('age/LICENSE', ROOT / '.local/age/LICENSE')]:
                member = archive.extractfile(f'{STEM}/{path}')
                assert member is not None
                self.assertEqual(member.read(), original.read_bytes())
            metadata = archive.extractfile(f'{STEM}/PKG-INFO')
            assert metadata is not None
            pkg_info = metadata.read()
        self.build('wheel', source)
        wheel = self.out / f'{STEM}-{TAG}.whl'
        with ZipFile(wheel) as archive:
            self.assertEqual(archive.read(f'{STEM}.dist-info/METADATA'), pkg_info)
        rebuilt = hashlib.sha256(wheel.read_bytes()).hexdigest()
        self.out = self.out / 'direct'
        self.build('wheel')
        self.assertEqual(rebuilt, hashlib.sha256((self.out / wheel.name).read_bytes()).hexdigest())
