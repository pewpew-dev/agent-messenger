"""On-disk and CLI checks with disposable lab identities only."""
import json
import os
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from client import Device
from device_storage import StorageError
from lab import AGENTS, init, lab_path

CLI = str(Path(__file__).resolve().with_name('muninn'))
KEY = 'MUNINN_DEVICE_KEY'


class DeviceStorage(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {KEY: secrets.token_hex(32)}))
        self.root = lab_path('test-' + secrets.token_hex(12))
        self.assertFalse(self.root.exists())
        self.addCleanup(lambda: shutil.rmtree(self.root) if self.root.exists() else None)
        self.base = [CLI, '--lab', self.root.name]

    def test_init_requires_key_before_writing(self):
        del os.environ[KEY]
        result = subprocess.run([*self.base, 'init'], text=True, capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn(KEY, result.stderr)
        self.assertFalse(self.root.exists())

    def failed_read(self, expected):
        result = subprocess.run([*self.base, '--device', AGENTS[0], 'inbox'],
                                text=True, capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn(expected, result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        if KEY in os.environ:
            self.assertFalse(os.environ[KEY] in result.stderr)

    def test_wrong_missing_and_malformed_key(self):
        init(self.root)
        folder = self.root / AGENTS[0]
        before = {p: p.read_bytes() for p in folder.iterdir()}
        with patch.dict(os.environ, {KEY: secrets.token_hex(32)}):
            self.failed_read('authentication failed')
            os.environ[KEY] = 'not-hex'
            self.failed_read(KEY)
            del os.environ[KEY]
            self.failed_read(KEY)
        self.assertTrue(before == {p: p.read_bytes() for p in folder.iterdir()})
        with closing(Device(folder, 0)) as device:
            self.assertEqual(device.inbox(), [])

    def test_device_private_keys_never_stored_in_clear(self):
        init(self.root)
        files = [p.read_bytes() for who in AGENTS for p in (self.root / who).rglob('*') if p.is_file()]
        markers = [b'PRIVATE KEY-----', b'AGE-SECRET-KEY', b'"d":', os.environ[KEY].encode(),
                   bytes.fromhex(os.environ[KEY])]
        for marker in markers:
            self.assertFalse(any(marker in data for data in files), 'private material on disk')
        for who in AGENTS:
            with closing(Device(self.root / who, 0)) as device:
                for name in ('tls.key', 'age.key', 'poppy.key', 'signing.key'):
                    encrypted = (device.folder / name).read_bytes()
                    plain = device.vault.read_key(name)
                    self.assertGreater(len(encrypted), len(plain))
                    self.assertFalse(any(plain in data for data in files), name)
                    if name == 'tls.key':
                        key = serialization.load_pem_private_key(plain, password=None)
                        secret = key.private_numbers().private_value.to_bytes(32, 'big')
                    elif name == 'age.key':
                        secret, = [line for line in plain.splitlines() if line.startswith(b'AGE-SECRET-KEY')]
                    else:
                        obj = json.loads(plain)
                        secret = obj.get('key', obj)['d'].encode()
                    self.assertFalse(any(secret in data for data in files), name)

    def test_key_authentication_and_legacy_rejection(self):
        init(self.root)
        folder = self.root / AGENTS[0]
        tls = folder / 'tls.key'
        original = tls.read_bytes()
        for data in (original[:-1], (folder / 'age.key').read_bytes(),
                     (self.root / AGENTS[1] / 'tls.key').read_bytes()):
            tls.write_bytes(data)
            self.failed_read('authentication failed')
        tls.write_bytes(b'legacy fixture')
        self.failed_read('legacy')
        self.assertEqual(tls.read_bytes(), b'legacy fixture')
        tls.write_bytes(original)
        path = folder / 'device.db'
        with closing(sqlite3.connect(path)) as db:
            db.execute('PRAGMA user_version=0')
        before = path.read_bytes()
        self.failed_read('legacy')
        self.assertTrue(path.read_bytes() == before)

    def test_tls_memfd_closed_on_loader_error(self):
        init(self.root)
        descriptors = []

        def fail_load(context, certfile, keyfile):
            self.assertTrue(os.readlink(keyfile).startswith('/memfd:'))
            descriptors.append(int(Path(keyfile).name))
            raise ssl.SSLError('fixture error')

        with patch.object(ssl.SSLContext, 'load_cert_chain', fail_load), self.assertRaises(ssl.SSLError):
            Device(self.root / AGENTS[0], 0)
        with self.assertRaises(OSError):
            os.fstat(descriptors[0])

    def test_invalid_stored_metadata_is_a_storage_error(self):
        init(self.root)
        folder = self.root / AGENTS[0]
        with closing(Device(folder, 0)) as device:
            with device.db:
                device.db.execute('INSERT INTO sent VALUES(?,?,?,?,?,?,?)',
                                  ('mid', b'bad-type', None, device.vault.encrypt(b'test', 'sent.text'),
                                   b'invalid', 0, 'queued'))
            with self.assertRaises(StorageError):
                device.retry('mid')
