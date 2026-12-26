"""Authenticated local storage for Muninn devices, separate from wire encryption."""
import json
import os
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = b'Muninn-device-v1\0'
NONCE_SIZE = 12
LEGACY = 'Unsupported legacy or damaged device storage. Use a new --lab; no migration performed.'


class StorageError(RuntimeError):
    """Local failures must abort sync, not count as invalid incoming mail."""


def device_cipher():
    value = os.environ.get('MUNINN_DEVICE_KEY', '')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', value):
        raise StorageError('Set MUNINN_DEVICE_KEY to 32 random bytes encoded as 64 hex digits.')
    return AESGCM(bytes.fromhex(value))


@contextmanager
def memory_fd(data):
    # ssl and age require paths. Never fall back to a filesystem temporary file.
    if hasattr(os, 'memfd_create'):
        fd = os.memfd_create('muninn')
    else:
        # Some standalone Linux Python builds omit the binding; never use a disk file.
        import ctypes
        try:
            create = ctypes.CDLL(None, use_errno=True).memfd_create
        except AttributeError as exc:
            raise StorageError('Linux memfd is required for device keys.') from exc
        create.argtypes = [ctypes.c_char_p, ctypes.c_uint]
        create.restype = ctypes.c_int
        fd = create(b'muninn', 1)  # MFD_CLOEXEC
        if fd < 0:
            raise StorageError('Cannot create anonymous memory file')
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.seek(0)
        yield stream.fileno()


class DeviceVault:
    def __init__(self, folder, cipher):
        self.folder = folder
        self.cipher = cipher
        # Bind even identically named devices in separate enrollments to their certificate.
        self.context = FORMAT + (folder / 'cert.pem').read_bytes()

    def _aad(self, fields):
        return self.context + json.dumps([self.folder.name, *fields], separators=(',', ':')).encode()

    def encrypt(self, data, *fields):
        nonce = secrets.token_bytes(NONCE_SIZE)
        return FORMAT + nonce + self.cipher.encrypt(nonce, data, self._aad(fields))

    def decrypt(self, data, *fields):
        if not isinstance(data, bytes) or not data.startswith(FORMAT):
            raise StorageError(LEGACY)
        offset = len(FORMAT) + NONCE_SIZE
        try:
            return self.cipher.decrypt(data[len(FORMAT):offset], data[offset:], self._aad(fields))
        except (InvalidTag, ValueError, TypeError) as exc:
            raise StorageError('Device authentication failed. Check MUNINN_DEVICE_KEY and data integrity.') from exc

    def write_key(self, name, data):
        encrypted = self.encrypt(data, 'key', name)
        with (self.folder / name).open('xb') as file:
            file.write(encrypted)

    def read_key(self, name):
        return self.decrypt((self.folder / name).read_bytes(), 'key', name)

    def create_database(self):
        path = self.folder / 'device.db'
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db:
            db.executescript('''
                BEGIN;
                CREATE TABLE contacts (
                    address TEXT PRIMARY KEY, card TEXT NOT NULL, approved INTEGER NOT NULL);
                CREATE TABLE received (
                    sender TEXT, mid TEXT, reply_to TEXT, text BLOB NOT NULL, PRIMARY KEY(sender,mid));
                CREATE TABLE sent (
                    mid TEXT PRIMARY KEY, recipient TEXT, reply_to TEXT, text BLOB NOT NULL,
                    body BLOB NOT NULL, created INTEGER NOT NULL, state TEXT NOT NULL);
                PRAGMA user_version=1;
                COMMIT;
            ''')

    def open_database(self):
        path = self.folder / 'device.db'
        db = sqlite3.connect(path.absolute().as_uri() + '?mode=rw', uri=True)
        try:
            if db.execute('PRAGMA user_version').fetchone() != (1,):
                raise StorageError(LEGACY)
            db.row_factory = sqlite3.Row
            return db
        except Exception:
            db.close()
            raise
