"""Locked files: AES-256-GCM encryption for files kept on this computer.

A locked file is a header (two random salts) followed by encrypted records. Each record is
numbered and the last one is marked, so a changed, reordered or shortened file is refused.
If the password is lost, the file cannot be opened: there is no back door.
"""
import os
import struct
import tempfile
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import winsafe

MAGIC = b"0XLOCK1\n"
SUFFIX = ".locked"
RECORD = 256 * 1024
ITERATIONS = 600000
MIN_PASSWORD_LENGTH = 8


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, password):
        if len(password) < MIN_PASSWORD_LENGTH:
            raise VaultError("The lock password must be at least %d characters"
                             % MIN_PASSWORD_LENGTH)
        self._password = unicodedata.normalize("NFC", password).encode("utf-8")
        self._salt = os.urandom(16)
        self._masters = {}

    def _key(self, salt, file_salt):
        if salt not in self._masters:  # the slow step, done once for each batch of files
            self._masters[salt] = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                                             iterations=ITERATIONS).derive(self._password)
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=file_salt,
                    info=b"0xCipherLink locked file").derive(self._masters[salt])

    def writer(self, path):
        """Open a new locked file; write plain data to it and close() it."""
        file_salt = os.urandom(16)
        header = MAGIC + self._salt + file_salt
        key = self._key(self._salt, file_salt)
        handle = open(str(path), "xb")
        handle.write(header)
        return _Writer(handle, AESGCM(key), header)

    def lock_file(self, source, target):
        writer = self.writer(target)
        try:
            with open(str(source), "rb") as handle:
                for block in iter(lambda: handle.read(RECORD), b""):
                    writer.write(block)
            writer.close()
        finally:
            writer.handle.close()

    def read(self, path):
        """Yield the plain data of a locked file, block by block."""
        damaged = VaultError("Wrong password, or the file is damaged")
        with open(str(path), "rb") as handle:
            header = handle.read(len(MAGIC) + 32)
            if len(header) != len(MAGIC) + 32 or not header.startswith(MAGIC):
                raise VaultError("This is not a locked 0xCipherLink file")
            cipher = AESGCM(self._key(header[len(MAGIC):-16], header[-16:]))
            number = 0
            while True:
                prefix = handle.read(4)
                if len(prefix) != 4:
                    raise damaged  # shortened: the last record never came
                (size,) = struct.unpack("!I", prefix)
                if not 17 <= size <= RECORD + 17:
                    raise damaged
                try:
                    plain = cipher.decrypt(number.to_bytes(12, "big"), handle.read(size), header)
                except InvalidTag:
                    raise damaged
                number += 1
                yield plain[1:]
                if plain[0]:
                    if handle.read(1):
                        raise damaged
                    return

    def unlock(self, path, folder=None):
        """Write the plain file next to the locked one (never overwriting) and return it."""
        path = Path(path)
        folder = Path(folder or path.parent)
        name = path.name[:-len(SUFFIX)] if path.name.endswith(SUFFIX) else path.name + ".open"
        handle, temporary = tempfile.mkstemp(prefix=".unlocking-", dir=str(folder))
        try:
            with os.fdopen(handle, "wb") as target:
                for block in self.read(path):
                    target.write(block)
            final, number = folder / name, 0
            while os.path.lexists(str(final)):
                number += 1
                final = folder / ("%s (%d)%s" % (Path(name).stem, number, Path(name).suffix))
            os.rename(temporary, str(final))
            winsafe.mark_downloaded(final)
            return str(final)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)


class _Writer:
    def __init__(self, handle, cipher, header):
        self.handle, self._cipher, self._header = handle, cipher, header
        self._buffer = bytearray()
        self._number = 0

    def write(self, data):
        self._buffer += data
        while len(self._buffer) > RECORD:
            self._record(bytes(self._buffer[:RECORD]), last=False)
            del self._buffer[:RECORD]

    def close(self):
        if not self.handle.closed:
            self._record(bytes(self._buffer), last=True)
            self.handle.close()

    def _record(self, data, last):
        sealed = self._cipher.encrypt(self._number.to_bytes(12, "big"),
                                      bytes([last]) + data, self._header)
        self._number += 1
        self.handle.write(struct.pack("!I", len(sealed)) + sealed)
