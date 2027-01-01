"""Tests for ML-KEM, the "came from outside" mark, sealed keys and hidden file sizes.

Run with:  python -m unittest -v test_security
"""
import os
import socket
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

import core
import identity
import test_cipherlink  # the module, so its tests are not run twice
import vault
import weblink
import winsafe
from test_cipherlink import Proxy

MARK = "[ZoneTransfer]\nZoneId=3\n"


def fake_seal(data):
    return b"SEALED" + bytes(b ^ 0x5A for b in data)


def fake_unseal(blob):
    if not blob.startswith(b"SEALED"):
        raise OSError("not sealed for this account")
    return bytes(b ^ 0x5A for b in blob[6:])


class Helpers(test_cipherlink.TransferTests):
    """TransferTests' setUp, tearDown and helpers, without running its tests a second time."""


for name in [n for n in dir(test_cipherlink.TransferTests) if n.startswith("test_")]:
    setattr(Helpers, name, None)


class QuantumTests(Helpers):
    def test_hello_carries_an_ml_kem_key(self):
        note = self.make("note.txt", b"data")
        proxy = Proxy(self.listen())
        self.send(proxy.port, [note])
        self.assertEqual(proxy.captured[:5], b"0XCL\x04")
        self.assertGreater(len(proxy.captured), 5 + 32 + core.KEM_PUBLIC_SIZE)
        self.assertEqual(self.saved(), ["note.txt"])

    def test_altered_ml_kem_key_stops_the_transfer(self):
        note = self.make("note.txt", b"data")
        proxy = Proxy(self.listen(), flip_at=5 + 32 + 600)
        with self.assertRaises(core.TransferError):
            self.send(proxy.port, [note])
        self.assertEqual(self.saved(), [])

    def test_older_sender_is_told_to_update(self):
        with socket.create_connection(("127.0.0.1", self.listen())) as sock:
            sock.sendall(b"0XCL\x03" + bytes(32))
            self.wait_for("failed")
        message = [info for kind, info in self.events if kind == "failed"][0]["message"]
        self.assertIn("different version", message)


class MarkTests(Helpers):
    def setUp(self):
        super().setUp()
        for patch in (mock.patch.object(winsafe, "WINDOWS", True),
                      mock.patch.object(winsafe, "seal", fake_seal),
                      mock.patch.object(winsafe, "unseal", fake_unseal)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_received_and_unlocked_files_are_marked(self):
        program = self.make("tool.exe", b"MZ program")
        self.send(self.listen(), [program])
        self.wait_for("received")
        self.assertEqual((self.target / "tool.exe:Zone.Identifier").read_text(), MARK)
        self.assertEqual((self.target / "tool.exe").read_bytes(), b"MZ program")

        locked = self.root / "secret.bin.locked"
        writer = vault.Vault("lock-password-1").writer(locked)
        writer.write(b"hidden")
        writer.close()
        opened = vault.Vault("lock-password-1").unlock(locked)
        self.assertEqual(Path(opened + ":Zone.Identifier").read_text(), MARK)


class SealedKeyTests(Helpers):
    def setUp(self):
        super().setUp()
        self.folder = self.root / "keys"
        self.plain = self.folder / "identity.key"
        self.sealed = self.folder / "identity.dpapi"
        # start as "not Windows" so that a plain, old-style key can be made first
        plain = mock.patch.object(winsafe, "WINDOWS", False)
        plain.start()
        self.addCleanup(plain.stop)
        self.patches = [mock.patch.object(winsafe, "WINDOWS", True),
                        mock.patch.object(winsafe, "seal", fake_seal),
                        mock.patch.object(winsafe, "unseal", fake_unseal)]

    def windows(self):
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_old_key_is_sealed_and_device_code_stays(self):
        before = identity.Identity.load(self.folder)  # not Windows: a plain file, as before
        readable = self.plain.read_bytes()
        self.windows()
        after = identity.Identity.load(self.folder)
        self.assertEqual(after.public, before.public)
        self.assertFalse(self.plain.exists())
        self.assertNotIn(readable, self.sealed.read_bytes())
        self.assertEqual(identity.Identity.load(self.folder).public, before.public)

    def test_unopenable_key_is_kept_not_overwritten(self):
        self.windows()
        first = identity.Identity.load(self.folder)
        self.sealed.write_bytes(b"made on another computer")
        second = identity.Identity.load(self.folder)
        self.assertNotEqual(second.public, first.public)
        self.assertEqual((self.folder / "identity.dpapi.unreadable").read_bytes(),
                         b"made on another computer")
        self.assertEqual(identity.Identity.load(self.folder).public, second.public)

    def test_plain_copy_stays_if_windows_cannot_seal(self):
        before = identity.Identity.load(self.folder)
        self.windows()
        with mock.patch.object(winsafe, "seal", side_effect=OSError("no")):
            self.assertEqual(identity.Identity.load(self.folder).public, before.public)
        self.assertTrue(self.plain.exists())

    def test_busy_key_file_is_not_replaced(self):
        before = identity.Identity.load(self.folder)
        saved = self.plain.read_bytes()
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("busy")):
            self.assertNotEqual(identity.Identity.load(self.folder).public, before.public)
        self.assertEqual(self.plain.read_bytes(), saved)

    def test_link_signing_key_is_sealed(self):
        before = weblink.public_bytes(weblink.sender_key(self.folder))
        self.windows()
        self.assertEqual(weblink.public_bytes(weblink.sender_key(self.folder)), before)
        self.assertFalse((self.folder / "link_sender.key").exists())
        self.assertIsInstance(weblink.sender_key(self.folder), ec.EllipticCurvePrivateKey)


@unittest.skipUnless(os.name == "nt", "needs real Windows")
class WindowsProtectionTests(unittest.TestCase):
    def test_seal_and_unseal(self):
        secret = os.urandom(32)
        blob = winsafe.seal(secret)
        self.assertNotIn(secret, blob)
        self.assertEqual(winsafe.unseal(blob), secret)
        with self.assertRaises(OSError):
            winsafe.unseal(blob[:-4] + b"xxxx")


class HiddenSizeTests(unittest.TestCase):
    def test_padded_length(self):
        previous = 0
        sizes = [0, 1, 65535, 65536, 65537, 1000000, 8 * 1024 * 1024 + 1, 48234496,
                 99999999, weblink.MAX_BYTES]
        for size in sizes:
            padded = weblink.padded_length(size)
            self.assertTrue(size <= padded <= weblink.MAX_BYTES, (size, padded))
            self.assertGreaterEqual(padded, previous)
            previous = padded
            if size > 65536:
                self.assertLess((padded - size) / size, 0.125)
        self.assertEqual(weblink.padded_length(1), weblink.padded_length(60000))
        # files that differ a little look the same to the website
        self.assertEqual(weblink.padded_length(48000000), weblink.padded_length(48234000))


if __name__ == "__main__":
    unittest.main()
