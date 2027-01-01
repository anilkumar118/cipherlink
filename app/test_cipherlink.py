"""Run with:  python -m unittest -v test_cipherlink"""
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path

import core
import discovery
import identity
import vault

vault.ITERATIONS = 1000
core.PBKDF2_ITERATIONS = 1000  # keep the tests fast; the app uses the real value
PASSWORD = "correct-horse-battery"


class Proxy:
    """Sits between sender and receiver to record, alter or cut the traffic."""

    def __init__(self, target_port, flip_at=None, cut_at=None, source="127.0.0.1"):
        self.flip_at, self.cut_at, self.source = flip_at, cut_at, source
        self.captured = bytearray()
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.target_port = target_port
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        client, _ = self.server.accept()
        upstream = socket.create_connection(("127.0.0.1", self.target_port),
                                            source_address=(self.source, 0))
        back = threading.Thread(target=self._pipe, args=(upstream, client, False), daemon=True)
        back.start()
        self._pipe(client, upstream, True)
        back.join()
        for sock in (client, upstream, self.server):
            sock.close()

    def _pipe(self, source, target, from_sender):
        seen = 0
        try:
            while True:
                data = bytearray(source.recv(4096))
                if not data:
                    break
                if from_sender:
                    if self.cut_at is not None and seen + len(data) > self.cut_at:
                        break
                    if self.flip_at is not None and seen <= self.flip_at < seen + len(data):
                        data[self.flip_at - seen] ^= 1
                    self.captured += data
                seen += len(data)
                target.sendall(data)
        except OSError:
            pass
        for sock in (source, target):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.source, self.target = self.root / "source", self.root / "target"
        self.source.mkdir()
        self.events = []
        self.got_event = threading.Condition()
        self.receiver = self.thread = None
        identity.DATA_DIR = self.root / "appdata"  # never touch the real user folder
        self.me = identity.Identity(name="test-sender")

    def tearDown(self):
        if self.receiver:
            self.receiver.stop()
            self.thread.join(5)
        shutil.rmtree(str(self.root), ignore_errors=True)

    def listen(self, **options):
        def on_event(kind, info):
            with self.got_event:
                self.events.append((kind, info))
                self.got_event.notify_all()

        self.receiver = core.Receiver(0, PASSWORD, self.target, on_event=on_event, **options)
        self.receiver.start()
        self.thread = threading.Thread(target=self.receiver.serve, daemon=True)
        self.thread.start()
        return self.receiver.port

    def wait_for(self, kind):
        with self.got_event:
            self.assertTrue(self.got_event.wait_for(
                lambda: any(k == kind for k, _ in self.events), 10), "no %s event" % kind)

    def make(self, name, data):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def saved(self):
        """What the user sees in the save folder (not the half-finished transfers)."""
        names = (p.relative_to(self.target).as_posix() for p in self.target.rglob("*"))
        # a ":" cannot be part of a Windows file name; it is the "from outside" mark
        return sorted(n for n in names
                      if not n.startswith(core.PARTIAL_FOLDER) and ":" not in n)

    def send(self, port, paths, password=PASSWORD, **options):
        options.setdefault("identity", self.me)
        return core.send_files("127.0.0.1", port, password, [str(p) for p in paths], **options)

    def test_files_folder_and_empty_file(self):
        big = os.urandom(20 * 1024 * 1024)
        self.make("big.bin", big)
        self.make("empty.txt", b"")
        self.make("album/a.txt", b"one")
        self.make("album/deep/b.txt", b"two")
        port = self.listen()
        count, total = self.send(port, [self.source / "big.bin", self.source / "empty.txt",
                                        self.source / "album"])
        self.assertEqual((count, total), (4, len(big) + 6))
        self.assertEqual(self.saved(), ["album", "album/a.txt", "album/deep",
                                        "album/deep/b.txt", "big.bin", "empty.txt"])
        self.assertEqual((self.target / "big.bin").read_bytes(), big)

    def test_never_overwrites(self):
        note = self.make("note.txt", b"new")
        folder = self.make("docs/x.txt", b"new").parent
        self.target.mkdir()
        (self.target / "note.txt").write_bytes(b"old")
        (self.target / "docs").mkdir()
        port = self.listen()
        self.send(port, [note, folder])
        self.assertEqual((self.target / "note.txt").read_bytes(), b"old")
        self.assertEqual((self.target / "note (1).txt").read_bytes(), b"new")
        self.assertEqual((self.target / "docs (1)" / "x.txt").read_bytes(), b"new")

    def test_wrong_password(self):
        note = self.make("note.txt", b"data")
        port = self.listen()
        with self.assertRaises(core.AuthError):
            self.send(port, [note], password="not-the-password")
        self.wait_for("failed")
        self.assertEqual(self.saved(), [])

    def test_guessing_blocks_that_address_only(self):
        note = self.make("note.txt", b"data")
        port = self.listen(max_failures=2)
        for _ in range(2):
            with self.assertRaises(core.AuthError):
                self.send(port, [note], password="not-the-password")
        self.wait_for("blocked")
        with self.assertRaises(core.TransferError):
            self.send(port, [note])  # even the right password, from the blocked address
        self.assertEqual(self.saved(), [])
        other = Proxy(port, source="127.0.0.2")  # a different computer still gets in
        self.send(other.port, [note])
        self.assertEqual(self.saved(), ["note.txt"])
        self.assertTrue(self.thread.is_alive())
        self.receiver._blocked["127.0.0.1"] = 0  # the block time has passed
        self.send(port, [note])

    def test_stops_after_very_many_guesses(self):
        note = self.make("note.txt", b"data")
        real, core.STOP_AFTER = core.STOP_AFTER, 2
        try:
            port = self.listen()
            for _ in range(2):
                with self.assertRaises(core.TransferError):
                    self.send(port, [note], password="not-the-password")
            self.wait_for("stopped")
        finally:
            core.STOP_AFTER = real

    def test_silent_connection_blocks_nobody(self):
        note = self.make("note.txt", b"data")
        port = self.listen()
        with socket.create_connection(("127.0.0.1", port)):
            started = time.monotonic()
            self.send(port, [note])
        self.assertLess(time.monotonic() - started, 5)

    def test_second_sender_is_told_the_receiver_is_busy(self):
        note = self.make("note.txt", b"data")
        asked, answer = threading.Event(), threading.Event()

        def decide(ip, files):
            asked.set()
            return answer.wait(10)

        port = self.listen(on_offer=decide)
        first = threading.Thread(target=self.send, args=(port, [note]))
        first.start()
        self.assertTrue(asked.wait(10))
        with self.assertRaisesRegex(core.Rejected, "busy"):
            self.send(port, [note])
        answer.set()
        first.join(10)
        self.wait_for("received")
        self.assertEqual(self.saved(), ["note.txt"])

    def test_replayed_recording_is_refused(self):
        note = self.make("note.txt", b"pay 100")
        port = self.listen()
        proxy = Proxy(port)
        self.send(proxy.port, [note])
        with socket.create_connection(("127.0.0.1", port)) as sock:
            sock.sendall(bytes(proxy.captured))
            self.wait_for("failed")
        self.assertEqual(self.saved(), ["note.txt"])

    def test_devices_are_recognised_and_receipts_checked(self):
        note = self.make("note.txt", b"signed contents")
        trust = identity.TrustStore(self.root / "trust")
        port = self.listen(trust=trust, receipts=self.root / "receipts")
        seen = []
        for _ in range(2):
            stats = {}
            self.send(port, [note], stats=stats)
            seen.append(stats["peer"]["fingerprint"])
        self.assertEqual(seen, [self.receiver.identity.fingerprint] * 2)
        with self.got_event:
            self.got_event.wait_for(lambda: sum(k == "received" for k, _ in self.events) == 2, 10)
        peers = [info for kind, info in self.events if kind == "peer"]
        self.assertEqual([p["status"] for p in peers], ["new", "known"])
        self.assertEqual(peers[0]["fingerprint"], self.me.fingerprint)
        self.assertEqual(trust.status(identity.Identity().public, "test-sender"), "changed")

        receipt = [info for kind, info in self.events if kind == "received"][0]["receipt"]
        result = identity.check_receipt(receipt)
        self.assertTrue(result["genuine"])
        self.assertEqual(result["files"], [("note.txt", "unchanged")])
        (self.target / "note.txt").write_bytes(b"edited afterwards")
        self.assertEqual(identity.check_receipt(receipt)["files"], [("note.txt", "changed")])
        forged = Path(receipt).read_text().replace('"note.txt"', '"other.txt"', 1)
        Path(receipt).write_text(forged)
        self.assertFalse(identity.check_receipt(receipt)["genuine"])

    def test_identity_is_kept(self):
        first = identity.Identity.load(self.root / "me")
        self.assertEqual(identity.Identity.load(self.root / "me").public, first.public)

    def test_sender_can_refuse_the_receiver(self):
        note = self.make("note.txt", b"data")
        asked = []
        port = self.listen(on_offer=lambda ip, files: asked.append(ip) or True)
        with self.assertRaises(core.Cancelled):
            self.send(port, [note], on_peer=lambda peer: False)
        self.assertEqual((asked, self.saved()), ([], []))

    def test_interrupted_transfer_resumes(self):
        first = self.make("first.bin", os.urandom(300000))
        second = self.make("second.bin", os.urandom(4 * 1024 * 1024))
        port = self.listen()
        with self.assertRaises(core.TransferError):
            self.send(Proxy(port, cut_at=2500000).port, [first, second])
        self.wait_for("failed")
        self.assertEqual(self.saved(), [])
        stats = {}
        self.send(port, [first, second], stats=stats)
        self.assertGreater(stats["resumed"], 2000000)
        self.assertEqual((self.target / "second.bin").read_bytes(), second.read_bytes())
        self.assertEqual((self.target / "first.bin").read_bytes(), first.read_bytes())
        self.assertFalse((self.target / core.PARTIAL_FOLDER).exists())

    def test_changed_file_is_not_resumed(self):
        note = self.make("big.bin", os.urandom(4 * 1024 * 1024))
        port = self.listen()
        with self.assertRaises(core.TransferError):
            self.send(Proxy(port, cut_at=2500000).port, [note])
        self.wait_for("failed")
        note.write_bytes(os.urandom(4 * 1024 * 1024))  # same name and size, new contents
        stats = {}
        self.send(port, [note], stats=stats)
        self.assertEqual(stats["resumed"], 0)
        self.assertEqual((self.target / "big.bin").read_bytes(), note.read_bytes())

    def test_compression(self):
        text = self.make("log.txt", b"the same line again and again\n" * 100000)
        noise = self.make("noise.bin", os.urandom(2 * 1024 * 1024))
        port = self.listen()
        stats = {}
        self.send(port, [text], stats=stats)
        self.assertLess(stats["sent"], text.stat().st_size // 20)
        self.assertEqual((self.target / "log.txt").read_bytes(), text.read_bytes())
        self.send(port, [noise], stats=stats)
        self.assertEqual(stats["sent"], noise.stat().st_size)
        self.assertEqual((self.target / "noise.bin").read_bytes(), noise.read_bytes())

    def test_compression_bomb_is_refused(self):
        bomb = b"\x01" + zlib.compress(bytes(50 * 1024 * 1024))
        with self.assertRaises(core.TransferError):
            core._unpack(bomb)

    def test_locked_files(self):
        secret = self.make("plan.txt", b"TOP SECRET PLAN " * 100000)
        port = self.listen(lock_password="lock-password-1")
        self.send(port, [secret])
        self.assertEqual(self.saved(), ["plan.txt.locked"])
        locked = self.target / "plan.txt.locked"
        for path in self.target.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"TOP SECRET", path.read_bytes())
        opened = vault.Vault("lock-password-1").unlock(locked)
        self.assertEqual(Path(opened).read_bytes(), secret.read_bytes())
        with self.assertRaises(vault.VaultError):
            vault.Vault("wrong-password").unlock(locked)
        data = locked.read_bytes()
        for damaged in (data[:-40], data[:200] + bytes([data[200] ^ 1]) + data[201:],
                        data + b"extra"):
            locked.write_bytes(damaged)
            with self.assertRaises(vault.VaultError):
                vault.Vault("lock-password-1").unlock(locked)
        self.assertEqual(self.saved(), ["plan.txt", "plan.txt.locked"])  # no leftovers

    def test_short_password_refused(self):
        with self.assertRaises(core.TransferError):
            core.Receiver(0, "abc", self.target)

    def test_receiver_declines(self):
        note = self.make("note.txt", b"data")
        port = self.listen(on_offer=lambda ip, files: False)
        with self.assertRaises(core.Rejected):
            self.send(port, [note])
        self.assertEqual(self.saved(), [])

    def test_traffic_is_encrypted(self):
        note = self.make("secret-name.txt", b"very secret contents " * 100)
        proxy = Proxy(self.listen())
        self.send(proxy.port, [note])
        self.assertNotIn(b"very secret", proxy.captured)
        self.assertNotIn(b"secret-name", proxy.captured)
        self.assertNotIn(PASSWORD.encode(), proxy.captured)

    def test_tampering_is_detected(self):
        note = self.make("note.bin", os.urandom(1024 * 1024))
        proxy = Proxy(self.listen(), flip_at=500000)
        with self.assertRaises(core.TransferError):
            self.send(proxy.port, [note])
        self.wait_for("failed")
        self.assertEqual(self.saved(), [])

    def test_cut_connection_shows_nothing(self):
        first = self.make("first.bin", os.urandom(300000))
        second = self.make("second.bin", os.urandom(1024 * 1024))
        proxy = Proxy(self.listen(), cut_at=700000)
        with self.assertRaises(core.TransferError):
            self.send(proxy.port, [first, second])
        self.wait_for("failed")
        self.assertEqual(self.saved(), [])

    def test_sender_cancel(self):
        big = self.make("big.bin", os.urandom(8 * 1024 * 1024))
        port = self.listen()
        token = core.CancelToken()
        with self.assertRaises(core.Cancelled):
            self.send(port, [big], cancel=token, progress=lambda *a: token.cancel())
        self.wait_for("failed")
        self.assertEqual(self.saved(), [])

    def test_receiver_stop_mid_transfer(self):
        big = self.make("big.bin", os.urandom(8 * 1024 * 1024))
        port = self.listen(progress=lambda *a: self.receiver.stop())
        with self.assertRaises(core.TransferError):
            self.send(port, [big])
        self.wait_for("stopped")
        self.assertEqual(self.saved(), [])

    def test_garbage_connection_does_not_stop_receiver(self):
        note = self.make("note.txt", b"data")
        port = self.listen()
        for junk in (b"GET / HTTP/1.1\r\n\r\n" + b"x" * 40, core.MAGIC + bytes(32)):
            with socket.create_connection(("127.0.0.1", port)) as sock:
                sock.sendall(junk)
        self.send(port, [note])
        self.assertEqual(self.saved(), ["note.txt"])

    def test_hostile_names(self):
        for bad in ("../evil", "a/../../evil", "/etc/passwd", "a//b", "..\\evil", ""):
            with self.assertRaises(core.TransferError, msg=bad):
                core.safe_parts(bad)
        self.assertEqual(core.safe_parts("C:/x"), ["C_", "x"])
        self.assertEqual(core.safe_parts("CON.txt"), ["_CON.txt"])
        self.assertEqual(core.safe_parts("a?b. "), ["a_b"])

    def test_discovery(self):
        responder = discovery.Responder(4321, "test-box")
        responder.start()
        try:
            self.assertIn(("test-box", 4321), [(n, p) for n, _, p in discovery.discover(1)])
        finally:
            responder.stop()


if __name__ == "__main__":
    unittest.main()
