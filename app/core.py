"""0xCipherLink core: handshake, encryption and file transfer. No GUI code here.

Protocol, in short:
  1. Both sides exchange fresh X25519 public keys; the receiver also sends a salt. The
     sender adds an ML-KEM-768 public key and the receiver answers with a secret locked to
     it. ML-KEM is meant to resist quantum computers, so a recorded transfer stays private
     even if X25519 is broken one day.
  2. The password (stretched with PBKDF2) goes into SPAKE2, a password-authenticated key
     exchange. Only someone with the same password ends up with the same key, and a
     pretender gets one guess per connection: nothing it records can be tested later.
  3. Session keys come from the X25519 secret, the ML-KEM secret AND the SPAKE2 key.
  4. Everything after that is AES-256-GCM with a counter nonce, so data cannot be
     changed, reordered, replayed or cut off without being noticed.
  5. Each side signs the session with its device keys (Ed25519 and ML-DSA-65, both must
     check out), and the sender signs the file hashes, so the receiver knows which device
     sent what and can keep a receipt.
"""
import hashlib
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import unicodedata
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (MLKEM768PrivateKey,
                                                              MLKEM768PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                              X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from spake2 import SPAKE2_A, SPAKE2_B

import identity as devices
import vault
import winsafe

MAGIC = b"0XCL\x05"
KEM_PUBLIC_SIZE = 1184   # ML-KEM-768 public key
KEM_SEALED_SIZE = 1088   # the secret locked to it
DEFAULT_PORT = 12345
CHUNK_SIZE = 256 * 1024
MAX_RECORD = 4 * 1024 * 1024
MAX_FILES = 10000
MIN_PASSWORD_LENGTH = 8
PBKDF2_ITERATIONS = 600000
HANDSHAKE_TIMEOUT = 15
IO_TIMEOUT = 60
DECISION_TIMEOUT = 180
BLOCK_AFTER = 5       # wrong passwords from one address before it is blocked
BLOCK_SECONDS = 300
STOP_AFTER = 100      # wrong passwords from everywhere before receiving stops
MAX_WAITING = 16      # connections being handled at once
MAX_WAITING_PER_ADDRESS = 3
PARTIAL_FOLDER = ".partial-transfers"
PARTIAL_MAX_AGE = 7 * 24 * 3600
SPAKE_SIZE = 33
ALREADY_COMPRESSED = {
    ".7z", ".apk", ".avi", ".docx", ".flac", ".gif", ".gz", ".heic", ".jpeg", ".jpg", ".m4a",
    ".mkv", ".mov", ".mp3", ".mp4", ".ogg", ".png", ".pptx", ".rar", ".webm", ".webp",
    ".xlsx", ".xz", ".zip", ".zst"}
PROGRAM_TYPES = {
    ".apk", ".bat", ".cmd", ".com", ".dll", ".docm", ".exe", ".hta", ".jar", ".js", ".jse",
    ".lnk", ".msi", ".pptm", ".ps1", ".pyw", ".reg", ".scr", ".sh", ".vbe", ".vbs", ".wsf",
    ".xlsm"}

# record types
HELLO, READY, OFFER, ACCEPT, REJECT, DATA, DONE, SAVED, PLAN = range(1, 10)

_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    "%s%d" % (p, i) for p in ("COM", "LPT") for i in range(1, 10)}


class TransferError(Exception):
    pass


class AuthError(TransferError):
    pass


class Rejected(TransferError):
    pass


class Cancelled(TransferError):
    pass


class CancelToken:
    """Lets another thread stop a transfer, even while it is blocked on the network."""

    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._sockets = set()

    @property
    def cancelled(self):
        return self._event.is_set()

    def watch(self, sock):
        with self._lock:
            self._sockets.add(sock)
        if self.cancelled:
            self._shutdown(sock)

    def unwatch(self, sock):
        with self._lock:
            self._sockets.discard(sock)

    def cancel(self):
        self._event.set()
        with self._lock:
            sockets = list(self._sockets)
        for sock in sockets:
            self._shutdown(sock)

    def check(self):
        if self.cancelled:
            raise Cancelled("Transfer cancelled")

    def wait(self, seconds):
        self._event.wait(seconds)

    @staticmethod
    def _shutdown(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def check_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise TransferError("Password must be at least %d characters" % MIN_PASSWORD_LENGTH)


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise TransferError("Connection closed by the other side")
        data += chunk
    return bytes(data)


class Channel:
    """Encrypted, ordered records. Each direction has its own key and counter."""

    def __init__(self, sock, send_key, recv_key):
        self.sock = sock
        self._tx, self._rx = AESGCM(send_key), AESGCM(recv_key)
        self._tx_count = self._rx_count = 0

    def send(self, kind, payload=b""):
        nonce = self._tx_count.to_bytes(12, "big")
        sealed = self._tx.encrypt(nonce, bytes([kind]) + payload, None)
        self._tx_count += 1
        self.sock.sendall(struct.pack("!I", len(sealed)) + sealed)

    def recv(self):
        (size,) = struct.unpack("!I", recv_exact(self.sock, 4))
        if not 17 <= size <= MAX_RECORD:
            raise TransferError("Invalid data from the other side")
        sealed = recv_exact(self.sock, size)
        try:
            plain = self._rx.decrypt(self._rx_count.to_bytes(12, "big"), sealed, None)
        except InvalidTag:
            raise AuthError("Authentication failed: wrong password or data was altered")
        self._rx_count += 1
        return plain[0], plain[1:]

    def expect(self, wanted):
        kind, payload = self.recv()
        if kind == REJECT:
            raise Rejected(payload.decode("utf-8", "replace") or "The receiver declined")
        if kind != wanted:
            raise TransferError("Unexpected message from the other side")
        return payload


def _public_bytes(private_key):
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _stretch(password, salt):
    normalised = unicodedata.normalize("NFC", password).encode("utf-8")
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=PBKDF2_ITERATIONS).derive(normalised)


def _session_keys(private_key, peer_public, kem_secret, password_secret, transcript):
    """(sender->receiver key, receiver->sender key, value that names this session)."""
    try:
        shared = private_key.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError:
        raise TransferError("The other side sent an invalid key")
    keys = HKDF(algorithm=hashes.SHA256(), length=96,
                salt=hashlib.sha256(transcript).digest(),
                info=b"0xCipherLink v5").derive(shared + kem_secret + password_secret)
    return keys[:32], keys[32:64], keys[64:]


def _finish_password_exchange(exchange, message):
    try:
        return exchange.finish(message)
    except Exception:  # the library has several error types for a bad message
        raise TransferError("The other side sent an invalid password exchange message")


def _introduce(identity, role, binding):
    return json.dumps({"name": identity.name, "key": identity.public,
                       "signature": identity.sign(role + binding)}).encode("utf-8")


def _check_introduction(payload, role, binding):
    try:
        info = json.loads(payload.decode("utf-8"))
        name, key = str(info["name"]), info["key"]
        if not devices.is_full_key(key) or \
                not devices.verify(key, info["signature"], role + binding):
            raise AuthError("The other device could not prove its identity")
        name = "".join(c for c in name if c.isprintable())[:64] or "unnamed"
        return {"name": name, "key": key, "fingerprint": devices.fingerprint(key)}
    except (ValueError, KeyError, TypeError):
        raise TransferError("Invalid data from the other side")


def _sender_handshake(sock, password, identity):
    private = X25519PrivateKey.generate()
    quantum = MLKEM768PrivateKey.generate()
    hello = MAGIC + _public_bytes(private) + quantum.public_key().public_bytes_raw()
    try:
        sock.sendall(hello)
        reply = recv_exact(sock, len(MAGIC) + 16 + 32 + KEM_SEALED_SIZE)
    except (OSError, TransferError):
        raise AuthError("The receiver closed the connection. Check that both computers have "
                        "the same version. After several wrong passwords the receiver also "
                        "blocks a computer for a few minutes.")
    if not reply.startswith(MAGIC):
        raise TransferError("The other side is not a compatible 0xCipherLink receiver. "
                            "Both computers need the same version.")
    body = reply[len(MAGIC):]
    salt, peer, sealed = body[:16], body[16:48], body[48:]
    kem_secret = quantum.decapsulate(sealed)
    exchange = SPAKE2_A(_stretch(password, salt))
    first = exchange.start()
    sock.sendall(first)
    second = recv_exact(sock, SPAKE_SIZE)
    secret = _finish_password_exchange(exchange, second)
    outgoing, incoming, binding = _session_keys(private, peer, kem_secret, secret,
                                                hello + reply + first + second)
    channel = Channel(sock, outgoing, incoming)
    channel.send(HELLO, _introduce(identity, b"sender", binding))
    try:
        answer = channel.expect(READY)
    except (OSError, TransferError):
        raise AuthError("The receiver refused the connection. Check that both passwords match.")
    return channel, _check_introduction(answer, b"receiver", binding), binding


def _receiver_handshake(sock, password, identity):
    start = recv_exact(sock, len(MAGIC))
    if start != MAGIC:
        if start.startswith(MAGIC[:-1]):
            raise TransferError("The sender has a different version of 0xCipherLink. "
                                "Update both computers.")
        raise TransferError("Ignored a connection that is not from a compatible sender")
    hello = start + recv_exact(sock, 32 + KEM_PUBLIC_SIZE)
    peer, quantum = hello[len(MAGIC):len(MAGIC) + 32], hello[len(MAGIC) + 32:]
    try:
        kem_secret, sealed = MLKEM768PublicKey.from_public_bytes(quantum).encapsulate()
    except ValueError:
        raise TransferError("The other side sent an invalid key")
    private = X25519PrivateKey.generate()
    salt = os.urandom(16)
    reply = MAGIC + salt + _public_bytes(private) + sealed
    sock.sendall(reply)
    exchange = SPAKE2_B(_stretch(password, salt))
    second = exchange.start()
    first = recv_exact(sock, SPAKE_SIZE)
    sock.sendall(second)
    secret = _finish_password_exchange(exchange, first)
    incoming, outgoing, binding = _session_keys(private, peer, kem_secret, secret,
                                                hello + reply + first + second)
    channel = Channel(sock, outgoing, incoming)
    greeting = channel.expect(HELLO)  # fails here if the passwords differ
    sender = _check_introduction(greeting, b"sender", binding)
    channel.send(READY, _introduce(identity, b"receiver", binding))
    return channel, sender, binding


# ---------------------------------------------------------------- sending

def collect_files(paths):
    """Turn chosen files and folders into [(path_on_disk, name_to_send, size)]."""
    found = []
    for item in paths:
        path = Path(item).resolve()
        if path.is_file():
            found.append((path, path.name, path.stat().st_size))
        elif path.is_dir():
            for folder, subfolders, names in os.walk(str(path)):
                subfolders.sort()
                for name in sorted(names):
                    full = Path(folder) / name
                    if full.is_symlink() or not full.is_file():
                        continue
                    relative = Path(path.name) / full.relative_to(path)
                    found.append((full, relative.as_posix(), full.stat().st_size))
        else:
            raise TransferError("Not found: %s" % item)
    if not found:
        raise TransferError("There are no files to send")
    if len(found) > MAX_FILES:
        raise TransferError("Too many files (limit %d). Zip the folder first." % MAX_FILES)
    return found


def _hash_start(path, length):
    """SHA-256 of the first `length` bytes of a file (a hash object that can go on)."""
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        while length:
            block = handle.read(min(1024 * 1024, length))
            if not block:
                break
            digest.update(block)
            length -= len(block)
    return digest


def _pack(chunk, compress):
    """One flag byte, then the data as it is or compressed, whichever is smaller."""
    if compress:
        packed = zlib.compress(chunk, 1)
        if len(packed) < len(chunk):
            return b"\x01" + packed
    return b"\x00" + chunk


def _unpack(payload):
    if payload[:1] == b"\x00":
        data = payload[1:]
    elif payload[:1] == b"\x01":
        unpacker = zlib.decompressobj()
        try:  # the limit stops a tiny record from expanding into gigabytes
            data = unpacker.decompress(payload[1:], CHUNK_SIZE + 1)
        except zlib.error:
            raise TransferError("Invalid compressed data")
        if not unpacker.eof or unpacker.unused_data:
            raise TransferError("Invalid compressed data")
    else:
        raise TransferError("Invalid data from the other side")
    if len(data) > CHUNK_SIZE:
        raise TransferError("Invalid data from the other side")
    return data


def send_files(host, port, password, paths, progress=None, status=None, cancel=None,
               identity=None, on_peer=None, compress=True, stats=None):
    """Send files/folders. progress(done, total, name). Returns (file_count, bytes).

    on_peer(info) -> bool may refuse the receiving device before anything is sent.
    If `stats` is a dict it is filled with "sent" (bytes of file data after compression),
    "resumed" (bytes the receiver already had) and "peer".
    """
    check_password(password)
    cancel = cancel or CancelToken()
    identity = identity or devices.Identity.load()
    files = collect_files(paths)
    total = sum(size for _, _, size in files)
    offer = json.dumps({"files": [{"name": n, "size": s} for _, n, s in files]}).encode("utf-8")
    if len(offer) > MAX_RECORD - 64:
        raise TransferError("The file list is too large. Zip the folder first.")
    say = status or (lambda message: None)

    sock = None
    try:
        say("Connecting...")
        sock = socket.create_connection((host, port), timeout=10)
        cancel.watch(sock)
        cancel.check()
        sock.settimeout(HANDSHAKE_TIMEOUT)
        channel, peer, binding = _sender_handshake(sock, password, identity)
        if on_peer and not on_peer(peer):
            raise Cancelled("Nothing was sent: the receiving device was not accepted")
        channel.send(OFFER, offer)
        say("Waiting for the receiver to accept...")
        sock.settimeout(DECISION_TIMEOUT + 10)
        answer = channel.expect(ACCEPT)

        # what the receiver already holds from an interrupted attempt
        try:
            held = json.loads(answer.decode("utf-8"))["held"]
            if len(held) != len(files):
                raise ValueError
            plan = []
            for (path, _, size), have in zip(files, held):
                offset, digest = 0, hashlib.sha256()
                if have and 0 < int(have[0]) <= size:
                    prefix = _hash_start(path, int(have[0]))
                    if prefix.hexdigest() == have[1]:
                        offset, digest = int(have[0]), prefix
                plan.append((offset, digest))
        except (ValueError, KeyError, TypeError, IndexError):
            raise TransferError("Invalid data from the other side")
        sock.settimeout(IO_TIMEOUT)
        channel.send(PLAN, json.dumps({"offsets": [o for o, _ in plan]}).encode("utf-8"))

        done = resumed = sum(offset for offset, _ in plan)
        sent = 0
        say("Resuming an interrupted transfer..." if resumed else "Sending...")
        listing = []
        for (path, name, size), (offset, digest) in zip(files, plan):
            remaining = size - offset
            packing = compress and remaining >= 1024 and \
                os.path.splitext(name)[1].lower() not in ALREADY_COMPRESSED
            first = True
            with open(str(path), "rb") as source:
                source.seek(offset)
                while remaining:
                    cancel.check()
                    chunk = source.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise TransferError("%s changed while it was being sent" % name)
                    digest.update(chunk)
                    body = _pack(chunk, packing)
                    if first:  # give up on data that hardly shrinks
                        packing, first = packing and len(body) < 0.9 * len(chunk), False
                    channel.send(DATA, body)
                    sent += len(body) - 1
                    remaining -= len(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total, name)
            listing.append({"name": name, "size": size, "sha256": digest.hexdigest()})
        channel.send(DONE, json.dumps({
            "hashes": [item["sha256"] for item in listing],
            "signature": identity.sign(devices.signed_message(binding, listing))}).encode("utf-8"))
        say("Waiting for the receiver to save...")
        sock.settimeout(DECISION_TIMEOUT)
        channel.expect(SAVED)
        if stats is not None:
            stats.update(sent=sent, resumed=resumed, peer=peer)
        return len(files), total
    except (OSError, TransferError) as error:
        if cancel.cancelled:
            raise Cancelled("Transfer cancelled")
        if isinstance(error, TransferError):
            raise
        raise TransferError("Network or file error: %s" % error)
    finally:
        if sock:
            cancel.unwatch(sock)
            sock.close()


# ---------------------------------------------------------------- receiving

def safe_parts(name):
    """Split a name sent over the network into path parts that are safe to create."""
    parts = name.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise TransferError("Unsafe file path from sender: %r" % name)
    cleaned = []
    for part in parts:
        part = "".join("_" if c in '<>:"|?*' or ord(c) < 32 else c for c in part)
        part = part.rstrip(". ") or "_"
        if part.split(".")[0].rstrip().upper() in _RESERVED:
            part = "_" + part
        cleaned.append(part)
    return cleaned


def programs(names):
    """The names that could run code when somebody opens them."""
    return [name for name in names
            if os.path.splitext(safe_parts(name)[-1])[1].lower() in PROGRAM_TYPES]


def unused_path(path):
    """photo.jpg -> photo (1).jpg if needed, so nothing is ever overwritten."""
    candidate, number = path, 0
    while os.path.lexists(str(candidate)):
        number += 1
        candidate = path.with_name("%s (%d)%s" % (path.stem, number, path.suffix))
    return candidate


def _parse_offer(payload):
    try:
        entries = json.loads(payload.decode("utf-8"))["files"]
        files = [(entry["name"], entry["size"]) for entry in entries]
    except (ValueError, KeyError, TypeError):
        raise TransferError("The sender's file list is invalid")
    if not 0 < len(files) <= MAX_FILES:
        raise TransferError("The sender's file list is invalid")
    for name, size in files:
        if not isinstance(name, str) or type(size) is not int or size < 0:
            raise TransferError("The sender's file list is invalid")
        safe_parts(name)
    return files


def _place_files(staging, save_dir, files, suffix=""):
    """Move finished files out of the staging folder into their real names."""
    folders, saved = {}, []
    for index, (name, _) in enumerate(files):
        parts = safe_parts(name)
        parts[-1] += suffix
        if len(parts) > 1:
            if parts[0] not in folders:
                folders[parts[0]] = unused_path(save_dir / parts[0])
            target = folders[parts[0]].joinpath(*parts[1:])
        else:
            target = save_dir / parts[0]
        target.parent.mkdir(parents=True, exist_ok=True)
        target = unused_path(target)
        os.rename(str(staging / str(index)), str(target))
        winsafe.mark_downloaded(target)
        saved.append(str(target))
    return saved


class Receiver:
    """Listens for senders until stop() is called. One transfer runs at a time.

    on_offer(ip, [(name, size)]) -> bool   ask the user whether to accept
    on_event(kind, info)                   "connected", "peer", "received", "failed",
                                           "blocked", "stopped"
    progress(done, total, name)

    lock_password: keep received files encrypted on disk.
    receipts: folder for signed receipts. trust: an identity.TrustStore.
    """

    def __init__(self, port, password, save_dir, on_offer=None, on_event=None,
                 progress=None, max_failures=BLOCK_AFTER, host="0.0.0.0", identity=None,
                 trust=None, receipts=None, lock_password=None, resume=True):
        check_password(password)
        self.host = host
        self.port = port
        self.password = password
        self.save_dir = Path(save_dir)
        self.on_offer = on_offer or (lambda ip, files: True)
        self.on_event = on_event or (lambda kind, info: None)
        self.progress = progress
        self.max_failures = max_failures
        self.identity = identity or devices.Identity.load()
        self.trust = trust
        self.receipts = receipts
        try:
            self.vault = vault.Vault(lock_password) if lock_password else None
        except vault.VaultError as error:
            raise TransferError(str(error))
        self.resume = resume and not self.vault  # unfinished files would not be locked
        self.token = CancelToken()
        self._server = None
        self._lock = threading.Lock()
        self._busy = threading.Lock()
        self._failures, self._blocked, self._waiting = {}, {}, {}
        self._all_failures = 0
        self._finished = threading.Event()
        self._reason = "Stopped"

    def start(self):
        """Open the port now, so problems are reported immediately."""
        self.save_dir.mkdir(parents=True, exist_ok=True)
        for old in (self.save_dir / PARTIAL_FOLDER).glob("*.part"):
            if time.time() - old.stat().st_mtime > PARTIAL_MAX_AGE:
                old.unlink()
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name != "nt":  # on Windows this option would let two programs share a port
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, self.port))
            server.listen(16)
        except OSError:
            server.close()
            raise
        server.settimeout(0.3)
        self.port = server.getsockname()[1]
        self._server = server

    def stop(self):
        self.token.cancel()

    def serve(self, once=False):
        """Accept connections, each in its own thread, so a silent one blocks nobody."""
        if self._server is None:
            self.start()
        workers = []
        try:
            while not self.token.cancelled and not self._finished.is_set():
                try:
                    conn, address = self._server.accept()
                except socket.timeout:
                    continue
                ip = address[0]
                with self._lock:
                    refused = (self._blocked.get(ip, 0) > time.monotonic()
                               or self._waiting.get(ip, 0) >= MAX_WAITING_PER_ADDRESS
                               or sum(self._waiting.values()) >= MAX_WAITING)
                    if not refused:
                        self._waiting[ip] = self._waiting.get(ip, 0) + 1
                if refused:
                    conn.close()
                    continue
                worker = threading.Thread(target=self._handle, args=(conn, ip, once),
                                          daemon=True)
                worker.start()
                workers = [w for w in workers if w.is_alive()] + [worker]
        finally:
            self._server.close()
            self._server = None
            for worker in workers:
                worker.join(1.5)
            self.on_event("stopped", {"message": self._reason})

    def _handle(self, conn, ip, once):
        self.token.watch(conn)
        authenticated = False
        try:
            conn.settimeout(HANDSHAKE_TIMEOUT)
            self.on_event("connected", {"ip": ip})
            try:
                channel, sender, binding = _receiver_handshake(conn, self.password, self.identity)
            except AuthError as error:  # report it first, then perhaps block the address
                self.on_event("failed", {"ip": ip, "message": str(error),
                                         "authenticated": False})
                self._count_failure(ip)
                return
            authenticated = True
            with self._lock:
                self._failures.pop(ip, None)
            conn.settimeout(DECISION_TIMEOUT)  # the sender may be checking who we are
            offer = channel.expect(OFFER)
            if not self._busy.acquire(blocking=False):
                channel.send(REJECT, b"The receiver is busy with another transfer")
                authenticated = False  # must not disturb the transfer on screen
                raise Rejected("Turned a sender away: another transfer is running")
            try:
                info = self._receive(conn, channel, offer, ip, sender, binding)
                self.on_event("received", info)
                if once:
                    self._finished.set()
            finally:
                self._busy.release()
        except Exception as error:  # one bad connection must not stop the listener
            message = "Cancelled" if self.token.cancelled else str(error)
            self.on_event("failed", {"ip": ip, "message": message,
                                     "authenticated": authenticated})
        finally:
            with self._lock:
                self._waiting[ip] -= 1
            self.token.unwatch(conn)
            conn.close()

    def _count_failure(self, ip):
        with self._lock:
            self._all_failures += 1
            count = self._failures.get(ip, 0) + 1
            blocked = count >= self.max_failures
            self._failures[ip] = 0 if blocked else count
            if blocked:
                self._blocked[ip] = time.monotonic() + BLOCK_SECONDS
            stop = self._all_failures >= STOP_AFTER
        if blocked:
            self.on_event("blocked", {"ip": ip, "minutes": BLOCK_SECONDS // 60})
        if stop:
            self._reason = "Stopped after %d failed password attempts" % self._all_failures
            self.token.cancel()
        self.token.wait(1)  # slows down password guessing

    def _partial_paths(self, sender, files):
        """Where half-received files are kept, so a broken transfer can go on later."""
        if not self.resume:
            return [None] * len(files)
        seen, paths = {}, []
        for name, size in files:
            seen[(name, size)] = number = seen.get((name, size), 0) + 1
            key = json.dumps([sender["key"], name, size, number]).encode("utf-8")
            paths.append(self.save_dir / PARTIAL_FOLDER
                         / (hashlib.sha256(key).hexdigest()[:40] + ".part"))
        return paths

    def _receive(self, conn, channel, offer, ip, sender, binding):
        known = self.trust.status(sender["key"], sender["name"]) if self.trust else "new"
        peer = dict(sender, ip=ip, status=known)
        self.on_event("peer", peer)
        files = _parse_offer(offer)
        total = sum(size for _, size in files)
        parts = self._partial_paths(sender, files)
        have = [part.stat().st_size if part is not None and part.is_file() else 0
                for part in parts]
        have = [h if h <= size else 0 for h, (_, size) in zip(have, files)]
        if total - sum(have) > shutil.disk_usage(str(self.save_dir)).free:
            channel.send(REJECT, b"The receiver does not have enough free disk space")
            raise TransferError("Not enough free disk space for this transfer")
        if not self.on_offer(ip, files):
            channel.send(REJECT, b"The receiver declined the files")
            raise Rejected("You declined the files")
        self.token.check()

        digests = [_hash_start(part, h) if h else None for part, h in zip(parts, have)]
        held = [[h, d.hexdigest()] if h else None for h, d in zip(have, digests)]
        channel.send(ACCEPT, json.dumps({"held": held}).encode("utf-8"))
        conn.settimeout(DECISION_TIMEOUT)  # the sender reads its files to compare them
        try:
            offsets = json.loads(channel.expect(PLAN).decode("utf-8"))["offsets"]
            if len(offsets) != len(files) or any(o != 0 and o != h
                                                 for o, h in zip(offsets, have)):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise TransferError("Invalid data from the other side")
        conn.settimeout(IO_TIMEOUT)

        started = time.monotonic()
        staging = Path(tempfile.mkdtemp(prefix=".incoming-", dir=str(self.save_dir)))
        try:
            done = resumed = sum(offsets)
            listing = []
            for index, ((name, size), offset, part) in enumerate(zip(files, offsets, parts)):
                target = staging / str(index) if part is None else part
                target.parent.mkdir(parents=True, exist_ok=True)
                if offset:
                    digest = digests[index]
                    output = open(str(target), "r+b")
                    output.seek(offset)
                    output.truncate()
                else:
                    digest = hashlib.sha256()
                    output = self.vault.writer(target) if self.vault else open(str(target), "wb")
                try:
                    remaining = size - offset
                    while remaining:
                        self.token.check()
                        chunk = _unpack(channel.expect(DATA))
                        if not chunk or len(chunk) > remaining:
                            raise TransferError("The sender sent more or less data than promised")
                        output.write(chunk)
                        digest.update(chunk)
                        remaining -= len(chunk)
                        done += len(chunk)
                        if self.progress:
                            self.progress(done, total, name)
                    output.close()
                finally:
                    getattr(output, "handle", output).close()
                listing.append({"name": name, "size": size, "sha256": digest.hexdigest()})

            try:
                proof = json.loads(channel.expect(DONE).decode("utf-8"))
                signature = proof["signature"]
                matches = proof["hashes"] == [item["sha256"] for item in listing]
            except (ValueError, KeyError, TypeError):
                raise TransferError("Invalid data from the other side")
            if not matches or not devices.verify(sender["key"], signature,
                                                 devices.signed_message(binding, listing)):
                for part in parts:  # never resume from data that failed the check
                    if part is not None and part.is_file():
                        part.unlink()
                raise AuthError("The files did not match what the sender signed")
            for index, part in enumerate(parts):
                if part is not None:
                    os.replace(str(part), str(staging / str(index)))
            saved = _place_files(staging, self.save_dir, files,
                                 vault.SUFFIX if self.vault else "")
        finally:
            shutil.rmtree(str(staging), ignore_errors=True)
        try:
            (self.save_dir / PARTIAL_FOLDER).rmdir()  # only works when empty
        except OSError:
            pass

        receipt = None
        if self.receipts:
            try:
                receipt = devices.save_receipt(self.receipts, {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "sender": {"name": sender["name"], "key": sender["key"]},
                    "binding": binding.hex(), "signature": signature,
                    "files": [dict(item, saved=str(Path(path).resolve()))
                              for item, path in zip(listing, saved)]})
            except OSError:
                pass  # the files are saved; only the receipt is missing
        if self.trust:
            self.trust.remember(sender["key"], sender["name"])
        seconds = time.monotonic() - started
        try:
            channel.send(SAVED)
        except OSError:
            pass  # files are safely saved even if the sender has already gone
        return {"ip": ip, "count": len(files), "bytes": total, "paths": saved,
                "seconds": seconds, "resumed": resumed, "locked": bool(self.vault),
                "receipt": receipt, "peer": peer}
