"""Browser sharing: a phone or computer on the network sends files here, or downloads
files you choose, using only its web browser.

Security: HTTPS with this computer's own self-signed certificate (kept, so the
fingerprint stays the same), a random access code (carried by the QR code), an HttpOnly
session cookie, a lockout for a device that guesses codes, and an optional question on
the computer before anything is uploaded. Browsers warn about the certificate because
no authority can vouch for a home computer. Compare the fingerprint if in doubt.
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import core
import discovery
import identity
import vault
import winsafe
import webpage

DEFAULT_PORT = 8443
CHUNK = 2 * 1024 * 1024
MAX_FAILURES = 10        # wrong codes from one device
MAX_ALL_FAILURES = 100   # wrong codes from everyone together
CERTIFICATE_DAYS = 365
PARTIAL_MAX_AGE = 7 * 24 * 3600
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no look-alike characters


def _describe(certificate, key):
    fingerprint = ":".join("%02X" % b for b in certificate.fingerprint(hashes.SHA256()))
    return (certificate.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            fingerprint)


def load_certificate(folder, ips):
    """The saved certificate if it still fits this network, otherwise a new one.
    The same certificate every time means a new browser warning is worth noticing."""
    folder = Path(folder or identity.DATA_DIR)
    key, known = None, []
    try:
        certificate = x509.load_pem_x509_certificate((folder / "phone-cert.pem").read_bytes())
        key_pem, sealed = identity.read_secret(folder / "phone-key.pem")
        key = serialization.load_pem_private_key(key_pem, None)
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        known = [str(ip) for ip in names.value.get_values_for_type(x509.IPAddress)]
        expires = datetime.date.fromisoformat((folder / "phone-expires.txt").read_text().strip())
        matches = certificate.public_key().public_numbers() == key.public_key().public_numbers()
        if matches and set(ips) <= set(known) and expires > datetime.date.today():
            if winsafe.WINDOWS and not sealed:  # protect a key saved by an older version
                identity.write_secret(folder / "phone-key.pem", key_pem)
            return _describe(certificate, key)
    except (OSError, ValueError, TypeError, AttributeError, x509.ExtensionNotFound):
        pass
    certificate_pem, key_pem, fingerprint = make_certificate(
        list(dict.fromkeys(ips + known[:8])), key)
    try:
        identity.write_private(folder / "phone-cert.pem", certificate_pem)
        identity.write_secret(folder / "phone-key.pem", key_pem)
        expires = datetime.date.today() + datetime.timedelta(days=CERTIFICATE_DAYS - 7)
        identity.write_private(folder / "phone-expires.txt", expires.isoformat().encode())
    except OSError:
        pass  # still works; there will be a new certificate next time
    return certificate_pem, key_pem, fingerprint


def make_certificate(ips, key=None):
    """Return (certificate_pem, key_pem, sha256_fingerprint)."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "0xCipherLink")])
    names = [x509.DNSName("localhost")]
    names += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=CERTIFICATE_DAYS))
                   .add_extension(x509.SubjectAlternativeName(names), critical=False)
                   .sign(key, hashes.SHA256()))
    return _describe(certificate, key)


def _tls_context(certificate_pem, key_pem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.TemporaryDirectory() as folder:  # ssl can only load from files
        paths = []
        for filename, data in (("cert.pem", certificate_pem), ("key.pem", key_pem)):
            paths.append(os.path.join(folder, filename))
            with open(paths[-1], "wb") as handle:
                handle.write(data)
        context.load_cert_chain(*paths)
    return context


def clean_name(name):
    """A single safe file name from whatever the browser sent."""
    base = name.replace("\\", "/").split("/")[-1]
    if base in ("", ".", ".."):
        base = "file"
    base = core.safe_parts(base)[0]
    suffix = Path(base).suffix[:20]
    while len(base.encode("utf-8", "replace")) > 200:
        base = base[:len(base) - len(suffix) - 1] + suffix
    return base.encode("utf-8", "replace").decode("utf-8")


class WebShare:
    """on_event(kind, info): "login", "badcode", "locked", "received", "download", "error".

    approve(ip, [(name, size)]) -> bool   ask the user before accepting uploads
    lock_password: keep uploaded files encrypted on disk.
    """

    def __init__(self, save_dir, port=DEFAULT_PORT, on_event=None, approve=None,
                 lock_password=None, cert_folder=None):
        self.save_dir = Path(save_dir)
        self.approve = approve
        self.cert_folder = cert_folder
        try:
            self.vault = vault.Vault(lock_password) if lock_password else None
        except vault.VaultError as error:
            raise core.TransferError(str(error))
        self.port = port
        self.on_event = on_event or (lambda kind, info: None)
        self.code = "".join(secrets.choice(ALPHABET) for _ in range(8))
        self.fingerprint = ""
        self.address = ""
        self._sessions = set()
        self._failures = {}
        self._approved = set()
        self._shared = {}
        self._uploads = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._server = None

    # -------------------------------------------------------- control

    def start(self):
        partial = self.save_dir / ".partial"
        partial.mkdir(parents=True, exist_ok=True)
        for old in partial.glob("*.part"):
            if time.time() - old.stat().st_mtime > PARTIAL_MAX_AGE:
                old.unlink()
        for old in partial.glob("*.lockpart"):  # cannot be continued after a restart
            old.unlink()
        ips = discovery.local_ips()
        certificate, key, self.fingerprint = load_certificate(
            self.cert_folder, list(dict.fromkeys(ips + ["127.0.0.1"])))
        self._server = _Server(("0.0.0.0", self.port), _tls_context(certificate, key), self)
        self.port = self._server.server_address[1]
        self.address = "https://%s:%d/" % (ips[0], self.port)
        threading.Thread(target=self._server.serve_forever, args=(0.2,), daemon=True).start()

    def stop(self):
        server, self._server = self._server, None
        if server:
            server.shutdown()
            server.close_connections()
            server.server_close()
        with self._write_lock:
            for upload_id, upload in list(self._uploads.items()):
                if upload["writer"]:
                    upload["writer"].handle.close()
                    self._part(upload_id).unlink()
                    del self._uploads[upload_id]

    @property
    def link(self):
        """Address with the code after '#', which the browser never sends over the network."""
        return "%s#k=%s" % (self.address, self.code)

    # -------------------------------------------------------- files you offer

    @staticmethod
    def _file_id(path):
        return hashlib.sha256(str(path).encode("utf-8", "replace")).hexdigest()[:24]

    def share(self, path):
        path = Path(path).resolve()
        if not path.is_file():
            raise core.TransferError("Only files can be shared with browsers: %s" % path)
        with self._lock:
            self._shared[self._file_id(path)] = path

    def unshare(self, path):
        with self._lock:
            self._shared.pop(self._file_id(Path(path).resolve()), None)

    def shared_files(self):
        with self._lock:
            items = list(self._shared.items())
        return [{"id": key, "name": path.name, "size": path.stat().st_size}
                for key, path in items if path.is_file()]

    def shared_path(self, key):
        with self._lock:
            return self._shared.get(key)

    # -------------------------------------------------------- login

    def login(self, code, ip):
        """Return (http_status, session_or_None)."""
        given = code.strip().lower().replace("-", "").encode("utf-8", "replace")
        with self._lock:
            if (self._failures.get(ip, 0) >= MAX_FAILURES
                    or sum(self._failures.values()) >= MAX_ALL_FAILURES):
                return 429, None
            if hmac.compare_digest(given, self.code.encode("ascii")):
                session = secrets.token_urlsafe(32)
                self._sessions.add(session)
            else:
                session = None
                self._failures[ip] = self._failures.get(ip, 0) + 1
            locked = self._failures.get(ip, 0) >= MAX_FAILURES
        if session:
            self.on_event("login", {"ip": ip})
            return 200, session
        self.on_event("locked" if locked else "badcode", {"ip": ip})
        time.sleep(1)
        return 403, None

    def valid_session(self, session):
        with self._lock:
            return session in self._sessions

    # -------------------------------------------------------- uploads (resumable)

    def _part(self, upload_id):
        suffix = ".lockpart" if self.vault else ".part"
        return self.save_dir / ".partial" / (upload_id + suffix)

    @staticmethod
    def _describe_upload(name, size, modified):
        """(upload id, safe name) for one file a browser wants to send."""
        if not isinstance(name, str) or type(size) is not int or size < 0:
            raise core.TransferError("Invalid upload request")
        name = clean_name(name)
        key = json.dumps([name, size, modified]).encode()
        return hashlib.sha256(key).hexdigest()[:32], name

    def offer(self, files, ip):
        """Ask once about a whole selection. files: [(name, size, modified)]."""
        if not 0 < len(files) <= core.MAX_FILES:
            raise core.TransferError("Invalid upload request")
        wanted = [self._describe_upload(*item) + (item[1],) for item in files]
        with self._lock:
            waiting = [item for item in wanted if item[0] not in self._approved]
        if waiting and self.approve:
            if not self.approve(ip, [(name, size) for _, name, size in waiting]):
                return False
        with self._lock:
            self._approved.update(item[0] for item in waiting)
        return True

    def start_upload(self, name, size, modified, ip):
        if not self.offer([(name, size, modified)], ip):
            raise core.TransferError("The computer declined this file")
        upload_id, name = self._describe_upload(name, size, modified)
        with self._write_lock:
            part = self._part(upload_id)
            upload = self._uploads.get(upload_id)
            if self.vault and upload:
                offset = upload["offset"]  # the encrypted file is still open
            else:
                offset = part.stat().st_size if part.exists() else 0
                if offset > size or (self.vault and part.exists()):
                    part.unlink()
                    offset = 0
            if size - offset > shutil.disk_usage(str(self.save_dir)).free:
                raise core.TransferError("Not enough free disk space on the computer")
            if not (self.vault and upload):
                writer = self.vault.writer(part) if self.vault else None
                if not self.vault and not part.exists():
                    part.write_bytes(b"")
                self._uploads[upload_id] = {"name": name, "size": size, "offset": offset,
                                            "writer": writer}
            done = offset == size
            if done:
                self._finish(upload_id, ip)
        return {"id": upload_id, "offset": offset, "done": done, "chunk": CHUNK}

    def append(self, upload_id, offset, data, ip):
        """Return (http_status, reply)."""
        with self._write_lock:
            upload = self._uploads.get(upload_id)
            if not upload:
                return 404, {"error": "Unknown upload"}
            current = upload["offset"]
            if offset != current:
                return 409, {"offset": current}
            if current + len(data) > upload["size"]:
                return 400, {"error": "More data than the file size"}
            if upload["writer"]:
                upload["writer"].write(data)
            else:
                with open(str(self._part(upload_id)), "ab") as handle:
                    handle.write(data)
            upload["offset"] = current = current + len(data)
            done = current == upload["size"]
            if done:
                self._finish(upload_id, ip)
        return 200, {"offset": current, "done": done}

    def _finish(self, upload_id, ip):
        upload = self._uploads.pop(upload_id)
        name = upload["name"]
        if upload["writer"]:
            upload["writer"].close()
            name += vault.SUFFIX
        target = core.unused_path(self.save_dir / name)
        os.rename(str(self._part(upload_id)), str(target))
        winsafe.mark_downloaded(target)
        with self._lock:
            self._approved.discard(upload_id)  # sending it again asks again
        self.on_event("received", {"ip": ip, "path": str(target), "bytes": upload["size"],
                                   "locked": bool(upload["writer"])})


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, context, share):
        self.context, self.share = context, share
        self._open = set()
        self._open_lock = threading.Lock()
        super().__init__(address, _Handler)

    def finish_request(self, request, client_address):
        # TLS handshake happens here, in the connection's own thread
        request.settimeout(60)
        try:
            secure = self.context.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            return
        with self._open_lock:
            self._open.add(secure)
        try:
            super().finish_request(secure, client_address)
        finally:
            with self._open_lock:
                self._open.discard(secure)
            try:
                secure.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            secure.close()

    def close_connections(self):
        with self._open_lock:
            for sock in self._open:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if not isinstance(error, OSError):  # dropped connections are normal
            self.share.on_event("error", {"message": str(error)})


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # A reply is written in two parts (headers, then body). Without this the second part waits
    # for the other side to acknowledge the first, about 40 ms on every uploaded piece.
    disable_nagle_algorithm = True
    server_version = "0xCipherLink"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", content_type="application/json", extra=()):
        self.send_response(status)
        headers = [("Content-Type", content_type), ("Content-Length", str(len(body))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                   ("Referrer-Policy", "no-referrer"),
                   ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")]
        for key, value in headers + list(extra):
            self.send_header(key, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, data, extra=()):
        self._send(status, json.dumps(data).encode("utf-8"), extra=extra)

    _unread = True  # whether this request's body is still waiting to be read

    def _refuse(self, status, message):
        self.close_connection = True
        self._drain()
        self._json(status, {"error": message})

    def _drain(self, limit=1024 * 1024):
        """Reads and throws away a refused request's body, up to a limit. Closing with
        it unread makes Windows drop the line before the browser sees the reason."""
        length = self.headers.get("Content-Length", "")
        if not self._unread or self.headers.get("Transfer-Encoding") or not length.isdigit():
            return
        self._unread = False
        left = min(int(length), limit)
        while left:
            data = self.rfile.read(min(left, 65536))
            if not data:
                break
            left -= len(data)

    def _authorised(self):
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return False
        return "cl_session" in jar and self.server.share.valid_session(jar["cl_session"].value)

    def _body(self, limit):
        length = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or not length.isdigit() or int(length) > limit:
            self._refuse(413, "Request too large or malformed")
            return None
        data = self.rfile.read(int(length))
        self._unread = False
        if len(data) != int(length):
            self.close_connection = True
            return None
        return data

    def do_GET(self):
        path = urlsplit(self.path).path
        share = self.server.share
        if path == "/favicon.ico":
            self._send(204, content_type="image/x-icon")
        elif path in webpage.FILES:
            content_type, text = webpage.FILES[path]
            self._send(200, text.encode("utf-8"), content_type)
        elif not self._authorised():
            self._json(401, {"error": "Enter the access code"})
        elif path == "/api/files":
            self._json(200, {"files": share.shared_files()})
        elif path.startswith("/api/download/"):
            self._download(share.shared_path(path.rsplit("/", 1)[1]))
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self):
        self._change()

    def do_PUT(self):
        self._change()

    def _change(self):
        self._unread = True
        # a custom header means other websites cannot make the browser send this
        if self.headers.get("X-CipherLink") != "1":
            return self._refuse(403, "Forbidden")
        url, share, ip = urlsplit(self.path), self.server.share, self.client_address[0]
        try:
            if self.command == "POST" and url.path == "/api/login":
                body = self._body(1024)
                if body is None:
                    return
                status, session = share.login(str(json.loads(body.decode("utf-8"))["code"]), ip)
                if session:
                    cookie = "cl_session=%s; Secure; HttpOnly; SameSite=Strict; Path=/" % session
                    return self._json(200, {"ok": True}, extra=[("Set-Cookie", cookie)])
                return self._json(status, {"error": "Too many wrong codes. Restart sharing on the computer."
                                           if status == 429 else "Wrong code"})
            if not self._authorised():
                return self._refuse(401, "Enter the access code")
            if self.command == "POST" and url.path == "/api/upload/offer":
                body = self._body(1024 * 1024)
                if body is None:
                    return
                files = [(f["name"], f["size"], f.get("modified"))
                         for f in json.loads(body.decode("utf-8"))["files"]]
                if share.offer(files, ip):
                    return self._json(200, {"ok": True})
                return self._json(403, {"error": "The computer declined these files"})
            if self.command == "POST" and url.path == "/api/upload/start":
                body = self._body(4096)
                if body is None:
                    return
                data = json.loads(body.decode("utf-8"))
                return self._json(200, share.start_upload(data["name"], data["size"],
                                                          data.get("modified"), ip))
            match = re.match(r"^/api/upload/([0-9a-f]{32})$", url.path)
            if self.command == "PUT" and match:
                body = self._body(CHUNK)
                if body is None:
                    return
                offset = int(parse_qs(url.query)["offset"][0])
                return self._json(*share.append(match.group(1), offset, body, ip))
            self._refuse(404, "Not found")
        except core.TransferError as error:
            self._json(400, {"error": str(error)})
        except (ValueError, KeyError, TypeError):
            self._refuse(400, "Invalid request")
        except OSError as error:
            share.on_event("error", {"message": str(error)})
            self._refuse(500, "The computer could not save the file")

    def _download(self, path):
        if path is None or not path.is_file():
            return self._json(404, {"error": "That file is no longer shared"})
        size = path.stat().st_size
        match = re.match(r"^bytes=(\d+)-$", self.headers.get("Range", ""))
        start = int(match.group(1)) if match else 0
        if start and start >= size:
            return self._send(416, extra=[("Content-Range", "bytes */%d" % size)])
        with open(str(path), "rb") as handle:
            handle.seek(start)
            self.send_response(206 if start else 200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size - start))
            self.send_header("Content-Disposition",
                             "attachment; filename*=UTF-8''" + quote(path.name, safe=""))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("X-Content-Type-Options", "nosniff")
            if start:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, size - 1, size))
            self.end_headers()
            remaining = size - start
            while remaining:
                chunk = handle.read(min(262144, remaining))
                if not chunk:
                    self.close_connection = True
                    return
                self.wfile.write(chunk)
                remaining -= len(chunk)
        self.server.share.on_event("download", {"ip": self.client_address[0], "path": str(path)})
