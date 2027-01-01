"""Send and open links of the 0xCipherLink website, from the app.

This speaks the same format as website/worker.js, so a link made here opens in any browser,
and a link made in a browser opens here. Files are locked on this computer; the website
only ever stores scrambled pieces, and the key stays in the part of the link after "#".
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import quote, urlsplit

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import core
import identity
import vault
import winsafe

# these must match the website
CHUNK = 8 * 1024 * 1024
MAX_BYTES = 100 * 1024 * 1024
MAX_PIECES = -(-MAX_BYTES // CHUNK)
MAX_FILES = 100
TAG = 16
MAX_INFO = 256 * 1024
TTLS = {"1 hour": 3600, "1 day": 86400, "7 days": 604800}
MIN_PADDED = 64 * 1024
INFO_STEP = 4096

AT_ONCE = 3        # pieces moving at the same time
ATTEMPTS = 4
TIMEOUT = 180
LOCAL_HOSTS = ("127.0.0.1", "localhost")
LINK = re.compile(r"^\s*(https?://[^/#?\s]+)/?#([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})"
                  r"(\.p)?\s*$")
HIDDEN = re.compile("[\u0000-\u001f\u007f\u061c\u200b\u200e\u200f\u2028-\u202e"
                    "\u2066-\u2069\ufeff]")
# the website warns about these too; core.PROGRAM_TYPES covers the most common ones
MORE_PROGRAMS = {
    ".app", ".appimage", ".appinstaller", ".appx", ".appxbundle", ".chm", ".command", ".cpl",
    ".deb", ".desktop", ".dmg", ".htm", ".html", ".img", ".inf", ".iso", ".jnlp", ".mht",
    ".mhtml", ".msc", ".msix", ".msixbundle", ".msp", ".one", ".pif", ".pkg", ".psm1", ".rpm",
    ".scf", ".sct", ".svg", ".url", ".vhd", ".vhdx", ".wsc", ".wsh", ".xhtml", ".xlam", ".xll"}


class LinkError(Exception):
    pass


# ---------------------------------------------------------------- small helpers

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def site_origin(address):
    """"name.workers.dev" or a full address -> "https://name.workers.dev"."""
    address = address.strip()
    if not address:
        raise LinkError("Type your website address")
    if "://" not in address:
        address = "https://" + address
    try:
        parts = urlsplit(address)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise LinkError("That website address is not valid")
    if not host or parts.username or parts.password:
        raise LinkError("That website address is not valid")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOCAL_HOSTS):
        raise LinkError("The website address must start with https://")
    return "%s://%s%s" % (parts.scheme, host, ":%d" % port if port else "")


def parse_link(link):
    """-> (origin, id, secret, needs_password)"""
    found = LINK.match(link or "")
    if not found:
        raise LinkError("This is not a complete 0xCipherLink link")
    return (site_origin(found.group(1)), found.group(2), unb64(found.group(3)),
            bool(found.group(4)))


def disk_name(name):
    """A file name from a link, made safe to create on this computer."""
    name = HIDDEN.sub("", str(name)).replace("/", "_").replace("\\", "_")
    name = name.encode("utf-8", "replace").decode("utf-8").rstrip(". \t\u00a0") or "file"
    name = core.safe_parts(name)[0]
    stem, suffix = os.path.splitext(name)
    suffix = suffix[:20]
    return stem[:150 - len(suffix)] + suffix


def is_program(name):
    suffix = os.path.splitext(name)[1].lower()
    return suffix in core.PROGRAM_TYPES or suffix in MORE_PROGRAMS


def padded_length(size):
    """The size an upload is stretched to, so the website cannot tell the real one.
    (The "Padme" rule: a few percent extra, never more than about 12%.)"""
    if size <= MIN_PADDED:
        return MIN_PADDED
    exponent = size.bit_length() - 1
    mask = (1 << (exponent - exponent.bit_length())) - 1
    return min((size + mask) & ~mask, MAX_BYTES)


# ---------------------------------------------------------------- locking

def derive(secret, password, link_id):
    """-> (the file key, the token that allows "delete after download")"""
    salt = ("0xCipherLink:" + link_id).encode("ascii")
    material = secret
    if password:
        normal = unicodedata.normalize("NFC", password).encode("utf-8")
        material = secret + hashlib.pbkdf2_hmac("sha256", normal, salt, 600000, 32)

    def step(label):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=label).derive(material)

    return AESGCM(step(b"web v1")), b64(step(b"web burn"))


def seal(label, number):
    """(nonce, additional data) for one piece; the same as the website's."""
    nonce = bytearray(12)
    nonce[0] = 1 if label == "info" else 0
    nonce[8:12] = number.to_bytes(4, "big")
    return bytes(nonce), ("%s %d" % (label, number)).encode("ascii")


# ---------------------------------------------------------------- who sent it

def sender_key(folder=None):
    """This computer's signing key for links, created the first time."""
    def decode(data):
        key = serialization.load_der_private_key(data, None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("not a signing key")
        return key

    return identity.keep_key(
        Path(folder or identity.DATA_DIR) / "link_sender.key",
        lambda: ec.generate_private_key(ec.SECP256R1()), decode,
        lambda key: key.private_bytes(serialization.Encoding.DER,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))


def public_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def sender_code(raw):
    text = hashlib.sha256(raw).hexdigest()[:16].upper()
    return "-".join(text[i:i + 4] for i in (0, 4, 8, 12))


def signed_text(link_id, info):
    """Byte for byte what the website signs (JavaScript's JSON.stringify)."""
    value = ["0xCipherLink", link_id, info["pieces"],
             [[f["name"], f["size"]] for f in info["files"]], info["hashes"], info["once"]]
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8", "backslashreplace")


def _known_path(folder):
    return Path(folder or identity.DATA_DIR) / "link_senders.json"


def known_senders(folder=None):
    try:
        stored = json.loads(_known_path(folder).read_text(encoding="utf-8"))
        return [code for code in stored if isinstance(code, str)]
    except (OSError, ValueError, TypeError):
        return []


def remember_sender(code, folder=None):
    codes = known_senders(folder)
    if code not in codes:
        try:
            identity.write_private(_known_path(folder),
                                   json.dumps((codes + [code])[-200:]).encode("utf-8"))
        except OSError:
            pass


# ---------------------------------------------------------------- talking to the website

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the upload code must never be passed on to another address


_OPENER = urllib.request.build_opener(_NoRedirect)


class _Body:
    """Bytes that report how far they have been sent."""

    def __init__(self, data, report):
        self.data, self.report, self.at = memoryview(data), report, 0

    def read(self, size=-1):
        size = 65536 if size is None or size < 0 else max(size, 65536)
        block = self.data[self.at:self.at + size]
        self.at += len(block)
        self.report(self.at)
        return bytes(block)


def request(method, url, headers=None, body=None, limit=MAX_INFO, report=None):
    """One call to the website, tried again after network trouble."""
    for attempt in range(1, ATTEMPTS + 1):
        sent = {"User-Agent": "0xCipherLink-app/1.0"}
        sent.update(headers or {})
        data = body
        if body is not None:
            sent["Content-Type"] = "application/octet-stream"
            sent["Content-Length"] = str(len(body))
            if report:
                report(0)
                data = _Body(body, report)
        elif method in ("POST", "PUT"):
            data = b""
        try:
            call = urllib.request.Request(url, data=data, headers=sent, method=method)
            with _OPENER.open(call, timeout=TIMEOUT) as answer:
                got = answer.read(limit + 1)
            if len(got) > limit:
                raise LinkError("The website sent more than expected")
            return got
        except urllib.error.HTTPError as error:
            status = error.code
            if status < 500 or status in (503, 507) or attempt == ATTEMPTS:
                message = "The website refused the request (%d)" % status
                try:
                    message = str(json.loads(error.read(4096).decode("utf-8"))["error"])[:200]
                except (ValueError, KeyError, TypeError, OSError):
                    pass
                failure = LinkError(message)
                failure.status = status
                raise failure
        except (OSError, ValueError) as error:  # URLError and timeouts are OSErrors
            if attempt == ATTEMPTS:
                raise LinkError("Could not reach the website. Check the address and your "
                                "internet. (%s)" % getattr(error, "reason", error))
        time.sleep(attempt * 1.5)


def _code_header(code):
    code = code.strip()
    if not code:
        raise LinkError("Type the upload code")
    return {"X-Upload-Code": quote(code, safe="!~*'()")}


def _together(jobs):
    """Run functions a few at a time. Stops starting new ones after a failure."""
    failure = None
    with ThreadPoolExecutor(AT_ONCE) as pool:
        running = set()
        try:
            for job in jobs:
                running.add(pool.submit(job))
                if len(running) >= AT_ONCE:
                    done, running = wait(running, return_when=FIRST_COMPLETED)
                    failure = next((f.exception() for f in done if f.exception()), None)
                    if failure:
                        break
        except Exception as error:  # reading a file failed, or cancelled
            failure = error
        for future in running:
            failure = failure or future.exception()
    if failure:
        raise failure


# ---------------------------------------------------------------- sending

def _blocks(found, extra=0):
    """The chosen files joined end to end, then `extra` zero bytes, cut into pieces."""
    block = bytearray()
    for path, _, size in found:
        left = size
        with open(str(path), "rb") as handle:
            while left:
                data = handle.read(min(left, CHUNK - len(block)))
                if not data:
                    raise LinkError("A file changed while it was being read: %s" % path.name)
                block += data
                left -= len(data)
                if len(block) == CHUNK:
                    yield bytes(block)
                    block = bytearray()
    while extra:
        step = min(extra, CHUNK - len(block))
        block += bytes(step)
        extra -= step
        if len(block) == CHUNK:
            yield bytes(block)
            block = bytearray()
    if block:
        yield bytes(block)


def send(site, code, paths, ttl=86400, password="", once=True, progress=None,
         cancelled=None, folder=None):
    """-> {"link", "sender", "id", "pieces", "files", "bytes", "size_hidden"}

    progress(bytes_sent, bytes_total)
    """
    site = site_origin(site)
    header = _code_header(code)
    cancelled = cancelled or (lambda: False)
    try:
        found = core.collect_files(paths)
    except (core.TransferError, OSError) as error:
        raise LinkError(str(error))
    total = sum(size for _, _, size in found)
    if len(found) > MAX_FILES:
        raise LinkError("Send at most %d files at once" % MAX_FILES)
    if total > MAX_BYTES:
        raise LinkError("Too big. A link holds at most %d MB" % (MAX_BYTES // 1048576))
    names = [name.replace("/", "_").encode("utf-8", "replace").decode("utf-8")
             for _, name, _ in found]

    link_id = b64(secrets.token_bytes(16))
    secret = secrets.token_bytes(32)
    key, burn = derive(secret, password, link_id)
    address = "%s/api/t/%s" % (site, link_id)
    started_at = request("POST", "%s/api/start?ttl=%d" % (site, ttl), header)
    try:
        answer = json.loads(started_at)
        until = int(answer["until"])
        # an older website could not open a stretched upload, so it says if it can
        size = padded_length(total) if answer.get("padding") is True else total
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LinkError("That address is not a 0xCipherLink website")
    pieces = -(-size // CHUNK)

    lock = threading.Lock()
    gone, marks = {}, [None] * pieces
    whole = size + pieces * TAG

    def put(name, data, report=None):
        if cancelled():
            raise LinkError("Cancelled")
        request("PUT", "%s/%s?until=%d" % (address, name, until), header, data, report=report)

    def piece(number, plain):
        def report(count):
            if cancelled():
                raise LinkError("Cancelled")
            if progress:
                with lock:
                    gone[number] = count
                    progress(min(total, sum(gone.values()) * total // whole), total)

        marks[number] = b64(hashlib.sha256(plain).digest())
        nonce, extra = seal("piece/%d" % pieces, number)
        put(number, key.encrypt(nonce, plain, extra), report)

    started = False
    try:
        started = True
        _together(lambda n=number, p=plain: piece(n, p)
                  for number, plain in enumerate(_blocks(found, size - total)))
        if once:
            put("rule", hashlib.sha256(burn.encode("ascii")).digest())
        signer = sender_key(folder)
        info = {"v": 2, "pieces": pieces,
                "files": [{"name": n, "size": s} for n, (_, _, s) in zip(names, found)],
                "hashes": marks, "once": bool(once)}
        if size != total:
            info["padded"] = size
        raw = public_bytes(signer)
        r, s = decode_dss_signature(signer.sign(signed_text(link_id, info),
                                                ec.ECDSA(hashes.SHA256())))
        info["sender"] = b64(raw)
        info["signature"] = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        nonce, extra = seal("info", 0)
        text = json.dumps(info, separators=(",", ":")).encode("utf-8")
        # spaces at the end hide how many files there are and how long their names are
        text = text.ljust(min(-(-len(text) // INFO_STEP) * INFO_STEP, MAX_INFO - TAG))
        locked = key.encrypt(nonce, text, extra)
        if len(locked) > MAX_INFO:
            raise LinkError("The file names are too long")
        put("info", locked)
    except Exception as error:
        if started:
            try:
                request("DELETE", address, header)
            except LinkError:
                pass  # it deletes itself when its time ends
        if isinstance(error, LinkError):
            raise
        raise LinkError(str(error))
    link = "%s/#%s.%s%s" % (site, link_id, b64(secret), ".p" if password else "")
    return {"link": link, "sender": sender_code(raw), "id": link_id, "pieces": pieces,
            "files": len(found), "bytes": total, "size_hidden": size != total}


def delete(code, link):
    """Remove a link's files from the website. Needs the upload code."""
    site, link_id, _, _ = parse_link(link)
    request("DELETE", "%s/api/t/%s" % (site, link_id), _code_header(code))


# ---------------------------------------------------------------- opening

class Opened:
    """What a link holds, checked but not yet downloaded."""

    def __init__(self, site, link_id, key, burn, info, sender, known):
        self.site, self.id, self.key, self.burn, self.info = site, link_id, key, burn, info
        self.sender, self.known = sender, known
        self.once = info.get("once") is True
        self.files = [(disk_name(f["name"]), f["size"]) for f in info["files"]]
        self.total = sum(size for _, size in self.files)
        self.programs = [name for name, _ in self.files if is_program(name)]


def _fetch(site, link_id, name, limit):
    try:
        return request("GET", "%s/api/t/%s/%s" % (site, link_id, name), limit=limit)
    except LinkError as error:
        if getattr(error, "status", None) == 404:
            raise LinkError("This link has expired, was already downloaded, or was deleted")
        raise


def _check_info(info):
    try:
        files = info["files"]
        sizes = [f["size"] for f in files]
        padded = info.get("padded", sum(sizes))
        good = (isinstance(files, list) and 0 < len(files) <= MAX_FILES
                and all(isinstance(f["name"], str) for f in files)
                and all(type(n) is int and n >= 0 for n in sizes)
                and sum(sizes) <= MAX_BYTES
                and type(padded) is int and sum(sizes) <= padded <= MAX_BYTES
                and type(info["pieces"]) is int
                and info["pieces"] == -(-padded // CHUNK)
                and ("hashes" not in info or (isinstance(info["hashes"], list)
                                              and len(info["hashes"]) == info["pieces"])))
    except (KeyError, TypeError):
        good = False
    if not good:
        raise LinkError("The list of files in this link is invalid")


def open_link(link, password="", folder=None):
    site, link_id, secret, needs_password = parse_link(link)
    if needs_password and not password:
        raise LinkError("This link needs its password")
    locked = _fetch(site, link_id, "info", MAX_INFO + TAG)
    key, burn = derive(secret, password if needs_password else "", link_id)
    nonce, extra = seal("info", 0)
    try:
        info = json.loads(key.decrypt(nonce, locked, extra).decode("utf-8"))
    except InvalidTag:
        raise LinkError("Wrong password" if needs_password
                        else "This link is wrong, or the data was changed")
    except ValueError:
        raise LinkError("The list of files in this link is invalid")
    _check_info(info)
    sender = None
    if info.get("sender"):
        try:
            raw, signature = unb64(info["sender"]), unb64(info["signature"])
            if len(signature) != 64:
                raise ValueError("signature length")
            public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
            public.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                               int.from_bytes(signature[32:], "big")),
                          signed_text(link_id, info), ec.ECDSA(hashes.SHA256()))
            sender = sender_code(raw)
        except (InvalidSignature, ValueError, KeyError, TypeError):
            raise LinkError("The sender's signature is wrong. Do not use these files.")
    return Opened(site, link_id, key, burn, info, sender,
                  bool(sender) and sender in known_senders(folder))


def download(opened, save_dir, progress=None, cancelled=None, lock_password=None,
             folder=None):
    """Fetch, check and save. -> (saved paths, True if the link was used up)"""
    cancelled = cancelled or (lambda: False)
    info, count = opened.info, opened.info["pieces"]
    stretched = info.get("padded", opened.total)
    parts = [b""] * count
    done = [0]
    lock = threading.Lock()
    nonce_label = "piece/%d" % count
    damaged = "The file was changed or damaged. Ask for it again."

    def piece(number):
        if cancelled():
            raise LinkError("Cancelled")
        locked = _fetch(opened.site, opened.id, number, CHUNK + TAG)
        nonce, extra = seal(nonce_label, number)
        try:
            plain = opened.key.decrypt(nonce, locked, extra)
        except InvalidTag:
            raise LinkError(damaged)
        # the sender signed these fingerprints, so nobody else can swap the content
        if "hashes" in info and b64(hashlib.sha256(plain).digest()) != info["hashes"][number]:
            raise LinkError(damaged)
        with lock:
            parts[number] = plain
            done[0] += len(plain)
            if progress:
                progress(done[0] * opened.total // max(1, stretched), opened.total)

    _together(lambda n=number: piece(n) for number in range(count))
    if sum(len(part) for part in parts) != stretched:
        raise LinkError("The file is incomplete. Ask for it again.")
    whole = memoryview(b"".join(parts))

    saved, start = [], 0
    save_dir = Path(save_dir)
    try:
        save_dir.mkdir(parents=True, exist_ok=True)
        locker = vault.Vault(lock_password) if lock_password else None
        for name, size in opened.files:
            data = whole[start:start + size]
            start += size
            target = core.unused_path(save_dir / (name + (".locked" if locker else "")))
            if locker:
                writer = locker.writer(target)
                writer.write(data)
                writer.close()
            else:
                with open(str(target), "xb") as handle:
                    handle.write(data)
            winsafe.mark_downloaded(target)
            saved.append(str(target))
    except (OSError, vault.VaultError) as error:
        raise LinkError("Could not save the files: %s" % error)

    used_up = False
    if opened.once:  # only after the files are safely on disk
        try:
            request("POST", "%s/api/t/%s/burn?pieces=%d" % (opened.site, opened.id, count),
                    {"X-Burn": opened.burn})
            used_up = True
        except LinkError:
            pass  # it expires by itself
    if opened.sender:
        remember_sender(opened.sender, folder)
    return saved, used_up
