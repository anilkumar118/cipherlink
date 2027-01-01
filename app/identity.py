"""Who is on the other end: this computer's signing key, known devices and receipts.

Each installation has its own Ed25519 key. It shows whether a transfer comes from the same
device as before, and it signs the list of files so the receiver can keep a receipt.
A signature identifies a device, not a person.
"""
import hashlib
import json
import os
import socket
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                              Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import (Encoding, NoEncryption,
                                                          PrivateFormat, PublicFormat)

import winsafe

DATA_DIR = Path.home() / ".0xcipherlink"
FILES_LABEL = b"0xCipherLink files"


def write_private(path, data):
    """Write a file that only this user account may read."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    handle = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "wb") as target:
        target.write(data)
    os.replace(str(temporary), str(path))


def read_secret(path):
    """A saved private key as (bytes, whether it was sealed).

    FileNotFoundError: nothing is saved. Other OSError: it cannot be read just now.
    ValueError: it is sealed and this Windows account cannot open it.
    """
    sealed = path.with_suffix(".dpapi")
    if winsafe.WINDOWS and sealed.exists():
        blob = sealed.read_bytes()
        try:
            return winsafe.unseal(blob), True
        except OSError as error:
            raise ValueError(str(error))
    return path.read_bytes(), False


def write_secret(path, data):
    """Save a private key. On Windows it is sealed to this Windows account, in <name>.dpapi,
    and the readable copy is removed."""
    if winsafe.WINDOWS:
        sealed = path.with_suffix(".dpapi")
        try:
            write_private(sealed, winsafe.seal(data))
            if winsafe.unseal(sealed.read_bytes()) == data:  # only then drop the plain copy
                if path.exists():
                    path.unlink()
                return
        except OSError:
            pass  # keep it the old way rather than lose it
    write_private(path, data)


def keep_key(path, make, decode, encode):
    """This computer's private key in `path`, created the first time."""
    try:
        data, sealed = read_secret(path)
        key = decode(data)
    except FileNotFoundError:
        key = make()
    except OSError:
        return make()  # the key is there but busy: use a temporary one, replace nothing
    except ValueError:
        key = make()
        saved = path.with_suffix(".dpapi")
        saved = saved if winsafe.WINDOWS and saved.exists() else path
        try:  # never write over a key that could not be used: keep it beside the new one
            os.replace(str(saved), str(saved) + ".unreadable")
        except OSError:
            return key
    else:
        if sealed or not winsafe.WINDOWS:
            return key
    try:
        write_secret(path, encode(key))
    except OSError:
        pass  # still works; there will be a new key next time
    return key


def fingerprint(public_hex):
    """Short form of a device key that people can compare: AB12-CD34-EF56."""
    digest = hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()[:12].upper()
    return "-".join(digest[i:i + 4] for i in (0, 4, 8))


def verify(public_hex, signature_hex, data):
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class Identity:
    def __init__(self, key=None, name=None):
        self._key = key or Ed25519PrivateKey.generate()
        self.name = (name or socket.gethostname())[:64]
        self.public = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.fingerprint = fingerprint(self.public)

    @classmethod
    def load(cls, folder=None):
        """This computer's identity, created the first time."""
        return cls(keep_key(
            Path(folder or DATA_DIR) / "identity.key",
            Ed25519PrivateKey.generate,
            Ed25519PrivateKey.from_private_bytes,
            lambda key: key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())))

    def sign(self, data):
        return self._key.sign(data).hex()


class TrustStore:
    """Devices you have exchanged files with, and which device was last at each address."""

    def __init__(self, folder=None):
        self.path = Path(folder or DATA_DIR) / "trusted.json"
        self._lock = threading.Lock()

    def _read(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data.get("devices"), dict) and isinstance(data.get("addresses"), dict):
                return data
        except (OSError, ValueError, AttributeError):
            pass
        return {"devices": {}, "addresses": {}}

    def status(self, public, name):
        """"known", "new", or "changed" (the name was used before by a different device)."""
        with self._lock:
            devices = self._read()["devices"]
        if public in devices:
            return "known"
        if any(device.get("name") == name for device in devices.values()):
            return "changed"
        return "new"

    def address_changed(self, address, public):
        with self._lock:
            before = self._read()["addresses"].get(address)
        return before is not None and before != public

    def devices(self):
        """[(name, code, last seen)], most recent first."""
        with self._lock:
            entries = self._read()["devices"].items()
        found = []
        for public, device in entries:
            try:
                found.append((str(device.get("name", "?")), fingerprint(public),
                              str(device.get("seen", ""))))
            except (ValueError, AttributeError):
                pass  # a damaged entry
        return sorted(found, key=lambda item: item[2], reverse=True)

    def last_at(self, address):
        """Code of the device that was at this address last time, or None."""
        with self._lock:
            public = self._read()["addresses"].get(address)
        try:
            return fingerprint(public) if public else None
        except ValueError:
            return None

    def forget_all(self):
        with self._lock:
            try:
                self.path.unlink()
            except OSError:
                pass

    def remember(self, public, name, address=None):
        with self._lock:
            data = self._read()
            data["devices"][public] = {"name": name, "seen": time.strftime("%Y-%m-%d %H:%M")}
            if address:
                data["addresses"][address] = public
            try:
                write_private(self.path, json.dumps(data, indent=1).encode("utf-8"))
            except OSError:
                pass


def signed_message(binding, files):
    """The exact bytes a sender signs: this session, and every file's name, size and hash."""
    listing = json.dumps([[item["name"], item["size"], item["sha256"]] for item in files],
                         separators=(",", ":")).encode("utf-8")
    return FILES_LABEL + binding + hashlib.sha256(listing).digest()


def save_receipt(folder, receipt):
    folder = Path(folder)
    name = "%s-%s.json" % (time.strftime("%Y%m%d-%H%M%S"), receipt["signature"][:8])
    write_private(folder / name, json.dumps(receipt, indent=1).encode("utf-8"))
    return str(folder / name)


def check_receipt(path):
    """Is the signature genuine, and are the saved files still the ones that were signed?

    Returns {"genuine": bool, "sender": str, "fingerprint": str, "time": str,
             "files": [(name, "unchanged" | "changed" | "missing" | "locked")]}.
    """
    try:
        receipt = json.loads(Path(path).read_text(encoding="utf-8"))
        sender, files = receipt["sender"], receipt["files"]
        genuine = verify(sender["key"], receipt["signature"],
                         signed_message(bytes.fromhex(receipt["binding"]), files))
        results = []
        for item in files:
            saved = Path(item["saved"])
            if not saved.is_file():
                state = "missing"
            elif saved.name.endswith(".locked"):
                state = "locked"
            else:
                digest = hashlib.sha256()
                with open(str(saved), "rb") as handle:
                    for block in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(block)
                state = "unchanged" if digest.hexdigest() == item["sha256"] else "changed"
            results.append((str(item["name"]), state))
        return {"genuine": genuine, "sender": str(sender["name"]),
                "fingerprint": fingerprint(sender["key"]), "time": str(receipt["time"]),
                "files": results}
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("This is not a readable receipt")
