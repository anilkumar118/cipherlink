"""The password asked when the app opens.

Only a salted, slow fingerprint of the password is saved, never the password itself.
It keeps somebody who sits down at this computer out of the app window. It does not stop
somebody who can use your Windows account freely: they can delete the file.
"""
import hashlib
import hmac
import json
import secrets

import identity

FILE_NAME = "app_lock.json"
ITERATIONS = 600_000
MIN_LENGTH = 6


def path():
    return identity.DATA_DIR / FILE_NAME


def _digest(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def state():
    """"new": never asked.  "on": a password is needed.  "off": the user chose none."""
    try:
        stored = json.loads(path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "new"
    except (OSError, ValueError):
        return "on"  # something is there that cannot be read: stay locked
    return "off" if stored == {"off": True} else "on"


def set_password(password):
    if len(password) < MIN_LENGTH:
        raise ValueError("Use at least %d characters" % MIN_LENGTH)
    salt = secrets.token_bytes(16)
    identity.write_private(path(), json.dumps({
        "salt": salt.hex(), "iterations": ITERATIONS,
        "hash": _digest(password, salt, ITERATIONS)}).encode("utf-8"))


def check(password):
    try:
        stored = json.loads(path().read_text(encoding="utf-8"))
        iterations = int(stored["iterations"])
        if not 0 < iterations <= 10_000_000:
            return False
        found = _digest(password, bytes.fromhex(stored["salt"]), iterations)
        return hmac.compare_digest(found, stored["hash"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def turn_off():
    """No password from now on."""
    identity.write_private(path(), json.dumps({"off": True}).encode("utf-8"))
