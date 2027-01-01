"""Find receivers on the local network using a small UDP broadcast.

Replies are not authenticated: they only save typing an IP address. The password
handshake in core.py is what decides whether a transfer happens.
"""
import json
import socket
import threading
import time
import uuid

DISCOVERY_PORT = 50506
PROBE = b"0XCL-DISCOVER"


class Responder:
    """Run on the receiver so that senders can find it."""

    def __init__(self, transfer_port, name=None):
        self.reply = json.dumps({"app": "0xCipherLink", "id": uuid.uuid4().hex,
                                 "name": name or socket.gethostname(),
                                 "port": transfer_port}).encode("utf-8")
        self._stop = threading.Event()
        self._sock = None

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("", DISCOVERY_PORT))
        except OSError:
            sock.close()
            raise
        sock.settimeout(0.3)
        self._sock = sock
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stop.is_set():
            try:
                data, address = self._sock.recvfrom(64)
                if data == PROBE:
                    self._sock.sendto(self.reply, address)
            except OSError:  # includes timeouts
                continue
        self._sock.close()

    def stop(self):
        self._stop.set()


def discover(timeout=1.5):
    """Return [(name, ip, port)] for receivers that answer."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    found = {}
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.2)
        for target in ("255.255.255.255", "127.0.0.1"):
            try:
                sock.sendto(PROBE, (target, DISCOVERY_PORT))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, address = sock.recvfrom(1024)
                info = json.loads(data.decode("utf-8"))
                if info.get("app") != "0xCipherLink":
                    continue
                entry = (str(info["name"])[:64], address[0], int(info["port"]))
                # prefer the network address over 127.x for the same receiver
                if info["id"] not in found or found[info["id"]][1].startswith("127."):
                    found[info["id"]] = entry
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                # Windows raises here if nothing is listening on 127.0.0.1
                continue
    finally:
        sock.close()
    return sorted(found.values())


def local_ips():
    """This computer's network addresses, best guess first."""
    ips = []
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))  # sends nothing, only picks a route
        ips.append(probe.getsockname()[0])
    except OSError:
        pass
    finally:
        probe.close()
    try:
        ips += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    unique = [ip for ip in dict.fromkeys(ips) if not ip.startswith("127.")]
    return unique or ["127.0.0.1"]
