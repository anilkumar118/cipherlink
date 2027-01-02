"""Command line version.

  python cli.py receive [--port 12345] [--dir FOLDER] [--yes] [--once] [--lock]
  python cli.py send HOST FILE_OR_FOLDER... [--port 12345]
  python cli.py discover
  python cli.py web [--dir FOLDER] [--port 8443] [--share FILE...] [--yes] [--lock]   (phones)
  python cli.py unlock FILE.locked...
  python cli.py code                      (this computer's device code)
Passwords are asked for, or read from the CIPHERLINK_PASSWORD and
CIPHERLINK_LOCK_PASSWORD variables.
"""
import argparse
import getpass
import os
import sys
import threading

import core
import discovery
import identity
import vault
import webshare


def show_progress(done, total, name):
    percent = 100 * done // total if total else 100
    sys.stdout.write("\r%3d%%  %s" % (percent, name[:60].ljust(60)))
    if done == total:
        sys.stdout.write("\n")
    sys.stdout.flush()


def ask(ip, files):
    total = sum(size for _, size in files)
    print("%s wants to send %d file(s), %d bytes:" % (ip, len(files), total))
    for name, size in files[:20]:
        print("   %s (%d bytes)" % (name, size))
    risky = core.programs([name for name, _ in files])
    if risky:
        print("WARNING: %d file(s) can run as programs, for example %s" % (len(risky), risky[0]))
    return input("Accept? [y/N] ").strip().lower() == "y"


def lock_password(args):
    if not args.lock:
        return None
    return os.environ.get("CIPHERLINK_LOCK_PASSWORD") or getpass.getpass("Lock password: ")


def show_event(kind, info):
    if kind == "received":
        for path in info["paths"]:
            print("Saved", path)
    elif kind == "failed":
        print("%s: %s" % (info["ip"], info["message"]))
    elif kind == "peer":
        note = {"known": "a device you know", "new": "a new device",
                "changed": "WARNING: this name was used by a different device"}[info["status"]]
        print("%s is %s, device code %s (%s)" % (info["ip"], info["name"],
                                                 info["fingerprint"], note))
    elif kind == "blocked":
        print("%s is blocked for %d minutes after wrong passwords"
              % (info["ip"], info["minutes"]))
    elif kind == "stopped":
        print(info["message"])


def run_web(args):
    def event(kind, info):
        print(kind, info.get("ip", ""), info.get("path", info.get("message", "")))

    question = threading.Lock()

    def approve(ip, files):
        with question:
            return ask(ip, files)

    share = webshare.WebShare(args.dir, args.port, on_event=event,
                              approve=None if args.yes else approve,
                              lock_password=lock_password(args))
    for path in args.share:
        share.share(path)
    share.start()
    try:
        import qrcode
        code = qrcode.QRCode(border=2)
        code.add_data(share.link)
        code.print_ascii(invert=True)
    except (ImportError, UnicodeError, OSError):
        print("(No QR code here. Type the address on the phone.)")
    print("Open %s and enter the code %s" % (share.address, share.code))
    print("Certificate SHA-256: %s" % share.fingerprint)
    print("Ctrl+C to stop.")
    try:
        threading.Event().wait()
    finally:
        share.stop()


def main():
    parser = argparse.ArgumentParser(description="0xCipherLink encrypted file transfer")
    commands = parser.add_subparsers(dest="command")
    receive = commands.add_parser("receive")
    receive.add_argument("--port", type=int, default=core.DEFAULT_PORT)
    receive.add_argument("--dir", default="received")
    receive.add_argument("--yes", action="store_true", help="accept without asking")
    receive.add_argument("--once", action="store_true", help="exit after one transfer")
    receive.add_argument("--lock", action="store_true", help="keep received files encrypted")
    send = commands.add_parser("send")
    send.add_argument("host")
    send.add_argument("paths", nargs="+")
    send.add_argument("--port", type=int, default=core.DEFAULT_PORT)
    commands.add_parser("discover")
    web = commands.add_parser("web")
    web.add_argument("--dir", default="received")
    web.add_argument("--port", type=int, default=webshare.DEFAULT_PORT)
    web.add_argument("--share", nargs="*", default=[])
    web.add_argument("--yes", action="store_true", help="accept uploads without asking")
    web.add_argument("--lock", action="store_true", help="keep uploaded files encrypted")
    unlock = commands.add_parser("unlock")
    unlock.add_argument("files", nargs="+")
    commands.add_parser("code")
    args = parser.parse_args()

    if args.command == "discover":
        for name, ip, port in discovery.discover():
            print("%s  %s:%d" % (name, ip, port))
        return 0
    if args.command == "code":
        print(identity.Identity.load().fingerprint)
        return 0
    if args.command == "unlock":
        try:
            opener = vault.Vault(os.environ.get("CIPHERLINK_LOCK_PASSWORD")
                                 or getpass.getpass("Lock password: "))
            for path in args.files:
                print("Saved", opener.unlock(path))
        except (vault.VaultError, OSError) as error:
            print("Error:", error)
            return 1
        return 0
    if args.command == "web":
        try:
            run_web(args)
        except KeyboardInterrupt:
            print("\nStopped")
        except (core.TransferError, OSError) as error:
            print("Error:", error)
            return 1
        return 0
    if args.command not in ("send", "receive"):
        parser.print_help()
        return 1

    try:
        password = os.environ.get("CIPHERLINK_PASSWORD") or getpass.getpass("Password: ")
        trust = identity.TrustStore()
        if args.command == "send":
            def check_device(peer):
                before = trust.last_at(args.host, peer["key"])
                if before in (None, peer["fingerprint"]):
                    return True
                print("WARNING: %s is not the same device as last time (then %s, now %s)."
                      % (args.host, before, peer["fingerprint"]))
                return input("Send anyway? [y/N] ").strip().lower() == "y"

            stats = {}
            count, total = core.send_files(args.host, args.port, password, args.paths,
                                           progress=show_progress, status=print,
                                           on_peer=check_device, stats=stats)
            trust.remember(stats["peer"]["key"], stats["peer"]["name"], args.host)
            print("Delivered to %s (%s) and verified: %d file(s), %d bytes"
                  % (stats["peer"]["name"], stats["peer"]["fingerprint"], count, total))
            return 0

        receiver = core.Receiver(args.port, password, args.dir,
                                 on_offer=None if args.yes else ask,
                                 on_event=show_event, progress=show_progress, trust=trust,
                                 receipts=identity.DATA_DIR / "receipts",
                                 lock_password=lock_password(args))
        receiver.start()
        responder = discovery.Responder(receiver.port)
        try:
            responder.start()
        except OSError:
            print("Discovery is unavailable; the sender must type your IP.")
        print("Waiting on port %d. Your IP: %s. Ctrl+C to stop."
              % (receiver.port, ", ".join(discovery.local_ips())))
        try:
            receiver.serve(once=args.once)
        finally:
            responder.stop()
        return 0
    except KeyboardInterrupt:
        print("\nStopped")
        return 1
    except (core.TransferError, OSError) as error:
        print("Error:", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
