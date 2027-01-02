"""0xCipherLink window. Run with:  python app.py

Network work runs in background threads. Those threads never touch the window
directly: they put messages on a queue that the window reads ten times a second.
The earlier, plainer window is still available in app_classic.py.
"""
import csv
import datetime
import gc
import hashlib
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

try:
    import customtkinter as ctk
except ImportError:
    sys.exit("A package is missing. Run:  python -m pip install -r requirements.txt")

import applock
import core
import discovery
import identity
import lockscreen
import vault
import weblink
import webshare
from visuals import (ACCENT, BLUE, CARD, DANGER, FIELD, MUTED, PAGE, SIDE, SOFT,
                     SOFT_HOVER, TEXT, Dashboard, Effects, GlowButton, button, card, enable, entry,
                     font, human_size, label, light_up, log_box, row_of, scroller, set_bar)

HISTORY_FILE = Path.home() / ".0xcipherlink_history.jsonl"
SETTINGS_FILE = Path.home() / ".0xcipherlink_settings.json"
DEFAULT_SAVE_DIR = Path.home() / "Downloads" / "0xCipherLink"
SHOWN_FILES = 40
SHOWN_HISTORY = 50
DEMO_SIZE = 200 * 1024 * 1024
DEFAULT_SITE = ""  # type your own website address in the app
TEXT_NAME = "CipherLink message.txt"
TEXT_PATTERN = re.compile(r"^CipherLink message( \(\d+\))?\.txt$")
TEXT_LIMIT = 60000  # bytes


def password_strength(password):
    if len(password) < core.MIN_PASSWORD_LENGTH:
        return "Too short (minimum %d)" % core.MIN_PASSWORD_LENGTH
    kinds = sum(any(test(c) for c in password) for test in
                (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum()))
    if len(password) >= 14 and kinds >= 2:
        return "Strong"
    if len(password) >= 10 and kinds >= 2:
        return "OK"
    return "Weak: easy to guess, use Generate"


def generate_password():
    letters = "abcdefghjkmnpqrstuvwxyz23456789"  # no look-alike characters
    return "-".join("".join(secrets.choice(letters) for _ in range(4)) for _ in range(3))


def shorten(text, limit):
    if len(text) <= limit:
        return text
    head = (limit - 1) // 2
    return text[:head] + "\u2026" + text[-(limit - 1 - head):]


def record_amounts(item):
    """(number of files, bytes) of a history record, including records from older versions."""
    if "files" in item and "bytes" in item:
        return int(item["files"]), float(item["bytes"])
    match = re.match(r"(\d+) file\(s\)(?:, ([\d.]+) (B|KB|MB|GB|TB))?", str(item.get("size", "")))
    if not match:
        return 0, 0.0
    size = 0.0
    if match.group(2):
        size = float(match.group(2)) * 1024 ** ("B", "KB", "MB", "GB", "TB").index(match.group(3))
    return int(match.group(1)), size


def read_history():
    records = []
    try:
        lines = HISTORY_FILE.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        return records
    for line in lines:
        try:
            item = json.loads(line)
            record_amounts(item)
            if all(isinstance(item[key], str) for key in ("time", "kind", "peer", "size", "result")):
                records.append(item)
        except (ValueError, KeyError, TypeError):
            pass  # skip a damaged line
    return records


def summarise(records, today):
    """Totals for the dashboard tiles and the seven-day chart."""
    days = [today - datetime.timedelta(days=back) for back in range(6, -1, -1)]
    per_day = {day.isoformat(): [0.0, 0.0] for day in days}
    sent = received = good = 0
    moved = 0.0
    for item in records:
        if item["result"] != "OK":
            continue
        good += 1
        files, size = record_amounts(item)
        moved += size
        side = 0 if item["kind"] == "Sent" else 1
        if side == 0:
            sent += files
        else:
            received += files
        if item["time"][:10] in per_day:
            per_day[item["time"][:10]][side] += size
    return {"sent": sent, "received": received, "moved": moved, "good": good,
            "total": len(records),
            "days": [(day.strftime("%a"),) + tuple(per_day[day.isoformat()]) for day in days]}


def safe_cell(value):
    """Stop a spreadsheet from running text that looks like a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def file_digest(path):
    digest = hashlib.sha256()
    with open(str(path), "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.digest()


def show_files(container, paths, remove, empty_text):
    for child in container.winfo_children():
        child.destroy()
    if not paths:
        label(container, empty_text, 13, color=MUTED, justify="center").pack(pady=18)
    for index, path in enumerate(paths[:SHOWN_FILES]):
        line = ctk.CTkFrame(container, fg_color=FIELD, corner_radius=9, height=36)
        line.pack(fill="x", pady=3, padx=(0, 8))  # room for the scrollbar
        cross = button(line, "\u2715", lambda i=index: remove(i), width=28, height=26,
                       danger=True)
        cross.pack(side="right", padx=6, pady=5)
        if os.path.isdir(path):
            detail = "Folder"
        else:
            detail = human_size(os.path.getsize(path)) if os.path.isfile(path) else "Missing"
        size_label = label(line, detail, 12, color=MUTED)
        size_label.pack(side="right", padx=6)
        name_label = label(line, shorten(os.path.basename(path) or path, 30), anchor="w")
        name_label.pack(side="left", padx=10, fill="x", expand=True)
        light_up(line, (size_label, name_label, cross))
    if len(paths) > SHOWN_FILES:
        label(container, "and %d more" % (len(paths) - SHOWN_FILES), 12, color=MUTED).pack()


class App:
    def __init__(self, root):
        self.root = root
        # Tk may only be touched by this thread. Python's automatic clean-up can run in any
        # thread and would then remove window objects from a network thread, so it is
        # switched off here and run by the window's own timer instead.
        gc.disable()
        self.cleaned_at = time.monotonic()
        self.events = queue.Queue()
        self.paths = []
        self.found = {}
        self.send_token = None
        self.send_thread = None
        self.receiver = None
        self.receive_thread = None
        self.responder = None
        self.web = None
        self.web_files = []
        self.link_files = []
        self.link_thread = None
        self.link_cancel = threading.Event()
        self.link_made = ""
        self.dialog = None
        self.asking = threading.Lock()  # one question on screen at a time
        self.senders = {}  # ip -> who is sending, filled in by the receiver
        self.identity = identity.Identity.load()
        self.trust = identity.TrustStore()
        self.closing = threading.Event()
        self.started = {}
        self.history_rows = []
        self.temp_dirs = []
        self.demo_token = None
        self.demo_thread = None
        self.page_name = ""
        self.marker_y = None
        self.moved = {"send": 0, "receive": 0}
        self.sampled = dict(self.moved)
        self.moved_at = {"send": 0.0, "receive": 0.0}
        self.sampled_at = dict(self.moved_at)
        self.last_done = {}
        self.sample_at = self.tick_at = time.monotonic()
        self.effects = Effects(root)
        self.effects.animate = saved_settings()["animations"]
        self.pages = {}
        self.nav = {}
        self.ips = discovery.local_ips()

        root.title("0xCipherLink")
        scale = ctk.ScalingTracker.get_window_scaling(root)
        height = max(540, min(660, int(root.winfo_screenheight() / scale) - 90))
        root.geometry("980x%d" % height)
        root.minsize(900, 540)
        root.configure(fg_color=PAGE)
        root.grid_columnconfigure(1, weight=1)
        root.grid_rowconfigure(0, weight=1)

        self.save_dir = ctk.StringVar(value=str(DEFAULT_SAVE_DIR))
        settings = saved_settings()
        self.link_site = ctk.StringVar(value=settings["site"])
        self.keep_history = ctk.BooleanVar(value=settings["history"])
        self.ask_phone = ctk.BooleanVar(value=settings["ask_phone"])
        self.lock_files = ctk.BooleanVar(value=settings["lock"])
        self._build_sidebar()
        self._build_dashboard()
        self._build_send()
        self._build_receive()
        self._build_link()
        self._build_phone()
        self._build_history()
        self._build_security()
        self.effects.add_cards(root)
        self.effects.hovers += self.dashboard.tiles
        self.show("dashboard")

        root.protocol("WM_DELETE_WINDOW", self._close)
        self._poll()
        self._tick()

    # ------------------------------------------------------------ shell

    def _build_sidebar(self):
        side = ctk.CTkFrame(self.root, fg_color=SIDE, corner_radius=0, width=190)
        side.grid(row=0, column=0, sticky="ns")
        side.pack_propagate(False)
        label(side, "0xCipherLink", 21, "bold", ACCENT).pack(anchor="w", padx=18, pady=(22, 0))
        label(side, "Encrypted file sharing", 12, color=MUTED).pack(anchor="w", padx=18,
                                                                    pady=(0, 22))
        for key, text in (("dashboard", "\u25c6   Dashboard"), ("send", "\u2191   Send"), ("receive", "\u2193   Receive"),
                          ("link", "\u21c4   Send by link"),
                          ("phone", "\u25a3   Phone / Browser"), ("history", "\u2261   History"),
                          ("security", "\u25c9   Security")):
            item = GlowButton(side, glow=False, text=text, anchor="w", height=40, corner_radius=9,
                                 fg_color="transparent", hover_color=SOFT, text_color=MUTED,
                                 font=font(14), command=lambda k=key: self.show(k))
            item.pack(fill="x", padx=10, pady=2)
            self.nav[key] = item
        self.marker = ctk.CTkFrame(side, width=4, height=24, corner_radius=2, fg_color=ACCENT)
        self.dark = ctk.BooleanVar(value=ctk.get_appearance_mode() == "Dark")
        ctk.CTkSwitch(side, text="Dark mode", variable=self.dark, command=self._toggle_theme,
                      progress_color=ACCENT, text_color=MUTED, font=font(12)).pack(
            side="bottom", anchor="w", padx=18, pady=(8, 18))
        self.animations = ctk.BooleanVar(value=self.effects.animate)
        ctk.CTkSwitch(side, text="Animations", variable=self.animations,
                      command=self._toggle_animations, progress_color=ACCENT, text_color=MUTED,
                      font=font(12)).pack(side="bottom", anchor="w", padx=18)
        label(side, "AES-256 \u00b7 SPAKE2 \u00b7 ML-KEM", 11, color=MUTED).pack(side="bottom",
                                                                        anchor="w", padx=18)

    def show(self, name):
        for key, page in self.pages.items():
            if key == name:
                page.grid()
            else:
                page.grid_remove()
        for key, item in self.nav.items():
            active = key == name
            item.configure(fg_color=SOFT if active else "transparent",
                           text_color=ACCENT if active else MUTED,
                           font=font(14, "bold" if active else "normal"))
        self.page_name = name
        if name == "dashboard":
            self._refresh_dashboard()
        elif name == "security":
            self._render_devices()

    def _toggle_theme(self):
        ctk.set_appearance_mode("dark" if self.dark.get() else "light")
        if not self.web:
            self.qr.configure(bg=CARD[1 if self.dark.get() else 0])
        self.dashboard.redraw()
        self._save_settings()

    def _toggle_animations(self):
        self.effects.animate = self.animations.get()
        self._save_settings()

    def _save_settings(self):
        try:
            SETTINGS_FILE.write_text(json.dumps({
                "theme": "dark" if self.dark.get() else "light",
                "animations": self.animations.get(), "history": self.keep_history.get(),
                "ask_phone": self.ask_phone.get(), "lock": self.lock_files.get(),
                "site": self.link_site.get().strip()}),
                encoding="utf-8")
        except OSError:
            pass

    def _page(self, name, title, subtitle):
        page = ctk.CTkFrame(self.root, fg_color="transparent")
        page.grid(row=0, column=1, sticky="nsew", padx=18, pady=(14, 18))
        head = ctk.CTkFrame(page, fg_color="transparent", height=10)
        head.grid(row=0, column=0, columnspan=4, sticky="ew", padx=6, pady=(0, 6))
        label(head, title, 22, "bold", height=30).pack(anchor="w")
        label(head, subtitle, 13, color=MUTED, height=20).pack(anchor="w")
        self.pages[name] = page
        return page, head

    def _password(self, parent, copy=False):
        variable, strength = ctk.StringVar(), ctk.StringVar()
        line = row_of(parent)
        field = entry(line, variable, width=100, show="*")
        field.pack(side="left", fill="x", expand=True)
        toggle = button(line, "Show", None, width=54)

        def reveal(on):
            field.configure(show="" if on else "*")
            toggle.configure(text="Hide" if on else "Show")

        def generate():
            variable.set(generate_password())
            reveal(True)

        toggle.configure(command=lambda: reveal(toggle.cget("text") == "Show"))
        toggle.pack(side="left", padx=(6, 0))
        if copy:
            button(line, "Copy", lambda: self._copy(variable.get()), width=54).pack(
                side="left", padx=(6, 0))
        button(line, "Generate", generate, width=80).pack(side="left", padx=(6, 0))
        hint = label(parent, "", 12, color=MUTED, textvariable=strength, height=18)
        hint.pack(anchor="w", pady=(4, 0))

        def rate(*_):
            text = password_strength(variable.get()) if variable.get() else ""
            strength.set(text)
            hint.configure(text_color=ACCENT if text == "Strong" else
                           DANGER if text.startswith(("Weak", "Too")) else MUTED)

        variable.trace_add("write", rate)
        return variable

    def _copy(self, text):
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)

    def _transfer_card(self, parent):
        """Status line and progress bar, with room for buttons on the right."""
        outer, body = card(parent)
        body.grid_columnconfigure(0, weight=1)
        status = ctk.StringVar(value="Ready")
        message = label(body, "", textvariable=status, anchor="w", justify="left",
                        wraplength=420)
        message.grid(row=0, column=0, sticky="ew")
        bar = ctk.CTkProgressBar(body, height=10, corner_radius=5, fg_color=SOFT,
                                 progress_color=ACCENT)
        set_bar(bar, 0)
        bar.grid(row=1, column=0, sticky="ew", pady=(6, 4))
        buttons = ctk.CTkFrame(body, fg_color="transparent", height=10)
        buttons.grid(row=0, column=1, rowspan=2, padx=(16, 0))
        return outer, status, bar, buttons

    # ------------------------------------------------------------ dashboard

    def _build_dashboard(self):
        page, _ = self._page("dashboard", "Dashboard", "Your transfers at a glance.")
        self.dashboard = Dashboard(page, self.ips[0], self.show, self._run_demo, DEMO_SIZE)

    def _refresh_dashboard(self):
        totals = summarise(read_history(), datetime.date.today())
        animate = self.effects.animate
        rate = 100.0 * totals["good"] / totals["total"] if totals["total"] else 0
        sent, received, moved, success = self.dashboard.tiles
        sent.show(totals["sent"], lambda n: "%d" % n, "all time", animate)
        received.show(totals["received"], lambda n: "%d" % n, "all time", animate)
        moved.show(totals["moved"], human_size, "sent and received", animate)
        success.show(rate, (lambda n: "%d%%" % n) if totals["total"] else (lambda n: "\u2013"),
                     "%d of %d worked" % (totals["good"], totals["total"]), animate)
        self.dashboard.week.set(totals["days"], animate)

    def _run_demo(self):
        """Send a test file to this computer through the same code as a real transfer."""
        if self.demo_thread and self.demo_thread.is_alive():
            return
        token = self.demo_token = core.CancelToken()
        self.last_done["demo_send"] = self.last_done["demo_receive"] = 0
        set_bar(self.dashboard.demo_bar, 0)
        self.dashboard.set_demo("Making the test file...", True)
        report_send = self._progress_callback("demo_send")
        report_receive = self._progress_callback("demo_receive")

        def work():
            folder = receiver = server = None
            size, seconds, problem = 0, 0.0, None
            try:
                folder = Path(tempfile.mkdtemp(prefix="cipherlink-demo-"))
                enough = shutil.disk_usage(str(folder)).free > 5 * DEMO_SIZE
                size = DEMO_SIZE if enough else DEMO_SIZE // 10
                source = folder / "demo file.bin"
                block = os.urandom(1024 * 1024)
                with open(str(source), "wb") as handle:
                    for _ in range(size // len(block)):
                        token.check()
                        handle.write(block)
                password = secrets.token_urlsafe(18)
                receiver = core.Receiver(0, password, folder / "received",
                                         progress=report_receive, host="127.0.0.1",
                                         identity=self.identity, resume=False)
                receiver.start()
                server = threading.Thread(target=receiver.serve, kwargs={"once": True},
                                          daemon=True)
                server.start()
                self.events.put(("demo_status", "Encrypting and sending..."))
                began = time.monotonic()
                core.send_files("127.0.0.1", receiver.port, password, [str(source)],
                                report_send, cancel=token, identity=self.identity)
                seconds = time.monotonic() - began
                self.events.put(("demo_status", "Checking the copy..."))
                if file_digest(source) != file_digest(folder / "received" / source.name):
                    raise core.TransferError("The copy is different from the original")
            except Exception as error:  # show every failure in the window
                problem = str(error)
            finally:
                if receiver:
                    receiver.stop()
                if server:
                    server.join(5)
                if folder:
                    shutil.rmtree(str(folder), ignore_errors=True)
            self.events.put(("demo_done", size, seconds, problem))

        self.demo_thread = threading.Thread(target=work, daemon=True)
        self.demo_thread.start()

    def _on_demo_status(self, message):
        self.dashboard.set_demo(message, True)

    def _on_demo_done(self, size, seconds, problem):
        if problem:
            set_bar(self.dashboard.demo_bar, 0)
            self.dashboard.set_demo("Failed: %s" % problem, False, DANGER)
            return
        set_bar(self.dashboard.demo_bar, 1)
        self.dashboard.set_demo("\u2713 %s in %.1f s. The copy is identical (SHA-256)."
                                % (human_size(size), seconds), False, ACCENT)
        self.effects.toast("\u2713  Demo passed: %s/s" % human_size(size / max(seconds, 0.001)))

    def _tick(self):
        """Runs about 30 times a second for animations and the speed graph."""
        if self.closing.is_set():
            return
        now = time.monotonic()
        seconds, self.tick_at = min(0.2, now - self.tick_at), now
        if now - self.sample_at >= 0.25:
            self.sample_at = now
            self.dashboard.add_speed(self._speed("send"), self._speed("receive"))
        if now - self.cleaned_at >= 5:
            self.cleaned_at = now
            gc.collect()
        self.effects.step(seconds)
        if self.page_name == "dashboard":
            self.dashboard.step(seconds, self.effects.animate)
        self._move_marker(seconds)
        self.root.after(33, self._tick)

    def _speed(self, kind):
        """Bytes per second since the previous sample, timed by the progress reports."""
        amount = self.moved[kind] - self.sampled[kind]
        if amount <= 0:
            return 0.0
        span = max(0.02, self.moved_at[kind] - self.sampled_at[kind])
        self.sampled[kind], self.sampled_at[kind] = self.moved[kind], self.moved_at[kind]
        return amount / span

    def _move_marker(self, seconds):
        """The small bar in the menu glides to the chosen page."""
        item = self.nav.get(self.page_name)
        if not item or item.winfo_height() < 10:
            return
        scale = ctk.ScalingTracker.get_widget_scaling(item)
        target = item.winfo_y() / scale + 8
        if self.marker_y is None or not self.effects.animate:
            position = target
        else:
            position = self.marker_y + (target - self.marker_y) * min(1.0, seconds * 14)
            if abs(target - position) < 0.5:
                position = target
        if position != self.marker_y:
            self.marker_y = position
            self.marker.place(x=3, y=position)
            self.marker.lift()

    # ------------------------------------------------------------ send page

    def _build_send(self):
        page, _ = self._page("send", "Send files",
                             "This computer's device code: %s" % self.identity.fingerprint)
        page.grid_columnconfigure((0, 1), weight=1, uniform="half")
        page.grid_rowconfigure(1, weight=1)

        outer, body = card(page, "1   Choose files")
        outer.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        buttons = row_of(body, side="bottom", pady=(8, 0))
        button(buttons, "+ Files", self._add_files, width=72).pack(side="left")
        button(buttons, "+ Folder", self._add_folder, width=76).pack(side="left", padx=6)
        button(buttons, "+ Text", self._compose_text, width=66).pack(side="left")
        button(buttons, "Clear", self._clear, width=56).pack(side="right")
        self.file_list = scroller(body)
        self.file_list.pack(fill="both", expand=True)
        self._render_send_files()

        right = ctk.CTkFrame(page, fg_color="transparent")
        right.grid(row=1, column=1, sticky="nsew")
        outer, body = card(right, "2   Receiver")
        outer.pack(fill="x", padx=6, pady=6)
        self.host = ctk.StringVar()
        self.send_port = ctk.StringVar(value=str(core.DEFAULT_PORT))
        line = row_of(body)
        label(line, "IP", color=MUTED).pack(side="left", padx=(0, 8))
        entry(line, self.host, width=100).pack(side="left", fill="x", expand=True)
        label(line, "Port", color=MUTED).pack(side="left", padx=8)
        entry(line, self.send_port, width=68).pack(side="left")
        line = row_of(body, pady=(8, 0))
        self.find_button = button(line, "Find", self._find, width=70)
        self.find_button.pack(side="left")
        self.found_menu = ctk.CTkOptionMenu(
            line, values=["Press Find"], command=self._pick_found, width=120,
            height=34, corner_radius=9, fg_color=FIELD, button_color=SOFT,
            button_hover_color=SOFT_HOVER, text_color=TEXT, font=font(12),
            dynamic_resizing=False)
        self.found_menu.pack(side="left", fill="x", expand=True, padx=6)
        button(line, "This PC", lambda: self.host.set("127.0.0.1"), width=72).pack(side="left")

        outer, body = card(right, "3   Password")
        outer.pack(fill="x", padx=6, pady=6)
        self.send_password = self._password(body)

        outer, self.send_status, self.send_bar, buttons = self._transfer_card(page)
        outer.grid(row=2, column=0, columnspan=2, sticky="ew", padx=6, pady=(6, 0))
        self.cancel_button = button(buttons, "Cancel", lambda: self.send_token.cancel(),
                                    height=42)
        self.cancel_button.pack(side="left", padx=(0, 8))
        enable(self.cancel_button, False)
        self.send_button = button(buttons, "Send  \u2191", self._send, primary=True,
                                  width=140, height=42)
        self.send_button.pack(side="left")

    def _render_send_files(self):
        show_files(self.file_list, self.paths, self._remove,
                   "No files yet.\nAdd files or a folder to send.")

    def _add(self, paths):
        for path in paths:
            if path and path not in self.paths:
                self.paths.append(path)
        self._render_send_files()

    def _popup(self, title, width, height):
        window = ctk.CTkToplevel(self.root, fg_color=PAGE)
        window.title(title)
        window.geometry("%dx%d" % (width, height))
        window.transient(self.root)

        def bring_forward():
            try:
                window.lift()
                window.focus_force()
            except tk.TclError:
                pass

        window.after(200, bring_forward)
        return window

    def _compose_text(self):
        window = self._popup("Send a text", 440, 320)
        label(window, "Type or paste a message, link or code", 14, "bold").pack(
            anchor="w", padx=18, pady=(14, 6))
        buttons = row_of(window, side="bottom", padx=18, pady=14)
        box = ctk.CTkTextbox(window, fg_color=CARD, text_color=TEXT, corner_radius=10,
                             font=font(13), wrap="word")

        def add():
            text = box.get("1.0", "end-1c")
            if not text.strip():
                return
            if len(text.encode("utf-8")) > TEXT_LIMIT:
                self.effects.toast("That text is too long. Send it as a file.", DANGER)
                return
            folder = tempfile.mkdtemp(prefix="cipherlink-text-")
            self.temp_dirs.append(folder)
            path = os.path.join(folder, TEXT_NAME)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            self._add([path])
            window.destroy()

        button(buttons, "Add to list", add, primary=True, width=120).pack(side="right")
        button(buttons, "Cancel", window.destroy).pack(side="right", padx=8)
        box.pack(fill="both", expand=True, padx=18)
        window.after(250, box.focus_set)
        return window, box, add

    def _show_text(self, ip, path):
        """Show a received text message with a Copy button."""
        try:
            if os.path.getsize(path) > TEXT_LIMIT:
                return
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeError):
            return
        window = self._popup("Message", 440, 300)
        label(window, "Message from %s" % ip, 14, "bold").pack(anchor="w", padx=18, pady=(14, 6))
        buttons = row_of(window, side="bottom", padx=18, pady=14)
        button(buttons, "Copy", lambda: (self._copy(text), self.effects.toast("Copied")),
               primary=True, width=100).pack(side="right")
        button(buttons, "Close", window.destroy).pack(side="right", padx=8)
        box = ctk.CTkTextbox(window, fg_color=CARD, text_color=TEXT, corner_radius=10,
                             font=font(13), wrap="word")
        box.pack(fill="both", expand=True, padx=18)
        box.insert("end", text)
        box.configure(state="disabled")

    def _add_files(self):
        self._add(filedialog.askopenfilenames())

    def _add_folder(self):
        self._add([filedialog.askdirectory()])

    def _remove(self, index):
        del self.paths[index]
        self._render_send_files()

    def _clear(self):
        self.paths = []
        self._render_send_files()

    def _find(self):
        enable(self.find_button, False)
        self.send_status.set("Looking for receivers on this network...")

        def work():
            try:
                self.events.put(("found", discovery.discover()))
            except OSError:
                self.events.put(("found", []))

        threading.Thread(target=work, daemon=True).start()

    def _pick_found(self, choice):
        if choice in self.found:
            ip, port = self.found[choice]
            self.host.set(ip)
            self.send_port.set(str(port))

    @staticmethod
    def _port(text):
        if not text.strip().isdigit() or not 1 <= int(text) <= 65535:
            raise ValueError("Port must be a number from 1 to 65535")
        return int(text)

    def _progress_callback(self, side):
        last = [0.0]

        def report(done, total, name):
            now = time.monotonic()
            if done == total or now - last[0] >= 0.1:
                last[0] = now
                self.events.put(("progress", side, done, total, name, now))

        return report

    def _send(self):
        host, password, paths = self.host.get().strip(), self.send_password.get(), list(self.paths)
        try:
            port = self._port(self.send_port.get())
            if not paths:
                raise ValueError("Add at least one file or folder")
            if not host:
                raise ValueError("Enter the receiver's IP, or press Find")
            core.check_password(password)
        except (ValueError, core.TransferError) as error:
            self.send_status.set(str(error))
            return

        token = self.send_token = core.CancelToken()
        self.started.pop("send", None)
        self.last_done["send"] = 0
        set_bar(self.send_bar, 0)
        enable(self.send_button, False, primary=True)
        enable(self.cancel_button, True)

        def check_device(peer):
            before = self.trust.last_at(host, peer["key"])
            if before in (None, peer["fingerprint"]):
                return True
            message = ("The computer at %s is not the same device as last time.\n\n"
                       "Last time: %s\nNow: %s  (%s)\n\nAsk the receiver for their device "
                       "code before you continue." % (host, before, peer["fingerprint"],
                                                      peer["name"]))
            return self._ask(lambda: token.cancelled, "confirm", "Different device", message)

        def work():
            try:
                stats = {}
                count, total = core.send_files(
                    host, port, password, paths, self._progress_callback("send"),
                    lambda message: self.events.put(("send_status", message)), token,
                    identity=self.identity, on_peer=check_device, stats=stats)
                self.trust.remember(stats["peer"]["key"], stats["peer"]["name"], host)
                self.events.put(("sent", host, count, total, None, stats))
            except Exception as error:  # show every failure in the window
                self.events.put(("sent", host, 0, 0, str(error), {}))

        self.send_thread = threading.Thread(target=work, daemon=True)
        self.send_thread.start()

    # ------------------------------------------------------------ receive page

    def _build_receive(self):
        page, _ = self._page("receive", "Receive files",
                             "Start, then give the sender your IP and password.  "
                             "Device code: %s" % self.identity.fingerprint)
        page.grid_columnconfigure((0, 1), weight=1, uniform="half")
        page.grid_rowconfigure(4, weight=1)

        outer, body = card(page, "This computer")
        outer.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        line = row_of(body)
        label(line, self.ips[0], 22, "bold", ACCENT).pack(side="left")
        button(line, "Copy", lambda: self._copy(self.ips[0]), width=60).pack(side="right")
        line = row_of(body, pady=(8, 0))
        label(line, "Port", color=MUTED).pack(side="left", padx=(0, 8))
        self.receive_port = ctk.StringVar(value=str(core.DEFAULT_PORT))
        entry(line, self.receive_port, width=80).pack(side="left")

        outer, body = card(page, "Save files to")
        outer.grid(row=1, column=1, sticky="nsew", padx=6, pady=6)
        entry(row_of(body), self.save_dir).pack(fill="x")
        line = row_of(body, pady=(8, 0))
        button(line, "Browse", self._browse).pack(side="left")
        button(line, "Open folder", self._open_folder, width=100).pack(side="left", padx=6)

        outer, body = card(page, "Password")
        outer.grid(row=2, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        self.receive_password = self._password(body, copy=True)

        outer, self.receive_status, self.receive_bar, buttons = self._transfer_card(page)
        outer.grid(row=3, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        self.stop_button = button(buttons, "Stop", self._stop_receiving, height=42)
        self.stop_button.pack(side="left", padx=(0, 8))
        enable(self.stop_button, False)
        self.start_button = button(buttons, "Start receiving", self._start_receiving,
                                   primary=True, width=150, height=42)
        self.start_button.pack(side="left")

        outer, body = card(page)
        outer.grid(row=4, column=0, columnspan=2, sticky="nsew", padx=6, pady=(6, 0))
        self.log = log_box(body)
        self._log("Press Start receiving when you are ready.")

    def _browse(self):
        folder = filedialog.askdirectory()
        if folder:
            self.save_dir.set(folder)

    def _open_folder(self):
        folder = self.save_dir.get()
        try:
            os.makedirs(folder, exist_ok=True)
            if sys.platform.startswith("win"):
                os.startfile(folder)
            else:
                subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", folder])
        except OSError as error:
            self.receive_status.set("Could not open the folder: %s" % error)

    def _ask(self, gave_up, *question):
        """Called on a network thread: put a question in the window and wait for the answer."""
        with self.asking:
            if self.closing.is_set() or gave_up():
                return False
            answered, answer = threading.Event(), []
            self.events.put(question + (answered, answer))
            deadline = time.monotonic() + core.DECISION_TIMEOUT
            while not answered.wait(0.2):
                if self.closing.is_set():
                    return False
                if gave_up() or time.monotonic() > deadline:
                    self.events.put(("withdraw", answered))
                    return False
            return answer[0]

    def _ask_to_accept(self, ip, files):
        receiver = self.receiver
        return self._ask(lambda: receiver.token.cancelled, "offer", "desktop", ip, files)

    def _ask_phone(self, web, ip, files):
        return self._ask(lambda: self.web is not web, "offer", "phone", ip, files)

    def _start_receiving(self):
        try:
            if not self.save_dir.get().strip():
                raise ValueError("Choose a folder to save into")
            lock = self._lock_for_new_files()
            if lock and lock == self.receive_password.get():
                raise ValueError("Use a lock password that is different from the "
                                 "transfer password")
            receiver = core.Receiver(
                self._port(self.receive_port.get()), self.receive_password.get(),
                self.save_dir.get().strip(), on_offer=self._ask_to_accept,
                on_event=lambda kind, info: self.events.put(("receiver", kind, info)),
                progress=self._progress_callback("receive"), identity=self.identity,
                trust=self.trust, lock_password=lock,
                receipts=identity.DATA_DIR / "receipts" if self.keep_history.get() else None)
            receiver.start()
        except (ValueError, core.TransferError) as error:
            self.receive_status.set(str(error))
            return
        except OSError as error:
            self.receive_status.set("Could not start (is the port already in use?): %s" % error)
            return

        self.receiver = receiver
        self.senders = {}
        self.started.pop("receive", None)
        if lock:
            self._log("Received files will be locked with your lock password.")
        self.responder = discovery.Responder(receiver.port)
        try:
            self.responder.start()
        except OSError:
            self.responder = None
            self._log("Discovery is unavailable; the sender must type your IP.")
        enable(self.start_button, False, primary=True)
        enable(self.stop_button, True)
        set_bar(self.receive_bar, 0)
        self.receive_status.set("\u25cf  Waiting for a sender on port %d..." % receiver.port)
        self._log("Listening on port %d" % receiver.port)
        self.dashboard.set_status("receive", True, "On \u00b7 port %d" % receiver.port)
        self.receive_thread = threading.Thread(target=receiver.serve, daemon=True)
        self.receive_thread.start()

    def _stop_receiving(self):
        if self.receiver:
            self.receiver.stop()

    # ------------------------------------------------------------ phone page

    def _build_phone(self):
        page, _ = self._page("phone", "Phone / Browser",
                             "Any phone on the same Wi-Fi. Nothing to install on it.")
        page.grid_columnconfigure((0, 1), weight=1, uniform="half")
        page.grid_rowconfigure(2, weight=1)

        outer, body = card(page)
        outer.grid(row=1, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        self.qr_size = int(180 * ctk.ScalingTracker.get_window_scaling(self.root))
        mode = 1 if ctk.get_appearance_mode() == "Dark" else 0
        self.qr = tk.Canvas(body, width=self.qr_size, height=self.qr_size, bg=CARD[mode],
                            highlightthickness=0)
        self.qr.pack(side="left", anchor="n")
        self._qr_hint()
        side = ctk.CTkFrame(body, fg_color="transparent", height=10)
        side.pack(side="left", fill="both", expand=True, padx=(18, 0))
        line = row_of(side)
        self.web_start = button(line, "Start sharing", self._start_web, primary=True,
                                width=130, height=40)
        self.web_start.pack(side="left")
        self.web_stop = button(line, "Stop", self._stop_web, height=40)
        self.web_stop.pack(side="left", padx=8)
        enable(self.web_stop, False)
        self.web_info = ctk.StringVar(value="Press Start sharing, then scan the code.")
        line = row_of(side, pady=(10, 0))
        entry(line, self.web_info, state="readonly").pack(side="left", fill="x", expand=True)
        button(line, "Copy", lambda: self._copy(self.web.address if self.web else ""),
               width=60).pack(side="left", padx=(6, 0))
        self.web_code = ctk.StringVar()
        ctk.CTkLabel(side, textvariable=self.web_code, text="", text_color=ACCENT,
                     font=font(24, "bold", "Consolas"), height=34).pack(anchor="w", pady=(6, 0))
        self.web_fingerprint = ctk.StringVar()
        label(side, "", 10, color=MUTED, textvariable=self.web_fingerprint, wraplength=420,
              justify="left", height=14).pack(anchor="w")

        outer, body = card(page, "Files the phone can download")
        outer.grid(row=2, column=0, sticky="nsew", padx=6, pady=(6, 0))
        button(row_of(body, side="bottom", pady=(8, 0)), "Add files", self._web_add,
               width=96).pack(side="left")
        self.web_list = scroller(body)
        self.web_list.pack(fill="both", expand=True)
        self._render_web_files()

        outer, body = card(page, "Activity")
        outer.grid(row=2, column=1, sticky="nsew", padx=6, pady=(6, 0))
        label(body, "Uploads go to the folder set on the Receive page.", 11, color=MUTED,
              height=16).pack(side="bottom", anchor="w", pady=(4, 0))
        self.web_log = log_box(body)

    def _qr_hint(self):
        self.qr.delete("all")
        self.qr.create_text(self.qr_size / 2, self.qr_size / 2, text="QR code\nappears here",
                            fill="#8f97a8", justify="center")

    def _render_web_files(self):
        show_files(self.web_list, self.web_files, self._web_remove, "Nothing shared yet.")

    def _web_add(self):
        for path in filedialog.askopenfilenames():
            if path not in self.web_files:
                self.web_files.append(path)
                if self.web:
                    self.web.share(path)
        self._render_web_files()

    def _web_remove(self, index):
        if self.web:
            self.web.unshare(self.web_files[index])
        del self.web_files[index]
        self._render_web_files()

    def _draw_qr(self, text):
        self.qr.delete("all")
        try:
            import qrcode
        except ImportError:
            self.qr.create_text(self.qr_size / 2, self.qr_size / 2, fill="#8f97a8",
                                justify="center", width=self.qr_size - 20,
                                text="For a QR code run:\npip install qrcode")
            return
        code = qrcode.QRCode(border=3)
        code.add_data(text)
        code.make(fit=True)
        matrix = code.get_matrix()
        cell = self.qr_size // len(matrix)
        margin = (self.qr_size - cell * len(matrix)) // 2
        self.qr.create_rectangle(0, 0, self.qr_size, self.qr_size, fill="white", width=0)
        for y, row in enumerate(matrix):
            for x, dark in enumerate(row):
                if dark:
                    left, top = margin + x * cell, margin + y * cell
                    self.qr.create_rectangle(left, top, left + cell, top + cell,
                                             fill="black", width=0)

    def _start_web(self):
        try:
            if not self.save_dir.get().strip():
                raise ValueError("Choose a save folder on the Receive page")
            web = webshare.WebShare(
                self.save_dir.get().strip(),
                on_event=lambda kind, info: self.events.put(("web", kind, info)),
                lock_password=self._lock_for_new_files())
            web.approve = self._phone_question(web)
            for path in self.web_files:
                if os.path.isfile(path):
                    web.share(path)
            web.start()
        except (ValueError, OSError, core.TransferError) as error:
            self.web_info.set("Could not start: %s" % error)
            return
        self.web = web
        self._draw_qr(web.link)
        self.web_info.set(web.address)
        self.web_code.set("%s-%s" % (web.code[:4], web.code[4:]))
        pairs = web.fingerprint.split(":")
        self.web_fingerprint.set("Certificate SHA-256:\n%s\n%s" % (
            ":".join(pairs[:16]), ":".join(pairs[16:])))
        enable(self.web_start, False, primary=True)
        enable(self.web_stop, True)
        self._log("Sharing started", self.web_log)
        self.dashboard.set_status("phone", True, "On")

    def _stop_web(self):
        if not self.web:
            return
        self.web.stop()
        self.web = None
        self.qr.configure(bg=CARD[1 if self.dark.get() else 0])
        self._qr_hint()
        self.web_info.set("Not sharing")
        self.web_code.set("")
        self.web_fingerprint.set("")
        enable(self.web_start, True, primary=True)
        enable(self.web_stop, False)
        self._log("Sharing stopped", self.web_log)
        self.dashboard.set_status("phone", False, "Off")

    # ------------------------------------------------------------ send by link

    def _build_link(self):
        page, _ = self._page("link", "Send by link",
                             "Your friend only needs a browser. Max 100 MB.")
        page.grid_columnconfigure((0, 1), weight=1, uniform="half")
        page.grid_rowconfigure(2, weight=1)

        outer, body = card(page)
        outer.grid(row=1, column=0, columnspan=2, sticky="ew", padx=6, pady=(0, 6))
        line = row_of(body)
        label(line, "Website", color=MUTED).pack(side="left", padx=(0, 8))
        entry(line, self.link_site, width=100).pack(side="left", fill="x", expand=True)
        label(line, "Upload code", color=MUTED).pack(side="left", padx=(14, 8))
        self.link_code = ctk.StringVar()  # kept in memory only, never written to disk
        entry(line, self.link_code, width=190, show="*").pack(side="left")

        outer, body = card(page, "Files to send")
        outer.grid(row=2, column=0, sticky="nsew", padx=6, pady=(0, 6))
        self.link_button = button(body, "Create link", self._link_send, primary=True, height=38)
        self.link_button.pack(side="bottom", fill="x", pady=(8, 0))
        self.link_once = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(body, text="Delete after the first download", variable=self.link_once,
                        fg_color=ACCENT, text_color=TEXT, font=font(12), checkbox_width=18,
                        checkbox_height=18).pack(side="bottom", anchor="w", pady=(8, 0))
        line = row_of(body, side="bottom", pady=(8, 0))
        self.link_keep = ctk.CTkOptionMenu(line, values=list(weblink.TTLS), width=100,
                                           height=34, fg_color=SOFT, button_color=SOFT,
                                           button_hover_color=SOFT_HOVER, text_color=TEXT,
                                           font=font(13))
        self.link_keep.set("1 day")
        self.link_keep.pack(side="left")
        self.link_password = ctk.StringVar()
        entry(line, self.link_password, width=80, show="*").pack(side="right", fill="x",
                                                                expand=True)
        label(line, "Password", 12, color=MUTED).pack(side="right", padx=(10, 6))
        button(row_of(body, side="bottom", pady=(8, 0)), "Add files", self._link_add,
               width=96).pack(side="left")
        self.link_list = scroller(body)
        self.link_list.pack(fill="both", expand=True)
        self._render_link_files()

        column = ctk.CTkFrame(page, fg_color="transparent")
        column.grid(row=2, column=1, sticky="nsew")
        outer, body = card(column, "Your link")
        outer.pack(fill="x", padx=6, pady=(0, 6))
        self.link_shown = ctk.StringVar(value="Appears here")
        entry(row_of(body), self.link_shown, state="readonly").pack(fill="x")
        line = row_of(body, pady=(8, 0))
        button(line, "Copy", lambda: self._copy(self.link_made), width=70).pack(side="left")
        self.link_delete = button(line, "Delete now", self._link_delete, width=100)
        self.link_delete.pack(side="left", padx=6)
        enable(self.link_delete, False)
        self.link_sender = ctk.StringVar(value="")
        label(body, "", 11, color=MUTED, textvariable=self.link_sender, height=16).pack(
            anchor="w", pady=(4, 0))

        outer, body = card(column, "Open a link")
        outer.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.link_paste = ctk.StringVar()
        entry(row_of(body), self.link_paste).pack(fill="x")
        line = row_of(body, pady=(8, 0))
        self.link_open_password = ctk.StringVar()
        label(line, "Password", 12, color=MUTED).pack(side="left", padx=(0, 6))
        entry(line, self.link_open_password, width=80, show="*").pack(side="left", fill="x",
                                                                     expand=True)
        self.link_open = button(line, "Get files", self._link_get, width=90)
        self.link_open.pack(side="left", padx=(8, 0))

        outer, self.link_status, self.link_bar, buttons = self._transfer_card(page)
        outer.grid(row=3, column=0, columnspan=2, sticky="ew", padx=6)
        self.link_stop = button(buttons, "Cancel", self.link_cancel.set, height=38)
        self.link_stop.pack()
        enable(self.link_stop, False)

    def _render_link_files(self):
        show_files(self.link_list, self.link_files, self._link_remove,
                   "Add the files you want to send.")

    def _link_add(self):
        for path in filedialog.askopenfilenames():
            if path not in self.link_files:
                self.link_files.append(path)
        self._render_link_files()

    def _link_remove(self, index):
        del self.link_files[index]
        self._render_link_files()

    def _link_busy(self, busy):
        enable(self.link_button, not busy, primary=True)
        enable(self.link_open, not busy)
        enable(self.link_stop, busy)

    def _link_run(self, work):
        self.link_cancel.clear()
        self._link_busy(True)
        set_bar(self.link_bar, 0)
        self.link_thread = threading.Thread(target=work, daemon=True)
        self.link_thread.start()

    def _link_progress(self, verb):
        started, last = time.monotonic(), [0.0]

        def report(done, total):
            now = time.monotonic()
            if done == total or now - last[0] >= 0.1:
                last[0] = now
                self.events.put(("link_progress", verb, done, total, now - started))

        return report

    def _on_link_progress(self, verb, done, total, seconds):
        part = done / total if total else 1
        set_bar(self.link_bar, part * 0.99)
        if verb == "Sending" and part >= 1:
            self.link_status.set("Almost done, saving...")
            return
        text = "%s...  %d%%" % (verb, part * 100)
        if seconds > 2 and part > 0.05:
            text += "  (about %d sec left)" % max(1, round(seconds / part - seconds))
        self.link_status.set(text)

    def _link_send(self):
        site, code = self.link_site.get().strip(), self.link_code.get().strip()
        paths, password = list(self.link_files), self.link_password.get()
        ttl, once = weblink.TTLS[self.link_keep.get()], self.link_once.get()
        try:
            weblink.site_origin(site)
            if not paths:
                raise ValueError("Add at least one file")
            if not code:
                raise ValueError("Type the upload code")
        except (ValueError, weblink.LinkError) as error:
            self.link_status.set(str(error))
            return
        self._save_settings()
        self.link_status.set("Preparing...")

        def work():
            try:
                result = weblink.send(site, code, paths, ttl, password, once,
                                      self._link_progress("Sending"), self.link_cancel.is_set)
                self.events.put(("link_sent", result, None))
            except Exception as error:  # show every failure in the window
                self.events.put(("link_sent", None, str(error)))

        self._link_run(work)

    def _on_link_sent(self, result, error):
        self._link_busy(False)
        if error:
            set_bar(self.link_bar, 0)
            self.link_status.set(error)
            self._record("Sent", "website link", 0, 0, error)
            return
        set_bar(self.link_bar, 1)
        self.link_made = result["link"]
        self.link_shown.set(result["link"])
        self.link_sender.set("Your sender code: %s" % result["sender"])
        enable(self.link_delete, True)
        self.link_password.set("")
        self.link_status.set(
            "Ready. Press Copy and send the link to your friend." if result.get("size_hidden")
            else "Ready. Update your website to also hide file sizes.")
        self._record("Sent", "website link", result["files"], result["bytes"], "OK")
        self.effects.toast("\u2713  Link created")

    def _link_delete(self):
        link, code = self.link_made, self.link_code.get().strip()
        enable(self.link_delete, False)

        def work():
            try:
                weblink.delete(code, link)
                self.events.put(("link_deleted", link, None))
            except Exception as error:
                self.events.put(("link_deleted", link, str(error)))

        threading.Thread(target=work, daemon=True).start()

    def _on_link_deleted(self, link, error):
        if error:
            enable(self.link_delete, True)
            self.link_status.set(error)
            return
        if link == self.link_made:
            self.link_made = ""
            self.link_shown.set("Appears here")
        self.link_status.set("Deleted. It can take a minute to disappear everywhere.")

    def _link_get(self):
        link, password = self.link_paste.get().strip(), self.link_open_password.get()
        try:
            weblink.parse_link(link)
            if not self.save_dir.get().strip():
                raise ValueError("Choose a save folder on the Receive page")
            lock = self._lock_for_new_files()
        except (ValueError, weblink.LinkError) as error:
            self.link_status.set(str(error))
            return
        folder = self.save_dir.get().strip()
        self.link_status.set("Checking the link...")

        def work():
            try:
                opened = weblink.open_link(link, password)
                if not self._ask(self.link_cancel.is_set, "link_offer", opened):
                    self.events.put(("link_saved", None, [], False, "Not downloaded"))
                    return
                saved, used_up = weblink.download(
                    opened, folder, self._link_progress("Downloading"),
                    self.link_cancel.is_set, lock)
                self.events.put(("link_saved", opened, saved, used_up, None))
            except Exception as error:
                self.events.put(("link_saved", None, [], False, str(error)))

        self._link_run(work)

    def _on_link_offer(self, opened, answered, answer):
        window, _ = self._question_window("Files in this link", 440, answered, answer,
                                          "Save", "Cancel")
        label(window, "%d file(s)  \u00b7  %s" % (len(opened.files), human_size(opened.total)),
              16, "bold").pack(anchor="w", padx=18, pady=(16, 0))
        label(window, "From %s" % opened.site.split("://")[1], 12, color=MUTED).pack(
            anchor="w", padx=18)
        if opened.sender:
            label(window, "Sender code: %s" % opened.sender, 14, "bold").pack(
                anchor="w", padx=18, pady=(8, 0))
            text, color = (("\u2713  You have had files from this sender before", ACCENT)
                           if opened.known else
                           ("New sender. Call them and check the code.", MUTED))
        else:
            text, color = "Not signed: this link cannot show who sent it.", MUTED
        label(window, text, 12, color=color).pack(anchor="w", padx=18)
        if opened.programs:
            label(window, "\u26a0  %s can run programs or scripts. Save only if you "
                  "expected it." % shorten(opened.programs[0], 30), 12, "bold", DANGER,
                  wraplength=420, justify="left").pack(anchor="w", padx=18, pady=(8, 0))
        names = ctk.CTkTextbox(window, fg_color=CARD, text_color=TEXT, corner_radius=10,
                               font=font(12))
        names.pack(fill="both", expand=True, padx=18, pady=(10, 0))
        names.insert("end", "\n".join("%s   (%s)" % (name, human_size(size))
                                      for name, size in opened.files))
        names.configure(state="disabled")

    def _on_link_saved(self, opened, saved, used_up, error):
        self._link_busy(False)
        if error:
            set_bar(self.link_bar, 0)
            self.link_status.set(error)
            return
        set_bar(self.link_bar, 1)
        self.link_paste.set("")
        self.link_open_password.set("")
        self.link_status.set("Saved %d file(s) in %s%s" % (
            len(saved), os.path.dirname(saved[0]),
            ". The link is now used up." if used_up else ""))
        self._record("Received", "website link", len(saved), opened.total, "OK")
        self.effects.toast("\u2713  Files saved", BLUE)

    # ------------------------------------------------------------ history page

    def _build_history(self):
        page, head = self._page("history", "History", "Your latest transfers on this computer.")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)
        button(head, "Clear history", self._clear_history, width=110).place(
            relx=1.0, rely=0.5, anchor="e")
        button(head, "Export CSV", self._export_history, width=100).place(
            relx=1.0, rely=0.5, x=-118, anchor="e")
        outer, body = card(page)
        outer.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=6, pady=6)
        self.history = scroller(body)
        self.history.pack(fill="both", expand=True)
        self.no_history = label(self.history, "Nothing yet. Your transfers will appear here.",
                                color=MUTED)
        self.no_history.pack(pady=30)
        for item in read_history()[-SHOWN_HISTORY:]:
            self._show_history(item)

    def _show_history(self, item):
        sent, ok = item["kind"] == "Sent", item["result"] == "OK"
        title = "%s %s" % ("Sent to" if sent else "Received from", item["peer"])
        detail = "  \u00b7  ".join(part for part in (item["size"], item["time"]) if part != "-")
        self.no_history.pack_forget()
        line = ctk.CTkFrame(self.history, fg_color=FIELD, corner_radius=10, height=54)
        if self.history_rows:
            line.pack(fill="x", pady=3, before=self.history_rows[-1])  # newest on top
        else:
            line.pack(fill="x", pady=3)
        label(line, "\u2191" if sent else "\u2193", 22, "bold", ACCENT if sent else BLUE,
              width=40).pack(side="left", padx=(8, 4), pady=6)
        label(line, "Done" if ok else "Failed", 13, "bold", ACCENT if ok else DANGER).pack(
            side="right", padx=14)
        text = ctk.CTkFrame(line, fg_color="transparent", height=10)
        text.pack(side="left", fill="x", expand=True, pady=6)
        label(text, title, 13, "bold", height=18).pack(anchor="w")
        if not ok:
            reason = item["result"]
            detail += "  \u00b7  " + (reason if len(reason) <= 60 else reason[:59] + "\u2026")
        label(text, detail, 12, color=MUTED, height=16).pack(anchor="w")
        self.history_rows.append(line)
        if len(self.history_rows) > SHOWN_HISTORY:
            self.history_rows.pop(0).destroy()

    def _record(self, kind, peer, files, size, result):
        if not self.keep_history.get():
            return
        item = {"time": time.strftime("%Y-%m-%d %H:%M"), "kind": kind, "peer": peer,
                "size": "%d file(s), %s" % (files, human_size(size)) if files else "-",
                "files": files, "bytes": size, "result": result}
        self._show_history(item)
        try:
            with open(str(HISTORY_FILE), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(item) + "\n")
        except OSError:
            pass
        if self.page_name == "dashboard":
            self._refresh_dashboard()

    def _export_history(self):
        records = read_history()
        if not records:
            self.effects.toast("There is no history to export yet")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            initialfile="cipherlink-history.csv",
                                            filetypes=[("CSV file", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(["time", "kind", "peer", "files", "bytes", "result"])
                for item in records:
                    files, size = record_amounts(item)
                    writer.writerow([safe_cell(value) for value in (
                        item["time"], item["kind"], item["peer"], files, int(size),
                        item["result"])])
        except OSError as error:
            self.effects.toast("Could not save: %s" % error, DANGER)
            return
        self.effects.toast("\u2713  Saved %d records" % len(records))

    def _clear_history(self):
        if messagebox.askyesno("Clear history", "Delete the transfer history?"):
            for line in self.history_rows:
                line.destroy()
            self.history_rows = []
            self.no_history.pack(pady=30)
            try:
                HISTORY_FILE.unlink()
            except OSError:
                pass

    # ------------------------------------------------------------ security page

    def _build_security(self):
        page, _ = self._page("security", "Security",
                             "Who you are, and what is kept on this computer.")
        page.grid_columnconfigure((0, 1), weight=1, uniform="half")
        page.grid_rowconfigure(3, weight=1)

        outer, body = card(page, "This computer")
        outer.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        line = row_of(body)
        label(line, self.identity.fingerprint, 22, "bold", ACCENT).pack(side="left")
        button(line, "Copy", lambda: self._copy(self.identity.fingerprint), width=60).pack(
            side="right")
        label(body, "The other side sees this code. Compare it the first time."
              "\nSigned with Ed25519 and ML-DSA.", 11,
              color=MUTED, wraplength=320, justify="left").pack(anchor="w", pady=(8, 0))

        outer, body = card(page, "Privacy")
        outer.grid(row=1, column=1, sticky="nsew", padx=6, pady=6)
        for text, variable, command in (
                ("Keep history and receipts", self.keep_history, self._history_changed),
                ("Ask me before a phone uploads", self.ask_phone, self._ask_phone_changed)):
            ctk.CTkSwitch(body, text=text, variable=variable, command=command,
                          progress_color=ACCENT, text_color=TEXT, font=font(13)).pack(
                anchor="w", pady=4)
        self.app_password = ctk.BooleanVar(value=applock.state() == "on")
        ctk.CTkSwitch(body, text="Password to open the app", variable=self.app_password,
                      command=self._app_password_changed, progress_color=ACCENT,
                      text_color=TEXT, font=font(13)).pack(anchor="w", pady=4)

        outer, body = card(page)
        outer.grid(row=2, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        ctk.CTkSwitch(body, text="Lock received files (needs the lock password to open them)",
                      variable=self.lock_files, command=self._lock_changed,
                      progress_color=ACCENT, text_color=TEXT, font=font(14, "bold")).pack(
            anchor="w", pady=(0, 8))
        self.lock_password = self._password(body, copy=True)
        line = row_of(body, pady=(2, 0))
        button(line, "Unlock a file...", self._unlock_file, width=120).pack(side="left")
        button(line, "Check a receipt...", self._check_receipt, width=130).pack(
            side="left", padx=8)
        label(line, "A forgotten lock password cannot be recovered.", 11,
              color=MUTED).pack(side="left", padx=4)

        outer, body = card(page)
        outer.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=6, pady=(6, 0))
        head = row_of(body)
        label(head, "Devices you have exchanged files with", 14, "bold").pack(side="left")
        button(head, "Forget all", self._forget_devices, width=90, height=28).pack(side="right")
        self.device_list = scroller(body)
        self.device_list.pack(fill="both", expand=True, pady=(6, 0))

    def _render_devices(self):
        for child in self.device_list.winfo_children():
            child.destroy()
        known = self.trust.devices()
        if not known:
            label(self.device_list, "None yet.", color=MUTED).pack(pady=12)
        for name, code, seen in known[:SHOWN_HISTORY]:
            line = ctk.CTkFrame(self.device_list, fg_color=FIELD, corner_radius=8, height=30)
            line.pack(fill="x", pady=2)
            label(line, shorten(name, 30), 13, "bold", height=22).pack(side="left", padx=10,
                                                                       pady=3)
            label(line, seen, 11, color=MUTED, height=22).pack(side="right", padx=10)
            label(line, code, 13, color=ACCENT, height=22).pack(side="right", padx=10)

    def _forget_devices(self):
        if messagebox.askyesno("Forget devices", "Forget all remembered devices?"):
            self.trust.forget_all()
            self._render_devices()

    def _app_password_changed(self):
        turning_on = self.app_password.get()
        self.app_password.set(not turning_on)  # stays as it was until the form succeeds
        window = ctk.CTkToplevel(self.root, fg_color=PAGE)
        window.title("App password")
        window.geometry("420x360")
        window.transient(self.root)

        def done(changed):
            window.destroy()
            self.app_password.set(applock.state() == "on")
            if changed:
                self.effects.toast("App password is on" if turning_on else "App password is off")

        lockscreen.PasswordForm(window, "create" if turning_on else "remove", done)
        window.protocol("WM_DELETE_WINDOW", lambda: done(False))

        def bring_forward():
            try:
                window.grab_set()
                window.lift()
                window.focus_force()
            except tk.TclError:
                pass

        window.after(200, bring_forward)

    def _lock_for_new_files(self):
        """The lock password if locking is on, None if it is off."""
        if not self.lock_files.get():
            return None
        if len(self.lock_password.get()) < vault.MIN_PASSWORD_LENGTH:
            raise ValueError("Locking is on: type a lock password on the Security page")
        return self.lock_password.get()

    def _lock_changed(self):
        self._save_settings()
        if self.receiver or self.web:
            self.effects.toast("Press Stop, then Start again, to apply this")

    def _history_changed(self):
        self._save_settings()
        if self.receiver:
            self.receiver.receipts = (identity.DATA_DIR / "receipts"
                                      if self.keep_history.get() else None)

    def _phone_question(self, web):
        if not self.ask_phone.get():
            return None
        return lambda ip, files: self._ask_phone(web, ip, files)

    def _ask_phone_changed(self):
        self._save_settings()
        if self.web:
            self.web.approve = self._phone_question(self.web)

    def _unlock_file(self):
        password = self.lock_password.get()
        if len(password) < vault.MIN_PASSWORD_LENGTH:
            self.effects.toast("Type the lock password first", DANGER)
            return
        path = filedialog.askopenfilename(initialdir=self.save_dir.get(),
                                          filetypes=[("Locked files", "*.locked"),
                                                     ("All files", "*.*")])
        if not path:
            return
        self.effects.toast("Unlocking...")

        def work():
            try:
                self.events.put(("unlocked", vault.Vault(password).unlock(path), None))
            except (vault.VaultError, OSError) as error:
                self.events.put(("unlocked", None, str(error)))

        threading.Thread(target=work, daemon=True).start()

    def _on_unlocked(self, path, problem):
        if problem:
            self.effects.toast(problem, DANGER)
        else:
            self.effects.toast("\u2713  Saved %s" % shorten(os.path.basename(path), 40))

    def _check_receipt(self):
        path = filedialog.askopenfilename(initialdir=str(identity.DATA_DIR / "receipts"),
                                          filetypes=[("Receipts", "*.json")])
        if not path:
            return

        def work():
            try:
                self.events.put(("checked", identity.check_receipt(path), None))
            except (ValueError, OSError) as error:
                self.events.put(("checked", None, str(error)))

        threading.Thread(target=work, daemon=True).start()

    def _on_checked(self, result, problem):
        if problem:
            self.effects.toast(problem, DANGER)
            return
        window = self._popup("Receipt", 460, 340)
        genuine = result["genuine"]
        label(window, "\u2713  The signature is genuine" if genuine else
              "\u2717  The signature does NOT match this receipt", 16, "bold",
              ACCENT if genuine else DANGER).pack(anchor="w", padx=18, pady=(16, 0))
        label(window, "Sent by %s  (%s)\n%s" % (shorten(result["sender"], 30),
                                                result["fingerprint"], result["time"]),
              color=MUTED, justify="left").pack(anchor="w", padx=18, pady=(4, 0))
        box = ctk.CTkTextbox(window, fg_color=CARD, text_color=TEXT, corner_radius=10,
                             font=font(12))
        box.pack(fill="both", expand=True, padx=18, pady=16)
        words = {"unchanged": "same as received", "changed": "CHANGED since it was received",
                 "missing": "not found now", "locked": "locked (unlock to compare)"}
        box.insert("end", "\n".join("%s:  %s" % (name, words[state])
                                    for name, state in result["files"]))
        box.configure(state="disabled")

    # ------------------------------------------------------------ messages from threads

    def _log(self, message, widget=None):
        widget = widget or self.log
        widget.configure(state="normal")
        widget.insert("end", "%s  %s\n" % (time.strftime("%H:%M:%S"), message))
        widget.see("end")
        widget.configure(state="disabled")

    def _poll(self):
        try:
            while True:
                message = self.events.get_nowait()
                getattr(self, "_on_" + message[0])(*message[1:])
        except queue.Empty:
            pass
        if not self.closing.is_set():
            self.root.after(100, self._poll)

    def _on_progress(self, side, done, total, name, now):
        kind = "send" if side.endswith("send") else "receive"
        last = self.last_done.get(side, 0)
        self.moved[kind] += done - last if done >= last else done
        self.moved_at[kind] = now
        if not last or done < last:  # a new transfer: start timing from its first report
            self.sampled[kind], self.sampled_at[kind] = self.moved[kind], now
        self.last_done[side] = done
        if side.startswith("demo"):
            if side == "demo_send":
                set_bar(self.dashboard.demo_bar, done / total if total else 1)
            return
        bar, status = ((self.send_bar, self.send_status) if side == "send"
                       else (self.receive_bar, self.receive_status))
        start_time = self.started.setdefault(side, (now, done))
        elapsed = now - start_time[0]
        speed = (done - start_time[1]) / elapsed if elapsed > 0.2 else 0
        set_bar(bar, done / total if total else 1)
        text = "%s  \u00b7  %s of %s" % (shorten(name, 28), human_size(done), human_size(total))
        if speed:
            text += "  \u00b7  %s/s  \u00b7  %ds left" % (human_size(speed),
                                                          (total - done) / speed)
        status.set(text)

    def _on_send_status(self, message):
        self.send_status.set(message)

    def _on_found(self, found):
        enable(self.find_button, True)
        self.found = {"%s:%d  (%s)" % (ip, port, name): (ip, port) for name, ip, port in found}
        if self.found:
            names = list(self.found)
            self.found_menu.configure(values=names)
            self.found_menu.set(names[0])
            self._pick_found(names[0])
            self.send_status.set("Found %d receiver(s)" % len(names))
        else:
            self.found_menu.configure(values=["None found"])
            self.found_menu.set("None found")
            self.send_status.set("No receivers found. Start receiving on the other "
                                 "computer, or type its IP.")

    def _on_sent(self, host, count, total, error, stats):
        enable(self.send_button, True, primary=True)
        enable(self.cancel_button, False)
        if error:
            self.send_status.set("Failed: %s" % error)
            self._record("Sent", host, 0, 0, error)
            self.effects.toast("Sending failed", DANGER)
        else:
            set_bar(self.send_bar, 1)
            summary = "%d file(s), %s" % (count, human_size(total))
            peer = stats["peer"]
            text = "\u2713  Delivered to %s (%s) and verified: %s" % (
                shorten(peer["name"], 20), peer["fingerprint"], summary)
            fresh = total - stats["resumed"]
            if stats["resumed"]:
                text += "  \u00b7  %s was already there" % human_size(stats["resumed"])
            if stats["sent"] < 0.9 * fresh:
                text += "  \u00b7  compressed to %s" % human_size(stats["sent"])
            self.send_status.set(text)
            self._record("Sent", "%s (%s)" % (shorten(peer["name"], 20), host), count, total,
                         "OK")
            self.effects.toast("\u2713  Sent %s" % summary)
            for path in [p for p in self.paths if os.path.dirname(p) in self.temp_dirs]:
                shutil.rmtree(os.path.dirname(path), ignore_errors=True)  # a sent text message
                self.paths.remove(path)
            self._render_send_files()

    def _question_window(self, title, height, answered, answer, yes, no):
        """A window with two buttons. Returns (window, decide)."""
        if self.root.state() == "iconic":
            self.root.deiconify()
        self.root.bell()
        window = ctk.CTkToplevel(self.root, fg_color=PAGE)
        window.title(title)
        window.geometry("460x%d" % height)
        window.transient(self.root)

        def decide(accept):
            if not answered.is_set():
                answer.append(accept)
                answered.set()
            if self.dialog and self.dialog[0] is window:
                self.dialog = None
                window.destroy()

        buttons = row_of(window, side="bottom", padx=18, pady=16)
        accept = button(buttons, yes, lambda: decide(True), primary=True, width=120, height=40)
        accept.pack(side="right")
        button(buttons, no, lambda: decide(False), width=100, height=40).pack(side="right",
                                                                              padx=8)
        window.protocol("WM_DELETE_WINDOW", lambda: decide(False))
        self.dialog = (window, accept, decide, answered)

        def bring_forward():
            try:
                window.grab_set()
                window.lift()
                window.focus_force()
            except tk.TclError:
                pass

        window.after(200, bring_forward)
        return window, decide

    def _on_withdraw(self, answered):
        if self.dialog and self.dialog[3] is answered:
            self.dialog[2](False)

    def _on_confirm(self, title, message, answered, answer):
        window, _ = self._question_window(title, 270, answered, answer, "Send anyway", "Stop")
        label(window, message, justify="left", wraplength=420).pack(anchor="w", padx=18,
                                                                    pady=(18, 0))

    def _on_offer(self, source, ip, files, answered, answer):
        total = sum(size for _, size in files)
        risky = core.programs([name for name, _ in files])
        window, _ = self._question_window("Incoming files", 440, answered, answer,
                                          "Accept", "Decline")
        who = self.senders.get(ip) if source == "desktop" else None
        title = ("%s wants to send you files" % shorten(who["name"], 24) if who
                 else "The phone at %s wants to upload" % ip)
        label(window, title, 16, "bold").pack(anchor="w", padx=18, pady=(16, 0))
        detail = "%d file(s)  \u00b7  %s" % (len(files), human_size(total))
        label(window, detail + ("  \u00b7  from %s" % ip if who else ""), color=MUTED).pack(
            anchor="w", padx=18)
        if who:
            text, color = {
                "known": ("\u2713  A device you know", ACCENT),
                "new": ("New device. Compare this code with the sender.", MUTED),
                "changed": ("\u26a0  This name was used by a different device before!", DANGER),
            }[who["status"]]
            label(window, "Device code: %s" % who["fingerprint"], 15, "bold").pack(
                anchor="w", padx=18, pady=(8, 0))
            label(window, text, 12, color=color).pack(anchor="w", padx=18)
        if risky:
            label(window, "\u26a0  %d file(s) can run as programs, for example %s. Accept only "
                  "if you expected them." % (len(risky), shorten(risky[0].split("/")[-1], 30)),
                  12, "bold", DANGER, wraplength=420, justify="left").pack(anchor="w", padx=18,
                                                                           pady=(8, 0))
        names = ctk.CTkTextbox(window, fg_color=CARD, text_color=TEXT, corner_radius=10,
                               font=font(12))
        names.pack(fill="both", expand=True, padx=18, pady=(10, 0))
        names.insert("end", "\n".join("%s   (%s)" % (name, human_size(size))
                                      for name, size in files[:200]))
        if len(files) > 200:
            names.insert("end", "\n...and %d more" % (len(files) - 200))
        names.configure(state="disabled")

    def _on_receiver(self, kind, info):
        if kind == "connected":
            self._log("Connection from %s" % info["ip"])
        elif kind == "peer":
            self.senders[info["ip"]] = info
            self.started.pop("receive", None)
            self.last_done["receive"] = 0
            set_bar(self.receive_bar, 0)
            self._log("%s is %s, code %s (%s device)" % (
                info["ip"], info["name"], info["fingerprint"],
                {"known": "a known", "new": "a new", "changed": "a CHANGED"}[info["status"]]))
        elif kind == "blocked":
            self._log("%s is blocked for %d minutes after wrong passwords"
                      % (info["ip"], info["minutes"]))
            self.effects.toast("Blocked a computer that was guessing", DANGER)
        elif kind == "received":
            self.started.pop("receive", None)
            set_bar(self.receive_bar, 1)
            summary = "%d file(s), %s" % (info["count"], human_size(info["bytes"]))
            self.receive_status.set("\u2713  Received %s. Still listening." % summary)
            for path in info["paths"][:20]:
                self._log("Saved %s" % path)
            if info["resumed"]:
                self._log("%s came from an earlier, interrupted try" % human_size(info["resumed"]))
            if info["receipt"]:
                self._log("Signed receipt saved (check it on the Security page)")
            self._record("Received", "%s (%s)" % (shorten(info["peer"]["name"], 20), info["ip"]),
                         info["count"], info["bytes"], "OK")
            self.effects.toast("\u2713  Received %s" % summary, BLUE)
            for path in info["paths"]:
                if TEXT_PATTERN.match(os.path.basename(str(path))):
                    self._show_text(info["ip"], str(path))
        elif kind == "failed":
            if info["authenticated"]:
                self.started.pop("receive", None)
                self.receive_status.set("Failed: %s" % info["message"])
            elif not self.started.get("receive"):
                set_bar(self.receive_bar, 0)
                self.receive_status.set("Refused %s: %s" % (info["ip"], info["message"]))
            self._log("%s: %s" % (info["ip"], info["message"]))
            self._record("Received", info["ip"], 0, 0, info["message"])
        elif kind == "stopped":
            if self.responder:
                self.responder.stop()
                self.responder = None
            self.receiver = None
            enable(self.start_button, True, primary=True)
            enable(self.stop_button, False)
            self.receive_status.set(info["message"])
            self._log(info["message"])
            self.dashboard.set_status("receive", False, "Off")

    def _on_web(self, kind, info):
        if kind == "received":
            self._log("Saved %s%s" % (os.path.basename(info["path"]),
                                      " (locked)" if info["locked"] else ""), self.web_log)
            self._record("Received", info["ip"], 1, info["bytes"], "OK")
            self.effects.toast("\u2713  A file arrived from the phone", BLUE)
        elif kind == "download":
            self._log("%s downloaded %s" % (info["ip"], os.path.basename(info["path"])),
                      self.web_log)
            size = os.path.getsize(info["path"]) if os.path.isfile(info["path"]) else 0
            self._record("Sent", info["ip"], 1, size, "OK")
        elif kind == "error":
            self._log("Error: %s" % info["message"], self.web_log)
        else:
            text = {"login": "connected", "badcode": "typed a wrong code",
                    "locked": "is locked out: too many wrong codes"}[kind]
            self._log("%s %s" % (info["ip"], text), self.web_log)

    def _close(self):
        self.closing.set()
        if self.send_token:
            self.send_token.cancel()
        if self.demo_token:
            self.demo_token.cancel()
        self.link_cancel.set()
        self._stop_receiving()
        if self.web:
            self.web.stop()
            self.web = None
        for thread in (self.send_thread, self.receive_thread, self.demo_thread,
                       self.link_thread):
            if thread:
                thread.join(2)  # lets half-received files be cleaned up
        for folder in self.temp_dirs:
            shutil.rmtree(folder, ignore_errors=True)
        self.root.destroy()
        gc.enable()


def saved_settings():
    settings = {"theme": "dark", "animations": True, "history": True, "ask_phone": True,
                "lock": False, "site": DEFAULT_SITE}
    try:
        stored = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        if stored.get("theme") in ("light", "dark"):
            settings["theme"] = stored["theme"]
        for name in ("animations", "history", "ask_phone", "lock"):
            settings[name] = bool(stored.get(name, settings[name]))
        if isinstance(stored.get("site"), str) and stored["site"]:
            settings["site"] = stored["site"]
    except (OSError, ValueError, AttributeError):
        pass
    return settings


def main():
    ctk.set_appearance_mode(saved_settings()["theme"])
    root = ctk.CTk()
    lockscreen.gate(root, lambda: App(root))
    root.mainloop()


if __name__ == "__main__":
    main()
