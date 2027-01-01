"""0xCipherLink window. Run with:  python app.py

Network work runs in background threads. Those threads never touch Tk directly:
they put messages on a queue that the window reads ten times a second.
"""
import json
import os
import queue
import secrets
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import core
import discovery
import webshare

BG, PANEL, FG, MUTED, ACCENT = "#0f1115", "#1a1e27", "#e8eaed", "#9aa0aa", "#22c55e"
HISTORY_FILE = Path.home() / ".0xcipherlink_history.jsonl"
DEFAULT_SAVE_DIR = Path.home() / "Downloads" / "0xCipherLink"


def human_size(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return "%.0f %s" % (size, unit) if unit == "B" else "%.1f %s" % (size, unit)
        size /= 1024.0
    return "%.1f TB" % size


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


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.paths = []
        self.found = []
        self.send_token = None
        self.send_thread = None
        self.receiver = None
        self.receive_thread = None
        self.responder = None
        self.web = None
        self.web_files = []
        self.closing = threading.Event()
        self.started = {}

        root.title("0xCipherLink")
        root.geometry("660x660")
        root.minsize(600, 620)
        root.configure(bg=BG)
        self._style()

        header = ttk.Frame(root, padding=(16, 12, 16, 4))
        header.pack(fill="x")
        ttk.Label(header, text="0xCipherLink", style="Title.TLabel").pack(side="left")
        ttk.Label(header, text="AES-256-GCM encrypted file transfer",
                  style="Muted.TLabel").pack(side="left", padx=12, pady=(6, 0))

        book = ttk.Notebook(root)
        book.pack(fill="both", expand=True, padx=12, pady=(4, 12))
        send, receive, phone, history = (ttk.Frame(book, padding=14) for _ in range(4))
        book.add(send, text="Send")
        book.add(receive, text="Receive")
        book.add(phone, text="Phone / Browser")
        book.add(history, text="History")
        self._build_send(send)
        self._build_receive(receive)
        self._build_phone(phone)
        self._build_history(history)

        root.protocol("WM_DELETE_WINDOW", self._close)
        self._poll()

    # ------------------------------------------------------------ layout

    def _style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=PANEL,
                        bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL,
                        troughcolor=PANEL, insertcolor=FG, font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"), foreground=ACCENT)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("TButton", background=PANEL, padding=(10, 5))
        style.map("TButton", background=[("disabled", BG), ("active", "#2a303c")],
                  foreground=[("disabled", "#5b616b")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#06130a",
                        font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton", background=[("disabled", PANEL), ("active", "#16a34a")],
                  foreground=[("disabled", "#5b616b")])
        style.configure("TNotebook", borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(18, 6))
        style.map("TNotebook.Tab", background=[("selected", BG)],
                  foreground=[("selected", ACCENT)])
        style.configure("Horizontal.TProgressbar", background=ACCENT)
        style.configure("TCheckbutton", background=BG)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, rowheight=24)
        style.configure("Treeview.Heading", background=BG, foreground=MUTED)
        style.map("TEntry", fieldbackground=[("readonly", PANEL)])
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)],
                  foreground=[("readonly", FG)])

    def _password_row(self, parent, row):
        variable = tk.StringVar()
        strength = tk.StringVar()
        ttk.Label(parent, text="Password").grid(row=row, column=0, sticky="w", pady=(6, 0))
        line = ttk.Frame(parent)
        line.grid(row=row, column=1, sticky="ew", pady=(6, 0))
        entry = ttk.Entry(line, textvariable=variable, show="*")
        entry.pack(side="left", fill="x", expand=True)
        visible = tk.BooleanVar()
        ttk.Checkbutton(line, text="Show", variable=visible,
                        command=lambda: entry.configure(show="" if visible.get() else "*")
                        ).pack(side="left", padx=8)

        def generate():
            variable.set(generate_password())
            visible.set(True)
            entry.configure(show="")

        ttk.Button(line, text="Generate", command=generate).pack(side="left")
        ttk.Label(parent, textvariable=strength, style="Muted.TLabel").grid(
            row=row + 1, column=1, sticky="w")
        variable.trace_add("write", lambda *_: strength.set(
            password_strength(variable.get()) if variable.get() else ""))
        return variable

    def _progress_area(self, parent, row):
        bar = ttk.Progressbar(parent, maximum=1000)
        bar.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(10, 4))
        status = tk.StringVar(value="Ready")
        ttk.Label(parent, textvariable=status, wraplength=590, justify="left").grid(
            row=row + 1, column=0, columnspan=2, sticky="w")
        return bar, status

    def _build_send(self, tab):
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(0, weight=1)
        box = ttk.Frame(tab)
        box.grid(row=0, column=0, columnspan=2, sticky="nsew")
        self.file_list = tk.Listbox(box, height=6, selectmode="extended", bg=PANEL, fg=FG,
                                    selectbackground="#2f6b45", highlightthickness=0,
                                    borderwidth=0, activestyle="none")
        self.file_list.pack(side="left", fill="both", expand=True)
        buttons = ttk.Frame(box)
        buttons.pack(side="left", fill="y", padx=(8, 0))
        for text, command in (("Add files", self._add_files), ("Add folder", self._add_folder),
                              ("Remove", self._remove), ("Clear", self._clear)):
            ttk.Button(buttons, text=text, command=command).pack(fill="x", pady=1)

        self.host = tk.StringVar()
        self.send_port = tk.StringVar(value=str(core.DEFAULT_PORT))
        ttk.Label(tab, text="Receiver IP").grid(row=1, column=0, sticky="w", pady=(10, 0))
        line = ttk.Frame(tab)
        line.grid(row=1, column=1, sticky="ew", pady=(10, 0))
        ttk.Entry(line, textvariable=self.host).pack(side="left", fill="x", expand=True)
        ttk.Label(line, text="Port").pack(side="left", padx=8)
        ttk.Entry(line, textvariable=self.send_port, width=7).pack(side="left")

        line = ttk.Frame(tab)
        line.grid(row=2, column=1, sticky="ew", pady=(6, 0))
        self.find_button = ttk.Button(line, text="Find receivers", command=self._find)
        self.find_button.pack(side="left")
        self.found_box = ttk.Combobox(line, state="readonly")
        self.found_box.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self.found_box.bind("<<ComboboxSelected>>", self._pick_found)

        self.send_password = self._password_row(tab, 3)
        line = ttk.Frame(tab)
        line.grid(row=5, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.send_button = ttk.Button(line, text="Send", style="Accent.TButton",
                                      command=self._send)
        self.send_button.pack(side="left")
        self.cancel_button = ttk.Button(line, text="Cancel", state="disabled",
                                        command=lambda: self.send_token.cancel())
        self.cancel_button.pack(side="left", padx=8)
        self.send_bar, self.send_status = self._progress_area(tab, 6)

    def _build_receive(self, tab):
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(8, weight=1)
        ips = ", ".join(discovery.local_ips())
        ttk.Label(tab, text="Your IP").grid(row=0, column=0, sticky="w")
        ttk.Label(tab, text=ips, foreground=ACCENT).grid(row=0, column=1, sticky="w")

        self.receive_port = tk.StringVar(value=str(core.DEFAULT_PORT))
        ttk.Label(tab, text="Port").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(tab, textvariable=self.receive_port, width=7).grid(
            row=1, column=1, sticky="w", pady=(6, 0))

        self.save_dir = tk.StringVar(value=str(DEFAULT_SAVE_DIR))
        ttk.Label(tab, text="Save to").grid(row=2, column=0, sticky="w", pady=(6, 0))
        line = ttk.Frame(tab)
        line.grid(row=2, column=1, sticky="ew", pady=(6, 0))
        ttk.Entry(line, textvariable=self.save_dir).pack(side="left", fill="x", expand=True)
        ttk.Button(line, text="Browse", command=self._browse).pack(side="left", padx=8)
        ttk.Button(line, text="Open", command=self._open_folder).pack(side="left")

        self.receive_password = self._password_row(tab, 3)
        line = ttk.Frame(tab)
        line.grid(row=5, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.start_button = ttk.Button(line, text="Start receiving", style="Accent.TButton",
                                       command=self._start_receiving)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(line, text="Stop", state="disabled",
                                      command=self._stop_receiving)
        self.stop_button.pack(side="left", padx=8)
        self.receive_bar, self.receive_status = self._progress_area(tab, 6)
        self.log = tk.Text(tab, height=5, bg=PANEL, fg=MUTED, borderwidth=0,
                           highlightthickness=0, state="disabled", wrap="word")
        self.log.grid(row=8, column=0, columnspan=2, sticky="nsew", pady=(8, 0))

    def _build_phone(self, tab):
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(4, weight=1)
        self.qr_size = int(200 * max(1.0, self.root.winfo_fpixels("1i") / 96.0))
        self.qr = tk.Canvas(tab, width=self.qr_size, height=self.qr_size, bg=PANEL,
                            highlightthickness=0)
        self.qr.grid(row=0, column=0, sticky="nw")
        side = ttk.Frame(tab, padding=(14, 0))
        side.grid(row=0, column=1, sticky="nsew")
        ttk.Label(side, wraplength=360, justify="left",
                  text="Send files between this computer and any phone on the same Wi-Fi. "
                       "Nothing to install on the phone: start, then scan the code.").pack(anchor="w")
        line = ttk.Frame(side)
        line.pack(anchor="w", pady=10)
        self.web_start = ttk.Button(line, text="Start sharing", style="Accent.TButton",
                                    command=self._start_web)
        self.web_start.pack(side="left")
        self.web_stop = ttk.Button(line, text="Stop", state="disabled", command=self._stop_web)
        self.web_stop.pack(side="left", padx=8)
        self.web_info = tk.StringVar(value="Not sharing")
        ttk.Entry(side, textvariable=self.web_info, state="readonly").pack(fill="x")
        self.web_code = tk.StringVar()
        ttk.Label(side, textvariable=self.web_code, foreground=ACCENT,
                  font=("Consolas", 14, "bold")).pack(anchor="w", pady=(6, 0))
        self.web_fingerprint = tk.StringVar()
        ttk.Label(side, textvariable=self.web_fingerprint, style="Muted.TLabel",
                  wraplength=360, font=("Consolas", 8)).pack(anchor="w")

        ttk.Label(tab, text="Files the phone can download").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(10, 4))
        box = ttk.Frame(tab)
        box.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.web_list = tk.Listbox(box, height=4, selectmode="extended", bg=PANEL, fg=FG,
                                   selectbackground="#2f6b45", highlightthickness=0,
                                   borderwidth=0, activestyle="none")
        self.web_list.pack(side="left", fill="both", expand=True)
        buttons = ttk.Frame(box)
        buttons.pack(side="left", fill="y", padx=(8, 0))
        ttk.Button(buttons, text="Add files", command=self._web_add).pack(fill="x", pady=1)
        ttk.Button(buttons, text="Remove", command=self._web_remove).pack(fill="x", pady=1)
        ttk.Label(tab, text="Files from the phone are saved to the folder on the Receive tab.",
                  style="Muted.TLabel").grid(row=3, column=0, columnspan=2, sticky="w", pady=4)
        self.web_log = tk.Text(tab, height=4, bg=PANEL, fg=MUTED, borderwidth=0,
                               highlightthickness=0, state="disabled", wrap="word")
        self.web_log.grid(row=4, column=0, columnspan=2, sticky="nsew")

    def _build_history(self, tab):
        columns = (("time", "Time", 130), ("kind", "Type", 70), ("peer", "Peer", 110),
                   ("size", "Files / size", 140), ("result", "Result", 150))
        self.history = ttk.Treeview(tab, columns=[c[0] for c in columns], show="headings")
        for key, title, width in columns:
            self.history.heading(key, text=title, anchor="w")
            self.history.column(key, width=width, anchor="w")
        self.history.pack(fill="both", expand=True)
        ttk.Button(tab, text="Clear history", command=self._clear_history).pack(
            anchor="e", pady=(8, 0))
        try:
            lines = HISTORY_FILE.read_text(encoding="utf-8").splitlines()[-200:]
            for line in lines:
                self._show_history(json.loads(line))
        except (OSError, ValueError, KeyError, TypeError):
            pass

    # ------------------------------------------------------------ history and log

    def _show_history(self, item):
        self.history.insert("", 0, values=(item["time"], item["kind"], item["peer"],
                                           item["size"], item["result"]))

    def _record(self, kind, peer, size, result):
        item = {"time": time.strftime("%Y-%m-%d %H:%M"), "kind": kind, "peer": peer,
                "size": size, "result": result}
        self._show_history(item)
        try:
            with open(str(HISTORY_FILE), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(item) + "\n")
        except OSError:
            pass

    def _clear_history(self):
        if messagebox.askyesno("Clear history", "Delete the transfer history?"):
            self.history.delete(*self.history.get_children())
            try:
                HISTORY_FILE.unlink()
            except OSError:
                pass

    def _log(self, message, widget=None):
        widget = widget or self.log
        widget.configure(state="normal")
        widget.insert("end", "%s  %s\n" % (time.strftime("%H:%M:%S"), message))
        widget.see("end")
        widget.configure(state="disabled")

    # ------------------------------------------------------------ phone tab

    def _web_add(self):
        for path in filedialog.askopenfilenames():
            if path not in self.web_files:
                self.web_files.append(path)
                self.web_list.insert("end", path)
                if self.web:
                    self.web.share(path)

    def _web_remove(self):
        for index in reversed(self.web_list.curselection()):
            if self.web:
                self.web.unshare(self.web_files[index])
            self.web_list.delete(index)
            del self.web_files[index]

    def _draw_qr(self, text):
        self.qr.delete("all")
        try:
            import qrcode
        except ImportError:
            self.qr.create_text(self.qr_size / 2, self.qr_size / 2, fill=FG, justify="center",
                                width=self.qr_size - 20,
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
                raise ValueError("Choose a save folder on the Receive tab")
            web = webshare.WebShare(
                self.save_dir.get().strip(),
                on_event=lambda kind, info: self.events.put(("web", kind, info)))
            web.approve = lambda ip, files: self._ask_phone(web, ip, files)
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
        self.web_code.set("Code: %s-%s" % (web.code[:4], web.code[4:]))
        self.web_fingerprint.set("Certificate SHA-256: %s" % web.fingerprint)
        self.web_start.configure(state="disabled")
        self.web_stop.configure(state="normal")
        self._log("Sharing started", self.web_log)

    def _stop_web(self):
        if not self.web:
            return
        self.web.stop()
        self.web = None
        self.qr.delete("all")
        self.web_info.set("Not sharing")
        self.web_code.set("")
        self.web_fingerprint.set("")
        self.web_start.configure(state="normal")
        self.web_stop.configure(state="disabled")
        self._log("Sharing stopped", self.web_log)

    def _on_web(self, kind, info):
        if kind == "received":
            self._log("Saved %s" % info["path"], self.web_log)
            self._record("Received", info["ip"], "1 file(s), %s" % human_size(info["bytes"]), "OK")
        elif kind == "download":
            self._log("%s downloaded %s" % (info["ip"], os.path.basename(info["path"])),
                      self.web_log)
            self._record("Sent", info["ip"], "1 file(s)", "OK")
        elif kind == "error":
            self._log("Error: %s" % info["message"], self.web_log)
        else:
            text = {"login": "connected", "badcode": "typed a wrong code",
                    "locked": "is locked out: too many wrong codes. Restart sharing."}[kind]
            self._log("%s %s" % (info["ip"], text), self.web_log)

    # ------------------------------------------------------------ send tab

    def _add(self, paths):
        for path in paths:
            if path and path not in self.paths:
                self.paths.append(path)
                is_folder = os.path.isdir(path)
                self.file_list.insert("end", ("[folder]  " if is_folder else "") + path)

    def _add_files(self):
        self._add(filedialog.askopenfilenames())

    def _add_folder(self):
        self._add([filedialog.askdirectory()])

    def _remove(self):
        for index in reversed(self.file_list.curselection()):
            self.file_list.delete(index)
            del self.paths[index]

    def _clear(self):
        self.file_list.delete(0, "end")
        self.paths = []

    def _find(self):
        self.find_button.configure(state="disabled")
        self.send_status.set("Looking for receivers on this network...")

        def work():
            try:
                self.events.put(("found", discovery.discover()))
            except OSError:
                self.events.put(("found", []))

        threading.Thread(target=work, daemon=True).start()

    def _pick_found(self, _event=None):
        _, ip, port = self.found[self.found_box.current()]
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
                raise ValueError("Enter the receiver's IP, or use Find receivers")
            core.check_password(password)
        except (ValueError, core.TransferError) as error:
            self.send_status.set(str(error))
            return

        token = self.send_token = core.CancelToken()
        self.started.pop("send", None)
        self.send_bar["value"] = 0
        self.send_button.configure(state="disabled")
        self.cancel_button.configure(state="normal")

        def work():
            try:
                count, total = core.send_files(
                    host, port, password, paths, self._progress_callback("send"),
                    lambda message: self.events.put(("send_status", message)), token)
                self.events.put(("sent", host, count, total, None))
            except Exception as error:  # show every failure in the window
                self.events.put(("sent", host, 0, 0, str(error)))

        self.send_thread = threading.Thread(target=work, daemon=True)
        self.send_thread.start()

    # ------------------------------------------------------------ receive tab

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

    def _ask_to_accept(self, ip, files):
        """Called on the network thread: hand the question to the window and wait."""
        answered, answer = threading.Event(), []
        self.events.put(("offer", ip, files, answered, answer))
        while not answered.wait(0.2):
            if self.closing.is_set() or self.receiver.token.cancelled:
                return False
        return answer[0]

    def _ask_phone(self, web, ip, files):
        """Called on a web server thread before a browser uploads anything."""
        answered, answer = threading.Event(), []
        self.events.put(("offer", ip, files, answered, answer))
        while not answered.wait(0.2):
            if self.closing.is_set() or self.web is not web:
                return False
        return answer[0]

    def _start_receiving(self):
        try:
            if not self.save_dir.get().strip():
                raise ValueError("Choose a folder to save into")
            receiver = core.Receiver(
                self._port(self.receive_port.get()), self.receive_password.get(),
                self.save_dir.get().strip(), on_offer=self._ask_to_accept,
                on_event=lambda kind, info: self.events.put(("receiver", kind, info)),
                progress=self._progress_callback("receive"))
            receiver.start()
        except (ValueError, core.TransferError) as error:
            self.receive_status.set(str(error))
            return
        except OSError as error:
            self.receive_status.set("Could not start (is the port already in use?): %s" % error)
            return

        self.receiver = receiver
        self.responder = discovery.Responder(receiver.port)
        try:
            self.responder.start()
        except OSError:
            self.responder = None
            self._log("Discovery is unavailable; the sender must type your IP.")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.receive_bar["value"] = 0
        self.receive_status.set("Waiting for a sender on port %d..." % receiver.port)
        self._log("Listening on port %d" % receiver.port)
        self.receive_thread = threading.Thread(target=receiver.serve, daemon=True)
        self.receive_thread.start()

    def _stop_receiving(self):
        if self.receiver:
            self.receiver.stop()

    # ------------------------------------------------------------ messages from threads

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
        bar, status = ((self.send_bar, self.send_status) if side == "send"
                       else (self.receive_bar, self.receive_status))
        start_time = self.started.setdefault(side, (now, done))
        elapsed = now - start_time[0]
        speed = (done - start_time[1]) / elapsed if elapsed > 0.2 else 0
        bar["value"] = 1000.0 * done / total if total else 1000
        text = "%s  -  %s of %s" % (name, human_size(done), human_size(total))
        if speed:
            text += "  -  %s/s  -  %ds left" % (human_size(speed), (total - done) / speed)
        status.set(text)

    def _on_send_status(self, message):
        self.send_status.set(message)

    def _on_found(self, found):
        self.found = found
        self.find_button.configure(state="normal")
        self.found_box["values"] = ["%s  (%s:%d)" % entry for entry in found]
        if found:
            self.found_box.current(0)
            self._pick_found()
            self.send_status.set("Found %d receiver(s)" % len(found))
        else:
            self.found_box.set("")
            self.send_status.set("No receivers found. Start receiving on the other "
                                 "computer, or type its IP.")

    def _on_sent(self, host, count, total, error):
        self.send_button.configure(state="normal")
        self.cancel_button.configure(state="disabled")
        if error:
            self.send_status.set("Failed: %s" % error)
            self._record("Sent", host, "-", error)
        else:
            self.send_bar["value"] = 1000
            summary = "%d file(s), %s" % (count, human_size(total))
            self.send_status.set("Delivered and verified: %s" % summary)
            self._record("Sent", host, summary, "OK")

    def _on_offer(self, ip, files, answered, answer):
        total = sum(size for _, size in files)
        names = "\n".join("  %s  (%s)" % (name, human_size(size)) for name, size in files[:10])
        if len(files) > 10:
            names += "\n  ...and %d more" % (len(files) - 10)
        answer.append(messagebox.askyesno(
            "Incoming files", "%s wants to send %d file(s), %s:\n\n%s\n\nAccept?"
            % (ip, len(files), human_size(total), names)))
        answered.set()

    def _on_receiver(self, kind, info):
        if kind == "peer":
            self._log("%s is %s, device code %s" % (info["ip"], info["name"],
                                                   info["fingerprint"]))
        elif kind == "blocked":
            self._log("%s is blocked for %d minutes after wrong passwords"
                      % (info["ip"], info["minutes"]))
        elif kind == "connected":
            self.started.pop("receive", None)
            self.receive_bar["value"] = 0
            self._log("Connection from %s" % info["ip"])
        elif kind == "received":
            self.receive_bar["value"] = 1000
            summary = "%d file(s), %s" % (info["count"], human_size(info["bytes"]))
            self.receive_status.set("Received %s. Still listening." % summary)
            for path in info["paths"][:20]:
                self._log("Saved %s" % path)
            self._record("Received", info["ip"], summary, "OK")
        elif kind == "failed":
            self.receive_status.set("Failed: %s" % info["message"])
            self._log("%s: %s" % (info["ip"], info["message"]))
            self._record("Received", info["ip"], "-", info["message"])
        elif kind == "stopped":
            if self.responder:
                self.responder.stop()
                self.responder = None
            self.receiver = None
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
            self.receive_status.set(info["message"])
            self._log(info["message"])

    def _close(self):
        self.closing.set()
        if self.send_token:
            self.send_token.cancel()
        self._stop_receiving()
        if self.web:
            self.web.stop()
        for thread in (self.send_thread, self.receive_thread):
            if thread:
                thread.join(2)  # lets half-received files be cleaned up
        self.root.destroy()


def main():
    if sys.platform.startswith("win"):
        try:  # sharp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    if sys.platform.startswith("win"):
        scale = root.winfo_fpixels("1i") / 96.0
        App(root)
        root.geometry("%dx%d" % (660 * scale, 660 * scale))
        root.minsize(int(600 * scale), int(620 * scale))
    else:
        App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
