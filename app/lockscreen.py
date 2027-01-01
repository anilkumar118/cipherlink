"""The screens for the app password (the checking is in applock.py)."""
import customtkinter as ctk

import applock
from visuals import CARD, DANGER, MUTED, PAGE, button, enable, entry, label

TRIES = 5
WAIT_SECONDS = 30
TITLES = {"unlock": "0xCipherLink is locked", "create": "Protect the app with a password",
          "remove": "Turn off the app password"}
HINTS = {"unlock": "Type your app password.",
         "create": "Asked each time the app opens.\nUse at least %d characters."
                   % applock.MIN_LENGTH,
         "remove": "Type your app password to turn it off."}
ACTIONS = {"unlock": "Unlock", "create": "Create password", "remove": "Turn off"}


class PasswordForm:
    """mode: "unlock", "create" or "remove". done(changed) is called when it is finished."""

    def __init__(self, parent, mode, done, other_text="Cancel"):
        self.mode, self.done = mode, done
        self.failed = 0
        self.waiting = False
        self.first, self.second = ctk.StringVar(), ctk.StringVar()
        self.message = ctk.StringVar()
        self.frame = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=14)
        self.frame.place(relx=0.5, rely=0.5, anchor="center")
        body = ctk.CTkFrame(self.frame, fg_color="transparent")
        body.pack(padx=28, pady=20)
        label(body, TITLES[mode], 18, "bold").pack(anchor="w")
        label(body, HINTS[mode], 12, color=MUTED, wraplength=280, justify="left").pack(
            anchor="w", pady=(2, 10))

        self.fields = [entry(body, self.first, width=300, show="*")]
        self.fields[0].pack(fill="x")
        if mode == "create":
            label(body, "Type it again", 12, color=MUTED).pack(anchor="w", pady=(6, 0))
            self.fields.append(entry(body, self.second, width=300, show="*"))
            self.fields[1].pack(fill="x")
        for field in self.fields:
            field.bind("<Return>", lambda _: self.submit())
        label(body, "", 12, color=DANGER, textvariable=self.message, height=22).pack(
            anchor="w", pady=(4, 0))

        line = ctk.CTkFrame(body, fg_color="transparent", height=10)
        line.pack(fill="x", pady=(4, 0))
        self.main = button(line, ACTIONS[mode], self.submit, primary=True, width=150)
        self.main.pack(side="right")
        if mode == "unlock":
            label(body, "Forgot it? Delete this file, then open the app again:\n%s"
                  % applock.path(), 11, color=MUTED, wraplength=280, justify="left").pack(
                anchor="w", pady=(12, 0))
        else:
            button(line, other_text, lambda: self.done(False), width=90).pack(side="left")
        self.frame.after(300, self._focus)

    def _focus(self):
        if self.frame.winfo_exists():
            self.fields[0].focus()

    def submit(self):
        if self.waiting:
            return
        password = self.first.get()
        try:
            if self.mode == "create":
                if password != self.second.get():
                    self.message.set("The two passwords are not the same")
                    return
                applock.set_password(password)
            elif not applock.check(password):
                self.failed += 1
                self.first.set("")
                if self.failed % TRIES:
                    self.message.set("Wrong password")
                else:
                    self._wait(WAIT_SECONDS)
                return
            elif self.mode == "remove":
                applock.turn_off()
        except ValueError as error:
            self.message.set(str(error))
            return
        except OSError:
            self.message.set("Could not save. Check that your user folder can be written.")
            return
        self.done(True)

    def _wait(self, seconds):
        if not self.frame.winfo_exists():
            return
        self.waiting = seconds > 0
        enable(self.main, not self.waiting, primary=True)
        self.message.set("Too many wrong tries. Wait %d seconds." % seconds
                         if self.waiting else "")
        if self.waiting:
            self.frame.after(1000, lambda: self._wait(seconds - 1))


def gate(root, open_app):
    """Ask for the password, or offer to make one, before the app is built."""
    current = applock.state()
    if current == "off":
        open_app()
        return None
    root.title("0xCipherLink")
    root.geometry("480x440")
    root.configure(fg_color=PAGE)

    def done(changed):
        if current == "new" and not changed:  # "Not now"
            try:
                applock.turn_off()
            except OSError:
                pass
        form.frame.destroy()
        open_app()

    form = PasswordForm(root, "unlock" if current == "on" else "create", done,
                        other_text="Not now")
    return form
