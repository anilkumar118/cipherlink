"""How the window looks: colours, building blocks and the animated parts.

Hover glow, floating tiles, live graphs and pop-up notices live here.
This module only draws. It does no file or network work.
"""
import tkinter as tk
from collections import deque

import customtkinter as ctk

# every colour is (light mode, dark mode)
PAGE = ("#f2f4f8", "#0f1117")
SIDE = ("#ffffff", "#151821")
CARD = ("#ffffff", "#1a1e29")
FIELD = ("#f4f6fa", "#11141c")
LINE = ("#e2e6ee", "#282e3c")
SHADOW = ("#d5dbe7", "#06070a")
TEXT = ("#111827", "#eceef2")
MUTED = ("#667085", "#8f97a8")
ACCENT = ("#15803d", "#22c55e")
ACCENT_HOVER = ("#166534", "#3ddc77")
ON_ACCENT = ("#ffffff", "#05210f")
SOFT = ("#e9edf4", "#262c3a")
SOFT_HOVER = ("#dce2ec", "#323949")
BLUE = ("#1d4ed8", "#60a5fa")
VIOLET = ("#6d28d9", "#a78bfa")
AMBER = ("#b45309", "#fbbf24")
DANGER = ("#dc2626", "#f87171")
PRESSED = ("#86efac", "#166534")          # a grey button while it is clicked
PRESSED_PRIMARY = ("#052e16", "#bbf7d0")  # a green button while it is clicked
RING_PRIMARY = ("#052e16", "#dcfce7")     # edge of a green button under the mouse
PRESSED_DANGER = ("#fecaca", "#991b1b")


def pick(colour):
    """The light or dark version of a (light, dark) pair, for plain canvases."""
    return colour[1] if ctk.get_appearance_mode() == "Dark" else colour[0]


def mix(first, second, amount):
    a = [int(first[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(second[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(round(x + (y - x) * amount)) for x, y in zip(a, b))


def blend(first, second, amount):
    """mix() for (light, dark) pairs, so the result still follows the theme."""
    return mix(first[0], second[0], amount), mix(first[1], second[1], amount)


def scale_of(widget):
    return ctk.ScalingTracker.get_widget_scaling(widget)


def human_size(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return "%.0f %s" % (size, unit) if unit == "B" else "%.1f %s" % (size, unit)
        size /= 1024.0
    return "%.1f TB" % size


# ---------------------------------------------------------------- building blocks

_fonts = {}


def font(size=13, weight="normal", family="Segoe UI"):
    """One shared font object per style, instead of a new one for every widget."""
    key = (size, weight, family)
    if key not in _fonts:
        _fonts[key] = ctk.CTkFont(family=family, size=size, weight=weight)
    return _fonts[key]


def label(parent, text="", size=13, weight="normal", color=TEXT, **options):
    return ctk.CTkLabel(parent, text=text, font=font(size, weight), text_color=color, **options)


class GlowButton(ctk.CTkButton):
    """A button whose edge lights up under the mouse and whose colour changes on a click."""

    def __init__(self, parent, glow=True, ring=ACCENT, pressed=PRESSED, **options):
        self._glow, self._ring, self._pressed = glow, ring, pressed
        if glow:  # at rest the edge has the button's own colour, so it cannot be seen
            options.update(border_width=2, border_color=options["fg_color"])
        super().__init__(parent, **options)
        self.bind("<ButtonPress-1>", self._press, add="+")

    def _edge(self, colour):
        if self._glow and self._border_color != colour:
            self._border_color = colour
            self._draw()

    def _on_enter(self, event=None):
        if self._glow and self._state == "normal":
            self._edge(self._ring)
        super()._on_enter(event)

    def _on_leave(self, event=None):
        if self._glow:
            self._edge(self._fg_color)
        super()._on_leave(event)

    def _press(self, _=None):
        if self._state == "disabled":
            return
        usual, self._hover_color = self._hover_color, self._pressed
        super()._on_enter()  # paints the button with the clicked colour
        self._hover_color = usual

    def configure(self, require_redraw=False, **options):
        if self._glow and "fg_color" in options:
            options["border_color"] = options["fg_color"]
        super().configure(require_redraw=require_redraw, **options)


def button(parent, text, command, primary=False, width=84, height=34, danger=False):
    return GlowButton(
        parent, text=text, command=command, width=width, height=height, corner_radius=9,
        ring=DANGER if danger else RING_PRIMARY if primary else ACCENT,
        pressed=PRESSED_DANGER if danger else PRESSED_PRIMARY if primary else PRESSED,
        font=font(13, "bold" if primary else "normal"),
        fg_color=ACCENT if primary else SOFT,
        hover_color=ACCENT_HOVER if primary else SOFT_HOVER,
        text_color=ON_ACCENT if primary else TEXT, text_color_disabled=MUTED)


def enable(widget, on, primary=False):
    widget.configure(state="normal" if on else "disabled",
                     fg_color=ACCENT if on and primary else SOFT)


def entry(parent, variable, width=140, **options):
    field = ctk.CTkEntry(parent, textvariable=variable, width=width, height=34,
                         corner_radius=9, fg_color=FIELD, border_color=LINE, border_width=1,
                         text_color=TEXT, font=font(13), **options)
    state = {"typing": False}

    def paint(colour):
        field.configure(border_color=colour)

    def focus(on):
        state["typing"] = on
        paint(ACCENT if on else LINE)

    field.bind("<FocusIn>", lambda _: focus(True), add="+")
    field.bind("<FocusOut>", lambda _: focus(False), add="+")
    field.bind("<Enter>", lambda _: state["typing"] or paint(MUTED), add="+")
    field.bind("<Leave>", lambda _: state["typing"] or paint(LINE), add="+")
    return field


def light_up(row, parts):
    """Outline a list row while the mouse is anywhere on it."""
    row.configure(border_width=1, border_color=row.cget("fg_color"))

    def over(_):
        row.configure(border_color=ACCENT)

    def out(event):
        under = str(row.winfo_containing(event.x_root, event.y_root))
        if under != str(row) and not under.startswith(str(row) + "."):
            row.configure(border_color=row.cget("fg_color"))

    for widget in [row] + list(parts):
        widget.bind("<Enter>", over, add="+")
        widget.bind("<Leave>", out, add="+")


def row_of(parent, **pack):
    frame = ctk.CTkFrame(parent, fg_color="transparent", height=10)
    frame.pack(fill="x", **pack)
    return frame


def card(parent, title=None):
    """Return (outer, body): place outer, put widgets in body. Cards glow under the mouse."""
    outer = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=14, border_width=1,
                         border_color=LINE, height=10)
    outer.glows = True
    body = ctk.CTkFrame(outer, fg_color="transparent", height=10)
    body.pack(fill="both", expand=True, padx=16, pady=12)
    if title:
        label(body, title, 14, "bold", height=20).pack(anchor="w", pady=(0, 8))
    return outer, body


def scroller(parent):
    area = ctk.CTkScrollableFrame(parent, fg_color="transparent", height=60,
                                  scrollbar_button_color=SOFT,
                                  scrollbar_button_hover_color=SOFT_HOVER)
    # show the scrollbar only when the list is taller than its box
    canvas, bar = getattr(area, "_parent_canvas", None), getattr(area, "_scrollbar", None)
    if canvas and bar:
        def refit():
            # Tk can leave the list at its old width after the scrollbar appears
            try:
                canvas.coords(area._create_window_id, 0, 0)
            except (AttributeError, tk.TclError):
                pass

        def tidy(_=None):
            if area.winfo_reqheight() > canvas.winfo_height():
                bar.grid()
            else:
                if not bar.winfo_manager():
                    bar.grid()  # Tk can leave a removed scrollbar drawn on screen
                bar.grid_remove()
            canvas.after(50, refit)

        area.bind("<Configure>", tidy, add="+")
        canvas.bind("<Configure>", tidy, add="+")
    return area


def log_box(parent):
    box = ctk.CTkTextbox(parent, height=50, fg_color=FIELD, text_color=MUTED, corner_radius=9,
                         font=font(12), wrap="word", state="disabled")
    box.pack(fill="both", expand=True)
    return box


def set_bar(bar, value):
    bar.configure(progress_color=ACCENT if value > 0 else SOFT)  # no dot when empty
    bar.set(value)


# ---------------------------------------------------------------- animation

class Hover:
    """Makes a card's border glow while the mouse is over `area`."""

    def __init__(self, area, card_, accent=ACCENT):
        self.area, self.card, self.accent = area, card_, accent
        self.level = 0.0

    def step(self, pointer_path, animate):
        name = str(self.area)
        target = 1.0 if pointer_path == name or pointer_path.startswith(name + ".") else 0.0
        if self.level == target:
            return
        if not animate:
            self.level = target
        elif target > self.level:
            self.level = min(target, self.level + 0.22)
        else:
            self.level = max(target, self.level - 0.14)
        self.apply()

    def apply(self):
        self.card.configure(border_color=blend(LINE, self.accent, self.level),
                            border_width=2 if self.level > 0.5 else 1)


class FloatingTile(Hover):
    """A number on a card that hovers over its shadow and lifts under the mouse."""

    def __init__(self, parent, title, accent, on_click):
        self.holder = ctk.CTkFrame(parent, fg_color="transparent", height=104)
        shadow = ctk.CTkFrame(self.holder, fg_color=SHADOW, corner_radius=16, height=10)
        shadow.place(relx=0.035, relwidth=0.93, y=16, relheight=0.83)
        tile = ctk.CTkFrame(self.holder, fg_color=CARD, corner_radius=16, border_width=1,
                            border_color=LINE, height=10)
        super().__init__(self.holder, tile, accent)
        heading = label(tile, title, 12, color=MUTED, height=18)
        heading.pack(anchor="w", padx=14, pady=(9, 0))
        self.value = label(tile, "0", 25, "bold", accent, height=32)
        self.value.pack(anchor="w", padx=14)
        self.note = label(tile, "", 11, color=MUTED, height=15)
        self.note.pack(anchor="w", padx=14)
        for widget in (tile, heading, self.value, self.note):
            widget.bind("<Button-1>", lambda _: on_click())
        self.current = self.target = 0.0
        self.formatter = lambda number: "%d" % number
        self.place_tile()

    def place_tile(self):
        self.card.place(relx=0, relwidth=1, y=9 - 8 * self.level, relheight=0.83)

    def apply(self):
        super().apply()
        self.place_tile()

    def show(self, target, formatter, note, animate):
        """Set the number; with animate it counts up from zero."""
        self.target, self.formatter = float(target), formatter
        self.current = 0.0 if animate else self.target
        self.value.configure(text=formatter(self.current))
        self.note.configure(text=note)

    def count(self, seconds):
        if self.current == self.target:
            return
        self.current += (self.target - self.current) * min(1.0, seconds * 7)
        if abs(self.target - self.current) <= max(0.5, self.target * 0.005):
            self.current = self.target
        self.value.configure(text=self.formatter(self.current))


class Effects:
    """One timer drives every animation in the window."""

    def __init__(self, root):
        self.root = root
        self.animate = True
        self.hovers = []
        self.toasts = []

    def add_cards(self, widget):
        """Give every card below `widget` the hover glow."""
        if getattr(widget, "glows", False):
            self.hovers.append(Hover(widget, widget))
        for child in widget.winfo_children():
            self.add_cards(child)

    def step(self, seconds):
        try:
            under = self.root.winfo_containing(*self.root.winfo_pointerxy())
        except (KeyError, tk.TclError):  # pointer over a pop-up menu
            under = None
        path = "" if under is None else str(under)
        for hover in self.hovers:
            hover.step(path, self.animate)
        self._step_toasts(seconds)

    def toast(self, text, accent=ACCENT):
        """A small notice that drops in at the top and leaves by itself."""
        frame = ctk.CTkFrame(self.root, fg_color=CARD, border_color=accent, border_width=2,
                             corner_radius=12)
        label(frame, text, 13, "bold", wraplength=300, justify="left").pack(padx=16, pady=9)
        self.toasts.append({"frame": frame, "age": 0.0, "y": -60.0, "drawn": None})
        while len(self.toasts) > 3:
            self.toasts.pop(0)["frame"].destroy()

    def _step_toasts(self, seconds):
        for place, toast in enumerate(reversed(list(self.toasts))):
            toast["age"] += seconds
            leaving = toast["age"] > 3.5
            target = -60.0 if leaving else 12.0 + place * 52
            if self.animate:
                toast["y"] += (target - toast["y"]) * min(1.0, seconds * 12)
                if abs(target - toast["y"]) < 1:
                    toast["y"] = target
            else:
                toast["y"] = target
            if leaving and toast["y"] <= -50:
                toast["frame"].destroy()
                self.toasts.remove(toast)
            elif toast["y"] != toast["drawn"]:
                toast["frame"].place(relx=0.6, rely=0.0, y=toast["y"], anchor="n")
                toast["frame"].lift()
                toast["drawn"] = toast["y"]


class PulseDot:
    """A status light; when on, a ring spreads out from it."""

    def __init__(self, parent):
        self.side = int(22 * scale_of(parent))
        self.canvas = tk.Canvas(parent, width=self.side, height=self.side, highlightthickness=0)
        self.on, self.phase = False, 0.0

    def step(self, seconds, animate):
        if self.on and animate:
            self.phase = (self.phase + seconds / 1.4) % 1.0
        else:
            self.phase = 0.0
        self.draw()

    def draw(self):
        middle, unit = self.side / 2.0, self.side / 22.0
        background = pick(CARD)
        colour = pick(ACCENT if self.on else MUTED)
        self.canvas.configure(bg=background)
        self.canvas.delete("all")
        if self.on and self.phase:
            ring = (5 + 5 * self.phase) * unit
            self.canvas.create_oval(middle - ring, middle - ring, middle + ring, middle + ring,
                                    outline=mix(colour, background, self.phase), width=2 * unit)
        self.canvas.create_text(middle, middle, text="\u25cf", fill=colour,
                                font=("Segoe UI", -int(13 * unit)))


class SpeedGraph:
    """Sending and receiving speed over the last quarter minute."""

    SAMPLES = 60

    def __init__(self, parent):
        self.canvas = tk.Canvas(parent, width=40, height=30, highlightthickness=0, bd=0)
        self.send = deque([0.0] * self.SAMPLES, maxlen=self.SAMPLES)
        self.receive = deque([0.0] * self.SAMPLES, maxlen=self.SAMPLES)
        self.changed = True
        self.canvas.bind("<Configure>", lambda _: self.draw())

    def add(self, send, receive):
        if send or receive or any(self.send) or any(self.receive):
            self.changed = True
        self.send.append(send)
        self.receive.append(receive)

    def peak(self):
        return max(max(self.send), max(self.receive))

    def draw(self):
        canvas = self.canvas
        width, height = canvas.winfo_width(), canvas.winfo_height()
        if width < 30 or height < 30:
            return
        unit = scale_of(canvas)
        background = pick(CARD)
        canvas.configure(bg=background)
        canvas.delete("all")
        top = max(self.peak(), 1024.0 * 1024) * 1.1
        base, usable = height - 3 * unit, height - 20 * unit
        small = ("Segoe UI", -int(11 * unit))
        for share in (0.0, 0.5, 1.0):
            y = base - usable * share
            canvas.create_line(0, y, width, y, fill=pick(LINE))
        canvas.create_text(2, base - usable - 2, anchor="sw", font=small, fill=pick(MUTED),
                           text="%s/s" % human_size(top))
        lines = []
        for values, colour in ((self.receive, pick(BLUE)), (self.send, pick(ACCENT))):
            if not any(values):
                continue
            points = []
            for index, value in enumerate(values):
                points += [index * (width - 1) / (self.SAMPLES - 1.0), base - usable * value / top]
            canvas.create_polygon([0, base] + points + [width, base], width=0,
                                  fill=mix(background, colour, 0.2))
            lines.append((points, colour))
        for points, colour in lines:
            canvas.create_line(points, fill=colour, width=2 * unit)
        if not lines:
            canvas.create_text(width / 2, base - usable / 4, font=small, fill=pick(MUTED),
                               text="The graph moves while files are being sent")
        self.changed = False


class WeekChart:
    """Bars for the data moved on each of the last seven days."""

    def __init__(self, parent):
        self.canvas = tk.Canvas(parent, width=40, height=30, highlightthickness=0, bd=0)
        self.days = []  # [(name, sent_bytes, received_bytes)]
        self.grow, self.over = 1.0, None
        self.canvas.bind("<Configure>", lambda _: self.draw())
        self.canvas.bind("<Motion>", self._point)
        self.canvas.bind("<Leave>", lambda _: self._point(None))

    def set(self, days, animate):
        self.days = days
        self.grow = 0.0 if animate else 1.0
        self.draw()

    def step(self, seconds):
        if self.grow < 1.0:
            self.grow = min(1.0, self.grow + seconds * 2.2)
            self.draw()

    def _point(self, event):
        over = None
        if event is not None and self.days:
            over = min(len(self.days) - 1, int(event.x * len(self.days) / max(1, event.widget.winfo_width())))
        if over != self.over:
            self.over = over
            self.draw()

    def draw(self):
        canvas = self.canvas
        width, height = canvas.winfo_width(), canvas.winfo_height()
        if width < 30 or height < 30 or not self.days:
            return
        unit = scale_of(canvas)
        background = pick(CARD)
        canvas.configure(bg=background)
        canvas.delete("all")
        small = ("Segoe UI", -int(11 * unit))
        slot = width / float(len(self.days))
        base, usable = height - 17 * unit, height - 36 * unit
        top = max(max(sent, received) for _, sent, received in self.days) or 1
        eased = 1 - (1 - self.grow) ** 3
        for index, (name, sent, received) in enumerate(self.days):
            left = index * slot
            if index == self.over:
                canvas.create_rectangle(left + 2, base - usable, left + slot - 2, base,
                                        fill=pick(FIELD), width=0)
            for offset, value, colour in ((0.22, sent, ACCENT), (0.52, received, BLUE)):
                tall = max(2 * unit, usable * value / top * eased) if value else 0
                canvas.create_rectangle(left + slot * offset, base - tall,
                                        left + slot * (offset + 0.26), base,
                                        fill=pick(colour), width=0)
            canvas.create_text(left + slot / 2, height - 8 * unit, text=name, font=small,
                               fill=pick(TEXT if index == self.over else MUTED))
        canvas.create_line(0, base, width, base, fill=pick(LINE))
        if self.over is not None:
            name, sent, received = self.days[self.over]
            message = "%s:  sent %s,  received %s" % (name, human_size(sent), human_size(received))
        elif any(sent or received for _, sent, received in self.days):
            message = "Point at a day to see the amounts"
        else:
            message = "No transfers in the last 7 days"
        canvas.create_text(width / 2, 8 * unit, text=message, font=small, fill=pick(MUTED))


class Dashboard:
    """The first page: totals, live speed, status, the last week and a demo."""

    def __init__(self, page, ip, open_page, run_demo, demo_size):
        page.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="quarter")
        page.grid_rowconfigure((2, 3), weight=1, uniform="half")

        self.tiles = []
        for column, (title, accent) in enumerate((
                ("\u2191  Files sent", ACCENT), ("\u2193  Files received", BLUE),
                ("\u21c5  Data moved", VIOLET), ("\u2713  Success rate", AMBER))):
            tile = FloatingTile(page, title, accent, lambda: open_page("history"))
            tile.holder.grid(row=1, column=column, sticky="ew", padx=6)
            self.tiles.append(tile)

        outer, body = card(page)
        outer.grid(row=2, column=0, columnspan=3, sticky="nsew", padx=6, pady=6)
        head = row_of(body)
        label(head, "Live speed", 14, "bold", height=20).pack(side="left")
        label(head, "\u25cf Sending", 11, color=ACCENT, height=20).pack(side="left", padx=(14, 0))
        label(head, "\u25cf Receiving", 11, color=BLUE, height=20).pack(side="left", padx=(10, 0))
        self.peak = label(head, "", 11, color=MUTED, height=20)
        self.peak.pack(side="right")
        self.graph = SpeedGraph(body)
        self.graph.canvas.pack(fill="both", expand=True, pady=(6, 0))

        outer, body = card(page, "Status")
        outer.grid(row=2, column=3, sticky="nsew", padx=6, pady=6)
        self.status = {}
        for key, title in (("receive", "Receiving"), ("phone", "Phone sharing")):
            line = row_of(body, pady=(0, 4))
            dot = PulseDot(line)
            dot.canvas.pack(side="left")
            words = ctk.CTkFrame(line, fg_color="transparent", height=10)
            words.pack(side="left", fill="x", expand=True, padx=(6, 0))
            name = label(words, title, 12, "bold", height=18, anchor="w")
            name.pack(anchor="w")
            state = label(words, "Off", 11, color=MUTED, height=16, anchor="w")
            state.pack(anchor="w")
            for widget in (dot.canvas, name, state):
                widget.bind("<Button-1>", lambda _, k=key: open_page(k))
                widget.configure(cursor="hand2")
            self.status[key] = (dot, state)
        label(body, "IP  %s" % ip, 11, color=MUTED, height=16).pack(anchor="w", side="bottom")

        outer, body = card(page, "Last 7 days")
        outer.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=6, pady=(6, 0))
        self.week = WeekChart(body)
        self.week.canvas.pack(fill="both", expand=True)

        outer, body = card(page, "Try it on this PC")
        outer.grid(row=3, column=2, columnspan=2, sticky="nsew", padx=6, pady=(6, 0))
        label(body, "Sends a %s test file to this computer with the real encryption, then "
              "checks the copy." % human_size(demo_size), 12, color=MUTED, wraplength=290,
              justify="left", height=30).pack(anchor="w")
        self.demo_button = button(body, "\u25b6  Run demo", run_demo, primary=True, width=130)
        self.demo_button.pack(anchor="w", pady=(6, 6))
        self.demo_bar = ctk.CTkProgressBar(body, height=8, corner_radius=4, fg_color=SOFT,
                                           progress_color=ACCENT)
        set_bar(self.demo_bar, 0)
        self.demo_bar.pack(fill="x")
        self.demo_text = label(body, "Ready", 11, color=MUTED, wraplength=290, justify="left",
                               height=16)
        self.demo_text.pack(anchor="w", pady=(3, 0))

    def set_status(self, key, on, detail):
        dot, state = self.status[key]
        dot.on = on
        state.configure(text=detail)
        dot.draw()

    def set_demo(self, text, busy, color=MUTED):
        enable(self.demo_button, not busy, primary=True)
        self.demo_text.configure(text=text, text_color=color)

    def add_speed(self, send, receive):
        self.graph.add(send, receive)
        peak = self.graph.peak()
        text = "Peak %s/s" % human_size(peak) if peak else ""
        if self.peak.cget("text") != text:
            self.peak.configure(text=text)

    def step(self, seconds, animate):
        """Call only while the page is visible."""
        for tile in self.tiles:
            tile.count(seconds)
        if self.graph.changed:
            self.graph.draw()
        self.week.step(seconds)
        for dot, _ in self.status.values():
            dot.step(seconds, animate)

    def redraw(self):
        """After a light/dark switch, repaint the plain canvases."""
        self.graph.draw()
        self.week.draw()
        for dot, _ in self.status.values():
            dot.draw()
