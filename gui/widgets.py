"""Small flat widgets built on plain Tkinter (no extra libraries)."""

import tkinter as tk

from . import theme as T
from .theme import px

_OPTIONS = ("bg", "fg", "highlightbackground", "highlightcolor", "insertbackground",
            "selectbackground", "selectforeground")


def recolor(widget, mapping):
    """Swap palette colours on a widget and all of its children."""
    for option in _OPTIONS:
        try:
            current = str(widget.cget(option))
            if current in mapping:
                widget.configure(**{option: mapping[current]})
        except tk.TclError:
            pass  # this widget has no such option
    for child in widget.winfo_children():
        recolor(child, mapping)


def label(parent, text="", size=10, color=None, weight="normal", mono=False, **kw):
    kw.setdefault("bg", parent["bg"])
    kw.setdefault("anchor", "w")
    kw.setdefault("justify", "left")
    return tk.Label(parent, text=text, fg=color or T.TEXT,
                    font=T.font(size, weight, mono), **kw)


def wrapping(widget):
    """Make a label wrap to whatever width it is given."""
    def fit(event):
        width = max(px(80), event.width - px(8))
        if int(str(widget.cget("wraplength")) or 0) != width:
            widget.configure(wraplength=width)
    widget.configure(width=1)
    widget.bind("<Configure>", fit, add="+")
    return widget


def rule(parent, **pack):
    line = tk.Frame(parent, height=1, bg=T.LINE)
    line.pack(**(pack or {"fill": "x"}))
    return line


class Button(tk.Label):
    """Flat button. A Label, because macOS ignores colours on tk.Button."""

    def __init__(self, parent, text, command, primary=False, small=False):
        self.primary, self.command, self.enabled = primary, command, True
        super().__init__(parent, text=text, font=T.font(9 if small else 10),
                         padx=px(9 if small else 14), pady=px(3 if small else 7),
                         takefocus=1, highlightthickness=1)
        self._paint()
        self.bind("<Enter>", lambda e: self._paint(True))
        self.bind("<Leave>", lambda e: self._paint())
        for seq in ("<ButtonRelease-1>", "<Return>", "<space>"):
            self.bind(seq, lambda e: self.invoke())

    def _paint(self, hover=False):
        if not self.enabled:
            bg, fg, edge = self.master["bg"], T.MUTED, T.LINE
        elif self.primary:
            bg, fg, edge = T.ACCENT, T.ON_ACCENT, T.ACCENT
        else:
            bg, fg = (T.HOVER if hover else T.SURFACE), T.TEXT
            edge = T.LINE
        self.configure(bg=bg, fg=fg, highlightbackground=edge, highlightcolor=T.TEXT,
                       cursor="hand2" if self.enabled else "arrow")

    def invoke(self):
        if self.enabled:
            self.command()

    def set_enabled(self, value):
        self.enabled = value
        self._paint()

    def set_text(self, text):
        self.configure(text=text)


class Field(tk.Frame):
    """Bordered input. multiline=True gives a Text widget."""

    def __init__(self, parent, multiline=False, on_submit=None):
        super().__init__(parent, bg=T.FIELD, highlightthickness=1,
                         highlightbackground=T.LINE, highlightcolor=T.ACCENT)
        self.multiline = multiline
        opts = dict(bg=T.FIELD, fg=T.TEXT, insertbackground=T.TEXT, relief="flat", bd=0,
                    highlightthickness=0, font=T.font(11, mono=True),
                    selectbackground=T.SELECT, selectforeground=T.TEXT)
        if multiline:
            self.input = tk.Text(self, height=3, width=10, wrap="char", undo=True, **opts)
        else:
            self.input = tk.Entry(self, width=10, **opts)
        self.input.pack(fill="x", padx=px(10), pady=px(7))
        if on_submit:
            def submit(_):
                on_submit()
                return "break"
            self.input.bind("<Return>", submit)

    def get(self):
        raw = self.input.get("1.0", "end") if self.multiline else self.input.get()
        return raw.strip()

    def set(self, value):
        start = "1.0" if self.multiline else 0
        self.input.delete(start, "end")
        self.input.insert(start, value)


class Scrollable(tk.Frame):
    """Vertically scrolling area. Children go in `.inner`."""

    def __init__(self, parent):
        super().__init__(parent, bg=parent["bg"])
        self.canvas = tk.Canvas(self, bg=parent["bg"], highlightthickness=0, width=1, height=1,
                                yscrollincrement=px(24))
        self.bar = tk.Frame(self, bg=parent["bg"], width=px(6))
        self.bar.pack(side="right", fill="y")
        self.thumb = tk.Frame(self.bar, bg=T.LINE, cursor="hand2")
        self.canvas.pack(side="left", fill="both", expand=True, padx=(0, px(6)))
        self.inner = tk.Frame(self.canvas, bg=parent["bg"])
        window = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(window, width=e.width))
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(
            scrollregion=(0, 0, e.width, e.height)))
        self.canvas.configure(yscrollcommand=self._place_thumb)
        self.thumb.bind("<B1-Motion>", self._drag)

    def _place_thumb(self, first, last):
        first, last = float(first), float(last)
        if last - first >= 0.999:
            self.thumb.place_forget()
        else:
            self.thumb.place(x=0, rely=first, relwidth=1, relheight=last - first)

    def _drag(self, event):
        first, last = self.canvas.yview()
        y = event.y_root - self.bar.winfo_rooty()
        self.canvas.yview_moveto(y / max(1, self.bar.winfo_height()) - (last - first) / 2)

    def scroll(self, steps):
        first, last = self.canvas.yview()
        if last - first < 0.999:
            self.canvas.yview_scroll(steps, "units")

    def clear(self):
        for child in self.inner.winfo_children():
            child.destroy()
        self.canvas.yview_moveto(0)
