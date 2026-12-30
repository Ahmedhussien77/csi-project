"""Main window: sidebar navigation, theme switch, smart paste and status bar."""

import tkinter as tk

from modules import analysis

from . import theme as T
from .theme import px
from .pages import HashPage, JwtPage, ReconPage, ReportsPage
from .tools import FilePage, PasswordPage, WebPage
from .widgets import Button, label, recolor, rule


class CSIApp(tk.Tk):
    def __init__(self):
        super().__init__()
        T.init(self)
        self.title("CSI - Cyber Security Inspector")
        self.configure(bg=T.BG)
        w = min(px(1060), self.winfo_screenwidth() - 40)
        h = min(px(740), self.winfo_screenheight() - 80)
        self.geometry(f"{w}x{h}")
        self.minsize(min(w, px(880)), min(h, px(580)))

        side = tk.Frame(self, bg=T.SIDE, width=px(200))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Frame(self, bg=T.LINE, width=1).pack(side="left", fill="y")
        top = tk.Frame(side, bg=T.SIDE)
        top.pack(fill="x", padx=px(18), pady=(px(18), 0))
        label(top, "CSI", 18, T.ACCENT, "bold").pack(side="left")
        self.theme_btn = tk.Canvas(top, width=px(34), height=px(34), bg=T.SIDE, cursor="hand2",
                                   highlightthickness=1, highlightbackground=T.LINE,
                                   highlightcolor=T.TEXT, takefocus=1)
        self.theme_btn.pack(side="right")
        for seq in ("<ButtonRelease-1>", "<Return>", "<space>"):
            self.theme_btn.bind(seq, lambda e: self.toggle_theme())
        label(side, "Cyber Security Inspector", 9, T.MUTED).pack(anchor="w", padx=px(18))
        rule(side, fill="x", pady=px(14))

        status = tk.Frame(self, bg=T.BG)
        status.pack(side="bottom", fill="x")
        rule(status)
        self.status_text = label(status, "Ready", 9, T.MUTED)
        self.status_text.pack(side="left", padx=px(24), pady=px(5))
        label(status, "Only test systems you own or may test.", 9, T.MUTED).pack(
            side="right", padx=px(24))
        holder = tk.Frame(self, bg=T.BG)
        holder.pack(fill="both", expand=True, padx=px(24), pady=(px(18), px(12)))

        self.pages, self.nav, self.current = [], [], None
        for i, (text, cls) in enumerate((("Domain recon", ReconPage), ("Hashes", HashPage),
                                         ("JWT", JwtPage), ("Website check", WebPage),
                                         ("File integrity", FilePage), ("Passwords", PasswordPage),
                                         ("Reports", ReportsPage))):
            self.pages.append(cls(holder, self))
            item = label(side, text, 10, T.MUTED, takefocus=1, cursor="hand2",
                         padx=px(18), pady=px(8))
            item.pack(fill="x")
            for seq in ("<Button-1>", "<Return>", "<space>"):
                item.bind(seq, lambda e, i=i: self.show(i))
            self.nav.append(item)
            self.bind_all(f"<Control-Key-{i + 1}>", lambda e, i=i: self.show(i))

        bottom = tk.Frame(side, bg=T.SIDE)
        bottom.pack(side="bottom", fill="x", padx=px(14), pady=px(14))
        Button(bottom, "Smart paste  (Ctrl+K)", self.smart_paste).pack(fill="x", pady=(0, px(6)))
        self._theme_icon()

        self.bind_all("<Control-k>", lambda e: self.smart_paste() or "break")
        self.bind_all("<Control-t>", lambda e: self.toggle_theme() or "break")
        # Text widgets have their own Ctrl+K / Ctrl+T editing keys: override them
        self.bind_class("Text", "<Control-k>", lambda e: self.smart_paste() or "break")
        self.bind_class("Text", "<Control-t>", lambda e: self.toggle_theme() or "break")
        self.bind_class("Entry", "<Control-k>", lambda e: self.smart_paste() or "break")
        self.bind_class("Entry", "<Control-t>", lambda e: self.toggle_theme() or "break")
        self.bind_all("<MouseWheel>", lambda e: self._scroll(-1 if e.delta > 0 else 1))
        self.bind_all("<Button-4>", lambda e: self._scroll(-1))
        self.bind_all("<Button-5>", lambda e: self._scroll(1))
        self.show(0)
        self._dark_titlebar()

    def _theme_icon(self):
        """Sun in dark mode (go light), crescent moon in light mode (go dark)."""
        c, m = self.theme_btn, px(18)
        c.delete("all")
        if T.name == "dark":
            c.create_oval(m - px(5), m - px(5), m + px(5), m + px(5), fill=T.WARN, outline=T.WARN)
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1), (.7, .7), (-.7, .7), (.7, -.7), (-.7, -.7)):
                c.create_line(m + dx * px(8), m + dy * px(8), m + dx * px(12), m + dy * px(12),
                              fill=T.WARN, width=px(2), capstyle="round")
        else:
            c.create_oval(m - px(10), m - px(10), m + px(10), m + px(10), fill=T.ACCENT, outline="")
            c.create_oval(m - px(3), m - px(13), m + px(14), m + px(4), fill=T.SIDE, outline="")

    def toggle_theme(self):
        recolor(self, T.use("light" if T.name == "dark" else "dark"))
        self._theme_icon()
        self._dark_titlebar()
        T.save()

    def _dark_titlebar(self):
        """Match the Windows 10/11 title bar to the theme; ignored elsewhere."""
        try:
            import ctypes
            self.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            value = ctypes.c_int(1 if T.name == "dark" else 0)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
        except (ImportError, AttributeError, OSError):
            pass

    def show(self, index):
        if index != self.current:
            if self.current is not None:
                self.pages[self.current].pack_forget()
            self.current = index
            self.pages[index].pack(fill="both", expand=True)
            for i, item in enumerate(self.nav):
                active = i == index
                item.configure(bg=T.SELECT if active else T.SIDE,
                               fg=T.TEXT if active else T.MUTED,
                               font=T.font(10, "bold" if active else "normal"))
        page = self.pages[index]
        if isinstance(page, ReportsPage):
            page.refresh()
        field = getattr(page, "field", None)
        if field:
            self.after(30, field.input.focus_set)

    def smart_paste(self):
        """Read the clipboard, work out what it is, and run the right tool."""
        try:
            text = self.clipboard_get()
        except tk.TclError:
            self.set_status("Clipboard is empty", T.WARN)
            return
        kind, value = analysis.detect(text)
        if not kind:
            self.set_status("Clipboard is not a domain, hash or JWT", T.WARN)
            return
        index = {"domain": 0, "hash": 1, "jwt": 2}[kind]
        page = self.pages[index]
        self.show(index)
        if kind == "domain" and page.running:
            self.set_status("Wait for the current scan to finish", T.WARN)
            return
        page.field.set(value)
        # a domain scan contacts the network, so the user confirms it with Enter
        if kind == "domain":
            self.set_status("Domain pasted. Press Enter to scan it.")
        else:
            page.run()

    def _scroll(self, steps):
        self.pages[self.current].results.scroll(steps * 2)

    def set_status(self, text, color=None):
        self.status_text.configure(text=text, fg=color or T.MUTED)


def run():
    try:  # crisp text on high-DPI Windows screens
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (ImportError, AttributeError, OSError):
        pass
    CSIApp().mainloop()
