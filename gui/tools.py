"""Website, Files and Passwords pages."""
import os, queue, threading
import tkinter as tk
from tkinter import filedialog

from modules import toolkit

from . import theme as T
from .theme import px
from .pages import Page, copy_button
from .widgets import Button, Field, label


class WebPage(Page):
    title = "Website check"
    subtitle = "TLS certificate, security headers and common open ports"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        Button(self.controls, "Scan ports", lambda: self.start("ports")).pack(side="right", padx=(px(8), 0))
        Button(self.controls, "Check website", self.run, primary=True).pack(side="right", padx=(px(8), 0))
        self.field = Field(self.controls, on_submit=self.run)
        self.field.pack(side="left", fill="x", expand=True)
        self.build_footer()
        self.busy, self.events = False, queue.Queue()
        self.empty_state("Enter a domain or IP address that you are allowed to test.")

    def run(self):
        self.start("website")

    def start(self, kind):
        host = toolkit.target(self.field.get())
        if self.busy:
            return
        if not host:
            self.app.set_status("Enter a valid domain or IP address", T.WARN)
            return
        self.busy, self.last_result = True, None
        self.reset_save(False)
        self.results.clear()
        self.message(f"Checking {host}. This can take a few seconds.")

        def work():
            try:
                self.events.put((True, getattr(toolkit, kind)(host)))
            except (OSError, ValueError) as error:
                self.events.put((False, str(error)))
        threading.Thread(target=work, daemon=True).start()
        self.after(100, lambda: self.poll(kind, host))

    def poll(self, kind, host):
        if self.events.empty():
            self.after(100, lambda: self.poll(kind, host))
            return
        ok, data = self.events.get()
        self.busy = False
        self.results.clear()
        if not ok:
            self.message(data, T.BAD, "Check failed")
            return
        rows, found = data
        self.host, self.kind = host, kind
        self.last_result = {"details": dict(rows), "findings": found}
        if found:
            self.findings(found)
        self.rows(self.section("Open ports" if kind == "ports" else "Details"), rows)
        self.reset_save(True)
        self.app.set_status(f"Finished checking {host}")

    def on_save(self):
        if self.last_result:
            self.save(self.kind, self.host)


class FilePage(Page):
    title = "File integrity"
    subtitle = "Fingerprint a file and compare it with the published hash"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        label(self.controls, "Expected hash (optional)", 9, T.MUTED).pack(anchor="w")
        self.field = Field(self.controls, on_submit=self.run)
        self.field.pack(fill="x", pady=(0, px(8)))
        Button(self.controls, "Choose file...", self.run, primary=True).pack(anchor="w")
        self.build_footer()
        self.empty_state("Choose a file to get its MD5, SHA-1 and SHA-256.")

    def run(self):
        path = filedialog.askopenfilename(title="Choose a file")
        if not path:
            return
        self.results.clear()
        self.reset_save(False)
        try:
            hashes = toolkit.file_hashes(path)
        except OSError as error:
            self.message(str(error), T.BAD, "Cannot read file")
            return
        self.name, expected = os.path.basename(path), self.field.get().lower()
        self.last_result = {"hashes": hashes}
        if expected:
            match = expected in hashes.values()
            self.last_result["matches_expected"] = match
            self.message("The file matches the expected hash." if match else
                         "The file does NOT match. Do not trust it.", T.GOOD if match else T.BAD, "Verdict")
        for name, value in hashes.items():
            body = self.section(name.upper(), copy=value)
            label(body, value, 10, mono=True, wraplength=px(700)).pack(anchor="w")
        self.reset_save(True)

    def on_save(self):
        if self.last_result:
            self.save("file", self.name)


class PasswordPage(Page):
    title = "Passwords"
    subtitle = "Estimate strength or generate a new one. Nothing here is saved."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.field = Field(self.controls)
        self.field.input.configure(show="•")
        self.field.pack(fill="x", pady=(0, px(8)))
        Button(self.controls, "Generate", self.generate, primary=True).pack(side="left")
        Button(self.controls, "Show / hide", self.reveal).pack(side="left", padx=px(8))
        self.meter = tk.Frame(self.controls, bg=T.LINE, height=px(8))
        self.meter.pack(fill="x", side="bottom", pady=(px(12), 0))
        self.bar = tk.Frame(self.meter, bg=T.BAD)
        self.results.pack(fill="both", expand=True, pady=(px(14), 0))
        self.field.input.bind("<KeyRelease>", lambda e: self.update_meter())
        self.field.input.bind("<<Paste>>", lambda e: self.after(20, self.update_meter))

    def reveal(self):
        self.field.input.configure(show="" if self.field.input.cget("show") else "•")

    def generate(self):
        self.field.set(toolkit.new_password())
        self.update_meter()

    def update_meter(self):
        self.results.clear()
        password = self.field.get()
        if not password:
            self.bar.place_forget()
            return
        bits, verdict = toolkit.password_report(password)
        color = T.BAD if bits < 50 else T.WARN if bits < 75 else T.GOOD
        self.bar.configure(bg=color)
        self.bar.place(x=0, y=0, relheight=1, relwidth=max(.04, min(1, bits / 100)))
        body = self.section("Strength")
        label(body, verdict, 11, color, "bold").pack(anchor="w")
        copy_button(body, password, "Copy password").pack(anchor="w", pady=(px(8), 0))
