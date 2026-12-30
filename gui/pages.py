"""The four pages of the app. The real work is done by modules/."""

import json
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

from modules import analysis, export, hash_tools, jwt_tools, recon, reports

from . import theme as T
from .theme import px
from .widgets import Button, Field, Scrollable, label, rule, wrapping

LEVELS = {"high": "BAD", "medium": "WARN", "info": "MUTED", "ok": "GOOD"}
LEVEL_NAMES = {"high": "High", "medium": "Medium", "info": "Note", "ok": "OK"}


def copy_button(parent, value, text="Copy"):
    def do_copy():
        button.clipboard_clear()
        button.clipboard_append(value)
        button.set_text("Copied")
        button.after(1200, lambda: button.winfo_exists() and button.set_text(text))
    button = Button(parent, text, do_copy, small=True)
    return button


def load_wordlist():
    """Ask for a wordlist file. Returns None when cancelled or unreadable."""
    path = filedialog.askopenfilename(title="Choose a wordlist",
                                      filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
    if not path:
        return None
    try:
        return analysis.read_wordlist(path)
    except (OSError, ValueError) as error:
        messagebox.showerror("Wordlist", f"Could not read the file:\n{error}")
        return None


class Page(tk.Frame):
    title = subtitle = ""

    def __init__(self, parent, app):
        super().__init__(parent, bg=T.BG)
        self.app = app
        label(self, self.title, 17, weight="bold").pack(anchor="w")
        label(self, self.subtitle, 10, T.MUTED).pack(anchor="w", pady=(0, px(12)))
        self.controls = tk.Frame(self, bg=T.BG)
        self.controls.pack(fill="x")
        self.results = Scrollable(self)
        self.last_result = self.save_btn = None

    def build_footer(self):
        """Call after the controls are built."""
        foot = tk.Frame(self, bg=T.BG)
        foot.pack(side="bottom", fill="x", pady=(px(8), 0))
        self.save_btn = Button(foot, "Save report", self.on_save)
        self.save_btn.pack(side="left")
        self.save_btn.set_enabled(False)
        self.results.pack(fill="both", expand=True, pady=(px(14), 0))

    def reset_save(self, enabled):
        self.save_btn.set_text("Save report")
        self.save_btn.set_enabled(enabled)

    def save(self, kind, value):
        try:
            reports.save_report(kind, value, self.last_result)
        except (OSError, TypeError, ValueError) as error:
            self.app.set_status(f"Save failed: {error}", T.BAD)
            return
        self.save_btn.set_text("Saved")
        self.save_btn.set_enabled(False)
        self.app.set_status("Report saved")

    def on_save(self):
        pass

    # --- result building blocks ---
    def section(self, title, copy=None):
        box = tk.Frame(self.results.inner, bg=T.SURFACE, highlightthickness=1,
                       highlightbackground=T.LINE, highlightcolor=T.LINE)
        box.pack(fill="x", pady=(0, px(10)))
        head = tk.Frame(box, bg=T.SURFACE)
        head.pack(fill="x", padx=px(14), pady=px(8))
        label(head, title, 10, weight="bold").pack(side="left")
        if copy:
            copy_button(head, copy).pack(side="right")
        rule(box)
        body = tk.Frame(box, bg=T.SURFACE)
        body.pack(fill="x", padx=px(14), pady=px(8))
        return body

    def rows(self, body, pairs):
        grid = tk.Frame(body, bg=T.SURFACE)
        grid.pack(fill="x")
        grid.columnconfigure(1, weight=1)
        for i, (key, value) in enumerate(pairs):
            label(grid, str(key), 10, T.MUTED).grid(
                row=i, column=0, sticky="nw", padx=(0, px(20)), pady=px(2))
            wrapping(label(grid, str(value), 10, mono=True)).grid(
                row=i, column=1, sticky="ew", pady=px(2))

    def findings(self, items, title="Findings"):
        body = self.section(title, copy="\n".join(
            f"[{LEVEL_NAMES[f['level']]}] {f['title']} - {f['advice']}" for f in items))
        for item in items:
            row = tk.Frame(body, bg=T.SURFACE)
            row.pack(fill="x", pady=px(4))
            label(row, LEVEL_NAMES[item["level"]], 9, getattr(T, LEVELS[item["level"]]), "bold",
                  width=8).pack(side="left", anchor="n")
            text = tk.Frame(row, bg=T.SURFACE)
            text.pack(side="left", fill="x", expand=True)
            wrapping(label(text, item["title"], 10)).pack(fill="x")
            wrapping(label(text, item["advice"], 9, T.MUTED)).pack(fill="x")

    def message(self, text, color=None, title=None):
        body = self.section(title or "Notice")
        wrapping(label(body, text, 10, color)).pack(fill="x")
        return body

    def empty_state(self, hint):
        self.results.clear()
        wrapping(label(self.results.inner, hint, 10, T.MUTED)).pack(fill="x", pady=px(8))

    def scroll_to_end(self):
        self.update_idletasks()
        self.results.canvas.yview_moveto(1.0)


class ReconPage(Page):
    title = "Domain recon"
    subtitle = "Address, DNS, WHOIS, common subdomains and email protection"
    STEPS = [("ip", "Resolving IP", recon.get_ip_address),
             ("dns", "DNS records", recon.get_dns_records),
             ("dmarc", "DMARC policy", recon.get_dmarc),
             ("whois", "WHOIS lookup", recon.get_whois_info),
             ("subdomains", "Common subdomains", recon.check_common_subdomains)]

    def __init__(self, parent, app):
        super().__init__(parent, app)
        Button(self.controls, "Scan", self.run, primary=True).pack(side="right", padx=(px(8), 0))
        self.field = Field(self.controls, on_submit=self.run)
        self.field.pack(side="left", fill="x", expand=True)
        self.build_footer()
        self.events = queue.Queue()
        self.domain = None
        self.running = False
        self.empty_state("Type a domain such as example.com and press Enter.")

    def run(self):
        if self.running:
            return
        domain = analysis.clean_domain(self.field.get())
        if not domain:
            self.app.set_status("Enter a valid domain, such as example.com", T.WARN)
            return
        self.field.set(domain)
        self.running = True
        self.last_result = None
        self.reset_save(False)
        self.results.clear()
        body = self.section(f"Scanning {domain}")
        self.step_labels = {}
        for key, name, _ in self.STEPS:
            row = tk.Frame(body, bg=T.SURFACE)
            row.pack(fill="x", pady=px(2))
            label(row, name, 10).pack(side="left")
            state = label(row, "waiting", 10, T.MUTED)
            state.pack(side="right")
            self.step_labels[key] = state
        self.app.set_status(f"Scanning {domain}...")
        threading.Thread(target=self._worker, args=(domain,), daemon=True).start()
        self.after(80, self._poll)

    def _worker(self, domain):
        """Background thread: never touches widgets, only posts to the queue."""
        result = {"domain": domain}
        try:
            for key, _, func in self.STEPS:
                self.events.put(("start", key))
                result[key] = func(domain)
                self.events.put(("done", key))
            self.events.put(("result", result))
        except Exception as error:
            self.events.put(("error", f"{error.__class__.__name__}: {error}"))

    def _poll(self):
        while not self.events.empty():
            kind, data = self.events.get()
            if kind in ("start", "done"):
                text, color = ("running", T.ACCENT) if kind == "start" else ("done", T.GOOD)
                self.step_labels[data].configure(text=text, fg=color)
                continue
            self.running = False
            if kind == "result":
                self._show_result(data)
            else:
                self.results.clear()
                self.message(data, T.BAD, "Scan failed")
                self.app.set_status("Scan failed", T.BAD)
            return
        self.after(80, self._poll)

    def _show_result(self, result):
        self.results.clear()
        self.last_result, self.domain = result, result["domain"]
        found = analysis.recon_findings(result)
        result["findings"] = found
        self.findings(found)

        previous = reports.latest("recon", self.domain)
        if previous:
            changes = analysis.compare_recon(previous["result"], result)
            when = previous["timestamp"].replace("T", " ")
            body = self.section(f"Changes since your saved scan of {when}")
            if changes:
                self.rows(body, changes)
            else:
                label(body, "Nothing changed.", 10, T.MUTED).pack(anchor="w")

        ip, dns_res, whois_res, subs = (result[k] for k in ("ip", "dns", "whois", "subdomains"))
        self.rows(self.section("Address"), [("IP", ip["ip"] if ip["ok"] else ip["error"])])
        if dns_res["ok"]:
            records = dns_res["records"]
            body = self.section("DNS records", copy="\n".join(
                f"{k}: {', '.join(v)}" for k, v in records.items()))
            self.rows(body, [(k, "\n".join(v)) for k, v in records.items()])
        else:
            self.message(dns_res["error"], T.BAD, "DNS records")
        if whois_res["ok"]:
            info = whois_res["info"]
            body = self.section("WHOIS", copy="\n".join(f"{k}: {v}" for k, v in info.items()))
            self.rows(body, [(k.replace("_", " ").capitalize(), v) for k, v in info.items()])
        else:
            self.message(whois_res["error"], T.BAD, "WHOIS")
        body = self.section(f"Subdomains found: {len(subs)} of {len(recon.COMMON_SUBDOMAINS)}")
        if subs:
            self.rows(body, [(s["subdomain"], s["ip"]) for s in subs])
        else:
            label(body, "None of the common names resolved.", 10, T.MUTED).pack(anchor="w")

        self.reset_save(True)
        self.app.set_status(f"Scan complete: {self.domain}")

    def on_save(self):
        if self.last_result:
            self.save("recon", self.domain)


class TokenPage(Page):
    """Shared behaviour for the hash and JWT pages."""

    multiline = False
    action = extra = ""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.field = Field(self.controls, multiline=self.multiline, on_submit=self.run)
        self.field.pack(fill="x")
        bar = tk.Frame(self.controls, bg=T.BG)
        bar.pack(fill="x", pady=(px(8), 0))
        Button(bar, self.action, self.run, primary=True).pack(side="left")
        self.try_btn = Button(bar, self.extra, self.on_try)
        self.try_btn.pack(side="left", padx=px(8))
        self.file_btn = Button(bar, "Use my wordlist...", self.on_try_file)
        self.file_btn.pack(side="left")
        self.build_footer()
        self.value = None
        for seq in ("<KeyRelease>", "<<Paste>>", "<<Cut>>"):
            self.field.input.bind(seq, lambda e: self.after(20, self._changed), add="+")
        self.allow_try(False)

    def allow_try(self, value):
        self.try_btn.set_enabled(value)
        self.file_btn.set_enabled(value)

    def _changed(self):
        # a different input must be analysed again before testing or saving
        if self.value and self.field.get() != self.value:
            self.value = None
            self.allow_try(False)
            self.reset_save(False)

    def reset(self):
        self.results.clear()
        self.value = self.last_result = None
        self.allow_try(False)
        self.reset_save(False)

    def on_try_file(self):
        words = load_wordlist()
        if words and self.value:
            self.on_try(words)

    def show_attempt(self, result, key, title, noun):
        self.reset_save(True)
        if not result["ok"]:
            self.message(result["error"], T.WARN, title)
        elif result["found"]:
            body = self.message(f"{noun} found: {result[key]}", T.BAD, title)
            copy_button(body, result[key]).pack(anchor="w", pady=(px(6), 0))
        else:
            self.message(f"No match in {result['tried']} words. This does not prove it is strong.",
                         None, title)
        self.scroll_to_end()


class HashPage(TokenPage):
    title = "Hashes"
    subtitle = "Identify the algorithm, get cracking commands, test it against a wordlist"
    action, extra = "Identify", "Try built-in words"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.algo = None
        self.empty_state("Paste an MD5, NTLM, SHA-1, SHA-2, bcrypt or Argon2 hash.")

    def run(self):
        value = self.field.get()
        self.reset()
        if not value:
            self.empty_state("Paste a hash first.")
            return
        found = hash_tools.identify_hash(value)
        if not found["ok"]:
            self.message(found["error"], T.BAD, "Not recognised")
            return
        name, mode = found["candidates"][0]
        commands = hash_tools.suggest_crack_commands(value, mode, name)
        self.value, self.algo = value, name
        self.last_result = {"identify": found, "commands": commands}
        self.findings(analysis.hash_findings(name))
        self.rows(self.section("Identification"),
                  [("Length", found["length"])] +
                  [("Possible type", f"{n}  (Hashcat mode {m})") for n, m in found["candidates"]])
        for title, key in (("Hashcat command", "hashcat"), ("John the Ripper command", "john")):
            body = self.section(title, copy=commands[key])
            wrapping(label(body, commands[key], 10, mono=True)).pack(fill="x")
        self.allow_try(True)
        self.reset_save(True)
        self.app.set_status(f"Identified as {name}")

    def on_try(self, words=None):
        result = hash_tools.local_dictionary_attack(self.value, self.algo, words)
        self.last_result["dictionary_attack"] = result
        self.show_attempt(result, "password", "Dictionary test", "Password")

    def on_save(self):
        if self.last_result and self.value:
            self.save("hash", self.value)


class JwtPage(TokenPage):
    title = "JWT"
    subtitle = "Decode a token, check its claims, test for a weak HS256 secret"
    action, extra = "Decode", "Try built-in secrets"
    multiline = True

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.empty_state("Paste a token and press Enter. It is decoded on this computer only.")

    def run(self):
        token = self.field.get()
        self.reset()
        if not token:
            self.empty_state("Paste a token first.")
            return
        try:
            decoded = jwt_tools.decode_jwt(token)
            if not decoded["ok"]:
                self.message(decoded["error"], T.BAD, "Invalid token")
                return
            header, payload = decoded["header"], decoded["payload"]
            found = jwt_tools.check_weaknesses(header, payload)
            alg = str(header.get("alg", "N/A"))
            sections = (("Header", list(header.items())), ("Payload", list(payload.items())))
        except (AttributeError, TypeError, ValueError, OverflowError) as error:
            self.message(f"The token holds unexpected values: {error}", T.BAD, "Invalid token")
            return
        self.value = token
        self.last_result = {"decoded": decoded, "findings": found}
        self.findings(found)
        for title, items in sections:
            body = self.section(title, copy=json.dumps(dict(items), indent=2, ensure_ascii=False))
            self.rows(body, [(k, self._pretty(k, v)) for k, v in items])
        self.allow_try(alg.upper() == "HS256")
        self.reset_save(True)
        self.app.set_status(f"Token decoded ({alg})")

    @staticmethod
    def _pretty(key, value):
        if key in ("exp", "iat", "nbf") and isinstance(value, (int, float)):
            try:
                return f"{value}   ({time.strftime('%Y-%m-%d %H:%M', time.localtime(value))})"
            except (OverflowError, OSError, ValueError):
                pass
        return value

    def on_try(self, words=None):
        result = jwt_tools.try_weak_secret(self.value, words)
        self.last_result["weak_secret_check"] = result
        self.show_attempt(result, "secret", "Secret test", "Secret")

    def on_save(self):
        if self.last_result and self.value:
            self.save("jwt", self.value[:30] + "...")


class ReportsPage(Page):
    title = "Reports"
    subtitle = "Saved checks, newest first"
    LIMIT = 30

    def __init__(self, parent, app):
        super().__init__(parent, app)
        Button(self.controls, "Export as HTML...", self.on_export).pack(side="right", padx=(px(8), 0))
        self.field = Field(self.controls)
        self.field.pack(side="left", fill="x", expand=True)
        label(self, "Type above to filter by target, type or date.", 9, T.MUTED).pack(anchor="w")
        self.results.pack(fill="both", expand=True, pady=(px(10), 0))
        self.field.input.bind("<KeyRelease>", lambda e: self.refresh())
        self.shown = []

    def refresh(self):
        self.results.clear()
        try:
            entries = reports.load_reports()
        except (OSError, ValueError) as error:
            self.shown = []
            self.message(f"Cannot read reports.json: {error}", T.BAD, "Error")
            return
        self.shown = analysis.filter_reports(entries, self.field.get())
        if not self.shown:
            self.empty_state("No matching reports." if entries else
                             "No reports yet. Run a check and choose Save report.")
            return
        for entry in self.shown[:self.LIMIT]:
            self._entry(entry)
        if len(self.shown) > self.LIMIT:
            label(self.results.inner, f"Showing {self.LIMIT} of {len(self.shown)}. "
                  "Filter to find older ones.", 9, T.MUTED).pack(anchor="w")

    def _entry(self, entry):
        box = tk.Frame(self.results.inner, bg=T.SURFACE, highlightthickness=1,
                       highlightbackground=T.LINE, highlightcolor=T.LINE)
        box.pack(fill="x", pady=(0, px(6)))
        head = tk.Frame(box, bg=T.SURFACE)
        head.pack(fill="x", padx=px(12), pady=px(6))
        label(head, str(entry.get("type", "")), 10, T.MUTED, width=6).pack(side="left")
        dump = json.dumps(entry, ensure_ascii=False, indent=2)
        detail = wrapping(label(box, dump, 9, T.MUTED, mono=True))

        def toggle():
            if detail.winfo_manager():
                detail.pack_forget()
                view.set_text("View")
            else:
                detail.pack(fill="x", padx=px(12), pady=(0, px(10)))
                view.set_text("Hide")

        def delete():
            if messagebox.askyesno("Delete report", "Delete this report permanently?"):
                try:
                    reports.delete_report(entry)
                except (OSError, ValueError) as error:
                    self.app.set_status(f"Delete failed: {error}", T.BAD)
                    return
                self.refresh()

        Button(head, "Delete", delete, small=True).pack(side="right")
        view = Button(head, "View", toggle, small=True)
        view.pack(side="right", padx=px(6))
        copy_button(head, dump).pack(side="right")
        label(head, str(entry.get("timestamp", "")).replace("T", "  "), 9, T.MUTED).pack(
            side="right", padx=px(10))
        target = str(entry.get("input", ""))
        label(head, target if len(target) <= 34 else target[:33] + "...", 10, mono=True,
              width=1).pack(side="left", fill="x", expand=True, padx=px(8))

    def on_export(self):
        if not self.shown:
            self.app.set_status("There are no reports to export", T.WARN)
            return
        path = filedialog.asksaveasfilename(title="Export reports", defaultextension=".html",
                                            initialfile="csi-report.html",
                                            filetypes=[("HTML", "*.html")])
        if not path:
            return
        try:
            export.to_html(self.shown, path)
        except OSError as error:
            self.app.set_status(f"Export failed: {error}", T.BAD)
            return
        self.app.set_status(f"Exported {len(self.shown)} report(s) to {os.path.basename(path)}")
