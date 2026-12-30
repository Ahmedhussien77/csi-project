"""Plain-language findings, scan comparison and input detection (no GUI, no network)."""

import json
import re

DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,}|xn--[a-z0-9-]+)")


def finding(level, title, advice):
    return {"level": level, "title": title, "advice": advice}


def clean_domain(text):
    """'https://Example.com:443/a' -> 'example.com'; '' when it is not a domain."""
    host = re.sub(r"^[a-z]+://", "", text.strip().lower())
    host = re.split(r"[/?#:]", host)[0].rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return host if DOMAIN.fullmatch(host) else ""


def detect(text):
    """Return (kind, value) where kind is 'jwt', 'hash', 'domain' or None."""
    value = text.strip()
    if re.fullmatch(r"eyJ[\w-]+\.[\w-]+\.[\w-]*", value):
        return "jwt", value
    if re.fullmatch(r"\$(2[aby]|argon2(id|i|d))\$\S+", value):
        return "hash", value
    if re.fullmatch(r"[A-Fa-f0-9]+", value) and len(value) in (32, 40, 56, 64, 96, 128):
        return "hash", value
    if not re.search(r"\s", value) and "@" not in value:
        domain = clean_domain(value)
        if domain:
            return "domain", domain
    return None, value


def _records(result, kind):
    """Real DNS values only (placeholders start with '(')."""
    values = result.get("dns", {}).get("records", {}).get(kind, [])
    return {v for v in values if not v.startswith("(")}


def recon_findings(result):
    found = []
    dns = result.get("dns", {})
    txt = dns.get("records", {}).get("TXT", [])
    # only judge SPF when the TXT lookup actually answered
    if dns.get("ok") and not any("Error" in v for v in txt):
        spf = [v for v in _records(result, "TXT") if v.strip('"').lower().startswith("v=spf1")]
        if not spf:
            found.append(finding("medium", "No SPF record",
                                 "Publish a TXT record listing who may send mail for this domain."))
        elif any("+all" in v for v in spf):
            found.append(finding("high", "SPF allows any sender (+all)",
                                 "Replace +all with -all or ~all."))
    dmarc = result.get("dmarc", {})
    if dmarc.get("ok"):
        record = dmarc.get("record")
        if not record:
            found.append(finding("medium", "No DMARC record found on this name",
                                 "Add a TXT record at _dmarc to control spoofed mail."))
        elif re.search(r"(^|;)\s*p\s*=\s*none", record, re.I):
            found.append(finding("info", "DMARC only monitors (p=none)",
                                 "Move to quarantine or reject once reports look clean."))
    risky = [s["subdomain"] for s in result.get("subdomains", [])
             if s["subdomain"].split(".")[0] in ("dev", "test", "admin", "vpn", "ftp")]
    if risky:
        found.append(finding("info", "Sensitive-looking names resolve: " + ", ".join(risky),
                             "Check that these are meant to be public."))
    if not found:
        found.append(finding("ok", "No issues in the basic checks",
                             "This is a small set of checks, not a full assessment."))
    return found


def compare_recon(old, new):
    """List of (what, change) between two scans; skips anything that failed to load."""
    changes = []
    if old.get("ip", {}).get("ok") and new.get("ip", {}).get("ok"):
        if old["ip"]["ip"] != new["ip"]["ip"]:
            changes.append(("IP", f"{old['ip']['ip']} -> {new['ip']['ip']}"))
    for kind in ("A", "MX", "NS", "TXT"):
        # any "(...)" placeholder other than "(none)" means that lookup is unreliable
        answered = all(v == "(none)" or not v.startswith("(")
                       for r in (old, new)
                       for v in r.get("dns", {}).get("records", {}).get(kind, []))
        if not (answered and old.get("dns", {}).get("ok") and new.get("dns", {}).get("ok")):
            continue
        before, after = _records(old, kind), _records(new, kind)
        changes += [(f"{kind} added", v) for v in sorted(after - before)]
        changes += [(f"{kind} removed", v) for v in sorted(before - after)]
    before = {s["subdomain"] for s in old.get("subdomains", [])}
    after = {s["subdomain"] for s in new.get("subdomains", [])}
    changes += [("Subdomain appeared", v) for v in sorted(after - before)]
    changes += [("Subdomain gone", v) for v in sorted(before - after)]
    return changes


def hash_findings(name):
    if name in ("bcrypt", "Argon2"):
        return [finding("ok", f"{name} is built for password storage",
                        "Strength still depends on the password and the cost settings.")]
    return [finding("high" if name in ("MD5", "SHA1") else "medium",
                    f"{name} is too fast for storing passwords",
                    "Use Argon2id or bcrypt with a unique salt.")]


def read_wordlist(path, limit=200_000):
    """One word per line, capped so the window does not hang for long."""
    words = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            word = line.rstrip("\r\n")
            if word:
                words.append(word)
            if len(words) >= limit:
                break
    if not words:
        raise ValueError("the file has no words")
    return words


def filter_reports(entries, query):
    query = query.strip().lower()
    if not query:
        return entries
    return [e for e in entries if query in json.dumps(
        [e.get("type"), e.get("input"), e.get("timestamp")], ensure_ascii=False).lower()]
