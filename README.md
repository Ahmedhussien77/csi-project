# CSI - Cyber Security Inspector

A desktop app (Python + Tkinter) for small security checks in a lab.

## Pages
- **Domain recon**: IP, DNS records, WHOIS, common subdomains, SPF and DMARC.
- **Hashes**: identify the type, get Hashcat / John commands, test against a wordlist.
- **JWT**: decode, check claims, test for a weak HS256 secret.
- **Website check**: TLS certificate, security headers, common open ports.
- **File integrity**: MD5/SHA-1/SHA-256 and comparison with a published hash.
- **Passwords**: strength estimate and secure generator (never saved).
- **Reports**: filter, view, copy, delete, export as HTML.

## Features
- Light and dark themes, remembered between runs (`Ctrl+T`).
- Smart paste (`Ctrl+K`): detects a domain, hash or JWT on the clipboard.
- Plain-language findings with a suggested fix.
- "What changed" against your last saved scan of the same domain.
- Your own wordlist (first 200,000 lines).

`Ctrl+1..7` switches pages and `Enter` runs a check.

## Run
```bash
pip install -r requirements.txt
python main.py
```

Only test domains, hashes and tokens that you own or have permission to test.
