"""
CSI - Cyber Security Inspector
================================
A desktop app (Tkinter) with:
  1. Domain recon   - WHOIS, DNS, IP, subdomains, SPF/DMARC.
  2. Hash Analyzer   - identify a hash's algorithm, suggest crack commands,
                        try a local dictionary attack.
  3. JWT Analyzer    - decode a JWT's header/payload, flag weaknesses,
                        try a weak-secret check.
  4. Reports         - browse everything saved in reports.json.

Run with:   python main.py
"""

from gui.app import run

if __name__ == "__main__":
    run()
