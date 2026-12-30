"""
Reconnaissance module for CSI (Cyber Security Inspector).

Given a domain, this module gathers:
- The IP address (via DNS A record lookup).
- Common DNS records (A, MX, NS, TXT).
- WHOIS registration info.
- A quick check of a small list of common subdomains to see which resolve.

All functions return plain Python dicts/lists so the GUI layer can render
them however it wants, and so results are easy to dump to JSON.
"""

import socket

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import whois as whois_lib
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


# A small list used only for the local "which subdomains resolve" demo.
# This is NOT a security tool for scanning domains you don't own/control -
# keep it limited to lab/demo use.
COMMON_SUBDOMAINS = ["www", "mail", "ftp", "api", "dev", "test", "vpn", "admin"]


def get_ip_address(domain: str):
    """Resolve the domain's main IP address."""
    try:
        ip = socket.gethostbyname(domain)
        return {"ok": True, "ip": ip}
    except socket.gaierror as e:
        return {"ok": False, "error": str(e)}


def get_dns_records(domain: str):
    """Fetch A, MX, NS and TXT records for the domain."""
    if not DNS_AVAILABLE:
        return {"ok": False, "error": "dnspython is not installed (pip install dnspython)."}

    records = {}
    for rtype in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(a).strip() for a in answers]
        except Exception as e:
            records[rtype] = ["(none)" if e.__class__.__name__ == "NoAnswer" else f"(Error: {e.__class__.__name__})"]
    return {"ok": True, "records": records}


def get_dmarc(domain: str):
    """DMARC record of the domain. ok=False means the lookup itself failed."""
    if not DNS_AVAILABLE:
        return {"ok": False, "error": "dnspython is not installed."}
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"ok": True, "record": None}
    except Exception as e:
        return {"ok": False, "error": e.__class__.__name__}
    for answer in answers:
        text = b"".join(answer.strings).decode("utf-8", "replace")
        if text.lower().startswith("v=dmarc1"):
            return {"ok": True, "record": text}
    return {"ok": True, "record": None}


def get_whois_info(domain: str):
    """Fetch WHOIS registration info for the domain."""
    if not WHOIS_AVAILABLE:
        return {"ok": False, "error": "python-whois is not installed (pip install python-whois)."}

    try:
        w = whois_lib.whois(domain)
        info = {
            "domain_name": _to_str(w.domain_name),
            "registrar": _to_str(w.registrar),
            "creation_date": _to_str(w.creation_date),
            "expiration_date": _to_str(w.expiration_date),
            "name_servers": _to_str(w.name_servers),
            "country": _to_str(getattr(w, "country", None)),
        }
        return {"ok": True, "info": info}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def check_common_subdomains(domain: str):
    """Try to resolve a short list of common subdomains for the domain."""
    found = []
    for sub in COMMON_SUBDOMAINS:
        full = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(full)
            found.append({"subdomain": full, "ip": ip})
        except socket.gaierror:
            continue
    return found


def run_full_recon(domain: str):
    """Run all recon checks and bundle them into one result dict."""
    return {
        "domain": domain,
        "ip": get_ip_address(domain),
        "dns": get_dns_records(domain),
        "whois": get_whois_info(domain),
        "subdomains": check_common_subdomains(domain),
    }


def _to_str(value):
    """WHOIS fields can be lists, datetimes, or None - normalize to text."""
    if value is None:
        return "N/A"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)
