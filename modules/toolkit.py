"""Website, port, file and password checks (standard library only)."""
import hashlib, ipaddress, math, secrets, socket, ssl, string, time
import urllib.error, urllib.request

from .analysis import clean_domain, finding

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
         143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
         5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP alt"}
HEADERS = {"strict-transport-security": "medium", "content-security-policy": "medium",
           "x-content-type-options": "info", "x-frame-options": "info", "referrer-policy": "info"}


def target(text):
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return clean_domain(text)


def website(host):
    found, rows = [], []
    name = f"[{host}]" if ":" in host else host
    try:
        with socket.create_connection((host, 443), timeout=6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                end = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                days = int((end - time.time()) // 86400)
                rows += [("TLS version", tls.version()), ("Certificate days left", days)]
        if days < 30:
            found.append(finding("medium", f"Certificate expires in {days} days", "Renew it soon."))
    except ssl.SSLCertVerificationError as e:
        found.append(finding("high", "Certificate is not trusted", e.verify_message))
    except OSError as e:
        rows.append(("TLS", f"Could not connect: {e}"))
    try:
        try:
            response = urllib.request.urlopen(f"https://{name}", timeout=8)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            rows += [("HTTP status", response.code), ("Final address", response.geturl()),
                     ("Server", headers.get("server", "not disclosed"))]
        for header, level in HEADERS.items():
            if header not in headers:
                found.append(finding(level, f"Missing header: {header}",
                                     "Add it in the web server settings if it fits the site."))
    except (OSError, ValueError) as e:
        rows.append(("HTTPS", f"Request failed, headers not checked: {e}"))
    return rows, found


def ports(host):
    socket.getaddrinfo(host, None)  # fail clearly when the name does not exist
    rows, found = [], []
    for port, service in PORTS.items():
        try:
            socket.create_connection((host, port), timeout=0.8).close()
        except OSError:
            continue
        rows.append((f"{port}/tcp", service))
        if port in (21, 23, 445, 3306, 3389, 5432, 6379):
            found.append(finding("medium", f"{service} is reachable on port {port}",
                                 "Restrict it with a firewall unless it must be open."))
    return rows or [("Result", "None of the common ports answered")], found


def file_hashes(path):
    hashes = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            for h in hashes.values():
                h.update(chunk)
    return {n: h.hexdigest() for n, h in hashes.items()}


def password_report(password):
    """A rough estimate from length and character types; common words score zero."""
    pools = (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation)
    size = sum(len(p) for p in pools if any(c in p for c in password))
    if any(c not in "".join(pools) for c in password):
        size += 32
    bits = int(len(password) * math.log2(size)) if size else 0
    common = password.lower() in ("password", "123456", "qwerty", "admin", "password123", "letmein")
    if common or len(set(password)) < 4:
        return 0, "Very weak: common or repetitive"
    word = "Weak" if bits < 50 else "Fair" if bits < 75 else "Strong"
    return bits, f"{word}: at most about {bits} bits"


def new_password(length=18):
    chars = string.ascii_letters + string.digits + "!@#$%&*-_?"
    return "".join(secrets.choice(chars) for _ in range(length))
