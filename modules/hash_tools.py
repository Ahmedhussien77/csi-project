"""
Hash Analyzer module for CSI (Cyber Security Inspector).

- Guesses a hash's likely algorithm from its length/format.
- Suggests the matching Hashcat / John the Ripper command.
- Runs a small LOCAL dictionary attack (hashing candidate words ourselves
  and comparing) so no external cracking tool is required to demo the idea.

This is for educational/lab use on hashes you created yourself.
"""

import hashlib
import re

# length (hex chars) -> list of (name, hashcat_mode)
HASH_SIGNATURES = {
    32: [("MD5", "0"), ("NTLM", "1000")],
    40: [("SHA1", "100")],
    56: [("SHA224", "1300")],
    64: [("SHA256", "1400")],
    96: [("SHA384", "10800")],
    128: [("SHA512", "1700")],
}

# A small built-in wordlist for the local dictionary-attack demo.
DEFAULT_WORDLIST = [
    "password", "123456", "admin", "letmein", "qwerty", "welcome",
    "cyberlab", "CyberLab", "CyberLab123", "cyberlab2026",
    "iloveyou", "monkey", "dragon", "football", "shadow",
]


def identify_hash(hash_value: str):
    """Guess the hash algorithm(s) based on length and character set."""
    value = hash_value.strip()

    if not re.fullmatch(r"[A-Fa-f0-9]+", value):
        # Not pure hex - could be bcrypt/argon2/etc.
        if value.startswith("$2a$") or value.startswith("$2b$") or value.startswith("$2y$"):
            return {"ok": True, "candidates": [("bcrypt", "3200")], "length": len(value)}
        if value.startswith("$argon2"):
            return {"ok": True, "candidates": [("Argon2", "N/A")], "length": len(value)}
        return {"ok": False, "error": "Not plain hex and not a known format (bcrypt/Argon2)."}

    candidates = HASH_SIGNATURES.get(len(value))
    if not candidates:
        return {"ok": False, "error": f"Unknown length ({len(value)} hex characters)."}

    return {"ok": True, "candidates": candidates, "length": len(value)}


def suggest_crack_commands(hash_value: str, hashcat_mode: str, algo_name: str):
    """Build example Hashcat / John commands for the identified hash type."""
    hashcat_cmd = f"hashcat -m {hashcat_mode} -a 0 hash.txt wordlist.txt" if hashcat_mode != "N/A" else "N/A (use a tool made for this type)"
    john_cmd = f"john --format={algo_name.lower()} hash.txt" if algo_name.lower() not in ("argon2",) else "N/A"
    return {"hashcat": hashcat_cmd, "john": john_cmd}


def local_dictionary_attack(hash_value: str, algo_name: str, wordlist=None):
    """
    Try to crack a hash LOCALLY by hashing each candidate word with the
    same algorithm and comparing to the target hash. Only works for
    plain hashlib-supported algorithms (md5, sha1, sha224, sha256,
    sha384, sha512) - not bcrypt/argon2, which are intentionally slow
    and salted.
    """
    algo_key = algo_name.lower()
    if not hasattr(hashlib, algo_key):
        return {"ok": False, "error": f"The local dictionary test does not support {algo_name}."}

    target = hash_value.strip().lower()
    words = wordlist if wordlist else DEFAULT_WORDLIST

    for word in words:
        candidate_hash = getattr(hashlib, algo_key)(word.encode()).hexdigest()
        if candidate_hash == target:
            return {"ok": True, "found": True, "password": word}

    return {"ok": True, "found": False, "password": None, "tried": len(words)}
