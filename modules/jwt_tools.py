"""
JWT Analyzer module for CSI (Cyber Security Inspector).

- Decodes the Header and Payload of a JWT (no signature verification needed
  for this, since those parts are just base64url-encoded JSON).
- Flags common security weaknesses:
    * alg = none
    * missing / far-future expiration
    * HS256 token signed with a weak/guessable secret (tested locally
      with a small wordlist via PyJWT's own verification).
"""

import base64
import json
import time

from .analysis import finding

try:
    import jwt as pyjwt
    PYJWT_AVAILABLE = True
except ImportError:
    PYJWT_AVAILABLE = False

# Small built-in list of common/weak JWT secrets to test against HS256 tokens.
WEAK_SECRETS = [
    "secret", "123456", "password", "your-256-bit-secret",
    "changeme", "jwtsecret", "supersecret", "cyberlab",
]


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt(token: str):
    """Decode header and payload without verifying the signature."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"ok": False, "error": "Not a JWT: it needs three parts separated by dots."}

    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as e:
        return {"ok": False, "error": f"Decoding failed: {e}"}

    return {"ok": True, "header": header, "payload": payload, "signature_part": parts[2]}


def check_weaknesses(header: dict, payload: dict):
    """Flag common JWT security issues from the decoded header/payload."""
    found = []
    if str(header.get("alg", "")).lower() == "none":
        found.append(finding("high", "alg is none: the token is not signed",
                             "Reject unsigned tokens and allow only the algorithms you expect."))
    exp = payload.get("exp")
    if exp is None:
        found.append(finding("medium", "No exp claim: the token never expires",
                             "Add a short expiry time."))
    else:
        days = (exp - int(time.time())) / 86400
        if days < 0:
            found.append(finding("info", "The token has already expired",
                                 "Check that the server rejects it."))
        elif days > 30:
            found.append(finding("medium", f"Very long lifetime (about {int(days)} days)",
                                 "A stolen token stays useful that long. Shorten it."))
    if not found:
        found.append(finding("ok", "No obvious issues",
                             "The signature itself was not verified."))
    return found


def try_weak_secret(token: str, secrets=None):
    """
    For HS256 tokens only: try to verify the signature against a small
    list of common/weak secrets, to demonstrate why weak secrets are risky.
    """
    if not PYJWT_AVAILABLE:
        return {"ok": False, "error": "PyJWT is not installed (pip install pyjwt)."}

    secrets = secrets if secrets else WEAK_SECRETS
    for secret in secrets:
        try:
            pyjwt.decode(token, secret, algorithms=["HS256"])
            return {"ok": True, "found": True, "secret": secret}
        except pyjwt.InvalidSignatureError:
            continue
        except Exception:
            # e.g. token isn't HS256, or other decode errors
            continue

    return {"ok": True, "found": False, "tried": len(secrets)}
