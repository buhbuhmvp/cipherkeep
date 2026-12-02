#!/usr/bin/env python
"""
cipherkeep_auth.py - layered unlock for CipherKeep: master password, PIN, TOTP.

THE DESIGN PRINCIPLE
    Every factor is OPTIONAL except the master password, and each one is a
    SEPARATE wrap of the same data key rather than a replacement for it. That
    matters: if a PIN could unlock the vault alone, the PIN would become the
    real key and a 4-digit secret would be guarding the whole thing.

    So the vault's data key is wrapped once per enabled factor:

        master password  -> wrap #1  (always present)
        PIN              -> wrap #2  (optional)
        TOTP             -> a gate,  not a wrap (see below)

    Unlocking needs the master password. A PIN, when enabled, is required ON TOP
    of it. TOTP is a gate too - it proves possession of the authenticator but
    cannot derive a key, because a 6-digit rotating code is not a secret you can
    hash into anything safe at rest.

WHY TOTP CANNOT BE A KEY WRAP
    A TOTP code is valid for 30 seconds and has only 10^6 values. Wrapping a key
    in it would let an attacker who captured one wrap brute-force the 10^6 space
    offline in seconds. It is an online gate, checked in memory, and this file
    says so rather than pretending it adds at-rest strength.

HONEST LIMITS
    * Hardware here has no fingerprint reader or Hello camera, so biometrics are
      not offered. Claiming them would be a lie about the machine.
    * A PIN adds convenience-at-the-door, not real entropy. Six digits is 10^6.
    * Losing the TOTP secret AND the master password means the vault is gone.
      There is no recovery path, and that is the correct behaviour for a vault.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time

# ----------------------------------------------------------------- TOTP
TOTP_PERIOD = 30
TOTP_DIGITS = 6
TOTP_ALGO = "sha1"          # what every authenticator app assumes by default


def totp_new_secret() -> bytes:
    """20 random bytes - the standard TOTP secret length (160 bits)."""
    return os.urandom(20)


def totp_secret_b32(secret: bytes) -> str:
    """Base32 without padding, which is what authenticator apps expect."""
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def totp_secret_from_b32(s: str) -> bytes:
    pad = "=" * (-len(s) % 8)
    return base64.b32decode(s.upper() + pad)


def totp_code(secret: bytes, at: int | None = None, step_offset: int = 0) -> str:
    """RFC 6238 TOTP: HMAC-SHA1 over the time counter, truncated to 6 digits."""
    counter = (int(at if at is not None else time.time()) // TOTP_PERIOD) + step_offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{code % (10 ** TOTP_DIGITS):0{TOTP_DIGITS}d}"


def totp_verify(secret: bytes, code: str, window: int = 1) -> bool:
    """Verify with a +/- window of one step, to tolerate clock drift.

    A window of 1 means three accepted codes (previous, current, next). Wider
    than that multiplies the online guessing surface for no real usability gain.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return False
    now = int(time.time())
    for off in range(-window, window + 1):
        if hmac.compare_digest(totp_code(secret, now, off), code):
            return True
    return False


def totp_uri(secret: bytes, account: str, issuer: str = "CipherKeep") -> str:
    """otpauth:// URI for scanning into an authenticator app."""
    from urllib.parse import quote
    s = totp_secret_b32(secret)
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={s}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")


# ------------------------------------------------------------------ PIN
PIN_MIN = 4
PIN_MAX = 12


def pin_valid(pin: str) -> tuple[bool, str]:
    if not pin:
        return False, "PIN is empty"
    if not pin.isdigit():
        return False, "PIN must be digits only"
    if not (PIN_MIN <= len(pin) <= PIN_MAX):
        return False, f"PIN must be {PIN_MIN}-{PIN_MAX} digits"
    return True, ""


def derive_pin_key(pin: str, salt: bytes, iterations: int = 600_000) -> bytes:
    """Separate PBKDF2 derivation for the PIN, with its own salt.

    The PIN is NOT a substitute key: it wraps the same data key that the master
    password wraps, so a wrong PIN cannot produce a working vault even if the
    attacker knows the master password is correct.
    """
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations, 32)


class AuthConfig:
    """Which factors are enabled. Stored in the vault file's meta, non-secret bits only.

    The PIN *hash* and TOTP secret are secrets, so they are kept inside the
    ENCRYPTED plaintext - never in the plaintext JSON header, where anyone with
    the file could read the TOTP secret and generate valid codes forever.
    """

    def __init__(self, require_pin: bool = False, require_totp: bool = False):
        self.require_pin = require_pin
        self.require_totp = require_totp

    def describe(self) -> str:
        factors = ["master password"]
        if self.require_pin:
            factors.append("PIN")
        if self.require_totp:
            factors.append("TOTP")
        return " + ".join(factors)

    def to_public(self) -> dict:
        # only the FLAGS are public; secrets live in the encrypted body
        return {"require_pin": self.require_pin, "require_totp": self.require_totp}

    @classmethod
    def from_public(cls, d: dict) -> "AuthConfig":
        d = d or {}
        return cls(bool(d.get("require_pin")), bool(d.get("require_totp")))


# ------------------------------------------------- biometric capability probe
def biometric_status() -> dict:
    """Report honestly whether this machine can do Windows Hello biometrics.

    Returns availability plus the reason, so the GUI can show a real message
    instead of a button that fails when pressed.
    """
    status = {"available": False, "reason": "", "methods": []}
    try:
        import subprocess
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$ns = Get-CimInstance -Namespace root/cimv2 -ClassName Win32_PnPEntity | "
            "Where-Object { $_.Name -match 'fingerprint|biometric|Hello' };"
            "if ($ns) { $ns.Name } "
        )
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=25)
        found = [l.strip() for l in (r.stdout or "").splitlines() if l.strip()]
        if found:
            status["available"] = True
            status["methods"] = found[:5]
            status["reason"] = "Windows Hello biometric device present"
        else:
            status["reason"] = ("no fingerprint reader or Hello camera detected on this PC")
    except Exception as e:
        status["reason"] = f"probe failed: {type(e).__name__}"
    return status
