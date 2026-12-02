#!/usr/bin/env python
"""
cipherkeep.py - reference implementation of the CipherKeep vault (format v1).

This is the REFERENCE: FORMAT.md was written from this code, and the Ruby, C++,
Rust and PHP implementations must produce byte-identical results for the same
inputs. Anywhere they differ, this file is right and they are wrong.

WHY THE FORMAT IS AES-256-GCM
    A password vault that can be silently modified is worse than none: an
    attacker with write access to the file could flip bytes and the app would
    happily show the altered entry. GCM authenticates the ciphertext, so
    tampering fails loudly instead of decrypting into garbage.

THE ONE MISTAKE THAT BREAKS GCM
    Reusing a nonce with the same key. It does not merely weaken the cipher, it
    leaks the XOR of the two plaintexts and destroys authentication. So this
    implementation generates a FRESH salt AND a FRESH nonce on every single
    save, never reusing them across saves of the same vault.

HONEST LIMITS
    This protects data at rest. While unlocked, plaintext and the derived key sit
    in process memory, and any process that can read that memory - or a keylogger
    - defeats the vault completely. The master password is the only secret; a
    weak one is not rescued by 600,000 iterations, only slowed down.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

FORMAT = "cipherkeep"
VERSION = 1
ITERATIONS = 600_000          # OWASP guidance for PBKDF2-HMAC-SHA256
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
AAD = b"cipherkeep-v1"
MIN_ITERATIONS = 600_000      # a vault claiming less is treated as hostile


# ------------------------------------------------------------------ helpers
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                     salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def canonical(obj: dict) -> bytes:
    """Sorted keys, no spaces - the only plaintext form any implementation may write.

    Without a single canonical form, a round-trip test cannot tell a real data
    change from a formatting difference, and two implementations would produce
    different ciphertext for the same vault.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


# -------------------------------------------------------------------- vault
class Vault:
    def __init__(self) -> None:
        self.entries: list[dict] = []
        self.created = now_utc()

    # ---- entry operations
    def add(self, title: str, username: str = "", password: str = "",
            url: str = "", notes: str = "") -> dict:
        ts = now_utc()
        e = {"id": str(uuid.uuid4()), "title": title, "username": username,
             "password": password, "url": url, "notes": notes,
             "created": ts, "modified": ts}
        self.entries.append(e)
        return e

    def find(self, entry_id: str) -> dict | None:
        return next((e for e in self.entries if e["id"] == entry_id), None)

    def update(self, entry_id: str, **fields) -> bool:
        e = self.find(entry_id)
        if not e:
            return False
        for k in ("title", "username", "password", "url", "notes"):
            if k in fields:
                e[k] = fields[k]
        e["modified"] = now_utc()
        return True

    def delete(self, entry_id: str) -> bool:
        before = len(self.entries)
        self.entries = [e for e in self.entries if e["id"] != entry_id]
        return len(self.entries) != before

    def search(self, q: str) -> list[dict]:
        q = q.strip().lower()
        if not q:
            return list(self.entries)
        return [e for e in self.entries
                if q in e["title"].lower() or q in e["username"].lower()
                or q in e["url"].lower() or q in e["notes"].lower()]

    # ---- persistence
    def save(self, path: str, password: str, generator: str = "python") -> None:
        """Encrypt and write. Fresh salt and nonce every time - see module docstring."""
        if not password:
            raise ValueError("master password must not be empty")

        salt = os.urandom(SALT_LEN)
        nonce = os.urandom(NONCE_LEN)
        key = derive_key(password, salt, ITERATIONS)

        plaintext = canonical({"entries": self.entries})
        blob = AESGCM(key).encrypt(nonce, plaintext, AAD)   # ciphertext || tag

        doc = {
            "format": FORMAT,
            "version": VERSION,
            "kdf": {"algo": "pbkdf2-sha256", "iterations": ITERATIONS,
                    "salt_b64": b64e(salt)},
            "cipher": {"algo": "aes-256-gcm", "nonce_b64": b64e(nonce),
                       "ciphertext_b64": b64e(blob)},
            "meta": {"created": self.created, "modified": now_utc(),
                     "entries": len(self.entries), "generator": generator},
        }
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        # atomic replace: a half-written vault is an unrecoverable vault
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str, password: str) -> "Vault":
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)

        if doc.get("format") != FORMAT:
            raise ValueError("not a CipherKeep vault")
        if int(doc.get("version", 0)) != VERSION:
            raise ValueError(f"unsupported vault version {doc.get('version')}")

        kdf = doc["kdf"]
        if kdf.get("algo") != "pbkdf2-sha256":
            raise ValueError(f"unsupported kdf {kdf.get('algo')}")
        iters = int(kdf.get("iterations", 0))
        # FAIL CLOSED: a vault claiming fewer iterations than the format minimum
        # has been tampered with to make offline guessing cheap.
        if iters < MIN_ITERATIONS:
            raise ValueError(
                f"refusing to open: {iters} iterations is below the "
                f"{MIN_ITERATIONS} minimum for format v{VERSION}")

        cif = doc["cipher"]
        if cif.get("algo") != "aes-256-gcm":
            raise ValueError(f"unsupported cipher {cif.get('algo')}")

        key = derive_key(password, b64d(kdf["salt_b64"]), iters)
        nonce = b64d(cif["nonce_b64"])
        blob = b64d(cif["ciphertext_b64"])
        if len(blob) < TAG_LEN:
            raise ValueError("ciphertext too short to contain a GCM tag")

        try:
            plaintext = AESGCM(key).decrypt(nonce, blob, AAD)
        except Exception:
            # GCM cannot distinguish a wrong password from tampering, by design.
            raise ValueError("wrong master password, or the vault was modified")

        data = json.loads(plaintext.decode("utf-8"))
        v = cls()
        v.entries = data.get("entries", [])
        v.created = doc.get("meta", {}).get("created", v.created)
        return v


# --------------------------------------------------------------------- CLI
def main(argv: list[str]) -> int:
    import getpass

    if len(argv) < 2:
        print("usage: cipherkeep.py <vault.ck> [--add TITLE] [--list] [--search Q]")
        return 2

    path = argv[1]
    pw = getpass.getpass("Master password: ")

    if os.path.isfile(path):
        try:
            v = Vault.load(path, pw)
        except ValueError as e:
            print(f"  cannot open: {e}")
            return 1
    else:
        v = Vault()
        print("  new vault")

    if "--add" in argv:
        title = argv[argv.index("--add") + 1]
        user = input("  username: ")
        pwd = getpass.getpass("  password: ")
        v.add(title, user, pwd)
        v.save(path, pw)
        print(f"  added {title}")
    else:
        for e in v.entries:
            print(f"  {e['title']:30s} {e['username']}")
        print(f"  {len(v.entries)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
