#!/usr/bin/env python
"""Selftest for the CipherKeep reference implementation.

Proves the properties that matter rather than just "it ran":
  * round-trip: save then load returns identical entries
  * fresh salt AND fresh nonce on every save (the GCM nonce-reuse trap)
  * wrong password is refused
  * TAMPERING is detected, not silently decrypted
  * a weakened iteration count is refused
  * canonical plaintext is byte-stable, so other implementations can match it
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cipherkeep as ck

PW = "correct horse battery staple"
ok = True


def check(label, cond, extra=""):
    global ok
    ok = ok and cond
    print(f"  {'PASS' if cond else 'FAIL'}  {label}{('  ' + extra) if extra else ''}")


tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "t.ck")

# ---- round trip
v = ck.Vault()
v.add("Bank", "me@example.com", "s3cret!", "https://bank.example")
v.add("Router", "admin", "hunter2")
v.save(path, PW)
check("save wrote a file", os.path.isfile(path),
      f"{os.path.getsize(path)} bytes")

doc = json.load(open(path, encoding="utf-8"))
check("format tag", doc["format"] == "cipherkeep")
check("version", doc["version"] == 1)
check("kdf algo", doc["kdf"]["algo"] == "pbkdf2-sha256")
check("iterations", doc["kdf"]["iterations"] == ck.ITERATIONS,
      str(doc["kdf"]["iterations"]))
check("cipher algo", doc["cipher"]["algo"] == "aes-256-gcm")
check("salt is 16 bytes", len(ck.b64d(doc["kdf"]["salt_b64"])) == 16)
check("nonce is 12 bytes", len(ck.b64d(doc["cipher"]["nonce_b64"])) == 12)

v2 = ck.Vault.load(path, PW)
check("entries survive round trip", len(v2.entries) == 2)
check("field values intact",
      v2.entries[0]["password"] == "s3cret!"
      and v2.entries[1]["username"] == "admin")

# ---- fresh salt and nonce on every save
salt1 = doc["kdf"]["salt_b64"]
nonce1 = doc["cipher"]["nonce_b64"]
ct1 = doc["cipher"]["ciphertext_b64"]
v2.save(path, PW)
doc2 = json.load(open(path, encoding="utf-8"))
check("salt changes on re-save", doc2["kdf"]["salt_b64"] != salt1)
check("NONCE changes on re-save", doc2["cipher"]["nonce_b64"] != nonce1,
      "critical: reuse would break GCM")
check("ciphertext changes", doc2["cipher"]["ciphertext_b64"] != ct1)

# ---- wrong password
try:
    ck.Vault.load(path, "wrong password")
    check("wrong password refused", False)
except ValueError as e:
    check("wrong password refused", "wrong master password" in str(e))

# ---- tampering
blob = bytearray(ck.b64d(doc2["cipher"]["ciphertext_b64"]))
blob[0] ^= 0x01                     # flip one bit
bad = dict(doc2)
bad["cipher"] = dict(doc2["cipher"])
bad["cipher"]["ciphertext_b64"] = ck.b64e(bytes(blob))
badpath = os.path.join(tmp, "bad.ck")
json.dump(bad, open(badpath, "w", encoding="utf-8"))
try:
    ck.Vault.load(badpath, PW)
    check("tampered ciphertext detected", False)
except ValueError as e:
    check("tampered ciphertext detected", "modified" in str(e))

# ---- weakened kdf
weak = dict(doc2)
weak["kdf"] = dict(doc2["kdf"])
weak["kdf"]["iterations"] = 1000
weakpath = os.path.join(tmp, "weak.ck")
json.dump(weak, open(weakpath, "w", encoding="utf-8"))
try:
    ck.Vault.load(weakpath, PW)
    check("weak iteration count refused", False)
except ValueError as e:
    check("weak iteration count refused", "below the" in str(e))

# ---- canonical form is stable
a = ck.canonical({"b": 2, "a": 1})
check("canonical sorts keys and omits spaces", a == b'{"a":1,"b":2}', a.decode())

print()
print(f"  {'ALL PASS' if ok else 'FAILURES ABOVE'}")
sys.exit(0 if ok else 1)
