# CipherKeep vault format — v1

Five implementations (Python, Ruby, C++, Rust, PHP) read and write this same
file. Interoperability is the whole point, so every constant here is normative:
a change to any of them breaks the other implementations.

## File

One JSON document, UTF-8, no BOM.

```json
{
  "format": "cipherkeep",
  "version": 1,
  "kdf": {
    "algo": "pbkdf2-sha256",
    "iterations": 600000,
    "salt_b64": "<16 random bytes, base64>"
  },
  "cipher": {
    "algo": "aes-256-gcm",
    "nonce_b64": "<12 random bytes, base64>",
    "ciphertext_b64": "<ciphertext || 16-byte GCM tag, base64>"
  },
  "meta": {
    "created": "<ISO-8601 UTC>",
    "modified": "<ISO-8601 UTC>",
    "entries": 0,
    "generator": "<implementation name, informational only>"
  }
}
```

## Crypto

| Item | Value | Why |
|---|---|---|
| KDF | PBKDF2-HMAC-SHA256 | available in every stdlib used here |
| Iterations | **600000** | OWASP 2023 guidance for PBKDF2-SHA256 |
| Salt | 16 random bytes | new salt on every save |
| Key | 32 bytes | AES-256 |
| Cipher | AES-256-GCM | authenticated: tampering is detected, not silently decrypted |
| Nonce | 12 random bytes | **new nonce on every save** |
| Tag | 16 bytes, appended to ciphertext | the 16-byte trailer in `ciphertext_b64` |

**AAD**: the ASCII string `cipherkeep-v1` is passed as additional authenticated
data. It binds the blob to this format version, so a v1 ciphertext cannot be
relabelled as a future version.

## Plaintext (inside the ciphertext)

Canonical JSON, UTF-8, **keys sorted ascending**, separators `,` and `:`
with no spaces. Sorting matters: two implementations must be able to produce
byte-identical plaintext, otherwise a round-trip test cannot distinguish a real
data change from formatting drift.

```json
{
  "entries": [
    {
      "id": "<uuid4, lowercase, hyphenated>",
      "title": "Bank",
      "username": "me@example.com",
      "password": "…",
      "url": "https://…",
      "notes": "",
      "created": "<ISO-8601 UTC>",
      "modified": "<ISO-8601 UTC>"
    }
  ]
}
```

## Rules

1. **New salt and new nonce on every save.** Reusing a nonce with the same key
   is the one failure that breaks AES-GCM completely; generating both fresh
   each time makes that impossible by construction.
2. **Never write the master password or key to disk.** The key exists only in
   memory for the duration of an unlock.
3. **Refuse to load a file whose `kdf.iterations` is below the minimum above.**
   An attacker who can lower the iteration count would make offline guessing
   cheap; a vault claiming a weaker KDF is treated as hostile rather than opened.
4. **Fail closed on a bad tag.** GCM authentication failure means wrong password
   *or* tampering, and the two are indistinguishable by design. Report both
   possibilities; never return partial plaintext.

## Known limits (stated, not hidden)

- The vault protects **data at rest**. Once unlocked, the plaintext is in the
  process memory of whatever implementation opened it.
- A keylogger or malicious process on the same machine defeats this entirely.
- PBKDF2 does not harden a weak master password; it only slows guessing.
- No protection against an attacker who can take a memory dump while unlocked.
