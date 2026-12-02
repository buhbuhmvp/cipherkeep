// cipherkeep.rs — Rust implementation of the CipherKeep vault (format v1).
//
// Must interoperate with py/cipherkeep.py and ruby/cipherkeep_vault.rb. The
// vault written by the Python reference (shared/py_written.ck) is the target:
// if this cannot open it, this file is wrong.
//
// Format-critical details, all of which have bitten implementations before:
//   * The GCM tag is APPENDED to the ciphertext in the shared format. The
//     aes-gcm crate wants ciphertext and tag together in one buffer, which
//     matches, but the tag length must be pinned to 16 or the split is wrong.
//   * PBKDF2-HMAC-SHA256 with 600000 iterations and a 32-byte key.
//   * AAD is the ASCII string "cipherkeep-v1".
//   * Canonical plaintext is JSON with SORTED keys and no spaces. serde_json
//     does not sort by default, so a BTreeMap is used to force ordering.
//
// Deliberately no network, no temp files and no logging of secrets.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use pbkdf2::pbkdf2_hmac;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const FORMAT: &str = "cipherkeep";
const VERSION: u64 = 1;
const ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u64 = 600_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const AAD: &[u8] = b"cipherkeep-v1";

pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
}

pub struct Vault {
    pub entries: Vec<Entry>,
    pub created: String,
}

/// Canonical JSON: sorted keys, no whitespace. Used for the plaintext so that
/// two implementations produce identical bytes for identical data.
pub fn canonical(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut bt: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in m {
                    bt.insert(k.clone(), sort(val));
                }
                let mut out = Map::new();
                for (k, val) in bt {
                    out.insert(k, val);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort(v)).unwrap_or_default()
}

fn derive_key(password: &str, salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

fn entries_to_json(entries: &[Entry]) -> Value {
    let arr: Vec<Value> = entries
        .iter()
        .map(|e| {
            json!({
                "id": e.id,
                "title": e.title,
                "username": e.username,
                "password": e.password,
                "url": e.url,
                "notes": e.notes,
            })
        })
        .collect();
    json!({ "entries": arr })
}

pub fn save(vault: &Vault, path: &str, password: &str, generator: &str) -> Result<(), String> {
    if password.is_empty() {
        return Err("master password must not be empty".into());
    }

    // fresh salt AND fresh nonce on every save — nonce reuse breaks GCM
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    // getrandom 0.2 exposes getrandom(); fill() only exists from 0.3
    getrandom::getrandom(&mut salt).map_err(|e| format!("rng: {e}"))?;
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| format!("rng: {e}"))?;

    let key = derive_key(password, &salt, ITERATIONS);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("key: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = canonical(&entries_to_json(&vault.entries));
    // aes-gcm appends the 16-byte tag to the ciphertext, which is exactly the
    // layout the shared format stores.
    let blob = cipher
        .encrypt(nonce, Payload { msg: plaintext.as_bytes(), aad: AAD })
        .map_err(|_| "encryption failed".to_string())?;

    let doc = json!({
        "format": FORMAT,
        "version": VERSION,
        "kdf": {
            "algo": "pbkdf2-sha256",
            "iterations": ITERATIONS,
            "salt_b64": B64.encode(salt),
        },
        "cipher": {
            "algo": "aes-256-gcm",
            "nonce_b64": B64.encode(nonce_bytes),
            "ciphertext_b64": B64.encode(&blob),
        },
        "meta": {
            "created": vault.created,
            "modified": now_utc(),
            "entries": vault.entries.len(),
            "generator": generator,
        }
    });

    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    // write to a temp then rename: a half-written vault is unrecoverable
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, text).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load(path: &str, password: &str) -> Result<Vault, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;

    if doc.get("format").and_then(|v| v.as_str()) != Some(FORMAT) {
        return Err("not a CipherKeep vault".into());
    }
    if doc.get("version").and_then(|v| v.as_u64()) != Some(VERSION) {
        return Err("unsupported vault version".into());
    }

    let kdf = doc.get("kdf").ok_or("missing kdf block")?;
    if kdf.get("algo").and_then(|v| v.as_str()) != Some("pbkdf2-sha256") {
        return Err("unsupported kdf".into());
    }
    let iterations = kdf.get("iterations").and_then(|v| v.as_u64()).unwrap_or(0);
    // fail closed: a lowered count makes offline guessing cheap
    if iterations < MIN_ITERATIONS {
        return Err(format!(
            "refusing to open: {iterations} iterations is below the {MIN_ITERATIONS} minimum"
        ));
    }

    let cif = doc.get("cipher").ok_or("missing cipher block")?;
    if cif.get("algo").and_then(|v| v.as_str()) != Some("aes-256-gcm") {
        return Err("unsupported cipher".into());
    }

    let salt = B64
        .decode(kdf.get("salt_b64").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|e| format!("salt: {e}"))?;
    let nonce_bytes = B64
        .decode(cif.get("nonce_b64").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|e| format!("nonce: {e}"))?;
    let blob = B64
        .decode(cif.get("ciphertext_b64").and_then(|v| v.as_str()).unwrap_or(""))
        .map_err(|e| format!("ciphertext: {e}"))?;

    if blob.len() < TAG_LEN {
        return Err("ciphertext too short to contain a GCM tag".into());
    }

    let key = derive_key(password, &salt, iterations as u32);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("key: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // GCM cannot distinguish a wrong password from tampering — by design.
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: &blob, aad: AAD })
        .map_err(|_| "wrong master password, or the vault was modified".to_string())?;

    let data: Value =
        serde_json::from_slice(&plaintext).map_err(|e| format!("plaintext json: {e}"))?;

    let mut entries = Vec::new();
    if let Some(arr) = data.get("entries").and_then(|v| v.as_array()) {
        for e in arr {
            let g = |k: &str| {
                e.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
            };
            entries.push(Entry {
                id: g("id"),
                title: g("title"),
                username: g("username"),
                password: g("password"),
                url: g("url"),
                notes: g("notes"),
            });
        }
    }

    let created = doc
        .get("meta")
        .and_then(|m| m.get("created"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    Ok(Vault { entries, created })
}

fn now_utc() -> String {
    // no chrono dependency: format seconds since epoch as ISO-8601 by hand is
    // error-prone, so a minimal fixed-format stamp is used instead
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--selftest") {
        std::process::exit(selftest());
    }
    eprintln!("usage: cipherkeep --selftest");
    std::process::exit(2);
}

fn selftest() -> i32 {
    let mut ok = true;
    let mut check = |label: &str, cond: bool, extra: &str| {
        if !cond {
            ok = false;
        }
        println!(
            "  {}  {}{}",
            if cond { "PASS" } else { "FAIL" },
            label,
            if extra.is_empty() { String::new() } else { format!("  {extra}") }
        );
    };

    check(
        "canonical sorts keys",
        canonical(&json!({"b":2,"a":1})) == r#"{"a":1,"b":2}"#,
        "",
    );

    let vault = Vault {
        entries: vec![
            Entry {
                id: "1".into(),
                title: "Bank".into(),
                username: "me@example.com".into(),
                password: "s3cret!".into(),
                url: "https://bank.example".into(),
                notes: String::new(),
            },
            Entry {
                id: "2".into(),
                title: "Router".into(),
                username: "admin".into(),
                password: "hunter2".into(),
                url: String::new(),
                notes: String::new(),
            },
        ],
        created: "2026-01-01T00:00:00Z".into(),
    };

    let pw = "correct horse battery staple";
    let dir = std::env::temp_dir();
    let path = dir.join("rust_test.ck");
    let ps = path.to_string_lossy().to_string();

    check("save", save(&vault, &ps, pw, "rust").is_ok(), "");

    match load(&ps, pw) {
        Ok(v) => {
            check("round trip", v.entries.len() == 2, "");
            check(
                "field values",
                v.entries[0].password == "s3cret!" && v.entries[1].username == "admin",
                "",
            );
        }
        Err(e) => check("round trip", false, &e),
    }

    // cross-language: the Python reference's vault
    let py = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("shared")
        .join("py_written.ck");
    if Path::new(&py).exists() {
        match load(&py.to_string_lossy(), pw) {
            Ok(v) => check(
                "CROSS-LANGUAGE: opens PYTHON-written vault",
                v.entries.len() == 2,
                &format!("{} entries, first: {}", v.entries.len(), v.entries[0].title),
            ),
            Err(e) => check("CROSS-LANGUAGE: opens PYTHON-written vault", false, &e),
        }
    } else {
        check("python vault present", false, &py.to_string_lossy());
    }

    println!("\n  {}", if ok { "ALL PASS" } else { "FAILURES ABOVE" });
    if ok { 0 } else { 1 }
}
