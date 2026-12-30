use crate::config::Config;
use crate::error::{Error, Res};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use unicode_normalization::UnicodeNormalization;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).expect("the OS random source failed");
    buf
}

// ---- passwords ------------------------------------------------------------
// Format: scrypt$N$r$p$salt$hash (base64). Same as the Node panel, so existing
// accounts keep working.

const LOG_N: u8 = 15;
const R: u32 = 8;
const P: u32 = 1;
const KEY_LEN: usize = 64;

fn derive(password: &str, salt: &[u8], log_n: u8, r: u32, p: u32, len: usize) -> Option<Vec<u8>> {
    let params = scrypt::Params::new(log_n, r, p, len).ok()?;
    let mut out = vec![0u8; len];
    let normalized: String = password.nfkc().collect();
    scrypt::scrypt(normalized.as_bytes(), salt, &params, &mut out).ok()?;
    Some(out)
}

pub fn hash_password(password: &str) -> String {
    let salt = random_bytes::<16>();
    let hash = derive(password, &salt, LOG_N, R, P, KEY_LEN).expect("fixed scrypt parameters are valid");
    format!("scrypt${}${R}${P}${}${}", 1u32 << LOG_N, STANDARD.encode(salt), STANDARD.encode(hash))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (parts[1].parse::<u32>(), parts[2].parse::<u32>(), parts[3].parse::<u32>()) else { return false };
    let (Ok(salt), Ok(expected)) = (STANDARD.decode(parts[4]), STANDARD.decode(parts[5])) else { return false };
    // Bounded so a corrupted row cannot ask for gigabytes of memory.
    if !n.is_power_of_two() || !(2..=1 << 17).contains(&n) || expected.len() < 16 || expected.len() > 128 {
        return false;
    }
    match derive(password, &salt, n.trailing_zeros() as u8, r, p, expected.len()) {
        Some(actual) => safe_equal(&actual, &expected),
        None => false,
    }
}

/// Used when a username does not exist, so the response takes as long as a real check.
pub fn burn_password_check(password: &str) {
    derive(password, b"webnoobs-no-such-user", LOG_N, R, P, KEY_LEN);
}

// ---- tokens ---------------------------------------------------------------

/// 256 random bits as 43 base64url characters.
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time comparison.
pub fn safe_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn generate_password(length: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.";
    let limit = 256 - 256 % ALPHABET.len(); // reject the tail so every character is equally likely
    let mut out = String::with_capacity(length);
    while out.len() < length {
        for b in random_bytes::<32>() {
            if (b as usize) < limit && out.len() < length {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    out
}

// ---- secrets at rest (AES-256-GCM with a key that never enters the DB) ----
// Format: v1.<iv>.<tag>.<ciphertext>, base64url. The agent reads the same format.

pub fn load_key(cfg: &Config) -> Res<[u8; 32]> {
    if let Some(secret) = &cfg.secret {
        return Ok(Sha256::digest(secret.as_bytes()).into());
    }
    fs::create_dir_all(&cfg.data_dir)?;
    let text = match fs::read_to_string(&cfg.key_file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let encoded = STANDARD.encode(random_bytes::<32>());
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            opts.open(&cfg.key_file)?.write_all(encoded.as_bytes())?;
            encoded
        }
        Err(e) => return Err(e.into()),
    };
    STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or_else(|| Error::Internal(format!("{} must contain 32 base64-encoded bytes", cfg.key_file.display())))
}

pub fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> String {
    let iv = random_bytes::<12>();
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let mut ct = cipher.encrypt(Nonce::from_slice(&iv), plaintext.as_bytes()).expect("AES-GCM encryption cannot fail here");
    let tag = ct.split_off(ct.len() - 16);
    format!("v1.{}.{}.{}", URL_SAFE_NO_PAD.encode(iv), URL_SAFE_NO_PAD.encode(tag), URL_SAFE_NO_PAD.encode(ct))
}

pub fn decrypt_secret(key: &[u8; 32], blob: &str) -> Res<String> {
    let bad = || Error::Internal("stored secret could not be decrypted".into());
    let parts: Vec<&str> = blob.split('.').collect();
    if parts.len() != 4 || parts[0] != "v1" {
        return Err(bad());
    }
    let iv = URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| bad())?;
    let tag = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| bad())?;
    let mut ct = URL_SAFE_NO_PAD.decode(parts[3]).map_err(|_| bad())?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err(bad());
    }
    ct.extend_from_slice(&tag);
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let plain = cipher.decrypt(Nonce::from_slice(&iv), ct.as_ref()).map_err(|_| bad())?;
    String::from_utf8(plain).map_err(|_| bad())
}

// ---- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) -------------------------------

const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(buf: &[u8]) -> String {
    let (mut bits, mut value, mut out) = (0u32, 0u32, String::new());
    for &byte in buf {
        value = (value << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((value >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        value &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((value << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut bits, mut value, mut out) = (0u32, 0u32, Vec::new());
    for ch in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let idx = B32.iter().position(|&b| b as char == ch.to_ascii_uppercase())?;
        value = (value << 5) | idx as u32;
        bits += 5;
        if bits >= 8 {
            out.push(((value >> (bits - 8)) & 255) as u8);
            bits -= 8;
        }
        value &= (1 << bits) - 1;
    }
    Some(out)
}

pub fn hotp(secret: &[u8], counter: u64) -> String {
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&counter.to_be_bytes());
    let mac = mac.finalize().into_bytes();
    let offset = (mac[mac.len() - 1] & 0xf) as usize;
    let code = u32::from_be_bytes([mac[offset], mac[offset + 1], mac[offset + 2], mac[offset + 3]]) & 0x7fff_ffff;
    format!("{:06}", code % 1_000_000)
}

pub fn totp_counter(time_ms: i64) -> i64 {
    time_ms / 1000 / 30
}

/// Returns the matching counter (stored for replay protection) or None.
pub fn verify_totp(secret_b32: &str, code: &str, last_counter: i64, time_ms: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = base32_decode(secret_b32)?;
    let current = totp_counter(time_ms);
    [0, -1, 1]
        .into_iter()
        .map(|drift| current + drift)
        .find(|&counter| counter > last_counter && safe_equal(hotp(&secret, counter as u64).as_bytes(), code.as_bytes()))
}

pub fn new_totp_secret() -> String {
    base32_encode(&random_bytes::<20>())
}

pub fn new_recovery_codes() -> Vec<String> {
    (0..8)
        .map(|_| {
            let h = hex(&random_bytes::<5>());
            format!("{}-{}", &h[..5], &h[5..])
        })
        .collect()
}
