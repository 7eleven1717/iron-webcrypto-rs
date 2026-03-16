//! Rust port of [iron-webcrypto](https://github.com/brc-dd/iron-webcrypto) — sealed and
//! encrypted tokens using the `Fe26.2` format.
//!
//! Seals a JSON-serializable value into a tamper-proof, encrypted token string and unseals it
//! back. The format is wire-compatible with the JavaScript `iron-webcrypto` library.
//!
//! # Token format
//!
//! ```text
//! Fe26.2*{id}*{encSalt}*{ivB64}*{encB64}*{expiration}*{hmacSalt}*{hmacB64}
//! ```
//!
//! - `encSalt` / `hmacSalt` — hex-encoded random PBKDF2 salts
//! - `ivB64` / `encB64` / `hmacB64` — base64url (no-padding) encoded
//! - Encryption: AES-256-CBC (PKCS7 padding), key from PBKDF2-SHA1
//! - Integrity: HMAC-SHA256, key from PBKDF2-SHA1
//!
//! # Example
//!
//! ```rust
//! use iron_webcrypto_rs::{seal, unseal, Password, SealOptions};
//! use serde_json::json;
//!
//! let opts = SealOptions::default();
//! let password = Password::from("a-secret-password-at-least-32-ch");
//!
//! let token = seal(&json!({"user": "alice"}), &password, &opts).unwrap();
//! let value: serde_json::Value = unseal(&token, &password, &opts).unwrap();
//!
//! assert_eq!(value["user"], "alice");
//! ```

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use cbc::{Decryptor as CbcDecryptor, Encryptor as CbcEncryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

type Aes256CbcEnc = CbcEncryptor<Aes256>;
type Aes256CbcDec = CbcDecryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// The fixed prefix of every sealed token.
pub const MAC_PREFIX: &str = "Fe26.2";

// ──────────────────────────────────────────────────────────────────────────────
// Errors
// ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum IronError {
    #[error("Incorrect number of sealed components")]
    InvalidFormat,
    #[error("Wrong mac prefix")]
    WrongMacPrefix,
    #[error("Expired seal")]
    Expired,
    #[error("Invalid expiration")]
    InvalidExpiration,
    #[error("Bad hmac value")]
    BadHmacValue,
    #[error("Password string too short (min {0} characters required)")]
    PasswordTooShort(usize),
    #[error("Empty password")]
    EmptyPassword,
    #[error("Cannot find password: {0}")]
    PasswordNotFound(String),
    #[error("Invalid password id")]
    InvalidPasswordId,
    #[error("Encryption error")]
    EncryptionError,
    #[error("Decryption error")]
    DecryptionError,
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("System time error")]
    SystemTime,
}

// ──────────────────────────────────────────────────────────────────────────────
// Options
// ──────────────────────────────────────────────────────────────────────────────

/// Supported encryption algorithms.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum EncryptionAlgorithm {
    #[default]
    Aes256Cbc,
}

/// Options for the encryption step (AES + PBKDF2 key derivation).
#[derive(Clone, Debug)]
pub struct EncryptionOptions {
    pub algorithm: EncryptionAlgorithm,
    /// Bits of random salt fed into PBKDF2 (ignored for raw-bytes passwords).
    pub salt_bits: u32,
    /// PBKDF2 iterations.
    pub iterations: u32,
    /// Minimum password length (characters for strings, bytes for byte slices).
    pub min_password_length: usize,
}

impl Default for EncryptionOptions {
    fn default() -> Self {
        Self {
            algorithm: EncryptionAlgorithm::Aes256Cbc,
            salt_bits: 256,
            iterations: 1,
            min_password_length: 32,
        }
    }
}

/// Supported HMAC algorithms.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum IntegrityAlgorithm {
    #[default]
    Sha256,
}

/// Options for the HMAC integrity step.
#[derive(Clone, Debug)]
pub struct IntegrityOptions {
    pub algorithm: IntegrityAlgorithm,
    pub salt_bits: u32,
    pub iterations: u32,
    pub min_password_length: usize,
}

impl Default for IntegrityOptions {
    fn default() -> Self {
        Self {
            algorithm: IntegrityAlgorithm::Sha256,
            salt_bits: 256,
            iterations: 1,
            min_password_length: 32,
        }
    }
}

/// Combined options for [`seal`] and [`unseal`].
///
/// The defaults match the JavaScript `iron-webcrypto` defaults exactly.
#[derive(Clone, Debug)]
pub struct SealOptions {
    pub encryption: EncryptionOptions,
    pub integrity: IntegrityOptions,
    /// Token lifetime in milliseconds. `0` means the token never expires.
    pub ttl: u64,
    /// Allowed clock-skew tolerance in seconds when checking expiration.
    pub timestamp_skew_sec: u64,
    /// Offset added to the system clock (milliseconds).
    pub localtime_offset_msec: i64,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            encryption: EncryptionOptions::default(),
            integrity: IntegrityOptions::default(),
            ttl: 0,
            timestamp_skew_sec: 60,
            localtime_offset_msec: 0,
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Password types
// ──────────────────────────────────────────────────────────────────────────────

/// A raw password value.
///
/// - **`Str`** — UTF-8 string: the key is derived via PBKDF2-SHA1.
/// - **`Bytes`** — raw byte slice: used directly as the key (must be ≥ key length).
#[derive(Clone, Debug)]
pub enum PasswordValue<'a> {
    Str(&'a str),
    Bytes(&'a [u8]),
}

impl<'a> From<&'a str> for PasswordValue<'a> {
    fn from(s: &'a str) -> Self {
        Self::Str(s)
    }
}

impl<'a> From<&'a [u8]> for PasswordValue<'a> {
    fn from(b: &'a [u8]) -> Self {
        Self::Bytes(b)
    }
}

/// Password supplied to [`seal`] / [`unseal`].
///
/// - **`Simple`** — one value used for both encryption and integrity.
/// - **`WithId`** — named password for rotation; the `id` is embedded in the token and
///   used by [`unseal`] to pick the right password from a [`PasswordMap`].
#[derive(Clone, Debug)]
pub enum Password<'a> {
    Simple(PasswordValue<'a>),
    WithId {
        id: &'a str,
        encryption: PasswordValue<'a>,
        integrity: PasswordValue<'a>,
    },
}

impl<'a> From<&'a str> for Password<'a> {
    fn from(s: &'a str) -> Self {
        Self::Simple(PasswordValue::Str(s))
    }
}

impl<'a> From<&'a [u8]> for Password<'a> {
    fn from(b: &'a [u8]) -> Self {
        Self::Simple(PasswordValue::Bytes(b))
    }
}

/// Map of named passwords for key rotation.
///
/// The key `"default"` is tried when the sealed token carries no password ID.
pub type PasswordMap<'a> = std::collections::HashMap<&'a str, Password<'a>>;

// Internal normalized form.
struct Normalized<'a> {
    id: &'a str,
    enc: PasswordValue<'a>,
    int: PasswordValue<'a>,
}

fn normalize<'a>(p: &'a Password<'a>) -> Result<Normalized<'a>, IronError> {
    match p {
        Password::Simple(v) => {
            check_not_empty(v)?;
            Ok(Normalized { id: "", enc: v.clone(), int: v.clone() })
        }
        Password::WithId { id, encryption, integrity } => {
            if !id.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return Err(IronError::InvalidPasswordId);
            }
            check_not_empty(encryption)?;
            check_not_empty(integrity)?;
            Ok(Normalized { id, enc: encryption.clone(), int: integrity.clone() })
        }
    }
}

fn check_not_empty(v: &PasswordValue) -> Result<(), IronError> {
    match v {
        PasswordValue::Str(s) if s.is_empty() => Err(IronError::EmptyPassword),
        PasswordValue::Bytes(b) if b.is_empty() => Err(IronError::EmptyPassword),
        _ => Ok(()),
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Cryptographic helpers
// ──────────────────────────────────────────────────────────────────────────────

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Derive an encryption/HMAC key from `password`.
///
/// - String passwords: PBKDF2-SHA1 with a random (or provided) hex salt.
/// - Byte passwords: used directly as the key; salt is returned as `""`.
fn derive_key(
    password: &PasswordValue,
    key_len: usize,
    salt_bits: u32,
    iterations: u32,
    min_password_length: usize,
    salt_override: Option<&str>,
) -> Result<(Vec<u8>, String), IronError> {
    match password {
        PasswordValue::Str(s) => {
            if s.len() < min_password_length {
                return Err(IronError::PasswordTooShort(min_password_length));
            }
            let salt = match salt_override.filter(|s| !s.is_empty()) {
                Some(s) => s.to_owned(),
                None => hex::encode(random_bytes((salt_bits / 8) as usize)),
            };
            let mut key = vec![0u8; key_len];
            pbkdf2_hmac::<Sha1>(s.as_bytes(), salt.as_bytes(), iterations, &mut key);
            Ok((key, salt))
        }
        PasswordValue::Bytes(b) => {
            if b.len() < key_len {
                return Err(IronError::PasswordTooShort(key_len));
            }
            Ok((b[..key_len].to_vec(), String::new()))
        }
    }
}

struct EncryptResult {
    ciphertext: Vec<u8>,
    salt: String,
    iv: Vec<u8>,
}

fn encrypt_data(
    password: &PasswordValue,
    options: &EncryptionOptions,
    plaintext: &[u8],
) -> Result<EncryptResult, IronError> {
    let (key, salt) = derive_key(
        password,
        32, // AES-256 key = 32 bytes
        options.salt_bits,
        options.iterations,
        options.min_password_length,
        None,
    )?;
    let iv = random_bytes(16); // AES block size = 16 bytes
    let enc = Aes256CbcEnc::new_from_slices(&key, &iv).map_err(|_| IronError::EncryptionError)?;
    let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    Ok(EncryptResult { ciphertext, salt, iv })
}

fn decrypt_data(
    password: &PasswordValue,
    options: &EncryptionOptions,
    salt: &str,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IronError> {
    let (key, _) = derive_key(
        password,
        32,
        options.salt_bits,
        options.iterations,
        options.min_password_length,
        Some(salt),
    )?;
    let dec = Aes256CbcDec::new_from_slices(&key, iv).map_err(|_| IronError::DecryptionError)?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| IronError::DecryptionError)
}

struct HmacResult {
    digest: Vec<u8>,
    salt: String,
}

fn hmac_sign(
    password: &PasswordValue,
    options: &IntegrityOptions,
    data: &str,
) -> Result<HmacResult, IronError> {
    let (key, salt) = derive_key(
        password,
        32, // HMAC-SHA256 key = 32 bytes
        options.salt_bits,
        options.iterations,
        options.min_password_length,
        None,
    )?;
    let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| IronError::EncryptionError)?;
    mac.update(data.as_bytes());
    Ok(HmacResult { digest: mac.finalize().into_bytes().to_vec(), salt })
}

fn hmac_verify(
    password: &PasswordValue,
    options: &IntegrityOptions,
    salt: &str,
    data: &str,
    expected: &[u8],
) -> Result<(), IronError> {
    let (key, _) = derive_key(
        password,
        32,
        options.salt_bits,
        options.iterations,
        options.min_password_length,
        Some(salt),
    )?;
    let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| IronError::EncryptionError)?;
    mac.update(data.as_bytes());
    mac.verify_slice(expected).map_err(|_| IronError::BadHmacValue)
}

// ──────────────────────────────────────────────────────────────────────────────
// Public API
// ──────────────────────────────────────────────────────────────────────────────

/// Seal `object` into a `Fe26.2` token string.
///
/// The token contains the JSON-serialized object encrypted with AES-256-CBC and
/// authenticated with HMAC-SHA256.  Both keys are derived via PBKDF2-SHA1.
///
/// # Errors
///
/// Returns an error if the password is too short, serialization fails, or a
/// system-time error occurs.
pub fn seal(
    object: &impl serde::Serialize,
    password: &Password<'_>,
    options: &SealOptions,
) -> Result<String, IronError> {
    let now = current_time_ms(options.localtime_offset_msec)?;
    let norm = normalize(password)?;

    let json = serde_json::to_string(object)?;
    let enc = encrypt_data(&norm.enc, &options.encryption, json.as_bytes())?;

    let expiration = if options.ttl > 0 { format!("{}", now + options.ttl) } else { String::new() };

    let mac_base = format!(
        "{MAC_PREFIX}*{}*{}*{}*{}*{}",
        norm.id,
        enc.salt,
        B64.encode(&enc.iv),
        B64.encode(&enc.ciphertext),
        expiration,
    );

    let hmac = hmac_sign(&norm.int, &options.integrity, &mac_base)?;

    Ok(format!("{}*{}*{}", mac_base, hmac.salt, B64.encode(&hmac.digest)))
}

/// Unseal a `Fe26.2` token back into a value of type `T`.
///
/// Verifies the HMAC before decrypting.  The token must not be expired and must
/// carry the `Fe26.2` prefix.
///
/// # Errors
///
/// Returns an error if the token is malformed, expired, tampered with, or if
/// the password does not match.
pub fn unseal<T>(
    sealed: &str,
    password: &Password<'_>,
    options: &SealOptions,
) -> Result<T, IronError>
where
    T: serde::de::DeserializeOwned,
{
    let now = current_time_ms(options.localtime_offset_msec)?;
    let norm = normalize(password)?;
    unseal_inner(sealed, &norm, options, now)
}

/// Unseal a token using a [`PasswordMap`] for key-rotation scenarios.
///
/// The password ID embedded in the token is used to look up the password.
/// If the token has no ID, `"default"` is tried.
pub fn unseal_with_map<T>(
    sealed: &str,
    passwords: &PasswordMap<'_>,
    options: &SealOptions,
) -> Result<T, IronError>
where
    T: serde::de::DeserializeOwned,
{
    let now = current_time_ms(options.localtime_offset_msec)?;

    // Extract the password ID from the token without full parsing.
    let password_id = {
        let mut iter = sealed.splitn(3, '*');
        iter.next(); // prefix
        iter.next().unwrap_or("") // id
    };
    let lookup_key = if password_id.is_empty() { "default" } else { password_id };

    let password = passwords
        .get(lookup_key)
        .ok_or_else(|| IronError::PasswordNotFound(lookup_key.to_owned()))?;
    let norm = normalize(password)?;
    unseal_inner(sealed, &norm, options, now)
}

// Shared unseal logic once the password is resolved.
fn unseal_inner<T>(
    sealed: &str,
    norm: &Normalized<'_>,
    options: &SealOptions,
    now: u64,
) -> Result<T, IronError>
where
    T: serde::de::DeserializeOwned,
{
    let parts: Vec<&str> = sealed.split('*').collect();
    if parts.len() != 8 {
        return Err(IronError::InvalidFormat);
    }

    let (prefix, _id, enc_salt, iv_b64, enc_b64, expiration, hmac_salt, hmac_b64) = (
        parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7],
    );

    if prefix != MAC_PREFIX {
        return Err(IronError::WrongMacPrefix);
    }

    if !expiration.is_empty() {
        let exp: u64 = expiration.parse().map_err(|_| IronError::InvalidExpiration)?;
        if exp == 0 {
            return Err(IronError::InvalidExpiration);
        }
        if exp <= now.saturating_sub(options.timestamp_skew_sec * 1000) {
            return Err(IronError::Expired);
        }
    }

    // Verify HMAC over the first 6 parts.
    let mac_base = parts[..6].join("*");
    let expected_hmac = B64.decode(hmac_b64)?;
    hmac_verify(&norm.int, &options.integrity, hmac_salt, &mac_base, &expected_hmac)?;

    // Decrypt.
    let iv = B64.decode(iv_b64)?;
    let ciphertext = B64.decode(enc_b64)?;
    let plaintext = decrypt_data(&norm.enc, &options.encryption, enc_salt, &iv, &ciphertext)?;

    let json_str = std::str::from_utf8(&plaintext).map_err(|_| IronError::DecryptionError)?;
    serde_json::from_str(json_str).map_err(IronError::Json)
}

fn current_time_ms(offset_msec: i64) -> Result<u64, IronError> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IronError::SystemTime)?
        .as_millis() as i64;
    Ok((ms + offset_msec) as u64)
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const PASSWORD: &str = "a-secret-password-at-least-32-ch";

    fn opts() -> SealOptions {
        SealOptions::default()
    }

    #[test]
    fn round_trip_basic() {
        let data = json!({"user": "alice", "role": "admin"});
        let token = seal(&data, &Password::from(PASSWORD), &opts()).unwrap();
        let result: Value = unseal(&token, &Password::from(PASSWORD), &opts()).unwrap();
        assert_eq!(result, data);
    }

    #[test]
    fn token_has_correct_format() {
        let token = seal(&json!(1), &Password::from(PASSWORD), &opts()).unwrap();
        let parts: Vec<&str> = token.split('*').collect();
        assert_eq!(parts.len(), 8);
        assert_eq!(parts[0], MAC_PREFIX);
    }

    #[test]
    fn wrong_password_fails() {
        let token = seal(&json!("hello"), &Password::from(PASSWORD), &opts()).unwrap();
        let other: &str = "z-other-secret-password-32-chars!!";
        let err = unseal::<Value>(&token, &Password::from(other), &opts()).unwrap_err();
        assert!(matches!(err, IronError::BadHmacValue));
    }

    #[test]
    fn tampered_token_fails() {
        let mut token = seal(&json!("hello"), &Password::from(PASSWORD), &opts()).unwrap();
        // Flip a character in the encrypted payload (part 4).
        let pos = token.find('*').unwrap() + 1; // past prefix
        let pos = token[pos..].find('*').unwrap() + pos + 1; // past id
        let pos = token[pos..].find('*').unwrap() + pos + 1; // past enc_salt
        let pos = token[pos..].find('*').unwrap() + pos + 1; // past iv — now at enc_b64
        // Replace first byte of enc_b64 with 'X'
        token.replace_range(pos..pos + 1, if token.as_bytes()[pos] == b'X' { "A" } else { "X" });
        let err = unseal::<Value>(&token, &Password::from(PASSWORD), &opts()).unwrap_err();
        assert!(matches!(err, IronError::BadHmacValue));
    }

    #[test]
    fn expired_token_fails() {
        let opts_ttl = SealOptions { ttl: 1, timestamp_skew_sec: 0, ..opts() };
        let token = seal(&json!("hi"), &Password::from(PASSWORD), &opts_ttl).unwrap();
        // Fake "now" 10 seconds in the future by using a large negative localtime offset.
        let opts_future = SealOptions { localtime_offset_msec: 10_000, ..opts_ttl };
        let err = unseal::<Value>(&token, &Password::from(PASSWORD), &opts_future).unwrap_err();
        assert!(matches!(err, IronError::Expired));
    }

    #[test]
    fn ttl_zero_never_expires() {
        let opts_no_ttl = SealOptions { ttl: 0, ..opts() };
        let token = seal(&json!("persist"), &Password::from(PASSWORD), &opts_no_ttl).unwrap();
        // Advance clock by 1 year.
        let opts_future = SealOptions {
            localtime_offset_msec: 365 * 24 * 3600 * 1000,
            ..opts_no_ttl
        };
        let result: Value = unseal(&token, &Password::from(PASSWORD), &opts_future).unwrap();
        assert_eq!(result, "persist");
    }

    #[test]
    fn raw_bytes_password() {
        let key = [0x42u8; 32];
        let pw = Password::from(key.as_slice());
        let token = seal(&json!({"k": "v"}), &pw, &opts()).unwrap();
        let result: Value = unseal(&token, &pw, &opts()).unwrap();
        assert_eq!(result["k"], "v");
    }

    #[test]
    fn password_with_id() {
        let pw = Password::WithId {
            id: "key1",
            encryption: PasswordValue::Str(PASSWORD),
            integrity: PasswordValue::Str(PASSWORD),
        };
        let token = seal(&json!(42), &pw, &opts()).unwrap();
        // The id should appear as the second * component.
        assert!(token.starts_with("Fe26.2*key1*"));
        let result: Value = unseal(&token, &pw, &opts()).unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn password_map_lookup() {
        let pw = Password::WithId {
            id: "key1",
            encryption: PasswordValue::Str(PASSWORD),
            integrity: PasswordValue::Str(PASSWORD),
        };
        let token = seal(&json!("map"), &pw, &opts()).unwrap();

        let mut map = PasswordMap::new();
        map.insert("key1", pw);
        let result: Value = unseal_with_map(&token, &map, &opts()).unwrap();
        assert_eq!(result, "map");
    }

    #[test]
    fn password_too_short_errors() {
        let err = seal(&json!(1), &Password::from("short"), &opts()).unwrap_err();
        assert!(matches!(err, IronError::PasswordTooShort(_)));
    }

    #[test]
    fn wrong_number_of_parts_fails() {
        let err = unseal::<Value>("Fe26.2*a*b*c", &Password::from(PASSWORD), &opts()).unwrap_err();
        assert!(matches!(err, IronError::InvalidFormat));
    }

    #[test]
    fn wrong_prefix_fails() {
        let err = unseal::<Value>(
            "WRONG*id*salt*iv*enc*exp*hmacSalt*hmac",
            &Password::from(PASSWORD),
            &opts(),
        )
        .unwrap_err();
        assert!(matches!(err, IronError::WrongMacPrefix));
    }
}
