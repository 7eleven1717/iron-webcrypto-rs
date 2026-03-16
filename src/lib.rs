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
use base64::{
    Engine as _,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};

// Base64url engine with no padding, and lenient trailing-bits decoding to match
// the JavaScript Web Crypto / uint8array-extras behaviour.
const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);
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

    // ── Shared fixtures ───────────────────────────────────────────────────────

    /// Password used throughout the JavaScript iron-webcrypto test suite.
    const JS_PASSWORD: &str = "some_not_random_password_that_is_also_long_enough";

    /// Object used throughout the JavaScript iron-webcrypto test suite.
    fn js_obj() -> Value {
        json!({"a": 1, "b": 2, "c": [3, 4, 5], "d": {"e": "f"}})
    }

    /// Shorter password for tests that do not require JS compatibility.
    const PASSWORD: &str = "a-secret-password-at-least-32-ch";

    fn defaults() -> SealOptions {
        SealOptions::default()
    }

    /// Build a complete `Fe26.2` token from a `mac_base` string by computing
    /// the HMAC with an explicitly supplied `hmac_salt`.  Used to construct
    /// test fixtures that mirror the JS test suite's dynamic token construction.
    fn make_token(mac_base: &str, password_str: &str, hmac_salt: &str) -> String {
        let (key, _) =
            derive_key(&PasswordValue::Str(password_str), 32, 256, 1, 32, Some(hmac_salt))
                .unwrap();
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(mac_base.as_bytes());
        let digest = B64.encode(mac.finalize().into_bytes());
        format!("{mac_base}*{hmac_salt}*{digest}")
    }

    // ── seal / unseal round-trips ─────────────────────────────────────────────

    // "turns object into a ticket than parses the ticket successfully"
    #[test]
    fn seal_unseal_round_trip() {
        let pw = Password::from(JS_PASSWORD);
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let result: Value = unseal(&token, &pw, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "unseal and sealed object with expiration"
    #[test]
    fn seal_unseal_with_ttl() {
        let opts = SealOptions { ttl: 200, ..defaults() };
        let pw = Password::from(JS_PASSWORD);
        let token = seal(&js_obj(), &pw, &opts).unwrap();
        let result: Value = unseal(&token, &pw, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "unseal and sealed object with expiration and time offset"
    #[test]
    fn seal_unseal_with_ttl_and_negative_time_offset() {
        let opts = SealOptions { ttl: 200, localtime_offset_msec: -100_000, ..defaults() };
        let pw = Password::from(JS_PASSWORD);
        let token = seal(&js_obj(), &pw, &opts).unwrap();
        let result: Value = unseal(&token, &pw, &opts).unwrap();
        assert_eq!(result, js_obj());
    }

    // "unseal and sealed object without time offset"
    #[test]
    fn seal_unseal_with_zero_time_offset() {
        let opts = SealOptions { ttl: 200, localtime_offset_msec: 0, ..defaults() };
        let pw = Password::from(JS_PASSWORD);
        let token = seal(&js_obj(), &pw, &opts).unwrap();
        let result: Value = unseal(&token, &pw, &opts).unwrap();
        assert_eq!(result, js_obj());
    }

    // "turns object into a ticket than parses the ticket successfully (password buffer)"
    #[test]
    fn seal_unseal_buffer_password() {
        let key = random_bytes(32);
        let pw = Password::from(key.as_slice());
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let result: Value = unseal(&token, &pw, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "turns object into a ticket than parses the ticket successfully (password buffer in object)"
    #[test]
    fn seal_unseal_buffer_password_via_default_map() {
        let key = random_bytes(32);
        let pw = Password::from(key.as_slice());
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let mut map = PasswordMap::new();
        map.insert("default", pw);
        let result: Value = unseal_with_map(&token, &map, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "fails to turns object into a ticket (password buffer too short)"
    #[test]
    fn buffer_password_too_short() {
        let key = random_bytes(16); // 128 bits — too short for AES-256
        let pw = Password::from(key.as_slice());
        let err = seal(&js_obj(), &pw, &defaults()).unwrap_err();
        assert!(matches!(err, IronError::PasswordTooShort(_)));
    }

    // "turns object into a ticket than parses the ticket successfully (password object)"
    #[test]
    fn seal_unseal_with_id_and_string_map() {
        let pw = Password::WithId {
            id: "1",
            encryption: PasswordValue::Str(JS_PASSWORD),
            integrity: PasswordValue::Str(JS_PASSWORD),
        };
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let mut map = PasswordMap::new();
        map.insert("1", Password::from(JS_PASSWORD));
        let result: Value = unseal_with_map(&token, &map, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "handles separate password buffers (password object)"
    #[test]
    fn seal_unseal_separate_buffer_passwords_with_id() {
        let enc_key = random_bytes(32);
        let int_key = random_bytes(32);
        let pw_seal = Password::WithId {
            id: "1",
            encryption: PasswordValue::Bytes(&enc_key),
            integrity: PasswordValue::Bytes(&int_key),
        };
        let token = seal(&js_obj(), &pw_seal, &defaults()).unwrap();
        let pw_unseal = Password::WithId {
            id: "1",
            encryption: PasswordValue::Bytes(&enc_key),
            integrity: PasswordValue::Bytes(&int_key),
        };
        let mut map = PasswordMap::new();
        map.insert("1", pw_unseal);
        let result: Value = unseal_with_map(&token, &map, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "handles a common password buffer (password object)"
    #[test]
    fn seal_unseal_common_buffer_password_with_id() {
        let key = random_bytes(32);
        let pw_seal = Password::WithId {
            id: "1",
            encryption: PasswordValue::Bytes(&key),
            integrity: PasswordValue::Bytes(&key),
        };
        let token = seal(&js_obj(), &pw_seal, &defaults()).unwrap();
        let pw_unseal = Password::WithId {
            id: "1",
            encryption: PasswordValue::Bytes(&key),
            integrity: PasswordValue::Bytes(&key),
        };
        let mut map = PasswordMap::new();
        map.insert("1", pw_unseal);
        let result: Value = unseal_with_map(&token, &map, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "fails to parse a sealed object when password not found"
    #[test]
    fn password_not_found_in_map() {
        let pw = Password::WithId {
            id: "1",
            encryption: PasswordValue::Str(JS_PASSWORD),
            integrity: PasswordValue::Str(JS_PASSWORD),
        };
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let mut map = PasswordMap::new();
        map.insert("2", Password::from(JS_PASSWORD));
        let err = unseal_with_map::<Value>(&token, &map, &defaults()).unwrap_err();
        assert!(matches!(&err, IronError::PasswordNotFound(id) if id == "1"));
    }

    // ── generateKey() / encrypt() / hmacWithPassword() ───────────────────────

    // "returns an error when password is missing" (generateKey / encrypt / hmac)
    #[test]
    fn empty_string_password_is_rejected() {
        let err = seal(&json!(1), &Password::Simple(PasswordValue::Str("")), &defaults())
            .unwrap_err();
        assert!(matches!(err, IronError::EmptyPassword));
    }

    #[test]
    fn empty_bytes_password_is_rejected() {
        let err = seal(&json!(1), &Password::Simple(PasswordValue::Bytes(&[])), &defaults())
            .unwrap_err();
        assert!(matches!(err, IronError::EmptyPassword));
    }

    // "returns an error when password is too short"
    #[test]
    fn string_password_too_short_for_generatekey() {
        let err = seal(&json!(1), &Password::from("password"), &defaults()).unwrap_err();
        assert!(
            matches!(&err, IronError::PasswordTooShort(n) if *n == 32),
            "expected PasswordTooShort(32), got {err:?}"
        );
    }

    // "produces the same mac when used with buffer password"
    #[test]
    fn hmac_buffer_password_matches_direct_hmac() {
        let data = "Not so random";
        let key = [0x42u8; 32]; // deterministic stand-in for randomBits(256)

        // Direct HMAC-SHA256(key, data) — same as node:crypto createHmac
        let mut expected_mac = HmacSha256::new_from_slice(&key).unwrap();
        expected_mac.update(data.as_bytes());
        let expected_digest = B64.encode(expected_mac.finalize().into_bytes());

        // Via our hmac_sign helper with a raw-bytes password
        let result =
            hmac_sign(&PasswordValue::Bytes(&key), &IntegrityOptions::default(), data).unwrap();
        let actual_digest = B64.encode(&result.digest);

        assert_eq!(actual_digest, expected_digest);
    }

    // ── seal() errors ─────────────────────────────────────────────────────────

    // "returns an error when password is missing"
    #[test]
    fn seal_empty_password_errors() {
        let err = seal(&json!("data"), &Password::from(""), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::EmptyPassword));
    }

    // "returns an error when password.id is invalid"
    #[test]
    fn seal_invalid_password_id() {
        let pw = Password::WithId {
            id: "asd$",
            encryption: PasswordValue::Str(JS_PASSWORD),
            integrity: PasswordValue::Str(JS_PASSWORD),
        };
        let err = seal(&json!("data"), &pw, &defaults()).unwrap_err();
        assert!(matches!(err, IronError::InvalidPasswordId));
    }

    // ── unseal() errors ───────────────────────────────────────────────────────

    // "unseals a ticket" — cross-compatibility with a real JS-generated token
    #[test]
    fn unseal_known_good_js_token() {
        let ticket = concat!(
            "Fe26.2**",
            "0cdd607945dd1dffb7da0b0bf5f1a7daa6218cbae14cac51dcbd91fb077aeb5b*",
            "aOZLCKLhCt0D5IU1qLTtYw*",
            "g0ilNDlQ3TsdFUqJCqAm9iL7Wa60H7eYcHL_5oP136TOJREkS3BzheDC1dlxz5oJ**",
            "05b8943049af490e913bbc3a2485bee2aaf7b823f4c41d0ff0b7c168371a3772*",
            "R8yscVdTBRMdsoVbdDiFmUL8zb-c3PQLGJn4Y8C-AqI"
        );
        let result: Value =
            unseal(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "returns an error when number of sealed components is wrong"
    #[test]
    fn unseal_wrong_component_count() {
        // Prepending "x*" gives 9 parts instead of 8.
        let ticket = concat!(
            "x*Fe26.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**",
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*",
            "HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU"
        );
        let err =
            unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::InvalidFormat));
    }

    // "returns an error when password is missing"
    #[test]
    fn unseal_empty_password_errors() {
        let ticket = concat!(
            "Fe26.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**",
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*",
            "HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU"
        );
        let err =
            unseal::<Value>(ticket, &Password::Simple(PasswordValue::Str("")), &defaults())
                .unwrap_err();
        assert!(matches!(err, IronError::EmptyPassword));
    }

    // "returns an error when mac prefix is wrong"
    #[test]
    fn unseal_wrong_mac_prefix() {
        // Fe27.2 instead of Fe26.2
        let ticket = concat!(
            "Fe27.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**",
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*",
            "HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU"
        );
        let err =
            unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::WrongMacPrefix));
    }

    // "returns an error when integrity check fails"
    #[test]
    fn unseal_bad_hmac_value() {
        let ticket = concat!(
            "Fe26.2**",
            "b3ad22402ccc60fa4d527f7d1c9ff2e37e9b2e5723e9e2ffba39a489e9849609*",
            "QKCeXLs6Rp7f4LL56V7hBg*",
            "OvZEoAq_nGOpA1zae-fAtl7VNCNdhZhCqo-hWFCBeWuTTpSupJ7LxQqzSQBRAcgw**",
            "72018a21d3fac5c1608a0f9e461de0fcf17b2befe97855978c17a793faa01db1*",
            "Qj53DFE3GZd5yigt-mVl9lnp0VUoSjh5a5jgDmod1EZ"
        );
        let err =
            unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::BadHmacValue));
    }

    // "returns an error when decryption fails" (invalid base64 in encrypted field)
    #[test]
    fn unseal_bad_base64_in_encrypted_field() {
        // The encrypted field contains '??' which is invalid base64url.
        // The HMAC is recomputed over this mac_base so it passes HMAC verification.
        let mac_base = concat!(
            "Fe26.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M??*"
        );
        let hmac_salt = "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5";
        let token = make_token(mac_base, JS_PASSWORD, hmac_salt);
        let err =
            unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Base64(_)));
    }

    // "returns an error when iv base64 decoding fails"
    #[test]
    fn unseal_bad_base64_in_iv_field() {
        let mac_base = concat!(
            "Fe26.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw??*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M*"
        );
        let hmac_salt = "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5";
        let token = make_token(mac_base, JS_PASSWORD, hmac_salt);
        let err =
            unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Base64(_)));
    }

    // "returns an error when decrypted object is invalid"
    #[test]
    fn unseal_invalid_json_payload() {
        // Construct a valid token whose plaintext is syntactically invalid JSON.
        let bad_json = b"{asdasd";
        let enc =
            encrypt_data(&PasswordValue::Str(JS_PASSWORD), &EncryptionOptions::default(), bad_json)
                .unwrap();
        let mac_base = format!(
            "{}**{}*{}*{}*",
            MAC_PREFIX,
            enc.salt,
            B64.encode(&enc.iv),
            B64.encode(&enc.ciphertext),
        );
        let hmac =
            hmac_sign(&PasswordValue::Str(JS_PASSWORD), &IntegrityOptions::default(), &mac_base)
                .unwrap();
        let token = format!("{}*{}*{}", mac_base, hmac.salt, B64.encode(&hmac.digest));
        let err =
            unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Json(_)));
    }

    // "returns an error when expired"
    #[test]
    fn unseal_expired_hardcoded_token() {
        // Expiration field is 1380495854060 (October 2013) — always in the past.
        let mac_base = concat!(
            "Fe26.2**",
            "a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*",
            "nTsatb7AQE1t0uMXDx-2aw*",
            "uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*",
            "1380495854060"
        );
        let hmac_salt = "e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3";
        let token = make_token(mac_base, JS_PASSWORD, hmac_salt);
        let err =
            unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Expired));
    }

    // "returns an error when expiration NaN"
    #[test]
    fn unseal_invalid_expiration_nan() {
        // Expiration field is "a" — not a valid integer.
        let mac_base = concat!(
            "Fe26.2**",
            "a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*",
            "nTsatb7AQE1t0uMXDx-2aw*",
            "uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*",
            "a"
        );
        let hmac_salt = "e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3";
        let token = make_token(mac_base, JS_PASSWORD, hmac_salt);
        let err =
            unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::InvalidExpiration));
    }

    // ── misc / format checks ──────────────────────────────────────────────────

    #[test]
    fn token_has_eight_star_separated_parts() {
        let token = seal(&json!(1), &Password::from(PASSWORD), &defaults()).unwrap();
        assert_eq!(token.split('*').count(), 8);
        assert!(token.starts_with(MAC_PREFIX));
    }

    #[test]
    fn ttl_zero_never_expires() {
        let token = seal(&json!("persist"), &Password::from(PASSWORD), &defaults()).unwrap();
        // Advance clock by 1 year — token must still be valid.
        let opts_future =
            SealOptions { localtime_offset_msec: 365 * 24 * 3600 * 1000, ..defaults() };
        let result: Value =
            unseal(&token, &Password::from(PASSWORD), &opts_future).unwrap();
        assert_eq!(result, "persist");
    }

    #[test]
    fn password_id_embedded_in_token() {
        let pw = Password::WithId {
            id: "key1",
            encryption: PasswordValue::Str(PASSWORD),
            integrity: PasswordValue::Str(PASSWORD),
        };
        let token = seal(&json!(42), &pw, &defaults()).unwrap();
        assert!(token.starts_with("Fe26.2*key1*"));
    }
}
