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

mod crypto;
mod error;
mod options;
mod password;

pub use error::IronError;
pub use options::{
    EncryptionAlgorithm, EncryptionOptions, IntegrityAlgorithm, IntegrityOptions, SealOptions,
};
pub use password::{Password, PasswordMap, PasswordValue};

use crypto::{B64, current_time_ms, decrypt_data, encrypt_data, hmac_sign, hmac_verify};
use password::Normalized;

/// The fixed prefix of every sealed token.
pub const MAC_PREFIX: &str = "Fe26.2";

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
    use base64::Engine as _;

    let now = current_time_ms(options.localtime_offset_msec)?;
    let norm = password::normalize(password)?;

    let json = serde_json::to_string(object)?;
    let enc = encrypt_data(&norm.enc, &options.encryption, json.as_bytes())?;

    let expiration =
        if options.ttl > 0 { format!("{}", now + options.ttl) } else { String::new() };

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
    let norm = password::normalize(password)?;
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

    let password_id = {
        let mut iter = sealed.splitn(3, '*');
        iter.next(); // prefix
        iter.next().unwrap_or("") // id
    };
    let lookup_key = if password_id.is_empty() { "default" } else { password_id };

    let password = passwords
        .get(lookup_key)
        .ok_or_else(|| IronError::PasswordNotFound(lookup_key.to_owned()))?;
    let norm = password::normalize(password)?;
    unseal_inner(sealed, &norm, options, now)
}

fn unseal_inner<T>(
    sealed: &str,
    norm: &Normalized<'_>,
    options: &SealOptions,
    now: u64,
) -> Result<T, IronError>
where
    T: serde::de::DeserializeOwned,
{
    use base64::Engine as _;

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

    let mac_base = parts[..6].join("*");
    let expected_hmac = B64.decode(hmac_b64)?;
    hmac_verify(&norm.int, &options.integrity, hmac_salt, &mac_base, &expected_hmac)?;

    let iv = B64.decode(iv_b64)?;
    let ciphertext = B64.decode(enc_b64)?;
    let plaintext = decrypt_data(&norm.enc, &options.encryption, enc_salt, &iv, &ciphertext)?;

    let json_str = std::str::from_utf8(&plaintext).map_err(|_| IronError::DecryptionError)?;
    serde_json::from_str(json_str).map_err(IronError::Json)
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::{Value, json};

    use crate::crypto::{B64, HmacSha256, derive_key, encrypt_data, hmac_sign};
    use crate::options::{EncryptionOptions, IntegrityOptions};
    use crate::password::PasswordValue;
    use crate::{IronError, MAC_PREFIX, Password, PasswordMap, SealOptions, seal, unseal, unseal_with_map};
    use hmac::Mac;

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
        let key = crate::crypto::random_bytes(32);
        let pw = Password::from(key.as_slice());
        let token = seal(&js_obj(), &pw, &defaults()).unwrap();
        let result: Value = unseal(&token, &pw, &defaults()).unwrap();
        assert_eq!(result, js_obj());
    }

    // "turns object into a ticket than parses the ticket successfully (password buffer in object)"
    #[test]
    fn seal_unseal_buffer_password_via_default_map() {
        let key = crate::crypto::random_bytes(32);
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
        let key = crate::crypto::random_bytes(16); // 128 bits — too short for AES-256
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
        let enc_key = crate::crypto::random_bytes(32);
        let int_key = crate::crypto::random_bytes(32);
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
        let key = crate::crypto::random_bytes(32);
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
        let result: Value = unseal(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap();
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
        let err = unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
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
        let err = unseal::<Value>(ticket, &Password::Simple(PasswordValue::Str("")), &defaults())
            .unwrap_err();
        assert!(matches!(err, IronError::EmptyPassword));
    }

    // "returns an error when mac prefix is wrong"
    #[test]
    fn unseal_wrong_mac_prefix() {
        let ticket = concat!(
            "Fe27.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M**",
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5*",
            "HfWzyJlz_UP9odmXvUaVK1TtdDuOCaezr-TAg2GjBCU"
        );
        let err = unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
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
        let err = unseal::<Value>(ticket, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::BadHmacValue));
    }

    // "returns an error when decryption fails" (invalid base64 in encrypted field)
    #[test]
    fn unseal_bad_base64_in_encrypted_field() {
        let mac_base = concat!(
            "Fe26.2**",
            "a6dc6339e5ea5dfe7a135631cf3b7dcf47ea38246369d45767c928ea81781694*",
            "D3DLEoi-Hn3c972TPpZXqw*",
            "mCBhmhHhRKk9KtBjwu3h-1lx1MHKkgloQPKRkQZxpnDwYnFkb3RqdVTQRcuhGf4M??*"
        );
        let token = make_token(
            mac_base,
            JS_PASSWORD,
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5",
        );
        let err = unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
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
        let token = make_token(
            mac_base,
            JS_PASSWORD,
            "ff2bf988aa0edf2b34c02d220a45c4a3c572dac6b995771ed20de58da919bfa5",
        );
        let err = unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Base64(_)));
    }

    // "returns an error when decrypted object is invalid"
    #[test]
    fn unseal_invalid_json_payload() {
        let enc =
            encrypt_data(&PasswordValue::Str(JS_PASSWORD), &EncryptionOptions::default(), b"{asdasd")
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
        let err = unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Json(_)));
    }

    // "returns an error when expired"
    #[test]
    fn unseal_expired_hardcoded_token() {
        let mac_base = concat!(
            "Fe26.2**",
            "a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*",
            "nTsatb7AQE1t0uMXDx-2aw*",
            "uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*",
            "1380495854060"
        );
        let token = make_token(
            mac_base,
            JS_PASSWORD,
            "e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3",
        );
        let err = unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
        assert!(matches!(err, IronError::Expired));
    }

    // "returns an error when expiration NaN"
    #[test]
    fn unseal_invalid_expiration_nan() {
        let mac_base = concat!(
            "Fe26.2**",
            "a38dc7a7bf2f8ff650b103d8c669d76ad219527fbfff3d98e3b30bbecbe9bd3b*",
            "nTsatb7AQE1t0uMXDx-2aw*",
            "uIO5bRFTwEBlPC1Nd_hfSkZfqxkxuY1EO2Be_jJPNQCqFNumRBjQAl8WIKBW1beF*",
            "a"
        );
        let token = make_token(
            mac_base,
            JS_PASSWORD,
            "e4fe33b6dc4c7ef5ad7907f015deb7b03723b03a54764aceeb2ab1235cc8dce3",
        );
        let err = unseal::<Value>(&token, &Password::from(JS_PASSWORD), &defaults()).unwrap_err();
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
        let opts_future =
            SealOptions { localtime_offset_msec: 365 * 24 * 3600 * 1000, ..defaults() };
        let result: Value = unseal(&token, &Password::from(PASSWORD), &opts_future).unwrap();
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
