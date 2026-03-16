use aes::Aes256;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use cbc::{Decryptor as CbcDecryptor, Encryptor as CbcEncryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::IronError;
use crate::options::{EncryptionOptions, IntegrityOptions};
use crate::password::PasswordValue;

type Aes256CbcEnc = CbcEncryptor<Aes256>;
type Aes256CbcDec = CbcDecryptor<Aes256>;

/// HMAC-SHA256 type, exposed `pub(crate)` so tests can construct MACs directly.
pub(crate) type HmacSha256 = Hmac<Sha256>;

/// Base64url engine with no padding and lenient trailing-bits decoding to match
/// the JavaScript Web Crypto / uint8array-extras behaviour.
pub(crate) const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Derive an encryption/HMAC key from `password`.
///
/// - String passwords: PBKDF2-SHA1 with a random (or provided) hex salt.
/// - Byte passwords: used directly as the key; salt is returned as `""`.
pub(crate) fn derive_key(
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

pub(crate) struct EncryptResult {
    pub ciphertext: Vec<u8>,
    pub salt: String,
    pub iv: Vec<u8>,
}

pub(crate) fn encrypt_data(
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

pub(crate) fn decrypt_data(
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

pub(crate) struct HmacResult {
    pub digest: Vec<u8>,
    pub salt: String,
}

pub(crate) fn hmac_sign(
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

pub(crate) fn hmac_verify(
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

pub(crate) fn current_time_ms(offset_msec: i64) -> Result<u64, IronError> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IronError::SystemTime)?
        .as_millis() as i64;
    Ok((ms + offset_msec) as u64)
}
