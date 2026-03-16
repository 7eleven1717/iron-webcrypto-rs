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

/// Combined options for [`crate::seal`] and [`crate::unseal`].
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
