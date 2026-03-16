use thiserror::Error;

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
