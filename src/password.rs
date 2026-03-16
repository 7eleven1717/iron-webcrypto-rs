use std::collections::HashMap;

use crate::error::IronError;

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

/// Password supplied to [`crate::seal`] / [`crate::unseal`].
///
/// - **`Simple`** — one value used for both encryption and integrity.
/// - **`WithId`** — named password for rotation; the `id` is embedded in the token and
///   used by [`crate::unseal_with_map`] to pick the right password from a [`PasswordMap`].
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
pub type PasswordMap<'a> = HashMap<&'a str, Password<'a>>;

// ── Internal ──────────────────────────────────────────────────────────────────

/// Resolved password with separate encryption and integrity keys.
pub(crate) struct Normalized<'a> {
    pub id: &'a str,
    pub enc: PasswordValue<'a>,
    pub int: PasswordValue<'a>,
}

pub(crate) fn normalize<'a>(p: &'a Password<'a>) -> Result<Normalized<'a>, IronError> {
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

pub(crate) fn check_not_empty(v: &PasswordValue) -> Result<(), IronError> {
    match v {
        PasswordValue::Str(s) if s.is_empty() => Err(IronError::EmptyPassword),
        PasswordValue::Bytes(b) if b.is_empty() => Err(IronError::EmptyPassword),
        _ => Ok(()),
    }
}
