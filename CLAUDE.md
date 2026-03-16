# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
cargo build          # compile
cargo test           # run all tests (unit + doc-tests)
cargo test <name>    # run a single test by name (substring match)
cargo clippy         # lint
cargo doc --open     # build and open API docs
```

## Architecture

Single-crate library (`src/lib.rs`) — a Rust port of the JavaScript
[iron-webcrypto](https://github.com/brc-dd/iron-webcrypto) library, implementing the `Fe26.2`
sealed-token format.

### Token format

```
Fe26.2*{id}*{encSalt}*{ivB64}*{encB64}*{expiration}*{hmacSalt}*{hmacB64}
```

- **encSalt / hmacSalt** — hex-encoded random PBKDF2 salts (empty for raw-bytes passwords)
- **ivB64 / encB64 / hmacB64** — base64url, no padding
- Encryption: AES-256-CBC with PKCS7 padding; key from PBKDF2-SHA1
- Integrity: HMAC-SHA256; key from PBKDF2-SHA1
- 8 `*`-separated fields; any other count is `IronError::InvalidFormat`

### Key derivation

String passwords → PBKDF2-SHA1(password, hex_salt, iterations) → key bytes.
Raw-bytes passwords → used directly as the key; salt stored as `""` in the token.

The HMAC is computed over the first 6 fields (`parts[..6].join("*")`) and verified
with constant-time comparison (`hmac::Mac::verify_slice`) before decryption.

### Public API surface

| Item | Purpose |
|---|---|
| `seal(object, password, options)` | Serialize + encrypt + MAC → token `String` |
| `unseal::<T>(token, password, options)` | Verify MAC + decrypt + deserialize → `T` |
| `unseal_with_map::<T>(token, map, options)` | Same but looks up password by ID from the token |
| `Password` enum | `Simple(PasswordValue)` or `WithId { id, encryption, integrity }` |
| `PasswordValue` enum | `Str(&str)` (PBKDF2 derived) or `Bytes(&[u8])` (raw key) |
| `SealOptions` | Encryption + integrity options, TTL, clock skew, clock offset |
| `PasswordMap<'a>` | `HashMap<&str, Password>` for rotation; key `"default"` used when token has no ID |

Default options (`SealOptions::default()`) match the JavaScript library exactly:
AES-256-CBC, SHA-256 HMAC, 256-bit salts, 1 PBKDF2 iteration, 60 s clock skew, no TTL.
