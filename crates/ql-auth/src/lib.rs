//! Unlocking the ledger.
//!
//! A random 32 byte key encrypts the database. That key is stored only
//! wrapped, in the vault file, under a key derived from the passphrase with
//! Argon2id. Each enrolled security key holds another copy, wrapped under
//! that key's FIDO2 hmac-secret output, so a touch of the key opens it. The
//! authenticator app is a second check the app enforces after either one.

pub mod recovery;
pub mod totp;
pub mod vault;

pub use vault::{KdfParams, Unlocked, Vault, VaultError};
