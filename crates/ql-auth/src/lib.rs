//! Unlocking the ledger.
//!
//! A random 32 byte key encrypts the database. That key is stored only
//! wrapped, in the vault file, under a key derived from the passphrase with
//! Argon2id. With a security key enrolled, the FIDO2 hmac-secret output is
//! mixed in too, so the passphrase alone cannot unwrap it. The authenticator
//! app is a second check the app enforces after the passphrase.

pub mod recovery;
pub mod totp;
pub mod vault;

pub use vault::{KdfParams, Unlocked, Vault, VaultError};
