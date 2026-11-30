//! Unlocking the ledger.
//!
//! A random 32 byte key encrypts the database. That key is stored only
//! wrapped, in the vault file. With no security key, the wrap is under a key
//! derived from the passphrase with Argon2id. Once a key is added, every copy
//! needs the passphrase and the key's FIDO2 hmac-secret output, or one of them
//! with a recovery code, so the passphrase alone opens nothing. The
//! authenticator app is a second check the app enforces after unlocking.

pub mod recovery;
pub mod totp;
pub mod vault;

pub use vault::{KdfParams, Unlocked, Vault, VaultError};
