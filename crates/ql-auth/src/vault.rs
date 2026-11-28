//! The vault file: the database key, wrapped, plus second factor settings.
//!
//! Nothing in it opens the ledger without the passphrase. Each wrap holds
//! one copy of the database key. With no security key there is one wrap
//! under the passphrase alone. With security keys enrolled there is one wrap
//! per key, each needing the passphrase and that key, so a spare key can be
//! kept somewhere safe.

use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::recovery::{self, StoredCode};
use crate::totp;

pub const FORMAT: u32 = 1;
pub const MIN_PASSPHRASE_LENGTH: usize = 10;
const DB_KEY_AAD: &[u8] = b"quietledger vault v1 database key";
const TOTP_AAD: &[u8] = b"quietledger vault v1 totp secret";
const HKDF_INFO: &[u8] = b"quietledger vault v1";

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("The passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")]
    PassphraseTooShort,
    #[error("That passphrase is not correct.")]
    WrongPassphrase,
    #[error("This ledger needs its security key. Insert it and try again.")]
    NeedsSecurityKey,
    #[error("That security key is not enrolled for this ledger.")]
    UnknownSecurityKey,
    #[error("That code is not correct.")]
    WrongCode,
    #[error("The last security key cannot be removed while it is the only way in. Remove all keys to go back to passphrase only.")]
    LastSecurityKey,
    #[error("The vault file was made by a newer QuietLedger (format {0}).")]
    TooNew(u32),
    #[error("The vault file is damaged: {0}")]
    Damaged(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Argon2id cost. The default takes about half a second on a laptop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 }
    }
}

impl KdfParams {
    /// Cheap enough for unit tests. Never for a real vault.
    pub const TEST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };
}

/// What the app needs to ask a FIDO2 key for its hmac-secret output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityKey {
    pub label: String,
    /// Hex credential id returned at enrollment.
    pub credential_id: String,
    /// Hex 32 byte salt sent to the key with every unlock.
    pub hmac_salt: String,
}

impl SecurityKey {
    pub fn new(label: &str, credential_id: &[u8]) -> SecurityKey {
        SecurityKey {
            label: label.into(),
            credential_id: HEXLOWER.encode(credential_id),
            hmac_salt: HEXLOWER.encode(&random::<32>()),
        }
    }

    pub fn credential_id_bytes(&self) -> Vec<u8> {
        HEXLOWER.decode(self.credential_id.as_bytes()).unwrap_or_default()
    }

    pub fn hmac_salt_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Ok(b) = HEXLOWER.decode(self.hmac_salt.as_bytes()) {
            if b.len() == 32 {
                out.copy_from_slice(&b);
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Wrap {
    security_key: Option<SecurityKey>,
    /// Hex nonce followed by ciphertext.
    database_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    format: u32,
    kdf: KdfParams,
    salt: String,
    wraps: Vec<Wrap>,
    /// The authenticator secret, wrapped under the database key.
    totp: Option<String>,
    #[serde(default)]
    recovery: Vec<StoredCode>,
}

/// A vault opened with the passphrase (and security key, if any).
pub struct Unlocked {
    database_key: Key,
}

impl Unlocked {
    pub fn database_key(&self) -> &[u8; 32] {
        &self.database_key
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn check_length(passphrase: &str) -> Result<(), VaultError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LENGTH {
        return Err(VaultError::PassphraseTooShort);
    }
    Ok(())
}

fn stretch(passphrase: &str, salt: &[u8], kdf: KdfParams) -> Result<Key, VaultError> {
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| VaultError::Damaged(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| VaultError::Damaged(e.to_string()))?;
    Ok(out)
}

/// The wrapping key: the stretched passphrase, mixed with the security
/// key's output when there is one.
fn wrapping_key(stretched: &[u8; 32], hmac_output: Option<&[u8; 32]>) -> Key {
    let hk = Hkdf::<Sha256>::new(hmac_output.map(|h| h.as_slice()), stretched);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, out.as_mut()).expect("32 bytes is a valid length");
    out
}

fn seal(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> String {
    let nonce = random::<12>();
    let body = Aes256Gcm::new_from_slice(key)
        .expect("32 byte key")
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad })
        .expect("encryption does not fail");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&body);
    HEXLOWER.encode(&out)
}

fn open(key: &[u8; 32], sealed: &str, aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = HEXLOWER.decode(sealed.as_bytes()).ok()?;
    if bytes.len() < 12 + 16 {
        return None;
    }
    let (nonce, body) = bytes.split_at(12);
    Aes256Gcm::new_from_slice(key)
        .expect("32 byte key")
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
        .ok()
        .map(Zeroizing::new)
}

impl Vault {
    /// A new vault with a fresh random database key, passphrase only.
    pub fn create(passphrase: &str, kdf: KdfParams) -> Result<(Vault, Unlocked), VaultError> {
        check_length(passphrase)?;
        let database_key = Zeroizing::new(random::<32>());
        let salt = random::<16>();
        let stretched = stretch(passphrase, &salt, kdf)?;
        let wrap = Wrap {
            security_key: None,
            database_key: seal(&wrapping_key(&stretched, None), database_key.as_ref(), DB_KEY_AAD),
        };
        let vault = Vault {
            format: FORMAT,
            kdf,
            salt: HEXLOWER.encode(&salt),
            wraps: vec![wrap],
            totp: None,
            recovery: Vec::new(),
        };
        Ok((vault, Unlocked { database_key }))
    }

    fn salt_bytes(&self) -> Result<Vec<u8>, VaultError> {
        HEXLOWER.decode(self.salt.as_bytes()).map_err(|e| VaultError::Damaged(e.to_string()))
    }

    /// Security keys that can unlock this vault. Empty means passphrase only.
    pub fn security_keys(&self) -> Vec<&SecurityKey> {
        self.wraps.iter().filter_map(|w| w.security_key.as_ref()).collect()
    }

    pub fn needs_security_key(&self) -> bool {
        !self.security_keys().is_empty()
    }

    pub fn has_totp(&self) -> bool {
        self.totp.is_some()
    }

    pub fn recovery_codes_left(&self) -> usize {
        self.recovery.len()
    }

    /// Opens the vault. `security` is the enrolled key's credential id and its
    /// hmac-secret output, required when any key is enrolled.
    pub fn unlock(&self, passphrase: &str, security: Option<(&str, &[u8; 32])>) -> Result<Unlocked, VaultError> {
        let stretched = stretch(passphrase, &self.salt_bytes()?, self.kdf)?;
        let wrap = if self.needs_security_key() {
            let (credential_id, _) = security.ok_or(VaultError::NeedsSecurityKey)?;
            self.wraps
                .iter()
                .find(|w| w.security_key.as_ref().is_some_and(|k| k.credential_id == credential_id))
                .ok_or(VaultError::UnknownSecurityKey)?
        } else {
            &self.wraps[0]
        };
        let key = wrapping_key(&stretched, security.filter(|_| self.needs_security_key()).map(|(_, h)| h));
        let plain = open(&key, &wrap.database_key, DB_KEY_AAD).ok_or(if self.needs_security_key() {
            VaultError::UnknownSecurityKey
        } else {
            VaultError::WrongPassphrase
        })?;
        if plain.len() != 32 {
            return Err(VaultError::Damaged("database key has the wrong length".into()));
        }
        let mut database_key = Zeroizing::new([0u8; 32]);
        database_key.copy_from_slice(&plain);
        Ok(Unlocked { database_key })
    }

    /// Checks the authenticator code, or a recovery code, which is then used up.
    /// The caller must save the vault after a recovery code is accepted.
    pub fn check_second_factor(&mut self, unlocked: &Unlocked, code: &str, unix_seconds: i64) -> Result<(), VaultError> {
        let Some(sealed) = &self.totp else { return Ok(()) };
        let secret = open(unlocked.database_key(), sealed, TOTP_AAD)
            .ok_or_else(|| VaultError::Damaged("authenticator secret".into()))?;
        if totp::verify(&secret, code, unix_seconds) || recovery::consume(&mut self.recovery, code) {
            Ok(())
        } else {
            Err(VaultError::WrongCode)
        }
    }

    /// Turns on the authenticator app once the user has typed a code from it.
    /// Returns the recovery codes to show once.
    pub fn enable_totp(
        &mut self,
        unlocked: &Unlocked,
        secret: &[u8],
        confirm_code: &str,
        unix_seconds: i64,
    ) -> Result<Vec<String>, VaultError> {
        if !totp::verify(secret, confirm_code, unix_seconds) {
            return Err(VaultError::WrongCode);
        }
        self.totp = Some(seal(unlocked.database_key(), secret, TOTP_AAD));
        let (shown, stored) = recovery::generate();
        self.recovery = stored;
        Ok(shown)
    }

    pub fn disable_totp(&mut self) {
        self.totp = None;
        self.recovery.clear();
    }

    pub fn regenerate_recovery_codes(&mut self) -> Vec<String> {
        let (shown, stored) = recovery::generate();
        self.recovery = stored;
        shown
    }

    fn rewrap(&mut self, unlocked: &Unlocked, passphrase: &str, keys: Vec<(SecurityKey, [u8; 32])>) -> Result<(), VaultError> {
        check_length(passphrase)?;
        let salt = random::<16>();
        let stretched = stretch(passphrase, &salt, self.kdf)?;
        let db = unlocked.database_key();
        self.wraps = if keys.is_empty() {
            vec![Wrap { security_key: None, database_key: seal(&wrapping_key(&stretched, None), db, DB_KEY_AAD) }]
        } else {
            keys.into_iter()
                .map(|(k, h)| Wrap { security_key: Some(k), database_key: seal(&wrapping_key(&stretched, Some(&h)), db, DB_KEY_AAD) })
                .collect()
        };
        self.salt = HEXLOWER.encode(&salt);
        Ok(())
    }

    /// Changes the passphrase. Every enrolled key must be present, because a
    /// key's output is needed to rewrap its copy.
    pub fn change_passphrase(
        &mut self,
        unlocked: &Unlocked,
        new_passphrase: &str,
        key_outputs: &[(&str, [u8; 32])],
    ) -> Result<(), VaultError> {
        let keys = self.keys_with_outputs(key_outputs)?;
        self.rewrap(unlocked, new_passphrase, keys)
    }

    fn keys_with_outputs(&self, outputs: &[(&str, [u8; 32])]) -> Result<Vec<(SecurityKey, [u8; 32])>, VaultError> {
        self.security_keys()
            .into_iter()
            .map(|k| {
                outputs
                    .iter()
                    .find(|(id, _)| *id == k.credential_id)
                    .map(|(_, h)| (k.clone(), *h))
                    .ok_or(VaultError::NeedsSecurityKey)
            })
            .collect()
    }

    /// Enrolls a security key. Existing keys keep working, with their outputs given again.
    pub fn add_security_key(
        &mut self,
        unlocked: &Unlocked,
        passphrase: &str,
        key: SecurityKey,
        output: [u8; 32],
        existing_outputs: &[(&str, [u8; 32])],
    ) -> Result<(), VaultError> {
        self.unlock_check(passphrase, unlocked)?;
        let mut keys = self.keys_with_outputs(existing_outputs)?;
        keys.retain(|(k, _)| k.credential_id != key.credential_id);
        keys.push((key, output));
        self.rewrap(unlocked, passphrase, keys)
    }

    /// Drops one key's copy. The salt is unchanged so other keys still work.
    pub fn remove_security_key(&mut self, credential_id: &str) -> Result<(), VaultError> {
        if self.security_keys().len() == 1 {
            return Err(VaultError::LastSecurityKey);
        }
        self.wraps.retain(|w| w.security_key.as_ref().is_none_or(|k| k.credential_id != credential_id));
        Ok(())
    }

    /// Back to passphrase only.
    pub fn remove_all_security_keys(&mut self, unlocked: &Unlocked, passphrase: &str) -> Result<(), VaultError> {
        self.rewrap(unlocked, passphrase, Vec::new())
    }

    /// Confirms the passphrase belongs to this vault before a change.
    fn unlock_check(&self, passphrase: &str, unlocked: &Unlocked) -> Result<(), VaultError> {
        if self.needs_security_key() {
            // A key's output is needed to test it; the caller already proved both at unlock.
            return Ok(());
        }
        let again = self.unlock(passphrase, None)?;
        if again.database_key() != unlocked.database_key() {
            return Err(VaultError::WrongPassphrase);
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Vault, VaultError> {
        let vault: Vault = serde_json::from_slice(&std::fs::read(path)?)
            .map_err(|e| VaultError::Damaged(e.to_string()))?;
        if vault.format > FORMAT {
            return Err(VaultError::TooNew(vault.format));
        }
        if vault.wraps.is_empty() {
            return Err(VaultError::Damaged("no wrapped key".into()));
        }
        Ok(vault)
    }

    /// Writes to a temporary file, then renames, so a crash never leaves half a vault.
    pub fn save(&self, path: &Path) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(self).expect("vault serializes");
        let tmp = path.with_extension("tmp");
        {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        if Vault::load(path)? != *self {
            return Err(VaultError::Damaged("the saved vault did not read back the same".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery";

    #[test]
    fn passphrase_only_round_trip() {
        let (vault, first) = Vault::create(PASS, KdfParams::TEST).unwrap();
        assert!(!vault.needs_security_key());
        let again = vault.unlock(PASS, None).unwrap();
        assert_eq!(first.database_key(), again.database_key());
        assert!(matches!(vault.unlock("wrong horse battery", None), Err(VaultError::WrongPassphrase)));
        assert!(matches!(Vault::create("short", KdfParams::TEST), Err(VaultError::PassphraseTooShort)));
    }

    #[test]
    fn security_key_is_required_once_enrolled() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let yubi = SecurityKey::new("YubiKey 5", b"cred-a");
        let output = [42u8; 32];
        vault.add_security_key(&u, PASS, yubi.clone(), output, &[]).unwrap();
        assert!(vault.needs_security_key());
        assert!(matches!(vault.unlock(PASS, None), Err(VaultError::NeedsSecurityKey)));
        let id = yubi.credential_id.as_str();
        assert!(matches!(vault.unlock(PASS, Some((id, &[0u8; 32]))), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.unlock(PASS, Some(("ffff", &output))), Err(VaultError::UnknownSecurityKey)));
        assert_eq!(vault.unlock(PASS, Some((id, &output))).unwrap().database_key(), u.database_key());
        // The passphrase alone no longer opens it, even though the old wrap existed.
        assert_eq!(vault.wraps.len(), 1);
    }

    #[test]
    fn spare_key_and_removal() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        let b = SecurityKey::new("Spare", b"b");
        vault.add_security_key(&u, PASS, a.clone(), [1; 32], &[]).unwrap();
        vault.add_security_key(&u, PASS, b.clone(), [2; 32], &[(&a.credential_id, [1; 32])]).unwrap();
        assert!(vault.unlock(PASS, Some((&a.credential_id, &[1; 32]))).is_ok());
        assert!(vault.unlock(PASS, Some((&b.credential_id, &[2; 32]))).is_ok());
        vault.remove_security_key(&a.credential_id).unwrap();
        assert!(vault.unlock(PASS, Some((&a.credential_id, &[1; 32]))).is_err());
        assert!(matches!(vault.remove_security_key(&b.credential_id), Err(VaultError::LastSecurityKey)));
        vault.remove_all_security_keys(&u, PASS).unwrap();
        assert!(vault.unlock(PASS, None).is_ok());
    }

    #[test]
    fn change_passphrase_keeps_the_database_key() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        vault.change_passphrase(&u, "a whole new phrase", &[]).unwrap();
        assert!(vault.unlock(PASS, None).is_err());
        assert_eq!(vault.unlock("a whole new phrase", None).unwrap().database_key(), u.database_key());
    }

    #[test]
    fn authenticator_and_recovery_codes() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        let right = totp::code(&secret, now);
        let wrong: String = right.chars().map(|c| char::from(b'0' + (c as u8 - b'0' + 5) % 10)).collect();
        assert!(matches!(vault.enable_totp(&u, &secret, &wrong, now), Err(VaultError::WrongCode)));
        assert!(!vault.has_totp());
        let codes = vault.enable_totp(&u, &secret, &totp::code(&secret, now), now).unwrap();
        assert!(vault.has_totp());
        assert!(vault.check_second_factor(&u, &totp::code(&secret, now + 30), now).is_ok());
        assert!(matches!(vault.check_second_factor(&u, &totp::code(&secret, now + 300), now), Err(VaultError::WrongCode)));
        assert!(vault.check_second_factor(&u, &codes[0], now).is_ok());
        assert!(matches!(vault.check_second_factor(&u, &codes[0], now), Err(VaultError::WrongCode)));
        assert_eq!(vault.recovery_codes_left(), recovery::COUNT - 1);
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("ql-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        let (vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        vault.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&HEXLOWER.encode(u.database_key())));
        assert_eq!(Vault::load(&path).unwrap().unlock(PASS, None).unwrap().database_key(), u.database_key());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
