//! The vault file: the database key, wrapped, plus second factor settings.
//!
//! Each wrap holds one copy of the database key. There is always one wrap
//! under the passphrase. Each enrolled security key adds a wrap under that
//! key's hmac-secret output alone, so a touch of the key opens the ledger and
//! the passphrase stays as the way in when a key is lost.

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
const KEY_HKDF_INFO: &[u8] = b"quietledger vault v1 security key";

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("The passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")]
    PassphraseTooShort,
    #[error("That passphrase is not correct.")]
    WrongPassphrase,
    #[error("That security key is not enrolled for this ledger.")]
    UnknownSecurityKey,
    #[error("That code is not correct.")]
    WrongCode,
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

/// A vault opened with the passphrase or a security key.
pub struct Unlocked {
    database_key: Key,
    by_security_key: bool,
}

impl Unlocked {
    pub fn database_key(&self) -> &[u8; 32] {
        &self.database_key
    }

    /// True when a security key opened the vault, which allows a new passphrase
    /// without the old one.
    pub fn by_security_key(&self) -> bool {
        self.by_security_key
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

/// The wrapping key for the passphrase copy.
fn passphrase_key(stretched: &[u8; 32]) -> Key {
    let hk = Hkdf::<Sha256>::new(None, stretched);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, out.as_mut()).expect("32 bytes is a valid length");
    out
}

/// The wrapping key for one security key's copy, from its hmac-secret output.
fn security_key_key(key: &SecurityKey, output: &[u8; 32]) -> Key {
    let hk = Hkdf::<Sha256>::new(Some(&key.hmac_salt_bytes()), output);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(KEY_HKDF_INFO, out.as_mut()).expect("32 bytes is a valid length");
    out
}

fn database_key_from(plain: &[u8]) -> Result<Key, VaultError> {
    if plain.len() != 32 {
        return Err(VaultError::Damaged("database key has the wrong length".into()));
    }
    let mut database_key = Zeroizing::new([0u8; 32]);
    database_key.copy_from_slice(plain);
    Ok(database_key)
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
            database_key: seal(&passphrase_key(&stretched), database_key.as_ref(), DB_KEY_AAD),
        };
        let vault = Vault {
            format: FORMAT,
            kdf,
            salt: HEXLOWER.encode(&salt),
            wraps: vec![wrap],
            totp: None,
            recovery: Vec::new(),
        };
        Ok((vault, Unlocked { database_key, by_security_key: false }))
    }

    fn salt_bytes(&self) -> Result<Vec<u8>, VaultError> {
        HEXLOWER.decode(self.salt.as_bytes()).map_err(|e| VaultError::Damaged(e.to_string()))
    }

    /// Security keys that can unlock this vault, besides the passphrase.
    pub fn security_keys(&self) -> Vec<&SecurityKey> {
        self.wraps.iter().filter_map(|w| w.security_key.as_ref()).collect()
    }

    pub fn has_security_keys(&self) -> bool {
        !self.security_keys().is_empty()
    }

    pub fn has_totp(&self) -> bool {
        self.totp.is_some()
    }

    pub fn recovery_codes_left(&self) -> usize {
        self.recovery.len()
    }

    fn passphrase_wrap(&self) -> Result<&Wrap, VaultError> {
        self.wraps
            .iter()
            .find(|w| w.security_key.is_none())
            .ok_or_else(|| VaultError::Damaged("no passphrase copy".into()))
    }

    /// Opens the vault with the passphrase.
    pub fn unlock(&self, passphrase: &str) -> Result<Unlocked, VaultError> {
        let stretched = stretch(passphrase, &self.salt_bytes()?, self.kdf)?;
        let plain = open(&passphrase_key(&stretched), &self.passphrase_wrap()?.database_key, DB_KEY_AAD)
            .ok_or(VaultError::WrongPassphrase)?;
        Ok(Unlocked { database_key: database_key_from(&plain)?, by_security_key: false })
    }

    /// Opens the vault with an enrolled key's credential id and hmac-secret output.
    pub fn unlock_with_key(&self, credential_id: &[u8], output: &[u8; 32]) -> Result<Unlocked, VaultError> {
        let (key, wrap) = self
            .wraps
            .iter()
            .find_map(|w| w.security_key.as_ref().filter(|k| k.credential_id_bytes() == credential_id).map(|k| (k, w)))
            .ok_or(VaultError::UnknownSecurityKey)?;
        let plain = open(&security_key_key(key, output), &wrap.database_key, DB_KEY_AAD)
            .ok_or(VaultError::UnknownSecurityKey)?;
        Ok(Unlocked { database_key: database_key_from(&plain)?, by_security_key: true })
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

    /// Sets a new passphrase. The old one is needed unless a security key
    /// opened the vault. Security keys keep working.
    pub fn change_passphrase(&mut self, unlocked: &Unlocked, current: &str, new_passphrase: &str) -> Result<(), VaultError> {
        if !unlocked.by_security_key() {
            self.confirm_passphrase(unlocked, current)?;
        }
        check_length(new_passphrase)?;
        let salt = random::<16>();
        let stretched = stretch(new_passphrase, &salt, self.kdf)?;
        let wrap = Wrap { security_key: None, database_key: seal(&passphrase_key(&stretched), unlocked.database_key(), DB_KEY_AAD) };
        self.wraps.retain(|w| w.security_key.is_some());
        self.wraps.insert(0, wrap);
        self.salt = HEXLOWER.encode(&salt);
        Ok(())
    }

    /// Enrolls a security key. Adding a way in always needs the passphrase.
    pub fn add_security_key(
        &mut self,
        unlocked: &Unlocked,
        passphrase: &str,
        key: SecurityKey,
        output: &[u8; 32],
    ) -> Result<(), VaultError> {
        self.confirm_passphrase(unlocked, passphrase)?;
        let wrap = Wrap {
            database_key: seal(&security_key_key(&key, output), unlocked.database_key(), DB_KEY_AAD),
            security_key: Some(key),
        };
        let id = wrap.security_key.as_ref().map(|k| k.credential_id.clone());
        self.wraps.retain(|w| w.security_key.as_ref().map(|k| &k.credential_id) != id.as_ref());
        self.wraps.push(wrap);
        Ok(())
    }

    /// Drops one key's copy. The passphrase and other keys keep working.
    pub fn remove_security_key(&mut self, credential_id: &str) -> Result<(), VaultError> {
        let before = self.wraps.len();
        self.wraps.retain(|w| w.security_key.as_ref().is_none_or(|k| k.credential_id != credential_id));
        if self.wraps.len() == before {
            return Err(VaultError::UnknownSecurityKey);
        }
        Ok(())
    }

    fn confirm_passphrase(&self, unlocked: &Unlocked, passphrase: &str) -> Result<(), VaultError> {
        if self.unlock(passphrase)?.database_key() != unlocked.database_key() {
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
        vault.passphrase_wrap()?;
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
        assert!(!vault.has_security_keys());
        let again = vault.unlock(PASS).unwrap();
        assert_eq!(first.database_key(), again.database_key());
        assert!(!again.by_security_key());
        assert!(matches!(vault.unlock("wrong horse battery"), Err(VaultError::WrongPassphrase)));
        assert!(matches!(Vault::create("short", KdfParams::TEST), Err(VaultError::PassphraseTooShort)));
    }

    #[test]
    fn a_key_opens_it_alone_and_the_passphrase_still_works() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let yubi = SecurityKey::new("YubiKey 5", b"cred-a");
        let output = [42u8; 32];
        assert!(matches!(
            vault.add_security_key(&u, "wrong horse battery", yubi.clone(), &output),
            Err(VaultError::WrongPassphrase)
        ));
        assert!(!vault.has_security_keys());
        vault.add_security_key(&u, PASS, yubi.clone(), &output).unwrap();
        assert!(vault.has_security_keys());
        let id = yubi.credential_id_bytes();
        let id = id.as_slice();
        let by_key = vault.unlock_with_key(id, &output).unwrap();
        assert_eq!(by_key.database_key(), u.database_key());
        assert!(by_key.by_security_key());
        assert!(matches!(vault.unlock_with_key(id, &[0u8; 32]), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.unlock_with_key(b"zz", &output), Err(VaultError::UnknownSecurityKey)));
        assert_eq!(vault.unlock(PASS).unwrap().database_key(), u.database_key());
        assert!(matches!(vault.unlock("wrong horse battery"), Err(VaultError::WrongPassphrase)));
    }

    #[test]
    fn spare_key_and_removal() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        let b = SecurityKey::new("Spare", b"b");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        vault.add_security_key(&u, PASS, b.clone(), &[2; 32]).unwrap();
        assert_eq!(vault.security_keys().len(), 2);
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).is_ok());
        assert!(vault.unlock_with_key(&b.credential_id_bytes(), &[2; 32]).is_ok());
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[2; 32]).is_err());
        vault.remove_security_key(&a.credential_id).unwrap();
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).is_err());
        assert!(vault.unlock_with_key(&b.credential_id_bytes(), &[2; 32]).is_ok());
        assert!(matches!(vault.remove_security_key(&a.credential_id), Err(VaultError::UnknownSecurityKey)));
        vault.remove_security_key(&b.credential_id).unwrap();
        assert!(!vault.has_security_keys());
        assert!(vault.unlock(PASS).is_ok());
    }

    #[test]
    fn adding_the_same_key_again_replaces_it() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        let again = SecurityKey::new("Main again", b"a");
        vault.add_security_key(&u, PASS, again.clone(), &[3; 32]).unwrap();
        assert_eq!(vault.security_keys().len(), 1);
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[3; 32]).is_ok());
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).is_err());
    }

    #[test]
    fn change_passphrase_keeps_the_database_key_and_the_keys() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        assert!(matches!(
            vault.change_passphrase(&u, "wrong horse battery", "a whole new phrase"),
            Err(VaultError::WrongPassphrase)
        ));
        vault.change_passphrase(&u, PASS, "a whole new phrase").unwrap();
        assert!(vault.unlock(PASS).is_err());
        assert_eq!(vault.unlock("a whole new phrase").unwrap().database_key(), u.database_key());
        assert!(vault.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).is_ok());
    }

    #[test]
    fn a_key_can_reset_a_forgotten_passphrase() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        let by_key = vault.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).unwrap();
        vault.change_passphrase(&by_key, "", "a whole new phrase").unwrap();
        assert_eq!(vault.unlock("a whole new phrase").unwrap().database_key(), u.database_key());
        assert!(matches!(vault.change_passphrase(&by_key, "", "short"), Err(VaultError::PassphraseTooShort)));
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
        assert_eq!(Vault::load(&path).unwrap().unlock(PASS).unwrap().database_key(), u.database_key());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
