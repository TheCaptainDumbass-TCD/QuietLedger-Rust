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
use hmac::{Hmac, Mac};
use rand::Rng;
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
const SEAL_HKDF_INFO: &[u8] = b"quietledger vault v1 seal";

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
    #[error("The vault file was changed outside QuietLedger, so it is refused. Put back the vault.json from a copy of the data folder, or restore from a backup.")]
    Tampered,
    #[error("The authenticator app is already on. Turn it off with a code from it first.")]
    TotpAlreadyOn,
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
    /// The wrap uses the output the key gives after checking its PIN. Keys
    /// added before 1.1.4 used the output made without the PIN and are dropped.
    /// Left out when false, so a vault sealed before the field existed still matches its seal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pin_verified: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl SecurityKey {
    pub fn new(label: &str, credential_id: &[u8]) -> SecurityKey {
        SecurityKey {
            label: label.into(),
            credential_id: HEXLOWER.encode(credential_id),
            hmac_salt: HEXLOWER.encode(&random::<32>()),
            pin_verified: true,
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
    /// The last authenticator time step accepted, so a code works only once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_step: Option<i64>,
    /// HMAC over everything above, keyed from the database key, so the second
    /// factor settings cannot be edited or removed outside the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal: Option<String>,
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

    /// True when a security key opened the vault.
    pub fn by_security_key(&self) -> bool {
        self.by_security_key
    }
}

fn random<const N: usize>() -> [u8; N] {
    rand::rngs::OsRng.gen()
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

fn seal_mac(database_key: &[u8; 32]) -> Hmac<Sha256> {
    let hk = Hkdf::<Sha256>::new(None, database_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(SEAL_HKDF_INFO, key.as_mut()).expect("32 bytes is a valid length");
    <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("any key length")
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
        let mut vault = Vault {
            format: FORMAT,
            kdf,
            salt: HEXLOWER.encode(&salt),
            wraps: vec![wrap],
            totp: None,
            recovery: Vec::new(),
            last_step: None,
            seal: None,
        };
        let unlocked = Unlocked { database_key, by_security_key: false };
        vault.reseal(&unlocked);
        Ok((vault, unlocked))
    }

    fn sealed_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(&self.format, &self.kdf, &self.salt, &self.wraps, &self.totp, &self.recovery, &self.last_step))
            .expect("vault serializes")
    }

    /// Signs the current settings with the database key. Every change calls this.
    pub fn reseal(&mut self, unlocked: &Unlocked) {
        let mut mac = seal_mac(unlocked.database_key());
        mac.update(&self.sealed_bytes());
        self.seal = Some(HEXLOWER.encode(&mac.finalize().into_bytes()));
    }

    /// `Ok(true)` when the seal matches, `Ok(false)` for a vault from before seals,
    /// which the caller must refuse if the database says it was sealed before.
    pub fn check_seal(&self, unlocked: &Unlocked) -> Result<bool, VaultError> {
        let Some(tag) = &self.seal else { return Ok(false) };
        let tag = HEXLOWER.decode(tag.as_bytes()).map_err(|_| VaultError::Tampered)?;
        let mut mac = seal_mac(unlocked.database_key());
        mac.update(&self.sealed_bytes());
        mac.verify_slice(&tag).map_err(|_| VaultError::Tampered)?;
        Ok(true)
    }

    pub fn seal_tag(&self) -> Option<&str> {
        self.seal.as_deref()
    }

    /// Drops keys added before unlocking needed the key's PIN. Returns how many.
    pub fn drop_keys_without_pin(&mut self, unlocked: &Unlocked) -> usize {
        let before = self.wraps.len();
        self.wraps.retain(|w| w.security_key.as_ref().is_none_or(|k| k.pin_verified));
        let dropped = before - self.wraps.len();
        if dropped > 0 {
            self.reseal(unlocked);
        }
        dropped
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
            .find_map(|w| {
                w.security_key
                    .as_ref()
                    .filter(|k| k.pin_verified && k.credential_id_bytes() == credential_id)
                    .map(|k| (k, w))
            })
            .ok_or(VaultError::UnknownSecurityKey)?;
        let plain = open(&security_key_key(key, output), &wrap.database_key, DB_KEY_AAD)
            .ok_or(VaultError::UnknownSecurityKey)?;
        Ok(Unlocked { database_key: database_key_from(&plain)?, by_security_key: true })
    }

    /// Checks the authenticator code, or a recovery code, which is then used up.
    /// A code is accepted once only. The caller must save the vault afterward.
    pub fn check_second_factor(&mut self, unlocked: &Unlocked, code: &str, unix_seconds: i64) -> Result<(), VaultError> {
        self.check_seal(unlocked)?;
        let Some(sealed) = &self.totp else { return Ok(()) };
        let secret = open(unlocked.database_key(), sealed, TOTP_AAD)
            .ok_or_else(|| VaultError::Damaged("authenticator secret".into()))?;
        let fresh = totp::verify_step(&secret, code, unix_seconds).filter(|step| self.last_step.is_none_or(|last| *step > last));
        if let Some(step) = fresh {
            self.last_step = Some(step);
        } else if !recovery::consume(&mut self.recovery, code) {
            return Err(VaultError::WrongCode);
        }
        self.reseal(unlocked);
        Ok(())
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
        if self.totp.is_some() {
            return Err(VaultError::TotpAlreadyOn);
        }
        let step = totp::verify_step(secret, confirm_code, unix_seconds).ok_or(VaultError::WrongCode)?;
        self.totp = Some(seal(unlocked.database_key(), secret, TOTP_AAD));
        self.last_step = Some(step);
        let (shown, stored) = recovery::generate();
        self.recovery = stored;
        self.reseal(unlocked);
        Ok(shown)
    }

    /// The caller checks a current code first.
    pub fn disable_totp(&mut self, unlocked: &Unlocked) {
        self.totp = None;
        self.recovery.clear();
        self.last_step = None;
        self.reseal(unlocked);
    }

    /// The caller checks a current code first.
    pub fn regenerate_recovery_codes(&mut self, unlocked: &Unlocked) -> Vec<String> {
        let (shown, stored) = recovery::generate();
        self.recovery = stored;
        self.reseal(unlocked);
        shown
    }

    /// Makes a new database key and wraps it under `passphrase` and under each
    /// key in `keep`, given as credential id and hmac-secret output. Keys not in
    /// `keep` are dropped. The caller has already checked the user's passphrase
    /// or key PIN, and must re-encrypt the database with the returned key.
    pub fn rotate(&self, unlocked: &Unlocked, passphrase: &str, keep: &[(&[u8], &[u8; 32])]) -> Result<(Vault, Unlocked), VaultError> {
        check_length(passphrase)?;
        let database_key = Zeroizing::new(random::<32>());
        let salt = random::<16>();
        let stretched = stretch(passphrase, &salt, self.kdf)?;
        let mut wraps = vec![Wrap {
            security_key: None,
            database_key: seal(&passphrase_key(&stretched), database_key.as_ref(), DB_KEY_AAD),
        }];
        for (id, output) in keep {
            if self.unlock_with_key(id, output)?.database_key() != unlocked.database_key() {
                return Err(VaultError::UnknownSecurityKey);
            }
            let key = self.security_keys().into_iter().find(|k| k.credential_id_bytes() == *id).cloned();
            let key = key.ok_or(VaultError::UnknownSecurityKey)?;
            wraps.push(Wrap { database_key: seal(&security_key_key(&key, output), database_key.as_ref(), DB_KEY_AAD), security_key: Some(key) });
        }
        let totp = match &self.totp {
            Some(sealed) => {
                let secret = open(unlocked.database_key(), sealed, TOTP_AAD)
                    .ok_or_else(|| VaultError::Damaged("authenticator secret".into()))?;
                Some(seal(&database_key, &secret, TOTP_AAD))
            }
            None => None,
        };
        let mut vault = Vault { salt: HEXLOWER.encode(&salt), wraps, totp, seal: None, ..self.clone() };
        let rotated = Unlocked { database_key, by_security_key: unlocked.by_security_key };
        vault.reseal(&rotated);
        Ok((vault, rotated))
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
        self.reseal(unlocked);
        Ok(())
    }

    pub fn confirm_passphrase(&self, unlocked: &Unlocked, passphrase: &str) -> Result<(), VaultError> {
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
        let tmp = path.with_extension(format!("{}.tmp", path.extension().and_then(|e| e.to_str()).unwrap_or("vault")));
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
    /// Made-up passphrase of tests/fixtures/vault-1.1.3.json.
    const FIXTURE_PASS: &str = "fixture passphrase 113";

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
    fn rotating_keeps_only_the_touched_keys_and_changes_the_database_key() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        let b = SecurityKey::new("Spare", b"b");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        vault.add_security_key(&u, PASS, b.clone(), &[2; 32]).unwrap();
        let old = vault.clone();
        let b_id = b.credential_id_bytes();
        let (new, r) = vault.rotate(&u, PASS, &[(b_id.as_slice(), &[2; 32])]).unwrap();
        assert_ne!(r.database_key(), u.database_key());
        assert!(matches!(new.unlock_with_key(&a.credential_id_bytes(), &[1; 32]), Err(VaultError::UnknownSecurityKey)));
        assert_eq!(new.unlock_with_key(&b_id, &[2; 32]).unwrap().database_key(), r.database_key());
        assert_eq!(new.unlock(PASS).unwrap().database_key(), r.database_key());
        assert!(new.check_seal(&r).unwrap());
        // An old copy of the vault still gives only the old key, which no longer opens the database.
        assert_eq!(old.unlock_with_key(&a.credential_id_bytes(), &[1; 32]).unwrap().database_key(), u.database_key());
    }

    #[test]
    fn keys_added_without_the_pin_no_longer_unlock_and_are_dropped() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let mut old = SecurityKey::new("Old", b"old");
        old.pin_verified = false;
        let new = SecurityKey::new("New", b"new");
        vault.add_security_key(&u, PASS, old.clone(), &[1; 32]).unwrap();
        vault.add_security_key(&u, PASS, new.clone(), &[2; 32]).unwrap();
        assert!(matches!(vault.unlock_with_key(&old.credential_id_bytes(), &[1; 32]), Err(VaultError::UnknownSecurityKey)));
        assert!(vault.unlock_with_key(&new.credential_id_bytes(), &[2; 32]).is_ok());
        assert_eq!(vault.drop_keys_without_pin(&u), 1);
        assert_eq!(vault.security_keys().len(), 1);
        assert!(vault.check_seal(&u).unwrap());
        assert_eq!(vault.drop_keys_without_pin(&u), 0);
        let json = serde_json::to_string(&old).unwrap().replace(",\"pin_verified\":false", "");
        assert!(!serde_json::from_str::<SecurityKey>(&json).unwrap().pin_verified, "a key from an older vault reads as added without the PIN");
    }

    #[test]
    fn a_vault_sealed_by_1_1_3_still_matches_its_seal() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-1.1.3.json");
        let vault = Vault::load(&path).unwrap();
        let u = vault.unlock(FIXTURE_PASS).unwrap();
        assert!(vault.check_seal(&u).unwrap(), "a vault sealed by 1.1.3 must not read as edited");
        assert_eq!(vault.security_keys().len(), 1);
        assert!(!vault.security_keys()[0].pin_verified);
        assert!(matches!(vault.unlock_with_key(b"fixture-key", &[7; 32]), Err(VaultError::UnknownSecurityKey)));
    }

    #[test]
    fn rotating_refuses_a_wrong_key_output() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let a = SecurityKey::new("Main", b"a");
        vault.add_security_key(&u, PASS, a.clone(), &[1; 32]).unwrap();
        let id = a.credential_id_bytes();
        assert!(matches!(vault.rotate(&u, PASS, &[(id.as_slice(), &[9; 32])]), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.rotate(&u, "short", &[]), Err(VaultError::PassphraseTooShort)));
    }

    #[test]
    fn a_new_passphrase_shuts_out_an_old_copy_of_the_vault() {
        let (vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let old = vault.clone();
        let (new, r) = vault.rotate(&u, "a whole new phrase", &[]).unwrap();
        assert!(new.unlock(PASS).is_err());
        assert_eq!(new.unlock("a whole new phrase").unwrap().database_key(), r.database_key());
        assert_ne!(old.unlock(PASS).unwrap().database_key(), r.database_key());
    }

    #[test]
    fn rotating_keeps_the_authenticator() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        vault.enable_totp(&u, &secret, &totp::code(&secret, now), now).unwrap();
        let (mut new, r) = vault.rotate(&u, PASS, &[]).unwrap();
        assert!(new.check_second_factor(&r, &totp::code(&secret, now + 30), now + 30).is_ok());
    }

    #[test]
    fn editing_the_second_factor_settings_is_refused() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        vault.enable_totp(&u, &secret, &totp::code(&secret, now), now).unwrap();
        assert!(vault.check_seal(&u).unwrap());

        let mut removed = vault.clone();
        removed.totp = None;
        assert!(matches!(removed.check_seal(&u), Err(VaultError::Tampered)));
        assert!(matches!(removed.check_second_factor(&u, "", now), Err(VaultError::Tampered)));

        let mut forged = vault.clone();
        forged.recovery.push(forged.recovery[0].clone());
        assert!(matches!(forged.check_seal(&u), Err(VaultError::Tampered)));

        let mut unsealed = vault.clone();
        unsealed.seal = None;
        assert!(!unsealed.check_seal(&u).unwrap(), "a vault from before seals reads as unsealed");
        let (_, other) = Vault::create(PASS, KdfParams::TEST).unwrap();
        assert!(matches!(vault.check_seal(&other), Err(VaultError::Tampered)));
    }

    #[test]
    fn a_new_authenticator_cannot_replace_the_current_one() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let first = totp::generate_secret();
        let now = 1_800_000_000;
        let codes = vault.enable_totp(&u, &first, &totp::code(&first, now), now).unwrap();
        let before = vault.clone();
        let second = totp::generate_secret();
        assert!(matches!(vault.enable_totp(&u, &second, &totp::code(&second, now), now), Err(VaultError::TotpAlreadyOn)));
        assert_eq!(vault, before);
        assert!(vault.check_second_factor(&u, &codes[1], now).is_ok());
    }

    #[test]
    fn a_code_works_only_once() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        vault.enable_totp(&u, &secret, &totp::code(&secret, now), now).unwrap();
        assert!(matches!(vault.check_second_factor(&u, &totp::code(&secret, now), now), Err(VaultError::WrongCode)));
        let next = totp::code(&secret, now + 30);
        assert!(vault.check_second_factor(&u, &next, now + 30).is_ok());
        assert!(matches!(vault.check_second_factor(&u, &next, now + 30), Err(VaultError::WrongCode)));
        assert!(vault.check_seal(&u).unwrap());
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
