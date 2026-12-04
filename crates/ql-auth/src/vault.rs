//! The vault file: the database key, wrapped, plus second factor settings.
//!
//! Each wrap holds one copy of the database key. With no security key there
//! is one wrap under the passphrase. Once a key is added, no copy opens with
//! the passphrase alone. Each key's wrap needs the passphrase and the output
//! the key gives after checking its PIN. A random recovery key, wrapped under
//! each recovery code, stands in for either one: the passphrase and a code
//! open the ledger when a key is lost, and a key and a code open it when the
//! passphrase is forgotten.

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

pub const FORMAT: u32 = 2;
/// A vault with no security key keeps the format that 1.1.4 and earlier read.
const PLAIN_FORMAT: u32 = 1;
pub const MIN_PASSPHRASE_LENGTH: usize = 10;
const DB_KEY_AAD: &[u8] = b"quietledger vault v1 database key";
const TOTP_AAD: &[u8] = b"quietledger vault v1 totp secret";
const HKDF_INFO: &[u8] = b"quietledger vault v1";
const RECOVERY_KEY_AAD: &[u8] = b"quietledger vault v2 recovery key";
const PAIRED_HKDF_INFO: &[u8] = b"quietledger vault v2 passphrase and security key";
const KEY_RECOVERY_HKDF_INFO: &[u8] = b"quietledger vault v2 security key and recovery key";
const PASSPHRASE_RECOVERY_HKDF_INFO: &[u8] = b"quietledger vault v2 passphrase and recovery key";
const CODE_HKDF_INFO: &[u8] = b"quietledger vault v2 recovery code";
const SEAL_HKDF_INFO: &[u8] = b"quietledger vault v1 seal";

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("The passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")]
    PassphraseTooShort,
    #[error("That passphrase is not correct.")]
    WrongPassphrase,
    #[error("The passphrase is not correct for this security key.")]
    WrongPassphraseOrKey,
    #[error("This ledger needs your security key as well as the passphrase. If the key is lost, use a recovery code.")]
    NeedsKey,
    #[error("This ledger has no recovery codes for a lost key or a forgotten passphrase.")]
    NoRecovery,
    #[error("The first security key is added with a change of the database key.")]
    FirstKey,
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
    /// The copy needs the passphrase and the key's output together. Keys added
    /// before 1.1.5 opened the ledger without the passphrase.
    #[serde(default, skip_serializing_if = "is_false")]
    paired: bool,
    /// Another copy under the key's output and the recovery key, for a forgotten passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<String>,
}

impl Wrap {
    fn passphrase(p: &Key, database_key: &[u8; 32]) -> Wrap {
        Wrap { security_key: None, database_key: seal(p, database_key, DB_KEY_AAD), paired: false, recovery: None }
    }

    fn key(p: &Key, q: &Key, key: SecurityKey, output: &[u8; 32], database_key: &[u8; 32]) -> Wrap {
        Wrap {
            database_key: seal(&paired_key(p, &key, output), database_key, DB_KEY_AAD),
            recovery: Some(seal(&key_recovery_key(q, &key, output), database_key, DB_KEY_AAD)),
            paired: true,
            security_key: Some(key),
        }
    }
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
    /// With a security key added: the recovery key, wrapped under the database key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_key: Option<String>,
    /// With a security key added: the database key under the passphrase and the recovery key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passphrase_recovery: Option<String>,
    /// HMAC over everything above, keyed from the database key, so the second
    /// factor settings cannot be edited or removed outside the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal: Option<String>,
}

/// An opened vault.
pub struct Unlocked {
    database_key: Key,
    by_security_key: bool,
}

impl Unlocked {
    pub fn database_key(&self) -> &[u8; 32] {
        &self.database_key
    }

    /// True when a security key helped open the vault.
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

/// Above these the vault file is damaged or hostile, and deriving would hang or exhaust memory.
const MAX_KDF_MEMORY_KIB: u32 = 4 * 1024 * 1024;
const MAX_KDF_ITERATIONS: u32 = 64;
const MAX_KDF_PARALLELISM: u32 = 16;

fn stretch(passphrase: &str, salt: &[u8], kdf: KdfParams) -> Result<Key, VaultError> {
    if kdf.memory_kib > MAX_KDF_MEMORY_KIB || kdf.iterations > MAX_KDF_ITERATIONS || kdf.parallelism > MAX_KDF_PARALLELISM {
        return Err(VaultError::Damaged("the key derivation settings are out of range".into()));
    }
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

fn derive(salt: Option<&[u8]>, parts: &[&[u8]], info: &[u8]) -> Key {
    let mut ikm = Zeroizing::new(Vec::new());
    for part in parts {
        ikm.extend_from_slice(part);
    }
    let hk = Hkdf::<Sha256>::new(salt, &ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut()).expect("32 bytes is a valid length");
    out
}

/// The wrapping key for one security key's copy: the passphrase and the key's output.
fn paired_key(p: &Key, key: &SecurityKey, output: &[u8; 32]) -> Key {
    derive(Some(&key.hmac_salt_bytes()), &[&p[..], output], PAIRED_HKDF_INFO)
}

/// The wrapping key for a forgotten passphrase: the key's output and the recovery key.
fn key_recovery_key(q: &Key, key: &SecurityKey, output: &[u8; 32]) -> Key {
    derive(Some(&key.hmac_salt_bytes()), &[output, &q[..]], KEY_RECOVERY_HKDF_INFO)
}

/// The wrapping key for a lost security key: the passphrase and the recovery key.
fn passphrase_recovery_key(p: &Key, q: &Key) -> Key {
    derive(None, &[&p[..], &q[..]], PASSPHRASE_RECOVERY_HKDF_INFO)
}

/// The wrapping key of the recovery key under one recovery code.
fn code_key(code: &str) -> Key {
    derive(None, &[recovery::normalize(code).as_bytes()], CODE_HKDF_INFO)
}

fn seal_mac(database_key: &[u8; 32]) -> Hmac<Sha256> {
    let hk = Hkdf::<Sha256>::new(None, database_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(SEAL_HKDF_INFO, key.as_mut()).expect("32 bytes is a valid length");
    <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("any key length")
}

fn key_from(plain: &[u8]) -> Result<Key, VaultError> {
    if plain.len() != 32 {
        return Err(VaultError::Damaged("a key has the wrong length".into()));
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
        let p = passphrase_key(&*stretch(passphrase, &salt, kdf)?);
        let mut vault = Vault {
            format: PLAIN_FORMAT,
            kdf,
            salt: HEXLOWER.encode(&salt),
            wraps: vec![Wrap::passphrase(&p, &database_key)],
            totp: None,
            recovery: Vec::new(),
            last_step: None,
            recovery_key: None,
            passphrase_recovery: None,
            seal: None,
        };
        let unlocked = Unlocked { database_key, by_security_key: false };
        vault.reseal(&unlocked);
        Ok((vault, unlocked))
    }

    /// What the seal covers. A vault with no security key gives the same bytes
    /// as 1.1.4, so its seal still matches.
    fn sealed_bytes(&self) -> Vec<u8> {
        let base = (&self.format, &self.kdf, &self.salt, &self.wraps, &self.totp, &self.recovery, &self.last_step);
        if self.recovery_key.is_none() && self.passphrase_recovery.is_none() {
            serde_json::to_vec(&base)
        } else {
            serde_json::to_vec(&(base, &self.recovery_key, &self.passphrase_recovery))
        }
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

    /// True once a security key is added, so the passphrase alone opens nothing.
    pub fn is_keyed(&self) -> bool {
        self.recovery_key.is_some()
    }

    /// A vault from before 1.1.5 with security keys. Those keys opened the
    /// ledger without the passphrase, so they are removed with a change of the
    /// database key.
    pub fn has_old_keys(&self) -> bool {
        !self.is_keyed() && self.has_security_keys()
    }

    fn salt_bytes(&self) -> Result<Vec<u8>, VaultError> {
        HEXLOWER.decode(self.salt.as_bytes()).map_err(|e| VaultError::Damaged(e.to_string()))
    }

    fn passphrase_secret(&self, passphrase: &str) -> Result<Key, VaultError> {
        Ok(passphrase_key(&*stretch(passphrase, &self.salt_bytes()?, self.kdf)?))
    }

    /// Security keys that can unlock this vault, together with the passphrase.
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

    /// The wrap of an enrolled key that needs the passphrase with it.
    fn key_wrap(&self, credential_id: &[u8]) -> Result<(&SecurityKey, &Wrap), VaultError> {
        self.wraps
            .iter()
            .find_map(|w| {
                w.security_key
                    .as_ref()
                    .filter(|k| w.paired && k.pin_verified && k.credential_id_bytes() == credential_id)
                    .map(|k| (k, w))
            })
            .ok_or(VaultError::UnknownSecurityKey)
    }

    fn recovery_secret(&self, unlocked: &Unlocked) -> Result<Option<Key>, VaultError> {
        let Some(sealed) = &self.recovery_key else { return Ok(None) };
        let plain = open(unlocked.database_key(), sealed, RECOVERY_KEY_AAD)
            .ok_or_else(|| VaultError::Damaged("recovery key".into()))?;
        Ok(Some(key_from(&plain)?))
    }

    /// The recovery key from a recovery code. The code is not used up here.
    fn recovery_from_code(&self, code: &str) -> Result<Key, VaultError> {
        let found = recovery::position(&self.recovery, code).ok_or(VaultError::WrongCode)?;
        let wrap = self.recovery[found].wrap.as_deref().ok_or(VaultError::WrongCode)?;
        key_from(&open(&code_key(code), wrap, RECOVERY_KEY_AAD).ok_or(VaultError::WrongCode)?)
    }

    /// Opens a vault that has no security key with the passphrase.
    pub fn unlock(&self, passphrase: &str) -> Result<Unlocked, VaultError> {
        if self.is_keyed() {
            return Err(VaultError::NeedsKey);
        }
        let p = self.passphrase_secret(passphrase)?;
        let plain = open(&p, &self.passphrase_wrap()?.database_key, DB_KEY_AAD).ok_or(VaultError::WrongPassphrase)?;
        Ok(Unlocked { database_key: key_from(&plain)?, by_security_key: false })
    }

    /// Opens the vault with the passphrase and an enrolled key's hmac-secret output.
    pub fn unlock_with_key(&self, passphrase: &str, credential_id: &[u8], output: &[u8; 32]) -> Result<Unlocked, VaultError> {
        let (key, wrap) = self.key_wrap(credential_id)?;
        let p = self.passphrase_secret(passphrase)?;
        let plain = open(&paired_key(&p, key, output), &wrap.database_key, DB_KEY_AAD)
            .ok_or(VaultError::WrongPassphraseOrKey)?;
        Ok(Unlocked { database_key: key_from(&plain)?, by_security_key: true })
    }

    /// Opens the vault with the passphrase and a recovery code, when a key is
    /// lost. The caller uses up the code once the seal checks out.
    pub fn unlock_with_recovery(&self, passphrase: &str, code: &str) -> Result<Unlocked, VaultError> {
        let sealed = self.passphrase_recovery.as_deref().ok_or(VaultError::NoRecovery)?;
        let q = self.recovery_from_code(code)?;
        let p = self.passphrase_secret(passphrase)?;
        let plain = open(&passphrase_recovery_key(&p, &q), sealed, DB_KEY_AAD).ok_or(VaultError::WrongPassphrase)?;
        Ok(Unlocked { database_key: key_from(&plain)?, by_security_key: false })
    }

    /// Opens the vault with a key's output and a recovery code, when the
    /// passphrase is forgotten. The caller sets a new passphrase right away.
    pub fn unlock_with_key_and_recovery(&self, credential_id: &[u8], output: &[u8; 32], code: &str) -> Result<Unlocked, VaultError> {
        let (key, wrap) = self.key_wrap(credential_id)?;
        let sealed = wrap.recovery.as_deref().ok_or(VaultError::NoRecovery)?;
        let q = self.recovery_from_code(code)?;
        let plain = open(&key_recovery_key(&q, key, output), sealed, DB_KEY_AAD).ok_or(VaultError::UnknownSecurityKey)?;
        Ok(Unlocked { database_key: key_from(&plain)?, by_security_key: true })
    }

    /// Uses up a recovery code that opened the vault. The caller saves the vault.
    pub fn use_recovery_code(&mut self, unlocked: &Unlocked, code: &str) -> bool {
        let used = recovery::consume(&mut self.recovery, code);
        if used {
            self.reseal(unlocked);
        }
        used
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

    /// New recovery codes. With a security key added, each one wraps the recovery key.
    fn new_codes(&mut self, q: Option<&Key>) -> Vec<String> {
        let (shown, mut stored) = recovery::generate();
        if let Some(q) = q {
            for (code, s) in shown.iter().zip(stored.iter_mut()) {
                s.wrap = Some(seal(&code_key(code), q.as_ref(), RECOVERY_KEY_AAD));
            }
        }
        self.recovery = stored;
        shown
    }

    /// Turns on the authenticator app once the user has typed a code from it.
    /// Returns new recovery codes to show once. Any older codes stop working.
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
        let q = self.recovery_secret(unlocked)?;
        self.totp = Some(seal(unlocked.database_key(), secret, TOTP_AAD));
        self.last_step = Some(step);
        let shown = self.new_codes(q.as_ref());
        self.reseal(unlocked);
        Ok(shown)
    }

    /// The caller checks a current code first. With a security key added, the
    /// recovery codes stay, since they also stand in for a lost key.
    pub fn disable_totp(&mut self, unlocked: &Unlocked) {
        self.totp = None;
        if !self.is_keyed() {
            self.recovery.clear();
        }
        self.last_step = None;
        self.reseal(unlocked);
    }

    /// The caller checks the user first. Older codes stop working.
    pub fn regenerate_recovery_codes(&mut self, unlocked: &Unlocked) -> Result<Vec<String>, VaultError> {
        let q = self.recovery_secret(unlocked)?;
        let shown = self.new_codes(q.as_ref());
        self.reseal(unlocked);
        Ok(shown)
    }

    /// Checks a key's output against this vault and returns that key.
    pub fn check_key_output(&self, unlocked: &Unlocked, credential_id: &[u8], output: &[u8; 32]) -> Result<SecurityKey, VaultError> {
        let q = self.recovery_secret(unlocked)?.ok_or(VaultError::UnknownSecurityKey)?;
        let (key, wrap) = self.key_wrap(credential_id)?;
        match wrap.recovery.as_deref().and_then(|s| open(&key_recovery_key(&q, key, output), s, DB_KEY_AAD)) {
            Some(plain) if plain.as_slice() == unlocked.database_key().as_slice() => Ok(key.clone()),
            _ => Err(VaultError::UnknownSecurityKey),
        }
    }

    /// Makes a new database key and wraps it under `passphrase` together with
    /// each key in `keep`, given as a credential id and an output checked
    /// against this vault, and `adding`, a key not in it yet. With no key the
    /// passphrase alone opens the new vault. Returns new recovery codes to show
    /// when the first key is added, and none otherwise.
    pub fn rotate(
        &self,
        unlocked: &Unlocked,
        passphrase: &str,
        keep: &[(&[u8], &[u8; 32])],
        adding: Option<(SecurityKey, &[u8; 32])>,
    ) -> Result<(Vault, Unlocked, Vec<String>), VaultError> {
        check_length(passphrase)?;
        let mut keys = Vec::new();
        for (id, output) in keep {
            keys.push((self.check_key_output(unlocked, id, output)?, **output));
        }
        if let Some((key, output)) = adding {
            keys.retain(|(k, _)| k.credential_id != key.credential_id);
            keys.push((key, *output));
        }
        let database_key = Zeroizing::new(random::<32>());
        let salt = random::<16>();
        let p = passphrase_key(&*stretch(passphrase, &salt, self.kdf)?);
        let totp = match &self.totp {
            Some(sealed) => {
                let secret = open(unlocked.database_key(), sealed, TOTP_AAD)
                    .ok_or_else(|| VaultError::Damaged("authenticator secret".into()))?;
                Some(seal(&database_key, &secret, TOTP_AAD))
            }
            None => None,
        };
        let mut vault = Vault { salt: HEXLOWER.encode(&salt), totp, seal: None, ..self.clone() };
        let mut shown = Vec::new();
        if keys.is_empty() {
            vault.wraps = vec![Wrap::passphrase(&p, &database_key)];
            vault.recovery_key = None;
            vault.passphrase_recovery = None;
            if vault.totp.is_none() {
                vault.recovery.clear();
            }
            for code in &mut vault.recovery {
                code.wrap = None;
            }
        } else {
            let q = match self.recovery_secret(unlocked)? {
                Some(q) => q,
                None => {
                    let q = Zeroizing::new(random::<32>());
                    shown = vault.new_codes(Some(&q));
                    q
                }
            };
            vault.format = FORMAT;
            vault.wraps = keys.into_iter().map(|(k, o)| Wrap::key(&p, &q, k, &o, &database_key)).collect();
            vault.recovery_key = Some(seal(&database_key, q.as_ref(), RECOVERY_KEY_AAD));
            vault.passphrase_recovery = Some(seal(&passphrase_recovery_key(&p, &q), database_key.as_ref(), DB_KEY_AAD));
        }
        let rotated = Unlocked { database_key, by_security_key: unlocked.by_security_key };
        vault.reseal(&rotated);
        Ok((vault, rotated, shown))
    }

    /// Adds another key to a vault that has one. The first key changes the
    /// database key, through `rotate`. Adding a way in always needs the passphrase.
    pub fn add_security_key(
        &mut self,
        unlocked: &Unlocked,
        passphrase: &str,
        key: SecurityKey,
        output: &[u8; 32],
    ) -> Result<(), VaultError> {
        let q = self.recovery_secret(unlocked)?.ok_or(VaultError::FirstKey)?;
        let p = self.checked_passphrase(unlocked, passphrase)?;
        let id = key.credential_id.clone();
        self.wraps.retain(|w| w.security_key.as_ref().map(|k| &k.credential_id) != Some(&id));
        self.wraps.push(Wrap::key(&p, &q, key, output, unlocked.database_key()));
        self.reseal(unlocked);
        Ok(())
    }

    pub fn confirm_passphrase(&self, unlocked: &Unlocked, passphrase: &str) -> Result<(), VaultError> {
        self.checked_passphrase(unlocked, passphrase).map(|_| ())
    }

    /// The passphrase's wrapping key, once it is shown to open this vault.
    fn checked_passphrase(&self, unlocked: &Unlocked, passphrase: &str) -> Result<Key, VaultError> {
        let p = self.passphrase_secret(passphrase)?;
        let plain = match self.recovery_secret(unlocked)? {
            Some(q) => {
                let sealed = self.passphrase_recovery.as_deref().ok_or(VaultError::NoRecovery)?;
                open(&passphrase_recovery_key(&p, &q), sealed, DB_KEY_AAD)
            }
            None => open(&p, &self.passphrase_wrap()?.database_key, DB_KEY_AAD),
        };
        match plain {
            Some(d) if d.as_slice() == unlocked.database_key().as_slice() => Ok(p),
            _ => Err(VaultError::WrongPassphrase),
        }
    }

    pub fn load(path: &Path) -> Result<Vault, VaultError> {
        let vault: Vault = serde_json::from_slice(&std::fs::read(path)?)
            .map_err(|e| VaultError::Damaged(e.to_string()))?;
        if vault.format > FORMAT {
            return Err(VaultError::TooNew(vault.format));
        }
        if vault.is_keyed() {
            if vault.passphrase_recovery.is_none() || !vault.wraps.iter().any(|w| w.paired) {
                return Err(VaultError::Damaged("no copy for the passphrase and a key".into()));
            }
        } else {
            vault.passphrase_wrap()?;
        }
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
    /// Made-up passphrases of tests/fixtures/vault-1.1.3.json and vault-1.1.4.json.
    const FIXTURE_PASS: &str = "fixture passphrase 113";
    const FIXTURE_114_PASS: &str = "fixture passphrase 114";

    fn fixture(name: &str) -> Vault {
        Vault::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
    }

    /// A vault with one key added, so the passphrase alone no longer opens it.
    fn keyed() -> (Vault, Unlocked, SecurityKey, Vec<String>) {
        let (vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let key = SecurityKey::new("Main", b"cred-a");
        let (vault, u, codes) = vault.rotate(&u, PASS, &[], Some((key.clone(), &[1; 32]))).unwrap();
        (vault, u, key, codes)
    }

    #[test]
    fn passphrase_only_round_trip() {
        let (vault, first) = Vault::create(PASS, KdfParams::TEST).unwrap();
        assert!(!vault.has_security_keys() && !vault.is_keyed());
        let again = vault.unlock(PASS).unwrap();
        assert_eq!(first.database_key(), again.database_key());
        assert!(!again.by_security_key());
        assert!(matches!(vault.unlock("wrong horse battery"), Err(VaultError::WrongPassphrase)));
        assert!(matches!(Vault::create("short", KdfParams::TEST), Err(VaultError::PassphraseTooShort)));
    }

    #[test]
    fn with_a_key_the_passphrase_alone_opens_nothing() {
        let (plain, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let (vault, r, key, codes) = {
            let key = SecurityKey::new("Main", b"cred-a");
            let (v, r, codes) = plain.rotate(&u, PASS, &[], Some((key.clone(), &[1; 32]))).unwrap();
            (v, r, key, codes)
        };
        assert_eq!(codes.len(), recovery::COUNT);
        assert!(vault.is_keyed() && !vault.has_old_keys());
        assert_ne!(r.database_key(), u.database_key(), "adding the first key changes the database key");
        assert!(matches!(vault.unlock(PASS), Err(VaultError::NeedsKey)));
        let p = vault.passphrase_secret(PASS).unwrap();
        for w in &vault.wraps {
            assert!(open(&p, &w.database_key, DB_KEY_AAD).is_none());
            assert!(w.recovery.as_deref().is_none_or(|s| open(&p, s, DB_KEY_AAD).is_none()));
        }
        assert!(open(&p, vault.passphrase_recovery.as_deref().unwrap(), DB_KEY_AAD).is_none());

        let id = key.credential_id_bytes();
        assert_eq!(vault.unlock_with_key(PASS, &id, &[1; 32]).unwrap().database_key(), r.database_key());
        assert!(vault.unlock_with_key(PASS, &id, &[1; 32]).unwrap().by_security_key());
        assert!(matches!(vault.unlock_with_key("wrong horse battery", &id, &[1; 32]), Err(VaultError::WrongPassphraseOrKey)));
        assert!(matches!(vault.unlock_with_key(PASS, &id, &[2; 32]), Err(VaultError::WrongPassphraseOrKey)));
        assert!(matches!(vault.unlock_with_key(PASS, b"zz", &[1; 32]), Err(VaultError::UnknownSecurityKey)));
        // An older copy from before the key was added opens only the old database key.
        assert_eq!(plain.unlock(PASS).unwrap().database_key(), u.database_key());
    }

    #[test]
    fn a_recovery_code_stands_in_for_the_key_or_the_passphrase_once() {
        let (mut vault, r, key, codes) = keyed();
        let id = key.credential_id_bytes();
        assert_eq!(vault.unlock_with_recovery(PASS, &codes[0]).unwrap().database_key(), r.database_key());
        assert!(matches!(vault.unlock_with_recovery("wrong horse battery", &codes[0]), Err(VaultError::WrongPassphrase)));
        assert!(matches!(vault.unlock_with_recovery(PASS, "AAAA-AAAA-AAAA-AAAA"), Err(VaultError::WrongCode)));
        assert_eq!(vault.unlock_with_key_and_recovery(&id, &[1; 32], &codes[1]).unwrap().database_key(), r.database_key());
        assert!(matches!(vault.unlock_with_key_and_recovery(&id, &[2; 32], &codes[1]), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.unlock_with_key_and_recovery(&id, &[1; 32], "AAAA-AAAA-AAAA-AAAA"), Err(VaultError::WrongCode)));

        assert!(vault.use_recovery_code(&r, &codes[0]));
        assert!(vault.check_seal(&r).unwrap());
        assert!(matches!(vault.unlock_with_recovery(PASS, &codes[0]), Err(VaultError::WrongCode)));
        assert!(!vault.use_recovery_code(&r, &codes[0]));
        assert_eq!(vault.recovery_codes_left(), recovery::COUNT - 1);
    }

    #[test]
    fn the_passphrase_is_checked_in_a_keyed_vault() {
        let (vault, r, _, _) = keyed();
        assert!(vault.confirm_passphrase(&r, PASS).is_ok());
        assert!(matches!(vault.confirm_passphrase(&r, "wrong horse battery"), Err(VaultError::WrongPassphrase)));
    }

    #[test]
    fn more_keys_and_removing_them() {
        let (mut vault, r, a, _) = keyed();
        let b = SecurityKey::new("Spare", b"cred-b");
        assert!(matches!(vault.add_security_key(&r, "wrong horse battery", b.clone(), &[2; 32]), Err(VaultError::WrongPassphrase)));
        vault.add_security_key(&r, PASS, b.clone(), &[2; 32]).unwrap();
        assert!(vault.check_seal(&r).unwrap());
        let (a_id, b_id) = (a.credential_id_bytes(), b.credential_id_bytes());
        assert_eq!(vault.unlock_with_key(PASS, &b_id, &[2; 32]).unwrap().database_key(), r.database_key());
        assert_eq!(vault.check_key_output(&r, &b_id, &[2; 32]).unwrap(), b);
        assert!(matches!(vault.check_key_output(&r, &b_id, &[9; 32]), Err(VaultError::UnknownSecurityKey)));

        let old = vault.clone();
        let (new, n, codes) = vault.rotate(&r, PASS, &[(b_id.as_slice(), &[2; 32])], None).unwrap();
        assert!(codes.is_empty(), "the recovery codes keep working");
        assert_ne!(n.database_key(), r.database_key());
        assert!(matches!(new.unlock_with_key(PASS, &a_id, &[1; 32]), Err(VaultError::UnknownSecurityKey)));
        assert_eq!(new.unlock_with_key(PASS, &b_id, &[2; 32]).unwrap().database_key(), n.database_key());
        assert!(new.check_seal(&n).unwrap());
        // The removed key still opens an old copy, but only to the old database key.
        assert_eq!(old.unlock_with_key(PASS, &a_id, &[1; 32]).unwrap().database_key(), r.database_key());

        let (plain, p, _) = new.rotate(&n, PASS, &[], None).unwrap();
        assert!(!plain.is_keyed() && !plain.has_security_keys());
        assert_eq!(plain.unlock(PASS).unwrap().database_key(), p.database_key());
        assert_eq!(plain.recovery_codes_left(), 0, "with no key and no authenticator the codes have no use");
    }

    #[test]
    fn the_first_key_is_added_by_rotating() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let before = vault.clone();
        assert!(matches!(vault.add_security_key(&u, PASS, SecurityKey::new("A", b"a"), &[1; 32]), Err(VaultError::FirstKey)));
        assert_eq!(vault, before);
    }

    #[test]
    fn a_new_passphrase_needs_the_keys_touched_again() {
        let (vault, r, key, codes) = keyed();
        let id = key.credential_id_bytes();
        assert!(matches!(vault.rotate(&r, PASS, &[(id.as_slice(), &[9; 32])], None), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.rotate(&r, "short", &[], None), Err(VaultError::PassphraseTooShort)));
        let (new, n, _) = vault.rotate(&r, "a whole new phrase", &[(id.as_slice(), &[1; 32])], None).unwrap();
        assert!(matches!(new.unlock_with_key(PASS, &id, &[1; 32]), Err(VaultError::WrongPassphraseOrKey)));
        assert_eq!(new.unlock_with_key("a whole new phrase", &id, &[1; 32]).unwrap().database_key(), n.database_key());
        assert_eq!(new.unlock_with_recovery("a whole new phrase", &codes[2]).unwrap().database_key(), n.database_key());
    }

    #[test]
    fn a_vault_sealed_by_1_1_3_still_matches_its_seal() {
        let vault = fixture("vault-1.1.3.json");
        let u = vault.unlock(FIXTURE_PASS).unwrap();
        assert!(vault.check_seal(&u).unwrap(), "a vault sealed by 1.1.3 must not read as edited");
        assert_eq!(vault.security_keys().len(), 1);
        assert!(!vault.security_keys()[0].pin_verified);
        assert!(vault.has_old_keys());
        assert!(matches!(vault.unlock_with_key(FIXTURE_PASS, b"fixture-key", &[7; 32]), Err(VaultError::UnknownSecurityKey)));
    }

    #[test]
    fn keys_from_1_1_4_are_removed_with_a_new_database_key() {
        let vault = fixture("vault-1.1.4.json");
        let u = vault.unlock(FIXTURE_114_PASS).unwrap();
        assert!(vault.check_seal(&u).unwrap(), "a vault sealed by 1.1.4 must not read as edited");
        assert!(vault.has_old_keys());
        assert!(vault.security_keys()[0].pin_verified);
        // A key from 1.1.4 opened the ledger without the passphrase. It no longer opens it at all.
        assert!(matches!(vault.unlock_with_key(FIXTURE_114_PASS, b"fixture-key-114", &[9; 32]), Err(VaultError::UnknownSecurityKey)));
        assert!(matches!(vault.check_key_output(&u, b"fixture-key-114", &[9; 32]), Err(VaultError::UnknownSecurityKey)));
        let (new, n, codes) = vault.rotate(&u, FIXTURE_114_PASS, &[], None).unwrap();
        assert!(codes.is_empty() && !new.has_security_keys() && !new.has_old_keys());
        assert_ne!(n.database_key(), u.database_key(), "an old copy with the key in it must not open the database");
        assert_eq!(new.unlock(FIXTURE_114_PASS).unwrap().database_key(), n.database_key());
    }

    #[test]
    fn rotating_keeps_the_authenticator() {
        let (mut vault, u) = Vault::create(PASS, KdfParams::TEST).unwrap();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        vault.enable_totp(&u, &secret, &totp::code(&secret, now), now).unwrap();
        let (mut new, r, _) = vault.rotate(&u, PASS, &[], None).unwrap();
        assert!(new.check_second_factor(&r, &totp::code(&secret, now + 30), now + 30).is_ok());
    }

    #[test]
    fn the_authenticator_with_a_key() {
        let (mut vault, r, _, first) = keyed();
        let secret = totp::generate_secret();
        let now = 1_800_000_000;
        let codes = vault.enable_totp(&r, &secret, &totp::code(&secret, now), now).unwrap();
        assert!(matches!(vault.unlock_with_recovery(PASS, &first[0]), Err(VaultError::WrongCode)), "older codes stop working");
        assert!(vault.unlock_with_recovery(PASS, &codes[0]).is_ok());
        vault.disable_totp(&r);
        assert_eq!(vault.recovery_codes_left(), recovery::COUNT, "the codes stay for a lost key");
        assert!(vault.unlock_with_recovery(PASS, &codes[0]).is_ok());
        let fresh = vault.regenerate_recovery_codes(&r).unwrap();
        assert!(matches!(vault.unlock_with_recovery(PASS, &codes[0]), Err(VaultError::WrongCode)));
        assert!(vault.unlock_with_recovery(PASS, &fresh[0]).is_ok());
        assert!(vault.check_seal(&r).unwrap());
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

        let (keyed, r, _, _) = keyed();
        let mut stripped = keyed.clone();
        stripped.recovery_key = None;
        stripped.passphrase_recovery = None;
        assert!(matches!(stripped.check_seal(&r), Err(VaultError::Tampered)));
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
        assert!(matches!(vault.unlock_with_recovery(PASS, &codes[1]), Err(VaultError::NoRecovery)), "with no key a code only replaces the authenticator");
    }

    #[test]
    fn out_of_range_kdf_settings_are_refused_before_deriving() {
        let salt: [u8; 16] = random();
        for kdf in [
            KdfParams { memory_kib: u32::MAX, ..KdfParams::TEST },
            KdfParams { iterations: u32::MAX, ..KdfParams::TEST },
            KdfParams { parallelism: 1000, ..KdfParams::TEST },
        ] {
            assert!(matches!(stretch("long enough passphrase", &salt, kdf), Err(VaultError::Damaged(_))));
        }
        assert!(stretch("long enough passphrase", &salt, KdfParams::TEST).is_ok());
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

        let (keyed, r, key, _) = keyed();
        keyed.save(&path).unwrap();
        let back = Vault::load(&path).unwrap();
        assert_eq!(back.format, FORMAT);
        assert_eq!(back.unlock_with_key(PASS, &key.credential_id_bytes(), &[1; 32]).unwrap().database_key(), r.database_key());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
