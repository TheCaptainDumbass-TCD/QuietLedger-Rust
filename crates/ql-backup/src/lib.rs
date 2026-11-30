//! The `.qlbk` backup format the phone writes.
//!
//! Passphrase files (format 1):
//!
//! ```text
//! offset  size  field
//! 0       4     magic "QLBK"
//! 4       1     format 1
//! 5       4     PBKDF2-HMAC-SHA256 iterations, big endian
//! 9       16    salt
//! 25      12    AES-GCM nonce
//! 37      ..    AES-256-GCM ciphertext with 16 byte tag
//! ```
//!
//! Sealed files (format 2) carry a random AES key wrapped with RSA-OAEP
//! (SHA-256 and MGF1 SHA-256) for one server key:
//!
//! ```text
//! 0  4  magic, 4 1 format 2, 5 1 mode 2, 6 8 key id,
//! 14 2  wrapped key length, big endian, then the wrapped key,
//! then a 12 byte nonce and the AES-256-GCM ciphertext.
//! ```
//!
//! In both, the whole header is authenticated, and the plaintext is gzipped
//! JSON.

use std::io::{Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use ql_core::payload::BackupFile;
use rand::Rng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"QLBK";
pub const VERSION_PASSPHRASE: u8 = 1;
pub const VERSION_SEALED: u8 = 2;
pub const MODE_SEALED: u8 = 2;
pub const FILE_EXTENSION: &str = "qlbk";
pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const MIN_PASSPHRASE_LENGTH: usize = 10;
pub const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PLAINTEXT_BYTES: usize = 256 * 1024 * 1024;

const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const HEADER_SIZE: usize = 4 + 1 + 4 + SALT_SIZE + NONCE_SIZE;
const KEY_ID_SIZE: usize = 8;
/// Fewer than this would make the derivation too cheap to guess against.
const MIN_ITERATIONS: u32 = 100_000;
/// More than this is a damaged or hostile header, not a real backup.
const MAX_ITERATIONS: u32 = 10_000_000;

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("This is not a QuietLedger backup file.")]
    NotABackup,
    #[error("This backup file is incomplete. It may have been cut short while being saved.")]
    Truncated,
    #[error("This backup was written by a different version of QuietLedger (format {0}).")]
    UnknownFormat(u8),
    #[error("The backup header is damaged.")]
    DamagedHeader,
    #[error("That file is larger than any QuietLedger backup should be.")]
    TooLarge,
    #[error("That passphrase is not correct, or the file has been altered.")]
    WrongPassphrase,
    #[error("This backup is sealed for your server's key. Choose that key file to open it.")]
    NeedsServerKey,
    #[error("This backup is sealed for a different server key.")]
    WrongServerKey,
    #[error("The server key could not open this backup, or the file has been altered.")]
    SealBroken,
    #[error("The passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")]
    PassphraseTooShort,
    #[error("The server key file could not be read: {0}")]
    BadKey(String),
    #[error("The backup contents could not be read: {0}")]
    BadContents(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Which kind of file this is, read from the header alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Passphrase,
    Sealed,
}

pub fn kind(bytes: &[u8]) -> Result<Kind, BackupError> {
    if bytes.len() < 4 || &bytes[..4] != MAGIC {
        return Err(BackupError::NotABackup);
    }
    match bytes.get(4) {
        None => Err(BackupError::Truncated),
        Some(&VERSION_PASSPHRASE) => Ok(Kind::Passphrase),
        Some(&VERSION_SEALED) => Ok(Kind::Sealed),
        Some(&v) => Err(BackupError::UnknownFormat(v)),
    }
}

/// The server's RSA key pair, or just its public half.
pub struct ServerKey {
    private: RsaPrivateKey,
}

impl ServerKey {
    /// Reads a PEM private key in PKCS#8 or PKCS#1 form.
    pub fn from_pem(pem: &str) -> Result<ServerKey, BackupError> {
        let private = RsaPrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
            .map_err(|e| BackupError::BadKey(e.to_string()))?;
        Ok(ServerKey { private })
    }

    pub fn public(&self) -> RsaPublicKey {
        self.private.to_public_key()
    }

    pub fn key_id(&self) -> Result<[u8; KEY_ID_SIZE], BackupError> {
        key_id(&self.public())
    }
}

/// First eight bytes of SHA-256 over the DER public key, as the phone does.
pub fn key_id(public: &RsaPublicKey) -> Result<[u8; KEY_ID_SIZE], BackupError> {
    let der = public
        .to_public_key_der()
        .map_err(|e| BackupError::BadKey(e.to_string()))?;
    let digest = Sha256::digest(der.as_bytes());
    let mut id = [0u8; KEY_ID_SIZE];
    id.copy_from_slice(&digest[..KEY_ID_SIZE]);
    Ok(id)
}

pub fn public_key_from_pem(pem: &str) -> Result<RsaPublicKey, BackupError> {
    RsaPublicKey::from_public_key_pem(pem).map_err(|e| BackupError::BadKey(e.to_string()))
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, key.as_mut());
    key
}

fn gzip(json: &[u8]) -> Result<Vec<u8>, BackupError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json)?;
    Ok(encoder.finish()?)
}

fn gunzip(compressed: &[u8]) -> Result<Vec<u8>, BackupError> {
    let mut out = Vec::new();
    let read = GzDecoder::new(compressed)
        .take(MAX_PLAINTEXT_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| BackupError::BadContents(e.to_string()))?;
    if read > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    Ok(out)
}

fn random<const N: usize>() -> [u8; N] {
    rand::rngs::OsRng.gen()
}

/// Encrypts JSON with a passphrase, in the phone's format 1.
pub fn write_passphrase(json: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
    write_passphrase_with(json, passphrase, PBKDF2_ITERATIONS)
}

fn write_passphrase_with(json: &[u8], passphrase: &str, iterations: u32) -> Result<Vec<u8>, BackupError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LENGTH {
        return Err(BackupError::PassphraseTooShort);
    }
    let salt: [u8; SALT_SIZE] = random();
    let nonce: [u8; NONCE_SIZE] = random();
    let mut header = Vec::with_capacity(HEADER_SIZE);
    header.extend_from_slice(MAGIC);
    header.push(VERSION_PASSPHRASE);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let key = derive_key(passphrase, &salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("32 byte key");
    let body = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &gzip(json)?, aad: &header })
        .map_err(|_| BackupError::BadContents("encryption failed".into()))?;
    header.extend_from_slice(&body);
    Ok(header)
}

/// Decrypts a format 1 file to its JSON.
pub fn read_passphrase(bytes: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
    match kind(bytes)? {
        Kind::Passphrase => {}
        Kind::Sealed => return Err(BackupError::NeedsServerKey),
    }
    if bytes.len() < HEADER_SIZE {
        return Err(BackupError::Truncated);
    }
    let (header, body) = bytes.split_at(HEADER_SIZE);
    if body.len() > MAX_CIPHERTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    let iterations = u32::from_be_bytes(header[5..9].try_into().unwrap());
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(BackupError::DamagedHeader);
    }
    let salt = &header[9..9 + SALT_SIZE];
    let nonce = &header[9 + SALT_SIZE..HEADER_SIZE];
    let key = derive_key(passphrase, salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("32 byte key");
    let compressed = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad: header })
        .map_err(|_| BackupError::WrongPassphrase)?;
    gunzip(&compressed)
}

/// Seals JSON for a server public key, in the phone's format 2.
pub fn seal(json: &[u8], public: &RsaPublicKey) -> Result<Vec<u8>, BackupError> {
    let content_key = Zeroizing::new(random::<32>());
    let nonce: [u8; NONCE_SIZE] = random();
    let wrapped = public
        .encrypt(&mut rand::rngs::OsRng, Oaep::new::<Sha256>(), content_key.as_ref())
        .map_err(|e| BackupError::BadKey(e.to_string()))?;
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&[VERSION_SEALED, MODE_SEALED]);
    header.extend_from_slice(&key_id(public)?);
    header.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
    header.extend_from_slice(&wrapped);
    header.extend_from_slice(&nonce);
    let cipher = Aes256Gcm::new_from_slice(content_key.as_ref()).expect("32 byte key");
    let body = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &gzip(json)?, aad: &header })
        .map_err(|_| BackupError::BadContents("encryption failed".into()))?;
    header.extend_from_slice(&body);
    Ok(header)
}

/// Opens a format 2 file with the server's private key.
pub fn read_sealed(bytes: &[u8], key: &ServerKey) -> Result<Vec<u8>, BackupError> {
    match kind(bytes)? {
        Kind::Sealed => {}
        Kind::Passphrase => return Err(BackupError::UnknownFormat(VERSION_PASSPHRASE)),
    }
    if bytes.len() < 16 {
        return Err(BackupError::Truncated);
    }
    if bytes[5] != MODE_SEALED {
        return Err(BackupError::DamagedHeader);
    }
    if bytes[6..14] != key.key_id()? {
        return Err(BackupError::WrongServerKey);
    }
    let wrapped_len = u16::from_be_bytes([bytes[14], bytes[15]]) as usize;
    let header_len = 16 + wrapped_len + NONCE_SIZE;
    if bytes.len() < header_len {
        return Err(BackupError::Truncated);
    }
    let (header, body) = bytes.split_at(header_len);
    if body.len() > MAX_CIPHERTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    let content_key = Zeroizing::new(
        key.private
            .decrypt(Oaep::new::<Sha256>(), &header[16..16 + wrapped_len])
            .map_err(|_| BackupError::SealBroken)?,
    );
    if content_key.len() != 32 {
        return Err(BackupError::SealBroken);
    }
    let cipher = Aes256Gcm::new_from_slice(&content_key).expect("32 byte key");
    let compressed = cipher
        .decrypt(Nonce::from_slice(&header[16 + wrapped_len..]), Payload { msg: body, aad: header })
        .map_err(|_| BackupError::SealBroken)?;
    gunzip(&compressed)
}

/// Opens either kind of backup: a passphrase backup with its passphrase, a sealed one with the server key.
pub fn open(bytes: &[u8], passphrase: &str, key: Option<&ServerKey>) -> Result<Vec<u8>, BackupError> {
    match (kind(bytes)?, key) {
        (Kind::Passphrase, _) => read_passphrase(bytes, passphrase),
        (Kind::Sealed, Some(key)) => read_sealed(bytes, key),
        (Kind::Sealed, None) => Err(BackupError::NeedsServerKey),
    }
}

pub fn parse(json: &[u8]) -> Result<BackupFile, BackupError> {
    let file: BackupFile = serde_json::from_slice(json).map_err(|e| BackupError::BadContents(e.to_string()))?;
    file.check().map_err(BackupError::BadContents)?;
    Ok(file)
}

pub fn to_json(file: &BackupFile) -> Vec<u8> {
    serde_json::to_vec(file).expect("backup serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &[u8] = br#"{"schema":1,"app_version":"test","debts":[{"name":"Card","current_balance_minor":12345}]}"#;

    fn fast(json: &[u8], pass: &str) -> Vec<u8> {
        write_passphrase_with(json, pass, MIN_ITERATIONS).unwrap()
    }

    #[test]
    fn passphrase_round_trip() {
        let file = fast(JSON, "correct horse battery");
        assert_eq!(kind(&file).unwrap(), Kind::Passphrase);
        assert_eq!(read_passphrase(&file, "correct horse battery").unwrap(), JSON);
        let parsed = parse(JSON).unwrap();
        assert_eq!(parsed.debts[0].current_balance_minor, 12345);
    }

    #[test]
    fn wrong_passphrase_is_refused() {
        let file = fast(JSON, "correct horse battery");
        assert!(matches!(read_passphrase(&file, "wrong horse battery"), Err(BackupError::WrongPassphrase)));
    }

    #[test]
    fn header_is_authenticated() {
        let mut file = fast(JSON, "correct horse battery");
        file[12] ^= 1; // a salt byte
        assert!(matches!(read_passphrase(&file, "correct horse battery"), Err(BackupError::WrongPassphrase)));
        let mut file = fast(JSON, "correct horse battery");
        file[8] = file[8].wrapping_add(1); // the iteration count
        assert!(matches!(read_passphrase(&file, "correct horse battery"), Err(BackupError::WrongPassphrase)));
    }

    #[test]
    fn nonce_and_salt_change_every_time() {
        let a = fast(JSON, "correct horse battery");
        let b = fast(JSON, "correct horse battery");
        assert_ne!(a[9..HEADER_SIZE], b[9..HEADER_SIZE]);
    }

    #[test]
    fn refuses_other_files_and_short_passphrases() {
        assert!(matches!(kind(b"PK\x03\x04"), Err(BackupError::NotABackup)));
        assert!(matches!(read_passphrase(b"QLBK\x01\x00", "x"), Err(BackupError::Truncated)));
        assert!(matches!(kind(b"QLBK\x09"), Err(BackupError::UnknownFormat(9))));
        assert!(matches!(write_passphrase(JSON, "short"), Err(BackupError::PassphraseTooShort)));
    }

    #[test]
    fn sealed_round_trip_and_wrong_key() {
        let mut rng = rand::rngs::OsRng;
        let a = ServerKey { private: RsaPrivateKey::new(&mut rng, 2048).unwrap() };
        let b = ServerKey { private: RsaPrivateKey::new(&mut rng, 2048).unwrap() };
        let sealed = seal(JSON, &a.public()).unwrap();
        assert_eq!(kind(&sealed).unwrap(), Kind::Sealed);
        assert_eq!(read_sealed(&sealed, &a).unwrap(), JSON);
        assert!(matches!(read_sealed(&sealed, &b), Err(BackupError::WrongServerKey)));
        assert!(matches!(read_passphrase(&sealed, "anything long"), Err(BackupError::NeedsServerKey)));
        let mut altered = sealed.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(matches!(read_sealed(&altered, &a), Err(BackupError::SealBroken)));
        let mut header = sealed;
        header[20] ^= 1; // inside the wrapped key
        assert!(matches!(read_sealed(&header, &a), Err(BackupError::SealBroken)));
    }

    #[test]
    fn open_uses_the_reader_for_each_kind() {
        let key = ServerKey { private: RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap() };
        let sealed = seal(JSON, &key.public()).unwrap();
        assert_eq!(open(&sealed, "", Some(&key)).unwrap(), JSON);
        assert!(matches!(open(&sealed, "correct horse battery", None), Err(BackupError::NeedsServerKey)));
        let file = fast(JSON, "correct horse battery");
        assert_eq!(open(&file, "correct horse battery", Some(&key)).unwrap(), JSON);
        assert!(matches!(open(&file, "wrong horse battery", Some(&key)), Err(BackupError::WrongPassphrase)));
        assert!(matches!(open(b"PK\x03\x04", "correct horse battery", Some(&key)), Err(BackupError::NotABackup)));
    }

    #[test]
    fn server_key_reads_pkcs8_and_pkcs1_pem() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        let private = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let id = key_id(&private.to_public_key()).unwrap();
        let pkcs8 = private.to_pkcs8_pem(LineEnding::LF).unwrap();
        let pkcs1 = private.to_pkcs1_pem(LineEnding::LF).unwrap();
        assert!(pkcs8.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(pkcs1.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        assert_eq!(ServerKey::from_pem(&pkcs8).unwrap().key_id().unwrap(), id);
        assert_eq!(ServerKey::from_pem(&pkcs1).unwrap().key_id().unwrap(), id);
        assert!(matches!(ServerKey::from_pem("not a key"), Err(BackupError::BadKey(_))));
    }
}
