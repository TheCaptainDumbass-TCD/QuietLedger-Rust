//! One time recovery codes, for when the authenticator app or a security key is lost.
//!
//! Only salted SHA-256 hashes are stored. A code works once. With a security
//! key added, each code also wraps the vault's recovery key, so a code stands
//! in for the passphrase or for the key, never for both.

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const COUNT: usize = 8;
/// 16 characters from 31 is about 79 bits, enough to hold up offline when the
/// passphrase is known.
const LENGTH: usize = 16;
/// No 0, O, 1, I or L, so a code read aloud or off paper is not misread.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCode {
    pub salt: String,
    pub hash: String,
    /// The vault's recovery key, wrapped under this code. Left out when there is
    /// none, so a vault sealed before the field existed still matches its seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
}

pub(crate) fn normalize(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

fn hash(salt: &str, code: &str) -> String {
    let digest = Sha256::digest(format!("{salt}:{}", normalize(code)).as_bytes());
    data_encoding::HEXLOWER.encode(&digest)
}

/// New codes to show the user once, and what to store.
pub fn generate() -> (Vec<String>, Vec<StoredCode>) {
    let mut rng = rand::rngs::OsRng;
    let mut shown = Vec::new();
    let mut stored = Vec::new();
    for _ in 0..COUNT {
        let raw: String = (0..LENGTH).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect();
        let code = raw.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).expect("ascii")).collect::<Vec<_>>().join("-");
        let salt_bytes: [u8; 16] = rng.gen();
        let salt = data_encoding::HEXLOWER.encode(&salt_bytes);
        stored.push(StoredCode { hash: hash(&salt, &code), salt, wrap: None });
        shown.push(code);
    }
    (shown, stored)
}

/// Where the matching code is, if any.
pub fn position(stored: &[StoredCode], candidate: &str) -> Option<usize> {
    stored.iter().position(|s| hash(&s.salt, candidate).as_bytes().ct_eq(s.hash.as_bytes()).into())
}

/// Removes and reports the matching code. A used code no longer matches.
pub fn consume(stored: &mut Vec<StoredCode>, candidate: &str) -> bool {
    match position(stored, candidate) {
        Some(i) => {
            stored.remove(i);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_code_works_once() {
        let (shown, mut stored) = generate();
        assert_eq!(shown.len(), COUNT);
        assert!(!shown[0].contains('0') && shown[0].len() == 19);
        assert_eq!(shown[0].matches('-').count(), 3);
        assert!(consume(&mut stored, &shown[3].to_lowercase().replace('-', " ")));
        assert!(!consume(&mut stored, &shown[3]));
        assert!(!consume(&mut stored, "AAAA-AAAA"));
        assert_eq!(stored.len(), COUNT - 1);
    }

    #[test]
    fn hashes_are_salted() {
        let (_, stored) = generate();
        assert_ne!(stored[0].salt, stored[1].salt);
        assert_ne!(hash(&stored[0].salt, "ABCD-EFGH"), hash(&stored[1].salt, "ABCD-EFGH"));
    }
}
