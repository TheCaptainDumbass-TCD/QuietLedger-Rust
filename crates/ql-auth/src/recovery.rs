//! One time recovery codes for when the authenticator app is lost.
//!
//! Only salted SHA-256 hashes are stored. A code works once.

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const COUNT: usize = 8;
/// No 0, O, 1, I or L, so a code read aloud or off paper is not misread.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCode {
    pub salt: String,
    pub hash: String,
}

fn normalize(code: &str) -> String {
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
        let raw: String = (0..8).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect();
        let code = format!("{}-{}", &raw[..4], &raw[4..]);
        let salt_bytes: [u8; 16] = rng.gen();
        let salt = data_encoding::HEXLOWER.encode(&salt_bytes);
        stored.push(StoredCode { hash: hash(&salt, &code), salt });
        shown.push(code);
    }
    (shown, stored)
}

/// Removes and reports the matching code. A used code no longer matches.
pub fn consume(stored: &mut Vec<StoredCode>, candidate: &str) -> bool {
    let found = stored
        .iter()
        .position(|s| hash(&s.salt, candidate).as_bytes().ct_eq(s.hash.as_bytes()).into());
    match found {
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
        assert!(!shown[0].contains('0') && shown[0].len() == 9);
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
