//! Time based one time codes (RFC 6238), matching the phone: HMAC-SHA1,
//! six digits, thirty second steps and one step of clock drift either way.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

pub const DIGITS: u32 = 6;
pub const PERIOD_SECONDS: i64 = 30;
pub const DRIFT_WINDOWS: i64 = 1;
pub const SECRET_BYTES: usize = 20;
pub const ISSUER: &str = "QuietLedger";

pub fn generate_secret() -> Vec<u8> {
    let mut secret = vec![0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    secret
}

pub fn code_at_step(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes(hash[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:0width$}", binary % 10u32.pow(DIGITS), width = DIGITS as usize)
}

pub fn code(secret: &[u8], unix_seconds: i64) -> String {
    code_at_step(secret, unix_seconds.div_euclid(PERIOD_SECONDS))
}

/// Accepts the current code or one step either side. Spaces are ignored.
pub fn verify(secret: &[u8], candidate: &str, unix_seconds: i64) -> bool {
    verify_step(secret, candidate, unix_seconds).is_some()
}

/// As `verify`, returning the time step the code belongs to, so the caller
/// can refuse a code that was already used.
pub fn verify_step(secret: &[u8], candidate: &str, unix_seconds: i64) -> Option<i64> {
    let candidate: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
    if candidate.len() != DIGITS as usize || !candidate.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = unix_seconds.div_euclid(PERIOD_SECONDS);
    let mut found = None;
    for drift in -DRIFT_WINDOWS..=DRIFT_WINDOWS {
        if bool::from(code_at_step(secret, step + drift).as_bytes().ct_eq(candidate.as_bytes())) {
            found = Some(step + drift);
        }
    }
    found
}

pub fn encode_secret(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

/// Reads a secret typed by hand: case, spaces and padding are forgiven.
pub fn decode_secret(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD.decode(cleaned.as_bytes()).ok().filter(|s| !s.is_empty())
}

/// The `otpauth://` address an authenticator app reads from a QR code.
pub fn provisioning_uri(secret: &[u8], account: &str) -> String {
    let label = format!("{ISSUER}:{account}");
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECONDS}",
        percent(&label),
        encode_secret(secret),
        percent(ISSUER)
    )
}

fn percent(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1, truncated to six digits.
    const RFC: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_the_rfc_vectors() {
        assert_eq!(code(RFC, 59), "287082");
        assert_eq!(code(RFC, 1_111_111_109), "081804");
        assert_eq!(code(RFC, 1_234_567_890), "005924");
        assert_eq!(code(RFC, 2_000_000_000), "279037");
    }

    #[test]
    fn allows_one_step_of_drift_only() {
        let now = 1_234_567_890;
        assert!(verify(RFC, &code(RFC, now - 30), now));
        assert!(verify(RFC, &code(RFC, now + 30), now));
        assert!(!verify(RFC, &code(RFC, now - 60), now));
        assert!(verify(RFC, "005 924", now));
        assert!(!verify(RFC, "00592", now));
        assert!(!verify(RFC, "abcdef", now));
    }

    #[test]
    fn secrets_round_trip_through_base32() {
        let s = generate_secret();
        assert_eq!(s.len(), SECRET_BYTES);
        let typed = encode_secret(&s).to_lowercase();
        assert_eq!(decode_secret(&typed).unwrap(), s);
        assert_eq!(decode_secret("not base32 1"), None);
        let uri = provisioning_uri(&s, "Dennis Laptop");
        assert!(uri.starts_with("otpauth://totp/QuietLedger%3ADennis%20Laptop?secret="));
    }
}
