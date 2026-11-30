//! Security keys. On Linux the app talks to the key over USB. Windows lets
//! only administrators do that, so there it goes through the Windows
//! security key service, which shows its own touch and PIN prompts.
//! Enrolling makes a FIDO2 credential with the
//! hmac-secret extension. Unlocking asks an enrolled key for its hmac-secret
//! output with a touch. Nothing here is stored; the vault keeps the
//! credential ids and salts.
//!
//! Every call blocks until the key answers or the key's own timeout passes,
//! so run it off the UI thread. Every output the vault uses is asked for with
//! the key's PIN. A key added must give a different output without the PIN,
//! or its PIN would not protect the secret.

use rand::RngCore;
use zeroize::Zeroizing;

/// The relying party id every QuietLedger credential is made for.
pub const RP_ID: &str = "dev.quietwire.quietledger";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FidoError {
    #[error("No security key was found. Insert it and try again.")]
    NoKey,
    #[error("More than one security key is plugged in. Leave only one in and try again.")]
    MoreThanOneKey,
    #[error("The key was not touched in time. Try again and touch it when it blinks.")]
    Timeout,
    #[error("Enter the security key's PIN and try again.")]
    PinRequired,
    #[error("This key has no PIN. Set a PIN on it first, for example with YubiKey Manager, then add it again.")]
    PinNotSet,
    #[error("That PIN is not correct. Too many wrong tries lock the key.")]
    WrongPin,
    #[error("This key is blocked after too many wrong PINs. Unplug it and plug it back in, or reset its PIN.")]
    PinBlocked,
    #[error("That key is already added to this ledger.")]
    AlreadyAdded,
    #[error("That key is not one of the keys added to this ledger.")]
    NotEnrolled,
    #[error("This key cannot make the secret QuietLedger needs. It needs FIDO2 hmac-secret, which YubiKey 5 keys have.")]
    NoHmacSecret,
    #[error("The key request was canceled or the key was not touched in time. Try again.")]
    Canceled,
    #[error("This version of Windows is too old for security keys. Update Windows, or unlock with the passphrase.")]
    WindowsTooOld,
    #[error("The key did not check its PIN. Set a PIN on the key, or use the passphrase.")]
    PinNotChecked,
    #[error("The key refused the request.")]
    Denied,
    #[error("This key gives the same secret without its PIN, so its PIN would not protect the ledger. Use a newer FIDO2 key.")]
    PinNotBound,
    #[error("Windows asked for the PIN on the check made without it, so QuietLedger cannot tell whether this key's PIN protects its secret.")]
    PinCheckUnclear,
    #[error("Security key error: {0}")]
    Other(String),
}

/// An enrolled key the vault knows: its credential id and its salt.
pub struct Enrolled<'a> {
    pub credential_id: &'a [u8],
    pub salt: [u8; 32],
}

/// The output of an enrolled key, with the credential that answered.
pub struct Output {
    pub credential_id: Vec<u8>,
    pub secret: Zeroizing<[u8; 32]>,
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

#[cfg(not(windows))]
mod hid;
#[cfg(not(windows))]
pub use hid::{enroll, output, output_without_pin};

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{enroll, output, output_without_pin};

/// Refuses a key whose output is the same without its PIN. Under CTAP 2.0 a key
/// may keep one hmac-secret per credential, so a stolen key would give it with
/// a touch alone. This needs one more touch of the key just added.
pub fn check_pin_binding(key: &Enrolled<'_>, with_pin: &Output) -> Result<(), FidoError> {
    let without = output_without_pin(key)?;
    pin_binding(&without, with_pin)
}

fn pin_binding(without: &Output, with_pin: &Output) -> Result<(), FidoError> {
    use subtle::ConstantTimeEq;
    if without.credential_id != with_pin.credential_id {
        return Err(FidoError::NotEnrolled);
    }
    if bool::from(without.secret.ct_eq(&*with_pin.secret)) {
        return Err(FidoError::PinNotBound);
    }
    Ok(())
}

/// True where the app asks for the key's PIN itself. Windows asks in its own window.
pub const PIN_IN_APP: bool = cfg!(not(windows));

#[cfg(test)]
mod tests {
    use super::*;

    fn out(id: &[u8], secret: u8) -> Output {
        Output { credential_id: id.to_vec(), secret: Zeroizing::new([secret; 32]) }
    }

    #[test]
    fn a_key_whose_pin_does_not_change_the_secret_is_refused() {
        assert_eq!(pin_binding(&out(b"a", 1), &out(b"a", 1)), Err(FidoError::PinNotBound));
        assert_eq!(pin_binding(&out(b"a", 1), &out(b"a", 2)), Ok(()));
        assert_eq!(pin_binding(&out(b"b", 1), &out(b"a", 2)), Err(FidoError::NotEnrolled));
    }

    #[test]
    fn no_enrolled_keys_is_refused_before_touching_the_key() {
        assert!(matches!(output(&[], None), Err(FidoError::NotEnrolled)));
    }
}
