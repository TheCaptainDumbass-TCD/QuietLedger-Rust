//! Security keys over USB. Enrolling makes a FIDO2 credential with the
//! hmac-secret extension. Unlocking asks an enrolled key for its hmac-secret
//! output with a touch. Nothing here is stored; the vault keeps the
//! credential ids and salts.
//!
//! Every call blocks until the key answers or the key's own timeout passes,
//! so run it off the UI thread. Unlocking never sends the key's PIN, so the
//! output is the one made without user verification, the same at enrollment
//! and every unlock.

use ctap_hid_fido2::fidokey::get_assertion::{Extension as Gext, GetAssertionArgsBuilder};
use ctap_hid_fido2::fidokey::make_credential::{Extension as Mext, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};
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
    #[error("This key has a PIN. Enter the key's PIN and try again.")]
    PinRequired,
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
    #[error("The key refused the request.")]
    Denied,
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

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// Turns the library's error text, which carries the CTAP status code, into a plain message.
fn map_error(e: anyhow::Error) -> FidoError {
    let text = e.to_string();
    let code = |c: &str| text.contains(c);
    if text.contains("FIDO device not found") {
        FidoError::NoKey
    } else if text.contains("Multiple FIDO devices found") {
        FidoError::MoreThanOneKey
    } else if code("0x2E ") {
        FidoError::NotEnrolled
    } else if code("0x19 ") {
        FidoError::AlreadyAdded
    } else if code("0x2F ") || code("0x3A ") {
        FidoError::Timeout
    } else if code("0x36 ") {
        FidoError::PinRequired
    } else if code("0x31 ") {
        FidoError::WrongPin
    } else if code("0x32 ") || code("0x34 ") {
        FidoError::PinBlocked
    } else if code("0x27 ") {
        FidoError::Denied
    } else {
        FidoError::Other(text)
    }
}

fn device() -> Result<FidoKeyHid, FidoError> {
    let mut cfg = LibCfg::init();
    cfg.enable_keep_alive_msg = false;
    FidoKeyHidFactory::create(&cfg).map_err(map_error)
}

/// Makes a new credential on the key that is plugged in. `exclude` holds the
/// keys already added, so the same key cannot be added twice. `pin` is the
/// key's own PIN, needed only when the key has one.
pub fn enroll(exclude: &[&[u8]], pin: Option<Zeroizing<String>>) -> Result<Vec<u8>, FidoError> {
    let dev = device()?;
    let challenge = random::<32>();
    let mut args = MakeCredentialArgsBuilder::new(RP_ID, &challenge);
    args = match pin.as_deref() {
        Some(p) => args.pin(p),
        None => args.without_pin_and_uv(),
    };
    for id in exclude {
        args = args.exclude_authenticator(id);
    }
    let user_id = random::<16>();
    let user = PublicKeyCredentialUserEntity::new(Some(&user_id), Some("QuietLedger"), Some("QuietLedger"));
    let args = args.user_entity(&user).extensions(&[Mext::HmacSecret(Some(true))]).build();
    let made = dev.make_credential_with_args(&args).map_err(map_error)?;
    if !made.extensions.iter().any(|e| matches!(e, Mext::HmacSecret(Some(true)))) {
        return Err(FidoError::NoHmacSecret);
    }
    Ok(made.credential_descriptor.id)
}

/// Asks the plugged in key for the output of whichever enrolled credential it
/// holds. A silent check, with no touch, finds that credential first, because
/// each key has its own salt.
pub fn output(keys: &[Enrolled<'_>]) -> Result<Output, FidoError> {
    if keys.is_empty() {
        return Err(FidoError::NotEnrolled);
    }
    let dev = device()?;
    let mut found = None;
    for key in keys {
        let challenge = random::<32>();
        let probe = GetAssertionArgsBuilder::new(RP_ID, &challenge)
            .credential_id(key.credential_id)
            .without_pin_and_uv()
            .without_up()
            .build();
        match dev.get_assertion_with_args(&probe).map_err(map_error) {
            Ok(_) => {
                found = Some(key);
                break;
            }
            Err(FidoError::NotEnrolled) => continue,
            Err(e) => return Err(e),
        }
    }
    let key = found.ok_or(FidoError::NotEnrolled)?;
    let challenge = random::<32>();
    let args = GetAssertionArgsBuilder::new(RP_ID, &challenge)
        .credential_id(key.credential_id)
        .without_pin_and_uv()
        .extensions(&[Gext::HmacSecret(Some(key.salt))])
        .build();
    let signed = dev.get_assertion_with_args(&args).map_err(map_error)?;
    let assertion = signed.into_iter().next().ok_or(FidoError::NoHmacSecret)?;
    let secret = assertion
        .extensions
        .iter()
        .find_map(|e| match e {
            Gext::HmacSecret(Some(out)) => Some(Zeroizing::new(*out)),
            _ => None,
        })
        .ok_or(FidoError::NoHmacSecret)?;
    Ok(Output { credential_id: key.credential_id.to_vec(), secret })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(text: &str) -> FidoError {
        map_error(anyhow::anyhow!(text.to_string()))
    }

    #[test]
    fn key_answers_become_plain_messages() {
        assert_eq!(status("0x2E CTAP2_ERR_NO_CREDENTIALS    No valid credentials provided."), FidoError::NotEnrolled);
        assert_eq!(status("0x19 CTAP2_ERR_CREDENTIAL_EXCLUDED   Valid credential found in the exclude list."), FidoError::AlreadyAdded);
        assert_eq!(status("0x2F CTAP2_ERR_USER_ACTION_TIMEOUT   Timeout waiting for user interaction."), FidoError::Timeout);
        assert_eq!(status("0x36 CTAP2_ERR_PIN_REQUIRED  PIN is required for the selected operation."), FidoError::PinRequired);
        assert_eq!(status("0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid."), FidoError::WrongPin);
        assert_eq!(status("FIDO device not found."), FidoError::NoKey);
        assert_eq!(status("Multiple FIDO devices found."), FidoError::MoreThanOneKey);
        assert!(matches!(status("something new"), FidoError::Other(_)));
    }

    #[test]
    fn no_enrolled_keys_is_refused_before_touching_usb() {
        assert!(matches!(output(&[]), Err(FidoError::NotEnrolled)));
    }
}
