//! Security keys over USB through `ctap-hid-fido2`, used everywhere but Windows.

use crate::{random, Enrolled, FidoError, Output, RP_ID};
use ctap_hid_fido2::fidokey::get_assertion::{Extension as Gext, GetAssertionArgsBuilder};
use ctap_hid_fido2::fidokey::make_credential::{Extension as Mext, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};
use zeroize::Zeroizing;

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
    } else if code("0x35 ") {
        FidoError::PinNotSet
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
/// key's own PIN, which every key used with QuietLedger must have.
pub fn enroll(exclude: &[&[u8]], pin: Option<Zeroizing<String>>) -> Result<Vec<u8>, FidoError> {
    let pin = pin.filter(|p| !p.is_empty()).ok_or(FidoError::PinRequired)?;
    let dev = device()?;
    let challenge = random::<32>();
    let mut args = MakeCredentialArgsBuilder::new(RP_ID, &challenge).pin(&pin);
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
/// each key has its own salt. The key checks its PIN first, and gives a
/// different output without it, so only the real key with its PIN opens the vault.
pub fn output(keys: &[Enrolled<'_>], pin: Option<Zeroizing<String>>) -> Result<Output, FidoError> {
    if keys.is_empty() {
        return Err(FidoError::NotEnrolled);
    }
    let pin = pin.filter(|p| !p.is_empty()).ok_or(FidoError::PinRequired)?;
    let dev = device()?;
    let key = find(&dev, keys)?;
    let challenge = random::<32>();
    let args = GetAssertionArgsBuilder::new(RP_ID, &challenge)
        .credential_id(key.credential_id)
        .pin(&pin)
        .extensions(&[Gext::HmacSecret(Some(key.salt))])
        .build();
    let signed = dev.get_assertion_with_args(&args).map_err(map_error)?;
    let assertion = signed.into_iter().next().ok_or(FidoError::NoHmacSecret)?;
    if !assertion.flags.user_verified_result {
        return Err(FidoError::PinNotChecked);
    }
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

/// The output of a credential just added, asked for with a touch and no PIN,
/// only to check that it differs from the output with the PIN.
pub fn output_without_pin(key: &Enrolled<'_>) -> Result<Output, FidoError> {
    let dev = device()?;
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

/// Finds which enrolled credential the plugged in key holds, with a silent check and no touch.
fn find<'k, 'a>(dev: &FidoKeyHid, keys: &'k [Enrolled<'a>]) -> Result<&'k Enrolled<'a>, FidoError> {
    if keys.is_empty() {
        return Err(FidoError::NotEnrolled);
    }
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
    found.ok_or(FidoError::NotEnrolled)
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
        assert_eq!(status("0x35 CTAP2_ERR_PIN_NOT_SET   PIN not set."), FidoError::PinNotSet);
        assert_eq!(status("FIDO device not found."), FidoError::NoKey);
        assert_eq!(status("Multiple FIDO devices found."), FidoError::MoreThanOneKey);
        assert!(matches!(status("something new"), FidoError::Other(_)));
    }
}
