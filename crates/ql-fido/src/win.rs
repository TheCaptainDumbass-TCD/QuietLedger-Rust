//! Security keys through the Windows security key service in `webauthn.dll`.
//! Windows lets only administrators open a security key over USB, so this is
//! the path a normal user has. Windows shows its own touch and PIN prompts.

use crate::{random, Enrolled, FidoError, Output, RP_ID};
use std::ptr::null_mut;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{BOOL, HWND};
use windows::Win32::Networking::WindowsWebServices::*;
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use zeroize::Zeroizing;

const TIMEOUT_MS: u32 = 30_000;

/// Version 3 of the Windows security key service is the first that returns hmac-secret output.
fn check_api_version() -> Result<(), FidoError> {
    // SAFETY: takes no arguments and only reads the loaded library's version.
    if unsafe { WebAuthNGetApiVersionNumber() } < WEBAUTHN_API_VERSION_3 {
        return Err(FidoError::WindowsTooOld);
    }
    Ok(())
}

/// Copies bytes Windows returned, refusing a null pointer or an empty answer.
///
/// # Safety
/// A non-null `ptr` must point at `len` readable bytes.
unsafe fn copy_bytes(ptr: *const u8, len: u32) -> Result<Vec<u8>, FidoError> {
    if ptr.is_null() || len == 0 {
        return Err(FidoError::Other("Windows returned an empty answer from the key.".into()));
    }
    Ok(std::slice::from_raw_parts(ptr, len as usize).to_vec())
}

fn map_error(e: windows::core::Error) -> FidoError {
    let name = unsafe { WebAuthNGetErrorName(e.code()).to_string() }.unwrap_or_default();
    match name.as_str() {
        "InvalidStateError" => FidoError::AlreadyAdded,
        "NotAllowedError" => FidoError::Canceled,
        "NotSupportedError" => FidoError::NoHmacSecret,
        _ => FidoError::Other(format!("{name} {}", e.message())),
    }
}

/// Client data Windows hashes into the request. Nothing checks it later, so
/// it only has to be well formed and fresh.
fn client_json(kind: &str) -> Vec<u8> {
    let challenge: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
    format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{RP_ID}"}}"#).into_bytes()
}

fn client_data(json: &mut [u8]) -> WEBAUTHN_CLIENT_DATA {
    WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: json.len() as u32,
        pbClientDataJSON: json.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    }
}

fn credential(id: &mut [u8]) -> WEBAUTHN_CREDENTIAL {
    WEBAUTHN_CREDENTIAL {
        dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
        cbId: id.len() as u32,
        pbId: id.as_mut_ptr(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    }
}

/// Makes a new credential on the key the user touches. `exclude` holds the
/// keys already added. Windows asks for the key's PIN itself, so `pin` is unused.
pub fn enroll(exclude: &[&[u8]], _pin: Option<Zeroizing<String>>) -> Result<Vec<u8>, FidoError> {
    check_api_version()?;
    let rp_id = HSTRING::from(RP_ID);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: PCWSTR(rp_id.as_ptr()),
        pwszName: windows::core::w!("QuietLedger"),
        pwszIcon: PCWSTR::null(),
    };
    let mut user_id = random::<16>();
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: user_id.len() as u32,
        pbId: user_id.as_mut_ptr(),
        pwszName: windows::core::w!("QuietLedger"),
        pwszIcon: PCWSTR::null(),
        pwszDisplayName: windows::core::w!("QuietLedger"),
    };
    let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: &mut alg };
    let mut ids: Vec<Vec<u8>> = exclude.iter().map(|id| id.to_vec()).collect();
    let mut excluded: Vec<WEBAUTHN_CREDENTIAL> = ids.iter_mut().map(|id| credential(id)).collect();
    let mut on = BOOL(1);
    let mut ext = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: std::mem::size_of::<BOOL>() as u32,
        pvExtension: &mut on as *mut BOOL as *mut _,
    };
    let mut json = client_json("webauthn.create");
    let client = client_data(&mut json);
    // SAFETY: every pointer in the options points at a local that outlives the call.
    unsafe {
        let mut opts: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS = std::mem::zeroed();
        opts.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_CURRENT_VERSION;
        opts.dwTimeoutMilliseconds = TIMEOUT_MS;
        opts.CredentialList = WEBAUTHN_CREDENTIALS { cCredentials: excluded.len() as u32, pCredentials: excluded.as_mut_ptr() };
        opts.Extensions = WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: &mut ext };
        opts.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        opts.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED;
        let hwnd: HWND = GetForegroundWindow();
        let made = WebAuthNAuthenticatorMakeCredential(hwnd, &rp, &user, &params, &client, Some(&opts)).map_err(map_error)?;
        let a = &*made;
        let id = copy_bytes(a.pbCredentialId, a.cbCredentialId);
        let mut hmac = false;
        if !a.Extensions.pExtensions.is_null() {
            for i in 0..a.Extensions.cExtensions as usize {
                let e = &*a.Extensions.pExtensions.add(i);
                if !e.pwszExtensionIdentifier.is_null()
                    && e.pwszExtensionIdentifier.to_string().unwrap_or_default() == "hmac-secret"
                    && !e.pvExtension.is_null()
                    && e.cbExtension as usize >= std::mem::size_of::<BOOL>()
                {
                    hmac = (*(e.pvExtension as *const BOOL)).as_bool();
                }
            }
        }
        WebAuthNFreeCredentialAttestation(Some(made));
        if !hmac {
            return Err(FidoError::NoHmacSecret);
        }
        id
    }
}

/// Asks the key the user touches for the output of whichever enrolled
/// credential it holds. Windows sends every credential with its own salt, so
/// one touch is enough.
pub fn output(keys: &[Enrolled<'_>]) -> Result<Output, FidoError> {
    if keys.is_empty() {
        return Err(FidoError::NotEnrolled);
    }
    check_api_version()?;
    let mut ids: Vec<Vec<u8>> = keys.iter().map(|k| k.credential_id.to_vec()).collect();
    let mut salts: Vec<Zeroizing<[u8; 32]>> = keys.iter().map(|k| Zeroizing::new(k.salt)).collect();
    let mut salt_refs: Vec<WEBAUTHN_HMAC_SECRET_SALT> = salts
        .iter_mut()
        .map(|s| WEBAUTHN_HMAC_SECRET_SALT { cbFirst: 32, pbFirst: s.as_mut_ptr(), cbSecond: 0, pbSecond: null_mut() })
        .collect();
    let mut allowed: Vec<WEBAUTHN_CREDENTIAL> = ids.iter_mut().map(|id| credential(id)).collect();
    let mut with_salt: Vec<WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT> = ids
        .iter_mut()
        .zip(salt_refs.iter_mut())
        .map(|(id, s)| WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT {
            cbCredID: id.len() as u32,
            pbCredID: id.as_mut_ptr(),
            pHmacSecretSalt: s,
        })
        .collect();
    let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: null_mut(),
        cCredWithHmacSecretSaltList: with_salt.len() as u32,
        pCredWithHmacSecretSaltList: with_salt.as_mut_ptr(),
    };
    let rp_id = HSTRING::from(RP_ID);
    let mut json = client_json("webauthn.get");
    let client = client_data(&mut json);
    // SAFETY: every pointer in the options points at a local that outlives the call.
    unsafe {
        let mut opts: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS = std::mem::zeroed();
        opts.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION;
        opts.dwTimeoutMilliseconds = TIMEOUT_MS;
        opts.CredentialList = WEBAUTHN_CREDENTIALS { cCredentials: allowed.len() as u32, pCredentials: allowed.as_mut_ptr() };
        opts.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        opts.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED;
        opts.dwFlags = WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG;
        opts.pHmacSecretSaltValues = &mut values;
        let hwnd: HWND = GetForegroundWindow();
        let signed =
            WebAuthNAuthenticatorGetAssertion(hwnd, PCWSTR(rp_id.as_ptr()), &client, Some(&opts)).map_err(map_error)?;
        let a = &*signed;
        let result = (|| {
            if a.dwVersion < WEBAUTHN_ASSERTION_VERSION_3 || a.pHmacSecret.is_null() || (*a.pHmacSecret).cbFirst != 32 || (*a.pHmacSecret).pbFirst.is_null() {
                return Err(FidoError::NoHmacSecret);
            }
            let h = &*a.pHmacSecret;
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(std::slice::from_raw_parts(h.pbFirst, 32));
            let credential_id = copy_bytes(a.Credential.pbId, a.Credential.cbId)?;
            if !keys.iter().any(|k| k.credential_id == credential_id.as_slice()) {
                return Err(FidoError::NotEnrolled);
            }
            Ok(Output { credential_id, secret })
        })();
        WebAuthNFreeAssertion(signed);
        result
    }
}

/// Checks the key's PIN, which Windows asks for in its own window, with a
/// touch of an enrolled credential, and returns that credential. The key must
/// report that it verified the user.
pub fn verify_pin(keys: &[Enrolled<'_>], _pin: Option<Zeroizing<String>>) -> Result<Vec<u8>, FidoError> {
    if keys.is_empty() {
        return Err(FidoError::NotEnrolled);
    }
    check_api_version()?;
    let mut ids: Vec<Vec<u8>> = keys.iter().map(|k| k.credential_id.to_vec()).collect();
    let mut allowed: Vec<WEBAUTHN_CREDENTIAL> = ids.iter_mut().map(|id| credential(id)).collect();
    let rp_id = HSTRING::from(RP_ID);
    let mut json = client_json("webauthn.get");
    let client = client_data(&mut json);
    // SAFETY: every pointer in the options points at a local that outlives the call.
    unsafe {
        let mut opts: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS = std::mem::zeroed();
        opts.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION;
        opts.dwTimeoutMilliseconds = TIMEOUT_MS;
        opts.CredentialList = WEBAUTHN_CREDENTIALS { cCredentials: allowed.len() as u32, pCredentials: allowed.as_mut_ptr() };
        opts.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        opts.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        let hwnd: HWND = GetForegroundWindow();
        let signed =
            WebAuthNAuthenticatorGetAssertion(hwnd, PCWSTR(rp_id.as_ptr()), &client, Some(&opts)).map_err(map_error)?;
        let a = &*signed;
        let result = (|| {
            let data = copy_bytes(a.pbAuthenticatorData, a.cbAuthenticatorData)?;
            if !user_verified(&data) {
                return Err(FidoError::PinNotChecked);
            }
            let credential_id = copy_bytes(a.Credential.pbId, a.Credential.cbId)?;
            if !keys.iter().any(|k| k.credential_id == credential_id.as_slice()) {
                return Err(FidoError::NotEnrolled);
            }
            Ok(credential_id)
        })();
        WebAuthNFreeAssertion(signed);
        result
    }
}

/// The UV bit in the flags byte that follows the 32 byte RP ID hash.
fn user_verified(authenticator_data: &[u8]) -> bool {
    authenticator_data.get(32).is_some_and(|flags| flags & 0x04 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_null_or_empty_answer_is_an_error() {
        let data = [7u8; 4];
        // SAFETY: null and empty are refused before reading; `data` holds 4 bytes.
        unsafe {
            assert!(copy_bytes(std::ptr::null(), 4).is_err());
            assert!(copy_bytes(data.as_ptr(), 0).is_err());
            assert_eq!(copy_bytes(data.as_ptr(), 4).unwrap(), data.to_vec());
        }
    }

    #[test]
    fn reads_the_user_verified_flag() {
        let mut data = [0u8; 37];
        assert!(!user_verified(&data));
        data[32] = 0x05;
        assert!(user_verified(&data));
        assert!(!user_verified(&data[..32]));
    }
}
