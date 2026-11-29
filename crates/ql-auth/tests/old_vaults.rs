//! Vaults written by earlier releases must keep opening. The fixture was made
//! by the 0.2.1 vault code, which is unchanged since 0.1.0, with a test-only
//! passphrase, TOTP secret and the TEST key stretching settings.

use std::path::Path;

use ql_auth::{totp, Vault, VaultError};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault-0.2.1.json");
const PASSPHRASE: &str = "fixture passphrase";
const DATABASE_KEY: &str = "9a256ee4805bd97647031003ae4495f674a092c7ea8dcf2f8d44fc57be4249b9";
const TOTP_SECRET: &[u8] = b"12345678901234567890";
const RECOVERY_CODE: &str = "W7PR-TCYE";
const NOW: i64 = 1_800_000_000;

fn load() -> Vault {
    let vault = Vault::load(Path::new(FIXTURE)).expect("fixture loads");
    assert!(vault.has_totp(), "fixture has the authenticator on");
    assert_eq!(vault.recovery_codes_left(), 8, "fixture has 8 recovery codes");
    assert!(!vault.has_security_keys());
    vault
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn passphrase_opens_the_same_database_key() {
    let unlocked = load().unlock(PASSPHRASE).expect("0.2.1 vault unlocks");
    assert_eq!(hex(unlocked.database_key()), DATABASE_KEY);
    assert!(!unlocked.by_security_key());
}

#[test]
fn wrong_passphrase_is_refused() {
    assert!(matches!(load().unlock("not the passphrase"), Err(VaultError::WrongPassphrase)));
}

#[test]
fn authenticator_and_recovery_codes_still_work() {
    let mut vault = load();
    let unlocked = vault.unlock(PASSPHRASE).unwrap();
    vault.check_second_factor(&unlocked, &totp::code(TOTP_SECRET, NOW), NOW).expect("old TOTP secret decrypts");
    vault.check_second_factor(&unlocked, RECOVERY_CODE, NOW).expect("old recovery code works");
    assert_eq!(vault.recovery_codes_left(), 7);
}
