//! Ledgers written by older releases must keep opening after the bundled SQLCipher changes.
//! `fixtures/ledger-1.1.0.db` was made by 1.1.0, which bundled SQLCipher with SQLite 3.45.3,
//! using the key `[7; 32]` and made up figures.

use ql_core::payload::{Debt, SavingsAccount};
use ql_store::{Store, StoreError};

const KEY: [u8; 32] = [7; 32];

fn copy_fixture(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("ledger.db");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ledger-1.1.0.db");
    std::fs::copy(fixture, &path).unwrap();
    path
}

#[test]
fn ledger_from_1_1_0_opens() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&copy_fixture(&dir), &KEY).unwrap();
    let debts = store.list::<Debt>().unwrap();
    assert_eq!(debts.len(), 1);
    assert_eq!(debts[0].name, "Demo card");
    assert_eq!(debts[0].current_balance_minor, 123_456);
    assert_eq!(debts[0].scheduled_payment_minor, 7_500);
    assert_eq!(store.list::<SavingsAccount>().unwrap()[0].name, "Rainy day");
    assert_eq!(store.setting("demo").unwrap().as_deref(), Some("made by 1.1.0"));
}

#[test]
fn ledger_from_1_1_0_still_needs_its_key() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(Store::open(&copy_fixture(&dir), &[8; 32]), Err(StoreError::WrongKey)));
}
