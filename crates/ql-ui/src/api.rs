//! Typed wrappers for the desktop shell's commands.

use ql_core::payload::*;
use serde::Deserialize;
use serde_json::json;

use crate::tauri::{invoke, NoArgs};

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AppInfo {
    pub version: String,
    pub commit: String,
    pub platform: String,
    pub data_dir: String,
    #[serde(default)]
    pub source: String,
    pub website: String,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct AuthStatus {
    pub ledger_exists: bool,
    pub state: String,
    #[serde(default)]
    pub has_security_key: bool,
    #[serde(default)]
    pub unlocked_by_key: bool,
    pub has_totp: bool,
    pub recovery_codes_left: usize,
    #[serde(default)]
    pub dev_build: bool,
    #[serde(default)]
    pub needs_key: bool,
    #[serde(default)]
    pub keys_dropped: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct MetalView {
    pub metal: String,
    pub ounces: f64,
    pub cost_minor: i64,
    pub lots: usize,
    pub spot_minor: Option<i64>,
    pub value_minor: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct TotalsView {
    pub total_owed: i64,
    pub monthly_debt_payments: i64,
    pub monthly_expenses: i64,
    pub total_savings: i64,
    pub total_investments: i64,
    pub metals_cost: i64,
    pub metals_market_value: Option<i64>,
    pub metals_value: i64,
    pub total_assets: i64,
    pub net_worth: i64,
    pub monthly_need: i64,
    pub months_covered: f64,
    pub metals: Vec<MetalView>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Snapshot {
    pub ledger: BackupFile,
    pub totals: TotalsView,
    pub payoff: Payoff,
    pub interest_saved_minor: i64,
    pub months_saved: Option<i32>,
    #[serde(default)]
    pub online_prices: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct PickedBackup {
    pub path: String,
    pub sealed: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BackupPreview {
    pub app_version: String,
    pub exported_at: i64,
    pub from_phone: bool,
    pub debts: usize,
    pub expenses: usize,
    pub savings: usize,
    pub metal_lots: usize,
    pub holdings: usize,
    pub balance_changes: usize,
    pub totals: TotalsView,
    pub replaces_existing: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct FidelityPreview {
    pub accounts: Vec<String>,
    pub positions: usize,
    pub cash_minor: i64,
    pub total_minor: i64,
    pub skipped: Vec<String>,
    pub downloaded_at: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct TotpSetup {
    pub secret: String,
    pub qr_svg: String,
}

pub async fn app_info() -> Result<AppInfo, String> { invoke("app_info", NoArgs {}).await }
pub async fn open_source_page() -> Result<(), String> { invoke("open_source_page", NoArgs {}).await }
pub async fn open_website() -> Result<(), String> { invoke("open_website", NoArgs {}).await }
pub async fn auth_status() -> Result<AuthStatus, String> { invoke("auth_status", NoArgs {}).await }
pub async fn create_ledger(passphrase: String, confirm: String) -> Result<(), String> {
    invoke("create_ledger", json!({ "passphrase": passphrase, "confirm": confirm })).await
}
pub async fn dev_unlock() -> Result<Option<AuthStatus>, String> { invoke("dev_unlock", NoArgs {}).await }
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct KeyInfo {
    pub label: String,
    pub credential_id: String,
}

pub async fn unlock_with_key(passphrase: String, pin: String) -> Result<AuthStatus, String> {
    invoke("unlock_with_key", json!({ "passphrase": passphrase, "pin": pin })).await
}
pub async fn unlock_with_recovery(passphrase: String, code: String) -> Result<AuthStatus, String> {
    invoke("unlock_with_recovery", json!({ "passphrase": passphrase, "code": code })).await
}
pub async fn reset_passphrase(code: String, new: String, confirm: String, pin: String) -> Result<AuthStatus, String> {
    invoke("reset_passphrase", json!({ "code": code, "new": new, "confirm": confirm, "pin": pin })).await
}
pub async fn security_keys() -> Result<Vec<KeyInfo>, String> {
    invoke("security_keys", NoArgs {}).await
}
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct KeyAdded {
    pub keys: Vec<KeyInfo>,
    pub recovery_codes: Vec<String>,
}
pub async fn add_security_key(passphrase: String, label: String, pin: String) -> Result<KeyAdded, String> {
    invoke("add_security_key", json!({ "passphrase": passphrase, "label": label, "pin": pin })).await
}
pub async fn remove_security_key(credential_id: String, passphrase: String) -> Result<Vec<KeyInfo>, String> {
    invoke("remove_security_key", json!({ "credentialId": credential_id, "passphrase": passphrase })).await
}
pub async fn keep_security_key(credential_id: String, pin: String) -> Result<(), String> {
    invoke("keep_security_key", json!({ "credentialId": credential_id, "pin": pin })).await
}
pub async fn finish_rotation() -> Result<Vec<KeyInfo>, String> { invoke("finish_rotation", NoArgs {}).await }
pub async fn cancel_rotation() -> Result<(), String> { invoke("cancel_rotation", NoArgs {}).await }
pub async fn unlock(passphrase: String, remember: bool) -> Result<AuthStatus, String> {
    invoke("unlock", json!({ "passphrase": passphrase, "remember": remember })).await
}
pub async fn verify_code(code: String) -> Result<AuthStatus, String> {
    invoke("verify_code", json!({ "code": code })).await
}
pub async fn lock() -> Result<(), String> { invoke("lock", NoArgs {}).await }
pub async fn snapshot(extra_monthly_minor: i64) -> Result<Snapshot, String> {
    invoke("snapshot", json!({ "extraMonthlyMinor": extra_monthly_minor })).await
}
pub async fn save_debt(debt: Debt) -> Result<i64, String> { invoke("save_debt", json!({ "debt": debt })).await }
pub async fn delete_debt(id: i64) -> Result<(), String> { invoke("delete_debt", json!({ "id": id })).await }
pub async fn save_expense(expense: RecurringExpense) -> Result<i64, String> {
    invoke("save_expense", json!({ "expense": expense })).await
}
pub async fn delete_expense(id: i64) -> Result<(), String> { invoke("delete_expense", json!({ "id": id })).await }
pub async fn save_savings(account: SavingsAccount) -> Result<i64, String> {
    invoke("save_savings", json!({ "account": account })).await
}
pub async fn delete_savings(id: i64) -> Result<(), String> { invoke("delete_savings", json!({ "id": id })).await }
pub async fn save_metal_lot(lot: MetalLot) -> Result<i64, String> { invoke("save_metal_lot", json!({ "lot": lot })).await }
pub async fn delete_metal_lot(id: i64) -> Result<(), String> { invoke("delete_metal_lot", json!({ "id": id })).await }
pub async fn set_spot_price(metal: String, price_minor: i64) -> Result<(), String> {
    invoke("set_spot_price", json!({ "metal": metal, "priceMinor": price_minor })).await
}
pub async fn clear_spot_price(metal: String) -> Result<(), String> {
    invoke("clear_spot_price", json!({ "metal": metal })).await
}
pub async fn delete_holdings_account(account: String) -> Result<usize, String> {
    invoke("delete_holdings_account", json!({ "account": account })).await
}
pub async fn pick_backup() -> Result<Option<PickedBackup>, String> { invoke("pick_backup", NoArgs {}).await }
pub async fn pick_server_key() -> Result<Option<String>, String> { invoke("pick_server_key", NoArgs {}).await }
pub async fn open_backup(path: String, passphrase: String, key_path: Option<String>) -> Result<BackupPreview, String> {
    invoke("open_backup", json!({ "path": path, "passphrase": passphrase, "keyPath": key_path })).await
}
pub async fn commit_restore(confirm: String) -> Result<(), String> {
    invoke("commit_restore", json!({ "confirm": confirm })).await
}
pub async fn export_backup(passphrase: String, confirm: String) -> Result<Option<String>, String> {
    invoke("export_backup", json!({ "passphrase": passphrase, "confirm": confirm })).await
}
pub async fn pick_fidelity() -> Result<Option<FidelityPreview>, String> { invoke("pick_fidelity", NoArgs {}).await }
pub async fn commit_fidelity() -> Result<usize, String> { invoke("commit_fidelity", NoArgs {}).await }
pub async fn totp_begin() -> Result<TotpSetup, String> { invoke("totp_begin", NoArgs {}).await }
pub async fn totp_enable(secret: String, code: String) -> Result<Vec<String>, String> {
    invoke("totp_enable", json!({ "secret": secret, "code": code })).await
}
pub async fn totp_disable(code: String) -> Result<(), String> { invoke("totp_disable", json!({ "code": code })).await }
pub async fn recovery_regenerate(code: String, passphrase: String) -> Result<Vec<String>, String> {
    invoke("recovery_regenerate", json!({ "code": code, "passphrase": passphrase })).await
}
pub async fn change_passphrase(current: String, new: String, confirm: String) -> Result<Vec<KeyInfo>, String> {
    invoke("change_passphrase", json!({ "current": current, "new": new, "confirm": confirm })).await
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PriceReport {
    pub updated: usize,
    pub failed: Vec<String>,
}

pub async fn set_online_prices(allow: bool) -> Result<(), String> {
    invoke("set_online_prices", json!({ "allow": allow })).await
}
pub async fn refresh_metal_prices() -> Result<PriceReport, String> { invoke("refresh_metal_prices", json!({})).await }
pub async fn refresh_holding_prices() -> Result<PriceReport, String> { invoke("refresh_holding_prices", json!({})).await }

pub async fn copy_recovery_codes(codes: Vec<String>) -> Result<(), String> { invoke("copy_recovery_codes", json!({ "codes": codes })).await }
pub async fn save_recovery_codes(codes: Vec<String>) -> Result<Option<String>, String> { invoke("save_recovery_codes", json!({ "codes": codes })).await }
