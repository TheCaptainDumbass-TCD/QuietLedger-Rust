//! Commands the UI calls. Only the two price refresh commands connect out,
//! and only after the user has allowed online prices.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use ql_auth::{totp, KdfParams, Vault};
use ql_core::ledger::Totals;
use ql_core::payload::*;
use ql_core::{payoff, Money};
use ql_store::Store;
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

pub type CmdResult<T> = Result<T, String>;

const DB_FILE: &str = "quietledger.db";
const VAULT_FILE: &str = "vault.json";
const REPLACE_WORD: &str = "REPLACE";
const ONLINE_PRICES: &str = "online_prices";
const PRICES_OFF: &str = "Online prices are turned off. Turn them on in Settings.";

pub enum Session {
    Locked,
    /// Passphrase accepted, waiting for the authenticator code.
    AwaitingCode { vault: Vault, unlocked: ql_auth::vault::Unlocked },
    Open { vault: Vault, store: Box<Store>, unlocked: ql_auth::vault::Unlocked },
}

pub enum Pending {
    Restore(Box<BackupFile>),
    Fidelity(Vec<Holding>),
}

pub struct AppState {
    pub dir: PathBuf,
    pub session: Mutex<Session>,
    pub pending: Mutex<Option<Pending>>,
}

impl AppState {
    fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join(DB_FILE)
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn session<'a>(state: &'a State<'_, AppState>) -> MutexGuard<'a, Session> {
    state.session.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_seconds() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Runs `f` with the open store, or says the ledger is locked.
fn with_store<T>(state: &State<'_, AppState>, f: impl FnOnce(&mut Store) -> CmdResult<T>) -> CmdResult<T> {
    match &mut *session(state) {
        Session::Open { store, .. } => f(store),
        _ => Err("The ledger is locked.".into()),
    }
}

fn with_vault<T>(
    state: &State<'_, AppState>,
    f: impl FnOnce(&mut Vault, &ql_auth::vault::Unlocked) -> CmdResult<T>,
) -> CmdResult<T> {
    let path = state.vault_path();
    match &mut *session(state) {
        Session::Open { vault, unlocked, .. } => {
            let out = f(vault, unlocked)?;
            vault.save(&path).map_err(err)?;
            Ok(out)
        }
        _ => Err("The ledger is locked.".into()),
    }
}

#[derive(Serialize)]
pub struct AppInfo {
    name: &'static str,
    version: &'static str,
    commit: &'static str,
    platform: String,
    data_dir: String,
}

#[tauri::command]
pub fn app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        name: "QuietLedger",
        version: env!("CARGO_PKG_VERSION"),
        commit: env!("QL_BUILD_COMMIT"),
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        data_dir: state.dir.display().to_string(),
    }
}

#[derive(Serialize)]
pub struct AuthStatus {
    ledger_exists: bool,
    /// "locked", "code" or "open"
    state: &'static str,
    needs_security_key: bool,
    has_totp: bool,
    recovery_codes_left: usize,
}

#[tauri::command]
pub fn auth_status(state: State<'_, AppState>) -> AuthStatus {
    let exists = state.vault_path().exists();
    let s = session(&state);
    let vault = match &*s {
        Session::Open { vault, .. } | Session::AwaitingCode { vault, .. } => Some(vault.clone()),
        Session::Locked => Vault::load(&state.vault_path()).ok(),
    };
    AuthStatus {
        ledger_exists: exists,
        state: match &*s {
            Session::Locked => "locked",
            Session::AwaitingCode { .. } => "code",
            Session::Open { .. } => "open",
        },
        needs_security_key: vault.as_ref().is_some_and(|v| v.needs_security_key()),
        has_totp: vault.as_ref().is_some_and(|v| v.has_totp()),
        recovery_codes_left: vault.as_ref().map_or(0, |v| v.recovery_codes_left()),
    }
}

#[tauri::command]
pub async fn create_ledger(state: State<'_, AppState>, passphrase: String, confirm: String) -> CmdResult<()> {
    if passphrase != confirm {
        return Err("The two passphrases do not match.".into());
    }
    if state.vault_path().exists() || state.db_path().exists() {
        return Err("A ledger already exists on this computer.".into());
    }
    let (vault, unlocked) = Vault::create(&passphrase, KdfParams::default()).map_err(err)?;
    let store = Store::open(&state.db_path(), unlocked.database_key()).map_err(err)?;
    vault.save(&state.vault_path()).map_err(err)?;
    *session(&state) = Session::Open { vault, store: Box::new(store), unlocked };
    Ok(())
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, passphrase: String) -> CmdResult<AuthStatus> {
    let vault = Vault::load(&state.vault_path()).map_err(err)?;
    if vault.needs_security_key() {
        return Err("This ledger needs a security key, which this build cannot read yet.".into());
    }
    let unlocked = vault.unlock(&passphrase, None).map_err(err)?;
    if vault.has_totp() {
        *session(&state) = Session::AwaitingCode { vault, unlocked };
    } else {
        let store = Store::open(&state.db_path(), unlocked.database_key()).map_err(err)?;
        *session(&state) = Session::Open { vault, store: Box::new(store), unlocked };
    }
    Ok(auth_status(state))
}

#[tauri::command]
pub fn verify_code(state: State<'_, AppState>, code: String) -> CmdResult<AuthStatus> {
    {
        let mut s = session(&state);
        let Session::AwaitingCode { vault, unlocked } = &mut *s else {
            return Err("No code is needed right now.".into());
        };
        let before = vault.recovery_codes_left();
        vault.check_second_factor(unlocked, &code, now_seconds()).map_err(err)?;
        if vault.recovery_codes_left() != before {
            vault.save(&state.vault_path()).map_err(err)?;
        }
        let store = Store::open(&state.db_path(), unlocked.database_key()).map_err(err)?;
        if let Session::AwaitingCode { vault, unlocked } = std::mem::replace(&mut *s, Session::Locked) {
            *s = Session::Open { vault, store: Box::new(store), unlocked };
        }
    }
    Ok(auth_status(state))
}

#[tauri::command]
pub fn lock(state: State<'_, AppState>) {
    *session(&state) = Session::Locked;
    *state.pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[derive(Serialize)]
pub struct MetalView {
    metal: String,
    ounces: f64,
    cost_minor: i64,
    lots: usize,
    spot_minor: Option<i64>,
    value_minor: Option<i64>,
}

#[derive(Serialize)]
pub struct TotalsView {
    total_owed: i64,
    monthly_debt_payments: i64,
    monthly_expenses: i64,
    total_savings: i64,
    total_investments: i64,
    metals_cost: i64,
    metals_market_value: Option<i64>,
    metals_value: i64,
    total_assets: i64,
    net_worth: i64,
    monthly_need: i64,
    months_covered: f64,
    metals: Vec<MetalView>,
}

impl TotalsView {
    fn of(t: &Totals) -> TotalsView {
        TotalsView {
            total_owed: t.total_owed.minor(),
            monthly_debt_payments: t.monthly_debt_payments.minor(),
            monthly_expenses: t.monthly_expenses.minor(),
            total_savings: t.total_savings.minor(),
            total_investments: t.total_investments.minor(),
            metals_cost: t.metals_cost.minor(),
            metals_market_value: t.metals_market_value.map(Money::minor),
            metals_value: t.metals_value().minor(),
            total_assets: t.total_assets().minor(),
            net_worth: t.net_worth().minor(),
            monthly_need: t.monthly_need().minor(),
            months_covered: t.months_covered(),
            metals: t
                .metals
                .iter()
                .map(|m| MetalView {
                    metal: m.metal.clone(),
                    ounces: m.ounces(),
                    cost_minor: m.cost.minor(),
                    lots: m.lots,
                    spot_minor: m.spot.map(Money::minor),
                    value_minor: m.market_value().map(Money::minor),
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
pub struct Snapshot {
    ledger: BackupFile,
    totals: TotalsView,
    payoff: Payoff,
    interest_saved_minor: i64,
    months_saved: Option<i32>,
    online_prices: Option<bool>,
}

#[tauri::command]
pub fn snapshot(state: State<'_, AppState>, extra_monthly_minor: Option<i64>) -> CmdResult<Snapshot> {
    with_store(&state, |store| {
        let ledger = store.export(env!("CARGO_PKG_VERSION")).map_err(err)?;
        let extra = Money::from_minor(extra_monthly_minor.unwrap_or(0).max(0));
        let cmp = payoff::compare(&ledger.debts, chrono::Local::now().date_naive(), extra);
        Ok(Snapshot {
            totals: TotalsView::of(&Totals::of(&ledger)),
            payoff: cmp.to_payload(now_millis()),
            interest_saved_minor: cmp.interest_saved().minor(),
            months_saved: cmp.months_saved(),
            online_prices: online_prices(store)?,
            ledger: BackupFile { payoff: None, ..ledger },
        })
    })
}

fn require_name(name: &str) -> CmdResult<()> {
    if name.trim().is_empty() {
        return Err("A name is required.".into());
    }
    Ok(())
}

#[tauri::command]
pub fn save_debt(state: State<'_, AppState>, debt: Debt) -> CmdResult<i64> {
    require_name(&debt.name)?;
    with_store(&state, |s| s.save_debt(&debt, "MANUAL").map_err(err))
}

#[tauri::command]
pub fn delete_debt(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    with_store(&state, |s| s.delete::<Debt>(id).map_err(err))
}

#[tauri::command]
pub fn save_expense(state: State<'_, AppState>, expense: RecurringExpense) -> CmdResult<i64> {
    require_name(&expense.name)?;
    let mut e = expense;
    e.updated_at = now_millis();
    with_store(&state, |s| {
        if e.id == 0 {
            e.created_at = e.updated_at;
            s.insert(&e).map_err(err)
        } else {
            s.update(&e).map_err(err).map(|_| e.id)
        }
    })
}

#[tauri::command]
pub fn delete_expense(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    with_store(&state, |s| s.delete::<RecurringExpense>(id).map_err(err))
}

#[tauri::command]
pub fn save_savings(state: State<'_, AppState>, account: SavingsAccount) -> CmdResult<i64> {
    require_name(&account.name)?;
    with_store(&state, |s| s.save_savings(&account, "MANUAL").map_err(err))
}

#[tauri::command]
pub fn delete_savings(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    with_store(&state, |s| s.delete::<SavingsAccount>(id).map_err(err))
}

#[tauri::command]
pub fn save_metal_lot(state: State<'_, AppState>, lot: MetalLot) -> CmdResult<i64> {
    if lot.metal.trim().is_empty() {
        return Err("Choose a metal.".into());
    }
    if lot.quantity_milli <= 0 || lot.unit_weight_micro_oz <= 0 {
        return Err("Quantity and weight must be more than zero.".into());
    }
    let mut lot = lot;
    with_store(&state, |s| {
        if lot.id == 0 {
            lot.created_at = now_millis();
            s.insert(&lot).map_err(err)
        } else {
            s.update(&lot).map_err(err).map(|_| lot.id)
        }
    })
}

#[tauri::command]
pub fn delete_metal_lot(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    with_store(&state, |s| s.delete::<MetalLot>(id).map_err(err))
}

#[tauri::command]
pub fn set_spot_price(state: State<'_, AppState>, metal: String, price_minor: i64) -> CmdResult<()> {
    if price_minor <= 0 {
        return Err("The price must be more than zero.".into());
    }
    with_store(&state, |s| s.set_spot_price(&metal, Money::from_minor(price_minor)).map_err(err))
}

#[tauri::command]
pub fn clear_spot_price(state: State<'_, AppState>, metal: String) -> CmdResult<()> {
    with_store(&state, |s| s.clear_spot_price(&metal).map_err(err))
}

#[tauri::command]
pub fn delete_holdings_account(state: State<'_, AppState>, account: String) -> CmdResult<usize> {
    with_store(&state, |s| s.delete_holdings_account(&account).map_err(err))
}

fn pick(app: &AppHandle, title: &str, name: &str, ext: &[&str]) -> CmdResult<Option<PathBuf>> {
    match app.dialog().file().set_title(title).add_filter(name, ext).blocking_pick_file() {
        None => Ok(None),
        Some(p) => p.into_path().map(Some).map_err(err),
    }
}

#[tauri::command]
pub async fn pick_backup(app: AppHandle) -> CmdResult<Option<String>> {
    Ok(pick(&app, "Open a QuietLedger backup", "QuietLedger backup", &[ql_backup::FILE_EXTENSION])?
        .map(|p| p.display().to_string()))
}

#[derive(Serialize)]
pub struct BackupPreview {
    app_version: String,
    exported_at: i64,
    from_phone: bool,
    debts: usize,
    expenses: usize,
    savings: usize,
    metal_lots: usize,
    holdings: usize,
    balance_changes: usize,
    totals: TotalsView,
    replaces_existing: bool,
}

/// Decrypts a passphrase backup and shows what is in it. Nothing changes yet.
#[tauri::command]
pub async fn open_backup(state: State<'_, AppState>, path: String, passphrase: String) -> CmdResult<BackupPreview> {
    let bytes = std::fs::read(Path::new(&path)).map_err(err)?;
    let json = ql_backup::read_passphrase(&bytes, &passphrase).map_err(err)?;
    let file = ql_backup::parse(&json).map_err(err)?;
    let replaces_existing = with_store(&state, |s| s.is_empty().map(|e| !e).map_err(err))?;
    let preview = BackupPreview {
        app_version: file.app_version.clone(),
        exported_at: file.exported_at,
        from_phone: file.is_from_phone(),
        debts: file.debts.len(),
        expenses: file.recurring_expenses.len(),
        savings: file.savings_accounts.len(),
        metal_lots: file.metal_lots.len(),
        holdings: file.holdings.len(),
        balance_changes: file.balance_changes.len(),
        totals: TotalsView::of(&Totals::of(&file)),
        replaces_existing,
    };
    *state.pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(Pending::Restore(Box::new(file)));
    Ok(preview)
}

/// Replaces the ledger with the opened backup. Typing REPLACE is required
/// when the ledger already holds data.
#[tauri::command]
pub fn commit_restore(state: State<'_, AppState>, confirm: String) -> CmdResult<()> {
    let pending = state.pending.lock().unwrap_or_else(|e| e.into_inner()).take();
    let Some(Pending::Restore(file)) = pending else {
        return Err("Open a backup first.".into());
    };
    with_store(&state, |s| {
        if !s.is_empty().map_err(err)? && confirm.trim() != REPLACE_WORD {
            return Err(format!("Type {REPLACE_WORD} to replace the data in this ledger."));
        }
        s.restore(&file).map_err(err)
    })
}

/// Writes a passphrase backup the phone can restore, then reads it back.
#[tauri::command]
pub async fn export_backup(app: AppHandle, state: State<'_, AppState>, passphrase: String, confirm: String) -> CmdResult<Option<String>> {
    if passphrase != confirm {
        return Err("The two passphrases do not match.".into());
    }
    if passphrase.chars().count() < ql_backup::MIN_PASSPHRASE_LENGTH {
        return Err(format!("The passphrase must be at least {} characters.", ql_backup::MIN_PASSPHRASE_LENGTH));
    }
    let file = with_store(&state, |s| s.export(env!("CARGO_PKG_VERSION")).map_err(err))?;
    let name = format!("quietledger-{}.{}", chrono::Local::now().format("%Y%m%d-%H%M%S"), ql_backup::FILE_EXTENSION);
    let Some(path) = app
        .dialog()
        .file()
        .set_title("Save a QuietLedger backup")
        .set_file_name(&name)
        .add_filter("QuietLedger backup", &[ql_backup::FILE_EXTENSION])
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(err)?;
    let json = ql_backup::to_json(&file);
    let bytes = ql_backup::write_passphrase(&json, &passphrase).map_err(err)?;
    std::fs::write(&path, &bytes).map_err(err)?;
    let back = ql_backup::read_passphrase(&std::fs::read(&path).map_err(err)?, &passphrase).map_err(err)?;
    if back != json {
        return Err("The backup did not read back the same. It may not be safe to rely on.".into());
    }
    Ok(Some(path.display().to_string()))
}

#[derive(Serialize)]
pub struct FidelityPreview {
    accounts: Vec<String>,
    positions: usize,
    cash_minor: i64,
    total_minor: i64,
    skipped: Vec<String>,
    downloaded_at: Option<String>,
}

#[tauri::command]
pub async fn pick_fidelity(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<FidelityPreview>> {
    let Some(path) = pick(&app, "Import Fidelity positions", "CSV", &["csv"])? else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&path).map_err(err)?;
    let parsed = ql_import::fidelity::parse(&text).map_err(err)?;
    let as_of = parsed
        .downloaded_at
        .and_then(|d| d.and_local_timezone(chrono::Local).single())
        .map(|d| d.timestamp_millis())
        .unwrap_or_else(now_millis);
    let preview = FidelityPreview {
        accounts: parsed.accounts(),
        positions: parsed.positions.len(),
        cash_minor: parsed.cash_total().minor(),
        total_minor: parsed.total().minor(),
        skipped: parsed.skipped.iter().map(|s| format!("{}: {}", s.label, s.reason)).collect(),
        downloaded_at: parsed.downloaded_at.map(|d| d.format("%b %-d, %Y %-I:%M %p").to_string()),
    };
    *state.pending.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(Pending::Fidelity(parsed.to_holdings(as_of, now_millis())));
    Ok(Some(preview))
}

#[tauri::command]
pub fn commit_fidelity(state: State<'_, AppState>) -> CmdResult<usize> {
    let pending = state.pending.lock().unwrap_or_else(|e| e.into_inner()).take();
    let Some(Pending::Fidelity(holdings)) = pending else {
        return Err("Choose a Fidelity export first.".into());
    };
    with_store(&state, |s| s.replace_holdings(&holdings).map_err(err))
}

#[derive(Serialize)]
pub struct TotpSetup {
    secret: String,
    uri: String,
    qr_svg: String,
}

#[tauri::command]
pub fn totp_begin() -> CmdResult<TotpSetup> {
    let secret = totp::generate_secret();
    let account = std::env::var("USER").unwrap_or_else(|_| "ledger".into());
    let uri = totp::provisioning_uri(&secret, &account);
    let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(err)?;
    let qr_svg = qr
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(220, 220)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    Ok(TotpSetup { secret: totp::encode_secret(&secret), uri, qr_svg })
}

/// Turns on the authenticator once a code from it checks out.
#[tauri::command]
pub fn totp_enable(state: State<'_, AppState>, secret: String, code: String) -> CmdResult<Vec<String>> {
    let secret = totp::decode_secret(&secret).ok_or("That setup key is not valid.")?;
    with_vault(&state, |vault, key| vault.enable_totp(key, &secret, &code, now_seconds()).map_err(err))
}

#[tauri::command]
pub fn totp_disable(state: State<'_, AppState>, code: String) -> CmdResult<()> {
    with_vault(&state, |vault, key| {
        vault.check_second_factor(key, &code, now_seconds()).map_err(err)?;
        vault.disable_totp();
        Ok(())
    })
}

#[tauri::command]
pub fn recovery_regenerate(state: State<'_, AppState>, code: String) -> CmdResult<Vec<String>> {
    with_vault(&state, |vault, key| {
        vault.check_second_factor(key, &code, now_seconds()).map_err(err)?;
        Ok(vault.regenerate_recovery_codes())
    })
}

#[tauri::command]
pub async fn change_passphrase(state: State<'_, AppState>, current: String, new: String, confirm: String) -> CmdResult<()> {
    if new != confirm {
        return Err("The two new passphrases do not match.".into());
    }
    with_vault(&state, |vault, _| {
        let unlocked = vault.unlock(&current, None).map_err(err)?;
        vault.change_passphrase(&unlocked, &new, &[]).map_err(err)
    })
}

fn online_prices(store: &Store) -> CmdResult<Option<bool>> {
    Ok(match store.setting(ONLINE_PRICES).map_err(err)?.as_deref() {
        Some("allow") => Some(true),
        Some("deny") => Some(false),
        _ => None,
    })
}

#[derive(Serialize)]
pub struct PriceReport {
    updated: usize,
    failed: Vec<String>,
}

#[tauri::command]
pub fn set_online_prices(state: State<'_, AppState>, allow: bool) -> CmdResult<()> {
    with_store(&state, |s| s.set_setting(ONLINE_PRICES, if allow { "allow" } else { "deny" }).map_err(err))
}

fn require_online(state: &State<'_, AppState>) -> CmdResult<()> {
    with_store(state, |s| if online_prices(s)? == Some(true) { Ok(()) } else { Err(PRICES_OFF.into()) })
}

/// Fetches spot prices for every metal QuietLedger knows.
#[tauri::command]
pub async fn refresh_metal_prices(state: State<'_, AppState>) -> CmdResult<PriceReport> {
    require_online(&state)?;
    let quotes = tauri::async_runtime::spawn_blocking(|| {
        let client = ql_quotes::Client::new();
        ql_core::categories::METALS.iter().map(|(m, l, _)| (*m, *l, client.metal(m))).collect::<Vec<_>>()
    })
    .await
    .map_err(err)?;
    with_store(&state, |s| {
        let mut report = PriceReport { updated: 0, failed: Vec::new() };
        for (metal, label, quote) in quotes {
            match quote {
                Ok(p) => {
                    s.set_spot_price(metal, Money::from_minor(p)).map_err(err)?;
                    report.updated += 1;
                }
                Err(e) => report.failed.push(format!("{label} ({e})")),
            }
        }
        Ok(report)
    })
}

/// Fetches a price for every symbol held and revalues those holdings.
#[tauri::command]
pub async fn refresh_holding_prices(state: State<'_, AppState>) -> CmdResult<PriceReport> {
    require_online(&state)?;
    let mut symbols: Vec<String> = with_store(&state, |s| {
        Ok(s.list::<Holding>()
            .map_err(err)?
            .into_iter()
            .filter(|h| !h.is_cash && h.quantity_micros.is_some() && !h.symbol.is_empty())
            .map(|h| h.symbol)
            .collect())
    })?;
    symbols.sort();
    symbols.dedup();
    if symbols.is_empty() {
        return Err("No holdings have a symbol and quantity to price.".into());
    }
    let quotes = tauri::async_runtime::spawn_blocking(move || {
        let client = ql_quotes::Client::new();
        symbols.into_iter().map(|sym| { let q = client.security(&sym); (sym, q) }).collect::<Vec<_>>()
    })
    .await
    .map_err(err)?;
    let now = now_millis();
    with_store(&state, |s| {
        let holdings = s.list::<Holding>().map_err(err)?;
        let mut report = PriceReport { updated: 0, failed: Vec::new() };
        for (symbol, quote) in quotes {
            match quote {
                Ok(p) => {
                    for h in holdings.iter().filter(|h| h.symbol == symbol) {
                        if let Some(r) = h.repriced(p, now) {
                            s.update(&r).map_err(err)?;
                        }
                    }
                    report.updated += 1;
                }
                Err(e) => report.failed.push(format!("{symbol} ({e})")),
            }
        }
        Ok(report)
    })
}

fn recovery_text(codes: &[String], made: chrono::NaiveDate) -> String {
    let mut text = format!(
        "QuietLedger recovery codes\nMade {made}\n\nEach code unlocks the ledger once if you lose your authenticator app.\nKeep this somewhere private, such as an encrypted note or a password manager.\n\n"
    );
    for c in codes {
        text.push_str(c);
        text.push('\n');
    }
    text
}

/// Clipboard history apps can keep what is copied, so the UI says so.
#[tauri::command]
pub fn copy_recovery_codes(app: AppHandle, codes: Vec<String>) -> CmdResult<()> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    app.clipboard().write_text(recovery_text(&codes, chrono::Local::now().date_naive())).map_err(err)
}

/// Saves the codes as a text file only the user can read, then reads it back.
#[tauri::command]
pub async fn save_recovery_codes(app: AppHandle, codes: Vec<String>) -> CmdResult<Option<String>> {
    use std::io::Write;
    let Some(path) = app
        .dialog()
        .file()
        .set_title("Save recovery codes")
        .set_file_name("quietledger-recovery-codes.txt")
        .add_filter("Text file", &["txt"])
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(err)?;
    let text = recovery_text(&codes, chrono::Local::now().date_naive());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        if path.exists() {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
        }
    }
    opts.open(&path).and_then(|mut f| f.write_all(text.as_bytes())).map_err(err)?;
    if std::fs::read_to_string(&path).map_err(err)? != text {
        return Err("The file did not read back the same. Copy the codes another way.".into());
    }
    Ok(Some(path.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_text_lists_every_code() {
        let codes = vec!["ABCD-EFGH".to_string(), "JKLM-NPQR".to_string()];
        let text = recovery_text(&codes, chrono::NaiveDate::from_ymd_opt(2026, 11, 28).unwrap());
        assert!(text.starts_with("QuietLedger recovery codes\nMade 2026-11-28\n"));
        assert!(text.ends_with("\nABCD-EFGH\nJKLM-NPQR\n"));
    }
}
