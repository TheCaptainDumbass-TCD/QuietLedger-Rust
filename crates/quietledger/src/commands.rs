//! Commands the UI calls. Only the two price refresh commands connect out,
//! and only after the user has allowed online prices.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ql_auth::{totp, KdfParams, Unlocked, Vault, VaultError};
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
/// A rotated vault waits here until the database has been re-encrypted.
const VAULT_NEXT_FILE: &str = "vault.json.next";
/// The seal of the current vault, kept in the encrypted database, so an
/// edited vault.json or an older copy of it is refused.
const VAULT_SEAL: &str = "vault_seal";
const VAULT_SEAL_PENDING: &str = "vault_seal_pending";
const FREE_CODE_TRIES: u32 = 3;
const MAX_CODE_TRIES: u32 = 10;
const TOO_MANY_CODES: &str = "Too many wrong codes, so the ledger is locked again. Unlock it and try again.";
const REPLACE_WORD: &str = "REPLACE";
const ONLINE_PRICES: &str = "online_prices";
const PRICES_OFF: &str = "Online prices are turned off. Turn them on in Settings.";

pub enum Session {
    Locked,
    /// Passphrase accepted, waiting for the authenticator code.
    AwaitingCode { vault: Vault, store: Box<Store>, unlocked: ql_auth::vault::Unlocked },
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
    /// Files chosen in this app's own open dialogs. Only these may be read.
    pub picked: Mutex<Picked>,
    pub attempts: Mutex<Attempts>,
    pub rotation: Mutex<Option<Rotation>>,
    /// Why security keys were removed at this unlock, to show in Settings.
    pub keys_dropped: Mutex<Option<&'static str>>,
}

/// Wrong authenticator or recovery codes. After a few, each try waits longer,
/// and too many lock the ledger again. Kept until a right code is typed.
#[derive(Default)]
pub struct Attempts {
    failures: u32,
    wait_until: Option<Instant>,
}

impl Attempts {
    fn check(&self, now: Instant) -> CmdResult<()> {
        match self.wait_until {
            Some(until) if now < until => {
                Err(format!("Too many wrong codes. Wait {} seconds and try again.", (until - now).as_secs() + 1))
            }
            _ => Ok(()),
        }
    }

    /// True once there have been too many wrong codes.
    fn failed(&mut self, now: Instant) -> bool {
        self.failures += 1;
        if self.failures >= FREE_CODE_TRIES {
            self.wait_until = Some(now + Duration::from_secs(1 << (self.failures - FREE_CODE_TRIES).min(5)));
        }
        self.failures >= MAX_CODE_TRIES
    }
}

/// A passphrase change or key removal that is waiting for the user to touch
/// each security key that should keep working.
pub struct Rotation {
    passphrase: zeroize::Zeroizing<String>,
    removing: Option<String>,
    kept: Vec<(String, Vec<u8>, zeroize::Zeroizing<[u8; 32]>)>,
}

#[derive(Default)]
pub struct Picked {
    backup: Option<PathBuf>,
    server_key: Option<PathBuf>,
}

const MAX_SERVER_KEY_BYTES: u64 = 64 * 1024;

/// Reads at most `limit` bytes, so an oversized file is refused without loading it.
fn read_limited(path: &Path, limit: u64) -> CmdResult<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    std::fs::File::open(path).map_err(err)?.take(limit + 1).read_to_end(&mut out).map_err(err)?;
    if out.len() as u64 > limit {
        return Err("That file is larger than QuietLedger expects for it.".into());
    }
    Ok(out)
}

/// The path only if it is the one chosen in the app's dialog.
fn chosen(picked: &Option<PathBuf>, requested: &str) -> CmdResult<PathBuf> {
    match picked {
        Some(p) if p.as_path() == Path::new(requested) => Ok(p.clone()),
        _ => Err("Choose the file again with the Choose button.".into()),
    }
}

impl AppState {
    fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join(DB_FILE)
    }

    fn vault_next_path(&self) -> PathBuf {
        self.dir.join(VAULT_NEXT_FILE)
    }
}

/// Saves the vault and records its seal in the database, so only this copy opens.
fn save_vault(path: &Path, vault: &Vault, store: &Store) -> CmdResult<()> {
    let tag = vault.seal_tag().ok_or("The vault is not sealed.")?;
    store.set_setting(VAULT_SEAL_PENDING, tag).map_err(err)?;
    vault.save(path).map_err(err)?;
    store.set_setting(VAULT_SEAL, tag).map_err(err)?;
    store.set_setting(VAULT_SEAL_PENDING, "").map_err(err)
}

/// Refuses a vault.json that was edited, or swapped for an older copy, outside
/// the app. A vault from before seals is sealed the first time it opens.
fn check_vault(path: &Path, vault: &mut Vault, unlocked: &Unlocked, store: &Store) -> CmdResult<()> {
    let current = store.setting(VAULT_SEAL).map_err(err)?.filter(|t| !t.is_empty());
    let pending = store.setting(VAULT_SEAL_PENDING).map_err(err)?.filter(|t| !t.is_empty());
    if !vault.check_seal(unlocked).map_err(err)? {
        if current.is_some() || pending.is_some() {
            return Err(err(VaultError::Tampered));
        }
        vault.reseal(unlocked);
        return save_vault(path, vault, store);
    }
    let tag = vault.seal_tag().map(str::to_string);
    if tag == current {
        Ok(())
    } else if tag == pending {
        store.set_setting(VAULT_SEAL, tag.as_deref().unwrap_or_default()).map_err(err)?;
        store.set_setting(VAULT_SEAL_PENDING, "").map_err(err)
    } else {
        Err(err(VaultError::Tampered))
    }
}

/// Opens the database. If a passphrase change or key removal stopped after
/// re-encrypting it, the new vault waiting in vault.json.next is finished here.
fn open_store(
    state: &AppState,
    vault: Vault,
    unlocked: Unlocked,
    retry: impl Fn(&Vault) -> Result<Unlocked, VaultError>,
) -> CmdResult<(Vault, Unlocked, Store)> {
    let next = state.vault_next_path();
    match Store::open(&state.db_path(), unlocked.database_key()) {
        Ok(store) => {
            if next.exists() {
                std::fs::remove_file(&next).map_err(err)?;
            }
            Ok((vault, unlocked, store))
        }
        Err(ql_store::StoreError::WrongKey) if next.exists() => {
            let vault = Vault::load(&next).map_err(err)?;
            let unlocked = retry(&vault).map_err(err)?;
            let store = Store::open(&state.db_path(), unlocked.database_key()).map_err(err)?;
            std::fs::rename(&next, state.vault_path()).map_err(err)?;
            Ok((vault, unlocked, store))
        }
        Err(e) => Err(err(e)),
    }
}

/// Runs a check of an authenticator or recovery code under the attempt limit.
fn code_attempt<T>(state: &AppState, check: impl FnOnce() -> Result<T, VaultError>) -> CmdResult<T> {
    let mut attempts = state.attempts.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    attempts.check(now)?;
    match check() {
        Ok(out) => {
            *attempts = Attempts::default();
            Ok(out)
        }
        Err(VaultError::WrongCode) if attempts.failed(now) => Err(TOO_MANY_CODES.into()),
        Err(e) => Err(err(e)),
    }
}

/// Checks an authenticator or recovery code under the attempt limit.
fn check_code(state: &AppState, vault: &mut Vault, unlocked: &Unlocked, code: &str) -> CmdResult<()> {
    code_attempt(state, || vault.check_second_factor(unlocked, code, now_seconds()))
}

/// Saves a rotated vault and re-encrypts the database under its new key. The
/// new vault waits in vault.json.next until the database has its new key, so
/// a crash in between is finished at the next unlock.
fn apply_rotation(
    state: &AppState,
    store: &Store,
    rotated: (Vault, Unlocked),
    vault: &mut Vault,
    unlocked: &mut Unlocked,
) -> CmdResult<()> {
    let (new_vault, new_unlocked) = rotated;
    let tag = new_vault.seal_tag().ok_or("The vault is not sealed.")?.to_string();
    let next = state.vault_next_path();
    new_vault.save(&next).map_err(err)?;
    store.set_setting(VAULT_SEAL_PENDING, &tag).map_err(err)?;
    store.change_key(new_unlocked.database_key()).map_err(err)?;
    std::fs::rename(&next, state.vault_path()).map_err(err)?;
    store.set_setting(VAULT_SEAL, &tag).map_err(err)?;
    store.set_setting(VAULT_SEAL_PENDING, "").map_err(err)?;
    *vault = new_vault;
    *unlocked = new_unlocked;
    Ok(())
}

const OLD_KEYS_REMOVED: &str = "Your security keys were removed, because each key now needs the passphrase with it. Add them again below.";
const OTHER_KEYS_REMOVED: &str = "The passphrase was reset, so your other security keys were removed. Add them again below.";

/// Keys added before 1.1.5 opened the ledger without the passphrase. They are
/// removed with a new database key, so an old copy of vault.json with them in
/// it no longer opens the database.
fn remove_old_keys(state: &AppState, store: &Store, passphrase: &str, vault: &mut Vault, unlocked: &mut Unlocked) -> CmdResult<bool> {
    if !vault.has_old_keys() {
        return Ok(false);
    }
    let (new_vault, new_unlocked, _) = vault.rotate(unlocked, passphrase, &[], None).map_err(err)?;
    apply_rotation(state, store, (new_vault, new_unlocked), vault, unlocked)?;
    Ok(true)
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn session<'a>(state: &'a State<'_, AppState>) -> MutexGuard<'a, Session> {
    state.session.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_millis() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

fn now_seconds() -> i64 {
    jiff::Timestamp::now().as_second()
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
        Session::Open { vault, unlocked, store } => {
            let out = f(vault, unlocked)?;
            save_vault(&path, vault, store)?;
            Ok(out)
        }
        _ => Err("The ledger is locked.".into()),
    }
}

const SOURCE_URL: &str = "https://github.com/TheCaptainDumbass-TCD/QuietLedger-Rust";
const WEBSITE_URL: &str = "https://thecaptaindumbass.com/quietledger/";

#[derive(Serialize)]
pub struct AppInfo {
    name: &'static str,
    source: &'static str,
    website: &'static str,
    version: &'static str,
    commit: &'static str,
    platform: String,
    data_dir: String,
}

#[tauri::command]
pub fn app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        name: "QuietLedger",
        source: SOURCE_URL,
        website: WEBSITE_URL,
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
    has_security_key: bool,
    /// A security key and its PIN helped open this session.
    unlocked_by_key: bool,
    /// The passphrase alone no longer opens the ledger.
    needs_key: bool,
    /// Why security keys were removed at this unlock.
    keys_dropped: Option<&'static str>,
    has_totp: bool,
    recovery_codes_left: usize,
    dev_build: bool,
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
        has_security_key: vault.as_ref().is_some_and(|v| v.has_security_keys()),
        needs_key: vault.as_ref().is_some_and(|v| v.is_keyed()),
        unlocked_by_key: match &*s {
            Session::Open { unlocked, .. } | Session::AwaitingCode { unlocked, .. } => unlocked.by_security_key(),
            Session::Locked => false,
        },
        has_totp: vault.as_ref().is_some_and(|v| v.has_totp()),
        recovery_codes_left: vault.as_ref().map_or(0, |v| v.recovery_codes_left()),
        dev_build: cfg!(feature = "dev-unlock"),
        keys_dropped: *state.keys_dropped.lock().unwrap_or_else(|e| e.into_inner()),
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
    save_vault(&state.vault_path(), &vault, &store)?;
    *session(&state) = Session::Open { vault, store: Box::new(store), unlocked };
    Ok(())
}

#[tauri::command]
pub async fn unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    passphrase: String,
    remember: Option<bool>,
) -> CmdResult<AuthStatus> {
    let vault = Vault::load(&state.vault_path()).map_err(err)?;
    let unlocked = vault.unlock(&passphrase).map_err(err)?;
    #[cfg(feature = "dev-unlock")]
    if remember == Some(true) {
        use tauri::Manager;
        let path = app.path().app_config_dir().map_err(err)?.join(dev::PASSPHRASE_FILE);
        dev::write_passphrase(&path, &passphrase)?;
    }
    #[cfg(not(feature = "dev-unlock"))]
    let _ = (app, remember);
    opened(state, vault, unlocked, |v| v.unlock(&passphrase), Some(&passphrase), None)
}

/// After unlocking: checks the vault's seal, uses up the recovery code that
/// opened it, removes keys from before 1.1.5, then asks for the authenticator
/// code if it is on. A recovery code stands in for the authenticator code.
fn opened(
    state: State<'_, AppState>,
    vault: Vault,
    unlocked: Unlocked,
    retry: impl Fn(&Vault) -> Result<Unlocked, VaultError>,
    passphrase: Option<&str>,
    recovery_code: Option<&str>,
) -> CmdResult<AuthStatus> {
    let (mut vault, mut unlocked, store) = open_store(&state, vault, unlocked, retry)?;
    check_vault(&state.vault_path(), &mut vault, &unlocked, &store)?;
    if let Some(code) = recovery_code {
        vault.use_recovery_code(&unlocked, code);
        save_vault(&state.vault_path(), &vault, &store)?;
    }
    if let Some(passphrase) = passphrase {
        if remove_old_keys(&state, &store, passphrase, &mut vault, &mut unlocked)? {
            *state.keys_dropped.lock().unwrap_or_else(|e| e.into_inner()) = Some(OLD_KEYS_REMOVED);
        }
    }
    let store = Box::new(store);
    *session(&state) = if vault.has_totp() && recovery_code.is_none() {
        Session::AwaitingCode { vault, store, unlocked }
    } else {
        Session::Open { vault, store, unlocked }
    };
    Ok(auth_status(state))
}

/// Runs a security key request off the async runtime, since it blocks until
/// the key is touched or the request times out.
async fn with_key<T: Send + 'static>(f: impl FnOnce() -> Result<T, ql_fido::FidoError> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?.map_err(err)
}

/// The PIN-checked output of whichever of the vault's keys is plugged in.
async fn key_output(vault: &Vault, pin: Option<String>) -> CmdResult<ql_fido::Output> {
    if !vault.is_keyed() {
        return Err("This ledger has no security key that opens it. Unlock with the passphrase.".into());
    }
    let keys: Vec<(Vec<u8>, [u8; 32])> =
        vault.security_keys().iter().map(|k| (k.credential_id_bytes(), k.hmac_salt_bytes())).collect();
    let pin = pin.map(zeroize::Zeroizing::new);
    with_key(move || {
        let enrolled: Vec<_> = keys.iter().map(|(id, salt)| ql_fido::Enrolled { credential_id: id, salt: *salt }).collect();
        ql_fido::output(&enrolled, pin)
    })
    .await
}

/// Unlocks with the passphrase and a security key with its PIN. Both are needed.
#[tauri::command]
pub async fn unlock_with_key(state: State<'_, AppState>, passphrase: String, pin: Option<String>) -> CmdResult<AuthStatus> {
    let vault = Vault::load(&state.vault_path()).map_err(err)?;
    let out = key_output(&vault, pin).await?;
    if !matches!(*session(&state), Session::Locked) {
        return Ok(auth_status(state));
    }
    let unlocked = vault.unlock_with_key(&passphrase, &out.credential_id, &out.secret).map_err(err)?;
    opened(state, vault, unlocked, |v| v.unlock_with_key(&passphrase, &out.credential_id, &out.secret), None, None)
}

/// Unlocks with the passphrase and a recovery code, when the security key is lost.
#[tauri::command]
pub async fn unlock_with_recovery(state: State<'_, AppState>, passphrase: String, code: String) -> CmdResult<AuthStatus> {
    let vault = Vault::load(&state.vault_path()).map_err(err)?;
    let unlocked = code_attempt(&state, || vault.unlock_with_recovery(&passphrase, &code))?;
    opened(state, vault, unlocked, |v| v.unlock_with_recovery(&passphrase, &code), None, Some(&code))
}

/// Sets a new passphrase with a security key, its PIN and a recovery code,
/// when the passphrase is forgotten. The database key changes, and only the
/// key used here is kept.
#[tauri::command]
pub async fn reset_passphrase(
    state: State<'_, AppState>,
    code: String,
    new: String,
    confirm: String,
    pin: Option<String>,
) -> CmdResult<AuthStatus> {
    if new != confirm {
        return Err("The two new passphrases do not match.".into());
    }
    if new.chars().count() < ql_auth::vault::MIN_PASSPHRASE_LENGTH {
        return Err(err(VaultError::PassphraseTooShort));
    }
    let vault = Vault::load(&state.vault_path()).map_err(err)?;
    let out = key_output(&vault, pin).await?;
    if !matches!(*session(&state), Session::Locked) {
        return Err("Lock the ledger first.".into());
    }
    let others = vault.security_keys().len() > 1;
    let opens = |v: &Vault| v.unlock_with_key_and_recovery(&out.credential_id, &out.secret, &code);
    let unlocked = code_attempt(&state, || opens(&vault))?;
    let (mut vault, mut unlocked, store) = open_store(&state, vault, unlocked, opens)?;
    check_vault(&state.vault_path(), &mut vault, &unlocked, &store)?;
    vault.use_recovery_code(&unlocked, &code);
    save_vault(&state.vault_path(), &vault, &store)?;
    let (new_vault, new_unlocked, _) =
        vault.rotate(&unlocked, &new, &[(out.credential_id.as_slice(), &*out.secret)], None).map_err(err)?;
    apply_rotation(&state, &store, (new_vault, new_unlocked), &mut vault, &mut unlocked)?;
    if others {
        *state.keys_dropped.lock().unwrap_or_else(|e| e.into_inner()) = Some(OTHER_KEYS_REMOVED);
    }
    *session(&state) = Session::Open { vault, store: Box::new(store), unlocked };
    Ok(auth_status(state))
}

#[derive(Serialize)]
pub struct KeyInfo {
    label: String,
    credential_id: String,
}

fn key_list(vault: &Vault) -> Vec<KeyInfo> {
    vault
        .security_keys()
        .into_iter()
        .map(|k| KeyInfo { label: k.label.clone(), credential_id: k.credential_id.clone() })
        .collect()
}

#[tauri::command]
pub fn security_keys(state: State<'_, AppState>) -> CmdResult<Vec<KeyInfo>> {
    with_vault(&state, |vault, _| Ok(key_list(vault)))
}

#[derive(Serialize)]
pub struct KeyAdded {
    keys: Vec<KeyInfo>,
    /// New recovery codes to show once, when this was the first key.
    recovery_codes: Vec<String>,
}

/// Adds the key that is touched. It is touched three times: to make the
/// credential, to read its output with the PIN, which wraps a copy of the
/// ledger key together with the passphrase, and to read it without the PIN,
/// which must differ. The first key changes the database key and makes new
/// recovery codes, since the passphrase alone opens nothing after it.
#[tauri::command]
pub async fn add_security_key(
    state: State<'_, AppState>,
    passphrase: String,
    label: String,
    pin: Option<String>,
) -> CmdResult<KeyAdded> {
    let exclude = with_vault_read(&state, |vault, unlocked| {
        vault.confirm_passphrase(unlocked, &passphrase).map_err(err)?;
        Ok(vault.security_keys().iter().map(|k| k.credential_id_bytes()).collect::<Vec<_>>())
    })?;
    let label = match label.trim() {
        "" => format!("Security key {}", exclude.len() + 1),
        name => name.to_string(),
    };
    let pin = pin.filter(|p| !p.is_empty()).map(zeroize::Zeroizing::new);
    let (key, out) = with_key(move || {
        let ids: Vec<&[u8]> = exclude.iter().map(|id| id.as_slice()).collect();
        let id = ql_fido::enroll(&ids, pin.clone())?;
        let key = ql_auth::vault::SecurityKey::new(&label, &id);
        let enrolled = ql_fido::Enrolled { credential_id: &id, salt: key.hmac_salt_bytes() };
        let out = ql_fido::output(std::slice::from_ref(&enrolled), pin)?;
        ql_fido::check_pin_binding(&enrolled, &out)?;
        Ok((key, out))
    })
    .await?;
    let added = {
        let mut s = session(&state);
        let Session::Open { vault, store, unlocked } = &mut *s else {
            return Err("The ledger is locked.".into());
        };
        if vault.is_keyed() {
            vault.add_security_key(unlocked, &passphrase, key, &out.secret).map_err(err)?;
            save_vault(&state.vault_path(), vault, store)?;
            KeyAdded { keys: key_list(vault), recovery_codes: Vec::new() }
        } else {
            vault.confirm_passphrase(unlocked, &passphrase).map_err(err)?;
            let (new_vault, new_unlocked, codes) =
                vault.rotate(unlocked, &passphrase, &[], Some((key, &out.secret))).map_err(err)?;
            apply_rotation(&state, store, (new_vault, new_unlocked), vault, unlocked)?;
            KeyAdded { keys: key_list(vault), recovery_codes: codes }
        }
    };
    *state.keys_dropped.lock().unwrap_or_else(|e| e.into_inner()) = None;
    Ok(added)
}

/// Starts removing a key. Needs the passphrase, because the database key
/// changes and the passphrase copy is made again. Returns the other keys,
/// which are touched next so they keep working.
#[tauri::command]
pub async fn remove_security_key(state: State<'_, AppState>, credential_id: String, passphrase: String) -> CmdResult<Vec<KeyInfo>> {
    let others = with_vault_read(&state, |vault, unlocked| {
        vault.confirm_passphrase(unlocked, &passphrase).map_err(err)?;
        let keys = key_list(vault);
        if !keys.iter().any(|k| k.credential_id == credential_id) {
            return Err(err(VaultError::UnknownSecurityKey));
        }
        Ok(keys.into_iter().filter(|k| k.credential_id != credential_id).collect())
    })?;
    *rotation(&state) =
        Some(Rotation { passphrase: zeroize::Zeroizing::new(passphrase), removing: Some(credential_id), kept: Vec::new() });
    Ok(others)
}

/// Touch one key so it keeps working after the database key changes.
#[tauri::command]
pub async fn keep_security_key(state: State<'_, AppState>, credential_id: String, pin: Option<String>) -> CmdResult<()> {
    let removing = rotation(&state).as_ref().ok_or(NO_ROTATION)?.removing.clone();
    if removing.as_deref() == Some(credential_id.as_str()) {
        return Err("That key is the one being removed.".into());
    }
    let (id, salt) = with_vault_read(&state, |vault, _| {
        let key = vault.security_keys().into_iter().find(|k| k.credential_id == credential_id).cloned();
        let key = key.ok_or_else(|| err(VaultError::UnknownSecurityKey))?;
        Ok((key.credential_id_bytes(), key.hmac_salt_bytes()))
    })?;
    let wanted = id.clone();
    let pin = pin.map(zeroize::Zeroizing::new);
    let out = with_key(move || ql_fido::output(&[ql_fido::Enrolled { credential_id: &wanted, salt }], pin)).await?;
    with_vault_read(&state, |vault, unlocked| {
        if out.credential_id != id {
            return Err(err(VaultError::UnknownSecurityKey));
        }
        vault.check_key_output(unlocked, &id, &out.secret).map(|_| ()).map_err(err)
    })?;
    let mut r = rotation(&state);
    let r = r.as_mut().ok_or(NO_ROTATION)?;
    r.kept.retain(|(c, _, _)| *c != credential_id);
    r.kept.push((credential_id, id, out.secret));
    Ok(())
}

/// Changes the database key, re-encrypts the database and keeps only the
/// passphrase and the keys that were touched. An old copy of vault.json, an
/// old passphrase or a removed key can no longer open the database. With no
/// key left, the passphrase alone opens the ledger again.
#[tauri::command]
pub async fn finish_rotation(state: State<'_, AppState>) -> CmdResult<Vec<KeyInfo>> {
    let r = rotation(&state).take().ok_or(NO_ROTATION)?;
    let mut s = session(&state);
    let Session::Open { vault, store, unlocked } = &mut *s else {
        return Err("The ledger is locked.".into());
    };
    let keep: Vec<(&[u8], &[u8; 32])> = r
        .kept
        .iter()
        .filter(|(c, _, _)| r.removing.as_deref() != Some(c.as_str()))
        .map(|(_, id, out)| (id.as_slice(), &**out))
        .collect();
    let (new_vault, new_unlocked, _) = vault.rotate(unlocked, &r.passphrase, &keep, None).map_err(err)?;
    apply_rotation(&state, store, (new_vault, new_unlocked), vault, unlocked)?;
    Ok(key_list(vault))
}

#[tauri::command]
pub fn cancel_rotation(state: State<'_, AppState>) {
    *rotation(&state) = None;
}

const NO_ROTATION: &str = "Start the change again.";

fn rotation<'a>(state: &'a State<'_, AppState>) -> MutexGuard<'a, Option<Rotation>> {
    state.rotation.lock().unwrap_or_else(|e| e.into_inner())
}

/// Like `with_vault`, for checks that change nothing.
fn with_vault_read<T>(state: &State<'_, AppState>, f: impl FnOnce(&Vault, &Unlocked) -> CmdResult<T>) -> CmdResult<T> {
    match &*session(state) {
        Session::Open { vault, unlocked, .. } => f(vault, unlocked),
        _ => Err("The ledger is locked.".into()),
    }
}

/// Test builds only: unlocks once per launch with the passphrase in the dev passphrase
/// file. Once a security key is added it does nothing, so the key unlock gets tested.
/// A release build has no such code and always returns nothing.
#[tauri::command]
pub async fn dev_unlock(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<AuthStatus>> {
    #[cfg(feature = "dev-unlock")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tauri::Manager;
        static TRIED: AtomicBool = AtomicBool::new(false);
        let locked = matches!(*session(&state), Session::Locked);
        if TRIED.swap(true, Ordering::SeqCst) || !locked || !state.vault_path().exists() {
            return Ok(None);
        }
        if Vault::load(&state.vault_path()).is_ok_and(|v| v.has_security_keys()) {
            return Ok(None);
        }
        let path = app.path().app_config_dir().map_err(err)?.join(dev::PASSPHRASE_FILE);
        let Some(passphrase) = dev::read_passphrase(&path)? else { return Ok(None) };
        unlock(app, state, passphrase.to_string(), None).await.map(Some)
    }
    #[cfg(not(feature = "dev-unlock"))]
    {
        let _ = (app, state);
        Ok(None)
    }
}

#[cfg(feature = "dev-unlock")]
mod dev {
    use std::path::Path;
    use zeroize::Zeroizing;

    pub const PASSPHRASE_FILE: &str = "dev-passphrase";

    /// Reads the dev passphrase. A missing file means "ask as usual". A file other
    /// users can read is refused.
    pub fn read_passphrase(path: &Path) -> Result<Option<Zeroizing<String>>, String> {
        let Ok(meta) = std::fs::metadata(path) else { return Ok(None) };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!("{} can be read by other users. Run chmod 600 on it.", path.display()));
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| e.to_string())?);
        let line = text.trim_end_matches(['\r', '\n']);
        Ok((!line.is_empty()).then(|| Zeroizing::new(line.to_string())))
    }

    /// Saves the dev passphrase readable only by this user, then reads it back.
    pub fn write_passphrase(path: &Path, passphrase: &str) -> Result<(), String> {
        use std::io::Write;
        let fail = |e: std::io::Error| format!("Could not save {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(fail)?;
        }
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            open.mode(0o600);
            if path.exists() {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(fail)?;
            }
        }
        let mut file = open.open(path).map_err(fail)?;
        file.write_all(Zeroizing::new(format!("{passphrase}\n")).as_bytes()).map_err(fail)?;
        file.sync_all().map_err(fail)?;
        match read_passphrase(path)? {
            Some(saved) if saved.as_str() == passphrase => Ok(()),
            _ => Err(format!("{} did not read back correctly.", path.display())),
        }
    }

    #[cfg(all(test, unix))]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn write(dir: &Path, text: &str, mode: u32) -> std::path::PathBuf {
            let path = dir.join(PASSPHRASE_FILE);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        #[test]
        fn reads_a_private_file_and_drops_the_newline() {
            let dir = tempfile::tempdir().unwrap();
            let path = write(dir.path(), "correct horse battery\n", 0o600);
            assert_eq!(read_passphrase(&path).unwrap().unwrap().as_str(), "correct horse battery");
        }

        #[test]
        fn refuses_a_file_others_can_read() {
            let dir = tempfile::tempdir().unwrap();
            let path = write(dir.path(), "correct horse battery\n", 0o644);
            assert!(read_passphrase(&path).unwrap_err().contains("chmod 600"));
        }

        #[test]
        fn saves_a_private_file_that_reads_back() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("new").join(PASSPHRASE_FILE);
            write_passphrase(&path, "correct horse battery").unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(read_passphrase(&path).unwrap().unwrap().as_str(), "correct horse battery");
        }

        #[test]
        fn saving_replaces_an_old_passphrase_and_fixes_its_mode() {
            let dir = tempfile::tempdir().unwrap();
            let path = write(dir.path(), "an older and longer passphrase\n", 0o644);
            write_passphrase(&path, "correct horse battery").unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(read_passphrase(&path).unwrap().unwrap().as_str(), "correct horse battery");
        }

        #[test]
        fn missing_or_empty_file_means_ask() {
            let dir = tempfile::tempdir().unwrap();
            assert!(read_passphrase(&dir.path().join(PASSPHRASE_FILE)).unwrap().is_none());
            let path = write(dir.path(), "\n", 0o600);
            assert!(read_passphrase(&path).unwrap().is_none());
        }
    }
}

#[tauri::command]
pub fn verify_code(state: State<'_, AppState>, code: String) -> CmdResult<AuthStatus> {
    {
        let mut s = session(&state);
        let Session::AwaitingCode { vault, store, unlocked } = &mut *s else {
            return Err("No code is needed right now.".into());
        };
        if let Err(e) = check_code(&state, vault, unlocked, &code) {
            if e == TOO_MANY_CODES {
                *s = Session::Locked;
            }
            return Err(e);
        }
        save_vault(&state.vault_path(), vault, store)?;
        if let Session::AwaitingCode { vault, store, unlocked } = std::mem::replace(&mut *s, Session::Locked) {
            *s = Session::Open { vault, store, unlocked };
        }
    }
    Ok(auth_status(state))
}

#[tauri::command]
pub fn lock(state: State<'_, AppState>) {
    *session(&state) = Session::Locked;
    *state.pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *rotation(&state) = None;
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
        let cmp = payoff::compare(&ledger.debts, jiff::ZonedDateTime::now().date(), extra);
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

/// Opens the source code page in the default browser. The address is fixed, so the
/// screen cannot ask for any other.
#[tauri::command]
pub fn open_source_page(app: AppHandle) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    app.opener().open_url(SOURCE_URL, None::<&str>).map_err(err)
}

/// Opens the QuietLedger website in the default browser. The address is fixed, so the
/// screen cannot ask for any other.
#[tauri::command]
pub fn open_website(app: AppHandle) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    app.opener().open_url(WEBSITE_URL, None::<&str>).map_err(err)
}

fn pick(app: &AppHandle, title: &str, name: &str, ext: &[&str]) -> CmdResult<Option<PathBuf>> {
    match app.dialog().file().set_title(title).add_filter(name, ext).blocking_pick_file() {
        None => Ok(None),
        Some(p) => p.into_path().map(Some).map_err(err),
    }
}

#[derive(Serialize)]
pub struct PickedBackup {
    path: String,
    sealed: bool,
}

/// Chooses a backup and reads its header to tell a sealed backup from a passphrase one.
#[tauri::command]
pub async fn pick_backup(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<PickedBackup>> {
    use std::io::Read as _;
    let Some(path) = pick(&app, "Open a QuietLedger backup", "QuietLedger backup", &[ql_backup::FILE_EXTENSION])? else {
        return Ok(None);
    };
    let mut head = Vec::new();
    std::fs::File::open(&path).map_err(err)?.take(5).read_to_end(&mut head).map_err(err)?;
    let sealed = ql_backup::kind(&head).map_err(err)? == ql_backup::Kind::Sealed;
    state.picked.lock().unwrap_or_else(|e| e.into_inner()).backup = Some(path.clone());
    Ok(Some(PickedBackup { path: path.display().to_string(), sealed }))
}

/// Chooses the private key a sealed backup was made for. The app keeps only the path, and only on this screen.
#[tauri::command]
pub async fn pick_server_key(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<String>> {
    let path = pick(&app, "Choose the server key", "PEM private key", &["pem", "key"])?;
    state.picked.lock().unwrap_or_else(|e| e.into_inner()).server_key = path.clone();
    Ok(path.map(|p| p.display().to_string()))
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

/// Decrypts a backup and shows what is in it. Nothing changes yet. A sealed backup needs
/// the server key file, which is read here and dropped when this returns.
#[tauri::command]
pub async fn open_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
    key_path: Option<String>,
) -> CmdResult<BackupPreview> {
    with_store(&state, |_| Ok(()))?;
    let (backup_path, key_file) = {
        let picked = state.picked.lock().unwrap_or_else(|e| e.into_inner());
        (chosen(&picked.backup, &path)?, key_path.map(|k| chosen(&picked.server_key, &k)).transpose()?)
    };
    let bytes = read_limited(&backup_path, ql_backup::MAX_CIPHERTEXT_BYTES as u64 + 4096)?;
    let key = match key_file {
        Some(k) => {
            let pem = zeroize::Zeroizing::new(read_limited(&k, MAX_SERVER_KEY_BYTES)?);
            let pem = std::str::from_utf8(&pem).map_err(|_| "That key file is not a PEM file.".to_string())?;
            Some(ql_backup::ServerKey::from_pem(pem).map_err(err)?)
        }
        None => None,
    };
    let json = ql_backup::open(&bytes, &passphrase, key.as_ref()).map_err(err)?;
    drop(key);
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
    let name = format!("quietledger-{}.{}", jiff::ZonedDateTime::now().strftime("%Y%m%d-%H%M%S"), ql_backup::FILE_EXTENSION);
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
    let bytes = read_limited(&path, ql_import::fidelity::MAX_CSV_BYTES as u64)?;
    let text = String::from_utf8(bytes).map_err(|_| "That file is not a text CSV file.".to_string())?;
    let parsed = ql_import::fidelity::parse(&text).map_err(err)?;
    let as_of = parsed
        .downloaded_at
        .and_then(|d| d.to_zoned_datetime(jiff::tz::TimeZone::system()).ok())
        .map(|z| z.timestamp().as_millisecond())
        .unwrap_or_else(now_millis);
    let preview = FidelityPreview {
        accounts: parsed.accounts(),
        positions: parsed.positions.len(),
        cash_minor: parsed.cash_total().minor(),
        total_minor: parsed.total().minor(),
        skipped: parsed.skipped.iter().map(|s| format!("{}: {}", s.label, s.reason)).collect(),
        downloaded_at: parsed.downloaded_at.map(|d| d.strftime("%b %-d, %Y %-I:%M %p").to_string()),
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

/// Too many wrong codes in an open ledger lock it, the same as on the unlock screen.
fn lock_if_too_many<T>(state: &State<'_, AppState>, out: CmdResult<T>) -> CmdResult<T> {
    if out.as_ref().is_err_and(|e| e == TOO_MANY_CODES) {
        *session(state) = Session::Locked;
    }
    out
}

#[tauri::command]
pub fn totp_disable(state: State<'_, AppState>, code: String) -> CmdResult<()> {
    let out = with_vault(&state, |vault, key| {
        check_code(&state, vault, key, &code)?;
        vault.disable_totp(key);
        Ok(())
    });
    lock_if_too_many(&state, out)
}

/// New recovery codes. Needs a current authenticator code when the
/// authenticator is on, and the passphrase otherwise.
#[tauri::command]
pub fn recovery_regenerate(state: State<'_, AppState>, code: Option<String>, passphrase: Option<String>) -> CmdResult<Vec<String>> {
    let out = with_vault(&state, |vault, key| {
        if vault.has_totp() {
            check_code(&state, vault, key, code.as_deref().unwrap_or_default())?;
        } else if vault.is_keyed() {
            vault.confirm_passphrase(key, passphrase.as_deref().unwrap_or_default()).map_err(err)?;
        } else {
            return Err("Recovery codes come with the authenticator app or a security key.".into());
        }
        vault.regenerate_recovery_codes(key).map_err(err)
    });
    lock_if_too_many(&state, out)
}

/// Starts a passphrase change. Always needs the current passphrase, so an
/// unattended open ledger cannot be given a new one. A forgotten passphrase is
/// reset on the unlock screen. Returns the security keys, which are touched
/// next so they keep working.
#[tauri::command]
pub async fn change_passphrase(state: State<'_, AppState>, current: String, new: String, confirm: String) -> CmdResult<Vec<KeyInfo>> {
    if new != confirm {
        return Err("The two new passphrases do not match.".into());
    }
    if new.chars().count() < ql_auth::vault::MIN_PASSPHRASE_LENGTH {
        return Err(err(VaultError::PassphraseTooShort));
    }
    let keys = with_vault_read(&state, |vault, unlocked| {
        vault.confirm_passphrase(unlocked, &current).map_err(err)?;
        Ok(key_list(vault))
    })?;
    *rotation(&state) = Some(Rotation { passphrase: zeroize::Zeroizing::new(new), removing: None, kept: Vec::new() });
    Ok(keys)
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

fn recovery_text(codes: &[String], made: jiff::civil::Date) -> String {
    let mut text = format!(
        "QuietLedger recovery codes\nMade {made}\n\nEach code works once in place of an authenticator code. With a security key added, a code also stands in for a lost key or a forgotten passphrase, never both.\nKeep this somewhere private, such as an encrypted note or a password manager.\n\n"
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
    app.clipboard().write_text(recovery_text(&codes, jiff::ZonedDateTime::now().date())).map_err(err)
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
    let text = recovery_text(&codes, jiff::ZonedDateTime::now().date());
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
mod auth_tests {
    use super::*;

    #[test]
    fn wrong_codes_wait_longer_then_lock() {
        let mut a = Attempts::default();
        let now = Instant::now();
        assert!(!a.failed(now) && !a.failed(now));
        assert!(a.check(now).is_ok(), "the first two wrong codes cost nothing");
        assert!(!a.failed(now));
        assert!(a.check(now).is_err());
        assert!(a.check(now + Duration::from_secs(2)).is_ok());
        for _ in FREE_CODE_TRIES + 1..MAX_CODE_TRIES {
            assert!(!a.failed(now));
        }
        assert!(a.failed(now), "the tenth wrong code locks the ledger");
        assert!(a.check(now + Duration::from_secs(31)).is_err());
    }

    fn setup() -> (tempfile::TempDir, PathBuf, Vault, Unlocked, Store) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(VAULT_FILE);
        let (vault, unlocked) = Vault::create("correct horse battery", KdfParams::TEST).unwrap();
        let store = Store::open_in_memory(unlocked.database_key()).unwrap();
        save_vault(&path, &vault, &store).unwrap();
        (dir, path, vault, unlocked, store)
    }

    fn without_seal(vault: &Vault) -> Vault {
        let mut json: serde_json::Value = serde_json::to_value(vault).unwrap();
        json.as_object_mut().unwrap().remove("seal");
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn the_vault_must_match_the_seal_in_the_database() {
        let (_dir, path, vault, u, store) = setup();
        let mut same = vault.clone();
        assert!(check_vault(&path, &mut same, &u, &store).is_ok());

        let mut stripped = without_seal(&vault);
        assert_eq!(check_vault(&path, &mut stripped, &u, &store), Err(err(VaultError::Tampered)));

        let old = vault.clone();
        let mut newer = vault.clone();
        let secret = totp::generate_secret();
        newer.enable_totp(&u, &secret, &totp::code(&secret, now_seconds()), now_seconds()).unwrap();
        save_vault(&path, &newer, &store).unwrap();
        let mut replayed = old;
        assert_eq!(check_vault(&path, &mut replayed, &u, &store), Err(err(VaultError::Tampered)), "an older copy is refused");
    }

    fn state(dir: &Path) -> AppState {
        AppState {
            dir: dir.to_path_buf(),
            session: Mutex::new(Session::Locked),
            pending: Mutex::new(None),
            picked: Mutex::default(),
            attempts: Mutex::default(),
            rotation: Mutex::default(),
            keys_dropped: Mutex::default(),
        }
    }

    #[test]
    fn keys_from_1_1_4_are_removed_with_a_new_database_key() {
        const PASS: &str = "fixture passphrase 114";
        let dir = tempfile::tempdir().unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ql-auth/tests/fixtures/vault-1.1.4.json");
        let old_copy = Vault::load(&fixture).unwrap();
        let mut vault = old_copy.clone();
        let mut unlocked = vault.unlock(PASS).unwrap();
        let old_key = *unlocked.database_key();
        let state = state(dir.path());
        let store = Store::open(&state.db_path(), unlocked.database_key()).unwrap();
        save_vault(&state.vault_path(), &vault, &store).unwrap();

        assert!(remove_old_keys(&state, &store, PASS, &mut vault, &mut unlocked).unwrap());
        assert!(!vault.has_security_keys());
        assert_ne!(unlocked.database_key(), &old_key);
        drop(store);
        // The old copy of vault.json still holds the old key, which no longer opens the database.
        assert_eq!(old_copy.unlock(PASS).unwrap().database_key(), &old_key);
        assert!(matches!(Store::open(&state.db_path(), &old_key), Err(ql_store::StoreError::WrongKey)));
        let saved = Vault::load(&state.vault_path()).unwrap();
        let mut reopened = saved.unlock(PASS).unwrap();
        let store = Store::open(&state.db_path(), reopened.database_key()).unwrap();
        let mut saved = saved;
        assert!(check_vault(&state.vault_path(), &mut saved, &reopened, &store).is_ok());
        assert!(!remove_old_keys(&state, &store, PASS, &mut saved, &mut reopened).unwrap());
    }

    #[test]
    fn a_vault_from_before_seals_is_sealed_on_first_open() {
        let (_dir, path, vault, u, _) = setup();
        let store = Store::open_in_memory(u.database_key()).unwrap();
        let mut legacy = without_seal(&vault);
        check_vault(&path, &mut legacy, &u, &store).unwrap();
        assert!(legacy.check_seal(&u).unwrap());
        assert_eq!(store.setting(VAULT_SEAL).unwrap().as_deref(), legacy.seal_tag());
        let mut stripped = without_seal(&legacy);
        assert!(check_vault(&path, &mut stripped, &u, &store).is_err(), "once sealed, an unsealed copy is refused");
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;

    #[test]
    fn only_the_chosen_file_may_be_read() {
        let picked = Some(PathBuf::from("/home/me/ledger.qlbk"));
        assert_eq!(chosen(&picked, "/home/me/ledger.qlbk").unwrap(), PathBuf::from("/home/me/ledger.qlbk"));
        assert!(chosen(&picked, "/etc/shadow").is_err());
        assert!(chosen(&None, "/home/me/ledger.qlbk").is_err());
    }

    #[test]
    fn an_oversized_file_is_refused_without_reading_it_all() {
        let dir = std::env::temp_dir().join(format!("ql-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big");
        std::fs::write(&path, vec![0u8; 101]).unwrap();
        assert!(read_limited(&path, 100).is_err());
        assert_eq!(read_limited(&path, 101).unwrap().len(), 101);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_text_lists_every_code() {
        let codes = vec!["ABCD-EFGH".to_string(), "JKLM-NPQR".to_string()];
        let text = recovery_text(&codes, jiff::civil::date(2026, 11, 28));
        assert!(text.starts_with("QuietLedger recovery codes\nMade 2026-11-28\n"));
        assert!(text.ends_with("\nABCD-EFGH\nJKLM-NPQR\n"));
    }
}
