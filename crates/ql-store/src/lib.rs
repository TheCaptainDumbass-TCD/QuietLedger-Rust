//! Encrypted SQLite storage.
//!
//! The database is SQLCipher, keyed with a raw 32 byte key that the unlock
//! code derives. The key never touches disk here. Tables mirror the backup
//! records, so import and export are a straight copy.

mod records;

use std::path::Path;

use ql_core::payload::*;
use ql_core::payoff;
use ql_core::Money;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Transaction};
use zeroize::Zeroizing;

pub use records::Record;

const MIGRATIONS: &[&str] = &[include_str!("migrations/0001_init.sql")];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("The database key is wrong, or this is not a QuietLedger database.")]
    WrongKey,
    #[error("This database was made by a newer QuietLedger (schema {found}, this build knows {known}).")]
    TooNew { found: i64, known: i64 },
    #[error("{0}")]
    Invalid(String),
    #[error("No record with id {0}.")]
    NotFound(i64),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub struct Store {
    conn: Connection,
}

fn key_pragma(key: &[u8; 32]) -> Zeroizing<String> {
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for b in key {
        hex.push_str(&format!("{b:02x}"));
    }
    Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()))
}

fn now_millis() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

impl Store {
    /// Opens or creates the database at `path` with `key`.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Store> {
        Self::setup(Connection::open(path)?, key)
    }

    pub fn open_in_memory(key: &[u8; 32]) -> Result<Store> {
        Self::setup(Connection::open_in_memory()?, key)
    }

    fn setup(conn: Connection, key: &[u8; 32]) -> Result<Store> {
        conn.execute_batch(&key_pragma(key))?;
        // SQLCipher only checks the key on first read.
        if conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
            .is_err()
        {
            return Err(StoreError::WrongKey);
        }
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        let mut store = Store { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<()> {
        let found: i64 = self.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let known = MIGRATIONS.len() as i64;
        if found > known {
            return Err(StoreError::TooNew { found, known });
        }
        for (index, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", index + 1))?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }

    /// Re-encrypts the whole database under a new key.
    pub fn change_key(&self, key: &[u8; 32]) -> Result<()> {
        let pragma = key_pragma(key);
        let rekey = pragma.replacen("PRAGMA key", "PRAGMA rekey", 1);
        self.conn.execute_batch(&rekey)?;
        Ok(())
    }

    pub fn list<R: Record>(&self) -> Result<Vec<R>> {
        let order = match R::TABLE {
            "balance_changes" => "occurred_at DESC, id DESC",
            "metal_lots" => "purchased_at DESC, id DESC",
            "holdings" => "account_name, symbol, id",
            _ => "sort_order, id",
        };
        let sql = format!("SELECT {} FROM {} ORDER BY {order}", R::COLUMNS.join(", "), R::TABLE);
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], R::from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<R>>>()?)
    }

    pub fn get<R: Record>(&self, id: i64) -> Result<R> {
        let sql = format!("SELECT {} FROM {} WHERE id = ?1", R::COLUMNS.join(", "), R::TABLE);
        self.conn
            .query_row(&sql, [id], R::from_row)
            .optional()?
            .ok_or(StoreError::NotFound(id))
    }

    /// Inserts with a new id, which is returned.
    pub fn insert<R: Record>(&self, record: &R) -> Result<i64> {
        insert_into(&self.conn, record, false)
    }

    pub fn update<R: Record>(&self, record: &R) -> Result<()> {
        update_in(&self.conn, record)
    }

    pub fn delete<R: Record>(&self, id: i64) -> Result<()> {
        let n = self.conn.execute(&format!("DELETE FROM {} WHERE id = ?1", R::TABLE), [id])?;
        if n == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    /// Saves a debt, logging a balance change when the balance moved.
    pub fn save_debt(&mut self, debt: &Debt, source: &str) -> Result<i64> {
        let tx = self.conn.transaction()?;
        let mut debt = debt.clone();
        debt.updated_at = now_millis();
        let id = if debt.id == 0 {
            debt.created_at = debt.updated_at;
            let id = insert_into(&tx, &debt, false)?;
            log_change(&tx, "DEBT", id, &debt.name, None, debt.current_balance_minor, source)?;
            id
        } else {
            let old: i64 = tx
                .query_row("SELECT current_balance_minor FROM debts WHERE id = ?1", [debt.id], |r| r.get(0))
                .optional()?
                .ok_or(StoreError::NotFound(debt.id))?;
            update_in(&tx, &debt)?;
            if old != debt.current_balance_minor {
                log_change(&tx, "DEBT", debt.id, &debt.name, Some(old), debt.current_balance_minor, source)?;
            }
            debt.id
        };
        tx.commit()?;
        Ok(id)
    }

    /// Saves a savings account, logging a balance change when the balance moved.
    pub fn save_savings(&mut self, account: &SavingsAccount, source: &str) -> Result<i64> {
        let tx = self.conn.transaction()?;
        let mut account = account.clone();
        account.updated_at = now_millis();
        let id = if account.id == 0 {
            account.created_at = account.updated_at;
            let id = insert_into(&tx, &account, false)?;
            log_change(&tx, "SAVINGS", id, &account.name, None, account.current_balance_minor, source)?;
            id
        } else {
            let old: i64 = tx
                .query_row(
                    "SELECT current_balance_minor FROM savings_accounts WHERE id = ?1",
                    [account.id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound(account.id))?;
            update_in(&tx, &account)?;
            if old != account.current_balance_minor {
                log_change(
                    &tx, "SAVINGS", account.id, &account.name, Some(old), account.current_balance_minor, source,
                )?;
            }
            account.id
        };
        tx.commit()?;
        Ok(id)
    }

    pub fn spot_prices(&self) -> Result<Vec<MetalSpotPrice>> {
        let mut stmt = self
            .conn
            .prepare("SELECT metal, price_per_oz_minor, entered_at FROM metal_spot_prices ORDER BY metal")?;
        let rows = stmt.query_map([], |r| {
            Ok(MetalSpotPrice { metal: r.get(0)?, price_per_oz_minor: r.get(1)?, entered_at: r.get(2)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn set_spot_price(&self, metal: &str, price: Money) -> Result<()> {
        MetalSpotPrice { metal: metal.into(), price_per_oz_minor: price.minor(), entered_at: 0 }
            .check()
            .map_err(StoreError::Invalid)?;
        self.conn.execute(
            "INSERT INTO metal_spot_prices (metal, price_per_oz_minor, entered_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (metal) DO UPDATE SET price_per_oz_minor = excluded.price_per_oz_minor,
             entered_at = excluded.entered_at",
            params![metal, price.minor(), now_millis()],
        )?;
        Ok(())
    }

    pub fn clear_spot_price(&self, metal: &str) -> Result<()> {
        self.conn.execute("DELETE FROM metal_spot_prices WHERE metal = ?1", [metal])?;
        Ok(())
    }

    /// Replaces every holding from one account with a fresh import.
    pub fn replace_holdings(&mut self, holdings: &[Holding]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut accounts: Vec<&str> = holdings.iter().map(|h| h.account_name.as_str()).collect();
        accounts.sort_unstable();
        accounts.dedup();
        for account in accounts {
            tx.execute("DELETE FROM holdings WHERE account_name = ?1", [account])?;
        }
        for h in holdings {
            insert_into(&tx, h, false)?;
        }
        tx.commit()?;
        Ok(holdings.len())
    }

    pub fn delete_holdings_account(&self, account: &str) -> Result<usize> {
        Ok(self.conn.execute("DELETE FROM holdings WHERE account_name = ?1", [account])?)
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Everything, in the phone's backup shape, with a fresh payoff plan.
    pub fn export(&self, app_version: &str) -> Result<BackupFile> {
        let debts: Vec<Debt> = self.list()?;
        let now = now_millis();
        let today = jiff::ZonedDateTime::now().date();
        let payoff = payoff::compare(&debts, today, Money::ZERO).to_payload(now);
        Ok(BackupFile {
            schema: SCHEMA_VERSION,
            app_version: app_version.to_string(),
            exported_at: now,
            debts,
            recurring_expenses: self.list()?,
            balance_changes: self.list()?,
            savings_accounts: self.list()?,
            metal_lots: self.list()?,
            metal_spot_prices: self.spot_prices()?,
            holdings: self.list()?,
            payoff: Some(payoff),
        })
    }

    /// Replaces the whole ledger with a backup, keeping its ids. All or nothing.
    pub fn restore(&mut self, file: &BackupFile) -> Result<()> {
        file.check().map_err(StoreError::Invalid)?;
        let tx = self.conn.transaction()?;
        for table in [
            "debts", "recurring_expenses", "balance_changes", "savings_accounts", "metal_lots",
            "metal_spot_prices", "holdings",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        insert_all(&tx, &file.debts)?;
        insert_all(&tx, &file.recurring_expenses)?;
        insert_all(&tx, &file.balance_changes)?;
        insert_all(&tx, &file.savings_accounts)?;
        insert_all(&tx, &file.metal_lots)?;
        insert_all(&tx, &file.holdings)?;
        for p in &file.metal_spot_prices {
            tx.execute(
                "INSERT OR REPLACE INTO metal_spot_prices (metal, price_per_oz_minor, entered_at) VALUES (?1, ?2, ?3)",
                params![p.metal, p.price_per_oz_minor, p.entered_at],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn is_empty(&self) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT (SELECT count(*) FROM debts) + (SELECT count(*) FROM recurring_expenses)
             + (SELECT count(*) FROM savings_accounts) + (SELECT count(*) FROM metal_lots)
             + (SELECT count(*) FROM holdings)",
            [],
            |r| r.get(0),
        )?;
        Ok(n == 0)
    }
}

fn insert_all<R: Record>(tx: &Transaction<'_>, records: &[R]) -> Result<()> {
    for r in records {
        insert_into(tx, r, true)?;
    }
    Ok(())
}

fn insert_into<R: Record>(conn: &Connection, record: &R, keep_id: bool) -> Result<i64> {
    record.check().map_err(StoreError::Invalid)?;
    let (columns, mut values) = (R::COLUMNS, record.values());
    let skip = if keep_id && record.id() != 0 { 0 } else { 1 };
    let names = columns[skip..].join(", ");
    let marks = (1..=columns.len() - skip).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    values.drain(..skip);
    conn.execute(&format!("INSERT INTO {} ({names}) VALUES ({marks})", R::TABLE), params_from_iter(values))?;
    Ok(conn.last_insert_rowid())
}

fn update_in<R: Record>(conn: &Connection, record: &R) -> Result<()> {
    record.check().map_err(StoreError::Invalid)?;
    let sets = R::COLUMNS[1..]
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{c} = ?{}", i + 2))
        .collect::<Vec<_>>()
        .join(", ");
    let n = conn.execute(
        &format!("UPDATE {} SET {sets} WHERE id = ?1", R::TABLE),
        params_from_iter(record.values()),
    )?;
    if n == 0 {
        return Err(StoreError::NotFound(record.id()));
    }
    Ok(())
}

fn log_change(
    conn: &Connection,
    subject_type: &str,
    subject_id: i64,
    name: &str,
    previous: Option<i64>,
    new: i64,
    source: &str,
) -> Result<()> {
    let change = BalanceChange {
        id: 0,
        subject_type: subject_type.into(),
        subject_id,
        field: "current_balance".into(),
        previous_minor: previous,
        new_minor: new,
        delta_minor: new - previous.unwrap_or(0),
        source: source.into(),
        subject_name: name.into(),
        note: None,
        occurred_at: now_millis(),
    };
    insert_into(conn, &change, false)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::inconsistent_digit_grouping)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn refuses_amounts_that_would_break_the_math() {
        let mut store = Store::open_in_memory(&KEY).unwrap();
        let huge = Debt { current_balance_minor: i64::MAX, ..card() };
        assert!(matches!(store.insert(&huge), Err(StoreError::Invalid(_))));
        assert!(matches!(store.save_debt(&huge, "test"), Err(StoreError::Invalid(_))));
        let id = store.insert(&card()).unwrap();
        assert!(matches!(store.update(&Debt { id, ..huge.clone() }), Err(StoreError::Invalid(_))));
        let file = BackupFile { debts: vec![huge], ..BackupFile::default() };
        assert!(matches!(store.restore(&file), Err(StoreError::Invalid(_))));
        assert_eq!(store.list::<Debt>().unwrap().len(), 1, "a refused restore must leave the ledger alone");
    }

    fn card() -> Debt {
        Debt { name: "Card".into(), current_balance_minor: 1_000_00, scheduled_payment_minor: 50_00, ..Default::default() }
    }

    #[test]
    fn file_is_encrypted_and_needs_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.db");
        {
            let mut store = Store::open(&path, &KEY).unwrap();
            store.save_debt(&card(), "MANUAL").unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.starts_with(b"SQLite format 3"));
        assert!(!raw.windows(4).any(|w| w == b"Card"));
        assert!(matches!(Store::open(&path, &[8; 32]), Err(StoreError::WrongKey)));
        let store = Store::open(&path, &KEY).unwrap();
        assert_eq!(store.list::<Debt>().unwrap().len(), 1);
    }

    #[test]
    fn change_key_reencrypts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.db");
        {
            let mut store = Store::open(&path, &KEY).unwrap();
            store.save_debt(&card(), "MANUAL").unwrap();
            store.change_key(&[9; 32]).unwrap();
        }
        assert!(matches!(Store::open(&path, &KEY), Err(StoreError::WrongKey)));
        assert_eq!(Store::open(&path, &[9; 32]).unwrap().list::<Debt>().unwrap()[0].name, "Card");
    }

    #[test]
    fn refuses_a_newer_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.db");
        Store::open(&path, &KEY).unwrap().conn.execute_batch("PRAGMA user_version = 99").unwrap();
        assert!(matches!(Store::open(&path, &KEY), Err(StoreError::TooNew { found: 99, known: 1 })));
    }

    #[test]
    fn balance_moves_are_logged() {
        let mut store = Store::open_in_memory(&KEY).unwrap();
        let id = store.save_debt(&card(), "MANUAL").unwrap();
        let mut debt: Debt = store.get(id).unwrap();
        debt.notes = "no balance change".into();
        store.save_debt(&debt, "MANUAL").unwrap();
        debt.current_balance_minor = 900_00;
        store.save_debt(&debt, "MANUAL").unwrap();
        let changes: Vec<BalanceChange> = store.list().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].previous_minor, Some(1_000_00));
        assert_eq!(changes[0].delta_minor, -100_00);
        assert!(matches!(store.delete::<Debt>(999), Err(StoreError::NotFound(999))));
    }

    #[test]
    fn export_then_restore_is_lossless() {
        let mut store = Store::open_in_memory(&KEY).unwrap();
        store.save_debt(&card(), "MANUAL").unwrap();
        store
            .save_savings(&SavingsAccount { name: "Rainy day".into(), current_balance_minor: 5_00, ..Default::default() }, "MANUAL")
            .unwrap();
        store.insert(&RecurringExpense { name: "Rent".into(), amount_minor: 900_00, ..Default::default() }).unwrap();
        store
            .insert(&MetalLot { metal: "SILVER".into(), quantity_milli: 1_000, unit_weight_micro_oz: 1_000_000, ..Default::default() })
            .unwrap();
        store.insert(&Holding { symbol: "FXAIX".into(), kind: "Cash".into(), ..Default::default() }).unwrap();
        store.set_spot_price("SILVER", Money::from_minor(31_50)).unwrap();
        let exported = store.export("test").unwrap();
        assert_eq!(exported.total_records(), 8);
        assert!(exported.payoff.is_some());

        let mut other = Store::open_in_memory(&[1; 32]).unwrap();
        other.insert(&Debt { name: "Will be replaced".into(), ..Default::default() }).unwrap();
        other.restore(&exported).unwrap();
        let again = other.export("test").unwrap();
        assert_eq!(again.debts, exported.debts);
        assert_eq!(again.balance_changes, exported.balance_changes);
        assert_eq!(again.savings_accounts, exported.savings_accounts);
        assert_eq!(again.recurring_expenses, exported.recurring_expenses);
        assert_eq!(again.metal_lots, exported.metal_lots);
        assert_eq!(again.metal_spot_prices, exported.metal_spot_prices);
        assert_eq!(again.holdings, exported.holdings);
    }

    #[test]
    fn holdings_import_replaces_only_its_accounts() {
        let mut store = Store::open_in_memory(&KEY).unwrap();
        let h = |a: &str, s: &str| Holding { account_name: a.into(), symbol: s.into(), ..Default::default() };
        store.replace_holdings(&[h("Brokerage", "OLD"), h("IRA", "KEEP")]).unwrap();
        store.replace_holdings(&[h("Brokerage", "NEW")]).unwrap();
        let symbols: Vec<String> = store.list::<Holding>().unwrap().into_iter().map(|h| h.symbol).collect();
        assert_eq!(symbols, ["NEW", "KEEP"]);
    }
}
