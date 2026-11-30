//! Fidelity "Portfolio_Positions" CSV export.
//!
//! The file is not a clean table. After the data rows come a blank row,
//! quoted disclaimers and a "Date downloaded" footer. Columns are matched by
//! header name, so Fidelity adding or moving a column cannot shift values.

use std::collections::HashMap;

use chrono::{NaiveDate, NaiveDateTime};
use ql_core::payload::{Holding, HOLDING_QUANTITY_SCALE};
use ql_core::Money;

use crate::decimal::parse_scaled;

const ACCOUNT_NAME: &str = "account name";
const SYMBOL: &str = "symbol";
const DESCRIPTION: &str = "description";
const QUANTITY: &str = "quantity";
const LAST_PRICE: &str = "last price";
const CURRENT_VALUE: &str = "current value";
const TOTAL_GAIN: &str = "total gain/loss dollar";
const COST_BASIS: &str = "cost basis total";
const AVERAGE_COST: &str = "average cost basis";
const TYPE: &str = "type";

/// What Fidelity writes when it does not have a value.
const UNAVAILABLE: &[&str] = &["", "--", "-", "n/a", "na"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FidelityError {
    #[error("No header row found. Expected a row with Symbol and Account name.")]
    NoHeader,
    #[error("The export is missing the {0} column.")]
    MissingColumn(&'static str),
    #[error("No positions found in the export.")]
    NoPositions,
    #[error("That file is larger than any Fidelity positions export should be.")]
    TooLarge,
}

/// A real positions export is a few kilobytes.
pub const MAX_CSV_BYTES: usize = 5 * 1024 * 1024;
const MAX_CSV_FIELDS: usize = 200_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Position {
    pub account_name: String,
    pub symbol: String,
    pub description: String,
    /// Shares at scale 1,000,000.
    pub quantity_micros: Option<i64>,
    pub last_price: Option<Money>,
    pub current_value: Option<Money>,
    pub total_gain_loss: Option<Money>,
    pub cost_basis_total: Option<Money>,
    pub average_cost_basis: Option<Money>,
    pub kind: String,
    /// Money market rows such as SPAXX: a value but no quantity or price.
    pub is_cash: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Skipped {
    pub label: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Import {
    pub positions: Vec<Position>,
    pub skipped: Vec<Skipped>,
    /// From the footer, in Eastern time as Fidelity writes it.
    pub downloaded_at: Option<NaiveDateTime>,
}

impl Import {
    pub fn cash_total(&self) -> Money {
        self.positions.iter().filter(|p| p.is_cash).filter_map(|p| p.current_value).sum()
    }

    pub fn total(&self) -> Money {
        self.positions.iter().filter_map(|p| p.current_value).sum()
    }

    pub fn accounts(&self) -> Vec<String> {
        let mut a: Vec<String> = self.positions.iter().map(|p| p.account_name.clone()).collect();
        a.sort();
        a.dedup();
        a
    }

    /// Records ready to replace these accounts' holdings.
    pub fn to_holdings(&self, as_of_millis: i64, imported_at_millis: i64) -> Vec<Holding> {
        self.positions
            .iter()
            .map(|p| Holding {
                id: 0,
                account_name: p.account_name.clone(),
                symbol: p.symbol.clone(),
                description: p.description.clone(),
                quantity_micros: p.quantity_micros,
                last_price_minor: p.last_price.map(Money::minor),
                current_value_minor: p.current_value.map(Money::minor).unwrap_or(0),
                cost_basis_minor: p.cost_basis_total.map(Money::minor),
                gain_loss_minor: p.total_gain_loss.map(Money::minor),
                is_cash: p.is_cash,
                kind: p.kind.clone(),
                as_of: as_of_millis,
                imported_at: imported_at_millis,
            })
            .collect()
    }
}

fn unavailable(raw: &str) -> bool {
    UNAVAILABLE.contains(&raw.trim().to_lowercase().as_str())
}

fn money(raw: &str) -> Option<Money> {
    if unavailable(raw) {
        return None;
    }
    Money::parse(&raw.replace('%', ""))
}

fn quantity(raw: &str) -> Option<i64> {
    if unavailable(raw) {
        return None;
    }
    parse_scaled(raw.trim(), HOLDING_QUANTITY_SCALE)
}

pub fn parse(text: &str) -> Result<Import, FidelityError> {
    if text.len() > MAX_CSV_BYTES {
        return Err(FidelityError::TooLarge);
    }
    let rows = crate::csv::parse_limited(text, MAX_CSV_FIELDS).ok_or(FidelityError::TooLarge)?;
    let header = rows
        .iter()
        .position(|row| {
            let lower: Vec<String> = row.iter().map(|c| c.trim().to_lowercase()).collect();
            lower.iter().any(|c| c == SYMBOL) && lower.iter().any(|c| c == ACCOUNT_NAME)
        })
        .ok_or(FidelityError::NoHeader)?;
    let columns: HashMap<String, usize> = rows[header]
        .iter()
        .enumerate()
        .map(|(i, name)| (name.trim().to_lowercase(), i))
        .collect();
    for required in [SYMBOL, CURRENT_VALUE] {
        if !columns.contains_key(required) {
            return Err(FidelityError::MissingColumn(required));
        }
    }
    let cell = |row: &Vec<String>, name: &str| -> String {
        columns.get(name).and_then(|i| row.get(*i)).cloned().unwrap_or_default()
    };

    let mut positions = Vec::new();
    let mut skipped = Vec::new();
    for (index, row) in rows.iter().enumerate().skip(header + 1) {
        let account = cell(row, ACCOUNT_NAME);
        let raw_symbol = cell(row, SYMBOL);
        // Data ends at the first row with neither an account nor a symbol.
        if account.trim().is_empty() && raw_symbol.trim().is_empty() {
            break;
        }
        if raw_symbol.trim().eq_ignore_ascii_case("pending activity") {
            skipped.push(Skipped { label: raw_symbol.trim().into(), reason: "Unsettled activity, not a holding".into() });
            continue;
        }
        // Money market rows carry a footnote mark, for example "SPAXX**".
        let symbol = raw_symbol.trim().trim_end_matches('*').trim().to_uppercase();
        if symbol.is_empty() {
            skipped.push(Skipped { label: format!("row {}", index + 1), reason: "No symbol".into() });
            continue;
        }
        let description = cell(row, DESCRIPTION).trim().to_string();
        let quantity_micros = quantity(&cell(row, QUANTITY));
        let last_price = money(&cell(row, LAST_PRICE));
        let kind = cell(row, TYPE).trim().to_string();
        let is_cash = quantity_micros.is_none()
            && last_price.is_none()
            && (kind.eq_ignore_ascii_case("cash") || description.to_uppercase().contains("MONEY MARKET"));
        positions.push(Position {
            account_name: account.trim().into(),
            symbol,
            description,
            quantity_micros,
            last_price,
            current_value: money(&cell(row, CURRENT_VALUE)),
            total_gain_loss: money(&cell(row, TOTAL_GAIN)),
            cost_basis_total: money(&cell(row, COST_BASIS)),
            average_cost_basis: money(&cell(row, AVERAGE_COST)),
            kind,
            is_cash,
        });
    }
    if positions.is_empty() {
        return Err(FidelityError::NoPositions);
    }
    Ok(Import { positions, skipped, downloaded_at: downloaded_at(text) })
}

/// Reads "Date downloaded Sep-29-2026 10:21 p.m ET". Fidelity writes "p.m"
/// with one period, which standard time parsers refuse, so this is by hand.
pub fn downloaded_at(text: &str) -> Option<NaiveDateTime> {
    let lower = text.to_lowercase();
    let start = lower.find("date downloaded")? + "date downloaded".len();
    let mut words = lower[start..].split_whitespace();
    let date = words.next()?;
    let time = words.next()?;
    let meridiem = words.next().unwrap_or("");
    let date = NaiveDate::parse_from_str(date, "%b-%d-%Y").ok()?;
    let (hour, minute) = time.split_once(':')?;
    let mut hour: u32 = hour.parse().ok()?;
    // "10:21p.m" may arrive joined to its meridiem.
    let digits = minute.find(|c: char| !c.is_ascii_digit()).unwrap_or(minute.len()).min(2);
    let (minute, joined) = minute.split_at(digits);
    let minute: u32 = minute.parse().ok()?;
    let meridiem = if joined.is_empty() { meridiem } else { joined };
    if !(1..=12).contains(&hour) || minute > 59 {
        return None;
    }
    match meridiem.chars().next() {
        Some('p') if hour != 12 => hour += 12,
        Some('a') if hour == 12 => hour = 0,
        Some('a' | 'p') => {}
        _ => return None,
    }
    date.and_hms_opt(hour, minute, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oversized_export_is_refused() {
        assert_eq!(parse(&"x".repeat(MAX_CSV_BYTES + 1)), Err(FidelityError::TooLarge));
        assert_eq!(parse(&",".repeat(MAX_CSV_FIELDS + 1)), Err(FidelityError::TooLarge));
    }

    #[test]
    fn a_non_ascii_time_is_refused_without_a_panic() {
        assert_eq!(downloaded_at("Date downloaded Sep-29-2026 10:\u{20ac}"), None);
        assert_eq!(downloaded_at("Date downloaded Sep-29-2026 10:2\u{20ac}"), None);
    }

    const EXPORT: &str = include_str!("../tests/fixtures/fidelity_positions.csv");

    fn parsed() -> Import {
        // The fixture must be the real export layout, not an empty stand in.
        assert!(EXPORT.starts_with('\u{feff}') && EXPORT.contains("Date downloaded"));
        parse(EXPORT).unwrap()
    }

    fn by_symbol(s: &str) -> Position {
        parsed().positions.into_iter().find(|p| p.symbol == s).unwrap()
    }

    #[test]
    fn reads_every_holding_and_the_cash_row() {
        let r = parsed();
        let symbols: Vec<&str> = r.positions.iter().map(|p| p.symbol.as_str()).collect();
        assert_eq!(symbols, ["SPAXX", "FSKAX", "FTIHX", "FXNAX", "FSPSX", "FSSNX", "FNILX"]);
        assert_eq!(r.accounts(), ["Traditional IRA"]);
    }

    #[test]
    fn money_market_is_cash() {
        let spaxx = by_symbol("SPAXX");
        assert!(spaxx.is_cash);
        assert_eq!(spaxx.quantity_micros, None);
        assert_eq!(spaxx.current_value, Some(Money::from_minor(125_40)));
        assert_eq!(parsed().cash_total(), Money::from_minor(125_40));
        assert_eq!(parsed().positions.iter().filter(|p| !p.is_cash).count(), 6);
    }

    #[test]
    fn missing_values_stay_unknown() {
        let fnilx = by_symbol("FNILX");
        assert_eq!(fnilx.total_gain_loss, None);
        assert_eq!(fnilx.cost_basis_total, None);
        assert_eq!(fnilx.average_cost_basis, None);
        assert_eq!(fnilx.quantity_micros, Some(150_000_000));
        assert_eq!(fnilx.last_price, Some(Money::from_minor(22_40)));
    }

    #[test]
    fn reads_a_full_row_exactly() {
        let f = by_symbol("FSKAX");
        assert_eq!(f.account_name, "Traditional IRA");
        assert_eq!(f.description, "FIDELITY TOTAL MARKET INDEX FUND");
        assert_eq!(f.quantity_micros, Some(12_345_000));
        assert_eq!(f.last_price, Some(Money::from_minor(150_20)));
        assert_eq!(f.current_value, Some(Money::from_minor(1_854_22)));
        assert_eq!(f.total_gain_loss, Some(Money::from_minor(254_22)));
        assert_eq!(f.cost_basis_total, Some(Money::from_minor(1_600_00)));
        assert_eq!(f.average_cost_basis, Some(Money::from_minor(129_61)));
        assert_eq!(by_symbol("FXNAX").total_gain_loss, Some(Money::from_minor(-22_80)));
    }

    #[test]
    fn skips_pending_activity_and_stops_before_the_disclaimer() {
        let r = parsed();
        assert_eq!(r.skipped, vec![Skipped { label: "Pending activity".into(), reason: "Unsettled activity, not a holding".into() }]);
        assert!(r.positions.iter().all(|p| p.symbol.len() <= 10));
    }

    #[test]
    fn reads_the_download_time() {
        assert_eq!(parsed().downloaded_at, NaiveDate::from_ymd_opt(2026, 10, 2).unwrap().and_hms_opt(20, 15, 0));
        assert_eq!(
            downloaded_at("Date downloaded Sep-29-2026 12:05 a.m ET"),
            NaiveDate::from_ymd_opt(2026, 9, 29).unwrap().and_hms_opt(0, 5, 0)
        );
        assert_eq!(downloaded_at("Date downloaded Sep-29-2026 13:05 p.m"), None);
    }

    #[test]
    fn values_add_up() {
        assert_eq!(parsed().total(), Money::from_minor(7_527_30));
        let holdings = parsed().to_holdings(1, 2);
        assert_eq!(holdings.len(), 7);
        assert_eq!(holdings[0].current_value_minor, 125_40);
    }

    #[test]
    fn refuses_files_that_are_not_an_export() {
        assert_eq!(parse("a,b\n1,2\n"), Err(FidelityError::NoHeader));
        assert_eq!(parse("Account name,Symbol\nX,Y\n"), Err(FidelityError::MissingColumn("current value")));
        assert_eq!(parse("Account name,Symbol,Current value\n,,\n"), Err(FidelityError::NoPositions));
    }
}
