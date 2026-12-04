//! Opens a sealed backup with the server key and checks its totals against the ones
//! you expect, such as the figures the web viewer shows for the same backup.
//!
//! Used to check this crate against real backups where the key is kept, without
//! moving the key or the backup anywhere. It prints only the name of each total and
//! whether it matches, never the figures themselves.
//!
//!     check <backup.qlbk> <server-key.pem> <expected.txt>
//!
//! Each line of `expected.txt` is a name and a value, for example `total_owed 1234.56`.
//! Run with an empty file to list the names it knows.

use std::process::ExitCode;

use ql_core::ledger::Totals;
use ql_core::payoff;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: check <backup.qlbk> <server-key.pem> <expected.txt>");
        return ExitCode::from(2);
    }
    let run = || -> Result<bool, Box<dyn std::error::Error>> {
        let bytes = std::fs::read(&args[1])?;
        let key = ql_backup::ServerKey::from_pem(&std::fs::read_to_string(&args[2])?)?;
        let expected = std::fs::read_to_string(&args[3])?;
        let file = ql_backup::parse(&ql_backup::read_sealed(&bytes, &key)?)?;
        let t = Totals::of(&file);
        let actual: Vec<(&str, String)> = vec![
            ("records", file.total_records().to_string()),
            ("debts", file.debts.len().to_string()),
            ("expenses", file.recurring_expenses.len().to_string()),
            ("changes", file.balance_changes.len().to_string()),
            ("savings", file.savings_accounts.len().to_string()),
            ("lots", file.metal_lots.len().to_string()),
            ("spots", file.metal_spot_prices.len().to_string()),
            ("holdings", file.holdings.len().to_string()),
            ("total_owed", t.total_owed.to_string()),
            ("monthly_debt_payments", t.monthly_debt_payments.to_string()),
            ("monthly_expenses", t.monthly_expenses.to_string()),
            ("total_savings", t.total_savings.to_string()),
            ("total_investments", t.total_investments.to_string()),
            ("metals_cost", t.metals_cost.to_string()),
            ("metals_market_value", t.metals_market_value.map_or("none".into(), |m| m.to_string())),
            ("total_assets", t.total_assets().to_string()),
            ("net_worth", t.net_worth().to_string()),
            ("monthly_need", t.monthly_need().to_string()),
            ("months_covered", format!("{:.2}", t.months_covered())),
        ];
        let mut all_match = true;
        let mut checked = 0;
        for line in expected.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (name, want) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            match actual.iter().find(|(n, _)| *n == name) {
                Some((n, got)) if got == want.trim() => println!("{n} matches"),
                Some((n, _)) => {
                    println!("{n} differs");
                    all_match = false;
                }
                None => {
                    println!("unknown name in expected.txt");
                    all_match = false;
                }
            }
            checked += 1;
        }
        if checked == 0 {
            println!("expected.txt is empty. Names it knows:");
            for (n, _) in &actual {
                println!("  {n}");
            }
        }
        // Our projection against the one the phone carried in the file.
        if let Some(phone) = &file.payoff {
            let start = jiff::Timestamp::from_millisecond(phone.computed_at)
                .map(|t| t.to_zoned_datetime(jiff::tz::TimeZone::system()).date())
                .unwrap_or_else(|_| jiff::ZonedDateTime::now().date());
            let ours = payoff::compare(&file.debts, start, ql_core::Money::ZERO).to_payload(phone.computed_at);
            if ours.with_rollover == phone.with_rollover && ours.without_rollover == phone.without_rollover {
                println!("payoff plan matches the phone's");
            } else {
                println!("payoff plan differs from the phone's");
                all_match = false;
            }
        } else {
            println!("payoff plan not in the file");
        }
        if ql_backup::parse(&ql_backup::to_json(&file))? == file {
            println!("json round trip matches");
        } else {
            println!("json round trip differs");
            all_match = false;
        }
        Ok(all_match)
    };
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
