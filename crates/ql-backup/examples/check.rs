//! Opens a sealed backup with the server key and prints its totals.
//!
//! Used to check this crate against real backups where the key is kept,
//! without moving the key or the backup anywhere.
//!
//!     check <backup.qlbk> <server-key.pem>

use std::process::ExitCode;

use ql_core::ledger::Totals;
use ql_core::payoff;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: check <backup.qlbk> <server-key.pem>");
        return ExitCode::from(2);
    }
    let run = || -> Result<(), Box<dyn std::error::Error>> {
        let bytes = std::fs::read(&args[1])?;
        let key = ql_backup::ServerKey::from_pem(&std::fs::read_to_string(&args[2])?)?;
        let file = ql_backup::parse(&ql_backup::read_sealed(&bytes, &key)?)?;
        let t = Totals::of(&file);
        println!("app_version {} exported_at {} from_phone {}", file.app_version, file.exported_at, file.is_from_phone());
        println!(
            "records {} debts {} expenses {} changes {} savings {} lots {} spots {} holdings {}",
            file.total_records(), file.debts.len(), file.recurring_expenses.len(), file.balance_changes.len(),
            file.savings_accounts.len(), file.metal_lots.len(), file.metal_spot_prices.len(), file.holdings.len()
        );
        println!("total_owed {}", t.total_owed);
        println!("monthly_debt_payments {}", t.monthly_debt_payments);
        println!("monthly_expenses {}", t.monthly_expenses);
        println!("total_savings {}", t.total_savings);
        println!("total_investments {}", t.total_investments);
        println!("metals_cost {}", t.metals_cost);
        println!("metals_market_value {:?}", t.metals_market_value.map(|m| m.to_string()));
        println!("total_assets {}", t.total_assets());
        println!("net_worth {}", t.net_worth());
        println!("monthly_need {}", t.monthly_need());
        println!("months_covered {:.4}", t.months_covered());
        // Our projection against the one the phone carried in the file.
        if let Some(phone) = &file.payoff {
            let start = chrono::DateTime::from_timestamp_millis(phone.computed_at)
                .map(|d| d.with_timezone(&chrono::Local).date_naive())
                .unwrap_or_else(|| chrono::Local::now().date_naive());
            let ours = payoff::compare(&file.debts, start, ql_core::Money::ZERO).to_payload(phone.computed_at);
            for (label, a, b) in [
                ("with_rollover", &ours.with_rollover, &phone.with_rollover),
                ("without_rollover", &ours.without_rollover, &phone.without_rollover),
            ] {
                println!("payoff {label} matches_phone {}", a == b);
                if a != b {
                    println!("  ours  {a:?}");
                    println!("  phone {b:?}");
                }
            }
        } else {
            println!("payoff none in file");
        }
        let round = ql_backup::parse(&ql_backup::to_json(&file))?;
        println!("json_round_trip {}", round == file);
        Ok(())
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
