//! Writes a passphrase backup full of made-up data for trying the app.
//!
//! cargo run -p quietledger --example demo_backup -- samples/demo-ledger.qlbk

#![allow(clippy::inconsistent_digit_grouping)]

use chrono::{NaiveDate, TimeZone, Utc};
use ql_core::payload::*;
use ql_store::Store;

const PASSPHRASE: &str = "quietledger-demo";

fn day(y: i32, m: u32, d: u32) -> i64 {
    Utc.from_utc_datetime(&NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(17, 0, 0).unwrap()).timestamp_millis()
}

fn debt(name: &str, category: &str, balance: i64, minimum: i64, scheduled: i64, apr_bp: i32, due: i32) -> Debt {
    Debt {
        name: name.into(),
        category: category.into(),
        current_balance_minor: balance,
        original_balance_minor: Some(balance * 3 / 2),
        minimum_payment_minor: minimum,
        scheduled_payment_minor: scheduled,
        payment_frequency: "MONTHLY".into(),
        apr_basis_points: Some(apr_bp),
        due_day_of_month: Some(due),
        ..Debt::default()
    }
}

fn expense(name: &str, category: &str, amount: i64, frequency: &str, due: Option<i32>) -> RecurringExpense {
    RecurringExpense {
        name: name.into(),
        category: category.into(),
        amount_minor: amount,
        frequency: frequency.into(),
        due_day_of_month: due,
        is_active: true,
        ..RecurringExpense::default()
    }
}

fn savings(name: &str, institution: &str, purpose: &str, balance: i64, apy_bp: i32, goal: Option<i64>) -> SavingsAccount {
    SavingsAccount {
        name: name.into(),
        institution: institution.into(),
        purpose: purpose.into(),
        current_balance_minor: balance,
        apy_basis_points: Some(apy_bp),
        goal_minor: goal,
        ..SavingsAccount::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn lot(vendor: &str, order: &str, at: i64, description: &str, metal: &str, qty_milli: i64, weight_micro: i64, label: &str, unit: i64) -> MetalLot {
    MetalLot {
        vendor: vendor.into(),
        order_number: order.into(),
        purchased_at: at,
        description: description.into(),
        metal: metal.into(),
        quantity_milli: qty_milli,
        unit_weight_micro_oz: weight_micro,
        weight_label: label.into(),
        unit_price_minor: unit,
        extended_price_minor: unit * qty_milli / 1_000,
        created_at: at,
        ..MetalLot::default()
    }
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "samples/demo-ledger.qlbk".into());
    let mut store = Store::open_in_memory(&[7u8; 32]).expect("open store");

    for d in [
        debt("Example Rewards Card", "CREDIT_CARD", 4_218_37, 95_00, 250_00, 2_449, 12),
        debt("Example Store Card", "CREDIT_CARD", 612_80, 35_00, 35_00, 2_999, 20),
        debt("Example Auto Loan", "VEHICLE_LOAN", 14_905_12, 389_00, 389_00, 649, 5),
        debt("Example Student Loan", "STUDENT_LOAN", 21_340_00, 231_00, 231_00, 499, 28),
        debt("Example Dental Plan", "MEDICAL", 880_00, 0, 0, 0, 1),
    ] {
        store.save_debt(&d, "MANUAL").expect("debt");
    }
    for e in [
        expense("Rent", "RENT", 1_650_00, "MONTHLY", Some(1)),
        expense("Electric", "ELECTRIC", 118_40, "MONTHLY", Some(18)),
        expense("Water and sewer", "WATER", 64_10, "QUARTERLY", None),
        expense("Internet", "INTERNET", 70_00, "MONTHLY", Some(9)),
        expense("Phone", "MOBILE_PHONE", 45_00, "MONTHLY", Some(22)),
        expense("Car insurance", "AUTO_INSURANCE", 742_00, "ANNUAL", None),
        expense("Groceries", "OTHER", 160_00, "WEEKLY", None),
        expense("Fuel", "FUEL", 55_00, "BIWEEKLY", None),
        expense("Streaming", "STREAMING", 15_49, "MONTHLY", Some(3)),
        expense("Gym", "GYM", 29_99, "MONTHLY", Some(15)),
    ] {
        store.insert(&e).expect("expense");
    }
    for s in [
        savings("Rainy Day", "Example Credit Union", "EMERGENCY", 6_250_00, 410, Some(15_000_00)),
        savings("Vacation", "Example Online Bank", "TRAVEL", 1_120_55, 425, Some(3_000_00)),
        savings("Checking cushion", "Example Credit Union", "GENERAL", 900_00, 0, None),
    ] {
        store.save_savings(&s, "MANUAL").expect("savings");
    }
    for l in [
        lot("Example Bullion", "EX-1001", day(2025, 3, 14), "1 oz Silver Round", "SILVER", 20_000, 1_000_000, "1 oz", 34_10),
        lot("Example Bullion", "EX-1001", day(2025, 3, 14), "10 oz Silver Bar", "SILVER", 1_000, 10_000_000, "10 oz", 335_00),
        lot("Example Mint Shop", "MS-77", day(2025, 9, 2), "1/10 oz Gold Coin", "GOLD", 2_000, 100_000, "1/10 oz", 389_00),
        lot("Example Mint Shop", "MS-91", day(2026, 6, 21), "1 g Gold Bar", "GOLD", 5_000, 32_151, "1 g", 118_75),
    ] {
        store.insert(&l).expect("lot");
    }
    store.set_spot_price("SILVER", ql_core::Money::from_minor(38_25)).expect("spot");
    store.set_spot_price("GOLD", ql_core::Money::from_minor(4_120_00)).expect("spot");

    let csv = include_str!("../../ql-import/tests/fixtures/fidelity_positions.csv");
    let positions = ql_import::fidelity::parse(csv).expect("fixture");
    let now = Utc::now().timestamp_millis();
    store.replace_holdings(&positions.to_holdings(now, now)).expect("holdings");

    let file = store.export(env!("CARGO_PKG_VERSION")).expect("export");
    let json = ql_backup::to_json(&file);
    let bytes = ql_backup::write_passphrase(&json, PASSPHRASE).expect("encrypt");
    std::fs::write(&out, &bytes).expect("write");

    let back = ql_backup::parse(&ql_backup::read_passphrase(&std::fs::read(&out).unwrap(), PASSPHRASE).unwrap()).unwrap();
    let t = ql_core::ledger::Totals::of(&back);
    println!("wrote {out} ({} bytes)", bytes.len());
    println!(
        "debts {} expenses {} savings {} lots {} holdings {}",
        back.debts.len(), back.recurring_expenses.len(), back.savings_accounts.len(), back.metal_lots.len(), back.holdings.len()
    );
    println!("owed {} savings {} investments {} metals {} net worth {} months {:.2}",
        t.total_owed, t.total_savings, t.total_investments, t.metals_value(), t.net_worth(), t.months_covered());
}
