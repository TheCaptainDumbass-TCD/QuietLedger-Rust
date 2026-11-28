//! The backup JSON, field for field as the phone writes it.
//!
//! Amounts are cents and times are epoch milliseconds. Every field has a
//! default, so an older file still reads, and unknown keys are ignored, so a
//! newer phone build does not stop the desktop opening its file.

use serde::{Deserialize, Serialize};

use crate::frequency::Frequency;
use crate::money::{div_half_up, Money};

pub const SCHEMA_VERSION: i32 = 1;

/// Scale of `metal_lots.quantity_milli`.
pub const METAL_QUANTITY_SCALE: i64 = 1_000;
/// Scale of `metal_lots.unit_weight_micro_oz`.
pub const METAL_WEIGHT_SCALE: i64 = 1_000_000;
/// Scale of `holdings.quantity_micros`.
pub const HOLDING_QUANTITY_SCALE: i64 = 1_000_000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupFile {
    pub schema: i32,
    pub app_version: String,
    pub exported_at: i64,
    pub debts: Vec<Debt>,
    pub recurring_expenses: Vec<RecurringExpense>,
    pub balance_changes: Vec<BalanceChange>,
    pub savings_accounts: Vec<SavingsAccount>,
    pub metal_lots: Vec<MetalLot>,
    pub metal_spot_prices: Vec<MetalSpotPrice>,
    pub holdings: Vec<Holding>,
    pub payoff: Option<Payoff>,
}

impl BackupFile {
    pub fn total_records(&self) -> usize {
        self.debts.len()
            + self.recurring_expenses.len()
            + self.balance_changes.len()
            + self.savings_accounts.len()
            + self.metal_lots.len()
            + self.metal_spot_prices.len()
            + self.holdings.len()
    }

    /// The old desktop converter stamps this, and its data is stale.
    pub fn is_from_phone(&self) -> bool {
        self.app_version != "desktop-import"
    }
}

fn monthly() -> String {
    "MONTHLY".into()
}

fn other() -> String {
    "OTHER".into()
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Debt {
    pub id: i64,
    pub name: String,
    pub category: String,
    pub current_balance_minor: i64,
    pub original_balance_minor: Option<i64>,
    pub minimum_payment_minor: i64,
    pub scheduled_payment_minor: i64,
    pub payment_frequency: String,
    pub apr_basis_points: Option<i32>,
    pub apr_is_promotional: bool,
    pub due_day_of_month: Option<i32>,
    pub closed_at: Option<i64>,
    pub notes: String,
    pub sort_order: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Default for Debt {
    fn default() -> Self {
        Debt {
            id: 0,
            name: String::new(),
            category: other(),
            current_balance_minor: 0,
            original_balance_minor: None,
            minimum_payment_minor: 0,
            scheduled_payment_minor: 0,
            payment_frequency: monthly(),
            apr_basis_points: None,
            apr_is_promotional: false,
            due_day_of_month: None,
            closed_at: None,
            notes: String::new(),
            sort_order: 0,
            created_at: 0,
            updated_at: 0,
        }
    }
}

impl Debt {
    pub fn is_open(&self) -> bool {
        self.closed_at.is_none()
    }

    pub fn balance(&self) -> Money {
        Money::from_minor(self.current_balance_minor)
    }

    pub fn frequency(&self) -> Frequency {
        Frequency::from_stored(&self.payment_frequency)
    }

    /// The scheduled payment if one is set, otherwise the minimum.
    pub fn effective_payment(&self) -> Money {
        if self.scheduled_payment_minor > 0 {
            Money::from_minor(self.scheduled_payment_minor)
        } else {
            Money::from_minor(self.minimum_payment_minor)
        }
    }

    pub fn monthly_payment(&self) -> Money {
        self.frequency().monthly(self.effective_payment())
    }

    /// Share of the original balance paid off, 0 to 1.
    pub fn fraction_paid(&self) -> Option<f64> {
        let original = self.original_balance_minor.filter(|o| *o > 0)?;
        let paid = original - self.current_balance_minor;
        Some((paid as f64 / original as f64).clamp(0.0, 1.0))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RecurringExpense {
    pub id: i64,
    pub name: String,
    pub category: String,
    pub amount_minor: i64,
    pub frequency: String,
    pub due_day_of_month: Option<i32>,
    #[serde(default = "yes")]
    pub is_active: bool,
    pub ended_at: Option<i64>,
    pub notes: String,
    pub sort_order: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Default for RecurringExpense {
    fn default() -> Self {
        RecurringExpense {
            id: 0,
            name: String::new(),
            category: other(),
            amount_minor: 0,
            frequency: monthly(),
            due_day_of_month: None,
            is_active: true,
            ended_at: None,
            notes: String::new(),
            sort_order: 0,
            created_at: 0,
            updated_at: 0,
        }
    }
}

impl RecurringExpense {
    pub fn amount(&self) -> Money {
        Money::from_minor(self.amount_minor)
    }

    pub fn monthly_amount(&self) -> Money {
        Frequency::from_stored(&self.frequency).monthly(self.amount())
    }

    pub fn annual_amount(&self) -> Money {
        Frequency::from_stored(&self.frequency).annual(self.amount())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BalanceChange {
    pub id: i64,
    pub subject_type: String,
    pub subject_id: i64,
    pub field: String,
    pub previous_minor: Option<i64>,
    pub new_minor: i64,
    pub delta_minor: i64,
    pub source: String,
    pub subject_name: String,
    pub note: Option<String>,
    pub occurred_at: i64,
}

impl Default for BalanceChange {
    fn default() -> Self {
        BalanceChange {
            id: 0,
            subject_type: "DEBT".into(),
            subject_id: 0,
            field: String::new(),
            previous_minor: None,
            new_minor: 0,
            delta_minor: 0,
            source: "MANUAL".into(),
            subject_name: String::new(),
            note: None,
            occurred_at: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavingsAccount {
    pub id: i64,
    pub name: String,
    pub institution: String,
    pub current_balance_minor: i64,
    pub apy_basis_points: Option<i32>,
    pub purpose: String,
    pub goal_minor: Option<i64>,
    pub closed_at: Option<i64>,
    pub notes: String,
    pub sort_order: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Default for SavingsAccount {
    fn default() -> Self {
        SavingsAccount {
            id: 0,
            name: String::new(),
            institution: String::new(),
            current_balance_minor: 0,
            apy_basis_points: None,
            purpose: "GENERAL".into(),
            goal_minor: None,
            closed_at: None,
            notes: String::new(),
            sort_order: 0,
            created_at: 0,
            updated_at: 0,
        }
    }
}

impl SavingsAccount {
    pub fn is_open(&self) -> bool {
        self.closed_at.is_none()
    }

    pub fn balance(&self) -> Money {
        Money::from_minor(self.current_balance_minor)
    }

    /// Interest for a year at the recorded rate if the balance sat still.
    pub fn projected_annual_interest(&self) -> Option<Money> {
        let bp = self.apy_basis_points.filter(|b| *b > 0)?;
        Some(Money::from_minor(self.current_balance_minor * bp as i64 / 10_000))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetalLot {
    pub id: i64,
    pub vendor: String,
    pub order_number: String,
    pub purchased_at: i64,
    pub description: String,
    pub metal: String,
    pub quantity_milli: i64,
    pub unit_weight_micro_oz: i64,
    pub weight_label: String,
    pub unit_price_minor: i64,
    pub extended_price_minor: i64,
    pub shipping_minor: i64,
    pub spot_price_minor: Option<i64>,
    pub source_file: String,
    pub notes: String,
    pub created_at: i64,
}

impl MetalLot {
    /// Troy ounces in billionths, exact: milli quantity times micro ounces.
    pub fn total_nano_oz(&self) -> i128 {
        self.quantity_milli as i128 * self.unit_weight_micro_oz as i128
    }

    /// Everything paid, including the lot's share of shipping.
    pub fn total_cost(&self) -> Money {
        Money::from_minor(self.extended_price_minor + self.shipping_minor)
    }
}

/// Value of `nano_oz` billionths of a troy ounce at a price per ounce.
pub fn value_of_nano_oz(nano_oz: i128, price_per_oz: Money) -> Money {
    Money::from_minor(div_half_up(nano_oz * price_per_oz.minor() as i128, 1_000_000_000) as i64)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetalSpotPrice {
    pub metal: String,
    pub price_per_oz_minor: i64,
    pub entered_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Holding {
    pub id: i64,
    pub account_name: String,
    pub symbol: String,
    pub description: String,
    pub quantity_micros: Option<i64>,
    pub last_price_minor: Option<i64>,
    pub current_value_minor: i64,
    pub cost_basis_minor: Option<i64>,
    pub gain_loss_minor: Option<i64>,
    pub is_cash: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub as_of: i64,
    pub imported_at: i64,
}

impl Holding {
    /// This holding at a new price, or `None` for cash or a missing quantity.
    pub fn repriced(&self, price_minor: i64, at: i64) -> Option<Holding> {
        if self.is_cash {
            return None;
        }
        let quantity = self.quantity_micros?;
        let value = crate::money::div_half_up(quantity as i128 * price_minor as i128, 1_000_000) as i64;
        Some(Holding {
            last_price_minor: Some(price_minor),
            current_value_minor: value,
            gain_loss_minor: self.cost_basis_minor.map(|b| value - b),
            as_of: at,
            ..self.clone()
        })
    }

    pub fn value(&self) -> Money {
        Money::from_minor(self.current_value_minor)
    }

    /// Gain as a share of cost, from the money figures, not the file's percent.
    pub fn gain_fraction(&self) -> Option<f64> {
        let basis = self.cost_basis_minor.filter(|b| *b > 0)?;
        let gain = self.gain_loss_minor?;
        Some(gain as f64 / basis as f64)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Payoff {
    pub computed_at: i64,
    pub with_rollover: PayoffPlan,
    pub without_rollover: PayoffPlan,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PayoffPlan {
    pub months_to_debt_free: Option<i32>,
    pub debt_free_date: Option<String>,
    pub clears_completely: bool,
    pub is_debt_free: bool,
    pub total_paid_minor: i64,
    pub total_interest_minor: i64,
    pub starting_monthly_outlay_minor: i64,
    pub debts: Vec<PayoffDebt>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PayoffDebt {
    pub name: String,
    pub balance_minor: i64,
    pub payoff_order: Option<i32>,
    pub months_to_payoff: Option<i32>,
    pub payoff_date: Option<String>,
    pub total_paid_minor: i64,
    pub interest_paid_minor: i64,
    pub months_saved_by_rollover: Option<i32>,
    pub unpayable_reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_the_phone_defaults() {
        let file: BackupFile = serde_json::from_str(
            r#"{"debts":[{"name":"Card"}],"recurring_expenses":[{"name":"Rent"}],"future_field":1}"#,
        )
        .unwrap();
        assert_eq!(file.debts.len(), 1);
        assert_eq!(file.debts[0].payment_frequency, "MONTHLY");
        assert_eq!(file.debts[0].category, "OTHER");
        assert!(file.recurring_expenses[0].is_active);
        assert!(file.payoff.is_none());
    }

    #[test]
    fn holding_type_keeps_its_json_name() {
        let h: Holding = serde_json::from_str(r#"{"symbol":"FXAIX","type":"Margin"}"#).unwrap();
        assert_eq!(h.kind, "Margin");
        assert!(serde_json::to_string(&h).unwrap().contains(r#""type":"Margin""#));
    }

    #[test]
    fn metal_weight_is_exact() {
        // 28 lots of a gram of gold, 0.032151 oz each, must not gain weight.
        let lot = MetalLot { quantity_milli: 28_000, unit_weight_micro_oz: 32_151, ..Default::default() };
        assert_eq!(lot.total_nano_oz(), 900_228_000);
        assert_eq!(value_of_nano_oz(lot.total_nano_oz(), Money::from_minor(400_000)), Money::from_minor(360_091));
    }

    #[test]
    fn repricing_a_holding() {
        let h = Holding { symbol: "FXAIX".into(), quantity_micros: Some(12_345_678), cost_basis_minor: Some(2_000_00), current_value_minor: 1, ..Holding::default() };
        let r = h.repriced(253_93, 99).unwrap();
        // 12.345678 x 253.93 = 3134.938...
        assert_eq!(r.current_value_minor, 3_134_94);
        assert_eq!(r.gain_loss_minor, Some(1_134_94));
        assert_eq!(r.last_price_minor, Some(253_93));
        assert_eq!(r.as_of, 99);
        assert!(Holding { is_cash: true, quantity_micros: Some(1), ..Holding::default() }.repriced(100, 0).is_none());
        assert!(Holding { quantity_micros: None, ..Holding::default() }.repriced(100, 0).is_none());
    }
}
