//! Totals across the whole ledger, matching the phone and the web viewer.

use std::collections::BTreeMap;

use crate::money::Money;
use crate::payload::{value_of_nano_oz, BackupFile};

/// One metal rolled up.
#[derive(Clone, Debug, PartialEq)]
pub struct MetalSummary {
    pub metal: String,
    pub nano_oz: i128,
    pub cost: Money,
    pub lots: usize,
    pub spot: Option<Money>,
}

impl MetalSummary {
    /// Value at the entered spot price. `None` without one, never cost.
    pub fn market_value(&self) -> Option<Money> {
        self.spot.map(|p| value_of_nano_oz(self.nano_oz, p))
    }

    pub fn ounces(&self) -> f64 {
        self.nano_oz as f64 / 1e9
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Totals {
    pub total_owed: Money,
    pub monthly_debt_payments: Money,
    pub monthly_expenses: Money,
    pub total_savings: Money,
    pub total_investments: Money,
    pub metals_cost: Money,
    pub metals_market_value: Option<Money>,
    pub metals: Vec<MetalSummary>,
}

impl Totals {
    pub fn of(file: &BackupFile) -> Totals {
        let open = file.debts.iter().filter(|d| d.is_open());
        let mut metals: BTreeMap<String, MetalSummary> = BTreeMap::new();
        for lot in &file.metal_lots {
            let entry = metals.entry(lot.metal.clone()).or_insert_with(|| MetalSummary {
                metal: lot.metal.clone(),
                nano_oz: 0,
                cost: Money::ZERO,
                lots: 0,
                spot: None,
            });
            entry.nano_oz += lot.total_nano_oz();
            entry.cost += lot.total_cost();
            entry.lots += 1;
        }
        for price in &file.metal_spot_prices {
            if let Some(m) = metals.get_mut(&price.metal) {
                m.spot = Some(Money::from_minor(price.price_per_oz_minor));
            }
        }
        let metals: Vec<MetalSummary> = metals.into_values().collect();
        // All or nothing: part at market and part at cost matches nothing.
        let metals_market_value = if metals.is_empty() {
            None
        } else {
            metals.iter().map(|m| m.market_value()).sum::<Option<Money>>()
        };
        Totals {
            total_owed: open.clone().map(|d| d.balance()).sum(),
            monthly_debt_payments: open.map(|d| d.monthly_payment()).sum(),
            monthly_expenses: file
                .recurring_expenses
                .iter()
                .filter(|e| e.is_active)
                .map(|e| e.monthly_amount())
                .sum(),
            total_savings: file
                .savings_accounts
                .iter()
                .filter(|s| s.is_open())
                .map(|s| s.balance())
                .sum(),
            total_investments: file.holdings.iter().map(|h| h.value()).sum(),
            metals_cost: metals.iter().map(|m| m.cost).sum(),
            metals_market_value,
            metals,
        }
    }

    /// Market value where every metal has a price, otherwise cost.
    pub fn metals_value(&self) -> Money {
        self.metals_market_value.unwrap_or(self.metals_cost)
    }

    pub fn total_assets(&self) -> Money {
        self.total_savings + self.total_investments + self.metals_value()
    }

    pub fn net_worth(&self) -> Money {
        self.total_assets() - self.total_owed
    }

    /// Bills plus debt payments: what leaves each month.
    pub fn monthly_need(&self) -> Money {
        self.monthly_expenses + self.monthly_debt_payments
    }

    pub fn emergency_target(&self, months: i64) -> Money {
        self.monthly_need() * months
    }

    pub fn months_covered(&self) -> f64 {
        let need = self.monthly_need();
        if !need.is_positive() {
            return 0.0;
        }
        self.total_savings.minor() as f64 / need.minor() as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::*;

    fn sample() -> BackupFile {
        BackupFile {
            debts: vec![
                Debt { name: "Card".into(), current_balance_minor: 1_000_00, scheduled_payment_minor: 100_00, ..Default::default() },
                Debt { name: "Gone".into(), current_balance_minor: 50_00, closed_at: Some(1), ..Default::default() },
            ],
            recurring_expenses: vec![
                RecurringExpense { name: "Rent".into(), amount_minor: 900_00, ..Default::default() },
                RecurringExpense { name: "Paper".into(), amount_minor: 10_00, frequency: "WEEKLY".into(), ..Default::default() },
                RecurringExpense { name: "Old".into(), amount_minor: 99_00, is_active: false, ..Default::default() },
            ],
            savings_accounts: vec![SavingsAccount { name: "Rainy day".into(), current_balance_minor: 2_000_00, ..Default::default() }],
            holdings: vec![Holding { symbol: "FXAIX".into(), current_value_minor: 500_00, ..Default::default() }],
            metal_lots: vec![
                MetalLot { metal: "SILVER".into(), quantity_milli: 10_000, unit_weight_micro_oz: 1_000_000, extended_price_minor: 300_00, shipping_minor: 5_00, ..Default::default() },
                MetalLot { metal: "GOLD".into(), quantity_milli: 1_000, unit_weight_micro_oz: 100_000, extended_price_minor: 400_00, ..Default::default() },
            ],
            metal_spot_prices: vec![MetalSpotPrice { metal: "SILVER".into(), price_per_oz_minor: 32_00, entered_at: 0 }],
            ..Default::default()
        }
    }

    #[test]
    fn totals_match_the_viewer_rules() {
        let mut file = sample();
        let t = Totals::of(&file);
        assert_eq!(t.total_owed, Money::from_minor(1_000_00));
        assert_eq!(t.monthly_expenses, Money::from_minor(900_00 + 43_33));
        assert_eq!(t.monthly_need(), Money::from_minor(1_043_33));
        // Gold has no price, so metals count at cost.
        assert_eq!(t.metals_market_value, None);
        assert_eq!(t.metals_value(), Money::from_minor(705_00));
        assert_eq!(t.net_worth(), Money::from_minor(2_000_00 + 500_00 + 705_00 - 1_000_00));
        file.metal_spot_prices.push(MetalSpotPrice { metal: "GOLD".into(), price_per_oz_minor: 4_000_00, entered_at: 0 });
        let t = Totals::of(&file);
        assert_eq!(t.metals_market_value, Some(Money::from_minor(320_00 + 400_00)));
        assert!((t.months_covered() - 2_000_00.0 / 1_043_33.0).abs() < 1e-9);
        assert_eq!(t.emergency_target(3), Money::from_minor(3_129_99));
    }
}
