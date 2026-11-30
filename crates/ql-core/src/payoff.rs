//! Debt payoff projection, simulated month by month.
//!
//! A port of the phone's calculator. Interest is charged before payment,
//! dates move by calendar months, and a debt with no payment is reported as
//! never clearing instead of poisoning the totals. Rollover of cleared
//! payments is off unless asked for.

use chrono::{Months, NaiveDate};

use crate::money::{div_half_up, Money};
use crate::payload::{self, Debt};

/// Fifty years. Past this the projection says nothing useful.
pub const MAX_MONTHS: i32 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unpayable {
    NoPayment,
    InterestExceedsPayment,
}

impl Unpayable {
    pub fn stored(self) -> &'static str {
        match self {
            Unpayable::NoPayment => "NO_PAYMENT",
            Unpayable::InterestExceedsPayment => "INTEREST_EXCEEDS_PAYMENT",
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Unpayable::NoPayment => "No payment is set, so the balance never moves.",
            Unpayable::InterestExceedsPayment => {
                "The interest each month is more than the payment, so the balance grows."
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Projection {
    pub debt: Debt,
    pub payoff_order: Option<i32>,
    pub months_to_payoff: Option<i32>,
    pub payoff_date: Option<NaiveDate>,
    pub total_paid: Money,
    pub interest_paid: Money,
    pub unpayable: Option<Unpayable>,
    pub months_on_own_payment: Option<i32>,
}

impl Projection {
    pub fn will_clear(&self) -> bool {
        self.payoff_date.is_some()
    }

    pub fn principal_paid(&self) -> Money {
        self.total_paid - self.interest_paid
    }

    pub fn months_saved_by_rollover(&self) -> Option<i32> {
        let own = self.months_on_own_payment?;
        let actual = self.months_to_payoff?;
        (own > actual).then_some(own - actual)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub projections: Vec<Projection>,
    pub months_to_debt_free: Option<i32>,
    pub debt_free_date: Option<NaiveDate>,
    pub total_paid: Money,
    pub total_interest: Money,
    pub starting_monthly_outlay: Money,
}

impl Plan {
    fn empty() -> Plan {
        Plan {
            projections: Vec::new(),
            months_to_debt_free: Some(0),
            debt_free_date: None,
            total_paid: Money::ZERO,
            total_interest: Money::ZERO,
            starting_monthly_outlay: Money::ZERO,
        }
    }

    /// Nothing left that cannot be paid off. True with no debt at all.
    pub fn clears_completely(&self) -> bool {
        self.projections.iter().all(|p| p.will_clear())
    }

    pub fn is_debt_free(&self) -> bool {
        self.projections.is_empty()
    }

    pub fn total_principal(&self) -> Money {
        self.total_paid - self.total_interest
    }

    pub fn to_payload(&self) -> payload::PayoffPlan {
        payload::PayoffPlan {
            months_to_debt_free: self.months_to_debt_free,
            debt_free_date: self.debt_free_date.map(|d| d.to_string()),
            clears_completely: self.clears_completely(),
            is_debt_free: self.is_debt_free(),
            total_paid_minor: self.total_paid.minor(),
            total_interest_minor: self.total_interest.minor(),
            starting_monthly_outlay_minor: self.starting_monthly_outlay.minor(),
            debts: self
                .projections
                .iter()
                .map(|p| payload::PayoffDebt {
                    name: p.debt.name.clone(),
                    balance_minor: p.debt.current_balance_minor,
                    payoff_order: p.payoff_order,
                    months_to_payoff: p.months_to_payoff,
                    payoff_date: p.payoff_date.map(|d| d.to_string()),
                    total_paid_minor: p.total_paid.minor(),
                    interest_paid_minor: p.interest_paid.minor(),
                    months_saved_by_rollover: p.months_saved_by_rollover(),
                    unpayable_reason: p.unpayable.map(|u| u.explanation().to_string()),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Comparison {
    pub snowball: Plan,
    pub without_rollover: Plan,
}

impl Comparison {
    pub fn months_saved(&self) -> Option<i32> {
        let a = self.snowball.months_to_debt_free?;
        let b = self.without_rollover.months_to_debt_free?;
        Some((b - a).max(0))
    }

    pub fn interest_saved(&self) -> Money {
        let saved = self.without_rollover.total_interest - self.snowball.total_interest;
        if saved.is_negative() {
            Money::ZERO
        } else {
            saved
        }
    }

    pub fn to_payload(&self, computed_at: i64) -> payload::Payoff {
        payload::Payoff {
            computed_at,
            with_rollover: self.snowball.to_payload(),
            without_rollover: self.without_rollover.to_payload(),
        }
    }
}

struct State {
    debt: Debt,
    monthly: Money,
    balance: Money,
    paid: Money,
    interest: Money,
    cleared: bool,
    order: Option<i32>,
    months: Option<i32>,
    moved: bool,
}

impl State {
    fn new(debt: &Debt) -> State {
        State {
            monthly: debt.monthly_payment(),
            balance: debt.balance(),
            debt: debt.clone(),
            paid: Money::ZERO,
            interest: Money::ZERO,
            cleared: false,
            order: None,
            months: None,
            moved: false,
        }
    }

    fn apply_interest(&mut self) {
        let Some(bp) = self.debt.apr_basis_points else { return };
        if bp <= 0 || !self.balance.is_positive() {
            return;
        }
        let charge = crate::money::saturate(div_half_up(self.balance.minor() as i128 * bp as i128, 120_000));
        if charge > 0 {
            self.balance += Money::from_minor(charge);
            self.interest += Money::from_minor(charge);
        }
    }

    fn pay(&mut self, amount: Money) {
        if !amount.is_positive() {
            return;
        }
        self.balance -= amount;
        self.paid += amount;
        self.moved = true;
    }
}

fn add_months(start: NaiveDate, months: i32) -> Option<NaiveDate> {
    start.checked_add_months(Months::new(months as u32))
}

fn months_on_own_payment(debt: &Debt) -> Option<i32> {
    let mut solo = State::new(debt);
    if solo.monthly.is_zero() {
        return None;
    }
    let mut month = 0;
    while !solo.cleared && month < MAX_MONTHS {
        month += 1;
        solo.apply_interest();
        let payment = solo.monthly.min(solo.balance);
        solo.pay(payment);
        if solo.balance.is_zero() {
            solo.cleared = true;
            solo.months = Some(month);
        }
    }
    solo.months
}

/// Projects open debts with a balance. Smallest balance is targeted first.
pub fn project(debts: &[Debt], start: NaiveDate, extra: Money, rollover: bool) -> Plan {
    let mut eligible: Vec<&Debt> = debts
        .iter()
        .filter(|d| d.is_open() && d.balance().is_positive())
        .collect();
    if eligible.is_empty() {
        return Plan::empty();
    }
    eligible.sort_by(|a, b| {
        a.current_balance_minor
            .cmp(&b.current_balance_minor)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut state: Vec<State> = eligible.iter().map(|d| State::new(d)).collect();

    let mut month = 0;
    let mut cleared_count = 0;
    while state.iter().any(|s| !s.cleared) && month < MAX_MONTHS {
        month += 1;
        let freed: Money = if rollover {
            state.iter().filter(|s| s.cleared).map(|s| s.monthly).sum()
        } else {
            Money::ZERO
        };
        for s in state.iter_mut().filter(|s| !s.cleared) {
            s.apply_interest();
        }
        let target = state.iter().position(|s| !s.cleared);
        let mut surplus = freed + extra;
        for (index, s) in state.iter_mut().enumerate() {
            if s.cleared {
                continue;
            }
            let mut available = s.monthly;
            if Some(index) == target {
                available += surplus;
                surplus = Money::ZERO;
            }
            if available.is_zero() {
                continue;
            }
            let applied = available.min(s.balance);
            s.pay(applied);
            let left = available - applied;
            if left.is_positive() {
                surplus += left;
            }
            if s.balance.is_zero() && !s.cleared {
                cleared_count += 1;
                s.cleared = true;
                s.order = Some(cleared_count);
                s.months = Some(month);
            }
        }
        if !state.iter().any(|s| !s.cleared && s.moved) && state.iter().any(|s| !s.cleared) {
            break;
        }
        for s in state.iter_mut() {
            s.moved = false;
        }
    }

    let mut projections: Vec<Projection> = state
        .into_iter()
        .map(|s| {
            let unpayable = if s.cleared {
                None
            } else if s.monthly.is_zero() {
                Some(Unpayable::NoPayment)
            } else {
                Some(Unpayable::InterestExceedsPayment)
            };
            Projection {
                months_on_own_payment: if rollover { months_on_own_payment(&s.debt) } else { s.months },
                payoff_date: s.months.and_then(|m| add_months(start, m)),
                payoff_order: s.order,
                months_to_payoff: s.months,
                total_paid: s.paid,
                interest_paid: s.interest,
                unpayable,
                debt: s.debt,
            }
        })
        .collect();
    let all_clear = projections.iter().all(|p| p.will_clear());
    let last = projections.iter().filter_map(|p| p.months_to_payoff).max();
    let total_paid = projections.iter().map(|p| p.total_paid).sum();
    let total_interest = projections.iter().map(|p| p.interest_paid).sum();
    let outlay = eligible.iter().fold(extra, |a, d| a + d.monthly_payment());
    // Stable, with never clearing debts last.
    projections.sort_by_key(|p| (p.payoff_order.is_none(), p.payoff_order));
    Plan {
        projections,
        months_to_debt_free: if all_clear { last } else { None },
        debt_free_date: if all_clear { last.and_then(|m| add_months(start, m)) } else { None },
        total_paid,
        total_interest,
        starting_monthly_outlay: outlay,
    }
}

pub fn compare(debts: &[Debt], start: NaiveDate, extra: Money) -> Comparison {
    Comparison {
        snowball: project(debts, start, extra, true),
        without_rollover: project(debts, start, extra, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn debt(name: &str, balance: i64, payment: i64, apr: Option<i32>) -> Debt {
        Debt {
            name: name.into(),
            current_balance_minor: balance,
            scheduled_payment_minor: payment,
            apr_basis_points: apr,
            ..Default::default()
        }
    }

    fn jan1() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 1, 31).unwrap()
    }

    #[test]
    fn counts_a_final_part_payment_as_a_month() {
        let plan = project(&[debt("A", 1_000_00, 300_00, None)], jan1(), Money::ZERO, false);
        assert_eq!(plan.months_to_debt_free, Some(4));
        assert_eq!(plan.total_paid, Money::from_minor(1_000_00));
        // Calendar months, clamped at the end of a short month.
        assert_eq!(plan.debt_free_date, NaiveDate::from_ymd_opt(2026, 5, 31));
        assert_eq!(plan.projections[0].payoff_date, NaiveDate::from_ymd_opt(2026, 5, 31));
        let one = project(&[debt("A", 100_00, 100_00, None)], jan1(), Money::ZERO, false);
        assert_eq!(one.debt_free_date, NaiveDate::from_ymd_opt(2026, 2, 28));
    }

    #[test]
    fn no_payment_never_clears_and_blocks_a_date() {
        let plan = project(
            &[debt("A", 1_000_00, 500_00, None), debt("B", 100_00, 0, None)],
            jan1(),
            Money::ZERO,
            false,
        );
        assert_eq!(plan.months_to_debt_free, None);
        assert!(!plan.clears_completely());
        let b = plan.projections.iter().find(|p| p.debt.name == "B").unwrap();
        assert_eq!(b.unpayable, Some(Unpayable::NoPayment));
        assert_eq!(plan.projections.last().unwrap().debt.name, "B");
    }

    #[test]
    fn interest_above_payment_is_reported() {
        let plan = project(&[debt("A", 10_000_00, 50_00, Some(2400))], jan1(), Money::ZERO, false);
        assert_eq!(plan.projections[0].unpayable, Some(Unpayable::InterestExceedsPayment));
        assert!(plan.projections[0].interest_paid.is_positive());
    }

    #[test]
    fn interest_is_charged_before_payment() {
        // 1200 at 12 percent: 12.00 interest, then 612.00 paid, then 6.00, then 606.00.
        let plan = project(&[debt("A", 1_200_00, 1_000_00, Some(1200))], jan1(), Money::ZERO, false);
        assert_eq!(plan.months_to_debt_free, Some(2));
        assert_eq!(plan.total_interest, Money::from_minor(12_00 + 2_12));
        assert_eq!(plan.total_paid, Money::from_minor(1_200_00 + 14_12));
    }

    #[test]
    fn rollover_is_off_by_default_and_saves_time_when_on() {
        let debts = [debt("Small", 500_00, 250_00, None), debt("Large", 9_985_00, 541_00, None)];
        let cmp = compare(&debts, jan1(), Money::ZERO);
        assert_eq!(cmp.without_rollover.months_to_debt_free, Some(19));
        let snow = cmp.snowball.months_to_debt_free.unwrap();
        assert!(snow < 19);
        assert_eq!(cmp.months_saved(), Some(19 - snow));
        let large = cmp.snowball.projections.iter().find(|p| p.debt.name == "Large").unwrap();
        assert_eq!(large.months_on_own_payment, Some(19));
        assert_eq!(large.months_saved_by_rollover(), Some(19 - snow));
    }

    #[test]
    fn leftover_from_a_cleared_debt_rolls_the_same_month() {
        let debts = [debt("A", 50_00, 100_00, None), debt("B", 1_000_00, 100_00, None)];
        let plan = project(&debts, jan1(), Money::ZERO, false);
        let b = plan.projections.iter().find(|p| p.debt.name == "B").unwrap();
        assert_eq!(b.months_to_payoff, Some(10));
        assert_eq!(plan.total_paid, Money::from_minor(1_050_00));
    }

    #[test]
    fn closed_and_zero_balance_debts_are_ignored() {
        let mut closed = debt("Closed", 100_00, 10_00, None);
        closed.closed_at = Some(1);
        let plan = project(&[closed, debt("Zero", 0, 10_00, None)], jan1(), Money::ZERO, false);
        assert!(plan.is_debt_free());
        assert!(plan.clears_completely());
        assert_eq!(plan.months_to_debt_free, Some(0));
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    fn debt(balance: i64, payment: i64, apr_basis_points: i32) -> Debt {
        Debt {
            name: "Card".into(),
            current_balance_minor: balance,
            minimum_payment_minor: payment,
            apr_basis_points: Some(apr_basis_points),
            ..Debt::default()
        }
    }

    fn start() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 1, 1).unwrap()
    }

    #[test]
    fn a_debt_whose_interest_beats_the_payment_is_unpayable_without_a_panic() {
        let plan = project(&[debt(100_00, 1_00, 10_000)], start(), Money::ZERO, true);
        assert_eq!(plan.projections[0].unpayable, Some(Unpayable::InterestExceedsPayment));
        assert_eq!(plan.months_to_debt_free, None);
    }

    #[test]
    fn a_balance_near_the_limit_does_not_panic() {
        let debts = [debt(i64::MAX, 1_00, 99_999), debt(i64::MAX - 1, 1_00, 99_999)];
        let plan = project(&debts, start(), Money::ZERO, true);
        assert_eq!(plan.months_to_debt_free, None);
    }
}
