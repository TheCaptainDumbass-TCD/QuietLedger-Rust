use std::fmt;
use std::ops::{Add, AddAssign, Mul, Neg, Sub, SubAssign};

use serde::{Deserialize, Serialize};

/// The largest amount QuietLedger accepts, one trillion dollars in cents.
pub const MAX_AMOUNT_MINOR: i64 = 100_000_000_000_000;

/// Narrows a wide intermediate result, holding at the i64 limits instead of wrapping.
pub fn saturate(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value < 0 { i64::MIN } else { i64::MAX })
}

/// An exact amount in cents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Money(i64);

impl Money {
    pub const ZERO: Money = Money(0);

    pub const fn from_minor(minor: i64) -> Money {
        Money(minor)
    }

    pub const fn minor(self) -> i64 {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub fn is_positive(self) -> bool {
        self.0 > 0
    }

    pub fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub fn abs(self) -> Money {
        Money(self.0.abs())
    }

    /// Divides with half up rounding, the way people split a bill.
    pub fn divide(self, divisor: i64) -> Money {
        assert!(divisor != 0, "cannot divide money by zero");
        Money(div_half_up(self.0 as i128, divisor as i128) as i64)
    }

    /// Parses typed input and broker exports: "$1,234.56", "-$0.08",
    /// "+3.40" and "(12.34)". Returns `None` rather than guessing.
    pub fn parse(raw: &str) -> Option<Money> {
        let mut text = raw.trim().to_string();
        if text.is_empty() {
            return None;
        }
        let mut negative = false;
        if text.starts_with('(') && text.ends_with(')') && text.len() >= 2 {
            negative = true;
            text = text[1..text.len() - 1].to_string();
        }
        let mut text: String = text
            .chars()
            .filter(|c| !matches!(c, '$' | ',' | ' ' | '\u{a0}'))
            .collect();
        if let Some(rest) = text.strip_prefix('+') {
            text = rest.to_string();
        }
        if let Some(rest) = text.strip_prefix('-') {
            negative = !negative;
            text = rest.to_string();
        }
        if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return None;
        }
        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => {
                if f.contains('.') {
                    return None;
                }
                (w, f)
            }
            None => (text.as_str(), ""),
        };
        if whole.is_empty() && frac.is_empty() {
            return None;
        }
        let whole: i64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let mut cents: i64 = 0;
        let digits: Vec<u32> = frac.chars().filter_map(|c| c.to_digit(10)).collect();
        for i in 0..2 {
            cents = cents * 10 + i64::from(*digits.get(i).unwrap_or(&0));
        }
        if digits.get(2).copied().unwrap_or(0) >= 5 {
            cents += 1;
        }
        let minor = whole.checked_mul(100)?.checked_add(cents)?;
        if minor > MAX_AMOUNT_MINOR {
            return None;
        }
        Some(Money(if negative { -minor } else { minor }))
    }

    /// "1234.56", for putting back into a text field.
    pub fn plain(self) -> String {
        let sign = if self.0 < 0 { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        format!("{sign}{}.{:02}", abs / 100, abs % 100)
    }
}

/// Half away from zero, matching `RoundingMode.HALF_UP` on the phone.
pub fn div_half_up(numerator: i128, denominator: i128) -> i128 {
    assert!(denominator != 0);
    let negative = (numerator < 0) != (denominator < 0);
    let n = numerator.unsigned_abs();
    let d = denominator.unsigned_abs();
    let q = n.saturating_add(d / 2) / d;
    let q = q as i128;
    if negative {
        -q
    } else {
        q
    }
}

/// "$1,234.56" or "-$0.08".
impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let abs = self.0.unsigned_abs();
        let whole = (abs / 100).to_string();
        let mut grouped = String::new();
        for (i, c) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i) % 3 == 0 {
                grouped.push(',');
            }
            grouped.push(c);
        }
        let sign = if self.0 < 0 { "-" } else { "" };
        write!(f, "{sign}${grouped}.{:02}", abs % 100)
    }
}

impl Add for Money {
    type Output = Money;
    fn add(self, rhs: Money) -> Money {
        Money(self.0.saturating_add(rhs.0))
    }
}

impl AddAssign for Money {
    fn add_assign(&mut self, rhs: Money) {
        *self = *self + rhs;
    }
}

impl Sub for Money {
    type Output = Money;
    fn sub(self, rhs: Money) -> Money {
        Money(self.0.saturating_sub(rhs.0))
    }
}

impl SubAssign for Money {
    fn sub_assign(&mut self, rhs: Money) {
        *self = *self - rhs;
    }
}

impl Mul<i64> for Money {
    type Output = Money;
    fn mul(self, rhs: i64) -> Money {
        Money(self.0.saturating_mul(rhs))
    }
}

impl Neg for Money {
    type Output = Money;
    fn neg(self) -> Money {
        Money(self.0.saturating_neg())
    }
}

impl std::iter::Sum for Money {
    fn sum<I: Iterator<Item = Money>>(iter: I) -> Money {
        iter.fold(Money::ZERO, |a, b| a + b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_broker_and_typed_formats() {
        assert_eq!(Money::parse("$1,234.56"), Some(Money(123_456)));
        assert_eq!(Money::parse("1234.56"), Some(Money(123_456)));
        assert_eq!(Money::parse("-$0.08"), Some(Money(-8)));
        assert_eq!(Money::parse("+3.40"), Some(Money(340)));
        assert_eq!(Money::parse("(12.34)"), Some(Money(-1234)));
        assert_eq!(Money::parse(".5"), Some(Money(50)));
        assert_eq!(Money::parse("1.005"), Some(Money(101)));
        assert_eq!(Money::parse("12"), Some(Money(1200)));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for bad in ["", "abc", "1.2.3", "--", "$", "1e5", "."] {
            assert_eq!(Money::parse(bad), None, "{bad:?} should not parse");
        }
    }

    #[test]
    fn formats_with_grouping_and_sign() {
        assert_eq!(Money(123_456_789).to_string(), "$1,234,567.89");
        assert_eq!(Money(-8).to_string(), "-$0.08");
        assert_eq!(Money(0).to_string(), "$0.00");
        assert_eq!(Money(100_000).to_string(), "$1,000.00");
        assert_eq!(Money(-150).plain(), "-1.50");
    }

    #[test]
    fn divides_half_away_from_zero() {
        assert_eq!(Money(5).divide(2), Money(3));
        assert_eq!(Money(-5).divide(2), Money(-3));
        assert_eq!(Money(4).divide(3), Money(1));
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn arithmetic_holds_at_the_limits_instead_of_panicking() {
        assert_eq!(Money(i64::MAX) + Money(1), Money(i64::MAX));
        assert_eq!(Money(i64::MIN) - Money(1), Money(i64::MIN));
        assert_eq!(Money(i64::MAX) * 3, Money(i64::MAX));
        assert_eq!(-Money(i64::MIN), Money(i64::MAX));
        assert_eq!([Money(i64::MAX), Money(i64::MAX)].into_iter().sum::<Money>(), Money(i64::MAX));
        assert_eq!(saturate(i128::from(i64::MAX) + 1), i64::MAX);
    }

    #[test]
    fn refuses_an_amount_above_one_trillion_dollars() {
        assert_eq!(Money::parse("1000000000000.00"), Some(Money(MAX_AMOUNT_MINOR)));
        assert_eq!(Money::parse("1000000000000.01"), None);
        assert_eq!(Money::parse("92233720368547758.07"), None);
    }
}
