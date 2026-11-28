use serde::{Deserialize, Serialize};

use crate::money::{div_half_up, Money};

/// How often an amount is paid. Stored by name, as the phone stores it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Frequency {
    Weekly,
    Biweekly,
    Semimonthly,
    #[default]
    Monthly,
    Quarterly,
    Annual,
}

impl Frequency {
    pub const ALL: [Frequency; 6] = [
        Frequency::Weekly,
        Frequency::Biweekly,
        Frequency::Semimonthly,
        Frequency::Monthly,
        Frequency::Quarterly,
        Frequency::Annual,
    ];

    pub fn per_year(self) -> i64 {
        match self {
            Frequency::Weekly => 52,
            Frequency::Biweekly => 26,
            Frequency::Semimonthly => 24,
            Frequency::Monthly => 12,
            Frequency::Quarterly => 4,
            Frequency::Annual => 1,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Frequency::Weekly => "Weekly",
            Frequency::Biweekly => "Every 2 weeks",
            Frequency::Semimonthly => "Twice a month",
            Frequency::Monthly => "Monthly",
            Frequency::Quarterly => "Quarterly",
            Frequency::Annual => "Yearly",
        }
    }

    pub fn stored(self) -> &'static str {
        match self {
            Frequency::Weekly => "WEEKLY",
            Frequency::Biweekly => "BIWEEKLY",
            Frequency::Semimonthly => "SEMIMONTHLY",
            Frequency::Monthly => "MONTHLY",
            Frequency::Quarterly => "QUARTERLY",
            Frequency::Annual => "ANNUAL",
        }
    }

    /// Unknown names read as monthly, matching the phone.
    pub fn from_stored(value: &str) -> Frequency {
        Frequency::ALL
            .into_iter()
            .find(|f| f.stored() == value)
            .unwrap_or_default()
    }

    /// The amount spread over a month, using 52 weeks a year rather than
    /// four weeks a month.
    pub fn monthly(self, amount: Money) -> Money {
        if self == Frequency::Monthly {
            return amount;
        }
        Money::from_minor(div_half_up(amount.minor() as i128 * self.per_year() as i128, 12) as i64)
    }

    pub fn annual(self, amount: Money) -> Money {
        amount * self.per_year()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weekly_uses_fifty_two_weeks() {
        assert_eq!(Frequency::Weekly.monthly(Money::from_minor(10_000)), Money::from_minor(43_333));
        assert_eq!(Frequency::Biweekly.monthly(Money::from_minor(10_000)), Money::from_minor(21_667));
        assert_eq!(Frequency::Annual.monthly(Money::from_minor(1_200)), Money::from_minor(100));
        assert_eq!(Frequency::Monthly.annual(Money::from_minor(100)), Money::from_minor(1_200));
    }

    #[test]
    fn stored_names_round_trip() {
        for f in Frequency::ALL {
            assert_eq!(Frequency::from_stored(f.stored()), f);
        }
        assert_eq!(Frequency::from_stored("FORTNIGHTLY"), Frequency::Monthly);
    }
}
