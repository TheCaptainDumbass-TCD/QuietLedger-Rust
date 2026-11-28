//! Category names as the phone stores them, with their labels.
//!
//! Records keep the stored name as a string, so a category added by a newer
//! phone build survives a round trip instead of collapsing to Other.

/// (stored name, label, counts toward the snowball)
pub const DEBT_CATEGORIES: &[(&str, &str, bool)] = &[
    ("CREDIT_CARD", "Credit card", true),
    ("VEHICLE_LOAN", "Vehicle loan", true),
    ("TAX", "Taxes owed", true),
    ("MEDICAL", "Medical", true),
    ("STUDENT_LOAN", "Student loan", true),
    ("PERSONAL_LOAN", "Personal loan", true),
    ("MORTGAGE", "Mortgage", false),
    ("OTHER", "Other", true),
];

/// (stored name, label, price symbol)
pub const METALS: &[(&str, &str, &str)] = &[
    ("GOLD", "Gold", "XAU"),
    ("SILVER", "Silver", "XAG"),
    ("PLATINUM", "Platinum", "XPT"),
    ("PALLADIUM", "Palladium", "XPD"),
];

pub fn metal_label(stored: &str) -> &str {
    METALS.iter().find(|(s, _, _)| *s == stored).map(|(_, l, _)| *l).unwrap_or(stored)
}

/// Sections follow the needs and wants split used in budgeting.
pub const EXPENSE_SECTIONS: &[(&str, &str, &str)] = &[
    ("NEEDED", "Always needed", "Bills that do not go away."),
    ("OPTIONAL", "Can go away", "Bills you could cancel or do yourself, and debts that end once they are paid off."),
    ("OTHER", "Other", ""),
];

/// (stored name, label, section)
pub const EXPENSE_GROUPS: &[(&str, &str, &str)] = &[
    ("HOUSING", "Housing", "NEEDED"),
    ("UTILITIES", "Utilities", "NEEDED"),
    ("AUTO", "Auto", "NEEDED"),
    ("HEALTH", "Insurance and health", "NEEDED"),
    ("SERVICES", "Services", "OPTIONAL"),
    ("SUBSCRIPTIONS", "Subscriptions", "OPTIONAL"),
    ("SAVINGS", "Savings", "OTHER"),
    ("OTHER", "Other", "OTHER"),
];

/// Debt blocks follow the credit bureaus' revolving and installment split.
/// A mortgage is shown with housing because it rarely goes away.
pub const DEBT_GROUPS: &[(&str, &str, &str)] = &[
    ("REVOLVING", "Credit cards", "OPTIONAL"),
    ("INSTALLMENT", "Loans", "OPTIONAL"),
];

pub fn debt_group(stored: &str) -> &'static str {
    match stored {
        "MORTGAGE" => "HOUSING",
        "CREDIT_CARD" => "REVOLVING",
        _ => "INSTALLMENT",
    }
}

pub fn expense_group_label(group: &str) -> &'static str {
    EXPENSE_GROUPS.iter().find(|(g, _, _)| *g == group).map(|(_, l, _)| *l).unwrap_or("Other")
}

/// (stored name, label, group)
pub const EXPENSE_CATEGORIES: &[(&str, &str, &str)] = &[
    ("RENT", "Rent", "HOUSING"),
    ("LEASE", "Lease", "HOUSING"),
    ("HOA_FEES", "HOA or condo fees", "HOUSING"),
    ("PROPERTY_TAX", "Property tax", "HOUSING"),
    ("HOME_MAINTENANCE", "Home maintenance", "HOUSING"),
    ("ELECTRIC", "Electric", "UTILITIES"),
    ("NATURAL_GAS", "Natural gas", "UTILITIES"),
    ("PROPANE", "Propane", "UTILITIES"),
    ("HEATING_OIL", "Heating oil", "UTILITIES"),
    ("WATER", "Water", "UTILITIES"),
    ("SEWER", "Sewer", "UTILITIES"),
    ("TRASH", "Trash and recycling", "UTILITIES"),
    ("INTERNET", "Internet", "UTILITIES"),
    ("MOBILE_PHONE", "Mobile phone", "UTILITIES"),
    ("LANDLINE", "Landline", "UTILITIES"),
    ("HOMEOWNERS_INSURANCE", "Homeowners insurance", "HOUSING"),
    ("RENTERS_INSURANCE", "Renters insurance", "HOUSING"),
    ("AUTO_INSURANCE", "Car or truck insurance", "AUTO"),
    ("MOTORCYCLE_INSURANCE", "Motorcycle insurance", "AUTO"),
    ("RECREATIONAL_INSURANCE", "Boat or RV insurance", "AUTO"),
    ("LIFE_INSURANCE", "Life insurance", "HEALTH"),
    ("UMBRELLA_INSURANCE", "Umbrella insurance", "HEALTH"),
    ("OTHER_INSURANCE", "Other insurance", "HEALTH"),
    ("HEALTH_INSURANCE", "Health insurance", "HEALTH"),
    ("DENTAL_INSURANCE", "Dental insurance", "HEALTH"),
    ("VISION_INSURANCE", "Vision insurance", "HEALTH"),
    ("MEDICAL", "Medical or telehealth", "HEALTH"),
    ("PHARMACY", "Pharmacy or prescriptions", "HEALTH"),
    ("GYM", "Gym or fitness", "HEALTH"),
    ("VEHICLE_LEASE", "Vehicle lease", "AUTO"),
    ("FUEL", "Fuel", "AUTO"),
    ("VEHICLE_REGISTRATION", "Vehicle registration", "AUTO"),
    ("PUBLIC_TRANSPORT", "Public transport", "AUTO"),
    ("SUBSCRIPTION", "Subscriptions", "SUBSCRIPTIONS"),
    ("STREAMING", "Streaming", "SUBSCRIPTIONS"),
    ("LAWN_CARE", "Lawn or snow service", "SERVICES"),
    ("CLEANING", "Cleaning", "SERVICES"),
    ("CHILDCARE", "Childcare", "SERVICES"),
    ("PET_CARE", "Pet care", "SERVICES"),
    ("SAVINGS_TRANSFER", "Savings transfer", "SAVINGS"),
    ("CHARITY", "Charity or giving", "OTHER"),
    ("OTHER", "Other", "OTHER"),
];

/// Coarse names from the old desktop app, mapped the way the phone maps them.
const LEGACY_EXPENSE: &[(&str, &str)] = &[
    ("HOUSING", "RENT"),
    ("INSURANCE", "OTHER_INSURANCE"),
    ("UTILITIES", "ELECTRIC"),
    ("SERVICES", "SUBSCRIPTION"),
    ("TRANSPORT", "FUEL"),
];

pub const SAVINGS_PURPOSES: &[(&str, &str)] = &[
    ("EMERGENCY", "Emergency fund"),
    ("GENERAL", "General savings"),
    ("SINKING", "Sinking fund"),
    ("RETIREMENT", "Retirement"),
    ("EDUCATION", "Education"),
    ("VEHICLE", "Vehicle"),
    ("HOME", "Home or renovation"),
    ("TRAVEL", "Travel"),
    ("TAX", "Set aside for tax"),
    ("OTHER", "Other"),
];

pub fn debt_label(stored: &str) -> &'static str {
    DEBT_CATEGORIES
        .iter()
        .find(|(s, _, _)| *s == stored)
        .map(|(_, l, _)| *l)
        .unwrap_or("Other")
}

pub fn debt_snowball_eligible(stored: &str) -> bool {
    DEBT_CATEGORIES
        .iter()
        .find(|(s, _, _)| *s == stored)
        .map(|(_, _, e)| *e)
        .unwrap_or(true)
}

/// The category an expense reads as, after legacy names are mapped.
pub fn expense_category(stored: &str) -> &'static str {
    if let Some((s, _, _)) = EXPENSE_CATEGORIES.iter().find(|(s, _, _)| *s == stored) {
        return s;
    }
    LEGACY_EXPENSE
        .iter()
        .find(|(old, _)| *old == stored)
        .map(|(_, new)| *new)
        .unwrap_or("OTHER")
}

pub fn expense_label(stored: &str) -> &'static str {
    let name = expense_category(stored);
    EXPENSE_CATEGORIES
        .iter()
        .find(|(s, _, _)| *s == name)
        .map(|(_, l, _)| *l)
        .unwrap_or("Other")
}

pub fn expense_group(stored: &str) -> &'static str {
    let name = expense_category(stored);
    EXPENSE_CATEGORIES
        .iter()
        .find(|(s, _, _)| *s == name)
        .map(|(_, _, g)| *g)
        .unwrap_or("OTHER")
}

pub fn savings_label(stored: &str) -> &'static str {
    SAVINGS_PURPOSES
        .iter()
        .find(|(s, _)| *s == stored)
        .map(|(_, l)| *l)
        .unwrap_or("General savings")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_expense_names_map_like_the_phone() {
        assert_eq!(expense_category("HOUSING"), "RENT");
        assert_eq!(expense_label("UTILITIES"), "Electric");
        assert_eq!(expense_category("SOMETHING_NEW"), "OTHER");
        assert_eq!(expense_group("STREAMING"), "SUBSCRIPTIONS");
    }

    #[test]
    fn mortgage_is_not_snowballed() {
        assert!(!debt_snowball_eligible("MORTGAGE"));
        assert!(debt_snowball_eligible("CREDIT_CARD"));
        assert_eq!(debt_label("TAX"), "Taxes owed");
    }

    #[test]
    fn every_expense_group_exists() {
        for (_, _, group) in EXPENSE_CATEGORIES {
            assert!(EXPENSE_GROUPS.iter().any(|(g, _, _)| g == group), "{group}");
        }
        assert!(EXPENSE_CATEGORIES.len() > 30);
    }

    #[test]
    fn every_group_has_a_section() {
        for (group, _, section) in EXPENSE_GROUPS.iter().chain(DEBT_GROUPS) {
            assert!(EXPENSE_SECTIONS.iter().any(|(s, _, _)| s == section), "{group}");
        }
    }

    #[test]
    fn bills_and_debts_land_in_the_right_blocks() {
        assert_eq!(expense_group("AUTO_INSURANCE"), "AUTO");
        assert_eq!(expense_group("FUEL"), "AUTO");
        assert_eq!(expense_group("GYM"), "HEALTH");
        assert_eq!(expense_group("LIFE_INSURANCE"), "HEALTH");
        assert_eq!(expense_group("HOMEOWNERS_INSURANCE"), "HOUSING");
        assert_eq!(expense_group("LAWN_CARE"), "SERVICES");
        assert_eq!(expense_group("SUBSCRIPTION"), "SUBSCRIPTIONS");
        assert_eq!(expense_group("INSURANCE"), "HEALTH");
        assert_eq!(debt_group("MORTGAGE"), "HOUSING");
        assert_eq!(debt_group("CREDIT_CARD"), "REVOLVING");
        assert_eq!(debt_group("VEHICLE_LOAN"), "INSTALLMENT");
        assert_eq!(debt_group("TAX"), "INSTALLMENT");
        assert_eq!(expense_group_label("HEALTH"), "Insurance and health");
    }
}
