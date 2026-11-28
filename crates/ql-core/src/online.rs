//! The only places QuietLedger connects to, and only after the user allows it.

/// Delayed spot prices for gold, silver, platinum and palladium.
pub const METAL_PRICE_HOST: &str = "api.gold-api.com";
/// Delayed quotes for stocks, ETFs and mutual funds (Yahoo Finance).
pub const SECURITY_PRICE_HOST: &str = "query1.finance.yahoo.com";
