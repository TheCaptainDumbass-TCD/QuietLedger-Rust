//! Domain types and arithmetic shared by every QuietLedger crate.
//!
//! Amounts are whole cents in an `i64`. Nothing here uses floating point for
//! money, so sums never drift.

// Amounts in tests are written as dollars_cents, for example 1_000_00.
#![allow(clippy::inconsistent_digit_grouping)]

pub mod categories;
pub mod frequency;
pub mod ledger;
pub mod money;
pub mod online;
pub mod payload;
pub mod payoff;

pub use frequency::Frequency;
pub use money::Money;
