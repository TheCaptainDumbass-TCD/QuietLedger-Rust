//! Importers for files people download from their broker or dealer.

// Amounts in tests are written as dollars_cents, for example 1_000_00.
#![allow(clippy::inconsistent_digit_grouping)]

pub mod csv;
pub mod decimal;
pub mod fidelity;
