//! Delayed price quotes. Requests go only to the two hosts in
//! `ql_core::online`, and the only ledger data sent is the symbol itself.

#![allow(clippy::inconsistent_digit_grouping)]

use std::fmt;
use std::time::Duration;

use ql_core::online::{METAL_PRICE_HOST, SECURITY_PRICE_HOST};
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REPLY: u64 = 1024 * 1024;
const USER_AGENT: &str = concat!("Mozilla/5.0 (compatible; QuietLedger/", env!("CARGO_PKG_VERSION"), ")");

#[derive(Debug, PartialEq, Eq)]
pub enum QuoteError {
    BadSymbol,
    NotFound,
    NotDollars,
    BadReply,
    Network(String),
}

impl fmt::Display for QuoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuoteError::BadSymbol => write!(f, "not a symbol that can be looked up"),
            QuoteError::NotFound => write!(f, "no price found"),
            QuoteError::NotDollars => write!(f, "not priced in US dollars"),
            QuoteError::BadReply => write!(f, "the price site sent a reply QuietLedger could not read"),
            QuoteError::Network(e) => write!(f, "could not reach the price site ({e})"),
        }
    }
}

impl std::error::Error for QuoteError {}

/// Letters, digits and `.-^=`, up to 15 characters. Anything else is refused
/// before a request is built.
pub fn valid_symbol(symbol: &str) -> bool {
    (1..=15).contains(&symbol.len()) && symbol.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-^=".contains(&b))
}

/// A positive decimal such as `253.93` or `3650.0` to cents, rounded half up.
pub fn decimal_to_minor(raw: &str) -> Option<i64> {
    let (whole, frac) = raw.split_once('.').unwrap_or((raw, ""));
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut cents: i64 = whole.parse::<i64>().ok()?.checked_mul(100)?;
    let digits: Vec<i64> = frac.bytes().map(|b| (b - b'0') as i64).collect();
    cents += digits.first().copied().unwrap_or(0) * 10 + digits.get(1).copied().unwrap_or(0);
    if digits.get(2).copied().unwrap_or(0) >= 5 {
        cents += 1;
    }
    (cents > 0).then_some(cents)
}

fn price(v: &Value) -> Result<i64, QuoteError> {
    let f = v.as_f64().filter(|f| f.is_finite() && *f > 0.0).ok_or(QuoteError::BadReply)?;
    decimal_to_minor(&f.to_string()).ok_or(QuoteError::BadReply)
}

/// Reads a gold-api.com reply.
pub fn parse_metal_reply(body: &str) -> Result<i64, QuoteError> {
    let v: Value = serde_json::from_str(body).map_err(|_| QuoteError::BadReply)?;
    if v.get("currency").and_then(Value::as_str).is_some_and(|c| c != "USD") {
        return Err(QuoteError::NotDollars);
    }
    price(v.get("price").ok_or(QuoteError::NotFound)?)
}

/// Reads a Yahoo Finance chart reply.
pub fn parse_chart_reply(body: &str) -> Result<i64, QuoteError> {
    let v: Value = serde_json::from_str(body).map_err(|_| QuoteError::BadReply)?;
    let meta = match v.pointer("/chart/result/0/meta") {
        Some(m) => m,
        None if v.pointer("/chart/error").is_some_and(|e| !e.is_null()) => return Err(QuoteError::NotFound),
        None => return Err(QuoteError::BadReply),
    };
    if meta.get("currency").and_then(Value::as_str) != Some("USD") {
        return Err(QuoteError::NotDollars);
    }
    price(meta.get("regularMarketPrice").ok_or(QuoteError::NotFound)?)
}

pub struct Client {
    agent: ureq::Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// A redirect is an error, so a reply can never send the app to another host.
fn reply_result(status: u16, body: String) -> Result<String, QuoteError> {
    match status {
        200..=299 | 404 => Ok(body),
        300..=399 => Err(QuoteError::Network(format!("HTTP {status}, redirects are not followed"))),
        429 => Err(QuoteError::Network("too many requests, try again later".into())),
        s => Err(QuoteError::Network(format!("HTTP {s}"))),
    }
}

impl Client {
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .user_agent(USER_AGENT)
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(true)
            .build()
            .into();
        Client { agent }
    }

    fn get(&self, url: &str) -> Result<String, QuoteError> {
        let mut reply = self.agent.get(url).call().map_err(|e| QuoteError::Network(e.to_string()))?;
        let status = reply.status().as_u16();
        let body = reply
            .body_mut()
            .with_config()
            .limit(MAX_REPLY)
            .read_to_string()
            .map_err(|e| QuoteError::Network(e.to_string()))?;
        reply_result(status, body)
    }

    /// Spot price per troy ounce in cents, for a stored metal name such as GOLD.
    pub fn metal(&self, metal: &str) -> Result<i64, QuoteError> {
        let symbol = ql_core::categories::METALS
            .iter()
            .find(|(m, _, _)| *m == metal)
            .map(|(_, _, s)| *s)
            .ok_or(QuoteError::BadSymbol)?;
        parse_metal_reply(&self.get(&format!("https://{METAL_PRICE_HOST}/price/{symbol}"))?)
    }

    /// Last price in cents for a stock, ETF or fund symbol.
    pub fn security(&self, symbol: &str) -> Result<i64, QuoteError> {
        if !valid_symbol(symbol) {
            return Err(QuoteError::BadSymbol);
        }
        parse_chart_reply(&self.get(&format!("https://{SECURITY_PRICE_HOST}/v8/finance/chart/{symbol}?interval=1d&range=1d"))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_is_an_error() {
        for status in [301, 302, 307, 308] {
            assert!(matches!(reply_result(status, String::new()), Err(QuoteError::Network(_))));
        }
        assert_eq!(reply_result(200, "ok".into()), Ok("ok".into()));
    }

    #[test]
    fn plain_http_is_refused_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        assert!(matches!(Client::new().get(&url), Err(QuoteError::Network(_))));
        assert!(listener.accept().is_err(), "the client connected over plain HTTP");
    }

    #[test]
    fn decimals_round_half_up_to_cents() {
        assert_eq!(decimal_to_minor("253.93"), Some(253_93));
        assert_eq!(decimal_to_minor("3650"), Some(3650_00));
        assert_eq!(decimal_to_minor("3650.0"), Some(3650_00));
        assert_eq!(decimal_to_minor("1.005"), Some(1_01));
        assert_eq!(decimal_to_minor("1.0049"), Some(1_00));
        assert_eq!(decimal_to_minor("0.999"), Some(1_00));
        assert_eq!(decimal_to_minor("0"), None);
        assert_eq!(decimal_to_minor("-5"), None);
        assert_eq!(decimal_to_minor("1e5"), None);
        assert_eq!(decimal_to_minor(""), None);
    }

    #[test]
    fn reads_a_metal_reply() {
        let body = r#"{"currency":"USD","currencySymbol":"$","exchangeRate":1.0,"name":"Gold","price":3650.0,"symbol":"XAU","updatedAt":"2026-11-28T13:12:26Z"}"#;
        assert_eq!(parse_metal_reply(body), Ok(3650_00));
        let body = r#"{"currency":"USD","name":"Silver","price":38.415,"symbol":"XAG"}"#;
        assert_eq!(parse_metal_reply(body), Ok(38_42));
        assert_eq!(parse_metal_reply(r#"{"currency":"EUR","price":1.0}"#), Err(QuoteError::NotDollars));
        assert_eq!(parse_metal_reply(r#"{"error":"Symbol not found"}"#), Err(QuoteError::NotFound));
        assert_eq!(parse_metal_reply("<html>"), Err(QuoteError::BadReply));
    }

    #[test]
    fn reads_a_chart_reply() {
        let body = r#"{"chart":{"result":[{"meta":{"currency":"USD","symbol":"FXAIX","instrumentType":"MUTUALFUND","regularMarketPrice":253.93}}],"error":null}}"#;
        assert_eq!(parse_chart_reply(body), Ok(253_93));
        let missing = r#"{"chart":{"result":null,"error":{"code":"Not Found","description":"No data found, symbol may be delisted"}}}"#;
        assert_eq!(parse_chart_reply(missing), Err(QuoteError::NotFound));
        let cad = r#"{"chart":{"result":[{"meta":{"currency":"CAD","regularMarketPrice":10.0}}],"error":null}}"#;
        assert_eq!(parse_chart_reply(cad), Err(QuoteError::NotDollars));
        assert_eq!(parse_chart_reply(r#"{"chart":{"result":[{"meta":{"currency":"USD","regularMarketPrice":0}}]}}"#), Err(QuoteError::BadReply));
    }

    #[test]
    fn symbols_are_checked_before_any_request() {
        for ok in ["FXAIX", "BRK.B", "^GSPC", "BTC-USD", "GC=F"] {
            assert!(valid_symbol(ok), "{ok}");
        }
        for bad in ["", "A/B", "A?x=1", "A B", "../x", "ABCDEFGHIJKLMNOP", "FXAIX\n"] {
            assert!(!valid_symbol(bad), "{bad:?}");
        }
        assert_eq!(Client::new().security("A/../x"), Err(QuoteError::BadSymbol));
        assert_eq!(Client::new().metal("COPPER"), Err(QuoteError::BadSymbol));
    }
}
