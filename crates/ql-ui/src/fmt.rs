use ql_core::Money;

pub fn money(minor: i64) -> String {
    Money::from_minor(minor).to_string()
}

pub fn money_opt(minor: Option<i64>) -> String {
    minor.map(money).unwrap_or_else(|| "none".into())
}

pub fn parse_money(raw: &str) -> Option<i64> {
    Money::parse(raw).map(Money::minor)
}

/// Shows an amount in an input box without the dollar sign or commas.
pub fn money_input(minor: i64) -> String {
    Money::from_minor(minor).plain()
}

pub fn percent(basis_points: Option<i32>) -> String {
    match basis_points {
        Some(bp) => format!("{}.{:02}%", bp / 100, bp % 100),
        None => "none".into(),
    }
}

/// Parses "19.99" or "19.99%" into basis points.
pub fn parse_percent(raw: &str) -> Option<i32> {
    let t = raw.trim().trim_end_matches('%').trim();
    if t.is_empty() {
        return None;
    }
    Money::parse(t).and_then(|m| i32::try_from(m.minor()).ok())
}

pub fn date(millis: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(millis as f64));
    format!("{:04}-{:02}-{:02}", d.get_full_year(), d.get_month() + 1, d.get_date())
}

pub fn months(n: Option<i32>) -> String {
    match n {
        Some(1) => "1 month".into(),
        Some(n) => format!("{n} months"),
        None => "never".into(),
    }
}
