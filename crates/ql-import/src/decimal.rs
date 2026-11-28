//! Exact decimal reading for quantities. No floating point.

/// Reads "12.345" as 12_345_000 at scale 1_000_000. Rounds half up past the
/// scale. Commas, plus signs and spaces are ignored; anything else fails.
pub fn parse_scaled(raw: &str, scale: i64) -> Option<i64> {
    let digits_after = scale.checked_ilog10()? as usize;
    if 10i64.checked_pow(digits_after as u32)? != scale {
        return None;
    }
    let cleaned: String = raw.chars().filter(|c| !matches!(c, ',' | '+' | ' ')).collect();
    let (negative, body) = match cleaned.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, cleaned.as_str()),
    };
    if body.is_empty() || !body.chars().all(|c| c.is_ascii_digit() || c == '.') || body.matches('.').count() > 1 {
        return None;
    }
    let (whole, frac) = body.split_once('.').unwrap_or((body, ""));
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    let whole: i64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let mut part: i64 = 0;
    let frac: Vec<i64> = frac.bytes().map(|b| (b - b'0') as i64).collect();
    for i in 0..digits_after {
        part = part * 10 + frac.get(i).copied().unwrap_or(0);
    }
    if frac.get(digits_after).copied().unwrap_or(0) >= 5 {
        part += 1;
    }
    let value = whole.checked_mul(scale)?.checked_add(part)?;
    Some(if negative { -value } else { value })
}

#[cfg(test)]
mod tests {
    use super::parse_scaled;

    #[test]
    fn exact_at_any_power_of_ten() {
        assert_eq!(parse_scaled("12.345", 1_000_000), Some(12_345_000));
        assert_eq!(parse_scaled("1,000", 1_000), Some(1_000_000));
        assert_eq!(parse_scaled("-0.5", 1_000), Some(-500));
        assert_eq!(parse_scaled("0.0000005", 1_000_000), Some(1));
        assert_eq!(parse_scaled(".25", 100), Some(25));
        assert_eq!(parse_scaled("1e3", 1_000), None);
        assert_eq!(parse_scaled("", 1_000), None);
        assert_eq!(parse_scaled("1.2", 3), None);
    }
}
