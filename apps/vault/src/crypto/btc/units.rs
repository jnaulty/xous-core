//! Exact BTC <-> satoshi conversion (8 decimals, integer fixed point).

pub const SATS_PER_BTC: u64 = 100_000_000;

/// Parse "0.0015" BTC into satoshis. Rejects signs, exponents, >8 decimals.
pub fn parse_btc_to_sats(s: &str) -> Result<u64, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Empty amount");
    }
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    if int_part.is_empty() && frac_part.is_empty() {
        return Err("Invalid amount format");
    }
    if !int_part.bytes().all(|c| c.is_ascii_digit()) || !frac_part.bytes().all(|c| c.is_ascii_digit()) {
        return Err("Invalid amount format");
    }
    if frac_part.len() > 8 {
        return Err("Too many decimal places (max 8)");
    }
    let int_val: u64 =
        if int_part.is_empty() { 0 } else { int_part.parse().map_err(|_| "Amount too large")? };
    let mut frac_digits = [b'0'; 8];
    frac_digits[..frac_part.len()].copy_from_slice(frac_part.as_bytes());
    let frac_val: u64 =
        core::str::from_utf8(&frac_digits).unwrap().parse().map_err(|_| "Invalid amount format")?;
    int_val.checked_mul(SATS_PER_BTC).and_then(|w| w.checked_add(frac_val)).ok_or("Amount too large")
}

/// Format satoshis as BTC, trimming trailing zeros.
pub fn format_sats_as_btc(sats: u64) -> String {
    let int = sats / SATS_PER_BTC;
    let frac = sats % SATS_PER_BTC;
    if frac == 0 {
        return int.to_string();
    }
    format!("{}.{}", int, format!("{:08}", frac).trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_btc_units() {
        assert_eq!(parse_btc_to_sats("1").unwrap(), 100_000_000);
        assert_eq!(parse_btc_to_sats("0.00000001").unwrap(), 1);
        assert_eq!(parse_btc_to_sats(".5").unwrap(), 50_000_000);
        assert!(parse_btc_to_sats("0.000000001").is_err());
        assert!(parse_btc_to_sats("-1").is_err());
        assert!(parse_btc_to_sats("1e8").is_err());
        assert!(parse_btc_to_sats("999999999999").is_err());
        for s in ["0.0015", "1", "21000000", "0.00000001"] {
            assert_eq!(format_sats_as_btc(parse_btc_to_sats(s).unwrap()), s);
        }
    }
}
