//! Exact ETH / wei / gwei conversions (integer fixed point, no floats).

pub const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
pub const WEI_PER_GWEI: u128 = 1_000_000_000;

/// Parse a decimal amount with up to `decimals` fractional digits into base
/// units. Rejects signs, exponents, empty input, and excess precision.
fn parse_fixed(s: &str, decimals: usize) -> Result<u128, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Empty amount");
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err("Invalid amount format");
    }
    if !int_part.bytes().all(|c| c.is_ascii_digit()) || !frac_part.bytes().all(|c| c.is_ascii_digit()) {
        return Err("Invalid amount format");
    }
    if frac_part.len() > decimals {
        return Err("Too many decimal places");
    }
    let int_val: u128 =
        if int_part.is_empty() { 0 } else { int_part.parse().map_err(|_| "Amount too large")? };
    let mut frac_val: u128 = 0;
    for (i, c) in frac_part.bytes().enumerate() {
        let digit = (c - b'0') as u128;
        frac_val += digit * 10u128.pow((decimals - 1 - i) as u32);
    }
    int_val
        .checked_mul(10u128.pow(decimals as u32))
        .and_then(|w| w.checked_add(frac_val))
        .ok_or("Amount too large")
}

/// Parse an ETH amount like "0.05" into wei.
pub fn parse_eth_to_wei(s: &str) -> Result<u128, &'static str> { parse_fixed(s, 18) }

/// Format base units with `decimals` places, trimming trailing zeros ("1.5", "0", "0.000000001").
fn format_fixed(value: u128, decimals: u32) -> String {
    let unit = 10u128.pow(decimals);
    let int = value / unit;
    let frac = value % unit;
    if frac == 0 {
        return int.to_string();
    }
    let frac_str = format!("{:0width$}", frac, width = decimals as usize);
    format!("{}.{}", int, frac_str.trim_end_matches('0'))
}

/// Format wei as ETH.
pub fn format_wei_as_eth(wei: u128) -> String { format_fixed(wei, 18) }

/// Format wei as gwei.
pub fn format_wei_as_gwei(wei: u128) -> String { format_fixed(wei, 9) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_eth() {
        assert_eq!(parse_eth_to_wei("1").unwrap(), WEI_PER_ETH);
        assert_eq!(parse_eth_to_wei("0.05").unwrap(), 50_000_000_000_000_000);
        assert_eq!(parse_eth_to_wei(".5").unwrap(), WEI_PER_ETH / 2);
        assert_eq!(parse_eth_to_wei("0.000000000000000001").unwrap(), 1);
        assert_eq!(parse_eth_to_wei(" 2.25 ").unwrap(), 2_250_000_000_000_000_000);
        assert!(parse_eth_to_wei("0.0000000000000000001").is_err()); // 19 decimals
        assert!(parse_eth_to_wei("").is_err());
        assert!(parse_eth_to_wei(".").is_err());
        assert!(parse_eth_to_wei("-1").is_err());
        assert!(parse_eth_to_wei("1e18").is_err());
        assert!(parse_eth_to_wei("1,5").is_err());
        assert!(parse_eth_to_wei("999999999999999999999999").is_err()); // overflow
    }

    #[test]
    fn test_format() {
        assert_eq!(format_wei_as_eth(WEI_PER_ETH), "1");
        assert_eq!(format_wei_as_eth(1_500_000_000_000_000_000), "1.5");
        assert_eq!(format_wei_as_eth(1), "0.000000000000000001");
        assert_eq!(format_wei_as_eth(0), "0");
        assert_eq!(format_wei_as_gwei(1_500_000_000), "1.5");
        // round trip
        for s in ["0.05", "1", "123.456", "0.000000000000000001"] {
            assert_eq!(format_wei_as_eth(parse_eth_to_wei(s).unwrap()), s);
        }
    }
}
