//! Text layout for review screens.
//!
//! Modal notifications on the Precursor have a fixed height and do not
//! scroll: text past the last row is silently cut off. A signing review that
//! hides fields is a security bug, so every review screen is split into pages
//! that are guaranteed to fit (measured on the 336x536 display with the
//! system font: ~16 rows of ~38 characters; we leave margin).

/// Characters per wrapped line.
pub const WRAP_CHARS: usize = 34;
/// Content rows per page (plus one "Page i/n" header row).
pub const ROWS_PER_PAGE: usize = 13;

/// Hard-wrap one logical line: break at the last space within the width when
/// there is one, otherwise split mid-token (addresses, hex, base64).
fn wrap_line(line: &str, width: usize, out: &mut Vec<String>) {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        out.push(String::new());
        return;
    }
    let mut start = 0;
    while start < chars.len() {
        let end = (start + width).min(chars.len());
        if end == chars.len() {
            out.push(chars[start..end].iter().collect());
            break;
        }
        // prefer a space break if it keeps at least half the width
        let brk = chars[start..end].iter().rposition(|&c| c == ' ').filter(|&p| p >= width / 2);
        match brk {
            Some(p) => {
                out.push(chars[start..start + p].iter().collect());
                start += p + 1; // drop the space
            }
            None => {
                out.push(chars[start..end].iter().collect());
                start = end;
            }
        }
    }
}

/// Split `text` into pages that fit a notification, each prefixed with
/// "<title> (i/n)". Every character of `text` appears on some page.
pub fn paginate(title: &str, text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        wrap_line(line, WRAP_CHARS, &mut rows);
    }
    while rows.last().map(|r| r.is_empty()).unwrap_or(false) {
        rows.pop();
    }
    if rows.is_empty() {
        rows.push(String::new());
    }
    let pages: Vec<&[String]> = rows.chunks(ROWS_PER_PAGE).collect();
    let n = pages.len();
    pages
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let head = if n > 1 { format!("{} ({}/{})", title, i + 1, n) } else { title.to_string() };
            let mut page = head;
            for r in chunk.iter() {
                page.push('\n');
                page.push_str(r);
            }
            page
        })
        .collect()
}

/// An address or key in groups of four, for comparing by eye: "0x" stays
/// on its own ("0x f39F d6e5 ..."), anything else is grouped from the start
/// ("bc1q 4qw4 ..."). The extension uses the same rule.
pub fn group4(s: &str) -> String {
    let (head, rest) = match s.strip_prefix("0x") {
        Some(r) => ("0x ", r),
        None => ("", s),
    };
    let groups: Vec<String> =
        rest.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    format!("{}{}", head, groups.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_page_fits_and_nothing_is_lost() {
        let addr = "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC";
        let mut text = String::from("WALLET REQUEST (USB)\nFrom (reported by host, unverified):\nhttps://app.example.org\n\n");
        for i in 0..20 {
            text.push_str(&format!("field{}.wallet: {}\n", i, addr));
        }
        text.push_str("Digest: 0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
        let pages = paginate("Review", &text);
        assert!(pages.len() > 1);
        for p in &pages {
            let lines: Vec<&str> = p.lines().collect();
            assert!(lines.len() <= ROWS_PER_PAGE + 1, "too many rows: {}", lines.len());
            for l in &lines[1..] {
                assert!(l.chars().count() <= WRAP_CHARS, "line too wide: {:?}", l);
            }
        }
        // Reassemble (ignoring wrap points and dropped break spaces): every
        // non-space character of the input appears, in order.
        let joined: String = pages.iter().flat_map(|p| p.lines().skip(1)).collect::<Vec<_>>().concat();
        let strip = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        assert_eq!(strip(&joined), strip(&text));
        assert!(pages[0].starts_with("Review (1/"));
    }

    #[test]
    fn test_short_text_single_page_no_counter() {
        let p = paginate("Sign", "hello");
        assert_eq!(p, vec!["Sign\nhello".to_string()]);
    }

    #[test]
    fn test_wraps_long_tokens_and_words() {
        let mut out = Vec::new();
        wrap_line(&"a".repeat(80), 34, &mut out);
        assert_eq!(out.iter().map(|s| s.len()).collect::<Vec<_>>(), vec![34, 34, 12]);
        let mut out = Vec::new();
        wrap_line("the quick brown fox jumps over the lazy dog again and again", 34, &mut out);
        assert!(out.iter().all(|l| l.len() <= 34 && !l.starts_with(' ')));
    }

    #[test]
    fn group4_rule() {
        assert_eq!(super::group4("0xf39Fd6e5"), "0x f39F d6e5");
        assert_eq!(super::group4("bc1q4qw42s"), "bc1q 4qw4 2s");
        assert_eq!(super::group4("abc"), "abc");
        assert_eq!(super::group4("0x"), "0x ");
    }
}
