//! Text layout for review screens.
//!
//! Modal notifications on the Precursor have a fixed height and do not
//! scroll: text past the last row is silently cut off, and a row wider than
//! the text box is re-wrapped by the renderer (pushing later rows down and
//! off). A signing review that hides fields is a security bug, so every
//! review screen is split into pages that are guaranteed to fit.
//!
//! Widths are measured in pixels, not characters: the system font
//! (`GlyphStyle::Tall`, libs/blitstr2/src/fonts/tall.rs) is proportional
//! ('W' is 13 px, 'i' 1 px), so a character count says nothing about how
//! much host text fits on a row. ASCII uses the font's real widths (table
//! below, checked against the font source by a test); anything else is
//! assumed to be as wide as the widest glyph any fallback font has.
//!
//! Geometry (services/gam): the modal canvas spans x = 20..316 on the 336 px
//! screen (MODAL_X_PAD 20) and notifications draw their text with a 4 px
//! margin, so the text box is 288 px wide; we wrap at TEXT_WIDTH_PX, a few
//! pixels less. Rows are 19 px (Tall); 14 rows (title + ROWS_PER_PAGE)
//! stay below the modal's clip height.

/// Characters per wrapped line, for layout decisions that only need a
/// rough width (e.g. "does this value share the label's line?"). Wrapping
/// itself is by pixels (`TEXT_WIDTH_PX`).
pub const WRAP_CHARS: usize = 34;
/// Content rows per page (plus one "Page i/n" header row).
pub const ROWS_PER_PAGE: usize = 13;
/// Width of a notification's text box on the Precursor, in pixels.
#[allow(dead_code)]
pub const TEXT_BOX_PX: usize = 288;
/// Wrap width: the text box less a little slack.
pub const TEXT_WIDTH_PX: usize = 280;
/// Most pages a wallet-bridge review may take; longer requests are refused
/// rather than paged through (a host could otherwise bury the approval
/// under hundreds of screens).
pub const MAX_BRIDGE_PAGES: usize = 40;

/// Advance widths (glyph width, without the 1 px kerning) of the Tall font
/// for ASCII 0x20..=0x7e, from libs/blitstr2/src/fonts/tall.rs.
pub const TALL_ASCII_WIDTHS: [u8; 95] = [
    5, 1, 3, 7, 5, 8, 8, 1, 3, 3, 5, 7, 2, 4, 1, 3, 5, 3, 6, 6, 7, 6, 6, 6, 6, 6, 1, 2, 6, 6, 6, 6, //
    11, 9, 7, 8, 8, 7, 7, 8, 8, 1, 5, 8, 6, 9, 8, 8, 7, 8, 8, 7, 7, 8, 7, 13, 9, 9, 7, 2, 3, 2, 5,
    11, //
    2, 7, 6, 5, 6, 6, 4, 6, 6, 1, 2, 5, 1, 11, 6, 6, 6, 6, 4, 5, 3, 6, 5, 9, 5, 7, 6, 3, 1, 3, 6,
];
/// Kerning the renderer adds after every glyph but the space.
const KERN_PX: usize = 1;
/// Assumed advance of any non-ASCII (or non-printing) character: the widest
/// glyph of any font the renderer may fall back to (emoji / CJK: 16 px), plus
/// kerning.
pub const WIDE_GLYPH_PX: usize = 16 + KERN_PX;

/// Pixels the renderer advances for `c` (an upper bound for non-ASCII).
pub fn char_px(c: char) -> usize {
    match c {
        ' ' => TALL_ASCII_WIDTHS[0] as usize, // the renderer's space has no kerning
        '!'..='~' => TALL_ASCII_WIDTHS[c as usize - 0x20] as usize + KERN_PX,
        _ => WIDE_GLYPH_PX,
    }
}

/// Width of one row of text, in pixels (upper bound).
#[allow(dead_code)]
pub fn line_px(s: &str) -> usize { s.chars().map(char_px).sum() }

/// Hard-wrap one logical line to `width` pixels: break at the last space
/// when that keeps at least half the width, otherwise split mid-token
/// (addresses, hex, base64). Every row holds at least one character.
fn wrap_line(line: &str, width: usize, out: &mut Vec<String>) {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        out.push(String::new());
        return;
    }
    let mut start = 0;
    while start < chars.len() {
        // Longest run from `start` that fits (at least one character).
        let mut px = 0;
        let mut end = start;
        let mut last_space: Option<(usize, usize)> = None; // (index, px before it)
        while end < chars.len() {
            let w = char_px(chars[end]);
            if end > start && px + w > width {
                break;
            }
            if chars[end] == ' ' {
                last_space = Some((end, px));
            }
            px += w;
            end += 1;
        }
        if end == chars.len() {
            out.push(chars[start..end].iter().collect());
            break;
        }
        match last_space.filter(|&(i, before)| i > start && before >= width / 2) {
            Some((i, _)) => {
                out.push(chars[start..i].iter().collect());
                start = i + 1; // drop the space
            }
            None => {
                out.push(chars[start..end].iter().collect());
                start = end;
            }
        }
    }
}

/// `text` wrapped into rows no wider than TEXT_WIDTH_PX.
pub fn wrap_rows(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        wrap_line(line, TEXT_WIDTH_PX, &mut rows);
    }
    rows
}

/// How strongly a row belongs with the one after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Keep {
    /// A page may end here.
    No,
    /// A label ("To:"): its value should start on the same page.
    Label,
    /// The same value goes on (an address, a digest): splitting it over two
    /// pages makes it easy to miss the end of it.
    Value,
}

/// A value of up to this many rows is kept on one page. Longer ones (a
/// message) are split wherever the page ends.
const KEEP_ROWS: usize = 6;

/// `wrap_rows`, with whether a page may end after each row.
fn keep_rows(text: &str) -> Vec<(String, Keep)> {
    let mut out: Vec<(String, Keep)> = Vec::new();
    for line in text.lines() {
        // A value (or anything but a blank line) follows the label before it.
        if line.is_empty() {
            if let Some(last) = out.last_mut() {
                last.1 = Keep::No;
            }
        }
        let mut rows = Vec::new();
        wrap_line(line, TEXT_WIDTH_PX, &mut rows);
        let n = rows.len();
        // Quoted host text never counts as a label.
        let label = line.ends_with(':') && !line.starts_with(QUOTE_PREFIX);
        for (i, r) in rows.into_iter().enumerate() {
            let keep = match i + 1 < n {
                true if n <= KEEP_ROWS => Keep::Value,
                false if label => Keep::Label,
                _ => Keep::No,
            };
            out.push((r, keep));
        }
    }
    out
}

/// Split rows into pages of at most `per_page`, ending a page early (by at
/// most KEEP_ROWS rows) rather than inside a value or after a label.
fn split_pages(rows: &[(String, Keep)], per_page: usize) -> Vec<&[(String, Keep)]> {
    let mut pages = Vec::new();
    let mut start = 0;
    while rows.len() - start > per_page {
        let full = start + per_page;
        let earliest = full.saturating_sub(KEEP_ROWS).max(start + 1);
        let end_at = |most: Keep| (earliest..=full).rev().find(|&e| rows[e - 1].1 <= most);
        // Prefer whole values with their labels, then whole values.
        let end = end_at(Keep::No).or_else(|| end_at(Keep::Label)).unwrap_or(full);
        pages.push(&rows[start..end]);
        start = end;
    }
    pages.push(&rows[start..]);
    pages
}

/// Split `text` into pages that fit a notification, each headed by
/// "<title> (i/n)". Every character of `text` appears on some page, and
/// no row of any page is wider than TEXT_WIDTH_PX. A short value (an
/// address, a digest) is never split between pages, and a label stays with
/// its value.
pub fn paginate(title: &str, text: &str) -> Vec<String> {
    let mut rows = keep_rows(text);
    while rows.last().map(|r| r.0.is_empty()).unwrap_or(false) {
        rows.pop();
    }
    if rows.is_empty() {
        rows.push((String::new(), Keep::No));
    }
    let head =
        |i: usize, n: usize| if n > 1 { format!("{} ({}/{})", title, i, n) } else { title.to_string() };
    // A long title takes more than one row; the page count can change the
    // header's width, so settle it (converges in a couple of rounds).
    let mut n = 1;
    let mut pages;
    let mut rounds = 0;
    loop {
        let head_rows = wrap_rows(&head(n, n)).len().max(1);
        let per_page = (ROWS_PER_PAGE + 1).saturating_sub(head_rows).max(1);
        pages = split_pages(&rows, per_page);
        rounds += 1;
        if pages.len() == n || rounds == 4 {
            break;
        }
        n = pages.len();
    }
    let n = pages.len();
    pages
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut page = wrap_rows(&head(i + 1, n)).join("\n");
            for (r, _) in chunk.iter() {
                page.push('\n');
                page.push_str(r);
            }
            page
        })
        .collect()
}

/// Is this review line a warning/info badge ("WARNING: ..." / "Note: ...")?
fn is_badge_line(l: &str) -> bool { l.starts_with("WARNING: ") || l.starts_with("Note: ") }

/// Review screen text with the badges first: the leading badge lines of
/// `body` (as `clear::render` and the PSBT review emit them), then `header`
/// (which carries host-supplied text such as the origin), then the rest of
/// `body`. Host text can then never push a warning further down.
pub fn badges_first(header: &str, body: &str) -> String {
    let mut badges = String::new();
    let mut rest = body;
    while let Some(line) = rest.split_inclusive('\n').next() {
        if !is_badge_line(line) {
            break;
        }
        badges.push_str(line);
        rest = &rest[line.len()..];
    }
    if badges.is_empty() {
        return format!("{}{}", header, body);
    }
    if !badges.ends_with('\n') {
        badges.push('\n');
    }
    format!("{}\n{}{}", badges, header, rest.trim_start_matches('\n'))
}

/// Host-supplied text made safe to show: printable ASCII is kept, anything
/// else (newlines, tabs, controls, invisible / bidi / look-alike Unicode)
/// is shown escaped (`\n`, `\u{200b}`), so it cannot fake review lines or
/// hide what is signed. `keep_newlines` keeps '\n' as a line break (for
/// messages whose lines are content, e.g. sign-in messages).
pub fn escape_text(s: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' if keep_newlines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        }
    }
    out
}

/// Marks every row of host text shown by `quote_rows`.
pub const QUOTE_PREFIX: &str = "| ";

/// Host text (already escaped) with every row it takes on the screen headed
/// by "| ". It is wrapped here, to the width left beside the prefix, because
/// a marker on the first row only would not do: host text padded to the edge
/// of the screen can make a wrapped row start with anything, e.g.
/// "WARNING: " or "Note: ". Nothing is dropped except the space at a break.
pub fn quote_rows(s: &str) -> String {
    let width = TEXT_WIDTH_PX - line_px(QUOTE_PREFIX);
    let mut rows = Vec::new();
    for line in s.split('\n') {
        wrap_line(line, width, &mut rows);
    }
    rows.iter().map(|r| format!("{}{}", QUOTE_PREFIX, r)).collect::<Vec<_>>().join("\n")
}

/// `quote_rows`, but only for text that takes more than one row. Only for
/// text whose first character already marks it as host text (a string shown
/// in quotation marks).
pub fn quote_if_wrapped(s: &str) -> String {
    if s.contains('\n') || line_px(s) > TEXT_WIDTH_PX { quote_rows(s) } else { s.to_string() }
}

/// Does `s` hold anything `escape_text` would escape (other than newlines)?
pub fn needs_escape(s: &str) -> bool { s.chars().any(|c| c != '\n' && !(' '..='~').contains(&c)) }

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
        let mut text = String::from(
            "WALLET REQUEST (USB)\nFrom (reported by host, unverified):\nhttps://app.example.org\n\n",
        );
        for i in 0..20 {
            text.push_str(&format!("field{}.wallet: {}\n", i, addr));
        }
        text.push_str("Digest: 0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
        let pages = paginate("Review", &text);
        assert!(pages.len() > 1);
        for p in &pages {
            let lines: Vec<&str> = p.lines().collect();
            assert!(lines.len() <= ROWS_PER_PAGE + 1, "too many rows: {}", lines.len());
            for l in &lines {
                assert!(line_px(l) <= TEXT_WIDTH_PX, "line too wide: {:?}", l);
            }
        }
        // Reassemble (ignoring wrap points and dropped break spaces): every
        // non-space character of the input appears, in order.
        let joined: String = pages.iter().flat_map(|p| p.lines().skip(1)).collect::<Vec<_>>().concat();
        let strip = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        assert_eq!(strip(&joined), strip(&text));
        assert!(pages[0].starts_with("Review (1/"));
    }

    /// Wherever the page ends, an address stays whole and under its label.
    #[test]
    fn test_values_are_not_split_between_pages() {
        let eth = "0x8ba1f109551bD432803012645Ac136ddd64DBA72";
        let sui = format!("0x{}", "7".repeat(64));
        for before in 0..40 {
            for v in [eth, sui.as_str()] {
                let text = format!("{}To:\n{}\nValue: 1 ETH\n{}", "x\n".repeat(before), v, "y\n".repeat(20));
                let pages = paginate("Send", &text);
                let whole = |p: &String| {
                    let body: Vec<&str> = p.lines().skip(1).collect();
                    body.concat().contains(&format!("To:{}", v))
                };
                assert_eq!(pages.iter().filter(|p| whole(p)).count(), 1, "{} rows before {}", before, v);
                assert!(pages.iter().all(|p| p.lines().count() <= ROWS_PER_PAGE + 1));
            }
        }
        // Rows a host controls can waste only part of each page.
        for host in ["a:\n".repeat(200), format!("{}\n", "z".repeat(150)).repeat(60)] {
            let rows = wrap_rows(&host).len();
            let n = paginate("T", &host).len();
            assert!(n <= rows / (ROWS_PER_PAGE - KEEP_ROWS) + 1, "{} rows on {} pages", rows, n);
            let after = paginate("T", &format!("{}{}\nend", host, eth));
            assert!(after.iter().any(|p| p.lines().collect::<String>().contains(eth)));
        }
        // Nothing is lost when a value is longer than a page.
        let long = "k".repeat(2000);
        let joined: String =
            paginate("T", &format!("Data:\n{}", long)).iter().flat_map(|p| p.lines().skip(1).map(String::from).collect::<Vec<_>>()).collect();
        assert_eq!(joined, format!("Data:{}", long));
    }

    #[test]
    fn test_short_text_single_page_no_counter() {
        let p = paginate("Sign", "hello");
        assert_eq!(p, vec!["Sign\nhello".to_string()]);
    }

    #[test]
    fn test_wraps_long_tokens_and_words() {
        let mut out = Vec::new();
        // 'a' is 7 px + 1 px kerning: 35 per 280 px row.
        wrap_line(&"a".repeat(80), TEXT_WIDTH_PX, &mut out);
        assert_eq!(out.iter().map(|s| s.len()).collect::<Vec<_>>(), vec![35, 35, 10]);
        let mut out = Vec::new();
        wrap_line(
            "the quick brown fox jumps over the lazy dog again and again and again",
            TEXT_WIDTH_PX,
            &mut out,
        );
        assert!(out.len() > 1);
        assert!(out.iter().all(|l| line_px(l) <= TEXT_WIDTH_PX && !l.starts_with(' ')));
        // Wide glyphs wrap sooner: 'W' is 13 px + 1.
        let mut out = Vec::new();
        wrap_line(&"W".repeat(64), TEXT_WIDTH_PX, &mut out);
        assert_eq!(out.iter().map(|s| s.len()).collect::<Vec<_>>(), vec![20, 20, 20, 4]);
        // Non-ASCII is assumed widest (17 px).
        let mut out = Vec::new();
        wrap_line(&"\u{1F600}".repeat(20), TEXT_WIDTH_PX, &mut out);
        assert_eq!(out.iter().map(|s| s.chars().count()).collect::<Vec<_>>(), vec![16, 4]);
    }

    /// The width table must match the font the device renders with.
    #[test]
    fn test_ascii_widths_match_tall_font() {
        let src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../libs/blitstr2/src/fonts/tall.rs"
        ));
        let src = match src {
            Ok(s) => s,
            Err(_) => return, // font source not in this checkout
        };
        let block = |name: &str| -> Vec<String> {
            let i = src.find(name).expect("table");
            let body = &src[i..];
            let body = &body[body.find("= [").unwrap() + 3..body.find("];").unwrap()];
            body.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()
        };
        let cps: Vec<u32> = block("pub const CODEPOINTS")
            .iter()
            .map(|t| u32::from_str_radix(t.trim_start_matches("0x"), 16).unwrap())
            .collect();
        let ws: Vec<u8> = block("pub const WIDTHS").iter().map(|t| t.parse().unwrap()).collect();
        assert_eq!(cps.len(), ws.len());
        for c in 0x20u32..0x7f {
            let i = cps.iter().position(|&x| x == c).expect("ASCII glyph in Tall font");
            assert_eq!(
                ws[i],
                TALL_ASCII_WIDTHS[(c - 0x20) as usize],
                "width of {:?}",
                char::from_u32(c).unwrap()
            );
        }
        // No glyph of the Tall font is wider than our non-ASCII bound.
        assert!(ws.iter().all(|&w| w as usize + KERN_PX <= WIDE_GLYPH_PX));
    }

    #[test]
    fn test_long_title_wraps_inside_the_page() {
        let title = "W".repeat(30);
        let pages = paginate(&title, &"line\n".repeat(40));
        for p in &pages {
            assert!(p.lines().count() <= ROWS_PER_PAGE + 1, "{}", p);
            assert!(p.lines().all(|l| line_px(l) <= TEXT_WIDTH_PX));
        }
    }

    #[test]
    fn test_badges_first() {
        let out =
            badges_first("HEADER\nhost text\n\n", "WARNING: UNLIMITED approval\nNote: info\nChain\nfield\n");
        assert_eq!(out, "WARNING: UNLIMITED approval\nNote: info\n\nHEADER\nhost text\n\nChain\nfield\n");
        assert_eq!(badges_first("H\n", "Chain\n"), "H\nChain\n");
    }

    #[test]
    fn test_escape_text() {
        assert_eq!(escape_text("a\nb\u{200b}c\\", false), "a\\nb\\u{200b}c\\\\");
        assert_eq!(escape_text("a\nb\u{202e}", true), "a\nb\\u{202e}");
        assert_eq!(escape_text("plain ASCII ~", false), "plain ASCII ~");
        assert!(needs_escape("caf\u{e9}") && !needs_escape("line\nline"));
    }

    #[test]
    fn test_quoted_rows_cannot_start_like_device_lines() {
        // Every amount of padding, so the wrap point falls everywhere.
        for pad in 0..80 {
            for filler in ["a", " ", "W", "a "] {
                let t = format!("{}WARNING: x\nNote: y", filler.repeat(pad));
                let q = quote_rows(&t);
                for p in paginate("T", &q) {
                    for l in p.lines().skip(1) {
                        assert!(l.starts_with(QUOTE_PREFIX), "{:?}", l);
                        assert!(line_px(l) <= TEXT_WIDTH_PX, "{:?}", l);
                    }
                }
            }
        }
        // Nothing but break spaces is lost, and blank lines stay.
        assert_eq!(quote_rows("a\n\nb\n"), "| a\n| \n| b\n| ");
        let long = "x".repeat(500);
        assert_eq!(quote_rows(&long).replace("| ", "").replace('\n', ""), long);
        assert_eq!(quote_if_wrapped("short"), "short");
        assert!(quote_if_wrapped(&long).starts_with("| x"));
    }

    #[test]
    fn group4_rule() {
        assert_eq!(super::group4("0xf39Fd6e5"), "0x f39F d6e5");
        assert_eq!(super::group4("bc1q4qw42s"), "bc1q 4qw4 2s");
        assert_eq!(super::group4("abc"), "abc");
        assert_eq!(super::group4("0x"), "0x ");
    }
}
