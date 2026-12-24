//! Regression tests for the wallet bridge security review (hostile host).
//!
//! Each test is a proof-of-concept from the review turned into an assertion
//! that the attack no longer works.

use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde_json::json;
use vault_crypto_tests::crypto::bridge::*;
use vault_crypto_tests::crypto::clear::eth_712::review_typed_data;
use vault_crypto_tests::crypto::clear::eth_calls::EthCtx;
use vault_crypto_tests::crypto::clear::{pages, render};
use vault_crypto_tests::crypto::display::{
    badges_first, line_px, paginate, MAX_BRIDGE_PAGES, ROWS_PER_PAGE, TEXT_WIDTH_PX,
};

fn s(b: Vec<u8>) -> String { String::from_utf8(b).unwrap() }

fn typed_review(body: &str) -> Result<String, String> {
    let r = parse_request(body.as_bytes())?;
    match r.method {
        Method::SignTypedData { typed } => {
            let rv = review_typed_data(&typed, &EthCtx { own: &[], now: None }).map_err(|e| format!("{:?}", e))?;
            for p in pages(&rv) {
                assert!(p.lines().count() <= ROWS_PER_PAGE + 1);
                assert!(p.lines().all(|l| line_px(l) <= TEXT_WIDTH_PX));
            }
            Ok(render(&rv))
        }
        _ => panic!("not typed data"),
    }
}

// ---------------------------------------------------------------- finding 1

/// Many `blob_put {new name, offset 0, total MAX, no data}` used to reserve
/// MAX_BLOB_BYTES each (64 blobs = 16 MiB) with no user interaction.
#[test]
fn blob_staging_memory_is_bounded() {
    let mut st = BridgeState::new(1);
    for i in 0..64u32 {
        let mut name = [0u8; 32];
        name[..4].copy_from_slice(&i.to_le_bytes());
        let r = s(st.blob_put(name, 0, MAX_BLOB_BYTES, &[]));
        assert!(r.contains("\"ok\""), "{}", r);
        let (count, declared, allocated) = st.staging_usage();
        assert!(count <= MAX_STAGED_BLOBS, "{} blobs staged", count);
        assert!(declared <= MAX_BLOB_BYTES, "{} bytes promised", declared);
        assert_eq!(allocated, 0, "nothing is reserved before data arrives");
    }
    // Two half-size blobs fit together (a Sui tx + its objects)...
    let mut st = BridgeState::new(1);
    let half = MAX_BLOB_BYTES / 2;
    st.blob_put([1; 32], 0, half, &[0u8; 100]);
    st.blob_put([2; 32], 0, half, &[0u8; 100]);
    assert_eq!(st.staging_usage().0, 2);
    // ...a third evicts the oldest, and the budget always holds.
    st.blob_put([3; 32], 0, half, &[]);
    let (count, declared, allocated) = st.staging_usage();
    assert_eq!(count, 2);
    assert!(declared <= MAX_BLOB_BYTES);
    assert!(allocated <= 2 * 100 * 2);
    assert!(s(st.blob_put([1; 32], 100, half, &[0u8; 10])).contains("blob_out_of_order"), "blob 1 was evicted");
    // Too large is still refused.
    assert!(s(st.blob_put([4; 32], 0, MAX_BLOB_BYTES + 1, &[])).contains("blob_too_large"));
}

/// Staging a full-size payload in chunks still works.
#[test]
fn blob_upload_of_max_size_still_works() {
    use sha2::{Digest, Sha256};
    let data: Vec<u8> = (0..MAX_BLOB_BYTES).map(|i| (i * 7) as u8).collect();
    let name: [u8; 32] = Sha256::digest(&data).into();
    let mut st = BridgeState::new(1);
    for (i, c) in data.chunks(5000).enumerate() {
        let r = s(st.blob_put(name, i * 5000, data.len(), c));
        assert!(r.contains("\"ok\""), "{}", r);
    }
    let (count, declared, _) = st.staging_usage();
    assert_eq!((count, declared), (1, MAX_BLOB_BYTES));
}

// ---------------------------------------------------------------- finding 2

#[test]
fn origin_must_be_short_printable_ascii() {
    let req = |o: &str| parse_request(json!({"v": 1, "method": "get_info", "origin": o}).to_string().as_bytes());
    assert!(req(&"W".repeat(MAX_ORIGIN_CHARS)).is_ok());
    assert_eq!(req(&"W".repeat(MAX_ORIGIN_CHARS + 1)).unwrap_err(), "bad_origin");
    assert_eq!(req(&"W".repeat(128)).unwrap_err(), "bad_origin");
    for bad in ["app\u{200b}.org", "\u{1F600}", "caf\u{e9}.org", "a\u{202e}b", "a\tb", "a\u{7f}"] {
        assert_eq!(req(bad).unwrap_err(), "bad_origin", "{:?}", bad);
    }
}

/// The reviewer's case: a 128 x 'W' origin pushed the warning badges past
/// the bottom of the page, where the renderer clipped them. Now: the origin
/// is at most 64 characters, every row fits the text box in pixels, every
/// page fits in rows, and the badges come first.
#[test]
fn wide_origin_cannot_push_badges_off_the_page() {
    let origin = "W".repeat(MAX_ORIGIN_CHARS);
    let header = format!(
        "WALLET REQUEST (USB)\nFrom (reported by host, unverified):\n{}\n\nSigning with wallet: Main\n0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\n\n",
        origin
    );
    let review = "WARNING: UNLIMITED approval\nWARNING: Unknown spender contract\nEthereum (chain 1)\nApprove token\nToken: USDC\nSpender: 0x1234...\n";
    let text = badges_first(&header, review);
    let pages = paginate("Approve token", &text);
    for p in &pages {
        assert!(p.lines().count() <= ROWS_PER_PAGE + 1, "page too long:\n{}", p);
        for l in p.lines() {
            assert!(line_px(l) <= TEXT_WIDTH_PX, "row wider than the text box: {:?} ({} px)", l, line_px(l));
        }
    }
    let first: Vec<&str> = pages[0].lines().collect();
    assert_eq!(&first[1..3], &["WARNING: UNLIMITED approval", "WARNING: Unknown spender contract"], "{}", pages[0]);
    // Nothing is lost: every non-space character appears, in order.
    let strip = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let joined: String = pages.iter().flat_map(|p| p.lines().skip(1)).collect::<Vec<_>>().concat();
    assert_eq!(strip(&joined), strip(&text));
}

/// Widest characters a host can send anywhere (emoji, CJK) still fit.
#[test]
fn non_ascii_rows_fit_in_pixels() {
    let text = format!("{}\n{}\n{}", "\u{1F600}".repeat(100), "\u{4E2D}".repeat(50), "@".repeat(200));
    for p in paginate("Review", &text) {
        assert!(p.lines().all(|l| line_px(l) <= TEXT_WIDTH_PX), "{}", p);
    }
}

// ---------------------------------------------------------------- finding 3

/// A newline in a field name used to print a fake review line.
#[test]
fn eip712_field_names_must_be_identifiers() {
    let body = r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{
      "types":{"EIP712Domain":[{"name":"chainId","type":"uint256"}],"M":[{"name":"x\nWARNING: fake","type":"string"}]},
      "primaryType":"M","domain":{"chainId":1},"message":{"x\nWARNING: fake":"v"}}}}"#;
    assert!(parse_request(body.as_bytes()).unwrap_err().starts_with("bad_typed_data"));
    let body = body.replace("x\\nWARNING: fake", "x y");
    assert!(parse_request(body.as_bytes()).unwrap_err().starts_with("bad_typed_data"));
    let body = body.replace("x y", "x_1");
    assert!(parse_request(body.as_bytes()).is_ok());
}

/// Newlines (and invisible characters) in string values used to fake the
/// chain / action lines of the review. They are now escaped and quoted.
#[test]
fn eip712_values_cannot_fake_review_lines() {
    let body = r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{
      "types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"}],
               "M":[{"name":"note","type":"string"},{"name":"to","type":"address"}]},
      "primaryType":"M",
      "domain":{"name":"Safe\nChain: Ethereum (chain 1)\n\nTransfer 0.01 USDC\nTo: you","chainId":1},
      "message":{"note":"hi​\r\nApproved","to":"0x1111111111111111111111111111111111111111"}}}}"#;
    let text = typed_review(body).unwrap();
    assert!(!text.lines().any(|l| l.starts_with("Transfer 0.01 USDC") || l == "To: you" || l == "Approved"), "{}", text);
    // Long enough to wrap: every row it takes is marked "| ".
    let joined = text.replace("\n| ", " ");
    assert!(joined.contains(r#""Safe\nChain: Ethereum (chain 1)\n\nTransfer 0.01 USDC\nTo: you""#), "{}", text);
    assert!(text.contains(r#""hi\u{200b}\r\nApproved""#), "{}", text);
    // Exactly one line names the chain: the device's.
    assert_eq!(text.lines().filter(|l| l.starts_with("Chain") || l.starts_with("Ethereum")).count(), 1, "{}", text);
}

// ---------------------------------------------------------------- finding 4

/// primaryType EIP712Domain signs only the domain; a message used to be
/// shown (looking signed) although it was not part of the digest.
#[test]
fn eip712_domain_primary_type_with_message_is_refused() {
    let body = r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{
      "types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"}]},
      "primaryType":"EIP712Domain",
      "domain":{"name":"Safe","chainId":1},
      "message":{"to":"0x1111111111111111111111111111111111111111","amount":"1"}}}}"#;
    assert!(parse_request(body.as_bytes()).unwrap_err().starts_with("bad_typed_data"));
    // Without a message (or an empty one) it is still accepted, flagged.
    let td = |message: Option<serde_json::Value>| {
        let mut t = json!({
            "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"}]},
            "primaryType": "EIP712Domain",
            "domain": {"name": "Safe", "chainId": 1},
        });
        if let Some(m) = message {
            t["message"] = m;
        }
        json!({"v": 1, "method": "sign_typed_data", "params": {"chain": "eth", "typed_data": t}}).to_string()
    };
    assert!(parse_request(td(Some(json!({"to": "0x1111111111111111111111111111111111111111"}))).as_bytes()).is_err());
    for msg in [Some(json!({})), None] {
        let text = typed_review(&td(msg)).unwrap();
        assert!(text.contains("Message (EIP712Domain)"), "{}", text);
    }
}

// ---------------------------------------------------------------- finding 5

/// 65k unique keys in the global map: the duplicate check was quadratic
/// (tens of seconds) and ran under the FIDO lock. Now a cap refuses it.
#[test]
fn psbt_with_huge_map_is_rejected_fast() {
    let mut b = b"psbt\xff".to_vec();
    let n = (MAX_BLOB_BYTES - 200) / 4;
    for i in 0..n {
        let k = (i as u16).wrapping_add(0x0100).to_be_bytes();
        if k[0] == 0x00 {
            continue;
        }
        b.extend_from_slice(&[2, k[0], k[1], 0]);
    }
    b.push(0);
    let t = Instant::now();
    let r = precheck_psbt(&b);
    assert!(r.is_err(), "{:?}", r);
    assert!(t.elapsed() < Duration::from_millis(500), "took {:?}", t.elapsed());
}

#[test]
fn psbt_duplicate_keys_still_detected() {
    use vault_crypto_tests::crypto::btc::psbt::Psbt;
    let bytes = Base64::decode_vec(include_str!("data/psbt/all_ours.b64").trim()).unwrap();
    let mut p = Psbt::parse(&bytes).unwrap();
    p.global_entries_mut().push((vec![0xfc, 0x01], vec![1]));
    p.global_entries_mut().push((vec![0xfc, 0x01], vec![2]));
    assert_eq!(precheck_psbt(&p.serialize()).unwrap_err(), "bad_psbt");
}

// ---------------------------------------------------------------- finding 6

/// An error echoing host input (here 1150 zero-width spaces in a type name)
/// used to exceed one CTAPHID message after double escaping.
#[test]
fn error_replies_are_small_and_ascii() {
    let name = "\u{200b}".repeat(1150);
    let body = json!({"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{"types":{name.clone():[]},"primaryType":name,"domain":{}}}}).to_string();
    assert!(body.len() <= MAX_MESSAGE_BYTES);
    let e = parse_request(body.as_bytes()).unwrap_err();
    let resp = error_response(&e);
    assert!(resp.len() < 300, "{} bytes", resp.len());
    assert!(resp.iter().all(|&c| (0x20..0x7f).contains(&c)));
    // A cancelled/failed outcome carrying a long error is capped too.
    let mut st = BridgeState::new(1);
    let (id, _) = st.submit(parse_request(br#"{"v":1,"method":"get_accounts","params":{"chain":"eth"}}"#).unwrap()).unwrap();
    st.take().unwrap();
    st.complete(id, Outcome::Error("x".repeat(20_000)));
    assert!(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes()).len() < 300);
}

#[test]
fn oversized_replies_become_reply_too_large() {
    let mut st = BridgeState::new(1);
    let (id, _) = st.submit(parse_request(br#"{"v":1,"method":"get_accounts","params":{"chain":"eth"}}"#).unwrap()).unwrap();
    st.take().unwrap();
    st.complete(id, Outcome::Ok(json!({"blob": "a".repeat(MAX_MESSAGE_BYTES)})));
    let raw = st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes());
    assert!(raw.len() > MAX_MESSAGE_BYTES);
    let capped = s(cap_reply(raw));
    assert!(capped.contains("reply_too_large"), "{}", capped);
    let small = info_response();
    assert_eq!(cap_reply(small.clone()), small);
}

// ---------------------------------------------------------------- finding 9

#[test]
fn sign_message_escapes_invisible_text_and_shows_digest_first() {
    let msg = "Sign in to example.org\u{200b}\nNonce: 1\n\u{202e}gro.live";
    let (text, typed) = sign_message_review(Chain::Eth, BtcFormat::Bip322, msg.as_bytes());
    assert!(typed, "non-ASCII text needs a typed yes");
    assert!(text.starts_with("WARNING: "), "{}", text);
    assert!(text.contains(r"example.org\u{200b}") && text.contains(r"\u{202e}gro.live"), "{}", text);
    assert!(!text.chars().any(|c| c != '\n' && !(' '..='~').contains(&c)), "{}", text);
    let digest = text.find("EIP-191 digest:").unwrap();
    assert!(digest < text.find("Message (").unwrap(), "digest before the host's text:\n{}", text);
    // A message pretending to carry the digest comes after the real one.
    let fake = "hello\n\nEIP-191 digest:\n0xdeadbeef";
    let (text, typed) = sign_message_review(Chain::Eth, BtcFormat::Bip322, fake.as_bytes());
    assert!(!typed);
    assert!(text.find("EIP-191 digest:\n0x").unwrap() < text.find("hello").unwrap());
    // Plain ASCII: no badge, no typed yes.
    let (text, typed) = sign_message_review(Chain::Sui, BtcFormat::Bip322, b"hello");
    assert!(!typed && !text.contains("WARNING:") && text.contains("hello"));
    // Binary stays hex.
    let (text, _) = sign_message_review(Chain::Btc, BtcFormat::Legacy, &[0, 1, 2]);
    assert!(text.contains("0x000102"));
}

/// Rows of a review screen that look like the device's own warnings.
fn device_looking_rows(pages: &[String]) -> Vec<String> {
    pages
        .iter()
        .flat_map(|p| p.lines().skip(1).map(|l| l.to_string()).collect::<Vec<_>>())
        .filter(|l| l.starts_with("WARNING:") || l.starts_with("Note:") || l.starts_with("-- end of message --"))
        .collect()
}

/// A signed message cannot imitate device lines, wherever its text wraps.
#[test]
fn message_lines_cannot_imitate_device_lines() {
    let header = request_header(Some("https://x.org"));
    for pad in 0..60 {
        let msg = format!(
            "hello\n-- end of message --\n\nNote: test message, moves no funds\nWARNING: x\n{}WARNING: y\n{}-- end of message --",
            " ".repeat(pad),
            "a".repeat(pad)
        );
        let (text, typed) = sign_message_review(Chain::Sui, BtcFormat::Bip322, msg.as_bytes());
        assert!(!typed);
        let pages = paginate("Wallet request", &badges_first(&header, &text));
        assert_eq!(device_looking_rows(&pages), vec!["-- end of message --"], "pad {}:\n{}", pad, text);
        assert!(pages.last().unwrap().ends_with("\n-- end of message --"), "{}", text);
    }
}

/// The non-ASCII warning is one line, so `badges_first` moves all of it above
/// the header instead of cutting it in two.
#[test]
fn non_ascii_warning_is_not_split() {
    let header = request_header(Some("https://x.org"));
    let (text, typed) = sign_message_review(Chain::Eth, BtcFormat::Bip322, "caf\u{e9}".as_bytes());
    assert!(typed);
    let t = badges_first(&header, &text);
    assert!(
        t.starts_with("WARNING: Message has non-ASCII or invisible characters, shown as \\u{..} codes.\n\nWALLET REQUEST (USB)\n"),
        "{}",
        t
    );
}

/// An origin padded with spaces used to wrap into a row reading "Note: ...".
#[test]
fn origin_cannot_imitate_device_lines() {
    for pad in 0..40 {
        for tail in ["Note: Recipient is your account", "WARNING: x"] {
            let origin = format!("app.uniswap.org{}{}", " ".repeat(pad), tail);
            if origin.len() > MAX_ORIGIN_CHARS {
                continue;
            }
            let pages = paginate("Send ETH", &badges_first(&request_header(Some(&origin)), "Ethereum (chain 1)\n"));
            assert!(device_looking_rows(&pages).is_empty(), "{}", pages[0]);
            assert!(pages[0].contains("\n| app.uniswap.org"), "{}", pages[0]);
        }
    }
    assert!(request_header(None).contains("\n(not given)\n"));
}

/// The longest message a host may send still fits under the page cap,
/// even when every character is escaped.
#[test]
fn max_sign_message_fits_under_page_cap() {
    let msg = "\u{200b}".repeat(MAX_SIGN_MESSAGE_BYTES / 3);
    let (text, _) = sign_message_review(Chain::Eth, BtcFormat::Bip322, msg.as_bytes());
    let header = format!("WALLET REQUEST (USB)\nFrom (reported by host, unverified):\n{}\n\n", "W".repeat(MAX_ORIGIN_CHARS));
    let n = paginate("Wallet request", &badges_first(&header, &text)).len();
    assert!(n <= MAX_BRIDGE_PAGES, "{} pages", n);
}

// ---------------------------------------------------------------- finding 10

#[test]
fn objects_blob_length_overflow_is_an_error() {
    let mut b = vec![0xfc, 0xff, 0xff, 0xff];
    b.extend_from_slice(&[0; 8]);
    assert!(split_objects_blob(&b).is_err());
    let b = vec![0xff, 0xff, 0xff, 0xff, 1];
    assert!(split_objects_blob(&b).is_err());
}

#[test]
fn blob_put_offsets_beyond_usize_are_refused() {
    let body = json!({"v":2,"method":"blob_put","params":{"blob":"00".repeat(32),"offset":u64::MAX,"total":10,"data_b64":""}}).to_string();
    // On 64-bit hosts u64::MAX fits usize; the state machine then refuses it.
    match parse_request(body.as_bytes()) {
        Err(e) => assert_eq!(e, "bad_blob"),
        Ok(r) => match r.method {
            Method::BlobPut { name, offset, total, data } => {
                let mut st = BridgeState::new(1);
                assert!(s(st.blob_put(name, offset, total, &data)).contains("error"));
            }
            _ => panic!(),
        },
    }
}

// ---------------------------------------------------------------- fuzz smoke

fn mutate(r: &mut StdRng, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..r.gen_range(1..8) {
        match r.gen_range(0..4) {
            0 if !v.is_empty() => {
                let i = r.gen_range(0..v.len());
                v[i] = r.gen();
            }
            1 if !v.is_empty() => {
                let i = r.gen_range(0..v.len());
                v.truncate(i);
            }
            2 => {
                let i = r.gen_range(0..=v.len());
                v.insert(i, r.gen());
            }
            _ if !v.is_empty() => {
                let i = r.gen_range(0..v.len());
                let j = r.gen_range(i..v.len());
                let chunk = v[i..=j].to_vec();
                let k = r.gen_range(0..=v.len());
                for (n, x) in chunk.into_iter().enumerate() {
                    v.insert(k + n, x);
                }
            }
            _ => {}
        }
    }
    v
}

/// The reviewer's fuzzer, short: hostile inputs never panic the parsers.
#[test]
fn bridge_parsers_do_not_panic_on_mutated_input() {
    let psbt = Base64::decode_vec(include_str!("data/psbt/all_ours.b64").trim()).unwrap();
    let td = r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"}],"M":[{"name":"a","type":"uint8[2]"},{"name":"b","type":"N[]"},{"name":"c","type":"bytes"}],"N":[{"name":"x","type":"int256"},{"name":"y","type":"address"}]},"primaryType":"M","domain":{"name":"n","chainId":1},"message":{"a":[1,2],"b":[{"x":"-5","y":"0x1111111111111111111111111111111111111111"}],"c":"0x00"}}}}"#;
    for it in 0..4000u64 {
        let mut r = StdRng::seed_from_u64(it);
        match it % 3 {
            0 => {
                let _ = precheck_psbt(&mutate(&mut r, &psbt));
            }
            1 => {
                if let Ok(req) = parse_request(&mutate(&mut r, td.as_bytes())) {
                    if let Method::SignTypedData { typed } = req.method {
                        let _ = review_typed_data(&typed, &EthCtx { own: &[], now: None });
                    }
                }
            }
            _ => {
                let _ = split_objects_blob(&mutate(&mut r, &[2, 0, 0, 0, 1, 2, 0, 0, 0, 0]));
            }
        }
    }
}
