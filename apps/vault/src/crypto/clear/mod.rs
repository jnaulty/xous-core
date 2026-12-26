//! Clear signing: turn the exact bytes about to be signed into a review the
//! user can check on the device, instead of signing blind.
//!
//! Spec: `apps/vault/docs/clear-signing-spec.md` (phase 1 = built-in decoders).
//!
//! Rules every decoder follows (spec §0):
//! 1. Decode the bytes that get signed; host metadata never names anything.
//! 2. Value-moving fields (recipient, spender, amount, fee, coin types) are always shown and never truncated.
//! 3. Coverage is explicit: every review ends with Fully decoded / Generic view / BLIND.
//!
//! Everything here is pure (no Xous deps) so `crypto-tests` can include it.

pub mod abi;
pub mod chains;
pub mod digest;
pub mod eth_712;
pub mod eth_calls;
pub mod eth_tx;
pub mod pack;
pub mod policy;
pub mod sui_framework;
pub mod sui_objects;
pub mod sui_ptb;
pub mod tokens;
pub mod u256;
pub mod uniswap;

pub use u256::U256;

/// How much of the request the device understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Every field decoded with built-in (or pack) semantics.
    Full,
    /// Sui only: structure fully enumerated (every coin/object the tx can
    /// touch is listed), but the contract's meaning is unknown.
    Generic,
    /// The device cannot say what this does.
    Blind,
}

impl Coverage {
    pub fn label(&self) -> &'static str {
        match self {
            Coverage::Full => "Fully decoded",
            Coverage::Generic => "Generic view",
            Coverage::Blind => "BLIND (not decoded)",
        }
    }
}

/// Risk flags, rendered as "WARNING: TEXT" lines at the top of the first page
/// (informational ones as "Note: TEXT").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Badge {
    UnlimitedApproval,
    RecipientNotSelf,
    UnknownContract,
    UnknownToken,
    Upgradeable,
    /// Signature / approval stays valid for this many days.
    LongLived {
        days: u64,
    },
    SponsoredGas,
    UnknownChain(u64),
    ValueToContract,
    ZeroAddress,
    /// The recipient of a token transfer is the token contract itself.
    SelfIsContract,
    ExpiredDeadline,
    PartialDecode,
    /// Spends from an address the device does not recognise as yours.
    NotYourAccount,
    Irreversible,
    WholeGasCoin,
    /// A pack entry used here is past its validity (D3); None = clock unset.
    OldPack {
        days: Option<u64>,
    },
    /// The tx calls an older version of a protocol (D10).
    NewerVersion(String),
    /// A pack marks this call high-risk.
    HighRisk,
    /// A pack entry exists but did not match the call; shown generically.
    PackMismatch,
    /// A Uniswap v4 pool on the route runs a hook contract (custom code).
    HookContract,
    /// An approval inside a router call names a spender other than the router.
    ThirdPartySpender,
    /// An approval, or a signature that lets someone pull tokens, names a
    /// spender that is not in the device's table of known contracts
    /// (`tokens::is_known_spender`), whatever the amount.
    UnknownSpender,
    /// A swap whose guaranteed output is nothing, or too small to mean
    /// anything (`uniswap::is_dust`). Not a price check: the device has none.
    NoMinimumOut,
    /// A router call delivers swap output, or a share over 1%, to an address
    /// that is not this wallet's; or a call described by a pack names such an
    /// address as recipient.
    PaysThirdParty,
    /// A router call pays a small share (at most 1%) to a third party,
    /// e.g. an interface fee. Informational: it does not force typed "yes".
    Fee(String),
    /// A router call leaves funds in the router (no sweep or refund after
    /// them): anyone's next call can take them.
    FundsLeftInRouter,
    /// Third-party fees in one router call add up to more than 1% of an
    /// asset (each one alone may look small).
    FeesTotal(String),
    /// The network fee could reach an amount no ordinary transaction needs
    /// on this chain (the host/RPC chooses gas limit and fee caps, or the gas
    /// budget on Sui).
    HighFee(String),
    /// The network fee could be a large share of the ETH sent. Shown, but
    /// does not on its own force the typed confirmation (small sends on a
    /// busy chain legitimately hit it).
    FeeVsValue(String),
    /// A Hashi deposit request with no recipient: Hashi mints no hBTC.
    HashiNoRecipient,
    /// A Hashi deposit request that differs from the Bitcoin deposit this
    /// device signed for the same outpoint (what differs).
    HashiDepositMismatch(String),
    /// Sui: an object or coin leaves the account and the device cannot tell
    /// what it is, because the host did not supply its contents.
    UnidentifiedObject,
    /// An address alias to an address that is not on this device: whoever
    /// controls it can sign for (and empty) the account.
    AliasNotYours,
    /// An alias change that removes the account's own key: from then on only
    /// its aliases can sign for it.
    AliasDropsOwnKey,
    /// An address_alias call in a transaction that also does other things.
    AliasMixed,
}

impl Badge {
    pub fn text(&self) -> String {
        match self {
            Badge::UnlimitedApproval => "UNLIMITED APPROVAL".into(),
            Badge::RecipientNotSelf => "Recipient is not your account".into(),
            Badge::PaysThirdParty => "PAYS OUT TO AN ADDRESS THAT IS NOT YOURS".into(),
            Badge::UnknownContract => "UNKNOWN CONTRACT".into(),
            Badge::UnknownToken => "Unknown token (raw amount)".into(),
            Badge::Upgradeable => "Upgradeable contract".into(),
            Badge::LongLived { days } => format!("Valid for {} days", days),
            Badge::SponsoredGas => "Gas paid by someone else".into(),
            Badge::UnknownChain(id) => format!("Unknown chain id {}", id),
            Badge::ValueToContract => "Sends ETH to a contract".into(),
            Badge::ZeroAddress => "Recipient is the zero address".into(),
            Badge::SelfIsContract => "Recipient is the token contract".into(),
            Badge::ExpiredDeadline => "Deadline already passed".into(),
            Badge::PartialDecode => "Partly decoded".into(),
            Badge::NotYourAccount => "Owner is NOT your account".into(),
            Badge::Irreversible => "Irreversible".into(),
            Badge::WholeGasCoin => "Uses your ENTIRE gas coin".into(),
            Badge::OldPack { days: Some(d) } => {
                format!("OLD PACK: expired {} days ago, labels may be out of date", d)
            }
            Badge::OldPack { days: None } => {
                "OLD PACK: device clock not set, labels may be out of date".into()
            }
            Badge::NewerVersion(p) => format!("Newer version of {} exists", p),
            Badge::HighRisk => "HIGH RISK (per pack)".into(),
            Badge::PackMismatch => "Pack entry does not match call".into(),
            Badge::HookContract => "Pool runs a hook contract".into(),
            Badge::ThirdPartySpender => "Approves a spender other than the router".into(),
            Badge::UnknownSpender => "SPENDER IS NOT A CONTRACT THIS DEVICE KNOWS".into(),
            Badge::NoMinimumOut => "NO REAL MINIMUM: you could get nothing for this swap".into(),
            Badge::UnidentifiedObject => "SENDS AN OBJECT THIS DEVICE COULD NOT IDENTIFY".into(),
            Badge::Fee(pct) => format!("Pays a {} fee to a third party", pct),
            Badge::FundsLeftInRouter => "LEAVES FUNDS IN THE ROUTER: anyone can take them".into(),
            Badge::FeesTotal(pct) => format!("Fees to third parties total up to {}", pct),
            Badge::HighFee(amount) => format!("HIGH NETWORK FEE: up to {}", amount),
            Badge::FeeVsValue(pct) => format!("Network fee can be up to {} of the amount sent", pct),
            Badge::HashiNoRecipient => "NO hBTC MINTED: the deposit names no recipient".into(),
            Badge::HashiDepositMismatch(why) => format!("DEPOSIT DIFFERS FROM THE BTC YOU SENT: {}", why),
            Badge::AliasNotYours => "GIVES CONTROL OF THIS ACCOUNT TO ANOTHER KEY".into(),
            Badge::AliasMixed => "ACCOUNT SIGNER CHANGE MIXED WITH OTHER COMMANDS".into(),
            Badge::AliasDropsOwnKey => "Retires this account's own key".into(),
        }
    }

    /// Badges that force a typed confirmation even on a fully decoded review.
    ///
    /// Only `Fee` / `FeeVsValue` are informational. `RecipientNotSelf` must
    /// stay a warning: from 2026-12-09 to 2026-12-24 it was not, and draining
    /// sends (all but a little of the gas coin, objects the host left
    /// unverified) then carried no other badge and needed only yes/no.
    pub fn is_warning(&self) -> bool { !matches!(self, Badge::Fee(_) | Badge::FeeVsValue(_)) }

    /// Display order: most dangerous first.
    fn severity(&self) -> u8 {
        match self {
            Badge::UnlimitedApproval
            | Badge::NotYourAccount
            | Badge::WholeGasCoin
            | Badge::ZeroAddress
            | Badge::HighRisk
            | Badge::OldPack { .. }
            | Badge::ThirdPartySpender
            | Badge::UnknownSpender
            | Badge::NoMinimumOut
            | Badge::UnidentifiedObject
            | Badge::FundsLeftInRouter
            | Badge::HighFee(_)
            | Badge::HashiNoRecipient
            | Badge::HashiDepositMismatch(_)
            | Badge::AliasNotYours
            | Badge::AliasMixed
            | Badge::PaysThirdParty => 0,
            Badge::UnknownContract
            | Badge::RecipientNotSelf
            | Badge::SelfIsContract
            | Badge::ValueToContract
            | Badge::HookContract
            | Badge::FeesTotal(_)
            | Badge::FeeVsValue(_)
            | Badge::AliasDropsOwnKey => 1,
            Badge::LongLived { .. }
            | Badge::ExpiredDeadline
            | Badge::Irreversible
            | Badge::UnknownChain(_)
            | Badge::NewerVersion(_)
            | Badge::PackMismatch => 2,
            Badge::PartialDecode | Badge::UnknownToken | Badge::SponsoredGas | Badge::Fee(_) => 3,
            Badge::Upgradeable => 4,
        }
    }
}

/// One labelled value on a review screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    pub value: String,
}

impl Field {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Field { label: label.into(), value: value.into() }
    }
}

/// A complete pre-signing review. `render()` turns it into text for
/// `display::paginate`, which guarantees nothing is cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// e.g. "Approve token".
    pub title: String,
    /// e.g. "Ethereum (chain 1)".
    pub chain: String,
    pub badges: Vec<Badge>,
    /// One per call / PTB command: (heading, fields). Empty heading = none.
    pub sections: Vec<(String, Vec<Field>)>,
    pub fee: Vec<Field>,
    pub coverage: Coverage,
    /// Signing hash and blind-sign digests (shown last, never truncated).
    pub digests: Vec<Field>,
}

impl Review {
    pub fn new(title: impl Into<String>, chain: impl Into<String>) -> Self {
        Review {
            title: title.into(),
            chain: chain.into(),
            badges: Vec::new(),
            sections: Vec::new(),
            fee: Vec::new(),
            coverage: Coverage::Full,
            digests: Vec::new(),
        }
    }

    pub fn badge(&mut self, b: Badge) {
        if !self.badges.contains(&b) {
            self.badges.push(b);
        }
    }

    /// Typed confirmation needed (vs a plain yes/no)?
    pub fn needs_typed_confirm(&self) -> bool {
        self.coverage != Coverage::Full || self.badges.iter().any(|b| b.is_warning())
    }
}

/// Render a field: short single-line values share the label's line; long or
/// multi-line ones (addresses, hashes, lists) go on their own lines so they
/// wrap at a predictable place.
///
/// A label is always one line: control characters in it (a newline from a
/// host-chosen name would start a fake review line) are shown escaped.
/// Values from the host must be escaped by the reviewer that builds them
/// (see `display::escape_text`); device-written values may span lines.
fn push_field(out: &mut String, f: &Field) {
    use crate::crypto::display::line_px;
    let label: std::borrow::Cow<str> = if f.label.chars().any(|c| c.is_control()) {
        crate::crypto::display::escape_text(&f.label, false).into()
    } else {
        f.label.as_str().into()
    };
    if label.is_empty() {
        out.push_str(&f.value);
    } else if !f.value.contains('\n')
        && label.chars().count() + 2 + f.value.chars().count() <= crate::crypto::display::WRAP_CHARS
        // A shared line must not wrap: its second row would be host text at
        // the start of a row.
        && line_px(&label) + line_px(": ") + line_px(&f.value) <= crate::crypto::display::TEXT_WIDTH_PX
    {
        out.push_str(&label);
        out.push_str(": ");
        out.push_str(&f.value);
    } else {
        out.push_str(&label);
        out.push_str(":\n");
        out.push_str(&f.value);
    }
    out.push('\n');
}

/// Review text, in the order the spec fixes: badges, chain, sections, fee,
/// coverage, digests. The title is the page header (passed to paginate).
pub fn render(r: &Review) -> String {
    let mut out = String::new();
    let mut badges: Vec<&Badge> = r.badges.iter().collect();
    badges.sort_by_key(|b| b.severity());
    for b in badges {
        // Informational badges (no typed confirmation) get a plain marker.
        out.push_str(if b.is_warning() { "WARNING: " } else { "Note: " });
        out.push_str(&b.text());
        out.push('\n');
    }
    out.push_str(&r.chain);
    out.push('\n');
    for (heading, fields) in &r.sections {
        if !heading.is_empty() {
            out.push_str(heading);
            out.push('\n');
        }
        for f in fields {
            push_field(&mut out, f);
        }
    }
    for f in &r.fee {
        push_field(&mut out, f);
    }
    // Never "Fully decoded" under a "Partly decoded" warning.
    out.push_str(match r.coverage {
        Coverage::Full if r.badges.contains(&Badge::PartialDecode) => "Partly decoded (see the warning)",
        c => c.label(),
    });
    out.push('\n');
    for f in &r.digests {
        push_field(&mut out, f);
    }
    out
}

/// Paginated review pages, ready for `show_paged`-style display.
pub fn pages(r: &Review) -> Vec<String> { crate::crypto::display::paginate(&r.title, &render(r)) }

/// Format a UNIX timestamp (seconds) as "YYYY-MM-DD HH:MM UTC" without any
/// date library (civil-from-days, Howard Hinnant's algorithm).
pub fn format_utc(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", y, m, d, secs / 3600, (secs % 3600) / 60)
}

#[cfg(test)]
mod render_tests {
    use super::*;

    #[test]
    fn partly_decoded_never_ends_with_fully_decoded() {
        let mut r = Review::new("t", "c");
        assert!(render(&r).contains("Fully decoded\n"));
        r.badge(Badge::PartialDecode);
        let t = render(&r);
        assert!(t.starts_with("WARNING: Partly decoded\n"));
        assert!(!t.contains("Fully decoded"), "{}", t);
        assert!(t.contains("Partly decoded (see the warning)\n"));
    }
}
