//! Sui programmable-transaction analyzer (spec §1.5.1–1.5.4).
//!
//! API:
//! ```ignore
//! let review = review_sui_tx(&tx_bcs, &objects_bcs, &SuiContext::new(&cached))?;
//! let pages = clear::pages(&review);
//! ```
//! - `tx_bcs`: the exact `TransactionData` BCS that will be signed. It must decode as a
//!   `ProgrammableTransaction` and re-encode byte-for-byte.
//! - `objects_bcs`: optional host-supplied `Object` BCS for owned / receiving inputs and gas coins; each is
//!   verified against the tx's `ObjectReference` digest (`sui_objects`), mismatch = hard error.
//! - `own_addresses`: the cached public addresses of this wallet (owner decision D6), used for "you" /
//!   `NotYourAccount` / `RecipientNotSelf`.
//!
//! Coin flow is tracked symbolically per `Argument`: every coin, balance,
//! withdrawal and object the tx can touch is followed through the commands,
//! and whatever ends up with someone else (or inside an unknown contract)
//! is summed per coin type in the final "Leaving your account" section.
//! Amounts are exact when every input was verified and every split amount is
//! a literal; otherwise the total is shown as ">= X" with "up to entire coin
//! 0x…" lines for the open-ended parts.
//!
//! Coverage: Publish / Upgrade → Blind; any MoveCall the device has no
//! decoder for (including undecoded framework functions) → Generic (the
//! structure is still fully enumerated, spec §1.5.2, D13); otherwise Full.

use std::collections::BTreeMap;
use std::convert::{TryFrom, TryInto};

use sui_sdk_types::{
    Address, Argument, Command, Digest, Identifier, Input, MoveCall, ObjectReference,
    ProgrammableTransaction, StructTag, Transaction, TransactionExpiration, TransactionKind, TypeTag,
    WithdrawFrom,
};

use super::pack::{
    self, Binding, EntryBody, Format, Freshness, MoveValue, PackLookup, ParamType, RefKind, Role, StoredEntry,
};
use super::sui_framework::{self as fw, Fw, P};
use super::sui_objects::{self, VerifiedObject};
use super::{Badge, Coverage, Field, Review, U256, tokens};

/// Refuse PTBs with more commands than this (spec §1.8).
pub const MAX_COMMANDS: usize = 64;
/// Refuse reviews longer than this many pages (spec §1.8).
pub const MAX_PAGES: usize = 30;

/// Gas budget (MIST) above which the review carries `Badge::HighFee`: 1 SUI.
/// The budget is the most the network can take as fee, and the host picks it
/// and the gas price. Chosen like the Ethereum ceiling
/// (`eth_tx::high_fee_ceiling_wei`): well above ordinary use, low enough that
/// it cannot take much. Sends, stakes, swaps and lending calls cost
/// 0.001-0.1 SUI; the budgets of the recorded mainnet transactions in
/// crypto-tests are all at most a tenth of this. The network itself allows
/// 50 SUI.
pub const HIGH_GAS_BUDGET_MIST: u64 = 1_000_000_000;

/// Genesis checkpoint digest = chain identifier, as `ValidDuring.chain`
/// carries it. Checked 2026-11-30 with GraphQL `chainIdentifier` and
/// `checkpoint(sequenceNumber: 0) { digest }`:
/// mainnet `4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S` (short id 35834a8a).
pub const MAINNET_CHAIN_ID: [u8; 32] = [
    0x35, 0x83, 0x4a, 0x8a, 0xc1, 0x7c, 0xa4, 0x8f, 0xb1, 0x4a, 0xc8, 0xf9, 0x9c, 0x17, 0xc9, 0x87, 0x47,
    0xe9, 0x5d, 0xd0, 0x72, 0x94, 0xae, 0x41, 0xa4, 0x6b, 0x38, 0x22, 0x46, 0xa4, 0x49, 0x9b,
];
/// testnet `69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD` (short id 4c78adac).
pub const TESTNET_CHAIN_ID: [u8; 32] = [
    0x4c, 0x78, 0xad, 0xac, 0xf2, 0xa2, 0xf5, 0xad, 0x80, 0xf2, 0x7e, 0xd7, 0xd5, 0x4a, 0xa6, 0x9d, 0x3a,
    0x78, 0xf1, 0xca, 0x67, 0xfd, 0xef, 0x9e, 0xcf, 0x57, 0x54, 0xf5, 0xb8, 0xbb, 0x77, 0xb0,
];

pub struct SuiContext<'a> {
    /// Cached public Sui addresses of this wallet; index = account number.
    pub own_addresses: &'a [Address],
    /// Cached BTC addresses of this wallet (Hashi withdrawals to "you").
    pub own_btc: &'a [String],
    /// Installed display packs (spec §2).
    pub packs: &'a dyn PackLookup,
    /// Device clock (unix seconds), None if unset; pack age (D3).
    pub now: Option<u64>,
    /// Hashi deposits this device signed on Bitcoin: a Sui deposit request
    /// naming one of these outpoints is checked against it.
    pub hashi_deposits: &'a [crate::crypto::btc::hashi::DepositRecord],
    /// This device's Sui ML-DSA-65 (post-quantum) addresses: an address alias
    /// to one of them keeps the account under this device's control.
    pub own_pq: &'a [Address],
}

static NO_PACKS: pack::NoPacks = pack::NoPacks;

impl<'a> SuiContext<'a> {
    /// No packs, no BTC addresses, clock unknown.
    pub fn new(own_addresses: &'a [Address]) -> Self {
        SuiContext {
            own_addresses,
            own_btc: &[],
            packs: &NO_PACKS,
            now: None,
            hashi_deposits: &[],
            own_pq: &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuiClearError {
    /// Bytes don't decode, trailing bytes, bad argument index, or
    /// `Malformed("non_canonical")` when re-encoding differs.
    Malformed(String),
    /// Not a `ProgrammableTransaction` (system tx kinds are never signed).
    NotProgrammable,
    /// More than `MAX_COMMANDS` commands or more than `MAX_PAGES` pages.
    TooComplex,
    /// Host object failed verification against the tx.
    ObjectMismatch(String),
}

impl SuiClearError {
    /// Bridge error code (spec §1.7).
    pub fn code(&self) -> &'static str {
        match self {
            SuiClearError::Malformed(m) if m == "non_canonical" => "non_canonical",
            SuiClearError::Malformed(_) => "malformed",
            SuiClearError::NotProgrammable => "unsupported_tx_kind",
            SuiClearError::TooComplex => "too_complex",
            SuiClearError::ObjectMismatch(_) => "object_mismatch",
        }
    }
}

impl std::fmt::Display for SuiClearError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SuiClearError::Malformed(m) => write!(f, "malformed Sui transaction: {}", m),
            SuiClearError::NotProgrammable => write!(f, "only programmable Sui transactions can be signed"),
            SuiClearError::TooComplex => write!(f, "transaction too complex to review"),
            SuiClearError::ObjectMismatch(m) => write!(f, "object mismatch: {}", m),
        }
    }
}

/// Decode `TransactionData` BCS and insist on canonical encoding.
pub fn decode_tx(tx_bcs: &[u8]) -> Result<Transaction, SuiClearError> {
    let tx: Transaction = bcs::from_bytes(tx_bcs).map_err(|e| SuiClearError::Malformed(format!("{}", e)))?;
    let again = bcs::to_bytes(&tx).map_err(|e| SuiClearError::Malformed(format!("{}", e)))?;
    if again != tx_bcs {
        return Err(SuiClearError::Malformed("non_canonical".into()));
    }
    Ok(tx)
}

/// Build the review for a Sui transaction. See the module docs.
/// A pack entry describing Hashi's `utxo::utxo(UtxoId, u64, Option<address>)`.
fn is_hashi_utxo(protocol: &str, m: &MoveCall, params: &[ParamType]) -> bool {
    protocol == "Hashi"
        && m.module.as_str() == "utxo"
        && m.function.as_str() == "utxo"
        && matches!(params, [ParamType::MoveStruct { type_tag, .. }, ParamType::MoveU64, ParamType::MoveOption(o)]
            if type_tag.ends_with("::utxo::UtxoId") && **o == ParamType::MoveAddress)
}

pub fn review_sui_tx(
    tx_bcs: &[u8],
    objects_bcs: &[Vec<u8>],
    ctx: &SuiContext,
) -> Result<Review, SuiClearError> {
    let tx = decode_tx(tx_bcs)?;
    let ptb = match &tx.kind {
        TransactionKind::ProgrammableTransaction(p) => p,
        _ => return Err(SuiClearError::NotProgrammable),
    };
    if ptb.commands.len() > MAX_COMMANDS {
        return Err(SuiClearError::TooComplex);
    }
    validate_arguments(ptb)?;

    let mut refs: Vec<ObjectReference> = tx.gas_payment.objects.clone();
    for i in &ptb.inputs {
        match i {
            Input::ImmutableOrOwned(r) | Input::Receiving(r) => refs.push(r.clone()),
            _ => {}
        }
    }
    let verified = sui_objects::verify_objects(&refs, objects_bcs)?;

    let mut a = Analyzer::new(&tx, ptb, &verified, ctx);
    a.run();
    let review = a.finish();
    if super::pages(&review).len() > MAX_PAGES {
        return Err(SuiClearError::TooComplex);
    }
    Ok(review)
}

/// Every `Input(i)` must exist and every `Result(i)` must name an earlier command.
fn validate_arguments(ptb: &ProgrammableTransaction) -> Result<(), SuiClearError> {
    let n_inputs = ptb.inputs.len();
    for (k, c) in ptb.commands.iter().enumerate() {
        for arg in command_args(c) {
            let ok = match arg {
                Argument::Gas => true,
                Argument::Input(i) => (i as usize) < n_inputs,
                Argument::Result(i) | Argument::NestedResult(i, _) => (i as usize) < k,
            };
            if !ok {
                return Err(SuiClearError::Malformed(format!("command {} has an invalid argument", k)));
            }
        }
    }
    Ok(())
}

fn command_args(c: &Command) -> Vec<Argument> {
    match c {
        Command::MoveCall(m) => m.arguments.clone(),
        Command::TransferObjects(t) => {
            let mut v = t.objects.clone();
            v.push(t.address);
            v
        }
        Command::SplitCoins(s) => {
            let mut v = vec![s.coin];
            v.extend(s.amounts.iter().cloned());
            v
        }
        Command::MergeCoins(m) => {
            let mut v = vec![m.coin];
            v.extend(m.coins_to_merge.iter().cloned());
            v
        }
        Command::MakeMoveVector(m) => m.elements.clone(),
        Command::Upgrade(u) => vec![u.ticket],
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers

fn sui_type() -> TypeTag { TypeTag::Struct(Box::new(StructTag::sui())) }

/// Type tag with the framework addresses 0x1/0x2/0x3 written short (they are
/// fixed system addresses, so this is not truncation); every other address
/// in full.
pub fn fmt_type(t: &TypeTag) -> String {
    match t {
        TypeTag::Vector(inner) => format!("vector<{}>", fmt_type(inner)),
        TypeTag::Struct(s) => fmt_struct(s),
        other => other.to_string(),
    }
}

pub fn fmt_struct(s: &StructTag) -> String {
    let mut out = format!("{}::{}::{}", fmt_pkg(s.address()), s.module(), s.name());
    if !s.type_params().is_empty() {
        let params: Vec<String> = s.type_params().iter().map(fmt_type).collect();
        out.push('<');
        out.push_str(&params.join(", "));
        out.push('>');
    }
    out
}

fn fmt_pkg(a: &Address) -> String {
    match fw::framework_pkg(a) {
        Some(n) => format!("0x{}", n),
        None => a.to_string(),
    }
}

fn token(t: &TypeTag) -> Option<&'static tokens::SuiToken> {
    match t {
        TypeTag::Struct(_) => tokens::sui_token(&t.to_string()),
        _ => None,
    }
}

/// A coin type whose symbol a review used.
#[derive(Debug, Clone)]
struct SeenToken {
    symbol: String,
    decimals: u8,
    coin_type: String,
    /// From a display pack (not the built-in list).
    pack: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Amt {
    Exact(u64),
    /// At most this much (e.g. the whole gas coin).
    UpTo(u64),
    Unknown,
}

impl Amt {
    fn plus(self, o: Amt) -> Amt {
        match (self, o) {
            (Amt::Exact(a), Amt::Exact(b)) => a.checked_add(b).map(Amt::Exact).unwrap_or(Amt::Unknown),
            (Amt::Exact(a), Amt::UpTo(b)) | (Amt::UpTo(a), Amt::Exact(b)) | (Amt::UpTo(a), Amt::UpTo(b)) => {
                a.checked_add(b).map(Amt::UpTo).unwrap_or(Amt::Unknown)
            }
            _ => Amt::Unknown,
        }
    }

    fn minus(self, x: Option<u64>) -> Amt {
        match (self, x) {
            (Amt::Exact(a), Some(b)) => Amt::Exact(a.saturating_sub(b)),
            (Amt::UpTo(a), Some(b)) => Amt::UpTo(a.saturating_sub(b)),
            (Amt::Exact(a), None) | (Amt::UpTo(a), None) => Amt::UpTo(a),
            (Amt::Unknown, _) => Amt::Unknown,
        }
    }
}

fn units(v: u64, decimals: u8) -> String { U256::from_u128(v as u128).format_units(decimals) }

// ---------------------------------------------------------------------------
// Symbolic values

#[derive(Debug, Clone)]
enum Kind {
    /// `ty` None: type not known on the device (unverified input).
    Coin {
        ty: Option<TypeTag>,
        amt: Amt,
    },
    Balance {
        ty: Option<TypeTag>,
        amt: Amt,
    },
    Withdrawal {
        ty: TypeTag,
        amt: u64,
    },
    Staked {
        principal: Option<u64>,
    },
    Object {
        ty: Option<StructTag>,
    },
    Pure(Vec<u8>),
    Shared {
        id: Address,
        mutable: bool,
    },
    Receiving(Address),
    Vector(Vec<Val>),
    /// Built by a pack `Constructor` call: tag + formatted fields, the
    /// first integer argument (for `Format::TaggedAmount`), and the decoded
    /// pure arguments (None for objects), for checks that need raw values.
    Tagged {
        tag: String,
        lines: Vec<String>,
        amount: Option<u64>,
        args: Vec<Option<MoveValue>>,
    },
    /// `0x1::option::Option<T>` built in the PTB (None inside = empty).
    Opt(Option<Box<Val>>),
    /// Result of a call the device does not understand.
    Unknown,
}

#[derive(Debug, Clone)]
struct Val {
    kind: Kind,
    /// Short name: "Gas coin", "Coin", "#2.0", "Object".
    name: String,
    id: Option<Address>,
    verified: bool,
    gas: bool,
    /// Owned input of the sender (an object the user holds).
    owned_input: bool,
    /// How much of its value was already counted as leaving (a
    /// FundsWithdrawal is counted when the input is read). An amount, not a
    /// flag: merging other funds into a withdrawn coin must not hide them,
    /// and splitting one shares the credit out instead of copying it.
    counted: u64,
    /// Returned by a call of this pack protocol (a non-coin object the
    /// protocol made in this transaction; giving it back is not a loss).
    origin: Option<String>,
    /// Holds, or was made from, an owned object whose contents the host did
    /// not supply. It follows the value through splits, merges and
    /// conversions, so that these cannot launder it.
    unseen: bool,
}

impl Val {
    fn new(kind: Kind, name: impl Into<String>) -> Val {
        Val {
            kind,
            name: name.into(),
            id: None,
            verified: false,
            gas: false,
            owned_input: false,
            counted: 0,
            origin: None,
            unseen: false,
        }
    }

    /// If this leaves the account, does the device not know what leaves?
    /// Either the coin type is unknown, or the value hangs on an object the
    /// device has not seen. (Computed amounts of known origin, such as stake
    /// rewards, are not meant: they are shown as "up to entire ...".)
    fn unidentified(&self) -> bool {
        match &self.kind {
            Kind::Coin { ty, amt } | Kind::Balance { ty, amt } => {
                ty.is_none() || (self.unseen && *amt == Amt::Unknown)
            }
            Kind::Staked { principal } => self.unseen && principal.is_none(),
            Kind::Object { .. } | Kind::Unknown => self.unseen,
            _ => false,
        }
    }

    fn holds_value(&self) -> bool {
        match &self.kind {
            Kind::Pure(_) | Kind::Shared { .. } | Kind::Receiving(_) | Kind::Tagged { .. } => false,
            Kind::Vector(v) => v.iter().any(|x| x.holds_value()),
            Kind::Opt(o) => o.as_ref().map(|x| x.holds_value()).unwrap_or(false),
            _ => true,
        }
    }

    /// A mutable shared input, or one inside a vector / option. Party
    /// (consensus-address-owned) objects arrive as shared inputs, so one
    /// passed by value may be the user's own object leaving.
    fn has_mut_shared(&self) -> bool {
        match &self.kind {
            Kind::Shared { mutable, .. } => *mutable,
            Kind::Vector(v) => v.iter().any(|x| x.has_mut_shared()),
            Kind::Opt(o) => o.as_ref().map(|x| x.has_mut_shared()).unwrap_or(false),
            _ => false,
        }
    }

    /// Holds a coin, balance or stake (also inside a vector / option).
    fn has_coin(&self) -> bool {
        match &self.kind {
            Kind::Coin { .. } | Kind::Balance { .. } | Kind::Staked { .. } => true,
            Kind::Vector(v) => v.iter().any(|x| x.has_coin()),
            Kind::Opt(o) => o.as_ref().map(|x| x.has_coin()).unwrap_or(false),
            _ => false,
        }
    }
}

/// Move up to `part` of the already-counted credit out of `credit` (for a
/// coin split off a credited one). An unknown part takes none: losing
/// credit only over-reports, duplicating it would under-report.
fn split_credit(credit: &mut u64, part: Amt) -> u64 {
    match part {
        Amt::Exact(v) => {
            let c = v.min(*credit);
            *credit -= c;
            c
        }
        _ => 0,
    }
}

/// `amt` less what was already counted.
fn uncounted(amt: Amt, counted: u64) -> Amt {
    match amt {
        Amt::Exact(v) => Amt::Exact(v.saturating_sub(counted)),
        Amt::UpTo(v) => Amt::UpTo(v.saturating_sub(counted)),
        Amt::Unknown => Amt::Unknown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Gas,
    Input(u16),
    Res(u16, u16),
}

/// Something that leaves the sender's control.
#[derive(Debug, Clone)]
struct Out {
    /// Coin type for coins / balances; None for objects or unknown types.
    ty: Option<TypeTag>,
    amt: Amt,
    coinlike: bool,
    /// What it is, for "up to entire …" / object lines.
    what: String,
    /// Part of `amt` already counted elsewhere (a withdrawal).
    counted: u64,
}

struct Analyzer<'a> {
    tx: &'a Transaction,
    ptb: &'a ProgrammableTransaction,
    verified: &'a BTreeMap<Address, VerifiedObject>,
    own: &'a [Address],
    vals: BTreeMap<Slot, Val>,
    /// Known result counts per command (None = unknown call).
    res_count: Vec<Option<u16>>,
    /// What each unknown call is, for naming its results.
    call_names: Vec<String>,
    review: Review,
    header: Vec<String>,
    outs: Vec<Out>,
    staked: Amt,
    staked_any: bool,
    /// Verified gas balance before any command (None = not verified).
    gas_total: Option<u64>,
    coverage: Coverage,
    tokens_seen: Vec<SeenToken>,
    own_btc: &'a [String],
    packs: &'a dyn PackLookup,
    now: Option<u64>,
    hashi_deposits: &'a [crate::crypto::btc::hashi::DepositRecord],
    own_pq: &'a [Address],
    /// Something the device could not identify leaves the account.
    unidentified: bool,
    /// The PTB calls a function the device has no decoder for.
    unknown_call: bool,
}

impl<'a> Analyzer<'a> {
    fn new(
        tx: &'a Transaction,
        ptb: &'a ProgrammableTransaction,
        verified: &'a BTreeMap<Address, VerifiedObject>,
        ctx: &'a SuiContext,
    ) -> Self {
        Analyzer {
            tx,
            ptb,
            verified,
            own: ctx.own_addresses,
            vals: BTreeMap::new(),
            res_count: Vec::new(),
            call_names: Vec::new(),
            review: Review::new("Sui transaction", ""),
            header: Vec::new(),
            outs: Vec::new(),
            staked: Amt::Exact(0),
            staked_any: false,
            gas_total: None,
            coverage: Coverage::Full,
            tokens_seen: Vec::new(),
            own_btc: ctx.own_btc,
            packs: ctx.packs,
            now: ctx.now,
            hashi_deposits: ctx.hashi_deposits,
            own_pq: ctx.own_pq,
            unidentified: false,
            unknown_call: false,
        }
    }

    // --- identity -------------------------------------------------------

    fn is_own(&self, a: &Address) -> bool { self.own.contains(a) }

    /// "your account" / "your post-quantum account" for own addresses. No
    /// number: the cached list spans every wallet on the device, so a
    /// position in it would not match the account number shown elsewhere
    /// (e.g. "Account 0" in the extension).
    fn own_label(&self, a: &Address) -> &'static str {
        if self.own_pq.contains(a) { "your post-quantum account" } else { "your account" }
    }

    /// "you" for the sender itself; for any other address of this device
    /// "you (another account)" (or "you (post-quantum account)") and the full
    /// address, so the user can tell which one; else the full address.
    fn who_lines(&self, a: &Address) -> Vec<String> {
        if !self.is_own(a) {
            return vec![a.to_string()];
        }
        let label = if self.own_pq.contains(a) {
            "you (post-quantum account)"
        } else if *a == self.tx.sender {
            "you"
        } else {
            "you (another account)"
        };
        if *a == self.tx.sender { vec![label.into()] } else { vec![label.into(), a.to_string()] }
    }

    /// `who_lines` inside a sentence.
    fn who(&self, a: &Address) -> String { self.who_lines(a).join(" ") }

    // --- amounts ----------------------------------------------------------

    /// Symbol and decimals of a coin type: built-in list first, then a pack
    /// Token entry (which cannot shadow a built-in one).
    fn tok(&mut self, t: &TypeTag) -> Option<SeenToken> {
        if let Some(b) = token(t) {
            return Some(SeenToken {
                symbol: b.symbol.to_string(),
                decimals: b.decimals,
                coin_type: b.coin_type.to_string(),
                pack: false,
            });
        }
        if !matches!(t, TypeTag::Struct(_)) {
            return None;
        }
        let coin_type = t.to_string();
        let se = self.pack_entry(&Binding::SuiCoin { coin_type: coin_type.clone() })?;
        match se.entry.body {
            EntryBody::Token { symbol, decimals, .. } => {
                Some(SeenToken { symbol, decimals, coin_type, pack: true })
            }
            _ => None,
        }
    }

    fn note_token(&mut self, t: &TypeTag) {
        match self.tok(t) {
            Some(tok) => {
                if !self.tokens_seen.iter().any(|x| x.coin_type == tok.coin_type) {
                    self.tokens_seen.push(tok);
                }
            }
            None => self.review.badge(Badge::UnknownToken),
        }
    }

    /// "12.5 SUI", "up to 3 SUI", "? USDC", "1234 units of 0x…::m::T".
    fn amount(&mut self, ty: &Option<TypeTag>, amt: Amt) -> String {
        let (num, unit) = match ty {
            Some(t) => {
                self.note_token(t);
                match self.tok(t) {
                    Some(tok) => (
                        match amt {
                            Amt::Exact(v) => units(v, tok.decimals),
                            Amt::UpTo(v) => format!("up to {}", units(v, tok.decimals)),
                            Amt::Unknown => "?".into(),
                        },
                        tok.symbol,
                    ),
                    None => (raw_amt(amt), format!("units of {}", fmt_type(t))),
                }
            }
            None => (raw_amt(amt), "units (coin type not verified)".into()),
        };
        format!("{} {}", num, unit)
    }

    /// Lines describing a value (first line short, then the object id).
    fn describe(&mut self, v: &Val) -> Vec<String> {
        let tag = if v.id.is_some() && !v.gas {
            if v.verified { " [verified]" } else { " [unverified]" }
        } else {
            ""
        };
        let mut lines = match &v.kind {
            Kind::Coin { ty, amt } => {
                if ty.is_none() && *amt == Amt::Unknown {
                    vec![format!("{}{}", v.name, tag)]
                } else {
                    let a = self.amount(ty, *amt);
                    vec![format!("{}{}: {}", v.name, tag, a)]
                }
            }
            Kind::Balance { ty, amt } => {
                let a = self.amount(ty, *amt);
                vec![format!("{} (balance): {}", v.name, a)]
            }
            Kind::Withdrawal { ty, amt } => {
                let a = self.amount(&Some(ty.clone()), Amt::Exact(*amt));
                vec![format!("{} (withdrawal): {}", v.name, a)]
            }
            Kind::Staked { principal } => match principal {
                Some(p) => vec![format!("{}{}: StakedSui, principal {} SUI", v.name, tag, units(*p, 9))],
                None => vec![format!("{}{}: StakedSui", v.name, tag)],
            },
            Kind::Object { ty } => match ty {
                Some(t) => vec![format!("{}{}:", v.name, tag), fmt_struct(t)],
                None => vec![format!("{}{}", v.name, tag)],
            },
            Kind::Pure(b) => vec![format!("pure ({} bytes): {}", b.len(), hex::encode(b))],
            Kind::Shared { id, mutable } => {
                let m = if *mutable { "MUTABLE" } else { "read-only" };
                match (fw::system_object_name(id), self.pack_name(id)) {
                    (Some(n), _) => vec![format!("Shared {} {} ({})", fmt_pkg_short(id), n, m)],
                    (None, Some(n)) => vec![format!("Shared {} [pack] ({})", n, m), id.to_string()],
                    (None, None) => vec![format!("Shared, {}", m), id.to_string()],
                }
            }
            Kind::Tagged { tag, lines, .. } => {
                let mut l = vec![format!("{} ({})", tag, v.name)];
                l.extend(lines.iter().cloned());
                l
            }
            Kind::Opt(None) => vec![format!("none ({})", v.name)],
            Kind::Opt(Some(inner)) => {
                let inner = (**inner).clone();
                let mut l = vec![format!("some ({}):", v.name)];
                for x in self.describe(&inner) {
                    l.push(format!("  {}", x));
                }
                l
            }
            Kind::Receiving(id) => vec!["Receiving".into(), id.to_string()],
            Kind::Vector(items) => {
                let mut l = vec![format!("vector of {}:", items.len())];
                let items = items.clone();
                for it in &items {
                    for x in self.describe(it) {
                        l.push(format!("  {}", x));
                    }
                }
                l
            }
            Kind::Unknown => vec![format!("{} (contents unknown)", v.name)],
        };
        if let Some(id) = v.id {
            if !matches!(v.kind, Kind::Shared { .. } | Kind::Receiving(_)) {
                lines.push(id.to_string());
            }
        }
        lines
    }

    // --- values -----------------------------------------------------------

    fn slots(&self, arg: Argument) -> Vec<Slot> {
        match arg {
            Argument::Gas => vec![Slot::Gas],
            Argument::Input(i) => vec![Slot::Input(i)],
            Argument::NestedResult(i, j) => vec![Slot::Res(i, j)],
            Argument::Result(i) => match self.res_count.get(i as usize).cloned().flatten() {
                Some(n) if n != 1 => (0..n).map(|j| Slot::Res(i, j)).collect(),
                _ => vec![Slot::Res(i, 0)],
            },
        }
    }

    fn get_slot(&self, s: Slot) -> Val {
        if let Some(v) = self.vals.get(&s) {
            return v.clone();
        }
        match s {
            Slot::Res(i, j) => {
                let from = self.call_names.get(i as usize).cloned().unwrap_or_default();
                let mut v = Val::new(Kind::Unknown, format!("#{}.{}", i + 1, j));
                if !from.is_empty() {
                    v.name = format!("#{}.{} from {}", i + 1, j, from);
                }
                v
            }
            _ => Val::new(Kind::Unknown, "?"),
        }
    }

    /// The value an argument denotes (a vector if `Result(i)` has several).
    fn get(&self, arg: Argument) -> Val {
        let s = self.slots(arg);
        if s.len() == 1 {
            self.get_slot(s[0])
        } else {
            Val::new(Kind::Vector(s.iter().map(|x| self.get_slot(*x)).collect()), format!("{:?}", arg))
        }
    }

    fn set(&mut self, arg: Argument, v: Val) {
        let s = self.slots(arg);
        if s.len() == 1 {
            self.vals.insert(s[0], v);
        }
    }

    /// Consumed by value. Pure inputs are copyable; shared stays.
    fn take(&mut self, arg: Argument) -> Val {
        let v = self.get(arg);
        if v.holds_value() && !matches!(v.kind, Kind::Shared { .. }) {
            for s in self.slots(arg) {
                if let Slot::Input(_) | Slot::Res(..) = s {
                    self.vals.remove(&s);
                    if let Slot::Input(_) = s {
                        // keep a tombstone so a second use is visible as such
                        self.vals.insert(s, Val::new(Kind::Unknown, "(already used)"));
                    }
                }
            }
        }
        v
    }

    fn set_res(&mut self, k: usize, vals: Vec<Val>) {
        self.res_count[k] = Some(vals.len() as u16);
        for (j, v) in vals.into_iter().enumerate() {
            self.vals.insert(Slot::Res(k as u16, j as u16), v);
        }
    }

    /// Is `slot` referenced by any command after `k`?
    fn used_after(&self, slot: Slot, k: usize) -> bool {
        self.ptb.commands.iter().skip(k + 1).any(|c| {
            command_args(c).into_iter().any(|a| match (a, slot) {
                (Argument::Gas, Slot::Gas) => true,
                (Argument::Input(i), Slot::Input(j)) => i == j,
                (Argument::NestedResult(i, x), Slot::Res(j, y)) => i == j && x == y,
                (Argument::Result(i), Slot::Res(j, _)) => i == j,
                _ => false,
            })
        })
    }

    /// Ok(Some) = literal, Ok(None) = computed on chain, Err = wrong encoding.
    fn pure_u64(&self, arg: Argument) -> Result<Option<u64>, ()> {
        match self.get(arg).kind {
            Kind::Pure(b) => {
                if b.len() == 8 {
                    Ok(Some(u64::from_le_bytes(b[..].try_into().unwrap())))
                } else {
                    Err(())
                }
            }
            Kind::Unknown => Ok(None),
            _ => Err(()),
        }
    }

    fn pure_address(&self, arg: Argument) -> Result<Option<Address>, ()> {
        match self.get(arg).kind {
            Kind::Pure(b) => {
                if b.len() == 32 {
                    Ok(Some(Address::new(b[..].try_into().unwrap())))
                } else {
                    Err(())
                }
            }
            Kind::Unknown => Ok(None),
            _ => Err(()),
        }
    }

    fn pure_vec_address(&self, arg: Argument) -> Result<Vec<Option<Address>>, ()> {
        match self.get(arg).kind {
            Kind::Pure(b) => {
                let v: Vec<Address> = bcs::from_bytes(&b).map_err(|_| ())?;
                Ok(v.into_iter().map(Some).collect())
            }
            Kind::Vector(items) => items
                .iter()
                .map(|it| match &it.kind {
                    Kind::Pure(b) if b.len() == 32 => Ok(Some(Address::new(b[..].try_into().unwrap()))),
                    Kind::Unknown => Ok(None),
                    _ => Err(()),
                })
                .collect(),
            Kind::Unknown => Ok(Vec::new()),
            _ => Err(()),
        }
    }

    /// How an address alias target reads on the review, and whether it stays
    /// under this device's control.
    fn alias_target(&self, a: Option<Address>) -> (Vec<String>, bool) {
        match a {
            Some(a) if a == self.tx.sender => (vec![a.to_string(), "= this account's own key".into()], true),
            Some(a) if self.own_pq.contains(&a) => (
                vec![
                    a.to_string(),
                    "= this account's POST-QUANTUM".into(),
                    "  key (ML-DSA-65, this device)".into(),
                ],
                true,
            ),
            Some(a) if self.is_own(&a) => (
                vec![
                    a.to_string(),
                    "another address of this device,".into(),
                    "NOT this account's PQ key".into(),
                ],
                false,
            ),
            Some(a) => (vec![a.to_string(), "NOT an address of this device".into()], false),
            None => (vec!["address computed on chain".into(), "   (UNKNOWN)".into()], false),
        }
    }

    /// Every command is an address_alias call. An alias call next to other
    /// commands is flagged: they could change what it receives.
    fn alias_only_ptb(&self) -> bool {
        self.ptb.commands.iter().all(|c| match c {
            Command::MoveCall(m) => {
                fw::framework_pkg(&m.package) == Some(2) && m.module.as_str() == "address_alias"
            }
            _ => false,
        })
    }

    fn pure_vec_u64(&self, arg: Argument) -> Result<Vec<Option<u64>>, ()> {
        match self.get(arg).kind {
            Kind::Pure(b) => {
                let v: Vec<u64> = bcs::from_bytes(&b).map_err(|_| ())?;
                Ok(v.into_iter().map(Some).collect())
            }
            Kind::Vector(items) => items
                .iter()
                .map(|it| match &it.kind {
                    Kind::Pure(b) if b.len() == 8 => Ok(Some(u64::from_le_bytes(b[..].try_into().unwrap()))),
                    Kind::Unknown => Ok(None),
                    _ => Err(()),
                })
                .collect(),
            Kind::Unknown => Ok(Vec::new()),
            _ => Err(()),
        }
    }

    fn pure_opt_u64(&self, arg: Argument) -> Result<Option<u64>, ()> {
        match self.get(arg).kind {
            Kind::Pure(b) => match b.len() {
                1 if b[0] == 0 => Ok(None),
                9 if b[0] == 1 => Ok(Some(u64::from_le_bytes(b[1..].try_into().unwrap()))),
                _ => Err(()),
            },
            _ => Err(()),
        }
    }

    /// Coin view of a value: (type, amount). Unknown things may be coins.
    fn coin_of(v: &Val) -> (Option<TypeTag>, Amt) {
        match &v.kind {
            Kind::Coin { ty, amt } | Kind::Balance { ty, amt } => (ty.clone(), *amt),
            Kind::Withdrawal { ty, amt } => (Some(ty.clone()), Amt::Exact(*amt)),
            _ => (None, Amt::Unknown),
        }
    }

    /// Record `v` as leaving the user's control, to `to`.
    fn leave(&mut self, v: &Val) {
        if v.unidentified() {
            self.review.badge(Badge::UnidentifiedObject);
            self.unidentified = true;
        }
        match &v.kind {
            Kind::Vector(items) => {
                for it in items.clone() {
                    self.leave(&it);
                }
            }
            // A mutable shared input moved by value: a party object of the
            // user's. The device cannot verify what it is, so the review is
            // generic (typed "yes").
            Kind::Shared { id, mutable: true } => {
                if self.coverage == Coverage::Full {
                    self.coverage = Coverage::Generic;
                }
                let what = format!("shared/party object {}", id);
                self.outs.push(Out { ty: None, amt: Amt::Unknown, coinlike: false, what, counted: 0 });
            }
            Kind::Pure(_) | Kind::Shared { .. } | Kind::Receiving(_) | Kind::Tagged { .. } => {}
            Kind::Opt(o) => {
                if let Some(it) = o.clone() {
                    self.leave(&it);
                }
            }
            // An empty coin / balance (`balance::zero`) carries nothing.
            Kind::Coin { amt: Amt::Exact(0), .. } | Kind::Balance { amt: Amt::Exact(0), .. } if !v.gas => {}
            Kind::Coin { ty, amt } | Kind::Balance { ty, amt } => {
                let what = match v.id {
                    Some(id) if v.gas => format!("gas coin {}", id),
                    Some(id) => format!("coin {}", id),
                    None if v.gas => "gas coin".into(),
                    None => v.name.clone(),
                };
                if let Some(t) = ty {
                    self.note_token(t);
                }
                self.outs.push(Out { ty: ty.clone(), amt: *amt, coinlike: true, what, counted: v.counted });
            }
            Kind::Withdrawal { ty, amt } => {
                self.outs.push(Out {
                    ty: Some(ty.clone()),
                    amt: Amt::Exact(*amt),
                    coinlike: true,
                    what: v.name.clone(),
                    counted: *amt,
                });
            }
            Kind::Staked { principal } => {
                let what = match v.id {
                    Some(id) => format!("StakedSui {}", id),
                    None => format!("StakedSui {}", v.name),
                };
                let amt = principal.map(Amt::Exact).unwrap_or(Amt::Unknown);
                self.outs.push(Out { ty: Some(sui_type()), amt, coinlike: false, what, counted: 0 });
            }
            Kind::Object { .. } | Kind::Unknown => {
                let what = match v.id {
                    Some(id) if v.verified => format!("object {}", id),
                    Some(id) => format!("object [unverified] {}", id),
                    None => v.name.clone(),
                };
                self.outs.push(Out { ty: None, amt: Amt::Unknown, coinlike: false, what, counted: 0 });
            }
        }
    }

    // --- inputs -------------------------------------------------------------

    fn chain_candidates(&self) -> Vec<Digest> {
        match &self.tx.expiration {
            TransactionExpiration::ValidDuring { chain, .. }
            | TransactionExpiration::Validity { chain, .. } => {
                vec![*chain]
            }
            _ => vec![Digest::new(MAINNET_CHAIN_ID), Digest::new(TESTNET_CHAIN_ID)],
        }
    }

    /// Identify the coin type of an address-balance coin reservation by
    /// recomputing the reservation id for each built-in token.
    fn reservation_type(&self, r: &ObjectReference, amt: u64, epoch: u32) -> Option<TypeTag> {
        let owners = [self.tx.sender, self.tx.gas_payment.owner];
        for tok in tokens::SUI_TOKENS {
            let st: StructTag = match tok.coin_type.parse() {
                Ok(s) => s,
                Err(_) => continue,
            };
            for chain in self.chain_candidates() {
                for owner in owners.iter() {
                    let cand = ObjectReference::coin_reservation(&st, amt, epoch as u64, chain, *owner);
                    if cand.object_id() == r.object_id() {
                        return Some(TypeTag::Struct(Box::new(st)));
                    }
                }
            }
        }
        None
    }

    fn owned_val(&mut self, r: &ObjectReference) -> Val {
        if let Some((amt, epoch)) = sui_objects::coin_reservation(r) {
            let ty = self.reservation_type(r, amt, epoch);
            let mut v = Val::new(Kind::Coin { ty, amt: Amt::Exact(amt) }, "Coin from address balance");
            v.owned_input = true;
            return v;
        }
        let id = *r.object_id();
        let mut v = match self.verified.get(&id) {
            Some(o) => {
                let kind = if let Some((t, b)) = &o.coin {
                    Kind::Coin { ty: Some(t.clone()), amt: Amt::Exact(*b) }
                } else if o.staked_principal.is_some() {
                    Kind::Staked { principal: o.staked_principal }
                } else {
                    Kind::Object { ty: o.type_.clone() }
                };
                let name = match kind {
                    Kind::Coin { .. } => "Coin",
                    _ => "Object",
                };
                let mut v = Val::new(kind, name);
                v.verified = true;
                v
            }
            None => {
                let mut v = Val::new(Kind::Object { ty: None }, "Object");
                v.unseen = true;
                v
            }
        };
        v.id = Some(id);
        v.owned_input = true;
        v
    }

    fn load_inputs(&mut self) {
        for (i, input) in self.ptb.inputs.iter().enumerate() {
            let v = match input {
                Input::Pure(b) => Val::new(Kind::Pure(b.clone()), "pure"),
                Input::ImmutableOrOwned(r) => self.owned_val(r),
                Input::Shared(s) => {
                    let mut v = Val::new(
                        Kind::Shared { id: s.object_id(), mutable: s.mutability().is_mutable() },
                        "Shared",
                    );
                    v.id = Some(s.object_id());
                    v
                }
                Input::Receiving(r) => Val::new(Kind::Receiving(*r.object_id()), "Receiving"),
                Input::FundsWithdrawal(w) => {
                    let ty = w.coin_type().clone();
                    let amt = w.amount().unwrap_or(0);
                    let from = match w.source() {
                        WithdrawFrom::Sender => "your address balance".to_string(),
                        WithdrawFrom::Sponsor => "the SPONSOR's address balance".to_string(),
                        WithdrawFrom::SenderAllowance { funder, allowance } => {
                            format!("{} via allowance {}", self.who(&funder), allowance)
                        }
                        _ => "an unknown source".to_string(),
                    };
                    let a = self.amount(&Some(ty.clone()), Amt::Exact(amt));
                    self.header.push(format!("Withdraw {} from {}", a, from));
                    // Always counted as leaving (spec §1.5.1).
                    self.outs.push(Out {
                        ty: Some(ty.clone()),
                        amt: Amt::Exact(amt),
                        coinlike: true,
                        what: format!("withdrawal (input {})", i),
                        counted: 0,
                    });
                    let mut v = Val::new(Kind::Withdrawal { ty, amt }, format!("Input {}", i));
                    v.counted = amt;
                    v
                }
                _ => Val::new(Kind::Unknown, "unsupported input"),
            };
            self.vals.insert(Slot::Input(i as u16), v);
        }

        // Gas coin: sum of verified gas objects (or reservations).
        let mut total = Amt::Exact(0);
        for r in &self.tx.gas_payment.objects {
            if let Some((amt, _)) = sui_objects::coin_reservation(r) {
                total = total.plus(Amt::Exact(amt));
            } else if let Some((t, b)) = self.verified.get(r.object_id()).and_then(|o| o.coin.clone()) {
                total = if t == sui_type() { total.plus(Amt::Exact(b)) } else { Amt::Unknown };
            } else {
                total = Amt::Unknown;
            }
        }
        // Whatever is in the gas coin is at most its balance once gas is paid.
        let amt = match total {
            Amt::Exact(v) if !self.tx.gas_payment.objects.is_empty() => {
                self.gas_total = Some(v);
                Amt::UpTo(v)
            }
            _ => Amt::Unknown,
        };
        let mut g = Val::new(Kind::Coin { ty: Some(sui_type()), amt }, "Gas coin");
        g.gas = true;
        self.vals.insert(Slot::Gas, g);
    }

    // --- commands -----------------------------------------------------------

    fn run(&mut self) {
        self.res_count = vec![None; self.ptb.commands.len()];
        self.call_names = vec![String::new(); self.ptb.commands.len()];
        self.load_inputs();
        let commands = self.ptb.commands.clone();
        for (k, c) in commands.iter().enumerate() {
            let (heading, lines) = match c {
                Command::SplitCoins(s) => self.split_coins(k, s.coin, &s.amounts),
                Command::MergeCoins(m) => self.merge_coins(k, m.coin, &m.coins_to_merge),
                Command::TransferObjects(t) => self.transfer_objects(k, &t.objects, t.address),
                Command::MakeMoveVector(m) => self.make_vec(k, m.type_.as_ref(), &m.elements),
                Command::MoveCall(m) => self.move_call(k, m),
                Command::Publish(p) => {
                    self.coverage = Coverage::Blind;
                    let mut l =
                        vec![format!("{} modules, not decoded", p.modules.len()), "Dependencies:".into()];
                    l.extend(p.dependencies.iter().map(|d| fmt_pkg(d)));
                    let mut cap = Val::new(
                        Kind::Object {
                            ty: Some(StructTag::new(
                                Address::TWO,
                                ident("package"),
                                ident("UpgradeCap"),
                                vec![],
                            )),
                        },
                        format!("#{}.0 UpgradeCap", k + 1),
                    );
                    cap.verified = false;
                    self.set_res(k, vec![cap]);
                    (format!("#{} PUBLISH package", k + 1), l)
                }
                Command::Upgrade(u) => {
                    self.coverage = Coverage::Blind;
                    let ticket = self.take(u.ticket);
                    let mut l = vec!["Package:".into(), u.package.to_string()];
                    l.push(format!("{} modules, not decoded", u.modules.len()));
                    l.push("Ticket:".into());
                    l.extend(self.describe(&ticket));
                    let receipt = Val::new(Kind::Unknown, format!("#{}.0 UpgradeReceipt", k + 1));
                    self.set_res(k, vec![receipt]);
                    (format!("#{} UPGRADE package", k + 1), l)
                }
                _ => {
                    self.coverage = Coverage::Blind;
                    (format!("#{} unknown command", k + 1), vec!["not decoded".into()])
                }
            };
            self.review.sections.push((heading, lines.into_iter().map(|l| Field::new("", l)).collect()));
        }
    }

    fn split_coins(&mut self, k: usize, coin: Argument, amounts: &[Argument]) -> (String, Vec<String>) {
        let src = self.get(coin);
        let mut lines = vec!["From:".to_string()];
        lines.extend(self.describe(&src));
        let (ty, amt) = Self::coin_of(&src);
        let mut parts = Vec::new();
        let mut sum: Option<u64> = Some(0);
        // Only a source that is updated below can hand its credit on.
        let updates = matches!(src.kind, Kind::Coin { .. } | Kind::Object { ty: None } | Kind::Unknown);
        let mut credit = if updates { src.counted } else { 0 };
        for (j, a) in amounts.iter().enumerate() {
            let v = match self.pure_u64(*a) {
                Ok(Some(v)) => {
                    sum = sum.and_then(|s| s.checked_add(v));
                    Amt::Exact(v)
                }
                _ => {
                    sum = None;
                    Amt::Unknown
                }
            };
            let mut nv = Val::new(Kind::Coin { ty: ty.clone(), amt: v }, format!("#{}.{}", k + 1, j));
            nv.counted = split_credit(&mut credit, v);
            nv.unseen = src.unseen;
            let d = self.amount(&ty, v);
            lines.push(format!("-> #{}.{}: {}", k + 1, j, d));
            parts.push(nv);
        }
        let mut updated = src.clone();
        updated.kind = Kind::Coin { ty, amt: amt.minus(sum) };
        updated.counted = credit;
        if updates {
            self.set(coin, updated);
        }
        self.set_res(k, parts);
        (format!("#{} SplitCoins", k + 1), lines)
    }

    fn merge_into(&mut self, dst: Argument, srcs: &[Val]) {
        let d = self.get(dst);
        let (mut ty, mut amt) = Self::coin_of(&d);
        // Only the withdrawn part of the result was already counted: funds
        // merged in from elsewhere must still show as leaving.
        let mut counted = d.counted;
        for s in srcs {
            let (sty, samt) = Self::coin_of(s);
            amt = amt.plus(samt);
            counted = counted.saturating_add(s.counted);
            if ty.is_none() {
                ty = sty;
            }
            if s.gas {
                self.review.badge(Badge::WholeGasCoin);
            }
        }
        let mut nd = d.clone();
        nd.kind = Kind::Coin { ty, amt };
        nd.counted = counted;
        nd.unseen |= srcs.iter().any(|s| s.unseen);
        self.set(dst, nd);
    }

    fn merge_coins(&mut self, k: usize, dst: Argument, srcs: &[Argument]) -> (String, Vec<String>) {
        let d = self.get(dst);
        let mut lines = vec!["Into:".to_string()];
        lines.extend(self.describe(&d));
        lines.push("Merging:".into());
        let mut vals = Vec::new();
        for s in srcs {
            let v = self.take(*s);
            lines.extend(self.describe(&v));
            vals.push(v);
        }
        self.merge_into(dst, &vals);
        self.set_res(k, vec![]);
        (format!("#{} MergeCoins", k + 1), lines)
    }

    /// Destination line(s) + whether it is the user.
    fn recipient(&mut self, addr: Result<Option<Address>, ()>) -> (Vec<String>, bool) {
        match addr {
            Ok(Some(a)) if self.is_own(&a) => {
                let mut l = self.who_lines(&a);
                l[0] = format!("-> {}", l[0]);
                (l, true)
            }
            Ok(Some(a)) => {
                if a == Address::ZERO {
                    self.review.badge(Badge::ZeroAddress);
                }
                (vec!["-> to:".into(), a.to_string()], false)
            }
            _ => {
                if self.coverage == Coverage::Full {
                    self.coverage = Coverage::Generic;
                }
                (vec!["-> recipient computed on chain".into(), "   (UNKNOWN)".into()], false)
            }
        }
    }

    fn transfer_objects(&mut self, k: usize, objs: &[Argument], addr: Argument) -> (String, Vec<String>) {
        let mut lines = Vec::new();
        let mut vals = Vec::new();
        for o in objs {
            let v = self.take(*o);
            lines.extend(self.describe(&v));
            if v.gas {
                self.review.badge(Badge::WholeGasCoin);
            }
            vals.push(v);
        }
        let a = self.pure_address(addr);
        let (to, mine) = self.recipient(a);
        lines.extend(to);
        if !mine {
            self.review.badge(Badge::RecipientNotSelf);
            for v in &vals {
                self.leave(v);
            }
        }
        self.set_res(k, vec![]);
        (format!("#{} TransferObjects", k + 1), lines)
    }

    fn make_vec(&mut self, k: usize, ty: Option<&TypeTag>, elems: &[Argument]) -> (String, Vec<String>) {
        let mut items = Vec::new();
        for e in elems {
            items.push(self.take(*e));
        }
        let v = Val::new(Kind::Vector(items), format!("#{}.0", k + 1));
        let mut lines = Vec::new();
        if let Some(t) = ty {
            lines.push(format!("Type: {}", fmt_type(t)));
        }
        lines.extend(self.describe(&v));
        self.set_res(k, vec![v]);
        (format!("#{} MakeMoveVec", k + 1), lines)
    }

    // --- MoveCall -------------------------------------------------------------

    fn move_call(&mut self, k: usize, m: &MoveCall) -> (String, Vec<String>) {
        if let Some(e) = fw::lookup(&m.package, m.module.as_str(), m.function.as_str()) {
            if self.fw_args_ok(e, m) {
                return self.framework_call(k, e, m);
            }
        }
        let b = Binding::SuiCall {
            package: m.package.into_inner(),
            module: m.module.as_str().to_string(),
            function: m.function.as_str().to_string(),
        };
        if let Some(se) = self.pack_entry(&b) {
            if let Some(out) = self.pack_call(k, m, &se) {
                return out;
            }
            self.review.badge(Badge::PackMismatch);
        }
        self.generic_call(k, m)
    }

    /// Argument / type-argument counts and pure encodings match the entry.
    fn fw_args_ok(&self, e: &fw::FwEntry, m: &MoveCall) -> bool {
        if m.arguments.len() != e.params.len() || m.type_arguments.len() != e.type_args {
            return false;
        }
        e.params.iter().zip(m.arguments.iter()).all(|(p, a)| match p {
            P::U64 => self.pure_u64(*a).is_ok(),
            P::Address => self.pure_address(*a).is_ok(),
            P::VecU64 => self.pure_vec_u64(*a).is_ok(),
            P::OptU64 => self.pure_opt_u64(*a).is_ok(),
            P::VecAddress => self.pure_vec_address(*a).is_ok(),
            P::MutAliasState => match self.get(*a).kind {
                Kind::Shared { id, mutable } => {
                    mutable && fw::system_object_name(&id) == Some("AddressAliasState")
                }
                _ => false,
            },
            // Only the sender's own AddressAliases object is decoded.
            P::MutAliases => match self.get(*a).kind {
                Kind::Shared { id, mutable } => mutable && id == fw::address_aliases_id(&self.tx.sender),
                _ => false,
            },
            P::MutSystemState => match self.get(*a).kind {
                Kind::Shared { id, mutable } => {
                    mutable && fw::system_object_name(&id) == Some("SuiSystemState")
                }
                _ => false,
            },
            _ => !matches!(self.get(*a).kind, Kind::Pure(_) | Kind::Shared { .. }),
        })
    }

    fn framework_call(&mut self, k: usize, e: &fw::FwEntry, m: &MoveCall) -> (String, Vec<String>) {
        let args = &m.arguments;
        let t: TypeTag = m.type_arguments.get(0).cloned().unwrap_or_else(sui_type);
        let tt = Some(t.clone());
        let heading = format!("#{} {} [framework]", k + 1, e.label);
        let mut lines = vec![format!("0x{}::{}::{}", e.pkg, e.module, e.function)];
        if e.type_args == 1 {
            lines.push(format!("<{}>", fmt_type(&t)));
        }
        let res_name = |j: usize| format!("#{}.{}", k + 1, j);

        // Mark a coin's remaining value after `amt` was split off (type now
        // known). Returns the coin as it was and the already-counted credit
        // the split-off part takes with it.
        let split_from = |this: &mut Self, coin: Argument, amt: Option<u64>| {
            let c = this.get(coin);
            let (_, a) = Self::coin_of(&c);
            let mut nc = c.clone();
            nc.kind = Kind::Coin { ty: tt.clone(), amt: a.minus(amt) };
            let mut credit = c.counted;
            let part = split_credit(&mut credit, amt.map(Amt::Exact).unwrap_or(Amt::Unknown));
            nc.counted = credit;
            this.set(coin, nc);
            (c, part)
        };

        let alias_call =
            matches!(e.kind, Fw::AliasEnable | Fw::AliasAdd | Fw::AliasRemove | Fw::AliasReplaceAll);
        if alias_call && !self.alias_only_ptb() {
            self.review.badge(Badge::AliasMixed);
            lines.push("WARNING: With other commands, which".into());
            lines.push("may change what it receives.".into());
        }
        match e.kind {
            Fw::PaySplit | Fw::PayDivideAndKeep => {
                let n = self.pure_u64(args[1]).unwrap_or(None);
                let c = self.get(args[0]);
                lines.push("Coin:".into());
                lines.extend(self.describe(&c));
                if e.kind == Fw::PaySplit {
                    split_from(self, args[0], n);
                    let a = self.amount(&tt, n.map(Amt::Exact).unwrap_or(Amt::Unknown));
                    lines.push(format!("Split off {} (kept by you)", a));
                } else {
                    lines.push(format!(
                        "Divide into {} coins (kept by you)",
                        n.map(|x| x.to_string()).unwrap_or("?".into())
                    ));
                }
                self.set_res(k, vec![]);
            }
            Fw::PaySplitVec => {
                let v = self.pure_vec_u64(args[1]).unwrap_or_default();
                let sum = v.iter().try_fold(0u64, |s, x| x.and_then(|x| s.checked_add(x)));
                let (c, _) = split_from(self, args[0], sum);
                lines.push("Coin:".into());
                lines.extend(self.describe(&c));
                for x in v {
                    let a = self.amount(&tt, x.map(Amt::Exact).unwrap_or(Amt::Unknown));
                    lines.push(format!("-> {} (kept by you)", a));
                }
                self.set_res(k, vec![]);
            }
            Fw::PaySplitAndTransfer => {
                let n = self.pure_u64(args[1]).unwrap_or(None);
                let to = self.pure_address(args[2]);
                let (c, part) = split_from(self, args[0], n);
                let amt = n.map(Amt::Exact).unwrap_or(Amt::Unknown);
                let a = self.amount(&tt, amt);
                lines.push(format!("Send: {}", a));
                lines.push("From:".into());
                lines.extend(self.describe(&c));
                let (l, mine) = self.recipient(to);
                lines.extend(l);
                if !mine {
                    self.review.badge(Badge::RecipientNotSelf);
                    let mut v = Val::new(Kind::Coin { ty: tt.clone(), amt }, "split coin");
                    v.counted = part;
                    v.unseen = c.unseen;
                    self.leave(&v);
                }
                self.set_res(k, vec![]);
            }
            Fw::PayJoin | Fw::CoinJoin | Fw::PayJoinVec => {
                let d = self.get(args[0]);
                lines.push("Into:".into());
                lines.extend(self.describe(&d));
                let s = self.take(args[1]);
                lines.push("Merging:".into());
                lines.extend(self.describe(&s));
                let srcs = match s.kind {
                    Kind::Vector(items) => items,
                    _ => vec![s],
                };
                self.merge_into(args[0], &srcs);
                let mut nd = self.get(args[0]);
                if let Kind::Coin { amt, .. } = nd.kind {
                    nd.kind = Kind::Coin { ty: tt.clone(), amt };
                    self.set(args[0], nd);
                }
                self.set_res(k, vec![]);
            }
            Fw::PayJoinVecAndTransfer | Fw::CoinSendFunds | Fw::BalanceSendFunds | Fw::PublicTransfer => {
                let v = self.take(args[0]);
                let to = self.pure_address(args[1]);
                lines.extend(self.describe(&v));
                if v.gas {
                    self.review.badge(Badge::WholeGasCoin);
                }
                if matches!(e.kind, Fw::CoinSendFunds | Fw::BalanceSendFunds) {
                    lines.push("(to the address balance)".into());
                }
                let (l, mine) = self.recipient(to);
                lines.extend(l);
                if !mine {
                    self.review.badge(Badge::RecipientNotSelf);
                    let typed = retype(&v, &tt, matches!(e.kind, Fw::PublicTransfer));
                    self.leave(&typed);
                }
                self.set_res(k, vec![]);
            }
            Fw::PublicShare | Fw::PublicFreeze => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                self.review.badge(Badge::Irreversible);
                if e.kind == Fw::PublicShare {
                    lines.push("-> SHARED: anyone can use it".into());
                } else {
                    lines.push("-> FROZEN: nobody can use or".into());
                    lines.push("   move it again".into());
                }
                self.leave(&v);
                self.set_res(k, vec![]);
            }
            Fw::CoinSplit => {
                let n = self.pure_u64(args[1]).unwrap_or(None);
                let (c, part) = split_from(self, args[0], n);
                lines.push("From:".into());
                lines.extend(self.describe(&c));
                let amt = n.map(Amt::Exact).unwrap_or(Amt::Unknown);
                let a = self.amount(&tt, amt);
                lines.push(format!("-> {}: {}", res_name(0), a));
                let mut nv = Val::new(Kind::Coin { ty: tt.clone(), amt }, res_name(0));
                nv.counted = part;
                nv.unseen = c.unseen;
                self.set_res(k, vec![nv]);
            }
            Fw::CoinZero | Fw::BalanceZero => {
                let kind = if e.kind == Fw::CoinZero {
                    Kind::Coin { ty: tt.clone(), amt: Amt::Exact(0) }
                } else {
                    Kind::Balance { ty: tt.clone(), amt: Amt::Exact(0) }
                };
                self.note_token(&t);
                lines.push(format!("-> {}: empty", res_name(0)));
                self.set_res(k, vec![Val::new(kind, res_name(0))]);
            }
            Fw::CoinIntoBalance | Fw::CoinFromBalance => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                let (_, amt) = Self::coin_of(&v);
                let kind = if e.kind == Fw::CoinIntoBalance {
                    Kind::Balance { ty: tt.clone(), amt }
                } else {
                    Kind::Coin { ty: tt.clone(), amt }
                };
                let mut nv = Val::new(kind, res_name(0));
                nv.counted = v.counted;
                nv.gas = v.gas;
                nv.unseen = v.unseen;
                lines.push(format!("-> {}", res_name(0)));
                self.set_res(k, vec![nv]);
            }
            Fw::CoinDestroyZero => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                lines.push("(fails unless empty)".into());
                self.set_res(k, vec![]);
            }
            Fw::CoinRedeemFunds | Fw::BalanceRedeemFunds => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                let (_, amt) = Self::coin_of(&v);
                let kind = if e.kind == Fw::CoinRedeemFunds {
                    Kind::Coin { ty: tt.clone(), amt }
                } else {
                    Kind::Balance { ty: tt.clone(), amt }
                };
                let mut nv = Val::new(kind, res_name(0));
                nv.counted = v.counted;
                nv.unseen = v.unseen;
                let a = self.amount(&tt, amt);
                lines.push(format!("-> {}: {}", res_name(0), a));
                self.set_res(k, vec![nv]);
            }
            Fw::BalanceJoin => {
                let d = self.get(args[0]);
                let s = self.take(args[1]);
                lines.push("Into:".into());
                lines.extend(self.describe(&d));
                lines.push("Merging:".into());
                lines.extend(self.describe(&s));
                let (_, a) = Self::coin_of(&d);
                let (_, b) = Self::coin_of(&s);
                let mut nd = d.clone();
                nd.kind = Kind::Balance { ty: tt.clone(), amt: a.plus(b) };
                nd.counted = d.counted.saturating_add(s.counted);
                nd.unseen |= s.unseen;
                self.set(args[0], nd);
                self.set_res(k, vec![]);
            }
            Fw::AddStake | Fw::AddStakeNonEntry | Fw::AddStakeMulCoin => {
                let (coins, validator) =
                    if e.kind == Fw::AddStakeMulCoin { (args[1], args[3]) } else { (args[1], args[2]) };
                let v = self.take(coins);
                if v.gas {
                    self.review.badge(Badge::WholeGasCoin);
                }
                let items = match &v.kind {
                    Kind::Vector(items) => items.clone(),
                    _ => vec![v.clone()],
                };
                let total = items.iter().fold(Amt::Exact(0), |s, x| s.plus(Self::coin_of(x).1));
                let amt = if e.kind == Fw::AddStakeMulCoin {
                    match self.pure_opt_u64(args[2]).unwrap_or(None) {
                        Some(x) => Amt::Exact(x),
                        None => total,
                    }
                } else {
                    total
                };
                let a = self.amount(&Some(sui_type()), amt);
                lines.push(format!("Stake: {}", a));
                lines.push("From:".into());
                lines.extend(self.describe(&v));
                lines.push("Validator:".into());
                match self.pure_address(validator) {
                    Ok(Some(addr)) => lines.push(addr.to_string()),
                    _ => {
                        lines.push("computed on chain (UNKNOWN)".into());
                        if self.coverage == Coverage::Full {
                            self.coverage = Coverage::Generic;
                        }
                    }
                }
                lines.push("Stake stays yours (StakedSui)".into());
                self.staked = self.staked.plus(amt);
                self.staked_any = true;
                let stake_amt = match amt {
                    Amt::Exact(x) => Some(x),
                    _ => None,
                };
                if e.kind == Fw::AddStakeNonEntry {
                    lines.push(format!("-> {}: StakedSui", res_name(0)));
                    let mut st = Val::new(Kind::Staked { principal: stake_amt }, res_name(0));
                    st.unseen = items.iter().any(|x| x.unseen);
                    self.set_res(k, vec![st]);
                } else {
                    self.set_res(k, vec![]);
                }
            }
            Fw::WithdrawStake | Fw::WithdrawStakeNonEntry | Fw::ConvertToFungible | Fw::RedeemFungible => {
                let v = self.take(args[1]);
                lines.extend(self.describe(&v));
                match e.kind {
                    Fw::WithdrawStake => lines.push("SUI + rewards return to you".into()),
                    Fw::WithdrawStakeNonEntry => {
                        lines.push(format!("-> {}: SUI balance (+ rewards)", res_name(0)));
                        let mut b =
                            Val::new(Kind::Balance { ty: Some(sui_type()), amt: Amt::Unknown }, res_name(0));
                        b.unseen = v.unseen;
                        self.set_res(k, vec![b]);
                    }
                    Fw::ConvertToFungible => {
                        lines.push(format!("-> {}: FungibleStakedSui", res_name(0)));
                        let mut o = Val::new(
                            Kind::Object {
                                ty: Some(StructTag::new(
                                    Address::THREE,
                                    ident("staking_pool"),
                                    ident("FungibleStakedSui"),
                                    vec![],
                                )),
                            },
                            res_name(0),
                        );
                        o.unseen = v.unseen;
                        self.set_res(k, vec![o]);
                    }
                    _ => {
                        lines.push(format!("-> {}: SUI balance", res_name(0)));
                        let mut b =
                            Val::new(Kind::Balance { ty: Some(sui_type()), amt: Amt::Unknown }, res_name(0));
                        b.unseen = v.unseen;
                        self.set_res(k, vec![b]);
                    }
                }
                if self.res_count[k].is_none() {
                    self.set_res(k, vec![]);
                }
            }
            Fw::AliasEnable => {
                lines.push("Turns on address aliases for".into());
                lines.push(format!("{}.", self.who(&self.tx.sender)));
                lines.push("Nothing changes yet: the account".into());
                lines.push("keeps signing with its own key.".into());
                self.set_res(k, vec![]);
            }
            Fw::AliasAdd => {
                let a = self.pure_address(args[1]).unwrap_or(None);
                lines.push(format!("Lets this address sign for {}:", self.who(&self.tx.sender)));
                let (l, mine) = self.alias_target(a);
                lines.extend(l);
                lines.push("It can then spend everything".into());
                lines.push("this account holds.".into());
                if !mine {
                    self.review.badge(Badge::AliasNotYours);
                }
                self.set_res(k, vec![]);
            }
            Fw::AliasRemove => {
                let a = self.pure_address(args[1]).unwrap_or(None);
                lines.push(format!("Stops this address signing for {}:", self.who(&self.tx.sender)));
                if a == Some(self.tx.sender) {
                    lines.push(format!("{} (the account's own key)", self.tx.sender));
                    lines.push("After this, only its aliases".into());
                    lines.push("can sign for it. The device".into());
                    lines.push("cannot see the current list.".into());
                    self.review.badge(Badge::AliasDropsOwnKey);
                } else {
                    lines.extend(self.alias_target(a).0);
                }
                self.set_res(k, vec![]);
            }
            Fw::AliasReplaceAll => {
                if matches!(self.get(args[1]).kind, Kind::Unknown) {
                    lines.push("List computed on chain (UNKNOWN)".into());
                    self.review.badge(Badge::AliasNotYours);
                }
                let v = self.pure_vec_address(args[1]).unwrap_or_default();
                lines.push(format!("From now on ONLY these sign for {}:", self.who(&self.tx.sender)));
                let mut all_mine = !v.is_empty();
                for a in &v {
                    let (l, mine) = self.alias_target(*a);
                    all_mine &= mine;
                    lines.extend(l.into_iter().map(|x| format!("  {}", x)));
                }
                if !all_mine {
                    self.review.badge(Badge::AliasNotYours);
                }
                if !v.contains(&Some(self.tx.sender)) {
                    lines.push("The account's own key stops working.".into());
                    self.review.badge(Badge::AliasDropsOwnKey);
                }
                self.set_res(k, vec![]);
            }
            Fw::OptionSome => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                lines.push(format!("-> {}: some(…)", res_name(0)));
                let mut o = Val::new(Kind::Opt(Some(Box::new(v.clone()))), res_name(0));
                o.origin = v.origin.clone();
                self.set_res(k, vec![o]);
            }
            Fw::OptionNone => {
                lines.push(format!("-> {}: none", res_name(0)));
                self.set_res(k, vec![Val::new(Kind::Opt(None), res_name(0))]);
            }
            Fw::OptionDestroySome => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                let inner = match v.kind {
                    Kind::Opt(Some(x)) => *x,
                    // From a call whose result the device does not know: the
                    // chain guarantees the type, nothing else.
                    _ => {
                        let ty = match &t {
                            TypeTag::Struct(st) => Some((**st).clone()),
                            _ => None,
                        };
                        let mut x = Val::new(Kind::Object { ty }, res_name(0));
                        x.origin = v.origin.clone();
                        x
                    }
                };
                lines.push(format!("-> {} (aborts if none)", res_name(0)));
                self.set_res(k, vec![inner]);
            }
            Fw::OptionDestroyNone => {
                let v = self.take(args[0]);
                lines.extend(self.describe(&v));
                lines.push("(aborts unless none)".into());
                self.set_res(k, vec![]);
            }
        }
        (heading, lines)
    }

    // --- display packs (spec §2.7) ------------------------------------------

    /// A usable (not stale) pack entry for `b`. Notes the pack source in the
    /// header and adds the entry's age / flag badges.
    fn pack_entry(&mut self, b: &Binding) -> Option<StoredEntry> {
        let se = self.packs.get(&pack::binding_id(b))?;
        if se.entry.binding != *b {
            return None;
        }
        match se.freshness(self.now) {
            Freshness::Stale => return None,
            Freshness::Fresh => {}
            Freshness::Old { days } => self.review.badge(Badge::OldPack { days: Some(days) }),
            Freshness::ClockUnknown => self.review.badge(Badge::OldPack { days: None }),
        }
        let src = se.source_line();
        if !self.header.contains(&src) {
            self.header.push(src);
        }
        let f = se.entry.flags;
        if f & pack::FLAG_DEPRECATED != 0 {
            self.review.badge(Badge::NewerVersion(se.entry.protocol.clone()));
        }
        if f & (pack::FLAG_UPGRADEABLE | pack::FLAG_PROXY) != 0 {
            self.review.badge(Badge::Upgradeable);
        }
        if f & pack::FLAG_HIGH_RISK != 0 {
            self.review.badge(Badge::HighRisk);
        }
        Some(se)
    }

    /// Pack name for a package or shared object.
    fn pack_name(&mut self, a: &Address) -> Option<String> {
        if fw::framework_pkg(a).is_some() {
            return None;
        }
        match self.pack_entry(&Binding::SuiName { address: a.into_inner() })?.entry.body {
            EntryBody::Name { name } => Some(name),
            _ => None,
        }
    }

    /// Substitute `$n` type parameters and parse a pack struct type.
    fn pack_type(type_tag: &str, targs: &[TypeTag]) -> Option<StructTag> {
        let mut s = type_tag.to_string();
        for (i, t) in targs.iter().enumerate().rev() {
            s = s.replace(&format!("${}", i), &t.to_string());
        }
        if s.contains('$') {
            return None;
        }
        s.parse().ok()
    }

    /// Substitute `$n` and parse any type (`$0` alone, or a struct type).
    fn pack_typetag(type_tag: &str, targs: &[TypeTag]) -> Option<TypeTag> {
        let mut s = type_tag.to_string();
        for (i, t) in targs.iter().enumerate().rev() {
            s = s.replace(&format!("${}", i), &t.to_string());
        }
        if s.contains('$') {
            return None;
        }
        s.parse().ok()
    }

    /// Coin type inside `0x2::coin::Coin<T>` / `0x2::balance::Balance<T>`.
    fn pack_coin_type(type_tag: &str, targs: &[TypeTag]) -> Option<TypeTag> {
        if !pack::is_coin_like(type_tag) {
            return None;
        }
        Self::pack_type(type_tag, targs)?.type_params().get(0).cloned()
    }

    /// Render a decoded pure value. Returns the value lines and, for
    /// recipient-like formats, whether it is NOT one of the user's addresses.
    fn fmt_move(&mut self, f: &Format, v: &MoveValue) -> (Vec<String>, bool) {
        let one = |s: String| (vec![s], false);
        match (f, v) {
            (Format::Bool, MoveValue::Bool(b)) => one(if *b { "yes".into() } else { "no".into() }),
            (Format::Enum(t), MoveValue::Int(n)) => {
                let name = n.to_u64().and_then(|x| t.iter().find(|(k, _)| *k == x)).map(|(_, s)| s.clone());
                one(name.unwrap_or_else(|| format!("unknown ({})", n.to_decimal())))
            }
            (Format::Units { decimals, symbol }, MoveValue::Int(n)) => {
                one(format!("{} {}", n.format_units(*decimals), symbol))
            }
            (Format::Address, MoveValue::Address(a)) | (Format::ObjectId, MoveValue::Address(a)) => {
                let a = Address::new(*a);
                let mine = self.is_own(&a);
                (self.who_lines(&a), *f == Format::Address && !mine)
            }
            (Format::Address, MoveValue::Option(o)) | (Format::ObjectId, MoveValue::Option(o)) => match o {
                None => (vec!["none".into()], false),
                Some(inner) => self.fmt_move(f, inner),
            },
            (Format::BtcWitnessProgram { network }, MoveValue::Bytes(p)) => {
                let net = match network {
                    0 => crate::crypto::btc::address::BtcNetwork::Mainnet,
                    1 => crate::crypto::btc::address::BtcNetwork::Testnet4,
                    _ => crate::crypto::btc::address::BtcNetwork::Signet,
                };
                let version = match p.len() {
                    20 => 0,
                    32 => 1,
                    n => return (vec![format!("INVALID ({} bytes):", n), hex::encode(p)], true),
                };
                match crate::crypto::btc::address::encode_segwit(net, version, p) {
                    Ok(addr) => {
                        let mine = self.own_btc.iter().any(|x| x == &addr);
                        let mut l = vec![addr];
                        if mine {
                            l.push("(your BTC address)".into());
                        }
                        (l, !mine)
                    }
                    Err(_) => (vec!["INVALID:".into(), hex::encode(p)], true),
                }
            }
            (Format::BtcTxid, MoveValue::Address(a)) => {
                let mut r = *a;
                r.reverse();
                one(hex::encode(r))
            }
            (Format::DateMs, MoveValue::Int(n)) => match n.to_u64() {
                Some(ms) => one(super::format_utc(ms / 1000)),
                None => one(n.to_decimal()),
            },
            (_, v) => one(raw_move(v)),
        }
    }

    /// The value lines for one pack field.
    fn pack_field(
        &mut self,
        f: &pack::FieldFmt,
        p: &ParamType,
        decoded: Option<&MoveValue>,
        a: Argument,
        m: &MoveCall,
    ) -> (Vec<String>, bool) {
        match (&f.format, decoded) {
            (Format::CoinAmount, _) => {
                let v = self.get(a);
                let (ty, amt) = Self::coin_of(&v);
                let declared = match p {
                    ParamType::MoveStruct { type_tag, .. } => {
                        Self::pack_coin_type(type_tag, &m.type_arguments)
                    }
                    _ => None,
                };
                // The chain type-checks the argument, so the declared type is the real one.
                let ty = declared.or(ty);
                let mut l = vec![self.amount(&ty, amt)];
                if v.gas {
                    self.review.badge(Badge::WholeGasCoin);
                    l.push("(from the gas coin)".into());
                }
                (l, false)
            }
            (Format::Tagged, _) => match self.get(a).kind {
                Kind::Tagged { lines, .. } => (lines, false),
                _ => (vec!["?".into()], false),
            },
            (Format::TaggedAmount { type_tag, words }, _) => match self.get(a).kind {
                Kind::Tagged { tag, amount, .. } => {
                    let word = words.iter().find(|(k, _)| *k == tag).map(|(_, w)| w.clone()).unwrap_or(tag);
                    match amount {
                        Some(x) => {
                            let ty = Self::pack_typetag(type_tag, &m.type_arguments);
                            (vec![format!("{} {}", word, self.amount(&ty, Amt::Exact(x)))], false)
                        }
                        None => (vec![word], false),
                    }
                }
                _ => (vec!["?".into()], false),
            },
            (Format::CoinUnits { type_tag }, Some(MoveValue::Int(n))) => match n.to_u64() {
                Some(x) => {
                    let ty = Self::pack_typetag(type_tag, &m.type_arguments);
                    (vec![self.amount(&ty, Amt::Exact(x))], false)
                }
                None => (vec![format!("{} units", n.to_decimal())], false),
            },
            (fmt, Some(mv)) => self.fmt_move(fmt, mv),
            (_, None) => {
                let v = self.get(a);
                (self.describe(&v), false)
            }
        }
    }

    /// Does a pack's struct param declaration fit what the device knows about
    /// the value passed? The chain checks the real signature, not the pack's,
    /// so a pack declaring a coin as `Imm`, `Returned` or a non-coin type
    /// would hide value that really moves. Value-bearing arguments must be
    /// declared coin-like (stake: StakedSui) and by value or `&mut`; a
    /// verified object must have the declared type.
    fn struct_param_fits(type_tag: &str, by: RefKind, v: &Val, targs: &[TypeTag]) -> bool {
        let moves = matches!(by, RefKind::Value | RefKind::Mut);
        match &v.kind {
            Kind::Coin { ty, .. } | Kind::Balance { ty, .. } => {
                if !moves || !pack::is_coin_like(type_tag) {
                    return false;
                }
                // A coin whose type the device already knows must match the
                // type the pack declares, or the entry is wrong.
                match (Self::pack_coin_type(type_tag, targs), ty) {
                    (Some(declared), Some(actual)) => declared == *actual,
                    _ => true,
                }
            }
            Kind::Staked { .. } => {
                let staked =
                    StructTag::new(Address::THREE, ident("staking_pool"), ident("StakedSui"), vec![]);
                moves && Self::pack_type(type_tag, targs) == Some(staked)
            }
            Kind::Object { ty: Some(actual) } if v.verified => {
                Self::pack_type(type_tag, targs).as_ref() == Some(actual)
            }
            // A party-owned coin arrives as a shared input: its amount is
            // unknown, so a coin param cannot be shown from it.
            Kind::Shared { mutable: true, .. } => !pack::is_coin_like(type_tag),
            // Coins inside a vector / option: not describable by a pack param.
            Kind::Vector(_) | Kind::Opt(_) => !v.has_coin(),
            _ => true,
        }
    }

    /// Does a decoded value hold an address that is not the user's, however
    /// deep (list, option)? For recipients whose pack format is not `Address`.
    fn names_foreign_address(&self, v: &MoveValue) -> bool {
        match v {
            MoveValue::Address(a) => !self.is_own(&Address::new(*a)),
            MoveValue::Vector(items) => items.iter().any(|x| self.names_foreign_address(x)),
            MoveValue::Option(Some(x)) => self.names_foreign_address(x),
            _ => false,
        }
    }

    /// Render a MoveCall described by a pack entry; None if the call does not
    /// match the entry (then the generic view is used).
    fn pack_call(&mut self, k: usize, m: &MoveCall, se: &StoredEntry) -> Option<(String, Vec<String>)> {
        let e = &se.entry;
        let (title, type_args, params, returns, fields, note, ctor) = match &e.body {
            EntryBody::Call { intent, type_args, params, returns, fields, note } => (
                intent.clone(),
                *type_args as usize,
                params.clone(),
                returns.clone(),
                fields.clone(),
                note.clone(),
                false,
            ),
            EntryBody::Constructor { tag, params, fields } => {
                (tag.clone(), 0, params.clone(), Vec::new(), fields.clone(), String::new(), true)
            }
            _ => return None,
        };
        if m.type_arguments.len() != type_args || m.arguments.len() != params.len() {
            return None;
        }
        // Check every argument before changing any state.
        let mut decoded: Vec<Option<MoveValue>> = Vec::with_capacity(params.len());
        for (p, a) in params.iter().zip(&m.arguments) {
            let v = self.get(*a);
            if pack::is_pure_type(p) {
                match &v.kind {
                    Kind::Pure(b) => decoded.push(Some(pack::decode_move(b, p)?)),
                    _ => return None,
                }
            } else {
                if matches!(v.kind, Kind::Pure(_)) {
                    return None;
                }
                if let ParamType::MoveStruct { type_tag, by } = p {
                    if !Self::struct_param_fits(type_tag, *by, &v, &m.type_arguments) {
                        return None;
                    }
                }
                decoded.push(None);
            }
        }
        for f in &fields {
            let tagged = matches!(f.format, Format::Tagged | Format::TaggedAmount { .. });
            if tagged && !matches!(self.get(m.arguments[f.param as usize]).kind, Kind::Tagged { .. }) {
                return None;
            }
        }
        // Returned params must come back as a return of the same type.
        let mut passthrough: Vec<(usize, Val)> = Vec::new();
        for (p, a) in params.iter().zip(&m.arguments) {
            if let ParamType::MoveStruct { type_tag, by: RefKind::Returned } = p {
                let j = returns
                    .iter()
                    .position(|r| matches!(r, ParamType::MoveStruct { type_tag: t, .. } if t == type_tag))?;
                passthrough.push((j, self.get(*a)));
            }
        }

        let mut lines = vec![format!("{}::{}", m.module, m.function)];
        for t in &m.type_arguments {
            lines.push(format!("<{}>", fmt_type(t)));
        }
        for f in &fields {
            let i = f.param as usize;
            let (vals, other) = self.pack_field(f, &params[i], decoded[i].as_ref(), m.arguments[i], m);
            let foreign = decoded[i].as_ref().map_or(false, |mv| self.names_foreign_address(mv));
            if f.role == Role::Recipient && (other || foreign) {
                self.review.badge(Badge::RecipientNotSelf);
                // Unlike a transfer the user set up, the recipient is one
                // argument among many of a protocol call: easy to overlook.
                self.review.badge(Badge::PaysThirdParty);
            }
            let fl = if vals.len() == 1
                && f.label.len() + 2 + vals[0].chars().count() <= crate::crypto::display::WRAP_CHARS
            {
                vec![format!("{}: {}", f.label, vals[0])]
            } else {
                let mut l = vec![format!("{}:", f.label)];
                l.extend(vals);
                l
            };
            lines.extend(fl);
        }
        if !note.is_empty() {
            lines.push(note);
        }
        let others: Vec<usize> =
            (0..params.len()).filter(|i| !fields.iter().any(|f| f.param as usize == *i)).collect();
        if !others.is_empty() {
            lines.push("Other arguments:".into());
            for i in others {
                let d = match &decoded[i] {
                    Some(mv) => vec![raw_move(mv)],
                    None => {
                        let v = self.get(m.arguments[i]);
                        self.describe(&v)
                    }
                };
                for (n, l) in d.into_iter().enumerate() {
                    lines.push(if n == 0 { format!("{} {}", i, l) } else { l });
                }
            }
        }

        // Coin flow: by-value objects go into the protocol; &mut may be changed.
        for (p, a) in params.iter().zip(&m.arguments) {
            if let ParamType::MoveStruct { by, .. } = p {
                // A non-coin object this protocol made earlier in the PTB going
                // back to it is not a loss for the user.
                let ours = |v: &Val| {
                    let inner = match &v.kind {
                        Kind::Opt(Some(x)) => x,
                        _ => v,
                    };
                    matches!(inner.kind, Kind::Object { .. })
                        && inner.origin.as_deref() == Some(e.protocol.as_str())
                };
                match by {
                    RefKind::Value => {
                        let v = self.take(*a);
                        if (v.holds_value() || v.has_mut_shared()) && !ours(&v) {
                            // A shared / party object the pack says this call
                            // consumes (Fluid close_position deletes a shared
                            // Position) is listed as leaving, like an owned
                            // object by value, but needs no generic view: the
                            // pack describes the call. (Coin-typed params never
                            // get here with a shared input: struct_param_fits.)
                            let cov = self.coverage;
                            self.leave(&v);
                            self.coverage = cov;
                        }
                    }
                    RefKind::Returned => {
                        self.take(*a);
                    }
                    RefKind::Mut => {
                        let v = self.get(*a);
                        if v.holds_value() && !ours(&v) {
                            if v.gas {
                                self.review.badge(Badge::WholeGasCoin);
                            }
                            let mut up = v.clone();
                            if let Kind::Coin { ty, amt } = &v.kind {
                                let a2 = match amt {
                                    Amt::Exact(x) | Amt::UpTo(x) => Amt::UpTo(*x),
                                    Amt::Unknown => Amt::Unknown,
                                };
                                up.kind = Kind::Coin { ty: ty.clone(), amt: a2 };
                                self.set(*a, up.clone());
                            }
                            self.leave(&up);
                            lines.push(format!("{} may be changed by {}", v.name, e.protocol));
                        }
                    }
                    RefKind::Imm => {}
                }
            }
        }

        if ctor {
            // The built value is shown in full wherever it is used.
            let mut tagged = lines.split_off(1);
            if is_hashi_utxo(&e.protocol, m, &params) {
                let extra = self.hashi_utxo_check(&decoded, m.arguments[0], &se.signer_key);
                tagged.extend(extra);
            }
            lines.push("(shown where it is used)".into());
            let amount = decoded.iter().flatten().find_map(|mv| match mv {
                MoveValue::Int(n) => n.to_u64(),
                _ => None,
            });
            let v = Val::new(
                Kind::Tagged { tag: title.clone(), lines: tagged, amount, args: decoded.clone() },
                format!("#{}.0", k + 1),
            );
            self.set_res(k, vec![v]);
        } else {
            let mut vals = Vec::new();
            for (j, r) in returns.iter().enumerate() {
                if let Some((_, v)) = passthrough.iter().find(|(pj, _)| *pj == j) {
                    lines.push(format!("Returns {} (given back)", v.name));
                    vals.push(v.clone());
                    continue;
                }
                let name = format!("#{}.{} from {}", k + 1, j, e.protocol);
                let kind = match r {
                    ParamType::MoveStruct { type_tag, .. } => {
                        match Self::pack_coin_type(type_tag, &m.type_arguments) {
                            Some(t) if type_tag.contains("::balance::") => {
                                Kind::Balance { ty: Some(t), amt: Amt::Unknown }
                            }
                            Some(t) => Kind::Coin { ty: Some(t), amt: Amt::Unknown },
                            None => Kind::Object { ty: Self::pack_type(type_tag, &m.type_arguments) },
                        }
                    }
                    _ => Kind::Unknown,
                };
                let mut v = Val::new(kind, name);
                if matches!(v.kind, Kind::Object { .. }) {
                    v.origin = Some(e.protocol.clone());
                }
                let d = self.describe(&v);
                lines.push(format!("Returns {}", d.join(" ")));
                vals.push(v);
            }
            self.set_res(k, vals);
        }
        Some((format!("#{} {}: {} [pack]", k + 1, e.protocol, title), lines))
    }

    /// Hashi `utxo::utxo(utxo_id, amount, derivation_path)`, the value a Sui
    /// deposit request carries (docs/hashi-deposit.md §3 Q3). Hashi mints hBTC
    /// to `derivation_path` and mints nothing when it is None. When this
    /// device signed the Bitcoin side, the outpoint, amount and recipient must
    /// match what it signed. Returns lines added to the value's display.
    ///
    /// The entry is recognised by its protocol name and shape, which any
    /// trusted signer can claim. The warnings (no recipient, someone else)
    /// only add caution, so they apply to any such entry. The comparison with
    /// the deposits this device signed, which can print "OK", needs more: the
    /// entry must come from the signer of an installed `HashiDepositKeys`
    /// entry, the keys the device derived those deposit addresses from
    /// (docs/hashi-deposit.md §3).
    fn hashi_utxo_check(
        &mut self,
        decoded: &[Option<MoveValue>],
        id_arg: Argument,
        signer: &[u8; 32],
    ) -> Vec<String> {
        use crate::crypto::btc::units::format_sats_as_btc;
        let mut l = Vec::new();
        let recipient = match decoded.get(2) {
            Some(Some(MoveValue::Option(None))) => None,
            Some(Some(MoveValue::Option(Some(v)))) => match **v {
                MoveValue::Address(a) => Some(a),
                _ => return l,
            },
            _ => return l,
        };
        let sats = match decoded.get(1) {
            Some(Some(MoveValue::Int(n))) => n.to_u64(),
            _ => None,
        };
        let outpoint = match self.get(id_arg).kind {
            Kind::Tagged { args, .. } => match (args.get(0), args.get(1)) {
                (Some(Some(MoveValue::Address(t))), Some(Some(MoveValue::Int(v)))) => {
                    let mut r = *t;
                    r.reverse();
                    v.to_u64().and_then(|v| u32::try_from(v).ok()).map(|v| (hex::encode(r), v))
                }
                _ => None,
            },
            _ => None,
        };
        match recipient {
            None => {
                self.review.badge(Badge::HashiNoRecipient);
                l.push("WARNING: No recipient: Hashi mints no".into());
                l.push("hBTC for this deposit".into());
            }
            // Badge as well: the entry's own "recipient" mark may be missing,
            // and a warning in the text alone would leave a plain yes/no.
            Some(a) if !self.is_own(&Address::new(a)) => {
                self.review.badge(Badge::PaysThirdParty);
                l.push("WARNING: hBTC is minted to someone else".into())
            }
            Some(_) => {}
        }
        let rec = outpoint
            .as_ref()
            .and_then(|(t, v)| self.hashi_deposits.iter().find(|r| &r.txid == t && r.vout == *v))
            .cloned();
        match rec {
            None => {
                l.push("BTC side not signed on this".into());
                l.push("device: not checked".into());
            }
            Some(_) if !self.hashi_keys_signer(signer) => {
                l.push("BTC side not checked: this".into());
                l.push("entry is not from the signer".into());
                l.push("of your Hashi deposit keys".into());
            }
            Some(r) => {
                let mut why = Vec::new();
                if sats != Some(r.sats) {
                    why.push(format!("amount (you sent {} BTC)", format_sats_as_btc(r.sats)));
                }
                if recipient != Some(r.sui) {
                    why.push(format!("recipient (your BTC pays hBTC to {})", self.who(&Address::new(r.sui))));
                }
                if why.is_empty() {
                    l.push("OK: matches the BTC deposit".into());
                    l.push("this device signed".into());
                    // Signed is not broadcast: the host may have kept it.
                    l.push("(not proof it was broadcast)".into());
                } else {
                    l.push("WARNING: Does NOT match the BTC deposit".into());
                    l.push("this device signed:".into());
                    l.extend(why.iter().cloned());
                    self.review.badge(Badge::HashiDepositMismatch(why.join("; ")));
                }
            }
        }
        l
    }

    /// Did `signer` also sign a usable `HashiDepositKeys` entry (any network)?
    fn hashi_keys_signer(&self, signer: &[u8; 32]) -> bool {
        (0..=2u8).any(|n| {
            let b = Binding::HashiDeposit { btc_network: n };
            self.packs.get(&pack::binding_id(&b)).map_or(false, |se| {
                se.entry.binding == b
                    && matches!(se.entry.body, EntryBody::HashiDepositKeys { .. })
                    && &se.signer_key == signer
                    && se.freshness(self.now) != Freshness::Stale
            })
        })
    }

    fn generic_call(&mut self, k: usize, m: &MoveCall) -> (String, Vec<String>) {
        let framework = fw::framework_pkg(&m.package).is_some();
        self.unknown_call = true;
        if self.coverage == Coverage::Full {
            self.coverage = Coverage::Generic;
        }
        if !framework {
            self.review.badge(Badge::UnknownContract);
        }
        let fname = format!("{}::{}", m.module, m.function);
        self.call_names[k] = fname.clone();
        let mut lines = vec!["Package:".to_string()];
        if framework {
            lines.push(format!("{} [framework]", fmt_pkg(&m.package)));
        } else {
            if let Some(n) = self.pack_name(&m.package) {
                lines[0] = format!("Package: {} [pack]", n);
            }
            lines.push(m.package.to_string());
        }
        lines.push(fname.clone());
        if !m.type_arguments.is_empty() {
            lines.push("Type args:".into());
            for t in &m.type_arguments {
                match self.tok(t) {
                    Some(tok) => {
                        lines.push(format!(
                            "{} [{}] =",
                            tok.symbol,
                            if tok.pack { "pack" } else { "built-in" }
                        ));
                        lines.push(fmt_type(t));
                    }
                    None => lines.push(fmt_type(t)),
                }
            }
        }
        if !m.arguments.is_empty() {
            lines.push("Args:".into());
        }
        for (i, a) in m.arguments.iter().enumerate() {
            let v = self.get(*a);
            let d = self.describe(&v);
            for (n, l) in d.into_iter().enumerate() {
                if n == 0 {
                    lines.push(format!("{} {}", i, l));
                } else {
                    lines.push(l);
                }
            }
            if !v.holds_value() {
                // Unknown signature: a plain value (pure input, a vector of
                // them, a result) passed here may be taken by `&mut` and
                // changed, and later commands would see the changed value.
                // Never decode it again from its original bytes.
                if matches!(v.kind, Kind::Pure(_) | Kind::Vector(_) | Kind::Opt(_) | Kind::Tagged { .. })
                    && self.slots(*a).iter().any(|s| self.used_after(*s, k))
                {
                    lines.push("  may be modified (used again later)".into());
                    let mut nv = v.clone();
                    nv.kind = Kind::Unknown;
                    self.set(*a, nv);
                }
                continue;
            }
            if v.gas {
                // &mut gas coin: the callee can split any amount off it.
                self.review.badge(Badge::WholeGasCoin);
                lines.push("  ENTIRE gas coin at stake".into());
                self.leave(&v);
                continue;
            }
            let slots = self.slots(*a);
            let is_result = matches!(slots.get(0), Some(Slot::Res(..)));
            let later = slots.iter().any(|s| self.used_after(*s, k));
            if v.owned_input {
                // Unknown signature: by value (taken) or &mut (modified).
                lines.push("  may be taken or modified".into());
                let mut whole = v.clone();
                if let Kind::Coin { ty, amt: Amt::Exact(b) } = &v.kind {
                    whole.kind = Kind::Coin { ty: ty.clone(), amt: Amt::UpTo(*b) };
                } else if let Kind::Coin { ty, .. } = &v.kind {
                    whole.kind = Kind::Coin { ty: ty.clone(), amt: Amt::Unknown };
                }
                self.leave(&whole);
                if !later {
                    self.take(*a);
                }
            } else if is_result && later {
                // Passed by reference (used again later): may be modified.
                lines.push("  by reference, may be modified".into());
                let mut nv = v.clone();
                if let Kind::Coin { ty, amt } = &v.kind {
                    let up = match amt {
                        Amt::Exact(x) | Amt::UpTo(x) => Amt::UpTo(*x),
                        Amt::Unknown => Amt::Unknown,
                    };
                    nv.kind = Kind::Coin { ty: ty.clone(), amt: up };
                    self.leave(&Val { kind: Kind::Coin { ty: ty.clone(), amt: up }, ..v.clone() });
                } else {
                    self.leave(&v);
                }
                self.set(*a, nv);
            } else {
                lines.push(format!("  -> into {}", fname));
                self.leave(&v);
                self.take(*a);
            }
        }
        lines.push(format!("Results: #{}.* (unknown)", k + 1));
        (format!("#{} MoveCall", k + 1), lines)
    }

    // --- final assembly ------------------------------------------------------

    fn finish(mut self) -> Review {
        let tx = self.tx;
        // Network
        self.review.chain = match &tx.expiration {
            TransactionExpiration::ValidDuring { chain, .. }
            | TransactionExpiration::Validity { chain, .. } => {
                if chain.inner() == &MAINNET_CHAIN_ID {
                    "Network: mainnet (bound in tx)".into()
                } else if chain.inner() == &TESTNET_CHAIN_ID {
                    "Network: testnet (bound in tx)".into()
                } else {
                    // Devnet's chain id changes on every reset, so it can't
                    // be recognised; say what is known and show the id.
                    format!("Network: not mainnet or testnet\n(devnet or local?)\nChain id:\n{}", chain)
                }
            }
            _ => "Network: not bound in tx".into(),
        };

        // Header: sender, expiry, withdrawals, command count.
        let mut head = Vec::new();
        if self.is_own(&tx.sender) {
            head.push(format!("Sender: {}", self.own_label(&tx.sender)));
        } else {
            self.review.badge(Badge::NotYourAccount);
            head.push("Sender: NOT a cached account".into());
        }
        head.push(tx.sender.to_string());
        match &tx.expiration {
            TransactionExpiration::None => {}
            TransactionExpiration::Epoch(e) => head.push(format!("Expires after epoch {}", e)),
            TransactionExpiration::ValidDuring { min_epoch, max_epoch, nonce, .. }
            | TransactionExpiration::Validity { min_epoch, max_epoch, nonce, .. } => {
                let f = |e: &Option<u64>| e.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
                head.push(format!("Valid epochs: {} to {}", f(min_epoch), f(max_epoch)));
                head.push(format!("Nonce: {}", nonce));
            }
            _ => head.push("Expiration: unrecognised".into()),
        }
        head.extend(self.header.drain(..));
        let n = self.ptb.commands.len();
        head.push(format!("{} command{}", n, if n == 1 { "" } else { "s" }));
        self.review
            .sections
            .insert(0, (String::new(), head.into_iter().map(|l| Field::new("", l)).collect()));

        // Summary
        let summary = self.summary();
        self.review
            .sections
            .push(("Summary".into(), summary.into_iter().map(|l| Field::new("", l)).collect()));

        // Gas
        let gp = &tx.gas_payment;
        let budget = units(gp.budget, 9);
        // A sponsor's fee is not the user's money, unless the sponsor is
        // another account of this device.
        let user_pays = gp.owner == tx.sender || self.is_own(&gp.owner);
        if user_pays && gp.budget > HIGH_GAS_BUDGET_MIST {
            self.review.badge(Badge::HighFee(format!("{} SUI", budget)));
        }
        self.review.fee.push(Field::new("Gas budget", format!("{} SUI", budget)));
        self.review.fee.push(Field::new("Gas price", format!("{} MIST", gp.price)));
        if gp.owner != tx.sender {
            self.review.badge(Badge::SponsoredGas);
            if self.is_own(&gp.owner) {
                let l = format!("SPONSOR: {}", self.own_label(&gp.owner));
                self.review.fee.push(Field::new("Gas owner", l));
            } else {
                self.review.fee.push(Field::new("Gas owner", "SPONSOR"));
            }
            self.review.fee.push(Field::new("", gp.owner.to_string()));
        } else {
            let w = self.who(&gp.owner);
            if self.is_own(&gp.owner) {
                self.review.fee.push(Field::new("Gas owner", w));
            } else {
                self.review.fee.push(Field::new("Gas owner", "sender"));
            }
        }
        if gp.objects.is_empty() {
            self.review.fee.push(Field::new("", "Gas paid from address balance"));
        } else {
            let n = gp.objects.len();
            let line = match self.gas_total {
                Some(v) => format!("{} gas coin(s), {} SUI [verified]", n, units(v, 9)),
                None => format!("{} gas coin(s), balance not verified", n),
            };
            self.review.fee.push(Field::new("", line));
            if self.review.badges.contains(&Badge::WholeGasCoin) {
                for r in &gp.objects {
                    self.review.fee.push(Field::new("", r.object_id().to_string()));
                }
            }
        }

        if self.unidentified && self.coverage == Coverage::Full {
            self.coverage = Coverage::Generic;
        }
        self.review.coverage = self.coverage;
        if self.coverage == Coverage::Generic {
            // Without an unknown call it is a value or a recipient that the
            // device could not work out.
            let what = if self.unknown_call { "contract semantics" } else { "some details are" };
            self.review.fee.push(Field::new("", format!("Generic view: {}", what)));
            self.review.fee.push(Field::new("", "unknown. All coins and objects it"));
            self.review.fee.push(Field::new("", "can touch are listed above."));
        }

        self.review.digests.push(Field::new("Tx digest", tx.digest().to_base58()));
        self.review
            .digests
            .push(Field::new("Signing digest", format!("0x{}", hex::encode(tx.signing_digest()))));
        if self.coverage == Coverage::Blind {
            self.review.title = "BLIND SIGNING".into();
        }
        self.review
    }

    fn summary(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        // group coin-like outs by type
        let mut groups: Vec<(Option<TypeTag>, Vec<Out>)> = Vec::new();
        let mut objects: Vec<Out> = Vec::new();
        for o in self.outs.clone() {
            if !o.coinlike {
                objects.push(o);
                continue;
            }
            match groups.iter_mut().find(|g| g.0 == o.ty) {
                Some(g) => g.1.push(o),
                None => groups.push((o.ty.clone(), vec![o])),
            }
        }
        if groups.is_empty() && objects.is_empty() {
            lines.push("Nothing leaves your account".into());
            lines.push("(except gas)".into());
        } else {
            lines.push("Leaving your account:".into());
        }
        for (ty, outs) in groups {
            let mut exact: u128 = 0;
            let mut open = Vec::new();
            for o in &outs {
                // Only what was not already counted (as a withdrawal).
                match uncounted(o.amt, o.counted) {
                    Amt::Exact(v) => exact += v as u128,
                    Amt::UpTo(0) if o.counted > 0 => {}
                    amt => open.push(Out { amt, ..o.clone() }),
                }
            }
            let ex = u64::try_from(exact).ok();
            let total = self.amount(&ty, ex.map(Amt::Exact).unwrap_or(Amt::Unknown));
            if open.is_empty() {
                lines.push(format!("  {}", total));
            } else {
                lines.push(format!("  >= {}", total));
                for o in open {
                    match o.amt {
                        Amt::UpTo(v) => {
                            let a = self.amount(&ty, Amt::Exact(v));
                            lines.push(format!("  up to {}, entire", a));
                        }
                        _ => lines.push("  up to entire".into()),
                    }
                    lines.push(format!("  {}", o.what));
                }
            }
        }
        if !objects.is_empty() {
            lines.push("Objects leaving:".into());
            for o in objects {
                match (o.ty.as_ref(), o.amt) {
                    (Some(_), Amt::Exact(v)) => {
                        lines.push(format!("  {} (principal {} SUI)", o.what, units(v, 9)))
                    }
                    _ => lines.push(format!("  {}", o.what)),
                }
            }
        }
        if self.staked_any {
            let a = self.amount(&Some(sui_type()), self.staked);
            lines.push(format!("Staked (stays yours): {}", a));
        }
        // Coin types behind the symbols used above (names never replace hex).
        let toks = self.tokens_seen.clone();
        for pack in [false, true] {
            let these: Vec<_> =
                toks.iter().filter(|t| t.pack == pack && !(t.symbol == "SUI" && !t.pack)).collect();
            if !these.is_empty() {
                lines.push(format!("Coin types [{}]:", if pack { "pack" } else { "built-in" }));
                for t in these {
                    lines.push(format!("{} = {}", t.symbol, t.coin_type));
                }
            }
        }
        lines
    }
}

/// Pure value in plain form (numbers decimal, bytes hex, addresses full).
fn raw_move(v: &MoveValue) -> String {
    match v {
        MoveValue::Bool(b) => b.to_string(),
        MoveValue::Int(n) => n.to_decimal(),
        MoveValue::Address(a) => Address::new(*a).to_string(),
        MoveValue::Bytes(b) => format!("0x{}", hex::encode(b)),
        MoveValue::Vector(items) => {
            format!("[{}]", items.iter().map(raw_move).collect::<Vec<_>>().join(", "))
        }
        MoveValue::Option(None) => "none".into(),
        MoveValue::Option(Some(x)) => raw_move(x),
        MoveValue::Str(s) => format!("{:?}", s),
    }
}

fn raw_amt(a: Amt) -> String {
    match a {
        Amt::Exact(v) => v.to_string(),
        Amt::UpTo(v) => format!("up to {}", v),
        Amt::Unknown => "?".into(),
    }
}

fn fmt_pkg_short(a: &Address) -> String {
    let b = a.inner();
    if b[..30].iter().all(|&x| x == 0) {
        format!("0x{:x}", u16::from_be_bytes([b[30], b[31]]))
    } else {
        a.to_string()
    }
}

fn ident(s: &'static str) -> Identifier { Identifier::from_static(s) }

/// When the framework call fixes the type (`Coin<T>`), use it for an
/// unverified coin; `public_transfer<T>` of a non-coin keeps the object.
fn retype(v: &Val, t: &Option<TypeTag>, any_object: bool) -> Val {
    let mut out = v.clone();
    match &v.kind {
        Kind::Coin { amt, .. } => out.kind = Kind::Coin { ty: t.clone(), amt: *amt },
        Kind::Balance { amt, .. } => out.kind = Kind::Balance { ty: t.clone(), amt: *amt },
        Kind::Object { ty: None } | Kind::Unknown if !any_object => {
            out.kind = Kind::Coin { ty: t.clone(), amt: Amt::Unknown }
        }
        Kind::Vector(items) => {
            out.kind = Kind::Vector(items.iter().map(|x| retype(x, t, any_object)).collect())
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_amt_arithmetic() {
        assert_eq!(Amt::Exact(5).plus(Amt::Exact(6)), Amt::Exact(11));
        assert_eq!(Amt::Exact(5).plus(Amt::UpTo(6)), Amt::UpTo(11));
        assert_eq!(Amt::Exact(u64::MAX).plus(Amt::Exact(1)), Amt::Unknown);
        assert_eq!(Amt::Exact(5).minus(Some(7)), Amt::Exact(0));
        assert_eq!(Amt::Exact(5).minus(None), Amt::UpTo(5));
        assert_eq!(Amt::Unknown.minus(Some(1)), Amt::Unknown);
    }

    #[test]
    fn test_fmt_type_shortens_only_framework() {
        let t: TypeTag = "0x2::coin::Coin<0x2::sui::SUI>".parse().unwrap();
        assert_eq!(fmt_type(&t), "0x2::coin::Coin<0x2::sui::SUI>");
        let u: TypeTag = "0x102::a::B".parse().unwrap();
        assert_eq!(fmt_type(&u), format!("0x{:0>64}::a::B", "102"));
    }

    #[test]
    fn test_chain_ids() {
        assert_eq!(Digest::new(MAINNET_CHAIN_ID).to_base58(), "4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S");
        assert_eq!(Digest::new(TESTNET_CHAIN_ID).to_base58(), "69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD");
    }

    #[test]
    fn test_garbage_rejected() {
        let ctx = SuiContext::new(&[]);
        assert!(matches!(review_sui_tx(&[], &[], &ctx), Err(SuiClearError::Malformed(_))));
        assert!(matches!(review_sui_tx(&[0, 0, 0xff], &[], &ctx), Err(SuiClearError::Malformed(_))));
        assert_eq!(SuiClearError::Malformed("non_canonical".into()).code(), "non_canonical");
    }
}
