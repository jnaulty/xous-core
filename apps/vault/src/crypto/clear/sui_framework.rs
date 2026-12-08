//! Built-in decoders for Sui framework calls (0x1 / 0x2 / 0x3), spec §1.5.3.
//!
//! The table below is the device's knowledge of each function's parameter
//! list (without the trailing `TxContext`, which a PTB never passes). It was
//! checked against mainnet 0x2 v62 / 0x3 v34 via GraphQL on 2026-11-30 and is
//! re-checked by the ignored live test `crypto-tests/tests/sui_ptb.rs`
//! (`framework_signatures_match_mainnet`).
//!
//! A call whose argument / type-argument count does not match its entry is
//! not decoded (it would abort on chain); the analyzer falls back to the
//! generic view for it.

use sui_sdk_types::Address;

/// One Move parameter, as the analyzer needs to understand it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P {
    /// `&mut Coin<$0>`
    MutCoin,
    /// `Coin<$0>` by value
    Coin,
    /// `vector<Coin<$0>>`
    VecCoin,
    /// `Balance<$0>` by value
    Balance,
    /// `&mut Balance<$0>`
    MutBalance,
    /// `Withdrawal<Balance<$0>>`
    Withdrawal,
    U64,
    VecU64,
    OptU64,
    Address,
    /// `&mut 0x3::sui_system::SuiSystemState`
    MutSystemState,
    /// `0x3::staking_pool::StakedSui` by value
    StakedSui,
    /// `0x3::staking_pool::FungibleStakedSui` by value
    FungibleStakedSui,
    /// `Coin<0x2::sui::SUI>` by value
    SuiCoin,
    /// `vector<Coin<0x2::sui::SUI>>`
    VecSuiCoin,
    /// `$0` by value (any object)
    AnyObj,
    /// `0x1::option::Option<$0>` by value
    Opt,
    /// `&mut 0x2::address_alias::AddressAliasState` (shared, 0xa)
    MutAliasState,
    /// `&mut 0x2::address_alias::AddressAliases` (the sender's, party-owned)
    MutAliases,
    /// `vector<address>`
    VecAddress,
}

impl P {
    /// The parameter as GraphQL `MoveFunction.parameters.repr` prints it,
    /// with framework addresses abbreviated to `0x1` / `0x2` / `0x3`.
    pub fn repr(&self) -> &'static str {
        match self {
            P::MutCoin => "&mut 0x2::coin::Coin<$0>",
            P::Coin => "0x2::coin::Coin<$0>",
            P::VecCoin => "vector<0x2::coin::Coin<$0>>",
            P::Balance => "0x2::balance::Balance<$0>",
            P::MutBalance => "&mut 0x2::balance::Balance<$0>",
            P::Withdrawal => "0x2::funds_accumulator::Withdrawal<0x2::balance::Balance<$0>>",
            P::U64 => "u64",
            P::VecU64 => "vector<u64>",
            P::OptU64 => "0x1::option::Option<u64>",
            P::Address => "address",
            P::MutSystemState => "&mut 0x3::sui_system::SuiSystemState",
            P::StakedSui => "0x3::staking_pool::StakedSui",
            P::FungibleStakedSui => "0x3::staking_pool::FungibleStakedSui",
            P::SuiCoin => "0x2::coin::Coin<0x2::sui::SUI>",
            P::VecSuiCoin => "vector<0x2::coin::Coin<0x2::sui::SUI>>",
            P::AnyObj => "$0",
            P::Opt => "0x1::option::Option<$0>",
            P::MutAliasState => "&mut 0x2::address_alias::AddressAliasState",
            P::MutAliases => "&mut 0x2::address_alias::AddressAliases",
            P::VecAddress => "vector<address>",
        }
    }
}

/// What the call does, for the analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fw {
    PaySplit,
    PaySplitVec,
    PaySplitAndTransfer,
    PayJoin,
    PayJoinVec,
    PayJoinVecAndTransfer,
    PayDivideAndKeep,
    CoinSplit,
    CoinJoin,
    CoinZero,
    CoinIntoBalance,
    CoinFromBalance,
    CoinDestroyZero,
    CoinSendFunds,
    CoinRedeemFunds,
    BalanceSendFunds,
    BalanceRedeemFunds,
    BalanceZero,
    BalanceJoin,
    PublicTransfer,
    PublicShare,
    PublicFreeze,
    AddStake,
    AddStakeNonEntry,
    AddStakeMulCoin,
    WithdrawStake,
    WithdrawStakeNonEntry,
    ConvertToFungible,
    RedeemFungible,
    OptionSome,
    OptionNone,
    OptionDestroySome,
    OptionDestroyNone,
    AliasEnable,
    AliasAdd,
    AliasReplaceAll,
    AliasRemove,
}

#[derive(Debug, Clone, Copy)]
pub struct FwEntry {
    /// Framework package: 1, 2 or 3.
    pub pkg: u8,
    pub module: &'static str,
    pub function: &'static str,
    pub type_args: usize,
    /// Parameters as passed in a PTB (no `TxContext`).
    pub params: &'static [P],
    /// The real function also takes a `TxContext` last (checked by the live test).
    pub ctx: bool,
    pub kind: Fw,
    /// Short label for the review heading.
    pub label: &'static str,
}

macro_rules! e {
    ($pkg:expr, $m:expr, $f:expr, $ta:expr, [$($p:ident),*], $ctx:expr, $k:ident, $l:expr) => {
        FwEntry { pkg: $pkg, module: $m, function: $f, type_args: $ta, params: &[$(P::$p),*], ctx: $ctx, kind: Fw::$k, label: $l }
    };
}

pub const FRAMEWORK: &[FwEntry] = &[
    e!(2, "pay", "split", 1, [MutCoin, U64], true, PaySplit, "Split coin (kept)"),
    e!(2, "pay", "split_vec", 1, [MutCoin, VecU64], true, PaySplitVec, "Split coin (kept)"),
    e!(2, "pay", "split_and_transfer", 1, [MutCoin, U64, Address], true, PaySplitAndTransfer, "Send coins"),
    e!(2, "pay", "join", 1, [MutCoin, Coin], false, PayJoin, "Merge coins"),
    e!(2, "pay", "join_vec", 1, [MutCoin, VecCoin], false, PayJoinVec, "Merge coins"),
    e!(2, "pay", "join_vec_and_transfer", 1, [VecCoin, Address], false, PayJoinVecAndTransfer, "Send coins"),
    e!(2, "pay", "divide_and_keep", 1, [MutCoin, U64], true, PayDivideAndKeep, "Divide coin (kept)"),
    e!(2, "coin", "split", 1, [MutCoin, U64], true, CoinSplit, "Split coin"),
    e!(2, "coin", "join", 1, [MutCoin, Coin], false, CoinJoin, "Merge coins"),
    e!(2, "coin", "zero", 1, [], true, CoinZero, "Zero coin"),
    e!(2, "coin", "into_balance", 1, [Coin], false, CoinIntoBalance, "Coin to balance"),
    e!(2, "coin", "from_balance", 1, [Balance], true, CoinFromBalance, "Balance to coin"),
    e!(2, "coin", "destroy_zero", 1, [Coin], false, CoinDestroyZero, "Destroy empty coin"),
    e!(2, "coin", "send_funds", 1, [Coin, Address], false, CoinSendFunds, "Send to address balance"),
    e!(2, "coin", "redeem_funds", 1, [Withdrawal], true, CoinRedeemFunds, "Redeem withdrawal"),
    e!(2, "balance", "send_funds", 1, [Balance, Address], false, BalanceSendFunds, "Send to address balance"),
    e!(2, "balance", "redeem_funds", 1, [Withdrawal], false, BalanceRedeemFunds, "Redeem withdrawal"),
    e!(2, "balance", "zero", 1, [], false, BalanceZero, "Zero balance"),
    e!(2, "balance", "join", 1, [MutBalance, Balance], false, BalanceJoin, "Merge balances"),
    e!(2, "transfer", "public_transfer", 1, [AnyObj, Address], false, PublicTransfer, "Transfer object"),
    e!(2, "transfer", "public_share_object", 1, [AnyObj], false, PublicShare, "SHARE object"),
    e!(2, "transfer", "public_freeze_object", 1, [AnyObj], false, PublicFreeze, "FREEZE object"),
    e!(1, "option", "some", 1, [AnyObj], false, OptionSome, "Wrap in option"),
    e!(1, "option", "none", 1, [], false, OptionNone, "Empty option"),
    e!(1, "option", "destroy_some", 1, [Opt], false, OptionDestroySome, "Unwrap option"),
    e!(1, "option", "destroy_none", 1, [Opt], false, OptionDestroyNone, "Drop empty option"),
    e!(2, "address_alias", "enable", 0, [MutAliasState], true, AliasEnable, "Enable address aliases"),
    e!(2, "address_alias", "add", 0, [MutAliases, Address], false, AliasAdd, "ADD ACCOUNT SIGNER"),
    e!(
        2,
        "address_alias",
        "replace_all",
        0,
        [MutAliases, VecAddress],
        false,
        AliasReplaceAll,
        "REPLACE ACCOUNT SIGNERS"
    ),
    e!(2, "address_alias", "remove", 0, [MutAliases, Address], false, AliasRemove, "Remove account signer"),
    e!(
        3,
        "sui_system",
        "request_add_stake",
        0,
        [MutSystemState, SuiCoin, Address],
        true,
        AddStake,
        "Stake SUI"
    ),
    e!(
        3,
        "sui_system",
        "request_add_stake_non_entry",
        0,
        [MutSystemState, SuiCoin, Address],
        true,
        AddStakeNonEntry,
        "Stake SUI"
    ),
    e!(
        3,
        "sui_system",
        "request_add_stake_mul_coin",
        0,
        [MutSystemState, VecSuiCoin, OptU64, Address],
        true,
        AddStakeMulCoin,
        "Stake SUI"
    ),
    e!(
        3,
        "sui_system",
        "request_withdraw_stake",
        0,
        [MutSystemState, StakedSui],
        true,
        WithdrawStake,
        "Unstake SUI"
    ),
    e!(
        3,
        "sui_system",
        "request_withdraw_stake_non_entry",
        0,
        [MutSystemState, StakedSui],
        true,
        WithdrawStakeNonEntry,
        "Unstake SUI"
    ),
    e!(
        3,
        "sui_system",
        "convert_to_fungible_staked_sui",
        0,
        [MutSystemState, StakedSui],
        true,
        ConvertToFungible,
        "Convert staked SUI"
    ),
    e!(
        3,
        "sui_system",
        "redeem_fungible_staked_sui",
        0,
        [MutSystemState, FungibleStakedSui],
        true,
        RedeemFungible,
        "Redeem staked SUI"
    ),
];

/// `0x1`, `0x2` or `0x3` → 1 / 2 / 3.
pub fn framework_pkg(addr: &Address) -> Option<u8> {
    let b = addr.inner();
    if b[..31].iter().all(|&x| x == 0) && (1..=3).contains(&b[31]) { Some(b[31]) } else { None }
}

pub fn lookup(package: &Address, module: &str, function: &str) -> Option<&'static FwEntry> {
    let pkg = framework_pkg(package)?;
    FRAMEWORK.iter().find(|e| e.pkg == pkg && e.module == module && e.function == function)
}

/// Well-known shared system objects (fixed IDs).
pub fn system_object_name(id: &Address) -> Option<&'static str> {
    let b = id.inner();
    if !b[..30].iter().all(|&x| x == 0) {
        return None;
    }
    match (b[30], b[31]) {
        (0, 5) => Some("SuiSystemState"),
        (0, 6) => Some("Clock"),
        (0, 8) => Some("Random"),
        (0x04, 0x03) => Some("DenyList"),
        (0, 0x0a) => Some("AddressAliasState"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookup() {
        let e = lookup(&Address::THREE, "sui_system", "request_add_stake").unwrap();
        assert_eq!(e.kind, Fw::AddStake);
        assert!(lookup(&Address::TWO, "sui_system", "request_add_stake").is_none());
        let mut fake = [0u8; 32];
        fake[0] = 1;
        fake[31] = 2;
        assert!(lookup(&Address::new(fake), "pay", "split").is_none(), "only the real 0x2");
        assert_eq!(system_object_name(&Address::from_static("0x6")), Some("Clock"));
        assert_eq!(system_object_name(&Address::from_static("0x403")), Some("DenyList"));
    }
}

/// ID of the `AddressAliases` object of `owner`: a derived object of
/// `AddressAliasState` (0xa) keyed by `0x2::address_alias::AliasKey(owner)`
/// (sui-types `address_alias::address_aliases_object_id`).
pub fn address_aliases_id(owner: &Address) -> Address {
    use sui_sdk_types::{Identifier, StructTag, TypeTag};
    let key = TypeTag::Struct(Box::new(StructTag::new(
        Address::TWO,
        Identifier::from_static("address_alias"),
        Identifier::from_static("AliasKey"),
        vec![],
    )));
    Address::from_static("0xa").derive_object_id(&key, owner.inner())
}
