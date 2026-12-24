//! Built-in token and contract tables (phase 1). Names shown on review
//! screens come only from here or from signed packs, never from the host.
//!
//! Every EVM entry was checked on-chain on 2026-11-30 (`symbol()` and
//! `decimals()` via publicnode RPC; chain id confirmed with `eth_chainId`).
//! Every Sui entry was checked with GraphQL `coinMetadata` on 2026-11-30.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmToken {
    pub chain_id: u64,
    pub address: [u8; 20],
    pub symbol: &'static str,
    pub decimals: u8,
    /// Admin can replace the code (proxy / forwarding).
    pub upgradeable: bool,
}

/// Parse a 0x-prefixed 20-byte hex address at compile-table build time.
pub(super) const fn h20(s: &str) -> [u8; 20] {
    let b = s.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nib(b[2 + 2 * i]) << 4) | nib(b[3 + 2 * i]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex"),
    }
}

pub const PERMIT2: [u8; 20] = h20("0x000000000022D473030F116dDEE9F6B43aC78BA3");

/// Chains where Permit2 is deployed at the canonical address (code size
/// 9152 bytes on each, checked 2026-11-30).
pub const PERMIT2_CHAINS: &[u64] = &[1, 8453, 11_155_111, 84_532];

pub const EVM_TOKENS: &[EvmToken] = &[
    // Ethereum mainnet
    EvmToken {
        chain_id: 1,
        address: h20("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        symbol: "USDC",
        decimals: 6,
        upgradeable: true,
    },
    EvmToken {
        chain_id: 1,
        address: h20("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        symbol: "WETH",
        decimals: 18,
        upgradeable: false,
    },
    EvmToken {
        chain_id: 1,
        address: h20("0xdAC17F958D2ee523a2206206994597C13D831ec7"),
        symbol: "USDT",
        decimals: 6,
        upgradeable: true,
    },
    EvmToken {
        chain_id: 1,
        address: h20("0x6B175474E89094C44Da98b954EedeAC495271d0F"),
        symbol: "DAI",
        decimals: 18,
        upgradeable: false,
    },
    EvmToken {
        chain_id: 1,
        address: h20("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
        symbol: "WBTC",
        decimals: 8,
        upgradeable: false,
    },
    // Base
    EvmToken {
        chain_id: 8453,
        address: h20("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        symbol: "USDC",
        decimals: 6,
        upgradeable: true,
    },
    EvmToken {
        chain_id: 8453,
        address: h20("0x4200000000000000000000000000000000000006"),
        symbol: "WETH",
        decimals: 18,
        upgradeable: false,
    },
    // Sepolia
    EvmToken {
        chain_id: 11_155_111,
        address: h20("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"),
        symbol: "USDC",
        decimals: 6,
        upgradeable: true,
    },
    EvmToken {
        chain_id: 11_155_111,
        address: h20("0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14"),
        symbol: "WETH",
        decimals: 18,
        upgradeable: false,
    },
    // Base Sepolia
    EvmToken {
        chain_id: 84_532,
        address: h20("0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
        symbol: "USDC",
        decimals: 6,
        upgradeable: true,
    },
    EvmToken {
        chain_id: 84_532,
        address: h20("0x4200000000000000000000000000000000000006"),
        symbol: "WETH",
        decimals: 18,
        upgradeable: false,
    },
];

pub fn evm_token(chain_id: u64, address: &[u8; 20]) -> Option<&'static EvmToken> {
    EVM_TOKENS.iter().find(|t| t.chain_id == chain_id && &t.address == address)
}

pub fn is_weth(chain_id: u64, address: &[u8; 20]) -> bool {
    evm_token(chain_id, address).map(|t| t.symbol == "WETH").unwrap_or(false)
}

pub fn is_usdc(chain_id: u64, address: &[u8; 20]) -> bool {
    evm_token(chain_id, address).map(|t| t.symbol == "USDC").unwrap_or(false)
}

pub fn is_permit2(chain_id: u64, address: &[u8; 20]) -> bool {
    address == &PERMIT2 && PERMIT2_CHAINS.contains(&chain_id)
}

/// Well-known non-token contracts (name only; no decoding implied).
/// Ethereum mainnet addresses from spec §6.1 (Sourcify-verified 2026-11-30).
pub const EVM_CONTRACTS: &[(u64, [u8; 20], &str)] = &[
    (1, h20("0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af"), "Uniswap Universal Router v2"),
    (1, h20("0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"), "Uniswap Universal Router v1.2"),
    (1, h20("0xEf1c6E67703c7BD7107eed8303Fbe6EC2554BF6B"), "Uniswap Universal Router v1"),
    // Base: Sourcify-verified 2026-12-02, sources identical to the chain-1 routers.
    (8453, h20("0x6fF5693b99212Da76ad316178A184AB56D299b43"), "Uniswap Universal Router v2"),
    (8453, h20("0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"), "Uniswap Universal Router v1.2"),
    (1, h20("0xE592427A0AEce92De3Edee1F18E0157C05861564"), "Uniswap V3 SwapRouter"),
    (1, h20("0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"), "Uniswap SwapRouter02"),
    (1, h20("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"), "Aave v3 Pool"),
    (1, h20("0x111111125421cA6dc452d289314280a0f8842A65"), "1inch Router v6"),
    (1, h20("0x0000000000000068F116a894984e2DB1123eB395"), "Seaport 1.6"),
];

/// Name for a well-known contract address (spenders, routers), if any.
pub fn evm_contract_name(chain_id: u64, address: &[u8; 20]) -> Option<&'static str> {
    if is_permit2(chain_id, address) {
        return Some("Uniswap Permit2");
    }
    if let Some((_, _, n)) = EVM_CONTRACTS.iter().find(|(c, a, _)| *c == chain_id && a == address) {
        return Some(n);
    }
    evm_token(chain_id, address).map(|t| t.symbol)
}

/// Is `address` a contract people normally approve: Permit2 or an entry of
/// `EVM_CONTRACTS` on this chain? Tokens have a name too, but nobody has a
/// reason to approve a token contract as spender, so they do not count.
pub fn is_known_spender(chain_id: u64, address: &[u8; 20]) -> bool {
    is_permit2(chain_id, address) || EVM_CONTRACTS.iter().any(|(c, a, _)| *c == chain_id && a == address)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiToken {
    /// Canonical coin type, address fully expanded to 64 hex digits except
    /// for the framework's `0x2` which is matched in both forms.
    pub coin_type: &'static str,
    pub symbol: &'static str,
    pub decimals: u8,
}

pub const SUI_TOKENS: &[SuiToken] = &[
    SuiToken {
        coin_type: "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI",
        symbol: "SUI",
        decimals: 9,
    },
    SuiToken {
        coin_type: "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC",
        symbol: "USDC",
        decimals: 6,
    },
    SuiToken {
        coin_type: "0xd30fb3f8914efdbeb7b8e85fae1d65dc584b44a1281f66737b92bb9f03a59d06::btc::BTC",
        symbol: "hBTC",
        decimals: 8,
    },
    SuiToken {
        coin_type: "0xdeeb7a4662eec9f2f3def03fb937a663dddaa2e215b8078a284d026b7946c270::deep::DEEP",
        symbol: "DEEP",
        decimals: 6,
    },
    SuiToken {
        coin_type: "0xf325ce1300e8dac124071d3152c5c5ee6174914f8bc2161e88329cf579246efc::afsui::AFSUI",
        symbol: "afSUI",
        decimals: 9,
    },
];

/// Look up a Sui coin type given as `<address>::<module>::<name>`, where the
/// address may be short ("0x2") or full; matching is on the expanded form.
pub fn sui_token(coin_type: &str) -> Option<&'static SuiToken> {
    let expanded = expand_sui_type(coin_type)?;
    SUI_TOKENS.iter().find(|t| t.coin_type == expanded)
}

/// Expand the address part of a struct tag to 64 lowercase hex digits.
pub fn expand_sui_type(t: &str) -> Option<String> {
    let mut parts = t.splitn(2, "::");
    let addr = parts.next()?;
    let rest = parts.next()?;
    let hex = addr.strip_prefix("0x")?;
    if hex.is_empty() || hex.len() > 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{:0>64}::{}", hex.to_ascii_lowercase(), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookups() {
        let usdc = h20("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
        assert_eq!(evm_token(1, &usdc).unwrap().decimals, 6);
        assert!(evm_token(8453, &usdc).is_none(), "tokens are per chain");
        assert!(is_permit2(8453, &PERMIT2));
        assert!(!is_permit2(10, &PERMIT2), "only chains we checked");
        assert_eq!(sui_token("0x2::sui::SUI").unwrap().symbol, "SUI");
        assert_eq!(
            sui_token("0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI")
                .unwrap()
                .decimals,
            9
        );
        assert!(sui_token("0x2::sui::FAKE").is_none());
        assert!(sui_token("sui::SUI").is_none());
    }
}
