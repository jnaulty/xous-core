//! EVM chains the wallet signs for (owner decision D15: Ethereum and Base,
//! plus their testnets). Anything else is refused by `sign_transaction`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmChain {
    pub id: u64,
    pub name: &'static str,
    pub native: &'static str,
    pub testnet: bool,
}

pub const CHAINS: &[EvmChain] = &[
    EvmChain { id: 1, name: "Ethereum", native: "ETH", testnet: false },
    EvmChain { id: 8453, name: "Base", native: "ETH", testnet: false },
    EvmChain { id: 11_155_111, name: "Sepolia", native: "ETH", testnet: true },
    EvmChain { id: 84_532, name: "Base Sepolia", native: "ETH", testnet: true },
];

pub fn evm_chain(id: u64) -> Option<&'static EvmChain> { CHAINS.iter().find(|c| c.id == id) }

/// "Ethereum (chain 1)" / "Base Sepolia (chain 84532, testnet)".
pub fn evm_chain_label(id: u64) -> String {
    match evm_chain(id) {
        Some(c) if c.testnet => format!("{} (chain {}, testnet)", c.name, c.id),
        Some(c) => format!("{} (chain {})", c.name, c.id),
        None => format!("Unknown chain {}", id),
    }
}
