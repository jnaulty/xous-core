//! Emulator testing: rewrite a real Hashi deposit-request transaction
//! (tests/data/hashi/deposit_N.b64) for another outpoint, amount, recipient
//! and sender. Prints the new TransactionData as base64.
//!
//!   cargo run --example hashi_deposit_tx -- tests/data/hashi/deposit_0.b64 \
//!       <txid display hex> <vout> <sats> <recipient 0x… | none> <sender 0x…>
use base64ct::{Base64, Encoding};
use sui_sdk_types::{Address, Input, Transaction, TransactionKind};

fn addr(s: &str) -> Address { s.parse().expect("address") }

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    assert_eq!(a.len(), 6, "fixture txid vout sats recipient|none sender");
    let raw = Base64::decode_vec(std::fs::read_to_string(&a[0]).unwrap().trim()).unwrap();
    let mut tx: Transaction = bcs::from_bytes(&raw).unwrap();
    let mut txid = hex::decode(&a[1]).unwrap();
    assert_eq!(txid.len(), 32);
    txid.reverse(); // Hashi stores the txid in internal byte order
    let vout: u32 = a[2].parse().unwrap();
    let sats: u64 = a[3].parse().unwrap();
    let recipient = if a[4] == "none" {
        vec![0]
    } else {
        let mut v = vec![1];
        v.extend_from_slice(addr(&a[4]).as_bytes());
        v
    };
    let sender = addr(&a[5]);
    let TransactionKind::ProgrammableTransaction(p) = &mut tx.kind else { panic!("not a PTB") };
    p.inputs[0] = Input::Pure(txid);
    p.inputs[1] = Input::Pure(vout.to_le_bytes().to_vec());
    p.inputs[2] = Input::Pure(sats.to_le_bytes().to_vec());
    p.inputs[3] = Input::Pure(recipient);
    tx.sender = sender;
    tx.gas_payment.owner = sender;
    println!("{}", Base64::encode_string(&bcs::to_bytes(&tx).unwrap()));
}
