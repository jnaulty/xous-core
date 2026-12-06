//! Live mempool.space checks (ignored by default; read-only, spends nothing).

use vault_crypto_tests::crypto::btc::BtcNetwork;
use vault_crypto_tests::crypto::btc::esplora::EsploraClient;

#[test]
#[ignore]
fn esplora_endpoints_parse() {
    for net in [BtcNetwork::Mainnet, BtcNetwork::Testnet4, BtcNetwork::Signet] {
        let c = EsploraClient::new(net);
        let f = c.fee_rates().expect("fee rates");
        println!("{}: fees fastest {} / 30m {} / 1h {} / min {} sat/vB", net.name(), f.fastest, f.half_hour, f.hour, f.minimum);
        assert!(f.minimum >= 1 && f.fastest >= f.minimum);
    }
    // BIP-84 test-vector address: a well-known, publicly reused address.
    let utxos = EsploraClient::new(BtcNetwork::Mainnet)
        .confirmed_utxos(
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            &hex::decode("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2").unwrap(),
        )
        .expect("utxo query");
    println!("abandon...about mainnet address: {} confirmed UTXOs, {} sats", utxos.len(), utxos.iter().map(|u| u.value).sum::<u64>());
}
