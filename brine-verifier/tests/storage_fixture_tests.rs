use brine_verifier::{verify_account_proof, verify_storage_proof, VerifyError};
use serde::Deserialize;

#[derive(Deserialize)]
struct EthGetProofFixture {
    #[serde(rename = "stateRoot")]
    state_root: String,
    address: String,
    nonce: String,
    balance: String,
    #[serde(rename = "codeHash")]
    code_hash: String,
    #[serde(rename = "storageRoot")]
    storage_root: String,
    #[serde(rename = "accountProof")]
    account_proof: std::vec::Vec<String>,
    slot: String,
    value: String,
    proof: std::vec::Vec<String>,
}

fn parse_hex<const N: usize>(hex_str: &str) -> [u8; N] {
    let bytes = parse_hex_vec(hex_str);
    bytes.try_into().unwrap()
}

fn parse_hex_u256(hex_str: &str) -> [u8; 32] {
    let bytes = parse_hex_vec(hex_str);
    let mut out = [0u8; 32];
    let start = 32 - bytes.len();
    out[start..].copy_from_slice(&bytes);
    out
}

fn parse_hex_address(hex_str: &str) -> [u8; 20] {
    let bytes = parse_hex_vec(hex_str);
    bytes.try_into().unwrap()
}

fn parse_hex_vec(hex_str: &str) -> std::vec::Vec<u8> {
    let s = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let owned;
    let normalized = if s.len() % 2 == 1 {
        owned = format!("0{s}");
        owned.as_str()
    } else {
        s
    };
    hex::decode(normalized).unwrap()
}

#[test]
fn validates_real_eth_getproof_fixture() {
    let fixture: EthGetProofFixture =
        serde_json::from_str(include_str!("fixtures/eth_getProof_weth_slot3.json")).unwrap();

    let storage_root = parse_hex::<32>(&fixture.storage_root);
    let slot = parse_hex::<32>(&fixture.slot);
    let mut proof_nodes = std::vec::Vec::<std::vec::Vec<u8>>::new();
    for node in &fixture.proof {
        proof_nodes.push(hex::decode(node.strip_prefix("0x").unwrap_or(node)).unwrap());
    }
    let proof_refs: std::vec::Vec<&[u8]> = proof_nodes.iter().map(|v| v.as_slice()).collect();

    let got = verify_storage_proof(&storage_root, &slot, &proof_refs).unwrap();
    let expected = parse_hex_u256(&fixture.value);
    assert_eq!(got.0, expected);

    let mut tampered_first = proof_nodes[0].clone();
    tampered_first[0] ^= 0x01;
    assert_eq!(
        verify_storage_proof(&storage_root, &slot, &[tampered_first.as_slice()]),
        Err(VerifyError::InvalidProof)
    );
}

#[test]
fn validates_real_eth_getproof_account_fixture() {
    let fixture: EthGetProofFixture =
        serde_json::from_str(include_str!("fixtures/eth_getProof_weth_slot3.json")).unwrap();

    let state_root = parse_hex::<32>(&fixture.state_root);
    let address = parse_hex_address(&fixture.address);
    let mut proof_nodes = std::vec::Vec::<std::vec::Vec<u8>>::new();
    for node in &fixture.account_proof {
        proof_nodes.push(hex::decode(node.strip_prefix("0x").unwrap_or(node)).unwrap());
    }
    let proof_refs: std::vec::Vec<&[u8]> = proof_nodes.iter().map(|v| v.as_slice()).collect();

    let account = verify_account_proof(&state_root, &address, &proof_refs).unwrap();
    assert_eq!(account.nonce, parse_hex_u256(&fixture.nonce));
    assert_eq!(account.balance, parse_hex_u256(&fixture.balance));
    assert_eq!(account.storage_root, parse_hex::<32>(&fixture.storage_root));
    assert_eq!(account.code_hash, parse_hex::<32>(&fixture.code_hash));

    let mut tampered_first = proof_nodes[0].clone();
    tampered_first[0] ^= 0x01;
    assert_eq!(
        verify_account_proof(&state_root, &address, &[tampered_first.as_slice()]),
        Err(VerifyError::InvalidProof)
    );
}
