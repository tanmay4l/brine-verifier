// Pure-host logic tests — no SBF artifact, no mollusk.
// Run with: cargo test -p brine-program --test verify_logic
//
// These tests verify the core MPT proof logic (account + storage) that
// brine-program's VerifyStorage instruction delegates to brine-verifier.
// They provide fast, CI-safe coverage that doesn't require `cargo build-sbf`.

mod weth_fixture;

use brine_verifier::{verify_account_proof, verify_storage_proof};

// ── full chain ────────────────────────────────────────────────────────────────

#[test]
fn weth_slot2_account_then_storage_proof_chain() {
    let account_state = verify_account_proof(
        &weth_fixture::STATE_ROOT,
        &weth_fixture::ETH_ADDR,
        &weth_fixture::ACCOUNT_PROOF,
    )
    .expect("account proof should verify");

    let value = verify_storage_proof(
        &account_state.storage_root,
        &weth_fixture::STORAGE_SLOT,
        &weth_fixture::STORAGE_PROOF,
    )
    .expect("storage proof should verify");

    assert_eq!(value.0, weth_fixture::STORAGE_VALUE);
}

// ── account proof alone ───────────────────────────────────────────────────────

#[test]
fn account_proof_returns_expected_storage_root() {
    // WETH storage root is embedded in ACCT_NODE_8 bytes [50..82].
    const EXPECTED_STORAGE_ROOT: [u8; 32] = [
        140, 4, 46, 87, 176, 237, 17, 118, 93, 163, 194, 224, 186, 110, 111, 54, 6, 85, 39, 249,
        69, 61, 225, 167, 69, 105, 114, 125, 181, 5, 223, 83,
    ];

    let account_state = verify_account_proof(
        &weth_fixture::STATE_ROOT,
        &weth_fixture::ETH_ADDR,
        &weth_fixture::ACCOUNT_PROOF,
    )
    .expect("account proof should verify");

    assert_eq!(account_state.storage_root, EXPECTED_STORAGE_ROOT);
    // WETH is an ERC-20: nonce = 1 (stored big-endian in 32 bytes)
    assert_eq!(account_state.nonce[31], 1);
    assert!(account_state.nonce[..31].iter().all(|b| *b == 0));
}

// ── storage proof alone (given known storage root) ───────────────────────────

#[test]
fn storage_proof_returns_slot2_value() {
    // Storage root from account proof above.
    const STORAGE_ROOT: [u8; 32] = [
        140, 4, 46, 87, 176, 237, 17, 118, 93, 163, 194, 224, 186, 110, 111, 54, 6, 85, 39, 249,
        69, 61, 225, 167, 69, 105, 114, 125, 181, 5, 223, 83,
    ];

    let value = verify_storage_proof(
        &STORAGE_ROOT,
        &weth_fixture::STORAGE_SLOT,
        &weth_fixture::STORAGE_PROOF,
    )
    .expect("storage proof should verify");

    assert_eq!(value.0, weth_fixture::STORAGE_VALUE);
    // Value 18 in left-padded form
    assert_eq!(value.0[31], 18);
    assert!(value.0[..31].iter().all(|b| *b == 0));
}

// ── rejection cases ───────────────────────────────────────────────────────────

#[test]
fn account_proof_rejects_wrong_state_root() {
    let bad_root = [0x00u8; 32];
    let result = verify_account_proof(
        &bad_root,
        &weth_fixture::ETH_ADDR,
        &weth_fixture::ACCOUNT_PROOF,
    );
    assert!(result.is_err(), "wrong state root must be rejected");
}

#[test]
fn account_proof_rejects_tampered_node() {
    let mut tampered = weth_fixture::ACCT_NODE_0;
    tampered[100] ^= 0xff;
    let proof: &[&[u8]] = &[
        &tampered,
        &weth_fixture::ACCT_NODE_1,
        &weth_fixture::ACCT_NODE_2,
        &weth_fixture::ACCT_NODE_3,
        &weth_fixture::ACCT_NODE_4,
        &weth_fixture::ACCT_NODE_5,
        &weth_fixture::ACCT_NODE_6,
        &weth_fixture::ACCT_NODE_7,
        &weth_fixture::ACCT_NODE_8,
    ];
    let result = verify_account_proof(&weth_fixture::STATE_ROOT, &weth_fixture::ETH_ADDR, proof);
    assert!(result.is_err(), "tampered node must be rejected");
}

#[test]
fn storage_proof_rejects_wrong_slot() {
    const STORAGE_ROOT: [u8; 32] = [
        140, 4, 46, 87, 176, 237, 17, 118, 93, 163, 194, 224, 186, 110, 111, 54, 6, 85, 39, 249,
        69, 61, 225, 167, 69, 105, 114, 125, 181, 5, 223, 83,
    ];
    let wrong_slot = [0x99u8; 32];
    let result = verify_storage_proof(&STORAGE_ROOT, &wrong_slot, &weth_fixture::STORAGE_PROOF);
    assert!(result.is_err(), "wrong storage slot must be rejected");
}

#[test]
fn storage_proof_rejects_empty_proof() {
    const STORAGE_ROOT: [u8; 32] = [
        140, 4, 46, 87, 176, 237, 17, 118, 93, 163, 194, 224, 186, 110, 111, 54, 6, 85, 39, 249,
        69, 61, 225, 167, 69, 105, 114, 125, 181, 5, 223, 83,
    ];
    let result = verify_storage_proof(&STORAGE_ROOT, &weth_fixture::STORAGE_SLOT, &[]);
    assert!(result.is_err(), "empty proof must be rejected");
}

// ── proof-buffer wire format (same logic as VerifyStorage instruction) ────────

#[test]
fn proof_buffer_parse_and_verify_round_trip() {
    // Build the same wire format that VerifyStorage parses from the proof_buffer account.
    let acct_nodes = weth_fixture::ACCOUNT_PROOF;
    let stor_nodes = weth_fixture::STORAGE_PROOF;

    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&(acct_nodes.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(stor_nodes.len() as u16).to_le_bytes());
    for node in acct_nodes.iter().chain(stor_nodes.iter()) {
        buf.extend_from_slice(&(node.len() as u16).to_le_bytes());
        buf.extend_from_slice(node);
    }

    // Parse (mirrors brine-program's read_nodes logic)
    let acct_count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let stor_count = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    assert_eq!(acct_count, 9);
    assert_eq!(stor_count, 7);

    let mut offset = 4usize;
    let mut parsed_acct: Vec<&[u8]> = Vec::new();
    let mut parsed_stor: Vec<&[u8]> = Vec::new();
    for _ in 0..acct_count {
        let len = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
        parsed_acct.push(&buf[offset..offset + len]);
        offset += len;
    }
    for _ in 0..stor_count {
        let len = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
        parsed_stor.push(&buf[offset..offset + len]);
        offset += len;
    }
    assert_eq!(offset, buf.len());

    let account_state = verify_account_proof(
        &weth_fixture::STATE_ROOT,
        &weth_fixture::ETH_ADDR,
        &parsed_acct,
    )
    .expect("account proof");
    let value = verify_storage_proof(
        &account_state.storage_root,
        &weth_fixture::STORAGE_SLOT,
        &parsed_stor,
    )
    .expect("storage proof");
    assert_eq!(value.0, weth_fixture::STORAGE_VALUE);
}
