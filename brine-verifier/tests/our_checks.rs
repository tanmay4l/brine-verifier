// Independent correctness checks — written from scratch.
//
// Strategy:
//   Section 1  — Keccak256 cross-checked against the `sha3` crate (different library, same algo)
//   Section 2  — RLP decoder against Ethereum Yellow Paper spec vectors
//   Section 3  — ecrecover: address must match k256 independent derivation
//   Section 4  — MPT proof exhaustion: every node must be present and uncorrupted

use brine_keccak::{Hasher, Keccak256};
use brine_rlp::{decode, decode_exact, RlpError, RlpIter};
use brine_verifier::{verify_account_proof, verify_storage_proof, VerifyError};
use serde::Deserialize;

// ── helpers ───────────────────────────────────────────────────────────────────

fn from_hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let owned;
    let normalized = if s.len() % 2 == 1 {
        owned = format!("0{s}");
        owned.as_str()
    } else {
        s
    };
    hex::decode(normalized).unwrap()
}

fn from_hex32(s: &str) -> [u8; 32] {
    from_hex(s).try_into().unwrap()
}

fn from_hex20(s: &str) -> [u8; 20] {
    from_hex(s).try_into().unwrap()
}

fn from_hex_u256(s: &str) -> [u8; 32] {
    let bytes = from_hex(s);
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

// ── Section 1: Keccak256 vs sha3 crate ───────────────────────────────────────
// sha3::Keccak256 and brine_keccak::Keccak256 are two independent implementations.
// Any mismatch means one is broken.

#[test]
fn keccak_empty_matches_sha3_crate() {
    use sha3::Digest;
    let reference: [u8; 32] = sha3::Keccak256::digest(b"").into();
    assert_eq!(Keccak256::hash(b""), reference);
}

#[test]
fn keccak_hello_matches_sha3_crate() {
    use sha3::Digest;
    let reference: [u8; 32] = sha3::Keccak256::digest(b"hello").into();
    assert_eq!(Keccak256::hash(b"hello"), reference);
}

#[test]
fn keccak_long_input_matches_sha3_crate() {
    use sha3::Digest;
    let input = b"the quick brown fox jumps over the lazy dog 1234567890";
    let reference: [u8; 32] = sha3::Keccak256::digest(input).into();
    assert_eq!(Keccak256::hash(input), reference);
}

#[test]
fn keccak_hashv_equals_single_hash_of_concat() {
    // hashv(&[a, b]) must give the same result as hash(a_concat_b)
    use sha3::Digest;
    let a = b"foo";
    let b = b"bar";
    let mut cat = Vec::new();
    cat.extend_from_slice(a);
    cat.extend_from_slice(b);
    let reference: [u8; 32] = sha3::Keccak256::digest(&cat).into();
    assert_eq!(Keccak256::hashv(&[a, b]), reference);
}

#[test]
fn keccak_different_inputs_produce_different_hashes() {
    let a = Keccak256::hash(b"Alice");
    let b = Keccak256::hash(b"Bob");
    assert_ne!(a, b);
}

// ── Section 2: RLP — Ethereum Yellow Paper Appendix B spec vectors ────────────

#[test]
fn rlp_bytes_0x00_to_0x7f_are_self_encoded() {
    // Per spec: single bytes 0x00–0x7f are their own encoding
    for &byte in &[0x00u8, 0x01, 0x42, 0x7f] {
        let buf = [byte];
        let (item, rest) = decode(&buf).unwrap();
        assert_eq!(item.payload, &[byte], "byte 0x{byte:02x} must self-encode");
        assert!(!item.is_list);
        assert!(rest.is_empty());
    }
}

#[test]
fn rlp_empty_byte_string_is_0x80() {
    // "" → 0x80  (Yellow Paper Table 1)
    let item = decode_exact(&[0x80]).unwrap();
    assert_eq!(item.payload, b"");
    assert!(!item.is_list);
}

#[test]
fn rlp_dog_is_0x83_then_bytes() {
    // "dog" → 0x83 0x64 0x6f 0x67  (Yellow Paper Table 1)
    let item = decode_exact(&[0x83, 0x64, 0x6f, 0x67]).unwrap();
    assert_eq!(item.payload, b"dog");
    assert!(!item.is_list);
}

#[test]
fn rlp_cat_dog_list() {
    // ["cat","dog"] → 0xc8 0x83 cat 0x83 dog  (Yellow Paper Table 1)
    let data = [0xc8u8, 0x83, 0x63, 0x61, 0x74, 0x83, 0x64, 0x6f, 0x67];
    let item = decode_exact(&data).unwrap();
    assert!(item.is_list);
    let elems: Vec<&[u8]> = RlpIter::new(item.payload)
        .map(|r| r.unwrap().payload)
        .collect();
    assert_eq!(elems, [b"cat".as_slice(), b"dog".as_slice()]);
}

#[test]
fn rlp_empty_list_is_0xc0() {
    // [] → 0xc0  (Yellow Paper Table 1)
    let item = decode_exact(&[0xc0]).unwrap();
    assert!(item.is_list);
    assert_eq!(RlpIter::new(item.payload).count(), 0);
}

#[test]
fn rlp_rejects_non_canonical_single_byte() {
    // The byte 0x42 must be encoded as [0x42], NOT [0x81, 0x42]
    assert_eq!(
        decode_exact(&[0x81, 0x42]),
        Err(RlpError::NonCanonicalLength),
    );
}

#[test]
fn rlp_rejects_truncated_payload() {
    // Prefix claims 3 bytes of payload; only 2 follow
    assert_eq!(
        decode_exact(&[0x83, 0x61, 0x62]),
        Err(RlpError::InputTooShort),
    );
}

#[test]
fn rlp_rejects_trailing_bytes_in_exact_mode() {
    assert_eq!(decode_exact(&[0x80, 0xFF]), Err(RlpError::TrailingBytes));
}

#[test]
fn rlp_decode_leaves_remainder() {
    // decode (not decode_exact) should return the leftover bytes
    let input = [0x83u8, 0x64, 0x6f, 0x67, 0xff, 0xee]; // "dog" + 2 extra
    let (item, rest) = decode(&input).unwrap();
    assert_eq!(item.payload, b"dog");
    assert_eq!(rest, [0xff, 0xee]);
}

// ── Section 3: ecrecover — address must match k256 independent derivation ─────
// We compute the Ethereum address TWO ways:
//   (a) from the public key directly (standard formula)
//   (b) by calling ecrecover on a message we signed
// They must agree.

#[cfg(not(target_os = "solana"))]
#[test]
fn ecrecover_returns_signers_ethereum_address() {
    use brine_verifier::ecrecover;
    use k256::ecdsa::SigningKey;
    use sha3::Digest;

    let sk = SigningKey::from_slice(&[
        0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe,
        0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad,
        0xbe, 0xef,
    ])
    .unwrap();

    // Derive Ethereum address from public key (the ground truth)
    let uncompressed = sk.verifying_key().to_encoded_point(false);
    let pubkey_bytes = &uncompressed.as_bytes()[1..65]; // strip 0x04 prefix
    let addr_hash = sha3::Keccak256::digest(pubkey_bytes);
    let mut expected_addr = [0u8; 20];
    expected_addr.copy_from_slice(&addr_hash[12..]);

    // Sign an arbitrary message with this key
    let msg_hash: [u8; 32] = sha3::Keccak256::digest(b"hello brine-verifier").into();
    let (sig, recid) = sk.sign_prehash_recoverable(&msg_hash).unwrap();
    let sig_bytes: [u8; 64] = sig.to_bytes().into();

    let got = ecrecover(&msg_hash, recid.to_byte(), &sig_bytes).unwrap();
    assert_eq!(
        got, expected_addr,
        "ecrecover must return the signer's Ethereum address"
    );
}

#[cfg(not(target_os = "solana"))]
#[test]
fn ecrecover_two_different_keys_give_two_different_addresses() {
    use brine_verifier::ecrecover;
    use k256::ecdsa::SigningKey;
    use sha3::Digest;

    let msg: [u8; 32] = sha3::Keccak256::digest(b"same message").into();
    let sk_a = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
    let sk_b = SigningKey::from_slice(&[0x22u8; 32]).unwrap();

    let (sig_a, rid_a) = sk_a.sign_prehash_recoverable(&msg).unwrap();
    let (sig_b, rid_b) = sk_b.sign_prehash_recoverable(&msg).unwrap();

    let addr_a = ecrecover(&msg, rid_a.to_byte(), &sig_a.to_bytes().into()).unwrap();
    let addr_b = ecrecover(&msg, rid_b.to_byte(), &sig_b.to_bytes().into()).unwrap();

    assert_ne!(
        addr_a, addr_b,
        "distinct keys must produce distinct addresses"
    );
}

#[cfg(not(target_os = "solana"))]
#[test]
fn ecrecover_with_wrong_message_does_not_return_correct_address() {
    use brine_verifier::ecrecover;
    use k256::ecdsa::SigningKey;
    use sha3::Digest;

    let sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
    let real_msg: [u8; 32] = sha3::Keccak256::digest(b"real").into();
    let fake_msg: [u8; 32] = sha3::Keccak256::digest(b"fake").into();

    let (sig, recid) = sk.sign_prehash_recoverable(&real_msg).unwrap();
    let sig_bytes: [u8; 64] = sig.to_bytes().into();

    let correct_addr = ecrecover(&real_msg, recid.to_byte(), &sig_bytes).unwrap();

    // Using the signature against a different message must recover a wrong address (or error)
    if let Ok(addr) = ecrecover(&fake_msg, recid.to_byte(), &sig_bytes) {
        assert_ne!(
            addr, correct_addr,
            "wrong message must not recover the correct address"
        );
    }
}

// ── Section 4: MPT proof exhaustion ──────────────────────────────────────────
// We use the real eth_getProof fixture for the WETH contract on mainnet.
// Tests do NOT just call the happy path — we systematically break the proof
// in every possible way and confirm that verification always fails.

#[derive(Deserialize)]
struct EthProofFixture {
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
    account_proof: Vec<String>,
    slot: String,
    value: String,
    proof: Vec<String>,
}

fn load_fixture() -> EthProofFixture {
    serde_json::from_str(include_str!("fixtures/eth_getProof_weth_slot3.json")).unwrap()
}

fn decode_nodes(hex_nodes: &[String]) -> Vec<Vec<u8>> {
    hex_nodes.iter().map(|s| from_hex(s)).collect()
}

// --- Storage proof ---

#[test]
fn storage_proof_correct_inputs_succeed() {
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let slot = from_hex32(&f.slot);
    let nodes = decode_nodes(&f.proof);
    let refs: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();

    let got = verify_storage_proof(&root, &slot, &refs).unwrap();
    assert_eq!(got.0, from_hex_u256(&f.value));
}

#[test]
fn storage_proof_fails_when_each_node_is_dropped_individually() {
    // Every node must be validated — dropping any one node must break verification.
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let slot = from_hex32(&f.slot);
    let nodes = decode_nodes(&f.proof);

    for drop_idx in 0..nodes.len() {
        let pruned: Vec<&[u8]> = nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != drop_idx)
            .map(|(_, v)| v.as_slice())
            .collect();
        assert!(
            verify_storage_proof(&root, &slot, &pruned).is_err(),
            "dropping node {drop_idx} should fail but succeeded"
        );
    }
}

#[test]
fn storage_proof_fails_when_each_node_is_bit_flipped() {
    // Flipping bit 0 of any node's first byte must invalidate the hash chain.
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let slot = from_hex32(&f.slot);
    let nodes = decode_nodes(&f.proof);

    for flip_idx in 0..nodes.len() {
        let mut tampered = nodes.clone();
        tampered[flip_idx][0] ^= 0x01;
        let refs: Vec<&[u8]> = tampered.iter().map(|v| v.as_slice()).collect();
        assert!(
            verify_storage_proof(&root, &slot, &refs).is_err(),
            "bit-flip in node {flip_idx} should fail but succeeded"
        );
    }
}

#[test]
fn storage_proof_fails_with_wrong_slot() {
    // Proof for slot S must not validate for any other slot S'.
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let nodes = decode_nodes(&f.proof);
    let refs: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();
    let correct_slot = from_hex32(&f.slot);

    // Adjacent slot (one bit different)
    let mut wrong_slot = correct_slot;
    wrong_slot[31] ^= 0x01;
    assert!(
        verify_storage_proof(&root, &wrong_slot, &refs).is_err(),
        "proof must not validate for a different slot"
    );
}

#[test]
fn storage_proof_fails_with_wrong_root() {
    let f = load_fixture();
    let nodes = decode_nodes(&f.proof);
    let refs: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();
    let slot = from_hex32(&f.slot);

    let mut wrong_root = from_hex32(&f.storage_root);
    wrong_root[0] ^= 0xFF;
    assert_eq!(
        verify_storage_proof(&wrong_root, &slot, &refs),
        Err(VerifyError::InvalidProof),
    );
}

#[test]
fn storage_proof_fails_with_empty_proof() {
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let slot = from_hex32(&f.slot);
    assert!(verify_storage_proof(&root, &slot, &[]).is_err());
}

#[test]
fn storage_proof_fails_when_nodes_are_in_reversed_order() {
    // The verifier must enforce top-down ordering.
    let f = load_fixture();
    let root = from_hex32(&f.storage_root);
    let slot = from_hex32(&f.slot);
    let nodes = decode_nodes(&f.proof);
    let mut reversed: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();
    reversed.reverse();
    assert!(
        verify_storage_proof(&root, &slot, &reversed).is_err(),
        "reversed proof must fail"
    );
}

// --- Account proof ---

#[test]
fn account_proof_correct_inputs_succeed() {
    let f = load_fixture();
    let state_root = from_hex32(&f.state_root);
    let address = from_hex20(&f.address);
    let nodes = decode_nodes(&f.account_proof);
    let refs: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();

    let account = verify_account_proof(&state_root, &address, &refs).unwrap();

    // Cross-check every field against the fixture's own reported values
    assert_eq!(account.nonce, from_hex_u256(&f.nonce), "nonce mismatch");
    assert_eq!(
        account.balance,
        from_hex_u256(&f.balance),
        "balance mismatch"
    );
    assert_eq!(
        account.storage_root,
        from_hex32(&f.storage_root),
        "storage_root mismatch"
    );
    assert_eq!(
        account.code_hash,
        from_hex32(&f.code_hash),
        "code_hash mismatch"
    );
}

#[test]
fn account_proof_fails_when_each_node_is_bit_flipped() {
    let f = load_fixture();
    let state_root = from_hex32(&f.state_root);
    let address = from_hex20(&f.address);
    let nodes = decode_nodes(&f.account_proof);

    for flip_idx in 0..nodes.len() {
        let mut tampered = nodes.clone();
        tampered[flip_idx][0] ^= 0x01;
        let refs: Vec<&[u8]> = tampered.iter().map(|v| v.as_slice()).collect();
        assert!(
            verify_account_proof(&state_root, &address, &refs).is_err(),
            "bit-flip in account proof node {flip_idx} should fail"
        );
    }
}

#[test]
fn account_proof_fails_for_wrong_address() {
    let f = load_fixture();
    let state_root = from_hex32(&f.state_root);
    let nodes = decode_nodes(&f.account_proof);
    let refs: Vec<&[u8]> = nodes.iter().map(|v| v.as_slice()).collect();

    let mut wrong_addr = from_hex20(&f.address);
    wrong_addr[0] ^= 0x01;
    assert!(
        verify_account_proof(&state_root, &wrong_addr, &refs).is_err(),
        "proof must not validate for a different address"
    );
}

#[test]
fn account_proof_storage_root_links_to_storage_proof() {
    // The account proof must return a storage_root that the storage proof actually validates against.
    // This checks the two proof layers are consistent with each other.
    let f = load_fixture();

    let state_root = from_hex32(&f.state_root);
    let address = from_hex20(&f.address);
    let acc_nodes = decode_nodes(&f.account_proof);
    let acc_refs: Vec<&[u8]> = acc_nodes.iter().map(|v| v.as_slice()).collect();

    let account = verify_account_proof(&state_root, &address, &acc_refs).unwrap();

    // Now use the storage_root from the account proof (NOT from the fixture field)
    let slot = from_hex32(&f.slot);
    let stor_nodes = decode_nodes(&f.proof);
    let stor_refs: Vec<&[u8]> = stor_nodes.iter().map(|v| v.as_slice()).collect();

    let got = verify_storage_proof(&account.storage_root, &slot, &stor_refs).unwrap();
    assert_eq!(got.0, from_hex_u256(&f.value));
}

#[test]
fn attestation_known_vector_matches_typescript_sdk() {
    use brine_verifier::encode_consensus_attestation_v1;
    let slot = 500u64;
    let exec = [0x11u8; 32];
    let beacon = [0x22u8; 32];
    let program_id = [0xBBu8; 32];
    let verifier_account = [0x01u8; 32];
    let hash =
        encode_consensus_attestation_v1(slot, &exec, &beacon, 1, &program_id, &verifier_account);
    let expected =
        hex::decode("de79a618f13c3bf5eb8efd43ec0cf7460f94dd425dfed51538dc88cfb5e15513").unwrap();
    assert_eq!(
        &hash,
        expected.as_slice(),
        "attestation hash must match TypeScript SDK"
    );
}
