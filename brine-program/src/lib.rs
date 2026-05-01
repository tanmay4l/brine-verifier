#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]

extern crate alloc;

use alloc::vec::Vec;
use brine_verifier::{
    apply_multisig_consensus_update, verify_account_proof, verify_storage_proof,
    ConsensusStateAccount, MultisigConsensusInput, MultisigConsensusPolicy, VerifierConfig,
    VerifyError, MAX_GUARDIANS, VERIFIER_ACCOUNT_LEN,
};
use pinocchio::error::ProgramError;
use pinocchio::{default_allocator, program_entrypoint, AccountView, Address, ProgramResult};

default_allocator!();
program_entrypoint!(process_instruction);

const IX_INITIALIZE: u8 = 0x00;
const IX_UPDATE_CONSENSUS: u8 = 0x01;
const IX_VERIFY_STORAGE: u8 = 0x02;
const IX_ROTATE_GUARDIANS: u8 = 0x03;
const CONSENSUS_OFFSET: usize = VerifierConfig::LEN;
const MAX_PROOF_NODES_PER_LAYER: usize = 65;
const MAX_PROOF_NODE_LEN: usize = 8 * 1024;
const MAX_PROOF_BUFFER_LEN: usize = 64 * 1024;
type ProofNodes<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>);

fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let ix = data.first().copied().ok_or(ProgramError::InvalidArgument)?;
    match ix {
        IX_INITIALIZE => initialize(program_id, accounts, &data[1..]),
        IX_UPDATE_CONSENSUS => update_consensus(program_id, accounts, &data[1..]),
        IX_VERIFY_STORAGE => verify_storage(program_id, accounts, &data[1..]),
        IX_ROTATE_GUARDIANS => rotate_guardians(program_id, accounts, &data[1..]),
        _ => Err(ProgramError::InvalidArgument),
    }
}

fn initialize(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let guardian_count = data[0] as usize;
    let threshold = data[1];
    let addrs_data = &data[2..];

    if guardian_count == 0 || guardian_count > MAX_GUARDIANS {
        return Err(ProgramError::InvalidInstructionData);
    }
    if threshold == 0 || threshold as usize > guardian_count {
        return Err(ProgramError::InvalidInstructionData);
    }
    if addrs_data.len() < guardian_count * 20 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let authority_key = {
        let auth = accounts.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
        if !auth.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        auth.address().to_bytes()
    };

    let verifier = accounts
        .get_mut(0)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !verifier.is_writable() || !verifier.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut account_data = verifier
        .try_borrow_mut()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    let bytes = &mut *account_data;
    if bytes.len() != VERIFIER_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    if VerifierConfig::is_initialized(&bytes[..CONSENSUS_OFFSET]) {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let mut cfg = VerifierConfig::new();
    cfg.guardian_count = guardian_count as u8;
    cfg.threshold = threshold;
    cfg.authority = authority_key;
    for i in 0..guardian_count {
        cfg.guardian_addresses[i].copy_from_slice(&addrs_data[i * 20..(i + 1) * 20]);
    }

    cfg.encode_into(&mut bytes[..CONSENSUS_OFFSET])
        .map_err(map_verify_error)?;
    ConsensusStateAccount::initialize_in_place(&mut bytes[CONSENSUS_OFFSET..])
        .map_err(map_verify_error)?;
    Ok(())
}

fn update_consensus(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 81 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut slot_bytes = [0u8; 8];
    slot_bytes.copy_from_slice(&data[0..8]);
    let finalized_slot = u64::from_le_bytes(slot_bytes);

    let mut exec_root = [0u8; 32];
    exec_root.copy_from_slice(&data[8..40]);

    let mut beacon_root = [0u8; 32];
    beacon_root.copy_from_slice(&data[40..72]);

    let mut chain_id_bytes = [0u8; 8];
    chain_id_bytes.copy_from_slice(&data[72..80]);
    let chain_id = u64::from_le_bytes(chain_id_bytes);

    let sig_count = data[80] as usize;
    let sigs_end = 81 + sig_count * 64;
    let recids_end = sigs_end + sig_count;
    if data.len() < recids_end {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut sigs: Vec<[u8; 64]> = Vec::with_capacity(sig_count);
    for i in 0..sig_count {
        let mut s = [0u8; 64];
        s.copy_from_slice(&data[81 + i * 64..81 + (i + 1) * 64]);
        sigs.push(s);
    }
    let recids = &data[sigs_end..recids_end];

    let verifier = accounts
        .get_mut(0)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !verifier.is_writable() || !verifier.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountData);
    }
    let verifier_account = verifier.address().to_bytes();
    let program_key = program_id.to_bytes();

    let mut account_data = verifier
        .try_borrow_mut()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    let bytes = &mut *account_data;
    if bytes.len() != VERIFIER_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }

    let cfg = VerifierConfig::decode(&bytes[..CONSENSUS_OFFSET]).map_err(map_verify_error)?;
    let mut state =
        ConsensusStateAccount::decode(&bytes[CONSENSUS_OFFSET..]).map_err(map_verify_error)?;

    let input = MultisigConsensusInput {
        finalized_slot,
        execution_state_root: exec_root,
        beacon_block_root: beacon_root,
        chain_id,
        program_id: program_key,
        verifier_account,
        signatures: &sigs,
        recovery_ids: recids,
    };
    let policy = MultisigConsensusPolicy::<MAX_GUARDIANS> {
        guardian_addresses: cfg.guardian_addresses,
        guardian_count: cfg.guardian_count,
        threshold: cfg.threshold,
    };

    apply_multisig_consensus_update(&mut state, &input, &policy).map_err(map_verify_error)?;
    ConsensusStateAccount::encode_into(&state, &mut bytes[CONSENSUS_OFFSET..])
        .map_err(map_verify_error)?;
    Ok(())
}

fn verify_storage(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 52 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut eth_address = [0u8; 20];
    eth_address.copy_from_slice(&data[0..20]);
    let mut storage_slot = [0u8; 32];
    storage_slot.copy_from_slice(&data[20..52]);

    let verifier = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !verifier.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountData);
    }
    let proof_buf_account = accounts.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;

    let verifier_data = verifier
        .try_borrow()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    let verifier_bytes = &*verifier_data;
    if verifier_bytes.len() != VERIFIER_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let state = ConsensusStateAccount::decode(&verifier_bytes[CONSENSUS_OFFSET..])
        .map_err(map_verify_error)?;
    drop(verifier_data);

    let proof_data = proof_buf_account
        .try_borrow()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    let buf = &*proof_data;
    let (acct_nodes, stor_nodes) = parse_proof_buffer(buf)?;

    let acct_proof: Vec<&[u8]> = acct_nodes.to_vec();
    let stor_proof: Vec<&[u8]> = stor_nodes.to_vec();

    let account_state =
        verify_account_proof(&state.execution_state_root, &eth_address, &acct_proof)
            .map_err(map_verify_error)?;
    let storage_value =
        verify_storage_proof(&account_state.storage_root, &storage_slot, &stor_proof)
            .map_err(map_verify_error)?;

    set_return_data(&storage_value.0);
    Ok(())
}

fn rotate_guardians(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let new_count = data[0] as usize;
    let new_threshold = data[1];
    let addrs_data = &data[2..];

    if new_count == 0 || new_count > MAX_GUARDIANS {
        return Err(ProgramError::InvalidInstructionData);
    }
    if new_threshold == 0 || new_threshold as usize > new_count {
        return Err(ProgramError::InvalidInstructionData);
    }
    if addrs_data.len() < new_count * 20 {
        return Err(ProgramError::InvalidInstructionData);
    }

    // accounts[1] must be a signer and match the stored authority
    let signer_key = {
        let auth = accounts.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
        if !auth.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        auth.address().to_bytes()
    };

    let verifier = accounts
        .get_mut(0)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !verifier.is_writable() || !verifier.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut account_data = verifier
        .try_borrow_mut()
        .map_err(|_| ProgramError::AccountBorrowFailed)?;
    let bytes = &mut *account_data;
    if bytes.len() != VERIFIER_ACCOUNT_LEN {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut cfg = VerifierConfig::decode(&bytes[..CONSENSUS_OFFSET]).map_err(map_verify_error)?;

    if cfg.authority != signer_key {
        return Err(ProgramError::MissingRequiredSignature);
    }

    cfg.guardian_count = new_count as u8;
    cfg.threshold = new_threshold;
    cfg.guardian_addresses = [[0u8; 20]; MAX_GUARDIANS];
    for i in 0..new_count {
        cfg.guardian_addresses[i].copy_from_slice(&addrs_data[i * 20..(i + 1) * 20]);
    }

    cfg.encode_into(&mut bytes[..CONSENSUS_OFFSET])
        .map_err(map_verify_error)?;
    Ok(())
}

fn parse_proof_buffer(buf: &[u8]) -> Result<ProofNodes<'_>, ProgramError> {
    if buf.len() < 4 || buf.len() > MAX_PROOF_BUFFER_LEN {
        return Err(ProgramError::InvalidAccountData);
    }

    let acct_node_count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let stor_node_count = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    if acct_node_count > MAX_PROOF_NODES_PER_LAYER || stor_node_count > MAX_PROOF_NODES_PER_LAYER {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut offset = 4usize;
    let acct_nodes = read_nodes(buf, &mut offset, acct_node_count)?;
    let stor_nodes = read_nodes(buf, &mut offset, stor_node_count)?;
    if offset != buf.len() {
        return Err(ProgramError::InvalidAccountData);
    }

    Ok((acct_nodes, stor_nodes))
}

fn read_nodes<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    count: usize,
) -> Result<Vec<&'a [u8]>, ProgramError> {
    let mut nodes: Vec<&'a [u8]> = Vec::with_capacity(count);
    for _ in 0..count {
        if *offset + 2 > buf.len() {
            return Err(ProgramError::InvalidAccountData);
        }
        let node_len = u16::from_le_bytes([buf[*offset], buf[*offset + 1]]) as usize;
        *offset += 2;
        if node_len == 0 || node_len > MAX_PROOF_NODE_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        if *offset + node_len > buf.len() {
            return Err(ProgramError::InvalidAccountData);
        }
        nodes.push(&buf[*offset..*offset + node_len]);
        *offset += node_len;
    }
    Ok(nodes)
}

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn set_return_data(data: &[u8]) {
    unsafe { pinocchio::syscalls::sol_set_return_data(data.as_ptr(), data.len() as u64) };
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn set_return_data(_data: &[u8]) {}

fn map_verify_error(e: VerifyError) -> ProgramError {
    match e {
        VerifyError::InvalidGuardianConfig => ProgramError::InvalidAccountData,
        VerifyError::ThresholdNotMet => ProgramError::MissingRequiredSignature,
        VerifyError::DuplicateSigner => ProgramError::InvalidArgument,
        VerifyError::StaleConsensusUpdate => ProgramError::InvalidArgument,
        VerifyError::InvalidConsensusProof => ProgramError::MissingRequiredSignature,
        VerifyError::InvalidPersistedState => ProgramError::InvalidAccountData,
        VerifyError::UnauthorizedRelayer => ProgramError::MissingRequiredSignature,
        _ => ProgramError::InvalidArgument,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brine_verifier::{
        encode_consensus_attestation_v1, ConsensusStateAccount, VerifierConfig,
        VERIFIER_ACCOUNT_LEN,
    };

    const TEST_CHAIN_ID: u64 = 1;
    const TEST_PROGRAM_ID: [u8; 32] = [0xBB; 32];
    const TEST_VERIFIER_ACCOUNT: [u8; 32] = [0x01; 32];

    fn make_verifier_account(
        guardian_count: u8,
        threshold: u8,
        authority: [u8; 32],
        addrs: &[[u8; 20]],
    ) -> Vec<u8> {
        let mut cfg = VerifierConfig::new();
        cfg.guardian_count = guardian_count;
        cfg.threshold = threshold;
        cfg.authority = authority;
        for (i, a) in addrs.iter().enumerate() {
            cfg.guardian_addresses[i] = *a;
        }
        let mut buf = vec![0u8; VERIFIER_ACCOUNT_LEN];
        cfg.encode_into(&mut buf[..VerifierConfig::LEN]).unwrap();
        ConsensusStateAccount::initialize_in_place(&mut buf[VerifierConfig::LEN..]).unwrap();
        buf
    }

    #[test]
    fn update_consensus_round_trip() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let sk = SigningKey::from_slice(&[0xAAu8; 32]).unwrap();
        let pk = sk.verifying_key().to_encoded_point(false);
        let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&h[12..]);

        let exec_root = [0x11u8; 32];
        let beacon_root = [0x22u8; 32];
        let slot = 500u64;
        let message = encode_consensus_attestation_v1(
            slot,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &TEST_VERIFIER_ACCOUNT,
        );
        let (sig, recid) = sk.sign_prehash_recoverable(&message).unwrap();
        let sig_bytes: [u8; 64] = sig.to_bytes().into();

        let account_buf = make_verifier_account(1, 1, [0u8; 32], &[addr]);
        let cfg = VerifierConfig::decode(&account_buf[..VerifierConfig::LEN]).unwrap();
        let mut state = ConsensusStateAccount::decode(&account_buf[VerifierConfig::LEN..]).unwrap();

        let input = MultisigConsensusInput {
            finalized_slot: slot,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &[sig_bytes],
            recovery_ids: &[recid.to_byte()],
        };
        let policy = MultisigConsensusPolicy::<MAX_GUARDIANS> {
            guardian_addresses: cfg.guardian_addresses,
            guardian_count: cfg.guardian_count,
            threshold: cfg.threshold,
        };

        apply_multisig_consensus_update(&mut state, &input, &policy).unwrap();
        assert_eq!(state.execution_state_root, exec_root);
        assert_eq!(state.finalized_slot, slot);
    }

    #[test]
    fn verifier_config_authority_round_trips() {
        let authority = [0xCAu8; 32];
        let addr = [0xABu8; 20];
        let buf = make_verifier_account(1, 1, authority, &[addr]);
        let cfg = VerifierConfig::decode(&buf[..VerifierConfig::LEN]).unwrap();
        assert_eq!(cfg.authority, authority);
        assert_eq!(cfg.guardian_addresses[0], addr);
    }

    #[test]
    fn proof_buffer_round_trip_parse() {
        let node1 = b"accountnode1data";
        let node2 = b"accountnode2data";
        let node3 = b"storagenodedata";

        let mut buf = Vec::new();
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&(node1.len() as u16).to_le_bytes());
        buf.extend_from_slice(node1);
        buf.extend_from_slice(&(node2.len() as u16).to_le_bytes());
        buf.extend_from_slice(node2);
        buf.extend_from_slice(&(node3.len() as u16).to_le_bytes());
        buf.extend_from_slice(node3);

        let acct_count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let stor_count = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        let mut offset = 4;
        let accts = read_nodes(&buf, &mut offset, acct_count).unwrap();
        let stors = read_nodes(&buf, &mut offset, stor_count).unwrap();

        assert_eq!(accts[0], node1.as_slice());
        assert_eq!(accts[1], node2.as_slice());
        assert_eq!(stors[0], node3.as_slice());
        assert_eq!(offset, buf.len());
    }

    #[test]
    fn proof_buffer_rejects_truncated_node() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&100u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 10]);

        let mut offset = 4;
        let result = read_nodes(&buf, &mut offset, 1);
        assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
    }

    #[test]
    fn proof_buffer_rejects_empty_node() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        let mut offset = 4;
        let result = read_nodes(&buf, &mut offset, 1);
        assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
    }

    #[test]
    fn proof_buffer_rejects_oversized_node() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&((MAX_PROOF_NODE_LEN + 1) as u16).to_le_bytes());
        buf.extend_from_slice(&vec![0u8; MAX_PROOF_NODE_LEN + 1]);

        let mut offset = 4;
        let result = read_nodes(&buf, &mut offset, 1);
        assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
    }

    #[test]
    fn proof_buffer_rejects_too_many_nodes() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_PROOF_NODES_PER_LAYER + 1) as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        let result = parse_proof_buffer(&buf);
        assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
    }

    #[test]
    fn proof_buffer_rejects_trailing_bytes() {
        let node = b"node";
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(node.len() as u16).to_le_bytes());
        buf.extend_from_slice(node);
        buf.push(0);

        let result = parse_proof_buffer(&buf);
        assert!(matches!(result, Err(ProgramError::InvalidAccountData)));
    }
}
