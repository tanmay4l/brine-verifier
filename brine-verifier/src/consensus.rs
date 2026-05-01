use crate::{ecrecover, VerifyError};
use brine_keccak::{Hasher, Keccak256};
use solana_bn254::prelude::{
    alt_bn128_g1_addition_be, alt_bn128_g1_multiplication_be, alt_bn128_pairing_be,
    ALT_BN128_G1_ADDITION_INPUT_SIZE, ALT_BN128_G1_MULTIPLICATION_INPUT_SIZE,
    ALT_BN128_PAIRING_ELEMENT_SIZE, ALT_BN128_PAIRING_OUTPUT_SIZE,
};

const G1_SIZE: usize = 64;
const G2_SIZE: usize = 128;
const SCALAR_SIZE: usize = 32;
const GROTH16_PROOF_SIZE: usize = G1_SIZE + G2_SIZE + G1_SIZE;
const PAIRING_TERMS: usize = 4;
const PAIRING_CHECK_TRUE_SUFFIX: u8 = 1;
const CANONICAL_ZK_INPUT_COUNT: usize = 4;
const CANONICAL_ZK_PUBLIC_INPUTS_LEN: usize = CANONICAL_ZK_INPUT_COUNT * SCALAR_SIZE;
const ZK_PUBLIC_INPUT_DOMAIN_TAG: &[u8] = b"brine-verifier:zk-consensus:v1";
type Groth16ProofParts = ([u8; G1_SIZE], [u8; G2_SIZE], [u8; G1_SIZE]);
const BN254_MODULUS_BE: [u8; SCALAR_SIZE] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusRootState {
    pub finalized_slot: u64,
    pub execution_state_root: [u8; 32],
    pub beacon_block_root: [u8; 32],
}

impl ConsensusRootState {
    pub const fn new() -> Self {
        Self {
            finalized_slot: 0,
            execution_state_root: [0u8; 32],
            beacon_block_root: [0u8; 32],
        }
    }
}

impl Default for ConsensusRootState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedConsensusUpdate {
    pub finalized_slot: u64,
    pub execution_state_root: [u8; 32],
    pub beacon_block_root: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkConsensusInput<'a> {
    pub proof_bytes: &'a [u8],
    pub public_inputs: &'a [u8],
    pub finalized_slot: u64,
    pub execution_state_root: [u8; 32],
    pub beacon_block_root: [u8; 32],
}

pub trait ZkConsensusVerifier {
    fn verify(&self, input: &ZkConsensusInput<'_>) -> Result<VerifiedConsensusUpdate, VerifyError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Groth16VerifyingKey<'a> {
    pub alpha_g1: [u8; G1_SIZE],
    pub beta_g2: [u8; G2_SIZE],
    pub gamma_g2: [u8; G2_SIZE],
    pub delta_g2: [u8; G2_SIZE],
    pub gamma_abc_g1: &'a [[u8; G1_SIZE]],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Groth16Bn254Verifier<'a> {
    pub vk: &'a Groth16VerifyingKey<'a>,
}

impl ZkConsensusVerifier for Groth16Bn254Verifier<'_> {
    fn verify(&self, input: &ZkConsensusInput<'_>) -> Result<VerifiedConsensusUpdate, VerifyError> {
        let vk = self.vk;
        if vk.gamma_abc_g1.is_empty()
            || is_zero_g1(&vk.alpha_g1)
            || is_zero_g2(&vk.beta_g2)
            || is_zero_g2(&vk.gamma_g2)
            || is_zero_g2(&vk.delta_g2)
            || is_zero_g1(&vk.gamma_abc_g1[0])
        {
            return Err(VerifyError::InvalidConsensusProof);
        }

        let (proof_a, proof_b, proof_c) = parse_groth16_proof(input.proof_bytes)?;

        let expected_inputs = encode_zk_public_inputs_v1(
            input.finalized_slot,
            &input.execution_state_root,
            &input.beacon_block_root,
        );
        if input.public_inputs != expected_inputs {
            return Err(VerifyError::InvalidConsensusProof);
        }

        let mut chunks = input.public_inputs.chunks_exact(SCALAR_SIZE);
        if !chunks.remainder().is_empty() {
            return Err(VerifyError::InvalidConsensusProof);
        }
        let scalar_count = chunks.len();
        if scalar_count + 1 != vk.gamma_abc_g1.len() {
            return Err(VerifyError::InvalidConsensusProof);
        }

        let mut vk_x = vk.gamma_abc_g1[0];
        for (i, scalar_bytes) in chunks.by_ref().enumerate() {
            if !lt_be(scalar_bytes, &BN254_MODULUS_BE) {
                return Err(VerifyError::InvalidConsensusProof);
            }
            let mut scalar = [0u8; SCALAR_SIZE];
            scalar.copy_from_slice(scalar_bytes);
            let term = g1_mul_scalar_be(&vk.gamma_abc_g1[i + 1], &scalar)?;
            vk_x = g1_add_be(&vk_x, &term)?;
        }

        let mut pairing_input = [0u8; PAIRING_TERMS * ALT_BN128_PAIRING_ELEMENT_SIZE];
        write_pair(&mut pairing_input, 0, &proof_a, &proof_b);
        write_pair(&mut pairing_input, 1, &negate_g1_be(&vk_x), &vk.gamma_g2);
        write_pair(&mut pairing_input, 2, &negate_g1_be(&proof_c), &vk.delta_g2);
        write_pair(
            &mut pairing_input,
            3,
            &negate_g1_be(&vk.alpha_g1),
            &vk.beta_g2,
        );

        let pairing_out =
            alt_bn128_pairing_be(&pairing_input).map_err(|_| VerifyError::InvalidConsensusProof)?;
        if !is_pairing_true_output(&pairing_out) {
            return Err(VerifyError::InvalidConsensusProof);
        }

        Ok(VerifiedConsensusUpdate {
            finalized_slot: input.finalized_slot,
            execution_state_root: input.execution_state_root,
            beacon_block_root: input.beacon_block_root,
        })
    }
}

pub fn encode_zk_public_inputs_v1(
    finalized_slot: u64,
    execution_state_root: &[u8; 32],
    beacon_block_root: &[u8; 32],
) -> [u8; CANONICAL_ZK_PUBLIC_INPUTS_LEN] {
    let mut out = [0u8; CANONICAL_ZK_PUBLIC_INPUTS_LEN];
    let mut index = 0usize;

    let domain_scalar = bytes32_to_bn254_scalar(&Keccak256::hash(ZK_PUBLIC_INPUT_DOMAIN_TAG));
    out[index..index + SCALAR_SIZE].copy_from_slice(&domain_scalar);
    index += SCALAR_SIZE;

    let mut slot_scalar = [0u8; SCALAR_SIZE];
    slot_scalar[SCALAR_SIZE - 8..].copy_from_slice(&finalized_slot.to_be_bytes());
    out[index..index + SCALAR_SIZE].copy_from_slice(&slot_scalar);
    index += SCALAR_SIZE;

    let execution_scalar = bytes32_to_bn254_scalar(execution_state_root);
    out[index..index + SCALAR_SIZE].copy_from_slice(&execution_scalar);
    index += SCALAR_SIZE;

    let beacon_scalar = bytes32_to_bn254_scalar(beacon_block_root);
    out[index..index + SCALAR_SIZE].copy_from_slice(&beacon_scalar);

    out
}

pub fn apply_zk_consensus_update<V: ZkConsensusVerifier>(
    state: &mut ConsensusRootState,
    input: &ZkConsensusInput<'_>,
    verifier: &V,
) -> Result<VerifiedConsensusUpdate, VerifyError> {
    let update = verifier.verify(input)?;
    apply_verified_update(state, update)
}

#[inline(always)]
fn apply_verified_update(
    state: &mut ConsensusRootState,
    update: VerifiedConsensusUpdate,
) -> Result<VerifiedConsensusUpdate, VerifyError> {
    if update.finalized_slot <= state.finalized_slot {
        return Err(VerifyError::StaleConsensusUpdate);
    }
    state.finalized_slot = update.finalized_slot;
    state.execution_state_root = update.execution_state_root;
    state.beacon_block_root = update.beacon_block_root;
    Ok(update)
}

fn parse_groth16_proof(input: &[u8]) -> Result<Groth16ProofParts, VerifyError> {
    if input.len() != GROTH16_PROOF_SIZE {
        return Err(VerifyError::InvalidConsensusProof);
    }
    let mut a = [0u8; G1_SIZE];
    let mut b = [0u8; G2_SIZE];
    let mut c = [0u8; G1_SIZE];
    a.copy_from_slice(&input[..G1_SIZE]);
    b.copy_from_slice(&input[G1_SIZE..G1_SIZE + G2_SIZE]);
    c.copy_from_slice(&input[G1_SIZE + G2_SIZE..]);
    Ok((a, b, c))
}

fn g1_mul_scalar_be(
    point: &[u8; G1_SIZE],
    scalar: &[u8; SCALAR_SIZE],
) -> Result<[u8; G1_SIZE], VerifyError> {
    let mut input = [0u8; ALT_BN128_G1_MULTIPLICATION_INPUT_SIZE];
    input[..G1_SIZE].copy_from_slice(point);
    input[G1_SIZE..].copy_from_slice(scalar);
    let out =
        alt_bn128_g1_multiplication_be(&input).map_err(|_| VerifyError::InvalidConsensusProof)?;
    if out.len() != G1_SIZE {
        return Err(VerifyError::InvalidConsensusProof);
    }
    let mut point_out = [0u8; G1_SIZE];
    point_out.copy_from_slice(&out);
    Ok(point_out)
}

fn g1_add_be(lhs: &[u8; G1_SIZE], rhs: &[u8; G1_SIZE]) -> Result<[u8; G1_SIZE], VerifyError> {
    let mut input = [0u8; ALT_BN128_G1_ADDITION_INPUT_SIZE];
    input[..G1_SIZE].copy_from_slice(lhs);
    input[G1_SIZE..].copy_from_slice(rhs);
    let out = alt_bn128_g1_addition_be(&input).map_err(|_| VerifyError::InvalidConsensusProof)?;
    if out.len() != G1_SIZE {
        return Err(VerifyError::InvalidConsensusProof);
    }
    let mut point_out = [0u8; G1_SIZE];
    point_out.copy_from_slice(&out);
    Ok(point_out)
}

fn write_pair(
    pairing_input: &mut [u8; PAIRING_TERMS * ALT_BN128_PAIRING_ELEMENT_SIZE],
    pair_idx: usize,
    g1: &[u8; G1_SIZE],
    g2: &[u8; G2_SIZE],
) {
    let offset = pair_idx * ALT_BN128_PAIRING_ELEMENT_SIZE;
    pairing_input[offset..offset + G1_SIZE].copy_from_slice(g1);
    pairing_input[offset + G1_SIZE..offset + ALT_BN128_PAIRING_ELEMENT_SIZE].copy_from_slice(g2);
}

fn negate_g1_be(point: &[u8; G1_SIZE]) -> [u8; G1_SIZE] {
    if is_zero_g1(point) {
        return *point;
    }
    let mut out = *point;
    let y = &point[SCALAR_SIZE..];
    let mut neg_y = [0u8; SCALAR_SIZE];
    if y.iter().any(|b| *b != 0) {
        sub_be(&BN254_MODULUS_BE, y, &mut neg_y);
    }
    out[SCALAR_SIZE..].copy_from_slice(&neg_y);
    out
}

fn is_pairing_true_output(bytes: &[u8]) -> bool {
    if bytes.len() != ALT_BN128_PAIRING_OUTPUT_SIZE {
        return false;
    }
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0 {
            return false;
        }
        i += 1;
    }
    bytes[bytes.len() - 1] == PAIRING_CHECK_TRUE_SUFFIX
}

fn is_zero_g1(point: &[u8; G1_SIZE]) -> bool {
    point.iter().all(|b| *b == 0)
}

fn is_zero_g2(point: &[u8; G2_SIZE]) -> bool {
    point.iter().all(|b| *b == 0)
}

fn lt_be(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0usize;
    while i < a.len() {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        i += 1;
    }
    false
}

fn sub_be(a: &[u8; SCALAR_SIZE], b: &[u8], out: &mut [u8; SCALAR_SIZE]) {
    let mut borrow = 0u16;
    let mut i = SCALAR_SIZE;
    while i > 0 {
        let idx = i - 1;
        let av = a[idx] as u16;
        let bv = b[idx] as u16;
        let sub = bv + borrow;
        if av >= sub {
            out[idx] = (av - sub) as u8;
            borrow = 0;
        } else {
            out[idx] = ((av + 256) - sub) as u8;
            borrow = 1;
        }
        i -= 1;
    }
}

fn bytes32_to_bn254_scalar(input: &[u8; 32]) -> [u8; SCALAR_SIZE] {
    let mut out = *input;
    out[0] &= 0x3f;
    if !lt_be(&out, &BN254_MODULUS_BE) {
        let mut reduced = [0u8; SCALAR_SIZE];
        sub_be(&out, &BN254_MODULUS_BE, &mut reduced);
        out = reduced;
    }
    out
}

// ─── Secp256k1 multisig consensus path ───────────────────────────────────────
// Works on-chain: ecrecover dispatches to sol_secp256k1_recover on Solana target.

type EthAddress = [u8; 20];
const CONSENSUS_ATTESTATION_DOMAIN: &[u8] = b"brine-verifier:consensus:v1";

/// Runtime input for a multisig-attested consensus update.
/// `signatures[i]` and `recovery_ids[i]` must be parallel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultisigConsensusInput<'a> {
    pub finalized_slot: u64,
    pub execution_state_root: [u8; 32],
    pub beacon_block_root: [u8; 32],
    pub chain_id: u64,
    pub program_id: [u8; 32],
    pub verifier_account: [u8; 32],
    pub signatures: &'a [[u8; 64]],
    pub recovery_ids: &'a [u8],
}

/// Guardian set and threshold for multisig consensus verification.
/// `G` is the maximum number of guardian slots; `guardian_count` is how many are active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultisigConsensusPolicy<const G: usize> {
    pub guardian_addresses: [EthAddress; G],
    pub guardian_count: u8,
    pub threshold: u8,
}

/// Domain-separated message guardians sign to attest a consensus update.
pub fn encode_consensus_attestation_v1(
    finalized_slot: u64,
    execution_state_root: &[u8; 32],
    beacon_block_root: &[u8; 32],
    chain_id: u64,
    program_id: &[u8; 32],
    verifier_account: &[u8; 32],
) -> [u8; 32] {
    Keccak256::hashv(&[
        CONSENSUS_ATTESTATION_DOMAIN,
        &chain_id.to_be_bytes(),
        program_id,
        verifier_account,
        &finalized_slot.to_be_bytes(),
        execution_state_root,
        beacon_block_root,
    ])
}

/// Verify a secp256k1 multisig attestation and advance `state` if valid.
/// Works on-chain via the Solana `sol_secp256k1_recover` syscall.
pub fn apply_multisig_consensus_update<const G: usize>(
    state: &mut ConsensusRootState,
    input: &MultisigConsensusInput<'_>,
    policy: &MultisigConsensusPolicy<G>,
) -> Result<VerifiedConsensusUpdate, VerifyError> {
    let active = policy.guardian_count as usize;
    if active == 0 || active > G || policy.threshold == 0 {
        return Err(VerifyError::InvalidGuardianConfig);
    }

    // Cap to G so the `seen` dedup array is never overrun.
    let n = input.signatures.len().min(input.recovery_ids.len()).min(G);
    if (n as u8) < policy.threshold {
        return Err(VerifyError::ThresholdNotMet);
    }

    let message = encode_consensus_attestation_v1(
        input.finalized_slot,
        &input.execution_state_root,
        &input.beacon_block_root,
        input.chain_id,
        &input.program_id,
        &input.verifier_account,
    );

    let mut seen: [[u8; 20]; G] = [[0u8; 20]; G];
    let mut valid = 0usize;
    let mut i = 0usize;
    while i < n {
        let addr = ecrecover(&message, input.recovery_ids[i], &input.signatures[i])
            .map_err(|_| VerifyError::InvalidConsensusProof)?;

        if !policy.guardian_addresses[..active].contains(&addr) {
            return Err(VerifyError::InvalidConsensusProof);
        }
        if seen[..valid].contains(&addr) {
            return Err(VerifyError::DuplicateSigner);
        }
        seen[valid] = addr;
        valid += 1;
        i += 1;
    }

    if valid < policy.threshold as usize {
        return Err(VerifyError::ThresholdNotMet);
    }

    apply_verified_update(
        state,
        VerifiedConsensusUpdate {
            finalized_slot: input.finalized_slot,
            execution_state_root: input.execution_state_root,
            beacon_block_root: input.beacon_block_root,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CHAIN_ID: u64 = 1;
    const TEST_PROGRAM_ID: [u8; 32] = [0xBB; 32];
    const TEST_VERIFIER_ACCOUNT: [u8; 32] = [0x01; 32];

    struct DeterministicZkVerifier;
    impl ZkConsensusVerifier for DeterministicZkVerifier {
        fn verify(
            &self,
            input: &ZkConsensusInput<'_>,
        ) -> Result<VerifiedConsensusUpdate, VerifyError> {
            if input.proof_bytes.is_empty() || input.public_inputs.is_empty() {
                return Err(VerifyError::InvalidConsensusProof);
            }
            Ok(VerifiedConsensusUpdate {
                finalized_slot: 42,
                execution_state_root: [0x11; 32],
                beacon_block_root: [0x22; 32],
            })
        }
    }

    #[test]
    fn applies_zk_consensus_update() {
        let verifier = DeterministicZkVerifier;
        let mut state = ConsensusRootState::new();
        let input = ZkConsensusInput {
            proof_bytes: &[1, 2, 3],
            public_inputs: &[9, 8, 7],
            finalized_slot: 42,
            execution_state_root: [0x11; 32],
            beacon_block_root: [0x22; 32],
        };
        let update = apply_zk_consensus_update(&mut state, &input, &verifier).unwrap();
        assert_eq!(update.finalized_slot, 42);
        assert_eq!(state.execution_state_root, [0x11; 32]);
    }

    #[test]
    fn rejects_stale_update() {
        let verifier = DeterministicZkVerifier;
        let mut state = ConsensusRootState {
            finalized_slot: 100,
            execution_state_root: [0u8; 32],
            beacon_block_root: [0u8; 32],
        };
        let input = ZkConsensusInput {
            proof_bytes: &[1],
            public_inputs: &[1],
            finalized_slot: 42,
            execution_state_root: [0x11; 32],
            beacon_block_root: [0x22; 32],
        };
        assert_eq!(
            apply_zk_consensus_update(&mut state, &input, &verifier),
            Err(VerifyError::StaleConsensusUpdate)
        );
    }

    #[test]
    fn groth16_backend_rejects_malformed_proof() {
        const VK_POINTS: [[u8; G1_SIZE]; 2] = [[1u8; G1_SIZE], [2u8; G1_SIZE]];
        let vk = Groth16VerifyingKey {
            alpha_g1: [3u8; G1_SIZE],
            beta_g2: [4u8; G2_SIZE],
            gamma_g2: [5u8; G2_SIZE],
            delta_g2: [6u8; G2_SIZE],
            gamma_abc_g1: &VK_POINTS,
        };
        let verifier = Groth16Bn254Verifier { vk: &vk };
        let input = ZkConsensusInput {
            proof_bytes: &[0u8; 7],
            public_inputs: &[0u8; 32],
            finalized_slot: 1,
            execution_state_root: [0xAA; 32],
            beacon_block_root: [0xBB; 32],
        };
        assert_eq!(
            apply_zk_consensus_update(&mut ConsensusRootState::new(), &input, &verifier),
            Err(VerifyError::InvalidConsensusProof)
        );
    }

    #[test]
    fn canonical_public_inputs_encoding_is_stable() {
        let finalized_slot = 42u64;
        let execution_state_root = [0x11; 32];
        let beacon_block_root = [0x22; 32];
        let encoded =
            encode_zk_public_inputs_v1(finalized_slot, &execution_state_root, &beacon_block_root);
        assert_eq!(encoded.len(), CANONICAL_ZK_PUBLIC_INPUTS_LEN);

        let domain = bytes32_to_bn254_scalar(&Keccak256::hash(ZK_PUBLIC_INPUT_DOMAIN_TAG));
        assert_eq!(&encoded[0..32], domain.as_slice());

        let mut slot_expected = [0u8; 32];
        slot_expected[24..].copy_from_slice(&finalized_slot.to_be_bytes());
        assert_eq!(&encoded[32..64], slot_expected.as_slice());
    }

    #[test]
    fn hash_to_scalar_reduces_values_above_bn254_modulus() {
        let reduced = bytes32_to_bn254_scalar(&BN254_MODULUS_BE);
        assert_eq!(reduced, [0u8; SCALAR_SIZE]);

        let mut modulus_plus_five = BN254_MODULUS_BE;
        modulus_plus_five[31] += 5;
        let reduced = bytes32_to_bn254_scalar(&modulus_plus_five);
        assert_eq!(reduced[31], 5);
        assert!(reduced[..31].iter().all(|b| *b == 0));
    }

    #[cfg(not(target_os = "solana"))]
    #[test]
    fn multisig_consensus_accepts_valid_threshold() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let sk1 = SigningKey::from_slice(&[0xA1u8; 32]).unwrap();
        let sk2 = SigningKey::from_slice(&[0xA2u8; 32]).unwrap();
        let sk3 = SigningKey::from_slice(&[0xA3u8; 32]).unwrap();

        fn eth_addr(sk: &SigningKey) -> [u8; 20] {
            let pk = sk.verifying_key().to_encoded_point(false);
            let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
            let mut a = [0u8; 20];
            a.copy_from_slice(&h[12..]);
            a
        }

        let addr1 = eth_addr(&sk1);
        let addr2 = eth_addr(&sk2);
        let addr3 = eth_addr(&sk3);

        let finalized_slot = 1000u64;
        let exec_root = [0x11u8; 32];
        let beacon_root = [0x22u8; 32];
        let message = encode_consensus_attestation_v1(
            finalized_slot,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &TEST_VERIFIER_ACCOUNT,
        );

        let (sig1, r1) = sk1.sign_prehash_recoverable(&message).unwrap();
        let (sig2, r2) = sk2.sign_prehash_recoverable(&message).unwrap();

        let policy = MultisigConsensusPolicy::<4> {
            guardian_addresses: [addr1, addr2, addr3, [0u8; 20]],
            guardian_count: 3,
            threshold: 2,
        };

        let sigs = [sig1.to_bytes().into(), sig2.to_bytes().into()];
        let recids = [r1.to_byte(), r2.to_byte()];
        let input = MultisigConsensusInput {
            finalized_slot,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &sigs,
            recovery_ids: &recids,
        };

        let mut state = ConsensusRootState::new();
        let update = apply_multisig_consensus_update(&mut state, &input, &policy).unwrap();
        assert_eq!(update.finalized_slot, finalized_slot);
        assert_eq!(state.execution_state_root, exec_root);
    }

    #[cfg(not(target_os = "solana"))]
    #[test]
    fn multisig_consensus_rejects_cross_verifier_replay() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let sk = SigningKey::from_slice(&[0xA4u8; 32]).unwrap();
        let pk = sk.verifying_key().to_encoded_point(false);
        let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&h[12..]);

        let finalized_slot = 1000u64;
        let exec_root = [0x11u8; 32];
        let beacon_root = [0x22u8; 32];
        let signed_for_account = [0x02u8; 32];
        let message = encode_consensus_attestation_v1(
            finalized_slot,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &signed_for_account,
        );
        let (sig, recid) = sk.sign_prehash_recoverable(&message).unwrap();

        let policy = MultisigConsensusPolicy::<1> {
            guardian_addresses: [addr],
            guardian_count: 1,
            threshold: 1,
        };
        let sigs = [sig.to_bytes().into()];
        let recids = [recid.to_byte()];
        let input = MultisigConsensusInput {
            finalized_slot,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &sigs,
            recovery_ids: &recids,
        };

        assert_eq!(
            apply_multisig_consensus_update(&mut ConsensusRootState::new(), &input, &policy),
            Err(VerifyError::InvalidConsensusProof)
        );
    }

    #[cfg(not(target_os = "solana"))]
    #[test]
    fn multisig_consensus_rejects_duplicate_signer() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let sk = SigningKey::from_slice(&[0xB1u8; 32]).unwrap();
        let pk = sk.verifying_key().to_encoded_point(false);
        let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&h[12..]);

        let exec_root = [0x33u8; 32];
        let beacon_root = [0x44u8; 32];
        let message = encode_consensus_attestation_v1(
            1,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &TEST_VERIFIER_ACCOUNT,
        );
        let (sig, r) = sk.sign_prehash_recoverable(&message).unwrap();
        let sig_bytes: [u8; 64] = sig.to_bytes().into();

        let policy = MultisigConsensusPolicy::<2> {
            guardian_addresses: [addr, [0u8; 20]],
            guardian_count: 1,
            threshold: 2,
        };

        // Same sig twice — must reject as duplicate, never reach threshold anyway
        let sigs = [sig_bytes, sig_bytes];
        let recids = [r.to_byte(), r.to_byte()];
        let input = MultisigConsensusInput {
            finalized_slot: 1,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &sigs,
            recovery_ids: &recids,
        };
        let mut state = ConsensusRootState::new();
        let err = apply_multisig_consensus_update(&mut state, &input, &policy).unwrap_err();
        assert_eq!(err, VerifyError::DuplicateSigner);
    }

    #[cfg(not(target_os = "solana"))]
    #[test]
    fn multisig_consensus_rejects_non_guardian_signer() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let guardian_sk = SigningKey::from_slice(&[0xC1u8; 32]).unwrap();
        let rogue_sk = SigningKey::from_slice(&[0xC2u8; 32]).unwrap();

        fn eth_addr(sk: &SigningKey) -> [u8; 20] {
            let pk = sk.verifying_key().to_encoded_point(false);
            let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
            let mut a = [0u8; 20];
            a.copy_from_slice(&h[12..]);
            a
        }

        let guardian_addr = eth_addr(&guardian_sk);
        let exec_root = [0x55u8; 32];
        let beacon_root = [0x66u8; 32];
        let message = encode_consensus_attestation_v1(
            2,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &TEST_VERIFIER_ACCOUNT,
        );
        let (rogue_sig, rogue_r) = rogue_sk.sign_prehash_recoverable(&message).unwrap();

        let policy = MultisigConsensusPolicy::<2> {
            guardian_addresses: [guardian_addr, [0u8; 20]],
            guardian_count: 1,
            threshold: 1,
        };

        let sigs = [rogue_sig.to_bytes().into()];
        let recids = [rogue_r.to_byte()];
        let input = MultisigConsensusInput {
            finalized_slot: 2,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &sigs,
            recovery_ids: &recids,
        };
        let mut state = ConsensusRootState::new();
        assert_eq!(
            apply_multisig_consensus_update(&mut state, &input, &policy),
            Err(VerifyError::InvalidConsensusProof),
        );
    }

    #[cfg(not(target_os = "solana"))]
    #[test]
    fn multisig_consensus_rejects_stale_slot() {
        use k256::ecdsa::SigningKey;
        use sha3::Digest;

        let sk = SigningKey::from_slice(&[0xD1u8; 32]).unwrap();
        let pk = sk.verifying_key().to_encoded_point(false);
        let h = sha3::Keccak256::digest(&pk.as_bytes()[1..65]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&h[12..]);

        let exec_root = [0x77u8; 32];
        let beacon_root = [0x88u8; 32];
        let message = encode_consensus_attestation_v1(
            5,
            &exec_root,
            &beacon_root,
            TEST_CHAIN_ID,
            &TEST_PROGRAM_ID,
            &TEST_VERIFIER_ACCOUNT,
        );
        let (sig, r) = sk.sign_prehash_recoverable(&message).unwrap();

        let policy = MultisigConsensusPolicy::<1> {
            guardian_addresses: [addr],
            guardian_count: 1,
            threshold: 1,
        };

        let sigs = [sig.to_bytes().into()];
        let recids = [r.to_byte()];
        let input = MultisigConsensusInput {
            finalized_slot: 5,
            execution_state_root: exec_root,
            beacon_block_root: beacon_root,
            chain_id: TEST_CHAIN_ID,
            program_id: TEST_PROGRAM_ID,
            verifier_account: TEST_VERIFIER_ACCOUNT,
            signatures: &sigs,
            recovery_ids: &recids,
        };

        // Prime state with slot 10 — update to slot 5 is stale
        let mut state = ConsensusRootState {
            finalized_slot: 10,
            ..ConsensusRootState::new()
        };
        assert_eq!(
            apply_multisig_consensus_update(&mut state, &input, &policy),
            Err(VerifyError::StaleConsensusUpdate),
        );
    }
}
