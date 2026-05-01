use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use brine_verifier::{
    apply_zk_consensus_update, encode_zk_public_inputs_v1, ConsensusRootState,
    Groth16Bn254Verifier, Groth16VerifyingKey, ZkConsensusInput,
};

struct FourInputCircuit {
    pub_inputs: [Fr; 4],
}

impl ConstraintSynthesizer<Fr> for FourInputCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for input in &self.pub_inputs {
            let val = *input;
            cs.new_input_variable(|| Ok(val))?;
        }
        Ok(())
    }
}

fn ark_g1_to_be64(p: &G1Affine) -> [u8; 64] {
    let x = p.x.into_bigint().to_bytes_be();
    let y = p.y.into_bigint().to_bytes_be();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&x[..32]);
    out[32..].copy_from_slice(&y[..32]);
    out
}

fn ark_g2_to_be128(p: &G2Affine) -> [u8; 128] {
    let x_c0 = p.x.c0.into_bigint().to_bytes_be();
    let x_c1 = p.x.c1.into_bigint().to_bytes_be();
    let y_c0 = p.y.c0.into_bigint().to_bytes_be();
    let y_c1 = p.y.c1.into_bigint().to_bytes_be();
    let mut out = [0u8; 128];
    out[0..32].copy_from_slice(&x_c1[..32]);
    out[32..64].copy_from_slice(&x_c0[..32]);
    out[64..96].copy_from_slice(&y_c1[..32]);
    out[96..128].copy_from_slice(&y_c0[..32]);
    out
}

// ── end-to-end test ──────────────────────────────────────────────────────────

// Generates a real Groth16 proof over a circuit whose 4 public inputs are
// exactly `encode_zk_public_inputs_v1(slot, exec_root, beacon_root)`.
// Then calls `apply_zk_consensus_update` and asserts it returns Ok.
#[test]
fn groth16_real_proof_end_to_end() {
    let slot: u64 = 1_000_000;
    let exec_root = [0xABu8; 32];
    let beacon_root = [0xCDu8; 32];

    // The canonical 128-byte public-inputs blob that the verifier will recompute.
    let canonical = encode_zk_public_inputs_v1(slot, &exec_root, &beacon_root);

    // Convert each 32-byte BE chunk to an ark Fr element.
    let pub_inputs_fr: [Fr; 4] = [
        Fr::from_be_bytes_mod_order(&canonical[0..32]),
        Fr::from_be_bytes_mod_order(&canonical[32..64]),
        Fr::from_be_bytes_mod_order(&canonical[64..96]),
        Fr::from_be_bytes_mod_order(&canonical[96..128]),
    ];

    let mut rng = StdRng::seed_from_u64(42);

    // Trusted setup (circuit structure only; concrete values not used).
    let (pk, ark_vk) = Groth16::<Bn254>::circuit_specific_setup(
        FourInputCircuit {
            pub_inputs: [Fr::from(0u64); 4],
        },
        &mut rng,
    )
    .expect("groth16 setup failed");

    // Prove with actual witness.
    let ark_proof = Groth16::<Bn254>::prove(
        &pk,
        FourInputCircuit {
            pub_inputs: pub_inputs_fr,
        },
        &mut rng,
    )
    .expect("groth16 prove failed");

    // Sanity-check with ark's own verifier before converting formats.
    let ok = Groth16::<Bn254>::verify(&ark_vk, pub_inputs_fr.as_slice(), &ark_proof)
        .expect("ark verify error");
    assert!(ok, "ark-groth16 self-check failed");

    // Convert verifying key to brine-verifier's BE byte format.
    let alpha_g1 = ark_g1_to_be64(&ark_vk.alpha_g1);
    let beta_g2 = ark_g2_to_be128(&ark_vk.beta_g2);
    let gamma_g2 = ark_g2_to_be128(&ark_vk.gamma_g2);
    let delta_g2 = ark_g2_to_be128(&ark_vk.delta_g2);
    let gamma_abc: Vec<[u8; 64]> = ark_vk.gamma_abc_g1.iter().map(ark_g1_to_be64).collect();

    let brine_vk = Groth16VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1: &gamma_abc,
    };

    // Convert proof: A(G1,64) || B(G2,128) || C(G1,64) = 256 bytes.
    let mut proof_bytes = [0u8; 256];
    proof_bytes[0..64].copy_from_slice(&ark_g1_to_be64(&ark_proof.a));
    proof_bytes[64..192].copy_from_slice(&ark_g2_to_be128(&ark_proof.b));
    proof_bytes[192..256].copy_from_slice(&ark_g1_to_be64(&ark_proof.c));

    let input = ZkConsensusInput {
        proof_bytes: &proof_bytes,
        public_inputs: &canonical,
        finalized_slot: slot,
        execution_state_root: exec_root,
        beacon_block_root: beacon_root,
    };

    let verifier = Groth16Bn254Verifier { vk: &brine_vk };
    let mut state = ConsensusRootState::new();
    let result = apply_zk_consensus_update(&mut state, &input, &verifier);
    assert!(
        result.is_ok(),
        "brine-verifier rejected real proof: {result:?}"
    );

    let update = result.unwrap();
    assert_eq!(update.finalized_slot, slot);
    assert_eq!(update.execution_state_root, exec_root);
    assert_eq!(update.beacon_block_root, beacon_root);
    assert_eq!(state.finalized_slot, slot);
}

// Rejected when proof bytes are truncated (wrong length).
#[test]
fn groth16_rejects_truncated_proof() {
    let slot = 1u64;
    let exec_root = [0x11u8; 32];
    let beacon_root = [0x22u8; 32];
    let canonical = encode_zk_public_inputs_v1(slot, &exec_root, &beacon_root);

    let mut rng = StdRng::seed_from_u64(42);
    let (_, ark_vk) = Groth16::<Bn254>::circuit_specific_setup(
        FourInputCircuit {
            pub_inputs: [Fr::from(0u64); 4],
        },
        &mut rng,
    )
    .unwrap();

    let alpha_g1 = ark_g1_to_be64(&ark_vk.alpha_g1);
    let beta_g2 = ark_g2_to_be128(&ark_vk.beta_g2);
    let gamma_g2 = ark_g2_to_be128(&ark_vk.gamma_g2);
    let delta_g2 = ark_g2_to_be128(&ark_vk.delta_g2);
    let gamma_abc: Vec<[u8; 64]> = ark_vk.gamma_abc_g1.iter().map(ark_g1_to_be64).collect();

    let brine_vk = Groth16VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1: &gamma_abc,
    };
    let verifier = Groth16Bn254Verifier { vk: &brine_vk };

    let input = ZkConsensusInput {
        proof_bytes: &[0u8; 100],
        public_inputs: &canonical,
        finalized_slot: slot,
        execution_state_root: exec_root,
        beacon_block_root: beacon_root,
    };
    let result = apply_zk_consensus_update(&mut ConsensusRootState::new(), &input, &verifier);
    assert!(result.is_err(), "should have rejected truncated proof");
}
