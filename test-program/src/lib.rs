#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]

use brine_verifier::{verify_account_proof, verify_storage_proof};
use pinocchio::error::ProgramError;
use pinocchio::{default_allocator, program_entrypoint, AccountView, Address, ProgramResult};
mod real_fixture;

const MODE_REAL_STORAGE: u8 = 1;
const MODE_STRESS_REAL_STORAGE: u8 = 2;
const MODE_ACCOUNT_PROOF: u8 = 4;
const MODE_FULL_PROOF: u8 = 5;

default_allocator!();
program_entrypoint!(process_instruction);

fn process_instruction(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let mode = instruction_data.first().copied();
    match mode {
        Some(MODE_STRESS_REAL_STORAGE) => stress_real_storage_batch(),
        Some(MODE_ACCOUNT_PROOF) => verify_real_account_proof(),
        Some(MODE_FULL_PROOF) => verify_real_full_proof(),
        Some(MODE_REAL_STORAGE) | None => verify_real_storage_fixture(),
        _ => verify_real_storage_fixture(),
    }
    .map(|_| ())
    .map_err(|_| ProgramError::InvalidArgument)
}

fn verify_real_storage_fixture() -> Result<(), brine_verifier::VerifyError> {
    verify_storage_proof(
        &real_fixture::REAL_ROOT,
        &real_fixture::REAL_SLOT,
        &real_fixture::REAL_PROOF,
    )
    .and_then(|value| {
        if value.0 == real_fixture::REAL_VALUE {
            Ok(())
        } else {
            Err(brine_verifier::VerifyError::InvalidProof)
        }
    })
}

fn verify_real_account_proof() -> Result<(), brine_verifier::VerifyError> {
    verify_account_proof(
        &real_fixture::STATE_ROOT,
        &real_fixture::ETH_ADDR,
        &real_fixture::ACCOUNT_PROOF,
    )
    .map(|_| ())
}

fn verify_real_full_proof() -> Result<(), brine_verifier::VerifyError> {
    let account_state = verify_account_proof(
        &real_fixture::STATE_ROOT,
        &real_fixture::ETH_ADDR,
        &real_fixture::ACCOUNT_PROOF,
    )?;
    verify_storage_proof(
        &account_state.storage_root,
        &real_fixture::REAL_SLOT,
        &real_fixture::REAL_PROOF,
    )
    .and_then(|value| {
        if value.0 == real_fixture::REAL_VALUE {
            Ok(())
        } else {
            Err(brine_verifier::VerifyError::InvalidProof)
        }
    })
}

fn stress_real_storage_batch() -> Result<(), brine_verifier::VerifyError> {
    // Re-run the same real Ethereum proof to estimate repeated verification cost.
    let mut i = 0usize;
    while i < 8 {
        verify_real_storage_fixture()?;
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mollusk_svm::{result::ProgramResult, Mollusk};
    use solana_instruction::Instruction;
    use std::{fs, path::Path, time::SystemTime};

    fn artifact_base() -> Option<&'static str> {
        if Path::new("target/deploy/brine_verifier_test.so").exists() {
            if !is_fresh_artifact(
                "target/deploy/brine_verifier_test.so",
                "test-program/src/lib.rs",
                "test-program/src/real_fixture.rs",
            ) {
                return None;
            }
            Some("target/deploy/brine_verifier_test")
        } else if Path::new("../target/deploy/brine_verifier_test.so").exists() {
            if !is_fresh_artifact(
                "../target/deploy/brine_verifier_test.so",
                "../test-program/src/lib.rs",
                "../test-program/src/real_fixture.rs",
            ) {
                return None;
            }
            Some("../target/deploy/brine_verifier_test")
        } else {
            None
        }
    }

    fn is_fresh_artifact(artifact: &str, source_a: &str, source_b: &str) -> bool {
        let artifact_mtime = mtime_or_epoch(artifact);
        let source_mtime = mtime_or_epoch(source_a).max(mtime_or_epoch(source_b));
        artifact_mtime >= source_mtime
    }

    fn mtime_or_epoch(path: &str) -> SystemTime {
        fs::metadata(path)
            .and_then(|meta| meta.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    #[test]
    fn test_verify_storage_proof_cu() {
        let Some(artifact_base) = artifact_base() else {
            eprintln!(
                "skipping CU benchmark test: missing/stale benchmark artifact (run `cargo build-sbf --manifest-path /Users/tanmay4l/code/brine-verifier/test-program/Cargo.toml` to enable)"
            );
            return;
        };
        let mollusk = Mollusk::new(&[0x02; 32].into(), artifact_base);
        let run_mode = |mode: u8| -> (u64, bool) {
            let data = vec![mode];
            let result = mollusk.process_instruction(
                &Instruction::new_with_bytes([0x02; 32].into(), &data, vec![]),
                &[],
            );
            let ok = matches!(result.program_result, ProgramResult::Success);
            (result.compute_units_consumed, ok)
        };

        let (storage_cu, storage_ok) = run_mode(super::MODE_REAL_STORAGE);
        let (acct_cu, acct_ok) = run_mode(super::MODE_ACCOUNT_PROOF);
        let (full_cu, full_ok) = run_mode(super::MODE_FULL_PROOF);
        let (stress_cu, stress_ok) = run_mode(super::MODE_STRESS_REAL_STORAGE);

        println!();
        println!("┌─────────────────────────────────────┬────────────────┐");
        println!("│ Instruction                         │   CU consumed  │");
        println!("├─────────────────────────────────────┼────────────────┤");
        println!(
            "│ storage proof only    (7 nodes)     │  {:>12}  │",
            storage_cu
        );
        println!(
            "│ account proof only    (9 nodes)     │  {:>12}  │",
            acct_cu
        );
        println!(
            "│ full account+storage  (9+7 nodes)   │  {:>12}  │",
            full_cu
        );
        println!(
            "│ storage proof ×8      (stress)      │  {:>12}  │",
            stress_cu
        );
        println!("└─────────────────────────────────────┴────────────────┘");
        println!();

        assert!(storage_ok, "storage proof mode failed");
        assert!(acct_ok, "account proof mode failed");
        assert!(full_ok, "full proof mode failed");
        assert!(stress_ok, "stress mode failed");
    }
}
