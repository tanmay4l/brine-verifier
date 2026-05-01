#![no_std]
extern crate alloc;

mod consensus;
mod ecrecover;
mod mpt;
mod nibbles;
mod state;

pub use consensus::{
    apply_multisig_consensus_update, apply_zk_consensus_update,
    encode_consensus_attestation_v1, encode_zk_public_inputs_v1,
    ConsensusRootState, Groth16Bn254Verifier, Groth16VerifyingKey,
    MultisigConsensusInput, MultisigConsensusPolicy, VerifiedConsensusUpdate, ZkConsensusInput,
    ZkConsensusVerifier,
};
pub use ecrecover::ecrecover;
pub use mpt::{verify_account_proof, verify_storage_proof, AccountState, StorageValue};
pub use state::{
    ConsensusStateAccount, VerifierConfig, MAX_GUARDIANS,
    VERIFIER_ACCOUNT_LEN,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    Rlp,
    InvalidProof,
    PathMismatch,
    MissingChild,
    UnexpectedNodeType,
    ValueTooLarge,
    IncompleteProof,
    EmptyValue,
    InvalidAccountState,
    Secp256k1RecoverFailed,
    InvalidChainState,
    HeaderNumberMismatch,
    ParentHashMismatch,
    UnauthorizedRelayer,
    InvalidHeaderAuthorization,
    InvalidConsensusProof,
    StaleConsensusUpdate,
    UnsupportedBackend,
    InvalidPersistedState,
    InvalidGuardianConfig,
    ThresholdNotMet,
    DuplicateSigner,
}
