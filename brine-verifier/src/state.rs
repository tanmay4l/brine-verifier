use crate::VerifyError;

pub const MAX_GUARDIANS: usize = 19;

pub const VERIFIER_ACCOUNT_LEN: usize = VerifierConfig::LEN + ConsensusStateAccount::LEN;

const CONFIG_MAGIC: [u8; 4] = *b"BRCG";
const CONFIG_VERSION: u8 = 1;
const CONFIG_AUTH_OFFSET: usize = 8;
const CONFIG_ADDRS_OFFSET: usize = 40;

/// On-chain guardian configuration for the multisig consensus policy.
///
/// Serialized layout (fixed 40 + MAX_GUARDIANS*20 bytes):
/// ```text
/// 0..4   magic = "BRCG"
/// 4      version = 1
/// 5      guardian_count  (u8, 1..=MAX_GUARDIANS)
/// 6      threshold       (u8, 1..=guardian_count)
/// 7      padding = 0
/// 8..40  authority pubkey (32 bytes — Solana account that may rotate guardians)
/// 40..   guardian_addresses[0..MAX_GUARDIANS]  (each 20 bytes, zeroed past guardian_count)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierConfig {
    pub guardian_count: u8,
    pub threshold: u8,
    pub authority: [u8; 32],
    pub guardian_addresses: [[u8; 20]; MAX_GUARDIANS],
}

impl VerifierConfig {
    pub const LEN: usize = CONFIG_ADDRS_OFFSET + MAX_GUARDIANS * 20;

    pub const fn new() -> Self {
        Self {
            guardian_count: 0,
            threshold: 0,
            authority: [0u8; 32],
            guardian_addresses: [[0u8; 20]; MAX_GUARDIANS],
        }
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), VerifyError> {
        if out.len() != Self::LEN {
            return Err(VerifyError::InvalidPersistedState);
        }
        out[0..4].copy_from_slice(&CONFIG_MAGIC);
        out[4] = CONFIG_VERSION;
        out[5] = self.guardian_count;
        out[6] = self.threshold;
        out[7] = 0;
        out[CONFIG_AUTH_OFFSET..CONFIG_ADDRS_OFFSET].copy_from_slice(&self.authority);
        for (i, guardian) in self
            .guardian_addresses
            .iter()
            .enumerate()
            .take(MAX_GUARDIANS)
        {
            let off = CONFIG_ADDRS_OFFSET + i * 20;
            out[off..off + 20].copy_from_slice(guardian);
        }
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<Self, VerifyError> {
        if input.len() != Self::LEN {
            return Err(VerifyError::InvalidPersistedState);
        }
        if input[0..4] != CONFIG_MAGIC {
            return Err(VerifyError::InvalidPersistedState);
        }
        if input[4] != CONFIG_VERSION {
            return Err(VerifyError::InvalidPersistedState);
        }
        let guardian_count = input[5];
        let threshold = input[6];
        if guardian_count as usize > MAX_GUARDIANS {
            return Err(VerifyError::InvalidGuardianConfig);
        }
        if guardian_count == 0 || threshold == 0 || threshold > guardian_count {
            return Err(VerifyError::InvalidGuardianConfig);
        }
        let mut authority = [0u8; 32];
        authority.copy_from_slice(&input[CONFIG_AUTH_OFFSET..CONFIG_ADDRS_OFFSET]);
        let mut guardian_addresses = [[0u8; 20]; MAX_GUARDIANS];
        for (i, guardian) in guardian_addresses
            .iter_mut()
            .enumerate()
            .take(MAX_GUARDIANS)
        {
            let off = CONFIG_ADDRS_OFFSET + i * 20;
            guardian.copy_from_slice(&input[off..off + 20]);
        }
        Ok(Self {
            guardian_count,
            threshold,
            authority,
            guardian_addresses,
        })
    }

    pub fn is_initialized(input: &[u8]) -> bool {
        input.len() == Self::LEN && input[0..4] == CONFIG_MAGIC && input[4] == CONFIG_VERSION
    }

    pub fn initialize_in_place(out: &mut [u8]) -> Result<(), VerifyError> {
        Self::new().encode_into(out)
    }
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Consensus state account ──────────────────────────────────────────────────

const CONSENSUS_MAGIC: [u8; 4] = *b"BRCC";
const CONSENSUS_VERSION: u8 = 1;

pub struct ConsensusStateAccount;

impl ConsensusStateAccount {
    pub const LEN: usize = 80;

    pub fn encode_into(
        state: &crate::ConsensusRootState,
        out: &mut [u8],
    ) -> Result<(), VerifyError> {
        if out.len() != Self::LEN {
            return Err(VerifyError::InvalidPersistedState);
        }
        out[0..4].copy_from_slice(&CONSENSUS_MAGIC);
        out[4] = CONSENSUS_VERSION;
        out[5] = 0;
        out[6] = 0;
        out[7] = 0;
        out[8..16].copy_from_slice(&state.finalized_slot.to_be_bytes());
        out[16..48].copy_from_slice(&state.execution_state_root);
        out[48..80].copy_from_slice(&state.beacon_block_root);
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<crate::ConsensusRootState, VerifyError> {
        if input.len() != Self::LEN {
            return Err(VerifyError::InvalidPersistedState);
        }
        if input[0..4] != CONSENSUS_MAGIC {
            return Err(VerifyError::InvalidPersistedState);
        }
        if input[4] != CONSENSUS_VERSION {
            return Err(VerifyError::InvalidPersistedState);
        }
        let mut slot_bytes = [0u8; 8];
        slot_bytes.copy_from_slice(&input[8..16]);
        let finalized_slot = u64::from_be_bytes(slot_bytes);
        let mut execution_state_root = [0u8; 32];
        execution_state_root.copy_from_slice(&input[16..48]);
        let mut beacon_block_root = [0u8; 32];
        beacon_block_root.copy_from_slice(&input[48..80]);
        Ok(crate::ConsensusRootState {
            finalized_slot,
            execution_state_root,
            beacon_block_root,
        })
    }

    pub fn is_initialized(input: &[u8]) -> bool {
        input.len() == Self::LEN && input[0..4] == CONSENSUS_MAGIC && input[4] == CONSENSUS_VERSION
    }

    pub fn initialize_in_place(out: &mut [u8]) -> Result<(), VerifyError> {
        Self::encode_into(&crate::ConsensusRootState::new(), out)
    }
}
