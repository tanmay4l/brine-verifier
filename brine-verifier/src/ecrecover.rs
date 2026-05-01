use crate::VerifyError;
use brine_keccak::Hasher;
type Hash32 = [u8; 32];
type Signature64 = [u8; 64];
type EthAddress = [u8; 20];
type PublicKey64 = [u8; 64];

pub fn ecrecover(
    hash: &Hash32,
    recovery_id: u8,
    signature: &Signature64,
) -> Result<EthAddress, VerifyError> {
    let pubkey = imp::secp256k1_recover(hash, recovery_id, signature)
        .ok_or(VerifyError::Secp256k1RecoverFailed)?;
    Ok(eth_address_from_pubkey(&pubkey))
}

#[inline(always)]
fn eth_address_from_pubkey(pubkey: &PublicKey64) -> EthAddress {
    let hash = brine_keccak::Keccak256::hash(pubkey);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

#[cfg(not(target_os = "solana"))]
mod imp {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

    pub(super) fn secp256k1_recover(
        hash: &[u8; 32],
        recovery_id: u8,
        sig: &[u8; 64],
    ) -> Option<[u8; 64]> {
        let recid = RecoveryId::try_from(recovery_id).ok()?;
        let sig = Signature::try_from(sig.as_slice()).ok()?;
        let key = VerifyingKey::recover_from_prehash(hash, &sig, recid).ok()?;
        let encoded = key.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return None;
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes[1..65]);
        Some(out)
    }
}

#[cfg(target_os = "solana")]
mod imp {
    pub(super) fn secp256k1_recover(
        hash: &[u8; 32],
        recovery_id: u8,
        sig: &[u8; 64],
    ) -> Option<[u8; 64]> {
        let mut result = [0u8; 64];
        let rc = unsafe {
            solana_define_syscall::definitions::sol_secp256k1_recover(
                hash.as_ptr(),
                recovery_id as u64,
                sig.as_ptr(),
                result.as_mut_ptr(),
            )
        };
        if rc == 0 {
            Some(result)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;
    use sha3::Digest;

    #[test]
    fn ecrecover_round_trip() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let message = b"brine-verifier-ecrecover";
        let digest = sha3::Keccak256::new_with_prefix(message);
        let (sig, recid) = sk.sign_digest_recoverable(digest.clone()).unwrap();

        let hash: [u8; 32] = digest.finalize().into();
        let sig_bytes: [u8; 64] = sig.to_bytes().into();
        let got = ecrecover(&hash, recid.to_byte(), &sig_bytes).unwrap();

        let vk = sk.verifying_key();
        let uncompressed = vk.to_encoded_point(false);
        let pubkey = &uncompressed.as_bytes()[1..65];
        let expected_hash = brine_keccak::Keccak256::hash(pubkey);
        let mut expected = [0u8; 20];
        expected.copy_from_slice(&expected_hash[12..]);

        assert_eq!(got, expected);
    }
}
