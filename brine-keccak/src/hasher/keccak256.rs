use crate::hasher::Hasher;

pub struct Keccak256;

#[cfg(not(target_os = "solana"))]
mod imp {
    use tiny_keccak::{Hasher as TinyHasher, Keccak};

    #[inline(always)]
    pub(super) fn hash(bytes: &[u8]) -> [u8; 32] {
        hashv(&[bytes])
    }

    #[inline(always)]
    pub(super) fn hashv(bytesv: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Keccak::v256();
        for bytes in bytesv {
            hasher.update(bytes);
        }
        let mut out = [0u8; 32];
        hasher.finalize(&mut out);
        out
    }
}

#[cfg(target_os = "solana")]
mod imp {
    #[inline(always)]
    pub(super) fn hash(bytes: &[u8]) -> [u8; 32] {
        hashv(&[bytes])
    }

    #[inline(always)]
    pub(super) fn hashv(bytesv: &[&[u8]]) -> [u8; 32] {
        let mut hash_result = core::mem::MaybeUninit::<[u8; 32]>::uninit();
        // SAFETY: Solana's syscall writes a full 32-byte digest to the provided output pointer.
        unsafe {
            solana_define_syscall::definitions::sol_keccak256(
                bytesv as *const _ as *const u8,
                bytesv.len() as u64,
                hash_result.as_mut_ptr() as *mut u8,
            );
            hash_result.assume_init()
        }
    }
}

impl Hasher for Keccak256 {
    #[inline(always)]
    fn hash(bytes: &[u8]) -> [u8; 32] {
        imp::hash(bytes)
    }

    #[inline(always)]
    fn hashv(bytesv: &[&[u8]]) -> [u8; 32] {
        imp::hashv(bytesv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_vector() {
        let digest = Keccak256::hash(b"");
        assert_eq!(
            digest,
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70
            ]
        );
    }
}
