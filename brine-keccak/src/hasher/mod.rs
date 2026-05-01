mod keccak256;

pub use keccak256::Keccak256;

pub trait Hasher: Sized {
    fn hash(bytes: &[u8]) -> [u8; 32];
    fn hashv(bytesv: &[&[u8]]) -> [u8; 32];
}
