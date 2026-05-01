use brine_keccak::{Hasher, Keccak256};
use brine_rlp::{decode_exact, RlpError, RlpItem, RlpIter};

use crate::nibbles::{bytes_to_nibbles, decode_compact_path};
use crate::VerifyError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageValue(pub [u8; 32]);

type Hash32 = [u8; 32];
type Nibbles64 = [u8; 64];
const MPT_BRANCH_ITEMS: usize = 17;
const MPT_EXTENSION_LEAF_ITEMS: usize = 2;
const MPT_BRANCH_VALUE_INDEX: usize = 16;

#[derive(Clone, Copy)]
enum ChildRef<'a> {
    Hash(Hash32),
    Inline(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountState {
    pub nonce: Hash32,
    pub balance: Hash32,
    pub storage_root: Hash32,
    pub code_hash: Hash32,
}

pub fn verify_storage_proof(
    storage_root: &Hash32,
    slot: &Hash32,
    proof: &[&[u8]],
) -> Result<StorageValue, VerifyError> {
    let key_hash = Keccak256::hash(slot);
    let value = verify_proof_path(storage_root, &key_hash, proof)?;
    to_storage_value(value)
}

pub fn verify_account_proof(
    state_root: &Hash32,
    address: &[u8; 20],
    proof: &[&[u8]],
) -> Result<AccountState, VerifyError> {
    let key_hash = Keccak256::hash(address);
    let value = verify_proof_path(state_root, &key_hash, proof)?;
    parse_account_state(value)
}

fn verify_proof_path<'a>(
    root: &Hash32,
    key_hash: &Hash32,
    proof: &'a [&'a [u8]],
) -> Result<&'a [u8], VerifyError> {
    let key_nibbles: Nibbles64 = bytes_to_nibbles(key_hash);
    let mut expected = ChildRef::Hash(*root);
    let mut key_index = 0usize;

    for node_bytes in proof {
        verify_expected_node(node_bytes, expected)?;

        let node = decode_exact(node_bytes).map_err(map_rlp_error)?;
        if !node.is_list {
            return Err(VerifyError::UnexpectedNodeType);
        }

        let item_count = list_len(node)?;
        match item_count {
            MPT_BRANCH_ITEMS => {
                if key_index == key_nibbles.len() {
                    let value_item = list_nth(node, MPT_BRANCH_VALUE_INDEX)?;
                    if value_item.is_list {
                        return Err(VerifyError::UnexpectedNodeType);
                    }
                    if value_item.payload.is_empty() {
                        return Err(VerifyError::EmptyValue);
                    }
                    return Ok(value_item.payload);
                }
                let next_nibble = key_nibbles[key_index] as usize;
                let child_item = list_nth(node, next_nibble)?;
                expected = child_ref_from_item(child_item)?;
                key_index += 1;
            }
            MPT_EXTENSION_LEAF_ITEMS => {
                let path_item = list_nth(node, 0)?;
                let child_item = list_nth(node, 1)?;
                if path_item.is_list || child_item.is_list {
                    return Err(VerifyError::UnexpectedNodeType);
                }

                let mut path_nibbles = [0u8; 64];
                let (path_len, is_leaf) = decode_compact_path(path_item.payload, &mut path_nibbles)
                    .ok_or(VerifyError::PathMismatch)?;

                if key_index + path_len > key_nibbles.len() {
                    return Err(VerifyError::PathMismatch);
                }

                let mut i = 0usize;
                while i < path_len {
                    if key_nibbles[key_index + i] != path_nibbles[i] {
                        return Err(VerifyError::PathMismatch);
                    }
                    i += 1;
                }
                key_index += path_len;

                if is_leaf {
                    if key_index != key_nibbles.len() {
                        return Err(VerifyError::PathMismatch);
                    }
                    return Ok(child_item.payload);
                }

                expected = child_ref_from_item(child_item)?;
            }
            _ => return Err(VerifyError::UnexpectedNodeType),
        }
    }

    Err(VerifyError::IncompleteProof)
}

#[inline(always)]
fn verify_expected_node(node_bytes: &[u8], expected: ChildRef<'_>) -> Result<(), VerifyError> {
    match expected {
        ChildRef::Hash(expected_hash) => {
            if Keccak256::hash(node_bytes) != expected_hash {
                return Err(VerifyError::InvalidProof);
            }
        }
        ChildRef::Inline(expected_inline) => {
            if expected_inline != node_bytes {
                return Err(VerifyError::InvalidProof);
            }
        }
    }
    Ok(())
}

fn parse_account_state(value: &[u8]) -> Result<AccountState, VerifyError> {
    let account_item = decode_exact(value).map_err(map_rlp_error)?;
    if !account_item.is_list {
        return Err(VerifyError::InvalidAccountState);
    }
    if list_len(account_item)? != 4 {
        return Err(VerifyError::InvalidAccountState);
    }
    let nonce = list_nth(account_item, 0)?;
    let balance = list_nth(account_item, 1)?;
    let storage_root = list_nth(account_item, 2)?;
    let code_hash = list_nth(account_item, 3)?;

    if nonce.is_list || balance.is_list || storage_root.is_list || code_hash.is_list {
        return Err(VerifyError::InvalidAccountState);
    }

    let nonce_u256 = left_pad_u256(nonce.payload)?;
    let balance_u256 = left_pad_u256(balance.payload)?;
    let storage_root = exactly_32(storage_root.payload)?;
    let code_hash = exactly_32(code_hash.payload)?;

    Ok(AccountState {
        nonce: nonce_u256,
        balance: balance_u256,
        storage_root,
        code_hash,
    })
}

fn left_pad_u256(bytes: &[u8]) -> Result<Hash32, VerifyError> {
    if bytes.len() > 32 {
        return Err(VerifyError::ValueTooLarge);
    }
    let mut out = [0u8; 32];
    let start = 32 - bytes.len();
    out[start..].copy_from_slice(bytes);
    Ok(out)
}

fn exactly_32(bytes: &[u8]) -> Result<Hash32, VerifyError> {
    if bytes.len() != 32 {
        return Err(VerifyError::InvalidAccountState);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn child_ref_from_item<'a>(item: RlpItem<'a>) -> Result<ChildRef<'a>, VerifyError> {
    if item.is_list {
        return Err(VerifyError::UnexpectedNodeType);
    }
    if item.payload.is_empty() {
        return Err(VerifyError::MissingChild);
    }
    if item.payload.len() == 32 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(item.payload);
        return Ok(ChildRef::Hash(hash));
    }
    if item.payload.len() < 32 {
        return Ok(ChildRef::Inline(item.payload));
    }
    Err(VerifyError::InvalidProof)
}

fn to_storage_value(value: &[u8]) -> Result<StorageValue, VerifyError> {
    left_pad_u256(value).map(StorageValue)
}

fn list_len(item: RlpItem<'_>) -> Result<usize, VerifyError> {
    if !item.is_list {
        return Err(VerifyError::UnexpectedNodeType);
    }
    let mut count = 0usize;
    for entry in RlpIter::new(item.payload) {
        entry.map_err(map_rlp_error)?;
        count += 1;
    }
    Ok(count)
}

fn list_nth<'a>(item: RlpItem<'a>, index: usize) -> Result<RlpItem<'a>, VerifyError> {
    if !item.is_list {
        return Err(VerifyError::UnexpectedNodeType);
    }
    for (i, entry) in RlpIter::new(item.payload).enumerate() {
        let entry = entry.map_err(map_rlp_error)?;
        if i == index {
            return Ok(entry);
        }
    }
    Err(VerifyError::InvalidProof)
}

fn map_rlp_error(_e: RlpError) -> VerifyError {
    VerifyError::Rlp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_leaf(path: &[u8; 33], value: u8) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0] = 0xe3;
        out[1] = 0xa1;
        out[2..35].copy_from_slice(path);
        out[35] = value;
        out
    }

    #[test]
    fn verifies_single_leaf_storage_proof() {
        let slot = [0u8; 32];
        let key_hash = Keccak256::hash(&slot);

        let mut compact = [0u8; 33];
        compact[0] = 0x20;
        compact[1..].copy_from_slice(&key_hash);
        let leaf = build_leaf(&compact, 0x2a);
        let root = Keccak256::hash(&leaf);

        let got = verify_storage_proof(&root, &slot, &[&leaf]).unwrap();
        let mut expected = [0u8; 32];
        expected[31] = 0x2a;
        assert_eq!(got.0, expected);
    }

    #[test]
    fn fails_when_proof_tampered() {
        let slot = [0u8; 32];
        let key_hash = Keccak256::hash(&slot);
        let mut compact = [0u8; 33];
        compact[0] = 0x20;
        compact[1..].copy_from_slice(&key_hash);
        let mut leaf = build_leaf(&compact, 0x2a);
        let root = Keccak256::hash(&leaf);
        *leaf.last_mut().unwrap() ^= 0x01;

        assert_eq!(
            verify_storage_proof(&root, &slot, &[&leaf]),
            Err(VerifyError::InvalidProof)
        );
    }

    #[test]
    fn fails_with_wrong_root() {
        let slot = [0u8; 32];
        let key_hash = Keccak256::hash(&slot);
        let mut compact = [0u8; 33];
        compact[0] = 0x20;
        compact[1..].copy_from_slice(&key_hash);
        let leaf = build_leaf(&compact, 0x2a);
        let wrong_root = [7u8; 32];
        assert_eq!(
            verify_storage_proof(&wrong_root, &slot, &[&leaf]),
            Err(VerifyError::InvalidProof)
        );
    }

    #[test]
    fn fails_with_wrong_slot() {
        let slot = [0u8; 32];
        let key_hash = Keccak256::hash(&slot);
        let mut compact = [0u8; 33];
        compact[0] = 0x20;
        compact[1..].copy_from_slice(&key_hash);
        let leaf = build_leaf(&compact, 0x2a);
        let root = Keccak256::hash(&leaf);
        let wrong_slot = [1u8; 32];
        assert_eq!(
            verify_storage_proof(&root, &wrong_slot, &[&leaf]),
            Err(VerifyError::PathMismatch)
        );
    }

    #[test]
    fn fails_with_malformed_proof_ordering() {
        let slot = [0u8; 32];
        let key_hash = Keccak256::hash(&slot);
        let mut compact = [0u8; 33];
        compact[0] = 0x20;
        compact[1..].copy_from_slice(&key_hash);
        let leaf = build_leaf(&compact, 0x2a);
        let root = Keccak256::hash(&leaf);
        let bad_node = [0x80u8];
        assert_eq!(
            verify_storage_proof(&root, &slot, &[&bad_node, &leaf]),
            Err(VerifyError::InvalidProof)
        );
    }

    #[test]
    fn parses_account_state_rlp() {
        // RLP([0x01, 0x02, 32-byte storage_root, 32-byte code_hash])
        let mut account = [0u8; 70];
        account[0] = 0xf8;
        account[1] = 0x44;
        account[2] = 0x01;
        account[3] = 0x02;
        account[4] = 0xa0;
        account[5..37].fill(0x11);
        account[37] = 0xa0;
        account[38..70].fill(0x22);

        let state = parse_account_state(&account).unwrap();
        assert_eq!(state.nonce[31], 0x01);
        assert_eq!(state.balance[31], 0x02);
        assert!(state.storage_root.iter().all(|b| *b == 0x11));
        assert!(state.code_hash.iter().all(|b| *b == 0x22));
    }
}
