pub fn bytes_to_nibbles(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0usize;
    while i < 32 {
        out[2 * i] = bytes[i] >> 4;
        out[2 * i + 1] = bytes[i] & 0x0f;
        i += 1;
    }
    out
}

pub fn decode_compact_path(encoded: &[u8], out: &mut [u8; 64]) -> Option<(usize, bool)> {
    if encoded.is_empty() {
        return Some((0, false));
    }

    let first_nibble = encoded[0] >> 4;
    let second_nibble = encoded[0] & 0x0f;
    let is_leaf = (first_nibble & 0b10) != 0;
    let is_odd = (first_nibble & 0b1) != 0;

    let mut out_len = 0usize;
    if is_odd {
        out[out_len] = second_nibble;
        out_len += 1;
    }

    let mut idx = 1usize;
    while idx < encoded.len() {
        if out_len + 1 >= out.len() {
            return None;
        }
        out[out_len] = encoded[idx] >> 4;
        out[out_len + 1] = encoded[idx] & 0x0f;
        out_len += 2;
        idx += 1;
    }

    Some((out_len, is_leaf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes_to_nibbles() {
        let mut input = [0u8; 32];
        input[0] = 0xab;
        let n = bytes_to_nibbles(&input);
        assert_eq!(n[0], 0x0a);
        assert_eq!(n[1], 0x0b);
    }

    #[test]
    fn test_decode_compact_leaf_even() {
        let encoded = [0x20, 0xab, 0xcd];
        let mut out = [0u8; 64];
        let (len, is_leaf) = decode_compact_path(&encoded, &mut out).unwrap();
        assert!(is_leaf);
        assert_eq!(len, 4);
        assert_eq!(&out[..4], &[0x0a, 0x0b, 0x0c, 0x0d]);
    }
}
