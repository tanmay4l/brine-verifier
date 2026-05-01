#![no_std]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RlpError {
    InputTooShort,
    InvalidPrefix,
    NonCanonicalLength,
    LengthOverflow,
    TrailingBytes,
    ExpectedList,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlpItem<'a> {
    pub encoded: &'a [u8],
    pub payload: &'a [u8],
    pub is_list: bool,
}

pub fn decode(input: &[u8]) -> Result<(RlpItem<'_>, &[u8]), RlpError> {
    decode_item(input)
}

pub fn decode_exact(input: &[u8]) -> Result<RlpItem<'_>, RlpError> {
    let (item, rest) = decode_item(input)?;
    if rest.is_empty() {
        Ok(item)
    } else {
        Err(RlpError::TrailingBytes)
    }
}

pub struct RlpIter<'a> {
    rest: &'a [u8],
}

impl<'a> RlpIter<'a> {
    pub fn new(list_payload: &'a [u8]) -> Self {
        Self { rest: list_payload }
    }
}

impl<'a> Iterator for RlpIter<'a> {
    type Item = Result<RlpItem<'a>, RlpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match decode_item(self.rest) {
            Ok((item, rest)) => {
                self.rest = rest;
                Some(Ok(item))
            }
            Err(err) => {
                self.rest = &[];
                Some(Err(err))
            }
        }
    }
}

fn decode_item(input: &[u8]) -> Result<(RlpItem<'_>, &[u8]), RlpError> {
    if input.is_empty() {
        return Err(RlpError::InputTooShort);
    }
    let first = input[0];
    match first {
        0x00..=0x7f => Ok((
            RlpItem {
                encoded: &input[..1],
                payload: &input[..1],
                is_list: false,
            },
            &input[1..],
        )),
        0x80..=0xb7 => {
            let len = (first - 0x80) as usize;
            if input.len() < 1 + len {
                return Err(RlpError::InputTooShort);
            }
            if len == 1 && input[1] <= 0x7f {
                return Err(RlpError::NonCanonicalLength);
            }
            Ok((
                RlpItem {
                    encoded: &input[..1 + len],
                    payload: &input[1..1 + len],
                    is_list: false,
                },
                &input[1 + len..],
            ))
        }
        0xb8..=0xbf => {
            let len_of_len = (first - 0xb7) as usize;
            if input.len() < 1 + len_of_len {
                return Err(RlpError::InputTooShort);
            }
            let len = decode_len(&input[1..1 + len_of_len])?;
            if len < 56 {
                return Err(RlpError::NonCanonicalLength);
            }
            if input.len() < 1 + len_of_len + len {
                return Err(RlpError::InputTooShort);
            }
            Ok((
                RlpItem {
                    encoded: &input[..1 + len_of_len + len],
                    payload: &input[1 + len_of_len..1 + len_of_len + len],
                    is_list: false,
                },
                &input[1 + len_of_len + len..],
            ))
        }
        0xc0..=0xf7 => {
            let len = (first - 0xc0) as usize;
            if input.len() < 1 + len {
                return Err(RlpError::InputTooShort);
            }
            Ok((
                RlpItem {
                    encoded: &input[..1 + len],
                    payload: &input[1..1 + len],
                    is_list: true,
                },
                &input[1 + len..],
            ))
        }
        0xf8..=0xff => {
            let len_of_len = (first - 0xf7) as usize;
            if input.len() < 1 + len_of_len {
                return Err(RlpError::InputTooShort);
            }
            let len = decode_len(&input[1..1 + len_of_len])?;
            if len < 56 {
                return Err(RlpError::NonCanonicalLength);
            }
            if input.len() < 1 + len_of_len + len {
                return Err(RlpError::InputTooShort);
            }
            Ok((
                RlpItem {
                    encoded: &input[..1 + len_of_len + len],
                    payload: &input[1 + len_of_len..1 + len_of_len + len],
                    is_list: true,
                },
                &input[1 + len_of_len + len..],
            ))
        }
    }
}

fn decode_len(bytes: &[u8]) -> Result<usize, RlpError> {
    if bytes.is_empty() {
        return Err(RlpError::InvalidPrefix);
    }
    if bytes[0] == 0 {
        return Err(RlpError::NonCanonicalLength);
    }
    let mut len: usize = 0;
    for b in bytes {
        len = len
            .checked_mul(256)
            .and_then(|v| v.checked_add(*b as usize))
            .ok_or(RlpError::LengthOverflow)?;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_short_string() {
        let (item, rest) = decode(&[0x83, b'c', b'a', b't', 0xff]).unwrap();
        assert!(!item.is_list);
        assert_eq!(item.payload, b"cat");
        assert_eq!(rest, [0xff]);
    }

    #[test]
    fn decodes_short_list() {
        let item = decode_exact(&[0xc3, 0x01, 0x02, 0x03]).unwrap();
        assert!(item.is_list);
        let mut iter = RlpIter::new(item.payload);
        assert_eq!(iter.next().unwrap().unwrap().payload, &[0x01]);
        assert_eq!(iter.next().unwrap().unwrap().payload, &[0x02]);
        assert_eq!(iter.next().unwrap().unwrap().payload, &[0x03]);
        assert!(iter.next().is_none());
    }

    #[test]
    fn rejects_non_canonical_short_string() {
        assert_eq!(
            decode_exact(&[0x81, 0x00]),
            Err(RlpError::NonCanonicalLength)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert_eq!(decode_exact(&[0x80, 0x00]), Err(RlpError::TrailingBytes));
    }

    #[test]
    fn rejects_truncated_long_form() {
        assert_eq!(
            decode_exact(&[0xb8, 0x20, 0x01]),
            Err(RlpError::NonCanonicalLength)
        );
    }
}
