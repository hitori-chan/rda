//! Bytes as hex text, and back.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// `b` as lowercase hex, two digits a byte.
#[must_use]
pub fn encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for &x in b {
        s.push(char::from(DIGITS[usize::from(x >> 4)]));
        s.push(char::from(DIGITS[usize::from(x & 0xf)]));
    }
    s
}

/// Hex text (either case) as bytes.
pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(format!("odd number of hex digits: {s}"));
    }
    let digit = |c: u8| char::from(c).to_digit(16);
    pairs
        .iter()
        .map(|&[hi, lo]| match (digit(hi), digit(lo)) {
            (Some(hi), Some(lo)) => Ok(u8::try_from(hi << 4 | lo).unwrap_or_default()),
            _ => Err(format!("{s}: not hex digits")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ways() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)), Ok(all));
        assert_eq!(encode(&[0x0f, 0xa0]), "0fa0");
        assert_eq!(decode("0FA0"), Ok(vec![0x0f, 0xa0]));
        assert!(decode("abc").is_err());
        assert!(decode("+f").is_err(), "a sign is no digit");
        assert!(decode("aéb").is_err(), "not ASCII: an error, no panic");
    }
}
