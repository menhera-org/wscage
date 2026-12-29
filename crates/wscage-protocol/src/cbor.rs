//! The restricted deterministic CBOR of RFC 8949 §4.2.1 that wscage uses: definite-length arrays,
//! unsigned integers and byte strings, in their shortest encodings. Nothing else decodes.

use crate::{Error, Result};

const UINT: u8 = 0;
const BYTES: u8 = 2;
const ARRAY: u8 = 4;

/// Encoder. Callers must write exactly as many items as each array header announces.
#[derive(Default)]
pub struct Enc(Vec<u8>);

impl Enc {
    /// Starts one top-level array of `n` items.
    pub fn array(n: usize) -> Self {
        let mut e = Enc(Vec::new());
        e.head(ARRAY, n as u64);
        e
    }

    fn head(&mut self, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => self.0.push(m | n as u8),
            24..=0xff => self.0.extend([m | 24, n as u8]),
            0x100..=0xffff => {
                self.0.push(m | 25);
                self.0.extend((n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(m | 26);
                self.0.extend((n as u32).to_be_bytes());
            }
            _ => {
                self.0.push(m | 27);
                self.0.extend(n.to_be_bytes());
            }
        }
    }

    pub fn uint(mut self, n: impl Into<u64>) -> Self {
        self.head(UINT, n.into());
        self
    }

    pub fn bytes(mut self, b: impl AsRef<[u8]>) -> Self {
        self.head(BYTES, b.as_ref().len() as u64);
        self.0.extend(b.as_ref());
        self
    }

    /// Appends an already encoded item.
    pub fn raw(mut self, item: &[u8]) -> Self {
        self.0.extend(item);
        self
    }

    pub fn done(self) -> Vec<u8> {
        self.0
    }
}

/// Encodes one byte string, the envelope of every sealed record.
pub fn byte_string(b: &[u8]) -> Vec<u8> {
    Enc::default().bytes(b).done()
}

/// Decoder over exactly one item.
pub struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Dec(input)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(head)
    }

    fn head(&mut self, major: u8) -> Result<u64> {
        let b = self.take(1)?[0];
        if b >> 5 != major {
            return Err(Error::Malformed);
        }
        let width = match b & 0x1f {
            n @ 0..=23 => return Ok(n.into()),
            n @ 24..=27 => 1 << (n - 24),
            _ => return Err(Error::Malformed),
        };
        let n = self
            .take(width)?
            .iter()
            .fold(0u64, |n, b| n << 8 | u64::from(*b));
        let least = match width {
            1 => 24,
            w => 1 << (w * 4),
        };
        if n < least {
            return Err(Error::Malformed);
        }
        Ok(n)
    }

    /// Reads an array header and returns its item count.
    pub fn array(&mut self) -> Result<u64> {
        self.head(ARRAY)
    }

    pub fn uint(&mut self) -> Result<u64> {
        self.head(UINT)
    }

    /// Reads an integer that must lie in `range`.
    pub fn uint_in<T: TryFrom<u64> + PartialOrd>(
        &mut self,
        range: std::ops::RangeInclusive<T>,
    ) -> Result<T> {
        let n = T::try_from(self.uint()?).map_err(|_| Error::Malformed)?;
        range.contains(&n).then_some(n).ok_or(Error::Malformed)
    }

    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.head(BYTES)?;
        if n > max as u64 {
            return Err(Error::Malformed);
        }
        self.take(n as usize)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| Error::Malformed)
    }

    /// Rejects trailing bytes.
    pub fn end(self) -> Result<()> {
        self.0.is_empty().then_some(()).ok_or(Error::Malformed)
    }
}

/// Decodes the envelope of a sealed record.
pub fn open_byte_string(msg: &[u8], max: usize) -> Result<&[u8]> {
    let mut d = Dec::new(msg);
    let b = d.bytes(max)?;
    d.end()?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_have_one_encoding() {
        for n in [
            0,
            23,
            24,
            255,
            256,
            65535,
            65536,
            0xffff_ffff,
            1 << 32,
            u64::MAX,
        ] {
            let e = Enc::default().uint(n).done();
            let mut d = Dec::new(&e);
            assert_eq!(d.uint(), Ok(n));
            d.end().unwrap();
        }
        for bad in [
            &[0x18, 0x17][..],
            &[0x19, 0, 0xff],
            &[0x1a, 0, 0, 0xff, 0xff],
            &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
            &[0x1f],
            &[0x1c],
            &[0x18],
            &[],
        ] {
            assert_eq!(Dec::new(bad).uint(), Err(Error::Malformed), "{bad:x?}");
        }
    }

    #[test]
    fn rejects_everything_outside_the_data_model() {
        // text, map, tag, float, null, indefinite bytes, indefinite array
        for bad in [0x61u8, 0xa0, 0xc0, 0xf9, 0xf6, 0x5f, 0x9f] {
            let b = [bad, 0, 0, 0];
            assert!(Dec::new(&b).uint().is_err());
            assert!(Dec::new(&b).bytes(9).is_err());
            assert!(Dec::new(&b).array().is_err());
        }
        assert!(open_byte_string(&[0x41, 1, 2], 9).is_err()); // trailing byte
        assert!(open_byte_string(&[0x42, 1], 9).is_err()); // truncated
        assert!(
            open_byte_string(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 9).is_err()
        );
    }
}
