// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0002 §4 strict Deterministic CBOR (RFC 8949 §4.2) decoder and encoder.
//!
//! Zero heap allocation, `#![forbid(unsafe_code)]`, subtraction-only bounds
//! checks, minimal integer lengths, strictly ordered unique uint map keys,
//! max nesting depth 4, strict UTF-8, and zero trailing bytes.

use core::str;

/// Maximum permitted CBOR container nesting depth (`RFC-0002 §4`).
pub const MAX_CBOR_DEPTH: u8 = 4;

/// Deterministic CBOR decode/encode error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    /// Input buffer ended prematurely.
    Truncated,
    /// Output buffer too small.
    BufferTooSmall,
    /// Integer encoded with non-minimal width (violates RFC 8949 §4.2).
    NonMinimalInteger,
    /// Indefinite-length items (`ai == 31`) are forbidden.
    IndefiniteLengthForbidden,
    /// Invalid additional-info code (`28..=30`).
    InvalidAdditionalInfo,
    /// Map key is not an unsigned integer (`major != 0`).
    NonUintMapKey,
    /// Duplicate unsigned integer key in map.
    DuplicateMapKey,
    /// Map keys are not in strictly increasing order.
    UnsortedMapKeys,
    /// Text string is not valid UTF-8.
    InvalidUtf8,
    /// Container nesting exceeds `MAX_CBOR_DEPTH`.
    DepthExceeded,
    /// Unsupported major type or simple/float value.
    UnsupportedType,
    /// Unconsumed trailing bytes after top-level item.
    TrailingBytes,
}

/// Zero-copy Deterministic CBOR cursor.
#[derive(Debug, Clone, Copy)]
pub struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    /// Construct a reader over `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes remaining unread.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Require that 100% of the input buffer has been consumed.
    pub const fn finish(&self) -> Result<(), CborError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CborError::TrailingBytes)
        }
    }

    fn read_slice(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if n > self.remaining() {
            return Err(CborError::Truncated);
        }
        let Some(slice) = self.buf.get(self.pos..self.pos + n) else {
            return Err(CborError::Truncated);
        };
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CborError> {
        let s = self.read_slice(1)?;
        s.first().copied().ok_or(CborError::Truncated)
    }

    fn read_head(&mut self) -> Result<(u8, u64), CborError> {
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        let arg = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = self.read_u8()?;
                if v < 24 {
                    return Err(CborError::NonMinimalInteger);
                }
                u64::from(v)
            }
            25 => {
                let s = self.read_slice(2)?;
                let v = u16::from_be_bytes([
                    *s.first().ok_or(CborError::Truncated)?,
                    *s.get(1).ok_or(CborError::Truncated)?,
                ]);
                if v <= 0xFF {
                    return Err(CborError::NonMinimalInteger);
                }
                u64::from(v)
            }
            26 => {
                let s = self.read_slice(4)?;
                let v = u32::from_be_bytes([
                    *s.first().ok_or(CborError::Truncated)?,
                    *s.get(1).ok_or(CborError::Truncated)?,
                    *s.get(2).ok_or(CborError::Truncated)?,
                    *s.get(3).ok_or(CborError::Truncated)?,
                ]);
                if v <= 0xFFFF {
                    return Err(CborError::NonMinimalInteger);
                }
                u64::from(v)
            }
            27 => {
                let s = self.read_slice(8)?;
                let v = u64::from_be_bytes([
                    *s.first().ok_or(CborError::Truncated)?,
                    *s.get(1).ok_or(CborError::Truncated)?,
                    *s.get(2).ok_or(CborError::Truncated)?,
                    *s.get(3).ok_or(CborError::Truncated)?,
                    *s.get(4).ok_or(CborError::Truncated)?,
                    *s.get(5).ok_or(CborError::Truncated)?,
                    *s.get(6).ok_or(CborError::Truncated)?,
                    *s.get(7).ok_or(CborError::Truncated)?,
                ]);
                if v <= 0xFFFF_FFFF {
                    return Err(CborError::NonMinimalInteger);
                }
                v
            }
            31 => return Err(CborError::IndefiniteLengthForbidden),
            _ => return Err(CborError::InvalidAdditionalInfo),
        };
        Ok((major, arg))
    }

    /// Read an unsigned integer (`major == 0`).
    pub fn read_uint(&mut self) -> Result<u64, CborError> {
        let (major, val) = self.read_head()?;
        if major != 0 {
            return Err(CborError::UnsupportedType);
        }
        Ok(val)
    }

    /// Read a signed 64-bit integer (`major == 0` or `major == 1`).
    pub fn read_int(&mut self) -> Result<i64, CborError> {
        let (major, val) = self.read_head()?;
        match major {
            0 => i64::try_from(val).map_err(|_| CborError::UnsupportedType),
            1 => {
                let n = i64::try_from(val).map_err(|_| CborError::UnsupportedType)?;
                (-1i64).checked_sub(n).ok_or(CborError::UnsupportedType)
            }
            _ => Err(CborError::UnsupportedType),
        }
    }

    /// Read a byte string (`major == 2`).
    pub fn read_bytes(&mut self) -> Result<&'a [u8], CborError> {
        let (major, len_u64) = self.read_head()?;
        if major != 2 {
            return Err(CborError::UnsupportedType);
        }
        let len = usize::try_from(len_u64).map_err(|_| CborError::Truncated)?;
        self.read_slice(len)
    }

    /// Read a strictly valid UTF-8 text string (`major == 3`).
    pub fn read_text(&mut self) -> Result<&'a str, CborError> {
        let (major, len_u64) = self.read_head()?;
        if major != 3 {
            return Err(CborError::UnsupportedType);
        }
        let len = usize::try_from(len_u64).map_err(|_| CborError::Truncated)?;
        let raw = self.read_slice(len)?;
        str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)
    }

    /// Read a deterministic CBOR map header (`major == 5`), returning the number of key-value pairs.
    pub fn read_map_len(&mut self) -> Result<usize, CborError> {
        let (major, count_u64) = self.read_head()?;
        if major != 5 {
            return Err(CborError::UnsupportedType);
        }
        let count = usize::try_from(count_u64).map_err(|_| CborError::Truncated)?;
        if count.saturating_mul(2) > self.remaining() {
            return Err(CborError::Truncated);
        }
        Ok(count)
    }

    /// Validate an entire CBOR item recursively (depth, canonical ints, sorted unique uint map keys, UTF-8).
    pub fn validate_item(&mut self, depth: u8) -> Result<(), CborError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(CborError::DepthExceeded);
        }
        let (major, arg) = self.read_head()?;
        match major {
            0 | 1 => Ok(()),
            2 => {
                let len = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
                let _ = self.read_slice(len)?;
                Ok(())
            }
            3 => {
                let len = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
                let raw = self.read_slice(len)?;
                let _ = str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)?;
                Ok(())
            }
            4 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                let count = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
                if count > self.remaining() {
                    return Err(CborError::Truncated);
                }
                for _ in 0..count {
                    self.validate_item(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                let count = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
                if count.saturating_mul(2) > self.remaining() {
                    return Err(CborError::Truncated);
                }
                let mut prev_key: Option<u64> = None;
                for _ in 0..count {
                    let (km, kv) = self.read_head()?;
                    if km != 0 {
                        return Err(CborError::NonUintMapKey);
                    }
                    if let Some(prev) = prev_key {
                        if kv == prev {
                            return Err(CborError::DuplicateMapKey);
                        }
                        if kv < prev {
                            return Err(CborError::UnsortedMapKeys);
                        }
                    }
                    prev_key = Some(kv);
                    self.validate_item(depth + 1)?;
                }
                Ok(())
            }
            7 => match arg {
                20..=22 => Ok(()),
                _ => Err(CborError::UnsupportedType),
            },
            _ => Err(CborError::UnsupportedType),
        }
    }
}

/// Validate a complete buffer as a single RFC-0002 Deterministic CBOR item with zero trailing bytes.
pub fn validate_deterministic_cbor(buf: &[u8]) -> Result<(), CborError> {
    let mut r = CborReader::new(buf);
    r.validate_item(0)?;
    r.finish()
}

/// Fixed-buffer Deterministic CBOR encoder.
#[derive(Debug)]
pub struct CborWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> CborWriter<'a> {
    /// Construct a writer targeting `buf`.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes written so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.pos
    }

    /// Returns `true` if no bytes have been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    fn write_bytes_raw(&mut self, data: &[u8]) -> Result<(), CborError> {
        let rem = self.buf.len().saturating_sub(self.pos);
        if data.len() > rem {
            return Err(CborError::BufferTooSmall);
        }
        let Some(dst) = self.buf.get_mut(self.pos..self.pos + data.len()) else {
            return Err(CborError::BufferTooSmall);
        };
        dst.copy_from_slice(data);
        self.pos += data.len();
        Ok(())
    }

    fn write_head(&mut self, major: u8, val: u64) -> Result<(), CborError> {
        let prefix = major << 5;
        if val <= 23 {
            self.write_bytes_raw(&[prefix | (val as u8)])
        } else if val <= 0xFF {
            self.write_bytes_raw(&[prefix | 0x18, val as u8])
        } else if val <= 0xFFFF {
            let b = (val as u16).to_be_bytes();
            self.write_bytes_raw(&[prefix | 0x19, b[0], b[1]])
        } else if val <= 0xFFFF_FFFF {
            let b = (val as u32).to_be_bytes();
            self.write_bytes_raw(&[prefix | 0x1A, b[0], b[1], b[2], b[3]])
        } else {
            let b = val.to_be_bytes();
            self.write_bytes_raw(&[
                prefix | 0x1B,
                b[0],
                b[1],
                b[2],
                b[3],
                b[4],
                b[5],
                b[6],
                b[7],
            ])
        }
    }

    /// Write an unsigned integer (`major == 0`).
    pub fn write_uint(&mut self, v: u64) -> Result<(), CborError> {
        self.write_head(0, v)
    }

    /// Write a signed integer (`major == 0` or `major == 1`).
    pub fn write_int(&mut self, v: i64) -> Result<(), CborError> {
        if v >= 0 {
            self.write_head(0, v as u64)
        } else {
            let mag = (-1i64).wrapping_sub(v) as u64;
            self.write_head(1, mag)
        }
    }

    /// Write a byte string (`major == 2`).
    pub fn write_bstr(&mut self, b: &[u8]) -> Result<(), CborError> {
        self.write_head(2, b.len() as u64)?;
        self.write_bytes_raw(b)
    }

    /// Write a UTF-8 text string (`major == 3`).
    pub fn write_tstr(&mut self, s: &str) -> Result<(), CborError> {
        self.write_head(3, s.len() as u64)?;
        self.write_bytes_raw(s.as_bytes())
    }

    /// Write a deterministic map header for `pairs` entries.
    pub fn write_map_header(&mut self, pairs: usize) -> Result<(), CborError> {
        self.write_head(5, pairs as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_validates_text_payload() {
        let mut out = [0u8; 64];
        let mut w = CborWriter::new(&mut out);
        assert_eq!(w.write_map_header(2), Ok(()));
        assert_eq!(w.write_uint(0), Ok(()));
        assert_eq!(w.write_uint(0), Ok(()));
        assert_eq!(w.write_uint(1), Ok(()));
        assert_eq!(w.write_tstr("Hello Kestrel!"), Ok(()));
        let n = w.len();
        assert_eq!(out.get(..n).map(validate_deterministic_cbor), Some(Ok(())));
    }

    #[test]
    fn rejects_non_deterministic_cbor() {
        assert_eq!(
            validate_deterministic_cbor(&[0x18, 0x05]),
            Err(CborError::NonMinimalInteger)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0xBF, 0xFF]),
            Err(CborError::IndefiniteLengthForbidden)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0xA2, 0x01, 0x02, 0x00, 0x01]),
            Err(CborError::UnsortedMapKeys)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0xA2, 0x00, 0x01, 0x00, 0x02]),
            Err(CborError::DuplicateMapKey)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0x62, 0xC3, 0x28]),
            Err(CborError::InvalidUtf8)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0x00, 0x00]),
            Err(CborError::TrailingBytes)
        );
        assert_eq!(
            validate_deterministic_cbor(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x00]),
            Err(CborError::DepthExceeded)
        );
    }
}
