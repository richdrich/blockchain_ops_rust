//! The shared binary framing of typed keys and signatures: `scheme:u16 | len:u16 | bytes`, both
//! integers big-endian.

use crate::error::Error;
use crate::scheme::SigScheme;

/// Writes `scheme | len | bytes`.
pub(crate) fn write(scheme: SigScheme, bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("key and signature encodings fit in 64 KiB");
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&scheme.id().to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// Reads one `scheme | len | bytes` from the front of `input`, returning the scheme, the bytes and
/// how many bytes were read.
pub(crate) fn read(input: &[u8]) -> Result<(SigScheme, &[u8], usize), Error> {
    let (id, bytes, used) = read_id(input)?;
    Ok((SigScheme::from_id(id)?, bytes, used))
}

/// Reads one `scheme | len | bytes` from the front of `input` as [`read`] does, leaving the scheme
/// identifier for the caller to resolve.
pub(crate) fn read_id(input: &[u8]) -> Result<(u16, &[u8], usize), Error> {
    if input.len() < 4 {
        return Err(Error::Truncated);
    }
    let id = u16::from_be_bytes([input[0], input[1]]);
    let len = usize::from(u16::from_be_bytes([input[2], input[3]]));
    let end = 4 + len;
    if input.len() < end {
        return Err(Error::Truncated);
    }
    Ok((id, &input[4..end], end))
}
