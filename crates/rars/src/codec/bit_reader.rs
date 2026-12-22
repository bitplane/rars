//! The most-significant-bit-first reader RAR 2.0 and RAR 2.9 decode from,
//! over a window of packed input that is either whole or refilled from a
//! source as it is read.

use super::packed_window::DRAINED;
use super::workspace::{Allowance, Buffer};
use super::{Error, Result};
use std::io::Read;
use std::marker::PhantomData;

/// The format a reader decodes, for the wording of its errors.
pub(super) trait BitFormat {
    const TOO_WIDE: &'static str;
    const TABLE_RUN_OVERFLOWS: &'static str;
}

#[derive(Debug)]
pub(super) struct BitReader<F> {
    pub(super) input: Buffer<u8>,
    pub(super) bit_pos: usize,
    // Bit position to refill the window at; `DRAINED` once the source is.
    pub(super) refill_at: usize,
    format: PhantomData<F>,
}

impl<F: BitFormat> BitReader<F> {
    pub(super) fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            input: Buffer::new(allowance),
            bit_pos: 0,
            refill_at: DRAINED,
            format: PhantomData,
        }
    }

    pub(super) fn streaming(allowance: &Allowance) -> Self {
        Self {
            refill_at: 0,
            ..Self::with_allowance(allowance)
        }
    }

    pub(super) fn from_bytes_with_allowance(input: &[u8], allowance: &Allowance) -> Result<Self> {
        Buffer::copied(input, allowance).map(Self::from_buffer)
    }

    /// A reader over all of `input`, with no source to refill from.
    pub(super) fn from_buffer(input: Buffer<u8>) -> Self {
        Self {
            input,
            bit_pos: 0,
            refill_at: DRAINED,
            format: PhantomData,
        }
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            input: Buffer::copied(&self.input, &self.input.allowance())?,
            bit_pos: self.bit_pos,
            refill_at: self.refill_at,
            format: PhantomData,
        })
    }

    #[inline]
    pub(super) fn top_up(&mut self, src: &mut dyn Read) -> Result<()> {
        if self.bit_pos < self.refill_at {
            return Ok(());
        }
        self.refill(src)
    }

    #[cold]
    pub(super) fn refill(&mut self, src: &mut dyn Read) -> Result<()> {
        self.refill_at = super::packed_window::refill(&mut self.input, &mut self.bit_pos, src)?;
        Ok(())
    }

    #[inline]
    pub(super) fn read_bit(&mut self) -> Result<u8> {
        let byte = *self
            .input
            .get(self.bit_pos / 8)
            .ok_or(Error::NeedMoreInput)?;
        let bit = (byte >> (7 - self.bit_pos % 8)) & 1;
        self.bit_pos += 1;
        Ok(bit)
    }

    #[inline]
    pub(super) fn read_bits(&mut self, count: u8) -> Result<u32> {
        let value = self.peek_bits(count)?;
        self.bit_pos += count as usize;
        Ok(value)
    }

    #[inline]
    pub(super) fn peek_bits(&self, count: u8) -> Result<u32> {
        if count > 24 {
            return Err(Error::InvalidData(F::TOO_WIDE));
        }
        if count == 0 {
            return Ok(0);
        }
        let byte_pos = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        // At most 24 bits from a bit offset below 8 lie in one 32-bit word.
        if let Some(bytes) = self.word_at(byte_pos) {
            return Ok((u32::from_be_bytes(bytes) << bit_offset) >> (32 - u32::from(count)));
        }
        // Near the end of the input: the at most four bytes the bits span,
        // read at once and shifted into place.
        let needed = (bit_offset + usize::from(count)).div_ceil(8);
        let bytes = self
            .input
            .get(byte_pos..byte_pos + needed)
            .ok_or(Error::NeedMoreInput)?;
        let word = bytes.iter().fold(0u32, |w, &b| (w << 8) | u32::from(b));
        let shift = needed * 8 - bit_offset - usize::from(count);
        Ok((word >> shift) & ((1u32 << count) - 1))
    }

    /// The next 15 bits, most significant first, with zeros past the end of
    /// the input, and how many of them are real (at most 15).
    #[inline(always)]
    pub(super) fn peek15(&self) -> (u32, usize) {
        let byte_pos = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        if let Some(bytes) = self.word_at(byte_pos) {
            return ((u32::from_be_bytes(bytes) << bit_offset) >> 17, 15);
        }
        self.peek15_near_end(byte_pos, bit_offset)
    }

    #[inline(always)]
    fn word_at(&self, byte_pos: usize) -> Option<[u8; 4]> {
        self.input
            .get(byte_pos..)
            .and_then(|rest| rest.first_chunk::<4>())
            .copied()
    }

    #[cold]
    fn peek15_near_end(&self, byte_pos: usize, bit_offset: usize) -> (u32, usize) {
        let rest = self.input.get(byte_pos..).unwrap_or_default();
        let word = match rest {
            [a, b, c, ..] => u32::from_be_bytes([0, *a, *b, *c]),
            [a, b] => u32::from_be_bytes([0, *a, *b, 0]),
            [a] => u32::from_be_bytes([0, *a, 0, 0]),
            [] => 0,
        };
        let peek = (word >> (24 - bit_offset - 15)) & 0x7fff;
        let available = rest
            .len()
            .saturating_mul(8)
            .saturating_sub(bit_offset)
            .min(15);
        (peek, available)
    }
}

#[cfg(test)]
impl<F: BitFormat> BitReader<F> {
    /// Adds `input` after what is left unread, dropping the bytes already read.
    pub(super) fn append(&mut self, input: &[u8]) -> Result<()> {
        self.compact();
        self.input.extend_from_slice(input)
    }

    fn compact(&mut self) {
        let bytes = self.bit_pos / 8;
        if bytes == 0 {
            return;
        }
        self.input.discard_prefix(bytes);
        self.bit_pos -= bytes * 8;
    }
}

#[cfg(all(test, feature = "write"))]
impl<F: BitFormat> BitReader<F> {
    pub(super) fn new() -> Self {
        Self::with_allowance(&Allowance::default())
    }

    pub(super) fn from_bytes(input: &[u8]) -> Self {
        Self::from_bytes_with_allowance(input, &Allowance::default()).expect("unlimited test input")
    }
}

/// Sets the next `count` table lengths to `value`, stopping at the table's end.
pub(super) fn fill_levels<F: BitFormat>(
    levels: &mut [u8],
    pos: &mut usize,
    count: usize,
    value: u8,
) -> Result<()> {
    let end = pos
        .checked_add(count)
        .ok_or(Error::InvalidData(F::TABLE_RUN_OVERFLOWS))?;
    let end = end.min(levels.len());
    levels[*pos..end].fill(value);
    *pos = end;
    Ok(())
}
