use super::canonical::Huffman;
use super::{Error, Result};

#[derive(Clone, Copy)]
pub(super) struct CachedBits<'a> {
    input: &'a [u8],
    byte_pos: usize,
    // MSB-first; bits below `cache_bits` may preview the next input bytes.
    pub(super) cache: u64,
    pub(super) cache_bits: u32,
}

impl<'a> CachedBits<'a> {
    pub(super) fn new(input: &'a [u8]) -> Self {
        Self::at(input, 0)
    }

    pub(super) fn at(input: &'a [u8], bit_pos: usize) -> Self {
        debug_assert!(bit_pos.div_ceil(8) <= input.len());
        let mut reader = Self {
            input,
            byte_pos: bit_pos / 8,
            cache: 0,
            cache_bits: 0,
        };
        let offset = (bit_pos % 8) as u32;
        if offset != 0 {
            reader.refill();
            reader.skip(offset.min(reader.cache_bits) as usize);
        }
        reader
    }

    #[inline(always)]
    pub(super) fn position(&self) -> usize {
        self.byte_pos * 8 - self.cache_bits as usize
    }

    #[inline(always)]
    pub(super) fn refill(&mut self) {
        if let Some(bytes) = self
            .input
            .get(self.byte_pos..)
            .and_then(|rest| rest.first_chunk::<8>())
        {
            self.cache |= u64::from_be_bytes(*bytes) >> self.cache_bits;
            let whole = (64 - self.cache_bits) & !7;
            self.byte_pos += (whole / 8) as usize;
            self.cache_bits += whole;
        } else {
            // Inline: any call here spills the burst's reader to the stack.
            while self.cache_bits <= 56 && self.byte_pos < self.input.len() {
                self.cache |= u64::from(self.input[self.byte_pos]) << (56 - self.cache_bits);
                self.byte_pos += 1;
                self.cache_bits += 8;
            }
        }
    }

    #[inline(always)]
    pub(super) fn byte_pos(&self) -> usize {
        self.byte_pos
    }

    pub(super) fn input_len(&self) -> usize {
        self.input.len()
    }

    /// [`Self::refill`] without its end test, for a caller that knows eight bytes lie ahead.
    // Indexed rather than `get`: a quiet `None` would give the loop around it
    // a second way out.
    #[inline(always)]
    pub(super) fn refill_ahead(&mut self) {
        let bytes: [u8; 8] = self.input[self.byte_pos..self.byte_pos + 8]
            .try_into()
            .expect("eight bytes");
        self.cache |= u64::from_be_bytes(bytes) >> self.cache_bits;
        let whole = (64 - self.cache_bits) & !7;
        self.byte_pos += (whole / 8) as usize;
        self.cache_bits += whole;
    }

    #[inline(always)]
    pub(super) fn ensure(&mut self, count: u32) {
        if self.cache_bits < count {
            self.refill_ahead();
        }
    }

    /// [`Self::read_bits`] without its tests, for bits already buffered.
    #[inline(always)]
    pub(super) fn take(&mut self, count: u32) -> u32 {
        debug_assert!(count <= 32 && count <= self.cache_bits);
        // Two shifts, so a count of zero takes nothing rather than shifting by 64.
        let value = ((self.cache >> 1) >> (63 - count)) as u32;
        self.skip(count as usize);
        value
    }

    /// [`Self::peek15`] without its refill, for 15 bits already buffered.
    #[inline(always)]
    pub(super) fn peek_buffered(&self) -> u32 {
        debug_assert!(self.cache_bits >= 15);
        (self.cache >> 49) as u32
    }

    /// The next 15 bits, most significant first, with zeros past the end of
    /// the input, and how many of them are real (at most 15).
    #[inline(always)]
    pub(super) fn peek15(&mut self) -> (u32, usize) {
        if self.cache_bits < 15 {
            self.refill();
        }
        ((self.cache >> 49) as u32, self.cache_bits.min(15) as usize)
    }

    /// Consumes `count` bits already seen through [`Self::peek15`].
    #[inline(always)]
    pub(super) fn skip(&mut self, count: usize) {
        debug_assert!(count <= self.cache_bits as usize);
        self.cache <<= count;
        self.cache_bits -= count as u32;
    }

    #[inline(always)]
    pub(super) fn read_bits(&mut self, count: u8) -> Result<u32> {
        let count = u32::from(count);
        if count == 0 {
            return Ok(0);
        }
        if count > 32 || self.cache_bits < count {
            return self.read_bits_slow(count);
        }
        let value = (self.cache >> (64 - count)) as u32;
        self.skip(count as usize);
        Ok(value)
    }

    /// RAR 7 distance extras run past 32 bits.
    #[inline(always)]
    pub(super) fn read_wide_bits(&mut self, count: usize) -> Result<u64> {
        if count <= 32 {
            return self.read_bits(count as u8).map(u64::from);
        }
        if self.remaining_bits() < count {
            return Err(Error::NeedMoreInput);
        }
        let high = self.read_bits((count - 32) as u8)?;
        let low = self.read_bits(32)?;
        Ok(u64::from(high) << 32 | u64::from(low))
    }

    fn remaining_bits(&self) -> usize {
        (self.input.len().saturating_sub(self.byte_pos))
            .saturating_mul(8)
            .saturating_add(self.cache_bits as usize)
    }

    #[inline(never)]
    fn read_bits_slow(&mut self, count: u32) -> Result<u32> {
        // Refusal consumes nothing, even for wide reads.
        if self.remaining_bits() < count as usize {
            return Err(Error::NeedMoreInput);
        }
        if count > 32 {
            // Wider internal reads keep the low 32 bits.
            let mut value = 0u32;
            let mut left = count;
            while left != 0 {
                let take = left.min(16);
                value = (value << take) | self.read_bits(take as u8)?;
                left -= take;
            }
            return Ok(value);
        }
        self.refill();
        let value = (self.cache >> (64 - count)) as u32;
        self.skip(count as usize);
        Ok(value)
    }

    /// 8-bit codes read eight at a time from the input, skipping the cache
    /// refill and check per group, until `rejected` flags a lane; `map` sees
    /// that lane and any after it as zero. Fewer than eight codes before
    /// `end`, the room or the input's end are left to the caller.
    #[inline(always)]
    pub(super) fn byte_codes(
        &mut self,
        end: usize,
        out: &mut [u8],
        rejected: impl Fn(u64) -> u64,
        map: impl Fn(u64) -> u64,
    ) -> usize {
        let position = self.position();
        let byte = position / 8;
        let shift = (position % 8) as u32;
        // A group reads a ninth byte for the bits its shift brings in.
        let limit = out
            .len()
            .min(end.saturating_sub(position) / 8)
            .min(self.input.len().saturating_sub(byte + 1));
        let input = &self.input[byte.min(self.input.len())..];
        let mut count = 0;
        while count + 8 <= limit {
            let head: [u8; 8] = input[count..count + 8].try_into().expect("eight bytes");
            let codes =
                u64::from_be_bytes(head) << shift | (u64::from(input[count + 8]) << shift) >> 8;
            let escapes = rejected(codes);
            if escapes == 0 {
                out[count..count + 8].copy_from_slice(&map(codes).to_be_bytes());
                count += 8;
                continue;
            }
            let taken = escapes.leading_zeros() as usize / 8;
            if taken != 0 {
                let codes = codes & !(u64::MAX >> (taken * 8));
                out[count..count + 8].copy_from_slice(&map(codes).to_be_bytes());
            }
            count += taken;
            break;
        }
        if count * 8 <= self.cache_bits as usize {
            self.skip(count * 8);
        } else {
            *self = Self::at(self.input, position + count * 8);
        }
        count
    }

    /// Consumes nothing on `None`, leaving the code to the caller's full decoder.
    #[inline(always)]
    pub(super) fn quick_literal(&mut self, table: &Huffman) -> Option<u8> {
        let (peek, available) = self.peek15();
        let entry = table.quick_entry(peek);
        let len = (entry & 15) as usize;
        if entry == 0 || entry >= 256 << 4 || len > available {
            return None;
        }
        self.skip(len);
        Some((entry >> 4) as u8)
    }

    /// A call-free loop over a copy, so the reader stays in registers per literal.
    #[inline(always)]
    pub(super) fn quick_literals(&mut self, table: &Huffman, out: &mut [u8]) -> usize {
        let mut bits = *self;
        let mut count = 0;
        while count < out.len() {
            let Some(literal) = bits.quick_literal(table) else {
                break;
            };
            out[count] = literal;
            count += 1;
        }
        *self = bits;
        count
    }
}
