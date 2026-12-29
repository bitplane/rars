//! The bit writer of the encoders and of rebuilt blocks: bits most significant
//! first, gathered in a word and moved to the bytes a word at a time.

#[cfg(any(test, feature = "write"))]
use super::workspace::{Allowance, Buffer};
use super::Error;

/// Where a writer's bytes go: a plain `Vec`, or a `Buffer` charged to an
/// allowance.
pub(crate) trait ByteSink: std::ops::Deref<Target = [u8]> {
    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), Error>;
    /// Appends into capacity the caller has already reserved.
    fn extend_admitted(&mut self, bytes: &[u8]);
    fn pop(&mut self) -> Option<u8>;
}

impl ByteSink for Vec<u8> {
    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
    #[inline]
    fn extend_admitted(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn pop(&mut self) -> Option<u8> {
        Vec::pop(self)
    }
}

#[cfg(any(test, feature = "write"))]
impl ByteSink for Buffer<u8> {
    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(bytes)
    }
    #[inline]
    fn extend_admitted(&mut self, bytes: &[u8]) {
        Buffer::extend_admitted(self, bytes);
    }
    fn pop(&mut self) -> Option<u8> {
        Buffer::pop(self)
    }
}

/// The integer types encoders hand the writer. An unsuffixed literal that
/// nothing else types falls back to `i32`, so that is one of them.
pub(crate) trait BitField: Copy {
    fn widen(self) -> u64;
}

macro_rules! bit_field {
    ($($ty:ty),*) => {$(
        impl BitField for $ty {
            #[inline]
            fn widen(self) -> u64 {
                #[allow(clippy::unnecessary_cast)]
                let value = self as u64;
                value
            }
        }
    )*};
}
bit_field!(u8, u16, u32, u64, usize);

impl BitField for i32 {
    #[inline]
    fn widen(self) -> u64 {
        debug_assert!(self >= 0);
        self as u64
    }
}

/// The widest field one write takes, so a word with a part byte left in it
/// always has room.
const MAX_FIELD_BITS: u32 = 56;

pub(crate) struct BitWriter<S = Vec<u8>> {
    bytes: S,
    /// The bits not yet in `bytes`, in the low `pending` bits.
    word: u64,
    pending: u32,
}

impl Default for BitWriter<Vec<u8>> {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl<S: ByteSink> BitWriter<S> {
    pub(crate) fn new(bytes: S) -> Self {
        Self {
            bytes,
            word: 0,
            pending: 0,
        }
    }

    /// Carries on after the first `bit_len` bits of `bytes`, whose last byte
    /// may be part-filled.
    pub(crate) fn resume(mut bytes: S, bit_len: usize) -> Self {
        debug_assert_eq!(bytes.len(), bit_len.div_ceil(8));
        let rest = (bit_len % 8) as u32;
        let word = if rest == 0 {
            0
        } else {
            u64::from(bytes.pop().expect("a part byte") >> (8 - rest))
        };
        Self {
            bytes,
            word,
            pending: rest,
        }
    }

    pub(crate) fn bit_len(&self) -> usize {
        self.bytes.len() * 8 + self.pending as usize
    }

    /// How many bytes the bits written so far take, the last one padded.
    pub(crate) fn byte_len(&self) -> usize {
        self.bit_len().div_ceil(8)
    }

    #[inline]
    fn gather(&mut self, value: u64, count: u32) {
        debug_assert!(count <= MAX_FIELD_BITS && self.pending + count <= 64);
        let value = value & ((1u64 << count) - 1);
        self.word = (self.word << count) | value;
        self.pending += count;
    }

    /// The whole bytes the word holds.
    #[inline]
    fn whole_bytes(&self) -> ([u8; 8], usize) {
        let whole = self.pending / 8;
        if whole == 0 {
            return ([0; 8], 0);
        }
        let out = (self.word >> (self.pending % 8)) << (64 - 8 * whole);
        (out.to_be_bytes(), whole as usize)
    }

    #[inline]
    fn drop_whole_bytes(&mut self) {
        self.pending %= 8;
        self.word &= (1u64 << self.pending) - 1;
    }

    #[inline]
    fn flush_admitted(&mut self) {
        let (out, whole) = self.whole_bytes();
        self.bytes.extend_admitted(&out[..whole]);
        self.drop_whole_bytes();
    }

    /// Leaves the writer as it was if the bytes are refused.
    fn try_flush(&mut self) -> Result<(), Error> {
        let (out, whole) = self.whole_bytes();
        self.bytes.try_extend(&out[..whole])?;
        self.drop_whole_bytes();
        Ok(())
    }

    /// Writes the low `count` bits of `value`. Into a `Buffer`, the room must
    /// have been reserved.
    #[inline]
    pub(crate) fn write_bits(&mut self, value: impl BitField, count: impl BitField) {
        let count = count.widen() as u32;
        if self.pending + count > 64 {
            self.flush_admitted();
        }
        self.gather(value.widen(), count);
    }

    #[inline]
    pub(crate) fn try_write_bits(
        &mut self,
        value: impl BitField,
        count: impl BitField,
    ) -> Result<(), Error> {
        let count = count.widen() as u32;
        if self.pending + count > 64 {
            self.try_flush()?;
        }
        self.gather(value.widen(), count);
        Ok(())
    }

    #[cfg(feature = "write")]
    pub(crate) fn write_bit(&mut self, bit: bool) {
        self.write_bits(u32::from(bit), 1u32);
    }

    fn part_byte(&self) -> Option<u8> {
        debug_assert!(self.pending < 8);
        (self.pending != 0).then(|| (self.word << (8 - self.pending)) as u8)
    }

    /// The bytes, the last one zero-padded. Into a `Buffer`, the room must
    /// have been reserved.
    pub(crate) fn finish(mut self) -> S {
        self.flush_admitted();
        if let Some(byte) = self.part_byte() {
            self.bytes.extend_admitted(&[byte]);
        }
        self.bytes
    }

    pub(crate) fn try_finish(mut self) -> Result<S, Error> {
        self.try_flush()?;
        if let Some(byte) = self.part_byte() {
            self.bytes.try_extend(&[byte])?;
        }
        Ok(self.bytes)
    }
}

#[cfg(any(test, feature = "write"))]
impl BitWriter<Buffer<u8>> {
    pub(crate) fn with_allowance(allowance: &Allowance) -> Self {
        Self::new(Buffer::new(allowance))
    }

    /// Admits the bytes the writer needs to hold `bits` in all.
    #[cfg(feature = "write")]
    pub(crate) fn reserve_total_bits(&mut self, bits: usize) -> Result<(), Error> {
        self.bytes.reserve_total_capacity(bits.div_ceil(8))
    }
}

/// The code of each byte that has one, of up to 15 bits.
pub(crate) struct LiteralCodes {
    // Each above its length.
    codes: [u32; 256],
    longest: usize,
}

impl LiteralCodes {
    const NONE: u32 = 1 << 31;

    /// `codes` are of symbols, with their lengths; those past the bytes are passed over.
    pub(crate) fn new(codes: impl Iterator<Item = (usize, u16, usize)>) -> Self {
        let mut literals = Self {
            codes: [Self::NONE; 256],
            longest: 0,
        };
        for (symbol, code, len) in codes {
            debug_assert!((1..=15).contains(&len));
            if let Some(literal) = literals.codes.get_mut(symbol) {
                *literal = u32::from(code) << 8 | len as u32;
                literals.longest = literals.longest.max(len);
            }
        }
        literals
    }
}

impl BitWriter<Vec<u8>> {
    /// Writes the code of each of `literals`. `false` if one has none, which is left out.
    #[must_use]
    pub(crate) fn write_literals(&mut self, codes: &LiteralCodes, literals: &[u8]) -> bool {
        match codes.longest {
            0..=9 => self.write_literals_by::<6>(codes, literals),
            10..=14 => self.write_literals_by::<4>(codes, literals),
            _ => self.write_literals_by::<3>(codes, literals),
        }
    }

    // `N` of the longest code have to fit in a word that has a part byte in it.
    #[inline(always)]
    fn write_literals_by<const N: usize>(&mut self, codes: &LiteralCodes, literals: &[u8]) -> bool {
        self.flush_admitted();
        let (mut word, mut pending) = (self.word, self.pending);
        let mut all = 0;
        for group in literals.chunks(N) {
            for &literal in group {
                let code = codes.codes[usize::from(literal)];
                all |= code;
                let len = code & 0xff;
                word = word << len | u64::from(code >> 8 & 0x7fff);
                pending += len;
            }
            // A whole word each time, as that takes no call to copy it.
            let len = self.bytes.len() + pending as usize / 8;
            let out = word << (63 - pending) << 1;
            self.bytes.extend_from_slice(&out.to_be_bytes());
            self.bytes.truncate(len);
            pending %= 8;
        }
        self.word = word & ((1 << pending) - 1);
        self.pending = pending;
        all & LiteralCodes::NONE == 0
    }

    /// Hands over the bytes no later bit can change, keeping a part-filled
    /// last one.
    pub(crate) fn take_whole_bytes(&mut self) -> Vec<u8> {
        self.flush_admitted();
        std::mem::take(&mut self.bytes)
    }

    #[cfg(feature = "write")]
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.word = 0;
        self.pending = 0;
    }

    /// Appends `other`'s bits, which need not start on a byte boundary here.
    pub(crate) fn append(&mut self, other: &BitWriter) {
        self.flush_admitted();
        if self.pending == 0 {
            self.bytes.extend_from_slice(&other.bytes);
        } else {
            for chunk in other.bytes.chunks(7) {
                let value = chunk
                    .iter()
                    .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
                self.write_bits(value, chunk.len() * 8);
            }
        }
        if other.pending > 32 {
            self.write_bits(other.word >> 32, other.pending - 32);
        }
        self.write_bits(other.word, other.pending.min(32));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(fields: &[(u64, u32)]) -> (Vec<u8>, usize) {
        let mut bytes = Vec::new();
        let mut bits = 0usize;
        for &(value, count) in fields {
            for bit in (0..count).rev() {
                if bits.is_multiple_of(8) {
                    bytes.push(0);
                }
                *bytes.last_mut().unwrap() |= (((value >> bit) & 1) as u8) << (7 - bits % 8);
                bits += 1;
            }
        }
        (bytes, bits)
    }

    const VALUES: [u64; 4] = [0, u64::MAX, 0x0123456789abcdef, 0xfedcba9876543210];

    #[test]
    fn output_matches_a_bit_at_a_time_reference_at_every_alignment_and_width() {
        for offset in 0..8 {
            for width in 0..=MAX_FIELD_BITS {
                for value in VALUES {
                    let fields = [(0x55, offset), (value, width), (0x1234, 13), (value, width)];
                    let mut writer = BitWriter::default();
                    let mut buffered = BitWriter::with_allowance(&Allowance::default());
                    for &(value, count) in &fields {
                        writer.write_bits(value, count);
                        buffered.try_write_bits(value, count).unwrap();
                    }
                    let (expected, bits) = reference(&fields);
                    assert_eq!(writer.bit_len(), bits);
                    assert_eq!(writer.byte_len(), expected.len());
                    assert_eq!(writer.finish(), expected, "offset={offset} width={width}");
                    assert_eq!(buffered.try_finish().unwrap().into_vec(), expected);
                }
            }
        }
    }

    #[test]
    fn literals_are_written_as_their_codes_at_every_alignment_and_length() {
        for longest in 1..=15usize {
            // Every length up to the longest, and all ones in the longest of all.
            let code = |symbol: usize| {
                let len = symbol % longest + 1;
                let ones = (1u32 << len) - 1;
                let code = if symbol % 3 == 0 {
                    ones
                } else {
                    (symbol as u32 * 37) & ones
                };
                (symbol, code as u16, len)
            };
            let codes = LiteralCodes::new((0..256).map(code));
            for offset in 0..8 {
                // Of every length, or all of the longest.
                let counts = [0usize, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 600];
                for (count, step) in counts
                    .into_iter()
                    .flat_map(|count| [(count, 7), (count, 0)])
                {
                    let literal = |at| (at * step + longest - 1) as u8;
                    let literals: Vec<u8> = (0..count).map(literal).collect();
                    let mut fields = vec![(0x55, offset as u32)];
                    fields.extend(literals.iter().map(|&literal| {
                        let (_, code, len) = code(literal.into());
                        (u64::from(code), len as u32)
                    }));
                    fields.push((0x1234, 13));
                    let mut writer = BitWriter::default();
                    writer.write_bits(0x55u32, offset);
                    assert!(writer.write_literals(&codes, &literals));
                    writer.write_bits(0x1234u32, 13);
                    let (expected, bits) = reference(&fields);
                    assert_eq!(writer.bit_len(), bits);
                    let case = format!("longest={longest} offset={offset} {literals:?}");
                    assert_eq!(writer.finish(), expected, "{case}");
                }
            }
        }
    }

    #[test]
    fn a_literal_without_a_code_is_told_wherever_it_is() {
        for len in [9, 14, 15] {
            let codes = LiteralCodes::new(
                (0..300)
                    .filter(|&symbol| symbol != 7)
                    .map(|symbol| (symbol, 1, len)),
            );
            for at in 0..13 {
                let mut literals = [1; 13];
                assert!(BitWriter::default().write_literals(&codes, &literals));
                literals[at] = 7;
                assert!(
                    !BitWriter::default().write_literals(&codes, &literals),
                    "len={len} at={at}"
                );
            }
        }
    }

    #[test]
    fn append_resume_and_take_whole_bytes_keep_every_bit() {
        for head in 0..24 {
            for tail in [0, 1, 7, 8, 9, 31, 33, 56, 63, 64, 100] {
                let mut fields = vec![(0x2d5b, head)];
                let mut other = BitWriter::default();
                for at in (0..tail).step_by(20) {
                    let count = (tail - at).min(20);
                    other.write_bits(0xa5a5a ^ at, count);
                    fields.push((u64::from(0xa5a5a ^ at), count));
                }
                let (expected, bits) = reference(&fields);

                let mut joined = BitWriter::default();
                joined.write_bits(0x2d5bu32, head);
                joined.append(&other);
                assert_eq!(joined.bit_len(), bits);
                let mut taken = joined.take_whole_bytes();
                assert_eq!(taken.len(), bits / 8);
                taken.extend(joined.finish());
                assert_eq!(taken, expected, "head={head} tail={tail}");

                let (start, start_bits) = reference(&fields[..1]);
                let mut resumed = BitWriter::resume(start, start_bits);
                for &(value, count) in &fields[1..] {
                    resumed.write_bits(value, count);
                }
                assert_eq!(resumed.finish(), expected, "head={head} tail={tail}");
            }
        }
    }
}
