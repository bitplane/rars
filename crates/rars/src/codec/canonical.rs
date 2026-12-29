//! Canonical decoder mechanics shared by the explicit-table RAR formats.
//! Code-length parsing, diagnostics and bit input remain format-specific.
use super::workspace::{Allowance, Buffer};
use super::{Error, Result};

/// Codes up to this long are decoded by one lookup in [`Huffman::quick`].
const QUICK_BITS: usize = 10;

#[derive(Debug)]
pub(super) struct Huffman {
    symbols: Buffer<usize>,
    first_code: [u16; 16],
    first_index: [usize; 16],
    counts: [u16; 16],
    /// For every 10-bit prefix, `symbol << 4 | length`; 0 for long codes,
    /// invalid prefixes, or sparse alphabet indices too wide to pack.
    quick: Buffer<u32>,
    quick_has_wide_symbols: bool,
}

impl Huffman {
    pub(super) fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            symbols: Buffer::new(allowance),
            first_code: [0; 16],
            first_index: [0; 16],
            counts: [0; 16],
            quick: Buffer::new(allowance),
            quick_has_wide_symbols: false,
        }
    }

    /// `counts` has been checked for oversubscription and corresponds to
    /// `lengths`; only nonzero lengths 1..=15 contribute symbols. Incomplete
    /// tables are accepted: unused alphabets and unassigned prefixes occur in
    /// the supported formats. Invalid prefixes are rejected when decoded.
    pub(super) fn from_counts(
        lengths: &[u8],
        counts: [u16; 16],
        allowance: &Allowance,
    ) -> Result<Self> {
        let mut table = Self::with_allowance(allowance);
        table.assign(lengths, counts)?;
        Ok(table)
    }

    fn assign(&mut self, lengths: &[u8], counts: [u16; 16]) -> Result<()> {
        self.assign_codes(lengths, counts)?;
        self.quick.clear();
        self.quick_has_wide_symbols = false;
        Ok(())
    }

    /// [`Self::assign`] leaving the quick table for [`Self::build_lookup`] to overwrite.
    fn assign_codes(&mut self, lengths: &[u8], counts: [u16; 16]) -> Result<()> {
        let mut first_code = [0u16; 16];
        let mut code = 0u16;
        for len in 1..=15 {
            code = (code + counts[len - 1]) << 1;
            first_code[len] = code;
        }
        let mut first_index = [0usize; 16];
        let mut index = 0usize;
        for len in 1..=15 {
            first_index[len] = index;
            index += usize::from(counts[len]);
        }
        // Codes of one length follow alphabet order. Scatter directly into
        // those ranges instead of storing (code, length, symbol) and sorting.
        // Keep usize indices: the public RAR5 constructor also accepts sparse
        // alphabets whose symbol index exceeds a 16-bit value.
        resize_for_overwrite(&mut self.symbols, index)?;
        let mut next_index = first_index;
        for (symbol, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            self.symbols[next_index[len as usize]] = symbol;
            next_index[len as usize] += 1;
        }
        self.first_code = first_code;
        self.first_index = first_index;
        self.counts = counts;
        Ok(())
    }

    /// [`Self::from_counts`] with the quick lookup table built.
    pub(super) fn from_counts_with_lookup(
        lengths: &[u8],
        counts: [u16; 16],
        allowance: &Allowance,
    ) -> Result<Self> {
        let mut table = Self::from_counts(lengths, counts, allowance)?;
        table.build_lookup()?;
        Ok(table)
    }

    pub(super) fn assign_with_lookup(&mut self, lengths: &[u8], counts: [u16; 16]) -> Result<()> {
        self.assign_codes(lengths, counts)?;
        self.build_lookup()
    }

    fn build_lookup(&mut self) -> Result<()> {
        self.quick_has_wide_symbols = false;
        if self.is_empty() {
            self.quick.clear();
            return Ok(());
        }
        resize_for_overwrite(&mut self.quick, 1 << QUICK_BITS)?;
        // Canonical codes of up to QUICK_BITS fill the index space from 0 in
        // order, so one pass writes every entry: theirs, then 0 for the rest.
        let mut start = 0;
        for len in 1..=QUICK_BITS {
            let span = 1 << (QUICK_BITS - len);
            let first = self.first_index[len];
            for &symbol in &self.symbols[first..first + usize::from(self.counts[len])] {
                let entry = if symbol > (u32::MAX >> 4) as usize {
                    self.quick_has_wide_symbols = true;
                    0
                } else {
                    (symbol as u32) << 4 | len as u32
                };
                self.quick[start..start + span].fill(entry);
                start += span;
            }
        }
        self.quick[start..].fill(0);
        Ok(())
    }

    /// Each symbol with its code and the code's length.
    pub(super) fn codes(&self) -> impl Iterator<Item = (usize, u16, usize)> + '_ {
        (1..=15).flat_map(move |len| {
            let first = self.first_index[len];
            let symbols = &self.symbols[first..first + usize::from(self.counts[len])];
            (self.first_code[len]..)
                .zip(symbols)
                .map(move |(code, &symbol)| (symbol, code, len))
        })
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            symbols: Buffer::copied(&self.symbols, &self.symbols.allowance())?,
            first_code: self.first_code,
            first_index: self.first_index,
            counts: self.counts,
            quick: Buffer::copied(&self.quick, &self.quick.allowance())?,
            quick_has_wide_symbols: self.quick_has_wide_symbols,
        })
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.symbols.len()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// The quick-table entry (`symbol << 4 | length`) for a 15-bit peek, or 0.
    #[inline(always)]
    pub(super) fn quick_entry(&self, peek: u32) -> u32 {
        let index = (peek >> (15 - QUICK_BITS)) as usize;
        self.quick.get(index).copied().unwrap_or(0)
    }

    /// Decodes from the next 15 bits of input, most significant first (`peek`),
    /// without consuming them: the symbol and its code's length, or `None` if
    /// they start no code. Codes of up to 10 bits take one lookup. The caller
    /// consumes only the code's bits, and must check that they were real input
    /// rather than padding past its end.
    // Always inlined: with a second caller the compiler stops inlining this
    // inner loop into RAR5.
    #[inline(always)]
    pub(super) fn decode_peeked(&self, peek: u32) -> Option<(usize, usize)> {
        debug_assert!(!self.quick.is_empty());
        let entry = self.quick[(peek >> (15 - QUICK_BITS)) as usize];
        if entry != 0 {
            return Some(((entry >> 4) as usize, (entry & 15) as usize));
        }
        if self.quick_has_wide_symbols {
            return self.decode_scan(peek);
        }
        for len in QUICK_BITS + 1..=15 {
            let count = self.counts[len];
            if count != 0 {
                let offset = ((peek >> (15 - len)) as u16).wrapping_sub(self.first_code[len]);
                if offset < count {
                    return Some((
                        self.symbols[self.first_index[len] + usize::from(offset)],
                        len,
                    ));
                }
            }
        }
        None
    }

    // Rare wide sparse alphabets. Kept out of the always-inlined lookup path.
    #[inline(never)]
    fn decode_scan(&self, peek: u32) -> Option<(usize, usize)> {
        for len in 1..=15 {
            let count = self.counts[len];
            if count != 0 {
                let offset = ((peek >> (15 - len)) as u16).wrapping_sub(self.first_code[len]);
                if offset < count {
                    return Some((
                        self.symbols[self.first_index[len] + usize::from(offset)],
                        len,
                    ));
                }
            }
        }
        None
    }

    /// Apply the same empty, truncated and invalid-code rules to both readers.
    #[inline(always)]
    pub(super) fn decode_peeked_checked(
        &self,
        peek: u32,
        available: usize,
        empty: &'static str,
        invalid: &'static str,
    ) -> Result<(usize, usize)> {
        if self.is_empty() {
            return Err(Error::InvalidData(empty));
        }
        match self.decode_peeked(peek) {
            Some(decoded @ (_, len)) if len <= available => Ok(decoded),
            _ if available < 15 => Err(Error::NeedMoreInput),
            _ => Err(Error::InvalidData(invalid)),
        }
    }

    /// Bitwise decoder for small RAR 2.0 tables and an independent oracle
    /// for the lookup decoders in tests.
    pub(super) fn decode(
        &self,
        mut read_bit: impl FnMut() -> Result<u16>,
        empty: &'static str,
        invalid: &'static str,
    ) -> Result<usize> {
        if self.is_empty() {
            return Err(Error::InvalidData(empty));
        }
        let mut code = 0u16;
        for len in 1..=15 {
            code = (code << 1) | read_bit()?;
            let count = self.counts[len];
            if count != 0 {
                let offset = code.wrapping_sub(self.first_code[len]);
                if offset < count {
                    let index = self.first_index[len] + usize::from(offset);
                    return Ok(self.symbols[index]);
                }
            }
        }
        Err(Error::InvalidData(invalid))
    }
}

/// For a caller that writes every element, so nothing is cleared first.
fn resize_for_overwrite<T: Copy + Default>(buffer: &mut Buffer<T>, len: usize) -> Result<()> {
    if buffer.capacity() < len {
        *buffer = Buffer::filled(len, T::default(), &buffer.allowance())?;
    } else {
        buffer.resize(len, T::default())?;
    }
    Ok(())
}

pub(super) fn validate_counts(counts: &[u16; 16], oversubscribed: &'static str) -> Result<()> {
    let mut available = 1i32;
    for &count in counts.iter().skip(1) {
        available = (available << 1) - i32::from(count);
        if available < 0 {
            return Err(Error::InvalidData(oversubscribed));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts_of(lengths: &[u8]) -> [u16; 16] {
        let mut counts = [0; 16];
        for &length in lengths.iter().filter(|&&length| length != 0) {
            counts[usize::from(length)] += 1;
        }
        counts
    }

    #[test]
    fn a_table_assigned_new_lengths_matches_one_built_from_them() {
        let shapes: [&[u8]; 5] = [
            &[0, 0, 0],
            &[1, 1],
            &[3, 0, 1, 3, 2],
            &[2, 2, 2, 2, 0, 0, 0, 0],
            // Codes past the quick table's width leave its slots for them empty.
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 12],
        ];
        let allowance = Allowance::default();
        for before in shapes {
            for after in shapes {
                let mut table =
                    Huffman::from_counts_with_lookup(before, counts_of(before), &allowance)
                        .unwrap();
                table.assign_with_lookup(after, counts_of(after)).unwrap();
                let built =
                    Huffman::from_counts_with_lookup(after, counts_of(after), &allowance).unwrap();
                let case = format!("{before:?} then {after:?}");
                assert_eq!(&*table.symbols, &*built.symbols, "{case}");
                assert_eq!(table.first_code, built.first_code, "{case}");
                assert_eq!(table.first_index, built.first_index, "{case}");
                assert_eq!(table.counts, built.counts, "{case}");
                assert_eq!(&*table.quick, &*built.quick, "{case}");
                assert_eq!(table.quick_has_wide_symbols, built.quick_has_wide_symbols);
            }
        }
    }

    #[test]
    fn pinned_codes_keep_alphabet_indices_and_consume_only_their_bits() {
        let lengths = [3, 0, 1, 3, 2];
        let mut counts = [0; 16];
        counts[1] = 1;
        counts[2] = 1;
        counts[3] = 2;
        let table = Huffman::from_counts(&lengths, counts, &Allowance::default()).unwrap();
        assert_eq!(table.len(), 4);
        // Canonical order is (length, alphabet index): 2=0, 4=10,
        // 0=110, 3=111. Each input ends exactly at the selected code.
        for (symbol, bits) in [
            (2, vec![0]),
            (4, vec![1, 0]),
            (0, vec![1, 1, 0]),
            (3, vec![1, 1, 1]),
        ] {
            let mut input = bits.into_iter();
            assert_eq!(
                table.decode(
                    || input.next().ok_or(Error::NeedMoreInput),
                    "empty",
                    "invalid"
                ),
                Ok(symbol)
            );
            assert_eq!(input.next(), None);
        }
    }

    #[test]
    fn empty_invalid_truncated_and_cancelled_codes_keep_their_errors() {
        let table = Huffman::with_allowance(&Allowance::default());
        assert_eq!(
            table.decode(
                || panic!("empty table must not read input"),
                "empty",
                "invalid"
            ),
            Err(Error::InvalidData("empty"))
        );
        let mut counts = [0; 16];
        counts[2] = 1;
        validate_counts(&counts, "oversubscribed").unwrap();
        let table = Huffman::from_counts(&[2], counts, &Allowance::default()).unwrap();
        assert_eq!(
            table.decode(|| Ok(1), "empty", "invalid"),
            Err(Error::InvalidData("invalid"))
        );
        assert_eq!(
            table.decode(|| Err(Error::NeedMoreInput), "empty", "invalid"),
            Err(Error::NeedMoreInput)
        );
        assert_eq!(
            table.decode(|| Err(Error::Cancelled), "empty", "invalid"),
            Err(Error::Cancelled)
        );
    }

    #[test]
    fn table_and_checkpoint_allocations_are_admitted_and_released() {
        fn build_lookup(
            lengths: &[u8],
            counts: [u16; 16],
            allowance: &Allowance,
        ) -> Result<Huffman> {
            let mut table = Huffman::from_counts(lengths, counts, allowance)?;
            table.build_lookup()?;
            Ok(table)
        }
        let mut counts = [0; 16];
        counts[1] = 2;
        let allowance = Allowance::limited(64 * 1024);
        let table = build_lookup(&[1, 1], counts, &allowance).unwrap();
        let retained = allowance.used();
        // The symbols, and the 10-bit lookup table.
        let quick = (1 << QUICK_BITS) * std::mem::size_of::<u32>();
        assert_eq!(retained, (2 * std::mem::size_of::<usize>() + quick) as u64);
        let copy = table.try_clone().unwrap();
        assert_eq!(allowance.used(), retained * 2);
        drop(table);
        assert_eq!(copy.decode(|| Ok(1), "empty", "invalid"), Ok(1));
        assert_eq!(allowance.used(), retained);
        drop(copy);
        assert_eq!(allowance.used(), 0);
        let allowance = Allowance::limited(retained);
        let table = build_lookup(&[1, 1], counts, &allowance).unwrap();
        assert!(matches!(
            table.try_clone(),
            Err(Error::WorkspaceLimitExceeded(_))
        ));
        assert_eq!(allowance.used(), retained);
        drop(table);
        assert_eq!(allowance.used(), 0);
        assert!(matches!(
            build_lookup(&[1, 1], counts, &Allowance::limited(0)),
            Err(Error::WorkspaceLimitExceeded(_))
        ));
    }

    #[test]
    fn sparse_alphabet_keeps_the_full_symbol_index() {
        let mut lengths = vec![0; 65_538];
        lengths[65_537] = 1;
        let mut counts = [0; 16];
        counts[1] = 1;
        let table = Huffman::from_counts(&lengths, counts, &Allowance::default()).unwrap();
        assert_eq!(table.decode(|| Ok(0), "empty", "invalid"), Ok(65_537));
    }
}

#[cfg(test)]
mod lookup_tests;
