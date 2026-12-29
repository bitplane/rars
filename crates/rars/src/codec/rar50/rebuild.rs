//! Makes a decoded block's packed bytes again from its output, which holds its literals. The
//! tables and every other symbol are recorded as the bits they were.
use super::super::bit_writer::{BitWriter, LiteralCodes};
use super::{
    length_from_slot_parts, length_slot_extra_bits, new_match, read_filter_record,
    read_table_lengths_with_allowance, Allowance, BitReader, Error, OwnedCompressedBlock,
    ReaderTables, Result,
};
use std::ops::Range;

const MALFORMED: Error = Error::InvalidData("RAR 5 block record is malformed");
const OTHER_OUTPUT: Error = Error::InvalidData("RAR 5 block record is of other output");

/// What [`rebuild_block`] needs besides the output to make a block again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    /// The block in the member's packed stream, its header included.
    pub packed: Range<u64>,
    /// What it decoded to, in the member's output.
    pub output: Range<u64>,
    /// The match length the blocks before it left to repeat.
    pub last_length: usize,
    // Its flags, payload length and the count of its symbols that are no literals, how many
    // literals come before each, then the bits of the tables, of those symbols and of the padding.
    pub bytes: Vec<u8>,
}

/// The packed bytes of the block `record` was made of. `output` starts where the block's does,
/// and `last_length` is what the block before left to repeat, then what this one does.
///
/// Other output gives an error or other bytes, so the caller has to know that it is the same.
pub fn rebuild_block(
    record: &[u8],
    algorithm_version: u8,
    last_length: &mut usize,
    output: &[u8],
) -> Result<Vec<u8>> {
    let mut rest = record;
    let (&flags, after) = rest.split_first().ok_or(MALFORMED)?;
    rest = after;
    let payload_len = take_number(&mut rest)?;
    let symbols = take_number(&mut rest)?;
    let size_len = size_len(flags);
    if payload_len == 0 || size_len > 3 || payload_len >> (8 * size_len) != 0 {
        return Err(MALFORMED);
    }
    let mut runs = rest;
    for _ in 0..symbols {
        take_number(&mut rest)?;
    }
    let sizes = &(payload_len as u32).to_le_bytes()[..size_len];
    let checksum = sizes.iter().fold(0x5a ^ flags, |sum, &byte| sum ^ byte);
    // Room for the word that literals are written by, too.
    let mut packed = Vec::with_capacity(2 + size_len + payload_len + 8);
    packed.extend_from_slice(&[flags, checksum]);
    packed.extend_from_slice(sizes);
    let header_bits = packed.len() * 8;
    let end = header_bits + payload_bits(flags, payload_len);
    let mut writer = BitWriter::new(packed);

    let allowance = Allowance::default();
    let (lengths, table_bits) =
        read_table_lengths_with_allowance(rest, algorithm_version, &allowance)?;
    let tables = ReaderTables::from_lengths(&lengths, &allowance)?;
    let codes = LiteralCodes::new(tables.main.state.codes());
    let put_literals = |writer: &mut BitWriter, literals: &[u8]| {
        let all_have_codes = writer.write_literals(&codes, literals);
        all_have_codes.then_some(()).ok_or(OTHER_OUTPUT)
    };
    copy_bits(&mut writer, BitReader::new(rest), table_bits)?;
    let mut bits = BitReader::at(rest, table_bits);
    let mut at = 0usize;
    for _ in 0..symbols {
        let run = take_number(&mut runs)?;
        let literals = at..at.checked_add(run).ok_or(MALFORMED)?;
        let literal = output.get(literals.clone()).ok_or(OTHER_OUTPUT)?;
        put_literals(&mut writer, literal)?;
        let symbol = bits;
        let length = match Symbol::read(&tables, &mut bits)? {
            Symbol::Literal => return Err(MALFORMED),
            Symbol::Filter => 0,
            Symbol::RepeatLast => *last_length,
            Symbol::Match(length) => {
                *last_length = length;
                length
            }
        };
        copy_bits(&mut writer, symbol, bits.position() - symbol.position())?;
        at = literals.end.checked_add(length).ok_or(MALFORMED)?;
    }
    while writer.bit_len() < end {
        // As many as there are left at least, by the longest code there can be.
        let count = ((end - writer.bit_len()) / 15).max(1);
        let literals = at..at + count;
        put_literals(&mut writer, output.get(literals).ok_or(OTHER_OUTPUT)?)?;
        at += count;
    }
    // The last symbol can run on into the padding.
    let over = writer.bit_len() - end;
    let padding = (header_bits + payload_len * 8 - end)
        .checked_sub(over)
        .ok_or(OTHER_OUTPUT)?;
    bits.read_bits(over as u8)?;
    copy_bits(&mut writer, bits, padding)?;
    Ok(writer.finish())
}

/// A symbol that is no literal: its first bit in the payload, and how many literals, or bytes of
/// output, came before it. The count may wrap.
struct Mark {
    bit: u32,
    before: u32,
}

/// The [`Mark`]s of the block being decoded.
#[derive(Default)]
pub(super) struct Marks {
    symbols: Vec<Mark>,
    tables_end: usize,
    start: usize,
    // The match length to repeat when the count is of output, matches among it.
    last_length: Option<usize>,
}

impl Marks {
    /// As [`begin_block`](Self::begin_block), counting bytes of output rather than literals.
    pub(super) fn begin_block_at(&mut self, tables_end: usize, start: usize, last_length: usize) {
        self.begin_block(tables_end, start);
        self.last_length = Some(last_length);
    }

    /// Starts a block whose symbols begin at bit `tables_end`, with the count at `start`.
    pub(super) fn begin_block(&mut self, tables_end: usize, start: usize) {
        self.symbols.clear();
        self.tables_end = tables_end;
        self.start = start;
    }

    /// Counts given from here on are `by` lower, wrapping, than they would have been.
    pub(super) fn lower_count(&mut self, by: usize) {
        self.start = self.start.wrapping_sub(by);
    }

    #[inline(always)]
    pub(super) fn push(&mut self, bit: usize, count: usize) {
        self.symbols.push(Mark {
            bit: bit as u32,
            before: count.wrapping_sub(self.start) as u32,
        });
    }

    /// The record of `block`, whose every symbol has been decoded, if it has tables of its own
    /// and saves half of it at least.
    pub(super) fn record(
        &self,
        block: &OwnedCompressedBlock,
        tables: &ReaderTables,
    ) -> Option<Vec<u8>> {
        let limit = block.payload.len() / 2;
        // A symbol takes a byte for its literals and most of one for itself, at the least.
        if !block.header.has_tables || self.symbols.len() > limit {
            return None;
        }
        let mut record = vec![block.header.flags];
        put_number(&mut record, block.payload.len());
        put_number(&mut record, self.symbols.len());
        let mut kept = BitWriter::default();
        let payload = &block.payload;
        copy_bits(&mut kept, BitReader::new(payload), self.tables_end).ok()?;
        let mut last_length = self.last_length;
        let mut after = 0u32;
        for mark in &self.symbols {
            put_number(&mut record, mark.before.wrapping_sub(after) as usize);
            after = mark.before;
            let symbol = BitReader::at(payload, mark.bit as usize);
            let mut bits = symbol;
            let read = Symbol::read(tables, &mut bits).ok()?;
            copy_bits(&mut kept, symbol, bits.position() - symbol.position()).ok()?;
            if let Some(last_length) = &mut last_length {
                if let Symbol::Match(length) = read {
                    *last_length = length;
                }
                if matches!(read, Symbol::Match(_) | Symbol::RepeatLast) {
                    after = after.wrapping_add(*last_length as u32);
                }
            }
            if record.len() + kept.byte_len() > limit {
                return None;
            }
        }
        let end = block.header.payload_bits;
        copy_bits(
            &mut kept,
            BitReader::at(payload, end),
            payload.len() * 8 - end,
        )
        .ok()?;
        record.extend_from_slice(&kept.finish());
        (record.len() <= limit).then_some(record)
    }
}

/// What the decoder says of the blocks it has yet to record.
#[derive(Debug, Default)]
pub(super) struct Recording {
    // Where each block's output starts and the match length left to it.
    starts: Vec<(usize, usize)>,
    // The filters accepted that reach past the blocks recorded.
    filters: Vec<Range<usize>>,
}

impl Recording {
    pub(super) fn begin_block(&mut self, written: usize, last_length: usize) {
        self.starts.push((written, last_length));
    }

    pub(super) fn filter(&mut self, start: usize, length: usize) {
        self.filters.push(start..start + length);
    }
}

/// Gives the records of a member's blocks to its sink, in order.
pub(super) struct Recorder {
    sink: Box<dyn FnMut(BlockRecord) + Send>,
    packed: u64,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").finish_non_exhaustive()
    }
}

impl Recorder {
    pub(super) fn new(sink: impl FnMut(BlockRecord) + Send + 'static) -> Self {
        Self {
            sink: Box::new(sink),
            packed: 0,
        }
    }

    pub(super) fn begin_member(&mut self) {
        self.packed = 0;
    }

    /// Takes the blocks decoded since the last call, whose output ends at `written`, giving on
    /// the records of those whose literals no filter changed.
    pub(super) fn add<'a>(
        &mut self,
        blocks: impl Iterator<Item = (&'a OwnedCompressedBlock, Option<Vec<u8>>)>,
        recording: &mut Recording,
        written: usize,
    ) {
        let ends = recording.starts.iter().skip(1).map(|&(start, _)| start);
        let ends = ends.chain([written]);
        for ((&(start, last_length), end), (block, record)) in
            recording.starts.iter().zip(ends).zip(blocks)
        {
            let from = self.packed;
            self.packed += (2 + size_len(block.header.flags) + block.payload.len()) as u64;
            let filtered = |filter: &Range<usize>| filter.start < end && start < filter.end;
            if recording.filters.iter().any(filtered) {
                continue;
            }
            if let Some(bytes) = record {
                (self.sink)(BlockRecord {
                    packed: from..self.packed,
                    output: start as u64..end as u64,
                    last_length,
                    bytes,
                });
            }
        }
        recording.starts.clear();
        recording.filters.retain(|filter| filter.end > written);
    }
}

/// A main symbol and what goes with it, as far as making the block again needs.
enum Symbol {
    Literal,
    Filter,
    RepeatLast,
    Match(usize),
}

impl Symbol {
    #[inline(always)]
    fn read(tables: &ReaderTables, bits: &mut BitReader<'_>) -> Result<Self> {
        Ok(match tables.main.decode(bits)? {
            0..=255 => Self::Literal,
            256 => {
                read_filter_record(bits)?;
                Self::Filter
            }
            257 => Self::RepeatLast,
            258..=261 => {
                let slot = tables.length.decode(bits)?;
                let extra = bits.read_bits(length_slot_extra_bits(slot))?;
                Self::Match(length_from_slot_parts(slot, extra))
            }
            symbol => Self::Match(new_match(tables, bits, symbol)?.0),
        })
    }
}

fn size_len(flags: u8) -> usize {
    usize::from((flags >> 3) & 3) + 1
}

fn payload_bits(flags: u8, payload_len: usize) -> usize {
    (payload_len - 1) * 8 + usize::from(flags & 7) + 1
}

fn copy_bits(writer: &mut BitWriter, mut from: BitReader<'_>, count: usize) -> Result<()> {
    let mut left = count;
    while left != 0 {
        let take = left.min(32);
        writer.write_bits(from.read_bits(take as u8)?, take);
        left -= take;
    }
    Ok(())
}

fn put_number(out: &mut Vec<u8>, mut number: usize) {
    while number >= 0x80 {
        out.push(number as u8 | 0x80);
        number >>= 7;
    }
    out.push(number as u8);
}

/// Up to 28 bits, which no length in a block passes.
fn take_number(from: &mut &[u8]) -> Result<usize> {
    let mut number = 0;
    for shift in (0..28).step_by(7) {
        let (&byte, rest) = from.split_first().ok_or(MALFORMED)?;
        *from = rest;
        number |= usize::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(number);
        }
    }
    Err(MALFORMED)
}
