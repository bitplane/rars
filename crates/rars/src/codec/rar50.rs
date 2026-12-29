#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
mod block_ops;
#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
mod blocks_ahead;
#[cfg(feature = "write")]
mod encoder;
#[cfg(feature = "write")]
mod lanes;
#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
mod members_ahead;
#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
pub(crate) use members_ahead::{Claimed, MembersAhead, Offered};
mod filter_thread;
mod one_pass;
pub mod rebuild;
#[cfg(all(test, feature = "write", feature = "parallel"))]
pub(crate) use encoder::adopted_trees;
#[cfg(feature = "write")]
pub(crate) use encoder::{
    ample_shared_matches, code_runs_on_shared_tree, encode_filtered_run, encode_owned_member,
    filter_run_in_place, filter_streaming_blocks_in_place, filtered_run_bytes, hand_on_workspace,
    lazy_parse_workspace, least_shared_matches, packed_index_fits, packed_most, searches_tree,
    shared_lazy_workspace, shared_tree_bytes, single_pass_tree_workspace,
    streaming_blocks_handing_on, streaming_blocks_with_finder, tree_link_bytes, BlockCoding,
    BlockSplitter, EncodeFilter, FilteredRunBlocks, HandedTree, RunFinder, TreeRun, LZ_BLOCK_SIZE,
    MAX_DELTA_CHANNELS, MAX_LZ_BLOCK_SIZE, PACKED_WINDOW_LIMIT, TREE_HISTORY_RATIO,
};
#[cfg(feature = "write")]
pub use encoder::{
    encode_compressed_block, encode_literal_only, encode_lz_member, encode_lz_member_with_history,
    encode_lz_member_with_history_and_options, encode_lz_member_with_options, encode_table_lengths,
    encode_table_lengths_with_bit_count, EncodeOptions, Unpack50Encoder,
};
#[cfg(all(test, feature = "write"))]
pub(crate) use encoder::{
    encode_lz_member_with_options_and_progress, encode_lz_reader_to, filtered_lz_member,
};
pub(crate) use filter_thread::FILTER_THREAD_BYTES;

use super::cached_bits::CachedBits as BitReader;
use super::filters::{self, DeltaErrorMessages, X86Offsets};
use super::workspace::{Allowance, Buffer};
use super::{Error, Result};
use std::io::Read;
use std::ops::Range;
use std::sync::Arc;

pub const LEVEL_TABLE_SIZE: usize = 20;
pub const MAIN_TABLE_SIZE: usize = 306;
pub const DISTANCE_TABLE_SIZE_50: usize = 64;
pub const DISTANCE_TABLE_SIZE_70: usize = 80;
pub const ALIGN_TABLE_SIZE: usize = 16;
pub const LENGTH_TABLE_SIZE: usize = 44;
const DEFAULT_DICTIONARY_SIZE: usize = 4 * 1024 * 1024;
const MAX_INITIAL_OUTPUT_CAPACITY: usize = 1024 * 1024;
const STREAM_FLUSH_THRESHOLD: usize = 64 * 1024;
// Output a buffered member's one-pass region zeroes and fills at a time.
const ONE_PASS_FLAT_BYTES: usize = 16 * 1024;
// Literals decoded per burst before the loop polls again.
const LITERAL_BURST: usize = 256;
/// The longest filter the streaming decoder holds back to apply in place:
/// unrar's `MAX_FILTER_BLOCK_SIZE`. A longer one ends streaming with
/// `StreamDecodeError::FilteredMember`, leaving the member to a caller that
/// can buffer it or decode it through scratch.
const MAX_STREAMED_FILTER_LENGTH: usize = 0x40_0000;
/// The most filters the streaming decoder holds at once: unrar's
/// `MAX_UNPACK_FILTERS`. More also end streaming with `FilteredMember`.
const MAX_STREAMED_FILTERS: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedBlock {
    pub header: CompressedBlockHeader,
    pub header_len: usize,
    pub payload: Range<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressedBlockHeader {
    pub flags: u8,
    pub is_last: bool,
    pub has_tables: bool,
    pub final_byte_bits: u8,
    pub payload_size: usize,
    pub payload_bits: usize,
}

struct OwnedCompressedBlock {
    header: CompressedBlockHeader,
    payload: Buffer<u8>,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum StreamDecodeError<E> {
    Decode(Error),
    FilteredMember,
    Sink(E),
}

impl<E> From<Error> for StreamDecodeError<E> {
    fn from(error: Error) -> Self {
        Self::Decode(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum DecodedChunk<'a> {
    Bytes(&'a [u8]),
    Repeated { byte: u8, len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLengths {
    pub main: Vec<u8>,
    pub distance: Vec<u8>,
    pub align: Vec<u8>,
    pub length: Vec<u8>,
}

struct OwnedLengths {
    main: Buffer<u8>,
    distance: Buffer<u8>,
    align: Buffer<u8>,
    length: Buffer<u8>,
}

#[derive(Debug, Clone)]
pub struct DecodeTables {
    pub main: HuffmanTable,
    pub distance: HuffmanTable,
    pub align: HuffmanTable,
    pub length: HuffmanTable,
    pub align_mode: bool,
}

impl DecodeTables {
    pub fn from_lengths(lengths: &TableLengths) -> Result<Self> {
        let align_mode = lengths
            .align
            .iter()
            .any(|&length| length != 0 && length != 4);
        Ok(Self {
            main: HuffmanTable::from_lengths(&lengths.main)?,
            distance: HuffmanTable::from_lengths(&lengths.distance)?,
            align: HuffmanTable::from_lengths(&lengths.align)?,
            length: HuffmanTable::from_lengths(&lengths.length)?,
            align_mode,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeMode {
    LiteralOnly,
    Lz,
    LzNoFilters,
}

impl DecodeMode {
    fn uses_lz(self) -> bool {
        matches!(self, Self::Lz | Self::LzNoFilters)
    }

    fn applies_filters(self) -> bool {
        matches!(self, Self::Lz)
    }
}

pub fn parse_compressed_block(input: &[u8]) -> Result<CompressedBlock> {
    if input.len() < 3 {
        return Err(Error::NeedMoreInput);
    }

    let flags = input[0];
    let checksum = input[1];
    let size_bytes = match (flags >> 3) & 0x03 {
        0 => 1,
        1 => 2,
        2 => 3,
        _ => return Err(Error::InvalidData("RAR 5 block size length is invalid")),
    };
    let header_len = 2 + size_bytes;
    if input.len() < header_len {
        return Err(Error::NeedMoreInput);
    }

    let size_data = &input[2..header_len];
    let actual = size_data
        .iter()
        .fold(checksum ^ flags, |acc, &byte| acc ^ byte);
    if actual != 0x5a {
        return Err(Error::InvalidData("RAR 5 block header checksum mismatch"));
    }

    let payload_size = size_data
        .iter()
        .enumerate()
        .fold(0usize, |acc, (index, &byte)| {
            acc | (usize::from(byte) << (index * 8))
        });
    // The size field is at most three bytes and the header at most five, so
    // this sum fits even on a 32-bit target.
    let payload_end = header_len + payload_size;
    if input.len() < payload_end {
        return Err(Error::NeedMoreInput);
    }

    let final_byte_bits = ((flags & 0x07) + 1).min(8);
    let payload_bits = if payload_size == 0 {
        0
    } else {
        (payload_size - 1) * 8 + usize::from(final_byte_bits)
    };

    Ok(CompressedBlock {
        header: CompressedBlockHeader {
            flags,
            is_last: flags & 0x40 != 0,
            has_tables: flags & 0x80 != 0,
            final_byte_bits,
            payload_size,
            payload_bits,
        },
        header_len,
        payload: header_len..payload_end,
    })
}

pub fn read_level_lengths(input: &[u8]) -> Result<([u8; LEVEL_TABLE_SIZE], usize)> {
    let mut bits = BitReader::new(input);
    let mut lengths = [0; LEVEL_TABLE_SIZE];
    let mut pos = 0;
    while pos < LEVEL_TABLE_SIZE {
        let length = bits.read_bits(4)? as u8;
        if length == 15 {
            let zero_count = bits.read_bits(4)? as usize;
            if zero_count == 0 {
                lengths[pos] = 15;
                pos += 1;
            } else {
                let count = zero_count + 2;
                for _ in 0..count {
                    if pos >= LEVEL_TABLE_SIZE {
                        break;
                    }
                    lengths[pos] = 0;
                    pos += 1;
                }
            }
        } else {
            lengths[pos] = length;
            pos += 1;
        }
    }
    Ok((lengths, bits.position()))
}

#[derive(Debug)]
struct ReaderTables {
    main: HuffmanState,
    distance: HuffmanState,
    align: HuffmanState,
    length: HuffmanState,
    align_mode: bool,
}
impl ReaderTables {
    /// Lengths are checked for all four tables before any changes.
    fn assign(&mut self, lengths: &OwnedLengths) -> Result<()> {
        let main = huffman_counts(&lengths.main)?;
        let distance = huffman_counts(&lengths.distance)?;
        let align = huffman_counts(&lengths.align)?;
        let length = huffman_counts(&lengths.length)?;
        self.main.assign_counted(&lengths.main, main)?;
        self.distance.assign_counted(&lengths.distance, distance)?;
        self.align.assign_counted(&lengths.align, align)?;
        self.length.assign_counted(&lengths.length, length)?;
        self.align_mode = lengths
            .align
            .iter()
            .any(|&length| length != 0 && length != 4);
        Ok(())
    }

    fn from_lengths(lengths: &OwnedLengths, allowance: &Allowance) -> Result<Self> {
        let mut tables = Self {
            main: HuffmanState::with_allowance(allowance),
            distance: HuffmanState::with_allowance(allowance),
            align: HuffmanState::with_allowance(allowance),
            length: HuffmanState::with_allowance(allowance),
            align_mode: false,
        };
        tables.assign(lengths)?;
        Ok(tables)
    }

    /// In place when no one else holds them.
    fn assign_into(
        slot: &mut Option<Arc<Self>>,
        lengths: &OwnedLengths,
        allowance: &Allowance,
    ) -> Result<()> {
        if let Some(tables) = slot.as_mut().and_then(Arc::get_mut) {
            return tables.assign(lengths);
        }
        *slot = Some(Arc::new(Self::from_lengths(lengths, allowance)?));
        Ok(())
    }
}

fn distance_table_size(algorithm_version: u8) -> Result<usize> {
    match algorithm_version {
        0 => Ok(DISTANCE_TABLE_SIZE_50),
        1 => Ok(DISTANCE_TABLE_SIZE_70),
        _ => Err(Error::InvalidData(
            "RAR 5 unknown compression algorithm version",
        )),
    }
}

pub fn table_length_count(algorithm_version: u8) -> Result<usize> {
    let distance_size = distance_table_size(algorithm_version)?;
    Ok(MAIN_TABLE_SIZE + distance_size + ALIGN_TABLE_SIZE + LENGTH_TABLE_SIZE)
}

pub fn read_table_lengths(input: &[u8], algorithm_version: u8) -> Result<(TableLengths, usize)> {
    read_table_lengths_with_allowance(input, algorithm_version, &Allowance::default()).map(
        |(lengths, bits)| {
            (
                TableLengths {
                    main: lengths.main.into_vec(),
                    distance: lengths.distance.into_vec(),
                    align: lengths.align.into_vec(),
                    length: lengths.length.into_vec(),
                },
                bits,
            )
        },
    )
}

fn read_table_lengths_with_allowance(
    input: &[u8],
    algorithm_version: u8,
    allowance: &Allowance,
) -> Result<(OwnedLengths, usize)> {
    let table_size = table_length_count(algorithm_version)?;
    let (level_lengths, level_bits) = read_level_lengths(input)?;
    let level_decoder = HuffmanState::from_lengths(&level_lengths, allowance)?;
    let mut bits = BitReader::at(input, level_bits);

    let mut lengths = Buffer::with_capacity(table_size, allowance)?;
    while lengths.len() < table_size {
        let number = level_decoder.decode(&mut bits)?;
        match number {
            0..=15 => lengths.push_admitted(number as u8),
            16 | 17 => {
                if lengths.is_empty() {
                    return Err(Error::InvalidData(
                        "RAR 5 table repeats missing previous length",
                    ));
                }
                let count = if number == 16 {
                    3 + bits.read_bits(3)? as usize
                } else {
                    11 + bits.read_bits(7)? as usize
                };
                let previous = *lengths.last().unwrap();
                for _ in 0..count {
                    if lengths.len() >= table_size {
                        break;
                    }
                    lengths.push_admitted(previous);
                }
            }
            _ => {
                // The level table has exactly 20 symbols, so these are 18/19.
                let count = if number == 18 {
                    3 + bits.read_bits(3)? as usize
                } else {
                    11 + bits.read_bits(7)? as usize
                };
                for _ in 0..count {
                    if lengths.len() >= table_size {
                        break;
                    }
                    lengths.push_admitted(0);
                }
            }
        }
    }

    let distance_start = MAIN_TABLE_SIZE;
    let align_start = distance_start + distance_table_size(algorithm_version)?;
    let length_start = align_start + ALIGN_TABLE_SIZE;

    Ok((
        OwnedLengths {
            main: Buffer::copied(&lengths[..distance_start], allowance)?,
            distance: Buffer::copied(&lengths[distance_start..align_start], allowance)?,
            align: Buffer::copied(&lengths[align_start..length_start], allowance)?,
            length: Buffer::copied(&lengths[length_start..], allowance)?,
        },
        bits.position(),
    ))
}

pub fn decode_literal_only(
    input: &[u8],
    algorithm_version: u8,
    output_size: usize,
) -> Result<Vec<u8>> {
    let mut decoder = Unpack50Decoder::new();
    decoder.decode_member(
        input,
        algorithm_version,
        output_size,
        false,
        DecodeMode::LiteralOnly,
    )
}

pub fn decode_lz(input: &[u8], algorithm_version: u8, output_size: usize) -> Result<Vec<u8>> {
    let mut decoder = Unpack50Decoder::new();
    decoder.decode_member(input, algorithm_version, output_size, false, DecodeMode::Lz)
}

/// The filters RAR 5 has a builtin type for.
///
/// Narrower than [`crate::FilterKind`], which names every filter any format
/// can apply. The conversion below is where a filter RAR 5 cannot encode is
/// turned away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rar50Filter {
    Delta { channels: usize },
    E8,
    E8E9,
    Arm,
}

impl TryFrom<crate::FilterKind> for Rar50Filter {
    type Error = crate::UnsupportedFilterKind;

    fn try_from(kind: crate::FilterKind) -> std::result::Result<Self, Self::Error> {
        use crate::FilterKind as Kind;
        match kind {
            Kind::Delta { channels } => Ok(Self::Delta { channels }),
            Kind::E8 => Ok(Self::E8),
            Kind::E8E9 => Ok(Self::E8E9),
            Kind::Arm => Ok(Self::Arm),
            // No wildcard arm: an eighth filter has to be decided about here.
            kind @ (Kind::Itanium | Kind::Rgb { .. } | Kind::Audio { .. }) => {
                Err(crate::UnsupportedFilterKind(kind))
            }
        }
    }
}

#[derive(Debug)]
pub struct Unpack50Decoder {
    pub(crate) read_control: crate::read_control::ReadControl,
    state: ReaderState,
}
impl Clone for Unpack50Decoder {
    fn clone(&self) -> Self {
        Self {
            read_control: self.read_control.clone(),
            state: self.state.try_clone().expect("unlimited decoder copy"),
        }
    }
}
impl Unpack50Decoder {
    pub fn new() -> Self {
        Self {
            read_control: crate::read_control::ReadControl::default(),
            state: ReaderState::new(&Allowance::default()),
        }
    }
    /// Lets streamed decodes use up to `workers` block decoders; 0 is serial, as by default.
    #[doc(hidden)]
    pub fn with_decode_workers(mut self, workers: usize) -> Self {
        self.read_control
            .set_decode_workers(crate::read_control::DecodeWorkers::AtMost(workers));
        self
    }
    /// Gives `sink` a record of each streamed block that can be made again from its output, which
    /// may be delivered later. What no record covers has to be kept as it is.
    #[doc(hidden)]
    pub fn with_block_records(
        mut self,
        sink: impl FnMut(rebuild::BlockRecord) + Send + 'static,
    ) -> Self {
        self.state.record_blocks(sink);
        self
    }
    #[cfg(all(test, feature = "write"))]
    fn copy_match(
        &self,
        output: &mut Vec<u8>,
        distance: usize,
        length: usize,
        output_limit: usize,
        dictionary_size: usize,
    ) -> Result<()> {
        let mut owned = Buffer::from_vec(std::mem::take(output));
        let result =
            self.state
                .copy_match(&mut owned, distance, length, output_limit, dictionary_size);
        *output = owned.into_vec();
        result.map(drop)
    }
    pub fn decode_member(
        &mut self,
        input: &[u8],
        algorithm_version: u8,
        output_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        let decoded = self
            .state
            .decode_member(input, algorithm_version, output_size, solid, mode);
        self.whole(decoded).map(Buffer::into_vec)
    }

    /// A stream that ends before `output_size` is truncated here; members
    /// weigh it against their checksum instead.
    fn whole<T>(&self, decoded: Result<T>) -> Result<T> {
        match decoded {
            Ok(_) if self.state.ended_early.is_some() => Err(Error::NeedMoreInput),
            decoded => decoded,
        }
    }
    pub fn decode_member_with_dictionary(
        &mut self,
        input: &[u8],
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        let decoded = self.state.decode_member_with_dictionary(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            mode,
        );
        self.whole(decoded).map(Buffer::into_vec)
    }
    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        let decoded = self.state.decode_member_from_reader(
            input,
            algorithm_version,
            output_size,
            solid,
            mode,
        );
        self.whole(decoded).map(Buffer::into_vec)
    }
    pub fn decode_member_from_reader_with_dictionary(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        let decoded = self.state.decode_member_from_reader_with_dictionary(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            mode,
        );
        self.whole(decoded).map(Buffer::into_vec)
    }
    pub fn decode_member_from_reader_with_dictionary_to_sink<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        sink: impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.state.read_control = self.read_control.clone();
        self.state
            .decode_member_from_reader_with_dictionary_to_sink(
                input,
                algorithm_version,
                output_size,
                dictionary_size,
                solid,
                sink,
            )?;
        match self.state.ended_early {
            Some(_) => Err(Error::NeedMoreInput.into()),
            None => Ok(()),
        }
    }
    #[cfg(all(test, feature = "write"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_to_sink_with_filters<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        sink: impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.state.read_control = self.read_control.clone();
        self.state.decode_to_sink_with_filters(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            sink,
            filters,
        )?;
        match self.state.ended_early {
            Some(_) => Err(Error::NeedMoreInput.into()),
            None => Ok(()),
        }
    }
}

/// Buffered workers may discard state they will never use. Public and stateful
/// decoding retains history; solid and limited decoding always overrides this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryRetention {
    Retain,
    DiscardIndependent,
}

#[derive(Debug)]
pub(crate) struct ReaderState {
    pub(crate) read_control: crate::read_control::ReadControl,
    tables: Option<Arc<ReaderTables>>,
    reps: [usize; 4],
    last_length: usize,
    history: Buffer<u8>,
    // A streamed member's history, kept as is so the next stream reuses it.
    streamed_history: Option<StreamedHistory>,
    // Only this tail is reachable. Older bytes may remain as physical slack.
    history_window: usize,
    // Set when the last member's final block ended before its declared size,
    // to the length it did produce. Its output and history are kept, and the
    // member's checksum decides whether it is whole.
    ended_early: Option<usize>,
    // Under salvage: set when the last member's stream went on past its
    // declared size, which was all it delivered.
    ran_past: bool,
    // Under salvage: what a buffered member that failed decoded before the
    // failure, up to the first filter it couldn't apply.
    salvaged: Option<Buffer<u8>>,
    // Takes what a streamed member's blocks can be made again from.
    recorder: Option<rebuild::Recorder>,
    // The next buffered member's blocks, decoded ahead on the pool.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    claimed: Option<Claimed>,
    // Whether the last claimed member replayed to its final block.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    replayed_whole: bool,
}

impl ReaderState {
    pub(crate) fn record_blocks(
        &mut self,
        sink: impl FnMut(rebuild::BlockRecord) + Send + 'static,
    ) {
        self.recorder = Some(rebuild::Recorder::new(sink));
    }
    pub(crate) fn allowance(&self) -> Allowance {
        self.history.allowance()
    }
    /// Whether this decoder's workspace has a ceiling.
    pub(crate) fn is_limited(&self) -> bool {
        self.history.is_limited()
    }
    pub(crate) fn new(allowance: &Allowance) -> Self {
        Self {
            read_control: crate::read_control::ReadControl::default(),
            tables: None,
            reps: [0; 4],
            last_length: 0,
            history: Buffer::new(allowance),
            streamed_history: None,
            history_window: 0,
            ended_early: None,
            ran_past: false,
            salvaged: None,
            recorder: None,
            #[cfg(all(
                feature = "parallel",
                not(all(target_arch = "wasm32", target_os = "unknown"))
            ))]
            claimed: None,
            #[cfg(all(
                feature = "parallel",
                not(all(target_arch = "wasm32", target_os = "unknown"))
            ))]
            replayed_whole: false,
        }
    }

    /// Whether the next buffered member's blocks were decoded ahead.
    pub(crate) fn has_claimed(&self) -> bool {
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        return self.claimed.is_some() && !self.is_limited();
        #[cfg(not(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        )))]
        false
    }

    /// The length the last member decoded to, if its stream ended before its
    /// declared size.
    pub(crate) fn ended_early(&self) -> Option<usize> {
        self.ended_early
    }

    /// Whether the last member's stream went on past its declared size,
    /// which salvage lets it stop at.
    pub(crate) fn ran_past(&self) -> bool {
        self.ran_past
    }

    /// What a buffered member that failed under salvage decoded first.
    pub(crate) fn take_salvaged(&mut self) -> Option<Buffer<u8>> {
        self.salvaged.take()
    }

    /// A stream that goes on past the declared size fails the member,
    /// unless salvaging, which stops there and remembers it.
    fn note_past_declared(&mut self, past: Result<()>) -> Result<()> {
        match past {
            Err(error) if error == PAST_DECLARED && self.read_control.salvage() => {
                self.ran_past = true;
                Ok(())
            }
            past => past,
        }
    }

    /// From `bit_pos` in `block`, where the declared size was reached: later blocks may set a solid successor's tables.
    fn read_blocks_past_declared(
        &mut self,
        mut block: OwnedCompressedBlock,
        mut bit_pos: usize,
        input: &mut impl Read,
        algorithm_version: u8,
        allowance: &Allowance,
    ) -> Result<Option<Resume>> {
        loop {
            if self.ran_past {
                return Ok(Some(Resume { block, bit_pos }));
            }
            if block.header.is_last {
                return Ok(None);
            }
            block = match read_compressed_block_salvaging(input, allowance, false) {
                Ok(block) => block,
                Err(error) => return end_past_declared(error).map(|()| None),
            };
            let tables;
            (tables, bit_pos) = enter(&block, algorithm_version, self.tables.as_ref())?;
            let bits = BitReader::at(&block.payload, bit_pos);
            let past = refuse_stream_past_declared(&tables, bits, block.header.payload_bits);
            self.tables = Some(tables);
            self.note_past_declared(past)?;
        }
    }

    fn flatten_streamed_history(&mut self, dictionary_size: usize) -> Result<()> {
        if let Some(history) = self.streamed_history.take() {
            self.history = history.into_buffer()?;
            // Bounded readers give back the ring's flush slack.
            let limited = self.is_limited();
            let limit = reader_history_limit(limited, dictionary_size).max(self.history.len());
            if limited && self.history.capacity() > limit {
                self.history.shrink_to(limit)?;
            }
        }
        Ok(())
    }

    fn reachable_history(&self) -> &[u8] {
        debug_assert!(self.streamed_history.is_none());
        debug_assert!(self.history_window <= self.history.len());
        &self.history[self.history.len() - self.history_window..]
    }

    #[cfg(test)]
    fn history_bytes(&self) -> Vec<u8> {
        match &self.streamed_history {
            Some(history) => [vec![0; history.zeros], history.to_vec()].concat(),
            None => self.reachable_history().to_vec(),
        }
    }

    #[cfg(all(test, feature = "write"))]
    fn history_capacity(&self) -> usize {
        self.streamed_history
            .as_ref()
            .map_or(self.history.capacity(), |history| history.allocated())
    }

    #[cfg(test)]
    fn with_history(history: Buffer<u8>) -> Self {
        let mut state = Self::new(&history.allowance());
        state.history_window = history.len();
        state.history = history;
        state
    }

    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            read_control: self.read_control.clone(),
            tables: self.tables.clone(),
            reps: self.reps,
            last_length: self.last_length,
            history_window: self.history_window,
            history: match &self.streamed_history {
                Some(streamed) => {
                    let (front, back) = streamed.as_slices();
                    let mut history =
                        Buffer::with_capacity(streamed.window(), &streamed.allowance())?;
                    history.resize(streamed.zeros, 0)?;
                    history.extend_from_slice(front)?;
                    history.extend_from_slice(back)?;
                    history
                }
                // Slack is not reachable history and need not be copied.
                None => Buffer::copied(self.reachable_history(), &self.history.allowance())?,
            },
            streamed_history: None,
            ended_early: self.ended_early,
            ran_past: self.ran_past,
            salvaged: None,
            recorder: None,
            #[cfg(all(
                feature = "parallel",
                not(all(target_arch = "wasm32", target_os = "unknown"))
            ))]
            claimed: None,
            #[cfg(all(
                feature = "parallel",
                not(all(target_arch = "wasm32", target_os = "unknown"))
            ))]
            replayed_whole: false,
        })
    }

    /// Solid state moves rather than copies, so a failed decode loses the chain.
    pub(crate) fn take_for_stream(&mut self, solid: bool) -> Self {
        let mut decoder = Self::new(&self.allowance());
        decoder.read_control = self.read_control.clone();
        if solid {
            return std::mem::replace(self, decoder);
        }
        // An independent member needs no old bytes. Reusing the allocation
        // keeps allocators from retaining a freed window per member. Under a
        // limit it would carry one member's charge into the next.
        if !self.is_limited() {
            decoder.history = self.take_allocation();
        }
        decoder
    }

    pub(crate) fn take_allocation(&mut self) -> Buffer<u8> {
        let empty = Buffer::new(&self.allowance());
        let mut history = match self.streamed_history.take() {
            Some(ring) => ring.bytes,
            None => std::mem::replace(&mut self.history, empty),
        };
        history.clear();
        self.history_window = 0;
        history
    }

    pub(crate) fn holds_no_allocation(&self) -> bool {
        self.history.capacity() == 0
            && self
                .streamed_history
                .as_ref()
                .is_none_or(|ring| ring.allocated() == 0)
    }

    pub(crate) fn reuse_allocation(&mut self, mut allocation: Buffer<u8>) {
        debug_assert!(self.history.is_empty() && self.streamed_history.is_none());
        allocation.clear();
        self.history = allocation;
    }

    pub fn decode_member(
        &mut self,
        input: &[u8],
        algorithm_version: u8,
        output_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Buffer<u8>> {
        self.read_control.check_codec()?;
        self.decode_member_with_dictionary(
            input,
            algorithm_version,
            output_size,
            DEFAULT_DICTIONARY_SIZE,
            solid,
            mode,
        )
    }

    pub fn decode_member_with_dictionary(
        &mut self,
        input: &[u8],
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Buffer<u8>> {
        self.decode_member_with_dictionary_and_history(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            mode,
            HistoryRetention::Retain,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_member_with_dictionary_and_history(
        &mut self,
        input: &[u8],
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
        history: HistoryRetention,
    ) -> Result<Buffer<u8>> {
        self.read_control.check_codec()?;
        let mut input = crate::rar50::packed_bytes(input);
        self.decode_member_from_reader_with_dictionary_and_history(
            &mut input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            mode,
            history,
        )
    }

    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Buffer<u8>> {
        self.read_control.check_codec()?;
        let control = self.read_control.clone();
        let input = &mut control.reader(input);
        self.decode_member_from_reader_with_dictionary(
            input,
            algorithm_version,
            output_size,
            DEFAULT_DICTIONARY_SIZE,
            solid,
            mode,
        )
    }

    pub fn decode_member_from_reader_with_dictionary(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
    ) -> Result<Buffer<u8>> {
        self.decode_member_from_reader_with_dictionary_and_history(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            mode,
            HistoryRetention::Retain,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_member_from_reader_with_dictionary_and_history(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mode: DecodeMode,
        history: HistoryRetention,
    ) -> Result<Buffer<u8>> {
        self.ended_early = None;
        self.ran_past = false;
        self.salvaged = None;
        self.read_control.check_codec()?;
        let control = self.read_control.clone();
        let input = &mut control.reader(input);
        if dictionary_size == 0 {
            return Err(Error::InvalidData("RAR 5 dictionary size is zero"));
        }
        if !solid {
            self.reset();
        }
        self.flatten_streamed_history(dictionary_size)?;

        let allowance = self.history.allowance();
        let retain_history = self.is_limited() || solid || history == HistoryRetention::Retain;
        // Nothing reads an independent member's history, so its allocation can hold the output.
        let mut output = if retain_history {
            Buffer::new(&allowance)
        } else {
            self.take_allocation()
        };
        if output.capacity() == 0 {
            output =
                Buffer::with_capacity(output_size.min(MAX_INITIAL_OUTPUT_CAPACITY), &allowance)?;
        }
        let mut filters = FlatFilters::new(output_size, mode.applies_filters(), &allowance);
        let mut literals = [0; LITERAL_BURST];
        let mut overrun = None;
        let mut resume = None;
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        let claimed = self.take_claimed(mode);

        let blocks = (|| -> Result<()> {
            #[cfg(all(
                feature = "parallel",
                not(all(target_arch = "wasm32", target_os = "unknown"))
            ))]
            if let Some(claimed) = claimed {
                let mut flat = block_ops::Flat {
                    output: &mut output,
                    filters: &mut filters,
                    output_size,
                    dictionary_size,
                    overrun: &mut overrun,
                };
                return self.replay_claimed(claimed, &mut flat);
            }
            loop {
                let block = read_compressed_block_salvaging(
                    input,
                    &self.history.allowance(),
                    self.read_control.salvage(),
                )?;
                let payload = &*block.payload;
                let mut payload_bit_pos = 0;
                if block.header.has_tables {
                    let (lengths, table_bits) = read_table_lengths_with_allowance(
                        payload,
                        algorithm_version,
                        &block.payload.allowance(),
                    )?;
                    ReaderTables::assign_into(
                        &mut self.tables,
                        &lengths,
                        &block.payload.allowance(),
                    )?;
                    payload_bit_pos = table_bits;
                }
                let tables = self
                    .tables
                    .clone()
                    .ok_or(Error::InvalidData("RAR 5 block reuses missing tables"))?;
                let mut bits = BitReader::at(payload, payload_bit_pos);
                let payload_bits = block.header.payload_bits;

                let mut poller = self.read_control.poller();
                let fast_end = if mode.uses_lz() {
                    one_pass::fast_end(&bits, payload_bits)
                } else {
                    0
                };
                while bits.position() < payload_bits && output.len() < output_size {
                    if bits.byte_pos() < fast_end {
                        self.one_pass(
                            &tables,
                            &mut bits,
                            fast_end,
                            payload_bits,
                            &mut output,
                            output_size,
                            dictionary_size,
                        );
                        if bits.position() >= payload_bits || output.len() >= output_size {
                            break;
                        }
                    }
                    poller.check_codec(output.len())?;
                    let symbol = tables.main.decode(&mut bits)?;
                    match symbol {
                        0..=255 => {
                            output.try_push(symbol as u8)?;
                            let room = (output_size - output.len()).min(LITERAL_BURST);
                            let count = bits.literal_burst(
                                &tables.main,
                                payload_bits,
                                &mut literals[..room],
                            );
                            if count != 0 {
                                output.extend_from_slice(&literals[..count])?;
                            }
                        }
                        256 if mode.uses_lz() => {
                            let record = read_filter_record(&mut bits)?;
                            filters.accept(&record, output.len())?;
                        }
                        257 if mode.uses_lz() => {
                            if self.last_length != 0 {
                                overrun = self.copy_match(
                                    &mut output,
                                    self.reps[0],
                                    self.last_length,
                                    output_size,
                                    dictionary_size,
                                )?;
                            }
                        }
                        258..=261 if mode.uses_lz() => {
                            let rep_index = symbol - 258;
                            let distance = self.reps[rep_index];
                            if distance == 0 {
                                filters.fail(UNSET_REPEAT, output.len());
                            }
                            let length_slot = tables.length.decode(&mut bits)?;
                            let length_extra =
                                bits.read_bits(length_slot_extra_bits(length_slot))?;
                            // The length table has 44 symbols and read_bits limits
                            // the extra value to this slot's declared width.
                            let length = length_from_slot_parts(length_slot, length_extra);
                            self.reps[..=rep_index].rotate_right(1);
                            self.reps[0] = distance;
                            self.last_length = length;
                            overrun = self.copy_match(
                                &mut output,
                                distance,
                                length,
                                output_size,
                                dictionary_size,
                            )?;
                        }
                        262.. if mode.uses_lz() => {
                            let (length, distance) = new_match(&tables, &mut bits, symbol)?;
                            self.reps.rotate_right(1);
                            self.reps[0] = distance;
                            self.last_length = length;
                            overrun = self.copy_match(
                                &mut output,
                                distance,
                                length,
                                output_size,
                                dictionary_size,
                            )?;
                        }
                        _ => {
                            return Err(Error::InvalidData(
                                "RAR 5 literal-only decoder encountered non-literal symbol",
                            ));
                        }
                    }
                }

                if output.len() >= output_size {
                    let bit_pos = bits.position();
                    let past = refuse_stream_past_declared(&tables, bits, payload_bits);
                    self.note_past_declared(past)?;
                    let ran_past = self.read_blocks_past_declared(
                        block,
                        bit_pos,
                        input,
                        algorithm_version,
                        &self.history.allowance(),
                    )?;
                    if mode == DecodeMode::Lz {
                        resume = ran_past;
                    }
                    break;
                }
                if block.header.is_last {
                    break;
                }
            }
            Ok(())
        })();
        let FlatFilters {
            accepted: filters,
            failed,
            ..
        } = filters;
        let in_step = blocks.is_ok() && output.len() >= output_size;
        let failed = match (blocks, failed) {
            (Err(error), Some((first, at))) => Some((first_failure(first, error), at)),
            (Err(error), None) => Some((error, output.len())),
            (Ok(()), Some(failed)) => Some(failed),
            // The loop ends at the declared size or at the stream's last block.
            // A filter reaching past the stream's end leaves it truncated.
            (Ok(()), None)
                if output.len() < output_size
                    && filters
                        .iter()
                        .any(|filter| filter.check_within(output.len()).is_err()) =>
            {
                Some((Error::NeedMoreInput, output.len()))
            }
            (Ok(()), None) => None,
        };
        if let Some((error, at)) = failed {
            // The member's own failure is the one to report, not where the
            // rest of its stream ended.
            self.ran_past = false;
            // A window that doesn't fit the workspace limit leaves the
            // successor no history, and this member's own failure to report.
            if in_step
                && retain_history
                && self
                    .remember_member(&output, dictionary_size, overrun)
                    .is_ok()
            {
                if let Some(resume) = resume {
                    self.run_on_from_history(
                        input,
                        algorithm_version,
                        output_size,
                        dictionary_size,
                        resume,
                    );
                }
            }
            if self.read_control.salvage() {
                output.truncate(at);
                self.salvaged = Some(salvaged_prefix(
                    output,
                    &filters,
                    &self.read_control,
                    &allowance,
                ));
            }
            return Err(error);
        }

        if output.len() < output_size {
            self.ended_early = Some(output.len());
        }
        let history_output = if retain_history && mode.applies_filters() && !filters.is_empty() {
            Some(Buffer::copied(
                &output[output.len().saturating_sub(dictionary_size)..],
                &allowance,
            )?)
        } else {
            None
        };
        if mode.applies_filters() {
            self.read_control.check_codec()?;
            apply_filters_with_allowance(&mut output, &filters, &self.read_control, &allowance)?;
        }
        if retain_history {
            self.remember_member(
                history_output.as_deref().unwrap_or(&output),
                dictionary_size,
                overrun,
            )?;
            if let Some(resume) = resume {
                self.run_on_from_history(
                    input,
                    algorithm_version,
                    output_size,
                    dictionary_size,
                    resume,
                );
            }
        }
        Ok(output)
    }

    /// [`Self::run_on`] for a buffered member, whose history is flat: it runs
    /// on in a streaming window, which the next member takes over.
    /// A window that can't be set up leaves the successor no history.
    fn run_on_from_history(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        declared: usize,
        dictionary_size: usize,
        resume: Resume,
    ) {
        let retained = self.history_window.min(dictionary_size);
        self.history.discard_prefix(self.history.len() - retained);
        let allowance = self.history.allowance();
        let history = StreamedHistory::from(std::mem::replace(
            &mut self.history,
            Buffer::new(&allowance),
        ));
        self.history_window = 0;
        let Ok(mut output) = StreamingOutput::new(history, declared, dictionary_size) else {
            return;
        };
        output.stage.control = self.read_control.clone();
        // As if the declared bytes had just been decoded here.
        output.written = declared;
        self.run_on(input, algorithm_version, &mut output, resume);
        self.keep_stream(output.into_history());
    }

    pub fn decode_member_from_reader_with_dictionary_to_sink<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        sink: impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.decode_to_sink_with_filters(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            sink,
            None,
        )
    }

    // Mirrors the public streaming entry point, adding a filter-record destination.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_to_sink_with_filters<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        sink: impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.decode_to_sink_handing_filters(
            input,
            algorithm_version,
            output_size,
            dictionary_size,
            solid,
            sink,
            filters,
            false,
        )
    }

    /// With `checked`, the filters handed on are first refused, and the
    /// member's end judged, exactly where the decoder's own stage would.
    #[allow(clippy::too_many_arguments)]
    fn decode_to_sink_handing_filters<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output_size: usize,
        dictionary_size: usize,
        solid: bool,
        mut sink: impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        mut filters: Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
        checked: bool,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.ended_early = None;
        self.ran_past = false;
        self.read_control.check_codec()?;
        let control = self.read_control.clone();
        let input = &mut control.reader(input);
        if dictionary_size == 0 {
            return Err(Error::InvalidData("RAR 5 dictionary size is zero").into());
        }
        if !solid {
            self.reset();
        }

        if let Some(recorder) = &mut self.recorder {
            recorder.begin_member();
        }

        // The ring grows as decoded bytes arrive, so using the declared
        // dictionary here does not allocate a potentially huge RAR 7 window
        // up front. It does, however, retain every byte that a legal match may
        // reference.
        let retained = self.history_window.min(dictionary_size);
        let history = match self.streamed_history.take() {
            Some(mut history) => {
                history.keep_newest(retained);
                history
            }
            None => {
                self.history.discard_prefix(self.history.len() - retained);
                let allowance = self.history.allowance();
                StreamedHistory::from(std::mem::replace(
                    &mut self.history,
                    Buffer::new(&allowance),
                ))
            }
        };
        // The history is moved out. Keep the empty state consistent even
        // if streaming setup or decoding fails; callers checkpoint as needed.
        self.history_window = 0;
        let mut output = StreamingOutput::new(history, output_size, dictionary_size)?;
        output.stage.control = self.read_control.clone();
        output.stage.pass_through = checked && filters.is_some();
        // Under salvage a block can be cut short, and is then not what its flags say.
        output.recording = (self.recorder.is_some() && !control.salvage()).then(Default::default);
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        // A bounded reader's peak charge must not depend on thread timing.
        if !self.is_limited() && output_size != 0 {
            let workers = crate::parallel::block_decode_workers(self.read_control.decode_workers());
            if workers != 0 {
                return match self.decode_blocks_ahead(
                    workers,
                    input,
                    algorithm_version,
                    &mut output,
                    &mut sink,
                    &mut filters,
                ) {
                    Ok(()) => self.finish_stream(output, &mut sink),
                    Err(error) => Err(self.fail_stream(output, error)),
                };
            }
        }
        let decoded = self.decode_blocks(
            input,
            algorithm_version,
            &mut output,
            &mut sink,
            &mut filters,
            None,
        );
        match decoded {
            Err(error) => {
                if self.read_control.salvage() && matches!(error, StreamDecodeError::Decode(_)) {
                    // What decoded before the failure, short of a filter's
                    // block that never completed.
                    let _ = output.flush(&mut sink);
                }
                return Err(self.fail_stream(output, error));
            }
            Ok(Some(resume)) => {
                // The declared bytes go out first; the rest only feeds the window.
                output.flush(&mut sink)?;
                self.run_on(input, algorithm_version, &mut output, resume);
            }
            Ok(None) => {}
        }
        self.finish_stream(output, &mut sink)
    }

    /// Judges a member whose stream decoded to its end. One that failed but
    /// reached its declared size still leaves a solid successor its history.
    fn finish_stream<E>(
        &mut self,
        mut output: StreamingOutput,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        let finished = self.finish_output(&mut output, sink);
        let in_step = finished.is_ok() || output.written() >= output.output_limit;
        self.keep_stream(if in_step {
            output.into_history()
        } else {
            output.into_previous_history()
        });
        finished
    }

    /// Fails a member whose stream stopped decoding. The history before it is
    /// kept, as a buffered member that fails leaves it.
    fn fail_stream<E>(
        &mut self,
        mut output: StreamingOutput,
        error: StreamDecodeError<E>,
    ) -> StreamDecodeError<E> {
        let error = match (error, output.failed.take()) {
            (StreamDecodeError::Decode(error), Some(first)) => first_failure(first, error).into(),
            (error, _) => error,
        };
        self.keep_stream(output.into_previous_history());
        error
    }

    fn keep_stream(&mut self, history: StreamedHistory) {
        self.history_window = history.window();
        self.streamed_history = Some(history);
    }

    fn finish_output<E>(
        &mut self,
        output: &mut StreamingOutput,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if let Some(failed) = output.failed.take() {
            // The member's own failure is the one to report, not where the
            // rest of its stream ended.
            self.ran_past = false;
            output.flush(sink)?;
            return Err(failed.into());
        }
        // Decoding stops at the declared size or at the stream's last block.
        if output.written() < output.output_limit {
            // A filter reaching past the stream's end leaves it truncated.
            output.flush(sink)?;
            if !output.stage.is_complete() {
                return Err(Error::NeedMoreInput.into());
            }
            self.ended_early = Some(output.written());
        }
        output.finish(sink)
    }

    /// Decodes blocks until the output limit or the stream's last block,
    /// starting partway into a block with `resume`. Returns where a stream
    /// that goes on past the limit stopped, when salvage lets it.
    fn decode_blocks<E>(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output: &mut StreamingOutput,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: &mut Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
        mut resume: Option<Resume>,
    ) -> std::result::Result<Option<Resume>, StreamDecodeError<E>> {
        let output_size = output.output_limit;
        let mut literals = [0; LITERAL_BURST];
        let mut marks = output.recording.is_some().then(rebuild::Marks::default);

        loop {
            let (block, resumed_at) = match resume.take() {
                Some(resume) => (resume.block, Some(resume.bit_pos)),
                None => (
                    read_compressed_block_salvaging(
                        input,
                        &output.ring.allowance(),
                        self.read_control.salvage(),
                    )?,
                    None,
                ),
            };
            let payload = &*block.payload;
            let mut payload_bit_pos = resumed_at.unwrap_or(0);
            if block.header.has_tables && resumed_at.is_none() {
                let (lengths, table_bits) = read_table_lengths_with_allowance(
                    payload,
                    algorithm_version,
                    &block.payload.allowance(),
                )?;
                ReaderTables::assign_into(&mut self.tables, &lengths, &block.payload.allowance())?;
                payload_bit_pos = table_bits;
            }
            let tables = self
                .tables
                .clone()
                .ok_or(Error::InvalidData("RAR 5 block reuses missing tables"))?;
            let mut bits = BitReader::at(payload, payload_bit_pos);
            let payload_bits = block.header.payload_bits;
            if let (Some(marks), Some(recording)) = (&mut marks, &mut output.recording) {
                recording.begin_block(output.written, self.last_length);
                marks.begin_block_at(payload_bit_pos, output.written, self.last_length);
            }

            let mut poller = self.read_control.poller();
            let fast_end = one_pass::fast_end(&bits, payload_bits);
            while bits.position() < payload_bits && output.written() < output_size {
                if bits.byte_pos() < fast_end {
                    output.one_pass(
                        &tables,
                        &mut bits,
                        fast_end,
                        payload_bits,
                        &mut self.reps,
                        &mut self.last_length,
                        marks.as_mut(),
                    );
                    if bits.position() >= payload_bits || output.written() >= output_size {
                        break;
                    }
                }
                poller.check_codec(output.written())?;
                let at = bits.position();
                let symbol = tables.main.decode(&mut bits)?;
                if let Some(marks) = marks.as_mut().filter(|_| symbol > 255) {
                    marks.push(at, output.written);
                }
                match symbol {
                    0..=255 => {
                        output.push(symbol as u8, sink)?;
                        let room = output.literal_room();
                        let count =
                            bits.literal_burst(&tables.main, payload_bits, &mut literals[..room]);
                        if count != 0 {
                            output.push_literals(&literals[..count], sink)?;
                        }
                    }
                    256 => {
                        let record = read_filter_record(&mut bits)?;
                        output.accept_filter(&record, sink, filters)?;
                    }
                    257 => {
                        if self.last_length != 0 {
                            output.copy_match(self.reps[0], self.last_length, sink)?;
                        }
                    }
                    258..=261 => {
                        let rep_index = symbol - 258;
                        let distance = self.reps[rep_index];
                        if distance == 0 {
                            output.fail(UNSET_REPEAT, sink)?;
                        }
                        let length_slot = tables.length.decode(&mut bits)?;
                        let length_extra = bits.read_bits(length_slot_extra_bits(length_slot))?;
                        // The length table has 44 symbols and read_bits limits
                        // the extra value to this slot's declared width.
                        let length = length_from_slot_parts(length_slot, length_extra);
                        self.reps[..=rep_index].rotate_right(1);
                        self.reps[0] = distance;
                        self.last_length = length;
                        output.copy_match(distance, length, sink)?;
                    }
                    262.. => {
                        let (length, distance) = new_match(&tables, &mut bits, symbol)?;
                        self.reps.rotate_right(1);
                        self.reps[0] = distance;
                        self.last_length = length;
                        output.copy_match(distance, length, sink)?;
                    }
                }
            }

            if let (Some(recorder), Some(marks), Some(recording)) =
                (&mut self.recorder, &marks, &mut output.recording)
            {
                if output.failed.is_none() && bits.position() >= payload_bits {
                    let record = marks.record(&block, &tables);
                    recorder.add([(&block, record)].into_iter(), recording, output.written);
                }
            }
            if output.written() >= output_size {
                let bit_pos = bits.position();
                let past = refuse_stream_past_declared(&tables, bits, payload_bits);
                self.note_past_declared(past)?;
                return Ok(self.read_blocks_past_declared(
                    block,
                    bit_pos,
                    input,
                    algorithm_version,
                    &output.ring.allowance(),
                )?);
            }
            if block.header.is_last {
                return Ok(None);
            }
        }
    }

    /// Under salvage, decodes the rest of a stream that went on past its
    /// declared size into the window only, from `resume` to the stream's
    /// last block, so that a solid successor starts where the stream ends
    /// rather than at the declared size. The bytes go nowhere else, and
    /// filter records are read and dropped: the window holds unfiltered
    /// bytes. It stops at the member output ceiling, if there is one, and at
    /// the first error, keeping what decoded; the member has already failed.
    fn run_on(
        &mut self,
        input: &mut impl Read,
        algorithm_version: u8,
        output: &mut StreamingOutput,
        resume: Resume,
    ) {
        let declared = output.output_limit;
        debug_assert_eq!(output.written, declared);
        debug_assert_eq!(output.pending, 0);
        output.output_limit = self.read_control.run_on_limit().max(declared);
        output.recording = None;
        let discarding = std::mem::replace(&mut output.stage.discarding, true);
        let mut sink = |_: DecodedChunk<'_>| Ok::<(), std::convert::Infallible>(());
        let _ = self.decode_blocks(
            input,
            algorithm_version,
            output,
            &mut sink,
            &mut None,
            Some(resume),
        );
        let _ = output.flush(&mut sink);
        // The member is still its declared bytes, all of them delivered.
        output.output_limit = declared;
        output.written = declared;
        output.stage.discarding = discarding;
    }

    /// Keeps a member's unfiltered output, and what its last match wrote past
    /// the declared size, for a solid successor.
    fn remember_member(
        &mut self,
        output: &[u8],
        dictionary_size: usize,
        overrun: Option<Overrun>,
    ) -> Result<()> {
        self.remember_history(output, dictionary_size)?;
        match overrun {
            Some(overrun) => self.remember_overrun(overrun, dictionary_size),
            None => Ok(()),
        }
    }

    fn remember_history(&mut self, output: &[u8], dictionary_size: usize) -> Result<()> {
        self.flatten_streamed_history(dictionary_size)?;
        let incoming = &output[output.len().saturating_sub(dictionary_size)..];
        let keep = self.history_window.min(dictionary_size - incoming.len());
        let required = keep + incoming.len();
        let limited = self.is_limited();
        let limit = reader_history_limit(limited, dictionary_size);
        let capacity = self.history.capacity();

        // Unlimited readers amortize moves across small members. Bounded
        // readers retain the original exact-window growth and peak charge.
        if !limited
            && incoming.len() < dictionary_size
            && capacity <= limit
            && self.history.len() + incoming.len() <= capacity
        {
            self.history.extend_from_slice(incoming)?;
        } else if capacity <= limit
            && capacity >= required
            && (limited || capacity == limit || incoming.len() == dictionary_size)
        {
            // Compact a full slack buffer in place. A full incoming dictionary
            // replaces every old byte, including any discontinuous prefix.
            self.history.discard_prefix(self.history.len() - keep);
            self.history.extend_from_slice(incoming)?;
        } else if !limited
            && reader_history_capacity(limited, capacity, required, dictionary_size)
                >= (self.history.len() + incoming.len()).max(capacity + 1)
        {
            // Grown where it lies, so the allocator can remap rather than
            // hold the old window and its copy at once.
            let capacity = reader_history_capacity(limited, capacity, required, dictionary_size);
            self.history.grow_in_place(capacity)?;
            self.history.discard_prefix(self.history.len() - keep);
            self.history.extend_from_slice(incoming)?;
        } else {
            // Admit the replacement before touching the old window. Growing
            // toward the slack limit avoids moving a full dictionary per file.
            let capacity = reader_history_capacity(limited, capacity, required, dictionary_size);
            let mut history = Buffer::with_capacity(capacity, &self.history.allowance())?;
            history.extend_from_slice(&self.history[self.history.len() - keep..])?;
            history.extend_from_slice(incoming)?;
            self.history = history;
        }
        // Physical slack must never become reachable when a later member
        // declares a larger dictionary.
        self.history_window = required;
        Ok(())
    }

    fn remember_overrun(&mut self, overrun: Overrun, dictionary_size: usize) -> Result<()> {
        let mut bytes = Buffer::with_capacity(overrun.len, &self.history.allowance())?;
        match overrun.distance {
            None => bytes.resize(overrun.len, 0)?,
            Some(distance) => {
                // The window already holds `distance` bytes: copy_match checked.
                let history = self.reachable_history();
                for index in 0..overrun.len {
                    let byte = if index < distance {
                        history[history.len() - distance + index]
                    } else {
                        bytes[index - distance]
                    };
                    bytes.try_push(byte)?;
                }
            }
        }
        self.remember_history(&bytes, dictionary_size)
    }

    /// A few pages at a time, since the spare capacity is zeroed before the region fills it.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn one_pass(
        &mut self,
        tables: &ReaderTables,
        bits: &mut BitReader<'_>,
        fast_end: usize,
        payload_bits: usize,
        output: &mut Buffer<u8>,
        output_size: usize,
        dictionary_size: usize,
    ) {
        let at = output.len();
        let room = (output_size - at)
            .min(ONE_PASS_FLAT_BYTES)
            .min(output.capacity().saturating_sub(at + SHORT_MATCH));
        if room == 0 {
            return;
        }
        // Within the capacity, so nothing is charged and nothing can fail.
        if output.resize(at + room + SHORT_MATCH, 0).is_err() {
            return;
        }
        let mut lane = one_pass::Lane {
            bytes: &mut output[..],
            before: &self.history[self.history.len() - self.history_window..],
            at,
            stop: at + room,
            window: self.history_window + at,
            dictionary: dictionary_size,
        };
        one_pass::decode(
            tables,
            bits,
            fast_end,
            payload_bits,
            &mut self.reps,
            &mut self.last_length,
            &mut lane,
            None,
        );
        let end = lane.at;
        output.truncate(end);
    }

    fn reset(&mut self) {
        self.tables = None;
        self.reps = [0; 4];
        self.last_length = 0;
        self.history.clear();
        if let Some(history) = &mut self.streamed_history {
            history.keep_newest(0);
        }
        self.history_window = 0;
    }

    fn copy_match(
        &self,
        output: &mut Buffer<u8>,
        distance: usize,
        length: usize,
        output_limit: usize,
        dictionary_size: usize,
    ) -> Result<Option<Overrun>> {
        // A match reaching past the start of the window writes zeroes rather
        // than failing. WinRAR never clears its window and guards the copy
        // with a first-wrap flag instead, so those bytes read as zero there,
        // and an archive that leans on it stays readable here. Nothing is
        // swallowed: a stream that is damaged rather than merely odd still
        // fails its file hash.
        let zero_fill = distance == 0
            || distance > dictionary_size
            || distance > self.history_window + output.len();
        let visible = length.min(output_limit.saturating_sub(output.len()));
        let overrun = Overrun::of(distance, zero_fill, length - visible);
        self.copy_visible(output, distance, visible, zero_fill)?;
        Ok(overrun)
    }

    fn copy_visible(
        &self,
        output: &mut Buffer<u8>,
        distance: usize,
        length: usize,
        zero_fill: bool,
    ) -> Result<()> {
        if zero_fill {
            output.resize(output.len() + length, 0)?;
            return Ok(());
        }
        let mut remaining = length;
        while remaining > 0 {
            if distance <= output.len() {
                // The match lies entirely in already-decoded output: copy in
                // runs rather than one byte at a time.
                if distance == 1 {
                    // A one-byte repeat is a fill, not a copy.
                    let b = output[output.len() - 1];
                    output.resize(output.len() + remaining, b)?;
                    remaining = 0;
                } else {
                    let start = output.len() - distance;
                    let len = output.len();
                    if remaining <= SHORT_MATCH
                        && distance >= SHORT_MATCH
                        && output.capacity() - len >= SHORT_MATCH
                    {
                        // A fixed-width copy into spare capacity, cut back to
                        // the match: cheaper than a variable-length memcpy.
                        let bytes: [u8; SHORT_MATCH] = output[start..start + SHORT_MATCH]
                            .try_into()
                            .expect("fixed-width slice");
                        output.extend_from_slice(&bytes)?;
                        output.truncate(len + remaining);
                        return Ok(());
                    }
                    if remaining <= distance {
                        return output.extend_from_within(start..start + remaining);
                    }
                    // Newly appended bytes are initialized repetitions of
                    // the same period. Reuse that growing run so short
                    // overlapping matches take logarithmically many copies.
                    while remaining > 0 {
                        let take = remaining.min(output.len() - start);
                        output.extend_from_within(start..start + take)?;
                        remaining -= take;
                    }
                    return Ok(());
                }
            } else {
                let history_distance = distance - output.len();
                let index = self.history.len() - history_distance;
                let take = remaining.min(history_distance);
                output.extend_from_slice(&self.history[index..index + take])?;
                remaining -= take;
            }
        }
        Ok(())
    }
}

// Bounded readers keep the original allocation and refusal policy. Unlimited
// readers keep a quarter dictionary of spare storage across both decode paths.
fn reader_history_limit(limited: bool, dictionary_size: usize) -> usize {
    if limited {
        dictionary_size
    } else {
        dictionary_size.saturating_add(dictionary_size / 4)
    }
}

fn reader_history_capacity(
    limited: bool,
    current: usize,
    required: usize,
    dictionary_size: usize,
) -> usize {
    let limit = reader_history_limit(limited, dictionary_size);
    let capacity = if current > limit {
        if limited {
            required
        } else {
            // A reset can leave a large allocation with little live history.
            // Start small again instead of preallocating the new dictionary.
            required.max(8).min(limit)
        }
    } else {
        required.max(current.saturating_mul(2)).max(8).min(limit)
    };
    if !limited && capacity >= dictionary_size {
        limit
    } else {
        capacity
    }
}

/// A streamed member's window: the newest `len` bytes of a ring end before `end`,
/// after `zeros` older zero bytes that a run of zeros left out of the ring.
#[derive(Debug)]
pub(crate) struct StreamedHistory {
    bytes: Buffer<u8>,
    end: usize,
    len: usize,
    // Only an all-zero window gains these, so they all precede the stored bytes.
    zeros: usize,
}

impl StreamedHistory {
    // Initialized ring space; fixed-width copies may land anywhere in it.
    fn capacity(&self) -> usize {
        self.bytes.len()
    }

    fn allocated(&self) -> usize {
        self.bytes.capacity()
    }

    /// Ring index of the byte `distance` back from the newest.
    fn back(&self, distance: usize) -> usize {
        debug_assert!(distance <= self.capacity());
        if distance <= self.end {
            self.end - distance
        } else {
            self.end + self.capacity() - distance
        }
    }

    fn advance(&mut self, count: usize) {
        self.end += count;
        self.len += count;
    }

    /// Bytes a match can reach: the stored ones and the zeros before them.
    fn window(&self) -> usize {
        self.len + self.zeros
    }

    fn allowance(&self) -> Allowance {
        self.bytes.allowance()
    }

    /// Oldest bytes first.
    fn as_slices(&self) -> (&[u8], &[u8]) {
        if self.len <= self.end {
            (&self.bytes[self.end - self.len..self.end], &[])
        } else {
            let start = self.capacity() - (self.len - self.end);
            (&self.bytes[start..], &self.bytes[..self.end])
        }
    }

    #[cfg(test)]
    fn to_vec(&self) -> Vec<u8> {
        let (older, newer) = self.as_slices();
        [older, newer].concat()
    }

    fn keep_newest(&mut self, count: usize) {
        self.len = self.len.min(count);
        self.zeros = self.zeros.min(count - self.len);
    }

    fn forget_newest(&mut self, count: usize) {
        let stored = count.min(self.len);
        self.end = self.back(stored);
        self.len -= stored;
        self.zeros -= self.zeros.min(count - stored);
    }

    /// Flattens in place, oldest byte first. Only unstored zeros allocate.
    fn into_buffer(mut self) -> Result<Buffer<u8>> {
        let start = self.back(self.len);
        self.bytes.rotate_left(start);
        self.bytes.truncate(self.len);
        if self.zeros != 0 {
            self.bytes.resize(self.window(), 0)?;
            self.bytes.rotate_right(self.zeros);
        }
        Ok(self.bytes)
    }

    /// Grows the ring in place to exactly `capacity` bytes; true if its bytes
    /// moved. Unwrapping it first means the allocator can extend it, rather
    /// than a fresh ring holding a copy of the old one while it is filled.
    /// Kept out of line so the hot path that checks for room stays small
    /// enough to inline.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, capacity: usize) -> Result<bool> {
        let moved = self.len > self.end;
        if moved {
            let start = self.back(self.len);
            self.bytes.rotate_left(start);
            self.end = self.len;
        }
        self.bytes.grow_exact(capacity)?;
        self.bytes.resize(capacity, 0)?;
        Ok(moved)
    }

    /// Moves the window into a fresh ring of `capacity` bytes, ending at `len`.
    fn relocate(&mut self, capacity: usize) -> Result<()> {
        debug_assert!(capacity > self.len);
        let mut bytes = Buffer::with_capacity(capacity, &self.allowance())?;
        let (older, newer) = self.as_slices();
        bytes.extend_from_slice(older)?;
        bytes.extend_from_slice(newer)?;
        bytes.resize(capacity, 0)?;
        self.bytes = bytes;
        self.end = self.len;
        Ok(())
    }
}

impl From<Buffer<u8>> for StreamedHistory {
    // Spare capacity becomes ring space only as the ring grows into it.
    fn from(history: Buffer<u8>) -> Self {
        Self {
            end: history.len(),
            len: history.len(),
            bytes: history,
            zeros: 0,
        }
    }
}

/// Where a stream that went on past its declared size stopped: in `block`,
/// `bit_pos` bits into its payload.
struct Resume {
    block: OwnedCompressedBlock,
    bit_pos: usize,
}

/// A final match's bytes past the declared size, kept for the next solid member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Overrun {
    // None when the match zero-fills.
    distance: Option<usize>,
    len: usize,
}

impl Overrun {
    fn of(distance: usize, zero_fill: bool, len: usize) -> Option<Self> {
        (len != 0).then_some(Self {
            distance: (!zero_fill).then_some(distance),
            len,
        })
    }
}

// Room past the newest byte for a fixed-width short match to over-copy into.
const SHORT_MATCH: usize = 32;
// Ring space beyond the reachable history: unflushed output plus over-copy.
const STREAM_SLACK: usize = STREAM_FLUSH_THRESHOLD + SHORT_MATCH;

struct StreamingOutput {
    // History, then the `pending` bytes not yet flushed, which never wrap.
    ring: StreamedHistory,
    pending: usize,
    max_capacity: usize,
    stage: FilterStage,
    written: usize,
    output_limit: usize,
    dictionary_size: usize,
    all_zero: bool,
    // The first failure the stream can still be decoded past. The member ends
    // there; the rest only feeds the window, for a solid successor.
    failed: Option<Error>,
    // What the last match wrote to the window past the declared size.
    overrun: usize,
    // Kept while the blocks are recorded.
    recording: Option<rebuild::Recording>,
}

impl StreamingOutput {
    fn new(
        history: impl Into<StreamedHistory>,
        output_limit: usize,
        dictionary_size: usize,
    ) -> Result<Self> {
        let mut ring = history.into();
        ring.keep_newest(dictionary_size);
        let max_capacity = dictionary_size.saturating_add(STREAM_SLACK);
        // A reset can leave a large ring under a smaller dictionary.
        if ring.allocated()
            > reader_history_limit(ring.bytes.is_limited(), dictionary_size)
                .saturating_add(STREAM_SLACK)
        {
            ring.relocate(ring.len + STREAM_SLACK)?;
        }
        let (older, newer) = ring.as_slices();
        let all_zero = older.iter().chain(newer).all(|&byte| byte == 0);
        let allowance = ring.allowance();
        Ok(Self {
            all_zero,
            ring,
            pending: 0,
            max_capacity,
            stage: FilterStage::new(&allowance),
            written: 0,
            output_limit,
            dictionary_size,
            failed: None,
            overrun: 0,
            recording: None,
        })
    }

    fn written(&self) -> usize {
        self.written
    }

    fn accept_filter<E>(
        &mut self,
        record: &FilterRecord,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: &mut Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.stage.discarding {
            return Ok(());
        }
        let filter = match record.filter_within(self.written, self.output_limit) {
            Ok(filter) => filter,
            Err(error) => return self.fail(error, sink),
        };
        if let Some(recording) = &mut self.recording {
            recording.filter(filter.start, filter.length);
        }
        match filters.as_mut() {
            Some(filters) => {
                if self.stage.pass_through {
                    self.stage.hold(filter)?;
                }
                filters(filter).map_err(StreamDecodeError::Sink)
            }
            None => self.stage.hold(filter),
        }
    }

    /// Ends the member here with `error`, unless it already failed.
    #[cold]
    fn fail<E>(
        &mut self,
        error: Error,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.stage.discarding {
            return Ok(());
        }
        if self.stage.control.salvage() {
            // What decoded before the failure, as for any other.
            let _ = self.flush(sink);
        }
        self.failed = Some(error);
        self.stage.discarding = true;
        self.flush(sink)
    }

    /// Grows the ring so `count` more bytes cannot overwrite history; true if it moved.
    fn make_room(&mut self, count: usize) -> Result<bool> {
        let capacity = self.ring.capacity();
        let required = self.ring.len + count + SHORT_MATCH;
        if required <= capacity || capacity >= self.max_capacity {
            return Ok(false);
        }
        debug_assert!(required <= self.max_capacity);
        // Room for a whole flush at once, so small dictionaries grow only once.
        let capacity = required
            .max(capacity.saturating_mul(2))
            .max(self.ring.len + STREAM_SLACK)
            .min(self.max_capacity);
        self.ring.grow(capacity)
    }

    /// Contiguous room at the end of the ring before the next flush.
    fn room(&self) -> usize {
        (STREAM_FLUSH_THRESHOLD - self.pending).min(self.ring.capacity() - self.ring.end)
    }

    fn advance<E>(
        &mut self,
        count: usize,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.ring.advance(count);
        self.pending += count;
        self.written += count;
        if self.pending == STREAM_FLUSH_THRESHOLD || self.ring.end == self.ring.capacity() {
            self.flush(sink)?;
        }
        Ok(())
    }

    fn check_limit(&self, count: usize) -> Result<()> {
        if self
            .written
            .checked_add(count)
            .is_none_or(|end| end > self.output_limit)
        {
            return Err(Error::InvalidData("RAR 5 match exceeds output limit"));
        }
        Ok(())
    }

    fn push<E>(
        &mut self,
        byte: u8,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.check_limit(1)?;
        if byte != 0 {
            self.all_zero = false;
        }
        self.make_room(1)?;
        self.ring.bytes[self.ring.end] = byte;
        self.advance(1, sink)
    }

    // None straight after a flush, so the decoder polls before more output.
    fn literal_room(&self) -> usize {
        if self.pending == 0 {
            return 0;
        }
        (STREAM_FLUSH_THRESHOLD - self.pending)
            .min(self.output_limit - self.written)
            .min(LITERAL_BURST)
    }

    fn push_literals<E>(
        &mut self,
        mut literals: &[u8],
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.check_limit(literals.len())?;
        if self.all_zero && literals.iter().any(|&byte| byte != 0) {
            self.all_zero = false;
        }
        while !literals.is_empty() {
            self.make_room(literals.len().min(STREAM_FLUSH_THRESHOLD - self.pending))?;
            let take = literals.len().min(self.room());
            let end = self.ring.end;
            self.ring.bytes[end..end + take].copy_from_slice(&literals[..take]);
            literals = &literals[take..];
            self.advance(take, sink)?;
        }
        Ok(())
    }

    fn push_repeated<E>(
        &mut self,
        byte: u8,
        mut count: usize,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.check_limit(count)?;
        if byte != 0 {
            self.all_zero = false;
        }
        while count > 0 {
            self.make_room(count.min(STREAM_FLUSH_THRESHOLD - self.pending))?;
            let take = count.min(self.room());
            let end = self.ring.end;
            self.ring.bytes[end..end + take].fill(byte);
            count -= take;
            self.advance(take, sink)?;
        }
        Ok(())
    }

    fn push_zeroes<E>(
        &mut self,
        count: usize,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.check_limit(count)?;
        self.flush(sink)?;
        self.stage.emit(
            DecodedChunk::Repeated {
                byte: 0,
                len: count,
            },
            sink,
        )?;
        self.written += count;
        self.imply_zeroes(count);
        Ok(())
    }

    /// Widens the window by zeros that are not stored. Every byte in it is
    /// zero, so they can sit before the stored ones.
    fn imply_zeroes(&mut self, count: usize) {
        debug_assert!(self.all_zero);
        let room = self.dictionary_size.saturating_sub(self.ring.window());
        self.ring.zeros += count.min(room);
    }

    /// Bounded so no symbol the region takes could flush, grow or wrap the ring, or pass the limit.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn one_pass(
        &mut self,
        tables: &ReaderTables,
        bits: &mut BitReader<'_>,
        fast_end: usize,
        payload_bits: usize,
        reps: &mut [usize; 4],
        last_length: &mut usize,
        mut marks: Option<&mut rebuild::Marks>,
    ) {
        // Zeroes are implied rather than stored while every byte is zero.
        if self.all_zero {
            return;
        }
        let end = self.ring.end;
        let capacity = self.ring.capacity();
        // The flush comes at the threshold, so a symbol must end short of it.
        let mut room = (STREAM_FLUSH_THRESHOLD - 1)
            .saturating_sub(self.pending)
            .min(self.output_limit - self.written)
            .min(capacity.saturating_sub(end + SHORT_MATCH));
        if capacity < self.max_capacity {
            room = room.min(capacity.saturating_sub(self.ring.len + SHORT_MATCH));
        }
        if room == 0 {
            return;
        }
        let mut lane = one_pass::Lane {
            bytes: &mut self.ring.bytes[..],
            before: &[],
            at: end,
            stop: end + room,
            window: self.ring.len,
            dictionary: self.dictionary_size,
        };
        let ahead = self.written.wrapping_sub(end);
        if let Some(marks) = &mut marks {
            marks.lower_count(ahead);
        }
        one_pass::decode(
            tables,
            bits,
            fast_end,
            payload_bits,
            reps,
            last_length,
            &mut lane,
            marks.as_deref_mut(),
        );
        if let Some(marks) = marks {
            marks.lower_count(ahead.wrapping_neg());
        }
        let count = lane.at - end;
        self.ring.advance(count);
        self.pending += count;
        self.written += count;
    }

    /// The usual match needs no flush, growth or sink call; false leaves it to the general copy.
    #[inline(always)]
    fn copy_short(&mut self, distance: usize, length: usize) -> bool {
        let end = self.ring.end;
        let capacity = self.ring.capacity();
        if self.all_zero
            || length > SHORT_MATCH
            || distance < length
            || distance > end
            || distance > self.ring.len
            || distance > self.dictionary_size
            || length > self.output_limit - self.written
            || self.pending + length >= STREAM_FLUSH_THRESHOLD
            || end + SHORT_MATCH >= capacity
            || (self.ring.len + length + SHORT_MATCH > capacity && capacity < self.max_capacity)
        {
            return false;
        }
        let source = end - distance;
        let bytes: [u8; SHORT_MATCH] = self.ring.bytes[source..source + SHORT_MATCH]
            .try_into()
            .expect("fixed-width slice");
        self.ring.bytes[end..end + SHORT_MATCH].copy_from_slice(&bytes);
        self.ring.advance(length);
        self.pending += length;
        self.written += length;
        true
    }

    #[inline]
    fn copy_match<E>(
        &mut self,
        distance: usize,
        length: usize,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.copy_short(distance, length) {
            return Ok(());
        }
        let visible = length.min(self.output_limit - self.written);
        if self.all_zero && distance <= self.written + self.ring.len - self.pending {
            // Zeroes that never reach the ring are implied by its zero fill.
            self.push_zeroes(visible, sink)?;
            // An overrun stays in the window for the next solid member.
            self.overrun = length - visible;
            self.imply_zeroes(length - visible);
            return Ok(());
        }
        // Zero-fill out-of-window matches, as the buffered decoder does.
        let zero_fill =
            distance == 0 || distance > self.dictionary_size || distance > self.ring.window();
        let overrun = Overrun::of(distance, zero_fill, length - visible);
        self.copy_visible(distance, visible, zero_fill, sink)?;
        if let Some(overrun) = overrun {
            self.retain_overrun(overrun, sink)?;
        }
        Ok(())
    }

    // Flushes first so the overrun is never part of a pending chunk.
    fn retain_overrun<E>(
        &mut self,
        overrun: Overrun,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.flush(sink)?;
        self.overrun = overrun.len;
        for _ in 0..overrun.len {
            self.make_room(1)?;
            // A source before the stored bytes is in the unstored zeros.
            let byte = overrun
                .distance
                .filter(|&distance| distance <= self.ring.len)
                .map_or(0, |distance| self.ring.bytes[self.ring.back(distance)]);
            if byte != 0 {
                self.all_zero = false;
            }
            let end = self.ring.end;
            self.ring.bytes[end] = byte;
            self.ring.advance(1);
            if self.ring.end == self.ring.capacity() {
                self.ring.end = 0;
            }
            self.ring.keep_newest(self.dictionary_size);
        }
        Ok(())
    }

    fn copy_visible<E>(
        &mut self,
        distance: usize,
        mut length: usize,
        zero_fill: bool,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if zero_fill {
            return self.push_repeated(0, length, sink);
        }
        self.check_limit(length)?;
        if distance > self.ring.len {
            // The match starts in the unstored zeros and may run on into the
            // stored bytes. Writing the zeros first brings its source to the
            // oldest stored byte, at the same distance.
            let zeros = (distance - self.ring.len).min(length);
            self.push_repeated(0, zeros, sink)?;
            length -= zeros;
            if length == 0 {
                return Ok(());
            }
            debug_assert!(distance <= self.ring.len);
        }
        if distance == 1 {
            let byte = self.ring.bytes[self.ring.back(1)];
            return self.push_repeated(byte, length, sink);
        }
        // Start of the run being repeated, while the ring has not wrapped or
        // moved under it. Each copy extends that run, so overlapping
        // short-distance matches double instead of copying one period at a time.
        let mut run = None;
        let mut remaining = length;
        while remaining != 0 {
            if self.make_room(remaining.min(STREAM_FLUSH_THRESHOLD - self.pending))? {
                run = None;
            }
            let capacity = self.ring.capacity();
            let end = self.ring.end;
            let room = self.room();
            if remaining <= SHORT_MATCH
                && distance >= remaining
                && distance <= end
                && remaining <= room
                && end + SHORT_MATCH <= capacity
            {
                // make_room keeps SHORT_MATCH unreachable bytes past the end.
                let source = end - distance;
                let bytes: [u8; SHORT_MATCH] = self.ring.bytes[source..source + SHORT_MATCH]
                    .try_into()
                    .expect("fixed-width slice");
                self.ring.bytes[end..end + SHORT_MATCH].copy_from_slice(&bytes);
                return self.advance(remaining, sink);
            }
            let source = match run {
                Some(start) if start < end => start,
                _ => self.ring.back(distance),
            };
            let available = if source < end {
                run = Some(source);
                end - source
            } else {
                run = None;
                capacity - source
            };
            let take = remaining.min(room).min(available);
            self.ring.bytes.copy_within(source..source + take, end);
            if take != available {
                // The run stays a whole number of periods only if copied whole.
                run = None;
            }
            remaining -= take;
            self.advance(take, sink)?;
        }
        Ok(())
    }

    fn flush<E>(
        &mut self,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.pending != 0 {
            let end = self.ring.end;
            self.stage.emit(
                DecodedChunk::Bytes(&self.ring.bytes[end - self.pending..end]),
                sink,
            )?;
            self.pending = 0;
            self.ring.keep_newest(self.dictionary_size);
        }
        if self.ring.end == self.ring.capacity() {
            self.ring.end = 0;
        }
        Ok(())
    }

    fn finish<E>(
        &mut self,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        self.flush(sink)?;
        self.stage.finish()
    }

    fn into_history(self) -> StreamedHistory {
        self.ring
    }

    /// The window without this member's bytes, less any they pushed out.
    fn into_previous_history(mut self) -> StreamedHistory {
        self.ring.forget_newest(self.written + self.overrun);
        self.ring
    }
}

/// Decoded bytes on their way to the sink, with the member's filters applied
/// in place. A filter is declared before the bytes it covers, so bytes before
/// the next filter pass straight through, and a filter's range is held until
/// it is complete, transformed, and released. History keeps the unfiltered
/// bytes, which later matches copy from.
///
/// Filters must arrive in order and not overlap, each at most
/// `MAX_STREAMED_FILTER_LENGTH` long, at most `MAX_STREAMED_FILTERS` held at
/// once; anything else ends streaming with `StreamDecodeError::FilteredMember`.
struct FilterStage {
    /// Accepted filters in output order; those from `applied` on are pending.
    filters: Buffer<PendingFilter>,
    /// How many filters at the front of `filters` have been applied.
    applied: usize,
    /// Bytes from the next filter's start up to `position`, never past its end.
    held: Buffer<u8>,
    /// Output position of the next byte to arrive.
    position: usize,
    /// End of the last filter accepted.
    filtered_to: usize,
    control: crate::read_control::ReadControl,
    /// Only keeps the books: bytes pass through as they arrive, and filters
    /// are refused and counted complete as they would be, for a caller that
    /// applies them elsewhere.
    pass_through: bool,
    /// Drops the bytes and filters that arrive: they only feed the window.
    discarding: bool,
}

impl FilterStage {
    fn new(allowance: &Allowance) -> Self {
        Self {
            filters: Buffer::new(allowance),
            applied: 0,
            held: Buffer::new(allowance),
            position: 0,
            filtered_to: 0,
            control: crate::read_control::ReadControl::default(),
            pass_through: false,
            discarding: false,
        }
    }

    /// Accepts a filter whose bytes have not arrived yet.
    fn hold<E>(&mut self, filter: PendingFilter) -> std::result::Result<(), StreamDecodeError<E>> {
        if filter.start < self.filtered_to
            || filter.length > MAX_STREAMED_FILTER_LENGTH
            || self.filters.len() - self.applied >= MAX_STREAMED_FILTERS
        {
            return Err(StreamDecodeError::FilteredMember);
        }
        self.filtered_to = filter.start + filter.length;
        self.filters.try_push(filter)?;
        Ok(())
    }

    fn emit<E>(
        &mut self,
        chunk: DecodedChunk<'_>,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.discarding {
            return Ok(());
        }
        if self.pass_through {
            sink(chunk).map_err(StreamDecodeError::Sink)?;
            self.position += chunk_len(chunk);
            // As release, without the bytes: each filter that has all of its
            // bytes counts as applied.
            while let Some(&filter) = self.next() {
                if filter.start + filter.length > self.position {
                    break;
                }
                self.applied += 1;
                if self.applied * 2 >= self.filters.len() {
                    self.filters.discard_prefix(self.applied);
                    self.applied = 0;
                }
            }
            return Ok(());
        }
        let mut chunk = chunk;
        loop {
            let Some(&next) = self.next() else {
                self.position += chunk_len(chunk);
                return sink(chunk).map_err(StreamDecodeError::Sink);
            };
            let len = chunk_len(chunk);
            if len == 0 {
                return self.release(sink);
            }
            // Bytes before the next filter pass straight through, and so
            // does everything once the filters are done.
            if self.position < next.start {
                let direct = (next.start - self.position).min(len);
                let (head, tail) = split_chunk(chunk, direct);
                sink(head).map_err(StreamDecodeError::Sink)?;
                self.position += direct;
                chunk = tail;
                continue;
            }
            // Only the bytes the filter covers are held.
            let covered = (next.start + next.length - self.position).min(len);
            let (head, tail) = split_chunk(chunk, covered);
            match head {
                DecodedChunk::Bytes(bytes) => self
                    .held
                    .extend_from_slice(bytes)
                    .map_err(|error| StreamDecodeError::Decode(error))?,
                DecodedChunk::Repeated { byte, len } => {
                    self.held.resize(self.held.len() + len, byte)?;
                }
            }
            self.position += covered;
            chunk = tail;
            self.release(sink)?;
        }
    }

    fn next(&self) -> Option<&PendingFilter> {
        self.filters.get(self.applied)
    }

    /// Applies every filter whose range is complete, in order, and passes on
    /// the bytes before the next one.
    fn release<E>(
        &mut self,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        while let Some(&filter) = self.next() {
            if filter.start + filter.length > self.position {
                break;
            }
            let held_start = self.position - self.held.len();
            let at = filter.start - held_start;
            let allowance = self.held.allowance();
            apply_filter_data_with_allowance(
                &mut self.held[at..at + filter.length],
                &filter,
                &self.control,
                &allowance,
            )?;
            // Drop applied filters in batches, so draining a long queue
            // moves each descriptor a bounded number of times.
            self.applied += 1;
            if self.applied * 2 >= self.filters.len() {
                self.filters.discard_prefix(self.applied);
                self.applied = 0;
            }
            let to = self
                .next()
                .map_or(self.position, |next| next.start.min(self.position));
            let count = to - held_start;
            if count != 0 {
                sink(DecodedChunk::Bytes(&self.held[..count])).map_err(StreamDecodeError::Sink)?;
                self.held.discard_prefix(count);
            }
        }
        Ok(())
    }

    /// Whether every filter has been applied and released.
    fn is_complete(&self) -> bool {
        self.next().is_none() && self.held.is_empty()
    }

    /// Every byte has arrived: each filter has been applied and released.
    fn finish<E>(&self) -> std::result::Result<(), StreamDecodeError<E>> {
        if self.is_complete() {
            Ok(())
        } else {
            Err(Error::InvalidData("RAR 5 filter range exceeds output").into())
        }
    }
}

fn chunk_len(chunk: DecodedChunk<'_>) -> usize {
    match chunk {
        DecodedChunk::Bytes(bytes) => bytes.len(),
        DecodedChunk::Repeated { len, .. } => len,
    }
}

fn split_chunk(chunk: DecodedChunk<'_>, at: usize) -> (DecodedChunk<'_>, DecodedChunk<'_>) {
    match chunk {
        DecodedChunk::Bytes(bytes) => {
            let (head, tail) = bytes.split_at(at);
            (DecodedChunk::Bytes(head), DecodedChunk::Bytes(tail))
        }
        DecodedChunk::Repeated { byte, len } => (
            DecodedChunk::Repeated { byte, len: at },
            DecodedChunk::Repeated {
                byte,
                len: len - at,
            },
        ),
    }
}

#[cfg(all(test, feature = "write"))]
fn read_compressed_block(input: &mut impl Read) -> Result<OwnedCompressedBlock> {
    read_compressed_block_with_allowance(input, &Allowance::default())
}

#[cfg(all(test, feature = "write"))]
fn read_compressed_block_with_allowance(
    input: &mut impl Read,
    allowance: &Allowance,
) -> Result<OwnedCompressedBlock> {
    read_compressed_block_salvaging(input, allowance, false)
}

/// Bits kept back from the end of a block the input ends in, so that every
/// symbol decoded from it lies wholly in the bytes there are. No symbol with
/// its extra bits, nor a filter record, is longer.
const CUT_BLOCK_MARGIN_BITS: usize = 128;

/// With `salvage`, a block whose payload the input ends partway through is
/// read as the last, holding the bits there are, short of
/// [`CUT_BLOCK_MARGIN_BITS`]: a symbol that runs on past them can't be
/// decoded.
fn read_compressed_block_salvaging(
    input: &mut impl Read,
    allowance: &Allowance,
    salvage: bool,
) -> Result<OwnedCompressedBlock> {
    let mut fixed = [0u8; 2];
    input
        .read_exact(&mut fixed)
        .map_err(Error::from_read_error)?;
    let flags = fixed[0];
    let checksum = fixed[1];
    let size_bytes_len = match (flags >> 3) & 0x03 {
        0 => 1,
        1 => 2,
        2 => 3,
        _ => return Err(Error::InvalidData("RAR 5 block size length is invalid")),
    };
    let mut size_bytes = [0u8; 3];
    input
        .read_exact(&mut size_bytes[..size_bytes_len])
        .map_err(Error::from_read_error)?;

    let actual = size_bytes[..size_bytes_len]
        .iter()
        .fold(checksum ^ flags, |acc, &byte| acc ^ byte);
    if actual != 0x5a {
        return Err(Error::InvalidData("RAR 5 block header checksum mismatch"));
    }

    let payload_size = size_bytes[..size_bytes_len]
        .iter()
        .enumerate()
        .fold(0usize, |acc, (index, &byte)| {
            acc | (usize::from(byte) << (index * 8))
        });
    let mut payload = Buffer::filled(payload_size, 0, allowance)?;
    let final_byte_bits = ((flags & 0x07) + 1).min(8);
    let mut payload_bits = if payload_size == 0 {
        0
    } else {
        (payload_size - 1) * 8 + usize::from(final_byte_bits)
    };
    let mut is_last = flags & 0x40 != 0;
    if salvage {
        let mut read = 0;
        while read < payload_size {
            match input.read(&mut payload[read..]) {
                Ok(0) => break,
                Ok(count) => read += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::from_read_error(error)),
            }
        }
        if read < payload_size {
            if read == 0 {
                return Err(Error::NeedMoreInput);
            }
            payload.truncate(read);
            payload_bits = (read * 8).saturating_sub(CUT_BLOCK_MARGIN_BITS);
            is_last = true;
        }
    } else {
        input
            .read_exact(&mut payload)
            .map_err(Error::from_read_error)?;
    }
    let payload_size = payload.len();

    Ok(OwnedCompressedBlock {
        header: CompressedBlockHeader {
            flags,
            is_last,
            has_tables: flags & 0x80 != 0,
            final_byte_bits,
            payload_size,
            payload_bits,
        },
        payload,
    })
}

impl Default for Unpack50Decoder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingFilter {
    pub(crate) start: usize,
    pub(crate) length: usize,
    pub(crate) filter_type: FilterType,
    pub(crate) channels: usize,
}

impl PendingFilter {
    /// Refuses a filter that reaches past `output_size`.
    fn check_within(&self, output_size: usize) -> Result<()> {
        if self
            .start
            .checked_add(self.length)
            .is_none_or(|end| end > output_size)
        {
            return Err(Error::InvalidData("RAR 5 filter range exceeds output"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterType {
    Delta,
    E8,
    E8E9,
    Arm,
}

/// A buffered member's filters, kept until its output is whole, and the first
/// failure that its stream can still be decoded past.
struct FlatFilters {
    accepted: Buffer<PendingFilter>,
    /// With the output position it was found at, where the member ends. The
    /// rest still decodes, for a solid successor's tables and history.
    failed: Option<(Error, usize)>,
    output_size: usize,
    // Off when no filter will be applied, so none can reach too far.
    applies: bool,
}

impl FlatFilters {
    fn new(output_size: usize, applies: bool, allowance: &Allowance) -> Self {
        Self {
            accepted: Buffer::new(allowance),
            failed: None,
            output_size,
            applies,
        }
    }

    /// Takes a record read at output position `at`.
    fn accept(&mut self, record: &FilterRecord, at: usize) -> Result<()> {
        if self.failed.is_some() {
            return Ok(());
        }
        let filter = if self.applies {
            record.filter_within(at, self.output_size)
        } else {
            record.filter_at(at)
        };
        match filter {
            Ok(filter) => self.accepted.try_push(filter),
            Err(error) => {
                self.fail(error, at);
                Ok(())
            }
        }
    }

    #[cold]
    fn fail(&mut self, error: Error, at: usize) {
        self.failed.get_or_insert((error, at));
    }
}

/// What a member that failed with `first`, and whose stream then ended in
/// `error`, reports: `first`, unless the caller or the source stopped it.
fn first_failure(first: Error, error: Error) -> Error {
    match error {
        Error::InvalidData(_) | Error::NeedMoreInput | Error::WorkspaceLimitExceeded(_) => first,
        error => error,
    }
}

// The match itself writes zeros, as one that reaches past the window does.
const UNSET_REPEAT: Error = Error::InvalidData("RAR 5 repeat distance is not initialized");

const PAST_DECLARED: Error = Error::InvalidData("RAR 5 stream continues past the declared size");

/// Past a member's declared size, junk or the input's end ends it; a failing source still fails it.
fn end_past_declared(error: Error) -> Result<()> {
    match error {
        Error::InvalidData(_) | Error::NeedMoreInput => Ok(()),
        error => Err(error),
    }
}

/// A block's own tables, or the ones before it, and where its symbols start.
fn enter(
    block: &OwnedCompressedBlock,
    algorithm_version: u8,
    previous: Option<&Arc<ReaderTables>>,
) -> Result<(Arc<ReaderTables>, usize)> {
    enter_reusing(block, algorithm_version, previous, None)
}

fn enter_reusing(
    block: &OwnedCompressedBlock,
    algorithm_version: u8,
    previous: Option<&Arc<ReaderTables>>,
    reuse: Option<ReaderTables>,
) -> Result<(Arc<ReaderTables>, usize)> {
    if !block.header.has_tables {
        return previous
            .map(|tables| (Arc::clone(tables), 0))
            .ok_or(Error::InvalidData("RAR 5 block reuses missing tables"));
    }
    let allowance = block.payload.allowance();
    let (lengths, table_bits) =
        read_table_lengths_with_allowance(&block.payload, algorithm_version, &allowance)?;
    let tables = match reuse {
        Some(mut tables) => {
            tables.assign(&lengths)?;
            tables
        }
        None => ReaderTables::from_lengths(&lengths, &allowance)?,
    };
    Ok((Arc::new(tables), table_bits))
}

/// Past the declared size a block may hold only whole filter records and the zero bits writers pad with.
fn refuse_stream_past_declared(
    tables: &ReaderTables,
    mut bits: BitReader<'_>,
    payload_bits: usize,
) -> Result<()> {
    loop {
        let mut record = bits;
        let whole = matches!(tables.main.decode(&mut record), Ok(256))
            && read_filter_record(&mut record).is_ok()
            && record.position() <= payload_bits;
        if !whole {
            break;
        }
        bits = record;
    }
    while bits.position() < payload_bits {
        let count = (payload_bits - bits.position()).min(32);
        if bits.read_bits(count as u8)? != 0 {
            return Err(PAST_DECLARED);
        }
    }
    Ok(())
}

/// Parsed apart from its type so a record of any type can be skipped.
#[derive(Clone, Copy)]
struct FilterRecord {
    offset: usize,
    length: usize,
    kind: u32,
    channels: usize,
}

fn read_filter_record(bits: &mut BitReader<'_>) -> Result<FilterRecord> {
    let offset = read_filter_data(bits)? as usize;
    let length = read_filter_data(bits)? as usize;
    let kind = bits.read_bits(3)?;
    let channels = if kind == 0 {
        bits.read_bits(5)? as usize + 1
    } else {
        0
    };
    Ok(FilterRecord {
        offset,
        length,
        kind,
        channels,
    })
}

impl FilterRecord {
    /// The filter this record, read at output position `at`, describes.
    fn filter_at(&self, at: usize) -> Result<PendingFilter> {
        let filter_type = match self.kind {
            0 => FilterType::Delta,
            1 => FilterType::E8,
            2 => FilterType::E8E9,
            3 => FilterType::Arm,
            _ => return Err(Error::InvalidData("RAR 5 filter type is unsupported")),
        };
        Ok(PendingFilter {
            start: at
                .checked_add(self.offset)
                .ok_or(Error::InvalidData("RAR 5 filter start overflows"))?,
            length: self.length,
            filter_type,
            channels: self.channels,
        })
    }

    /// As [`Self::filter_at`], refusing a filter past the declared size.
    /// Every decoder does this where it reads the record, so a damaged member
    /// fails at the same byte with the same error however it is decoded.
    fn filter_within(&self, at: usize, output_size: usize) -> Result<PendingFilter> {
        let filter = self.filter_at(at)?;
        filter.check_within(output_size)?;
        Ok(filter)
    }
}

#[cfg(all(test, feature = "write"))]
fn read_filter(bits: &mut BitReader<'_>, current_pos: usize) -> Result<PendingFilter> {
    read_filter_record(bits)?.filter_at(current_pos)
}

fn read_filter_data(bits: &mut BitReader<'_>) -> Result<u32> {
    let byte_count = bits.read_bits(2)? as usize + 1;
    let mut data = 0;
    for index in 0..byte_count {
        data |= bits.read_bits(8)? << (index * 8);
    }
    Ok(data)
}

#[cfg(all(test, feature = "write"))]
fn apply_filters_with_control(
    output: &mut [u8],
    filters: &[PendingFilter],
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    apply_filters_with_allowance(output, filters, control, &Allowance::default())
}
/// The part of a failed member's raw output that is final: up to the first
/// filter the output doesn't cover, with the filters before it applied. A
/// filter that fails leaves its block as decoded.
fn salvaged_prefix(
    mut output: Buffer<u8>,
    filters: &[PendingFilter],
    control: &crate::read_control::ReadControl,
    allowance: &Allowance,
) -> Buffer<u8> {
    let ends_by = |filter: &PendingFilter, len: usize| {
        filter
            .start
            .checked_add(filter.length)
            .is_some_and(|end| end <= len)
    };
    let len = output.len();
    let cut = filters
        .iter()
        .filter(|filter| !ends_by(filter, len))
        .map(|filter| filter.start)
        .min()
        .unwrap_or(len)
        .min(len);
    output.truncate(cut);
    for filter in filters.iter().filter(|filter| ends_by(filter, cut)) {
        let _ = apply_filters_with_allowance(
            &mut output,
            std::slice::from_ref(filter),
            control,
            allowance,
        );
    }
    output
}

fn apply_filters_with_allowance(
    output: &mut [u8],
    filters: &[PendingFilter],
    control: &crate::read_control::ReadControl,
    allowance: &Allowance,
) -> Result<()> {
    control.check_codec()?;
    for filter in filters {
        control.check_codec()?;
        let end = filter
            .start
            .checked_add(filter.length)
            .ok_or(Error::InvalidData("RAR 5 filter range overflows"))?;
        let data = output
            .get_mut(filter.start..end)
            .ok_or(Error::InvalidData("RAR 5 filter range exceeds output"))?;
        apply_filter_data_with_allowance(data, filter, control, allowance)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "write"))]
pub(crate) fn apply_filter_data(
    data: &mut [u8],
    filter: &PendingFilter,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    apply_filter_data_with_allowance(data, filter, control, &Allowance::default())
}
pub(crate) fn apply_filter_data_with_allowance(
    data: &mut [u8],
    filter: &PendingFilter,
    control: &crate::read_control::ReadControl,
    allowance: &Allowance,
) -> Result<()> {
    match filter.filter_type {
        FilterType::Delta => {
            let decoded = filters::delta_decode_with_allowance(
                data,
                filter.channels,
                rar50_delta_messages(),
                control,
                allowance,
            )?;
            data.copy_from_slice(&decoded);
        }
        FilterType::E8 => filters::e8e9_decode_with_control(
            data,
            filter.start as u32,
            false,
            X86Offsets::Wrapped,
            control,
        )?,
        FilterType::E8E9 => filters::e8e9_decode_with_control(
            data,
            filter.start as u32,
            true,
            X86Offsets::Wrapped,
            control,
        )?,
        FilterType::Arm => arm_decode_with_control(data, filter.start as u32, control)?,
    }
    Ok(())
}

fn rar50_delta_messages() -> DeltaErrorMessages {
    DeltaErrorMessages {
        invalid_channels: "RAR 5 DELTA filter channel count is invalid",
        zero_channels: "RAR 5 DELTA filter has zero channels",
    }
}

#[cfg(all(test, feature = "write"))]
fn arm_decode(data: &mut [u8], file_offset: u32) {
    arm_decode_with_control(
        data,
        file_offset,
        &crate::read_control::ReadControl::default(),
    )
    .expect("uncancelled filter");
}

fn arm_decode_with_control(
    data: &mut [u8],
    file_offset: u32,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    control.check_codec()?;
    let mut poller = control.poller();
    let mut pos = 0usize;
    while pos + 3 < data.len() {
        poller.check_codec(pos)?;
        if data[pos + 3] == 0xeb {
            let mut offset = u32::from(data[pos])
                | (u32::from(data[pos + 1]) << 8)
                | (u32::from(data[pos + 2]) << 16);
            offset = offset.wrapping_sub(file_offset.wrapping_add(pos as u32) / 4);
            data[pos] = offset as u8;
            data[pos + 1] = (offset >> 8) as u8;
            data[pos + 2] = (offset >> 16) as u8;
        }
        pos += 4;
    }

    Ok(())
}

/// The length and distance of a match with a fresh distance, whose main
/// `symbol` was just read.
#[inline(always)]
fn new_match(
    tables: &ReaderTables,
    bits: &mut BitReader<'_>,
    symbol: usize,
) -> Result<(usize, usize)> {
    let length_slot = symbol - 262;
    let length_extra = bits.read_bits(length_slot_extra_bits(length_slot))?;
    // Main symbols end at slot 43 and read_bits limits the extra value to this
    // slot's declared width.
    let length = length_from_slot_parts(length_slot, length_extra);
    let distance_slot = tables.distance.decode(bits)?;
    let distance_bit_count = distance_slot_bit_count(distance_slot)?;
    let distance_extra = if distance_bit_count >= 4 && tables.align_mode {
        let high = bits.read_wide_bits(distance_bit_count - 4)?;
        let low = tables.align.decode(bits)? as u64;
        (high << 4) | low
    } else {
        bits.read_wide_bits(distance_bit_count)?
    };
    // distance_slot_bit_count rejected slots above 79 and the extra value was
    // read at exactly that width.
    let distance = distance_from_slot_parts(distance_slot, distance_bit_count, distance_extra);
    Ok((length + length_bonus(distance), distance))
}

fn length_slot_extra_bits(slot: usize) -> u8 {
    if slot < 8 {
        0
    } else {
        ((slot >> 2) - 1) as u8
    }
}

fn length_bonus(distance: usize) -> usize {
    usize::from(distance > 0x100) + usize::from(distance > 0x2000) + usize::from(distance > 0x40000)
}

pub fn slot_to_length(slot: usize, extra_bits: u32) -> Result<usize> {
    if slot < 8 {
        return Ok(slot + 2);
    }
    let bit_count = (slot >> 2) - 1;
    if bit_count > 24 {
        return Err(Error::InvalidData("RAR 5 length slot is too large"));
    }
    let max_extra = (1u32 << bit_count) - 1;
    if extra_bits > max_extra {
        return Err(Error::InvalidData("RAR 5 length extra bits exceed slot"));
    }
    Ok(length_from_slot_parts(slot, extra_bits))
}

fn length_from_slot_parts(slot: usize, extra_bits: u32) -> usize {
    if slot < 8 {
        slot + 2
    } else {
        let bit_count = (slot >> 2) - 1;
        debug_assert!(bit_count <= 24);
        debug_assert!(extra_bits < 1u32 << bit_count);
        (((4 | (slot & 3)) << bit_count) | extra_bits as usize) + 2
    }
}

pub fn distance_slot_bit_count(slot: usize) -> Result<usize> {
    if slot >= DISTANCE_TABLE_SIZE_70 {
        return Err(Error::InvalidData("RAR 5 distance slot is too large"));
    }
    Ok(distance_slot_width(slot))
}

/// [`distance_slot_bit_count`] for a slot known to be in a table.
#[inline(always)]
const fn distance_slot_width(slot: usize) -> usize {
    if slot < 4 {
        0
    } else {
        (slot - 2) >> 1
    }
}

pub fn slot_to_distance(slot: usize, extra_bits: u64) -> Result<usize> {
    if slot < 4 {
        return Ok(slot + 1);
    }
    let bit_count = distance_slot_bit_count(slot)?;
    if extra_bits >> bit_count != 0 {
        return Err(Error::InvalidData("RAR 5 distance extra bits exceed slot"));
    }
    Ok(distance_from_slot_parts(slot, bit_count, extra_bits))
}

fn distance_from_slot_parts(slot: usize, bit_count: usize, extra_bits: u64) -> usize {
    if slot < 4 {
        return slot + 1;
    }
    debug_assert!(bit_count <= 38);
    debug_assert!(extra_bits >> bit_count == 0);
    let distance = (((2u64 | (slot & 1) as u64) << bit_count) | extra_bits) + 1;
    // RAR 5 slots can name more than a 32-bit host can address. Preserve the
    // decoder's out-of-window zero-fill behavior instead of wrapping to a
    // plausible distance (or panicking on arithmetic overflow).
    usize::try_from(distance).unwrap_or(usize::MAX)
}

#[derive(Debug)]
pub struct HuffmanTable {
    state: HuffmanState,
}
impl Clone for HuffmanTable {
    fn clone(&self) -> Self {
        Self {
            state: self.state.try_clone().expect("unlimited table copy"),
        }
    }
}
impl HuffmanTable {
    pub fn from_lengths(lengths: &[u8]) -> Result<Self> {
        Ok(Self {
            state: HuffmanState::from_lengths(lengths, &Allowance::default())?,
        })
    }
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }
    #[cfg(all(test, feature = "write"))]
    fn decode(&self, bits: &mut BitReader<'_>) -> Result<usize> {
        self.state.decode(bits)
    }
}
#[derive(Debug)]
struct HuffmanState {
    state: super::canonical::Huffman,
    literals: ByteLiterals,
    /// [`ByteLiterals::Range`]'s code byte to literal; allocated on first use.
    byte_map: Buffer<u8>,
}

/// Fewer 8-bit literal codes than this and a group of eight is too often
/// broken by another code for [`BitReader::literal_burst`] to try one.
const BATCH_LITERALS: usize = 232;
// `ByteLiterals::Range` needs `first <= 128 <= end` for its lane arithmetic.
const _: () = assert!(BATCH_LITERALS > 128);

/// How a table's 8-bit literal codes map from the code byte to the literal,
/// so a run of them can be taken eight at a time straight from the input.
/// Canonical codes of one length run in symbol order, so the 8-bit literals
/// hold one contiguous run of code bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteLiterals {
    Scalar,
    /// All 256 literals are 8 bits: code byte `c` is literal `c`.
    All,
    /// 255 literals are 8 bits on codes 0..=254, skipping literal `hole`;
    /// byte 255 starts every other code.
    Gap {
        hole: u8,
    },
    /// Code bytes `first..end` are literals, read from a byte map.
    Range {
        first: u8,
        end: u16,
    },
}

impl ByteLiterals {
    fn of(lengths: &[u8], count: &[u16; 16]) -> Self {
        let literals = &lengths[..lengths.len().min(256)];
        let eights = literals.iter().filter(|&&length| length == 8).count();
        if eights < BATCH_LITERALS {
            return Self::Scalar;
        }
        let first = (1..8).fold(0usize, |code, length| {
            code + (usize::from(count[length]) << (8 - length))
        });
        if eights == 256 {
            Self::All
        } else if eights == 255 && first == 0 {
            let hole = literals.iter().position(|&length| length != 8);
            Self::Gap {
                hole: hole.unwrap_or(literals.len()) as u8,
            }
        } else {
            Self::Range {
                first: first as u8,
                end: (first + eights) as u16,
            }
        }
    }
}

impl HuffmanState {
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }
    fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            state: super::canonical::Huffman::with_allowance(allowance),
            literals: ByteLiterals::Scalar,
            byte_map: Buffer::new(allowance),
        }
    }
    fn from_lengths(lengths: &[u8], allowance: &Allowance) -> Result<Self> {
        let mut table = Self::with_allowance(allowance);
        table.assign(lengths)?;
        Ok(table)
    }
    fn assign(&mut self, lengths: &[u8]) -> Result<()> {
        let count = huffman_counts(lengths)?;
        self.assign_counted(lengths, count)
    }
    /// `count` is [`huffman_counts`] of `lengths`.
    fn assign_counted(&mut self, lengths: &[u8], count: [u16; 16]) -> Result<()> {
        self.state.assign_with_lookup(lengths, count)?;
        self.literals = ByteLiterals::of(lengths, &count);
        if let ByteLiterals::Range { first, .. } = self.literals {
            if self.byte_map.is_empty() {
                self.byte_map = Buffer::filled(256, 0, &self.byte_map.allowance())?;
            }
            let eights = lengths
                .iter()
                .take(256)
                .enumerate()
                .filter(|&(_, &length)| length == 8);
            for (code, (literal, _)) in (usize::from(first)..).zip(eights) {
                self.byte_map[code] = literal as u8;
            }
        }
        Ok(())
    }
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            state: self.state.try_clone()?,
            literals: self.literals,
            byte_map: Buffer::copied(&self.byte_map, &self.byte_map.allowance())?,
        })
    }
    #[inline(always)]
    fn quick_entry(&self, peek: u32) -> u32 {
        self.state.quick_entry(peek)
    }
    /// Decodes from a 15-bit peek: one table lookup for nearly every code
    /// rather than a bounds-checked read per bit. Only the code's own bits
    /// are consumed, and the results are those of reading bit by bit: a code
    /// that runs past the end of the input needs more input, and a code is
    /// invalid only when 15 real bits start none.
    // Always inlined: it runs once per symbol, and as a call it saved and
    // restored registers every time.
    #[inline(always)]
    fn decode(&self, bits: &mut BitReader<'_>) -> Result<usize> {
        let (peek, available) = bits.peek15();
        let (symbol, len) = self.state.decode_peeked_checked(
            peek,
            available,
            "RAR 5 empty Huffman table",
            "RAR 5 invalid Huffman code",
        )?;
        bits.skip(len);
        Ok(symbol)
    }
}

impl BitReader<'_> {
    /// A call-free loop over a copy, so the reader stays in registers per literal.
    #[inline(always)]
    fn literal_burst(&mut self, table: &HuffmanState, end: usize, out: &mut [u8]) -> usize {
        match table.literals {
            ByteLiterals::Scalar => self.literal_run::<0>(table, end, out),
            ByteLiterals::All => self.literal_run::<1>(table, end, out),
            ByteLiterals::Gap { .. } => self.literal_run::<2>(table, end, out),
            ByteLiterals::Range { .. } => self.literal_run::<3>(table, end, out),
        }
    }

    /// `SHAPE` is the [`ByteLiterals`] variant, so each loop carries only
    /// its own batch step.
    #[inline(always)]
    fn literal_run<const SHAPE: u8>(
        &mut self,
        table: &HuffmanState,
        end: usize,
        out: &mut [u8],
    ) -> usize {
        const LANES: u64 = 0x0101_0101_0101_0101;
        const HIGH: u64 = 0x8080_8080_8080_8080;
        let (low, high) = match table.literals {
            ByteLiterals::Gap { hole } => (u64::from(hole & 127) * LANES, u64::from(hole)),
            ByteLiterals::Range { first, end: stop } => {
                (u64::from(first) * LANES, u64::from(stop - 128) * LANES)
            }
            _ => (0, 0),
        };
        // Lanes are biased into 128..=255 before each per-lane subtraction
        // so none borrows from its neighbour. A lane at or past the gap's
        // hole decodes one higher.
        let gap = |codes: u64| {
            let biased = (codes | HIGH) - low;
            let past = if high < 128 {
                biased | codes
            } else {
                biased & codes
            };
            codes + ((past & HIGH) >> 7)
        };
        let escapes = |codes: u64| ((codes & !HIGH) + LANES) & codes & HIGH;
        let outside = |codes: u64| {
            let biased = codes | HIGH;
            let below = !((biased - low) | codes);
            let above = (biased - high) & codes;
            (below | above) & HIGH
        };
        let byte_map: &[u8; 256] = match SHAPE {
            3 => table.byte_map[..256].try_into().expect("a byte map"),
            _ => &[0; 256],
        };
        let translate = |codes: u64| {
            u64::from_be_bytes(codes.to_be_bytes().map(|code| byte_map[usize::from(code)]))
        };
        let mut bits = *self;
        let mut count = 0;
        while count < out.len() && bits.position() < end {
            if SHAPE != 0 {
                let rest = &mut out[count..];
                count += match SHAPE {
                    1 => bits.byte_codes(end, rest, |_| 0, |codes| codes),
                    2 => bits.byte_codes(end, rest, escapes, gap),
                    _ => bits.byte_codes(end, rest, outside, translate),
                };
                if count == out.len() || bits.position() >= end {
                    break;
                }
            }
            let Some(literal) = bits.quick_literal(&table.state) else {
                break;
            };
            out[count] = literal;
            count += 1;
        }
        *self = bits;
        count
    }
}

fn validate_huffman_counts(count: &[u16; 16]) -> Result<()> {
    super::canonical::validate_counts(count, "RAR 5 oversubscribed Huffman table")
}

/// Per-length code counts, refusing lengths that make no table.
fn huffman_counts(lengths: &[u8]) -> Result<[u16; 16]> {
    if lengths.iter().any(|&length| length > 15) {
        return Err(Error::InvalidData("RAR 5 Huffman length is too large"));
    }
    let mut count = [0u16; 16];
    if lengths.len() <= usize::from(u16::MAX) {
        // Four tallies, so runs of one length do not wait on one counter.
        let mut tallies = [[0u16; 16]; 4];
        let (quads, rest) = lengths.as_chunks::<4>();
        for quad in quads {
            for (tally, &length) in tallies.iter_mut().zip(quad) {
                tally[usize::from(length)] += 1;
            }
        }
        for &length in rest {
            tallies[0][usize::from(length)] += 1;
        }
        for (length, total) in count.iter_mut().enumerate().skip(1) {
            *total = tallies.iter().map(|tally| tally[length]).sum();
        }
    } else {
        for &length in lengths.iter().filter(|&&length| length != 0) {
            count[usize::from(length)] = count[usize::from(length)]
                .checked_add(1)
                .ok_or(Error::InvalidData("RAR 5 oversubscribed Huffman table"))?;
        }
    }
    validate_huffman_counts(&count)?;
    Ok(count)
}

#[cfg(all(test, feature = "write"))]
mod ahead_test_data;

#[cfg(test)]
#[path = "rar50/streaming_copy_tests.rs"]
mod streaming_copy_tests;

#[cfg(test)]
#[path = "rar50/huffman_tests.rs"]
mod huffman_tests;

#[cfg(test)]
#[path = "rar50/bit_reader_tests.rs"]
mod bit_reader_tests;

#[cfg(test)]
#[path = "rar50/checkpoint_tests.rs"]
mod checkpoint_tests;

#[cfg(all(test, feature = "write"))]
#[path = "rar50/history_retention_tests.rs"]
mod history_retention_tests;

#[cfg(all(test, feature = "write"))]
#[path = "rar50/rebuild_tests.rs"]
mod rebuild_tests;

#[cfg(all(test, feature = "write"))]
#[path = "rar50/past_declared_tests.rs"]
mod past_declared_tests;

#[cfg(test)]
mod bit_lookup_tests;
#[cfg(test)]
#[path = "rar50/history_window_tests.rs"]
mod history_window_tests;
