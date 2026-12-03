//! RAR20 member encoding and bit emission.
use super::super::workspace::{Allowance, Buffer};
use super::super::{huffman, lz_slots, match_finder};
use super::*;
use crate::codec::bit_writer::BitWriter;
use crate::codec::huffman::CodeTable;
use std::io::Read;
use std::ops::ControlFlow;

const MAX_ENCODER_MATCH_OFFSET: usize = MAX_HISTORY;

const MAX_ENCODER_MATCH_LENGTH: usize = 258;

const MAX_MATCH_CANDIDATES: usize = 256;

type Rar20MatchFinder = match_finder::MatchFinder<3>;

/// Takes packed bytes and how far into the member they reach; a break stops the coding.
pub(crate) type PackedOut<'a> = &'a mut dyn FnMut(&[u8], usize) -> Result<ControlFlow<()>>;

pub fn unpack20_encode_literals(input: &[u8]) -> Result<Vec<u8>> {
    unpack20_encode_literals_with_options(input, EncodeOptions::default())
}

pub fn unpack20_encode_literals_with_options(
    input: &[u8],
    options: EncodeOptions,
) -> Result<Vec<u8>> {
    encode_member(input, &[], None, options, false, None)
}

pub fn unpack20_encode_auto(input: &[u8]) -> Result<Vec<u8>> {
    unpack20_encode_auto_with_options(input, EncodeOptions::default())
}

pub fn unpack20_encode_auto_with_options(input: &[u8], options: EncodeOptions) -> Result<Vec<u8>> {
    encode_member(input, &[], None, options, options.try_audio, None)
}

pub(crate) fn unpack20_encode_auto_with_options_and_progress(
    input: &[u8],
    options: EncodeOptions,
    progress: &mut dyn FnMut(usize) -> bool,
) -> Result<Vec<u8>> {
    encode_member(input, &[], None, options, options.try_audio, Some(progress))
}

/// [`unpack20_encode_auto_with_options_and_progress`], reading the member as
/// it is coded and handing `out` the packed bytes a block at a time, with how
/// far into the member they reach, so neither the member nor its packed form
/// is held whole. A break from `out` stops the coding.
pub(crate) fn unpack20_encode_streamed(
    input: &mut dyn Read,
    len: usize,
    options: EncodeOptions,
    progress: &mut dyn FnMut(usize) -> bool,
    out: PackedOut<'_>,
) -> Result<ControlFlow<()>> {
    let try_audio = options.try_audio;
    encode_streamed(
        input,
        len,
        &[],
        None,
        options,
        try_audio,
        progress,
        out,
        BLOCK_SIZE,
    )
    .map(|(flow, _)| flow)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodeOptions {
    pub max_match_candidates: usize,
    pub max_match_distance: usize,
    pub lazy_matching: bool,
    pub lazy_lookahead: usize,
    /// Parse by shortest path rather than greedily. Searching a tree, it finds
    /// with a few candidates what a greedy parse cannot at any depth, so it
    /// runs from the default level up.
    pub optimal_parse: bool,
    /// Priced re-parses beyond the ones a block needs to settle its tables.
    /// Each is kept only if it packs the block smaller, so adding them never
    /// makes the output larger.
    pub extra_priced_passes: usize,
    pub try_audio: bool,
    pub(crate) compact_solid_table: bool,
}

impl EncodeOptions {
    pub const fn new(max_match_candidates: usize) -> Self {
        Self {
            max_match_candidates,
            max_match_distance: MAX_ENCODER_MATCH_OFFSET,
            lazy_matching: false,
            lazy_lookahead: 1,
            optimal_parse: false,
            extra_priced_passes: 0,
            try_audio: true,
            compact_solid_table: false,
        }
    }

    pub const fn with_max_match_distance(mut self, distance: usize) -> Self {
        self.max_match_distance = if distance > MAX_ENCODER_MATCH_OFFSET {
            MAX_ENCODER_MATCH_OFFSET
        } else {
            distance
        };
        self
    }

    pub const fn with_lazy_matching(mut self, enabled: bool) -> Self {
        self.lazy_matching = enabled;
        self
    }

    pub const fn with_optimal_parse(mut self, enabled: bool) -> Self {
        self.optimal_parse = enabled;
        self
    }

    pub const fn with_extra_priced_passes(mut self, passes: usize) -> Self {
        self.extra_priced_passes = passes;
        self
    }

    pub const fn with_lazy_lookahead(mut self, bytes: usize) -> Self {
        self.lazy_lookahead = bytes;
        self
    }

    pub const fn with_try_audio(mut self, enabled: bool) -> Self {
        self.try_audio = enabled;
        self
    }

    const fn constrained(mut self) -> Self {
        if self.max_match_distance > MAX_ENCODER_MATCH_OFFSET {
            self.max_match_distance = MAX_ENCODER_MATCH_OFFSET;
        }
        self
    }
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self::new(MAX_MATCH_CANDIDATES)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Unpack20Encoder {
    history: Vec<u8>,
    options: EncodeOptions,
}

impl Unpack20Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_options(options: EncodeOptions) -> Self {
        Self {
            history: Vec::new(),
            options: options.constrained(),
        }
    }

    pub fn encode_member(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        self.encode_member_inner(input, None)
    }

    pub(crate) fn encode_member_with_progress(
        &mut self,
        input: &[u8],
        progress: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Vec<u8>> {
        self.encode_member_inner(input, Some(progress))
    }

    /// [`Self::encode_member_with_progress`] read as it is coded; see
    /// [`unpack20_encode_streamed`]. The chain moves on only if `out` takes
    /// every byte.
    pub(crate) fn encode_member_streamed(
        &mut self,
        input: &mut dyn Read,
        len: usize,
        progress: &mut dyn FnMut(usize) -> bool,
        out: PackedOut<'_>,
    ) -> Result<ControlFlow<()>> {
        if len == 0 {
            return Ok(ControlFlow::Continue(()));
        }
        let table = FixedEncodeTable::new(self.options.compact_solid_table);
        let (flow, history) = encode_streamed(
            input,
            len,
            &self.history,
            Some(table),
            self.options,
            false,
            progress,
            out,
            BLOCK_SIZE,
        )?;
        if flow.is_continue() {
            self.history = history;
        }
        Ok(flow)
    }

    fn encode_member_inner(
        &mut self,
        input: &[u8],
        progress: Option<&mut dyn FnMut(usize) -> bool>,
    ) -> Result<Vec<u8>> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let table = FixedEncodeTable::new(self.options.compact_solid_table);
        let packed = encode_member(
            input,
            &self.history,
            Some(table),
            self.options,
            false,
            progress,
        )?;
        self.remember(input);
        Ok(packed)
    }

    fn remember(&mut self, input: &[u8]) {
        self.history.extend_from_slice(input);
        let keep_from = self
            .history
            .len()
            .saturating_sub(self.options.max_match_distance);
        if keep_from != 0 {
            self.history.drain(..keep_from);
        }
    }
}

/// Bytes coded per block. Each block is parsed against the dictionary before
/// it and gets tables of its own, so the parse's working set (its tokens, and
/// from level 3 up its steps and match lists) is sized by the block, not by the
/// member.
const BLOCK_SIZE: usize = 1024 * 1024;

fn encode_member(
    input: &[u8],
    history: &[u8],
    fixed_table: Option<FixedEncodeTable>,
    options: EncodeOptions,
    try_audio: bool,
    progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Vec<u8>> {
    encode_member_in_blocks(
        input,
        history,
        fixed_table,
        options,
        try_audio,
        progress,
        BLOCK_SIZE,
    )
}

fn encode_member_in_blocks(
    input: &[u8],
    history: &[u8],
    fixed_table: Option<FixedEncodeTable>,
    options: EncodeOptions,
    try_audio: bool,
    mut progress: Option<&mut dyn FnMut(usize) -> bool>,
    block_size: usize,
) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut packed = Vec::new();
    let _ = encode_streamed(
        &mut &input[..],
        input.len(),
        history,
        fixed_table,
        options,
        try_audio,
        &mut |at| match progress.as_deref_mut() {
            Some(report) => report(at),
            None => true,
        },
        &mut |bytes, _| {
            packed.extend_from_slice(bytes);
            Ok(ControlFlow::Continue(()))
        },
        block_size,
    )?;
    // Nothing above breaks, so every packed byte was taken.
    Ok(packed)
}

/// Most blocks coded at once, so a batch's window and parses stay bounded.
const MAX_BLOCKS_SIDE_BY_SIDE: usize = 16;

fn blocks_per_batch() -> usize {
    crate::parallel::threads().clamp(1, MAX_BLOCKS_SIDE_BY_SIDE)
}

/// Price the largest batch, including a partial block if it fits in that batch.
/// A streamed member has no length bound here and may retain the previous
/// member's window allocation as history.
pub(crate) fn coding_workspace(options: EncodeOptions, fixed_table: bool, len: Option<u64>) -> u64 {
    let streamed = len.is_none();
    let len = len.unwrap_or(u64::MAX);
    let batch = len.min((blocks_per_batch() * BLOCK_SIZE) as u64) as usize;
    let options = options.constrained();
    let full = batch / BLOCK_SIZE;
    let tail = batch % BLOCK_SIZE;
    let mut workspace = full * block_workspace(options, fixed_table, len, BLOCK_SIZE);
    if tail != 0 {
        workspace += block_workspace(options, fixed_table, len, tail);
    }
    if streamed && fixed_table {
        workspace += 2 * (batch + options.max_match_distance);
    }
    if fixed_table {
        // A chain's charge otherwise sits within a few percent of its peak at
        // one thread; leave room for allocator and platform differences.
        workspace += SOLID_CHAIN_HEADROOM;
    }
    workspace as u64
}

const SOLID_CHAIN_HEADROOM: usize = 4 * 1024 * 1024;

fn block_workspace(options: EncodeOptions, fixed_table: bool, len: u64, span: usize) -> usize {
    let reach = options.max_match_distance;
    let window_len = if fixed_table {
        reach + span
    } else {
        len.min((reach + span) as u64) as usize
    };
    let pairs = (1 << 16) * size_of::<u32>();
    // One token per byte at most. A pushed Vec doubles from its minimum capacity.
    let tokens = span.max(4).next_power_of_two() * size_of::<EncodeToken>();
    // A literal uses at most 15 bits. Match codes and their extra bits use at
    // most that many per byte replaced. Leave room for tables and the end symbol.
    let packed = ((15 * span).div_ceil(8) + 4 * 1024).next_power_of_two();
    let parse = if options.optimal_parse && !fixed_table {
        let window = (reach + 1).min(window_len);
        let near = window.min(LONGER_FRESH_OFFSET);
        let tree = match_finder::TreeMatchFinder::bytes_for_window(window);
        let chain = Rar20MatchFinder::bytes_for_reach(near, near) as usize;
        // The list lives through collection, parsing and bit emission.
        let lists = span + span * runs_per_position(options) * size_of::<FoundMatch>();
        let steps = (span + 1) * size_of::<EncodeToken>();
        let shortest_path = steps + pairs + size_of::<EdgePrices>() + packed;
        let writing = steps.max(tokens) + 3 * packed;
        lists + (tree + chain).max(shortest_path).max(writing)
    } else {
        let reach = reach.max(1).min(window_len);
        let chain = Rar20MatchFinder::bytes_for_reach(reach, reach) as usize;
        if fixed_table {
            tokens + (chain + pairs).max(packed)
        } else {
            let literal_span = span.min(
                LITERAL_TOTALS_SPAN.max(
                    options
                        .lazy_lookahead
                        .max(1)
                        .saturating_add(MAX_ENCODER_MATCH_LENGTH),
                ),
            );
            let totals = (literal_span + 1).next_power_of_two() * size_of::<u32>();
            tokens + (chain + pairs + totals + packed).max(2 * packed)
        }
    };
    let commit = if options.try_audio && !fixed_table {
        2 * packed + span
    } else {
        2 * packed
    };
    // The batch's shared input window can double when it grows to fit
    // history. Allow a little more for Huffman tables and small scratch buffers.
    2 * span + parse.max(commit) + 64 * 1024
}

#[cfg(all(
    test,
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
#[test]
fn coding_workspace_prices_the_parse_and_batch() {
    let block = BLOCK_SIZE as u64;
    let lazy = EncodeOptions::new(32)
        .with_lazy_matching(true)
        .with_try_audio(false);
    let optimal = EncodeOptions::new(256)
        .with_lazy_matching(true)
        .with_lazy_lookahead(2)
        .with_optimal_parse(true)
        .with_extra_priced_passes(2);
    let charges = [1, 4, 16].map(|threads| {
        crate::parallel::private_pool(threads).install(|| {
            let low = coding_workspace(lazy, false, Some(32 * block));
            let high = coding_workspace(optimal, false, Some(32 * block));
            assert!(2 * low < high);
            assert!(
                coding_workspace(optimal, true, Some(32 * block))
                    <= low + SOLID_CHAIN_HEADROOM as u64
            );
            let single = coding_workspace(lazy, false, Some(block));
            assert!(coding_workspace(lazy, false, Some(block / 2)) < single);
            assert_eq!(low, threads as u64 * single);
            (low, high)
        })
    });
    assert!(charges
        .windows(2)
        .all(|pair| pair[0].0 < pair[1].0 && pair[0].1 < pair[1].1));
}

/// Returns the member's last reach, which a chain's next member continues from.
#[allow(clippy::too_many_arguments)]
fn encode_streamed(
    input: &mut dyn Read,
    len: usize,
    history: &[u8],
    fixed_table: Option<FixedEncodeTable>,
    options: EncodeOptions,
    try_audio: bool,
    progress: &mut dyn FnMut(usize) -> bool,
    out: PackedOut<'_>,
    block_size: usize,
) -> Result<(ControlFlow<()>, Vec<u8>)> {
    let options = options.constrained();
    let reach = options.max_match_distance;
    let mut window = history[history.len().saturating_sub(reach)..].to_vec();
    let mut coder = BlockCoder::new(options, fixed_table, try_audio, window.is_empty());
    let side_by_side = crate::parallel::may_nest();
    let batch = match side_by_side {
        true => block_size.saturating_mul(blocks_per_batch()),
        false => block_size,
    };
    let mut base = 0;
    while base < len {
        let end = base.saturating_add(batch).min(len);
        window.drain(..window.len().saturating_sub(reach));
        let behind = window.len();
        window.resize(behind + (end - base), 0);
        input.read_exact(&mut window[behind..])?;
        let blocks: Vec<Block> = (behind..window.len())
            .step_by(block_size)
            .map(|start| {
                let stop = (start + block_size).min(window.len());
                Block {
                    start,
                    stop,
                    more: stop < window.len() || end < len,
                }
            })
            .collect();
        let lz = coder.code_lz_blocks(&window, &blocks, side_by_side, &mut |consumed| {
            progress(base + consumed)
        })?;
        for (block, lz) in blocks.iter().zip(lz) {
            let (start, stop) = (block.start, block.stop);
            coder.commit(&window[start..stop], lz, block.more)?;
            let at = base + (stop - behind);
            if !progress(at) {
                return Err(Error::Cancelled);
            }
            // The last byte may still take bits from the next block.
            let whole = coder.bits.take_whole_bytes();
            if !whole.is_empty() && out(&whole, at)?.is_break() {
                return Ok((ControlFlow::Break(()), Vec::new()));
            }
        }
        base = end;
    }
    let tail = coder.bits.finish();
    if !tail.is_empty() && out(&tail, len)?.is_break() {
        return Ok((ControlFlow::Break(()), Vec::new()));
    }
    window.drain(..window.len().saturating_sub(reach));
    Ok((ControlFlow::Continue(()), window))
}

/// Lends an optional progress callback to one call at a time.
fn again<'a>(
    progress: &'a mut Option<&mut dyn FnMut(usize) -> bool>,
) -> Option<&'a mut dyn FnMut(usize) -> bool> {
    match progress {
        Some(report) => Some(&mut **report),
        None => None,
    }
}

/// A block's place in a batch's window, and whether any block follows it in the member.
#[derive(Debug, Clone, Copy)]
struct Block {
    start: usize,
    stop: usize,
    more: bool,
}

/// Codes a member a block at a time into one bit stream. A block ends with the
/// symbol that makes the reader read new tables, then the next block's.
struct BlockCoder {
    options: EncodeOptions,
    fixed_table: Option<FixedEncodeTable>,
    try_audio: bool,
    audio: AudioCoder,
    /// False while a solid member continues the fixed table already sent.
    header: bool,
    bits: BitWriter,
}

impl BlockCoder {
    fn new(
        options: EncodeOptions,
        fixed_table: Option<FixedEncodeTable>,
        try_audio: bool,
        fresh: bool,
    ) -> Self {
        Self {
            options,
            fixed_table,
            try_audio,
            audio: AudioCoder::default(),
            header: fixed_table.is_none() || fresh,
            bits: BitWriter::default(),
        }
    }

    /// Workers cannot share `progress`, so blocks side by side report only as they commit.
    fn code_lz_blocks(
        &self,
        window: &[u8],
        blocks: &[Block],
        side_by_side: bool,
        progress: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Vec<BitWriter>> {
        let reach = self.options.max_match_distance;
        let code = |index: usize, progress: Option<&mut dyn FnMut(usize) -> bool>| {
            let Block { start, stop, more } = blocks[index];
            // A fixed table never changes, so its blocks run on without new tables.
            let ends_table = more && self.fixed_table.is_none();
            let header = (index == 0 && self.header) || self.fixed_table.is_none();
            let behind = reach.min(start);
            code_lz_block(
                &window[start - behind..stop],
                behind,
                self.options,
                self.fixed_table,
                header,
                ends_table,
                progress,
            )
        };
        let indices: Vec<usize> = (0..blocks.len()).collect();
        if !side_by_side || blocks.len() == 1 {
            let first = blocks[0].start;
            return indices
                .into_iter()
                .map(|index| {
                    let into = blocks[index].start - first;
                    code(index, Some(&mut |consumed| progress(into + consumed)))
                })
                .collect();
        }
        match crate::parallel::map_prefix(indices, |index| code(index, None)) {
            (_, Some(error)) => Err(error),
            (coded, None) => Ok(coded),
        }
    }

    /// Writes `block` as its LZ coding `lz` or, when it packs smaller, as audio.
    fn commit(&mut self, block: &[u8], lz: BitWriter, more: bool) -> Result<()> {
        let mut best = lz;
        let mut audio = None;
        if self.try_audio {
            for channels in 1..=MAX_CHANNELS {
                if block.len() < channels * 64 {
                    continue;
                }
                let (bits, coder) = code_audio_block(block, channels, self.audio, more)?;
                if bits.byte_len() < best.byte_len() {
                    best = bits;
                    audio = Some(coder);
                }
            }
        }
        // An LZ block leaves the audio state alone.
        if let Some(coder) = audio {
            self.audio = coder;
        }
        self.bits.append(&best);
        self.header = self.fixed_table.is_none();
        Ok(())
    }
}

/// One block's LZ coding, its tables chosen by up to three parses: a greedy
/// one, then re-parses priced by the tables the one before implied. Only the
/// first advances progress, so each byte of the member is counted once; the
/// re-parses report the block's end, already reached, to stay cancellable.
#[allow(clippy::too_many_arguments)]
fn code_lz_block(
    window: &[u8],
    start: usize,
    options: EncodeOptions,
    fixed_table: Option<FixedEncodeTable>,
    header: bool,
    more: bool,
    mut progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<BitWriter> {
    // Matches do not depend on prices, so every pass shares one search. A
    // fixed table is never re-parsed, so its greedy pass searches as it goes.
    let matches = (options.optimal_parse && fixed_table.is_none())
        .then(|| collect_match_lists(window, start, window.len(), options));
    let tokens = encode_tokens_with_progress(
        window,
        start,
        options,
        None,
        matches.as_ref(),
        again(&mut progress),
    )?;
    let counts = SymbolCounts::of_tokens(&tokens, more)?;
    let table_lengths = counts.table_lengths(fixed_table);
    if fixed_table.is_some() {
        let mut bits = BitWriter::default();
        write_lz_block(
            &mut bits,
            &tokens,
            header,
            fixed_table,
            &table_lengths,
            more,
        )?;
        return Ok(bits);
    }
    // Each pass is priced from its counts and only the one kept is written.
    // The passes are compared on whole bytes, as written blocks would be.
    let mut best = Pass {
        bytes: counts.block_bits(header, &table_lengths).div_ceil(8),
        tokens,
        table_lengths,
    };

    // Re-parse against the prices the first pass implies, then again against
    // the prices that produced. A greedy parse has converged by the first
    // re-parse, but the shortest-path parse is far more sensitive to its
    // prices. Levels 4 and 5 add a third and fourth.
    let refinements = if options.optimal_parse { 2 } else { 1 } + options.extra_priced_passes;
    let span = window.len() - start;
    let mut poll = progress.map(|report| move |_: usize| report(span));
    let mut best_table = table_lengths;
    for _ in 0..refinements {
        let prices = absent_priced(&best_table);
        let cost_model = CostModel::new(&prices);
        let next_tokens = encode_tokens_with_progress(
            window,
            start,
            options,
            Some(&cost_model),
            matches.as_ref(),
            poll.as_mut()
                .map(|poll| poll as &mut dyn FnMut(usize) -> bool),
        )?;
        let counts = SymbolCounts::of_tokens(&next_tokens, more)?;
        let next_table = counts.table_lengths(None);
        let mut next = Pass {
            bytes: counts.block_bits(header, &next_table).div_ceil(8),
            tokens: next_tokens,
            table_lengths: next_table,
        };
        // The repeats are tried on the packed result only. Prices drawn from a
        // table with them in would make the next parse shun the very matches
        // that become repeats.
        if matches.is_some() {
            let (counts, swapped) = SymbolCounts::with_repeats(&next.tokens, more)?;
            if swapped {
                let repeat_table = counts.table_lengths(None);
                let bytes = counts.block_bits(header, &repeat_table).div_ceil(8);
                if bytes < next.bytes {
                    use_repeats(&mut next.tokens);
                    next.table_lengths = repeat_table;
                    next.bytes = bytes;
                }
            }
        }
        if next.bytes >= best.bytes {
            break;
        }
        best_table = next_table;
        best = next;
    }
    let mut bits = BitWriter::default();
    write_lz_block(
        &mut bits,
        &best.tokens,
        header,
        None,
        &best.table_lengths,
        more,
    )?;
    debug_assert_eq!(bits.byte_len(), best.bytes);
    Ok(bits)
}

/// A pass's tokens, the tables they imply, and how many bytes they code to.
struct Pass {
    tokens: Vec<EncodeToken>,
    table_lengths: [u8; TABLE_COUNT],
    bytes: usize,
}

/// The table a priced pass reads its prices from, with every symbol the last
/// pass left without a code priced as dear as an absent literal.
///
/// Read as it stands, a missing length or offset slot costs nothing but its
/// extra bits, so the parse spends the next table on symbols it chose because
/// they looked free.
fn absent_priced(table: &[u8; TABLE_COUNT]) -> [u8; TABLE_COUNT] {
    table.map(|length| match length {
        0 => ABSENT_SYMBOL_BITS as u8,
        length => length,
    })
}

/// Swaps each match that copies what the one before it did, length and
/// offset both, for the repeat symbol, which says the same with no length or
/// offset. The shortest-path parse does not know the symbol, so it is found
/// after the parse; the greedy one already uses it as it goes. The reader
/// moves its recent offsets the same way for either, so nothing after the
/// swap changes. Returns whether anything was swapped.
fn use_repeats(tokens: &mut [EncodeToken]) -> bool {
    let mut last_match = None;
    let mut swapped = false;
    for token in tokens {
        let this = match *token {
            EncodeToken::Literal(_) => continue,
            EncodeToken::RepeatLast => last_match.expect("a repeat follows a match"),
            EncodeToken::OldOffset { length, offset, .. }
            | EncodeToken::Match { length, offset } => (usize::from(length), offset as usize),
            EncodeToken::ShortOffset { offset } => (2, offset as usize),
        };
        if last_match == Some(this) && *token != EncodeToken::RepeatLast {
            *token = EncodeToken::RepeatLast;
            swapped = true;
        }
        last_match = Some(this);
    }
    swapped
}

/// What a block's tokens code: how often each symbol of each table is used,
/// and the extra bits beside them.
struct SymbolCounts {
    main: [usize; MAIN_COUNT],
    offsets: [usize; OFFSET_COUNT],
    lengths: [usize; LENGTH_COUNT],
    extra_bits: usize,
}

impl SymbolCounts {
    /// `more` when another block follows, whose tables symbol 269 announces.
    fn of_tokens(tokens: &[EncodeToken], more: bool) -> Result<Self> {
        Ok(Self::count(tokens, more, false)?.0)
    }

    /// The counts `tokens` would have after [`use_repeats`], and whether it
    /// would swap any.
    fn with_repeats(tokens: &[EncodeToken], more: bool) -> Result<(Self, bool)> {
        Self::count(tokens, more, true)
    }

    fn count(tokens: &[EncodeToken], more: bool, repeats: bool) -> Result<(Self, bool)> {
        let mut counts = Self {
            main: [0; MAIN_COUNT],
            offsets: [0; OFFSET_COUNT],
            lengths: [0; LENGTH_COUNT],
            extra_bits: 0,
        };
        counts.main[269] = usize::from(more);
        let mut last_match = None;
        let mut swapped = false;
        for &token in tokens {
            if repeats {
                let this = match token {
                    EncodeToken::Literal(_) => None,
                    EncodeToken::RepeatLast => last_match,
                    EncodeToken::OldOffset { length, offset, .. }
                    | EncodeToken::Match { length, offset } => {
                        Some((usize::from(length), offset as usize))
                    }
                    EncodeToken::ShortOffset { offset } => Some((2, offset as usize)),
                };
                if this.is_some() {
                    let repeat = last_match == this && token != EncodeToken::RepeatLast;
                    last_match = this;
                    if repeat {
                        counts.main[256] += 1;
                        swapped = true;
                        continue;
                    }
                }
            }
            match token {
                EncodeToken::Literal(byte) => counts.main[byte as usize] += 1,
                EncodeToken::RepeatLast => counts.main[256] += 1,
                EncodeToken::OldOffset {
                    index,
                    length,
                    offset,
                } => {
                    counts.main[257 + usize::from(index)] += 1;
                    let (slot, _) =
                        old_length_slot_for_match(usize::from(length), offset as usize)?;
                    counts.lengths[slot] += 1;
                    counts.extra_bits += usize::from(LENGTH_BITS[slot]);
                }
                EncodeToken::ShortOffset { offset } => {
                    let (slot, _) = short_slot_for_match(offset as usize)?;
                    counts.main[261 + slot] += 1;
                    counts.extra_bits += usize::from(SHORT_BITS[slot]);
                }
                EncodeToken::Match { length, offset } => {
                    let (length, offset) = (usize::from(length), offset as usize);
                    let encoded_length = length - match_length_adjustment(offset);
                    let (slot, _) = length_slot_for_match(encoded_length)?;
                    counts.main[270 + slot] += 1;
                    let (offset_slot, _) = offset_slot_for_match(offset)?;
                    counts.offsets[offset_slot] += 1;
                    counts.extra_bits +=
                        usize::from(LENGTH_BITS[slot]) + usize::from(OFFSET_BITS[offset_slot]);
                }
            }
        }
        Ok((counts, swapped))
    }

    fn table_lengths(&self, fixed_table: Option<FixedEncodeTable>) -> [u8; TABLE_COUNT] {
        if let Some(table) = fixed_table {
            return table.lengths();
        }
        let mut table_lengths = [0u8; TABLE_COUNT];
        table_lengths[..MAIN_COUNT]
            .copy_from_slice(&huffman::lengths_for_frequency_array(&self.main, 15));
        table_lengths[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT]
            .copy_from_slice(&huffman::lengths_for_frequency_array(&self.offsets, 15));
        table_lengths[MAIN_COUNT + OFFSET_COUNT..TABLE_COUNT]
            .copy_from_slice(&huffman::lengths_for_frequency_array(&self.lengths, 15));
        table_lengths
    }

    /// The bits [`write_lz_block`] writes for these tokens under
    /// `table_lengths`.
    fn block_bits(&self, header: bool, table_lengths: &[u8; TABLE_COUNT]) -> usize {
        let mut bits = self.extra_bits;
        let frequencies = self.main.iter().chain(&self.offsets).chain(&self.lengths);
        for (&count, &length) in frequencies.zip(table_lengths) {
            bits += count * usize::from(length);
        }
        if header {
            let level_tokens = encode_table_level_tokens(table_lengths);
            let level_lengths = level_code_lengths_for_tokens(&level_tokens);
            bits += 2 + 4 * LEVEL_COUNT;
            for token in &level_tokens {
                bits += usize::from(level_lengths[token.symbol]) + usize::from(token.extra_bits);
            }
        }
        bits
    }
}

#[cfg(test)]
fn table_lengths_for_tokens(
    tokens: &[EncodeToken],
    fixed_table: Option<FixedEncodeTable>,
    more: bool,
) -> Result<[u8; TABLE_COUNT]> {
    Ok(SymbolCounts::of_tokens(tokens, more)?.table_lengths(fixed_table))
}

fn write_lz_block(
    bits: &mut BitWriter,
    tokens: &[EncodeToken],
    header: bool,
    fixed_table: Option<FixedEncodeTable>,
    table_lengths: &[u8; TABLE_COUNT],
    more: bool,
) -> Result<()> {
    let level_tokens = encode_table_level_tokens(table_lengths);
    let level_lengths = level_code_lengths_for_tokens(&level_tokens);
    let level_codes = canonical_codes(&level_lengths)?;
    let main_codes = canonical_codes(&table_lengths[..MAIN_COUNT])?;
    debug_assert!(
        !(more && fixed_table.is_some()),
        "a fixed table is never replaced"
    );

    if header {
        bits.write_bits(0, 2); // LZ block, do not keep previous tables.
        for &len in &level_lengths {
            bits.write_bits(len as u32, 4);
        }
        for token in level_tokens {
            let code = level_codes.get(token.symbol).ok_or(Error::InvalidData(
                "RAR 2.0 encoder missing level Huffman code",
            ))?;
            bits.write_bits(code.code as u32, code.len);
            if token.extra_bits != 0 {
                bits.write_bits(token.extra_value as u32, token.extra_bits);
            }
        }
    }
    let offset_codes = canonical_codes(&table_lengths[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT])?;
    let length_codes = canonical_codes(&table_lengths[MAIN_COUNT + OFFSET_COUNT..TABLE_COUNT])?;
    for token in tokens {
        match *token {
            EncodeToken::Literal(byte) => {
                let code = main_codes.get(byte as usize).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing literal Huffman code",
                ))?;
                bits.write_bits(code.code as u32, code.len);
            }
            EncodeToken::RepeatLast => {
                let code = main_codes.get(256).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing repeat-last Huffman code",
                ))?;
                bits.write_bits(code.code as u32, code.len);
            }
            EncodeToken::OldOffset {
                index,
                length,
                offset,
            } => {
                let code = main_codes
                    .get(257 + usize::from(index))
                    .ok_or(Error::InvalidData(
                        "RAR 2.0 encoder missing old-offset Huffman code",
                    ))?;
                bits.write_bits(code.code as u32, code.len);
                let (slot, extra) =
                    old_length_slot_for_match(usize::from(length), offset as usize)?;
                let length_code = length_codes.get(slot).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing old-offset length Huffman code",
                ))?;
                bits.write_bits(length_code.code as u32, length_code.len);
                if LENGTH_BITS[slot] != 0 {
                    bits.write_bits(extra as u32, LENGTH_BITS[slot]);
                }
            }
            EncodeToken::ShortOffset { offset } => {
                let (slot, extra) = short_slot_for_match(offset as usize)?;
                let code = main_codes.get(261 + slot).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing short-offset Huffman code",
                ))?;
                bits.write_bits(code.code as u32, code.len);
                bits.write_bits(extra as u32, SHORT_BITS[slot]);
            }
            EncodeToken::Match { length, offset } => {
                let (length, offset) = (usize::from(length), offset as usize);
                let encoded_length = length - match_length_adjustment(offset);
                let (slot, extra) = length_slot_for_match(encoded_length)?;
                let code = main_codes.get(270 + slot).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing match Huffman code",
                ))?;
                bits.write_bits(code.code as u32, code.len);
                if LENGTH_BITS[slot] != 0 {
                    bits.write_bits(extra as u32, LENGTH_BITS[slot]);
                }
                let (offset_slot, offset_extra) = offset_slot_for_match(offset)?;
                let offset = offset_codes.get(offset_slot).ok_or(Error::InvalidData(
                    "RAR 2.0 encoder missing offset Huffman code",
                ))?;
                bits.write_bits(offset.code as u32, offset.len);
                if OFFSET_BITS[offset_slot] != 0 {
                    bits.write_bits(offset_extra as u32, OFFSET_BITS[offset_slot]);
                }
            }
        }
    }
    if more {
        let code = main_codes.get(269).ok_or(Error::InvalidData(
            "RAR 2.0 encoder missing new-tables Huffman code",
        ))?;
        bits.write_bits(code.code as u32, code.len);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct FixedEncodeTable {
    compact: bool,
}

impl FixedEncodeTable {
    fn new(compact: bool) -> Self {
        Self { compact }
    }

    fn lengths(self) -> [u8; TABLE_COUNT] {
        let mut lengths = [9; TABLE_COUNT];
        lengths[269] = 0; // No table switches in a fixed table.
        if self.compact {
            // Seven-bit match symbols fit alongside the nine-bit literals.
            // Offsets and old-offset lengths have their own, smaller alphabets.
            lengths[256..269].fill(7);
            lengths[270..MAIN_COUNT].fill(7);
            lengths[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT].fill(fixed_code_len(OFFSET_COUNT));
            lengths[MAIN_COUNT + OFFSET_COUNT..].fill(fixed_code_len(LENGTH_COUNT));
        }
        lengths
    }
}

/// Eight bytes, not thirty-two: random input is one token per byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodeToken {
    Literal(u8),
    RepeatLast,
    OldOffset { index: u8, length: u16, offset: u32 },
    ShortOffset { offset: u32 },
    Match { length: u16, offset: u32 },
}

impl EncodeToken {
    fn fresh(length: usize, offset: usize) -> Self {
        debug_assert!(length <= MAX_ENCODER_MATCH_LENGTH && offset <= MAX_ENCODER_MATCH_OFFSET);
        Self::Match {
            length: length as u16,
            offset: offset as u32,
        }
    }

    fn old_offset(index: usize, length: usize, offset: usize) -> Self {
        debug_assert!(index < 4 && length <= MAX_ENCODER_MATCH_LENGTH);
        debug_assert!(offset <= MAX_ENCODER_MATCH_OFFSET);
        Self::OldOffset {
            index: index as u8,
            length: length as u16,
            offset: offset as u32,
        }
    }

    fn short_offset(offset: usize) -> Self {
        debug_assert!(offset <= MAX_ENCODER_MATCH_OFFSET);
        Self::ShortOffset {
            offset: offset as u32,
        }
    }

    /// Lets the shortest-path parse walk back without storing back-links.
    fn parsed_length(self) -> usize {
        match self {
            Self::Literal(_) => 1,
            Self::RepeatLast => unreachable!("the shortest-path parse emits no repeats"),
            Self::OldOffset { length, .. } | Self::Match { length, .. } => usize::from(length),
            Self::ShortOffset { .. } => 2,
        }
    }
}

/// Lengths worth trying for a match at one position.
///
/// Every length inside a length slot is priced the same: the slot's Huffman
/// code plus its fixed extra bits, with the extra value itself costing nothing.
/// So the parse only needs the longest length in each slot, plus the longest
/// match found. That is at most twenty-nine candidates where trying every
/// length is up to two hundred and fifty-six.
fn candidate_lengths(best_length: usize, adjustment: usize, out: &mut Vec<usize>) {
    out.clear();
    // Slot tops rise with the slot, so the list comes out sorted.
    for slot in 0..LENGTH_COUNT {
        let widest = LENGTH_BASES[slot] + (1usize << LENGTH_BITS[slot]) - 1;
        let length = widest + 3 + adjustment;
        if (3..=best_length).contains(&length) {
            out.push(length);
        }
    }
    // Callers only pass matches of at least three bytes.
    if out.last() != Some(&best_length) {
        out.push(best_length);
    }
}

/// Built once per pass, so pricing an edge is a lookup rather than a slot search.
struct EdgePrices {
    /// By length adjustment, then length; `None` where the length has no code.
    fresh: [[Option<u16>; MAX_ENCODER_MATCH_LENGTH + 1]; 3],
    offsets: [u16; OFFSET_COUNT],
    /// By recent-offset index, length adjustment, then length.
    old: [[[Option<u16>; MAX_ENCODER_MATCH_LENGTH + 1]; 4]; 4],
}

/// The nearest offset taking each old-offset length adjustment.
const OLD_ADJUSTMENT_OFFSETS: [usize; 4] = [1, 0x101, 0x2000, 0x40000];

impl EdgePrices {
    fn new(model: &CostModel<'_>) -> Box<Self> {
        let mut prices = Box::new(Self {
            fresh: [[None; MAX_ENCODER_MATCH_LENGTH + 1]; 3],
            offsets: [0; OFFSET_COUNT],
            old: [[[None; MAX_ENCODER_MATCH_LENGTH + 1]; 4]; 4],
        });
        for (adjustment, row) in prices.fresh.iter_mut().enumerate() {
            for (length, price) in row.iter_mut().enumerate().skip(adjustment) {
                if let Ok((slot, _)) = length_slot_for_match(length - adjustment) {
                    *price = Some(u16::from(model.main[270 + slot]) + u16::from(LENGTH_BITS[slot]));
                }
            }
        }
        for (slot, price) in prices.offsets.iter_mut().enumerate() {
            *price = u16::from(model.offsets[slot]) + u16::from(OFFSET_BITS[slot]);
        }
        for (index, rows) in prices.old.iter_mut().enumerate() {
            for (adjustment, row) in rows.iter_mut().enumerate() {
                let offset = OLD_ADJUSTMENT_OFFSETS[adjustment];
                debug_assert_eq!(old_length_adjustment(offset), adjustment);
                for (length, price) in row.iter_mut().enumerate() {
                    let Ok((slot, _)) = old_length_slot_for_match(length, offset) else {
                        continue;
                    };
                    *price = Some(
                        u16::from(model.main[257 + index])
                            + u16::from(model.lengths[slot])
                            + u16::from(LENGTH_BITS[slot]),
                    );
                }
            }
        }
        prices
    }
}

/// The nearest match per length at each position, so the parse can trade length against offset.
struct MatchLists {
    /// The tree reports at most `MAX_RUNS` and the chain one more.
    counts: Vec<u8>,
    /// Lengths and offsets both rise within a position, so a longer match is never also nearer.
    runs: Vec<FoundMatch>,
}

/// Most runs a position keeps: one chain match alongside the tree's runs.
fn runs_per_position(options: EncodeOptions) -> usize {
    1 + options
        .max_match_candidates
        .min(match_finder::TREE_MAX_RUNS)
}

/// A length and an offset in four bytes, since there is one per match found.
#[derive(Debug, Clone, Copy)]
struct FoundMatch(u32);

impl FoundMatch {
    const LENGTH_BITS: u32 = 9;

    fn new(length: usize, offset: usize) -> Self {
        debug_assert!(length <= MAX_ENCODER_MATCH_LENGTH && offset <= MAX_ENCODER_MATCH_OFFSET);
        Self(((offset as u32) << Self::LENGTH_BITS) | length as u32)
    }

    fn length(self) -> usize {
        (self.0 & ((1 << Self::LENGTH_BITS) - 1)) as usize
    }

    fn offset(self) -> usize {
        (self.0 >> Self::LENGTH_BITS) as usize
    }
}

/// A run reaching this far is taken without pricing the positions it covers.
const NICE_MATCH_LENGTH: usize = MAX_ENCODER_MATCH_LENGTH;

/// From here a fresh match needs one more byte, so three-byte matches stop.
const LONGER_FRESH_OFFSET: usize = 0x2000;

/// How many chain candidates to try for a three-byte match the tree cannot report.
const THREE_BYTE_CANDIDATES: usize = 16;

fn collect_match_lists(
    input: &[u8],
    start: usize,
    end: usize,
    options: EncodeOptions,
) -> MatchLists {
    let allowance = Allowance::default();
    // Slots only have to outlive the furthest match accepted.
    let window = options.max_match_distance.saturating_add(1).min(end.max(1));
    let mut tree = match_finder::TreeMatchFinder::with_allowance(window, &allowance)
        .expect("unlimited finder allocation");
    // The chain only offers three-byte matches nearer than LONGER_FRESH_OFFSET.
    let near = window.min(LONGER_FRESH_OFFSET);
    let mut chain = Rar20MatchFinder::for_reach(near, near);
    let mut found: Buffer<(u32, u32)> = Buffer::new(&allowance);
    let candidates = options.max_match_candidates;
    let mut lists = MatchLists {
        counts: Vec::with_capacity(end - start),
        // Reserved whole: growing by doubling would hold the old list and its
        // copy at once, half again the list's size.
        runs: Vec::with_capacity((end - start) * runs_per_position(options)),
    };
    for pos in 0..end {
        let max_offset = pos.min(options.max_match_distance);
        let max_length = (end - pos).min(MAX_ENCODER_MATCH_LENGTH);
        found.clear();
        // Inserting into the tree is a search, so history positions search too.
        if max_length >= 4 && candidates != 0 {
            tree.matches(input, pos, max_length, max_offset, candidates, &mut found)
                .expect("unlimited match allocation");
        }
        if pos >= start {
            let before = lists.runs.len();
            let nearest_tree = found
                .first()
                .map_or(usize::MAX, |&(_, offset)| offset as usize);
            if candidates != 0 && max_length >= 3 {
                if let Some(offset) = nearest_three_byte_match(
                    input,
                    pos,
                    &chain,
                    max_offset
                        .min(nearest_tree - 1)
                        .min(LONGER_FRESH_OFFSET - 1),
                ) {
                    lists.runs.push(FoundMatch::new(3, offset));
                }
            }
            lists.runs.extend(
                found
                    .iter()
                    .map(|&(length, offset)| (length as usize, offset as usize))
                    .filter(|&(length, offset)| {
                        offset <= MAX_ENCODER_MATCH_OFFSET
                            && length >= 3 + match_length_adjustment(offset)
                    })
                    .map(|(length, offset)| FoundMatch::new(length, offset)),
            );
            debug_assert!(lists.runs.len() - before <= usize::from(u8::MAX));
            lists.counts.push((lists.runs.len() - before) as u8);
        }
        chain.insert(input, pos);
    }
    lists
}

fn nearest_three_byte_match(
    input: &[u8],
    pos: usize,
    chain: &Rar20MatchFinder,
    max_offset: usize,
) -> Option<usize> {
    let mut candidate = chain.first(input, pos);
    for _ in 0..THREE_BYTE_CANDIDATES {
        if candidate == match_finder::NO_POSITION || pos - candidate > max_offset {
            return None;
        }
        if input[candidate..candidate + 3] == input[pos..pos + 3] {
            return Some(pos - candidate);
        }
        candidate = chain.previous(candidate);
    }
    None
}

/// Parse the member by shortest path, priced by the previous pass's tables.
///
/// The greedy parse commits to a match the moment it finds one, with a two
/// position lazy check as its only way out. This asks instead what the cheapest
/// route to the end of the member is, so a match that looks good on its own can
/// lose to one that leaves the positions after it cheaper.
///
/// One approximation. The four recent offsets depend on the route taken, and
/// carrying every reachable rep state would multiply the search out of reach.
/// Each position keeps the rep list of the cheapest route that reached it,
/// which is what LZMA's optimal parser does with the same justification.
fn encode_tokens_optimal(
    input: &[u8],
    start: usize,
    end: usize,
    matches: &MatchLists,
    cost_model: &CostModel<'_>,
) -> Vec<EncodeToken> {
    let span = end - start;
    let mut ahead = [Reached::UNREACHED; REACHED_RING];
    // The edge chosen into each position; the walk back reads only these. The
    // repeat stands in for "no edge yet", since every reached position replaces it.
    let mut steps = vec![EncodeToken::RepeatLast; span + 1];
    let mut lengths = Vec::new();
    let mut next_run = 0usize;
    // Positions inside a match long enough to take outright relax nothing.
    let mut committed_through = 0usize;
    let mut pairs = PairTable::new(input, start);
    let prices = EdgePrices::new(cost_model);
    debug_assert_eq!(
        matches.counts.len(),
        span,
        "lists collected for another buffer"
    );
    // A block starts with no recent offsets, which UNREACHED already holds.
    ahead[0].cost = 0;

    for index in 0..span {
        // Every position is reachable through the one-byte literal edge.
        let runs = &matches.runs[next_run..next_run + usize::from(matches.counts[index])];
        next_run += runs.len();
        // Settled once read, so its slot is free for the position a ring ahead.
        let reached = std::mem::replace(&mut ahead[index % REACHED_RING], Reached::UNREACHED);
        if index < committed_through {
            continue;
        }
        let pos = start + index;
        let here = reached.cost;
        let node_reps = reached.reps.map(|offset| offset as usize);
        let cap = (end - pos).min(MAX_ENCODER_MATCH_LENGTH);
        let nice = NICE_MATCH_LENGTH.min(cap);

        let mut relax = |next: usize, price: u64, what: EncodeToken, next_reps: [usize; 4]| {
            // Literal, fresh, old-offset and short-match edges all end within span.
            let node = &mut ahead[next % REACHED_RING];
            if here + price < node.cost {
                node.cost = here + price;
                node.reps = next_reps.map(|offset| offset as u32);
                steps[next] = what;
            }
        };

        relax(
            index + 1,
            cost_model.literal_bits(input, pos, 1) as u64,
            EncodeToken::Literal(input[pos]),
            node_reps,
        );

        // Only an edge actually relaxed can be committed to.
        let mut longest = 0usize;
        // Shorter lengths are left to the nearer run before, assuming a nearer offset is not dearer.
        let mut covered = 2usize;
        for &run in runs {
            let (reach, offset) = (run.length().min(cap), run.offset());
            let mut pushed = node_reps;
            push_old_offset(&mut pushed, offset);
            let adjustment = match_length_adjustment(offset);
            let fresh = &prices.fresh[adjustment];
            let offset_price = prices.offsets[offset_slot_index(offset)];
            candidate_lengths(reach, adjustment, &mut lengths);
            for &length in lengths.iter().filter(|&&length| length > covered) {
                if let Some(price) = fresh[length] {
                    relax(
                        index + length,
                        u64::from(price + offset_price),
                        EncodeToken::fresh(length, offset),
                        pushed,
                    );
                    longest = longest.max(length);
                }
            }
            covered = reach;
        }

        for (rep_index, &offset) in node_reps.iter().enumerate() {
            let reach = match_run_length(input, pos, offset, cap);
            if reach < 3 {
                continue;
            }
            let mut pushed = node_reps;
            push_old_offset(&mut pushed, offset);
            let old = &prices.old[rep_index][old_length_adjustment(offset)];
            candidate_lengths(reach, match_length_adjustment(offset), &mut lengths);
            for &length in &lengths {
                if let Some(price) = old[length] {
                    relax(
                        index + length,
                        u64::from(price),
                        EncodeToken::old_offset(rep_index, length, offset),
                        pushed,
                    );
                    longest = longest.max(length);
                }
            }
        }

        pairs.advance(input, pos);
        if let Some(SelectedMatch::ShortOffset { offset }) = pairs.nearest(input, pos, end) {
            let slot = short_slot_index(offset);
            let price = usize::from(cost_model.main[261 + slot]) + usize::from(SHORT_BITS[slot]);
            let mut pushed = node_reps;
            push_old_offset(&mut pushed, offset);
            relax(
                index + 2,
                price as u64,
                EncodeToken::short_offset(offset),
                pushed,
            );
        }

        if longest >= nice {
            committed_through = index + longest;
        }
    }

    // The route fills `steps` from the back: each write lands at or past
    // the position just read, which the walk never reads again.
    let mut first = span + 1;
    let mut at = span;
    while at > 0 {
        let what = steps[at];
        first -= 1;
        steps[first] = what;
        at -= what.parsed_length();
    }
    steps.copy_within(first.., 0);
    steps.truncate(span + 1 - first);
    steps
}

/// Positions the parse keeps cost and recent offsets for: no edge reaches further ahead.
const REACHED_RING: usize = (MAX_ENCODER_MATCH_LENGTH + 1).next_power_of_two();

/// The cheapest route into a position not yet parsed.
#[derive(Debug, Clone, Copy)]
struct Reached {
    cost: u64,
    reps: [u32; 4],
}

impl Reached {
    const UNREACHED: Self = Self {
        cost: u64::MAX / 4,
        reps: [0; 4],
    };
}

/// How far the bytes at `pos` repeat the bytes `offset` back, up to `cap`.
fn match_run_length(input: &[u8], pos: usize, offset: usize, cap: usize) -> usize {
    if offset == 0 {
        return 0;
    }
    let mut length = 0;
    while length < cap && input[pos + length] == input[pos - offset + length] {
        length += 1;
    }
    length
}

fn encode_tokens_with_progress(
    combined: &[u8],
    start: usize,
    options: EncodeOptions,
    cost_model: Option<&CostModel>,
    matches: Option<&MatchLists>,
    mut progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Vec<EncodeToken>> {
    if let (Some(cost_model), Some(matches)) = (cost_model, matches) {
        return Ok(encode_tokens_optimal(
            combined,
            start,
            combined.len(),
            matches,
            cost_model,
        ));
    }
    let mut tokens = Vec::new();
    let mut finder = match matches {
        Some(lists) => FreshMatches::Listed(ListCursor::new(lists, start)),
        None => {
            // No match reaches past the dictionary, so the finder need not either.
            let reach = options.max_match_distance.max(1).min(combined.len());
            let mut finder = Rar20MatchFinder::for_reach(reach, reach);
            for history_pos in 0..start {
                finder.insert(combined, history_pos);
            }
            FreshMatches::Chain(finder)
        }
    };
    let mut pairs = PairTable::new(combined, start);
    let mut literal_totals = LiteralTotals::default();
    // A lazy look ahead prices a whole match from each position it tries.
    let priced_reach = options
        .lazy_lookahead
        .max(1)
        .saturating_add(MAX_ENCODER_MATCH_LENGTH);

    let mut pos = start;
    let end = combined.len();
    // A block starts with no recent offsets and nothing to repeat.
    let mut last_match = None;
    let mut old_offsets = [0; 4];
    let mut next_report = 0usize;
    while pos < end {
        if let Some(&model) = cost_model {
            literal_totals.cover(model, combined, pos, priced_reach);
        }
        let priced = cost_model.map(|model| model.with_literal_totals(&literal_totals));
        let cost_model = priced.as_ref();
        pairs.advance(combined, pos);
        let search = SearchContext {
            input: combined,
            end,
            finder: &finder,
            pairs: &pairs,
            options,
            old_offsets: &old_offsets,
            cost_model,
        };
        if let Some(selected) = select_match(&search, pos) {
            if should_lazy_emit_literal(pos, selected, &search) {
                tokens.push(EncodeToken::Literal(combined[pos]));
                finder.insert(combined, pos);
                pos += 1;
                continue;
            }
            let (length, offset) = match selected {
                SelectedMatch::Fresh { length, offset } => {
                    if last_match == Some((length, offset)) {
                        tokens.push(EncodeToken::RepeatLast);
                    } else {
                        tokens.push(EncodeToken::fresh(length, offset));
                        last_match = Some((length, offset));
                    }
                    (length, offset)
                }
                SelectedMatch::OldOffset {
                    index,
                    length,
                    offset,
                } => {
                    if last_match == Some((length, offset)) {
                        tokens.push(EncodeToken::RepeatLast);
                    } else {
                        tokens.push(EncodeToken::old_offset(index, length, offset));
                        last_match = Some((length, offset));
                    }
                    (length, offset)
                }
                SelectedMatch::ShortOffset { offset } => {
                    let length = 2;
                    tokens.push(EncodeToken::short_offset(offset));
                    last_match = Some((length, offset));
                    (length, offset)
                }
            };
            push_old_offset(&mut old_offsets, offset);
            for history_pos in pos..pos + length {
                finder.insert(combined, history_pos);
            }
            pos += length;
        } else {
            tokens.push(EncodeToken::Literal(combined[pos]));
            finder.insert(combined, pos);
            pos += 1;
        }
        let consumed = pos - start;
        if consumed >= next_report {
            if progress
                .as_deref_mut()
                .is_some_and(|report| !report(consumed))
            {
                return Err(Error::Cancelled);
            }
            next_report = consumed.saturating_add(1024 * 1024);
        }
    }
    if progress.is_some_and(|report| !report(end - start)) {
        return Err(Error::Cancelled);
    }
    Ok(tokens)
}

/// Stand-in price for a symbol the current table has no code for.
const ABSENT_SYMBOL_BITS: usize = 15;

#[derive(Debug, Clone, Copy)]
struct CostModel<'a> {
    main: &'a [u8],
    offsets: &'a [u8],
    lengths: &'a [u8],
    /// Running literal totals, so pricing a span is two lookups, not a loop.
    literal_totals: Option<&'a LiteralTotals>,
    cheapest_fresh_length: usize,
}

impl<'a> CostModel<'a> {
    fn new(table_lengths: &'a [u8; TABLE_COUNT]) -> Self {
        let main = &table_lengths[..MAIN_COUNT];
        let cheapest_fresh_length = (0..LENGTH_COUNT)
            .map(|slot| usize::from(main[270 + slot]) + usize::from(LENGTH_BITS[slot]))
            .min()
            .unwrap_or(0);
        Self {
            main,
            offsets: &table_lengths[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT],
            lengths: &table_lengths[MAIN_COUNT + OFFSET_COUNT..TABLE_COUNT],
            literal_totals: None,
            cheapest_fresh_length,
        }
    }

    fn with_literal_totals<'b>(self, totals: &'b LiteralTotals) -> CostModel<'b>
    where
        'a: 'b,
    {
        CostModel {
            literal_totals: Some(totals),
            ..self
        }
    }

    fn literal_price(self, byte: u8) -> usize {
        match self.main[usize::from(byte)] {
            0 => ABSENT_SYMBOL_BITS,
            bits => usize::from(bits),
        }
    }

    /// A candidate shorter than this cannot save `bits`, so one byte rules it out.
    fn shortest_saving_length(
        self,
        input: &[u8],
        pos: usize,
        bits: usize,
        max_length: usize,
    ) -> Option<usize> {
        let Some(totals) = self.literal_totals else {
            return (1..=max_length).find(|&length| self.literal_bits(input, pos, length) >= bits);
        };
        totals.shortest_reaching(pos, bits, max_length)
    }

    fn selected_cost(self, selected: SelectedMatch) -> Option<usize> {
        match selected {
            SelectedMatch::Fresh { length, offset } => {
                let encoded_length = length.checked_sub(match_length_adjustment(offset))?;
                let (length_slot, _) = length_slot_for_match(encoded_length).ok()?;
                let (offset_slot, _) = offset_slot_for_match(offset).ok()?;
                Some(
                    usize::from(self.main[270 + length_slot])
                        + usize::from(LENGTH_BITS[length_slot])
                        + usize::from(self.offsets[offset_slot])
                        + usize::from(OFFSET_BITS[offset_slot]),
                )
            }
            SelectedMatch::OldOffset {
                index,
                length,
                offset,
            } => {
                let (length_slot, _) = old_length_slot_for_match(length, offset).ok()?;
                Some(
                    usize::from(self.main[257 + index])
                        + usize::from(self.lengths[length_slot])
                        + usize::from(LENGTH_BITS[length_slot]),
                )
            }
            SelectedMatch::ShortOffset { offset } => {
                let (slot, _) = short_slot_for_match(offset).ok()?;
                Some(usize::from(self.main[261 + slot]) + usize::from(SHORT_BITS[slot]))
            }
        }
    }

    /// What these bytes cost spelled out one literal at a time, in bits.
    ///
    /// A symbol the previous pass never emitted as a literal has no code, so it
    /// cannot be spelled that way at all. Price it high rather than free.
    fn literal_bits(self, input: &[u8], pos: usize, length: usize) -> usize {
        let end = (pos + length).min(input.len());
        if let Some(totals) = self.literal_totals {
            return totals.between(pos, end);
        }
        input[pos..end]
            .iter()
            .map(|&byte| self.literal_price(byte))
            .sum()
    }

    /// Bits saved by taking this match instead of the literals it covers.
    ///
    /// The literals are priced from the table rather than assumed to be eight
    /// bits each. On text they run nearer four, so a flat eight overstates what
    /// every match is worth by around half.
    fn selected_score(self, selected: SelectedMatch, input: &[u8], pos: usize) -> Option<isize> {
        let cost = self.selected_cost(selected)?;
        let saved = self.literal_bits(input, pos, selected.length());
        Some(saved as isize - cost as isize)
    }
}

/// How far ahead each rebuild prices.
const LITERAL_TOTALS_SPAN: usize = 64 * 1024;

/// Totals over the stretch ahead of the parse only, since no span priced reaches further.
#[derive(Debug, Default)]
struct LiteralTotals {
    base: usize,
    totals: Vec<u32>,
}

impl LiteralTotals {
    /// Rebuilds only when the parse has run past what was priced.
    fn cover(&mut self, model: CostModel<'_>, input: &[u8], pos: usize, reach: usize) {
        let want = pos.saturating_add(reach).min(input.len());
        if pos >= self.base && want - self.base < self.totals.len() {
            return;
        }
        let end = pos
            .saturating_add(reach.max(LITERAL_TOTALS_SPAN))
            .min(input.len());
        self.base = pos;
        self.totals.clear();
        // Totals wrap past a few hundred MiB; a span is at most a match, so differences stay exact.
        let mut total = 0u32;
        self.totals.push(total);
        for &byte in &input[pos..end] {
            total = total.wrapping_add(model.literal_price(byte) as u32);
            self.totals.push(total);
        }
    }

    fn between(&self, pos: usize, end: usize) -> usize {
        self.totals[end - self.base].wrapping_sub(self.totals[pos - self.base]) as usize
    }

    /// Totals only rise along a span, so a binary search finds the first length reaching `bits`.
    fn shortest_reaching(&self, pos: usize, bits: usize, max_length: usize) -> Option<usize> {
        let at = pos - self.base;
        let base = self.totals[at];
        let span = &self.totals[at + 1..=at + max_length];
        let below = span.partition_point(|&total| (total.wrapping_sub(base) as usize) < bits);
        (below < max_length).then_some(below + 1)
    }
}

#[derive(Debug, Clone, Copy)]
enum SelectedMatch {
    Fresh {
        length: usize,
        offset: usize,
    },
    OldOffset {
        index: usize,
        length: usize,
        offset: usize,
    },
    ShortOffset {
        offset: usize,
    },
}

impl SelectedMatch {
    fn length(self) -> usize {
        match self {
            SelectedMatch::Fresh { length, .. } | SelectedMatch::OldOffset { length, .. } => length,
            SelectedMatch::ShortOffset { .. } => 2,
        }
    }

    fn score(self) -> isize {
        let length_score = self.length() as isize * 8;
        let cost = match self {
            SelectedMatch::OldOffset { .. } | SelectedMatch::ShortOffset { .. } => 4,
            SelectedMatch::Fresh { offset, .. } => 8 + OFFSET_BITS[offset_slot_index(offset)],
        };
        length_score - isize::from(cost)
    }
}

fn select_match(context: &SearchContext<'_>, pos: usize) -> Option<SelectedMatch> {
    let SearchContext {
        input,
        end,
        finder,
        pairs,
        options,
        old_offsets,
        cost_model,
    } = *context;
    let fresh = best_match(input, pos, end, finder, options, cost_model);
    let old = best_old_offset_match(input, pos, end, old_offsets, cost_model);
    if let Some(cost_model) = cost_model {
        return [
            fresh.map(|(length, offset)| SelectedMatch::Fresh { length, offset }),
            old.map(|(index, length, offset)| SelectedMatch::OldOffset {
                index,
                length,
                offset,
            }),
            pairs.nearest(input, pos, end),
        ]
        .into_iter()
        .flatten()
        .max_by_key(|&selected| {
            (
                cost_model
                    .selected_score(selected, input, pos)
                    .unwrap_or(isize::MIN),
                selected.length(),
            )
        });
    }

    match (fresh, old) {
        (Some((fresh_length, _)), Some((index, old_length, old_offset)))
            if old_length + 1 >= fresh_length =>
        {
            Some(SelectedMatch::OldOffset {
                index,
                length: old_length,
                offset: old_offset,
            })
        }
        (Some((length, offset)), _) => Some(SelectedMatch::Fresh { length, offset }),
        (None, Some((index, length, offset))) => Some(SelectedMatch::OldOffset {
            index,
            length,
            offset,
        }),
        (None, None) => pairs.nearest(input, pos, end),
    }
}

#[derive(Clone, Copy)]
struct SearchContext<'a> {
    input: &'a [u8],
    end: usize,
    finder: &'a FreshMatches<'a>,
    pairs: &'a PairTable,
    options: EncodeOptions,
    old_offsets: &'a [usize; 4],
    cost_model: Option<&'a CostModel<'a>>,
}

fn should_lazy_emit_literal(
    pos: usize,
    current: SelectedMatch,
    context: &SearchContext<'_>,
) -> bool {
    if !context.options.lazy_matching {
        return false;
    }
    let lookahead = context.options.lazy_lookahead.max(1);
    (1..=lookahead)
        .take_while(|offset| pos + offset < context.end)
        .any(|offset| {
            select_match(context, pos + offset).is_some_and(|next| {
                let current_score = context
                    .cost_model
                    .and_then(|cost_model| cost_model.selected_score(current, context.input, pos))
                    .unwrap_or_else(|| current.score());
                let next_score = context
                    .cost_model
                    .and_then(|cost_model| {
                        cost_model.selected_score(next, context.input, pos + offset)
                    })
                    .unwrap_or_else(|| next.score());
                let skipped_literal_score = context
                    .cost_model
                    .map_or(offset as isize * 8, |cost_model| {
                        cost_model.literal_bits(context.input, pos, offset) as isize
                    });
                next_score > current_score + skipped_literal_score
            })
        })
}

/// Lists collected for the shortest-path parse spare its greedy seed a search of its own.
enum FreshMatches<'a> {
    Chain(Rar20MatchFinder),
    Listed(ListCursor<'a>),
}

impl FreshMatches<'_> {
    /// Takes positions in order, each once, from the block's start.
    fn insert(&mut self, input: &[u8], pos: usize) {
        match self {
            Self::Chain(finder) => finder.insert(input, pos),
            Self::Listed(cursor) => cursor.step(pos),
        }
    }
}

struct ListCursor<'a> {
    lists: &'a MatchLists,
    start: usize,
    inserted: usize,
    next_run: usize,
}

impl<'a> ListCursor<'a> {
    fn new(lists: &'a MatchLists, start: usize) -> Self {
        Self {
            lists,
            start,
            inserted: 0,
            next_run: 0,
        }
    }

    fn step(&mut self, pos: usize) {
        debug_assert_eq!(
            pos,
            self.start + self.inserted,
            "list positions taken out of order"
        );
        self.next_run += usize::from(self.lists.counts[self.inserted]);
        self.inserted += 1;
    }

    /// The last run at a position is its longest, at the nearest offset reaching it.
    fn longest(&self, pos: usize) -> Option<(usize, usize)> {
        let counts = &self.lists.counts[self.inserted..];
        let ahead = pos - (self.start + self.inserted);
        let first = self.next_run
            + counts[..ahead]
                .iter()
                .map(|&count| usize::from(count))
                .sum::<usize>();
        let count = usize::from(counts[ahead]);
        (count != 0).then(|| {
            let found = self.lists.runs[first + count - 1];
            (found.length(), found.offset())
        })
    }
}

fn best_match(
    input: &[u8],
    pos: usize,
    end: usize,
    finder: &FreshMatches<'_>,
    options: EncodeOptions,
    cost_model: Option<&CostModel<'_>>,
) -> Option<(usize, usize)> {
    let finder = match finder {
        FreshMatches::Chain(finder) => finder,
        FreshMatches::Listed(cursor) => {
            debug_assert!(cost_model.is_none(), "listed matches are not priced");
            return cursor.longest(pos);
        }
    };
    let max_offset = pos.min(options.max_match_distance);
    let max_length = (end - pos).min(MAX_ENCODER_MATCH_LENGTH);
    if options.max_match_candidates == 0 || max_offset == 0 || max_length < 3 {
        return None;
    }
    let mut rule = FreshMatchRule {
        input,
        pos,
        max_length,
        cost_model,
        prefix: &input[pos..pos + 3],
        best: None,
        best_score: isize::MIN,
        reach_cache: PricedReach {
            offsets: 0..0,
            score: isize::MIN,
            length: 0,
        },
    };
    match_finder::walk_chain(
        input,
        pos,
        finder.first(input, pos),
        max_length,
        max_offset,
        options.max_match_candidates,
        |candidate| finder.previous(candidate),
        &mut rule,
    )
    .unwrap_or_else(|never| match never {});
    rule.best
}

struct FreshMatchRule<'a, 'model> {
    input: &'a [u8],
    pos: usize,
    max_length: usize,
    cost_model: Option<&'a CostModel<'model>>,
    prefix: &'a [u8],
    best: Option<(usize, usize)>,
    best_score: isize,
    reach_cache: PricedReach,
}

impl match_finder::ChainRule for FreshMatchRule<'_, '_> {
    type Error = std::convert::Infallible;

    #[inline]
    fn probe(&mut self, offset: usize) -> Option<usize> {
        let must_reach = match self.cost_model {
            None => self.best.map_or(0, |(length, _)| length + 1),
            Some(model) if self.best_score != isize::MIN => {
                // Offsets only grow along the chain, so one slot's threshold
                // serves every candidate until the slot or the best changes.
                if !(self.reach_cache.offsets.contains(&offset)
                    && self.reach_cache.score == self.best_score)
                {
                    self.reach_cache = priced_reach(
                        model,
                        self.input,
                        self.pos,
                        offset,
                        self.best_score,
                        self.max_length,
                    );
                }
                self.reach_cache.length
            }
            Some(_) => 0,
        };
        (must_reach > 1).then(|| must_reach - 1)
    }

    #[inline]
    fn measure(&self, candidate: usize, offset: usize) -> usize {
        if self.input[candidate..candidate + 3] != *self.prefix {
            return 0;
        }
        match_length_at_offset(self.input, self.pos, self.max_length, offset)
    }

    #[inline]
    fn consider(&mut self, length: usize, offset: usize) -> std::result::Result<bool, Self::Error> {
        if length < 3 + match_length_adjustment(offset) {
            return Ok(false);
        }
        let best_length = self.best.map_or(0, |(length, _)| length);
        let better = match self.cost_model {
            Some(model) => {
                let score = model
                    .selected_score(
                        SelectedMatch::Fresh { length, offset },
                        self.input,
                        self.pos,
                    )
                    .unwrap_or(isize::MIN);
                let better = self.best.is_none()
                    || score > self.best_score
                    || (score == self.best_score && length > best_length);
                if better {
                    self.best_score = score;
                }
                better
            }
            // The chain visits nearest matches first, so ties keep the best.
            None => length > best_length,
        };
        if better {
            self.best = Some((length, offset));
        }
        Ok(better && length == self.max_length)
    }
}

struct PricedReach {
    offsets: std::ops::Range<usize>,
    score: isize,
    length: usize,
}

/// Every offset in a slot costs the same, so one threshold covers the slot.
fn priced_reach(
    model: &CostModel<'_>,
    input: &[u8],
    pos: usize,
    offset: usize,
    best_score: isize,
    max_length: usize,
) -> PricedReach {
    let Ok((slot, _)) = offset_slot_for_match(offset) else {
        return PricedReach {
            offsets: offset..offset + 1,
            score: best_score,
            length: 0,
        };
    };
    let first = OFFSET_BASES[slot] + 1;
    let offset_cost = usize::from(model.offsets[slot]) + usize::from(OFFSET_BITS[slot]);
    let worth = best_score + (model.cheapest_fresh_length + offset_cost) as isize;
    PricedReach {
        offsets: first..first + (1usize << OFFSET_BITS[slot]),
        score: best_score,
        length: model
            .shortest_saving_length(input, pos, worth.max(0) as usize, max_length)
            .unwrap_or(usize::MAX),
    }
}

fn offset_slot_index(offset: usize) -> usize {
    offset_slot_for_match(offset)
        .map(|(slot, _)| slot)
        .unwrap_or(OFFSET_COUNT - 1)
}

fn best_old_offset_match(
    input: &[u8],
    pos: usize,
    end: usize,
    old_offsets: &[usize; 4],
    cost_model: Option<&CostModel<'_>>,
) -> Option<(usize, usize, usize)> {
    let max_length = (end - pos).min(MAX_ENCODER_MATCH_LENGTH);
    let mut best = None;
    // An old offset codes two bytes at the least.
    if max_length < 2 {
        return None;
    }
    let prefix = &input[pos..pos + 2];
    for (index, &offset) in old_offsets.iter().enumerate() {
        if offset == 0 || input[pos - offset..pos - offset + 2] != *prefix {
            continue;
        }
        let length = match_length_at_offset(input, pos, max_length, offset);
        if old_length_slot_for_match(length, offset).is_ok()
            && is_better_old_offset_match(cost_model, input, pos, index, length, offset, best)
        {
            best = Some((index, length, offset));
        }
    }
    best
}

fn is_better_old_offset_match(
    cost_model: Option<&CostModel<'_>>,
    input: &[u8],
    pos: usize,
    index: usize,
    length: usize,
    offset: usize,
    best: Option<(usize, usize, usize)>,
) -> bool {
    let Some((best_index, best_length, best_offset)) = best else {
        return true;
    };
    if let Some(cost_model) = cost_model {
        let candidate = SelectedMatch::OldOffset {
            index,
            length,
            offset,
        };
        let best = SelectedMatch::OldOffset {
            index: best_index,
            length: best_length,
            offset: best_offset,
        };
        let candidate_score = cost_model
            .selected_score(candidate, input, pos)
            .unwrap_or(isize::MIN);
        let best_score = cost_model
            .selected_score(best, input, pos)
            .unwrap_or(isize::MIN);
        return candidate_score > best_score
            || (candidate_score == best_score
                && (length > best_length || (length == best_length && offset < best_offset)));
    }
    length > best_length || (length == best_length && offset < best_offset)
}

const MAX_SHORT_OFFSET: usize = 256;

/// Last start of each two-byte pair, so the nearest short match is one lookup, not a scan of every offset.
struct PairTable {
    // Positions wrap past 4 GiB; a lookup re-checks the bytes it is pointed at.
    last: Vec<u32>,
    indexed_to: usize,
}

impl PairTable {
    /// Pairs further back than a short offset reaches can never match.
    fn new(input: &[u8], start: usize) -> Self {
        let mut table = Self {
            last: vec![0; 1 << 16],
            indexed_to: start.saturating_sub(MAX_SHORT_OFFSET),
        };
        table.advance(input, start);
        table
    }

    fn pair(input: &[u8], pos: usize) -> usize {
        usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]))
    }

    fn advance(&mut self, input: &[u8], pos: usize) {
        let through = pos.min(input.len().saturating_sub(1));
        for at in self.indexed_to..through {
            self.last[Self::pair(input, at)] = at as u32;
        }
        self.indexed_to = self.indexed_to.max(through);
    }

    fn nearest(&self, input: &[u8], pos: usize, end: usize) -> Option<SelectedMatch> {
        if end - pos < 2 {
            return None;
        }
        debug_assert!(
            pos >= self.indexed_to,
            "short-match lookup behind the table"
        );
        let pair = Self::pair(input, pos);
        let floor = pos.saturating_sub(MAX_SHORT_OFFSET);
        // A lazy lookahead asks about positions the table has not reached yet.
        let unindexed = (self.indexed_to.max(floor)..pos)
            .rev()
            .find(|&at| Self::pair(input, at) == pair);
        let found = unindexed.or_else(|| {
            let offset = (pos as u32).wrapping_sub(self.last[pair]) as usize;
            let at = pos.checked_sub(offset)?;
            (offset != 0 && at >= floor && Self::pair(input, at) == pair).then_some(at)
        });
        found.map(|at| SelectedMatch::ShortOffset { offset: pos - at })
    }
}

fn match_length_at_offset(input: &[u8], pos: usize, max_length: usize, offset: usize) -> usize {
    super::super::fast::match_length(input, pos, offset, max_length)
}

fn match_length_adjustment(offset: usize) -> usize {
    usize::from(offset >= LONGER_FRESH_OFFSET) + usize::from(offset >= 0x40000)
}

fn old_length_adjustment(offset: usize) -> usize {
    usize::from(offset >= 0x101) + usize::from(offset >= 0x2000) + usize::from(offset >= 0x40000)
}

fn push_old_offset(old_offsets: &mut [usize; 4], offset: usize) {
    old_offsets[3] = old_offsets[2];
    old_offsets[2] = old_offsets[1];
    old_offsets[1] = old_offsets[0];
    old_offsets[0] = offset;
}

fn length_slot_for_match(length: usize) -> Result<(usize, usize)> {
    if length < 3 {
        return Err(Error::InvalidData("RAR 2.0 match length is too short"));
    }
    if length > MAX_ENCODER_MATCH_LENGTH {
        return Err(Error::InvalidData("RAR 2.0 match length is too long"));
    }
    Ok(lz_slots::length_slot(length - 3))
}

fn old_length_slot_for_match(length: usize, offset: usize) -> Result<(usize, usize)> {
    let encoded = length
        .checked_sub(old_length_adjustment(offset))
        .ok_or(Error::InvalidData(
            "RAR 2.0 adjusted old-offset length underflows",
        ))?;
    if encoded < 2 {
        return Err(Error::InvalidData(
            "RAR 2.0 old-offset match length is too short",
        ));
    }
    let adjusted = encoded - 2;
    if adjusted > 255 {
        return Err(Error::InvalidData(
            "RAR 2.0 old-offset match length is too long",
        ));
    }
    Ok(lz_slots::length_slot(adjusted))
}

fn offset_slot_for_match(offset: usize) -> Result<(usize, usize)> {
    if offset == 0 {
        return Err(Error::InvalidData("RAR 2.0 match offset is zero"));
    }
    if offset > MAX_ENCODER_MATCH_OFFSET {
        return Err(Error::InvalidData("RAR 2.0 match offset is too large"));
    }
    Ok(lz_slots::offset_slot(offset - 1))
}

fn short_slot_for_match(offset: usize) -> Result<(usize, usize)> {
    if offset == 0 || offset > MAX_SHORT_OFFSET {
        return Err(Error::InvalidData(
            "RAR 2.0 short match offset is out of range",
        ));
    }
    Ok(lz_slots::short_slot(offset - 1))
}

fn short_slot_index(offset: usize) -> usize {
    lz_slots::short_slot(offset - 1).0
}

fn fixed_code_len(symbol_count: usize) -> u8 {
    (usize::BITS - (symbol_count - 1).leading_zeros()) as u8
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LevelToken {
    symbol: usize,
    extra_bits: u8,
    extra_value: u8,
}

impl LevelToken {
    const fn plain(symbol: usize) -> Self {
        Self {
            symbol,
            extra_bits: 0,
            extra_value: 0,
        }
    }

    const fn repeat_previous(count: usize) -> Self {
        Self {
            symbol: 16,
            extra_bits: 2,
            extra_value: (count - 3) as u8,
        }
    }

    const fn zero_run_short(count: usize) -> Self {
        Self {
            symbol: 17,
            extra_bits: 3,
            extra_value: (count - 3) as u8,
        }
    }

    const fn zero_run_long(count: usize) -> Self {
        Self {
            symbol: 18,
            extra_bits: 7,
            extra_value: (count - 11) as u8,
        }
    }
}

fn encode_table_level_tokens(lengths: &[u8; TABLE_COUNT]) -> Vec<LevelToken> {
    encode_level_tokens(lengths)
}

fn encode_level_tokens(lengths: &[u8]) -> Vec<LevelToken> {
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    let mut previous = None;
    while pos < lengths.len() {
        let value = lengths[pos];
        let mut run = 1usize;
        while pos + run < lengths.len() && lengths[pos + run] == value {
            run += 1;
        }

        if value == 0 {
            emit_zero_level_run(&mut tokens, run);
            previous = Some(0);
            pos += run;
            continue;
        }

        if previous == Some(value) && run >= 3 {
            let mut remaining = run;
            while remaining != 0 {
                let chunk = remaining.min(6);
                if chunk >= 3 {
                    tokens.push(LevelToken::repeat_previous(chunk));
                    remaining -= chunk;
                } else {
                    tokens.extend(std::iter::repeat_n(
                        LevelToken::plain(value as usize),
                        chunk,
                    ));
                    remaining = 0;
                }
            }
            pos += run;
            continue;
        }

        tokens.push(LevelToken::plain(value as usize));
        previous = Some(value);
        pos += 1;
    }
    tokens
}

fn emit_zero_level_run(tokens: &mut Vec<LevelToken>, mut run: usize) {
    while run != 0 {
        if run >= 11 {
            let mut chunk = run.min(138);
            if matches!(run - chunk, 1 | 2) {
                chunk -= 3;
            }
            tokens.push(LevelToken::zero_run_long(chunk));
            run -= chunk;
        } else if run >= 3 {
            let chunk = run.min(10);
            tokens.push(LevelToken::zero_run_short(chunk));
            run -= chunk;
        } else {
            tokens.extend(std::iter::repeat_n(LevelToken::plain(0), run));
            break;
        }
    }
}

/// Codes the level alphabet by how often each symbol is used, not by how many
/// of them appear.
///
/// A flat code charges every symbol in play the same, so a table spelled
/// mostly in a few lengths pays as if they were spread evenly.
///
/// The 19 lengths are written four bits each, hence the cap of 15.
fn level_code_lengths_for_tokens(tokens: &[LevelToken]) -> [u8; LEVEL_COUNT] {
    let mut frequencies = [0usize; LEVEL_COUNT];
    for token in tokens {
        frequencies[token.symbol] += 1;
    }
    // One symbol in play gives a code with one branch and an empty slot beside
    // it, which a strict reader rejects. Only the flat assignment pads it.
    if frequencies.iter().filter(|&&count| count != 0).count() <= 1 {
        return level_code_lengths_for_used_symbols(frequencies.map(|count| count != 0));
    }
    huffman::lengths_for_frequency_array(&frequencies, 15)
}

/// A whole member coded as one audio block.
#[cfg(test)]
fn encode_audio_member(input: &[u8], channels: usize) -> Result<Vec<u8>> {
    code_audio_block(input, channels, AudioCoder::default(), false).map(|(bits, _)| bits.finish())
}

/// The audio predictors, which a reader keeps across blocks of either kind,
/// and the channel of the next byte.
#[derive(Debug, Clone, Copy, Default)]
struct AudioCoder {
    states: [AudioState; MAX_CHANNELS],
    channel_delta: i32,
    channel: usize,
}

/// One block coded as audio. `more` ends it with the symbol that makes the
/// reader read new tables, coded for the channel that comes next.
fn code_audio_block(
    input: &[u8],
    channels: usize,
    mut coder: AudioCoder,
    more: bool,
) -> Result<(BitWriter, AudioCoder)> {
    if channels == 0 || channels > MAX_CHANNELS {
        return Err(Error::InvalidData("RAR 2.0 audio channel count is invalid"));
    }
    // A reader with fewer channels than before starts again at the first.
    if coder.channel >= channels {
        coder.channel = 0;
    }
    let first = coder.channel;
    let deltas = audio_encode(input, channels, &mut coder);
    let channel_of = |index: usize| (first + index) % channels;
    let mut levels = vec![0u8; AUDIO_COUNT * channels];
    for channel in 0..channels {
        let mut frequencies = [0usize; AUDIO_COUNT];
        for (index, &delta) in deltas.iter().enumerate() {
            if channel_of(index) == channel {
                frequencies[delta as usize] += 1;
            }
        }
        if more && channel == coder.channel {
            frequencies[256] += 1;
        }
        let channel_lengths = huffman::lengths_for_frequency_array(&frequencies, 15);
        for (symbol, len) in channel_lengths.into_iter().enumerate() {
            levels[channel * AUDIO_COUNT + symbol] = len;
        }
    }

    // The reader runs one loop over either kind of table, so audio levels take
    // the same run symbols as LZ ones.
    let level_tokens = encode_level_tokens(&levels);
    let level_lengths = level_code_lengths_for_tokens(&level_tokens);
    let level_codes = canonical_codes(&level_lengths)?;
    let mut bits = BitWriter::default();
    bits.write_bits(0b10, 2); // audio block, do not keep previous tables.
    bits.write_bits((channels - 1) as u32, 2);
    for &len in &level_lengths {
        bits.write_bits(len as u32, 4);
    }
    for token in level_tokens {
        let code = level_codes.get(token.symbol).ok_or(Error::InvalidData(
            "RAR 2.0 encoder missing audio-level Huffman code",
        ))?;
        bits.write_bits(code.code as u32, code.len);
        if token.extra_bits != 0 {
            bits.write_bits(token.extra_value as u32, token.extra_bits);
        }
    }

    let audio_codes = (0..channels)
        .map(|channel| canonical_codes(&levels[channel * AUDIO_COUNT..(channel + 1) * AUDIO_COUNT]))
        .collect::<Result<Vec<_>>>()?;
    for (index, &delta) in deltas.iter().enumerate() {
        let code = audio_codes[channel_of(index)]
            .get(delta as usize)
            .ok_or(Error::InvalidData(
                "RAR 2.0 encoder missing audio Huffman code",
            ))?;
        bits.write_bits(code.code as u32, code.len);
    }
    if more {
        let code = audio_codes[coder.channel]
            .get(256)
            .ok_or(Error::InvalidData(
                "RAR 2.0 encoder missing audio new-tables Huffman code",
            ))?;
        bits.write_bits(code.code as u32, code.len);
    }
    Ok((bits, coder))
}

fn level_code_lengths_for_used_symbols(used: [bool; LEVEL_COUNT]) -> [u8; LEVEL_COUNT] {
    let mut lengths = [0u8; LEVEL_COUNT];
    for (symbol, is_used) in used.into_iter().enumerate() {
        if is_used {
            lengths[symbol] = 1;
        }
    }
    huffman::assign_flat_complete_code(&mut lengths);
    lengths
}

fn audio_encode(input: &[u8], channels: usize, coder: &mut AudioCoder) -> Vec<u8> {
    let AudioCoder {
        states,
        channel_delta,
        channel: next_channel,
    } = coder;
    let mut deltas = Vec::with_capacity(input.len());
    for &byte in input {
        let channel = *next_channel;
        *next_channel = (channel + 1) % channels;
        let state = &mut states[channel];
        state.byte_count = state.byte_count.wrapping_add(1);
        state.d4 = state.d3;
        state.d3 = state.d2;
        state.d2 = state.last_delta - state.d1;
        state.d1 = state.last_delta;

        let predicted = 8 * state.last_char
            + state.k[0] * state.d1
            + state.k[1] * state.d2
            + state.k[2] * state.d3
            + state.k[3] * state.d4
            + state.k[4] * *channel_delta;
        let predicted = (predicted >> 3) & 0xff;
        let delta = (predicted as u8).wrapping_sub(byte);

        let d = (delta as i8 as i32) << 3;
        state.dif[0] = state.dif[0].wrapping_add(d.unsigned_abs());
        state.dif[1] = state.dif[1].wrapping_add((d - state.d1).unsigned_abs());
        state.dif[2] = state.dif[2].wrapping_add((d + state.d1).unsigned_abs());
        state.dif[3] = state.dif[3].wrapping_add((d - state.d2).unsigned_abs());
        state.dif[4] = state.dif[4].wrapping_add((d + state.d2).unsigned_abs());
        state.dif[5] = state.dif[5].wrapping_add((d - state.d3).unsigned_abs());
        state.dif[6] = state.dif[6].wrapping_add((d + state.d3).unsigned_abs());
        state.dif[7] = state.dif[7].wrapping_add((d - state.d4).unsigned_abs());
        state.dif[8] = state.dif[8].wrapping_add((d + state.d4).unsigned_abs());
        state.dif[9] = state.dif[9].wrapping_add((d - *channel_delta).unsigned_abs());
        state.dif[10] = state.dif[10].wrapping_add((d + *channel_delta).unsigned_abs());

        *channel_delta = (byte.wrapping_sub(state.last_char as u8)) as i8 as i32;
        state.last_delta = *channel_delta;
        state.last_char = byte as i32;

        if state.byte_count & 0x1f == 0 {
            let mut min_dif = state.dif[0];
            let mut num_min_dif = 0usize;
            state.dif[0] = 0;
            for diff_index in 1..state.dif.len() {
                if state.dif[diff_index] < min_dif {
                    min_dif = state.dif[diff_index];
                    num_min_dif = diff_index;
                }
                state.dif[diff_index] = 0;
            }
            match num_min_dif {
                1 if state.k[0] >= -16 => state.k[0] -= 1,
                2 if state.k[0] < 16 => state.k[0] += 1,
                3 if state.k[1] >= -16 => state.k[1] -= 1,
                4 if state.k[1] < 16 => state.k[1] += 1,
                5 if state.k[2] >= -16 => state.k[2] -= 1,
                6 if state.k[2] < 16 => state.k[2] += 1,
                7 if state.k[3] >= -16 => state.k[3] -= 1,
                8 if state.k[3] < 16 => state.k[3] += 1,
                9 if state.k[4] >= -16 => state.k[4] -= 1,
                10 if state.k[4] < 16 => state.k[4] += 1,
                _ => {}
            }
        }

        deltas.push(delta);
    }
    deltas
}

fn canonical_codes(lengths: &[u8]) -> Result<CodeTable> {
    if lengths.iter().any(|&len| len > 15) {
        return Err(Error::InvalidData("RAR 2.0 Huffman length is too large"));
    }
    CodeTable::from_lengths(lengths, &Allowance::default(), validate_huffman_counts)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "block_tests.rs"]
mod block_tests;
