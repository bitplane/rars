//! The encoder's parts as its tests call them.
use super::*;
use std::io::Write;

pub(super) fn test_links(input: &[u8]) -> ChainLinks {
    ChainLinks::build(input, 0..input.len(), input.len(), &Allowance::default())
        .expect("unlimited links allocation")
}

impl BlockSplitter {
    pub(crate) fn extends(&self, chunk: &[u8]) -> bool {
        self.extends_counted(&byte_counts(chunk), chunk.len())
    }
}

pub(crate) fn encode_lz_member_with_options_and_progress(
    data: &[u8],
    algorithm_version: u8,
    options: EncodeOptions,
    progress: &mut dyn FnMut(usize) -> bool,
) -> Result<Vec<u8>> {
    encode_lz_member_inner(data, &[], algorithm_version, options, Some(progress))
}

pub(crate) fn encode_lz_reader_to(
    reader: &mut dyn Read,
    input_size: u64,
    output: &mut dyn Write,
    algorithm_version: u8,
    options: EncodeOptions,
    block_size: usize,
    progress: Option<&mut dyn FnMut(u64) -> bool>,
) -> crate::Result<()> {
    reader_to_with_allowance(
        reader,
        input_size,
        output,
        algorithm_version,
        options,
        block_size,
        progress,
        &Allowance::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reader_to_with_allowance(
    reader: &mut dyn Read,
    input_size: u64,
    output: &mut dyn Write,
    algorithm_version: u8,
    options: EncodeOptions,
    block_size: usize,
    mut progress: Option<&mut dyn FnMut(u64) -> bool>,
    allowance: &Allowance,
) -> crate::Result<()> {
    if block_size == 0 {
        return Err(crate::Error::InvalidHeader(
            "RAR 5 streaming block size is zero",
        ));
    }
    let block_size = block_size.min(MAX_COMPRESSED_BLOCK_OUTPUT);
    let mut history = Buffer::new(allowance);
    let mut chunk = Buffer::filled(input_size.min(block_size as u64) as usize, 0u8, allowance)?;
    let mut block = Buffer::new(allowance);
    let mut remaining = input_size;
    let mut completed = 0u64;
    let mut held: Option<Buffer<u8>> = None;
    while remaining != 0 || held.is_some() {
        // One chunk, then further chunks while the data is not moving, which is
        // the cut [`BlockSplitter`] makes for the other two writers. Deciding
        // needs the chunk in hand, so the one that ends a block is held over.
        let mut splitter = BlockSplitter::new();
        block.clear();
        match held.take() {
            Some(first) => block.extend_from_slice(&first)?,
            None => {
                let wanted = usize::try_from(remaining.min(block_size as u64))
                    .map_err(|_| crate::Error::InvalidHeader("RAR 5 block size overflows usize"))?;
                reader.read_exact(&mut chunk[..wanted])?;
                remaining -= wanted as u64;
                block.extend_from_slice(&chunk[..wanted])?;
            }
        }
        splitter.accept(&block);
        while remaining != 0 {
            let wanted = usize::try_from(remaining.min(block_size as u64))
                .map_err(|_| crate::Error::InvalidHeader("RAR 5 block size overflows usize"))?;
            reader.read_exact(&mut chunk[..wanted])?;
            remaining -= wanted as u64;
            if !splitter.try_extend(&chunk[..wanted]) {
                held = Some(Buffer::copied(&chunk[..wanted], allowance)?);
                break;
            }
            block.extend_from_slice(&chunk[..wanted])?;
        }
        let (window, start) = member_window_with_allowance(&block, &history, options, allowance)?;
        let packed = encode_lz_block_with_allowance(
            &window,
            start..window.len(),
            MemberSearch::Fresh,
            &[],
            remaining == 0 && held.is_none(),
            &BlockCoding::new(algorithm_version, options, allowance),
            None,
        )?;
        drop(window);
        output.write_all(&packed)?;
        history.remember(&block, options.max_match_distance)?;
        completed += block.len() as u64;
        if progress
            .as_deref_mut()
            .is_some_and(|report| !report(completed))
        {
            return Err(crate::Error::Cancelled);
        }
    }
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(crate::Error::InvalidHeader(
            "entry source size changed while compressing",
        ));
    }
    Ok(())
}

pub(crate) fn encode_lz_streaming_block(
    data: &[u8],
    history: &[u8],
    algorithm_version: u8,
    options: EncodeOptions,
    is_last: bool,
) -> Result<Vec<u8>> {
    encode_lz_block(
        data,
        history,
        algorithm_version,
        &[],
        options,
        is_last,
        None,
    )
}

/// Encode adjacent streaming blocks with one match finder seeded with the
/// history, chosen as [`searches_tree`] chooses for a member.
pub(crate) fn encode_lz_streaming_blocks(
    data: &[u8],
    history: &[u8],
    blocks: &[(usize, bool)],
    algorithm_version: u8,
    options: EncodeOptions,
    block_done: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Vec<Vec<u8>>> {
    streaming_blocks_with_allowance(
        data,
        history,
        blocks,
        algorithm_version,
        options,
        block_done,
        &Allowance::default(),
    )
    .map(|outputs| outputs.into_iter().map(Buffer::into_vec).collect())
}

pub(crate) fn streaming_blocks_with_allowance(
    data: &[u8],
    history: &[u8],
    blocks: &[(usize, bool)],
    algorithm_version: u8,
    options: EncodeOptions,
    block_done: Option<&mut dyn FnMut(usize) -> bool>,
    allowance: &Allowance,
) -> Result<Buffer<Buffer<u8>>> {
    streaming_blocks_with_records(
        data,
        history,
        blocks,
        None,
        &BlockCoding::new(algorithm_version, options, allowance),
        block_done,
    )
}

/// [`streaming_blocks_with_allowance`] over bytes already filtered in place by
/// [`filter_streaming_blocks_in_place`], whose records these are, one list to
/// a block. `history` is the window the decoder will hold, so it is filtered
/// wherever the runs before were.
pub(crate) fn streaming_blocks_with_records(
    data: &[u8],
    history: &[u8],
    blocks: &[(usize, bool)],
    records: Option<&[Buffer<EncodeFilter>]>,
    coding: &BlockCoding<'_>,
    block_done: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Buffer<Buffer<u8>>> {
    // Refuse bad ranges before the window is allocated, as a caller's budget
    // would otherwise report the allocation instead.
    check_streaming_blocks(data.len(), blocks, records)?;
    let (combined, start) =
        member_window_with_allowance(data, history, coding.options, coding.allowance)?;
    streaming_blocks_in_window(&combined, start, blocks, records, coding, block_done)
}

/// [`streaming_blocks_handing_on`] for a run that takes no tree and hands
/// none on.
pub(crate) fn streaming_blocks_in_window(
    window: &[u8],
    start: usize,
    blocks: &[(usize, bool)],
    records: Option<&[Buffer<EncodeFilter>]>,
    coding: &BlockCoding<'_>,
    block_done: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Buffer<Buffer<u8>>> {
    streaming_blocks_handing_on(
        window, start, 0, None, false, blocks, records, coding, block_done,
    )
    .map(|(blocks, _)| blocks)
}

thread_local! {
    /// How many handed-on trees this thread's runs have parsed on.
    pub(super) static ADOPTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many handed-on trees runs on this thread have parsed on.
pub(crate) fn adopted_trees() -> usize {
    ADOPTED.get()
}

/// Applies `filters` to a copy of `data`, returning the transformed bytes and
/// the records that describe them.
pub(crate) fn filtered_lz_member(
    data: &[u8],
    filters: &[crate::FilterSpec],
) -> Result<(Vec<u8>, Vec<EncodeFilter>)> {
    filtered_member_with_allowance(data, filters, &Allowance::default())
        .map(|(data, records)| (data.into_vec(), records.into_vec()))
}

impl OptimalCollector {
    pub(super) fn new(combined: &[u8], start: usize, options: EncodeOptions) -> Self {
        Self::with_allowance(combined, start, options, &Allowance::default())
            .expect("unlimited collector allocation")
    }
}

/// One block, with its own history and its own finder, where the member path
/// shares a finder across blocks.
pub(super) fn encode_lz_block(
    data: &[u8],
    history: &[u8],
    algorithm_version: u8,
    initial_filters: &[EncodeFilter],
    options: EncodeOptions,
    is_last: bool,
    progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Vec<u8>> {
    let (combined, start) =
        member_window_with_allowance(data, history, options, &Allowance::default())?;
    encode_lz_block_in_window(
        &combined,
        start..combined.len(),
        MemberSearch::Fresh,
        algorithm_version,
        initial_filters,
        options,
        is_last,
        progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_lz_block_in_window(
    combined: &[u8],
    block: std::ops::Range<usize>,
    search: MemberSearch<'_>,
    algorithm_version: u8,
    initial_filters: &[EncodeFilter],
    options: EncodeOptions,
    is_last: bool,
    progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Vec<u8>> {
    let allowance = match &search {
        MemberSearch::Fresh | MemberSearch::Lazy(_) => Allowance::default(),
        MemberSearch::Optimal(collector) => match &collector.finder {
            CollectorFinder::Packed(finder) => finder.allowance(),
            CollectorFinder::Tree(finder, _) => finder.allowance(),
            CollectorFinder::Chains(finder) => finder.allowance(),
        },
    };
    encode_lz_block_with_allowance(
        combined,
        block,
        search,
        initial_filters,
        is_last,
        &BlockCoding::new(algorithm_version, options, &allowance),
        progress,
    )
    .map(Buffer::into_vec)
}

pub(super) fn encode_token_block(
    tokens: &[EncodeToken],
    algorithm_version: u8,
    distance_size: usize,
    is_last: bool,
) -> Result<Vec<u8>> {
    encode_token_block_with_allowance(
        tokens,
        algorithm_version,
        distance_size,
        is_last,
        &Allowance::default(),
    )
    .map(Buffer::into_vec)
}

pub(super) fn table_lengths_for_tokens(
    tokens: &[EncodeToken],
    distance_size: usize,
) -> Result<OwnedLengths> {
    table_lengths_with_filters(tokens, &[], distance_size)
}

pub(super) fn table_lengths_with_filters(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    distance_size: usize,
) -> Result<OwnedLengths> {
    table_lengths_with_allowance(tokens, filters, distance_size, &Allowance::default())
}

pub(super) fn table_lengths_with_allowance(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    distance_size: usize,
    allowance: &Allowance,
) -> Result<OwnedLengths> {
    stream_lengths_and_bits(tokens.iter().copied(), filters, distance_size, allowance)
        .map(|(lengths, _)| lengths)
}

/// The count [`lengths_and_payload_bits`] takes from the symbol frequencies,
/// by walking the tokens and pricing each.
pub(super) fn token_stream_bits(
    tokens: &[EncodeToken],
    filters: &[EncodeFilter],
    lengths: &OwnedLengths,
    distance_size: usize,
) -> Result<usize> {
    let version = u8::from(distance_size == DISTANCE_TABLE_SIZE_70);
    let allowance = lengths.main.allowance();
    let (_, mut bits) = encode_table_slices(lengths.slices(), version, &allowance)?;
    let prices = TokenPrices {
        lengths: lengths.slices(),
    };
    let mut state = EncoderMatchState::default();
    for &filter in filters {
        let mut writer = BitWriter::with_allowance(&allowance);
        try_write_filter(&mut writer, filter)?;
        bits += usize::from(lengths.main[256]) + writer.bit_len();
    }
    for &token in tokens {
        match token {
            EncodeToken::Literal(byte) => bits += prices.literal(byte),
            EncodeToken::Match { length, distance } => {
                bits += prices.match_cost(&state, length, distance, distance_size)?;
                state.remember(length, distance);
            }
            EncodeToken::Filter(_) => unreachable!("filters are passed separately"),
        }
    }
    Ok(bits)
}

impl TokenPrices<'_> {
    pub(super) fn match_cost(
        &self,
        state: &EncoderMatchState,
        length: usize,
        distance: usize,
        distance_size: usize,
    ) -> Result<usize> {
        Ok(match state.encode_match(length, distance, distance_size)? {
            EncodedMatch::LastLengthRepeat => Self::code(self.lengths.main[257]),
            EncodedMatch::RepeatDistance {
                index, length_slot, ..
            } => {
                Self::code(self.lengths.main[258 + index])
                    + Self::code(self.lengths.length[length_slot])
                    + usize::from(length_slot_extra_bits(length_slot))
            }
            EncodedMatch::New {
                length_slot,
                distance_slot,
                distance_extra,
                distance_bit_count,
                ..
            } => {
                let align = if distance_bit_count >= 4 {
                    distance_bit_count - 4 + Self::code(self.lengths.align[distance_extra & 0x0f])
                } else {
                    distance_bit_count
                };
                Self::code(self.lengths.main[262 + length_slot])
                    + usize::from(length_slot_extra_bits(length_slot))
                    + Self::code(self.lengths.distance[distance_slot])
                    + align
            }
        })
    }
}

impl MatchRunPrice<'_> {
    pub(super) fn cost(&self, length: usize) -> Option<i32> {
        if self.last_length == Some(length) {
            return Some(self.last_repeat);
        }
        let encoded = length.checked_sub(self.bonus)?;
        if encoded < 2 {
            return None;
        }
        debug_assert!(length <= MAX_ENCODER_MATCH_LENGTH);
        Some(self.distance + i32::from(self.lengths[encoded]))
    }
}

pub(super) fn optimal_tokens_in_workspace(
    combined: &[u8],
    block: Range<usize>,
    options: EncodeOptions,
    distance_size: usize,
    prices: Option<&TokenPrices<'_>>,
    matches: &BlockMatches,
    workspace: &mut OptimalWorkspace,
) -> Result<Buffer<EncodeToken>> {
    let mut tokens = Buffer::new(&workspace.price.allowance());
    price_optimal_tokens::<EncodeToken, false>(
        combined,
        block,
        options,
        distance_size,
        prices,
        matches,
        workspace,
        &mut tokens,
    )?;
    Ok(tokens)
}

pub(super) fn encode_tokens_with_progress(
    combined: &[u8],
    block: std::ops::Range<usize>,
    search: MemberSearch<'_>,
    options: EncodeOptions,
    distance_size: usize,
    initial_filters: &[EncodeFilter],
    progress: Option<&mut dyn FnMut(usize) -> bool>,
) -> Result<Buffer<EncodeToken>> {
    let allowance = match &search {
        MemberSearch::Fresh | MemberSearch::Lazy(_) => Allowance::default(),
        MemberSearch::Optimal(collector) => match &collector.finder {
            CollectorFinder::Packed(finder) => finder.allowance(),
            CollectorFinder::Tree(finder, _) => finder.allowance().clone(),
            CollectorFinder::Chains(finder) => finder.allowance().clone(),
        },
    };
    encode_tokens_with_allowance(
        combined,
        block,
        search,
        options,
        distance_size,
        initial_filters,
        progress,
        &allowance,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_tokens_with_allowance(
    combined: &[u8],
    block: std::ops::Range<usize>,
    search: MemberSearch<'_>,
    options: EncodeOptions,
    distance_size: usize,
    initial_filters: &[EncodeFilter],
    progress: Option<&mut dyn FnMut(usize) -> bool>,
    allowance: &Allowance,
) -> Result<Buffer<EncodeToken>> {
    if options.optimal_parse {
        encode_optimal_tokens(
            combined,
            block,
            search,
            options,
            distance_size,
            initial_filters,
            progress,
            allowance,
            &mut None,
        )
        .map(|tokens| std::mem::replace(tokens, Buffer::new(allowance)))
    } else {
        lazy_tokens::<EncodeToken>(
            combined,
            block,
            search,
            options,
            distance_size,
            progress,
            allowance,
        )
    }
}

pub(super) fn best_match(
    input: &[u8],
    pos: usize,
    end: usize,
    links: &ChainLinks,
    options: EncodeOptions,
    state: &EncoderMatchState,
    distance_size: usize,
) -> Option<MatchCandidate> {
    best_match_with(input, pos, end, links, options, state, distance_size, true)
}

pub(super) fn encode_table_level_tokens(lengths: &[u8]) -> Vec<LevelToken> {
    encode_table_level_tokens_with_allowance(lengths, &Allowance::default())
        .unwrap()
        .into_vec()
}

pub(super) fn level_code_lengths_for_tokens(tokens: &[LevelToken]) -> [u8; LEVEL_TABLE_SIZE] {
    level_code_lengths_with_allowance(tokens, &Allowance::default()).unwrap()
}

pub(super) fn write_level_lengths(writer: &mut BitWriter, lengths: &[u8; LEVEL_TABLE_SIZE]) {
    try_write_level_lengths(writer, lengths).unwrap();
}
