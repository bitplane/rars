//! A block's symbols need only its tables, so they decode ahead of the window
//! as operations; replaying them in order resolves what earlier blocks decide.
use super::super::lz_copy::{ring_copy, stride_copy, COPY_WIDTH};
use super::one_pass::{
    self, copy_from_before, decode_symbol, Lane, CODE_BITS, FAR_SLOT_BITS, LENGTH_EXTRA_BITS,
};
use super::rebuild::Marks;
use super::{
    distance_from_slot_parts, distance_slot_width, length_bonus, length_from_slot_parts,
    length_slot_extra_bits, new_match, read_filter_record, BitReader, Buffer, DecodedChunk, Error,
    FilterRecord, FlatFilters, Overrun, PendingFilter, ReaderState, ReaderTables, Result,
    StreamDecodeError, StreamingOutput, LITERAL_BURST, SHORT_MATCH, STREAM_FLUSH_THRESHOLD,
    UNSET_REPEAT,
};
use crate::read_control::Poller;
use std::hint::select_unpredictable;

// A list holds at most 4 MiB of each; a longer block takes several lists.
// Tests and fuzzing use tiny lists so small inputs still split blocks.
#[cfg(not(any(test, fuzzing)))]
const MAX_OPS: usize = 512 * 1024;
#[cfg(not(any(test, fuzzing)))]
const MAX_LITERALS: usize = 4 * 1024 * 1024;
#[cfg(any(test, fuzzing))]
const MAX_OPS: usize = 48;
#[cfg(any(test, fuzzing))]
const MAX_LITERALS: usize = 300;
// Literal runs up to this many SHORT_MATCH chunks are copied without a `memcpy` call.
const LITERAL_CHUNKS: usize = 8;
// How many operations ahead of its copy a match's source is prefetched.
const PREFETCH_AHEAD: usize = 32;
// Bytes replayed between cancellation polls.
const LITERAL_POLL: usize = 64 * 1024;

const TAG_SHIFT: u32 = 61;
const LENGTH_SHIFT: u32 = 48;
const LENGTH_MASK: u64 = (1 << (TAG_SHIFT - LENGTH_SHIFT)) - 1;
const PREFIX_SHIFT: u32 = 38;
const PREFIX_MASK: u64 = (1 << (LENGTH_SHIFT - PREFIX_SHIFT)) - 1;
const VALUE_MASK: u64 = (1 << PREFIX_SHIFT) - 1;
// The longest literal run an operation carries ahead of itself.
const MAX_PREFIX: usize = PREFIX_MASK as usize;

const LITERALS: u64 = 0;
const MATCH: u64 = 1;
const REPEAT: u64 = 2;
const REPEAT_LAST: u64 = 3;
const FILTER: u64 = 4;
const REPEAT_CHECK: u64 = 5;
const BLOCK: u64 = 6;

/// Tag, a 13-bit length, the 10-bit count of literals decoded just before
/// it, and a 38-bit distance, repeat index or literal count. Carrying the
/// literals saves the replay a dispatch on most matches.
#[derive(Clone, Copy)]
struct Op(u64);

impl Op {
    fn new(tag: u64, length: usize, value: usize) -> Self {
        Self::after(0, tag, length, value)
    }

    fn after(prefix: usize, tag: u64, length: usize, value: usize) -> Self {
        debug_assert!(length as u64 <= LENGTH_MASK);
        debug_assert!(prefix <= MAX_PREFIX);
        // A distance no window can hold only has to stay out of range.
        let value = (value as u64).min(VALUE_MASK);
        Self(
            (tag << TAG_SHIFT)
                | ((length as u64) << LENGTH_SHIFT)
                | ((prefix as u64) << PREFIX_SHIFT)
                | value,
        )
    }

    fn tag(self) -> u64 {
        self.0 >> TAG_SHIFT
    }

    fn length(self) -> usize {
        ((self.0 >> LENGTH_SHIFT) & LENGTH_MASK) as usize
    }

    fn prefix(self) -> usize {
        ((self.0 >> PREFIX_SHIFT) & PREFIX_MASK) as usize
    }

    fn value(self) -> usize {
        usize::try_from(self.0 & VALUE_MASK).unwrap_or(usize::MAX)
    }
}

/// How decoding a list ended.
#[derive(Debug)]
pub(super) enum Stop {
    BlockEnd,
    /// The list is full; the block continues at this bit.
    Full(usize),
    /// Reported only if replay consumes every operation before it.
    Failed(Error),
}

/// Lets the declared-size check find the serial decoder's stopping point.
#[derive(Default)]
pub(super) struct Reached {
    pub(super) blocks: usize,
    pub(super) symbols: usize,
}

/// The match state that carries from one block to the next.
pub(super) struct Repeats<'a> {
    pub(super) distances: &'a mut [usize; 4],
    pub(super) last_length: &'a mut usize,
}

#[derive(Default)]
pub(super) struct BlockOps {
    ops: Vec<Op>,
    literals: Vec<u8>,
    // Judged at replay, where the output position is known.
    filters: Vec<FilterRecord>,
    // Kept while the blocks are recorded.
    pub(super) marks: Option<Marks>,
}

impl BlockOps {
    pub(super) fn clear(&mut self) {
        if let Some(marks) = &mut self.marks {
            marks.lower_count(self.literals.len());
        }
        self.ops.clear();
        self.literals.clear();
        self.filters.clear();
    }

    /// Marks where the next block's operations start. Its symbols start at `bit_pos`.
    pub(super) fn begin_block(&mut self, bit_pos: usize) {
        self.ops.push(Op::new(BLOCK, 0, 0));
        if let Some(marks) = &mut self.marks {
            marks.begin_block(bit_pos, self.literals.len());
        }
    }

    /// Appends a block's operations from `bit_pos` on.
    pub(super) fn decode(
        &mut self,
        tables: &ReaderTables,
        payload: &[u8],
        bit_pos: usize,
        payload_bits: usize,
    ) -> Stop {
        let mut run_start = self.literals.len();
        let decoded = if self.marks.is_some() {
            self.decode_symbols::<true>(tables, payload, bit_pos, payload_bits, &mut run_start)
        } else {
            self.decode_symbols::<false>(tables, payload, bit_pos, payload_bits, &mut run_start)
        };
        // Literals no operation carried replay on their own, before any failure.
        let run = self.literals.len() - run_start;
        if run != 0 {
            self.ops.push(Op::new(LITERALS, 0, run));
        }
        match decoded {
            Ok(None) => Stop::BlockEnd,
            Ok(Some(bit_pos)) => Stop::Full(bit_pos),
            Err(error) => Stop::Failed(error),
        }
    }

    /// Appends an operation, carrying the literals decoded since the last one.
    #[inline(always)]
    fn push(&mut self, run_start: &mut usize, tag: u64, length: usize, value: usize) {
        let mut prefix = self.literals.len() - *run_start;
        if prefix > MAX_PREFIX {
            self.ops.push(Op::new(LITERALS, 0, prefix));
            prefix = 0;
        }
        self.ops.push(Op::after(prefix, tag, length, value));
        *run_start = self.literals.len();
    }

    /// Notes the symbol that starts at `bits`.
    #[inline(always)]
    fn mark<const MARK: bool>(&mut self, bits: &BitReader<'_>) {
        if let Some(marks) = self.marks.as_mut().filter(|_| MARK) {
            marks.push(bits.position(), self.literals.len());
        }
    }

    fn decode_symbols<const MARK: bool>(
        &mut self,
        tables: &ReaderTables,
        payload: &[u8],
        bit_pos: usize,
        payload_bits: usize,
        run_start: &mut usize,
    ) -> Result<Option<usize>> {
        let mut bits = BitReader::at(payload, bit_pos);
        let fast_end = one_pass::fast_end(&bits, payload_bits);
        while bits.position() < payload_bits {
            if self.ops.len() >= MAX_OPS || self.literals.len() >= MAX_LITERALS {
                return Ok(Some(bits.position()));
            }
            self.decode_fast::<MARK>(tables, &mut bits, fast_end, payload_bits, run_start);
            // The region hands back the symbol it could not take, or stops at a limit.
            if bits.position() >= payload_bits
                || self.ops.len() >= MAX_OPS
                || self.literals.len() >= MAX_LITERALS
            {
                continue;
            }
            let first = bits;
            let symbol = tables.main.decode(&mut bits)?;
            if symbol > 255 {
                self.mark::<MARK>(&first);
            }
            match symbol {
                0..=255 => {
                    self.literals.push(symbol as u8);
                    self.literal_bursts(tables, &mut bits, payload_bits);
                }
                256 => {
                    self.filters.push(read_filter_record(&mut bits)?);
                    self.push(run_start, FILTER, 0, 0);
                }
                257 => self.push(run_start, REPEAT_LAST, 0, 0),
                258..=261 => {
                    let index = symbol - 258;
                    match repeat_length(tables, &mut bits) {
                        Ok(length) => self.push(run_start, REPEAT, length, index),
                        Err(error) => {
                            // An unset repeat distance is reported before the length is read.
                            self.push(run_start, REPEAT_CHECK, 0, index);
                            return Err(error);
                        }
                    }
                }
                _ => {
                    let (length, distance) = new_match(tables, &mut bits, symbol)?;
                    self.push(run_start, MATCH, length, distance);
                }
            }
        }
        Ok(None)
    }

    /// [`one_pass::decode`]'s bounds-free reads, so the workers keep ahead of the replay.
    #[inline(always)]
    fn decode_fast<const MARK: bool>(
        &mut self,
        tables: &ReaderTables,
        bits: &mut BitReader<'_>,
        fast_end: usize,
        payload_bits: usize,
        run_start: &mut usize,
    ) {
        let mut b = *bits;
        while b.byte_pos() < fast_end
            && self.ops.len() < MAX_OPS
            && self.literals.len() < MAX_LITERALS
        {
            let first = b;
            b.ensure(CODE_BITS);
            let Some(symbol) = decode_symbol(&tables.main, &mut b) else {
                b = first;
                break;
            };
            match symbol {
                0..=255 => {
                    self.literals.push(symbol as u8);
                    self.literal_bursts(tables, &mut b, payload_bits);
                }
                257 => {
                    self.mark::<MARK>(&first);
                    self.push(run_start, REPEAT_LAST, 0, 0);
                }
                258..=261 => {
                    b.ensure(CODE_BITS + LENGTH_EXTRA_BITS);
                    let Some(slot) = decode_symbol(&tables.length, &mut b) else {
                        b = first;
                        break;
                    };
                    let extra = b.take(u32::from(length_slot_extra_bits(slot)));
                    let length = length_from_slot_parts(slot, extra);
                    self.mark::<MARK>(&first);
                    self.push(run_start, REPEAT, length, symbol - 258);
                }
                262.. => {
                    let slot = symbol - 262;
                    b.ensure(LENGTH_EXTRA_BITS + CODE_BITS);
                    let extra = b.take(u32::from(length_slot_extra_bits(slot)));
                    let length = length_from_slot_parts(slot, extra);
                    let Some(slot) = decode_symbol(&tables.distance, &mut b) else {
                        b = first;
                        break;
                    };
                    let count = distance_slot_width(slot);
                    if count > FAR_SLOT_BITS {
                        b = first;
                        break;
                    }
                    b.ensure(FAR_SLOT_BITS as u32 - 4 + CODE_BITS);
                    let extra = if count >= 4 && tables.align_mode {
                        let high = b.take(count as u32 - 4);
                        let Some(low) = decode_symbol(&tables.align, &mut b) else {
                            b = first;
                            break;
                        };
                        u64::from(high) << 4 | low as u64
                    } else {
                        u64::from(b.take(count as u32))
                    };
                    let distance = distance_from_slot_parts(slot, count, extra);
                    self.mark::<MARK>(&first);
                    self.push(run_start, MATCH, length + length_bonus(distance), distance);
                }
                // A filter's record is read by the checked loop.
                256 => {
                    b = first;
                    break;
                }
            }
        }
        *bits = b;
    }

    /// Literals after the first, a burst at a time, while each burst fills.
    #[inline(always)]
    fn literal_bursts(
        &mut self,
        tables: &ReaderTables,
        bits: &mut BitReader<'_>,
        payload_bits: usize,
    ) {
        loop {
            let len = self.literals.len();
            self.literals.resize(len + LITERAL_BURST, 0);
            let count = bits.literal_burst(&tables.main, payload_bits, &mut self.literals[len..]);
            self.literals.truncate(len + count);
            if count < LITERAL_BURST || self.literals.len() >= MAX_LITERALS {
                break;
            }
        }
    }

    /// Replays the list up to where the serial decoder would stop, counting what it reaches.
    pub(super) fn apply<E>(
        &self,
        repeats: &mut Repeats<'_>,
        output: &mut StreamingOutput,
        poller: &mut Poller,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: &mut Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
        reached: &mut Reached,
    ) -> std::result::Result<Walked, StreamDecodeError<E>> {
        let output_size = output.output_limit;
        // Held in locals for the walk and stored back however it ends.
        let mut reps = *repeats.distances;
        let mut last_length = *repeats.last_length;
        let mut literals = self.literals.as_slice();
        let mut block_filters = self.filters.iter();
        let mut ops = self.ops.as_slice();
        let mut walk = || {
            loop {
                let taken = output.replay_lane(
                    ops,
                    &mut literals,
                    &mut reps,
                    &mut last_length,
                    &mut reached.symbols,
                );
                ops = &ops[taken..];
                // The lane stopped short of this one, so it takes the checked path.
                let Some((&op, rest)) = ops.split_first() else {
                    return Ok(Walked::All);
                };
                ops = rest;
                if output.written() >= output_size {
                    return Ok(Walked::before(op));
                }
                poller.check_codec(output.written())?;
                let (run, rest) = literals.split_at(op.prefix());
                literals = rest;
                let visible = run.len().min(output_size - output.written());
                reached.symbols += visible;
                output.push_literals(&run[..visible], sink)?;
                if output.written() >= output_size {
                    return Ok(Walked::Within);
                }
                let tag = op.tag();
                if (MATCH..=REPEAT_LAST).contains(&tag) {
                    reached.symbols += 1;
                    let index = if tag == MATCH { 3 } else { op.value() };
                    let distance = if tag == MATCH {
                        op.value()
                    } else {
                        pick(reps, index)
                    };
                    if tag == REPEAT && distance == 0 {
                        output.fail(UNSET_REPEAT, sink)?;
                    }
                    let length = if tag == REPEAT_LAST {
                        last_length
                    } else {
                        op.length()
                    };
                    reps = moved(reps, index, distance);
                    last_length = length;
                    if length != 0 {
                        output.copy_match(distance, length, sink)?;
                    }
                    continue;
                }
                match tag {
                    LITERALS => {
                        let (run, rest) = literals.split_at(op.value());
                        literals = rest;
                        let visible = run.len().min(output_size - output.written());
                        reached.symbols += visible;
                        for piece in run[..visible].chunks(LITERAL_POLL) {
                            poller.check_codec(output.written())?;
                            output.push_literals(piece, sink)?;
                        }
                        if visible < run.len() {
                            return Ok(Walked::Within);
                        }
                    }
                    FILTER => {
                        reached.symbols += 1;
                        let record = block_filters.next().expect("one record per filter op");
                        output.accept_filter(record, sink, filters)?;
                    }
                    REPEAT_CHECK => {
                        if pick(reps, op.value()) == 0 {
                            output.fail(UNSET_REPEAT, sink)?;
                        }
                    }
                    BLOCK => {
                        reached.blocks += 1;
                        reached.symbols = 0;
                        if let Some(recording) = &mut output.recording {
                            recording.begin_block(output.written, last_length);
                        }
                    }
                    tag => unreachable!("operation tag {tag}"),
                }
            }
        };
        let walked = walk();
        *repeats.distances = reps;
        *repeats.last_length = last_length;
        walked
    }
}

/// One compare per bound, so the checked path only takes what reaches past the lane or stored bytes.
#[inline(never)]
fn walk_lane(
    ops: &[Op],
    literals: &mut &[u8],
    reps: &mut [usize; 4],
    last_length: &mut usize,
    symbols: &mut usize,
    lane: &mut Lane<'_>,
) -> usize {
    let bytes = &mut *lane.bytes;
    let before = lane.before;
    let stop = lane.stop;
    let dictionary = lane.dictionary;
    let reachable = lane.window.wrapping_sub(lane.at);
    let mut at = lane.at;
    let mut rest = *literals;
    let mut taken = 0;
    let mut ahead = Ahead {
        index: 0,
        at,
        reps: *reps,
        last_length: *last_length,
    };
    for (index, &op) in ops.iter().enumerate() {
        let prefix = op.prefix();
        // Branches rather than the selects of `moved`: predicted, they keep
        // each distance off the last operation's dependency chain.
        let [r0, r1, r2, r3] = *reps;
        let (distance, length, next) = match op.tag() {
            MATCH => (op.value(), op.length(), [op.value(), r0, r1, r2]),
            REPEAT => match op.value() {
                0 => (r0, op.length(), [r0, r1, r2, r3]),
                1 => (r1, op.length(), [r1, r0, r2, r3]),
                2 => (r2, op.length(), [r2, r0, r1, r3]),
                _ => (r3, op.length(), [r3, r0, r1, r2]),
            },
            REPEAT_LAST => (r0, *last_length, [r0, r1, r2, r3]),
            _ => break,
        };
        let start = at + prefix;
        // One compare refuses an unset repeat's zero along with the rest.
        let reach = reachable.wrapping_add(start).min(dictionary);
        if distance.wrapping_sub(1) >= reach || prefix + length > stop - at {
            break;
        }
        // Two steps per operation taken, so the cursor reaches its lead only
        // in lanes long enough to repay it.
        for _ in 0..2 {
            if ahead.index < ops.len() && ahead.index <= index + PREFETCH_AHEAD {
                ahead.prefetch(ops[ahead.index], bytes, before);
            }
        }
        copy_literals(bytes, at, rest, prefix);
        rest = &rest[prefix..];
        *reps = next;
        *last_length = length;
        if distance >= COPY_WIDTH && distance <= start {
            stride_copy(bytes, start - distance, start, length);
        } else if distance <= start || before.is_empty() {
            ring_copy(bytes, start, distance, length);
        } else {
            copy_from_before(bytes, before, start, distance, length);
        }
        at = start + length;
        taken += 1;
    }
    // Each operation taken is one symbol after its literals.
    *symbols += literals.len() - rest.len() + taken;
    *literals = rest;
    lane.at = at;
    taken
}

/// Where the buffered decoder writes a member: flat, with its filters kept for the end.
pub(super) struct Flat<'a> {
    pub(super) output: &'a mut Buffer<u8>,
    pub(super) filters: &'a mut FlatFilters,
    pub(super) output_size: usize,
    pub(super) dictionary_size: usize,
    pub(super) overrun: &'a mut Option<Overrun>,
}

// The most a replay allocates before the member has written anything.
#[cfg(not(test))]
const FIRST_ROOM: usize = 16 << 20;
#[cfg(test)]
const FIRST_ROOM: usize = 4 << 10;

/// Writes a [`Flat`] output into zeroed room so most copies skip capacity and length checks.
pub(super) struct Replay<'f, 'a> {
    flat: &'f mut Flat<'a>,
    // Bytes from here on are scratch that fixed-width copies may overwrite;
    // at least SHORT_MATCH of them always follow.
    pub(super) written: usize,
}

impl<'f, 'a> Replay<'f, 'a> {
    /// Replaces the empty flat output with zeroed room.
    pub(super) fn begin(flat: &'f mut Flat<'a>) -> Result<Self> {
        debug_assert!(flat.output.is_empty());
        let room = flat.output_size.min(FIRST_ROOM) + SHORT_MATCH;
        *flat.output = Buffer::filled(room, 0, &flat.output.allowance())?;
        Ok(Self { flat, written: 0 })
    }

    /// Cuts the room back so the flat output is what the serial decoder would hold.
    pub(super) fn finish(self) {
        self.flat.output.truncate(self.written);
    }

    pub(super) fn output_size(&self) -> usize {
        self.flat.output_size
    }

    pub(super) fn full(&self) -> bool {
        self.written >= self.flat.output_size
    }

    /// Copies this short need no check before they write.
    #[inline(always)]
    fn budget(&self) -> usize {
        (self.flat.output.len() - SHORT_MATCH).min(self.flat.output_size) - self.written
    }

    /// [`walk_lane`] within [`Self::budget`]; returns how many operations it took.
    #[inline(always)]
    fn replay_lane(
        &mut self,
        state: &mut ReaderState,
        ops: &[Op],
        literals: &mut &[u8],
        symbols: &mut usize,
    ) -> usize {
        // Bounded so a long list still polls for cancellation.
        let room = self.budget().min(LITERAL_POLL);
        if room == 0 {
            return 0;
        }
        let at = self.written;
        let mut lane = Lane {
            bytes: &mut self.flat.output[..],
            before: &state.history[state.history.len() - state.history_window..],
            at,
            stop: at + room,
            window: state.history_window + at,
            dictionary: self.flat.dictionary_size,
        };
        let taken = walk_lane(
            ops,
            literals,
            &mut state.reps,
            &mut state.last_length,
            symbols,
            &mut lane,
        );
        self.written = lane.at;
        taken
    }

    /// Makes `count` more bytes fit; never asked past the declared size.
    fn make_room(&mut self, count: usize) -> Result<()> {
        if count <= self.budget() {
            return Ok(());
        }
        // Doubles, as a growing Vec would, but never past the declared size.
        let stored = self.flat.output.len() - SHORT_MATCH;
        let room = (self.written + count)
            .max(stored.saturating_mul(2))
            .min(self.flat.output_size)
            .max(self.written + count);
        let mut grown = Buffer::filled(room + SHORT_MATCH, 0, &self.flat.output.allowance())?;
        grown[..self.written].copy_from_slice(&self.flat.output[..self.written]);
        *self.flat.output = grown;
        Ok(())
    }

    /// Within [`Self::budget`], so a short run can over-copy a fixed width.
    #[inline(always)]
    fn push_literals(&mut self, literals: &[u8], count: usize) {
        let at = self.written;
        let out = &mut self.flat.output[..];
        match literals.first_chunk::<SHORT_MATCH>() {
            Some(bytes) if count <= SHORT_MATCH => {
                out[at..at + SHORT_MATCH].copy_from_slice(bytes);
            }
            _ => out[at..at + count].copy_from_slice(&literals[..count]),
        }
        self.written += count;
    }

    /// As `ReaderState::copy_match`, a match reaching past the window writes zeroes.
    #[inline(always)]
    fn zero_fills(&self, state: &ReaderState, distance: usize) -> bool {
        distance == 0
            || distance > self.flat.dictionary_size
            || distance > state.history_window + self.written
    }

    /// Within [`Self::budget`], so no copy needs a capacity check.
    #[inline(always)]
    fn copy_in_room(
        &mut self,
        state: &ReaderState,
        distance: usize,
        length: usize,
        zero_fill: bool,
    ) {
        let at = self.written;
        let out = &mut self.flat.output[..];
        if zero_fill {
            out[at..at + length].fill(0);
        } else if distance <= at {
            copy_from_output(out, at, distance, length);
        } else {
            let history_distance = distance - at;
            let index = state.history.len() - history_distance;
            if length <= SHORT_MATCH && history_distance >= SHORT_MATCH {
                let bytes = state.history[index..]
                    .first_chunk::<SHORT_MATCH>()
                    .expect("history_distance covers the chunk");
                out[at..at + SHORT_MATCH].copy_from_slice(bytes);
            } else {
                let take = length.min(history_distance);
                out[at..at + take].copy_from_slice(&state.history[index..index + take]);
                // The rest starts at this member's first byte.
                if take < length {
                    copy_from_output(out, at + take, distance, length - take);
                }
            }
        }
        self.written += length;
    }

    /// Reports the part past the declared size, as the serial decoder does.
    fn copy_match(
        &mut self,
        state: &ReaderState,
        distance: usize,
        length: usize,
    ) -> Result<Option<Overrun>> {
        let visible = length.min(self.flat.output_size - self.written);
        self.make_room(visible)?;
        let zero_fill = self.zero_fills(state, distance);
        self.copy_in_room(state, distance, visible, zero_fill);
        Ok(Overrun::of(distance, zero_fill, length - visible))
    }
}

/// Needs SHORT_MATCH spare bytes past the match, which fixed-width copies overwrite.
#[inline(always)]
fn copy_from_output(out: &mut [u8], at: usize, distance: usize, length: usize) {
    let source = at - distance;
    if distance >= length {
        if length <= SHORT_MATCH && distance >= SHORT_MATCH {
            let bytes: [u8; SHORT_MATCH] = *out[source..]
                .first_chunk()
                .expect("distance covers the chunk");
            out[at..at + SHORT_MATCH].copy_from_slice(&bytes);
        } else {
            out.copy_within(source..source + length, at);
        }
    } else if distance >= SHORT_MATCH {
        // Each piece reads only bytes already written, so the overlap repeats.
        for offset in (0..length).step_by(SHORT_MATCH) {
            let bytes: [u8; SHORT_MATCH] = *out[source + offset..]
                .first_chunk()
                .expect("distance covers the chunk");
            out[at + offset..at + offset + SHORT_MATCH].copy_from_slice(&bytes);
        }
    } else if distance == 1 {
        let byte = out[source];
        out[at..at + length].fill(byte);
    } else {
        // Copying what is already repeated doubles the run each time.
        let mut done = 0;
        while done < length {
            let take = (length - done).min(at + done - source);
            out.copy_within(source..source + take, at + done);
            done += take;
        }
    }
}

/// Where a replay stopped in its list.
#[derive(PartialEq, Eq)]
pub(super) enum Walked {
    /// Every operation applied.
    All,
    /// At the end of a block's symbols, before the next block's.
    BlockEnd,
    Within,
}

impl Walked {
    /// For a replay the declared size stopped with `op` next.
    fn before(op: Op) -> Self {
        if op.tag() == BLOCK {
            Self::BlockEnd
        } else {
            Self::Within
        }
    }
}

impl BlockOps {
    /// [`Self::apply`] for the buffered decoder, which owns the repeat state and history.
    pub(super) fn apply_buffered(
        &self,
        state: &mut ReaderState,
        out: &mut Replay<'_, '_>,
        poller: &mut Poller,
        reached: &mut Reached,
    ) -> Result<Walked> {
        let output_size = out.output_size();
        let mut literals = self.literals.as_slice();
        let mut block_filters = self.filters.iter();
        let mut ops = self.ops.as_slice();
        loop {
            let taken = out.replay_lane(state, ops, &mut literals, &mut reached.symbols);
            ops = &ops[taken..];
            // The lane stopped short of this one, so it takes the checked path.
            let Some((&op, rest)) = ops.split_first() else {
                return Ok(Walked::All);
            };
            ops = rest;
            if out.full() {
                return Ok(Walked::before(op));
            }
            poller.check_codec(out.written)?;
            let prefix = op.prefix();
            let visible = prefix.min(output_size - out.written);
            out.make_room(visible)?;
            out.push_literals(literals, visible);
            literals = &literals[prefix..];
            reached.symbols += visible;
            if out.full() {
                return Ok(Walked::Within);
            }
            let tag = op.tag();
            match tag {
                MATCH | REPEAT | REPEAT_LAST => {
                    reached.symbols += 1;
                    let index = if tag == MATCH { 3 } else { op.value() };
                    let distance = if tag == MATCH {
                        op.value()
                    } else {
                        pick(state.reps, index)
                    };
                    if tag == REPEAT && distance == 0 {
                        out.flat.filters.fail(UNSET_REPEAT, out.written);
                    }
                    let length = if tag == REPEAT_LAST {
                        state.last_length
                    } else {
                        op.length()
                    };
                    state.reps = moved(state.reps, index, distance);
                    state.last_length = length;
                    if length <= out.budget() {
                        let zero_fill = out.zero_fills(state, distance);
                        out.copy_in_room(state, distance, length, zero_fill);
                    } else {
                        *out.flat.overrun = out.copy_match(state, distance, length)?;
                    }
                }
                LITERALS => {
                    let (run, rest) = literals.split_at(op.value());
                    literals = rest;
                    let visible = run.len().min(output_size - out.written);
                    reached.symbols += visible;
                    for piece in run[..visible].chunks(LITERAL_POLL) {
                        poller.check_codec(out.written)?;
                        out.make_room(piece.len())?;
                        out.push_literals(piece, piece.len());
                    }
                    if visible < run.len() {
                        return Ok(Walked::Within);
                    }
                }
                FILTER => {
                    reached.symbols += 1;
                    let record = block_filters.next().expect("one record per filter op");
                    out.flat.filters.accept(record, out.written)?;
                }
                REPEAT_CHECK => {
                    if pick(state.reps, op.value()) == 0 {
                        out.flat.filters.fail(UNSET_REPEAT, out.written);
                    }
                }
                BLOCK => {
                    reached.blocks += 1;
                    reached.symbols = 0;
                }
                tag => unreachable!("operation tag {tag}"),
            }
        }
    }
}

/// The replay's unchecked copies, which only replay can keep within a budget.
impl StreamingOutput {
    /// Bytes that can be written before a flush, a growth, the output limit
    /// or a zero-filled window needs the checked path, with room left past
    /// the newest byte for one fixed-width over-copy.
    #[inline]
    fn fast_budget(&self) -> usize {
        if self.all_zero {
            return 0;
        }
        let capacity = self.ring.capacity();
        let budget = (self.output_limit - self.written)
            .min((STREAM_FLUSH_THRESHOLD - 1).saturating_sub(self.pending))
            .min(capacity.saturating_sub(self.ring.end + SHORT_MATCH));
        if capacity < self.max_capacity {
            budget.min(capacity.saturating_sub(self.ring.len + SHORT_MATCH))
        } else {
            budget
        }
    }

    /// [`walk_lane`] within [`Self::fast_budget`]; returns how many operations it took.
    #[inline(always)]
    fn replay_lane(
        &mut self,
        ops: &[Op],
        literals: &mut &[u8],
        reps: &mut [usize; 4],
        last_length: &mut usize,
        symbols: &mut usize,
    ) -> usize {
        let room = self.fast_budget();
        if room == 0 {
            return 0;
        }
        let end = self.ring.end;
        let mut lane = Lane {
            bytes: &mut self.ring.bytes[..],
            before: &[],
            at: end,
            stop: end + room,
            window: self.ring.len,
            dictionary: self.dictionary_size,
        };
        let taken = walk_lane(ops, literals, reps, last_length, symbols, &mut lane);
        let count = lane.at - end;
        self.advance_unflushed(count);
        taken
    }

    #[inline(always)]
    fn advance_unflushed(&mut self, count: usize) {
        self.ring.advance(count);
        self.pending += count;
        self.written += count;
    }
}

/// Where an operation further on starts, so its source can be prefetched before its turn.
struct Ahead {
    index: usize,
    at: usize,
    reps: [usize; 4],
    last_length: usize,
}

impl Ahead {
    /// Hints the cache to a match's source, following the repeat state as [`walk_lane`] will.
    // Repeats the walk's match rather than share it: a shared one compiled slower.
    #[inline(always)]
    fn prefetch(&mut self, op: Op, bytes: &[u8], before: &[u8]) {
        let start = self.at + op.prefix();
        let [r0, r1, r2, r3] = self.reps;
        let (distance, length, next) = match op.tag() {
            MATCH => (op.value(), op.length(), [op.value(), r0, r1, r2]),
            REPEAT => match op.value() {
                0 => (r0, op.length(), [r0, r1, r2, r3]),
                1 => (r1, op.length(), [r1, r0, r2, r3]),
                2 => (r2, op.length(), [r2, r0, r1, r3]),
                _ => (r3, op.length(), [r3, r0, r1, r2]),
            },
            REPEAT_LAST => (r0, self.last_length, self.reps),
            LITERALS => {
                self.at = start + op.value();
                self.index += 1;
                return;
            }
            _ => {
                self.at = start;
                self.index += 1;
                return;
            }
        };
        if let Some(source) = start.checked_sub(distance) {
            crate::unsafe_code::simd::prefetch_read(bytes, source);
        } else if before.is_empty() {
            crate::unsafe_code::simd::prefetch_read(
                bytes,
                (bytes.len() + start).wrapping_sub(distance),
            );
        } else {
            crate::unsafe_code::simd::prefetch_read(
                before,
                (before.len() + start).wrapping_sub(distance),
            );
        }
        self.reps = next;
        self.last_length = length;
        self.at = start + length;
        self.index += 1;
    }
}

/// Whole chunks, over-copying up to `SHORT_MATCH - 1` bytes past `count`, cost less than a `memcpy` call.
#[inline(always)]
fn copy_literals(bytes: &mut [u8], at: usize, literals: &[u8], count: usize) {
    if count <= LITERAL_CHUNKS * SHORT_MATCH && literals.len() >= LITERAL_CHUNKS * SHORT_MATCH {
        // The first chunk unconditionally: most runs fit it, so no branch asks.
        let first: &[u8; SHORT_MATCH] = literals.first_chunk().expect("literals cover a chunk");
        bytes[at..at + SHORT_MATCH].copy_from_slice(first);
        for chunk in 1..count.div_ceil(SHORT_MATCH) {
            let from = chunk * SHORT_MATCH;
            let piece: &[u8; SHORT_MATCH] = literals[from..]
                .first_chunk()
                .expect("literals cover every chunk");
            bytes[at + from..at + from + SHORT_MATCH].copy_from_slice(piece);
        }
    } else {
        bytes[at..at + count].copy_from_slice(&literals[..count]);
    }
}

/// Finds where the serial decoder stopped, which replayed operations do not record.
pub(super) fn skip_symbols<'a>(
    tables: &ReaderTables,
    payload: &'a [u8],
    bit_pos: usize,
    count: usize,
) -> Result<BitReader<'a>> {
    let mut bits = BitReader::at(payload, bit_pos);
    for _ in 0..count {
        match tables.main.decode(&mut bits)? {
            0..=255 | 257 => {}
            256 => {
                read_filter_record(&mut bits)?;
            }
            258..=261 => drop(repeat_length(tables, &mut bits)?),
            symbol => drop(new_match(tables, &mut bits, symbol)?),
        }
    }
    Ok(bits)
}

fn repeat_length(tables: &ReaderTables, bits: &mut BitReader<'_>) -> Result<usize> {
    let length_slot = tables.length.decode(bits)?;
    let length_extra = bits.read_bits(length_slot_extra_bits(length_slot))?;
    Ok(length_from_slot_parts(length_slot, length_extra))
}

/// A new distance pushes all four along; a repeat moves its own to the front.
// Selects rather than branches, since the kinds of symbol interleave at random.
#[inline(always)]
fn moved(reps: [usize; 4], index: usize, distance: usize) -> [usize; 4] {
    let [r0, r1, r2, r3] = reps;
    [
        distance,
        select_unpredictable(index >= 1, r0, r1),
        select_unpredictable(index >= 2, r1, r2),
        select_unpredictable(index >= 3, r2, r3),
    ]
}

/// `reps[index]` for an index below four, without indexing memory.
#[inline(always)]
fn pick(reps: [usize; 4], index: usize) -> usize {
    let [r0, r1, r2, r3] = reps;
    select_unpredictable(
        index < 2,
        select_unpredictable(index == 0, r0, r1),
        select_unpredictable(index == 2, r2, r3),
    )
}

#[cfg(test)]
mod tests {
    use super::super::Allowance;
    use super::*;

    #[test]
    fn replayed_matches_copy_as_one_byte_at_a_time_would() {
        let allowance = Allowance::default();
        let history: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
        let head: Vec<u8> = (0..40u8).map(|i| i ^ 0x5a).collect();
        // Distances past the head start in history; short ones overlap the match itself.
        for distance in 1..=history.len() + head.len() {
            for length in 0..=100 {
                let mut state = ReaderState::new(&allowance);
                state.history = Buffer::copied(&history, &allowance).unwrap();
                state.history_window = history.len();
                let mut output = Buffer::new(&allowance);
                let mut filters = FlatFilters::new(head.len() + length, true, &allowance);
                let mut overrun = None;
                let mut flat = Flat {
                    output: &mut output,
                    filters: &mut filters,
                    output_size: head.len() + length,
                    dictionary_size: 1 << 20,
                    overrun: &mut overrun,
                };
                let mut out = Replay::begin(&mut flat).unwrap();
                out.push_literals(&head, head.len());
                let zero_fill = out.zero_fills(&state, distance);
                out.copy_in_room(&state, distance, length, zero_fill);
                out.finish();

                let mut expected = [&history[..], &head[..]].concat();
                for _ in 0..length {
                    expected.push(expected[expected.len() - distance]);
                }
                assert_eq!(
                    output.to_vec(),
                    expected[history.len()..],
                    "distance {distance}, length {length}"
                );
            }
        }
    }
}
