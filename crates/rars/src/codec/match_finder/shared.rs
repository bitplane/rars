//! Searching one tree on several threads at once.
//!
//! Positions with different hashes never link to each other, and a search
//! puts its position in as it goes. So threads that each take the positions of
//! their own share of the hashes, in order, search one tree side by side, and
//! each finds what a single thread searching every position would.
//!
//! A run's window ends with the run, so its last positions compare less far
//! than a run after it wants them to. Those descents are journaled and taken
//! back once the run's last chunk is searched, and the next run's first chunk
//! puts the positions in again.

mod interleave;
mod trail;

use self::interleave::Interleaved;
use self::trail::Trail;
use super::{
    owned_positions, resolve, Cut, Descent, HashShares, Links, Son, TreeJournal, TreeMatchFinder,
    WindowIndex, NO_LINK, NO_POSITION, TREE_MAX_RUNS,
};
use crate::codec::noise::{NoiseScan, Stride, StrideVerdicts, BYTE_RUN};
use crate::codec::workspace::{Allowance, Buffer};
use crate::codec::{Error, Result};
use std::ops::Range;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

/// Consecutive positions for the shares to search, all in one run.
pub(crate) struct Chunk<'a> {
    /// The window, ending where the run does.
    pub(crate) input: &'a [u8],
    /// Positions before the run to put in first: those the run before it took
    /// back.
    pub(crate) tail: Range<usize>,
    pub(crate) positions: Range<usize>,
    /// Where each block in the chunk ends, or `None` to put the positions in
    /// as history and report nothing.
    pub(crate) blocks: Option<&'a [usize]>,
    /// The oldest position a tree seeded for the run would hold.
    pub(crate) oldest: usize,
    /// The descents from this position on are taken back.
    pub(crate) taken_back: usize,
    /// Where the run starts, which its noise cells are counted from.
    pub(crate) cells: usize,
    pub(crate) nice: usize,
    pub(crate) max_distance: usize,
    pub(crate) cut: Cut,
}

/// How many positions a share passes, its own or not, before it asks again
/// whether to stop.
const POLL_STEP: usize = 32 * 1024;

impl Chunk<'_> {
    /// Where the positions with four bytes after them end.
    fn end(&self) -> usize {
        let last = (self.input.len() + 1).saturating_sub(TreeMatchFinder::MIN_MATCH);
        self.positions.end.min(last).max(self.positions.start)
    }
}

/// How a chunk is split between shares, and how many runs each position found.
pub(crate) struct Split {
    shares: HashShares,
    verdicts: Option<StrideVerdicts>,
    /// For each position, its share times [`Self::COUNTS`] plus how many runs
    /// it found.
    marks: Buffer<AtomicU8>,
}

impl Split {
    const COUNTS: usize = TREE_MAX_RUNS + 1;
    const MAX_SHARES: usize = 256 / Self::COUNTS;

    pub(crate) fn new(chunk: &Chunk<'_>, shares: usize, allowance: &Allowance) -> Result<Self> {
        let positions = chunk.positions.start..chunk.end();
        let shares = HashShares::balanced(
            chunk.input,
            positions.clone(),
            shares.clamp(1, Self::MAX_SHARES),
        );
        let marks = if chunk.blocks.is_some() {
            chunk.positions.len()
        } else {
            0
        };
        Ok(Self {
            verdicts: (!positions.is_empty())
                .then(|| StrideVerdicts::with_allowance(positions, chunk.cells, allowance))
                .transpose()?,
            shares,
            marks: Buffer::filled_with(marks, || AtomicU8::new(0), allowance)?,
        })
    }

    pub(crate) fn shares(&self) -> usize {
        self.shares.len()
    }

    /// The share that searched the chunk's position `at`, and how many runs
    /// it found there.
    #[inline]
    pub(crate) fn found(&self, at: usize) -> (usize, usize) {
        let mark = usize::from(self.marks[at].load(Relaxed));
        (mark / Self::COUNTS, mark % Self::COUNTS)
    }
}

/// The runs a share found in a chunk, in pieces, so that they never move as
/// they grow. A position's runs lie in one piece.
pub(crate) struct ShareRuns {
    pieces: Vec<Buffer<(u32, u32)>>,
    /// Where each block's runs start, and how many runs are before it.
    blocks: Vec<(RunCursor, usize)>,
    /// The runs in every piece but the last.
    closed: usize,
    piece: usize,
}

/// A place in a [`ShareRuns`].
#[derive(Clone, Copy, Default)]
pub(crate) struct RunCursor {
    piece: usize,
    at: usize,
}

impl ShareRuns {
    fn new(chunk: &Chunk<'_>, shares: usize) -> Self {
        const PIECE: usize = 8 * 1024;
        Self {
            pieces: Vec::new(),
            blocks: Vec::with_capacity(chunk.blocks.map_or(0, <[usize]>::len)),
            closed: 0,
            piece: (chunk.positions.len() / shares / 2).clamp(4 * TREE_MAX_RUNS, PIECE),
        }
    }

    /// The piece the next position's runs go in.
    #[inline(always)]
    fn open(&mut self, allowance: &Allowance) -> Result<&mut Buffer<(u32, u32)>> {
        let full = self
            .pieces
            .last()
            .is_none_or(|piece| piece.capacity() - piece.len() < TREE_MAX_RUNS);
        if full {
            self.open_another(allowance)?;
        }
        Ok(self.pieces.last_mut().expect("a piece is open"))
    }

    #[cold]
    fn open_another(&mut self, allowance: &Allowance) -> Result<()> {
        self.closed = self.count();
        self.pieces
            .push(Buffer::with_capacity(self.piece, allowance)?);
        Ok(())
    }

    fn mark_block(&mut self) {
        let cursor = RunCursor {
            piece: self.pieces.len().saturating_sub(1),
            at: self.pieces.last().map_or(0, |piece| piece.len()),
        };
        self.blocks.push((cursor, self.count()));
    }

    fn count(&self) -> usize {
        self.closed + self.pieces.last().map_or(0, |piece| piece.len())
    }

    /// Where the runs of the chunk's block `block` start.
    pub(crate) fn block(&self, block: usize) -> RunCursor {
        self.blocks[block].0
    }

    /// How many runs the chunk's block `block` has here.
    pub(crate) fn count_in(&self, block: usize) -> usize {
        let end = self
            .blocks
            .get(block + 1)
            .map_or_else(|| self.count(), |&(_, before)| before);
        end - self.blocks[block].1
    }

    /// The `count` runs at `cursor`, which moves past them.
    #[inline]
    pub(crate) fn take(&self, cursor: &mut RunCursor, count: usize) -> &[(u32, u32)] {
        if cursor.at == self.pieces[cursor.piece].len() {
            *cursor = RunCursor {
                piece: cursor.piece + 1,
                at: 0,
            };
        }
        let from = cursor.at;
        cursor.at += count;
        &self.pieces[cursor.piece][from..cursor.at]
    }

    /// What the runs allocate.
    pub(crate) fn bytes(&self) -> usize {
        self.pieces.len() * self.piece * size_of::<(u32, u32)>()
    }
}

/// What a share finds, written down position by position.
struct Report<'a> {
    runs: ShareRuns,
    split: &'a Split,
    share: usize,
    /// Where the chunk's positions start.
    start: usize,
    allowance: &'a Allowance,
}

impl Report<'_> {
    /// Has `search` add what it finds at `pos` to the runs.
    #[inline(always)]
    fn search(
        &mut self,
        pos: usize,
        search: impl FnOnce(&mut Buffer<(u32, u32)>) -> Result<()>,
    ) -> Result<()> {
        let out = self.runs.open(self.allowance)?;
        let before = out.len();
        search(out)?;
        let found = out.len() - before;
        if found != 0 {
            let mark = self.share * Split::COUNTS + found;
            self.split.marks[pos - self.start].store(mark as u8, Relaxed);
        }
        Ok(())
    }
}

/// How a share goes about its descents, none of which changes what they find
/// or the tree they leave.
#[derive(Clone, Copy, Debug)]
struct Manner {
    /// How far back a node has to be for the thread to take up another
    /// descent while it loads ([`Interleaved`]), or `None` to take one
    /// descent at a time.
    far: Option<usize>,
    /// Whether descents inside a run of one byte follow each other's
    /// [`Trail`].
    trails: bool,
}

impl TreeMatchFinder {
    /// Readies the tree for the shares of `chunk`, once every share of the
    /// chunk before it is done.
    pub(crate) fn open_chunk(&self, chunk: &Chunk<'_>) {
        let first = chunk.tail.start.min(chunk.positions.start);
        self.turn(first.saturating_sub(self.reach).max(chunk.oldest));
    }

    /// Forgets every position. No search may be running.
    pub(crate) fn forget(&self) {
        for head in self.head.iter() {
            head.store(NO_LINK, Relaxed);
        }
        self.origin.store(0, Relaxed);
    }

    /// Searches the positions of `chunk` that fall to `share`, reporting as
    /// [`Self::matches`] does, after [`Self::open_chunk`]. A chunk may be no
    /// longer than the tree has room for ([`Self::room`]).
    ///
    /// Once `stopped` says so the search ends as cancelled, and the tree is
    /// of no more use.
    pub(crate) fn search_share(
        &self,
        chunk: &Chunk<'_>,
        split: &Split,
        share: usize,
        allowance: &Allowance,
        stopped: &dyn Fn() -> bool,
    ) -> Result<ShareRuns> {
        let manner = Manner {
            far: Interleaved::worthwhile(self, chunk),
            trails: Trail::worthwhile(chunk),
        };
        self.search_share_as(manner, chunk, split, share, allowance, stopped)
    }

    fn search_share_as(
        &self,
        manner: Manner,
        chunk: &Chunk<'_>,
        split: &Split,
        share: usize,
        allowance: &Allowance,
        stopped: &dyn Fn() -> bool,
    ) -> Result<ShareRuns> {
        // One descent at a time keeps to the window's own slots.
        debug_assert!(
            (split.shares() == 1 && manner.far.is_none()) || chunk.positions.len() <= self.room()
        );
        match &self.son {
            Links::Wide(son) => {
                self.search_share_in(son, manner, chunk, split, share, allowance, stopped)
            }
            Links::Narrow(son) => {
                self.search_share_in(son, manner, chunk, split, share, allowance, stopped)
            }
        }
    }

    /// Starts the descent of the chunk's position `pos`.
    #[inline(always)]
    fn start_in(&self, chunk: &Chunk<'_>, pos: usize, hash: usize) -> Descent {
        self.start(
            pos,
            hash,
            (chunk.input.len() - pos).min(chunk.nice),
            pos.min(chunk.max_distance),
            chunk.cut,
            pos.saturating_sub(self.reach).max(chunk.oldest),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn search_share_in<S: Son>(
        &self,
        son: &S,
        manner: Manner,
        chunk: &Chunk<'_>,
        split: &Split,
        share: usize,
        allowance: &Allowance,
        stopped: &dyn Fn() -> bool,
    ) -> Result<ShareRuns> {
        let input = chunk.input;
        let (low, most) = split.shares.owned_products(share);
        let lowest = |pos: usize| pos.saturating_sub(self.reach).max(chunk.oldest);
        let len_limit = |pos: usize| (input.len() - pos).min(chunk.nice);
        // The tail is within a noise reach of the run's start, which no reach
        // that counts as noise crosses.
        let tail_end = chunk
            .tail
            .end
            .min((input.len() + 1).saturating_sub(Self::MIN_MATCH));
        let mut block = chunk.tail.start;
        while block < tail_end {
            let last = (block + 64).min(tail_end);
            let mut owned = owned_positions(&input[block..last + Self::MIN_MATCH - 1], low, most);
            while owned != 0 {
                let pos = block + owned.trailing_zeros() as usize;
                owned &= owned - 1;
                self.descend_in::<true, _>(
                    son,
                    input,
                    pos,
                    self.hash(input, pos),
                    len_limit(pos),
                    0,
                    chunk.cut,
                    lowest(pos),
                    None,
                )?;
            }
            block = last;
        }

        let start = chunk.positions.start;
        let mut report = Report {
            runs: ShareRuns::new(chunk, split.shares()),
            split,
            share,
            start,
            allowance,
        };
        // A chunk of history reports nothing.
        let reports = chunk.blocks.is_some();
        let mut trail = (reports && manner.trails).then(Trail::new);
        let mut interleaved = manner.far.filter(|_| reports).map(Interleaved::new);
        let mut journal = TreeJournal::new(allowance);
        let mut noise = NoiseScan::with_cells(chunk.cells);
        let mut judging = NoiseScan::with_cells(chunk.cells);
        let end = chunk.end();
        let whole = [chunk.positions.end];
        let mut from = start;
        let mut poll_at = start;
        for &to in chunk.blocks.unwrap_or(&whole) {
            if let Some(interleaved) = &mut interleaved {
                interleaved.finish(self, son, chunk, &mut report)?;
            }
            report.runs.mark_block();
            let to = to.min(end);
            while from < to {
                if from >= poll_at {
                    if stopped() {
                        return Err(Error::Cancelled);
                    }
                    poll_at = from + POLL_STEP;
                }
                let block = from;
                // Up to where the stride of noise verdicts ends, which blocks
                // need not line up with.
                let (verdicts, stride_end) = match &split.verdicts {
                    Some(verdicts) => (Some(verdicts), verdicts.stride_end(block)),
                    None => (None, to),
                };
                let last = (block + 64).min(to).min(stride_end);
                from = last;
                let mut owned =
                    owned_positions(&input[block..last + Self::MIN_MATCH - 1], low, most);
                if owned == 0 {
                    continue;
                }
                let kind = verdicts.map_or(Stride::Unjudged, |verdicts| {
                    verdicts.kind(input, block, &mut judging)
                });
                let mut next = block + owned.trailing_zeros() as usize;
                let mut next_hash = self.hash(input, next);
                while owned != 0 {
                    let (pos, hash) = (next, next_hash);
                    owned &= owned - 1;
                    if owned != 0 {
                        next = block + owned.trailing_zeros() as usize;
                        next_hash = self.hash(input, next);
                        self.prefetch_newest(input, next, next_hash);
                    }
                    if kind.skips(&mut noise, input, pos) {
                        continue;
                    }
                    let judged = match kind {
                        Stride::Clear => stride_end,
                        _ => pos,
                    };
                    if let Some(interleaved) = &mut interleaved {
                        // Descents inside a run of one byte all have one hash.
                        if pos < chunk.taken_back && !in_byte_run(input, pos) {
                            interleaved.push(self, son, chunk, (pos, hash), &mut report)?;
                            continue;
                        }
                        interleaved.finish(self, son, chunk, &mut report)?;
                    }
                    let through =
                        self.byte_run(input, pos, hash, to.min(chunk.taken_back), judged, chunk);
                    if through > pos {
                        self.put_byte_run(son, hash, pos, through);
                        if reports {
                            for at in pos..through {
                                report.search(at, |out| {
                                    out.push_admitted((chunk.nice as u32, 1));
                                    Ok(())
                                })?;
                            }
                        }
                        from = through;
                        break;
                    }
                    if !reports {
                        self.descend_in::<true, _>(
                            son,
                            input,
                            pos,
                            hash,
                            len_limit(pos),
                            0,
                            chunk.cut,
                            lowest(pos),
                            None,
                        )?;
                        continue;
                    }
                    let reach = pos.min(chunk.max_distance);
                    if pos >= chunk.taken_back {
                        report.search(pos, |out| {
                            self.journaled(
                                son,
                                input,
                                pos,
                                len_limit(pos),
                                reach,
                                chunk.cut,
                                lowest(pos),
                                out,
                                &mut journal,
                            )
                        })?;
                        continue;
                    }
                    if let Some(trail) = &mut trail {
                        if let Some(left) = trail.left(chunk, pos) {
                            report.search(pos, |out| {
                                trail.descend(self, son, chunk, (pos, hash, left), out)
                            })?;
                            continue;
                        }
                    }
                    report.search(pos, |out| {
                        self.descend_in::<true, _>(
                            son,
                            input,
                            pos,
                            hash,
                            len_limit(pos),
                            reach,
                            chunk.cut,
                            lowest(pos),
                            Some(out),
                        )
                    })?;
                }
            }
        }
        if let Some(interleaved) = &mut interleaved {
            interleaved.finish(self, son, chunk, &mut report)?;
        }
        self.take_back(journal);
        Ok(report.runs)
    }

    /// Where the positions from `pos` end, before `end`, at which one byte
    /// repeats for as far as a descent compares, or `pos` where they are too
    /// few to be worth asking after.
    ///
    /// At each of them the descent meets the position before, matches it to
    /// the limit at once and takes its place, so [`Self::put_byte_run`] puts
    /// them all in as one. Zeroes all have one hash, which one share must put
    /// in, so without this a long run of them holds every other share up.
    ///
    /// No position before `judged` is noise; past it, enough of the byte must
    /// follow to say so.
    #[inline]
    fn byte_run(
        &self,
        input: &[u8],
        pos: usize,
        hash: usize,
        end: usize,
        judged: usize,
        chunk: &Chunk<'_>,
    ) -> usize {
        const LEAST: usize = 8;
        if !in_byte_run(input, pos) {
            return pos;
        }
        let word = |at: usize| input.get(at..at + 8);
        let (repeats, end) = if judged >= pos + LEAST {
            (chunk.nice, end.min(judged))
        } else {
            (chunk.nice.max(BYTE_RUN), end)
        };
        if pos <= chunk.oldest
            || pos + LEAST > end
            || repeats < 8
            || pos + repeats > input.len()
            || resolve(pos, self.head[hash].load(Relaxed)) != pos - 1
        {
            return pos;
        }
        if word(pos) != word(pos + repeats - 8) {
            return pos;
        }
        let limit = (end - pos + repeats).min(input.len() - pos);
        let same = crate::codec::fast::match_length(input, pos, 1, limit);
        let through = (pos + (same + 1).saturating_sub(repeats)).min(end);
        if through >= pos + LEAST {
            through
        } else {
            pos
        }
    }

    /// Puts in the positions from `pos` to `through` that [`Self::byte_run`]
    /// found: the last of them takes the place of the position before `pos`.
    fn put_byte_run<S: Son>(&self, son: &S, hash: usize, pos: usize, through: usize) {
        let newest = through - 1;
        self.head[hash].store(newest as u32, Relaxed);
        let (from, to) = (self.slot(pos - 1) << 1, self.slot(newest) << 1);
        for side in 0..2 {
            son.hang(newest, to + side, son.child(pos, pos - 1, from + side));
        }
    }
}

/// Whether the byte before `pos` repeats for eight more, or too few follow to
/// say.
#[inline(always)]
fn in_byte_run(input: &[u8], pos: usize) -> bool {
    let word = |at: usize| input.get(at..at + 8);
    pos > 0 && word(pos - 1) == word(pos)
}

/// A [`WindowIndex`] that says, for each position of a chunk, which earlier
/// one held its slot, so that what the index answered at a position can be
/// worked out once it has moved on.
#[derive(Debug)]
pub(crate) struct StretchLinks {
    index: WindowIndex,
    /// The first position not yet in the index.
    next: usize,
}

impl StretchLinks {
    /// What [`Self::link`] gives where there is no earlier position.
    pub(crate) const NONE: u32 = NO_LINK;

    pub(crate) fn with_allowance(
        window: usize,
        span: usize,
        allowance: &Allowance,
    ) -> Result<Self> {
        Ok(Self {
            index: WindowIndex::with_allowance(window, span, allowance)?,
            next: 0,
        })
    }

    /// Empties the index, for positions that start over.
    pub(crate) fn forget(&mut self) {
        self.index.table.fill(NO_LINK);
        self.index.at = NO_POSITION;
        self.next = 0;
    }

    /// Takes in the positions before `start`, from `oldest`, that have a
    /// stretch in `input` and are not in yet.
    pub(crate) fn catch_up(&mut self, input: &[u8], oldest: usize, start: usize) {
        for pos in self.next.max(oldest)..start.min(self.end(input)) {
            self.index.insert(input, pos);
            self.next = pos + 1;
        }
    }

    /// Where the positions with a whole stretch after them end.
    fn end(&self, input: &[u8]) -> usize {
        (input.len() + 1).saturating_sub(self.index.span)
    }

    /// [`WindowIndex::insert`] at `pos`, the next position.
    #[inline]
    pub(crate) fn insert(&mut self, input: &[u8], pos: usize) -> usize {
        if pos < self.end(input) {
            self.next = pos + 1;
        }
        self.index.insert(input, pos)
    }

    pub(crate) fn index(&self) -> &WindowIndex {
        &self.index
    }

    /// Takes `positions` in and returns the link of each, and of the `ahead`
    /// positions after them, which are not taken in. `oldest` is the oldest
    /// position worth holding.
    pub(crate) fn link(
        &mut self,
        input: &[u8],
        positions: Range<usize>,
        oldest: usize,
        ahead: usize,
        allowance: &Allowance,
    ) -> Result<Buffer<u32>> {
        self.catch_up(input, oldest, positions.start);
        let mut links = Buffer::filled(positions.len() + ahead, Self::NONE, allowance)?;
        let end = self.end(input);
        for pos in positions.start..positions.end.min(end) {
            let previous = self.insert(input, pos);
            if previous < pos {
                links[pos - positions.start] = previous as u32;
            }
        }
        let newest = positions.end - 1;
        for start in positions.end..(positions.end + ahead).min(end) {
            let stretch = &input[start..start + self.index.span];
            let slot = self.index.slot(WindowIndex::hash_of(stretch));
            let previous = resolve(newest, self.index.table[slot]);
            if previous != NO_POSITION {
                links[start - positions.start] = previous as u32;
            }
        }
        Ok(links)
    }

    /// Counts positions from `base` on, as [`TreeMatchFinder::rebase`] does.
    pub(crate) fn rebase(&mut self, base: usize) {
        let Some(newest) = self.next.checked_sub(1).filter(|_| base != 0) else {
            return;
        };
        for link in self.index.table.iter_mut() {
            *link = match resolve(newest, *link) {
                NO_POSITION => NO_LINK,
                pos if pos < base => NO_LINK,
                pos => (pos - base) as u32,
            };
        }
        self.next = self.next.saturating_sub(base);
        self.index.at = match self.index.at {
            NO_POSITION => NO_POSITION,
            at => at.checked_sub(base).unwrap_or(NO_POSITION),
        };
    }

    /// Whether an index made for `window` would have as many slots.
    pub(crate) fn serves(&self, window: usize) -> bool {
        self.index.table.len() == WindowIndex::slots_for(window)
    }

    /// What the index allocates.
    pub(crate) fn bytes(&self) -> usize {
        self.index.table.len() * size_of::<u32>()
    }
}

#[cfg(all(test, feature = "parallel"))]
#[path = "shared_tests.rs"]
mod tests;
