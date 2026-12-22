//! Runs coded from one tree.
//!
//! The runs' positions are searched in order, a chunk at a time, on every
//! thread at once ([`match_finder::shared`]), and the blocks of a chunk that
//! has been searched are priced on whichever threads are free while the next
//! chunk is searched. No block's parse depends on another's, and what a
//! position finds depends only on the bytes, so the output is the same for
//! any number of threads and any chunk size.
//!
//! Each run still ends its own window: its matches stop at its end, and it
//! counts its noise cells from its start, as when it is coded on its own.

use super::match_finder::shared::{Chunk, RunCursor, ShareRuns, Split, StretchLinks};
use super::*;
use crate::parallel::Scope;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// A run to code from a shared tree.
pub(crate) struct TreeRun<'a> {
    /// Holds a dictionary or less of history, the run, and perhaps more.
    pub(crate) window: &'a [u8],
    pub(crate) range: Range<usize>,
    /// Where the window starts in the stream the run is part of.
    pub(crate) offset: usize,
    /// Whether the run goes on from the one before it, in the same window.
    pub(crate) follows: bool,
    /// Each block's end in the run, and whether it is its member's last.
    pub(crate) blocks: &'a [(usize, bool)],
    pub(crate) records: Option<&'a [Buffer<EncodeFilter>]>,
}

/// How long a chunk gets before the next starts. Longer chunks split between
/// threads with less waste, and hold more matches at once.
const CHUNK: usize = 512 * 1024;

/// How many shares a chunk is split between for each thread. A thread that
/// finishes its share before the chunk is searched takes another, rather than
/// wait for the slowest.
const SHARES_PER_THREAD: usize = 2;

/// How many positions the tree has room for past its window: a chunk, which
/// can be one block of any length, the blocks too short to be one that join a
/// run's last, and the positions the run before took back.
const ROOM: usize = MAX_LZ_BLOCK_SIZE + LZ_BLOCK_SIZE;
const _: () = assert!(CHUNK <= MAX_LZ_BLOCK_SIZE);

/// The most a position holds from the search of its chunk until the chunk's
/// blocks are collected: its runs, its mark and its stretch's link.
const SEARCHED_BYTES: u64 =
    (match_finder::TREE_MAX_RUNS * size_of::<(u32, u32)>() + 1 + size_of::<u32>()) as u64;

/// What a block of `len` holds while it is priced, with `runs` found in it.
///
/// Each position holds where its runs start and the parse's arrays. Beside
/// those are the runs and three lists of tokens, but a position with many
/// runs is one long matches cover, whose tokens are few, so the larger
/// stands for both.
fn priced_bytes(len: usize, runs: usize) -> u64 {
    let arrays = len * 5 * size_of::<u32>();
    let runs = runs * size_of::<(u32, u32)>();
    let tokens = len * 3 * size_of::<EncodeToken>();
    (arrays + runs.max(tokens)) as u64
}

/// What the runs of one tree hold in matches, from the search that finds
/// them until their blocks are priced, at least: enough for one chunk to be
/// searched and one block priced, of the longest there are.
pub(crate) fn least_shared_matches() -> u64 {
    MAX_LZ_BLOCK_SIZE as u64 * SEARCHED_BYTES
        + priced_bytes(
            MAX_LZ_BLOCK_SIZE,
            MAX_LZ_BLOCK_SIZE * match_finder::TREE_MAX_RUNS,
        )
}

/// What they are best given, for every thread to be kept at work.
pub(crate) fn ample_shared_matches() -> u64 {
    let threads = crate::parallel::threads() as u64;
    least_shared_matches().saturating_mul(2 + threads.div_ceil(4))
}

/// What the tree and its index of stretches allocate, for runs that reach
/// back over up to `window` positions.
pub(crate) fn shared_tree_bytes(options: EncodeOptions, window: usize) -> u64 {
    let window = finder_window(options, window).next_power_of_two();
    // The heads and the index of stretches take half a mebibyte and one.
    (window + ROOM) as u64 * tree_link_bytes(window) + 2 * 1024 * 1024
}

/// How the runs are worked through within what their matches may hold.
struct Budget {
    /// How long a chunk gets before the next starts.
    chunk: usize,
    /// How many chunks may be searched, or being searched, with blocks still
    /// to be collected.
    ahead: usize,
    matches: u64,
    /// What the longest block may hold while it is priced.
    block: u64,
}

impl Budget {
    fn new(runs: &[TreeRun<'_>], matches: u64) -> Self {
        let mut longest = 0;
        for run in runs {
            let mut start = 0;
            for &(end, _) in run.blocks {
                longest = longest.max(end - start);
                start = end;
            }
        }
        let block = priced_bytes(longest, longest * match_finder::TREE_MAX_RUNS);
        let searched = matches.saturating_sub(block);
        let chunk = usize::try_from(searched / (3 * SEARCHED_BYTES)).unwrap_or(usize::MAX);
        Self {
            chunk: chunk.clamp(LZ_BLOCK_SIZE, CHUNK),
            ahead: 4 + crate::parallel::threads().div_ceil(16),
            matches,
            block,
        }
    }
}

/// A chunk of a run, or of the history before one.
struct Piece {
    run: usize,
    positions: Range<usize>,
    /// The first block's index in the run, and where each block ends. `None`
    /// for history.
    blocks: Option<(usize, Vec<usize>)>,
    /// Where the positions start that the run before took back.
    tail: usize,
    /// Whether the tree is emptied first.
    forget: bool,
    /// Whether positions start over, in another window.
    opens: bool,
}

/// What a chunk's shares found.
struct Searched {
    split: Split,
    shares: Vec<OnceLock<ShareRuns>>,
    links: OnceLock<Buffer<u32>>,
    /// The shares still searching, then the blocks not yet collected.
    left: AtomicUsize,
}

/// How far a group has got.
#[derive(Default)]
struct Flow {
    /// The next piece to search.
    next: usize,
    searching: bool,
    /// Pieces searched, or being searched, with blocks not yet collected.
    ahead: usize,
    /// What searched pieces and blocks being priced are counted for.
    held: u64,
    /// How many blocks are being priced.
    pricing: usize,
    /// Blocks to price, as their piece's index and theirs in it, and what
    /// each is counted for.
    ready: VecDeque<(usize, usize, u64)>,
}

struct Group<'a> {
    runs: &'a [TreeRun<'a>],
    pieces: Vec<Piece>,
    tree: Rar50TreeMatchFinder,
    stretches: Option<Mutex<StretchLinks>>,
    coding: &'a BlockCoding<'a>,
    distance_size: usize,
    shares: usize,
    budget: Budget,
    flow: Mutex<Flow>,
    searched: Vec<Mutex<Option<Arc<Searched>>>>,
    coded: Vec<Vec<OnceLock<Buffer<u8>>>>,
    failure: Mutex<Option<Error>>,
    failed: AtomicBool,
    block_done: &'a (dyn Fn(usize) -> bool + Sync),
    cancelled: &'a (dyn Fn() -> bool + Sync),
}

/// Each run's coded blocks, and the tree the last one hands on.
type CodedRuns = (Vec<Buffer<Buffer<u8>>>, Option<HandedTree>);

/// Codes `runs` on one tree, each as it would be coded on its own.
///
/// `handed` is the tree the run before the first handed on, and with
/// `hand_on` the last run hands one on where it can. `matches` is what the
/// runs' matches may hold, from [`least_shared_matches`] up. `block_done` is
/// told each block's length and says whether to go on; the searches between
/// blocks ask `cancelled`.
pub(crate) fn code_runs_on_shared_tree(
    runs: &[TreeRun<'_>],
    handed: Option<HandedTree>,
    hand_on: bool,
    matches: u64,
    coding: &BlockCoding<'_>,
    block_done: &(dyn Fn(usize) -> bool + Sync),
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<CodedRuns> {
    let BlockCoding {
        options, allowance, ..
    } = *coding;
    for run in runs {
        check_streaming_blocks(run.range.len(), run.blocks, run.records)?;
        debug_assert!(run.range.end <= run.window.len());
    }
    let (Some(first), Some(last)) = (runs.first(), runs.last()) else {
        return Ok((Vec::new(), None));
    };
    let longest = if hand_on {
        // Later runs may reach further back than these.
        usize::MAX
    } else {
        runs.iter().map(|run| run.range.end).max().unwrap_or(0)
    };
    let window = finder_window(options, longest);
    let adopted = handed.and_then(|handed| {
        handed.adopt_with_room(first.window, first.range.start, first.offset, window, ROOM)
    });
    let from = adopted.as_ref().map(|&(_, from)| from);
    let RunTree { tree, stretches } = match adopted {
        Some((run, _)) => run,
        None => RunTree {
            tree: Rar50TreeMatchFinder::with_room(window, ROOM, allowance)?,
            stretches: None,
        },
    };
    let stretches = match stretches {
        _ if options.parse_passes <= 1 => None,
        Some(stretches) => Some(stretches),
        None => Some(new_stretches(options, first.range.end, allowance)?),
    };
    let budget = Budget::new(runs, matches);
    let pieces = pieces(runs, from, options, budget.chunk);
    let group = Group {
        searched: pieces.iter().map(|_| Mutex::default()).collect(),
        runs,
        pieces,
        tree,
        stretches: stretches.map(Mutex::new),
        coding,
        distance_size: coding.distance_size()?,
        shares: crate::parallel::threads() * SHARES_PER_THREAD,
        budget,
        flow: Mutex::default(),
        coded: runs
            .iter()
            .map(|run| run.blocks.iter().map(|_| OnceLock::new()).collect())
            .collect(),
        failure: Mutex::default(),
        failed: AtomicBool::new(false),
        block_done,
        cancelled,
    };
    crate::parallel::scope(|scope| group.advance(scope));
    if let Some(error) = group.failure.into_inner().expect("no task panicked") {
        return Err(error);
    }
    let coded = group
        .coded
        .into_iter()
        .map(|run| {
            let blocks = run
                .into_iter()
                .map(|block| block.into_inner().expect("every block is coded"));
            Buffer::collect(blocks, allowance)
        })
        .collect::<Result<_>>()?;
    let tree = group.tree;
    let handed =
        (hand_on && tree.journals() && last.range.len() >= options.nice()).then(|| HandedTree {
            run: RunTree {
                tree,
                stretches: group
                    .stretches
                    .map(|stretches| stretches.into_inner().expect("no task panicked")),
            },
            origin: last.offset,
            from: last.offset + taken_back(&last.range, options),
            end: last.offset + last.range.end,
            cells: last.offset + last.range.start,
        });
    Ok((coded, handed))
}

/// Where the positions start whose descents a run takes back: those that a
/// window running on past its end would compare further.
fn taken_back(run: &Range<usize>, options: EncodeOptions) -> usize {
    (run.end + 1).saturating_sub(options.nice())
}

/// Cuts `runs` into chunks of up to `chunk`, with the history of any run the
/// tree does not hold it for. `from` is where the positions start that are
/// missing from a tree handed on to the first run.
fn pieces(
    runs: &[TreeRun<'_>],
    from: Option<usize>,
    options: EncodeOptions,
    chunk: usize,
) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    for (index, run) in runs.iter().enumerate() {
        let range = &run.range;
        let before = index
            .checked_sub(1)
            .map(|index| &runs[index].range)
            .filter(|_| run.follows);
        let mut opens = before.is_none() && index > 0;
        let held = match before {
            None if index == 0 && from.is_some() => from,
            None => (range.start == 0).then_some(0),
            Some(before) => {
                let judged = (range.start + 1).saturating_sub(noise::REACH);
                let agree = noise::cells_agree(
                    &run.window[..range.end],
                    tree_history(range.start, options).start.min(judged)..judged,
                    range.start,
                    before.start,
                );
                (agree && before.len() >= options.nice()).then(|| taken_back(before, options))
            }
        };
        if held.is_none() {
            let history = tree_history(range.start, options);
            for start in history.clone().step_by(chunk) {
                pieces.push(Piece {
                    run: index,
                    positions: start..(start + chunk).min(history.end),
                    blocks: None,
                    tail: start,
                    forget: start == history.start,
                    opens: std::mem::take(&mut opens),
                });
            }
        }
        let mut start = range.start;
        let mut open = false;
        for (block, &(end, _)) in run.blocks.iter().enumerate() {
            let end = range.start + end;
            // One chunk holds every descent the run takes back.
            let short = start > taken_back(range, options);
            match pieces.last_mut().filter(|_| open) {
                Some(piece) if short || end - piece.positions.start <= chunk => {
                    piece.positions.end = end;
                    piece.blocks.as_mut().expect("a run's piece").1.push(end);
                }
                _ => pieces.push(Piece {
                    run: index,
                    positions: start..end,
                    blocks: Some((block, vec![end])),
                    tail: if open {
                        start
                    } else {
                        held.unwrap_or(range.start)
                    },
                    forget: opens,
                    opens: std::mem::take(&mut opens),
                }),
            }
            open = true;
            start = end;
        }
    }
    pieces
}

impl Group<'_> {
    fn chunk<'c>(&'c self, piece: &'c Piece) -> Chunk<'c> {
        let options = self.coding.options;
        let run = &self.runs[piece.run].range;
        let taken_back = match piece.blocks {
            Some(_) if run.len() >= options.nice() => taken_back(run, options),
            _ => usize::MAX,
        };
        Chunk {
            input: &self.runs[piece.run].window[..run.end],
            tail: piece.tail..piece.positions.start,
            positions: piece.positions.clone(),
            blocks: piece.blocks.as_ref().map(|(_, ends)| &ends[..]),
            oldest: tree_history(run.start, options).start,
            taken_back,
            cells: run.start,
            nice: options.nice(),
            max_distance: options.max_match_distance,
            cut: options.tree_cut(),
        }
    }

    fn fail(&self, error: Error) {
        let mut failure = self.failure.lock().expect("no task panicked");
        failure.get_or_insert(error);
        // Only now, as the searches this stops fail as cancelled.
        self.failed.store(true, Ordering::Relaxed);
    }

    fn stopped(&self) -> bool {
        self.failed.load(Ordering::Relaxed) || (self.cancelled)()
    }

    /// Starts whatever can start: blocks ready to be priced, and the search
    /// of the next piece.
    fn advance<'s>(&'s self, scope: &Scope<'s>) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        let piece = {
            let mut flow = self.flow.lock().expect("no task panicked");
            while let Some(&(piece, block, bytes)) = flow.ready.front() {
                // A lone block always fits: a search leaves room for one.
                if flow.pricing > 0 && flow.held + bytes > self.budget.matches {
                    break;
                }
                flow.ready.pop_front();
                flow.held += bytes;
                flow.pricing += 1;
                scope.spawn(move |scope| self.price(scope, piece, block, bytes));
            }
            let Some(piece) = self.pieces.get(flow.next).filter(|_| !flow.searching) else {
                return;
            };
            let bytes = match piece.blocks {
                Some(_) => piece.positions.len() as u64 * SEARCHED_BYTES,
                None => 0,
            };
            let room = flow.held + bytes + self.budget.block <= self.budget.matches;
            let idle = flow.ahead == 0 && flow.pricing == 0;
            if !idle && !(room && flow.ahead < self.budget.ahead) {
                return;
            }
            flow.searching = true;
            flow.ahead += 1;
            flow.held += bytes;
            flow.next += 1;
            flow.next - 1
        };
        if let Err(error) = self.start_search(scope, piece) {
            self.fail(error);
        }
    }

    fn start_search<'s>(&'s self, scope: &Scope<'s>, index: usize) -> Result<()> {
        let piece = &self.pieces[index];
        let chunk = self.chunk(piece);
        if piece.forget {
            self.tree.forget();
        }
        if let Some(stretches) = self.stretches.as_ref().filter(|_| piece.opens) {
            stretches.lock().expect("no task panicked").forget();
        }
        self.tree.open_chunk(&chunk);
        let split = Split::new(&chunk, self.shares, self.coding.allowance)?;
        let shares = split.shares();
        let tasks = shares + usize::from(self.stretches.is_some());
        let searched = Arc::new(Searched {
            split,
            shares: (0..shares).map(|_| OnceLock::new()).collect(),
            links: OnceLock::new(),
            left: AtomicUsize::new(tasks),
        });
        *self.searched[index].lock().expect("no task panicked") = Some(searched.clone());
        // The heaviest share is the first, and a thread takes up what it
        // spawned last.
        for task in (0..tasks).rev() {
            let searched = searched.clone();
            scope.spawn(move |scope| {
                if self.failed.load(Ordering::Relaxed) {
                    return;
                }
                if let Err(error) = self.search(piece, &searched, task) {
                    return self.fail(error);
                }
                if searched.left.fetch_sub(1, Ordering::AcqRel) == 1 {
                    self.finish_search(scope, index, &searched);
                }
            });
        }
        Ok(())
    }

    /// Searches share `task` of a piece, or past the last share links its
    /// stretches.
    fn search(&self, piece: &Piece, searched: &Searched, task: usize) -> Result<()> {
        let allowance = self.coding.allowance;
        let chunk = self.chunk(piece);
        if let Some(share) = searched.shares.get(task) {
            let runs = self
                .tree
                .search_share(&chunk, &searched.split, task, allowance, &|| self.stopped())?;
            let set = share.set(runs);
            debug_assert!(set.is_ok(), "a share is searched once");
            return Ok(());
        }
        let stretches = self.stretches.as_ref().expect("a task for the stretches");
        let mut stretches = stretches.lock().expect("no task panicked");
        // As wide as the run's own would be.
        let options = self.coding.options;
        let window = chunk.input.len() - chunk.oldest;
        if !stretches.serves(finder_window(options, window)) {
            *stretches = new_stretches(options, window, allowance)?;
        }
        if piece.blocks.is_none() {
            stretches.catch_up(chunk.input, chunk.oldest, piece.positions.end);
            return Ok(());
        }
        let links = stretches.link(
            chunk.input,
            piece.positions.clone(),
            chunk.oldest,
            STRETCHES_AHEAD,
            allowance,
        )?;
        let set = searched.links.set(links);
        debug_assert!(set.is_ok(), "stretches are linked once");
        Ok(())
    }

    fn finish_search<'s>(&'s self, scope: &Scope<'s>, index: usize, searched: &Searched) {
        let piece = &self.pieces[index];
        let blocks = piece.blocks.as_ref().map_or(0, |(_, ends)| ends.len());
        searched.left.store(blocks, Ordering::Release);
        {
            let mut flow = self.flow.lock().expect("no task panicked");
            flow.searching = false;
            if blocks == 0 {
                flow.ahead -= 1;
                *self.searched[index].lock().expect("no task panicked") = None;
            } else {
                flow.held -= piece.positions.len() as u64 * SEARCHED_BYTES;
                flow.held += searched.bytes(piece);
            }
            for block in 0..blocks {
                let len = piece.block(block).len();
                let runs = searched.shares().map(|share| share.count_in(block)).sum();
                let bytes = priced_bytes(len, runs);
                flow.ready.push_back((index, block, bytes));
            }
        }
        self.advance(scope);
    }

    /// Collects, prices and codes a block, counted for `bytes`.
    fn price<'s>(&'s self, scope: &Scope<'s>, index: usize, block: usize, bytes: u64) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        let piece = &self.pieces[index];
        let run = &self.runs[piece.run];
        let (first, _) = piece.blocks.as_ref().expect("a piece with blocks");
        let at = first + block;
        let range = piece.block(block);
        let slot = &self.searched[index];
        let searched = slot.lock().expect("no task panicked").clone();
        let searched = searched.expect("a piece is held until its blocks are collected");
        let packed = self.collect(piece, &searched, block).and_then(|matches| {
            if searched.left.fetch_sub(1, Ordering::AcqRel) == 1 {
                let held = searched.bytes(piece);
                *slot.lock().expect("no task panicked") = None;
                drop(searched);
                let mut flow = self.flow.lock().expect("no task panicked");
                flow.ahead -= 1;
                flow.held -= held;
                drop(flow);
                self.advance(scope);
            } else {
                drop(searched);
            }
            price_block(
                &run.window[..run.range.end],
                range.clone(),
                run.records.map_or(NO_RECORDS, |records| &records[at]),
                run.blocks[at].1,
                matches,
                self.distance_size,
                self.coding,
            )
        });
        let packed = packed.and_then(|packed| {
            if (self.block_done)(range.len()) {
                Ok(packed)
            } else {
                Err(Error::Cancelled)
            }
        });
        match packed {
            Ok(packed) => {
                let set = self.coded[piece.run][at].set(packed);
                debug_assert!(set.is_ok(), "a block is coded once");
            }
            Err(error) => return self.fail(error),
        }
        {
            let mut flow = self.flow.lock().expect("no task panicked");
            flow.pricing -= 1;
            flow.held -= bytes;
        }
        self.advance(scope);
    }

    /// What [`OptimalCollector::collect`] collects for the piece's block
    /// `number`, from what the shares found.
    fn collect(&self, piece: &Piece, searched: &Searched, number: usize) -> Result<BlockMatches> {
        let BlockCoding {
            options, allowance, ..
        } = *self.coding;
        let run = &self.runs[piece.run].range;
        let combined = &self.runs[piece.run].window[..run.end];
        let block = piece.block(number);
        let mut cursors: Vec<RunCursor> =
            searched.shares().map(|share| share.block(number)).collect();
        let count: usize = searched.shares().map(|share| share.count_in(number)).sum();
        // A match measured past the nice length can add a run, and is then
        // committed to unless the block ends first.
        let measured = block.len() / options.nice() + options.nice();
        let mut matches = BlockMatches {
            runs: Buffer::with_capacity(count + measured.min(block.len()) + 1, allowance)?,
            starts: Buffer::with_capacity(block.len() + 1, allowance)?,
            commits: Buffer::new(allowance),
        };
        // A stretch from before the run's reach is too far back to be offered.
        let links = searched.links.get();
        let link = |pos: usize| match links.map(|links| links[pos - piece.positions.start]) {
            None | Some(StretchLinks::NONE) => match_finder::NO_POSITION,
            Some(link) => link as usize,
        };
        let mut committed_through = block.start;
        for pos in block.clone() {
            matches.starts.push_admitted(matches.runs.len() as u32);
            let (share, count) = searched.split.found(pos - piece.positions.start);
            if count == 0 {
                continue;
            }
            let share_runs = searched.shares[share].get().expect("a searched share");
            let found = share_runs.take(&mut cursors[share], count);
            if pos < committed_through || options.max_match_candidates == 0 {
                continue;
            }
            let before = matches.runs.len();
            for &run in found {
                matches.runs.push(run)?;
            }
            let avail = combined.len() - pos;
            measure_past_nice(
                combined,
                pos,
                avail.min(options.nice()),
                avail.min(MAX_ENCODER_MATCH_LENGTH),
                block.end,
                pos.min(options.max_match_distance),
                links.map(|_| {
                    |ahead: &mut [usize]| {
                        for (start, distance) in (pos + 1..).zip(ahead) {
                            if start + MAX_ENCODER_MATCH_LENGTH > combined.len() {
                                return;
                            }
                            // The newest position the index held at `pos`.
                            let mut copy = link(start);
                            while copy != match_finder::NO_POSITION && copy > pos {
                                copy = link(copy);
                            }
                            if copy < pos {
                                *distance = start - copy;
                            }
                        }
                    }
                }),
                link(pos),
                &mut matches.runs,
                before,
            )?;
            committed_through = matches
                .commit(before, pos, block.end, options)?
                .unwrap_or(committed_through);
        }
        matches.starts.push_admitted(matches.runs.len() as u32);
        Ok(matches)
    }
}

impl Piece {
    /// The positions of the piece's block `block`.
    fn block(&self, block: usize) -> Range<usize> {
        let (_, ends) = self.blocks.as_ref().expect("a piece with blocks");
        let start = match block.checked_sub(1) {
            Some(before) => ends[before],
            None => self.positions.start,
        };
        start..ends[block]
    }
}

impl Searched {
    fn shares(&self) -> impl Iterator<Item = &ShareRuns> {
        self.shares
            .iter()
            .map(|share| share.get().expect("a searched share"))
    }

    /// What it holds.
    fn bytes(&self, piece: &Piece) -> u64 {
        let marks = piece.positions.len() * (1 + size_of::<u32>());
        (self.shares().map(ShareRuns::bytes).sum::<usize>() + marks) as u64
    }
}

#[cfg(all(test, feature = "parallel"))]
#[path = "shared_tree_tests.rs"]
mod tests;
