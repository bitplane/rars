//! Descents for different hashes, taken in turns by one thread.
//!
//! In a large window most of a descent's time goes on waiting for nodes that
//! no cache holds, each of which only the node before it names. Descents for
//! different hashes touch none of the same links, though, so while one waits
//! for its next node another can go on. A position whose hash already has a
//! descent under way waits for it to end.
//!
//! Descents end out of order, so what they find is held back until every
//! position before has been reported.

use super::super::{make_way, Descent, Son, TreeMatchFinder, Visitor, TREE_MAX_RUNS};
use super::{Chunk, Report};
use crate::codec::Result;

/// How many descents are under way at once.
const LANES: usize = 16;

/// How many positions can be started, or waiting to be, past the oldest not
/// yet reported.
const IN_FLIGHT: usize = 256;

/// Stands for a lane without a descent, as no hash does.
const NO_HASH: u32 = u32::MAX;

pub(super) struct Interleaved {
    /// The first `live` have descents under way.
    lanes: [Lane; LANES],
    /// The hash of each lane's descent.
    hashes: [u32; LANES],
    live: usize,
    /// The lane that goes on next.
    turn: usize,
    /// A descent pauses before a node further back than this.
    far: usize,
    /// Positions count up as they are pushed, and position `n` has slot
    /// `n % IN_FLIGHT` until it is reported.
    pushed: usize,
    reported: usize,
    held: [Held; IN_FLIGHT],
}

#[derive(Clone, Copy, Default)]
struct Lane {
    descent: Descent,
    /// Which slot of [`Interleaved::held`] its position has.
    slot: usize,
    /// The slots of the first and last position waiting for it to end.
    waiting: Option<(usize, usize)>,
}

/// A position pushed and not yet reported.
#[derive(Clone, Copy, Default)]
struct Held {
    pos: usize,
    done: bool,
    found: usize,
    runs: [(u32, u32); TREE_MAX_RUNS],
    /// The slot of the next position waiting for the same lane, where there
    /// is one.
    next: usize,
}

impl Interleaved {
    /// The fewest nodes a descent may take, and the smallest window it may
    /// search, for turns to pay for themselves. A smaller window's nodes are
    /// mostly in cache.
    const WORTH_NODES: usize = 32;
    const WORTH_WINDOW: usize = 16 << 20;
    /// Positions no further back than this are still in a core's own cache,
    /// with their links.
    const FAR: usize = 64 * 1024;

    /// How far back a node has to be for a descent to pause before it, if
    /// pausing is worthwhile at all.
    pub(super) fn worthwhile(tree: &TreeMatchFinder, chunk: &Chunk<'_>) -> Option<usize> {
        (tree.window() >= Self::WORTH_WINDOW
            && chunk.cut.nodes >= Self::WORTH_NODES
            && chunk.positions.len() <= tree.room())
        .then_some(Self::FAR)
    }

    pub(super) fn new(far: usize) -> Self {
        Self {
            lanes: [Lane::default(); LANES],
            hashes: [NO_HASH; LANES],
            live: 0,
            turn: 0,
            far,
            pushed: 0,
            reported: 0,
            held: [Held::default(); IN_FLIGHT],
        }
    }

    /// Takes on the descent of `pos`, which comes after every position
    /// before it, once there is room for it.
    #[inline]
    pub(super) fn push<S: Son>(
        &mut self,
        tree: &TreeMatchFinder,
        son: &S,
        chunk: &Chunk<'_>,
        (pos, hash): (usize, usize),
        report: &mut Report<'_>,
    ) -> Result<()> {
        while self.pushed - self.reported == IN_FLIGHT {
            self.go_on(tree, son, chunk, report)?;
        }
        let slot = self.pushed % IN_FLIGHT;
        loop {
            // Without a branch per lane, for the compiler to compare them all
            // at once.
            let same = self
                .hashes
                .iter()
                .enumerate()
                .fold(
                    LANES,
                    |same, (lane, &at)| {
                        if at == hash as u32 {
                            lane
                        } else {
                            same
                        }
                    },
                );
            if let Some(lane) = self.lanes.get_mut(same) {
                let first = match lane.waiting {
                    Some((first, last)) => {
                        self.held[last].next = slot;
                        first
                    }
                    None => slot,
                };
                lane.waiting = Some((first, slot));
                break;
            }
            if self.live < LANES {
                self.lanes[self.live] = Lane {
                    descent: tree.start_in(chunk, pos, hash),
                    slot,
                    waiting: None,
                };
                self.hashes[self.live] = hash as u32;
                self.live += 1;
                break;
            }
            self.go_on(tree, son, chunk, report)?;
        }
        let held = &mut self.held[slot];
        (held.pos, held.done, held.found) = (pos, false, 0);
        self.pushed += 1;
        Ok(())
    }

    /// Ends every descent under way and reports what is held.
    pub(super) fn finish<S: Son>(
        &mut self,
        tree: &TreeMatchFinder,
        son: &S,
        chunk: &Chunk<'_>,
        report: &mut Report<'_>,
    ) -> Result<()> {
        while self.live > 0 {
            self.go_on(tree, son, chunk, report)?;
        }
        debug_assert_eq!(self.pushed, self.reported);
        Ok(())
    }

    /// Goes on with one descent as far as its next pause.
    #[inline(always)]
    fn go_on<S: Son>(
        &mut self,
        tree: &TreeMatchFinder,
        son: &S,
        chunk: &Chunk<'_>,
        report: &mut Report<'_>,
    ) -> Result<()> {
        if self.turn >= self.live {
            self.turn = 0;
        }
        let turn = self.turn;
        let lane = &mut self.lanes[turn];
        let mut visitor = Pausing {
            held: &mut self.held[lane.slot],
            far: self.far,
        };
        let descent = &mut lane.descent;
        if !tree.go_on::<true, _, _>(son, chunk.input, chunk.cut, descent, &mut visitor)? {
            son.prefetch(tree.slot(descent.current) << 1);
            crate::unsafe_code::simd::prefetch(chunk.input, descent.current + descent.shared());
            self.turn += 1;
            return Ok(());
        }
        visitor.held.done = true;
        if let Some((first, last)) = lane.waiting {
            let held = &self.held[first];
            let hash = self.hashes[turn] as usize;
            *lane = Lane {
                descent: tree.start_in(chunk, held.pos, hash),
                slot: first,
                waiting: (first != last).then_some((held.next, last)),
            };
        } else {
            self.live -= 1;
            self.lanes[turn] = self.lanes[self.live];
            self.hashes[turn] = self.hashes[self.live];
            self.hashes[self.live] = NO_HASH;
        }
        while self.reported < self.pushed {
            let held = &self.held[self.reported % IN_FLIGHT];
            if !held.done {
                break;
            }
            if held.found != 0 {
                report.search(held.pos, |out| {
                    out.extend_admitted(&held.runs[..held.found]);
                    Ok(())
                })?;
            }
            self.reported += 1;
        }
        Ok(())
    }
}

/// Has a descent pause before a node too far back to be in cache.
struct Pausing<'a> {
    held: &'a mut Held,
    far: usize,
}

impl Visitor for Pausing<'_> {
    #[inline(always)]
    fn found(&mut self, run: (u32, u32)) -> Result<()> {
        match self.held.runs.get_mut(self.held.found) {
            Some(slot) => {
                *slot = run;
                self.held.found += 1;
            }
            None => make_way(&mut self.held.runs, run),
        }
        Ok(())
    }

    #[inline(always)]
    fn pauses(&self, back: usize) -> bool {
        back > self.far
    }
}
