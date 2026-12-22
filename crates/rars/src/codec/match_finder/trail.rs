//! Descents inside a run of one byte.
//!
//! Where a byte repeats `left` more times from a position, the position
//! before it matches it for exactly that long and is the first node its
//! descent meets. The nodes that descent then meets first are ones the
//! position before passed: those that part from the run before it ends do so
//! at the same byte for both positions, and so stay on the same side, linked
//! to each other already. That is the side the position before is not on, which
//! the byte the run ends at decides. None of them lengthens the match. So a
//! descent can hang the whole chain of them by its top and go on below the
//! last.
//!
//! Zeroes all have one hash, which one share must put in, and in binaries
//! that share is what every chunk waits for.

use super::super::{Descent, Runs, Son, TreeMatchFinder, Visitor, NO_POSITION};
use super::Chunk;
use crate::codec::workspace::Buffer;
use crate::codec::Result;

/// The nodes the last descent inside a run of one byte passed on the side that
/// the next descent in the run meets them on.
pub(super) struct Trail {
    /// The position it was for.
    pos: usize,
    /// Where the last run looked at ends.
    end: usize,
    chain: Chain,
}

impl Trail {
    /// The fewest nodes a descent may take for the trail to pay for itself.
    const WORTH_NODES: usize = 64;
    /// The fewest bytes left of a run whose nodes are worth keeping.
    const LEAST: usize = 8;

    pub(super) fn worthwhile(chunk: &Chunk<'_>) -> bool {
        // An impatient descent spends more of its budget on some nodes than
        // on others, which a chain does not say.
        chunk.cut.nodes >= Self::WORTH_NODES && chunk.cut.impatience == 0
    }

    pub(super) fn new() -> Self {
        Self {
            pos: NO_POSITION,
            end: 0,
            chain: Chain::new(),
        }
    }

    /// How many times the byte at `pos` repeats from there, itself included,
    /// if a descent there can use the trail. Positions are asked after in
    /// order.
    #[inline(always)]
    pub(super) fn left(&mut self, chunk: &Chunk<'_>, pos: usize) -> Option<usize> {
        let input = chunk.input;
        if pos >= self.end {
            let word = input.get(pos..pos + Self::LEAST)?;
            let word = u64::from_le_bytes(word.try_into().unwrap());
            if word != (word & 0xff) * 0x0101_0101_0101_0101 {
                return None;
            }
            let next = pos + 1;
            self.end = next + crate::codec::fast::match_length(input, next, 1, input.len() - next);
        }
        let left = self.end - pos;
        (left >= Self::LEAST && left < (input.len() - pos).min(chunk.nice)).then_some(left)
    }

    /// The descent of `pos`, from which one byte repeats `left` times
    /// ([`Self::left`]).
    pub(super) fn descend<S: Son>(
        &mut self,
        tree: &TreeMatchFinder,
        son: &S,
        chunk: &Chunk<'_>,
        (pos, hash, left): (usize, usize, usize),
        out: &mut Buffer<(u32, u32)>,
    ) -> Result<()> {
        let input = chunk.input;
        let mut descent = tree.start_in(chunk, pos, hash);
        let before = std::mem::replace(&mut self.pos, pos);
        // Whether each position of the run compares lesser than the next.
        let lesser = input[pos] < input[pos + left];
        let mut runs = Runs::new(Some(out));
        if before != NO_POSITION && before + 1 == pos && !descent.is_over() {
            debug_assert_eq!(descent.current, before);
            runs.found((left as u32, 1))?;
            descent.longest = left;
            if lesser {
                self.follow::<true, false, _>(tree, son, &mut descent, left);
            } else {
                self.follow::<false, true, _>(tree, son, &mut descent, left);
            }
        } else {
            self.chain.len = 0;
        }
        let mut visitor = Trailed {
            runs,
            chain: &mut self.chain,
            keeps_lesser: !lesser,
        };
        let done = tree.go_on::<true, _, _>(son, input, chunk.cut, &mut descent, &mut visitor)?;
        debug_assert!(done, "nothing asked for a pause");
        Ok(())
    }

    /// Takes `descent` past the position before, which compares lesser or
    /// not, and the chain on the other side of it.
    #[inline(always)]
    fn follow<const LESSER: bool, const OTHER: bool, S: Son>(
        &mut self,
        tree: &TreeMatchFinder,
        son: &S,
        descent: &mut Descent,
        left: usize,
    ) {
        let before = descent.current;
        let pair = |pos: usize| tree.slot(pos) << 1;
        descent.budget -= 1;
        descent.pass::<LESSER, _>(son, before, (before, pair(before)), left);
        self.chain.keep(descent.lowest, left, descent.budget);
        let nodes = self.chain.nodes();
        if let (Some(&(top, _)), Some(&(last, len))) = (nodes.first(), nodes.last()) {
            debug_assert_eq!(descent.current, top);
            descent.budget -= nodes.len();
            descent.pass::<OTHER, _>(son, top, (last, pair(last)), len);
        }
    }
}

/// The nodes a descent passed on one side, each linked to the next: ever
/// older, and sharing ever more bytes with its position.
struct Chain {
    nodes: [(usize, usize); Self::MOST],
    len: usize,
}

impl Chain {
    /// Nodes past these are left for the next descent to compare again.
    const MOST: usize = 128;

    fn new() -> Self {
        Self {
            nodes: [(0, 0); Self::MOST],
            len: 0,
        }
    }

    #[inline(always)]
    fn push(&mut self, node: usize, len: usize) {
        if let Some(slot) = self.nodes.get_mut(self.len) {
            *slot = (node, len);
            self.len += 1;
        }
    }

    fn nodes(&self) -> &[(usize, usize)] {
        &self.nodes[..self.len]
    }

    /// Keeps up to `most` nodes from the top that are no older than `lowest`
    /// and share fewer than `below` bytes.
    fn keep(&mut self, lowest: usize, below: usize, most: usize) {
        while let Some(&(node, len)) = self.nodes().last() {
            if len < below && node >= lowest {
                break;
            }
            self.len -= 1;
        }
        self.len = self.len.min(most);
    }
}

struct Trailed<'a, 'b> {
    runs: Runs<'a>,
    chain: &'b mut Chain,
    /// Whether the chain is of the nodes that compare lesser, or greater.
    keeps_lesser: bool,
}

impl Visitor for Trailed<'_, '_> {
    #[inline(always)]
    fn found(&mut self, run: (u32, u32)) -> Result<()> {
        self.runs.found(run)
    }

    #[inline(always)]
    fn passed<const LESSER: bool>(&mut self, node: usize, len: usize) {
        if LESSER == self.keeps_lesser {
            self.chain.push(node, len);
        }
    }
}
