//! The hash chains of a window, linked before any of it is parsed.
//!
//! A [`super::match_finder::MatchFinder`] is filled by the parse as it goes,
//! so each parse needs one of its own and has to put its history in first.
//! These links are only read, so every block of a wave is parsed over one set
//! of them, on any thread.

use super::match_finder::mixed;
use super::workspace::{Allowance, Buffer};
use super::Result;
use std::ops::Range;

const HASH_BITS: u32 = 17;
const BUCKETS: usize = 1 << HASH_BITS;

/// How much of the window is linked as one piece, beside the others.
const PIECE: usize = 1024 * 1024;

/// How much is where the pieces are linked one after another.
const SERIAL_PIECE: usize = 16 * 1024 * 1024;

/// The furthest a link reaches, and one more. A position in a piece is counted
/// from up to here in 32 bits, however long the pieces are: what is in reach
/// must not depend on the threads.
const REACH_END: u32 = u32::MAX - SERIAL_PIECE as u32;

/// How far each position of a range lies past the one before it that has the
/// same hash.
#[derive(Debug)]
pub(crate) struct ChainLinks {
    /// Further than the reach where no such position is within it. The bits
    /// over `distances` are the older position's [`tag`].
    back: Buffer<u32>,
    /// The bits of a link that hold the distance.
    distances: u32,
    /// The position `back` starts at.
    origin: usize,
}

/// The bits of a product of [`mixed`] that its hash leaves out, from the top of
/// the word down. Four bytes whose hash is the same and whose tag is not differ.
#[inline(always)]
fn tag(product: u32) -> u32 {
    product << HASH_BITS
}

/// Where in a piece each hash first and last occurs, counted from past the
/// reach, or 0. `last` holds the position's tag as a link does.
struct Ends {
    first: Buffer<u32>,
    last: Buffer<u32>,
}

struct Piece<'a> {
    back: &'a mut [u32],
    ends: Result<Ends>,
}

impl ChainLinks {
    /// Links the positions `range` of `input` that are at most `reach` and less
    /// than [`REACH_END`] apart.
    pub(crate) fn build(
        input: &[u8],
        range: Range<usize>,
        reach: usize,
        allowance: &Allowance,
    ) -> Result<Self> {
        let origin = range.start;
        let window = &input[range];
        let mut back = Buffer::filled(window.len(), 0u32, allowance)?;
        let hashed = window.len().saturating_sub(3);
        let piece = if crate::parallel::may_nest() {
            PIECE
        } else {
            SERIAL_PIECE
        };
        // Counting from past the reach makes a hash not seen yet, 0, look like
        // one that is out of reach.
        let base = u32::try_from(reach.min(window.len()))
            .map_or(REACH_END, |reach| reach.saturating_add(1).min(REACH_END));
        let largest = base + piece.min(hashed) as u32;
        let distances = u32::MAX >> largest.leading_zeros();
        back[hashed..].fill(distances);
        let empty = || -> Result<Ends> {
            Ok(Ends {
                first: Buffer::new(allowance),
                last: Buffer::new(allowance),
            })
        };
        let mut pieces = Vec::with_capacity(hashed.div_ceil(piece));
        for back in back[..hashed].chunks_mut(piece) {
            pieces.push(Piece {
                back,
                ends: empty(),
            });
        }
        let alone = pieces.len() == 1;
        crate::parallel::for_each_mut(&mut pieces, |index, at| {
            let bytes = &window[index * piece..];
            at.ends = if alone {
                link_piece::<false>(bytes, at.back, base, distances, allowance)
            } else {
                link_piece::<true>(bytes, at.back, base, distances, allowance)
            };
        });
        let ends = pieces
            .iter_mut()
            .map(|piece| std::mem::replace(&mut piece.ends, empty()))
            .collect::<Result<Vec<_>>>()?;
        if !alone {
            crate::parallel::for_each_mut(&mut pieces, |index, at| {
                link_to_pieces_before(at.back, &ends[..=index], piece, base, distances);
            });
        }
        Ok(Self {
            back,
            distances,
            origin,
        })
    }

    #[cfg(test)]
    pub(crate) fn back(&self, pos: usize) -> usize {
        self.link(pos).0
    }

    /// How far before `pos` the next older position of its chain is, further
    /// than the reach at the chain's end, and what [`Self::may_match`] needs to
    /// know of that position.
    #[inline(always)]
    pub(crate) fn link(&self, pos: usize) -> (usize, u32) {
        let link = self.back[pos - self.origin];
        ((link & self.distances) as usize, link)
    }

    /// The tag of the four bytes `word`, for [`Self::may_match`].
    #[inline(always)]
    pub(crate) fn tag_of(word: u32) -> u32 {
        tag(mixed(word))
    }

    /// Whether the position `link` leads to may start with the four bytes
    /// `tag` is of. Only to be asked in the chain of those bytes. It saves
    /// reading bytes that are seldom in the cache.
    #[inline(always)]
    pub(crate) fn may_match(&self, link: u32, tag: u32) -> bool {
        (link ^ tag) & !self.distances == 0
    }

    /// What the links of `window` positions take, and beside them, while they
    /// are built, the ends of the pieces' chains.
    pub(crate) fn bytes_for_window(window: usize) -> (u64, u64) {
        let ends = 2 * (BUCKETS * size_of::<u32>()) as u64;
        (
            (window as u64).saturating_mul(size_of::<u32>() as u64),
            (window.div_ceil(PIECE).max(1) as u64).saturating_mul(ends),
        )
    }
}

/// Links the positions of `back`, whose bytes start `bytes`, to one another.
/// Without `FIRST`, where each hash first occurs is left out.
fn link_piece<const FIRST: bool>(
    bytes: &[u8],
    back: &mut [u32],
    base: u32,
    distances: u32,
    allowance: &Allowance,
) -> Result<Ends> {
    let mut first = Buffer::filled(if FIRST { BUCKETS } else { 0 }, 0u32, allowance)?;
    let mut last = Buffer::filled(BUCKETS, 0u32, allowance)?;
    for ((here, back), word) in (base..).zip(back).zip(bytes.windows(4)) {
        let product = mixed(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        let hash = (product >> (32 - HASH_BITS)) as usize;
        let before = std::mem::replace(&mut last[hash], here | (tag(product) & !distances));
        *back = (here - (before & distances)) | (before & !distances);
        if FIRST && before == 0 {
            first[hash] = here;
        }
    }
    Ok(Ends { first, last })
}

/// Links where each hash first occurs in the last piece of `ends`, whose links
/// `back` are, to where it last occurs in the pieces before.
fn link_to_pieces_before(back: &mut [u32], ends: &[Ends], piece: usize, base: u32, distances: u32) {
    let Some((this, before)) = ends.split_last() else {
        return;
    };
    // How many pieces before this one a position in it can reach into.
    let reached = (base as usize).div_ceil(piece).min(before.len());
    let before = &before[before.len() - reached..];
    for (hash, &first) in this.first.iter().enumerate() {
        if first == 0 {
            continue;
        }
        for (pieces, ends) in (1..).zip(before.iter().rev()) {
            let last = ends.last[hash];
            if last != 0 {
                let distance = pieces * piece + first as usize - (last & distances) as usize;
                if distance < base as usize {
                    back[(first - base) as usize] = distance as u32 | (last & !distances);
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every link within reach, against a search for it.
    fn check(input: &[u8], range: Range<usize>, reach: usize) {
        let links = ChainLinks::build(input, range.clone(), reach, &Allowance::default()).unwrap();
        let mut last = std::collections::HashMap::new();
        for pos in range.clone() {
            let expected = input[pos..range.end].first_chunk::<4>().and_then(|&word| {
                last.insert(mixed(u32::from_le_bytes(word)) >> (32 - HASH_BITS), pos)
                    .map(|before| pos - before)
            });
            let found = links.back(pos);
            match expected {
                Some(distance) if distance <= reach => {
                    assert_eq!(found, distance, "at {pos}");
                    let word = |at: usize| u32::from_le_bytes(*input[at..].first_chunk().unwrap());
                    let (here, older) = (word(pos), word(pos - found));
                    let may_match = links.may_match(links.link(pos).1, ChainLinks::tag_of(here));
                    let tags_differ = (tag(mixed(here)) ^ tag(mixed(older))) & !links.distances;
                    assert_eq!(may_match, tags_differ == 0, "at {pos}");
                    assert!(may_match || here != older, "at {pos}");
                }
                _ => assert!(found > reach.min(range.len()), "at {pos}"),
            }
        }
    }

    #[test]
    fn links_name_the_position_before_with_the_same_hash_across_pieces() {
        let mut state = 9u32;
        let noise: Vec<u8> = (0..3 * PIECE + 77)
            .map(|at| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                // Quiet stretches leave chains that skip whole pieces.
                if at / (PIECE / 2) % 3 == 1 {
                    0
                } else {
                    (state >> 27) as u8
                }
            })
            .collect();
        for threads in [1, 2, 8] {
            let _cap = crate::parallel::ThreadCap::set(Some(threads));
            for reach in [PIECE / 2, PIECE, 4 * PIECE] {
                check(&noise, 0..noise.len(), reach);
            }
            check(&noise, 12_345..2 * PIECE + 3, 2 * PIECE);
            for length in 0..6 {
                check(&noise, 100..100 + length, 64);
            }
        }
    }
}
