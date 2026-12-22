//! The hash chains of a window, linked before any of it is parsed.
//!
//! A [`super::match_finder::MatchFinder`] is filled by the parse as it goes,
//! so each parse needs one of its own and has to put its history in first.
//! These links are only read, so every block of a wave is parsed over one set
//! of them, on any thread.

use super::match_finder::mix;
use super::workspace::{Allowance, Buffer};
use super::Result;
use std::ops::Range;

const HASH_BITS: u32 = 17;
const BUCKETS: usize = 1 << HASH_BITS;

/// How much of the window is linked as one piece, beside the others.
const PIECE: usize = 1024 * 1024;

/// How far each position of a range lies past the one before it that has the
/// same hash.
#[derive(Debug)]
pub(crate) struct ChainLinks {
    /// 0 where no such position is within reach.
    back: Buffer<u32>,
    /// The position `back` starts at.
    origin: usize,
}

/// Where in a piece each hash first and last occurs, counted from one.
struct Ends {
    first: Buffer<u32>,
    last: Buffer<u32>,
}

struct Piece<'a> {
    back: &'a mut [u32],
    ends: Result<Ends>,
}

impl ChainLinks {
    /// Links the positions `range` of `input` that are less than 4 GiB and at
    /// most `reach` apart, and some that are further.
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
            // Positions in a piece are counted in 32 bits.
            1 << 31
        };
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
                link_piece::<false>(bytes, at.back, allowance)
            } else {
                link_piece::<true>(bytes, at.back, allowance)
            };
        });
        let ends = pieces
            .iter_mut()
            .map(|piece| std::mem::replace(&mut piece.ends, empty()))
            .collect::<Result<Vec<_>>>()?;
        if !alone {
            crate::parallel::for_each_mut(&mut pieces, |index, at| {
                link_to_pieces_before(at.back, &ends[..=index], piece, reach);
            });
        }
        Ok(Self { back, origin })
    }

    /// How far before `pos` the next older position of its chain is, or 0 at
    /// the chain's end.
    #[inline(always)]
    pub(crate) fn back(&self, pos: usize) -> usize {
        self.back[pos - self.origin] as usize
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
    allowance: &Allowance,
) -> Result<Ends> {
    let mut first = Buffer::filled(if FIRST { BUCKETS } else { 0 }, 0u32, allowance)?;
    let mut last = Buffer::filled(BUCKETS, 0u32, allowance)?;
    for ((here, back), word) in (1u32..).zip(back).zip(bytes.windows(4)) {
        let hash = mix(
            u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
            HASH_BITS,
        );
        let before = std::mem::replace(&mut last[hash], here);
        if before != 0 {
            *back = here - before;
        } else if FIRST {
            first[hash] = here;
        }
    }
    Ok(Ends { first, last })
}

/// Links where each hash first occurs in the last piece of `ends`, whose links
/// `back` are, to where it last occurs in the pieces before.
fn link_to_pieces_before(back: &mut [u32], ends: &[Ends], piece: usize, reach: usize) {
    let Some((this, before)) = ends.split_last() else {
        return;
    };
    // How many pieces before this one a position in it can reach into.
    let reached = reach.div_ceil(piece).min(before.len());
    let before = &before[before.len() - reached..];
    for (hash, &first) in this.first.iter().enumerate() {
        if first == 0 {
            continue;
        }
        for (pieces, ends) in (1..).zip(before.iter().rev()) {
            let last = ends.last[hash];
            if last != 0 {
                let distance = pieces * piece + first as usize - last as usize;
                back[first as usize - 1] = u32::try_from(distance).unwrap_or(0);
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
                last.insert(mix(u32::from_le_bytes(word), HASH_BITS), pos)
                    .map(|before| pos - before)
            });
            let found = links.back(pos);
            match expected {
                Some(distance) if distance <= reach => assert_eq!(found, distance, "at {pos}"),
                Some(distance) => assert!(found == 0 || found == distance, "at {pos}"),
                None => assert_eq!(found, 0, "at {pos}"),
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
