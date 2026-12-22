//! The first tokens of a block the optimal parse prices more than once.

use super::short_matches::THREE_REACH;
use super::*;

/// The least bytes in a block whose seed takes matches of two and three bytes
/// at all. In a smaller one the codes they need can cost more than they save,
/// and the passes after take them only where they are worth an unused symbol's
/// price.
pub(super) const SHORT_SEED_BLOCK: usize = 16 * 1024;

/// How far back the seed takes two and three bytes from. The format reaches
/// further, at a price near that of as many literals.
const SHORT_SEED_REACH: [u32; 2] = [32, 512];

/// How many bytes further a match has to reach to be worth coding its distance
/// over again, or a literal before it.
const MARGIN: usize = 2;

/// Walks the block once, taking the longest match collected at each position
/// it comes to unless the next position has a longer one.
///
/// The optimal parse needs code lengths for its prices, and the code lengths
/// come from a parse. These tokens are only as good as a lazy parse's, but
/// their code lengths are the block's own, so the pass priced with them lands
/// about where one after a pass at guessed prices would, and the walk costs a
/// small part of a pass.
///
/// The passes after start from its choices and do not go far from them. What
/// matters is that it keeps to a remembered distance where one would do:
/// tables with codes for many distances make more of them look cheap.
pub(super) fn seed_tokens(
    combined: &[u8],
    block: Range<usize>,
    options: EncodeOptions,
    matches: &BlockMatches,
    tokens: &mut Buffer<EncodeToken>,
) -> Result<()> {
    let Range { start, end } = block;
    let room = |pos: usize| (end - pos).min(MAX_ENCODER_MATCH_LENGTH);
    // The longest match collected, where its distance is worth its length.
    let longest = |pos: usize| {
        let index = pos - start;
        let runs = matches.starts[index] as usize..matches.starts[index + 1] as usize;
        matches.runs[runs]
            .last()
            .map(|&(length, distance)| ((length as usize).min(room(pos)), distance as usize))
            .filter(|&(length, distance)| length >= 4 + usize::from(distance > THREE_REACH))
    };
    let mut short_matches =
        (end - start >= SHORT_SEED_BLOCK).then(|| ShortMatches::new(combined, start));
    let shortest = if short_matches.is_some() { 2 } else { 4 };

    tokens.clear();
    let mut state = EncoderMatchState::default();
    let mut pos = start;
    while pos < end {
        let mut taken = None;
        if room(pos) >= 4 {
            let max_distance = pos.min(options.max_match_distance);
            // Where a match at `distance` gets to, going on past up to
            // `differing` bytes that are not the same. Such a byte costs a
            // literal and the same distance once more, which together are
            // less than another distance.
            let reach = |mut length: usize, distance: usize, differing: usize| {
                if (1..=max_distance).contains(&distance) {
                    for _ in 0..differing {
                        if length + 1 >= room(pos) {
                            break;
                        }
                        length += 1;
                        length +=
                            match_length(combined, pos + length, distance, room(pos) - length);
                    }
                }
                length
            };
            let last = state.reps[0];
            let repeat = longest_repeat(combined, pos, &state, max_distance, room(pos));
            // Whether a match of `length` elsewhere gets past what the last
            // distance has after one literal.
            let outreaches_last = |length: usize| length + MARGIN >= reach(0, last, 1);
            taken = repeat.filter(|&(length, distance)| {
                length >= shortest && (distance == last || outreaches_last(length))
            });
            // A distance the data keeps to for longer than the last one is
            // worth its bits, although no one match at it may be.
            let fresh = longest(pos).filter(|&(length, distance)| {
                let (kept, at) = taken.unwrap_or((0, last));
                reach(length, distance, 1) > reach(kept, at, 2) + MARGIN
            });
            if let Some(fresh) = fresh {
                // A position with room for four bytes is not the block's last.
                let better_next = longest(pos + 1).is_some_and(|(next, _)| next > fresh.0);
                taken = (!better_next).then_some(fresh);
            } else if let (None, Some(finder)) = (taken, &mut short_matches) {
                let word = u32::from_le_bytes(combined[pos..pos + 4].try_into().unwrap());
                let [two, three] = finder.at(combined, pos, word, max_distance);
                if (1..=SHORT_SEED_REACH[1]).contains(&three) && outreaches_last(3) {
                    taken = Some((3, three as usize));
                } else if (1..=SHORT_SEED_REACH[0]).contains(&two) && outreaches_last(2) {
                    taken = Some((2, two as usize));
                }
            }
        }
        match taken {
            Some((length, distance)) => {
                tokens.push(EncodeToken::Match { length, distance })?;
                state.remember(length, distance);
                pos += length;
            }
            None => {
                tokens.push(EncodeToken::Literal(combined[pos]))?;
                pos += 1;
            }
        }
    }
    Ok(())
}

/// The longest match at `pos` of the four remembered distances, however short,
/// and which distance has it. `room` is at least four bytes.
#[inline(always)]
fn longest_repeat(
    combined: &[u8],
    pos: usize,
    state: &EncoderMatchState,
    max_distance: usize,
    room: usize,
) -> Option<(usize, usize)> {
    let word = |at: usize| u32::from_le_bytes(combined[at..at + 4].try_into().unwrap());
    let here = word(pos);
    let mut best = None;
    for distance in state.reps {
        if distance == 0 || distance > max_distance {
            continue;
        }
        let differing = word(pos - distance) ^ here;
        let length = if differing == 0 {
            4 + match_length(combined, pos + 4, distance, room - 4)
        } else {
            differing.trailing_zeros() as usize / 8
        };
        if best.is_none_or(|(longest, _)| length > longest) {
            best = Some((length, distance));
        }
    }
    best
}
