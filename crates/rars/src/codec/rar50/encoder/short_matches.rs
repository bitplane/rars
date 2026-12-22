//! The two- and three-byte matches of the optimal parse.
//!
//! They only pay close by, and the format can only code them there: past
//! [`TWO_REACH`] a match has to be a byte longer, and past [`THREE_REACH`]
//! two. So the parse looks them up as it goes, in tables small enough for
//! the stack and a core's own cache, rather than ask the match finder.

use super::match_finder::mix;
use super::{match_length, EncodeOptions, EncoderMatchState};
use std::ops::Range;

/// How far back a two-byte match can be.
pub(super) const TWO_REACH: usize = 0x100;
/// How far back a three-byte match can be.
pub(super) const THREE_REACH: usize = 0x2000;

/// How far back the parses that do not price their matches take a two-byte and
/// a three-byte match.
const NEAR_REACH: [u32; 2] = [32, 512];

/// The least bytes in a block such a parse takes them in. In a smaller one the
/// codes they need can cost more than they save.
pub(super) const SHORT_BLOCK: usize = 16 * 1024;

const TWO_BITS: u32 = 12;
const THREE_BITS: u32 = 14;

/// Where a parse last met each two and each three bytes.
///
/// Entries are positions' low 16 bits, and share slots, so one only says
/// where to look: what it names is a match if the bytes there are the same.
/// That also makes it the last such match, however old the entry was: a later
/// one would have replaced it. So a block finds the same in any window that
/// holds what it can reach back to.
pub(super) struct ShortMatches {
    twos: [u16; 1 << TWO_BITS],
    threes: [u16; 1 << THREE_BITS],
    /// The first position put in, counted as `THREE_REACH + 1` to leave empty
    /// entries out of reach.
    base: usize,
    /// The first position not put in.
    next: usize,
}

impl ShortMatches {
    /// Holds what the block of `input` from `start` can reach back to.
    pub(super) fn new(input: &[u8], start: usize) -> Self {
        let base = start.saturating_sub(THREE_REACH);
        let mut this = Self {
            twos: [0; 1 << TWO_BITS],
            threes: [0; 1 << THREE_BITS],
            base,
            next: base,
        };
        this.catch_up(input, start);
        this
    }

    /// Puts in the positions up to `pos` that the parse stepped over.
    #[inline(always)]
    fn catch_up(&mut self, input: &[u8], pos: usize) {
        while self.next < pos {
            let at = self.next;
            let Some(word) = input.get(at..at + 4) else {
                self.next = pos;
                return;
            };
            self.swap(at, u32::from_le_bytes(word.try_into().unwrap()));
        }
    }

    /// Puts `pos` in and returns how far back the entries it replaces are.
    #[inline(always)]
    fn swap(&mut self, pos: usize, word: u32) -> (usize, usize) {
        self.next = pos + 1;
        let stamp = (pos - self.base + THREE_REACH + 1) as u16;
        let two = &mut self.twos[mix(word & 0xffff, TWO_BITS)];
        let three = &mut self.threes[mix(word & 0xff_ffff, THREE_BITS)];
        let back = (stamp.wrapping_sub(*two), stamp.wrapping_sub(*three));
        (*two, *three) = (stamp, stamp);
        (usize::from(back.0), usize::from(back.1))
    }

    /// The distances of a two-byte and a three-byte match at `pos`, whose
    /// first four bytes are `word`, no further back than `most`, or zero for
    /// none. Positions are asked after in order.
    #[inline(always)]
    pub(super) fn at(&mut self, input: &[u8], pos: usize, word: u32, most: usize) -> [u32; 2] {
        self.catch_up(input, pos);
        let (two, three) = self.swap(pos, word);
        // Without a branch on whether there is a match, which data decides.
        let check = |back: usize, reach: usize, mask: u32| {
            let within = back.wrapping_sub(1) < reach.min(most);
            let from = pos - if within { back } else { 0 };
            let there = u32::from_le_bytes(input[from..from + 4].try_into().unwrap());
            if within & ((there ^ word) & mask == 0) {
                back as u32
            } else {
                0
            }
        };
        [
            check(two, TWO_REACH, 0xffff),
            check(three, THREE_REACH, 0xff_ffff),
        ]
    }

    /// The length and distance of a match at `pos` near enough to take without
    /// knowing what it costs. Four bytes from `pos` must be readable.
    #[inline(always)]
    pub(super) fn near(&mut self, input: &[u8], pos: usize, most: usize) -> Option<(usize, usize)> {
        let word = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap());
        let [two, three] = self.at(input, pos, word, most);
        if (1..=NEAR_REACH[1]).contains(&three) {
            Some((3, three as usize))
        } else if (1..=NEAR_REACH[0]).contains(&two) {
            Some((2, two as usize))
        } else {
            None
        }
    }
}

/// The matches under four bytes of the lazy and greedy parses, for positions
/// where they find no longer one.
pub(super) struct ShortSearch {
    /// Whether the block is long enough for any, and the parse takes matches.
    on: bool,
    fresh: Option<ShortMatches>,
}

impl ShortSearch {
    /// With `fresh`, also finds them at distances that are not remembered.
    pub(super) fn new(
        input: &[u8],
        block: &Range<usize>,
        options: EncodeOptions,
        fresh: bool,
    ) -> Self {
        let on = block.len() >= SHORT_BLOCK && options.max_match_candidates != 0;
        Self {
            on,
            fresh: (on && fresh).then(|| ShortMatches::new(input, block.start)),
        }
    }

    /// The match to take at `pos`, `room` bytes before the block's end.
    #[inline(always)]
    pub(super) fn at(
        &mut self,
        input: &[u8],
        pos: usize,
        room: usize,
        state: &EncoderMatchState,
        max_distance: usize,
    ) -> Option<(usize, usize)> {
        if !self.on || room < 4 {
            return None;
        }
        longest_repeat(input, pos, state, max_distance, room)
            .filter(|&(length, _)| length >= 2)
            .or_else(|| self.fresh.as_mut()?.near(input, pos, max_distance))
    }
}

/// The longest match at `pos` of the four remembered distances, however short,
/// and which distance has it. `room` is at least four bytes.
#[inline(always)]
pub(super) fn longest_repeat(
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
