//! Match finders shared by the LZ encoders.
//!
//! [`MatchFinder`] is a hash chain. Positions are indexed into a
//! single-bucket-per-hash chain: `head` maps a hash of the `MIN_MATCH` bytes
//! at a position to the most recently inserted position, and `prev` links each
//! inserted position to the previous position with the same hash. Walking a
//! chain therefore visits candidates from the smallest distance to the
//! largest, so callers can stop as soon as a candidate falls outside their
//! window. Inserting costs one store, so a caller can skip past bytes it has
//! already decided about for free, which is what the lazy encoders do.
//!
//! `TreeMatchFinder` keeps the positions sharing a hash in a binary tree
//! ordered by the bytes that follow them, after LZMA. One descent finds every
//! improving match and re-hangs the tree under the new position, and each node
//! on the way down narrows a proven-prefix bound, so the descent never re-reads
//! bytes it has already matched. That is what a deep chain walk cannot avoid,
//! and why the tree serves the optimal parse, which searches at every position
//! anyway. The price is that inserting *is* a descent, so history cannot be
//! seeded cheaply, and the tree costs six bytes per byte of window up to
//! 16 MiB, and eight past it, against the chain's four.
//!
//! `prev` holds one link per position in a window rather than one per position
//! in the input, indexed by position modulo the window. A link is only followed
//! while the candidate it names is inside the window, and a slot is only reused
//! once the position it held has fallen out, so the two never overlap. That
//! bounds the finder by the window instead of by the data, which is what lets
//! one finder span every block of a member: rebuilding it per block meant
//! rehashing the whole history each time.
//!
//! Links are 32 bits, so the window costs four bytes per byte it covers rather
//! than eight, and twice as many links share a cache line. Positions past four
//! gigabytes keep only their low half; `resolve` measures back from the newest
//! position inserted to recover the rest.

#[cfg(feature = "write")]
use super::noise::NoiseScan;
use super::workspace::{Allowance, Buffer};
use super::Result;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU8, Ordering::Relaxed};

/// Sentinel for "no position" in `head`/`prev` chains.
pub(crate) const NO_POSITION: usize = usize::MAX;

/// The sentinel as it is stored. A position whose low 32 bits are all set is
/// indistinguishable from it and ends its chain one link early. That costs one
/// candidate every four gigabytes and cannot cost correctness: a caller
/// confirms every candidate by comparing the bytes at it.
const NO_LINK: u32 = u32::MAX;

/// Reads a stored link back as the position it names, given the newest position
/// the finder holds.
///
/// Only the low 32 bits of a position survive storage. No link names a position
/// newer than `newest`, so measuring back from `newest` recovers it exactly
/// whenever the input fits in 32 bits, and within four gigabytes of the true one
/// when it does not. Neither case can underflow: below four gigabytes the stored
/// link is the position itself and so no higher than `newest`, and above it the
/// distance is a `u32` and `newest` is not.
fn resolve(newest: usize, link: u32) -> usize {
    if link == NO_LINK {
        return NO_POSITION;
    }
    newest - (newest as u32).wrapping_sub(link) as usize
}

/// The multiplier of [`mix`].
const MIX: u32 = 0x9E37_79B1;

/// The multiplicative mix every finder hashes with.
pub(super) fn mix(value: u32, bits: u32) -> usize {
    (mixed(value) >> (32 - bits)) as usize
}

/// The whole product [`mix`] takes its hash from the top of. Different for
/// every value.
#[inline(always)]
pub(super) fn mixed(value: u32) -> u32 {
    value.wrapping_mul(MIX)
}

/// Which of up to 64 positions a hash share owns, as bits from the first:
/// those whose four bytes of `bytes`, times [`MIX`], are from `low` to `low +
/// most`. `bytes` runs three past the last position.
///
/// It takes no branch per position, since a share owns about one position
/// in as many as there are shares and no branch predicts that. A whole 64
/// goes to [`crate::unsafe_code::simd::products_in_range`] where the CPU allows.
#[cfg(feature = "write")]
#[inline]
fn owned_positions(bytes: &[u8], low: u32, most: u32) -> u64 {
    if let Ok(block) = <&[u8; 67]>::try_from(bytes) {
        if let Some(owned) = crate::unsafe_code::simd::products_in_range(block, MIX, low, most) {
            return owned;
        }
    }
    owned_positions_portably(bytes, low, most)
}

/// [`owned_positions`] on any target. A whole 64 vectorizes on baseline
/// SSE2.
#[cfg(feature = "write")]
#[inline]
fn owned_positions_portably(bytes: &[u8], low: u32, most: u32) -> u64 {
    let owns = |word: &[u8]| {
        let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        word.wrapping_mul(MIX).wrapping_sub(low) <= most
    };
    let mut flags = [false; 64];
    if let Ok(bytes) = <&[u8; 67]>::try_from(bytes) {
        for (bit, flag) in flags.iter_mut().enumerate() {
            *flag = owns(&bytes[bit..bit + 4]);
        }
    } else {
        for (flag, word) in flags.iter_mut().zip(bytes.windows(4)) {
            *flag = owns(word);
        }
    }
    flags
        .iter()
        .enumerate()
        .fold(0, |owned, (bit, &flag)| owned | u64::from(flag) << bit)
}

#[derive(Debug)]
pub(crate) struct MatchFinder<const MIN_MATCH: usize> {
    head: Buffer<u32>,
    prev: Buffer<u32>,
    mask: usize,
    hash_bits: u32,
    /// The highest position inserted so far, and so at least as high as any
    /// position a link can name. Truncated links are read back against it.
    newest: usize,
}

#[cfg(any(test, feature = "write"))]
impl<const MIN_MATCH: usize> MatchFinder<MIN_MATCH> {
    #[cfg(test)]
    pub(crate) fn new(window: usize) -> Self {
        Self::with_allowance(window, &Allowance::default()).expect("unlimited finder allocation")
    }

    /// More heads keep a long reach from crowding each chain with collisions.
    #[cfg(feature = "write")]
    pub(crate) fn for_reach(window: usize, reach: usize) -> Self {
        Self::build(window, Self::reach_hash_bits(reach), &Allowance::default())
            .expect("unlimited finder allocation")
    }

    /// What [`MatchFinder::for_reach`] allocates for this window and reach.
    #[cfg(feature = "write")]
    pub(crate) fn bytes_for_reach(window: usize, reach: usize) -> u64 {
        Self::bytes_with_hash_bits(window, Self::reach_hash_bits(reach))
    }

    #[cfg(feature = "write")]
    fn bytes_with_hash_bits(window: usize, hash_bits: u32) -> u64 {
        let links = window
            .max(1)
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX) as u64;
        let heads = 1u64 << hash_bits;
        links
            .saturating_add(heads)
            .saturating_mul(size_of::<u32>() as u64)
    }

    /// The most heads [`MatchFinder::for_reach`] hangs chains off, as bits.
    ///
    /// The 32-byte finder searches for long matches only, so a chain that
    /// shares its bucket with unrelated strings is mostly misses; it takes
    /// more heads than the LZ finders, whose collisions are a different trade.
    #[cfg(feature = "write")]
    const MAX_REACH_HASH_BITS: u32 = match MIN_MATCH {
        32 => 23,
        _ => 20,
    };

    /// Bits of heads beyond one head per position of reach.
    #[cfg(feature = "write")]
    const REACH_HASH_SLACK: u32 = match MIN_MATCH {
        32 => 1,
        _ => 0,
    };

    /// Heads follow the reach, not the window, so filling ahead offers the same candidates.
    #[cfg(feature = "write")]
    fn reach_hash_bits(reach: usize) -> u32 {
        (reach.max(1).next_power_of_two().trailing_zeros() + Self::REACH_HASH_SLACK)
            .clamp(Self::HASH_BITS, Self::MAX_REACH_HASH_BITS)
    }
}

impl<const MIN_MATCH: usize> MatchFinder<MIN_MATCH> {
    const HASH_BITS: u32 = match MIN_MATCH {
        3 => 16,
        4 | 6 | 32 => 17,
        _ => panic!("match finder supports MIN_MATCH of 3, 4, 6 or 32"),
    };

    /// Builds a finder that remembers the last `window` positions.
    ///
    /// The caller must not accept a match further back than `window`, which is
    /// the check it already makes against its own maximum distance. A link to a
    /// position that has fallen out of the window is still readable, and still
    /// names the position it named, so that check rejects it the same way it
    /// rejects a match that is merely too far away.
    pub(crate) fn with_allowance(window: usize, allowance: &Allowance) -> Result<Self> {
        Self::build(window, Self::HASH_BITS, allowance)
    }

    fn build(window: usize, hash_bits: u32, allowance: &Allowance) -> Result<Self> {
        let window = window
            .max(1)
            .checked_next_power_of_two()
            .ok_or(super::Error::InvalidData("finder window overflows"))?;
        Ok(Self {
            head: Buffer::filled(1 << hash_bits, NO_LINK, allowance)?,
            // Zero rather than the sentinel, and nothing reads it either way: a
            // link is only ever followed from a position that has been
            // inserted, and inserting a position writes its slot first. Zero
            // lets the allocator hand back pages it has not had to touch, so a
            // window wider than the data has reached costs nothing yet.
            prev: Buffer::filled(window, 0, allowance)?,
            mask: window - 1,
            hash_bits,
            newest: 0,
        })
    }

    #[cfg(feature = "write")]
    pub(crate) fn allowance(&self) -> Allowance {
        self.head.allowance()
    }

    /// How many positions back a link is kept.
    #[cfg(all(test, feature = "write"))]
    pub(crate) fn window(&self) -> usize {
        self.mask + 1
    }

    #[inline]
    fn hash(&self, input: &[u8], pos: usize) -> usize {
        let value = if MIN_MATCH == 3 {
            u32::from(input[pos])
                | (u32::from(input[pos + 1]) << 8)
                | (u32::from(input[pos + 2]) << 16)
        } else if MIN_MATCH == 32 {
            let (words, _) = input[pos..pos + 32].as_chunks::<8>();
            let wide = words
                .iter()
                .map(|&word| u64::from_le_bytes(word))
                .fold(0u64, |hash, word| {
                    (hash ^ word).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                });
            (wide ^ (wide >> 32)) as u32
        } else if MIN_MATCH == 6 {
            // Six bytes do not fit the 32-bit mix, so they get a 64-bit one,
            // whose top bits depend on every byte. One eight-byte load where
            // the input allows it, the same six bytes either way.
            let value = match input.get(pos..pos + 8) {
                Some(word) => {
                    u64::from_le_bytes(word.try_into().expect("eight bytes")) & 0xFFFF_FFFF_FFFF
                }
                None => {
                    let low = u32::from_le_bytes([
                        input[pos],
                        input[pos + 1],
                        input[pos + 2],
                        input[pos + 3],
                    ]);
                    u64::from(low)
                        | (u64::from(u16::from_le_bytes([input[pos + 4], input[pos + 5]])) << 32)
                }
            };
            return (value.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - self.hash_bits)) as usize;
        } else {
            u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
        };
        mix(value, self.hash_bits)
    }

    /// Records `pos` as a future match candidate. Positions too close to the
    /// end of the input to fit `MIN_MATCH` bytes are ignored.
    #[inline]
    pub(crate) fn insert(&mut self, input: &[u8], pos: usize) {
        if pos + MIN_MATCH <= input.len() {
            let hash = self.hash(input, pos);
            self.prev[pos & self.mask] = self.head[hash];
            self.head[hash] = pos as u32;
            self.newest = self.newest.max(pos);
        }
    }

    /// Returns the most recently inserted candidate sharing `pos`'s hash, or
    /// [`NO_POSITION`]. The caller must ensure at least `MIN_MATCH` bytes are
    /// readable at `pos`.
    pub(crate) fn first(&self, input: &[u8], pos: usize) -> usize {
        resolve(self.newest, self.head[self.hash(input, pos)])
    }

    /// For a finder filled ahead: skips candidates an in-order parse at `limit` has not inserted.
    #[cfg(feature = "write")]
    pub(crate) fn first_before(&self, pos: usize, limit: usize) -> usize {
        let mut candidate = self.previous(pos);
        while candidate != NO_POSITION && candidate >= limit {
            candidate = self.previous(candidate);
        }
        candidate
    }

    /// Returns the next-older candidate in `candidate`'s chain, or
    /// [`NO_POSITION`].
    pub(crate) fn previous(&self, candidate: usize) -> usize {
        let older = resolve(self.newest, self.prev[candidate & self.mask]);
        // Chains run newest to oldest. A link that does not step back is one
        // whose slot has been reused, or whose position wrapped past four
        // gigabytes; either way the chain ends here, which is what keeps the
        // walk finite. This also covers the sentinel, which is above every
        // position.
        if older >= candidate {
            return NO_POSITION;
        }
        older
    }
}

pub(crate) trait ChainRule {
    type Error;

    /// The byte a candidate must match before measuring, if there is one.
    fn probe(&mut self, distance: usize) -> Option<usize>;

    /// Check the prefix and measure a candidate, returning zero for a rejection.
    fn measure(&self, candidate: usize, distance: usize) -> usize;

    /// Consider a measured match. Return true to end the search.
    fn consider(
        &mut self,
        length: usize,
        distance: usize,
    ) -> std::result::Result<bool, Self::Error>;
}

/// Walk older candidates in distance order. The starting candidate and links
/// must be older than `pos`, or be `NO_POSITION`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(crate) fn walk_chain<R: ChainRule>(
    input: &[u8],
    pos: usize,
    mut candidate: usize,
    max_length: usize,
    max_distance: usize,
    mut remaining: usize,
    previous: impl Fn(usize) -> usize,
    rule: &mut R,
) -> std::result::Result<(), R::Error> {
    while candidate != NO_POSITION && remaining != 0 {
        let distance = pos - candidate;
        if distance > max_distance {
            break;
        }
        remaining -= 1;
        if visit(input, pos, candidate, distance, max_length, rule)? {
            break;
        }
        if remaining == 0 {
            break;
        }
        candidate = previous(candidate);
    }
    Ok(())
}

/// Probe, measure and consider one candidate. Returns true to end the walk.
#[inline(always)]
fn visit<R: ChainRule>(
    input: &[u8],
    pos: usize,
    candidate: usize,
    distance: usize,
    max_length: usize,
    rule: &mut R,
) -> std::result::Result<bool, R::Error> {
    if rule
        .probe(distance)
        .is_none_or(|probe| probe < max_length && input[candidate + probe] == input[pos + probe])
    {
        let length = rule.measure(candidate, distance);
        if length != 0 && rule.consider(length, distance)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// [`walk_chain`] one candidate at a time, for a caller that interleaves
/// several walks to keep their loads in flight together.
#[cfg(feature = "write")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChainWalk {
    candidate: usize,
    remaining: usize,
}

#[cfg(feature = "write")]
impl ChainWalk {
    #[inline]
    pub(crate) fn new(candidate: usize, remaining: usize) -> Self {
        Self {
            candidate,
            remaining,
        }
    }

    /// Look at the next candidate. Returns false once the walk is over, and
    /// keeps returning false after that.
    #[inline(always)]
    pub(crate) fn step<R: ChainRule>(
        &mut self,
        input: &[u8],
        pos: usize,
        max_length: usize,
        max_distance: usize,
        previous: impl Fn(usize) -> usize,
        rule: &mut R,
    ) -> std::result::Result<bool, R::Error> {
        let candidate = self.candidate;
        if candidate == NO_POSITION || self.remaining == 0 {
            return Ok(false);
        }
        let distance = pos - candidate;
        if distance > max_distance {
            self.remaining = 0;
            return Ok(false);
        }
        self.remaining -= 1;
        if visit(input, pos, candidate, distance, max_length, rule)? {
            self.remaining = 0;
            return Ok(false);
        }
        if self.remaining == 0 {
            return Ok(false);
        }
        self.candidate = previous(candidate);
        Ok(true)
    }
}

// Fusing insertion and lookup shares one hash and skips the self link.
impl MatchFinder<4> {
    /// Insert a readable position and return its first older candidate. Like
    /// the encoder's ordinary insertion schedule, positions arrive in order.
    #[inline]
    pub(crate) fn insert_and_first(&mut self, input: &[u8], pos: usize) -> usize {
        debug_assert!(pos + 4 <= input.len());
        self.record_and_first(self.hash(input, pos), pos)
    }

    /// Inserts each of `positions` in order, every one with four bytes
    /// readable at it: the stretch a parse steps over inside a match.
    #[cfg(feature = "write")]
    #[inline]
    pub(crate) fn insert_run(&mut self, input: &[u8], positions: std::ops::Range<usize>) {
        if positions.is_empty() {
            return;
        }
        debug_assert!(positions.start >= self.newest);
        debug_assert!(positions.end + 3 <= input.len());
        let last = positions.end - 1;
        for pos in positions {
            let hash = self.hash(input, pos);
            self.prev[pos & self.mask] = self.head[hash];
            self.head[hash] = pos as u32;
        }
        self.newest = self.newest.max(last);
    }

    #[inline]
    fn record_and_first(&mut self, hash: usize, pos: usize) -> usize {
        debug_assert!(pos >= self.newest);
        let previous = self.head[hash];
        self.prev[pos & self.mask] = previous;
        self.head[hash] = pos as u32;
        self.newest = pos;
        // The ordinary first() sees the sentinel rather than this position,
        // so it never reaches its otherwise valid previous link.
        if pos as u32 == NO_LINK {
            return NO_POSITION;
        }
        let older = if pos <= u32::MAX as usize {
            previous as usize
        } else {
            resolve(self.newest, previous)
        };
        if older < pos {
            older
        } else {
            NO_POSITION
        }
    }

    /// Preserve the ordinary collector's candidate visits, cutoffs and every
    /// improving run, including sub-four-byte hash collisions. A verified
    /// four-byte prefix only needs its remaining suffix compared again.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn collect_improving(
        &self,
        input: &[u8],
        pos: usize,
        first: usize,
        max_length: usize,
        max_distance: usize,
        cut: usize,
        nice: usize,
        out: &mut Buffer<(u32, u32)>,
    ) -> std::result::Result<(), crate::codec::Error> {
        if self.newest <= u32::MAX as usize {
            self.collect_improving_with_positions::<true>(
                input,
                pos,
                first,
                max_length,
                max_distance,
                cut,
                nice,
                out,
            )
        } else {
            self.collect_improving_with_positions::<false>(
                input,
                pos,
                first,
                max_length,
                max_distance,
                cut,
                nice,
                out,
            )
        }
    }

    #[inline]
    fn previous_for_collection<const SHORT: bool>(&self, candidate: usize) -> usize {
        let raw = self.prev[candidate & self.mask];
        let older = if SHORT {
            // Before wrapping, raw links are absolute positions. The sentinel
            // is also >= every candidate, so the same rejection covers it.
            raw as usize
        } else {
            resolve(self.newest, raw)
        };
        if older >= candidate {
            NO_POSITION
        } else {
            older
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn collect_improving_with_positions<const SHORT: bool>(
        &self,
        input: &[u8],
        pos: usize,
        mut first: usize,
        max_length: usize,
        max_distance: usize,
        cut: usize,
        nice: usize,
        out: &mut Buffer<(u32, u32)>,
    ) -> std::result::Result<(), crate::codec::Error> {
        debug_assert!(max_length >= 4 && pos + max_length <= input.len());
        if cut == 0 || nice == 0 {
            return Ok(());
        }
        let previous = |candidate| self.previous_for_collection::<SHORT>(candidate);
        while first != NO_POSITION && first >= pos {
            first = previous(first);
        }
        walk_chain(
            input,
            pos,
            first,
            max_length,
            max_distance,
            cut,
            previous,
            &mut ImprovingRuns {
                input,
                pos,
                max_length,
                stop_length: max_length.min(nice),
                prefix: u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()),
                longest: 0,
                out,
            },
        )
    }
}

struct ImprovingRuns<'a> {
    input: &'a [u8],
    pos: usize,
    max_length: usize,
    stop_length: usize,
    prefix: u32,
    longest: usize,
    out: &'a mut Buffer<(u32, u32)>,
}

impl ChainRule for ImprovingRuns<'_> {
    type Error = crate::codec::Error;

    #[inline]
    fn probe(&mut self, _distance: usize) -> Option<usize> {
        Some(self.longest)
    }

    #[inline]
    fn measure(&self, candidate: usize, distance: usize) -> usize {
        let difference = self.prefix
            ^ u32::from_le_bytes(self.input[candidate..candidate + 4].try_into().unwrap());
        if difference != 0 {
            (difference.trailing_zeros() / 8) as usize
        } else {
            4 + super::fast::match_length(self.input, self.pos + 4, distance, self.max_length - 4)
        }
    }

    #[inline]
    fn consider(
        &mut self,
        length: usize,
        distance: usize,
    ) -> std::result::Result<bool, crate::codec::Error> {
        if length > self.longest {
            self.out.push((length as u32, distance as u32))?;
            self.longest = length;
        }
        Ok(self.longest >= self.stop_length)
    }
}

/// The most runs [`TreeMatchFinder::matches`] reports for one position: the
/// longest found.
///
/// A descent through noise lengthens its match a byte or two at a time,
/// reporting each step, where a chain walk in recency order finds few
/// improvements. Uncapped, two-symbol noise averaged over twelve runs a
/// position, and a block job putting a 4 MiB dictionary of it in a tree
/// counted 229 MiB against the 151 MiB it is charged; at eight it counts
/// 133 MiB. On 32 MiB each of text, source and binaries at level 3 the
/// cap moves the output by at most five bytes.
pub(crate) const TREE_MAX_RUNS: usize = 8;

/// How far one descent of a [`TreeMatchFinder`] goes: at most `nodes` nodes,
/// and fewer where `impatience` gives up sooner on a position whose matches
/// stay short (see `EncodeOptions::tree_impatience`). A tree that took in a
/// run's history holds what the parse before it built only where both
/// descend with the same cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cut {
    pub(crate) nodes: usize,
    impatience: u8,
}

impl Cut {
    pub(crate) const fn new(nodes: usize, impatience: u8) -> Self {
        Self { nodes, impatience }
    }
}

impl From<usize> for Cut {
    fn from(nodes: usize) -> Self {
        Self::new(nodes, 0)
    }
}

/// At impatience 1 and up, a node that does not lengthen the longest match
/// while it is shorter than this counts as [`IMPATIENT_NODE`] nodes.
const IMPATIENT_SHORT: usize = 6;
const IMPATIENT_NODE: usize = 4;

/// A match an optimal parse's collector committed to, whose interior it does
/// not search.
///
/// The parse commits too, but it can reach a long match sooner, through a
/// remembered distance the collector never sees, step over the position where
/// the collector committed, and land inside the collector's match with nothing
/// searched there. Every byte to the end of that match would then be priced
/// as a literal. So the parse looks up what is left of the committed match
/// where it lands, which a search there would have found at least.
#[cfg(feature = "write")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct CommittedMatch {
    start: usize,
    /// The first position past the committed reach.
    pub(crate) end: usize,
    length: u32,
    distance: u32,
}

#[cfg(feature = "write")]
impl CommittedMatch {
    /// `run`, found at `pos`, committed to as far as `reach`.
    pub(crate) fn at(pos: usize, reach: usize, run: (u32, u32)) -> Self {
        Self {
            start: pos,
            end: pos + reach,
            length: run.0,
            distance: run.1,
        }
    }

    /// What is left of the committed match at `pos`, inside its reach, if
    /// that is still a match.
    pub(crate) fn tail(&self, pos: usize) -> Option<(u32, u32)> {
        let length = (self.length as usize).checked_sub(pos.checked_sub(self.start)?)?;
        (pos < self.end && length >= 4).then_some((length as u32, self.distance))
    }
}

/// A binary-tree match finder, after LZMA's BT4.
///
/// Positions sharing a hash of their first four bytes form a binary search
/// tree ordered by the bytes at them, newest position at the root. The two
/// children of each position live in `son`, one window slot per position as
/// with the chain finder's `prev`, and the same rules keep slot reuse and the
/// window from ever overlapping.
///
/// A window of up to 16 MiB stores each child as its distance back from the
/// node holding the link, in 24 bits ([`NarrowLinks`]): six bytes a slot
/// rather than eight. A child that far back has fallen out of the window, so
/// it is stored as no child, which a descent treats the same way. A larger
/// window stores truncated positions, read back with the position being
/// searched for as the reference, which is always the newest.
///
/// Positions with different hashes never link to each other, so each hash's
/// tree is built by its own insertions alone. That is what lets several
/// threads search one tree at once, each owning a share of the hashes
/// ([`shared`]). The links are atomics for that only: every access is
/// relaxed, and no link is touched by two threads at once.
///
/// Those threads read `origin` and `slots` at every node, so nothing another
/// thread writes may share their cache lines.
#[derive(Debug)]
#[repr(align(128))]
pub(crate) struct TreeMatchFinder {
    head: Buffer<AtomicU32>,
    /// Two links per window slot: the child whose bytes compare lesser first,
    /// then the greater-or-equal one, in LZMA's layout.
    son: Links,
    /// How many positions have a slot.
    slots: usize,
    /// How far back a descent goes: the window less one. A tree searched by
    /// several threads at once has more slots than that
    /// ([`Self::with_room`]).
    reach: usize,
    /// Position `pos` keeps its links in slot `pos + origin`, less
    /// [`Self::slots`] where that is past the last ([`Self::slot`]). It moves
    /// back as positions pass ([`Self::turn`]), so that the slot of every
    /// position in reach takes no division, and on when the tree is counted
    /// from a later position ([`Self::rebase`]).
    origin: std::sync::atomic::AtomicUsize,
}

impl TreeMatchFinder {
    #[cfg(test)]
    pub(crate) fn new(window: usize) -> Self {
        Self::with_allowance(window, &Allowance::default()).expect("unlimited finder allocation")
    }

    /// A finder storing truncated positions, as a window past 16 MiB does.
    #[cfg(all(test, feature = "write", feature = "parallel"))]
    fn with_wide_links(window: usize) -> Self {
        let mut finder = Self::new(window);
        finder.widen();
        finder
    }

    /// Gives an empty tree the links a window past 16 MiB has.
    #[cfg(all(test, feature = "write", feature = "parallel"))]
    fn widen(&mut self) {
        let links =
            Buffer::filled_with(2 * self.slots, || AtomicU32::new(0), &Allowance::default());
        self.son = Links::Wide(links.expect("unlimited finder allocation"));
    }
}

impl TreeMatchFinder {
    const HASH_BITS: u32 = 17;
    const MIN_MATCH: usize = 4;
    /// What the tree's heads and two links per window slot allocate.
    #[cfg(feature = "write")]
    pub(crate) fn bytes_for_window(window: usize) -> usize {
        let slots = window.max(1).next_power_of_two();
        (1 << Self::HASH_BITS) * size_of::<u32>() + Self::link_bytes_per_slot(slots) * slots
    }

    /// What the two links of one window slot take in a window of `window`
    /// positions.
    #[cfg(feature = "write")]
    pub(crate) fn link_bytes_per_slot(window: usize) -> usize {
        if window.max(1).next_power_of_two() <= NarrowLinks::MAX_WINDOW {
            size_of::<NarrowSlot>()
        } else {
            2 * size_of::<u32>()
        }
    }

    /// Builds a finder that remembers the last `window` positions, at six
    /// bytes of links per byte of window up to 16 MiB and eight past it.
    pub(crate) fn with_allowance(window: usize, allowance: &Allowance) -> Result<Self> {
        Self::with_room(window, 0, allowance)
    }

    /// [`Self::with_allowance`], with slots for `room` more positions than
    /// the window holds. Descents up to that many positions apart can then
    /// run side by side, as none writes a slot another can still reach.
    pub(crate) fn with_room(window: usize, room: usize, allowance: &Allowance) -> Result<Self> {
        let overflows = || super::Error::InvalidData("finder window overflows");
        let window = window
            .max(1)
            .checked_next_power_of_two()
            .ok_or_else(overflows)?;
        let slots = window.checked_add(room).ok_or_else(overflows)?;
        Ok(Self {
            head: Buffer::filled_with(1 << Self::HASH_BITS, || AtomicU32::new(NO_LINK), allowance)?,
            // Zero rather than the sentinel for the same reason as the chain
            // finder's `prev`: a slot is always written during its position's
            // own insertion before any link can lead to it.
            son: if window <= NarrowLinks::MAX_WINDOW {
                Links::Narrow(NarrowLinks(Buffer::filled_with(
                    slots,
                    NarrowSlot::default,
                    allowance,
                )?))
            } else {
                Links::Wide(Buffer::filled_with(
                    slots.checked_mul(2).ok_or_else(overflows)?,
                    || AtomicU32::new(0),
                    allowance,
                )?)
            },
            slots,
            reach: window - 1,
            origin: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Builds a finder for `window` holding `history` ([`Self::insert`]).
    /// `history` must fit in the window, and `len_limit` must keep to
    /// [`Self::matches`]'s rules.
    #[cfg(feature = "write")]
    pub(crate) fn seeded(
        window: usize,
        input: &[u8],
        history: std::ops::Range<usize>,
        len_limit: impl Fn(usize) -> usize,
        cut: Cut,
        allowance: &Allowance,
    ) -> Result<Self> {
        let finder = Self::with_allowance(window, allowance)?;
        debug_assert!(history.len() <= finder.window());
        finder.insert(input, history, len_limit, cut);
        Ok(finder)
    }

    /// Inserts the positions of `range` that have four bytes left, each with
    /// the descent [`Self::matches`] makes at `len_limit(pos)` and `cut`,
    /// reporting nothing. Noise is left out
    /// ([`super::noise::NoiseScan::skips`]), judged in cells counted from the
    /// end of `range`, where the run it is history for starts.
    #[cfg(feature = "write")]
    pub(crate) fn insert(
        &self,
        input: &[u8],
        range: std::ops::Range<usize>,
        len_limit: impl Fn(usize) -> usize,
        cut: Cut,
    ) {
        let end = range
            .end
            .min(input.len().saturating_sub(Self::MIN_MATCH - 1));
        let mut noise = NoiseScan::with_cells(range.end);
        for pos in range.start..end {
            if noise.skips(input, pos) {
                continue;
            }
            let hash = self.hash(input, pos);
            let inserted = self.descend::<true>(input, pos, hash, len_limit(pos), 0, cut, None);
            debug_assert!(
                inserted.is_ok(),
                "a descent reporting nothing allocates nothing"
            );
        }
    }

    #[inline]
    fn hash(&self, input: &[u8], pos: usize) -> usize {
        mix(
            u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]),
            Self::HASH_BITS,
        )
    }

    /// Starts loading what the descent at `pos` reads first, the newest
    /// position under its hash: its child links and its bytes. Called a
    /// position ahead, those misses overlap the descent before it.
    #[cfg(feature = "write")]
    #[inline]
    pub(crate) fn prefetch(&self, input: &[u8], pos: usize) {
        if pos + Self::MIN_MATCH > input.len() {
            return;
        }
        self.prefetch_newest(input, pos, self.hash(input, pos));
    }

    /// [`Self::prefetch`] at `pos`, whose hash is `hash`.
    #[cfg(feature = "write")]
    #[inline(always)]
    fn prefetch_newest(&self, input: &[u8], pos: usize, hash: usize) {
        let newest = resolve(pos, self.head[hash].load(Relaxed));
        if newest < pos && pos - newest <= self.reach {
            let pair = self.slot(newest) << 1;
            match &self.son {
                Links::Wide(son) => son.prefetch(pair),
                Links::Narrow(son) => son.prefetch(pair),
            }
            crate::unsafe_code::simd::prefetch(input, newest);
        }
    }

    /// Where `pos` keeps its two links.
    #[inline(always)]
    fn slot(&self, pos: usize) -> usize {
        let slot = pos.wrapping_add(self.origin.load(Relaxed));
        debug_assert!(slot < 2 * self.slots);
        if self.slots.is_power_of_two() {
            slot & (self.slots - 1)
        } else if slot < self.slots {
            slot
        } else {
            slot - self.slots
        }
    }

    /// Moves the slots' origin to where every position from `oldest`, for as
    /// many as there are slots, has one ([`Self::slot`]). No search may be
    /// running.
    #[inline(always)]
    fn turn(&self, oldest: usize) {
        let origin = self.origin.load(Relaxed);
        if oldest.wrapping_add(origin) >= self.slots {
            let turns = oldest.wrapping_add(origin) / self.slots;
            self.origin
                .store(origin.wrapping_sub(turns * self.slots), Relaxed);
        }
    }

    /// Each hash's head and the two child links of each window slot, as
    /// stored, for tests to compare whole trees.
    #[cfg(test)]
    fn links(&self) -> (Vec<u32>, Vec<u32>) {
        let head = self.head.iter().map(|link| link.load(Relaxed)).collect();
        let son = match &self.son {
            Links::Wide(son) => son.iter().map(|link| link.load(Relaxed)).collect(),
            Links::Narrow(son) => (0..2 * self.slots)
                .map(|index| son.stored(index) as u32)
                .collect(),
        };
        (head, son)
    }

    #[cfg(feature = "write")]
    pub(crate) fn allowance(&self) -> Allowance {
        self.head.allowance()
    }

    /// Finds the matches at `pos` and inserts `pos`, in one descent.
    ///
    /// Pushes `(length, distance)` pairs onto `out` with both strictly
    /// increasing, so each pair is the nearest distance found that reaches its
    /// length, and nothing shorter than four bytes or further than
    /// `max_distance` is reported. Comparing stops at `len_limit`, which must
    /// leave `pos + len_limit` readable; a pair whose length equals it may
    /// really extend further, which the caller measures if it cares. A node
    /// that matches the whole limit gives its place to the new position, since
    /// the two are interchangeable prefixes and the new one is nearer
    /// everything to come. `cut` bounds the nodes visited,
    /// and whatever hangs below the last one is cut off rather than left
    /// dangling. The caller must skip positions with fewer than four bytes
    /// left, as the tree collector does. On allocation refusal, discard the finder:
    /// the insertion may have been partially applied before output growth failed.
    pub(crate) fn matches(
        &mut self,
        input: &[u8],
        pos: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        out: &mut Buffer<(u32, u32)>,
    ) -> std::result::Result<(), crate::codec::Error> {
        self.matches_with_extension::<true>(input, pos, len_limit, max_distance, cut, out)
    }

    /// Whether a [`TreeJournal`] can name every link of this tree.
    #[cfg(feature = "write")]
    pub(crate) fn journals(&self) -> bool {
        self.slots <= 1 << 30
    }

    /// [`Self::matches`], noting every link it writes in `journal`. Only a
    /// tree that [`Self::journals`] can.
    #[cfg(feature = "write")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn matches_journaled(
        &self,
        input: &[u8],
        pos: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        out: &mut Buffer<(u32, u32)>,
        journal: &mut TreeJournal,
    ) -> std::result::Result<(), crate::codec::Error> {
        debug_assert!(self.journals());
        let lowest = self.lowest(pos);
        self.turn(lowest);
        match &self.son {
            Links::Wide(son) => self.journaled(
                son,
                input,
                pos,
                len_limit,
                max_distance,
                cut,
                lowest,
                out,
                journal,
            ),
            Links::Narrow(son) => self.journaled(
                son,
                input,
                pos,
                len_limit,
                max_distance,
                cut,
                lowest,
                out,
                journal,
            ),
        }
    }

    #[cfg(feature = "write")]
    #[allow(clippy::too_many_arguments)]
    fn journaled<S: Son>(
        &self,
        son: &S,
        input: &[u8],
        pos: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        lowest: usize,
        out: &mut Buffer<(u32, u32)>,
        journal: &mut TreeJournal,
    ) -> std::result::Result<(), crate::codec::Error> {
        let writes = &mut journal.writes;
        writes.reserve_total_capacity(writes.len() + cut.nodes + 3)?;
        let hash = self.hash(input, pos);
        writes.push_admitted((
            hash as u32 | TreeJournal::HEAD,
            self.head[hash].load(Relaxed),
        ));
        let son = Journaled {
            son,
            writes: std::cell::RefCell::new(writes),
        };
        self.descend_in::<true, _>(
            &son,
            input,
            pos,
            hash,
            len_limit,
            max_distance,
            cut,
            lowest,
            Some(out),
        )
    }

    /// Puts back every link `journal` noted, newest first, leaving the tree as
    /// it was before the first descent it journaled.
    #[cfg(feature = "write")]
    pub(crate) fn take_back(&self, journal: TreeJournal) {
        for &(index, raw) in journal.writes.iter().rev() {
            if index & TreeJournal::HEAD != 0 {
                self.head[(index & !TreeJournal::HEAD) as usize].store(raw, Relaxed);
                continue;
            }
            match &self.son {
                Links::Wide(son) => son.set_raw(index as usize, raw),
                Links::Narrow(son) => son.set_raw(index as usize, raw),
            }
        }
    }

    /// Counts the tree's positions from `base` on, as a window starting
    /// there does: positions before it drop out, and slots stay where they
    /// are, offset from the new positions. `newest` is the newest position
    /// it holds, as it counted them. Links that are distances need no
    /// rebasing.
    #[cfg(feature = "write")]
    pub(crate) fn rebase(&mut self, base: usize, newest: usize) {
        if base == 0 {
            return;
        }
        let rebase = |link: &AtomicU32| {
            let moved = match resolve(newest, link.load(Relaxed)) {
                NO_POSITION => NO_LINK,
                pos if pos < base => NO_LINK,
                pos => (pos - base) as u32,
            };
            link.store(moved, Relaxed);
        };
        self.head.iter().for_each(rebase);
        if let Links::Wide(son) = &self.son {
            const PIECE: usize = 1 << 20;
            crate::parallel::spread(son.len().div_ceil(PIECE), |piece| {
                let end = ((piece + 1) * PIECE).min(son.len());
                son[piece * PIECE..end].iter().for_each(rebase);
            });
        }
        let origin = self.origin.get_mut();
        *origin = origin.wrapping_add(base);
    }

    /// The window the tree remembers, a power of two.
    #[cfg(feature = "write")]
    pub(crate) fn window(&self) -> usize {
        self.reach + 1
    }

    /// How many more positions than the window the tree has slots for.
    #[cfg(feature = "write")]
    pub(crate) fn room(&self) -> usize {
        self.slots - self.window()
    }

    /// What the tree allocates.
    #[cfg(feature = "write")]
    pub(crate) fn bytes(&self) -> usize {
        self.head.len() * size_of::<u32>() + self.son.bytes_per_slot() * self.slots
    }

    // The scalar specialization is retained for differential tests only.
    fn matches_with_extension<const FAST: bool>(
        &mut self,
        input: &[u8],
        pos: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        out: &mut Buffer<(u32, u32)>,
    ) -> std::result::Result<(), crate::codec::Error> {
        let hash = self.hash(input, pos);
        self.descend::<FAST>(input, pos, hash, len_limit, max_distance, cut, Some(out))
    }

    /// The descent of [`Self::matches`], reporting to `out` when there is one.
    /// It touches only the links of `hash`'s tree and of `pos`'s slot, so
    /// descents for different hashes can run side by side.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn descend<const FAST: bool>(
        &self,
        input: &[u8],
        pos: usize,
        hash: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        out: Option<&mut Buffer<(u32, u32)>>,
    ) -> std::result::Result<(), crate::codec::Error> {
        let lowest = self.lowest(pos);
        self.turn(lowest);
        match &self.son {
            Links::Wide(son) => self.descend_in::<FAST, _>(
                son,
                input,
                pos,
                hash,
                len_limit,
                max_distance,
                cut,
                lowest,
                out,
            ),
            Links::Narrow(son) => self.descend_in::<FAST, _>(
                son,
                input,
                pos,
                hash,
                len_limit,
                max_distance,
                cut,
                lowest,
                out,
            ),
        }
    }

    /// The oldest position a descent at `pos` goes back to.
    #[inline(always)]
    fn lowest(&self, pos: usize) -> usize {
        pos.saturating_sub(self.reach)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn descend_in<const FAST: bool, S: Son>(
        &self,
        son: &S,
        input: &[u8],
        pos: usize,
        hash: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        lowest: usize,
        out: Option<&mut Buffer<(u32, u32)>>,
    ) -> std::result::Result<(), crate::codec::Error> {
        // The tree collector calls this only when at least four bytes remain.
        // Unlike the chain finder, it skips near-end positions before calling.
        debug_assert!(len_limit >= Self::MIN_MATCH && pos + len_limit <= input.len());
        let mut descent = self.start(pos, hash, len_limit, max_distance, cut, lowest);
        let done = self.go_on::<FAST, _, _>(son, input, cut, &mut descent, &mut Runs::new(out))?;
        debug_assert!(done, "nothing asked for a pause");
        Ok(())
    }

    /// Puts `pos` at the root of `hash`'s tree, with everything below it
    /// still to be hung.
    #[inline(always)]
    fn start(
        &self,
        pos: usize,
        hash: usize,
        len_limit: usize,
        max_distance: usize,
        cut: Cut,
        lowest: usize,
    ) -> Descent {
        // A load and a store rather than a swap, which would be a locked
        // instruction: no other thread touches this hash.
        let head = &self.head[hash];
        let current = resolve(pos, head.load(Relaxed));
        head.store(pos as u32, Relaxed);
        let pair = self.slot(pos) << 1;
        Descent {
            pos,
            len_limit,
            max_distance,
            lowest,
            current,
            floor: pos,
            budget: cut.nodes,
            longest: Self::MIN_MATCH - 1,
            ptr0: pair + 1,
            ptr1: pair,
            owner0: pos,
            owner1: pos,
            len0: 0,
            len1: 0,
        }
    }

    /// Goes on with `descent` until it is over, or until `visitor` has it
    /// pause and this returns false.
    #[inline(always)]
    fn go_on<const FAST: bool, S: Son, V: Visitor>(
        &self,
        son: &S,
        input: &[u8],
        cut: Cut,
        descent: &mut Descent,
        visitor: &mut V,
    ) -> std::result::Result<bool, crate::codec::Error> {
        // A copy, which registers can hold.
        let mut at = *descent;
        let (pos, len_limit) = (at.pos, at.len_limit);
        loop {
            // A candidate that does not step back is a reused slot or the
            // sentinel; one further back than the window has fallen out of it.
            // Either ends the descent, sealing both attachment points so no
            // stale link survives below them. A spent budget ends it the same
            // way, dropping whatever subtree the budget could not reach.
            if at.is_over() {
                son.hang(at.owner0, at.ptr0, NO_POSITION);
                son.hang(at.owner1, at.ptr1, NO_POSITION);
                return Ok(true);
            }
            let current = at.current;
            at.budget -= 1;
            let pair = self.slot(current) << 1;
            let mut len = at.shared();
            if FAST && len_limit - len >= 8 {
                // A word compares the first byte and the seven after it
                // without a branch on whether the first matches.
                let word = |at: usize| u64::from_le_bytes(input[at..at + 8].try_into().unwrap());
                let difference = word(current + len) ^ word(pos + len);
                if difference == 0 {
                    len += 8;
                    len +=
                        super::fast::match_length(input, pos + len, pos - current, len_limit - len);
                } else {
                    len += (difference.trailing_zeros() / 8) as usize;
                }
            } else if input[current + len] == input[pos + len] {
                len += 1;
                if FAST {
                    len +=
                        super::fast::match_length(input, pos + len, pos - current, len_limit - len);
                } else {
                    while len < len_limit && input[current + len] == input[pos + len] {
                        len += 1;
                    }
                }
            }
            // A node that matches no further than the bound it was entered
            // with cannot beat `longest`, which every node above it has
            // raised to its own length.
            if len > at.longest {
                if pos - current <= at.max_distance {
                    visitor.found((len as u32, (pos - current) as u32))?;
                }
                at.longest = len;
                if len == len_limit {
                    // The node's whole comparable prefix is the new
                    // position's prefix, so the new position adopts its
                    // children and the node drops out as the farther of
                    // two interchangeable candidates.
                    son.hang(at.owner1, at.ptr1, son.child(pos, current, pair));
                    son.hang(at.owner0, at.ptr0, son.child(pos, current, pair + 1));
                    return Ok(true);
                }
            } else if cut.impatience > 0 {
                // The node did not lengthen the match. An impatient descent
                // counts it as several while the match is still short, and a
                // hash collision, sharing fewer than four bytes, as its last.
                // It ends as a spent budget ends it, so a tree that took in
                // the history still holds what the parse built.
                if at.longest < IMPATIENT_SHORT {
                    at.budget = at.budget.saturating_sub(IMPATIENT_NODE - 1);
                }
                if cut.impatience > 1 && len < Self::MIN_MATCH {
                    at.budget = 0;
                }
            }
            if input[current + len] < input[pos + len] {
                at.pass::<true, _>(son, current, (current, pair), len);
                visitor.passed::<true>(current, len);
            } else {
                at.pass::<false, _>(son, current, (current, pair), len);
                visitor.passed::<false>(current, len);
            }
            if visitor.pauses(pos.wrapping_sub(at.current)) && !at.is_over() {
                *descent = at;
                return Ok(false);
            }
        }
    }
}

/// How far a descent has got.
#[derive(Clone, Copy, Debug, Default)]
struct Descent {
    pos: usize,
    len_limit: usize,
    max_distance: usize,
    /// The oldest position it goes back to.
    lowest: usize,
    /// The node to compare next, and the one it hangs below.
    current: usize,
    floor: usize,
    /// How many more nodes it may compare.
    budget: usize,
    longest: usize,
    /// The two attachment points still waiting for a subtree, starting as the
    /// new position's own child slots, and the nodes they belong to. Each
    /// step down hangs the node just compared on one of them and moves that
    /// side into the node's matching child slot. Nodes that compare lesser
    /// hang from `ptr1`.
    ptr0: usize,
    ptr1: usize,
    owner0: usize,
    owner1: usize,
    /// How much of the prefix is proven to match on each side of the descent.
    len0: usize,
    len1: usize,
}

impl Descent {
    #[inline(always)]
    fn is_over(&self) -> bool {
        self.current >= self.floor || self.current < self.lowest || self.budget == 0
    }

    /// How many bytes everything still below is known to share with the
    /// position. Everything below a node compares the same way the node did
    /// up to its recorded length, so bytes before the smaller of the two
    /// never need reading again.
    #[inline(always)]
    fn shared(&self) -> usize {
        self.len0.min(self.len1)
    }

    /// Hangs `top` on its side and goes on below `last`, whose first link is
    /// at `pair` and which shares `len` bytes with the position. The two are
    /// one node, or the ends of a chain of them already linked.
    #[inline(always)]
    fn pass<const LESSER: bool, S: Son>(
        &mut self,
        son: &S,
        top: usize,
        (last, pair): (usize, usize),
        len: usize,
    ) {
        // The slot of a node any older may already be another position's.
        debug_assert!(last >= self.lowest);
        self.floor = last;
        if LESSER {
            son.hang_near(self.owner1, self.ptr1, top);
            self.ptr1 = pair + 1;
            self.owner1 = last;
            self.len1 = len;
            self.current = son.next(self.pos, last, self.ptr1);
        } else {
            son.hang_near(self.owner0, self.ptr0, top);
            self.ptr0 = pair;
            self.owner0 = last;
            self.len0 = len;
            self.current = son.next(self.pos, last, self.ptr0);
        }
    }
}

/// What follows a descent down the tree.
trait Visitor {
    /// A match longer than any before it, as its length and distance.
    fn found(&mut self, run: (u32, u32)) -> std::result::Result<(), crate::codec::Error>;

    /// The descent went on below `node`, which shares `len` bytes with the
    /// position and compares lesser or greater.
    #[inline(always)]
    fn passed<const LESSER: bool>(&mut self, _node: usize, _len: usize) {}

    /// Whether to pause before a node `back` positions back.
    #[inline(always)]
    fn pauses(&self, _back: usize) -> bool {
        false
    }
}

/// The runs a position finds, where they are wanted, at most
/// [`TREE_MAX_RUNS`] of them.
struct Runs<'a> {
    out: Option<&'a mut Buffer<(u32, u32)>>,
    /// Where the position's runs start.
    first: usize,
}

impl<'a> Runs<'a> {
    #[inline(always)]
    fn new(out: Option<&'a mut Buffer<(u32, u32)>>) -> Self {
        let first = out.as_ref().map_or(0, |out| out.len());
        Self { out, first }
    }
}

impl Visitor for Runs<'_> {
    #[inline(always)]
    fn found(&mut self, run: (u32, u32)) -> std::result::Result<(), crate::codec::Error> {
        let Some(out) = self.out.as_deref_mut() else {
            return Ok(());
        };
        if out.len() - self.first == TREE_MAX_RUNS {
            make_way(&mut out[self.first..], run);
            return Ok(());
        }
        out.push(run)
    }
}

/// Adds `run` to a full list: the shortest gives way, and the lengths it
/// covered fall to the next one's distance.
#[inline(always)]
fn make_way(runs: &mut [(u32, u32)], run: (u32, u32)) {
    runs.rotate_left(1);
    *runs.last_mut().expect("a full list holds runs") = run;
}

/// A tree's child links, by the widest window they can serve.
#[derive(Debug)]
enum Links {
    /// Each child's position, truncated to 32 bits.
    Wide(Buffer<AtomicU32>),
    Narrow(NarrowLinks),
}

#[cfg(feature = "write")]
impl Links {
    fn bytes_per_slot(&self) -> usize {
        match self {
            Self::Wide(_) => 2 * size_of::<u32>(),
            Self::Narrow(_) => size_of::<NarrowSlot>(),
        }
    }
}

/// How a tree's descent reads and writes its child links. `index` is a
/// slot's first link, or its second one past it.
trait Son {
    /// The child linked at `index` of `owner`'s slot, or [`NO_POSITION`].
    /// `reference` is the newest position the tree holds.
    fn child(&self, reference: usize, owner: usize, index: usize) -> usize;
    /// [`Self::child`] for a descent, which stops at any candidate not older
    /// than `owner`: where there is no child this can return one of those
    /// rather than [`NO_POSITION`].
    fn next(&self, reference: usize, owner: usize, index: usize) -> usize;
    /// Links `child`, older than `owner`, or [`NO_POSITION`], at `index` of
    /// `owner`'s slot.
    fn hang(&self, owner: usize, index: usize, child: usize);
    /// [`Self::hang`] for a child less than a window older than `owner`.
    fn hang_near(&self, owner: usize, index: usize, child: usize);
    /// Starts loading the slot whose first link is at `index`.
    #[cfg(feature = "write")]
    fn prefetch(&self, index: usize);
    /// The link at `index` as stored.
    #[cfg(feature = "write")]
    fn raw(&self, index: usize) -> u32;
    /// Puts back a link [`Self::raw`] read.
    #[cfg(feature = "write")]
    fn set_raw(&self, index: usize, raw: u32);
}

impl Son for Buffer<AtomicU32> {
    #[inline(always)]
    fn child(&self, reference: usize, _owner: usize, index: usize) -> usize {
        resolve(reference, self[index].load(Relaxed))
    }

    #[inline(always)]
    fn next(&self, reference: usize, owner: usize, index: usize) -> usize {
        self.child(reference, owner, index)
    }

    #[inline(always)]
    fn hang(&self, _owner: usize, index: usize, child: usize) {
        let link = if child == NO_POSITION {
            NO_LINK
        } else {
            child as u32
        };
        self[index].store(link, Relaxed);
    }

    #[inline(always)]
    fn hang_near(&self, owner: usize, index: usize, child: usize) {
        self.hang(owner, index, child);
    }

    #[cfg(feature = "write")]
    #[inline(always)]
    fn prefetch(&self, index: usize) {
        crate::unsafe_code::simd::prefetch(self, index);
    }

    #[cfg(feature = "write")]
    fn raw(&self, index: usize) -> u32 {
        self[index].load(Relaxed)
    }

    #[cfg(feature = "write")]
    fn set_raw(&self, index: usize, raw: u32) {
        self[index].store(raw, Relaxed);
    }
}

/// Child links as 24-bit distances back from the node holding them, zero for
/// none.
#[derive(Debug)]
struct NarrowLinks(Buffer<NarrowSlot>);

/// A slot's two links: the low 16 bits of each, then the high eight. No part
/// holds bits of both, so a descent writes one link without reading the other.
#[derive(Debug, Default)]
struct NarrowSlot {
    low: [AtomicU16; 2],
    high: [AtomicU8; 2],
}

const _: () = assert!(size_of::<NarrowSlot>() == 6);

impl NarrowLinks {
    /// Distances below this fit; it is also the largest window, since a
    /// child no closer than that has fallen out of it.
    const MAX_WINDOW: usize = 1 << 24;

    #[inline(always)]
    fn stored(&self, index: usize) -> usize {
        let (slot, side) = (&self.0[index >> 1], index & 1);
        usize::from(slot.low[side].load(Relaxed)) | usize::from(slot.high[side].load(Relaxed)) << 16
    }

    #[inline(always)]
    fn store(&self, index: usize, distance: usize) {
        let (slot, side) = (&self.0[index >> 1], index & 1);
        slot.low[side].store(distance as u16, Relaxed);
        slot.high[side].store((distance >> 16) as u8, Relaxed);
    }
}

impl Son for NarrowLinks {
    #[inline(always)]
    fn child(&self, _reference: usize, owner: usize, index: usize) -> usize {
        match self.stored(index) {
            0 => NO_POSITION,
            // A handed-on tree's slots can still hold distances from before
            // its history, which reach back past its first position.
            distance => owner.checked_sub(distance).unwrap_or(NO_POSITION),
        }
    }

    /// No child reads back as `owner` itself, and a distance past the first
    /// position wraps to above it.
    #[inline(always)]
    fn next(&self, _reference: usize, owner: usize, index: usize) -> usize {
        owner.wrapping_sub(self.stored(index))
    }

    #[inline(always)]
    fn hang(&self, owner: usize, index: usize, child: usize) {
        let distance = match child {
            NO_POSITION => 0,
            child => {
                debug_assert!(child < owner);
                Some(owner - child)
                    .filter(|&distance| distance < Self::MAX_WINDOW)
                    .unwrap_or(0)
            }
        };
        self.store(index, distance);
    }

    #[inline(always)]
    fn hang_near(&self, owner: usize, index: usize, child: usize) {
        debug_assert!(child < owner && owner - child < Self::MAX_WINDOW);
        self.store(index, owner - child);
    }

    #[cfg(feature = "write")]
    #[inline(always)]
    fn prefetch(&self, index: usize) {
        crate::unsafe_code::simd::prefetch(&self.0, index >> 1);
    }

    #[cfg(feature = "write")]
    fn raw(&self, index: usize) -> u32 {
        self.stored(index) as u32
    }

    #[cfg(feature = "write")]
    fn set_raw(&self, index: usize, raw: u32) {
        self.store(index, raw as usize);
    }
}

/// The links a tree's descents overwrite, oldest first, so that
/// [`TreeMatchFinder::take_back`] can put them back.
#[cfg(feature = "write")]
#[derive(Debug)]
pub(crate) struct TreeJournal {
    /// Each overwritten link's index, or a head's hash with [`Self::HEAD`]
    /// set, and what it held.
    writes: Buffer<(u32, u32)>,
}

#[cfg(feature = "write")]
impl TreeJournal {
    const HEAD: u32 = 1 << 31;

    /// What a journal for `descents` descents of at most `cut` nodes holds:
    /// a link per node, the two a descent ends by sealing or handing on, and
    /// the head.
    pub(crate) fn bytes_for(descents: usize, cut: usize) -> usize {
        Self::writes_for(descents, cut) * size_of::<(u32, u32)>()
    }

    fn writes_for(descents: usize, cut: usize) -> usize {
        descents.saturating_mul(cut.saturating_add(3))
    }

    pub(crate) fn with_allowance(
        descents: usize,
        cut: usize,
        allowance: &Allowance,
    ) -> Result<Self> {
        Ok(Self {
            writes: Buffer::with_capacity(Self::writes_for(descents, cut), allowance)?,
        })
    }

    /// A journal that grows as descents write.
    pub(crate) fn new(allowance: &Allowance) -> Self {
        Self {
            writes: Buffer::new(allowance),
        }
    }
}

/// A tree's links seen through a journal of every link a descent writes.
#[cfg(feature = "write")]
struct Journaled<'a, S> {
    son: &'a S,
    writes: std::cell::RefCell<&'a mut Buffer<(u32, u32)>>,
}

#[cfg(feature = "write")]
impl<S: Son> Journaled<'_, S> {
    fn log(&self, index: usize) {
        let raw = self.son.raw(index);
        self.writes.borrow_mut().push_admitted((index as u32, raw));
    }
}

#[cfg(feature = "write")]
impl<S: Son> Son for Journaled<'_, S> {
    #[inline(always)]
    fn child(&self, reference: usize, owner: usize, index: usize) -> usize {
        self.son.child(reference, owner, index)
    }

    #[inline(always)]
    fn next(&self, reference: usize, owner: usize, index: usize) -> usize {
        self.son.next(reference, owner, index)
    }

    #[inline(always)]
    fn hang(&self, owner: usize, index: usize, child: usize) {
        self.log(index);
        self.son.hang(owner, index, child);
    }

    #[inline(always)]
    fn hang_near(&self, owner: usize, index: usize, child: usize) {
        self.log(index);
        self.son.hang_near(owner, index, child);
    }

    #[inline(always)]
    fn prefetch(&self, index: usize) {
        self.son.prefetch(index);
    }

    fn raw(&self, index: usize) -> u32 {
        self.son.raw(index)
    }

    fn set_raw(&self, index: usize, raw: u32) {
        self.son.set_raw(index, raw);
    }
}

/// A split of a tree's hashes between threads that put positions in side by
/// side, in contiguous ranges of hash buckets. Any split puts in the same
/// links, since every hash's positions still go in in order on one thread,
/// so the split only decides how evenly the work falls.
#[cfg(feature = "write")]
struct HashShares {
    /// Share `s` owns the buckets from `bounds[s]` up to `bounds[s + 1]`.
    bounds: Vec<usize>,
    /// Which range the busiest share owns. It is numbered share 0, so that a
    /// search can start it first.
    heaviest: usize,
}

#[cfg(feature = "write")]
impl HashShares {
    const BUCKET_BITS: u32 = 12;
    /// One position in this many is sampled to weigh the buckets.
    const STEP: usize = 7;

    fn bucket(hash: usize) -> usize {
        hash >> (TreeMatchFinder::HASH_BITS - Self::BUCKET_BITS)
    }

    /// At most `shares` shares of the hashes at `positions`, each of which
    /// must have four bytes, that leave the busiest as little of a sample of
    /// them as contiguous ranges can. A hash that is a large part of the
    /// input, such as a run of zeroes' in machine code, gets a share to
    /// itself, and the rest spread over the others.
    fn balanced(input: &[u8], positions: std::ops::Range<usize>, shares: usize) -> Self {
        let buckets = 1 << Self::BUCKET_BITS;
        if shares <= 1 {
            return Self {
                bounds: vec![0, buckets],
                heaviest: 0,
            };
        }
        let mut counts = [0u32; 1 << Self::BUCKET_BITS];
        for pos in positions.step_by(Self::STEP) {
            let bytes = [input[pos], input[pos + 1], input[pos + 2], input[pos + 3]];
            counts[Self::bucket(mix(u32::from_le_bytes(bytes), TreeMatchFinder::HASH_BITS))] += 1;
        }
        let total: u64 = counts.iter().map(|&count| u64::from(count)).sum();
        if total == 0 {
            return Self {
                bounds: vec![0, buckets],
                heaviest: 0,
            };
        }
        // Each share takes what is left over the shares left, closing before
        // the bucket that would take it further past that than short of it.
        // A bucket heavier than that closes the share before it and fills one
        // of its own, and the rest spread over the shares after it.
        let mut bounds = vec![0];
        // Of the sample, `seen` is in the buckets so far and `closed` in the
        // shares closed so far.
        let (mut seen, mut closed) = (0u64, 0u64);
        for (bucket, &count) in counts.iter().enumerate() {
            let count = u64::from(count);
            let left = (shares + 1 - bounds.len()) as u64;
            let fair = (total - closed) / left;
            if seen > closed && left > 1 && 2 * (seen - closed) + count > 2 * fair {
                bounds.push(bucket);
                closed = seen;
            }
            seen += count;
        }
        bounds.push(buckets);
        let held = |range: &[usize]| -> u64 {
            counts[range[0]..range[1]]
                .iter()
                .map(|&count| u64::from(count))
                .sum()
        };
        let heaviest = (0..bounds.len() - 1)
            .max_by_key(|&share| held(&bounds[share..share + 2]))
            .unwrap_or(0);
        Self { bounds, heaviest }
    }

    fn len(&self) -> usize {
        self.bounds.len() - 1
    }

    /// The products of a four-byte word and [`MIX`] that hash into the
    /// buckets share `share` owns, as the lowest and how far past it the
    /// highest is.
    fn owned_products(&self, share: usize) -> (u32, u32) {
        let owned = self.owned(share);
        let shift = 32 - Self::BUCKET_BITS;
        (
            (owned.start as u32) << shift,
            (((owned.len() as u64) << shift) - 1) as u32,
        )
    }

    /// The buckets share `share` owns.
    fn owned(&self, share: usize) -> std::ops::Range<usize> {
        let range = match share {
            0 => self.heaviest,
            share if share <= self.heaviest => share - 1,
            share => share,
        };
        self.bounds[range]..self.bounds[range + 1]
    }
}

/// Where the same long stretch of bytes last began, for a match finder that
/// stops at a nice length.
///
/// A finder that stops at the first match long enough to commit to finds the
/// nearest copy of a prefix, and the copy that runs on can be further back.
/// The tree cannot hold that one: a node that matches the new position as far
/// as the descent compares gives its place to it, so it keeps one position
/// for every distinct prefix of the nice length, the newest. This keeps one
/// for every distinct `span` bytes instead, by a rolling hash of the `span`
/// bytes at each position, so the newest earlier position with the same hash
/// is the nearest copy of the whole stretch, which a parse can take as the
/// longest match there is.
///
/// Positions go in one at a time, in order. What it holds at a position is a
/// property of the bytes before it and nothing else, so two parses of the same
/// window that searched different positions see the same candidates.
#[cfg(feature = "write")]
#[derive(Debug)]
pub(crate) struct WindowIndex {
    table: Buffer<u32>,
    shift: u32,
    span: usize,
    /// The weight of a window's first byte, for rolling it out.
    first_weight: u64,
    hash: u64,
    /// The position `hash` covers, or [`NO_POSITION`] before the first.
    at: usize,
}

#[cfg(feature = "write")]
impl WindowIndex {
    const MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

    /// An index of `span`-byte stretches for a window this long, a slot for
    /// every sixteen positions in it, between 4,096 and 262,144 slots: at most
    /// a mebibyte. Slots are shared by hash and the newest position takes one,
    /// so a stretch further back than a few times the slot count has usually
    /// been overwritten. A stretch that repeats is found at its nearest copy,
    /// which is the one worth finding.
    pub(crate) fn with_allowance(
        window: usize,
        span: usize,
        allowance: &Allowance,
    ) -> Result<Self> {
        let slots = Self::slots_for(window);
        let first_weight = (1..span).fold(1u64, |weight, _| weight.wrapping_mul(Self::MULTIPLIER));
        Ok(Self {
            table: Buffer::filled(slots, NO_LINK, allowance)?,
            shift: 64 - slots.trailing_zeros(),
            span,
            first_weight,
            hash: 0,
            at: NO_POSITION,
        })
    }

    fn slots_for(window: usize) -> usize {
        (window / 16).clamp(1 << 12, 1 << 18).next_power_of_two()
    }

    fn hash_of(stretch: &[u8]) -> u64 {
        stretch.iter().fold(0, |hash: u64, &byte| {
            hash.wrapping_mul(Self::MULTIPLIER)
                .wrapping_add(u64::from(byte))
        })
    }

    /// Takes `pos` in and returns the newest earlier position whose `span`
    /// bytes hashed the same, or [`NO_POSITION`]. A position with fewer than
    /// `span` bytes left has no stretch to index. The caller confirms a
    /// candidate by comparing bytes, since a hash can collide.
    pub(crate) fn insert(&mut self, input: &[u8], pos: usize) -> usize {
        let Some(last) = pos.checked_add(self.span).filter(|&end| end <= input.len()) else {
            self.at = NO_POSITION;
            return NO_POSITION;
        };
        if self.at != NO_POSITION && self.at + 1 == pos {
            let outgoing = u64::from(input[pos - 1]).wrapping_mul(self.first_weight);
            self.hash = self
                .hash
                .wrapping_sub(outgoing)
                .wrapping_mul(Self::MULTIPLIER)
                .wrapping_add(u64::from(input[last - 1]));
        } else {
            self.hash = Self::hash_of(&input[pos..last]);
        }
        self.at = pos;
        let slot = self.slot(self.hash);
        let previous = resolve(pos, self.table[slot]);
        self.table[slot] = pos as u32;
        previous
    }

    fn slot(&self, hash: u64) -> usize {
        (hash.wrapping_mul(Self::MULTIPLIER) >> self.shift) as usize
    }

    /// The distances back to the newest earlier copies of the stretches that
    /// start just after `pos`, the position last inserted, one for each of
    /// the next `ahead.len()` positions that has a stretch, nearest stretch
    /// first and [`NO_POSITION`] where there is none.
    ///
    /// A slot is shared, so one stretch's copy is lost whenever a stretch
    /// inserted after it hashes to the same slot. Over a repeat the same
    /// stretches meet the same neighbours every time round, so a stretch that
    /// lost its copy once loses it every time. Asking after its neighbours as
    /// well finds the copy through any one that kept theirs; nothing older
    /// than `pos` has been inserted for them, so their copies are where the
    /// table left them. A match at one of these distances starts at `pos` only
    /// if the bytes before the stretch match too, which the caller measures.
    pub(crate) fn distances_ahead(&self, input: &[u8], pos: usize, ahead: &mut [usize]) {
        ahead.fill(NO_POSITION);
        if self.at != pos {
            return;
        }
        let mut hash = self.hash;
        for (step, distance) in (1..).zip(ahead.iter_mut()) {
            let start = pos + step;
            let Some(&incoming) = input.get(start + self.span - 1) else {
                return;
            };
            let outgoing = u64::from(input[start - 1]).wrapping_mul(self.first_weight);
            hash = hash
                .wrapping_sub(outgoing)
                .wrapping_mul(Self::MULTIPLIER)
                .wrapping_add(u64::from(incoming));
            let copy = resolve(pos, self.table[self.slot(hash)]);
            if copy < pos {
                *distance = start - copy;
            }
        }
    }
}

#[cfg(feature = "write")]
#[path = "match_finder/shared.rs"]
pub(crate) mod shared;

#[cfg(test)]
mod tests {
    use super::{resolve, Cut, MatchFinder, TreeMatchFinder, NO_LINK, NO_POSITION, TREE_MAX_RUNS};

    /// Four repeats of the same four bytes, so every position shares a hash and
    /// they form one chain.
    const REPEATED: &[u8] = b"abcdabcdabcdabcd";

    #[test]
    fn a_chain_walks_from_the_nearest_candidate_to_the_furthest() {
        let mut finder = MatchFinder::<4>::new(REPEATED.len());
        for pos in [0, 4, 8] {
            finder.insert(REPEATED, pos);
        }

        let mut walked = Vec::new();
        let mut candidate = finder.first(REPEATED, 12);
        while candidate != NO_POSITION {
            walked.push(candidate);
            candidate = finder.previous(candidate);
        }
        assert_eq!(walked, [8, 4, 0]);
    }

    #[test]
    fn a_position_that_has_fallen_out_of_the_window_still_names_itself() {
        // A candidate three thousand bytes back, found through a window of
        // sixty-four. It reads back as the position it named rather than as
        // something inside the window, which is what leaves the caller to
        // reject it on distance.
        let data = vec![b'x'; 4096];
        let mut finder = MatchFinder::<4>::new(64);
        finder.insert(&data, 0);
        finder.insert(&data, 2048);
        assert_eq!(finder.first(&data, 3000), 2048);
        assert_eq!(finder.previous(2048), 0);
    }

    #[test]
    fn resolving_recovers_a_position_stored_below_four_gigabytes() {
        assert_eq!(resolve(1_000, 0), 0);
        assert_eq!(resolve(1_000, 999), 999);
        assert_eq!(resolve(1_000, 1_000), 1_000);
        assert_eq!(resolve(1_000, NO_LINK), NO_POSITION);
    }

    #[allow(clippy::too_many_arguments)]
    fn ordinary_chain_frontier(
        finder: &MatchFinder<4>,
        input: &[u8],
        pos: usize,
        max_length: usize,
        max_distance: usize,
        cut: usize,
        nice: usize,
        out: &mut super::Buffer<(u32, u32)>,
    ) -> std::result::Result<(), crate::codec::Error> {
        if cut == 0 {
            return Ok(());
        }
        let mut longest = 0;
        let mut checked = 0;
        let mut candidate = finder.first(input, pos);
        while candidate != NO_POSITION && longest < max_length && longest < nice {
            if candidate >= pos {
                candidate = finder.previous(candidate);
                continue;
            }
            let distance = pos - candidate;
            if distance > max_distance {
                break;
            }
            checked += 1;
            if input[candidate + longest] == input[pos + longest] {
                let length = super::super::fast::match_length(input, pos, distance, max_length);
                if length > longest {
                    out.push((length as u32, distance as u32))?;
                    longest = length;
                }
            }
            if checked >= cut {
                break;
            }
            candidate = finder.previous(candidate);
        }
        Ok(())
    }

    #[test]
    fn raw_fused_frontiers_preserve_collisions_overlap_cut_and_expiry() {
        let mut random = Vec::with_capacity(24 * 1024);
        let mut state = 0x7a59_1234_aa55_0123u64;
        for _ in 0..24 * 1024 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            random.push(state as u8);
        }
        let patterned = b"abcdabcdXYZabcdabcdXYQ----abcdabcdXYZabcdabcdXYR".repeat(48);
        for input in [&random[..], &patterned[..]] {
            for (window, cut, cap, nice) in [
                (1, 0, 4, 512),
                (8, 1, 17, 8),
                (64, 2, 65, 512),
                (4096, 128, 513, 512),
                (65536, 128, 4096, 512),
            ] {
                let mut fused = MatchFinder::<4>::new(window);
                let mut ordinary = MatchFinder::<4>::new(window);
                let allowance = super::Allowance::default();
                let mut actual = super::Buffer::new(&allowance);
                let mut wide = super::Buffer::new(&allowance);
                let mut expected = super::Buffer::new(&allowance);
                for pos in 0..input.len() - 3 {
                    let first = fused.insert_and_first(input, pos);
                    ordinary.insert(input, pos);
                    actual.clear();
                    wide.clear();
                    expected.clear();
                    let limit = cap.min(input.len() - pos);
                    let distance = pos.min(window);
                    ordinary_chain_frontier(
                        &ordinary,
                        input,
                        pos,
                        limit,
                        distance,
                        cut,
                        nice,
                        &mut expected,
                    )
                    .unwrap();
                    fused
                        .collect_improving(
                            input,
                            pos,
                            first,
                            limit,
                            distance,
                            cut,
                            nice,
                            &mut actual,
                        )
                        .unwrap();
                    fused
                        .collect_improving_with_positions::<false>(
                            input, pos, first, limit, distance, cut, nice, &mut wide,
                        )
                        .unwrap();
                    assert_eq!(&wide[..], &expected[..]);
                    assert_eq!(
                        &actual[..],
                        &expected[..],
                        "position {pos}, window {window}, cut {cut}"
                    );
                }
            }
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn raw_fused_insertion_preserves_wrapped_positions_and_sentinel() {
        let wrap = 1usize << 32;
        let mut fused = MatchFinder::<4>::new(64);
        let mut ordinary = MatchFinder::<4>::new(64);
        for pos in [wrap - 5, wrap - 1, wrap, wrap + 16, wrap + 70000] {
            let actual = fused.record_and_first(0, pos);
            ordinary.prev[pos & ordinary.mask] = ordinary.head[0];
            ordinary.head[0] = pos as u32;
            ordinary.newest = ordinary.newest.max(pos);
            let mut expected = resolve(ordinary.newest, ordinary.head[0]);
            if expected != NO_POSITION && expected >= pos {
                expected = ordinary.previous(expected);
            }
            assert_eq!(actual, expected, "position {pos}");
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn raw_fused_predecessor_specializations_preserve_stale_links_and_wrap() {
        let wrap = 1usize << 32;
        let mut finder = MatchFinder::<4>::new(64);
        for (newest, candidate, raw) in [
            (64, 32, 0),
            (64, 32, 32),
            (64, 32, 63),
            (64, 32, NO_LINK),
            (wrap - 1, wrap - 2, 0),
            (wrap - 1, wrap - 2, NO_LINK),
            (wrap + 16, wrap + 8, 0),
            (wrap + 16, wrap + 8, 32),
            (wrap + 16, wrap + 8, NO_LINK),
            (wrap + 16, 8, 0),
        ] {
            finder.newest = newest;
            finder.prev[candidate & finder.mask] = raw;
            let expected = finder.previous(candidate);
            assert_eq!(finder.previous_for_collection::<false>(candidate), expected);
            if newest <= u32::MAX as usize {
                assert_eq!(finder.previous_for_collection::<true>(candidate), expected);
            }
        }
    }

    #[test]
    fn raw_tree_fast_extension_preserves_runs_and_complete_topology() {
        let mut input = b"abcdabcdXYZabcdabcdXYQ----abcdabcdXYZabcdabcdXYR".repeat(128);
        input.extend(std::iter::repeat_n(b'z', 2048));
        for (window, cut, cap) in [(8, 0, 4), (64, 1, 17), (256, 2, 512), (8192, 128, 513)] {
            let mut scalar = TreeMatchFinder::new(window);
            let mut fast = TreeMatchFinder::new(window);
            let allowance = super::Allowance::default();
            let mut expected = super::Buffer::new(&allowance);
            let mut actual = super::Buffer::new(&allowance);
            for pos in 0..input.len() - 3 {
                expected.clear();
                actual.clear();
                let limit = cap.min(input.len() - pos);
                let distance = pos.min(window.saturating_sub(1));
                scalar
                    .matches_with_extension::<false>(
                        &input,
                        pos,
                        limit,
                        distance,
                        cut.into(),
                        &mut expected,
                    )
                    .unwrap();
                fast.matches_with_extension::<true>(
                    &input,
                    pos,
                    limit,
                    distance,
                    cut.into(),
                    &mut actual,
                )
                .unwrap();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "position {pos}, window {window}, cut {cut}"
                );
                // Only this hash and the touched child slots can change.
                // Compare the full topology periodically and at final expiry.
                if pos % 127 == 0 || pos == input.len() - 4 {
                    assert_eq!(fast.links(), scalar.links());
                }
            }
        }
    }

    fn raw_collision_fixture() -> Vec<u8> {
        let prefix = b"abcd";
        let finder = MatchFinder::<4>::new(64);
        let hash = finder.hash(prefix, 0);
        let collision = (0u32..1 << 24)
            .find_map(|upper| {
                let word = (u32::from(b'a') | (upper << 8)).to_le_bytes();
                (word[1] != b'b' && finder.hash(&word, 0) == hash).then_some(word)
            })
            .unwrap();
        let mut input = vec![0; 48];
        input[..12].copy_from_slice(b"abcdlongtail");
        input[16..20].copy_from_slice(&collision);
        input[32..44].copy_from_slice(b"abcdlongtail");
        input
    }

    #[test]
    fn raw_fused_subfour_runs_preserve_allocation_refusal_and_cleanup() {
        use super::super::workspace::Allowance;
        let input = raw_collision_fixture();
        let probe = Allowance::refusing(usize::MAX);
        let mut finder = MatchFinder::<4>::with_allowance(64, &probe).unwrap();
        finder.insert(&input, 0);
        finder.insert(&input, 16);
        let first = finder.insert_and_first(&input, 32);
        let mut runs = super::Buffer::new(&probe);
        finder
            .collect_improving(&input, 32, first, 12, 32, 128, 512, &mut runs)
            .unwrap();
        assert_eq!(runs[0].0, 1);
        assert_eq!(runs[1], (12, 32));
        let attempts = probe.attempts();
        drop((runs, finder));
        assert_eq!(probe.used(), 0);
        for fail_at in 0..attempts {
            let fused_budget = Allowance::refusing(fail_at);
            let ordinary_budget = Allowance::refusing(fail_at);
            let run = |budget: &Allowance, fused: bool| {
                let mut finder = MatchFinder::<4>::with_allowance(64, budget)?;
                finder.insert(&input, 0);
                finder.insert(&input, 16);
                let first = if fused {
                    finder.insert_and_first(&input, 32)
                } else {
                    finder.insert(&input, 32);
                    finder.first(&input, 32)
                };
                let mut output = super::Buffer::new(budget);
                if fused {
                    finder.collect_improving(&input, 32, first, 12, 32, 128, 512, &mut output)
                } else {
                    ordinary_chain_frontier(&finder, &input, 32, 12, 32, 128, 512, &mut output)
                }
            };
            assert_eq!(run(&fused_budget, true), run(&ordinary_budget, false));
            assert_eq!(fused_budget.attempts(), ordinary_budget.attempts());
            assert_eq!(fused_budget.used(), 0);
            assert_eq!(ordinary_budget.used(), 0);
        }
    }

    /// Every improving match at each position of `input`, walked in order the
    /// way the optimal parse's collector does.
    fn tree_matches_at_every_position(input: &[u8], cut: impl Into<Cut>) -> Vec<Vec<(u32, u32)>> {
        let cut = cut.into();
        let mut finder = TreeMatchFinder::new(input.len());
        let mut all = Vec::new();
        for pos in 0..input.len() {
            let mut out = super::Buffer::new(&super::Allowance::default());
            if pos + 4 <= input.len() {
                let len_limit = input.len() - pos;
                finder
                    .matches(input, pos, len_limit, pos, cut, &mut out)
                    .unwrap();
            }
            all.push(out.into_vec());
        }
        all
    }

    #[test]
    fn the_tree_reports_the_nearest_distance_for_each_length() {
        // At the last "abcd" the nearest candidate matches everything there is,
        // so it is the only report; nothing farther can improve on it.
        let all = tree_matches_at_every_position(REPEATED, usize::MAX);
        assert_eq!(all[12], [(4, 4)]);
        // At position 8 both distances 4 and 8 match 8 bytes; only the nearer
        // is worth reporting.
        assert_eq!(all[8], [(8, 4)]);
    }

    #[test]
    fn the_tree_reports_runs_of_increasing_length_and_distance() {
        // "abc" twelve bytes back, "abcde" twenty-two back. The parse wants
        // both: the nearer is cheaper at its length, the farther reaches
        // longer.
        let input = b"abcdeXXXXX_abcdfYYYY__abcdeZZ";
        let all = tree_matches_at_every_position(input, usize::MAX);
        assert_eq!(all[22], [(4, 11), (5, 22)]);
    }

    #[test]
    fn a_position_reports_at_most_eight_runs_and_keeps_the_longest() {
        // Two-symbol noise, where a descent lengthens its match a byte at a
        // time and would report a run for each step.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let input: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                b'a' + (state & 1) as u8
            })
            .collect();
        let all = tree_matches_at_every_position(&input, usize::MAX);
        let mut capped = 0;
        for (pos, runs) in all.iter().enumerate() {
            assert!(runs.len() <= TREE_MAX_RUNS);
            assert!(runs.windows(2).all(|pair| pair[0].0 < pair[1].0));
            capped += usize::from(runs.len() == TREE_MAX_RUNS);
            let longest = (1..=pos)
                .map(|distance| {
                    (0..input.len() - pos)
                        .take_while(|&at| input[pos + at] == input[pos + at - distance])
                        .count()
                })
                .max()
                .unwrap_or(0);
            let reported = runs.last().map_or(0, |&(length, _)| length as usize);
            assert_eq!(reported, if longest >= 4 { longest } else { 0 }, "{pos}");
        }
        assert!(capped > 0, "the noise never filled a position's runs");
    }

    #[test]
    #[cfg(feature = "write")]
    fn a_stretch_is_found_at_its_nearest_earlier_copy() {
        // Noise repeating every 300 bytes, with a stray byte in the third
        // copy. Each 64-byte stretch's nearest earlier copy is a whole number
        // of periods back, the fewest that miss the stray byte.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let period: Vec<u8> = (0..300)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let mut input = period.repeat(5);
        input[700] ^= 1;
        // The most slots there are, so no two of these stretches share one.
        let mut index =
            super::WindowIndex::with_allowance(1 << 22, 64, &super::Allowance::default()).unwrap();
        // The stray byte breaks every stretch over it, and its copies.
        let stray = |start: usize| (start..start + 64).contains(&700);
        let nearest_copy = |start: usize| {
            (1..=start / 300)
                .map(|periods| start - periods * 300)
                .find(|&copy| !stray(start) && !stray(copy))
        };
        let mut ahead = [0; 4];
        for pos in 0..input.len() {
            let found = index.insert(&input, pos);
            if pos + 64 > input.len() {
                assert_eq!(found, NO_POSITION, "{pos}");
                continue;
            }
            assert_eq!(found, nearest_copy(pos).unwrap_or(NO_POSITION), "{pos}");

            // The stretches after this one, asked after from here, report
            // their own nearest copies.
            index.distances_ahead(&input, pos, &mut ahead);
            for (step, &distance) in (1..).zip(&ahead) {
                let start = pos + step;
                let expected = if start + 64 > input.len() {
                    NO_POSITION
                } else {
                    nearest_copy(start).map_or(NO_POSITION, |copy| start - copy)
                };
                assert_eq!(distance, expected, "{pos} + {step}");
            }
        }
    }

    #[test]
    fn a_spent_budget_ends_the_descent_but_keeps_what_it_found() {
        let input = b"abcdeXXXXX_abcdfYYYY__abcdeZZ";
        let all = tree_matches_at_every_position(input, 1);
        assert_eq!(all[22], [(4, 11)]);
    }

    /// "abcdefgh" at 0 and 24, and between them at 16 four bytes that hash
    /// as "abcd" does. The descent at 24 meets the collision first.
    fn collision_before_a_match() -> Vec<u8> {
        let finder = TreeMatchFinder::new(64);
        let bucket = finder.hash(b"abcd", 0);
        let collision = (0u32..)
            .map(u32::to_le_bytes)
            .find(|bytes| bytes != b"abcd" && finder.hash(bytes, 0) == bucket)
            .expect("a 17-bit hash collides");
        let mut input = b"abcdefgh01234567".to_vec();
        input.extend_from_slice(&collision);
        input.extend_from_slice(b"ijklabcdefghmnop");
        input
    }

    #[test]
    fn an_impatient_descent_counts_a_node_that_leaves_the_match_short_as_four() {
        let input = collision_before_a_match();
        assert_eq!(tree_matches_at_every_position(&input, 4)[24], [(8, 24)]);
        assert!(tree_matches_at_every_position(&input, Cut::new(4, 1))[24].is_empty());
        assert_eq!(
            tree_matches_at_every_position(&input, Cut::new(5, 1))[24],
            [(8, 24)]
        );
    }

    #[test]
    fn the_most_impatient_descent_ends_at_a_hash_collision() {
        let input = collision_before_a_match();
        assert_eq!(
            tree_matches_at_every_position(&input, Cut::new(12, 1))[24],
            [(8, 24)]
        );
        assert!(tree_matches_at_every_position(&input, Cut::new(12, 2))[24].is_empty());
    }

    #[test]
    fn the_tree_drops_candidates_outside_its_window() {
        let input = vec![b'x'; 4096];
        let mut finder = TreeMatchFinder::new(64);
        let mut matches = super::Buffer::new(&super::Allowance::default());
        finder
            .matches(&input, 0, 16, 0, 8usize.into(), &mut matches)
            .unwrap();
        finder
            .matches(&input, 2048, 16, 2048, 8usize.into(), &mut matches)
            .unwrap();
        assert!(matches.is_empty());
    }

    #[test]
    fn the_tree_does_not_report_matches_beyond_the_requested_distance() {
        let input = vec![b'x'; 64];
        let mut finder = TreeMatchFinder::new(64);
        let mut matches = super::Buffer::new(&super::Allowance::default());
        finder
            .matches(&input, 0, 16, 0, 8usize.into(), &mut matches)
            .unwrap();
        finder
            .matches(&input, 16, 16, 8, 8usize.into(), &mut matches)
            .unwrap();
        assert!(matches.is_empty());
    }

    #[test]
    #[cfg(feature = "write")]
    fn heads_follow_the_reach_between_the_default_and_a_mebibyte() {
        let heads = |reach| MatchFinder::<3>::for_reach(reach, reach).head.len();
        assert_eq!(heads(1000), 1 << 16);
        assert_eq!(heads(300_000), 1 << 19);
        assert_eq!(heads(1 << 20), 1 << 20);
        assert_eq!(heads(4 << 20), 1 << 20);
        assert_eq!(MatchFinder::<4>::for_reach(1000, 1000).head.len(), 1 << 17);
    }

    #[test]
    #[cfg(feature = "write")]
    fn the_long_match_finder_takes_two_heads_per_position_of_reach() {
        let heads = |reach| MatchFinder::<32>::for_reach(reach, reach).head.len();
        assert_eq!(heads(1000), 1 << 17);
        assert_eq!(heads(1 << 20), 1 << 21);
        assert_eq!(heads(4 << 20), 1 << 23);
        assert_eq!(heads(16 << 20), 1 << 23);
        assert_eq!(
            MatchFinder::<6>::for_reach(4 << 20, 4 << 20).head.len(),
            1 << 20
        );
    }

    #[test]
    #[cfg(feature = "write")]
    fn a_finder_for_a_reach_is_priced_at_what_it_allocates() {
        for (window, reach) in [(1, 1), (1000, 1000), (5000, 4 << 20), (6 << 20, 4 << 20)] {
            let finder = MatchFinder::<4>::for_reach(window, reach);
            assert_eq!(
                MatchFinder::<4>::bytes_for_reach(window, reach),
                4 * (finder.head.len() + finder.prev.len()) as u64,
                "window {window}, reach {reach}"
            );
            let finder = MatchFinder::<32>::for_reach(window, reach);
            assert_eq!(
                MatchFinder::<32>::bytes_for_reach(window, reach),
                4 * (finder.head.len() + finder.prev.len()) as u64,
                "long finder, window {window}, reach {reach}"
            );
        }
    }

    #[test]
    fn a_refused_tree_child_table_releases_its_head_table() {
        let head_bytes = (1 << 17) * std::mem::size_of::<u32>();
        let allowance = super::Allowance::limited(head_bytes as u64);
        assert!(TreeMatchFinder::with_allowance(64, &allowance).is_err());
        assert_eq!(allowance.used(), 0);
    }

    #[test]
    fn a_node_matching_the_whole_limit_hands_its_children_to_the_new_position() {
        // Degenerate data: every position matches every earlier one to the
        // limit, so each descent must stop at its first node rather than walk
        // them all. Matching to the limit and improving on nothing are the
        // only exits that leave a single report.
        let input = vec![b'z'; 512];
        let all = tree_matches_at_every_position(&input, usize::MAX);
        for (pos, matches) in all.iter().enumerate().skip(1).take(507) {
            assert_eq!(
                matches.as_slice(),
                [((input.len() - pos) as u32, 1)],
                "position {pos} did not stop at its nearest candidate",
            );
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn resolving_recovers_a_position_stored_past_four_gigabytes() {
        // The one path no member that fits in this machine's memory reaches: an
        // input long enough that positions lose their high half. Measuring back
        // from the newest position recovers them while the two are within four
        // gigabytes of each other, which the window guarantees.
        const FOUR_GIB: usize = 1 << 32;
        let newest = FOUR_GIB + 16;
        assert_eq!(resolve(newest, 16), newest);
        assert_eq!(resolve(newest, 1), FOUR_GIB + 1);
        assert_eq!(resolve(newest, 0), FOUR_GIB);
        // Below the boundary the stored half wrapped and `newest` did not, so
        // the two are only comparable through the subtraction.
        assert_eq!(resolve(newest, u32::MAX - 1), FOUR_GIB - 2);
    }

    /// Few symbols with long copies, so descents run deep, hit the cut and
    /// match whole limits.
    #[cfg(feature = "write")]
    fn busy_input(len: usize) -> Vec<u8> {
        let mut state = 0x5eed_7ee5_0b5e_1234u64;
        let mut input: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                b"abcd"[(state % 4) as usize]
            })
            .collect();
        input.copy_within(0..len / 8, len / 3);
        input.copy_within(len / 3..len / 3 + len / 8, len / 2);
        input
    }

    /// Taking back journaled descents leaves the tree link for link as it
    /// was before them, after descents that hit the cut, hand a node's
    /// children to the new position and report runs.
    #[test]
    #[cfg(feature = "write")]
    fn taking_back_journaled_descents_restores_every_link() {
        let input = busy_input(256 * 1024);
        let (nice, cut) = (48, 12);
        let mut tree = TreeMatchFinder::new(64 * 1024);
        assert!(tree.journals());
        let mut out = super::Buffer::new(&super::Allowance::default());
        let end = input.len() - 4;
        let from = end - 3000;
        let limit = |pos: usize| (input.len() - pos).min(nice);
        for pos in 0..from {
            tree.matches(&input, pos, limit(pos), pos, cut.into(), &mut out)
                .unwrap();
        }
        let before = tree.links();
        let mut journal =
            super::TreeJournal::with_allowance(end - from, cut, &super::Allowance::default())
                .unwrap();
        out.clear();
        for pos in from..end {
            tree.matches_journaled(
                &input,
                pos,
                limit(pos),
                pos,
                cut.into(),
                &mut out,
                &mut journal,
            )
            .unwrap();
        }
        assert!(!out.is_empty(), "the journaled descents found nothing");
        assert!(tree.links() != before);
        tree.take_back(journal);
        assert!(tree.links() == before);
    }

    /// Machine-code-like input: one hash, a run of zeroes', holds about a
    /// fifth of the positions.
    #[cfg(feature = "write")]
    fn skewed_input(len: usize) -> Vec<u8> {
        let mut input = busy_input(len);
        for (index, chunk) in input.chunks_mut(40).enumerate() {
            chunk[..8 + index % 5].fill(0);
        }
        input
    }

    /// A hash that holds a fifth of the positions gets a share of its own,
    /// and the rest of the buckets spread over the other shares, each of
    /// them covered once.
    #[test]
    #[cfg(feature = "write")]
    fn a_heavy_hash_gets_a_share_of_its_own() {
        let input = skewed_input(1 << 20);
        let positions = 0..input.len() - 3;
        let split = super::HashShares::balanced(&input, positions.clone(), 8);
        assert_eq!(split.len(), 8);
        let mut owned: Vec<_> = (0..split.len()).map(|share| split.owned(share)).collect();
        let zeroes = super::HashShares::bucket(super::mix(0, TreeMatchFinder::HASH_BITS));
        assert!(owned[0].contains(&zeroes) && owned[0].len() == 1);
        owned.sort_by_key(|range| range.start);
        assert_eq!(owned.first().map(|range| range.start), Some(0));
        assert_eq!(
            owned.last().map(|range| range.end),
            Some(1 << super::HashShares::BUCKET_BITS)
        );
        assert!(owned.windows(2).all(|pair| pair[0].end == pair[1].start));
        let uniform = super::HashShares {
            bounds: (0..=8)
                .map(|share| share << (super::HashShares::BUCKET_BITS - 3))
                .collect(),
            heaviest: 0,
        };
        let busiest = |split: &super::HashShares| {
            (0..split.len())
                .map(|share| {
                    let owned = split.owned(share);
                    positions
                        .clone()
                        .filter(|&pos| {
                            owned.contains(&super::HashShares::bucket(super::mix(
                                u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()),
                                TreeMatchFinder::HASH_BITS,
                            )))
                        })
                        .count()
                })
                .max()
                .unwrap()
        };
        let (balanced, even) = (busiest(&split), busiest(&uniform));
        assert!(balanced < even, "{balanced} positions against {even}");
    }

    /// Every position belongs to exactly one share, the one owning its
    /// hash's bucket, in whole blocks and in a short one at the end.
    #[test]
    #[cfg(feature = "write")]
    fn each_position_is_owned_by_the_share_owning_its_bucket() {
        let input = skewed_input(64 * 1024 + 1000);
        let positions = 0..input.len() - 3;
        for shares in [1, 3, 16] {
            let split = super::HashShares::balanced(&input, positions.clone(), shares);
            for block in positions.clone().step_by(64) {
                let last = (block + 64).min(positions.end);
                let bytes = &input[block..last + 3];
                let mut seen = 0u64;
                for share in 0..split.len() {
                    let (low, most) = split.owned_products(share);
                    let owned = super::owned_positions(bytes, low, most);
                    assert_eq!(seen & owned, 0, "{shares} shares, block {block}");
                    seen |= owned;
                    for pos in block..last {
                        let word = u32::from_le_bytes([
                            input[pos],
                            input[pos + 1],
                            input[pos + 2],
                            input[pos + 3],
                        ]);
                        let bucket =
                            super::HashShares::bucket(super::mix(word, TreeMatchFinder::HASH_BITS));
                        assert_eq!(
                            owned >> (pos - block) & 1 != 0,
                            split.owned(share).contains(&bucket),
                            "{shares} shares, share {share}, position {pos}"
                        );
                    }
                }
                assert_eq!(seen, u64::MAX >> (64 - (last - block)));
            }
        }
    }

    /// Whatever path this CPU takes agrees bit for bit with the portable
    /// one, for ranges that are empty but for one product, that wrap past
    /// zero, that cover everything and that sit on either edge, in whole
    /// blocks at every alignment and in short ones.
    #[test]
    #[cfg(feature = "write")]
    fn owned_positions_agree_with_the_portable_path() {
        let mut input = skewed_input(4096);
        // Words whose products are the edges of the ranges below.
        let inverse = (0..4).fold(super::MIX, |inverse, _| {
            inverse.wrapping_mul(2u32.wrapping_sub(super::MIX.wrapping_mul(inverse)))
        });
        assert_eq!(super::MIX.wrapping_mul(inverse), 1);
        let edges = [
            0,
            1,
            0x0FFF_FFFF,
            0x1000_0000,
            0x7FFF_FFFF,
            0x8000_0000,
            u32::MAX,
        ];
        for (index, &product) in edges.iter().enumerate() {
            let word = product.wrapping_mul(inverse).to_le_bytes();
            for at in [64 * index + 7, 64 * index + 63, 64 * index + 64] {
                input[at..at + 4].copy_from_slice(&word);
            }
        }
        let mut ranges = vec![(0, 0), (0, u32::MAX), (u32::MAX, 0), (u32::MAX, 1)];
        for &low in &edges {
            for most in [0, 1, 0x0FFF_FFFF, 0x7FFF_FFFF, u32::MAX - 1] {
                ranges.push((low, most));
                ranges.push((low.wrapping_sub(most), most));
            }
        }
        for (low, most) in ranges {
            for start in 0..input.len() - 67 {
                for len in [1, 2, 31, 32, 33, 63, 64] {
                    let bytes = &input[start..start + len + 3];
                    assert_eq!(
                        super::owned_positions(bytes, low, most),
                        super::owned_positions_portably(bytes, low, most),
                        "low {low:#x}, most {most:#x}, at {start}, {len} positions"
                    );
                }
            }
        }
    }

    #[test]
    #[cfg(all(feature = "write", feature = "parallel"))]
    fn narrow_links_find_what_wide_links_find() {
        let input = busy_input(256 * 1024);
        let allowance = super::Allowance::default();
        for (window, cut, nice) in [(64, 4, 16), (4096, 16, 48), (64 * 1024, 128, 273)] {
            let mut narrow = TreeMatchFinder::new(window);
            let mut wide = TreeMatchFinder::with_wide_links(window);
            assert!(matches!(narrow.son, super::Links::Narrow(_)));
            let mut expected = super::Buffer::new(&allowance);
            let mut actual = super::Buffer::new(&allowance);
            for pos in 0..input.len() - 3 {
                expected.clear();
                actual.clear();
                let limit = nice.min(input.len() - pos);
                let distance = pos.min(window - 1);
                wide.matches(&input, pos, limit, distance, cut.into(), &mut expected)
                    .unwrap();
                narrow
                    .matches(&input, pos, limit, distance, cut.into(), &mut actual)
                    .unwrap();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "position {pos}, window {window}"
                );
            }
        }
    }
}
