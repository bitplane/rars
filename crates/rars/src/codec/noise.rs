//! Telling a match finder where the input looks like noise, so it can leave
//! those positions unsearched.
//!
//! Already-compressed data inside an archive, such as the members of a tar of
//! zstd files or the body of a video, packs to its own size however hard it is
//! searched, and a tree descent or a full chain walk per byte of it finds
//! nothing. The whole-member probe in `incompressible` cannot help when such
//! data is mixed with something that compresses, such as a tar's headers.
//!
//! A position is noise when the [`REACH`] bytes from it have an almost flat
//! byte histogram. Literals still get their Huffman code, so the only thing
//! skipping a position gives up is a match starting there, and matches in such
//! bytes are rare and short.
//!
//! A copy of noise seen earlier in the window is the exception: a tar can hold
//! the same zip twice. So one noise position in about [`ANCHOR_RATE`] is still
//! put in and searched, chosen by its own four bytes, so the same positions are
//! chosen in every copy. A copy then finds the one before at its first anchor,
//! and the parse follows the match from there.
//!
//! The verdict at a position depends only on the bytes from it onwards, never
//! on where the caller's input starts, so finders over different windows of
//! the same data, such as a run's own tree and one the runs before it built,
//! agree wherever both inputs hold [`REACH`] bytes from the position.
//!
//! Where an input ends matters too, and a member's runs are coded in windows
//! that end where a run does on some thread counts and run on into the next
//! run on others. A scan made [`NoiseScan::with_cells`] answers the same for
//! both: no reach that crosses a cell boundary is noise, and runs start and
//! end on cell boundaries.

#[cfg(feature = "write")]
use std::sync::atomic::{
    AtomicU32, AtomicU8, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};

/// How many bytes from a position are judged.
pub(crate) const REACH: usize = 2048;

/// The largest sum of squared byte counts over [`REACH`] bytes that counts as
/// noise: 15% over what uniform random bytes average, which is many times
/// their spread. That keeps the skewed bytes of Huffman-coded data in, while
/// machine code and text sit several times above it.
const MAX_SQUARES: u32 = ((REACH + REACH * (REACH - 1) / 256) * 23 / 20) as u32;

/// A position this many equal bytes follow is not noise, whatever comes after
/// them.
#[cfg(feature = "write")]
pub(crate) const BYTE_RUN: usize = 256;
#[cfg(feature = "write")]
const _: () = assert!((BYTE_RUN * BYTE_RUN) as u32 > MAX_SQUARES);

/// The cells of [`NoiseScan::with_cells`]: the block size runs are read in,
/// so every run is a whole number of them.
pub(crate) const CELL: usize = 64 * 1024;
const _: () = assert!(CELL.is_power_of_two() && CELL >= 2 * REACH);

/// About one position in this many is an anchor. Searching an anchor costs a
/// whole search, and the first anchor in a copy is where the copy is found, so
/// this is the trade between the time spent on noise and the bytes of a copy
/// coded as literals before it is found.
const ANCHOR_RATE: u32 = 32;
const _: () = assert!(ANCHOR_RATE.is_power_of_two());

/// Whether `pos` is one of the noise positions a match finder still searches,
/// by its own four bytes. A position without four bytes after it never is.
fn is_anchor(input: &[u8], pos: usize) -> bool {
    let Some(bytes) = input.get(pos..pos + 4) else {
        return false;
    };
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    word.wrapping_mul(0x9E37_79B1) >> (32 - ANCHOR_RATE.trailing_zeros()) == 0
}

/// Whether scans made [`NoiseScan::with_cells`] from `one` and from `other`
/// call the same of `positions` noise. Each position must have a whole
/// [`REACH`] of `input` after it.
pub(crate) fn cells_agree(
    input: &[u8],
    positions: std::ops::Range<usize>,
    one: usize,
    other: usize,
) -> bool {
    let (one, other) = (NoiseScan::with_cells(one), NoiseScan::with_cells(other));
    if one.cells.wrapping_sub(other.cells) & (CELL - 1) == 0 {
        return true;
    }
    let mut scan = NoiseScan::new();
    positions
        .into_iter()
        .all(|pos| one.crosses_cells(pos) == other.crosses_cells(pos) || !scan.is_noise(input, pos))
}

/// How many of the latest verdicts a scan keeps, so a caller can step back,
/// as a lazy parse does after looking ahead.
const KEPT: usize = 256;
const _: () = assert!(KEPT.is_power_of_two() && KEPT.is_multiple_of(32));

/// How many positions past the one asked about a scan judges while it slides,
/// so that the cost of a call is spread over that many positions.
const AHEAD: usize = 64;
const _: () = assert!(AHEAD <= KEPT / 2);

/// How many positions a scan tries to clear at once. The reaches of `STRIDE`
/// positions in a row all hold the bytes from the last one's start to the
/// first one's end, and a sum of squared counts only grows as bytes are
/// added, so when those shared bytes alone are over [`MAX_SQUARES`], none of
/// the positions is noise. On machine code and text that settles about 99%
/// of strides from one plain count of half a reach, where sliding the
/// histogram a byte at a time costs a few times as much.
const STRIDE: usize = REACH / 2;

/// Whether the bytes the [`STRIDE`] positions from `pos` all reach say none
/// of them is noise, as [`NoiseScan`] clears a stride. `false` says nothing.
fn stride_is_clear(input: &[u8], pos: usize) -> bool {
    input
        .get(pos + STRIDE - 1..pos + REACH)
        .is_some_and(|shared| shared_squares(shared) > MAX_SQUARES)
}

/// The words of one stride's verdicts, bit `i % 32` of word `i / 32` for its
/// position `i`.
#[cfg(feature = "write")]
const STRIDE_WORDS: usize = STRIDE / 32;

/// What a stride of [`StrideVerdicts`] holds.
#[cfg(feature = "write")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StrideKind {
    /// No position is noise.
    Clear,
    /// Every position is noise.
    Noise,
    /// Some are, and the stride's words say which.
    Mixed,
}

/// A stride of [`StrideVerdicts`], as a thread asking about it gets it.
#[cfg(feature = "write")]
#[derive(Clone, Copy)]
pub(crate) enum Stride<'a> {
    /// No position is noise.
    Clear,
    /// Every position is noise.
    Noise,
    /// Some are: bit `i % 32` of word `i / 32` is the verdict at position
    /// `first + i`.
    Mixed {
        first: usize,
        words: &'a [AtomicU32],
    },
    /// Nobody could say in time; ask a [`NoiseScan`].
    Unjudged,
}

#[cfg(feature = "write")]
impl Stride<'_> {
    /// Whether a match finder leaves out `pos` of this stride, as
    /// [`NoiseScan::skips`] says, asking `scan` only for an unjudged stride.
    #[inline]
    pub(crate) fn skips(self, scan: &mut NoiseScan, input: &[u8], pos: usize) -> bool {
        match self {
            Self::Clear => false,
            Self::Noise => !is_anchor(input, pos),
            Self::Mixed { first, words } => {
                let index = pos - first;
                words[index / 32].load(Relaxed) >> (index % 32) & 1 != 0 && !is_anchor(input, pos)
            }
            Self::Unjudged => scan.skips(input, pos),
        }
    }
}

/// The noise verdicts on the [`STRIDE`]-long strides of a range, for several
/// threads that each want some positions of nearly every stride, in order,
/// such as the hash shares searching one tree. Each stride is judged once
/// between them, rather than once by each, and a stride with some noise
/// keeps the verdict at each of its positions.
///
/// Threads that start together arrive at each stride together, so a thread
/// that finds its stride unjudged judges the next unclaimed [`Self::CHUNK`]
/// strides rather than the one it is at, and the threads arriving with it take
/// the chunks after. The verdicts are a property of the bytes, so which thread
/// judges what never changes them.
#[cfg(feature = "write")]
pub(crate) struct StrideVerdicts {
    /// `0` for a stride not yet judged, then a [`StrideKind`] plus one.
    kinds: crate::codec::workspace::Buffer<AtomicU8>,
    /// [`STRIDE_WORDS`] per stride, written before a mixed stride's kind.
    words: crate::codec::workspace::Buffer<AtomicU32>,
    /// The next chunk of strides nobody has claimed.
    next: AtomicUsize,
    /// Where the first stride starts.
    start: usize,
    /// Where the positions judged end.
    end: usize,
    /// The origin of the cells, as [`NoiseScan::with_cells`] takes it.
    cells: usize,
}

#[cfg(feature = "write")]
impl StrideVerdicts {
    /// How many strides one claim judges, so a scan judging them slides
    /// through most of them rather than starting over at each.
    const CHUNK: usize = 8;
    /// How many times a thread checks on a stride another is judging before
    /// asking its own scan instead, in case the other was preempted.
    const PATIENCE: usize = 1024;

    /// Verdicts on `positions` of an input, judged in cells counted from
    /// `cells` ([`NoiseScan::with_cells`]).
    pub(crate) fn with_allowance(
        positions: std::ops::Range<usize>,
        cells: usize,
        allowance: &crate::codec::workspace::Allowance,
    ) -> crate::codec::Result<Self> {
        let strides = positions.len().div_ceil(STRIDE);
        Ok(Self {
            kinds: crate::codec::workspace::Buffer::filled_with(
                strides,
                || AtomicU8::new(0),
                allowance,
            )?,
            words: crate::codec::workspace::Buffer::filled_with(
                strides * STRIDE_WORDS,
                || AtomicU32::new(0),
                allowance,
            )?,
            next: AtomicUsize::new(0),
            start: positions.start,
            end: positions.end,
            cells,
        })
    }

    /// The stride holding `pos`, judging it, or strides after it, with `scan`
    /// when nobody has. `scan` is the caller's to judge with and should be
    /// made with the same cells and used for nothing else.
    pub(crate) fn kind(&self, input: &[u8], pos: usize, scan: &mut NoiseScan) -> Stride<'_> {
        let stride = (pos - self.start) / STRIDE;
        let chunks = self.kinds.len().div_ceil(Self::CHUNK);
        let mut patience = Self::PATIENCE;
        loop {
            if let Some(kind) = self.known(stride) {
                return match kind {
                    StrideKind::Clear => Stride::Clear,
                    StrideKind::Noise => Stride::Noise,
                    StrideKind::Mixed => Stride::Mixed {
                        first: self.start + stride * STRIDE,
                        words: &self.words[stride * STRIDE_WORDS..][..STRIDE_WORDS],
                    },
                };
            }
            let chunk = self.next.fetch_add(1, Relaxed);
            if chunk < chunks {
                let strides =
                    chunk * Self::CHUNK..((chunk + 1) * Self::CHUNK).min(self.kinds.len());
                for index in strides {
                    let kind = self.judge(input, index, scan);
                    self.kinds[index].store(kind as u8 + 1, Release);
                }
            } else if patience == 0 {
                return Stride::Unjudged;
            } else {
                patience -= 1;
                std::hint::spin_loop();
            }
        }
    }

    /// Where the stride holding `pos` ends.
    pub(crate) fn stride_end(&self, pos: usize) -> usize {
        self.start + ((pos - self.start) / STRIDE + 1) * STRIDE
    }

    fn known(&self, stride: usize) -> Option<StrideKind> {
        match self.kinds[stride].load(Acquire) {
            1 => Some(StrideKind::Clear),
            2 => Some(StrideKind::Noise),
            3 => Some(StrideKind::Mixed),
            _ => None,
        }
    }

    /// Judges a stride, keeping each position's verdict when they differ.
    fn judge(&self, input: &[u8], stride: usize, scan: &mut NoiseScan) -> StrideKind {
        let first = self.start + stride * STRIDE;
        debug_assert_eq!(scan.cells, self.cells);
        if stride_is_clear(input, first) {
            return StrideKind::Clear;
        }
        let len = STRIDE.min(self.end - first);
        let verdicts = scan.stride_verdicts(input, first, len);
        let (whole, rest) = (len / 32, len % 32);
        let partial = (rest != 0).then(|| verdicts[whole] & ((1 << rest) - 1));
        let noise = verdicts[..whole].iter().all(|&word| word == u32::MAX)
            && partial.is_none_or(|word| word == (1 << rest) - 1);
        let clear =
            verdicts[..whole].iter().all(|&word| word == 0) && partial.is_none_or(|word| word == 0);
        if noise {
            StrideKind::Noise
        } else if clear {
            StrideKind::Clear
        } else {
            for (word, verdict) in self.words[stride * STRIDE_WORDS..][..STRIDE_WORDS]
                .iter()
                .zip(verdicts)
            {
                word.store(verdict, Relaxed);
            }
            StrideKind::Mixed
        }
    }
}

/// A sliding histogram over the input, answering for positions in about
/// increasing order.
pub(crate) struct NoiseScan {
    counts: [u16; 256],
    /// The sum of the squares of `counts`.
    squares: u32,
    /// The position `counts` covers [`REACH`] bytes from, or `usize::MAX`
    /// before the first.
    at: usize,
    /// The verdicts at `at` and the positions before it, bit `pos % KEPT`
    /// for `pos`.
    kept: [u32; KEPT / 32],
    /// How many positions up to `at` have their verdict in `kept`.
    held: usize,
    /// How far the histogram slides before the next stride is tried.
    sliding_until: usize,
    /// The latest stride cleared without the histogram.
    clear: std::ops::Range<usize>,
    /// Where a cell starts, for a scan with cells, or `usize::MAX`.
    cells: usize,
}

impl NoiseScan {
    pub(crate) const fn new() -> Self {
        Self {
            counts: [0; 256],
            squares: 0,
            at: usize::MAX,
            kept: [0; KEPT / 32],
            held: 0,
            sliding_until: 0,
            clear: 0..0,
            cells: usize::MAX,
        }
    }

    /// A scan that never calls noise a position whose reach crosses into
    /// another of the [`CELL`]-byte cells, counted either way from `origin`.
    pub(crate) const fn with_cells(origin: usize) -> Self {
        let mut scan = Self::new();
        scan.cells = origin;
        scan
    }

    /// Whether a match finder leaves `pos` out: neither puts it in nor
    /// searches from it. That is a noise position that is not an anchor.
    #[inline]
    pub(crate) fn skips(&mut self, input: &[u8], pos: usize) -> bool {
        self.is_noise(input, pos) && !is_anchor(input, pos)
    }

    /// Whether the reach from `pos` crosses a cell boundary.
    #[inline]
    fn crosses_cells(&self, pos: usize) -> bool {
        self.cells != usize::MAX && pos.wrapping_sub(self.cells) & (CELL - 1) > CELL - REACH
    }

    /// Whether the [`REACH`] bytes of `input` from `pos` look like noise. A
    /// position without that many bytes after it never does.
    ///
    /// Moving forward costs about a step per position, and judges up to
    /// [`AHEAD`] positions past `pos` on the way. Stepping back further than
    /// [`KEPT`] positions less those, or forward past a whole reach, costs up
    /// to a reach of steps.
    #[inline]
    pub(crate) fn is_noise(&mut self, input: &[u8], pos: usize) -> bool {
        if input.len() < REACH
            || pos > input.len() - REACH
            || self.crosses_cells(pos)
            || self.clear.contains(&pos)
        {
            return false;
        }
        if self.at != usize::MAX {
            if pos <= self.at {
                if self.at - pos < self.held {
                    return self.kept(pos);
                }
            } else if pos < self.sliding_until {
                self.slide_ahead(input, pos);
                return self.kept(pos);
            }
        }
        self.stride(input, pos)
    }

    #[inline]
    fn kept(&self, pos: usize) -> bool {
        self.kept[pos / 32 % (KEPT / 32)] >> (pos % 32) & 1 != 0
    }

    /// Slides to `pos` and on to [`AHEAD`] positions past it, as far as the
    /// stride and the input go.
    fn slide_ahead(&mut self, input: &[u8], pos: usize) {
        let ahead = (pos + AHEAD - 1)
            .min(self.sliding_until - 1)
            .min(input.len() - REACH);
        self.slide(input, ahead);
    }

    /// Starts a stride at `pos`: clears it from the bytes its positions share
    /// when they say enough, and slides the histogram through it otherwise.
    #[cold]
    fn stride(&mut self, input: &[u8], pos: usize) -> bool {
        if stride_is_clear(input, pos) {
            self.clear = pos..pos + STRIDE;
            return false;
        }
        self.sliding_until = pos + STRIDE;
        if self.at != usize::MAX && self.at < pos && pos - self.at <= REACH {
            self.slide_ahead(input, pos);
        } else {
            self.restart(input, pos);
            if pos < input.len() - REACH {
                self.slide_ahead(input, pos + 1);
            }
        }
        self.kept(pos)
    }

    /// Moves the histogram forward to `pos`, judging every position on the
    /// way. Each position up to `pos` has a whole reach after it.
    fn slide(&mut self, input: &[u8], pos: usize) {
        let moved = pos - self.at;
        let mut kept = std::mem::take(&mut self.kept);
        self.slide_into(input, pos, &mut kept, 0);
        self.kept = kept;
        self.held = (self.held + moved).min(KEPT);
    }

    /// Moves the histogram forward to `pos` as [`Self::slide`] does, but
    /// writes the verdict at each position `q` on the way to bit
    /// `(q - base) % 32` of word `(q - base) / 32 % verdicts.len()`.
    fn slide_into(&mut self, input: &[u8], pos: usize, verdicts: &mut [u32], base: usize) {
        debug_assert!(verdicts.len().is_power_of_two());
        let mut squares = self.squares;
        let counts = &mut self.counts;
        let mut next = self.at + 1;
        while next <= pos {
            // The positions from `next` that share its word.
            let index = next.wrapping_sub(base);
            let first = index % 32;
            let len = (32 - first).min(pos + 1 - next);
            let mut word = 0u32;
            for (&out, &in_) in input[next - 1..next - 1 + len]
                .iter()
                .zip(&input[next - 1 + REACH..next - 1 + REACH + len])
            {
                let out = &mut counts[out as usize];
                squares -= 2 * u32::from(*out) - 1;
                *out -= 1;
                let in_ = &mut counts[in_ as usize];
                squares += 2 * u32::from(*in_) + 1;
                *in_ += 1;
                word = word >> 1 | u32::from(squares <= MAX_SQUARES) << 31;
            }
            let mask = u32::MAX >> (32 - len) << first;
            let verdict = &mut verdicts[index / 32 % verdicts.len()];
            *verdict = *verdict & !mask | word >> (32 - len) << first;
            next += len;
        }
        self.squares = squares;
        self.at = pos;
    }

    /// The verdicts at the `len` positions from `first`, bit `i % 32` of word
    /// `i / 32` for `first + i`, as [`Self::is_noise`] gives them. `len` is
    /// at most a [`STRIDE`].
    #[cfg(feature = "write")]
    fn stride_verdicts(&mut self, input: &[u8], first: usize, len: usize) -> [u32; STRIDE_WORDS] {
        debug_assert!(len <= STRIDE);
        let mut verdicts = [0; STRIDE_WORDS];
        // Positions without a whole reach after them are not noise.
        let len = len.min(
            (input.len() + 1)
                .saturating_sub(REACH)
                .saturating_sub(first),
        );
        if len == 0 {
            return verdicts;
        }
        if self.at != usize::MAX && self.at < first && first - self.at <= REACH {
            let mut ignored = [0; 1];
            self.slide_into(input, first, &mut ignored, 0);
        } else {
            self.restart(input, first);
        }
        verdicts[0] = u32::from(self.squares <= MAX_SQUARES);
        self.slide_into(input, first + len - 1, &mut verdicts, first);
        // The kept verdicts are not this scan's latest any more.
        self.held = 0;
        self.sliding_until = 0;
        if self.crosses_cells(first) || self.crosses_cells(first + len - 1) {
            for index in 0..len {
                if self.crosses_cells(first + index) {
                    verdicts[index / 32] &= !(1 << (index % 32));
                }
            }
        }
        verdicts
    }

    fn restart(&mut self, input: &[u8], pos: usize) {
        self.counts = [0; 256];
        for &byte in &input[pos..pos + REACH] {
            self.counts[byte as usize] += 1;
        }
        self.squares = self
            .counts
            .iter()
            .map(|&count| u32::from(count) * u32::from(count))
            .sum();
        self.at = pos;
        let kept = &mut self.kept[pos / 32 % (KEPT / 32)];
        *kept = *kept & !(1 << (pos % 32)) | u32::from(self.squares <= MAX_SQUARES) << (pos % 32);
        self.held = 1;
    }
}

/// The sum of the squared byte counts of `bytes`, counted four ways so that
/// a run of one byte value does not wait on its own count.
fn shared_squares(bytes: &[u8]) -> u32 {
    let mut counts = [[0u16; 256]; 4];
    let (quads, rest) = bytes.as_chunks::<4>();
    for quad in quads {
        for (lane, &byte) in quad.iter().enumerate() {
            counts[lane][byte as usize] += 1;
        }
    }
    for (lane, &byte) in rest.iter().enumerate() {
        counts[lane][byte as usize] += 1;
    }
    (0..256)
        .map(|byte| {
            let count: u32 = counts.iter().map(|lane| u32::from(lane[byte])).sum();
            count * count
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect()
    }

    fn verdict(input: &[u8], pos: usize) -> bool {
        NoiseScan::new().is_noise(input, pos)
    }

    fn reference(input: &[u8], pos: usize) -> bool {
        let Some(reach) = input.get(pos..pos + REACH) else {
            return false;
        };
        let mut counts = [0u32; 256];
        for &byte in reach {
            counts[byte as usize] += 1;
        }
        counts.iter().map(|count| count * count).sum::<u32>() <= MAX_SQUARES
    }

    #[test]
    fn every_verdict_is_the_histograms_whichever_way_it_is_reached() {
        // Noise with stretches of text and of skewed bytes between, so that
        // strides are cleared, slid through, and slid through near the limit.
        let mut input = noise(24 * REACH, 7);
        input[5 * REACH..7 * REACH].copy_from_slice(&b"some text, ".repeat(REACH)[..2 * REACH]);
        for (index, byte) in input[12 * REACH..16 * REACH].iter_mut().enumerate() {
            if index % 40 == 0 {
                *byte = 0;
            }
        }
        let mut forward = NoiseScan::new();
        let mut lazy = NoiseScan::new();
        let mut jumping = NoiseScan::new();
        for pos in 0..input.len() {
            let expected = reference(&input, pos);
            assert_eq!(forward.is_noise(&input, pos), expected, "at {pos}");
            for ahead in [1, 2, 0] {
                let at = pos + ahead;
                assert_eq!(lazy.is_noise(&input, at), reference(&input, at), "at {at}");
            }
            if pos % 37 == 0 {
                let at = pos * 3 % input.len();
                assert_eq!(
                    jumping.is_noise(&input, at),
                    reference(&input, at),
                    "at {at}"
                );
            }
        }
        assert!((0..input.len()).any(|pos| reference(&input, pos)));
        assert!((0..input.len() - REACH).any(|pos| !reference(&input, pos)));
    }

    /// Threads asking for every position side by side, as hash shares do,
    /// each get the verdict a scan of their own gives, on every kind of
    /// stride and in a short one at the end.
    #[test]
    #[cfg(all(feature = "write", feature = "parallel"))]
    fn shared_stride_verdicts_are_each_scans_own() {
        let mut input = noise(3 * CELL + 333, 9);
        input[CELL / 2..CELL / 2 + 3 * STRIDE].fill(b'x');
        input[2 * CELL + 100..2 * CELL + 140].copy_from_slice(&[0; 40]);
        let positions = 17..input.len() - 3;
        let cells = input.len() - 1000;
        for threads in [1, 2, 8] {
            let verdicts = StrideVerdicts::with_allowance(
                positions.clone(),
                cells,
                &crate::codec::workspace::Allowance::default(),
            )
            .unwrap();
            crate::parallel::private_pool(threads).install(|| {
                crate::parallel::spread(16, |share| {
                    let mut judging = NoiseScan::with_cells(cells);
                    let mut asked = NoiseScan::with_cells(cells);
                    let mut reference = NoiseScan::with_cells(cells);
                    for pos in positions.clone().skip(share % 3) {
                        let kind = verdicts.kind(&input, pos, &mut judging);
                        assert_eq!(
                            kind.skips(&mut asked, &input, pos),
                            reference.skips(&input, pos),
                            "{threads} threads, share {share}, position {pos}"
                        );
                    }
                });
            });
            let kinds: Vec<_> = (0..verdicts.kinds.len())
                .map(|stride| verdicts.known(stride))
                .collect();
            for kind in [StrideKind::Clear, StrideKind::Noise, StrideKind::Mixed] {
                assert!(kinds.contains(&Some(kind)), "no {kind:?} stride");
            }
        }
    }

    /// A stride's verdicts, judged in one go, are each position's own, across
    /// cell boundaries, up to the end of the input, and whether the scan
    /// slides to the stride or starts over at it.
    #[test]
    #[cfg(feature = "write")]
    fn a_strides_verdicts_are_each_positions_own() {
        let mut input = noise(3 * CELL, 10);
        input[CELL / 3..CELL / 3 + 700].fill(b'q');
        for (index, byte) in input[2 * CELL..2 * CELL + 3 * STRIDE]
            .iter_mut()
            .enumerate()
        {
            if index % 40 == 0 {
                *byte = 0;
            }
        }
        let cells = 5;
        let mut reference = NoiseScan::with_cells(cells);
        let expected: Vec<bool> = (0..input.len())
            .map(|pos| reference.is_noise(&input, pos))
            .collect();
        let firsts = (0..input.len()).step_by(STRIDE + 77).chain([
            CELL / 3 - STRIDE / 2,
            CELL + cells - REACH,
            CELL + cells - 10,
            input.len() - REACH - 5,
            input.len() - 3,
        ]);
        let mut scan = NoiseScan::with_cells(cells);
        for first in firsts {
            for len in [STRIDE, 1, 33, STRIDE - 1] {
                let verdicts = scan.stride_verdicts(&input, first, len);
                for index in 0..STRIDE {
                    let got = verdicts[index / 32] >> (index % 32) & 1 != 0;
                    let want = index < len && expected.get(first + index) == Some(&true);
                    assert_eq!(got, want, "stride at {first} of {len}, position {index}");
                }
            }
        }
    }

    #[test]
    fn random_bytes_are_noise_and_text_is_not() {
        let random = noise(3 * REACH, 1);
        assert!((0..2 * REACH).all(|pos| verdict(&random, pos)));
        let text = b"the same words again and again, ".repeat(REACH);
        assert!(!verdict(&text, 0));
    }

    #[test]
    fn no_reach_across_a_cell_boundary_is_noise() {
        let random = noise(3 * CELL, 8);
        for origin in [0, 5, CELL + 77, 2 * CELL + REACH] {
            let mut scan = NoiseScan::with_cells(origin);
            for pos in 0..random.len() - REACH {
                let offset = pos.wrapping_sub(origin) % CELL;
                let crosses = offset > CELL - REACH;
                assert_eq!(scan.is_noise(&random, pos), !crosses, "{origin} {pos}");
            }
        }
    }

    /// Two counts of cells agree wherever they would call the same positions
    /// noise: when they line up, and over input with no noise in it.
    #[test]
    fn cells_agree_where_their_verdicts_do() {
        let mut input = b"the same words again and again, ".repeat(3 * CELL / 32);
        let positions = 0..input.len() - REACH;
        let agree = |input: &[u8], one: usize, other: usize| {
            let mut one = NoiseScan::with_cells(one);
            let mut other = NoiseScan::with_cells(other);
            positions
                .clone()
                .all(|pos| one.is_noise(input, pos) == other.is_noise(input, pos))
        };
        for (one, other) in [(0, CELL), (7, 7 + 2 * CELL), (0, 5), (CELL + 77, REACH)] {
            assert!(cells_agree(&input, positions.clone(), one, other));
            assert_eq!(
                cells_agree(&input, positions.clone(), one, other),
                agree(&input, one, other)
            );
        }
        input[CELL / 2..CELL + CELL / 2].copy_from_slice(&noise(CELL, 3));
        for (one, other) in [(0, CELL), (7, 7 + 2 * CELL), (0, 5), (CELL + 77, REACH)] {
            assert_eq!(
                cells_agree(&input, positions.clone(), one, other),
                agree(&input, one, other),
                "{one} {other}"
            );
        }
        assert!(cells_agree(&input, positions.clone(), 3, 3 + CELL));
        assert!(!cells_agree(&input, positions.clone(), 0, 5));
    }

    #[test]
    fn about_one_noise_position_in_the_anchor_rate_is_kept() {
        let random = noise(64 * REACH, 6);
        let mut scan = NoiseScan::new();
        let kept = (0..60 * REACH)
            .filter(|&pos| !scan.skips(&random, pos))
            .count();
        let expected = 60 * REACH / ANCHOR_RATE as usize;
        assert!(
            kept > expected * 9 / 10 && kept < expected * 11 / 10,
            "{kept}"
        );
    }

    #[test]
    fn a_position_without_a_whole_reach_after_it_is_not_noise() {
        let random = noise(REACH + 10, 2);
        assert!(verdict(&random, 10));
        assert!(!verdict(&random, 11));
        assert!(!verdict(&random[..REACH - 1], 0));
    }

    #[test]
    fn a_compressible_stretch_ends_the_noise_before_it_and_not_after() {
        let mut input = noise(4 * REACH, 3);
        let zeros = 2 * REACH..2 * REACH + 512;
        input[zeros.clone()].fill(0);
        assert!(verdict(&input, zeros.start - REACH - 1));
        assert!(!verdict(&input, zeros.start - REACH + 300));
        assert!(!verdict(&input, zeros.start + 200));
        assert!(verdict(&input, zeros.end));
    }

    #[test]
    fn a_scan_answers_as_a_fresh_one_does_in_any_order() {
        let mut input = noise(6 * REACH, 4);
        input[3 * REACH..3 * REACH + 300].fill(b'a');
        let positions = (0..input.len()).step_by(7).flat_map(|pos| {
            [
                pos,
                pos.saturating_sub(3),
                pos + 2 * REACH,
                pos.saturating_sub(200),
            ]
        });
        let mut scan = NoiseScan::new();
        for pos in positions.filter(|&pos| pos < input.len()) {
            assert_eq!(scan.is_noise(&input, pos), verdict(&input, pos), "at {pos}");
        }
    }

    #[test]
    fn the_verdict_does_not_depend_on_where_the_input_starts() {
        let input = noise(3 * REACH, 5);
        for start in [1, 100, REACH] {
            let mut whole = NoiseScan::new();
            let mut part = NoiseScan::new();
            for pos in start..input.len() {
                assert_eq!(
                    whole.is_noise(&input, pos),
                    part.is_noise(&input[start..], pos - start)
                );
            }
        }
    }
}
