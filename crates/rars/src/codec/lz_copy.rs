//! The match copy and literal burst RAR 2.0 and RAR 2.9 share. Each format
//! settles its own distance rules (offset 0, the window's reach, matches
//! from before the stream's start) before calling in.

use super::bit_reader::{BitFormat, BitReader};
use super::cached_bits::CachedBits;
use super::canonical::Huffman;
use super::workspace::Buffer;
use super::Result;

// Matches up to this long are copied without a call to `memcpy`.
const SHORT_MATCH: usize = 64;
// Matches at least this far back are copied in blocks of this width.
const COPY_WIDTH: usize = 16;
/// Literals decoded per burst before the loop polls again.
pub(super) const LITERAL_BURST: usize = 256;

/// Appends `length` bytes repeating those `distance` back, which must be in
/// `output`.
#[inline]
pub(super) fn append_match(output: &mut Buffer<u8>, distance: usize, length: usize) -> Result<()> {
    debug_assert!((1..=output.len()).contains(&distance));
    let at = output.len();
    let start = at - distance;
    if distance >= COPY_WIDTH
        && length <= SHORT_MATCH
        && output.capacity() - at >= length.next_multiple_of(COPY_WIDTH)
    {
        // Fixed-width copies into spare capacity, cut back to the match:
        // cheaper than a loop or a variable-length memcpy. Each reads bytes
        // at least `COPY_WIDTH` back, already in place.
        let mut from = start;
        while output.len() < at + length {
            let bytes: [u8; COPY_WIDTH] = output[from..from + COPY_WIDTH]
                .try_into()
                .expect("fixed-width slice");
            output.extend_from_slice(&bytes)?;
            from += COPY_WIDTH;
        }
        output.truncate(at + length);
    } else if distance == 1 {
        let byte = output[start];
        output.resize(at + length, byte)?;
    } else if length <= SHORT_MATCH {
        // Most matches are a few bytes: room once, then a plain loop, which
        // also repeats an overlapping run correctly. A call to `memmove` per
        // match cost more than the copy.
        output.resize(at + length, 0)?;
        for i in 0..length {
            output[at + i] = output[start + i];
        }
    } else {
        // Each run repeats the bytes `distance` back, which are already in
        // place, so a short distance doubles what one copy moves.
        let mut remaining = length;
        while remaining > 0 {
            let take = remaining.min(output.len() - start);
            output.extend_from_within(start..start + take)?;
            remaining -= take;
        }
    }
    Ok(())
}

/// Whether `table`'s lookup decodes the next symbol to a literal.
#[inline(always)]
pub(super) fn literal_follows<F: BitFormat>(table: &Huffman, bits: &BitReader<F>) -> bool {
    let entry = table.quick_entry(bits.peek15().0);
    entry != 0 && entry < 256 << 4
}

/// Decodes literals through `table`'s lookup while they last, up to `room`
/// (at most [`LITERAL_BURST`]) of them, and appends them to `output`. A code
/// the lookup does not resolve is left for the caller's full decoder.
///
/// Past `top_up` at least the packed window's low-water mark lies ahead, far
/// more than a burst reads.
#[inline]
pub(super) fn literal_burst<F: BitFormat>(
    table: &Huffman,
    bits: &mut BitReader<F>,
    literals: &mut [u8; LITERAL_BURST],
    room: usize,
    output: &mut Buffer<u8>,
) -> Result<()> {
    let room = room.min(LITERAL_BURST);
    let mut cached = CachedBits::at(&bits.input, bits.bit_pos);
    let count = cached.quick_literals(table, &mut literals[..room]);
    bits.bit_pos = cached.position();
    output.extend_from_slice(&literals[..count])
}
