//! The match copy and literal burst RAR 2.0 and RAR 2.9 share. Each format
//! settles its own distance rules (offset 0, the window's reach, matches
//! from before the stream's start) before calling in.

use super::bit_reader::{BitFormat, BitReader};
use super::cached_bits::CachedBits;
use super::canonical::Huffman;
use super::workspace::Buffer;
use super::Result;

// Matches up to this long are copied without a call to `memcpy`.
pub(super) const SHORT_MATCH: usize = 64;
// Matches at least this far back are copied in blocks of this width.
pub(super) const COPY_WIDTH: usize = 16;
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

/// Fixed-width copies cost less than a `memmove` call; the caller leaves room for up to `COPY_WIDTH - 1` bytes past the match.
// Exact for a source at least `COPY_WIDTH` back, since each stride then reads
// only bytes already in place. Up to `SHORT_MATCH` bytes take no loop.
#[inline(always)]
pub(super) fn stride_copy(bytes: &mut [u8], src: usize, at: usize, length: usize) {
    debug_assert!(at - src >= COPY_WIDTH);
    let stride = |bytes: &mut [u8], offset: usize| {
        let chunk = stride_at(bytes, src + offset);
        bytes[at + offset..at + offset + COPY_WIDTH].copy_from_slice(&chunk);
    };
    stride(bytes, 0);
    if length > COPY_WIDTH {
        stride(bytes, COPY_WIDTH);
        if length > 2 * COPY_WIDTH {
            stride(bytes, 2 * COPY_WIDTH);
            if length > 3 * COPY_WIDTH {
                stride(bytes, 3 * COPY_WIDTH);
                long_strides(bytes, src, at, length);
            }
        }
    }
}

// A call to `memmove` per match cost more than these copies.
#[inline(never)]
fn long_strides(bytes: &mut [u8], src: usize, at: usize, length: usize) {
    let mut offset = SHORT_MATCH;
    while offset < length {
        let chunk = stride_at(bytes, src + offset);
        bytes[at + offset..at + offset + COPY_WIDTH].copy_from_slice(&chunk);
        offset += COPY_WIDTH;
    }
}

#[inline(always)]
fn stride_at(bytes: &[u8], from: usize) -> [u8; COPY_WIDTH] {
    bytes[from..from + COPY_WIDTH]
        .try_into()
        .expect("fixed-width slice")
}

/// [`stride_copy`]'s step between two slices.
#[inline(always)]
pub(super) fn copy_stride(from: &[u8], src: usize, to: &mut [u8], at: usize) {
    to[at..at + COPY_WIDTH].copy_from_slice(&stride_at(from, src));
}

/// The general match copy, for one that must neither reach the ring's end nor overwrite source bytes it has yet to read.
// A source before the ring's start (`distance > at`) wraps to its end.
pub(super) fn ring_copy(ring: &mut [u8], at: usize, distance: usize, length: usize) {
    let size = ring.len();
    debug_assert!(at + length <= size && (1..=size).contains(&distance));
    let mut done = 0;
    while done < length {
        let pos = at + done;
        if distance <= pos {
            if distance == 1 {
                let byte = ring[pos - 1];
                ring[pos..at + length].fill(byte);
                return;
            }
            let start = pos - distance;
            if length - done <= SHORT_MATCH {
                // A call to `memmove` per run cost more than the copy.
                for i in 0..length - done {
                    ring[pos + i] = ring[start + i];
                }
                return;
            }
            // Bytes from `start` repeat with the match's period, so each copy
            // can take all that is in place: overlapping runs double.
            while done < length {
                let take = (length - done).min(at + done - start);
                ring.copy_within(start..start + take, at + done);
                done += take;
            }
            return;
        }
        let src = pos + size - distance;
        let take = (length - done).min(size - src);
        let (front, back) = ring.split_at_mut(src);
        front[pos..pos + take].copy_from_slice(&back[..take]);
        done += take;
    }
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
