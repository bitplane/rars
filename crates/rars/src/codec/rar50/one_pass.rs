use super::super::lz_copy::{self, ring_copy, stride_copy, COPY_WIDTH};
use super::rebuild::Marks;
use super::{
    distance_from_slot_parts, distance_slot_width, length_bonus, length_from_slot_parts,
    length_slot_extra_bits, BitReader, ByteLiterals, HuffmanState, ReaderTables, LITERAL_BURST,
};

// A symbol refills at most three times, each loading eight bytes at most
// eight past the last, so with this many bytes left none passes the end.
const FAST_MARGIN: usize = 32;
// Bits a refill leaves buffered, at least.
const REFILLED: u32 = 56;
// Wider distance slots go to the checked loop, so a distance's plain bits and
// its alignment code fit one refill.
pub(super) const FAR_SLOT_BITS: usize = 30;
const _: () = assert!(FAR_SLOT_BITS as u32 - 4 + CODE_BITS <= REFILLED);
pub(super) const CODE_BITS: u32 = 15;
pub(super) const LENGTH_EXTRA_BITS: u32 = 9;

/// Bounds the region so no symbol it takes can flush, grow, lap or overrun the output.
pub(super) struct Lane<'a> {
    pub(super) bytes: &'a mut [u8],
    // Bytes before `bytes[0]`; when empty, a source before it wraps to the end of `bytes`.
    pub(super) before: &'a [u8],
    pub(super) at: usize,
    // Each symbol taken ends at or before this.
    pub(super) stop: usize,
    // Bytes a distance could reach when the region began.
    pub(super) window: usize,
    pub(super) dictionary: usize,
}

/// Past this byte a symbol could start after `payload_bits` or read past the payload.
#[inline(always)]
pub(super) fn fast_end(bits: &BitReader<'_>, payload_bits: usize) -> usize {
    bits.input_len()
        .saturating_sub(FAST_MARGIN)
        .min(payload_bits / 8)
}

/// Symbols applied with no bounds test per read; any it can't take whole stay for the checked loop.
// Every field is read before the repeat state or the bytes change, so a
// symbol handed back (a filter, a code the table lacks, an unset repeat, a
// distance out of reach, a far slot, one that would pass `stop`) leaves the
// reader at its first bit, and the checked loop raises its errors there.
#[allow(clippy::too_many_arguments)]
pub(super) fn decode(
    tables: &ReaderTables,
    bits: &mut BitReader<'_>,
    fast_end: usize,
    payload_bits: usize,
    reps: &mut [usize; 4],
    last_length: &mut usize,
    lane: &mut Lane<'_>,
    marks: Option<&mut Marks>,
) {
    // Separate loops, so a table that never batches carries no burst code, nor a decode that
    // is not recorded any marks.
    let decode = match (tables.main.literals, &marks) {
        (ByteLiterals::Scalar, None) => decode_loop::<false, false>,
        (ByteLiterals::Scalar, Some(_)) => decode_loop::<false, true>,
        (_, None) => decode_loop::<true, false>,
        (_, Some(_)) => decode_loop::<true, true>,
    };
    decode(
        tables,
        bits,
        fast_end,
        payload_bits,
        reps,
        last_length,
        lane,
        marks,
    );
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn decode_loop<const BATCH: bool, const MARK: bool>(
    tables: &ReaderTables,
    bits: &mut BitReader<'_>,
    fast_end: usize,
    payload_bits: usize,
    reps: &mut [usize; 4],
    last_length: &mut usize,
    lane: &mut Lane<'_>,
    mut marks: Option<&mut Marks>,
) {
    let bytes = &mut *lane.bytes;
    let before = lane.before;
    let stop = lane.stop;
    let dictionary = lane.dictionary;
    let reachable = lane.window.wrapping_sub(lane.at);
    let mut at = lane.at;
    let mut b = *bits;
    while b.byte_pos() < fast_end && at < stop {
        let first = b;
        // Refills only for the bits the next fields can take, so a run of
        // literals refills once every few codes.
        b.ensure(CODE_BITS);
        let Some(symbol) = decode_symbol(&tables.main, &mut b) else {
            b = first;
            break;
        };
        if symbol < 256 {
            bytes[at] = symbol as u8;
            at += 1;
            if BATCH {
                let end = (at + LITERAL_BURST).min(stop);
                at += b.literal_burst(&tables.main, payload_bits, &mut bytes[at..end]);
            }
            continue;
        }
        let (distance, length) = match symbol {
            256 => {
                b = first;
                break;
            }
            257 => {
                if *last_length == 0 {
                    b = first;
                    break;
                }
                (reps[0], *last_length)
            }
            258..=261 => {
                b.ensure(CODE_BITS + LENGTH_EXTRA_BITS);
                let Some(slot) = decode_symbol(&tables.length, &mut b) else {
                    b = first;
                    break;
                };
                let extra = b.take(u32::from(length_slot_extra_bits(slot)));
                (reps[symbol - 258], length_from_slot_parts(slot, extra))
            }
            _ => {
                let slot = symbol - 262;
                b.ensure(LENGTH_EXTRA_BITS + CODE_BITS);
                let extra = b.take(u32::from(length_slot_extra_bits(slot)));
                let length = length_from_slot_parts(slot, extra);
                let Some(slot) = decode_symbol(&tables.distance, &mut b) else {
                    b = first;
                    break;
                };
                let count = distance_slot_width(slot);
                if count > FAR_SLOT_BITS {
                    b = first;
                    break;
                }
                b.ensure(FAR_SLOT_BITS as u32 - 4 + CODE_BITS);
                let extra = if count >= 4 && tables.align_mode {
                    let high = b.take(count as u32 - 4);
                    let Some(low) = decode_symbol(&tables.align, &mut b) else {
                        b = first;
                        break;
                    };
                    u64::from(high) << 4 | low as u64
                } else {
                    u64::from(b.take(count as u32))
                };
                let distance = distance_from_slot_parts(slot, count, extra);
                (distance, length + length_bonus(distance))
            }
        };
        // One compare refuses an unset repeat's zero along with the rest.
        let reach = reachable.wrapping_add(at).min(dictionary);
        if distance.wrapping_sub(1) >= reach || length > stop - at {
            b = first;
            break;
        }
        if let Some(marks) = marks.as_mut().filter(|_| MARK) {
            marks.push(first.position(), at);
        }
        // Whole arrays rather than `rotate_right`, which is a `memmove` call.
        let [r0, r1, r2, r3] = *reps;
        match symbol {
            257 => {}
            258 => *last_length = length,
            259 => (*reps, *last_length) = ([r1, r0, r2, r3], length),
            260 => (*reps, *last_length) = ([r2, r0, r1, r3], length),
            261 => (*reps, *last_length) = ([r3, r0, r1, r2], length),
            _ => (*reps, *last_length) = ([distance, r0, r1, r2], length),
        }
        if distance >= COPY_WIDTH && distance <= at {
            stride_copy(bytes, at - distance, at, length);
        } else if distance <= at || before.is_empty() {
            ring_copy(bytes, at, distance, length);
        } else {
            copy_from_before(bytes, before, at, distance, length);
        }
        at += length;
    }
    *bits = b;
    lane.at = at;
}

/// Kept out of line: only a solid member's first matches reach its predecessor.
// A match longer than the distance back to the join runs on into `bytes`.
#[inline(never)]
pub(super) fn copy_from_before(
    bytes: &mut [u8],
    before: &[u8],
    at: usize,
    distance: usize,
    length: usize,
) {
    let back = distance - at;
    let take = length.min(back);
    let start = before.len() - back;
    let strides = take.div_ceil(COPY_WIDTH);
    if take <= lz_copy::SHORT_MATCH && start + strides * COPY_WIDTH <= before.len() {
        // Whole strides, as `stride_copy` writes them, rather than a `memcpy` call.
        for stride in 0..strides {
            let offset = stride * COPY_WIDTH;
            lz_copy::copy_stride(before, start + offset, bytes, at + offset);
        }
    } else {
        bytes[at..at + take].copy_from_slice(&before[start..start + take]);
    }
    if take < length {
        ring_copy(bytes, at + take, distance, length - take);
    }
}

/// `None` consumes nothing, so the checked loop can decode the code again.
#[inline(always)]
pub(super) fn decode_symbol(table: &HuffmanState, bits: &mut BitReader<'_>) -> Option<usize> {
    let peek = bits.peek_buffered();
    let entry = table.quick_entry(peek);
    let (symbol, len) = if entry != 0 {
        ((entry >> 4) as usize, (entry & 15) as usize)
    } else {
        decode_long(table, peek)?
    };
    bits.skip(len);
    Some(symbol)
}

// Out of line: about one code in a thousand is longer than the quick table.
#[inline(never)]
fn decode_long(table: &HuffmanState, peek: u32) -> Option<(usize, usize)> {
    if table.is_empty() {
        return None;
    }
    table.state.decode_peeked(peek)
}
