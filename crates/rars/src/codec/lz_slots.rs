//! The match length and offset slots RAR 2.0 and 2.9 share. RAR 2.0 uses the
//! first 48 offset slots, reaching 1 MiB, and RAR 2.9 all 60, reaching 4 MiB.

pub(crate) const LENGTH_COUNT: usize = 28;
pub(crate) const LENGTH_BASES: [usize; LENGTH_COUNT] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
pub(crate) const LENGTH_BITS: [u8; LENGTH_COUNT] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
pub(crate) const OFFSET_BASES: [usize; 60] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];
pub(crate) const OFFSET_BITS: [u8; 60] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];
pub(crate) const SHORT_BASES: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
pub(crate) const SHORT_BITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// The last slot whose base is at most each value below 256.
#[cfg(any(test, feature = "write"))]
const fn slots_by_value<const N: usize>(bases: &[usize; N]) -> [u8; 256] {
    let mut slots = [0u8; 256];
    let mut slot = 0;
    let mut value = 0;
    while value < 256 {
        while slot + 1 < N && bases[slot + 1] <= value {
            slot += 1;
        }
        slots[value] = slot as u8;
        value += 1;
    }
    slots
}

#[cfg(any(test, feature = "write"))]
const LENGTH_SLOTS: [u8; 256] = slots_by_value(&LENGTH_BASES);
#[cfg(any(test, feature = "write"))]
const SHORT_SLOTS: [u8; 256] = slots_by_value(&SHORT_BASES);

/// The slot and extra value of a length less its format's minimum, at most
/// 255.
#[cfg(any(test, feature = "write"))]
#[inline]
pub(crate) fn length_slot(adjusted: usize) -> (usize, usize) {
    let slot = usize::from(LENGTH_SLOTS[adjusted]);
    (slot, adjusted - LENGTH_BASES[slot])
}

/// The slot and extra value of a two-byte match's offset less one, at most
/// 255.
#[cfg(any(test, feature = "write"))]
#[inline]
pub(crate) fn short_slot(adjusted: usize) -> (usize, usize) {
    let slot = usize::from(SHORT_SLOTS[adjusted]);
    (slot, adjusted - SHORT_BASES[slot])
}

/// The slot and extra value of an offset less one, below 4 MiB.
///
/// Worked out rather than searched for, since the shortest-path parses ask
/// for every match they price. Below 256 KiB two slots share each power of
/// two, split by the bit below the top one. Past that the slots are 64 KiB
/// wide up to 1 MiB, then 256 KiB wide.
#[cfg(any(test, feature = "write"))]
#[inline]
pub(crate) fn offset_slot(adjusted: usize) -> (usize, usize) {
    debug_assert!(adjusted < 0x400000);
    let slot = match adjusted {
        0..4 => adjusted,
        4..0x40000 => {
            let top = adjusted.ilog2() as usize;
            2 * top + ((adjusted >> (top - 1)) & 1)
        }
        0x40000..0x100000 => 32 + (adjusted >> 16),
        _ => 44 + (adjusted >> 18),
    };
    (slot, adjusted - OFFSET_BASES[slot])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_agree_with_a_search_of_the_bases() {
        let search = |bases: &[usize], value: usize| {
            let slot = bases.partition_point(|&base| base <= value) - 1;
            (slot, value - bases[slot])
        };
        for value in 0..256 {
            assert_eq!(length_slot(value), search(&LENGTH_BASES, value));
            assert_eq!(short_slot(value), search(&SHORT_BASES, value));
        }
        for slot in 0..OFFSET_BASES.len() {
            let last = OFFSET_BASES[slot] + (1 << OFFSET_BITS[slot]) - 1;
            for value in [OFFSET_BASES[slot], (OFFSET_BASES[slot] + last) / 2, last] {
                assert_eq!(offset_slot(value), search(&OFFSET_BASES, value));
            }
        }
        assert_eq!(OFFSET_BASES[59] + (1 << OFFSET_BITS[59]), 0x400000);
        assert_eq!(LENGTH_BASES[27] + (1 << LENGTH_BITS[27]), 256);
        assert_eq!(SHORT_BASES[7] + (1 << SHORT_BITS[7]), 256);
    }
}
