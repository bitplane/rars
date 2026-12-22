//! Members for the tests of the two decode-ahead stages.

use super::encoder::streaming_blocks_with_allowance;
use super::{Allowance, EncodeOptions};

pub(super) fn prose(len: usize, seed: u32) -> Vec<u8> {
    let words: [&[u8]; 8] = [
        b"block ", b"table ", b"window ", b"repeat ", b"match ", b"filter ", b"the ", b"of ",
    ];
    let mut state = seed;
    let mut data = Vec::with_capacity(len + 8);
    while data.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if state >> 28 == 0 {
            data.push((state >> 8) as u8);
        } else {
            data.extend_from_slice(words[(state >> 20) as usize % words.len()]);
        }
    }
    data.truncate(len);
    data
}

pub(super) fn lz_stream(data: &[u8], history: &[u8], block_len: usize) -> Vec<u8> {
    let mut blocks = Vec::new();
    let mut end = 0;
    while end < data.len() {
        end = (end + block_len).min(data.len());
        blocks.push((end, end == data.len()));
    }
    streaming_blocks_with_allowance(
        data,
        history,
        &blocks,
        0,
        EncodeOptions::new(16),
        None,
        &Allowance::default(),
    )
    .unwrap()
    .iter()
    .flat_map(|block| block.to_vec())
    .collect()
}
