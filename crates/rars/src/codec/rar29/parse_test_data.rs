//! What the block split and optimal parse tests share.

use super::EncodeOptions;

fn lcg(state: &mut u32) -> u32 {
    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *state >> 8
}

/// Code-shaped bytes: short opcodes, small immediates and a call table that
/// repeats at a spread of distances, so matches of every length compete.
pub(super) fn code_like(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        match lcg(&mut state) % 6 {
            0 if out.len() > 64 => {
                let back = 1 + (lcg(&mut state) as usize % out.len().min(40_000));
                let take = 3 + lcg(&mut state) as usize % 40;
                let from = out.len() - back;
                for index in 0..take {
                    out.push(out[from + index]);
                }
            }
            1 => out.extend_from_slice(&[0x48, 0x8b, (lcg(&mut state) & 0xff) as u8]),
            2 => out.extend_from_slice(&[0xe8, 0, 0, (lcg(&mut state) & 0x0f) as u8]),
            3 => out.extend_from_slice(&[0, 0, 0, 0]),
            _ => out.push((lcg(&mut state) & 0xff) as u8),
        }
    }
    out.truncate(len);
    out
}

pub(super) fn prose(len: usize, seed: u32) -> Vec<u8> {
    let vocabulary: [&[u8]; 12] = [
        b"the ",
        b"cut ",
        b"tables ",
        b"each ",
        b"block ",
        b"prices ",
        b"of ",
        b"its ",
        b"own ",
        b"symbols ",
        b"where ",
        b"change.\n",
    ];
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(vocabulary[lcg(&mut state) as usize % vocabulary.len()]);
    }
    out.truncate(len);
    out
}

pub(super) fn lazy() -> EncodeOptions {
    EncodeOptions::new(64)
        .with_lazy_matching(true)
        .with_block_size(64 * 1024)
        .with_max_match_distance(1 << 20)
}
