//! Deterministic test data.
//!
//! A test whose expected bytes, sizes or fingerprints depend on its generator
//! keeps that generator to itself, so a change here cannot move a pinned value.

#![allow(dead_code)]

/// xorshift32 bytes: incompressible, and the same for the same `state`, which
/// must not be zero.
pub fn xorshift(len: usize, mut state: u32) -> Vec<u8> {
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

/// [`xorshift`] from a hashed `seed`, so neighbouring seeds, zero among them,
/// give unrelated bytes.
pub fn noise(seed: u32, len: usize) -> Vec<u8> {
    xorshift(len, seed.wrapping_mul(2_654_435_761) | 1)
}

/// [`xorshift`] bytes at even offsets and `text` at odd ones, so the data
/// compresses to about half and a compressed member still spans volumes.
pub fn half_noise(len: usize, mut state: u32, text: &[u8]) -> Vec<u8> {
    (0..len)
        .map(|index| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if index % 2 == 0 {
                state as u8
            } else {
                text[index % text.len()]
            }
        })
        .collect()
}

/// The top byte of each step of the Numerical Recipes LCG.
pub fn lcg(len: usize, mut state: u32) -> Vec<u8> {
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// `seed` plus 31 times the offset, wrapping: repeats every 256 bytes.
pub fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Sound whose neighbouring samples lie far apart, and which the samples
/// before them still predict.
pub(crate) fn loud_high_tones(len: usize) -> Vec<u8> {
    let noise = xorshift(len, 0x5eed_50fa);
    (0..len)
        .map(|index| {
            let tone = |step: f64, loud: f64| (index as f64 * step).sin() * loud;
            let sound = tone(1.1, 70.0) + tone(1.17, 40.0);
            (128.0 + sound) as u8 + noise[index] % 4
        })
        .collect()
}

/// Two steady tones in 16-bit samples, whose differences repeat all the way
/// through, but not close by.
pub(crate) fn clean_tone(len: usize) -> Vec<u8> {
    (0..len / 2)
        .flat_map(|index| {
            let tone = |step: f64, loud: f64| (index as f64 * step).sin() * loud;
            ((tone(1.0 / 17.0, 9000.0) + tone(1.0 / 5.3, 4000.0)) as i16).to_le_bytes()
        })
        .collect()
}
