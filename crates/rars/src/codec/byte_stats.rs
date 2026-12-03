//! Byte histograms and their entropy, which the encoders' store, filter and
//! parse decisions read.

/// How many times each byte value occurs in `bytes`, counted four ways so
/// that a run of one byte value does not wait on its own count.
pub(crate) fn byte_counts(bytes: &[u8]) -> [u32; 256] {
    let mut counts = [[0u32; 256]; 4];
    let (quads, rest) = bytes.as_chunks::<4>();
    for quad in quads {
        for (lane, &byte) in quad.iter().enumerate() {
            counts[lane][usize::from(byte)] += 1;
        }
    }
    for (lane, &byte) in rest.iter().enumerate() {
        counts[lane][usize::from(byte)] += 1;
    }
    std::array::from_fn(|byte| counts.iter().map(|lane| lane[byte]).sum())
}

/// The entropy in bits a symbol of the distribution `counts` describes, 8
/// for an empty one.
///
/// Decisions compare it against thresholds, so the sum runs over the nonzero
/// counts in symbol order, always.
pub(crate) fn counts_entropy(counts: &[u32; 256]) -> f64 {
    let total: u64 = counts.iter().map(|&count| u64::from(count)).sum();
    if total == 0 {
        return 8.0;
    }
    let total = total as f64;
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let p = f64::from(count) / total;
            -p * p.log2()
        })
        .sum()
}
