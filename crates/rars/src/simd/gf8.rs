/// `destination ^= c * source` over whole vectors, `low` and `high` holding `c`
/// times each nibble; returns the bytes folded, 0 where this CPU has no kernel.
pub(crate) fn mul_add(
    destination: &mut [u8],
    source: &[u8],
    low: &[u8; 16],
    high: &[u8; 16],
) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("gfni") && std::is_x86_feature_detected!("avx2") {
            // SAFETY: the CPU has just been seen to support GFNI and AVX2.
            return unsafe { x86::mul_add_gfni(destination, source, low, high) };
        }
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: the CPU has just been seen to support AVX2.
            return unsafe { x86::mul_add_avx2(destination, source, low, high) };
        }
        if std::is_x86_feature_detected!("ssse3") {
            // SAFETY: the CPU has just been seen to support SSSE3.
            return unsafe { x86::mul_add_ssse3(destination, source, low, high) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    // SAFETY: this only compiles where the build enables `neon`.
    return unsafe { neon::mul_add(destination, source, low, high) };
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        let _ = (destination, source, low, high);
        0
    }
}

/// `c`'s bit matrix for `gf2p8affineqb`, since `GF2P8MULB` reduces by 0x11b, not 0x11d.
#[cfg(any(target_arch = "x86_64", test))]
fn affine_matrix(low: &[u8; 16], high: &[u8; 16]) -> u64 {
    let image = |k: usize| {
        if k < 4 {
            low[1 << k]
        } else {
            high[1 << (k - 4)]
        }
    };
    (0..8).fold(0, |matrix, bit| {
        let row = (0..8).fold(0u8, |row, column| {
            row | (image(column) >> bit & 1) << column
        });
        matrix | u64::from(row) << (8 * (7 - bit))
    })
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use core::arch::x86_64::*;

    #[target_feature(enable = "gfni,avx2")]
    pub(super) fn mul_add_gfni(
        destination: &mut [u8],
        source: &[u8],
        low: &[u8; 16],
        high: &[u8; 16],
    ) -> usize {
        let matrix = _mm256_set1_epi64x(super::affine_matrix(low, high) as i64);
        let (targets, _) = destination.as_chunks_mut::<32>();
        let (bytes, _) = source.as_chunks::<32>();
        for (target, bytes) in targets.iter_mut().zip(bytes) {
            // SAFETY: both are 32 readable bytes, and the loads are unaligned.
            let (old, bytes) = unsafe {
                (
                    _mm256_loadu_si256(target.as_ptr().cast()),
                    _mm256_loadu_si256(bytes.as_ptr().cast()),
                )
            };
            let product = _mm256_gf2p8affine_epi64_epi8::<0>(bytes, matrix);
            // SAFETY: `target` is 32 writable bytes, and the store is unaligned.
            unsafe {
                _mm256_storeu_si256(target.as_mut_ptr().cast(), _mm256_xor_si256(old, product))
            };
        }
        targets.len().min(bytes.len()) * 32
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn mul_add_avx2(
        destination: &mut [u8],
        source: &[u8],
        low: &[u8; 16],
        high: &[u8; 16],
    ) -> usize {
        // SAFETY: each table is 16 readable bytes, and the loads are unaligned.
        let (low, high) = unsafe {
            (
                _mm_loadu_si128(low.as_ptr().cast()),
                _mm_loadu_si128(high.as_ptr().cast()),
            )
        };
        let (low, high) = (
            _mm256_broadcastsi128_si256(low),
            _mm256_broadcastsi128_si256(high),
        );
        let mask = _mm256_set1_epi8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<32>();
        let (bytes, _) = source.as_chunks::<32>();
        for (target, bytes) in targets.iter_mut().zip(bytes) {
            // SAFETY: both are 32 readable bytes, and the loads are unaligned.
            let (old, bytes) = unsafe {
                (
                    _mm256_loadu_si256(target.as_ptr().cast()),
                    _mm256_loadu_si256(bytes.as_ptr().cast()),
                )
            };
            let product = _mm256_xor_si256(
                _mm256_shuffle_epi8(low, _mm256_and_si256(bytes, mask)),
                _mm256_shuffle_epi8(high, _mm256_and_si256(_mm256_srli_epi64(bytes, 4), mask)),
            );
            // SAFETY: `target` is 32 writable bytes, and the store is unaligned.
            unsafe {
                _mm256_storeu_si256(target.as_mut_ptr().cast(), _mm256_xor_si256(old, product))
            };
        }
        targets.len().min(bytes.len()) * 32
    }

    #[target_feature(enable = "ssse3")]
    pub(super) fn mul_add_ssse3(
        destination: &mut [u8],
        source: &[u8],
        low: &[u8; 16],
        high: &[u8; 16],
    ) -> usize {
        // SAFETY: each table is 16 readable bytes, and the loads are unaligned.
        let (low, high) = unsafe {
            (
                _mm_loadu_si128(low.as_ptr().cast()),
                _mm_loadu_si128(high.as_ptr().cast()),
            )
        };
        let mask = _mm_set1_epi8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<16>();
        let (bytes, _) = source.as_chunks::<16>();
        for (target, bytes) in targets.iter_mut().zip(bytes) {
            // SAFETY: both are 16 readable bytes, and the loads are unaligned.
            let (old, bytes) = unsafe {
                (
                    _mm_loadu_si128(target.as_ptr().cast()),
                    _mm_loadu_si128(bytes.as_ptr().cast()),
                )
            };
            let product = _mm_xor_si128(
                _mm_shuffle_epi8(low, _mm_and_si128(bytes, mask)),
                _mm_shuffle_epi8(high, _mm_and_si128(_mm_srli_epi64(bytes, 4), mask)),
            );
            // SAFETY: `target` is 16 writable bytes, and the store is unaligned.
            unsafe { _mm_storeu_si128(target.as_mut_ptr().cast(), _mm_xor_si128(old, product)) };
        }
        targets.len().min(bytes.len()) * 16
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    pub(super) fn mul_add(
        destination: &mut [u8],
        source: &[u8],
        low: &[u8; 16],
        high: &[u8; 16],
    ) -> usize {
        // SAFETY: each table is 16 readable bytes.
        let (low, high) = unsafe { (vld1q_u8(low.as_ptr()), vld1q_u8(high.as_ptr())) };
        let mask = vdupq_n_u8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<16>();
        let (bytes, _) = source.as_chunks::<16>();
        for (target, bytes) in targets.iter_mut().zip(bytes) {
            // SAFETY: both are 16 readable bytes.
            let (old, bytes) = unsafe { (vld1q_u8(target.as_ptr()), vld1q_u8(bytes.as_ptr())) };
            let product = veorq_u8(
                vqtbl1q_u8(low, vandq_u8(bytes, mask)),
                vqtbl1q_u8(high, vshrq_n_u8::<4>(bytes)),
            );
            // SAFETY: `target` is 16 writable bytes.
            unsafe { vst1q_u8(target.as_mut_ptr(), veorq_u8(old, product)) };
        }
        targets.len().min(bytes.len()) * 16
    }
}

#[cfg(test)]
mod tests {
    use super::mul_add;

    type Kernel = fn(&mut [u8], &[u8], &[u8; 16], &[u8; 16]) -> usize;

    // Bit by bit modulo RAR 3's field polynomial, apart from any table.
    fn product(mut left: u8, mut right: u8) -> u8 {
        let mut out = 0;
        while right != 0 {
            if right & 1 != 0 {
                out ^= left;
            }
            right >>= 1;
            left = (left << 1) ^ if left & 0x80 != 0 { 0x1d } else { 0 };
        }
        out
    }

    fn tables(coefficient: u8) -> ([u8; 16], [u8; 16]) {
        (
            std::array::from_fn(|n| product(coefficient, n as u8)),
            std::array::from_fn(|n| product(coefficient, (n as u8) << 4)),
        )
    }

    #[cfg(target_arch = "x86_64")]
    fn gfni(destination: &mut [u8], source: &[u8], low: &[u8; 16], high: &[u8; 16]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support GFNI and AVX2.
        unsafe { super::x86::mul_add_gfni(destination, source, low, high) }
    }

    #[cfg(target_arch = "x86_64")]
    fn avx2(destination: &mut [u8], source: &[u8], low: &[u8; 16], high: &[u8; 16]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support AVX2.
        unsafe { super::x86::mul_add_avx2(destination, source, low, high) }
    }

    #[cfg(target_arch = "x86_64")]
    fn ssse3(destination: &mut [u8], source: &[u8], low: &[u8; 16], high: &[u8; 16]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support SSSE3.
        unsafe { super::x86::mul_add_ssse3(destination, source, low, high) }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    fn neon(destination: &mut [u8], source: &[u8], low: &[u8; 16], high: &[u8; 16]) -> usize {
        // SAFETY: this only compiles where the build enables `neon`.
        unsafe { super::neon::mul_add(destination, source, low, high) }
    }

    // Each kernel this CPU can run, with the vector width it must cover; the
    // dispatched one may cover none.
    fn kernels() -> Vec<(&'static str, Kernel, Option<usize>)> {
        let mut kernels: Vec<(&'static str, Kernel, Option<usize>)> =
            vec![("dispatched", mul_add, None)];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("gfni") && std::is_x86_feature_detected!("avx2") {
                kernels.push(("gfni", gfni, Some(32)));
            }
            if std::is_x86_feature_detected!("avx2") {
                kernels.push(("avx2", avx2, Some(32)));
            }
            if std::is_x86_feature_detected!("ssse3") {
                kernels.push(("ssse3", ssse3, Some(16)));
            }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        kernels.push(("neon", neon, Some(16)));
        kernels
    }

    // Intel's definition with a zero constant: result bit `i` is the parity of
    // the input ANDed with the matrix's byte `7 - i`.
    fn affine(matrix: u64, byte: u8) -> u8 {
        (0..8).fold(0, |out, bit| {
            let row = (matrix >> (8 * (7 - bit))) as u8;
            out | (((row & byte).count_ones() & 1) as u8) << bit
        })
    }

    #[test]
    fn affine_matrix_multiplies_by_the_coefficient() {
        for coefficient in 0..=u8::MAX {
            let (low, high) = tables(coefficient);
            let matrix = super::affine_matrix(&low, &high);
            for byte in 0..=u8::MAX {
                assert_eq!(
                    affine(matrix, byte),
                    product(coefficient, byte),
                    "c {coefficient:#x} x {byte:#x}"
                );
            }
        }
    }

    #[test]
    fn each_kernel_matches_the_field_product_and_covers_its_whole_vectors() {
        let source: Vec<u8> = (0..300).map(|i| (i * 113 + 7) as u8).collect();
        let start: Vec<u8> = (0..300).map(|i| (i * 37 + 11) as u8).collect();
        for (name, kernel, width) in kernels() {
            for coefficient in [0, 1, 2, 0x1d, 0x80, 0xff] {
                let (low, high) = tables(coefficient);
                for len in (0..=70).chain([255, 256, 257, 300]) {
                    let mut actual = start[..len].to_vec();
                    let done = kernel(&mut actual, &source[..len], &low, &high);
                    assert!(done <= len, "{name} len {len} done {done}");
                    if let Some(width) = width {
                        assert_eq!(done, len - len % width, "{name} len {len}");
                    }
                    for (index, value) in actual.iter().enumerate() {
                        let expected = if index < done {
                            start[index] ^ product(coefficient, source[index])
                        } else {
                            start[index]
                        };
                        assert_eq!(
                            *value, expected,
                            "{name} c {coefficient} len {len} at {index}"
                        );
                    }
                }
            }
        }
    }
}
