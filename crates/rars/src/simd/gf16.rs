/// `destination ^= c * source` over whole vectors of little-endian symbols,
/// `tables[k]` and `tables[4 + k]` holding the low and high bytes of `c` times
/// nibble `k`; returns the bytes folded, 0 where this CPU has no kernel.
pub(crate) fn mul_add(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("gfni") && std::is_x86_feature_detected!("avx2") {
            // SAFETY: the CPU has just been seen to support GFNI and AVX2.
            return unsafe { x86::mul_add_gfni(destination, source, tables) };
        }
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: the CPU has just been seen to support AVX2.
            return unsafe { x86::mul_add_avx2(destination, source, tables) };
        }
        if std::is_x86_feature_detected!("ssse3") {
            // SAFETY: the CPU has just been seen to support SSSE3.
            return unsafe { x86::mul_add_ssse3(destination, source, tables) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    // SAFETY: this only compiles where the build enables `neon`.
    return unsafe { neon::mul_add(destination, source, tables) };
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        let _ = (destination, source, tables);
        0
    }
}

/// Indexed by input byte times two plus output byte, as `gf2p8affineqb` maps one byte to one byte.
#[cfg(any(target_arch = "x86_64", test))]
fn affine_matrices(tables: &[[u8; 16]; 8]) -> [u64; 4] {
    // `c` times bit `k` of the symbol, read from that bit's nibble table.
    let image = |k: usize| {
        let (nibble, value) = (k / 4, 1 << (k % 4));
        u16::from_le_bytes([tables[nibble][value], tables[4 + nibble][value]])
    };
    std::array::from_fn(|index| {
        let (input, output) = (index / 2, index % 2);
        (0..8).fold(0, |matrix, bit| {
            let row = (0..8).fold(0u8, |row, column| {
                row | ((image(8 * input + column) >> (8 * output + bit)) as u8 & 1) << column
            });
            matrix | u64::from(row) << (8 * (7 - bit))
        })
    })
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use core::arch::x86_64::*;

    // Gathers each 128-bit lane's even bytes into its low half and odd bytes
    // into its high half.
    const SPLIT: [i8; 16] = [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15];

    // One bit-matrix product per input and output byte replaces the eight
    // nibble shuffles.
    #[target_feature(enable = "gfni,avx2")]
    pub(super) fn mul_add_gfni(
        destination: &mut [u8],
        source: &[u8],
        tables: &[[u8; 16]; 8],
    ) -> usize {
        let matrices =
            super::affine_matrices(tables).map(|matrix| _mm256_set1_epi64x(matrix as i64));
        // SAFETY: `SPLIT` is 16 readable bytes, and the load is unaligned.
        let split = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(SPLIT.as_ptr().cast()) });
        let (targets, _) = destination.as_chunks_mut::<64>();
        let (symbols, _) = source.as_chunks::<64>();
        for (target, symbols) in targets.iter_mut().zip(symbols) {
            // SAFETY: `symbols` is 64 readable bytes, and the loads are unaligned.
            let (first, second) = unsafe {
                (
                    _mm256_loadu_si256(symbols.as_ptr().cast()),
                    _mm256_loadu_si256(symbols.as_ptr().add(32).cast()),
                )
            };
            let (first, second) = (
                _mm256_shuffle_epi8(first, split),
                _mm256_shuffle_epi8(second, split),
            );
            let (low, high) = (
                _mm256_unpacklo_epi64(first, second),
                _mm256_unpackhi_epi64(first, second),
            );
            let product = |to_low: __m256i, to_high: __m256i| {
                _mm256_xor_si256(
                    _mm256_gf2p8affine_epi64_epi8::<0>(low, to_low),
                    _mm256_gf2p8affine_epi64_epi8::<0>(high, to_high),
                )
            };
            let (low, high) = (
                product(matrices[0], matrices[2]),
                product(matrices[1], matrices[3]),
            );
            let (first, second) = (
                _mm256_unpacklo_epi8(low, high),
                _mm256_unpackhi_epi8(low, high),
            );
            let target = target.as_mut_ptr();
            // SAFETY: `target` is 64 readable bytes, and the loads are unaligned.
            let old = unsafe {
                (
                    _mm256_loadu_si256(target.cast()),
                    _mm256_loadu_si256(target.add(32).cast()),
                )
            };
            let (first, second) = (
                _mm256_xor_si256(old.0, first),
                _mm256_xor_si256(old.1, second),
            );
            // SAFETY: `target` is 64 writable bytes, and the stores are unaligned.
            unsafe {
                _mm256_storeu_si256(target.cast(), first);
                _mm256_storeu_si256(target.add(32).cast(), second);
            }
        }
        targets.len().min(symbols.len()) * 64
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn mul_add_avx2(
        destination: &mut [u8],
        source: &[u8],
        tables: &[[u8; 16]; 8],
    ) -> usize {
        let tables: [__m256i; 8] = std::array::from_fn(|index| {
            // SAFETY: each table is 16 readable bytes, and the load is unaligned.
            let table = unsafe { _mm_loadu_si128(tables[index].as_ptr().cast()) };
            _mm256_broadcastsi128_si256(table)
        });
        // SAFETY: `SPLIT` is 16 readable bytes, and the load is unaligned.
        let split = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(SPLIT.as_ptr().cast()) });
        let mask = _mm256_set1_epi8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<64>();
        let (symbols, _) = source.as_chunks::<64>();
        for (target, symbols) in targets.iter_mut().zip(symbols) {
            // SAFETY: `symbols` is 64 readable bytes, and the loads are unaligned.
            let (first, second) = unsafe {
                (
                    _mm256_loadu_si256(symbols.as_ptr().cast()),
                    _mm256_loadu_si256(symbols.as_ptr().add(32).cast()),
                )
            };
            let (first, second) = (
                _mm256_shuffle_epi8(first, split),
                _mm256_shuffle_epi8(second, split),
            );
            let nibbles = {
                let (low, high) = (
                    _mm256_unpacklo_epi64(first, second),
                    _mm256_unpackhi_epi64(first, second),
                );
                [
                    _mm256_and_si256(low, mask),
                    _mm256_and_si256(_mm256_srli_epi64(low, 4), mask),
                    _mm256_and_si256(high, mask),
                    _mm256_and_si256(_mm256_srli_epi64(high, 4), mask),
                ]
            };
            let product = |tables: &[__m256i]| {
                _mm256_xor_si256(
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables[0], nibbles[0]),
                        _mm256_shuffle_epi8(tables[1], nibbles[1]),
                    ),
                    _mm256_xor_si256(
                        _mm256_shuffle_epi8(tables[2], nibbles[2]),
                        _mm256_shuffle_epi8(tables[3], nibbles[3]),
                    ),
                )
            };
            let (low, high) = (product(&tables[..4]), product(&tables[4..]));
            // Unpacking in each lane puts the symbols back where `first` and
            // `second` loaded them.
            let (first, second) = (
                _mm256_unpacklo_epi8(low, high),
                _mm256_unpackhi_epi8(low, high),
            );
            let target = target.as_mut_ptr();
            // SAFETY: `target` is 64 readable bytes, and the loads are unaligned.
            let old = unsafe {
                (
                    _mm256_loadu_si256(target.cast()),
                    _mm256_loadu_si256(target.add(32).cast()),
                )
            };
            let (first, second) = (
                _mm256_xor_si256(old.0, first),
                _mm256_xor_si256(old.1, second),
            );
            // SAFETY: `target` is 64 writable bytes, and the stores are unaligned.
            unsafe {
                _mm256_storeu_si256(target.cast(), first);
                _mm256_storeu_si256(target.add(32).cast(), second);
            }
        }
        targets.len().min(symbols.len()) * 64
    }

    #[target_feature(enable = "ssse3")]
    pub(super) fn mul_add_ssse3(
        destination: &mut [u8],
        source: &[u8],
        tables: &[[u8; 16]; 8],
    ) -> usize {
        let tables: [__m128i; 8] = std::array::from_fn(|index| {
            // SAFETY: each table is 16 readable bytes, and the load is unaligned.
            unsafe { _mm_loadu_si128(tables[index].as_ptr().cast()) }
        });
        // SAFETY: `SPLIT` is 16 readable bytes, and the load is unaligned.
        let split = unsafe { _mm_loadu_si128(SPLIT.as_ptr().cast()) };
        let mask = _mm_set1_epi8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<32>();
        let (symbols, _) = source.as_chunks::<32>();
        for (target, symbols) in targets.iter_mut().zip(symbols) {
            // SAFETY: `symbols` is 32 readable bytes, and the loads are unaligned.
            let (first, second) = unsafe {
                (
                    _mm_loadu_si128(symbols.as_ptr().cast()),
                    _mm_loadu_si128(symbols.as_ptr().add(16).cast()),
                )
            };
            let (first, second) = (
                _mm_shuffle_epi8(first, split),
                _mm_shuffle_epi8(second, split),
            );
            let nibbles = {
                let (low, high) = (
                    _mm_unpacklo_epi64(first, second),
                    _mm_unpackhi_epi64(first, second),
                );
                [
                    _mm_and_si128(low, mask),
                    _mm_and_si128(_mm_srli_epi64(low, 4), mask),
                    _mm_and_si128(high, mask),
                    _mm_and_si128(_mm_srli_epi64(high, 4), mask),
                ]
            };
            let product = |tables: &[__m128i]| {
                _mm_xor_si128(
                    _mm_xor_si128(
                        _mm_shuffle_epi8(tables[0], nibbles[0]),
                        _mm_shuffle_epi8(tables[1], nibbles[1]),
                    ),
                    _mm_xor_si128(
                        _mm_shuffle_epi8(tables[2], nibbles[2]),
                        _mm_shuffle_epi8(tables[3], nibbles[3]),
                    ),
                )
            };
            let (low, high) = (product(&tables[..4]), product(&tables[4..]));
            let (first, second) = (_mm_unpacklo_epi8(low, high), _mm_unpackhi_epi8(low, high));
            let target = target.as_mut_ptr();
            // SAFETY: `target` is 32 readable bytes, and the loads are unaligned.
            let old = unsafe {
                (
                    _mm_loadu_si128(target.cast()),
                    _mm_loadu_si128(target.add(16).cast()),
                )
            };
            let (first, second) = (_mm_xor_si128(old.0, first), _mm_xor_si128(old.1, second));
            // SAFETY: `target` is 32 writable bytes, and the stores are unaligned.
            unsafe {
                _mm_storeu_si128(target.cast(), first);
                _mm_storeu_si128(target.add(16).cast(), second);
            }
        }
        targets.len().min(symbols.len()) * 32
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    pub(super) fn mul_add(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
        let tables: [uint8x16_t; 8] = std::array::from_fn(|index| {
            // SAFETY: each table is 16 readable bytes.
            unsafe { vld1q_u8(tables[index].as_ptr()) }
        });
        let mask = vdupq_n_u8(0x0f);
        let (targets, _) = destination.as_chunks_mut::<32>();
        let (symbols, _) = source.as_chunks::<32>();
        for (target, symbols) in targets.iter_mut().zip(symbols) {
            // SAFETY: both are 32 readable bytes.
            let (old, symbols) = unsafe { (vld2q_u8(target.as_ptr()), vld2q_u8(symbols.as_ptr())) };
            let nibbles = [
                vandq_u8(symbols.0, mask),
                vshrq_n_u8::<4>(symbols.0),
                vandq_u8(symbols.1, mask),
                vshrq_n_u8::<4>(symbols.1),
            ];
            let product = |tables: &[uint8x16_t]| {
                veorq_u8(
                    veorq_u8(
                        vqtbl1q_u8(tables[0], nibbles[0]),
                        vqtbl1q_u8(tables[1], nibbles[1]),
                    ),
                    veorq_u8(
                        vqtbl1q_u8(tables[2], nibbles[2]),
                        vqtbl1q_u8(tables[3], nibbles[3]),
                    ),
                )
            };
            let new = uint8x16x2_t(
                veorq_u8(old.0, product(&tables[..4])),
                veorq_u8(old.1, product(&tables[4..])),
            );
            // SAFETY: `target` is 32 writable bytes.
            unsafe { vst2q_u8(target.as_mut_ptr(), new) };
        }
        targets.len().min(symbols.len()) * 32
    }
}

#[cfg(test)]
mod tests {
    use super::mul_add;

    type Kernel = fn(&mut [u8], &[u8], &[[u8; 16]; 8]) -> usize;

    // Bit by bit modulo RAR 5's field polynomial, apart from any table.
    fn product(mut left: u16, mut right: u16) -> u16 {
        let mut out = 0;
        while right != 0 {
            if right & 1 != 0 {
                out ^= left;
            }
            right >>= 1;
            left = (left << 1) ^ if left & 0x8000 != 0 { 0x100b } else { 0 };
        }
        out
    }

    fn tables(coefficient: u16) -> [[u8; 16]; 8] {
        std::array::from_fn(|index| {
            let (nibble, byte) = (index % 4, index / 4);
            std::array::from_fn(|n| {
                product(coefficient, (n as u16) << (4 * nibble)).to_le_bytes()[byte]
            })
        })
    }

    #[cfg(target_arch = "x86_64")]
    fn gfni(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support GFNI and AVX2.
        unsafe { super::x86::mul_add_gfni(destination, source, tables) }
    }

    #[cfg(target_arch = "x86_64")]
    fn avx2(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support AVX2.
        unsafe { super::x86::mul_add_avx2(destination, source, tables) }
    }

    #[cfg(target_arch = "x86_64")]
    fn ssse3(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
        // SAFETY: only listed below once the CPU has been seen to support SSSE3.
        unsafe { super::x86::mul_add_ssse3(destination, source, tables) }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    fn neon(destination: &mut [u8], source: &[u8], tables: &[[u8; 16]; 8]) -> usize {
        // SAFETY: this only compiles where the build enables `neon`.
        unsafe { super::neon::mul_add(destination, source, tables) }
    }

    // Each kernel this CPU can run, with the bytes per step it must cover; the
    // dispatched one may cover none.
    fn kernels() -> Vec<(&'static str, Kernel, Option<usize>)> {
        let mut kernels: Vec<(&'static str, Kernel, Option<usize>)> =
            vec![("dispatched", mul_add, None)];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("gfni") && std::is_x86_feature_detected!("avx2") {
                kernels.push(("gfni", gfni, Some(64)));
            }
            if std::is_x86_feature_detected!("avx2") {
                kernels.push(("avx2", avx2, Some(64)));
            }
            if std::is_x86_feature_detected!("ssse3") {
                kernels.push(("ssse3", ssse3, Some(32)));
            }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        kernels.push(("neon", neon, Some(32)));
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
    fn affine_matrices_multiply_by_the_coefficient() {
        for coefficient in [0, 1, 2, 0x00ff, 0x0100, 0x8000, 0xbeef, 0xffff] {
            let matrices = super::affine_matrices(&tables(coefficient));
            for symbol in 0..=u16::MAX {
                let [low, high] = symbol.to_le_bytes();
                let actual = u16::from_le_bytes([
                    affine(matrices[0], low) ^ affine(matrices[2], high),
                    affine(matrices[1], low) ^ affine(matrices[3], high),
                ]);
                assert_eq!(
                    actual,
                    product(coefficient, symbol),
                    "c {coefficient:#x} x {symbol:#x}"
                );
            }
        }
    }

    #[test]
    fn each_kernel_matches_the_field_product_and_covers_its_whole_steps() {
        let source: Vec<u8> = (0..300).map(|i| (i * 113 + 7) as u8).collect();
        let start: Vec<u8> = (0..300).map(|i| (i * 37 + 11) as u8).collect();
        for (name, kernel, width) in kernels() {
            for coefficient in [0, 1, 2, 0x00ff, 0x0100, 0x8000, 0xbeef, 0xffff] {
                let tables = tables(coefficient);
                for len in (0..=140).chain([255, 256, 257, 300]) {
                    let mut actual = start[..len].to_vec();
                    let done = kernel(&mut actual, &source[..len], &tables);
                    assert!(done <= len && done % 2 == 0, "{name} len {len} done {done}");
                    if let Some(width) = width {
                        assert_eq!(done, len - len % width, "{name} len {len}");
                    }
                    for (index, value) in actual.iter().enumerate() {
                        let expected = if index < done {
                            let at = index & !1;
                            let symbol = u16::from_le_bytes([source[at], source[at + 1]]);
                            start[index] ^ product(coefficient, symbol).to_le_bytes()[index & 1]
                        } else {
                            start[index]
                        };
                        assert_eq!(
                            *value, expected,
                            "{name} c {coefficient:#x} len {len} at {index}"
                        );
                    }
                }
            }
        }
    }
}
