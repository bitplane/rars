// The one module allowed `unsafe`: for SIMD loads, stores and dispatched calls,
// and for a Windows call `std` has no way to make.
#![allow(unsafe_code)]

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub(crate) mod blake2s;
#[cfg(feature = "recovery")]
pub(crate) mod gf16;
#[cfg(feature = "recovery")]
pub(crate) mod gf8;

/// Asks the cache for the line holding `data[index]`, ahead of a load the
/// caller expects to miss. Only a hint: an index past the end is ignored, and
/// targets without a prefetch instruction here do nothing.
#[cfg(any(
    all(feature = "write", target_arch = "x86_64"),
    all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    )
))]
#[inline(always)]
pub(crate) fn prefetch_read<T>(data: &[T], index: usize) {
    #[cfg(target_arch = "x86_64")]
    if let Some(item) = data.get(index) {
        // SAFETY: a prefetch never faults and reads nothing back, and the
        // pointer comes from a live reference besides.
        unsafe {
            core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(
                (item as *const T).cast(),
            )
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(item) = data.get(index) {
        // SAFETY: as above; `prfm` neither faults nor writes.
        unsafe {
            core::arch::asm!(
                "prfm pldl1keep, [{0}]",
                in(reg) item as *const T,
                options(nostack, readonly, preserves_flags)
            )
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = (data, index);
}

/// [`prefetch_read`] for the match finder, which uses it on x86-64 only.
#[cfg(feature = "write")]
#[inline(always)]
pub(crate) fn prefetch<T>(data: &[T], index: usize) {
    #[cfg(target_arch = "x86_64")]
    prefetch_read(data, index);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (data, index);
}

/// Keeps NTFS from filling gaps in `file` with zeros. Refused where there are no sparse files.
#[cfg(windows)]
pub(crate) fn set_sparse(file: &std::fs::File) -> std::io::Result<()> {
    use core::ffi::c_void;
    use core::ptr::{null, null_mut};
    use std::os::windows::io::AsRawHandle;

    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "DeviceIoControl"]
        fn device_io_control(
            device: *mut c_void,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }

    let mut returned = 0;
    // SAFETY: `file` keeps the handle open for the call, both buffers are
    // empty, and `returned` is only written before the call returns, as no
    // file here is opened for overlapped I/O.
    let done = unsafe {
        device_io_control(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if done == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Which of the 64 four-byte little-endian words starting at each of
/// `bytes[0..64]`, times `factor`, are from `low` to `low + most`, as bits
/// from the first. `None` when this CPU has nothing faster than the caller's
/// own loop.
#[cfg(feature = "write")]
#[inline]
pub(crate) fn products_in_range(bytes: &[u8; 67], factor: u32, low: u32, most: u32) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: the CPU has just been seen to support AVX2.
        return Some(unsafe { products_in_range_avx2(bytes, factor, low, most) });
    }
    let _ = (bytes, factor, low, most);
    None
}

/// [`products_in_range`] with AVX2.
///
/// A 32-byte load at `offset` holds the words of the positions `offset + 4j`,
/// so loads at offsets 0 to 3 cover 32 positions, each lane `j` of load `r`
/// being position `4j + r`. The last load ends on the 67th byte. The four
/// verdicts are packed to bytes, which leaves each 128-bit half ordered by
/// load then lane, and one byte shuffle reorders them by position.
#[cfg(all(feature = "write", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
fn products_in_range_avx2(bytes: &[u8; 67], factor: u32, low: u32, most: u32) -> u64 {
    use core::arch::x86_64::*;
    let factor = _mm256_set1_epi32(factor as i32);
    let low = _mm256_set1_epi32(low as i32);
    let most = _mm256_set1_epi32(most as i32);
    let transpose = _mm256_setr_epi8(
        0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15, //
        0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15,
    );
    let half = |start: usize| {
        let verdict = |offset: usize| {
            let words: &[u8; 32] = bytes[start + offset..start + offset + 32]
                .try_into()
                .expect("a half's loads end within the 67 bytes");
            // SAFETY: `words` is 32 readable bytes, and the load is unaligned.
            let words = unsafe { _mm256_loadu_si256(words.as_ptr().cast()) };
            let offsets = _mm256_sub_epi32(_mm256_mullo_epi32(words, factor), low);
            _mm256_cmpeq_epi32(_mm256_min_epu32(offsets, most), offsets)
        };
        let packed = _mm256_packs_epi16(
            _mm256_packs_epi32(verdict(0), verdict(1)),
            _mm256_packs_epi32(verdict(2), verdict(3)),
        );
        _mm256_movemask_epi8(_mm256_shuffle_epi8(packed, transpose)) as u32
    };
    u64::from(half(0)) | u64::from(half(32)) << 32
}
