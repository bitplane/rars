#![no_main]

//! Raw RAR 1.5 streams, which the RAR 1.3 and 1.4 formats use too.

use libfuzzer_sys::fuzz_target;
use rars::codec::rar13::Unpack15;

const MAX_INPUT_SIZE: usize = 128 * 1024;
const MAX_OUTPUT_SIZE: usize = 128 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() < 7 {
        return;
    }
    let size = |at: usize| u32::from_le_bytes([data[at], data[at + 1], data[at + 2], 0]) as usize;
    let sizes = [1, 4].map(|at| size(at) % (MAX_OUTPUT_SIZE + 1));
    let packed = &data[7..data.len().min(7 + MAX_INPUT_SIZE)];
    // A second, solid member continues from whatever state the first left.
    let (first, second) = packed.split_at(packed.len() * usize::from(data[0]) / 255);

    let mut decoder = Unpack15::new();
    let _ = decoder.decode_member(first, sizes[0], false);
    let _ = decoder.decode_member(second, sizes[1], true);
});
