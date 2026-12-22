#![no_main]

use libfuzzer_sys::fuzz_target;
use rars::codec::rar20::Unpack20;

const MAX_INPUT_SIZE: usize = 128 * 1024;
const MAX_OUTPUT_SIZE: usize = 128 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() < 7 {
        return;
    }
    let size = |at: usize| u32::from_le_bytes([data[at], data[at + 1], data[at + 2], 0]) as usize;
    let sizes = [1, 4].map(|at| size(at) % (MAX_OUTPUT_SIZE + 1));
    let packed = &data[7..data.len().min(7 + MAX_INPUT_SIZE)];
    // One decoder reads a solid run, so the second member continues from
    // whatever state the first left.
    let (first, second) = packed.split_at(packed.len() * usize::from(data[0]) / 255);

    let mut decoder = Unpack20::new();
    let _ = decoder.decode_member(first, sizes[0]);
    let _ = decoder.decode_member(second, sizes[1]);
});
