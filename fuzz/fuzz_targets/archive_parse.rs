#![no_main]

use libfuzzer_sys::fuzz_target;
use rars::Archive;

fuzz_target!(|data: &[u8]| {
    let _ = Archive::open(data.to_vec());
});
