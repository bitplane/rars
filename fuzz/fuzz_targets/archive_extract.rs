#![no_main]

use libfuzzer_sys::fuzz_target;
use rars::{Archive, ArchiveMember, ExtractionDecision, ReadOptions};

const MAX_INPUT_SIZE: usize = 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_SIZE {
        return;
    }
    // Bound metadata and logical output before discarding it. A sink alone
    // cannot bound decoding. Dictionary admission is RAR5-specific, so the
    // runner must also impose process timeout and RSS limits (see README).
    let options = ReadOptions::new()
        .max_header_count(256)
        .max_header_bytes(256 * 1024)
        .max_member_output_bytes(1024 * 1024)
        .max_total_output_bytes(4 * 1024 * 1024)
        .max_rar50_dictionary_bytes(8 * 1024 * 1024)
        .max_rar50_buffered_member_bytes(1024 * 1024)
        // Off by default, but the interpreter still needs fuzzing.
        .rar3_vm_programs(true);
    // No password: encrypted-input refusals are expected. Crypto primitives
    // have dedicated targets; volume-set extraction is separate future work.
    if let Ok(archive) = Archive::open_with_options(data.to_vec(), options) {
        let _ = archive.extract_to(|_: &ArchiveMember| {
            Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
        });
    }
});
