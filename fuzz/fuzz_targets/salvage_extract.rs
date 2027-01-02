#![no_main]

//! Salvage reading: parse, test and extract with a member error handler that
//! always carries on, as `rars test` and `rars x` do. Parsing then reads a
//! file cut through a member up to the cut, and in a solid archive each member
//! after a failed one decodes from whatever state the failed one left.
//!
//! Each input is read twice: once as above, and once with
//! `ReadOptions::salvage` as well, which reads past header
//! damage and delivers what a failed member decoded. The salvaging read also
//! extracts a second time with a small buffered limit, so RAR 5 members
//! stream, or for half the inputs decode through scratch files.
//!
//! The salvaging read is done twice more: parsing only from a seekable
//! reader, which takes the parsers' other path, and on a copy with a stretch
//! a quarter of the way in overwritten, so that most inputs have a block
//! header that doesn't parse with the fuzzer's bytes after it. That drives
//! the resync scan and, in RAR 5, the quick-open fallback.

use libfuzzer_sys::fuzz_target;
use rars::{
    Archive, ArchiveMember, Error, ExtractionDecision, ExtractionErrorAction, Input, MemberSink,
    Rar50Scratch, ReadOptions,
};
use std::io::Cursor;
use std::sync::OnceLock;

const MAX_INPUT_SIZE: usize = 1024 * 1024;

fn carry_on(_: &ArchiveMember, _: &Error) -> rars::Result<ExtractionErrorAction> {
    Ok(ExtractionErrorAction::Continue)
}

/// Takes links too, so that their targets are read.
struct Discard;

impl MemberSink for Discard {
    fn member(&mut self, _: &ArchiveMember) -> rars::Result<ExtractionDecision> {
        Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
    }
}

fn options(salvage: bool) -> ReadOptions<'static> {
    ReadOptions::new()
        .max_header_count(64)
        .max_header_bytes(256 * 1024)
        .max_member_output_bytes(1024 * 1024)
        .max_rar50_dictionary_bytes(8 * 1024 * 1024)
        .max_rar50_buffered_member_bytes(1024 * 1024)
        .rar3_vm_programs(true)
        .on_member_error(&carry_on)
        .salvage(salvage)
}

/// A directory of this process's own for scratch files, which are removed
/// as each member finishes. `RARS_FUZZ_SCRATCH` picks where it goes.
fn scratch() -> &'static Rar50Scratch {
    static SCRATCH: OnceLock<Rar50Scratch> = OnceLock::new();
    SCRATCH.get_or_init(|| {
        let root = std::env::var_os("RARS_FUZZ_SCRATCH")
            .map(Into::into)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join(format!("rars-fuzz-scratch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch directory");
        Rar50Scratch::new(dir, 4 * 1024 * 1024).with_filter_memory_limit(1024 * 1024)
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_SIZE {
        return;
    }
    for salvage in [false, true] {
        read(data, salvage);
    }
    read_damaged(data);
});

fn read(data: &[u8], salvage: bool) {
    let Ok(archive) = Archive::open_with_options(data.to_vec(), options(salvage)) else {
        return;
    };
    extract(&archive, data.len(), salvage);
    if salvage {
        // Only the parse differs from a seekable reader.
        if let Ok(archive) =
            Archive::open_with_options(Input::reader(Cursor::new(data.to_vec())), options(true))
        {
            let _ = archive.header_damage();
        }
    }
}

/// Salvages a copy with 12 bytes a quarter of the way in set to 0xff: a
/// RAR 1.5-4 header size under its fixed fields, or a RAR 5 one that never
/// ends, wherever a header starts there. RAR 3 VM programs stay refused
/// here: one that runs to the instruction limit is slow enough already in
/// the passes above.
fn read_damaged(data: &[u8]) {
    let at = data.len() / 4;
    if at < 16 {
        return;
    }
    let mut damaged = data.to_vec();
    let end = (at + 12).min(damaged.len());
    damaged[at..end].fill(0xff);
    let options = || options(true).rar3_vm_programs(false);
    if let Ok(archive) = Archive::open_with_options(damaged, options()) {
        let _ = archive.header_damage();
        let _ = archive
            .with(|_| options().threads(1).max_total_output_bytes(4 * 1024 * 1024))
            .extract_to(Discard);
    }
}

fn extract(archive: &Archive<'_>, len: usize, salvage: bool) {
    let _ = archive.truncation();
    let _ = archive.header_damage();
    // Testing on two threads takes the batch path, where a worker's error
    // waits for its place in archive order. Salvage tests on one.
    let _ = archive.with(|_| options(salvage).threads(2)).test();
    // Extraction as the CLI does it, sequentially under a total output cap.
    let _ = archive
        .with(|_| {
            options(salvage)
                .threads(1)
                .max_total_output_bytes(4 * 1024 * 1024)
        })
        .extract_to(Discard);
    if salvage {
        // Half the inputs stream their larger RAR 5 members, half decode
        // them through scratch files.
        let mut streamed = options(salvage)
            .threads(1)
            .max_total_output_bytes(4 * 1024 * 1024)
            .max_rar50_buffered_member_bytes(4096);
        if len % 2 == 0 {
            streamed = streamed.rar50_scratch(scratch().clone());
        }
        let _ = archive.with(|_| streamed).extract_to(Discard);
    }
}
