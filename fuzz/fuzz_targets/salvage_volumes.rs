#![no_main]

//! Salvage reading of a partial volume set, as `rars test` and `rars x` read
//! one: parse each volume with a member error handler that always carries on,
//! leave out the split members whose start or end is missing, then test and
//! extract what is left to a sink.
//!
//! The input is one to three volumes. The first byte gives the count (its
//! value mod 3, plus one), and each volume but the last is preceded by its
//! length as a little-endian `u16`; the last takes the rest. A length past the
//! end is cut short. `salvage_seeds.py` writes seeds in this layout.

use libfuzzer_sys::fuzz_target;
use rars::{
    Archive, ArchiveMember, Error, ExtractionDecision, ExtractionErrorAction, MemberSink,
    ReadOptions,
};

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

fn options() -> ReadOptions<'static> {
    ReadOptions::new()
        .max_header_count(64)
        .max_header_bytes(256 * 1024)
        .max_member_output_bytes(1024 * 1024)
        .max_rar50_dictionary_bytes(8 * 1024 * 1024)
        .max_rar50_buffered_member_bytes(1024 * 1024)
        .rar3_vm_programs(true)
        .on_member_error(&carry_on)
}

fn split(data: &[u8]) -> Vec<&[u8]> {
    let Some((&count, mut rest)) = data.split_first() else {
        return Vec::new();
    };
    let count = usize::from(count % 3) + 1;
    let mut volumes = Vec::with_capacity(count);
    for _ in 1..count {
        let Some((length, tail)) = rest.split_first_chunk::<2>() else {
            break;
        };
        let length = usize::from(u16::from_le_bytes(*length)).min(tail.len());
        let (volume, tail) = tail.split_at(length);
        volumes.push(volume);
        rest = tail;
    }
    volumes.push(rest);
    volumes
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_SIZE {
        return;
    }
    // A volume that fails to parse is left out, as if its file were missing,
    // so the ones either side of it need not belong together.
    let volumes: Vec<_> = split(data)
        .into_iter()
        .filter_map(|volume| Archive::open_with_options(volume.to_vec(), options()).ok())
        .map(Archive::into_input)
        .collect();
    if volumes.is_empty() {
        return;
    }
    let options = options().leave_out_incomplete(true);
    let Ok(archive) = Archive::open_with_options(volumes, options) else {
        return;
    };
    let _ = archive.incomplete_members();
    let _ = archive.with(|options| options.threads(2)).test();
    let _ = archive
        .with(|options| options.threads(1).max_total_output_bytes(4 * 1024 * 1024))
        .extract_to(Discard);
});
