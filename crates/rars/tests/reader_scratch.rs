#![cfg(feature = "write")]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use crate::reading;
use crate::scratch;
use crate::sinks;
use crate::vint::read_vint;
use rars::rar50::{ArchiveEntry, Rar50Writer, WriterOptions};
use rars::{
    Archive, ArchiveVersion, EntrySource, Error, FeatureSet, FilterKind, FilterPolicy,
    Rar50Scratch, ReadOptions,
};
use sinks::Capture;
use std::{cell::RefCell, io, io::Write, rc::Rc, sync::Arc};

fn payload() -> Vec<u8> {
    (0..196_608)
        .map(|i| [0xe8, 1, 0, 0, 0, 0xe9, 3, 0, 0, 0, 0xeb, 0x14][i % 12])
        .collect()
}
fn entry(data: &[u8], encrypted: bool) -> ArchiveEntry {
    let entry = ArchiveEntry::new(
        b"file".to_vec(),
        EntrySource::from_bytes(Arc::<[u8]>::from(data.to_vec())),
    );
    if encrypted {
        entry.with_password(b"secret".to_vec())
    } else {
        entry
    }
}
fn options(version: ArchiveVersion) -> WriterOptions {
    WriterOptions::new(version, FeatureSet::store_only()).with_compression_level(1)
}
fn bytes(kind: FilterKind, encrypted: bool, version: ArchiveVersion) -> Vec<u8> {
    Rar50Writer::new(options(version))
        .entries([entry(&payload(), encrypted)])
        .filter_policy(FilterPolicy::explicit(kind))
        .finish()
        .unwrap()
}
fn declare_crc(bytes: &mut [u8], crc32: u32) {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    let file = archive.as_rar50().unwrap().files().next().unwrap();
    assert_eq!(file.hash, None);
    let header = file.block.offset;
    let mut start = header + 4;
    let size = read_vint(bytes, &mut start);
    let end = start + usize::try_from(size).unwrap();
    let declared = file.data_crc32.unwrap().to_le_bytes();
    let at = bytes[start..end].windows(4).position(|at| at == declared);
    let at = start + at.unwrap();
    bytes[at..at + 4].copy_from_slice(&crc32.to_le_bytes());
    let crc = rars::crc32::crc32(&bytes[header + 4..end]);
    bytes[header..header + 4].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn disk_scratch_handles_all_filters_encryption_and_parallel_entry_points() {
    let dir = scratch::case("reader-scratch-filters");
    let policy = Rar50Scratch::new(&*dir, 1_000_000).with_filter_memory_limit(128 * 1024);
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for kind in [
            FilterKind::E8,
            FilterKind::E8E9,
            FilterKind::Arm,
            FilterKind::Delta { channels: 3 },
        ] {
            for encrypted in [false, true] {
                if encrypted && !cfg!(feature = "encryption") {
                    continue;
                }
                let archive = Archive::open(bytes(kind, encrypted, version)).unwrap();
                let options = reading::password(encrypted.then_some(b"secret"))
                    .max_rar50_buffered_member_bytes(1024)
                    .rar50_scratch(policy.clone());
                let output = Rc::new(RefCell::new(Vec::new()));
                archive
                    .with(|_| options)
                    .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
                    .unwrap();
                assert_eq!(*output.borrow(), payload());
                assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
            }
        }
    }
}

#[test]
fn scratch_and_filter_limits_refuse_before_publication_and_clean_up() {
    let dir = scratch::case("reader-scratch-limits");
    let archive = Archive::open(bytes(FilterKind::E8, false, ArchiveVersion::Rar50)).unwrap();
    for (disk, memory, filter_error) in [
        (1000, 131072, false),
        (1_000_000, 1024, true),
        (393216, 131072, false),
    ] {
        let policy = Rar50Scratch::new(&*dir, disk).with_filter_memory_limit(memory);
        let output = Rc::new(RefCell::new(Vec::new()));
        let error = archive
            .with(|_| {
                ReadOptions::new()
                    .max_rar50_buffered_member_bytes(1024)
                    .rar50_scratch(policy.clone())
            })
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::ResourceLimit);
        assert!(if filter_error {
            matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::Rar50FilterMemory,
                    ..
                })
            )
        } else {
            matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::Rar50Scratch,
                    ..
                })
            )
        });
        assert!(output.borrow().is_empty());
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
    }
}

#[test]
fn integrity_and_sink_failures_release_scratch() {
    let dir = scratch::case("reader-scratch-failures");
    let policy = Rar50Scratch::new(&*dir, 1_000_000);
    let mut bytes = bytes(
        FilterKind::Delta { channels: 3 },
        false,
        ArchiveVersion::Rar50,
    );
    let options = ReadOptions::new()
        .max_rar50_buffered_member_bytes(1024)
        .rar50_scratch(policy.clone());
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let error = Archive::open_with_options(bytes.clone(), options.clone())
        .unwrap()
        .extract_to(reading::writers(|_| Ok(Box::new(Broken))))
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Io);
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
    declare_crc(&mut bytes, 0);
    let output = Rc::new(RefCell::new(Vec::new()));
    let error = Archive::open_with_options(bytes, options)
        .unwrap()
        .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
    assert!(output.borrow().is_empty());
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
}

#[test]
fn split_filtered_members_use_scratch_and_keep_limit_errors() {
    let dir = scratch::case("reader-scratch-split");
    for encrypted in [false, true] {
        if encrypted && !cfg!(feature = "encryption") {
            continue;
        }
        let member = entry(&payload(), encrypted);
        // Past any volume's headers, yet still splits the member.
        let mut sink = rars::rar50::CollectedVolumes::new();
        crate::family_writers::rar50::write_streaming_volumes_to(
            std::slice::from_ref(&member),
            options(ArchiveVersion::Rar50),
            crate::family_writers::rar50::ArchiveExtras::default()
                .with_filter_policy(FilterPolicy::explicit(FilterKind::E8)),
            4096,
            &mut sink,
            &rars::WriterResources::default().with_temp_dir(&*dir),
        )
        .unwrap();
        let volumes = sink.take();
        assert!(volumes.len() > 2, "{} volumes", volumes.len());
        let archive = Archive::open(volumes).unwrap();
        for disk in [1_000_000, 100] {
            let policy = Rar50Scratch::new(&*dir, disk);
            let options = reading::password(encrypted.then_some(b"secret"))
                .max_rar50_buffered_member_bytes(1024)
                .rar50_scratch(policy.clone());
            let output = Rc::new(RefCell::new(Vec::new()));
            let result = archive
                .with(|_| options)
                .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))));
            if disk == 100 {
                assert!(matches!(
                    result.unwrap_err().root_cause(),
                    Error::LimitExceeded(rars::LimitDetail {
                        kind: rars::LimitKind::Rar50Scratch,
                        ..
                    })
                ));
                assert!(output.borrow().is_empty());
            } else {
                result.unwrap();
                assert_eq!(*output.borrow(), payload());
            }
            assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
        }
    }
}

#[test]
fn publication_cancellation_cleans_up_scratch() {
    let dir = scratch::case("reader-scratch-cancel");
    let policy = Rar50Scratch::new(&*dir, 1_000_000);
    let token = rars::ReadCancellation::new();
    struct Cancel(rars::ReadCancellation);
    impl Write for Cancel {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.cancel();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let archive = Archive::open(bytes(FilterKind::E8, false, ArchiveVersion::Rar50)).unwrap();
    let error = archive
        .with(|_| {
            ReadOptions::new()
                .cancellation(&token)
                .max_rar50_buffered_member_bytes(1024)
                .rar50_scratch(policy.clone())
        })
        .extract_to(reading::writers(|_| Ok(Box::new(Cancel(token.clone())))))
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Cancelled);
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
}

#[test]
fn filtered_checksums_cannot_validate_raw_output_with_or_without_scratch() {
    let dir = scratch::case("reader-scratch-fallback");
    let policy = Rar50Scratch::new(&*dir, 1_000_000);
    let mut bytes = bytes(FilterKind::E8, false, ArchiveVersion::Rar50);
    let archive = Archive::open(bytes.clone()).unwrap();
    let a = archive.as_rar50().unwrap();
    let file = a.files().next().unwrap();
    let info = file.decoded_compression_info().unwrap();
    let raw = rars::codec::rar50::Unpack50Decoder::new()
        .decode_member_with_dictionary(
            &file.packed_data(a).unwrap(),
            info.algorithm_version,
            payload().len(),
            info.dictionary_size as usize,
            false,
            rars::codec::rar50::DecodeMode::LzNoFilters,
        )
        .unwrap();
    assert_ne!(raw, payload());
    declare_crc(&mut bytes, rars::crc32::crc32(&raw));
    let archive = Archive::open(bytes).unwrap();
    for scratch in [false, true] {
        let mut options = ReadOptions::new();
        if scratch {
            options = options
                .max_rar50_buffered_member_bytes(1024)
                .rar50_scratch(policy.clone());
        }
        let output = Rc::new(RefCell::new(Vec::new()));
        let error = archive
            .with(|_| options)
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
            .unwrap_err();
        assert!(matches!(
            error.root_cause(),
            rars::Error::ChecksumMismatch(rars::ChecksumDetail::Crc32 { .. })
        ));
        assert!(output.borrow().is_empty());
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
    }
}

#[test]
fn unfiltered_zero_matches_stream_with_and_without_scratch() {
    let dir = scratch::case("reader-scratch-zero-matches");
    let policy = Rar50Scratch::new(&*dir, 400_000);
    let plain = vec![0; 131_089];
    let archive = Archive::open(
        Rar50Writer::new(options(ArchiveVersion::Rar50))
            .entries([entry(&plain, false)])
            .filter_policy(FilterPolicy::None)
            .finish()
            .unwrap(),
    )
    .unwrap();
    for scratch in [false, true] {
        let mut options = ReadOptions::new().max_rar50_buffered_member_bytes(0);
        if scratch {
            options = options.rar50_scratch(policy.clone());
        }
        let output = Rc::new(RefCell::new(Vec::new()));
        archive
            .with(|_| options)
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
            .unwrap();
        assert_eq!(*output.borrow(), plain);
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
    }
}

#[test]
fn scratch_decoder_failure_discards_output_and_removes_temporary_files() {
    let dir = scratch::case("reader-scratch-truncated-source");
    let path = dir.join("input.rar");
    let bytes = Rar50Writer::new(options(ArchiveVersion::Rar50))
        .entries([entry(&[0; 2000], false)])
        .filter_policy(FilterPolicy::None)
        .finish()
        .unwrap();
    std::fs::write(&path, bytes).unwrap();
    let archive = Archive::open(&path).unwrap();
    let raw = archive.as_rar50().unwrap();
    let data_start = raw.files().next().unwrap().block.data_range.start;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(data_start as u64)
        .unwrap();
    let policy = Rar50Scratch::new(&*dir, 10_000);
    let output = Rc::new(RefCell::new(Vec::new()));
    let error = archive
        .with(|_| {
            ReadOptions::new()
                .max_rar50_buffered_member_bytes(0)
                .rar50_scratch(policy.clone())
        })
        .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::Codec(rars::codec::Error::NeedMoreInput)
    ));
    assert!(output.borrow().is_empty());
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 1);
}
