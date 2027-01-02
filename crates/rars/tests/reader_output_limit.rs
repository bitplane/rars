#![cfg(feature = "write")]

#[cfg(feature = "encryption")]
use crate::data;
use crate::reading;
use crate::sinks;
use crate::vint::read_vint;
#[cfg(feature = "encryption")]
use data::xorshift;
use sinks::Capture;

use rars::{Archive, ArchiveVersion, Builder, Error, ErrorKind, ReadOptions};
use std::{cell::RefCell, io::Write, rc::Rc};

fn archive(size: usize) -> Vec<u8> {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), vec![42; size], None, None)
        .unwrap();
    builder.to_bytes().unwrap()
}

fn reseal_rar50(bytes: &mut [u8], block: &rars::rar50::BlockHeader) {
    let start = block.offset + 4;
    let crc = rars::crc32::crc32(&bytes[start..block.data_range.start]);
    bytes[block.offset..start].copy_from_slice(&crc.to_le_bytes());
}

fn mark_size_unknown(bytes: &mut [u8]) {
    let archive = rars::rar50::Archive::parse(bytes).unwrap();
    let block = &archive.files().next().unwrap().block;
    bytes[block.header_range.start] |= 0x08;
    reseal_rar50(bytes, block);
}

fn spoil_last_checksum(bytes: &mut [u8]) {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    if let Some(archive) = archive.as_rar13() {
        let entry = archive.entries.last().unwrap();
        let header = entry.packed_range.start - usize::from(entry.header.head_size);
        bytes[header + 8] ^= 1;
    } else if let Some(archive) = archive.as_rar15_40() {
        let block = &archive.files().last().unwrap().block;
        bytes[block.offset + 16] ^= 1;
        let end = block.offset + usize::from(block.head_size);
        let crc = rars::crc32::crc32(&bytes[block.offset + 2..end]) as u16;
        bytes[block.offset..block.offset + 2].copy_from_slice(&crc.to_le_bytes());
    } else {
        let file = archive.as_rar50().unwrap().files().last().unwrap();
        let header = file.block.offset..file.block.data_range.start;
        let crc = file.data_crc32.unwrap().to_le_bytes();
        let at = bytes[header.clone()]
            .windows(4)
            .position(|window| window == crc)
            .unwrap();
        bytes[header.start + at] ^= 1;
        reseal_rar50(bytes, &file.block);
    }
}

#[test]
fn unknown_size_flag_does_not_mean_zero_or_the_placeholder_value() {
    for size in [0, 32] {
        let a = rars::rar50::Archive::parse(&archive(size)).unwrap();
        let mut file = a.files().next().unwrap().clone();
        assert_eq!(file.known_unpacked_size(), Some(size as u64));
        file.file_flags |= 0x0008;
        for placeholder in [0, 1, u64::MAX] {
            file.unpacked_size = placeholder;
            assert_eq!(file.known_unpacked_size(), None);
        }
        file.file_flags &= !0x0008;
        assert_eq!(file.known_unpacked_size(), Some(u64::MAX));
    }
}

#[test]
fn rar5_output_admission_covers_modes_and_preserves_content() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for (stored, solid) in [(true, false), (false, false), (false, true)] {
            let mut builder = Builder::new(format).store(stored).solid(solid);
            builder
                .add_bytes(b"file".to_vec(), vec![42; 256], None, None)
                .unwrap();
            let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
            for buffered in [0, 1024] {
                for parallel in [false, true] {
                    for limit in [None, Some(256), Some(255), Some(0)] {
                        let mut options =
                            ReadOptions::new().max_rar50_buffered_member_bytes(buffered);
                        options = options.max_member_output_bytes(limit);
                        let data = Rc::new(RefCell::new(Vec::new()));
                        let mut opened = 0;
                        let open = |_: &rars::ExtractedEntryMeta| {
                            opened += 1;
                            Ok(Box::new(Capture(data.clone())) as Box<dyn Write>)
                        };
                        let result = archive
                            .with(|_| options.clone().threads(if parallel { 8 } else { 1 }))
                            .extract_to(reading::writers(open));
                        if limit.is_some_and(|limit| limit < 256) {
                            let err = result.unwrap_err();
                            assert_eq!(err.kind(), ErrorKind::ResourceLimit);
                            assert_eq!(err.entry_context().unwrap().0, b"file");
                            assert!(matches!(
                                err.root_cause(),
                                Error::LimitExceeded(rars::LimitDetail {
                                    kind: rars::LimitKind::MemberOutput,
                                    required: 256,
                                    ..
                                })
                            ));
                            assert!(data.borrow().is_empty());
                        } else {
                            result.unwrap();
                            assert_eq!(opened, 1);
                            assert_eq!(*data.borrow(), vec![42; 256]);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unknown_logical_size_is_refused_only_under_an_output_policy() {
    for total in [false, true] {
        for size in [0, 32] {
            let mut bytes = archive(size);
            mark_size_unknown(&mut bytes);
            let a = Archive::open(bytes).unwrap();
            // Characterize existing behavior; the limit does not silently change
            // default extraction to a new decode-to-end implementation.
            a.extract_to(reading::writers(|_| Ok(Box::new(std::io::sink()))))
                .unwrap();
            for limit in [0, 32, u64::MAX] {
                let data = Rc::new(RefCell::new(Vec::new()));
                let err = a
                    .with(|options| output_options(options, limit, total))
                    .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))))
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::UnsupportedFeature);
                assert!(data.borrow().is_empty());
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn split_limit_uses_final_size_and_preserves_early_unknown_placeholders() {
    for total in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .password(Some(b"secret".to_vec()))
            .volume_size(Some(512));
        builder
            .add_bytes(b"file".to_vec(), vec![42; 2048], None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        let mut volumes = crate::stdin_volume_sets::from_stdin(volumes);
        let set =
            Archive::open_with_options(volumes.clone(), ReadOptions::new().password(b"secret"))
                .unwrap();
        for limit in [2047, 2048] {
            let data = Rc::new(RefCell::new(Vec::new()));
            let result = set
                .with(|options| output_options(options, limit, total))
                .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))));
            if limit < 2048 {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceLimit);
                assert!(data.borrow().is_empty());
            } else {
                result.unwrap();
                assert_eq!(*data.borrow(), vec![42; 2048]);
            }
        }
        mark_size_unknown(volumes.last_mut().unwrap());
        let data = Rc::new(RefCell::new(Vec::new()));
        let err = Archive::open(volumes)
            .unwrap()
            .with(|options| output_options(options.password(b"secret"), u64::MAX, total))
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFeature);
        assert!(data.borrow().is_empty());
    }
}

#[test]
fn legacy_output_limits_cover_sequential_parallel_and_discarded_solid_members() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        for stored in [true, false] {
            let mut builder = Builder::new(format).store(stored);
            builder
                .add_bytes(b"file".to_vec(), vec![42; 256], None, None)
                .unwrap();
            let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
            for parallel in [false, true] {
                for limit in [255, 256] {
                    let data = Rc::new(RefCell::new(Vec::new()));
                    let open = |_: &rars::ExtractedEntryMeta| {
                        Ok(Box::new(Capture(data.clone())) as Box<dyn Write>)
                    };
                    let options = ReadOptions::new().max_member_output_bytes(limit);
                    let result = archive
                        .with(|_| options.clone().threads(if parallel { 8 } else { 1 }))
                        .extract_to(reading::writers(open));
                    if limit < 256 {
                        assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceLimit);
                        assert!(data.borrow().is_empty());
                    } else {
                        result.unwrap();
                        assert_eq!(*data.borrow(), vec![42; 256]);
                    }
                }
            }
        }
    }
    for format in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(format).solid(true);
        builder
            .add_bytes(b"discarded".to_vec(), vec![42; 256], None, None)
            .unwrap();
        builder
            .add_bytes(b"wanted".to_vec(), vec![42; 16], None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        // Discarding output does not exempt a preceding solid member from policy.
        let err = archive
            .with(|_| ReadOptions::new().max_member_output_bytes(16))
            .extract_to(reading::writers(|_| Ok(Box::new(std::io::sink()))))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceLimit);
        assert_eq!(err.entry_context().unwrap().0, b"discarded");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn legacy_split_ceiling_applies_to_the_whole_member() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(format)
            .store(true)
            .password((format != ArchiveVersion::Rar14).then(|| b"secret".to_vec()))
            .volume_size(Some(512));
        builder
            .add_bytes(b"file".to_vec(), vec![42; 2048], None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        let set = Archive::open(volumes).unwrap();
        for limit in [512, 2048] {
            let data = Rc::new(RefCell::new(Vec::new()));
            let result = set
                .with(|options| options.password(b"secret").max_member_output_bytes(limit))
                .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))));
            if limit < 2048 {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceLimit);
                assert!(data.borrow().is_empty());
            } else {
                result.unwrap();
                assert_eq!(*data.borrow(), vec![42; 2048]);
            }
        }
    }
}

#[test]
fn actual_stored_output_is_guarded_when_legacy_header_understates_size() {
    for total in [false, true] {
        for encrypted in [false, true] {
            if encrypted && !cfg!(feature = "encryption") {
                continue;
            }
            let mut builder = Builder::new(ArchiveVersion::Rar14)
                .store(true)
                .password(encrypted.then(|| b"secret".to_vec()));
            builder
                .add_bytes(b"prefix".to_vec(), vec![42; 8], None, None)
                .unwrap();
            builder
                .add_bytes(b"file".to_vec(), vec![42; 64], None, None)
                .unwrap();
            let mut bytes = builder.to_bytes().unwrap();
            let parsed = rars::rar13::Archive::parse(&bytes).unwrap();
            let header = parsed.entries[0].packed_range.end;
            bytes[header + 4..header + 8].copy_from_slice(&16u32.to_le_bytes());
            let archive = Archive::open(bytes).unwrap();
            assert_eq!(archive.members().unwrap()[1].meta.unpacked_size, 16);
            let data = Rc::new(RefCell::new(Vec::new()));
            let mut opened = 0;
            let err = archive
                .with(|_| output_options(ReadOptions::new().password(b"secret"), 32, total))
                .extract_to(reading::writers(|_| {
                    opened += 1;
                    Ok(Box::new(Capture(data.clone())))
                }))
                .unwrap_err();
            assert_eq!(opened, 2); // Header admission passed, runtime enforcement refused.
            assert!(data.borrow().len() <= if total { 32 } else { 40 });
            assert_eq!(err.kind(), ErrorKind::ResourceLimit);
            assert_eq!(err.entry_context().unwrap().0, b"file");
            if total {
                assert!(matches!(
                    err.root_cause(),
                    Error::LimitExceeded(rars::LimitDetail {
                        kind: rars::LimitKind::TotalOutput,
                        used: Some(8),
                        required: 72,
                        ..
                    })
                ));
            }
        }
    }
}

#[test]
fn empty_members_and_directories_do_not_consume_output_allowance() {
    for total in [false, true] {
        for format in [
            ArchiveVersion::Rar14,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(format).store(true);
            builder
                .add_bytes(b"empty".to_vec(), vec![], None, None)
                .unwrap();
            if format == ArchiveVersion::Rar50 {
                builder.add_directory(b"dir".to_vec(), None, None).unwrap();
            }
            let a = Archive::open(builder.to_bytes().unwrap()).unwrap();
            a.with(|_| output_options(ReadOptions::new(), 0, total))
                .extract_to(reading::writers(|_| Ok(Box::new(std::io::sink()))))
                .unwrap();
        }
    }
}

#[test]
fn split_runtime_guard_and_sink_errors_keep_their_identity() {
    for total in [false, true] {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for format in [
            ArchiveVersion::Rar14,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(format).store(true).volume_size(Some(512));
            builder
                .add_bytes(b"file".to_vec(), vec![42; 2048], None, None)
                .unwrap();
            let mut volumes = builder.build_volumes(None).unwrap();
            // Deliberately corrupt the final integrity record: a sink refusal must
            // not be replaced with that unrelated checksum diagnostic.
            spoil_last_checksum(volumes.last_mut().unwrap());
            let err = Archive::open(volumes.clone())
                .unwrap()
                .with(|options| output_options(options, 2048, total))
                .extract_to(reading::writers(|_| Ok(Box::new(Broken))))
                .unwrap_err();
            assert!(
                matches!(err.root_cause(), Error::Io(e) if e.kind == std::io::ErrorKind::PermissionDenied)
            );
            // These stored families copy chained data even if the final header lies.
            if format != ArchiveVersion::Rar29 {
                let last = volumes.last_mut().unwrap();
                let parsed = Archive::open(last.clone()).unwrap();
                if let Some(a) = parsed.as_rar13() {
                    let header = usize::from(a.main.head_size);
                    last[header + 4..header + 8].copy_from_slice(&16u32.to_le_bytes());
                } else {
                    let block = &parsed.as_rar50().unwrap().files().last().unwrap().block;
                    let size = block.header_range.start + 1;
                    let mut end = size;
                    assert_eq!(read_vint(last, &mut end), 2048);
                    last[size..end].copy_from_slice(&[0x80 | 16, 0]);
                    reseal_rar50(last, block);
                }
                assert_eq!(
                    Archive::open(last.clone()).unwrap().members().unwrap()[0]
                        .meta
                        .unpacked_size,
                    16
                );
                let data = Rc::new(RefCell::new(Vec::new()));
                let err = Archive::open(volumes)
                    .unwrap()
                    .with(|options| output_options(options, 512, total))
                    .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))))
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::ResourceLimit);
                assert!(data.borrow().len() <= 512);
            }
        }
    }
}

#[test]
fn filtered_output_is_counted_once_and_limits_remain_distinct() {
    for total in [false, true] {
        let a = Archive::open(include_bytes!("fixtures/rar50/filter_delta.rar").to_vec()).unwrap();
        let expected = Rc::new(RefCell::new(Vec::new()));
        a.extract_to(reading::writers(|_| {
            Ok(Box::new(Capture(expected.clone())))
        }))
        .unwrap();
        let size = expected.borrow().len() as u64;
        assert!(size > 0);
        let actual = Rc::new(RefCell::new(Vec::new()));
        a.with(|_| output_options(ReadOptions::new(), size, total))
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(actual.clone())))))
            .unwrap();
        assert_eq!(*actual.borrow(), *expected.borrow());
        let refused = Rc::new(RefCell::new(Vec::new()));
        let err = a
            .with(|_| output_options(ReadOptions::new(), size - 1, total))
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(refused.clone())))))
            .unwrap_err();
        assert!(refused.borrow().is_empty());
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::MemberOutput,
                ..
            }) | Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::TotalOutput,
                ..
            })
        ));
        let streamed = Rc::new(RefCell::new(Vec::new()));
        a.with(|_| {
            output_options(ReadOptions::new(), size, total).max_rar50_buffered_member_bytes(0)
        })
        .extract_to(reading::writers(|_| {
            Ok(Box::new(Capture(streamed.clone())))
        }))
        .unwrap();
        assert_eq!(*streamed.borrow(), *expected.borrow());
    }
}

#[test]
fn allowance_resets_between_members_including_solid_and_parallel_paths() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for solid in [false, true] {
            let mut builder = Builder::new(format).solid(solid);
            for name in [b"first".as_slice(), b"second".as_slice()] {
                builder
                    .add_bytes(name.to_vec(), vec![42; 32], None, None)
                    .unwrap();
            }
            let a = Archive::open(builder.to_bytes().unwrap()).unwrap();
            for parallel in [false, true] {
                let data = Rc::new(RefCell::new(Vec::new()));
                let open = |_: &rars::ExtractedEntryMeta| {
                    Ok(Box::new(Capture(data.clone())) as Box<dyn Write>)
                };
                let options = ReadOptions::new().max_member_output_bytes(32);
                a.with(|_| options.threads(if parallel { 8 } else { 1 }))
                    .extract_to(reading::writers(open))
                    .unwrap();
                assert_eq!(*data.borrow(), vec![42; 64]);
            }
        }
    }
}

#[test]
fn total_quota_counts_members_in_order_across_all_families_and_modes() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for (stored, solid) in [(true, false), (false, false), (false, true)] {
            let mut builder = Builder::new(format).store(stored).solid(solid);
            for name in [b"first".as_slice(), b"second".as_slice()] {
                builder
                    .add_bytes(name.to_vec(), vec![42; 32], None, None)
                    .unwrap();
            }
            let a = Archive::open(builder.to_bytes().unwrap()).unwrap();
            for buffered in [0, 1024] {
                for parallel in [false, true] {
                    for total in [None, Some(0), Some(63), Some(64), Some(u64::MAX)] {
                        let mut options = ReadOptions::new()
                            .max_member_output_bytes(32)
                            .max_rar50_buffered_member_bytes(buffered);
                        options = options.max_total_output_bytes(total);
                        // Reusing options must never retain a previous call's consumption.
                        for _ in 0..2 {
                            let mut opened = Vec::new();
                            let data = Rc::new(RefCell::new(Vec::new()));
                            let open = |meta: &rars::ExtractedEntryMeta| {
                                opened.push(meta.name.clone());
                                if solid && meta.name == b"first" {
                                    Ok(Box::new(std::io::sink()) as Box<dyn Write>)
                                } else {
                                    Ok(Box::new(Capture(data.clone())) as Box<dyn Write>)
                                }
                            };
                            let result = a
                                .with(|_| options.clone().threads(if parallel { 8 } else { 1 }))
                                .extract_to(reading::writers(open));
                            if let Some(limit) = total.filter(|n| *n < 64) {
                                let used = if limit == 0 { 0 } else { 32 };
                                let err = result.unwrap_err();
                                assert!(
                                    matches!(err.root_cause(), Error::LimitExceeded(rars::LimitDetail { kind: rars::LimitKind::TotalOutput, limit:l, used: Some(u), required:r, .. }) if *l == limit && *u == used && *r == used + 32)
                                );
                                // The solid archive's first member goes elsewhere.
                                let kept = if solid { 0 } else { used as usize };
                                assert_eq!(data.borrow().len(), kept);
                                assert_eq!(
                                    err.entry_context().unwrap().0,
                                    if used == 0 {
                                        b"first".as_slice()
                                    } else {
                                        b"second"
                                    }
                                );
                            } else {
                                result.unwrap();
                                assert_eq!(opened, [b"first", b"second".as_slice()]);
                                assert_eq!(*data.borrow(), vec![42; if solid { 32 } else { 64 }]);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn typed_parallel_calls_admit_total_before_later_payload_errors() {
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(format).store(true);
        for name in [b"first".as_slice(), b"second".as_slice()] {
            builder
                .add_bytes(name.to_vec(), vec![42; 32], None, None)
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        // A later corrupt member must not hide the quota error or prevent the
        // admitted prefix from being published.
        spoil_last_checksum(&mut bytes);
        let data = Rc::new(RefCell::new(Vec::new()));
        let err = Archive::open(bytes)
            .unwrap()
            .with(|options| options.threads(8).max_total_output_bytes(63))
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))))
            .unwrap_err();
        assert_eq!(*data.borrow(), vec![42; 32]);
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::TotalOutput,
                used: Some(32),
                required: 64,
                ..
            })
        ));
    }
}

#[test]
#[cfg(feature = "encryption")]
fn total_quota_persists_across_regular_split_and_following_volume_members() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let legacy = !matches!(format, ArchiveVersion::Rar50 | ArchiveVersion::Rar70);
        let mut builder = Builder::new(format)
            .store(true)
            .volume_size(Some(512))
            .password((format != ArchiveVersion::Rar14).then(|| b"secret".to_vec()));
        for (name, size) in [
            (b"first".as_slice(), 32),
            (b"split".as_slice(), 2048),
            (b"last".as_slice(), 32),
        ] {
            if legacy && name != b"split" {
                continue;
            }
            builder
                .add_bytes(name.to_vec(), vec![42; size], None, None)
                .unwrap();
        }
        let mut volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        if legacy {
            // The legacy writer supports only one input in a volume set.
            // Assemble ordinary archives around its split volumes to test
            // extraction accounting across all three routes in one operation.
            let ordinary = |name: &[u8]| {
                let mut b = Builder::new(format).store(true);
                b.add_bytes(name.to_vec(), vec![42; 32], None, None)
                    .unwrap();
                b.to_bytes().unwrap()
            };
            volumes.insert(0, ordinary(b"first"));
            volumes.push(ordinary(b"last"));
        }
        let set =
            Archive::open_with_options(volumes, ReadOptions::new().password(b"secret")).unwrap();
        let last = &set.members().unwrap()[2];
        let selected = set
            .with(|options| options.max_total_output_bytes(33))
            .read(last)
            .unwrap();
        assert_eq!(selected, vec![42; 32]);
        let err = set
            .with(|options| options.max_total_output_bytes(31))
            .read(last)
            .unwrap_err();
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::TotalOutput,
                ..
            })
        ));
        for (limit, used, required) in [(2079, 32, 2080), (2111, 2080, 2112), (2112, 2112, 2112)] {
            let data = Rc::new(RefCell::new(Vec::new()));
            let result = set
                .with(|options| options.max_total_output_bytes(limit))
                .extract_to(reading::writers(|_| Ok(Box::new(Capture(data.clone())))));
            assert_eq!(
                data.borrow().len() as u64,
                used,
                "{format:?}, limit={limit}"
            );
            if limit < 2112 {
                let err = result.unwrap_err();
                assert!(
                    matches!(err.root_cause(), Error::LimitExceeded(rars::LimitDetail { kind: rars::LimitKind::TotalOutput, used: Some(u), required:r, .. }) if *u==used && *r==required)
                );
            } else {
                result.unwrap();
            }
        }
    }
}

fn output_options(options: ReadOptions<'_>, limit: u64, total: bool) -> ReadOptions<'_> {
    if total {
        options.max_total_output_bytes(limit)
    } else {
        options.max_member_output_bytes(limit)
    }
}

#[test]
#[cfg(feature = "encryption")]
fn total_admission_precedes_compressed_payload_decryption_including_split_streams() {
    let noise = xorshift(4096, 0x1234_5678);
    let payload = noise.repeat(3);
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut builder = Builder::new(format).password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), payload.clone(), None, None)
            .unwrap();
        let a = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(!a.members().unwrap()[0].meta.is_stored);
        let volumes = builder.volume_size(Some(512)).build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        let set = Archive::open(volumes).unwrap();
        for buffered in [0, u64::MAX] {
            for split in [false, true] {
                for reject in [false, true] {
                    // Preserve early password-presence validation on fragments;
                    // a wrong password proves refusal precedes payload decryption.
                    let options = ReadOptions::new()
                        .password(if reject {
                            b"wrong".as_slice()
                        } else {
                            b"secret"
                        })
                        .max_rar50_buffered_member_bytes(buffered)
                        .max_total_output_bytes(payload.len() as u64 - u64::from(reject));
                    let data = Rc::new(RefCell::new(Vec::new()));
                    let open = |_: &rars::ExtractedEntryMeta| {
                        Ok(Box::new(Capture(data.clone())) as Box<dyn Write>)
                    };
                    let archive = if split { &set } else { &a };
                    let result = archive.with(|_| options).extract_to(reading::writers(open));
                    if reject {
                        assert!(data.borrow().is_empty());
                        assert!(matches!(
                            result.unwrap_err().root_cause(),
                            Error::LimitExceeded(rars::LimitDetail {
                                kind: rars::LimitKind::TotalOutput,
                                used: Some(0),
                                ..
                            })
                        ));
                    } else {
                        result.unwrap();
                        assert_eq!(*data.borrow(), payload);
                    }
                }
            }
        }
    }
}

#[test]
fn zero_total_allows_empty_archives() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        // The builder requires an entry. Cut it out of the archive to exercise
        // empty reader iteration without changing writer policy.
        let mut builder = Builder::new(format).store(true);
        builder
            .add_bytes(b"placeholder".to_vec(), vec![], None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let whole = Archive::open(bytes.clone()).unwrap();
        let entry = if let Some(a) = whole.as_rar13() {
            usize::from(a.main.head_size)..a.entries[0].packed_range.end
        } else if let Some(a) = whole.as_rar15_40() {
            let file = a.files().next().unwrap();
            file.block.offset..file.packed_range.end
        } else {
            let block = &whole.as_rar50().unwrap().files().next().unwrap().block;
            block.offset..block.data_range.end
        };
        bytes.drain(entry);
        let a = Archive::open(bytes).unwrap();
        assert!(a.members().unwrap().is_empty());
        a.with(|_| ReadOptions::new().max_total_output_bytes(0))
            .extract_to(reading::writers(|_| {
                panic!("empty archive opened a member")
            }))
            .unwrap();
    }
}
