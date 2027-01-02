#![cfg(feature = "write")]

use crate::data;
use crate::reading;
use crate::scratch;
use crate::sinks;
use data::xorshift;
use sinks::Capture;

use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ExtractionDecision as Decision,
    ExtractionOutcome as Outcome, Input, MemberSink, ReadOptions,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{cell::RefCell, io, io::Write, rc::Rc};

const VERSIONS: [ArchiveVersion; 8] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar30,
    ArchiveVersion::Rar40,
    ArchiveVersion::Rar50,
    ArchiveVersion::Rar70,
];

fn archive_bytes(version: ArchiveVersion, solid: bool, encrypted: bool) -> Vec<u8> {
    let mut builder = Builder::new(version)
        .solid(solid)
        .password(encrypted.then(|| b"secret".to_vec()));
    for (name, len) in [(b"first".as_slice(), 4096), (b"second", 32), (b"third", 64)] {
        builder
            .add_bytes(name.to_vec(), vec![42; len], None, None)
            .unwrap();
    }
    builder.to_bytes().unwrap()
}

fn archive(version: ArchiveVersion, solid: bool, encrypted: bool) -> Archive<'static> {
    Archive::open(archive_bytes(version, solid, encrypted)).unwrap()
}

fn reseal_legacy_header(bytes: &mut [u8], block: &rars::rar15_40::BlockHeader) {
    let header = block.offset..block.offset + usize::from(block.head_size);
    let crc = rars::crc32::crc32(&bytes[header.start + 2..header.end]) as u16;
    bytes[header.start..header.start + 2].copy_from_slice(&crc.to_le_bytes());
}

pub(crate) fn spoil_checksum(bytes: &mut [u8], name: &[u8]) {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    if let Some(archive) = archive.as_rar13() {
        let mut entries = archive.entries.iter();
        let entry = entries.find(|entry| entry.name == name).unwrap();
        let header = entry.packed_range.start - usize::from(entry.header.head_size);
        bytes[header + 8] ^= 1;
    } else if let Some(archive) = archive.as_rar15_40() {
        let file = archive.files().find(|file| file.name == name).unwrap();
        bytes[file.block.offset + 16] ^= 1;
        reseal_legacy_header(bytes, &file.block);
    } else {
        let archive = archive.as_rar50().unwrap();
        let file = archive.files().find(|file| file.name == name).unwrap();
        let header = file.block.offset..file.block.data_range.start;
        let crc = file.data_crc32.map(|crc| crc.to_le_bytes().to_vec());
        let sum = crc.unwrap_or_else(|| file.hash.as_ref().unwrap().data.clone());
        let fields = bytes[header.clone()].windows(sum.len());
        let at = header.start + { fields }.rposition(|field| field == sum).unwrap();
        bytes[at] ^= 1;
        let crc = rars::crc32::crc32(&bytes[header.start + 4..header.end]);
        bytes[header.start..header.start + 4].copy_from_slice(&crc.to_le_bytes());
    }
}

#[test]
fn skip_precedes_limits_and_stop_precedes_later_members() {
    for version in VERSIONS {
        let archive = archive(version, false, false);
        let output = Rc::new(RefCell::new(Vec::new()));
        let mut visited = Vec::new();
        let outcome = archive
            .with(|_| {
                ReadOptions::new()
                    .max_member_output_bytes(32)
                    .max_total_output_bytes(32)
            })
            .extract_to(|member: &ArchiveMember| {
                visited.push(member.meta.name.clone());
                Ok(match member.meta.name.as_slice() {
                    b"first" => {
                        assert_eq!(member.meta.unpacked_size, 4096);
                        Decision::Skip
                    }
                    b"second" => Decision::Extract(Box::new(Capture(output.clone()))),
                    _ => Decision::Stop,
                })
            })
            .unwrap();
        assert_eq!(outcome, Outcome::Stopped);
        assert_eq!(*output.borrow(), vec![42; 32]);
        assert_eq!(
            visited,
            [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
        let mut calls = 0;
        assert_eq!(
            archive
                .extract_to(|_: &ArchiveMember| {
                    calls += 1;
                    Ok(Decision::Stop)
                })
                .unwrap(),
            Outcome::Stopped
        );
        assert_eq!(calls, 1);
    }
}

#[test]
fn member_handler_can_continue_after_a_member_output_limit() {
    for version in VERSIONS {
        let archive = archive(version, false, false);

        let error = archive
            .with(|_| ReadOptions::new().max_member_output_bytes(64))
            .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(io::sink()))))
            .unwrap_err();
        assert!(
            matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::MemberOutput,
                    limit: 64,
                    required: 4096,
                    ..
                })
            ),
            "{version:?}: {error}"
        );

        let handler_calls = AtomicUsize::new(0);
        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(member.meta.name, b"first");
            assert!(matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::MemberOutput,
                    limit: 64,
                    required: 4096,
                    ..
                })
            ));
            handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let output = Rc::new(RefCell::new(Vec::new()));
        let outcome = archive
            .with(|_| {
                ReadOptions::new()
                    .max_member_output_bytes(64)
                    .on_member_error(&handler)
            })
            .extract_to(|_: &ArchiveMember| {
                Ok(Decision::Extract(Box::new(Capture(output.clone()))))
            })
            .unwrap();
        assert_eq!(outcome, Outcome::Complete);
        assert_eq!(handler_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*output.borrow(), vec![42; 96]);
    }
}

#[test]
fn volume_api_member_handler_can_continue_after_a_member_output_limit() {
    for version in [ArchiveVersion::Rar14, ArchiveVersion::Rar50] {
        let archive = archive(version, false, false);
        let handler_calls = AtomicUsize::new(0);
        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(member.meta.name, b"first");
            assert!(matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::MemberOutput,
                    limit: 64,
                    required: 4096,
                    ..
                })
            ));
            handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let output = Rc::new(RefCell::new(Vec::new()));
        let none = std::iter::empty();
        archive
            .with(|_| {
                ReadOptions::new()
                    .max_member_output_bytes(64)
                    .on_member_error(&handler)
            })
            .arriving(none)
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
            .unwrap();
        assert_eq!(handler_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*output.borrow(), vec![42; 96]);
    }
}

#[test]
fn volume_api_member_handler_can_continue_after_a_dictionary_limit() {
    let archive = archive(ArchiveVersion::Rar50, false, false);
    let failed = std::sync::Mutex::new(Vec::new());
    let handler = |member: &ArchiveMember, error: &Error| {
        assert!(matches!(
            error.root_cause(),
            Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::Rar50Dictionary,
                limit: 0,
                ..
            })
        ));
        failed.lock().unwrap().push(member.meta.name.clone());
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let output = Rc::new(RefCell::new(Vec::new()));
    archive
        .with(|_| {
            ReadOptions::new()
                .max_rar50_dictionary_bytes(0)
                .on_member_error(&handler)
        })
        .arriving(std::iter::empty())
        .extract_to(reading::writers(|_| Ok(Box::new(Capture(output.clone())))))
        .unwrap();
    assert_eq!(
        *failed.lock().unwrap(),
        [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
    assert!(output.borrow().is_empty());
}

#[test]
fn volume_api_split_member_limits_remain_terminal() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(512));
    builder
        .add_bytes(b"split".to_vec(), vec![42; 4096], None, None)
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 1);

    let handler_calls = AtomicUsize::new(0);
    let handler = |_: &ArchiveMember, _: &Error| {
        handler_calls.fetch_add(1, Ordering::Relaxed);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let options = ReadOptions::new()
        .max_member_output_bytes(64)
        .on_member_error(&handler);
    let error = Archive::open_with_options(volumes, options)
        .unwrap()
        .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::MemberOutput,
            limit: 64,
            required: 4096,
            ..
        })
    ));
    assert_eq!(handler_calls.load(Ordering::Relaxed), 0);
}

/// `first`, then `split` across several volumes, then `after`, with the
/// packed data in the second volume damaged.
fn damaged_split_set(version: ArchiveVersion, solid: bool, store: bool) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version)
        .solid(solid)
        .store(store)
        .volume_size(Some(4096));
    for (seed, (name, len)) in (1..).zip([("first", 100), ("split", 100_000), ("after", 300)]) {
        builder
            .add_bytes(name.as_bytes().to_vec(), noisy_text(seed, len), None, None)
            .unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() >= 3, "{version:?}");
    let at = volumes[1].len() / 2;
    volumes[1][at] ^= 0xff;
    volumes
}

fn in_volume(error: &Error) -> Option<usize> {
    match error {
        Error::InVolume { index, .. } => Some(*index),
        Error::AtEntry { source, .. } | Error::AtArchiveOffset { source, .. } => in_volume(source),
        _ => None,
    }
}

/// Members written by an extraction, by name.
type Written = Rc<RefCell<Vec<(Vec<u8>, Rc<RefCell<Vec<u8>>>)>>>;

fn extract_set(volumes: &[Vec<u8>], options: ReadOptions<'_>) -> (rars::Result<()>, Written) {
    let written = Written::default();
    let archive = Archive::open_with_options(volumes, options).unwrap();
    let result = archive.extract_to(reading::writers(|meta| {
        let output = Rc::new(RefCell::new(Vec::new()));
        written
            .borrow_mut()
            .push((meta.name.clone(), Rc::clone(&output)));
        Ok(Box::new(Capture(output)))
    }));
    let result = result.map(|outcome| assert_eq!(outcome, Outcome::Complete));
    (result, written)
}

#[test]
fn volume_api_member_handler_goes_past_a_damaged_split_member() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for (solid, store) in [(false, false), (true, false), (false, true)] {
            let case = format!("{version:?}, solid {solid}, stored {store}");
            let volumes = damaged_split_set(version, solid, store);

            let failed = std::sync::Mutex::new(Vec::new());
            let handler = |member: &ArchiveMember, error: &Error| {
                failed
                    .lock()
                    .unwrap()
                    .push((member.meta.name.clone(), error.clone()));
                Ok(rars::ExtractionErrorAction::Continue)
            };
            let (result, written) =
                extract_set(&volumes, ReadOptions::new().on_member_error(&handler));
            result.unwrap_or_else(|error| panic!("{case}: {error}"));
            let failed = failed.into_inner().unwrap();
            assert_eq!(failed[0].0, b"split", "{case}");
            // The volume whose packed data fails its own CRC32 is named.
            assert_eq!(in_volume(&failed[0].1), Some(1), "{case}: {}", failed[0].1);
            let written = written.borrow();
            let names: Vec<_> = written.iter().map(|(name, _)| name.as_slice()).collect();
            assert_eq!(names, [&b"first"[..], b"split", b"after"], "{case}");
            assert_eq!(*written[0].1.borrow(), noisy_text(1, 100), "{case}");
            if solid {
                // It decodes from the state the failed member left, as unrar does.
                assert!(failed.len() <= 2, "{case}");
            } else {
                assert_eq!(failed.len(), 1, "{case}");
                assert_eq!(*written[2].1.borrow(), noisy_text(3, 300), "{case}");
            }

            // Without a handler, the run ends at the split member.
            let (result, written) = extract_set(&volumes, ReadOptions::new());
            assert!(result.is_err(), "{case}");
            assert_eq!(written.borrow().len(), 2, "{case}");
        }
    }
}

#[test]
fn volume_api_a_missing_volume_still_ends_the_run() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut volumes = damaged_split_set(version, false, false);
        // The set's last volume holds the end of `split` and all of `after`.
        volumes.pop();
        let handler_calls = AtomicUsize::new(0);
        let handler = |_: &ArchiveMember, _: &Error| {
            handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let (result, written) = extract_set(&volumes, ReadOptions::new().on_member_error(&handler));
        assert!(result.is_err(), "{version:?}");
        assert_eq!(handler_calls.load(Ordering::Relaxed), 0, "{version:?}");
        assert_eq!(written.borrow().len(), 2, "{version:?}");
    }
}

/// A RAR 1.4 archive's bytes after its main header: its members.
fn rar14_members(bytes: &[u8]) -> &[u8] {
    &bytes[usize::from(u16::from_le_bytes([bytes[4], bytes[5]]))..]
}

/// [`damaged_split_set`] for RAR 1.4. rars writes a RAR 1.4 volume set of
/// one file, so `first` and `after` are spliced in from archives of their
/// own. A solid set leaves `first` out, since `split` is compressed as the
/// first member of its stream.
fn damaged_rar14_split_set(solid: bool, store: bool) -> Vec<Vec<u8>> {
    let member = |name: &str, seed, len| {
        let mut builder = Builder::new(ArchiveVersion::Rar14).store(store);
        builder
            .add_bytes(name.as_bytes().to_vec(), noisy_text(seed, len), None, None)
            .unwrap();
        rar14_members(&builder.to_bytes().unwrap()).to_vec()
    };
    let mut builder = Builder::new(ArchiveVersion::Rar14)
        .solid(solid)
        .store(store)
        .volume_size(Some(4096));
    builder
        .add_bytes(b"split".to_vec(), noisy_text(2, 100_000), None, None)
        .unwrap();
    let mut volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() >= 3);
    if !solid {
        let at = volumes[0].len() - rar14_members(&volumes[0]).len();
        volumes[0].splice(at..at, member("first", 1, 100));
    }
    volumes.last_mut().unwrap().extend(member("after", 3, 300));
    let at = volumes[1].len() / 2;
    volumes[1][at] ^= 0xff;
    volumes
}

/// Issue #601: as for RAR 1.5 and later, a member error handler goes past
/// a RAR 1.4 member split across volumes. Its fragments carry no checksum
/// of their own packed data, so no volume is named.
#[test]
fn volume_api_member_handler_goes_past_a_damaged_rar14_split_member() {
    for (solid, store) in [(false, false), (true, false), (false, true)] {
        let case = format!("solid {solid}, stored {store}");
        let volumes = damaged_rar14_split_set(solid, store);

        let failed = std::sync::Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, error: &Error| {
            failed
                .lock()
                .unwrap()
                .push((member.meta.name.clone(), error.clone()));
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let (result, written) = extract_set(&volumes, ReadOptions::new().on_member_error(&handler));
        result.unwrap_or_else(|error| panic!("{case}: {error}"));
        let failed = failed.into_inner().unwrap();
        assert_eq!(failed[0].0, b"split", "{case}");
        assert_eq!(in_volume(&failed[0].1), None, "{case}: {}", failed[0].1);
        let written = written.borrow();
        let names: Vec<_> = written.iter().map(|(name, _)| name.as_slice()).collect();
        if solid {
            assert_eq!(names, [&b"split"[..], b"after"], "{case}");
            assert!(failed.len() <= 2, "{case}");
        } else {
            assert_eq!(names, [&b"first"[..], b"split", b"after"], "{case}");
            assert_eq!(failed.len(), 1, "{case}");
            assert_eq!(*written[0].1.borrow(), noisy_text(1, 100), "{case}");
            assert_eq!(*written[2].1.borrow(), noisy_text(3, 300), "{case}");
        }

        // Without a handler, the run ends at the split member.
        let (result, written) = extract_set(&volumes, ReadOptions::new());
        assert!(result.is_err(), "{case}");
        assert_eq!(written.borrow().len(), names.len() - 1, "{case}");
    }
}

/// Issue #601: a RAR 1.4 set missing the volume that holds a split member's
/// end still ends the run without asking the handler.
#[test]
fn volume_api_a_missing_rar14_volume_still_ends_the_run() {
    let mut volumes = damaged_rar14_split_set(false, false);
    volumes.pop();
    let handler_calls = AtomicUsize::new(0);
    let handler = |_: &ArchiveMember, _: &Error| {
        handler_calls.fetch_add(1, Ordering::Relaxed);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let (result, written) = extract_set(&volumes, ReadOptions::new().on_member_error(&handler));
    assert!(result.is_err());
    assert_eq!(handler_calls.load(Ordering::Relaxed), 0);
    assert_eq!(written.borrow().len(), 2);
}

#[test]
fn operation_wide_and_solid_member_limits_remain_terminal() {
    let handler_calls = AtomicUsize::new(0);
    let handler = |_: &ArchiveMember, _: &Error| {
        handler_calls.fetch_add(1, Ordering::Relaxed);
        Ok(rars::ExtractionErrorAction::Continue)
    };

    let independent = archive(ArchiveVersion::Rar50, false, false);
    let error = independent
        .with(|_| {
            ReadOptions::new()
                .max_total_output_bytes(64)
                .on_member_error(&handler)
        })
        .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(io::sink()))))
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::TotalOutput,
            ..
        })
    ));
    assert_eq!(handler_calls.load(Ordering::Relaxed), 0);

    let solid_archive = archive(ArchiveVersion::Rar50, true, false);
    let error = solid_archive
        .with(|_| {
            ReadOptions::new()
                .max_member_output_bytes(64)
                .on_member_error(&handler)
        })
        .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(io::sink()))))
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::MemberOutput,
            ..
        })
    ));
    assert_eq!(handler_calls.load(Ordering::Relaxed), 0);
}

#[test]
#[cfg(feature = "parallel")]
fn parallel_member_handler_can_continue_after_a_member_output_limit() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let archive = archive(version, false, false);
        let handler_calls = AtomicUsize::new(0);
        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(member.meta.name, b"first");
            assert!(matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::MemberOutput,
                    ..
                })
            ));
            handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let root = scratch::case("parallel-member-limit");
        let options = ReadOptions::new().threads(2);
        let limited = options
            .clone()
            .max_member_output_bytes(64)
            .on_member_error(&handler);
        let extracted = archive.with(|_| limited).extract_all(&*root).unwrap();
        assert_eq!(handler_calls.load(Ordering::Relaxed), 1);
        assert_eq!(extracted.paths, [root.join("second"), root.join("third")]);

        let terminal_handler_calls = AtomicUsize::new(0);
        let terminal_handler = |_: &ArchiveMember, _: &Error| {
            terminal_handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let limited = options
            .max_total_output_bytes(64)
            .on_member_error(&terminal_handler);
        let root = scratch::case("parallel-total-limit");
        let error = archive
            .with(|_| limited)
            .extract_all(&*root)
            .unwrap_err()
            .error;
        assert!(matches!(
            error.root_cause(),
            Error::LimitExceeded(rars::LimitDetail {
                kind: rars::LimitKind::TotalOutput,
                ..
            })
        ));
        assert_eq!(terminal_handler_calls.load(Ordering::Relaxed), 0);
    }
}

/// Compressible text with a byte of noise in every seven.
fn noisy_text(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if i % 7 == 0 {
                x as u8
            } else {
                b"the quick brown fox "[i % 20]
            }
        })
        .collect()
}

fn noisy_archive(version: ArchiveVersion, members: &[(&str, usize)]) -> Archive<'static> {
    let mut builder = Builder::new(version);
    for (seed, (name, len)) in (1..).zip(members) {
        builder
            .add_bytes(name.as_bytes().to_vec(), noisy_text(seed, *len), None, None)
            .unwrap();
    }
    Archive::open(builder.to_bytes().unwrap()).unwrap()
}

#[derive(Default)]
struct Verified(Vec<String>);

impl MemberSink for &mut Verified {
    fn member(&mut self, _: &ArchiveMember) -> rars::Result<Decision> {
        Ok(Decision::Extract(Box::new(io::sink())))
    }

    fn finished(&mut self, member: &ArchiveMember) -> rars::Result<()> {
        self.0.push(member.meta.name_lossy());
        Ok(())
    }
}

/// Extracts under a reader workspace limit, with a handler that carries on if
/// `carry_on`, and returns whether the call succeeded, the members the handler
/// passed over and the members extracted. Streaming opens a member's writer
/// before it can be refused, so a member counts only once it verified.
fn extract_under_workspace_limit(
    archive: &Archive<'static>,
    limit: u64,
    carry_on: bool,
    parallel: bool,
) -> (bool, Vec<String>, Vec<String>) {
    let failed = std::sync::Mutex::new(Vec::new());
    let handler = |member: &ArchiveMember, error: &Error| {
        assert!(
            matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::CodecWorkspace,
                    ..
                })
            ),
            "{error}"
        );
        let name = String::from_utf8_lossy(&member.meta.name).into_owned();
        failed.lock().unwrap().push(name);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let mut options = ReadOptions::new().max_reader_workspace_bytes(limit);
    if carry_on {
        options = options.on_member_error(&handler);
    }
    let (ok, written) = if parallel {
        let root = scratch::case("workspace-limit");
        let archive = archive.with(|_| options.threads(4));
        let (ok, paths) = match archive.extract_all(&*root) {
            Ok(extracted) => (true, extracted.paths),
            Err(stopped) => (false, stopped.written),
        };
        let names = paths.iter().map(|path| path.strip_prefix(&*root).unwrap());
        (ok, names.map(|name| name.display().to_string()).collect())
    } else {
        let mut verified = Verified::default();
        let result = archive.with(|_| options).extract_to(&mut verified);
        (result.is_ok(), verified.0)
    };
    (ok, failed.into_inner().unwrap(), written)
}

#[test]
fn a_workspace_refusal_passes_over_only_that_member() {
    let modes: &[bool] = if cfg!(feature = "parallel") {
        &[false, true]
    } else {
        &[false]
    };
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let archive = noisy_archive(version, &[("a", 1024), ("big", 1 << 20), ("c", 1024)]);
        for &parallel in modes {
            let (ok, failed, written) =
                extract_under_workspace_limit(&archive, 256 << 10, true, parallel);
            assert!(ok, "{version:?} parallel={parallel}");
            assert_eq!(failed, ["big"], "{version:?} parallel={parallel}");
            assert_eq!(written, ["a", "c"], "{version:?} parallel={parallel}");
        }
    }
}

/// A worker decodes within a share of the workspace. A member refused there is
/// streamed again with all of it, so parallel extraction admits and refuses
/// the same members as sequential extraction under the same limit.
#[test]
#[cfg(feature = "parallel")]
fn parallel_extraction_under_a_workspace_limit_matches_sequential() {
    let members = [
        ("m0", 256 << 10),
        ("m1", 256 << 10),
        ("m2", 256 << 10),
        ("m3", 256 << 10),
    ];
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let archive = noisy_archive(version, &members);
        for limit in [256 << 10, 768 << 10, 2560 << 10, 6 << 20, 20 << 20] {
            for carry_on in [false, true] {
                assert_eq!(
                    extract_under_workspace_limit(&archive, limit, carry_on, true),
                    extract_under_workspace_limit(&archive, limit, carry_on, false),
                    "{version:?} limit={limit} carry_on={carry_on}"
                );
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_members_can_be_skipped_without_a_password() {
    for version in VERSIONS.into_iter().filter(|v| *v != ArchiveVersion::Rar14) {
        let archive = archive(version, false, true);
        let mut calls = 0;
        let outcome = archive
            .extract_to(|member: &ArchiveMember| {
                assert!(member.meta.is_encrypted);
                calls += 1;
                Ok(Decision::Skip)
            })
            .unwrap();
        assert_eq!(outcome, Outcome::Complete);
        assert_eq!(calls, 3);
    }
}

#[test]
fn solid_skipping_is_refused_but_discarding_preserves_history_and_accounting() {
    for version in VERSIONS {
        let archive = archive(version, true, false);
        let error = archive
            .extract_to(|_: &ArchiveMember| Ok(Decision::Skip))
            .unwrap_err();
        assert!(matches!(error.root_cause(), Error::CannotSkipSolidMember));
        assert_eq!(error.entry_context().unwrap().0, b"first");
        let output = Rc::new(RefCell::new(Vec::new()));
        assert_eq!(
            archive
                .extract_to(|member: &ArchiveMember| {
                    Ok(Decision::Extract(if member.meta.name == b"first" {
                        Box::new(io::sink()) as Box<dyn Write>
                    } else {
                        Box::new(Capture(output.clone()))
                    }))
                })
                .unwrap(),
            Outcome::Complete
        );
        assert_eq!(*output.borrow(), vec![42; 96]);
        let error = archive
            .with(|_| ReadOptions::new().max_total_output_bytes(4096))
            .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(io::sink()))))
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::ResourceLimit);
        assert_eq!(error.entry_context().unwrap().0, b"second");
    }
}

#[test]
fn callback_cancellation_and_errors_do_not_become_successful_stops() {
    let archive = archive(ArchiveVersion::Rar50, false, false);
    let token = rars::ReadCancellation::new();
    let member_error_calls = AtomicUsize::new(0);
    let member_error_handler = |_: &ArchiveMember, _: &Error| {
        member_error_calls.fetch_add(1, Ordering::Relaxed);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let error = archive
        .with(|_| {
            ReadOptions::new()
                .cancellation(&token)
                .on_member_error(&member_error_handler)
        })
        .extract_to(|_: &ArchiveMember| {
            token.cancel();
            Ok(Decision::Stop)
        })
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Cancelled);
    assert_eq!(member_error_calls.load(Ordering::Relaxed), 0);
    let mut calls = 0;
    let error = archive
        .extract_to(|_: &ArchiveMember| {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
        })
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Io);
    assert_eq!(calls, 1);
}

#[test]
fn skipping_a_bad_checksum_continues_but_extracting_it_stops() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut bytes = archive_bytes(version, false, false);
        spoil_checksum(&mut bytes, b"first");
        let archive = Archive::open(bytes).unwrap();
        let token = rars::ReadCancellation::new();
        let mut selected = 0;
        let failures = AtomicUsize::new(0);
        let handler = |_: &ArchiveMember, error: &Error| {
            assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
            failures.fetch_add(1, Ordering::Relaxed);
            token.cancel();
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let error = archive
            .with(|_| {
                ReadOptions::new()
                    .cancellation(&token)
                    .on_member_error(&handler)
            })
            .extract_to(|_: &ArchiveMember| {
                selected += 1;
                Ok(Decision::Extract(Box::new(io::sink())))
            })
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::Cancelled);
        assert_eq!((selected, failures.load(Ordering::Relaxed)), (1, 1));
        let mut selected = 0;
        let failures = AtomicUsize::new(0);
        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(member.meta.name, b"first");
            assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
            failures.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Abort)
        };
        let error = archive
            .with(|_| ReadOptions::new().on_member_error(&handler))
            .extract_to(|_: &ArchiveMember| {
                selected += 1;
                Ok(Decision::Extract(Box::new(io::sink())))
            })
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
        assert_eq!(error.entry_context().unwrap().0, b"first");
        assert_eq!((selected, failures.load(Ordering::Relaxed)), (1, 1));
        let output = Rc::new(RefCell::new(Vec::new()));
        assert_eq!(
            archive
                .extract_to(|member: &ArchiveMember| {
                    Ok(if member.meta.name == b"first" {
                        Decision::Skip
                    } else {
                        Decision::Extract(Box::new(Capture(output.clone())))
                    })
                })
                .unwrap(),
            Outcome::Complete
        );
        assert_eq!(*output.borrow(), vec![42; 96]);
        let mut calls = 0;
        let error = archive
            .extract_to(|_: &ArchiveMember| {
                calls += 1;
                Ok(Decision::Extract(Box::new(io::sink())))
            })
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
        assert_eq!(calls, 1);

        for limit in [4096, 4192] {
            let output = Rc::new(RefCell::new(Vec::new()));
            let failures = AtomicUsize::new(0);
            let handler = |member: &ArchiveMember, error: &Error| {
                assert_eq!(member.meta.name, b"first");
                assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
                failures.fetch_add(1, Ordering::Relaxed);
                Ok(rars::ExtractionErrorAction::Continue)
            };
            let options = ReadOptions::new()
                .max_total_output_bytes(limit)
                .max_rar50_buffered_member_bytes(0)
                .on_member_error(&handler);
            let result = archive
                .with(|_| options.clone())
                .extract_to(|member: &ArchiveMember| {
                    Ok(Decision::Extract(if member.meta.name == b"first" {
                        Box::new(io::sink()) as Box<dyn Write>
                    } else {
                        Box::new(Capture(output.clone()))
                    }))
                });
            assert_eq!(failures.load(Ordering::Relaxed), 1);
            if limit == 4096 {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), rars::ErrorKind::ResourceLimit);
                assert_eq!(error.entry_context().unwrap().0, b"second");
                assert!(output.borrow().is_empty());
            } else {
                assert_eq!(result.unwrap(), Outcome::Complete);
                assert_eq!(*output.borrow(), vec![42; 96]);
            }
        }
    }
}

#[test]
fn solid_failures_are_offered_but_callback_errors_cannot_be_continued() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for version in VERSIONS {
        let archive = archive(version, true, false);
        for action in [
            rars::ExtractionErrorAction::Abort,
            rars::ExtractionErrorAction::Continue,
        ] {
            let failed = std::sync::Mutex::new(Vec::new());
            let handler = |member: &ArchiveMember, error: &Error| {
                // The members after it fail for want of its history.
                if member.meta.name == b"first" {
                    assert_eq!(error.kind(), rars::ErrorKind::Io);
                }
                failed.lock().unwrap().push(member.meta.name.clone());
                Ok(action)
            };
            let result = archive
                .with(|_| ReadOptions::new().on_member_error(&handler))
                .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(Broken))));
            let failed = failed.into_inner().unwrap();
            if action == rars::ExtractionErrorAction::Abort {
                assert_eq!(result.unwrap_err().kind(), rars::ErrorKind::Io);
                assert_eq!(failed, [b"first"]);
            } else {
                assert_eq!(result.unwrap(), Outcome::Complete);
                assert_eq!(failed, [&b"first"[..], b"second", b"third"]);
            }
        }
    }
    let archive = archive(ArchiveVersion::Rar50, false, false);
    let handler = |_: &ArchiveMember, _: &Error| panic!("decision callback errors are fatal");
    let error = archive
        .with(|_| ReadOptions::new().on_member_error(&handler))
        .extract_to(|_: &ArchiveMember| Err(io::Error::other("callback failed").into()))
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Io);
}

#[test]
fn split_members_never_offer_independent_error_recovery() {
    // A split payload requires the multivolume reader, even if an error
    // callback asks to continue.
    for flags in [0x0001, 0x0002, 0x0003] {
        let mut bytes = archive_bytes(ArchiveVersion::Rar29, false, false);
        let parsed = rars::rar15_40::Archive::parse(&bytes).unwrap();
        let block = &parsed.files().next().unwrap().block;
        bytes[block.offset + 3] |= flags;
        reseal_legacy_header(&mut bytes, block);
        let archive = Archive::open(bytes).unwrap();
        let handler_calls = AtomicUsize::new(0);
        let handler = |_: &ArchiveMember, _: &Error| {
            handler_calls.fetch_add(1, Ordering::Relaxed);
            Ok(rars::ExtractionErrorAction::Continue)
        };
        let error = archive
            .with(|_| ReadOptions::new().on_member_error(&handler))
            .extract_to(|_: &ArchiveMember| Ok(Decision::Extract(Box::new(io::sink()))))
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::InvalidArchive);
        assert_eq!(handler_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn selector_errors_preserve_existing_entry_context() {
    for version in VERSIONS {
        let archive = archive(version, false, false);
        let mut calls = 0;
        let error = archive
            .extract_to(|_: &ArchiveMember| {
                calls += 1;
                Err(Error::InvalidHeader("selection failed")
                    .at_entry(b"external entry".to_vec(), "external operation"))
            })
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::InvalidArchive);
        assert_eq!(
            error.entry_context(),
            Some((b"external entry".as_slice(), "external operation"))
        );
        assert_eq!(calls, 1);
    }
}

#[test]
fn skip_and_stop_do_not_read_payloads_from_a_caller_source() {
    use std::io::{Cursor, Read, Seek, SeekFrom};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    struct Source(Cursor<Vec<u8>>, Arc<AtomicBool>);
    impl Read for Source {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if self.1.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.0.read(bytes)
        }
    }
    impl Seek for Source {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            self.0.seek(from)
        }
    }
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), vec![42; 1024], None, None)
            .unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let archive = Archive::open(Input::reader(Source(
            Cursor::new(builder.to_bytes().unwrap()),
            fail.clone(),
        )))
        .unwrap();
        fail.store(true, Ordering::Relaxed);
        assert_eq!(
            archive
                .extract_to(|_: &ArchiveMember| Ok(Decision::Skip))
                .unwrap(),
            Outcome::Complete
        );
        assert_eq!(
            archive
                .extract_to(|_: &ArchiveMember| Ok(Decision::Stop))
                .unwrap(),
            Outcome::Stopped
        );
    }
}

#[test]
fn controlled_directory_extraction_selects_a_writer_without_spending_output_quota() {
    for version in VERSIONS {
        let mut builder = Builder::new(version);
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let output = Rc::new(RefCell::new(Vec::new()));
        let mut visits = 0;
        let outcome = archive
            .with(|_| ReadOptions::new().max_total_output_bytes(0))
            .extract_to(|member: &ArchiveMember| {
                assert!(member.meta.is_directory);
                visits += 1;
                Ok(Decision::Extract(Box::new(Capture(output.clone()))))
            })
            .unwrap();
        assert_eq!(outcome, Outcome::Complete);
        assert_eq!(visits, 1);
        assert!(output.borrow().is_empty());
    }
}

#[test]
fn a_solid_skip_budget_decodes_a_skipped_member_and_delivers_the_ones_after_it() {
    let middle = xorshift(8192, 0x9e37_79b9);
    let first = b"before the large member".to_vec();
    // Only the skipped member's history can produce this one.
    let last = middle[1000..1300].to_vec();
    for version in VERSIONS {
        let mut builder = Builder::new(version).solid(true);
        for (name, data) in [
            (b"first".as_slice(), &first),
            (b"middle", &middle),
            (b"last", &last),
        ] {
            builder
                .add_bytes(name.to_vec(), data.clone(), None, None)
                .unwrap();
        }
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let skip_middle = |output: Extracted| {
            move |member: &ArchiveMember| {
                Ok(match member.meta.name.as_slice() {
                    b"middle" => Decision::Skip,
                    name => {
                        let name = name.to_vec();
                        output.borrow_mut().push((name, Vec::new()));
                        let output = output.clone();
                        Decision::Extract(Box::new(Append(output)) as Box<dyn Write>)
                    }
                })
            }
        };
        // Output ceilings below the skipped member's size: it doesn't charge them.
        let options = ReadOptions::new()
            .max_member_output_bytes(512)
            .max_total_output_bytes(512);

        let error = archive
            .with(|_| options.clone())
            .extract_to(skip_middle(Rc::default()))
            .unwrap_err();
        assert!(
            matches!(error.root_cause(), Error::CannotSkipSolidMember),
            "{version:?}: {error}"
        );

        let output = Rc::new(RefCell::new(Vec::new()));
        let outcome = archive
            .with(|_| options.clone().solid_skip_budget(8192))
            .extract_to(skip_middle(output.clone()))
            .unwrap();
        assert_eq!(outcome, Outcome::Complete, "{version:?}");
        assert_eq!(
            *output.borrow(),
            vec![
                (b"first".to_vec(), first.clone()),
                (b"last".to_vec(), last.clone())
            ],
            "{version:?}"
        );

        let output = Rc::new(RefCell::new(Vec::new()));
        let error = archive
            .with(|_| options.clone().solid_skip_budget(8191))
            .extract_to(skip_middle(output.clone()))
            .unwrap_err();
        assert!(
            matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::SolidSkipBudget,
                    limit: 8191,
                    required: 8192,
                    ..
                })
            ),
            "{version:?}: {error}"
        );
        assert_eq!(error.kind(), rars::ErrorKind::ResourceLimit);
        assert_eq!(error.entry_context().unwrap().0, b"middle");
        // Refused on its declared size, so nothing after it was reached.
        assert_eq!(output.borrow().len(), 1, "{version:?}");
    }
}

/// Each extracted member's name and bytes, in order.
type Extracted = Rc<RefCell<Vec<(Vec<u8>, Vec<u8>)>>>;

/// Appends to the last member pushed onto the shared list.
struct Append(Extracted);
impl Write for Append {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .borrow_mut()
            .last_mut()
            .unwrap()
            .1
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
