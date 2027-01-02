#![cfg(feature = "write")]

use crate::data;
use crate::reading;
use crate::stdin_volume_sets::remove_rar5_crc;
use data::xorshift;

use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ErrorKind, ExtractedEntryMeta,
    ExtractionDecision, ExtractionErrorAction, ExtractionOutcome, Input, MemberSink,
    ReadCancellation, ReadOptions, Result,
};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const VERSIONS: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];
const FIRST: &[u8] = b"first";
const SECOND: &[u8] = b"second";

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Write(usize),
    Flush,
    Drop,
}

#[derive(Debug)]
struct MyError;

impl std::fmt::Display for MyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test destination failure")
    }
}

impl std::error::Error for MyError {}

#[derive(Default)]
struct RecordingWriter {
    events: Arc<Mutex<Vec<Event>>>,
    fail_write: bool,
    fail_flush: bool,
    cancel_on_write: Option<ReadCancellation>,
}

impl Write for RecordingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            return Err(io::Error::other(MyError));
        }
        self.events.lock().unwrap().push(Event::Write(bytes.len()));
        if let Some(token) = &self.cancel_on_write {
            token.cancel();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.events.lock().unwrap().push(Event::Flush);
        if self.fail_flush {
            return Err(io::Error::other(MyError));
        }
        Ok(())
    }
}

impl Drop for RecordingWriter {
    fn drop(&mut self) {
        self.events.lock().unwrap().push(Event::Drop);
    }
}

#[derive(Default)]
struct Recordings(BTreeMap<Vec<u8>, Arc<Mutex<Vec<Event>>>>);

impl Recordings {
    fn writer(&mut self, name: &[u8]) -> RecordingWriter {
        let writer = RecordingWriter::default();
        assert!(
            self.0
                .insert(name.to_vec(), writer.events.clone())
                .is_none(),
            "opened {name:?} twice"
        );
        writer
    }

    fn open(&mut self, name: &[u8]) -> Result<Box<dyn Write>> {
        Ok(Box::new(self.writer(name)))
    }

    fn assert_flushed(&self, name: &[u8], size: usize, case: impl std::fmt::Debug) {
        let events = self.0[name].lock().unwrap();
        let [writes @ .., Event::Flush, Event::Drop] = events.as_slice() else {
            panic!("{case:?}, {name:?}: expected writes, flush, drop, got {events:?}");
        };
        let written: usize = writes
            .iter()
            .map(|event| match event {
                Event::Write(len) => *len,
                event => panic!("{case:?}, {name:?}: unexpected event {event:?}"),
            })
            .sum();
        assert_eq!(written, size, "{case:?}, {name:?}");
    }

    /// `name` got no flush, if it was opened at all.
    fn assert_never_flushed(&self, name: &[u8], case: impl std::fmt::Debug) {
        if let Some(events) = self.0.get(name) {
            let events = events.lock().unwrap();
            assert!(!events.contains(&Event::Flush), "{case:?}: {events:?}");
        }
    }

    fn assert_unflushed(&self, name: &[u8]) {
        let events = self.0[name].lock().unwrap();
        assert_eq!(events.last(), Some(&Event::Drop));
        assert!(!events.contains(&Event::Flush), "{events:?}");
    }
}

fn builder(version: ArchiveVersion, store: bool, solid: bool) -> Builder {
    // Level zero also exercises the legacy builders' solid configuration.
    Builder::new(version)
        .solid(solid)
        .compression_level(store.then_some(0))
}

fn add(builder: &mut Builder, name: &[u8], data: Vec<u8>) {
    builder.add_bytes(name.to_vec(), data, None, None).unwrap();
}

fn fixture(version: ArchiveVersion, store: bool, solid: bool) -> Vec<u8> {
    let mut builder = builder(version, store, solid);
    for name in [FIRST, SECOND] {
        add(&mut builder, name, b"repeated synthetic data\n".repeat(256));
    }
    builder.to_bytes().unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Api {
    Extract,
    Control,
    ErrorHandler,
    WithLinks,
    Finished,
    Arriving,
}

const APIS: [Api; 6] = [
    Api::Extract,
    Api::Control,
    Api::ErrorHandler,
    Api::WithLinks,
    Api::Finished,
    Api::Arriving,
];

impl Api {
    fn extract(self, volumes: &[Vec<u8>], recordings: &mut Recordings) -> Result<()> {
        let archive = Archive::open(volumes)?;
        let open = |meta: &ExtractedEntryMeta| recordings.open(&meta.name);
        match self {
            Self::Extract => archive.extract_to(reading::writers(open)),
            Self::Control => archive.extract_to(|member: &ArchiveMember| {
                if member.meta.is_directory {
                    return Ok(ExtractionDecision::Skip);
                }
                Ok(ExtractionDecision::Extract(
                    recordings.open(&member.meta.name)?,
                ))
            }),
            Self::ErrorHandler => archive
                .with(|options| options.on_member_error(&|_, error| panic!("{error}")))
                .extract_to(reading::writers(open)),
            Self::WithLinks => {
                archive.extract_to(reading::with_links(open, |_, _| panic!("a link")))
            }
            Self::Finished => {
                let mut finished = 0;
                let outcome = archive
                    .with(|options| options.threads(2))
                    .extract_to(Finished(recordings, &mut finished));
                assert_eq!(finished, recordings.0.len());
                outcome
            }
            Self::Arriving => {
                let later: Vec<_> = volumes[1..].iter().cloned().map(Input::from).collect();
                Archive::open(volumes[0].clone())?
                    .arriving(later.into_iter().map(Ok))
                    .extract_to(reading::writers(open))
            }
        }
        .map(|outcome| assert_eq!(outcome, ExtractionOutcome::Complete))
    }
}

struct Finished<'r>(&'r mut Recordings, &'r mut usize);

impl MemberSink for Finished<'_> {
    fn member(&mut self, member: &ArchiveMember) -> Result<ExtractionDecision> {
        let writer = self.0.writer(&member.meta.name);
        Ok(ExtractionDecision::Extract(Box::new(writer)))
    }

    fn link(&mut self, _: &ArchiveMember, _: rars::ExtractedLink<'_>) -> Result<()> {
        panic!("a link")
    }

    fn finished(&mut self, member: &ArchiveMember) -> Result<()> {
        let size = member.meta.unpacked_size as usize;
        self.0.assert_flushed(&member.meta.name, size, "finished");
        *self.1 += 1;
        Ok(())
    }
}

#[test]
fn every_extractor_flushes_each_file_once_after_all_writes() {
    for version in VERSIONS {
        for (store, solid) in [(true, false), (false, false), (false, true), (true, true)] {
            if version == ArchiveVersion::Rar13 && store && solid {
                continue;
            }
            let volumes = [fixture(version, store, solid)];
            let archive = Archive::open(&volumes[..]).unwrap();
            let members = archive.members().unwrap();
            assert_eq!(members.len(), 2);
            for member in members {
                assert_eq!(member.meta.is_stored, store, "{version:?} {store} {solid}");
            }
            for api in APIS {
                let case = (version, store, solid, api);
                let mut recordings = Recordings::default();
                api.extract(&volumes, &mut recordings)
                    .unwrap_or_else(|e| panic!("{case:?}: {e}"));
                for member in members {
                    recordings.assert_flushed(
                        &member.meta.name,
                        member.meta.unpacked_size as usize,
                        case,
                    );
                }
            }
        }
    }
}

#[test]
fn read_options_keep_one_flush_after_all_writes() {
    let variants = [
        ("one thread", ReadOptions::new().threads(1)),
        ("two threads", ReadOptions::new().threads(2)),
        ("four threads", ReadOptions::new().threads(4)),
        (
            "streamed",
            ReadOptions::new().max_rar50_buffered_member_bytes(0),
        ),
        (
            "workspace limit",
            ReadOptions::new().max_reader_workspace_bytes(64 << 20),
        ),
        (
            "member limit",
            ReadOptions::new().max_member_output_bytes(1 << 20),
        ),
        (
            "total limit",
            ReadOptions::new().max_total_output_bytes(1 << 20),
        ),
    ];
    for version in VERSIONS {
        for (store, solid) in [(true, false), (false, false), (false, true)] {
            let archive = Archive::open(fixture(version, store, solid)).unwrap();
            for (label, options) in &variants {
                let case = (version, store, solid, label);
                let mut recordings = Recordings::default();
                archive
                    .with(|_| options.clone())
                    .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
                    .unwrap_or_else(|e| panic!("{case:?}: {e}"));
                for member in archive.members().unwrap() {
                    recordings.assert_flushed(
                        &member.meta.name,
                        member.meta.unpacked_size as usize,
                        case,
                    );
                }
            }
        }
    }
}

fn split_set(version: ArchiveVersion, store: bool) -> (Vec<Vec<u8>>, usize) {
    let data = xorshift(30_000, 365);
    let len = data.len();
    let mut builder = builder(version, store, false).volume_size(Some(4096));
    add(&mut builder, FIRST, data);
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 2);
    let member = |volume: &Vec<u8>| {
        let archive = Archive::open(volume.clone()).unwrap();
        archive.members().unwrap()[0].clone()
    };
    assert!(member(&volumes[0]).meta.is_split_after);
    assert!(member(volumes.last().unwrap()).meta.is_split_before);
    (volumes, len)
}

#[test]
fn split_members_flush_only_after_the_last_fragment() {
    for version in VERSIONS {
        for store in [true, false] {
            let (volumes, len) = split_set(version, store);
            for api in APIS {
                let case = (version, store, api);
                let mut recordings = Recordings::default();
                api.extract(&volumes, &mut recordings)
                    .unwrap_or_else(|e| panic!("{case:?}: {e}"));
                recordings.assert_flushed(FIRST, len, case);
            }
            let calls = AtomicUsize::new(0);
            let handler = |member: &ArchiveMember, error: &Error| {
                assert_eq!(member.meta.name, FIRST);
                assert_eq!(error.entry_context().unwrap().0, FIRST);
                assert_my_error(error);
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(ExtractionErrorAction::Continue)
            };
            let mut recordings = Recordings::default();
            let first = Archive::open(volumes[0].clone()).unwrap();
            let later: Vec<_> = volumes[1..].iter().cloned().map(Input::from).collect();
            first
                .with(|options| options.on_member_error(&handler))
                .arriving(later.into_iter().map(Ok))
                .extract_to(reading::writers(|meta| {
                    let mut writer = recordings.writer(&meta.name);
                    writer.fail_flush = true;
                    Ok(Box::new(writer))
                }))
                .unwrap();
            assert_eq!(calls.into_inner(), 1);
            recordings.assert_flushed(FIRST, len, (version, store));
        }
    }
}

#[test]
fn parallel_buffered_flushes_at_each_thread_count() {
    for threads in [1, 2, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            for version in VERSIONS {
                for many in [false, true] {
                    let bytes = if many {
                        many_members(version)
                    } else {
                        fixture(version, false, false)
                    };
                    let archive = Archive::open(bytes).unwrap();
                    let mut recordings = Recordings::default();
                    archive
                        .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
                        .unwrap();
                    for member in archive.members().unwrap() {
                        recordings.assert_flushed(
                            &member.meta.name,
                            member.meta.unpacked_size as usize,
                            (threads, version, many),
                        );
                    }
                }
            }
        });
    }
}

/// Enough members of varied size that parallel extraction has many in flight.
fn many_members(version: ArchiveVersion) -> Vec<u8> {
    let mut builder = builder(version, false, false);
    for index in 0..40u32 {
        let name = format!("m{index:02}").into_bytes();
        add(
            &mut builder,
            &name,
            xorshift(100 + index as usize * 397, index + 1),
        );
    }
    builder.to_bytes().unwrap()
}

fn damaged_stored_archive(version: ArchiveVersion, hash: bool) -> Archive<'static> {
    let mut bytes = if hash {
        let mut builder = builder(version, true, false).blake2sp(true);
        for name in [FIRST, SECOND] {
            add(&mut builder, name, vec![b'x'; 1024]);
        }
        builder.to_bytes().unwrap()
    } else {
        fixture(version, true, false)
    };
    let offset = first_packed_range(&bytes).start;
    bytes[offset] ^= 0x80;
    Archive::open(bytes).unwrap()
}

fn first_packed_range(bytes: &[u8]) -> std::ops::Range<usize> {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    if let Some(archive) = archive.as_rar13() {
        archive.entries[0].packed_range.clone()
    } else if let Some(archive) = archive.as_rar15_40() {
        archive.files().next().unwrap().packed_range.clone()
    } else {
        let archive = archive.as_rar50().unwrap();
        archive.files().next().unwrap().block.data_range.clone()
    }
}

#[test]
fn bad_checksum_never_flushes_even_when_bytes_are_salvaged() {
    for (version, hash) in VERSIONS
        .into_iter()
        .map(|version| (version, false))
        .chain([(ArchiveVersion::Rar50, true)])
    {
        let archive = damaged_stored_archive(version, hash);
        for salvage in [false, true] {
            let archive = archive.with(|options| options.salvage(salvage));
            let mut recordings = Recordings::default();
            let error = archive
                .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
                .unwrap_err();
            assert_checksum_error(&error, hash);
            recordings.assert_unflushed(FIRST);
            assert!(recordings.0[FIRST]
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, Event::Write(n) if *n > 0)));

            let mut recordings = Recordings::default();
            let failures = AtomicUsize::new(0);
            let handler = |member: &ArchiveMember, error: &Error| {
                assert_eq!(member.meta.name, FIRST);
                assert_checksum_error(error, hash);
                failures.fetch_add(1, Ordering::Relaxed);
                Ok(ExtractionErrorAction::Continue)
            };
            let result = archive
                .with(|options| options.on_member_error(&handler))
                .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
                .unwrap();
            assert_eq!(result, ExtractionOutcome::Complete);
            assert_eq!(failures.into_inner(), 1);
            recordings.assert_unflushed(FIRST);
            let len = archive.members().unwrap()[1].meta.unpacked_size as usize;
            recordings.assert_flushed(SECOND, len, (version, hash, salvage));
        }
    }
}

fn assert_checksum_error(error: &Error, hash: bool) {
    match error.root_cause() {
        Error::ChecksumMismatch(rars::ChecksumDetail::Blake2sp) if hash => {}
        Error::ChecksumMismatch(rars::ChecksumDetail::Sum16 { .. })
        | Error::ChecksumMismatch(rars::ChecksumDetail::Crc32 { .. })
            if !hash => {}
        _ => panic!("{error:?}"),
    }
    assert_eq!(error.entry_context().unwrap().0, FIRST);
}

fn assert_my_error(error: &Error) {
    assert!(matches!(error.root_cause(), Error::Io(_)), "{error:?}");
    let mut source: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(original) = source.downcast_ref::<io::Error>() {
            assert!(original
                .get_ref()
                .unwrap()
                .downcast_ref::<MyError>()
                .is_some());
            return;
        }
        source = source
            .source()
            .unwrap_or_else(|| panic!("missing original I/O error: {error:?}"));
    }
}

/// A 4 KiB first member with no long repeats, then a short second one.
fn uneven_fixture(version: ArchiveVersion, store: bool) -> Vec<u8> {
    let mut builder = builder(version, store, false);
    let letters = xorshift(4096, 77)
        .into_iter()
        .map(|b| b"abcdefg "[usize::from(b % 8)])
        .collect();
    add(&mut builder, FIRST, letters);
    add(&mut builder, SECOND, b"after the failure".to_vec());
    builder.to_bytes().unwrap()
}

/// Extracts on one thread and on several with a handler that carries on, and
/// checks that only `FIRST` failed and was never flushed.
fn assert_only_first_fails_unflushed(
    archive: &Archive<'_>,
    case: impl std::fmt::Debug + Copy + Sync,
) {
    for threads in [1, 4] {
        let failures = AtomicUsize::new(0);
        let handler = |member: &ArchiveMember, _: &Error| {
            assert_eq!(member.meta.name, FIRST, "{case:?}");
            failures.fetch_add(1, Ordering::Relaxed);
            Ok(ExtractionErrorAction::Continue)
        };
        let mut recordings = Recordings::default();
        archive
            .with(|options| options.threads(threads).on_member_error(&handler))
            .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
            .unwrap_or_else(|e| panic!("{case:?} threads={threads}: {e}"));
        assert_eq!(failures.into_inner(), 1, "{case:?} threads={threads}");
        recordings.assert_never_flushed(FIRST, (case, threads));
        recordings.assert_flushed(SECOND, 17, (case, threads));
    }
}

#[test]
fn a_member_that_outgrows_its_declared_size_mid_write_is_never_flushed() {
    // RAR 1.3 copies stored data even when the declared size is smaller, so
    // the writer is opened and the limit trips while writing.
    let mut bytes = uneven_fixture(ArchiveVersion::Rar13, true);
    let header = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    let unp_size = header + 4..header + 8;
    assert_eq!(bytes[unp_size.clone()], 4096u32.to_le_bytes());
    bytes[unp_size].copy_from_slice(&500u32.to_le_bytes());
    let options = ReadOptions::new().max_member_output_bytes(1000);
    let archive = Archive::open_with_options(bytes, options).unwrap();
    let mut recordings = Recordings::default();
    let error = archive
        .extract_to(reading::writers(|meta| recordings.open(&meta.name)))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceLimit, "{error:?}");
    assert!(recordings.0.contains_key(FIRST));
    recordings.assert_unflushed(FIRST);
}

#[test]
fn damaged_compressed_data_is_never_flushed() {
    for version in VERSIONS {
        let mut bytes = uneven_fixture(version, false);
        let range = first_packed_range(&bytes);
        for at in [range.start + 1, range.start + range.len() / 2] {
            bytes[at] ^= 0x5a;
        }
        let archive = Archive::open(bytes).unwrap();
        assert!(!archive.members().unwrap()[0].meta.is_stored);
        assert_only_first_fails_unflushed(&archive, version);
    }
}

#[test]
fn a_member_without_a_checksum_is_flushed_after_all_its_data() {
    for (store, solid) in [(true, false), (false, false), (false, true)] {
        let mut bytes = fixture(ArchiveVersion::Rar50, store, solid);
        let archive = Archive::open(bytes.clone()).unwrap();
        let files: Vec<_> = archive.as_rar50().unwrap().files().collect();
        // From the last, as each is moved by an edit before it.
        for file in files.iter().rev() {
            remove_rar5_crc(&mut bytes, file.block.offset);
        }
        let archive = Archive::open(bytes.clone()).unwrap();
        for file in archive.as_rar50().unwrap().files() {
            assert_eq!((file.hash.clone(), file.data_crc32), (None, None));
        }
        for api in [Api::Extract, Api::Finished] {
            let case = (store, solid, api);
            let mut recordings = Recordings::default();
            api.extract(&[bytes.clone()], &mut recordings)
                .unwrap_or_else(|e| panic!("{case:?}: {e}"));
            for member in archive.members().unwrap() {
                recordings.assert_flushed(
                    &member.meta.name,
                    member.meta.unpacked_size as usize,
                    case,
                );
            }
        }
    }
}

#[test]
fn flush_errors_fail_the_member_and_reach_both_error_handlers() {
    for version in VERSIONS {
        let archive = Archive::open(fixture(version, false, false)).unwrap();
        let make_writer = |recordings: &mut Recordings, name: &[u8]| -> Box<dyn Write> {
            let mut writer = recordings.writer(name);
            writer.fail_flush = name == FIRST;
            Box::new(writer)
        };
        let check_error = |error: &Error| {
            assert_eq!(error.entry_context().unwrap().0, FIRST);
            assert_my_error(error);
        };
        let mut recordings = Recordings::default();
        let error = archive
            .extract_to(reading::writers(|meta| {
                Ok(make_writer(&mut recordings, &meta.name))
            }))
            .unwrap_err();
        check_error(&error);
        let len = archive.members().unwrap()[0].meta.unpacked_size as usize;
        recordings.assert_flushed(FIRST, len, version);
        assert!(!recordings.0.contains_key(SECOND));

        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(member.meta.name, FIRST);
            check_error(error);
            Ok(ExtractionErrorAction::Continue)
        };
        let archive = archive.with(|options| options.on_member_error(&handler));
        for (route, archive) in [
            ("whole", archive.clone()),
            ("arriving", archive.arriving([])),
        ] {
            let mut recordings = Recordings::default();
            let outcome = archive
                .extract_to(reading::writers(|meta| {
                    Ok(make_writer(&mut recordings, &meta.name))
                }))
                .unwrap();
            assert_eq!(outcome, ExtractionOutcome::Complete);
            for name in [FIRST, SECOND] {
                recordings.assert_flushed(name, len, (version, route));
            }
        }
    }
}

#[test]
fn directories_and_links_have_no_output_to_flush() {
    for version in VERSIONS {
        let mut builder = builder(version, true, false);
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        add(&mut builder, FIRST, vec![b'x']);
        let has_links = !matches!(version, ArchiveVersion::Rar13 | ArchiveVersion::Rar15);
        if has_links {
            builder
                .add_unix_symlink(b"link".to_vec(), FIRST.to_vec(), false, None, None)
                .unwrap();
        }
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        for (route, archive) in [
            ("whole", archive.clone()),
            ("arriving", archive.arriving([])),
        ] {
            let mut recordings = Recordings::default();
            let open = |meta: &ExtractedEntryMeta| {
                assert_ne!(meta.name, b"link");
                recordings.open(&meta.name)
            };
            let mut links = 0;
            let link = |meta: &ExtractedEntryMeta, target: rars::ExtractedLink<'_>| {
                links += 1;
                assert_eq!(meta.name, b"link");
                assert_eq!(target.target(), FIRST);
                Ok(())
            };
            archive.extract_to(reading::with_links(open, link)).unwrap();
            assert_eq!(links, usize::from(has_links));
            // Directory notifications still reach the callback. Its placeholder
            // writer must be dropped without any writes or flushes.
            let directory = archive
                .members()
                .unwrap()
                .iter()
                .find(|member| member.meta.is_directory)
                .unwrap();
            assert_eq!(
                *recordings.0[&directory.meta.name].lock().unwrap(),
                [Event::Drop]
            );
            recordings.assert_flushed(FIRST, 1, (version, route));
        }
    }
}

#[test]
fn solid_skip_and_cancellation_leave_only_successful_members_flushed() {
    for version in VERSIONS {
        let archive = Archive::open(fixture(version, false, true)).unwrap();
        let mut recordings = Recordings::default();
        archive
            .with(|options| options.solid_skip_budget(u64::MAX))
            .extract_to(|member: &ArchiveMember| {
                if member.meta.name == FIRST {
                    Ok(ExtractionDecision::Skip)
                } else {
                    Ok(ExtractionDecision::Extract(
                        recordings.open(&member.meta.name)?,
                    ))
                }
            })
            .unwrap();
        assert!(!recordings.0.contains_key(FIRST));
        let len = archive.members().unwrap()[1].meta.unpacked_size as usize;
        recordings.assert_flushed(SECOND, len, version);

        let token = ReadCancellation::new();
        let mut recordings = Recordings::default();
        let error = archive
            .with(|options| options.cancellation(&token))
            .extract_to(reading::writers(|meta| {
                let mut writer = recordings.writer(&meta.name);
                writer.cancel_on_write = Some(token.clone());
                Ok(Box::new(writer))
            }))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
        recordings.assert_unflushed(FIRST);
    }
}

#[test]
fn caller_error_survives_entry_and_volume_wrappers() {
    for version in VERSIONS {
        let archive = Archive::open(fixture(version, false, false)).unwrap();
        let error = archive
            .extract_to(|_: &ArchiveMember| Err(io::Error::other(MyError).into()))
            .unwrap_err();
        assert!(matches!(error, Error::AtEntry { .. }));
        assert_my_error(&error);

        let mut recordings = Recordings::default();
        let (volumes, _) = split_set(version, false);
        let error = Archive::open(volumes)
            .unwrap()
            .extract_to(reading::writers(|meta| {
                let mut writer = recordings.writer(&meta.name);
                writer.fail_write = true;
                Ok(Box::new(writer))
            }))
            .unwrap_err();
        assert!(matches!(error, Error::InVolume { index: 0, .. }));
        assert_eq!(error.entry_context().unwrap().0, FIRST);
        assert_my_error(&error);
        recordings.assert_unflushed(FIRST);
    }
}
