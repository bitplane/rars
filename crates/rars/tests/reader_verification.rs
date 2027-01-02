#![cfg(feature = "write")]

use crate::extraction_links::edit_rar50;
use crate::reading;
use rars::codec::rar50::{DecodedChunk, Unpack50Decoder};
use rars::rar50::{ArchiveEntry, Rar50Writer, WriterOptions};
use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, EntrySource, Error, ErrorKind,
    ExtractionDecision, FeatureSet, FilterKind, FilterPolicy, FilterSpec, Input, MemberSink,
    ReadCancellation, ReadOptions, Result,
};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

use crate::scratch;

const DICTIONARY: u64 = 128 * 1024;

fn entry(name: &[u8], data: Vec<u8>) -> ArchiveEntry {
    ArchiveEntry::new(name.to_vec(), EntrySource::from_bytes(data))
}

fn options() -> WriterOptions {
    WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only())
        .with_compression_level(3)
        .with_dictionary_size(DICTIONARY)
}

fn encoded(data: Vec<u8>, policy: FilterPolicy) -> Vec<u8> {
    Rar50Writer::new(options())
        .entry(entry(b"payload", data))
        .filter_policy(policy)
        .finish()
        .unwrap()
}

struct Verified<F>(F);

impl<F: FnMut(&ArchiveMember) -> Result<()>> MemberSink for Verified<F> {
    fn member(&mut self, _: &ArchiveMember) -> Result<ExtractionDecision> {
        Ok(ExtractionDecision::Extract(Box::new(io::sink())))
    }

    fn finished(&mut self, member: &ArchiveMember) -> Result<()> {
        (self.0)(member)
    }
}

fn verified(archive: &Archive<'_>) -> (Vec<Vec<u8>>, Result<()>) {
    let mut names = Vec::new();
    let result = archive.extract_to(Verified(|member: &ArchiveMember| {
        names.push(member.meta.name.clone());
        Ok(())
    }));
    (names, result.map(drop))
}

fn late_filtered() -> (Vec<u8>, Vec<u8>) {
    let mut data = b"abc"
        .iter()
        .copied()
        .cycle()
        .take(300 * 1024)
        .collect::<Vec<_>>();
    data.extend_from_slice(&b"\xe8\0\0\0\0filtered bytes\n".repeat(2048));
    let policy = FilterPolicy::Explicit(FilterSpec::range(FilterKind::E8, 300 * 1024..data.len()));
    (encoded(data.clone(), policy), data)
}

#[test]
fn verification_avoids_a_second_output_buffer_and_preserves_decode_routing() {
    let data = b"abc"
        .iter()
        .copied()
        .cycle()
        .take(4 * 1024 * 1024)
        .collect::<Vec<_>>();
    let archive = Archive::open(encoded(data, FilterPolicy::None)).unwrap();
    let budget = ReadOptions::new().max_reader_workspace_bytes(1024 * 1024);
    assert_eq!(
        archive.with(|_| budget.clone()).test().unwrap_err().kind(),
        ErrorKind::ResourceLimit
    );
    // Leave room for geometric output growth, but not a second 4 MiB
    // publication buffer retained beside the decoded bytes.
    let buffered_budget = ReadOptions::new().max_reader_workspace_bytes(7 * 1024 * 1024);
    archive.with(|_| buffered_budget.clone()).test().unwrap();
    // Ordinary publication would retain a second output buffer, so the batch
    // refuses the member within its share; it then streams inline with the
    // whole workspace, as sequential extraction does.
    archive
        .with(|_| buffered_budget.clone())
        .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
        .unwrap();
    archive
        .with(|_| budget.clone().max_rar50_buffered_member_bytes(0))
        .test()
        .unwrap();
    assert_eq!(
        archive
            .with(|_| budget.clone().max_rar50_buffered_member_bytes(u64::MAX))
            .test()
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(
        archive
            .with(|_| budget.clone().max_rar50_dictionary_bytes(DICTIONARY - 1))
            .test()
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(
        archive
            .with(|_| ReadOptions::new().max_reader_workspace_bytes(64 * 1024))
            .test()
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
}

#[test]
fn filtered_verification_charges_total_output_once_and_preserves_explicit_routing() {
    let (bytes, data) = late_filtered();
    let archive = Archive::open(bytes.clone()).unwrap();
    let file = archive.as_rar50().unwrap().files().next().unwrap();
    let info = file.decoded_compression_info().unwrap();
    let mut emitted = 0;
    let result = Unpack50Decoder::new().decode_member_from_reader_with_dictionary_to_sink(
        &mut &bytes[file.block.data_range.clone()],
        info.algorithm_version,
        data.len(),
        info.dictionary_size as usize,
        false,
        |chunk| {
            emitted += match chunk {
                DecodedChunk::Bytes(bytes) => bytes.len(),
                DecodedChunk::Repeated { len, .. } => len,
            };
            Ok::<(), io::Error>(())
        },
    );
    result.unwrap();
    assert_eq!(emitted, data.len());
    let exact = ReadOptions::new()
        .max_member_output_bytes(data.len() as u64)
        .max_total_output_bytes(data.len() as u64);
    let given = archive.with(|_| exact.clone());
    given.test().unwrap();
    assert_eq!(verified(&given), (vec![b"payload".to_vec()], Ok(())));
    assert_eq!(reading::read_at(&archive, 0).unwrap(), data);
    assert!(matches!(
        archive
            .with(|_| exact.clone().max_total_output_bytes(data.len() as u64 - 1))
            .test()
            .unwrap_err()
            .root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::TotalOutput,
            ..
        })
    ));
    archive
        .with(|_| exact.clone().max_rar50_buffered_member_bytes(0))
        .test()
        .unwrap();
    archive
        .with(|_| {
            exact
                .clone()
                .max_rar50_buffered_member_bytes(data.len() as u64)
        })
        .test()
        .unwrap();
}

struct ProbeReader {
    data: Cursor<Vec<u8>>,
    start: u64,
    armed: Arc<AtomicBool>,
    attempts: Arc<AtomicUsize>,
    fail: bool,
    cancel_on_read: Option<ReadCancellation>,
}
impl Read for ProbeReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.armed.load(Ordering::Relaxed)
            && self.data.position() == self.start
            && !bytes.is_empty()
        {
            let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "source refused",
                ));
            }
            if attempt == 0 {
                if let Some(token) = &self.cancel_on_read {
                    token.cancel();
                }
            }
        }
        self.data.read(bytes)
    }
}
impl Seek for ProbeReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.data.seek(from)
    }
}
fn reader(
    bytes: Vec<u8>,
    fail: bool,
    cancel_on_read: Option<ReadCancellation>,
) -> (Archive<'static>, Arc<AtomicUsize>) {
    let archive = Archive::open(bytes.clone()).unwrap();
    let file = archive.as_rar50().unwrap().files().next().unwrap();
    let start = file.block.data_range.start as u64;
    let armed = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let source = ProbeReader {
        data: Cursor::new(bytes),
        start,
        armed: armed.clone(),
        attempts: attempts.clone(),
        fail,
        cancel_on_read,
    };
    let archive = Archive::open(Input::reader(source)).unwrap();
    armed.store(true, Ordering::Relaxed);
    (archive, attempts)
}

#[test]
fn admission_precedes_probe_and_source_errors_are_never_retried() {
    let bytes = encoded(b"abc".repeat(128 * 1024), FilterPolicy::None);
    let (archive, attempts) = reader(bytes.clone(), true, None);
    let error = archive
        .with(|_| ReadOptions::new().max_member_output_bytes(1))
        .test()
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::MemberOutput,
            ..
        })
    ));
    assert_eq!(attempts.load(Ordering::Relaxed), 0);
    assert_eq!(archive.test().unwrap_err().kind(), ErrorKind::Io);
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    let mut bytes = bytes;
    edit_rar50(&mut bytes, b"payload", |file| file.crc32 = 0);
    let archive = Archive::open(bytes).unwrap();
    let (seen, result) = verified(&archive);
    for error in [archive.test().unwrap_err(), result.unwrap_err()] {
        assert!(matches!(
            error.root_cause(),
            Error::ChecksumMismatch(rars::ChecksumDetail::Crc32 { .. })
        ));
    }
    assert_eq!(seen, [b""; 0], "a failed member is not said to be verified");
}

#[test]
fn cancellation_during_payload_read_is_not_hidden_or_reported_as_success() {
    let (bytes, _) = late_filtered();
    type Read = fn(&Archive<'_>) -> (Vec<Vec<u8>>, Result<()>);
    let test: Read = |archive| (Vec::new(), archive.test());
    for read in [test, verified] {
        let token = ReadCancellation::new();
        let (archive, attempts) = reader(bytes.clone(), false, Some(token.clone()));
        let (seen, result) = read(&archive.with(|options| options.cancellation(&token)));
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "default buffered verification reads the packed stream once"
        );
        assert_eq!(seen, [b""; 0]);
    }
}

#[test]
fn filtered_member_above_the_default_buffer_limit_streams_once() {
    let (mut bytes, _) = late_filtered();
    edit_rar50(&mut bytes, b"payload", |file| {
        file.unpacked_size = 16 * 1024 * 1024 + 1;
    });
    let (archive, attempts) = reader(bytes, false, None);
    // The size claims more output than the packed stream holds, so streaming
    // it ends early. What it produced matches the checksum, so the member
    // passes (#488), and the reader does not go back for a second pass.
    archive.test().unwrap();
    let error = archive
        .with(|_| ReadOptions::new().strict_member_sizes(true))
        .test()
        .unwrap_err();
    assert!(matches!(error.root_cause(), Error::MemberEndedEarly { .. }));
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
}

#[cfg(feature = "encryption")]
#[test]
fn filtered_encrypted_verification_detects_corruption() {
    let (_, data) = late_filtered();
    let policy = FilterPolicy::Explicit(FilterSpec::range(FilterKind::E8, 300 * 1024..data.len()));
    let mut bytes = Rar50Writer::new(options())
        .entry(entry(b"payload", data.clone()).with_password(b"secret"))
        .filter_policy(policy)
        .finish()
        .unwrap();
    let archive = Archive::open(bytes.clone()).unwrap();
    let exact = ReadOptions::new()
        .password(b"secret")
        .max_total_output_bytes(data.len() as u64);
    archive.with(|_| exact.clone()).test().unwrap();
    assert_eq!(
        reading::read_at(&archive.with(|options| options.password(b"secret")), 0).unwrap(),
        data
    );
    edit_rar50(&mut bytes, b"payload", |file| file.crc32 = 0);
    let archive = Archive::open(bytes).unwrap();
    assert!(matches!(
        archive
            .with(|_| exact.clone())
            .test()
            .unwrap_err()
            .root_cause(),
        Error::ChecksumMismatch(rars::ChecksumDetail::Crc32 { .. })
    ));
}

#[test]
fn callbacks_are_ordered_and_callback_cancellation_and_errors_abort() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(false);
    builder
        .add_bytes(b"first".to_vec(), b"first".repeat(1000), None, None)
        .unwrap();
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"last".to_vec(), vec![], None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let mut seen = Vec::new();
    archive
        .extract_to(Verified(|member: &ArchiveMember| {
            seen.push((member.meta.name.clone(), member.meta.is_directory));
            Ok(())
        }))
        .unwrap();
    assert_eq!(
        seen,
        [
            (b"first".to_vec(), false),
            (b"dir".to_vec(), true),
            (b"last".to_vec(), false)
        ]
    );
    let token = ReadCancellation::new();
    let mut seen = 0;
    assert_eq!(
        archive
            .with(|options| options.cancellation(&token))
            .extract_to(Verified(|_: &ArchiveMember| {
                seen += 1;
                token.cancel();
                Ok(())
            }))
            .unwrap_err()
            .kind(),
        ErrorKind::Cancelled
    );
    assert_eq!(seen, 1);
    let refuse = |_: &ArchiveMember| Err(Error::InvalidArgument("callback refused"));
    assert_eq!(
        archive
            .extract_to(Verified(refuse))
            .unwrap_err()
            .root_cause(),
        &Error::InvalidArgument("callback refused")
    );
}

#[test]
fn legacy_callbacks_and_volume_api_preserve_order_and_output_limits() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"first".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"last".to_vec(), b"last".to_vec(), None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let exact = archive.with(|options| options.max_total_output_bytes(9));
        exact.test().unwrap();
        let names = [b"first".to_vec(), b"dir".to_vec(), b"last".to_vec()];
        assert_eq!(verified(&exact), (names.to_vec(), Ok(())));
        let short = archive.with(|options| options.max_total_output_bytes(8));
        let (seen, result) = verified(&short);
        for error in [short.test().unwrap_err(), result.unwrap_err()] {
            assert!(matches!(
                error.root_cause(),
                Error::LimitExceeded(rars::LimitDetail {
                    kind: rars::LimitKind::TotalOutput,
                    ..
                })
            ));
        }
        assert_eq!(seen, names[..2]);
    }
}

#[test]
fn solid_and_encrypted_verification_preserves_history_and_exact_output_budgets() {
    for encrypted in [false, true] {
        if encrypted && !cfg!(feature = "encryption") {
            continue;
        }
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(false).solid(true);
        if encrypted {
            builder = builder.password(Some(b"secret".to_vec()));
        }
        let data = b"shared solid dictionary bytes".repeat(8192);
        for name in [b"first".to_vec(), b"second".to_vec()] {
            builder.add_bytes(name, data.clone(), None, None).unwrap();
        }
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let options = reading::password(encrypted.then_some(b"secret"))
            .max_total_output_bytes((data.len() * 2) as u64);
        let given = archive.with(|_| options);
        given.test().unwrap();
        let names = vec![b"first".to_vec(), b"second".to_vec()];
        assert_eq!(verified(&given), (names, Ok(())));
        given
            .with(|options| options.max_rar50_buffered_member_bytes(0))
            .test()
            .unwrap();
        if encrypted {
            assert!(archive
                .with(|_| ReadOptions::new().password(b"wrong"))
                .test()
                .is_err());
        }
    }
}

#[test]
fn split_filtered_encrypted_and_solid_members_use_verification_without_duplicate_callbacks() {
    for (prefix, count, padded, password) in [
        ("multivol", 3, false, None),
        ("encrypted_multivol", 3, false, Some(b"password".as_slice())),
        ("solid_multivol", 6, true, None),
    ] {
        if password.is_some() && !cfg!(feature = "encryption") {
            continue;
        }
        let volumes: Vec<_> = (1..=count)
            .map(|index| {
                let number = if padded {
                    format!("{index:02}")
                } else {
                    index.to_string()
                };
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/rar50")
                    .join(format!("{prefix}.part{number}.rar"))
            })
            .collect();
        let archive = Archive::open_with_options(volumes, reading::password(password)).unwrap();
        archive.test().unwrap();
        let members = archive.members().unwrap().iter();
        let expected: Vec<_> = members.map(|member| member.meta.name.clone()).collect();
        assert_eq!(verified(&archive), (expected.clone(), Ok(())), "{prefix}");
        let buffered = archive.with(|options| options.max_rar50_buffered_member_bytes(u64::MAX));
        assert_eq!(verified(&buffered), (expected, Ok(())), "{prefix}");
    }
}

#[test]
fn fragmented_filtered_verification_charges_once_and_preserves_scratch_limits() {
    let (_, data) = late_filtered();
    let policy = FilterPolicy::Explicit(FilterSpec::range(FilterKind::E8, 300 * 1024..data.len()));
    let mut sink = rars::rar50::CollectedVolumes::new();
    let root = scratch::case("verification-filtered-splits");
    crate::family_writers::rar50::write_streaming_volumes_to(
        &[entry(b"payload", data.clone())],
        options(),
        crate::family_writers::rar50::ArchiveExtras::default().with_filter_policy(policy),
        256,
        &mut sink,
        &rars::WriterResources::new(64 * 1024 * 1024).with_temp_dir(root.to_path_buf()),
    )
    .unwrap();
    let volumes = sink.take();
    assert!(volumes.len() > 1);
    let exact = ReadOptions::new().max_total_output_bytes(data.len() as u64);
    let archive = Archive::open_with_options(volumes, exact).unwrap();
    archive.test().unwrap();
    assert_eq!(verified(&archive), (vec![b"payload".to_vec()], Ok(())));
    let streamed = archive.with(|options| options.max_rar50_buffered_member_bytes(0));
    streamed.test().unwrap();
    let scratch =
        rars::Rar50Scratch::new(&*root, 2 * 1024 * 1024).with_filter_memory_limit(128 * 1024);
    streamed
        .with(|options| options.rar50_scratch(scratch))
        .test()
        .unwrap();
    let small = rars::Rar50Scratch::new(&*root, 1).with_filter_memory_limit(128 * 1024);
    assert_eq!(
        streamed
            .with(|options| options.rar50_scratch(small))
            .test()
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
}

#[test]
fn split_callbacks_preserve_cancellation_errors_and_incomplete_volume_detection() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar50");
    let volumes = (1..=3)
        .map(|index| fixture.join(format!("multivol.part{index}.rar")))
        .collect::<Vec<_>>();
    let archive = Archive::open(&volumes[..]).unwrap();
    let token = ReadCancellation::new();
    let mut seen = 0;
    let error = archive
        .with(|options| options.cancellation(&token))
        .extract_to(Verified(|_: &ArchiveMember| {
            seen += 1;
            token.cancel();
            Ok(())
        }))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Cancelled);
    assert_eq!(seen, 1);
    let refuse = |_: &ArchiveMember| Err(Error::InvalidArgument("callback refused"));
    assert_eq!(
        archive
            .extract_to(Verified(refuse))
            .unwrap_err()
            .root_cause(),
        &Error::InvalidArgument("callback refused")
    );
    for cut in [&volumes[..2], &volumes[1..]] {
        let error = Archive::open(cut).unwrap().test().unwrap_err();
        assert!(matches!(error.root_cause(), Error::MissingVolume));
    }
}

#[test]
fn testing_reports_the_same_members_and_failure_at_any_thread_count() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        for index in 0..6u8 {
            let data = vec![b'a' + index; 4096 + usize::from(index)];
            builder
                .add_bytes(vec![b'm', b'0' + index], data, None, None)
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        let test = |bytes: &[u8], threads| {
            let archive = Archive::open(bytes.to_vec()).unwrap();
            let archive = archive.with(|options| options.threads(threads));
            let (seen, result) = verified(&archive);
            assert_eq!(archive.test(), result);
            (seen, result.map_err(|error| error.kind()))
        };
        let (seen, result) = test(&bytes, 1);
        assert_eq!(seen.len(), 6, "{version:?}");
        assert!(result.is_ok(), "{version:?}");
        let middle = bytes
            .windows(4096)
            .position(|window| window.iter().all(|&byte| byte == b'c'))
            .unwrap();
        bytes[middle + 100] ^= 1;
        let broken = test(&bytes, 1);
        assert_eq!(broken.1, Err(ErrorKind::ChecksumMismatch), "{version:?}");
        for threads in [2, 8] {
            assert_eq!(
                test(&bytes, threads),
                broken,
                "{version:?} at {threads} threads"
            );
        }
    }
}
