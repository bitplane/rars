#![cfg(all(feature = "write", feature = "recovery"))]

use rars::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error, ErrorKind, LimitKind,
};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

/// Remembers the largest single read asked of it.
struct Largest {
    input: Cursor<Vec<u8>>,
    largest: Arc<AtomicUsize>,
}

impl Read for Largest {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.largest.fetch_max(buffer.len(), Ordering::Relaxed);
        self.input.read(buffer)
    }
}

impl Seek for Largest {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.input.seek(from)
    }
}

fn markers(bytes: &[u8]) -> Vec<usize> {
    bytes
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == b"{RB}")
        .map(|(at, _)| at)
        .collect()
}

/// A stored archive with a recovery record, then a copy with a run of its data
/// flipped and one recovery chunk broken, so repairing it rebuilds the record.
fn archive_with_a_lost_chunk() -> (Vec<u8>, Vec<u8>) {
    let payload: Vec<u8> = (0..600_000u32).map(|i| (i * 7 + (i >> 9)) as u8).collect();
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(10));
    builder
        .add_bytes(b"file".to_vec(), payload, None, None)
        .unwrap();
    let original = builder.to_bytes().unwrap();
    let chunks = markers(&original);
    assert!(chunks.len() > 2);
    let mut damaged = original.clone();
    let data = original.len() / 3;
    assert!(data < chunks[0]);
    damaged[data..data + 64]
        .iter_mut()
        .for_each(|byte| *byte ^= 0xff);
    damaged[chunks[1] + 200] ^= 0xff;
    (original, damaged)
}

#[test]
fn a_record_that_lost_a_chunk_is_rebuilt_without_reading_the_archive_whole() {
    let (original, damaged) = archive_with_a_lost_chunk();
    let whole =
        rars::rar50::repair_inline_recovery_bytes_with_options(&damaged, ArchiveReadOptions::new())
            .unwrap();
    assert!(whole.report.data_repaired);
    assert!(whole.report.recovery_record_rebuilt);
    assert_eq!(whole.data, original);

    let largest = Arc::new(AtomicUsize::new(0));
    let archive = ArchiveReader::read_reader(Largest {
        input: Cursor::new(damaged.clone()),
        largest: largest.clone(),
    })
    .unwrap();
    largest.store(0, Ordering::Relaxed);
    let streamed = archive.repair_recovery_with_report(None).unwrap();
    assert_eq!(streamed, whole);
    assert!(
        largest.load(Ordering::Relaxed) < damaged.len() / 2,
        "read {} of {} bytes at once",
        largest.load(Ordering::Relaxed),
        damaged.len()
    );
}

#[test]
fn a_record_that_ends_the_archive_is_still_rebuilt_with_its_end_header() {
    // Cut after the recovery record: the end-of-archive header has to be
    // framed again, which the whole-archive repair does.
    let (_, damaged) = archive_with_a_lost_chunk();
    let end = damaged.len() - 8;
    let cut = &damaged[..end];
    let whole =
        rars::rar50::repair_inline_recovery_bytes_with_options(cut, ArchiveReadOptions::new())
            .unwrap();
    let archive = ArchiveReader::read(cut).unwrap();
    assert_eq!(archive.repair_recovery_with_report(None).unwrap(), whole);
}

use crate::scratch;

fn with_damaged_header(mut archive: Vec<u8>) -> Vec<u8> {
    // Main-header CRC: only the raw recovery fallback can read it.
    archive[8] ^= 1;
    assert!(ArchiveReader::read(&archive).is_err());
    archive
}

#[test]
fn the_damaged_header_fallback_publishes_what_the_bytes_repair_returns() {
    let dir = scratch::case("raw-repair-to-path");
    let (original, lost_chunk) = archive_with_a_lost_chunk();
    let mut data_only = original.clone();
    let third = original.len() / 3;
    data_only[third..third + 64]
        .iter_mut()
        .for_each(|byte| *byte ^= 0xff);
    let cut = lost_chunk[..lost_chunk.len() - 8].to_vec();
    for (case, archive, streams) in [
        ("lost chunk", with_damaged_header(lost_chunk), true),
        ("whole record", with_damaged_header(data_only), true),
        ("ends at its record", with_damaged_header(cut), false),
    ] {
        let expected = rars::rar50::repair_inline_recovery_bytes_with_options(
            &archive,
            ArchiveReadOptions::new(),
        )
        .unwrap();
        let largest = Arc::new(AtomicUsize::new(0));
        let output = dir.join("repaired.rar");
        let report = rars::rar50::repair_inline_recovery_to_path_with_options(
            Largest {
                input: Cursor::new(archive.clone()),
                largest: largest.clone(),
            },
            &output,
            ArchiveReadOptions::new(),
        )
        .unwrap();
        assert_eq!(report, expected.report, "{case}");
        assert_eq!(std::fs::read(&output).unwrap(), expected.data, "{case}");
        let whole = largest.load(Ordering::Relaxed) >= archive.len();
        assert_eq!(whole, !streams, "{case}");
        assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 1, "{case}");
    }
}

#[test]
fn the_damaged_header_fallback_leaves_the_destination_alone_when_it_fails() {
    let dir = scratch::case("raw-repair-refusals");
    let (_, damaged) = archive_with_a_lost_chunk();
    let archive = with_damaged_header(damaged);
    let output = dir.join("existing.rar");
    std::fs::write(&output, b"keep").unwrap();

    let token = rars::ReadCancellation::new();
    token.cancel();
    let cancelled = rars::rar50::repair_inline_recovery_to_path_with_options(
        Cursor::new(archive.clone()),
        &output,
        ArchiveReadOptions::new().with_cancellation(&token),
    );
    assert_eq!(cancelled.unwrap_err().kind(), rars::ErrorKind::Cancelled);
    let not_rar5 = rars::rar50::repair_inline_recovery_to_path_with_options(
        Cursor::new(b"not an archive at all".to_vec()),
        &output,
        ArchiveReadOptions::new(),
    );
    assert!(not_rar5.is_err());

    assert_eq!(std::fs::read(&output).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 1);
}

#[test]
fn a_record_in_several_chunks_a_shard_repairs_more_shards_than_it_has() {
    // Above 200 * 64 KiB a shard no longer fits one chunk.
    let payload: Vec<u8> = (0..14_000_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(1));
    builder
        .add_bytes(b"file".to_vec(), payload, None, None)
        .unwrap();
    let original = builder.to_bytes().unwrap();
    let chunks = markers(&original);
    assert_eq!(chunks.len(), 4);
    let width = u64::from_le_bytes(
        original[chunks[0] + 0x2a..chunks[0] + 0x32]
            .try_into()
            .unwrap(),
    ) as usize;

    let mut damaged = original.clone();
    for at in [5 * width + 500, 90 * width + 500, 40 * width + 65_536 + 50] {
        damaged[at..at + 64]
            .iter_mut()
            .for_each(|byte| *byte ^= 0xff);
    }
    // The second shard's chunk for the slice with one damaged shard.
    damaged[chunks[3] + 2000] ^= 0xff;

    let streamed = ArchiveReader::read(&damaged)
        .unwrap()
        .repair_recovery_with_report(None)
        .unwrap();
    assert!(streamed.data == original);
    assert_eq!(streamed.report.available_recovery_shards, Some(1));
    assert_eq!(streamed.report.expected_recovery_shards, Some(2));
    assert!(streamed.report.data_repaired && streamed.report.recovery_record_rebuilt);

    let dir = scratch::case("sliced-repair-to-path");
    let output = dir.join("repaired.rar");
    let largest = Arc::new(AtomicUsize::new(0));
    let report = rars::rar50::repair_inline_recovery_to_path_with_options(
        Largest {
            input: Cursor::new(with_damaged_header(damaged.clone())),
            largest: largest.clone(),
        },
        &output,
        ArchiveReadOptions::new(),
    );
    // The broken header is a third damaged shard in the first slice.
    assert!(matches!(
        report,
        Err(Error::Rar5Recovery(
            rars::recovery::rar5::Error::TooManyDamagedShards
        ))
    ));
    damaged[90 * width + 500..90 * width + 564]
        .iter_mut()
        .for_each(|byte| *byte ^= 0xff);
    let report = rars::rar50::repair_inline_recovery_to_path_with_options(
        Largest {
            input: Cursor::new(with_damaged_header(damaged)),
            largest: largest.clone(),
        },
        &output,
        ArchiveReadOptions::new(),
    )
    .unwrap();
    assert_eq!(report, streamed.report);
    assert!(std::fs::read(&output).unwrap() == original);
    assert!(largest.load(Ordering::Relaxed) < 1 << 20);
}

/// Fails with an OS error at one byte, once that byte has been read `spare` times.
struct Unreadable {
    input: Cursor<Vec<u8>>,
    at: u64,
    spare: usize,
}

impl Read for Unreadable {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let start = self.input.position();
        if (start..start + buffer.len() as u64).contains(&self.at) {
            if self.spare == 0 {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.spare -= 1;
        }
        self.input.read(buffer)
    }
}

impl Seek for Unreadable {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.input.seek(from)
    }
}

/// The OS error behind a repair's error, or behind the raw repair's in the fallback.
fn os_error(error: &Error) -> Option<i32> {
    match error.root_cause() {
        Error::RepairFallbackFailed { repair, .. } => os_error(repair),
        Error::Io(error) => error.source().downcast_ref::<io::Error>()?.raw_os_error(),
        _ => None,
    }
}

#[test]
fn a_failed_read_is_reported_as_the_os_error_it_was() {
    let dir = crate::scratch::case("repair-read-error");
    let out = dir.join("repaired.rar");
    let (original, lost_chunk) = archive_with_a_lost_chunk();
    // In data that is not damaged, so every pass reads it.
    let at = original.len() as u64 / 2;
    for (name, archive) in [
        ("complete record", original.clone()),
        ("lost chunk", lost_chunk.clone()),
        ("damaged header", with_damaged_header(original)),
        (
            "damaged header and lost chunk",
            with_damaged_header(lost_chunk),
        ),
    ] {
        // Each pass over the archive in turn meets the bad byte.
        let mut spare = 0;
        loop {
            let input = Unreadable {
                input: Cursor::new(archive.clone()),
                at,
                spare,
            };
            let options = ArchiveReadOptions::new();
            match ArchiveReader::repair_reader_to_path_with_options(input, &out, options) {
                Ok(_) => break,
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::Io, "{name}, {spare}: {error}");
                    assert_eq!(os_error(&error), Some(5), "{name}, {spare}: {error:?}");
                }
            }
            spare += 1;
        }
        assert!(spare > 1, "{name}");
    }
}

/// Fails with an OS error once it has taken `room` bytes.
struct Full {
    room: usize,
}

impl io::Write for Full {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(io::Error::from_raw_os_error(28));
        }
        let count = bytes.len().min(self.room);
        self.room -= count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_write_is_reported_as_the_os_error_it_was() {
    let (original, damaged) = archive_with_a_lost_chunk();
    let record = markers(&original)[0];
    let archive = ArchiveReader::read(&damaged).unwrap();
    // The prefix, the rebuilt record and the end after it.
    for room in [1000, record + 10, record + 5000, original.len() - 1] {
        let error = archive.repair_recovery_to(&mut Full { room }).unwrap_err();
        assert_eq!(os_error(&error), Some(28), "{room}: {error:?}");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_missing_end_asks_for_the_password_it_takes() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"right".to_vec()))
        .header_encryption(true)
        .recovery_percent(Some(10));
    builder
        .add_bytes(b"file".to_vec(), vec![7; 3000], None, None)
        .unwrap();
    let archive = builder.to_bytes().unwrap();
    let cut = &archive[..archive.len() - 32];
    for (password, kind) in [
        (None, ErrorKind::PasswordRequired),
        (Some(&b"wrong"[..]), ErrorKind::BadPassword),
    ] {
        let options = ArchiveReadOptions::with_optional_password(password);
        let error = ArchiveReader::repair_with_options(cut, options).unwrap_err();
        assert!(matches!(error, Error::RepairFallbackFailed { .. }));
        assert_eq!(error.kind(), kind);
    }
}

#[test]
fn a_limit_both_repairs_hit_keeps_its_numbers() {
    let (original, _) = archive_with_a_lost_chunk();
    let options = ArchiveReadOptions::new().with_max_header_bytes(40);
    let error = ArchiveReader::repair_with_options(&original, options).unwrap_err();
    assert!(matches!(error, Error::RepairFallbackFailed { .. }));
    assert_eq!(error.kind(), ErrorKind::ResourceLimit);
    let limit = error.limit_detail().unwrap();
    assert_eq!((limit.kind, limit.limit), (LimitKind::HeaderBytes, 40));
}
