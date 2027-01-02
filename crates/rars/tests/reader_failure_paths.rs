#![cfg(feature = "write")]

use crate::data;
use crate::reading;
use crate::scratch;
use crate::sinks;
use crate::volume_size;
use data::xorshift;
use rars::{Archive, ArchiveVersion, Builder, ErrorKind, Input, ReadOptions};
use sinks::SyncCapture;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Fault {
    operations: usize,
    fail_at: Option<usize>,
}
impl Fault {
    fn check(&mut self) -> io::Result<()> {
        self.operations += 1;
        if self.fail_at == Some(self.operations) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected source failure",
            ));
        }
        Ok(())
    }
    fn arm(&mut self, fail_at: Option<usize>) {
        self.operations = 0;
        self.fail_at = fail_at;
    }
}
struct Source {
    bytes: Cursor<Vec<u8>>,
    fault: Arc<Mutex<Fault>>,
}
impl Read for Source {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.fault.lock().unwrap().check()?;
        let count = bytes.len().min(17);
        self.bytes.read(&mut bytes[..count])
    }
}
impl Seek for Source {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.fault.lock().unwrap().check()?;
        self.bytes.seek(from)
    }
}
fn images() -> Vec<(ArchiveVersion, bool, Vec<u8>)> {
    let mut cases = Vec::new();
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for stored in [false, true] {
            for encrypted in [false, true] {
                // Without the encryption feature only the unencrypted images are built.
                if encrypted
                    && (!cfg!(feature = "encryption")
                        || matches!(version, ArchiveVersion::Rar13 | ArchiveVersion::Rar14))
                {
                    continue;
                }
                let mut builder = Builder::new(version)
                    .compression_level(Some(if stored { 0 } else { 1 }))
                    .password(encrypted.then(|| b"secret".to_vec()));
                builder
                    .add_bytes(
                        b"payload".to_vec(),
                        b"repeatable member payload\n".repeat(16),
                        None,
                        None,
                    )
                    .unwrap();
                cases.push((version, encrypted, builder.to_bytes().unwrap()));
            }
        }
    }
    cases
}
fn parse<'a>(
    bytes: &[u8],
    fault: &Arc<Mutex<Fault>>,
    options: ReadOptions<'a>,
) -> rars::Result<Archive<'a>> {
    Archive::open_with_options(
        Input::reader(Source {
            bytes: Cursor::new(bytes.to_vec()),
            fault: fault.clone(),
        }),
        options,
    )
}

#[test]
fn every_seekable_parser_source_failure_is_reported_without_a_partial_archive() {
    for (version, encrypted, bytes) in images() {
        let options = reading::password(encrypted.then_some(b"secret".as_slice()));
        let fault = Arc::new(Mutex::new(Fault::default()));
        parse(&bytes, &fault, options.clone()).unwrap();
        let operations = fault.lock().unwrap().operations;
        assert!(operations > 0);
        for fail_at in 1..=operations {
            fault.lock().unwrap().arm(Some(fail_at));
            let error = parse(&bytes, &fault, options.clone()).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::Io,
                "{version:?}, encrypted {encrypted}, operation {fail_at}: {error}"
            );
            assert!(error.to_string().contains("injected source failure"));
        }
    }
}

#[test]
fn source_failures_abort_member_publication_and_the_archive_can_be_retried() {
    let expected = b"repeatable member payload\n".repeat(16);
    for (version, encrypted, bytes) in images() {
        for streaming in [false, true] {
            let mut options = reading::password(encrypted.then_some(b"secret".as_slice()));
            if streaming {
                options = options.max_rar50_buffered_member_bytes(0);
            }
            let fault = Arc::new(Mutex::new(Fault::default()));
            let archive = parse(&bytes, &fault, options).unwrap();
            let output = Arc::new(Mutex::new(Vec::new()));
            fault.lock().unwrap().arm(None);
            archive
                .extract_to(reading::writers(|_| {
                    Ok(Box::new(SyncCapture(output.clone())))
                }))
                .unwrap();
            assert_eq!(*output.lock().unwrap(), expected);
            let operations = fault.lock().unwrap().operations;
            for fail_at in 1..=operations {
                output.lock().unwrap().clear();
                fault.lock().unwrap().arm(Some(fail_at));
                let error = archive
                    .extract_to(reading::writers(|_| {
                        Ok(Box::new(SyncCapture(output.clone())))
                    }))
                    .unwrap_err();
                assert!(
                    matches!(error.kind(), ErrorKind::Io),
                    "{version:?}, streaming {streaming}, operation {fail_at}: {error}"
                );
                assert!(error.to_string().contains("injected source failure"));
                assert_eq!(
                    error.entry_context().map(|(name, _)| name),
                    Some(b"payload".as_slice()),
                    "{version:?}, encrypted {encrypted}, streaming {streaming}, operation {fail_at}: {error}"
                );
                let output = output.lock().unwrap();
                assert!(
                    expected.starts_with(&output),
                    "failure must leave only a correct prefix"
                );
            }
            output.lock().unwrap().clear();
            fault.lock().unwrap().arm(None);
            archive
                .extract_to(reading::writers(|_| {
                    Ok(Box::new(SyncCapture(output.clone())))
                }))
                .unwrap();
            assert_eq!(*output.lock().unwrap(), expected);
        }
    }
}

struct FailingSink;
impl Write for FailingSink {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "injected sink failure",
        ))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn sink_failures_preserve_io_identity_and_member_context() {
    for (version, encrypted, bytes) in images() {
        for streaming in [false, true] {
            let mut options = reading::password(encrypted.then_some(b"secret".as_slice()));
            if streaming {
                options = options.max_rar50_buffered_member_bytes(0);
            }
            let fault = Arc::new(Mutex::new(Fault::default()));
            let archive = parse(&bytes, &fault, options).unwrap();
            let error = archive
                .extract_to(reading::writers(|_| Ok(Box::new(FailingSink))))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Io, "{version:?}: {error}");
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                Some(b"payload".as_slice())
            );
            assert!(error.to_string().contains("injected sink failure"));
            let rars::Error::Io(source) = error.root_cause() else {
                panic!("{error}")
            };
            let original = source.source().downcast_ref::<io::Error>().unwrap();
            assert_eq!(original.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}

#[test]
fn split_and_parallel_sink_failures_keep_member_context() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar50,
    ] {
        for stored in [false, true] {
            let mut builder = Builder::new(version)
                .compression_level(Some(if stored { 0 } else { 1 }))
                .volume_size(Some(512));
            // Store mode uses noise; compressed mode uses repeated bytes and
            // very small fragments so the writer cannot choose a stored fallback.
            let payload = xorshift(16384, 0x12345678);
            let payload = if stored {
                payload
            } else {
                b"compressible member payload".repeat(128)
            };
            builder
                .add_bytes(b"payload".to_vec(), payload, None, None)
                .unwrap();
            let built = if stored {
                builder.build_volumes(None)
            } else {
                volume_size::sized_for_payload(8, |size| {
                    builder.clone().volume_size(Some(size)).build_volumes(None)
                })
            };
            let mut volumes = built.unwrap();
            assert!(volumes.len() > 1, "{version:?}, stored={stored}");
            let archive = Archive::open(volumes.clone()).unwrap();
            let is_stored = match archive.as_rar15_40() {
                Some(native) => native.files().next().unwrap().is_stored(),
                None => archive
                    .as_rar50()
                    .unwrap()
                    .files()
                    .next()
                    .unwrap()
                    .is_stored(),
            };
            assert_eq!(is_stored, stored);
            let error = archive
                .extract_to(reading::writers(|_| Ok(Box::new(FailingSink))))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Io, "{version:?}: {error}");
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                Some(b"payload".as_slice())
            );
            assert!(error.to_string().contains("injected sink failure"));
            // A separately corrupted final integrity record must still name
            // the logical split member after all fragments have been decoded.
            if version != ArchiveVersion::Rar50 {
                let last = volumes.last_mut().unwrap();
                let parsed = rars::rar15_40::Archive::parse(last).unwrap();
                for file in parsed.files() {
                    let start = file.block.offset;
                    last[start + 16] ^= 1;
                    let end = start + usize::from(file.block.head_size);
                    let crc = rars::crc32::crc32(&last[start + 2..end]) as u16;
                    last[start..start + 2].copy_from_slice(&crc.to_le_bytes());
                }
                let error = Archive::open(volumes)
                    .unwrap()
                    .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
                    .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
                assert_eq!(
                    error.entry_context().map(|(name, _)| name),
                    Some(b"payload".as_slice())
                );
            }
        }
    }
    for (_, encrypted, bytes) in images() {
        let options = reading::password(encrypted.then_some(b"secret".as_slice()));
        let archive = Archive::open_with_options(bytes, options).unwrap();
        let error = archive
            .with(|options| options.threads(4))
            .extract_to(reading::writers(|_| Ok(Box::new(FailingSink))))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(
            error.entry_context().map(|(name, _)| name),
            Some(b"payload".as_slice())
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_header_source_failures_remain_io_errors() {
    for version in [ArchiveVersion::Rar30, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version)
            .password(Some(b"secret".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"payload".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        let options = ReadOptions::new().password(b"secret");
        let fault = Arc::new(Mutex::new(Fault::default()));
        parse(&bytes, &fault, options.clone()).unwrap();
        let operations = fault.lock().unwrap().operations;
        for fail_at in 1..=operations {
            fault.lock().unwrap().arm(Some(fail_at));
            let error = parse(&bytes, &fault, options.clone()).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::Io,
                "{version:?}, operation {fail_at}: {error}"
            );
            assert!(error.to_string().contains("injected source failure"));
        }
    }
}

#[test]
fn parallel_stored_source_failure_retains_member_context() {
    for version in [ArchiveVersion::Rar15, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"payload".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        let fault = Arc::new(Mutex::new(Fault::default()));
        let archive = parse(&bytes, &fault, ReadOptions::new()).unwrap();
        fault.lock().unwrap().arm(Some(1));
        let error = archive
            .with(|options| options.threads(4))
            .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(
            error.entry_context().map(|(name, _)| name),
            Some(b"payload".as_slice())
        );
    }
}

#[test]
fn removed_file_sources_report_io_with_member_context() {
    // The published crate installs into the read-only system registry, so the
    // scratch files go to a suite scratch directory instead of a path reached
    // from the manifest.
    let directory = scratch::case("removed-file-sources");
    for (version, encrypted, bytes) in images()
        .into_iter()
        .filter(|(version, _, _)| matches!(version, ArchiveVersion::Rar30 | ArchiveVersion::Rar50))
    {
        for streaming in [false, true] {
            let path = directory.join(format!(
                "removed-{}-{version:?}-{encrypted}-{streaming}.rar",
                std::process::id()
            ));
            std::fs::write(&path, &bytes).unwrap();
            let mut options = reading::password(encrypted.then_some(b"secret".as_slice()));
            if streaming {
                options = options.max_rar50_buffered_member_bytes(0);
            }
            let archive = Archive::open_with_options(&path, options).unwrap();
            std::fs::remove_file(&path).unwrap();
            let error = archive
                .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Io, "{version:?}: {error}");
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                Some(b"payload".as_slice())
            );
            let rars::Error::Io(source) = error.root_cause() else {
                panic!("{error}")
            };
            assert_eq!(
                source.source().downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::NotFound
            );
        }
    }
}

#[test]
fn compressed_worker_and_regular_volume_source_failures_keep_context() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar30,
    ] {
        let mut builder = Builder::new(version).compression_level(Some(1));
        builder
            .add_bytes(
                b"payload".to_vec(),
                b"compressible member".repeat(256),
                None,
                None,
            )
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        let fault = Arc::new(Mutex::new(Fault::default()));
        let archive = parse(&bytes, &fault, ReadOptions::new()).unwrap();
        let native = archive.as_rar15_40().unwrap();
        assert!(!native.files().next().unwrap().is_stored());
        for threads in [1, 4] {
            fault.lock().unwrap().arm(Some(1));
            let error = archive
                .with(|options| options.threads(threads))
                .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Io);
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                Some(b"payload".as_slice())
            );
        }
    }
}

#[test]
fn invalid_stored_hash_records_keep_decode_context() {
    let mut bytes = include_bytes!("fixtures/rar50/crc32_wrong_beside_blake2sp.rar").to_vec();
    let archive = rars::rar50::Archive::parse(&bytes).unwrap();
    for file in archive.files().collect::<Vec<_>>().into_iter().rev() {
        let hash = file.hash.as_ref().unwrap();
        assert_eq!(hash.hash_type, 0);
        let start = file.block.offset;
        let record = [34, 2, 0];
        let at = bytes[start..].windows(3).position(|part| part == record);
        let at = start + at.unwrap();
        // The sizes of the header, its extra area and the record are one byte each.
        for size in [start + 4, start + 7, at] {
            bytes[size] -= 1;
        }
        bytes.remove(at + 34);
        let crc = rars::crc32::crc32(&bytes[start + 4..file.block.data_range.start - 1]);
        bytes[start..start + 4].copy_from_slice(&crc.to_le_bytes());
    }
    let invalid = Archive::open(bytes).unwrap();
    let native = invalid.as_rar50().unwrap();
    assert_eq!(
        native
            .files()
            .next()
            .unwrap()
            .hash
            .as_ref()
            .unwrap()
            .data
            .len(),
        31
    );
    let name = native.files().next().unwrap().name.clone();
    let error = invalid
        .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArchive);
    assert_eq!(error.entry_context(), Some((name.as_slice(), "decoding")));
}

#[test]
fn historical_aes_compressed_member_keeps_source_open_errors() {
    let directory = scratch::case("historical-aes-source-open");
    let path = directory.join(format!("winrar-aes-{}.rar", std::process::id()));
    std::fs::write(
        &path,
        include_bytes!("fixtures/rar15_40/encrypted/per_file_rar300_password.rar"),
    )
    .unwrap();
    let archive = Archive::open(&path).unwrap();
    let native = archive.as_rar15_40().unwrap();
    let file = native.files().next().unwrap();
    assert_eq!(file.unp_ver, 29);
    assert!(file.is_encrypted() && !file.is_stored());
    let name = file.name.clone();
    std::fs::remove_file(&path).unwrap();
    let error = archive
        .with(|_| ReadOptions::new().password(b"password"))
        .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
    assert_eq!(
        error.entry_context().map(|(name, _)| name),
        Some(name.as_slice())
    );
}
