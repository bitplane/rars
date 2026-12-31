#![cfg(feature = "write")]

use rars::{ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error, ParsedFile};
use std::{cell::RefCell, io, io::Write, rc::Rc};

const VERSIONS: [ArchiveVersion; 7] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar30,
    ArchiveVersion::Rar40,
    ArchiveVersion::Rar50,
];

struct Capture {
    bytes: Rc<RefCell<Vec<u8>>>,
    remaining: usize,
}

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let count = bytes.len().min(self.remaining);
        self.bytes.borrow_mut().extend_from_slice(&bytes[..count]);
        self.remaining -= count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn archive(version: ArchiveVersion, stored: bool) -> ParsedFile {
    let mut builder = Builder::new(version).store(stored);
    for (name, data) in [
        (b"first".as_slice(), b"earlier output".to_vec()),
        (b"failing", vec![42; 4096]),
        (b"later", b"must not be opened".to_vec()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
}

fn corrupt_second_checksum(archive: &mut ParsedFile) {
    match archive {
        ParsedFile::Rar13(a) => a.entries[1].header.file_crc ^= 1,
        ParsedFile::Rar15To40(a) => {
            for block in &mut a.blocks {
                if let rars::rar15_40::Block::File(file) = block {
                    if file.name == b"failing" {
                        file.file_crc ^= 1;
                    }
                }
            }
        }
        ParsedFile::Rar50Plus(a) => {
            for block in &mut a.blocks {
                if let rars::rar50::Block::File(file) = block {
                    if file.name == b"failing" {
                        file.hash = None;
                        file.data_crc32 = Some(file.data_crc32.unwrap() ^ 1);
                    }
                }
            }
        }
        _ => unreachable!(),
    }
}

#[test]
fn integrity_failure_can_leave_the_entire_unverified_member_written() {
    for version in VERSIONS {
        for stored in [true, false] {
            let mut archive = archive(version, stored);
            corrupt_second_checksum(&mut archive);
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let mut opened = Vec::new();
            let error = archive
                .extract_to_with_options(
                    ArchiveReadOptions::new().with_max_rar50_buffered_member_bytes(0),
                    |meta| {
                        opened.push(meta.name.clone());
                        Ok(Box::new(Capture {
                            bytes: bytes.clone(),
                            remaining: usize::MAX,
                        }))
                    },
                )
                .unwrap_err();
            assert_eq!(error.entry_context().unwrap().0, b"failing");
            assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
            assert_eq!(opened, [b"first".to_vec(), b"failing".to_vec()]);
            let mut expected = b"earlier output".to_vec();
            expected.extend_from_slice(&[42; 4096]);
            assert_eq!(*bytes.borrow(), expected, "{version:?}, stored={stored}");
        }
    }
}

#[test]
fn sink_failure_keeps_the_accepted_prefix_and_stops_later_members() {
    for version in VERSIONS {
        for stored in [true, false] {
            let archive = archive(version, stored);
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let mut opened = Vec::new();
            let error = archive
                .extract_to_with_options(
                    ArchiveReadOptions::new().with_max_rar50_buffered_member_bytes(0),
                    |meta| {
                        opened.push(meta.name.clone());
                        Ok(Box::new(Capture {
                            bytes: bytes.clone(),
                            remaining: if meta.name == b"failing" {
                                17
                            } else {
                                usize::MAX
                            },
                        }))
                    },
                )
                .unwrap_err();
            assert!(
                matches!(error.root_cause(), Error::Io(e)
                if e.kind == io::ErrorKind::PermissionDenied),
                "{version:?}, stored={stored}: {error:?}"
            );
            assert_eq!(error.entry_context().unwrap().0, b"failing");
            assert_eq!(opened, [b"first".to_vec(), b"failing".to_vec()]);
            let mut expected = b"earlier output".to_vec();
            expected.extend_from_slice(&[42; 17]);
            assert_eq!(*bytes.borrow(), expected, "{version:?}, stored={stored}");
        }
    }
}

#[test]
fn default_rar5_limit_streams_unverified_bytes_only_above_16_mib() {
    const LIMIT: usize = 16 * 1024 * 1024;
    for (size, streamed) in [(LIMIT, false), (LIMIT + 1, true)] {
        let data: Vec<u8> = (0..size).map(|at| b'a' + (at % 7) as u8).collect();
        let mut builder = Builder::new(ArchiveVersion::Rar50).compression_level(Some(1));
        builder
            .add_bytes(b"failing".to_vec(), data, None, None)
            .unwrap();
        let mut archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        corrupt_second_checksum(&mut archive);
        let bytes = Rc::new(RefCell::new(Vec::new()));
        let error = archive
            .extract_to_with_options(ArchiveReadOptions::new(), |_| {
                Ok(Box::new(Capture {
                    bytes: bytes.clone(),
                    remaining: usize::MAX,
                }))
            })
            .unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::ChecksumMismatch);
        assert_eq!(
            bytes.borrow().len(),
            if streamed { size } else { 0 },
            "size={size}"
        );
    }
}

struct FailingFlush {
    flushes: Rc<RefCell<Vec<Vec<u8>>>>,
    name: Vec<u8>,
}

impl Write for FailingFlush {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes.borrow_mut().push(self.name.clone());
        if self.name == b"failing" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

#[test]
fn a_verified_member_whose_flush_fails_stops_the_solid_chain_in_every_family() {
    for version in VERSIONS {
        let mut builder = Builder::new(version).solid(true);
        for (name, data) in [
            (b"first".as_slice(), b"earlier output ".repeat(64)),
            (b"failing", b"failing output ".repeat(64)),
            (b"later", b"must not be opened".to_vec()),
        ] {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        }
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        let flushes = Rc::new(RefCell::new(Vec::new()));
        let error = archive
            .extract_to_with_options(ArchiveReadOptions::new(), |meta| {
                Ok(Box::new(FailingFlush {
                    flushes: flushes.clone(),
                    name: meta.name.clone(),
                }))
            })
            .unwrap_err();
        assert!(
            matches!(error.root_cause(), Error::Io(e) if e.kind == io::ErrorKind::PermissionDenied),
            "{version:?}: {error:?}"
        );
        assert_eq!(
            error.entry_context().unwrap(),
            (&b"failing"[..], "extracting"),
            "{version:?}"
        );
        assert_eq!(
            *flushes.borrow(),
            [b"first".to_vec(), b"failing".to_vec()],
            "{version:?}"
        );
    }
}
