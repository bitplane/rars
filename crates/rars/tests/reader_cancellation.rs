#![cfg(feature = "write")]

use rars::{
    atomic64::AtomicU64, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error,
    ErrorKind, ReadCancellation,
};
use std::{
    cell::RefCell,
    io::{self, Write},
    rc::Rc,
    sync::{atomic::Ordering, Arc, OnceLock},
};

use crate::data;
use crate::scratch;
use data::half_noise;
#[cfg(feature = "encryption")]
use data::xorshift;

const FORMATS: [ArchiveVersion; 8] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar30,
    ArchiveVersion::Rar40,
    ArchiveVersion::Rar50,
    ArchiveVersion::Rar70,
];

#[test]
fn cancellation_from_the_last_directory_callback_is_not_success() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut builder = Builder::new(format);
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        for parallel in [false, true] {
            let token = ReadCancellation::new();
            let open = |_: &rars::ExtractedEntryMeta| {
                token.cancel();
                Ok(Box::new(io::sink()) as Box<dyn Write>)
            };
            let options = ArchiveReadOptions::new().with_cancellation(&token);
            let result = if parallel {
                archive.extract_to_parallel_buffered_with_options(options, open)
            } else {
                archive.extract_to_with_options(options, open)
            };
            assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn compressed_encrypted_splits_keep_cancellation_ahead_of_checksum_diagnostics() {
    let noise = xorshift(4096, 0x1234_5678);
    let data = noise.repeat(3);
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(format)
            .password(Some(b"secret".to_vec()))
            .volume_size(Some(512));
        builder
            .add_bytes(b"split".to_vec(), data.clone(), None, None)
            .unwrap();
        let mut volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert!(volumes.len() > 1);
        for cancel in [false, true] {
            for buffered in [u64::MAX, 0] {
                // Buffered extraction verifies before publication. Corrupt only
                // the streaming case, where the sink cancellation precedes CRC.
                if cancel && buffered == 0 {
                    match volumes.last_mut().unwrap() {
                        rars::ParsedFile::Rar15To40(a) => {
                            for block in &mut a.blocks {
                                if let rars::rar15_40::Block::File(f) = block {
                                    assert!(!f.is_stored());
                                    f.file_crc ^= 1;
                                }
                            }
                        }
                        rars::ParsedFile::Rar50Plus(a) => {
                            for block in &mut a.blocks {
                                if let rars::rar50::Block::File(f) = block {
                                    assert!(!f.is_stored());
                                    f.data_crc32 = Some(0);
                                    f.hash = None;
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                let token = ReadCancellation::new();
                let bytes = Rc::new(RefCell::new(Vec::new()));
                let result = rars::extract_volumes_to_with_options(
                    &volumes,
                    ArchiveReadOptions::with_password(b"secret")
                        .with_cancellation(&token)
                        .with_max_rar50_buffered_member_bytes(buffered),
                    |_| {
                        Ok(Box::new(Sink {
                            bytes: bytes.clone(),
                            cancel: cancel.then(|| token.clone()),
                            fail: false,
                        }))
                    },
                );
                if cancel {
                    assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
                    assert!((1..=17).contains(&bytes.borrow().len()));
                } else {
                    result.unwrap();
                    assert_eq!(*bytes.borrow(), data);
                }
            }
        }
    }
}

struct Sink {
    bytes: Rc<RefCell<Vec<u8>>>,
    cancel: Option<ReadCancellation>,
    fail: bool,
}
impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(token) = &self.cancel {
            token.cancel();
        }
        if self.fail {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // A short write must return to a cancellation checkpoint, even in
        // buffered parallel publication and after legacy codec I/O adapters.
        let n = bytes.len().min(17);
        self.bytes.borrow_mut().extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Rereads {
    volume: io::Cursor<Vec<u8>>,
    furthest: u64,
    // Not set while the volumes are opened, which reads them through.
    reread: Arc<OnceLock<AtomicU64>>,
    cancel_on_reread: Option<ReadCancellation>,
}
impl io::Read for Rereads {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let start = self.volume.position();
        let read = self.volume.read(buffer)?;
        if let Some(reread) = self.reread.get() {
            let end = start + read as u64;
            let again = end.min(self.furthest).saturating_sub(start);
            reread.fetch_add(again, Ordering::Relaxed);
            self.furthest = self.furthest.max(end);
            if let (true, Some(token)) = (again > 0, &self.cancel_on_reread) {
                token.cancel();
            }
        }
        Ok(read)
    }
}
impl io::Seek for Rereads {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.volume.seek(to)
    }
}

const SPLIT_VOLUME: usize = 64 * 1024;

fn split_volumes(format: ArchiveVersion, store: bool, damaged: bool) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(format)
        .store(store)
        .volume_size(Some(SPLIT_VOLUME));
    let data = half_noise(20 * SPLIT_VOLUME, 0x1234_5678, b"text ");
    builder
        .add_bytes(b"split".to_vec(), data, None, None)
        .unwrap();
    let mut volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 8);
    if damaged {
        let last = volumes.last_mut().unwrap();
        let end = match ArchiveReader::read(last).unwrap() {
            rars::ParsedFile::Rar15To40(a) => a.files().next().unwrap().packed_range.end,
            rars::ParsedFile::Rar50Plus(a) => a.files().next().unwrap().block.data_range.end,
            _ => unreachable!(),
        };
        last[end - 100] ^= 1;
    }
    volumes
}

fn rereads(
    volumes: Vec<Vec<u8>>,
    token: &ReadCancellation,
    cancel_on_reread: bool,
    open: impl FnMut(&rars::ExtractedEntryMeta) -> rars::Result<Box<dyn Write>>,
) -> (Error, u64) {
    let reread = Arc::new(OnceLock::new());
    let volumes: Vec<_> = volumes
        .into_iter()
        .map(|volume| {
            ArchiveReader::read_reader(Rereads {
                volume: io::Cursor::new(volume),
                furthest: 0,
                reread: Arc::clone(&reread),
                cancel_on_reread: cancel_on_reread.then(|| token.clone()),
            })
            .unwrap()
        })
        .collect();
    let reread = reread.get_or_init(|| AtomicU64::new(0));
    let options = ArchiveReadOptions::new().with_cancellation(token);
    let error = rars::extract_volumes_to_with_options(&volumes, options, open).unwrap_err();
    (error, reread.load(Ordering::Relaxed))
}

#[test]
fn cancelling_a_split_member_reads_nothing_again_to_explain_it() {
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for store in [false, true] {
            let token = ReadCancellation::new();
            let (error, again) =
                rereads(split_volumes(format, store, false), &token, false, |_| {
                    Ok(Box::new(Sink {
                        bytes: Rc::default(),
                        cancel: Some(token.clone()),
                        fail: false,
                    }))
                });
            assert_eq!(error.kind(), ErrorKind::Cancelled);
            assert_eq!(again, 0, "{format:?} stored={store}");
        }
    }
}

#[test]
fn cancelling_stops_the_search_for_a_damaged_volume() {
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for store in [false, true] {
            let case = format!("{format:?} stored={store}");
            let volumes = split_volumes(format, store, true);
            let whole = (volumes.len() - 1) * (SPLIT_VOLUME - 1024);
            let token = ReadCancellation::new();
            let sink = |_: &rars::ExtractedEntryMeta| Ok(Box::new(io::sink()) as Box<dyn Write>);
            let (error, again) = rereads(volumes.clone(), &token, false, sink);
            assert_ne!(error.kind(), ErrorKind::Cancelled, "{case}");
            assert!(again > whole as u64, "{case}: {again}");

            let (error, again) = rereads(volumes, &token, true, sink);
            assert_eq!(error.kind(), ErrorKind::Cancelled, "{case}");
            assert!(again < SPLIT_VOLUME as u64, "{case}: {again}");
        }
    }
}

#[test]
fn cancelling_the_last_write_of_a_salvaged_member_ends_it_as_cancelled() {
    struct Cancels(Option<ReadCancellation>);
    impl Write for Cancels {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(token) = &self.0 {
                token.cancel();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut builder = Builder::new(ArchiveVersion::Rar50).volume_size(Some(2048));
    let data = half_noise(20_000, 0x1234_5678, b"text ");
    builder
        .add_bytes(b"split".to_vec(), data, None, None)
        .unwrap();
    let mut volumes: Vec<_> = builder
        .build_volumes(None)
        .unwrap()
        .into_iter()
        .map(|volume| ArchiveReader::read_owned(volume).unwrap())
        .collect();
    for volume in &mut volumes {
        let rars::ParsedFile::Rar50Plus(volume) = volume else {
            unreachable!();
        };
        for block in &mut volume.blocks {
            if let rars::rar50::Block::File(file) = block {
                file.data_crc32 = file.data_crc32.map(|crc| crc ^ 1);
            }
        }
    }
    let token = ReadCancellation::new();
    let options = ArchiveReadOptions::new()
        .with_salvage(true)
        .with_cancellation(&token);
    for (cancel, kind) in [
        (None, ErrorKind::ChecksumMismatch),
        (Some(&token), ErrorKind::Cancelled),
    ] {
        let error = rars::extract_volumes_to_with_options(&volumes, options, |_| {
            Ok(Box::new(Cancels(cancel.cloned())))
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind, "{error}");
    }
}

#[test]
fn precancelled_parsing_precedes_signature_checks_and_path_opens() {
    let token = ReadCancellation::new();
    token.clone().cancel();
    let options = ArchiveReadOptions::new().with_cancellation(&token);
    let path = scratch::case("cancelled-reader").join("missing.rar");
    let results = [
        ArchiveReader::read_with_options(b"", options).map(|_| ()),
        ArchiveReader::read_owned_with_options(vec![], options).map(|_| ()),
        ArchiveReader::read_path_with_options(&path, options).map(|_| ()),
        rars::rar13::Archive::parse_with_options(b"", options).map(|_| ()),
        rars::rar13::Archive::parse_owned_with_options(vec![], options).map(|_| ()),
        rars::rar13::Archive::parse_path_with_options(&path, options).map(|_| ()),
        rars::rar15_40::Archive::parse_with_options(b"", options).map(|_| ()),
        rars::rar15_40::Archive::parse_owned_with_options(vec![], options).map(|_| ()),
        rars::rar15_40::Archive::parse_path_with_options(&path, options).map(|_| ()),
        rars::rar50::Archive::parse_with_options(b"", options).map(|_| ()),
        rars::rar50::Archive::parse_owned_with_options(vec![], options).map(|_| ()),
        rars::rar50::Archive::parse_path_with_options(&path, options).map(|_| ()),
    ];
    for result in results {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
    }
}

#[test]
fn extraction_observes_callbacks_without_retaining_parse_policy() {
    for format in FORMATS {
        for stored in [true, false] {
            let mut builder = Builder::new(format).store(stored);
            for name in [b"first".as_slice(), b"second"] {
                builder
                    .add_bytes(name.to_vec(), vec![42; 8192], None, None)
                    .unwrap();
            }
            let parse_token = ReadCancellation::new();
            let archive = ArchiveReader::read_owned_with_options(
                builder.to_bytes().unwrap(),
                ArchiveReadOptions::new().with_cancellation(&parse_token),
            )
            .unwrap();
            parse_token.cancel();
            for parallel in [false, true] {
                for buffered in [0, u64::MAX] {
                    // None, active token, pre-cancelled, open callback, short
                    // output callback, real open failure, real sink failure.
                    for mode in 0..7 {
                        let token = ReadCancellation::new();
                        if mode == 2 {
                            token.cancel();
                        }
                        let mut options = ArchiveReadOptions::new()
                            .with_max_rar50_buffered_member_bytes(buffered);
                        if mode != 0 {
                            options = options.with_cancellation(&token);
                        }
                        let bytes = Rc::new(RefCell::new(Vec::new()));
                        let mut opened = 0;
                        let open = |_: &rars::ExtractedEntryMeta| {
                            opened += 1;
                            if mode == 3 || mode == 5 {
                                token.cancel();
                            }
                            if mode == 5 {
                                return Err(Error::from(io::Error::from(
                                    io::ErrorKind::PermissionDenied,
                                )));
                            }
                            Ok(Box::new(Sink {
                                bytes: bytes.clone(),
                                cancel: (mode == 4 || mode == 6).then(|| token.clone()),
                                fail: mode == 6,
                            }) as Box<dyn Write>)
                        };
                        let result = if parallel {
                            archive.extract_to_parallel_buffered_with_options(options, open)
                        } else {
                            archive.extract_to_with_options(options, open)
                        };
                        match mode {
                            0 | 1 => {
                                result.unwrap();
                                assert_eq!(*bytes.borrow(), vec![42; 16384]);
                                assert_eq!(opened, 2);
                            }
                            2..=4 => {
                                assert_eq!(
                                    result.unwrap_err().kind(),
                                    ErrorKind::Cancelled,
                                    "{format:?}, mode {mode}"
                                );
                                assert_eq!(opened, usize::from(mode != 2));
                                if mode == 4 {
                                    assert!((1..=17).contains(&bytes.borrow().len()));
                                } else {
                                    assert!(bytes.borrow().is_empty());
                                }
                            }
                            _ => {
                                let err = result.unwrap_err();
                                if mode == 5 {
                                    assert!(
                                        matches!(err.root_cause(), Error::Io(e) if e.kind == io::ErrorKind::PermissionDenied)
                                    );
                                } else {
                                    // Older codecs already map sink errors to codec errors.
                                    // Cancellation must not change that existing failure.
                                    let open = |_: &rars::ExtractedEntryMeta| {
                                        Ok(Box::new(Sink {
                                            bytes: Rc::default(),
                                            cancel: None,
                                            fail: true,
                                        })
                                            as Box<dyn Write>)
                                    };
                                    let options = ArchiveReadOptions::new()
                                        .with_max_rar50_buffered_member_bytes(buffered);
                                    let baseline = if parallel {
                                        archive.extract_to_parallel_buffered_with_options(
                                            options, open,
                                        )
                                    } else {
                                        archive.extract_to_with_options(options, open)
                                    }
                                    .unwrap_err();
                                    assert_eq!(
                                        format!("{:?}", err.root_cause()),
                                        format!("{:?}", baseline.root_cause())
                                    );
                                    assert_ne!(err.kind(), ErrorKind::Cancelled);
                                }
                                assert_eq!(opened, 1);
                                assert!(bytes.borrow().is_empty());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn cancellation_stops_solid_history_and_encrypted_split_extraction() {
    for format in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut b = Builder::new(format).solid(true);
        for name in [b"discarded".as_slice(), b"wanted"] {
            b.add_bytes(name.to_vec(), vec![42; 8192], None, None)
                .unwrap();
        }
        let a = ArchiveReader::read_owned(b.to_bytes().unwrap()).unwrap();
        let token = ReadCancellation::new();
        let mut opened = 0;
        let err = a
            .extract_to_with_options(ArchiveReadOptions::new().with_cancellation(&token), |_| {
                opened += 1;
                Ok(Box::new(Sink {
                    bytes: Rc::default(),
                    cancel: Some(token.clone()),
                    fail: false,
                }))
            })
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Cancelled);
        assert_eq!(opened, 1);
    }
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut b = Builder::new(format)
            .store(true)
            .volume_size(Some(512))
            .password((format != ArchiveVersion::Rar14).then(|| b"secret".to_vec()));
        b.add_bytes(b"split".to_vec(), vec![42; 2048], None, None)
            .unwrap();
        let volumes: Vec<_> = b
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert!(volumes.len() > 1);
        for cancel in [false, true] {
            let token = ReadCancellation::new();
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let result = rars::extract_volumes_to_with_options(
                &volumes,
                ArchiveReadOptions::with_password(b"secret").with_cancellation(&token),
                |_| {
                    Ok(Box::new(Sink {
                        bytes: bytes.clone(),
                        cancel: cancel.then(|| token.clone()),
                        fail: false,
                    }))
                },
            );
            if cancel {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::Cancelled);
                assert!((1..=17).contains(&bytes.borrow().len()));
            } else {
                result.unwrap();
                assert_eq!(*bytes.borrow(), vec![42; 2048]);
            }
        }
    }
}
