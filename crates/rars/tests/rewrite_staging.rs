#![cfg(feature = "write")]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use rars::atomic64::AtomicU64;
use rars::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error, ErrorKind,
    ExtractionDecision, RewriteStaging,
};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::{atomic::Ordering, Arc};

use crate::data;
use crate::scratch;
use crate::sinks;
use data::xorshift;
use sinks::SyncCapture;

#[test]
fn staging_finished_events_require_verified_payloads() {
    use rars::{WriteOperation, WriteProgressEvent};
    use std::sync::Mutex;
    let root = scratch::case("rewrite-progress-integrity");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"first".to_vec(), b"first payload".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"fault".to_vec(), b"fault payload".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let offset = bytes
        .windows(13)
        .position(|bytes| bytes == b"fault payload")
        .unwrap();
    bytes[offset] ^= 1;
    let archive = ArchiveReader::read_owned(bytes).unwrap();
    let finished = Arc::new(Mutex::new(Vec::new()));
    let recorded = finished.clone();
    let progress = Arc::new(move |event: WriteProgressEvent<'_>| match event {
        WriteProgressEvent::EntryFinished {
            operation: WriteOperation::Staging,
            name,
            ..
        } => {
            recorded.lock().unwrap().push(name.to_vec());
        }
        WriteProgressEvent::OperationFinished {
            operation: WriteOperation::Staging,
            ..
        } => {
            panic!("failed staging must not finish");
        }
        _ => {}
    });
    let error = archive
        .stage_rewrite_sources_with_progress(
            &[0, 1],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 26,
            },
            Some(progress),
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
    assert_eq!(*finished.lock().unwrap(), vec![b"first".to_vec()]);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn staging_finishes_selected_member_before_a_trailing_archive_member() {
    use rars::{WriteOperation, WriteProgressEvent};
    use std::sync::Mutex;

    let root = scratch::case("rewrite-progress-trailing");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for name in [b"selected".as_slice(), b"trailing".as_slice()] {
        builder
            .add_bytes(name.to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
    }
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorded = events.clone();
    let progress = Arc::new(move |event: WriteProgressEvent<'_>| match event {
        WriteProgressEvent::EntryFinished {
            operation: WriteOperation::Staging,
            name,
            ..
        } => recorded.lock().unwrap().push(name.to_vec()),
        WriteProgressEvent::OperationFinished {
            operation: WriteOperation::Staging,
            ..
        } => recorded.lock().unwrap().push(b"finished".to_vec()),
        _ => {}
    });
    let sources = archive
        .stage_rewrite_sources_with_progress(
            &[0],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 7,
            },
            Some(progress),
        )
        .unwrap();
    assert_eq!(
        &*events.lock().unwrap(),
        &[b"selected".to_vec(), b"finished".to_vec()]
    );
    assert_eq!(sources.len(), 1);
}

#[test]
fn staging_progress_cancellation_prevents_source_creation() {
    use rars::{WriteProgress, WriteProgressEvent};
    use std::sync::atomic::AtomicBool;

    struct CancelAtStart {
        cancelled: AtomicBool,
        cancel_on_report: bool,
    }
    impl WriteProgress for CancelAtStart {
        fn report(&self, _: WriteProgressEvent<'_>) {
            if self.cancel_on_report {
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }
        fn is_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::SeqCst)
        }
    }

    let root = scratch::case("rewrite-progress-cancel");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: 7,
    };
    for cancel_on_report in [false, true] {
        let progress: Arc<dyn WriteProgress> = Arc::new(CancelAtStart {
            cancelled: AtomicBool::new(!cancel_on_report),
            cancel_on_report,
        });
        assert_eq!(
            archive
                .stage_rewrite_sources_with_progress(
                    &[0],
                    ArchiveReadOptions::default(),
                    &staging,
                    Some(progress),
                )
                .unwrap_err(),
            Error::Cancelled
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

struct Counted {
    data: Cursor<Vec<u8>>,
    count: Arc<AtomicU64>,
}

impl Read for Counted {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let read = self.data.read(bytes)?;
        self.count.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

impl Seek for Counted {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        self.data.seek(from)
    }
}

#[test]
fn solid_staging_reads_once_and_reopens_without_touching_archive() {
    let root = scratch::case("rewrite-once");
    for format in ArchiveVersion::ALL {
        let mut builder = Builder::new(format).solid(true);
        for index in 0..3 {
            builder
                .add_bytes(
                    format!("file{index}").into_bytes(),
                    vec![b'a' + index; 2048],
                    None,
                    None,
                )
                .unwrap();
        }
        let count = Arc::new(AtomicU64::new(0));
        let archive = ArchiveReader::read_reader(Counted {
            data: Cursor::new(builder.to_bytes().unwrap()),
            count: count.clone(),
        })
        .unwrap();
        count.store(0, Ordering::Relaxed);
        archive
            .extract_with_control(ArchiveReadOptions::default(), |_| {
                Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
            })
            .unwrap();
        let one_pass = count.swap(0, Ordering::Relaxed);
        let sources = archive
            .stage_rewrite_sources(
                &[2, 0],
                ArchiveReadOptions::default(),
                &RewriteStaging {
                    directory: root.to_path_buf(),
                    max_staged_bytes: 4096,
                },
            )
            .unwrap();
        assert_eq!(count.load(Ordering::Relaxed), one_pass, "{format}");
        for _ in 0..2 {
            for (source, expected) in sources.iter().zip(*b"ca") {
                let mut data = Vec::new();
                source.open().unwrap().read_to_end(&mut data).unwrap();
                assert_eq!(data, vec![expected; 2048]);
            }
        }
        assert_eq!(count.load(Ordering::Relaxed), one_pass);
        drop(sources);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[test]
fn sources_and_independent_readers_own_the_staged_files() {
    let root = scratch::case("rewrite-lifetime");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"abcdef".to_vec(), None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let sources = archive
        .stage_rewrite_sources(
            &[0],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 6,
            },
        )
        .unwrap();
    let clone = sources[0].clone();
    let mut a = clone.open().unwrap();
    let mut b = clone.open().unwrap();
    a.seek(SeekFrom::Start(3)).unwrap();
    drop(sources);
    drop(clone);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    let mut data = Vec::new();
    a.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"def");
    data.clear();
    b.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"abcdef");
    drop(a);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    drop(b);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_sources_require_password_and_respect_cancellation() {
    let root = scratch::case("rewrite-password");
    for format in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let mut builder = Builder::new(format)
            .store(true)
            .password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), b"secret content".to_vec(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        let staging = RewriteStaging {
            directory: root.to_path_buf(),
            max_staged_bytes: 14,
        };
        assert!(archive
            .stage_rewrite_sources(&[0], ArchiveReadOptions::default(), &staging)
            .is_err());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let options = ArchiveReadOptions::with_password(b"secret");
        let sources = archive
            .stage_rewrite_sources(&[0], options, &staging)
            .unwrap();
        let mut data = Vec::new();
        sources[0].open().unwrap().read_to_end(&mut data).unwrap();
        assert_eq!(data, b"secret content");
        drop(sources);
        let token = rars::ReadCancellation::new();
        token.cancel();
        assert_eq!(
            archive
                .stage_rewrite_sources(&[0], options.with_cancellation(&token), &staging)
                .unwrap_err(),
            Error::Cancelled
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[test]
fn admission_fails_before_io_and_indices_include_directories() {
    let root = scratch::case("rewrite-admission");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"file".to_vec(), b"abc".to_vec(), None, None)
        .unwrap();
    let count = Arc::new(AtomicU64::new(0));
    let archive = ArchiveReader::read_reader(Counted {
        data: Cursor::new(builder.to_bytes().unwrap()),
        count: count.clone(),
    })
    .unwrap();
    count.store(0, Ordering::Relaxed);
    let staging = RewriteStaging {
        directory: root.join("does-not-exist"),
        max_staged_bytes: 2,
    };
    assert!(matches!(
        archive.stage_rewrite_sources(&[1], ArchiveReadOptions::default(), &staging),
        Err(Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::RewriteStaging,
            limit: 2,
            required: 3,
            ..
        }))
    ));
    assert!(matches!(
        archive.stage_rewrite_sources(&[1, 1], ArchiveReadOptions::default(), &staging),
        Err(Error::DuplicateEntry)
    ));
    assert!(matches!(
        archive.stage_rewrite_sources(&[2], ArchiveReadOptions::default(), &staging),
        Err(Error::EntryNotFound)
    ));
    assert!(matches!(
        archive.stage_rewrite_sources(&[0], ArchiveReadOptions::default(), &staging),
        Err(Error::InvalidArgument(_))
    ));
    assert!(archive
        .stage_rewrite_sources(&[], ArchiveReadOptions::default(), &staging)
        .unwrap()
        .is_empty());
    assert_eq!(count.load(Ordering::Relaxed), 0);
    let sources = archive
        .stage_rewrite_sources(
            &[1],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 3,
            },
        )
        .unwrap();
    let mut output = Builder::new(ArchiveVersion::Rar50).store(true);
    output
        .add_source(b"renamed".to_vec(), sources[0].clone(), None, None)
        .unwrap();
    let path = root.join("output.rar");
    output.write_to_path(&path, None).unwrap();
    let rewritten = ArchiveReader::read_owned(std::fs::read(path).unwrap()).unwrap();
    assert_eq!(
        rewritten.read_member(b"renamed", None).unwrap().unwrap(),
        b"abc"
    );
}

#[test]
fn staging_rejects_redirections_and_split_volume_fragments() {
    let root = scratch::case("rewrite-special-admission");
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: 1024,
    };
    let mut link = Builder::new(ArchiveVersion::Rar50).store(true);
    link.add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(link.to_bytes().unwrap()).unwrap();
    assert!(archive.members().next().unwrap().meta.is_redirection);
    assert!(matches!(
        archive.stage_rewrite_sources(&[0], ArchiveReadOptions::default(), &staging),
        Err(Error::InvalidArgument(_))
    ));

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(512));
    builder
        .add_bytes(b"file".to_vec(), b"a split payload".repeat(64), None, None)
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() >= 2);
    for (index, bytes) in volumes.iter().take(2).enumerate() {
        let archive = ArchiveReader::read_owned(bytes.clone()).unwrap();
        let member = archive.members().next().unwrap();
        assert!(if index == 0 {
            member.meta.is_split_after
        } else {
            member.meta.is_split_before
        });
        assert!(matches!(
            archive.stage_rewrite_sources(&[0], ArchiveReadOptions::default(), &staging),
            Err(Error::InvalidArgument(_))
        ));
    }
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn solid_staging_skips_directory_and_link_between_payload_dependencies() {
    let root = scratch::case("rewrite-solid-special-dependencies");
    let mut builder = Builder::new(ArchiveVersion::Rar50).solid(true);
    builder
        .add_bytes(b"first".to_vec(), b"first payload".to_vec(), None, None)
        .unwrap();
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"first".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"last".to_vec(), b"last payload".to_vec(), None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let members: Vec<_> = archive.members().collect();
    assert!(members[1].meta.is_directory);
    assert!(members[2].meta.is_redirection);

    let sources = archive
        .stage_rewrite_sources(
            &[3],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 64,
            },
        )
        .unwrap();
    let mut data = Vec::new();
    sources[0].open().unwrap().read_to_end(&mut data).unwrap();
    assert_eq!(data, b"last payload");
    drop(sources);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn corrupt_dependencies_fail_cleanly_but_independent_omissions_are_skipped() {
    let root = scratch::case("rewrite-corruption");
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true).solid(solid);
        for name in [b"first", b"fault", b"final"] {
            builder
                .add_bytes(name.to_vec(), name.repeat(5), None, None)
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        // The last match: the member's name runs straight into its data.
        let offset = bytes
            .windows(25)
            .rposition(|bytes| bytes == b"fault".repeat(5))
            .unwrap();
        bytes[offset] ^= 1;
        let archive = ArchiveReader::read_owned(bytes).unwrap();
        let staging = RewriteStaging {
            directory: root.to_path_buf(),
            max_staged_bytes: 75,
        };
        let error = archive
            .stage_rewrite_sources(&[0, 1], ArchiveReadOptions::default(), &staging)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let prefix = archive
            .stage_rewrite_sources(&[0], ArchiveReadOptions::default(), &staging)
            .unwrap();
        drop(prefix);
        let suffix = archive.stage_rewrite_sources(&[2], ArchiveReadOptions::default(), &staging);
        if solid {
            assert_eq!(suffix.unwrap_err().kind(), ErrorKind::ChecksumMismatch);
        } else {
            drop(suffix.unwrap());
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[test]
fn incremental_legacy_sources_fit_staging_preparation_windows() {
    let run = || {
        let root = scratch::case("rewrite-incremental-legacy");
        for sizes in [[2048, 2048, 2048], [512, 2048, 1024]] {
            let mut original = Builder::new(ArchiveVersion::Rar50).store(true);
            for (index, size) in sizes.into_iter().enumerate() {
                original
                    .add_bytes(
                        format!("f{index}").into_bytes(),
                        vec![b'a' + index as u8; size],
                        None,
                        None,
                    )
                    .unwrap();
            }
            let archive = ArchiveReader::read_owned(original.to_bytes().unwrap()).unwrap();
            for format in [
                ArchiveVersion::Rar13,
                ArchiveVersion::Rar14,
                ArchiveVersion::Rar15,
                ArchiveVersion::Rar20,
                ArchiveVersion::Rar29,
                ArchiveVersion::Rar30,
                ArchiveVersion::Rar40,
            ] {
                for (store, solid, encrypted) in [
                    (true, false, false),
                    (false, false, false),
                    (false, true, false),
                    (true, false, true),
                ] {
                    if encrypted && !cfg!(feature = "encryption") {
                        continue;
                    }
                    let password = encrypted.then_some(b"secret".as_slice());
                    for max_staged_bytes in [2048, 4096] {
                        let bytes = archive.with_rewrite_sources(&[0, 1, 2], ArchiveReadOptions::default(),
                            &RewriteStaging { directory: root.to_path_buf(), max_staged_bytes }, None,
                            |sources| {
                                let mut output = Builder::new(format).store(store).solid(solid).password(password.map(<[u8]>::to_vec));
                                for (index, source) in sources.into_iter().enumerate() {
                                    output.add_source(format!("f{index}").into_bytes(), source, None, None)?;
                                }
                                output.to_bytes()
                            }).unwrap_or_else(|error| panic!("{format:?} store={store} solid={solid} encrypted={encrypted} quota={max_staged_bytes}: {error}"));
                        let output = ArchiveReader::read_owned(bytes).unwrap();
                        for (index, size) in sizes.into_iter().enumerate() {
                            assert_eq!(
                                output.read_member_at(index, password).unwrap().unwrap(),
                                vec![b'a' + index as u8; size]
                            );
                        }
                        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
                    }
                }
            }
        }
    };
    #[cfg(feature = "parallel")]
    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap()
        .install(run);
    #[cfg(not(feature = "parallel"))]
    run();
}

#[test]
fn incremental_streaming_fallback_fits_one_payload_of_staging() {
    let root = scratch::case("rewrite-incremental-stream");
    let size = 2 * 1024 * 1024;
    let mut original = Builder::new(ArchiveVersion::Rar50).store(true);
    for index in 0..3 {
        original
            .add_bytes(
                format!("f{index}").into_bytes(),
                vec![b'a' + index; size],
                None,
                None,
            )
            .unwrap();
    }
    let archive = ArchiveReader::read_owned(original.to_bytes().unwrap()).unwrap();
    let bytes = archive
        .with_rewrite_sources(
            &[0, 1, 2],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: size as u64,
            },
            None,
            |sources| {
                let mut output = Builder::new(ArchiveVersion::Rar50).compression_level(Some(1));
                for (index, source) in sources.into_iter().enumerate() {
                    output.add_source(format!("f{index}").into_bytes(), source, None, None)?;
                }
                let mut bytes = Vec::new();
                output.write_to(
                    &mut bytes,
                    &rars::WriterResources::new(70 * 1024 * 1024).with_temp_dir(&*root),
                    None,
                )?;
                Ok(bytes)
            },
        )
        .unwrap();
    let output = ArchiveReader::read_owned(bytes).unwrap();
    for index in 0..3 {
        assert_eq!(
            output.read_member_at(index, None).unwrap().unwrap(),
            vec![b'a' + index as u8; size]
        );
    }
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn incremental_rar5_sources_fit_one_staged_payload() {
    let root = scratch::case("rewrite-rar5-source-window");
    let size = 128 * 1024;
    let data = [
        vec![b'a'; size],
        Vec::new(),
        b"x".to_vec(),
        vec![b'b'; size],
    ];
    let mut original = Builder::new(ArchiveVersion::Rar50).store(true);
    for (index, bytes) in data.iter().enumerate() {
        original
            .add_bytes(format!("f{index}").into_bytes(), bytes.clone(), None, None)
            .unwrap();
    }
    let archive = ArchiveReader::read_owned(original.to_bytes().unwrap()).unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: size as u64,
    };
    let resources = rars::WriterResources::default().with_temp_dir(&*root);
    let run = || {
        for (solid, store) in [(false, false), (true, false), (false, true)] {
            let bytes = archive
                .with_rewrite_sources(
                    &[0, 1, 2, 3],
                    ArchiveReadOptions::default(),
                    &staging,
                    None,
                    |sources| {
                        let mut output = Builder::new(ArchiveVersion::Rar50)
                            .compression_level(Some(1))
                            .solid(solid)
                            .store(store);
                        for (index, source) in sources.into_iter().enumerate() {
                            output.add_source(
                                format!("f{index}").into_bytes(),
                                source,
                                None,
                                None,
                            )?;
                        }
                        let mut bytes = Vec::new();
                        output.write_to(&mut bytes, &resources, None)?;
                        Ok(bytes)
                    },
                )
                .unwrap();
            let output = ArchiveReader::read_owned(bytes).unwrap();
            for (index, expected) in data.iter().enumerate() {
                assert_eq!(
                    output.read_member_at(index, None).unwrap().as_ref(),
                    Some(expected)
                );
            }
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        }
    };
    #[cfg(feature = "parallel")]
    for threads in [1, 2, 8] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(run);
    }
    #[cfg(not(feature = "parallel"))]
    run();
}

#[test]
fn incremental_sources_for_a_volume_set_fit_one_staged_payload() {
    let root = scratch::case("rewrite-volume-set-sources");
    let data: Vec<Vec<u8>> = [512, 2048, 2048, 1024]
        .into_iter()
        .zip(1..)
        .map(|(size, seed)| xorshift(size, seed))
        .collect();
    let mut original = Builder::new(ArchiveVersion::Rar50).store(true);
    for (index, bytes) in data.iter().enumerate() {
        original
            .add_bytes(format!("f{index}").into_bytes(), bytes.clone(), None, None)
            .unwrap();
    }
    let archive = ArchiveReader::read_owned(original.to_bytes().unwrap()).unwrap();
    let run = || {
        for format in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar30,
            ArchiveVersion::Rar40,
            ArchiveVersion::Rar50,
        ] {
            for (store, solid) in [(true, false), (false, false), (false, true)] {
                for max_staged_bytes in [2048, 4096] {
                    let case =
                        format!("{format:?} store={store} solid={solid} quota={max_staged_bytes}");
                    let staging = RewriteStaging {
                        directory: root.to_path_buf(),
                        max_staged_bytes,
                    };
                    let parts = archive
                        .with_rewrite_sources(
                            &[0, 1, 2, 3],
                            ArchiveReadOptions::default(),
                            &staging,
                            None,
                            |sources| {
                                let mut output = Builder::new(format)
                                    .store(store)
                                    .solid(solid)
                                    .volume_size(Some(1500));
                                for (index, source) in sources.into_iter().enumerate() {
                                    let name = format!("f{index}").into_bytes();
                                    output.add_source(name, source, None, None)?;
                                }
                                output.build_volumes(None)
                            },
                        )
                        .unwrap_or_else(|error| panic!("{case}: {error}"));
                    assert!(parts.len() > 2, "{case}");
                    let volumes: Vec<_> = parts
                        .into_iter()
                        .map(|part| ArchiveReader::read_owned(part).unwrap())
                        .collect();
                    let written =
                        sinks::collect(|open| rars::extract_volumes_to(&volumes, None, open))
                            .unwrap();
                    for (index, (entry, bytes)) in written.iter().zip(&data).enumerate() {
                        assert_eq!(&entry.1, bytes, "{case} f{index}");
                    }
                    assert_eq!(written.len(), data.len(), "{case}");
                    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "{case}");
                }
            }
        }
    };
    #[cfg(feature = "parallel")]
    for threads in [1, 2, 8] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(run);
    }
    #[cfg(not(feature = "parallel"))]
    run();
}

#[test]
fn incremental_sources_decode_once_and_join_on_early_failure_or_panic() {
    let root = scratch::case("rewrite-incremental-once");
    let mut builder = Builder::new(ArchiveVersion::Rar50).solid(true);
    for index in 0..3 {
        builder
            .add_bytes(
                format!("f{index}").into_bytes(),
                vec![b'a' + index; 2048],
                None,
                None,
            )
            .unwrap();
    }
    let count = Arc::new(AtomicU64::new(0));
    let archive = ArchiveReader::read_reader(Counted {
        data: Cursor::new(builder.to_bytes().unwrap()),
        count: count.clone(),
    })
    .unwrap();
    count.store(0, Ordering::Relaxed);
    archive
        .extract_with_control(ArchiveReadOptions::default(), |_| {
            Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
        })
        .unwrap();
    let one_pass = count.swap(0, Ordering::Relaxed);
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: 4096,
    };
    archive
        .with_rewrite_sources(
            &[2, 0],
            ArchiveReadOptions::default(),
            &staging,
            None,
            |sources| {
                // Out-of-order requests retain required earlier payloads without replaying decoding.
                for _ in 0..2 {
                    for (source, byte) in sources.iter().zip(*b"ca") {
                        let mut bytes = Vec::new();
                        source.open()?.read_to_end(&mut bytes)?;
                        assert_eq!(bytes, vec![byte; 2048]);
                    }
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), one_pass);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    let token = rars::ReadCancellation::new();
    let result: rars::Result<()> = archive.with_rewrite_sources(
        &[0, 2],
        ArchiveReadOptions::default().with_cancellation(&token),
        &staging,
        None,
        |sources| {
            let _reader = sources[0].open()?;
            Err(Error::InvalidArgument("writer stopped"))
        },
    );
    assert!(matches!(
        result,
        Err(Error::InvalidArgument("writer stopped"))
    ));
    assert!(!token.is_cancelled());
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: rars::Result<()> = archive.with_rewrite_sources(
            &[0, 2],
            ArchiveReadOptions::default(),
            &staging,
            None,
            |sources| {
                let _reader = sources[0].open()?;
                panic!("writer panic");
            },
        );
    }));
    assert!(panic.is_err());
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn incremental_decoder_callback_panic_wakes_the_consumer() {
    let root = scratch::case("rewrite-decoder-panic");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let error = archive
        .with_rewrite_sources(
            &[0],
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 7,
            },
            Some(Arc::new(|_: rars::WriteProgressEvent<'_>| {
                panic!("decoder callback")
            })),
            |sources| {
                sources[0].open()?;
                Ok(())
            },
        )
        .unwrap_err();
    assert_eq!(
        error,
        Error::WriterFailure("rewrite decoder thread panicked")
    );
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn incremental_rewrites_match_eager_staging_bytes() {
    let root = scratch::case("rewrite-incremental-bytes");
    let mut input = Builder::new(ArchiveVersion::Rar50).store(true);
    input
        .add_bytes(
            b"a".to_vec(),
            b"compressible text\n".repeat(1000),
            None,
            None,
        )
        .unwrap();
    input
        .add_bytes(b"b".to_vec(), b"small".to_vec(), None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(input.to_bytes().unwrap()).unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: 20000,
    };
    for format in [
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for solid in [false, true] {
            let encode = |sources: Vec<rars::EntrySource>| {
                let mut builder = Builder::new(format).solid(solid).compression_level(Some(1));
                for (index, source) in sources.into_iter().enumerate() {
                    builder.add_source(format!("f{index}").into_bytes(), source, None, None)?;
                }
                builder.to_bytes()
            };
            let eager = encode(
                archive
                    .stage_rewrite_sources(&[0, 1], ArchiveReadOptions::default(), &staging)
                    .unwrap(),
            )
            .unwrap();
            let incremental = archive
                .with_rewrite_sources(
                    &[0, 1],
                    ArchiveReadOptions::default(),
                    &staging,
                    None,
                    encode,
                )
                .unwrap();
            assert_eq!(incremental, eager, "{format:?}, solid={solid}");
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        }
    }
}

fn stage_from_set(
    first: &rars::ParsedFile,
    later: &[rars::ParsedFile],
    indices: &[usize],
) -> Vec<Vec<u8>> {
    let root = scratch::case("rewrite-volume-set");
    first
        .with_rewrite_sources_from_volumes(
            later,
            indices,
            ArchiveReadOptions::default(),
            &RewriteStaging {
                directory: root.to_path_buf(),
                max_staged_bytes: 1 << 24,
            },
            None,
            |sources| {
                sources
                    .iter()
                    .map(|source| {
                        let mut data = Vec::new();
                        source.open()?.read_to_end(&mut data)?;
                        Ok(data)
                    })
                    .collect::<rars::Result<Vec<_>>>()
            },
        )
        .unwrap()
}

#[test]
fn volume_set_staging_follows_split_members_into_later_volumes() {
    let large = xorshift(20_000, 0x9e37_79b9);
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .solid(solid)
            .volume_size(Some(8192));
        builder
            .add_bytes(b"first".to_vec(), b"first payload".to_vec(), None, None)
            .unwrap();
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"large".to_vec(), large.clone(), None, None)
            .unwrap();
        builder
            .add_bytes(b"last".to_vec(), b"last payload".to_vec(), None, None)
            .unwrap();
        let mut volumes = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap());
        let first = volumes.next().unwrap();
        let later: Vec<_> = volumes.collect();
        assert!(later.len() >= 2);

        let members = first.volume_set_members(&later).unwrap();
        let names: Vec<_> = members.iter().map(|m| m.member.meta.name.clone()).collect();
        assert_eq!(names, [&b"first"[..], b"dir", b"large", b"last"]);
        assert_eq!(members[2].member.meta.unpacked_size, large.len() as u64);
        assert_eq!(members[3].volume_index, later.len());

        let staged = stage_from_set(&first, &later, &[3, 0, 2]);
        assert_eq!(
            staged,
            [
                b"last payload".to_vec(),
                b"first payload".to_vec(),
                large.clone()
            ],
            "solid={solid}"
        );

        let missing = first.volume_set_members(&later[..later.len() - 1]);
        assert_eq!(*missing.unwrap_err().root_cause(), Error::MissingVolume);
    }
}

#[test]
fn volume_set_staging_passes_over_a_damaged_member_that_is_not_wanted() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(8192));
    for (name, data) in [
        (&b"damaged"[..], b"damaged payload".to_vec()),
        (b"large", xorshift(20_000, 5)),
        (b"last", b"last payload".to_vec()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    let at = volumes[0]
        .windows(15)
        .position(|bytes| bytes == b"damaged payload")
        .unwrap();
    volumes[0][at] ^= 1;
    let mut volumes = volumes
        .into_iter()
        .map(|bytes| ArchiveReader::read_owned(bytes).unwrap());
    let first = volumes.next().unwrap();
    let later: Vec<_> = volumes.collect();
    assert_eq!(
        stage_from_set(&first, &later, &[1, 2]),
        [xorshift(20_000, 5), b"last payload".to_vec()]
    );
}

/// A set of `first`, `large` and `last`, with `large` split over it and damaged in volume 2.
fn damaged_set(version: ArchiveVersion, solid: bool) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version).solid(solid).volume_size(Some(8192));
    for (name, data) in [
        (&b"first"[..], b"first payload".to_vec()),
        (b"large", xorshift(20_000, 5)),
        (b"last", b"last payload".to_vec()),
    ] {
        builder
            .add_bytes(name.to_vec(), data, None, Some(0o100644))
            .unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 2);
    volumes[1][4096] ^= 1;
    volumes
}

/// Rewrites a set to one RAR 5 archive at `output`, without the member named `dropped`.
fn rewrite_set(volumes: &[Vec<u8>], dropped: &[u8], output: &std::path::Path) -> rars::Result<()> {
    let root = scratch::case("rewrite-set-without");
    let options = ArchiveReadOptions::default();
    let volumes: Vec<_> = volumes
        .iter()
        .map(|bytes| ArchiveReader::read_owned(bytes.clone()).unwrap())
        .collect();
    let (first, later) = volumes.split_first().unwrap();
    let (mut builder, mut payloads) = first.rewrite_builder(later, options, false)?;
    let ids: Vec<_> = builder
        .member_ids()
        .zip(builder.names())
        .filter(|&(_, name)| name == dropped)
        .map(|(id, _)| id)
        .collect();
    builder.remove_by_ids(&ids)?;
    payloads.retain(|payload| !ids.contains(&payload.id));
    first.with_rewrite_payloads(
        later,
        &payloads,
        options,
        &RewriteStaging {
            directory: root.to_path_buf(),
            max_staged_bytes: u64::MAX,
        },
        None,
        &mut builder,
        |builder| builder.write_to_path(output, None),
    )
}

#[test]
fn a_damaged_split_member_that_is_not_wanted_is_passed_over() {
    let root = scratch::case("rewrite-damaged-split");
    let output = root.join("out.rar");
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut volumes = damaged_set(version, false);
        let link = version == ArchiveVersion::Rar29;
        if link {
            // Conversion reads the links before it knows what is wanted.
            edit_legacy_header(volumes.last_mut().unwrap(), b"last", |header| {
                header[28..32].copy_from_slice(&0o120777u32.to_le_bytes());
            });
        }
        rewrite_set(&volumes, b"large", &output).unwrap();
        let written = ArchiveReader::read_path(&output).unwrap();
        let names: Vec<_> = written.members().map(|m| m.meta.name.clone()).collect();
        assert_eq!(names, [&b"first"[..], b"last"], "{version}");
        assert_eq!(
            written.read_member(b"first", None).unwrap().unwrap(),
            b"first payload"
        );
        if link {
            let last = written.members().nth(1).unwrap();
            let target = &last.supported_redirection().unwrap().target_name;
            assert_eq!(target, b"last payload");
        } else {
            let last = written.read_member(b"last", None).unwrap().unwrap();
            assert_eq!(last, b"last payload", "{version}");
        }

        let volumes: Vec<_> = volumes
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert_eq!(
            rars::read_volume_members_at(&volumes, &[2, 0], None).unwrap(),
            [
                Some(b"last payload".to_vec()),
                Some(b"first payload".to_vec())
            ],
            "{version}"
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_split_member_that_is_not_wanted_needs_no_password() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).volume_size(Some(8192));
        for (name, data) in [
            (&b"locked"[..], xorshift(20_000, 5)),
            (b"open", b"open payload".to_vec()),
        ] {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        }
        builder
            .set_entry_encryption(b"locked", Some(b"password".to_vec()), None)
            .unwrap();
        let volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert_eq!(
            rars::read_volume_members_at(&volumes, &[1], None).unwrap(),
            [Some(b"open payload".to_vec())],
            "{version}"
        );
        let error = rars::read_volume_members_at(&volumes, &[0], None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PasswordRequired, "{version}");
    }
}

/// Three volumes of one whole member each, so no split shows that one is missing.
fn set_without_splits(version: ArchiveVersion) -> Vec<Vec<u8>> {
    (7900..8192)
        .find_map(|len| {
            let mut builder = Builder::new(version).store(true).volume_size(Some(8192));
            for name in [b"a", b"b", b"c"] {
                builder
                    .add_bytes(name.to_vec(), xorshift(len, 7), None, None)
                    .unwrap();
            }
            let volumes = builder.build_volumes(None).unwrap();
            let whole = volumes.len() == 3
                && volumes.iter().all(|bytes| {
                    let volume = ArchiveReader::read_owned(bytes.clone()).unwrap();
                    let members: Vec<_> = volume.members().collect();
                    matches!(&members[..], [member]
                        if !member.meta.is_split_before && !member.meta.is_split_after)
                });
            whole.then_some(volumes)
        })
        .expect("a size that fills a volume")
}

#[test]
fn a_damaged_set_is_rewritten_whole_or_not_at_all() {
    let root = scratch::case("rewrite-damaged-set");
    let output = root.join("out.rar");
    let refused = |volumes: &[Vec<u8>], dropped: &[u8], case: &str| {
        std::fs::write(&output, b"as it was").unwrap();
        let error = rewrite_set(volumes, dropped, &output).unwrap_err();
        assert_eq!(std::fs::read(&output).unwrap(), b"as it was", "{case}");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1, "{case}");
        error
    };
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for (solid, dropped) in [(false, &b"first"[..]), (true, b"first"), (true, b"large")] {
            let case = format!(
                "{version}, solid={solid}, dropped {}",
                dropped.escape_ascii()
            );
            let volumes = damaged_set(version, solid);
            let error = refused(&volumes, dropped, &case);
            assert_eq!(error.kind(), ErrorKind::ChecksumMismatch, "{case}: {error}");
            assert_eq!(error.volume_index(), Some(1), "{case}: {error}");
            assert!(error.to_string().contains("'large'"), "{case}: {error}");

            let error = refused(&volumes[..volumes.len() - 1], dropped, &case);
            assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
            assert_eq!(error.volume_index(), Some(volumes.len() - 1), "{case}");
        }
    }
    // RAR 1.5 and 2.0 volumes have no end block to say that another follows.
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let case = version.to_string();
        let mut volumes = set_without_splits(version);
        let error = refused(&volumes[..2], b"a", &case);
        assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
        assert_eq!(error.volume_index(), Some(2), "{case}");
        volumes.remove(1);
        let error = refused(&volumes, b"c", &case);
        assert_eq!(*error.root_cause(), Error::VolumeOutOfOrder, "{case}");
        assert_eq!(error.volume_index(), Some(1), "{case}");
    }
}

/// The link comes after a member split across volumes, which its solid history needs whole.
#[test]
fn a_solid_legacy_set_with_a_symlink_is_converted() {
    let large = xorshift(12_000, 9);
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .solid(true)
        .volume_size(Some(8192));
    for (name, data) in [
        (&b"large"[..], large.clone()),
        (b"link", b"../target".to_vec()),
        (b"last", b"last payload".to_vec()),
    ] {
        builder
            .add_bytes(name.to_vec(), data, None, Some(0o100755))
            .unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    assert_eq!(volumes.len(), 2);
    // The builder writes no symlink into a legacy set.
    edit_legacy_header(&mut volumes[1], b"link", |header| {
        header[28..32].copy_from_slice(&0o120777u32.to_le_bytes());
    });
    let [first, second] = [0, 1].map(|at| ArchiveReader::read_owned(volumes[at].clone()).unwrap());
    let converted = rewritten(&first, &[second], false);
    let link = converted.members().nth(1).unwrap();
    let link = link.supported_redirection().unwrap();
    assert_eq!(link.target_name, b"../target");
    for (name, data) in [(&b"large"[..], &large[..]), (b"last", b"last payload")] {
        assert_eq!(converted.read_member(name, None).unwrap().unwrap(), data);
    }
}

#[test]
fn volume_set_staging_matches_extraction_of_winrar_legacy_sets() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar15_40/rar300");
    for names in [
        &[
            "multivol_newnaming_rar300.part01.rar",
            "multivol_newnaming_rar300.part02.rar",
        ][..],
        &[
            "compressed_multivol_prng_rar300.rar",
            "compressed_multivol_prng_rar300.r00",
            "compressed_multivol_prng_rar300.r01",
            "compressed_multivol_prng_rar300.r02",
            "compressed_multivol_prng_rar300.r03",
        ],
    ] {
        let mut volumes = names
            .iter()
            .map(|name| ArchiveReader::read_path(fixtures.join(name)).unwrap());
        let first = volumes.next().unwrap();
        let later: Vec<_> = volumes.collect();
        let members = first.volume_set_members(&later).unwrap();
        assert!(
            members.iter().any(|m| m.member.meta.is_split_after),
            "{names:?}"
        );

        let expected = std::cell::RefCell::new(Vec::<Arc<std::sync::Mutex<Vec<u8>>>>::new());
        first
            .extract_with_volumes(
                later.iter().cloned().map(Ok),
                ArchiveReadOptions::default(),
                |_| {
                    let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
                    expected.borrow_mut().push(buffer.clone());
                    Ok(Box::new(SyncCapture(buffer)))
                },
            )
            .unwrap();
        let expected: Vec<_> = expected
            .into_inner()
            .iter()
            .map(|b| b.lock().unwrap().clone())
            .collect();
        let indices: Vec<_> = (0..members.len()).collect();
        assert_eq!(
            stage_from_set(&first, &later, &indices),
            expected,
            "{names:?}"
        );
    }
}

/// Each file's name and packed bytes, in archive order.
#[cfg(all(feature = "encryption", feature = "recovery"))]
fn packed_files(archive: &rars::ParsedFile) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rars::ParsedFile::Rar50Plus(archive) = archive else {
        unreachable!("only RAR 5 sources are copied")
    };
    archive
        .files()
        .filter(|file| !file.is_directory())
        .map(|file| (file.name.clone(), file.packed_data(archive).unwrap()))
        .collect()
}

#[cfg(feature = "encryption")]
fn copying_source(
    settings: impl Fn(Builder) -> Builder,
    path: &std::path::Path,
    password: Option<&[u8]>,
) -> rars::ParsedFile {
    let mut builder = settings(Builder::new(ArchiveVersion::Rar50).compression_level(Some(3)));
    builder
        .add_bytes(b"text".to_vec(), b"some text\n".repeat(2000), None, None)
        .unwrap();
    builder
        .add_directory(b"directory".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"directory/noise".to_vec(), xorshift(5000, 7), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), Vec::new(), None, None)
        .unwrap();
    builder
        .set_file_comment(b"text", Some(b"a comment".to_vec()))
        .unwrap();
    builder.write_to_path(path, None).unwrap();
    ArchiveReader::read_path_with_options(
        path,
        ArchiveReadOptions::with_optional_password(password),
    )
    .unwrap()
}

#[test]
#[cfg(all(feature = "encryption", feature = "recovery"))]
fn copying_rewrites_keep_packed_data_and_add_members() {
    let password = Some(&b"secret"[..]);
    type Settings = fn(Builder) -> Builder;
    let cases: [(&str, Settings, Option<&[u8]>); 4] = [
        ("plain", |builder| builder, None),
        (
            "encrypted",
            |builder| builder.password(Some(b"secret".to_vec())),
            password,
        ),
        (
            "headers-encrypted",
            |builder| {
                builder
                    .password(Some(b"secret".to_vec()))
                    .header_encryption(true)
            },
            password,
        ),
        (
            "hashed-indexed-recoverable",
            |builder| {
                builder
                    .blake2sp(true)
                    .quick_open(true)
                    .recovery_percent(Some(3))
            },
            None,
        ),
    ];
    for (case, settings, password) in cases {
        let root = scratch::case(&format!("rewrite-copying-{case}"));
        let source = copying_source(settings, &root.join("source.rar"), password);
        let options = ArchiveReadOptions::with_optional_password(password);
        let (mut builder, payloads) = source.rewrite_builder_copying(options).unwrap();
        assert!(payloads.is_empty(), "{case}: every file is copied");
        builder
            .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
            .unwrap();
        if let Some(password) = password {
            let id = builder.entry_id(b"added").unwrap();
            builder
                .set_entry_encryption_by_id(id, Some(password.to_vec()), None)
                .unwrap();
        }
        let staging = RewriteStaging {
            directory: root.join("staging"),
            max_staged_bytes: 0,
        };
        std::fs::create_dir(&staging.directory).unwrap();
        let path = root.join("output.rar");
        source
            .with_rewrite_payloads(
                &[],
                &payloads,
                options,
                &staging,
                None,
                &mut builder,
                |builder| builder.write_to_path(&path, None),
            )
            .unwrap();
        // A stream output holds every block until the main header is settled,
        // and writes the same archive.
        let streamed = builder.to_bytes().unwrap();
        let output = ArchiveReader::read_path_with_options(&path, options).unwrap();
        assert!(output.rewrite_preservation_issues().is_empty(), "{case}");
        let expected = packed_files(&source);
        let mut written = packed_files(&output);
        let added = written.pop().unwrap();
        assert_eq!(added.0, b"added");
        assert_eq!(written, expected, "{case}: packed data is copied as it is");
        for (name, data) in [
            (&b"text"[..], b"some text\n".repeat(2000)),
            (b"directory/noise", xorshift(5000, 7)),
            (b"empty", Vec::new()),
            (b"added", b"added text\n".repeat(100)),
        ] {
            let read = output.read_member(name, password).unwrap().unwrap();
            assert_eq!(read, data, "{case}: {}", String::from_utf8_lossy(name));
        }
        let comments = output.member_comments(password).unwrap();
        assert_eq!(comments[0].as_deref(), Some(&b"a comment"[..]), "{case}");
        let mut streamed =
            packed_files(&ArchiveReader::read_owned_with_options(streamed, options).unwrap());
        assert_eq!(streamed.pop().unwrap().0, b"added");
        assert_eq!(streamed, expected, "{case}: streamed");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn copying_rewrites_code_what_cannot_be_copied() {
    let root = scratch::case("rewrite-copying-fallbacks");
    // A solid archive's members continue each other's dictionary.
    let solid = copying_source(|builder| builder.solid(true), &root.join("solid.rar"), None);
    let (_, payloads) = solid
        .rewrite_builder_copying(ArchiveReadOptions::default())
        .unwrap();
    assert_eq!(payloads.len(), 3);

    // A wrong password leaves encrypted files to the decoder, which refuses it.
    let mut builder = Builder::new(ArchiveVersion::Rar50).password(Some(b"secret".to_vec()));
    for name in ["one", "two", "three"] {
        builder
            .add_bytes(name.into(), name.repeat(100).into_bytes(), None, None)
            .unwrap();
    }
    let encrypted = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let options = ArchiveReadOptions::with_optional_password(Some(b"wrong"));
    let (_, payloads) = encrypted.rewrite_builder_copying(options).unwrap();
    assert_eq!(payloads.len(), 3);

    // A copied file given a source of its own is coded from that source, and a
    // solid builder refuses the ones that are still copied.
    let plain = copying_source(|builder| builder, &root.join("plain.rar"), None);
    let (mut builder, payloads) = plain
        .rewrite_builder_copying(ArchiveReadOptions::default())
        .unwrap();
    assert!(payloads.is_empty());
    builder
        .set_source(b"text", rars::EntrySource::from_bytes(b"replaced".to_vec()))
        .unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        output.read_member(b"text", None).unwrap().unwrap(),
        b"replaced"
    );
    assert_eq!(
        output
            .read_member(b"directory/noise", None)
            .unwrap()
            .unwrap(),
        xorshift(5000, 7)
    );
    let error = builder.solid(true).to_bytes().unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "solid output with copied members: {error:?}"
    );
}

/// Each RAR 1.3-4.x file's name and packed bytes, in archive order.
fn legacy_packed_files(archive: &rars::ParsedFile) -> Vec<(Vec<u8>, Vec<u8>)> {
    if let Some(rar13) = archive.as_rar13() {
        return rar13
            .entries
            .iter()
            .filter(|entry| !entry.is_directory())
            .map(|entry| {
                let mut packed = Vec::new();
                entry.write_packed_data(rar13, &mut packed).unwrap();
                (entry.name.clone(), packed)
            })
            .collect();
    }
    let legacy = archive.as_rar15_40().unwrap();
    legacy
        .files()
        .filter(|file| !file.is_directory())
        .map(|file| (file.name.clone(), file.packed_data(legacy).unwrap()))
        .collect()
}

#[cfg(feature = "encryption")]
fn legacy_copying_source(
    version: ArchiveVersion,
    settings: impl Fn(Builder) -> Builder,
    comment: bool,
    path: &std::path::Path,
    password: Option<&[u8]>,
) -> rars::ParsedFile {
    let mut builder = settings(Builder::new(version).compression_level(Some(3)));
    builder
        .add_bytes(b"text".to_vec(), b"some text\n".repeat(2000), None, None)
        .unwrap();
    builder
        .add_directory(b"directory".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"directory/noise".to_vec(), xorshift(5000, 7), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), Vec::new(), None, None)
        .unwrap();
    if comment {
        builder
            .set_file_comment(b"text", Some(b"a comment".to_vec()))
            .unwrap();
    }
    builder.write_to_path(path, None).unwrap();
    ArchiveReader::read_path_with_options(
        path,
        ArchiveReadOptions::with_optional_password(password),
    )
    .unwrap()
}

/// Adds `added` to `source` through `rewrite_builder_copying`, encrypted
/// with `password` when there is one, and writes it to `path`.
#[cfg(feature = "encryption")]
fn add_copying(
    source: &rars::ParsedFile,
    root: &std::path::Path,
    path: &std::path::Path,
    password: Option<&[u8]>,
) -> (Vec<rars::RewritePayload>, Option<Vec<u8>>) {
    let options = ArchiveReadOptions::with_optional_password(password);
    let (mut builder, payloads) = source.rewrite_builder_copying(options).unwrap();
    builder
        .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
        .unwrap();
    if let Some(password) = password {
        let id = builder.entry_id(b"added").unwrap();
        builder
            .set_entry_encryption_by_id(id, Some(password.to_vec()), None)
            .unwrap();
    }
    let staging = RewriteStaging {
        directory: root.join("staging"),
        max_staged_bytes: u64::MAX,
    };
    std::fs::create_dir_all(&staging.directory).unwrap();
    // A stream output writes the same archive. Staged sources are read once,
    // so only an archive with nothing staged is written twice.
    let copied_whole = payloads.is_empty();
    let streamed = source
        .with_rewrite_payloads(
            &[],
            &payloads,
            options,
            &staging,
            None,
            &mut builder,
            |builder| {
                builder.write_to_path(path, None)?;
                copied_whole.then(|| builder.to_bytes()).transpose()
            },
        )
        .unwrap();
    (payloads, streamed)
}

#[test]
#[cfg(feature = "encryption")]
fn copying_rewrites_keep_legacy_packed_data_and_add_members() {
    let secret = Some(&b"secret"[..]);
    type Settings = fn(Builder) -> Builder;
    let plain: Settings = |builder| builder;
    let encrypted: Settings = |builder| builder.password(Some(b"secret".to_vec()));
    let headers_encrypted: Settings = |builder| {
        builder
            .password(Some(b"secret".to_vec()))
            .header_encryption(true)
    };
    /// Format, settings, password and how many files are coded again.
    type Case = (
        ArchiveVersion,
        &'static str,
        Settings,
        Option<&'static [u8]>,
        usize,
    );
    // RAR 1.3 to 2.0 encryption has no salt and no password check, so their
    // encrypted files are coded again; from RAR 1.5 an empty one decodes to
    // nothing under any key and is copied.
    let cases: [Case; 9] = [
        (ArchiveVersion::Rar14, "plain", plain, None, 0),
        (ArchiveVersion::Rar14, "encrypted", encrypted, secret, 3),
        (ArchiveVersion::Rar15, "plain", plain, None, 0),
        (ArchiveVersion::Rar15, "encrypted", encrypted, secret, 2),
        (ArchiveVersion::Rar20, "plain", plain, None, 0),
        (ArchiveVersion::Rar20, "encrypted", encrypted, secret, 2),
        (ArchiveVersion::Rar29, "plain", plain, None, 0),
        (ArchiveVersion::Rar29, "encrypted", encrypted, secret, 0),
        (
            ArchiveVersion::Rar29,
            "headers-encrypted",
            headers_encrypted,
            secret,
            0,
        ),
    ];
    for (version, case, settings, password, coded) in cases {
        let case = format!("{version:?}-{case}");
        let root = scratch::case(&format!("rewrite-copying-legacy-{case}"));
        // Reference readers refuse file comments under encrypted headers.
        let comment = case != "Rar29-headers-encrypted";
        let source = legacy_copying_source(
            version,
            settings,
            comment,
            &root.join("source.rar"),
            password,
        );
        let path = root.join("output.rar");
        let (payloads, streamed) = add_copying(&source, &root, &path, password);
        assert_eq!(payloads.len(), coded, "{case}: files coded again");
        let options = ArchiveReadOptions::with_optional_password(password);
        let output = ArchiveReader::read_path_with_options(&path, options).unwrap();
        assert!(output.rewrite_preservation_issues().is_empty(), "{case}");
        let expected = legacy_packed_files(&source);
        let mut written = legacy_packed_files(&output);
        assert_eq!(written.pop().unwrap().0, b"added", "{case}");
        if coded == 0 {
            assert_eq!(written, expected, "{case}: packed data is copied as it is");
        } else if coded == 2 {
            assert_eq!(written[2], expected[2], "{case}: the empty file is copied");
        }
        for (name, data) in [
            (&b"text"[..], b"some text\n".repeat(2000)),
            (b"directory/noise", xorshift(5000, 7)),
            (b"empty", Vec::new()),
            (b"added", b"added text\n".repeat(100)),
        ] {
            let read = output.read_member(name, password).unwrap().unwrap();
            assert_eq!(read, data, "{case}: {}", String::from_utf8_lossy(name));
        }
        if comment {
            let comments = output.member_comments(password).unwrap();
            assert_eq!(comments[0].as_deref(), Some(&b"a comment"[..]), "{case}");
        }
        if let Some(streamed) = streamed {
            let streamed = ArchiveReader::read_owned_with_options(streamed, options).unwrap();
            let mut streamed = legacy_packed_files(&streamed);
            assert_eq!(streamed.pop().unwrap().0, b"added", "{case}");
            assert_eq!(streamed, written, "{case}: streamed");
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn copying_legacy_rewrites_code_what_cannot_be_copied() {
    let root = scratch::case("rewrite-copying-legacy-fallbacks");
    // A solid archive's members continue each other's dictionary.
    for version in [ArchiveVersion::Rar14, ArchiveVersion::Rar29] {
        let solid = legacy_copying_source(
            version,
            |builder| builder.solid(true),
            false,
            &root.join(format!("solid-{version:?}.rar")),
            None,
        );
        let (_, payloads) = solid
            .rewrite_builder_copying(ArchiveReadOptions::default())
            .unwrap();
        assert_eq!(payloads.len(), 3, "{version:?}");
    }

    // A wrong password leaves encrypted files to the decoder, which refuses it.
    let mut builder = Builder::new(ArchiveVersion::Rar29).password(Some(b"secret".to_vec()));
    for name in ["one", "two", "three"] {
        builder
            .add_bytes(name.into(), name.repeat(100).into_bytes(), None, None)
            .unwrap();
    }
    let encrypted = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let options = ArchiveReadOptions::with_optional_password(Some(b"wrong"));
    let (_, payloads) = encrypted.rewrite_builder_copying(options).unwrap();
    assert_eq!(payloads.len(), 3);

    // A file under another password has a salt of its own, which the password
    // given does not open, so only that file is coded again.
    let options = ArchiveReadOptions::with_optional_password(Some(b"secret"));
    let (mut builder, payloads) = encrypted.rewrite_builder_copying(options).unwrap();
    assert!(payloads.is_empty());
    builder
        .add_bytes(b"other".to_vec(), b"other".repeat(100), None, None)
        .unwrap();
    let id = builder.entry_id(b"other").unwrap();
    builder
        .set_entry_encryption_by_id(id, Some(b"other".to_vec()), None)
        .unwrap();
    let mixed = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let (_, payloads) = mixed.rewrite_builder_copying(options).unwrap();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].index, 3);

    // A copied file given a source of its own is coded from that source; a
    // solid builder and volume output refuse the ones that are still copied.
    let plain = legacy_copying_source(
        ArchiveVersion::Rar29,
        |builder| builder,
        true,
        &root.join("plain.rar"),
        None,
    );
    let (mut builder, payloads) = plain
        .rewrite_builder_copying(ArchiveReadOptions::default())
        .unwrap();
    assert!(payloads.is_empty());
    builder
        .set_source(b"text", rars::EntrySource::from_bytes(b"replaced".to_vec()))
        .unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        output.read_member(b"text", None).unwrap().unwrap(),
        b"replaced"
    );
    assert_eq!(
        output
            .read_member(b"directory/noise", None)
            .unwrap()
            .unwrap(),
        xorshift(5000, 7)
    );
    let error = builder.clone().solid(true).to_bytes().unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "solid output with copied members: {error:?}"
    );
    // Volume output refuses file comments too, before it looks at the data.
    for id in builder.member_ids().collect::<Vec<_>>() {
        builder.set_file_comment_by_id(id, None).unwrap();
    }
    let error = builder
        .volume_size(Some(64 * 1024))
        .build_volumes(None)
        .unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "volume output with copied members: {error:?}"
    );
}

fn push_legacy_block(out: &mut Vec<u8>, kind: u8, flags: u16, fields: &[u8]) {
    let mut header = vec![kind];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(7 + fields.len() as u16).to_le_bytes());
    header.extend_from_slice(fields);
    let crc = (rars::crc32::crc32(&header) & 0xffff) as u16;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&header);
}

/// An archive laid out as RAR 3.x writes one with `-m0`: stored files with
/// unpacker 20, yet with extended times.
fn rar3_stored_archive(files: &[(&[u8], &[u8])]) -> Vec<u8> {
    // An odd-second mtime with a fraction, then ctime and atime.
    let mut times = 0xf880u16.to_le_bytes().to_vec();
    times.extend_from_slice(&[0x40, 0x42, 0x0f]);
    times.extend_from_slice(&0x5022_1882u32.to_le_bytes());
    times.extend_from_slice(&0x5d83_a870u32.to_le_bytes());
    rar3_stored_archive_with_times(files, &times)
}

fn rar3_stored_archive_with_times(files: &[(&[u8], &[u8])], times: &[u8]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    push_legacy_block(&mut out, 0x73, 0, &[0; 6]);
    for &(name, data) in files {
        let mut fields = Vec::new();
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.push(3);
        fields.extend_from_slice(&rars::crc32::crc32(data).to_le_bytes());
        fields.extend_from_slice(&0x5022_1882u32.to_le_bytes());
        fields.extend_from_slice(&[20, 0x30]);
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&0o100644u32.to_le_bytes());
        fields.extend_from_slice(name);
        fields.extend_from_slice(times);
        push_legacy_block(&mut out, 0x74, 0x8000 | 0x1000 | 0x0020, &fields);
        out.extend_from_slice(data);
    }
    push_legacy_block(&mut out, 0x7b, 0x4000, &[]);
    out
}

fn member_times(archive: &rars::ParsedFile) -> Vec<(Vec<u8>, rars::FileTimes)> {
    archive
        .members()
        .map(|member| (member.meta.name.clone(), member.times().unwrap()))
        .collect()
}

#[test]
fn rar3_stored_archives_are_added_to_without_losing_extended_times() {
    let text = b"some text\n".repeat(2000);
    let noise = xorshift(5000, 7);
    let bytes = rar3_stored_archive(&[(b"text", &text), (b"noise", &noise)]);
    let source = ArchiveReader::read_owned(bytes).unwrap();
    assert!(
        source.rewrite_preservation_issues().is_empty(),
        "{:?}",
        source.rewrite_preservation_issues()
    );
    let times = member_times(&source);
    assert!(times
        .iter()
        .all(|(_, times)| times.created.is_some() && times.accessed.is_some()));
    for copy in [true, false] {
        let root = scratch::case(&format!("rewrite-rar3-stored-copy-{copy}"));
        let options = ArchiveReadOptions::default();
        let (mut builder, payloads) = if copy {
            source.rewrite_builder_copying(options).unwrap()
        } else {
            source.rewrite_builder(&[], options, true).unwrap()
        };
        assert_eq!(builder.format(), ArchiveVersion::Rar29, "copy {copy}");
        assert_eq!(payloads.len(), if copy { 0 } else { 2 }, "copy {copy}");
        builder
            .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
            .unwrap();
        let staging = RewriteStaging {
            directory: root.join("staging"),
            max_staged_bytes: u64::MAX,
        };
        std::fs::create_dir_all(&staging.directory).unwrap();
        let path = root.join("output.rar");
        source
            .with_rewrite_payloads(
                &[],
                &payloads,
                options,
                &staging,
                None,
                &mut builder,
                |builder| builder.write_to_path(&path, None),
            )
            .unwrap();
        let output = ArchiveReader::read_path(&path).unwrap();
        assert!(
            output.rewrite_preservation_issues().is_empty(),
            "copy {copy}"
        );
        let mut written = member_times(&output);
        assert_eq!(written.pop().unwrap().0, b"added", "copy {copy}");
        assert_eq!(written, times, "copy {copy}: times are kept");
        if copy {
            let mut packed = legacy_packed_files(&output);
            packed.pop();
            assert_eq!(
                packed,
                legacy_packed_files(&source),
                "packed data is copied"
            );
            let legacy = output.as_rar15_40().unwrap();
            let versions: Vec<_> = legacy.files().map(|file| file.unp_ver).collect();
            assert_eq!(versions, [20, 20, 29], "copied files keep unpacker 20");
        }
        for (name, data) in [
            (&b"text"[..], &text[..]),
            (b"noise", &noise[..]),
            (b"added", &b"added text\n".repeat(100)[..]),
        ] {
            let read = output.read_member(name, None).unwrap().unwrap();
            assert_eq!(read, data, "copy {copy}: {}", String::from_utf8_lossy(name));
        }
    }
}

#[test]
fn stored_archives_without_extended_times_keep_their_format() {
    for version in [ArchiveVersion::Rar15, ArchiveVersion::Rar20] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"text".to_vec(), b"some text\n".repeat(200), None, None)
            .unwrap();
        let source = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{version:?}"
        );
        let (builder, _) = source
            .rewrite_builder_copying(ArchiveReadOptions::default())
            .unwrap();
        assert_eq!(builder.format(), version);
    }
}

/// Sets the host byte of the RAR 1.5-4.x file header named `name` and its CRC.
fn set_legacy_host(archive: &mut [u8], name: &[u8], host: u8) {
    edit_legacy_header(archive, name, |header| header[15] = host);
}

fn edit_legacy_header(archive: &mut [u8], name: &[u8], edit: impl FnOnce(&mut [u8])) {
    let mut at = 7;
    while at + 7 <= archive.len() {
        let kind = archive[at + 2];
        let flags = u16::from_le_bytes([archive[at + 3], archive[at + 4]]);
        let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
        let data = if flags & 0x8000 != 0 {
            u32::from_le_bytes(archive[at + 7..at + 11].try_into().unwrap()) as usize
        } else {
            0
        };
        if kind == 0x74 {
            let name_size = usize::from(u16::from_le_bytes([archive[at + 26], archive[at + 27]]));
            if &archive[at + 32..at + 32 + name_size] == name {
                edit(&mut archive[at..at + size]);
                let crc = (rars::crc32::crc32(&archive[at + 2..at + size]) & 0xffff) as u16;
                archive[at..at + 2].copy_from_slice(&crc.to_le_bytes());
                return;
            }
        }
        at += size + data;
    }
    panic!("no file header named {}", String::from_utf8_lossy(name));
}

/// Rewrites a set to a single archive, in its own format to `preserve` it or else as RAR 5.
fn rewritten(
    source: &rars::ParsedFile,
    later: &[rars::ParsedFile],
    preserve: bool,
) -> rars::ParsedFile {
    let root = scratch::case("rewrite-whole");
    let options = ArchiveReadOptions::default();
    let (mut builder, payloads) = source.rewrite_builder(later, options, preserve).unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: u64::MAX,
    };
    let bytes = source
        .with_rewrite_payloads(
            later,
            &payloads,
            options,
            &staging,
            None,
            &mut builder,
            |builder| builder.to_bytes(),
        )
        .unwrap();
    ArchiveReader::read_owned(bytes).unwrap()
}

/// Extraction makes only a Unix host's symlink mode a link.
#[test]
fn a_beos_member_with_a_symlinks_mode_is_rewritten_as_the_file_it_extracts_as() {
    // No link target could hold a NUL.
    let file = b"a file\0";
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar29).solid(solid);
        for name in [&b"before"[..], b"beos", b"unix"] {
            let mode = if name == b"before" {
                0o100644
            } else {
                0o120777
            };
            let data = if name == b"beos" {
                &file[..]
            } else {
                b"target"
            };
            builder
                .add_bytes(name.to_vec(), data.to_vec(), None, Some(mode))
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        set_legacy_host(&mut bytes, b"beos", 5);
        let source = ArchiveReader::read_owned(bytes).unwrap();

        let converted = rewritten(&source, &[], false);
        let members: Vec<_> = converted.members().collect();
        assert!(!members[1].meta.is_redirection);
        assert_eq!(members[1].meta.file_attr, 0o100777);
        assert_eq!(converted.read_member(b"beos", None).unwrap().unwrap(), file);
        let link = members[2].supported_redirection().unwrap();
        assert_eq!(link.target_name, b"target");
    }
}

/// RAR 5 has nowhere to put the fourth time a RAR 3 header can hold.
#[test]
fn an_archival_time_is_kept_by_a_preserving_rewrite_and_dropped_by_conversion() {
    let mut times = 0x8008u16.to_le_bytes().to_vec();
    times.extend_from_slice(&0x5022_1882u32.to_le_bytes());
    let bytes = rar3_stored_archive_with_times(&[(b"file", b"data")], &times);
    let source = ArchiveReader::read_owned(bytes).unwrap();
    let modified = source.members().next().unwrap().meta.modification_time();
    assert!(modified.is_some());
    let converted = rewritten(&source, &[], false);
    let written = member_times(&converted).pop().unwrap().1;
    assert_eq!(written.modified, modified);
    assert_eq!((written.created, written.accessed), (None, None));
    let kept = rewritten(&source, &[], true);
    let raw = |archive: &rars::ParsedFile| {
        let file = archive.as_rar15_40().unwrap().files().next().unwrap();
        file.ext_time.clone()
    };
    assert_eq!(raw(&source), times);
    assert_eq!(raw(&kept), times);
}

fn hosts_and_attributes(archive: &rars::ParsedFile) -> Vec<(Vec<u8>, Option<u64>, u64)> {
    archive
        .members()
        .map(|member| {
            let meta = &member.meta;
            (meta.name.clone(), meta.host_os, meta.file_attr)
        })
        .collect()
}

#[test]
fn legacy_rewrites_keep_each_members_host() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let mut builder = Builder::new(version).compression_level(Some(3));
        for name in [&b"win"[..], b"os2", b"dos"] {
            builder
                .add_bytes(name.to_vec(), b"some text\n".repeat(200), None, None)
                .unwrap();
        }
        builder.set_dos_attributes(b"win", 0x22).unwrap();
        builder
            .add_bytes(b"unix".to_vec(), xorshift(3000, 3), None, Some(0o100640))
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        set_legacy_host(&mut bytes, b"win", 2);
        set_legacy_host(&mut bytes, b"os2", 1);
        let source = ArchiveReader::read_owned(bytes).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{version:?}: {:?}",
            source.rewrite_preservation_issues()
        );
        // RAR 1.5 output keeps no Unix host, so its writer gave that member DOS.
        let unix = if version == ArchiveVersion::Rar15 {
            (0, 0x20)
        } else {
            (3, 0o100640)
        };
        let expected = |unix: (u64, u64)| {
            vec![
                (b"win".to_vec(), Some(2), 0x22),
                (b"os2".to_vec(), Some(1), 0x20),
                (b"dos".to_vec(), Some(0), 0x20),
                (b"unix".to_vec(), Some(unix.0), unix.1),
            ]
        };
        assert_eq!(hosts_and_attributes(&source), expected(unix), "{version:?}");

        for copy in [true, false] {
            let root = scratch::case(&format!("rewrite-keeps-host-{version:?}-{copy}"));
            let options = ArchiveReadOptions::default();
            let (mut builder, payloads) = if copy {
                source.rewrite_builder_copying(options).unwrap()
            } else {
                source.rewrite_builder(&[], options, true).unwrap()
            };
            builder
                .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
                .unwrap();
            // DOS attributes on a Unix member can't keep its Unix host.
            let unix_id = builder.entry_id(b"unix").unwrap();
            builder.set_dos_attributes_by_id(unix_id, 0x21).unwrap();
            let staging = RewriteStaging {
                directory: root.join("staging"),
                max_staged_bytes: u64::MAX,
            };
            std::fs::create_dir_all(&staging.directory).unwrap();
            let path = root.join("output.rar");
            source
                .with_rewrite_payloads(
                    &[],
                    &payloads,
                    options,
                    &staging,
                    None,
                    &mut builder,
                    |builder| builder.write_to_path(&path, None),
                )
                .unwrap();
            let output = ArchiveReader::read_path(&path).unwrap();
            let mut written = hosts_and_attributes(&output);
            assert_eq!(
                written.pop().unwrap(),
                (b"added".to_vec(), Some(0), 0x20),
                "{version:?} copy {copy}: added members keep the builder's host"
            );
            assert_eq!(written, expected((0, 0x21)), "{version:?} copy {copy}");
            for name in [&b"win"[..], b"os2", b"dos", b"unix", b"added"] {
                assert!(
                    output.read_member(name, None).unwrap().is_some(),
                    "{version:?} copy {copy}"
                );
            }
        }
    }
}
