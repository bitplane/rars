#![cfg(feature = "write")]

use crate::scratch;

use rars::rar50::{self, ArchiveEntry, ArchiveExtras, FilterPolicy, WriterOptions};
use rars::{
    ArchiveVersion, EntrySource, FeatureSet, WriteOperation, WriteProgressEvent, WriterResources,
};
use std::io::{Cursor, Write};
use std::sync::{Arc, Mutex};

#[test]
fn member_events_surround_work_and_emission_surrounds_output() {
    for (level, solid, policy) in [
        (0, false, FilterPolicy::None),
        (1, false, FilterPolicy::None),
        (1, true, FilterPolicy::None),
        (1, false, FilterPolicy::Auto),
    ] {
        let events = Arc::new(Mutex::new(Vec::new()));
        let entries: Vec<_> = (0..8)
            .map(|index| {
                let events = events.clone();
                let data = if index == 3 {
                    Vec::new()
                } else {
                    vec![b'a' + index as u8; 1024]
                };
                ArchiveEntry::new(
                    format!("member-{index}").into_bytes(),
                    EntrySource::from_opener(data.len() as u64, move || {
                        events.lock().unwrap().push(('r', index));
                        Ok(Box::new(Cursor::new(data.clone())))
                    }),
                )
            })
            .collect();
        let report = |event: WriteProgressEvent<'_>| {
            let mut events = events.lock().unwrap();
            match event {
                WriteProgressEvent::EntryStarted { index, .. } => events.push(('s', index)),
                WriteProgressEvent::EntryFinished { index, .. } => events.push(('f', index)),
                WriteProgressEvent::Advanced {
                    operation: WriteOperation::Compression,
                    completed_bytes,
                    total_bytes,
                    ..
                } => {
                    assert!(completed_bytes <= total_bytes);
                    if let Some((_, previous)) = events.iter().rev().find(|(kind, _)| *kind == 'a')
                    {
                        assert!(completed_bytes as usize >= *previous);
                    }
                    events.push(('a', completed_bytes as usize));
                }
                WriteProgressEvent::OperationStarted {
                    operation: WriteOperation::Emission,
                    ..
                } => events.push(('e', 0)),
                WriteProgressEvent::OperationFinished {
                    operation: WriteOperation::Emission,
                    ..
                } => events.push(('z', 0)),
                _ => {}
            }
        };
        struct Output<'a>(&'a Mutex<Vec<(char, usize)>>);
        impl Write for Output<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let mut events = self.0.lock().unwrap();
                assert!(events.contains(&('e', 0)));
                assert!(!events.contains(&('z', 0)));
                events.push(('w', 0));
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let scratch = scratch::case("writer-progress");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        let mut features = FeatureSet::store_only();
        features.solid = solid;
        rar50::write_streaming_archive_with_progress(
            &entries,
            WriterOptions::new(ArchiveVersion::Rar50, features).with_compression_level(level),
            ArchiveExtras::default().with_filter_policy(policy),
            &resources,
            Some(&report),
            &mut Output(&events),
        )
        .unwrap();
        let events = events.lock().unwrap();
        let position = |event| events.iter().position(|value| *value == event).unwrap();
        for index in 0..entries.len() {
            assert_eq!(
                events
                    .iter()
                    .filter(|value| **value == ('s', index))
                    .count(),
                1
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|value| **value == ('f', index))
                    .count(),
                1
            );
            assert!(position(('s', index)) < position(('r', index)));
            assert!(position(('r', index)) < position(('f', index)));
            // Members go out as they finish, so emission overlaps compression.
            assert!(position(('f', index)) < position(('z', 0)));
        }
        assert!(position(('w', 0)) < position(('z', 0)));
    }
}

#[test]
fn cancellation_token_stops_input_preparation_without_a_reporter() {
    use rars::{Error, WriteCancellation};
    use std::io::{Read, Seek, SeekFrom};
    struct Input {
        data: Cursor<Vec<u8>>,
        cancel: WriteCancellation,
    }
    impl Read for Input {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            let len = bytes.len().min(64 * 1024);
            let count = self.data.read(&mut bytes[..len])?;
            self.cancel.cancel();
            Ok(count)
        }
    }
    impl Seek for Input {
        fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
            self.data.seek(from)
        }
    }
    for (level, solid, policy) in [
        (0, false, FilterPolicy::None),
        (1, false, FilterPolicy::None),
        (1, true, FilterPolicy::None),
        (1, false, FilterPolicy::Auto),
    ] {
        let scratch = scratch::case("cancel-preparation");
        let cancel = WriteCancellation::new();
        let resources = WriterResources::default()
            .with_temp_dir(&*scratch)
            .with_cancellation(cancel.clone());
        let entry = ArchiveEntry::new(
            b"input".to_vec(),
            EntrySource::from_opener(256 * 1024, move || {
                Ok(Box::new(Input {
                    data: Cursor::new(vec![b'a'; 256 * 1024]),
                    cancel: cancel.clone(),
                }))
            }),
        );
        let mut features = FeatureSet::store_only();
        features.solid = solid;
        let mut output = Vec::new();
        let result = rar50::write_streaming_archive_to(
            &[entry],
            WriterOptions::new(ArchiveVersion::Rar50, features).with_compression_level(level),
            ArchiveExtras::default().with_filter_policy(policy),
            &resources,
            &mut output,
        );
        assert_eq!(result, Err(Error::Cancelled));
        assert!(output.is_empty());
        assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
    }
}

#[test]
fn cancellation_during_output_preserves_partial_output_and_omits_completion() {
    use rars::{Error, WriteCancellation, WriteProgress};
    use std::sync::atomic::{AtomicBool, Ordering};
    for via_callback in [false, true] {
        let scratch = scratch::case("cancel-output");
        let cancel = WriteCancellation::new();
        let resources = WriterResources::default()
            .with_temp_dir(&*scratch)
            .with_cancellation(if via_callback {
                WriteCancellation::new()
            } else {
                cancel.clone()
            });
        struct Reporter {
            cancel: WriteCancellation,
            finished: AtomicBool,
        }
        impl WriteProgress for Reporter {
            fn report(&self, event: WriteProgressEvent<'_>) {
                if matches!(
                    event,
                    WriteProgressEvent::OperationFinished {
                        operation: WriteOperation::Emission,
                        ..
                    }
                ) {
                    self.finished.store(true, Ordering::Relaxed);
                }
            }
            fn is_cancelled(&self) -> bool {
                self.cancel.is_cancelled()
            }
        }
        struct Output {
            cancel: WriteCancellation,
            bytes: Vec<u8>,
        }
        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                self.cancel.cancel();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let reporter = Reporter {
            cancel: cancel.clone(),
            finished: AtomicBool::new(false),
        };
        let mut output = Output {
            cancel,
            bytes: Vec::new(),
        };
        let entry = ArchiveEntry::new(
            b"input".to_vec(),
            EntrySource::from_bytes(vec![b'a'; 128 * 1024]),
        );
        let result = rar50::write_streaming_archive_with_progress(
            &[entry],
            WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only())
                .with_compression_level(0),
            ArchiveExtras::default(),
            &resources,
            Some(&reporter),
            &mut output,
        );
        assert_eq!(result, Err(Error::Cancelled));
        assert!(!output.bytes.is_empty());
        assert!(output.bytes.len() < 128 * 1024);
        assert!(!reporter.finished.load(Ordering::Relaxed));
        assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
    }
}

#[test]
#[cfg(feature = "encryption")]
fn cancellation_interrupts_encrypted_volume_preparation() {
    use rars::{Error, WriteCancellation};
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Input {
        data: Cursor<Vec<u8>>,
        cancel: Option<WriteCancellation>,
    }
    impl Read for Input {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            let count = self.data.read(bytes)?;
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            Ok(count)
        }
    }
    impl Seek for Input {
        fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
            self.data.seek(from)
        }
    }
    struct NoVolumes;
    impl rar50::VolumeSink for NoVolumes {
        fn start_volume(&mut self, _: u64) -> rars::Result<Box<dyn rar50::VolumeOutput>> {
            Ok(Box::new(Cursor::new(Vec::new())))
        }
        fn finish_volume(&mut self, _: u64, _: u64) -> rars::Result<()> {
            panic!("cancelled encryption must not finish a volume");
        }
    }
    let scratch = scratch::case("cancel-volume-encryption");
    let cancel = WriteCancellation::new();
    let resources = WriterResources::default()
        .with_temp_dir(&*scratch)
        .with_cancellation(cancel.clone());
    let opens = AtomicUsize::new(0);
    let entry = ArchiveEntry::new(
        b"input".to_vec(),
        EntrySource::from_opener(256 * 1024, move || {
            Ok(Box::new(Input {
                data: Cursor::new(vec![b'a'; 256 * 1024]),
                // Stored, the member is first opened to be encrypted into
                // its first volume.
                cancel: (opens.fetch_add(1, Ordering::Relaxed) == 0).then(|| cancel.clone()),
            }))
        }),
    )
    .with_password(b"secret".to_vec());
    let result = rar50::write_streaming_volumes_to(
        &[entry],
        WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only())
            .with_compression_level(0),
        ArchiveExtras::default(),
        128 * 1024,
        &mut NoVolumes,
        &resources,
    );
    assert_eq!(result, Err(Error::Cancelled));
    assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
}

#[test]
#[cfg(feature = "recovery")]
fn callback_cancellation_during_encoding_and_recovery_is_typed() {
    use rars::{Error, WriteProgress};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Reporter {
        phase: WriteOperation,
        cancel: AtomicBool,
    }
    impl WriteProgress for Reporter {
        fn report(&self, event: WriteProgressEvent<'_>) {
            if let WriteProgressEvent::Advanced { operation, .. } = event {
                if operation == self.phase {
                    self.cancel.store(true, Ordering::Relaxed);
                }
            }
        }
        fn is_cancelled(&self) -> bool {
            // A callback may deliver a one-shot request; it must not be lost
            // while the recovery layer translates its I/O error.
            self.cancel.swap(false, Ordering::Relaxed)
        }
    }
    for phase in [WriteOperation::Compression, WriteOperation::Recovery] {
        let scratch = scratch::case("cancel-codec-recovery");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        let reporter = Reporter {
            phase,
            cancel: AtomicBool::new(false),
        };
        let entry = ArchiveEntry::new(
            b"input".to_vec(),
            EntrySource::from_bytes(vec![b'a'; 128 * 1024]),
        );
        let result = rar50::write_streaming_archive_with_progress(
            &[entry],
            WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only())
                .with_compression_level(if phase == WriteOperation::Compression {
                    1
                } else {
                    0
                }),
            ArchiveExtras::default().with_recovery_percent(Some(5)),
            &resources,
            Some(&reporter),
            &mut Vec::new(),
        );
        assert_eq!(result, Err(Error::Cancelled));
        assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
    }
}

#[test]
fn cancellation_on_final_compression_update_prevents_archive_and_volume_emission() {
    use rars::{Error, WriteProgress};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct CancelFinalUpdate {
        member_finished: AtomicBool,
        cancelled: AtomicBool,
        emitted: AtomicBool,
    }
    impl WriteProgress for CancelFinalUpdate {
        fn report(&self, event: WriteProgressEvent<'_>) {
            match event {
                WriteProgressEvent::EntryFinished { .. } => {
                    self.member_finished.store(true, Ordering::Relaxed);
                }
                WriteProgressEvent::Advanced {
                    operation: WriteOperation::Compression,
                    ..
                } if self.member_finished.load(Ordering::Relaxed) => {
                    self.cancelled.store(true, Ordering::Relaxed);
                }
                WriteProgressEvent::OperationStarted {
                    operation: WriteOperation::Emission,
                    ..
                } => self.emitted.store(true, Ordering::Relaxed),
                WriteProgressEvent::OperationFinished {
                    operation: WriteOperation::Compression,
                    ..
                } => panic!("cancelled preparation reported success"),
                _ => {}
            }
        }
        fn is_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Relaxed)
        }
    }

    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for volumes in [false, true] {
            for size in [0, 1024] {
                let scratch = scratch::case("cancel-final-compression-update");
                let resources = WriterResources::default()
                    .with_temp_dir(&*scratch)
                    .with_max_memory_bytes(8 * 1024 * 1024);
                let entries = [ArchiveEntry::new(
                    b"file".to_vec(),
                    EntrySource::from_bytes(vec![42; size]),
                )];
                // A stored volume member is read as it is copied, after
                // compression, so a set codes its member to finish one there.
                let options = WriterOptions::new(version, FeatureSet::store_only())
                    .with_compression_level(u8::from(volumes));
                let reporter = CancelFinalUpdate::default();
                let mut output = Vec::new();
                let mut sink = rar50::CollectedVolumes::new();
                let result = if volumes {
                    rar50::write_streaming_volumes_with_progress(
                        &entries,
                        options,
                        ArchiveExtras::default(),
                        512,
                        &mut sink,
                        &resources,
                        Some(&reporter),
                    )
                } else {
                    rar50::write_streaming_archive_with_progress(
                        &entries,
                        options,
                        ArchiveExtras::default(),
                        &resources,
                        Some(&reporter),
                        &mut output,
                    )
                };
                assert_eq!(result, Err(Error::Cancelled));
                assert!(reporter.member_finished.load(Ordering::Relaxed));
                assert!(reporter.cancelled.load(Ordering::Relaxed));
                // The member is written as it finishes, ahead of the final
                // update, but the archive or its volume is never closed.
                const END_OF_ARCHIVE: [u8; 8] = [0x1d, 0x77, 0x56, 0x51, 0x03, 0x05, 0x04, 0x00];
                assert!(reporter.emitted.load(Ordering::Relaxed));
                assert_eq!(output.is_empty(), volumes);
                assert!(!output.ends_with(&END_OF_ARCHIVE));
                let started = sink.take();
                assert_eq!(started.len(), usize::from(volumes));
                assert!(started
                    .iter()
                    .all(|volume| !volume.ends_with(&END_OF_ARCHIVE)));
                assert_eq!(resources.managed_memory_in_use(), 0);
                assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
            }
        }
    }
}

#[derive(Default)]
struct Seen {
    kinds: std::collections::BTreeSet<&'static str>,
    entries_finished: Vec<usize>,
    written: Vec<u64>,
    emitted: Option<u64>,
    volumes: Vec<(usize, Option<usize>, u64)>,
}

impl Seen {
    fn note(&mut self, event: WriteProgressEvent<'_>) {
        self.kinds.insert(match event {
            WriteProgressEvent::OperationStarted { .. } => "operation started",
            WriteProgressEvent::EntryStarted { .. } => "entry started",
            WriteProgressEvent::EntryFinished { index, .. } => {
                self.entries_finished.push(index);
                "entry finished"
            }
            WriteProgressEvent::Advanced { .. } => "advanced",
            WriteProgressEvent::BytesWritten { completed_bytes } => {
                self.written.push(completed_bytes);
                "bytes written"
            }
            WriteProgressEvent::VolumeFinished {
                volume_index,
                total_volumes,
                bytes,
            } => {
                self.volumes.push((volume_index, total_volumes, bytes));
                "volume finished"
            }
            WriteProgressEvent::OperationFinished {
                operation,
                total_bytes,
                ..
            } => {
                if operation == WriteOperation::Emission {
                    self.emitted = total_bytes;
                }
                "operation finished"
            }
            _ => "other",
        });
    }
}

const EVERY_WRITER: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

#[test]
fn every_format_reports_the_same_kinds_of_events() {
    // Five random bits a byte: worth coding, and still several volumes.
    let mut state = 1u32;
    let data: Vec<u8> = (0..200_000)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8 & 31
        })
        .collect();
    let common = [
        "advanced",
        "entry finished",
        "entry started",
        "operation finished",
        "operation started",
    ];
    for format in EVERY_WRITER {
        for store in [true, false] {
            // A RAR 1.3 set holds one member, so every set here does.
            for (output, names) in [
                ("stream", &["FIRST", "SECOND"][..]),
                ("path", &["FIRST", "SECOND"]),
                ("volumes", &["FIRST"]),
            ] {
                let case = format!("{format:?}, store={store}, {output}");
                let volumes = output == "volumes";
                let mut builder = rars::Builder::new(format)
                    .store(store)
                    .volume_size(volumes.then_some(30_000));
                for name in names {
                    builder
                        .add_bytes(name.as_bytes().to_vec(), data.clone(), None, None)
                        .unwrap();
                }
                let seen = Mutex::new(Seen::default());
                let report = |event: WriteProgressEvent<'_>| seen.lock().unwrap().note(event);
                let lengths: Vec<u64> = match output {
                    "stream" => {
                        vec![builder.to_bytes_with_progress(Some(&report)).unwrap().len() as u64]
                    }
                    "path" => {
                        let scratch = scratch::case("event-kinds");
                        let path = scratch.join("out.rar");
                        builder.write_to_path(&path, Some(&report)).unwrap();
                        vec![std::fs::metadata(&path).unwrap().len()]
                    }
                    _ => builder
                        .build_volumes(Some(&report))
                        .unwrap()
                        .iter()
                        .map(|volume| volume.len() as u64)
                        .collect(),
                };

                let mut seen = seen.into_inner().unwrap();
                let own = if volumes {
                    "volume finished"
                } else {
                    "bytes written"
                };
                let expected = common.into_iter().chain([own]).collect();
                assert_eq!(seen.kinds, expected, "{case}");
                seen.entries_finished.sort();
                let every_entry: Vec<_> = (0..names.len()).collect();
                assert_eq!(seen.entries_finished, every_entry, "{case}");
                if volumes {
                    assert!(lengths.len() > 2, "{case}");
                    for (index, (volume, len)) in seen.volumes.iter().zip(&lengths).enumerate() {
                        assert_eq!((volume.0, volume.2), (index, *len), "{case}");
                    }
                    assert_eq!(seen.volumes.len(), lengths.len(), "{case}");
                    let total = seen.volumes.last().unwrap().1;
                    assert_eq!(total, Some(lengths.len()), "{case}");
                } else {
                    assert!(seen.written.windows(2).all(|pair| pair[0] < pair[1]));
                    assert_eq!(seen.written.last(), Some(&lengths[0]), "{case}");
                    assert_eq!(seen.emitted, Some(lengths[0]), "{case}");
                }
            }
        }
    }
}

#[test]
fn a_member_that_fails_is_never_reported_finished() {
    for format in EVERY_WRITER {
        for store in [true, false] {
            for volume_size in [None, Some(1000)] {
                // One byte more than it declares, found once the rest is written.
                let source = EntrySource::from_opener(5000, || {
                    Ok(Box::new(Cursor::new(
                        (0..5001u32)
                            .map(|at| ((at * at) >> 5) as u8)
                            .collect::<Vec<_>>(),
                    )))
                });
                let mut builder = rars::Builder::new(format)
                    .store(store)
                    .volume_size(volume_size);
                builder
                    .add_source(b"FILE".to_vec(), source, None, None)
                    .unwrap();
                let seen = Mutex::new(Seen::default());
                let report = |event: WriteProgressEvent<'_>| seen.lock().unwrap().note(event);
                let result = match volume_size {
                    Some(_) => builder.build_volumes(Some(&report)).map(drop),
                    None => builder.to_bytes_with_progress(Some(&report)).map(drop),
                };
                let case = format!("{format:?}, store={store}, {volume_size:?}");
                assert_eq!(
                    result.unwrap_err().kind(),
                    rars::ErrorKind::SourceChanged,
                    "{case}"
                );
                assert!(seen.lock().unwrap().entries_finished.is_empty(), "{case}");
            }
        }
    }
}

/// A caller's output may hold something already, which the write did not add.
#[test]
fn written_bytes_leave_out_what_the_output_already_held() {
    for level in [0, 1] {
        let entry = ArchiveEntry::new(
            b"file".to_vec(),
            EntrySource::from_bytes(vec![b'a'; 100_000]),
        );
        let seen = Mutex::new(Seen::default());
        let report = |event: WriteProgressEvent<'_>| seen.lock().unwrap().note(event);
        let mut output = Cursor::new(vec![0; 5000]);
        output.set_position(5000);
        let recovery = cfg!(feature = "recovery").then_some(5);
        rar50::write_readable_archive_with_progress(
            &[entry],
            WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only())
                .with_compression_level(level),
            ArchiveExtras::default().with_recovery_percent(recovery),
            &WriterResources::default(),
            Some(&report),
            &mut output,
        )
        .unwrap();
        let written = output.get_ref().len() as u64 - 5000;
        let seen = seen.into_inner().unwrap();
        assert_eq!(seen.written.last(), Some(&written), "level {level}");
        assert_eq!(seen.emitted, Some(written), "level {level}");
    }
}

#[cfg(feature = "parallel")]
#[test]
fn emission_events_come_in_one_order_at_any_thread_count() {
    let members: Vec<Vec<u8>> = (0..12usize)
        .map(|member| {
            (0..90_000 + member)
                .map(|at| (((at * at) >> 7) ^ member) as u8 & 63)
                .collect()
        })
        .collect();
    for level in [0, 2] {
        for volume_size in [None, Some(50_000)] {
            let run = |threads: usize| {
                let mut builder = rars::Builder::new(ArchiveVersion::Rar50)
                    .compression_level(Some(level))
                    .volume_size(volume_size);
                for (index, data) in members.iter().enumerate() {
                    builder
                        .add_bytes(format!("m{index}").into_bytes(), data.clone(), None, None)
                        .unwrap();
                }
                let events = Mutex::new(Vec::new());
                let report = |event: WriteProgressEvent<'_>| {
                    if matches!(
                        event,
                        WriteProgressEvent::BytesWritten { .. }
                            | WriteProgressEvent::VolumeFinished { .. }
                    ) {
                        events.lock().unwrap().push(format!("{event:?}"));
                    }
                };
                rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap()
                    .install(|| match volume_size {
                        Some(_) => builder.build_volumes(Some(&report)).map(drop),
                        None => builder.to_bytes_with_progress(Some(&report)).map(drop),
                    })
                    .unwrap();
                events.into_inner().unwrap()
            };
            let one = run(1);
            assert!(!one.is_empty());
            for threads in [2, 16] {
                assert_eq!(run(threads), one, "level {level}, {volume_size:?}");
            }
        }
    }
}
