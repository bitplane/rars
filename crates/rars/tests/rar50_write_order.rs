#![cfg(feature = "write")]

use crate::family_writers::rar50::{
    write_archive_to_path, write_streaming_archive_to, ArchiveExtras,
};
use crate::scratch;
use rars::atomic64::AtomicU64;
use rars::rar50::{self, ArchiveEntry, WriterOptions};
use rars::{ArchiveVersion, EntrySource, FeatureSet, WriterResources};
use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

/// Tells how much of an archive has been written from outside the writer.
struct Counted<'a>(&'a mut Vec<u8>, Arc<AtomicU64>);

impl Write for Counted<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(bytes);
        self.1.store(self.0.len() as u64, Ordering::SeqCst);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn member(index: usize) -> Vec<u8> {
    let mut state = index as u32 + 1;
    (0..16 * 1024)
        .map(|offset| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if offset % 3 == 0 {
                (state >> 24) as u8
            } else {
                b'a' + (offset % 7) as u8
            }
        })
        .collect()
}

/// The size of the one file in `dir`, whatever the writer calls it until it's done.
fn size_of_only_file(dir: &Path) -> u64 {
    let files: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
    assert_eq!(files.len(), 1);
    files[0].as_ref().unwrap().metadata().unwrap().len()
}

fn written_when_the_last_is_opened(options: WriterOptions, to_path: bool) -> (Vec<u8>, u64) {
    let root = scratch::case("write-order");
    let count = 200;
    let written = Arc::new(AtomicU64::new(0));
    let at_last_open = Arc::new(OnceLock::new());
    let entries: Vec<_> = (0..count)
        .map(|index| {
            let data = member(index);
            let source = if index + 1 == count {
                let (written, seen) = (Arc::clone(&written), Arc::clone(&at_last_open));
                let root = root.to_path_buf();
                EntrySource::from_opener(data.len() as u64, move || {
                    seen.get_or_init(|| {
                        if to_path {
                            size_of_only_file(&root)
                        } else {
                            written.load(Ordering::SeqCst)
                        }
                    });
                    Ok(Box::new(Cursor::new(data.clone())))
                })
            } else {
                EntrySource::from_bytes(data)
            };
            ArchiveEntry::new(format!("member{index:04}.txt").into_bytes(), source)
                .with_mtime(Some(0x5000_0000))
        })
        .collect();
    let write = || {
        let (extras, resources) = (ArchiveExtras::default(), WriterResources::default());
        if to_path {
            let path = root.join("archive.rar");
            return write_archive_to_path(&entries, options, extras, &resources, &path);
        }
        let mut archive = Vec::new();
        let mut output = Counted(&mut archive, Arc::clone(&written));
        write_streaming_archive_to(&entries, options, extras, &resources, &mut output)?;
        Ok(archive)
    };
    #[cfg(feature = "parallel")]
    let written_archive = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap()
        .install(write);
    #[cfg(not(feature = "parallel"))]
    let written_archive = write();
    let archive = written_archive.unwrap();
    rars::ArchiveReader::read(&archive)
        .unwrap()
        .test(None)
        .unwrap();
    let at_last_open = *at_last_open.get().unwrap();
    (archive, at_last_open)
}

fn first_member_at(archive: &[u8]) -> u64 {
    archive
        .windows(14)
        .position(|window| window == b"member0000.txt")
        .unwrap() as u64
}

#[test]
fn the_first_member_is_written_before_the_last_is_read() {
    // A solid wave is a run per thread, each at least 1 MiB, so two threads
    // and a small dictionary take these members in several waves.
    for (level, solid) in [(3, false), (3, true), (0, false)] {
        let mut features = FeatureSet::store_only();
        features.solid = solid;
        let options = WriterOptions::new(ArchiveVersion::Rar50, features)
            .with_compression_level(level)
            .with_dictionary_size(256 * 1024);
        let (archive, at_last_open) = written_when_the_last_is_opened(options, false);
        assert!(
            at_last_open > first_member_at(&archive),
            "level {level}, solid {solid}: nothing of the first member was written before the last was opened"
        );
    }
}

#[test]
fn with_quick_open_the_first_member_reaches_the_file_before_the_last_is_read() {
    let mut features = FeatureSet::store_only();
    features.quick_open = true;
    let options = WriterOptions::new(ArchiveVersion::Rar50, features)
        .with_compression_level(3)
        .with_dictionary_size(256 * 1024);
    let (archive, at_last_open) = written_when_the_last_is_opened(options, true);
    assert!(
        at_last_open > first_member_at(&archive),
        "nothing of the first member was written before the last was opened"
    );
}

fn to_path_and_streamed(
    entries: &[ArchiveEntry],
    options: WriterOptions,
    extras: ArchiveExtras<'_>,
) -> (Vec<u8>, Vec<u8>) {
    let resources = WriterResources::default();
    let root = scratch::case("to-path-and-streamed");
    let path = root.join("archive.rar");
    let to_path =
        write_archive_to_path(entries, options, extras.clone(), &resources, &path).unwrap();
    let mut streamed = Vec::new();
    write_streaming_archive_to(entries, options, extras, &resources, &mut streamed).unwrap();
    (to_path, streamed)
}

#[test]
fn file_and_stream_outputs_extract_the_same_with_every_layout_feature() {
    let data: Vec<Vec<u8>> = [0, 1, 300_000, 40_000, 0, 1_200_000]
        .iter()
        .enumerate()
        .map(|(index, &len)| member(index).into_iter().cycle().take(len).collect())
        .collect();
    let encryption = if cfg!(feature = "encryption") {
        vec![false, true]
    } else {
        vec![false]
    };
    let recovery = if cfg!(feature = "recovery") {
        vec![None, Some(5)]
    } else {
        vec![None]
    };
    for solid in [false, true] {
        for quick_open in [false, true] {
            for &header_encryption in &encryption {
                for &recovery_percent in &recovery {
                    let password = header_encryption.then_some(b"secret".as_slice());
                    let entries: Vec<_> = data
                        .iter()
                        .enumerate()
                        .map(|(index, bytes)| {
                            let entry = ArchiveEntry::new(
                                format!("member{index}.bin").into_bytes(),
                                EntrySource::from_bytes(bytes.clone()),
                            )
                            .with_mtime(Some(0x5000_0000));
                            match password {
                                Some(password) => entry.with_password(password.to_vec()),
                                None => entry,
                            }
                        })
                        .collect();
                    let mut features = FeatureSet::store_only();
                    features.solid = solid;
                    features.quick_open = quick_open;
                    features.header_encryption = header_encryption;
                    let options = WriterOptions::new(ArchiveVersion::Rar50, features)
                        .with_compression_level(1);
                    let extras = ArchiveExtras::default().with_recovery_percent(recovery_percent);
                    let (to_path, streamed) = to_path_and_streamed(&entries, options, extras);
                    let case = format!(
                        "solid {solid}, quick open {quick_open}, header encryption \
                         {header_encryption}, recovery {recovery_percent:?}"
                    );
                    if !header_encryption {
                        assert!(to_path == streamed, "{case}: outputs differ");
                    }
                    for archive in [&to_path, &streamed] {
                        let read_options = match password {
                            Some(password) => rars::ArchiveReadOptions::with_password(password),
                            None => rars::ArchiveReadOptions::new(),
                        };
                        let reader =
                            rars::ArchiveReader::read_with_options(archive, read_options).unwrap();
                        reader.test(password).unwrap();
                        if header_encryption && quick_open {
                            // Behind encrypted headers UnRAR reads headers
                            // from the quick-open record only when a file
                            // comes right after the main header.
                            let parsed =
                                rar50::Archive::parse_with_password(archive, password).unwrap();
                            assert!(
                                matches!(parsed.blocks.first(), Some(rar50::Block::File(_))),
                                "{case}: a file follows the main header"
                            );
                        }
                        for (index, bytes) in data.iter().enumerate() {
                            let name = format!("member{index}.bin");
                            assert_eq!(
                                reader
                                    .read_member(name.as_bytes(), password)
                                    .unwrap()
                                    .as_ref(),
                                Some(bytes),
                                "{case}: {name}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn with_quick_open_comments_services_and_empty_archives_match_a_stream_output() {
    let mut features = FeatureSet::store_only();
    features.quick_open = true;
    let options = WriterOptions::new(ArchiveVersion::Rar50, features).with_compression_level(1);
    let with_services: Vec<_> = (0..3)
        .map(|index| {
            ArchiveEntry::new(
                format!("member{index}.txt").into_bytes(),
                EntrySource::from_bytes(member(index)),
            )
            .with_mtime(Some(0x5000_0000))
            .with_service(rar50::ServiceEntry::new(
                b"CMT".to_vec(),
                b"a file comment".to_vec(),
            ))
        })
        .collect();
    for entries in [Vec::new(), with_services] {
        for comment in [None, Some(b"an archive comment".as_slice())] {
            let extras = match comment {
                Some(comment) => ArchiveExtras::default().with_comment(comment),
                None => ArchiveExtras::default(),
            };
            let (to_path, streamed) = to_path_and_streamed(&entries, options, extras);
            assert!(
                to_path == streamed,
                "{} members, comment {}: outputs differ",
                entries.len(),
                comment.is_some()
            );
            rars::ArchiveReader::read(&to_path)
                .unwrap()
                .test(None)
                .unwrap();
        }
    }
}
