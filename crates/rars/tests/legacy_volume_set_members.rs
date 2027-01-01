#![cfg(feature = "write")]

use crate::sinks;
use sinks::Capture;

use crate::family_writers::rar15_40::{write_volumes_to, StreamingEntry, WriterOptions};
use rars::rar15_40::{extract_volumes_to, Archive, CollectedVolumes, EntrySource, MemberCoding};
use rars::{ArchiveReadOptions, ArchiveVersion, FeatureSet, WriterResources};
use std::cell::RefCell;
use std::rc::Rc;

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|i| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            if i % 3 == 0 {
                (state >> 24) as u8
            } else {
                b"several members, one set "[i % 25]
            }
        })
        .collect()
}

fn file(name: &str, data: Vec<u8>) -> StreamingEntry {
    StreamingEntry::new(name.as_bytes().to_vec(), EntrySource::from_bytes(data))
        .with_file_time(0x5a21_3c4d)
        .with_file_attr(0x20)
        .with_host_os(2)
}

fn directory(name: &str) -> StreamingEntry {
    StreamingEntry::new(
        name.as_bytes().to_vec(),
        EntrySource::from_bytes(Vec::new()),
    )
    .with_file_time(0x5a21_3c4d)
    .with_file_attr(0x10)
    .with_host_os(2)
}

fn write(
    entries: &[StreamingEntry],
    options: WriterOptions,
    coding: MemberCoding,
    volume_size: usize,
) -> rars::Result<Vec<Vec<u8>>> {
    let mut sink = CollectedVolumes::new();
    write_volumes_to(
        entries,
        options,
        coding,
        volume_size,
        &mut sink,
        &WriterResources::default(),
        None,
    )?;
    Ok(sink.take())
}

#[derive(Debug, PartialEq)]
struct Extracted {
    name: Vec<u8>,
    is_directory: bool,
    data: Vec<u8>,
}

fn extract(volumes: &[Vec<u8>], password: Option<&[u8]>) -> Vec<Extracted> {
    let archives: Vec<_> = volumes
        .iter()
        .map(|volume| Archive::parse_with_password(volume, password).unwrap())
        .collect();
    extract_archives(&archives, password).unwrap()
}

fn extract_archives(archives: &[Archive], password: Option<&[u8]>) -> rars::Result<Vec<Extracted>> {
    let options = match password {
        Some(password) => ArchiveReadOptions::with_password(password),
        None => ArchiveReadOptions::default(),
    };
    let found = RefCell::new(Vec::new());
    extract_volumes_to(archives, options, |meta| {
        let data = Rc::new(RefCell::new(Vec::new()));
        found
            .borrow_mut()
            .push((meta.name.clone(), meta.is_directory, Rc::clone(&data)));
        Ok(Box::new(Capture(data)))
    })?;
    Ok(found
        .into_inner()
        .into_iter()
        .map(|(name, is_directory, data)| Extracted {
            name,
            is_directory,
            data: data.borrow().clone(),
        })
        .collect())
}

fn expected(entries: &[(&str, Option<Vec<u8>>)]) -> Vec<Extracted> {
    entries
        .iter()
        .map(|(name, data)| Extracted {
            name: name.as_bytes().to_vec(),
            is_directory: data.is_none(),
            data: data.clone().unwrap_or_default(),
        })
        .collect()
}

#[test]
fn stored_members_pack_one_after_another_across_volumes() {
    let a = bytes(7_000, 1);
    let b = bytes(300, 2);
    let c = bytes(5_000, 3);
    let entries = [
        file("a.bin", a.clone()),
        file("b.nfo", b.clone()),
        file("c.bin", c.clone()),
    ];
    for target in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let options = WriterOptions::new(target, FeatureSet::store_only());
        let volumes = write(&entries, options, MemberCoding::Stored, 3000).unwrap();
        assert!(volumes.iter().all(|volume| volume.len() <= 3000));
        // 12,300 bytes in 3,000-byte volumes: had each member started a fresh
        // volume, the set would need seven.
        assert_eq!(volumes.len(), 5, "{target:?}");
        assert_eq!(
            extract(&volumes, None),
            expected(&[
                ("a.bin", Some(a.clone())),
                ("b.nfo", Some(b.clone())),
                ("c.bin", Some(c.clone()))
            ]),
            "{target:?}"
        );
    }
}

fn tree() -> (Vec<StreamingEntry>, Vec<Extracted>) {
    let a = bytes(9_000, 4);
    let c = bytes(2_500, 5);
    let entries = vec![
        directory("dir"),
        file("dir/a.txt", a.clone()),
        file("dir/empty", Vec::new()),
        directory("dir/sub"),
        file("dir/sub/c.txt", c.clone()),
    ];
    let expected = expected(&[
        ("dir", None),
        ("dir/a.txt", Some(a)),
        ("dir/empty", Some(Vec::new())),
        ("dir/sub", None),
        ("dir/sub/c.txt", Some(c)),
    ]);
    (entries, expected)
}

#[test]
fn directories_and_empty_files_sit_between_split_members() {
    let (entries, expected) = tree();
    for target in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        for coding in [MemberCoding::Stored, MemberCoding::Compressed] {
            let options = WriterOptions::new(target, FeatureSet::store_only());
            let volumes = write(&entries, options, coding.clone(), 2000).unwrap();
            assert!(volumes.len() > 1, "{target:?} {coding:?}");
            assert!(volumes.iter().all(|volume| volume.len() <= 2000));
            assert_eq!(extract(&volumes, None), expected, "{target:?} {coding:?}");
        }
    }
}

#[test]
fn compressed_sets_can_be_solid_encrypted_or_both() {
    let (entries, expected) = tree();
    let with_password: Vec<_> = entries
        .iter()
        .cloned()
        .map(|entry| entry.with_password(b"secret".to_vec()))
        .collect();
    for target in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        for (solid, header_encryption, password) in [
            (true, false, None),
            (false, false, Some(&b"secret"[..])),
            (true, false, Some(&b"secret"[..])),
            (false, true, Some(&b"secret"[..])),
        ] {
            if password.is_some() && !cfg!(feature = "encryption") {
                continue;
            }
            if header_encryption && target == ArchiveVersion::Rar20 {
                continue;
            }
            let mut features = FeatureSet::store_only();
            features.solid = solid;
            features.header_encryption = header_encryption;
            let entries = if password.is_some() {
                &with_password
            } else {
                &entries
            };
            let options = WriterOptions::new(target, features);
            let volumes = write(entries, options, MemberCoding::Compressed, 2000).unwrap();
            assert_eq!(
                extract(&volumes, password),
                expected,
                "{target:?} solid={solid} headers={header_encryption}"
            );
        }
    }
}

#[test]
fn old_volumes_end_mid_member_so_readers_move_on() {
    // RAR 1.5 and 2.0 volumes have no end block: RAR and UnRAR open the next
    // volume only when the last member in this one continues there, and
    // otherwise stop, reporting success, with members still unread.
    let a = bytes(700, 6);
    let b = bytes(900, 7);
    let entries = [
        file("a.bin", a.clone()),
        file("one", vec![b'z']),
        directory("dir"),
        file("b.bin", b.clone()),
    ];
    let expected = expected(&[
        ("a.bin", Some(a)),
        ("one", Some(vec![b'z'])),
        ("dir", None),
        ("b.bin", Some(b)),
    ]);
    for target in [ArchiveVersion::Rar15, ArchiveVersion::Rar20] {
        let options = WriterOptions::new(target, FeatureSet::store_only());
        for volume_size in 300..=900 {
            let volumes = write(&entries, options, MemberCoding::Stored, volume_size).unwrap();
            let (last, rest) = volumes.split_last().unwrap();
            for volume in rest {
                assert!(volume.len() <= volume_size);
                let archive = Archive::parse(volume).unwrap();
                let tail = archive.files().last().unwrap();
                assert!(
                    tail.is_split_after(),
                    "{target:?} at {volume_size}: a volume ends after {}",
                    tail.name_lossy()
                );
            }
            assert!(last.len() <= volume_size);
            assert_eq!(
                extract(&volumes, None),
                expected,
                "{target:?} {volume_size}"
            );
        }
    }
}

/// The Builder takes any number of members into a legacy set, reads each as
/// it is packed, and writes the set the streaming writer the CLI uses does.
#[test]
fn the_builder_writes_the_set_the_streaming_writer_does() {
    const MODE: u32 = 0o100644;
    let members = [
        ("a.bin", bytes(7_000, 1)),
        ("b.nfo", bytes(300, 2)),
        ("c.bin", bytes(5_000, 3)),
    ];
    let wanted: Vec<_> = members
        .iter()
        .map(|(name, data)| (*name, Some(data.clone())))
        .collect();
    for target in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        for (coding, solid) in [
            (MemberCoding::Stored, false),
            (MemberCoding::Compressed, false),
            (MemberCoding::Compressed, true),
        ] {
            let case = format!("{target:?} {coding:?} solid {solid}");
            let mut builder = rars::Builder::new(target)
                .store(coding == MemberCoding::Stored)
                .solid(solid)
                .volume_size(Some(3000));
            for (index, (name, data)) in members.iter().enumerate() {
                let name = name.as_bytes().to_vec();
                if index == 0 {
                    builder
                        .add_bytes(name, data.clone(), None, Some(MODE))
                        .unwrap();
                } else {
                    let source = EntrySource::from_bytes(data.clone());
                    builder.add_source(name, source, None, Some(MODE)).unwrap();
                }
            }
            let mut sink = CollectedVolumes::new();
            builder
                .write_volumes_to(&mut sink, &WriterResources::default(), None)
                .unwrap();
            let built = sink.take();
            assert!(built.len() > 1, "{case}");
            assert!(builder.build_volumes(None).unwrap() == built, "{case}");

            let entries: Vec<_> = members
                .iter()
                .map(|(name, data)| {
                    StreamingEntry::new(
                        name.as_bytes().to_vec(),
                        EntrySource::from_bytes(data.clone()),
                    )
                    .with_file_attr(MODE)
                })
                .collect();
            let mut features = FeatureSet::store_only();
            features.solid = solid;
            let streamed = write(
                &entries,
                WriterOptions::new(target, features),
                coding.clone(),
                3000,
            )
            .unwrap();
            assert!(built == streamed, "{case}");
            assert_eq!(extract(&built, None), expected(&wanted), "{case}");
        }
    }
}

/// One member split across a set carries the flags a reader needs to follow
/// it, and a password-protected one refuses to extract without the password.
#[test]
fn a_split_member_keeps_its_flags_and_needs_its_password() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Protection {
        None,
        Password,
        Headers,
    }
    let data = bytes(9_000, 8);
    for target in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        for coding in [MemberCoding::Stored, MemberCoding::Compressed] {
            for protection in [Protection::None, Protection::Password, Protection::Headers] {
                if protection != Protection::None && !cfg!(feature = "encryption") {
                    continue;
                }
                let rar3 = matches!(target, ArchiveVersion::Rar30 | ArchiveVersion::Rar40);
                if protection == Protection::Headers && !rar3 {
                    continue;
                }
                let case = format!("{target:?} {coding:?} {protection:?}");
                let password = (protection != Protection::None).then_some(&b"secret"[..]);
                let mut features = FeatureSet::store_only();
                features.header_encryption = protection == Protection::Headers;
                let mut entry = file("split.bin", data.clone());
                if let Some(password) = password {
                    entry = entry.with_password(password.to_vec());
                }
                let volumes = write(
                    &[entry],
                    WriterOptions::new(target, features),
                    coding.clone(),
                    2000,
                )
                .unwrap();
                assert!(volumes.len() > 1, "{case}");

                if protection == Protection::Headers {
                    assert!(
                        matches!(Archive::parse(&volumes[0]), Err(rars::Error::NeedPassword)),
                        "{case}"
                    );
                }
                let archives: Vec<_> = volumes
                    .iter()
                    .map(|volume| Archive::parse_with_password(volume, password).unwrap())
                    .collect();
                assert!(archives[0].main.is_volume(), "{case}");
                assert!(archives[0].main.is_first_volume(), "{case}");
                assert_eq!(
                    archives[0].main.has_encrypted_headers(),
                    protection == Protection::Headers,
                    "{case}"
                );
                let first = archives[0].files().next().unwrap();
                assert!(first.is_split_after(), "{case}");
                match target {
                    ArchiveVersion::Rar20 => assert_eq!(first.unp_ver, 20, "{case}"),
                    ArchiveVersion::Rar29 => assert_eq!(first.unp_ver, 29, "{case}"),
                    _ => {}
                }
                assert_eq!(first.is_encrypted(), password.is_some(), "{case}");

                if protection == Protection::Password {
                    assert!(
                        matches!(
                            extract_archives(&archives, None),
                            Err(rars::Error::NeedPassword)
                        ),
                        "{case}"
                    );
                    if target != ArchiveVersion::Rar15 && target != ArchiveVersion::Rar20 {
                        // Every volume repeats the member's salt.
                        assert!(first.salt.is_some(), "{case}");
                        for archive in &archives[1..] {
                            let part = archive.files().next().unwrap();
                            assert_eq!(part.salt, first.salt, "{case}");
                        }
                    }
                    if rar3 {
                        // A part's CRC covers its encrypted bytes.
                        let packed = first.packed_data(&archives[0]).unwrap();
                        assert_eq!(first.file_crc, rars::crc32::crc32(&packed), "{case}");
                    }
                }
                if password.is_some() {
                    assert!(
                        matches!(
                            extract_archives(&archives, Some(b"wrong")),
                            Err(rars::Error::AtEntry { source, .. })
                                if *source == rars::Error::WrongPasswordOrCorruptData
                        ),
                        "{case}"
                    );
                }
                assert_eq!(
                    extract_archives(&archives, password).unwrap(),
                    expected(&[("split.bin", Some(data.clone()))]),
                    "{case}"
                );
            }
        }
    }
}

/// A member is held from when it starts until its last fragment is written,
/// so starts less finishes is how many a set holds at once. One already coded
/// is charged for its packed form alone, which lets the next one in early.
#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
#[test]
fn a_memory_limit_bounds_the_members_a_set_holds() {
    use rars::WriteProgressEvent;
    use std::sync::Mutex;

    let entries: Vec<_> = (0..12)
        .map(|index| file(&format!("m{index:02}.bin"), bytes(60_000, index + 1)))
        .collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(8)
        .build()
        .unwrap();
    let write = |entries: &[StreamingEntry], target, resources: &WriterResources| {
        // The members held now, and the most there have been.
        let held = Mutex::new((0usize, 0usize));
        let report = |event: WriteProgressEvent<'_>| {
            let mut held = held.lock().unwrap();
            match event {
                WriteProgressEvent::EntryStarted { .. } => held.0 += 1,
                WriteProgressEvent::EntryFinished { .. } => held.0 -= 1,
                _ => {}
            }
            held.1 = held.1.max(held.0);
        };
        let mut sink = CollectedVolumes::new();
        pool.install(|| {
            write_volumes_to(
                entries,
                WriterOptions::new(target, FeatureSet::store_only()).with_compression_level(3),
                MemberCoding::Compressed,
                100_000,
                &mut sink,
                resources,
                Some(&report),
            )
        })
        .unwrap();
        let most = held.lock().unwrap().1;
        (sink.take(), most)
    };
    for target in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let one = WriterResources::new(u64::MAX);
        write(&entries[..1], target, &one);
        let one = one.workspace_peak();

        let roomy = WriterResources::new(u64::MAX);
        let (expected, unlimited) = write(&entries, target, &roomy);
        assert!(expected.len() > 2, "{target:?}");
        assert!(roomy.workspace_peak() > one * 2, "{target:?}");

        let limit = one + one / 2;
        let tight = WriterResources::default().with_memory_limit(limit);
        let (volumes, limited) = write(&entries, target, &tight);
        assert!(
            limited < unlimited,
            "{target:?}: {limited} held, {unlimited} without a limit"
        );
        assert!(tight.workspace_peak() <= limit, "{target:?}");
        assert!(volumes == expected, "{target:?}: the limit changed the set");
    }
}
