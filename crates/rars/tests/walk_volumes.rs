#![cfg(feature = "write")]

use crate::archive_sets::later;
use crate::data;
use crate::reading;
use crate::scratch;
use crate::sinks;
use data::{half_noise, noise};
use sinks::SyncCapture;

use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, ErrorKind, ExtractOptions, ExtractionDecision,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const VERSIONS: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

type Members = BTreeMap<usize, (Vec<u8>, Vec<u8>)>;

/// Stored members named `m0`, `m1`, ..., the largest split over many volumes.
fn build_set(version: ArchiveVersion) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut builder = Builder::new(version).store(true).volume_size(Some(4096));
    // Legacy volume writing takes one member, so those sets are one long split.
    let lengths: &[usize] = if version.family() == rars::ArchiveFamily::Rar50Plus {
        &[200, 30_000, 900, 9_000]
    } else {
        &[30_000]
    };
    let mut expected = Vec::new();
    for (index, &len) in lengths.iter().enumerate() {
        let data = noise(index as u32, len);
        builder
            .add_bytes(format!("m{index}").into_bytes(), data.clone(), None, None)
            .unwrap();
        expected.push(data);
    }
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 4, "{version:?}: need many volumes");
    (expected, volumes)
}

fn opened(volumes: &[Vec<u8>]) -> Archive<'static> {
    Archive::open(volumes).unwrap()
}

fn arriving(volumes: &[Vec<u8>]) -> Archive<'static> {
    Archive::open(volumes[0].clone())
        .unwrap()
        .arriving(later(volumes))
}

fn walk(archive: &Archive<'_>, select: Option<&[usize]>) -> rars::Result<Members> {
    let mut members = BTreeMap::new();
    let sink = |member: &ArchiveMember| {
        let data = Arc::new(Mutex::new(Vec::new()));
        let name = member.meta.name.clone();
        members.insert(member.index(), (name, Arc::clone(&data)));
        Ok(ExtractionDecision::Extract(Box::new(SyncCapture(data))))
    };
    match select {
        Some(select) => archive.extract_members_to(select, sink),
        None => archive.extract_to(sink),
    }?;
    Ok(members
        .into_iter()
        .map(|(index, (name, data))| (index, (name, std::mem::take(&mut *data.lock().unwrap()))))
        .collect())
}

fn numbered(expected: &[Vec<u8>]) -> Members {
    expected
        .iter()
        .enumerate()
        .map(|(index, data)| (index, (format!("m{index}").into_bytes(), data.clone())))
        .collect()
}

#[test]
fn opened_and_arriving_sets_number_and_extract_every_member_alike() {
    for version in VERSIONS {
        let (expected, volumes) = build_set(version);
        let opened = walk(&opened(&volumes), None).unwrap();
        let arriving = walk(&arriving(&volumes), None).unwrap();
        assert_eq!(opened, numbered(&expected), "{version:?}");
        assert_eq!(arriving, opened, "{version:?}");
    }
}

#[test]
fn a_selection_stops_asking_for_volumes_once_its_last_member_verifies() {
    let (expected, volumes) = build_set(ArchiveVersion::Rar50);
    let pulled = Arc::new(AtomicUsize::new(0));
    let later = later(&volumes).into_iter().inspect({
        let pulled = Arc::clone(&pulled);
        move |_| {
            pulled.fetch_add(1, Ordering::Relaxed);
        }
    });
    let arriving = Archive::open(volumes[0].clone()).unwrap().arriving(later);
    let arriving = walk(&arriving, Some(&[0])).unwrap();
    let mut wanted = numbered(&expected);
    wanted.retain(|&index, _| index == 0);
    assert_eq!(arriving, wanted);
    let pulled = pulled.load(Ordering::Relaxed);
    assert!(pulled < volumes.len() - 1, "pulled {pulled} later volumes");
    assert_eq!(walk(&opened(&volumes), Some(&[0])).unwrap(), wanted);
}

/// Flips a byte of `data` where it lies in a volume after the first.
fn corrupt_in_a_later_volume(volumes: &mut [Vec<u8>], data: &[u8]) {
    for volume in &mut volumes[1..] {
        for start in (0..data.len() - 32).step_by(256) {
            let needle = &data[start..start + 32];
            if let Some(at) = volume.windows(32).position(|window| window == needle) {
                volume[at + 16] ^= 1;
                return;
            }
        }
    }
    panic!("member data not found in a later volume");
}

#[test]
fn the_last_chosen_member_failing_its_check_fails_the_selection() {
    for version in VERSIONS {
        let (expected, mut volumes) = build_set(version);
        // The member split over most of the set.
        let chosen = usize::from(version.family() == rars::ArchiveFamily::Rar50Plus);
        corrupt_in_a_later_volume(&mut volumes, &expected[chosen]);
        for archive in [opened(&volumes), arriving(&volumes)] {
            let error = walk(&archive, Some(&[chosen])).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::ChecksumMismatch,
                "{version:?}: {error}"
            );
        }

        let root = scratch::case("walk-volumes-corrupt");
        let chosen_only = [chosen];
        let options = ExtractOptions::new().members(&chosen_only);
        let result = opened(&volumes).extract_all_with_options(&*root, options);
        assert!(result.is_err(), "{version:?}");
        let name = format!("m{chosen}");
        assert!(
            !root.join(&name).exists(),
            "{version:?}: {name} was published"
        );
    }
}

/// Renames every RAR 5 file header named `from` to `to`, a name of the same length, fixing up each
/// header's CRC. The builder refuses two members of one name.
fn rename_rar5_member(volume: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut at = 0;
    while let Some(found) = volume[at..]
        .windows(from.len())
        .position(|window| window == from)
    {
        let name = at + found;
        at = name + 1;
        // A header is its CRC, its vint size, then the bytes the CRC covers with the size.
        for start in name.saturating_sub(64)..name {
            let (mut size, mut shift, mut body) = (0usize, 0, start + 4);
            while let Some(&byte) = volume.get(body) {
                size |= usize::from(byte & 0x7f) << shift;
                shift += 7;
                body += 1;
                if byte & 0x80 == 0 || shift > 21 {
                    break;
                }
            }
            let end = body + size;
            if end < name + from.len() || end > volume.len() {
                continue;
            }
            let stored = u32::from_le_bytes(volume[start..start + 4].try_into().unwrap());
            if crc32fast::hash(&volume[start + 4..end]) != stored {
                continue;
            }
            volume[name..name + to.len()].copy_from_slice(to);
            let crc = crc32fast::hash(&volume[start + 4..end]);
            volume[start..start + 4].copy_from_slice(&crc.to_le_bytes());
            break;
        }
    }
}

#[test]
fn a_later_member_refused_before_it_opens_does_not_fail_a_finished_selection() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    for (index, len) in [200, 9_000, 30_000, 900].into_iter().enumerate() {
        builder
            .add_bytes(
                format!("m{index}").into_bytes(),
                noise(index as u32, len),
                None,
                None,
            )
            .unwrap();
    }
    let bytes = builder.build_volumes(None).unwrap();
    // The same set again with the refused member named as the chosen one.
    let mut duplicated = bytes.clone();
    for volume in &mut duplicated {
        rename_rar5_member(volume, b"m2", b"m1");
    }
    for (set, second) in [(bytes, b"m2"), (duplicated, b"m1")] {
        let archive = opened(&set);
        assert_eq!(archive.members().unwrap()[2].meta.name, second);
        // `m2` is refused before it opens, after `m1` verified.
        let archive = archive.with(|options| options.max_member_output_bytes(9_000));
        assert_eq!(
            walk(&archive, Some(&[1])).unwrap(),
            Members::from([(1, (b"m1".to_vec(), noise(1, 9_000)))])
        );
    }
}

#[test]
fn opened_and_arriving_sets_write_the_same_directory() {
    for version in VERSIONS {
        let (_, volumes) = build_set(version);
        let written = extract_dir(&opened(&volumes)).unwrap();
        assert!(!written.is_empty(), "{version:?}");
        assert_eq!(extract_dir(&arriving(&volumes)), Ok(written), "{version:?}");
    }
}

#[test]
fn a_selection_leaves_unchosen_whole_members_of_a_non_solid_set_undecoded() {
    let (expected, mut bytes) = build_set(ArchiveVersion::Rar50);
    // `m0` lies whole in the first volume, so damage there fails only a read of it.
    let needle = &expected[0][50..82];
    let at = bytes[0]
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap();
    bytes[0][at] ^= 1;
    let archive = opened(&bytes);
    let last = expected.len() - 1;
    let mut wanted = numbered(&expected);
    wanted.retain(|&index, _| index == last);
    assert_eq!(walk(&archive, Some(&[last])).unwrap(), wanted);
    assert_eq!(reading::read_at(&archive, last).unwrap(), expected[last]);

    for error in [
        walk(&archive, Some(&[0])).unwrap_err(),
        reading::read_at(&archive, 0).unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
    }
}

/// Many small members around a few split over volumes, so most lie whole in a volume.
fn mixed_set(version: ArchiveVersion, store: bool) -> Vec<Vec<u8>> {
    let members: Vec<(Vec<u8>, Vec<u8>)> = (0..60u32)
        .map(|index| {
            let len = if index % 20 == 7 {
                12_000
            } else {
                300 + 40 * index as usize
            };
            let data = half_noise(len, index + 1, b"members decode side by side ");
            (format!("d{}/m{index:02}", index / 25).into_bytes(), data)
        })
        .collect();
    if version.family() == rars::ArchiveFamily::Rar50Plus {
        let mut builder = Builder::new(version).store(store).volume_size(Some(8192));
        for (name, data) in members {
            builder.add_bytes(name, data, None, None).unwrap();
        }
        return builder.build_volumes(None).unwrap();
    }
    use crate::family_writers::rar15_40::{write_volumes_to, StreamingEntry, WriterOptions};
    use rars::rar15_40::{CollectedVolumes, EntrySource, MemberCoding};
    let entries: Vec<StreamingEntry> = members
        .into_iter()
        .map(|(name, data)| {
            StreamingEntry::new(name, EntrySource::from_bytes(data))
                .with_file_attr(0o100644)
                .with_host_os(3)
        })
        .collect();
    let mut sink = CollectedVolumes::new();
    write_volumes_to(
        &entries,
        WriterOptions::new(version, rars::FeatureSet::default()),
        if store {
            MemberCoding::Stored
        } else {
            MemberCoding::Compressed
        },
        8192,
        &mut sink,
        &rars::WriterResources::default(),
        None,
    )
    .unwrap();
    sink.take()
}

type Written = Vec<(std::path::PathBuf, Vec<u8>)>;

fn extract_dir(archive: &Archive<'_>) -> Result<Written, (ErrorKind, Vec<String>)> {
    let root = scratch::case("walk-volumes-segments");
    let left = |root: &std::path::Path| {
        let mut files = Vec::new();
        for dir in std::fs::read_dir(root).unwrap() {
            let dir = dir.unwrap().path();
            for file in std::fs::read_dir(&dir).into_iter().flatten() {
                let file = file.unwrap().path();
                files.push(file.strip_prefix(root).unwrap().display().to_string());
            }
        }
        files.sort();
        files
    };
    let dir = archive
        .extract_all(&*root)
        .map_err(|stopped| (stopped.error.kind(), left(&root)))?;
    Ok(dir
        .paths
        .iter()
        .map(|path| {
            let name = path.strip_prefix(&*root).unwrap().to_path_buf();
            let data = if path.is_dir() {
                Vec::new()
            } else {
                std::fs::read(path).unwrap()
            };
            (name, data)
        })
        .collect())
}

#[test]
fn an_opened_set_writes_what_one_walk_does_at_any_thread_count() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let volumes = mixed_set(version, false);
        assert!(volumes.len() > 4, "{version:?}");
        let split = volumes
            .iter()
            .filter(|volume| {
                let volume = Archive::open(volume.to_vec()).unwrap();
                let members = volume.members().unwrap();
                members.iter().any(ArchiveMember::runs_on)
            })
            .count();
        assert!(
            split > 1,
            "{version:?}: {split} volumes end in a split member"
        );
        let expected = extract_dir(&arriving(&volumes).with(|options| options.threads(1))).unwrap();
        assert!(expected.len() >= 60, "{version:?}");
        for threads in [1, 2, 8] {
            assert_eq!(
                extract_dir(&opened(&volumes).with(|options| options.threads(threads))),
                Ok(expected.clone()),
                "{version:?} threads={threads}"
            );
        }
    }
}

#[test]
fn an_opened_set_fails_where_one_walk_does_at_any_thread_count() {
    let mut volumes = mixed_set(ArchiveVersion::Rar50, true);
    // A whole member in a later volume, with members after it in the set.
    let damaged = half_noise(300 + 40 * 30, 31, b"members decode side by side ");
    corrupt_in_a_later_volume(&mut volumes, &damaged);
    let expected = extract_dir(&arriving(&volumes).with(|options| options.threads(1)));
    let (kind, left) = expected.clone().unwrap_err();
    assert_eq!(kind, ErrorKind::ChecksumMismatch);
    assert!(left.len() > 20, "{left:?}");
    for threads in [1, 2, 8] {
        assert_eq!(
            extract_dir(&opened(&volumes).with(|options| options.threads(threads))),
            expected,
            "threads={threads}"
        );
    }
}
