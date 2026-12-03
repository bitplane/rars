#![cfg(feature = "write")]

#[path = "support/data.rs"]
mod data;
#[path = "support/scratch.rs"]
mod scratch;
use data::{half_noise, noise};

use rars::extract_engine::{
    extract_selected_volumes, extract_volumes, walk_selected_volumes, walk_volumes, Arriving,
    DirExtraction, DirMode, VolumeSelection, VolumeSet,
};
use rars::output_staging::OverwritePolicy;
use rars::{Archive, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ErrorKind};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::sync::{Arc, Mutex};

const VERSIONS: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

type Members = BTreeMap<usize, (Vec<u8>, Vec<u8>)>;

fn build_set(version: ArchiveVersion) -> (Vec<Vec<u8>>, Vec<Archive>) {
    let (expected, volumes) = build_volume_bytes(version);
    (expected, parse(volumes))
}

/// Stored members named `m0`, `m1`, ..., the largest split over many volumes.
fn build_volume_bytes(version: ArchiveVersion) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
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

fn parse(volumes: Vec<Vec<u8>>) -> Vec<Archive> {
    volumes
        .into_iter()
        .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
        .collect()
}

struct Collect(Arc<Mutex<Members>>, usize);

impl Write for Collect {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut members = self.0.lock().unwrap();
        members.get_mut(&self.1).unwrap().1.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn walk(set: VolumeSet<'_>, select: Option<&VolumeSelection<'_>>) -> Members {
    try_walk(set, ArchiveReadOptions::new(), select).unwrap()
}

fn try_walk(
    set: VolumeSet<'_>,
    read: ArchiveReadOptions<'_>,
    select: Option<&VolumeSelection<'_>>,
) -> rars::Result<Members> {
    let members = Arc::new(Mutex::new(Members::new()));
    let mut open = |index, meta: &rars::ExtractedEntryMeta| {
        members
            .lock()
            .unwrap()
            .insert(index, (meta.name.clone(), Vec::new()));
        Ok(Box::new(Collect(Arc::clone(&members), index)) as Box<dyn Write>)
    };
    match select {
        Some(select) => walk_selected_volumes(set, read, select, &mut open, &mut |_, _| Ok(())),
        None => walk_volumes(set, read, &mut open, &mut |_, _| Ok(())),
    }?;
    Ok(Arc::try_unwrap(members).unwrap().into_inner().unwrap())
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
        let opened = walk(VolumeSet::Opened(&volumes), None);
        let mut later = volumes[1..].iter().cloned().map(Ok);
        let arriving = walk(
            VolumeSet::Arriving(Arriving {
                first: &volumes[0],
                later: &mut later,
            }),
            None,
        );
        assert_eq!(opened, numbered(&expected), "{version:?}");
        assert_eq!(arriving, opened, "{version:?}");
    }
}

#[test]
fn a_selection_stops_asking_for_volumes_once_its_last_member_verifies() {
    let (expected, volumes) = build_set(ArchiveVersion::Rar50);
    let chosen = HashSet::from([0]);
    let selection = VolumeSelection {
        members: &chosen,
        last_volume: None,
    };
    let mut pulled = 0;
    let mut later = volumes[1..]
        .iter()
        .cloned()
        .map(Ok)
        .inspect(|_| pulled += 1);
    let arriving = walk(
        VolumeSet::Arriving(Arriving {
            first: &volumes[0],
            later: &mut later,
        }),
        Some(&selection),
    );
    drop(later);
    let mut wanted = numbered(&expected);
    wanted.retain(|&index, _| index == 0);
    assert_eq!(arriving, wanted);
    assert!(pulled < volumes.len() - 1, "pulled {pulled} later volumes");
    assert_eq!(walk(VolumeSet::Opened(&volumes), Some(&selection)), wanted);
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

fn dir_mode() -> DirMode {
    DirMode {
        overwrite: OverwritePolicy::Never,
        in_place: false,
        restore_times: false,
        restore_modes: false,
        symlinks: rars::SymlinkPolicy::Inside,
        flatten: false,
        exists_hint: "",
    }
}

#[test]
fn the_last_chosen_member_failing_its_check_fails_the_selection() {
    for version in VERSIONS {
        let (expected, mut bytes) = build_volume_bytes(version);
        // The member split over most of the set.
        let chosen = usize::from(version.family() == rars::ArchiveFamily::Rar50Plus);
        corrupt_in_a_later_volume(&mut bytes, &expected[chosen]);
        let volumes = parse(bytes);
        let members = HashSet::from([chosen]);
        let selection = VolumeSelection {
            members: &members,
            last_volume: None,
        };
        let mut later = volumes[1..].iter().cloned().map(Ok);
        let arriving = VolumeSet::Arriving(Arriving {
            first: &volumes[0],
            later: &mut later,
        });
        for set in [VolumeSet::Opened(&volumes), arriving] {
            let error = try_walk(set, ArchiveReadOptions::new(), Some(&selection)).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::ChecksumMismatch,
                "{version:?}: {error}"
            );
        }

        let root = scratch::case("walk-volumes-corrupt");
        let outputs = Mutex::new(DirExtraction::new(
            &root,
            version.family(),
            None,
            dir_mode(),
        ));
        let result = extract_selected_volumes(
            VolumeSet::Opened(&volumes),
            ArchiveReadOptions::new(),
            &selection,
            &outputs,
        );
        assert!(
            outputs.into_inner().unwrap().finish(result).is_err(),
            "{version:?}"
        );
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
    let names = |volumes: &[Archive]| -> Vec<Vec<u8>> {
        rars::volume_members(volumes)
            .unwrap()
            .into_iter()
            .map(|member| member.meta.name)
            .collect()
    };
    let chosen = HashSet::from([1]);
    let selection = VolumeSelection {
        members: &chosen,
        last_volume: None,
    };
    for (set, second) in [(bytes, b"m2"), (duplicated, b"m1")] {
        let volumes = parse(set);
        assert_eq!(names(&volumes)[2], second);
        // `m2` is refused before it opens, after `m1` verified.
        let read = ArchiveReadOptions::new().with_max_member_output_bytes(9_000);
        let walked = try_walk(VolumeSet::Opened(&volumes), read, Some(&selection)).unwrap();
        assert_eq!(
            walked,
            Members::from([(1, (b"m1".to_vec(), noise(1, 9_000)))])
        );
    }
}

#[test]
fn opened_and_arriving_sets_write_the_same_directory() {
    for version in VERSIONS {
        let (_, volumes) = build_set(version);
        let mut written = Vec::new();
        for arriving in [false, true] {
            let root = scratch::case("walk-volumes-dir");
            let outputs = Mutex::new(DirExtraction::new(
                &root,
                version.family(),
                None,
                dir_mode(),
            ));
            let mut later = volumes[1..].iter().cloned().map(Ok);
            let set = if arriving {
                VolumeSet::Arriving(Arriving {
                    first: &volumes[0],
                    later: &mut later,
                })
            } else {
                VolumeSet::Opened(&volumes)
            };
            let result = extract_volumes(set, ArchiveReadOptions::new(), &outputs);
            let dir = outputs.into_inner().unwrap().finish(result).unwrap();
            let files: Vec<_> = dir
                .paths
                .iter()
                .map(|path| {
                    let name = path.strip_prefix(&*root).unwrap().to_path_buf();
                    (name, std::fs::read(path).unwrap())
                })
                .collect();
            written.push(files);
        }
        assert!(!written[0].is_empty(), "{version:?}");
        assert_eq!(written[0], written[1], "{version:?}");
    }
}

#[test]
fn a_selection_leaves_unchosen_whole_members_of_a_non_solid_set_undecoded() {
    let (expected, mut bytes) = build_volume_bytes(ArchiveVersion::Rar50);
    // `m0` lies whole in the first volume, so damage there fails only a read of it.
    let needle = &expected[0][50..82];
    let at = bytes[0]
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap();
    bytes[0][at] ^= 1;
    let volumes = parse(bytes);
    let last = expected.len() - 1;
    let chosen = HashSet::from([last]);
    let selection = VolumeSelection {
        members: &chosen,
        last_volume: None,
    };
    let mut wanted = numbered(&expected);
    wanted.retain(|&index, _| index == last);
    assert_eq!(walk(VolumeSet::Opened(&volumes), Some(&selection)), wanted);
    assert_eq!(
        rars::read_volume_members_at(&volumes, &[last], None).unwrap(),
        [Some(expected[last].clone())]
    );

    let damaged = HashSet::from([0]);
    let selection = VolumeSelection {
        members: &damaged,
        last_volume: None,
    };
    let error = try_walk(
        VolumeSet::Opened(&volumes),
        ArchiveReadOptions::new(),
        Some(&selection),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
    assert_eq!(
        rars::read_volume_members_at(&volumes, &[0], None)
            .unwrap_err()
            .kind(),
        ErrorKind::ChecksumMismatch
    );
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
    use rars::rar15_40::{
        write_volumes_to, CollectedVolumes, EntrySource, MemberCoding, StreamingEntry,
        WriterOptions,
    };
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

/// Extracts `set` into a fresh directory: what it published, in order, or the error and the
/// files it left.
fn extract_dir(
    family: rars::ArchiveFamily,
    set: VolumeSet<'_>,
    read: ArchiveReadOptions<'_>,
) -> Result<Written, (ErrorKind, Vec<String>)> {
    let root = scratch::case("walk-volumes-segments");
    let outputs = Mutex::new(DirExtraction::new(&root, family, None, dir_mode()));
    let result = extract_volumes(set, read, &outputs);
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
    let dir = outputs
        .into_inner()
        .unwrap()
        .finish(result)
        .map_err(|error| (error.kind(), left(&root)))?;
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

fn walked(
    volumes: &[Archive],
    read: ArchiveReadOptions<'_>,
) -> Result<Written, (ErrorKind, Vec<String>)> {
    let mut later = volumes[1..].iter().cloned().map(Ok);
    let arriving = VolumeSet::Arriving(Arriving {
        first: &volumes[0],
        later: &mut later,
    });
    extract_dir(volumes[0].family(), arriving, read)
}

#[test]
fn an_opened_set_writes_what_one_walk_does_at_any_thread_count() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let volumes = parse(mixed_set(version, false));
        assert!(volumes.len() > 4, "{version:?}");
        let split = volumes
            .iter()
            .filter(|volume| volume.members().any(|member| member.meta.is_split_after))
            .count();
        assert!(
            split > 1,
            "{version:?}: {split} volumes end in a split member"
        );
        let expected = walked(&volumes, ArchiveReadOptions::new().with_threads(1)).unwrap();
        assert!(expected.len() >= 60, "{version:?}");
        for threads in [1, 2, 8] {
            let read = ArchiveReadOptions::new().with_threads(threads);
            assert_eq!(
                extract_dir(version.family(), VolumeSet::Opened(&volumes), read),
                Ok(expected.clone()),
                "{version:?} threads={threads}"
            );
        }
    }
}

#[test]
fn an_opened_set_fails_where_one_walk_does_at_any_thread_count() {
    let mut bytes = mixed_set(ArchiveVersion::Rar50, true);
    // A whole member in a later volume, with members after it in the set.
    let damaged = half_noise(300 + 40 * 30, 31, b"members decode side by side ");
    corrupt_in_a_later_volume(&mut bytes, &damaged);
    let volumes = parse(bytes);
    let expected = walked(&volumes, ArchiveReadOptions::new().with_threads(1));
    let (kind, left) = expected.clone().unwrap_err();
    assert_eq!(kind, ErrorKind::ChecksumMismatch);
    assert!(left.len() > 20, "{left:?}");
    for threads in [1, 2, 8] {
        let read = ArchiveReadOptions::new().with_threads(threads);
        assert_eq!(
            extract_dir(
                rars::ArchiveFamily::Rar50Plus,
                VolumeSet::Opened(&volumes),
                read
            ),
            expected,
            "threads={threads}"
        );
    }
}
