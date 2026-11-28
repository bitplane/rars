#![cfg(feature = "write")]

#[path = "support/data.rs"]
mod data;
#[path = "support/scratch.rs"]
mod scratch;
use data::noise;

use rars::extract_engine::{
    extract_volumes, walk_selected_volumes, walk_volumes, Arriving, DirExtraction, DirMode,
    VolumeSelection, VolumeSet,
};
use rars::output_staging::OverwritePolicy;
use rars::{Archive, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder};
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
    let volumes = builder
        .build_volumes(None)
        .unwrap()
        .into_iter()
        .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
        .collect::<Vec<_>>();
    assert!(volumes.len() > 4, "{version:?}: need many volumes");
    (expected, volumes)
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
    let members = Arc::new(Mutex::new(Members::new()));
    let mut open = |index, meta: &rars::ExtractedEntryMeta| {
        members
            .lock()
            .unwrap()
            .insert(index, (meta.name.clone(), Vec::new()));
        Ok(Box::new(Collect(Arc::clone(&members), index)) as Box<dyn Write>)
    };
    let read = ArchiveReadOptions::new();
    match select {
        Some(select) => walk_selected_volumes(set, read, select, &mut open, &mut |_, _| Ok(())),
        None => walk_volumes(set, read, &mut open, &mut |_, _| Ok(())),
    }
    .unwrap();
    Arc::try_unwrap(members).unwrap().into_inner().unwrap()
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
        last_name: Some(b"m0".to_vec()),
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
                DirMode {
                    overwrite: OverwritePolicy::Never,
                    in_place: false,
                    restore_times: false,
                    restore_modes: false,
                    symlinks: rars::SymlinkPolicy::Inside,
                    flatten: false,
                    exists_hint: "",
                },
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
