use super::*;
use crate::builder::Builder;
use crate::version::ArchiveVersion;
use std::collections::BTreeMap;

type Tree = BTreeMap<PathBuf, (Option<Vec<u8>>, std::time::SystemTime, u32)>;

fn contents(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn shuffled<T>(mut items: Vec<T>, seed: u64) -> Vec<T> {
    let mut state = seed | 1;
    for index in (1..items.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        items.swap(index, (state % (index as u64 + 1)) as usize);
    }
    items
}

fn pieces(volumes: &[Vec<u8>], piece: usize) -> Vec<(usize, u64, usize)> {
    volumes
        .iter()
        .enumerate()
        .flat_map(|(volume, bytes)| {
            (0..bytes.len())
                .step_by(piece)
                .map(move |start| (volume, start as u64, piece.min(bytes.len() - start)))
        })
        .collect()
}

fn members() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("dir/", Vec::new()),
        ("one.bin", contents(3000, 1)),
        ("dir/two.bin", contents(20, 2)),
        ("three.bin", contents(9000, 3)),
        ("empty.bin", Vec::new()),
    ]
}

fn build(
    version: ArchiveVersion,
    members: &[(&str, Vec<u8>)],
    volume_size: usize,
    configure: impl FnOnce(Builder) -> Builder,
) -> Vec<Vec<u8>> {
    let mut builder = configure(Builder::new(version).store(true)).volume_size(Some(volume_size));
    for (index, (name, data)) in members.iter().enumerate() {
        let time = crate::Timestamp::from_unix_seconds(1_600_000_000 + index as i64 * 3600);
        match name.strip_suffix('/') {
            Some(directory) => builder
                .add_directory(directory.as_bytes().to_vec(), Some(time), Some(0o750))
                .unwrap(),
            None => builder
                .add_bytes(
                    name.as_bytes().to_vec(),
                    data.clone(),
                    Some(time),
                    Some(0o640),
                )
                .unwrap(),
        }
    }
    builder.build_volumes(None).unwrap()
}

fn rar5_set() -> Vec<Vec<u8>> {
    build(ArchiveVersion::Rar50, &members(), 4000, |builder| builder)
}

fn names(volumes: &[Vec<u8>]) -> Vec<String> {
    (1..=volumes.len())
        .map(|index| format!("set.part{index}.rar"))
        .collect()
}

fn old_names(volumes: &[Vec<u8>]) -> Vec<String> {
    (0..volumes.len())
        .map(|index| {
            crate::volume_name::old_style(Path::new("set.rar"), index)
                .unwrap()
                .display()
                .to_string()
        })
        .collect()
}

struct Set {
    root: crate::scratch::Scratch,
    volumes: Vec<Vec<u8>>,
    names: Vec<String>,
}

impl Set {
    fn new(case: &str, volumes: Vec<Vec<u8>>, names: Vec<String>) -> Self {
        let root = crate::scratch::case(case);
        fs::create_dir_all(root.join("download")).unwrap();
        Self {
            root,
            volumes,
            names,
        }
    }

    fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    fn path(&self, index: usize) -> PathBuf {
        self.root.join("download").join(&self.names[index])
    }

    fn open(&self) -> (MappedExtraction, Vec<MappedVolume>) {
        let extraction = MappedExtraction::new(self.out()).unwrap();
        let volumes = (0..self.volumes.len())
            .map(|index| {
                extraction
                    .volume(self.path(index), None, None, None)
                    .unwrap()
            })
            .collect();
        (extraction, volumes)
    }

    fn write(&self, mapped: &[MappedVolume], order: &[(usize, u64, usize)]) {
        for &(volume, start, len) in order {
            mapped[volume]
                .write_at(start, &self.volumes[volume][start as usize..][..len])
                .unwrap();
        }
    }

    // What extracting the whole set to a directory gives.
    fn expected(&self) -> Tree {
        let plain = self.root.join("plain");
        fs::create_dir_all(&plain).unwrap();
        let archives: Vec<crate::Archive> = self
            .volumes
            .iter()
            .zip(&self.names)
            .map(|(bytes, name)| {
                fs::write(plain.join(name), bytes).unwrap();
                crate::ArchiveReader::read_path(plain.join(name)).unwrap()
            })
            .collect();
        let expected = self.root.join("expected");
        crate::extract_volumes_to_dir(&archives, &expected, &crate::ExtractDirOptions::default())
            .unwrap();
        tree(&expected)
    }

    fn volume_files_left(&self) -> usize {
        (0..self.volumes.len())
            .filter(|&index| self.path(index).exists())
            .count()
    }
}

fn tree(root: &Path) -> Tree {
    let mut entries = Tree::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name() == Some(TEMPORARY_DIR.as_ref()) {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).unwrap();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            let contents = metadata.is_file().then(|| fs::read(&path).unwrap());
            if metadata.is_dir() {
                stack.push(path.clone());
            }
            entries.insert(
                relative,
                (contents, metadata.modified().unwrap(), mode(&metadata)),
            );
        }
    }
    entries
}

#[cfg(unix)]
fn mode(metadata: &fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o7777
}

#[cfg(not(unix))]
fn mode(metadata: &fs::Metadata) -> u32 {
    u32::from(metadata.permissions().readonly())
}

fn temporaries(set: &Set) -> usize {
    fs::read_dir(set.out().join(TEMPORARY_DIR)).map_or(0, |dir| dir.count())
}

#[test]
fn shuffled_pieces_of_a_rar5_set_extract_as_extractall_does_and_leave_no_volume_files() {
    let volumes = rar5_set();
    assert!(volumes.len() > 3);
    let set = Set::new("mapped-rar5-shuffled", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&volumes, 700), 7));

    let status = extraction.status();
    assert!(status.complete, "{status:?}");
    assert!(!status.needs_repair);
    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(set.volume_files_left(), 0);
    assert!(!set.out().join(TEMPORARY_DIR).exists());
    let verified = extraction
        .events()
        .into_iter()
        .filter(|event| matches!(event, MappedEvent::MemberVerified { .. }))
        .count();
    assert_eq!(verified, members().len());
}

#[test]
fn a_set_ends_once_its_end_block_lands_even_when_its_last_byte_was_parked_first() {
    // A RAR5 end block ends in a zero byte, which can arrive before its header is known.
    let members = [
        ("one.bin", contents(30_000, 1)),
        ("two.bin", contents(45_000, 2)),
    ];
    let volumes = build(ArchiveVersion::Rar50, &members, 16384, |builder| builder);
    assert_eq!(volumes.last().unwrap().last(), Some(&0));
    for seed in 1..=10 {
        let set = Set::new("mapped-rar5-end-block", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();

        set.write(&mapped, &shuffled(pieces(&volumes, 400), seed));

        let status = extraction.status();
        assert!(status.complete, "seed {seed}: {status:?}");
        assert_eq!(set.volume_files_left(), 0, "seed {seed}");
    }
}

#[test]
fn shuffled_pieces_of_old_style_legacy_sets_extract_as_extractall_does() {
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
        let volumes = build(version, &members(), 4000, |builder| builder);
        let set = Set::new(
            "mapped-legacy-shuffled",
            volumes.clone(),
            old_names(&volumes),
        );
        let (extraction, mapped) = set.open();

        set.write(&mapped, &shuffled(pieces(&volumes, 500), 11));
        let status = extraction.finish().unwrap();

        assert!(status.complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

fn written_from_threads(volumes: &[Vec<u8>], threads: usize, piece: usize, seed: u64) -> Tree {
    let set = Set::new("mapped-threads", volumes.to_vec(), names(volumes));
    let (extraction, mapped) = set.open();
    let order = shuffled(pieces(volumes, piece), seed);
    std::thread::scope(|scope| {
        for thread in 0..threads {
            let order: Vec<_> = order
                .iter()
                .skip(thread)
                .step_by(threads)
                .copied()
                .collect();
            let (set, mapped) = (&set, &mapped);
            scope.spawn(move || set.write(mapped, &order));
        }
    });
    assert!(extraction.status().complete, "{:?}", extraction.status());
    assert_eq!(set.volume_files_left(), 0);
    tree(&set.out())
}

#[test]
fn outputs_are_identical_written_from_one_two_or_many_threads() {
    let volumes = rar5_set();
    let one = written_from_threads(&volumes, 1, 300, 5);
    assert_eq!(written_from_threads(&volumes, 2, 300, 5), one);
    assert_eq!(written_from_threads(&volumes, 8, 300, 5), one);
}

#[test]
fn racing_offers_and_parked_writes_never_lose_or_repeat_a_range() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("a.bin", contents(6000, 9)), ("b.bin", contents(2500, 10))],
        1500,
        |builder| builder,
    );
    let expected = written_from_threads(&volumes, 1, 97, 1);
    for seed in 2..30 {
        assert_eq!(
            written_from_threads(&volumes, 6, 97, seed),
            expected,
            "seed {seed}"
        );
    }
}

#[test]
fn a_middle_volume_written_last_parks_the_later_parts_until_it_arrives() {
    let volumes = rar5_set();
    let set = Set::new("mapped-middle-last", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let (last, rest): (Vec<_>, Vec<_>) = pieces(&volumes, 400)
        .into_iter()
        .partition(|&(volume, start, _)| volume == 1 && start == 0);

    set.write(&mapped, &rest);
    let parked: u64 = {
        let state = extraction.shared.lock();
        state.volumes[2..]
            .iter()
            .map(|volume| volume.parked.len())
            .sum()
    };
    assert!(parked > 0);
    assert!(!extraction.status().complete);

    set.write(&mapped, &last);
    assert!(extraction.status().complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(unix)]
#[test]
fn a_volume_file_holds_little_more_than_its_headers_while_it_downloads() {
    use std::os::unix::fs::MetadataExt;
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("big.bin", contents(3 << 20, 4))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-sparse", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = set.open();
    let order = pieces(&volumes, 64 << 10);
    set.write(&mapped, &order[..order.len() - 1]);

    for index in 0..volumes.len() {
        let allocated = fs::metadata(set.path(index)).unwrap().blocks() * 512;
        assert!(
            allocated <= 64 << 10,
            "volume {index}: {allocated} bytes allocated"
        );
    }
}

#[cfg(feature = "recovery")]
#[test]
fn a_recovery_record_stays_in_the_volume_file_and_out_of_every_output() {
    let volumes = build(ArchiveVersion::Rar50, &members(), 6000, |builder| {
        builder.recovery_percent(Some(10))
    });
    let set = Set::new("mapped-recovery", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let order = pieces(&volumes, 500);
    let (last, rest) = order.split_last().unwrap();
    set.write(&mapped, rest);

    let mut service = 0;
    for (index, bytes) in volumes.iter().enumerate() {
        let segments =
            extraction
                .shared
                .lock()
                .map
                .place(mapped[index].id(), 0, bytes.len() as u64);
        let file = fs::read(set.path(index)).unwrap();
        for segment in segments {
            if matches!(segment.place, Place::Service { .. }) {
                let range = segment.start as usize..(segment.start + segment.len) as usize;
                if range.end <= file.len() && last.0 != index {
                    assert_eq!(file[range.clone()], bytes[range.clone()]);
                }
                service += segment.len;
            }
        }
    }
    assert!(service > 0);

    set.write(&mapped, std::slice::from_ref(last));
    extraction.finish().unwrap();
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_restart_over_the_same_paths_carries_on_to_the_same_outputs() {
    let volumes = rar5_set();
    let set = Set::new("mapped-restart", volumes.clone(), names(&volumes));
    let order = shuffled(pieces(&volumes, 600), 3);
    let (first, second) = order.split_at(order.len() / 2);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, first);
        extraction.close(false).unwrap();
    }
    assert!(set.volume_files_left() > 0);

    let (extraction, mapped) = set.open();
    set.write(&mapped, second);

    assert!(extraction.status().complete, "{:?}", extraction.status());
    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn a_corrupt_member_fails_keeps_its_temporary_name_and_verifies_once_rewritten() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("only.bin", contents(5000, 6))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-corrupt-member", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let bad = 2000;
    let mut corrupt = volumes[0].clone();
    corrupt[bad] ^= 0xff;

    mapped[0].write_at(0, &corrupt).unwrap();

    let events = extraction.events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            MappedEvent::MemberFailed {
                reason: MemberFailure::Checksum,
                ..
            }
        )),
        "{events:?}"
    );
    let status = extraction.status();
    assert!(status.needs_repair);
    let temporary = status.members[0].temporary.clone().unwrap();
    assert!(temporary.exists());
    assert!(!set.out().join("only.bin").exists());

    mapped[0]
        .write_at(bad as u64, &volumes[0][bad..bad + 1])
        .unwrap();

    assert!(extraction
        .events()
        .iter()
        .any(|event| matches!(event, MappedEvent::MemberVerified { .. })));
    assert!(!temporary.exists());
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_corrupt_header_parks_what_follows_until_it_is_written_again() {
    let volumes = rar5_set();
    let set = Set::new("mapped-corrupt-header", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let header = {
        let mut map = VolumeMap::new();
        let id = map.add_volume(None);
        map.offer(id, 0, &volumes[0]);
        map.members()[1].id.header_offset() as usize
    };
    let mut corrupt = volumes.clone();
    corrupt[0][header + 6] ^= 0x55;
    for &(volume, start, len) in &shuffled(pieces(&volumes, 500), 9) {
        mapped[volume]
            .write_at(start, &corrupt[volume][start as usize..][..len])
            .unwrap();
    }
    assert!(matches!(
        extraction.status().stop,
        Some(StopReason::HeaderChecksum { .. })
    ));
    assert!(extraction.status().needs_repair);

    mapped[0]
        .write_at(header as u64, &volumes[0][header..header + 16])
        .unwrap();

    let events = extraction.events();
    assert!(events
        .iter()
        .any(|event| matches!(event, MappedEvent::Resumed)));
    assert!(extraction.status().complete, "{:?}", extraction.status());
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_compressed_set_stops_at_its_first_file_header_with_everything_in_the_volume_files() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("text.txt", b"compressible ".repeat(800))],
        3000,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-compressed", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&volumes, 400), 2));

    assert!(matches!(
        extraction.status().stop,
        Some(StopReason::NotStored { .. })
    ));
    assert!(extraction
        .events()
        .iter()
        .any(|event| matches!(event, MappedEvent::Stopped(StopReason::NotStored { .. }))));
    assert!(tree(&set.out()).is_empty());
    assert_eq!(temporaries(&set), 0);
    for (index, bytes) in volumes.iter().enumerate() {
        assert_eq!(&fs::read(set.path(index)).unwrap(), bytes);
    }
}

#[test]
fn an_adopted_file_reads_back_only_its_present_ranges() {
    let volumes = rar5_set();
    let set = Set::new("mapped-adopt", volumes.clone(), names(&volumes));
    let extraction = MappedExtraction::new(set.out()).unwrap();
    let mut mapped = Vec::new();
    let mut rest = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let half = bytes.len() / 2;
        let mut plain = bytes[..half].to_vec();
        // Bytes past what is present are never read: these would spoil any output they reached.
        plain.extend(std::iter::repeat_n(0xaa, bytes.len() - half));
        fs::write(set.path(index), &plain).unwrap();
        mapped.push(
            extraction
                .volume(
                    set.path(index),
                    None,
                    None,
                    Some(std::slice::from_ref(&(0..half as u64))),
                )
                .unwrap(),
        );
        rest.push((index, half as u64, bytes.len() - half));
    }

    set.write(&mapped, &rest);

    assert!(extraction.status().complete, "{:?}", extraction.status());
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_volume_reports_its_furthest_byte_until_its_size_is_set_once() {
    let volumes = rar5_set();
    let set = Set::new("mapped-size", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = set.open();
    mapped[0].write_at(100, &volumes[0][100..300]).unwrap();
    assert_eq!(mapped[0].size(), 300);

    mapped[0].set_size(volumes[0].len() as u64).unwrap();

    assert_eq!(mapped[0].size(), volumes[0].len() as u64);
    assert!(mapped[0].set_size(1).is_err());
}

#[test]
fn closing_with_remove_leaves_nothing_and_a_plain_close_leaves_what_a_restart_needs() {
    let volumes = rar5_set();
    let order = pieces(&volumes, 600);
    let half = &order[..order.len() / 2];
    let set = Set::new("mapped-close", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    set.write(&mapped, half);
    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), volumes.len());
    assert!(temporaries(&set) > 0);

    let (extraction, mapped) = set.open();
    set.write(&mapped, half);
    drop(mapped);
    extraction.close(true).unwrap();

    assert_eq!(set.volume_files_left(), 0);
    assert!(!set.out().join(TEMPORARY_DIR).exists());
}

#[cfg(unix)]
#[test]
fn a_member_path_through_a_symbolic_link_is_refused_as_extractall_refuses_it() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("link/inside.bin", contents(100, 8))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-unsafe", volumes.clone(), names(&volumes));
    let elsewhere = set.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(set.out()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, set.out().join("link")).unwrap();
    let (extraction, mapped) = set.open();

    mapped[0].write_at(0, &volumes[0]).unwrap();

    let events = extraction.events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            MappedEvent::MemberFailed {
                reason: MemberFailure::Output(error),
                ..
            } if error.kind() == crate::ErrorKind::UnsafePath
        )),
        "{events:?}"
    );
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn a_write_that_fails_in_an_output_reports_its_range_and_can_be_written_again() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("only.bin", contents(5000, 12))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-write-fails", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let member = {
        let mut map = VolumeMap::new();
        let id = map.add_volume(None);
        map.offer(id, 0, &volumes[0]);
        map.members().remove(0)
    };
    let blocker = extraction.shared.temporary_path(&member);
    fs::create_dir_all(&blocker).unwrap();

    let error = mapped[0].write_at(0, &volumes[0]).unwrap_err();
    assert_eq!(error.range.end - error.range.start, 5000);

    fs::remove_dir(&blocker).unwrap();
    mapped[0].write_at(0, &volumes[0]).unwrap();
    assert!(extraction.status().complete, "{:?}", extraction.status());
    assert_eq!(tree(&set.out()), set.expected());
}
