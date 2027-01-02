use super::outputs::OutputState;
use super::*;
use crate::builder::Builder;
use crate::version::ArchiveVersion;
use std::collections::BTreeMap;

mod rebuilt;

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
    password: Option<Vec<u8>>,
}

impl Set {
    fn new(case: &str, volumes: Vec<Vec<u8>>, names: Vec<String>) -> Self {
        let root = crate::scratch::case(case);
        fs::create_dir_all(root.join("download")).unwrap();
        Self {
            root,
            volumes,
            names,
            password: None,
        }
    }

    #[cfg(feature = "encryption")]
    fn with_password(mut self, password: &[u8]) -> Self {
        self.password = Some(password.to_vec());
        self
    }

    fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    fn admin(&self) -> PathBuf {
        self.root.join("admin")
    }

    fn path(&self, index: usize) -> PathBuf {
        self.root.join("download").join(&self.names[index])
    }

    fn extraction(&self) -> MappedExtraction {
        self.extraction_with(|_| {})
    }

    fn extraction_with(&self, change: impl FnOnce(&mut MappedOptions)) -> MappedExtraction {
        let admin = self.admin();
        let mut options = MappedOptions {
            admin: Some(&admin),
            password: self.password.as_deref(),
            ..MappedOptions::default()
        };
        change(&mut options);
        MappedExtraction::new(self.out(), options).unwrap()
    }

    fn open(&self) -> (MappedExtraction, Vec<MappedVolume>) {
        self.open_with(|_| {})
    }

    fn open_with(
        &self,
        change: impl FnOnce(&mut MappedOptions),
    ) -> (MappedExtraction, Vec<MappedVolume>) {
        let extraction = self.extraction_with(change);
        let volumes = self.add_volumes(&extraction, false);
        (extraction, volumes)
    }

    fn open_sized(&self, sized: bool) -> (MappedExtraction, Vec<MappedVolume>) {
        let extraction = self.extraction();
        let volumes = self.add_volumes(&extraction, sized);
        (extraction, volumes)
    }

    fn add_volumes(&self, extraction: &MappedExtraction, sized: bool) -> Vec<MappedVolume> {
        let volumes = self.volumes.iter().enumerate();
        volumes
            .map(|(index, volume)| {
                let size = sized.then_some(volume.len() as u64);
                extraction
                    .volume(self.path(index), None, size, None)
                    .unwrap()
            })
            .collect()
    }

    fn write(&self, mapped: &[MappedVolume], order: &[(usize, u64, usize)]) {
        for &(volume, start, len) in order {
            mapped[volume]
                .write_at(start, &self.volumes[volume][start as usize..][..len])
                .unwrap();
        }
    }

    fn expected(&self) -> Tree {
        self.expected_with(true, true)
    }

    fn expected_with(&self, restore_times: bool, restore_modes: bool) -> Tree {
        let plain = self.root.join("plain");
        fs::create_dir_all(&plain).unwrap();
        let archives: Vec<crate::ParsedFile> = self
            .volumes
            .iter()
            .zip(&self.names)
            .map(|(bytes, name)| {
                fs::write(plain.join(name), bytes).unwrap();
                let options = crate::ArchiveReadOptions {
                    password: self.password.as_deref(),
                    ..Default::default()
                };
                crate::ArchiveReader::read_path_with_options(plain.join(name), options).unwrap()
            })
            .collect();
        let expected = self.root.join("expected");
        let mut options = crate::ExtractDirOptions::default()
            .with_restore_times(restore_times)
            .with_restore_modes(restore_modes);
        options.read.password = self.password.as_deref();
        crate::extract_volumes_to_dir(&archives, &expected, &options).unwrap();
        tree(&expected)
    }

    fn volume_files_left(&self) -> usize {
        let at_paths = (0..self.volumes.len())
            .filter(|&index| self.path(index).exists())
            .count();
        at_paths + fs::read_dir(self.admin()).map_or(0, |dir| dir.count())
    }

    fn journal_path(&self, index: usize) -> PathBuf {
        let name = format!("{}{JOURNAL_SUFFIX}", self.names[index]);
        self.admin().join(name)
    }

    fn journal_len(&self, index: usize) -> u64 {
        fs::metadata(self.journal_path(index)).unwrap().len()
    }

    fn write_unreceived(&self, mapped: &[MappedVolume], order: &[(usize, u64, usize)]) {
        let received = received_sets(mapped);
        for &(volume, start, len) in order {
            for (part, kept) in received[volume].split(start..start + len as u64) {
                if !kept {
                    mapped[volume]
                        .write_at(
                            part.start,
                            &self.volumes[volume][part.start as usize..part.end as usize],
                        )
                        .unwrap();
                }
            }
        }
    }

    fn files_at_volume_paths(&self) -> usize {
        (0..self.volumes.len())
            .filter(|&index| self.path(index).exists())
            .count()
    }
}

fn received_sets(mapped: &[MappedVolume]) -> Vec<RangeSet> {
    mapped
        .iter()
        .map(|volume| {
            let mut set = RangeSet::default();
            for range in volume.received() {
                set.insert(range);
            }
            set
        })
        .collect()
}

fn tree(root: &Path) -> Tree {
    tree_without(root, Some(TEMPORARY_DIR))
}

fn tree_with_temporaries(root: &Path) -> Tree {
    tree_without(root, None)
}

fn tree_without(root: &Path, left_out: Option<&str>) -> Tree {
    let mut entries = Tree::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if left_out.is_some_and(|name| path.file_name() == Some(name.as_ref())) {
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
    let order = shuffled(pieces(&volumes, 700), 7);
    let (last, rest) = order.split_last().unwrap();

    set.write(&mapped, rest);
    assert_eq!(set.files_at_volume_paths(), 0);
    set.write(&mapped, std::slice::from_ref(last));

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_ne!(status.state, SetState::NeedsRepair);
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
fn without_an_admin_directory_journals_go_with_the_staged_outputs() {
    let volumes = rar5_set();
    let set = Set::new("mapped-default-admin", volumes.clone(), names(&volumes));
    let open = || {
        let extraction = MappedExtraction::new(set.out(), MappedOptions::default()).unwrap();
        let mapped: Vec<MappedVolume> = (0..volumes.len())
            .map(|index| {
                extraction
                    .volume(set.path(index), None, None, None)
                    .unwrap()
            })
            .collect();
        (extraction, mapped)
    };
    let order = shuffled(pieces(&volumes, 600), 8);
    let (first, second) = order.split_at(order.len() / 2);
    {
        let (extraction, mapped) = open();
        set.write(&mapped, first);
        extraction.close(false).unwrap();
    }
    let journals = fs::read_dir(set.out().join(TEMPORARY_DIR))
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(JOURNAL_SUFFIX)
        })
        .count();
    assert_eq!(journals, volumes.len());
    assert_eq!(set.files_at_volume_paths(), 0);

    let (extraction, mapped) = open();
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
    assert!(!set.out().join(TEMPORARY_DIR).exists());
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
        assert_eq!(status.state, SetState::Complete, "seed {seed}: {status:?}");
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

        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        drop(mapped);
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

fn written_from_threads(volumes: &[Vec<u8>], threads: usize, piece: usize, seed: u64) -> Tree {
    written_from_threads_with(volumes, None, threads, piece, seed)
}

fn written_from_threads_with(
    volumes: &[Vec<u8>],
    password: Option<&[u8]>,
    threads: usize,
    piece: usize,
    seed: u64,
) -> Tree {
    let mut set = Set::new("mapped-threads", volumes.to_vec(), names(volumes));
    set.password = password.map(<[u8]>::to_vec);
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
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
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
            .flat_map(|volume| volume.ledger.parked(&(0..u64::MAX)))
            .map(|parked| parked.end - parked.start)
            .sum()
    };
    assert!(parked > 0);
    assert_ne!(extraction.status().state, SetState::Complete);

    set.write(&mapped, &last);
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(unix)]
#[test]
fn a_journal_holds_little_more_than_its_headers_while_it_downloads() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("big.bin", contents(3 << 20, 4))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-journal-size", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = set.open();
    let order = pieces(&volumes, 64 << 10);
    set.write(&mapped, &order[..order.len() - 1]);

    assert_eq!(set.files_at_volume_paths(), 0);
    for index in 0..volumes.len() {
        let len = set.journal_len(index);
        assert!(len <= 4 << 10, "volume {index}: a {len} byte journal");
    }
}

#[cfg(feature = "recovery")]
#[test]
fn a_recovery_record_stays_in_the_journal_and_out_of_every_output() {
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
        let file = read_back(&mapped[index], bytes.len());
        for segment in segments {
            if matches!(segment.place, Place::Service) {
                let range = segment.start as usize..(segment.start + segment.len) as usize;
                if last.0 != index {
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
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(set.volume_files_left(), 0);
}

fn zero_runs(len: usize, seed: u32) -> Vec<u8> {
    let mut bytes = contents(len, seed);
    for start in (0..len).step_by(9000) {
        bytes[start..len.min(start + 5000)].fill(0);
    }
    bytes
}

#[test]
fn a_restart_from_any_point_gives_the_same_outputs_with_zero_runs_in_the_data() {
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        let members = [
            ("zeros.bin", zero_runs(40_000, 21)),
            ("after.bin", contents(7000, 22)),
        ];
        let volumes = build(version, &members, 9000, |builder| builder);
        let order = shuffled(pieces(&volumes, 700), 23);
        for stop in [1, order.len() / 4, order.len() / 2, order.len() - 1] {
            let set = Set::new("mapped-restart-zeros", volumes.clone(), names(&volumes));
            let (first, second) = order.split_at(stop);
            {
                let (extraction, mapped) = set.open();
                set.write(&mapped, first);
                extraction.close(false).unwrap();
            }

            let (extraction, mapped) = set.open();
            set.write_unreceived(&mapped, first);
            set.write(&mapped, second);

            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{version:?} at {stop}: {status:?}"
            );
            assert_eq!(tree(&set.out()), set.expected(), "{version:?} at {stop}");
            assert_eq!(set.volume_files_left(), 0, "{version:?} at {stop}");
        }
    }
}

#[test]
fn output_bytes_lost_before_a_restart_read_back_as_never_received() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("only.bin", contents(20_000, 24))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-restart-lost", volumes.clone(), names(&volumes));
    let (header, data) = {
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &volumes[0]);
        let part = map.members()[0].parts[0];
        (
            part.volume_offset,
            part.volume_offset..part.volume_offset + part.len,
        )
    };
    let lost = data.start + 4000..data.start + 6000;
    let before: Vec<(usize, u64, usize)> = vec![
        (0, 0, header as usize),
        (0, data.start, (lost.start - data.start) as usize),
        (0, lost.start, (lost.end - lost.start) as usize),
        (0, lost.end, 3000),
    ];
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &before);
        extraction.close(false).unwrap();
    }
    // The output no longer holds what its journal says was written there.
    let staged = fs::read_dir(set.out().join(TEMPORARY_DIR))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut output = fs::read(&staged).unwrap();
    output[(lost.start - data.start) as usize..(lost.end - data.start) as usize].fill(0x5a);
    fs::write(&staged, output).unwrap();

    let (extraction, mapped) = set.open();
    let mut expected = vec![0; volumes[0].len()];
    for &(_, start, len) in before.iter().filter(|&&(_, start, _)| start != lost.start) {
        let range = start as usize..start as usize + len;
        expected[range.clone()].copy_from_slice(&volumes[0][range]);
    }
    assert!(read_back(&mapped[0], volumes[0].len()) == expected);

    set.write(
        &mapped,
        &[(0, lost.start, (lost.end - lost.start) as usize)],
    );
    let rest = lost.end + 3000;
    set.write(&mapped, &[(0, rest, volumes[0].len() - rest as usize)]);
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn an_output_that_cannot_be_put_in_place_asks_for_no_repair() {
    let volumes = build(ArchiveVersion::Rar50, &members(), 1500, |builder| builder);
    let set = Set::new("mapped-output-taken", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    fs::write(set.out().join("one.bin"), b"here first").unwrap();
    let (last, first) = mapped.split_last().unwrap();

    for (volume, bytes) in first.iter().zip(&volumes) {
        volume.write_at(0, bytes).unwrap();
    }
    assert_eq!(extraction.status().state, SetState::Waiting);
    last.write_at(0, volumes.last().unwrap()).unwrap();

    let failures = extraction.events().into_iter().filter(|event| {
        let taken = |error: &Error| matches!(error, Error::Io(error) if error.kind == io::ErrorKind::AlreadyExists);
        matches!(event, MappedEvent::MemberFailed { reason: MemberFailure::Output(error), .. } if taken(error))
    });
    assert_eq!(failures.count(), 1);
    assert_eq!(extraction.status().state, SetState::Failed);
    assert_eq!(extraction.finish().unwrap().state, SetState::Failed);
}

#[cfg(feature = "encryption")]
#[test]
fn a_missing_or_wrong_password_is_asked_for_where_it_can_be_told_from_damage() {
    let state = |version, password: Option<&[u8]>| {
        let volumes = encrypted_set(version, 4000);
        let set = Set::new("mapped-asks-password", volumes.clone(), names(&volumes));
        let set = match password {
            Some(password) => set.with_password(password),
            None => set,
        };
        let (extraction, mapped) = set.open();
        set.write(&mapped, &pieces(&volumes, 700));
        extraction.finish().unwrap().state
    };
    let asked = SetState::NeedsPassword;
    assert_eq!(state(ArchiveVersion::Rar50, None), asked);
    assert_eq!(state(ArchiveVersion::Rar50, Some(b"wrong")), asked);
    assert_eq!(state(ArchiveVersion::Rar29, None), asked);
    assert_eq!(
        state(ArchiveVersion::Rar29, Some(b"wrong")),
        SetState::NeedsRepair
    );
}

#[test]
fn a_member_still_being_verified_once_a_set_is_finished_lacks_nothing() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("only.bin", contents(5000, 6))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-verifying", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let hole = 2000..2100;
    mapped[0].write_at(0, &volumes[0][..hole.start]).unwrap();
    mapped[0]
        .write_at(hole.end as u64, &volumes[0][hole.end..])
        .unwrap();
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair);
    let only = status.members[0].member.id;

    let state_as = |state: OutputState, is_written: bool| {
        let write = extraction.shared.lock().outputs.stand_as(only, state);
        let _write = is_written.then_some(write);
        extraction.status().state
    };
    for (state, is_written) in [
        (OutputState::Verifying(None), false),
        (OutputState::Linking, false),
        (OutputState::Writing, true),
    ] {
        assert_eq!(
            state_as(state, is_written),
            SetState::Waiting,
            "{is_written}"
        );
    }
    assert_eq!(state_as(OutputState::Writing, false), SetState::NeedsRepair);
}

#[cfg(unix)]
#[test]
fn a_link_waiting_for_an_output_with_no_place_fails_with_it() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"one.bin".to_vec(), contents(3000, 1), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"one.bin".to_vec(), false, None, None)
        .unwrap();
    let volumes = vec![builder.to_bytes().unwrap()];
    let set = Set::new("mapped-link-behind", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    fs::write(set.out().join("one.bin"), b"here first").unwrap();

    mapped[0].write_at(0, &volumes[0]).unwrap();

    assert_eq!(extraction.status().state, SetState::Failed);
    assert_eq!(extraction.finish().unwrap().state, SetState::Failed);
}

#[test]
fn an_archive_without_members_is_complete_once_its_end_block_comes() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        // The builder writes none, so this is one with its only member cut out.
        let mut archive = build(version, &[("a", vec![1])], 1 << 20, |builder| builder).remove(0);
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &archive);
        let end = map.members()[0].id.header_offset() as usize;
        archive.drain(end..end_block(&archive).start as usize);
        let volumes = vec![archive];
        let set = Set::new("mapped-no-members", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();

        mapped[0].write_at(0, &volumes[0][..end]).unwrap();
        assert_eq!(extraction.status().state, SetState::Waiting);
        // Nothing tells it from a download cut off before its first member.
        let state = extraction.finish().unwrap().state;
        assert_eq!(state, SetState::NeedsRepair, "{version:?}");
        mapped[0].write_at(end as u64, &volumes[0][end..]).unwrap();

        let status = extraction.status();
        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(status.members.len(), 0);
    }
}

#[test]
fn a_set_none_of_whose_volumes_has_a_signature_asks_for_a_repair_once_finished() {
    let volumes = build(ArchiveVersion::Rar50, &members(), 1 << 20, |builder| {
        builder
    });
    let set = Set::new("mapped-unsigned", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let mut damaged = volumes[0].clone();
    damaged[..6].fill(0x55);

    mapped[0].write_at(0, &damaged).unwrap();
    assert_eq!(extraction.status().state, SetState::Waiting);
    assert_eq!(extraction.finish().unwrap().state, SetState::NeedsRepair);
    mapped[0].write_at(0, &volumes[0][..6]).unwrap();

    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_corrupt_member_fails_stays_staged_and_verifies_once_rewritten() {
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
    assert_eq!(status.state, SetState::NeedsRepair);
    let staged = status.members[0].staged.clone().unwrap();
    assert!(staged.exists());
    assert!(!set.out().join("only.bin").exists());

    mapped[0]
        .write_at(bad as u64, &volumes[0][bad..bad + 1])
        .unwrap();

    assert!(extraction
        .events()
        .iter()
        .any(|event| matches!(event, MappedEvent::MemberVerified { .. })));
    assert!(!staged.exists());
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_corrupt_header_parks_what_follows_until_it_is_written_again() {
    let volumes = rar5_set();
    let set = Set::new("mapped-corrupt-header", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let header = {
        let mut map = VolumeMap::default();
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
    assert_eq!(extraction.status().state, SetState::NeedsRepair);

    mapped[0]
        .write_at(header as u64, &volumes[0][header..header + 16])
        .unwrap();

    let events = extraction.events();
    assert!(events
        .iter()
        .any(|event| matches!(event, MappedEvent::Resumed)));
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_compressed_set_stops_at_its_first_file_header_holding_everything_it_received() {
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
    assert_eq!(set.files_at_volume_paths(), 0);
    for (index, bytes) in volumes.iter().enumerate() {
        assert!(
            read_back(&mapped[index], bytes.len()) == *bytes,
            "volume {index}"
        );
    }
}

fn journal_damage_replays(case: &str, damage: impl Fn(&mut Vec<u8>)) {
    let volumes = build(ArchiveVersion::Rar50, &members(), 2000, |builder| builder);
    assert!(volumes.len() > 2);
    let set = Set::new(case, volumes.clone(), names(&volumes));
    let order = all_but_the_end(&volumes, 400);
    let before: u64 = {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &order);
        let received = received_sets(&mapped).iter().map(RangeSet::len).sum();
        extraction.close(false).unwrap();
        received
    };
    for index in 0..volumes.len() {
        let path = set
            .admin()
            .join(format!("{}{JOURNAL_SUFFIX}", set.names[index]));
        let mut journal = fs::read(&path).unwrap();
        damage(&mut journal);
        fs::write(&path, journal).unwrap();
    }

    {
        let (extraction, mapped) = set.open();
        let received = received_sets(&mapped);
        assert!(
            received.iter().map(RangeSet::len).sum::<u64>() < before,
            "{case}"
        );
        for (index, bytes) in volumes.iter().enumerate() {
            let back = read_back(&mapped[index], bytes.len());
            for (part, kept) in received[index].split(0..bytes.len() as u64) {
                let range = part.start as usize..part.end as usize;
                if kept {
                    assert!(
                        back[range.clone()] == bytes[range],
                        "{case}: volume {index} {part:?}"
                    );
                } else {
                    assert!(
                        back[range].iter().all(|&byte| byte == 0),
                        "{case}: volume {index} {part:?}"
                    );
                }
            }
        }
        set.write_unreceived(&mapped, &order);
        extraction.close(false).unwrap();
    }

    let (_extraction, mapped) = set.open();
    assert_reads_back_all_but_the_end(&volumes, &mapped, case);
}

#[test]
fn a_journal_with_a_torn_tail_replays_with_its_last_range_never_received() {
    journal_damage_replays("mapped-journal-torn", |journal| {
        journal.truncate(journal.len() - 50);
    });
}

#[test]
fn a_journal_with_a_range_reserved_and_never_written_replays_around_it() {
    journal_damage_replays("mapped-journal-gap", |journal| {
        let middle = journal.len() / 2;
        journal[middle..middle + 100].fill(0);
    });
}

#[test]
fn a_journal_torn_in_its_own_header_starts_again_empty() {
    let volumes = rar5_set();
    let set = Set::new(
        "mapped-journal-torn-start",
        volumes.clone(),
        names(&volumes),
    );
    fs::create_dir_all(set.admin()).unwrap();
    let torn = set
        .admin()
        .join(format!("{}{JOURNAL_SUFFIX}", set.names[0]));
    fs::write(&torn, b"RARS").unwrap();
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&volumes, 600), 9));

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn two_volumes_with_the_same_file_name_are_refused() {
    let volumes = rar5_set();
    let set = Set::new("mapped-same-name", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let elsewhere = set.root.join("elsewhere").join(&set.names[0]);

    assert!(extraction.volume(&elsewhere, None, None, None).is_err());
    assert!(mapped[1].rename(set.path(0)).is_err());
}

#[test]
fn an_adopted_file_is_taken_in_for_its_present_ranges_and_removed() {
    let volumes = rar5_set();
    let set = Set::new("mapped-adopt", volumes.clone(), names(&volumes));
    let extraction = set.extraction();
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

    assert_eq!(set.files_at_volume_paths(), 0);
    set.write(&mapped, &rest);

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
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

// Puts a directory where the output of the first member in `volume` goes, so it can't be opened.
fn block_first_output(extraction: &MappedExtraction, volume: &[u8]) -> PathBuf {
    let mut map = VolumeMap::default();
    let id = map.add_volume(None);
    map.offer(id, 0, volume);
    let first = map.members().remove(0);
    let blocker = staged_path(
        &extraction.shared.lock().volumes,
        &extraction.shared,
        &first,
    );
    fs::create_dir_all(&blocker).unwrap();
    blocker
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
    let blocker = block_first_output(&extraction, &volumes[0]);

    let error = mapped[0].write_at(0, &volumes[0]).unwrap_err();
    assert_eq!(error.range.end - error.range.start, 5000);

    fs::remove_dir(&blocker).unwrap();
    mapped[0].write_at(0, &volumes[0]).unwrap();
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

fn read_back(volume: &MappedVolume, len: usize) -> Vec<u8> {
    let mut bytes = vec![0xee; len];
    let starts: Vec<usize> = (0..len).step_by(64 << 10).collect();
    for &start in starts.iter().rev() {
        let end = len.min(start + (64 << 10));
        volume
            .read_at(start as u64, &mut bytes[start..end])
            .unwrap();
    }
    bytes
}

fn end_block(volume: &[u8]) -> Range<u64> {
    let mut map = VolumeMap::default();
    let id = map.add_volume(None);
    map.offer(id, 0, volume);
    #[cfg(feature = "encryption")]
    while let Some(need) = map.header_keys_needed().first().copied() {
        map.add_header_key(need.derive(PASSWORD, &Default::default()).unwrap());
        map.offer(id, 0, volume);
    }
    let segments = map.place(id, 0, volume.len() as u64);
    let last = segments.last().unwrap();
    assert_eq!(last.place, Place::Header);
    last.start..last.start + last.len
}

#[test]
fn reading_back_gives_each_volume_as_received_before_and_after_members_are_finalised() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[
            ("one.bin", contents(150_000, 21)),
            ("two.bin", contents(90_000, 22)),
        ],
        100_000,
        |builder| builder,
    );
    let set = Set::new("mapped-read-back", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let early = shuffled(all_but_the_end(&volumes, 7000), 4);
    let (first, second) = early.split_at(early.len() / 2);

    set.write(&mapped, first);
    for (index, bytes) in volumes.iter().enumerate() {
        let got = read_back(&mapped[index], bytes.len());
        let mut expected = vec![0; bytes.len()];
        for &(_, start, len) in first.iter().filter(|piece| piece.0 == index) {
            let range = start as usize..start as usize + len;
            expected[range.clone()].copy_from_slice(&bytes[range]);
        }
        assert!(got == expected, "volume {index} part way");
    }

    set.write(&mapped, second);
    let status = extraction.status();
    assert!(status
        .members
        .iter()
        .all(|member| matches!(member.state, MemberState::Verified(_))));
    assert_ne!(status.state, SetState::Complete);
    assert_reads_back_all_but_the_end(&volumes, &mapped, "once finalised");
}

fn all_but_the_end(volumes: &[Vec<u8>], piece: usize) -> Vec<(usize, u64, usize)> {
    let last = volumes.len() - 1;
    let withheld = end_block(&volumes[last]);
    let mut order = pieces(&volumes[..last], piece);
    order.extend(
        (0..withheld.start)
            .step_by(piece)
            .map(|start| (last, start, piece.min((withheld.start - start) as usize))),
    );
    order
}

fn assert_reads_back_all_but_the_end(volumes: &[Vec<u8>], mapped: &[MappedVolume], case: &str) {
    let last = volumes.len() - 1;
    let withheld = end_block(&volumes[last]);
    for (index, bytes) in volumes.iter().enumerate() {
        let mut expected = bytes.clone();
        if index == last {
            expected[withheld.start as usize..withheld.end as usize].fill(0);
        }
        assert!(
            read_back(&mapped[index], bytes.len()) == expected,
            "{case}: volume {index}"
        );
    }
}

#[test]
fn legacy_sets_and_recovery_records_read_back_as_received() {
    let mut cases = vec![(
        "rar29",
        build(ArchiveVersion::Rar29, &members(), 4000, |builder| builder),
        true,
    )];
    if cfg!(feature = "recovery") {
        cases.push((
            "recovery",
            build(ArchiveVersion::Rar50, &members(), 6000, |builder| {
                builder.recovery_percent(Some(10))
            }),
            false,
        ));
    }
    for (case, volumes, legacy) in cases {
        let names = if legacy {
            old_names(&volumes)
        } else {
            names(&volumes)
        };
        let set = Set::new("mapped-read-back-legacy", volumes.clone(), names);
        let (_extraction, mapped) = set.open();

        set.write(&mapped, &shuffled(all_but_the_end(&volumes, 450), 8));

        assert_reads_back_all_but_the_end(&volumes, &mapped, case);
    }
}

#[test]
fn reading_back_after_a_restart_gives_the_same_bytes() {
    let volumes = rar5_set();
    let set = Set::new("mapped-read-back-restart", volumes.clone(), names(&volumes));
    let order = shuffled(all_but_the_end(&volumes, 550), 12);
    let (first, second) = order.split_at(order.len() / 2);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, first);
        extraction.close(false).unwrap();
    }

    let (_extraction, mapped) = set.open();
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);

    assert_reads_back_all_but_the_end(&volumes, &mapped, "restart");
}

#[test]
fn members_finalised_before_a_restart_read_back_from_where_they_are() {
    let volumes = rar5_set();
    let set = Set::new("mapped-read-back-done", volumes.clone(), names(&volumes));
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &shuffled(all_but_the_end(&volumes, 700), 6));
        assert!(extraction
            .status()
            .members
            .iter()
            .all(|member| matches!(member.state, MemberState::Verified(_))));
        extraction.close(false).unwrap();
    }

    let (extraction, mapped) = set.open();

    let status = extraction.status();
    assert!(
        status
            .members
            .iter()
            .all(|member| matches!(member.state, MemberState::Verified(_))),
        "{status:#?} {:?}",
        extraction.events()
    );
    assert_reads_back_all_but_the_end(&volumes, &mapped, "finalised before a restart");
    assert_eq!(temporaries(&set), 0);
}

#[test]
fn a_volume_without_a_size_reports_the_size_its_headers_fix() {
    let volumes = rar5_set();
    let set = Set::new("mapped-size-headers", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = set.open();
    let len = volumes[0].len() as u64;

    mapped[0].write_at(0, &volumes[0][..200]).unwrap();
    assert_eq!(mapped[0].size(), 200);

    let tail = end_block(&volumes[0]);
    mapped[0]
        .write_at(tail.start, &volumes[0][tail.start as usize..])
        .unwrap();
    assert_eq!(mapped[0].size(), len);
}

#[test]
fn zeros_padding_volumes_past_their_end_blocks_to_their_given_sizes_still_extract() {
    // RAR pads each volume with zeros to the size it was asked to split at
    let volumes: Vec<Vec<u8>> = rar5_set()
        .into_iter()
        .map(|mut volume| {
            volume.extend_from_slice(&[0; 8]);
            volume
        })
        .collect();
    let set = Set::new("mapped-padded", volumes.clone(), names(&volumes));
    let extraction = set.extraction();
    let mapped: Vec<MappedVolume> = volumes
        .iter()
        .enumerate()
        .map(|(index, volume)| {
            extraction
                .volume(set.path(index), None, Some(volume.len() as u64), None)
                .unwrap()
        })
        .collect();

    set.write(&mapped, &shuffled(pieces(&volumes, 700), 7));

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_size_set_after_the_headers_that_disagrees_stops_the_map() {
    let volumes = rar5_set();
    let set = Set::new("mapped-size-late", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &volumes[0]).unwrap();
    assert_eq!(extraction.status().stop, None);

    mapped[0].set_size(volumes[0].len() as u64 - 1).unwrap();

    assert!(matches!(
        extraction.events().last(),
        Some(MappedEvent::Stopped(StopReason::VolumeSize { .. }))
    ));
}

fn repaired(case: &str, damaged: &[(usize, Range<u64>)], withhold: bool) {
    let volumes = rar5_set();
    let names = names(&volumes);
    repaired_set(case, volumes, names, None, damaged, withhold);
}

fn repaired_set(
    case: &str,
    volumes: Vec<Vec<u8>>,
    names: Vec<String>,
    password: Option<&[u8]>,
    damaged: &[(usize, Range<u64>)],
    withhold: bool,
) {
    let mut set = Set::new(case, volumes.clone(), names);
    set.password = password.map(<[u8]>::to_vec);
    let (extraction, mapped) = set.open();
    let hit = |volume: usize, at: u64| {
        damaged
            .iter()
            .any(|(index, range)| *index == volume && range.contains(&at))
    };
    for &(volume, start, len) in &shuffled(pieces(&volumes, 500), 13) {
        let mut run_start = start;
        for at in start..=start + len as u64 {
            let end = at == start + len as u64;
            if end || (withhold && hit(volume, at)) {
                if run_start < at {
                    let bytes: Vec<u8> = (run_start..at)
                        .map(|pos| {
                            let byte = volumes[volume][pos as usize];
                            if hit(volume, pos) {
                                byte ^ 0x5a
                            } else {
                                byte
                            }
                        })
                        .collect();
                    mapped[volume].write_at(run_start, &bytes).unwrap();
                }
                run_start = at + 1;
            }
        }
    }
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
    for (volume, range) in damaged {
        let mut got = vec![0; (range.end - range.start) as usize];
        mapped[*volume].read_at(range.start, &mut got).unwrap();
        let received: Vec<u8> = volumes[*volume][range.start as usize..range.end as usize]
            .iter()
            .map(|&byte| if withhold { 0 } else { byte ^ 0x5a })
            .collect();
        assert!(got == received, "{case}: reads back as received");
    }

    for (volume, range) in damaged {
        mapped[*volume]
            .write_at(
                range.start,
                &volumes[*volume][range.start as usize..range.end as usize],
            )
            .unwrap();
    }

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
    assert_eq!(tree(&set.out()), set.expected(), "{case}");
}

#[test]
fn repaired_holes_member_data_and_headers_end_as_extractall_does() {
    let volumes = rar5_set();
    // The last bytes of the first file header in the second volume.
    let header = {
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &volumes[1]);
        let segments = map.place(id, 0, volumes[1].len() as u64);
        let data = segments
            .iter()
            .find(|segment| segment.place != Place::Header)
            .unwrap()
            .start;
        data - 6..data - 2
    };
    let data = [(1, 1500..2100), (2, 2000..2050)];

    repaired("mapped-repair-holes", &data, true);
    repaired("mapped-repair-data", &data, false);
    repaired("mapped-repair-header", &[(1, header.clone())], false);
    repaired("mapped-repair-header-hole", &[(1, header)], true);
}

#[test]
fn a_finished_set_missing_its_first_bytes_is_not_complete_until_they_are_written() {
    let volumes = rar5_set();
    let set = Set::new(
        "mapped-missing-first-bytes",
        volumes.clone(),
        names(&volumes),
    );
    let (extraction, mapped) = set.open();
    let withheld = 0..500u64;
    let order: Vec<_> = pieces(&volumes, 500)
        .into_iter()
        .filter(|&(volume, start, _)| volume != 0 || start != withheld.start)
        .collect();
    set.write(&mapped, &shuffled(order, 5));

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair, "{status:?}");
    assert_ne!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(read_back(&mapped[1], volumes[1].len()), volumes[1]);

    mapped[0]
        .write_at(
            withheld.start,
            &volumes[0][withheld.start as usize..withheld.end as usize],
        )
        .unwrap();
    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_set_completed_after_finish_reads_back_until_it_is_closed() {
    let volumes = rar5_set();
    let set = Set::new(
        "mapped-complete-after-finish",
        volumes.clone(),
        names(&volumes),
    );
    let (extraction, mapped) = set.open();
    let hole = (1, 1500..2100);
    let order: Vec<_> = pieces(&volumes, 100)
        .into_iter()
        .filter(|&(volume, start, _)| volume != hole.0 || !hole.1.contains(&start))
        .collect();
    set.write(&mapped, &order);
    assert_eq!(extraction.finish().unwrap().state, SetState::NeedsRepair);

    mapped[hole.0]
        .write_at(
            hole.1.start,
            &volumes[hole.0][hole.1.start as usize..hole.1.end as usize],
        )
        .unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    for (index, bytes) in volumes.iter().enumerate() {
        assert!(
            read_back(&mapped[index], bytes.len()) == *bytes,
            "volume {index}"
        );
    }
    assert_eq!(tree(&set.out()), set.expected());

    drop(mapped);
    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), 0);
}

fn open_keeping_journals(set: &Set) -> (MappedExtraction, Vec<MappedVolume>) {
    set.open_with(|options| options.keep_journals = true)
}

fn assert_reads_back_whole(volumes: &[Vec<u8>], mapped: &[MappedVolume], case: &str) {
    for (index, bytes) in volumes.iter().enumerate() {
        assert!(
            read_back(&mapped[index], bytes.len()) == *bytes,
            "{case}: volume {index}"
        );
    }
}

#[test]
fn a_complete_set_told_to_keep_its_journals_reads_back_until_closed_with_remove() {
    for (version, store) in [
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar29, true),
        (ArchiveVersion::Rar29, false),
    ] {
        let case = format!("{version:?}, stored {store}");
        let volumes = build(version, &mixed_members(), 3000, |builder| {
            builder.store(store)
        });
        let names = if version == ArchiveVersion::Rar50 {
            names(&volumes)
        } else {
            old_names(&volumes)
        };
        let set = Set::new("mapped-keep-journals", volumes.clone(), names);
        {
            let (extraction, mapped) = open_keeping_journals(&set);
            set.write(&mapped, &shuffled(pieces(&volumes, 400), 5));
            if !store {
                extraction.extract_rest().unwrap();
            }
            assert_eq!(extraction.status().state, SetState::Complete, "{case}");
            assert_reads_back_whole(&volumes, &mapped, &case);
            extraction.close(false).unwrap();
        }

        let (extraction, mapped) = open_keeping_journals(&set);
        assert_reads_back_whole(&volumes, &mapped, &format!("{case}, restarted"));
        if !store {
            extraction.extract_rest().unwrap();
        }
        assert_eq!(
            extraction.finish().unwrap().state,
            SetState::Complete,
            "{case}"
        );

        extraction.close(true).unwrap();
        assert_eq!(set.volume_files_left(), 0, "{case}");
        assert_eq!(tree(&set.out()), set.expected(), "{case}");
    }
}

#[cfg(feature = "recovery")]
#[test]
fn a_recovery_record_missing_from_a_complete_set_is_repaired_after_a_restart() {
    let volumes = build(ArchiveVersion::Rar50, &members(), 6000, |builder| {
        builder.recovery_percent(Some(10))
    });
    let set = Set::new("mapped-keep-recovery", volumes.clone(), names(&volumes));
    let (extraction, mapped) = open_keeping_journals(&set);
    let (first, second) = (mapped[0].id(), &mapped[1]);
    set.write(&mapped[..1], &pieces(&volumes[..1], 400));
    let segments = {
        let state = &mut extraction.shared.lock();
        state.map.place(first, 0, volumes[0].len() as u64)
    };
    let record = segments
        .iter()
        .find(|segment| matches!(segment.place, Place::Service) && segment.len > 200)
        .unwrap();
    // The volumes are laid out alike.
    let hole = record.start + 50..record.start + 150;
    second
        .write_at(0, &volumes[1][..hole.start as usize])
        .unwrap();
    second
        .write_at(hole.end, &volumes[1][hole.end as usize..])
        .unwrap();
    let rest: Vec<_> = pieces(&volumes, 400)
        .into_iter()
        .filter(|&(volume, ..)| volume > 1)
        .collect();
    set.write(&mapped, &rest);
    assert_eq!(extraction.status().state, SetState::Complete);
    let mut holed = volumes.clone();
    holed[1][hole.start as usize..hole.end as usize].fill(0);
    assert_reads_back_whole(&holed, &mapped, "missing");
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (extraction, mapped) = open_keeping_journals(&set);
    assert_reads_back_whole(&holed, &mapped, "restarted");
    mapped[1]
        .write_at(
            hole.start,
            &volumes[1][hole.start as usize..hole.end as usize],
        )
        .unwrap();

    assert_reads_back_whole(&volumes, &mapped, "repaired");
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_wholly_missing_volume_is_created_and_written_by_a_repair() {
    let volumes = rar5_set();
    let set = Set::new("mapped-repair-missing", volumes.clone(), names(&volumes));
    let extraction = set.extraction();
    let missing = 2;
    let mut mapped = BTreeMap::new();
    for index in (0..volumes.len()).filter(|&index| index != missing) {
        let volume = extraction
            .volume(set.path(index), None, None, None)
            .unwrap();
        volume.write_at(0, &volumes[index]).unwrap();
        mapped.insert(index, volume);
    }
    assert_eq!(extraction.finish().unwrap().state, SetState::NeedsRepair);

    let created = extraction
        .volume(
            set.path(missing),
            None,
            Some(volumes[missing].len() as u64),
            None,
        )
        .unwrap();
    for (start, chunk) in volumes[missing].chunks(512).enumerate().rev() {
        created.write_at(start as u64 * 512, chunk).unwrap();
    }

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn reads_racing_writes_return_only_bytes_written_there_or_zeros() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("a.bin", contents(6000, 14)), ("b.bin", contents(2500, 15))],
        1500,
        |builder| builder,
    );
    for seed in 1..10 {
        let set = Set::new("mapped-read-race", volumes.clone(), names(&volumes));
        let (_extraction, mapped) = set.open();
        let order = shuffled(all_but_the_end(&volumes, 97), seed);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..4)
                .map(|thread| {
                    let order: Vec<_> = order.iter().skip(thread).step_by(4).copied().collect();
                    let (set, mapped) = (&set, &mapped);
                    scope.spawn(move || set.write(mapped, &order))
                })
                .collect();
            for _ in 0..2 {
                let (volumes, mapped, done) = (&volumes, &mapped, &done);
                scope.spawn(move || {
                    while !done.load(std::sync::atomic::Ordering::Acquire) {
                        for (index, bytes) in volumes.iter().enumerate() {
                            let got = read_back(&mapped[index], bytes.len());
                            for (at, (&got, &want)) in got.iter().zip(bytes).enumerate() {
                                assert!(
                                    got == want || got == 0,
                                    "seed {seed}: volume {index} byte {at}"
                                );
                            }
                        }
                    }
                });
            }
            for writer in writers {
                writer.join().unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::Release);
        });
        assert_reads_back_all_but_the_end(&volumes, &mapped, "race");
    }
}

fn mixed_members() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("first.bin", contents(5000, 30)),
        ("text.txt", b"compressible ".repeat(800)),
        ("dir/", Vec::new()),
        ("last.bin", contents(2500, 31)),
    ]
}

#[test]
fn members_from_a_stop_on_are_extracted_from_the_journals_as_extractall_does() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(version, &mixed_members(), 3000, |builder| {
            builder.store(false)
        });
        let names = if version == ArchiveVersion::Rar50 {
            names(&volumes)
        } else {
            old_names(&volumes)
        };
        let set = Set::new("mapped-extract-rest", volumes.clone(), names);
        let (extraction, mapped) = set.open();

        set.write(&mapped, &pieces(&volumes, 400));

        let status = extraction.status();
        assert!(
            matches!(status.stop, Some(StopReason::NotStored { .. })),
            "{version:?}: {status:?}"
        );
        assert!(matches!(status.members[0].state, MemberState::Verified(_)));
        assert!(set.out().join("first.bin").exists());

        extraction.extract_rest().unwrap();

        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(set.volume_files_left(), 0);
    }
}

#[test]
fn a_set_that_stops_before_any_output_is_extracted_whole_by_extract_rest() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &mixed_members()[1..],
        3000,
        |builder| builder.store(false),
    );
    for budget in [DEFAULT_HOLD_BUDGET, 0] {
        let set = Set::new("mapped-extract-rest-all", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        extraction.set_hold_budget(budget);
        set.write(&mapped, &shuffled(pieces(&volumes, 400), 6));

        extraction.extract_rest().unwrap();

        assert_eq!(tree(&set.out()), set.expected(), "budget {budget}");
        assert_eq!(set.volume_files_left(), 0, "budget {budget}");
    }
}

#[test]
fn extract_rest_is_refused_until_the_map_stops_for_good() {
    let volumes = rar5_set();
    let set = Set::new(
        "mapped-extract-rest-early",
        volumes.clone(),
        names(&volumes),
    );
    let (extraction, mapped) = set.open();
    set.write(&mapped, &pieces(&volumes[..1], 400));

    assert!(extraction.extract_rest().is_err());
}

#[test]
fn a_member_mapped_only_in_part_before_the_stop_is_extracted_whole_by_extract_rest() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 2000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-extract-rest-part", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    // The third volume holds the compressed member, so it stops the map before the second is read.
    for index in [0, 2, 1].into_iter().chain(3..volumes.len()) {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    let status = extraction.status();
    assert!(matches!(status.stop, Some(StopReason::NotStored { .. })));
    assert!(status.members[0].written > 0);
    assert_eq!(status.members[0].state, MemberState::Writing);

    extraction.extract_rest().unwrap();

    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(temporaries(&set), 0);
}

#[test]
fn a_late_write_after_extract_rest_leaves_nothing_behind() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 2000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-extract-rest-late", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    for index in [0, 2, 1].into_iter().chain(3..volumes.len()) {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    extraction.extract_rest().unwrap();

    mapped[0].write_at(0, &volumes[0]).unwrap();

    assert_eq!(tree(&set.out()), set.expected());
    assert!(!set.out().join(TEMPORARY_DIR).exists());
}

#[test]
fn a_member_finalised_before_a_restart_stays_in_place() {
    let volumes = rar5_set();
    let set = Set::new("mapped-restart-done", volumes.clone(), names(&volumes));
    // Finalises dir/two.bin in the first run.
    let order = shuffled(pieces(&volumes, 100), 0);
    let (first, second) = order.split_at(order.len() / 2);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, first);
        assert!(set.out().join("dir/two.bin").exists());
        extraction.close(false).unwrap();
    }

    let (extraction, mapped) = set.open();
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(feature = "encryption")]
const PASSWORD: &[u8] = b"secret";

#[cfg(feature = "encryption")]
fn encrypted_set(version: ArchiveVersion, volume_size: usize) -> Vec<Vec<u8>> {
    let mut members = members();
    members.push(("aligned.bin", contents(4096, 4)));
    build(version, &members, volume_size, |builder| {
        builder.password(Some(PASSWORD.to_vec()))
    })
}

#[cfg(feature = "encryption")]
#[test]
fn shuffled_pieces_of_encrypted_sets_extract_as_extractall_does() {
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        let volumes = encrypted_set(version, 4000);
        assert!(volumes.len() > 3);
        for (piece, seed) in [(700, 7), (333, 8), (16, 9)] {
            let set = Set::new("mapped-encrypted", volumes.clone(), names(&volumes))
                .with_password(PASSWORD);
            let (extraction, mapped) = set.open();

            set.write(&mapped, &shuffled(pieces(&volumes, piece), seed));
            let status = extraction.finish().unwrap();

            let case = format!("{version:?} piece {piece}");
            assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
            assert_ne!(status.state, SetState::NeedsRepair, "{case}");
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
            assert_eq!(set.volume_files_left(), 0, "{case}");
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_members_from_a_stop_on_are_extracted_with_the_password_by_extract_rest() {
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        for encrypt_headers in [false, true] {
            let volumes = build(version, &mixed_members(), 3000, |builder| {
                builder
                    .store(false)
                    .password(Some(PASSWORD.to_vec()))
                    .header_encryption(encrypt_headers)
            });
            let set = Set::new("mapped-encrypted-rest", volumes.clone(), names(&volumes))
                .with_password(PASSWORD);
            let (extraction, mapped) = set.open();
            set.write(&mapped, &pieces(&volumes, 400));
            let case = format!("{version:?} headers {encrypt_headers}");
            assert!(
                matches!(extraction.status().stop, Some(StopReason::NotStored { .. })),
                "{case}"
            );

            extraction.extract_rest().unwrap();

            assert_eq!(tree(&set.out()), set.expected(), "{case}");
            assert_eq!(extraction.status().state, SetState::Complete, "{case}");
            assert_eq!(set.volume_files_left(), 0, "{case}");
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_volumes_read_back_as_received_after_a_restart() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(
            version,
            &[
                ("big.bin", contents(600_000, 33)),
                ("small.bin", contents(5000, 34)),
            ],
            1 << 18,
            |builder| builder.password(Some(PASSWORD.to_vec())),
        );
        let names = match version {
            ArchiveVersion::Rar50 => names(&volumes),
            _ => old_names(&volumes),
        };
        let set = Set::new("mapped-encrypted-restart-read-back", volumes.clone(), names)
            .with_password(PASSWORD);
        let order = shuffled(all_but_the_end(&volumes, 30_011), 15);
        let (first, second) = order.split_at(order.len() / 2);
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, first);
            extraction.close(false).unwrap();
        }

        let (_extraction, mapped) = set.open();
        let received = received_sets(&mapped);
        for (index, bytes) in volumes.iter().enumerate() {
            let mut expected = vec![0; bytes.len()];
            for range in received[index].ranges() {
                let range = range.start as usize..range.end as usize;
                expected[range.clone()].copy_from_slice(&bytes[range]);
            }
            assert!(
                read_back(&mapped[index], bytes.len()) == expected,
                "{version:?}: volume {index}"
            );
        }
        set.write_unreceived(&mapped, first);
        set.write(&mapped, second);
        assert_reads_back_all_but_the_end(&volumes, &mapped, "encrypted, restarted");
    }
}

#[test]
fn a_renamed_volume_carries_on_from_its_new_path_after_a_restart() {
    let volumes = rar5_set();
    let set = Set::new("mapped-rename", volumes.clone(), names(&volumes));
    let order = shuffled(pieces(&volumes, 600), 4);
    let (first, second) = order.split_at(order.len() / 2);
    let renamed = set.root.join("download").join("renamed.rar");
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, first);
        mapped[0].rename(&renamed).unwrap();
        assert_eq!(mapped[0].path(), renamed);
        extraction.close(false).unwrap();
    }

    let extraction = set.extraction();
    let mapped: Vec<MappedVolume> = (0..volumes.len())
        .map(|index| {
            let path = if index == 0 {
                renamed.clone()
            } else {
                set.path(index)
            };
            extraction.volume(path, None, None, None).unwrap()
        })
        .collect();
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(set.volume_files_left(), 0);
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_volumes_read_back_as_received_with_little_ciphertext_kept() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[
            ("big.bin", contents(3 << 20, 31)),
            ("small.bin", contents(5000, 32)),
        ],
        1 << 20,
        |builder| builder.password(Some(PASSWORD.to_vec())),
    );
    let set = Set::new(
        "mapped-encrypted-read-back",
        volumes.clone(),
        names(&volumes),
    )
    .with_password(PASSWORD);
    let (extraction, mapped) = set.open();
    // Odd-sized pieces, so most start and end partway through a cipher block.
    let order = shuffled(all_but_the_end(&volumes, 65_521), 14);
    let (first, second) = order.split_at(order.len() / 2);

    set.write(&mapped, first);
    for (index, bytes) in volumes.iter().enumerate() {
        let mut expected = vec![0; bytes.len()];
        for &(_, start, len) in first.iter().filter(|piece| piece.0 == index) {
            let range = start as usize..start as usize + len;
            expected[range.clone()].copy_from_slice(&bytes[range]);
        }
        assert!(
            read_back(&mapped[index], bytes.len()) == expected,
            "volume {index} part way"
        );
    }

    set.write(&mapped, second);
    assert!(extraction
        .status()
        .members
        .iter()
        .all(|member| matches!(member.state, MemberState::Verified(_))));
    assert_reads_back_all_but_the_end(&volumes, &mapped, "encrypted, once finalised");

    let sparse = Set::new(
        "mapped-encrypted-journal-size",
        volumes.clone(),
        names(&volumes),
    )
    .with_password(PASSWORD);
    let (_extraction, mapped) = sparse.open();
    let order = pieces(&volumes, 65_521);
    sparse.write(&mapped, &order[..order.len() - 1]);
    for (index, bytes) in volumes.iter().enumerate() {
        let len = sparse.journal_len(index);
        assert!(
            len <= bytes.len() as u64 / 8,
            "volume {index}: a {len} byte journal for {} bytes",
            bytes.len()
        );
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_outputs_are_identical_written_from_one_two_or_many_threads() {
    let volumes = encrypted_set(ArchiveVersion::Rar50, 4000);
    let one = written_from_threads_with(&volumes, Some(PASSWORD), 1, 301, 5);
    assert_eq!(
        written_from_threads_with(&volumes, Some(PASSWORD), 2, 301, 5),
        one
    );
    assert_eq!(
        written_from_threads_with(&volumes, Some(PASSWORD), 8, 301, 5),
        one
    );
    assert_eq!(
        written_from_threads_with(&volumes, Some(PASSWORD), 8, 13, 6),
        one
    );
}

#[cfg(feature = "encryption")]
#[test]
fn damaged_encrypted_members_and_headers_are_repaired_through_the_mapping() {
    // Unaligned to cipher blocks, and in member data of each set.
    let data = [(1, 1500..2100), (2, 2003..2050)];
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        let volumes = encrypted_set(version, 4000);
        let case = format!("mapped-encrypted-repair-{version:?}");
        for withhold in [false, true] {
            let names = names(&volumes);
            repaired_set(
                &case,
                volumes.clone(),
                names,
                Some(PASSWORD),
                &data,
                withhold,
            );
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_set_restarted_part_way_carries_on_to_the_same_outputs() {
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        let volumes = encrypted_set(version, 4000);
        let set = Set::new("mapped-encrypted-restart", volumes.clone(), names(&volumes))
            .with_password(PASSWORD);
        let order = shuffled(pieces(&volumes, 601), 3);
        let (first, second) = order.split_at(order.len() / 2);
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, first);
            extraction.close(false).unwrap();
        }

        let (extraction, mapped) = set.open();
        set.write_unreceived(&mapped, first);
        set.write(&mapped, second);
        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        drop(mapped);
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

#[cfg(feature = "encryption")]
#[test]
fn without_the_password_encrypted_data_stays_in_the_journals_for_a_restart_with_it() {
    let volumes = encrypted_set(ArchiveVersion::Rar50, 4000);
    let set = Set::new(
        "mapped-encrypted-no-password",
        volumes.clone(),
        names(&volumes),
    );
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &shuffled(all_but_the_end(&volumes, 700), 4));
        let events = extraction.events();
        let failures: Vec<&MemberFailure> = events
            .iter()
            .filter_map(|event| match event {
                MappedEvent::MemberFailed { reason, .. } => Some(reason),
                _ => None,
            })
            .collect();
        assert!(!failures.is_empty(), "{events:?}");
        assert!(
            failures
                .iter()
                .all(|reason| matches!(reason, MemberFailure::Password)),
            "{events:?}"
        );
        assert_reads_back_all_but_the_end(&volumes, &mapped, "no password");
        extraction.close(false).unwrap();
    }

    let set = set.with_password(PASSWORD);
    let (extraction, mapped) = set.open();
    let last = volumes.len() - 1;
    let end = end_block(&volumes[last]);
    mapped[last]
        .write_at(end.start, &volumes[last][end.start as usize..])
        .unwrap();
    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(not(feature = "encryption"))]
#[test]
fn without_the_encryption_feature_encrypted_members_fail_and_their_volumes_still_read_back() {
    let volumes = [
        include_bytes!("../../tests/fixtures/rar50/encrypted_members_multivol.part1.rar").to_vec(),
        include_bytes!("../../tests/fixtures/rar50/encrypted_members_multivol.part2.rar").to_vec(),
        include_bytes!("../../tests/fixtures/rar50/encrypted_members_multivol.part3.rar").to_vec(),
        include_bytes!("../../tests/fixtures/rar50/encrypted_members_multivol.part4.rar").to_vec(),
    ]
    .to_vec();
    let order = shuffled(pieces(&volumes, 300), 5);
    let (first, second) = order.split_at(order.len() / 2);
    for password in [None, Some(b"password".to_vec())] {
        let mut set = Set::new("mapped-encryption-off", volumes.clone(), names(&volumes));
        set.password = password;
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, first);
            extraction.close(false).unwrap();
        }

        let (extraction, mapped) = set.open();
        set.write_unreceived(&mapped, first);
        set.write(&mapped, second);

        let status = extraction.finish().unwrap();
        let state = match set.password {
            None => SetState::NeedsPassword,
            Some(_) => SetState::Failed,
        };
        assert_eq!(status.state, state, "{status:?}");
        let failures: Vec<MemberFailure> = extraction
            .events()
            .into_iter()
            .map(|event| match event {
                MappedEvent::MemberFailed { reason, .. } => reason,
                event => panic!("{event:?}"),
            })
            .collect();
        assert_eq!(failures.len(), 4, "one for each member: {failures:?}");
        let disabled = Error::FeatureDisabled {
            feature: "encryption",
        };
        assert!(
            failures.iter().all(|reason| match &set.password {
                None => matches!(reason, MemberFailure::Password),
                Some(_) => matches!(reason, MemberFailure::Output(error) if *error == disabled),
            }),
            "{failures:?}"
        );
        for ((mapped, received), volume) in mapped.iter().zip(received_sets(&mapped)).zip(&volumes)
        {
            assert!(received.covers(0..end_block(volume).start));
            assert!(read_back(mapped, volume.len()) == *volume);
        }
        assert!(tree(&set.out()).is_empty());
    }
}

#[test]
fn a_restart_reads_back_legacy_headers_that_end_in_zeros() {
    // A RAR 1.5 to 4 main header ends in reserved zero bytes.
    let volumes = build(ArchiveVersion::Rar29, &members(), 4000, |builder| builder);
    let set = Set::new(
        "mapped-restart-zero-tail",
        volumes.clone(),
        old_names(&volumes),
    );
    let (first, second): (Vec<_>, Vec<_>) = pieces(&volumes, 601)
        .into_iter()
        .partition(|&(_, start, _)| start == 0);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &first);
        extraction.close(false).unwrap();
    }

    let (extraction, mapped) = set.open();
    set.write_unreceived(&mapped, &first);
    set.write(&mapped, &second);

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{:?}", status.needed);
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(feature = "encryption")]
#[test]
fn header_encrypted_sets_extract_read_back_and_restart_as_extractall_does() {
    for (version, names) in [
        (
            ArchiveVersion::Rar50,
            names as fn(&[Vec<u8>]) -> Vec<String>,
        ),
        (ArchiveVersion::Rar29, old_names),
    ] {
        let mut members = members();
        members.push(("aligned.bin", contents(4096, 4)));
        let volumes = build(version, &members, 4000, |builder| {
            builder
                .password(Some(PASSWORD.to_vec()))
                .header_encryption(true)
        });
        let set = Set::new("mapped-header-encrypted", volumes.clone(), names(&volumes))
            .with_password(PASSWORD);
        let order = shuffled(all_but_the_end(&volumes, 333), 21);
        let (first, second) = order.split_at(order.len() / 2);
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, first);
            extraction.close(false).unwrap();
        }

        let (extraction, mapped) = set.open();
        set.write_unreceived(&mapped, first);
        set.write(&mapped, second);
        assert_reads_back_all_but_the_end(&volumes, &mapped, &format!("{version:?}"));
        let last = volumes.len() - 1;
        let end = end_block(&volumes[last]);
        mapped[last]
            .write_at(end.start, &volumes[last][end.start as usize..])
            .unwrap();
        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        drop(mapped);
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_header_encrypted_set_without_its_password_waits_holding_everything_it_received() {
    let volumes = build(ArchiveVersion::Rar50, &members(), 4000, |builder| {
        builder
            .password(Some(PASSWORD.to_vec()))
            .header_encryption(true)
    });
    let set = Set::new(
        "mapped-header-encrypted-locked",
        volumes.clone(),
        names(&volumes),
    )
    .with_password(b"wrong");
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&volumes, 500), 5));

    let status = extraction.status();
    assert!(
        matches!(status.stop, Some(StopReason::HeaderEncryption { .. })),
        "{status:?}"
    );
    assert_eq!(status.state, SetState::NeedsPassword);
    assert!(status.members.is_empty());
    for (index, bytes) in volumes.iter().enumerate() {
        assert!(
            read_back(&mapped[index], bytes.len()) == *bytes,
            "volume {index}"
        );
    }
}

fn header_ranges(volumes: &[Vec<u8>]) -> Vec<Vec<Range<u64>>> {
    let mut map = VolumeMap::default();
    let ids: Vec<VolumeId> = (0..volumes.len()).map(|_| map.add_volume(None)).collect();
    for _ in 0..2 {
        for (id, bytes) in ids.iter().zip(volumes) {
            map.offer(*id, 0, bytes);
        }
    }
    ids.iter()
        .zip(volumes)
        .map(|(id, bytes)| {
            map.place(*id, 0, bytes.len() as u64)
                .into_iter()
                .filter(|segment| segment.place == Place::Header)
                .map(|segment| segment.start..segment.start + segment.len)
                .collect()
        })
        .collect()
}

fn headers_last(volumes: &[Vec<u8>], piece: u64) -> Vec<(usize, u64, usize)> {
    let headers = header_ranges(volumes);
    let mut data = Vec::new();
    let mut last = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let mut runs = RangeSet::default();
        runs.insert(0..bytes.len() as u64);
        for range in &headers[index] {
            runs.remove(range.clone());
        }
        for (runs, into) in [
            (runs.ranges(), &mut data),
            (headers[index].clone(), &mut last),
        ] {
            for range in runs {
                let mut pos = range.start;
                while pos < range.end {
                    let end = range.end.min(pos + piece);
                    into.push((index, pos, (end - pos) as usize));
                    pos = end;
                }
            }
        }
    }
    data.extend(last);
    data
}

fn header_len(volumes: &[Vec<u8>], index: usize) -> u64 {
    header_ranges(volumes)[index]
        .iter()
        .map(|range| range.end - range.start)
        .sum()
}

#[test]
fn a_set_written_headers_last_extracts_with_no_member_data_in_its_journals() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(version, &members(), 4000, |builder| builder);
        let names = match version {
            ArchiveVersion::Rar50 => names(&volumes),
            _ => old_names(&volumes),
        };
        let set = Set::new("mapped-headers-last", volumes.clone(), names);
        let (extraction, mapped) = set.open();
        let order = headers_last(&volumes, 500);
        let headers: u64 = (0..volumes.len())
            .map(|index| header_len(&volumes, index))
            .sum();
        let data = order.len()
            - order
                .iter()
                .filter(|piece| {
                    piece.1 == 0 || {
                        header_ranges(&volumes)[piece.0]
                            .iter()
                            .any(|range| range.contains(&piece.1))
                    }
                })
                .count();
        let (data, rest) = order.split_at(data);
        let (last, rest) = rest.split_last().unwrap();

        set.write(&mapped, data);
        let total: u64 = volumes.iter().map(|bytes| bytes.len() as u64).sum();
        assert!(
            extraction.status().held > total - headers - 2000,
            "{version:?}"
        );
        set.write(&mapped, rest);

        for index in 0..volumes.len() {
            let len = set.journal_len(index);
            // Its own header, its headers' bytes, and a record per write.
            let bound = 24 + header_len(&volumes, index) + 25 * 32;
            assert!(len <= bound, "{version:?} volume {index}: {len} > {bound}");
        }
        set.write(&mapped, std::slice::from_ref(last));
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(status.held, 0);
        assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

fn spill_len(set: &Set, index: usize) -> Option<u64> {
    let name = format!("{}{SPILL_SUFFIX}", set.names[index]);
    fs::metadata(set.admin().join(name))
        .ok()
        .map(|metadata| metadata.len())
}

#[test]
fn past_its_budget_a_set_spills_what_it_holds_and_lets_the_spill_go_once_placed() {
    let volumes = rar5_set();
    let set = Set::new("mapped-spill", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    extraction.set_hold_budget(1000);
    let order = headers_last(&volumes, 500);
    let headers: Vec<_> = header_ranges(&volumes);
    let is_header = |&(volume, start, _): &(usize, u64, usize)| {
        headers[volume].iter().any(|range| range.contains(&start))
    };
    let (header_pieces, data): (Vec<_>, Vec<_>) = order.into_iter().partition(is_header);
    let last = volumes.len() - 1;
    let (late, early): (Vec<_>, Vec<_>) =
        header_pieces.into_iter().partition(|piece| piece.0 == last);

    set.write(&mapped, &data);
    let held = extraction.status().held;
    assert!(held > 2000, "{held}");
    let spilled: u64 = (0..volumes.len())
        .filter_map(|index| spill_len(&set, index))
        .sum();
    assert!(spilled + 1000 >= held, "{spilled} spilled of {held}");

    set.write(&mapped, &early);
    for index in 0..last {
        assert_eq!(spill_len(&set, index), None, "volume {index}");
    }
    assert!(spill_len(&set, last).is_some());

    set.write(&mapped, &late);
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(status.held, 0);
    assert_eq!(tree(&set.out()), set.expected());
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn a_restart_after_a_drop_reports_held_ranges_as_not_received() {
    let volumes = rar5_set();
    let set = Set::new("mapped-restart-held", volumes.clone(), names(&volumes));
    let order = shuffled(headers_last(&volumes, 500), 5);
    let (first, second) = order.split_at(order.len() * 2 / 3);
    let held: Vec<RangeSet> = {
        let (extraction, mapped) = set.open();
        extraction.set_hold_budget(1500);
        set.write(&mapped, first);
        assert!(extraction.status().held > 0);
        let state = extraction.shared.lock();
        state
            .volumes
            .iter()
            .map(|volume| volume.ledger.held())
            .collect()
    };

    let (extraction, mapped) = set.open();
    let received = received_sets(&mapped);
    for (index, held) in held.iter().enumerate() {
        for range in held.ranges() {
            assert!(
                !received[index].overlaps(&range),
                "volume {index}: {range:?} was held"
            );
        }
    }
    for &(volume, start, len) in first {
        for (part, kept) in received[volume].split(start..start + len as u64) {
            assert!(
                kept || held[volume].covers(part.clone()),
                "volume {volume}: {part:?} neither held nor received"
            );
        }
    }
    set.write_unreceived(&mapped, first);
    set.write(&mapped, second);
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn the_rest_keeps_only_the_volumes_it_reads_open() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 1000, |builder| {
        builder.store(false)
    });
    assert!(volumes.len() > 5);
    let set = Set::new("mapped-rest-closes", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    extraction.set_hold_budget(0);
    let last = volumes.len() - 1;
    let open = || -> Vec<usize> {
        let state = extraction.shared.lock();
        let volumes = state.volumes.iter().enumerate();
        let open = volumes.filter(|(_, volume)| volume.ledger.is_open());
        open.map(|(index, _)| index).collect()
    };
    let (after_headers, while_waiting) = std::thread::scope(|scope| {
        set.write(&mapped, &pieces(&volumes[..last], 400));
        for volume in &mapped {
            volume.close();
        }
        let shared = &extraction.shared;
        shared.lock().read_past_stop(shared).unwrap();
        let after_headers = open();
        let rest = scope.spawn(|| extraction.extract_rest());
        // Every header of the volumes written is read once it wants one of the last.
        let wants_last = || {
            let needed = extraction.status().needed;
            needed.iter().any(|(volume, _)| volume.index() == last)
        };
        while !rest.is_finished() && !wants_last() {
            std::thread::yield_now();
        }
        let while_waiting = open();
        set.write(&mapped, &pieces(&volumes, 400));
        rest.join().unwrap().unwrap();
        (after_headers, while_waiting)
    });
    assert!(after_headers.is_empty(), "{after_headers:?}");
    let read = [last - 1, last];
    assert!(
        while_waiting.iter().all(|index| read.contains(index)),
        "{while_waiting:?}"
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn what_a_stopped_set_holds_is_kept_over_a_restart() {
    // Hex, so every member is compressed and the set stops at its first header.
    let hex = |seed| -> Vec<u8> {
        let digits = contents(6000, seed).into_iter();
        digits
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .collect()
    };
    let members = [("a.txt", hex(1)), ("b.txt", hex(2)), ("c.txt", hex(3))];
    let solid = |builder: crate::Builder| builder.store(false).solid(true);
    let compressed = |builder: crate::Builder| builder.store(false);
    for (kind, volumes) in [
        (
            "rar5",
            build(ArchiveVersion::Rar50, &members, 3000, compressed),
        ),
        (
            "rar5 solid",
            build(ArchiveVersion::Rar50, &members, 3000, solid),
        ),
        (
            "rar4",
            build(ArchiveVersion::Rar29, &members, 3000, compressed),
        ),
    ] {
        for (budget, closed) in [
            (DEFAULT_HOLD_BUDGET, true),
            (2000, true),
            (2000, false),
            (0, false),
        ] {
            let case = format!("{kind}, budget {budget}, closed {closed}");
            let set = Set::new("mapped-rest-restart", volumes.clone(), names(&volumes));
            // Its first header comes after some of every volume.
            let mut order = shuffled(pieces(&volumes, 400), 9);
            let header = order
                .iter()
                .position(|&(volume, start, _)| (volume, start) == (0, 0));
            order.swap(header.unwrap(), volumes.len() * 2);
            let (first, second) = order.split_at(order.len() * 2 / 3);
            {
                let (extraction, mapped) = set.open();
                extraction.set_hold_budget(budget);
                set.write(&mapped, first);
                assert!(extraction.shared.lock().memory() <= budget, "{case}");
                assert_eq!(
                    (0..volumes.len()).find_map(|index| spill_len(&set, index)),
                    None,
                    "{case}"
                );
                std::thread::scope(|scope| {
                    let rest = scope.spawn(|| extraction.extract_rest());
                    if closed {
                        extraction.close(false).unwrap();
                    } else {
                        extraction.finish().unwrap();
                    }
                    assert!(rest.join().unwrap().is_err(), "{case}");
                });
            }

            let (extraction, mapped) = set.open();
            let received = received_sets(&mapped);
            let lost: u64 = first
                .iter()
                .flat_map(|&(volume, start, len)| received[volume].split(start..start + len as u64))
                .filter(|(_, kept)| !kept)
                .map(|(part, _)| part.end - part.start)
                .sum();
            let bound = if closed { 0 } else { budget };
            assert!(lost <= bound, "{case}: {lost} bytes lost");
            set.write_unreceived(&mapped, first);
            assert!(extraction.status().held > 0, "{case}");
            set.write(&mapped, second);
            for (index, bytes) in volumes.iter().enumerate() {
                assert!(
                    read_back(&mapped[index], bytes.len()) == *bytes,
                    "{case}: volume {index}"
                );
            }
            extraction.extract_rest().unwrap();
            let status = extraction.status();
            assert_eq!(
                (status.state, status.held),
                (SetState::Complete, 0),
                "{case}"
            );
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
            assert_eq!(set.volume_files_left(), 0, "{case}");
        }
    }
}

#[test]
fn held_and_spilled_bytes_read_back_and_are_extracted_past_a_stop() {
    for budget in [DEFAULT_HOLD_BUDGET, 0] {
        let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 3000, |builder| {
            builder.store(false)
        });
        let set = Set::new("mapped-rest-spilled", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        extraction.set_hold_budget(budget);

        set.write(&mapped, &shuffled(pieces(&volumes, 400), 3));

        assert!(matches!(
            extraction.status().stop,
            Some(StopReason::NotStored { .. })
        ));
        assert!(extraction.status().held > 0);
        for (index, bytes) in volumes.iter().enumerate() {
            assert!(
                read_back(&mapped[index], bytes.len()) == *bytes,
                "budget {budget}: volume {index}"
            );
        }
        extraction.extract_rest().unwrap();
        assert_eq!(tree(&set.out()), set.expected(), "budget {budget}");
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(set.volume_files_left(), 0, "budget {budget}");
    }
}

#[test]
fn outputs_are_identical_from_any_thread_count_while_spilling() {
    let volumes = rar5_set();
    let written = |threads: usize| {
        let set = Set::new("mapped-threads-spill", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        extraction.set_hold_budget(700);
        let order = shuffled(headers_last(&volumes, 300), 9);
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
        assert_eq!(
            extraction.status().state,
            SetState::Complete,
            "{:?}",
            extraction.status()
        );
        assert_eq!(set.volume_files_left(), 0);
        tree(&set.out())
    };
    let one = written(1);
    assert_eq!(written(2), one);
    assert_eq!(written(8), one);
}

#[cfg(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
))]
fn staged_output_metadata(set: &Set) -> fs::Metadata {
    let mut outputs = fs::read_dir(set.out().join(TEMPORARY_DIR))
        .unwrap()
        .map(|entry| entry.unwrap().path());
    let output = outputs.next().expect("an output is open");
    assert!(outputs.next().is_none());
    fs::metadata(output).unwrap()
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn allocated(metadata: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::blocks(metadata) * 512
}

// ZFS accepts a reservation and allocates nothing.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn reservations_show_in(dir: &Path) -> bool {
    let probe = dir.join("reservation-probe");
    let file = fs::File::create(&probe).unwrap();
    let keep = rustix::fs::FallocateFlags::KEEP_SIZE;
    let shown = rustix::fs::fallocate(&file, keep, 0, 1 << 20).is_ok()
        && allocated(&file.metadata().unwrap()) >= 1 << 20;
    fs::remove_file(probe).unwrap();
    shown
}

#[cfg(target_vendor = "apple")]
fn reservations_show_in(_dir: &Path) -> bool {
    true
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
#[test]
fn a_new_output_reserves_what_its_known_parts_cover_on_its_first_write() {
    const SIZE: u64 = 4 << 20;
    let member = [("big.bin", contents(SIZE as usize, 5))];
    let volumes = build(ArchiveVersion::Rar50, &member, 1 << 20, |builder| builder);
    assert!(volumes.len() > 3);
    let set = Set::new("mapped-reserve", volumes.clone(), names(&volumes));
    if !reservations_show_in(&set.root) {
        eprintln!("skipped: this filesystem doesn't show reserved blocks");
        return;
    }
    let (_extraction, mapped) = set.open();
    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.set_size(bytes.len() as u64).unwrap();
    }

    set.write(&mapped, &[(0, 0, 8192)]);
    let output = staged_output_metadata(&set);
    let first_part = (volumes[0].len() as u64).min(1 << 20);
    assert!(
        allocated(&output) >= first_part - (64 << 10),
        "{} allocated",
        allocated(&output)
    );
    assert!(
        allocated(&output) <= first_part + (64 << 10),
        "{} allocated for a member declaring {SIZE}",
        allocated(&output)
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(output.len() <= 8192, "length {}", output.len());

    // Another volume's header makes its part known.
    set.write(&mapped, &[(1, 0, 4096)]);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(allocated(&staged_output_metadata(&set)) >= 2 * first_part - (128 << 10));
}

#[cfg(windows)]
fn is_sparse(metadata: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
    std::os::windows::fs::MetadataExt::file_attributes(metadata) & FILE_ATTRIBUTE_SPARSE_FILE != 0
}

#[cfg(windows)]
#[test]
fn a_new_output_is_sparse_from_its_first_write() {
    let member = [("big.bin", contents(1 << 20, 5))];
    let volumes = build(ArchiveVersion::Rar50, &member, 300 << 10, |builder| builder);
    let set = Set::new("mapped-sparse", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();

    set.write(&mapped, &[(0, 0, 8192)]);
    assert!(is_sparse(&staged_output_metadata(&set)));

    set.write(&mapped, &shuffled(pieces(&volumes, 7000), 11));
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(windows)]
#[test]
fn what_has_no_sparse_files_refuses_to_be_marked() {
    let device = fs::File::open("NUL").unwrap();
    assert!(crate::unsafe_code::windows::set_sparse(&device).is_err());
}

#[cfg(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
))]
#[test]
fn a_file_system_that_refuses_to_reserve_or_mark_leaves_the_set_extracting_as_extractall_does() {
    let member = [("big.bin", contents(1 << 20, 6))];
    let volumes = build(ArchiveVersion::Rar50, &member, 300 << 10, |builder| builder);
    let set = Set::new("mapped-reserve-refused", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.set_size(bytes.len() as u64).unwrap();
    }
    extraction.shared.refuse_space_calls();

    set.write(&mapped, &[(0, 0, 8192)]);
    let output = staged_output_metadata(&set);
    #[cfg(windows)]
    assert!(!is_sparse(&output));
    #[cfg(not(windows))]
    assert!(allocated(&output) < 64 << 10);
    set.write(&mapped, &shuffled(pieces(&volumes, 7000), 11));

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

fn names_with_equal_crcs() -> (String, String) {
    let mut seen = HashMap::new();
    let mut state = 1u64;
    loop {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let name = format!("{state:016x}.bin");
        if let Some(other) = seen.insert(crc32(name.as_bytes()), name.clone()) {
            return (other, name);
        }
    }
}

fn twin_members_set() -> Vec<Vec<u8>> {
    let (one, two) = names_with_equal_crcs();
    for size in 600..1200 {
        let members = vec![
            ("first.bin", contents(300, 1)),
            (one.as_str(), contents(size, 2)),
            (two.as_str(), contents(700, 3)),
        ];
        let volumes = build(ArchiveVersion::Rar50, &members, 1000, |builder| builder);
        let mut map = VolumeMap::default();
        let ids: Vec<VolumeId> = volumes.iter().map(|_| map.add_volume(None)).collect();
        for (&id, volume) in ids.iter().zip(&volumes) {
            map.offer(id, 0, volume);
        }
        let members = map.members();
        if members[1].id.header_offset() == members[2].id.header_offset() {
            assert_ne!(members[1].id.volume(), members[2].id.volume());
            return volumes;
        }
    }
    panic!("no size puts both headers at one offset");
}

#[test]
fn members_with_equal_name_crcs_at_one_header_offset_keep_their_own_contents() {
    let volumes = twin_members_set();
    for seed in 0..6 {
        let set = Set::new("mapped-twins", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        let mut order = pieces(&volumes, 100);
        if seed > 0 {
            order = shuffled(order, seed);
        }

        set.write(&mapped, &order);
        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "seed {seed}");
    }
}

#[test]
fn a_restart_adding_volumes_in_another_order_finds_each_members_output() {
    let volumes = twin_members_set();
    let set = Set::new("mapped-twins-restart", volumes.clone(), names(&volumes));
    let order = shuffled(pieces(&volumes, 100), 7);
    let half = order.len() / 2;
    let (extraction, mapped) = set.open();
    set.write(&mapped, &order[..half]);
    drop(mapped);
    extraction.close(false).unwrap();

    let extraction = set.extraction();
    let mut mapped: Vec<MappedVolume> = (0..volumes.len())
        .rev()
        .map(|index| {
            extraction
                .volume(set.path(index), None, None, None)
                .unwrap()
        })
        .collect();
    mapped.reverse();
    let kept: u64 = received_sets(&mapped).iter().map(RangeSet::len).sum();
    set.write_unreceived(&mapped, &order);
    let status = extraction.finish().unwrap();

    assert!(kept > 0);
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_volume_renamed_part_way_through_its_member_keeps_its_output() {
    let volumes = rar5_set();
    let order = pieces(&volumes, 100);
    let half = order.len() / 2;
    for restart in [false, true] {
        let mut set = Set::new("mapped-rename-midway", volumes.clone(), names(&volumes));
        let (mut extraction, mut mapped) = set.open();
        set.write(&mapped, &order[..half]);
        let temporary = temporaries(&set);
        for (index, volume) in mapped.iter().enumerate() {
            set.names[index] = format!("renamed.part{}.rar", index + 1);
            volume.rename(set.path(index)).unwrap();
        }
        if restart {
            drop(mapped);
            extraction.close(false).unwrap();
            (extraction, mapped) = set.open();
            assert!(received_sets(&mapped).iter().any(|kept| !kept.is_empty()));
        }

        set.write_unreceived(&mapped, &order);
        let status = extraction.finish().unwrap();

        assert!(temporary > 0);
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(tree(&set.out()), set.expected(), "restart: {restart}");
        assert_eq!(temporaries(&set), 0, "restart: {restart}");
    }
}

fn misnamed_volumes(
    version: ArchiveVersion,
    configure: impl FnOnce(Builder) -> Builder,
) -> (Vec<Vec<u8>>, Vec<String>) {
    let members = vec![
        ("one.bin", contents(2500, 1)),
        ("big.bin", contents(9000, 6)),
        ("last.bin", contents(700, 8)),
    ];
    let volumes = build(version, &members, 2000, configure);
    let mut names = old_names(&volumes);
    names.swap(1, 2);
    (volumes, names)
}

fn end_blocks_last(volumes: &[Vec<u8>], piece: usize, seed: u64) -> [Vec<(usize, u64, usize)>; 2] {
    let ends: Vec<u64> = volumes
        .iter()
        .map(|volume| end_block(volume).start)
        .collect();
    let bodies = ends.iter().enumerate().flat_map(|(index, &end)| {
        (0..end)
            .step_by(piece)
            .map(move |start| (index, start, piece.min((end - start) as usize)))
    });
    let tails = ends
        .iter()
        .enumerate()
        .map(|(index, &end)| (index, end, volumes[index].len() - end as usize));
    [
        shuffled(bodies.collect(), seed),
        shuffled(tails.collect(), seed),
    ]
}

fn check_received_reads_back(password: Option<&[u8]>, rounds: usize) {
    let member = [("only.bin", contents(60_000, 1))];
    let set = set_of(
        "mapped-received",
        ArchiveVersion::Rar50,
        &member,
        1 << 20,
        password,
    );
    let volume = &set.volumes[0];
    let data = 400..50_000;
    for _ in 0..rounds {
        let (extraction, mapped) = set.open();
        let mapped = &mapped[0];
        mapped.write_at(0, &volume[..data.start]).unwrap();
        std::thread::scope(|scope| {
            let writers = [0, 1, 2].map(|writer| {
                let starts = data.clone().step_by(100).skip(writer).step_by(3);
                scope.spawn(move || {
                    for at in starts {
                        mapped.write_at(at as u64, &volume[at..at + 100]).unwrap();
                    }
                })
            });
            while !writers.iter().all(|writer| writer.is_finished()) {
                for range in mapped.received() {
                    let mut bytes = vec![0; (range.end - range.start) as usize];
                    mapped.read_at(range.start, &mut bytes).unwrap();
                    let right = &volume[range.start as usize..range.end as usize];
                    assert!(bytes == right, "{range:?}");
                }
            }
        });
        extraction.close(true).unwrap();
    }
}

#[test]
fn bytes_are_received_only_once_they_read_back() {
    check_received_reads_back(None, 20);
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_bytes_are_received_only_once_they_read_back() {
    check_received_reads_back(Some(PASSWORD), 5);
}

fn assert_reads_back(set: &Set, mapped: &[MappedVolume], upto: &[usize], when: &str) {
    for (index, volume) in set.volumes.iter().enumerate() {
        let len = upto[index];
        assert!(
            read_back(&mapped[index], len) == volume[..len],
            "volume {index} {when}"
        );
    }
}

fn check_misnamed(case: &str, version: ArchiveVersion, set: impl Fn() -> Set, restart: bool) {
    for seed in 1..5 {
        let set = set();
        let volumes = set.volumes.clone();
        let [bodies, tails] = end_blocks_last(&volumes, 130, seed);
        let mut upto: Vec<usize> = volumes
            .iter()
            .map(|volume| end_block(volume).start as usize)
            .collect();
        let (mut extraction, mut mapped) = set.open();
        set.write(&mapped, &bodies);
        assert_reads_back(&set, &mapped, &upto, "before its end block");
        if restart {
            drop(mapped);
            extraction.close(false).unwrap();
            (extraction, mapped) = set.open();
            set.write_unreceived(&mapped, &bodies);
            assert_reads_back(&set, &mapped, &upto, "after a restart");
        }

        for &tail in &tails {
            set.write(&mapped, &[tail]);
            upto[tail.0] = volumes[tail.0].len();
            assert_reads_back(&set, &mapped, &upto, "between end blocks");
            if extraction.status().state == SetState::Complete {
                break;
            }
            // Finishing now keeps the journals, so the last volume reads back too.
            extraction.finish().unwrap();
        }
        let status = extraction.finish().unwrap();

        assert_eq!(
            status.state,
            SetState::Complete,
            "{case} {version:?} {seed}: {status:?}"
        );
        assert_eq!(status.held, 0);
        assert!(
            tree(&set.out()) == set.expected(),
            "{case} {version:?} {seed}"
        );
        drop(mapped);
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0);
        assert_eq!(temporaries(&set), 0);
    }
}

#[test]
fn a_volume_position_its_end_block_corrects_moves_what_was_written() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar40] {
        for restart in [false, true] {
            check_misnamed(
                "plain",
                version,
                || {
                    let (volumes, names) = misnamed_volumes(version, |builder| builder);
                    Set::new("mapped-misnamed", volumes, names)
                },
                restart,
            );
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_volume_position_its_end_block_corrects_moves_what_was_written() {
    for headers in [false, true] {
        for restart in [false, true] {
            check_misnamed(
                "encrypted",
                ArchiveVersion::Rar40,
                || {
                    let (volumes, names) = misnamed_volumes(ArchiveVersion::Rar40, |builder| {
                        builder
                            .password(Some(PASSWORD.to_vec()))
                            .header_encryption(headers)
                    });
                    Set::new("mapped-misnamed-encrypted", volumes, names).with_password(PASSWORD)
                },
                restart,
            );
        }
    }
}

fn race_misnamed(seeds: std::ops::Range<u64>, set: impl Fn() -> Set) {
    for threads in [1, 2, 8] {
        for seed in seeds.clone() {
            let set = set();
            let (extraction, mapped) = set.open();
            let order = shuffled(pieces(&set.volumes, 97), seed);
            std::thread::scope(|scope| {
                for thread in 0..threads {
                    let (set, mapped, order) = (&set, &mapped, &order);
                    scope.spawn(move || {
                        let mine = order.iter().skip(thread).step_by(threads).copied();
                        set.write(mapped, &mine.collect::<Vec<_>>());
                    });
                }
            });
            let status = extraction.finish().unwrap();

            assert_eq!(
                status.state,
                SetState::Complete,
                "{threads} threads, seed {seed}: {status:?}"
            );
            assert!(tree(&set.out()) == set.expected(), "{threads} {seed}");
        }
    }
}

#[test]
fn writers_racing_a_corrected_position_give_identical_outputs() {
    let (volumes, names) = misnamed_volumes(ArchiveVersion::Rar40, |builder| builder);
    race_misnamed(1..30, || {
        Set::new("mapped-misnamed-race", volumes.clone(), names.clone())
    });
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_writers_racing_a_corrected_position_give_identical_outputs() {
    let (volumes, names) = misnamed_volumes(ArchiveVersion::Rar40, |builder| {
        builder.password(Some(PASSWORD.to_vec()))
    });
    race_misnamed(1..10, || {
        Set::new("mapped-misnamed-race-aes", volumes.clone(), names.clone()).with_password(PASSWORD)
    });
}

#[test]
fn a_write_overtaken_by_the_one_completing_the_set_succeeds() {
    // Every member has data, so the write that brings the last of it completes the set.
    let members = [
        ("one.bin", contents(3000, 1)),
        ("two.bin", contents(9000, 2)),
    ];
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        let volumes = build(version, &members, 4000, |builder| builder);
        let names = if version == ArchiveVersion::Rar50 {
            names(&volumes)
        } else {
            old_names(&volumes)
        };
        let set = Set::new("mapped-overtaken", volumes, names);
        let (extraction, mapped) = set.open();
        let (last, rest) = mapped.split_last().unwrap();
        for (volume, bytes) in rest.iter().zip(&set.volumes) {
            volume.write_at(0, bytes).unwrap();
        }
        // The end block's first part waits in the hold for the rest of it, and is copied then.
        let bytes = &set.volumes[rest.len()];
        let end = end_block(bytes).start as usize;
        let (data, cut) = (end - 10, end + 4);
        last.write_at(0, &bytes[..data]).unwrap();
        last.write_at(end as u64, &bytes[end..cut]).unwrap();

        let overtaking = MappedVolume {
            shared: Arc::clone(&extraction.shared),
            id: last.id,
        };
        let missing = bytes[data..end].to_vec();
        *extraction.shared.before_work.lock().unwrap() = Some(Box::new(move || {
            overtaking.write_at(data as u64, &missing).unwrap();
            assert!(!overtaking.shared.lock().phase.has_journals());
        }));
        let wrote = last.write_at(cut as u64, &bytes[cut..]);

        assert!(extraction.shared.before_work.lock().unwrap().is_none());
        assert!(wrote.is_ok(), "{version:?}: {wrote:?}");
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert!(tree(&set.out()) == set.expected(), "{version:?}");
        assert_eq!(set.volume_files_left(), 0, "{version:?}");
    }
}

#[test]
fn a_correctly_named_legacy_set_written_in_order_holds_nothing() {
    let volumes = build(ArchiveVersion::Rar40, &members(), 4000, |builder| builder);
    let set = Set::new("mapped-named-right", volumes.clone(), old_names(&volumes));
    let (extraction, mapped) = set.open();
    for &(volume, start, len) in &pieces(&volumes, 500) {
        set.write(&mapped, &[(volume, start, len)]);
        assert!(extraction.status().held < 500, "volume {volume} at {start}");
    }
}

#[cfg(unix)]
fn links(root: &Path) -> BTreeMap<PathBuf, PathBuf> {
    tree(root)
        .into_keys()
        .filter_map(|path| Some((path.clone(), fs::read_link(root.join(&path)).ok()?)))
        .collect()
}

#[cfg(unix)]
fn assert_extracted_as_extractall_does(set: &Set, when: &str) {
    // These archives leave out some entries' times, which are then when each run made them.
    let timeless = |tree: Tree| -> Vec<_> {
        let entries = tree.into_iter();
        entries
            .map(|(path, (contents, _, mode))| (path, contents, mode))
            .collect()
    };
    assert_eq!(
        timeless(tree(&set.out())),
        timeless(set.expected()),
        "{when}"
    );
    assert_eq!(
        links(&set.out()),
        links(&set.root.join("expected")),
        "{when}"
    );
}

#[cfg(unix)]
fn legacy_link_archive(version: ArchiveVersion, password: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version)
        .store(true)
        .password(password.map(<[u8]>::to_vec));
    let time = Some(crate::Timestamp::from_unix_seconds(1_600_000_000));
    for (name, target) in [("early", "dir/one.bin"), ("outside", "../../etc/hosts")] {
        builder
            .add_unix_symlink(
                name.as_bytes().to_vec(),
                target.as_bytes().to_vec(),
                false,
                time,
                Some(0o777),
            )
            .unwrap();
    }
    builder
        .add_bytes(
            b"dir/one.bin".to_vec(),
            contents(3000, 1),
            time,
            Some(0o640),
        )
        .unwrap();
    vec![builder.to_bytes().unwrap()]
}

#[cfg(unix)]
#[test]
fn every_kind_of_rar5_link_is_made_as_extractall_makes_it() {
    use std::os::unix::fs::MetadataExt;
    let archive = include_bytes!("../../tests/fixtures/rar50/flat_links.rar").to_vec();
    for (threads, seed) in [(1, 0), (1, 3), (2, 4), (8, 5), (8, 6)] {
        let set = Set::new(
            "mapped-links",
            vec![archive.clone()],
            vec!["set.rar".into()],
        );
        let (extraction, mapped) = set.open();
        let mut order = pieces(&set.volumes, 41);
        if seed > 0 {
            order = shuffled(order, seed);
        }

        std::thread::scope(|scope| {
            for thread in 0..threads {
                let (set, mapped, order) = (&set, &mapped, &order);
                scope.spawn(move || {
                    let mine = order.iter().skip(thread).step_by(threads).copied();
                    set.write(mapped, &mine.collect::<Vec<_>>());
                });
            }
        });

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_extracted_as_extractall_does(&set, "links");
        let made = links(&set.out());
        assert!(made.contains_key(Path::new("a/sym.txt")));
        assert!(!made.contains_key(Path::new("a/abs.txt")));
        let inode = |name: &str| fs::metadata(set.out().join(name)).unwrap().ino();
        assert_eq!(inode("b/hard.txt"), inode("c/target.txt"));
        assert_ne!(inode("b/copy.txt"), inode("c/target.txt"));
        assert!(!extraction
            .events()
            .iter()
            .any(|event| matches!(event, MappedEvent::MemberFailed { .. })));
        assert_eq!(temporaries(&set), 0);
    }
}

#[cfg(unix)]
#[test]
fn a_write_leaves_links_for_the_one_still_storing_their_headers() {
    let archive = include_bytes!("../../tests/fixtures/rar50/flat_links.rar").to_vec();
    let set = Set::new("mapped-links-gap", vec![archive], vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    let bytes = &set.volumes[0];
    let end = end_block(bytes).start as usize;
    // As a write that has offered the end block to the map and not yet stored it.
    extraction
        .shared
        .lock()
        .map
        .offer(mapped[0].id, end as u64, &bytes[end..]);

    let other = MappedVolume {
        shared: Arc::clone(&extraction.shared),
        id: mapped[0].id,
    };
    let data = bytes[..end].to_vec();
    let (done, returned) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(other.write_at(0, &data).is_ok()));
    assert_eq!(
        returned.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true),
        "the write waits for bytes"
    );
    assert!(links(&set.out()).is_empty());
    assert_ne!(extraction.finish().unwrap().state, SetState::Complete);

    mapped[0].write_at(end as u64, &bytes[end..]).unwrap();

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_extracted_as_extractall_does(&set, "links");
}

#[cfg(unix)]
#[test]
fn legacy_symbolic_links_are_made_and_their_volume_still_reads_back() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar40] {
        let volumes = legacy_link_archive(version, None);
        let set = Set::new("mapped-legacy-links", volumes, vec!["set.rar".into()]);
        let (extraction, mapped) = set.open();
        let order = shuffled(pieces(&set.volumes, 23), 5);
        set.write(&mapped, &order[1..]);
        extraction.finish().unwrap();
        set.write(&mapped, &order[..1]);

        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_extracted_as_extractall_does(&set, "legacy links");
        assert_eq!(links(&set.out()).len(), 1);
        assert_reads_back(&set, &mapped, &[set.volumes[0].len()], "once complete");
        drop(mapped);
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0);
        assert_eq!(temporaries(&set), 0);
    }
}

#[cfg(all(unix, feature = "encryption"))]
#[test]
fn encrypted_legacy_symbolic_links_are_made() {
    let volumes = legacy_link_archive(ArchiveVersion::Rar40, Some(PASSWORD));
    let set = Set::new("mapped-legacy-links-aes", volumes, vec!["set.rar".into()])
        .with_password(PASSWORD);
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&set.volumes, 23), 5));
    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_extracted_as_extractall_does(&set, "encrypted links");
}

#[cfg(unix)]
#[test]
fn links_made_before_a_restart_are_taken_as_made() {
    let legacy = legacy_link_archive(ArchiveVersion::Rar40, None);
    let modern = vec![include_bytes!("../../tests/fixtures/rar50/flat_links.rar").to_vec()];
    for volumes in [legacy, modern] {
        let set = Set::new("mapped-links-restart", volumes, vec!["set.rar".into()]);
        let (extraction, mapped) = set.open();
        let len = set.volumes[0].len();
        set.write(&mapped, &[(0, 0, len - 1)]);
        extraction.finish().unwrap();
        set.write(&mapped, &[(0, len as u64 - 1, 1)]);
        assert_eq!(extraction.status().state, SetState::Complete);
        // Dropped without a close, as a crash leaves it: the journals are still there.
        let state = extraction.shared.lock();
        let scratch = state.link_scratch(&extraction.shared, mapped[0].id());
        drop(state);
        drop(mapped);
        drop(extraction);
        assert!(set.volume_files_left() > 0);
        // And as one leaves it that came while an earlier restart compared them.
        fs::create_dir_all(scratch.join("b")).unwrap();
        for link in ["early", "b/hard.txt"] {
            fs::write(scratch.join(link), b"cut off").unwrap();
        }

        let (extraction, mapped) = set.open();
        set.write_unreceived(&mapped, &[(0, 0, len)]);
        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_extracted_as_extractall_does(&set, "after a restart");
    }
}

#[cfg(unix)]
#[test]
fn a_link_with_a_later_member_stored_under_it_gives_way_to_a_directory() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    let time = Some(crate::Timestamp::from_unix_seconds(1_600_000_000));
    builder
        .add_unix_symlink(b"way".to_vec(), b"dir".to_vec(), true, time, Some(0o777))
        .unwrap();
    builder
        .add_bytes(b"way/in.bin".to_vec(), contents(900, 2), time, Some(0o640))
        .unwrap();
    let set = Set::new(
        "mapped-link-gives-way",
        vec![builder.to_bytes().unwrap()],
        vec!["set.rar".into()],
    );
    let (extraction, mapped) = set.open();

    set.write(&mapped, &shuffled(pieces(&set.volumes, 50), 3));
    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Complete, "{status:?}");
    // The directory's own time is when each run made it.
    let files = |root: &Path| {
        let mut files = tree(root);
        files.retain(|_, (contents, ..)| contents.is_some());
        files
    };
    set.expected();
    assert_eq!(files(&set.out()), files(&set.root.join("expected")));
    assert!(links(&set.out()).is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_never_replaces_what_is_already_there() {
    let volumes = legacy_link_archive(ArchiveVersion::Rar40, None);
    let set = Set::new("mapped-link-taken", volumes, vec!["set.rar".into()]);
    fs::create_dir_all(set.out()).unwrap();
    fs::write(set.out().join("early"), b"mine").unwrap();
    let (extraction, mapped) = set.open();

    set.write(&mapped, &pieces(&set.volumes, 500));
    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Failed, "{status:?}");
    assert_eq!(fs::read(set.out().join("early")).unwrap(), b"mine");
    assert!(extraction.events().iter().any(|event| matches!(
        event,
        MappedEvent::MemberFailed {
            reason: MemberFailure::Output(_),
            ..
        }
    )));
}

#[cfg(unix)]
#[test]
fn a_link_that_could_not_be_made_waits_for_the_next_call_once_it_is_written_again() {
    let volumes = legacy_link_archive(ArchiveVersion::Rar40, None);
    let set = Set::new("mapped-link-again", volumes, vec!["set.rar".into()]);
    let early = set.out().join("early");
    fs::create_dir_all(set.out()).unwrap();
    fs::write(&early, b"mine").unwrap();
    let (extraction, mapped) = set.open();
    set.write(&mapped, &pieces(&set.volumes, 500));
    assert_eq!(extraction.finish().unwrap().state, SetState::Failed);
    extraction.events();
    fs::remove_file(&early).unwrap();
    assert!(extraction.events().is_empty(), "nothing written since");

    let target = b"dir/one.bin";
    let mut found = set.volumes[0].windows(target.len());
    let at = found.position(|bytes| bytes == target).unwrap() as u64;
    set.write(&mapped, &[(0, at, 4), (0, at + 4, target.len() - 4)]);

    assert!(links(&set.out()).is_empty(), "made during a write");
    let events = extraction.events();
    assert!(
        matches!(&events[..], [MappedEvent::MemberVerified { path, .. }] if *path == early),
        "{events:?}"
    );
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_extracted_as_extractall_does(&set, "a link tried again");
}

#[test]
fn a_finished_set_missing_a_whole_volume_is_not_complete_until_it_is_written() {
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar50] {
        let volumes = build(version, &members(), 4000, |builder| builder);
        let names = if version == ArchiveVersion::Rar50 {
            names(&volumes)
        } else {
            old_names(&volumes)
        };
        for missing in 0..volumes.len() {
            let set = Set::new("mapped-volume-absent", volumes.clone(), names.clone());
            let extraction = set.extraction();
            let open = |index: usize| {
                extraction
                    .volume(set.path(index), None, None, None)
                    .unwrap()
            };
            for index in (0..volumes.len()).filter(|&index| index != missing) {
                open(index).write_at(0, &volumes[index]).unwrap();
            }

            let status = extraction.finish().unwrap();
            assert_eq!(
                status.state,
                SetState::NeedsRepair,
                "{version:?} without volume {missing}: {status:?}"
            );

            open(missing).write_at(0, &volumes[missing]).unwrap();
            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{version:?} given volume {missing}: {status:?}"
            );
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn a_volume_nothing_was_written_to_keeps_a_finished_set_open() {
    // Whole members only, so nothing but the volume itself says something is missing.
    let volumes = build(
        ArchiveVersion::Rar20,
        &[("only.bin", contents(900, 3))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-volume-empty", volumes.clone(), old_names(&volumes));
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &volumes[0]).unwrap();
    extraction
        .volume(set.root.join("download").join("set.r00"), None, None, None)
        .unwrap();

    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::NeedsRepair, "{status:?}");
}

#[test]
fn a_volume_number_past_any_set_leaves_the_set_unfinished() {
    let volumes = rar5_set();
    let mut last = volumes.last().unwrap().clone();
    // The main header: CRC32, then size, type, flags, extra size if flagged, archive flags and number.
    let at = crate::detect::RAR50_SIGNATURE.len();
    let size = usize::from(last[at + 4]);
    let number = at + 8 + usize::from(last[at + 6] & 1);
    assert_eq!(usize::from(last[number]), volumes.len() - 1);
    last.splice(number..=number, [0xff; 9].into_iter().chain([1]));
    last[at + 4] = (size + 9) as u8;
    let crc = crc32(&last[at + 4..at + 5 + size + 9]);
    last[at..at + 4].copy_from_slice(&crc.to_le_bytes());
    let set = Set::new(
        "mapped-number-forged",
        vec![last.clone()],
        vec!["set.rar".into()],
    );
    let (extraction, mapped) = set.open();

    mapped[0].write_at(0, &last).unwrap();

    assert_eq!(
        extraction.shared.lock().map.position(mapped[0].id),
        Some(u64::MAX)
    );
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair, "{status:?}");
}

#[test]
fn a_failed_write_strands_nothing_it_made_placeable() {
    for encrypted in [false, cfg!(feature = "encryption")] {
        let password = encrypted.then(|| b"stranded".to_vec());
        let volumes = build(ArchiveVersion::Rar50, &members(), 4000, |builder| {
            builder.password(password.clone())
        });
        for whole in [false, true] {
            let mut set = Set::new("mapped-write-strands", volumes.clone(), names(&volumes));
            set.password = password.clone();
            let (extraction, mapped) = set.open();
            for index in 1..volumes.len() {
                mapped[index].write_at(0, &volumes[index]).unwrap();
            }
            let member = {
                let mut map = VolumeMap::default();
                let id = map.add_volume(None);
                map.offer(id, 0, &volumes[0]);
                map.members()
                    .into_iter()
                    .find(|member| member.name == b"three.bin")
                    .unwrap()
            };
            let blocker = staged_path(
                &extraction.shared.lock().volumes,
                &extraction.shared,
                &member,
            );
            fs::create_dir_all(&blocker).unwrap();
            let error = mapped[0].write_at(0, &volumes[0]).unwrap_err();
            assert_eq!(error.volume, mapped[0].id());
            fs::remove_dir(&blocker).unwrap();

            let range = if whole {
                0..volumes[0].len()
            } else {
                error.range.start as usize..error.range.end as usize
            };
            mapped[0]
                .write_at(range.start as u64, &volumes[0][range])
                .unwrap();

            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "encrypted {encrypted}: {status:?}"
            );
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn held_bytes_that_fail_to_reach_an_output_are_tried_again_by_finish() {
    let member = [("only.bin", contents(9000, 12))];
    let volumes = build(ArchiveVersion::Rar50, &member, 4000, |builder| builder);
    let set = Set::new("mapped-copy-fails", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let data = header_ranges(&volumes)[0][0].end as usize;
    mapped[0]
        .write_at(data as u64, &volumes[0][data..])
        .unwrap();
    for index in 1..volumes.len() {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    let blocker = block_first_output(&extraction, &volumes[0]);
    assert!(mapped[0].write_at(0, &volumes[0][..data]).is_err());
    assert!(extraction.finish().is_err());
    fs::remove_dir(&blocker).unwrap();

    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_failed_write_says_whether_its_bytes_are_held() {
    let member = [("only.bin", contents(9000, 14))];
    let volumes = build(ArchiveVersion::Rar50, &member, 4000, |builder| builder);
    let set = Set::new("mapped-write-held", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let (header, own_data) = volumes[0].split_at(data_start(&volumes[0]));
    let (second_header, held_data) =
        volumes[1].split_at(header_ranges(&volumes)[1][0].end as usize);
    let blocker = block_first_output(&extraction, &volumes[0]);
    mapped[1].write_at(0, second_header).unwrap();
    // The header that places its bytes lands during the write, which so holds them and then fails to copy them.
    let (first, placing) = (mapped[0].clone(), header.to_vec());
    *extraction.shared.during_write.lock().unwrap() =
        Some(Box::new(move || first.write_at(0, &placing).unwrap()));

    let held = mapped[1]
        .write_at(second_header.len() as u64, held_data)
        .unwrap_err();
    // What is held fails again too, before this does.
    let own = mapped[0]
        .write_at(header.len() as u64, own_data)
        .unwrap_err();

    assert!(held.is_held);
    assert_eq!(
        (held.volume, held.range.start),
        (mapped[1].id(), second_header.len() as u64)
    );
    assert!(!own.is_held);
    assert_eq!(own.volume, mapped[0].id());
    fs::remove_dir(&blocker).unwrap();
    for index in (0..volumes.len()).filter(|&index| index != 1) {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn bytes_written_over_ones_a_failed_copy_still_holds_are_kept() {
    let member = [("only.bin", contents(9000, 13))];
    let volumes = build(ArchiveVersion::Rar50, &member, 4000, |builder| builder);
    let set = Set::new("mapped-copy-stale", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let data = header_ranges(&volumes)[0][0].end as usize;
    let mut damaged = volumes[0][data..].to_vec();
    damaged[500] ^= 0xff;
    mapped[0].write_at(data as u64, &damaged).unwrap();
    for index in 1..volumes.len() {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    let blocker = block_first_output(&extraction, &volumes[0]);
    assert!(mapped[0].write_at(0, &volumes[0][..data]).is_err());
    fs::remove_dir(&blocker).unwrap();

    mapped[0].write_at(0, &volumes[0]).unwrap();

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn compressed_legacy_sets_are_extracted_whole_by_extract_rest() {
    let text: Vec<u8> = contents(9000, 7).iter().map(|byte| byte & 0x3f).collect();
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        // The builder writes RAR 1.5 directories with DOS attributes only.
        let mut mixed = mixed_members();
        mixed.retain(|(name, _)| version != ArchiveVersion::Rar15 || !name.ends_with('/'));
        for members in [vec![("text.txt", text.clone())], mixed] {
            let volumes = build(version, &members, 3000, |builder| builder.store(false));
            assert!(volumes.len() > 2);
            let set = Set::new("mapped-legacy-rest", volumes.clone(), old_names(&volumes));
            let (extraction, mapped) = set.open();
            set.write(&mapped, &shuffled(pieces(&volumes, 400), 9));
            // Before RAR 2.9 nothing says which volume is last.
            assert!(extraction.finish().unwrap().stop.is_some());

            extraction.extract_rest().unwrap();

            assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
            assert_eq!(extraction.status().state, SetState::Complete, "{version:?}");
        }
    }
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
#[test]
fn a_forged_packed_size_reserves_no_more_than_its_volume_holds() {
    const FORGED: u32 = 1 << 30;
    let member = [("big.bin", contents(5000, 5))];
    let mut volume = build(ArchiveVersion::Rar29, &member, 1 << 20, |builder| builder).remove(0);
    let at = {
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &volume);
        map.members()[0].id.header_offset() as usize
    };
    volume[at + 7..at + 11].copy_from_slice(&FORGED.to_le_bytes());
    volume[at + 11..at + 15].copy_from_slice(&FORGED.to_le_bytes());
    let head = usize::from(u16::from_le_bytes([volume[at + 5], volume[at + 6]]));
    let crc = crc32(&volume[at + 2..at + head]) as u16;
    volume[at..at + 2].copy_from_slice(&crc.to_le_bytes());
    let set = Set::new(
        "mapped-reserve-forged",
        vec![volume.clone()],
        vec!["set.rar".into()],
    );
    let (_extraction, mapped) = set.open();

    mapped[0].write_at(0, &volume).unwrap();

    let allocated = allocated(&staged_output_metadata(&set));
    assert!(allocated <= 64 << 10, "{allocated} allocated");
}

#[test]
fn a_finished_set_the_map_stopped_in_needs_repair_only_where_bytes_are_missing() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 2000, |builder| {
        builder.store(false)
    });
    let last = volumes.len() - 1;
    for order in [
        (0..volumes.len()).collect::<Vec<_>>(),
        [0, 2, 1].into_iter().chain(3..volumes.len()).collect(),
    ] {
        for hole in [None, Some((0, 700..900)), Some((last, 100..150))] {
            let set = Set::new("mapped-stop-repair", volumes.clone(), names(&volumes));
            let (extraction, mapped) = set.open();
            for &index in &order {
                let bytes = &volumes[index];
                match &hole {
                    Some((volume, range)) if *volume == index => {
                        mapped[index].write_at(0, &bytes[..range.start]).unwrap();
                        mapped[index]
                            .write_at(range.end as u64, &bytes[range.end..])
                            .unwrap();
                    }
                    _ => mapped[index].write_at(0, bytes).unwrap(),
                }
            }

            let status = extraction.finish().unwrap();
            assert!(status.stop.is_some());
            assert_eq!(
                status.state == SetState::NeedsRepair,
                hole.is_some(),
                "{hole:?}: {status:?}"
            );

            if let Some((index, range)) = hole {
                mapped[index]
                    .write_at(range.start as u64, &volumes[index][range])
                    .unwrap();
                assert_ne!(extraction.status().state, SetState::NeedsRepair);
            }
            extraction.extract_rest().unwrap();
            assert_ne!(extraction.status().state, SetState::NeedsRepair);
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_read_overtaken_by_a_corrected_position_reads_as_received() {
    let (volumes, names) = misnamed_volumes(ArchiveVersion::Rar29, |builder| {
        builder.password(Some(PASSWORD.to_vec()))
    });
    for target in 0..volumes.len() {
        let set =
            Set::new("mapped-read-moved", volumes.clone(), names.clone()).with_password(PASSWORD);
        let (extraction, mapped) = set.open();
        let [bodies, tails] = end_blocks_last(&volumes, 700, 1);
        set.write(&mapped, &bodies);
        let len = end_block(&volumes[target]).start as usize;
        let last = volumes.len() - 1;
        let correcting = MappedVolume {
            shared: Arc::clone(&extraction.shared),
            id: mapped[0].id,
        };
        let ends: Vec<(VolumeId, u64, Vec<u8>)> = tails
            .into_iter()
            .filter(|&(volume, ..)| volume != last)
            .map(|(volume, start, len)| {
                let bytes = volumes[volume][start as usize..][..len].to_vec();
                (mapped[volume].id, start, bytes)
            })
            .collect();
        *extraction.shared.during_read.lock().unwrap() = Some(Box::new(move || {
            for (id, start, bytes) in ends {
                let volume = MappedVolume {
                    shared: Arc::clone(&correcting.shared),
                    id,
                };
                volume.write_at(start, &bytes).unwrap();
            }
        }));

        let mut bytes = vec![0xee; len];
        mapped[target].read_at(0, &mut bytes).unwrap();

        assert!(extraction.shared.during_read.lock().unwrap().is_none());
        assert!(bytes == volumes[target][..len], "volume {target}");
    }
}

fn volume_reader(extraction: &MappedExtraction, volume: &MappedVolume, len: usize) -> VolumeReader {
    VolumeReader {
        shared: Arc::clone(&extraction.shared),
        id: volume.id(),
        pos: 0,
        len: len as u64,
        missing: Missing::Wait,
    }
}

#[test]
fn a_reader_waiting_on_racing_writers_reads_each_volume_as_received() {
    use std::io::Read;
    let compressed = build(ArchiveVersion::Rar50, &mixed_members(), 3000, |builder| {
        builder.store(false)
    });
    for (volumes, budget) in [
        (rar5_set(), DEFAULT_HOLD_BUDGET),
        (compressed.clone(), DEFAULT_HOLD_BUDGET),
        (compressed, 700),
    ] {
        for seed in 1..6 {
            let set = Set::new("mapped-waiting", volumes.clone(), names(&volumes));
            let (extraction, mapped) = set.open();
            extraction.set_hold_budget(budget);
            // The last piece stays back, so the set completes and lets its journals go only once all is read.
            let mut order = shuffled(pieces(&volumes, 97), seed);
            let last = pieces(&volumes, 97).pop().unwrap();
            order.retain(|&piece| piece != last);
            std::thread::scope(|scope| {
                for (index, volume) in volumes.iter().enumerate() {
                    let ends = if index == last.0 {
                        last.1 as usize
                    } else {
                        volume.len()
                    };
                    let mut reader = volume_reader(&extraction, &mapped[index], ends);
                    scope.spawn(move || {
                        let mut bytes = Vec::new();
                        reader.read_to_end(&mut bytes).unwrap();
                        assert!(bytes == volume[..ends], "volume {index}, seed {seed}");
                    });
                }
                for thread in 0..3 {
                    let (set, mapped, order) = (&set, &mapped, &order);
                    scope.spawn(move || {
                        let mine = order.iter().skip(thread).step_by(3).copied();
                        set.write(mapped, &mine.collect::<Vec<_>>());
                    });
                }
            });
        }
    }
}

#[test]
fn a_waiting_read_returns_with_the_first_bytes_and_fails_once_finished() {
    use std::io::{Read, Seek, SeekFrom};
    let volumes = rar5_set();
    let set = Set::new("mapped-waiting-first", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let mut reader = volume_reader(&extraction, &mapped[1], volumes[1].len());
    std::thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let mut buffer = [0; 500];
            reader.seek(SeekFrom::Start(1000)).unwrap();
            let read = reader.read(&mut buffer).unwrap();
            send.send(buffer[..read].to_vec()).unwrap();
            // Nothing past them ever arrives.
            assert!(reader.read(&mut buffer).is_err());
            assert!(reader.read(&mut buffer).is_err());
            reader.seek(SeekFrom::Start(1000)).unwrap();
            assert_eq!(reader.read(&mut buffer).unwrap(), 40);
        });
        mapped[1].write_at(1500, &volumes[1][1500..1600]).unwrap();
        assert!(receive
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_err());
        mapped[1].write_at(1000, &volumes[1][1000..1040]).unwrap();
        assert_eq!(receive.recv().unwrap(), volumes[1][1000..1040]);
        extraction.finish().unwrap();
    });
}

// Runs of near calls and jumps, which the encoders filter as x86 code.
fn code(len: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(len + 16);
    let mut at = 0u32;
    while code.len() < len {
        code.extend_from_slice(&[0x55, 0x8b, 0xec, 0x83, 0xe8]);
        code.extend_from_slice(&(0x4000u32.wrapping_sub(at)).to_le_bytes());
        code.extend_from_slice(&[0x90, (at >> 7) as u8, 0xc3]);
        at = code.len() as u32;
    }
    code.truncate(len);
    code
}

// Extracts past the stop on one thread while others write the set.
fn extract_while_arriving(set: &Set, piece: usize, seed: u64, writers: usize, threads: usize) {
    let (extraction, mapped) = set.open();
    let order = shuffled(pieces(&set.volumes, piece), seed);
    let marked = extraction_marks_its_last(set);
    std::thread::scope(|scope| {
        let rest = scope.spawn(|| {
            let _cap = crate::parallel::ThreadCap::set(Some(threads));
            loop {
                match extraction.extract_rest() {
                    Err(Error::InvalidArgument("the set has not stopped for good")) => {
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    ended => return ended.map(|extracted| extracted.paths),
                }
            }
        });
        let writers: Vec<_> = (0..writers)
            .map(|writer| {
                let (mapped, order) = (&mapped, &order);
                scope.spawn(move || {
                    for &(volume, start, len) in order.iter().skip(writer).step_by(writers) {
                        let bytes = &set.volumes[volume][start as usize..][..len];
                        mapped[volume].write_at(start, bytes).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        if !marked {
            extraction.finish().unwrap();
        }
        let paths = rest.join().unwrap().unwrap();
        assert!(!paths.is_empty());
    });
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert!(
        tree(&set.out()) == set.expected(),
        "piece {piece}, seed {seed}, {writers} writers, {threads} threads"
    );
    drop(mapped);
    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), 0);
    assert_eq!(temporaries(set), 0);
}

fn extraction_marks_its_last(set: &Set) -> bool {
    let options = crate::ArchiveReadOptions {
        password: set.password.as_deref(),
        ..Default::default()
    };
    let last = set.volumes.last().unwrap().clone();
    let archive = crate::ArchiveReader::read_owned_with_options(last, options).unwrap();
    archive.has_next_volume() == Some(false)
}

fn volume_names(version: ArchiveVersion, volumes: &[Vec<u8>]) -> Vec<String> {
    if version == ArchiveVersion::Rar50 {
        names(volumes)
    } else {
        old_names(volumes)
    }
}

fn arriving_members() -> Vec<(&'static str, Vec<u8>)> {
    let mut members = mixed_members();
    members.push(("code.exe", code(40_000)));
    members.push(("tail.txt", b"the last of it ".repeat(300)));
    members
}

#[test]
fn sets_that_stop_are_extracted_while_their_volumes_arrive() {
    for version in [
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar20,
    ] {
        for solid in [false, true] {
            let volumes = build(version, &arriving_members(), 1500, |builder| {
                let filter = version == ArchiveVersion::Rar50 && !solid;
                builder.store(false).solid(solid).filter_policy(
                    filter.then_some(crate::FilterPolicy::explicit(crate::FilterKind::E8)),
                )
            });
            assert!(volumes.len() > 3, "{version:?}");
            let names = volume_names(version, &volumes);
            for (seed, writers, threads) in [(1, 1, 1), (2, 3, 2), (3, 8, 8), (4, 3, 8)] {
                let set = Set::new("mapped-arriving", volumes.clone(), names.clone());
                extract_while_arriving(&set, 331, seed, writers, threads);
            }
        }
    }
}

#[test]
fn a_rar_1_3_set_is_extracted_while_its_volumes_arrive() {
    // The writer puts one member in a RAR 1.3 volume set.
    let mut data = contents(6000, 4);
    data.extend(b"compressible ".repeat(900));
    let mut builder = Builder::new(ArchiveVersion::Rar14).volume_size(Some(2000));
    builder
        .add_bytes(
            b"ONE.BIN".to_vec(),
            data,
            Some(crate::Timestamp::from_unix_seconds(1_600_000_000)),
            None,
        )
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 2);
    for (seed, writers) in [(1, 1), (2, 4)] {
        let set = Set::new("mapped-arriving-13", volumes.clone(), old_names(&volumes));
        extract_while_arriving(&set, 211, seed, writers, 2);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_sets_that_stop_are_extracted_while_their_volumes_arrive() {
    for version in [
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar20,
    ] {
        for headers in [false, true] {
            if headers && version == ArchiveVersion::Rar20 {
                continue;
            }
            let volumes = build(version, &arriving_members(), 3000, |builder| {
                builder
                    .store(false)
                    .password(Some(PASSWORD.to_vec()))
                    .header_encryption(headers)
            });
            let names = volume_names(version, &volumes);
            for (seed, writers) in [(1, 1), (2, 4)] {
                let set = Set::new("mapped-arriving-aes", volumes.clone(), names.clone())
                    .with_password(PASSWORD);
                extract_while_arriving(&set, 331, seed, writers, 4);
            }
        }
    }
}

#[test]
fn extract_rest_waits_for_volumes_added_and_written_after_it_is_called() {
    let volumes = build(ArchiveVersion::Rar50, &arriving_members(), 800, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-arriving-late", volumes.clone(), names(&volumes));
    let extraction = set.extraction();
    let add = |index: usize| {
        extraction
            .volume(set.path(index), None, None, None)
            .unwrap()
    };
    let write = |volume: &MappedVolume, index: usize| volume.write_at(0, &volumes[index]).unwrap();
    let mut before = 0;
    while extraction.status().stop.is_none() {
        write(&add(before), before);
        before += 1;
    }
    assert!(before < volumes.len() - 2);
    std::thread::scope(|scope| {
        let rest = scope.spawn(|| extraction.extract_rest());
        for index in (before..volumes.len()).rev() {
            let volume = add(index);
            std::thread::sleep(std::time::Duration::from_millis(5));
            assert!(!rest.is_finished());
            write(&volume, index);
        }
        rest.join().unwrap().unwrap();
    });

    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn members_mapped_after_ones_that_were_not_are_left_where_they_are() {
    let mut members = mixed_members();
    members.splice(
        0..1,
        [
            ("a.bin", contents(2500, 1)),
            ("b.bin", contents(2500, 2)),
            ("c.bin", contents(300, 3)),
            ("d.bin", contents(300, 4)),
        ],
    );
    let volumes = build(ArchiveVersion::Rar50, &members, 1500, |builder| {
        builder.store(false)
    });
    for seed in 1..12 {
        let set = Set::new("mapped-arriving-gaps", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        // Whole volumes in any order, so which members were mapped before the stop varies.
        let order = shuffled((0..volumes.len()).collect(), seed);
        for &index in &order {
            mapped[index].write_at(0, &volumes[index]).unwrap();
        }
        let mapped_before = extraction
            .status()
            .members
            .iter()
            .filter(|member| matches!(member.state, MemberState::Verified(_)))
            .count();

        let paths = extraction.extract_rest().unwrap().paths;

        assert_eq!(extraction.status().state, SetState::Complete, "seed {seed}");
        assert_eq!(tree(&set.out()), set.expected(), "seed {seed}");
        assert_eq!(paths.len() + mapped_before, members.len(), "seed {seed}");
    }
}

// Or a scope would wait for good for an `extract_rest` a failed test leaves waiting.
struct CloseOnPanic<'e>(&'e MappedExtraction);

impl Drop for CloseOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.close(false);
        }
    }
}

// Writes `set` while an `extract_rest` runs, sending only what is needed once `budget` is held.
fn download_throttled(set: &Set, order: &[(usize, u64, usize)], budget: u64, threads: usize) {
    let extraction = set.extraction();
    extraction.set_hold_budget(budget);
    let mapped: Vec<_> = (0..set.volumes.len())
        .map(|index| {
            let size = Some(set.volumes[index].len() as u64);
            extraction
                .volume(set.path(index), None, size, None)
                .unwrap()
        })
        .collect();
    let mut order = order.to_vec();
    std::thread::scope(|scope| {
        let rest = scope.spawn(|| {
            let _cap = crate::parallel::ThreadCap::set(Some(threads));
            loop {
                match extraction.extract_rest() {
                    Err(Error::InvalidArgument("the set has not stopped for good")) => {
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    ended => return ended.map(|extracted| extracted.paths),
                }
            }
        });
        let _close = CloseOnPanic(&extraction);
        let mut moved = std::time::Instant::now();
        while !order.is_empty() {
            let status = extraction.status();
            let is_needed = |&(volume, start, len): &(usize, u64, usize)| {
                status.needed.iter().any(|(id, range)| {
                    *id == mapped[volume].id()
                        && start < range.end
                        && range.start < start + len as u64
                })
            };
            let next = match order.iter().position(is_needed) {
                None if status.held < budget => Some(0),
                needed => needed,
            };
            let Some(next) = next else {
                assert!(
                    moved.elapsed() < std::time::Duration::from_secs(5),
                    "stalled with {} pieces to go: {status:?}",
                    order.len()
                );
                std::thread::sleep(std::time::Duration::from_micros(200));
                continue;
            };
            moved = std::time::Instant::now();
            let piece = order.remove(next);
            set.write(&mapped, &[piece]);
        }
        if !extraction_marks_its_last(set) {
            extraction.finish().unwrap();
        }
        rest.join().unwrap().unwrap();
    });
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_download_throttled_by_what_is_held_ends_for_a_set_over_its_budget() {
    for version in [
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar14,
    ] {
        for solid in [false, true] {
            let mut members = arriving_members();
            members.push(("over.txt", text(40_000, 5)));
            members.push(("end.txt", text(3000, 6)));
            // The writer puts one member in a RAR 1.3 volume set.
            if version == ArchiveVersion::Rar14 {
                if solid {
                    continue;
                }
                members = vec![("OVER.TXT", text(40_000, 5))];
            }
            let volumes = build(version, &members, 5000, |builder| {
                builder.store(false).solid(solid)
            });
            let budget = 4000;
            assert!(volumes.iter().map(Vec::len).sum::<usize>() > 4 * budget as usize);
            let names = volume_names(version, &volumes);
            for (seed, threads) in [(None, 1), (Some(1), 2), (Some(2), 8)] {
                let set = Set::new("mapped-throttled", volumes.clone(), names.clone());
                let mut order = pieces(&volumes, 700);
                if let Some(seed) = seed {
                    order = shuffled(order, seed);
                }
                download_throttled(&set, &order, budget, threads);
            }
        }
    }
}

#[test]
fn status_says_how_far_an_extract_rest_has_got() {
    let mut members = arriving_members();
    members.push(("later/", Vec::new()));
    members.push(("later/long.txt", text(9000, 7)));
    let recovery = cfg!(feature = "recovery").then_some(10);
    for (version, recovery, solid) in [
        (ArchiveVersion::Rar50, recovery, false),
        (ArchiveVersion::Rar50, recovery, true),
        (ArchiveVersion::Rar29, None, false),
        (ArchiveVersion::Rar29, None, true),
    ] {
        let volumes = build(version, &members, 2500, |builder| {
            builder.store(false).solid(solid).recovery_percent(recovery)
        });
        for threads in [1, 2, 8] {
            let names = volume_names(version, &volumes);
            let set = Set::new("mapped-rest-progress", volumes.clone(), names);
            let (extraction, mapped) = set.open();
            let read = |count: usize| -> Vec<_> {
                (0..count)
                    .map(|index| (mapped[index].id(), volumes[index].len() as u64))
                    .collect()
            };
            let mut given = 0;
            while extraction.status().stop.is_none() {
                mapped[given].write_at(0, &volumes[given]).unwrap();
                given += 1;
            }
            assert_eq!(extraction.status().rest, None);
            assert!(given < volumes.len() - 2);

            let paths = std::thread::scope(|scope| {
                let rest = scope.spawn(|| {
                    let _cap = crate::parallel::ThreadCap::set(Some(threads));
                    extraction.extract_rest()
                });
                let _close = CloseOnPanic(&extraction);
                let mut extracted = 0;
                for index in given..volumes.len() {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    let ids: Vec<_> = mapped[..index].iter().map(MappedVolume::id).collect();
                    let status = loop {
                        let status = extraction.status();
                        let mut needed = status.needed.iter();
                        let reached = status.rest.as_ref().map_or(0, |rest| rest.read.len());
                        // The next volume is asked for before the last is read.
                        if !status.needed.is_empty()
                            && needed.all(|(id, _)| !ids.contains(id))
                            && reached == index
                        {
                            break status;
                        }
                        assert!(
                            std::time::Instant::now() < deadline,
                            "volume {index}: {status:?}"
                        );
                    };
                    let mut rest = status.rest.unwrap();
                    let (id, at) = rest.read.pop().unwrap();
                    assert_eq!(rest.read, read(index - 1), "{version:?}");
                    assert_eq!((id, at + status.held), read(index)[index - 1]);
                    assert!(rest.extracted >= extracted);
                    extracted = rest.extracted;
                    mapped[index].write_at(0, &volumes[index]).unwrap();
                }
                assert!(extracted > 0);
                rest.join().unwrap().unwrap().paths
            });

            let rest = extraction.status().rest.unwrap();
            assert_eq!(rest.extracted, paths.len());
            assert_eq!(rest.read, read(volumes.len()));
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn what_an_extract_rest_waits_for_is_needed_and_only_what_it_has_yet_to_read_is_held() {
    for set in stopping_sets() {
        let expected = set.expected();
        let last = set.volumes.len() - 1;
        let len = |index: usize| set.volumes[index].len();
        // In a member's data, and in the headers that say where a volume ends.
        for (missing, hole) in [
            (last - 1, 200..260),
            (last - 1, len(last - 1) - 5..len(last - 1)),
        ] {
            let (extraction, mapped) = set.open();
            for (index, volume) in set.volumes.iter().enumerate() {
                let hole = if index == missing { hole.clone() } else { 0..0 };
                for part in [0..hole.start, hole.end..volume.len()] {
                    mapped[index]
                        .write_at(part.start as u64, &volume[part])
                        .unwrap();
                }
            }
            let held = extraction.status().held;
            let id = mapped[missing].id();
            let ended = while_it_waits(&extraction, || {
                let status = extraction.status();
                let read = status.rest.unwrap().read;
                if hole.end < len(missing) {
                    assert_eq!(status.needed, [(id, hole.start as u64..hole.end as u64)]);
                    assert_eq!(read.last(), Some(&(id, hole.start as u64)));
                    let unread = len(missing) - hole.end + len(last);
                    assert_eq!(status.held, unread as u64);
                } else {
                    let (volume, range) = &status.needed[0];
                    assert_eq!((*volume, range.start), (id, hole.start as u64));
                    assert_eq!(status.needed.len(), 1);
                    let (before, at) = *read.last().unwrap();
                    assert_eq!(before, mapped[missing - 1].id());
                    let unread = len(missing - 1) - at as usize + hole.start + len(last);
                    assert_eq!(status.held, unread as u64);
                }
                extraction.finish().unwrap();
            });
            assert!(ended.is_err());

            let status = extraction.status();
            assert_eq!((status.rest, status.held), (None, held));
            assert!(status.needed.is_empty());

            mapped[missing]
                .write_at(hole.start as u64, &set.volumes[missing][hole])
                .unwrap();
            extraction.extract_rest().unwrap();
            assert_eq!(extraction.status().held, 0);
            assert_eq!(tree(&set.out()), expected);
            extraction.close(false).unwrap();
            fs::remove_dir_all(set.out()).unwrap();
        }
    }
}

#[test]
fn a_rar_5_volume_of_known_size_is_decoded_before_its_last_headers_arrive() {
    let members = [("text.txt", text(40_000, 4)), ("more.txt", text(9000, 5))];
    let recovery = cfg!(feature = "recovery").then_some(10);
    for (recovery, comes) in [(None, true), (recovery, true), (recovery, false)] {
        let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
            builder.store(false).recovery_percent(recovery)
        });
        let set = Set::new("mapped-rest-no-ends", volumes.clone(), names(&volumes));
        let extraction = set.extraction();
        let mapped: Vec<_> = volumes
            .iter()
            .enumerate()
            .map(|(index, volume)| {
                let size = Some(volume.len() as u64);
                let path = set.path(index);
                extraction.volume(path, None, size, None).unwrap()
            })
            .collect();
        let last = volumes.len() - 1;
        let end = |index: usize| volumes[index].len() - 5;
        for index in 0..last {
            mapped[index]
                .write_at(0, &volumes[index][..end(index)])
                .unwrap();
        }
        mapped[last].write_at(0, &volumes[last]).unwrap();
        let ended = while_it_waits(&extraction, || {
            until("decoded", || set.out().join("text.txt").exists());
            let needed = extraction.status().needed;
            assert_eq!(needed[0].0, mapped[0].id());
            assert_eq!(needed[0].1.start, end(0) as u64);
            if !comes {
                extraction.finish().unwrap();
                return;
            }
            for index in 0..last {
                let end = end(index);
                mapped[index]
                    .write_at(end as u64, &volumes[index][end..])
                    .unwrap();
            }
        });
        if comes {
            ended.unwrap();
            assert_eq!(extraction.status().state, SetState::Complete);
            assert_eq!(tree(&set.out()), set.expected());
        } else {
            assert_eq!(ended.unwrap_err().kind(), crate::ErrorKind::InvalidArgument);
            assert!(!set.out().join("text.txt").exists());
        }
    }
}

#[test]
fn rar_5_volumes_without_end_blocks_are_not_waited_for() {
    let members = [("text.txt", text(20_000, 4))];
    let whole = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
        builder.store(false)
    });
    let last = whole.len() - 1;
    let cut: Vec<_> = whole
        .iter()
        .enumerate()
        .map(|(index, volume)| match index == last {
            true => volume.clone(),
            false => {
                let (rest, end) = volume.split_at(volume.len() - 8);
                // Its CRC32, its size and its type.
                assert_eq!(end[4..6], [3, 5]);
                rest.to_vec()
            }
        })
        .collect();
    let set = Set::new("mapped-rest-no-end-blocks", cut.clone(), names(&cut));
    let extraction = set.extraction();
    for (index, volume) in cut.iter().enumerate() {
        let size = Some(volume.len() as u64);
        let mapped = extraction.volume(set.path(index), None, size, None);
        mapped.unwrap().write_at(0, volume).unwrap();
    }
    extraction.extract_rest().unwrap();
    assert_eq!(fs::read(set.out().join("text.txt")).unwrap(), members[0].1);
}

// The writer filters RAR 2.9 members only outside volume sets.
#[test]
fn a_filtered_rar_2_9_archive_is_extracted_while_it_arrives() {
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(false)
        .filter_policy(Some(crate::FilterPolicy::explicit(crate::FilterKind::E8)));
    builder
        .add_bytes(
            b"code.exe".to_vec(),
            code(60_000),
            Some(crate::Timestamp::from_unix_seconds(1_600_000_000)),
            Some(0o640),
        )
        .unwrap();
    let volumes = vec![builder.to_bytes().unwrap()];
    for (seed, writers) in [(1, 1), (2, 4)] {
        let set = Set::new(
            "mapped-arriving-filtered",
            volumes.clone(),
            old_names(&volumes),
        );
        extract_while_arriving(&set, 331, seed, writers, 4);
    }
}

fn stopping_sets() -> Vec<Set> {
    [ArchiveVersion::Rar50, ArchiveVersion::Rar29]
        .into_iter()
        .flat_map(|version| [false, true].map(|solid| (version, solid)))
        .map(|(version, solid)| {
            let volumes = build(version, &arriving_members(), 800, |builder| {
                builder.store(false).solid(solid)
            });
            let names = volume_names(version, &volumes);
            Set::new("mapped-sealed", volumes, names)
        })
        .collect()
}

// Every file in the output directory but those the map put there itself.
fn extracted_files(set: &Set, extraction: &MappedExtraction) -> Vec<PathBuf> {
    let mapped: Vec<PathBuf> = extraction
        .status()
        .members
        .into_iter()
        .filter_map(|member| match member.state {
            MemberState::Verified(path) => path,
            _ => None,
        })
        .collect();
    tree(&set.out())
        .into_iter()
        .filter(|(path, (contents, ..))| {
            contents.is_some() && !mapped.contains(&set.out().join(path))
        })
        .map(|(path, _)| path)
        .collect()
}

#[test]
fn a_set_that_extract_rest_is_for_is_stopped_until_that_returns() {
    for set in stopping_sets() {
        let (extraction, mapped) = set.open();
        assert_eq!(extraction.status().state, SetState::Waiting);
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            volume.write_at(0, bytes).unwrap();
        }
        let status = extraction.status();
        assert_eq!(status.state, SetState::Stopped, "{:?}", status.stop);
        assert_eq!(extraction.finish().unwrap().state, SetState::Stopped);

        extraction.extract_rest().unwrap();

        assert_eq!(extraction.status().state, SetState::Complete);
    }
}

#[test]
fn finishing_ends_a_decode_that_waits_and_it_can_be_done_again() {
    for set in stopping_sets() {
        let (extraction, mapped) = set.open();
        let missing = set.volumes.len() - 2;
        let hole = 200..260;
        for (index, volume) in set.volumes.iter().enumerate() {
            if index != missing {
                mapped[index].write_at(0, volume).unwrap();
            }
        }
        let volume = &set.volumes[missing];
        mapped[missing].write_at(0, &volume[..hole.start]).unwrap();
        mapped[missing]
            .write_at(hole.end as u64, &volume[hole.end..])
            .unwrap();
        let ended = while_it_waits(&extraction, || {
            extraction.finish().unwrap();
        });
        assert!(
            matches!(ended, Err(Error::InvalidArgument(STARVED))),
            "{ended:?}"
        );
        assert_eq!(extracted_files(&set, &extraction), Vec::<PathBuf>::new());
        assert!(extraction.extract_rest().is_err());

        mapped[missing]
            .write_at(hole.start as u64, &volume[hole])
            .unwrap();
        extraction.extract_rest().unwrap();

        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), set.expected());
        assert!(extraction.extract_rest().is_err());
        extraction.close(false).unwrap();
        assert_eq!(set.volume_files_left(), 0);
    }
}

fn check_a_part_repaired_before_the_rest_arrives(set: &Set) {
    let expected = set.expected();
    let volumes = &set.volumes;
    // Within the member's part in the second volume and in the third.
    let bad = 600..700;
    let failed_volumes = |extraction: &MappedExtraction| -> Vec<VolumeId> {
        let events = extraction.events().into_iter();
        events
            .filter_map(|event| match event {
                MappedEvent::MemberFailed {
                    reason: MemberFailure::PartChecksum { volume },
                    ..
                } => Some(volume),
                _ => None,
            })
            .collect()
    };
    // With the last volume here already, the map stops before it knows where the member ends.
    for stopped in [false, true] {
        let (extraction, mapped) = set.open();
        let last = volumes.len() - 1;
        let state = if stopped {
            SetState::Stopped
        } else {
            SetState::Waiting
        };
        // An encrypted part ends in a block that the next completes.
        for index in 0..4 {
            let mut damaged = volumes[index].clone();
            if index == 1 || index == 2 {
                damaged[650] ^= 0xff;
            }
            mapped[index].write_at(0, &damaged).unwrap();
        }
        if stopped {
            mapped[last].write_at(0, &volumes[last]).unwrap();
        }
        assert_eq!(extraction.status().state, SetState::NeedsRepair);
        let failed = failed_volumes(&extraction);
        assert_eq!(failed, [mapped[1].id(), mapped[2].id()]);

        for index in [1, 2] {
            // One is not repaired by writing to it.
            mapped[index]
                .write_at(600, &volumes[index][600..620])
                .unwrap();
            assert_eq!(extraction.status().state, SetState::NeedsRepair);
            mapped[index]
                .write_at(bad.start as u64, &volumes[index][bad.clone()])
                .unwrap();
            let expected = if index == 1 {
                SetState::NeedsRepair
            } else {
                state
            };
            assert_eq!(extraction.status().state, expected, "{index}, {stopped}");
        }
        let status = extraction.status();
        assert_eq!(status.members[0].state, MemberState::Writing);

        for index in 4..volumes.len() {
            mapped[index].write_at(0, &volumes[index]).unwrap();
        }
        extraction.extract_rest().unwrap();
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), expected);
        extraction.close(false).unwrap();
        fs::remove_dir_all(set.out()).unwrap();
    }
}

#[test]
fn a_part_repaired_before_the_rest_of_its_member_arrives_is_no_longer_damaged() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let volumes = build(version, &arriving_members(), 1200, |builder| {
            builder.store(false)
        });
        let names = volume_names(version, &volumes);
        let set = Set::new("mapped-part-repaired", volumes, names);
        check_a_part_repaired_before_the_rest_arrives(&set);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_part_repaired_before_the_rest_of_its_member_arrives_is_no_longer_damaged() {
    // RAR 5 parts of an encrypted member have no plain CRC32 to fail.
    let version = ArchiveVersion::Rar29;
    let volumes = build(version, &arriving_members(), 1200, |builder| {
        builder.store(false).password(Some(PASSWORD.to_vec()))
    });
    let names = volume_names(version, &volumes);
    let set = Set::new("mapped-part-repaired-aes", volumes, names).with_password(PASSWORD);
    check_a_part_repaired_before_the_rest_arrives(&set);
}

#[test]
fn a_damaged_member_past_the_stop_is_named_and_extracts_once_repaired() {
    for set in stopping_sets() {
        let (extraction, mapped) = set.open();
        let index = set.volumes.len() - 2;
        let at = 300;
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            volume.write_at(0, bytes).unwrap();
        }
        mapped[index]
            .write_at(at as u64, &[!set.volumes[index][at]])
            .unwrap();

        let error = extraction.extract_rest().unwrap_err();

        assert!(
            crate::output_staging::failed_entry_name(&error).is_some(),
            "{error:?}"
        );
        assert_eq!(extracted_files(&set, &extraction), Vec::<PathBuf>::new());
        let mut read = [0];
        mapped[index].read_at(at as u64, &mut read).unwrap();
        assert_eq!(read[0], !set.volumes[index][at]);
        mapped[index]
            .write_at(at as u64, &set.volumes[index][at..=at])
            .unwrap();
        extraction.extract_rest().unwrap();
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[test]
fn closing_ends_a_decode_that_waits() {
    for set in stopping_sets() {
        for remove in [false, true] {
            let (extraction, mapped) = set.open();
            for (volume, bytes) in mapped.iter().zip(&set.volumes).take(set.volumes.len() - 1) {
                volume.write_at(0, bytes).unwrap();
            }
            let ended = while_it_waits(&extraction, || extraction.close(remove).unwrap());
            assert!(ended.is_err());
            assert_eq!(extracted_files(&set, &extraction), Vec::<PathBuf>::new());
            assert!(extraction.extract_rest().is_err());
            if remove {
                assert_eq!(set.volume_files_left(), 0);
                assert_eq!(temporaries(&set), 0);
            }
        }
    }
}

// Restarts `set` with its volumes added last first, so the map stops before it knows the first members.
fn restarted_last_first(set: &Set) -> (MappedExtraction, Vec<MappedVolume>) {
    let extraction = set.extraction();
    let mut mapped: Vec<_> = (0..set.volumes.len())
        .rev()
        .map(|index| {
            extraction
                .volume(set.path(index), None, None, None)
                .unwrap()
        })
        .collect();
    mapped.reverse();
    (extraction, mapped)
}

#[test]
fn a_member_in_place_before_a_restart_that_the_map_now_stops_before_is_kept() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(version, &arriving_members(), 1500, |builder| {
            builder.store(false)
        });
        let names = volume_names(version, &volumes);
        let set = Set::new("mapped-rest-kept", volumes.clone(), names);
        let first = set.out().join("first.bin");
        let last = volumes.len() - 1;
        {
            let (extraction, mapped) = set.open();
            for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
                volume.write_at(0, bytes).unwrap();
            }
            extraction.close(false).unwrap();
        }
        let mark = files::mark(&first).unwrap();

        let (extraction, mapped) = restarted_last_first(&set);
        assert!(extraction.status().members.is_empty());
        for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
            volume.write_at(0, bytes).unwrap();
        }
        extraction.finish().unwrap();
        assert!(extraction.extract_rest().is_err());
        // Not among what that extracted and so removed.
        assert_eq!(files::mark(&first).unwrap(), mark);

        mapped[last].write_at(0, &volumes[last]).unwrap();
        let paths = extraction.extract_rest().unwrap().paths;

        assert_eq!(files::mark(&first).unwrap(), mark);
        assert_eq!(paths.len(), arriving_members().len());
        let status = extraction.status();
        assert_eq!(status.state, SetState::Complete, "{version:?}");
        assert_eq!(status.rest.unwrap().extracted, paths.len());
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[cfg(unix)]
#[test]
fn links_in_place_before_a_restart_that_the_map_now_stops_before_are_kept() {
    let time = Some(crate::Timestamp::from_unix_seconds(1_600_000_000));
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(false)
        .volume_size(Some(1500));
    let add = |builder: &mut Builder, name: &str, data| {
        let name = name.as_bytes().to_vec();
        builder.add_bytes(name, data, time, Some(0o640)).unwrap();
    };
    add(&mut builder, "one.bin", contents(2000, 1));
    builder
        .add_unix_symlink(b"link".to_vec(), b"one.bin".to_vec(), false, time, None)
        .unwrap();
    add(&mut builder, "text.txt", text(9000, 2));
    let volumes = builder.build_volumes(None).unwrap();
    let set = Set::new("mapped-rest-links-kept", volumes.clone(), names(&volumes));
    let last = volumes.len() - 1;
    {
        let (extraction, mapped) = set.open();
        for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
            volume.write_at(0, bytes).unwrap();
        }
        extraction.finish().unwrap();
        // It makes the mapped links first.
        assert!(extraction.extract_rest().is_err());
        extraction.close(false).unwrap();
    }
    assert!(set.out().join("link").is_symlink());

    let (extraction, mapped) = restarted_last_first(&set);
    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.write_at(0, bytes).unwrap();
    }
    assert!(extraction.status().members.is_empty());
    extraction.extract_rest().unwrap();

    assert_eq!(extraction.status().state, SetState::Complete);
    assert_extracted_as_extractall_does(&set, "links kept");
}

#[test]
fn a_file_like_no_member_where_one_was_before_a_restart_is_refused_and_kept() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-rest-changed", volumes.clone(), names(&volumes));
    let first = set.out().join("first.bin");
    {
        let (extraction, mapped) = set.open();
        for (volume, bytes) in mapped.iter().zip(&volumes[..volumes.len() - 1]) {
            volume.write_at(0, bytes).unwrap();
        }
        extraction.close(false).unwrap();
    }
    // Of the member's size, so only what it holds tells.
    let theirs = contents(5000, 99);
    fs::write(&first, &theirs).unwrap();

    let (extraction, mapped) = restarted_last_first(&set);
    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.write_at(0, bytes).unwrap();
    }
    let error = extraction.extract_rest().unwrap_err();
    assert!(is_taken(error.root_cause()), "{error:?}");
    assert_eq!(fs::read(&first).unwrap(), theirs);

    fs::remove_file(&first).unwrap();
    extraction.extract_rest().unwrap();
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn what_a_decode_cut_off_by_a_crash_put_in_place_is_extracted_again() {
    for set in stopping_sets() {
        let (extraction, mapped) = set.open();
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            volume.write_at(0, bytes).unwrap();
        }
        extraction.finish().unwrap();
        extraction.extract_rest().unwrap();
        // The state a crash leaves: outputs in place, some of them, and the list of them still there.
        assert!(!extracted_files(&set, &extraction).is_empty());
        fs::remove_file(set.out().join("last.bin")).unwrap();
        fs::write(set.out().join("mine.txt"), b"mine").unwrap();
        drop(mapped);
        drop(extraction);

        let (extraction, mapped) = set.open();
        let whole: Vec<_> = pieces(&set.volumes, 1 << 20);
        set.write_unreceived(&mapped, &whole);
        extraction.extract_rest().unwrap();

        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(fs::read(set.out().join("mine.txt")).unwrap(), b"mine");
        fs::remove_file(set.out().join("mine.txt")).unwrap();
        assert_eq!(tree(&set.out()), set.expected());
        assert_eq!(set.volume_files_left(), 0);
    }
}

#[test]
fn a_stopped_set_missing_a_whole_volume_needs_repair_until_it_is_written() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let volumes = build(version, &mixed_members(), 2000, |builder| {
            builder.store(false)
        });
        let names = if version == ArchiveVersion::Rar50 {
            names(&volumes)
        } else {
            old_names(&volumes)
        };
        for missing in 0..volumes.len() {
            let case = format!("{version:?} without volume {missing}");
            let set = Set::new("mapped-stop-absent", volumes.clone(), names.clone());
            let extraction = set.extraction();
            let open = |index: usize| {
                extraction
                    .volume(set.path(index), None, None, None)
                    .unwrap()
            };
            for index in (0..volumes.len()).filter(|&index| index != missing) {
                open(index).write_at(0, &volumes[index]).unwrap();
            }

            let status = extraction.finish().unwrap();
            assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
            assert!(extraction.extract_rest().is_err(), "{case}");
            assert_ne!(extraction.status().state, SetState::Complete, "{case}");

            open(missing).write_at(0, &volumes[missing]).unwrap();
            let status = extraction.status();
            assert_ne!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
            extraction.extract_rest().unwrap();
            assert_eq!(extraction.status().state, SetState::Complete, "{case}");
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
        }
    }
}

fn declaring_size(version: ArchiveVersion, declared: u32) -> Vec<u8> {
    let member = [("big.bin", contents(5000, 5))];
    let mut volume = build(version, &member, 1 << 20, |builder| builder).remove(0);
    let (at, data) = {
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &volume);
        let member = &map.members()[0];
        (
            member.id.header_offset() as usize,
            member.parts[0].volume_offset as usize,
        )
    };
    if version == ArchiveVersion::Rar50 {
        let vint = |size: u32| [size as u8 | 0x80, (size >> 7) as u8];
        let unpacked = (at..data - 1)
            .rfind(|&pos| volume[pos..pos + 2] == vint(5000))
            .unwrap();
        volume[unpacked..unpacked + 2].copy_from_slice(&vint(declared));
        let crc = crc32(&volume[at + 4..data]);
        volume[at..at + 4].copy_from_slice(&crc.to_le_bytes());
    } else {
        volume[at + 11..at + 15].copy_from_slice(&declared.to_le_bytes());
        let crc = crc32(&volume[at + 2..data]) as u16;
        volume[at..at + 2].copy_from_slice(&crc.to_le_bytes());
    }
    volume
}

#[test]
fn a_member_whose_data_is_not_its_declared_size_fails_as_extractall_refuses_it() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for declared in [0, 4000, 6000] {
            let volume = declaring_size(version, declared);
            let set = Set::new("mapped-size", vec![volume.clone()], vec!["set.rar".into()]);
            let (extraction, mapped) = set.open();

            mapped[0].write_at(0, &volume).unwrap();

            let status = extraction.finish().unwrap();
            assert_eq!(status.members[0].member.size, u64::from(declared));
            assert_eq!(status.members[0].state, MemberState::Failed, "{version:?}");
            assert_ne!(
                status.state,
                SetState::Complete,
                "{version:?} declaring {declared}"
            );
            assert!(tree(&set.out()).is_empty(), "{version:?} {declared}");

            let archive = crate::ArchiveReader::read_owned(volume).unwrap();
            let refused = crate::extract_volumes_to_dir(
                &[archive],
                set.root.join("expected"),
                &crate::ExtractDirOptions::default(),
            );
            assert!(refused.is_err(), "{version:?} declaring {declared}");
        }
    }
}

#[test]
fn extract_rest_that_met_damage_extracts_the_rest_once_it_is_repaired() {
    let text: Vec<u8> = contents(9000, 7).iter().map(|byte| byte & 0x3f).collect();
    let mut members = mixed_members();
    members.push(("damaged.txt", text));
    let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
        builder.store(false)
    });
    let last = volumes.len() - 1;
    let at = volumes[last].len() / 2;
    let mut damaged = volumes.clone();
    damaged[last][at] ^= 0xff;
    // Out of order, the first member is mapped only in part and is extracted with the rest.
    for order in [
        (0..volumes.len()).collect::<Vec<_>>(),
        [0, 2, 1].into_iter().chain(3..volumes.len()).collect(),
    ] {
        let set = Set::new("mapped-rest-again", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        for &index in &order {
            mapped[index].write_at(0, &damaged[index]).unwrap();
        }
        extraction.finish().unwrap();
        let files = || -> Vec<PathBuf> {
            let tree = tree(&set.out()).into_iter();
            tree.filter(|(_, (contents, ..))| contents.is_some())
                .map(|(path, _)| path)
                .collect()
        };
        let before = files();

        assert!(extraction.extract_rest().is_err());
        assert_eq!(files(), before, "{order:?}");
        assert_ne!(extraction.status().state, SetState::Complete);

        mapped[last]
            .write_at(at as u64, &volumes[last][at..at + 1])
            .unwrap();
        extraction.extract_rest().unwrap();
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), set.expected(), "{order:?}");
    }
}

fn check_restart_after_repairing_part_of_a_write(set: &Set) {
    let volume = &set.volumes[0];
    let len = volume.len() as u64;
    let hole = 40_000..41_000;
    let mut damaged = volume.clone();
    for at in [20_000, 30_000] {
        damaged[at] ^= 0xff;
    }
    {
        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &damaged[..hole.start]).unwrap();
        mapped[0]
            .write_at(hole.end as u64, &damaged[hole.end..])
            .unwrap();
        extraction.finish().unwrap();
        extraction.close(false).unwrap();
    }
    // Each repairs part of the first write, the second one a run after the first.
    for repaired in [19_968..20_480, 29_952..30_464] {
        let (extraction, mapped) = set.open();
        mapped[0]
            .write_at(repaired.start as u64, &volume[repaired])
            .unwrap();
        extraction.close(false).unwrap();
    }

    let (extraction, mapped) = set.open();
    assert_eq!(
        mapped[0].received(),
        [0..hole.start as u64, hole.end as u64..len]
    );
    let read = read_back(&mapped[0], hole.start);
    assert!(read == volume[..hole.start], "reads back as repaired");

    mapped[0]
        .write_at(hole.start as u64, &volume[hole])
        .unwrap();
    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_restart_keeps_the_rest_of_a_write_repaired_in_part() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(60_000, 6))];
        let volumes = build(version, &member, 1 << 20, |builder| builder);
        check_restart_after_repairing_part_of_a_write(&Set::new(
            "mapped-restart-repair",
            volumes,
            vec!["set.rar".into()],
        ));
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_restart_keeps_the_rest_of_an_encrypted_write_repaired_in_part() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(60_000, 6))];
        let volumes = build(version, &member, 1 << 20, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        });
        let set = Set::new(
            "mapped-restart-repair-encrypted",
            volumes,
            vec!["set.rar".into()],
        );
        check_restart_after_repairing_part_of_a_write(&set.with_password(PASSWORD));
    }
}

#[test]
fn a_restart_keeps_everything_that_racing_repairs_placed() {
    let member = [("only.bin", contents(300_000, 6))];
    let volumes = build(ArchiveVersion::Rar50, &member, 1 << 20, |builder| builder);
    let volume = &volumes[0];
    let kept = volume.len() - 8;
    let mut repaired = volume[..kept].to_vec();
    // Never repaired, as a member that verified would be found in place whatever its records say.
    repaired[1000] ^= 0xff;
    let mut damaged = repaired.clone();
    // Apart, so each cuts what the others left of the one long record.
    let repairs: Vec<(usize, u64, usize)> = (150..kept - 300)
        .step_by(3000)
        .map(|start| (0, start as u64, 300))
        .collect();
    for &(_, start, _) in &repairs {
        damaged[start as usize] ^= 0xff;
    }
    for threads in [1, 2, 8] {
        for seed in 0..4 {
            let set = Set::new(
                "mapped-racing-repairs",
                volumes.clone(),
                vec!["set.rar".into()],
            );
            {
                let (extraction, mapped) = set.open();
                mapped[0].write_at(0, &damaged).unwrap();
                let order = shuffled(repairs.clone(), seed);
                std::thread::scope(|scope| {
                    for thread in 0..threads {
                        let mine: Vec<_> = order.iter().skip(thread).step_by(threads).collect();
                        let (mapped, set) = (&mapped, &set);
                        scope.spawn(move || {
                            for piece in mine {
                                set.write(mapped, std::slice::from_ref(piece));
                            }
                        });
                    }
                });
                extraction.close(false).unwrap();
            }

            let (_extraction, mapped) = set.open();
            assert_eq!(
                mapped[0].received(),
                std::slice::from_ref(&(0..kept as u64)),
                "{threads} threads, seed {seed}"
            );
            assert!(read_back(&mapped[0], kept) == repaired);
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn data_decrypted_with_a_wrong_password_is_not_received_after_a_restart_with_the_right_one() {
    let volumes = encrypted_set(ArchiveVersion::Rar29, 4000);
    let names = old_names(&volumes);
    let order = shuffled(pieces(&volumes, 700), 5);
    let set = Set::new("mapped-wrong-password", volumes.clone(), names).with_password(b"wrong");
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &order);
        assert_eq!(extraction.finish().unwrap().state, SetState::NeedsRepair);
        extraction.close(false).unwrap();
    }

    let set = set.with_password(PASSWORD);
    let (extraction, mapped) = set.open();
    for (index, received) in received_sets(&mapped).iter().enumerate() {
        let read = read_back(&mapped[index], volumes[index].len());
        for range in received.ranges() {
            let range = range.start as usize..range.end as usize;
            assert!(
                read[range.clone()] == volumes[index][range.clone()],
                "volume {index} {range:?}"
            );
        }
    }
    set.write_unreceived(&mapped, &order);

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

fn data_start(volume: &[u8]) -> usize {
    let mut map = VolumeMap::default();
    let id = map.add_volume(None);
    map.offer(id, 0, volume);
    map.members()[0].parts[0].volume_offset as usize
}

fn check_a_write_landing_during_a_copy(set: &Set) {
    let volume = set.volumes[0].clone();
    let data = data_start(&volume);
    let held = data..data + 1000;
    let mut older = volume.clone();
    for byte in &mut older[held.clone()] {
        *byte ^= 0xff;
    }
    let extracted = set.expected();
    // All of what is held, then only its middle.
    for newer in [held.clone(), data + 160..data + 480] {
        for budget in [DEFAULT_HOLD_BUDGET, 0] {
            let _ = fs::remove_dir_all(set.out());
            let _ = fs::remove_dir_all(set.admin());
            let (extraction, mapped) = set.open();
            extraction.set_hold_budget(budget);
            mapped[0]
                .write_at(data as u64, &older[held.clone()])
                .unwrap();
            let writer = mapped[0].clone();
            let (at, bytes) = (newer.start as u64, volume[newer.clone()].to_vec());
            let (started, writing) = std::sync::mpsc::channel();
            *extraction.shared.during_copy.lock().unwrap() = Some(Box::new(move || {
                let write = std::thread::spawn(move || writer.write_at(at, &bytes).unwrap());
                // Long enough for it to land now, if the copy lets it.
                std::thread::sleep(std::time::Duration::from_millis(20));
                started.send(write).unwrap();
            }));

            mapped[0].write_at(0, &volume[..data]).unwrap();

            writing.recv().unwrap().join().unwrap();
            let mut expected = older[held.clone()].to_vec();
            expected[newer.start - data..newer.end - data].copy_from_slice(&volume[newer.clone()]);
            let mut read = vec![0; expected.len()];
            mapped[0].read_at(data as u64, &mut read).unwrap();
            assert!(read == expected, "{newer:?}, budget {budget}");

            mapped[0].write_at(data as u64, &volume[data..]).unwrap();
            assert_eq!(
                extraction.status().state,
                SetState::Complete,
                "{:?}",
                extraction.status()
            );
            assert_eq!(tree(&set.out()), extracted);
        }
    }
}

#[test]
fn closing_keeps_what_a_write_under_way_brings() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &[("one.bin", contents(3000, 1))],
        1 << 20,
        |builder| builder,
    );
    let set = Set::new("mapped-closed-under", volumes, vec!["set.rar".into()]);
    let volume = &set.volumes[0];
    let held = data_start(volume)..data_start(volume) + 1000;
    let older: Vec<u8> = volume[held.clone()].iter().map(|byte| !byte).collect();
    {
        let (extraction, mapped) = set.open();
        mapped[0].write_at(held.start as u64, &older).unwrap();
        let extraction = Arc::new(extraction);
        let during = Arc::clone(&extraction);
        let (started, closing) = std::sync::mpsc::channel();
        *extraction.shared.during_write.lock().unwrap() = Some(Box::new(move || {
            let closes = std::thread::spawn(move || during.close(false).unwrap());
            // Long enough for it to close now, if it does not wait.
            std::thread::sleep(std::time::Duration::from_millis(20));
            started.send(closes).unwrap();
        }));

        // No header has come to say where these go, so they are held.
        mapped[0]
            .write_at(held.start as u64, &volume[held.clone()])
            .unwrap();

        closing.recv().unwrap().join().unwrap();
    }
    let (_extraction, mapped) = set.open();
    let range = held.start as u64..held.end as u64;
    assert!(mapped[0].received().contains(&range));
    let mut read = vec![0; held.len()];
    mapped[0].read_at(range.start, &mut read).unwrap();
    assert!(read == volume[held]);
}

#[test]
fn a_write_landing_while_older_bytes_are_copied_is_not_undone() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(3000, 6))];
        let volumes = build(version, &member, 1 << 20, |builder| builder);
        check_a_write_landing_during_a_copy(&Set::new(
            "mapped-copy-overtaken",
            volumes,
            vec!["set.rar".into()],
        ));
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_write_landing_while_older_ciphertext_is_copied_is_not_undone() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(3000, 6))];
        let volumes = build(version, &member, 1 << 20, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        });
        let set = Set::new(
            "mapped-copy-overtaken-encrypted",
            volumes,
            vec!["set.rar".into()],
        );
        check_a_write_landing_during_a_copy(&set.with_password(PASSWORD));
    }
}

#[test]
fn writers_racing_a_copy_of_older_bytes_are_never_undone() {
    let member = [("only.bin", contents(200_000, 6))];
    let volumes = build(ArchiveVersion::Rar50, &member, 1 << 20, |builder| builder);
    let volume = &volumes[0];
    let data = data_start(volume);
    let end = data + 200_000;
    let older: Vec<u8> = volume.iter().map(|byte| byte ^ 0xff).collect();
    for threads in [1, 2, 8] {
        for seed in 0..6 {
            let set = Set::new("mapped-copy-raced", volumes.clone(), vec!["set.rar".into()]);
            let (extraction, mapped) = set.open();
            for start in (data..end).step_by(5000) {
                mapped[0]
                    .write_at(start as u64, &older[start..start + 5000])
                    .unwrap();
            }
            // The first header makes what is held placeable while the rest is written again.
            let mut order: Vec<(usize, u64, usize)> = (data..end)
                .step_by(2000)
                .map(|start| (0, start as u64, 2000))
                .collect();
            order = shuffled(order, seed);
            order.insert(threads / 2, (0, 0, data));
            order.push((0, end as u64, volume.len() - end));
            std::thread::scope(|scope| {
                for thread in 0..threads {
                    let mine: Vec<_> = order.iter().skip(thread).step_by(threads).collect();
                    let (mapped, set) = (&mapped, &set);
                    scope.spawn(move || {
                        for piece in mine {
                            set.write(mapped, std::slice::from_ref(piece));
                        }
                    });
                }
            });

            let status = extraction.finish().unwrap();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{threads} threads, {seed}: {status:?}"
            );
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn a_member_named_into_the_temporary_directory_is_refused() {
    for (name, compressed) in [
        (".rars-mapped/set.part3.rar.rars-journal", false),
        (".rars-mapped/links/kept.bin", false),
        (".rars-mapped/", false),
        (".rars-mapped", false),
        (".rars-mapped/text.txt", true),
    ] {
        let refused = if compressed {
            b"compressible ".repeat(80)
        } else if name.ends_with('/') {
            Vec::new()
        } else {
            contents(300, 6)
        };
        let members = [(name, refused), ("big.bin", contents(9000, 7))];
        let volumes = build(ArchiveVersion::Rar50, &members, 4000, |builder| {
            builder.store(!compressed)
        });
        let set = Set::new("mapped-reserved-name", volumes.clone(), names(&volumes));
        // Its journals go in the temporary directory too, and each volume is added after the last was written.
        let extraction = MappedExtraction::new(set.out(), MappedOptions::default()).unwrap();
        for (index, volume) in volumes.iter().enumerate() {
            let mapped = extraction
                .volume(set.path(index), None, None, None)
                .unwrap_or_else(|error| panic!("{name}, volume {index}: {error}"));
            mapped.write_at(0, volume).unwrap();
        }

        let status = extraction.finish().unwrap();
        assert_ne!(status.state, SetState::Complete, "{name}: {status:?}");
        let unsafe_path = |error: &Error| matches!(error.root_cause(), Error::UnsafePath(_));
        if compressed {
            assert!(unsafe_path(&extraction.extract_rest().unwrap_err()));
            assert_ne!(extraction.status().state, SetState::Complete);
        } else {
            let events = extraction.events();
            assert!(
                events.iter().any(|event| matches!(
                    event,
                    MappedEvent::MemberFailed { reason: MemberFailure::Output(error), .. }
                        if unsafe_path(error)
                )),
                "{name}: {events:?}"
            );
        }
        let extracted: Vec<PathBuf> = tree(&set.out()).into_keys().collect();
        let expected = if compressed {
            vec![]
        } else {
            vec![PathBuf::from("big.bin")]
        };
        assert_eq!(extracted, expected, "{name}");
        for file in fs::read_dir(set.out().join(TEMPORARY_DIR)).unwrap() {
            assert!(file.unwrap().path().is_file(), "{name}");
        }
    }
}

#[test]
fn a_member_named_into_the_temporary_directory_is_refused_in_a_volume_still_to_arrive() {
    let text: Vec<u8> = contents(9000, 7).iter().map(|byte| byte & 0x3f).collect();
    for (name, late) in [
        (".rars-mapped/late.txt", b"compressible ".repeat(80)),
        (".rars-mapped/", Vec::new()),
    ] {
        let mut members = mixed_members();
        members.extend([("long.txt", text.clone()), (name, late)]);
        let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
            builder.store(false)
        });
        let set = Set::new("mapped-reserved-late", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        let last = volumes.len() - 1;
        set.write(&mapped, &pieces(&volumes[..last], 700));
        assert!(extraction.status().stop.is_some());

        let refused = std::thread::scope(|scope| {
            let extracting = scope.spawn(|| extraction.extract_rest());
            mapped[last].write_at(0, &volumes[last]).unwrap();
            extracting.join().unwrap().unwrap_err()
        });

        assert!(
            matches!(refused.root_cause(), Error::UnsafePath(_)),
            "{name}: {refused}"
        );
        assert_ne!(
            extraction.finish().unwrap().state,
            SetState::Complete,
            "{name}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_link_named_into_the_temporary_directory_is_refused() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    let time = Some(crate::Timestamp::from_unix_seconds(1_600_000_000));
    builder
        .add_bytes(b"one.bin".to_vec(), contents(900, 2), time, Some(0o640))
        .unwrap();
    builder
        .add_unix_symlink(
            b".rars-mapped/way".to_vec(),
            b"way".to_vec(),
            false,
            time,
            Some(0o777),
        )
        .unwrap();
    let set = Set::new(
        "mapped-reserved-link",
        vec![builder.to_bytes().unwrap()],
        vec!["set.rar".into()],
    );
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &set.volumes[0]).unwrap();

    let status = extraction.finish().unwrap();

    assert_ne!(status.state, SetState::Complete, "{status:?}");
    assert!(set.out().join("one.bin").exists());
    assert!(fs::symlink_metadata(set.out().join(TEMPORARY_DIR).join("way")).is_err());
}

#[test]
fn an_adoption_that_failed_can_be_asked_for_again() {
    let volumes = rar5_set();
    // Nothing is there, then something that can't be read.
    for unreadable in [false, true] {
        let set = Set::new("mapped-adopt-again", volumes.clone(), names(&volumes));
        let extraction = set.extraction();
        for (index, volume) in volumes.iter().enumerate() {
            let len = volume.len() as u64;
            let all = [0..len / 2, len / 2..len];
            let adopt = || extraction.volume(set.path(index), None, Some(len), Some(&all));
            if unreadable {
                fs::create_dir(set.path(index)).unwrap();
            }
            assert!(adopt().is_err());

            if unreadable {
                fs::remove_dir(set.path(index)).unwrap();
            }
            fs::write(set.path(index), volume).unwrap();
            let mapped = adopt().unwrap_or_else(|error| panic!("unreadable {unreadable}: {error}"));

            assert_eq!(mapped.size(), len);
            assert!(!set.path(index).exists());
            assert!(adopt().is_err(), "adopted already");
        }

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[test]
fn a_volume_whose_file_is_missing_leaves_the_set_without_it() {
    // A set this old is held open by a volume nothing was written to.
    let member = [("only.bin", contents(900, 3))];
    let volumes = build(ArchiveVersion::Rar20, &member, 1 << 20, |builder| builder);
    let set = Set::new("mapped-adopt-missing", volumes.clone(), old_names(&volumes));
    let (extraction, mapped) = set.open();
    let absent = set.root.join("download").join("set.r00");

    assert!(extraction
        .volume(absent, None, None, Some(std::slice::from_ref(&(0..100))))
        .is_err());

    set.write(&mapped, &pieces(&volumes, 700));
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
}

fn check_repair_writes_verify_once(set: &Set) {
    let volume = &set.volumes[0];
    let damaged_at: Vec<usize> = (1..=10).map(|index| index * 4000).collect();
    let mut damaged = volume.clone();
    for &at in &damaged_at {
        damaged[at] ^= 0xff;
    }
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &damaged).unwrap();
    let failed = |events: &[MappedEvent]| {
        matches!(
            events,
            [MappedEvent::MemberFailed {
                reason: MemberFailure::Checksum,
                ..
            }]
        )
    };
    let events = extraction.events();
    assert!(failed(&events), "{events:?}");

    let repair = |at: usize| {
        mapped[0].write_at(at as u64, &volume[at..at + 1]).unwrap();
    };
    repair(damaged_at[0]);
    repair(damaged_at[1]);
    let events = extraction.events();
    assert!(failed(&events), "still damaged: {events:?}");
    assert!(extraction.events().is_empty(), "nothing written since");

    damaged_at[2..].iter().copied().for_each(repair);
    let events = extraction.events();
    assert!(
        matches!(events[..], [MappedEvent::MemberVerified { .. }]),
        "{events:?}"
    );
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_repair_verifies_its_member_once_however_many_writes_it_takes() {
    for blake2sp in [false, true] {
        let member = [("only.bin", contents(50_000, 6))];
        let volumes = build(ArchiveVersion::Rar50, &member, 1 << 20, |builder| {
            builder.blake2sp(blake2sp)
        });
        check_repair_writes_verify_once(&Set::new(
            "mapped-repair-once",
            volumes,
            vec!["set.rar".into()],
        ));
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_repair_verifies_an_encrypted_member_once_however_many_writes_it_takes() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(50_000, 6))];
        let volumes = build(version, &member, 1 << 20, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        });
        let set = Set::new(
            "mapped-repair-once-encrypted",
            volumes,
            vec!["set.rar".into()],
        );
        check_repair_writes_verify_once(&set.with_password(PASSWORD));
    }
}

#[test]
fn an_archive_of_a_format_that_is_never_mapped_is_extracted_by_extract_rest() {
    let mut builder = Builder::new(ArchiveVersion::Rar13).store(true);
    builder
        .add_bytes(b"ONE.BIN".to_vec(), contents(900, 2), None, None)
        .unwrap();
    let set = Set::new(
        "mapped-rar13-rest",
        vec![builder.to_bytes().unwrap()],
        vec!["set.rar".into()],
    );
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &set.volumes[0]).unwrap();
    let status = extraction.finish().unwrap();
    assert!(matches!(status.stop, Some(StopReason::Rar13 { .. })));

    extraction.extract_rest().unwrap();

    assert_eq!(
        fs::read(set.out().join("ONE.BIN")).unwrap(),
        contents(900, 2)
    );
}

#[test]
fn another_spelling_of_the_temporary_directory_is_refused_where_it_is_the_same_one() {
    let members = [(".RARS-Mapped/one.bin", contents(300, 6))];
    let volumes = build(ArchiveVersion::Rar50, &members, 1 << 20, |builder| builder);
    let set = Set::new("mapped-reserved-case", volumes, vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    let same = set.out().join(".RARS-Mapped").exists();

    mapped[0].write_at(0, &set.volumes[0]).unwrap();

    let state = extraction.finish().unwrap().state;
    assert_eq!(state == SetState::Complete, !same);
}

#[test]
fn a_file_shorter_than_what_is_said_to_be_present_is_not_adopted() {
    let volumes = rar5_set();
    let set = Set::new("mapped-adopt-short", volumes.clone(), names(&volumes));
    let extraction = set.extraction();
    let mut mapped = Vec::new();
    let mut rest = Vec::new();
    for (index, volume) in volumes.iter().enumerate() {
        let (len, half) = (volume.len() as u64, volume.len() / 2);
        fs::write(set.path(index), &volume[..half]).unwrap();
        let adopt = |present: Range<u64>| {
            extraction.volume(
                set.path(index),
                None,
                None,
                Some(std::slice::from_ref(&present)),
            )
        };

        assert!(adopt(0..len).is_err());
        assert!(set.path(index).exists());

        mapped.push(adopt(0..half as u64).unwrap());
        rest.push((index, half as u64, volume.len() - half));
    }
    set.write(&mapped, &rest);

    assert_eq!(
        extraction.status().state,
        SetState::Complete,
        "{:?}",
        extraction.status()
    );
    assert_eq!(tree(&set.out()), set.expected());
}

// Leaves `damaged` bytes of a volume in its journal, as they came before any header said where they go.
fn close_with_damage(set: &Set, index: usize, damaged: Range<usize>) {
    let (extraction, mapped) = set.open();
    let bytes: Vec<u8> = set.volumes[index][damaged.clone()]
        .iter()
        .map(|byte| !byte)
        .collect();
    mapped[index]
        .write_at(damaged.start as u64, &bytes)
        .unwrap();
    extraction.close(false).unwrap();
}

fn check_a_volume_written_over_damage_from_before_a_restart(set: &Set) {
    let expected = set.expected();
    let volume = &set.volumes[0];
    let damaged = 1000..1300;
    // Written with its header, and before it, so held until that comes.
    for header_first in [true, false] {
        close_with_damage(set, 0, damaged.clone());

        let (extraction, mapped) = set.open();
        let split = if header_first { 0 } else { 500 };
        mapped[0].write_at(split as u64, &volume[split..]).unwrap();
        mapped[0].write_at(0, &volume[..split]).unwrap();
        assert!(read_back(&mapped[0], volume.len()) == *volume);
        for (volume, bytes) in mapped.iter().zip(&set.volumes).skip(1) {
            volume.write_at(0, bytes).unwrap();
        }

        let status = extraction.finish().unwrap();
        assert_eq!(
            status.state,
            SetState::Complete,
            "{header_first}: {status:?}"
        );
        assert_eq!(tree(&set.out()), expected);
        extraction.close(false).unwrap();
        fs::remove_dir_all(set.out()).unwrap();
    }
}

#[test]
fn a_volume_written_over_damage_from_before_a_restart_wins() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(6000, 6))];
        let set = set_of("mapped-restart-damage", version, &member, 4000, None);
        check_a_volume_written_over_damage_from_before_a_restart(&set);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_volume_written_over_damage_from_before_a_restart_wins() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(6000, 6))];
        let case = "mapped-restart-damage-encrypted";
        let set = set_of(case, version, &member, 4000, Some(PASSWORD));
        check_a_volume_written_over_damage_from_before_a_restart(&set);
    }
}

#[test]
fn a_volume_position_corrected_after_a_restart_moves_the_newest_bytes() {
    let (volumes, names) = misnamed_volumes(ArchiveVersion::Rar29, |builder| builder);
    let set = Set::new("mapped-misnamed-damage", volumes, names);
    let [bodies, tails] = end_blocks_last(&set.volumes, 1 << 20, 1);
    // Of `big.bin`, in one of the two volumes that change places.
    close_with_damage(&set, 1, 1000..1300);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &bodies);
        extraction.close(false).unwrap();
    }

    let (extraction, mapped) = set.open();
    set.write(&mapped, &tails);
    let status = extraction.finish().unwrap();

    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

fn check_a_repair_landing_in_a_restart(set: &Set, password_at_first: bool) {
    let without_password = || set.extraction_with(|options| options.password = None);
    let [first, second] = set.volumes.as_slice() else {
        panic!("{} volumes", set.volumes.len());
    };
    let bad = 9_000..9_600;
    let mut damaged = second.clone();
    damaged[bad.start + 300] ^= 0xff;
    let expected = set.expected();
    for queued in [false, true] {
        let _ = fs::remove_dir_all(set.out());
        let _ = fs::remove_dir_all(set.admin());
        {
            let extraction = match password_at_first {
                true => set.extraction(),
                false => without_password(),
            };
            for (index, bytes) in [first, &damaged].into_iter().enumerate() {
                let volume = extraction.volume(set.path(index), None, None, None);
                volume.unwrap().write_at(0, bytes).unwrap();
            }
            extraction.finish().unwrap();
            extraction.close(false).unwrap();
        }

        let extraction = set.extraction();
        let mapped = extraction.volume(set.path(1), None, None, None).unwrap();
        let repair = {
            let (mapped, at) = (mapped.clone(), bad.start as u64);
            let bytes = second[bad.clone()].to_vec();
            move || mapped.write_at(at, &bytes).unwrap()
        };
        if queued {
            *extraction.shared.before_work.lock().unwrap() = Some(Box::new(repair));
        } else {
            repair();
        }
        // Says where the second volume's data goes, which queues what the first run placed of it.
        extraction.volume(set.path(0), None, None, None).unwrap();
        assert!(extraction.shared.before_work.lock().unwrap().is_none());

        assert!(read_back(&mapped, second.len()) == *second, "{queued}");
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{queued}: {status:?}");
        assert_eq!(tree(&set.out()), expected);
    }
}

fn set_of(
    case: &str,
    version: ArchiveVersion,
    members: &[(&str, Vec<u8>)],
    volume_size: usize,
    password: Option<&[u8]>,
) -> Set {
    let volumes = build(version, members, volume_size, |builder| {
        builder.password(password.map(<[u8]>::to_vec))
    });
    let names = match version {
        ArchiveVersion::Rar50 => names(&volumes),
        _ => old_names(&volumes),
    };
    let mut set = Set::new(case, volumes, names);
    set.password = password.map(<[u8]>::to_vec);
    set
}

#[test]
fn a_repair_landing_while_a_restart_checks_its_volume_is_kept() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(60_000, 6))];
        let set = set_of("mapped-restart-landing", version, &member, 40_000, None);
        check_a_repair_landing_in_a_restart(&set, true);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_repair_landing_while_a_restart_checks_an_encrypted_volume_is_kept() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for password_at_first in [false, true] {
            let member = [("only.bin", contents(60_000, 6))];
            let case = "mapped-restart-landing-encrypted";
            let set = set_of(case, version, &member, 40_000, Some(PASSWORD));
            check_a_repair_landing_in_a_restart(&set, password_at_first);
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn repairs_of_neighbouring_blocks_held_over_a_restart_are_both_kept() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(60_000, 6))];
        let case = "mapped-restart-neighbours";
        let set = set_of(case, version, &member, 40_000, Some(PASSWORD));
        let expected = set.expected();
        let [first, second] = set.volumes.as_slice() else {
            panic!("{} volumes", set.volumes.len());
        };
        for start in [9_000, 9_005, 9_010] {
            // The second covers the whole of the block after the one the first ends in.
            let repairs = [start..start + 20, start + 23..start + 60];
            let mut damaged = second.clone();
            for at in repairs.iter().cloned().flatten() {
                damaged[at] ^= 0xff;
            }
            let _ = fs::remove_dir_all(set.out());
            let _ = fs::remove_dir_all(set.admin());
            {
                let (extraction, mapped) = set.open();
                mapped[0].write_at(0, first).unwrap();
                mapped[1].write_at(0, &damaged).unwrap();
                extraction.finish().unwrap();
                extraction.close(false).unwrap();
            }

            let extraction = set.extraction();
            let mapped = extraction.volume(set.path(1), None, None, None).unwrap();
            for repair in repairs {
                let bytes = &second[repair.clone()];
                mapped.write_at(repair.start as u64, bytes).unwrap();
            }
            // Says where the second volume's data goes, which lets the repairs held into the output.
            extraction.volume(set.path(0), None, None, None).unwrap();

            assert!(read_back(&mapped, second.len()) == *second, "{start}");
            let status = extraction.finish().unwrap();
            assert_eq!(status.state, SetState::Complete, "{start}: {status:?}");
            assert_eq!(tree(&set.out()), expected);
        }
    }
}

// A set whose one member ends in a cipher block that only the last volume completes.
#[cfg(feature = "encryption")]
fn set_ending_in_a_split_block(version: ArchiveVersion) -> Set {
    let member = [("only.bin", contents(9_000, 6))];
    let mut volume_size = 2_000;
    loop {
        let case = "mapped-split-block";
        let set = set_of(case, version, &member, volume_size, Some(PASSWORD));
        let (extraction, mapped) = set.open();
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            volume.write_at(0, bytes).unwrap();
        }
        let status = extraction.status();
        let parts = &status.members[0].member.parts;
        let last = parts.last().unwrap().len;
        if last < 16 {
            extraction.close(true).unwrap();
            fs::remove_dir_all(set.out()).unwrap();
            return set;
        }
        volume_size += (last as usize / parts.len()).max(1);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn the_end_of_an_encrypted_member_is_written_again_before_its_last_volume_is_added() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let set = set_ending_in_a_split_block(version);
        let expected = set.expected();
        let volumes = &set.volumes;
        let last = volumes.len() - 1;
        // So the member is not whole, and its output still to be written.
        let hole = 500..600;
        {
            let (extraction, mapped) = set.open();
            mapped[0].write_at(0, &volumes[0][..hole.start]).unwrap();
            mapped[0]
                .write_at(hole.end as u64, &volumes[0][hole.end..])
                .unwrap();
            for (volume, bytes) in mapped.iter().zip(volumes).skip(1) {
                volume.write_at(0, bytes).unwrap();
            }
            extraction.close(false).unwrap();
        }

        let extraction = set.extraction();
        let add = |index: usize| {
            let volume = extraction.volume(set.path(index), None, None, None);
            volume.unwrap()
        };
        let mapped: Vec<_> = (0..last).map(add).collect();
        let again = mapped[last - 1].write_at(0, &volumes[last - 1]);
        assert!(again.is_ok(), "{version:?}: {again:?}");
        let read = read_back(&mapped[last - 1], volumes[last - 1].len());
        assert!(read == volumes[last - 1], "{version:?}");
        add(last);
        mapped[0]
            .write_at(hole.start as u64, &volumes[0][hole])
            .unwrap();

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), expected);
    }
}

fn check_repairs_racing_a_restart(set: &Set, seeds: Range<u64>) {
    let expected = set.expected();
    let mut damaged = set.volumes.clone();
    let mut headers = Vec::new();
    let mut sent = Vec::new();
    let mut again = Vec::new();
    for (index, piece) in pieces(&set.volumes, 700).into_iter().enumerate() {
        let (volume, start, len) = piece;
        match index % 5 {
            _ if start == 0 => headers.push(piece),
            0 => again.push(piece),
            2 => {
                let at = start as usize + len / 2;
                damaged[volume][at] ^= 0xff;
                // Less than was written at once, so the rest of that has to outlast the repair.
                again.push((volume, at as u64, len.min(40) / 2));
                sent.push(piece);
            }
            _ => sent.push(piece),
        }
    }
    for threads in [1, 2, 8] {
        for seed in seeds.clone() {
            let _ = fs::remove_dir_all(set.out());
            let _ = fs::remove_dir_all(set.admin());
            {
                let (extraction, mapped) = set.open();
                // So all of it is placed, and nothing held that closing would let go of.
                set.write(&mapped, &headers);
                for (volume, start, len) in shuffled(sent.clone(), seed) {
                    let bytes = &damaged[volume][start as usize..][..len];
                    mapped[volume].write_at(start, bytes).unwrap();
                }
                extraction.close(false).unwrap();
            }

            let extraction = set.extraction();
            let order = shuffled((0..set.volumes.len()).collect(), seed + 1);
            std::thread::scope(|scope| {
                for thread in 0..threads {
                    let mine: Vec<_> = order.iter().skip(thread).step_by(threads).collect();
                    let (extraction, again) = (&extraction, &again);
                    scope.spawn(move || {
                        for &index in mine {
                            let mapped = extraction.volume(set.path(index), None, None, None);
                            let mapped = mapped.unwrap();
                            let here = again.iter().filter(|(volume, ..)| *volume == index);
                            for (_, start, len) in shuffled(here.copied().collect(), seed + 2) {
                                let bytes = &set.volumes[index][start as usize..][..len];
                                mapped.write_at(start, bytes).unwrap();
                            }
                        }
                    });
                }
            });

            let status = extraction.finish().unwrap();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{threads} threads, {seed}: {status:?}"
            );
            assert_eq!(tree(&set.out()), expected, "{threads} threads, {seed}");
        }
    }
}

#[test]
fn repairs_racing_a_restart_end_as_extractall_does() {
    let member = [("only.bin", contents(80_000, 3))];
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let set = set_of("mapped-restart-raced", version, &member, 15_000, None);
        check_repairs_racing_a_restart(&set, 0..4);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn repairs_racing_an_encrypted_restart_end_as_extractall_does() {
    let member = [("only.bin", contents(80_000, 3))];
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let case = "mapped-restart-raced-encrypted";
        let set = set_of(case, version, &member, 15_000, Some(PASSWORD));
        check_repairs_racing_a_restart(&set, 0..4);
    }
}

#[test]
fn a_write_past_the_largest_offset_is_refused_and_leaves_the_set_as_it_was() {
    let volumes = rar5_set();
    let set = Set::new("mapped-past-end", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();

    let refused = mapped[0].write_at(u64::MAX - 1, b"data").unwrap_err();

    assert_eq!(refused.volume, mapped[0].id());
    assert_eq!(refused.error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(mapped[0].size(), 0);
    set.write(&mapped, &pieces(&volumes, 700));
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn closing_again_with_remove_deletes_what_the_first_close_left() {
    let volumes = rar5_set();
    let set = Set::new("mapped-close-again", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    set.write(&mapped, &pieces(&volumes[..volumes.len() - 1], 700));

    extraction.close(false).unwrap();
    assert!(fs::read_dir(set.admin()).unwrap().count() > 0);
    extraction.close(true).unwrap();

    assert_eq!(fs::read_dir(set.admin()).unwrap().count(), 0);
    assert_eq!(temporaries(&set), 0);
}

#[test]
fn extract_rest_never_removes_a_file_that_was_there_before_it() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 3000, |builder| {
        builder.store(false)
    });
    for name in ["text.txt", "last.bin"] {
        let set = Set::new("mapped-rest-existing", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        set.write(&mapped, &pieces(&volumes, 700));
        extraction.finish().unwrap();
        fs::write(set.out().join(name), b"not the set's").unwrap();

        for _ in 0..2 {
            assert!(extraction.extract_rest().is_err(), "{name}");
            assert_eq!(fs::read(set.out().join(name)).unwrap(), b"not the set's");
        }
    }
}

// Compressible, but not to nothing.
fn text(len: usize, seed: u32) -> Vec<u8> {
    let mut text = contents(len, seed);
    for byte in &mut text {
        *byte &= 0x3f;
    }
    text
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never {what}");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

// Whether `rest`, which is in `extract_rest`, comes to wait before it ends, while nothing is written.
fn comes_to_wait<T>(
    extraction: &MappedExtraction,
    rest: &std::thread::ScopedJoinHandle<'_, T>,
) -> bool {
    let waits = || {
        let state = extraction.shared.lock();
        state
            .rest
            .as_ref()
            .is_some_and(|rest| !rest.waits.is_empty())
    };
    until("waited or ended", || rest.is_finished() || waits());
    !rest.is_finished()
}

// Runs `meanwhile` once an `extract_rest` on another thread waits, and returns how that ended.
fn while_it_waits(
    extraction: &MappedExtraction,
    meanwhile: impl FnOnce(),
) -> crate::Result<Vec<PathBuf>> {
    std::thread::scope(|scope| {
        let rest = scope.spawn(|| extraction.extract_rest());
        let _close = CloseOnPanic(extraction);
        assert!(comes_to_wait(extraction, &rest), "did not wait");
        meanwhile();
        until("ended", || rest.is_finished());
        rest.join().unwrap().map(|extracted| extracted.paths)
    })
}

#[test]
fn a_set_whose_last_volumes_never_come_is_not_extracted_as_if_it_ended_there() {
    let members = ["one", "two", "three", "four"].map(|name| (name, text(1500, 1)));
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let mut between_members = 0;
        for volume_size in (1200..1330).step_by(3) {
            let volumes = build(version, &members, volume_size, |builder| {
                builder.store(false)
            });
            for present in 1..volumes.len() {
                let last = crate::ArchiveReader::read_owned(volumes[present - 1].clone()).unwrap();
                if last.members().last().unwrap().meta.is_split_after {
                    continue;
                }
                between_members += 1;
                let names = volume_names(version, &volumes);
                let set = Set::new("mapped-rest-cut-short", volumes.clone(), names);
                let (extraction, mapped) = set.open();
                for (volume, bytes) in mapped.iter().zip(&volumes[..present]) {
                    volume.write_at(0, bytes).unwrap();
                }
                assert_eq!(extraction.finish().unwrap().state, SetState::NeedsRepair);

                let error = extraction.extract_rest().unwrap_err();

                assert!(
                    matches!(error.root_cause(), Error::MissingVolume),
                    "{error:?}"
                );
                assert_ne!(extraction.status().state, SetState::Complete);
                for (volume, bytes) in mapped.iter().zip(&volumes).skip(present) {
                    volume.write_at(0, bytes).unwrap();
                }
                extraction.extract_rest().unwrap();
                assert_eq!(extraction.status().state, SetState::Complete);
                assert_eq!(tree(&set.out()), set.expected());
            }
        }
        assert!(between_members > 0, "{version:?}");
    }
}

#[test]
fn a_file_that_takes_the_name_of_one_to_come_is_never_removed() {
    let mut members = mixed_members();
    members.insert(1, ("long.txt", text(9000, 3)));
    let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rest-overtaken", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let theirs = set.out().join("long.txt");
    for (volume, bytes) in mapped.iter().zip(&volumes[..3]) {
        volume.write_at(0, bytes).unwrap();
    }

    let ended = while_it_waits(&extraction, || {
        fs::write(&theirs, b"another set's").unwrap();
        for (volume, bytes) in mapped.iter().zip(&volumes).skip(3) {
            volume.write_at(0, bytes).unwrap();
        }
    });

    assert!(ended.is_err());
    assert_eq!(fs::read(&theirs).unwrap(), b"another set's");
    fs::remove_file(&theirs).unwrap();
    extraction.extract_rest().unwrap();
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_file_put_in_place_of_one_a_crash_left_is_never_removed() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 3000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rest-replaced", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    set.write(&mapped, &pieces(&volumes, 700));
    extraction.finish().unwrap();
    extraction.extract_rest().unwrap();
    // As a crash leaves it: outputs in place, and what tells of them still there.
    drop((extraction, mapped));
    let theirs = set.out().join("text.txt");
    fs::write(set.out().join("new"), b"another's").unwrap();
    fs::rename(set.out().join("new"), &theirs).unwrap();

    let (extraction, mapped) = set.open();
    set.write_unreceived(&mapped, &pieces(&volumes, 700));

    assert!(extraction.extract_rest().is_err());
    assert_eq!(fs::read(&theirs).unwrap(), b"another's");
    fs::remove_file(&theirs).unwrap();
    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

fn check_volumes_read_back_after_extract_rest(version: ArchiveVersion, password: Option<&[u8]>) {
    let mut members = vec![("a.bin", contents(300, 9))];
    members.extend(arriving_members());
    let volumes = build(version, &members, 1500, |builder| {
        builder.store(false).password(password.map(<[u8]>::to_vec))
    });
    let names = volume_names(version, &volumes);
    let mut set = Set::new("mapped-rest-read-back", volumes, names);
    set.password = password.map(<[u8]>::to_vec);
    let (expected, volumes) = (set.expected(), &set.volumes);
    let last = volumes.len() - 1;
    let first = set.out().join("first.bin");
    // Of `a.bin`, which keeps the set open.
    let hole = 200..264;
    for completes in [true, false] {
        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &volumes[0][..hole.start]).unwrap();
        mapped[0]
            .write_at(hole.end as u64, &volumes[0][hole.end..])
            .unwrap();
        // The last comes early, so the map stops before it knows where `first.bin` ends.
        for index in [1, last].into_iter().chain(2..last) {
            mapped[index].write_at(0, &volumes[index]).unwrap();
        }
        let status = extraction.status();
        let known = status
            .members
            .iter()
            .find(|m| m.member.name == b"first.bin");
        assert!(!known.unwrap().member.ends);

        extraction.extract_rest().unwrap();

        assert_eq!(extraction.status().state, SetState::Waiting);
        assert_eq!(temporaries(&set), 1, "only that of `a.bin`");
        for (index, bytes) in volumes.iter().enumerate() {
            let mut read = read_back(&mapped[index], bytes.len());
            if index == 0 {
                read[hole.clone()].copy_from_slice(&bytes[hole.clone()]);
            }
            assert!(read == *bytes, "{version:?}, volume {index}");
        }
        if completes {
            mapped[0]
                .write_at(hole.start as u64, &volumes[0][hole.clone()])
                .unwrap();
            assert_eq!(extraction.status().state, SetState::Complete);
            assert_eq!(tree(&set.out()), expected);
        }
        extraction.close(true).unwrap();
        assert_eq!(fs::read(&first).unwrap(), contents(5000, 30));
        assert_eq!(temporaries(&set), 0);
        fs::remove_dir_all(set.out()).unwrap();
    }
}

#[test]
fn volumes_read_back_after_extract_rest_took_over_a_member_mapped_in_part() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        check_volumes_read_back_after_extract_rest(version, None);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn volumes_read_back_after_extract_rest_took_over_an_encrypted_member_mapped_in_part() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        check_volumes_read_back_after_extract_rest(version, Some(PASSWORD));
    }
}

#[test]
fn an_output_begun_before_a_restart_that_the_map_now_stops_before_is_removed() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        for finish in [false, true] {
            let volumes = build(version, &arriving_members(), 1500, |builder| {
                builder.store(false)
            });
            let names = volume_names(version, &volumes);
            let set = Set::new("mapped-rest-begun", volumes.clone(), names);
            {
                let (extraction, mapped) = set.open();
                mapped[0].write_at(0, &volumes[0]).unwrap();
                extraction.close(false).unwrap();
            }
            assert_eq!(temporaries(&set), 1);
            // As another set's in the same directory is named.
            let theirs = set.out().join(TEMPORARY_DIR).join("0123456789abcdef-14");
            fs::write(&theirs, b"another set's").unwrap();

            let extraction = set.extraction();
            // Last first, so the map stops before it knows the member begun.
            for (index, bytes) in volumes.iter().enumerate().rev() {
                let volume = extraction.volume(set.path(index), None, None, None);
                volume.unwrap().write_at(0, bytes).unwrap();
            }
            if finish {
                extraction.finish().unwrap();
            }
            let paths = extraction.extract_rest().unwrap().paths;
            assert!(paths.contains(&set.out().join("first.bin")));
            assert_eq!(extraction.status().state, SetState::Complete);
            extraction.close(false).unwrap();

            assert_eq!(temporaries(&set), 1, "{version:?}, {finish}");
            assert!(theirs.exists());
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn the_temporary_directory_goes_once_no_set_uses_it_though_finder_showed_it() {
    for (stored, end) in [(true, "complete"), (false, "complete"), (true, "removed")] {
        for shared in [false, true] {
            let case = format!("stored: {stored}, {end}, shared: {shared}");
            let version = ArchiveVersion::Rar50;
            let volumes = build(version, &arriving_members(), 1500, |builder| {
                builder.store(stored)
            });
            let names = volume_names(version, &volumes);
            let set = Set::new("mapped-finder", volumes.clone(), names);
            let (extraction, mapped) = set.open();
            mapped[0].write_at(0, &volumes[0]).unwrap();
            let temporary = set.out().join(TEMPORARY_DIR);
            fs::write(temporary.join(".DS_Store"), b"Finder's").unwrap();
            let theirs = temporary.join("0123456789abcdef-14");
            if shared {
                fs::write(&theirs, b"another set's").unwrap();
            }

            if end == "removed" {
                extraction.close(true).unwrap();
            } else {
                for (volume, bytes) in mapped.iter().zip(&volumes).skip(1) {
                    volume.write_at(0, bytes).unwrap();
                }
                if !stored {
                    extraction.extract_rest().unwrap();
                }
                assert_eq!(extraction.status().state, SetState::Complete, "{case}");
            }

            assert_eq!(theirs.exists(), shared, "{case}");
            assert_eq!(temporary.exists(), shared, "{case}");
        }
    }
}

#[test]
fn what_a_decode_cut_off_by_a_crash_staged_is_removed() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-rest-staged", volumes.clone(), names(&volumes));
    let aside = set.root.join("aside");
    let (extraction, mapped) = set.open();
    let last = volumes.len() - 1;
    for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
        volume.write_at(0, bytes).unwrap();
    }
    let copy_tree = |from: &Path, to: &Path| {
        for (path, (contents, ..)) in tree_with_temporaries(from) {
            match contents {
                Some(contents) => {
                    fs::create_dir_all(to.join(&path).parent().unwrap()).unwrap();
                    fs::write(to.join(&path), contents).unwrap();
                }
                None => fs::create_dir_all(to.join(&path)).unwrap(),
            }
        }
    };

    // The map never placed the end of `first.bin`, so its output is still there.
    let mapped_only = temporaries(&set);

    let ended = while_it_waits(&extraction, || {
        until("placed", || set.out().join("text.txt").exists());
        let staged = fs::read_dir(set.out()).unwrap().any(|entry| {
            let name = entry.unwrap().file_name();
            name != TEMPORARY_DIR && name.to_string_lossy().starts_with('.')
        });
        assert!(!staged, "staged outside {TEMPORARY_DIR}");
        copy_tree(&set.out().join(TEMPORARY_DIR), &aside);
        extraction.finish().unwrap();
    });
    assert!(ended.is_err());
    assert_eq!(temporaries(&set), mapped_only);
    drop((extraction, mapped));
    copy_tree(&aside, &set.out().join(TEMPORARY_DIR));
    assert!(temporaries(&set) > mapped_only);

    let (extraction, mapped) = set.open();
    set.write_unreceived(&mapped, &pieces(&volumes, 1 << 20));
    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(temporaries(&set), 0);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_set_whose_rest_is_extracted_needs_repair_while_a_mapped_member_lacks_bytes() {
    let volumes = build(ArchiveVersion::Rar50, &mixed_members(), 3000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rest-lacks", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let mut order = pieces(&volumes, 100);
    order.retain(|&piece| piece != (0, 1000, 100));
    set.write(&mapped, &order);
    extraction.extract_rest().unwrap();

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair, "{status:?}");

    set.write(&mapped, &[(0, 1000, 100)]);
    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
}

// The blocks of a RAR 5 archive by type, each with its data.
fn rar5_blocks(archive: &[u8]) -> Vec<(u64, Range<usize>)> {
    let vint = |at: &mut usize| {
        let mut value = 0;
        for shift in (0..).step_by(7) {
            let byte = archive[*at];
            *at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
        }
        value
    };
    let mut blocks = Vec::new();
    let mut start = 8;
    while start < archive.len() {
        let mut at = start + 4;
        let size = vint(&mut at) as usize;
        let mut end = at + size;
        let (kind, flags) = (vint(&mut at), vint(&mut at));
        if flags & 1 != 0 {
            vint(&mut at);
        }
        if flags & 2 != 0 {
            end += vint(&mut at) as usize;
        }
        blocks.push((kind, start..end));
        start = end;
    }
    blocks
}

#[cfg(unix)]
#[test]
fn a_link_past_the_stop_waits_for_the_mapped_member_it_names() {
    let links = include_bytes!("../../tests/fixtures/rar50/flat_links.rar");
    let block = |name: &str| {
        let holds = |range: &Range<usize>| {
            let mut windows = links[range.clone()].windows(name.len());
            windows.any(|window| window == name.as_bytes())
        };
        let mut files = rar5_blocks(links).into_iter();
        files
            .find(|(kind, range)| *kind == 2 && holds(range))
            .unwrap()
            .1
    };
    let of_kind = |wanted: u64| {
        let mut blocks = rar5_blocks(links).into_iter();
        blocks.find(|(kind, _)| *kind == wanted).unwrap().1
    };
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(false);
    builder
        .add_bytes(b"text.txt".to_vec(), text(9000, 9), None, None)
        .unwrap();
    let packed = builder.to_bytes().unwrap();
    for link in ["b/hard.txt", "b/copy.txt"] {
        let mut archive = links[..8].to_vec();
        archive.extend(&links[of_kind(1)]);
        archive.extend(&links[block("c/target.txt")]);
        // The target's last byte comes once the link is all that is left.
        let hole = archive.len() - 1;
        for (_, range) in rar5_blocks(&packed).iter().filter(|(kind, _)| *kind == 2) {
            archive.extend(&packed[range.clone()]);
        }
        archive.extend(&links[block(link)]);
        archive.extend(&links[of_kind(5)]);
        let set = Set::new(
            "mapped-rest-link",
            vec![archive.clone()],
            vec!["set.rar".into()],
        );

        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &archive[..hole]).unwrap();
        mapped[0]
            .write_at(hole as u64 + 1, &archive[hole + 1..])
            .unwrap();
        let paths = while_it_waits(&extraction, || {
            let needed = hole as u64..hole as u64 + 1;
            assert_eq!(extraction.status().needed, [(mapped[0].id(), needed)]);
            mapped[0]
                .write_at(hole as u64, &archive[hole..=hole])
                .unwrap();
        })
        .unwrap();
        let status = extraction.status();
        assert_eq!(status.state, SetState::Complete, "{link}");
        assert_eq!(status.rest.unwrap().extracted, paths.len(), "{link}");
        assert_extracted_as_extractall_does(&set, link);
        extraction.close(false).unwrap();

        fs::remove_dir_all(set.out()).unwrap();
        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &archive[..hole]).unwrap();
        mapped[0]
            .write_at(hole as u64 + 1, &archive[hole + 1..])
            .unwrap();
        let ended = while_it_waits(&extraction, || {
            extraction.finish().unwrap();
        });
        assert!(ended.is_err());
        assert_eq!(extracted_files(&set, &extraction), Vec::<PathBuf>::new());
    }
}

#[test]
fn a_volume_is_read_to_its_end_whatever_larger_size_it_was_given() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    for larger in [0, 3, volumes.len() - 1] {
        let set = Set::new("mapped-rest-larger", volumes.clone(), names(&volumes));
        let extraction = set.extraction();
        for (index, bytes) in volumes.iter().enumerate() {
            let size = bytes.len() as u64 + if index == larger { 10 } else { 0 };
            let volume = extraction.volume(set.path(index), None, Some(size), None);
            volume.unwrap().write_at(0, bytes).unwrap();
        }
        std::thread::scope(|scope| {
            let rest = scope.spawn(|| extraction.extract_rest());
            let _close = CloseOnPanic(&extraction);
            assert!(!comes_to_wait(&extraction, &rest), "volume {larger}");
            rest.join().unwrap().unwrap();
        });
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[test]
fn a_damaged_header_past_the_stop_ends_the_wait_for_it_and_extracts_once_repaired() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(version, &arriving_members(), 800, |builder| {
            builder.store(false)
        });
        let index = volumes.len() - 2;
        let names = volume_names(version, &volumes);
        // In the main header, which says where the volume goes, and in the first file header.
        for at in [12, 30] {
            let set = Set::new("mapped-rest-header", volumes.clone(), names.clone());
            let (extraction, mapped) = set.open();
            for (volume, bytes) in mapped.iter().zip(&volumes) {
                volume.write_at(0, bytes).unwrap();
            }
            mapped[index]
                .write_at(at, &[!volumes[index][at as usize]])
                .unwrap();
            let error = std::thread::scope(|scope| {
                let rest = scope.spawn(|| extraction.extract_rest());
                let _close = CloseOnPanic(&extraction);
                let waits = comes_to_wait(&extraction, &rest);
                assert!(!waits, "{version:?}, byte {at}: waits");
                rest.join().unwrap().unwrap_err()
            });
            assert!(
                !matches!(error.root_cause(), Error::InvalidArgument(_)),
                "{version:?}, byte {at}: {error:?}"
            );
            assert_eq!(extracted_files(&set, &extraction), Vec::<PathBuf>::new());

            mapped[index]
                .write_at(at, &volumes[index][at as usize..][..1])
                .unwrap();
            extraction.extract_rest().unwrap();
            assert_eq!(extraction.status().state, SetState::Complete);
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

fn check_headers_damaged_past_the_stop(
    version: ArchiveVersion,
    password: Option<&[u8]>,
    damaged_at: impl Iterator<Item = usize>,
) {
    let volumes = build(version, &arriving_members(), 800, |builder| {
        builder
            .store(false)
            .password(password.map(<[u8]>::to_vec))
            .header_encryption(password.is_some())
    });
    let names = volume_names(version, &volumes);
    let mut set = Set::new("mapped-rest-header-anywhere", volumes, names);
    set.password = password.map(<[u8]>::to_vec);
    let expected = set.expected();
    let index = set.volumes.len() - 1;
    for at in damaged_at {
        let (extraction, mapped) = set.open();
        let mut damaged = set.volumes.clone();
        // In a length, the top bit is enough to run past the volume's end.
        damaged[index][at] ^= 0x80;
        for (volume, bytes) in mapped.iter().zip(&damaged) {
            volume.write_at(0, bytes).unwrap();
        }
        extraction.finish().unwrap();
        // Damage to the padding after an encrypted header does no harm.
        let ended = extraction.extract_rest();

        mapped[index].write_at(0, &set.volumes[index]).unwrap();
        let ended = ended.or_else(|_| extraction.extract_rest());

        assert!(ended.is_ok(), "{version:?}, byte {at}: {ended:?}");
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), expected);
        extraction.close(false).unwrap();
        fs::remove_dir_all(set.out()).unwrap();
    }
}

#[test]
fn a_header_damaged_anywhere_past_the_stop_is_read_again_once_repaired() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        check_headers_damaged_past_the_stop(version, None, 8..100);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_header_damaged_anywhere_past_the_stop_is_read_again_once_repaired() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        // Not every byte, as each needs its keys derived again.
        check_headers_damaged_past_the_stop(version, Some(PASSWORD), (12..100).step_by(11));
    }
}

#[test]
fn a_damaged_signature_is_read_again_once_repaired() {
    for version in [
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar14,
    ] {
        // The writer puts one member in a RAR 1.3 volume set.
        let members = match version {
            ArchiveVersion::Rar14 => vec![("ONE.TXT", text(9000, 5))],
            _ => arriving_members(),
        };
        let volumes = build(version, &members, 1500, |builder| builder.store(false));
        let signature = if version == ArchiveVersion::Rar14 {
            4
        } else {
            7
        };
        let names = volume_names(version, &volumes);
        let set = Set::new("mapped-signature", volumes.clone(), names);
        let expected = set.expected();
        // The low bit of byte 6 is all that tells one family's signature from the other's.
        let flips = (0..signature).flat_map(|at| [(at, 1), (at, 0x80)]);
        for (at, flip) in flips {
            for index in [0, volumes.len() - 1] {
                let (extraction, mapped) = set.open();
                let mut damaged = volumes.clone();
                damaged[index][at] ^= flip;
                for (volume, bytes) in mapped.iter().zip(&damaged) {
                    volume.write_at(0, bytes).unwrap();
                }
                extraction.finish().unwrap();
                let ended = extraction.extract_rest();
                assert!(ended.is_err(), "{version:?}, byte {at}, {flip}");

                mapped[index]
                    .write_at(at as u64, &volumes[index][at..=at])
                    .unwrap();
                let ended = extraction.extract_rest();

                assert!(ended.is_ok(), "{version:?}, byte {at}, {flip}: {ended:?}");
                assert_eq!(extraction.status().state, SetState::Complete);
                assert_eq!(tree(&set.out()), expected);
                extraction.close(false).unwrap();
                fs::remove_dir_all(set.out()).unwrap();
            }
        }
    }
}

#[test]
fn a_damaged_header_repaired_before_the_decode_comes_to_it_is_no_error() {
    let volumes = build(ArchiveVersion::Rar50, &arriving_members(), 800, |builder| {
        builder.store(false)
    });
    let set = Set::new(
        "mapped-rest-header-repaired",
        volumes.clone(),
        names(&volumes),
    );
    let (extraction, mapped) = set.open();
    let (late, index) = (volumes.len() - 4, volumes.len() - 2);
    for (volume, bytes) in mapped.iter().zip(&volumes).take(late) {
        volume.write_at(0, bytes).unwrap();
    }
    mapped[late + 1].write_at(0, &volumes[late + 1]).unwrap();
    mapped[late + 3].write_at(0, &volumes[late + 3]).unwrap();
    while_it_waits(&extraction, || {
        let mut damaged = volumes[index].clone();
        // Past the main header, so its place is known.
        damaged[30] ^= 0xff;
        mapped[index].write_at(0, &damaged).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        mapped[index].write_at(0, &volumes[index]).unwrap();
        mapped[late].write_at(0, &volumes[late]).unwrap();
    })
    .unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(unix)]
#[test]
fn a_link_before_the_stop_is_made_while_a_later_volume_has_part_of_a_header() {
    let time = Some(crate::Timestamp::from_unix_seconds(1_600_000_000));
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(false)
        .volume_size(Some(2000));
    builder
        .add_unix_symlink(
            b"link".to_vec(),
            b"text.txt".to_vec(),
            false,
            time,
            Some(0o777),
        )
        .unwrap();
    builder
        .add_bytes(b"text.txt".to_vec(), text(9000, 4), time, Some(0o640))
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    for cut in (8..60).step_by(3) {
        let set = Set::new("mapped-rest-cut-header", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        mapped[2].write_at(0, &volumes[2][..cut]).unwrap();
        mapped[0].write_at(0, &volumes[0]).unwrap();
        while_it_waits(&extraction, || {
            for (volume, bytes) in mapped.iter().zip(&volumes) {
                volume.write_at(0, bytes).unwrap();
            }
        })
        .unwrap();
        assert_eq!(
            extraction.status().state,
            SetState::Complete,
            "cut at {cut}"
        );
        assert_extracted_as_extractall_does(&set, "cut header");
    }
}

#[test]
fn volumes_misnamed_for_one_another_are_extracted_in_their_order_while_they_arrive() {
    let members = [("text.txt", text(9000, 4)), ("more.txt", text(9000, 5))];
    let volumes = build(ArchiveVersion::Rar40, &members, 3000, |builder| {
        builder.store(false)
    });
    let mut swapped = old_names(&volumes);
    swapped.swap(1, 2);
    for sized in [false, true] {
        let set = Set::new("mapped-rest-misnamed", volumes.clone(), swapped.clone());
        let extraction = set.extraction();
        let mapped: Vec<_> = volumes
            .iter()
            .enumerate()
            .map(|(index, bytes)| {
                let size = sized.then_some(bytes.len() as u64);
                extraction
                    .volume(set.path(index), None, size, None)
                    .unwrap()
            })
            .collect();
        // The end of each volume says where it goes.
        let end = |bytes: &[u8]| bytes.len() - 30;
        mapped[0].write_at(0, &volumes[0]).unwrap();
        for (volume, bytes) in mapped.iter().zip(&volumes).skip(1) {
            volume.write_at(0, &bytes[..end(bytes)]).unwrap();
        }
        while_it_waits(&extraction, || {
            for (volume, bytes) in mapped.iter().zip(&volumes).skip(1) {
                volume
                    .write_at(end(bytes) as u64, &bytes[end(bytes)..])
                    .unwrap();
            }
        })
        .unwrap();
        assert_eq!(
            extraction.finish().unwrap().state,
            SetState::Complete,
            "sized {sized}"
        );
        for (name, data) in &members {
            assert_eq!(fs::read(set.out().join(name)).unwrap(), *data);
        }
    }
}

#[test]
fn a_size_that_says_where_a_volume_ends_wakes_a_decode_that_waits_for_it() {
    // RAR 2.0 archives have no end block.
    let volumes = build(
        ArchiveVersion::Rar20,
        &mixed_members(),
        1 << 20,
        |builder| builder.store(false).volume_size(None),
    );
    let set = Set::new("mapped-rest-size", volumes.clone(), vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &volumes[0]).unwrap();
    while_it_waits(&extraction, || {
        assert!(!set.out().join("text.txt").exists());
        mapped[0].set_size(volumes[0].len() as u64).unwrap();
        until("placed", || set.out().join("text.txt").exists());
        extraction.finish().unwrap();
    })
    .unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_directory_keeps_its_time_when_a_mapped_member_in_it_ends_after_the_rest() {
    let members = [
        ("dir/first.bin", contents(5000, 30)),
        ("text.txt", b"compressible ".repeat(800)),
        ("dir/", Vec::new()),
    ];
    let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
        builder.store(false)
    });
    for finish in [false, true] {
        let set = Set::new("mapped-rest-directory", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        let mut order = pieces(&volumes, 100);
        order.retain(|&piece| piece != (0, 1000, 100));
        set.write(&mapped, &order);
        extraction.extract_rest().unwrap();
        if finish {
            extraction.finish().unwrap();
        }
        set.write(&mapped, &[(0, 1000, 100)]);
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), set.expected(), "finish {finish}");
    }
}

#[test]
fn a_member_too_large_to_decode_inline_is_extracted_while_its_volumes_arrive() {
    let members = [
        ("first.bin", contents(30_000, 1)),
        ("large.txt", text(1_500_000, 2)),
        ("last.txt", text(20_000, 3)),
    ];
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let volumes = build(version, &members, 200_000, |builder| builder.store(false));
        let names = volume_names(version, &volumes);
        for (writers, threads) in [(1, 1), (3, 2), (4, 8)] {
            let set = Set::new("mapped-arriving-large", volumes.clone(), names.clone());
            extract_while_arriving(&set, 30_000, 7, writers, threads);
        }
        for close in [false, true] {
            let set = Set::new("mapped-sealed-large", volumes.clone(), names.clone());
            let (extraction, mapped) = set.open();
            for (volume, bytes) in mapped.iter().zip(&volumes[..3]) {
                volume.write_at(0, bytes).unwrap();
            }
            mapped[3].write_at(0, &volumes[3][..1000]).unwrap();
            let ended = while_it_waits(&extraction, || {
                if close {
                    extraction.close(false).unwrap();
                } else {
                    extraction.finish().unwrap();
                }
            });
            assert!(
                matches!(ended, Err(Error::InvalidArgument(STARVED))),
                "{ended:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn a_journal_that_cannot_be_removed_is_no_failure_of_what_extract_rest_did() {
    use std::os::unix::fs::PermissionsExt;
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-rest-journal", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let last = volumes.len() - 1;
    for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
        volume.write_at(0, bytes).unwrap();
    }
    let allow = |mode| {
        fs::set_permissions(set.admin(), fs::Permissions::from_mode(mode)).unwrap();
    };
    let ended = while_it_waits(&extraction, || {
        allow(0o500);
        mapped[last].write_at(0, &volumes[last]).unwrap();
    });
    allow(0o700);
    ended.unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn a_file_put_in_place_of_one_extracted_is_not_removed_when_a_later_one_fails() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-rest-swapped", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    let last = volumes.len() - 1;
    for (volume, bytes) in mapped.iter().zip(&volumes[..last]) {
        volume.write_at(0, bytes).unwrap();
    }
    let theirs = set.out().join("text.txt");
    let ended = while_it_waits(&extraction, || {
        until("placed", || theirs.exists());
        fs::write(set.out().join("new"), b"another's").unwrap();
        fs::rename(set.out().join("new"), &theirs).unwrap();
        extraction.finish().unwrap();
    });
    assert!(ended.is_err());
    assert_eq!(fs::read(&theirs).unwrap(), b"another's");
    assert!(!set.out().join("last.bin").exists());
}

#[test]
fn a_mapped_member_that_starts_to_arrive_after_the_rest_is_still_put_in_place() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &mixed_members(),
        1 << 20,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-rest-first", volumes.clone(), vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    let mut blocks = rar5_blocks(&volumes[0]).into_iter();
    let end = blocks.find(|(kind, _)| *kind == 2).unwrap().1.end;
    let data = end - 5000..end;
    mapped[0].write_at(0, &volumes[0][..data.start]).unwrap();
    mapped[0]
        .write_at(data.end as u64, &volumes[0][data.end..])
        .unwrap();
    extraction.extract_rest().unwrap();
    assert_ne!(extraction.status().state, SetState::Complete);
    mapped[0]
        .write_at(data.start as u64, &volumes[0][data])
        .unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

// A set of its own names whose outputs go in `out`, as another's do.
struct Sharing<'s> {
    set: &'s Set,
    extraction: MappedExtraction,
}

impl<'s> Sharing<'s> {
    fn new(set: &'s Set, out: &Path, admin: Option<&Path>) -> Self {
        let options = MappedOptions {
            admin,
            ..MappedOptions::default()
        };
        let extraction = MappedExtraction::new(out, options).unwrap();
        Self { set, extraction }
    }

    fn volumes(&self) -> Vec<MappedVolume> {
        (0..self.set.volumes.len())
            .map(|index| {
                let volume = self
                    .extraction
                    .volume(self.set.path(index), None, None, None);
                volume.unwrap()
            })
            .collect()
    }

    fn extract(&self) {
        self.set
            .write(&self.volumes(), &pieces(&self.set.volumes, 300));
        if self.extraction.finish().unwrap().stop.is_some() {
            self.extraction.extract_rest().unwrap();
        }
        let status = self.extraction.status();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        self.extraction.close(false).unwrap();
    }
}

fn named_set(case: &str, name: &str, members: &[(&str, Vec<u8>)]) -> Set {
    let volumes = build(ArchiveVersion::Rar50, members, 2000, |builder| {
        builder.store(false)
    });
    let names = names(&volumes)
        .into_iter()
        .map(|volume| format!("{name}-{volume}"))
        .collect();
    Set::new(case, volumes, names)
}

#[test]
fn a_set_carries_on_once_another_in_its_output_directory_is_complete() {
    // What a set starts with decides what it is first to put in the directory they share.
    for (case, members) in [
        ("stored", vec![("stored.bin", contents(5000, 2))]),
        ("empty", vec![("empty.bin", Vec::new())]),
        (
            "compressed",
            vec![("text.txt", text(9000, 4)), ("last.bin", contents(2500, 5))],
        ),
    ] {
        for own_admin in [true, false] {
            let first = named_set("mapped-shared-one", "a", &[("a.bin", contents(4000, 1))]);
            let second = named_set("mapped-shared-other", "b", &members);
            let out = first.out();
            let admins = [first.admin(), second.admin()];
            let [one, other] = [(&first, &admins[0]), (&second, &admins[1])]
                .map(|(set, admin)| Sharing::new(set, &out, own_admin.then_some(admin)));

            one.extract();
            assert!(!out.join(TEMPORARY_DIR).exists());
            other.extract();

            let mut expected = first.expected();
            expected.extend(second.expected());
            assert_eq!(tree(&out), expected, "{case}, own admin {own_admin}");
            assert!(!out.join(TEMPORARY_DIR).exists());
        }
    }
}

#[test]
fn a_directory_is_made_once_one_of_its_name_is_gone() {
    let denied = || Err(io::ErrorKind::PermissionDenied.into());
    let mut denials = 3;
    let made = files::once_gone(|| {
        if denials == 0 {
            return Ok(());
        }
        denials -= 1;
        denied()
    });
    assert_eq!(made.is_ok(), cfg!(windows));

    let kind = files::once_gone(denied).unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::PermissionDenied);
}

#[test]
fn a_directory_that_goes_as_it_is_listed_holds_nothing() {
    use io::ErrorKind::{NotFound, Other, PermissionDenied};
    let waited_out = if cfg!(windows) {
        Ok(vec![])
    } else {
        Err(PermissionDenied)
    };
    for (failures, expected) in [
        (vec![None], Ok(vec!["a".into()])),
        (vec![Some(NotFound)], Ok(vec![])),
        (vec![Some(Other)], Err(Other)),
        (vec![Some(PermissionDenied), Some(NotFound)], waited_out),
    ] {
        let mut listings = failures.iter().map(|failure| {
            let failure = failure.map(|kind| Err(kind.into()));
            std::iter::once(Ok("a".into())).chain(failure)
        });
        let names = files::names_if_present(|| Ok(listings.next().unwrap()));
        assert_eq!(
            names.map_err(|error| error.kind()),
            expected,
            "{failures:?}"
        );
    }
}

fn come_and_go(case: &str, data: impl Fn(usize) -> Vec<u8> + Sync) {
    let root = crate::scratch::case(case);
    let out = root.join("out");
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (out, data) = (&out, &data);
            scope.spawn(move || {
                for round in 0..40 {
                    let name = format!("{thread}-{round}");
                    let file = format!("{name}.bin");
                    let members = [(file.as_str(), data(round)), ("dir/", Vec::new())];
                    let kept = if round % 2 == 0 { 1 } else { 2 };
                    let set = named_set(case, &name, &members[..kept]);
                    let admin = set.admin();
                    let own_admin = (thread % 2 == 0).then_some(admin.as_path());
                    Sharing::new(&set, out, own_admin).extract();
                    assert_eq!(fs::read(out.join(&file)).unwrap(), members[0].1);
                }
            });
        }
    });
    assert!(!out.join(TEMPORARY_DIR).exists());
}

#[test]
fn sets_come_and_go_in_one_output_directory() {
    come_and_go("mapped-shared-many", |round| contents(900 * (round % 3), 7));
}

#[test]
fn compressed_sets_come_and_go_in_one_output_directory() {
    come_and_go("mapped-shared-compressed", |round| {
        text(3000 + 900 * (round % 3), 7)
    });
}

#[cfg(unix)]
fn lose_the_next_made(extraction: &MappedExtraction) {
    let temporary = extraction.shared.temporary.clone();
    *extraction.shared.during_create.lock().unwrap() =
        Some(Box::new(move || fs::remove_dir_all(temporary).unwrap()));
}

#[cfg(unix)]
#[test]
fn an_output_lost_with_the_directory_it_was_made_in_is_made_again() {
    for (case, data) in [("contents", contents(5000, 2)), ("empty", Vec::new())] {
        let set = named_set("mapped-shared-lost", "a", &[("a.bin", data)]);
        let (extraction, mapped) = set.open();
        lose_the_next_made(&extraction);

        set.write(&mapped, &pieces(&set.volumes, 300));

        assert!(extraction.shared.during_create.lock().unwrap().is_none());
        let status = extraction.finish().unwrap();
        let events = extraction.events();
        assert_eq!(status.state, SetState::Complete, "{case}: {events:?}");
        assert_eq!(tree(&set.out()), set.expected(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn a_journal_lost_with_the_directory_it_was_made_in_is_made_again() {
    let set = named_set("mapped-journal-lost", "a", &[("a.bin", contents(5000, 2))]);
    let order = pieces(&set.volumes, 300);
    let (first, late) = order.split_at(order.len() / 2);
    let sharing = Sharing::new(&set, &set.out(), None);
    lose_the_next_made(&sharing.extraction);
    let mapped = sharing.volumes();
    set.write(&mapped, first);
    let received = mapped[0].received();
    sharing.extraction.close(false).unwrap();
    drop((mapped, sharing));

    let sharing = Sharing::new(&set, &set.out(), None);
    let mapped = sharing.volumes();
    assert_eq!(mapped[0].received(), received);
    set.write(&mapped, late);
    let status = sharing.extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[cfg(unix)]
fn without_checksum(archive: &[u8], checksum: u32) -> Vec<u8> {
    let mut blocks = rar5_blocks(archive).into_iter();
    let start = blocks.find(|(kind, _)| *kind == 2).unwrap().1.start;
    let mut archive = archive.to_vec();
    let size = usize::from(archive[start + 4]);
    let header = start + 5..start + 5 + size;
    let stored = checksum.to_le_bytes();
    let at = archive[header.clone()]
        .windows(4)
        .position(|window| window == stored);
    let at = header.start + at.unwrap();

    let block_flags = archive[header.start + 1];
    let mut file_flags = header.start + 2;
    for _ in 0..(block_flags & 3).count_ones() {
        while archive[file_flags] & 0x80 != 0 {
            file_flags += 1;
        }
        file_flags += 1;
    }
    archive[file_flags] &= !4;
    archive[start + 4] -= 4;
    archive.drain(at..at + 4);
    let sealed = crc32(&archive[start + 4..header.end - 4]);
    archive[start..start + 4].copy_from_slice(&sealed.to_le_bytes());
    archive
}

// It has no checksum to fail, so only what was written can tell.
#[cfg(unix)]
#[test]
fn a_member_whose_output_is_gone_is_verified_only_once_all_of_it_is_written_again() {
    let data = contents(5000, 2);
    let volume = build(
        ArchiveVersion::Rar50,
        &[("a.bin", data.clone())],
        1 << 20,
        |builder| builder,
    );
    let volume = without_checksum(&volume[0], crc32(&data));
    let set = Set::new("mapped-output-gone", vec![volume], vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    let order = pieces(&set.volumes, 3000);
    let destination = set.out().join("a.bin");

    set.write(&mapped, &order[..1]);
    fs::remove_dir_all(set.out().join(TEMPORARY_DIR)).unwrap();
    set.write(&mapped, &order[1..]);

    let failed = |event: &MappedEvent| {
        matches!(
            event,
            MappedEvent::MemberFailed {
                reason: MemberFailure::Output(error),
                ..
            } if error.kind() == crate::ErrorKind::Io
        )
    };
    let events = extraction.events();
    assert!(events.iter().any(failed), "{events:?}");
    assert!(!destination.exists());
    assert_eq!(extraction.status().state, SetState::NeedsRepair);

    set.write(&mapped, &order[1..]);
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair);
    assert!(!destination.exists());

    set.write(&mapped, &order[..1]);
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

fn check_what_an_output_that_is_gone_held_is_not_received(set: &Set) {
    let volume = &set.volumes[0];
    let data = data_start(volume);
    let cut = data + 1600;
    let expected = set.expected();
    // Whether some of it was copied from the journal, and whether only what is not received is sent again.
    for (journaled, only_unreceived) in [(false, false), (false, true), (true, false), (true, true)]
    {
        let case = format!("{}, {journaled}, {only_unreceived}", set.names[0]);
        let _ = fs::remove_dir_all(set.out());
        let _ = fs::remove_dir_all(set.admin());
        if journaled {
            let (extraction, mapped) = set.open();
            mapped[0]
                .write_at(data as u64 + 300, &volume[data + 300..data + 900])
                .unwrap();
            extraction.close(false).unwrap();
        }
        let (extraction, mapped) = set.open();
        let reads_back = |when: &str| {
            for range in mapped[0].received() {
                let mut read = vec![0; (range.end - range.start) as usize];
                mapped[0].read_at(range.start, &mut read).unwrap();
                let sent = &volume[range.start as usize..range.end as usize];
                assert!(read == sent, "{case}, {when}, {range:?}");
            }
        };

        set.write_unreceived(&mapped, &[(0, 0, cut)]);
        fs::remove_dir_all(set.out().join(TEMPORARY_DIR)).unwrap();
        mapped[0].write_at(cut as u64, &volume[cut..]).unwrap();
        assert_eq!(extraction.status().state, SetState::NeedsRepair, "{case}");
        reads_back("once it is found gone");

        if only_unreceived {
            set.write_unreceived(&mapped, &pieces(&set.volumes, 1));
        } else {
            mapped[0].write_at(cut as u64, &volume[cut..]).unwrap();
            reads_back("once it is made again");
            let middle = data + 505..data + 902;
            mapped[0]
                .write_at(middle.start as u64, &volume[middle])
                .unwrap();
            reads_back("once some of it is written again");
            mapped[0].write_at(data as u64, &volume[data..cut]).unwrap();
        }
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
        assert_eq!(tree(&set.out()), expected, "{case}");
    }
}

#[test]
fn what_an_output_that_is_gone_held_is_not_received() {
    let member = [("a.bin", contents(5000, 2))];
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let volumes = build(version, &member, 1 << 20, |builder| builder);
        check_what_an_output_that_is_gone_held_is_not_received(&Set::new(
            "mapped-gone",
            volumes,
            vec![format!("{version:?}.rar")],
        ));
    }
}

#[cfg(all(unix, feature = "encryption"))]
#[test]
fn what_a_failed_write_to_an_encrypted_member_went_over_is_not_received() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let volumes = build(
            version,
            &[("a.bin", contents(5000, 2))],
            1 << 20,
            |builder| builder.password(Some(PASSWORD.to_vec())),
        );
        let set = Set::new("mapped-failed-locked", volumes, vec!["set.rar".into()])
            .with_password(PASSWORD);
        let volume = &set.volumes[0];
        let data = data_start(volume);
        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &volume[..data + 3200]).unwrap();
        // Still readable, but no longer written to.
        let read_only = |path: &Path| Some(File::open(path).unwrap());
        extraction.shared.lock().outputs.set_files(read_only);

        let over = data + 805..data + 1902;
        let error = mapped[0].write_at(over.start as u64, &volume[over.clone()]);
        assert!(error.is_err(), "{version:?}");

        for range in mapped[0].received() {
            let mut read = vec![0; (range.end - range.start) as usize];
            mapped[0].read_at(range.start, &mut read).unwrap();
            let sent = &volume[range.start as usize..range.end as usize];
            assert!(read == sent, "{version:?}, {range:?}");
        }
        extraction.shared.lock().outputs.set_files(|_| None);
        set.write_unreceived(&mapped, &pieces(&set.volumes, 700));
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[cfg(feature = "encryption")]
#[test]
fn what_an_encrypted_output_that_is_gone_held_is_not_received() {
    let member = [("a.bin", contents(5000, 2))];
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let volumes = build(version, &member, 1 << 20, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        });
        let set = Set::new(
            "mapped-gone-locked",
            volumes,
            vec![format!("{version:?}.rar")],
        );
        check_what_an_output_that_is_gone_held_is_not_received(&set.with_password(PASSWORD));
    }
}

#[cfg(unix)]
#[test]
fn sets_restarted_in_one_output_directory_each_find_the_links_they_made() {
    let linking = |name: &str| {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        for link in 0..40 {
            let link = format!("{name}-{link}").into_bytes();
            builder
                .add_unix_symlink(link, b"one.bin".to_vec(), false, None, None)
                .unwrap();
        }
        let volumes = vec![builder.to_bytes().unwrap()];
        Set::new("mapped-shared-links", volumes, vec![format!("{name}.rar")])
    };
    let sets = [linking("a"), linking("b"), linking("c")];
    let out = sets[0].out();
    for restarted in [false, true] {
        std::thread::scope(|scope| {
            for set in &sets {
                let out = &out;
                scope.spawn(move || {
                    let admin = set.admin();
                    if restarted {
                        fs::remove_dir_all(&admin).unwrap();
                    }
                    Sharing::new(set, out, Some(&admin)).extract();
                });
            }
        });
        assert_eq!(links(&out).len(), 120);
    }
}

#[cfg(unix)]
fn owners_only(path: &Path) -> bool {
    mode(&fs::symlink_metadata(path).unwrap()) & 0o077 == 0
}

#[cfg(unix)]
fn open_to_others(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap();
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| !owners_only(path))
        .collect()
}

// The first member records no mode, and the last one that only its owner may read.
#[cfg(unix)]
fn secret_set(case: &str) -> Set {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(2000));
    let time = crate::Timestamp::from_unix_seconds(1_600_000_000);
    for (name, len, mode) in [("plain.bin", 500, None), ("secret.bin", 9000, Some(0o400))] {
        builder
            .add_bytes(name.into(), contents(len, 1), Some(time), mode)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let names = names(&volumes);
    Set::new(case, volumes, names)
}

#[cfg(unix)]
#[test]
fn what_a_set_keeps_while_it_downloads_is_open_only_to_its_owner() {
    for (own_admin, remade) in [(true, false), (true, true), (false, false), (false, true)] {
        let set = secret_set("mapped-private");
        let (admin, temporary) = (set.admin(), set.out().join(TEMPORARY_DIR));
        let sharing = Sharing::new(&set, &set.out(), own_admin.then_some(&admin));
        sharing.extraction.set_hold_budget(0);
        if remade {
            fs::remove_dir(&temporary).unwrap();
        }
        let mapped = sharing.volumes();
        let last = set.volumes.len() - 1;
        // Without its signature nothing of the last volume can be placed, so it is spilled.
        let (signature, rest) = set.volumes[last].split_at(8);
        for (volume, bytes) in mapped.iter().zip(&set.volumes[..last]) {
            volume.write_at(0, bytes).unwrap();
        }
        mapped[last].write_at(8, rest).unwrap();

        let kept = if own_admin { &admin } else { &temporary };
        let count = |suffix: &str| {
            let entries = fs::read_dir(kept).unwrap();
            entries
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    name.to_string_lossy().ends_with(suffix)
                })
                .count()
        };
        assert_eq!(count(JOURNAL_SUFFIX), set.volumes.len());
        assert_eq!(count(SPILL_SUFFIX), 1);
        let case = format!("own admin {own_admin}, remade {remade}");
        assert!(owners_only(&temporary), "{case}");
        assert_eq!(open_to_others(&temporary), Vec::<PathBuf>::new(), "{case}");
        assert_eq!(open_to_others(kept), Vec::<PathBuf>::new(), "{case}");

        mapped[last].write_at(0, signature).unwrap();
        assert_eq!(
            sharing.extraction.status().state,
            SetState::Complete,
            "{case}"
        );
        assert_eq!(tree(&set.out()), set.expected(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn a_restart_closes_to_others_what_an_earlier_version_left_open() {
    use std::os::unix::fs::PermissionsExt;
    let set = secret_set("mapped-private-restart");
    let order = pieces(&set.volumes, 700);
    let temporary = set.out().join(TEMPORARY_DIR);
    {
        let (extraction, mapped) = set.open();
        set.write(&mapped, &order[..order.len() / 2]);
        extraction.close(false).unwrap();
    }
    let open_up = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for dir in [set.admin(), temporary.clone()] {
        open_up(&dir, 0o755);
        for entry in fs::read_dir(&dir).unwrap() {
            open_up(&entry.unwrap().path(), 0o644);
        }
    }

    let (extraction, mapped) = set.open();
    assert!(owners_only(&temporary));
    assert_eq!(open_to_others(&set.admin()), Vec::<PathBuf>::new());
    // The caller's own directory keeps the mode it gave it.
    assert_eq!(mode(&fs::metadata(set.admin()).unwrap()), 0o755);
    set.write_unreceived(&mapped, &order);
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

fn assert_nothing_left(set: &Set, case: &str) {
    assert_eq!(set.volume_files_left(), 0, "{case}");
    assert!(!set.out().join(TEMPORARY_DIR).exists(), "{case}");
}

#[test]
fn what_comes_after_closing_with_remove_is_refused_and_leaves_nothing() {
    let volumes = rar5_set();
    let order = shuffled(pieces(&volumes, 700), 3);
    let (first, late) = order.split_at(order.len() / 2);
    for own_admin in [true, false] {
        let case = format!("own admin {own_admin}");
        let set = Set::new("mapped-late", volumes.clone(), names(&volumes));
        let admin = set.admin();
        let sharing = Sharing::new(&set, &set.out(), own_admin.then_some(&admin));
        sharing.extraction.set_hold_budget(0);
        let mapped = sharing.volumes();
        set.write(&mapped, first);
        sharing.extraction.close(true).unwrap();
        let put_in_place = tree(&set.out());

        let wrote: Vec<_> = late
            .iter()
            .map(|&(volume, start, len)| {
                let bytes = &volumes[volume][start as usize..][..len];
                (
                    start..start + len as u64,
                    mapped[volume].write_at(start, bytes),
                )
            })
            .collect();
        let path = set.root.join("download").join("late.rar");
        fs::write(&path, &volumes[0]).unwrap();
        let whole = 0..volumes[0].len() as u64;
        let added =
            sharing
                .extraction
                .volume(&path, None, None, Some(std::slice::from_ref(&whole)));
        for volume in &mapped {
            volume.close();
        }
        let _ = sharing.extraction.finish();
        assert_nothing_left(&set, &case);
        assert_eq!(tree(&set.out()), put_in_place, "{case}");
        for (range, wrote) in wrote {
            assert_eq!(wrote.unwrap_err().range, range, "{case}");
        }
        assert!(added.is_err(), "{case}");
        assert!(path.exists(), "{case}");
    }
}

#[test]
fn closing_without_remove_or_once_complete_leaves_later_writes_as_they_were() {
    let volumes = rar5_set();
    let order = pieces(&volumes, 700);
    let set = Set::new("mapped-late-kept", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    set.write(&mapped, &order[..order.len() / 2]);
    extraction.close(false).unwrap();
    set.write(&mapped, &order[order.len() / 2..]);
    assert_eq!(extraction.status().state, SetState::Complete);

    extraction.close(true).unwrap();
    set.write(&mapped, &order);
    assert_nothing_left(&set, "complete");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn closing_with_remove_during_a_write_leaves_nothing_of_it() {
    let members = [
        ("one.bin", contents(3000, 1)),
        ("two.bin", contents(2000, 2)),
    ];
    let volumes = build(ArchiveVersion::Rar50, &members, 1 << 20, |builder| builder);
    let second = {
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        map.offer(id, 0, &volumes[0]);
        map.members()[1].parts[0].volume_offset as usize
    };
    // The second member's data is held until its header comes, and copied then.
    for copying in [true, false] {
        let case = if copying { "copying" } else { "to verify" };
        let set = Set::new("mapped-close-during", volumes.clone(), names(&volumes));
        let (extraction, mapped) = set.open();
        mapped[0]
            .write_at(second as u64, &volumes[0][second..])
            .unwrap();
        let closing = MappedExtraction {
            shared: Arc::clone(&extraction.shared),
        };
        let shared = &extraction.shared;
        let hook = if copying {
            &shared.during_copy
        } else {
            &shared.before_work
        };
        *hook.lock().unwrap() = Some(Box::new(move || closing.close(true).unwrap()));
        let wrote = mapped[0].write_at(0, &volumes[0][..second]);

        let still_held = wrote.map_err(|error| error.is_held);
        let expected = if copying { Err(false) } else { Ok(()) };
        assert_eq!(still_held, expected, "{case}");
        assert!(hook.lock().unwrap().is_none());
        assert_nothing_left(&set, case);
        assert_eq!(tree(&set.out()), Tree::new(), "{case}");
        extraction.status();
        assert_eq!(tree(&set.out()), Tree::new(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn closing_with_remove_waits_for_links_being_made() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for link in 0..200 {
        let link = format!("link-{link}").into_bytes();
        builder
            .add_unix_symlink(link, b"one.bin".to_vec(), false, None, None)
            .unwrap();
    }
    let volume = builder.to_bytes().unwrap();
    let set = Set::new("mapped-close-links", vec![volume], vec!["set.rar".into()]);
    let (extraction, mapped) = set.open();
    let made = std::thread::scope(|scope| {
        let writer = scope.spawn(|| mapped[0].write_at(0, &set.volumes[0]));
        // Not by listing the directory, which has what is being staged come and go.
        let first = set.out().join("link-0");
        while fs::symlink_metadata(&first).is_err() && !writer.is_finished() {
            std::thread::yield_now();
        }
        extraction.close(true).unwrap();
        links(&set.out())
    });
    assert!(!made.is_empty());
    assert_eq!(links(&set.out()), made);
    assert_nothing_left(&set, "links");
}

fn close_while_writing(set: &Set, own_admin: bool, seed: u64) {
    let case = format!("own admin {own_admin}, seed {seed}");
    let extraction = set.extraction_with(|options| {
        options.admin = options.admin.filter(|_| own_admin);
        options.hold_budget = 0;
    });
    let sharing = Sharing { set, extraction };
    let mapped = sharing.volumes();
    let order = shuffled(pieces(&set.volumes, 300), seed);
    let until = order.len() * (seed as usize % 10) / 10;
    let landed = std::sync::atomic::AtomicUsize::new(0);
    let ordering = std::sync::atomic::Ordering::Relaxed;
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (mapped, order, landed, case) = (&mapped, &order, &landed, &case);
            scope.spawn(move || {
                let mut refused = false;
                for &(volume, start, len) in order.iter().skip(thread).step_by(4) {
                    let bytes = &set.volumes[volume][start as usize..][..len];
                    let wrote = mapped[volume].write_at(start, bytes);
                    assert!(wrote.is_err() || !refused, "{case}");
                    refused = wrote.is_err();
                    landed.fetch_add(1, ordering);
                }
            });
        }
        while landed.load(ordering) < until {
            std::thread::yield_now();
        }
        sharing.extraction.close(true).unwrap();
    });
    assert_nothing_left(set, &case);
    let expected = set.expected();
    for (path, (contents, ..)) in tree(&set.out()) {
        assert!(contents == expected[&path].0, "{case}: {}", path.display());
    }
}

#[test]
fn writers_racing_a_close_with_remove_leave_only_whole_members() {
    let volumes = rar5_set();
    for seed in 0..60 {
        let set = Set::new("mapped-race-close", volumes.clone(), names(&volumes));
        close_while_writing(&set, seed % 2 == 0, seed);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_writers_racing_a_close_with_remove_leave_only_whole_members() {
    let volumes = encrypted_set(ArchiveVersion::Rar50, 4000);
    for seed in 0..30 {
        let set = Set::new("mapped-race-close-aes", volumes.clone(), names(&volumes))
            .with_password(PASSWORD);
        close_while_writing(&set, seed % 2 == 0, seed);
    }
}

#[test]
fn volumes_added_while_closing_with_remove_leave_no_journal() {
    for round in 0..60 {
        let own_admin = round % 2 == 0;
        let set = Set::new("mapped-race-volume", Vec::new(), Vec::new());
        let extraction = set.extraction_with(|options| {
            options.admin = options.admin.filter(|_| own_admin);
        });
        let added = std::sync::atomic::AtomicUsize::new(0);
        let closing = std::sync::atomic::AtomicBool::new(false);
        let ordering = std::sync::atomic::Ordering::Relaxed;
        std::thread::scope(|scope| {
            for thread in 0..3 {
                let (extraction, set, added, closing) = (&extraction, &set, &added, &closing);
                scope.spawn(move || {
                    let path = |index| set.root.join(format!("{thread}-{index}.rar"));
                    let add = |index| extraction.volume(path(index), None, None, None);
                    // Each volume holds a file open, so a close that is slow
                    // to be scheduled mustn't leave these adding without end.
                    for index in 0..round + 20 {
                        while added.load(ordering) >= round && !closing.load(ordering) {
                            std::thread::yield_now();
                        }
                        if add(index).is_err() {
                            break;
                        }
                        added.fetch_add(1, ordering);
                    }
                });
            }
            while added.load(ordering) < round {
                std::thread::yield_now();
            }
            closing.store(true, ordering);
            extraction.close(true).unwrap();
        });
        assert_nothing_left(&set, &format!("round {round}"));
    }
}

#[test]
fn times_and_modes_are_restored_only_where_extractall_would() {
    // The second set stops, so its last members and directory come from `extract_rest`.
    for (case, members) in [("stored", members()), ("stops", mixed_members())] {
        let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
            builder.store(case == "stored")
        });
        for (times, modes) in [(true, false), (false, true), (false, false)] {
            let case = format!("{case}, times {times}, modes {modes}");
            let set = Set::new("mapped-restoring", volumes.clone(), names(&volumes));
            let (extraction, mapped) = set.open_with(|options| {
                options.restore_times = times;
                options.restore_modes = modes;
            });
            let order = pieces(&volumes, 700);
            let (last, rest) = order.split_last().unwrap();
            set.write(&mapped, rest);
            #[cfg(unix)]
            assert!(owners_only(&set.out().join(TEMPORARY_DIR)), "{case}");
            set.write(&mapped, std::slice::from_ref(last));
            if extraction.finish().unwrap().stop.is_some() {
                extraction.extract_rest().unwrap();
            }
            assert_eq!(extraction.status().state, SetState::Complete, "{case}");

            let extracted = tree(&set.out());
            let expected = set.expected_with(times, modes);
            assert!(extracted.keys().eq(expected.keys()), "{case}");
            let after_recorded =
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            for (path, (contents, time, mode)) in extracted {
                let (their_contents, their_time, their_mode) = &expected[&path];
                let path = path.display();
                assert!(contents == *their_contents, "{case}: {path}");
                assert_eq!(mode, *their_mode, "{case}: {path}");
                if times {
                    assert_eq!(time, *their_time, "{case}: {path}");
                } else {
                    assert!(time > after_recorded, "{case}: {path}");
                }
            }
        }
    }
}

// What a downloader may take for a volume of the set, none of whose members has a name the set's do.
fn strays(version: ArchiveVersion, store: bool) -> Vec<(&'static str, Vec<u8>)> {
    let others = [
        ("other.bin", contents(30_000, 77)),
        ("other.txt", b"other ".repeat(900)),
    ];
    let volumes = |version, size| build(version, &others, size, |builder| builder.store(store));
    let another = match version {
        ArchiveVersion::Rar50 => ArchiveVersion::Rar40,
        _ => ArchiveVersion::Rar50,
    };
    let own = volumes(version, 3000);
    let mut archive = Builder::new(another).store(store);
    archive
        .add_bytes(b"other.txt".to_vec(), others[1].1.clone(), None, None)
        .unwrap();
    vec![
        ("not RAR", contents(5000, 78)),
        ("first", own[0].clone()),
        ("inner", own[1].clone()),
        ("another format", volumes(another, 3000).remove(1)),
        ("archive", archive.to_bytes().unwrap()),
    ]
}

fn without_strays(mut tree: Tree) -> Tree {
    tree.retain(|path, _| !path.starts_with("other.bin") && !path.starts_with("other.txt"));
    tree
}

// The set's volumes, with `stray` added as the `at`th.
fn open_with_stray(set: &Set, at: usize) -> (MappedExtraction, Vec<MappedVolume>, MappedVolume) {
    let extraction = set.extraction();
    let mut mapped = Vec::new();
    let mut stray = None;
    for index in 0..=set.volumes.len() {
        if index == at {
            let path = set.root.join("download").join("stray.rar");
            stray = Some(extraction.volume(path, None, None, None).unwrap());
        }
        if index < set.volumes.len() {
            let path = set.path(index);
            mapped.push(extraction.volume(path, None, None, None).unwrap());
        }
    }
    (extraction, mapped, stray.unwrap())
}

type Pieces = Vec<(usize, u64, usize)>;

// Pieces of the set's volumes and of `stray`, which counts as the volume after them, in turn stray first, last and shuffled.
fn stray_orders(set: &Set, stray: &[u8], piece: usize) -> Vec<(usize, Pieces)> {
    let count = set.volumes.len();
    let mut given = set.volumes.clone();
    given.push(stray.to_vec());
    let last = pieces(&given, piece);
    let (strays, volumes): (Vec<_>, Vec<_>) = last.iter().partition(|piece| piece.0 == count);
    let first = strays.into_iter().chain(volumes).collect();
    vec![
        (0, first),
        (count, last.clone()),
        (0, shuffled(last.clone(), 11)),
        (2, shuffled(last, 12)),
    ]
}

fn write_with_stray(
    set: &Set,
    mapped: &[MappedVolume],
    (volume, stray): (&MappedVolume, &[u8]),
    order: &[(usize, u64, usize)],
    threads: usize,
) {
    std::thread::scope(|scope| {
        for thread in 0..threads {
            scope.spawn(move || {
                for &(index, start, len) in order.iter().skip(thread).step_by(threads) {
                    let range = start as usize..start as usize + len;
                    match mapped.get(index) {
                        Some(mapped) => mapped.write_at(start, &set.volumes[index][range]),
                        None => volume.write_at(start, &stray[range]),
                    }
                    .unwrap();
                }
            });
        }
    });
}

#[test]
fn a_stray_volume_leaves_the_set_to_extract_as_extractall_does() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        let volumes = build(version, &members(), 4000, |builder| builder);
        let names = volume_names(version, &volumes);
        for (what, stray) in strays(version, true) {
            let set = Set::new("mapped-stray", volumes.clone(), names.clone());
            let expected = set.expected();
            for (order, (at, offered)) in stray_orders(&set, &stray, 700).iter().enumerate() {
                for threads in [1, 2, 8] {
                    let case = format!("{version:?}, {what}, order {order}, {threads} threads");
                    let _ = fs::remove_dir_all(set.out());
                    let (extraction, mapped, volume) = open_with_stray(&set, *at);

                    write_with_stray(&set, &mapped, (&volume, &stray), offered, threads);

                    let status = extraction.status();
                    assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                    assert_ne!(status.state, SetState::NeedsRepair, "{case}");
                    assert_eq!(status.stop, None, "{case}");
                    assert_eq!(status.held, 0, "{case}");
                    let left_out: Vec<_> = status.left_out.iter().map(|(id, _)| *id).collect();
                    assert_eq!(left_out, [volume.id()], "{case}");
                    assert!(without_strays(tree(&set.out())) == expected, "{case}");
                    assert!(read_back(&volume, stray.len()) == stray, "{case}");
                    extraction.close(false).unwrap();
                    assert_eq!(set.volume_files_left(), 0, "{case}");
                    assert!(!set.out().join(TEMPORARY_DIR).exists(), "{case}");
                }
            }
        }
    }
}

#[test]
fn a_set_that_stops_is_extracted_while_it_arrives_with_a_stray_volume() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        let volumes = build(version, &arriving_members(), 1500, |builder| {
            builder.store(false)
        });
        let names = volume_names(version, &volumes);
        for (what, stray) in [true, false]
            .into_iter()
            .flat_map(|store| strays(version, store))
        {
            let set = Set::new("mapped-stray-rest", volumes.clone(), names.clone());
            let expected = set.expected();
            for (order, (at, offered)) in stray_orders(&set, &stray, 750).iter().enumerate() {
                for threads in [1, 8] {
                    let case = format!("{version:?}, {what}, order {order}, {threads} threads");
                    let _ = fs::remove_dir_all(set.out());
                    let (extraction, mapped, volume) = open_with_stray(&set, *at);
                    std::thread::scope(|scope| {
                        let rest = scope.spawn(|| loop {
                            match extraction.extract_rest() {
                                Err(Error::InvalidArgument("the set has not stopped for good")) => {
                                    std::thread::sleep(std::time::Duration::from_micros(200))
                                }
                                ended => return ended,
                            }
                        });
                        write_with_stray(&set, &mapped, (&volume, &stray), offered, threads);
                        let ended = rest.join().unwrap();
                        assert!(ended.is_ok(), "{case}: {ended:?}");
                    });

                    let status = extraction.finish().unwrap();
                    assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                    let left_out: Vec<_> = status.left_out.iter().map(|(id, _)| *id).collect();
                    assert_eq!(left_out, [volume.id()], "{case}");
                    assert!(without_strays(tree(&set.out())) == expected, "{case}");
                    assert!(read_back(&volume, stray.len()) == stray, "{case}");
                    extraction.close(false).unwrap();
                    assert_eq!(set.volume_files_left(), 0, "{case}");
                    assert!(!set.out().join(TEMPORARY_DIR).exists(), "{case}");
                }
            }
        }
    }
}

#[test]
fn extract_rest_waits_for_the_volume_whose_place_a_stray_volume_took() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let others = [("other.bin", contents(40_000, 77))];
    let others = build(ArchiveVersion::Rar50, &others, 1500, |builder| builder);
    let set = Set::new("mapped-stray-taken", volumes.clone(), names(&volumes));
    let (extraction, mapped, stray) = open_with_stray(&set, 0);
    let first = volumes.len() - 2;
    for index in 0..first {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }
    stray.write_at(0, &others[first]).unwrap();

    while_it_waits(&extraction, || {
        for index in first..volumes.len() {
            mapped[index].write_at(0, &volumes[index]).unwrap();
        }
    })
    .unwrap();

    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn extract_rest_starts_over_once_a_volume_it_took_proves_a_stray() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let others = build(
        ArchiveVersion::Rar50,
        &[("other.bin", contents(40_000, 77))],
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-stray-taken-first", volumes.clone(), names(&volumes));
    let (extraction, mapped, stray) = open_with_stray(&set, 0);
    stray.write_at(0, &others[0]).unwrap();
    let last = volumes.len() - 1;
    for index in (1..last).rev() {
        mapped[index].write_at(0, &volumes[index]).unwrap();
    }

    while_it_waits(&extraction, || {
        mapped[0].write_at(0, &volumes[0]).unwrap();
        mapped[last].write_at(0, &volumes[last]).unwrap();
    })
    .unwrap();

    assert_eq!(extraction.status().state, SetState::Complete);
    assert!(without_strays(tree(&set.out())) == set.expected());
}

#[test]
fn a_whole_archive_that_comes_first_is_not_taken_for_the_set_while_volumes_may_follow() {
    let others = [("other.txt", b"other ".repeat(900))];
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        let volumes = build(version, &arriving_members(), 1500, |builder| {
            builder.store(false)
        });
        let names = volume_names(version, &volumes);
        let alone = strays(version, false).pop().unwrap().1;
        let mut one_volume = build(version, &others, 1 << 20, |builder| builder.store(false));
        assert_eq!(one_volume.len(), 1);
        for (what, stray) in [("archive", alone), ("volume", one_volume.remove(0))] {
            for comes in [true, false] {
                let case = format!("{version:?}, {what}, the set comes {comes}");
                let set = Set::new("mapped-stray-whole", volumes.clone(), names.clone());
                let (extraction, mapped, volume) = open_with_stray(&set, 0);
                volume.write_at(0, &stray).unwrap();

                while_it_waits(&extraction, || {
                    if comes {
                        set.write(&mapped, &pieces(&volumes, 750));
                    } else {
                        let needed = extraction.status().needed;
                        assert_eq!(needed.len(), volumes.len(), "{case}: {needed:?}");
                        extraction.finish().unwrap();
                    }
                })
                .unwrap();

                let status = extraction.finish().unwrap();
                assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                let left_out: Vec<_> = status.left_out.iter().map(|(id, _)| *id).collect();
                if comes {
                    assert_eq!(left_out, [volume.id()], "{case}");
                    assert_eq!(tree(&set.out()), set.expected(), "{case}");
                } else {
                    let unread: Vec<_> = mapped.iter().map(MappedVolume::id).collect();
                    assert_eq!(left_out, unread, "{case}");
                    let extracted = fs::read(set.out().join("other.txt")).unwrap();
                    assert!(extracted == others[0].1, "{case}");
                }
            }
        }
    }
}

#[test]
fn of_two_copies_of_a_volume_past_a_stop_the_one_that_came_later_is_left_out() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-stray-copy", volumes.clone(), names(&volumes));
    let (extraction, mapped, copy) = open_with_stray(&set, 0);
    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.write_at(0, bytes).unwrap();
    }
    extraction.finish().unwrap();

    copy.write_at(0, &volumes[2]).unwrap();

    let left_out = [(copy.id(), LeftOutReason::NoPlace)];
    assert_eq!(extraction.status().left_out, left_out);
    extraction.extract_rest().unwrap();
    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(status.left_out, left_out);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_header_refused_past_a_stop_is_read_again_once_it_is_repaired() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        1500,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-refused", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    // An end block passes its checksum, but no volume starts with one.
    let stored = &build(ArchiveVersion::Rar50, &members(), 1500, |builder| builder)[1];
    let end = end_block(stored);
    let end = &stored[end.start as usize..end.end as usize];
    let mut refused = volumes[1].clone();
    refused[8..8 + end.len()].copy_from_slice(end);
    for (index, volume) in mapped.iter().enumerate() {
        let bytes = if index == 1 {
            &refused
        } else {
            &volumes[index]
        };
        volume.write_at(0, bytes).unwrap();
    }
    extraction.finish().unwrap();
    assert!(extraction.extract_rest().is_err());

    mapped[1]
        .write_at(8, &volumes[1][8..8 + end.len()])
        .unwrap();

    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_stray_volume_only_part_of_which_came_needs_no_repair() {
    for (store, members) in [(true, members()), (false, arriving_members())] {
        let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
            builder.store(store)
        });
        for (what, stray) in strays(ArchiveVersion::Rar50, true) {
            let set = Set::new("mapped-stray-part", volumes.clone(), names(&volumes));
            let (extraction, mapped, volume) = open_with_stray(&set, 1);
            volume.write_at(0, &stray[..1000]).unwrap();
            volume.write_at(1500, &stray[1500..2000]).unwrap();
            set.write(&mapped, &pieces(&volumes, 700));

            let status = extraction.finish().unwrap();
            assert_ne!(
                status.state,
                SetState::NeedsRepair,
                "{store}, {what}: {status:?}"
            );
            if !store {
                extraction.extract_rest().unwrap();
            }
            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{store}, {what}: {status:?}"
            );
            assert!(
                without_strays(tree(&set.out())) == set.expected(),
                "{store}, {what}"
            );
        }
    }
}

#[test]
fn bytes_of_a_stray_volume_written_after_the_set_is_complete_are_kept() {
    let volumes = rar5_set();
    let (_, stray) = strays(ArchiveVersion::Rar50, true).remove(2);
    let set = Set::new("mapped-stray-late", volumes.clone(), names(&volumes));
    let (extraction, mapped, volume) = open_with_stray(&set, 0);
    extraction.set_hold_budget(1000);
    volume.write_at(0, &stray[..500]).unwrap();
    set.write(&mapped, &pieces(&volumes, 700));
    assert_eq!(extraction.status().state, SetState::Complete);

    volume.write_at(500, &stray[500..]).unwrap();
    assert!(read_back(&volume, stray.len()) == stray);
    volume
        .rename(set.root.join("download").join("found.rar"))
        .unwrap();
    assert!(read_back(&volume, stray.len()) == stray);
    assert_eq!(volume.size(), stray.len() as u64);

    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn a_stray_volume_that_arrives_once_the_rest_is_extracted_is_left_out() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        let volumes = build(version, &arriving_members(), 1500, |builder| {
            builder.store(false)
        });
        let names = volume_names(version, &volumes);
        for (what, stray) in strays(version, false) {
            let reason = match what {
                "not RAR" => LeftOutReason::NoSignature,
                "first" | "inner" => LeftOutReason::NoPlace,
                _ => LeftOutReason::OtherFormat,
            };
            for (finish_first, at) in [(false, 0), (true, 2)] {
                let case = format!("{version:?}, {what}, finish first {finish_first}");
                let set = Set::new("mapped-stray-after", volumes.clone(), names.clone());
                let (extraction, mapped, volume) = open_with_stray(&set, at);
                set.write(&mapped, &pieces(&volumes, 750));
                if finish_first {
                    extraction.finish().unwrap();
                }
                extraction.extract_rest().unwrap();
                let status = extraction.status();
                let unread = [(volume.id(), LeftOutReason::NoPlace)];
                assert_eq!(status.left_out, unread, "{case}");

                volume.write_at(0, &stray[..5]).unwrap();
                assert_eq!(extraction.status().left_out, unread, "{case}");
                volume.write_at(5, &stray[5..]).unwrap();

                for status in [extraction.status(), extraction.finish().unwrap()] {
                    assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                    assert_eq!(status.left_out, [(volume.id(), reason)], "{case}");
                    assert_eq!(status.held, 0, "{case}");
                    assert_eq!(status.needed, [], "{case}");
                }
                assert!(read_back(&volume, stray.len()) == stray, "{case}");
                assert_eq!(tree(&set.out()), set.expected(), "{case}");
                extraction.close(false).unwrap();
                let left_out = extraction.status().left_out;
                assert_eq!(left_out, [(volume.id(), reason)], "{case}");
                assert!(volume.read_at(0, &mut [0; 100]).is_err(), "{case}");
                assert_eq!(set.volume_files_left(), 0, "{case}");
            }
        }
    }
}

#[test]
fn stray_volumes_that_outnumber_an_extracted_set_are_left_out_of_it() {
    let volumes = build(
        ArchiveVersion::Rar50,
        &arriving_members(),
        6000,
        |builder| builder.store(false),
    );
    let set = Set::new("mapped-strays-after", volumes.clone(), names(&volumes));
    let (extraction, mapped, refused) = open_with_stray(&set, 0);
    set.write(&mapped, &pieces(&volumes, 750));
    extraction.extract_rest().unwrap();

    // No volume starts with an end block, and a map of all the headers would stop there.
    let stored = &rar5_set()[1];
    let end = end_block(stored);
    refused.write_at(0, &stored[..8]).unwrap();
    refused
        .write_at(8, &stored[end.start as usize..end.end as usize])
        .unwrap();
    let mut left_out = vec![(refused.id(), LeftOutReason::NoPlace)];
    let others = [("other.bin", contents(30_000, 77))];
    let others = build(ArchiveVersion::Rar40, &others, 3000, |builder| builder);
    assert!(volumes.len() > 1 && others.len() > volumes.len());
    for (index, other) in others.iter().enumerate() {
        let path = set.root.join("download").join(format!("other{index}.rar"));
        let volume = extraction.volume(path, None, None, None).unwrap();
        volume.write_at(0, other).unwrap();
        left_out.push((volume.id(), LeftOutReason::OtherFormat));
    }

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(status.left_out, left_out);
    assert_eq!(status.held, 0);
    extraction.close(false).unwrap();
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn volumes_that_arrive_once_a_rar_1_3_archive_is_extracted_are_left_out() {
    let archive = |data| {
        let mut builder = Builder::new(ArchiveVersion::Rar13).store(true);
        builder
            .add_bytes(b"ONE.BIN".to_vec(), data, None, None)
            .unwrap();
        builder.to_bytes().unwrap()
    };
    let set = Set::new(
        "mapped-stray-13",
        vec![archive(contents(900, 2))],
        vec!["set.rar".into()],
    );
    for (stray, reason, close_first) in [
        (contents(900, 3), LeftOutReason::NoSignature, false),
        (contents(900, 3), LeftOutReason::NoSignature, true),
        (rar5_set().remove(0), LeftOutReason::OtherFormat, false),
        (archive(contents(900, 4)), LeftOutReason::NoPlace, false),
    ] {
        let _ = fs::remove_dir_all(set.out());
        let (extraction, mapped) = set.open();
        mapped[0].write_at(0, &set.volumes[0]).unwrap();
        extraction.finish().unwrap();
        extraction.extract_rest().unwrap();

        let path = set.root.join("download").join("stray.rar");
        let volume = extraction.volume(path, None, None, None).unwrap();
        volume.write_at(0, &stray).unwrap();
        if close_first {
            extraction.close(false).unwrap();
        }

        let status = extraction.status();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(status.left_out, [(volume.id(), reason)], "{close_first}");
        assert_eq!(status.held, 0);
        extraction.close(false).unwrap();
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_stray_with_encrypted_headers_is_told_apart_once_the_rest_is_extracted() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar40] {
        let encrypted = |members: &[(&'static str, Vec<u8>)], size, password: &[u8]| {
            build(version, members, size, |builder| {
                builder
                    .store(false)
                    .password(Some(password.to_vec()))
                    .header_encryption(true)
            })
        };
        let volumes = encrypted(&arriving_members(), 4000, PASSWORD);
        let names = volume_names(version, &volumes);
        let others = [("other.bin", contents(9000, 77))];
        let mut archive = Builder::new(version)
            .password(Some(PASSWORD.to_vec()))
            .header_encryption(true);
        archive
            .add_bytes(b"other.bin".to_vec(), others[0].1.clone(), None, None)
            .unwrap();
        for (what, stray, reason) in [
            (
                "archive",
                archive.to_bytes().unwrap(),
                LeftOutReason::OtherFormat,
            ),
            (
                "inner",
                encrypted(&others, 4000, PASSWORD).remove(1),
                LeftOutReason::NoPlace,
            ),
            (
                "another password",
                encrypted(&others, 4000, b"another").remove(1),
                LeftOutReason::NoPlace,
            ),
        ] {
            let case = format!("{version:?}, {what}");
            let set = Set::new("mapped-stray-after-aes", volumes.clone(), names.clone())
                .with_password(PASSWORD);
            let (extraction, mapped, volume) = open_with_stray(&set, 0);
            set.write(&mapped, &pieces(&volumes, 750));
            extraction.extract_rest().unwrap();

            volume.write_at(0, &stray).unwrap();

            let status = extraction.status();
            assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
            assert_eq!(status.left_out, [(volume.id(), reason)], "{case}");
            assert_eq!(status.held, 0, "{case}");
            assert!(read_back(&volume, stray.len()) == stray, "{case}");
            extraction.close(false).unwrap();
        }
    }
}

#[test]
fn closing_lets_go_of_a_stray_volume_and_refuses_more_of_it() {
    let volumes = rar5_set();
    let (_, stray) = strays(ArchiveVersion::Rar50, true).remove(2);
    for (whole, finish, remove) in [
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (false, false, true),
    ] {
        let case = format!("whole {whole}, finish {finish}, remove {remove}");
        let set = Set::new("mapped-stray-closed", volumes.clone(), names(&volumes));
        let (extraction, mapped, volume) = open_with_stray(&set, 0);
        extraction.set_hold_budget(1000);
        volume.write_at(0, &stray[..2500]).unwrap();
        let order = pieces(&volumes, 700);
        set.write(&mapped, &order[..if whole { order.len() } else { 9 }]);
        if finish {
            extraction.finish().unwrap();
        }
        let state = extraction.status().state;
        assert_eq!(state == SetState::Complete, whole, "{case}");

        extraction.close(remove).unwrap();

        assert_nothing_left(&set, &case);
        assert!(volume.write_at(2500, &stray[2500..]).is_err(), "{case}");
        assert!(volume.read_at(0, &mut [0; 100]).is_err(), "{case}");
        assert_nothing_left(&set, &case);
        if whole {
            set.write(&mapped, &order);
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
        }
    }
}

#[test]
fn a_journal_made_since_a_set_was_complete_outlives_its_closing() {
    let volumes = rar5_set();
    let set = Set::new("mapped-journal-again", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();
    set.write(&mapped, &pieces(&volumes, 700));
    assert_eq!(extraction.status().state, SetState::Complete);
    let (_again, _volumes) = set.open();
    let journals = set.volume_files_left();
    assert_eq!(journals, volumes.len());

    extraction.close(false).unwrap();

    assert_eq!(set.volume_files_left(), journals);
}

#[test]
fn a_volume_damaged_at_its_start_needs_a_repair_and_is_taken_in_after_it() {
    for (store, members) in [(true, members()), (false, arriving_members())] {
        let volumes = build(ArchiveVersion::Rar50, &members, 3000, |builder| {
            builder.store(store)
        });
        for damaged in 0..volumes.len() {
            let set = Set::new("mapped-signature", volumes.clone(), names(&volumes));
            let (extraction, mapped) = set.open();
            for (index, bytes) in volumes.iter().enumerate() {
                let mut bytes = bytes.clone();
                if index == damaged {
                    bytes[..6].fill(0x55);
                }
                mapped[index].write_at(0, &bytes).unwrap();
            }
            let status = extraction.finish().unwrap();
            assert_eq!(
                status.state,
                SetState::NeedsRepair,
                "{store}, {damaged}: {status:?}"
            );
            if !store {
                assert!(extraction.extract_rest().is_err(), "{damaged}");
            }

            mapped[damaged].write_at(0, &volumes[damaged][..6]).unwrap();
            if !store {
                extraction.extract_rest().unwrap();
            }
            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{store}, {damaged}: {status:?}"
            );
            assert_eq!(status.left_out, []);
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

#[test]
fn a_set_restarted_with_its_stray_volume_carries_on() {
    let volumes = rar5_set();
    for (what, stray) in strays(ArchiveVersion::Rar50, true) {
        let set = Set::new("mapped-stray-restart", volumes.clone(), names(&volumes));
        let expected = set.expected();
        for (order, (at, offered)) in stray_orders(&set, &stray, 700).iter().enumerate() {
            let _ = fs::remove_dir_all(set.out());
            let (first, second) = offered.split_at(offered.len() / 2);
            let (extraction, mapped, volume) = open_with_stray(&set, *at);
            write_with_stray(&set, &mapped, (&volume, &stray), first, 1);
            extraction.close(false).unwrap();

            let (extraction, mapped, volume) = open_with_stray(&set, *at);
            set.write_unreceived(&mapped, &pieces(&volumes, 700));
            let received = received_sets(std::slice::from_ref(&volume)).remove(0);
            for (range, kept) in received.split(0..stray.len() as u64) {
                if !kept {
                    let bytes = &stray[range.start as usize..range.end as usize];
                    volume.write_at(range.start, bytes).unwrap();
                }
            }
            write_with_stray(&set, &mapped, (&volume, &stray), second, 1);

            let status = extraction.status();
            assert_eq!(
                status.state,
                SetState::Complete,
                "{what}, order {order}: {status:?}"
            );
            assert!(
                without_strays(tree(&set.out())) == expected,
                "{what}, order {order}"
            );
            assert!(
                read_back(&volume, stray.len()) == stray,
                "{what}, order {order}"
            );
            extraction.close(false).unwrap();
            assert_eq!(set.volume_files_left(), 0, "{what}, order {order}");
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_stray_volume_is_left_out_of_an_encrypted_set() {
    for (version, headers) in [
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar40, true),
    ] {
        let volumes = build(version, &members(), 4000, |builder| {
            builder
                .password(Some(PASSWORD.to_vec()))
                .header_encryption(headers)
        });
        let names = volume_names(version, &volumes);
        let mut strays = strays(version, true);
        let others = [("other.bin", contents(30_000, 77))];
        for password in [PASSWORD, b"another"] {
            let encrypted = build(version, &others, 3000, |builder| {
                builder
                    .password(Some(password.to_vec()))
                    .header_encryption(!headers)
            });
            strays.push(("encrypted", encrypted[1].clone()));
        }
        for (what, stray) in strays {
            let set = Set::new("mapped-stray-aes", volumes.clone(), names.clone())
                .with_password(PASSWORD);
            let expected = set.expected();
            for (order, (at, offered)) in stray_orders(&set, &stray, 700).iter().enumerate() {
                let case = format!("{version:?}, headers {headers}, {what}, order {order}");
                let _ = fs::remove_dir_all(set.out());
                let (extraction, mapped, volume) = open_with_stray(&set, *at);

                write_with_stray(&set, &mapped, (&volume, &stray), offered, 2);

                let status = extraction.status();
                assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                assert!(without_strays(tree(&set.out())) == expected, "{case}");
                assert!(read_back(&volume, stray.len()) == stray, "{case}");
                extraction.close(false).unwrap();
                assert_eq!(set.volume_files_left(), 0, "{case}");
            }
        }
    }
}

fn forget_records(set: &Set, started: &[u64]) {
    for (name, &len) in set.names.iter().zip(started) {
        let journal = set.admin().join(format!("{name}{JOURNAL_SUFFIX}"));
        let journal = File::options().write(true).open(journal).unwrap();
        journal.set_len(len).unwrap();
    }
}

#[test]
fn closing_with_remove_deletes_outputs_whose_members_a_restart_has_not_learned_of() {
    let volumes = rar5_set();
    let set = Set::new("mapped-close-forgotten", volumes.clone(), names(&volumes));
    let other = named_set("mapped-close-beside", "other", &members());
    let admin = other.admin();
    let sharing = Sharing::new(&other, &set.out(), Some(&admin));
    let others = sharing.volumes();
    let order = pieces(&other.volumes, 700);
    let (first, second) = order.split_at(order.len() / 2);
    other.write(&others, first);
    let beside = temporaries(&set);
    assert!(beside > 0);

    let (extraction, mapped) = set.open();
    let started: Vec<u64> = (0..volumes.len()).map(|at| set.journal_len(at)).collect();
    let order = pieces(&volumes, 700);
    set.write(&mapped, &order[..order.len() / 2]);
    extraction.close(false).unwrap();
    assert!(temporaries(&set) > beside);
    // A crash loses the records still queued, and those of headers can be among them.
    forget_records(&set, &started);

    let (extraction, _) = set.open();
    assert!(extraction.status().members.is_empty());
    extraction.close(true).unwrap();

    assert_eq!(set.volume_files_left(), 0);
    assert_eq!(temporaries(&set), beside);
    other.write(&others, second);
    assert_eq!(sharing.extraction.status().state, SetState::Complete);
}

#[cfg(feature = "encryption")]
fn once_checked(shared: &Arc<Shared>, act: impl FnOnce() + Send + 'static) {
    let waiting = Arc::clone(shared);
    let hook = move || {
        // Until what an earlier run placed is checked, writes there are held.
        let is_checked = |volume: &VolumeState| volume.ledger.is_checked();
        if waiting.lock().volumes.iter().all(is_checked) {
            act();
        } else {
            once_checked(&waiting, act);
        }
    };
    *shared.before_work.lock().unwrap() = Some(Box::new(hook));
}

#[cfg(feature = "encryption")]
#[test]
fn a_volume_taken_in_while_others_complete_the_set_is_no_error() {
    let member = [("only.bin", contents(20_000, 6))];
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        let set = set_of(
            "mapped-taken-late",
            version,
            &member,
            12_000,
            Some(PASSWORD),
        );
        assert_eq!(set.volumes.len(), 2);
        {
            // Not whole blocks, so their ciphertext is journaled too.
            let (extraction, mapped) = set.open();
            let mut order = pieces(&set.volumes, 97);
            order.remove(9);
            set.write(&mapped, &order);
            extraction.close(false).unwrap();
        }

        let extraction = set.extraction();
        extraction.volume(set.path(0), None, None, None).unwrap();
        let shared = Arc::clone(&extraction.shared);
        let volumes = set.volumes.clone();
        once_checked(&extraction.shared, move || {
            let writing = MappedExtraction { shared };
            for (index, bytes) in volumes.iter().enumerate() {
                let volume = writing.handle(VolumeId::from_index(index));
                volume.write_at(0, bytes).unwrap();
            }
            assert_eq!(writing.status().state, SetState::Complete);
        });

        let last = extraction.volume(set.path(1), None, None, None);

        assert!(extraction.shared.before_work.lock().unwrap().is_none());
        assert!(last.is_ok(), "{version:?}: {:?}", last.err());
        assert_eq!(extraction.status().state, SetState::Complete);
        assert_eq!(tree(&set.out()), set.expected());
        assert_nothing_left(&set, "taken late");
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_volume_read_before_or_while_a_file_in_place_is_read_reads_back_after_too() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let member = [("only.bin", contents(60_000, 6))];
        let set = set_of(
            "mapped-read-early",
            version,
            &member,
            25_000,
            Some(PASSWORD),
        );
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, &all_but_the_end(&set.volumes, 700));
            assert!(set.out().join("only.bin").exists());
            extraction.close(false).unwrap();
        }

        let extraction = set.extraction();
        let read = |extraction: &MappedExtraction| {
            let added = extraction.shared.lock().volumes.len();
            for index in 0..added {
                read_back(&extraction.handle(VolumeId::from_index(index)), 30_000);
            }
        };
        during_look(&extraction, read);
        let mapped: Vec<_> = (0..set.volumes.len())
            .map(|index| {
                read(&extraction);
                let volume = extraction.volume(set.path(index), None, None, None);
                volume.unwrap()
            })
            .collect();
        assert!(has_looked(&extraction));

        assert_reads_back_all_but_the_end(&set.volumes, &mapped, &format!("{version:?}"));
    }
}

fn set_with_a_file_in_place(
    case: &str,
    version: ArchiveVersion,
    password: Option<&[u8]>,
    forgotten: bool,
) -> Set {
    let members = [
        ("first.bin", contents(900, 1)),
        ("done.bin", contents(9000, 2)),
        ("last.bin", contents(900, 3)),
    ];
    let set = set_of(case, version, &members, 4000, password);
    let (extraction, mapped) = set.open();
    let started: Vec<u64> = (0..mapped.len()).map(|at| set.journal_len(at)).collect();
    let order = pieces(&set.volumes, 250);
    // All but some of `first.bin`.
    set.write(&mapped, &order[..2]);
    set.write(&mapped, &order[3..]);
    extraction.close(false).unwrap();
    assert!(!set.out().join("first.bin").exists());
    assert!(set.out().join("done.bin").exists());
    if forgotten {
        forget_records(&set, &started);
    }
    set
}

fn during_look(
    extraction: &MappedExtraction,
    act: impl FnOnce(&MappedExtraction) + Send + 'static,
) {
    let shared = Arc::clone(&extraction.shared);
    let hook = move || act(&MappedExtraction { shared });
    *extraction.shared.during_look.lock().unwrap() = Some(Box::new(hook));
}

fn has_looked(extraction: &MappedExtraction) -> bool {
    extraction.shared.during_look.lock().unwrap().is_none()
}

fn restart_over_a_file_in_place(
    set: &Set,
    forgotten: bool,
    act: impl FnOnce(&MappedExtraction) + Send + 'static,
) -> (MappedExtraction, Vec<MappedVolume>) {
    let extraction = set.extraction();
    during_look(&extraction, act);
    let add = |index| extraction.volume(set.path(index), None, None, None);
    let mapped: Vec<_> = (0..set.volumes.len()).map(|at| add(at).unwrap()).collect();
    if forgotten {
        assert!(!has_looked(&extraction));
        for (index, headers) in header_ranges(&set.volumes).iter().enumerate() {
            for range in headers {
                let len = (range.end - range.start) as usize;
                set.write(&mapped, &[(index, range.start, len)]);
            }
        }
    }
    assert!(has_looked(&extraction));
    (extraction, mapped)
}

fn check_writes_land_during_a_look(version: ArchiveVersion, password: Option<&[u8]>) {
    for forgotten in [false, true] {
        let case = format!("{version:?}, forgotten {forgotten}");
        let set = set_with_a_file_in_place("mapped-look", version, password, forgotten);
        let done = set.out().join("done.bin");
        let found = files::mark(&done).unwrap();
        let (first, out) = (set.volumes[0].clone(), set.out());

        let (extraction, mapped) = restart_over_a_file_in_place(&set, forgotten, move |during| {
            assert_eq!(during.status().state, SetState::Waiting);
            let volume = during.handle(VolumeId::from_index(0));
            volume.write_at(0, &first).unwrap();
            assert!(out.join("first.bin").exists());
            assert!(during.status().held > 0);
            assert!(read_back(&volume, first.len()) == first);
        });

        assert_eq!(extraction.status().held, 0, "{case}");
        set.write_unreceived(&mapped, &pieces(&set.volumes, 700));
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
        assert_eq!(files::mark(&done).unwrap(), found, "{case}");
        assert_eq!(tree(&set.out()), set.expected(), "{case}");
        extraction.close(false).unwrap();
        assert_nothing_left(&set, &case);
    }
}

#[test]
fn writes_land_while_a_restart_reads_a_file_it_found_in_place() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        check_writes_land_during_a_look(version, None);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_writes_land_while_a_restart_reads_a_file_it_found_in_place() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        check_writes_land_during_a_look(version, Some(PASSWORD));
    }
}

#[test]
fn what_is_written_while_a_file_in_place_turns_out_to_be_another_is_kept() {
    for forgotten in [false, true] {
        let version = ArchiveVersion::Rar50;
        let set = set_with_a_file_in_place("mapped-look-other", version, None, forgotten);
        let done = set.out().join("done.bin");
        fs::write(&done, contents(9000, 9)).unwrap();
        let volumes = set.volumes.clone();

        let (extraction, mapped) = restart_over_a_file_in_place(&set, forgotten, move |during| {
            // Those not added yet have nothing to be written to.
            let added = during.shared.lock().volumes.len();
            for (index, bytes) in volumes.iter().enumerate().take(added) {
                let volume = during.handle(VolumeId::from_index(index));
                volume.write_at(0, bytes).unwrap();
            }
        });
        set.write_unreceived(&mapped, &pieces(&set.volumes, 700));

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Failed, "{forgotten}: {status:?}");
        assert_eq!(status.held, 0, "{forgotten}");
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            assert!(read_back(volume, bytes.len()) == *bytes, "{forgotten}");
        }
        assert_eq!(fs::read(&done).unwrap(), contents(9000, 9));
        extraction.close(true).unwrap();
        assert_nothing_left(&set, "another file");
    }
}

#[test]
fn a_set_finished_while_a_file_in_place_is_read_completes_once_it_has_been() {
    let volumes = rar5_set();
    let set = Set::new("mapped-look-finish", volumes.clone(), names(&volumes));
    {
        let (extraction, mapped) = set.open();
        extraction.finish().unwrap();
        set.write(&mapped, &pieces(&volumes, 700));
        assert_eq!(extraction.status().state, SetState::Complete);
        // Never closed, so its journals are still there.
    }

    let extraction = set.extraction();
    for index in 0..volumes.len() {
        if index + 1 == volumes.len() {
            during_look(&extraction, |during| {
                assert_eq!(during.finish().unwrap().state, SetState::Waiting);
            });
        }
        let added = extraction.volume(set.path(index), None, None, None);
        added.unwrap();
    }
    assert!(has_looked(&extraction));

    assert_eq!(extraction.status().state, SetState::Complete);
    extraction.close(false).unwrap();
    assert_nothing_left(&set, "finished");
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn a_position_corrected_while_a_file_in_place_is_read_leaves_it_there() {
    let version = ArchiveVersion::Rar40;
    let (volumes, names) = misnamed_volumes(version, |builder| builder);
    let [bodies, tails] = end_blocks_last(&volumes, 130, 1);
    let set = Set::new("mapped-look-misnamed", volumes.clone(), names);
    let before_ends: Vec<u64> = {
        let (extraction, mapped) = set.open();
        extraction.finish().unwrap();
        set.write(&mapped, &bodies);
        extraction.status();
        let lens = (0..mapped.len()).map(|at| set.journal_len(at)).collect();
        set.write(&mapped, &tails);
        assert_eq!(extraction.status().state, SetState::Complete);
        lens
    };
    forget_records(&set, &before_ends);
    let big = set.out().join("big.bin");
    let found = files::mark(&big).unwrap();

    let extraction = set.extraction();
    let corrections = tails.clone();
    let bytes = volumes.clone();
    during_look(&extraction, move |during| {
        let added = during.shared.lock().volumes.len();
        for (index, start, len) in corrections.into_iter().filter(|tail| tail.0 < added) {
            let volume = during.handle(VolumeId::from_index(index));
            let tail = &bytes[index][start as usize..][..len];
            volume.write_at(start, tail).unwrap();
        }
    });
    let add = |index| extraction.volume(set.path(index), None, None, None);
    let mapped: Vec<_> = (0..volumes.len()).map(|at| add(at).unwrap()).collect();
    assert!(has_looked(&extraction));
    set.write_unreceived(&mapped, &pieces(&volumes, 700));

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(files::mark(&big).unwrap(), found);
    assert_eq!(tree(&set.out()), set.expected());
}

fn check_writers_racing_a_look(password: Option<&[u8]>) {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        for threads in [1, 2, 8] {
            for (seed, forgotten) in (0..6).flat_map(|seed| [(seed, false), (seed, true)]) {
                let case =
                    format!("{version:?}, {threads} threads, seed {seed}, forgotten {forgotten}");
                let set =
                    set_with_a_file_in_place("mapped-look-race", version, password, forgotten);
                let found = files::mark(&set.out().join("done.bin")).unwrap();
                let extraction = set.extraction();
                let order = shuffled((0..set.volumes.len()).collect(), seed);
                std::thread::scope(|scope| {
                    for thread in 0..threads {
                        let mine = order.iter().skip(thread).step_by(threads);
                        let (extraction, set) = (&extraction, &set);
                        scope.spawn(move || {
                            for &index in mine {
                                let volume = extraction.volume(set.path(index), None, None, None);
                                let volume = volume.unwrap();
                                let all = pieces(&set.volumes[index..=index], 97);
                                for (_, start, len) in shuffled(all, seed + 1) {
                                    let bytes = &set.volumes[index][start as usize..][..len];
                                    volume.write_at(start, bytes).unwrap();
                                }
                            }
                        });
                    }
                });

                let status = extraction.finish().unwrap();
                assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
                assert_eq!(status.held, 0, "{case}");
                let done = files::mark(&set.out().join("done.bin")).unwrap();
                assert_eq!(done, found, "{case}");
                assert_eq!(tree(&set.out()), set.expected(), "{case}");
            }
        }
    }
}

#[test]
fn writers_racing_a_restart_over_a_file_in_place_give_identical_outputs() {
    check_writers_racing_a_look(None);
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_writers_racing_a_restart_over_a_file_in_place_give_identical_outputs() {
    check_writers_racing_a_look(Some(PASSWORD));
}

#[test]
fn closing_with_remove_while_a_file_in_place_is_read_leaves_only_that() {
    let set = set_with_a_file_in_place("mapped-look-close", ArchiveVersion::Rar50, None, false);
    let extraction = set.extraction();
    during_look(&extraction, |during| during.close(true).unwrap());

    for index in 0..set.volumes.len() {
        let _ = extraction.volume(set.path(index), None, None, None);
    }

    assert!(has_looked(&extraction));
    extraction.status();
    assert_nothing_left(&set, "closed");
    let left: Vec<_> = tree(&set.out()).into_keys().collect();
    assert_eq!(left, [PathBuf::from("done.bin"), PathBuf::from("last.bin")]);
}

#[cfg(feature = "encryption")]
#[test]
fn a_volume_read_without_its_password_leaves_a_file_being_read_in_place() {
    // Its checksum is of its contents alone, so the file needs no password.
    let version = ArchiveVersion::Rar40;
    let mut set = set_with_a_file_in_place("mapped-look-locked", version, Some(PASSWORD), false);
    set.password = None;

    let (extraction, _mapped) = restart_over_a_file_in_place(&set, false, |during| {
        let added = during.shared.lock().volumes.len();
        for index in 0..added {
            let _ = read_back(&during.handle(VolumeId::from_index(index)), 3000);
        }
    });

    let mut members = extraction.status().members.into_iter();
    let done = members.find(|member| member.member.name == b"done.bin");
    let done = done.unwrap();
    let path = set.out().join("done.bin");
    assert_eq!(done.state, MemberState::Verified(Some(path)));
    let events = extraction.events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            MappedEvent::MemberFailed { member, .. } if *member == done.member.id
        )),
        "{events:?}"
    );
}

#[cfg(feature = "encryption")]
#[test]
fn a_write_that_began_before_a_file_in_place_was_found_makes_no_output() {
    let version = ArchiveVersion::Rar40;
    let set = set_with_a_file_in_place("mapped-look-begun", version, Some(PASSWORD), true);
    let extraction = &set.extraction();
    let add = |index| extraction.volume(set.path(index), None, None, None);
    let mapped: Vec<_> = (0..set.volumes.len()).map(|at| add(at).unwrap()).collect();
    let headers = header_ranges(&set.volumes);
    let write = |index: usize, range: &Range<u64>| {
        let bytes = &set.volumes[index][range.start as usize..range.end as usize];
        mapped[index].write_at(range.start, bytes).unwrap();
    };
    let (last, before) = headers.split_last().unwrap();
    for (index, ranges) in before.iter().enumerate() {
        ranges.iter().for_each(|range| write(index, range));
    }
    let data = headers[1][0].end..headers[1][0].end + 160;
    let (found, wait_for_found) = std::sync::mpsc::channel();
    let (wrote, wait_for_wrote) = std::sync::mpsc::channel();
    during_look(extraction, move |_| {
        found.send(()).unwrap();
        wait_for_wrote.recv().unwrap();
    });
    std::thread::scope(|scope| {
        // Stops the write between finding where its bytes go and opening an output for them.
        let ciphers = extraction.shared.ciphers.lock().unwrap();
        let writer = scope.spawn(|| write(1, &data));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let finder = scope.spawn(|| last.iter().for_each(|range| write(before.len(), range)));
        wait_for_found
            .recv_timeout(std::time::Duration::from_secs(60))
            .unwrap();
        drop(ciphers);
        writer.join().unwrap();
        wrote.send(()).unwrap();
        finder.join().unwrap();
    });

    set.write(&mapped, &pieces(&set.volumes, 700));
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(tree(&set.out()), set.expected());
    extraction.close(false).unwrap();
    assert_nothing_left(&set, "begun");
}

fn escaping_set(version: ArchiveVersion) -> Set {
    let member = [("xx/escape.bin", contents(5000, 5))];
    let mut volumes = build(version, &member, 1 << 20, |builder| builder);
    let volume = &mut volumes[0];
    let mut map = VolumeMap::default();
    let id = map.add_volume(None);
    map.offer(id, 0, volume);
    let member = &map.members()[0];
    let at = member.id.header_offset() as usize;
    let data = member.parts[0].volume_offset as usize;
    let name = (at..data)
        .find(|&pos| volume[pos..].starts_with(b"xx/") || volume[pos..].starts_with(b"xx\\"))
        .unwrap();
    volume[name..name + 2].copy_from_slice(b"..");
    if version == ArchiveVersion::Rar50 {
        let crc = crc32(&volume[at + 4..data]);
        volume[at..at + 4].copy_from_slice(&crc.to_le_bytes());
    } else {
        let crc = crc32(&volume[at + 2..data]) as u16;
        volume[at..at + 2].copy_from_slice(&crc.to_le_bytes());
    }
    Set::new("mapped-escaping", volumes, vec!["set.rar".into()])
}

#[test]
fn a_member_named_out_of_the_output_directory_lands_inside_it_as_extractall_puts_it() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let set = escaping_set(version);
        let (extraction, mapped) = set.open();
        set.write(&mapped, &pieces(&set.volumes, 700));

        let status = extraction.finish().unwrap();

        assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
        assert_eq!(status.members[0].member.name, b"../escape.bin");
        let extracted = tree(&set.out());
        assert_eq!(extracted, set.expected(), "{version:?}");
        assert_eq!(
            extracted.into_keys().collect::<Vec<_>>(),
            [PathBuf::from("escape.bin")]
        );
        assert!(!set.root.join("escape.bin").exists(), "{version:?}");
    }
}

#[test]
fn a_member_never_replaces_what_is_already_in_its_place() {
    let volumes = rar5_set();
    for taken_by in ["a file", "a file as long", "a directory"] {
        let set = Set::new("mapped-place-taken", volumes.clone(), names(&volumes));
        let taken = set.out().join("three.bin");
        fs::create_dir_all(set.out()).unwrap();
        match taken_by {
            "a file" => fs::write(&taken, b"mine").unwrap(),
            "a file as long" => fs::write(&taken, contents(9000, 9)).unwrap(),
            _ => {
                fs::create_dir(&taken).unwrap();
                fs::write(taken.join("mine"), b"mine").unwrap();
            }
        }
        let before = tree(&set.out());
        let (extraction, mapped) = set.open();

        set.write(&mapped, &pieces(&volumes, 700));

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Failed, "{taken_by}: {status:?}");
        let events = extraction.events();
        assert!(
            events.iter().any(|event| matches!(
                event,
                MappedEvent::MemberFailed { reason: MemberFailure::Output(Error::Io(error)), .. }
                    if error.kind == io::ErrorKind::AlreadyExists
            )),
            "{taken_by}: {events:?}"
        );
        let mut extracted = tree(&set.out());
        let mut expected = set.expected();
        extracted.retain(|path, _| !before.contains_key(path));
        expected.remove(Path::new("three.bin"));
        // Only a complete set's directories get their times.
        for tree in [&mut extracted, &mut expected] {
            assert!(tree.remove(Path::new("dir")).is_some());
        }
        assert_eq!(extracted, expected, "{taken_by}");
        for (path, entry) in &before {
            assert_eq!(tree(&set.out()).get(path), Some(entry), "{taken_by}");
        }

        let archives: Vec<_> = volumes
            .iter()
            .map(|volume| crate::ArchiveReader::read_owned(volume.clone()).unwrap())
            .collect();
        let options = crate::ExtractDirOptions::default();
        assert!(crate::extract_volumes_to_dir(&archives, set.out(), &options).is_err());
    }
}

#[test]
fn a_restarted_member_with_a_blake2sp_checksum_is_verified_by_reading_it_back() {
    let member = [("only.bin", contents(20_000, 6))];
    let volumes = build(ArchiveVersion::Rar50, &member, 6000, |builder| {
        builder.blake2sp(true)
    });
    let order = shuffled(pieces(&volumes, 700), 5);
    let (first, second) = order.split_at(order.len() / 2);
    for damage in [false, true] {
        let set = Set::new("mapped-restart-blake", volumes.clone(), names(&volumes));
        {
            let (extraction, mapped) = set.open();
            set.write(&mapped, first);
            extraction.close(false).unwrap();
        }
        let (extraction, mapped) = set.open();
        if damage {
            // Past what the restart checked piece by piece, so only the whole checksum tells.
            let output = extraction.shared.lock().outputs.first_written();
            let file = File::options().write(true).open(output.0).unwrap();
            write_all_at(&file, &[!member[0].1[output.1 as usize]], output.1).unwrap();
        }
        set.write_unreceived(&mapped, first);
        set.write(&mapped, second);

        let status = extraction.finish().unwrap();
        let checksum = &status.members[0].member.checksum;
        assert!(matches!(checksum, Some(MemberChecksum::Blake2sp(_))));
        let state = match damage {
            false => SetState::Complete,
            true => SetState::NeedsRepair,
        };
        assert_eq!(status.state, state, "{damage}: {status:?}");
        if !damage {
            assert_eq!(tree(&set.out()), set.expected());
        }
    }
}

fn check_a_finished_member_sent_again(version: ArchiveVersion, password: Option<&[u8]>) {
    let set = set_with_a_file_in_place("mapped-sent-again", version, password, true);
    let done = set.out().join("done.bin");
    let found = files::mark(&done).unwrap();
    let (extraction, mapped) = set.open();

    set.write(&mapped, &all_but_the_end(&set.volumes, 700));

    assert_eq!(files::mark(&done).unwrap(), found, "{version:?}");
    assert_reads_back_all_but_the_end(&set.volumes, &mapped, &format!("{version:?}"));
    let mut verified = Vec::new();
    for event in extraction.events() {
        match event {
            MappedEvent::MemberVerified { path, .. } => verified.push(path),
            event => panic!("{version:?}: {event:?}"),
        }
    }
    verified.sort();
    // `last.bin` ends in the volume it starts in, so it was found before any of it was sent.
    let expected = ["done.bin", "first.bin"].map(|name| set.out().join(name));
    assert_eq!(verified, expected, "{version:?}");

    set.write(&mapped, &pieces(&set.volumes, 700));
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{version:?}: {status:?}");
    assert_eq!(tree(&set.out()), set.expected(), "{version:?}");
    extraction.close(false).unwrap();
    assert_nothing_left(&set, "sent again");
}

#[test]
fn a_finished_member_sent_again_after_a_crash_stays_in_place() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        check_a_finished_member_sent_again(version, None);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_finished_encrypted_member_sent_again_after_a_crash_stays_in_place() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        check_a_finished_member_sent_again(version, Some(PASSWORD));
    }
}

fn send_again(
    set: &Set,
    during: impl FnOnce(&MappedExtraction) + Send + 'static,
) -> (MappedExtraction, Vec<MappedVolume>) {
    // The one other file that would be read.
    fs::remove_file(set.out().join("last.bin")).unwrap();
    let (extraction, mapped) = set.open();
    during_look(&extraction, |extraction| {
        let mut members = extraction.status().members.into_iter();
        let done = members.find(|member| member.member.name == b"done.bin");
        assert_eq!(done.unwrap().written, 9000);
        during(extraction);
    });
    for (index, start, len) in pieces(&set.volumes, 700) {
        let bytes = &set.volumes[index][start as usize..][..len];
        // Refused once it is closed.
        let _ = mapped[index].write_at(start, bytes);
    }
    assert!(has_looked(&extraction));
    (extraction, mapped)
}

#[test]
fn damage_sent_while_a_finished_member_is_found_in_place_is_not_taken_for_it() {
    let version = ArchiveVersion::Rar50;
    let set = set_with_a_file_in_place("mapped-sent-damaged", version, None, true);
    let done = set.out().join("done.bin");
    let found = files::mark(&done).unwrap();
    let at = 1000;
    let good = set.volumes[1][at..at + 50].to_vec();
    let bad: Vec<u8> = good.iter().map(|byte| !byte).collect();

    let (extraction, mapped) = send_again(&set, move |during| {
        assert_eq!(during.status().state, SetState::Waiting);
        let volume = during.handle(VolumeId::from_index(1));
        volume.write_at(at as u64, &bad).unwrap();
    });

    assert_eq!(extraction.status().state, SetState::NeedsRepair);
    mapped[1].write_at(at as u64, &good).unwrap();
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(files::mark(&done).unwrap(), found);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn closing_with_remove_while_a_finished_member_is_found_in_place_leaves_only_that() {
    let version = ArchiveVersion::Rar50;
    let set = set_with_a_file_in_place("mapped-sent-close", version, None, true);
    let done = set.out().join("done.bin");
    let found = files::mark(&done).unwrap();

    let (extraction, _) = send_again(&set, |during| during.close(true).unwrap());

    extraction.status();
    assert_nothing_left(&set, "closed");
    assert_eq!(files::mark(&done).unwrap(), found);
}

#[test]
fn a_member_is_not_taken_for_an_earlier_one_of_its_name() {
    let data = contents(9000, 4);
    let members = [("same.bin", data.clone()), ("same.bin", data.clone())];
    let volumes = build(ArchiveVersion::Rar50, &members, 4000, |builder| {
        builder.allow_duplicate_names(true)
    });
    let set = Set::new("mapped-same-member", volumes.clone(), names(&volumes));
    let (extraction, mapped) = set.open();

    set.write(&mapped, &pieces(&volumes, 700));

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Failed, "{status:?}");
    let states: Vec<_> = status
        .members
        .into_iter()
        .map(|member| member.state)
        .collect();
    let path = set.out().join("same.bin");
    let first = MemberState::Verified(Some(path.clone()));
    assert_eq!(states, [first, MemberState::Failed]);
    assert_eq!(fs::read(&path).unwrap(), data);
    let archives: Vec<_> = volumes
        .iter()
        .map(|volume| crate::ArchiveReader::read_owned(volume.clone()).unwrap())
        .collect();
    let options = crate::ExtractDirOptions::default();
    let refused = crate::extract_volumes_to_dir(&archives, set.root.join("expected"), &options);
    assert!(refused.is_err());
}

fn rar2_archive(pad: &[u8]) -> Vec<u8> {
    let volumes = build(ArchiveVersion::Rar20, &members(), 1 << 20, |builder| {
        builder
    });
    assert_eq!(volumes.len(), 1);
    [&volumes[0][..], pad].concat()
}

fn member_headers(volume: &[u8]) -> Vec<usize> {
    let mut map = VolumeMap::of_any_member();
    let id = map.add_volume(None);
    map.offer(id, 0, volume);
    let members = map.members();
    let headers = members.iter().map(|member| member.id.header_offset());
    headers.map(|header| header as usize).collect()
}

fn needs_within(extraction: &MappedExtraction, volumes: &[Vec<u8>]) -> bool {
    let needed = extraction.status().needed;
    needed
        .iter()
        .all(|(id, range)| range.end <= volumes[id.index()].len() as u64)
}

#[test]
fn zeros_after_an_archive_without_an_end_block_are_its_end() {
    for zeros in [1, 2, 3, 4, 5, 6, 7, 8, 40, 5000, 200_000] {
        let bytes = rar2_archive(&vec![0; zeros]);
        let len = bytes.len();
        for (sized, piece) in [(true, len), (true, 997), (false, len), (false, 997)] {
            let case = format!("{zeros} zeros, sized {sized}, pieces of {piece}");
            let set = Set::new(
                "mapped-zero-tail",
                vec![bytes.clone()],
                vec!["a.rar".into()],
            );
            let (extraction, mapped) = set.open_sized(sized);
            for &piece in &shuffled(pieces(&set.volumes, piece), zeros as u64) {
                assert!(!sized || needs_within(&extraction, &set.volumes), "{case}");
                set.write(&mapped, &[piece]);
                let status = extraction.status();
                assert_ne!(status.state, SetState::NeedsRepair, "{case}");
                assert_eq!(status.stop, None, "{case}");
            }
            assert_eq!(extraction.status().state, SetState::Waiting, "{case}");
            assert_eq!(extraction.status().needed.is_empty(), sized, "{case}");

            let status = extraction.finish().unwrap();

            assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
            assert!(extraction
                .events()
                .iter()
                .all(|event| matches!(event, MappedEvent::MemberVerified { .. })));
        }
    }
}

#[test]
fn a_size_given_after_the_zeros_that_end_an_archive_leaves_nothing_needed() {
    let bytes = rar2_archive(&[0; 40]);
    let set = Set::new(
        "mapped-zero-size",
        vec![bytes.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &bytes).unwrap();
    assert!(!extraction.status().needed.is_empty());

    mapped[0].set_size(bytes.len() as u64).unwrap();

    assert_eq!(extraction.status().needed, []);
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
}

#[test]
fn a_zero_tail_that_has_not_all_come_is_waited_for() {
    let bytes = rar2_archive(&[0; 5000]);
    let hole = bytes.len() - 2000..bytes.len() - 1000;
    for finish in [false, true] {
        let set = Set::new(
            "mapped-zero-hole",
            vec![bytes.clone()],
            vec!["a.rar".into()],
        );
        let (extraction, mapped) = set.open_sized(true);
        mapped[0].write_at(0, &bytes[..hole.start]).unwrap();
        mapped[0]
            .write_at(hole.end as u64, &bytes[hole.end..])
            .unwrap();
        let status = extraction.status();
        assert_eq!(status.state, SetState::Waiting);
        let missing = hole.start as u64..hole.end as u64;
        assert_eq!(status.needed, [(mapped[0].id(), missing)]);
        if finish {
            let status = extraction.finish().unwrap();
            assert_eq!(status.state, SetState::NeedsRepair);
        }

        mapped[0]
            .write_at(hole.start as u64, &bytes[hole.clone()])
            .unwrap();

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{finish}");
    }
}

#[test]
fn a_zero_tail_with_another_byte_in_it_needs_repair_until_it_is_zero() {
    let good = rar2_archive(&vec![0; 100_000]);
    let start = good.len() - 100_000;
    for at in [7, 8, 39, 5000, 70_000, 99_999] {
        for (sized, piece) in [(true, good.len()), (true, 997), (false, 997)] {
            let case = format!("byte {at}, sized {sized}, pieces of {piece}");
            let mut bad = good.clone();
            bad[start + at] = 1;
            let set = Set::new("mapped-zero-byte", vec![bad], vec!["a.rar".into()]);
            let (extraction, mapped) = set.open_sized(sized);
            set.write(&mapped, &shuffled(pieces(&set.volumes, piece), at as u64));
            for status in [extraction.status(), extraction.finish().unwrap()] {
                assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
                let stop = StopReason::HeaderChecksum {
                    volume: mapped[0].id(),
                    offset: start as u64,
                };
                assert_eq!(status.stop, Some(stop), "{case}");
            }

            mapped[0].write_at((start + at) as u64, &[0]).unwrap();

            let status = extraction.status();
            assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
        }
    }
}

#[test]
fn zeros_where_a_header_was_are_read_again_once_it_is_repaired() {
    let good = rar2_archive(&[0; 40]);
    let header = *member_headers(&good).last().unwrap();
    for sized in [false, true] {
        let mut lost = good.clone();
        lost[header..].fill(0);
        let set = Set::new("mapped-zero-header", vec![lost], vec!["a.rar".into()]);
        let extraction = set.extraction_with(|options| options.keep_journals = true);
        let size = sized.then_some(good.len() as u64 + 1);
        let volume = extraction.volume(set.path(0), None, size, None).unwrap();
        set.write(std::slice::from_ref(&volume), &pieces(&set.volumes, 997));
        assert_eq!(extraction.status().state, SetState::Waiting);

        for at in (header..good.len()).rev() {
            volume.write_at(at as u64, &good[at..at + 1]).unwrap();
        }
        volume.write_at(good.len() as u64, &[0]).unwrap();

        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(status.members.len(), members().len());
    }
}

#[test]
fn zero_tails_do_not_end_a_set_whose_member_goes_on() {
    let volumes: Vec<Vec<u8>> = build(ArchiveVersion::Rar20, &members(), 4000, |builder| builder)
        .into_iter()
        .zip([3, 40, 7, 1].into_iter().cycle())
        .map(|(volume, zeros)| [&volume[..], &vec![0; zeros]].concat())
        .collect();
    assert!(volumes.len() > 2);
    let last = volumes.len() - 1;
    for sized in [false, true] {
        let set = Set::new("mapped-zero-set", volumes.clone(), old_names(&volumes));
        let (extraction, mapped) = set.open_sized(sized);
        let (late, first): (Vec<_>, Vec<_>) = shuffled(pieces(&volumes, 700), 3)
            .into_iter()
            .partition(|&(volume, ..)| volume == last);
        set.write(&mapped, &first);
        let status = extraction.status();
        assert_eq!(status.state, SetState::Waiting, "{status:?}");
        if sized {
            assert!(status.needed.iter().all(|&(id, _)| id == mapped[last].id()));
        }
        let status = extraction.finish().unwrap();
        assert_eq!(status.state, SetState::NeedsRepair, "{status:?}");

        set.write(&mapped, &late);

        let status = extraction.status();
        assert_eq!(status.state, SetState::Complete, "{status:?}");
        assert_eq!(tree(&set.out()), set.expected());
    }
}

#[test]
fn an_end_block_lost_to_zeros_is_to_be_repaired() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar40] {
        let volumes = build(version, &members(), 4000, |builder| builder);
        let names = old_names(&volumes);
        for lost in 0..volumes.len() {
            for sized in [false, true] {
                let case = format!("{version:?}, volume {lost}, sized {sized}");
                let end = end_block(&volumes[lost]);
                let mut damaged = volumes.clone();
                damaged[lost][end.start as usize..].fill(0);
                let set = Set::new("mapped-zero-end", damaged, names.clone());
                let (extraction, mapped) = set.open_sized(sized);
                // The damaged volume comes first, when no other has shown an end block.
                mapped[lost].write_at(0, &set.volumes[lost]).unwrap();
                for index in (0..volumes.len()).filter(|&index| index != lost) {
                    mapped[index].write_at(0, &volumes[index]).unwrap();
                }
                for status in [extraction.status(), extraction.finish().unwrap()] {
                    assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
                    let stop = StopReason::HeaderChecksum {
                        volume: mapped[lost].id(),
                        offset: end.start,
                    };
                    assert_eq!(status.stop, Some(stop), "{case}");
                }

                mapped[lost]
                    .write_at(end.start, &volumes[lost][end.start as usize..])
                    .unwrap();

                let status = extraction.status();
                assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
            }
        }
    }
}

#[test]
fn a_compressed_archive_that_ends_in_zeros_is_extracted() {
    for zeros in [3, 40, 5000] {
        for sized in [false, true] {
            let case = format!("{zeros} zeros, sized {sized}");
            let volumes = build(
                ArchiveVersion::Rar20,
                &mixed_members(),
                1 << 20,
                |builder| builder.store(false).volume_size(None),
            );
            let bytes = [&volumes[0][..], &vec![0; zeros]].concat();
            let set = Set::new("mapped-zero-rest", vec![bytes], vec!["a.rar".into()]);
            let (extraction, mapped) = set.open_sized(sized);
            set.write(&mapped, &shuffled(pieces(&set.volumes, 997), 5));
            let status = extraction.finish().unwrap();
            assert_eq!(status.state, SetState::Stopped, "{case}: {status:?}");
            extraction.extract_rest().unwrap();
            assert_eq!(extraction.status().state, SetState::Complete, "{case}");
            assert_eq!(tree(&set.out()), set.expected(), "{case}");
        }
    }
}

#[test]
fn a_byte_far_into_the_zeros_past_a_stop_is_read_again_once_repaired() {
    let volumes = build(
        ArchiveVersion::Rar20,
        &mixed_members(),
        1 << 20,
        |builder| builder.store(false).volume_size(None),
    );
    let good = [&volumes[0][..], &vec![0; 200_000]].concat();
    let at = good.len() - 1000;
    let mut bad = good.clone();
    bad[at] = 1;
    let set = Set::new(
        "mapped-zero-rest-byte",
        vec![bad.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &bad).unwrap();
    extraction.finish().unwrap();
    assert!(extraction.extract_rest().is_err());

    mapped[0].write_at(at as u64, &[0]).unwrap();

    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
}

fn assert_zeros_are_a_lost_end_block(case: &str, volume: &[u8]) {
    let end = end_block(volume).start;
    let mut lost = volume.to_vec();
    lost[end as usize..].fill(0);
    let set = Set::new("mapped-zero-lone", vec![lost.clone()], vec!["a.rar".into()]);
    let (extraction, mapped) = set.open_sized(true);
    mapped[0].write_at(0, &lost).unwrap();
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");

    mapped[0].write_at(end, &volume[end as usize..]).unwrap();

    let status = extraction.status();
    assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
}

fn rewrite_header(volume: &mut [u8], at: usize, change: impl FnOnce(&mut [u8])) {
    let size = u16::from_le_bytes([volume[at + 5], volume[at + 6]]);
    let header = &mut volume[at..at + usize::from(size)];
    change(header);
    let crc = crc32(&header[2..]) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn zeros_after_a_lone_archive_that_shows_it_has_end_blocks_are_a_lost_one() {
    // Each of RAR 3 shows it in one way, as it gives a stored member version 20.
    let build = |times: Option<Vec<u8>>, comment: Option<&[u8]>, version| {
        let builder = Builder::new(ArchiveVersion::Rar40).store(true);
        let mut builder = builder.comment(comment.map(<[u8]>::to_vec));
        let time = crate::Timestamp::from_unix_seconds(1_600_000_000);
        builder
            .add_bytes(b"one.bin".to_vec(), contents(3000, 1), Some(time), None)
            .unwrap();
        builder
            .set_legacy_extended_times(b"one.bin", times)
            .unwrap();
        let mut volume = builder.to_bytes().unwrap();
        let member = member_headers(&volume)[0];
        rewrite_header(&mut volume, member, |header| header[24] = version);
        volume
    };
    assert_zeros_are_a_lost_end_block("extended times", &build(Some(vec![0, 0x80]), None, 20));
    assert_zeros_are_a_lost_end_block("comment", &build(None, Some(b"note"), 20));
    assert_zeros_are_a_lost_end_block("version", &build(None, None, 29));
    let mut part_style = build(None, None, 20);
    rewrite_header(&mut part_style, 7, |header| header[3] |= 0x10);
    assert_zeros_are_a_lost_end_block("part-style names", &part_style);

    let rar5 = self::build(ArchiveVersion::Rar50, &members(), 1 << 20, |builder| {
        builder
    })
    .remove(0);
    assert_zeros_are_a_lost_end_block("RAR 5", &rar5);

    // Nothing else tells it from RAR 2, which has no end block to lose.
    let mut plain = build(None, None, 20);
    let end = end_block(&plain).start as usize;
    plain[end..].fill(0);
    let set = Set::new(
        "mapped-zero-plain",
        vec![plain.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open_sized(true);
    mapped[0].write_at(0, &plain).unwrap();
    assert_eq!(extraction.finish().unwrap().state, SetState::Complete);
}

#[test]
fn a_byte_written_over_zeros_already_read_is_not_missed() {
    let good = rar2_archive(&vec![0; 200_000]);
    let start = good.len() - 200_000;
    for at in [0, 3, 7, 5000, 100_000, 199_999] {
        for sized in [false, true] {
            let case = format!("byte {at}, sized {sized}");
            let set = Set::new("mapped-zero-over", vec![good.clone()], vec!["a.rar".into()]);
            let (extraction, mapped) = set.open_sized(sized);
            mapped[0].write_at(0, &good).unwrap();

            mapped[0].write_at((start + at) as u64, &[1]).unwrap();

            let status = extraction.finish().unwrap();
            assert_eq!(status.state, SetState::NeedsRepair, "{case}: {status:?}");
            mapped[0].write_at((start + at) as u64, &[0]).unwrap();
            let status = extraction.status();
            assert_eq!(status.state, SetState::Complete, "{case}: {status:?}");
        }
    }
}

#[test]
fn a_header_repaired_while_the_one_before_it_is_is_not_taken_for_zeros() {
    let members = [
        ("one.bin", contents(3000, 1)),
        ("two.bin", contents(90_000, 2)),
        ("three.bin", contents(9000, 3)),
    ];
    let good = build(ArchiveVersion::Rar20, &members, 1 << 20, |builder| builder).remove(0);
    let headers = member_headers(&good);
    let (two, three) = (headers[1], headers[2]);
    let mut zeroed = good.clone();
    zeroed[two..].fill(0);
    let set = Set::new(
        "mapped-zero-race",
        vec![zeroed.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open_sized(true);
    mapped[0].write_at(0, &zeroed).unwrap();
    let (other, bytes) = (Arc::clone(&extraction.shared), good[two..three].to_vec());
    let (volume, (started, writing)) = (mapped[0].clone(), std::sync::mpsc::channel());
    *extraction.shared.during_write.lock().unwrap() = Some(Box::new(move || {
        // Once its header has come in part, the map lets go of what it was offered further on.
        let (part, rest) = bytes.split_at(10);
        volume.write_at(two as u64, part).unwrap();
        let rest = rest.to_vec();
        // It ends only after the write it is during, which its copies wait for.
        let writes = std::thread::spawn(move || volume.write_at(two as u64 + 10, &rest).unwrap());
        until("read", || other.lock().map.members().len() > 1);
        started.send(writes).unwrap();
    }));

    mapped[0].write_at(three as u64, &good[three..]).unwrap();
    writing.recv().unwrap().join().unwrap();

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(status.members.len(), members.len());
    for (name, data) in &members {
        assert_eq!(fs::read(set.out().join(name)).unwrap(), *data, "{name}");
    }
}

#[test]
fn a_stray_with_an_end_block_does_not_say_that_the_set_has_them() {
    let mut volumes = build(ArchiveVersion::Rar20, &members(), 4000, |builder| builder);
    for volume in &mut volumes {
        volume.extend_from_slice(&[0; 40]);
    }
    let mut stray = Builder::new(ArchiveVersion::Rar40).store(true);
    stray
        .add_bytes(b"stray.bin".to_vec(), contents(300, 9), None, None)
        .unwrap();
    let stray = stray.to_bytes().unwrap();
    assert!(!end_block(&stray).is_empty());
    let set = Set::new("mapped-zero-stray", volumes.clone(), old_names(&volumes));
    let (extraction, mapped, other) = open_with_stray(&set, volumes.len());
    other.write_at(0, &stray).unwrap();

    for (volume, bytes) in mapped.iter().zip(&volumes) {
        volume.write_at(0, bytes).unwrap();
        assert_eq!(extraction.status().stop, None);
    }

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
    assert_eq!(status.left_out, [(other.id(), LeftOutReason::OtherFormat)]);
}

#[test]
fn a_header_whose_checksum_starts_with_zeros_is_not_taken_for_the_end() {
    let good = rar2_archive(&[]);
    let last = *member_headers(&good).last().unwrap();
    for (zeros, mask) in [(1, 0xff), (2, 0xffff)] {
        // Its time, which nothing here depends on, is what makes the checksum.
        let volume = (0..u32::MAX).find_map(|time| {
            let mut volume = good.clone();
            rewrite_header(&mut volume, last, |header| {
                header[20..24].copy_from_slice(&time.to_le_bytes())
            });
            let crc = u16::from_le_bytes([volume[last], volume[last + 1]]);
            (crc & mask == 0).then_some(volume)
        });
        let volume = volume.unwrap();
        for piece in [volume.len(), 1] {
            let set = Set::new(
                "mapped-zero-crc",
                vec![volume.clone()],
                vec!["a.rar".into()],
            );
            let (extraction, mapped) = set.open();
            set.write(&mapped, &pieces(&set.volumes, piece));
            let status = extraction.finish().unwrap();
            let case = format!("{zeros} zeros, pieces of {piece}: {status:?}");
            assert_eq!(status.state, SetState::Complete, "{case}");
            assert_eq!(status.members.len(), members().len(), "{case}");
        }
    }
}

#[test]
fn a_header_zeroed_past_a_stop_is_read_again_once_repaired() {
    let volumes = build(
        ArchiveVersion::Rar20,
        &mixed_members(),
        1 << 20,
        |builder| builder.store(false),
    );
    let good = [&volumes[0][..], &[0; 40]].concat();
    let header = *member_headers(&good).last().unwrap();
    let mut lost = good.clone();
    lost[header..].fill(0);
    let set = Set::new(
        "mapped-zero-rest-header",
        vec![good.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open();
    mapped[0].write_at(0, &lost).unwrap();
    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Stopped, "{status:?}");

    mapped[0].write_at(header as u64, &good[header..]).unwrap();

    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    assert_eq!(tree(&set.out()), set.expected());
}

#[test]
fn of_two_writes_at_once_into_a_zero_tail_the_newer_is_read() {
    let good = rar2_archive(&vec![0; 200_000]);
    let at = good.len() - 100_000;
    let set = Set::new(
        "mapped-zero-newer",
        vec![good.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open_sized(true);
    mapped[0].write_at(0, &good[..at]).unwrap();
    mapped[0].write_at(at as u64 + 1, &good[at + 1..]).unwrap();
    let volume = mapped[0].clone();
    *extraction.shared.during_write.lock().unwrap() =
        Some(Box::new(move || volume.write_at(at as u64, &[0]).unwrap()));

    mapped[0].write_at(at as u64, &[1]).unwrap();

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
}

#[test]
fn a_zero_written_while_the_header_before_it_comes_is_not_missed() {
    let good = rar2_archive(&vec![0; 200_000]);
    let at = good.len() - 100_000;
    // Its member is empty, so no copy waits for the write this one is during.
    let header = *member_headers(&good).last().unwrap();
    let end = good.len() - 200_000;
    let mut bad = good.clone();
    bad[at] = 1;
    let set = Set::new(
        "mapped-zero-older",
        vec![good.clone()],
        vec!["a.rar".into()],
    );
    let (extraction, mapped) = set.open_sized(true);
    mapped[0].write_at(0, &bad[..header]).unwrap();
    mapped[0].write_at(end as u64, &bad[end..]).unwrap();
    let (volume, bytes) = (mapped[0].clone(), good[header..end].to_vec());
    *extraction.shared.during_write.lock().unwrap() = Some(Box::new(move || {
        volume.write_at(header as u64, &bytes).unwrap();
    }));

    mapped[0].write_at(at as u64, &[0]).unwrap();

    let status = extraction.finish().unwrap();
    assert_eq!(status.state, SetState::Complete, "{status:?}");
}
