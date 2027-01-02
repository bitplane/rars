#![cfg(feature = "write")]

use crate::data::half_noise;
use crate::reading;
use crate::scratch;
use crate::sinks::SyncCapture;

use crate::family_writers::rar15_40::{write_volumes_to, StreamingEntry};
use rars::filename::LegacyNameEncoding;
use rars::rar15_40::{CollectedVolumes, EntrySource};
use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ErrorKind, ExtractedLink,
    ExtractionDecision, ExtractionErrorAction, ExtractionOutcome, FeatureSet, Input, MemberCoding,
    MemberOutcome, MemberSink, MissingPart, Rar50Scratch, ReadCancellation, ReadOptions,
    ReadProgressEvent, RewriteMode, VolumeStart, WriterResources,
};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) type Member = (Vec<u8>, Vec<u8>);

// Sizes that leave some members inside one volume and split others over several.
const SIZES: [usize; 9] = [300, 9_000, 120, 2_500, 40, 14_000, 700, 3_000, 90];

pub(crate) struct Set {
    pub(crate) label: String,
    pub(crate) solid: bool,
    pub(crate) members: Vec<Member>,
    pub(crate) volumes: Vec<Vec<u8>>,
    // The volumes each member lies in.
    pub(crate) spans: Vec<std::ops::Range<usize>>,
}

pub(crate) fn members(sizes: &[usize]) -> Vec<Member> {
    sizes
        .iter()
        .enumerate()
        .map(|(index, &len)| {
            let seed = (index as u32).wrapping_mul(2_654_435_761) | 1;
            (
                format!("m{index}").into_bytes(),
                half_noise(len, seed, b"a set and its volumes "),
            )
        })
        .collect()
}

pub(crate) fn set(version: ArchiveVersion, stored: bool, solid: bool) -> Set {
    // RAR 1.4 volumes hold one member, split across all of them.
    let sizes: &[usize] = match version {
        ArchiveVersion::Rar13 => &[20_000],
        ArchiveVersion::Rar15 if solid => &SIZES[..6],
        _ => &SIZES,
    };
    let set = set_of(version, stored, solid, sizes);
    let count = set.volumes.len();
    assert!(count >= 4, "{}: {count} volumes", set.label);
    set
}

fn set_of(version: ArchiveVersion, stored: bool, solid: bool, sizes: &[usize]) -> Set {
    let lone = version.family() == rars::ArchiveFamily::Rar13;
    let members = members(sizes);
    let volumes = if lone || version.family() == rars::ArchiveFamily::Rar50Plus {
        let mut builder = Builder::new(version)
            .store(stored)
            .solid(solid)
            .volume_size(Some(4096));
        for (name, data) in &members {
            builder
                .add_bytes(name.clone(), data.clone(), None, None)
                .unwrap();
        }
        builder.build_volumes(None).unwrap()
    } else {
        let entries: Vec<_> = members
            .iter()
            .map(|(name, data)| {
                StreamingEntry::new(name.clone(), EntrySource::from_bytes(data.clone()))
                    .with_file_time(0x5a21_3c4d)
                    .with_file_attr(0x20)
                    .with_host_os(2)
            })
            .collect();
        let mut features = FeatureSet::store_only();
        features.solid = solid;
        let coding = if stored {
            MemberCoding::Stored
        } else {
            MemberCoding::Compressed
        };
        let mut sink = CollectedVolumes::new();
        write_volumes_to(
            &entries,
            crate::family_writers::rar15_40::WriterOptions::new(version, features),
            coding,
            4096,
            &mut sink,
            &WriterResources::default(),
            None,
        )
        .unwrap();
        sink.take()
    };
    let mut spans = vec![0..0; members.len()];
    for (volume, bytes) in volumes.iter().enumerate() {
        for member in Archive::open(bytes.clone()).unwrap().members().unwrap() {
            let index = members
                .iter()
                .position(|(name, _)| *name == member.meta.name)
                .unwrap();
            if spans[index].is_empty() {
                spans[index].start = volume;
            }
            spans[index].end = volume + 1;
        }
    }
    Set {
        label: format!("{version:?} stored={stored} solid={solid}"),
        solid,
        members,
        volumes,
        spans,
    }
}

// A set whose first volume ends where its first member does.
fn set_with_a_clean_break(version: ArchiveVersion) -> Set {
    (3_800..4_096)
        .map(|size| set_of(version, true, false, &[size, 3_000, 3_000]))
        .find(|set| set.spans[0] == (0..1) && set.spans[1].start == 1)
        .unwrap_or_else(|| panic!("{version:?}: no size ends the volume"))
}

pub(crate) fn plain_sets() -> Vec<Set> {
    let mut sets = vec![set(ArchiveVersion::Rar13, true, false)];
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        sets.extend([true, false].map(|stored| set(version, stored, false)));
    }
    sets
}

pub(crate) fn solid_sets() -> Vec<Set> {
    [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ]
    .map(|version| set(version, false, true))
    .into()
}

impl Set {
    fn paths(&self, dir: &Path) -> Vec<PathBuf> {
        let first = Archive::open(self.volumes[0].clone()).unwrap();
        let name = match first.volume_naming() {
            rars::volume_name::VolumeNaming::Part => "set.part1.rar",
            rars::volume_name::VolumeNaming::Old => "set.rar",
        };
        (0..self.volumes.len())
            .map(|index| first.volume_path_from(&dir.join(name), index).unwrap())
            .collect()
    }

    pub(crate) fn write(&self, dir: &Path, there: std::ops::Range<usize>) -> Vec<PathBuf> {
        let paths = self.paths(dir);
        for index in there {
            std::fs::write(&paths[index], &self.volumes[index]).unwrap();
        }
        paths
    }

    // The members lying wholly in `volumes`, and those partly there.
    fn within(&self, volumes: std::ops::Range<usize>) -> (Vec<Member>, Vec<Member>) {
        let mut whole = Vec::new();
        let mut cut = Vec::new();
        for (member, span) in self.members.iter().zip(&self.spans) {
            if volumes.start <= span.start && span.end <= volumes.end {
                whole.push(member.clone());
            } else if span.start < volumes.end && volumes.start < span.end {
                cut.push(member.clone());
            }
        }
        (whole, cut)
    }

    // A volume that starts inside a member, with a whole one starting in it or later.
    fn cut_volume(&self) -> usize {
        let found = (1..self.volumes.len()).find(|&volume| {
            self.spans
                .iter()
                .any(|span| span.start < volume && volume < span.end)
                && self.spans.iter().any(|span| span.start >= volume)
        });
        // RAR 1.4's one member runs through every volume.
        found.unwrap_or(1)
    }
}

fn names(members: &[Member]) -> Vec<Vec<u8>> {
    members.iter().map(|(name, _)| name.clone()).collect()
}

fn listed(archive: &Archive<'_>) -> Vec<Vec<u8>> {
    let members = archive.members().unwrap();
    for (index, member) in members.iter().enumerate() {
        assert_eq!(member.index(), index);
    }
    members
        .iter()
        .map(|member| member.meta.name.clone())
        .collect()
}

#[derive(Default)]
struct Collect {
    outputs: Vec<(ArchiveMember, Arc<Mutex<Vec<u8>>>)>,
    finished: Vec<usize>,
    links: Vec<(usize, Vec<u8>)>,
}

impl MemberSink for &mut Collect {
    fn member(&mut self, member: &ArchiveMember) -> rars::Result<ExtractionDecision> {
        let data = Arc::default();
        self.outputs.push((member.clone(), Arc::clone(&data)));
        Ok(ExtractionDecision::Extract(Box::new(SyncCapture(data))))
    }

    fn link(&mut self, member: &ArchiveMember, link: ExtractedLink<'_>) -> rars::Result<()> {
        self.links.push((member.index(), link.target().to_vec()));
        Ok(())
    }

    fn finished(&mut self, member: &ArchiveMember) -> rars::Result<()> {
        self.finished.push(member.index());
        Ok(())
    }
}

impl Collect {
    fn members(&self) -> Vec<Member> {
        self.outputs
            .iter()
            .map(|(member, data)| (member.meta.name.clone(), data.lock().unwrap().clone()))
            .collect()
    }

    // The members finished, which are the only ones to rely on.
    fn verified(&self) -> Vec<Member> {
        self.outputs
            .iter()
            .filter(|(member, _)| self.finished.contains(&member.index()))
            .map(|(member, data)| (member.meta.name.clone(), data.lock().unwrap().clone()))
            .collect()
    }
}

fn extracted(archive: &Archive<'_>) -> rars::Result<Vec<Member>> {
    let mut sink = Collect::default();
    assert_eq!(archive.extract_to(&mut sink)?, ExtractionOutcome::Complete);
    assert_eq!(sink.finished.len(), sink.outputs.len());
    Ok(sink.members())
}

fn converted(archive: &Archive<'_>) -> Vec<Member> {
    let rewrite = archive
        .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
        .unwrap();
    read_each(&Archive::open(rewrite.to_bytes().unwrap()).unwrap())
}

fn read_each(archive: &Archive<'_>) -> Vec<Member> {
    let members = archive.members().unwrap();
    members
        .iter()
        .map(|member| (member.meta.name.clone(), archive.read(member).unwrap()))
        .collect()
}

// With the set's first volumes there, and the one at `there` missing.
fn assert_short(archive: &Archive<'_>, set: &Set, there: usize, case: &str) {
    let (whole, cut) = set.within(0..there);
    let case = format!("{case}, {there} there");
    assert_eq!(
        listed(archive),
        names(&[&whole[..], &cut].concat()),
        "{case}"
    );
    assert_eq!(archive.incomplete_members().unwrap(), [], "{case}");
    // RAR 1.3 to 2.0 headers don't say that a set goes on between members.
    let last = next_volume(&set.volumes[there - 1]);
    let known = last == Some(true) || !cut.is_empty();
    let missing = archive.missing_volume().unwrap();
    assert_eq!(missing, known.then_some(there), "{case}");
    for member in archive.members().unwrap() {
        let goes_on = member.index() >= whole.len();
        assert_eq!(member.meta.is_split_after, goes_on, "{case}");
        let read = archive.read(member);
        match goes_on {
            true => assert!(is_missing(read), "{case}"),
            false => assert!(read.unwrap() == whole[member.index()].1, "{case}"),
        }
    }
}

fn assert_whole(archive: &Archive<'_>, set: &Set, case: &str) {
    assert_eq!(archive.missing_volume().unwrap(), None, "{case}");
    assert_eq!(listed(archive), names(&set.members), "{case}");
    assert_eq!(archive.incomplete_members().unwrap(), [], "{case}");
    for (member, span) in archive.members().unwrap().iter().zip(&set.spans) {
        assert_eq!(member.volume_index(), span.start, "{case}");
    }
    assert_eq!(read_each(archive), set.members, "{case}");
    assert_eq!(extracted(archive).unwrap(), set.members, "{case}");
    archive.test().unwrap();
}

fn next_volume(volume: &[u8]) -> Option<bool> {
    let volume = Archive::open(volume.to_vec()).unwrap();
    if !volume.is_volume() {
        return Some(false);
    }
    if let Some(volume) = volume.as_rar50() {
        return volume.blocks.iter().find_map(|block| match block {
            rars::rar50::Block::End(end) => Some(end.has_next_volume()),
            _ => None,
        });
    }
    volume
        .as_rar15_40()?
        .blocks
        .iter()
        .find_map(|block| match block {
            rars::rar15_40::Block::End(end) => Some(end.has_next_volume()),
            _ => None,
        })
}

fn is_missing<T>(result: rars::Result<T>) -> bool {
    matches!(result, Err(error) if *error.root_cause() == Error::MissingVolume)
}

fn is_unread_solid<T>(result: rars::Result<T>) -> bool {
    matches!(result, Err(error) if *error.root_cause() == Error::SolidVolumesNotRead)
}

pub(crate) fn later(volumes: &[Vec<u8>]) -> Vec<rars::Result<Input>> {
    volumes[1..]
        .iter()
        .map(|bytes| Ok(Input::from(bytes.clone())))
        .collect()
}

#[test]
fn a_set_given_when_opened_is_one_archive() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let case = &set.label;
        let archive = Archive::open(set.volumes.clone()).unwrap();
        assert_whole(&archive, set, case);

        let members = archive.members().unwrap();
        let backwards: Vec<_> = members.iter().rev().chain(members.first()).collect();
        let expected: Vec<_> = backwards
            .iter()
            .map(|member| set.members[member.index()].1.clone())
            .collect();
        assert_eq!(archive.read_many(backwards).unwrap(), expected, "{case}");
        assert_eq!(archive.read_many([]).unwrap(), Vec::<Vec<u8>>::new());

        for (index, (name, data)) in set.members.iter().enumerate() {
            let member = archive.get(name).unwrap().unwrap();
            assert_eq!(member.index(), index, "{case}");
            let mut read = Vec::new();
            archive
                .open_member(member)
                .unwrap()
                .read_to_end(&mut read)
                .unwrap();
            assert!(read == *data, "{case}: {index}");
        }
        assert!(archive.get(b"absent").unwrap().is_none());
    }
}

#[test]
fn a_set_is_found_by_name_from_any_of_its_volumes() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let dir = scratch::case("archive-by-name");
        let paths = set.write(&dir, 0..set.volumes.len());
        for path in [&paths[0], &paths[set.cut_volume()], paths.last().unwrap()] {
            let case = format!("{} from {}", set.label, path.display());
            let archive = Archive::open(path).unwrap();
            assert_whole(&archive, set, &case);
        }
        // A list of one is that file, whose set is still found.
        let archive = Archive::open([&paths[0]]).unwrap();
        assert_whole(&archive, set, &set.label);
        let archive = Archive::open(paths).unwrap();
        assert_whole(&archive, set, &set.label);
    }
}

#[test]
fn a_set_lists_the_volumes_that_have_turned_up_so_far() {
    for set in plain_sets() {
        let dir = scratch::case("archive-late-volumes");
        let paths = set.write(&dir, 0..1);
        let archive = Archive::open(&paths[0]).unwrap();
        assert!(is_missing(archive.test()), "{}", set.label);
        let mut early = Vec::new();
        for there in 1..set.volumes.len() {
            set.write(&dir, there - 1..there);
            assert_short(&archive, &set, there, &set.label);
            early.push(archive.members().unwrap());
        }

        set.write(&dir, 0..set.volumes.len());
        assert_whole(&archive, &set, &set.label);
        // Members of a short list are still the archive's own.
        for member in early.into_iter().flatten() {
            let data = archive.read(member).unwrap();
            assert!(data == set.members[member.index()].1, "{}", set.label);
        }
    }
}

#[test]
fn a_last_volume_whose_member_goes_on_is_listed_once() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let mut damaged = set.volumes[0].clone();
    // The end block: CRC32, size, type, flags, and whether another volume follows.
    let end = damaged.len() - 8;
    assert_eq!(damaged[end + 4..], [3, 5, 4, 1]);
    damaged[end + 7] = 0;
    let crc = rars::crc32::crc32(&damaged[end + 4..]);
    damaged[end..end + 4].copy_from_slice(&crc.to_le_bytes());
    let dir = scratch::case("archive-last-goes-on");
    let paths = set.write(&dir, 1..set.volumes.len());
    std::fs::write(&paths[0], damaged).unwrap();

    let archive = Archive::open(&paths[0]).unwrap();
    let members = archive.members().unwrap();
    assert!(members.last().unwrap().meta.is_split_after);
    assert_eq!(archive.missing_volume().unwrap(), Some(1));
    assert!(is_missing(archive.test()));
    assert!(std::ptr::eq(members, archive.members().unwrap()));
}

#[test]
fn a_set_stays_what_it_was_when_it_was_listed() {
    for set in plain_sets() {
        let there = set.volumes.len() - 1;
        let (whole, _) = set.within(0..there);
        let dir = scratch::case("archive-listed-early");
        let paths = set.write(&dir, 0..there);
        let salvage = ReadOptions::new().salvage(true);
        let archive = Archive::open_with_options(&paths[0], salvage.clone()).unwrap();
        assert_eq!(listed(&archive), names(&whole), "{}", set.label);

        set.write(&dir, there..there + 1);
        assert_eq!(extracted(&archive).unwrap(), whole, "{}", set.label);
        archive.test().unwrap();
        let again = Archive::open_with_options(&paths[0], salvage).unwrap();
        assert_whole(&again, &set, &set.label);
    }
}

#[test]
fn arriving_volumes_follow_the_ones_given() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let given = Archive::open(&set.volumes[..2]).unwrap();
        let arriving = given.arriving(later(&set.volumes[1..]));
        let extracted = extracted(&arriving).unwrap();
        assert_eq!(extracted, set.members, "{}", set.label);
    }
}

#[test]
fn dropping_a_reader_does_not_wait_for_a_volume_that_never_arrives() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let archive = Archive::open(set.volumes[0].clone()).unwrap();
    let split = archive.members().unwrap().last().unwrap();
    assert!(split.meta.is_split_after);
    let (asked, was_asked) = std::sync::mpsc::channel();
    let (sender, volumes) = std::sync::mpsc::channel::<rars::Result<Input>>();
    let never = std::iter::from_fn(move || {
        asked.send(()).unwrap();
        volumes.recv().ok()
    });
    let reader = archive.arriving(never).open_member(split).unwrap();
    was_asked.recv().unwrap();
    let (done, dropped) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(reader);
        done.send(()).unwrap();
    });
    let waited = dropped.recv_timeout(std::time::Duration::from_secs(10));
    drop(sender);
    waited.unwrap();
}

#[test]
fn the_first_volume_alone_misses_no_other() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let case = &set.label;
        let dir = scratch::case("archive-alone");
        let paths = set.write(&dir, 0..1);
        let archive = Archive::open(&paths[0]).unwrap();
        let alone = archive.alone(VolumeStart::Set);
        let (whole, cut) = set.within(0..1);
        assert_eq!(
            listed(&alone),
            names(&[whole.clone(), cut].concat()),
            "{case}"
        );
        let (here, goes_on) = alone.members().unwrap().split_at(whole.len());
        let read: Vec<_> = here
            .iter()
            .map(|member| alone.read(member).unwrap())
            .collect();
        let expected: Vec<_> = whole.iter().map(|(_, data)| data.clone()).collect();
        assert_eq!(read, expected, "{case}");
        assert!(goes_on.iter().all(|member| member.runs_on()), "{case}");

        // Its members are the set's too, and the other way round.
        set.write(&dir, 1..set.volumes.len());
        for member in alone.members().unwrap() {
            assert_eq!(
                archive.read(member).unwrap(),
                set.members[member.index()].1,
                "{case}"
            );
        }
        for member in archive.members().unwrap() {
            let arriving = alone.arriving(later(&set.volumes));
            assert_eq!(
                arriving.read(member).unwrap(),
                set.members[member.index()].1,
                "{case}"
            );
            let span = &set.spans[member.index()];
            assert_eq!(member.runs_on(), span.len() > 1, "{case}");
        }
        if set.volumes.len() > 1 {
            let last = alone.members().unwrap().last().unwrap();
            assert_eq!(is_missing(alone.read(last)), last.runs_on(), "{case}");
        }
    }
}

#[test]
fn a_set_of_one_volume_is_tested_as_a_set() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for damaged in [None, Some(3)] {
            let mut set = set_of(version, true, false, &[300, 200, 100, 400, 50]);
            let [volume] = &mut set.volumes[..] else {
                panic!("{} volumes", set.volumes.len())
            };
            if let Some(index) = damaged {
                let data = &set.members[index].1[..50];
                let at = volume.windows(data.len()).position(|window| window == data);
                volume[at.unwrap()] ^= 1;
            }
            for threads in [1, 2, 8] {
                let case = format!("{} {damaged:?} on {threads}", set.label);
                let seen = Mutex::new(Vec::new());
                let report = |event: ReadProgressEvent<'_>| match event {
                    ReadProgressEvent::VolumeStarted { volume_index } => {
                        seen.lock().unwrap().push((volume_index, None));
                    }
                    ReadProgressEvent::MemberFinished { index, outcome, .. } => {
                        seen.lock().unwrap().push((index, Some(outcome)));
                    }
                    _ => {}
                };
                let options = ReadOptions::new().threads(threads).progress(&report);
                let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
                let tested = archive.test();
                let volume = tested.as_ref().err().map(|error| error.volume_index());
                assert_eq!(volume, damaged.map(|_| Some(0)), "{case}");
                let verified = 0..damaged.unwrap_or(set.members.len());
                let verified = verified.map(|index| (index, Some(MemberOutcome::Verified)));
                let expected: Vec<_> = std::iter::once((0, None)).chain(verified).collect();
                assert_eq!(seen.into_inner().unwrap(), expected, "{case}");
            }
        }
    }
}

#[test]
fn volumes_found_by_the_caller_are_asked_for_when_needed_and_kept() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let case = &set.label;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let there = Arc::new(AtomicUsize::new(1));
        let find = {
            let (asked, there, volumes) = (asked.clone(), there.clone(), set.volumes.clone());
            move |index: usize| {
                asked.lock().unwrap().push(index);
                let found = volumes
                    .get(index)
                    .filter(|_| index < there.load(Ordering::SeqCst));
                found.map(|bytes| Ok(Input::from(bytes.clone())))
            }
        };
        // Those given at opening, and any found by name, are left out of it.
        let opened = Archive::open(&set.volumes[..2]).unwrap();
        let archive = opened.with_volumes(find);
        assert_eq!(*asked.lock().unwrap(), [], "{case}");
        assert_short(&archive, set, 1, case);
        asked.lock().unwrap().clear();
        there.store(set.volumes.len(), Ordering::SeqCst);
        assert_whole(&archive, set, case);

        let mut asked = asked.lock().unwrap().clone();
        asked.dedup();
        let past = asked.last() == Some(&set.volumes.len());
        let last = next_volume(set.volumes.last().unwrap());
        assert_eq!(past, last.is_none(), "{case}");
        let once: Vec<_> = (1..set.volumes.len() + usize::from(past)).collect();
        assert_eq!(asked, once, "{case}");
    }
}

#[test]
fn a_volume_the_caller_can_not_give_fails_with_its_own_error() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let archive = Archive::open(set.volumes[0].clone()).unwrap();
    let archive = archive.with_volumes(|_| Some(Err(io::Error::other("no more disks").into())));
    let error = archive.members().unwrap_err();
    assert_eq!(error.volume_index(), Some(1));
    assert_eq!(error.kind(), ErrorKind::Io);
    assert!(error.to_string().contains("no more disks"), "{error}");
    assert_eq!(archive.test().unwrap_err().kind(), ErrorKind::Io);
}

#[test]
fn a_member_read_alone_still_checks_the_order_of_its_volumes() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut set = set_of(version, true, false, &[300, 20_000, 300]);
        let order = Archive::open(set.volumes.clone()).unwrap();
        set.volumes.swap(1, 2);
        let split = &order.members().unwrap()[1];
        assert!(split.runs_on(), "{version:?}");
        let volumes = set.volumes.clone();
        let swapped = order.with_volumes(move |index| Some(Ok(volumes[index].clone().into())));
        let error = swapped.read(split).unwrap_err();
        assert_eq!(*error.root_cause(), Error::VolumeOutOfOrder, "{version:?}");
        assert_eq!(error.volume_index(), Some(1), "{version:?}");
    }
}

#[test]
fn arriving_volumes_are_read_in_one_pass() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let case = &set.label;
        let archive = Archive::open(set.volumes[0].clone()).unwrap();
        let arriving = archive.arriving(later(&set.volumes));
        assert_eq!(extracted(&arriving).unwrap(), set.members, "{case}");
        let last = next_volume(set.volumes.last().unwrap());
        if last == Some(false) {
            let past = std::iter::once_with(|| panic!("asked for a volume past the last"));
            let volumes = later(&set.volumes).into_iter().chain(past);
            extracted(&archive.arriving(volumes)).unwrap();
        }
        let error = arriving.test().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument, "{case}");

        archive.arriving(later(&set.volumes)).test().unwrap();
        // The archive itself still has only the volume it was opened with.
        assert!(is_missing(archive.test()), "{case}");
    }
}

struct Held(Cursor<Vec<u8>>, Arc<AtomicUsize>);

impl Read for Held {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.read(bytes)
    }
}

impl Seek for Held {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.1.fetch_sub(1, Ordering::SeqCst);
    }
}

#[test]
fn a_volume_looked_at_first_arrives_as_it_was_read() {
    for set in plain_sets() {
        let looked_at = Arc::new(AtomicUsize::new(0));
        let volumes = set.volumes[1..].to_vec();
        let seen = Arc::clone(&looked_at);
        let later = volumes.into_iter().map(move |bytes| {
            let options = ReadOptions::new().start(VolumeStart::OnlyThis);
            let volume = Archive::open_with_options(bytes, options)?;
            assert!(volume.is_volume());
            seen.fetch_add(1, Ordering::Relaxed);
            Ok(volume.into_input())
        });
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        let archive = first.arriving(later);
        assert_eq!(extracted(&archive).unwrap(), set.members, "{}", set.label);
        assert_eq!(looked_at.load(Ordering::Relaxed), set.volumes.len() - 1);
    }
    let set = &plain_sets()[0];
    let input = Archive::open(set.volumes[0].clone()).unwrap().into_input();
    assert!(format!("{input:?}").starts_with("Opened"), "{input:?}");
    assert!(Archive::open(input).unwrap().is_volume());
}

#[test]
fn an_arriving_volume_is_dropped_once_it_is_finished_with() {
    // Members of one volume each, so that nothing keeps an earlier one.
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    for (name, data) in members(&[3_000; 12]) {
        builder.add_bytes(name, data, None, None).unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 6);
    let held = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let archive = Archive::open(volumes[0].clone()).unwrap();
    let (counted, peak) = (Arc::clone(&held), Arc::clone(&most));
    let mut rest = volumes.clone().into_iter().skip(1);
    archive
        .arriving(std::iter::from_fn(move || {
            let bytes = rest.next()?;
            let now = counted.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            Some(Ok(Input::reader(Held(
                Cursor::new(bytes),
                Arc::clone(&counted),
            ))))
        }))
        .test()
        .unwrap();
    assert_eq!(held.load(Ordering::SeqCst), 0);
    // A member split between two needs both.
    assert!(most.load(Ordering::SeqCst) <= 3, "{most:?}");
}

#[test]
fn a_set_that_breaks_off_between_members_is_still_cut_short() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let set = set_with_a_clean_break(version);
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        assert_eq!(listed(&first), names(&set.members[..1]), "{version:?}");
        assert_eq!(first.missing_volume().unwrap(), Some(1), "{version:?}");
        let mut sink = Collect::default();
        assert!(is_missing(first.extract_to(&mut sink)), "{version:?}");
        assert_eq!(sink.verified(), set.members[..1], "{version:?}");
        assert!(is_missing(first.arriving([]).test()), "{version:?}");
        let salvage = first.with(|options| options.start(VolumeStart::OnlyThis));
        assert!(
            is_missing(salvage.test()),
            "the start is settled at opening"
        );
        for (options, missing) in [
            (ReadOptions::new().salvage(true), Some(1)),
            (ReadOptions::new().start(VolumeStart::OnlyThis), None),
        ] {
            let archive = Archive::open_with_options(set.volumes[0].clone(), options).unwrap();
            assert_eq!(extracted(&archive).unwrap(), set.members[..1]);
            archive.test().unwrap();
            assert_eq!(archive.missing_volume().unwrap(), missing);
        }
    }
}

#[test]
fn an_error_names_the_volume_it_comes_from_in_a_set_only() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let index = (0..set.spans.len())
        .find(|&index| set.spans[index].start > 0 && set.spans[index].len() == 1)
        .unwrap();
    let volume = set.spans[index].start;
    let (_, data) = &set.members[index];
    let damage = |bytes: &mut Vec<u8>| {
        let at = bytes.windows(data.len()).position(|window| window == *data);
        bytes[at.unwrap()] ^= 1;
    };
    let mut volumes = set.volumes.clone();
    damage(&mut volumes[volume]);
    let mut file = single(&[(b"m", data)], ArchiveVersion::Rar50);
    damage(&mut file);
    for (source, at, named) in [
        (rars::Source::from(volumes), index, Some(volume)),
        (rars::Source::from(file), 0, None),
    ] {
        let archive = Archive::open(source).unwrap();
        let member = &archive.members().unwrap()[at];
        for error in [
            archive.test().unwrap_err(),
            archive.read(member).unwrap_err(),
            archive.extract_to(&mut Collect::default()).unwrap_err(),
        ] {
            assert!(matches!(error.root_cause(), Error::ChecksumMismatch(_)));
            assert_eq!(error.volume_index(), named, "{error}");
        }
    }

    let mut volumes = set.volumes;
    volumes[2] = b"not an archive".to_vec();
    let error = Archive::open(volumes).unwrap_err();
    assert_eq!(error.volume_index(), Some(2));
}

#[test]
fn a_missing_last_volume_fails_after_the_members_before_it() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let there = set.volumes.len() - 1;
        let (whole, _) = set.within(0..there);
        let dir = scratch::case("archive-missing-last");
        let paths = set.write(&dir, 0..there);
        let found = Archive::open(&paths[0]).unwrap();
        let given = Archive::open(&set.volumes[..there]).unwrap();
        for (archive, how) in [(&found, "found"), (&given, "given")] {
            let case = format!("{} {how}", set.label);
            assert_short(archive, set, there, &case);
            assert!(is_missing(archive.test()), "{case}");
            let last = next_volume(&set.volumes[there - 1]);
            if last == Some(true) {
                assert!(
                    is_missing(archive.rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))),
                    "{case}"
                );
            }
        }
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        let arriving = first.arriving(later(&set.volumes[..there]));
        for archive in [&found, &given, &arriving] {
            let mut sink = Collect::default();
            assert!(is_missing(archive.extract_to(&mut sink)), "{}", set.label);
            assert_eq!(sink.verified(), whole, "{}", set.label);
        }
    }
}

#[test]
fn a_salvaged_set_that_ends_early_reads_the_members_it_has_whole() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let there = set.volumes.len() - 1;
        let (whole, cut) = set.within(0..there);
        let salvage = ReadOptions::new().salvage(true);
        let dir = scratch::case("archive-salvaged");
        let paths = set.write(&dir, 0..there);
        let found = Archive::open_with_options(&paths[0], salvage.clone()).unwrap();
        let given = Archive::open_with_options(&set.volumes[..there], salvage).unwrap();
        for (archive, how) in [(found, "found"), (given, "given")] {
            let case = format!("{} {how}", set.label);
            assert_eq!(listed(&archive), names(&whole), "{case}");
            let incomplete: Vec<_> = archive
                .incomplete_members()
                .unwrap()
                .iter()
                .map(|member| (member.name.clone(), member.missing))
                .collect();
            let expected: Vec<_> = names(&cut)
                .into_iter()
                .map(|name| (name, MissingPart::End))
                .collect();
            assert_eq!(incomplete, expected, "{case}");
            assert_eq!(read_each(&archive), whole, "{case}");
            assert_eq!(extracted(&archive).unwrap(), whole, "{case}");
            archive.test().unwrap();
            assert_eq!(converted(&archive), whole, "{case}");
        }
    }
}

type LeftOut = (Vec<u8>, usize, MissingPart);

// What is left of a set around the volumes in `lost`: the members whole between them, and the
// rest as they are left out, by their place among the volumes there are.
fn around(set: &Set, lost: &[usize]) -> (Vec<Member>, Vec<LeftOut>) {
    let there: Vec<_> = (0..set.volumes.len())
        .filter(|volume| !lost.contains(volume))
        .collect();
    let (mut whole, mut cut) = (Vec::new(), Vec::new());
    for run in there.chunk_by(|before, after| before + 1 == *after) {
        let run = run[0]..run[run.len() - 1] + 1;
        whole.extend(set.within(run.clone()).0);
        for (member, span) in set.members.iter().zip(&set.spans) {
            let held = span.start.max(run.start)..span.end.min(run.end);
            let missing = match (span.start < run.start, span.end > run.end) {
                _ if held.is_empty() => continue,
                (false, false) => continue,
                (true, false) => MissingPart::Start,
                (false, true) => MissingPart::End,
                (true, true) => MissingPart::Both,
            };
            let volume = there.iter().position(|&volume| volume == held.start);
            cut.push((member.0.clone(), volume.unwrap(), missing));
        }
    }
    (whole, cut)
}

#[test]
fn a_set_reads_its_whole_members_on_both_sides_of_volumes_that_are_missing() {
    for set in plain_sets() {
        let count = set.volumes.len();
        let middle = count / 2;
        for lost in [
            vec![0],
            vec![middle],
            vec![count - 1],
            vec![1, middle + 1],
            vec![0, middle, count - 1],
        ] {
            let case = format!("{} without {lost:?}", set.label);
            let dir = scratch::case("archive-gaps");
            let mut paths = set.write(&dir, 0..count);
            for &volume in lost.iter().rev() {
                std::fs::remove_file(paths.remove(volume)).unwrap();
            }
            let (whole, cut) = around(&set, &lost);
            let settings = [
                (1, ReadOptions::new().leave_out_incomplete(true)),
                (2, ReadOptions::new().leave_out_incomplete(true)),
                (8, ReadOptions::new().leave_out_incomplete(true)),
                (4, ReadOptions::new().salvage(true)),
            ];
            for (threads, options) in settings {
                let options = options.threads(threads);
                let archive = Archive::open_with_options(&paths[..], options).unwrap();
                assert_eq!(listed(&archive), names(&whole), "{case}");
                let incomplete = archive.incomplete_members().unwrap().iter();
                let incomplete: Vec<_> = incomplete
                    .map(|member| (member.name.clone(), member.volume, member.missing))
                    .collect();
                assert_eq!(incomplete, cut, "{case}");
                assert_eq!(read_each(&archive), whole, "{case}");
                assert_eq!(extracted(&archive).unwrap(), whole, "{case}");
                archive.test().unwrap();
                let out = dir.join(format!("out-{threads}"));
                let paths = archive.extract_all(&out).unwrap().paths;
                let written = paths.iter().map(|path| {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    (name.as_bytes().to_vec(), std::fs::read(path).unwrap())
                });
                assert!(written.eq(whole.iter().cloned()), "{case} on {threads}");
            }
            // Without the setting, one that a missing volume cuts fails.
            let strict = Archive::open(&paths[..]).and_then(|archive| archive.test());
            assert!(strict.is_err() || cut.is_empty(), "{case}");
        }
    }
}

#[test]
fn members_cut_by_volumes_in_the_wrong_order_are_left_out_once() {
    // RAR 1.5 and 2.0 volumes carry no number, so only the members show it.
    for version in [ArchiveVersion::Rar15, ArchiveVersion::Rar20] {
        let mut set = set(version, true, false);
        let carried = |volume: usize| {
            let runs_in = |span: &std::ops::Range<usize>| span.start < volume && volume < span.end;
            set.spans.iter().position(runs_in)
        };
        let pair = (1..set.volumes.len() - 1).find(|&volume| {
            carried(volume).is_some()
                && carried(volume + 1).is_some_and(|next| Some(next) != carried(volume))
        });
        let pair = pair.expect("no two volumes start inside different members");
        set.volumes.swap(pair, pair + 1);
        let dir = scratch::case("archive-wrong-order");
        for threads in [1, 2, 8] {
            let case = format!("{} on {threads}", set.label);
            let options = ReadOptions::new().leave_out_incomplete(true);
            let options = options.threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
            assert!(archive.incomplete_members().unwrap().len() > 2, "{case}");
            let out = dir.join(format!("{version:?}-{threads}"));
            // One read twice would be refused as already there.
            let extracted = archive.extract_all(&out).unwrap();
            let written = extracted.paths.iter().map(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                (name.as_bytes().to_vec(), std::fs::read(path).unwrap())
            });
            let written: Vec<_> = written.collect();
            assert!(written.iter().all(|member| set.members.contains(member)));
            assert_eq!(names(&written), listed(&archive), "{case}");
        }
    }
}

#[test]
fn a_partial_set_is_read_up_to_volumes_in_the_wrong_order() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let sizes: Vec<_> = (0..14).map(|index| 700 + index * 211).collect();
        let set = set_of(version, true, false, &sizes);
        let count = set.volumes.len();
        assert!(count > 5, "{}: {count} volumes", set.label);
        let dir = scratch::case("archive-gap-then-disorder");
        let mut paths = set.write(&dir, 0..count);
        std::fs::write(&paths[3], &set.volumes[4]).unwrap();
        std::fs::write(&paths[4], &set.volumes[3]).unwrap();
        std::fs::remove_file(paths.remove(1)).unwrap();
        let (before, cut) = set.within(0..1);
        let between = set.within(2..3).0;
        let expected = [before, between].concat();
        let leave_out = ReadOptions::new().leave_out_incomplete(true);
        for options in [leave_out, ReadOptions::new().salvage(true)] {
            let archive = Archive::open_with_options(&paths[..], options).unwrap();
            let incomplete = archive.incomplete_members().unwrap();
            assert_eq!(incomplete[0].name, cut[0].0, "{}", set.label);
            let mut sink = Collect::default();
            let failed = archive.extract_to(&mut sink).unwrap_err();
            assert_eq!(*failed.root_cause(), Error::VolumeOutOfOrder);
            assert_eq!(sink.verified(), expected, "{}", set.label);
            assert!(!expected.is_empty());
        }

        // A set that is to be whole has none to give.
        let whole = Archive::open(&paths[..]).unwrap();
        assert!(whole.incomplete_members().is_err());
        let cancelled = ReadCancellation::new();
        cancelled.cancel();
        let options = ReadOptions::new().leave_out_incomplete(true);
        let partial = Archive::open_with_options(&paths[..], options).unwrap();
        let stopped = partial.with(|options| options.cancellation(&cancelled));
        let stopped = stopped.incomplete_members().unwrap_err();
        assert_eq!(stopped.kind(), ErrorKind::Cancelled);
        assert!(!partial.incomplete_members().unwrap().is_empty());
    }
}

#[test]
fn a_set_is_tested_with_its_members_in_order_at_any_thread_count() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut set = set_of(
            version,
            true,
            false,
            &[300, 200, 5_000, 400, 50, 6_000, 90, 80],
        );
        let data = set.members[3].1[..50].to_vec();
        let volume = &mut set.volumes[set.spans[3].start];
        let at = volume.windows(50).position(|window| window == data);
        volume[at.unwrap()] ^= 1;
        for lost in [None, Some(0), Some(set.volumes.len() - 1)] {
            let dir = scratch::case("archive-test-order");
            let mut paths = set.write(&dir, 0..set.volumes.len());
            if let Some(lost) = lost {
                std::fs::remove_file(paths.remove(lost)).unwrap();
            }
            let mut told = Vec::new();
            for threads in [1, 2, 8] {
                let seen = Mutex::new(Vec::new());
                let report = |event: ReadProgressEvent<'_>| {
                    if let ReadProgressEvent::MemberFinished { index, outcome, .. } = event {
                        seen.lock().unwrap().push((index, outcome, None));
                    }
                };
                let handler = |member: &ArchiveMember, error: &Error| {
                    let place = Some((member.volume_index(), error.to_string()));
                    let failed = (member.index(), MemberOutcome::Failed, place);
                    seen.lock().unwrap().push(failed);
                    Ok(ExtractionErrorAction::Continue)
                };
                let options = ReadOptions::new()
                    .leave_out_incomplete(true)
                    .threads(threads)
                    .on_member_error(&handler)
                    .progress(&report);
                let archive = Archive::open_with_options(&paths[..], options).unwrap();
                archive.test().unwrap();
                let seen = seen.lock().unwrap().clone();
                let members = archive.members().unwrap();
                let order: Vec<_> = seen.iter().map(|(index, ..)| *index).collect();
                let mut expected: Vec<_> = (0..members.len()).collect();
                let broken = members.iter().position(|member| member.meta.name == b"m3");
                if let Some(broken) = broken {
                    // The handler is told, and then that it finished.
                    expected.insert(broken, broken);
                }
                assert_eq!(order, expected, "{} without {lost:?}", set.label);
                let place = seen.iter().find_map(|(_, _, place)| place.as_ref());
                let volume = broken.map(|broken| members[broken].volume_index());
                assert_eq!(place.map(|(volume, _)| *volume), volume);
                told.push(seen);
            }
            assert!(told.iter().all(|seen| *seen == told[0]), "{lost:?}");
        }
    }
}

#[test]
fn a_solid_set_gives_the_members_that_verify_without_the_volumes_it_lost() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .solid(true)
        .volume_size(Some(4096));
    let noise = |seed: u32| half_noise(3_000, seed.wrapping_mul(2_654_435_761) | 1, b"solid ");
    for index in 0..12u32 {
        builder
            .add_directory(format!("d{index}").into_bytes(), None, None)
            .unwrap();
        builder
            .add_bytes(format!("m{index}").into_bytes(), noise(index), None, None)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let count = volumes.len();
    assert!(count > 4, "{count} volumes");
    let dir = scratch::case("archive-solid-gap");
    for lost in [0, count / 2] {
        let paths: Vec<_> = (0..count)
            .map(|index| dir.join(format!("lost{lost}.part{}.rar", index + 1)))
            .collect();
        for (index, path) in paths.iter().enumerate().filter(|(index, _)| *index != lost) {
            std::fs::write(path, &volumes[index]).unwrap();
        }
        let there: Vec<_> = paths.iter().filter(|path| path.exists()).collect();
        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            failed.lock().unwrap().push(member.index());
            Ok(ExtractionErrorAction::Continue)
        };
        let options = ReadOptions::new()
            .leave_out_incomplete(true)
            .on_member_error(&handler);
        let there: Vec<PathBuf> = there.into_iter().cloned().collect();
        let archive = Archive::open_with_options(there, options).unwrap();
        let out = dir.join(format!("out{lost}"));
        let extracted = archive.extract_all(&out).unwrap();
        let failed = failed.lock().unwrap();
        let members = archive.members().unwrap();
        assert!(!failed.is_empty() && failed.len() < members.len());
        assert_eq!(extracted.paths.len() + failed.len(), members.len());
        for member in members.iter().filter(|member| member.meta.has_payload()) {
            let name = member.meta.name_lossy();
            let index: u32 = name[1..].parse().unwrap();
            match std::fs::read(out.join(&name)) {
                Ok(data) => assert!(data == noise(index), "{name}"),
                Err(_) => assert!(failed.contains(&member.index()), "{name}"),
            }
        }
    }
}

#[test]
fn one_member_can_be_read_from_arriving_volumes() {
    for set in plain_sets() {
        for from in [0, set.cut_volume()] {
            for start in [VolumeStart::Set, VolumeStart::Here] {
                let case = format!("{} from {from} {start:?}", set.label);
                let options = ReadOptions::new().start(start);
                let first = Archive::open_with_options(set.volumes[from].clone(), options).unwrap();
                for member in first.members().unwrap() {
                    let arriving = || first.arriving(later(&set.volumes[from..]));
                    let name = &member.meta.name;
                    let (_, data) = set.members.iter().find(|(of, _)| of == name).unwrap();
                    if member.meta.is_split_before {
                        assert!(is_missing(arriving().read(member)), "{case}");
                        assert!(is_missing(arriving().open_member(member)), "{case}");
                        continue;
                    }
                    assert!(arriving().read(member).unwrap() == *data, "{case}");
                    let mut read = Vec::new();
                    let mut reader = arriving().open_member(member).unwrap();
                    reader.read_to_end(&mut read).unwrap();
                    assert!(read == *data, "{case}");
                }
            }
        }
    }
}

#[test]
fn a_member_from_arriving_volumes_reads_as_itself_or_not_at_all() {
    let plain = plain_sets();
    let solid = solid_sets();
    let late = plain.iter().map(|set| (set, set.cut_volume()));
    for (set, from) in late.chain(plain.iter().chain(&solid).map(|set| (set, 0))) {
        for salvage in [false, true] {
            for start in [VolumeStart::Set, VolumeStart::Here] {
                let case = format!("{} from {from} salvage={salvage} {start:?}", set.label);
                let options = ReadOptions::new().salvage(salvage).start(start);
                let first = Archive::open_with_options(set.volumes[from].clone(), options).unwrap();
                let mut sink = Collect::default();
                let _ = first
                    .arriving(later(&set.volumes[from..]))
                    .with(|options| {
                        options.on_member_error(&|_, _| Ok(ExtractionErrorAction::Continue))
                    })
                    .extract_to(&mut sink);
                assert!(!sink.outputs.is_empty() || set.members.len() == 1, "{case}");
                for (member, _) in &sink.outputs {
                    // Only the volume opened is still there to read from.
                    let index = names(&set.members)
                        .iter()
                        .position(|name| *name == member.meta.name)
                        .unwrap();
                    let mut streamed = Vec::new();
                    let opened = first.open_member(member).map_err(io::Error::other);
                    let streamed = opened
                        .and_then(|mut reader| reader.read_to_end(&mut streamed))
                        .map(|_| streamed);
                    let read = first.read(member);
                    assert_eq!(streamed.ok(), read.clone().ok(), "{case} m{index}");
                    match read {
                        Ok(read) => assert!(read == set.members[index].1, "{case} m{index}"),
                        Err(error) => {
                            assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
                            assert_ne!(set.spans[index], from..from + 1, "{case} m{index}");
                        }
                    }
                }
            }
        }
    }
}

fn extracted_past_errors(archive: &Archive<'_>) -> (Vec<Member>, Vec<(usize, Vec<u8>)>) {
    let failed = Mutex::new(Vec::new());
    let handler = |member: &ArchiveMember, error: &Error| {
        assert_eq!(*error.root_cause(), Error::MissingVolume);
        let mut failed = failed.lock().unwrap();
        failed.push((member.index(), member.meta.name.clone()));
        Ok(ExtractionErrorAction::Continue)
    };
    let mut sink = Collect::default();
    archive
        .with(|options| options.on_member_error(&handler))
        .extract_to(&mut sink)
        .unwrap();
    let verified = sink.verified();
    (verified, failed.into_inner().unwrap())
}

#[test]
fn a_set_whose_start_is_missing_reads_on_from_the_volume_given() {
    for set in plain_sets() {
        let from = set.cut_volume();
        let count = set.volumes.len();
        let (whole, cut) = set.within(from..count);
        let dir = scratch::case("archive-start-missing");
        let paths = set.write(&dir, from..count);
        let found = Archive::open(&paths[from]).unwrap();
        let given = Archive::open(&set.volumes[from..]).unwrap();
        let first = Archive::open(set.volumes[from].clone()).unwrap();
        let expected: Vec<_> = names(&cut).into_iter().chain(names(&whole)).collect();
        for archive in [&found, &given] {
            assert_eq!(listed(archive), expected, "{}", set.label);
            assert_eq!(archive.incomplete_members().unwrap(), [], "{}", set.label);
            let members = archive.members().unwrap();
            assert!(is_missing(archive.read(&members[0])), "{}", set.label);
            assert!(
                is_missing(archive.open_member(&members[0])),
                "{}",
                set.label
            );
            for (member, (_, data)) in members[1..].iter().zip(&whole) {
                assert!(archive.read(member).unwrap() == *data, "{}", set.label);
            }
        }
        assert!(is_missing(found.test()), "{}", set.label);
        let arriving = || first.arriving(later(&set.volumes[from..]));
        assert!(is_missing(arriving().test()), "{}", set.label);
        for archive in [&found, &given, &arriving()] {
            let (verified, failed) = extracted_past_errors(archive);
            assert_eq!(verified, whole, "{}", set.label);
            assert_eq!(failed, [(0, cut[0].0.clone())], "{}", set.label);
        }

        // A sink can pass over it instead.
        let mut seen = Vec::new();
        let outcome = found.extract_to(|member: &ArchiveMember| {
            seen.push(member.meta.name.clone());
            Ok(if member.meta.is_split_before {
                ExtractionDecision::Skip
            } else {
                ExtractionDecision::Extract(Box::new(io::sink()))
            })
        });
        assert_eq!(outcome.unwrap(), ExtractionOutcome::Complete);
        assert_eq!(seen, expected, "{}", set.label);
    }
}

// RAR 3.00 marks every volume as the first, and numbers none.
fn rar300_volume(members: &[Member], solid: bool, goes_on: bool) -> Vec<u8> {
    let block = |kind: u8, flags: u16, fields: &[u8]| {
        let mut block = vec![kind];
        block.extend(flags.to_le_bytes());
        block.extend((7 + fields.len() as u16).to_le_bytes());
        block.extend(fields);
        let crc = rars::crc32::crc32(&block) as u16;
        [&crc.to_le_bytes()[..], &block].concat()
    };
    let mut volume = b"Rar!\x1a\x07\x00".to_vec();
    volume.extend(block(0x73, 0x0111 | u16::from(solid) << 3, &[0; 6]));
    for (name, data) in members {
        let size = (data.len() as u32).to_le_bytes();
        let crc = rars::crc32::crc32(data).to_le_bytes();
        let mut fields = [&size[..], &size, &[2], &crc, &[0x4d, 0x3c, 0x21, 0x5a]].concat();
        fields.extend([29, 0x30]);
        fields.extend((name.len() as u16).to_le_bytes());
        fields.extend([0x20, 0, 0, 0]);
        fields.extend(name);
        volume.extend(block(0x74, 0x8000, &fields));
        volume.extend(data);
    }
    volume.extend(block(0x7b, 0x4000 | u16::from(goes_on), &[]));
    volume
}

#[test]
fn a_volume_wrongly_marked_as_the_first_is_known_by_its_name() {
    let members = members(&[300, 40, 500, 60, 700, 80]);
    for solid in [false, true] {
        let dir = scratch::case("archive-marked-first");
        let path = |volume: usize| dir.join(format!("set.part{}.rar", volume + 1));
        for volume in 0..3 {
            let held = &members[volume * 2..volume * 2 + 2];
            std::fs::write(path(volume), rar300_volume(held, solid, volume < 2)).unwrap();
        }
        for from in 0..3 {
            let case = format!("solid={solid} from {from}");
            let archive = Archive::open(path(from)).unwrap();
            assert_eq!(listed(&archive), names(&members), "{case}");
            assert_eq!(read_each(&archive), members, "{case}");
            assert_eq!(extracted(&archive).unwrap(), members, "{case}");
            archive.test().unwrap();
        }
        let here = ReadOptions::new().start(VolumeStart::Here);
        let here = Archive::open_with_options(path(1), here).unwrap();
        assert_eq!(listed(&here), names(&members[2..]), "solid={solid}");
        std::fs::remove_file(path(0)).unwrap();
        let cut = Archive::open(path(1)).unwrap();
        assert_eq!(listed(&cut), names(&members[2..]), "solid={solid}");
        // One read into memory has only the name it is said to have.
        let named = ReadOptions::new()
            .start(VolumeStart::Here)
            .file_name(path(1));
        let bytes = [1, 2].map(|volume| std::fs::read(path(volume)).unwrap());
        let named = Archive::open_with_options(bytes, named).unwrap();
        assert_eq!(listed(&named), names(&members[2..]), "solid={solid}");
        for archive in [here, cut, named] {
            if solid {
                assert!(is_unread_solid(archive.test()));
            } else {
                assert_eq!(extracted(&archive).unwrap(), members[2..]);
            }
        }
    }
}

#[test]
fn a_part_number_in_an_old_style_name_is_not_the_volumes() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        if first.volume_naming() == rars::volume_name::VolumeNaming::Part {
            continue;
        }
        let dir = scratch::case("archive-old-style-part");
        let name = dir.join("movie.part2.rar");
        let path = |index| first.volume_path_from(&name, index).unwrap();
        assert_eq!(path(1), dir.join("movie.part2.r00"));
        for (index, bytes) in set.volumes.iter().enumerate() {
            std::fs::write(path(index), bytes).unwrap();
        }
        for from in 0..set.volumes.len() {
            let case = format!("{} from {from}", set.label);
            let archive = Archive::open(path(from)).unwrap();
            assert_eq!(listed(&archive), names(&set.members), "{case}");
            archive.test().unwrap();
        }
    }
}

#[test]
fn a_member_left_out_still_needs_the_volumes_it_goes_on_into() {
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let sizes: &[usize] = match version {
            ArchiveVersion::Rar13 => &[14_000],
            _ => &[14_000, 6_000],
        };
        let set = set_of(version, true, false, sizes);
        assert!(set.spans[0].end > 3, "{version:?}");
        let dir = scratch::case("archive-left-out-goes-on");
        let paths = set.write(&dir, 1..3);
        for threads in [1, 2, 8] {
            let case = format!("{version:?} at {threads} threads");
            let here = ReadOptions::new().start(VolumeStart::Here).threads(threads);
            let found = Archive::open_with_options(&paths[1], here.clone()).unwrap();
            let given = Archive::open_with_options(&set.volumes[1..3], here.clone()).unwrap();
            for archive in [&found, &given] {
                assert_eq!(listed(archive), Vec::<Vec<u8>>::new(), "{case}");
                let left_out = archive.incomplete_members().unwrap();
                assert_eq!(left_out.len(), 1, "{case}");
                assert_eq!(left_out[0].missing, MissingPart::Both, "{case}");
                assert_eq!(archive.missing_volume().unwrap(), Some(2), "{case}");
                assert!(
                    is_missing(archive.rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))),
                    "{case}"
                );
                let error = archive.test().unwrap_err();
                assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
                assert_eq!(error.volume_index(), Some(2), "{case}");
                assert!(is_missing(extracted(archive)), "{case}");
            }
            let first = Archive::open_with_options(set.volumes[1].clone(), here.clone()).unwrap();
            let arriving = || first.arriving(later(&set.volumes[1..3]));
            assert!(is_missing(arriving().test()), "{case}");
            assert!(is_missing(extracted(&arriving())), "{case}");

            let salvaged =
                Archive::open_with_options(&set.volumes[1..3], here.salvage(true)).unwrap();
            salvaged.test().unwrap();
            let incomplete = salvaged.incomplete_members().unwrap();
            assert_eq!(incomplete[0].missing, MissingPart::Both, "{case}");
        }
    }
}

#[test]
fn rewriting_needs_the_start_of_a_member_cut_off_by_a_lost_volume() {
    for set in plain_sets() {
        let from = set.cut_volume();
        let (_, cut) = set.within(from..set.volumes.len());
        let archive = Archive::open(&set.volumes[from..]).unwrap();
        let error = archive
            .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
            .unwrap_err();
        assert_eq!(*error.root_cause(), Error::MissingVolume, "{}", set.label);
        let name = String::from_utf8_lossy(&cut[0].0).into_owned();
        assert!(error.to_string().contains(&name), "{}: {error}", set.label);
    }
}

#[test]
fn a_set_goes_back_only_through_volumes_that_are_there() {
    for set in plain_sets() {
        let count = set.volumes.len();
        let from = count - 1;
        let dir = scratch::case("archive-gap");
        set.write(&dir, 0..from - 1);
        let paths = set.write(&dir, from..count);
        let archive = Archive::open(&paths[from]).unwrap();
        let (whole, cut) = set.within(from..count);
        let expected: Vec<_> = names(&cut).into_iter().chain(names(&whole)).collect();
        assert_eq!(listed(&archive), expected, "{}", set.label);
    }
}

#[test]
fn starting_here_leaves_out_what_began_before_whether_or_not_it_is_there() {
    for set in plain_sets() {
        let from = set.cut_volume();
        let count = set.volumes.len();
        let (whole, cut) = set.within(from..count);
        let here = ReadOptions::new().start(VolumeStart::Here);
        for there in [0..count, from..count] {
            let case = format!("{} with volumes {there:?}", set.label);
            let dir = scratch::case("archive-from-here");
            let paths = set.write(&dir, there);
            let found = Archive::open_with_options(&paths[from], here.clone()).unwrap();
            let given = Archive::open_with_options(&set.volumes[from..], here.clone()).unwrap();
            let volumes = set.volumes[from..].to_vec();
            let asked =
                Archive::open_with_options(set.volumes[from].clone(), here.clone()).unwrap();
            let asked =
                asked.with_volumes(move |index| Some(Ok(volumes.get(index)?.clone().into())));
            for archive in [&found, &given, &asked] {
                assert_eq!(listed(archive), names(&whole), "{case}");
                let incomplete = archive.incomplete_members().unwrap();
                assert_eq!(incomplete.len(), 1, "{case}");
                assert_eq!(incomplete[0].name, cut[0].0, "{case}");
                assert_eq!(incomplete[0].missing, MissingPart::Start, "{case}");
                assert_eq!(read_each(archive), whole, "{case}");
                assert_eq!(extracted(archive).unwrap(), whole, "{case}");
                archive.test().unwrap();
                assert_eq!(converted(archive), whole, "{case}");
                let members = archive.members().unwrap();
                for skipped in 1..members.len() {
                    let read = archive.read_many(&members[skipped..]).unwrap();
                    let expected = whole[skipped..].iter().map(|(_, data)| data);
                    assert!(read.iter().eq(expected), "{case} after {skipped}");
                }
            }
            let first =
                Archive::open_with_options(set.volumes[from].clone(), here.clone()).unwrap();
            let arriving = first.arriving(later(&set.volumes[from..]));
            assert_eq!(extracted(&arriving).unwrap(), whole, "{case}");
        }
    }
}

#[test]
fn starting_here_leaves_out_what_began_before_even_in_a_volume_numbered_as_the_first() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let last = set.volumes.len() - 1;
    let (whole, cut) = set.within(last..last + 1);
    assert_eq!(cut.len(), 1, "the last volume starts inside a member");
    let mut volume = set.volumes[last].clone();
    // The main header: a checksum, its size, its type and flags, the archive's flags, its number.
    assert_eq!(volume[13..17], [1, 4, 3, last as u8]);
    volume[16] = 0;
    let end = 13 + usize::from(volume[12]);
    let crc = rars::crc32::crc32(&volume[12..end]);
    volume[8..12].copy_from_slice(&crc.to_le_bytes());

    let here = ReadOptions::new().start(VolumeStart::Here);
    let archive = Archive::open_with_options(volume.clone(), here).unwrap();
    assert_eq!(archive.is_first_volume(), Some(true));
    assert_eq!(listed(&archive), names(&whole));
    assert_eq!(archive.incomplete_members().unwrap()[0].name, cut[0].0);
    assert_eq!(extracted(&archive).unwrap(), whole);
    // Read as a whole set, its headers are damaged.
    let damaged = Archive::open(volume).unwrap().test().unwrap_err();
    assert_eq!(damaged.kind(), ErrorKind::InvalidArchive);
}

#[test]
fn only_this_file_reads_no_other_volume() {
    for set in plain_sets() {
        let count = set.volumes.len();
        for at in [0, set.cut_volume(), count - 1] {
            let (whole, cut) = set.within(at..at + 1);
            for there in [0..count, at..at + 1] {
                let case = format!("{} volume {at} with volumes {there:?}", set.label);
                let dir = scratch::case("archive-only-this");
                let paths = set.write(&dir, there);
                let only = ReadOptions::new().start(VolumeStart::OnlyThis);
                let archive = Archive::open_with_options(&paths[at], only).unwrap();
                let members = archive.members().unwrap();
                assert_eq!(members.len(), whole.len() + cut.len(), "{case}");
                for member in members {
                    let read = archive.read(member);
                    match whole.iter().find(|(name, _)| *name == member.meta.name) {
                        Some((_, data)) => assert!(read.unwrap() == *data, "{case}"),
                        None => assert!(is_missing(read), "{case}"),
                    }
                }
                assert_eq!(is_missing(archive.test()), !cut.is_empty(), "{case}");
                let outcome = archive.extract_to(|member: &ArchiveMember| {
                    let split = member.meta.is_split_before || member.meta.is_split_after;
                    Ok(if split {
                        ExtractionDecision::Skip
                    } else {
                        ExtractionDecision::Extract(Box::new(io::sink()))
                    })
                });
                assert_eq!(outcome.unwrap(), ExtractionOutcome::Complete, "{case}");
            }
        }
    }
}

#[test]
fn a_solid_set_without_its_earlier_volumes_says_so_before_decoding() {
    for set in solid_sets() {
        let from = set.cut_volume();
        let count = set.volumes.len();
        assert!(set.solid);
        for start in [VolumeStart::Set, VolumeStart::Here, VolumeStart::OnlyThis] {
            for there in [0..count, from..count] {
                if start == VolumeStart::Set && there.start == 0 {
                    // It goes back to the first volume.
                    continue;
                }
                let case = format!("{} {start:?} with volumes {there:?}", set.label);
                let dir = scratch::case("archive-solid-start");
                let paths = set.write(&dir, there);
                let options = ReadOptions::new().start(start);
                let archive = Archive::open_with_options(&paths[from], options).unwrap();
                let members = archive.members().unwrap();
                assert!(!members.is_empty(), "{case}");
                for member in members {
                    assert!(is_unread_solid(archive.read(member)), "{case}");
                    assert!(is_unread_solid(archive.open_member(member)), "{case}");
                }
                assert!(is_unread_solid(archive.test()), "{case}");
                let handled = AtomicUsize::new(0);
                let handler = |_: &ArchiveMember, _: &Error| {
                    handled.fetch_add(1, Ordering::Relaxed);
                    Ok(ExtractionErrorAction::Continue)
                };
                let mut sink = Collect::default();
                let result = archive
                    .with(|options| options.on_member_error(&handler))
                    .extract_to(&mut sink);
                assert!(is_unread_solid(result), "{case}");
                assert!(sink.outputs.is_empty(), "{case}");
                assert_eq!(handled.into_inner(), 0, "{case}");
            }
        }
        // The first volume alone needs none before it.
        let only = ReadOptions::new().start(VolumeStart::OnlyThis);
        let archive = Archive::open_with_options(set.volumes[0].clone(), only).unwrap();
        let first = &archive.members().unwrap()[0];
        assert!(archive.read(first).unwrap() == set.members[0].1);
    }
}

pub(crate) fn single(members: &[(&[u8], &[u8])], version: ArchiveVersion) -> Vec<u8> {
    let mut builder = Builder::new(version)
        .store(true)
        .allow_duplicate_names(true);
    for (name, data) in members {
        builder
            .add_bytes(name.to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    builder.to_bytes().unwrap()
}

#[test]
fn a_salvaged_solid_set_gives_what_decodes_without_its_earlier_volumes() {
    for set in solid_sets() {
        let case = &set.label;
        let from = set.cut_volume();
        let options = ReadOptions::new().salvage(true);
        let archive = Archive::open_with_options(set.volumes[from..].to_vec(), options).unwrap();
        let (whole, cut) = set.within(from..set.volumes.len());
        assert_eq!(listed(&archive), names(&whole), "{case}");
        let left_out = archive.incomplete_members().unwrap().iter();
        assert_eq!(
            left_out.map(|cut| cut.name.clone()).collect::<Vec<_>>(),
            names(&cut)
        );

        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            failed.lock().unwrap().push(member.index());
            Ok(ExtractionErrorAction::Continue)
        };
        let mut sink = Collect::default();
        archive
            .with(|options| options.on_member_error(&handler))
            .extract_to(&mut sink)
            .unwrap();
        let failed = failed.into_inner().unwrap();
        assert!(!failed.is_empty(), "{case}");
        for ((member, _), got) in sink.outputs.iter().zip(sink.members()) {
            let index = member.index();
            let told = failed.contains(&index);
            assert!(
                got == whole[index] || told,
                "{case}: {index} is wrong, and nothing says so"
            );
        }
        assert!(!is_unread_solid(archive.test()), "{case}");
        // The call decides, as it does about everything else that decoding salvages.
        assert!(is_unread_solid(
            archive.with(|options| options.salvage(false)).test()
        ));
    }
}

#[test]
fn one_file_that_is_no_volume_is_an_archive_too() {
    let members = members(&SIZES[..6]);
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for (stored, solid) in [(true, false), (false, false), (false, true)] {
            let case = format!("{version:?} stored={stored} solid={solid}");
            let mut builder = Builder::new(version).store(stored).solid(solid);
            for (name, data) in &members {
                builder
                    .add_bytes(name.clone(), data.clone(), None, None)
                    .unwrap();
            }
            let bytes = builder.to_bytes().unwrap();
            let dir = scratch::case("archive-one-file");
            let path = dir.join("one.rar");
            std::fs::write(&path, &bytes).unwrap();
            let reader = Input::reader(Cursor::new(bytes.clone()));
            for source in [Input::from(&path), Input::from(bytes), reader] {
                let archive = Archive::open(source).unwrap();
                assert_eq!(listed(&archive), names(&members), "{case}");
                assert_eq!(read_each(&archive), members, "{case}");
                assert_eq!(extracted(&archive).unwrap(), members, "{case}");
                archive.test().unwrap();
                let listed = archive.members().unwrap();
                let some = [&listed[5], &listed[1], &listed[5]];
                let expected = [5, 1, 5].map(|index: usize| members[index].1.clone());
                assert_eq!(archive.read_many(some).unwrap(), expected, "{case}");
                for (member, (_, data)) in listed.iter().zip(&members) {
                    let mut reader = archive.open_member(member).unwrap();
                    assert_eq!(reader.is_seekable(), member.meta.is_stored, "{case}");
                    let mut read = Vec::new();
                    reader.read_to_end(&mut read).unwrap();
                    assert!(read == *data, "{case}");
                }
            }
        }
    }
}

#[test]
fn a_member_of_another_archive_is_refused() {
    let bytes = single(&[(b"a", b"same")], ArchiveVersion::Rar50);
    let ours = Archive::open(bytes.clone()).unwrap();
    let theirs = Archive::open(bytes.clone()).unwrap();
    let foreign = &theirs.members().unwrap()[0];
    let own = &ours.members().unwrap()[0];
    assert_eq!(own, foreign);
    let parsed = Archive::open(bytes.clone()).unwrap();
    let unowned = parsed.members().unwrap()[0].clone();
    for member in [foreign, &unowned] {
        for error in [
            ours.read(member).unwrap_err(),
            ours.read_many([own, member]).unwrap_err(),
            ours.open_member(member).err().unwrap(),
        ] {
            assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        }
    }
    // A handle with other settings is the same archive, and so is what a sink is given.
    let other = ours.with(|options| options.threads(1));
    assert_eq!(other.read(own).unwrap(), b"same");
    let mut given = None;
    ours.extract_to(|member: &ArchiveMember| {
        given = Some(member.clone());
        Ok(ExtractionDecision::Skip)
    })
    .unwrap();
    assert_eq!(ours.read(&given.unwrap()).unwrap(), b"same");
}

#[test]
fn what_can_not_be_opened_or_read_is_refused() {
    let empty: Vec<Vec<u8>> = Vec::new();
    assert!(Archive::open(empty).is_err());
    let set = set(ArchiveVersion::Rar50, true, false);
    let only = ReadOptions::new().start(VolumeStart::OnlyThis);
    let error = Archive::open_with_options(set.volumes.clone(), only.clone()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    // Nor does one volume alone take those that arrive, which would pass for the whole set.
    let alone = Archive::open_with_options(set.volumes[0].clone(), only).unwrap();
    let error = alone.arriving(later(&set.volumes)).test().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);

    let mut swapped = set.volumes.clone();
    swapped.swap(1, 2);
    let archive = Archive::open(swapped).unwrap();
    let error = archive.members().unwrap_err();
    assert_eq!(*error.root_cause(), Error::VolumeOutOfOrder);
    assert_eq!(error.volume_index(), Some(1));

    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let directory = &archive.members().unwrap()[0];
    for error in [
        archive.read(directory).unwrap_err(),
        archive.read_many([directory]).unwrap_err(),
        archive.open_member(directory).err().unwrap(),
    ] {
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    }
}

#[test]
fn settings_can_change_for_one_call() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"right".to_vec()))
        .volume_size(Some(4096));
    let data = half_noise(9_000, 7, b"secret ");
    builder
        .add_bytes(b"m".to_vec(), data.clone(), None, None)
        .unwrap();
    if !cfg!(feature = "encryption") {
        return;
    }
    let volumes = builder.build_volumes(None).unwrap();
    let archive = Archive::open(volumes).unwrap();
    let member = &archive.members().unwrap()[0];
    assert!(archive.read(member).is_err());
    let password = b"right".to_vec();
    let unlocked = archive.with(|options| options.password(&password[..]));
    assert!(unlocked.read(member).unwrap() == data);
    assert!(archive.read(member).is_err());

    let stop = ReadCancellation::new();
    let stoppable = unlocked.with(|options| options.cancellation(&stop));
    let mut reader = stoppable.open_member(member).unwrap();
    stoppable.test().unwrap();
    stop.cancel();
    assert_eq!(stoppable.test().unwrap_err().kind(), ErrorKind::Cancelled);
    assert!(io::copy(&mut reader, &mut io::sink()).is_err());
    unlocked.test().unwrap();

    fn shared<T: Send + Sync + Clone>(_: &T) {}
    shared(&archive);
}

#[test]
fn a_stored_member_in_one_volume_can_seek() {
    let dir = scratch::case("archive-stored-seek");
    let members = members(&[300, 40]);
    for solid in [false, true] {
        let path = dir.join(format!("solid-{solid}.part1.rar"));
        std::fs::write(&path, rar300_volume(&members, solid, false)).unwrap();
        let archive = Archive::open(&path).unwrap();
        let mut reader = archive.open_member(&archive.members().unwrap()[1]).unwrap();
        assert!(reader.is_seekable(), "solid={solid}");
        reader.seek(SeekFrom::Start(30)).unwrap();
        let mut end = Vec::new();
        reader.read_to_end(&mut end).unwrap();
        assert_eq!(end, members[1].1[30..], "solid={solid}");
    }
}

#[test]
fn every_limit_reaches_the_call_it_is_set_for() {
    let members = members(&[9_000, 9_000]);
    let mut builder = Builder::new(ArchiveVersion::Rar50).solid(true);
    for (name, data) in &members {
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
    }
    let bytes = builder.to_bytes().unwrap();
    let limit = |error: Error| assert_eq!(error.kind(), ErrorKind::ResourceLimit, "{error}");
    for options in [
        ReadOptions::new().max_header_count(1),
        ReadOptions::new().max_header_bytes(1),
    ] {
        limit(Archive::open_with_options(bytes.clone(), options).unwrap_err());
    }
    let archive = Archive::open(bytes).unwrap();
    let last = &archive.members().unwrap()[1];
    limit(
        archive
            .with(|options| options.max_member_output_bytes(8_999))
            .read(last)
            .unwrap_err(),
    );
    // The member before it is decoded for its history, and counts.
    limit(
        archive
            .with(|options| options.max_total_output_bytes(17_999))
            .read(last)
            .unwrap_err(),
    );
    let enough = archive.with(|options| options.max_total_output_bytes(18_000));
    assert!(enough.read(last).unwrap() == members[1].1);
    limit(
        archive
            .with(|options| options.max_reader_workspace_bytes(1))
            .test()
            .unwrap_err(),
    );
    limit(
        archive
            .with(|options| options.max_rar50_dictionary_bytes(1))
            .test()
            .unwrap_err(),
    );

    let skip = |archive: &Archive<'_>| {
        archive.extract_to(|_: &ArchiveMember| Ok(ExtractionDecision::Skip))
    };
    let refused = skip(&archive).unwrap_err();
    assert_eq!(*refused.root_cause(), Error::CannotSkipSolidMember);
    skip(&archive.with(|options| options.solid_skip_budget(18_000))).unwrap();
    limit(skip(&archive.with(|options| options.solid_skip_budget(17_999))).unwrap_err());
}

#[test]
fn a_setting_given_as_none_is_unset() {
    let (name, data) = &members(&[9_000])[0];
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(name.clone(), data.clone(), None, None)
        .unwrap();
    let bytes = builder.to_bytes().unwrap();
    let test = |options| {
        Archive::open_with_options(bytes.clone(), options).and_then(|archive| archive.test())
    };
    type Limit = fn(ReadOptions<'static>, Option<u64>) -> ReadOptions<'static>;
    let limits: [Limit; 7] = [
        |options, limit| options.max_header_count(limit),
        |options, limit| options.max_header_bytes(limit),
        |options, limit| options.max_member_output_bytes(limit),
        |options, limit| options.max_total_output_bytes(limit),
        |options, limit| options.max_reader_workspace_bytes(limit),
        |options, limit| options.max_rar50_dictionary_bytes(limit),
        |options, limit| {
            let scratch = limit.map(|limit| Rar50Scratch::new(std::env::temp_dir(), limit));
            options
                .max_rar50_buffered_member_bytes(1)
                .rar50_scratch(scratch)
        },
    ];
    for (index, limit) in limits.iter().enumerate() {
        let set = limit(ReadOptions::new(), Some(1));
        let error = test(set.clone()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceLimit, "{index}: {error}");
        test(limit(set, None)).unwrap();
    }

    let stop = ReadCancellation::new();
    stop.cancel();
    let set = ReadOptions::new().cancellation(&stop);
    assert_eq!(test(set.clone()).unwrap_err(), Error::Cancelled);
    test(set.cancellation(None)).unwrap();

    // Reading this archive doesn't show whether these are set.
    let set = ReadOptions::new()
        .threads(1)
        .legacy_name_encoding(LegacyNameEncoding::Detect)
        .max_rar50_buffered_member_bytes(1)
        .solid_skip_budget(1)
        .rar50_decode_workers(1);
    let unset = set
        .threads(None)
        .legacy_name_encoding(None)
        .max_rar50_buffered_member_bytes(None)
        .solid_skip_budget(None)
        .rar50_decode_workers(None);
    assert_eq!(format!("{unset:?}"), format!("{:?}", ReadOptions::new()));
}

#[test]
fn an_error_names_the_member_by_index_when_names_repeat() {
    let copies: [(&[u8], &[u8]); 4] = [
        (b"twin", b"the first copy "),
        (b"other", b"something else "),
        (b"twin", b"the second copy"),
        (b"last", b"and the last one"),
    ];
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut bytes = single(&copies, version);
        let at = bytes
            .windows(copies[2].1.len())
            .position(|window| window == copies[2].1)
            .unwrap();
        bytes[at] ^= 1;
        for threads in [1, 2, 8] {
            let case = format!("{version:?} on {threads}");
            let archive =
                Archive::open_with_options(bytes.clone(), ReadOptions::new().threads(threads));
            let archive = archive.unwrap();
            let failed = Mutex::new(Vec::new());
            let handler = |member: &ArchiveMember, _: &Error| {
                failed.lock().unwrap().push(member.index());
                // The member can be used with the archive.
                assert!(archive.read(member).is_err());
                Ok(ExtractionErrorAction::Continue)
            };
            let forgiving = archive.with(|options| options.on_member_error(&handler));
            forgiving.test().unwrap();
            let mut sink = Collect::default();
            forgiving.extract_to(&mut sink).unwrap();
            assert_eq!(sink.finished, [0, 1, 3], "{case}");
            assert_eq!(*failed.lock().unwrap(), [2, 2], "{case}");
            assert_eq!(archive.get(b"twin").unwrap().unwrap().index(), 2);
        }
    }
}

#[test]
fn a_solid_members_error_carries_its_own_index_at_any_thread_count() {
    let members = members(&[40_000; 6]);
    let mut builder = Builder::new(ArchiveVersion::Rar50).solid(true);
    for (name, data) in &members {
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
    }
    let mut bytes = builder.to_bytes().unwrap();
    let parsed = Archive::open(bytes.clone()).unwrap();
    let packed: u64 = parsed
        .members()
        .unwrap()
        .iter()
        .map(|member| member.meta.packed_size)
        .sum();
    // Inside the fourth member's data, past its block header.
    let at = bytes.len() - (packed / 6 * 5 / 2) as usize;
    bytes[at] ^= 0x55;
    let dir = scratch::case("archive-solid-index");
    let mut expected = None;
    for threads in [1, 2, 8] {
        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            assert_eq!(member.meta.name, members[member.index()].0, "{threads}");
            failed.lock().unwrap().push(member.index());
            Ok(ExtractionErrorAction::Continue)
        };
        let options = ReadOptions::new()
            .threads(threads)
            .on_member_error(&handler);
        let archive = Archive::open_with_options(bytes.clone(), options).unwrap();
        archive.test().unwrap();
        archive.extract_to(&mut Collect::default()).unwrap();
        archive
            .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
            .unwrap();
        // Extraction to a directory settles members on other threads.
        archive.extract_all(dir.join(threads.to_string())).unwrap();
        let failed = failed.into_inner().unwrap();
        assert!(!failed.is_empty());
        assert_eq!(failed, failed[..failed.len() / 4].repeat(4), "{threads}");
        assert_eq!(*expected.get_or_insert(failed.clone()), failed, "{threads}");
    }
}

#[test]
fn a_sink_can_stop_and_its_error_is_the_members_own() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let whole = Archive::open(set.volumes.clone()).unwrap();
    let plain = members(&[10, 20, 30, 40]);
    let plain: Vec<_> = plain.iter().map(|(n, d)| (&n[..], &d[..])).collect();
    let file = Archive::open(single(&plain, ArchiveVersion::Rar50)).unwrap();

    struct Refuses(Vec<usize>);
    impl MemberSink for &mut Refuses {
        fn member(&mut self, _: &ArchiveMember) -> rars::Result<ExtractionDecision> {
            Ok(ExtractionDecision::Extract(Box::new(io::sink())))
        }
        fn finished(&mut self, member: &ArchiveMember) -> rars::Result<()> {
            self.0.push(member.index());
            match member.index() {
                1 => Err(io::Error::other("no room").into()),
                _ => Ok(()),
            }
        }
    }
    for archive in [&whole, &file] {
        let mut seen = 0;
        let outcome = archive.extract_to(|_: &ArchiveMember| {
            seen += 1;
            Ok(match seen {
                3 => ExtractionDecision::Stop,
                _ => ExtractionDecision::Skip,
            })
        });
        assert_eq!(outcome.unwrap(), ExtractionOutcome::Stopped);
        assert_eq!(seen, 3);

        let mut sink = Refuses(Vec::new());
        assert!(archive.extract_to(&mut sink).is_err());
        assert_eq!(sink.0, [0, 1]);
        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            failed.lock().unwrap().push(member.index());
            Ok(ExtractionErrorAction::Continue)
        };
        let count = archive.members().unwrap().len();
        let mut sink = Refuses(Vec::new());
        archive
            .with(|options| options.on_member_error(&handler))
            .extract_to(&mut sink)
            .unwrap();
        assert_eq!(sink.0, (0..count).collect::<Vec<_>>());
        assert_eq!(failed.into_inner().unwrap(), [1]);
    }
}

#[test]
fn links_go_to_a_sink_that_takes_them_and_are_left_out_otherwise() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"file".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"next".to_vec(), b"more".to_vec(), None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let mut sink = Collect::default();
        archive.extract_to(&mut sink).unwrap();
        assert_eq!(names(&sink.members()), [b"file", b"next"], "{version:?}");
        assert_eq!(sink.links, [(1, b"file".to_vec())], "{version:?}");
        assert_eq!(sink.finished, [0, 2], "{version:?}");

        let mut seen = Vec::new();
        archive
            .extract_to(|member: &ArchiveMember| {
                seen.push(member.index());
                Ok(ExtractionDecision::Extract(Box::new(io::sink())))
            })
            .unwrap();
        assert_eq!(seen, [0, 2], "{version:?}");
    }
}

#[test]
fn a_sink_is_given_only_the_members_chosen() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        // Out of order and repeated; RAR 1.4 sets hold one member.
        let (chosen, expected): (&[usize], &[usize]) = match set.members.len() {
            1 => (&[0, 0], &[0]),
            _ => (&[5, 1, 2, 5], &[1, 2, 5]),
        };
        let wanted: Vec<_> = expected.iter().map(|&i| set.members[i].clone()).collect();
        let last = set.spans[*expected.last().unwrap()].end;
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        for (archive, from) in [
            (Archive::open(set.volumes.clone()).unwrap(), "given"),
            // No volume past the last one chosen is asked for.
            (first.arriving(later(&set.volumes[..last])), "arriving"),
        ] {
            let case = format!("{} {from}", set.label);
            let mut sink = Collect::default();
            let outcome = archive.extract_members_to(chosen, &mut sink).unwrap();
            assert_eq!(outcome, ExtractionOutcome::Complete, "{case}");
            assert_eq!(sink.finished, expected, "{case}");
            assert!(sink.members() == wanted, "{case}");
        }
    }
}

#[test]
fn a_link_that_can_not_be_made_fails_only_a_sink_that_takes_links() {
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar29)
            .store(!solid)
            .solid(solid);
        builder
            .add_bytes(b"file".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        // Its target would be longer than any path.
        let target = vec![b'x'; 70_000];
        builder
            .add_bytes(b"link".to_vec(), target, None, Some(0o120777))
            .unwrap();
        builder
            .add_bytes(b"next".to_vec(), b"more".to_vec(), None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.extract_to(&mut Collect::default()).is_err());
        let mut seen = Vec::new();
        archive
            .extract_to(|member: &ArchiveMember| {
                seen.push(member.index());
                Ok(ExtractionDecision::Extract(Box::new(io::sink())))
            })
            .unwrap();
        assert_eq!(seen, [0, 2], "solid={solid}");
    }
}

#[test]
fn a_link_left_out_is_not_read() {
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), b"the target".to_vec(), false, None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let at = bytes.windows(10).position(|window| window == b"the target");
    bytes[at.unwrap()] ^= 1;
    let archive = Archive::open(bytes).unwrap();
    assert!(archive.extract_to(&mut Collect::default()).is_err());
    let outcome = archive.extract_to(|_: &ArchiveMember| Ok(ExtractionDecision::Skip));
    assert_eq!(outcome.unwrap(), ExtractionOutcome::Complete);
}

#[test]
fn a_link_not_chosen_is_neither_read_nor_given_to_the_sink() {
    for solid in [false, true] {
        for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
            let mut builder = Builder::new(version).store(!solid).solid(solid);
            for name in [b"before", b"middle"] {
                builder
                    .add_unix_symlink(name.to_vec(), b"the target".to_vec(), false, None, None)
                    .unwrap();
            }
            builder
                .add_bytes(b"file".to_vec(), b"data".to_vec(), None, None)
                .unwrap();
            let mut bytes = builder.to_bytes().unwrap();
            if version == ArchiveVersion::Rar29 && !solid {
                // The first link's own data, which would fail if it were read.
                let at = bytes.windows(10).position(|window| window == b"the target");
                bytes[at.unwrap()] ^= 1;
            }
            let archive = Archive::open(bytes).unwrap();
            let mut sink = Collect::default();
            archive.extract_members_to(&[1, 2], &mut sink).unwrap();
            let case = format!("{version:?} solid={solid}");
            assert_eq!(sink.links, [(1, b"the target".to_vec())], "{case}");
            assert_eq!(sink.finished, [2], "{case}");
        }
    }
}

#[test]
fn choosing_no_member_or_one_there_is_not_asks_the_sink_nothing() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let archive = Archive::open(set.volumes.clone()).unwrap();
    let mut sink = Collect::default();
    let outcome = archive.extract_members_to(&[], &mut sink).unwrap();
    assert_eq!(outcome, ExtractionOutcome::Complete);
    let past = [0, set.members.len()];
    let refused = archive.extract_members_to(&past, &mut sink).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
    assert!(sink.outputs.is_empty());
}

#[test]
fn a_set_reads_the_same_at_any_thread_count() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        for threads in [1, 2, 8] {
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
            assert_whole(&archive, set, &format!("{} on {threads}", set.label));
        }
    }
}
