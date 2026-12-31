#![cfg(feature = "write")]

use crate::data::half_noise;
use rars::{
    ArchiveMember, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error, ErrorKind,
    ExtractedEntryMeta, ExtractionErrorAction, ParsedFile, ReadCancellation,
};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug)]
struct Kind {
    version: ArchiveVersion,
    encrypted: bool,
    stored: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Set {
    Whole,
    // Two volumes in the middle of the split member have headers that don't fit.
    MiddleRefused,
    // One in the middle has another name as well.
    MiddleRenamed,
    EndRefused,
    // The volume with its end says that it goes on.
    EndGoesOn,
    // The volume with its end starts with the next member instead.
    EndGone,
    // A volume it goes on through has a small member too, and the next has none.
    Crowded,
    EndMissing,
}

const REFUSED: [Set; 6] = [
    Set::MiddleRefused,
    Set::MiddleRenamed,
    Set::EndRefused,
    Set::EndGoesOn,
    Set::EndGone,
    Set::Crowded,
];

const FHD_LARGE: u16 = 0x0100;
const FHD_SPLIT_AFTER: u16 = 0x0002;
const HFL_SPLIT_BEFORE: u64 = 0x0008;
const HFL_SPLIT_AFTER: u64 = 0x0010;
const UNKNOWN_SIZE: u64 = 0x0008;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Nothing,
    Open,
    Write,
    CancelledOpen,
    CancelledWrite,
    // The request for this volume.
    Volume(usize),
    CancelledVolume(usize),
}

const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

fn kinds() -> Vec<Kind> {
    let mut kinds = Vec::new();
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for stored in [false, true] {
            for encrypted in [false, true] {
                let can_be = version != ArchiveVersion::Rar14 && cfg!(feature = "encryption");
                if !encrypted || can_be {
                    kinds.push(Kind {
                        version,
                        encrypted,
                        stored,
                    });
                }
            }
        }
    }
    kinds
}

fn for_each_kind(test: impl Fn(Kind) + Sync) {
    std::thread::scope(|scope| {
        for kind in kinds() {
            let test = &test;
            scope.spawn(move || test(kind));
        }
    });
}

impl Kind {
    fn options<'a>(self) -> ArchiveReadOptions<'a> {
        ArchiveReadOptions::with_optional_password(self.encrypted.then_some(b"secret"))
    }

    // A RAR 1.4 set can hold only one member.
    fn members(self) -> &'static [(&'static str, usize)] {
        let all = &[
            ("before", 100),
            ("split", 200_001),
            ("next", 20_001),
            ("after", 200),
        ];
        match self.version {
            ArchiveVersion::Rar14 => &all[1..2],
            _ => all,
        }
    }

    fn volumes(self, set: Set) -> (Vec<ParsedFile>, usize) {
        self.volumes_of(self.members(), set)
    }

    fn volumes_of(self, members: &[(&str, usize)], set: Set) -> (Vec<ParsedFile>, usize) {
        let mut builder = Builder::new(self.version)
            .store(self.stored)
            .password(self.encrypted.then(|| b"secret".to_vec()))
            .volume_size(Some(8192));
        for &(name, len) in members {
            let data = half_noise(len, 0x9e37_79b9, b"text ");
            builder.add_bytes(name.into(), data, None, None).unwrap();
        }
        let mut volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|volume| ArchiveReader::read_owned(volume).unwrap())
            .collect();
        let has_split = |volume: &ParsedFile| volume.members().any(|m| m.meta.name == b"split");
        let end = volumes.iter().rposition(has_split).unwrap();
        assert!(end > 5, "{self:?}");
        for (index, volume) in volumes.iter_mut().enumerate() {
            let refused = match set {
                Set::MiddleRefused => index + 2 == end || index + 1 == end,
                Set::MiddleRenamed => index + 2 == end,
                Set::EndRefused => index == end,
                _ => false,
            };
            forge(volume, refused);
            if set == Set::MiddleRenamed && index + 2 == end {
                rename(volume);
            }
            if set == Set::EndGoesOn && index == end {
                go_on(volume);
            }
            if set == Set::EndGone && index == end {
                keep(volume, |name| name != b"split");
            }
            if set == Set::Crowded && index + 2 == end {
                crowd(volume);
            }
            if set == Set::Crowded && index + 1 == end {
                keep(volume, |_| false);
            }
        }
        if set == Set::EndMissing {
            volumes.truncate(end);
        }
        (volumes, end)
    }
}

// Every volume but the last has the size of what is split across it marked unknown.
fn forge(volume: &mut ParsedFile, refused: bool) {
    match volume {
        ParsedFile::Rar13(archive) => {
            for entry in &mut archive.entries {
                entry.header.method ^= u8::from(refused);
            }
        }
        ParsedFile::Rar15To40(archive) => {
            for block in &mut archive.blocks {
                let rars::rar15_40::Block::File(file) = block else {
                    continue;
                };
                if file.is_split_after() {
                    file.block.flags |= FHD_LARGE;
                    file.unp_size = u64::MAX;
                }
                file.method ^= u8::from(refused && file.name == b"split");
            }
        }
        ParsedFile::Rar50Plus(archive) => {
            for block in &mut archive.blocks {
                let rars::rar50::Block::File(file) = block else {
                    continue;
                };
                if file.is_split_after() {
                    file.file_flags |= UNKNOWN_SIZE;
                }
                let method = u64::from(refused && file.name == b"split");
                file.compression_info ^= method << 7;
            }
        }
        _ => unreachable!("only RAR 1.4 to 5 are under test"),
    }
}

fn keep(volume: &mut ParsedFile, wanted: impl Fn(&[u8]) -> bool) {
    match volume {
        ParsedFile::Rar15To40(archive) => archive.blocks.retain(|block| match block {
            rars::rar15_40::Block::File(file) => wanted(&file.name),
            _ => true,
        }),
        ParsedFile::Rar50Plus(archive) => archive.blocks.retain(|block| match block {
            rars::rar50::Block::File(file) => wanted(&file.name),
            _ => true,
        }),
        _ => unreachable!("a RAR 1.4 volume has nothing else"),
    }
}

fn rename(volume: &mut ParsedFile) {
    let name = b"renamed".to_vec();
    match volume {
        ParsedFile::Rar13(archive) => archive.entries[0].name = name,
        ParsedFile::Rar15To40(archive) => first_rar15(archive).name = name,
        ParsedFile::Rar50Plus(archive) => first_rar50(archive).name = name,
        _ => unreachable!(),
    }
}

fn go_on(volume: &mut ParsedFile) {
    match volume {
        ParsedFile::Rar15To40(archive) => first_rar15(archive).block.flags |= FHD_SPLIT_AFTER,
        ParsedFile::Rar50Plus(archive) => first_rar50(archive).block.flags |= HFL_SPLIT_AFTER,
        _ => unreachable!("a RAR 1.4 volume has nothing else"),
    }
}

fn crowd(volume: &mut ParsedFile) {
    match volume {
        ParsedFile::Rar15To40(archive) => {
            let mut file = first_rar15(archive).clone();
            file.name = b"small".to_vec();
            file.block.flags = 0x8000;
            (file.pack_size, file.unp_size, file.file_crc) = (0, 0, 0);
            file.method = 0x30;
            file.packed_range = file.packed_range.start..file.packed_range.start;
            let at = archive.blocks.iter().rposition(is_rar15_file).unwrap() + 1;
            archive.blocks.insert(at, rars::rar15_40::Block::File(file));
        }
        ParsedFile::Rar50Plus(archive) => {
            let mut file = first_rar50(archive).clone();
            file.name = b"small".to_vec();
            file.block.flags &= !(HFL_SPLIT_BEFORE | HFL_SPLIT_AFTER);
            (file.unpacked_size, file.compression_info) = (0, 0);
            file.file_flags &= !UNKNOWN_SIZE;
            (file.data_crc32, file.hash) = (None, None);
            file.encrypted = false;
            file.block.data_size = Some(0);
            file.block.data_range = file.block.data_range.start..file.block.data_range.start;
            let at = archive.blocks.iter().rposition(is_rar50_file).unwrap() + 1;
            archive.blocks.insert(at, rars::rar50::Block::File(file));
        }
        _ => unreachable!("a RAR 1.4 volume has room for one"),
    }
}

fn is_rar15_file(block: &rars::rar15_40::Block) -> bool {
    matches!(block, rars::rar15_40::Block::File(_))
}

fn is_rar50_file(block: &rars::rar50::Block) -> bool {
    matches!(block, rars::rar50::Block::File(_))
}

fn first_rar15(archive: &mut rars::rar15_40::Archive) -> &mut rars::rar15_40::FileHeader {
    let mut files = archive.blocks.iter_mut().filter_map(|block| match block {
        rars::rar15_40::Block::File(file) => Some(file),
        _ => None,
    });
    files.next().unwrap()
}

fn first_rar50(archive: &mut rars::rar50::Archive) -> &mut rars::rar50::FileHeader {
    let mut files = archive.blocks.iter_mut().filter_map(|block| match block {
        rars::rar50::Block::File(file) => Some(file),
        _ => None,
    });
    files.next().unwrap()
}

type Written = Arc<Mutex<Vec<(String, usize)>>>;

struct Output {
    fails: Fails,
    token: ReadCancellation,
    written: Written,
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.fails {
            Fails::Write => return Err(DENIED.into()),
            Fails::CancelledWrite => self.token.cancel(),
            _ => {}
        }
        // A short write leaves another, at which a cancellation is seen.
        let taken = bytes.len().min(1000);
        self.written.lock().unwrap().last_mut().unwrap().1 += taken;
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
struct Outcome {
    result: rars::Result<()>,
    told: Vec<(String, Error)>,
    written: Vec<(String, usize)>,
    asked: usize,
}

impl Outcome {
    fn of_split(&self) -> &Error {
        let told = self.told.iter().find(|(name, _)| name == "split");
        told.map_or_else(|| self.result.as_ref().unwrap_err(), |(_, error)| error)
    }
}

fn extract(volumes: &[ParsedFile], options: ArchiveReadOptions<'_>, fails: Fails) -> Outcome {
    let token = ReadCancellation::new();
    let told = Mutex::new(Vec::new());
    let tell = |member: &ArchiveMember, error: &Error| {
        let name = member.meta.name_lossy();
        told.lock().unwrap().push((name, error.clone()));
        Ok(ExtractionErrorAction::Continue)
    };
    let written = Written::default();
    let mut asked = 0;
    let arriving = std::iter::from_fn(|| {
        asked += 1;
        if fails == Fails::CancelledVolume(asked) {
            token.cancel();
        }
        if fails == Fails::Volume(asked) {
            return Some(Err(io::Error::from(DENIED).into()));
        }
        volumes.get(asked).cloned().map(Ok)
    });
    let result = volumes[0].extract_with_volumes(
        arriving,
        options
            .with_cancellation(&token)
            .with_member_error_handler(&tell),
        |meta: &ExtractedEntryMeta| {
            let fails = if meta.name == b"split" {
                fails
            } else {
                Fails::Nothing
            };
            if fails == Fails::Open {
                return Err(io::Error::from(DENIED).into());
            }
            if fails == Fails::CancelledOpen {
                token.cancel();
                return Err(Error::Cancelled);
            }
            written.lock().unwrap().push((meta.name_lossy(), 0));
            Ok(Box::new(Output {
                fails,
                token: token.clone(),
                written: written.clone(),
            }))
        },
    );
    let written = written.lock().unwrap().clone();
    Outcome {
        result,
        told: told.into_inner().unwrap(),
        written,
        asked,
    }
}

fn modes(options: ArchiveReadOptions<'_>) -> [ArchiveReadOptions<'_>; 4] {
    let limited = options.with_max_member_output_bytes(300_000);
    [
        options,
        options.with_salvage(true),
        limited,
        limited.with_salvage(true),
    ]
}

#[test]
fn a_refused_volume_costs_only_the_member_it_was_refused_for() {
    for_each_kind(|kind| {
        for set in REFUSED {
            let alone = kind.version == ArchiveVersion::Rar14;
            if alone && matches!(set, Set::EndGoesOn | Set::EndGone | Set::Crowded) {
                continue;
            }
            let (volumes, _) = kind.volumes(set);
            for (mode, options) in modes(kind.options()).into_iter().enumerate() {
                let outcome = extract(&volumes, options, Fails::Nothing);
                let case = format!("{kind:?} {set:?} mode {mode}: {outcome:?}");
                assert_eq!(outcome.result, Ok(()), "{case}");
                assert!(
                    matches!(&outcome.told[..], [(name, Error::InvalidHeader(_))] if name == "split"),
                    "{case}"
                );
                for &(name, len) in kind.members() {
                    let whole = outcome.written.contains(&(name.into(), len));
                    assert_eq!(whole, name != "split", "{name}, {case}");
                }
                let small = outcome.written.contains(&("small".into(), 0));
                assert_eq!(small, set == Set::Crowded, "{case}");
                // Volumes before RAR 2.9 don't say which is the last.
                let marked = matches!(kind.version, ArchiveVersion::Rar29 | ArchiveVersion::Rar50);
                let most = volumes.len() - usize::from(marked);
                assert!(outcome.asked <= most, "{case}");
            }
        }
    });
}

#[test]
#[cfg(feature = "encryption")]
fn a_failed_member_is_passed_over_by_its_parts_that_fit_whatever_their_names() {
    for stored in [false, true] {
        let kind = Kind {
            version: ArchiveVersion::Rar50,
            encrypted: true,
            stored,
        };
        let (mut volumes, end) = kind.volumes(Set::Whole);
        volumes[1..=end].iter_mut().for_each(rename);
        let wrong = ArchiveReadOptions::with_password(b"wrong");
        let outcome = extract(&volumes, wrong, Fails::Nothing);
        let told: Vec<_> = outcome.told.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(told, ["before", "split", "next", "after"]);
    }
}

#[test]
fn another_members_volumes_are_not_passed_over_in_silence() {
    // Before RAR 2.9 no volume says which one it is, so nothing tells that one is absent.
    let mut builder = Builder::new(ArchiveVersion::Rar20)
        .store(true)
        .volume_size(Some(2048));
    for (name, len) in [("split", 9_001), ("next", 9_002), ("after", 200)] {
        let data = half_noise(len, 0x9e37_79b9, b"text ");
        builder.add_bytes(name.into(), data, None, None).unwrap();
    }
    let volumes: Vec<_> = builder
        .build_volumes(None)
        .unwrap()
        .into_iter()
        .map(|volume| ArchiveReader::read_owned(volume).unwrap())
        .collect();
    let end = volumes
        .iter()
        .position(|volume| volume.members().any(|m| m.meta.name == b"next"))
        .unwrap();
    // From here on "next" goes on through a volume, or ends in one.
    for absent in [end..end + 1, end..volumes.len() - 1] {
        let mut volumes = volumes.clone();
        volumes.drain(absent);
        let outcome = extract(&volumes, ArchiveReadOptions::new(), Fails::Nothing);
        let error = outcome.result.as_ref().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArchive, "{outcome:?}");
    }
}

#[test]
fn a_member_that_lacks_a_volume_is_not_said_to_exceed_a_limit() {
    for kind in kinds() {
        let (volumes, _) = kind.volumes(Set::EndMissing);
        for (mode, options) in modes(kind.options()).into_iter().enumerate() {
            let outcome = extract(&volumes, options, Fails::Nothing);
            let error = outcome.of_split().root_cause();
            assert_eq!(error, &Error::MissingVolume, "{kind:?} mode {mode}");
        }
    }
}

#[test]
fn a_volume_a_member_lacks_hides_no_failure_of_its_output() {
    for_each_kind(|kind| {
        let options = kind.options().with_salvage(true);
        let whole = kind.volumes(Set::Whole).0;
        for set in [Set::EndMissing, Set::MiddleRefused, Set::EndRefused] {
            let volumes = kind.volumes(set).0;
            let written = extract(&volumes, options, Fails::Nothing).written;
            let split = written.iter().find(|(name, _)| name == "split").unwrap();
            assert!(split.1 > 1000, "{kind:?} {set:?}: {written:?}");
            for fails in [
                Fails::Open,
                Fails::Write,
                Fails::CancelledOpen,
                Fails::CancelledWrite,
            ] {
                let [lacking, whole] = [&volumes, &whole].map(|volumes| {
                    let outcome = extract(volumes, options, fails);
                    let error = outcome.result.unwrap_err();
                    let names = |context: &&Error| matches!(context, Error::AtEntry { .. });
                    let named = error.contexts().filter(names).count();
                    (error.kind(), named, outcome.told)
                });
                let opened = matches!(fails, Fails::Write | Fails::CancelledWrite);
                assert_eq!(whole.1, usize::from(opened), "{kind:?} {fails:?}");
                assert_eq!(lacking, whole, "{kind:?} {set:?} {fails:?}");
            }
        }
    });
}

#[test]
fn a_member_cancelled_between_its_volumes_is_named() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let kind = Kind {
            version,
            encrypted: false,
            stored: true,
        };
        let (volumes, end) = kind.volumes(Set::Whole);
        let outcome = extract(&volumes, kind.options(), Fails::CancelledVolume(end));
        let error = outcome.result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
        assert_eq!(
            error.entry_context(),
            Some((&b"split"[..], "extracting")),
            "{kind:?}"
        );
    }
}

#[test]
fn no_failure_is_hidden_on_the_way_past_a_refused_volume() {
    for kind in kinds() {
        let (volumes, end) = kind.volumes(Set::MiddleRefused);
        for options in modes(kind.options()) {
            for index in [end - 1, end] {
                for (fails, reported) in [
                    (Fails::Volume(index), ErrorKind::Io),
                    (Fails::CancelledVolume(index), ErrorKind::Cancelled),
                ] {
                    let outcome = extract(&volumes, options, fails);
                    let error = outcome.result.unwrap_err();
                    assert_eq!(error.kind(), reported, "{kind:?} {fails:?}: {error}");
                    assert_eq!(outcome.told, [], "{kind:?} {fails:?}");
                }
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_wrong_rar50_password_is_told_before_any_volume_is_waited_for() {
    for stored in [false, true] {
        let kind = Kind {
            version: ArchiveVersion::Rar50,
            encrypted: true,
            stored,
        };
        for set in [Set::Whole, Set::EndMissing, Set::MiddleRefused] {
            let (volumes, _) = kind.volumes(set);
            for options in modes(ArchiveReadOptions::with_password(b"wrong")) {
                let outcome = extract(&volumes, options, Fails::Nothing);
                let error = outcome.of_split();
                assert_eq!(
                    error.kind(),
                    ErrorKind::BadPassword,
                    "{stored} {set:?}: {error}"
                );
            }
        }
        let (volumes, end) = kind.volumes(Set::Whole);
        let wrong = ArchiveReadOptions::with_password(b"wrong");
        let outcome = extract(&volumes, wrong, Fails::Volume(end));
        assert_eq!(outcome.of_split().kind(), ErrorKind::BadPassword);

        let (volumes, _) = kind.volumes_of(&[("split", 200_001)], Set::Whole);
        let mut asked = 0;
        let result = volumes[0].extract_with_volumes(
            std::iter::from_fn(|| {
                asked += 1;
                volumes.get(asked).cloned().map(Ok)
            }),
            ArchiveReadOptions::with_password(b"wrong"),
            |_| Ok(Box::new(io::sink())),
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::BadPassword);
        assert_eq!(asked, 0, "{stored}");
    }
}
