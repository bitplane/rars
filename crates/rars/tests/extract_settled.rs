#![cfg(feature = "write")]

use crate::sinks;
use sinks::SyncCapture;

use rars::extract_engine::{walk_selected_volumes, walk_volumes, VolumeSet};
use rars::output_links::{extract_settled, settle_in_order, Select, Settled};
use rars::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ErrorKind, ExtractionErrorAction,
    ReadCancellation,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

type Opened = Arc<Mutex<Vec<(Vec<u8>, Arc<Mutex<Vec<u8>>>)>>>;

#[derive(Debug, Clone, Copy)]
enum Source<'a> {
    ParsedFile(&'a rars::ParsedFile),
    Volumes(&'a [rars::ParsedFile]),
}

struct Run {
    events: Vec<String>,
    kept: Vec<(String, Vec<u8>)>,
    result: Result<(), ErrorKind>,
}

fn run(source: Source<'_>, options: ArchiveReadOptions<'_>) -> Run {
    run_with(source, options, Case::default())
}

#[derive(Default, Clone, Copy)]
struct Case<'a> {
    on_error: Option<ExtractionErrorAction>,
    select: Option<&'a Select<'a>>,
    cancel_at: Option<(&'a str, &'a ReadCancellation)>,
    in_order: bool,
}

fn run_with(source: Source<'_>, options: ArchiveReadOptions<'_>, case: Case<'_>) -> Run {
    let Case {
        on_error,
        select,
        cancel_at,
        in_order,
    } = case;
    let events = Arc::new(Mutex::new(Vec::new()));
    let handler = |member: &rars::ArchiveMember, _: &rars::Error| {
        let event = format!("fail {}", name(&member.meta.name));
        events.lock().unwrap().push(event);
        Ok(on_error.expect("handler set only with an answer"))
    };
    let options = match on_error {
        Some(_) => options.with_member_error_handler(&handler),
        None => options,
    };
    let opened: Opened = Arc::default();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let open = |meta: &rars::ExtractedEntryMeta| -> rars::Result<Box<dyn std::io::Write + Send>> {
        let data = Arc::new(Mutex::new(Vec::new()));
        opened
            .lock()
            .unwrap()
            .push((meta.name.clone(), data.clone()));
        events
            .lock()
            .unwrap()
            .push(format!("open {}", name(&meta.name)));
        if let Some((at, token)) = cancel_at {
            if meta.name == at.as_bytes() {
                token.cancel();
            }
        }
        Ok(Box::new(SyncCapture(data)))
    };
    let link = |meta: &rars::ExtractedEntryMeta, link: rars::ExtractedLink<'_>| {
        let event = format!("link {} {}", name(&meta.name), name(link.target()));
        events.lock().unwrap().push(event);
        Ok(())
    };
    let settled = {
        let events = events.clone();
        let opened = opened.clone();
        let kept = kept.clone();
        move |meta: &rars::ExtractedEntryMeta, outcome| {
            let mut opened = opened.lock().unwrap();
            assert!(!opened.is_empty(), "only opened members settle");
            let (opened_name, data) = opened.remove(0);
            assert_eq!(
                opened_name, meta.name,
                "members settle in the order they open"
            );
            let event = format!("settle {} {outcome:?}", name(&meta.name));
            events.lock().unwrap().push(event);
            if outcome != Settled::Failed {
                assert_eq!(
                    Arc::strong_count(&data),
                    1,
                    "a member's writer is dropped before it settles"
                );
                let output = data.lock().unwrap().clone();
                kept.lock().unwrap().push((name(&meta.name), output));
            }
            Ok(())
        }
    };
    if in_order {
        assert!(select.is_none(), "the walk driven chooses nothing");
    }
    let result = match source {
        Source::ParsedFile(archive) if !in_order => {
            extract_settled(archive, options, select, open, link, settled)
        }
        Source::ParsedFile(archive) => {
            settle_in_order(options, open, link, settled, |read, open, link| {
                archive.extract_with_links(read, open, link)
            })
        }
        // As `extract_engine::extract_volumes` and `extract_selected_volumes` settle them.
        Source::Volumes(volumes) => {
            let chosen = select.map(|select| chosen(volumes, select));
            settle_in_order(options, open, link, settled, |read, open, link| {
                let mut open = |_: usize, meta: &rars::ExtractedEntryMeta| open(meta);
                match &chosen {
                    None => walk_volumes(volumes, read, &mut open, link),
                    Some(members) => walk_selected_volumes(
                        VolumeSet::Opened(volumes),
                        read,
                        members,
                        &mut open,
                        link,
                    ),
                }
            })
        }
    };
    assert!(
        opened.lock().unwrap().is_empty(),
        "every member opened settles"
    );
    let events = std::mem::take(&mut *events.lock().unwrap());
    let kept = std::mem::take(&mut *kept.lock().unwrap());
    Run {
        events,
        kept,
        result: result.map_err(|error| error.kind()),
    }
}

// A member split across volumes counts once.
fn chosen(volumes: &[rars::ParsedFile], select: &Select<'_>) -> HashSet<usize> {
    volumes
        .iter()
        .flat_map(rars::ParsedFile::members)
        .filter(|member| !member.meta.is_split_before)
        .enumerate()
        .filter(|(index, member)| select(*index, member))
        .map(|(index, _)| index)
        .collect()
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn archive(version: ArchiveVersion, members: &[(&str, &[u8])]) -> rars::ParsedFile {
    let mut builder = Builder::new(version).store(true);
    for (member, data) in members {
        builder
            .add_bytes(member.as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
}

#[test]
fn every_member_opened_settles_verified_in_archive_order() {
    let archive = archive(ArchiveVersion::Rar29, &[("a", b"first"), ("b", b"second")]);
    for threads in threads() {
        let run = run(
            Source::ParsedFile(&archive),
            ArchiveReadOptions::new().with_threads(threads),
        );

        assert_eq!(run.result, Ok(()), "threads={threads}");
        if threads == 1 {
            assert_eq!(
                run.events,
                ["open a", "settle a Verified", "open b", "settle b Verified"]
            );
        }
        assert_eq!(
            settled_order(&run.events),
            ["settle a Verified", "settle b Verified"],
            "threads={threads}"
        );
        assert_eq!(
            run.kept,
            [
                ("a".to_string(), b"first".to_vec()),
                ("b".to_string(), b"second".to_vec())
            ],
            "threads={threads}"
        );
    }
}

const FAMILIES: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

const VOLUME_FAMILIES: [ArchiveVersion; 4] = [
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

const BROKEN: &[u8] = b"this member's stored bytes get one flipped";

fn break_member(mut bytes: Vec<u8>) -> Vec<u8> {
    let at = bytes
        .windows(BROKEN.len())
        .position(|window| window == BROKEN)
        .expect("stored payload is in the archive");
    bytes[at + 4] ^= 1;
    bytes
}

fn with_a_broken_member(version: ArchiveVersion) -> rars::ParsedFile {
    let mut builder = Builder::new(version).store(true);
    for (member, data) in [("a", &b"first"[..]), ("bad", BROKEN), ("c", b"third")] {
        builder
            .add_bytes(member.as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    ArchiveReader::read_owned(break_member(builder.to_bytes().unwrap())).unwrap()
}

// Parallel decoding opens members ahead of the ones settling, and never opens
// one that fails, so opens and a failed member's own settle are left out.
fn settled_order(events: &[String]) -> Vec<String> {
    for (index, event) in events.iter().enumerate() {
        let Some(member) = event
            .strip_prefix("settle ")
            .and_then(|e| e.strip_suffix(" Failed"))
        else {
            continue;
        };
        assert!(
            events[..index].contains(&format!("open {member}")),
            "{events:?}"
        );
        if let Some(next) = events.get(index + 1) {
            if next.starts_with("fail ") {
                assert_eq!(*next, format!("fail {member}"), "{events:?}");
            }
        }
    }
    events
        .iter()
        .filter(|event| !event.starts_with("open ") && !event.ends_with(" Failed"))
        .cloned()
        .collect()
}

fn threads() -> [usize; 3] {
    [1, 2, 8]
}

#[test]
fn a_failed_member_settles_failed_before_the_handler_hears_of_it() {
    for version in FAMILIES {
        let archive = with_a_broken_member(version);
        for threads in threads() {
            let case = format!("{version:?} threads={threads}");
            let options = ArchiveReadOptions::new().with_threads(threads);
            let source = Source::ParsedFile(&archive);

            let carried_on = run_with(source, options, continuing());
            assert_eq!(carried_on.result, Ok(()), "{case}");
            assert_eq!(
                settled_order(&carried_on.events),
                ["settle a Verified", "fail bad", "settle c Verified"],
                "{case}: {:?}",
                carried_on.events
            );

            let aborted = run_with(
                source,
                options,
                Case {
                    on_error: Some(ExtractionErrorAction::Abort),
                    ..Case::default()
                },
            );
            assert_eq!(aborted.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert_eq!(
                settled_order(&aborted.events),
                ["settle a Verified", "fail bad"],
                "{case}: {:?}",
                aborted.events
            );

            let unhandled = run(source, options);
            assert_eq!(unhandled.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert_eq!(
                settled_order(&unhandled.events),
                ["settle a Verified"],
                "{case}: {:?}",
                unhandled.events
            );
            assert_eq!(
                unhandled.kept,
                [("a".to_string(), b"first".to_vec())],
                "{case}"
            );
        }
    }
}

fn continuing<'a>() -> Case<'a> {
    Case {
        on_error: Some(ExtractionErrorAction::Continue),
        ..Case::default()
    }
}

#[test]
fn a_link_after_a_failed_member_comes_once_it_has_settled() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder
            .add_bytes(b"bad".to_vec(), BROKEN.to_vec(), None, None)
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"c".to_vec(), b"third".to_vec(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(break_member(builder.to_bytes().unwrap())).unwrap();
        for threads in threads() {
            let options = ArchiveReadOptions::new().with_threads(threads);

            let run = run_with(Source::ParsedFile(&archive), options, continuing());

            assert_eq!(run.result, Ok(()), "{version:?} threads={threads}");
            assert_eq!(
                settled_order(&run.events),
                [
                    "settle a Verified",
                    "fail bad",
                    "link link a",
                    "settle c Verified"
                ],
                "{version:?} threads={threads}: {:?}",
                run.events
            );
        }
    }
}

#[test]
fn cancelling_settles_what_was_opened_and_stops() {
    for version in FAMILIES {
        let archive = archive(
            version,
            &[("a", b"first"), ("b", b"second"), ("c", b"third")],
        );
        for threads in threads() {
            let token = ReadCancellation::new();
            let options = ArchiveReadOptions::new()
                .with_threads(threads)
                .with_cancellation(&token);

            let run = run_with(
                Source::ParsedFile(&archive),
                options,
                Case {
                    cancel_at: Some(("b", &token)),
                    ..continuing()
                },
            );

            let case = format!("{version:?} threads={threads}");
            assert_eq!(run.result, Err(ErrorKind::Cancelled), "{case}");
            assert!(
                !run.events.iter().any(|event| event == "open c"),
                "{case}: {:?}",
                run.events
            );
            assert!(
                !run.events
                    .iter()
                    .any(|event| event.starts_with("settle b Verified")),
                "{case}: {:?}",
                run.events
            );
        }
    }
}

fn filler(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n * 7 % 251) as u8).collect()
}

fn read_volumes(volumes: Vec<Vec<u8>>) -> Vec<rars::ParsedFile> {
    let mut volumes = volumes;
    let holding = volumes
        .iter()
        .position(|volume| volume.windows(BROKEN.len()).any(|w| w == BROKEN))
        .expect("the broken payload sits whole in one volume");
    volumes[holding] = break_member(std::mem::take(&mut volumes[holding]));
    volumes
        .into_iter()
        .map(|volume| ArchiveReader::read_owned(volume).unwrap())
        .collect()
}

// RAR 1.5 has no links.
fn has_link(version: ArchiveVersion) -> bool {
    version != ArchiveVersion::Rar15
}

fn volume_set(version: ArchiveVersion) -> Vec<rars::ParsedFile> {
    use crate::family_writers::rar15_40::{
        set_host, write_volumes_to, StreamingEntry, WriterOptions,
    };
    use rars::rar15_40::{CollectedVolumes, EntrySource, MemberCoding};
    let members: [(&str, Vec<u8>); 3] = [
        ("a", b"first".to_vec()),
        ("bad", BROKEN.to_vec()),
        ("c", filler(6000)),
    ];
    if version.family() == rars::ArchiveFamily::Rar50Plus {
        let mut builder = Builder::new(version).store(true).volume_size(Some(3000));
        for (member, data) in members {
            if member == "c" {
                builder
                    .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
                    .unwrap();
            }
            builder
                .add_bytes(member.as_bytes().to_vec(), data, None, None)
                .unwrap();
        }
        return read_volumes(builder.build_volumes(None).unwrap());
    }
    let entry = |member: &str, data: Vec<u8>, attr: u32, host: u8| {
        StreamingEntry::new(member.as_bytes().to_vec(), EntrySource::from_bytes(data))
            .with_file_attr(attr)
            .with_host_os(host)
    };
    let mut entries: Vec<StreamingEntry> = members
        .into_iter()
        .map(|(member, data)| entry(member, data, 0o100644, 3))
        .collect();
    if has_link(version) {
        entries.insert(2, entry("link", b"a".to_vec(), 0o100777, 3));
    }
    let mut sink = CollectedVolumes::new();
    write_volumes_to(
        &entries,
        WriterOptions::new(version, rars::FeatureSet::store_only()),
        MemberCoding::Stored,
        3000,
        &mut sink,
        &rars::WriterResources::default(),
        None,
    )
    .unwrap();
    let mut volumes = sink.take();
    if has_link(version) {
        // The link is whole in the one volume that holds it.
        let holder = volumes
            .iter_mut()
            .find(|volume| {
                let archive = rars::rar15_40::Archive::parse(volume).unwrap();
                let found = archive.files().any(|file| file.name == b"link");
                found
            })
            .unwrap();
        set_host(holder, b"link", 3, 0o120777);
    }
    read_volumes(volumes)
}

#[test]
fn volume_sets_settle_as_single_archives_do() {
    for version in VOLUME_FAMILIES {
        let volumes = volume_set(version);
        assert!(volumes.len() > 1, "{version:?}");
        for threads in threads() {
            let case = format!("{version:?} threads={threads}");
            let options = ArchiveReadOptions::new().with_threads(threads);
            let source = Source::Volumes(&volumes);

            let carried_on = run_with(source, options, continuing());
            assert_eq!(carried_on.result, Ok(()), "{case}");
            let mut expected = vec!["settle a Verified", "fail bad", "settle c Verified"];
            if has_link(version) {
                expected.insert(2, "link link a");
            }
            assert_eq!(
                settled_order(&carried_on.events),
                expected,
                "{case}: {:?}",
                carried_on.events
            );
            assert_eq!(
                carried_on.kept,
                [
                    ("a".to_string(), b"first".to_vec()),
                    ("c".to_string(), filler(6000))
                ],
                "{case}"
            );

            let aborted = run_with(
                source,
                options,
                Case {
                    on_error: Some(ExtractionErrorAction::Abort),
                    ..Case::default()
                },
            );
            assert_eq!(aborted.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert_eq!(
                settled_order(&aborted.events),
                ["settle a Verified", "fail bad"],
                "{case}: {:?}",
                aborted.events
            );

            let unhandled = run(source, options);
            assert_eq!(unhandled.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert_eq!(
                settled_order(&unhandled.events),
                ["settle a Verified"],
                "{case}: {:?}",
                unhandled.events
            );
        }
    }
}

#[test]
fn a_rar13_volume_set_settles_its_split_member() {
    let mut data = BROKEN.to_vec();
    data.extend(filler(6000));
    let mut builder = Builder::new(ArchiveVersion::Rar13)
        .store(true)
        .volume_size(Some(4096));
    builder
        .add_bytes(b"bad".to_vec(), data, None, None)
        .unwrap();
    let volumes = read_volumes(builder.build_volumes(None).unwrap());
    let clean = {
        let mut builder = Builder::new(ArchiveVersion::Rar13)
            .store(true)
            .volume_size(Some(4096));
        builder
            .add_bytes(b"whole".to_vec(), filler(6000), None, None)
            .unwrap();
        builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|volume| ArchiveReader::read_owned(volume).unwrap())
            .collect::<Vec<_>>()
    };
    for threads in threads() {
        let options = ArchiveReadOptions::new().with_threads(threads);

        let whole = run(Source::Volumes(&clean), options);
        assert_eq!(whole.result, Ok(()));
        assert_eq!(whole.events, ["open whole", "settle whole Verified"]);

        let carried_on = run_with(Source::Volumes(&volumes), options, continuing());
        assert_eq!(carried_on.result, Ok(()));
        assert_eq!(
            carried_on.events,
            ["open bad", "settle bad Failed", "fail bad"]
        );
    }
}

#[test]
fn salvage_keeps_a_member_the_handler_carries_on_past() {
    let mut damaged = BROKEN.to_vec();
    damaged[4] ^= 1;
    for version in FAMILIES {
        let archive = with_a_broken_member(version);
        for threads in threads() {
            let case = format!("{version:?} threads={threads}");
            let options = ArchiveReadOptions::new()
                .with_threads(threads)
                .with_salvage(true);
            let source = Source::ParsedFile(&archive);

            let carried_on = run_with(source, options, continuing());
            assert_eq!(carried_on.result, Ok(()), "{case}");
            assert_eq!(
                carried_on.events,
                [
                    "open a",
                    "settle a Verified",
                    "open bad",
                    "fail bad",
                    "settle bad KeptBroken",
                    "open c",
                    "settle c Verified"
                ],
                "{case}"
            );
            assert_eq!(
                carried_on.kept[1],
                ("bad".to_string(), damaged.clone()),
                "{case}"
            );

            let aborted = run_with(
                source,
                options,
                Case {
                    on_error: Some(ExtractionErrorAction::Abort),
                    ..Case::default()
                },
            );
            assert_eq!(aborted.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert_eq!(
                aborted.events,
                [
                    "open a",
                    "settle a Verified",
                    "open bad",
                    "fail bad",
                    "settle bad Failed"
                ],
                "{case}"
            );
        }
    }
}

fn only<'a>(indices: &'a [usize]) -> impl Fn(usize, &rars::ArchiveMember) -> bool + 'a {
    move |index, _| indices.contains(&index)
}

#[test]
fn a_selection_opens_only_what_it_chooses_and_reads_no_further() {
    for version in FAMILIES {
        let archive = with_a_broken_member(version);
        for threads in threads() {
            let case = format!("{version:?} threads={threads}");
            let options = ArchiveReadOptions::new().with_threads(threads);
            let source = Source::ParsedFile(&archive);

            let first = only(&[0]);
            let before_the_damage = run_with(
                source,
                options,
                Case {
                    select: Some(&first),
                    ..Case::default()
                },
            );
            assert_eq!(before_the_damage.result, Ok(()), "{case}");
            assert_eq!(
                before_the_damage.events,
                ["open a", "settle a Verified"],
                "{case}"
            );

            let last = only(&[2]);
            let past_the_damage = run_with(
                source,
                options,
                Case {
                    select: Some(&last),
                    ..Case::default()
                },
            );
            assert_eq!(past_the_damage.result, Ok(()), "{case}");
            assert_eq!(
                past_the_damage.events,
                ["open c", "settle c Verified"],
                "{case}"
            );
        }
    }
}

#[test]
fn a_solid_member_left_out_still_feeds_the_ones_after_it() {
    let text = |n: u8| b"solid history carries over ".repeat(40 + usize::from(n));
    for version in FAMILIES {
        let mut builder = Builder::new(version).solid(true);
        for (index, member) in ["a", "b", "c"].into_iter().enumerate() {
            builder
                .add_bytes(member.as_bytes().to_vec(), text(index as u8), None, None)
                .unwrap();
        }
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.is_solid(), "{version:?}");
        let last = only(&[2]);

        for threads in threads() {
            let run = run_with(
                Source::ParsedFile(&archive),
                ArchiveReadOptions::new().with_threads(threads),
                Case {
                    select: Some(&last),
                    ..Case::default()
                },
            );

            assert_eq!(run.result, Ok(()), "{version:?} threads={threads}");
            assert_eq!(
                run.events,
                ["open c", "settle c Verified"],
                "{version:?} threads={threads}"
            );
            assert_eq!(
                run.kept,
                [("c".to_string(), text(2))],
                "{version:?} threads={threads}"
            );
        }
    }
}

#[test]
fn a_selection_over_a_volume_set_leaves_out_members_and_links() {
    for version in VOLUME_FAMILIES {
        let volumes = volume_set(version);
        let c = if has_link(version) { 3 } else { 2 };
        let chosen = [0, c];
        let select = only(&chosen);

        for threads in threads() {
            let run = run_with(
                Source::Volumes(&volumes),
                ArchiveReadOptions::new().with_threads(threads),
                Case {
                    select: Some(&select),
                    ..continuing()
                },
            );

            assert_eq!(run.result, Ok(()), "{version:?} threads={threads}");
            assert!(
                !run.events
                    .iter()
                    .any(|event| event.starts_with("open bad") || event.starts_with("link ")),
                "{version:?} threads={threads}: {:?}",
                run.events
            );
            assert_eq!(
                run.kept,
                [
                    ("a".to_string(), b"first".to_vec()),
                    ("c".to_string(), filler(6000))
                ],
                "{version:?} threads={threads}"
            );
        }
    }
}

#[test]
fn a_selected_link_after_a_failed_selected_member_comes_once_it_has_settled() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        for (member, data) in [
            ("a", &b"first"[..]),
            ("skipped", b"second"),
            ("bad", BROKEN),
        ] {
            builder
                .add_bytes(member.as_bytes().to_vec(), data.to_vec(), None, None)
                .unwrap();
        }
        builder
            .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"c".to_vec(), b"third".to_vec(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(break_member(builder.to_bytes().unwrap())).unwrap();
        let chosen = only(&[0, 2, 3, 4]);

        for threads in threads() {
            let run = run_with(
                Source::ParsedFile(&archive),
                ArchiveReadOptions::new().with_threads(threads),
                Case {
                    select: Some(&chosen),
                    ..continuing()
                },
            );

            assert_eq!(run.result, Ok(()), "{version:?} threads={threads}");
            assert_eq!(
                run.events,
                [
                    "open a",
                    "settle a Verified",
                    "open bad",
                    "settle bad Failed",
                    "fail bad",
                    "link link a",
                    "open c",
                    "settle c Verified"
                ],
                "{version:?} threads={threads}"
            );
        }
    }
}

#[test]
fn a_selected_legacy_link_is_made_before_a_later_member_aborts() {
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"bad".to_vec(), BROKEN.to_vec(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(break_member(builder.to_bytes().unwrap())).unwrap();
        let all = only(&[0, 1, 2]);

        let run = run_with(
            Source::ParsedFile(&archive),
            ArchiveReadOptions::new(),
            Case {
                on_error: Some(ExtractionErrorAction::Abort),
                select: Some(&all),
                ..Case::default()
            },
        );

        assert_eq!(run.result, Err(ErrorKind::ChecksumMismatch), "{version:?}");
        assert_eq!(
            run.events,
            [
                "open a",
                "settle a Verified",
                "link link a",
                "open bad",
                "settle bad Failed",
                "fail bad"
            ],
            "{version:?}"
        );
    }
}

// Writing in place or flattened needs every earlier member settled before the next opens.
fn opened_one_at_a_time(events: &[String]) -> bool {
    let mut open = 0usize;
    for event in events {
        if event.starts_with("open ") {
            if open > 0 {
                return false;
            }
            open += 1;
        } else if event.starts_with("settle ") {
            open -= 1;
        }
    }
    true
}

#[test]
fn settling_in_order_opens_each_member_once_the_one_before_has_settled() {
    let volume_sets = VOLUME_FAMILIES.map(volume_set);
    let archives = FAMILIES.map(with_a_broken_member);
    let sources = archives
        .iter()
        .map(Source::ParsedFile)
        .chain(volume_sets.iter().map(|set| Source::Volumes(set)));
    for source in sources {
        for threads in threads() {
            let options = ArchiveReadOptions::new().with_threads(threads);
            let in_order = |on_error| Case {
                on_error,
                in_order: true,
                ..Case::default()
            };

            let carried_on = run_with(
                source,
                options,
                in_order(Some(ExtractionErrorAction::Continue)),
            );
            let case = format!("{source:?} threads={threads}: {:?}", carried_on.events);
            assert_eq!(carried_on.result, Ok(()), "{case}");
            assert!(opened_one_at_a_time(&carried_on.events), "{case}");
            let kept: Vec<_> = carried_on
                .kept
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            assert_eq!(kept, ["a", "c"], "{case}");

            let unhandled = run_with(source, options, in_order(None));
            let case = format!("{source:?} threads={threads}: {:?}", unhandled.events);
            assert_eq!(unhandled.result, Err(ErrorKind::ChecksumMismatch), "{case}");
            assert!(opened_one_at_a_time(&unhandled.events), "{case}");
            assert_eq!(
                settled_order(&unhandled.events),
                ["settle a Verified"],
                "{case}"
            );
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_selected_legacy_link_is_made_when_the_next_member_fails_before_it_opens() {
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"secret".to_vec(), b"hidden".to_vec(), None, None)
            .unwrap();
        builder
            .set_entry_encryption(b"secret", Some(b"password".to_vec()), None)
            .unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        let all = only(&[0, 1, 2]);

        let run = run_with(
            Source::ParsedFile(&archive),
            ArchiveReadOptions::new(),
            Case {
                select: Some(&all),
                ..Case::default()
            },
        );

        assert_eq!(run.result, Err(ErrorKind::PasswordRequired), "{version:?}");
        assert!(
            run.events.iter().any(|event| event == "link link a"),
            "{version:?}: {:?}",
            run.events
        );
    }
}

#[test]
fn a_link_left_out_of_a_solid_selection_is_not_made() {
    let text = b"solid history carries over ".repeat(40);
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).solid(true);
        builder
            .add_bytes(b"a".to_vec(), text.clone(), None, None)
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"c".to_vec(), text.clone(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.is_solid(), "{version:?}");

        for (chosen, events) in [
            (&[2][..], &["open c", "settle c Verified"][..]),
            (&[1, 2], &["link link a", "open c", "settle c Verified"]),
        ] {
            let select = only(chosen);
            for threads in threads() {
                let run = run_with(
                    Source::ParsedFile(&archive),
                    ArchiveReadOptions::new().with_threads(threads),
                    Case {
                        select: Some(&select),
                        ..Case::default()
                    },
                );
                let case = format!("{version:?} {chosen:?} threads={threads}");
                assert_eq!(run.result, Ok(()), "{case}");
                assert_eq!(run.events, events, "{case}");
                assert_eq!(run.kept, [("c".to_string(), text.clone())], "{case}");
            }
        }
    }
}

/// How a member fails.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Failing {
    /// Before its output opens.
    Password,
    /// Before its output opens.
    Limit,
    /// While it decodes, or at its checksum.
    Damage,
    /// At its checksum.
    Checksum,
}

fn failing() -> Vec<Failing> {
    let mut failing = vec![Failing::Limit, Failing::Damage, Failing::Checksum];
    if cfg!(feature = "encryption") {
        failing.push(Failing::Password);
    }
    failing
}

const FIRST: &[u8] = b"first";

// `a`, then `a` again, which fails, then `z`; `between` puts another member between the two.
fn repeated_name(
    version: ArchiveVersion,
    failing: Failing,
    between: bool,
    solid: bool,
) -> rars::ParsedFile {
    let mut builder = Builder::new(version)
        .allow_duplicate_names(true)
        .store(failing == Failing::Checksum)
        .solid(solid);
    let mut add = |member: &[u8], data: Vec<u8>| {
        builder
            .add_bytes(member.to_vec(), data, None, None)
            .unwrap();
    };
    add(b"a", FIRST.to_vec());
    if between {
        add(b"m", b"between".to_vec());
    }
    let broken = match failing {
        Failing::Checksum => BROKEN.to_vec(),
        _ => (0..4000u32)
            .flat_map(|n| (n * n / 7).to_le_bytes())
            .collect(),
    };
    add(b"a", broken);
    add(b"z", b"last".to_vec());
    let at = 1 + usize::from(between);
    if failing == Failing::Password {
        let id = builder.member_ids().nth(at).unwrap();
        builder
            .set_entry_encryption_by_id(id, Some(b"password".to_vec()), None)
            .unwrap();
    }
    let mut bytes = builder.to_bytes().unwrap();
    if matches!(failing, Failing::Damage | Failing::Checksum) {
        let archive = ArchiveReader::read_owned(bytes.clone()).unwrap();
        let packed = archive.member_refs().nth(at).unwrap().packed_range();
        bytes[((packed.start + packed.end) / 2) as usize] ^= 0x55;
    }
    ArchiveReader::read_owned(bytes).unwrap()
}

// The first `a` settles verified however the second fails, whoever drives the walk.
fn assert_the_first_verifies(run: &Run, case: &str) {
    let settled: Vec<_> = run
        .events
        .iter()
        .filter(|event| event.starts_with("settle "))
        .collect();
    assert_eq!(settled[0], "settle a Verified", "{case}: {:?}", run.events);
    assert_eq!(
        run.kept[0],
        ("a".to_string(), FIRST.to_vec()),
        "{case}: {:?}",
        run.events
    );
    assert!(
        !settled[1..]
            .iter()
            .any(|event| *event == "settle a Verified"),
        "{case}: {:?}",
        run.events
    );
}

#[test]
fn a_failure_is_never_taken_for_that_of_an_earlier_member_of_the_same_name() {
    let all = |_: usize, _: &rars::ArchiveMember| true;
    for version in FAMILIES {
        for failing in failing() {
            for (between, solid) in [(false, false), (true, false), (false, true)] {
                // Stored members can't be solid.
                if solid && failing == Failing::Checksum {
                    continue;
                }
                let archive = repeated_name(version, failing, between, solid);
                for on_error in [
                    None,
                    Some(ExtractionErrorAction::Abort),
                    Some(ExtractionErrorAction::Continue),
                ] {
                    for (salvage, in_order, select) in [
                        (false, false, false),
                        (false, true, false),
                        (true, false, false),
                        (false, false, true),
                        (true, false, true),
                    ] {
                        for threads in threads() {
                            let case = format!(
                                "{version:?} {failing:?} between={between} solid={solid} \
                                 {on_error:?} salvage={salvage} in_order={in_order} \
                                 select={select} threads={threads}"
                            );
                            let mut options = ArchiveReadOptions::new()
                                .with_threads(threads)
                                .with_salvage(salvage);
                            if failing == Failing::Limit {
                                options = options.with_max_member_output_bytes(100);
                            }
                            let run = run_with(
                                Source::ParsedFile(&archive),
                                options,
                                Case {
                                    on_error,
                                    in_order,
                                    select: select.then_some(&all),
                                    ..Case::default()
                                },
                            );
                            assert_the_first_verifies(&run, &case);
                            if on_error != Some(ExtractionErrorAction::Continue) {
                                assert!(run.result.is_err(), "{case}");
                            } else if !solid {
                                assert_eq!(run.result, Ok(()), "{case}");
                                let last = ("z".to_string(), b"last".to_vec());
                                assert_eq!(run.kept.last(), Some(&last), "{case}");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_failure_in_a_volume_set_is_never_taken_for_that_of_an_earlier_member_of_the_same_name() {
    let mut broken_split = BROKEN.to_vec();
    broken_split.extend(filler(6000));
    let sets: [&[(&str, Vec<u8>)]; 3] = [
        // Both whole.
        &[
            ("a", FIRST.to_vec()),
            ("a", BROKEN.to_vec()),
            ("z", filler(6000)),
        ],
        // The one that verifies is split.
        &[
            ("a", filler(6000)),
            ("a", BROKEN.to_vec()),
            ("z", b"last".to_vec()),
        ],
        // The one that fails is split.
        &[
            ("a", FIRST.to_vec()),
            ("a", broken_split),
            ("z", b"last".to_vec()),
        ],
    ];
    let all = |_: usize, _: &rars::ArchiveMember| true;
    for version in VOLUME_FAMILIES {
        for members in sets {
            let mut builder = Builder::new(version)
                .allow_duplicate_names(true)
                .store(true)
                .volume_size(Some(3000));
            for (member, data) in members {
                builder
                    .add_bytes(member.as_bytes().to_vec(), data.clone(), None, None)
                    .unwrap();
            }
            let volumes = read_volumes(builder.build_volumes(None).unwrap());
            assert!(volumes.len() > 1, "{version:?}");
            for on_error in [
                None,
                Some(ExtractionErrorAction::Abort),
                Some(ExtractionErrorAction::Continue),
            ] {
                for (salvage, select) in [(false, false), (true, false), (false, true)] {
                    for threads in threads() {
                        let run = run_with(
                            Source::Volumes(&volumes),
                            ArchiveReadOptions::new()
                                .with_threads(threads)
                                .with_salvage(salvage),
                            Case {
                                on_error,
                                select: select.then_some(&all),
                                ..Case::default()
                            },
                        );
                        let case = format!(
                            "{version:?} {} {} {on_error:?} salvage={salvage} \
                             select={select} threads={threads}: {:?}",
                            members[0].1.len(),
                            members[1].1.len(),
                            run.events
                        );
                        assert_eq!(
                            run.kept.first(),
                            Some(&("a".to_string(), members[0].1.clone())),
                            "{case}"
                        );
                        let goes_on = on_error == Some(ExtractionErrorAction::Continue);
                        assert_eq!(run.result.is_ok(), goes_on, "{case}");
                        assert_eq!(run.kept.last().unwrap().0 == "z", goes_on, "{case}");
                        assert_eq!(
                            run.kept.len(),
                            1 + usize::from(goes_on) + usize::from(goes_on && salvage),
                            "{case}"
                        );
                    }
                }
            }
        }
    }
}
