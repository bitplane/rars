use super::{extract_settled, settle_in_order, Select, Settled};
use crate::sinks::SyncCapture;
use crate::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ErrorKind, ExtractionErrorAction,
    ParsedFile, ReadCancellation,
};
use std::sync::{Arc, Mutex};

type Opened = Arc<Mutex<Vec<(Vec<u8>, Arc<Mutex<Vec<u8>>>)>>>;

struct Run {
    events: Vec<String>,
    kept: Vec<(String, Vec<u8>)>,
    result: Result<(), ErrorKind>,
}

fn run(archive: &ParsedFile, options: ArchiveReadOptions<'_>) -> Run {
    run_with(archive, options, Case::default())
}

#[derive(Default, Clone, Copy)]
struct Case<'a> {
    on_error: Option<ExtractionErrorAction>,
    select: Option<&'a Select<'a>>,
    cancel_at: Option<(&'a str, &'a ReadCancellation)>,
    in_order: bool,
}

fn run_with(archive: &ParsedFile, options: ArchiveReadOptions<'_>, case: Case<'_>) -> Run {
    let Case {
        on_error,
        select,
        cancel_at,
        in_order,
    } = case;
    let events = Arc::new(Mutex::new(Vec::new()));
    let handler = |member: &crate::ArchiveMember, _: &crate::Error| {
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
    let open = |meta: &crate::ExtractedEntryMeta| -> crate::Result<Box<dyn std::io::Write + Send>> {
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
    let link = |meta: &crate::ExtractedEntryMeta, link: crate::ExtractedLink<'_>| {
        let event = format!("link {} {}", name(&meta.name), name(link.target()));
        events.lock().unwrap().push(event);
        Ok(())
    };
    let settled = {
        let events = events.clone();
        let opened = opened.clone();
        let kept = kept.clone();
        move |meta: &crate::ExtractedEntryMeta, outcome| {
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
    let result = if in_order {
        settle_in_order(options, open, link, settled, |read, open, link| {
            archive.extract_with_links(read, open, link)
        })
    } else {
        extract_settled(archive, options, select, open, link, settled)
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

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn archive(version: ArchiveVersion, members: &[(&str, &[u8])]) -> ParsedFile {
    let mut builder = Builder::new(version).store(true);
    for (member, data) in members {
        builder
            .add_bytes(member.as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap()
}

#[test]
fn every_member_opened_settles_verified_in_archive_order() {
    let archive = archive(ArchiveVersion::Rar29, &[("a", b"first"), ("b", b"second")]);
    for threads in threads() {
        let run = run(
            &archive,
            ArchiveReadOptions {
                threads: Some(threads),
                ..Default::default()
            },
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

const BROKEN: &[u8] = b"this member's stored bytes get one flipped";

fn break_member(mut bytes: Vec<u8>) -> Vec<u8> {
    let at = bytes
        .windows(BROKEN.len())
        .position(|window| window == BROKEN)
        .expect("stored payload is in the archive");
    bytes[at + 4] ^= 1;
    bytes
}

fn with_a_broken_member(version: ArchiveVersion) -> ParsedFile {
    let mut builder = Builder::new(version).store(true);
    for (member, data) in [("a", &b"first"[..]), ("bad", BROKEN), ("c", b"third")] {
        builder
            .add_bytes(member.as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    ArchiveReader::read(&break_member(builder.to_bytes().unwrap())).unwrap()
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
            let options = ArchiveReadOptions {
                threads: Some(threads),
                ..Default::default()
            };
            let source = &archive;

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
        let archive = ArchiveReader::read(&break_member(builder.to_bytes().unwrap())).unwrap();
        for threads in threads() {
            let options = ArchiveReadOptions {
                threads: Some(threads),
                ..Default::default()
            };

            let run = run_with(&archive, options, continuing());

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
            let options = ArchiveReadOptions {
                threads: Some(threads),
                cancellation: Some(&token),
                ..Default::default()
            };

            let run = run_with(
                &archive,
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
) -> ParsedFile {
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
        let archive = ArchiveReader::read(&bytes).unwrap();
        let packed = archive.member_refs().nth(at).unwrap().packed_range();
        bytes[((packed.start + packed.end) / 2) as usize] ^= 0x55;
    }
    ArchiveReader::read(&bytes).unwrap()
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
    let all = |_: usize, _: &crate::ArchiveMember| true;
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
                            let mut options = ArchiveReadOptions {
                                threads: Some(threads),
                                salvage,
                                ..Default::default()
                            };
                            if failing == Failing::Limit {
                                options.max_member_output_bytes = Some(100);
                            }
                            let run = run_with(
                                &archive,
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
