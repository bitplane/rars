use super::{extract_settled, Settled};
use crate::sinks::{Capture, SyncCapture};
use crate::{ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ParsedFile};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

/// What one extraction reported: callbacks in order, the output of each member
/// that did not fail, and the error that ended it.
type Run = (Vec<String>, Vec<(Vec<u8>, Vec<u8>)>, Result<(), String>);

fn run_with_links(archive: &ParsedFile, options: ArchiveReadOptions<'_>, handler: bool) -> Run {
    let events = Mutex::new(Vec::new());
    let failed = Mutex::new(Vec::new());
    let outputs = RefCell::new(Vec::new());
    let on_error = |member: &crate::ArchiveMember, error: &crate::Error| {
        let name = String::from_utf8_lossy(&member.meta.name);
        let event = format!("fail {name} {:?}", error.kind());
        events.lock().unwrap().push(event);
        failed.lock().unwrap().push(member.meta.name.clone());
        Ok(crate::ExtractionErrorAction::Continue)
    };
    let options = ArchiveReadOptions {
        rar50_buffered_decode_limit: Some(4096),
        ..options
    };
    let options = if handler {
        options.with_member_error_handler(&on_error)
    } else {
        options
    };
    let result = archive.extract_with_links(
        options,
        |meta| {
            let name = String::from_utf8_lossy(&meta.name).into_owned();
            events.lock().unwrap().push(format!("open {name}"));
            let data = Rc::new(RefCell::new(Vec::new()));
            outputs.borrow_mut().push((meta.name.clone(), data.clone()));
            Ok(Box::new(Capture(data)))
        },
        |meta, link| {
            let name = String::from_utf8_lossy(&meta.name);
            let target = String::from_utf8_lossy(link.target());
            events.lock().unwrap().push(format!("link {name} {target}"));
            Ok(())
        },
    );
    let mut failed = failed.into_inner().unwrap();
    let result = result.map_err(|error| {
        if let Some((name, _)) = error.entry_context() {
            failed.push(name.to_vec());
        }
        format!("{:?} {error}", error.kind())
    });
    // Sequential extraction opens a buffered member before it fails, and the
    // batches never do. Either way its output is unverified, so drop both.
    let opened_failed = |name: &[u8]| format!("open {}", String::from_utf8_lossy(name));
    let mut events = events.into_inner().unwrap();
    events.retain(|event| !failed.iter().any(|name| *event == opened_failed(name)));
    let outputs = outputs
        .into_inner()
        .into_iter()
        .filter(|(name, _)| !failed.contains(name))
        .map(|(name, data)| (name, data.take()))
        .collect();
    (events, outputs, result)
}

/// RAR 5 extraction with links decodes members in parallel, so its callbacks,
/// output and failures must match sequential extraction at any thread count,
/// with members both buffered and streamed, and failures in both.
#[test]
fn rar50_links_match_sequential_extraction_at_any_thread_count() {
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    let mut sources = Vec::new();
    for index in 0..24u32 {
        let name = format!("file{index:02}").into_bytes();
        // Every fifth member is over the buffered limit used, so it streams.
        let len = if index % 5 == 0 {
            40_000
        } else {
            300 + 37 * index
        };
        let data: Vec<u8> = (0..len)
            .map(|n| (n * 7 / (index + 3) + index) as u8)
            .collect();
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
        if index % 4 == 1 {
            let link = format!("link{index:02}").into_bytes();
            builder
                .add_unix_symlink(link, name.clone(), false, None, None)
                .unwrap();
        }
        sources.push((name, data));
    }
    let clean = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
    let mut damaged = clean.clone();
    if let ParsedFile::Rar50Plus(archive) = &mut damaged {
        for block in &mut archive.blocks {
            if let crate::rar50::Block::File(file) = block {
                // One buffered and one streamed member fail their checksums.
                if file.name == b"file03" || file.name == b"file10" {
                    file.hash = None;
                    file.data_crc32 = Some(file.data_crc32.unwrap() ^ 1);
                }
            }
        }
    }

    for (archive, handler) in [(&clean, false), (&damaged, true), (&damaged, false)] {
        let sequential = run_with_links(
            archive,
            // A total output limit keeps extraction sequential.
            ArchiveReadOptions {
                max_total_output_bytes: Some(u64::MAX),
                ..Default::default()
            },
            handler,
        );
        let fails: Vec<&String> = sequential
            .0
            .iter()
            .filter(|event| event.starts_with("fail"))
            .collect();
        if std::ptr::eq(archive, &clean) {
            assert_eq!(sequential.2, Ok(()));
            assert_eq!(sequential.1, sources);
            assert!(fails.is_empty());
        } else if handler {
            assert_eq!(sequential.2, Ok(()));
            assert_eq!(
                fails,
                [
                    "fail file03 ChecksumMismatch",
                    "fail file10 ChecksumMismatch"
                ]
            );
        } else {
            assert!(sequential.2.as_ref().unwrap_err().contains("file03"));
        }
        for threads in [1, 2, 8] {
            for limited in [false, true] {
                let options = ArchiveReadOptions {
                    threads: Some(threads),
                    max_reader_workspace_bytes: limited.then_some(64 * 1024 * 1024),
                    ..Default::default()
                };
                assert_eq!(
                    run_with_links(archive, options, handler),
                    sequential,
                    "threads={threads} limited={limited} handler={handler}"
                );
            }
        }
    }
}

/// What a settled extraction reported: its callbacks other than opens, in
/// order, the output of each member settled as verified, and the error that
/// ended it.
type SettledRun = (Vec<String>, Vec<(Vec<u8>, Vec<u8>)>, Result<(), String>);

/// Also returns the most members open and not yet settled at once.
fn run_settled(
    archive: &ParsedFile,
    options: ArchiveReadOptions<'_>,
    handler: bool,
) -> (SettledRun, usize) {
    let order: Vec<Vec<u8>> = archive.members().map(|m| m.meta.name.clone()).collect();
    let events = Mutex::new(Vec::new());
    let opened = Mutex::new(Vec::new());
    let unsettled = Mutex::new(VecDeque::new());
    let most_unsettled = Cell::new(0);
    let verified = Mutex::new(Vec::new());
    let on_error = |member: &crate::ArchiveMember, error: &crate::Error| {
        let name = String::from_utf8_lossy(&member.meta.name);
        let event = format!("fail {name} {:?}", error.kind());
        events.lock().unwrap().push(event);
        Ok(crate::ExtractionErrorAction::Continue)
    };
    let options = ArchiveReadOptions {
        rar50_buffered_decode_limit: Some(4096),
        ..options
    };
    let options = if handler {
        options.with_member_error_handler(&on_error)
    } else {
        options
    };
    let result = extract_settled(
        archive,
        options,
        None,
        |meta| {
            let data = Arc::new(Mutex::new(Vec::new()));
            let mut opened = opened.lock().unwrap();
            opened.push((meta.name.clone(), data.clone()));
            let mut unsettled = unsettled.lock().unwrap();
            unsettled.push_back(opened.len() - 1);
            most_unsettled.set(most_unsettled.get().max(unsettled.len()));
            Ok(Box::new(SyncCapture(data)))
        },
        |meta, link| {
            assert!(
                unsettled.lock().unwrap().is_empty(),
                "a link waits for the members opened before it to settle"
            );
            let name = String::from_utf8_lossy(&meta.name);
            let target = String::from_utf8_lossy(link.target());
            events.lock().unwrap().push(format!("link {name} {target}"));
            Ok(())
        },
        |meta, outcome| {
            let ok = outcome == Settled::Verified;
            let index = unsettled
                .lock()
                .unwrap()
                .pop_front()
                .expect("only opened members settle");
            let opened = opened.lock().unwrap();
            let (name, data) = &opened[index];
            assert_eq!(*name, meta.name, "members settle in the order they open");
            let shown = String::from_utf8_lossy(name);
            events.lock().unwrap().push(format!("settle {shown} {ok}"));
            if ok {
                assert_eq!(
                    Arc::strong_count(data),
                    1,
                    "a verified member's writer is dropped before it settles"
                );
                let output = data.lock().unwrap().clone();
                verified.lock().unwrap().push((name.clone(), output));
            }
            Ok(())
        },
    );
    // Members open in archive order, each once.
    let positions: Vec<usize> = opened
        .lock()
        .unwrap()
        .iter()
        .map(|(name, _)| order.iter().position(|n| n == name).unwrap())
        .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    let mut events = events.into_inner().unwrap();
    // A failed member settles just before the handler hears of it.
    for (index, event) in events.iter().enumerate() {
        if let Some(rest) = event.strip_prefix("fail ") {
            let name = rest.split(' ').next().unwrap();
            let settled = format!("settle {name} false");
            if events.contains(&settled) {
                assert_eq!(events[index - 1], settled, "{events:?}");
            }
        }
    }
    // Sequential extraction opens a member before it fails, and the publishing
    // batches never do, so only the members that verified are compared.
    events.retain(|event| !event.ends_with(" false"));
    let result = result.map_err(|error| format!("{:?} {error}", error.kind()));
    (
        (events, verified.into_inner().unwrap(), result),
        most_unsettled.get(),
    )
}

/// Settled extraction writes members on workers and opens later ones before
/// earlier ones verify, so what verifies, the links and the failures must
/// match sequential extraction at any thread count, with members buffered
/// and streamed and failures in both.
#[test]
fn rar50_settled_extraction_matches_sequential_at_any_thread_count() {
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    let mut sources = Vec::new();
    for index in 0..24u32 {
        let name = format!("file{index:02}").into_bytes();
        // Most of them stream, past the buffered limit used.
        let len = if index % 3 == 2 {
            300 + 37 * index
        } else {
            20_000 + 1_000 * index
        };
        let data: Vec<u8> = (0..len)
            .map(|n| (n * 7 / (index + 3) + index) as u8)
            .collect();
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
        if index % 7 == 1 {
            let link = format!("link{index:02}").into_bytes();
            builder
                .add_unix_symlink(link, name.clone(), false, None, None)
                .unwrap();
        }
        sources.push((name, data));
    }
    let clean = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
    let mut damaged = clean.clone();
    if let ParsedFile::Rar50Plus(archive) = &mut damaged {
        for block in &mut archive.blocks {
            if let crate::rar50::Block::File(file) = block {
                // Streamed members amid others fail, and one buffered one.
                if [&b"file06"[..], b"file07", b"file11", b"file19"].contains(&&file.name[..]) {
                    file.hash = None;
                    file.data_crc32 = Some(file.data_crc32.unwrap() ^ 1);
                }
            }
        }
    }

    for (archive, handler) in [(&clean, false), (&damaged, true), (&damaged, false)] {
        let sequential = run_settled(
            archive,
            // A total output limit keeps extraction sequential.
            ArchiveReadOptions {
                max_total_output_bytes: Some(u64::MAX),
                ..Default::default()
            },
            handler,
        )
        .0;
        let fails: Vec<&String> = sequential
            .0
            .iter()
            .filter(|event| event.starts_with("fail"))
            .collect();
        if std::ptr::eq(archive, &clean) {
            assert_eq!(sequential.2, Ok(()));
            assert_eq!(sequential.1, sources);
            assert!(fails.is_empty());
        } else if handler {
            assert_eq!(sequential.2, Ok(()));
            assert_eq!(
                fails,
                [
                    "fail file06 ChecksumMismatch",
                    "fail file07 ChecksumMismatch",
                    "fail file11 ChecksumMismatch",
                    "fail file19 ChecksumMismatch",
                ]
            );
            let expected: Vec<_> = sources
                .iter()
                .filter(|(name, _)| {
                    !fails
                        .iter()
                        .any(|f| f.contains(&*String::from_utf8_lossy(name)))
                })
                .cloned()
                .collect();
            assert_eq!(sequential.1, expected);
        } else {
            assert!(sequential.2.as_ref().unwrap_err().contains("file06"));
            assert_eq!(sequential.1, sources[..6]);
        }
        for threads in [1, 2, 8] {
            // `threads` caps the global pool, which has one thread per
            // CPU: on one CPU, two threads still run one member at a time.
            let usable = if cfg!(feature = "parallel") {
                threads.min(rayon::current_num_threads())
            } else {
                1
            };
            for limited in [false, true] {
                let options = ArchiveReadOptions {
                    threads: Some(threads),
                    max_reader_workspace_bytes: limited.then_some(64 * 1024 * 1024),
                    ..Default::default()
                };
                let (run, most_unsettled) = run_settled(archive, options, handler);
                assert_eq!(
                    run, sequential,
                    "threads={threads} limited={limited} handler={handler}"
                );
                // Unlimited, later members are opened while earlier ones run.
                if usable > 1 && !limited && std::ptr::eq(archive, &clean) {
                    assert!(most_unsettled > 1, "threads={threads} usable={usable}");
                } else if usable == 1 || limited {
                    assert_eq!(most_unsettled, 1, "threads={threads} usable={usable}");
                }
            }
        }
    }
}
