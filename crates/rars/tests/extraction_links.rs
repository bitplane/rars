#![cfg(feature = "write")]
use crate::sinks;
use sinks::Capture;

use rars::{ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ExtractedLink, ParsedFile};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    rc::Rc,
};

fn fixture(version: ArchiveVersion, store: bool, solid: bool) -> ParsedFile {
    let mut builder = Builder::new(version).store(store).solid(solid);
    builder
        .add_bytes(b"before".to_vec(), b"hello ".repeat(50), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"before".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"after".to_vec(), b"hello ".repeat(50), None, None)
        .unwrap();
    ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
}
fn raw_link(target: &[u8], split: bool) -> Vec<ParsedFile> {
    use crate::family_writers::rar15_40::{
        set_host, write_stored_archive, write_stored_volumes, StoredEntry, WriterOptions,
    };
    let entry = StoredEntry {
        name: b"link",
        data: target,
        file_time: 0,
        file_attr: 0o100777,
        host_os: 3,
        password: None,
        file_comment: None,
    };
    let parts = if split {
        write_stored_volumes(
            entry,
            WriterOptions::new(ArchiveVersion::Rar40, rars::FeatureSet::store_only()),
            // 128, plus the 13 bytes a RAR 3.93-style end block adds, keeps the same split.
            141,
        )
        .unwrap()
    } else {
        vec![write_stored_archive(
            &[entry],
            WriterOptions::new(ArchiveVersion::Rar40, rars::FeatureSet::store_only()),
        )
        .unwrap()]
    };
    parts
        .into_iter()
        .map(|mut bytes| {
            set_host(&mut bytes, b"link", 3, 0o120777);
            ArchiveReader::read_owned(bytes).unwrap()
        })
        .collect()
}

#[test]
fn common_link_callbacks_preserve_order_and_files() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
    ] {
        for (store, solid) in [(true, false), (false, false), (false, true)] {
            let archive = fixture(version, store, solid);
            for volumes in [false, true] {
                for options in [
                    ArchiveReadOptions::new(),
                    ArchiveReadOptions::new().with_max_reader_workspace_bytes(16 * 1024 * 1024),
                    ArchiveReadOptions::new().with_max_total_output_bytes(606),
                ] {
                    let order = RefCell::new(Vec::new());
                    let files = RefCell::new(Vec::new());
                    let open = |meta: &rars::ExtractedEntryMeta| -> rars::Result<Box<dyn Write>> {
                        order.borrow_mut().push(meta.name.clone());
                        assert_ne!(meta.name, b"link");
                        let data = Rc::new(RefCell::new(Vec::new()));
                        files.borrow_mut().push(data.clone());
                        Ok(Box::new(Capture(data)))
                    };
                    let mut called = 0;
                    let link = |meta: &rars::ExtractedEntryMeta, link: ExtractedLink<'_>| {
                        called += 1;
                        order.borrow_mut().push(meta.name.clone());
                        assert_eq!(
                            link,
                            ExtractedLink::Symlink {
                                target: b"before",
                                directory: false
                            }
                        );
                        Ok(())
                    };
                    if volumes {
                        rars::extract_volumes_with_links(
                            std::slice::from_ref(&archive),
                            options,
                            open,
                            link,
                        )
                        .unwrap();
                    } else {
                        archive.extract_with_links(options, open, link).unwrap();
                    }
                    assert_eq!(called, 1);
                    assert_eq!(
                        *order.borrow(),
                        [b"before".to_vec(), b"link".to_vec(), b"after".to_vec()]
                    );
                    for data in files.into_inner() {
                        assert_eq!(*data.borrow(), b"hello ".repeat(50));
                    }
                }
            }
        }
    }
}

/// Every writer-only extraction API calls `open` for `before` and `after`
/// only, with their full contents, and never for `link`.
fn assert_writer_apis_leave_out_link(archive: &ParsedFile, case: &str) {
    type Opened = RefCell<Vec<(Vec<u8>, Rc<RefCell<Vec<u8>>>)>>;
    type Open<'a> = dyn FnMut(&[u8]) -> Box<dyn Write> + 'a;
    let check = |api: &str, run: &dyn Fn(&mut Open<'_>)| {
        let opened: Opened = RefCell::new(Vec::new());
        run(&mut |name| {
            let data = Rc::new(RefCell::new(Vec::new()));
            opened.borrow_mut().push((name.to_vec(), data.clone()));
            Box::new(Capture(data))
        });
        let opened = opened.into_inner();
        let names: Vec<_> = opened.iter().map(|(name, _)| name.clone()).collect();
        assert_eq!(
            names,
            [b"before".to_vec(), b"after".to_vec()],
            "{case}: {api}"
        );
        for (_, data) in opened {
            assert_eq!(*data.borrow(), b"hello ".repeat(50), "{case}: {api}");
        }
    };
    let set = std::slice::from_ref(archive);
    check("extract_to", &|open| {
        archive
            .extract_to(None, |meta| Ok(open(&meta.name)))
            .unwrap()
    });
    for options in [
        ArchiveReadOptions::new(),
        ArchiveReadOptions::new().with_max_total_output_bytes(1 << 20),
    ] {
        check("extract_to_with_options", &|open| {
            archive
                .extract_to_with_options(options, |meta| Ok(open(&meta.name)))
                .unwrap()
        });
        check("extract_to_parallel_buffered_with_options", &|open| {
            archive
                .extract_to_parallel_buffered_with_options(options, |meta| Ok(open(&meta.name)))
                .unwrap()
        });
        check("extract_with_volumes", &|open| {
            archive
                .extract_with_volumes(std::iter::empty(), options, |meta| Ok(open(&meta.name)))
                .unwrap()
        });
        check("extract_volumes_to_with_options", &|open| {
            rars::extract_volumes_to_with_options(set, options, |meta| Ok(open(&meta.name)))
                .unwrap()
        });
    }
    check("extract_to_parallel_buffered", &|open| {
        archive
            .extract_to_parallel_buffered(None, |meta| Ok(open(&meta.name)))
            .unwrap()
    });
    check("extract_volumes_to", &|open| {
        rars::extract_volumes_to(set, None, |meta| Ok(open(&meta.name))).unwrap()
    });
    match archive {
        ParsedFile::Rar15To40(legacy) => {
            let legacy_set = std::slice::from_ref(legacy);
            check("rar15_40::Archive::extract_to", &|open| {
                legacy
                    .extract_to(ArchiveReadOptions::new(), |meta| Ok(open(&meta.name)))
                    .unwrap()
            });
            check("rar15_40::Archive::extract_to_parallel_buffered", &|open| {
                legacy
                    .extract_to_parallel_buffered(ArchiveReadOptions::new(), |meta| {
                        Ok(open(&meta.name))
                    })
                    .unwrap()
            });
            check("rar15_40::extract_volumes_to", &|open| {
                rars::rar15_40::extract_volumes_to(legacy_set, ArchiveReadOptions::new(), |meta| {
                    Ok(open(&meta.name))
                })
                .unwrap()
            });
        }
        ParsedFile::Rar50Plus(rar5) => {
            check("rar50::Archive::extract_to", &|open| {
                rar5.extract_to(ArchiveReadOptions::new(), |meta| Ok(open(&meta.name)))
                    .unwrap()
            });
        }
        _ => unreachable!("only RAR 1.5 onwards has links"),
    }
}

/// A RAR 5 link written by a Windows host: a symbolic link (type 2) or a
/// junction (type 3) to the directory `before`, with the reparse-point
/// attribute set.
fn windows_link_fixture(redirection_type: u64) -> ParsedFile {
    let unix = fixture(ArchiveVersion::Rar50, true, false);
    let ParsedFile::Rar50Plus(mut rar5) = unix.clone() else {
        unreachable!()
    };
    let junction = redirection_type == 3;
    for block in &mut rar5.blocks {
        if let rars::rar50::Block::File(file) = block {
            if let Some(redirection) = file.redirection.as_mut() {
                redirection.redirection_type = redirection_type;
                redirection.flags = u64::from(junction);
                file.host_os = 0;
                // FILE_ATTRIBUTE_REPARSE_POINT, plus FILE_ATTRIBUTE_DIRECTORY
                // for a junction.
                file.attributes = if junction { 0x410 } else { 0x420 };
                if junction {
                    file.file_flags |= 1;
                }
            }
        }
    }
    let mutated = ParsedFile::Rar50Plus(rar5);
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for member in mutated.members() {
        if member.meta.name == b"link" {
            builder.add_archive_redirection(&member).unwrap();
        } else {
            builder
                .add_bytes(member.meta.name.clone(), b"hello ".repeat(50), None, None)
                .unwrap();
        }
    }
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let link = archive
        .members()
        .find(|member| member.meta.name == b"link")
        .unwrap();
    assert_eq!(link.meta.host_os, Some(0));
    assert_eq!(link.meta.is_directory, junction);
    assert_eq!(
        archive
            .as_rar50()
            .unwrap()
            .files()
            .find_map(|file| file.redirection.as_ref())
            .unwrap()
            .redirection_type,
        redirection_type
    );
    archive
}

#[test]
fn writer_apis_leave_out_links_in_every_format() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
    ] {
        for (store, solid) in [(true, false), (false, false), (false, true)] {
            let archive = fixture(version, store, solid);
            assert_writer_apis_leave_out_link(&archive, &format!("{version:?} {store} {solid}"));
        }
    }
    for redirection_type in [2, 3] {
        let archive = windows_link_fixture(redirection_type);
        assert_writer_apis_leave_out_link(&archive, &format!("Windows type {redirection_type}"));
    }
}

#[test]
fn legacy_link_payloads_are_still_tested_and_read() {
    let archive = fixture(ArchiveVersion::Rar40, false, true);
    let set = std::slice::from_ref(&archive);
    let mut tested = Vec::new();
    archive
        .test_with_options_and_callback(ArchiveReadOptions::new(), |meta| {
            tested.push(meta.name.clone());
            Ok(())
        })
        .unwrap();
    assert!(tested.contains(&b"link".to_vec()));
    let mut tested = Vec::new();
    rars::test_volumes_with_options_and_callback(set, ArchiveReadOptions::new(), |meta| {
        tested.push(meta.name.clone());
        Ok(())
    })
    .unwrap();
    assert!(tested.contains(&b"link".to_vec()));
    assert_eq!(
        rars::read_volume_member_at(set, 1, None).unwrap(),
        Some(b"before".to_vec())
    );
    assert_eq!(
        rars::read_volume_members_at(set, &[1, 2], None).unwrap(),
        [Some(b"before".to_vec()), Some(b"hello ".repeat(50))]
    );
}

/// What `extract_with_control` writes for each member `select` picks.
fn controlled(
    archive: &ParsedFile,
    select: &dyn Fn(&rars::ArchiveMember) -> bool,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let written = RefCell::new(Vec::new());
    archive
        .extract_with_control(ArchiveReadOptions::new(), |member| {
            if !select(member) {
                return Ok(rars::ExtractionDecision::Skip);
            }
            let data = Rc::new(RefCell::new(Vec::new()));
            written
                .borrow_mut()
                .push((member.meta.name.clone(), data.clone()));
            Ok(rars::ExtractionDecision::Extract(Box::new(Capture(data))))
        })
        .unwrap();
    written
        .into_inner()
        .into_iter()
        .map(|(name, data)| (name, data.take()))
        .collect()
}

#[test]
fn controlled_extraction_reads_the_data_a_link_stores_in_every_format() {
    let text = b"hello ".repeat(50);
    for (store, solid) in [(true, false), (false, false), (false, true)] {
        let archive = fixture(ArchiveVersion::Rar40, store, solid);
        assert_eq!(
            controlled(&archive, &|_| true),
            [
                (b"before".to_vec(), text.clone()),
                (b"link".to_vec(), b"before".to_vec()),
                (b"after".to_vec(), text.clone()),
            ],
            "RAR 4 store={store} solid={solid}"
        );
    }

    // A RAR 5 redirection carries its target in its header. One that also
    // stores data reads as that data; one without fails when selected.
    let ParsedFile::Rar50Plus(mut rar5) = fixture(ArchiveVersion::Rar50, true, false) else {
        unreachable!()
    };
    let link = rar5
        .files()
        .find_map(|file| file.redirection.clone())
        .unwrap();
    for block in &mut rar5.blocks {
        if let rars::rar50::Block::File(file) = block {
            if file.name == b"before" {
                file.redirection = Some(link.clone());
            }
        }
    }
    let archive = ParsedFile::Rar50Plus(rar5);
    assert_eq!(
        controlled(&archive, &|member| member.meta.name != b"link"),
        [
            (b"before".to_vec(), text.clone()),
            (b"after".to_vec(), text.clone()),
        ]
    );
    let error = archive
        .extract_with_control(ArchiveReadOptions::new(), |member| {
            Ok(if member.meta.name == b"link" {
                rars::ExtractionDecision::Extract(Box::new(io::sink()))
            } else {
                rars::ExtractionDecision::Skip
            })
        })
        .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::UnsupportedFeature);
}

#[test]
fn a_corrupt_legacy_link_still_fails_writer_extraction() {
    let mut archive = raw_link(b"target", false).pop().unwrap();
    if let ParsedFile::Rar15To40(a) = &mut archive {
        for block in &mut a.blocks {
            if let rars::rar15_40::Block::File(file) = block {
                file.file_crc ^= 1;
            }
        }
    }
    assert!(archive
        .extract_to(None, |_| panic!("link opened as file"))
        .is_err());
}

#[test]
fn split_link_targets_are_reported_once_after_integrity_verification() {
    let target = vec![b'x'; 300];
    let mut archives = raw_link(&target, true);
    assert!(archives.len() > 1);
    let mut called = 0;
    rars::extract_volumes_with_links(
        &archives,
        ArchiveReadOptions::new(),
        |_| panic!("link opened as file"),
        |meta, link| {
            assert_eq!(meta.name, b"link");
            assert_eq!(link.target(), target);
            called += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(called, 1);
    if let ParsedFile::Rar15To40(a) = archives.last_mut().unwrap() {
        for block in &mut a.blocks {
            if let rars::rar15_40::Block::File(file) = block {
                file.file_crc ^= 1;
            }
        }
    }
    assert!(rars::extract_volumes_with_links(
        &archives,
        ArchiveReadOptions::new(),
        |_| panic!(),
        |_, _| panic!("bad CRC published")
    )
    .is_err());
}

fn split_link_of_unknown_size(target: &[u8]) -> Vec<ParsedFile> {
    let mut archives = raw_link(target, true);
    let last = archives.len() - 1;
    for archive in &mut archives[..last] {
        let ParsedFile::Rar15To40(archive) = archive else {
            unreachable!();
        };
        for block in &mut archive.blocks {
            if let rars::rar15_40::Block::File(file) = block {
                file.block.flags |= 0x100;
                file.unp_size = u64::MAX;
                assert_eq!(file.known_unp_size(), None);
            }
        }
    }
    archives
}

#[test]
fn a_split_link_that_lacks_its_last_volume_is_not_said_to_be_too_long() {
    let mut archives = split_link_of_unknown_size(&[b'x'; 300]);
    archives.pop();
    for salvage in [false, true] {
        let error = rars::extract_volumes_with_links(
            &archives,
            ArchiveReadOptions::new().with_salvage(salvage),
            |_| panic!("link opened as file"),
            |_, _| panic!("a link cut short was published"),
        )
        .unwrap_err();
        assert_eq!(error.root_cause(), &rars::Error::MissingVolume);
    }
}

#[test]
fn a_split_link_with_its_size_only_in_its_last_volume_is_reported_as_one() {
    let target = vec![b'x'; 300];
    let archives = split_link_of_unknown_size(&target);
    let mut targets = Vec::new();
    rars::extract_volumes_with_links(
        &archives,
        ArchiveReadOptions::new(),
        |_| panic!("link opened as file"),
        |_, link| {
            targets.push(link.target().to_vec());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(targets, [target]);
}

#[test]
fn invalid_or_unadmitted_link_targets_never_reach_callbacks() {
    for (target, options) in [
        (Vec::new(), ArchiveReadOptions::new()),
        (b"bad\0target".to_vec(), ArchiveReadOptions::new()),
        (vec![b'x'; 65537], ArchiveReadOptions::new()),
        (
            vec![b'x'; 32],
            ArchiveReadOptions::new().with_max_reader_workspace_bytes(8),
        ),
        (
            vec![b'x'; 32],
            ArchiveReadOptions::new().with_max_member_output_bytes(8),
        ),
        (
            vec![b'x'; 32],
            ArchiveReadOptions::new().with_max_total_output_bytes(8),
        ),
    ] {
        let archive = raw_link(&target, false).pop().unwrap();
        for volumes in [false, true] {
            let open = |_: &rars::ExtractedEntryMeta| -> rars::Result<Box<dyn Write>> {
                panic!("link opened as file")
            };
            let link = |_: &rars::ExtractedEntryMeta, _: ExtractedLink<'_>| -> rars::Result<()> {
                panic!("invalid link callback")
            };
            let result = if volumes {
                rars::extract_volumes_with_links(
                    std::slice::from_ref(&archive),
                    options,
                    open,
                    link,
                )
            } else {
                archive.extract_with_links(options, open, link)
            };
            assert!(
                result.is_err(),
                "target len {} volumes={volumes}",
                target.len()
            );
        }
    }
}

#[test]
fn legacy_target_bytes_and_beos_inspection_compatibility() {
    let mut archive = raw_link(b"native-\xff\\name", false).pop().unwrap();
    assert!(archive.members().next().unwrap().is_legacy_unix_symlink());
    archive
        .extract_with_links(
            ArchiveReadOptions::new(),
            |_| panic!(),
            |_, link| {
                assert_eq!(link.target(), b"native-\xff\\name");
                Ok(())
            },
        )
        .unwrap();
    if let ParsedFile::Rar15To40(a) = &mut archive {
        for block in &mut a.blocks {
            if let rars::rar15_40::Block::File(file) = block {
                file.host_os = 5;
            }
        }
    }
    // Existing inspection/readlink APIs keep their broader Unix-mode behavior;
    // actual extraction agrees with UnRAR and only creates links for host 3.
    assert!(archive.members().next().unwrap().is_legacy_unix_symlink());
    assert_eq!(
        archive.legacy_symlink_target_at(0, None).unwrap(),
        Some(b"native-\xff\\name".to_vec())
    );
    let mut opened = 0;
    archive
        .extract_with_links(
            ArchiveReadOptions::new(),
            |_| {
                opened += 1;
                Ok(Box::new(io::sink()))
            },
            |_, _| panic!("BeOS entry treated as Unix link"),
        )
        .unwrap();
    assert_eq!(opened, 1);
}

#[test]
fn compressed_legacy_link_uses_the_shared_decoder() {
    use crate::family_writers::rar15_40::{
        set_host, write_compressed_archive, FileEntry, WriterOptions,
    };
    let target = b"target/".repeat(30);
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar40] {
        let entry = FileEntry {
            name: b"link",
            data: &target,
            file_time: 0,
            file_attr: 0o100777,
            host_os: 3,
            password: None,
            file_comment: None,
        };
        let mut bytes = write_compressed_archive(
            &[entry],
            WriterOptions::new(version, rars::FeatureSet::default()),
        )
        .unwrap();
        set_host(&mut bytes, b"link", 3, 0o120777);
        let archive = ArchiveReader::read_owned(bytes).unwrap();
        assert!(!archive.members().next().unwrap().meta.is_stored);
        for volumes in [false, true] {
            let mut called = false;
            let link = |_: &rars::ExtractedEntryMeta, link: ExtractedLink<'_>| {
                called = true;
                assert_eq!(link.target(), target);
                Ok(())
            };
            if volumes {
                rars::extract_volumes_with_links(
                    std::slice::from_ref(&archive),
                    ArchiveReadOptions::new(),
                    |_| panic!(),
                    link,
                )
                .unwrap();
            } else {
                archive
                    .extract_with_links(ArchiveReadOptions::new(), |_| panic!(), link)
                    .unwrap();
            }
            assert!(called);
        }
    }
}

#[test]
fn cancellation_stops_link_and_later_callbacks() {
    let archive = fixture(ArchiveVersion::Rar40, false, true);
    let token = rars::ReadCancellation::new();
    let result = archive.extract_with_links(
        ArchiveReadOptions::new().with_cancellation(&token),
        |meta| {
            assert_eq!(meta.name, b"before");
            token.cancel();
            Ok(Box::new(io::sink()))
        },
        |_, _| panic!("cancelled link published"),
    );
    assert_eq!(result.unwrap_err().kind(), rars::ErrorKind::Cancelled);
}

/// What one extraction reported: callbacks in order, the output of each member
/// that did not fail, and the error that ended it.
type Run = (Vec<String>, Vec<(Vec<u8>, Vec<u8>)>, Result<(), String>);

fn run_with_links(archive: &ParsedFile, options: ArchiveReadOptions<'_>, handler: bool) -> Run {
    let events = std::sync::Mutex::new(Vec::new());
    let failed = std::sync::Mutex::new(Vec::new());
    let outputs = RefCell::new(Vec::new());
    let on_error = |member: &rars::ArchiveMember, error: &rars::Error| {
        let name = String::from_utf8_lossy(&member.meta.name);
        let event = format!("fail {name} {:?}", error.kind());
        events.lock().unwrap().push(event);
        failed.lock().unwrap().push(member.meta.name.clone());
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let options = options.with_max_rar50_buffered_member_bytes(4096);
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
    let clean = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let mut damaged = clean.clone();
    if let ParsedFile::Rar50Plus(archive) = &mut damaged {
        for block in &mut archive.blocks {
            if let rars::rar50::Block::File(file) = block {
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
            ArchiveReadOptions::new().with_max_total_output_bytes(u64::MAX),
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
                let options = ArchiveReadOptions::new().with_threads(threads);
                let options = if limited {
                    options.with_max_reader_workspace_bytes(64 * 1024 * 1024)
                } else {
                    options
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

/// A writer whose output is read back once it is dropped, from any thread.
struct SharedCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl Write for SharedCapture {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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
    let ParsedFile::Rar50Plus(rar50) = archive else {
        unreachable!("settled extraction is RAR 5 only")
    };
    let order: Vec<Vec<u8>> = archive.members().map(|m| m.meta.name.clone()).collect();
    let events = std::sync::Mutex::new(Vec::new());
    let opened = RefCell::new(Vec::new());
    let unsettled = RefCell::new(std::collections::VecDeque::new());
    let most_unsettled = std::cell::Cell::new(0);
    let verified = RefCell::new(Vec::new());
    let on_error = |member: &rars::ArchiveMember, error: &rars::Error| {
        let name = String::from_utf8_lossy(&member.meta.name);
        let event = format!("fail {name} {:?}", error.kind());
        events.lock().unwrap().push(event);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let options = options.with_max_rar50_buffered_member_bytes(4096);
    let options = if handler {
        options.with_member_error_handler(&on_error)
    } else {
        options
    };
    let result = rars::output_links::extract_rar50_settled_with_links(
        rar50,
        options,
        |meta| {
            let data = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut opened = opened.borrow_mut();
            opened.push((meta.name.clone(), data.clone()));
            let mut unsettled = unsettled.borrow_mut();
            unsettled.push_back(opened.len() - 1);
            most_unsettled.set(most_unsettled.get().max(unsettled.len()));
            Ok(Box::new(SharedCapture(data)))
        },
        |meta, link| {
            assert!(
                unsettled.borrow().is_empty(),
                "a link waits for the members opened before it to settle"
            );
            let name = String::from_utf8_lossy(&meta.name);
            let target = String::from_utf8_lossy(link.target());
            events.lock().unwrap().push(format!("link {name} {target}"));
            Ok(())
        },
        |meta, ok| {
            let index = unsettled
                .borrow_mut()
                .pop_front()
                .expect("only opened members settle");
            let opened = opened.borrow();
            let (name, data) = &opened[index];
            assert_eq!(*name, meta.name, "members settle in the order they open");
            let shown = String::from_utf8_lossy(name);
            events.lock().unwrap().push(format!("settle {shown} {ok}"));
            if ok {
                assert_eq!(
                    std::sync::Arc::strong_count(data),
                    1,
                    "a verified member's writer is dropped before it settles"
                );
                let output = data.lock().unwrap().clone();
                verified.borrow_mut().push((name.clone(), output));
            }
            Ok(())
        },
    );
    // Members open in archive order, each once.
    let positions: Vec<usize> = opened
        .borrow()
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
        (events, verified.into_inner(), result),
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
    let clean = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let mut damaged = clean.clone();
    if let ParsedFile::Rar50Plus(archive) = &mut damaged {
        for block in &mut archive.blocks {
            if let rars::rar50::Block::File(file) = block {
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
            ArchiveReadOptions::new().with_max_total_output_bytes(u64::MAX),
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
            // `with_threads` caps the global pool, which has one thread per
            // CPU: on one CPU, two threads still run one member at a time.
            let usable = if cfg!(feature = "parallel") {
                threads.min(rayon::current_num_threads())
            } else {
                1
            };
            for limited in [false, true] {
                let options = ArchiveReadOptions::new().with_threads(threads);
                let options = if limited {
                    options.with_max_reader_workspace_bytes(64 * 1024 * 1024)
                } else {
                    options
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

#[test]
fn a_failing_link_callback_is_a_member_error_on_every_walk() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        for solid in [false, true] {
            let archive = fixture(version, false, solid);
            for volumes in [false, true] {
                let case = format!("{version:?} solid {solid} volumes {volumes}");
                let failed = std::sync::Mutex::new(Vec::new());
                let on_error = |member: &rars::ArchiveMember, _: &rars::Error| {
                    failed.lock().unwrap().push(member.meta.name.clone());
                    Ok(rars::ExtractionErrorAction::Continue)
                };
                let options = ArchiveReadOptions::new().with_member_error_handler(&on_error);
                let mut opened = Vec::new();
                let mut open = |meta: &rars::ExtractedEntryMeta| -> rars::Result<Box<dyn Write>> {
                    opened.push(meta.name.clone());
                    Ok(Box::new(io::sink()))
                };
                let link = |_: &rars::ExtractedEntryMeta, _: ExtractedLink<'_>| {
                    Err(rars::Error::InvalidHeader("refused"))
                };
                let result = if volumes {
                    rars::extract_volumes_with_links(
                        std::slice::from_ref(&archive),
                        options,
                        &mut open,
                        link,
                    )
                } else {
                    archive.extract_with_links(options, &mut open, link)
                };
                result.unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(failed.into_inner().unwrap(), [b"link".to_vec()], "{case}");
                assert_eq!(opened, [b"before".to_vec(), b"after".to_vec()], "{case}");
            }
        }
    }
}

/// Gives every RAR 5 member named `name` the redirection record `link`, keeping its data area.
fn redirect(archive: &mut ParsedFile, name: &[u8], link: &rars::rar50::FileRedirection) {
    let ParsedFile::Rar50Plus(rar5) = archive else {
        unreachable!("a RAR 5 archive")
    };
    for block in &mut rar5.blocks {
        if let rars::rar50::Block::File(file) = block {
            if file.name == name {
                file.redirection = Some(link.clone());
            }
        }
    }
}

#[test]
fn every_reader_returns_the_data_a_rar5_redirection_stores() {
    let text = b"hello ".repeat(50);
    let mut archive = fixture(ArchiveVersion::Rar50, true, false);
    let ParsedFile::Rar50Plus(rar5) = &archive else {
        unreachable!()
    };
    let link = rar5
        .files()
        .find_map(|file| file.redirection.clone())
        .unwrap();
    redirect(&mut archive, b"before", &link);
    let stored = Some(text.clone());

    assert_eq!(archive.read_member_at(0, None).unwrap(), stored);
    assert_eq!(archive.read_member(b"before", None).unwrap(), stored);
    // The fixture's own link has no data area, so it still reads as nothing.
    assert_eq!(
        archive.read_members_at(&[0, 1, 2], None).unwrap(),
        [stored.clone(), None, stored.clone()]
    );
    let mut wrapped = Vec::new();
    let read = archive
        .read_members_at_wrapped(
            &[2, 0, 1, 0],
            ArchiveReadOptions::new(),
            |member, writer| {
                wrapped.push(member.meta.name.clone());
                writer
            },
        )
        .unwrap();
    assert_eq!(read, [stored.clone(), stored.clone(), None, stored.clone()]);
    assert_eq!(wrapped, [b"before".to_vec(), b"after".to_vec()]);
    let iterated: Vec<_> = archive
        .read_members_iter(&[0, 1, 2], ArchiveReadOptions::new())
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(iterated, [(0, text.clone()), (2, text.clone())]);
    let mut opened = Vec::new();
    archive
        .open_member(0, ArchiveReadOptions::new())
        .unwrap()
        .read_to_end(&mut opened)
        .unwrap();
    assert_eq!(opened, text);
    assert!(archive.open_member(1, ArchiveReadOptions::new()).is_err());

    let filler: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    for (name, data) in [
        (&b"before"[..], text.clone()),
        (b"split", filler.clone()),
        (b"after", text.clone()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let mut volumes: Vec<ParsedFile> = builder
        .build_volumes(None)
        .unwrap()
        .into_iter()
        .map(|volume| ArchiveReader::read_owned(volume).unwrap())
        .collect();
    assert!(volumes.len() > 2);
    for volume in &mut volumes {
        redirect(volume, b"before", &link);
        redirect(volume, b"split", &link);
    }

    assert_eq!(
        rars::read_volume_member_at(&volumes, 0, None).unwrap(),
        stored
    );
    assert_eq!(
        rars::read_volume_member_at(&volumes, 1, None).unwrap(),
        Some(filler.clone())
    );
    assert_eq!(
        rars::read_volume_members_at(&volumes, &[0, 1, 2], None).unwrap(),
        [stored.clone(), Some(filler), stored.clone()]
    );
    assert_eq!(volumes[0].read_member_at(0, None).unwrap(), stored);
}

#[test]
fn a_rar5_redirection_that_stores_data_still_names_its_target() {
    let mut archive = fixture(ArchiveVersion::Rar50, true, false);
    let ParsedFile::Rar50Plus(rar5) = &archive else {
        unreachable!()
    };
    let link = rar5
        .files()
        .find_map(|file| file.redirection.clone())
        .unwrap();
    redirect(&mut archive, b"before", &link);
    let members: Vec<_> = archive.members().collect();

    assert_eq!(members[0].meta.name, b"before");
    assert!(members[0].meta.packed_size > 0);
    assert_eq!(members[0].readable_redirection(), Some(&link));
    // A rewrite cannot carry the data area over, nor a regular file's mode.
    assert_eq!(members[0].supported_redirection(), None);
    assert_eq!(members[1].readable_redirection(), Some(&link));
    assert_eq!(members[1].supported_redirection(), Some(&link));
    assert_eq!(members[2].readable_redirection(), None);

    let mut unknown = archive.clone();
    let mut kind = link.clone();
    kind.redirection_type = 6;
    redirect(&mut unknown, b"before", &kind);
    assert_eq!(
        unknown.members().next().unwrap().readable_redirection(),
        None
    );
}

/// Copies of `archive` whose member `before` stores its data and links to
/// `link`'s target: one with the data's checksum, one checksumming nothing.
fn data_links(archive: &ParsedFile, link: &rars::rar50::FileRedirection) -> [ParsedFile; 2] {
    let mut damaged = archive.clone();
    redirect(&mut damaged, b"before", link);
    let mut empty = damaged.clone();
    let ParsedFile::Rar50Plus(rar5) = &mut empty else {
        unreachable!()
    };
    for block in &mut rar5.blocks {
        if let rars::rar50::Block::File(file) = block {
            if file.name == b"before" {
                file.hash = None;
                file.data_crc32 = Some(0);
            }
        }
    }
    [damaged, empty]
}

/// unrar makes a link from its header and never reads its data area, so a
/// link that stores data fails its checksum unless that is the checksum of
/// nothing. A damaged one is not made here.
#[test]
fn extracting_a_rar5_redirection_that_stores_data_checks_it_as_a_link() {
    let text = b"hello ".repeat(50);
    for store in [true, false] {
        let archive = fixture(ArchiveVersion::Rar50, store, false);
        let ParsedFile::Rar50Plus(rar5) = &archive else {
            unreachable!()
        };
        let link = rar5
            .files()
            .find_map(|file| file.redirection.clone())
            .unwrap();
        let [damaged, empty] = data_links(&archive, &link);
        let expect_damaged: Run = (
            vec![
                "fail before ChecksumMismatch".into(),
                "link link before".into(),
                "open after".into(),
            ],
            vec![(b"after".to_vec(), text.clone())],
            Ok(()),
        );
        let expect_empty: Run = (
            vec![
                "link before before".into(),
                "link link before".into(),
                "open after".into(),
            ],
            vec![(b"after".to_vec(), text.clone())],
            Ok(()),
        );
        let sequential = ArchiveReadOptions::new().with_max_total_output_bytes(u64::MAX);
        assert_eq!(
            run_with_links(&damaged, sequential, true),
            expect_damaged,
            "store={store}"
        );
        assert_eq!(
            run_with_links(&empty, sequential, false),
            expect_empty,
            "store={store}"
        );
        let stopped = run_with_links(&damaged, sequential, false);
        assert!(stopped.0.is_empty(), "store={store}");
        assert!(
            stopped
                .2
                .as_ref()
                .unwrap_err()
                .starts_with("ChecksumMismatch"),
            "store={store}: {:?}",
            stopped.2
        );
        for threads in [1, 2, 8] {
            let options = ArchiveReadOptions::new().with_threads(threads);
            assert_eq!(
                run_with_links(&damaged, options, true),
                expect_damaged,
                "store={store} threads={threads}"
            );
            assert_eq!(
                run_with_links(&empty, options, false),
                expect_empty,
                "store={store} threads={threads}"
            );
            assert_eq!(
                run_with_links(&damaged, options, false),
                stopped,
                "store={store} threads={threads}"
            );
        }
    }
}

#[test]
fn extracting_volumes_checks_a_rar5_redirection_that_stores_data_as_a_link() {
    let text = b"hello ".repeat(50);
    let ParsedFile::Rar50Plus(rar5) = fixture(ArchiveVersion::Rar50, true, false) else {
        unreachable!()
    };
    let link = rar5
        .files()
        .find_map(|file| file.redirection.clone())
        .unwrap();
    let filler: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    for (name, data) in [
        (&b"before"[..], text.clone()),
        (b"split", filler.clone()),
        (b"after", text.clone()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let volumes: Vec<ParsedFile> = builder
        .build_volumes(None)
        .unwrap()
        .into_iter()
        .map(|volume| ArchiveReader::read_owned(volume).unwrap())
        .collect();
    let extract = |volumes: &[ParsedFile]| {
        let mut events = Vec::new();
        let events_cell = RefCell::new(&mut events);
        let result = rars::extract_volumes_with_links(
            volumes,
            ArchiveReadOptions::new(),
            |meta| {
                let name = String::from_utf8_lossy(&meta.name).into_owned();
                events_cell.borrow_mut().push(format!("open {name}"));
                Ok(Box::new(io::sink()))
            },
            |meta, link| {
                let name = String::from_utf8_lossy(&meta.name);
                let target = String::from_utf8_lossy(link.target());
                events_cell
                    .borrow_mut()
                    .push(format!("link {name} {target}"));
                Ok(())
            },
        );
        (events, result.map_err(|error| error.kind()))
    };

    let mut damaged = volumes.clone();
    let mut empty = volumes;
    for (damaged, empty) in damaged.iter_mut().zip(&mut empty) {
        let [made_damaged, made_empty] = data_links(damaged, &link);
        *damaged = made_damaged;
        *empty = made_empty;
    }
    let (events, result) = extract(&damaged);
    assert_eq!(result, Err(rars::ErrorKind::ChecksumMismatch));
    assert!(!events.iter().any(|event| event.starts_with("link before")));
    let (events, result) = extract(&empty);
    assert_eq!(result, Ok(()));
    assert_eq!(events, ["link before before", "open split", "open after"]);
}
