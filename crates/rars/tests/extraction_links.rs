#![cfg(feature = "write")]
use crate::reading;
use crate::sinks;
use crate::vint::vint;
use sinks::Capture;

use rars::{Archive, ArchiveVersion, Builder, Error, ExtractedLink, ReadOptions};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    rc::Rc,
};

fn fixture_bytes(version: ArchiveVersion, store: bool, solid: bool) -> Vec<u8> {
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
    builder.to_bytes().unwrap()
}

fn fixture(version: ArchiveVersion, store: bool, solid: bool) -> Archive<'static> {
    Archive::open(fixture_bytes(version, store, solid)).unwrap()
}

pub struct Rar50Fields {
    pub file_flags: u64,
    pub unpacked_size: u64,
    pub attributes: u64,
    pub crc32: u32,
    pub host_os: u64,
    pub extra: Vec<u8>,
}

// Writes the header of the RAR 5 member `name` again with its fields changed.
pub fn edit_rar50(bytes: &mut Vec<u8>, name: &[u8], edit: impl FnOnce(&mut Rar50Fields)) {
    let archive = rars::rar50::Archive::parse(bytes).unwrap();
    let file = archive.files().find(|file| file.name == name).unwrap();
    assert!(file.mtime.is_none());
    let header = file.block.offset..file.block.data_range.start;
    let extra_size = file.block.extra_area_size.unwrap_or(0) as usize;
    let mut fields = Rar50Fields {
        file_flags: file.file_flags,
        unpacked_size: file.unpacked_size,
        attributes: file.attributes,
        crc32: file.data_crc32.unwrap_or(0),
        host_os: file.host_os,
        extra: bytes[header.end - extra_size..header.end].to_vec(),
    };
    edit(&mut fields);

    let has_extra = !fields.extra.is_empty();
    let mut body = [vint(2), vint(file.block.flags & !1 | u64::from(has_extra))].concat();
    if has_extra {
        body.extend(vint(fields.extra.len() as u64));
    }
    if let Some(size) = file.block.data_size {
        body.extend(vint(size));
    }
    body.extend(
        [fields.file_flags, fields.unpacked_size, fields.attributes]
            .map(vint)
            .concat(),
    );
    if fields.file_flags & 4 != 0 {
        body.extend(fields.crc32.to_le_bytes());
    }
    body.extend(
        [file.compression_info, fields.host_os, name.len() as u64]
            .map(vint)
            .concat(),
    );
    body.extend(name);
    body.extend(fields.extra);
    let sized = [vint(body.len() as u64), body].concat();
    let crc = rars::crc32::crc32(&sized).to_le_bytes();
    bytes.splice(header, crc.into_iter().chain(sized));
}

pub fn redirection_record(kind: u64, flags: u64, target: &[u8]) -> Vec<u8> {
    let fields = [5, kind, flags, target.len() as u64].map(vint).concat();
    let record = [&fields, target].concat();
    [vint(record.len() as u64), record].concat()
}

// Changes the checksum that the header of the member `name` gives, in any format.
pub fn corrupt_checksum(bytes: &mut Vec<u8>, name: &[u8]) {
    let archive = Archive::open(bytes.clone()).unwrap();
    if let Some(rar13) = archive.as_rar13() {
        let entry = rar13.entries.iter().find(|entry| entry.name == name);
        let entry = entry.unwrap();
        let header = entry.packed_range.start - usize::from(entry.header.head_size);
        bytes[header + 8] ^= 1;
    } else if let Some(rar15_40) = archive.as_rar15_40() {
        let file = rar15_40.files().find(|file| file.name == name).unwrap();
        let header = &mut bytes[file.block.offset..][..usize::from(file.block.head_size)];
        header[16] ^= 1;
        let crc = rars::crc32::crc32(&header[2..]) as u16;
        header[..2].copy_from_slice(&crc.to_le_bytes());
    } else {
        edit_rar50(bytes, name, |fields| fields.crc32 ^= 1);
    }
}

fn raw_link(target: &[u8], split: bool) -> Vec<Vec<u8>> {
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
            bytes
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
            for options in [
                ReadOptions::new(),
                ReadOptions::new().max_reader_workspace_bytes(16 * 1024 * 1024),
                ReadOptions::new().max_total_output_bytes(606),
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
                archive
                    .with(|_| options)
                    .extract_to(reading::with_links(open, link))
                    .unwrap();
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

fn assert_writers_leave_out_link(archive: &Archive<'static>, case: &str) {
    let text = b"hello ".repeat(50);
    for options in [
        ReadOptions::new(),
        ReadOptions::new().max_total_output_bytes(1 << 20),
    ] {
        let given = archive.with(|_| options);
        for archive in [given.clone(), given.arriving(std::iter::empty())] {
            let extracted =
                sinks::collect(|open| archive.extract_to(reading::writers(open)).map(drop));
            let extracted: Vec<_> = extracted
                .unwrap()
                .into_iter()
                .map(|(meta, data)| (meta.name, data))
                .collect();
            let expected = [
                (b"before".to_vec(), text.clone()),
                (b"after".to_vec(), text.clone()),
            ];
            assert_eq!(extracted, expected, "{case}");
        }
    }
}

/// A RAR 5 link written by a Windows host: a symbolic link (type 2) or a
/// junction (type 3) to the directory `before`, with the reparse-point
/// attribute set.
fn windows_link_fixture(redirection_type: u64) -> Archive<'static> {
    let unix = fixture(ArchiveVersion::Rar50, true, false);
    let junction = redirection_type == 3;
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for member in unix.members().unwrap() {
        if member.meta.name != b"link" {
            builder
                .add_bytes(member.meta.name.clone(), b"hello ".repeat(50), None, None)
                .unwrap();
            continue;
        }
        let mut link = member.clone();
        link.meta.host_os = Some(0);
        link.meta.is_directory = junction;
        // FILE_ATTRIBUTE_REPARSE_POINT, plus FILE_ATTRIBUTE_DIRECTORY
        // for a junction.
        link.meta.file_attr = if junction { 0x410 } else { 0x420 };
        if let rars::ArchiveMemberDetail::Rar50Plus {
            redirection: Some(redirection),
            ..
        } = &mut link.detail
        {
            redirection.redirection_type = redirection_type;
            redirection.flags = u64::from(junction);
        }
        builder.add_archive_redirection(&link).unwrap();
    }
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let link = archive
        .members()
        .unwrap()
        .iter()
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
            assert_writers_leave_out_link(&archive, &format!("{version:?} {store} {solid}"));
        }
    }
    for redirection_type in [2, 3] {
        let archive = windows_link_fixture(redirection_type);
        assert_writers_leave_out_link(&archive, &format!("Windows type {redirection_type}"));
    }
}

#[test]
fn legacy_link_payloads_are_still_tested_and_read() {
    let mut bytes = fixture_bytes(ArchiveVersion::Rar40, false, true);
    let archive = Archive::open(bytes.clone()).unwrap();
    archive.test().unwrap();
    let members = archive.members().unwrap();
    assert_eq!(archive.read(&members[1]).unwrap(), b"before");
    assert_eq!(
        archive.read_many(&members[1..]).unwrap(),
        [b"before".to_vec(), b"hello ".repeat(50)]
    );
    corrupt_checksum(&mut bytes, b"link");
    let error = Archive::open(bytes).unwrap().test().unwrap_err();
    assert_eq!(error.entry_context().unwrap().0, b"link");
}

#[test]
fn controlled_extraction_reads_the_data_a_link_stores_in_every_format() {
    let text = b"hello ".repeat(50);
    for (store, solid) in [(true, false), (false, false), (false, true)] {
        let archive = fixture(ArchiveVersion::Rar40, store, solid);
        assert_eq!(
            archive.read_many(archive.members().unwrap()).unwrap(),
            [text.clone(), b"before".to_vec(), text.clone()],
            "RAR 4 store={store} solid={solid}"
        );
    }

    // A RAR 5 redirection carries its target in its header. One that also
    // stores data reads as that data; one without fails when selected.
    let mut bytes = fixture_bytes(ArchiveVersion::Rar50, true, false);
    redirect(&mut bytes, b"before", 1);
    let archive = Archive::open(bytes).unwrap();
    let members = archive.members().unwrap();
    assert!(members[0].meta.is_redirection);
    assert_eq!(
        archive.read_many([&members[0], &members[2]]).unwrap(),
        [text.clone(), text]
    );
    let error = archive.read(&members[1]).unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::InvalidArgument);
}

#[test]
fn a_corrupt_legacy_link_still_fails_writer_extraction() {
    let mut link = raw_link(b"target", false).pop().unwrap();
    corrupt_checksum(&mut link, b"link");
    assert!(Archive::open(link)
        .unwrap()
        .extract_to(reading::with_links(
            |_| panic!("link opened as file"),
            |_, _| panic!("bad CRC published"),
        ))
        .is_err());
    // A sink that leaves links out has them decoded only in a solid archive.
    let mut solid = fixture_bytes(ArchiveVersion::Rar40, false, true);
    corrupt_checksum(&mut solid, b"link");
    let error = Archive::open(solid)
        .unwrap()
        .extract_to(reading::writers(|meta| {
            assert_eq!(meta.name, b"before");
            Ok(Box::new(io::sink()))
        }))
        .unwrap_err();
    assert_eq!(error.entry_context().unwrap().0, b"link");
}

#[test]
fn split_link_targets_are_reported_once_after_integrity_verification() {
    let target = vec![b'x'; 300];
    let mut volumes = raw_link(&target, true);
    assert!(volumes.len() > 1);
    let mut called = 0;
    Archive::open(volumes.clone())
        .unwrap()
        .extract_to(reading::with_links(
            |_| panic!("link opened as file"),
            |meta, link| {
                assert_eq!(meta.name, b"link");
                assert_eq!(link.target(), target);
                called += 1;
                Ok(())
            },
        ))
        .unwrap();
    assert_eq!(called, 1);
    corrupt_checksum(volumes.last_mut().unwrap(), b"link");
    assert!(Archive::open(volumes)
        .unwrap()
        .extract_to(reading::with_links(
            |_| panic!(),
            |_, _| panic!("bad CRC published")
        ))
        .is_err());
}

fn split_link_of_unknown_size(target: &[u8]) -> Vec<Vec<u8>> {
    let mut volumes = raw_link(target, true);
    let last = volumes.len() - 1;
    for volume in &mut volumes[..last] {
        let archive = rars::rar15_40::Archive::parse(volume).unwrap();
        let block = &archive.files().next().unwrap().block;
        let header = block.offset..block.offset + usize::from(block.head_size);
        let mut large = volume[header.clone()].to_vec();
        large[3..5].copy_from_slice(&(block.flags | 0x100).to_le_bytes());
        large[5..7].copy_from_slice(&(block.head_size + 8).to_le_bytes());
        large[11..15].fill(0xff);
        // The upper halves of the packed and the unpacked size.
        large.splice(32..32, [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        let crc = rars::crc32::crc32(&large[2..]) as u16;
        large[..2].copy_from_slice(&crc.to_le_bytes());
        volume.splice(header, large);
        let archive = rars::rar15_40::Archive::parse(volume).unwrap();
        let file = archive.files().next().unwrap();
        assert_eq!(file.known_unp_size(), None);
    }
    volumes
}

#[test]
fn a_split_link_that_lacks_its_last_volume_is_not_said_to_be_too_long() {
    let mut volumes = split_link_of_unknown_size(&[b'x'; 300]);
    volumes.pop();
    let archive = Archive::open(volumes).unwrap();
    for salvage in [false, true] {
        let error = archive
            .with(|options| options.salvage(salvage))
            .extract_to(reading::with_links(
                |_| panic!("link opened as file"),
                |_, _| panic!("a link cut short was published"),
            ))
            .unwrap_err();
        assert_eq!(error.root_cause(), &Error::MissingVolume);
    }
}

#[test]
fn a_split_link_with_its_size_only_in_its_last_volume_is_reported_as_one() {
    let target = vec![b'x'; 300];
    let volumes = split_link_of_unknown_size(&target);
    let mut targets = Vec::new();
    Archive::open(volumes)
        .unwrap()
        .extract_to(reading::with_links(
            |_| panic!("link opened as file"),
            |_, link| {
                targets.push(link.target().to_vec());
                Ok(())
            },
        ))
        .unwrap();
    assert_eq!(targets, [target]);
}

#[test]
fn invalid_or_unadmitted_link_targets_never_reach_callbacks() {
    for (target, options) in [
        (Vec::new(), ReadOptions::new()),
        (b"bad\0target".to_vec(), ReadOptions::new()),
        (vec![b'x'; 65537], ReadOptions::new()),
        (
            vec![b'x'; 32],
            ReadOptions::new().max_reader_workspace_bytes(8),
        ),
        (
            vec![b'x'; 32],
            ReadOptions::new().max_member_output_bytes(8),
        ),
        (vec![b'x'; 32], ReadOptions::new().max_total_output_bytes(8)),
    ] {
        let archive = Archive::open(raw_link(&target, false)).unwrap();
        let result = archive.with(|_| options).extract_to(reading::with_links(
            |_| panic!("link opened as file"),
            |_, _| panic!("invalid link callback"),
        ));
        assert!(result.is_err(), "target len {}", target.len());
    }
}

#[test]
fn legacy_target_bytes_and_beos_inspection_compatibility() {
    let mut bytes = raw_link(b"native-\xff\\name", false).pop().unwrap();
    let archive = Archive::open(bytes.clone()).unwrap();
    assert!(archive.members().unwrap()[0].is_legacy_unix_symlink());
    archive
        .extract_to(reading::with_links(
            |_| panic!(),
            |_, link| {
                assert_eq!(link.target(), b"native-\xff\\name");
                Ok(())
            },
        ))
        .unwrap();
    crate::family_writers::rar15_40::set_host(&mut bytes, b"link", 5, 0o120777);
    let archive = Archive::open(bytes).unwrap();
    // Existing inspection/readlink APIs keep their broader Unix-mode behavior;
    // actual extraction agrees with UnRAR and only creates links for host 3.
    assert!(archive.members().unwrap()[0].is_legacy_unix_symlink());
    assert_eq!(
        archive.read_link(&archive.members().unwrap()[0]).unwrap(),
        Some(b"native-\xff\\name".to_vec())
    );
    let mut opened = 0;
    archive
        .extract_to(reading::with_links(
            |_| {
                opened += 1;
                Ok(Box::new(io::sink()))
            },
            |_, _| panic!("BeOS entry treated as Unix link"),
        ))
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
        let archive = Archive::open(bytes).unwrap();
        assert!(!archive.members().unwrap()[0].meta.is_stored);
        let mut called = false;
        archive
            .extract_to(reading::with_links(
                |_| panic!(),
                |_, link| {
                    called = true;
                    assert_eq!(link.target(), target);
                    Ok(())
                },
            ))
            .unwrap();
        assert!(called);
    }
}

#[test]
fn cancellation_stops_link_and_later_callbacks() {
    let archive = fixture(ArchiveVersion::Rar40, false, true);
    let token = rars::ReadCancellation::new();
    let result = archive
        .with(|_| ReadOptions::new().cancellation(&token))
        .extract_to(reading::with_links(
            |meta| {
                assert_eq!(meta.name, b"before");
                token.cancel();
                Ok(Box::new(io::sink()))
            },
            |_, _| panic!("cancelled link published"),
        ));
    assert_eq!(result.unwrap_err().kind(), rars::ErrorKind::Cancelled);
}

/// What one extraction reported: callbacks in order, the output of each member
/// that did not fail, and the error that ended it.
type Run = (Vec<String>, Vec<(Vec<u8>, Vec<u8>)>, Result<(), String>);

fn run_with_links(archive: &Archive<'static>, options: ReadOptions<'_>, handler: bool) -> Run {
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
    let options = options.max_rar50_buffered_member_bytes(4096);
    let options = if handler {
        options.on_member_error(&on_error)
    } else {
        options
    };
    let result = archive.with(|_| options).extract_to(reading::with_links(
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
    ));
    let mut failed = failed.into_inner().unwrap();
    let result = result.map(drop).map_err(|error| {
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
    let mut bytes = builder.to_bytes().unwrap();
    let clean = Archive::open(bytes.clone()).unwrap();
    // One buffered and one streamed member fail their checksums.
    corrupt_checksum(&mut bytes, b"file03");
    corrupt_checksum(&mut bytes, b"file10");
    let damaged = Archive::open(bytes).unwrap();

    for (archive, handler) in [(&clean, false), (&damaged, true), (&damaged, false)] {
        let sequential = run_with_links(
            archive,
            // A total output limit keeps extraction sequential.
            ReadOptions::new().max_total_output_bytes(u64::MAX),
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
                let options = ReadOptions::new().threads(threads);
                let options = if limited {
                    options.max_reader_workspace_bytes(64 * 1024 * 1024)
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

#[test]
fn a_failing_link_callback_is_a_member_error_on_every_walk() {
    for version in [ArchiveVersion::Rar40, ArchiveVersion::Rar50] {
        for solid in [false, true] {
            let archive = fixture(version, false, solid);
            let case = format!("{version:?} solid {solid}");
            let failed = std::sync::Mutex::new(Vec::new());
            let on_error = |member: &rars::ArchiveMember, _: &rars::Error| {
                failed.lock().unwrap().push(member.meta.name.clone());
                Ok(rars::ExtractionErrorAction::Continue)
            };
            let options = ReadOptions::new().on_member_error(&on_error);
            let mut opened = Vec::new();
            let mut open = |meta: &rars::ExtractedEntryMeta| -> rars::Result<Box<dyn Write>> {
                opened.push(meta.name.clone());
                Ok(Box::new(io::sink()))
            };
            let link = |_: &rars::ExtractedEntryMeta, _: ExtractedLink<'_>| {
                Err(rars::Error::InvalidHeader("refused"))
            };
            let result = archive
                .with(|_| options)
                .extract_to(reading::with_links(&mut open, link));
            result.unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(failed.into_inner().unwrap(), [b"link".to_vec()], "{case}");
            assert_eq!(opened, [b"before".to_vec(), b"after".to_vec()], "{case}");
        }
    }
}

fn redirect(bytes: &mut Vec<u8>, name: &[u8], kind: u64) {
    edit_rar50(bytes, name, |fields| {
        fields.extra = redirection_record(kind, 0, b"before");
    });
}

fn split_set() -> (Vec<u8>, Vec<Vec<u8>>) {
    let filler: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
    let text = b"hello ".repeat(50);
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    for (name, data) in [
        (&b"before"[..], text.clone()),
        (b"split", filler.clone()),
        (b"after", text),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 2);
    (filler, volumes)
}

#[test]
fn every_reader_returns_the_data_a_rar5_redirection_stores() {
    let text = b"hello ".repeat(50);
    let mut bytes = fixture_bytes(ArchiveVersion::Rar50, true, false);
    redirect(&mut bytes, b"before", 1);
    let archive = Archive::open(bytes).unwrap();
    let members = archive.members().unwrap();
    assert!(members[0].meta.is_redirection);

    assert_eq!(archive.read(&members[0]).unwrap(), text);
    assert_eq!(
        reading::read(&archive, b"before").unwrap(),
        Some(text.clone())
    );
    assert_eq!(
        archive
            .read_many([&members[2], &members[0], &members[0]])
            .unwrap(),
        [&text[..]; 3]
    );
    let mut opened = Vec::new();
    archive
        .open_member(&members[0])
        .unwrap()
        .read_to_end(&mut opened)
        .unwrap();
    assert_eq!(opened, text);
    // The fixture's own link has no data area, so there is nothing to read.
    for refused in [
        archive.read(&members[1]).map(drop),
        archive.read_many(members).map(drop),
        archive.open_member(&members[1]).map(drop),
    ] {
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), rars::ErrorKind::InvalidArgument);
    }

    let (filler, mut volumes) = split_set();
    redirect(&mut volumes[0], b"before", 1);
    for volume in &mut volumes {
        let archive = rars::rar50::Archive::parse(volume).unwrap();
        if archive.files().any(|file| file.name == b"split") {
            redirect(volume, b"split", 1);
        }
    }
    let first = Archive::open(volumes[0].clone()).unwrap();
    let set = Archive::open(volumes).unwrap();
    let members = set.members().unwrap();
    assert!(members[1].meta.is_redirection);
    assert_eq!(set.read(&members[0]).unwrap(), text);
    assert_eq!(set.read(&members[1]).unwrap(), filler);
    assert_eq!(
        set.read_many(members).unwrap(),
        [text.clone(), filler, text.clone()]
    );
    assert_eq!(reading::read_at(&first, 0).unwrap(), text);
}

#[test]
fn a_rar5_redirection_that_stores_data_still_names_its_target() {
    let original = fixture_bytes(ArchiveVersion::Rar50, true, false);
    let mut bytes = original.clone();
    redirect(&mut bytes, b"before", 1);
    let archive = Archive::open(bytes).unwrap();
    let members = archive.members().unwrap();
    let link = members[1].readable_redirection().unwrap();
    assert_eq!(link.target_name, b"before");

    assert_eq!(members[0].meta.name, b"before");
    assert!(members[0].meta.packed_size > 0);
    assert_eq!(members[0].readable_redirection(), Some(link));
    // A rewrite cannot carry the data area over, nor a regular file's mode.
    assert_eq!(members[0].supported_redirection(), None);
    assert_eq!(members[1].supported_redirection(), Some(link));
    assert_eq!(members[2].readable_redirection(), None);

    let mut unknown = original;
    redirect(&mut unknown, b"before", 6);
    let unknown = Archive::open(unknown).unwrap();
    let member = &unknown.members().unwrap()[0];
    assert!(member.meta.is_redirection);
    assert_eq!(member.readable_redirection(), None);
}

fn data_links(bytes: &[u8]) -> [Vec<u8>; 2] {
    let mut damaged = bytes.to_vec();
    redirect(&mut damaged, b"before", 1);
    let mut empty = damaged.clone();
    edit_rar50(&mut empty, b"before", |fields| fields.crc32 = 0);
    [damaged, empty]
}

/// unrar makes a link from its header and never reads its data area, so a
/// link that stores data fails its checksum unless that is the checksum of
/// nothing. A damaged one is not made here.
#[test]
fn extracting_a_rar5_redirection_that_stores_data_checks_it_as_a_link() {
    let text = b"hello ".repeat(50);
    for store in [true, false] {
        let [damaged, empty] = data_links(&fixture_bytes(ArchiveVersion::Rar50, store, false))
            .map(|bytes| Archive::open(bytes).unwrap());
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
        let sequential = ReadOptions::new().max_total_output_bytes(u64::MAX);
        assert_eq!(
            run_with_links(&damaged, sequential.clone(), true),
            expect_damaged,
            "store={store}"
        );
        assert_eq!(
            run_with_links(&empty, sequential.clone(), false),
            expect_empty,
            "store={store}"
        );
        let stopped = run_with_links(&damaged, sequential.clone(), false);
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
            let options = ReadOptions::new().threads(threads);
            assert_eq!(
                run_with_links(&damaged, options.clone(), true),
                expect_damaged,
                "store={store} threads={threads}"
            );
            assert_eq!(
                run_with_links(&empty, options.clone(), false),
                expect_empty,
                "store={store} threads={threads}"
            );
            assert_eq!(
                run_with_links(&damaged, options.clone(), false),
                stopped,
                "store={store} threads={threads}"
            );
        }
    }
}

#[test]
fn extracting_volumes_checks_a_rar5_redirection_that_stores_data_as_a_link() {
    let extract = |volumes: Vec<Vec<u8>>| {
        let events = RefCell::new(Vec::new());
        let result = Archive::open(volumes)
            .unwrap()
            .extract_to(reading::with_links(
                |meta| {
                    let name = String::from_utf8_lossy(&meta.name).into_owned();
                    events.borrow_mut().push(format!("open {name}"));
                    Ok(Box::new(io::sink()))
                },
                |meta, link| {
                    let name = String::from_utf8_lossy(&meta.name);
                    let target = String::from_utf8_lossy(link.target());
                    events.borrow_mut().push(format!("link {name} {target}"));
                    Ok(())
                },
            ));
        let result = result.map(drop).map_err(|error| error.kind());
        (events.into_inner(), result)
    };

    let (_, mut damaged) = split_set();
    let mut empty = damaged.clone();
    [damaged[0], empty[0]] = data_links(&damaged[0]);
    let (events, result) = extract(damaged);
    assert_eq!(result, Err(rars::ErrorKind::ChecksumMismatch));
    assert!(!events.iter().any(|event| event.starts_with("link before")));
    let (events, result) = extract(empty);
    assert_eq!(result, Ok(()));
    assert_eq!(events, ["link before before", "open split", "open after"]);
}
