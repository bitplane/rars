#![cfg(all(feature = "write", feature = "recovery"))]

use crate::rewriting::kept_settings;
use crate::scratch;
use rars::rar50::{self, Block};
use rars::{Archive, ArchiveVersion, Builder, ReadOptions, RewriteMode, WriterResources};

const SKIP_IF_UNKNOWN: u64 = 0x0004;
const CHILD: u64 = 0x0020;
const PASSWORD: &[u8] = b"secret";

fn builder(version: ArchiveVersion, encrypted: bool) -> Builder {
    let mut builder = Builder::new(version)
        .store(true)
        .comment(Some(b"note".to_vec()))
        .recovery_percent(Some(5));
    if encrypted {
        builder = builder
            .password(Some(PASSWORD.to_vec()))
            .header_encryption(true);
    }
    builder
        .add_bytes(b"file".to_vec(), vec![42; 9000], None, None)
        .unwrap();
    builder
}

fn skip_flags(bytes: &[u8]) -> Vec<(String, bool)> {
    let archive = rar50::Archive::parse_with_password(bytes, Some(PASSWORD)).unwrap();
    let main = ("main".into(), archive.main.block.flags);
    let blocks = archive.blocks.iter().map(|block| match block {
        Block::File(file) | Block::Service(file) => (
            String::from_utf8(file.name.clone()).unwrap(),
            file.block.flags,
        ),
        Block::End(end) => ("end".into(), end.block.flags),
        other => panic!("unexpected {other:?}"),
    });
    std::iter::once(main)
        .chain(blocks)
        .map(|(name, flags)| (name, flags & SKIP_IF_UNKNOWN != 0))
        .collect()
}

fn assert_skip_flags(bytes: &[u8], services: &[&str], case: &str) {
    let found = skip_flags(bytes);
    for (name, flagged) in &found {
        let expected = !matches!(name.as_str(), "file" | "CMT");
        assert_eq!(*flagged, expected, "{case}: {name}");
    }
    for service in services {
        let count = found.iter().filter(|(name, _)| name == service).count();
        assert_eq!(count, 1, "{case}: {service}");
    }
}

fn clear_flag(bytes: &mut [u8], header: std::ops::Range<usize>, flag: u64) {
    // A CRC32, the size, the type and the flags.
    bytes[header.start + 6] &= !(flag as u8);
    let crc = rars::crc32::crc32(&bytes[header.start + 4..header.end]);
    bytes[header.start..header.start + 4].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn headers_an_update_writes_anew_are_marked_to_be_dropped() {
    let dir = scratch::case("rar50-header-flags");
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for encrypted in [false, true] {
            if encrypted && !cfg!(feature = "encryption") {
                continue;
            }
            let case = format!("{version:?}, encrypted {encrypted}");
            let whole = builder(version, encrypted).quick_open(true);
            let services = ["CMT", "QO", "RR"];
            assert_skip_flags(&whole.to_bytes().unwrap(), &services, &case);

            let mut streamed = Vec::new();
            whole
                .write_to(&mut streamed, &WriterResources::default(), None)
                .unwrap();
            assert_skip_flags(&streamed, &services, &format!("{case}, streamed"));

            // A file's quick-open header is written again once its members are in place.
            let path = dir.join("archive.rar");
            whole.write_to_path(&path, None).unwrap();
            let written = std::fs::read(&path).unwrap();
            assert_skip_flags(&written, &services, &format!("{case}, to a path"));

            let volumes = builder(version, encrypted)
                .comment(None)
                .volume_size(Some(4000))
                .build_volumes(None)
                .unwrap();
            assert!(volumes.len() > 1, "{case}");
            for (index, volume) in volumes.iter().enumerate() {
                assert_skip_flags(volume, &["RR"], &format!("{case}, volume {index}"));
            }
        }
    }
}

#[test]
fn a_rewrite_marks_the_records_of_an_archive_written_without_the_flag() {
    let mut bytes = builder(ArchiveVersion::Rar50, false)
        .quick_open(true)
        .to_bytes()
        .unwrap();
    let archive = rar50::Archive::parse(&bytes).unwrap();
    let services = archive
        .services()
        .filter(|service| matches!(&service.name[..], b"QO" | b"RR"))
        .map(|service| service.block.offset..service.block.data_range.start);
    let end = bytes.len() - 8..bytes.len();
    for header in services.chain([end]) {
        clear_flag(&mut bytes, header, SKIP_IF_UNKNOWN);
    }
    let flagged: Vec<_> = skip_flags(&bytes)
        .into_iter()
        .filter_map(|(name, flagged)| flagged.then_some(name))
        .collect();
    assert_eq!(flagged, ["main", "RARS"]);

    let source = Archive::open(bytes).unwrap();
    let mut rewrite = kept_settings(&source).unwrap();
    rewrite
        .add_bytes(b"file".to_vec(), vec![42; 9000], None, None)
        .unwrap();
    assert_skip_flags(&rewrite.to_bytes().unwrap(), &["QO", "RR"], "rewritten");
}

fn commented(version: ArchiveVersion, encrypted: bool) -> Builder {
    let mut builder = builder(version, encrypted).quick_open(true);
    for name in [b"second", b"remark"] {
        builder
            .add_bytes(name.to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
    }
    for name in [&b"file"[..], b"remark"] {
        builder.set_file_comment(name, Some(name.to_vec())).unwrap();
    }
    builder
}

fn child_flags(bytes: &[u8]) -> Vec<(String, bool)> {
    let archive = rar50::Archive::parse_with_password(bytes, Some(PASSWORD)).unwrap();
    let mut owner = "archive".to_string();
    let mut found = Vec::new();
    for block in &archive.blocks {
        match block {
            Block::File(file) => {
                assert_eq!(file.block.flags & CHILD, 0);
                owner = String::from_utf8(file.name.clone()).unwrap();
            }
            Block::Service(service) => {
                let flagged = service.block.flags & CHILD != 0;
                if service.name == b"CMT" {
                    found.push((owner.clone(), flagged));
                } else {
                    assert!(!flagged, "{:?}", String::from_utf8_lossy(&service.name));
                }
            }
            _ => {}
        }
    }
    found
}

fn rewritten(bytes: Vec<u8>) -> Vec<u8> {
    let options = ReadOptions::new().password(PASSWORD);
    let source = Archive::open_with_options(bytes, options).unwrap();
    assert_eq!(source.rewrite_preservation_issues(), [""; 0]);
    let rewrite = source.rewrite(RewriteMode::Keep).unwrap();
    // Nothing may be staged, so every file is copied.
    rewrite.max_staged_bytes(Some(0)).to_bytes().unwrap()
}

fn assert_comments(bytes: &[u8], case: &str) {
    let owners = [("archive", false), ("file", true), ("remark", true)];
    let owners = owners.map(|(owner, flagged)| (owner.to_string(), flagged));
    assert_eq!(child_flags(bytes), owners, "{case}");

    let options = ReadOptions::new().password(PASSWORD);
    let archive = Archive::open_with_options(bytes.to_vec(), options).unwrap();
    assert_eq!(
        archive.comment().unwrap().as_deref(),
        Some(&b"note"[..]),
        "{case}"
    );
    let members = archive.members().unwrap().iter();
    let comments = members.map(|member| archive.member_comment(member).unwrap());
    assert_eq!(
        comments.collect::<Vec<_>>(),
        [Some(b"file".to_vec()), None, Some(b"remark".to_vec())],
        "{case}"
    );
}

#[test]
fn file_comments_are_tied_to_their_file_and_the_archive_comment_is_not() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for (password, headers) in [(false, false), (true, false), (true, true)] {
            if password && !cfg!(feature = "encryption") {
                continue;
            }
            let case = format!("{version:?}, password {password}, headers {headers}");
            let bytes = commented(version, password)
                .header_encryption(headers)
                .to_bytes()
                .unwrap();
            assert_comments(&bytes, &case);
            assert_comments(&rewritten(bytes), &format!("{case}, rewritten"));
        }
    }
}

#[test]
fn a_rewrite_ties_the_comments_of_an_archive_written_without_the_flag() {
    let mut bytes = commented(ArchiveVersion::Rar50, false).to_bytes().unwrap();
    let archive = rar50::Archive::parse(&bytes).unwrap();
    let headers: Vec<_> = archive
        .services()
        .filter(|service| service.block.flags & CHILD != 0)
        .map(|service| service.block.offset..service.block.data_range.start)
        .collect();
    assert_eq!(headers.len(), 2);
    for header in headers {
        clear_flag(&mut bytes, header, CHILD);
    }
    assert!(child_flags(&bytes).iter().all(|(_, flagged)| !flagged));
    assert_comments(&rewritten(bytes), "rewritten");
}
