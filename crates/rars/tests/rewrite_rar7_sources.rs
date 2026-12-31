//! Archives RAR 7.23 for macOS made from two generated text files
//! (`first.txt`, 2999 bytes; `second.txt`, 1999 bytes):
//! `rar a -ma5 -m3 first.txt second.txt`, and the same with
//! `-qo+ -rr5% -zcomment.txt` for the one with services.
#![cfg(feature = "write")]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use rars::rar50::Block;
#[cfg(feature = "recovery")]
use rars::{ArchiveReadOptions, RewriteStaging};
use rars::{ArchiveReader, ParsedFile};

use crate::fixtures;
#[cfg(feature = "recovery")]
use crate::scratch;
use fixtures::fixture;

const DEFAULTS: &str = "rar50/rar723_unix_defaults.rar";
const SERVICES: &str = "rar50/rar723_unix_qo_rr_comment.rar";

fn read(path: &str) -> ParsedFile {
    ArchiveReader::read_path(fixture(path)).unwrap()
}

#[cfg(feature = "recovery")]
fn services(archive: &ParsedFile) -> Vec<Vec<u8>> {
    let ParsedFile::Rar50Plus(archive) = archive else {
        unreachable!()
    };
    archive
        .blocks
        .iter()
        .filter_map(|block| match block {
            Block::Service(service) => Some(service.name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn rar7_unix_archives_pass_the_preservation_preflight() {
    for path in [DEFAULTS, SERVICES] {
        let issues = read(path).rewrite_preservation_issues();
        assert!(issues.is_empty(), "{path}: {issues:?}");
    }
}

#[test]
#[cfg(feature = "recovery")]
fn rar7_unix_archive_rewrites_with_its_services_regenerated() {
    let root = scratch::case("rar7-unix-rewrite");
    let source = read(SERVICES);
    let options = ArchiveReadOptions::new;
    let (mut builder, payloads) = source.rewrite_builder(&[], options(), true).unwrap();
    builder
        .rename(b"second.txt", b"renamed.txt".to_vec())
        .unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: rars::rewrite_payload_bytes(&payloads).unwrap(),
    };
    let bytes = source
        .with_rewrite_payloads(
            &[],
            &payloads,
            options(),
            &staging,
            None,
            &mut builder,
            |builder| builder.to_bytes(),
        )
        .unwrap();
    let output = ArchiveReader::read_owned(bytes).unwrap();
    assert!(output.rewrite_preservation_issues().is_empty());
    for (name, size, crc) in [
        (&b"first.txt"[..], 2999, 0x6e89_3491),
        (b"renamed.txt", 1999, 0x1fad_f9ce),
    ] {
        let data = output.read_member(name, None).unwrap().unwrap();
        assert_eq!(data.len(), size);
        assert_eq!(crc32fast::hash(&data), crc);
    }
    assert_eq!(
        output.comment(None).unwrap().as_deref(),
        Some(&b"rars preservation fixture\n"[..])
    );
    let found = services(&output);
    for name in [&b"QO"[..], b"RR", b"CMT"] {
        assert!(found.iter().any(|found| found == name), "{found:?}");
    }
    let ParsedFile::Rar50Plus(output) = output else {
        unreachable!()
    };
    assert!(output.main.has_recovery_record());
    assert!(output.main.locator().unwrap().quick_open_offset.is_some());
}

#[test]
fn only_the_skip_flag_and_a_known_host_are_accepted() {
    let flagged = |change: &dyn Fn(&mut rars::rar50::Archive)| {
        let mut archive = read(SERVICES);
        let ParsedFile::Rar50Plus(inner) = &mut archive else {
            unreachable!()
        };
        change(inner);
        archive.rewrite_preservation_issues()
    };
    // Split-before on the main header.
    let issues = flagged(&|archive| archive.main.block.flags |= 0x0008);
    assert!(
        issues.iter().any(|issue| issue.contains("main header")),
        "{issues:?}"
    );
    // Split-after on the end header.
    let issues = flagged(&|archive| {
        for block in &mut archive.blocks {
            if let Block::End(end) = block {
                end.block.flags |= 0x0010;
            }
        }
    });
    assert!(
        issues.iter().any(|issue| issue.contains("end header")),
        "{issues:?}"
    );
    // A host other than Windows or Unix on a regenerated service.
    for name in [&b"QO"[..], b"RR", b"CMT"] {
        let issues = flagged(&|archive| {
            for block in &mut archive.blocks {
                if let Block::Service(service) = block {
                    if service.name == name {
                        service.host_os = 2;
                    }
                }
            }
        });
        let label = String::from_utf8_lossy(name).into_owned();
        assert!(
            issues.iter().any(|issue| issue.contains(&label)),
            "{label}: {issues:?}"
        );
    }
}
