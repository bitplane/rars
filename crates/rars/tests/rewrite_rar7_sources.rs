//! Archives RAR 7.23 for macOS made from two generated text files
//! (`first.txt`, 2999 bytes; `second.txt`, 1999 bytes):
//! `rar a -ma5 -m3 first.txt second.txt`, and the same with
//! `-qo+ -rr5% -zcomment.txt` for the one with services.
#![cfg(feature = "write")]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

#[cfg(feature = "recovery")]
use crate::reading;
use crate::vint::read_vint;
use rars::rar50::{Block, BlockHeader};
use rars::Archive;
#[cfg(feature = "recovery")]
use rars::RewriteMode;

use crate::fixtures;
use fixtures::fixture;

const DEFAULTS: &str = "rar50/rar723_unix_defaults.rar";
const SERVICES: &str = "rar50/rar723_unix_qo_rr_comment.rar";

fn read(path: &str) -> Archive<'static> {
    Archive::open(fixture(path)).unwrap()
}

#[cfg(feature = "recovery")]
fn services(archive: &Archive<'static>) -> Vec<Vec<u8>> {
    let services = archive.as_rar50().unwrap().services();
    services.map(|service| service.name.clone()).collect()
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
    let source = read(SERVICES);
    let mut rewrite = source.rewrite(RewriteMode::Recompress).unwrap();
    rewrite
        .rename(b"second.txt", b"renamed.txt".to_vec())
        .unwrap();
    let bytes = rewrite.to_bytes().unwrap();
    let output = Archive::open(bytes).unwrap();
    assert!(output.rewrite_preservation_issues().is_empty());
    for (name, size, crc) in [
        (&b"first.txt"[..], 2999, 0x6e89_3491),
        (b"renamed.txt", 1999, 0x1fad_f9ce),
    ] {
        let data = reading::read(&output, name).unwrap().unwrap();
        assert_eq!(data.len(), size);
        assert_eq!(crc32fast::hash(&data), crc);
    }
    assert_eq!(
        output.comment().unwrap().as_deref(),
        Some(&b"rars preservation fixture\n"[..])
    );
    let found = services(&output);
    for name in [&b"QO"[..], b"RR", b"CMT"] {
        assert!(found.iter().any(|found| found == name), "{found:?}");
    }
    let output = output.as_rar50().unwrap();
    assert!(output.main.has_recovery_record());
    assert!(output.main.locator().unwrap().quick_open_offset.is_some());
}

fn issues_of(mut bytes: Vec<u8>, changed: &BlockHeader) -> Vec<String> {
    let start = changed.offset + 4;
    let mut end = start;
    let size = read_vint(&bytes, &mut end) as usize;
    let crc = crc32fast::hash(&bytes[start..end + size]);
    bytes[changed.offset..start].copy_from_slice(&crc.to_le_bytes());
    Archive::open(bytes).unwrap().rewrite_preservation_issues()
}

#[test]
fn only_the_skip_flag_and_a_known_host_are_accepted() {
    let source = std::fs::read(fixture(SERVICES)).unwrap();
    let archive = rars::rar50::Archive::parse(&source).unwrap();
    // Sets bits in the block's header flags.
    let flagged = |block: &BlockHeader, flag: u8| {
        let mut bytes = source.clone();
        let mut at = block.offset + 4;
        read_vint(&bytes, &mut at);
        read_vint(&bytes, &mut at);
        bytes[at] |= flag;
        issues_of(bytes, block)
    };
    // Split-before on the main header.
    let issues = flagged(&archive.main.block, 0x08);
    assert!(
        issues.iter().any(|issue| issue.contains("main header")),
        "{issues:?}"
    );
    // Split-after on the end header.
    let end = archive.blocks.iter().find_map(|block| match block {
        Block::End(end) => Some(&end.block),
        _ => None,
    });
    let issues = flagged(end.unwrap(), 0x10);
    assert!(
        issues.iter().any(|issue| issue.contains("end header")),
        "{issues:?}"
    );
    // A host other than Windows or Unix on a regenerated service.
    for name in [&b"QO"[..], b"RR", b"CMT"] {
        let service = archive.services().find(|service| service.name == name);
        let block = &service.unwrap().block;
        let mut bytes = source.clone();
        // The host comes before the length of the name.
        let header = block.header_range.clone();
        let name_at = bytes[header.clone()]
            .windows(name.len())
            .position(|window| window == name)
            .unwrap();
        bytes[header.start + name_at - 2] = 2;
        let issues = issues_of(bytes, block);
        let label = String::from_utf8_lossy(name).into_owned();
        assert!(
            issues.iter().any(|issue| issue.contains(&label)),
            "{label}: {issues:?}"
        );
    }
}
