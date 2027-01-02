#![cfg(all(feature = "write", feature = "recovery"))]

use crate::scratch;
use rars::rar50::{Archive, Block};
use rars::{ArchiveReader, ArchiveVersion, Builder, WriterResources};

const SKIP_IF_UNKNOWN: u64 = 0x0004;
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
    let archive = Archive::parse_with_password(bytes, Some(PASSWORD)).unwrap();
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
    let archive = Archive::parse(&bytes).unwrap();
    let services = archive
        .services()
        .filter(|service| matches!(&service.name[..], b"QO" | b"RR"))
        .map(|service| service.block.offset..service.block.data_range.start);
    let end = bytes.len() - 8..bytes.len();
    for header in services.chain([end]) {
        // A CRC32, the size, the type and the flags.
        bytes[header.start + 6] &= !(SKIP_IF_UNKNOWN as u8);
        let crc = rars::crc32::crc32(&bytes[header.start + 4..header.end]);
        bytes[header.start..header.start + 4].copy_from_slice(&crc.to_le_bytes());
    }
    let flagged: Vec<_> = skip_flags(&bytes)
        .into_iter()
        .filter_map(|(name, flagged)| flagged.then_some(name))
        .collect();
    assert_eq!(flagged, ["main", "RARS"]);

    let source = ArchiveReader::read_owned(bytes).unwrap();
    let mut rewrite = source.preserving_builder(None).unwrap();
    rewrite
        .add_bytes(b"file".to_vec(), vec![42; 9000], None, None)
        .unwrap();
    assert_skip_flags(&rewrite.to_bytes().unwrap(), &["QO", "RR"], "rewritten");
}
