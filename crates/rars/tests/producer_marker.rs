#![cfg(feature = "write")]

use crate::reading;
use crate::rewriting::kept_settings;
use crate::volume_size;
use rars::rar50::{self, Block};
#[cfg(feature = "encryption")]
use rars::ReadOptions;
use rars::{Archive, ArchiveVersion, Builder};

const PRODUCER: &[u8] =
    concat!("rars/", env!("CARGO_PKG_VERSION"), "\nmarker-schema=1\n").as_bytes();

fn assert_marker(archive: &rar50::Archive) {
    assert!(
        matches!(&archive.blocks[0], Block::Service(marker) if marker.name == b"RARS"),
        "producer must precede files and user comments"
    );
    check_marker(archive, 0);
}

/// Later volumes start with their split member, as RAR writes them, and carry
/// the producer after their files.
fn assert_volume_marker(archive: &rar50::Archive, index: usize) {
    if index == 0 {
        return assert_marker(archive);
    }
    assert!(matches!(&archive.blocks[0], Block::File(_)));
    let at = archive
        .blocks
        .iter()
        .position(|block| matches!(block, Block::Service(marker) if marker.name == b"RARS"))
        .expect("every volume has a producer record");
    assert!(archive.blocks[at..]
        .iter()
        .all(|block| !matches!(block, Block::File(_))));
    check_marker(archive, at);
}

fn check_marker(archive: &rar50::Archive, at: usize) {
    let Block::Service(marker) = &archive.blocks[at] else {
        unreachable!("checked by the caller");
    };
    assert_eq!(marker.name, b"RARS");
    assert_eq!(marker.block.flags, 6);
    assert_eq!(marker.block.extra_area_size, None);
    assert_eq!(marker.compression_info, 0);
    assert!(!marker.encrypted);
    assert_eq!(archive.services().filter(|s| s.name == b"RARS").count(), 1);
    let mut data = Vec::new();
    marker.write_to(archive, None, &mut data).unwrap();
    assert_eq!(data, PRODUCER);
}

#[test]
fn producer_is_not_a_member_or_a_user_comment_including_empty_archives() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for store in [false, true] {
            for empty in [false, true] {
                let mut builder = Builder::new(version)
                    .store(store)
                    .comment(Some(b"user comment".to_vec()));
                if !empty {
                    builder
                        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                        .unwrap();
                }
                let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
                assert_marker(archive.as_rar50().unwrap());
                assert_eq!(archive.members().unwrap().len(), usize::from(!empty));
                assert_eq!(archive.comment().unwrap(), Some(b"user comment".to_vec()));
                archive.test().unwrap();
                assert!(archive.rewrite_preservation_issues().is_empty());
            }
        }
    }
}

#[test]
fn every_volume_has_an_independent_producer_record() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), vec![42; 49], None, None)
            .unwrap();
        let volumes = volume_size::sized_for_payload(16, |size| {
            builder.clone().volume_size(Some(size)).build_volumes(None)
        })
        .unwrap();
        assert!(volumes.len() > 1);
        for (index, volume) in volumes.iter().enumerate() {
            assert_volume_marker(&rar50::Archive::parse(volume).unwrap(), index);
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_headers_keep_producer_payload_public_and_rewritable() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut builder = Builder::new(version)
            .store(true)
            .password(Some(b"secret".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"private-name".to_vec(), vec![42; 49], None, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        assert!(bytes.windows(PRODUCER.len()).any(|part| part == PRODUCER));
        assert!(!bytes
            .windows(b"private-name".len())
            .any(|part| part == b"private-name"));
        let archive =
            Archive::open_with_options(bytes, ReadOptions::new().password(b"secret")).unwrap();
        assert_marker(archive.as_rar50().unwrap());
        assert!(kept_settings(&archive).is_ok());
        for (index, volume) in volume_size::sized_for_payload(16, |size| {
            builder.clone().volume_size(Some(size)).build_volumes(None)
        })
        .unwrap()
        .iter()
        .enumerate()
        {
            assert_volume_marker(
                &rar50::Archive::parse_with_password(volume, Some(b"secret")).unwrap(),
                index,
            );
        }
    }
}

// Replace only the version/schema bytes, updating both CRCs as a different
// producer version would. The fixture uses one-byte sizes and stored data.
fn replace_marker(mut bytes: Vec<u8>, mutate: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let archive = rar50::Archive::parse(&bytes).unwrap();
    let marker = archive.services().find(|s| s.name == b"RARS").unwrap();
    let range = marker.block.data_range.clone();
    mutate(&mut bytes[range.clone()]);
    let crc = rars::crc32::crc32(&bytes[range.clone()]);
    let crc_at = marker.block.header_range.start + 3;
    assert_eq!(
        &bytes[crc_at..crc_at + 4],
        &marker.data_crc32.unwrap().to_le_bytes()
    );
    bytes[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
    let start = marker.block.offset;
    let crc = rars::crc32::crc32(&bytes[start + 4..range.start]);
    bytes[start..start + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

#[test]
fn rewrite_replaces_old_producer_and_rejects_unknown_or_damaged_records() {
    let builder = Builder::new(ArchiveVersion::Rar50).store(true);
    let bytes = builder.to_bytes().unwrap();
    let old = replace_marker(bytes.clone(), |data| {
        for byte in &mut data[5..5 + env!("CARGO_PKG_VERSION").len()] {
            if byte.is_ascii_digit() {
                *byte = b'0';
            }
        }
    });
    let source = Archive::open(old).unwrap();
    let mut rewrite = kept_settings(&source).unwrap();
    rewrite
        .add_bytes(b"new".to_vec(), b"new data".to_vec(), None, None)
        .unwrap();
    let mut duplicate = rewrite.to_bytes().unwrap();
    let rewritten = Archive::open(duplicate.clone()).unwrap();
    assert_marker(rewritten.as_rar50().unwrap());
    assert_eq!(
        reading::read(&rewritten, b"new").unwrap().unwrap(),
        b"new data"
    );

    let unknown = replace_marker(bytes.clone(), |data| {
        let end = data.len();
        data[end - 2] = b'2';
    });
    assert!(kept_settings(&Archive::open(unknown).unwrap()).is_err());
    let mut damaged = bytes;
    let archive = rar50::Archive::parse(&damaged).unwrap();
    let offset = archive.services().next().unwrap().block.data_range.start;
    damaged[offset] ^= 1;
    assert!(kept_settings(&Archive::open(damaged).unwrap()).is_err());

    let Block::Service(marker) = &rewritten.as_rar50().unwrap().blocks[0] else {
        unreachable!("checked above");
    };
    let start = marker.block.offset;
    duplicate.splice(
        start..start,
        duplicate[start..marker.block.data_range.end].to_vec(),
    );
    assert!(kept_settings(&Archive::open(duplicate).unwrap()).is_err());
}
