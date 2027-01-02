#![cfg(feature = "write")]

use crate::rewriting::kept_settings;
use crate::volume_size;
use rars::rar15_40::{self, Block, NewSubHeader, NewSubKind};
#[cfg(feature = "encryption")]
use rars::ReadOptions;
use rars::{Archive, ArchiveVersion, Builder};

const DATA: &[u8] = concat!("rars/", env!("CARGO_PKG_VERSION"), "\nmarker-schema=1\n").as_bytes();

fn marker(archive: &rar15_40::Archive) {
    let index = usize::from(matches!(
        archive.blocks.first(),
        Some(Block::Comment(_))
            | Some(Block::NewSub(NewSubHeader {
                kind: NewSubKind::ArchiveComment,
                ..
            }))
    ));
    assert!(
        matches!(&archive.blocks[index], Block::NewSub(sub) if sub.file.name == b"RARS"),
        "producer must follow any leading comment and precede files"
    );
    check_marker(archive, index);
}

/// Later volumes start with their split member, as RAR writes them, and carry
/// the producer after it.
fn volume_marker(archive: &rar15_40::Archive, index: usize) {
    if index == 0 {
        return marker(archive);
    }
    assert!(matches!(&archive.blocks[0], Block::File(_)));
    let at = archive
        .blocks
        .iter()
        .position(|block| matches!(block, Block::NewSub(sub) if sub.file.name == b"RARS"))
        .expect("every volume has a producer record");
    assert!(archive.blocks[at..]
        .iter()
        .all(|block| !matches!(block, Block::File(_))));
    check_marker(archive, at);
}

fn check_marker(archive: &rar15_40::Archive, at: usize) {
    let Block::NewSub(sub) = &archive.blocks[at] else {
        unreachable!("checked by the caller");
    };
    assert_eq!(sub.file.name, b"RARS");
    assert_eq!(sub.file.block.flags, 0xc000);
    assert_eq!(sub.file.block.head_size, 36);
    assert_eq!(sub.file.method, 0x30);
    assert!(!sub.file.is_encrypted());
    assert_eq!(
        archive
            .new_subs()
            .filter(|sub| sub.file.name == b"RARS")
            .count(),
        1
    );
    let mut data = Vec::new();
    sub.file.write_to(archive, None, &mut data).unwrap();
    assert_eq!(data, DATA);
}

#[test]
fn legacy_producer_preserves_members_comments_and_format_requirement() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        for store in [false, true] {
            for comment in [None, Some(b"user comment".to_vec())] {
                let mut builder = Builder::new(version).store(store).comment(comment.clone());
                builder
                    .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                    .unwrap();
                let bytes = builder.to_bytes().unwrap();
                let archive = Archive::open(bytes).unwrap();
                marker(archive.as_rar15_40().unwrap());
                let expected_unp_ver = match version {
                    ArchiveVersion::Rar15 => 15,
                    ArchiveVersion::Rar20 => 20,
                    _ => 29,
                };
                assert_eq!(
                    archive
                        .as_rar15_40()
                        .unwrap()
                        .new_subs()
                        .next()
                        .unwrap()
                        .file
                        .unp_ver,
                    expected_unp_ver
                );
                assert_eq!(archive.members().unwrap().len(), 1);
                assert_eq!(archive.comment().unwrap(), comment);
                archive.test().unwrap();
                let mut rewrite = kept_settings(&archive).unwrap().comment(comment.clone());
                rewrite
                    .add_bytes(b"new".to_vec(), b"new data".to_vec(), None, None)
                    .unwrap();
                let rewritten = rewrite.to_bytes().unwrap();
                let parsed = rar15_40::Archive::parse(&rewritten).unwrap();
                marker(&parsed);
                assert_eq!(parsed.archive_comment().unwrap(), comment);
                if matches!(
                    version,
                    ArchiveVersion::Rar15 | ArchiveVersion::Rar20 | ArchiveVersion::Rar29
                ) {
                    assert_eq!(parsed.files().next().unwrap().unp_ver, expected_unp_ver);
                    assert_eq!(
                        parsed.new_subs().next().unwrap().file.unp_ver,
                        expected_unp_ver
                    );
                    assert_eq!(
                        parsed
                            .new_subs()
                            .any(|sub| sub.kind == NewSubKind::ArchiveComment),
                        version == ArchiveVersion::Rar29 && comment.is_some()
                    );
                }
            }
        }
    }
}

#[test]
fn each_legacy_volume_has_a_producer() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        for store in [false, true] {
            let mut builder = Builder::new(version).store(store);
            builder
                .add_bytes(b"file".to_vec(), (0..128).collect(), None, None)
                .unwrap();
            let volumes = volume_size::sized_for_payload(16, |size| {
                builder.clone().volume_size(Some(size)).build_volumes(None)
            })
            .unwrap();
            assert!(volumes.len() > 1);
            for (index, volume) in volumes.iter().enumerate() {
                volume_marker(&rar15_40::Archive::parse(volume).unwrap(), index);
            }
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_legacy_headers_leave_only_producer_payload_public() {
    for version in [ArchiveVersion::Rar30, ArchiveVersion::Rar40] {
        let builder_of = |data: Vec<u8>| {
            let mut builder = Builder::new(version)
                .store(true)
                .password(Some(b"secret".to_vec()))
                .header_encryption(true);
            builder
                .add_bytes(b"private-name".to_vec(), data, None, None)
                .unwrap();
            builder
        };
        let builder = builder_of((0..49).collect());
        let probe = builder_of(vec![0]);
        let bytes = builder.to_bytes().unwrap();
        assert!(bytes.windows(DATA.len()).any(|part| part == DATA));
        assert!(!bytes
            .windows(b"private-name".len())
            .any(|part| part == b"private-name"));
        let archive =
            Archive::open_with_options(bytes, ReadOptions::new().password(b"secret")).unwrap();
        marker(archive.as_rar15_40().unwrap());
        assert!(kept_settings(&archive).is_ok());
        for (index, volume) in volume_size::sized_for_payload_probed(
            16,
            |size| probe.clone().volume_size(Some(size)).build_volumes(None),
            |size| builder.clone().volume_size(Some(size)).build_volumes(None),
        )
        .unwrap()
        .iter()
        .enumerate()
        {
            volume_marker(
                &rar15_40::Archive::parse_with_password(volume, Some(b"secret")).unwrap(),
                index,
            );
        }
    }
}

fn mutate_payload(mut bytes: Vec<u8>, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let archive = rar15_40::Archive::parse(&bytes).unwrap();
    let file = &archive
        .new_subs()
        .find(|sub| sub.file.name == b"RARS")
        .unwrap()
        .file;
    let start = file.block.offset;
    change(&mut bytes[file.packed_range.clone()]);
    let crc = rars::crc32::crc32(&bytes[file.packed_range.clone()]);
    bytes[start + 16..start + 20].copy_from_slice(&crc.to_le_bytes());
    let crc =
        rars::crc32::crc32(&bytes[start + 2..start + usize::from(file.block.head_size)]) as u16;
    bytes[start..start + 2].copy_from_slice(&crc.to_le_bytes());
    bytes
}

#[test]
fn legacy_rewrite_replaces_known_producer_and_refuses_ambiguous_records() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        let old = mutate_payload(bytes.clone(), |data| {
            for byte in &mut data[5..5 + env!("CARGO_PKG_VERSION").len()] {
                if byte.is_ascii_digit() {
                    *byte = b'0';
                }
            }
        });
        let archive = Archive::open(old).unwrap();
        let mut rewrite = kept_settings(&archive).unwrap();
        rewrite
            .add_bytes(b"new".to_vec(), b"new data".to_vec(), None, None)
            .unwrap();
        marker(&rar15_40::Archive::parse(&rewrite.to_bytes().unwrap()).unwrap());
        let unknown = mutate_payload(bytes.clone(), |data| {
            let end = data.len();
            data[end - 2] = b'2';
        });
        assert!(kept_settings(&Archive::open(unknown).unwrap()).is_err());
        let mut damaged = bytes.clone();
        let offset = rar15_40::Archive::parse(&bytes)
            .unwrap()
            .new_subs()
            .next()
            .unwrap()
            .file
            .packed_range
            .start;
        damaged[offset] ^= 1;
        assert!(kept_settings(&Archive::open(damaged).unwrap()).is_err());
        let parsed = rar15_40::Archive::parse(&bytes).unwrap();
        let producer = &parsed.new_subs().next().unwrap().file;
        let start = producer.block.offset;
        let head_size = usize::from(producer.block.head_size);
        let end = producer.packed_range.end;
        let file_end = parsed.files().next().unwrap().packed_range.end;
        for change in 0..7 {
            let mut bytes = bytes.clone();
            let mut header = bytes[start..start + head_size].to_vec();
            match change {
                0 => {
                    bytes.splice(start..start, bytes[start..end].to_vec());
                }
                1 => bytes[start..file_end].rotate_left(end - start),
                _ => {
                    match change {
                        2 => {
                            header.push(0);
                            header[5] += 1;
                        }
                        3 => header[11..15].copy_from_slice(&129u32.to_le_bytes()),
                        4 => header[3] |= 8,
                        5 => header[16] ^= 1,
                        _ => header[24] = 26,
                    }
                    let crc = rars::crc32::crc32(&header[2..]) as u16;
                    header[..2].copy_from_slice(&crc.to_le_bytes());
                    bytes.splice(start..start + head_size, header);
                }
            }
            let archive = Archive::open(bytes).unwrap();
            assert!(kept_settings(&archive).is_err(), "mutation {change}");
        }
    }
}
