#![cfg(feature = "write")]

use crate::data::lcg;
#[cfg(feature = "encryption")]
use crate::reading;
use crate::scratch;

use rars::{Archive, ArchiveVersion, Builder, Error, Input, ReadOptions, TruncatedBlock};
use std::io::Cursor;
use std::path::Path;

const VERSIONS: [ArchiveVersion; 4] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
];

fn add_members(mut builder: Builder, sizes: &[usize]) -> Builder {
    for (index, &len) in sizes.iter().enumerate() {
        let name = format!("m{index}").into_bytes();
        builder
            .add_bytes(name, lcg(len, index as u32 + 1), None, None)
            .unwrap();
    }
    builder
}

// Two stored members and nothing after them.
fn without_end_block(version: ArchiveVersion) -> Vec<u8> {
    let builder = add_members(Builder::new(version).store(true), &[3000, 500]);
    let mut archive = builder.to_bytes().unwrap();
    if version == ArchiveVersion::Rar29 {
        archive.truncate(archive.len() - 7);
    }
    archive
}

fn with_tail(archive: &[u8], tail: &[u8]) -> Vec<u8> {
    [archive, tail].concat()
}

fn read_every_way<'a>(
    bytes: &[u8],
    dir: &Path,
    options: ReadOptions<'a>,
) -> [rars::Result<Archive<'a>>; 3] {
    let path = dir.join("tail.rar");
    std::fs::write(&path, bytes).unwrap();
    [
        Archive::open_with_options(bytes.to_vec(), options.clone()),
        Archive::open_with_options(&path, options.clone()),
        Archive::open_with_options(Input::reader(Cursor::new(bytes.to_vec())), options),
    ]
}

fn malformed(version: ArchiveVersion) -> Error {
    Error::InvalidHeader(match version {
        ArchiveVersion::Rar13 => "RAR 1.3 file header is shorter than its name",
        _ => "RAR 1.5 block header is too short",
    })
}

#[test]
fn zeros_after_the_last_member_end_an_archive_with_no_end_block() {
    let dir = scratch::case("zero-tails");
    for version in VERSIONS {
        let archive = without_end_block(version);
        for len in [1, 6, 7, 20, 21, 92, 16_384, 200_000] {
            let bytes = with_tail(&archive, &vec![0; len]);
            for read in read_every_way(&bytes, &dir, ReadOptions::new()) {
                let case = format!("{version:?}, {len} zeros");
                let read = read.expect(&case);
                assert_eq!(read.truncation().unwrap(), None, "{case}");
                assert_eq!(read.members().unwrap().len(), 2, "{case}");
                read.test().expect(&case);
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn zeros_after_encrypted_headers_end_an_archive_with_no_end_block() {
    let dir = scratch::case("zero-tails-encrypted");
    let password = Some(&b"password"[..]);
    let builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .password(password.map(<[u8]>::to_vec))
        .header_encryption(true);
    let mut archive = add_members(builder, &[3000, 500]).to_bytes().unwrap();
    // The end block is a salt and one cipher block.
    archive.truncate(archive.len() - 24);
    for len in [1, 7, 24, 92] {
        let bytes = with_tail(&archive, &vec![0; len]);
        let options = reading::password(password);
        for read in read_every_way(&bytes, &dir, options) {
            let read = read.unwrap();
            assert_eq!(read.truncation().unwrap(), None, "{len}");
            assert_eq!(read.members().unwrap().len(), 2, "{len}");
            read.test().unwrap();
        }
    }
}

#[test]
fn a_tail_with_any_other_byte_is_no_end() {
    let dir = scratch::case("zero-tails-other");
    for version in VERSIONS {
        let archive = without_end_block(version);
        for (before, after) in [
            (0, 0),
            (3, 0),
            (5, 0),
            (0, 30),
            (30, 0),
            (30, 30),
            (200_000, 0),
        ] {
            let tail = [&vec![0; before][..], &[1], &vec![0; after]].concat();
            let bytes = with_tail(&archive, &tail);
            for read in read_every_way(&bytes, &dir, ReadOptions::new()) {
                let case = format!("{version:?}, 1 after {before} zeros and before {after}");
                if tail.len() < 7 {
                    let read = read.expect(&case);
                    let (_, cut) = read.truncation().unwrap().expect(&case);
                    assert_eq!(cut.block, TruncatedBlock::Unknown, "{case}");
                    assert_eq!(cut.offset, archive.len() as u64, "{case}");
                } else {
                    assert_eq!(read.unwrap_err(), malformed(version), "{case}");
                }
            }
        }
    }
}

#[test]
fn zeros_with_no_member_before_them_are_no_end() {
    let dir = scratch::case("zero-tails-no-member");
    for version in VERSIONS {
        let archive = without_end_block(version);
        let (start, size_at) = match version {
            ArchiveVersion::Rar13 => (0, 4),
            _ => (7, 12),
        };
        let size = u16::from_le_bytes([archive[size_at], archive[size_at + 1]]);
        let empty = &archive[..start + usize::from(size)];
        for read in read_every_way(empty, &dir, ReadOptions::new()) {
            assert_eq!(read.unwrap().truncation().unwrap(), None, "{version:?}");
        }
        let bytes = with_tail(empty, &[0; 92]);
        for read in read_every_way(&bytes, &dir, ReadOptions::new()) {
            assert_eq!(read.unwrap_err(), malformed(version), "{version:?}");
        }
    }
}

#[test]
fn salvage_reports_zeros_after_the_last_member_as_damage() {
    let dir = scratch::case("zero-tails-salvage");
    for version in VERSIONS {
        let archive = without_end_block(version);
        for len in [1, 6, 7, 92] {
            let case = format!("{version:?}, {len} zeros");
            let bytes = with_tail(&archive, &vec![0; len]);
            let options = ReadOptions::new().salvage(true);
            for read in read_every_way(&bytes, &dir, options) {
                let read = read.expect(&case);
                assert_eq!(read.truncation().unwrap(), None, "{case}");
                assert_eq!(read.members().unwrap().len(), 2, "{case}");
                let damage: Vec<_> = read
                    .header_damage()
                    .unwrap()
                    .iter()
                    .map(|(_, at)| at.offset)
                    .collect();
                // No block that a RAR 1.3 archive could have is missing.
                let expected = (version != ArchiveVersion::Rar13).then_some(archive.len() as u64);
                assert_eq!(damage, Vec::from_iter(expected), "{case}");
            }
        }
    }
}

#[test]
fn salvage_finds_the_members_a_damaged_size_hid_by_reaching_into_the_zeros() {
    let builder = Builder::new(ArchiveVersion::Rar20).store(true);
    let archive = add_members(builder, &[300, 400, 500]).to_bytes().unwrap();
    let parsed = rars::rar15_40::Archive::parse(&archive).unwrap();
    let first = parsed.files().next().unwrap();
    let (header, data) = (first.block.offset, first.packed_range.start);
    for left in [1, 6, 7, 5000] {
        let mut bytes = with_tail(&archive, &[0; 10_000]);
        let pack_size = (bytes.len() - left - data) as u32;
        bytes[header + 7..header + 11].copy_from_slice(&pack_size.to_le_bytes());
        let options = ReadOptions::new().salvage(true);
        let read = Archive::open_with_options(bytes.clone(), options).unwrap();
        let names: Vec<_> = read
            .members()
            .unwrap()
            .iter()
            .map(|member| &member.meta.name)
            .collect();
        assert!(
            names.ends_with(&[&b"m1".to_vec(), &b"m2".to_vec()]),
            "{left}"
        );
    }
}

#[test]
fn volumes_with_zeros_after_them_go_on_and_say_when_the_next_is_missing() {
    for version in VERSIONS {
        // A RAR 1.3 set holds one member.
        let sizes: &[usize] = match version {
            ArchiveVersion::Rar13 => &[20_000],
            _ => &[9000, 6000],
        };
        let builder = Builder::new(version).store(true).volume_size(Some(4096));
        let volumes = add_members(builder, sizes).build_volumes(None).unwrap();
        for len in [1, 7, 92] {
            let case = format!("{version:?}, {len} zeros");
            let padded: Vec<_> = volumes
                .iter()
                .map(|volume| {
                    let end = match version {
                        ArchiveVersion::Rar29 => volume.len() - 20,
                        _ => volume.len(),
                    };
                    with_tail(&volume[..end], &vec![0; len])
                })
                .collect();
            let set = Archive::open(padded.clone()).unwrap();
            set.test().expect(&case);
            assert_eq!(set.missing_volume().unwrap(), None, "{case}");
            assert_eq!(set.members().unwrap().len(), sizes.len(), "{case}");

            let first = Archive::open(padded[..1].to_vec()).unwrap();
            assert_eq!(first.missing_volume().unwrap(), Some(1), "{case}");
            let error = first.test().unwrap_err();
            assert_eq!(error.root_cause(), &Error::MissingVolume, "{case}");
        }
    }
}
