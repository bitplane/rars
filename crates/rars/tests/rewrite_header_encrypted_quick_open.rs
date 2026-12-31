//! Rewriting a RAR 5 archive whose headers are encrypted and that carries a
//! quick-open record. RAR 7.23 for macOS made `rar723_unix_hp_qo_rr.rar`
//! from the two generated text files of `rar723_unix_defaults.rar`
//! (`first.txt`, 2999 bytes; `second.txt`, 1999 bytes):
//! `rar a -ma5 -m3 -hprars -qo+ -rr5% first.txt second.txt`. RAR encrypts the
//! quick-open data under the header key with an IV of its own. Its record
//! carries a password check value that does not match the password, as RAR
//! 7.23 writes it in an archive without a comment, so a reader cannot rely
//! on it.
#![cfg(all(feature = "write", feature = "encryption"))]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use rars::crypto::rar50::{Rar50Cipher, Rar50Keys};
use rars::rar50::{Archive as Rar50Archive, Block};
use rars::{ArchiveReadOptions, ArchiveReader, ParsedFile, RewriteStaging};

use crate::fixtures::fixture;
use crate::scratch;

const ARCHIVE: &str = "rar50/rar723_unix_hp_qo_rr.rar";
const PASSWORD: &[u8] = b"rars";
const FIRST: (&[u8], usize, u32) = (b"first.txt", 2999, 0x6e89_3491);
const SECOND: (&[u8], usize, u32) = (b"second.txt", 1999, 0x1fad_f9ce);

fn parsed(bytes: &[u8]) -> Rar50Archive {
    Rar50Archive::parse_with_password(bytes, Some(PASSWORD)).unwrap()
}

fn vint(bytes: &[u8], at: &mut usize) -> usize {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let byte = bytes[*at];
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
    }
    value
}

/// The headers the quick-open record of `bytes` repeats, each with the
/// offset its record says the header is at. The record's data is encrypted
/// under the archive's password and padded with zeros to the cipher block,
/// and the padded length is its unpacked size.
fn quick_open_records(bytes: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let archive = parsed(bytes);
    // Locator offsets count from the main header.
    let at = archive.main.block.offset
        + archive.main.locator().unwrap().quick_open_offset.unwrap() as usize;
    let service = archive
        .services()
        .find(|service| service.name == b"QO")
        .unwrap();
    assert_eq!(service.block.offset, at, "the locator points at the block");
    assert!(service.encrypted, "the quick-open data is encrypted");
    let encryption = service.encryption.as_ref().unwrap();
    let keys = Rar50Keys::derive(PASSWORD, encryption.salt, encryption.kdf_count).unwrap();
    let mut data = bytes[service.block.data_range.clone()].to_vec();
    assert_eq!(service.unpacked_size, data.len() as u64);
    assert_eq!(data.len() % 16, 0);
    Rar50Cipher::new(keys.key, encryption.iv)
        .decrypt_in_place(&mut data)
        .unwrap();
    let mut records = Vec::new();
    let mut next = 0;
    while data[next..].iter().any(|&byte| byte != 0) {
        let crc = u32::from_le_bytes(data[next..next + 4].try_into().unwrap());
        let mut at = next + 4;
        let size = vint(&data, &mut at);
        let end = at + size;
        assert_eq!(crc32fast::hash(&data[next + 4..end]), crc, "record CRC32");
        assert_eq!(vint(&data, &mut at), 0, "record flags");
        let distance = vint(&data, &mut at);
        let len = vint(&data, &mut at);
        records.push((service.block.offset - distance, data[at..at + len].to_vec()));
        assert_eq!(at + len, end);
        next = end;
    }
    assert!(
        data.len() - next < 16,
        "only the padding follows the records"
    );
    records
}

/// Each file's header as it stands in `bytes`, with its offset.
fn file_headers(bytes: &[u8]) -> Vec<(usize, Vec<u8>)> {
    parsed(bytes)
        .files()
        .map(|file| {
            (
                file.block.offset,
                bytes[file.block.offset..file.block.data_range.start].to_vec(),
            )
        })
        .collect()
}

fn services(bytes: &[u8]) -> Vec<Vec<u8>> {
    parsed(bytes)
        .blocks
        .iter()
        .filter_map(|block| match block {
            Block::Service(service) => Some(service.name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn rar7_header_encrypted_archive_with_quick_open_passes_the_preflight() {
    let source = std::fs::read(fixture(ARCHIVE)).unwrap();
    // RAR's own record: two headers, encrypted as they stand in the archive.
    assert_eq!(quick_open_records(&source), file_headers(&source));
    let archive =
        ArchiveReader::read_with_options(&source, ArchiveReadOptions::with_password(PASSWORD))
            .unwrap();
    let issues = archive.rewrite_preservation_issues();
    assert!(issues.is_empty(), "{issues:?}");
}

/// Rewrite `source` with `edit` applied, as a caller that keeps every
/// property does: the packed data of each file is copied as it is.
fn rewritten(source: &[u8], edit: impl FnOnce(&mut rars::Builder)) -> Vec<u8> {
    let root = scratch::case("header-encrypted-quick-open");
    let options = || ArchiveReadOptions::with_password(PASSWORD);
    let archive = ArchiveReader::read_with_options(source, options()).unwrap();
    let (mut builder, payloads) = archive.rewrite_builder_copying(options()).unwrap();
    assert!(payloads.is_empty(), "every file is copied");
    edit(&mut builder);
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: 0,
    };
    archive
        .with_rewrite_payloads(
            &[],
            &payloads,
            options(),
            &staging,
            None,
            &mut builder,
            |builder| builder.to_bytes(),
        )
        .unwrap()
}

fn assert_keeps_everything(bytes: &[u8], members: &[(&[u8], usize, u32)]) {
    // The headers stay encrypted.
    let error = ArchiveReader::read_with_options(bytes, ArchiveReadOptions::new()).unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::PasswordRequired);
    let archive = parsed(bytes);
    assert!(archive.main.encrypted_headers);
    assert!(archive.main.has_recovery_record());
    // UnRAR reads headers from the quick-open record behind encrypted
    // headers only when a file comes right after the main header, so the
    // producer block follows the files.
    assert!(matches!(archive.blocks.first(), Some(Block::File(_))));
    let found = services(bytes);
    for name in [&b"QO"[..], b"RR"] {
        assert!(found.iter().any(|found| found == name), "{found:?}");
    }
    // The quick-open record repeats every header as written, and its own
    // check value matches the password.
    assert_eq!(quick_open_records(bytes), file_headers(bytes));
    let service = archive.services().find(|service| service.name == b"QO");
    let encryption = service.unwrap().encryption.as_ref().unwrap();
    Rar50Keys::derive(PASSWORD, encryption.salt, encryption.kdf_count)
        .unwrap()
        .check_password(&encryption.check_value.unwrap())
        .unwrap();
    let reader =
        ArchiveReader::read_with_options(bytes, ArchiveReadOptions::with_password(PASSWORD))
            .unwrap();
    reader.test(Some(PASSWORD)).unwrap();
    let names: Vec<_> = reader.members().map(|member| member.meta.name).collect();
    let expected: Vec<_> = members.iter().map(|(name, ..)| name.to_vec()).collect();
    assert_eq!(names, expected);
    for (name, size, crc) in members {
        let data = reader.read_member(name, Some(PASSWORD)).unwrap().unwrap();
        assert_eq!(data.len(), *size);
        assert_eq!(crc32fast::hash(&data), *crc);
    }
    // What was written can be rewritten again.
    let issues = reader.rewrite_preservation_issues();
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn rar7_header_encrypted_archive_rewrites_with_its_quick_open_record() {
    let source = std::fs::read(fixture(ARCHIVE)).unwrap();
    let renamed = rewritten(&source, |builder| {
        builder
            .rename(b"second.txt", b"renamed.txt".to_vec())
            .unwrap();
    });
    assert_keeps_everything(&renamed, &[FIRST, (b"renamed.txt", SECOND.1, SECOND.2)]);

    let deleted = rewritten(&source, |builder| builder.remove(b"first.txt").unwrap());
    assert_keeps_everything(&deleted, &[SECOND]);

    // rars's own record passes the preflight and is written again.
    let again = rewritten(&renamed, |builder| {
        builder.rename(b"first.txt", b"one.txt".to_vec()).unwrap();
    });
    assert_keeps_everything(
        &again,
        &[
            (b"one.txt", FIRST.1, FIRST.2),
            (b"renamed.txt", SECOND.1, SECOND.2),
        ],
    );

    // A producer block with a file after it, other than first, is not
    // rars's own layout.
    let mut misplaced = parsed(&renamed);
    let producer = misplaced
        .blocks
        .iter()
        .position(|block| matches!(block, Block::Service(service) if service.name == b"RARS"))
        .unwrap();
    let block = misplaced.blocks.remove(producer);
    misplaced.blocks.insert(1, block);
    let issues = ParsedFile::Rar50Plus(misplaced).rewrite_preservation_issues();
    assert!(
        issues
            .iter()
            .any(|issue| issue == "unsupported producer service"),
        "{issues:?}"
    );
}
