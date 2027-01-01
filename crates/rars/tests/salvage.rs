#![cfg(feature = "write")]
//! Reading past damage with a member error handler: a corrupt member, and a
//! file cut short through a member or its header.

use crate::fixtures::fixture;
use crate::scratch;
use crate::sinks;
use crate::vint;
use sinks::SyncCapture;
use vint::read_vint;

use crate::family_writers::rar15_40::{write_compressed_archive, FileEntry, WriterOptions};
use rars::rar15_40::Rar29Method;
use rars::{
    ArchiveMember, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, Error,
    ExtractionErrorAction, FeatureSet, ParsedFile, TruncatedBlock,
};
#[cfg(feature = "encryption")]
use rars::{ErrorKind, HeaderDamageKind};
use std::io::Write;
use std::ops::Range;
use std::sync::{Arc, Mutex};

const VERSIONS: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

/// Five members of text from one vocabulary, so solid members refer back.
fn members() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut seed = 436u32;
    let mut next = move || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) as usize
    };
    let words: Vec<Vec<u8>> = (0..300)
        .map(|_| {
            (0..2 + next() % 8)
                .map(|_| b'a' + (next() % 26) as u8)
                .collect()
        })
        .collect();
    (0..5)
        .map(|index| {
            let mut text = Vec::new();
            while text.len() < 6000 {
                text.extend_from_slice(&words[next() % words.len()]);
                text.push(b' ');
            }
            (format!("m{index}.txt").into_bytes(), text)
        })
        .collect()
}

fn build(version: ArchiveVersion, solid: bool) -> Vec<u8> {
    let mut builder = Builder::new(version).solid(solid);
    for (name, data) in members() {
        builder.add_bytes(name, data, None, None).unwrap();
    }
    builder.to_bytes().unwrap()
}

/// Each member's packed data in the file.
fn data_ranges(archive: &ParsedFile) -> Vec<Range<usize>> {
    match archive {
        ParsedFile::Rar13(archive) => archive
            .entries
            .iter()
            .map(|entry| entry.packed_range.clone())
            .collect(),
        ParsedFile::Rar15To40(archive) => archive
            .files()
            .map(|file| file.packed_range.clone())
            .collect(),
        ParsedFile::Rar50Plus(archive) => archive
            .files()
            .map(|file| file.block.data_range.clone())
            .collect(),
        _ => unreachable!("every family is listed"),
    }
}

/// Records the members a handler is called for, and carries on past them.
#[derive(Default)]
struct Failures(Mutex<Vec<Vec<u8>>>);

impl Failures {
    fn handle(&self, member: &ArchiveMember, _: &Error) -> rars::Result<ExtractionErrorAction> {
        self.0.lock().unwrap().push(member.meta.name.clone());
        Ok(ExtractionErrorAction::Continue)
    }

    fn names(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
}

/// Extracts every member as the CLI does, returning each output by name.
fn extract(
    archive: &ParsedFile,
    options: ArchiveReadOptions<'_>,
) -> rars::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let outputs = Mutex::new(Vec::new());
    archive.extract_with_links(
        options,
        |meta| {
            let buffer = Arc::new(Mutex::new(Vec::new()));
            outputs
                .lock()
                .unwrap()
                .push((meta.name.clone(), Arc::clone(&buffer)));
            Ok(Box::new(SyncCapture(buffer)) as Box<dyn Write>)
        },
        |_, _| Ok(()),
    )?;
    Ok(outputs
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|(name, buffer)| (name, buffer.lock().unwrap().clone()))
        .collect())
}

/// Tests every member as the CLI does, returning the names called back.
fn test(archive: &ParsedFile, options: ArchiveReadOptions<'_>) -> rars::Result<Vec<Vec<u8>>> {
    let mut tested = Vec::new();
    archive.test_with_options_and_callback(options, |meta| {
        tested.push(meta.name.clone());
        Ok(())
    })?;
    Ok(tested)
}

#[test]
fn a_damaged_member_is_reported_and_the_others_still_read() {
    let expected = members();
    for version in VERSIONS {
        for solid in [false, true] {
            let case = format!("{version:?} solid={solid}");
            let mut bytes = build(version, solid);
            let archive = ArchiveReader::read(&bytes).unwrap();
            let damaged = data_ranges(&archive)[2].clone();
            bytes[damaged.start + damaged.len() / 2] ^= 0x55;
            let archive = ArchiveReader::read_owned(bytes).unwrap();

            // By default the first failure is the result.
            let error = extract(&archive, ArchiveReadOptions::new()).unwrap_err();
            assert_eq!(error.entry_context().unwrap().0, b"m2.txt", "{case}");
            assert!(archive.test(None).is_err(), "{case}");

            for read in ["test", "extract"] {
                let failures = Failures::default();
                let handler =
                    |member: &ArchiveMember, error: &Error| failures.handle(member, error);
                let options = ArchiveReadOptions::new().with_member_error_handler(&handler);
                let outputs = if read == "test" {
                    test(&archive, options)
                        .unwrap()
                        .into_iter()
                        .map(|name| (name, None))
                        .collect::<Vec<_>>()
                } else {
                    extract(&archive, options)
                        .unwrap()
                        .into_iter()
                        .map(|(name, data)| (name, Some(data)))
                        .collect()
                };
                let failed = failures.names();
                assert_eq!(
                    failed.first().map(Vec::as_slice),
                    Some(&b"m2.txt"[..]),
                    "{case} {read}"
                );
                if !solid {
                    // Independent members are unaffected.
                    assert_eq!(failed, [b"m2.txt"], "{case} {read}");
                }
                // Every member is visited, and each one not reported is whole.
                for (name, data) in &expected {
                    if failed.contains(name) {
                        continue;
                    }
                    let output = outputs.iter().find(|(seen, _)| seen == name);
                    let output =
                        output.unwrap_or_else(|| panic!("{case} {read}: {name:?} missing"));
                    if let Some(output) = &output.1 {
                        assert_eq!(output, data, "{case} {read}: {name:?}");
                    }
                }
                let reached = outputs.iter().any(|(name, _)| name == b"m4.txt")
                    || failed.contains(&b"m4.txt".to_vec());
                assert!(reached, "{case} {read}: stopped early");
            }
        }
    }
}

/// Parses `bytes` from memory and from a file, with and without a handler,
/// and checks a cut through member 2 at `header`.
fn check_cut_through_member_two(case: &str, bytes: &[u8], header: usize, dir: &std::path::Path) {
    let expected = members();
    let path = dir.join("cut.rar");
    std::fs::write(&path, bytes).unwrap();
    // By default a cut member is still an error.
    let error = ArchiveReader::read(bytes).unwrap_err();
    assert_eq!(error.root_cause(), &Error::TooShort, "{case}");
    assert!(ArchiveReader::read_path(&path).is_err(), "{case}");

    let failures = Failures::default();
    let handler = |member: &ArchiveMember, error: &Error| failures.handle(member, error);
    let options = ArchiveReadOptions::new().with_member_error_handler(&handler);
    for archive in [
        ArchiveReader::read_with_options(bytes, options).unwrap(),
        ArchiveReader::read_path_with_options(&path, options).unwrap(),
    ] {
        let truncation = archive.truncation().unwrap_or_else(|| panic!("{case}"));
        assert!(
            matches!(&truncation.block, TruncatedBlock::Member(name) if name.is_empty() || name == b"m2.txt"),
            "{case}: {truncation:?}"
        );
        assert_eq!(truncation.offset, header as u64, "{case}");
        assert!(truncation.started, "{case}");
        let names: Vec<_> = archive.members().map(|member| member.meta.name).collect();
        assert_eq!(names, [b"m0.txt".to_vec(), b"m1.txt".to_vec()], "{case}");
        let outputs = extract(&archive, options).unwrap();
        assert_eq!(outputs, expected[..2], "{case}");
        assert_eq!(test(&archive, options).unwrap(), names, "{case}");
    }
    assert!(failures.names().is_empty(), "{case}");
}

#[test]
fn a_file_cut_through_a_member_reads_the_members_before_it() {
    let dir = scratch::case("salvage-cut-member");
    for version in VERSIONS {
        for solid in [false, true] {
            let bytes = build(version, solid);
            let archive = ArchiveReader::read(&bytes).unwrap();
            let ranges = data_ranges(&archive);
            // Nothing sits between one member's data and the next header.
            let header = ranges[1].end;
            let data = ranges[2].clone();
            let case = format!("{version:?} solid={solid}");
            check_cut_through_member_two(
                &format!("{case} cut in data"),
                &bytes[..data.start + data.len() / 2],
                header,
                &dir,
            );
            check_cut_through_member_two(
                &format!("{case} cut in header"),
                &bytes[..data.start - 1],
                header,
                &dir,
            );
        }
    }
}

/// `members()` in an archive of `version` with encrypted headers.
#[cfg(feature = "encryption")]
fn build_header_encrypted(version: ArchiveVersion) -> Vec<u8> {
    let mut builder = Builder::new(version)
        .password(Some(b"password".to_vec()))
        .header_encryption(true);
    for (name, data) in members() {
        builder.add_bytes(name, data, None, None).unwrap();
    }
    builder.to_bytes().unwrap()
}

/// Where each file header and the end block start, of an archive with
/// encrypted headers.
#[cfg(feature = "encryption")]
fn encrypted_header_starts(bytes: &[u8]) -> Vec<usize> {
    let options = ArchiveReadOptions::with_password(b"password");
    match ArchiveReader::read_with_options(bytes, options).unwrap() {
        ParsedFile::Rar15To40(archive) => archive
            .blocks
            .iter()
            .filter_map(|block| match block {
                rars::rar15_40::Block::File(file) => Some(file.block.offset),
                rars::rar15_40::Block::End(end) => Some(end.block.offset),
                _ => None,
            })
            .collect(),
        ParsedFile::Rar50Plus(archive) => archive
            .blocks
            .iter()
            .filter_map(|block| match block {
                rars::rar50::Block::File(file) => Some(file.block.offset),
                rars::rar50::Block::End(end) => Some(end.block.offset),
                _ => None,
            })
            .collect(),
        _ => unreachable!("a RAR 2.9-5 archive"),
    }
}

/// Reads `bytes` from memory and from a file.
#[cfg(feature = "encryption")]
fn read_both(
    bytes: &[u8],
    path: &std::path::Path,
    options: ArchiveReadOptions<'_>,
) -> [rars::Result<ParsedFile>; 2] {
    std::fs::write(path, bytes).unwrap();
    [
        ArchiveReader::read_with_options(bytes, options),
        ArchiveReader::read_path_with_options(path, options),
    ]
}

#[cfg(feature = "encryption")]
const HEADER_ENCRYPTED: [&str; 2] = [
    "rar15_40/encrypted/header_rar300_password.rar",
    "rar50/header_encrypted.rar",
];

#[test]
#[cfg(feature = "encryption")]
fn an_archive_cut_in_its_encrypted_end_block_reads_every_member() {
    let dir = scratch::case("salvage-cut-encrypted-end");
    let path = dir.join("cut.rar");
    for name in HEADER_ENCRYPTED {
        let bytes = std::fs::read(crate::fixtures::fixture(name)).unwrap();
        let end = *encrypted_header_starts(&bytes).last().unwrap();
        let right = ArchiveReadOptions::with_password(b"password");
        let whole = ArchiveReader::read_with_options(&bytes, right).unwrap();
        let expected = extract(&whole, right).unwrap();
        assert_eq!(expected.len(), 1, "{name}");
        for cut in end + 1..bytes.len() {
            let case = format!("{name} cut at {cut} of {}", bytes.len());
            for archive in read_both(&bytes[..cut], &path, right) {
                let archive = archive.unwrap_or_else(|error| panic!("{case}: {error}"));
                let truncation = archive.truncation().unwrap_or_else(|| panic!("{case}"));
                assert_eq!(truncation.block, TruncatedBlock::Unknown, "{case}");
                assert_eq!(truncation.offset, end as u64, "{case}");
                assert!(truncation.started, "{case}");
                assert!(!truncation.members_complete, "{case}");
                assert_eq!(extract(&archive, right).unwrap(), expected, "{case}");
            }
            let salvage = cut % 2 == 0;
            let wrong = ArchiveReadOptions::with_password(b"wrong").with_salvage(salvage);
            let error = ArchiveReader::read_with_options(&bytes[..cut], wrong).expect_err(&case);
            assert_eq!(error.kind(), ErrorKind::BadPassword, "{case}: {error}");
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn an_archive_cut_in_an_encrypted_file_header_reads_the_members_before_it() {
    let dir = scratch::case("salvage-cut-encrypted-file");
    let path = dir.join("cut.rar");
    let expected = members();
    // How much of an encrypted header holds its first whole cipher block.
    for (version, readable) in [(ArchiveVersion::Rar29, 24), (ArchiveVersion::Rar50, 32)] {
        let bytes = build_header_encrypted(version);
        let starts = encrypted_header_starts(&bytes);
        let header = starts[1];
        for left in [1, 6, 7, 23, 24, 31, 32, 39, 40, 47] {
            let case = format!("{version:?} with {left} bytes of the header");
            let cut = &bytes[..header + left];
            let failures = Failures::default();
            let handler = |member: &ArchiveMember, error: &Error| failures.handle(member, error);
            let strict = ArchiveReadOptions::with_password(b"password");
            let lenient = strict.with_member_error_handler(&handler);
            for archive in read_both(cut, &path, lenient) {
                let archive = archive.unwrap_or_else(|error| panic!("{case}: {error}"));
                let truncation = archive.truncation().unwrap_or_else(|| panic!("{case}"));
                let block = if left < readable {
                    TruncatedBlock::Unknown
                } else {
                    TruncatedBlock::Member(Vec::new())
                };
                assert_eq!(truncation.block, block, "{case}");
                assert_eq!(truncation.offset, header as u64, "{case}");
                assert_eq!(extract(&archive, lenient).unwrap(), expected[..1], "{case}");
            }
            // As for a plaintext header, a member known to be lost is an
            // error unless there is a handler.
            for archive in read_both(cut, &path, strict) {
                match archive {
                    Ok(archive) => {
                        assert!(left < readable, "{case}");
                        assert_eq!(extract(&archive, strict).unwrap(), expected[..1], "{case}");
                    }
                    Err(error) => {
                        assert!(left >= readable, "{case}");
                        assert_eq!(error.root_cause(), &Error::TooShort, "{case}");
                    }
                }
            }
            for result in read_both(cut, &path, ArchiveReadOptions::with_password(b"wrong")) {
                let error = result.expect_err(&case);
                assert_eq!(error.kind(), ErrorKind::BadPassword, "{case}: {error}");
            }
            assert!(failures.names().is_empty(), "{case}");
        }
    }
}

/// The first encrypted header proves the password, so without it whole an
/// archive never opens as a truncated one.
#[test]
#[cfg(feature = "encryption")]
fn an_archive_cut_in_its_first_encrypted_header_does_not_open() {
    let dir = scratch::case("salvage-cut-encrypted-first");
    let path = dir.join("cut.rar");
    for name in HEADER_ENCRYPTED {
        let bytes = std::fs::read(crate::fixtures::fixture(name)).unwrap();
        let options = ArchiveReadOptions::with_password(b"password");
        let archive = ArchiveReader::read_with_options(&bytes, options).unwrap();
        // RAR 1.5-4 encrypts from the first file header on, RAR 5 from the
        // main header, which follows a 46-byte signature and salt.
        let (first, end) = if name.starts_with("rar50") {
            (46, encrypted_header_starts(&bytes)[0])
        } else {
            (20, data_ranges(&archive)[0].start)
        };
        // Where each step of reading the header has just too little, and just enough.
        let whole = end - first;
        for left in [1, 6, 7, 23, 24, 31, 32, 40, whole - 1] {
            if left >= whole {
                continue;
            }
            let cut = first + left;
            let case = format!("{name} cut at {cut}");
            for password in [&b"password"[..], b"wrong"] {
                let options = ArchiveReadOptions::with_password(password);
                for options in [options, options.with_salvage(true)] {
                    for result in read_both(&bytes[..cut], &path, options) {
                        assert!(result.is_err(), "{case} salvage={}", options.salvage);
                    }
                }
            }
            let error = ArchiveReader::read(&bytes[..cut]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PasswordRequired, "{case}");
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn salvage_keeps_the_members_before_a_damaged_encrypted_header() {
    let dir = scratch::case("salvage-damaged-encrypted-header");
    let path = dir.join("damaged.rar");
    let expected = members();
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let whole = build_header_encrypted(version);
        let header = encrypted_header_starts(&whole)[2];
        let options = ArchiveReadOptions::with_password(b"password");
        // In the salt or IV, the first cipher block and the second.
        for at in [0, 20, 34] {
            let case = format!("{version:?} damaged at {at}");
            let mut bytes = whole.clone();
            bytes[header + at] ^= 0x10;
            for archive in read_both(&bytes, &path, options.with_salvage(true)) {
                let archive = archive.unwrap_or_else(|error| panic!("{case}: {error}"));
                let damage = archive.header_damage();
                // Damage in the first block makes the size and type random,
                // which now and then look like a header the file cuts short.
                let cut = archive.truncation().is_some_and(|cut| cut.started);
                assert!(damage.len() == 1 || (at < 32 && cut), "{case}: {damage:?}");
                if let Some(damage) = damage.first() {
                    assert_eq!(damage.offset, header as u64, "{case}");
                    assert!(
                        matches!(damage.kind, HeaderDamageKind::Unreadable { .. }),
                        "{case}: {damage:?}"
                    );
                }
                let salvage = options.with_salvage(true);
                assert_eq!(extract(&archive, salvage).unwrap(), expected[..2], "{case}");
            }
            if at >= 32 {
                for result in read_both(&bytes, &path, options) {
                    let error = result.expect_err(&case);
                    assert_eq!(error.kind(), ErrorKind::ChecksumMismatch, "{case}: {error}");
                }
            }
            for result in read_both(
                &bytes,
                &path,
                ArchiveReadOptions::with_password(b"wrong").with_salvage(true),
            ) {
                let error = result.expect_err(&case);
                assert_eq!(error.kind(), ErrorKind::BadPassword, "{case}: {error}");
            }
        }
    }
}

/// `members()` with m3's text in capitals added to m2, and m4's in capitals
/// as m3. The capitals' statistics differ enough that the LZ coder starts new
/// tables partway through m2.
fn rar29_members() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut members = members();
    let capitals = |index: usize| members[index].1.to_ascii_uppercase();
    let (three, four) = (capitals(3), capitals(4));
    members[2].1.extend_from_slice(&three);
    members[3].1 = four;
    members
}

/// A solid RAR 2.9 archive of `rar29_members()` written with `method`.
fn build_rar29(method: Rar29Method) -> Vec<u8> {
    let members = rar29_members();
    let entries: Vec<_> = members
        .iter()
        .map(|(name, data)| FileEntry {
            name,
            data,
            file_time: 0,
            file_attr: 0x20,
            host_os: 3,
            password: None,
            file_comment: None,
        })
        .collect();
    let mut features = FeatureSet::store_only();
    features.solid = true;
    let options = WriterOptions::new(ArchiveVersion::Rar29, features).with_method(method);
    write_compressed_archive(&entries, options).unwrap()
}

/// Moves member `index`'s declared unpacked size by `delta` and reseals its
/// header.
fn shift_declared_size(bytes: &mut [u8], index: usize, delta: i64) {
    let archive = match ArchiveReader::read(bytes).unwrap() {
        ParsedFile::Rar15To40(archive) => archive,
        ParsedFile::Rar50Plus(archive) => {
            let file = archive.files().nth(index).unwrap();
            return shift_rar50_declared_size(bytes, &file.block, delta);
        }
        _ => unreachable!("a RAR 1.5-5 archive"),
    };
    let file = archive.files().nth(index).unwrap();
    let header = file.block.offset..file.block.offset + usize::from(file.block.head_size);
    let size = u32::try_from(file.unp_size as i64 + delta).unwrap();
    bytes[header.start + 11..header.start + 15].copy_from_slice(&size.to_le_bytes());
    let crc = rars::crc32::crc32(&bytes[header.start + 2..header.end]) as u16;
    bytes[header.start..header.start + 2].copy_from_slice(&crc.to_le_bytes());
}

/// RAR 5 keeps the size as a variable-length number after the file flags.
/// The new size is written in as many bytes as the old one took.
fn shift_rar50_declared_size(bytes: &mut [u8], block: &rars::rar50::BlockHeader, delta: i64) {
    let mut at = block.header_range.start;
    read_vint(bytes, &mut at);
    let start = at;
    let size = read_vint(bytes, &mut at);
    let width = at - start;
    let mut size = u64::try_from(size as i64 + delta).unwrap();
    for (index, byte) in bytes[start..at].iter_mut().enumerate() {
        *byte = (size & 0x7f) as u8 | if index + 1 < width { 0x80 } else { 0 };
        size >>= 7;
    }
    assert_eq!(size, 0, "the new size needs more bytes");
    reseal_rar50(bytes, block);
}

/// Recomputes the header CRC of an edited RAR 5 block.
fn reseal_rar50(bytes: &mut [u8], block: &rars::rar50::BlockHeader) {
    let mut end = block.offset + 4;
    let header_size = read_vint(bytes, &mut end);
    let end = end + usize::try_from(header_size).unwrap();
    let crc = rars::crc32::crc32(&bytes[block.offset + 4..end]);
    bytes[block.offset..block.offset + 4].copy_from_slice(&crc.to_le_bytes());
}

/// Flips a bit of the CRC32 that the last part of `name` declares, which
/// leaves its data intact.
fn spoil_split_crc(volumes: &mut [Vec<u8>], name: &[u8]) {
    let last = volumes.iter_mut().rev().find_map(|bytes| {
        let ParsedFile::Rar50Plus(archive) = ArchiveReader::read(bytes).unwrap() else {
            unreachable!("a RAR 5 volume");
        };
        let file = archive.files().find(|file| file.name == name)?.clone();
        assert!(file.is_split_before(), "{name:?} is not split");
        Some((bytes, file))
    });
    let (bytes, file) = last.unwrap();
    let header = file.block.offset..file.block.data_range.start;
    let crc = file.data_crc32.unwrap().to_le_bytes();
    let at = bytes[header.clone()]
        .windows(4)
        .position(|window| window == crc)
        .unwrap();
    bytes[header.start + at] ^= 1;
    reseal_rar50(bytes, &file.block);
}

#[test]
fn a_failed_split_member_leaves_its_history_to_the_solid_members_after_it() {
    let expected = members();
    let mut volumes = Builder::new(ArchiveVersion::Rar50)
        .solid(true)
        .volume_size(Some(3000));
    for (name, data) in &expected {
        volumes
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
    }
    let mut volumes = volumes.build_volumes(None).unwrap();
    spoil_split_crc(&mut volumes, b"m1.txt");
    let volumes: Vec<ParsedFile> = volumes
        .into_iter()
        .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
        .collect();
    for (case, limit) in [("buffered", 1 << 20), ("streamed", 100)] {
        let failures = Failures::default();
        let handler = |member: &ArchiveMember, error: &Error| failures.handle(member, error);
        let options = ArchiveReadOptions::new()
            .with_max_rar50_buffered_member_bytes(limit)
            .with_member_error_handler(&handler);
        rars::test_volumes_with_options(&volumes, options).unwrap();
        assert_eq!(failures.names(), [b"m1.txt"], "{case}");
    }
}

/// Reads `archive`, whose member 2 has had its declared size moved by `delta`,
/// with a handler. A declared size short of the stream cuts member 2's output
/// there and fails it. A declared size past the end of the stream leaves the
/// stream to end member 2, which then passes, because its CRC matches. Either
/// way every other member is read whole.
fn check_shifted_member_two(
    case: &str,
    archive: &ParsedFile,
    expected: &[(Vec<u8>, Vec<u8>)],
    delta: i64,
) {
    let failed: &[&[u8]] = if delta < 0 { &[b"m2.txt"] } else { &[] };
    for read in ["test", "extract"] {
        let failures = Failures::default();
        let handler = |member: &ArchiveMember, error: &Error| failures.handle(member, error);
        let options = ArchiveReadOptions::new().with_member_error_handler(&handler);
        if read == "test" {
            let tested = test(archive, options).unwrap();
            for (name, _) in expected {
                assert!(tested.contains(name), "{case} {read}: {name:?} missing");
            }
        } else {
            let outputs = extract(archive, options).unwrap();
            for (name, data) in expected {
                let output = outputs.iter().find(|(seen, _)| seen == name);
                let output = output.unwrap_or_else(|| panic!("{case}: {name:?} missing"));
                let len = if name == b"m2.txt" && delta < 0 {
                    (data.len() as i64 + delta) as usize
                } else {
                    data.len()
                };
                assert_eq!(output.1, data[..len], "{case} {read}: {name:?}");
            }
        }
        assert_eq!(failures.names(), failed, "{case} {read}");
    }
}

/// Damage in a solid RAR 2.9 member can leave its stream decoding to more
/// bytes than it declares, or fewer. The next member starts from the tables,
/// PPMd model and window at the stream's end-of-file marker, as with unrar.
/// Editing the declared size gives the same mismatch without depending on
/// where a flipped byte lands.
#[test]
fn a_solid_rar29_member_that_ends_away_from_its_declared_size_leaves_the_next_in_step() {
    let expected = rar29_members();
    // Cut to a quarter, the stream runs on past the capitals' new tables.
    let len = expected[2].1.len() as i64;
    for method in [Rar29Method::Lz, Rar29Method::Ppmd] {
        let whole = build_rar29(method);
        for delta in [-1, -len * 3 / 4, 1, len / 2] {
            let mut bytes = whole.clone();
            shift_declared_size(&mut bytes, 2, delta);
            let archive = ArchiveReader::read_owned(bytes).unwrap();
            let case = format!("{method:?} declared size {delta:+}");
            check_shifted_member_two(&case, &archive, &expected, delta);
        }
    }
}

/// RAR 1.5 and 2.0 streams have no end-of-file marker: a member's stream ends
/// with its packed data. A member whose declared size is short of that is
/// decoded on to the end of its packed data, into the window only, so the next
/// solid member starts in step. RAR 2.9 does the same up to its marker.
#[test]
fn a_solid_member_whose_declared_size_is_wrong_leaves_the_rest_readable() {
    let expected = members();
    let len = expected[2].1.len() as i64;
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let whole = build(version, true);
        for delta in [-len / 2, -10, -1, 1, 10, len / 2] {
            let mut bytes = whole.clone();
            shift_declared_size(&mut bytes, 2, delta);
            let archive = ArchiveReader::read_owned(bytes).unwrap();
            let case = format!("{version:?} declared size {delta:+}");
            check_shifted_member_two(&case, &archive, &expected, delta);
        }
    }
}

/// The bits that pad a RAR 2.0 stream's last byte can read as symbols, which
/// a member that declares too large a size has room for.
#[test]
fn rar20_padding_is_not_decoded_for_a_declared_size_that_is_too_large() {
    for name in ["AUDIO.RAR", "AUTOREJ.RAR", "BIGLZ.RAR", "SOLID.RAR"] {
        let bytes = std::fs::read(fixture(format!("rar15_40/rar250/{name}"))).unwrap();
        let options = ArchiveReadOptions::new();
        let expected = extract(&ArchiveReader::read(&bytes).unwrap(), options).unwrap();
        let mut shifted = bytes;
        shift_declared_size(&mut shifted, 0, 100);
        let outputs = extract(&ArchiveReader::read(&shifted).unwrap(), options).unwrap();
        assert!(outputs == expected, "{name}");
    }
}

/// RAR 1.54 leaves noise in the bits after a member's last symbol, up to a
/// whole byte of it.
#[test]
fn rar154_members_read_whole_when_they_declare_too_large_a_size() {
    let bytes = std::fs::read(fixture("rar15_40/rar154/doc_154_best.rar")).unwrap();
    let options = ArchiveReadOptions::new();
    let expected = extract(&ArchiveReader::read(&bytes).unwrap(), options).unwrap();
    assert_eq!(expected.len(), 17);
    for index in 0..expected.len() {
        for delta in [1, 100] {
            let mut shifted = bytes.clone();
            shift_declared_size(&mut shifted, index, delta);
            let outputs = extract(&ArchiveReader::read(&shifted).unwrap(), options).unwrap();
            assert!(outputs == expected, "member {index} {delta:+}");
        }
    }
}

/// An encrypted RAR 2.0 stream is padded to whole cipher blocks of 16 bytes,
/// which can decode as many more symbols.
#[test]
#[cfg(feature = "encryption")]
fn an_encrypted_rar20_member_whose_declared_size_is_wrong_leaves_the_rest_readable() {
    let expected = members();
    let mut builder = Builder::new(ArchiveVersion::Rar20)
        .solid(true)
        .password(Some(b"password".to_vec()));
    for (name, data) in &expected {
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
    }
    let whole = builder.to_bytes().unwrap();
    for delta in [-3000, -10, -1, 1, 10, 3000] {
        for salvage in [false, true] {
            let mut bytes = whole.clone();
            shift_declared_size(&mut bytes, 2, delta);
            let archive = ArchiveReader::read_owned(bytes).unwrap();
            let failures = Failures::default();
            let handler = |member: &ArchiveMember, error: &Error| failures.handle(member, error);
            let options = ArchiveReadOptions::with_password(b"password")
                .with_salvage(salvage)
                .with_member_error_handler(&handler);
            let outputs = extract(&archive, options).unwrap();
            let failed: &[&[u8]] = if delta < 0 { &[b"m2.txt"] } else { &[] };
            assert_eq!(failures.names(), failed, "{delta:+} salvage={salvage}");
            for ((name, data), (seen, output)) in expected.iter().zip(&outputs) {
                assert_eq!(name, seen);
                let cut = if name == b"m2.txt" { delta.min(0) } else { 0 };
                let len = (data.len() as i64 + cut) as usize;
                assert!(
                    output == &data[..len],
                    "{delta:+} salvage={salvage} {name:?}"
                );
            }
        }
    }
}

/// Issue #488: a member whose stream ends before its declared size, but whose
/// checksum matches what it produced, passes. With strict sizes, as `rars
/// test` asks for, it is reported with what it decoded, and the members after
/// it, solid or not, still read.
#[test]
fn strict_sizes_report_a_member_whose_stream_ends_before_its_declared_size() {
    let expected = members();
    let len = expected[2].1.len() as u64;
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for solid in [false, true] {
            let mut bytes = build(version, solid);
            shift_declared_size(&mut bytes, 2, 10);
            let archive = ArchiveReader::read_owned(bytes).unwrap();
            let case = format!("{version:?} solid={solid}");
            for strict in [false, true] {
                let errors = Mutex::new(Vec::new());
                let handler = |member: &ArchiveMember, error: &Error| {
                    let error = error.root_cause().clone();
                    errors
                        .lock()
                        .unwrap()
                        .push((member.meta.name.clone(), error));
                    Ok(ExtractionErrorAction::Continue)
                };
                let options = ArchiveReadOptions::new()
                    .with_strict_member_sizes(strict)
                    .with_member_error_handler(&handler);
                let tested = test(&archive, options).unwrap();
                let errors = errors.into_inner().unwrap();
                if strict {
                    let ended_early = Error::MemberEndedEarly {
                        declared: len + 10,
                        decoded: len,
                    };
                    assert_eq!(errors, [(b"m2.txt".to_vec(), ended_early)], "{case}");
                } else {
                    assert_eq!(errors, [], "{case}");
                }
                for (name, _) in &expected {
                    if strict && name == b"m2.txt" {
                        continue;
                    }
                    assert!(tested.contains(name), "{case} strict={strict}: {name:?}");
                }
            }
            let outputs = extract(&archive, ArchiveReadOptions::new()).unwrap();
            assert_eq!(outputs, expected, "{case}");
        }
    }
}

/// Takes the CRC32 field out of RAR 5 member `index`'s header.
fn strip_rar50_crc(bytes: &mut Vec<u8>, index: usize) {
    let ParsedFile::Rar50Plus(archive) = ArchiveReader::read(bytes).unwrap() else {
        unreachable!("a RAR 5 archive");
    };
    let file = archive.files().nth(index).unwrap();
    let block = &file.block;
    let crc = file.data_crc32.unwrap().to_le_bytes();
    let at = bytes[block.header_range.clone()]
        .windows(4)
        .position(|window| window == crc)
        .unwrap();
    // Every header here is under 128 bytes, so its size is one byte.
    assert!(bytes[block.offset + 4] < 0x80);
    bytes[block.offset + 4] -= 4;
    bytes[block.header_range.start] &= !0x04;
    bytes.drain(block.header_range.start + at..block.header_range.start + at + 4);
    reseal_rar50(bytes, block);
}

/// Volume sets hold a member that ends early to the same rule as single archives.
#[test]
fn a_split_member_that_ends_before_its_declared_size_is_weighed_as_a_whole_one_is() {
    let expected = members();
    let (name, data) = &expected[0];
    let len = data.len() as u64;
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let rar50 = version == ArchiveVersion::Rar50;
        for checksum in [true, false] {
            if !checksum && !rar50 {
                continue;
            }
            let mut builder = Builder::new(version).volume_size(Some(1200));
            builder
                .add_bytes(name.clone(), data.clone(), None, None)
                .unwrap();
            let mut volumes = builder.build_volumes(None).unwrap();
            assert!(volumes.len() > 1, "{version:?}");
            for bytes in &mut volumes {
                shift_declared_size(bytes, 0, 10);
                if !checksum {
                    strip_rar50_crc(bytes, 0);
                }
            }
            let volumes: Vec<ParsedFile> = volumes
                .into_iter()
                .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
                .collect();
            for (strict, limit) in [(false, 1 << 20), (false, 100), (true, 1 << 20), (true, 100)] {
                let case = format!("{version:?} checksum={checksum} strict={strict} limit={limit}");
                let output = Arc::new(Mutex::new(Vec::new()));
                let options = ArchiveReadOptions::new()
                    .with_strict_member_sizes(strict)
                    .with_max_rar50_buffered_member_bytes(limit);
                let result = rars::extract_volumes_to_with_options(&volumes, options, |_| {
                    Ok(Box::new(SyncCapture(output.clone())) as Box<dyn Write>)
                });
                match (checksum, strict) {
                    (true, false) => result.unwrap(),
                    (true, true) => assert_eq!(
                        result.unwrap_err().root_cause(),
                        &Error::MemberEndedEarly {
                            declared: len + 10,
                            decoded: len,
                        },
                        "{case}"
                    ),
                    (false, _) => assert_eq!(
                        result.unwrap_err().root_cause(),
                        &short_in_one_archive(data),
                        "{case}"
                    ),
                }
                if checksum {
                    assert_eq!(&*output.lock().unwrap(), data, "{case}");
                }
            }
        }
    }
}

/// What a member that ends early without a checksum fails with in a single RAR 5 archive.
fn short_in_one_archive(data: &[u8]) -> Error {
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(b"m0.txt".to_vec(), data.to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    shift_declared_size(&mut bytes, 0, 10);
    strip_rar50_crc(&mut bytes, 0);
    let archive = ArchiveReader::read_owned(bytes).unwrap();
    archive.test(None).unwrap_err().root_cause().clone()
}

/// Six stored RAR 5 members, every other one encrypted with `other`.
#[cfg(feature = "encryption")]
fn two_passwords(volume_size: Option<usize>) -> Vec<ParsedFile> {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"mine".to_vec()))
        .volume_size(volume_size);
    for index in 0..6 {
        let name = format!("m{index}").into_bytes();
        builder
            .add_bytes(name.clone(), vec![index; 700], None, None)
            .unwrap();
        if index % 2 == 0 {
            builder
                .set_entry_encryption(&name, Some(b"other".to_vec()), None)
                .unwrap();
        }
    }
    let volumes = match volume_size {
        Some(_) => builder.build_volumes(None).unwrap(),
        None => vec![builder.to_bytes().unwrap()],
    };
    volumes
        .into_iter()
        .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
        .collect()
}

/// Issue #1193: the members a password doesn't open go to the handler, and
/// their error says whether it opens any.
#[test]
#[cfg(feature = "encryption")]
fn members_with_another_password_are_reported_one_by_one() {
    for (case, volumes) in [
        ("single", two_passwords(None)),
        ("set", two_passwords(Some(1500))),
    ] {
        assert_eq!(volumes.len() > 1, case == "set", "{case}");
        for threads in [1, 2, 8] {
            for (password, failed, error) in [
                (b"mine", [0, 2, 4].as_slice(), Error::WrongMemberPassword),
                (b"none", [0].as_slice(), Error::WrongPasswordOrCorruptData),
            ] {
                let case = format!("{case} threads={threads} password={password:?}");
                let failures = Mutex::new(Vec::new());
                let handler = |member: &ArchiveMember, error: &Error| {
                    failures
                        .lock()
                        .unwrap()
                        .push((member.meta.name.clone(), error.root_cause().clone()));
                    Ok(if error.ends_extraction() {
                        ExtractionErrorAction::Abort
                    } else {
                        ExtractionErrorAction::Continue
                    })
                };
                let options = ArchiveReadOptions::with_password(password)
                    .with_threads(threads)
                    .with_member_error_handler(&handler);
                let result = match volumes.as_slice() {
                    [archive] => archive.test_with_options(options),
                    volumes => rars::test_volumes_with_options(volumes, options),
                };
                assert_eq!(result.is_ok(), failed.len() > 1, "{case}");
                let expected: Vec<_> = failed
                    .iter()
                    .map(|index| (format!("m{index}").into_bytes(), error.clone()))
                    .collect();
                assert_eq!(failures.into_inner().unwrap(), expected, "{case}");
            }
        }
    }
}

/// Five encrypted legacy members of one size, with a byte of the `damaged` one flipped.
#[cfg(feature = "encryption")]
fn damaged_encrypted(builder: Builder, damaged: usize, volumes: bool) -> Vec<Vec<u8>> {
    let mut builder = builder.password(Some(b"right".to_vec()));
    // Noise, so that a solid archive's members stay the same size too.
    let mut state = 0x1234_5678u32;
    for index in 0..5 {
        let data = (0..4000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        builder
            .add_bytes(format!("m{index}").into_bytes(), data, None, None)
            .unwrap();
    }
    let mut parts = if volumes {
        builder.volume_size(Some(3000)).build_volumes(None).unwrap()
    } else {
        vec![builder.to_bytes().unwrap()]
    };
    // The headers are small beside the members, so this is inside the member's data.
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut at = total * (2 * damaged + 1) / 10;
    for part in &mut parts {
        if at < part.len() {
            part[at] ^= 1;
            break;
        }
        at -= part.len();
    }
    parts
}

/// Issue #1194: RAR 1.3-4 can't tell a damaged member from a wrong password,
/// so it counts as damage once the password has opened something.
#[test]
#[cfg(feature = "encryption")]
fn a_damaged_encrypted_legacy_member_is_passed_over_once_the_password_is_proven() {
    use ArchiveVersion::{Rar14, Rar20, Rar29};
    let run = |parts: &[Vec<u8>], password: &[u8], threads: usize| {
        let read = ArchiveReadOptions::with_password(password);
        let archives: Vec<_> = parts
            .iter()
            .map(|part| {
                // The headers may be encrypted, with the password the members have.
                let right = ArchiveReadOptions::with_password(b"right");
                ArchiveReader::read_owned_with_options(part.clone(), right).unwrap()
            })
            .collect();
        let failures = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, error: &Error| {
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                Some(member.meta.name.as_slice())
            );
            failures.lock().unwrap().push((
                String::from_utf8(member.meta.name.clone()).unwrap(),
                error.root_cause().clone(),
            ));
            Ok(if error.ends_extraction() {
                ExtractionErrorAction::Abort
            } else {
                ExtractionErrorAction::Continue
            })
        };
        let options = read
            .with_threads(threads)
            .with_member_error_handler(&handler);
        let result = match archives.as_slice() {
            [archive] => archive.test_with_options(options),
            archives => rars::test_volumes_with_options(archives, options),
        };
        (result, failures.into_inner().unwrap())
    };
    let named = |name: &str, error: Error| (name.to_string(), error);
    for version in [Rar14, Rar20, Rar29] {
        for (solid, volumes, headers) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, true, true),
        ] {
            // The RAR 1.4 writer puts one member in a set.
            if (headers && version != Rar29) || (volumes && version == Rar14) {
                continue;
            }
            let builder = || {
                Builder::new(version)
                    .store(!solid)
                    .solid(solid)
                    .header_encryption(headers)
            };
            for threads in [1, 2, 8] {
                let case = format!(
                    "{version:?} solid={solid} volumes={volumes} headers={headers} threads={threads}"
                );

                let parts = damaged_encrypted(builder(), 2, volumes);
                let (result, failures) = run(&parts, b"right", threads);
                result.unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(failures[0].0, "m2", "{case}");
                assert_ne!(failures[0].1.kind(), rars::ErrorKind::BadPassword, "{case}");
                if !volumes {
                    // A set can blame the damaged part's own checksum instead.
                    assert_eq!(failures[0].1, Error::CorruptEncryptedData, "{case}");
                }
                // Noise takes nothing from the solid members before it, except
                // the state RAR 1.4's adaptive coder carries.
                let lost: Vec<_> = if solid && version == Rar14 {
                    ["m3", "m4"]
                        .map(|name| named(name, Error::CorruptEncryptedData))
                        .into()
                } else {
                    Vec::new()
                };
                assert_eq!(failures[1..], lost, "{case}");

                let unproven = vec![named("m0", Error::WrongPasswordOrCorruptData)];
                if !volumes {
                    let parts = damaged_encrypted(builder(), 0, volumes);
                    let (result, failures) = run(&parts, b"right", threads);
                    if headers {
                        result.unwrap();
                        let damaged = vec![named("m0", Error::CorruptEncryptedData)];
                        assert_eq!(failures, damaged, "{case}");
                    } else {
                        assert_eq!(result.unwrap_err().kind(), rars::ErrorKind::BadPassword);
                        assert_eq!(failures, unproven, "{case}");
                    }
                }

                // Headers opened with another password prove nothing about this one.
                let (result, failures) = run(&parts, b"wrong", threads);
                assert_eq!(result.unwrap_err().kind(), rars::ErrorKind::BadPassword);
                assert_eq!(failures, unproven, "{case}");
            }
        }
    }
}
