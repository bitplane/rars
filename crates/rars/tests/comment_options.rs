#![cfg(feature = "write")]

use crate::reading;
#[cfg(feature = "encryption")]
use crate::rewriting::kept_settings;
use crate::vint::{read_vint, vint};
use rars::rar50::Block;
use rars::{Archive, ArchiveVersion, Builder, ErrorKind, Input, ReadCancellation, ReadOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

const FORMATS: [ArchiveVersion; 9] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar30,
    ArchiveVersion::Rar40,
    ArchiveVersion::Rar50,
    ArchiveVersion::Rar70,
];

#[test]
#[cfg(feature = "encryption")]
fn a_comment_password_needs_a_comment_and_a_format_that_encrypts_one() {
    for format in FORMATS {
        let takes_one = !matches!(
            format,
            ArchiveVersion::Rar13
                | ArchiveVersion::Rar14
                | ArchiveVersion::Rar15
                | ArchiveVersion::Rar20
                | ArchiveVersion::Rar29
        );
        for (comment, password, volume_size, accepted) in [
            (Some("comment"), "secret", None, takes_one),
            (None, "secret", None, false),
            (Some("comment"), "", None, false),
            (Some("comment"), "secret", Some(4096), false),
            (None, "secret", Some(4096), false),
        ] {
            let mut builder = Builder::new(format)
                .store(true)
                .comment(comment.map(Into::into))
                .archive_comment_password(Some(password.into()))
                .volume_size(volume_size);
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            let result = match volume_size {
                Some(_) => builder.build_volumes(None).map(drop),
                None => builder.to_bytes().map(drop),
            };
            let label = format!("{format:?} {comment:?} {password:?} {volume_size:?}");
            match result {
                Ok(()) => assert!(accepted, "{label}"),
                Err(error) => {
                    assert!(!accepted, "{label}: {error}");
                    assert_eq!(error.kind(), ErrorKind::InvalidArgument, "{label}: {error}");
                    assert!(
                        error.to_string().contains("archive comment password"),
                        "{label}: {error}"
                    );
                }
            }
        }
    }
}

fn bytes(format: ArchiveVersion, comment: Option<&[u8]>, encrypted: bool) -> Vec<u8> {
    let mut builder = Builder::new(format).comment(comment.map(Vec::from));
    if encrypted {
        builder = builder.archive_comment_password(Some(b"secret".to_vec()));
    }
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder.to_bytes().unwrap()
}

fn edit_header(bytes: &mut [u8], offset: usize, edit: impl FnOnce(&mut [u8])) {
    let mut start = offset + 4;
    let size = read_vint(bytes, &mut start);
    let end = start + usize::try_from(size).unwrap();
    edit(&mut bytes[start..end]);
    let crc = rars::crc32::crc32(&bytes[offset + 4..end]);
    bytes[offset..offset + 4].copy_from_slice(&crc.to_le_bytes());
}

fn member_to_service(bytes: &mut [u8]) {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    let mut blocks = archive.as_rar50().unwrap().blocks.iter();
    let offset = blocks.find_map(|block| match block {
        Block::File(file) => Some(file.block.offset),
        _ => None,
    });
    edit_header(bytes, offset.unwrap(), |header| header[0] = 3);
}

/// Where the archive comment's data lies in a CMT service, and whether it is encrypted.
#[cfg(feature = "encryption")]
fn comment_service(archive: &Archive<'_>) -> (std::ops::Range<usize>, bool) {
    if let Some(archive) = archive.as_rar15_40() {
        archive
            .new_subs()
            .find(|sub| sub.kind == rars::rar15_40::NewSubKind::ArchiveComment)
            .map(|sub| (sub.file.packed_range.clone(), sub.file.is_encrypted()))
    } else {
        archive
            .as_rar50()
            .and_then(|archive| archive.services().find(|service| service.name == b"CMT"))
            .map(|service| (service.block.data_range.clone(), service.encrypted))
    }
    .expect("the archive has a CMT service")
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_headers_encrypt_the_archive_comment() {
    const COMMENT: &[u8] = b"a comment that names what is in the archive";
    let password = Some(b"secret".as_slice());
    let contains =
        |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).any(|window| window == part);
    let read = |bytes: &[u8]| {
        Archive::open_with_options(bytes.to_vec(), ReadOptions::new().password(&b"secret"[..]))
            .unwrap()
    };
    for format in [
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let plain = bytes(format, Some(COMMENT), false);
        let (range, encrypted) = comment_service(&read(&plain));
        assert!(!encrypted, "{format:?}");
        let packed = &plain[range];
        let check = |bytes: &[u8], label: &str| {
            assert!(!contains(bytes, COMMENT), "{format:?} {label}");
            assert!(!contains(bytes, packed), "{format:?} {label}");
            let archive = read(bytes);
            assert!(comment_service(&archive).1, "{format:?} {label}");
            assert_eq!(
                archive.comment().unwrap().as_deref(),
                Some(COMMENT),
                "{format:?} {label}"
            );
            assert_eq!(
                Archive::open(bytes.to_vec()).unwrap_err().kind(),
                ErrorKind::PasswordRequired,
                "{format:?} {label}"
            );
            archive.test_comment().unwrap();
            archive
        };
        for (label, store, members_encrypted) in [
            ("stored", true, true),
            ("compressed", false, true),
            ("plain members", false, false),
        ] {
            let mut builder = Builder::new(format)
                .store(store)
                .password(password.map(Vec::from))
                .header_encryption(true)
                .comment(Some(COMMENT.to_vec()));
            builder
                .add_bytes(b"file".to_vec(), b"payload ".repeat(500), None, None)
                .unwrap();
            if !members_encrypted {
                builder.set_entry_encryption(b"file", None, None).unwrap();
            }
            let archive = check(&builder.to_bytes().unwrap(), label);

            let mut kept = kept_settings(&archive).unwrap();
            kept.add_bytes(b"other".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            let kept = kept.comment(archive.comment().unwrap());
            check(&kept.to_bytes().unwrap(), &format!("{label}, rewritten"));
        }

        if format.family() == rars::ArchiveFamily::Rar15To40 {
            for store in [true, false] {
                let mut builder = Builder::new(format)
                    .store(store)
                    .password(password.map(Vec::from))
                    .header_encryption(true)
                    .comment(Some(COMMENT.to_vec()))
                    .volume_size(Some(1024));
                builder
                    .add_bytes(
                        b"file".to_vec(),
                        crate::data::xorshift(4000, 0x9e37_79b9),
                        None,
                        None,
                    )
                    .unwrap();
                let volumes = builder.build_volumes(None).unwrap();
                assert!(volumes.len() > 1);
                check(&volumes[0], "volumes");
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_comment_password_wins_over_the_header_password() {
    for format in [ArchiveVersion::Rar30, ArchiveVersion::Rar40] {
        let mut builder = Builder::new(format)
            .password(Some(b"headers".to_vec()))
            .header_encryption(true)
            .comment(Some(b"comment".to_vec()))
            .archive_comment_password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let archive = Archive::open_with_options(
            builder.to_bytes().unwrap(),
            ReadOptions::new().password(&b"headers"[..]),
        )
        .unwrap();
        assert_eq!(
            archive
                .with(|options| options.password(&b"secret"[..]))
                .comment()
                .unwrap()
                .as_deref(),
            Some(b"comment".as_slice())
        );
        assert!(
            archive
                .with(|options| options.password(&b"headers"[..]))
                .comment()
                .is_err(),
            "{format:?}"
        );
    }
}

fn assert_limits(archive: &Archive<'_>, expected: &[u8], password: Option<&[u8]>) {
    let defaults = reading::password(password);
    assert_eq!(
        archive
            .with(|_| defaults.clone())
            .comment()
            .unwrap()
            .as_deref(),
        Some(expected)
    );
    for total in [false, true] {
        let mut options = defaults.clone();
        if total {
            options = options.max_total_output_bytes(Some(expected.len() as u64));
        } else {
            options = options.max_member_output_bytes(Some(expected.len() as u64));
        }
        for _ in 0..2 {
            assert_eq!(
                archive
                    .with(|_| options.clone())
                    .comment()
                    .unwrap()
                    .as_deref(),
                Some(expected)
            );
        }
        if !expected.is_empty() {
            if total {
                options = options.max_total_output_bytes(Some(expected.len() as u64 - 1));
            } else {
                options = options.max_member_output_bytes(Some(expected.len() as u64 - 1));
            }
            assert_eq!(
                archive
                    .with(|_| options.clone())
                    .comment()
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceLimit
            );
        }
    }
    let token = ReadCancellation::new();
    token.cancel();
    assert_eq!(
        archive
            .with(|_| defaults.clone().cancellation(&token))
            .comment()
            .unwrap_err()
            .kind(),
        ErrorKind::Cancelled
    );
    assert_eq!(
        archive
            .with(|_| defaults.clone())
            .comment()
            .unwrap()
            .as_deref(),
        Some(expected)
    );
}

#[test]
fn comment_limits_cover_all_versions_empty_comments_and_fresh_budgets() {
    for format in FORMATS {
        for comment in [b"archive comment\n".as_slice(), b""] {
            let archive = Archive::open(bytes(format, Some(comment), false)).unwrap();
            assert_limits(&archive, comment, None);
        }
        let archive = Archive::open(bytes(format, None, false)).unwrap();
        let options = ReadOptions::new().max_member_output_bytes(0);
        assert_eq!(archive.with(|_| options.clone()).comment().unwrap(), None);
        let token = ReadCancellation::new();
        token.cancel();
        assert_eq!(
            archive
                .with(|_| options.clone().cancellation(&token))
                .comment()
                .unwrap_err()
                .kind(),
            ErrorKind::Cancelled
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_comment_admission_precedes_password_work() {
    for format in [
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let archive = Archive::open(bytes(format, Some(b"encrypted comment"), true)).unwrap();
        assert_eq!(
            archive.comment().unwrap_err().kind(),
            ErrorKind::PasswordRequired
        );
        assert_eq!(
            archive
                .with(|_| ReadOptions::new().max_member_output_bytes(0))
                .comment()
                .unwrap_err()
                .kind(),
            ErrorKind::ResourceLimit
        );
        assert_limits(&archive, b"encrypted comment", Some(b"secret"));
    }
}

#[test]
fn historical_comment_fixtures_keep_their_contents_under_limits() {
    for data in [
        include_bytes!("fixtures/rar13/COMMENT.RAR").as_slice(),
        include_bytes!("fixtures/rar15_40/rar202/comment_nopsw.rar"),
        include_bytes!("fixtures/rar15_40/rar300/with_comment_rar300.rar"),
        include_bytes!("fixtures/rar50/with_comment.rar"),
    ] {
        let archive = Archive::open(data.to_vec()).unwrap();
        let expected = archive
            .comment()
            .unwrap()
            .expect("fixture has archive comment");
        assert!(!expected.is_empty());
        assert_limits(&archive, &expected, None);
    }
}

#[test]
fn modern_comments_apply_dictionary_and_buffering_policy() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for encrypted in [false, true] {
            if encrypted && !cfg!(feature = "encryption") {
                continue;
            }
            let comment = b"repeatable text\n".repeat(100);
            let stored = Archive::open(bytes(format, Some(&comment), encrypted)).unwrap();
            let password = encrypted.then_some(b"secret".as_slice());
            let defaults = reading::password(password);
            assert_eq!(
                stored
                    .with(|_| defaults.clone().max_rar50_dictionary_bytes(0))
                    .comment()
                    .unwrap(),
                Some(comment.clone())
            );
            // The writer emits stored comments. Exercise the shared compressed
            // service payload representation using a normally encoded member.
            let mut builder = Builder::new(format).password(password.map(Vec::from));
            builder
                .add_bytes(b"CMT".to_vec(), comment.clone(), None, None)
                .unwrap();
            let mut compressed = builder.to_bytes().unwrap();
            member_to_service(&mut compressed);
            let archive = Archive::open(compressed).unwrap();
            let raw = archive.as_rar50().unwrap();
            let mut services = raw.services();
            assert!(services.any(|service| service.name == b"CMT" && !service.is_stored()));
            assert_limits(&archive, &comment, password);
            assert_eq!(
                archive
                    .with(|_| defaults.clone().max_rar50_dictionary_bytes(0))
                    .comment()
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceLimit
            );
            assert_eq!(
                archive
                    .with(|_| defaults.clone().max_rar50_dictionary_bytes(u64::MAX))
                    .comment()
                    .unwrap(),
                Some(comment.clone())
            );
            let options = defaults
                .clone()
                .max_rar50_buffered_member_bytes(0)
                .max_member_output_bytes(comment.len() as u64);
            assert_eq!(
                archive.with(|_| options.clone()).comment().unwrap(),
                Some(comment)
            );
        }
    }
}

fn cmt<'a>(archive: &'a Archive<'_>) -> &'a rars::rar50::FileHeader {
    let mut services = archive.as_rar50().unwrap().services();
    services.find(|service| service.name == b"CMT").unwrap()
}

fn pad_comment(bytes: &mut Vec<u8>, padding: usize) {
    let archive = Archive::open(bytes.clone()).unwrap();
    let block = &cmt(&archive).block;
    let (offset, data) = (block.offset, block.data_range.clone());
    let mut at = offset + 4;
    read_vint(bytes, &mut at);
    let start = at;
    read_vint(bytes, &mut at);
    let flags = read_vint(bytes, &mut at);
    if flags & 1 != 0 {
        read_vint(bytes, &mut at);
    }
    let size_at = at;
    read_vint(bytes, &mut at);

    bytes.resize(bytes.len() + padding, 0);
    // Encrypted data comes in blocks of 16 bytes.
    let size = (bytes.len() - data.start) / 16 * 16;
    bytes.truncate(data.start + size);
    let header = [
        &bytes[start..size_at],
        &vint(size as u64),
        &bytes[at..data.start],
    ]
    .concat();
    let body = [vint(header.len() as u64), header].concat();
    let crc = rars::crc32::crc32(&body).to_le_bytes();
    bytes.splice(offset..data.start, [&crc[..], &body].concat());
}

#[test]
fn packed_data_past_the_end_of_a_modern_comment_is_not_held() {
    let comment = b"repeatable text\n".repeat(100);
    for store in [false, true] {
        for password in [None, Some(b"secret".to_vec())] {
            if password.is_some() && !cfg!(feature = "encryption") {
                continue;
            }
            let mut builder = Builder::new(ArchiveVersion::Rar50)
                .store(store)
                .password(password.clone());
            builder
                .add_bytes(b"CMT".to_vec(), comment.clone(), None, None)
                .unwrap();
            let mut bytes = builder.to_bytes().unwrap();
            member_to_service(&mut bytes);
            pad_comment(&mut bytes, 17 << 20);
            let archive = Archive::open(bytes).unwrap();
            assert!(cmt(&archive).block.data_range.len() > 16 << 20);
            let options = reading::password(password.as_deref());
            let read = archive
                .with(|_| options.max_reader_workspace_bytes(8 << 20))
                .comment();
            if store && password.is_none() {
                assert_eq!(read.unwrap_err().kind(), ErrorKind::InvalidArchive);
            } else {
                assert_eq!(read.unwrap(), Some(comment.clone()));
            }
        }
    }
}

#[test]
fn unknown_size_modern_comments_reject_limits_before_decoding() {
    let mut data = bytes(ArchiveVersion::Rar50, Some(b"unknown-size comment"), false);
    let archive = Archive::open(data.clone()).unwrap();
    let comment = cmt(&archive);
    edit_header(&mut data, comment.block.offset, |header| {
        let mut at = 1;
        let flags = read_vint(header, &mut at);
        for size in [1, 2] {
            if flags & size != 0 {
                read_vint(header, &mut at);
            }
        }
        header[at] |= 0x8;
    });
    let archive = Archive::open(data).unwrap();
    assert_eq!(cmt(&archive).known_unpacked_size(), None);
    assert_eq!(archive.comment().unwrap().unwrap(), b"unknown-size comment");
    let error = archive
        .with(|_| ReadOptions::new().max_member_output_bytes(100))
        .comment()
        .unwrap_err();
    assert!(matches!(
        error.root_cause(),
        rars::Error::UnsupportedFeature {
            feature: "output-limited decoding of an unknown-size comment",
            ..
        }
    ));
}

struct ObservedReader {
    data: Cursor<Vec<u8>>,
    armed: Arc<AtomicBool>,
    reads: Arc<AtomicUsize>,
    cancellation: Option<ReadCancellation>,
}
impl Read for ObservedReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.armed.load(Ordering::Relaxed) {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if let Some(token) = &self.cancellation {
                token.cancel();
            }
        }
        self.data.read(output)
    }
}
impl Seek for ObservedReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.data.seek(from)
    }
}

#[test]
fn admission_precedes_source_reads_and_cancellation_survives_decoder_adapters() {
    for format in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar50,
    ] {
        let token = ReadCancellation::new();
        let armed = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicUsize::new(0));
        let archive = Archive::open(Input::reader(ObservedReader {
            data: Cursor::new(bytes(format, Some(b"comment"), false)),
            armed: armed.clone(),
            reads: reads.clone(),
            cancellation: Some(token.clone()),
        }))
        .unwrap();
        armed.store(true, Ordering::Relaxed);
        assert_eq!(
            archive
                .with(|_| ReadOptions::new().max_total_output_bytes(0))
                .comment()
                .unwrap_err()
                .kind(),
            ErrorKind::ResourceLimit
        );
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        assert_eq!(
            archive
                .with(|_| ReadOptions::new().cancellation(&token))
                .comment()
                .unwrap_err()
                .kind(),
            ErrorKind::Cancelled
        );
        assert!(reads.load(Ordering::Relaxed) > 0);
    }
}

#[test]
fn unpacked_rar13_comment_uses_the_same_output_policy() {
    let comment = b"plain legacy comment";
    // The writer chooses packed comments.
    let mut data = b"RE~^".to_vec();
    data.extend_from_slice(&(9 + comment.len() as u16).to_le_bytes());
    data.push(0x82);
    data.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    data.extend_from_slice(comment);
    let plain = bytes(ArchiveVersion::Rar13, None, false);
    let main_size = usize::from(u16::from_le_bytes([plain[4], plain[5]]));
    data.extend_from_slice(&plain[main_size..]);
    let archive = Archive::open(data).unwrap();
    assert!(!archive.as_rar13().unwrap().main.has_packed_comment());
    assert_limits(&archive, comment, None);
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use crate::scratch;

#[test]
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn filtered_comment_uses_bounded_scratch_and_cleans_up() {
    use rars::rar50::{ArchiveEntry, Rar50Writer, WriterOptions};
    use rars::{EntrySource, FeatureSet, FilterKind, FilterPolicy, Rar50Scratch};
    let comment: Vec<u8> = [0xe8, 1, 0, 0, 0, 0xe9, 3, 0, 0, 0].repeat(1000);
    let mut data = Rar50Writer::new(WriterOptions::new(
        ArchiveVersion::Rar50,
        FeatureSet::store_only(),
    ))
    .entries([ArchiveEntry::new(
        b"CMT".to_vec(),
        EntrySource::from_bytes(Arc::<[u8]>::from(comment.clone())),
    )])
    .filter_policy(FilterPolicy::explicit(FilterKind::E8E9))
    .finish()
    .unwrap();
    member_to_service(&mut data);
    let archive = Archive::open(data).unwrap();
    let options = ReadOptions::new()
        .max_rar50_buffered_member_bytes(0)
        .max_total_output_bytes(comment.len() as u64);
    assert_eq!(
        archive.with(|_| options.clone()).comment().unwrap(),
        Some(comment.clone())
    );
    let dir = scratch::case("comment-scratch");
    let policy = Rar50Scratch::new(&*dir, 100_000).with_filter_memory_limit(64 * 1024);
    assert_eq!(
        archive
            .with(|_| options.clone().rar50_scratch(policy.clone()))
            .comment()
            .unwrap(),
        Some(comment)
    );
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
    let refused = Rar50Scratch::new(&*dir, 1);
    assert_eq!(
        archive
            .with(|_| options.clone().rar50_scratch(refused.clone()))
            .comment()
            .unwrap_err()
            .kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
}
