#![cfg(feature = "write")]

use crate::reading;
#[cfg(feature = "encryption")]
use crate::rewriting::kept_settings;
use rars::{Archive, ArchiveVersion, Builder, ErrorKind, ReadCancellation, ReadOptions};

fn member_comments(archive: &Archive<'_>) -> rars::Result<Vec<Option<Vec<u8>>>> {
    let members = archive.members()?.iter();
    members
        .map(|member| archive.member_comment(member))
        .collect()
}

fn comment_encryption(archive: &Archive<'_>) -> Vec<bool> {
    let services = archive.as_rar50().unwrap().services();
    services
        .filter(|service| service.name == b"CMT")
        .map(|service| service.encrypted)
        .collect()
}

#[test]
#[cfg(feature = "recovery")]
fn recovery_service_does_not_change_rar5_member_comments() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(5));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .set_file_comment(b"file", Some(b"note".to_vec()))
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let rar50 = archive.as_rar50().unwrap();
    assert!(rar50.services().any(|service| service.name == b"RR"));
    assert_eq!(
        member_comments(&archive).unwrap(),
        vec![Some(b"note".to_vec())]
    );
    assert_eq!(comment_encryption(&archive), [false]);
}

#[test]
fn rar5_comment_before_first_file_belongs_to_archive() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .set_file_comment(b"file", Some(b"note".to_vec()))
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let rar50 = rars::rar50::Archive::parse(&bytes).unwrap();
    let rars::rar50::Block::File(file) = &rar50.blocks[1] else {
        panic!("the member comes first");
    };
    let rars::rar50::Block::Service(comment) = &rar50.blocks[2] else {
        panic!("its comment follows it");
    };
    let (file, comment) = (&file.block, &comment.block);
    bytes[file.offset..comment.data_range.end].rotate_left(comment.offset - file.offset);
    let archive = Archive::open(bytes).unwrap();

    assert_eq!(archive.comment().unwrap(), Some(b"note".to_vec()));
    assert_eq!(member_comments(&archive).unwrap(), vec![None]);
    assert_eq!(comment_encryption(&archive), [false]);
    assert!(archive.rewrite_preservation_issues().is_empty());
}

#[test]
fn comments_follow_renames_and_round_trip_through_supported_writers() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for stored in [true, false] {
            let mut builder = Builder::new(version).store(stored);
            builder
                .add_bytes(b"first".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder
                .add_bytes(b"second".to_vec(), vec![], None, None)
                .unwrap();
            builder
                .set_file_comment(b"first", Some(b"note\xff".to_vec()))
                .unwrap();
            builder.set_file_comment(b"second", Some(vec![])).unwrap();
            builder.rename(b"first", b"renamed".to_vec()).unwrap();
            let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                member_comments(&archive).unwrap(),
                vec![Some(b"note\xff".to_vec()), Some(vec![])],
                "{version:?}"
            );
            assert_eq!(
                reading::read(&archive, b"renamed").unwrap().unwrap(),
                b"payload"
            );
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_headers_reject_incompatible_embedded_comments() {
    for version in [ArchiveVersion::Rar30, ArchiveVersion::Rar40] {
        let mut builder = Builder::new(version)
            .password(Some(b"secret".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder
            .set_file_comment(b"file", Some(b"note".to_vec()))
            .unwrap();
        assert!(matches!(
            builder.to_bytes(),
            Err(rars::Error::UnsupportedWriterOption {
                option: rars::write_plan::WriterOption::FileComment,
                ..
            })
        ));
        builder.set_file_comment(b"file", None).unwrap();
        let builder = builder.header_encryption(false).password(None);
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(member_comments(&archive).unwrap(), vec![None]);
        assert_eq!(
            reading::read(&archive, b"file").unwrap().unwrap(),
            b"payload"
        );
    }
}

#[test]
fn volume_output_refuses_comments_even_when_configured_after_the_comment() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder
            .set_file_comment(b"file", Some(b"note".to_vec()))
            .unwrap();
        let mut builder = builder.volume_size(Some(4096));
        assert!(matches!(
            builder.build_volumes(None),
            Err(rars::Error::UnsupportedWriterOption {
                option: rars::write_plan::WriterOption::FileComment,
                ..
            })
        ));
        assert!(builder.set_file_comment(b"file", Some(vec![])).is_err());
        builder.set_file_comment(b"file", None).unwrap();
        assert!(!builder.build_volumes(None).unwrap().is_empty());
    }
}

#[test]
#[cfg(feature = "encryption")]
fn rar5_file_comments_follow_output_encryption_and_can_be_removed() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .set_file_comment(b"file", Some(b"private note".to_vec()))
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        member_comments(&archive).unwrap_err().kind(),
        ErrorKind::PasswordRequired
    );
    assert_eq!(
        member_comments(&archive.with(|options| options.password(b"secret"))).unwrap(),
        [Some(b"private note".to_vec())]
    );
    builder.set_file_comment(b"file", Some(vec![])).unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        member_comments(&archive.with(|options| options.password(b"secret"))).unwrap(),
        [Some(vec![])]
    );
    builder.set_file_comment(b"file", None).unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(member_comments(&archive).unwrap(), vec![None]);
}

#[test]
fn preflight_accepts_attached_comments_but_rejects_duplicates_and_read_checks_integrity() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .comment(Some(b"archive".to_vec()));
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .set_file_comment(b"dir", Some(b"directory".to_vec()))
        .unwrap();
    builder
        .add_bytes(b"file".to_vec(), vec![], None, None)
        .unwrap();
    builder
        .set_file_comment(b"file", Some(b"file note".to_vec()))
        .unwrap();
    let bytes = builder.to_bytes().unwrap();
    let archive = Archive::open(bytes.clone()).unwrap();
    assert!(archive.rewrite_preservation_issues().is_empty());
    assert_eq!(
        member_comments(&archive).unwrap(),
        [Some(b"directory".to_vec()), Some(b"file note".to_vec())]
    );
    let services = archive.as_rar50().unwrap().services();
    let comment = services.last().unwrap().block.clone();

    let mut damaged = bytes.clone();
    damaged[comment.data_range.start] ^= 1;
    let damaged = Archive::open(damaged).unwrap();
    assert_eq!(
        damaged
            .member_comment(&damaged.members().unwrap()[1])
            .unwrap_err()
            .kind(),
        ErrorKind::ChecksumMismatch
    );

    let mut doubled = bytes;
    let copy = doubled[comment.offset..comment.data_range.end].to_vec();
    doubled.splice(comment.offset..comment.offset, copy);
    let doubled = Archive::open(doubled).unwrap();
    assert!(!doubled.rewrite_preservation_issues().is_empty());
    assert!(member_comments(&doubled).is_err());
    assert!(doubled
        .member_comment(&doubled.members().unwrap()[1])
        .is_err());
}

#[test]
#[cfg(feature = "encryption")]
fn legacy_archive_comment_encryption_is_independent_of_member_passwords() {
    for encrypted_headers in [false, true] {
        let password = b"secret";
        let mut builder = Builder::new(ArchiveVersion::Rar40)
            .password(Some(password.to_vec()))
            .header_encryption(encrypted_headers)
            .comment(Some(b"private comment".to_vec()))
            .archive_comment_password(Some(password.to_vec()));
        builder
            .add_bytes(b"plain".to_vec(), b"public".to_vec(), None, None)
            .unwrap();
        builder.set_entry_encryption(b"plain", None, None).unwrap();
        let source = Archive::open_with_options(
            builder.to_bytes().unwrap(),
            rars::ReadOptions::new().password(password),
        )
        .unwrap();
        assert_eq!(source.comment().unwrap(), Some(b"private comment".to_vec()));
        assert!(!source.members().unwrap()[0].meta.is_encrypted);
        assert!(source.rewrite_preservation_issues().is_empty());
        let mut editor = kept_settings(&source)
            .unwrap()
            .comment(source.comment().unwrap());
        editor
            .add_bytes(b"renamed".to_vec(), b"public".to_vec(), None, None)
            .unwrap();
        editor.set_entry_encryption(b"renamed", None, None).unwrap();
        let output = Archive::open_with_options(
            editor.to_bytes().unwrap(),
            rars::ReadOptions::new().password(password),
        )
        .unwrap();
        assert_eq!(output.comment().unwrap(), Some(b"private comment".to_vec()));
        assert!(output.with(|_| ReadOptions::new()).comment().is_err());
        assert!(!output.members().unwrap()[0].meta.is_encrypted);
        let archive = output.as_rar15_40().unwrap();
        assert_eq!(archive.main.has_encrypted_headers(), encrypted_headers);
        assert!(archive
            .new_subs()
            .find(|sub| sub.file.name != b"RARS")
            .unwrap()
            .file
            .is_encrypted());
    }
}

#[test]
fn member_comment_reads_apply_output_limits_and_cancellation() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let mut builder = Builder::new(version);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder
            .set_file_comment(b"file", Some(b"member note".to_vec()))
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let member = &archive.members().unwrap()[0];
        for limit in [
            ReadOptions::new().max_member_output_bytes(11),
            ReadOptions::new().max_total_output_bytes(11),
        ] {
            assert_eq!(
                archive.with(|_| limit).member_comment(member).unwrap(),
                Some(b"member note".to_vec()),
                "{version:?}"
            );
        }
        for limit in [
            ReadOptions::new().max_member_output_bytes(10),
            ReadOptions::new().max_total_output_bytes(10),
        ] {
            assert_eq!(
                archive
                    .with(|_| limit)
                    .member_comment(member)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceLimit,
                "{version:?}"
            );
        }
        let token = ReadCancellation::new();
        token.cancel();
        assert_eq!(
            archive
                .with(|options| options.cancellation(&token))
                .member_comment(member)
                .unwrap_err()
                .kind(),
            ErrorKind::Cancelled,
            "{version:?}"
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_headers_encrypt_member_comments() {
    const COMMENT: &[u8] = b"a comment that names what is in the member";
    let secret = Some(b"secret".as_slice());
    let contains_comment =
        |bytes: &[u8]| bytes.windows(COMMENT.len()).any(|window| window == COMMENT);
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let build = |header_encryption: bool, data_password: Option<&[u8]>| {
            let mut builder = Builder::new(version)
                .password(secret.map(Vec::from))
                .header_encryption(header_encryption);
            builder.add_directory(b"dir".to_vec(), None, None).unwrap();
            builder
                .add_bytes(b"file".to_vec(), b"payload ".repeat(500), None, None)
                .unwrap();
            for name in [b"dir".as_slice(), b"file"] {
                builder
                    .set_file_comment(name, Some(COMMENT.to_vec()))
                    .unwrap();
                builder
                    .set_entry_encryption(name, data_password.map(Vec::from), None)
                    .unwrap();
            }
            builder.to_bytes().unwrap()
        };
        for data_password in [None, secret] {
            // The comment is stored, so its text is also its packed bytes.
            assert!(contains_comment(&build(false, data_password)));

            let bytes = build(true, data_password);
            let check = |bytes: Vec<u8>| {
                assert!(!contains_comment(&bytes), "{version:?}");
                assert_eq!(
                    Archive::open(bytes.clone()).unwrap_err().kind(),
                    ErrorKind::PasswordRequired
                );
                let archive =
                    Archive::open_with_options(bytes, ReadOptions::new().password(b"secret"))
                        .unwrap();
                assert_eq!(comment_encryption(&archive), [true, true]);
                assert_eq!(
                    member_comments(&archive).unwrap(),
                    [Some(COMMENT.to_vec()), Some(COMMENT.to_vec())]
                );
                assert_eq!(
                    archive.members().unwrap()[1].meta.is_encrypted,
                    data_password.is_some()
                );
                archive
            };
            let archive = check(bytes);
            let rewrite = archive.rewrite(rars::RewriteMode::Recompress).unwrap();
            check(rewrite.to_bytes().unwrap());
        }
    }
}
