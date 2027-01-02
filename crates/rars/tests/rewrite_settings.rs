#![cfg(feature = "write")]

use crate::reading;
use crate::rewriting::kept_settings;
use rars::{Archive, ArchiveVersion, Builder};

#[test]
fn preserving_builder_accepts_native_unix_directories() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_directory(b"directory".to_vec(), None, Some(0o750))
            .unwrap();
        let source = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{version:?}: {:?}",
            source.rewrite_preservation_issues()
        );

        let mut preserving = kept_settings(&source).unwrap();
        preserving
            .add_directory(b"renamed".to_vec(), None, Some(0o750))
            .unwrap();
        let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
        assert!(output.rewrite_preservation_issues().is_empty());
        let directory = &output.members().unwrap()[0];
        assert!(directory.meta.is_directory);
        assert_eq!(directory.meta.attr_source(), rars::AttrSource::Unix);
        assert_eq!(directory.meta.file_attr & 0o170777, 0o040750);
    }
}

#[test]
fn preserving_builder_refuses_unix_device_entries() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"device".to_vec(), Vec::new(), None, Some(0o020600))
            .unwrap();
        let source = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let member = &source.members().unwrap()[0];
        assert_eq!(member.meta.attr_source(), rars::AttrSource::Unix);
        assert!(!member.meta.is_directory);
        assert!(
            source
                .rewrite_preservation_issues()
                .iter()
                .any(|issue| issue.contains("special entry type or directory contents")),
            "{version:?}: attr={:o}, issues={:?}",
            member.meta.file_attr,
            source.rewrite_preservation_issues()
        );
        assert!(kept_settings(&source).is_err());
    }
}

fn reseal_rar50_header(header: &mut [u8]) {
    let crc = rars::crc32::crc32(&header[4..]);
    header[..4].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn preserving_builder_refuses_directory_flag_with_unix_device_mode() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_directory(b"directory".to_vec(), None, Some(0o750))
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let parsed = rars::rar50::Archive::parse(&bytes).unwrap();
    let header = &parsed.files().next().unwrap().block;
    let (start, end) = (header.offset, header.data_range.start);
    // Attributes 0o040750, as 0o020600 in as many bytes.
    let at = bytes[start..end]
        .windows(3)
        .position(|part| part == [0xe8, 0x83, 0x01]);
    let at = start + at.unwrap();
    bytes[at..at + 3].copy_from_slice(&[0x80, 0xc3, 0x00]);
    reseal_rar50_header(&mut bytes[start..end]);

    let source = Archive::open(bytes).unwrap();
    let meta = &source.members().unwrap()[0].meta;
    assert_eq!(meta.file_attr, 0o020600);
    assert!(meta.is_directory);
    assert_eq!(meta.attr_source(), rars::AttrSource::Unix);
    assert!(source
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("special entry type or directory contents")));
    assert!(kept_settings(&source).is_err());
}

#[test]
fn preserving_builder_accepts_rar13_family_and_rar7_sources() {
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar70,
    ] {
        let mut builder = Builder::new(version).store(false);
        builder
            .add_bytes(
                b"source".to_vec(),
                b"payload payload payload".repeat(8),
                None,
                None,
            )
            .unwrap();
        let source = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{version:?}: {:?}",
            source.rewrite_preservation_issues()
        );
        let mut preserving = kept_settings(&source).unwrap();
        preserving
            .add_bytes(
                b"source".to_vec(),
                b"payload payload payload".repeat(8),
                None,
                None,
            )
            .unwrap();
        preserving
            .add_bytes(b"added".to_vec(), b"new payload".to_vec(), None, None)
            .unwrap();
        let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
        assert!(output.rewrite_preservation_issues().is_empty());
        assert_eq!(
            reading::read_at(&output, 0).unwrap(),
            b"payload payload payload".repeat(8)
        );
        assert_eq!(reading::read_at(&output, 1).unwrap(), b"new payload");
    }
}

#[test]
fn preserving_builder_keeps_rar20_unpacker_26() {
    let payload = b"older RAR 2.x payload ".repeat(64);
    let mut builder = Builder::new(ArchiveVersion::Rar20).store(true);
    builder
        .add_bytes(b"source".to_vec(), payload.clone(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let original = rars::rar15_40::Archive::parse(&bytes).unwrap();
    let file = original.files().next().unwrap();
    let start = file.block.offset;
    let end = start + usize::from(file.block.head_size);
    bytes[start + 24] = 26;
    let crc = (rars::crc32::crc32(&bytes[start + 2..end]) as u16).to_le_bytes();
    bytes[start..start + 2].copy_from_slice(&crc);

    let source = Archive::open(bytes).unwrap();
    assert!(source.rewrite_preservation_issues().is_empty());
    assert_eq!(reading::read_at(&source, 0).unwrap(), payload);
    let mut preserving = kept_settings(&source).unwrap();
    preserving
        .add_bytes(b"source".to_vec(), payload.clone(), None, None)
        .unwrap();
    let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
    let archive = output.as_rar15_40().unwrap();
    assert_eq!(archive.files().next().unwrap().unp_ver, 26);
    assert_eq!(reading::read_at(&output, 0).unwrap(), payload);
}

#[cfg(feature = "encryption")]
#[test]
fn rar29_comment_and_header_encryption_rewrite_as_rar29() {
    for header_encryption in [false, true] {
        let password = header_encryption.then(|| b"secret".to_vec());
        let mut builder = Builder::new(ArchiveVersion::Rar29)
            .store(true)
            .password(password.clone())
            .header_encryption(header_encryption)
            .comment(Some(b"archive note".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let source = Archive::open_with_options(
            builder.to_bytes().unwrap(),
            reading::password(password.as_deref()),
        )
        .unwrap();
        assert!(source.rewrite_preservation_issues().is_empty());

        let mut preserving = kept_settings(&source)
            .unwrap()
            .comment(Some(b"archive note".to_vec()));
        assert_eq!(
            preserving.format(),
            ArchiveVersion::Rar29,
            "hp={header_encryption}"
        );
        preserving
            .add_bytes(b"added".to_vec(), b"more".to_vec(), None, None)
            .unwrap();
        let output = Archive::open_with_options(
            preserving.to_bytes().unwrap(),
            reading::password(password.as_deref()),
        )
        .unwrap();
        let raw = output.as_rar15_40().unwrap();
        let Some(rars::rar15_40::Block::NewSub(cmt)) = raw.blocks.first() else {
            panic!(
                "hp={header_encryption}: CMT must lead, found {:?}",
                raw.blocks.first()
            );
        };
        assert_eq!(cmt.file.name, b"CMT");
        assert_eq!(cmt.file.salt.is_some(), header_encryption);
        assert_eq!(output.comment().unwrap(), Some(b"archive note".to_vec()));
        assert_eq!(reading::read(&output, b"added").unwrap().unwrap(), b"more");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn preserving_builder_requires_password_for_encrypted_legacy_archive_comment() {
    let mut builder = Builder::new(ArchiveVersion::Rar30)
        .store(true)
        .comment(Some(b"private note".to_vec()))
        .archive_comment_password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let source = Archive::open(builder.to_bytes().unwrap()).unwrap();
    assert!(source.rewrite_preservation_issues().is_empty());
    assert!(matches!(
        kept_settings(&source),
        Err(rars::Error::NeedPassword)
    ));

    let mut preserving = kept_settings(&source.with(|options| options.password(b"secret")))
        .unwrap()
        .store(true)
        .comment(Some(b"private note".to_vec()));
    preserving
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    preserving
        .set_entry_encryption(b"file", None, None)
        .unwrap();
    let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
    assert!(matches!(output.comment(), Err(rars::Error::NeedPassword)));
    assert_eq!(
        output
            .with(|options| options.password(b"secret"))
            .comment()
            .unwrap(),
        Some(b"private note".to_vec())
    );
    assert_eq!(
        reading::read(&output, b"file").unwrap().unwrap(),
        b"payload"
    );
}

#[test]
fn preserving_builder_keeps_rar7_compression_version() {
    use rars::{rar50, EntrySource, FeatureSet};

    let payload = b"RAR7 compression payload ".repeat(256);
    let entry = rar50::ArchiveEntry::new(
        b"source".to_vec(),
        EntrySource::from_bytes(std::sync::Arc::<[u8]>::from(payload.clone())),
    );
    let bytes = rar50::Rar50Writer::new(
        rar50::WriterOptions::new(ArchiveVersion::Rar70, FeatureSet::default())
            .with_dictionary_size(192 * 1024),
    )
    .entry(entry)
    .finish()
    .unwrap();
    let source = Archive::open(bytes).unwrap();
    let archive = source.as_rar50().unwrap();
    assert_eq!(archive.files().next().unwrap().compression_info & 0x3f, 1);
    let mut preserving = kept_settings(&source).unwrap();
    assert_eq!(preserving.format(), ArchiveVersion::Rar70);
    preserving
        .add_bytes(b"source".to_vec(), payload.clone(), None, None)
        .unwrap();
    let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
    let archive = output.as_rar50().unwrap();
    assert_eq!(archive.files().next().unwrap().compression_info & 0x3f, 1);
    assert_eq!(reading::read_at(&output, 0).unwrap(), payload);
}

#[test]
#[cfg(feature = "encryption")]
fn preserving_builder_requires_password_for_encrypted_legacy_members() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(version)
            .store(true)
            .password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"encrypted".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let source = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{version:?}"
        );
        assert!(matches!(
            kept_settings(&source),
            Err(rars::Error::NeedPassword)
        ));
        assert!(matches!(
            kept_settings(&source.with(|options| options.password(b""))),
            Err(rars::Error::NeedPassword)
        ));
        let mut preserving =
            kept_settings(&source.with(|options| options.password(b"secret"))).unwrap();
        preserving
            .add_bytes(b"encrypted".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
        assert_eq!(
            reading::read_at(&output.with(|options| options.password(b"secret")), 0).unwrap(),
            b"payload",
            "{version:?}"
        );
    }
}

#[test]
fn preserving_builder_refuses_an_sfx_prefix_it_cannot_preserve() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let mut prefixed = b"MZ-stub".to_vec();
    prefixed.extend(builder.to_bytes().unwrap());
    let source = Archive::open(prefixed).unwrap();
    assert!(source
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue == "SFX executable prefix"));
    assert!(matches!(
        kept_settings(&source),
        Err(rars::Error::InvalidArgument(
            "archive has unsupported preservation settings"
        ))
    ));
}

#[test]
fn legacy_rewrite_helpers_leave_regular_files_without_link_or_modern_metadata() {
    let mut builder = Builder::new(ArchiveVersion::Rar14).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let member = &archive.members().unwrap()[0];
    assert_eq!(archive.member_comment(member).unwrap(), None);
    assert_eq!(archive.read_link(member).unwrap(), None);
    assert_eq!(member.times().unwrap().created, None);
    assert!(member.unix_symlink().is_none());
}

#[test]
fn link_target_scan_skips_corrupt_regular_payloads_in_every_family() {
    const PAYLOAD: &[u8] = b"a distinct stored payload for the link scan";
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_directory(b"directory".to_vec(), None, None)
            .unwrap();
        builder
            .add_bytes(b"file".to_vec(), PAYLOAD.to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let offset = bytes
            .windows(PAYLOAD.len())
            .position(|window| window == PAYLOAD)
            .unwrap();
        bytes[offset] ^= 1;
        let archive = Archive::open(bytes).unwrap();
        assert!(reading::read_at(&archive, 1).is_err(), "{version:?}");
        for member in archive.members().unwrap() {
            assert_eq!(archive.read_link(member).unwrap(), None);
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn preserving_builder_retains_encrypted_rar5_archive_comment_settings() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .comment(Some(b"private comment".to_vec()))
        .archive_comment_password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    assert!(archive.rewrite_preservation_issues().is_empty());
    assert!(matches!(
        kept_settings(&archive),
        Err(rars::Error::NeedPassword)
    ));
    let mut preserving = kept_settings(&archive.with(|options| options.password(b"secret")))
        .unwrap()
        .comment(Some(b"private comment".to_vec()));
    preserving
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let output = Archive::open(preserving.to_bytes().unwrap()).unwrap();
    assert!(matches!(output.comment(), Err(rars::Error::NeedPassword)));
    assert_eq!(
        output
            .with(|options| options.password(b"secret"))
            .comment()
            .unwrap(),
        Some(b"private comment".to_vec())
    );
}

#[test]
fn preservation_preflight_refuses_volume_layout() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(512));
    builder
        .add_bytes(b"file".to_vec(), vec![42; 1024], None, None)
        .unwrap();
    let parts = builder.build_volumes(None).unwrap();
    assert!(parts.len() > 1);
    let first = Archive::open(parts[0].clone()).unwrap();
    assert!(first
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("volume layout")));
    assert!(kept_settings(&first).is_err());
}

#[test]
#[cfg(feature = "encryption")]
fn mixed_data_and_comment_encryption_are_independent() {
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .solid(solid)
            .password(Some(b"secret".to_vec()));
        for name in [b"plain".as_slice(), b"encrypted"] {
            builder
                .add_bytes(name.to_vec(), b"payload".repeat(100), None, None)
                .unwrap();
            builder
                .set_file_comment(name, Some(b"comment".to_vec()))
                .unwrap();
        }
        builder
            .set_entry_encryption(b"plain", None, Some(b"secret".to_vec()))
            .unwrap();
        builder
            .set_entry_encryption(b"encrypted", Some(b"secret".to_vec()), None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let members = archive.members().unwrap();
        assert!(!members[0].meta.is_encrypted);
        assert!(members[1].meta.is_encrypted);
        assert!(matches!(
            archive.member_comment(&members[0]),
            Err(rars::Error::NeedPassword)
        ));
        let comment = archive.member_comment(&members[1]).unwrap();
        assert_eq!(comment.as_deref(), Some(&b"comment"[..]));
        assert!(archive.rewrite_preservation_issues().is_empty());
        assert!(kept_settings(&archive).is_err());
        let unlocked = archive.with(|options| options.password(b"secret"));
        assert!(kept_settings(&unlocked).is_ok());
        assert_eq!(
            reading::read_at(&unlocked, 1).unwrap(),
            b"payload".repeat(100)
        );
        for member in members {
            let comment = unlocked.member_comment(member).unwrap();
            assert_eq!(comment.as_deref(), Some(&b"comment"[..]));
        }
    }
}

#[test]
#[cfg(feature = "recovery")]
fn metadata_lock_indexes_and_recovery_are_retained_and_regenerated() {
    use rars::rar50::{
        ArchiveEntry, ArchiveMetadataEntry, MainExtraRecord, Rar50Writer, WriterOptions,
    };
    let bytes = Rar50Writer::new(WriterOptions::new(
        ArchiveVersion::Rar50,
        rars::FeatureSet::store_only(),
    ))
    .entries([ArchiveEntry::new(
        b"file".to_vec(),
        rars::EntrySource::from_bytes(b"payload".as_slice()),
    )
    .with_attributes(0x20)])
    .archive_metadata(Some(ArchiveMetadataEntry {
        name: Some(b"original.rar"),
        creation_time: Some(123),
    }))
    .finish()
    .unwrap();
    let seed = Archive::open(bytes).unwrap();
    let metadata = seed
        .as_rar50()
        .unwrap()
        .main
        .extras
        .iter()
        .find_map(|extra| match extra {
            MainExtraRecord::ArchiveMetadata(value) => Some(value.clone()),
            _ => None,
        })
        .unwrap();
    for flags in [3, 7, 15] {
        let mut metadata = metadata.clone();
        metadata.flags = flags;
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .recovery_percent(Some(5))
            .archive_metadata(Some(metadata.clone()), true, true)
            .unwrap();
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let source = Archive::open(bytes.clone()).unwrap();
        assert!(
            source.rewrite_preservation_issues().is_empty(),
            "{:?}",
            source.rewrite_preservation_issues()
        );
        if flags == 3 {
            let header = &source.as_rar50().unwrap().main.block;
            let header = &mut bytes[header.offset..header.data_range.start];
            let at = header.windows(2).position(|part| part == [2, flags as u8]);
            header[at.unwrap() + 1] |= 0x40;
            reseal_rar50_header(header);
            let invalid = Archive::open(bytes).unwrap();
            assert!(invalid
                .rewrite_preservation_issues()
                .iter()
                .any(|issue| issue.contains("unsupported archive metadata")));
        }
        let mut rewritten = kept_settings(&source).unwrap();
        rewritten
            .add_bytes(b"renamed".to_vec(), b"new payload".to_vec(), None, None)
            .unwrap();
        let output = Archive::open(rewritten.to_bytes().unwrap()).unwrap();
        assert!(
            output.rewrite_preservation_issues().is_empty(),
            "{:?}",
            output.rewrite_preservation_issues()
        );
        let output = output.as_rar50().unwrap();
        assert!(output.main.is_locked());
        assert!(output.main.has_recovery_record());
        assert!(output.main.extras.iter().any(
            |extra| matches!(extra, MainExtraRecord::ArchiveMetadata(value) if value == &metadata)
        ));
        assert!(output.blocks.iter().any(
            |block| matches!(block, rars::rar50::Block::Service(service) if service.name == b"QO")
        ));
    }
}
