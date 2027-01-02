#![cfg(feature = "write")]

use crate::extraction_links::{corrupt_checksum, edit_rar50, redirection_record};
use crate::reading;
use crate::rewriting::kept_settings;
use rars::{Archive, ArchiveVersion, Builder, EntrySource, ErrorKind, Result, RewriteMode};
#[cfg(feature = "encryption")]
use rars::{ReadCancellation, ReadOptions};

fn link_targets(archive: &Archive<'_>) -> Result<Vec<Option<Vec<u8>>>> {
    let members = archive.members()?.iter();
    members.map(|member| archive.read_link(member)).collect()
}

#[test]
fn unix_symlinks_round_trip_without_resolving_targets() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for stored in [false, true] {
            let mut builder = Builder::new(format).store(stored);
            builder
                .add_unix_symlink(
                    b"link".to_vec(),
                    b"../missing".to_vec(),
                    false,
                    Some(rars::Timestamp::from_unix_seconds(123)),
                    Some(0o750),
                )
                .unwrap();
            builder
                .set_file_comment(b"link", Some(b"note".to_vec()))
                .unwrap();
            builder
                .add_unix_symlink(
                    b"directory-link".to_vec(),
                    b"missing-dir".to_vec(),
                    true,
                    None,
                    None,
                )
                .unwrap();
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder.rename(b"link", b"renamed".to_vec()).unwrap();
            let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert!(archive.rewrite_preservation_issues().is_empty());
            let members = archive.members().unwrap();
            assert_eq!(
                members[0].unix_symlink().unwrap().target_name,
                b"../missing"
            );
            assert_eq!(members[0].meta.file_attr, 0o120750);
            assert_eq!(
                members[0].meta.modification_time(),
                Some(rars::Timestamp::from_unix_seconds(123))
            );
            assert_eq!(members[1].unix_symlink().unwrap().flags, 1);
            assert!(!members[1].meta.is_directory);
            assert_eq!(
                archive.read_link(&members[0]).unwrap().unwrap(),
                b"../missing"
            );
            assert_eq!(reading::read_at(&archive, 2).unwrap(), b"payload");
            assert_eq!(
                archive.member_comment(&members[0]).unwrap(),
                Some(b"note".to_vec())
            );
            assert_eq!(
                reading::read(&archive, b"file").unwrap().unwrap(),
                b"payload"
            );
        }
    }
}

#[test]
fn archive_redirection_retains_unix_symlink_attributes() {
    let mut seed = Builder::new(ArchiveVersion::Rar50).store(true);
    seed.add_unix_symlink(
        b"link".to_vec(),
        b"missing".to_vec(),
        false,
        Some(rars::Timestamp::from_unix_seconds(123)),
        Some(0o750),
    )
    .unwrap();
    let source = Archive::open(seed.to_bytes().unwrap()).unwrap();
    let member = &source.members().unwrap()[0];
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_archive_redirection(member).unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let link = &archive.members().unwrap()[0];
    assert_eq!(link.unix_symlink().unwrap().target_name, b"missing");
    assert_eq!(link.meta.host_os, Some(1));
    assert_eq!(link.meta.file_attr, 0o120750);
    assert_eq!(
        link.meta.modification_time(),
        Some(rars::Timestamp::from_unix_seconds(123))
    );
}

#[test]
fn unsupported_link_options_leave_entries_unchanged() {
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    for target in [b"".as_slice(), b"bad\0target", b"\xff"] {
        assert!(builder
            .add_unix_symlink(b"link".to_vec(), target.to_vec(), false, None, None)
            .is_err());
        assert!(builder.is_empty());
    }
    builder
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    assert!(builder.set_dos_attributes(b"link", 0x20).is_err());
    let mut volume = Builder::new(ArchiveVersion::Rar40).volume_size(Some(4096));
    assert!(volume
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .is_err());
    assert!(volume.is_empty());
    let mut legacy = Builder::new(ArchiveVersion::Rar15);
    assert!(legacy
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .is_err());
    assert!(legacy.is_empty());
}

#[test]
fn rar5_volume_sets_hold_links() {
    let mut seed = Builder::new(ArchiveVersion::Rar50).store(true);
    seed.add_unix_symlink(b"hard".to_vec(), b"file".to_vec(), false, None, None)
        .unwrap();
    let mut hard = Archive::open(seed.to_bytes().unwrap())
        .unwrap()
        .members()
        .unwrap()[0]
        .clone();
    hard.meta.file_attr = 0o100644;
    hard.meta.unpacked_size = 9000;
    if let rars::ArchiveMemberDetail::Rar50Plus {
        redirection: Some(link),
        ..
    } = &mut hard.detail
    {
        link.redirection_type = 4;
    }
    let locks: &[(Option<&[u8]>, bool)] = if cfg!(feature = "encryption") {
        &[
            (None, false),
            (Some(b"secret"), false),
            (Some(b"secret"), true),
        ]
    } else {
        &[(None, false)]
    };
    for &(password, encrypt_headers) in locks {
        let builder = || {
            Builder::new(ArchiveVersion::Rar50)
                .store(true)
                .volume_size(Some(4096))
                .password(password.map(<[u8]>::to_vec))
                .header_encryption(encrypt_headers)
                .blake2sp(true)
        };
        let mut links = builder();
        links
            .add_bytes(b"file".to_vec(), vec![b'x'; 9000], None, None)
            .unwrap();
        links
            .add_unix_symlink(
                b"soft".to_vec(),
                b"../elsewhere".to_vec(),
                false,
                None,
                None,
            )
            .unwrap();
        links.add_archive_redirection(&hard).unwrap();
        links
            .add_bytes(b"last".to_vec(), vec![b'y'; 5000], None, None)
            .unwrap();
        let volumes = links.build_volumes(None).unwrap();
        assert!(volumes.len() > 3);
        let mut found = Vec::new();
        let archive = Archive::open_with_options(volumes, reading::password(password)).unwrap();
        archive
            .extract_to(reading::with_links(
                |_| Ok(Box::new(std::io::sink())),
                |meta, link| {
                    found.push((meta.name.clone(), link.target().to_vec()));
                    Ok(())
                },
            ))
            .unwrap();
        assert_eq!(
            found,
            [
                (b"soft".to_vec(), b"../elsewhere".to_vec()),
                (b"hard".to_vec(), b"file".to_vec()),
            ]
        );
        for (name, size) in [(b"soft", 12), (b"hard", 9000)] {
            let link = archive.get(name).unwrap().unwrap();
            assert_eq!(link.meta.unpacked_size, size);
            assert_eq!(link.meta.packed_size, 0);
        }

        let mut dangling = builder();
        dangling.add_archive_redirection(&hard).unwrap();
        assert!(dangling.build_volumes(None).is_err());
    }
}

#[test]
fn preflight_rejects_unsupported_redirections_and_inconsistent_link_headers() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    let original = builder.to_bytes().unwrap();
    for damage in 0..6 {
        let mut bytes = original.clone();
        edit_rar50(&mut bytes, b"link", |file| {
            assert_eq!(file.extra, redirection_record(1, 0, b"target"));
            match damage {
                0 => file.extra = redirection_record(4, 0, b"target"),
                1 => file.extra = redirection_record(1, 2, b"target"),
                2 => file.host_os = 0,
                3 => file.attributes = 0o100644,
                4 => file.unpacked_size = 1,
                _ => file.file_flags |= 1,
            }
        });
        let archive = Archive::open(bytes).unwrap();
        assert!(archive.members().unwrap()[0].unix_symlink().is_none());
        assert!(!archive.rewrite_preservation_issues().is_empty());
    }
}

#[test]
fn zero_size_rar5_unix_link_header_preserves_its_target() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    edit_rar50(&mut bytes, b"link", |file| file.unpacked_size = 0);
    let source = Archive::open(bytes).unwrap();

    let member = &source.members().unwrap()[0];
    assert_eq!(member.unix_symlink().unwrap().target_name, b"target");
    assert!(source.rewrite_preservation_issues().is_empty());
    let mut rewritten = kept_settings(&source).unwrap();
    rewritten.add_archive_redirection(member).unwrap();
    let output = Archive::open(rewritten.to_bytes().unwrap()).unwrap();
    assert_eq!(
        output.members().unwrap()[0]
            .unix_symlink()
            .unwrap()
            .target_name,
        b"target"
    );
}

#[test]
#[cfg(feature = "encryption")]
fn links_survive_solid_and_encrypted_output_and_unix_byte_mapping() {
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .solid(solid)
            .password(Some(b"secret".to_vec()));
        let target = rars::filename::encode_rar50(b"native-\xff").into_owned();
        builder
            .add_unix_symlink(b"link".to_vec(), target.clone(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"file".to_vec(), b"payload".repeat(100), None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let member = &archive.members().unwrap()[0];
        assert_eq!(member.unix_symlink().unwrap().target_name, target);
        assert_eq!(member.meta.unpacked_size, 8);
        assert_eq!(
            reading::read_at(&archive.with(|options| options.password(b"secret")), 1).unwrap(),
            b"payload".repeat(100)
        );
    }
}

#[test]
fn retains_windows_links_and_file_copy_records() {
    let mut seed = Builder::new(ArchiveVersion::Rar50).store(true);
    seed.add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    let seed = Archive::open(seed.to_bytes().unwrap())
        .unwrap()
        .members()
        .unwrap()[0]
        .clone();
    for kind in [2, 3, 4, 5] {
        let mut member = seed.clone();
        member.meta.host_os = Some(0);
        member.meta.is_directory = kind == 3;
        member.meta.file_attr = match kind {
            2 => 0x400,
            3 => 0x410,
            _ => 0x20,
        };
        member.meta.unpacked_size = if kind >= 4 { 7 } else { 0 };
        if let rars::ArchiveMemberDetail::Rar50Plus {
            redirection: Some(link),
            ..
        } = &mut member.detail
        {
            link.redirection_type = kind;
            link.flags = u64::from(kind == 3);
        }
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"target".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder.add_archive_redirection(&member).unwrap();
        let bytes = builder.to_bytes().unwrap();
        let output = Archive::open(bytes.clone()).unwrap();
        assert!(
            output.rewrite_preservation_issues().is_empty(),
            "{kind}: {:?}",
            output.rewrite_preservation_issues()
        );
        let actual = &output.members().unwrap()[1];
        assert_eq!(
            actual.supported_redirection(),
            member.supported_redirection()
        );
        assert_eq!(actual.meta.unpacked_size, member.meta.unpacked_size);
        assert_eq!(actual.meta.file_attr, member.meta.file_attr);
        if kind >= 4 {
            let mut broken = bytes;
            edit_rar50(&mut broken, b"link", |file| {
                file.extra = redirection_record(kind, 0, b"missing");
            });
            let broken = Archive::open(broken).unwrap();
            assert!(
                broken
                    .rewrite_preservation_issues()
                    .iter()
                    .any(|issue| issue
                        .contains("missing, forward or inconsistent redirection target"))
            );
            builder.rename(b"target", b"renamed".to_vec()).unwrap();
            let output = Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                output.members().unwrap()[1]
                    .supported_redirection()
                    .unwrap()
                    .target_name,
                b"renamed"
            );
            builder.remove(b"renamed").unwrap();
            assert!(builder.to_bytes().is_err());
        }
    }
}

#[test]
fn link_setters_refuse_shapes_the_target_format_cannot_write() {
    for (volume, directory_target, target) in [
        (true, false, b"target".as_slice()),
        (false, true, b"target".as_slice()),
        (false, false, b"".as_slice()),
        (false, false, b"bad\0target".as_slice()),
    ] {
        let mut builder = Builder::new(ArchiveVersion::Rar20).volume_size(volume.then_some(1024));
        assert!(builder
            .add_unix_symlink(
                b"link".to_vec(),
                target.to_vec(),
                directory_target,
                None,
                None,
            )
            .is_err());
        assert!(builder.is_empty());
    }

    let mut seed = Builder::new(ArchiveVersion::Rar50).store(true);
    seed.add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    let archive = Archive::open(seed.to_bytes().unwrap()).unwrap();
    let member = &archive.members().unwrap()[0];
    let mut builder = Builder::new(ArchiveVersion::Rar20);
    assert!(builder.add_archive_redirection(member).is_err());
    assert!(builder.is_empty());
}

#[test]
#[cfg(feature = "encryption")]
fn legacy_link_payloads_are_decoded_with_integrity_and_password_checks() {
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar40] {
        let mut builder = Builder::new(format).password(Some(b"secret".to_vec()));
        builder
            .add_bytes(
                b"link".to_vec(),
                b"missing-\xff".to_vec(),
                None,
                Some(0o120750),
            )
            .unwrap();
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, Some(0o100644))
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert!(link_targets(&archive).is_err());
        let members = archive.members().unwrap();
        assert!(archive.read_link(&members[0]).is_err());
        let archive = archive.with(|options| options.password(b"secret"));
        assert_eq!(
            link_targets(&archive).unwrap(),
            [Some(b"missing-\xff".to_vec()), None]
        );
    }
}

#[test]
fn batch_link_targets_keep_member_order_and_raw_bytes() {
    for format in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        for solid in [false, true] {
            let mut builder = Builder::new(format).solid(solid);
            builder
                .add_directory(b"directory".to_vec(), None, None)
                .unwrap();
            builder
                .add_unix_symlink(
                    b"link1".to_vec(),
                    b"../raw-\xff".to_vec(),
                    false,
                    None,
                    None,
                )
                .unwrap();
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder
                .add_unix_symlink(b"link2".to_vec(), b"/absolute".to_vec(), false, None, None)
                .unwrap();
            let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                link_targets(&archive).unwrap(),
                vec![
                    None,
                    Some(b"../raw-\xff".to_vec()),
                    None,
                    Some(b"/absolute".to_vec())
                ]
            );
        }
    }
}

#[test]
fn rar15_writes_a_symlink_mode_as_an_ordinary_file() {
    let text = b"a solid chain with a link in the middle ".repeat(20);
    let members: [(&[u8], &[u8]); 4] = [
        (b"before", &text),
        (b"link", b"before"),
        (b"sourced link", &text),
        (b"after", &text),
    ];
    for solid in [false, true] {
        let write = |mode: Option<u32>| {
            let mut builder = Builder::new(ArchiveVersion::Rar15).solid(solid);
            for (name, data) in members {
                let mode = mode.filter(|_| name.ends_with(b"link"));
                if name == b"sourced link" {
                    builder.add_source(name.to_vec(), EntrySource::from_bytes(data), None, mode)
                } else {
                    builder.add_bytes(name.to_vec(), data.to_vec(), None, mode)
                }
                .unwrap();
            }
            builder.to_bytes().unwrap()
        };
        let linked = write(Some(0o120777));
        assert_eq!(linked, write(None), "solid={solid}");
        let archive = Archive::open(linked).unwrap();
        for (index, (_, data)) in members.into_iter().enumerate() {
            let read = reading::read_at(&archive, index).unwrap();
            assert_eq!(read, data, "solid={solid} member {index}");
        }
    }
}

#[test]
fn batch_link_targets_reject_invalid_targets_and_corrupt_dependencies() {
    for target in [b"".as_slice(), b"bad\0target"] {
        let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
        builder
            .add_bytes(b"link".to_vec(), target.to_vec(), None, Some(0o120777))
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let error = link_targets(&archive).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert_eq!(error.entry_context().unwrap().0, b"link");
    }
    // These ordinary data entries intentionally carry native Unix link modes,
    // exercising compressed solid links from existing archives too.
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar29).solid(solid);
        builder
            .add_bytes(b"first".to_vec(), b"prefix".repeat(100), None, None)
            .unwrap();
        builder
            .add_bytes(
                b"link1".to_vec(),
                b"target one".to_vec(),
                None,
                Some(0o120777),
            )
            .unwrap();
        builder
            .add_bytes(
                b"link2".to_vec(),
                b"target two".to_vec(),
                None,
                Some(0o120777),
            )
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        corrupt_checksum(&mut bytes, b"first");
        let archive = Archive::open(bytes).unwrap();
        let result = link_targets(&archive);
        if solid {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::ChecksumMismatch);
        } else {
            assert_eq!(
                result.unwrap(),
                vec![
                    None,
                    Some(b"target one".to_vec()),
                    Some(b"target two".to_vec())
                ]
            );
        }
    }
}

/// Extraction's own limit, so a small archive can't have a rewrite hold a huge target.
#[test]
fn legacy_link_targets_over_64_kib_are_refused_before_decoding() {
    for (size, accepted) in [(64 << 10, true), ((64 << 10) + 1, false)] {
        let mut builder = Builder::new(ArchiveVersion::Rar29);
        builder
            .add_bytes(b"link".to_vec(), vec![b'a'; size], None, Some(0o120777))
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        for result in [
            archive.read_link(&archive.members().unwrap()[0]).map(drop),
            archive
                .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
                .map(drop),
            archive.rewrite(RewriteMode::Recompress).map(drop),
        ] {
            match result {
                Ok(()) => assert!(accepted),
                Err(error) => {
                    assert!(!accepted, "{error}");
                    let shown = error.to_string();
                    assert!(shown.contains("target exceeds 64 KiB"), "{shown}");
                    assert_eq!(error.entry_context().unwrap().0, b"link");
                }
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn legacy_link_targets_apply_per_call_password_limits_and_cancellation() {
    let mut builder = Builder::new(ArchiveVersion::Rar40).password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"link".to_vec(), b"target".to_vec(), None, Some(0o120750))
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let link = &archive.members().unwrap()[0];
    let password = ReadOptions::new().password(b"secret");
    let limited = |limit| archive.with(|_| password.clone().max_member_output_bytes(limit));
    assert_eq!(
        limited(6).read_link(link).unwrap(),
        Some(b"target".to_vec())
    );
    assert_eq!(
        limited(5).read_link(link).unwrap_err().kind(),
        ErrorKind::ResourceLimit
    );
    let token = ReadCancellation::new();
    token.cancel();
    let cancelled = archive.with(|_| password.clone().cancellation(&token));
    assert_eq!(
        cancelled.read_link(link).unwrap_err().kind(),
        ErrorKind::Cancelled
    );
}
