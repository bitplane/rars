#![cfg(feature = "write")]

use crate::scratch;

use rars::{entry_relative_path, ArchiveReader, ArchiveVersion, Builder, EntrySource};
use std::fs;

#[test]
fn empty_rar50_builder_writes_a_readable_archive() {
    let archive =
        ArchiveReader::read_owned(Builder::new(ArchiveVersion::Rar50).to_bytes().unwrap()).unwrap();
    assert_eq!(archive.members().count(), 0);
}

#[test]
fn empty_legacy_builder_refuses_single_archive_output() {
    assert_eq!(
        Builder::new(ArchiveVersion::Rar29).to_bytes().unwrap_err(),
        rars::Error::InvalidArgument("archive builder has no entries")
    );
}

#[test]
fn legacy_volume_builder_carries_directories_and_refuses_symlinks() {
    let mut directory = Builder::new(ArchiveVersion::Rar29);
    directory
        .add_directory(b"dir".to_vec(), None, Some(0o755))
        .unwrap();
    directory
        .add_bytes(b"dir/file".to_vec(), vec![7; 300], None, Some(0o644))
        .unwrap();
    let volumes = directory
        .store(true)
        .volume_size(Some(256))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() > 1);
    let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
    let kinds: Vec<_> = first
        .members()
        .map(|member| (member.meta.name_bytes().to_vec(), member.meta.is_directory))
        .collect();
    assert_eq!(
        kinds,
        [(b"dir".to_vec(), true), (b"dir/file".to_vec(), false)]
    );

    let mut rar13 = Builder::new(ArchiveVersion::Rar14);
    rar13.add_directory(b"dir".to_vec(), None, None).unwrap();
    assert_eq!(
        rar13.volume_size(Some(64)).build_volumes(None).unwrap_err(),
        rars::Error::InvalidArgument("RAR 1.3 volume sets hold one regular file")
    );

    let mut symlink = Builder::new(ArchiveVersion::Rar29);
    symlink
        .add_unix_symlink(b"link".to_vec(), b"target".to_vec(), false, None, None)
        .unwrap();
    assert_eq!(
        symlink
            .volume_size(Some(64))
            .build_volumes(None)
            .unwrap_err(),
        rars::Error::InvalidArgument("legacy symbolic links are unsupported in volume output")
    );
}

#[test]
fn legacy_volumes_accept_regular_unix_mode_files() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(version).store(true).volume_size(Some(512));
        builder
            .add_bytes(b"file".to_vec(), vec![42; 2048], None, Some(0o100640))
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1, "{version:?}");
        let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
        let member = first.members().next().unwrap();
        assert_eq!(member.meta.attr_source(), rars::AttrSource::Unix);
        assert_eq!(member.meta.file_attr & 0o170777, 0o100640);
    }
}

#[test]
fn single_output_rejects_volume_metadata_before_opening_a_source() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .archive_metadata(None, true, false)
        .unwrap()
        .volume_size(Some(64));
    builder
        .add_source(
            b"file".to_vec(),
            EntrySource::from_opener(1, || panic!("single-output refusal opened source")),
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        builder.to_bytes().unwrap_err(),
        rars::Error::InvalidArgument("archive lock flag is not supported in volume output")
    );
}

#[test]
fn path_output_reports_missing_parent_without_creating_an_archive() {
    let root = scratch::case("builder-missing-parent");
    let destination = root.join("missing").join("archive.rar");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    assert_eq!(
        builder
            .write_to_path(&destination, None)
            .unwrap_err()
            .kind(),
        rars::ErrorKind::Io
    );
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn volume_builder_refuses_quick_open_before_source_io() {
    let source = || EntrySource::from_opener(1, || panic!("volume setting opened source"));
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .archive_metadata(None, false, true)
        .unwrap()
        .volume_size(Some(64));
    builder
        .add_source(b"file".to_vec(), source(), None, None)
        .unwrap();
    assert_eq!(
        builder.build_volumes(None).unwrap_err(),
        rars::Error::UnsupportedWriterOption {
            target: ArchiveVersion::Rar50,
            option: rars::WriterOption::Feature(rars::Feature::QuickOpen),
            because: None,
        }
    );
}

#[test]
fn legacy_entry_paths_keep_relative_components_and_reject_escape() {
    assert_eq!(
        entry_relative_path(b"folder\\subdir/file.txt").unwrap(),
        std::path::Path::new("folder/subdir/file.txt")
    );
    assert_eq!(
        entry_relative_path(b"./file.txt").unwrap(),
        std::path::Path::new("file.txt")
    );
    for name in [
        b"../escape".as_slice(),
        b"/absolute",
        b"folder/../../escape",
        b"",
        b".",
    ] {
        assert!(entry_relative_path(name).is_err(), "{name:?}");
    }
}

#[cfg(unix)]
#[test]
fn legacy_entry_paths_preserve_non_utf8_bytes_on_unix() {
    use std::os::unix::ffi::OsStrExt;

    let path = entry_relative_path(b"folder/\xff.bin").unwrap();
    assert_eq!(path.as_os_str().as_bytes(), b"folder/\xff.bin");
}

#[test]
fn resource_aware_byte_output_matches_the_standard_builder_path() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let expected = builder.to_bytes().unwrap();
        let actual = builder
            .to_bytes_with_resources(&rars::WriterResources::default(), None)
            .unwrap();
        assert_eq!(actual, expected, "{version:?}");
        let archive = ArchiveReader::read_owned(actual).unwrap();
        assert_eq!(
            archive.read_member(b"file", None).unwrap().unwrap(),
            b"payload"
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn header_encryption_uses_a_shared_entry_password_without_a_builder_default() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .header_encryption(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption(b"file", Some(b"secret".to_vec()), None)
        .unwrap();
    let archive = ArchiveReader::read_owned_with_options(
        builder.to_bytes().unwrap(),
        rars::ArchiveReadOptions::with_password(b"secret"),
    )
    .unwrap();
    assert_eq!(
        archive
            .read_member(b"file", Some(b"secret"))
            .unwrap()
            .unwrap(),
        b"payload"
    );
}

/// The headers take the archive's password, never a member's, in a volume set
/// as in a single archive.
#[test]
#[cfg(feature = "encryption")]
fn encrypted_headers_take_the_archive_password() {
    let write = |volume_size, member_password: Option<&[u8]>| {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .password(Some(b"pw".to_vec()))
            .header_encryption(true)
            .volume_size(volume_size);
        builder
            .add_bytes(b"file".to_vec(), vec![7; 3000], None, None)
            .unwrap();
        builder
            .set_entry_encryption(b"file", member_password.map(<[u8]>::to_vec), None)
            .unwrap();
        match volume_size {
            Some(_) => builder.build_volumes(None),
            None => builder.to_bytes().map(|bytes| vec![bytes]),
        }
    };
    for volume_size in [None, Some(1024)] {
        assert_eq!(
            write(volume_size, Some(b"xx")).unwrap_err(),
            rars::Error::InvalidArgument("RAR 5 header-encrypted writer needs one shared password"),
            "{volume_size:?}"
        );
        for (member_password, encrypted) in [(None, false), (Some(b"pw".as_slice()), true)] {
            let parts = write(volume_size, member_password).unwrap();
            assert_eq!(parts.len() > 1, volume_size.is_some());
            for part in &parts {
                assert_eq!(
                    ArchiveReader::read(part).unwrap_err().kind(),
                    rars::ErrorKind::PasswordRequired
                );
                let archive = ArchiveReader::read_with_options(
                    part,
                    rars::ArchiveReadOptions::with_password(b"pw"),
                )
                .unwrap();
                assert!(
                    archive
                        .members()
                        .all(|member| member.meta.is_encrypted == encrypted),
                    "{volume_size:?}"
                );
            }
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn missing_header_password_fails_before_reading_a_source() {
    for format in [
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let mut builder = Builder::new(format).store(true).header_encryption(true);
        builder
            .add_source(
                b"file".to_vec(),
                EntrySource::from_opener(7, || panic!("password error must precede source I/O")),
                None,
                None,
            )
            .unwrap();
        assert_eq!(builder.to_bytes().unwrap_err(), rars::Error::NeedPassword);
        let mut output = Vec::new();
        assert_eq!(
            builder
                .write_to(&mut output, &rars::WriterResources::default(), None)
                .unwrap_err(),
            rars::Error::NeedPassword
        );
        assert!(output.is_empty());
        assert_eq!(
            builder
                .volume_size(Some(1024))
                .build_volumes(None)
                .unwrap_err(),
            rars::Error::NeedPassword
        );
    }
}

/// A caller matching on the error can name the option whatever the format.
#[test]
fn every_format_refuses_an_archive_option_by_name() {
    use rars::{Feature, PlanShape, WriterOption};

    for format in ArchiveVersion::ALL {
        for volume_size in [None, Some(1024)] {
            let shape = PlanShape::new().volumes(volume_size.is_some());
            for option in [
                WriterOption::Feature(Feature::QuickOpen),
                WriterOption::Feature(Feature::Blake2sp),
                WriterOption::ArchiveMetadata,
                WriterOption::ArchiveComment,
            ] {
                let builder = Builder::new(format).store(true).volume_size(volume_size);
                let mut builder = match option {
                    WriterOption::Feature(Feature::QuickOpen) => builder.quick_open(true),
                    WriterOption::Feature(_) => builder.blake2sp(true),
                    WriterOption::ArchiveMetadata => {
                        builder.archive_name(Some(b"original.rar".to_vec()))
                    }
                    _ => builder.comment(Some(b"comment".to_vec())),
                };
                builder
                    .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                    .unwrap();
                let result = match volume_size {
                    Some(_) => builder.build_volumes(None).map(drop),
                    None => builder.to_bytes().map(drop),
                };
                let expected = if rars::supports(format, option, shape) {
                    Ok(())
                } else {
                    Err(rars::Error::UnsupportedWriterOption {
                        target: format,
                        option,
                        because: None,
                    })
                };
                assert_eq!(result, expected, "{format} {volume_size:?} {option:?}");
            }
        }
    }
}

/// Members of a RAR 1.5 to 4.x set take passwords of their own, as they do in
/// a single archive. A RAR 1.3 set has no encryption to give one.
#[test]
#[cfg(feature = "encryption")]
fn legacy_volume_members_keep_their_own_passwords() {
    let members: [(&[u8], Option<&[u8]>); 4] = [
        (b"one", Some(b"first")),
        (b"plain", None),
        (b"two", Some(b"second")),
        (b"shared", Some(b"archive")),
    ];
    let data = |name: &[u8]| crate::data::noise(u32::from(name[0]), 3000);
    for format in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        for store in [false, true] {
            let mut builder = Builder::new(format)
                .store(store)
                .password(Some(b"archive".to_vec()))
                .volume_size(Some(1024));
            for (name, password) in members {
                builder
                    .add_bytes(name.to_vec(), data(name), None, None)
                    .unwrap();
                if name != b"shared" {
                    builder
                        .set_entry_encryption(name, password.map(<[u8]>::to_vec), None)
                        .unwrap();
                }
            }
            let volumes = builder.build_volumes(None).unwrap();
            assert!(volumes.len() > 1, "{format} {store}");
            let root = scratch::case("legacy-volume-passwords");
            let paths = builder
                .write_volumes_to_path(
                    &root.join("set.rar"),
                    false,
                    &rars::WriterResources::default(),
                    None,
                )
                .unwrap();
            let archives: Vec<_> = volumes
                .iter()
                .map(|volume| ArchiveReader::read(volume).unwrap())
                .collect();
            for (index, (name, password)) in members.into_iter().enumerate() {
                assert_eq!(
                    rars::read_volume_member_at(&archives, index, password)
                        .unwrap()
                        .unwrap(),
                    data(name),
                    "{format} {store}"
                );
                let printed = std::process::Command::new("unrar")
                    .args(["p", "-inul"])
                    .arg(password.map_or("-p-".into(), |password| {
                        format!("-p{}", String::from_utf8_lossy(password))
                    }))
                    .arg(&paths[0])
                    .arg(String::from_utf8_lossy(name).as_ref())
                    .output();
                match printed {
                    Ok(result) => assert!(result.stdout == data(name), "{format} {store} {index}"),
                    Err(error) => eprintln!("skipping unrar check: {error}"),
                }
                if password.is_some() {
                    assert_eq!(
                        rars::read_volume_member_at(&archives, index, None)
                            .unwrap_err()
                            .kind(),
                        rars::ErrorKind::PasswordRequired,
                        "{format} {store}"
                    );
                }
            }
        }
    }

    let mut old = Builder::new(ArchiveVersion::Rar14).volume_size(Some(1024));
    old.add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    old.set_entry_encryption(b"file", Some(b"password".to_vec()), None)
        .unwrap();
    assert!(matches!(
        old.build_volumes(None),
        Err(rars::Error::UnsupportedWriterOption {
            option: rars::WriterOption::Password,
            ..
        })
    ));
}

/// The headers take the archive's password, never a member's, in a volume set
/// as in a single archive.
#[test]
#[cfg(feature = "encryption")]
fn encrypted_legacy_headers_take_the_archive_password() {
    let write = |volume_size, member_password: Option<&[u8]>| {
        let mut builder = Builder::new(ArchiveVersion::Rar30)
            .store(true)
            .password(Some(b"pw".to_vec()))
            .header_encryption(true)
            .volume_size(volume_size);
        builder
            .add_bytes(b"file".to_vec(), vec![7; 3000], None, None)
            .unwrap();
        builder
            .set_entry_encryption(b"file", member_password.map(<[u8]>::to_vec), None)
            .unwrap();
        match volume_size {
            Some(_) => builder.build_volumes(None),
            None => builder.to_bytes().map(|bytes| vec![bytes]),
        }
    };
    for volume_size in [None, Some(1024)] {
        assert_eq!(
            write(volume_size, Some(b"xx")).unwrap_err(),
            rars::Error::InvalidArgument(
                "RAR 3.x header-encrypted writer needs one shared password"
            ),
            "{volume_size:?}"
        );
        for (member_password, encrypted) in [(None, false), (Some(b"pw".as_slice()), true)] {
            let parts = write(volume_size, member_password).unwrap();
            assert_eq!(parts.len() > 1, volume_size.is_some());
            for part in &parts {
                let archive = ArchiveReader::read_with_options(
                    part,
                    rars::ArchiveReadOptions::with_password(b"pw"),
                )
                .unwrap();
                assert!(
                    archive
                        .members()
                        .all(|member| member.meta.is_encrypted == encrypted),
                    "{volume_size:?}"
                );
            }
        }
    }
}

#[test]
fn failed_builder_writes_preserve_the_destination_and_remove_staging_files() {
    for existing in [false, true] {
        let root = scratch::case("builder-failed-write");
        let destination = root.join("archive.rar");
        if existing {
            fs::write(&destination, b"previous archive").unwrap();
        }
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_source(
                b"file".to_vec(),
                EntrySource::from_opener(10, || {
                    Err(std::io::Error::other("injected source failure").into())
                }),
                None,
                None,
            )
            .unwrap();
        assert!(builder.write_to_path(&destination, None).is_err());
        if existing {
            assert_eq!(fs::read(&destination).unwrap(), b"previous archive");
        } else {
            assert!(!destination.exists());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), usize::from(existing));
    }
}

#[test]
fn builder_publishes_successful_writes_and_cleans_up_failed_renames() {
    let root = scratch::case("builder-publish");
    let destination = root.join("archive.rar");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    fs::write(&destination, b"previous archive").unwrap();
    builder.write_to_path(&destination, None).unwrap();
    let archive = ArchiveReader::read_owned(fs::read(&destination).unwrap()).unwrap();
    assert_eq!(
        archive.read_member(b"file", None).unwrap().unwrap(),
        b"payload"
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

    fs::remove_file(&destination).unwrap();
    fs::create_dir(&destination).unwrap();
    assert!(builder.write_to_path(&destination, None).is_err());
    assert!(destination.is_dir());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
}

#[test]
fn legacy_recovery_requests_fail_before_reading_sources_or_writing_output() {
    let unopened = || {
        EntrySource::from_opener(7, || {
            panic!("unsupported recovery request must be rejected before opening input")
        })
    };
    // RAR 2.0 to 4.x write a record into a single archive only.
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(version).recovery_percent(Some(10));
        builder
            .add_source(b"file".to_vec(), unopened(), None, None)
            .unwrap();
        assert_eq!(
            builder
                .volume_size(Some(1024))
                .build_volumes(None)
                .unwrap_err()
                .kind(),
            rars::ErrorKind::UnsupportedFeature
        );
    }
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
    ] {
        for percent in [0, 10] {
            let mut builder = Builder::new(version).recovery_percent(Some(percent));
            builder
                .add_source(b"file".to_vec(), unopened(), None, None)
                .unwrap();
            assert_eq!(
                builder.to_bytes().unwrap_err().kind(),
                rars::ErrorKind::UnsupportedFeature
            );
            let mut output = Vec::new();
            assert_eq!(
                builder
                    .write_to(&mut output, &rars::WriterResources::default(), None)
                    .unwrap_err()
                    .kind(),
                rars::ErrorKind::UnsupportedFeature
            );
            assert!(output.is_empty());
            assert_eq!(
                builder
                    .volume_size(Some(1024))
                    .build_volumes(None)
                    .unwrap_err()
                    .kind(),
                rars::ErrorKind::UnsupportedFeature
            );
        }
    }
}

#[test]
fn volume_builder_rejects_unsupported_settings_before_opening_sources() {
    let source = || {
        EntrySource::from_opener(7, || {
            panic!("volume preflight must not open the member source")
        })
    };

    let mut commented = Builder::new(ArchiveVersion::Rar50)
        .comment(Some(b"comment".to_vec()))
        .volume_size(Some(1024));
    commented
        .add_source(b"file".to_vec(), source(), None, None)
        .unwrap();
    assert!(matches!(
        commented.build_volumes(None),
        Err(rars::Error::UnsupportedWriterOption {
            option: rars::WriterOption::ArchiveComment,
            ..
        })
    ));

    let mut locked = Builder::new(ArchiveVersion::Rar50)
        .archive_metadata(None, true, false)
        .unwrap()
        .volume_size(Some(1024));
    locked
        .add_source(b"file".to_vec(), source(), None, None)
        .unwrap();
    assert!(matches!(
        locked.build_volumes(None),
        Err(rars::Error::InvalidArgument(
            "archive lock flag is not supported in volume output"
        ))
    ));

    let empty = Builder::new(ArchiveVersion::Rar20).volume_size(Some(1024));
    assert!(matches!(
        empty.build_volumes(None),
        Err(rars::Error::InvalidArgument(
            "archive builder has no entries"
        ))
    ));

    // The RAR 1.3 writer splits one packed payload; later formats take any number.
    let mut multiple = Builder::new(ArchiveVersion::Rar14)
        .store(true)
        .volume_size(Some(1024));
    for name in [b"first".as_slice(), b"second".as_slice()] {
        multiple
            .add_bytes(name.to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
    }
    assert!(matches!(
        multiple.build_volumes(None),
        Err(rars::Error::InvalidArgument(
            "legacy volumes support one input"
        ))
    ));
    let mut multiple = Builder::new(ArchiveVersion::Rar20)
        .store(true)
        .volume_size(Some(1024));
    for name in [b"first".as_slice(), b"second".as_slice()] {
        multiple
            .add_bytes(name.to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
    }
    assert_eq!(multiple.build_volumes(None).unwrap().len(), 1);

    // A RAR 1.3 set has nowhere to put an archive comment.
    let mut commented = Builder::new(ArchiveVersion::Rar14)
        .store(true)
        .comment(Some(b"comment".to_vec()))
        .volume_size(Some(1024));
    commented
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    assert!(matches!(
        commented.build_volumes(None),
        Err(rars::Error::UnsupportedWriterOption {
            option: rars::WriterOption::ArchiveComment,
            ..
        })
    ));
}

#[test]
fn legacy_builder_rejects_modern_streaming_outputs_before_creating_files() {
    let mut builder = Builder::new(ArchiveVersion::Rar20).store(true);
    builder
        .add_source(
            b"file".to_vec(),
            EntrySource::from_opener(7, || panic!("unsupported output must not open the source")),
            None,
            None,
        )
        .unwrap();
    let resources = rars::WriterResources::default();
    assert!(matches!(
        builder.to_volume_output(&resources, None),
        Err(rars::Error::UnsupportedFamilyFeature {
            feature: "streaming managed volume output",
            ..
        })
    ));
    // A legacy set streams to a sink too, but only as a volume set.
    let mut sink = rars::rar50::CollectedVolumes::new();
    assert!(matches!(
        builder.write_volumes_to(&mut sink, &resources, None),
        Err(rars::Error::InvalidArgument("volume_size is required"))
    ));
    assert!(sink.take().is_empty());
    let quota = resources.clone().with_max_memory_bytes(1024);
    let builder = builder.volume_size(Some(1024));
    assert!(matches!(
        builder.write_volumes_to(&mut sink, &quota, None),
        Err(rars::Error::UnsupportedFamilyFeature {
            feature: "aggregate managed-memory limit",
            ..
        })
    ));
    assert!(sink.take().is_empty());

    let root = scratch::case("builder-legacy-memory-quota");
    let destination = root.join("archive.rar");
    let limited = resources.with_max_memory_bytes(1024);
    assert!(matches!(
        builder.write_to_path_with_resources(&destination, &limited, None),
        Err(rars::Error::UnsupportedFamilyFeature {
            feature: "aggregate managed-memory limit",
            ..
        })
    ));
    assert!(!destination.exists());
}

#[test]
fn legacy_builder_materializes_reopenable_sources_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let payload = b"legacy source materialization ".repeat(32);
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let opens = Arc::new(AtomicUsize::new(0));
        let opened = opens.clone();
        let data = payload.clone();
        let mut builder = Builder::new(version).store(false);
        builder
            .add_source(
                b"source".to_vec(),
                EntrySource::from_opener(payload.len() as u64, move || {
                    opened.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(std::io::Cursor::new(data.clone())))
                }),
                None,
                None,
            )
            .unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(
            archive.read_member(b"source", None).unwrap().unwrap(),
            payload
        );
        assert_eq!(opens.load(Ordering::SeqCst), 1, "{version:?}");
    }
}

#[cfg(unix)]
#[test]
fn add_path_refuses_symlinks_without_following_them() {
    use std::os::unix::fs::symlink;

    let root = scratch::case("builder-input-symlink");
    let target = root.join("target");
    let link = root.join("link");
    fs::write(&target, b"private payload").unwrap();
    symlink(&target, &link).unwrap();
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    let error = builder.add_path(&link, b"member").unwrap_err();
    assert_eq!(error.entry_context(), Some((&b"member"[..], "adding")));
    assert_eq!(error.kind(), rars::ErrorKind::InvalidArgument);
    assert!(builder.is_empty());
}

#[cfg(unix)]
#[test]
fn add_path_refuses_special_files_instead_of_silently_omitting_them() {
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    let error = builder
        .add_path(std::path::Path::new("/dev/null"), b"member")
        .unwrap_err();
    assert_eq!(error.entry_context(), Some((&b"member"[..], "adding")));
    assert_eq!(error.kind(), rars::ErrorKind::InvalidArgument);
    assert!(builder.is_empty());
}
