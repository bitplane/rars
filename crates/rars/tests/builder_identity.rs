#![cfg(feature = "write")]

use rars::{ArchiveReader, ArchiveVersion, Builder, EntrySource};

fn file_copy_member(name: &[u8], target: &[u8]) -> rars::ArchiveMember {
    let mut seed = Builder::new(ArchiveVersion::Rar50).store(true);
    seed.add_unix_symlink(name.to_vec(), target.to_vec(), false, None, None)
        .unwrap();
    let archive = ArchiveReader::read_owned(seed.to_bytes().unwrap()).unwrap();
    let mut copy = archive.members().next().unwrap();
    copy.meta.host_os = Some(0);
    copy.meta.file_attr = 0x20;
    copy.meta.unpacked_size = 7;
    if let rars::ArchiveMemberDetail::Rar50Plus {
        redirection: Some(link),
        ..
    } = &mut copy.detail
    {
        link.redirection_type = 5;
        link.flags = 0;
    }
    copy
}

#[test]
fn duplicate_payloads_and_metadata_follow_ids_in_every_family() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        let mut builder = Builder::new(format).store(true).allow_duplicate_names(true);
        builder
            .add_bytes(b"same".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder.add_directory(b"same".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"same".to_vec(), b"second".to_vec(), None, None)
            .unwrap();
        assert!(builder.remove(b"same").is_err());
        assert_eq!(builder.len(), 3);
        builder.rename_by_id(2, b"second".to_vec()).unwrap();
        builder.remove_by_id(1).unwrap();
        builder.rename_by_id(0, b"first".to_vec()).unwrap();
        assert_eq!(builder.member_ids().collect::<Vec<_>>(), [0, 2]);
        assert!(builder.remove_by_id(1).is_err());
        let bytes = builder.to_bytes().unwrap();
        let archive = ArchiveReader::read_owned(bytes).unwrap();
        let members: Vec<_> = archive.members().collect();
        assert_eq!(members[0].meta.name, b"first");
        assert_eq!(members[1].meta.name, b"second");
        assert_eq!(archive.read_member_at(0, None).unwrap().unwrap(), b"first");
        assert_eq!(archive.read_member_at(1, None).unwrap().unwrap(), b"second");
        assert_eq!(members[0].meta.unpacked_size, 5);
        assert_eq!(members[1].meta.unpacked_size, 6);
    }
}

#[test]
fn removing_a_duplicate_cannot_retarget_a_file_copy() {
    let copy = file_copy_member(b"copy", b"same");

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder
        .add_source(
            b"same".to_vec(),
            EntrySource::from_bytes(b"payload".as_slice()),
            None,
            None,
        )
        .unwrap();
    builder.add_archive_redirection(&copy).unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"another".to_vec(), None, None)
        .unwrap();
    assert!(matches!(
        builder.remove_by_id(0),
        Err(rars::Error::InvalidArgument(
            "removing this duplicate would retarget a hard link or file copy"
        ))
    ));
    assert_eq!(builder.member_ids().collect::<Vec<_>>(), [0, 1, 2]);
    builder.remove_by_id(2).unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert!(output.rewrite_preservation_issues().is_empty());
    assert_eq!(output.read_member_at(0, None).unwrap().unwrap(), b"payload");

    let mut shadowed = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    for data in [b"payload".as_slice(), b"another".as_slice()] {
        shadowed
            .add_bytes(b"same".to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    shadowed.add_archive_redirection(&copy).unwrap();
    shadowed.remove_by_id(0).unwrap();
    let output = ArchiveReader::read_owned(shadowed.to_bytes().unwrap()).unwrap();
    assert!(output.rewrite_preservation_issues().is_empty());
    assert_eq!(output.read_member_at(0, None).unwrap().unwrap(), b"another");
}

#[test]
fn removing_a_duplicate_ignores_directories_and_unrelated_copies() {
    let copy = file_copy_member(b"copy", b"other");

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder
        .add_bytes(b"same".to_vec(), b"first".to_vec(), None, None)
        .unwrap();
    builder.add_directory(b"same".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"other".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder.add_archive_redirection(&copy).unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"second".to_vec(), None, None)
        .unwrap();

    builder.remove_by_id(0).unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let copy = output
        .members()
        .find(|member| member.meta.name == b"copy")
        .unwrap();
    assert_eq!(copy.supported_redirection().unwrap().target_name, b"other");
    assert_eq!(
        output.read_member(b"other", None).unwrap().unwrap(),
        b"payload"
    );
    assert_eq!(
        output.read_member(b"same", None).unwrap().unwrap(),
        b"second"
    );
}

#[test]
fn renaming_a_duplicate_updates_only_copies_of_that_identity() {
    let mut copy = file_copy_member(b"copy", b"same");

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder
        .add_bytes(b"same".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder.add_archive_redirection(&copy).unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"another".to_vec(), None, None)
        .unwrap();
    copy.meta.name = b"later-copy".to_vec();
    builder.add_archive_redirection(&copy).unwrap();
    builder
        .add_bytes(b"other".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    copy.meta.name = b"other-copy".to_vec();
    if let rars::ArchiveMemberDetail::Rar50Plus {
        redirection: Some(link),
        ..
    } = &mut copy.detail
    {
        link.target_name = b"other".to_vec();
    }
    builder.add_archive_redirection(&copy).unwrap();

    builder.rename_by_id(0, b"first".to_vec()).unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    for (name, target) in [
        (b"copy".as_slice(), b"first".as_slice()),
        (b"later-copy".as_slice(), b"same".as_slice()),
        (b"other-copy".as_slice(), b"other".as_slice()),
    ] {
        let member = output
            .members()
            .find(|member| member.meta.name == name)
            .unwrap();
        assert_eq!(member.supported_redirection().unwrap().target_name, target);
    }
}

#[test]
fn file_copy_validation_ignores_interleaved_unix_symlink() {
    let copy = file_copy_member(b"copy", b"other");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"other".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"other".to_vec(), false, None, None)
        .unwrap();
    builder.add_archive_redirection(&copy).unwrap();

    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        archive.read_member(b"other", None).unwrap().unwrap(),
        b"payload"
    );
    let members: Vec<_> = archive.members().collect();
    assert_eq!(members[1].unix_symlink().unwrap().target_name, b"other");
    assert_eq!(
        members[2].supported_redirection().unwrap().target_name,
        b"other"
    );
}

#[test]
fn removing_duplicate_does_not_treat_unix_symlink_as_file_copy() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder
        .add_bytes(b"same".to_vec(), b"first".to_vec(), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"same".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"second".to_vec(), None, None)
        .unwrap();

    builder.remove_by_id(0).unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        archive
            .members()
            .next()
            .unwrap()
            .unix_symlink()
            .unwrap()
            .target_name,
        b"same"
    );
    assert_eq!(
        archive.read_member(b"same", None).unwrap().unwrap(),
        b"second"
    );
}

#[test]
fn moving_a_member_changes_only_its_place_in_every_family() {
    for format in ArchiveVersion::ALL {
        let mut builder = Builder::new(format).store(true);
        for name in ["a", "b", "c", "d"] {
            builder
                .add_bytes(name.into(), name.repeat(3).into(), None, None)
                .unwrap();
        }
        builder.move_before_by_id(3, 1).unwrap();
        builder.move_before_by_id(0, 2).unwrap();
        // A member moved before itself, or before the one after it, stays put.
        builder.move_before_by_id(2, 2).unwrap();
        builder.move_before_by_id(3, 1).unwrap();
        assert_eq!(builder.member_ids().collect::<Vec<_>>(), [3, 1, 0, 2]);
        assert!(matches!(
            builder.move_before_by_id(4, 0),
            Err(rars::Error::EntryNotFound)
        ));
        assert!(matches!(
            builder.move_before_by_id(0, 4),
            Err(rars::Error::EntryNotFound)
        ));
        // Each member is still found by its ID once the queue is out of order.
        for id in [3, 1, 0, 2] {
            builder
                .set_source_by_id(id, EntrySource::from_bytes(vec![b'0' + id as u8]))
                .unwrap();
        }
        builder.rename_by_id(0, b"first".to_vec()).unwrap();
        builder.remove_by_id(2).unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        let members: Vec<_> = archive.members().map(|member| member.meta.name).collect();
        assert_eq!(members, [&b"d"[..], b"b", b"first"], "{format:?}");
        for (index, data) in [b"3", b"1", b"0"].iter().enumerate() {
            assert_eq!(
                archive.read_member_at(index, None).unwrap().unwrap(),
                *data,
                "{format:?}"
            );
        }
    }
}

#[test]
fn moving_a_member_cannot_retarget_a_file_copy() {
    let copy = file_copy_member(b"copy", b"same");
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder
        .add_bytes(b"same".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder.add_archive_redirection(&copy).unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"another".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"other".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    for (id, before) in [(2, 1), (1, 0), (0, 3)] {
        assert!(matches!(
            builder.move_before_by_id(id, before),
            Err(rars::Error::InvalidArgument(
                "moving this member would retarget a hard link or file copy"
            ))
        ));
        assert_eq!(builder.member_ids().collect::<Vec<_>>(), [0, 1, 2, 3]);
    }
    // Neither the target nor the copy changes by moving another member.
    builder.move_before_by_id(3, 0).unwrap();
    builder.move_before_by_id(2, 3).unwrap();
    let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert!(archive.rewrite_preservation_issues().is_empty());
    let members: Vec<_> = archive.members().map(|member| member.meta.name).collect();
    assert_eq!(members, [&b"same"[..], b"other", b"same", b"copy"]);
    assert_eq!(
        archive.read_member_at(0, None).unwrap().unwrap(),
        b"another"
    );
    assert_eq!(
        archive.read_member_at(2, None).unwrap().unwrap(),
        b"payload"
    );
}
