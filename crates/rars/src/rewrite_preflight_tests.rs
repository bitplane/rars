use crate::rar15_40::{self, NewSubKind};
use crate::rar50::{self, RecordTime, TimeRecord};
use crate::{ArchiveReader, ArchiveVersion, Builder, ParsedFile};

#[test]
fn preservation_preflight_refuses_metadata_it_cannot_rewrite() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(seed) = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap()
    else {
        unreachable!()
    };
    assert!(ParsedFile::Rar50Plus(seed.clone())
        .rewrite_preservation_issues()
        .is_empty());
    let check = |mutate: fn(&mut rar50::Archive), expected: &str| {
        let mut candidate = seed.clone();
        mutate(&mut candidate);
        let archive = ParsedFile::Rar50Plus(candidate);
        let issues = archive.rewrite_preservation_issues();
        assert!(
            issues.iter().any(|issue| issue.contains(expected)),
            "missing {expected:?}: {issues:?}"
        );
        assert!(archive.preserving_builder(None).is_err());
    };
    check(
        |archive| archive.main.archive_flags |= 1 << 20,
        "main header metadata",
    );
    check(|archive| archive.main.archive_flags |= 1, "volume layout");
    check(
        |archive| archive.main.volume_number = Some(1),
        "volume layout",
    );
    check(
        |archive| archive.main.block.flags |= 2,
        "main header metadata",
    );
    check(
        |archive| archive.main.block.data_size = Some(1),
        "main header metadata",
    );
    check(
        |archive| archive.main.archive_flags |= 8,
        "recovery flag and service disagree",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.name = b"../file".to_vec();
            }
        },
        "unsupported output name",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.host_os = 99;
            }
        },
        "unknown host attributes",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.block.flags |= 8;
            }
        },
        "split-volume layout",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.host_os = 1;
                file.attributes = 1 << 20;
            }
        },
        "unsupported or inconsistent attributes",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.host_os = 1;
                file.file_flags |= 1;
                file.attributes = 0o100644;
            }
        },
        "unsupported or inconsistent attributes",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.host_os = 0;
                file.attributes = 0x10;
            }
        },
        "unsupported or inconsistent attributes",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.block.flags |= 0x100;
            }
        },
        "unsupported, duplicate or incomplete metadata",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.file_flags |= 8;
            }
        },
        "unsupported, duplicate or incomplete metadata",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.compression_info |= 1 << 21;
            }
        },
        "unsupported, duplicate or incomplete metadata",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.compression_info = (file.compression_info & !0x3f) | 2;
            }
        },
        "unsupported compression algorithm",
    );
    check(
        |archive| {
            if let rar50::Block::File(file) = archive
                .blocks
                .iter_mut()
                .find(|block| matches!(block, rar50::Block::File(_)))
                .unwrap()
            {
                file.compression_info |= 0x40;
            }
        },
        "solid dependency without a solid archive",
    );
    check(
        |archive| {
            if let rar50::Block::End(end) = archive.blocks.last_mut().unwrap() {
                end.flags = 1;
            }
        },
        "end header flags",
    );
    check(
        |archive| {
            if let rar50::Block::End(end) = archive.blocks.last_mut().unwrap() {
                end.block.flags = 1;
            }
        },
        "end header flags",
    );
    check(
        |archive| {
            if let rar50::Block::End(end) = archive.blocks.last_mut().unwrap() {
                end.block.header_size = 4;
            }
        },
        "end header flags",
    );
    check(
        |archive| {
            let mut unknown = archive.main.block.clone();
            unknown.header_type = 99;
            archive.blocks.push(rar50::Block::Unknown(unknown));
        },
        "unknown archive block",
    );
}

#[test]
#[cfg(feature = "recovery")]
fn preservation_preflight_checks_derived_service_and_locator_consistency() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(5))
        .archive_metadata(None, false, true)
        .unwrap();
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(seed) = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap()
    else {
        unreachable!()
    };
    assert!(ParsedFile::Rar50Plus(seed.clone())
        .rewrite_preservation_issues()
        .is_empty());

    let mut invalid_service = seed.clone();
    let service = invalid_service
        .blocks
        .iter_mut()
        .find_map(|block| match block {
            rar50::Block::Service(service) if service.name == b"QO" => Some(service),
            _ => None,
        })
        .unwrap();
    service.attributes = 1;
    assert!(ParsedFile::Rar50Plus(invalid_service)
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("unsupported derived service")));

    let mut missing_service = seed.clone();
    missing_service
        .blocks
        .retain(|block| !matches!(block, rar50::Block::Service(service) if service.name == b"QO"));
    assert!(ParsedFile::Rar50Plus(missing_service)
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("locator refers to a missing service")));

    let mut missing_recovery = seed.clone();
    missing_recovery
        .blocks
        .retain(|block| !matches!(block, rar50::Block::Service(service) if service.name == b"RR"));
    let issues = ParsedFile::Rar50Plus(missing_recovery).rewrite_preservation_issues();
    assert!(issues
        .iter()
        .any(|issue| issue.contains("recovery flag and service disagree")));
    assert!(issues
        .iter()
        .any(|issue| issue.contains("locator refers to a missing service")));

    // A quick-open index behind encrypted headers is derived data like any
    // other: a rewrite writes it anew, encrypted under the header key.
    let mut encrypted_headers = seed;
    encrypted_headers.main.encrypted_headers = true;
    assert!(!ParsedFile::Rar50Plus(encrypted_headers)
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("quick-open")));
}

#[test]
#[cfg(feature = "recovery")]
fn preservation_preflight_checks_every_derived_service_field() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(5))
        .archive_metadata(None, false, true)
        .unwrap();
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(seed) = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap()
    else {
        unreachable!()
    };
    let check = |name: &[u8], mutate: fn(&mut rar50::FileHeader)| {
        let mut candidate = seed.clone();
        let service = candidate
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                rar50::Block::Service(service) if service.name == name => Some(service),
                _ => None,
            })
            .unwrap();
        mutate(service);
        let issues = ParsedFile::Rar50Plus(candidate).rewrite_preservation_issues();
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains("unsupported derived service")),
            "{name:?}: {issues:?}"
        );
    };
    let q = b"QO";
    check(q, |service| service.encrypted = true);
    check(q, |service| service.mtime = Some(1));
    check(q, |service| {
        service.file_times = Some(TimeRecord {
            modified: Some(RecordTime::Unix {
                seconds: 1,
                nanoseconds: 0,
            }),
            ..TimeRecord::default()
        });
    });
    check(q, |service| service.file_flags |= 8);
    // Skip-if-unknown and a Unix host are what RAR for Unix writes, and the
    // record is regenerated; split-before and an unknown host are refused.
    check(q, |service| service.block.flags |= 8);
    check(q, |service| service.attributes = 1);
    check(q, |service| service.host_os = 2);
    check(q, |service| service.compression_info = 1);
    check(b"RR", |service| service.service_data = Some(vec![0]));

    let mut duplicate = seed.clone();
    let service = duplicate
        .blocks
        .iter()
        .find(|block| matches!(block, rar50::Block::Service(service) if service.name == q))
        .unwrap()
        .clone();
    duplicate.blocks.push(service);
    assert!(ParsedFile::Rar50Plus(duplicate)
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("unsupported derived service")));
}

#[test]
fn preservation_preflight_checks_comment_service_metadata_and_duplicates() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .comment(Some(b"comment".to_vec()));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(seed) = ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap()
    else {
        unreachable!()
    };
    assert!(ParsedFile::Rar50Plus(seed.clone())
        .rewrite_preservation_issues()
        .is_empty());
    let check = |mutate: fn(&mut rar50::FileHeader)| {
        let mut candidate = seed.clone();
        let service = candidate
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                rar50::Block::Service(service) if service.name == b"CMT" => Some(service),
                _ => None,
            })
            .unwrap();
        mutate(service);
        let issues = ParsedFile::Rar50Plus(candidate).rewrite_preservation_issues();
        assert!(
            issues.iter().any(|issue| issue.contains("service record")),
            "{issues:?}"
        );
    };
    check(|service| service.name = b"OTHER".to_vec());
    check(|service| service.mtime = Some(1));
    check(|service| {
        service.file_times = Some(TimeRecord {
            modified: Some(RecordTime::Unix {
                seconds: 1,
                nanoseconds: 0,
            }),
            ..TimeRecord::default()
        });
    });
    check(|service| service.file_flags |= 8);
    check(|service| service.block.flags |= 8);
    check(|service| service.attributes = 1);
    check(|service| service.host_os = 2);
    check(|service| service.compression_info |= 1 << 15);
    check(|service| service.compression_info |= 1);

    let mut duplicate = seed;
    let index = duplicate
        .blocks
        .iter()
        .position(|block| matches!(block, rar50::Block::Service(service) if service.name == b"CMT"))
        .unwrap();
    let service = duplicate.blocks[index].clone();
    duplicate.blocks.insert(index + 1, service);
    assert!(ParsedFile::Rar50Plus(duplicate)
        .rewrite_preservation_issues()
        .iter()
        .any(|issue| issue.contains("service record")));
}

#[test]
fn a_legacy_producer_record_of_another_kind_is_refused() {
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
        let mut archive = rar15_40::Archive::parse(&builder.to_bytes().unwrap()).unwrap();
        assert!(ParsedFile::Rar15To40(archive.clone())
            .preserving_builder(None)
            .is_ok());
        let rar15_40::Block::NewSub(sub) = &mut archive.blocks[0] else {
            unreachable!()
        };
        assert_eq!(sub.file.name, b"RARS");
        sub.kind = NewSubKind::ArchiveComment;
        assert!(
            ParsedFile::Rar15To40(archive)
                .preserving_builder(None)
                .is_err(),
            "{version:?}"
        );
    }
}
