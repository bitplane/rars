#![cfg(feature = "write")]

use crate::extraction_links::corrupt_checksum;
use crate::reading;
use rars::{Archive, ArchiveVersion, Builder, ErrorKind, Input, ReadOptions, Result};

fn read_all_at(archive: &Archive<'_>, indices: &[usize]) -> Result<Vec<Vec<u8>>> {
    let members = archive.members()?;
    archive.read_many(indices.iter().map(|&index| &members[index]))
}

#[test]
fn volume_lookup_counts_redirections_in_logical_member_indices() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut first = Builder::new(format).store(true);
        first.add_directory(b"dir".to_vec(), None, None).unwrap();
        first
            .add_unix_symlink(b"link".to_vec(), b"first".to_vec(), false, None, None)
            .unwrap();
        first
            .add_bytes(b"first".to_vec(), b"first payload".to_vec(), None, None)
            .unwrap();
        let mut second = Builder::new(format).store(true);
        second
            .add_bytes(b"last".to_vec(), b"last payload".to_vec(), None, None)
            .unwrap();
        let volumes = vec![first.to_bytes().unwrap(), second.to_bytes().unwrap()];
        let archive = Archive::open(volumes).unwrap();
        assert_eq!(archive.members().unwrap().len(), 4);
        for (index, expected) in [
            None,
            None,
            Some(b"first payload".as_slice()),
            Some(b"last payload"),
        ]
        .into_iter()
        .enumerate()
        {
            let read = reading::read_at(&archive, index);
            match expected {
                Some(expected) => assert_eq!(read.unwrap(), expected, "{format}, index {index}"),
                None => assert_eq!(
                    read.unwrap_err().kind(),
                    ErrorKind::InvalidArgument,
                    "{format}, index {index}"
                ),
            }
        }
        let selection = [3, 2, 3];
        let expected = [&b"last payload"[..], b"first payload", b"last payload"];
        assert_eq!(read_all_at(&archive, &selection).unwrap(), expected);
        let limited = archive.with(|options| options.max_total_output_bytes(25));
        assert_eq!(read_all_at(&limited, &selection).unwrap(), expected);
        let limited = archive.with(|options| options.max_total_output_bytes(24));
        assert_eq!(
            read_all_at(&limited, &selection).unwrap_err().kind(),
            ErrorKind::ResourceLimit
        );
    }
}

#[cfg(feature = "encryption")]
fn mixed(format: ArchiveVersion, solid: bool, stored: bool) -> Archive<'static> {
    let mut builder = Builder::new(format).solid(solid).store(stored);
    builder
        .add_directory(b"directory".to_vec(), None, None)
        .unwrap();
    for name in [b"first".as_slice(), b"secret", b"last"] {
        builder
            .add_bytes(name.to_vec(), name.repeat(100), None, None)
            .unwrap();
    }
    builder
        .set_entry_encryption(b"secret", Some(b"password".to_vec()), None)
        .unwrap();
    Archive::open(builder.to_bytes().unwrap()).unwrap()
}

#[test]
#[cfg(feature = "encryption")]
fn batch_reads_share_budgets_and_decode_solid_dependencies_once() {
    use rars::ReadCancellation;
    for format in ArchiveVersion::ALL {
        for solid in [false, true] {
            let archive = mixed(format, solid, false);
            let limit = if solid { 1500 } else { 900 };
            let limited = |limit| {
                archive.with(|options| options.password(b"password").max_total_output_bytes(limit))
            };
            assert_eq!(
                read_all_at(&limited(limit), &[3, 1, 3]).unwrap(),
                [
                    b"last".repeat(100),
                    b"first".repeat(100),
                    b"last".repeat(100)
                ],
                "{format}, solid={solid}"
            );
            assert_eq!(
                read_all_at(&limited(limit - 1), &[3, 1, 3])
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceLimit
            );
            let without_password = read_all_at(&archive, &[3, 1]);
            if solid {
                assert_eq!(
                    without_password.unwrap_err().kind(),
                    ErrorKind::PasswordRequired
                );
            } else {
                assert_eq!(
                    without_password.unwrap(),
                    [b"last".repeat(100), b"first".repeat(100)]
                );
            }
            assert_eq!(read_all_at(&archive, &[1]).unwrap(), [b"first".repeat(100)]);
            assert_eq!(
                read_all_at(&archive, &[1, 0]).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
            assert!(read_all_at(&archive, &[]).unwrap().is_empty());
            let token = ReadCancellation::new();
            token.cancel();
            assert_eq!(
                read_all_at(
                    &limited(limit).with(|options| options.cancellation(&token)),
                    &[3]
                )
                .unwrap_err()
                .kind(),
                ErrorKind::Cancelled
            );
        }
    }
}

#[test]
fn batch_reads_verify_selected_payloads_and_preserve_redirection_indices() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), b"first".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"first".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), vec![], None, None)
        .unwrap();
    builder
        .add_bytes(b"bad".to_vec(), b"bad checksum".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    corrupt_checksum(&mut bytes, b"bad");
    let archive = Archive::open(bytes).unwrap();
    assert_eq!(
        read_all_at(&archive, &[2, 1, 2]).unwrap(),
        [&b""[..], b"payload", b""]
    );
    assert_eq!(
        read_all_at(&archive, &[1, 3]).unwrap_err().kind(),
        ErrorKind::ChecksumMismatch
    );
}

#[test]
fn batch_reads_reduce_payload_io_compared_with_repeated_solid_reads() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct Counted {
        source: Cursor<Vec<u8>>,
        bytes: Arc<AtomicUsize>,
    }
    impl Read for Counted {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let count = self.source.read(out)?;
            self.bytes.fetch_add(count, Ordering::Relaxed);
            Ok(count)
        }
    }
    impl Seek for Counted {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.source.seek(position)
        }
    }
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(format).solid(true);
        for name in [b"first".as_slice(), b"last"] {
            builder
                .add_bytes(name.to_vec(), name.repeat(100), None, None)
                .unwrap();
        }
        let bytes = Arc::new(AtomicUsize::new(0));
        let archive = Archive::open(Input::reader(Counted {
            source: Cursor::new(builder.to_bytes().unwrap()),
            bytes: Arc::clone(&bytes),
        }))
        .unwrap();
        bytes.store(0, Ordering::Relaxed);
        let selection = [1, 0, 1];
        let expected: Vec<_> = selection
            .iter()
            .map(|&index| reading::read_at(&archive, index).unwrap())
            .collect();
        let repeated = bytes.swap(0, Ordering::Relaxed);
        assert_eq!(read_all_at(&archive, &selection).unwrap(), expected);
        let batch = bytes.load(Ordering::Relaxed);
        assert!(
            batch > 0 && batch < repeated,
            "{format}: {batch} bytes in batch vs {repeated} repeated"
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn plaintext_selection_ignores_independent_encrypted_members_before_and_after_it() {
    for format in ArchiveVersion::ALL {
        for stored in [false, true] {
            let archive = mixed(format, false, stored);
            for (index, name) in [(1, b"first".as_slice()), (3, b"last")] {
                for password in [None, Some(b"wrong".as_slice())] {
                    let archive = archive.with(|_| reading::password(password));
                    assert_eq!(
                        reading::read(&archive, name).unwrap().unwrap(),
                        name.repeat(100),
                        "{format}"
                    );
                    assert_eq!(
                        reading::read_at(&archive, index).unwrap(),
                        name.repeat(100),
                        "{format}"
                    );
                }
            }
            assert_eq!(
                reading::read(&archive, b"secret").unwrap_err().kind(),
                ErrorKind::PasswordRequired
            );
            assert_eq!(
                reading::read_at(&archive, 2).unwrap_err().kind(),
                ErrorKind::PasswordRequired
            );
            assert_eq!(
                reading::read(
                    &archive.with(|options| options.password(b"password")),
                    b"secret"
                )
                .unwrap()
                .unwrap(),
                b"secret".repeat(100)
            );
            assert!(reading::read(
                &archive.with(|options| options.password(b"wrong")),
                b"secret"
            )
            .is_err());
            assert_eq!(
                archive.test().unwrap_err().kind(),
                ErrorKind::PasswordRequired
            );
            assert_eq!(reading::read(&archive, b"missing").unwrap(), None);
            assert_eq!(reading::read(&archive, b"directory").unwrap(), None);
            assert_eq!(
                reading::read_at(&archive, 0).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn solid_selection_stops_after_target_but_verifies_encrypted_predecessors() {
    for format in ArchiveVersion::ALL {
        let archive = mixed(format, true, false);
        assert_eq!(
            reading::read(&archive, b"first").unwrap().unwrap(),
            b"first".repeat(100)
        );
        assert_eq!(reading::read_at(&archive, 1).unwrap(), b"first".repeat(100));
        assert_eq!(
            reading::read(&archive, b"last").unwrap_err().kind(),
            ErrorKind::PasswordRequired
        );
        assert_eq!(
            reading::read_at(&archive, 3).unwrap_err().kind(),
            ErrorKind::PasswordRequired
        );
        assert_eq!(
            reading::read(
                &archive.with(|options| options.password(b"password")),
                b"last"
            )
            .unwrap()
            .unwrap(),
            b"last".repeat(100)
        );
        assert!(
            reading::read(&archive.with(|options| options.password(b"wrong")), b"last").is_err()
        );
    }
}

#[test]
fn selection_preserves_target_integrity_and_last_duplicate_name_identity() {
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar29)
            .solid(solid)
            .allow_duplicate_names(true);
        builder
            .add_bytes(b"same".to_vec(), b"first payload".to_vec(), None, None)
            .unwrap();
        builder
            .add_bytes(b"same".to_vec(), b"second payload".to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        corrupt_checksum(&mut bytes, b"same");
        let archive = Archive::open(bytes).unwrap();
        assert_eq!(
            reading::read_at(&archive, 0).unwrap_err().kind(),
            ErrorKind::ChecksumMismatch
        );
        if solid {
            assert_eq!(
                reading::read(&archive, b"same").unwrap_err().kind(),
                ErrorKind::ChecksumMismatch
            );
        } else {
            assert_eq!(
                reading::read(&archive, b"same").unwrap().unwrap(),
                b"second payload"
            );
            assert_eq!(reading::read_at(&archive, 1).unwrap(), b"second payload");
        }
        assert_eq!(
            archive.test().unwrap_err().kind(),
            ErrorKind::ChecksumMismatch
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn option_bearing_reads_apply_budgets_to_selected_payloads_and_solid_dependencies() {
    for format in ArchiveVersion::ALL {
        for solid in [false, true] {
            let archive = mixed(format, solid, false);
            let required = if solid { 1500 } else { 400 };
            let options = ReadOptions::new()
                .password(b"password")
                .max_total_output_bytes(required);
            let given = archive.with(|_| options.clone());
            for _ in 0..2 {
                assert_eq!(
                    reading::read(&given, b"last").unwrap().unwrap(),
                    b"last".repeat(100)
                );
                assert_eq!(reading::read_at(&given, 3).unwrap(), b"last".repeat(100));
            }
            let limited = given.with(|options| options.max_total_output_bytes(required - 1));
            assert!(
                reading::read(&limited, b"last").is_err(),
                "{format}, solid={solid}"
            );
            assert_eq!(
                reading::read_at(&limited, 3).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            let member_limit = given.with(|options| options.max_member_output_bytes(400));
            assert_eq!(reading::read(&member_limit, b"last").is_err(), solid);
            assert!(given
                .with(|options| options.max_total_output_bytes(1499))
                .test()
                .is_err());
            given
                .with(|options| options.max_total_output_bytes(1500))
                .test()
                .unwrap();
            // Failed policy-bearing calls do not retain policy in the archive.
            archive
                .with(|options| options.password(b"password"))
                .test()
                .unwrap();
        }
    }
}

#[test]
fn option_bearing_lookup_keeps_duplicate_identity_and_checks_cancellation_before_empty_selection() {
    use rars::ReadCancellation;
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .allow_duplicate_names(true);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"first".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"same".to_vec(), b"second".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), Vec::new(), None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let given = archive.with(|options| options.max_member_output_bytes(5));
    assert_eq!(reading::read_at(&given, 1).unwrap(), b"first");
    assert!(reading::read(&given, b"same").is_err());
    let zero = given.with(|options| options.max_total_output_bytes(0));
    assert_eq!(reading::read(&zero, b"empty").unwrap(), Some(Vec::new()));
    assert!(zero.get(b"missing").unwrap().is_none());
    assert_eq!(
        reading::read_at(&zero, 0).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    let token = ReadCancellation::new();
    token.cancel();
    let cancelled = given.with(|options| options.cancellation(&token));
    for name in [b"same".as_slice(), b"empty"] {
        assert_eq!(
            reading::read(&cancelled, name).unwrap_err().kind(),
            ErrorKind::Cancelled
        );
    }
    for index in [1, 3] {
        assert_eq!(
            reading::read_at(&cancelled, index).unwrap_err().kind(),
            ErrorKind::Cancelled
        );
    }
    assert_eq!(
        cancelled.read_many([]).unwrap_err().kind(),
        ErrorKind::Cancelled
    );
    assert_eq!(cancelled.test().unwrap_err().kind(), ErrorKind::Cancelled);
}

#[test]
fn option_bearing_helpers_keep_rar5_dictionary_admission() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).compression_level(Some(1));
    builder
        .add_bytes(b"file".to_vec(), b"repeated".repeat(1000), None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let given = archive.with(|options| options.max_rar50_dictionary_bytes(0));
    assert_eq!(
        reading::read(&given, b"file").unwrap_err().kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(
        reading::read_at(&given, 0).unwrap_err().kind(),
        ErrorKind::ResourceLimit
    );
    assert_eq!(given.test().unwrap_err().kind(), ErrorKind::ResourceLimit);
    archive.test().unwrap();
}

#[test]
fn a_read_going_past_a_failed_member_empties_only_that_one() {
    use rars::ExtractionErrorAction::Continue;
    let payloads = [&b"first payload"[..], b"second payload", b"third payload"];
    for format in ArchiveVersion::ALL {
        let mut builder = Builder::new(format).allow_duplicate_names(true).store(true);
        for payload in payloads {
            builder
                .add_bytes(b"same".to_vec(), payload.to_vec(), None, None)
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        let at = bytes
            .windows(payloads[1].len())
            .position(|window| window == payloads[1])
            .unwrap();
        bytes[at] ^= 1;
        let mut damaged = payloads[1].to_vec();
        damaged[0] ^= 1;
        let archive = Archive::open(bytes).unwrap();
        for salvage in [false, true] {
            let handler = |_: &rars::ArchiveMember, _: &rars::Error| Ok(Continue);
            let options = ReadOptions::new()
                .salvage(salvage)
                .on_member_error(&handler);
            let failed = if salvage { damaged.clone() } else { Vec::new() };
            assert_eq!(
                read_all_at(&archive.with(|_| options), &[2, 0, 1, 1]).unwrap(),
                [
                    payloads[2].to_vec(),
                    payloads[0].to_vec(),
                    failed.clone(),
                    failed
                ],
                "{format} salvage={salvage}"
            );
        }
    }
}
