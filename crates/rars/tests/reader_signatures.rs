#![cfg(feature = "write")]

use crate::scratch;

use rars::{detect_archive_family, find_archive_start, rar15_40, rar50, ArchiveReadOptions, Error};

#[test]
fn rar5_path_parser_reports_missing_files_and_missing_signatures() {
    let root = scratch::case("rar5-path-input-errors");
    let path = root.join("missing.rar");
    let error = rar50::Archive::parse_path(&path).unwrap_err();
    assert!(matches!(error.root_cause(), Error::Io(io) if io.kind == std::io::ErrorKind::NotFound));

    std::fs::write(&path, b"ordinary bytes, with no RAR marker").unwrap();
    assert!(matches!(
        rar50::Archive::parse_path(&path),
        Err(Error::UnsupportedSignature)
    ));

    let cancelled = rars::ReadCancellation::new();
    cancelled.cancel();
    assert!(matches!(
        rar50::Archive::parse_path_with_options(
            &path,
            ArchiveReadOptions::new().with_cancellation(&cancelled)
        ),
        Err(Error::Cancelled)
    ));
    let signature = detect_archive_family(b"Rar!\x1a\x07\x01\0").unwrap();
    assert!(matches!(
        rar50::Archive::parse_path_with_signature(
            &path,
            signature,
            ArchiveReadOptions::new().with_cancellation(&cancelled)
        ),
        Err(Error::Cancelled)
    ));
}

#[cfg(target_pointer_width = "32")]
#[test]
fn rar5_path_parser_rejects_sparse_archives_above_native_size() {
    let root = scratch::case("rar5-native32-sparse-size");
    let path = root.join("large.rar");
    let mut file = std::fs::File::create(&path).unwrap();
    std::io::Write::write_all(&mut file, b"Rar!\x1a\x07\x01\0").unwrap();
    file.set_len(u64::from(u32::MAX) + 1).unwrap();
    drop(file);

    let signature = detect_archive_family(b"Rar!\x1a\x07\x01\0").unwrap();
    for result in [
        rar50::Archive::parse_path(&path),
        rar50::Archive::parse_path_with_signature(&path, signature, ArchiveReadOptions::new()),
    ] {
        assert!(matches!(
            result,
            Err(Error::InvalidHeader("RAR 5 archive size overflows usize"))
        ));
    }
}

#[test]
fn typed_path_parsers_validate_explicit_signatures_and_sfx_offsets() {
    let legacy = include_bytes!("fixtures/rar15_40/rar300/stored_multivol_rar300.rar");
    let modern = include_bytes!("fixtures/rar50/stored.rar");
    let root = scratch::case("reader-signature-boundaries");
    let prefix = b"an SFX stub without a RAR signature";
    for (is_modern, bytes) in [(false, legacy.as_slice()), (true, modern.as_slice())] {
        let mut image = prefix.to_vec();
        image.extend_from_slice(bytes);
        let path = root.join(if is_modern {
            "modern.rar"
        } else {
            "legacy.rar"
        });
        std::fs::write(&path, &image).unwrap();
        let signature = find_archive_start(&image, image.len()).unwrap();
        assert_eq!(signature.offset, prefix.len());
        if is_modern {
            for archive in [
                rar50::Archive::parse_path(&path).unwrap(),
                rar50::Archive::parse_path_with_signature_and_password(&path, signature, None)
                    .unwrap(),
            ] {
                assert_eq!(archive.sfx_offset, prefix.len());
                let file = archive.files().next().unwrap();
                assert_eq!(
                    file.packed_data(&archive).unwrap(),
                    b"Hello, RAR 5.0 fixture world.\n"
                );
            }
            assert!(matches!(
                rar50::Archive::parse(legacy),
                Err(Error::UnsupportedSignature)
            ));
            let wrong = detect_archive_family(legacy).unwrap();
            assert!(matches!(
                rar50::Archive::parse_path_with_signature(&path, wrong, ArchiveReadOptions::new()),
                Err(Error::UnsupportedSignature)
            ));
        } else {
            for archive in [
                rar15_40::Archive::parse_path(&path).unwrap(),
                rar15_40::Archive::parse_path_with_signature_and_password(&path, signature, None)
                    .unwrap(),
            ] {
                assert_eq!(archive.sfx_offset, prefix.len());
                assert!(archive.files().next().is_some());
            }
            assert!(matches!(
                rar15_40::Archive::parse(modern),
                Err(Error::UnsupportedSignature)
            ));
            let wrong = detect_archive_family(modern).unwrap();
            assert!(matches!(
                rar15_40::Archive::parse_path_with_signature(
                    &path,
                    wrong,
                    ArchiveReadOptions::new()
                ),
                Err(Error::UnsupportedSignature)
            ));
        }
        for offset in [prefix.len() + 1, image.len(), image.len() + 1, usize::MAX] {
            let mut invalid = signature;
            invalid.offset = offset;
            let result = if is_modern {
                rar50::Archive::parse_path_with_signature(&path, invalid, ArchiveReadOptions::new())
                    .map(|_| ())
            } else {
                rar15_40::Archive::parse_path_with_signature(
                    &path,
                    invalid,
                    ArchiveReadOptions::new(),
                )
                .map(|_| ())
            };
            assert!(result.is_err(), "offset {offset}");
        }
        std::fs::write(
            &path,
            if is_modern {
                legacy.as_slice()
            } else {
                modern.as_slice()
            },
        )
        .unwrap();
        let result = if is_modern {
            rar50::Archive::parse_path(&path).map(|_| ())
        } else {
            rar15_40::Archive::parse_path(&path).map(|_| ())
        };
        assert!(matches!(result, Err(Error::UnsupportedSignature)));
    }
}

#[test]
fn legacy_stored_member_reports_source_truncation_after_header_read() {
    let root = scratch::case("legacy-source-truncation");
    let path = root.join("truncated.rar");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar30).compression_level(Some(0));
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    std::fs::write(&path, builder.to_bytes().unwrap()).unwrap();
    let archive = rar15_40::Archive::parse_path(&path).unwrap();
    let file = archive.files().next().unwrap();
    assert!(file.is_stored());
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len((file.packed_range.start + 2) as u64)
        .unwrap();
    let mut output = Vec::new();
    let error = file.write_to(&archive, None, &mut output).unwrap_err();
    assert!(matches!(
        error.root_cause(),
        Error::Io(io) if io.kind == std::io::ErrorKind::UnexpectedEof
    ));
    assert_eq!(output, b"pa");
}

#[test]
fn explicit_legacy_signatures_still_require_the_exact_marker_block() {
    let root = scratch::case("legacy-marker-admission");
    let path = root.join("marker.rar");
    let legacy = include_bytes!("fixtures/rar15_40/rar300/stored_multivol_rar300.rar");
    let signature = detect_archive_family(legacy).unwrap();
    let mut wrong_size = legacy[..7].to_vec();
    wrong_size[5] = 8;
    wrong_size.push(0);
    for bytes in [legacy[7..20].to_vec(), wrong_size] {
        std::fs::write(&path, bytes).unwrap();
        let error = rar15_40::Archive::parse_path_with_signature(
            &path,
            signature,
            ArchiveReadOptions::new(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidHeader("RAR 1.5 marker block is invalid")
        ));
    }
}

#[test]
fn seekable_legacy_parser_retains_historical_protection_headers() {
    let root = scratch::case("legacy-protect-header");
    let path = root.join("protected.rar");
    let bytes = include_bytes!("fixtures/rar15_40/rar250_protect_head_rr5.rar");
    std::fs::write(&path, bytes).unwrap();
    let memory = rar15_40::Archive::parse(bytes).unwrap();
    let seekable = rar15_40::Archive::parse_path(&path).unwrap();
    assert!(memory
        .blocks
        .iter()
        .any(|b| matches!(b, rar15_40::Block::Protect(_))));
    assert_eq!(memory.blocks, seekable.blocks);
}

#[test]
fn source_failure_while_reading_legacy_main_header_stays_an_io_error() {
    struct Reader {
        bytes: std::io::Cursor<Vec<u8>>,
        main_reads: usize,
    }
    impl std::io::Read for Reader {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            // The main header starts at byte 7. Detecting the signature reads
            // it once; the next read that reaches it is the parser's.
            let start = self.bytes.position();
            if start <= 7 && start + output.len() as u64 > 7 {
                self.main_reads += 1;
                if self.main_reads == 2 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "main header read failed",
                    ));
                }
            }
            std::io::Read::read(&mut self.bytes, output)
        }
    }
    impl std::io::Seek for Reader {
        fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
            std::io::Seek::seek(&mut self.bytes, from)
        }
    }
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar30);
    builder
        .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let error = rars::ArchiveReader::read_reader(Reader {
        bytes: std::io::Cursor::new(builder.to_bytes().unwrap()),
        main_reads: 0,
    })
    .unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Io);
    assert!(error.to_string().contains("main header read failed"));
}

/// A signature may start at the scan limit, so a scan has to read past it.
#[test]
fn an_sfx_stub_up_to_the_scan_limit_opens_from_memory_a_path_and_a_reader() {
    use rars::{ArchiveReader, SFX_SCAN_LIMIT};
    let archive = include_bytes!("fixtures/rar50/stored.rar");
    let root = scratch::case("reader-sfx-scan-limit");
    let path = root.join("sfx.rar");
    for (stub, opens) in [
        (SFX_SCAN_LIMIT - 7, true),
        (SFX_SCAN_LIMIT, true),
        (SFX_SCAN_LIMIT + 1, false),
    ] {
        let mut image = vec![0x90; stub];
        image.extend_from_slice(archive);
        std::fs::write(&path, &image).unwrap();
        for (input, result) in [
            ("memory", ArchiveReader::read(&image)),
            ("path", ArchiveReader::read_path(&path)),
            (
                "reader",
                ArchiveReader::read_reader(std::io::Cursor::new(image.clone())),
            ),
        ] {
            match result {
                Ok(archive) => {
                    assert!(opens, "{input} stub={stub}");
                    assert!(archive.members().count() > 0, "{input} stub={stub}");
                }
                Err(error) => {
                    assert!(!opens, "{input} stub={stub}: {error}");
                    assert_eq!(error, Error::UnsupportedSignature, "{input} stub={stub}");
                }
            }
        }
    }
}
