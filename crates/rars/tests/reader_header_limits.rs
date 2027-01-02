#![cfg(feature = "write")]

use crate::scratch;
use rars::{
    rar13, rar15_40, rar50, Archive, ArchiveFamily, ArchiveVersion, Builder, Error, ErrorKind,
    Input, ReadOptions,
};
use std::io::Cursor;
use std::path::Path;

fn headers(archive: &Archive<'_>, raw: &[u8]) -> Vec<u64> {
    if let Some(a) = archive.as_rar13() {
        return std::iter::once(a.main.head_size as u64)
            .chain(a.entries.iter().map(|e| e.header.head_size as u64))
            .collect();
    }
    if let Some(a) = archive.as_rar15_40() {
        let mut sizes = vec![a.main.head_size as u64];
        for b in &a.blocks {
            let h = match b {
                rars::rar15_40::Block::File(f) => &f.block,
                rars::rar15_40::Block::NewSub(s) => &s.file.block,
                rars::rar15_40::Block::Comment(c) => &c.block,
                rars::rar15_40::Block::Protect(p) => &p.block,
                rars::rar15_40::Block::End(e) => &e.block,
                rars::rar15_40::Block::Unknown(h) => h,
                _ => unreachable!(),
            };
            // A nested main comment is represented separately in blocks.
            if h.offset >= 7 + a.main.head_size as usize {
                sizes.push(h.head_size as u64);
            }
        }
        return sizes;
    }
    let a = archive.as_rar50().unwrap();
    let size = |h: &rars::rar50::BlockHeader| {
        4 + u64::from((64 - h.header_size.leading_zeros()).div_ceil(7).max(1)) + h.header_size
    };
    let mut sizes = Vec::new();
    if a.main.encrypted_headers {
        // Generated archive-encryption headers have a one-byte size.
        let declared = raw[a.sfx_offset + 12];
        assert!(declared < 128);
        sizes.push(5 + u64::from(declared));
    }
    sizes.push(size(&a.main.block));
    sizes.extend(a.blocks.iter().map(|b| {
        size(match b {
            rars::rar50::Block::File(f) | rars::rar50::Block::Service(f) => &f.block,
            rars::rar50::Block::End(e) => &e.block,
            rars::rar50::Block::Unknown(h) => h,
            _ => unreachable!(),
        })
    }));
    sizes
}

fn parsed<T>(result: rars::Result<T>) -> rars::Result<()> {
    result.map(drop)
}

fn typed_reads(raw: &[u8], path: &Path, options: &ReadOptions<'_>) -> [rars::Result<()>; 3] {
    let options = || options.clone();
    let owned = raw.to_vec();
    match Archive::open(raw.to_vec()).unwrap().family() {
        ArchiveFamily::Rar13 => [
            parsed(rar13::Archive::parse_with_options(raw, options())),
            parsed(rar13::Archive::parse_owned_with_options(owned, options())),
            parsed(rar13::Archive::parse_path_with_options(path, options())),
        ],
        ArchiveFamily::Rar15To40 => [
            parsed(rar15_40::Archive::parse_with_options(raw, options())),
            parsed(rar15_40::Archive::parse_owned_with_options(
                owned,
                options(),
            )),
            parsed(rar15_40::Archive::parse_path_with_options(path, options())),
        ],
        ArchiveFamily::Rar50Plus => [
            parsed(rar50::Archive::parse_with_options(raw, options())),
            parsed(rar50::Archive::parse_owned_with_options(owned, options())),
            parsed(rar50::Archive::parse_path_with_options(path, options())),
        ],
        _ => unreachable!(),
    }
}

#[test]
fn header_limits_cover_families_entry_points_sfx_and_fresh_calls() {
    let dir = scratch::case("header-limits");
    let path = dir.join("archive.rar");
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
        let mut b = Builder::new(format).store(true);
        for name in [b"first".as_slice(), b"second".as_slice()] {
            b.add_bytes(name.to_vec(), vec![42; 64], None, None)
                .unwrap();
        }
        let original = b.to_bytes().unwrap();
        let expected = Archive::open(original.clone()).unwrap();
        let sizes = headers(&expected, &original);
        let count = sizes.len() as u64;
        let bytes = sizes.iter().sum::<u64>();
        for sfx in [false, true] {
            let mut raw = if sfx {
                b"MZ small test stub".to_vec()
            } else {
                vec![]
            };
            raw.extend_from_slice(&original);
            std::fs::write(&path, &raw).unwrap();
            for (max_count, max_bytes) in [
                (None, None),
                (Some(count), Some(bytes)),
                (Some(u64::MAX), Some(u64::MAX)),
                (Some(count - 1), None),
                (None, Some(bytes - 1)),
                (Some(0), Some(0)),
                (None, Some(0)),
            ] {
                let options = ReadOptions::new()
                    .max_header_count(max_count)
                    .max_header_bytes(max_bytes);
                let reject_count = max_count.is_some_and(|n| n < count);
                let reject_bytes = max_bytes.is_some_and(|n| n < bytes);
                let opened = [
                    Archive::open_with_options(raw.clone(), options.clone()),
                    Archive::open_with_options(
                        Input::reader(Cursor::new(raw.clone())),
                        options.clone(),
                    ),
                    Archive::open_with_options(&path, options.clone()),
                    // Options are configuration, not mutable shared accounting.
                    Archive::open_with_options(raw.clone(), options.clone()),
                ];
                let opened = opened.map(|result| {
                    result.map(|a| {
                        assert_eq!(a.members().unwrap().len(), 2);
                        // Parser policy must not become an extraction-output quota.
                        a.test().unwrap();
                    })
                });
                for result in opened.into_iter().chain(typed_reads(&raw, &path, &options)) {
                    if !reject_count && !reject_bytes {
                        result.unwrap();
                        continue;
                    }
                    let e = result.unwrap_err();
                    assert_eq!(e.kind(), ErrorKind::ResourceLimit, "{format:?}: {e}");
                    assert!(matches!(e, Error::AtArchiveOffset { .. }));
                    if reject_count {
                        assert!(
                            matches!(e.root_cause(), Error::LimitExceeded(rars::LimitDetail { kind: rars::LimitKind::HeaderCount, limit, required, .. })
                            if *required == limit+1)
                        );
                    } else {
                        let required = if max_bytes == Some(0) {
                            sizes[0]
                        } else {
                            bytes
                        };
                        assert!(
                            matches!(e.root_cause(), Error::LimitExceeded(rars::LimitDetail { kind: rars::LimitKind::HeaderBytes, required:r, .. }) if *r==required)
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn comments_and_encrypted_headers_are_charged_once_by_plaintext_size() {
    let dir = scratch::case("encrypted-header-limits");
    let path = dir.join("archive.rar");
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for encrypted in [false, true] {
            if encrypted && !cfg!(feature = "encryption") {
                continue;
            }
            if encrypted && matches!(format, ArchiveVersion::Rar14 | ArchiveVersion::Rar29) {
                continue;
            }
            let comment =
                (!(encrypted && format == ArchiveVersion::Rar30)).then(|| b"comment".repeat(30));
            let mut b = Builder::new(format)
                .store(true)
                .comment(comment.clone())
                .password(encrypted.then(|| b"secret".to_vec()))
                .header_encryption(encrypted);
            b.add_bytes(b"file".to_vec(), vec![42; 16], None, None)
                .unwrap();
            let raw = b.to_bytes().unwrap();
            std::fs::write(&path, &raw).unwrap();
            let options = ReadOptions::new().password(b"secret");
            let a = Archive::open_with_options(raw.clone(), options.clone()).unwrap();
            let sizes = headers(&a, &raw);
            let bytes = sizes.iter().sum::<u64>();
            let count = sizes.len() as u64;
            for (max_count, max_bytes) in [
                (Some(count), Some(bytes)),
                (Some(count - 1), None),
                (None, Some(bytes - 1)),
            ] {
                let options = options
                    .clone()
                    .max_header_count(max_count)
                    .max_header_bytes(max_bytes);
                for result in [
                    Archive::open_with_options(raw.clone(), options.clone()),
                    Archive::open_with_options(&path, options.clone()),
                ] {
                    if max_count == Some(count - 1) || max_bytes == Some(bytes - 1) {
                        assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceLimit);
                    } else {
                        let a = result.unwrap();
                        assert_eq!(a.comment().unwrap(), comment);
                        a.test().unwrap();
                    }
                }
            }
        }
    }
}

#[test]
fn unknown_headers_count_and_existing_tail_handling_stays_tolerant() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut b = Builder::new(format).store(true);
        b.add_bytes(b"file".to_vec(), vec![42; 32], None, None)
            .unwrap();
        let mut raw = b.to_bytes().unwrap();
        let a = Archive::open(raw.clone()).unwrap();
        if let Some(a) = a.as_rar15_40() {
            let h = &a.files().next().unwrap().block;
            raw[h.offset + 2] = 0x7f;
            let crc =
                rars::crc32::crc32(&raw[h.offset + 2..h.offset + h.head_size as usize]) as u16;
            raw[h.offset..h.offset + 2].copy_from_slice(&crc.to_le_bytes());
        } else if let Some(a) = a.as_rar50() {
            let h = &a.files().next().unwrap().block;
            assert!(h.header_size < 128);
            raw[h.offset + 5] = 0x7f;
            let crc = rars::crc32::crc32(&raw[h.offset + 4..h.offset + 5 + h.header_size as usize]);
            raw[h.offset..h.offset + 4].copy_from_slice(&crc.to_le_bytes());
        }
        let a = Archive::open(raw.clone()).unwrap();
        if format != ArchiveVersion::Rar14 {
            assert_eq!(a.members().unwrap().len(), 0);
        }
        let sizes = headers(&a, &raw);
        let count = sizes.len() as u64;
        let bytes = sizes.iter().sum::<u64>();
        // Short tails are ignored by legacy iteration; RAR5 stops at its end
        // record. Neither should consume an extra header allowance.
        raw.extend_from_slice(&[0x12, 0x34]);
        Archive::open_with_options(
            raw.clone(),
            ReadOptions::new()
                .max_header_count(count)
                .max_header_bytes(bytes),
        )
        .unwrap();
        let e =
            Archive::open_with_options(raw.clone(), ReadOptions::new().max_header_count(count - 1))
                .unwrap_err();
        assert!(
            matches!(e.root_cause(),Error::LimitExceeded(rars::LimitDetail { kind: rars::LimitKind::HeaderCount, required, .. }) if *required==count)
        );
    }
}

#[test]
fn physical_volume_parses_have_independent_allowances() {
    for format in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut b = Builder::new(format).store(true).volume_size(Some(512));
        b.add_bytes(b"split".to_vec(), vec![42; 2048], None, None)
            .unwrap();
        let raw_volumes = b.build_volumes(None).unwrap();
        assert!(raw_volumes.len() > 1);
        let sizes: Vec<_> = raw_volumes
            .iter()
            .map(|raw| headers(&Archive::open(raw.clone()).unwrap(), raw))
            .collect();
        let count = sizes.iter().map(Vec::len).max().unwrap() as u64;
        let bytes: u64 = sizes.iter().map(|sizes| sizes.iter().sum()).max().unwrap();
        let options = ReadOptions::new()
            .max_header_count(count)
            .max_header_bytes(bytes);
        let set = Archive::open_with_options(raw_volumes, options).unwrap();
        set.with(|options| options.max_header_count(0).max_header_bytes(0))
            .test()
            .unwrap();
    }
}

#[test]
fn directories_and_empty_members_still_consume_header_allowance() {
    let mut b = Builder::new(ArchiveVersion::Rar50).store(true);
    b.add_directory(b"dir".to_vec(), None, None).unwrap();
    b.add_bytes(b"empty".to_vec(), vec![], None, None).unwrap();
    let raw = b.to_bytes().unwrap();
    assert_eq!(
        Archive::open(raw.clone()).unwrap().members().unwrap().len(),
        2
    );
    let e = Archive::open_with_options(raw.clone(), ReadOptions::new().max_header_count(2))
        .unwrap_err();
    assert!(matches!(
        e.root_cause(),
        Error::LimitExceeded(rars::LimitDetail {
            kind: rars::LimitKind::HeaderCount,
            limit: 2,
            required: 3,
            ..
        })
    ));
}
