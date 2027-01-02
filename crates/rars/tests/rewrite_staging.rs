#![cfg(feature = "write")]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::data::xorshift;
use crate::rewriting::Rewriting;
use crate::scratch;
#[cfg(feature = "encryption")]
use rars::ArchiveReadOptions;
use rars::{
    Archive, ArchiveReader, ArchiveVersion, Builder, Error, ErrorKind, ParsedFile, RewriteMode,
    WriteOperation, WriteProgressEvent,
};
use std::path::Path;
use std::sync::{Arc, Mutex};

fn write_decoding(rewrite: &Builder, path: &Path) -> rars::Result<Vec<Vec<u8>>> {
    let staging = scratch::case("rewrite-write-decoding");
    let decoded = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&decoded);
    let progress = move |event: WriteProgressEvent<'_>| {
        if let WriteProgressEvent::EntryFinished {
            operation: WriteOperation::Staging,
            name,
            ..
        } = event
        {
            seen.lock().unwrap().push(name.to_vec());
        }
    };
    let rewrite = rewrite
        .clone()
        .staging_directory(Some(staging.to_path_buf()));
    rewrite.write_to_path(path, Some(&progress))?;
    assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    let decoded = decoded.lock().unwrap().clone();
    Ok(decoded)
}

/// A set of `first`, `large` and `last`, with `large` split over it and damaged in volume 2.
fn damaged_set(version: ArchiveVersion, solid: bool) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version).solid(solid).volume_size(Some(8192));
    for (name, data) in [
        (&b"first"[..], b"first payload".to_vec()),
        (b"large", xorshift(20_000, 5)),
        (b"last", b"last payload".to_vec()),
    ] {
        builder
            .add_bytes(name.to_vec(), data, None, Some(0o100644))
            .unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 2);
    volumes[1][4096] ^= 1;
    volumes
}

/// Rewrites a set to one RAR 5 archive at `output`, without the member named `dropped`.
fn rewrite_set(volumes: &[Vec<u8>], dropped: &[u8], output: &Path) -> rars::Result<()> {
    let mut rewrite =
        Archive::open(volumes)?.rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))?;
    rewrite.remove(dropped)?;
    rewrite.write_to_path(output, None)
}

#[test]
fn a_damaged_split_member_that_is_not_wanted_is_passed_over() {
    let root = scratch::case("rewrite-damaged-split");
    let output = root.join("out.rar");
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut volumes = damaged_set(version, false);
        let link = version == ArchiveVersion::Rar29;
        if link {
            // Conversion reads the links before it knows what is wanted.
            edit_legacy_header(volumes.last_mut().unwrap(), b"last", |header| {
                header[28..32].copy_from_slice(&0o120777u32.to_le_bytes());
            });
        }
        rewrite_set(&volumes, b"large", &output).unwrap();
        let written = ArchiveReader::read_path(&output).unwrap();
        let names: Vec<_> = written.members().map(|m| m.meta.name.clone()).collect();
        assert_eq!(names, [&b"first"[..], b"last"], "{version}");
        assert_eq!(
            written.read_member(b"first", None).unwrap().unwrap(),
            b"first payload"
        );
        if link {
            let last = written.members().nth(1).unwrap();
            let target = &last.supported_redirection().unwrap().target_name;
            assert_eq!(target, b"last payload");
        } else {
            let last = written.read_member(b"last", None).unwrap().unwrap();
            assert_eq!(last, b"last payload", "{version}");
        }

        let volumes: Vec<_> = volumes
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert_eq!(
            rars::read_volume_members_at(&volumes, &[2, 0], None).unwrap(),
            [
                Some(b"last payload".to_vec()),
                Some(b"first payload".to_vec())
            ],
            "{version}"
        );
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_split_member_that_is_not_wanted_needs_no_password() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).volume_size(Some(8192));
        for (name, data) in [
            (&b"locked"[..], xorshift(20_000, 5)),
            (b"open", b"open payload".to_vec()),
        ] {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        }
        builder
            .set_entry_encryption(b"locked", Some(b"password".to_vec()), None)
            .unwrap();
        let volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|bytes| ArchiveReader::read_owned(bytes).unwrap())
            .collect();
        assert_eq!(
            rars::read_volume_members_at(&volumes, &[1], None).unwrap(),
            [Some(b"open payload".to_vec())],
            "{version}"
        );
        let error = rars::read_volume_members_at(&volumes, &[0], None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PasswordRequired, "{version}");
    }
}

/// Three volumes of one whole member each, so no split shows that one is missing.
fn set_without_splits(version: ArchiveVersion) -> Vec<Vec<u8>> {
    (7900..8192)
        .find_map(|len| {
            let mut builder = Builder::new(version).store(true).volume_size(Some(8192));
            for name in [b"a", b"b", b"c"] {
                builder
                    .add_bytes(name.to_vec(), xorshift(len, 7), None, None)
                    .unwrap();
            }
            let volumes = builder.build_volumes(None).unwrap();
            let whole = volumes.len() == 3
                && volumes.iter().all(|bytes| {
                    let volume = ArchiveReader::read_owned(bytes.clone()).unwrap();
                    let members: Vec<_> = volume.members().collect();
                    matches!(&members[..], [member]
                        if !member.meta.is_split_before && !member.meta.is_split_after)
                });
            whole.then_some(volumes)
        })
        .expect("a size that fills a volume")
}

#[test]
fn a_damaged_set_is_rewritten_whole_or_not_at_all() {
    let root = scratch::case("rewrite-damaged-set");
    let output = root.join("out.rar");
    let refused = |volumes: &[Vec<u8>], dropped: &[u8], case: &str| {
        std::fs::write(&output, b"as it was").unwrap();
        let error = rewrite_set(volumes, dropped, &output).unwrap_err();
        assert_eq!(std::fs::read(&output).unwrap(), b"as it was", "{case}");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1, "{case}");
        error
    };
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for (solid, dropped) in [(false, &b"first"[..]), (true, b"first"), (true, b"large")] {
            let case = format!(
                "{version}, solid={solid}, dropped {}",
                dropped.escape_ascii()
            );
            let volumes = damaged_set(version, solid);
            let error = refused(&volumes, dropped, &case);
            assert_eq!(error.kind(), ErrorKind::ChecksumMismatch, "{case}: {error}");
            assert_eq!(error.volume_index(), Some(1), "{case}: {error}");
            assert!(error.to_string().contains("'large'"), "{case}: {error}");

            let error = refused(&volumes[..volumes.len() - 1], dropped, &case);
            assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
            assert_eq!(error.volume_index(), Some(volumes.len() - 1), "{case}");
        }
    }
    // RAR 1.5 and 2.0 volumes have no end block to say that another follows.
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let case = version.to_string();
        let mut volumes = set_without_splits(version);
        let error = refused(&volumes[..2], b"a", &case);
        assert_eq!(*error.root_cause(), Error::MissingVolume, "{case}");
        assert_eq!(error.volume_index(), Some(2), "{case}");
        volumes.remove(1);
        let error = refused(&volumes, b"c", &case);
        assert_eq!(*error.root_cause(), Error::VolumeOutOfOrder, "{case}");
        assert_eq!(error.volume_index(), Some(1), "{case}");
    }
}

/// The link comes after a member split across volumes, which its solid history needs whole.
#[test]
fn a_solid_legacy_set_with_a_symlink_is_converted() {
    let large = xorshift(12_000, 9);
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .solid(true)
        .volume_size(Some(8192));
    for (name, data) in [
        (&b"large"[..], large.clone()),
        (b"link", b"../target".to_vec()),
        (b"last", b"last payload".to_vec()),
    ] {
        builder
            .add_bytes(name.to_vec(), data, None, Some(0o100755))
            .unwrap();
    }
    let mut volumes = builder.build_volumes(None).unwrap();
    assert_eq!(volumes.len(), 2);
    // The builder writes no symlink into a legacy set.
    edit_legacy_header(&mut volumes[1], b"link", |header| {
        header[28..32].copy_from_slice(&0o120777u32.to_le_bytes());
    });
    let converted = rewritten(
        Archive::open(volumes).unwrap(),
        RewriteMode::Convert(ArchiveVersion::Rar50),
    );
    let link = converted.members().nth(1).unwrap();
    let link = link.supported_redirection().unwrap();
    assert_eq!(link.target_name, b"../target");
    for (name, data) in [(&b"large"[..], &large[..]), (b"last", b"last payload")] {
        assert_eq!(converted.read_member(name, None).unwrap().unwrap(), data);
    }
}

/// Each file's name and packed bytes, in archive order.
#[cfg(all(feature = "encryption", feature = "recovery"))]
fn packed_files(archive: &ParsedFile) -> Vec<(Vec<u8>, Vec<u8>)> {
    let ParsedFile::Rar50Plus(archive) = archive else {
        unreachable!("only RAR 5 sources are copied")
    };
    archive
        .files()
        .filter(|file| !file.is_directory())
        .map(|file| (file.name.clone(), file.packed_data(archive).unwrap()))
        .collect()
}

#[cfg(feature = "encryption")]
fn copying_source(
    settings: impl Fn(Builder) -> Builder,
    path: &Path,
    password: Option<&[u8]>,
) -> ParsedFile {
    let mut builder = settings(Builder::new(ArchiveVersion::Rar50).compression_level(Some(3)));
    builder
        .add_bytes(b"text".to_vec(), b"some text\n".repeat(2000), None, None)
        .unwrap();
    builder
        .add_directory(b"directory".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"directory/noise".to_vec(), xorshift(5000, 7), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), Vec::new(), None, None)
        .unwrap();
    builder
        .set_file_comment(b"text", Some(b"a comment".to_vec()))
        .unwrap();
    builder.write_to_path(path, None).unwrap();
    ArchiveReader::read_path_with_options(
        path,
        ArchiveReadOptions::with_optional_password(password),
    )
    .unwrap()
}

#[test]
#[cfg(all(feature = "encryption", feature = "recovery"))]
fn copying_rewrites_keep_packed_data_and_add_members() {
    let password = Some(&b"secret"[..]);
    type Settings = fn(Builder) -> Builder;
    let cases: [(&str, Settings, Option<&[u8]>); 4] = [
        ("plain", |builder| builder, None),
        (
            "encrypted",
            |builder| builder.password(Some(b"secret".to_vec())),
            password,
        ),
        (
            "headers-encrypted",
            |builder| {
                builder
                    .password(Some(b"secret".to_vec()))
                    .header_encryption(true)
            },
            password,
        ),
        (
            "hashed-indexed-recoverable",
            |builder| {
                builder
                    .blake2sp(true)
                    .quick_open(true)
                    .recovery_percent(Some(3))
            },
            None,
        ),
    ];
    for (case, settings, password) in cases {
        let root = scratch::case(&format!("rewrite-copying-{case}"));
        let source = copying_source(settings, &root.join("source.rar"), password);
        let mut rewrite = source.rewrite(password, RewriteMode::Keep).unwrap();
        let builder = &mut rewrite;
        builder
            .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
            .unwrap();
        if let Some(password) = password {
            let id = builder.entry_id(b"added").unwrap();
            builder
                .set_entry_encryption_by_id(id, Some(password.to_vec()), None)
                .unwrap();
        }
        let path = root.join("output.rar");
        let decoded = write_decoding(&rewrite, &path).unwrap();
        assert!(decoded.is_empty(), "{case}: every file is copied");
        // A stream output holds every block until the main header is settled,
        // and writes the same archive.
        let streamed = rewrite.to_bytes().unwrap();
        let options = ArchiveReadOptions::with_optional_password(password);
        let output = ArchiveReader::read_path_with_options(&path, options).unwrap();
        assert!(output.rewrite_issues().is_empty(), "{case}");
        let expected = packed_files(&source);
        let mut written = packed_files(&output);
        let added = written.pop().unwrap();
        assert_eq!(added.0, b"added");
        assert_eq!(written, expected, "{case}: packed data is copied as it is");
        for (name, data) in [
            (&b"text"[..], b"some text\n".repeat(2000)),
            (b"directory/noise", xorshift(5000, 7)),
            (b"empty", Vec::new()),
            (b"added", b"added text\n".repeat(100)),
        ] {
            let read = output.read_member(name, password).unwrap().unwrap();
            assert_eq!(read, data, "{case}: {}", String::from_utf8_lossy(name));
        }
        let comments = output.member_comments(password).unwrap();
        assert_eq!(comments[0].as_deref(), Some(&b"a comment"[..]), "{case}");
        let mut streamed =
            packed_files(&ArchiveReader::read_owned_with_options(streamed, options).unwrap());
        assert_eq!(streamed.pop().unwrap().0, b"added");
        assert_eq!(streamed, expected, "{case}: streamed");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn copying_rewrites_code_what_cannot_be_copied() {
    let root = scratch::case("rewrite-copying-fallbacks");
    // A solid archive's members continue each other's dictionary.
    let solid = copying_source(|builder| builder.solid(true), &root.join("solid.rar"), None);
    let rewrite = solid.rewrite(None, RewriteMode::Keep).unwrap();
    let decoded = write_decoding(&rewrite, &root.join("output.rar")).unwrap();
    assert_eq!(decoded.len(), 3);

    // A wrong password leaves encrypted files to the decoder, which refuses it.
    let mut builder = Builder::new(ArchiveVersion::Rar50).password(Some(b"secret".to_vec()));
    for name in ["one", "two", "three"] {
        builder
            .add_bytes(name.into(), name.repeat(100).into_bytes(), None, None)
            .unwrap();
    }
    let encrypted = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let rewrite = encrypted
        .rewrite(Some(b"wrong"), RewriteMode::Keep)
        .unwrap();
    let error = rewrite.to_bytes().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BadPassword, "{error}");

    // A copied file given a source of its own is coded from that source, and a
    // solid builder refuses the ones that are still copied.
    let plain = copying_source(|builder| builder, &root.join("plain.rar"), None);
    let mut builder = plain.rewrite(None, RewriteMode::Keep).unwrap();
    builder
        .set_source(b"text", rars::EntrySource::from_bytes(b"replaced".to_vec()))
        .unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        output.read_member(b"text", None).unwrap().unwrap(),
        b"replaced"
    );
    assert_eq!(
        output
            .read_member(b"directory/noise", None)
            .unwrap()
            .unwrap(),
        xorshift(5000, 7)
    );
    let error = builder.solid(true).to_bytes().unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "solid output with copied members: {error:?}"
    );
}

/// Each RAR 1.3-4.x file's name and packed bytes, in archive order.
fn legacy_packed_files(archive: &ParsedFile) -> Vec<(Vec<u8>, Vec<u8>)> {
    if let Some(rar13) = archive.as_rar13() {
        return rar13
            .entries
            .iter()
            .filter(|entry| !entry.is_directory())
            .map(|entry| {
                let mut packed = Vec::new();
                entry.write_packed_data(rar13, &mut packed).unwrap();
                (entry.name.clone(), packed)
            })
            .collect();
    }
    let legacy = archive.as_rar15_40().unwrap();
    legacy
        .files()
        .filter(|file| !file.is_directory())
        .map(|file| (file.name.clone(), file.packed_data(legacy).unwrap()))
        .collect()
}

#[cfg(feature = "encryption")]
fn legacy_copying_source(
    version: ArchiveVersion,
    settings: impl Fn(Builder) -> Builder,
    comment: bool,
    path: &Path,
    password: Option<&[u8]>,
) -> ParsedFile {
    let mut builder = settings(Builder::new(version).compression_level(Some(3)));
    builder
        .add_bytes(b"text".to_vec(), b"some text\n".repeat(2000), None, None)
        .unwrap();
    builder
        .add_directory(b"directory".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"directory/noise".to_vec(), xorshift(5000, 7), None, None)
        .unwrap();
    builder
        .add_bytes(b"empty".to_vec(), Vec::new(), None, None)
        .unwrap();
    if comment {
        builder
            .set_file_comment(b"text", Some(b"a comment".to_vec()))
            .unwrap();
    }
    builder.write_to_path(path, None).unwrap();
    ArchiveReader::read_path_with_options(
        path,
        ArchiveReadOptions::with_optional_password(password),
    )
    .unwrap()
}

#[cfg(feature = "encryption")]
fn add_copying(
    source: &ParsedFile,
    path: &Path,
    password: Option<&[u8]>,
) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut rewrite = source.rewrite(password, RewriteMode::Keep).unwrap();
    let builder = &mut rewrite;
    builder
        .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
        .unwrap();
    if let Some(password) = password {
        let id = builder.entry_id(b"added").unwrap();
        builder
            .set_entry_encryption_by_id(id, Some(password.to_vec()), None)
            .unwrap();
    }
    let decoded = write_decoding(&rewrite, path).unwrap();
    (decoded, rewrite.to_bytes().unwrap())
}

#[test]
#[cfg(feature = "encryption")]
fn copying_rewrites_keep_legacy_packed_data_and_add_members() {
    let secret = Some(&b"secret"[..]);
    type Settings = fn(Builder) -> Builder;
    let plain: Settings = |builder| builder;
    let encrypted: Settings = |builder| builder.password(Some(b"secret".to_vec()));
    let headers_encrypted: Settings = |builder| {
        builder
            .password(Some(b"secret".to_vec()))
            .header_encryption(true)
    };
    /// Format, settings, password and how many files are coded again.
    type Case = (
        ArchiveVersion,
        &'static str,
        Settings,
        Option<&'static [u8]>,
        usize,
    );
    // RAR 1.3 to 2.0 encryption has no salt and no password check, so their
    // encrypted files are coded again; from RAR 1.5 an empty one decodes to
    // nothing under any key and is copied.
    let cases: [Case; 9] = [
        (ArchiveVersion::Rar14, "plain", plain, None, 0),
        (ArchiveVersion::Rar14, "encrypted", encrypted, secret, 3),
        (ArchiveVersion::Rar15, "plain", plain, None, 0),
        (ArchiveVersion::Rar15, "encrypted", encrypted, secret, 2),
        (ArchiveVersion::Rar20, "plain", plain, None, 0),
        (ArchiveVersion::Rar20, "encrypted", encrypted, secret, 2),
        (ArchiveVersion::Rar29, "plain", plain, None, 0),
        (ArchiveVersion::Rar29, "encrypted", encrypted, secret, 0),
        (
            ArchiveVersion::Rar29,
            "headers-encrypted",
            headers_encrypted,
            secret,
            0,
        ),
    ];
    for (version, case, settings, password, coded) in cases {
        let case = format!("{version:?}-{case}");
        let root = scratch::case(&format!("rewrite-copying-legacy-{case}"));
        // Reference readers refuse file comments under encrypted headers.
        let comment = case != "Rar29-headers-encrypted";
        let source = legacy_copying_source(
            version,
            settings,
            comment,
            &root.join("source.rar"),
            password,
        );
        let path = root.join("output.rar");
        let (decoded, streamed) = add_copying(&source, &path, password);
        assert_eq!(decoded.len(), coded, "{case}: files coded again");
        let options = ArchiveReadOptions::with_optional_password(password);
        let output = ArchiveReader::read_path_with_options(&path, options).unwrap();
        assert!(output.rewrite_issues().is_empty(), "{case}");
        let expected = legacy_packed_files(&source);
        let mut written = legacy_packed_files(&output);
        assert_eq!(written.pop().unwrap().0, b"added", "{case}");
        if coded == 0 {
            assert_eq!(written, expected, "{case}: packed data is copied as it is");
        } else if coded == 2 {
            assert_eq!(written[2], expected[2], "{case}: the empty file is copied");
        }
        for (name, data) in [
            (&b"text"[..], b"some text\n".repeat(2000)),
            (b"directory/noise", xorshift(5000, 7)),
            (b"empty", Vec::new()),
            (b"added", b"added text\n".repeat(100)),
        ] {
            let read = output.read_member(name, password).unwrap().unwrap();
            assert_eq!(read, data, "{case}: {}", String::from_utf8_lossy(name));
        }
        if comment {
            let comments = output.member_comments(password).unwrap();
            assert_eq!(comments[0].as_deref(), Some(&b"a comment"[..]), "{case}");
        }
        let streamed = ArchiveReader::read_owned_with_options(streamed, options).unwrap();
        let mut streamed = legacy_packed_files(&streamed);
        assert_eq!(streamed.pop().unwrap().0, b"added", "{case}");
        assert_eq!(streamed, written, "{case}: streamed");
    }
}

#[test]
#[cfg(feature = "encryption")]
fn copying_legacy_rewrites_code_what_cannot_be_copied() {
    let root = scratch::case("rewrite-copying-legacy-fallbacks");
    // A solid archive's members continue each other's dictionary.
    for version in [ArchiveVersion::Rar14, ArchiveVersion::Rar29] {
        let solid = legacy_copying_source(
            version,
            |builder| builder.solid(true),
            false,
            &root.join(format!("solid-{version:?}.rar")),
            None,
        );
        let rewrite = solid.rewrite(None, RewriteMode::Keep).unwrap();
        let decoded = write_decoding(&rewrite, &root.join("output.rar")).unwrap();
        assert_eq!(decoded.len(), 3, "{version:?}");
    }

    // A wrong password leaves encrypted files to the decoder, which refuses it.
    let mut builder = Builder::new(ArchiveVersion::Rar29).password(Some(b"secret".to_vec()));
    for name in ["one", "two", "three"] {
        builder
            .add_bytes(name.into(), name.repeat(100).into_bytes(), None, None)
            .unwrap();
    }
    let encrypted = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let rewrite = encrypted
        .rewrite(Some(b"wrong"), RewriteMode::Keep)
        .unwrap();
    let error = rewrite.to_bytes().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BadPassword, "{error}");

    // A file under another password has a salt of its own, which the password
    // given does not open, so only that file is coded again.
    let secret = Some(&b"secret"[..]);
    let mut rewrite = encrypted.rewrite(secret, RewriteMode::Keep).unwrap();
    let builder = &mut rewrite;
    builder
        .add_bytes(b"other".to_vec(), b"other".repeat(100), None, None)
        .unwrap();
    let id = builder.entry_id(b"other").unwrap();
    builder
        .set_entry_encryption_by_id(id, Some(b"other".to_vec()), None)
        .unwrap();
    let mixed = root.join("mixed.rar");
    let decoded = write_decoding(&rewrite, &mixed).unwrap();
    assert!(decoded.is_empty());
    let mixed = ArchiveReader::read_path(&mixed).unwrap();
    let mut rewrite = mixed.rewrite(secret, RewriteMode::Keep).unwrap();
    assert!(rewrite.to_bytes().is_err());
    rewrite.remove(b"other").unwrap();
    let decoded = write_decoding(&rewrite, &root.join("output.rar")).unwrap();
    assert!(decoded.is_empty());

    // A copied file given a source of its own is coded from that source; a
    // solid builder and volume output refuse the ones that are still copied.
    let plain = legacy_copying_source(
        ArchiveVersion::Rar29,
        |builder| builder,
        true,
        &root.join("plain.rar"),
        None,
    );
    let mut builder = plain.rewrite(None, RewriteMode::Keep).unwrap();
    builder
        .set_source(b"text", rars::EntrySource::from_bytes(b"replaced".to_vec()))
        .unwrap();
    let output = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    assert_eq!(
        output.read_member(b"text", None).unwrap().unwrap(),
        b"replaced"
    );
    assert_eq!(
        output
            .read_member(b"directory/noise", None)
            .unwrap()
            .unwrap(),
        xorshift(5000, 7)
    );
    let error = builder.clone().solid(true).to_bytes().unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "solid output with copied members: {error:?}"
    );
    // Volume output refuses file comments too, before it looks at the data.
    for id in builder.member_ids().collect::<Vec<_>>() {
        builder.set_file_comment_by_id(id, None).unwrap();
    }
    let error = builder
        .volume_size(Some(64 * 1024))
        .build_volumes(None)
        .unwrap_err();
    assert!(
        matches!(error, Error::InvalidArgument(_)),
        "volume output with copied members: {error:?}"
    );
}

fn push_legacy_block(out: &mut Vec<u8>, kind: u8, flags: u16, fields: &[u8]) {
    let mut header = vec![kind];
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(7 + fields.len() as u16).to_le_bytes());
    header.extend_from_slice(fields);
    let crc = (rars::crc32::crc32(&header) & 0xffff) as u16;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&header);
}

/// An archive laid out as RAR 3.x writes one with `-m0`: stored files with
/// unpacker 20, yet with extended times.
fn rar3_stored_archive(files: &[(&[u8], &[u8])]) -> Vec<u8> {
    // An odd-second mtime with a fraction, then ctime and atime.
    let mut times = 0xf880u16.to_le_bytes().to_vec();
    times.extend_from_slice(&[0x40, 0x42, 0x0f]);
    times.extend_from_slice(&0x5022_1882u32.to_le_bytes());
    times.extend_from_slice(&0x5d83_a870u32.to_le_bytes());
    rar3_stored_archive_with_times(files, &times)
}

fn rar3_stored_archive_with_times(files: &[(&[u8], &[u8])], times: &[u8]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    push_legacy_block(&mut out, 0x73, 0, &[0; 6]);
    for &(name, data) in files {
        let mut fields = Vec::new();
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.push(3);
        fields.extend_from_slice(&rars::crc32::crc32(data).to_le_bytes());
        fields.extend_from_slice(&0x5022_1882u32.to_le_bytes());
        fields.extend_from_slice(&[20, 0x30]);
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&0o100644u32.to_le_bytes());
        fields.extend_from_slice(name);
        fields.extend_from_slice(times);
        push_legacy_block(&mut out, 0x74, 0x8000 | 0x1000 | 0x0020, &fields);
        out.extend_from_slice(data);
    }
    push_legacy_block(&mut out, 0x7b, 0x4000, &[]);
    out
}

fn member_times(archive: &ParsedFile) -> Vec<(Vec<u8>, rars::FileTimes)> {
    archive
        .members()
        .map(|member| (member.meta.name.clone(), member.times().unwrap()))
        .collect()
}

#[test]
fn rar3_stored_archives_are_added_to_without_losing_extended_times() {
    let text = b"some text\n".repeat(2000);
    let noise = xorshift(5000, 7);
    let bytes = rar3_stored_archive(&[(b"text", &text), (b"noise", &noise)]);
    let source = ArchiveReader::read_owned(bytes).unwrap();
    assert!(
        source.rewrite_issues().is_empty(),
        "{:?}",
        source.rewrite_issues()
    );
    let times = member_times(&source);
    assert!(times
        .iter()
        .all(|(_, times)| times.created.is_some() && times.accessed.is_some()));
    for copy in [true, false] {
        let root = scratch::case(&format!("rewrite-rar3-stored-copy-{copy}"));
        let mode = if copy {
            RewriteMode::Keep
        } else {
            RewriteMode::Recompress
        };
        let mut rewrite = source.rewrite(None, mode).unwrap();
        let builder = &mut rewrite;
        assert_eq!(builder.format(), ArchiveVersion::Rar29, "copy {copy}");
        builder
            .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
            .unwrap();
        let path = root.join("output.rar");
        let decoded = write_decoding(&rewrite, &path).unwrap();
        assert_eq!(decoded.is_empty(), copy, "copy {copy}");
        let output = ArchiveReader::read_path(&path).unwrap();
        assert!(output.rewrite_issues().is_empty(), "copy {copy}");
        let mut written = member_times(&output);
        assert_eq!(written.pop().unwrap().0, b"added", "copy {copy}");
        assert_eq!(written, times, "copy {copy}: times are kept");
        if copy {
            let mut packed = legacy_packed_files(&output);
            packed.pop();
            assert_eq!(
                packed,
                legacy_packed_files(&source),
                "packed data is copied"
            );
            let legacy = output.as_rar15_40().unwrap();
            let versions: Vec<_> = legacy.files().map(|file| file.unp_ver).collect();
            assert_eq!(versions, [20, 20, 29], "copied files keep unpacker 20");
        }
        for (name, data) in [
            (&b"text"[..], &text[..]),
            (b"noise", &noise[..]),
            (b"added", &b"added text\n".repeat(100)[..]),
        ] {
            let read = output.read_member(name, None).unwrap().unwrap();
            assert_eq!(read, data, "copy {copy}: {}", String::from_utf8_lossy(name));
        }
    }
}

#[test]
fn stored_archives_without_extended_times_keep_their_format() {
    for version in [ArchiveVersion::Rar15, ArchiveVersion::Rar20] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"text".to_vec(), b"some text\n".repeat(200), None, None)
            .unwrap();
        let source = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(source.rewrite_issues().is_empty(), "{version:?}");
        let rewrite = source.rewrite(None, RewriteMode::Keep).unwrap();
        assert_eq!(rewrite.format(), version);
    }
}

/// Sets the host byte of the RAR 1.5-4.x file header named `name` and its CRC.
fn set_legacy_host(archive: &mut [u8], name: &[u8], host: u8) {
    edit_legacy_header(archive, name, |header| header[15] = host);
}

fn edit_legacy_header(archive: &mut [u8], name: &[u8], edit: impl FnOnce(&mut [u8])) {
    let mut at = 7;
    while at + 7 <= archive.len() {
        let kind = archive[at + 2];
        let flags = u16::from_le_bytes([archive[at + 3], archive[at + 4]]);
        let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
        let data = if flags & 0x8000 != 0 {
            u32::from_le_bytes(archive[at + 7..at + 11].try_into().unwrap()) as usize
        } else {
            0
        };
        if kind == 0x74 {
            let name_size = usize::from(u16::from_le_bytes([archive[at + 26], archive[at + 27]]));
            if &archive[at + 32..at + 32 + name_size] == name {
                edit(&mut archive[at..at + size]);
                let crc = (rars::crc32::crc32(&archive[at + 2..at + size]) & 0xffff) as u16;
                archive[at..at + 2].copy_from_slice(&crc.to_le_bytes());
                return;
            }
        }
        at += size + data;
    }
    panic!("no file header named {}", String::from_utf8_lossy(name));
}

fn rewritten(source: Archive<'_>, mode: RewriteMode) -> ParsedFile {
    let rewrite = source.rewrite(mode).unwrap();
    ArchiveReader::read_owned(rewrite.to_bytes().unwrap()).unwrap()
}

/// Extraction makes only a Unix host's symlink mode a link.
#[test]
fn a_beos_member_with_a_symlinks_mode_is_rewritten_as_the_file_it_extracts_as() {
    // No link target could hold a NUL.
    let file = b"a file\0";
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar29).solid(solid);
        for name in [&b"before"[..], b"beos", b"unix"] {
            let mode = if name == b"before" {
                0o100644
            } else {
                0o120777
            };
            let data = if name == b"beos" {
                &file[..]
            } else {
                b"target"
            };
            builder
                .add_bytes(name.to_vec(), data.to_vec(), None, Some(mode))
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        set_legacy_host(&mut bytes, b"beos", 5);
        let converted = rewritten(
            Archive::open(bytes).unwrap(),
            RewriteMode::Convert(ArchiveVersion::Rar50),
        );
        let members: Vec<_> = converted.members().collect();
        assert!(!members[1].meta.is_redirection);
        assert_eq!(members[1].meta.file_attr, 0o100777);
        assert_eq!(converted.read_member(b"beos", None).unwrap().unwrap(), file);
        let link = members[2].supported_redirection().unwrap();
        assert_eq!(link.target_name, b"target");
    }
}

/// RAR 5 has nowhere to put the fourth time a RAR 3 header can hold.
#[test]
fn an_archival_time_is_kept_by_a_preserving_rewrite_and_dropped_by_conversion() {
    let mut times = 0x8008u16.to_le_bytes().to_vec();
    times.extend_from_slice(&0x5022_1882u32.to_le_bytes());
    let bytes = rar3_stored_archive_with_times(&[(b"file", b"data")], &times);
    let source = ArchiveReader::read_owned(bytes.clone()).unwrap();
    let modified = source.members().next().unwrap().meta.modification_time();
    assert!(modified.is_some());
    let converted = rewritten(
        Archive::open(bytes.clone()).unwrap(),
        RewriteMode::Convert(ArchiveVersion::Rar50),
    );
    let written = member_times(&converted).pop().unwrap().1;
    assert_eq!(written.modified, modified);
    assert_eq!((written.created, written.accessed), (None, None));
    let kept = rewritten(Archive::open(bytes).unwrap(), RewriteMode::Recompress);
    let raw = |archive: &ParsedFile| {
        let file = archive.as_rar15_40().unwrap().files().next().unwrap();
        file.ext_time.clone()
    };
    assert_eq!(raw(&source), times);
    assert_eq!(raw(&kept), times);
}

fn hosts_and_attributes(archive: &ParsedFile) -> Vec<(Vec<u8>, Option<u64>, u64)> {
    archive
        .members()
        .map(|member| {
            let meta = &member.meta;
            (meta.name.clone(), meta.host_os, meta.file_attr)
        })
        .collect()
}

#[test]
fn legacy_rewrites_keep_each_members_host() {
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let mut builder = Builder::new(version).compression_level(Some(3));
        for name in [&b"win"[..], b"os2", b"dos"] {
            builder
                .add_bytes(name.to_vec(), b"some text\n".repeat(200), None, None)
                .unwrap();
        }
        builder.set_dos_attributes(b"win", 0x22).unwrap();
        builder
            .add_bytes(b"unix".to_vec(), xorshift(3000, 3), None, Some(0o100640))
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        set_legacy_host(&mut bytes, b"win", 2);
        set_legacy_host(&mut bytes, b"os2", 1);
        let source = ArchiveReader::read_owned(bytes).unwrap();
        assert!(
            source.rewrite_issues().is_empty(),
            "{version:?}: {:?}",
            source.rewrite_issues()
        );
        // RAR 1.5 output keeps no Unix host, so its writer gave that member DOS.
        let unix = if version == ArchiveVersion::Rar15 {
            (0, 0x20)
        } else {
            (3, 0o100640)
        };
        let expected = |unix: (u64, u64)| {
            vec![
                (b"win".to_vec(), Some(2), 0x22),
                (b"os2".to_vec(), Some(1), 0x20),
                (b"dos".to_vec(), Some(0), 0x20),
                (b"unix".to_vec(), Some(unix.0), unix.1),
            ]
        };
        assert_eq!(hosts_and_attributes(&source), expected(unix), "{version:?}");

        for copy in [true, false] {
            let root = scratch::case(&format!("rewrite-keeps-host-{version:?}-{copy}"));
            let mode = if copy {
                RewriteMode::Keep
            } else {
                RewriteMode::Recompress
            };
            let mut rewrite = source.rewrite(None, mode).unwrap();
            let builder = &mut rewrite;
            builder
                .add_bytes(b"added".to_vec(), b"added text\n".repeat(100), None, None)
                .unwrap();
            // DOS attributes on a Unix member can't keep its Unix host.
            let unix_id = builder.entry_id(b"unix").unwrap();
            builder.set_dos_attributes_by_id(unix_id, 0x21).unwrap();
            let path = root.join("output.rar");
            let decoded = write_decoding(&rewrite, &path).unwrap();
            assert_eq!(decoded.is_empty(), copy, "copy {copy}");
            let output = ArchiveReader::read_path(&path).unwrap();
            let mut written = hosts_and_attributes(&output);
            assert_eq!(
                written.pop().unwrap(),
                (b"added".to_vec(), Some(0), 0x20),
                "{version:?} copy {copy}: added members keep the builder's host"
            );
            assert_eq!(written, expected((0, 0x21)), "{version:?} copy {copy}");
            for name in [&b"win"[..], b"os2", b"dos", b"unix", b"added"] {
                assert!(
                    output.read_member(name, None).unwrap().is_some(),
                    "{version:?} copy {copy}"
                );
            }
        }
    }
}
