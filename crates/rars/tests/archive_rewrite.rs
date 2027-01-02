#![cfg(feature = "write")]

use crate::scratch;
use rars::filename::LegacyNameEncoding;
use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ErrorKind, ExtractionErrorAction,
    ReadCancellation, ReadOptions, RewriteMode, VolumeStart, WriteCancellation, WriterResources,
};

const MODES: [RewriteMode; 4] = [
    RewriteMode::Keep,
    RewriteMode::Recompress,
    RewriteMode::Convert(ArchiveVersion::Rar50),
    RewriteMode::Convert(ArchiveVersion::Rar70),
];

fn packed(version: ArchiveVersion, members: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(version);
    for (name, data) in members {
        add(&mut builder, name, data);
    }
    builder.to_bytes().unwrap()
}

fn add(builder: &mut Builder, name: &[u8], data: &[u8]) {
    builder
        .add_bytes(name.to_vec(), data.to_vec(), None, None)
        .unwrap();
}

fn contents(archive: &Archive<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let members = archive.members().unwrap().iter();
    let read = |member: &ArchiveMember| (member.meta.name.clone(), archive.read(member).unwrap());
    members.map(read).collect()
}

fn member(name: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (name.to_vec(), data.to_vec())
}

fn over(rewrite: Builder) -> rars::Result<()> {
    rewrite.write_over(&WriterResources::default(), None)
}

#[test]
fn a_damaged_member_matters_only_while_its_own_data_is_wanted() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        add(&mut builder, b"good", b"good data");
        add(&mut builder, b"damaged", b"damaged data");
        let mut bytes = builder.to_bytes().unwrap();
        let at = bytes.windows(12).position(|at| at == b"damaged data");
        bytes[at.unwrap()] ^= 1;
        let archive = Archive::open(bytes).unwrap();
        for mode in [
            RewriteMode::Recompress,
            RewriteMode::Convert(ArchiveVersion::Rar50),
        ] {
            let mut removed = archive.rewrite(mode).unwrap();
            let mut replaced = removed.clone();
            let error = removed.to_bytes().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);

            removed.remove(b"damaged").unwrap();
            let bytes = removed.to_bytes().unwrap();
            let written = contents(&Archive::open(bytes).unwrap());
            assert_eq!(written, [member(b"good", b"good data")]);

            let source = rars::EntrySource::from_bytes(b"new data".to_vec());
            replaced.set_source(b"damaged", source).unwrap();
            let bytes = replaced.to_bytes().unwrap();
            let written = contents(&Archive::open(bytes).unwrap());
            let expected = [
                member(b"good", b"good data"),
                member(b"damaged", b"new data"),
            ];
            assert_eq!(written, expected);
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_copied_member_can_be_encrypted_and_is_coded_again() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let bytes = packed(version, &[(b"a", b"first"), (b"b", b"second")]);
        let mut rewrite = Archive::open(bytes)
            .unwrap()
            .rewrite(RewriteMode::Keep)
            .unwrap();
        rewrite
            .set_entry_encryption(b"b", Some(b"secret".to_vec()), None)
            .unwrap();
        let bytes = rewrite.to_bytes().unwrap();
        let options = ReadOptions::new().password(&b"secret"[..]);
        let written = Archive::open_with_options(bytes, options).unwrap();
        let members = written.members().unwrap();
        assert!(!members[0].meta.is_encrypted && members[1].meta.is_encrypted);
        assert_eq!(
            contents(&written),
            [member(b"a", b"first"), member(b"b", b"second")]
        );
    }
}

#[test]
fn a_rewrite_can_be_edited_and_written_again() {
    let archive = Archive::open(packed(ArchiveVersion::Rar50, &[(b"a", b"first")])).unwrap();
    for mode in MODES {
        let mut rewrite = archive.rewrite(mode).unwrap();
        let once = rewrite.to_bytes().unwrap();
        assert_eq!(rewrite.to_bytes().unwrap(), once);
        add(&mut rewrite, b"b", b"second");
        let bytes = rewrite.to_bytes().unwrap();
        assert_eq!(contents(&Archive::open(bytes).unwrap()).len(), 2);
    }
}

#[test]
fn every_way_of_writing_decodes_what_is_to_be_compressed() {
    use rars::rar50::CollectedVolumes;

    let root = scratch::case("archive-rewrite-writes");
    let data = crate::data::xorshift(9000, 5);
    let archive = Archive::open(packed(ArchiveVersion::Rar50, &[(b"a", &data)])).unwrap();
    let rewrite = archive.rewrite(RewriteMode::Recompress).unwrap();
    let resources = WriterResources::default();
    let expected = [member(b"a", &data)];
    let path = root.join("one.rar");
    rewrite.write_to_path(&path, None).unwrap();
    let mut streamed = Vec::new();
    rewrite.write_to(&mut streamed, &resources, None).unwrap();
    let collected = rewrite.to_bytes_with_resources(&resources, None).unwrap();
    let file = std::fs::read(&path).unwrap();
    for bytes in [rewrite.to_bytes().unwrap(), file, streamed, collected] {
        assert_eq!(contents(&Archive::open(bytes).unwrap()), expected);
    }

    let set = rewrite.volume_size(Some(4096));
    let mut sink = CollectedVolumes::new();
    set.write_volumes_to(&mut sink, &resources, None).unwrap();
    let first = root.join("set.part1.rar");
    let paths = set.write_volumes_to_path(&first, false, &resources, None);
    assert!(paths.unwrap().len() > 2);
    assert_eq!(contents(&Archive::open(&first).unwrap()), expected);
    for volumes in [set.build_volumes(None).unwrap(), sink.take()] {
        assert_eq!(contents(&Archive::open(volumes).unwrap()), expected);
    }
}

#[test]
fn a_level_given_after_rewriting_is_used_for_what_is_compressed() {
    let text: Vec<u8> = (0..4000u32)
        .flat_map(|n| (n * n % 977).to_string().into_bytes())
        .collect();
    let archive = Archive::open(packed(ArchiveVersion::Rar50, &[(b"a", &text)])).unwrap();
    for mode in [
        RewriteMode::Recompress,
        RewriteMode::Convert(ArchiveVersion::Rar50),
    ] {
        let rewrite = || archive.rewrite(mode).unwrap();
        let stored = rewrite().compression_level(Some(0)).to_bytes().unwrap();
        let fast = rewrite().compression_level(Some(1)).to_bytes().unwrap();
        let best = rewrite().compression_level(Some(5)).to_bytes().unwrap();
        assert!(stored.len() > text.len() && fast.len() < stored.len() && best.len() < fast.len());
        for bytes in [stored, fast, best] {
            assert_eq!(
                contents(&Archive::open(bytes).unwrap()),
                [member(b"a", &text)]
            );
        }
    }
}

#[test]
fn an_archive_converts_to_rar_5_or_7_alone() {
    let members: [(&[u8], &[u8]); 2] = [(b"a", b"first"), (b"b", b"second")];
    for from in ArchiveVersion::ALL {
        let archive = Archive::open(packed(from, &members)).unwrap();
        for to in ArchiveVersion::ALL {
            let converted = archive.rewrite(RewriteMode::Convert(to));
            if !matches!(to, ArchiveVersion::Rar50 | ArchiveVersion::Rar70) {
                let error = converted.unwrap_err();
                assert_eq!(
                    error.kind(),
                    ErrorKind::UnsupportedFeature,
                    "{from} to {to}"
                );
                continue;
            }
            let converted = converted.unwrap();
            assert_eq!(converted.format(), to);
            let written = Archive::open(converted.to_bytes().unwrap()).unwrap();
            let expected = [member(b"a", b"first"), member(b"b", b"second")];
            assert_eq!(contents(&written), expected, "{from} to {to}");
        }
    }
}

#[test]
fn converting_to_rar_7_can_use_a_dictionary_rar_5_has_no_size_for() {
    let text = b"some text ".repeat(300);
    let archive = Archive::open(packed(ArchiveVersion::Rar29, &[(b"a", &text)])).unwrap();
    let converted = |to| {
        let builder = archive.rewrite(RewriteMode::Convert(to)).unwrap();
        builder.dictionary_size(Some(192 * 1024)).to_bytes()
    };
    assert!(converted(ArchiveVersion::Rar50).is_err());
    let written = Archive::open(converted(ArchiveVersion::Rar70).unwrap()).unwrap();
    assert_eq!(contents(&written), [member(b"a", &text)]);
    let kept = written.rewrite(RewriteMode::Keep).unwrap();
    assert_eq!(kept.format(), ArchiveVersion::Rar70);
}

#[test]
fn what_keeping_would_lose_is_named_and_refused_but_converted() {
    let mut bytes = b"MZ-stub".to_vec();
    bytes.extend(packed(ArchiveVersion::Rar50, &[(b"a", b"data")]));
    let archive = Archive::open(bytes).unwrap();
    let issues = archive.rewrite_preservation_issues();
    assert_eq!(issues, ["SFX executable prefix"]);
    assert!(archive.rewrite(RewriteMode::Keep).is_err());
    assert!(archive.rewrite(RewriteMode::Recompress).is_err());
    let converted = archive
        .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
        .unwrap();
    let bytes = converted.to_bytes().unwrap();
    assert_eq!(
        contents(&Archive::open(bytes).unwrap()),
        [member(b"a", b"data")]
    );
}

#[test]
fn an_archive_cut_short_is_not_rewritten_without_the_rest() {
    let handler = |_: &ArchiveMember, _: &Error| Ok(ExtractionErrorAction::Continue);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let noise = crate::data::xorshift(400, 9);
        let mut bytes = packed(version, &[(b"a", b"first"), (b"b", &noise)]);
        bytes.truncate(bytes.len() - 200);
        let options = ReadOptions::new().on_member_error(&handler);
        let archive = Archive::open_with_options(bytes, options).unwrap();
        for mode in MODES {
            let error = archive.rewrite(mode).unwrap_err();
            assert_eq!(*error.root_cause(), Error::TooShort, "{version} {mode:?}");
        }
    }
}

#[test]
fn arriving_volumes_are_refused_before_any_is_taken() {
    let archive = Archive::open(packed(ArchiveVersion::Rar50, &[(b"a", b"data")])).unwrap();
    let arriving = archive.arriving(std::iter::from_fn(|| panic!("a volume was taken")));
    let error = arriving
        .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
        .unwrap_err();
    assert!(matches!(error, Error::InvalidArgument(_)), "{error}");
}

#[test]
fn a_write_has_a_cancellation_of_its_own() {
    let bytes = packed(ArchiveVersion::Rar50, &[(b"a", b"data")]);
    let (opening, writing) = (ReadCancellation::new(), WriteCancellation::new());
    let options = ReadOptions::new().cancellation(&opening);
    let archive = Archive::open_with_options(bytes, options).unwrap();
    let rewrite = archive.rewrite(RewriteMode::Recompress).unwrap();
    opening.cancel();
    let resources = WriterResources::default().with_cancellation(writing.clone());
    rewrite.to_bytes_with_resources(&resources, None).unwrap();
    writing.cancel();
    let error = rewrite
        .to_bytes_with_resources(&resources, None)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Cancelled);
}

#[test]
fn an_archive_is_written_over_with_what_was_added_in_place() {
    let root = scratch::case("archive-rewrite-over");
    let path = root.join("archive.rar");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for mode in [RewriteMode::Keep, RewriteMode::Recompress] {
            let members = [
                (&b"a"[..], &b"first"[..]),
                (b"b", b"second"),
                (b"c", b"third"),
            ];
            std::fs::write(&path, packed(version, &members)).unwrap();
            let archive = Archive::open(&path).unwrap();
            let mut rewrite = archive.rewrite(mode).unwrap();
            rewrite = rewrite.allow_duplicate_names(true);
            add(&mut rewrite, b"new", b"fourth");
            add(&mut rewrite, b"a", b"fifth");
            rewrite.replace_same_named().unwrap();
            over(rewrite).unwrap();
            let expected = [
                member(b"a", b"fifth"),
                member(b"b", b"second"),
                member(b"c", b"third"),
                member(b"new", b"fourth"),
            ];
            assert_eq!(contents(&Archive::open(&path).unwrap()), expected);
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        }
    }
}

#[test]
fn a_failed_write_over_leaves_the_archive_as_it_was() {
    let root = scratch::case("archive-rewrite-over-fails");
    let path = root.join("archive.rar");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    add(&mut builder, b"a", b"some data");
    let mut bytes = builder.to_bytes().unwrap();
    let at = bytes.windows(9).position(|at| at == b"some data");
    bytes[at.unwrap()] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let archive = Archive::open(&path).unwrap();
    let rewrite = archive.rewrite(RewriteMode::Recompress).unwrap();
    assert_eq!(
        over(rewrite).unwrap_err().kind(),
        ErrorKind::ChecksumMismatch
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
}

#[test]
#[cfg(unix)]
fn writing_over_keeps_permissions_and_follows_a_link() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let root = scratch::case("archive-rewrite-over-link");
    std::fs::create_dir(root.join("real")).unwrap();
    let (path, link) = (root.join("real/archive.rar"), root.join("link.rar"));
    std::fs::write(&path, packed(ArchiveVersion::Rar50, &[(b"a", b"data")])).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    symlink("real/archive.rar", &link).unwrap();
    let mut rewrite = Archive::open(&link)
        .unwrap()
        .rewrite(RewriteMode::Keep)
        .unwrap();
    add(&mut rewrite, b"b", b"more");
    over(rewrite).unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(contents(&Archive::open(&path).unwrap()).len(), 2);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
}

#[test]
fn only_one_file_opened_from_a_path_is_written_over() {
    let root = scratch::case("archive-rewrite-over-refused");
    let bytes = packed(ArchiveVersion::Rar50, &[(b"a", b"data")]);
    let rewrite = Archive::open(bytes).unwrap().rewrite(RewriteMode::Keep);
    let error = over(rewrite.unwrap()).unwrap_err();
    assert!(matches!(error, Error::InvalidArgument(_)), "{error}");

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    add(&mut builder, b"a", &[7; 9000]);
    let first = root.join("set.part1.rar");
    let resources = WriterResources::default();
    let paths = builder
        .write_volumes_to_path(&first, false, &resources, None)
        .unwrap();
    let before: Vec<_> = paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let rewrite = Archive::open(&first)
        .unwrap()
        .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50));
    let error = over(rewrite.unwrap()).unwrap_err();
    assert!(matches!(error, Error::InvalidArgument(_)), "{error}");
    let after: Vec<_> = paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    assert_eq!(after, before);

    let alone = ReadOptions::new().start(VolumeStart::OnlyThis);
    let alone = Archive::open_with_options(&first, alone).unwrap();
    assert!(alone
        .rewrite(RewriteMode::Convert(ArchiveVersion::Rar50))
        .is_err());
}

fn names_left(rewrite: &Builder) -> Vec<String> {
    let names = rewrite.names();
    names.map(|name| name.escape_ascii().to_string()).collect()
}

#[test]
fn removing_a_name_takes_what_is_inside_it_but_nothing_added() {
    let bytes = packed(
        ArchiveVersion::Rar50,
        &[
            (b"dir/a", b"1"),
            (b"dir/sub/b", b"2"),
            (b"dirt", b"3"),
            (b"c", b"4"),
            (b"d", b"5"),
        ],
    );
    let mut rewrite = Archive::open(bytes)
        .unwrap()
        .rewrite(RewriteMode::Keep)
        .unwrap();
    add(&mut rewrite, b"dir/new", b"6");
    rewrite.rename(b"c", b"renamed".to_vec()).unwrap();
    let unmatched = rewrite
        .remove_named(&[&b"dir"[..], b"c", b"none", b"d", b"dir/a"])
        .unwrap();
    assert_eq!(unmatched, [1, 2]);
    assert_eq!(names_left(&rewrite), ["dirt", "renamed", "dir/new"]);
}

#[test]
fn legacy_names_are_matched_as_their_encoding_reads_them() {
    // "ä" and "é" in code page 437.
    let bytes = packed(
        ArchiveVersion::Rar29,
        &[(b"\x84", b"1"), (b"\x82", b"2"), (b"plain", b"3")],
    );
    for (encoding, unmatched) in [(None, vec![0]), (Some(LegacyNameEncoding::Cp437), vec![])] {
        let options = ReadOptions::new().legacy_name_encoding(encoding);
        let archive = Archive::open_with_options(bytes.clone(), options).unwrap();
        let mut rewrite = archive.rewrite(RewriteMode::Keep).unwrap();
        // Members are known by their place in the archive, not in the builder.
        let plain = rewrite.entry_id(b"plain").unwrap();
        let first = rewrite.member_ids().next().unwrap();
        rewrite.move_before_by_id(plain, first).unwrap();
        assert_eq!(rewrite.remove_named(&["ä"]).unwrap(), unmatched);
        add(&mut rewrite, "é".as_bytes(), b"new");
        rewrite.replace_same_named().unwrap();
        let left = rewrite.names().count();
        assert_eq!(left, if encoding.is_some() { 2 } else { 4 });
    }
}

#[test]
#[cfg(feature = "encryption")]
fn an_encrypted_member_left_out_of_a_partial_set_needs_no_password() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .volume_size(Some(4096));
    add(&mut builder, b"locked", &[7; 6000]);
    add(&mut builder, b"open", b"data");
    builder
        .set_entry_encryption(b"locked", Some(b"secret".to_vec()), None)
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert_eq!(volumes.len(), 2);
    assert!(Archive::open(&volumes[..])
        .unwrap()
        .has_encrypted_members()
        .unwrap());
    let options = ReadOptions::new().leave_out_incomplete(true);
    let late = Archive::open_with_options(volumes[1].clone(), options).unwrap();
    assert!(!late.has_encrypted_members().unwrap());
}

#[test]
fn a_directory_is_removed_with_names_that_are_not_utf8() {
    let names = [&b"dir/\xff"[..], b"dir/a", b"\xfe/b", b"c"];
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    for name in names {
        add(&mut builder, &rars::filename::encode_rar50(name), b"data");
    }
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let mut rewrite = archive.rewrite(RewriteMode::Keep).unwrap();
    let unmatched = rewrite.remove_named(&[&b"dir"[..], b"\xfe"]).unwrap();
    assert!(unmatched.is_empty());
    assert_eq!(names_left(&rewrite), ["c"]);
}

#[test]
fn decoding_a_member_whose_size_only_the_last_volume_says_is_reported_and_can_be_cancelled() {
    use crate::stdin_volume_sets::{build_set, from_stdin};
    use rars::{WriteOperation, WriteProgress, WriteProgressEvent};
    use std::sync::Mutex;

    struct Cancelling(Mutex<Vec<u64>>, usize);

    impl WriteProgress for Cancelling {
        fn report(&self, event: WriteProgressEvent<'_>) {
            if let WriteProgressEvent::Advanced {
                operation: WriteOperation::Staging,
                completed_bytes,
                ..
            } = event
            {
                self.0.lock().unwrap().push(completed_bytes);
            }
        }

        fn is_cancelled(&self) -> bool {
            self.0.lock().unwrap().len() >= self.1
        }
    }

    let data = crate::data::xorshift(200_000, 3);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for stored in [false, true] {
            let volumes = from_stdin(build_set(version, stored, &data));
            let archive = Archive::open(volumes).unwrap();
            let convert = RewriteMode::Convert(ArchiveVersion::Rar50);
            let rewrite = archive.rewrite(convert).unwrap();
            let case = format!("{version} stored={stored}");

            let whole = Cancelling(Mutex::default(), usize::MAX);
            let bytes = rewrite.to_bytes_with_progress(Some(&whole)).unwrap();
            let written = Archive::open(bytes).unwrap();
            assert_eq!(contents(&written)[0].1, data, "{case}");
            let counts = whole.0.into_inner().unwrap();
            assert_eq!(counts.last(), Some(&200_000), "{case}: {counts:?}");
            let steps = counts.windows(2).map(|pair| pair[1] - pair[0]);
            assert!(steps.max() <= Some(64 * 1024), "{case}: {counts:?}");

            let first = Cancelling(Mutex::default(), 1);
            let error = rewrite.to_bytes_with_progress(Some(&first)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Cancelled, "{case}");
            assert_eq!(first.0.into_inner().unwrap().len(), 1, "{case}");
        }
    }
}
