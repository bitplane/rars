#![cfg(feature = "write")]
//! `ParsedFile::extract_to_dir` and `extract_volumes_to_dir` against the
//! expectations the Python binding's `extractall` tests hold it to.

#[cfg(windows)]
use rars::MarkOfTheWeb;
use rars::{
    ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ErrorKind, ExtractDirOptions,
    ExtractionErrorAction, OverwritePolicy, ParsedFile, SymlinkPolicy, Timestamp,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use crate::scratch;
use crate::vint;
use vint::read_vint;

const DIR_TIME: i64 = 1_600_000_000;
const FILE_TIME: i64 = 1_650_000_000;

fn read(bytes: Vec<u8>) -> ParsedFile {
    ArchiveReader::read_owned(bytes).unwrap()
}

fn time(seconds: i64) -> Option<Timestamp> {
    Some(Timestamp::from_unix_seconds(seconds))
}

fn modified(path: &Path) -> SystemTime {
    fs::metadata(path).unwrap().modified().unwrap()
}

/// The time the archive records for `name`, as extraction should restore it.
fn stored_time(archive: &ParsedFile, name: &[u8]) -> SystemTime {
    let member = archive
        .members()
        .find(|member| member.meta.name == name)
        .unwrap();
    SystemTime::try_from(member.meta.modification_time().unwrap()).unwrap()
}

/// Every path under `root`, relative to it, without following links.
fn tree(root: &Path) -> BTreeSet<PathBuf> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeSet<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            found.insert(path.strip_prefix(root).unwrap().to_path_buf());
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                walk(root, &path, found);
            }
        }
    }
    let mut found = BTreeSet::new();
    walk(root, root, &mut found);
    found
}

fn paths(names: &[&str]) -> BTreeSet<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

/// Swaps a RAR 5 member name for one of the same length and repairs the
/// header CRC, giving a well-formed archive the builder would refuse to make.
fn rewrite_rar5_name(archive: &[u8], placeholder: &[u8], replacement: &[u8]) -> Vec<u8> {
    assert_eq!(placeholder.len(), replacement.len());
    let mut patched = archive.to_vec();
    let mut at = 8;
    while at + 4 < archive.len() {
        let body_at = at + 4;
        let mut cursor = body_at;
        let size = read_vint(archive, &mut cursor);
        let body_end = cursor + size as usize;
        let kind = read_vint(archive, &mut cursor);
        let flags = read_vint(archive, &mut cursor);
        if flags & 1 != 0 {
            read_vint(archive, &mut cursor);
        }
        let data_size = if flags & 2 != 0 {
            read_vint(archive, &mut cursor) as usize
        } else {
            0
        };
        if let Some(found) = archive[body_at..body_end]
            .windows(placeholder.len())
            .position(|window| window == placeholder)
        {
            let found = body_at + found;
            patched[found..found + placeholder.len()].copy_from_slice(replacement);
            let crc = rars::crc32::crc32(&patched[body_at..body_end]);
            patched[at..at + 4].copy_from_slice(&crc.to_le_bytes());
            return patched;
        }
        if kind == 5 {
            break;
        }
        at = body_end + data_size;
    }
    panic!("placeholder is not inside any block header");
}

/// A RAR 5 archive with directories, files, symbolic links, Unix and Windows
/// attributes, and a member named `../escape.txt` between the others.
#[cfg(unix)]
fn mixed_rar5() -> Vec<u8> {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_directory(b"unix".to_vec(), time(DIR_TIME), Some(0o755))
        .unwrap();
    builder
        .add_bytes(
            b"unix/file.txt".to_vec(),
            b"unix file".to_vec(),
            time(FILE_TIME),
            Some(0o100644),
        )
        .unwrap();
    builder
        .add_unix_symlink(
            b"unix/link.txt".to_vec(),
            b"file.txt".to_vec(),
            false,
            None,
            None,
        )
        .unwrap();
    builder
        .add_bytes(
            b"ppppppppppppp".to_vec(),
            b"owned".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    builder
        .add_directory(b"windows".to_vec(), time(DIR_TIME), None)
        .unwrap();
    builder.set_dos_attributes(b"windows", 0x10 | 0x02).unwrap();
    builder
        .add_bytes(
            b"windows/readonly.txt".to_vec(),
            b"windows file".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    builder
        .set_dos_attributes(b"windows/readonly.txt", 0x20 | 0x01)
        .unwrap();
    builder
        .add_unix_symlink(
            b"escape.txt".to_vec(),
            b"../outside.txt".to_vec(),
            false,
            None,
            None,
        )
        .unwrap();
    rewrite_rar5_name(
        &builder.to_bytes().unwrap(),
        b"ppppppppppppp",
        b"../escape.txt",
    )
}

/// A member error handler that carries on, recording each member it saw.
fn recorded(
    seen: &Mutex<Vec<(Vec<u8>, ErrorKind)>>,
) -> impl Fn(&rars::ArchiveMember, &rars::Error) -> rars::Result<ExtractionErrorAction> + Sync + '_
{
    move |member, error| {
        seen.lock()
            .unwrap()
            .push((member.meta.name.clone(), error.kind()));
        Ok(ExtractionErrorAction::Continue)
    }
}

#[cfg(unix)]
#[test]
fn mixed_archive_extracts_as_extractall_does() {
    let root = scratch::case("extract-to-dir-mixed");
    let out = root.join("out");
    let archive = read(mixed_rar5());
    let seen = Mutex::new(Vec::new());
    let handler = recorded(&seen);
    let options = ExtractDirOptions::new()
        .with_read_options(ArchiveReadOptions::new().with_member_error_handler(&handler));

    let extracted = archive.extract_to_dir(&out, &options).unwrap();

    // The member climbing out lands inside under what is left of its name; nothing escapes.
    assert_eq!(*seen.lock().unwrap(), vec![]);
    assert!(tree(&root).iter().all(|path| path.starts_with("out")));
    assert_eq!(
        tree(&out),
        paths(&[
            "escape.txt",
            "unix",
            "unix/file.txt",
            "unix/link.txt",
            "windows",
            "windows/readonly.txt",
        ])
    );
    assert_eq!(fs::read(out.join("escape.txt")).unwrap(), b"owned");
    assert_eq!(
        extracted.paths,
        [
            "unix",
            "unix/file.txt",
            "unix/link.txt",
            "escape.txt",
            "windows",
            "windows/readonly.txt",
        ]
        .map(|name| out.join(name))
    );
    assert_eq!(fs::read(out.join("unix/file.txt")).unwrap(), b"unix file");
    assert_eq!(
        fs::read(out.join("windows/readonly.txt")).unwrap(),
        b"windows file"
    );

    // A link that stays inside is created; one that would lead outside is
    // left out and reported, as the binding warns of it.
    assert_eq!(
        fs::read_link(out.join("unix/link.txt")).unwrap(),
        Path::new("file.txt")
    );
    assert_eq!(fs::read(out.join("unix/link.txt")).unwrap(), b"unix file");
    assert_eq!(extracted.skipped_links.len(), 1);
    assert_eq!(extracted.skipped_links[0].name, b"escape.txt");
    assert_eq!(extracted.skipped_links[0].target, b"../outside.txt");

    assert!(fs::metadata(out.join("windows/readonly.txt"))
        .unwrap()
        .permissions()
        .readonly());

    for name in ["unix", "unix/file.txt", "windows", "windows/readonly.txt"] {
        assert_eq!(
            modified(&out.join(name)),
            stored_time(&archive, name.as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn hostile_member_names_are_rewritten_inside_as_unrar_does() {
    let root = scratch::case("extract-to-dir-hostile");
    let drive = Some(if cfg!(windows) {
        "C__windows_x"
    } else {
        "C:_windows_x"
    });
    for (index, (name, expected)) in [
        (b"../escape.txt".as_slice(), Some("escape.txt")),
        (b"a/../../escape.txt", Some("escape.txt")),
        (b"a/b/../c.txt", Some("c.txt")),
        (b"/etc/passwd", Some("etc/passwd")),
        (b"C:\\windows\\x", drive),
        (b"with\0nul.txt", Some("with")),
        (b"..", None),
    ]
    .into_iter()
    .enumerate()
    {
        let placeholder = vec![b'p'; name.len()];
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(placeholder.clone(), b"owned\n".to_vec(), None, None)
            .unwrap();
        let archive = read(rewrite_rar5_name(
            &builder.to_bytes().unwrap(),
            &placeholder,
            name,
        ));
        let case = root.join(index.to_string());
        let out = case.join("out");
        fs::create_dir_all(&out).unwrap();

        let extracted = archive.extract_to_dir(&out, &ExtractDirOptions::default());

        let label = String::from_utf8_lossy(name);
        match expected {
            Some(expected) => {
                let extracted = extracted.unwrap();
                let expected = out.join(expected);
                assert_eq!(extracted.paths, std::slice::from_ref(&expected), "{label}");
                assert_eq!(fs::read(&expected).unwrap(), b"owned\n", "{label}");
            }
            None => {
                let error = extracted.unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnsafePath, "{label}: {error}");
                assert_eq!(tree(&out), BTreeSet::new(), "{label}");
            }
        }
        assert!(
            tree(&case).iter().all(|path| path.starts_with("out")),
            "{label}"
        );
    }
}

#[test]
fn names_windows_cannot_create_are_renamed_there_and_kept_elsewhere() {
    let root = scratch::case("extract-to-dir-windows-names");
    for (index, (name, windows)) in [
        ("a<b>c:d\"e|f?g*h.txt", "a_b_c_d_e_f_g_h.txt"),
        ("notes: part 1.txt", "notes_ part 1.txt"),
        ("CON", "_CON"),
        ("NUL.txt", "_NUL.txt"),
        ("trailing.", "trailing_"),
        ("dir?/x.txt", "dir_/x.txt"),
    ]
    .into_iter()
    .enumerate()
    {
        let placeholder = vec![b'p'; name.len()];
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(placeholder.clone(), b"owned\n".to_vec(), None, None)
            .unwrap();
        let archive = read(rewrite_rar5_name(
            &builder.to_bytes().unwrap(),
            &placeholder,
            name.as_bytes(),
        ));
        let out = root.join(index.to_string());
        fs::create_dir_all(&out).unwrap();

        let extracted = archive
            .extract_to_dir(&out, &ExtractDirOptions::default())
            .unwrap();

        let expected = out.join(if cfg!(windows) { windows } else { name });
        assert_eq!(extracted.paths, std::slice::from_ref(&expected), "{name}");
        assert_eq!(fs::read(&expected).unwrap(), b"owned\n", "{name}");
    }
}

#[test]
fn a_member_whose_name_rewrites_to_nothing_is_passed_over() {
    let root = scratch::case("extract-to-dir-rewrites-to-nothing");
    let name = b"a/b/../..";
    let placeholder = vec![b'p'; name.len()];
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(placeholder.clone(), b"owned\n".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"after.txt".to_vec(), b"after\n".to_vec(), None, None)
        .unwrap();
    let archive = read(rewrite_rar5_name(
        &builder.to_bytes().unwrap(),
        &placeholder,
        name,
    ));
    let out = root.join("out");

    let extracted = archive
        .extract_to_dir(&out, &ExtractDirOptions::default())
        .unwrap();

    assert_eq!(extracted.paths, [out.join("after.txt")]);
    assert_eq!(tree(&root), paths(&["out", "out/after.txt"]));
}

#[cfg(unix)]
#[test]
fn symlinks_already_in_the_directory_are_not_followed() {
    let root = scratch::case("extract-to-dir-planted");
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file.txt"), b"keep").unwrap();
    let out = root.join("out");
    fs::create_dir(&out).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("sub")).unwrap();
    std::os::unix::fs::symlink(outside.join("file.txt"), out.join("member.txt")).unwrap();
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(b"sub/file.txt".to_vec(), b"owned".to_vec(), None, None)
        .unwrap();
    let through_dir = read(builder.to_bytes().unwrap());
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(b"member.txt".to_vec(), b"owned".to_vec(), None, None)
        .unwrap();
    let through_file = read(builder.to_bytes().unwrap());
    let overwrite = ExtractDirOptions::new().with_overwrite(OverwritePolicy::Always);

    let error = through_dir.extract_to_dir(&out, &overwrite).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnsafePath);
    let error = through_file
        .extract_to_dir(&out, &ExtractDirOptions::new())
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnsafePath);
    through_file.extract_to_dir(&out, &overwrite).unwrap();
    let member = out.join("member.txt");
    assert!(!fs::symlink_metadata(&member).unwrap().is_symlink());
    assert_eq!(fs::read(&member).unwrap(), b"owned");

    assert_eq!(fs::read(outside.join("file.txt")).unwrap(), b"keep");
}

#[test]
fn file_and_directory_times_are_restored() {
    let root = scratch::case("extract-to-dir-times");
    for format in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(format);
        builder
            .add_directory(b"dir".to_vec(), time(DIR_TIME), None)
            .unwrap();
        builder
            .add_bytes(
                b"dir/file.txt".to_vec(),
                b"payload".to_vec(),
                time(FILE_TIME),
                None,
            )
            .unwrap();
        let archive = read(builder.to_bytes().unwrap());
        let out = root.join(format.to_string());

        archive
            .extract_to_dir(&out, &ExtractDirOptions::default())
            .unwrap();

        assert_eq!(modified(&out.join("dir")), stored_time(&archive, b"dir"));
        assert_eq!(
            modified(&out.join("dir/file.txt")),
            stored_time(&archive, b"dir/file.txt")
        );
    }
}

#[test]
fn rar5_times_keep_their_fraction() {
    let root = scratch::case("extract-to-dir-fraction");
    let stored = Timestamp::new(1_700_000_000, 123_456_700).unwrap();
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(
            b"file.txt".to_vec(),
            b"payload".to_vec(),
            Some(stored),
            None,
        )
        .unwrap();

    read(builder.to_bytes().unwrap())
        .extract_to_dir(&root, &ExtractDirOptions::default())
        .unwrap();

    assert_eq!(
        modified(&root.join("file.txt")),
        SystemTime::try_from(stored).unwrap()
    );
}

#[test]
fn times_are_left_alone_when_asked() {
    let root = scratch::case("extract-to-dir-no-times");
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(
            b"file.txt".to_vec(),
            b"payload".to_vec(),
            time(DIR_TIME),
            None,
        )
        .unwrap();
    let options = ExtractDirOptions::new().with_restore_times(false);

    read(builder.to_bytes().unwrap())
        .extract_to_dir(&root, &options)
        .unwrap();

    assert!(
        modified(&root.join("file.txt"))
            > SystemTime::try_from(Timestamp::from_unix_seconds(DIR_TIME)).unwrap()
    );
}

#[test]
fn legacy_names_decode_with_the_read_options_encoding() {
    let root = scratch::case("extract-to-dir-legacy-encoding");
    for format in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let mut builder = Builder::new(format).store(true);
        builder
            .add_bytes(b"caf\x82.txt".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let archive = read(builder.to_bytes().unwrap());
        let out = root.join(format.to_string());
        let mut read_options = ArchiveReadOptions::new();
        read_options.legacy_name_encoding = Some(rars::filename::LegacyNameEncoding::Cp850);
        let options = ExtractDirOptions::new().with_read_options(read_options);

        archive.extract_to_dir(&out, &options).unwrap();

        assert_eq!(fs::read(out.join("café.txt")).unwrap(), b"payload");
    }
}

#[test]
fn modern_unicode_names_are_not_reinterpreted() {
    let root = scratch::case("extract-to-dir-unicode");
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes("café.txt".as_bytes().to_vec(), b"x".to_vec(), None, None)
        .unwrap();
    let mut read_options = ArchiveReadOptions::new();
    read_options.legacy_name_encoding = Some(rars::filename::LegacyNameEncoding::Cp850);

    read(builder.to_bytes().unwrap())
        .extract_to_dir(
            &root,
            &ExtractDirOptions::new().with_read_options(read_options),
        )
        .unwrap();

    assert_eq!(fs::read(root.join("café.txt")).unwrap(), b"x");
}

/// Without an encoding, a legacy name's bytes are the file name, where the
/// filesystem takes them.
#[cfg(unix)]
#[test]
fn legacy_names_keep_their_bytes_by_default() {
    use std::os::unix::ffi::OsStrExt;
    let root = scratch::case("extract-to-dir-legacy-bytes");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    builder
        .add_bytes(b"legacy-\xff".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let name = std::ffi::OsStr::from_bytes(b"legacy-\xff");
    if fs::write(root.join(name), b"").is_err() {
        eprintln!("filesystem refuses non-UTF-8 names");
        return;
    }
    fs::remove_file(root.join(name)).unwrap();
    let out = root.join("out");

    read(builder.to_bytes().unwrap())
        .extract_to_dir(&out, &ExtractDirOptions::default())
        .unwrap();

    assert_eq!(fs::read(out.join(name)).unwrap(), b"payload");
}

/// A RAR 5 name marked with U+FFFE goes back to its bytes whatever the host
/// that wrote it, as unrar does. A member added without a mode has a Windows
/// host, whose backslash still becomes `_`.
#[cfg(unix)]
#[test]
fn marked_rar5_names_go_back_to_their_bytes_for_any_host() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let root = scratch::case("extract-to-dir-marked-names");
    let probe = root.join(OsStr::from_bytes(b"probe-\xff"));
    if fs::write(&probe, b"").is_err() {
        eprintln!("filesystem refuses non-UTF-8 names");
        return;
    }
    fs::remove_file(probe).unwrap();
    let names = [&b"a\x81b.txt"[..], b"d\x90/f\x91.txt", b"x\\y\x92.txt"];
    for (mode, backslash) in [(None, &b"x_y\x92.txt"[..]), (Some(0o644), b"x\\y\x92.txt")] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        for name in names {
            let marked = rars::filename::encode_rar50(name).into_owned();
            builder
                .add_bytes(marked, name.to_vec(), None, mode)
                .unwrap();
        }
        let out = root.join(format!("{mode:?}"));

        read(builder.to_bytes().unwrap())
            .extract_to_dir(&out, &ExtractDirOptions::default())
            .unwrap();

        let written = [names[0], b"d\x90", names[1], backslash];
        let expected = written
            .iter()
            .map(|name| PathBuf::from(OsStr::from_bytes(name)))
            .collect();
        assert_eq!(tree(&out), expected, "{mode:?}");
        for (name, path) in names.iter().zip([names[0], names[1], backslash]) {
            assert_eq!(&fs::read(out.join(OsStr::from_bytes(path))).unwrap(), name);
        }
    }
}

#[cfg(unix)]
#[test]
fn legacy_symlinks_follow_the_same_rules() {
    let root = scratch::case("extract-to-dir-legacy-links");
    let mut builder = Builder::new(ArchiveVersion::Rar29);
    builder
        .add_bytes(b"c/target.txt".to_vec(), b"target".to_vec(), None, None)
        .unwrap();
    for (name, target) in [
        (b"a/sym.txt".as_slice(), b"../c/target.txt".as_slice()),
        (b"a/out.txt", b"../../outside.txt"),
        (b"a/abs.txt", b"/etc/passwd"),
    ] {
        builder
            .add_unix_symlink(name.to_vec(), target.to_vec(), false, None, None)
            .unwrap();
    }

    let extracted = read(builder.to_bytes().unwrap())
        .extract_to_dir(&root, &ExtractDirOptions::default())
        .unwrap();

    assert_eq!(fs::read(root.join("a/sym.txt")).unwrap(), b"target");
    let skipped: Vec<_> = extracted
        .skipped_links
        .iter()
        .map(|link| (link.name.as_slice(), link.target.as_slice()))
        .collect();
    assert_eq!(
        skipped,
        [
            (b"a/out.txt".as_slice(), b"../../outside.txt".as_slice()),
            (b"a/abs.txt", b"/etc/passwd"),
        ]
    );
    assert!(fs::symlink_metadata(root.join("a/out.txt")).is_err());
    assert!(fs::symlink_metadata(root.join("a/abs.txt")).is_err());
}

#[test]
fn overwrite_policies() {
    let root = scratch::case("extract-to-dir-overwrite");
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(b"file.txt".to_vec(), b"new".to_vec(), None, None)
        .unwrap();
    let archive = read(builder.to_bytes().unwrap());
    fs::write(root.join("file.txt"), b"old").unwrap();

    let error = archive
        .extract_to_dir(&root, &ExtractDirOptions::default())
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
    assert!(error.to_string().contains("already exists"), "{error}");
    assert_eq!(fs::read(root.join("file.txt")).unwrap(), b"old");

    let renamed = archive
        .extract_to_dir(
            &root,
            &ExtractDirOptions::new().with_overwrite(OverwritePolicy::Rename),
        )
        .unwrap();
    assert_eq!(renamed.paths, [root.join("file(1).txt")]);
    assert_eq!(fs::read(root.join("file.txt")).unwrap(), b"old");
    assert_eq!(fs::read(root.join("file(1).txt")).unwrap(), b"new");

    archive
        .extract_to_dir(
            &root,
            &ExtractDirOptions::new().with_overwrite(OverwritePolicy::Always),
        )
        .unwrap();
    assert_eq!(fs::read(root.join("file.txt")).unwrap(), b"new");
    assert_eq!(tree(&root), paths(&["file.txt", "file(1).txt"]));
}

/// A stored archive whose second member's data fails its checksum.
fn with_a_corrupt_member() -> Vec<u8> {
    corrupt_member_in(ArchiveVersion::Rar50)
}

fn corrupt_member_in(format: ArchiveVersion) -> Vec<u8> {
    let mut builder = Builder::new(format).store(true);
    for (name, data) in [
        (b"first.txt".as_slice(), b"first payload".as_slice()),
        (b"broken.txt", b"broken payload"),
        (b"last.txt", b"last payload"),
    ] {
        builder
            .add_bytes(name.to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    let mut bytes = builder.to_bytes().unwrap();
    let at = bytes
        .windows(14)
        .position(|window| window == b"broken payload")
        .unwrap();
    bytes[at] ^= 0xff;
    bytes
}

#[test]
fn a_member_the_handler_goes_past_leaves_no_file() {
    let root = scratch::case("extract-to-dir-member-errors");
    let seen = Mutex::new(Vec::new());
    let handler = recorded(&seen);
    let options = ExtractDirOptions::new()
        .with_read_options(ArchiveReadOptions::new().with_member_error_handler(&handler));

    let extracted = read(with_a_corrupt_member())
        .extract_to_dir(&root, &options)
        .unwrap();

    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap()[0].0, b"broken.txt");
    assert_eq!(
        extracted.paths,
        [root.join("first.txt"), root.join("last.txt")]
    );
    assert_eq!(tree(&root), paths(&["first.txt", "last.txt"]));
}

#[test]
fn a_member_that_fails_verification_leaves_nothing_at_any_thread_count() {
    let root = scratch::case("extract-to-dir-unverified");
    for (format, threads) in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ]
    .into_iter()
    .flat_map(|format| [1, 2, 8].map(|threads| (format, threads)))
    {
        let with_a_corrupt_member = || corrupt_member_in(format);
        let root = root.join(format.to_string());
        let out = root.join(threads.to_string());
        let options = ExtractDirOptions::new()
            .with_read_options(ArchiveReadOptions::new().with_threads(threads));

        let error = read(with_a_corrupt_member())
            .extract_to_dir(&out, &options)
            .unwrap_err();

        assert_eq!(
            error.kind(),
            ErrorKind::ChecksumMismatch,
            "threads={threads}"
        );
        assert_eq!(tree(&out), paths(&["first.txt"]), "threads={threads}");

        let seen = Mutex::new(Vec::new());
        let handler = recorded(&seen);
        let out = root.join(format!("{threads}-handled"));
        let options = ExtractDirOptions::new().with_read_options(
            ArchiveReadOptions::new()
                .with_threads(threads)
                .with_member_error_handler(&handler),
        );

        read(with_a_corrupt_member())
            .extract_to_dir(&out, &options)
            .unwrap();

        assert_eq!(
            tree(&out),
            paths(&["first.txt", "last.txt"]),
            "threads={threads}"
        );
    }
}

#[test]
fn salvage_keeps_what_a_failed_member_delivered() {
    let root = scratch::case("extract-to-dir-salvage");
    let seen = Mutex::new(Vec::new());
    let handler = recorded(&seen);
    let read_options = ArchiveReadOptions::new()
        .with_salvage(true)
        .with_member_error_handler(&handler);
    let archive =
        ArchiveReader::read_owned_with_options(with_a_corrupt_member(), read_options).unwrap();

    archive
        .extract_to_dir(
            &root,
            &ExtractDirOptions::new().with_read_options(read_options),
        )
        .unwrap();

    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(tree(&root), paths(&["broken.txt", "first.txt", "last.txt"]));
    let broken = fs::read(root.join("broken.txt")).unwrap();
    assert_eq!(broken.len(), b"broken payload".len());
    assert_eq!(&broken[1..], b"roken payload");
}

#[test]
fn volume_sets_extract_with_names_and_times() {
    let root = scratch::case("extract-to-dir-volumes");
    for format in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        // RAR 5 names are Unicode, so the encoding leaves them alone.
        let (stored, name) = match format {
            ArchiveVersion::Rar50 => ("café.txt".as_bytes(), "café.txt"),
            _ => (b"caf\x82.txt".as_slice(), "café.txt"),
        };
        let payload = b"volume".repeat(2000);
        let mut builder = Builder::new(format).store(true).volume_size(Some(4096));
        builder
            .add_bytes(stored.to_vec(), payload.clone(), time(FILE_TIME), None)
            .unwrap();
        let volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(read)
            .collect();
        assert!(volumes.len() > 1);
        let mut read_options = ArchiveReadOptions::new();
        read_options.legacy_name_encoding = Some(rars::filename::LegacyNameEncoding::Cp850);
        let out = root.join(format.to_string());

        let extracted = rars::extract_volumes_to_dir(
            &volumes,
            &out,
            &ExtractDirOptions::new().with_read_options(read_options),
        )
        .unwrap();

        assert_eq!(extracted.paths, [out.join(name)]);
        assert_eq!(fs::read(out.join(name)).unwrap(), payload);
        assert_eq!(modified(&out.join(name)), stored_time(&volumes[0], stored));
    }
}

#[test]
fn an_empty_volume_set_is_refused() {
    let root = scratch::case("extract-to-dir-no-volumes");
    let error =
        rars::extract_volumes_to_dir(&[], &*root, &ExtractDirOptions::default()).unwrap_err();
    assert!(matches!(error, rars::Error::InvalidHeader(_)), "{error}");
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn unix_modes_rar5() -> Vec<u8> {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, mode) in [
        ("600", 0o600),
        ("755", 0o755),
        ("750", 0o750),
        ("777", 0o777),
        ("400", 0o400),
    ] {
        builder
            .add_bytes(
                name.as_bytes().to_vec(),
                name.as_bytes().to_vec(),
                None,
                Some(0o100000 | mode),
            )
            .unwrap();
    }
    for (name, mode) in [("private", 0o700), ("d777", 0o777), ("d1777", 0o1777)] {
        builder
            .add_directory(name.as_bytes().to_vec(), None, Some(mode))
            .unwrap();
    }
    builder
        .add_bytes(
            b"private/604".to_vec(),
            b"604".to_vec(),
            None,
            Some(0o100604),
        )
        .unwrap();
    builder.to_bytes().unwrap()
}

#[cfg(unix)]
#[test]
fn unix_modes_are_restored_at_any_thread_count() {
    let root = scratch::case("extract-to-dir-unix-modes");
    let (_, dir_default) = default_modes(&root);
    // A parent's setgid bit passes to a new directory.
    let dir_default = dir_default & 0o777;
    let archive = read(unix_modes_rar5());
    for threads in [1, 2, 8] {
        let out = root.join(threads.to_string());
        let options = ExtractDirOptions::new()
            .with_read_options(ArchiveReadOptions::new().with_threads(threads));

        archive.extract_to_dir(&out, &options).unwrap();

        for (name, mode) in [
            ("600", 0o600),
            ("755", 0o755),
            ("750", 0o750),
            ("777", 0o777),
            ("400", 0o400),
            ("private", 0o700 & dir_default),
            ("private/604", 0o604),
            ("d777", dir_default),
            ("d1777", dir_default),
        ] {
            assert_eq!(mode_of(&out.join(name)), mode, "threads={threads} {name}");
        }
    }
}

#[cfg(unix)]
fn default_modes(root: &Path) -> (u32, u32) {
    let file = root.join("default-file");
    let dir = root.join("default-dir");
    fs::write(&file, b"").unwrap();
    fs::create_dir(&dir).unwrap();
    (mode_of(&file), mode_of(&dir))
}

#[cfg(unix)]
#[test]
fn dos_read_only_files_become_0444_and_others_keep_the_defaults() {
    let root = scratch::case("extract-to-dir-dos-modes");
    let (file_default, dir_default) = default_modes(&root);
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder.set_dos_attributes(b"dir", 0x10 | 0x01).unwrap();
    for name in ["dir/readonly", "dir/plain"] {
        builder
            .add_bytes(name.as_bytes().to_vec(), b"x".to_vec(), None, None)
            .unwrap();
    }
    builder
        .set_dos_attributes(b"dir/readonly", 0x20 | 0x01)
        .unwrap();
    let out = root.join("out");

    read(builder.to_bytes().unwrap())
        .extract_to_dir(&out, &ExtractDirOptions::new())
        .unwrap();

    assert_eq!(mode_of(&out.join("dir/readonly")), 0o444);
    assert_eq!(mode_of(&out.join("dir/plain")), file_default);
    assert_eq!(mode_of(&out.join("dir")), dir_default);
}

/// Its permission bits apply all the same, as unrar 7.20 applies them.
#[cfg(unix)]
#[test]
fn a_unix_value_without_file_type_bits_is_applied() {
    use crate::family_writers::rar15_40::{
        set_host, write_stored_archive, StoredEntry, WriterOptions,
    };
    let root = scratch::case("extract-to-dir-untyped-mode");
    let mut archive = write_stored_archive(
        &[StoredEntry {
            name: b"untyped",
            data: b"x",
            file_time: 0,
            file_attr: 0o600,
            host_os: 3,
            password: None,
            file_comment: None,
        }],
        WriterOptions::new(ArchiveVersion::Rar40, rars::FeatureSet::store_only()),
    )
    .unwrap();
    set_host(&mut archive, b"untyped", 3, 0o600);
    let out = root.join("out");

    read(archive)
        .extract_to_dir(&out, &ExtractDirOptions::new())
        .unwrap();

    assert_eq!(mode_of(&out.join("untyped")), 0o600);
}

#[cfg(unix)]
#[test]
fn modes_are_left_alone_when_asked() {
    let root = scratch::case("extract-to-dir-no-modes");
    let (file_default, dir_default) = default_modes(&root);
    let out = root.join("out");
    let options = ExtractDirOptions::new().with_restore_modes(false);

    read(unix_modes_rar5())
        .extract_to_dir(&out, &options)
        .unwrap();

    for name in ["600", "755", "750", "777", "400", "private/604"] {
        assert_eq!(mode_of(&out.join(name)), file_default, "{name}");
    }
    for name in ["private", "d777", "d1777"] {
        assert_eq!(mode_of(&out.join(name)), dir_default, "{name}");
    }
}

#[cfg(unix)]
fn copies_of_a_file_at_rar5(mode: u32) -> Vec<u8> {
    let payload = b"locked".to_vec();
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(
            b"locked".to_vec(),
            payload.clone(),
            None,
            Some(0o100000 | mode),
        )
        .unwrap();
    for name in ["hard", "copy"] {
        builder
            .add_unix_symlink(
                name.as_bytes().to_vec(),
                b"locked".to_vec(),
                false,
                None,
                None,
            )
            .unwrap();
    }
    let ParsedFile::Rar50Plus(mut rar5) = read(builder.to_bytes().unwrap()) else {
        unreachable!()
    };
    for block in &mut rar5.blocks {
        if let rars::rar50::Block::File(file) = block {
            if let Some(redirection) = file.redirection.as_mut() {
                // Hard link 4, file copy 5.
                redirection.redirection_type = if file.name == b"hard" { 4 } else { 5 };
                file.attributes = u64::from(0o100000 | mode);
                file.unpacked_size = payload.len() as u64;
            }
        }
    }
    let mutated = ParsedFile::Rar50Plus(rar5);
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for member in mutated.members() {
        if member.meta.name == b"locked" {
            builder
                .add_bytes(
                    b"locked".to_vec(),
                    payload.clone(),
                    None,
                    Some(0o100000 | mode),
                )
                .unwrap();
        } else {
            builder.add_archive_redirection(&member).unwrap();
        }
    }
    builder.to_bytes().unwrap()
}

#[cfg(unix)]
#[test]
fn files_later_members_copy_keep_their_modes_even_unreadable_ones() {
    use std::os::unix::fs::PermissionsExt;
    let root = scratch::case("extract-to-dir-copied-source");
    for mode in [0o400, 0o200] {
        let out = root.join(format!("{mode:o}"));

        read(copies_of_a_file_at_rar5(mode))
            .extract_to_dir(&out, &ExtractDirOptions::new())
            .unwrap();

        for name in ["locked", "hard", "copy"] {
            assert_eq!(mode_of(&out.join(name)), mode, "{mode:o} {name}");
        }
        fs::set_permissions(out.join("copy"), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(out.join("copy")).unwrap(), b"locked", "{mode:o}");
    }
}

const SYMLINK: u64 = 1;
const JUNCTION: u64 = 3;
const HARD_LINK: u64 = 4;
#[cfg(unix)]
const FILE_COPY: u64 = 5;

fn rar5_links(links: &[(&str, u64, &str)]) -> Vec<u8> {
    rar5_links_from(1, links)
}

/// [`rar5_links`] as stored by a Unix (1) or Windows (0) host.
fn rar5_links_from(host: u64, links: &[(&str, u64, &str)]) -> Vec<u8> {
    // The RAR 5 writer, unlike Builder, takes a link whose target is a symlink.
    use crate::family_writers::rar50::ArchiveExtras;
    use rars::rar50::{ArchiveEntry, Block, WriterOptions};
    use rars::EntrySource;
    let payload = b"payload".to_vec();
    // A redirection can't be built outside the crate, so one is read back.
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_unix_symlink(b"x".to_vec(), b"x".to_vec(), false, None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(rar5) = read(builder.to_bytes().unwrap()) else {
        unreachable!()
    };
    let symlink = rar5
        .blocks
        .iter()
        .find_map(|block| match block {
            Block::File(file) => file.redirection.clone(),
            _ => None,
        })
        .unwrap();
    let unix = |entry: ArchiveEntry, mode: u64| {
        // A Windows host stores attributes: directory, archive, reparse point.
        let attributes = match (host, mode & 0o170000) {
            (1, _) => mode,
            (_, 0o040000) => 0x10,
            (_, 0o120000) if entry.is_directory => 0x410,
            (_, 0o120000) => 0x420,
            _ => 0x20,
        };
        entry.with_host_os(host).with_attributes(attributes)
    };
    let mut entries = vec![
        unix(
            ArchiveEntry::new("d", EntrySource::from_bytes(Vec::new())).with_directory(true),
            0o040755,
        ),
        unix(
            ArchiveEntry::new("f", EntrySource::from_bytes(payload.clone())),
            0o100644,
        ),
    ];
    for &(name, kind, target) in links {
        let mut redirection = symlink.clone();
        redirection.redirection_type = kind;
        // A Windows host's symlink is its own kind, and it and a junction
        // to a directory are directories themselves.
        if host == 0 && kind == SYMLINK {
            redirection.redirection_type = 2;
        }
        let directory = target == "d" || kind == JUNCTION;
        redirection.flags = u64::from(directory);
        redirection.target_name = target.as_bytes().to_vec();
        let entry = ArchiveEntry::new(name, EntrySource::from_bytes(Vec::new()))
            .with_directory(host == 0 && directory)
            .with_redirection(Some(redirection));
        entries.push(if kind < HARD_LINK {
            unix(entry, 0o120777)
        } else {
            // A link has its target's size, and a symlink has none.
            let size = if target == "f" {
                payload.len() as u64
            } else {
                0
            };
            unix(entry.with_redirection_size(Some(size)), 0o100644)
        });
    }
    let mut out = Vec::new();
    crate::family_writers::rar50::write_streaming_archive_to(
        &entries,
        WriterOptions::default(),
        ArchiveExtras::default(),
        &rars::WriterResources::default(),
        &mut out,
    )
    .unwrap();
    out
}

/// Whether this account may make symbolic links: on Windows without Developer
/// Mode or the privilege, every one fails with error 1314.
#[cfg(windows)]
fn symlinks_allowed(root: &Path) -> bool {
    match std::os::windows::fs::symlink_file("x", root.join("probe-link")) {
        Err(error) if error.raw_os_error() == Some(1314) => false,
        result => {
            result.unwrap();
            fs::remove_file(root.join("probe-link")).unwrap();
            true
        }
    }
}

#[cfg(unix)]
fn symlinks_allowed(_root: &Path) -> bool {
    true
}

/// `path` with this platform's separator.
#[cfg(any(unix, windows))]
fn native(path: &str) -> String {
    if cfg!(windows) {
        path.to_owned()
    } else {
        path.replace('\\', "/")
    }
}

/// A Windows host's symlink and junction targets are Windows paths: `\`
/// separates their parts and `\??\` starts an absolute one, so `Inside` judges
/// where they lead and `All` makes them as stored.
#[cfg(any(unix, windows))]
#[test]
fn windows_host_link_targets_are_windows_paths() {
    let root = scratch::case("extract-to-dir-windows-host-links");
    if !symlinks_allowed(&root) {
        return;
    }
    let leaving = [
        ("up", SYMLINK, r"..\x"),
        ("rooted", SYMLINK, r"\x"),
        ("share", SYMLINK, r"\\srv\sh\x"),
        ("drive", SYMLINK, r"C:\x"),
        ("nt", SYMLINK, r"\??\C:\x"),
        ("junction", JUNCTION, r"\??\C:\x"),
    ];
    let mut links = vec![("inside", SYMLINK, r"d\x")];
    links.extend(leaving);
    let bytes = rar5_links_from(0, &links);

    let out = root.join("inside");
    let extracted = read(bytes.clone())
        .extract_to_dir(&out, &ExtractDirOptions::new())
        .unwrap();
    assert_eq!(tree(&out), paths(&["d", "f", "inside"]));
    assert_eq!(
        fs::read_link(out.join("inside")).unwrap().as_os_str(),
        &*native(r"d\x")
    );
    let skipped: Vec<_> = extracted
        .skipped_links
        .iter()
        .map(|link| &link.name[..])
        .collect();
    let names: Vec<_> = leaving.iter().map(|(name, ..)| name.as_bytes()).collect();
    assert_eq!(skipped, names);

    let out = root.join("all");
    read(bytes)
        .extract_to_dir(
            &out,
            &ExtractDirOptions::new().with_symlinks(SymlinkPolicy::All),
        )
        .unwrap();
    // Windows reads an absolute target without its `\\?\` prefix; elsewhere
    // `\??\` is dropped.
    for (name, target) in [
        ("inside", r"d\x"),
        ("up", r"..\x"),
        ("rooted", r"\x"),
        ("share", r"\\srv\sh\x"),
        ("drive", r"C:\x"),
        ("nt", r"C:\x"),
        ("junction", r"C:\x"),
    ] {
        assert_eq!(
            fs::read_link(out.join(name)).unwrap().as_os_str(),
            &*native(target),
            "{name}"
        );
    }
}

/// On Windows a Unix host's `/` is written as `\`.
#[cfg(windows)]
#[test]
fn unix_host_link_targets_are_written_with_backslashes() {
    let root = scratch::case("extract-to-dir-unix-host-links-on-windows");
    if !symlinks_allowed(&root) {
        return;
    }
    let bytes = rar5_links_from(1, &[("inside", SYMLINK, "d/x"), ("up", SYMLINK, "../x")]);
    let out = root.join("all");
    read(bytes)
        .extract_to_dir(
            &out,
            &ExtractDirOptions::new().with_symlinks(SymlinkPolicy::All),
        )
        .unwrap();
    assert_eq!(
        fs::read_link(out.join("inside")).unwrap().as_os_str(),
        r"d\x"
    );
    assert_eq!(fs::read_link(out.join("up")).unwrap().as_os_str(), r"..\x");
}

/// The `Zone.Identifier` stream's path, named like Windows names it.
#[cfg(windows)]
fn zone_stream(path: &Path) -> std::ffi::OsString {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    stream
}

/// Writes `content` as `path`'s `Zone.Identifier` stream.
#[cfg(windows)]
fn write_zone(path: &Path, content: &[u8]) {
    fs::write(zone_stream(path), content).unwrap();
}

/// `path`'s `Zone.Identifier` stream, if the filesystem kept one.
#[cfg(windows)]
fn read_zone(path: &Path) -> Option<Vec<u8>> {
    fs::read(zone_stream(path)).ok()
}

/// Whether the drive `root` sits on can hold a `Zone.Identifier` stream, so
/// the Mark-of-the-Web tests can assert real stamps; FAT and exFAT cannot.
#[cfg(windows)]
fn zone_streams_supported(root: &Path) -> bool {
    let probe = root.join("zone-probe");
    if fs::write(&probe, b"x").is_err() {
        return false;
    }
    let supported = fs::write(zone_stream(&probe), b"[ZoneTransfer]\r\nZoneId=3\r\n").is_ok()
        && fs::read(zone_stream(&probe)).is_ok();
    let _ = fs::remove_file(&probe);
    supported
}

/// An archive a browser's Zone.Identifier marks: its files and directories
/// extracted under the default carry the zone, but not the download URLs.
#[cfg(windows)]
#[test]
fn mark_of_the_web_propagates_the_zone_to_extracted_files() {
    let root = scratch::case("extract-to-dir-mark-of-the-web");
    if !zone_streams_supported(&root) {
        return;
    }
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(
            b"tool.exe".to_vec(),
            b"MZ\r\n".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    builder
        .add_bytes(
            b"readme.txt".to_vec(),
            b"hi\r\n".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    builder
        .add_directory(b"data".to_vec(), time(DIR_TIME), None)
        .unwrap();
    builder
        .add_bytes(
            b"data/note.txt".to_vec(),
            b"note\r\n".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    let archive_path = root.join("from-internet.rar");
    fs::write(&archive_path, builder.to_bytes().unwrap()).unwrap();
    let urls: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/in.rar\r\nHostUrl=https://example.com/in.rar\r\n";
    write_zone(&archive_path, urls);

    let archive = ArchiveReader::read_path(&archive_path).unwrap();

    // The default carries only the zone, so the URLs stay private.
    let out = root.join("zone");
    archive
        .extract_to_dir(&out, &ExtractDirOptions::default())
        .unwrap();
    for file in ["tool.exe", "readme.txt", "data/note.txt"] {
        assert_eq!(
            read_zone(&out.join(file)).as_deref(),
            Some(&b"[ZoneTransfer]\r\nZoneId=3\r\n"[..]),
            "{file}"
        );
    }
    // Directories carry no stream.
    assert_eq!(read_zone(&out.join("data")), None);
    // The stamp landed before the files took their archive times, so it did
    // not move them.
    assert_eq!(
        modified(&out.join("tool.exe")),
        stored_time(&archive, b"tool.exe")
    );

    // `Everything` carries the stream the archive had, URLs and all.
    let out = root.join("everything");
    archive
        .extract_to_dir(
            &out,
            &ExtractDirOptions::new().with_motw(MarkOfTheWeb::Everything),
        )
        .unwrap();
    assert_eq!(read_zone(&out.join("tool.exe")).as_deref(), Some(urls));

    // `Off` leaves extracted files unmarked, however the archive came in.
    let out = root.join("off");
    archive
        .extract_to_dir(&out, &ExtractDirOptions::new().with_motw(MarkOfTheWeb::Off))
        .unwrap();
    assert_eq!(read_zone(&out.join("tool.exe")), None);
}

/// A run that fails partway keeps the members before the failure, and they
/// carry the mark: nothing reaches its destination unmarked.
#[cfg(windows)]
#[test]
fn mark_of_the_web_is_on_the_files_a_failed_run_keeps() {
    let root = scratch::case("extract-to-dir-mark-of-the-web-failed");
    if !zone_streams_supported(&root) {
        return;
    }
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(
            b"tool.exe".to_vec(),
            b"MZ\r\n".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    builder
        .add_bytes(
            b"broken.txt".to_vec(),
            b"corrupted below".to_vec(),
            time(FILE_TIME),
            None,
        )
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let at = bytes
        .windows(b"corrupted below".len())
        .position(|window| window == b"corrupted below")
        .unwrap();
    bytes[at] ^= 0xff;
    let archive_path = root.join("from-internet.rar");
    fs::write(&archive_path, bytes).unwrap();
    write_zone(&archive_path, b"[ZoneTransfer]\r\nZoneId=3\r\n");

    let out = root.join("out");
    ArchiveReader::read_path(&archive_path)
        .unwrap()
        .extract_to_dir(&out, &ExtractDirOptions::default())
        .unwrap_err();
    assert_eq!(
        read_zone(&out.join("tool.exe")).as_deref(),
        Some(&b"[ZoneTransfer]\r\nZoneId=3\r\n"[..])
    );
    assert!(!out.join("broken.txt").exists());
}

fn policy(skip: bool) -> SymlinkPolicy {
    if skip {
        SymlinkPolicy::Skip
    } else {
        SymlinkPolicy::Inside
    }
}

#[test]
fn skipped_symlinks_are_left_out_and_hard_links_kept() {
    let root = scratch::case("extract-to-dir-skip-symlinks");
    let bytes = rar5_links(&[
        ("sl", SYMLINK, "f"),
        ("dl", SYMLINK, "d"),
        ("hl", HARD_LINK, "f"),
    ]);
    for skip in [false, true] {
        let out = root.join(skip.to_string());

        let extracted = read(bytes.clone())
            .extract_to_dir(&out, &ExtractDirOptions::new().with_symlinks(policy(skip)))
            .unwrap();

        let mut expected = vec!["d", "f", "hl"];
        if !skip {
            expected.extend(["sl", "dl"]);
        }
        assert_eq!(tree(&out), paths(&expected), "skip={skip}");
        assert_eq!(fs::read(out.join("hl")).unwrap(), b"payload");
        assert!(extracted.skipped_links.is_empty(), "skip={skip}");
    }
}

#[cfg(unix)]
#[test]
fn skipped_symlinks_leave_out_legacy_symlinks() {
    let root = scratch::case("extract-to-dir-skip-legacy-symlinks");
    let mut builder = Builder::new(ArchiveVersion::Rar29);
    builder
        .add_bytes(b"f".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"sl".to_vec(), b"f".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"after".to_vec(), b"after".to_vec(), None, None)
        .unwrap();
    let bytes = builder.to_bytes().unwrap();
    for skip in [false, true] {
        let out = root.join(skip.to_string());

        let extracted = read(bytes.clone())
            .extract_to_dir(&out, &ExtractDirOptions::new().with_symlinks(policy(skip)))
            .unwrap();

        let mut expected = vec!["f", "after"];
        if !skip {
            expected.push("sl");
        }
        assert_eq!(tree(&out), paths(&expected), "skip={skip}");
        assert_eq!(fs::read(out.join("after")).unwrap(), b"after");
        assert!(extracted.skipped_links.is_empty(), "skip={skip}");
    }
}

#[cfg(unix)]
#[test]
fn links_to_a_skipped_symlink_fail_as_their_own_members() {
    let root = scratch::case("extract-to-dir-links-to-skipped");
    let bytes = rar5_links(&[
        ("sl", SYMLINK, "f"),
        ("hl", HARD_LINK, "sl"),
        ("cp", FILE_COPY, "sl"),
    ]);
    let seen = Mutex::new(Vec::new());
    let handler = recorded(&seen);
    let options = ExtractDirOptions::new()
        .with_symlinks(SymlinkPolicy::Skip)
        .with_read_options(ArchiveReadOptions::new().with_member_error_handler(&handler));
    let out = root.join("handled");

    read(bytes.clone()).extract_to_dir(&out, &options).unwrap();

    assert_eq!(
        *seen.lock().unwrap(),
        [
            (b"hl".to_vec(), ErrorKind::InvalidArgument),
            (b"cp".to_vec(), ErrorKind::InvalidArgument),
        ]
    );
    assert_eq!(tree(&out), paths(&["d", "f"]));
    assert_eq!(fs::read(out.join("f")).unwrap(), b"payload");

    let error = read(bytes)
        .extract_to_dir(
            root.join("unhandled"),
            &ExtractDirOptions::new().with_symlinks(SymlinkPolicy::Skip),
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    assert!(
        error.to_string().contains("symbolic link left out"),
        "{error}"
    );
}

#[test]
fn solid_and_non_solid_trees_extract_alike_at_any_thread_count() {
    let root = scratch::case("extract-to-dir-thread-counts");
    let content = |n: usize| format!("member {n} ").repeat(n % 7 + 1).into_bytes();
    for (version, solid) in [
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar29, false),
        (ArchiveVersion::Rar29, true),
        (ArchiveVersion::Rar13, false),
        (ArchiveVersion::Rar13, true),
    ] {
        let root = root.join(version.to_string());
        let mut builder = Builder::new(version).solid(solid);
        for n in 0..40 {
            builder
                .add_bytes(
                    format!("d{}/f{n}.txt", n % 4).into_bytes(),
                    content(n),
                    None,
                    None,
                )
                .unwrap();
        }
        let archive = read(builder.to_bytes().unwrap());
        for threads in [1, 2, 8] {
            let out = root.join(format!("solid-{solid}-threads-{threads}"));
            let options = ExtractDirOptions::new()
                .with_read_options(ArchiveReadOptions::new().with_threads(threads));
            archive.extract_to_dir(&out, &options).unwrap();
            for n in 0..40 {
                let path = out.join(format!("d{}/f{n}.txt", n % 4));
                assert_eq!(
                    fs::read(&path).unwrap(),
                    content(n),
                    "solid={solid} threads={threads}"
                );
            }
            assert_eq!(tree(&out).len(), 44, "solid={solid} threads={threads}");
        }
    }
}

#[cfg(unix)]
#[test]
fn legacy_symlinks_between_files_extract_alike_at_any_thread_count() {
    let root = scratch::case("extract-to-dir-legacy-link-threads");
    let mut builder = Builder::new(ArchiveVersion::Rar29);
    for n in 0..12 {
        builder
            .add_bytes(format!("f{n}").into_bytes(), vec![b'a' + n; 64], None, None)
            .unwrap();
        if n % 4 == 1 {
            builder
                .add_unix_symlink(
                    format!("l{n}").into_bytes(),
                    format!("f{n}").into_bytes(),
                    false,
                    None,
                    None,
                )
                .unwrap();
        }
    }
    let archive = read(builder.to_bytes().unwrap());
    for threads in [1, 2, 8] {
        let out = root.join(threads.to_string());
        let options = ExtractDirOptions::new()
            .with_read_options(ArchiveReadOptions::new().with_threads(threads));
        let extracted = archive.extract_to_dir(&out, &options).unwrap();
        assert!(extracted.skipped_links.is_empty(), "threads={threads}");
        for n in 0..12u8 {
            assert_eq!(
                fs::read(out.join(format!("f{n}"))).unwrap(),
                [b'a' + n; 64],
                "threads={threads}"
            );
            if n % 4 == 1 {
                let link = out.join(format!("l{n}"));
                assert_eq!(
                    fs::read_link(&link).unwrap(),
                    Path::new(&format!("f{n}")),
                    "threads={threads}"
                );
            }
        }
        assert_eq!(tree(&out).len(), 15, "threads={threads}");
    }
}

#[test]
fn legacy_refused_outputs_match_at_any_thread_count() {
    let root = scratch::case("extract-to-dir-legacy-refused-threads");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    for (name, data) in [("a", "a"), ("b", "b"), ("taken", "new"), ("c", "c")] {
        builder
            .add_bytes(name.into(), data.into(), None, None)
            .unwrap();
    }
    let archive = read(builder.to_bytes().unwrap());
    for threads in [1, 2, 8] {
        let read_options = ArchiveReadOptions::new().with_threads(threads);

        let out = root.join(format!("always-{threads}"));
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("taken"), b"old").unwrap();
        archive
            .extract_to_dir(
                &out,
                &ExtractDirOptions::new()
                    .with_read_options(read_options)
                    .with_overwrite(OverwritePolicy::Always),
            )
            .unwrap();
        assert_eq!(
            fs::read(out.join("taken")).unwrap(),
            b"new",
            "threads={threads}"
        );
        assert_eq!(
            tree(&out),
            paths(&["a", "b", "taken", "c"]),
            "threads={threads}"
        );

        let out = root.join(format!("refused-{threads}"));
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("taken"), b"old").unwrap();
        let renamed = archive
            .extract_to_dir(
                &out,
                &ExtractDirOptions::new()
                    .with_read_options(read_options)
                    .with_overwrite(OverwritePolicy::Rename),
            )
            .map(|extracted| extracted.paths)
            .unwrap();
        assert_eq!(
            renamed,
            [
                out.join("a"),
                out.join("b"),
                out.join("taken(1)"),
                out.join("c"),
            ],
            "threads={threads}"
        );

        let out = root.join(format!("never-{threads}"));
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("taken"), b"old").unwrap();
        let error = archive
            .extract_to_dir(
                &out,
                &ExtractDirOptions::new().with_read_options(read_options),
            )
            .unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error}");
        assert_eq!(
            fs::read(out.join("taken")).unwrap(),
            b"old",
            "threads={threads}"
        );
        assert!(!out.join("c").exists(), "threads={threads}");
    }
}

/// Longer than any file system's limit for a name.
const REFUSED: [u8; 300] = [b'n'; 300];

/// The members a handler that carries on is given, and what was extracted.
fn extract_past_failures(
    volumes: &[ParsedFile],
    out: &Path,
    read: ArchiveReadOptions<'_>,
) -> (Vec<Vec<u8>>, rars::Result<Vec<PathBuf>>) {
    let given = Mutex::new(Vec::new());
    let handler = |member: &rars::ArchiveMember, error: &rars::Error| {
        assert_eq!(error.kind(), ErrorKind::Io, "{error}");
        assert!(!error.ends_extraction(), "{error}");
        assert_eq!(error.entry_context().unwrap().0, member.meta.name);
        given.lock().unwrap().push(member.meta.name.clone());
        Ok(ExtractionErrorAction::Continue)
    };
    let options =
        ExtractDirOptions::new().with_read_options(read.with_member_error_handler(&handler));
    let extracted = rars::extract_volumes_to_dir(volumes, out, &options);
    (
        given.into_inner().unwrap(),
        extracted.map(|extracted| extracted.paths),
    )
}

#[test]
fn a_name_the_file_system_refuses_costs_only_its_own_member() {
    let root = scratch::case("extract-to-dir-refused-name");
    let content = |n: usize| {
        format!("member {n} shares its text ")
            .repeat(200)
            .into_bytes()
    };
    let below = [b"d/".as_slice(), &REFUSED, b"/f"].concat();
    let empty = [b"e/".as_slice(), &REFUSED].concat();
    for (version, solid) in [
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar29, false),
        (ArchiveVersion::Rar29, true),
        (ArchiveVersion::Rar20, true),
    ] {
        let mut builder = Builder::new(version).solid(solid);
        let mut add = |name: &[u8], data: Vec<u8>| {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        };
        add(b"0", content(0));
        add(&REFUSED, content(1));
        add(b"2", content(2));
        add(&below, content(3));
        add(&empty, Vec::new());
        add(b"5", content(5));
        let archive = read(builder.to_bytes().unwrap());
        for threads in [1, 2, 8] {
            let case = format!("{version}-solid-{solid}-threads-{threads}");
            let options = ArchiveReadOptions::new().with_threads(threads);

            let out = root.join(&case);
            let (given, extracted) =
                extract_past_failures(std::slice::from_ref(&archive), &out, options);
            assert_eq!(given, [&REFUSED[..], &below, &empty], "{case}");
            let kept = [(0, "0"), (2, "2"), (5, "5")];
            assert_eq!(
                extracted.unwrap(),
                kept.map(|(_, name)| out.join(name)),
                "{case}"
            );
            for (n, name) in kept {
                assert_eq!(fs::read(out.join(name)).unwrap(), content(n), "{case}");
            }
            assert_eq!(tree(&out), paths(&["0", "2", "5"]), "{case}");

            let abort = |_: &rars::ArchiveMember, _: &rars::Error| Ok(ExtractionErrorAction::Abort);
            for (ending, options) in [
                ("aborted", options.with_member_error_handler(&abort)),
                ("unhandled", options),
            ] {
                let out = root.join(format!("{case}-{ending}"));
                let error = archive
                    .extract_to_dir(&out, &ExtractDirOptions::new().with_read_options(options))
                    .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::Io, "{case} {ending}");
                assert_eq!(error.entry_context().unwrap().0, REFUSED, "{case} {ending}");
                assert_eq!(tree(&out), paths(&["0"]), "{case} {ending}");
            }
        }
    }
}

#[test]
fn a_refused_name_costs_only_its_own_member_of_a_volume_set() {
    let root = scratch::case("extract-to-dir-refused-name-volumes");
    let content = |seed: u8| {
        (0..6000u32)
            .map(|n| (n * 7 + n / 251) as u8 ^ seed)
            .collect::<Vec<_>>()
    };
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let mut builder = Builder::new(version).store(true).volume_size(Some(4096));
        for (name, seed) in [(&b"first"[..], 1), (&REFUSED, 2), (b"last", 3)] {
            builder
                .add_bytes(name.to_vec(), content(seed), None, None)
                .unwrap();
        }
        let volumes: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(read)
            .collect();
        assert!(volumes.len() > 3);
        for threads in [1, 2, 8] {
            let out = root.join(format!("{version}-threads-{threads}"));
            let options = ArchiveReadOptions::new().with_threads(threads);
            let (given, extracted) = extract_past_failures(&volumes, &out, options);
            assert_eq!(given, [REFUSED], "{version} threads={threads}");
            assert_eq!(extracted.unwrap(), [out.join("first"), out.join("last")]);
            assert_eq!(fs::read(out.join("first")).unwrap(), content(1));
            assert_eq!(fs::read(out.join("last")).unwrap(), content(3));
        }
    }
}

#[cfg(unix)]
#[test]
fn a_link_or_directory_whose_name_is_refused_fails_alone() {
    let root = scratch::case("extract-to-dir-refused-link-name");
    let name = String::from_utf8(REFUSED.to_vec()).unwrap();
    let links = read(rar5_links(&[(&name, 1, "target"), ("kept", 1, "target")]));
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder.add_directory(REFUSED.to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"kept".to_vec(), b"x".to_vec(), None, None)
        .unwrap();
    let directory = read(builder.to_bytes().unwrap());
    for (case, archive) in [("link", links), ("directory", directory)] {
        let out = root.join(case);
        let (given, extracted) = extract_past_failures(&[archive], &out, ArchiveReadOptions::new());
        assert_eq!(given, [REFUSED], "{case}");
        assert!(extracted.unwrap().contains(&out.join("kept")), "{case}");
    }
}

/// An existing file the policy refuses still ends the call, handler or not.
#[test]
fn an_existing_file_still_ends_the_call_past_a_refused_name() {
    let root = scratch::case("extract-to-dir-refused-name-existing");
    fs::write(root.join("taken"), b"old").unwrap();
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    for name in [&REFUSED[..], b"taken", b"last"] {
        builder
            .add_bytes(name.to_vec(), b"new".to_vec(), None, None)
            .unwrap();
    }
    let archive = read(builder.to_bytes().unwrap());
    let (given, extracted) = extract_past_failures(&[archive], &root, ArchiveReadOptions::new());
    assert_eq!(given, [REFUSED]);
    assert!(extracted
        .unwrap_err()
        .to_string()
        .contains("already exists"));
    assert_eq!(fs::read(root.join("taken")).unwrap(), b"old");
    assert!(!root.join("last").exists());
}
