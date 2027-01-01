#![cfg(unix)]

#[path = "../../rars/tests/support/family_writers.rs"]
mod family_writers;
#[path = "support/process.rs"]
mod process;
#[path = "support/scratch.rs"]
mod scratch;

use process::{extract, succeeded};
use rars::{ArchiveReader, ArchiveVersion, Builder, ParsedFile};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const SYMLINK: u64 = 1;
const HARD_LINK: u64 = 4;
const FILE_COPY: u64 = 5;
const MTIME: u32 = 1_600_000_000;

fn archive(path: &Path) {
    write_rar5(path, "x");
}

fn write_rar5(path: &Path, hard_target: &str) {
    let entries = vec![
        directory("d", 0o040700),
        unix_file("d/f", 0o604),
        unix_file("x", 0o750),
        unix_file("ro", 0o400),
        link("sl", SYMLINK, "x"),
        link("hl", HARD_LINK, hard_target),
    ];
    write_entries(path, &entries);
}

/// `real/`, then links leading inside, up and to an absolute path, each with a member stored under it.
fn write_links(path: &Path, absolute: &Path) {
    let absolute = absolute.to_str().unwrap();
    let entries = vec![
        directory("real", 0o040755),
        link("inlink", SYMLINK, "real"),
        link("up", SYMLINK, "../outside"),
        link("abs", SYMLINK, absolute),
        link("lone", SYMLINK, absolute),
        unix_file("inlink/file.txt", 0o644),
        unix_file("up/file.txt", 0o644),
        unix_file("abs/file.txt", 0o644),
    ];
    write_entries(path, &entries);
}

fn unix(entry: rars::rar50::ArchiveEntry, mode: u64) -> rars::rar50::ArchiveEntry {
    entry.with_host_os(1).with_attributes(mode)
}

fn directory(name: &str, mode: u64) -> rars::rar50::ArchiveEntry {
    unix(directory_entry(name), mode)
}

fn directory_entry(name: &str) -> rars::rar50::ArchiveEntry {
    rars::rar50::ArchiveEntry::new(name, rars::EntrySource::from_bytes(Vec::new()))
        .with_directory(true)
}

fn unix_file(name: &str, mode: u64) -> rars::rar50::ArchiveEntry {
    let entry =
        rars::rar50::ArchiveEntry::new(name, rars::EntrySource::from_bytes(b"payload".to_vec()));
    unix(entry.with_mtime(Some(MTIME)), 0o100000 | mode)
}

fn link(name: &str, kind: u64, target: &str) -> rars::rar50::ArchiveEntry {
    use rars::rar50::{ArchiveEntry, Block};
    // A redirection can't be built outside the crate, so one is read back.
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_unix_symlink(b"x".to_vec(), b"x".to_vec(), false, None, None)
        .unwrap();
    let ParsedFile::Rar50Plus(rar5) =
        ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
    else {
        unreachable!()
    };
    let mut redirection = rar5
        .blocks
        .iter()
        .find_map(|block| match block {
            Block::File(file) => file.redirection.clone(),
            _ => None,
        })
        .unwrap();
    redirection.redirection_type = kind;
    redirection.target_name = target.as_bytes().to_vec();
    let entry = ArchiveEntry::new(name, rars::EntrySource::from_bytes(Vec::new()))
        .with_redirection(Some(redirection));
    if kind == SYMLINK {
        unix(entry, 0o120777)
    } else {
        unix(entry.with_redirection_size(Some(7)), 0o100750)
    }
}

fn write_entries(path: &Path, entries: &[rars::rar50::ArchiveEntry]) {
    use crate::family_writers::rar50::ArchiveExtras;
    use rars::rar50::WriterOptions;
    let mut out = Vec::new();
    family_writers::rar50::write_streaming_archive_to(
        entries,
        WriterOptions::default(),
        ArchiveExtras::default(),
        &rars::WriterResources::default(),
        &mut out,
    )
    .unwrap();
    fs::write(path, out).unwrap();
}

fn unrars(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unrars"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn umask_defaults(root: &Path) -> (u32, u32) {
    let file = root.join("umask-file");
    let dir = root.join("umask-dir");
    fs::File::create(&file).unwrap();
    fs::create_dir(&dir).unwrap();
    (mode(&file), mode(&dir))
}

fn modes(out: &Path) -> [u32; 5] {
    ["d", "d/f", "x", "ro", "hl"].map(|name| mode(&out.join(name)))
}

#[test]
fn ignore_attributes_leaves_files_and_directories_at_the_umask_defaults() {
    let root = scratch::case("cli-ignore-attributes");
    let rar = root.join("modes.rar");
    archive(&rar);
    let (file, dir) = umask_defaults(&root);
    for staging in [&[][..], &["--in-place"]] {
        let kept = root.join(format!("kept{}", staging.len()));
        succeeded(extract(&rar, &kept, staging));
        assert_eq!(modes(&kept), [0o700, 0o604, 0o750, 0o400, 0o750]);

        let ignored = root.join(format!("ignored{}", staging.len()));
        let args = [staging, &["--ignore-attributes"]].concat();
        succeeded(extract(&rar, &ignored, &args));
        assert_eq!(modes(&ignored), [dir, file, file, file, file], "{args:?}");
        assert_eq!(fs::read(ignored.join("ro")).unwrap(), b"payload");
        let modified = fs::metadata(ignored.join("x")).unwrap().modified().unwrap();
        assert_eq!(
            modified,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(MTIME.into())
        );
    }
}

#[test]
fn unrars_ai_leaves_files_and_directories_at_the_umask_defaults() {
    let root = scratch::case("unrars-ai-modes");
    archive(&root.join("modes.rar"));
    let (file, dir) = umask_defaults(&root);
    succeeded(unrars(&root, &["x", "-idq", "modes.rar", "kept/"]));
    assert_eq!(
        modes(&root.join("kept")),
        [0o700, 0o604, 0o750, 0o400, 0o750]
    );
    succeeded(unrars(
        &root,
        &["x", "-idq", "-ai", "modes.rar", "ignored/"],
    ));
    assert_eq!(modes(&root.join("ignored")), [dir, file, file, file, file]);
}

#[test]
fn skipping_symlinks_keeps_hard_links() {
    let root = scratch::case("cli-skip-symlinks");
    let rar = root.join("modes.rar");
    archive(&rar);
    let is_symlink = |path: &Path| {
        fs::symlink_metadata(path)
            .ok()
            .map(|meta| meta.file_type().is_symlink())
    };
    succeeded(extract(&rar, &root.join("all"), &[]));
    assert_eq!(is_symlink(&root.join("all/sl")), Some(true));

    succeeded(extract(&rar, &root.join("cli"), &["--symlinks=skip"]));
    succeeded(unrars(
        &root,
        &["x", "-idq", "-ol-", "modes.rar", "unrars/"],
    ));
    for out in ["cli", "unrars"] {
        let out = root.join(out);
        assert_eq!(is_symlink(&out.join("sl")), None, "{out:?}");
        assert_eq!(is_symlink(&out.join("hl")), Some(false), "{out:?}");
        assert_eq!(fs::read(out.join("hl")).unwrap(), b"payload");
    }
}

#[test]
fn a_hard_link_to_a_symlink_left_out_fails() {
    let root = scratch::case("cli-skip-symlinks-hard-link");
    let rar = root.join("links.rar");
    write_rar5(&rar, "sl");
    let cli = extract(&rar, &root.join("cli"), &["--symlinks=skip"]);
    let unrars = unrars(&root, &["x", "-idq", "-ol-", "links.rar", "unrars/"]);
    for (output, out) in [(cli, "cli"), (unrars, "unrars")] {
        let out = root.join(out);
        assert!(!output.status.success(), "{out:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("symbolic link left out"),
            "{out:?}: {stderr}"
        );
        assert!(fs::symlink_metadata(out.join("hl")).is_err(), "{out:?}");
        assert!(fs::symlink_metadata(out.join("sl")).is_err(), "{out:?}");
        assert_eq!(fs::read(out.join("x")).unwrap(), b"payload", "{out:?}");
    }
}

/// A link left out, or a split member of a set cut short, doesn't hide that a
/// member needs a password, which has an exit code of its own.
#[test]
fn a_missing_password_sets_the_exit_code_past_other_problems() {
    let root = scratch::case("cli-password-exit-code");
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"secret".to_vec()));
    builder
        .add_unix_symlink(b"up".to_vec(), b"../outside".to_vec(), false, None, None)
        .unwrap();
    builder
        .add_bytes(b"small".to_vec(), b"payload".to_vec(), None, None)
        .unwrap();
    let link = root.join("link.rar");
    builder.write_to_path(&link, None).unwrap();
    let output = extract(&link, &root.join("link"), &[]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert!(errors.contains("skipping link 'up'"), "{errors}");
    assert!(errors.contains("a password is required"), "{errors}");

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"secret".to_vec()))
        .volume_size(Some(4096));
    for (name, size) in [("small", 7), ("split", 10_000)] {
        builder
            .add_bytes(name.into(), vec![b'x'; size], None, None)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let first = root.join("set.part1.rar");
    fs::write(&first, &volumes[0]).unwrap();
    let tested = Command::new(env!("CARGO_BIN_EXE_rars"))
        .arg("test")
        .arg(&first)
        .output()
        .unwrap();
    for output in [extract(&first, &root.join("set"), &[]), tested] {
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{errors}");
        assert!(errors.contains("skipped split member 'split'"), "{errors}");
        assert!(errors.contains("a password is required"), "{errors}");
    }
}

fn read_link(path: &Path) -> Option<std::path::PathBuf> {
    fs::read_link(path).ok()
}

fn is_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

#[test]
fn links_inside_are_made_and_give_way_to_a_member_stored_under_them() {
    let root = scratch::case("cli-symlinks-inside");
    let victim = root.join("victim");
    fs::create_dir(&victim).unwrap();
    let rar = root.join("links.rar");
    write_links(&rar, &victim);
    let cli = extract(&rar, &root.join("cli/out"), &[]);
    fs::create_dir(root.join("unrars")).unwrap();
    let unrars = unrars(&root.join("unrars"), &["x", "-idq", "../links.rar", "out/"]);
    for (output, out) in [(cli, "cli"), (unrars, "unrars")] {
        assert_eq!(output.status.code(), Some(1), "{out}");
        let out = root.join(out).join("out");
        for name in ["inlink", "up", "abs"] {
            assert!(is_directory(&out.join(name)), "{out:?} {name}");
            assert_eq!(
                fs::read(out.join(name).join("file.txt")).unwrap(),
                b"payload"
            );
        }
        assert_eq!(read_link(&out.join("lone")), None, "{out:?}");
        assert_eq!(
            fs::read_dir(out.join("real")).unwrap().count(),
            0,
            "{out:?}"
        );
    }
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

#[test]
fn every_link_is_made_as_stored_and_never_written_through() {
    let root = scratch::case("cli-symlinks-all");
    let victim = root.join("victim");
    fs::create_dir(&victim).unwrap();
    let rar = root.join("links.rar");
    write_links(&rar, &victim);
    let cli = extract(&rar, &root.join("cli/out"), &["--symlinks=all"]);
    fs::create_dir(root.join("unrars")).unwrap();
    let unrars = unrars(
        &root.join("unrars"),
        &["x", "-idq", "-ola", "../links.rar", "out/"],
    );
    for (output, out) in [(cli, "cli"), (unrars, "unrars")] {
        succeeded(output);
        let out = root.join(out).join("out");
        assert_eq!(
            read_link(&out.join("lone")),
            Some(victim.clone()),
            "{out:?}"
        );
        for name in ["inlink", "up", "abs"] {
            assert!(is_directory(&out.join(name)), "{out:?} {name}");
            assert_eq!(
                fs::read(out.join(name).join("file.txt")).unwrap(),
                b"payload"
            );
        }
    }
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
    assert!(!root.join("cli/outside").exists());
    assert!(!root.join("unrars/outside").exists());
}

/// Stored Unix modes, whether each is a directory's, and the permission bits
/// it extracts with. RAR always writes file-type bits, so only a crafted or
/// damaged header has none, or a type that doesn't match the member.
const CRAFTED_MODES: [(&str, u32, bool, u32); 9] = [
    ("f040", 0o040, false, 0o040),
    ("f000", 0, false, 0),
    ("f600", 0o600, false, 0o600),
    ("setid", 0o6755, false, 0o755),
    ("fifo", 0o010644, false, 0o644),
    ("unknown", 0o170644, false, 0o644),
    ("dtyped", 0o100750, true, 0o750),
    ("d700", 0o700, true, 0o700),
    ("sticky", 0o1700, true, 0o700),
];

/// `CRAFTED_MODES` from a RAR 2.9 Unix host: `Builder` writes type bits, so
/// each file header's attributes are patched over.
fn write_crafted_legacy_modes(path: &Path) {
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    for (name, _, directory, _) in CRAFTED_MODES {
        let name = name.as_bytes().to_vec();
        if directory {
            builder.add_directory(name, None, Some(0o755)).unwrap();
        } else {
            builder
                .add_bytes(name, b"payload".to_vec(), None, Some(0o644))
                .unwrap();
        }
    }
    let mut bytes = builder.to_bytes().unwrap();
    let mut at = 7;
    while at < bytes.len() {
        let field = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
        let (kind, flags, size) = (bytes[at + 2], field(at + 3), field(at + 5));
        let packed = if flags & 0x8000 != 0 {
            u32::from_le_bytes(bytes[at + 7..at + 11].try_into().unwrap()) as usize
        } else {
            0
        };
        if kind == 0x74 {
            let name = &bytes[at + 32..at + 32 + field(at + 26)];
            let (_, mode, _, _) = CRAFTED_MODES
                .into_iter()
                .find(|(stored, ..)| stored.as_bytes() == name)
                .unwrap();
            bytes[at + 28..at + 32].copy_from_slice(&mode.to_le_bytes());
            let crc = rars::crc32::crc32(&bytes[at + 2..at + size]) as u16;
            bytes[at..at + 2].copy_from_slice(&crc.to_le_bytes());
        }
        at += size + packed;
    }
    fs::write(path, bytes).unwrap();
}

/// A Unix mode's permission bits apply whatever its file-type bits say, or
/// whether it has any, as unrar 7.20 applies them; the member stays what its
/// header says it is. unrar also sets a file's set-id and sticky bits, and a
/// directory's sticky bit, which never come from an archive here.
#[test]
fn unix_modes_apply_without_type_bits_but_never_set_id_bits() {
    let root = scratch::case("cli-crafted-unix-modes");
    let entries: Vec<_> = CRAFTED_MODES
        .into_iter()
        .map(|(name, mode, directory, _)| {
            let entry = if directory {
                directory_entry(name)
            } else {
                rars::rar50::ArchiveEntry::new(
                    name,
                    rars::EntrySource::from_bytes(b"payload".to_vec()),
                )
            };
            unix(entry, mode.into())
        })
        .collect();
    write_entries(&root.join("rar5.rar"), &entries);
    write_crafted_legacy_modes(&root.join("rar29.rar"));
    for archive in ["rar5", "rar29"] {
        let rar = root.join(format!("{archive}.rar"));
        let cli = root.join(format!("{archive}-cli"));
        succeeded(extract(&rar, &cli, &[]));
        let x = format!("{archive}-unrars/");
        succeeded(unrars(&root, &["x", "-idq", &format!("{archive}.rar"), &x]));
        for out in [cli, root.join(x)] {
            for (name, stored, directory, expected) in CRAFTED_MODES {
                let path = out.join(name);
                let metadata = fs::symlink_metadata(&path).unwrap();
                let kind = metadata.file_type();
                let what = format!("{path:?} stored {stored:o}");
                assert_eq!(
                    (kind.is_dir(), kind.is_file()),
                    (directory, !directory),
                    "{what}"
                );
                assert_eq!(metadata.permissions().mode() & 0o7777, expected, "{what}");
            }
            fs::set_permissions(out.join("f000"), fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(fs::read(out.join("f000")).unwrap(), b"payload");
        }
    }
}

/// What came out before a failure keeps the modes and times it would have had
/// without one: a private directory or copy must not be left open to others.
#[test]
fn a_failed_run_still_restores_the_modes_and_times_of_what_it_wrote() {
    use std::time::{Duration, UNIX_EPOCH};
    let root = scratch::case("cli-failed-run-metadata");
    let entries = [
        directory("d", 0o040700).with_mtime(Some(MTIME)),
        unix_file("d/f", 0o600),
        link("copy", FILE_COPY, "d/f").with_attributes(0o100600),
        unix_file("blocked", 0o600),
    ];
    write_entries(&root.join("a.rar"), &entries);
    for (out, program, args) in [
        (
            "rars",
            env!("CARGO_BIN_EXE_rars"),
            &["x", "--overwrite=always", "a.rar"][..],
        ),
        (
            "rars-in-place",
            env!("CARGO_BIN_EXE_rars"),
            &["x", "--overwrite=always", "--in-place", "a.rar"],
        ),
        (
            "unrars",
            env!("CARGO_BIN_EXE_unrars"),
            &["x", "-o+", "a.rar"],
        ),
    ] {
        // A file can't replace a directory that isn't empty.
        fs::create_dir_all(root.join(out).join("blocked/inner")).unwrap();
        let output = under_umask("022", program)
            .args(args)
            .arg(format!("{out}/"))
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{out}: {output:?}");
        for (name, expected) in [("d", 0o700), ("d/f", 0o600), ("copy", 0o600)] {
            assert_eq!(mode(&root.join(out).join(name)), expected, "{out}: {name}");
        }
        for name in ["d", "d/f"] {
            assert_eq!(
                fs::metadata(root.join(out).join(name))
                    .unwrap()
                    .modified()
                    .unwrap(),
                UNIX_EPOCH + Duration::from_secs(MTIME.into()),
                "{out}: {name}"
            );
        }
    }
}

/// `program` run by `sh` with the umask `umask`, which this process keeps.
fn under_umask(umask: &str, program: &str) -> Command {
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(format!("umask {umask} && exec \"$0\" \"$@\""))
        .arg(program);
    command
}

/// A directory's Unix mode loses what the umask clears, as unrar 7.20's
/// does, and a file's doesn't. Neither takes a sticky bit from an archive.
#[test]
fn directory_modes_lose_what_the_umask_clears_and_file_modes_do_not() {
    let root = scratch::case("cli-umask-modes");
    let entries = [
        unix(directory_entry("d777"), 0o777),
        unix(directory_entry("d1777"), 0o1777),
        directory("typed", 0o040777),
        unix_file("f777", 0o777),
    ];
    write_entries(&root.join("modes.rar"), &entries);
    let cli = under_umask("027", env!("CARGO_BIN_EXE_rars"))
        .args(["extract", "modes.rar", "cli"])
        .current_dir(&root)
        .output()
        .unwrap();
    succeeded(cli);
    let x = under_umask("027", env!("CARGO_BIN_EXE_unrars"))
        .args(["x", "-idq", "modes.rar", "unrars/"])
        .current_dir(&root)
        .output()
        .unwrap();
    succeeded(x);
    for out in ["cli", "unrars"] {
        for (name, expected) in [
            ("d777", 0o750),
            ("d1777", 0o750),
            ("typed", 0o750),
            ("f777", 0o777),
        ] {
            let path = root.join(out).join(name);
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, expected, "{path:?}");
        }
    }
}

/// A link or copy may repeat an earlier member's name, its own target's too.
#[test]
fn links_repeating_a_name_go_by_the_overwrite_policy() {
    let root = scratch::case("cli-repeated-links");
    let rar = root.join("links.rar");
    for (case, kind, target) in [
        ("symbolic", SYMLINK, "x"),
        ("hard", HARD_LINK, "x"),
        ("copy", FILE_COPY, "x"),
        ("own hard", HARD_LINK, "l"),
        ("own copy", FILE_COPY, "l"),
    ] {
        let entries = vec![
            unix_file("x", 0o750),
            unix_file("l", 0o400),
            link("l", kind, target),
        ];
        write_entries(&rar, &entries);
        for place in [&[][..], &["--in-place"]] {
            let out = root.join("out");
            for policy in ["always", "rename"] {
                let context = format!("{case} {policy} {place:?}");
                let _ = fs::remove_dir_all(&out);
                let policy = format!("--overwrite={policy}");
                succeeded(extract(&rar, &out, &[&[policy.as_str()], place].concat()));
                let renames = policy.ends_with("rename");
                let made = out.join(if renames { "l(1)" } else { "l" });
                assert_eq!(fs::read(&made).unwrap(), b"payload", "{context}");
                assert_eq!(
                    fs::symlink_metadata(&made).unwrap().is_symlink(),
                    kind == SYMLINK,
                    "{context}"
                );
                assert_eq!(mode(&out.join("x")), 0o750, "{context}");
                if renames {
                    assert_eq!(mode(&out.join("l")), 0o400, "{context}");
                }
                assert_eq!(
                    fs::read_dir(&out).unwrap().count(),
                    if renames { 3 } else { 2 },
                    "{context}"
                );
            }
        }
    }
}

fn listing(out: &Path) -> Vec<(String, String)> {
    let mut found: Vec<_> = fs::read_dir(out)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let holds = match fs::read_link(&path) {
                Ok(target) => format!("-> {}", target.display()),
                Err(_) if path.is_dir() => "directory".to_string(),
                Err(_) => fs::read_to_string(&path).unwrap(),
            };
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            (name, holds)
        })
        .collect();
    found.sort();
    found
}

/// Symlinks already where a file, a symlink, a hard link and a copy go: to a
/// file outside, to a directory outside, to an output of this run and to
/// nothing.
#[test]
fn a_symlink_where_a_member_goes_is_replaced_or_kept_but_never_followed() {
    let root = scratch::case("cli-existing-symlinks");
    let rar = root.join("links.rar");
    write_entries(
        &rar,
        &[
            unix_file("a", 0o640),
            unix_file("file", 0o400),
            link("copy", FILE_COPY, "a"),
            link("hard", HARD_LINK, "a"),
            link("soft", SYMLINK, "a"),
        ],
    );
    let outside = root.join("outside");
    let names = ["copy", "file", "hard", "soft"];
    let lay_out = |target: &str| {
        let _ = fs::remove_dir_all(root.join("out"));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir(root.join("out")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("victim"), "victim").unwrap();
        fs::set_permissions(outside.join("victim"), fs::Permissions::from_mode(0o644)).unwrap();
        for name in names {
            std::os::unix::fs::symlink(target, root.join("out").join(name)).unwrap();
        }
    };
    let entry = |name: &str, holds: &str| (name.to_string(), holds.to_string());
    let commands = [
        ("always", vec!["rars", "extract", "--overwrite=always"]),
        (
            "always",
            vec!["rars", "extract", "--overwrite=always", "--in-place"],
        ),
        ("always", vec!["unrars", "x", "-idq", "-o+"]),
        ("rename", vec!["rars", "extract", "--overwrite=rename"]),
        (
            "rename",
            vec!["rars", "extract", "--overwrite=rename", "--in-place"],
        ),
        ("rename", vec!["unrars", "x", "-idq", "-or"]),
        ("skip", vec!["unrars", "x", "-idq", "-o-"]),
        ("never", vec!["rars", "extract"]),
        ("never", vec!["rars", "extract", "--in-place"]),
    ];
    for target in ["../outside/victim", "../outside", "a", "missing"] {
        for (policy, command) in &commands {
            for threads in ["1", "2", "8"] {
                lay_out(target);
                let binary = if command[0] == "rars" {
                    env!("CARGO_BIN_EXE_rars")
                } else {
                    env!("CARGO_BIN_EXE_unrars")
                };
                let output = Command::new(binary)
                    .current_dir(&root)
                    .env("RAYON_NUM_THREADS", threads)
                    .args(&command[1..])
                    .args(["links.rar", "out/"])
                    .output()
                    .unwrap();
                let context = format!("{target} {command:?} {threads}: {output:?}");
                assert_eq!(
                    output.status.code(),
                    Some(i32::from(*policy == "never")),
                    "{context}"
                );
                let old = format!("-> {target}");
                let mut expected = vec![entry("a", "payload")];
                for name in names {
                    let made = if name == "soft" { "-> a" } else { "payload" };
                    match *policy {
                        "always" => expected.push(entry(name, made)),
                        "rename" => {
                            expected.push(entry(name, &old));
                            expected.push(entry(&format!("{name}(1)"), made));
                        }
                        _ => expected.push(entry(name, &old)),
                    }
                }
                expected.sort();
                assert_eq!(listing(&root.join("out")), expected, "{context}");
                assert_eq!(listing(&outside), [entry("victim", "victim")], "{context}");
                assert_eq!(mode(&outside.join("victim")), 0o644, "{context}");
                if *policy != "never" {
                    assert_eq!(mode(&root.join("out/a")), 0o640, "{context}");
                }
            }
        }
    }
}

#[test]
fn a_symlink_where_a_directory_goes_is_refused() {
    let root = scratch::case("cli-directory-over-symlink");
    let rar = root.join("dir.rar");
    write_entries(&rar, &[directory("d", 0o040700), unix_file("d/f", 0o644)]);
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    for args in [
        &["--overwrite=always"][..],
        &["--overwrite=always", "--in-place"],
        &["--overwrite=rename"],
        &["--overwrite=rename", "--in-place"],
        &[],
    ] {
        let out = root.join("out");
        let _ = fs::remove_dir_all(&out);
        fs::create_dir(&out).unwrap();
        std::os::unix::fs::symlink("../outside", out.join("d")).unwrap();
        let output = extract(&rar, &out, args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("crosses symlink"),
            "{output:?}"
        );
        assert_eq!(listing(&outside), [], "{args:?}");
        assert_eq!(
            fs::read_link(out.join("d")).unwrap(),
            Path::new("../outside")
        );
    }
}

/// Members that make a link, replace it and store below it, with every link
/// made as stored. Nothing lands outside, and a link that was there before
/// the run is only ever replaced by a member of its own name.
#[test]
fn links_replaced_in_one_run_never_lead_a_member_outside() {
    let root = scratch::case("cli-replaced-links");
    let rar = root.join("links.rar");
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("f"), "victim").unwrap();
    let up = "../outside";
    let cases: [(&str, Vec<rars::rar50::ArchiveEntry>); 5] = [
        (
            "a file over the link, then below it",
            vec![
                link("l", SYMLINK, "../outside/f"),
                unix_file("l", 0o600),
                unix_file("l/f", 0o600),
            ],
        ),
        (
            "the link made again, then a file below it",
            vec![
                link("l", SYMLINK, "x"),
                link("l", SYMLINK, up),
                unix_file("l/f", 0o600),
            ],
        ),
        (
            "a directory, a link in its place, then a file below",
            vec![
                directory("l", 0o040700),
                link("l", SYMLINK, up),
                unix_file("l/f", 0o600),
            ],
        ),
        (
            "a late mode, then a link in the file's place",
            vec![unix_file("l", 0o200), link("l", SYMLINK, "../outside/f")],
        ),
        (
            "a link, a directory in its place, then a link again",
            vec![
                link("l", SYMLINK, up),
                directory("l", 0o040700),
                link("l", SYMLINK, up),
                unix_file("l/f", 0o600),
            ],
        ),
    ];
    let before = mode(&outside.join("f"));
    for (case, entries) in &cases {
        write_entries(&rar, entries);
        for existing in [false, true] {
            for policy in ["--overwrite=always", "--overwrite=rename"] {
                for place in [&[][..], &["--in-place"]] {
                    let out = root.join("out");
                    let _ = fs::remove_dir_all(&out);
                    fs::create_dir(&out).unwrap();
                    if existing {
                        std::os::unix::fs::symlink(up, out.join("l")).unwrap();
                    }
                    let args = [&[policy, "--symlinks=all"], place].concat();
                    let output = extract(&rar, &out, &args);
                    let context = format!("{case} {existing} {args:?}: {output:?}");
                    assert_eq!(
                        listing(&outside),
                        [("f".to_string(), "victim".to_string())],
                        "{context}"
                    );
                    assert_eq!(mode(&outside.join("f")), before, "{context}");
                    if existing && policy == "--overwrite=rename" {
                        assert_eq!(
                            fs::read_link(out.join("l")).unwrap(),
                            Path::new(up),
                            "{context}"
                        );
                    }
                }
            }
        }
    }
}
