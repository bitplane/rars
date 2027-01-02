//! `unrars` as callers run it: the commands, output lines and exit codes they rely on.

// Tests still use the deprecated per-family parsers.
#![allow(deprecated)]

#[cfg(unix)]
#[path = "support/closed_pipe.rs"]
mod closed_pipe;
#[path = "../../rars/tests/support/family_writers.rs"]
mod family_writers;
#[path = "support/scratch.rs"]
mod scratch;
#[cfg(unix)]
use closed_pipe::{into_closed_pipe, write_archive_with_long_output};
use rars::{Archive, ArchiveVersion, Builder, ReadOptions, VolumeStart};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn unrars(dir: &Path, args: &[&str]) -> Output {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    unrars_os(dir, &args)
}

fn unrars_os(dir: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unrars"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Stdout as a terminal shows it: see [`rendered`].
fn stdout(output: &Output) -> String {
    rendered(&String::from_utf8_lossy(&output.stdout))
}

/// What a terminal shows of `text`: a backspace moves back over the
/// character before it, for the next to overwrite, and spaces at the end of
/// a line don't show.
fn rendered(text: &str) -> String {
    text.split('\n')
        .map(|raw| {
            let mut line: Vec<char> = Vec::new();
            let mut at = 0;
            for c in raw.chars() {
                if c == '\u{8}' {
                    at = usize::saturating_sub(at, 1);
                    continue;
                }
                if at < line.len() {
                    line[at] = c;
                } else {
                    line.push(c);
                }
                at += 1;
            }
            line.into_iter().collect::<String>().trim_end().to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn builder(password: Option<&[u8]>) -> Builder {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(password.map(<[u8]>::to_vec));
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    builder.add_directory(b"sub".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"sub/b.bin".to_vec(), payload(), None, None)
        .unwrap();
    builder
}

fn payload() -> Vec<u8> {
    (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect()
}

fn write(dir: &Path, name: &str, password: Option<&[u8]>) -> PathBuf {
    let path = dir.join(name);
    builder(password).write_to_path(&path, None).unwrap();
    path
}

#[test]
fn extracts_with_the_lines_callers_parse() {
    let dir = scratch::case("unrars-extract");
    write(&dir, "plain.rar", None);
    let output = unrars(&dir, &["x", "-idp", "-o+", "-p-", "plain.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Extracting from plain.rar"), "{text}");
    // The destination as given, then the member's path with native separators.
    let extracted = format!(
        "Extracting  {}",
        Path::new("out/").join("sub").join("b.bin").display()
    );
    assert!(
        text.lines()
            .any(|line| line.starts_with(&extracted) && line.ends_with("OK")),
        "{text}"
    );
    assert!(text.contains("Creating    out/sub"), "{text}");
    assert!(text.trim_end().ends_with("All OK"), "{text}");
    assert!(!text.contains("Roshal"));
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());
}

/// An archive cut inside its recovery record, after its last member.
fn write_cut_in_recovery_record(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    builder(None)
        .recovery_percent(Some(10))
        .write_to_path(&path, None)
        .unwrap();
    let archive = rars::rar50::Archive::parse_path(&path).unwrap();
    let recovery = archive.services().find(|service| service.name == b"RR");
    let cut = recovery.unwrap().block.data_range.start + 100;
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..cut]).unwrap();
    path
}

#[test]
fn a_truncated_archive_is_a_warning_after_every_member() {
    let dir = scratch::case("unrars-truncated");
    write_cut_in_recovery_record(&dir, "cut.rar");
    for args in [
        &["t", "cut.rar"][..],
        &["x", "-o+", "cut.rar", "out/"],
        &["l", "cut.rar"],
        &["lb", "cut.rar"],
    ] {
        let output = unrars(&dir, args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr(&output)
        );
        let errors = stderr(&output);
        assert!(
            errors.contains("Unexpected end of archive"),
            "{args:?}: {errors}"
        );
        assert!(
            errors.contains("Truncated at the service block: recovery record"),
            "{args:?}: {errors}"
        );
        let text = stdout(&output);
        assert!(!text.contains("All OK"), "{args:?}: {text}");
        if args[0] == "t" {
            assert!(text.contains("Total errors: 1"), "{text}");
            assert!(text
                .lines()
                .any(|line| line.contains("b.bin") && line.ends_with("OK")));
        }
    }
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());
}

/// Issue #489: like unrar, nothing to say about a file that stops at its end
/// block, when the recovery record before it shows no member can be missing.
/// Where a member could be, the cut is still reported.
#[test]
fn a_file_stopping_at_its_end_block_after_every_member_tests_clean() {
    let dir = scratch::case("unrars-end-block");
    let path = dir.join("cut.rar");
    builder(None)
        .recovery_percent(Some(10))
        .write_to_path(&path, None)
        .unwrap();
    let bytes = fs::read(&path).unwrap();
    // RAR 5's end block is eight bytes here: CRC, size, type, flags and end flags.
    fs::write(&path, &bytes[..bytes.len() - 8]).unwrap();
    let output = unrars(&dir, &["t", "cut.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).is_empty(), "{}", stderr(&output));
    assert!(stdout(&output).trim_end().ends_with("All OK"));

    let plain = dir.join("plain.rar");
    builder(None).write_to_path(&plain, None).unwrap();
    let bytes = fs::read(&plain).unwrap();
    fs::write(&plain, &bytes[..bytes.len() - 8]).unwrap();
    let output = unrars(&dir, &["t", "plain.rar"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("Unexpected end of archive"));
}

#[test]
fn keeps_or_replaces_existing_files() {
    let dir = scratch::case("unrars-overwrite");
    write(&dir, "plain.rar", None);
    fs::create_dir(dir.join("out")).unwrap();
    fs::write(dir.join("out/a.txt"), b"mine").unwrap();
    // Once every file is there, keeping them all writes nothing, which unrar reports as no files.
    for (keep, code) in [(&["-o-"][..], 0), (&[][..], 10)] {
        let mut args = vec!["x", "-idq"];
        args.extend(keep);
        args.extend(["plain.rar", "out/"]);
        assert_eq!(unrars(&dir, &args).status.code(), Some(code));
        assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"mine");
    }
    let output = unrars(&dir, &["x", "-idq", "-y", "plain.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");
}

/// Issue #1224: on a terminal, unrar's question decides instead.
#[cfg(unix)]
#[test]
fn asks_on_a_terminal_before_overwriting() {
    let dir = scratch::case("unrars-overwrite-tty");
    let time = Some(rars::Timestamp::from_unix_seconds(1_700_000_000));
    let archive = |file: &str, members: &[(&str, &str)], link: bool| {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .allow_duplicate_names(true);
        for (name, data) in members {
            builder
                .add_bytes(
                    name.as_bytes().to_vec(),
                    data.as_bytes().to_vec(),
                    time,
                    None,
                )
                .unwrap();
        }
        if link {
            builder
                .add_unix_symlink(b"link.txt".to_vec(), b"a.txt".to_vec(), false, time, None)
                .unwrap();
        }
        fs::write(dir.join(file), builder.to_bytes().unwrap()).unwrap();
    };
    let abc = ["a.txt", "b.txt", "c.txt"].map(|name| (name, format!("new {name}\n")));
    let abc = [0, 1, 2].map(|index| (abc[index].0, abc[index].1.as_str()));
    archive("abc.rar", &abc, false);
    archive("abc2.rar", &abc, false);
    archive("repeat.rar", &[abc[0], ("a.txt", "again\n")], false);
    archive("links.rar", &abc[..1], true);
    let output = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/test_cli_tty.py"))
        .arg(env!("CARGO_BIN_EXE_unrars"))
        .arg("overwrite")
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn e_drops_paths_and_or_renames_beside_existing_files() {
    let dir = scratch::case("unrars-flat");
    write(&dir, "plain.rar", None);
    let output = unrars(&dir, &["e", "-idq", "plain.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("out/b.bin")).unwrap(), payload());
    assert!(!dir.join("out/sub").exists());

    let output = unrars(&dir, &["e", "-idq", "-or", "plain.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("out/b(1).bin")).unwrap(), payload());
    assert_eq!(fs::read(dir.join("out/a(1).txt")).unwrap(), b"hello\n");

    // Two members on one flat name: -o- keeps the first, -o+ the last, -or both.
    let mut repeated = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, data) in [("a/readme.txt", "first"), ("b/readme.txt", "second")] {
        repeated
            .add_bytes(
                name.as_bytes().to_vec(),
                data.as_bytes().to_vec(),
                None,
                None,
            )
            .unwrap();
    }
    repeated
        .write_to_path(&dir.join("repeated.rar"), None)
        .unwrap();
    for (switch, out, files) in [
        ("-o-", "keep", &[("readme.txt", "first")][..]),
        ("-o+", "over", &[("readme.txt", "second")]),
        (
            "-or",
            "both",
            &[("readme.txt", "first"), ("readme(1).txt", "second")],
        ),
    ] {
        let output = unrars(
            &dir,
            &["e", "-idq", switch, "repeated.rar", &format!("{out}/")],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{switch} {}",
            stderr(&output)
        );
        for (name, data) in files {
            assert_eq!(fs::read_to_string(dir.join(out).join(name)).unwrap(), *data);
        }
    }
    let output = unrars(&dir, &["e", "-idq", "-o-", "repeated.rar", "keep/"]);
    assert_eq!(output.status.code(), Some(10), "{}", stderr(&output));
}

#[test]
fn prints_a_member_to_stdout_as_rarfile_asks() {
    let dir = scratch::case("unrars-print");
    write(&dir, "plain.rar", None);
    let check = unrars(&dir, &["-inul", "-?"]);
    assert_eq!(check.status.code(), Some(0));
    assert!(check.stdout.is_empty() || stdout(&check).contains("Usage"));
    let output = unrars(&dir, &["p", "-inul", "-p-", "--", "plain.rar", "sub/b.bin"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(output.stdout, payload());
}

#[test]
fn reads_later_volumes_and_names_a_missing_one() {
    let dir = scratch::case("unrars-volumes");
    let volumes = builder(None)
        .volume_size(Some(8 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 3);
    for (index, bytes) in volumes.iter().enumerate() {
        fs::write(dir.join(format!("set.part{}.rar", index + 1)), bytes).unwrap();
    }
    let output = unrars(&dir, &["x", "-idp", "-o+", "-p-", "set.part1.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Extracting from set.part2.rar"), "{text}");
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());

    let last = format!("set.part{}.rar", volumes.len());
    fs::remove_file(dir.join(&last)).unwrap();
    let output = unrars(
        &dir,
        &["x", "-idp", "-o+", "-p-", "set.part1.rar", "again/"],
    );
    assert_eq!(output.status.code(), Some(6));
    assert!(
        stderr(&output).contains(&format!("Cannot find volume {last}")),
        "{}",
        stderr(&output)
    );
}

#[test]
fn reports_damage_passwords_and_non_archives() {
    let dir = scratch::case("unrars-failures");
    let path = write(&dir, "bad.rar", None);
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes
        .windows(64)
        .position(|window| window == &payload()[1000..1064])
        .unwrap();
    bytes[at] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    let output = unrars(&dir, &["t", "-idq", "bad.rar"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("sub/b.bin"), "{}", stderr(&output));
    assert!(stderr(&output).contains("- checksum error"));

    write(&dir, "enc.rar", Some(b"secret"));
    let output = unrars(&dir, &["x", "-idq", "-pwrong", "enc.rar", "out/"]);
    assert_eq!(output.status.code(), Some(11));
    assert!(stderr(&output).contains("Incorrect password"));
    let output = unrars(&dir, &["x", "-idq", "-psecret", "enc.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");

    fs::write(dir.join("junk.rar"), b"not an archive").unwrap();
    let output = unrars(&dir, &["x", "-idp", "junk.rar", "out/"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive junk.rar\n");
    assert_eq!(unrars(&dir, &["q", "junk.rar"]).status.code(), Some(7));
}

/// Three stored members, the middle one [`payload`].
fn write_three(path: &Path, version: ArchiveVersion) {
    let mut builder = Builder::new(version).store(true);
    for (name, data) in [
        (&b"a.txt"[..], b"hello\n".to_vec()),
        (b"mid.bin", payload()),
        (b"z.txt", b"after\n".to_vec()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    builder.write_to_path(path, None).unwrap();
}

/// Issue #365: `-kb` keeps a member that fails its checksum with every byte
/// read for it, says so as unrar does after the file's line, goes on to the
/// members after it and exits with unrar's checksum status. Without `-kb`
/// nothing of it is kept.
#[test]
fn kb_keeps_a_member_that_fails_its_checksum() {
    let dir = scratch::case("unrars-kb-checksum");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let name = format!("{version:?}.rar");
        let path = dir.join(&name);
        write_three(&path, version);
        let mut bytes = fs::read(&path).unwrap();
        let start = bytes
            .windows(64)
            .position(|window| window == &payload()[..64])
            .unwrap();
        bytes[start + 1000] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        let mut damaged = payload();
        damaged[1000] ^= 0xff;

        let out = format!("kb-{version:?}/");
        let output = unrars(&dir, &["x", "-kb", &name, &out]);
        let errors = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{version:?}: {errors}");
        assert!(
            errors.contains(&format!("{:<20} - checksum error", "mid.bin")),
            "{version:?}: {errors}"
        );
        let text = stdout(&output);
        assert!(text.contains("Total errors: 1"), "{version:?}: {text}");
        let kept_line = format!("Extracting  {}", Path::new(&out).join("mid.bin").display());
        assert!(
            text.lines()
                .any(|line| line.starts_with(&kept_line) && !line.ends_with("OK")),
            "{version:?}: {text}"
        );
        assert!(fs::read(dir.join(&out).join("mid.bin")).unwrap() == damaged);
        assert_eq!(fs::read(dir.join(&out).join("a.txt")).unwrap(), b"hello\n");
        assert_eq!(fs::read(dir.join(&out).join("z.txt")).unwrap(), b"after\n");

        let out = format!("plain-{version:?}/");
        let output = unrars(&dir, &["x", &name, &out]);
        assert_eq!(output.status.code(), Some(3), "{version:?}");
        assert!(stderr(&output).contains("- checksum error"));
        assert!(!dir.join(&out).join("mid.bin").exists(), "{version:?}");
    }
}

/// Issue #365: `-kb` reads past a file header whose checksum fails, reports
/// it as unrar does and extracts its member and the ones after it.
#[test]
fn kb_reads_past_a_damaged_file_header() {
    let dir = scratch::case("unrars-kb-header");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let name = format!("{version:?}.rar");
        let path = dir.join(&name);
        write_three(&path, version);
        let mut bytes = fs::read(&path).unwrap();
        let at = bytes.windows(7).position(|v| v == b"mid.bin").unwrap();
        // Renames it to lid.bin, so the header fails its checksum.
        bytes[at] ^= 0x01;
        fs::write(&path, bytes).unwrap();

        let out = format!("kb-{version:?}/");
        let output = unrars(&dir, &["x", "-kb", &name, &out]);
        let errors = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{version:?}: {errors}");
        assert!(
            errors.contains("lid.bin - the file header is corrupt"),
            "{version:?}: {errors}"
        );
        assert_eq!(
            errors.contains("Corrupt header is found"),
            version == ArchiveVersion::Rar50,
            "{version:?}: {errors}"
        );
        assert!(stdout(&output).contains("Total errors: 2"), "{version:?}");
        assert_eq!(fs::read(dir.join(&out).join("lid.bin")).unwrap(), payload());
        assert_eq!(fs::read(dir.join(&out).join("z.txt")).unwrap(), b"after\n");
    }
}

#[test]
fn selects_members_by_mask_and_lists_bare_names() {
    let dir = scratch::case("unrars-masks");
    write(&dir, "plain.rar", None);
    let output = unrars(&dir, &["x", "-idq", "plain.rar", "*.txt", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(dir.join("out/a.txt").exists());
    assert!(!dir.join("out/sub/b.bin").exists());
    let output = unrars(&dir, &["x", "-idp", "plain.rar", "nothing.txt", "none/"]);
    assert_eq!(output.status.code(), Some(10));
    assert!(stdout(&output).contains("No files to extract"));
    let output = unrars(&dir, &["lb", "plain"]);
    assert_eq!(stdout(&output), "a.txt\nsub\nsub/b.bin\n");
}

/// Issue #564: the last word names the destination when it is a directory
/// that is already there, trailing separator or not.
#[test]
fn an_existing_directory_is_the_destination_without_a_separator() {
    let dir = scratch::case("unrars-destination-dir");
    write(&dir, "plain.rar", None);
    fs::create_dir(dir.join("out")).unwrap();
    let output = unrars(&dir, &["x", "-idq", "plain.rar", "out"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());
    // A word that names no directory is still a mask.
    let output = unrars(&dir, &["x", "-idq", "plain.rar", "elsewhere"]);
    assert_eq!(output.status.code(), Some(10), "{}", stderr(&output));
    assert!(!dir.join("elsewhere").exists());
}

/// Issue #564: `*` and `?` in the archive's name are expanded, and a volume
/// set they match is read once, from its first volume.
#[test]
fn expands_wildcards_in_the_archive_name() {
    let dir = scratch::case("unrars-archive-wildcards");
    for (name, member) in [("one.rar", "first.txt"), ("two.rar", "second.txt")] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(
                member.as_bytes().to_vec(),
                name.as_bytes().to_vec(),
                None,
                None,
            )
            .unwrap();
        builder.write_to_path(&dir.join(name), None).unwrap();
    }
    let volumes = builder(None)
        .volume_size(Some(8 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 3);
    for (index, bytes) in volumes.iter().enumerate() {
        fs::write(dir.join(format!("set.part{}.rar", index + 1)), bytes).unwrap();
    }
    let output = unrars(&dir, &["x", "-o+", "-p-", "*.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    for name in ["one.rar", "two.rar", "set.part1.rar", "set.part2.rar"] {
        let line = format!("Extracting from {name}\n");
        assert_eq!(text.matches(&line).count(), 1, "{name}: {text}");
    }
    assert_eq!(text.matches("All OK").count(), 1, "{text}");
    assert_eq!(fs::read(dir.join("out/first.txt")).unwrap(), b"one.rar");
    assert_eq!(fs::read(dir.join("out/second.txt")).unwrap(), b"two.rar");
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());

    let output = unrars(&dir, &["x", "-idq", "o?e.rar", "single/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(dir.join("single/first.txt").exists());
    assert!(!dir.join("single/second.txt").exists());

    let output = unrars(&dir, &["x", "none*.rar", "none/"]);
    assert_eq!(output.status.code(), Some(10), "{}", stderr(&output));
    assert!(stdout(&output).contains("No files to extract"));
}

/// An archive whose `a.txt` needs a password and whose `info.nfo` doesn't.
fn write_mixed(path: &Path) {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"secret text\n".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"info.nfo".to_vec(), b"info\n".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption(b"a.txt", Some(b"secret".to_vec()), None)
        .unwrap();
    builder.write_to_path(path, None).unwrap();
}

/// Issue #564: a member that needs a password no one gave, or gets the
/// wrong one, is reported by name and the run goes on to the next. One the
/// command line doesn't ask for is passed over without a word.
#[test]
fn a_member_with_the_wrong_password_does_not_stop_the_run() {
    let dir = scratch::case("unrars-mixed-password");
    write_mixed(&dir.join("mixed.rar"));
    for (password, out) in [("-p-", "none/"), ("-pwrong", "wrong/")] {
        let output = unrars(&dir, &["x", password, "mixed.rar", out]);
        assert_eq!(output.status.code(), Some(11), "{password}");
        let errors = stderr(&output);
        assert_eq!(
            errors.trim_end(),
            "Incorrect password for a.txt",
            "{password}"
        );
        assert!(stdout(&output).contains("Total errors: 1"), "{password}");
        assert_eq!(fs::read(dir.join(out).join("info.nfo")).unwrap(), b"info\n");
        assert!(!dir.join(out).join("a.txt").exists(), "{password}");
    }
    let output = unrars(&dir, &["x", "-p-", "mixed.rar", "info.nfo", "plain/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).is_empty(), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("plain/info.nfo")).unwrap(), b"info\n");

    let output = unrars(&dir, &["p", "-inul", "-p-", "mixed.rar", "nosuch"]);
    assert_eq!(output.status.code(), Some(10));
    let output = unrars(&dir, &["p", "-inul", "-pwrong", "mixed.rar", "info.nfo"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"info\n");
    let output = unrars(&dir, &["x", "-idq", "-psecret", "mixed.rar", "right/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("right/a.txt")).unwrap(), b"secret text\n");
}

/// As unrar does, a member stays when a later one of its name, in the same
/// volume or the next, needs another password.
#[test]
fn a_locked_member_leaves_an_earlier_one_of_its_name() {
    let dir = scratch::case("unrars-locked-repeat");
    for (set, padding) in [("near", 10), ("far", 5000)] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .allow_duplicate_names(true)
            .volume_size(Some(4096));
        for (name, data) in [
            (&b"a"[..], b"first".to_vec()),
            (b"m", vec![b'm'; padding]),
            (b"a", b"second".to_vec()),
            (b"z", vec![b'z'; 5000]),
        ] {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        }
        let id = builder.member_ids().nth(2).unwrap();
        builder
            .set_entry_encryption_by_id(id, Some(b"secret".to_vec()), None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        for (index, bytes) in volumes.iter().enumerate() {
            fs::write(dir.join(format!("{set}.part{}.rar", index + 1)), bytes).unwrap();
        }
        for (index, switches) in [&["-o+"][..], &["-or"], &["-o-"], &["-o+", "-kb"]]
            .into_iter()
            .enumerate()
        {
            for password in ["-p-", "-pwrong"] {
                let out = format!("{set}{index}{password}/");
                let archive = format!("{set}.part1.rar");
                let args = [&["x", password], switches, &[archive.as_str(), &out]].concat();
                let output = unrars(&dir, &args);
                assert_eq!(output.status.code(), Some(11), "{args:?}");
                assert_eq!(files_under(&dir.join(&out)), ["a", "m", "z"], "{args:?}");
                assert_eq!(
                    fs::read(dir.join(&out).join("a")).unwrap(),
                    b"first",
                    "{args:?}"
                );
            }
        }
    }
}

/// Several errors give the code unrar 7.20 gives, whatever order they come in: a
/// wrong password's over a checksum error's, else the last's.
#[test]
fn several_errors_give_unrars_exit_code() {
    let dir = scratch::case("unrars-several-errors");
    let archive = |damaged: bool, locked: bool| {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        if damaged {
            builder
                .add_bytes(b"bad.txt".to_vec(), b"to damage".to_vec(), None, None)
                .unwrap();
        }
        if locked {
            builder
                .add_bytes(b"locked.txt".to_vec(), b"secret".to_vec(), None, None)
                .unwrap();
            builder
                .set_entry_encryption(b"locked.txt", Some(b"secret".to_vec()), None)
                .unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        if damaged {
            let at = bytes.windows(9).position(|at| at == b"to damage").unwrap();
            bytes[at] ^= 1;
        }
        bytes
    };
    let (damaged, locked, not_rar) = (archive(true, false), archive(false, true), vec![b'x'; 99]);
    fs::write(dir.join("both.rar"), archive(true, true)).unwrap();
    for command in ["t", "x", "p"] {
        let output = unrars(&dir, &[command, "-pwrong", "both.rar"]);
        assert_eq!(output.status.code(), Some(11), "{command}");
        assert_eq!(
            stderr(&output).trim(),
            "bad.txt              - checksum error\nIncorrect password for locked.txt",
            "{command}"
        );
    }
    for (first, second, code) in [
        (&damaged, &locked, 11),
        (&locked, &damaged, 11),
        (&damaged, &not_rar, 13),
        (&not_rar, &damaged, 3),
        (&not_rar, &locked, 11),
        (&locked, &not_rar, 13),
    ] {
        fs::write(dir.join("set1.rar"), first).unwrap();
        fs::write(dir.join("set2.rar"), second).unwrap();
        let output = unrars(&dir, &["t", "-pwrong", "set*.rar"]);
        assert_eq!(output.status.code(), Some(code), "{}", stderr(&output));
    }
}

/// As unrar does, `-kb` leaves no file for a member another password opens,
/// and leaves one already there as it was: no data was read for it.
#[test]
fn keeping_broken_files_leaves_out_a_member_with_another_password() {
    let dir = scratch::case("unrars-kb-password");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, password) in [("a.txt", "mine"), ("d/b.txt", "other"), ("e.txt", "other")] {
        builder
            .add_bytes(name.into(), b"new\n".to_vec(), None, None)
            .unwrap();
        builder
            .set_entry_encryption(name.as_bytes(), Some(password.into()), None)
            .unwrap();
    }
    builder.write_to_path(&dir.join("mixed.rar"), None).unwrap();
    for (password, name, fits) in [("-pmine", "mine/", true), ("-p-", "none/", false)] {
        let out = dir.join(name);
        fs::create_dir(&out).unwrap();
        fs::write(out.join("e.txt"), b"old\n").unwrap();
        let output = unrars(&dir, &["x", "-y", "-kb", password, "mixed.rar", name]);
        assert_eq!(output.status.code(), Some(11), "{password}");
        let mut errors = "Incorrect password for d/b.txt\nIncorrect password for e.txt".to_string();
        if !fits {
            errors.insert_str(0, "Incorrect password for a.txt\n");
        }
        assert_eq!(stderr(&output).trim(), errors, "{password}");
        assert_eq!(out.join("a.txt").exists(), fits, "{password}");
        assert!(!out.join("d").exists(), "{password}");
        assert_eq!(fs::read(out.join("e.txt")).unwrap(), b"old\n", "{password}");
        assert!(!stdout(&output).contains("d/b.txt"), "{password}");
    }
}

/// Issue #564: without `-kb`, a member that fails its checksum is reported
/// and left out, and the members after it are still extracted or tested.
#[test]
fn a_checksum_error_does_not_stop_the_run() {
    let dir = scratch::case("unrars-checksum-continue");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let name = format!("{version:?}.rar");
        let path = dir.join(&name);
        write_three(&path, version);
        let mut bytes = fs::read(&path).unwrap();
        let start = bytes
            .windows(64)
            .position(|window| window == &payload()[..64])
            .unwrap();
        bytes[start + 1000] ^= 0xff;
        fs::write(&path, bytes).unwrap();

        let out = format!("out-{version:?}/");
        let output = unrars(&dir, &["x", &name, &out]);
        assert_eq!(output.status.code(), Some(3), "{version:?}");
        assert_eq!(
            stderr(&output).trim_end(),
            format!("{:<20} - checksum error", "mid.bin"),
            "{version:?}"
        );
        assert!(stdout(&output).contains("Total errors: 1"), "{version:?}");
        assert!(!dir.join(&out).join("mid.bin").exists(), "{version:?}");
        assert_eq!(fs::read(dir.join(&out).join("a.txt")).unwrap(), b"hello\n");
        assert_eq!(fs::read(dir.join(&out).join("z.txt")).unwrap(), b"after\n");

        let output = unrars(&dir, &["t", &name]);
        assert_eq!(output.status.code(), Some(3), "{version:?}");
        let text = stdout(&output);
        let tested = |name: &str, passed: bool| {
            text.lines().any(|line| {
                line.starts_with("Testing ")
                    && line.contains(name)
                    && line.ends_with("OK") == passed
            })
        };
        assert!(tested("a.txt", true), "{version:?}: {text}");
        assert!(tested("mid.bin", false), "{version:?}: {text}");
        assert!(tested("z.txt", true), "{version:?}: {text}");

        // A damaged member the command line doesn't ask for is no error.
        let only = format!("only-{version:?}/");
        let output = unrars(&dir, &["x", "-idq", &name, "z.txt", &only]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{version:?}: {}",
            stderr(&output)
        );
        assert_eq!(fs::read(dir.join(&only).join("z.txt")).unwrap(), b"after\n");
    }
}

/// The files under `root`, as `/`-separated relative paths.
fn files_under(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let parts: Vec<_> = path
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            found.push(parts.join("/"));
        }
    }
    found.sort();
    found
}

/// Issue #564: a plain name is a path from the archive root and takes a
/// directory's contents with it; a wildcard without a path matches names in
/// any directory.
#[test]
fn masks_select_as_unrar_does() {
    let dir = scratch::case("unrars-mask-rules");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"root\n".to_vec(), None, None)
        .unwrap();
    builder.add_directory(b"sub".to_vec(), None, None).unwrap();
    for name in ["sub/a.txt", "sub/b.txt", "sub/deeper/a.txt"] {
        builder
            .add_bytes(name.as_bytes().to_vec(), b"x\n".to_vec(), None, None)
            .unwrap();
    }
    builder.write_to_path(&dir.join("masks.rar"), None).unwrap();
    let listed = |masks: &[&str]| {
        let mut args = vec!["lb", "masks.rar"];
        args.extend(masks);
        stdout(&unrars(&dir, &args))
    };
    assert_eq!(listed(&["a.txt"]), "a.txt\n");
    assert_eq!(
        listed(&["sub"]),
        "sub\nsub/a.txt\nsub/b.txt\nsub/deeper/a.txt\n"
    );
    assert_eq!(
        listed(&["*.txt"]),
        "a.txt\nsub/a.txt\nsub/b.txt\nsub/deeper/a.txt\n"
    );
    assert_eq!(listed(&["s*"]), "sub\n");
    assert_eq!(listed(&["deeper"]), "");

    for (mask, out, files) in [
        ("a.txt", "root", &["a.txt"][..]),
        (
            "sub",
            "tree",
            &["sub/a.txt", "sub/b.txt", "sub/deeper/a.txt"],
        ),
    ] {
        let output = unrars(&dir, &["x", "-idq", "masks.rar", mask, &format!("{out}/")]);
        assert_eq!(output.status.code(), Some(0), "{mask}: {}", stderr(&output));
        assert_eq!(files_under(&dir.join(out)), files, "{mask}");
    }
}

/// A member for [`rar5_by_hand`]: name, data, one extra record (its type and
/// body, or nothing), compression info.
type HandMember<'a> = (&'a [u8], &'a [u8], &'a [u8], u64);

/// A RAR 5 archive of members with the given headers, built by hand for
/// headers rars doesn't write: file version records, hard links, or
/// compression methods from later versions. Each member's CRC32 is of its data.
fn rar5_by_hand(path: &Path, members: &[HandMember<'_>]) {
    rar5_by_hand_as(path, 1, 0o100644, members);
}

/// [`rar5_by_hand`] with every member from `host` with `attributes`.
fn rar5_by_hand_as(path: &Path, host: u64, attributes: u64, members: &[HandMember<'_>]) {
    fn vint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }
    fn block(header: &[u8], out: &mut Vec<u8>) {
        let mut sized = Vec::new();
        vint(header.len() as u64, &mut sized);
        sized.extend_from_slice(header);
        out.extend_from_slice(&rars::crc32::crc32(&sized).to_le_bytes());
        out.extend_from_slice(&sized);
    }
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    block(&[1, 0, 0], &mut bytes);
    for &(name, data, record, compression) in members {
        let mut extra = Vec::new();
        if !record.is_empty() {
            vint(record.len() as u64, &mut extra);
            extra.extend_from_slice(record);
        }
        // A file header with a data area, and an extra area if there is one.
        let mut header = vec![2];
        vint(if extra.is_empty() { 0x02 } else { 0x03 }, &mut header);
        if !extra.is_empty() {
            vint(extra.len() as u64, &mut header);
        }
        vint(data.len() as u64, &mut header);
        // Flags (CRC32 present), size, attributes, CRC32, compression, host.
        vint(0x04, &mut header);
        vint(data.len() as u64, &mut header);
        vint(attributes, &mut header);
        header.extend_from_slice(&rars::crc32::crc32(data).to_le_bytes());
        vint(compression, &mut header);
        vint(host, &mut header);
        vint(name.len() as u64, &mut header);
        header.extend_from_slice(name);
        header.extend_from_slice(&extra);
        block(&header, &mut bytes);
        bytes.extend_from_slice(data);
    }
    block(&[5, 0, 0], &mut bytes);
    fs::write(path, bytes).unwrap();
}

/// Two stored copies of `v.txt`, an older one with a file version record as
/// `rar -ver` writes it, then the latest, and `x;1`, a file whose name only
/// looks like a version.
fn write_versions(path: &Path) {
    rar5_by_hand(
        path,
        &[
            // Type 4, no flags, then the version number.
            (b"v.txt", b"one\n", &[4, 0, 1], 0),
            (b"v.txt", b"two\n", &[], 0),
            (b"x;1", b"semi\n", &[], 0),
        ],
    );
}

/// Issue #564: older copies of a file are extracted only with `-ver`, and
/// listed either way.
#[test]
fn older_file_versions_need_ver() {
    let dir = scratch::case("unrars-versions");
    write_versions(&dir.join("ver.rar"));
    assert_eq!(
        stdout(&unrars(&dir, &["lb", "ver.rar"])),
        "v.txt;1\nv.txt\nx;1\n"
    );
    let output = unrars(&dir, &["x", "-idq", "ver.rar", "latest/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(files_under(&dir.join("latest")), ["v.txt", "x;1"]);
    assert_eq!(fs::read(dir.join("latest/v.txt")).unwrap(), b"two\n");

    let output = unrars(&dir, &["x", "-idq", "-ver", "ver.rar", "all/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("all/v.txt;1")).unwrap(), b"one\n");
    assert_eq!(fs::read(dir.join("all/v.txt")).unwrap(), b"two\n");
}

/// Issue #565: an archive cut inside its last member's data gives every
/// member before the cut, whatever `-kb` says, and lists all three.
#[test]
fn a_cut_archive_gives_the_members_before_the_cut() {
    let dir = scratch::case("unrars-cut-member");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let name = format!("{version:?}.rar");
        let path = dir.join(&name);
        let mut builder = Builder::new(version).store(true);
        for (member, data) in [
            (&b"a.txt"[..], b"hello\n".to_vec()),
            (b"z.txt", b"after\n".to_vec()),
            (b"big.bin", payload()),
        ] {
            builder
                .add_bytes(member.to_vec(), data, None, None)
                .unwrap();
        }
        builder.write_to_path(&path, None).unwrap();
        let bytes = fs::read(&path).unwrap();
        let start = bytes
            .windows(64)
            .position(|window| window == &payload()[..64])
            .unwrap();
        fs::write(&path, &bytes[..start + 5000]).unwrap();

        let out = format!("out-{version:?}/");
        let output = unrars(&dir, &["x", &name, &out]);
        let errors = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{version:?}: {errors}");
        assert!(
            errors.contains(&format!("{:<20} - checksum error", "big.bin")),
            "{version:?}: {errors}"
        );
        assert!(
            errors.contains("Unexpected end of archive"),
            "{version:?}: {errors}"
        );
        assert!(!errors.contains("not RAR archive"), "{version:?}: {errors}");
        assert!(stdout(&output).contains("Total errors: 2"), "{version:?}");
        assert_eq!(
            files_under(&dir.join(&out)),
            ["a.txt", "z.txt"],
            "{version:?}"
        );

        let output = unrars(&dir, &["t", &name]);
        assert_eq!(output.status.code(), Some(3), "{version:?}");

        let output = unrars(&dir, &["lb", &name]);
        assert_eq!(output.status.code(), Some(1), "{version:?}");
        assert_eq!(stdout(&output), "a.txt\nz.txt\nbig.bin\n", "{version:?}");
        let output = unrars(&dir, &["l", &name]);
        assert_eq!(output.status.code(), Some(1), "{version:?}");
        assert!(stderr(&output).contains("Unexpected end of archive"));
    }
}

/// Issue #565: without `-kb`, a file header that fails its checksum is
/// reported as unrar does, and its member and those after it are read.
#[test]
fn a_damaged_file_header_is_read_past() {
    let dir = scratch::case("unrars-damaged-header");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let name = format!("{version:?}.rar");
        let path = dir.join(&name);
        write_three(&path, version);
        let mut bytes = fs::read(&path).unwrap();
        let at = bytes.windows(7).position(|v| v == b"mid.bin").unwrap();
        // Renames it to lid.bin, so the header fails its checksum.
        bytes[at] ^= 0x01;
        fs::write(&path, bytes).unwrap();
        for args in [&["x"][..], &["t"], &["l"], &["p", "-inul"]] {
            let mut args = args.to_vec();
            let out = format!("out-{version:?}/");
            args.push(&name);
            if args[0] == "x" {
                args.push(&out);
            }
            let output = unrars(&dir, &args);
            let errors = stderr(&output);
            assert_eq!(
                output.status.code(),
                Some(3),
                "{version:?} {args:?}: {errors}"
            );
            if args[0] != "p" {
                assert!(
                    errors.contains("lid.bin - the file header is corrupt"),
                    "{version:?} {args:?}: {errors}"
                );
                assert!(!errors.contains("ERROR"), "{version:?} {args:?}: {errors}");
            }
        }
        let out = dir.join(format!("out-{version:?}"));
        assert_eq!(fs::read(out.join("lid.bin")).unwrap(), payload());
        assert_eq!(fs::read(out.join("z.txt")).unwrap(), b"after\n");
    }
}

/// Issue #565: damage to the main archive header is named as unrar names it.
#[test]
fn a_damaged_main_header_is_named() {
    let dir = scratch::case("unrars-main-header");
    let path = write(&dir, "main.rar", None);
    let mut bytes = fs::read(&path).unwrap();
    // The main header's CRC, straight after the RAR 5 signature.
    bytes[8] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    let output = unrars(&dir, &["t", "main.rar"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert!(
        errors.contains("Main archive header is corrupt"),
        "{errors}"
    );
}

/// Issue #565: a member compressed by a method this reader doesn't know is
/// reported in unrar's words, and the run goes on.
#[test]
fn an_unknown_method_is_reported_as_unrar_does() {
    let dir = scratch::case("unrars-unknown-method");
    // Method 1 with algorithm version 5, which no RAR writes yet.
    rar5_by_hand(
        &dir.join("new.rar"),
        &[
            (b"a.txt", &[0; 64], &[], 5 | 1 << 7),
            (b"b.txt", b"plain\n", &[], 0),
        ],
    );
    let output = unrars(&dir, &["x", "new.rar", "out/"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{errors}");
    assert_eq!(
        errors,
        "Unknown method in a.txt\nYou may need a newer version of RAR.\n"
    );
    assert_eq!(fs::read(dir.join("out/b.txt")).unwrap(), b"plain\n");
}

/// `unrars` with `input` piped to its stdin.
fn unrars_with_input(dir: &Path, args: &[&str], input: &[u8]) -> Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_unrars"))
        .current_dir(dir)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // It may stop reading before taking all of it.
    let _ = stdin.write_all(input);
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// A stored RAR 5 volume set named `set.partN.rar` in `dir`: `a.txt`, then
/// `big.bin` ([`payload`]) across several volumes, then `z.txt` in the last.
/// Returns the number of volumes.
fn write_set(dir: &Path) -> usize {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, data) in [
        (&b"a.txt"[..], b"hello\n".to_vec()),
        (b"big.bin", payload()),
        (b"z.txt", b"after\n".to_vec()),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let volumes = builder
        .volume_size(Some(8 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 3);
    for (index, bytes) in volumes.iter().enumerate() {
        fs::write(dir.join(format!("set.part{}.rar", index + 1)), bytes).unwrap();
    }
    volumes.len()
}

/// Issue #1337: once every file named has been found, later volumes aren't
/// asked for, so none is missed.
#[test]
fn a_volume_past_the_last_file_named_is_not_asked_for() {
    let dir = scratch::case("unrars-stops-early");
    let count = write_set(&dir);
    let last = format!("set.part{count}.rar");
    let run = |args: &[&str]| {
        let output = unrars(&dir, args);
        (output.status.code(), stdout(&output), stderr(&output))
    };
    fs::rename(dir.join("set.part2.rar"), dir.join("kept.rar")).unwrap();
    for (command, out) in [("x", Some("x/")), ("e", Some("e/")), ("t", None)] {
        for threads in ["1", "2", "8"] {
            let output = Command::new(env!("CARGO_BIN_EXE_unrars"))
                .current_dir(&*dir)
                .env("RAYON_NUM_THREADS", threads)
                .args([command, "-y", "set.part1.rar", "a.txt"])
                .args(out)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(0), "{command}: {output:?}");
            assert_eq!(stderr(&output), "", "{command}");
            assert!(stdout(&output).contains("All OK"), "{command}");
        }
        if let Some(out) = out {
            assert_eq!(files_under(&dir.join(out)), ["a.txt"]);
        }
    }
    let printed = (Some(0), "hello\n".to_string(), String::new());
    assert_eq!(run(&["p", "-inul", "set.part1.rar", "a.txt"]), printed);
    // Excluding what isn't named changes nothing.
    let (code, _, errors) = run(&["t", "-xz.txt", "set.part1.rar", "a.txt"]);
    assert_eq!((code, errors.as_str()), (Some(0), ""));

    let missing = "Cannot find volume set.part2.rar";
    for more in [
        &[][..],
        &["*.txt"],
        &["a.*"],
        &["a.txt", "*.none"],
        &["a.txt", "a.txt"],
        &["a.txt", "none"],
        &["a.txt", "z.txt"],
        &["a.txt", "big.bin"],
        &["a.txt", "-xa.txt"],
        &["a.txt", "z.txt", "-na.txt"],
        &["-na.txt"],
        &["big.bin"],
        &["none"],
    ] {
        let (code, _, errors) = run(&[&["t", "set.part1.rar"], more].concat());
        assert_eq!(code, Some(6), "{more:?}: {errors}");
        assert!(errors.contains(missing), "{more:?}: {errors}");
    }

    // The member that runs through the volumes is wanted to its end.
    fs::rename(dir.join("kept.rar"), dir.join("set.part2.rar")).unwrap();
    let (code, text, _) = run(&["x", "set.part1.rar", "big.bin", "a.txt", "big/"]);
    assert_eq!(code, Some(0));
    assert!(text.contains("... big.bin") || text.contains("...         big.bin"));
    assert_eq!(fs::read(dir.join("big/big.bin")).unwrap(), payload());
    fs::remove_file(dir.join(&last)).unwrap();
    let (code, _, errors) = run(&["t", "set.part1.rar", "big.bin"]);
    assert_eq!(code, Some(6));
    assert!(errors.contains(&format!("Cannot find volume {last}")));
}

/// The same where a solid stream or an older format reads the volumes, and
/// an error in the file named is still told.
#[test]
fn a_legacy_volume_past_the_last_file_named_is_not_asked_for() {
    for solid in [false, true] {
        let dir = scratch::case("unrars-stops-early-legacy");
        let names = write_legacy_set(&dir, !solid, solid, None);
        fs::remove_file(dir.join(&names[1])).unwrap();
        let output = unrars(&dir, &["t", "set.rar", "a.txt"]);
        assert_eq!(output.status.code(), Some(0), "{solid}: {output:?}");
        let output = unrars(&dir, &["t", "set.rar", "a.txt", "z.txt"]);
        assert_eq!(output.status.code(), Some(6), "{solid}: {output:?}");
    }
    let dir = scratch::case("unrars-stops-early-damaged");
    write_set(&dir);
    let first = dir.join("set.part1.rar");
    let mut bytes = fs::read(&first).unwrap();
    let at = bytes.windows(6).position(|window| window == b"hello\n");
    bytes[at.unwrap()] ^= 1;
    fs::write(&first, bytes).unwrap();
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    let output = unrars(&dir, &["x", "set.part1.rar", "a.txt", "out/"]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(stderr(&output), "a.txt                - checksum error\n");
}

/// Once every file named has been found, a later one of its name is left
/// out, as unrar does; but no name found twice hides another.
#[test]
fn a_later_file_of_a_name_already_found_is_left_out() {
    let dir = scratch::case("unrars-found-names");
    rar5_by_hand(
        &dir.join("a.rar"),
        &[
            (b"a", b"1", b"", 0),
            (b"a", b"2", b"", 0),
            (b"d/b", b"3", b"", 0),
            (b"a", b"4", b"", 0),
        ],
    );
    for (names, printed) in [
        (&["a"][..], "1"),
        (&["a", "a"], "12"),
        (&["a", "d/b"], "123"),
        (&["d/b"], "3"),
        (&["d"], "3"),
        (&["a*"], "124"),
        (&["a", "none"], "124"),
        (&[], "1234"),
    ] {
        let output = unrars(&dir, &[&["p", "-inul", "a.rar"], names].concat());
        assert_eq!(output.status.code(), Some(0), "{names:?}: {output:?}");
        assert_eq!(output.stdout, printed.as_bytes(), "{names:?}");
    }
}

/// Issue #566: `-vp` asks before each later volume and waits for the answer
/// on stdin, terminal or not.
#[test]
fn vp_asks_before_each_volume() {
    let dir = scratch::case("unrars-vp");
    let count = write_set(&dir);
    let output = unrars_with_input(
        &dir,
        &["x", "-vp", "set.part1.rar", "out/"],
        "\n".repeat(count).as_bytes(),
    );
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{errors}");
    for index in 2..=count {
        let prompt = format!("Insert disk with set.part{index}.rar [C]ontinue, [Q]uit ");
        assert!(errors.contains(&prompt), "{errors}");
    }
    assert_eq!(fs::read(dir.join("out/big.bin")).unwrap(), payload());
    assert_eq!(fs::read(dir.join("out/z.txt")).unwrap(), b"after\n");

    // With nothing to read on stdin, the run stops there.
    let output = unrars(&dir, &["x", "-vp", "set.part1.rar", "closed/"]);
    assert_eq!(output.status.code(), Some(12), "{}", stderr(&output));
    assert!(stdout(&output).contains("Program aborted"));
    assert!(!dir.join("closed/big.bin").exists());
    // Quitting leaves the volume missing.
    let output = unrars_with_input(&dir, &["x", "-vp", "set.part1.rar", "quit/"], b"q\n");
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert!(stderr(&output).contains("Cannot find volume set.part2.rar"));
}

/// Issue #566: named by a later volume, a set is read from its first.
#[test]
fn a_set_named_by_a_later_volume_starts_at_the_first() {
    let dir = scratch::case("unrars-middle-volume");
    write_set(&dir);
    let output = unrars(&dir, &["x", "set.part2.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Extracting from set.part1.rar"));
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "big.bin", "z.txt"]);
    assert_eq!(fs::read(dir.join("out/big.bin")).unwrap(), payload());
}

/// Issue #1236: unrar goes back to the first volume of every format, a
/// self-extracting one too, and only through volumes that are there.
#[test]
fn a_later_volume_goes_back_as_unrar_does() {
    let dir = scratch::case("unrars-later-volumes");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures");
    for (from, first, later) in [
        ("rar13", "MULTIVOL.RAR", "MULTIVOL.R02"),
        ("rar15_40/rar154", "random.rar", "random.r01"),
        (
            "rar15_40/rar300",
            "stored_multivol_rar300.rar",
            "stored_multivol_rar300.r01",
        ),
        ("rar50", "multivol.part1.rar", "multivol.part3.rar"),
    ] {
        let output = unrars(&fixtures.join(from), &["t", later]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        let start = format!("\nTesting archive {later}\n\nTesting archive {first}\n\nTesting  ");
        assert!(text.contains(&start), "{text}");
        assert!(text.ends_with("All OK\n"), "{text}");
    }

    write_set(&dir);
    let first = fs::read(dir.join("set.part1.rar")).unwrap();
    fs::remove_file(dir.join("set.part1.rar")).unwrap();
    write_stubbed(&dir, "set.part1.exe", 64, false, &first);
    let output = unrars(&dir, &["x", "set.part3.rar", "sfx/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Extracting from set.part1.exe"));
    assert_eq!(fs::read(dir.join("sfx/big.bin")).unwrap(), payload());

    fs::write(dir.join("set.part1.rar"), &first).unwrap();
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    let output = unrars(&dir, &["x", "set.part3.rar", "gap/"]);
    assert_ne!(output.status.code(), Some(0));
    assert!(
        !stdout(&output).contains("set.part1"),
        "{}",
        stdout(&output)
    );
}

/// Issue #1236: a volume that starts with a whole member is read from there.
#[test]
fn a_later_volume_starting_with_a_whole_member_is_read_from_there() {
    let dir = scratch::case("unrars-whole-member-volume");
    for len in 3970..4096 {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        for (name, len) in [(&b"a.bin"[..], len), (b"b.bin", 5000)] {
            builder
                .add_bytes(name.to_vec(), vec![7; len], None, None)
                .unwrap();
        }
        let volumes = builder.volume_size(Some(4096)).build_volumes(None).unwrap();
        for (index, bytes) in volumes.iter().enumerate() {
            fs::write(dir.join(format!("set.part{}.rar", index + 1)), bytes).unwrap();
        }
        let only_this = ReadOptions::new().start(VolumeStart::OnlyThis);
        let second = Archive::open_with_options(dir.join("set.part2.rar"), only_this).unwrap();
        if second.members().unwrap()[0].meta.is_split_before {
            continue;
        }
        let output = unrars(&dir, &["x", "set.part2.rar", "out/"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(files_under(&dir.join("out")), ["b.bin"]);
        // The volumes after it are its own followers, not the first's.
        let text = stdout(&output);
        assert_eq!(text.matches("set.part2.rar").count(), 1, "{text}");
        assert_eq!(text.matches("set.part3.rar").count(), 1, "{text}");
        let listed = stdout(&unrars(&dir, &["l", "-v", "set.part2.rar"]));
        assert_eq!(listed.matches("Archive: ").count(), 2, "{listed}");
        fs::remove_file(dir.join("set.part3.rar")).unwrap();
        let output = unrars(&dir, &["t", "set.part2.rar"]);
        assert_eq!(output.status.code(), Some(6));
        let errors = stderr(&output);
        assert!(
            errors.contains("Cannot find volume set.part3.rar"),
            "{errors}"
        );
        return;
    }
    panic!("no size puts the second member at the start of a volume");
}

/// Issue #1311: with the volume before the named one missing, the member
/// that starts there is passed over and the rest of the set is read.
#[test]
fn a_member_that_starts_in_a_missing_volume_is_passed_over() {
    const WARNING: &str =
        "\nWARNING: You need to start extraction from a previous volume to unpack big.bin\n";
    // Nothing of the lost member, which a solid set could refer back to.
    let more = noise(29_000).split_off(20_000);
    for (version, solid) in [
        (ArchiveVersion::Rar50, false),
        (ArchiveVersion::Rar50, true),
        (ArchiveVersion::Rar29, false),
        (ArchiveVersion::Rar29, true),
    ] {
        let case = format!("{version:?} solid={solid}");
        let dir = scratch::case("unrars-cut-start");
        let mut builder = Builder::new(version).solid(solid);
        for (name, data) in [
            (&b"big.bin"[..], noise(20_000)),
            (b"mid.txt", b"middle".to_vec()),
            (b"more.bin", more.clone()),
            (b"z.txt", b"last".to_vec()),
        ] {
            builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        }
        let volumes = builder.volume_size(Some(4096)).build_volumes(None).unwrap();
        let name = |index: usize| match (version, index) {
            (ArchiveVersion::Rar50, _) => format!("set.part{}.rar", index + 1),
            (_, 0) => "set.rar".to_string(),
            _ => format!("set.r{:02}", index - 1),
        };
        for (index, bytes) in volumes.iter().enumerate() {
            fs::write(dir.join(name(index)), bytes).unwrap();
        }
        fs::remove_file(dir.join(name(1))).unwrap();
        // More of the member follows in the volume after this one.
        let named = name(2);
        let only_this = ReadOptions::new().start(VolumeStart::OnlyThis);
        let third = Archive::open_with_options(dir.join(&named), only_this).unwrap();
        assert!(third.members().unwrap()[0].meta.is_split_after);

        for command in ["x", "e"] {
            let out = format!("{command}/");
            let output = unrars(&dir, &[command, &named, &out]);
            assert_eq!(output.status.code(), Some(6), "{case} {command}");
            assert_eq!(stderr(&output), WARNING, "{case} {command}");
            assert!(stdout(&output).ends_with("Total errors: 1\n"), "{case}");
            assert_eq!(
                files_under(&dir.join(command)),
                ["mid.txt", "more.bin", "z.txt"],
                "{case} {command}"
            );
            assert_eq!(
                fs::read(dir.join(command).join("more.bin")).unwrap(),
                more,
                "{case} {command}"
            );
        }
        let output = unrars(&dir, &["t", &named]);
        assert_eq!(output.status.code(), Some(6), "{case}");
        assert_eq!(stderr(&output), WARNING, "{case}");
        let output = unrars(&dir, &["p", "-inul", &named, "mid.txt", "big.bin"]);
        assert_eq!(output.status.code(), Some(6), "{case}");
        assert_eq!(output.stdout, b"middle", "{case}");
        // Nothing is missing that the run wants.
        let output = unrars(&dir, &["t", &named, "z.txt"]);
        assert_eq!(output.status.code(), Some(0), "{case}: {}", stderr(&output));
        let output = unrars(&dir, &["t", &named, "big.bin"]);
        assert_eq!(output.status.code(), Some(6), "{case}");
        assert!(stdout(&output).ends_with("No files to extract\n"), "{case}");
    }
}

/// A set missing a volume that holds nothing the run wants has no files to
/// extract, as unrar says for every format, and the volume is still named.
#[test]
fn a_missing_volume_is_named_where_there_is_nothing_to_extract() {
    const WARNING: &str =
        "\nWARNING: You need to start extraction from a previous volume to unpack big.bin\n";
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let dir = scratch::case("unrars-nothing-missing");
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"big.bin".to_vec(), noise(20_000), None, None)
            .unwrap();
        let volumes = builder.volume_size(Some(4096)).build_volumes(None).unwrap();
        let naming = rars::volume_name::VolumeNaming::of(version);
        let name = |index: usize| {
            let first = match naming {
                rars::volume_name::VolumeNaming::Part => "set.part1.rar",
                _ => "set.rar",
            };
            let count = volumes.len();
            let path = rars::volume_name::for_writing(Path::new(first), naming, index, count);
            path.unwrap().display().to_string()
        };
        for (index, bytes) in volumes.iter().enumerate() {
            if index != 0 && index != 3 {
                fs::write(dir.join(name(index)), bytes).unwrap();
            }
        }
        let missing = format!("Cannot find volume {}\n", name(3));
        for (args, warning) in [
            (&["t"][..], WARNING),
            (&["x"], WARNING),
            (&["t", "other.txt"], ""),
        ] {
            let case = format!("{version} {args:?}");
            let output = unrars(&dir, &[&args[..1], &[&name(1)], &args[1..]].concat());
            assert_eq!(output.status.code(), Some(6), "{case}");
            assert_eq!(stderr(&output), format!("{warning}{missing}"), "{case}");
            let text = stdout(&output);
            assert!(
                text.ends_with("\n\nNo files to extract\n"),
                "{case}: {text}"
            );
            assert!(!text.contains("Total errors"), "{case}: {text}");
            assert!(text.contains(&format!("archive {}", name(2))) || args[0] == "x");
        }
        // From the first volume too.
        fs::write(dir.join(name(0)), &volumes[0]).unwrap();
        let output = unrars(&dir, &["t", &name(0), "other.txt"]);
        assert_eq!(output.status.code(), Some(6), "{version}");
        assert_eq!(stderr(&output), missing, "{version}");
        assert!(stdout(&output).ends_with("\n\nNo files to extract\n"));
    }
}

/// A first volume cut short inside its only member still started it, so that
/// fails as damaged, and the volumes it runs through are read.
#[test]
fn a_member_cut_short_in_the_first_volume_is_named() {
    for (version, password) in [
        (ArchiveVersion::Rar14, None),
        (ArchiveVersion::Rar15, None),
        (ArchiveVersion::Rar20, Some(&b"secret"[..])),
        (ArchiveVersion::Rar29, None),
        (ArchiveVersion::Rar29, Some(b"secret")),
        (ArchiveVersion::Rar50, None),
        (ArchiveVersion::Rar50, Some(b"secret")),
    ] {
        let case = format!("{version} password={}", password.is_some());
        let dir = scratch::case("unrars-cut-first");
        let mut builder = Builder::new(version)
            .store(true)
            .password(password.map(<[u8]>::to_vec));
        builder
            .add_bytes(b"big.bin".to_vec(), noise(20_000), None, None)
            .unwrap();
        let mut volumes = builder.volume_size(Some(4096)).build_volumes(None).unwrap();
        volumes[0].truncate(2048);
        let first = Path::new("set.part1.rar");
        let naming = rars::volume_name::VolumeNaming::of(version);
        for (index, bytes) in volumes.iter().enumerate() {
            let name = rars::volume_name::for_writing(first, naming, index, volumes.len());
            fs::write(dir.join(name.unwrap()), bytes).unwrap();
        }
        let line = if password.is_some() && version != ArchiveVersion::Rar50 {
            "Checksum error in the encrypted file big.bin. Corrupt file or wrong password.\n"
        } else {
            "big.bin              - checksum error\n"
        };
        // RAR 1.4 says nothing of the cut itself.
        let (end, total) = match version {
            ArchiveVersion::Rar14 => ("", 1),
            _ => ("Unexpected end of archive\n", 2),
        };
        for args in [&["t", "-psecret"][..], &["x", "-psecret"]] {
            let output = unrars(&dir, &[args, &["set.part1.rar"]].concat());
            assert_eq!(output.status.code(), Some(3), "{case} {args:?}");
            assert_eq!(stderr(&output), format!("{line}{end}"), "{case} {args:?}");
            let text = stdout(&output);
            let total = format!("Total errors: {total}\n");
            assert!(text.ends_with(&total), "{case} {args:?}: {text}");
        }
        // Nothing to say of a member the run doesn't want.
        let output = unrars(&dir, &["t", "-psecret", "set.part1.rar", "other.txt"]);
        assert!(!stderr(&output).contains("big.bin"), "{case}: {output:?}");
    }
}

/// A member is passed over with a warning wherever it turns out that nothing
/// read holds its start: in the volume after one with no members, or in an
/// archive that is no volume.
#[test]
fn a_member_with_no_start_anywhere_is_passed_over_with_a_warning() {
    const WARNING: &str =
        "\nWARNING: You need to start extraction from a previous volume to unpack big.bin\n";
    let dir = scratch::case("unrars-no-start");
    let names = write_legacy_set(&dir, true, false, None);
    let path = dir.join(&names[0]);
    let first = rars::rar15_40::Archive::parse_path(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    for file in first.files() {
        // A kind of block no version knows, to be skipped with its data.
        let header = &mut bytes[file.block.offset..];
        change_rar4_header(header, 0x7c, file.block.flags | 0x4000);
    }
    fs::write(&path, bytes).unwrap();
    let mut last = fs::read(dir.join(names.last().unwrap())).unwrap();
    let flags = u16::from_le_bytes([last[10], last[11]]);
    change_rar4_header(&mut last[7..], 0x73, flags & !1);
    fs::write(dir.join("plain.rar"), last).unwrap();

    for archive in ["set.rar", "plain.rar"] {
        let output = unrars(&dir, &["x", "-y", archive, "out/"]);
        assert_eq!(output.status.code(), Some(6), "{archive}: {output:?}");
        assert_eq!(stderr(&output), WARNING, "{archive}");
        assert!(stdout(&output).ends_with("Total errors: 1\n"), "{archive}");
        assert_eq!(files_under(&dir.join("out")), ["z.txt"], "{archive}");
        fs::remove_dir_all(dir.join("out")).unwrap();
        let output = unrars(&dir, &["t", archive, "z.txt"]);
        assert_eq!(output.status.code(), Some(0), "{archive}: {output:?}");
        let output = unrars(&dir, &["t", archive, "big.bin"]);
        assert_eq!(output.status.code(), Some(6), "{archive}: {output:?}");
        assert_eq!(stderr(&output), WARNING, "{archive}");
        assert!(stdout(&output).ends_with("No files to extract\n"));
    }
}

/// unrar counts the errors of an archive that gave it nothing to do only
/// once another archive in the run did.
#[test]
fn errors_where_there_is_nothing_to_extract_count_once_something_is() {
    let dir = scratch::case("unrars-idle-errors");
    write_set(&dir);
    let second = fs::read(dir.join("set.part2.rar")).unwrap();
    for entry in fs::read_dir(&*dir).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    write(&dir, "whole.rar", None);
    fs::write(dir.join("set.part2.rar"), second).unwrap();
    let total = |args: &[&str]| {
        let output = unrars(&dir, args);
        assert_eq!(output.status.code(), Some(6), "{args:?}");
        stdout(&output).lines().last().unwrap().to_string()
    };
    assert_eq!(total(&["t", "*.rar", "a.txt"]), "Total errors: 2");
    assert_eq!(total(&["t", "*.rar"]), "Total errors: 3");
    assert_eq!(total(&["t", "*.rar", "none"]), "No files to extract");
}

/// Issue #1446: volumes renamed to plain numbers follow each other by those,
/// and lead back to the first.
#[test]
fn a_set_named_by_plain_numbers_is_read_from_its_first_or_a_later_volume() {
    let dir = scratch::case("unrars-plain-numbers");
    let rar5 = write_set(&dir);
    for index in 1..=rar5 {
        let from = dir.join(format!("set.part{index}.rar"));
        fs::rename(from, dir.join(format!("x_{index}.rar"))).unwrap();
    }
    let rar4 = write_legacy_set(&dir, true, false, None);
    for (index, name) in rar4.iter().enumerate() {
        let mut bytes = fs::read(dir.join(name)).unwrap();
        add_rar4_main_flags(&mut bytes, if index == 0 { 0x110 } else { 0x10 });
        fs::write(dir.join(format!("y{:02}.rar", index + 1)), bytes).unwrap();
    }
    for (first, later, last) in [
        ("x_1.rar", "x_2.rar", format!("x_{rar5}.rar")),
        ("y01.rar", "y03.rar", format!("y{}.rar", rar4.len())),
    ] {
        for named in [first, later] {
            let output = unrars(&dir, &["x", "-y", named, "out/"]);
            assert_eq!(output.status.code(), Some(0), "{named}: {output:?}");
            let text = stdout(&output);
            let (start, end) = (
                text.find(&format!("Extracting from {first}\n")),
                text.find(&format!("Extracting from {last}\n")),
            );
            assert!(start.is_some() && start < end, "{named}: {text}");
            assert_eq!(files_under(&dir.join("out")), ["a.txt", "big.bin", "z.txt"]);
            fs::remove_dir_all(dir.join("out")).unwrap();
        }
    }
    fs::remove_file(dir.join("x_2.rar")).unwrap();
    let output = unrars(&dir, &["t", "x_1.rar"]);
    assert_eq!(output.status.code(), Some(6));
    assert!(stderr(&output).contains("Cannot find volume x_2.rar"));
}

/// A RAR 3 or 4 set named by parts goes on by parts from any volume, though
/// only its first is marked as one.
#[test]
fn a_part_named_rar4_set_goes_on_from_a_later_volume() {
    let dir = scratch::case("unrars-rar4-parts");
    let names = write_legacy_set(&dir, true, false, None);
    let part = |index: usize| format!("new.part{:02}.rar", index + 1);
    for (index, name) in names.iter().enumerate() {
        let mut bytes = fs::read(dir.join(name)).unwrap();
        // New numbering, and the first volume.
        add_rar4_main_flags(&mut bytes, if index == 0 { 0x110 } else { 0x10 });
        fs::write(dir.join(part(index)), bytes).unwrap();
    }
    let last = names.len() - 1;
    let output = unrars(&dir, &["t", &part(2)]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains(&format!("Testing archive {}\n\n...", part(last))));

    fs::remove_file(dir.join(part(0))).unwrap();
    let output = unrars(&dir, &["x", &part(1), "out/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert!(!stderr(&output).contains("Cannot find volume"));
    assert_eq!(files_under(&dir.join("out")), ["z.txt"]);
    let listed = stdout(&unrars(&dir, &["l", "-v", &part(1)]));
    assert_eq!(listed.matches("Archive: ").count(), last, "{listed}");

    fs::remove_file(dir.join(part(last))).unwrap();
    let errors = stderr(&unrars(&dir, &["t", &part(1)]));
    let missing = format!("Cannot find volume {}\n", part(last));
    assert!(errors.ends_with(&missing), "{errors}");
}

/// Issue #566: `l -v` lists each volume in turn, then a grand total, and
/// the Details line gives the volume's number.
#[test]
fn l_v_lists_every_volume() {
    let dir = scratch::case("unrars-list-volumes");
    let count = write_set(&dir);
    let output = unrars(&dir, &["l", "-v", "set.part1.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    for index in 1..=count {
        assert!(
            text.contains(&format!(
                "Archive: set.part{index}.rar\nDetails: RAR 5, volume {index}\n"
            )),
            "{text}"
        );
    }
    let total = format!("{:>21}{:>21}\n", payload().len() + 12, 3);
    assert!(text.ends_with(&format!("{total}\n")), "{text}");

    let output = unrars(&dir, &["l", "set.part1.rar"]);
    let text = stdout(&output);
    assert_eq!(text.matches("Archive:").count(), 1, "{text}");
    assert!(text.contains("Details: RAR 5, volume 1\n"), "{text}");
    let output = unrars(&dir, &["lb", "-v", "set.part1.rar"]);
    let names = stdout(&output);
    assert_eq!(names.matches("big.bin").count(), count, "{names}");
    assert!(names.starts_with("a.txt\nbig.bin\n"), "{names}");
    assert!(names.ends_with("big.bin\nz.txt\n"), "{names}");
}

/// Issue #566: a damaged volume in the middle of a split member is named,
/// and the members after it in the set are still extracted.
#[test]
fn a_damaged_volume_is_named_and_the_set_goes_on() {
    let dir = scratch::case("unrars-damaged-volume");
    write_set(&dir);
    let path = dir.join("set.part2.rar");
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    let output = unrars(&dir, &["x", "set.part1.rar", "out/"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert_eq!(
        errors,
        format!(
            "{name:<20} : packed data checksum error in volume set.part2.rar\n\
             {name:<20} - checksum error\n",
            name = "big.bin"
        )
    );
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"]);
    assert_eq!(fs::read(dir.join("out/z.txt")).unwrap(), b"after\n");
}

/// Issue #566: a volume cut short in the middle of a split member loses
/// that member, and the members after it are still extracted.
#[test]
fn a_cut_middle_volume_loses_only_its_member() {
    let dir = scratch::case("unrars-cut-volume");
    write_set(&dir);
    let path = dir.join("set.part2.rar");
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    let output = unrars(&dir, &["x", "set.part1.rar", "out/"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert!(
        errors.contains(&format!("{:<20} - checksum error", "big.bin")),
        "{errors}"
    );
    assert!(errors.contains("Unexpected end of archive"), "{errors}");
    assert!(!errors.contains("set.part1.rar - "), "{errors}");
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"]);
}

/// Issue #566: `-kb` keeps what a split member's volumes held before the
/// missing one.
#[test]
fn kb_keeps_a_split_member_up_to_a_missing_volume() {
    let dir = scratch::case("unrars-kb-missing-volume");
    write_set(&dir);
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    let output = unrars(&dir, &["x", "-kb", "set.part1.rar", "out/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert!(stderr(&output).contains("Cannot find volume set.part2.rar"));
    let kept = fs::read(dir.join("out/big.bin")).unwrap();
    assert!(!kept.is_empty() && kept.len() < payload().len());
    assert_eq!(kept, payload()[..kept.len()]);
}

/// Text that compresses, but not to nothing: a byte of noise in every seven.
fn noisy_payload(len: usize) -> Vec<u8> {
    let mut x = 2_463_534_242u32;
    (0..len)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if i % 7 == 0 {
                x as u8
            } else {
                b"the quick brown fox "[i % 20]
            }
        })
        .collect()
}

/// A RAR 2.9 volume set named `set.rar`, `set.r00`, ... in `dir`: `a.txt`,
/// then `big.bin` ([`noisy_payload`]) across several volumes, then `z.txt`
/// in the last. Returns the volumes' names.
fn write_legacy_set(dir: &Path, store: bool, solid: bool, password: Option<&[u8]>) -> Vec<String> {
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(store)
        .solid(solid)
        .password(password.map(<[u8]>::to_vec));
    for (name, data) in [
        (&b"a.txt"[..], b"hello\n".to_vec()),
        (b"big.bin", noisy_payload(100_000)),
        (b"z.txt", noisy_payload(700)),
    ] {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let volumes = builder
        .volume_size(Some(4 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 4, "{}", volumes.len());
    (0..volumes.len())
        .map(|index| {
            let name = rars::volume_name::old_style(Path::new("set.rar"), index)
                .unwrap()
                .display()
                .to_string();
            fs::write(dir.join(&name), &volumes[index]).unwrap();
            name
        })
        .collect()
}

/// Flips a byte in the middle of a volume, inside a split member's data.
fn damage(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0xff;
    fs::write(path, bytes).unwrap();
}

/// Issue #582: in a RAR 1.5-4 set, as in a RAR 5 one, a damaged volume in
/// the middle of a split member is named, and the members after it in the
/// set are still extracted.
#[test]
fn a_damaged_legacy_volume_is_named_and_the_set_goes_on() {
    for store in [true, false] {
        let dir = scratch::case(&format!("unrars-legacy-damaged-volume-{store}"));
        let names = write_legacy_set(&dir, store, false, None);
        damage(&dir.join(&names[1]));
        let output = unrars(&dir, &["x", "set.rar", "out/"]);
        let errors = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{errors}");
        assert_eq!(
            errors,
            format!(
                "{name:<20} : packed data checksum error in volume set.r00\n\
                 {name:<20} - checksum error\n",
                name = "big.bin"
            )
        );
        assert!(stdout(&output).contains("Total errors: 1"));
        assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"]);
        assert_eq!(fs::read(dir.join("out/z.txt")).unwrap(), noisy_payload(700));
    }
}

/// Issue #582: in a solid RAR 1.5-4 set, the members after a failed split
/// member are decoded from the state it left, as unrar does.
#[test]
fn a_solid_legacy_set_goes_on_past_a_damaged_volume() {
    let dir = scratch::case("unrars-legacy-solid-damaged-volume");
    let names = write_legacy_set(&dir, false, true, None);
    damage(&dir.join(&names[1]));
    let output = unrars(&dir, &["t", "set.rar"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert!(
        errors.starts_with(&format!(
            "{name:<20} : packed data checksum error in volume set.r00\n\
             {name:<20} - checksum error\n",
            name = "big.bin"
        )),
        "{errors}"
    );
    let failed = errors.matches(" - checksum error").count();
    assert!(
        stdout(&output).contains(&format!("Total errors: {failed}")),
        "{}",
        stdout(&output)
    );
    assert!(stdout(&output).contains("z.txt"), "{}", stdout(&output));
}

/// Issue #582: a damaged volume in an encrypted RAR 1.5-4 set is named,
/// then the member's checksum error as unrar gives it for an encrypted one.
#[test]
fn a_damaged_encrypted_legacy_volume_is_named() {
    let dir = scratch::case("unrars-legacy-encrypted-damaged-volume");
    let names = write_legacy_set(&dir, false, false, Some(b"secret"));
    damage(&dir.join(&names[1]));
    let output = unrars(&dir, &["x", "-psecret", "set.rar", "out/"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert_eq!(
        errors,
        format!(
            "{:<20} : packed data checksum error in volume set.r00\n\
             Checksum error in the encrypted file big.bin. Corrupt file or wrong password.\n",
            "big.bin"
        )
    );
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"]);
}

/// Issue #582: a RAR 1.5-4 volume cut short in the middle of a split member
/// loses that member, and the members after it are still extracted.
#[test]
fn a_cut_legacy_volume_loses_only_its_member() {
    let dir = scratch::case("unrars-legacy-cut-volume");
    let names = write_legacy_set(&dir, false, false, None);
    let path = dir.join(&names[1]);
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    let output = unrars(&dir, &["x", "set.rar", "out/"]);
    let errors = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{errors}");
    assert_eq!(
        errors,
        format!(
            "{:<20} - checksum error\nUnexpected end of archive\n",
            "big.bin"
        )
    );
    assert!(stdout(&output).contains("Total errors: 2"));
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"]);
}

/// Issue #582: a missing RAR 1.5-4 volume still ends the run, and `-kb`
/// keeps what the split member's volumes held before it.
#[test]
fn kb_keeps_a_legacy_split_member_up_to_a_missing_volume() {
    let dir = scratch::case("unrars-legacy-kb-missing-volume");
    let names = write_legacy_set(&dir, false, false, None);
    fs::remove_file(dir.join(&names[2])).unwrap();
    let output = unrars(&dir, &["x", "set.rar", "out/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        format!(
            "Cannot find volume set.r01\n{:<20} - checksum error\n",
            "big.bin"
        )
    );
    assert_eq!(files_under(&dir.join("out")), ["a.txt"]);

    let output = unrars(&dir, &["x", "-kb", "set.rar", "kept/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    let kept = fs::read(dir.join("kept/big.bin")).unwrap();
    assert!(!kept.is_empty() && kept.len() < 100_000, "{}", kept.len());
    assert_eq!(kept, noisy_payload(100_000)[..kept.len()]);
}

/// A split member of an encrypted RAR 1.5-4 set that a missing volume cuts
/// short gets unrar's line for an encrypted member.
#[test]
fn a_missing_volume_cuts_an_encrypted_legacy_member_short() {
    let dir = scratch::case("unrars-legacy-encrypted-missing-volume");
    let names = write_legacy_set(&dir, false, false, Some(b"secret"));
    fs::remove_file(dir.join(&names[2])).unwrap();
    let output = unrars(&dir, &["x", "-psecret", "set.rar", "out/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "Cannot find volume set.r01\n\
         Checksum error in the encrypted file big.bin. Corrupt file or wrong password.\n"
    );
    assert_eq!(files_under(&dir.join("out")), ["a.txt"]);

    // Issue #611: `-kb` keeps what decoded before the gap, which falls
    // inside a cipher block, and reports the same.
    let output = unrars(&dir, &["x", "-kb", "-psecret", "set.rar", "kept/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "Cannot find volume set.r01\n\
         Checksum error in the encrypted file big.bin. Corrupt file or wrong password.\n"
    );
    let kept = fs::read(dir.join("kept/big.bin")).unwrap();
    assert!(!kept.is_empty() && kept.len() < 100_000, "{}", kept.len());
    assert_eq!(kept, noisy_payload(100_000)[..kept.len()]);
}

/// Issue #611: `-kb` keeps what decoded of an encrypted RAR 5 split member
/// before a missing volume, as it does for a RAR 1.5-4 one.
#[test]
fn kb_keeps_an_encrypted_rar5_split_member_up_to_a_missing_volume() {
    let dir = scratch::case("unrars-rar5-encrypted-kb-missing-volume");
    let data = noisy_payload(1_000_000);
    let mut builder = Builder::new(ArchiveVersion::Rar50).password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"big.bin".to_vec(), data.clone(), None, None)
        .unwrap();
    let volumes = builder
        .volume_size(Some(32 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 4, "{}", volumes.len());
    for (index, bytes) in volumes.iter().enumerate() {
        fs::write(dir.join(format!("set.part{}.rar", index + 1)), bytes).unwrap();
    }
    fs::remove_file(dir.join("set.part3.rar")).unwrap();
    let output = unrars(&dir, &["x", "-kb", "-psecret", "set.part1.rar", "kept/"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        format!(
            "Cannot find volume set.part3.rar\n{:<20} - checksum error\n",
            "big.bin"
        )
    );
    let kept = fs::read(dir.join("kept/big.bin")).unwrap();
    assert!(
        !kept.is_empty() && kept.len() < data.len(),
        "{}",
        kept.len()
    );
    assert_eq!(kept, data[..kept.len()]);
}

/// A RAR 1.4 archive's bytes after its main header: its members.
fn rar14_members(bytes: &[u8]) -> &[u8] {
    &bytes[usize::from(u16::from_le_bytes([bytes[4], bytes[5]]))..]
}

/// [`write_legacy_set`] for RAR 1.4, compressed or stored. rars writes a
/// RAR 1.4 volume set of one file, so `a.txt` and `z.txt` are spliced in
/// from archives of their own.
fn write_rar14_set(dir: &Path, store: bool) -> Vec<String> {
    let member = |name: &[u8], data: Vec<u8>| {
        let mut builder = Builder::new(ArchiveVersion::Rar14).store(store);
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
        rar14_members(&builder.to_bytes().unwrap()).to_vec()
    };
    let mut builder = Builder::new(ArchiveVersion::Rar14).store(store);
    builder
        .add_bytes(b"big.bin".to_vec(), noisy_payload(100_000), None, None)
        .unwrap();
    let mut volumes = builder
        .volume_size(Some(4 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 4, "{}", volumes.len());
    let at = volumes[0].len() - rar14_members(&volumes[0]).len();
    volumes[0].splice(at..at, member(b"a.txt", b"hello\n".to_vec()));
    volumes
        .last_mut()
        .unwrap()
        .extend(member(b"z.txt", noisy_payload(700)));
    (0..volumes.len())
        .map(|index| {
            let name = rars::volume_name::old_style(Path::new("set.rar"), index)
                .unwrap()
                .display()
                .to_string();
            fs::write(dir.join(&name), &volumes[index]).unwrap();
            name
        })
        .collect()
}

/// Issue #601: a damaged or cut volume in the middle of a RAR 1.4 split
/// member loses that member, and the members after it are still extracted.
/// RAR 1.4 names no volume, and says nothing about the cut, as unrar 7.20.
#[test]
fn a_damaged_rar14_volume_loses_only_its_member() {
    for store in [true, false] {
        for cut in [false, true] {
            let case = format!("stored {store}, cut {cut}");
            let dir = scratch::case(&format!("unrars-rar14-damaged-volume-{store}-{cut}"));
            let names = write_rar14_set(&dir, store);
            let path = dir.join(&names[1]);
            if cut {
                let bytes = fs::read(&path).unwrap();
                fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
            } else {
                damage(&path);
            }
            let output = unrars(&dir, &["x", "set.rar", "out/"]);
            let errors = stderr(&output);
            assert_eq!(output.status.code(), Some(3), "{case}: {errors}");
            assert_eq!(
                errors,
                format!("{:<20} - checksum error\n", "big.bin"),
                "{case}"
            );
            assert!(stdout(&output).contains("Total errors: 1"), "{case}");
            assert_eq!(files_under(&dir.join("out")), ["a.txt", "z.txt"], "{case}");
            assert_eq!(fs::read(dir.join("out/z.txt")).unwrap(), noisy_payload(700));
        }
    }
}

/// Issue #601: a missing RAR 1.4 volume still ends the run, and `-kb`
/// keeps what the split member's volumes held before it.
#[test]
fn kb_keeps_a_rar14_split_member_up_to_a_missing_volume() {
    for store in [true, false] {
        let dir = scratch::case(&format!("unrars-rar14-kb-missing-volume-{store}"));
        let names = write_rar14_set(&dir, store);
        fs::remove_file(dir.join(&names[2])).unwrap();
        let output = unrars(&dir, &["x", "set.rar", "out/"]);
        assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
        assert_eq!(
            stderr(&output),
            format!(
                "Cannot find volume set.r01\n{:<20} - checksum error\n",
                "big.bin"
            )
        );
        assert_eq!(files_under(&dir.join("out")), ["a.txt"]);

        let output = unrars(&dir, &["x", "-kb", "set.rar", "kept/"]);
        assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
        let kept = fs::read(dir.join("kept/big.bin")).unwrap();
        assert!(!kept.is_empty() && kept.len() < 100_000, "{}", kept.len());
        assert_eq!(kept, noisy_payload(100_000)[..kept.len()]);
    }
}

/// `a.txt`, `info.nfo` and `sub/` holding `a.txt`, `b.txt` and `deeper/a.txt`.
fn write_tree(path: &Path) {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_directory(b"sub".to_vec(), None, None).unwrap();
    for name in [
        "a.txt",
        "info.nfo",
        "sub/a.txt",
        "sub/b.txt",
        "sub/deeper/a.txt",
    ] {
        builder
            .add_bytes(
                name.as_bytes().to_vec(),
                name.as_bytes().to_vec(),
                None,
                None,
            )
            .unwrap();
    }
    builder.write_to_path(path, None).unwrap();
}

/// Issue #568: the switches that choose which files are written, and where.
#[test]
fn selection_and_destination_switches() {
    let dir = scratch::case("unrars-selection-switches");
    write_tree(&dir.join("tree.rar"));
    let all = [
        "a.txt",
        "info.nfo",
        "sub/a.txt",
        "sub/b.txt",
        "sub/deeper/a.txt",
    ];
    for (switches, out, files) in [
        (
            &["-x*.nfo"][..],
            "x",
            &["a.txt", "sub/a.txt", "sub/b.txt", "sub/deeper/a.txt"][..],
        ),
        (&["-x*.nfo", "-xsub"], "x2", &all[..1]),
        (&["-n*.nfo"], "n", &all[1..2]),
        (
            &["-n*.txt", "-xsub/deeper"],
            "nx",
            &["a.txt", "sub/a.txt", "sub/b.txt"],
        ),
        // As with unrar, members outside the -ap path are extracted where
        // they are; sub/a.txt meets the root a.txt, which stays (no -y).
        (
            &["-apsub"],
            "ap",
            &["a.txt", "b.txt", "deeper/a.txt", "info.nfo"],
        ),
        (
            &["-ap/sub/"],
            "ap2",
            &["a.txt", "b.txt", "deeper/a.txt", "info.nfo"],
        ),
        (&["-ad", "-x*.txt"], "ad", &["tree/info.nfo"]),
        (&["-ep", "-o+"], "ep", &["a.txt", "b.txt", "info.nfo"]),
    ] {
        let destination = format!("{out}/");
        let mut args = vec!["x", "-idq"];
        args.extend(switches);
        args.extend(["tree.rar", &destination]);
        let output = unrars(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{switches:?}: {}",
            stderr(&output)
        );
        assert_eq!(files_under(&dir.join(out)), files, "{switches:?}");
    }
    assert_eq!(fs::read(dir.join("ap/b.txt")).unwrap(), b"sub/b.txt");
    assert_eq!(fs::read(dir.join("ap/a.txt")).unwrap(), b"a.txt");
    // With -y the later member on that path replaces the earlier.
    let output = unrars(&dir, &["x", "-idq", "-y", "-apsub", "tree.rar", "apy/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fs::read(dir.join("apy/a.txt")).unwrap(), b"sub/a.txt");

    let list = dir.join("excluded.lst");
    fs::write(&list, "*.nfo\r\nsub\n").unwrap();
    let output = unrars(&dir, &["x", "-idq", "-x@excluded.lst", "tree.rar", "list/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(files_under(&dir.join("list")), ["a.txt"]);

    let output = unrars(&dir, &["x", "-idq", "-optarget", "tree.rar", "a.txt"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(files_under(&dir.join("target")), ["a.txt"]);

    assert_eq!(
        stdout(&unrars(&dir, &["lb", "-x*.txt", "tree.rar"])),
        "sub\ninfo.nfo\n"
    );
}

/// Issue #568: a switch unrars can't honour is refused by name, not ignored.
#[test]
fn unsupported_selection_switches_are_refused() {
    let dir = scratch::case("unrars-refused-switches");
    write_tree(&dir.join("tree.rar"));
    for switch in [
        "-ta20200101",
        "-tb2020",
        "-sl100",
        "-f",
        "-u",
        "-ep3",
        "-ad1",
        "-cl",
    ] {
        let output = unrars(&dir, &["x", switch, "tree.rar", "out/"]);
        assert_eq!(output.status.code(), Some(7), "{switch}");
        assert_eq!(
            stderr(&output).trim_end(),
            format!("ERROR: unrars does not support the {switch} switch yet"),
        );
        assert!(!dir.join("out").exists(), "{switch}");
    }
    // Cosmetic ones are still accepted.
    let output = unrars(&dir, &["x", "-idq", "-c-", "tree.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

/// Issue #568: `-ol-` leaves symbolic links out.
#[cfg(unix)]
#[test]
fn ol_minus_leaves_symlinks_out() {
    let dir = scratch::case("unrars-ol-minus");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    builder
        .add_unix_symlink(b"link.txt".to_vec(), b"a.txt".to_vec(), false, None, None)
        .unwrap();
    builder.write_to_path(&dir.join("ln.rar"), None).unwrap();
    let output = unrars(&dir, &["x", "-idq", "-ol-", "ln.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(fs::symlink_metadata(dir.join("out/link.txt")).is_err());
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");
    let output = unrars(&dir, &["x", "-idq", "ln.rar", "links/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(fs::symlink_metadata(dir.join("links/link.txt"))
        .unwrap()
        .file_type()
        .is_symlink());
}

/// A Windows host's symlink target separates its parts with `\`: `-ol` skips
/// one that leads out, and `-ola` makes it as stored.
#[test]
fn windows_host_link_targets_are_windows_paths() {
    let dir = scratch::case("unrars-windows-host-links");
    for (archive, target) in [("up.rar", r"..\x"), ("in.rar", r"sub\x")] {
        // A symlink record: Windows symlink kind, no flags, the target.
        let mut record = vec![5, 2, 0, target.len() as u8];
        record.extend_from_slice(target.as_bytes());
        rar5_by_hand_as(&dir.join(archive), 0, 0x420, &[(b"lnk", b"", &record, 0)]);
    }
    let link = |out: &str| fs::read_link(dir.join(out).join("lnk"));

    let output = unrars(&dir, &["x", "-idq", "up.rar", "up/"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(" lnk -> ../x link."),
        "{}",
        stderr(&output)
    );
    assert!(fs::symlink_metadata(dir.join("up/lnk")).is_err());

    let output = unrars(&dir, &["x", "-idq", "-ola", "up.rar", "all/"]);
    if stderr(&output).contains("os error 1314") {
        // This account may not make symbolic links.
        return;
    }
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(link("all").unwrap().as_os_str(), &*native("../x"));

    let output = unrars(&dir, &["x", "-idq", "in.rar", "in/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(link("in").unwrap().as_os_str(), &*native("sub/x"));
}

/// A link that `-ol` leaves out is an error as unrar words and counts it, on
/// stderr, and `-inul` silences it.
#[test]
fn a_skipped_link_is_reported_as_unrar_reports_it() {
    let dir = scratch::case("unrars-skipped-link");
    let mut builder = builder(None);
    builder
        .add_unix_symlink(b"sub/up".to_vec(), b"../../x".to_vec(), false, None, None)
        .unwrap();
    builder.write_to_path(&dir.join("l.rar"), None).unwrap();
    let message = "Skipping the potentially unsafe sub/up -> ../../x link. For archives from a \
                   trustworthy source use -ola to extract it anyway.\n";
    for (switches, errors) in [
        (&["-idc"][..], message),
        (&["-idq"], message),
        // The name shown is the whole one.
        (&["-idq", "-apsub"], message),
        (&["-inul"], ""),
    ] {
        let mut args = vec!["x", "-o+"];
        args.extend(switches);
        args.extend(["l.rar", "out/"]);
        let output = unrars(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "{switches:?}");
        assert_eq!(stderr(&output), errors, "{switches:?}");
        let text = stdout(&output);
        if switches == ["-idc"] {
            assert!(text.ends_with("\nTotal errors: 1\n"), "{text}");
        } else {
            assert_eq!(text, "", "{switches:?}");
        }
    }
    let output = unrars(&dir, &["x", "-o+", "-ierr", "-idc", "l.rar", "out/"]);
    assert_eq!(stdout(&output), "");
    let text = stderr(&output);
    assert!(text.contains(message), "{text}");
    assert!(text.ends_with("\nTotal errors: 1\n"), "{text}");
}

/// unrar names the output it can't create, and exits 9.
#[cfg(unix)]
#[test]
fn an_output_that_cannot_be_created_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch::case("unrars-uncreated");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"d/a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    fs::write(dir.join("a.rar"), builder.to_bytes().unwrap()).unwrap();
    builder = Builder::new(ArchiveVersion::Rar50);
    builder.add_directory(b"d".to_vec(), None, None).unwrap();
    fs::write(dir.join("d.rar"), builder.to_bytes().unwrap()).unwrap();
    fs::write(dir.join("file"), b"in the way").unwrap();
    fs::create_dir(dir.join("locked")).unwrap();
    fs::set_permissions(dir.join("locked"), fs::Permissions::from_mode(0o555)).unwrap();
    // Root writes to it all the same.
    let locked = fs::write(dir.join("locked/probe"), b"").is_err();

    let check = |args: &[&str], line: &str| {
        let output = unrars(&dir, args);
        assert_eq!(output.status.code(), Some(9), "{args:?}");
        assert_eq!(stderr(&output).trim(), line, "{args:?}");
        let text = stdout(&output);
        assert!(text.contains("No files to extract"), "{args:?}: {text}");
        assert!(!text.contains(" OK"), "{args:?}: {text}");
        let quiet = unrars(&dir, &[args, &["-inul"]].concat());
        assert_eq!(quiet.status.code(), Some(9), "{args:?}");
        assert_eq!(stdout(&quiet) + &stderr(&quiet), "", "{args:?}");
    };
    for switches in [&["-y"][..], &["-y", "-kb"]] {
        for (command, archive, out, shown, reason) in [
            ("x", "a.rar", "file/", "file/d/a.txt", "Not a directory"),
            ("e", "a.rar", "file/", "file/a.txt", "Not a directory"),
            ("x", "d.rar", "file/", "directory file/d", "Not a directory"),
            (
                "x",
                "a.rar",
                "locked/",
                "locked/d/a.txt",
                "Permission denied",
            ),
            (
                "x",
                "a.rar",
                "locked/in/",
                "locked/in/d/a.txt",
                "Permission denied",
            ),
        ] {
            if !locked && out.starts_with("locked") {
                continue;
            }
            let args = [&[command], switches, &[archive, out]].concat();
            check(&args, &format!("Cannot create {shown}\n{reason}"));
        }
    }
    fs::create_dir_all(dir.join("taken/d/a.txt")).unwrap();
    check(
        &["x", "-y", "a.rar", "taken/"],
        "Cannot create taken/d/a.txt\nIs a directory\nDirectory with such name already exists",
    );
}

/// What `unrars` leaves under `out/` and prints, at 1, 2 and more threads
/// alike, with `prepare` run on an empty `out/` before each.
#[cfg(unix)]
fn unrars_at_any_thread_count(
    dir: &Path,
    args: &[&str],
    prepare: &dyn Fn(&Path),
) -> (Option<i32>, String, String, Vec<String>) {
    let runs = ["1", "2", "8"].map(|threads| {
        let out = dir.join("out");
        let _ = fs::remove_dir_all(&out);
        fs::create_dir(&out).unwrap();
        prepare(&out);
        let output = Command::new(env!("CARGO_BIN_EXE_unrars"))
            .current_dir(dir)
            .env("RAYON_NUM_THREADS", threads)
            .args(args)
            .output()
            .unwrap();
        (
            output.status.code(),
            stdout(&output),
            stderr(&output),
            files_under(&out),
        )
    });
    let [one, two, many] = runs;
    assert_eq!(one, two, "{args:?}");
    assert_eq!(one, many, "{args:?}");
    one
}

/// Issue #1336: the members after one that can't be created are extracted,
/// also where a solid stream needs its data.
#[cfg(unix)]
#[test]
fn an_output_that_cannot_be_created_does_not_stop_the_run() {
    let dir = scratch::case("unrars-past-uncreated");
    let text = |name: &str| format!("{name} says hello there, hello again\n").repeat(200);
    let prepare = |out: &Path| {
        fs::create_dir(out.join("taken")).unwrap();
        fs::write(out.join("taken/mine"), b"mine").unwrap();
        fs::write(out.join("under"), b"mine").unwrap();
    };
    let taken = "Is a directory\nDirectory with such name already exists\n";
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for solid in [false, true] {
            let mut builder = Builder::new(version).solid(solid);
            for name in ["a.txt", "taken", "under/b.txt", "z.txt"] {
                builder
                    .add_bytes(name.into(), text(name).into_bytes(), None, None)
                    .unwrap();
            }
            builder.write_to_path(&dir.join("a.rar"), None).unwrap();
            for keep in ["-o+", "-kb"] {
                let case = format!("{version:?} solid={solid} {keep}");
                let args = ["x", "-idp", "-y", keep, "a.rar", "out/"];
                let (code, shown, errors, files) =
                    unrars_at_any_thread_count(&dir, &args, &prepare);
                assert_eq!(code, Some(9), "{case}: {errors}");
                assert_eq!(
                    errors,
                    format!(
                        "Cannot create out/taken\n{taken}\
                         Cannot create out/under/b.txt\nNot a directory\n"
                    ),
                    "{case}"
                );
                assert!(shown.contains("Total errors: 2"), "{case}: {shown}");
                assert_eq!(shown.matches(" OK").count(), 2, "{case}: {shown}");
                assert_eq!(files, ["a.txt", "taken/mine", "under", "z.txt"], "{case}");
                for name in ["a.txt", "z.txt"] {
                    let read = fs::read(dir.join("out").join(name)).unwrap();
                    assert_eq!(read, text(name).into_bytes(), "{case}: {name}");
                }

                let args = ["e", "-idp", "-y", keep, "a.rar", "out/"];
                let (code, _, errors, files) = unrars_at_any_thread_count(&dir, &args, &prepare);
                assert_eq!(code, Some(9), "{case}: {errors}");
                assert_eq!(
                    errors,
                    format!("Cannot create out/taken\n{taken}"),
                    "{case}"
                );
                assert_eq!(
                    files,
                    ["a.txt", "b.txt", "taken/mine", "under", "z.txt"],
                    "{case}"
                );
            }
        }
    }
}

/// A member of a set that can't be created is read past, volume after volume,
/// and says nothing more of itself if one is missing.
#[cfg(unix)]
#[test]
fn a_split_member_that_cannot_be_created_does_not_stop_the_set() {
    let dir = scratch::case("unrars-past-uncreated-split");
    write_set(&dir);
    let prepare = |out: &Path| fs::create_dir(out.join("big.bin")).unwrap();
    let uncreated =
        "Cannot create out/big.bin\nIs a directory\nDirectory with such name already exists\n";
    for keep in ["-o+", "-kb"] {
        let args = ["x", "-idp", "-y", keep, "set.part1.rar", "out/"];
        let (code, shown, errors, files) = unrars_at_any_thread_count(&dir, &args, &prepare);
        assert_eq!((code, errors.as_str()), (Some(9), uncreated), "{keep}");
        assert!(!shown.contains("big.bin"), "{keep}: {shown}");
        assert!(shown.contains("Total errors: 1"), "{keep}: {shown}");
        assert_eq!(files, ["a.txt", "z.txt"], "{keep}");
    }
    fs::remove_file(dir.join("set.part2.rar")).unwrap();
    for keep in ["-o+", "-kb"] {
        let args = ["x", "-idp", "-y", keep, "set.part1.rar", "out/"];
        let (code, _, errors, files) = unrars_at_any_thread_count(&dir, &args, &prepare);
        assert_eq!(code, Some(6), "{keep}: {errors}");
        assert_eq!(
            errors,
            format!("{uncreated}Cannot find volume set.part2.rar\n"),
            "{keep}"
        );
        assert_eq!(files, ["a.txt"], "{keep}");
    }
}

/// Directories and links that can't be created are gone past too, and so are
/// links to a file that wasn't.
#[cfg(unix)]
#[test]
fn a_directory_or_link_that_cannot_be_created_does_not_stop_the_run() {
    let dir = scratch::case("unrars-past-uncreated-links");
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_directory(b"under/d".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"z.txt".to_vec(), b"last\n".to_vec(), None, None)
        .unwrap();
    builder.write_to_path(&dir.join("d.rar"), None).unwrap();
    rar5_by_hand(
        &dir.join("h.rar"),
        &[
            (b"taken", b"data", b"", 0),
            (b"under/l", b"", b"\x05\x01\x00\x05z.txt", 0),
            (b"hard", b"", b"\x05\x04\x00\x05taken", 0),
            (b"copy", b"", b"\x05\x05\x00\x05taken", 0),
            (b"z.txt", b"last\n", b"", 0),
        ],
    );
    for keep in ["-o+", "-kb"] {
        let (code, _, errors, files) =
            unrars_at_any_thread_count(&dir, &["x", "-idp", "-y", keep, "d.rar", "out/"], &|out| {
                fs::write(out.join("under"), b"mine").unwrap()
            });
        assert_eq!(code, Some(9), "{keep}: {errors}");
        assert_eq!(
            errors, "Cannot create directory out/under/d\nNot a directory\n",
            "{keep}"
        );
        assert_eq!(files, ["under", "z.txt"], "{keep}");

        let (code, _, errors, files) =
            unrars_at_any_thread_count(&dir, &["x", "-idp", "-y", keep, "h.rar", "out/"], &|out| {
                fs::create_dir(out.join("taken")).unwrap();
                fs::write(out.join("under"), b"mine").unwrap();
            });
        assert_eq!(code, Some(6), "{keep}: {errors}");
        assert_eq!(
            errors,
            "Cannot create out/taken\nIs a directory\nDirectory with such name already exists\n\
             Cannot create symbolic link out/under/l\n\
             Cannot create hard link out/hard\nYou need to unpack the link target first\n\
             Cannot create out/copy\nYou need to unpack the entire archive to create file \
             reference entries.\n",
            "{keep}"
        );
        assert_eq!(files, ["under", "z.txt"], "{keep}");
    }
}

/// The last error gives the exit code, as unrar has it, and damage in a
/// member that can't be created isn't one of its own.
#[cfg(unix)]
#[test]
fn uncreated_outputs_and_damage_are_counted_in_archive_order() {
    let dir = scratch::case("unrars-uncreated-order");
    let uncreated =
        "Cannot create out/taken\nIs a directory\nDirectory with such name already exists\n";
    let damaged = "bad                  - checksum error\n";
    for (names, code, errors) in [
        (["taken", "bad", "z"], 3, format!("{uncreated}{damaged}")),
        (["bad", "taken", "z"], 9, format!("{damaged}{uncreated}")),
    ] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        for name in names {
            let data = format!("{name} data").into_bytes();
            builder.add_bytes(name.into(), data, None, None).unwrap();
        }
        let mut bytes = builder.to_bytes().unwrap();
        for data in [&b"bad data"[..], b"taken data"] {
            let at = bytes
                .windows(data.len())
                .position(|window| window == data)
                .unwrap();
            bytes[at] ^= 1;
        }
        fs::write(dir.join("a.rar"), bytes).unwrap();
        let (got, shown, stderr, files) =
            unrars_at_any_thread_count(&dir, &["x", "-idp", "-o+", "a.rar", "out/"], &|out| {
                fs::create_dir(out.join("taken")).unwrap()
            });
        assert_eq!((got, stderr), (Some(code), errors), "{names:?}");
        assert!(shown.contains("Total errors: 2"), "{names:?}: {shown}");
        assert_eq!(files, ["z"], "{names:?}");
    }
}

/// An output that was created and then can't be written, as on a full disk,
/// still ends the run.
#[cfg(unix)]
#[test]
fn a_write_that_fails_partway_ends_the_run() {
    let dir = scratch::case("unrars-write-fails");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, data) in [
        ("a", b"a".to_vec()),
        ("big", vec![7; 200_000]),
        ("z", b"z".to_vec()),
    ] {
        builder.add_bytes(name.into(), data, None, None).unwrap();
    }
    builder.write_to_path(&dir.join("a.rar"), None).unwrap();
    for keep in ["-o+", "-kb"] {
        let _ = fs::remove_dir_all(dir.join("out"));
        // Ignoring the signal, a write past the limit fails instead.
        let output = Command::new("sh")
            .current_dir(&*dir)
            .args([
                "-c",
                "trap '' XFSZ; ulimit -f 40; exec \"$0\" \"$@\"",
                env!("CARGO_BIN_EXE_unrars"),
                "x",
                "-idp",
                "-y",
                keep,
                "a.rar",
                "out/",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{keep}: {output:?}");
        assert!(stderr(&output).contains("'big'"), "{keep}: {output:?}");
        assert!(dir.join("out/a").exists(), "{keep}");
        assert!(!dir.join("out/z").exists(), "{keep}");
    }
}

/// unrar tries to create the destination itself for a member with no name,
/// and passes over it where there is none, or with `-o-`.
#[test]
fn a_member_with_no_name_is_reported_as_unrar_reports_it() {
    let dir = scratch::case("unrars-no-name");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    for name in ["a.txt", "b.txt"] {
        builder
            .add_bytes(name.into(), b"hello\n".to_vec(), None, None)
            .unwrap();
    }
    let mut bytes = builder.to_bytes().unwrap();
    let archive = rars::rar15_40::Archive::parse(&bytes).unwrap();
    let first = archive.files().next().unwrap().block.offset;
    let size = usize::from(u16::from_le_bytes([bytes[first + 5], bytes[first + 6]]));
    let name = first + 32;
    assert_eq!(&bytes[name..name + 5], b"a.txt");
    bytes[name] = 0;
    let crc = rars::crc32::crc32(&bytes[first + 2..first + size]) as u16;
    bytes[first..first + 2].copy_from_slice(&crc.to_le_bytes());
    fs::write(dir.join("n.rar"), bytes).unwrap();

    let message = "Cannot create out/\nIs a directory\nDirectory with such name already exists\n";
    for (switches, code, errors) in [
        (&["-o+", "-idc", "n.rar", "out/"][..], 9, message),
        (&["-o+", "-idq", "n.rar", "out/"], 9, message),
        (&["-o+", "-inul", "n.rar", "out/"], 9, ""),
        (&["-o-", "-idc", "n.rar", "kept/"], 0, ""),
        (&["-o+", "-idc", "n.rar"], 0, ""),
    ] {
        let mut args = vec!["x"];
        args.extend(switches);
        let output = unrars(&dir, &args);
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert_eq!(stderr(&output), errors, "{args:?}");
        let text = stdout(&output);
        if switches.contains(&"-idc") {
            let end = if code == 0 {
                "All OK\n"
            } else {
                "Total errors: 1\n"
            };
            assert!(text.ends_with(end), "{args:?}: {text}");
        } else {
            assert_eq!(text, "", "{args:?}");
        }
    }
    for path in ["out/b.txt", "kept/b.txt", "b.txt"] {
        assert_eq!(fs::read(dir.join(path)).unwrap(), b"hello\n", "{path}");
    }
}

/// Issue #568: `-ierr` sends every message to stderr, listings included;
/// `p` still writes the file's bytes to stdout.
#[test]
fn ierr_sends_messages_to_stderr() {
    let dir = scratch::case("unrars-ierr");
    write(&dir, "plain.rar", None);
    for args in [
        &["x", "-ierr", "plain.rar", "out/"][..],
        &["l", "-ierr", "plain.rar"],
    ] {
        let output = unrars(&dir, args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {}", stdout(&output));
        assert!(stderr(&output).contains("a.txt"), "{args:?}");
    }
    let output = unrars(&dir, &["p", "-ierr", "-idc", "plain.rar", "a.txt"]);
    assert_eq!(output.stdout, b"hello\n");
}

/// Issue #568: with no terminal, the password is read from a line of stdin.
#[test]
fn reads_a_password_from_stdin() {
    let dir = scratch::case("unrars-stdin-password");
    write(&dir, "enc.rar", Some(b"secret"));
    for (args, out, prompt) in [
        (
            &["x", "-idq"][..],
            "asked/",
            "Enter password (will not be echoed) for a.txt: ",
        ),
        (
            &["x", "-idq", "-p"],
            "given/",
            "Enter password (will not be echoed): ",
        ),
    ] {
        let mut args = args.to_vec();
        args.extend(["enc.rar", out]);
        let output = unrars_with_input(&dir, &args, b"secret\n");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(stderr(&output).contains(prompt), "{}", stderr(&output));
        assert_eq!(fs::read(dir.join(out).join("a.txt")).unwrap(), b"hello\n");
    }
    // Nothing on stdin: the members that need it fail.
    let output = unrars(&dir, &["x", "-idq", "enc.rar", "none/"]);
    assert_eq!(output.status.code(), Some(11), "{}", stderr(&output));
    let output = unrars(&dir, &["x", "-idq", "-p", "enc.rar", "none/"]);
    assert_eq!(output.status.code(), Some(12), "{}", stderr(&output));
}

/// Issue #568: RAR 4 keeps no password check, so a wrong password reads as
/// a damaged member, as unrar says.
#[test]
fn a_wrong_rar4_password_is_a_checksum_error() {
    let dir = scratch::case("unrars-rar4-password");
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .password(Some(b"secret".to_vec()));
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    builder.write_to_path(&dir.join("enc4.rar"), None).unwrap();
    let output = unrars(&dir, &["x", "-idq", "-pwrong", "enc4.rar", "out/"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        stderr(&output),
        "Checksum error in the encrypted file a.txt. Corrupt file or wrong password.\n"
    );
    let output = unrars(&dir, &["x", "-idq", "-psecret", "enc4.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

/// No RAR 4 key can be made of a password that isn't UTF-8, so it is a wrong one.
#[test]
#[cfg(unix)]
fn a_password_that_is_not_utf8_is_a_wrong_one_for_rar4_headers() {
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch::case("unrars-rar4-password-bytes");
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .password(Some(b"secret".to_vec()))
        .header_encryption(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    builder.write_to_path(&dir.join("enc4.rar"), None).unwrap();
    for command in ["t", "x", "l", "lb"] {
        let run = |password: &[u8]| {
            let [command, name] = [command, "enc4.rar"].map(OsStr::new);
            unrars_os(&dir, &[command, OsStr::from_bytes(password), name])
        };
        let output = run(b"-pb\xe4d");
        assert_eq!(output.status.code(), Some(3), "{command}");
        assert_eq!(
            stderr(&output),
            "Checksum error in the encrypted file enc4.rar. Corrupt file or wrong password.\n",
            "{command}"
        );
        assert_eq!(stdout(&output), stdout(&run(b"-pwrong")), "{command}");
    }
}

/// Issue #567: `p` writes the member's bytes and nothing else, banner or not.
#[test]
fn p_prints_only_the_member() {
    let dir = scratch::case("unrars-p-banner");
    write(&dir, "plain.rar", None);
    let output = unrars(&dir, &["p", "plain.rar", "a.txt"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(output.stdout, b"hello\n");
}

/// 2011-06-12 10:53 UTC: 06:53 in New York, in daylight saving time.
const SUMMER: i64 = 1_307_875_980;

/// Issue #567: the listing columns, marker and Details line unrar shows.
#[test]
fn listings_show_what_unrar_shows() {
    let dir = scratch::case("unrars-listing-details");
    let when = Some(rars::Timestamp::from_unix_seconds(SUMMER));
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .solid(true)
        .recovery_percent(Some(5))
        .comment(Some(b"made by a test\n".to_vec()));
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), when, Some(0o644))
        .unwrap();
    builder
        .add_bytes(
            b"lock.txt".to_vec(),
            b"locked\n".to_vec(),
            when,
            Some(0o644),
        )
        .unwrap();
    builder
        .set_entry_encryption(b"lock.txt", Some(b"secret".to_vec()), None)
        .unwrap();
    builder.write_to_path(&dir.join("full.rar"), None).unwrap();

    let output = unrars(&dir, &["l", "-idc", "full.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.starts_with("\nArchive comment:\nmade by a test\n\n\nArchive: full.rar\n"),
        "{text}"
    );
    assert!(
        text.contains("Details: RAR 5, solid, recovery record\n"),
        "{text}"
    );
    assert!(text.contains(" Attributes       Size     Date    Time   Name\n"));
    assert!(text.contains("\n -rw-r--r--          6  "), "{text}");
    assert!(text.contains("\n*-rw-r--r--          7  "), "{text}");
    assert!(text.contains(&format!("{:>22}{:>21}\n", 13, 2)), "{text}");

    let output = unrars(&dir, &["v", "-idc", "full.rar"]);
    let text = stdout(&output);
    let crc = rars::crc32::crc32(b"hello\n");
    assert!(
        text.contains(" -rw-r--r--          6         ")
            && text.contains(&format!("  {crc:08X}  a.txt\n")),
        "{text}"
    );
    assert!(text.contains("Packed Ratio"), "{text}");

    let output = unrars(&dir, &["lt", "-idc", "-psecret", "full.rar"]);
    // As written: the Flags line ends in a space.
    let text = String::from_utf8_lossy(&output.stdout);
    for line in [
        "        Name: a.txt\n        Type: File\n        Size: 6\n",
        &format!("       CRC32: {crc:08X}\n     Host OS: Unix\n"),
        "       Flags: solid encrypted \n",
    ] {
        assert!(text.contains(line), "{line:?}: {text}");
    }
}

/// Issue #567: an archive whose headers need a password no one gave is
/// still named, with its Details, as unrar does.
#[test]
fn a_listing_without_the_header_password_names_the_archive() {
    let dir = scratch::case("unrars-listing-locked");
    builder(Some(b"secret"))
        .header_encryption(true)
        .write_to_path(&dir.join("henc.rar"), None)
        .unwrap();
    let output = unrars(&dir, &["l", "-idc", "-p-", "henc.rar"]);
    assert_eq!(output.status.code(), Some(11), "{}", stderr(&output));
    assert_eq!(stderr(&output), "Incorrect password for henc.rar\n");
    assert_eq!(
        stdout(&output),
        "\nArchive: henc.rar\nDetails: RAR 5, encrypted headers\n  0 files\n\n"
    );
}

/// A made-up stub to put before an archive. unrar 7.20 takes an archive
/// that starts 7 bytes or more into a file for an SFX, and a RAR 1.3 one
/// only when `RSFX` sits at offset 28.
fn sfx_stub() -> Vec<u8> {
    let mut stub = vec![0; 64];
    stub[..2].copy_from_slice(b"MZ");
    stub[28..32].copy_from_slice(b"RSFX");
    stub
}

fn write_sfx(dir: &Path, name: &str, archive: &[u8]) {
    fs::write(dir.join(name), [sfx_stub().as_slice(), archive].concat()).unwrap();
}

/// Issue #983: an archive after a stub is an SFX, in every family, and
/// unrar notes it after `solid`.
#[test]
fn details_note_an_sfx() {
    let dir = scratch::case("unrars-details-sfx");
    for (version, name, details) in [
        (ArchiveVersion::Rar14, "rar14.exe", "RAR 1.4, solid, SFX"),
        (ArchiveVersion::Rar29, "rar29.exe", "RAR 1.5, solid, SFX"),
        (ArchiveVersion::Rar50, "rar50.exe", "RAR 5, solid, SFX"),
    ] {
        let mut builder = Builder::new(version).solid(true);
        for name in ["a.txt", "b.txt"] {
            builder
                .add_bytes(name.into(), b"hello\n".to_vec(), None, None)
                .unwrap();
        }
        write_sfx(&dir, name, &builder.to_bytes().unwrap());
        let output = unrars(&dir, &["l", "-idc", name]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains(&format!("\nDetails: {details}\n")), "{text}");
    }

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures/rar13");
    // The published library excludes the self-extractor executable.
    let output = if fixture.join("SFXSRC.EXE").try_exists().unwrap() {
        unrars(&fixture, &["l", "-idc", "SFXSRC.EXE"])
    } else {
        let mut builder = Builder::new(ArchiveVersion::Rar14);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        write_sfx(&dir, "plain.exe", &builder.to_bytes().unwrap());
        unrars(&dir, &["l", "-idc", "plain.exe"])
    };
    let text = stdout(&output);
    assert!(text.contains("\nDetails: RAR 1.4, SFX\n"), "{text}");
}

/// Sets `flags` in the main header of a RAR 1.5-4 archive that starts at
/// offset 0, and the header's CRC to match.
fn add_rar4_main_flags(archive: &mut [u8], flags: u16) {
    let old = u16::from_le_bytes([archive[10], archive[11]]);
    change_rar4_header(&mut archive[7..], 0x73, old | flags);
}

fn change_rar4_header(header: &mut [u8], kind: u8, flags: u16) {
    header[2] = kind;
    header[3..5].copy_from_slice(&flags.to_le_bytes());
    let size = usize::from(u16::from_le_bytes([header[5], header[6]]));
    let crc = rars::crc32::crc32(&header[2..size]) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
}

/// Issue #983: RAR 1.5-4 keeps the main header in the clear, so a listing
/// without the header password still notes what it says.
#[test]
fn details_without_the_header_password_read_the_rar4_main_header() {
    let dir = scratch::case("unrars-details-locked-rar4");
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .password(Some(b"secret".to_vec()))
        .header_encryption(true)
        .solid(true);
    // Noise, so the member spans volumes.
    let mut state = 0x2545_f491_u32;
    let noise = (0..20_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    builder
        .add_bytes(b"big.bin".to_vec(), noise, None, None)
        .unwrap();
    let mut volumes = builder
        .volume_size(Some(8 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 2);
    for volume in &mut volumes {
        // The writer makes neither, so mark them: recovery record, lock.
        add_rar4_main_flags(volume, 0x0040 | 0x0004);
    }
    fs::write(dir.join("set.part1.rar"), &volumes[0]).unwrap();
    fs::write(dir.join("set.part2.rar"), &volumes[1]).unwrap();
    write_sfx(&dir, "set.exe", &volumes[0]);
    for (name, details) in [
        (
            "set.part1.rar",
            "RAR 1.5, solid, volume, recovery record, lock, encrypted headers",
        ),
        (
            "set.part2.rar",
            "RAR 1.5, solid, volume, recovery record, lock, encrypted headers",
        ),
        (
            "set.exe",
            "RAR 1.5, solid, SFX, volume, recovery record, lock, encrypted headers",
        ),
    ] {
        let output = unrars(&dir, &["l", "-idc", "-p-", name]);
        assert_eq!(
            stderr(&output),
            format!(
                "Checksum error in the encrypted file {name}. Corrupt file or wrong password.\n"
            )
        );
        assert_eq!(
            stdout(&output),
            format!("\nArchive: {name}\nDetails: {details}\n  0 files\n\n")
        );
        let output = unrars(&dir, &["l", "-idc", "-psecret", name]);
        assert!(
            stdout(&output).contains(&format!("\nDetails: {details}\n")),
            "{}",
            stdout(&output)
        );
    }

    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures/rar15_40/rar300");
    for name in [
        "header_encrypted_multivol_rar300.rar",
        "header_encrypted_newnaming_rar300.part02.rar",
    ] {
        let output = unrars(&fixture, &["l", "-idc", "-p-", name]);
        assert!(
            stdout(&output).contains("\nDetails: RAR 1.5, volume, encrypted headers\n"),
            "{}",
            stdout(&output)
        );
    }
}

/// Issue #983: RAR 5 encrypts its main header too, so without the password
/// only the stub before it shows.
#[test]
fn details_without_the_header_password_note_a_rar5_sfx() {
    let dir = scratch::case("unrars-details-locked-rar5");
    let archive = builder(Some(b"secret"))
        .header_encryption(true)
        .to_bytes()
        .unwrap();
    write_sfx(&dir, "henc.exe", &archive);
    let output = unrars(&dir, &["l", "-idc", "-p-", "henc.exe"]);
    assert_eq!(stderr(&output), "Incorrect password for henc.exe\n");
    assert_eq!(
        stdout(&output),
        "\nArchive: henc.exe\nDetails: RAR 5, SFX, encrypted headers\n  0 files\n\n"
    );
}

/// `archive` after a stub of `len` zero bytes, with `RSFX` at offset 28 if
/// `rsfx`.
fn write_stubbed(dir: &Path, name: &str, len: usize, rsfx: bool, archive: &[u8]) {
    let mut bytes = vec![0; len];
    if rsfx {
        bytes[28..32].copy_from_slice(b"RSFX");
    }
    bytes.extend_from_slice(archive);
    fs::write(dir.join(name), bytes).unwrap();
}

/// Issue #1004: unrar 7.20 looks for an archive past a stub only from offset
/// 7 to 4 MiB - 9, where its signature must end, and takes a RAR 1.3 one
/// there only at offset 7 or behind `RSFX` at offset 28. It lists anything
/// else as no archive, and so does unrars, though rars finds more.
#[test]
fn archives_past_a_stub_are_found_only_where_unrar_looks() {
    let dir = scratch::case("unrars-signature-limits");
    let archive = |version| {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        builder.to_bytes().unwrap()
    };
    let rar14 = archive(ArchiveVersion::Rar14);
    let rar29 = archive(ArchiveVersion::Rar29);
    let rar50 = archive(ArchiveVersion::Rar50);
    let last = 4 * 1024 * 1024 - 16;
    let mut cases = Vec::new();
    for archive in [&rar29, &rar50] {
        for (len, found) in [(0, true), (1, false), (6, false), (7, true), (64, true)] {
            cases.push((archive, len, false, found));
        }
        cases.push((archive, last, false, true));
        cases.push((archive, last + 1, false, false));
    }
    for (len, rsfx, found) in [
        (0, false, true),
        (6, false, false),
        (7, false, true),
        (8, false, false),
        (64, false, false),
        (64, true, true),
        (last + 3, true, true),
        (last + 4, true, false),
    ] {
        cases.push((&rar14, len, rsfx, found));
    }
    for (index, (archive, len, rsfx, found)) in cases.into_iter().enumerate() {
        let name = format!("{index}.exe");
        write_stubbed(&dir, &name, len, rsfx, archive);
        let output = unrars(&dir, &["l", "-idc", &name]);
        let case = format!("{name}: stub of {len}, RSFX {rsfx}");
        assert_eq!(output.status.code(), Some(0), "{case}: {}", stderr(&output));
        assert_eq!(stderr(&output), "", "{case}");
        let text = stdout(&output);
        if found {
            assert!(text.contains("a.txt"), "{case}: {text}");
        } else {
            assert_eq!(text, format!("\n{name} is not RAR archive\n"), "{case}");
        }
        fs::remove_file(dir.join(&name)).unwrap();
    }

    // RAR 1.3's signature in the stub stands in for neither a later archive
    // nor one too far in.
    let stub = [vec![0; 100], b"RE~^".to_vec()].concat();
    let found = [stub.as_slice(), &vec![0; 900], &rar50].concat();
    fs::write(dir.join("rar13.exe"), found).unwrap();
    let output = unrars(&dir, &["l", "-idc", "rar13.exe"]);
    assert!(
        stdout(&output).contains("\nDetails: RAR 5, SFX\n"),
        "{}",
        stdout(&output)
    );
    let refused = [stub.as_slice(), &vec![0; last], &rar50].concat();
    fs::write(dir.join("rar13.exe"), refused).unwrap();
    let output = unrars(&dir, &["l", "-idc", "rar13.exe"]);
    assert_eq!(stdout(&output), "\nrar13.exe is not RAR archive\n");
}

/// Issue #1004: what unrar 7.20 does with a file it finds no archive in.
/// Listings say so on stdout and succeed, unless they list several archives;
/// anything else names it a bad archive, which fails the run with 13.
#[test]
fn files_unrar_finds_no_archive_in_are_bad_archives() {
    let dir = scratch::case("unrars-bad-archives");
    write_stubbed(
        &dir,
        "bad.rar",
        3,
        false,
        &builder(None).to_bytes().unwrap(),
    );
    let output = unrars(&dir, &["lt", "-idc", "bad.rar"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "\nbad.rar is not RAR archive\n");
    let output = unrars(&dir, &["lb", "bad.rar"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "");
    for command in ["x", "e", "t"] {
        let output = unrars(&dir, &[command, "-idc", "bad.rar", "out/"]);
        assert_eq!(output.status.code(), Some(13), "{command}");
        assert_eq!(
            stderr(&output),
            "\nERROR: Bad archive bad.rar\n",
            "{command}"
        );
        assert_eq!(stdout(&output), "\nNo files to extract\n", "{command}");
    }
    let output = unrars(&dir, &["p", "bad.rar"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive bad.rar\n\n");
    assert_eq!(stdout(&output), "");
    assert!(!dir.join("out").exists());

    write(&dir, "good.rar", None);
    let output = unrars(&dir, &["l", "-idc", "*.rar"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("Archive: good.rar"), "{text}");
    assert!(!text.contains("bad.rar"), "{text}");
    let output = unrars(&dir, &["t", "-idc", "*.rar"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive bad.rar\n");
    let text = stdout(&output);
    assert!(text.contains("Testing archive good.rar"), "{text}");
    assert!(text.ends_with("Total errors: 1\n"), "{text}");
}

/// Issue #1004: a volume set's volumes are found where a single archive is,
/// and a later volume unrar finds no archive in stops the run.
#[test]
fn stubbed_volumes_are_found_only_where_unrar_looks() {
    let dir = scratch::case("unrars-stubbed-volumes");
    let volumes = builder(None)
        .volume_size(Some(8 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() >= 3);
    let set = |first: usize, second: usize| {
        for (index, bytes) in volumes.iter().enumerate() {
            let len = [first, second].get(index).copied().unwrap_or(0);
            let name = format!("set.part{}.rar", index + 1);
            write_stubbed(&dir, &name, len, false, bytes);
        }
    };

    set(64, 64);
    let output = unrars(&dir, &["t", "-idc", "set.part1.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

    set(3, 0);
    let output = unrars(&dir, &["t", "-idc", "set.part1.rar"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive set.part1.rar\n");
    // Named by a later volume, the set is read from its first.
    let output = unrars(&dir, &["t", "-idc", "set.part2.rar"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive set.part1.rar\n");
    assert_eq!(
        stdout(&output),
        "\nTesting archive set.part2.rar\n\nNo files to extract\n"
    );

    set(0, 3);
    for args in [&["t", "-idc"][..], &["l", "-idc", "-v"]] {
        let output = unrars(&dir, &[args, &["set.part1.rar"]].concat());
        assert_eq!(output.status.code(), Some(13), "{args:?}");
        assert_eq!(
            stderr(&output),
            "\nERROR: Bad archive set.part2.rar\n",
            "{args:?}"
        );
        let text = stdout(&output);
        assert!(text.ends_with("\nProgram aborted\n"), "{args:?}: {text}");
        assert!(!text.contains("Archive: set.part2.rar"), "{args:?}: {text}");
    }
    let output = unrars(&dir, &["p", "set.part1.rar", "sub/b.bin"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive set.part2.rar\n");
    assert!(payload().starts_with(&output.stdout));
}

const UNEXPECTED_END: &str = "Unexpected end of archive";
const CORRUPT_HEADER: &str = "Corrupt header is found";
const MAIN_CORRUPT: &str = "Main archive header is corrupt";

/// Bytes that stand in for random ones, the same on every run.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8
        })
        .collect()
}

/// Checks every command on `name` against what unrar 7.20 does with an
/// archive whose main header it can't read: `lines` on stderr, exit `code`,
/// and nothing listed or extracted.
fn assert_unreadable_main(dir: &Path, name: &str, details: &str, lines: &[&str], code: i32) {
    let errors: String = lines.iter().map(|line| format!("{line}\n")).collect();
    let heading = format!("\nArchive: {name}\nDetails: {details}\n");
    let cases: [(&[&str], String); 8] = [
        (&["l", "-idc"], format!("{heading}  0 files\n\n")),
        (&["v", "-idc"], format!("{heading}  0 files\n\n")),
        (&["lt", "-idc"], format!("{heading}\n")),
        (&["lb"], String::new()),
        (
            &["t", "-idc"],
            format!("\nTesting archive {name}\n\nNo files to extract\n"),
        ),
        (
            &["x", "-idc", "-o+"],
            format!("\nExtracting from {name}\n\nNo files to extract\n"),
        ),
        (
            &["e", "-idc", "-o+"],
            format!("\nExtracting from {name}\n\nNo files to extract\n"),
        ),
        (&["p"], String::new()),
    ];
    for (args, listing) in cases {
        let mut args = [args, &[name]].concat();
        if matches!(args[0], "x" | "e") {
            args.push("out/");
        }
        let output = unrars(dir, &args);
        let case = format!("{name} {args:?}");
        assert_eq!(stderr(&output), errors, "{case}");
        assert_eq!(output.status.code(), Some(code), "{case}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), listing, "{case}");
    }
    assert!(!dir.join("out").exists(), "{name}");
}

/// Issue #1012: unrar 7.20 takes a RAR 1.5-4 signature that no readable
/// main header follows as a damaged archive, not as a file with no archive
/// in it, and says what it found where the header should be.
#[test]
fn a_rar4_signature_without_a_main_header_is_a_damaged_archive() {
    let dir = scratch::case("unrars-rar4-unreadable-main");
    let signature = b"Rar!\x1a\x07\x00";
    let text = b"hello world, this is just some text that follows the signature\n".repeat(2);
    // A whole main header whose checksum is wrong, and nothing after it.
    let mut main = [0x00, 0x00, 0x73, 0x00, 0x00, 13, 0, 0, 0, 0, 0, 0, 0];
    let crc = rars::crc32::crc32(&main[2..]) as u16;
    main[..2].copy_from_slice(&(!crc).to_le_bytes());
    let cases: [(&str, Vec<u8>, &[&str], i32); 7] = [
        (
            "bare.rar",
            Vec::new(),
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            1,
        ),
        (
            "cut.rar",
            b"\xcf\x90\x73\x00".to_vec(),
            &[CORRUPT_HEADER, MAIN_CORRUPT, UNEXPECTED_END],
            3,
        ),
        (
            "zeros.rar",
            vec![0; 100],
            &[CORRUPT_HEADER, MAIN_CORRUPT, CORRUPT_HEADER],
            3,
        ),
        (
            "text.rar",
            text,
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            3,
        ),
        (
            "ff.rar",
            vec![0xff; 100],
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            3,
        ),
        (
            "noise.rar",
            noise(100),
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            3,
        ),
        ("checksum.rar", main.to_vec(), &[MAIN_CORRUPT], 3),
    ];
    for (name, tail, lines, code) in cases {
        fs::write(dir.join(name), [&signature[..], &tail].concat()).unwrap();
        assert_unreadable_main(&dir, name, "RAR 1.5", lines, code);
    }

    // A RAR 1.3 signature alone is still no archive.
    fs::write(dir.join("rar13.rar"), b"RE~^").unwrap();
    let output = unrars(&dir, &["l", "-idc", "rar13.rar"]);
    assert_eq!(stdout(&output), "\nrar13.rar is not RAR archive\n");
    let output = unrars(&dir, &["x", "-idc", "rar13.rar", "out/"]);
    assert_eq!(output.status.code(), Some(13));
    assert_eq!(stderr(&output), "\nERROR: Bad archive rar13.rar\n");
}

/// Issue #1012: the same for RAR 5, where unrar reports, and passes over,
/// each header that fails its checksum before the one it gives up on.
#[test]
fn a_rar5_signature_without_a_main_header_is_a_damaged_archive() {
    let dir = scratch::case("unrars-rar5-unreadable-main");
    let signature = b"Rar!\x1a\x07\x01\x00";
    let text = b"hello world, this is just some text that follows the signature\n".repeat(2);
    let cases: [(&str, Vec<u8>, &[&str], i32); 6] = [
        (
            "bare.rar",
            Vec::new(),
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            1,
        ),
        (
            "cut.rar",
            b"\xcf\x90\x73\x00".to_vec(),
            &[UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            1,
        ),
        (
            "zeros.rar",
            vec![0; 100],
            &[CORRUPT_HEADER, MAIN_CORRUPT, CORRUPT_HEADER],
            3,
        ),
        (
            "ff.rar",
            vec![0xff; 100],
            &[CORRUPT_HEADER, MAIN_CORRUPT, CORRUPT_HEADER],
            3,
        ),
        (
            "text.rar",
            text,
            &[CORRUPT_HEADER, UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END],
            3,
        ),
        // A 3-byte header whose checksum is wrong, then the end of the file.
        (
            "checksum.rar",
            b"\x11\x22\x33\x44\x03\x00\x00\x00".to_vec(),
            &[CORRUPT_HEADER, MAIN_CORRUPT],
            3,
        ),
    ];
    for (name, tail, lines, code) in cases {
        fs::write(dir.join(name), [&signature[..], &tail].concat()).unwrap();
        assert_unreadable_main(&dir, name, "RAR 5", lines, code);
    }
}

/// Issue #1012: unrar opens a false signature in an SFX stub as the
/// archive, and doesn't look on for the real one after it.
#[test]
fn a_false_signature_in_a_stub_hides_the_archive_after_it() {
    let dir = scratch::case("unrars-false-signature");
    let archive = |version| {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        builder.to_bytes().unwrap()
    };
    let cases: [(&str, &[u8], ArchiveVersion, &str); 2] = [
        (
            "rar4.exe",
            b"Rar!\x1a\x07\x00",
            ArchiveVersion::Rar29,
            "RAR 1.5, SFX",
        ),
        (
            "rar5.exe",
            b"Rar!\x1a\x07\x01\x00",
            ArchiveVersion::Rar50,
            "RAR 5, SFX",
        ),
    ];
    for (name, signature, version, details) in cases {
        let bytes = [&[0; 100][..], signature, &[0; 200], &archive(version)].concat();
        fs::write(dir.join(name), bytes).unwrap();
        let lines = [CORRUPT_HEADER, MAIN_CORRUPT, CORRUPT_HEADER];
        assert_unreadable_main(&dir, name, details, &lines, 3);
    }
}

/// Issue #1012: a RAR 1.5-4 main header that fails its checksum, followed by
/// headers that read, is only corrupt to unrar, which reads on past it.
#[test]
fn a_rar4_main_header_checksum_is_named_alone() {
    let dir = scratch::case("unrars-rar4-main-checksum");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    bytes[7] ^= 1;
    fs::write(dir.join("main.rar"), bytes).unwrap();
    let output = unrars(&dir, &["t", "-idc", "main.rar"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stderr(&output), format!("{MAIN_CORRUPT}\n"));
    assert!(stdout(&output).contains("a.txt"), "{}", stdout(&output));
}

/// Issue #567: RAR 5 times are UTC and listed in local time.
#[cfg(unix)]
#[test]
fn listings_show_rar5_times_in_local_time() {
    let dir = scratch::case("unrars-listing-local-time");
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(
            b"a.txt".to_vec(),
            b"hello\n".to_vec(),
            Some(rars::Timestamp::from_unix_seconds(SUMMER)),
            None,
        )
        .unwrap();
    builder
        .write_to_path(&dir.join("summer.rar"), None)
        .unwrap();
    for (zone, shown) in [
        ("America/New_York", "2011-06-12 06:53"),
        ("UTC", "2011-06-12 10:53"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_unrars"))
            .current_dir(&dir)
            .env("TZ", zone)
            .args(["l", "summer.rar"])
            .output()
            .unwrap();
        let text = stdout(&output);
        assert!(
            text.contains(&format!("  {shown}  a.txt\n")),
            "{zone}: {text}"
        );
    }
}

/// Issue #574: a reader that closes stdout early ends the run quietly, with
/// the status a shell gives a process SIGPIPE kills, never a panic.
#[cfg(unix)]
#[test]
fn a_closed_stdout_ends_the_run_quietly() {
    let dir = scratch::case("unrars-broken-pipe");
    write_archive_with_long_output(&dir.join("big.rar"));
    for args in [
        &["p", "-inul", "big.rar", "big.bin"][..],
        &["p", "big.rar", "big.bin"],
        &["l", "big.rar"],
        &["v", "big.rar"],
        &["lb", "big.rar"],
        &["t", "big.rar"],
        &["x", "-o+", "big.rar", "out/"],
    ] {
        let (code, errors) = into_closed_pipe(env!("CARGO_BIN_EXE_unrars"), &dir, args, 100);
        assert_eq!(code, Some(141), "{args:?}: {errors}");
        assert!(errors.is_empty(), "{args:?}: {errors}");
    }
}

/// The percentages printed in `text`, in order.
fn percentages(text: &[u8]) -> Vec<u32> {
    text.split(|&byte| byte == 8)
        .filter_map(|piece| {
            let digits = piece.get(..4)?.strip_suffix(b"%")?;
            std::str::from_utf8(digits).ok()?.trim().parse().ok()
        })
        .collect()
}

fn native(path: &str) -> String {
    path.replace('/', std::path::MAIN_SEPARATOR_STR)
}

/// Issue #577: each member's line as unrar 7.20 prints it, terminal or not:
/// the name, a percentage redrawn with backspaces as the data is read, then
/// `OK` over the percentage. The percentage is how far into the archive the
/// member reaches, so the last member's line ends at 100%.
#[test]
fn member_lines_show_a_percentage_as_unrar_does() {
    let dir = scratch::case("unrars-percentages");
    write(&dir, "plain.rar", None);
    let start = |verb: &str, name: &str| format!("{verb:<11} {name:<56}     ");
    let ok = "\u{8}\u{8}\u{8}\u{8}\u{8}  OK ";
    for (args, verb, names) in [
        (&["t", "plain.rar"][..], "Testing", ["a.txt", "sub/b.bin"]),
        (
            &["x", "-y", "plain.rar", "out/"],
            "Extracting",
            ["a.txt", "sub/b.bin"],
        ),
    ] {
        let output = unrars(&dir, args);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = String::from_utf8(output.stdout).unwrap();
        let mut last = 0;
        for name in names {
            let name = if verb == "Testing" {
                name.to_string()
            } else {
                Path::new("out/").join(native(name)).display().to_string()
            };
            let line = text
                .lines()
                .find(|line| line.starts_with(&start(verb, &name)))
                .unwrap_or_else(|| panic!("{args:?}: {text:?}"));
            assert!(line.ends_with(ok), "{args:?}: {line:?}");
            let shown = percentages(line.as_bytes());
            assert!(!shown.is_empty(), "{args:?}: {line:?}");
            assert!(shown.is_sorted() && shown[0] >= last, "{args:?}: {line:?}");
            last = *shown.last().unwrap();
        }
        assert_eq!(last, 100, "{args:?}: {text:?}");
    }
    // A directory has no data, so no percentage.
    let output = unrars(&dir, &["x", "-y", "plain.rar", "dirs/"]);
    let created = format!(
        "{:<11} {:<57} OK\n",
        "Creating",
        Path::new("dirs/").join("sub").display()
    );
    assert!(
        String::from_utf8(output.stdout).unwrap().contains(&created),
        "{created:?}"
    );

    // -idp leaves the percentages out; -idq and -inul print no lines at all.
    let output = unrars(&dir, &["t", "-idp", "plain.rar"]);
    let text = String::from_utf8(output.stdout).unwrap();
    let line = format!("{:<11} {:<56}  OK \n", "Testing", "a.txt");
    assert!(text.contains(&line), "{text:?}");
    assert!(!text.contains('\u{8}'), "{text:?}");
    for quiet in ["-idq", "-inul"] {
        let output = unrars(&dir, &["t", quiet, "plain.rar"]);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty(), "{quiet}: {:?}", output.stdout);
    }
    // p prints only the member, still.
    let output = unrars(&dir, &["p", "plain.rar", "a.txt"]);
    assert_eq!(output.stdout, b"hello\n");
}

/// Issue #577: through a volume set the percentage keeps climbing, and a
/// member split across volumes goes on in a `...` line after each volume's
/// `Testing archive` line, ending with `OK` in its last.
#[test]
fn a_split_member_goes_on_in_each_volume() {
    let dir = scratch::case("unrars-percentages-volumes");
    let count = write_set(&dir);
    for args in [&["t", "set.part1.rar"][..], &["t", "-idp", "set.part1.rar"]] {
        let output = unrars(&dir, args);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let shown = percentages(&output.stdout);
        if args.contains(&"-idp") {
            assert!(shown.is_empty(), "{shown:?}");
        } else {
            assert!(shown.is_sorted(), "{shown:?}");
            assert_eq!(shown.last(), Some(&100), "{shown:?}");
        }
        let text = stdout(&output);
        assert!(
            text.lines()
                .any(|line| line.starts_with("Testing     big.bin") && !line.ends_with("OK")),
            "{text}"
        );
        for part in 2..=count {
            let header = format!("Testing archive set.part{part}.rar\n\n...         big.bin");
            assert!(text.contains(&header), "{args:?}: {text}");
        }
        let continued: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("...         big.bin"))
            .collect();
        assert_eq!(continued.len(), count - 1, "{text}");
        assert!(continued.last().unwrap().ends_with("OK"), "{text}");
    }
}

/// Issue #577: with `-or`, a file written beside an existing one is named on
/// its line by the name it gets.
#[test]
fn or_names_the_renamed_file_on_its_line() {
    let dir = scratch::case("unrars-percentages-rename");
    write(&dir, "plain.rar", None);
    fs::create_dir_all(dir.join("out")).unwrap();
    fs::write(dir.join("out/a.txt"), b"old\n").unwrap();
    let output = unrars(&dir, &["x", "-or", "plain.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let renamed = format!(
        "Extracting  {}",
        Path::new("out/").join("a(1).txt").display()
    );
    assert!(
        text.lines()
            .any(|line| line.starts_with(&renamed) && line.ends_with("OK")),
        "{text}"
    );
    assert_eq!(fs::read(dir.join("out/a(1).txt")).unwrap(), b"hello\n");
}

/// The member a missing volume cut short is reported after the volume, and
/// counted, as unrar does. Its line ends with five spaces.
#[test]
fn a_missing_volume_names_the_member_it_cuts() {
    let dir = scratch::case("unrars-missing-volume-member");
    let count = write_set(&dir);
    fs::remove_file(dir.join(format!("set.part{count}.rar"))).unwrap();
    let output = unrars(&dir, &["t", "set.part1.rar"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        format!(
            "Cannot find volume set.part{count}.rar\n{:<20} - checksum error\n",
            "big.bin"
        )
    );
    let raw = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(raw.contains("%     \nTotal errors: 2\n"), "{raw:?}");
}

/// A password piped in that fails a RAR 5 member's password check is asked
/// for again, as unrar does; stdin closing then stops the run.
#[test]
fn a_wrong_piped_password_is_asked_for_again() {
    let dir = scratch::case("unrars-password-again");
    write(&dir, "enc.rar", Some(b"secret"));
    let output = unrars_with_input(&dir, &["x", "-y", "enc.rar", "out/"], b"wrong\nsecret\n");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "\nEnter password (will not be echoed) for a.txt: \
         \nThe specified password is incorrect.\
         \nEnter password (will not be echoed) for a.txt: "
    );
    assert_eq!(fs::read(dir.join("out/sub/b.bin")).unwrap(), payload());

    let output = unrars_with_input(&dir, &["x", "-y", "enc.rar", "none/"], b"wrong\n");
    assert_eq!(output.status.code(), Some(12), "{}", stderr(&output));
    assert!(stderr(&output).ends_with("Read error in the file stdin\n"));
    assert!(
        stdout(&output).ends_with("\n\nProgram aborted\n"),
        "{}",
        stdout(&output)
    );
    assert!(!dir.join("none/a.txt").exists());

    // With -p the password is asked for once, as unrar does.
    let output = unrars_with_input(
        &dir,
        &["x", "-y", "-p", "enc.rar", "once/"],
        b"wrong\nsecret\n",
    );
    assert_eq!(output.status.code(), Some(11), "{}", stderr(&output));

    // Encrypted headers too.
    builder(Some(b"secret"))
        .header_encryption(true)
        .write_to_path(&dir.join("henc.rar"), None)
        .unwrap();
    let output = unrars_with_input(&dir, &["lb", "henc.rar"], b"wrong\nsecret\n");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).contains("\nThe specified password is incorrect."));
    assert_eq!(stdout(&output), "a.txt\nsub\nsub/b.bin\n");
}

/// RAR 1.5-4 archives are "RAR 1.5" to unrar, and `lta` lists services where
/// they are and ends with the archive's end.
#[test]
fn technical_listings_end_as_unrar_does() {
    let dir = scratch::case("unrars-lta");
    write_three(&dir.join("old.rar"), ArchiveVersion::Rar29);
    let output = unrars(&dir, &["l", "old.rar"]);
    assert!(
        stdout(&output).contains("\nDetails: RAR 1.5\n"),
        "{}",
        stdout(&output)
    );

    let mut builder = builder(None).comment(Some(b"note\n".to_vec()));
    builder
        .add_bytes(b"z.txt".to_vec(), b"z\n".to_vec(), None, None)
        .unwrap();
    builder.write_to_path(&dir.join("full.rar"), None).unwrap();
    let raw = |args: &[&str]| String::from_utf8(unrars(&dir, args).stdout).unwrap();
    let all = raw(&["lta", "-idc", "full.rar"]);
    assert!(all.ends_with("\n\n     Service: EOF\n\n"), "{all:?}");
    // The comment's service comes before the files, as it is in the archive.
    let comment = all
        .find("        Name: CMT\n        Type: Service\n")
        .unwrap();
    assert!(
        comment < all.find("        Name: a.txt\n").unwrap(),
        "{all}"
    );
    assert!(all[comment..].contains("  Attributes: .B\n"), "{all}");
    let plain = raw(&["lt", "-idc", "full.rar"]);
    assert!(!plain.contains("Service"), "{plain}");
    assert!(
        plain.ends_with("\n\n") && !plain.ends_with("\n\n\n"),
        "{plain:?}"
    );
}

/// `-ap` takes its path off a hard link's target as it does off the link.
#[test]
fn ap_rewrites_hard_link_targets() {
    let dir = scratch::case("unrars-ap-hard-link");
    // Redirection record: type 5, hard link (4), no flags, then the target.
    let mut link = vec![5, 4, 0, 9];
    link.extend_from_slice(b"sub/x.txt");
    rar5_by_hand(
        &dir.join("links.rar"),
        &[
            (b"sub/x.txt", b"shared\n", &[], 0),
            (b"sub/y.txt", b"", &link, 0),
            (b"a.txt", b"root\n", &[], 0),
        ],
    );
    let output = unrars(&dir, &["x", "-y", "-apsub", "links.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(files_under(&dir.join("out")), ["a.txt", "x.txt", "y.txt"]);
    assert_eq!(fs::read(dir.join("out/y.txt")).unwrap(), b"shared\n");
}

/// Archive comments show as unrar shows them, before the members in `x` and
/// `t` too: control codes as they are, except escape.
#[test]
fn comments_show_as_unrar_shows_them() {
    let dir = scratch::case("unrars-comment-codes");
    builder(None)
        .comment(Some(b"bell\x07 \x1b[31mred\x1b[0m\n".to_vec()))
        .write_to_path(&dir.join("c.rar"), None)
        .unwrap();
    let shown = "\nArchive comment:\nbell\x07 '\\033'[31mred'\\033'[0m\n\n";
    let listed = String::from_utf8(unrars(&dir, &["l", "-idc", "c.rar"]).stdout).unwrap();
    assert!(listed.starts_with(shown), "{listed:?}");
    let tested = String::from_utf8(unrars(&dir, &["t", "-idc", "c.rar"]).stdout).unwrap();
    assert!(
        tested.starts_with(&format!("{shown}\nTesting archive c.rar\n")),
        "{tested:?}"
    );
}

/// A damaged archive comment is reported in unrar's words before the members,
/// and fails the run after them. Only a bare listing doesn't read it.
#[test]
fn a_corrupt_comment_fails_the_run() {
    let dir = scratch::case("unrars-corrupt-comment");
    const COMMENT: &[u8] = b"a comment to damage\n";
    let cmt = "\nERROR: Corrupt CMT data block\nThe archive comment is corrupt\n";
    // What the comment's data follows. Before RAR 3 it is in the main header,
    // stored here, and later in a block named CMT.
    for (version, before, message) in [
        (
            ArchiveVersion::Rar20,
            &COMMENT[..2],
            "\nThe archive comment is corrupt\n",
        ),
        (ArchiveVersion::Rar29, b"CMT", cmt),
        (ArchiveVersion::Rar50, b"CMT", cmt),
    ] {
        let path = dir.join("c.rar");
        let mut builder = Builder::new(version)
            .store(true)
            .comment(Some(COMMENT.to_vec()));
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        builder.write_to_path(&path, None).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let found = bytes.windows(before.len()).position(|at| at == before);
        bytes[found.unwrap() + before.len() + 5] ^= 1;
        fs::write(&path, bytes).unwrap();

        for args in [
            &["t", "-idc", "c.rar"][..],
            &["x", "-idc", "-o+", "c.rar", "out/"],
            &["p", "c.rar"],
            &["l", "-idc", "c.rar"],
            &["vt", "-idc", "c.rar"],
        ] {
            let output = unrars(&dir, args);
            let case = format!("{version:?} {args:?}");
            assert_eq!(output.status.code(), Some(3), "{case}");
            assert_eq!(stderr(&output), message, "{case}");
            let text = stdout(&output);
            assert!(!text.contains("Archive comment"), "{case}: {text}");
            assert!(!text.contains("All OK"), "{case}: {text}");
            assert_eq!(
                text.contains("Total errors: 1\n"),
                matches!(args[0], "t" | "x"),
                "{case}: {text}"
            );
        }
        let output = unrars(&dir, &["t", "-inul", "c.rar"]);
        assert_eq!(output.status.code(), Some(3), "{version:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        let output = unrars(&dir, &["lb", "c.rar"]);
        assert_eq!(output.status.code(), Some(0), "{version:?}");
        assert_eq!(stdout(&output), "a.txt\n");
    }
}

/// A RAR 2.9 archive whose comment is encrypted, before a member that isn't.
fn write_encrypted_comment(path: &Path, comment: &[u8], password: &[u8]) {
    let bytes = family_writers::rar15_40::write_stored_archive(
        &[
            (b"CMT".as_slice(), comment, Some(password)),
            (b"a.txt", b"hello\n", None),
        ]
        .map(
            |(name, data, password)| family_writers::rar15_40::StoredEntry {
                name,
                data,
                file_time: 0,
                file_attr: 0,
                host_os: 3,
                password,
                file_comment: None,
            },
        ),
        family_writers::rar15_40::WriterOptions::new(
            ArchiveVersion::Rar29,
            rars::FeatureSet::store_only(),
        ),
    );
    let mut bytes = bytes.unwrap();
    // A comment's service block has the layout of a file block.
    let archive = rars::rar15_40::Archive::parse(&bytes).unwrap();
    let block = archive.files().find(|file| file.name == b"CMT").unwrap();
    let block = block.block.offset;
    assert_eq!(bytes[block + 2], 0x74);
    bytes[block + 2] = 0x7a;
    let size = usize::from(u16::from_le_bytes([bytes[block + 5], bytes[block + 6]]));
    let crc = rars::crc32::crc32(&bytes[block + 2..block + size]) as u16;
    bytes[block..block + 2].copy_from_slice(&crc.to_le_bytes());
    fs::write(path, bytes).unwrap();
}

/// unrar calls an encrypted comment corrupt without the right password, and
/// counts that as an error only if it was given a password or `-p-`.
#[test]
fn an_encrypted_comment_needs_its_password() {
    let dir = scratch::case("unrars-encrypted-comment");
    write_encrypted_comment(&dir.join("c.rar"), b"a note\n", b"secret");
    let locked = "\nThe archive comment is corrupt\n";
    let wrong = "\nERROR: Corrupt CMT data block\nThe archive comment is corrupt\n";
    for command in ["t", "l"] {
        for (password, code, message) in [
            (None, 0, locked),
            (Some("-p-"), 3, wrong),
            (Some("-pwrong"), 3, wrong),
            (Some("-psecret"), 0, ""),
        ] {
            let mut args = vec![command, "-idc"];
            args.extend(password);
            args.push("c.rar");
            let output = unrars(&dir, &args);
            assert_eq!(output.status.code(), Some(code), "{args:?}");
            assert_eq!(stderr(&output), message, "{args:?}");
            assert_eq!(
                stdout(&output).starts_with("\nArchive comment:\na note\n"),
                message.is_empty(),
                "{args:?}"
            );
        }
    }
}

/// `-o-` and `-o+` over existing files and repeated paths, in a RAR 2.9
/// archive and volume set, print and leave the same at every thread count.
#[test]
fn legacy_overwrite_switches_match_one_thread() {
    let dir = scratch::case("unrars-legacy-threads");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    for index in 0..30u32 {
        let name = format!("d{}/f{}.txt", index % 3, index % 25);
        builder
            .add_bytes(
                name.into_bytes(),
                format!("member {index} ").repeat(20).into_bytes(),
                None,
                None,
            )
            .unwrap();
    }
    // `-o-` keeps the directory the member before it made.
    for (name, data) in [("d2/x/y", "inner"), ("d2/x", "outer")] {
        builder
            .add_bytes(name.into(), data.into(), None, None)
            .unwrap();
    }
    builder.write_to_path(&dir.join("plain.rar"), None).unwrap();
    for (index, bytes) in builder
        .volume_size(Some(4 * 1024))
        .build_volumes(None)
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = match index {
            0 => "set.rar".to_string(),
            index => format!("set.r{:02}", index - 1),
        };
        fs::write(dir.join(name), bytes).unwrap();
    }
    for archive in ["plain.rar", "set.rar"] {
        for switch in ["-o-", "-o+"] {
            let mut runs = Vec::new();
            for threads in ["1", "2", "8"] {
                let out = format!("out-{archive}{switch}{threads}");
                fs::create_dir_all(dir.join(&out).join("d1")).unwrap();
                fs::write(dir.join(&out).join("d1/f4.txt"), b"mine").unwrap();
                let output = Command::new(env!("CARGO_BIN_EXE_unrars"))
                    .current_dir(&dir)
                    .env("RAYON_NUM_THREADS", threads)
                    .args(["x", "-idp", switch, archive, &format!("{out}/")])
                    .output()
                    .unwrap();
                let mut files = Vec::new();
                let mut pending = vec![dir.join(&out)];
                while let Some(directory) = pending.pop() {
                    for entry in fs::read_dir(&directory).unwrap() {
                        let path = entry.unwrap().path();
                        let relative = path.strip_prefix(dir.join(&out)).unwrap().to_owned();
                        if path.is_dir() {
                            files.push((relative, Vec::new()));
                            pending.push(path);
                        } else {
                            files.push((relative, fs::read(&path).unwrap()));
                        }
                    }
                }
                files.sort();
                let shown = stdout(&output).replace(&out, "OUT");
                let errors = stderr(&output).replace(&out, "OUT");
                runs.push((threads, output.status.code(), shown, errors, files));
            }
            let (_, code, shown, errors, files) = runs.remove(0);
            for run in &runs {
                let case = format!("{archive} {switch} threads={}", run.0);
                assert_eq!(run.1, code, "{case}");
                assert_eq!(run.2, shown, "{case}");
                assert_eq!(run.3, errors, "{case}");
                assert_eq!(run.4, files, "{case}");
            }
        }
    }
}

fn one_member(dir: &Path, name: &[u8]) -> PathBuf {
    use crate::family_writers::rar13::{
        rename_member, write_stored_archive, StoredEntry, WriterOptions,
    };
    let placeholder = vec![b'x'; name.len()];
    let mut bytes = write_stored_archive(
        &[StoredEntry {
            name: &placeholder,
            data: b"payload\n",
            file_time: 0,
            file_attr: 0x20,
            password: None,
            file_comment: None,
        }],
        WriterOptions::default(),
    )
    .unwrap();
    rename_member(&mut bytes, &placeholder, name);
    let archive = dir.join("one.rar");
    fs::write(&archive, bytes).unwrap();
    archive
}

/// As unrar does: a name that would climb out is rewritten inside, one that
/// rewrites to nothing is passed over, and one that can't be created fails.
#[test]
fn unsafe_names_are_rewritten_passed_over_or_refused_as_unrar_does() {
    for (index, (name, code, written)) in [
        (b"../evil.txt".as_slice(), 0, Some("evil.txt")),
        (b"/abs/x.txt", 0, Some("abs/x.txt")),
        (b"a/../../b.txt", 0, Some("b.txt")),
        (b"x/..", 10, None),
        (b"..", 9, None),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = scratch::case("unrars-unsafe-names").join(index.to_string());
        fs::create_dir_all(dir.join("out")).unwrap();
        let archive = one_member(&dir, name);
        let output = unrars(&dir.join("out"), &["x", "-y", archive.to_str().unwrap()]);
        let label = String::from_utf8_lossy(name);
        assert_eq!(
            output.status.code(),
            Some(code),
            "{label}: {}",
            stdout(&output)
        );
        match written {
            Some(path) => assert_eq!(
                fs::read(dir.join("out").join(path)).unwrap(),
                b"payload\n",
                "{label}"
            ),
            None => assert_eq!(fs::read_dir(dir.join("out")).unwrap().count(), 0, "{label}"),
        }
        assert!(
            !dir.join("evil.txt").exists() && !dir.join("b.txt").exists(),
            "{label}"
        );
    }
}

#[test]
fn lists_attributes_by_the_host_that_wrote_them() {
    use crate::family_writers::rar15_40::{
        set_host, write_stored_archive, StoredEntry, WriterOptions,
    };
    let dir = scratch::case("unrars-attribute-hosts");
    // unrar reads BeOS (5) attributes as a Unix mode, OS/2 (2) ones as DOS
    // letters, and prints `?` for a host it doesn't know.
    for (host, file_attr, shown) in [
        (5, 0o100640, "-rw-r-----"),
        (2, 0x21, "..A...R"),
        (2, 0x2837, "ICADSHR"),
        (2, 0x08, "......."),
        (9, 0x21, "?"),
    ] {
        let entry = StoredEntry {
            name: b"a.txt",
            data: b"data",
            file_time: 0,
            file_attr: 0,
            host_os: 0,
            password: None,
            file_comment: None,
        };
        let name = format!("host{host}.rar");
        let mut bytes = write_stored_archive(&[entry], WriterOptions::default()).unwrap();
        set_host(&mut bytes, b"a.txt", host, file_attr);
        fs::write(dir.join(&name), bytes).unwrap();
        let output = unrars(&dir, &["l", "-idc", &name]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains(&format!("\n {shown:>10} {:>10}  ", 4)),
            "host {host}: {text}"
        );
    }
}

/// Checks every command on `name` against what unrar 7.20 does with a RAR
/// 1.3 archive it reads no files from: the comment and `details` a listing
/// shows, and for `x`, `e` and `t` the comment and no files to extract,
/// with `Main archive header is corrupt` on stderr where `corrupt`.
fn assert_empty_rar13(dir: &Path, name: &str, details: &str, comment: Option<&str>, corrupt: bool) {
    let errors = if corrupt {
        format!("{MAIN_CORRUPT}\n")
    } else {
        String::new()
    };
    let comment = comment.map_or(String::new(), |comment| {
        format!("\nArchive comment:\n{comment}\n")
    });
    let heading = format!("{comment}\nArchive: {name}\nDetails: {details}\n");
    let cases: [(&[&str], String, i32); 8] = [
        (&["l", "-idc"], format!("{heading}  0 files\n\n"), 0),
        (&["v", "-idc"], format!("{heading}  0 files\n\n"), 0),
        (&["lt", "-idc"], format!("{heading}\n"), 0),
        (&["lb"], String::new(), 0),
        (
            &["t", "-idc"],
            format!("{comment}\nTesting archive {name}\n\nNo files to extract\n"),
            10,
        ),
        (
            &["x", "-idc", "-o+"],
            format!("{comment}\nExtracting from {name}\n\nNo files to extract\n"),
            10,
        ),
        (
            &["e", "-idc", "-o+"],
            format!("{comment}\nExtracting from {name}\n\nNo files to extract\n"),
            10,
        ),
        (&["p"], String::new(), 10),
    ];
    for (args, listing, code) in cases {
        let mut args = [args, &[name]].concat();
        if matches!(args[0], "x" | "e") {
            args.push("out/");
        }
        let output = unrars(dir, &args);
        let case = format!("{name} {args:?}");
        assert_eq!(stderr(&output), errors, "{case}");
        assert_eq!(output.status.code(), Some(code), "{case}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), listing, "{case}");
    }
    assert!(!dir.join("out").exists(), "{name}");
}

/// A RAR 1.3 main header: its size, which counts the signature, and flags.
fn rar13_main(size: u16, flags: u8, rest: &[u8]) -> Vec<u8> {
    let mut bytes = b"RE~^".to_vec();
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.push(flags);
    bytes.extend_from_slice(rest);
    bytes
}

/// Issue #1018: RAR 1.3 headers carry no checksum, so unrar 7.20 reads
/// whatever follows a RAR 1.3 signature as a main header: its flags give the
/// `Details:` notes and the comment, and where no file header follows it the
/// archive is listed as empty. A size under 7 is corrupt, and then nothing
/// is taken from it.
#[test]
fn rar13_garbage_after_the_signature_is_an_empty_archive() {
    let dir = scratch::case("unrars-rar13-garbage-main");
    let text = b"hello world, this is just some text that follows the signature\n".repeat(2);
    // Size 0x6568 runs past the file, so no file header follows; flags 0x6c
    // are solid and lock.
    let cases: [(&str, Vec<u8>, &str, Option<&str>); 8] = [
        (
            "hello.rar",
            b"RE~^hello world".to_vec(),
            "RAR 1.4, solid, lock",
            None,
        ),
        (
            "text.rar",
            [&b"RE~^"[..], &text].concat(),
            "RAR 1.4, solid, lock",
            None,
        ),
        (
            "noise.rar",
            [&b"RE~^"[..], &noise(100)].concat(),
            "RAR 1.4, volume",
            None,
        ),
        // A packed comment, unpacked from the 0xff bytes the file holds.
        (
            "ff.rar",
            [&b"RE~^"[..], &[0xff; 100]].concat(),
            "RAR 1.4, solid, volume, lock",
            Some("\x01"),
        ),
        // The comment runs on to the end of the file, past the header's size.
        (
            "comment.rar",
            rar13_main(18, 0x06, b"\x32\x00a comment"),
            "RAR 1.4, lock",
            Some("a comment"),
        ),
        (
            "nul.rar",
            rar13_main(100, 0x02, b"\x09\x00abc\x00defgh"),
            "RAR 1.4",
            Some("abc"),
        ),
        (
            "blank.rar",
            rar13_main(100, 0x02, b"\x00\x00qqqqq"),
            "RAR 1.4",
            None,
        ),
        // Past a stub, in a file of at most 38 bytes.
        (
            "stub.exe",
            [&[0; 8][..], b"RE~^hello world"].concat(),
            "RAR 1.4, solid, SFX, lock",
            None,
        ),
    ];
    for (name, bytes, details, comment) in cases {
        fs::write(dir.join(name), bytes).unwrap();
        assert_empty_rar13(&dir, name, details, comment, false);
    }

    // Sizes under 7: the flags and comment these claim are ignored, and the
    // zeros after the first are no file header.
    for (name, bytes) in [
        ("zeros.rar", [&b"RE~^"[..], &[0; 100]].concat()),
        ("flags.rar", rar13_main(3, 0x0e, b"\x05\x00hello")),
    ] {
        fs::write(dir.join(name), bytes).unwrap();
        assert_empty_rar13(&dir, name, "RAR 1.4", None, true);
    }

    // Too short to hold flags, or past a stub in a longer file, it is still
    // no archive.
    for (name, bytes) in [
        ("short.rar", b"RE~^\x07\x00".to_vec()),
        ("far.rar", [&[0; 24][..], b"RE~^hello world"].concat()),
    ] {
        fs::write(dir.join(name), bytes).unwrap();
        let output = unrars(&dir, &["l", "-idc", name]);
        assert_eq!(stdout(&output), format!("\n{name} is not RAR archive\n"));
        let output = unrars(&dir, &["t", "-idc", name]);
        assert_eq!(output.status.code(), Some(13), "{name}");
        assert_eq!(stderr(&output), format!("\nERROR: Bad archive {name}\n"));
    }
}

/// Issue #1018: unrar lists an archive with no files to list as `0 files`,
/// with no table.
#[test]
fn a_listing_with_no_files_says_so() {
    let dir = scratch::case("unrars-no-files-listed");
    fs::write(dir.join("empty.rar"), rar13_main(7, 0x08, b"")).unwrap();
    assert_empty_rar13(&dir, "empty.rar", "RAR 1.4, solid", None, false);

    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    fs::write(dir.join("a.rar"), builder.to_bytes().unwrap()).unwrap();
    for command in ["l", "v"] {
        let output = unrars(&dir, &[command, "-idc", "a.rar", "nothing"]);
        assert_eq!(output.status.code(), Some(0), "{command}");
        assert_eq!(
            stdout(&output),
            "\nArchive: a.rar\nDetails: RAR 5\n  0 files\n\n",
            "{command}"
        );
    }
}

/// Issue #1032: unrar 7.20 counts a file it finds no archive in as a bad
/// archive only when its extension is `.rar`, in any case. Any other name
/// it passes over as a listing does, so the run has no files to extract.
#[test]
fn a_non_archive_is_a_bad_archive_only_when_named_rar() {
    let dir = scratch::case("unrars-non-archive-names");
    for name in ["a.bin", "a.exe", "noext", "a.rar.bin", "a.r00"] {
        fs::write(dir.join(name), b"hello\n").unwrap();
        for command in ["t", "x", "e"] {
            let output = unrars(&dir, &[command, "-idc", name, "out/"]);
            assert_eq!(output.status.code(), Some(10), "{command} {name}");
            assert_eq!(
                stdout(&output),
                format!("\n{name} is not RAR archive\nNo files to extract\n"),
                "{command} {name}"
            );
            assert_eq!(stderr(&output), "", "{command} {name}");
        }
        let output = unrars(&dir, &["p", "-idc", name]);
        assert_eq!(output.status.code(), Some(10), "{name}");
        assert_eq!(stdout(&output), "", "{name}");
        assert_eq!(stderr(&output), "", "{name}");
        let output = unrars(&dir, &["t", "-idq", name]);
        assert_eq!(output.status.code(), Some(10), "{name}");
        assert_eq!(stdout(&output), "", "{name}");
        assert_eq!(stderr(&output), "", "{name}");
        let output = unrars(&dir, &["l", "-idc", name]);
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert_eq!(stdout(&output), format!("\n{name} is not RAR archive\n"));
        fs::remove_file(dir.join(name)).unwrap();
    }
    for name in ["a.RAR", "b.Rar", "c.part1.rar"] {
        fs::write(dir.join(name), b"hello\n").unwrap();
        let output = unrars(&dir, &["t", "-idc", name]);
        assert_eq!(output.status.code(), Some(13), "{name}");
        assert_eq!(stdout(&output), "\nNo files to extract\n", "{name}");
        assert_eq!(stderr(&output), format!("\nERROR: Bad archive {name}\n"));
        // Where stdout is kept free of messages, the blank line after the
        // error goes to stderr.
        for switch in ["-idq", "-ierr"] {
            let output = unrars(&dir, &["t", "-idc", switch, name]);
            assert_eq!(output.status.code(), Some(13), "{name} {switch}");
            assert_eq!(stdout(&output), "", "{name} {switch}");
            let tail = if switch == "-ierr" {
                "No files to extract\n"
            } else {
                ""
            };
            assert_eq!(
                stderr(&output),
                format!("\nERROR: Bad archive {name}\n\n{tail}"),
                "{name} {switch}"
            );
        }
        let output = unrars(&dir, &["p", "-idc", name]);
        assert_eq!(output.status.code(), Some(13), "{name}");
        assert_eq!(stdout(&output), "", "{name}");
        assert_eq!(stderr(&output), format!("\nERROR: Bad archive {name}\n\n"));
        fs::remove_file(dir.join(name)).unwrap();
    }

    // `*` stands for `*.rar`; only the bad archive named `.rar` counts as an
    // error, the others are passed over.
    write(&dir, "good.rar", None);
    for name in ["a.bin", "b.rar", "c.exe"] {
        fs::write(dir.join(name), b"hello\n").unwrap();
    }
    let output = unrars(&dir, &["t", "-idc", "*"]);
    assert_eq!(output.status.code(), Some(13));
    let text = stdout(&output);
    assert!(text.contains("Testing archive good.rar"), "{text}");
    assert!(!text.contains("a.bin") && !text.contains("c.exe"), "{text}");
    assert!(text.ends_with("Total errors: 1\n"), "{text}");
    assert_eq!(stderr(&output), "\nERROR: Bad archive b.rar\n");
    let output = unrars(&dir, &["t", "-idc", "*.*"]);
    assert_eq!(output.status.code(), Some(13));
    let text = stdout(&output);
    assert!(text.contains("\na.bin is not RAR archive\n"), "{text}");
    assert!(text.contains("\nc.exe is not RAR archive\n"), "{text}");
    assert!(text.ends_with("Total errors: 1\n"), "{text}");
    assert_eq!(stderr(&output), "\nERROR: Bad archive b.rar\n");
    let output = unrars(&dir, &["t", "-idc", "*.bin"]);
    assert_eq!(output.status.code(), Some(10));
    assert_eq!(
        stdout(&output),
        "\na.bin is not RAR archive\nNo files to extract\n"
    );

    // A wildcard that matches nothing, and a file that isn't there: a
    // listing never says it has no files to extract.
    for (command, code, text) in [
        ("t", 10, "\nNo files to extract\n"),
        ("l", 0, "\n"),
        ("lb", 0, ""),
    ] {
        let output = unrars(&dir, &[command, "-idc", "*.zip"]);
        assert_eq!(output.status.code(), Some(code), "{command}");
        assert_eq!(stdout(&output), text, "{command}");
        assert_eq!(stderr(&output), "", "{command}");
    }
    // The reason's line ends with the line after it: on stderr only for `p`.
    for (command, text, ended) in [
        ("t", "\nNo files to extract\n", false),
        ("l", "\n", false),
        ("lb", "", false),
        ("p", "", true),
    ] {
        let output = unrars(&dir, &[command, "-idc", "missing.bin"]);
        assert_eq!(output.status.code(), Some(10), "{command}");
        assert_eq!(stdout(&output), text, "{command}");
        let errors = stderr(&output);
        assert!(
            errors.starts_with("\nCannot open missing.bin\n"),
            "{command}: {errors}"
        );
        assert_eq!(errors.lines().count(), 3, "{command}: {errors}");
        assert_eq!(errors.ends_with('\n'), ended, "{command}: {errors}");
    }
}

/// Issue #1031: unrar 7.20 shows each byte of a name, path or comment that
/// isn't part of valid UTF-8 as U+E000 plus the byte, with U+FFFE before the
/// first of them. It shows a RAR 5 comment up to the first such byte.
// macOS refuses file names that aren't UTF-8.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn bytes_that_are_not_utf8_show_as_unrar_shows_them() {
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch::case("unrars-not-utf8");
    let time = Some(rars::Timestamp::from_unix_seconds(1_600_000_000));
    for version in [ArchiveVersion::Rar14, ArchiveVersion::Rar29] {
        let mut builder = Builder::new(version)
            .store(true)
            .comment(Some(b"ok \x81\x82 x\nline2 \xe9".to_vec()));
        for member in [&b"caf\xe9-\xc3\xa9.txt"[..], b"d\x90/f\x91.txt"] {
            builder
                .add_bytes(member.to_vec(), b"hello\n".to_vec(), time, None)
                .unwrap();
        }
        let file = [&b"arc\xe9"[..], format!("{version:?}.rar").as_bytes()].concat();
        let file = OsStr::from_bytes(&file);
        builder.write_to_path(&dir.join(file), None).unwrap();
        let shown = format!("arc\u{fffe}\u{e0e9}{version:?}.rar");
        let run = |args: &[&str]| {
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            unrars_os(&dir, &[&args[..1], &[file], &args[1..]].concat())
        };

        let output = run(&["lb"]);
        assert_eq!(
            stdout(&output),
            "caf\u{fffe}\u{e0e9}-\u{e9}.txt\nd\u{fffe}\u{e090}/f\u{e091}.txt\n"
        );
        let output = run(&["l", "-idc"]);
        let text = stdout(&output);
        let comment = "\nArchive comment:\nok \u{fffe}\u{e081}\u{e082} x\nline2 \u{e0e9}\n";
        assert!(text.starts_with(comment), "{text}");
        assert!(text.contains(&format!("\nArchive: {shown}\n")), "{text}");

        let output = run(&["x", "-idc", "-o+", "out/"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(
            text.contains(&format!("\nExtracting from {shown}\n")),
            "{text}"
        );
        assert!(
            text.contains("\nExtracting  out/d\u{fffe}\u{e090}/f\u{e091}.txt "),
            "{text}"
        );
        // On disk, the name keeps its bytes.
        let written = dir.join(OsStr::from_bytes(b"out/d\x90/f\x91.txt"));
        assert_eq!(fs::read(written).unwrap(), b"hello\n");
        // `e` leaves out the directory that has the mark.
        let output = run(&["e", "-idc", "-o+", "flat/"]);
        let text = stdout(&output);
        assert!(text.contains("\nExtracting  flat/f\u{e091}.txt "), "{text}");

        let output = run(&["t", "-idc"]);
        let text = stdout(&output);
        assert!(text.starts_with(comment), "{text}");
        assert!(
            text.contains("\nTesting     caf\u{fffe}\u{e0e9}-\u{e9}.txt "),
            "{text}"
        );
    }

    // RAR 1.3 garbage that unrar lists as an empty archive shows its
    // comment the same way.
    fs::write(
        dir.join("rar13.rar"),
        rar13_main(100, 0x02, b"\x02\x00M\xbd"),
    )
    .unwrap();
    let output = unrars(&dir, &["l", "-idc", "rar13.rar"]);
    assert!(
        stdout(&output).starts_with("\nArchive comment:\nM\u{fffe}\u{e0bd}\n"),
        "{}",
        stdout(&output)
    );

    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .comment(Some(b"ok \x81 x".to_vec()));
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), time, None)
        .unwrap();
    builder.write_to_path(&dir.join("rar5.rar"), None).unwrap();
    let output = unrars(&dir, &["l", "-idc", "rar5.rar"]);
    assert!(
        stdout(&output).starts_with("\nArchive comment:\nok\n\nArchive: rar5.rar\n"),
        "{}",
        stdout(&output)
    );
}

/// Issue #1019: a main header that fails its checksum, with readable headers
/// after it. unrar 7.20 names it and reads on, counting an error for each
/// line it names it with, and `p` never prints the count.
#[test]
fn a_damaged_main_header_that_readable_headers_follow() {
    let dir = scratch::case("unrars-damaged-main-read-on");
    let one = |version| {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        builder.to_bytes().unwrap()
    };
    let rar5 = one(ArchiveVersion::Rar50);
    // The CRC, and the flags byte claiming an extra area it hasn't got.
    for (name, at, bit) in [("crc5.rar", 8, 1), ("flags5.rar", 14, 1)] {
        let mut bytes = rar5.clone();
        bytes[at] ^= bit;
        fs::write(dir.join(name), bytes).unwrap();
        let named = format!("{CORRUPT_HEADER}\n{MAIN_CORRUPT}\n");
        let output = unrars(&dir, &["l", "-idc", name]);
        assert_eq!(output.status.code(), Some(3), "{name}");
        assert_eq!(stderr(&output), named, "{name}");
        assert!(stdout(&output).contains(" a.txt\n"), "{name}");
        for command in ["t", "x"] {
            let output = unrars(&dir, &[command, "-idc", "-o+", name, "out/"]);
            assert_eq!(output.status.code(), Some(3), "{command} {name}");
            assert_eq!(stderr(&output), named, "{command} {name}");
            let text = stdout(&output);
            assert!(text.contains("a.txt "), "{command} {name}: {text}");
            assert!(
                text.ends_with("\nTotal errors: 2\n"),
                "{command} {name}: {text}"
            );
        }
        assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");
        fs::remove_dir_all(dir.join("out")).unwrap();
        let output = unrars(&dir, &["p", name]);
        assert_eq!(output.status.code(), Some(3), "{name}");
        assert_eq!(output.stdout, b"hello\n", "{name}");
    }

    let mut rar4 = one(ArchiveVersion::Rar29);
    rar4[7] ^= 1;
    fs::write(dir.join("crc4.rar"), rar4).unwrap();
    let output = unrars(&dir, &["p", "crc4.rar"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(output.stdout, b"hello\n");
    assert_eq!(stderr(&output), format!("{MAIN_CORRUPT}\n"));
    let output = unrars(&dir, &["t", "-idc", "crc4.rar"]);
    assert!(stdout(&output).ends_with("\nTotal errors: 1\n"));
}

/// Issue #1030: unrar 7.20 reads past a RAR 1.3 main header whose size is
/// under 7, from 7 bytes in, and lists, tests and extracts the members after
/// it. It shows a DOS time of 0 as 1979-11-30 00:00, RAR 1.3's checksum as
/// `????????`, and its format as `RAR 5.0(v13)`.
#[test]
fn rar13_members_after_a_short_main_header_and_dos_time_zero() {
    let dir = scratch::case("unrars-rar13-short-main");
    let one = |time| {
        let mut builder = Builder::new(ArchiveVersion::Rar14).store(true);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), time, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();
        let size = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
        bytes[size..].to_vec()
    };
    let member = one(Some(rars::Timestamp::from_unix_seconds(1_600_000_000)));
    let short = [&b"RE~^\x03\x00\x0a"[..], &member].concat();
    fs::write(dir.join("short.rar"), short).unwrap();
    let output = unrars(&dir, &["l", "-idc", "short.rar"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr(&output), format!("{MAIN_CORRUPT}\n"));
    let text = stdout(&output);
    // The flags it ignores don't make it solid or locked.
    assert!(text.contains("\nDetails: RAR 1.4\n"), "{text}");
    assert!(text.contains(" a.txt\n"), "{text}");
    let output = unrars(&dir, &["x", "-idc", "short.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stderr(&output), format!("{MAIN_CORRUPT}\n"));
    assert!(stdout(&output).ends_with("All OK\n"), "{}", stdout(&output));
    assert_eq!(fs::read(dir.join("out/a.txt")).unwrap(), b"hello\n");

    let zero = [&b"RE~^\x07\x00\x00"[..], &one(None)].concat();
    fs::write(dir.join("zero.rar"), zero).unwrap();
    let output = unrars(&dir, &["v", "-idc", "zero.rar"]);
    let text = stdout(&output);
    assert!(
        text.contains("  1979-11-30 00:00  ????????  a.txt\n"),
        "{text}"
    );
    let output = unrars(&dir, &["lt", "-idc", "zero.rar"]);
    let text = stdout(&output);
    assert!(
        text.contains("\n       mtime: 1979-11-30 00:00:00,000000000\n"),
        "{text}"
    );
    assert!(
        text.contains("\n Compression: RAR 5.0(v13) -m0 -md=64k\n"),
        "{text}"
    );
}

/// unrar 7.23 names a RAR 7 coded file `RAR 5.0(v70)`, and a RAR5-compat
/// one, a version 1 header over RAR 5 coded data, `RAR 5.0(v50)`.
#[test]
fn lt_names_the_coding_of_rar5_compat_and_rar7_files() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures/rar50");
    let output = unrars(&fixture, &["lt", "-idc", "rar723_rar5_compat_solid.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with(" Compression: "))
        .collect();
    assert_eq!(
        lines,
        [
            " Compression: RAR 5.0(v50) -m1 -md=4224m",
            " Compression: RAR 5.0(v50) -m1 -md=4224m",
            " Compression: RAR 5.0(v70) -m1 -md=4224m",
        ],
        "{text}"
    );

    let output = unrars(&fixture, &["t", "-idc", "rar723_rar5_compat_solid.rar"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("All OK\n"), "{}", stdout(&output));
}

/// Issue #1040: unrar 7.20 prints a `Creating` line for each directory `x`
/// makes, outermost first and before the line of the member it makes it
/// for: the destination, and parents no directory member names. It prints
/// none for a directory that was there, a directory member's own included.
#[test]
fn directories_x_makes_are_named_as_it_makes_them() {
    let dir = scratch::case("unrars-creating");
    let time = Some(rars::Timestamp::from_unix_seconds(1_600_000_000));
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let separator = if version == ArchiveVersion::Rar50 {
            "/"
        } else {
            "\\"
        };
        let mut builder = Builder::new(version).store(true);
        for (name, directory) in [
            ("a/b/f.txt", false),
            ("a/c/g.txt", false),
            ("a/b/h.txt", false),
            ("d/f.txt", false),
            ("d", true),
            ("e", true),
        ] {
            let name = name.replace('/', separator).into_bytes();
            match directory {
                true => builder.add_directory(name, time, None),
                false => builder.add_bytes(name, b"hello\n".to_vec(), time, None),
            }
            .unwrap();
        }
        let archive = format!("{version:?}.rar");
        builder.write_to_path(&dir.join(&archive), None).unwrap();
        // The lines `x` prints for members and directories, each as its
        // verb and path.
        let lines = |args: &[&str]| {
            let output = unrars(&dir, args);
            assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
            stdout(&output)
                .lines()
                .filter(|line| line.starts_with("Creating ") || line.starts_with("Extracting  "))
                .map(|line| {
                    let words: Vec<&str> = line.split_whitespace().take(2).collect();
                    words.join(" ").replace('\\', "/")
                })
                .collect::<Vec<_>>()
        };

        let new = format!("new-{version:?}");
        let target = format!("{new}/sub/");
        assert_eq!(
            lines(&["x", "-idc", &archive, &target]),
            [
                format!("Creating {new}"),
                format!("Creating {new}/sub"),
                format!("Creating {new}/sub/a"),
                format!("Creating {new}/sub/a/b"),
                format!("Extracting {new}/sub/a/b/f.txt"),
                format!("Creating {new}/sub/a/c"),
                format!("Extracting {new}/sub/a/c/g.txt"),
                format!("Extracting {new}/sub/a/b/h.txt"),
                format!("Creating {new}/sub/d"),
                format!("Extracting {new}/sub/d/f.txt"),
                format!("Creating {new}/sub/e"),
            ],
            "{version:?}"
        );

        let old = format!("old-{version:?}");
        fs::create_dir_all(dir.join(&old).join("a/b")).unwrap();
        fs::create_dir_all(dir.join(&old).join("e")).unwrap();
        assert_eq!(
            lines(&["x", "-idc", &archive, &format!("{old}/")]),
            [
                format!("Extracting {old}/a/b/f.txt"),
                format!("Creating {old}/a/c"),
                format!("Extracting {old}/a/c/g.txt"),
                format!("Extracting {old}/a/b/h.txt"),
                format!("Creating {old}/d"),
                format!("Extracting {old}/d/f.txt"),
            ],
            "{version:?}"
        );

        // In place, opening a member makes its directories, so they are
        // looked for before.
        let kept = format!("kept-{version:?}");
        let made = lines(&["x", "-idc", "-kb", &archive, &format!("{kept}/")]);
        assert_eq!(
            made[..3],
            [
                format!("Creating {kept}"),
                format!("Creating {kept}/a"),
                format!("Creating {kept}/a/b"),
            ]
        );

        let flat = format!("flat-{version:?}");
        assert_eq!(
            lines(&["e", "-idc", "-o+", &archive, &format!("{flat}/")]),
            [
                format!("Creating {flat}"),
                format!("Extracting {flat}/f.txt"),
                format!("Extracting {flat}/g.txt"),
                format!("Extracting {flat}/h.txt"),
                format!("Extracting {flat}/f.txt"),
            ],
            "{version:?}"
        );
        assert!(lines(&["x", "-inul", "-o+", &archive, &format!("{flat}/")]).is_empty());
    }
}

/// Issue #1040: in a RAR 1.5-4 technical listing unrar 7.20 calls host 0
/// `DOS` and host 6 `WinCE`.
#[test]
fn rar4_hosts_are_named_as_unrar_names_them() {
    let dir = scratch::case("unrars-host-names");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let u16_at =
        |bytes: &[u8], at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    // Past the signature and any header before the file's.
    let mut at = 7;
    while bytes[at + 2] != 0x74 {
        let data = match u16_at(&bytes, at + 3) & 0x8000 {
            0 => 0,
            _ => u32::from_le_bytes(bytes[at + 7..at + 11].try_into().unwrap()) as usize,
        };
        at += u16_at(&bytes, at + 5) + data;
    }
    let size = u16_at(&bytes, at + 5);
    for (host, name) in [(0, "DOS"), (6, "WinCE")] {
        bytes[at + 15] = host;
        let crc = rars::crc32::crc32(&bytes[at + 2..at + size]) as u16;
        bytes[at..at + 2].copy_from_slice(&crc.to_le_bytes());
        let archive = format!("host{host}.rar");
        fs::write(dir.join(&archive), &bytes).unwrap();
        let output = unrars(&dir, &["lt", "-idc", &archive]);
        let text = stdout(&output);
        assert!(
            text.contains(&format!("\n     Host OS: {name}\n")),
            "{text}"
        );
    }
}

/// Issue #1039: unrar 7.20 writes a RAR 5 name marked with U+FFFE as its
/// bytes whatever the host, and shows the part of the name it keeps as
/// stored, mark and all. A Windows host's backslash becomes `_`.
// macOS refuses file names that aren't UTF-8.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn marked_rar5_names_are_written_as_bytes_for_any_host() {
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch::case("unrars-marked-rar5");
    let name = rars::filename::encode_rar50(b"d\x90/x\\y\x92.txt").into_owned();
    for (mode, written, backslash) in [
        (None, &b"x_y\x92.txt"[..], "_"),
        (Some(0o644), b"x\\y\x92.txt", "\\"),
    ] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(name.clone(), b"hello\n".to_vec(), None, mode)
            .unwrap();
        let archive = format!("{mode:?}.rar");
        builder.write_to_path(&dir.join(&archive), None).unwrap();

        let output = unrars(&dir, &["x", "-idc", &archive, "out/"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = stdout(&output);
        let line = format!("\nExtracting  out/\u{fffe}d\u{e090}/x{backslash}y\u{e092}.txt ");
        assert!(text.contains(&line), "{text}");
        let path = dir.join("out").join(OsStr::from_bytes(b"d\x90"));
        assert_eq!(
            fs::read(path.join(OsStr::from_bytes(written))).unwrap(),
            b"hello\n"
        );
        fs::remove_dir_all(dir.join("out")).unwrap();

        // `e` leaves out the directory that has the mark.
        let output = unrars(&dir, &["e", "-idc", &archive, "flat/"]);
        let text = stdout(&output);
        let line = format!("\nExtracting  flat/x{backslash}y\u{e092}.txt ");
        assert!(text.contains(&line), "{text}");
        fs::remove_dir_all(dir.join("flat")).unwrap();
    }
}

/// A directory shows the CRC32 its header stores, as a file does: always
/// from RAR 1.5 on, where `Builder` stores 0. RAR 1.3 stores none.
#[test]
fn directories_show_the_crc_their_header_stores() {
    let dir = scratch::case("unrars-directory-crc");
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder.add_directory(b"d".to_vec(), None, None).unwrap();
        builder.add_directory(b"d/e".to_vec(), None, None).unwrap();
        let archive = format!("{version:?}.rar");
        builder.write_to_path(&dir.join(&archive), None).unwrap();
        let stored = version != ArchiveVersion::Rar13;

        let text = stdout(&unrars(&dir, &["lt", &archive]));
        let lines = text.matches("\n       CRC32: 00000000\n").count();
        assert_eq!(lines, if stored { 2 } else { 0 }, "{version:?}: {text}");
        let text = stdout(&unrars(&dir, &["v", &archive]));
        for name in ["d", "d/e"] {
            let shown = format!("  00000000  {name}\n");
            assert_eq!(text.contains(&shown), stored, "{version:?}: {text}");
        }
    }
}

/// A RAR 5 backslash is `_` for a Windows host and a character for any
/// other, as unrar writes it on Linux. Windows can't hold one in a name.
#[test]
fn rar5_backslashes_are_kept_for_hosts_other_than_windows() {
    let dir = scratch::case("unrars-rar5-host-backslash");
    for host in [0, 1, 2, 5, 100] {
        let archive = format!("host{host}.rar");
        rar5_by_hand_as(
            &dir.join(&archive),
            host,
            0o100644,
            &[(br"x\y.txt", b"one\n", b"", 0)],
        );
        let out = format!("out{host}/");
        let output = unrars(&dir, &["x", "-idc", &archive, &out]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let written = if host == 0 || cfg!(windows) {
            "x_y.txt"
        } else {
            r"x\y.txt"
        };
        assert_eq!(
            fs::read(dir.join(&out).join(written)).unwrap(),
            b"one\n",
            "host {host}"
        );
        if cfg!(unix) {
            let line = format!("\nExtracting  {out}{written} ");
            assert!(
                stdout(&output).contains(&line),
                "host {host}: {}",
                stdout(&output)
            );
        }
    }
}

/// `e`, `-ep` and `p` make nothing of a directory, so with only directories
/// to work on unrar has no files to extract, and makes no destination. `x`
/// and `t` are all OK.
#[test]
fn directories_alone_leave_e_no_files_to_extract() {
    let dir = scratch::case("unrars-directories-alone");
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder.add_directory(b"d".to_vec(), None, None).unwrap();
        builder.add_directory(b"d/e".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"g/a.txt".to_vec(), b"hello\n".to_vec(), None, None)
            .unwrap();
        let archive = format!("{version:?}.rar");
        builder.write_to_path(&dir.join(&archive), None).unwrap();
        let no_files = format!("\nExtracting from {archive}\n\nNo files to extract\n");
        for args in [
            &["e", "-idc", &archive, "d", "out/"][..],
            &["x", "-ep", "-idc", &archive, "d", "out/"],
            &["e", "-idc", "-x*.txt", &archive, "out/"],
        ] {
            let output = unrars(&dir, args);
            assert_eq!(output.status.code(), Some(10), "{version:?} {args:?}");
            assert_eq!(stdout(&output), no_files, "{version:?} {args:?}");
            assert_eq!(stderr(&output), "", "{version:?} {args:?}");
            assert!(!dir.join("out").exists(), "{version:?} {args:?}");
        }
        for args in [
            &["e", "-idq", &archive, "d"][..],
            &["e", "-inul", &archive, "d"],
            &["p", &archive, "d"],
            &["p", "-inul", &archive, "d"],
        ] {
            let output = unrars(&dir, args);
            assert_eq!(output.status.code(), Some(10), "{version:?} {args:?}");
            assert_eq!(output.stdout, b"", "{version:?} {args:?}");
            assert_eq!(stderr(&output), "", "{version:?} {args:?}");
        }
        for args in [
            &["x", "-idc", &archive, "d", "out/"][..],
            &["t", "-idc", &archive, "d"],
        ] {
            let output = unrars(&dir, args);
            assert_eq!(output.status.code(), Some(0), "{version:?} {args:?}");
            assert!(
                stdout(&output).ends_with("\nAll OK\n"),
                "{version:?} {args:?}"
            );
        }
        assert!(dir.join("out/d/e").is_dir(), "{version:?}");
        fs::remove_dir_all(dir.join("out")).unwrap();
    }
}

/// RAR 5 keeps a backslash as part of a name. unrar shows it, and matches
/// masks against it, as `_` for a Windows host and as itself for any other,
/// where a mask with no wildcards still takes it to end a directory.
#[test]
fn rar5_backslashes_show_and_match_as_unrar_does() {
    let dir = scratch::case("unrars-rar5-backslashes");
    for (mode, archive, backslash) in [(None, "windows.rar", "_"), (Some(0o644), "unix.rar", "\\")]
    {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(br"x\y.txt".to_vec(), b"one\n".to_vec(), None, mode)
            .unwrap();
        builder
            .add_directory(br"d\e".to_vec(), None, mode.map(|_| 0o755))
            .unwrap();
        builder
            .add_bytes(br"d\e/f.txt".to_vec(), b"two\n".to_vec(), None, mode)
            .unwrap();
        builder.write_to_path(&dir.join(archive), None).unwrap();
        let name = |name: &str| name.replace('\\', backslash);

        let listed = unrars(&dir, &["lb", archive]);
        assert_eq!(stdout(&listed), name("x\\y.txt\nd\\e\nd\\e/f.txt\n"));
        for command in ["l", "v"] {
            let text = stdout(&unrars(&dir, &[command, archive]));
            for member in [r"x\y.txt", r"d\e", r"d\e/f.txt"] {
                assert!(
                    text.contains(&format!("  {}\n", name(member))),
                    "{command} {archive}: {text}"
                );
            }
        }
        let text = stdout(&unrars(&dir, &["lt", archive]));
        assert!(
            text.contains(&format!("        Name: {}\n", name(r"d\e/f.txt"))),
            "{archive}: {text}"
        );

        let tested = unrars(&dir, &["t", "-idc", archive]);
        assert_eq!(tested.status.code(), Some(0), "{}", stderr(&tested));
        let text = stdout(&tested);
        assert!(
            text.contains(&format!("\nTesting     {:<57} OK\n", name(r"d\e"))),
            "{archive}: {text}"
        );
        for member in [r"x\y.txt", r"d\e/f.txt"] {
            let start = format!("\nTesting     {} ", name(member));
            assert!(text.contains(&start), "{archive}: {text}");
        }

        // What each mask selects from the Unix and Windows host archives.
        // On Windows, a backslash in a mask is a separator.
        for (mask, unix, windows) in [
            ("x", "x\\y.txt\n", ""),
            ("x*", "x\\y.txt\n", "x_y.txt\n"),
            ("y*", "", ""),
            ("x_y.txt", "", "x_y.txt\n"),
            ("d/e", "", ""),
            ("d", "d\\e\nd\\e/f.txt\n", ""),
            (r"x\*", "x\\y.txt\n", ""),
            (r"d\e", "d\\e\nd\\e/f.txt\n", ""),
        ] {
            if cfg!(windows) && mask.contains('\\') {
                continue;
            }
            let selected = if backslash == "_" { windows } else { unix };
            let output = unrars(&dir, &["lb", archive, mask]);
            assert_eq!(stdout(&output), selected, "{archive} {mask}");
        }
        let output = unrars(&dir, &["t", "-idc", archive, "d"]);
        let code = if backslash == "_" { 10 } else { 0 };
        assert_eq!(output.status.code(), Some(code), "{archive}");
    }

    // A link's target shows as stored, whatever the host.
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(br"ln\k".to_vec(), br"t\u.txt".to_vec(), false, None, None)
        .unwrap();
    builder.write_to_path(&dir.join("link.rar"), None).unwrap();
    let text = stdout(&unrars(&dir, &["lt", "link.rar"]));
    assert!(
        text.contains(
            "        Name: ln\\k\n        Type: Unix symbolic link\n      Target: t\\u.txt\n"
        ),
        "{text}"
    );
}

/// Issue #1053: RAR 3.x keeps a DOS time's odd second, and ctime and atime
/// with their fractions, in the extended time record. unrar 7.20 shows all
/// three in `lt`.
#[test]
fn rar3_extended_times_are_listed_as_unrar_lists_them() {
    let dir = scratch::case("unrars-rar3-extended-times");
    let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
    builder
        .add_bytes(b"a.txt".to_vec(), b"hello\n".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    let u16_at =
        |bytes: &[u8], at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let mut at = 7;
    while bytes[at + 2] != 0x74 {
        let data = match u16_at(&bytes, at + 3) & 0x8000 {
            0 => 0,
            _ => u32::from_le_bytes(bytes[at + 7..at + 11].try_into().unwrap()) as usize,
        };
        at += u16_at(&bytes, at + 5) + data;
    }
    assert_eq!(u16_at(&bytes, at + 3) & 0x1000, 0);
    let end = at + u16_at(&bytes, at + 5);
    // 2026-12-04 00:24:34 as DOS fields.
    bytes[at + 20..at + 24].copy_from_slice(&0x5d84_0311u32.to_le_bytes());
    // mtime: an odd second. ctime: 01:21:20, an odd second and three
    // fraction bytes. atime: 01:21:20 and one fraction byte.
    let record = [
        0x90, 0xcf, 0xaa, 0x0a, 0x84, 0x5d, 4, 5, 6, 0xaa, 0x0a, 0x84, 0x5d, 7,
    ];
    bytes.splice(end..end, record);
    let flags = (u16_at(&bytes, at + 3) | 0x1000) as u16;
    bytes[at + 3..at + 5].copy_from_slice(&flags.to_le_bytes());
    let size = (end - at + record.len()) as u16;
    bytes[at + 5..at + 7].copy_from_slice(&size.to_le_bytes());
    let crc = rars::crc32::crc32(&bytes[at + 2..at + usize::from(size)]) as u16;
    bytes[at..at + 2].copy_from_slice(&crc.to_le_bytes());
    fs::write(dir.join("times.rar"), &bytes).unwrap();

    let text = stdout(&unrars(&dir, &["lt", "-idc", "times.rar"]));
    let lines = "       mtime: 2026-12-04 00:24:35,000000000\n       \
                 ctime: 2026-12-04 01:21:21,039450000\n       \
                 atime: 2026-12-04 01:21:20,045875200\n";
    assert!(text.contains(lines), "{text}");
    let text = stdout(&unrars(&dir, &["l", "-idc", "times.rar"]));
    assert!(text.contains("  2026-12-04 00:24  a.txt\n"), "{text}");
}

#[test]
fn times_before_1970_and_after_2106_are_listed_and_restored() {
    let dir = scratch::case("unrars-wide-times");
    let times = [("a.txt", -301_233_600), ("b.txt", 7_272_417_600)];
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for (name, seconds) in times {
        let time = Some(rars::Timestamp::from_unix_seconds(seconds));
        builder
            .add_bytes(name.into(), b"hello\n".to_vec(), time, None)
            .unwrap();
    }
    fs::write(dir.join("wide.rar"), builder.to_bytes().unwrap()).unwrap();

    // Noon in the middle of June, so the zone moves neither the month nor the ten days.
    for command in ["l", "v"] {
        let text = stdout(&unrars(&dir, &[command, "-idc", "wide.rar"]));
        assert!(text.contains("  1960-06-1"), "{text}");
        assert!(text.contains("  2200-06-1"), "{text}");
    }
    let text = stdout(&unrars(&dir, &["lt", "-idc", "wide.rar"]));
    assert!(text.contains(" mtime: 1960-06-1"), "{text}");
    assert!(text.contains(" mtime: 2200-06-1"), "{text}");

    let output = unrars(&dir, &["x", "-idc", "wide.rar", "out/"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    for (name, seconds) in times {
        let modified = fs::metadata(dir.join("out").join(name))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            rars::Timestamp::try_from(modified).unwrap(),
            rars::Timestamp::from_unix_seconds(seconds),
            "{name}"
        );
    }
}
