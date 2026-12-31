#[path = "support/process.rs"]
mod process;
#[path = "support/scratch.rs"]
mod scratch;

use process::succeeded;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn rars() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rars"))
}

fn names(archive: &Path) -> Vec<String> {
    let mut names: Vec<_> = rars::ArchiveReader::read_path(archive)
        .unwrap()
        .members()
        .map(|member| String::from_utf8(member.meta.name.clone()).unwrap())
        .collect();
    names.sort();
    names
}

/// Three files, one of them in a subdirectory, under `root/src`.
fn inputs(root: &Path) {
    let src = root.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("one.txt"), b"one").unwrap();
    fs::write(src.join("two.txt"), b"two").unwrap();
    fs::write(src.join("sub/three.txt"), b"three").unwrap();
}

#[test]
fn files_from_adds_each_listed_path_beside_command_line_inputs() {
    let root = scratch::case("add-files-from");
    inputs(&root);
    // CRLF, a blank line, and a directory followed by what is in it: the list
    // reads the way a file manager on either platform writes it.
    fs::write(
        root.join("list"),
        b"one.txt\r\n\r\nsub\r\nsub/three.txt\r\n",
    )
    .unwrap();
    succeeded(
        rars()
            .current_dir(root.join("src"))
            .args(["a", "--files-from", "../list", "../out.rar", "two.txt"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        names(&root.join("out.rar")),
        ["one.txt", "sub", "sub/three.txt", "two.txt"]
    );
}

#[test]
fn files_from_reads_the_list_from_stdin() {
    let root = scratch::case("add-files-from-stdin");
    inputs(&root);
    let mut child = rars()
        .current_dir(root.join("src"))
        .args(["a", "-T", "-", "../out.rar"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"one.txt\nsub/three.txt\n")
        .unwrap();
    succeeded(child.wait_with_output().unwrap());
    assert_eq!(names(&root.join("out.rar")), ["one.txt", "sub/three.txt"]);
}

#[test]
fn files_from_and_a_password_cannot_both_read_stdin() {
    let root = scratch::case("add-files-from-stdin-twice");
    for command in ["add", "delete"] {
        for flag in ["--password-file", "--password"] {
            let output = rars()
                .args([command, "-T", "-", flag, "-"])
                .arg(root.join("out.rar"))
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{command}: {stderr}");
            assert!(
                stderr.contains(&format!("--files-from and {flag} cannot both read stdin")),
                "{command}: {stderr}"
            );
            assert!(!root.join("out.rar").exists());
        }
    }
}

#[test]
fn archive_prefix_puts_every_input_under_the_directory() {
    let root = scratch::case("add-archive-prefix");
    inputs(&root);
    succeeded(
        rars()
            .current_dir(root.join("src"))
            .args([
                "a",
                "--archive-prefix",
                "Some/Dir/",
                "../out.rar",
                "one.txt",
                "sub",
            ])
            .arg(root.join("src/two.txt"))
            .output()
            .unwrap(),
    );
    // Like rar -ap, the prefix directories themselves get no entries.
    assert_eq!(
        names(&root.join("out.rar")),
        [
            "Some/Dir/one.txt",
            "Some/Dir/sub",
            "Some/Dir/sub/three.txt",
            "Some/Dir/two.txt"
        ]
    );
    for prefix in ["../escape", "/abs"] {
        let output = rars()
            .current_dir(root.join("src"))
            .args(["a", "--archive-prefix", prefix, "../bad.rar", "one.txt"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{prefix}");
        assert!(!root.join("bad.rar").exists());
    }
}

fn extracted(archive: &Path, password: Option<&str>) -> Vec<(String, Vec<u8>)> {
    let out = archive.with_extension("out");
    let _ = fs::remove_dir_all(&out);
    let mut command = rars();
    command.arg("x");
    if let Some(password) = password {
        command.args(["--password", password]);
    }
    succeeded(command.arg(archive).arg(&out).output().unwrap());
    let mut files = Vec::new();
    for name in names(archive) {
        let path = out.join(&name);
        if path.is_file() {
            files.push((name, fs::read(path).unwrap()));
        }
    }
    fs::remove_dir_all(&out).unwrap();
    files
}

fn file(name: &str, data: &[u8]) -> (String, Vec<u8>) {
    (name.to_owned(), data.to_vec())
}

#[test]
fn adding_to_an_archive_keeps_its_members_and_replaces_same_named_ones() {
    for format in ["rar50", "rar29", "rar20", "rar15"] {
        let root = scratch::case(&format!("add-twice-{format}"));
        inputs(&root);
        let src = root.join("src");
        let archive = root.join("out.rar");
        succeeded(
            rars()
                .current_dir(&src)
                .args(["a", "--format", format])
                .arg(&archive)
                .args(["one.txt", "two.txt"])
                .output()
                .unwrap(),
        );
        fs::write(src.join("two.txt"), b"two, again").unwrap();
        let output = succeeded(
            rars()
                .current_dir(&src)
                .arg("a")
                .arg(&archive)
                .args(["two.txt", "sub"])
                .output()
                .unwrap(),
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("updated"),
            "{format}"
        );
        assert_eq!(
            rars::ArchiveReader::read_path(&archive)
                .unwrap()
                .members()
                .count(),
            4,
            "{format}: a replaced member is not kept beside its replacement"
        );
        assert_eq!(
            extracted(&archive, None),
            [
                file("one.txt", b"one"),
                file("sub/three.txt", b"three"),
                file("two.txt", b"two, again"),
            ],
            "{format}"
        );
        // No copy is left beside the archive.
        let mut left: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["out.rar", "src"], "{format}");
    }
}

#[test]
fn adding_to_an_encrypted_archive_needs_its_password() {
    let root = scratch::case("add-encrypted");
    inputs(&root);
    let src = root.join("src");
    let archive = root.join("out.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--password", "secret"])
            .arg(&archive)
            .arg("one.txt")
            .output()
            .unwrap(),
    );
    let before = fs::read(&archive).unwrap();
    let output = rars()
        .current_dir(&src)
        .arg("a")
        .arg(&archive)
        .arg("two.txt")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(fs::read(&archive).unwrap(), before);
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--password", "secret"])
            .arg(&archive)
            .arg("two.txt")
            .output()
            .unwrap(),
    );
    assert_eq!(
        extracted(&archive, Some("secret")),
        [file("one.txt", b"one"), file("two.txt", b"two")]
    );
}

/// An archive keeps its format, so another `--format` would be refused too.
#[test]
fn adding_suggests_no_other_format_for_an_unsupported_flag() {
    let root = scratch::case("add-unsupported");
    inputs(&root);
    let archive = root.join("out.rar");
    let add = |flags: &[&str]| {
        rars()
            .current_dir(root.join("src"))
            .arg("a")
            .args(flags)
            .arg(&archive)
            .arg("one.txt")
            .output()
            .unwrap()
    };
    succeeded(add(&["--format", "rar40"]));
    let output = add(&["--quick-open"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--quick-open is not supported by --format rar"),
        "{stderr}"
    );
    assert!(!stderr.contains("; use"), "{stderr}");
}

#[test]
fn an_archive_with_encrypted_headers_keeps_its_comment_hidden() {
    for format in ["rar29", "rar40", "rar50"] {
        let root = scratch::case(&format!("add-encrypted-comment-{format}"));
        inputs(&root);
        let archive = root.join("out.rar");
        let add = |settings: &[&str], input: &str| {
            succeeded(
                rars()
                    .current_dir(root.join("src"))
                    .args(["a", "--password", "secret"])
                    .args(settings)
                    .arg(&archive)
                    .arg(input)
                    .output()
                    .unwrap(),
            );
        };
        let check = |comment: &[u8]| {
            let bytes = fs::read(&archive).unwrap();
            assert!(!bytes.windows(comment.len()).any(|part| part == comment));
            assert!(rars::ArchiveReader::read(&bytes).is_err(), "{format}");
            let options = rars::ArchiveReadOptions::with_password(b"secret");
            let read = rars::ArchiveReader::read_owned_with_options(bytes, options).unwrap();
            assert_eq!(
                read.comment(Some(b"secret")).unwrap().as_deref(),
                Some(comment),
                "{format}"
            );
        };
        let settings = [
            "--format",
            format,
            "--encrypt-headers",
            "--comment",
            "first note",
        ];
        add(&settings, "one.txt");
        check(b"first note");
        add(&[], "two.txt");
        check(b"first note");
        add(&["--comment", "second note"], "sub");
        check(b"second note");
    }
}

#[test]
fn an_archive_with_encrypted_headers_keeps_its_file_comments_hidden() {
    for format in ["rar50", "rar70"] {
        let root = scratch::case(&format!("add-encrypted-file-comment-{format}"));
        inputs(&root);
        let archive = root.join("out.rar");
        for (settings, input) in [
            (
                ["--format", format, "--encrypt-headers"].as_slice(),
                "one.txt",
            ),
            (&[], "two.txt"),
        ] {
            succeeded(
                rars()
                    .current_dir(root.join("src"))
                    .args(["a", "--password", "secret", "--file-comment", "file note"])
                    .args(settings)
                    .arg(&archive)
                    .arg(input)
                    .output()
                    .unwrap(),
            );
        }
        let bytes = fs::read(&archive).unwrap();
        assert!(!bytes.windows(9).any(|part| part == b"file note"));
        let options = rars::ArchiveReadOptions::with_password(b"secret");
        let read = rars::ArchiveReader::read_owned_with_options(bytes, options).unwrap();
        assert_eq!(
            read.member_comments(Some(b"secret")).unwrap(),
            [Some(b"file note".to_vec()), Some(b"file note".to_vec())],
            "{format}"
        );
    }
}

#[test]
fn adding_gives_the_same_bytes_at_any_thread_count() {
    // A solid archive is coded again; a non-solid one keeps its packed data.
    for (case, settings) in [
        ("solid", &["--solid"][..]),
        ("non-solid", &[][..]),
        ("rar29-solid", &["--format", "rar29", "--solid"][..]),
        ("rar29", &["--format", "rar29"][..]),
        ("rar20", &["--format", "rar20"][..]),
        ("rar15", &["--format", "rar15"][..]),
        ("rar14", &["--format", "rar14"][..]),
    ] {
        let root = scratch::case(&format!("add-threads-{case}"));
        inputs(&root);
        let src = root.join("src");
        let base = root.join("base.rar");
        succeeded(
            rars()
                .current_dir(&src)
                .arg("a")
                .args(settings)
                .arg(&base)
                .args(["one.txt", "sub"])
                .output()
                .unwrap(),
        );
        let mut archives = Vec::new();
        for threads in ["1", "2", "8"] {
            let archive = root.join(format!("threads-{threads}.rar"));
            fs::copy(&base, &archive).unwrap();
            succeeded(
                rars()
                    .current_dir(&src)
                    .args(["--threads", threads, "a"])
                    .arg(&archive)
                    .arg("two.txt")
                    .output()
                    .unwrap(),
            );
            archives.push(fs::read(&archive).unwrap());
        }
        assert!(archives.windows(2).all(|pair| pair[0] == pair[1]), "{case}");
    }
}

#[test]
fn archives_that_cannot_be_carried_over_are_refused_and_left_alone() {
    let root = scratch::case("add-refused");
    inputs(&root);
    let src = root.join("src");
    let plain = root.join("plain.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .arg(&plain)
            .arg("one.txt")
            .output()
            .unwrap(),
    );
    // An executable stub in front makes it self-extracting, which a rewrite
    // would drop.
    let sfx = root.join("sfx.rar");
    let mut bytes = vec![0u8; 4096];
    bytes[..2].copy_from_slice(b"MZ");
    bytes.extend(fs::read(&plain).unwrap());
    fs::write(&sfx, &bytes).unwrap();
    let not_rar = root.join("notes.rar");
    fs::write(&not_rar, b"not an archive").unwrap();
    for (archive, code, message) in [(&sfx, 1, "SFX"), (&not_rar, 1, "notes.rar")] {
        let before = fs::read(archive).unwrap();
        let output = rars()
            .current_dir(&src)
            .arg("a")
            .arg(archive)
            .arg("two.txt")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert_eq!(&fs::read(archive).unwrap(), &before);
    }
    // Two volumes, from data that does not compress.
    let mut state = 1u32;
    let noise: Vec<u8> = (0..100_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    fs::write(src.join("noise"), noise).unwrap();
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--volume-size", "64k"])
            .arg(root.join("set.part1.rar"))
            .arg("noise")
            .output()
            .unwrap(),
    );
    let first = root.join("set.part01.rar");
    assert!(root.join("set.part02.rar").exists());
    let before = fs::read(&first).unwrap();
    let output = rars()
        .current_dir(&src)
        .arg("a")
        .arg(&first)
        .arg("two.txt")
        .output()
        .unwrap();
    assert_eq!(fs::read(&first).unwrap(), before);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("volume set"));
    // Flags that would change the archive's own settings, and a format of
    // another family.
    for flags in [
        &["--blake2sp"][..],
        &["--volume-size", "1m"],
        &["--format", "rar29"],
    ] {
        let output = rars()
            .current_dir(&src)
            .arg("a")
            .args(flags)
            .arg(&plain)
            .arg("two.txt")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags:?}");
    }
    assert_eq!(names(&plain), ["one.txt"]);
}

#[test]
fn adding_can_change_the_archives_own_settings() {
    let root = scratch::case("add-settings");
    inputs(&root);
    let src = root.join("src");
    let archive = root.join("out.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .arg(&archive)
            .arg("one.txt")
            .output()
            .unwrap(),
    );
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--comment", "a comment", "--quick-open"])
            .args(["--recovery-percent", "5"])
            .arg(&archive)
            .arg("two.txt")
            .output()
            .unwrap(),
    );
    let read = rars::ArchiveReader::read_path(&archive).unwrap();
    assert_eq!(
        read.comment(None).unwrap().as_deref(),
        Some(&b"a comment"[..])
    );
    assert!(read.has_recovery_record());
    let rars::ParsedFile::Rar50Plus(rar50) = &read else {
        unreachable!()
    };
    assert!(rar50.services().any(|service| service.name == b"QO"));
    assert!(!rar50.main.is_solid());
    // Turning it solid codes the kept members again, into one stream.
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--solid"])
            .arg(&archive)
            .arg("sub")
            .output()
            .unwrap(),
    );
    let read = rars::ArchiveReader::read_path(&archive).unwrap();
    let rars::ParsedFile::Rar50Plus(rar50) = &read else {
        unreachable!()
    };
    assert!(rar50.main.is_solid());
    assert!(read.has_recovery_record());
    assert_eq!(
        read.comment(None).unwrap().as_deref(),
        Some(&b"a comment"[..])
    );
    assert_eq!(
        extracted(&archive, None),
        [
            file("one.txt", b"one"),
            file("sub/three.txt", b"three"),
            file("two.txt", b"two"),
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_failed_add_leaves_the_archive_as_it_was() {
    use std::os::unix::fs::PermissionsExt;
    let root = scratch::case("add-fails-midway");
    inputs(&root);
    let src = root.join("src");
    let archive = root.join("out.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .arg(&archive)
            .arg("one.txt")
            .output()
            .unwrap(),
    );
    let private = src.join("private.txt");
    fs::write(&private, b"private").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o0)).unwrap();
    if fs::File::open(&private).is_ok() {
        return; // privileged runners bypass Unix file permissions
    }
    let before = fs::read(&archive).unwrap();
    let output = rars()
        .current_dir(&src)
        .arg("a")
        .arg(&archive)
        .args(["two.txt", "private.txt"])
        .output()
        .unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(&archive).unwrap(), before);
    let mut left: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["out.rar", "src"]);
}

/// A RAR 2.9 archive whose members have these stored names and no Unicode
/// field, as DOS and older Windows rar wrote names in the OEM code page.
fn oem_named_archive(path: &Path, names: &[&[u8]]) {
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar29).store(true);
    for name in names {
        builder
            .add_bytes(name.to_vec(), b"old".to_vec(), None, None)
            .unwrap();
    }
    builder.write_to_path(path, None).unwrap();
}

/// Each member's stored name and data, sorted by name.
fn stored_members(archive: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let read = rars::ArchiveReader::read_path(archive).unwrap();
    let mut members: Vec<_> = read
        .members()
        .map(|member| {
            let data = read.read_member(&member.meta.name, None).unwrap().unwrap();
            (member.meta.name, data)
        })
        .collect();
    members.sort();
    members
}

#[test]
fn adding_keeps_a_member_whose_legacy_name_is_in_a_code_page() {
    // rar 7.12 for Linux keeps both too: it compares a name without a Unicode
    // field as stored, whatever the locale.
    let root = scratch::case("add-oem-name-kept");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("café.txt"), b"new").unwrap();
    let archive = root.join("old.rar");
    oem_named_archive(&archive, &[b"caf\x82.txt"]);
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .arg(&archive)
            .arg("café.txt")
            .output()
            .unwrap(),
    );
    assert_eq!(
        stored_members(&archive),
        [
            (b"caf\x82.txt".to_vec(), b"old".to_vec()),
            ("café.txt".as_bytes().to_vec(), b"new".to_vec()),
        ]
    );
}

#[test]
fn legacy_name_encoding_replaces_a_member_whose_name_reads_the_same() {
    // rar for Windows replaces these, reading the names in the system's OEM
    // code page; the option names the code page instead. A member the code
    // page reads differently stays.
    let cases: [(&str, &[u8], &str, usize); 4] = [
        ("cp437", b"caf\x82.txt", "café.txt", 1),
        ("cp850", b"caf\x82.txt", "café.txt", 1),
        ("cp866", b"\xaf\xe0\xa8\xa2\xa5\xe2.txt", "привет.txt", 1),
        ("cp437", b"\xaf\xe0\xa8\xa2\xa5\xe2.txt", "привет.txt", 2),
    ];
    for (index, (encoding, stored, added, members)) in cases.into_iter().enumerate() {
        let root = scratch::case(&format!("add-oem-name-replaced-{index}"));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join(added), b"new").unwrap();
        let archive = root.join("old.rar");
        oem_named_archive(&archive, &[stored, b"plain.txt"]);
        succeeded(
            rars()
                .current_dir(&src)
                .args(["a", "--legacy-name-encoding", encoding])
                .arg(&archive)
                .arg(added)
                .output()
                .unwrap(),
        );
        let held = stored_members(&archive);
        assert_eq!(held.len(), members + 1, "{encoding} {added}: {held:?}");
        assert!(held.contains(&(added.as_bytes().to_vec(), b"new".to_vec())));
        assert!(held.contains(&(b"plain.txt".to_vec(), b"old".to_vec())));
    }
}

#[test]
fn adding_replaces_a_legacy_member_by_its_unicode_name() {
    // The name field WinRAR 2.90 writes for café.txt: the cp437 name, a NUL,
    // then the Unicode name. rar 7.12 for Linux replaces this member too.
    let root = scratch::case("add-oem-name-unicode");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("café.txt"), b"new").unwrap();
    let archive = root.join("old.rar");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar29).store(true);
    builder
        .add_bytes("café.txt".as_bytes().to_vec(), b"old".to_vec(), None, None)
        .unwrap();
    builder
        .set_legacy_unicode_name(
            "café.txt".as_bytes(),
            b"caf\x82.txt\0\x01\xcc\x01\xe9\x02".to_vec(),
        )
        .unwrap();
    builder.write_to_path(&archive, None).unwrap();
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .arg(&archive)
            .arg("café.txt")
            .output()
            .unwrap(),
    );
    assert_eq!(
        stored_members(&archive),
        [("café.txt".as_bytes().to_vec(), b"new".to_vec())]
    );
}
fn archive_order(archive: &Path) -> Vec<String> {
    rars::ArchiveReader::read_path(archive)
        .unwrap()
        .members()
        .map(|member| String::from_utf8(member.meta.name.clone()).unwrap())
        .collect()
}

#[test]
fn a_replacement_takes_the_place_of_the_member_it_replaces() {
    // As rar does: replacements stay where the members they replace were, and
    // only new names go at the end. A solid archive codes its members in that
    // order, so the bytes must not depend on the thread count either.
    for (case, settings) in [
        ("rar50", &[][..]),
        ("rar50-solid", &["--solid"][..]),
        ("rar29", &["--format", "rar29"][..]),
        ("rar29-solid", &["--format", "rar29", "--solid"][..]),
        ("rar20", &["--format", "rar20"][..]),
        ("rar14", &["--format", "rar14"][..]),
    ] {
        let root = scratch::case(&format!("add-in-place-{case}"));
        inputs(&root);
        let src = root.join("src");
        let base = root.join("base.rar");
        succeeded(
            rars()
                .current_dir(&src)
                .arg("a")
                .args(settings)
                .arg(&base)
                .args(["one.txt", "sub", "two.txt"])
                .output()
                .unwrap(),
        );
        assert_eq!(
            archive_order(&base),
            ["one.txt", "sub", "sub/three.txt", "two.txt"],
            "{case}"
        );
        fs::write(src.join("two.txt"), b"two, again").unwrap();
        fs::write(src.join("sub/three.txt"), b"three, again").unwrap();
        fs::write(src.join("sub/four.txt"), b"four").unwrap();
        fs::write(src.join("new.txt"), b"new").unwrap();
        let mut archives = Vec::new();
        for threads in ["1", "2", "8"] {
            let archive = root.join(format!("threads-{threads}.rar"));
            fs::copy(&base, &archive).unwrap();
            succeeded(
                rars()
                    .current_dir(&src)
                    .args(["--threads", threads, "a"])
                    .arg(&archive)
                    .args(["two.txt", "new.txt", "sub"])
                    .output()
                    .unwrap(),
            );
            archives.push(fs::read(&archive).unwrap());
        }
        assert!(archives.windows(2).all(|pair| pair[0] == pair[1]), "{case}");
        let archive = root.join("threads-1.rar");
        assert_eq!(
            archive_order(&archive),
            [
                "one.txt",
                "sub",
                "sub/three.txt",
                "two.txt",
                "new.txt",
                "sub/four.txt",
            ],
            "{case}"
        );
        assert_eq!(
            extracted(&archive, None),
            [
                file("new.txt", b"new"),
                file("one.txt", b"one"),
                file("sub/four.txt", b"four"),
                file("sub/three.txt", b"three, again"),
                file("two.txt", b"two, again"),
            ],
            "{case}"
        );
    }
}

/// Bytes no compressor shrinks, so the archive is as large as its inputs.
fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

#[test]
fn adding_to_a_legacy_archive_with_a_recovery_record_rebuilds_the_record() {
    let root = scratch::case("add-legacy-recovery");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("one.bin"), noise(120_000, 1)).unwrap();
    fs::write(src.join("two.bin"), noise(30_000, 2)).unwrap();
    let base = root.join("base.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--format", "rar30", "--recovery-percent", "5"])
            .arg(&base)
            .arg("one.bin")
            .output()
            .unwrap(),
    );
    let mut archives = Vec::new();
    for threads in ["1", "2", "8"] {
        let archive = root.join(format!("threads-{threads}.rar"));
        fs::copy(&base, &archive).unwrap();
        succeeded(
            rars()
                .current_dir(&src)
                .args(["--threads", threads, "a"])
                .arg(&archive)
                .arg("two.bin")
                .output()
                .unwrap(),
        );
        archives.push(fs::read(&archive).unwrap());
    }
    assert!(archives.windows(2).all(|pair| pair[0] == pair[1]));
    let added = &archives[0];
    let rars::ParsedFile::Rar15To40(archive) =
        rars::ArchiveReader::read_owned(added.clone()).unwrap()
    else {
        panic!("adding keeps the RAR 3 format");
    };
    assert!(archive.main.has_recovery_record());
    assert!(archive
        .new_subs()
        .any(|sub| sub.kind == rars::rar15_40::NewSubKind::RecoveryRecord));

    let damaged = root.join("damaged.rar");
    let mut bytes = added.clone();
    bytes[60_000..61_000].fill(0);
    fs::write(&damaged, bytes).unwrap();
    let fixed = root.join("fixed.rar");
    succeeded(
        rars()
            .arg("repair")
            .arg(&damaged)
            .arg(&fixed)
            .output()
            .unwrap(),
    );
    assert_eq!(&fs::read(&fixed).unwrap(), added);
    assert_eq!(
        extracted(&fixed, None),
        [
            file("one.bin", &noise(120_000, 1)),
            file("two.bin", &noise(30_000, 2)),
        ]
    );
}

#[test]
fn an_archive_with_the_longest_name_can_be_changed() {
    let root = scratch::case("add-long-name");
    inputs(&root);
    // 255 bytes is the longest name most file systems allow.
    let archive = root.join(format!("{}.rar", "n".repeat(251)));
    let change = |command: &str, file: &str| {
        succeeded(
            rars()
                .current_dir(root.join("src"))
                .arg(command)
                .arg(&archive)
                .arg(file)
                .output()
                .unwrap(),
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    };
    change("add", "one.txt");
    change("add", "two.txt");
    assert_eq!(names(&archive), ["one.txt", "two.txt"]);
    change("delete", "one.txt");
    assert_eq!(names(&archive), ["two.txt"]);
}

#[cfg(unix)]
#[test]
fn a_change_through_a_symlink_reaches_the_archive_it_leads_to() {
    let root = scratch::case("add-through-symlink");
    inputs(&root);
    let real = root.join("elsewhere/real.rar");
    fs::create_dir(root.join("elsewhere")).unwrap();
    let link = root.join("link.rar");
    std::os::unix::fs::symlink("elsewhere/real.rar", &link).unwrap();
    let change = |command: &str, archive: &Path, files: &[&str]| {
        succeeded(
            rars()
                .current_dir(root.join("src"))
                .arg(command)
                .arg(archive)
                .args(files)
                .output()
                .unwrap(),
        );
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    };
    change("add", &real, &["one.txt"]);
    change("add", &link, &["two.txt"]);
    assert_eq!(names(&real), ["one.txt", "two.txt"]);
    change("delete", &link, &["one.txt"]);
    assert_eq!(names(&real), ["two.txt"]);
    assert_eq!(fs::read_dir(root.join("elsewhere")).unwrap().count(), 1);
    change("delete", &link, &["two.txt"]);
    assert!(!real.exists());
}
