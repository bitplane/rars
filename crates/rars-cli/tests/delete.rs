#[path = "support/process.rs"]
mod process;
#[path = "support/scratch.rs"]
mod scratch;

use process::succeeded;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn rars() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rars"))
}

/// Each member's name and data, in archive order; directories hold none.
fn members(archive: &Path, password: Option<&[u8]>) -> Vec<(String, Vec<u8>)> {
    let options = match password {
        Some(password) => rars::ReadOptions::new().password(password),
        None => rars::ReadOptions::new(),
    };
    let read = rars::Archive::open_with_options(archive, options).unwrap();
    read.members()
        .unwrap()
        .iter()
        .map(|member| {
            let data = match member.meta.has_payload() {
                true => read.read(member).unwrap(),
                false => Vec::new(),
            };
            (String::from_utf8(member.meta.name.clone()).unwrap(), data)
        })
        .collect()
}

fn member(name: &str, data: &[u8]) -> (String, Vec<u8>) {
    (name.to_owned(), data.to_vec())
}

/// `one.txt`, `two.txt` and `sub/three.txt` in `root/src`, packed into
/// `root/out.rar` with `flags`.
fn packed(root: &Path, flags: &[&str]) -> std::path::PathBuf {
    let src = root.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("one.txt"), b"one").unwrap();
    fs::write(src.join("two.txt"), b"two").unwrap();
    fs::write(src.join("sub/three.txt"), b"three").unwrap();
    let archive = root.join("out.rar");
    succeeded(
        rars()
            .current_dir(&src)
            .arg("a")
            .args(flags)
            .arg(&archive)
            .args(["one.txt", "two.txt", "sub"])
            .output()
            .unwrap(),
    );
    archive
}

fn delete(archive: &Path, args: &[&str]) -> Output {
    rars()
        .arg("d")
        .arg(archive)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn deleting_a_file_and_a_directory_with_what_is_in_it() {
    for format in ["rar50", "rar29", "rar20", "rar15"] {
        let root = scratch::case(&format!("delete-{format}"));
        let archive = packed(&root, &["--format", format]);
        let output = succeeded(
            rars()
                .arg("delete")
                .arg(&archive)
                .args(["two.txt", "./sub/"])
                .output()
                .unwrap(),
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("updated"),
            "{format}"
        );
        assert_eq!(
            members(&archive, None),
            [member("one.txt", b"one")],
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
fn a_directory_entry_can_go_and_leave_what_is_in_it() {
    let root = scratch::case("delete-inside");
    let archive = packed(&root, &[]);
    succeeded(
        rars()
            .arg("d")
            .arg(&archive)
            .arg("sub/three.txt")
            .output()
            .unwrap(),
    );
    assert_eq!(
        members(&archive, None),
        [
            member("one.txt", b"one"),
            member("two.txt", b"two"),
            member("sub", b""),
        ]
    );
}

#[test]
fn names_come_from_a_list_or_stdin() {
    let root = scratch::case("delete-files-from");
    let archive = packed(&root, &[]);
    fs::write(root.join("list"), b"one.txt\r\n\r\nsub\r\n").unwrap();
    succeeded(delete(
        &archive,
        &["-T", root.join("list").to_str().unwrap()],
    ));
    assert_eq!(members(&archive, None), [member("two.txt", b"two")]);

    let root = scratch::case("delete-files-from-stdin");
    let archive = packed(&root, &[]);
    let mut child = rars()
        .args(["d", "--files-from", "-"])
        .arg(&archive)
        .arg("two.txt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"sub/three.txt\n")
        .unwrap();
    succeeded(child.wait_with_output().unwrap());
    assert_eq!(
        members(&archive, None),
        [member("one.txt", b"one"), member("sub", b"")]
    );
}

#[test]
fn names_that_match_nothing() {
    let root = scratch::case("delete-missing");
    let archive = packed(&root, &[]);
    let before = fs::read(&archive).unwrap();
    // Nothing matched: an error, and the archive is as it was.
    let output = delete(&archive, &["three.txt", "one"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("nothing deleted"));
    assert_eq!(fs::read(&archive).unwrap(), before);
    // Names outside the archive are refused before it is read.
    for name in ["../one.txt", "/one.txt", "."] {
        assert_eq!(delete(&archive, &[name]).status.code(), Some(2), "{name}");
    }
    assert_eq!(fs::read(&archive).unwrap(), before);
    // A name that matches nothing beside one that does is passed over, as
    // rar does, with a warning.
    let output = succeeded(delete(&archive, &["one.txt", "missing"]));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no member named 'missing'"));
    assert_eq!(
        members(&archive, None),
        [
            member("two.txt", b"two"),
            member("sub", b""),
            member("sub/three.txt", b"three"),
        ]
    );
}

#[test]
fn deleting_every_member_deletes_the_archive() {
    let root = scratch::case("delete-all");
    let archive = packed(&root, &[]);
    let output = succeeded(delete(&archive, &["one.txt", "two.txt", "sub"]));
    assert!(String::from_utf8_lossy(&output.stderr).contains("deleted"));
    assert!(!archive.exists());
}

#[test]
fn a_solid_archive_is_compressed_again_and_stays_solid() {
    for format in ["rar50", "rar29"] {
        let root = scratch::case(&format!("delete-solid-{format}"));
        let archive = packed(&root, &["--solid", "--format", format]);
        succeeded(delete(&archive, &["one.txt"]));
        let read = rars::Archive::open(&archive).unwrap();
        let solid = match read.as_rar50() {
            Some(archive) => archive.main.is_solid(),
            None => read.as_rar15_40().unwrap().main.is_solid(),
        };
        assert!(solid, "{format}");
        assert_eq!(
            members(&archive, None),
            [
                member("two.txt", b"two"),
                member("sub", b""),
                member("sub/three.txt", b"three"),
            ],
            "{format}"
        );
    }
}

#[test]
fn an_archive_with_encrypted_headers_needs_its_password() {
    let root = scratch::case("delete-encrypted");
    let archive = packed(&root, &["--password", "secret", "--encrypt-headers"]);
    let before = fs::read(&archive).unwrap();
    for args in [&["two.txt"][..], &["--password", "wrong", "two.txt"]] {
        assert_eq!(delete(&archive, args).status.code(), Some(3), "{args:?}");
        assert_eq!(fs::read(&archive).unwrap(), before);
    }
    succeeded(delete(&archive, &["--password", "secret", "two.txt"]));
    let read =
        rars::Archive::open_with_options(&archive, rars::ReadOptions::new().password(b"secret"))
            .unwrap();
    assert!(read.as_rar50().unwrap().main.encrypted_headers);
    assert_eq!(
        members(&archive, Some(b"secret")),
        [
            member("one.txt", b"one"),
            member("sub", b""),
            member("sub/three.txt", b"three"),
        ]
    );
}

#[test]
fn volume_sets_are_refused_and_left_alone() {
    let root = scratch::case("delete-volumes");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    let mut state = 1u32;
    let noise: Vec<u8> = (0..100_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    fs::write(src.join("noise"), noise).unwrap();
    fs::write(src.join("small"), b"small").unwrap();
    succeeded(
        rars()
            .current_dir(&src)
            .args(["a", "--volume-size", "64k"])
            .arg(root.join("set.part1.rar"))
            .args(["small", "noise"])
            .output()
            .unwrap(),
    );
    let first = root.join("set.part1.rar");
    let before = fs::read(&first).unwrap();
    let output = delete(&first, &["small"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("volume set"));
    assert_eq!(fs::read(&first).unwrap(), before);
}

#[test]
fn legacy_name_encoding_matches_a_name_as_it_reads() {
    let root = scratch::case("delete-oem-name");
    let archive = root.join("old.rar");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar29).store(true);
    for name in [&b"caf\x82.txt"[..], b"plain.txt"] {
        builder
            .add_bytes(name.to_vec(), b"old".to_vec(), None, None)
            .unwrap();
    }
    builder.write_to_path(&archive, None).unwrap();
    // As stored, the name is not UTF-8 "café.txt".
    assert_eq!(delete(&archive, &["café.txt"]).status.code(), Some(1));
    succeeded(delete(
        &archive,
        &["--legacy-name-encoding", "cp437", "café.txt"],
    ));
    assert_eq!(members(&archive, None), [member("plain.txt", b"old")]);
}
