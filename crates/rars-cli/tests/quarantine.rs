//! On macOS the Mark of the Web is the `com.apple.quarantine` attribute: the
//! library carries it onto extracted files and directories by default, as the
//! system's own extractors do, and the command-line tools when asked.
#![cfg(target_os = "macos")]

#[path = "support/process.rs"]
mod process;
#[path = "support/scratch.rs"]
mod scratch;

use process::run;
use rars::{
    Archive, ArchiveReader, ArchiveVersion, Builder, ExtractDirOptions, ExtractOptions,
    MarkOfTheWeb,
};
use std::fs;
use std::path::Path;
use std::process::Command;

const QUARANTINE: &str = "0083;65a1b2c3;Safari;11111111-2222-3333-4444-555555555555";

fn quarantine(path: &Path) -> Option<String> {
    let output = Command::new("xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(path)
        .output()
        .unwrap();
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// A downloaded archive holding an app bundle and a note; `corrupt` damages
/// the note, so a run fails after the bundle.
fn downloaded(root: &Path, corrupt: bool) -> std::path::PathBuf {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for directory in ["Tool.app", "Tool.app/Contents", "Tool.app/Contents/MacOS"] {
        builder
            .add_directory(directory.as_bytes().to_vec(), None, None)
            .unwrap();
    }
    builder
        .add_bytes(
            b"Tool.app/Contents/MacOS/tool".to_vec(),
            b"#!/bin/sh\n".to_vec(),
            None,
            None,
        )
        .unwrap();
    builder
        .add_bytes(b"notes.txt".to_vec(), b"damaged below".to_vec(), None, None)
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    if corrupt {
        let at = bytes
            .windows(b"damaged below".len())
            .position(|window| window == b"damaged below")
            .unwrap();
        bytes[at] ^= 0xff;
    }
    let path = root.join("downloaded.rar");
    fs::write(&path, bytes).unwrap();
    let set = Command::new("xattr")
        .args(["-w", "com.apple.quarantine", QUARANTINE])
        .arg(&path)
        .status()
        .unwrap();
    assert!(set.success());
    path
}

#[test]
fn the_library_quarantines_files_and_directories_by_default() {
    let root = scratch::case("quarantine-library");
    let archive = ArchiveReader::read_path(downloaded(&root, false)).unwrap();
    archive
        .extract_to_dir(root.join("out"), &ExtractDirOptions::default())
        .unwrap();
    for item in [
        "Tool.app",
        "Tool.app/Contents/MacOS",
        "Tool.app/Contents/MacOS/tool",
        "notes.txt",
    ] {
        assert_eq!(
            quarantine(&root.join("out").join(item)).as_deref(),
            Some(QUARANTINE),
            "{item}"
        );
    }
    archive
        .extract_to_dir(
            root.join("off"),
            &ExtractDirOptions::new().with_motw(MarkOfTheWeb::Off),
        )
        .unwrap();
    assert_eq!(
        quarantine(&root.join("off/Tool.app/Contents/MacOS/tool")),
        None
    );
    assert_eq!(quarantine(&root.join("off/Tool.app")), None);
}

#[test]
fn an_archive_marks_what_it_extracts_as_asked() {
    let root = scratch::case("quarantine-archive");
    let archive = Archive::open(downloaded(&root, false)).unwrap();
    for (out, options, mark) in [
        ("marked", ExtractOptions::new(), Some(QUARANTINE)),
        (
            "off",
            ExtractOptions::new().mark_of_the_web(MarkOfTheWeb::Off),
            None,
        ),
    ] {
        archive
            .extract_all_with_options(root.join(out), options)
            .unwrap();
        assert_eq!(
            quarantine(&root.join(out).join("notes.txt")).as_deref(),
            mark
        );
    }
}

#[test]
fn what_a_failed_run_keeps_is_quarantined() {
    let root = scratch::case("quarantine-failed-run");
    ArchiveReader::read_path(downloaded(&root, true))
        .unwrap()
        .extract_to_dir(root.join("out"), &ExtractDirOptions::default())
        .unwrap_err();
    assert_eq!(
        quarantine(&root.join("out/Tool.app/Contents/MacOS/tool")).as_deref(),
        Some(QUARANTINE)
    );
    assert!(!root.join("out/notes.txt").exists());
}

#[test]
fn the_command_line_tools_quarantine_only_when_asked() {
    let root = scratch::case("quarantine-cli");
    downloaded(&root, false);
    let rars_x = |out: &str, extra: &[&str]| {
        run(Command::new(env!("CARGO_BIN_EXE_rars"))
            .current_dir(&root)
            .arg("x")
            .args(extra)
            .args(["downloaded.rar", out]));
    };
    let unrars = |args: &[&str]| {
        run(Command::new(env!("CARGO_BIN_EXE_unrars"))
            .current_dir(&root)
            .args(args));
    };
    rars_x("plain", &[]);
    rars_x("asked", &["--mark-of-the-web=zone"]);
    unrars(&["x", "-idq", "downloaded.rar", "unrars-plain/"]);
    unrars(&["x", "-idq", "-om", "downloaded.rar", "unrars-asked/"]);
    for out in ["plain", "unrars-plain"] {
        assert_eq!(quarantine(&root.join(out).join("notes.txt")), None, "{out}");
    }
    for out in ["asked", "unrars-asked"] {
        for item in ["notes.txt", "Tool.app"] {
            assert_eq!(
                quarantine(&root.join(out).join(item)).as_deref(),
                Some(QUARANTINE),
                "{out}/{item}"
            );
        }
    }
}
