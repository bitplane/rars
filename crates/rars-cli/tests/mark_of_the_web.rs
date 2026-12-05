//! `unrars -om` and `rars x --mark-of-the-web`: off unless asked for, as with
//! unrar, and then the archive's `Zone.Identifier` on the files chosen.
#![cfg(windows)]

#[path = "support/scratch.rs"]
mod scratch;
use rars::{ArchiveVersion, Builder};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const ZONE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";
const DOWNLOADED: &[u8] =
    b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/downloaded.rar\r\n";

fn stream(path: &Path) -> OsString {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    stream
}

fn zone(path: &Path) -> Option<Vec<u8>> {
    fs::read(stream(path)).ok()
}

/// A downloaded archive holding `tool.exe` and `notes.txt`, or `None` when
/// the drive holds no alternate data streams.
fn downloaded(root: &Path) -> Option<()> {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    for name in ["tool.exe", "notes.txt"] {
        builder
            .add_bytes(name.as_bytes().to_vec(), b"data".to_vec(), None, None)
            .unwrap();
    }
    let path = root.join("downloaded.rar");
    fs::write(&path, builder.to_bytes().unwrap()).unwrap();
    fs::write(stream(&path), DOWNLOADED).ok()
}

fn succeeded(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn unrars(root: &Path, args: &[&str]) {
    succeeded(
        Command::new(env!("CARGO_BIN_EXE_unrars"))
            .current_dir(root)
            .args(args)
            .output()
            .unwrap(),
    );
}

fn rars_x(root: &Path, out: &str, extra: &[&str]) {
    succeeded(
        Command::new(env!("CARGO_BIN_EXE_rars"))
            .current_dir(root)
            .arg("x")
            .args(extra)
            .args(["downloaded.rar", out])
            .output()
            .unwrap(),
    );
}

#[test]
fn unrars_marks_only_when_om_asks() {
    let root = scratch::case("cli-unrars-om");
    if downloaded(&root).is_none() {
        return;
    }
    unrars(&root, &["x", "-idq", "downloaded.rar", "plain/"]);
    unrars(&root, &["x", "-idq", "-om", "downloaded.rar", "zone/"]);
    unrars(&root, &["x", "-idq", "-om1", "downloaded.rar", "all/"]);
    unrars(&root, &["x", "-idq", "-om=exe", "downloaded.rar", "exe/"]);

    assert_eq!(zone(&root.join("plain/tool.exe")), None);
    assert_eq!(zone(&root.join("zone/tool.exe")).as_deref(), Some(ZONE));
    assert_eq!(zone(&root.join("zone/notes.txt")).as_deref(), Some(ZONE));
    assert_eq!(
        zone(&root.join("all/tool.exe")).as_deref(),
        Some(DOWNLOADED)
    );
    assert_eq!(zone(&root.join("exe/tool.exe")).as_deref(), Some(ZONE));
    assert_eq!(zone(&root.join("exe/notes.txt")), None);
}

#[test]
fn rars_x_marks_only_when_asked() {
    let root = scratch::case("cli-rars-x-mark-of-the-web");
    if downloaded(&root).is_none() {
        return;
    }
    rars_x(&root, "plain", &[]);
    rars_x(&root, "zone", &["--mark-of-the-web=zone"]);
    rars_x(&root, "all", &["--mark-of-the-web=everything"]);

    assert_eq!(zone(&root.join("plain/tool.exe")), None);
    assert_eq!(zone(&root.join("zone/tool.exe")).as_deref(), Some(ZONE));
    assert_eq!(
        zone(&root.join("all/tool.exe")).as_deref(),
        Some(DOWNLOADED)
    );
}
