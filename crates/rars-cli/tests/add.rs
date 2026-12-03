#[path = "support/scratch.rs"]
mod scratch;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn rars() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rars"))
}

fn succeeded(output: Output) -> Output {
    assert!(
        output.status.success(),
        "rars failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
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
fn files_from_and_password_file_cannot_both_read_stdin() {
    let root = scratch::case("add-files-from-stdin-twice");
    let output = rars()
        .args(["a", "-T", "-", "--password-file", "-"])
        .arg(root.join("out.rar"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!root.join("out.rar").exists());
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
