//! What a command leaves behind when a signal stops it.
#![cfg(unix)]

#[path = "support/process.rs"]
mod process;
#[path = "support/scratch.rs"]
mod scratch;

use process::run;
use std::fs;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const RARS: &str = env!("CARGO_BIN_EXE_rars");
const UNRARS: &str = env!("CARGO_BIN_EXE_unrars");
const INT: i32 = 2;
const TERM: i32 = 15;
/// What `text` holds: enough to take a while to pack and unpack.
const TEXT: usize = 24 << 20;

/// SIGTERM, and SIGINT unless these tests run with it ignored, as a job a
/// shell script starts in the background does: then so do the commands.
fn signals() -> Vec<i32> {
    let interrupted = Command::new("sh")
        .args(["-c", "kill -INT $$"])
        .status()
        .unwrap();
    if interrupted.signal() == Some(INT) {
        vec![INT, TERM]
    } else {
        vec![TERM]
    }
}

fn send(child: &Child, signal: i32) {
    // Fails once the process has ended, which the callers find out.
    let _ = Command::new("kill")
        .args([format!("-{signal}"), child.id().to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
}

fn wait(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("still running long after the signal");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Every file under `dir` and its size, by path relative to it.
fn files(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut found = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(next) = dirs.pop() {
        // What a running command removes can go at any point of this.
        for entry in fs::read_dir(&next).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                dirs.push(entry.path());
            } else {
                let path = entry.path().strip_prefix(dir).unwrap().to_path_buf();
                found.push((path, metadata.len()));
            }
        }
    }
    found
}

fn staging(dir: &Path) -> Vec<PathBuf> {
    let hidden = |path: &PathBuf| {
        path.file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(".rars-"))
    };
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).filter(hidden).collect()
}

/// Words in no order, which pack to about a third.
fn text(len: usize) -> Vec<u8> {
    let mut state = 1u32;
    let mut text = Vec::with_capacity(len + 16);
    while text.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        text.extend_from_slice(format!("{:x} ", (state >> 16) * 0x9e37).as_bytes());
    }
    text.truncate(len);
    text
}

/// Runs a command in a directory of its own that holds `inputs`, sends
/// `signal` once it has written part of its output there, and returns the
/// files then in it. One that finishes first is run again.
fn interrupted(
    root: &Path,
    signal: i32,
    inputs: &[&str],
    arguments: &[&str],
) -> Vec<(PathBuf, u64)> {
    for attempt in 0..100 {
        let dir = root.join(format!("run-{signal}-{attempt}"));
        fs::create_dir(&dir).unwrap();
        for input in inputs {
            fs::copy(root.join(input), dir.join(input)).unwrap();
        }
        let before = files(&dir);
        let mut child = Command::new(arguments[0])
            .args(&arguments[1..])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            let written = files(&dir)
                .iter()
                .any(|file| file.1 > 0 && !before.contains(file));
            if written {
                send(&child, signal);
                break wait(&mut child);
            }
        };
        let after = files(&dir);
        assert_eq!(staging(&dir), Vec::<PathBuf>::new(), "{arguments:?}");
        assert_eq!(staging(&dir.join("out")), Vec::<PathBuf>::new());
        fs::remove_dir_all(&dir).unwrap();
        if status.success() {
            continue;
        }
        assert_eq!(status.signal(), Some(signal), "{arguments:?}: {status}");
        return after;
    }
    panic!("never caught {arguments:?} at work");
}

#[test]
fn a_signal_stops_each_command_that_writes_and_nothing_partial_is_left() {
    let root = scratch::case("interrupted-commands");
    let whole = text(TEXT);
    fs::write(root.join("text"), &whole).unwrap();
    fs::write(root.join("small"), "small").unwrap();
    let rars = |arguments: &[&str]| {
        run(Command::new(RARS).args(arguments).current_dir(&root));
    };
    rars(&["a", "--level", "1", "packed.rar", "text", "small"]);
    rars(&["a", "--store", "stored.rar", "text", "small"]);
    rars(&["a", "--store", "--recovery-percent", "5", "bad.rar", "text"]);
    let mut damaged = fs::read(root.join("bad.rar")).unwrap();
    damaged[TEXT / 2..TEXT / 2 + 100].fill(0);
    fs::write(root.join("bad.rar"), &damaged).unwrap();

    for signal in signals() {
        let stopped = |inputs: &[&str], arguments: &[&str]| {
            let mut left = interrupted(&root, signal, inputs, arguments);
            for input in inputs {
                let size = fs::metadata(root.join(input)).unwrap().len();
                let kept = left.iter().position(|(path, _)| path == Path::new(input));
                let (_, found) = left.remove(kept.expect("an input went missing"));
                // Changing an archive can end just before the signal.
                let changed = *input == "stored.rar" && found > TEXT as u64;
                assert!(found == size || changed, "{arguments:?}: {input}");
            }
            left
        };
        for arguments in [
            &[RARS, "x", "--threads", "1", "packed.rar", "out"][..],
            &[RARS, "x", "--in-place", "packed.rar", "out"],
            &[UNRARS, "x", "packed.rar", "out/"],
        ] {
            for (path, size) in stopped(&["packed.rar"], arguments) {
                // Published before the signal, so verified first.
                let expected = if path.ends_with("text") { TEXT } else { 5 };
                assert_eq!(size, expected as u64, "{arguments:?}: {}", path.display());
            }
        }
        let new = |inputs: &[&str], arguments: &[&str]| {
            for (path, size) in stopped(inputs, arguments) {
                assert!(size > TEXT as u64, "{arguments:?}: {}", path.display());
            }
        };
        new(
            &["text"],
            &[
                RARS,
                "a",
                "--store",
                "--recovery-percent",
                "10",
                "new.rar",
                "text",
            ],
        );
        new(&["bad.rar"], &[RARS, "repair", "bad.rar", "new.rar"]);
        let delete = [RARS, "delete", "stored.rar", "small"];
        assert_eq!(stopped(&["stored.rar"], &delete), []);
        let add = [RARS, "a", "--store", "stored.rar", "small"];
        assert_eq!(stopped(&["stored.rar", "small"], &add), []);
    }
}

#[test]
fn a_signal_leaves_what_was_written_of_a_file_that_is_to_be_kept_broken() {
    let root = scratch::case("interrupted-keep-broken");
    fs::write(root.join("text"), text(TEXT)).unwrap();
    run(Command::new(RARS)
        .args(["a", "--level", "1", "packed.rar", "text"])
        .current_dir(&root));
    for signal in signals() {
        let arguments = [RARS, "x", "--keep-broken", "packed.rar", "out"];
        let left = interrupted(&root, signal, &["packed.rar"], &arguments);
        let kept = left.iter().find(|(path, _)| path.ends_with("text"));
        assert!(kept.is_some_and(|(_, size)| *size > 0), "{left:?}");
    }
}

/// `unrars x -vp` waits for an answer with part of a member staged.
#[test]
fn a_signal_at_a_question_ends_the_run_and_removes_what_is_staged() {
    let root = scratch::case("interrupted-question");
    fs::write(root.join("text"), text(300_000)).unwrap();
    run(Command::new(RARS)
        .args(["a", "--store", "--volume-size", "100000", "set.rar", "text"])
        .current_dir(&root));
    for signal in signals() {
        let mut child = Command::new(UNRARS)
            .args(["x", "-vp", "set.part1.rar", "out/"])
            .current_dir(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut asked = Vec::new();
        let stderr = child.stderr.as_mut().unwrap();
        while !asked.ends_with(b"[Q]uit ") {
            let mut byte = [0];
            assert_eq!(stderr.read(&mut byte).unwrap(), 1, "no question");
            asked.push(byte[0]);
        }
        let out = root.join("out");
        assert_eq!(staging(&out).len(), 1);
        send(&child, signal);
        assert_eq!(wait(&mut child).signal(), Some(signal));
        assert_eq!(files(&out), []);
        assert_eq!(staging(&out), Vec::<PathBuf>::new());
        fs::remove_dir_all(&out).unwrap();
    }
}

/// Blocked writing to a pipe nobody reads, a command can't clean up.
#[test]
fn a_second_signal_ends_a_command_that_does_not_stop() {
    let root = scratch::case("interrupted-twice");
    fs::write(root.join("text"), text(4 << 20)).unwrap();
    for signal in signals() {
        let mut child = Command::new(RARS)
            .args(["a", "--store", "-", "text"])
            .current_dir(&root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut start = [0; 100];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut start)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            send(&child, signal);
            std::thread::sleep(Duration::from_millis(20));
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("still running after many signals");
            }
        };
        assert_eq!(status.signal(), Some(signal));
    }
}
