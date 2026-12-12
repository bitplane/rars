//! Running the binaries under test and checking how they exited.
//!
//! Included with `#[path]` by each test target, as `scratch.rs` is. No target
//! uses every function here, so each allows being unused.

use std::path::Path;
use std::process::{Command, Output};

/// Panics at the caller, with everything the process printed, unless it
/// exited successfully.
#[allow(dead_code)]
#[track_caller]
pub fn succeeded(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}\nstderr: {}\nstdout: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    output
}

/// Runs `command` to its end, which must be a success.
#[allow(dead_code)]
#[track_caller]
pub fn run(command: &mut Command) -> Output {
    succeeded(command.output().unwrap())
}

/// What `rars extract` with the `extra` options did, whether or not it
/// succeeded.
#[allow(dead_code)]
pub fn extract(archive: &Path, out: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rars"))
        .arg("extract")
        .args(extra)
        .arg(archive)
        .arg(out)
        .output()
        .unwrap()
}
