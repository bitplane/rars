//! For tests of what a program does when whatever reads its stdout goes away.

use rars::{ArchiveVersion, Builder};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

/// Runs `program` with stdout piped, reads `keep` bytes of it, then closes
/// the pipe, as `| head -c` does. Returns the exit code and stderr.
pub fn into_closed_pipe(
    program: &str,
    dir: &Path,
    args: &[&str],
    keep: usize,
) -> (Option<i32>, String) {
    let mut child = Command::new(program)
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut kept = vec![0; keep];
    stdout.read_exact(&mut kept).unwrap();
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// An archive about which every command writes more than any pipe buffer (64 KiB
/// by default, up to 1 MiB on a resized Linux pipe). With less, it can finish and
/// exit 0 before the reader closes the pipe. The names alone come to about 1.25 MB.
pub fn write_archive_with_long_output(path: &Path) {
    let big: Vec<u8> = (0..4_000_000u32).map(|n| (n * 13 % 251) as u8).collect();
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"big.bin".to_vec(), big, None, None)
        .unwrap();
    // Long names rather than more members: the builder's duplicate check is
    // quadratic. Components stay short of eCryptfs' 143-byte name limit, and
    // the index comes first so that check stops early.
    let pad = "n".repeat(100);
    for index in 0..3000 {
        builder
            .add_bytes(
                format!("many/{index:05}/{pad}/{pad}/{pad}/{pad}.txt").into_bytes(),
                b"x\n".to_vec(),
                None,
                None,
            )
            .unwrap();
    }
    builder.write_to_path(path, None).unwrap();
}
