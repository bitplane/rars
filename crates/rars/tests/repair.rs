#![cfg(all(feature = "write", feature = "recovery"))]

use crate::scratch;
use rars::{Archive, ArchiveVersion, Builder, Error, ErrorKind, Input, ReadCancellation};
use rars::{ReadOptions, RecoveryRepairReport};
use std::io::Cursor;
use std::path::Path;

fn recoverable(password: Option<&[u8]>) -> Vec<u8> {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(password.map(<[u8]>::to_vec))
        .header_encryption(password.is_some())
        .recovery_percent(Some(10));
    builder
        .add_bytes(b"file".to_vec(), vec![b'p'; 64 * 1024], None, None)
        .unwrap();
    builder.to_bytes().unwrap()
}

fn with_damaged_header(mut archive: Vec<u8>) -> Vec<u8> {
    // The main header's checksum.
    archive[8] ^= 1;
    archive
}

fn inputs(path: &Path, bytes: &[u8]) -> [(&'static str, Input); 3] {
    std::fs::write(path, bytes).unwrap();
    [
        ("path", path.into()),
        ("bytes", bytes.to_vec().into()),
        ("reader", Input::reader(Cursor::new(bytes.to_vec()))),
    ]
}

fn data_repaired(report: RecoveryRepairReport) -> bool {
    report.changed && report.data_repaired && !report.recovery_record_rebuilt
}

#[test]
fn an_archive_too_damaged_to_open_is_restored_from_any_input() {
    let dir = scratch::case("repair-damaged-header");
    let original = recoverable(None);
    let damaged = with_damaged_header(original.clone());
    assert!(Archive::open(damaged.clone()).is_err());
    let source = dir.join("damaged.rar");
    for (name, input) in inputs(&source, &damaged) {
        let repaired = rars::repair(input).unwrap();
        assert!(repaired.data == original, "{name}");
        assert!(data_repaired(repaired.report), "{name}");
    }
    let out = dir.join("repaired.rar");
    for (name, input) in inputs(&source, &damaged) {
        let report = rars::repair_to_path(input, &out).unwrap();
        assert!(std::fs::read(&out).unwrap() == original, "{name}");
        assert!(data_repaired(report), "{name}");
        std::fs::remove_file(&out).unwrap();
    }
}

#[test]
fn an_archive_already_open_is_repaired() {
    let original = recoverable(None);
    let mut damaged = original.clone();
    damaged[5000] ^= 1;
    let open = || Archive::open(damaged.clone()).unwrap().into_input();
    assert!(rars::repair(open()).unwrap().data == original);
    let dir = scratch::case("repair-open-archive");
    let out = dir.join("repaired.rar");
    assert!(data_repaired(rars::repair_to_path(open(), &out).unwrap()));
    assert!(std::fs::read(&out).unwrap() == original);
}

#[test]
#[cfg(feature = "encryption")]
fn encrypted_headers_are_repaired_with_their_password() {
    let original = recoverable(Some(b"secret"));
    let mut damaged = original.clone();
    damaged[5000] ^= 1;
    let error = rars::repair(damaged.clone()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PasswordRequired);
    let options = ReadOptions::new().password(&b"secret"[..]);
    let repaired = rars::repair_with_options(damaged, options).unwrap();
    assert!(repaired.data == original);
}

#[test]
fn a_failed_or_cancelled_repair_leaves_the_destination_alone() {
    let dir = scratch::case("repair-refusals");
    let source = dir.join("damaged.rar");
    let out = dir.join("existing.rar");
    std::fs::write(&out, b"keep").unwrap();
    let mut beyond_repair = with_damaged_header(recoverable(None));
    beyond_repair[1000..60_000].fill(0);
    for (name, input) in inputs(&source, &beyond_repair) {
        let error = rars::repair_to_path(input, &out).unwrap_err();
        let both = matches!(error, Error::RepairFallbackFailed { .. });
        assert!(both, "{name}: {error:?}");
    }
    let token = ReadCancellation::new();
    token.cancel();
    let damaged = with_damaged_header(recoverable(None));
    for (name, input) in inputs(&source, &damaged) {
        let options = ReadOptions::new().cancellation(&token);
        let error = rars::repair_to_path_with_options(input, &out, options).unwrap_err();
        assert_eq!(error, Error::Cancelled, "{name}");
    }
    assert_eq!(std::fs::read(&out).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 2);
}
