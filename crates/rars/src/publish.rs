//! When publishing an archive by rename syncs it first.
//!
//! An archive is written beside its destination and renamed into place. A
//! rename onto an existing file can, after a crash, leave the new name pointing
//! at data that never reached the disk, and the old copy is gone with it. So
//! the new file is synced first. A rename onto a free name loses nothing in a
//! crash, and syncing it would only make the write wait for the disk: about 5 s
//! a GiB on a hard disk (#547). Nothing is synced then, as RAR does not.

use std::fs;
use std::io;
use std::path::Path;

/// Whether a rename onto `destination` replaces something there now. A
/// destination that cannot be looked at counts as there.
pub fn replaces_existing(destination: &Path) -> bool {
    match fs::symlink_metadata(destination) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

/// Syncs `output` if renaming it onto `destination` replaces an existing file.
pub fn sync_if_replacing(output: &fs::File, destination: &Path) -> io::Result<()> {
    if replaces_existing(destination) {
        output.sync_all()?;
    }
    Ok(())
}

/// Writes `bytes` to `destination` as an archive is published: into a new
/// file beside it, synced if it replaces an existing file, then renamed over
/// it. On failure the destination is untouched and the new file removed.
#[cfg(any(feature = "write", feature = "recovery"))]
pub fn write_file(destination: &Path, bytes: &[u8]) -> crate::Result<()> {
    use std::io::Write;

    let (mut pending, mut output) =
        crate::pending_archive::PendingArchive::with_admission(destination, |_| Ok(()))?;
    output.write_all(bytes)?;
    sync_if_replacing(&output, destination)?;
    // Closed before the rename, which Windows refuses on an open file.
    drop(output);
    // Dropping `pending` removes the new file unless the rename took it.
    fs::rename(
        pending.path.as_ref().expect("a new pending file"),
        destination,
    )?;
    pending.path = None;
    Ok(())
}

/// Syncs the closed file at `staged` if renaming it onto `destination`
/// replaces an existing file.
pub fn sync_staged_if_replacing(staged: &Path, destination: &Path) -> io::Result<()> {
    if replaces_existing(destination) {
        // Windows syncs only a handle that can write.
        fs::OpenOptions::new()
            .write(true)
            .open(staged)?
            .sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::replaces_existing;

    #[cfg(any(feature = "write", feature = "recovery"))]
    #[test]
    fn write_file_replaces_only_on_success_and_leaves_nothing_behind() {
        let root = crate::scratch::case("publish-write-file");
        let file = root.join("volume.rar");
        std::fs::write(&file, b"old").unwrap();
        super::write_file(&file, b"new").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        let directory = root.join("directory.rar");
        std::fs::create_dir(&directory).unwrap();
        assert!(super::write_file(&directory, b"new").is_err());
        assert!(directory.is_dir());
        assert!(super::write_file(&root.join("missing/volume.rar"), b"new").is_err());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn only_an_existing_destination_is_replaced() {
        let root = crate::scratch::case("publish-replaces-existing");
        let file = root.join("archive.rar");
        assert!(!replaces_existing(&file), "a new archive is not synced");
        std::fs::write(&file, b"old").unwrap();
        assert!(
            replaces_existing(&file),
            "an existing archive is synced over"
        );
        let directory = root.join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert!(replaces_existing(&directory));
        #[cfg(unix)]
        {
            let dangling = root.join("dangling");
            std::os::unix::fs::symlink(root.join("missing"), &dangling).unwrap();
            assert!(
                replaces_existing(&dangling),
                "a link is replaced, not followed"
            );
        }
    }
}
