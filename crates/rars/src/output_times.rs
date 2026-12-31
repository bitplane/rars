//! Stored modified times for extracted outputs, set once extraction ends because writing into a directory moves its time.
//! Shared by the CLI and the Python binding; not part of the stable API.

use crate::ExtractedEntryMeta;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Default)]
pub struct OutputTimes {
    completed: Vec<OutputTime>,
    /// The latest output, which may still be failing; it waits for the next one or `finish`.
    current: Option<OutputTime>,
}

#[derive(Debug)]
struct OutputTime {
    path: PathBuf,
    modified: SystemTime,
    is_directory: bool,
}

impl OutputTimes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an output as it opens, which completes the one before it.
    pub fn opened(&mut self, path: PathBuf, meta: &ExtractedEntryMeta) {
        self.finish();
        self.current = meta
            .modified
            .and_then(|time| SystemTime::try_from(time).ok())
            .map(|modified| OutputTime {
                path,
                modified,
                is_directory: meta.is_directory,
            });
    }

    /// Marks the latest output complete, once extraction has moved past it.
    pub fn finish(&mut self) {
        self.completed.extend(self.current.take());
    }

    /// Sets the completed outputs' times: files first, then directories deepest
    /// first. Goes past those it can't set, and returns them.
    pub fn restore(&self) -> Vec<(PathBuf, std::io::Error)> {
        let mut outputs: Vec<_> = self.completed.iter().collect();
        outputs.sort_by_key(|output| {
            (
                output.is_directory,
                std::cmp::Reverse(output.path.components().count()),
            )
        });
        let mut refused = Vec::new();
        for output in outputs {
            if let Err(error) = set_modified_time(&output.path, output.modified) {
                refused.push((output.path.clone(), error));
            }
        }
        refused
    }
}

/// Sets an open file's modified time.
pub(crate) fn set_file_time(file: &std::fs::File, time: SystemTime) -> std::io::Result<()> {
    #[cfg(test)]
    refuse_time(time)?;
    file.set_modified(time)
}

/// Refused in tests, as a drive can refuse any time.
#[cfg(test)]
pub(crate) const REFUSED_TIME: i64 = 1_234_567_891;

#[cfg(test)]
pub(crate) fn refuse_time(time: SystemTime) -> std::io::Result<()> {
    let refused = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(REFUSED_TIME as u64);
    if time == refused {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
pub fn set_modified_time(path: &Path, time: SystemTime) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    // Required to open a directory handle at all.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    set_file_time(&file, time)
}

#[cfg(not(windows))]
pub fn set_modified_time(path: &Path, time: SystemTime) -> std::io::Result<()> {
    set_file_time(&std::fs::File::open(path)?, time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn meta(seconds: u32, is_directory: bool) -> ExtractedEntryMeta {
        let modified = crate::Timestamp::from_unix_seconds(i64::from(seconds));
        ExtractedEntryMeta::new(b"x".to_vec(), Some(modified), 0, is_directory)
    }

    fn modified(path: &Path) -> SystemTime {
        std::fs::metadata(path).unwrap().modified().unwrap()
    }

    #[test]
    fn a_directory_keeps_its_time_after_files_are_written_into_it() {
        let root = crate::scratch::case("output-times-directory");
        let directory = root.join("directory");
        let file = directory.join("file");
        std::fs::create_dir(&directory).unwrap();
        let mut times = OutputTimes::new();
        times.opened(directory.clone(), &meta(1_000, true));
        std::fs::write(&file, b"x").unwrap();
        times.opened(file.clone(), &meta(2_000, false));
        times.finish();

        assert!(times.restore().is_empty());

        assert_eq!(
            modified(&directory),
            UNIX_EPOCH + Duration::from_secs(1_000)
        );
        assert_eq!(modified(&file), UNIX_EPOCH + Duration::from_secs(2_000));
    }

    #[test]
    fn an_unfinished_output_keeps_its_written_time() {
        let root = crate::scratch::case("output-times-unfinished");
        let done = root.join("done");
        let failed = root.join("failed");
        std::fs::write(&done, b"x").unwrap();
        std::fs::write(&failed, b"x").unwrap();
        let written = modified(&failed);
        let mut times = OutputTimes::new();
        times.opened(done.clone(), &meta(1_000, false));
        times.opened(failed.clone(), &meta(2_000, false));

        assert!(times.restore().is_empty());

        assert_eq!(modified(&done), UNIX_EPOCH + Duration::from_secs(1_000));
        assert_eq!(modified(&failed), written);
    }
}
