//! A volume set written to disk under the names RAR gives its parts.
//!
//! Each volume is staged beside the first and the set is renamed into place
//! once the last is written, since the number of volumes decides how the parts
//! are numbered. A set of files cannot be published atomically, so a failed
//! rename puts back whatever it had moved aside.

use crate::pending_archive::PendingArchive;
use crate::rar50::{ReadableVolumeOutput, VolumeOutput, VolumeSink};
use crate::volume_name::{self, VolumeNaming};
use crate::{Error, Result};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn failure(message: String) -> Error {
    io::Error::other(message).into()
}

fn exists(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("volume destination '{}' already exists", path.display()),
    )
}

/// Names a staged volume without replacing a file that appeared since the
/// destinations were checked. A link cannot clobber; a file system without
/// links falls back to a rename.
fn publish_without_replacing(staged: &Path, destination: &Path) -> io::Result<()> {
    match fs::hard_link(staged, destination) {
        Ok(()) => fs::remove_file(staged).inspect_err(|_| {
            let _ = fs::remove_file(destination);
        }),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(exists(destination)),
        Err(_) => {
            if fs::symlink_metadata(destination).is_ok() {
                return Err(exists(destination));
            }
            fs::rename(staged, destination)
        }
    }
}

pub(crate) struct VolumeFiles<'a> {
    first: &'a Path,
    naming: VolumeNaming,
    /// For the encrypted headers of a set being replaced.
    password: Option<&'a [u8]>,
    staged: Vec<PendingArchive>,
}

impl<'a> VolumeFiles<'a> {
    pub(crate) fn new(first: &'a Path, naming: VolumeNaming) -> Self {
        Self {
            first,
            naming,
            password: None,
            staged: Vec::new(),
        }
    }

    pub(crate) fn with_password(mut self, password: Option<&'a [u8]>) -> Self {
        self.password = password;
        self
    }

    fn part_path(&self, index: usize, total: usize) -> Result<PathBuf> {
        volume_name::for_writing(self.first, self.naming, index, total).ok_or(
            Error::InvalidArgument(match self.naming {
                VolumeNaming::Old => "old-style volume names run out after .z99",
                VolumeNaming::Part => "RAR 5 volume path needs a file name",
            }),
        )
    }

    /// Moves the staged volumes onto their names, once `result` says the set
    /// was written, and returns those names in order. With `replace_existing`
    /// an existing part is replaced, and the volumes an older, longer set has
    /// past the last part are removed, or refuse the set if they can't be told
    /// to be its; without it any existing part refuses the whole set before
    /// one is moved.
    pub(crate) fn finish(self, result: Result<()>, replace_existing: bool) -> Result<Vec<PathBuf>> {
        let publish: fn(&Path, &Path) -> io::Result<()> = if replace_existing {
            |source, destination| fs::rename(source, destination)
        } else {
            publish_without_replacing
        };
        self.finish_with_publish(result, replace_existing, publish)
    }

    fn finish_with_publish(
        mut self,
        result: Result<()>,
        replace_existing: bool,
        mut publish: impl FnMut(&Path, &Path) -> io::Result<()>,
    ) -> Result<Vec<PathBuf>> {
        result?;
        let total = self.staged.len();
        let paths = (0..total)
            .map(|index| self.part_path(index, total))
            .collect::<Result<Vec<_>>>()?;
        // Check every destination before moving any existing archive out of the way.
        for path in &paths {
            match fs::symlink_metadata(path) {
                Ok(_) if !replace_existing => return Err(exists(path).into()),
                Ok(meta) if meta.is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::IsADirectory,
                        format!("volume destination '{}' is a directory", path.display()),
                    )
                    .into())
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let leftovers = if replace_existing {
            crate::old_volumes::leftover_volumes(
                |index| volume_name::for_writing(self.first, self.naming, index, total),
                total,
                self.password,
            )?
        } else {
            Vec::new()
        };
        let staged: Vec<PathBuf> = self
            .staged
            .iter()
            .map(|pending| {
                pending
                    .path
                    .clone()
                    .expect("staged volumes keep their path")
            })
            .collect();
        // A volume that replaces an existing one is synced first, as a single
        // archive is; a new one is not.
        for (temporary, path) in staged.iter().zip(&paths) {
            crate::publish::sync_staged_if_replacing(temporary, path)?;
        }
        let mut backups = Vec::new();
        let mut published = 0;
        let publication = (|| -> Result<()> {
            // Without `replace_existing` nothing is moved aside, so a file that
            // appears after the check is refused rather than replaced.
            if replace_existing {
                for path in paths.iter().chain(&leftovers) {
                    match fs::symlink_metadata(path) {
                        Ok(_) => {
                            let (mut backup, file) =
                                PendingArchive::with_admission(path, |_| Ok(()))?;
                            drop(file);
                            let backup_path = backup.path.take().expect("a new backup has a path");
                            if let Err(error) = fs::rename(path, &backup_path) {
                                let _ = fs::remove_file(&backup_path);
                                return Err(error.into());
                            }
                            backups.push((path.clone(), backup_path));
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            for (index, path) in paths.iter().enumerate() {
                publish(&staged[index], path)?;
                self.staged[index].path = None;
                published += 1;
            }
            Ok(())
        })();
        if let Err(error) = publication {
            // Recover from ordinary rename failures; if recovery itself fails,
            // keep the backups and say where they are rather than delete the
            // previous archives.
            let mut failures = Vec::new();
            for path in paths[..published].iter().rev() {
                if let Err(error) = fs::remove_file(path) {
                    failures.push(format!("cannot remove '{}': {error}", path.display()));
                }
            }
            for (path, backup) in backups.iter().rev() {
                if let Err(error) = fs::rename(backup, path) {
                    failures.push(format!(
                        "cannot restore '{}': {error}; backup retained at '{}'",
                        path.display(),
                        backup.display()
                    ));
                }
            }
            if failures.is_empty() {
                return Err(error);
            }
            return Err(failure(format!(
                "{error}; volume rollback incomplete: {}",
                failures.join("; ")
            )));
        }
        let mut cleanup_errors = Vec::new();
        for (_, backup) in backups {
            if let Err(error) = fs::remove_file(&backup) {
                cleanup_errors.push(format!("'{}': {error}", backup.display()));
            }
        }
        if !cleanup_errors.is_empty() {
            return Err(failure(format!(
                "volumes published, but cannot remove backups: {}",
                cleanup_errors.join("; ")
            )));
        }
        Ok(paths)
    }

    fn stage_volume(&mut self, index: u64) -> Result<fs::File> {
        // Refuse a name that cannot exist before writing a volume that would need it.
        let part = usize::try_from(index).unwrap_or(usize::MAX);
        self.part_path(part, part.saturating_add(1))?;
        let (pending, file) = PendingArchive::with_admission(self.first, |_| Ok(()))?;
        self.staged.push(pending);
        Ok(file)
    }
}

impl VolumeSink for VolumeFiles<'_> {
    fn expect_volumes(&mut self, total: u64) -> Result<()> {
        // Names only get harder to form as the index grows.
        let total = usize::try_from(total).unwrap_or(usize::MAX);
        for index in [0, total.saturating_sub(1)] {
            self.part_path(index, total)?;
        }
        Ok(())
    }

    fn start_volume(&mut self, index: u64) -> Result<Box<dyn VolumeOutput>> {
        Ok(Box::new(self.stage_volume(index)?))
    }

    fn start_readable_volume(
        &mut self,
        index: u64,
    ) -> Result<Option<Box<dyn ReadableVolumeOutput>>> {
        Ok(Some(Box::new(self.stage_volume(index)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::{publish_without_replacing, VolumeFiles};
    use crate::rar50::VolumeSink;
    use crate::volume_name::{for_writing, VolumeNaming};
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn part(first: &Path, index: usize) -> PathBuf {
        for_writing(first, VolumeNaming::Part, index, 2).unwrap()
    }

    fn stage_two_volumes(first: &Path) -> VolumeFiles<'_> {
        let mut sink = VolumeFiles::new(first, VolumeNaming::Part);
        for index in 0..2 {
            sink.start_volume(index)
                .unwrap()
                .write_all(format!("new {index}").as_bytes())
                .unwrap();
        }
        sink
    }

    #[test]
    fn publication_replaces_an_existing_set_and_removes_backups() {
        let root = crate::scratch::case("volume-files-success");
        let first = root.join("archive.rar");
        for index in 0..2 {
            fs::write(part(&first, index), b"old").unwrap();
        }
        let paths = stage_two_volumes(&first).finish(Ok(()), true).unwrap();
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(fs::read(path).unwrap(), format!("new {index}").as_bytes());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn a_failed_publication_puts_back_the_volumes_past_the_new_set() {
        let root = crate::scratch::case("volume-files-leftovers");
        let first = root.join("archive.rar");
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .store(true)
            .volume_size(Some(1024));
        builder
            .add_bytes(b"member".to_vec(), vec![b'x'; 4000], None, None)
            .unwrap();
        let old = builder
            .write_volumes_to_path(&first, false, &Default::default(), None)
            .unwrap();
        assert!(old.len() > 2);
        let contents: Vec<_> = old.iter().map(|path| fs::read(path).unwrap()).collect();
        stage_two_volumes(&first)
            .finish_with_publish(Ok(()), true, |_, _| {
                assert!(old.iter().all(|path| !path.exists()));
                Err(std::io::Error::other("injected publication failure"))
            })
            .unwrap_err();
        for (path, contents) in old.iter().zip(&contents) {
            assert!(fs::read(path).unwrap() == *contents);
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), old.len());

        let paths = stage_two_volumes(&first).finish(Ok(()), true).unwrap();
        assert_eq!(paths, old[..2]);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn staging_is_exclusive_and_cleaned_on_failure_or_drop() {
        let root = crate::scratch::case("volume-files-cleanup");
        let first = root.join("archive.rar");
        let one = stage_two_volumes(&first);
        let two = stage_two_volumes(&first);
        assert!(one
            .staged
            .iter()
            .all(|staged| two.staged.iter().all(|other| other.path != staged.path)));
        assert!(one.finish(Err(crate::Error::Cancelled), true).is_err());
        drop(two);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    #[test]
    fn publication_checks_destinations_before_replacing_any() {
        let root = crate::scratch::case("volume-files-preflight");
        let first = root.join("archive.rar");
        fs::write(part(&first, 0), b"old").unwrap();
        fs::create_dir(part(&first, 1)).unwrap();
        let error = stage_two_volumes(&first).finish(Ok(()), true).unwrap_err();
        assert_eq!(io_kind(&error), Some(std::io::ErrorKind::IsADirectory));
        assert!(error.to_string().contains("is a directory"), "{error}");
        assert_eq!(fs::read(part(&first, 0)).unwrap(), b"old");
        assert!(part(&first, 1).is_dir());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    fn io_kind(error: &crate::Error) -> Option<std::io::ErrorKind> {
        match error.root_cause() {
            crate::Error::Io(error) => Some(error.kind),
            _ => None,
        }
    }

    #[test]
    fn without_replacement_an_existing_part_refuses_the_set_untouched() {
        let root = crate::scratch::case("volume-files-refuse");
        let first = root.join("archive.rar");
        fs::write(part(&first, 1), b"old").unwrap();
        let error = stage_two_volumes(&first).finish(Ok(()), false).unwrap_err();
        assert_eq!(io_kind(&error), Some(std::io::ErrorKind::AlreadyExists));
        let named = part(&first, 1).display().to_string();
        assert!(error.to_string().contains(&named), "{error}");
        assert_eq!(fs::read(part(&first, 1)).unwrap(), b"old");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

        fs::remove_file(part(&first, 1)).unwrap();
        let paths = stage_two_volumes(&first).finish(Ok(()), false).unwrap();
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(fs::read(path).unwrap(), format!("new {index}").as_bytes());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn without_replacement_a_part_that_appears_late_is_refused_and_rolled_back() {
        let root = crate::scratch::case("volume-files-refuse-race");
        let first = root.join("archive.rar");
        let paths = [part(&first, 0), part(&first, 1)];
        let error = stage_two_volumes(&first)
            .finish_with_publish(Ok(()), false, |source, destination| {
                if destination == paths[1] {
                    fs::write(destination, b"raced")?;
                }
                publish_without_replacing(source, destination)
            })
            .unwrap_err();
        assert_eq!(io_kind(&error), Some(std::io::ErrorKind::AlreadyExists));
        assert!(!paths[0].exists());
        assert_eq!(fs::read(&paths[1]).unwrap(), b"raced");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    }

    #[test]
    fn publication_rolls_back_after_a_later_rename_fails() {
        for second_exists in [false, true] {
            let root = crate::scratch::case("volume-files-rollback");
            let first = root.join("archive.rar");
            let paths = [part(&first, 0), part(&first, 1)];
            fs::write(&paths[0], b"old 0").unwrap();
            if second_exists {
                fs::write(&paths[1], b"old 1").unwrap();
            }
            let result = stage_two_volumes(&first).finish_with_publish(
                Ok(()),
                true,
                |source, destination| {
                    if destination == paths[1] {
                        return Err(std::io::Error::other("injected publication failure"));
                    }
                    fs::rename(source, destination)
                },
            );
            assert!(result.is_err());
            assert_eq!(fs::read(&paths[0]).unwrap(), b"old 0");
            if second_exists {
                assert_eq!(fs::read(&paths[1]).unwrap(), b"old 1");
            } else {
                assert!(!paths[1].exists());
            }
            assert_eq!(
                fs::read_dir(&root).unwrap().count(),
                1 + usize::from(second_exists)
            );
        }
    }

    #[test]
    fn failed_rollback_retains_and_reports_the_old_archive_backup() {
        let root = crate::scratch::case("volume-files-rollback-failure");
        let first = root.join("archive.rar");
        let paths = [part(&first, 0), part(&first, 1)];
        fs::write(&paths[0], b"old archive").unwrap();
        let error = stage_two_volumes(&first)
            .finish_with_publish(Ok(()), true, |source, destination| {
                if destination == paths[1] {
                    // Simulate an external change that prevents rollback too.
                    fs::remove_file(&paths[0])?;
                    fs::create_dir(&paths[0])?;
                    return Err(std::io::Error::other("injected publication failure"));
                }
                fs::rename(source, destination)
            })
            .unwrap_err();
        let remaining: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(remaining.len(), 2);
        let backup = remaining.iter().find(|path| path.is_file()).unwrap();
        assert_eq!(fs::read(backup).unwrap(), b"old archive");
        assert!(error.to_string().contains("rollback incomplete"));
        assert!(error.to_string().contains(&backup.display().to_string()));
    }

    #[test]
    fn publication_reports_backup_cleanup_failure_after_success() {
        let root = crate::scratch::case("volume-files-backup-cleanup");
        let first = root.join("archive.rar");
        let paths = [part(&first, 0), part(&first, 1)];
        fs::write(&paths[0], b"old archive").unwrap();
        let retained = root.join("retained-original");
        let mut blocked_backup = None;
        let error = stage_two_volumes(&first)
            .finish_with_publish(Ok(()), true, |source, destination| {
                if blocked_backup.is_none() {
                    let backup = fs::read_dir(&root)?
                        .map(|entry| entry.unwrap().path())
                        .find(|path| fs::read(path).is_ok_and(|bytes| bytes == b"old archive"))
                        .unwrap();
                    // An external replacement after the backup was made: the
                    // cleanup reports it without undoing publication.
                    fs::rename(&backup, &retained)?;
                    fs::create_dir(&backup)?;
                    blocked_backup = Some(backup);
                }
                fs::rename(source, destination)
            })
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("volumes published, but cannot remove backups"));
        assert!(error.contains(&blocked_backup.unwrap().display().to_string()));
        assert_eq!(fs::read(retained).unwrap(), b"old archive");
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(fs::read(path).unwrap(), format!("new {index}").as_bytes());
        }
    }

    #[cfg(unix)]
    #[test]
    fn preflight_reports_parent_symlink_loops_and_cleans_staging() {
        let root = crate::scratch::case("volume-files-symlink-loop");
        let first = root.join("archive.rar");
        let blocked = root.join("loop/archive.rar");
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        let mut sink = stage_two_volumes(&first);
        sink.first = &blocked;
        assert!(sink.finish(Ok(()), true).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        assert!(fs::symlink_metadata(root.join("loop"))
            .unwrap()
            .is_symlink());
    }

    #[test]
    fn names_that_cannot_exist_are_refused_before_a_volume_is_written() {
        let root = crate::scratch::case("volume-files-names");
        let first = root.join("archive.rar");
        let mut old = VolumeFiles::new(&first, VolumeNaming::Old);
        let error = old.expect_volumes(902).unwrap_err();
        assert!(
            matches!(error, crate::Error::InvalidArgument(message) if message.contains("run out after .z99")),
            "{error}"
        );
        assert!(old.start_volume(901).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }
}
