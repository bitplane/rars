//! What an older volume set leaves when a new one takes its names.
//!
//! A new set with fewer volumes than the one it replaces leaves the old set's
//! last volumes under names that go on from its own, and readers find a set's
//! volumes by name, so they would take them for part of the new one.

use crate::output_staging::FileIdentity;
use crate::read_session::ReadSession;
use crate::volume_name;
use crate::{ArchiveReadOptions, Input, ParsedFile, Result};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::hash::Hash;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The folder a volume set is written in, as [`leftover_volumes_in`] sees it.
pub trait SetFolder {
    /// The same for every name of one file.
    type Identity: Eq + Hash;

    /// Whether anything has the name, even a symlink that leads nowhere.
    fn exists(&self, path: &Path) -> io::Result<bool>;

    /// `None` where it can't be told.
    fn identity(&self, path: &Path) -> Option<Self::Identity>;

    /// The files named as volumes of the set `volume` belongs to.
    fn set_of(&self, volume: &Path) -> Vec<PathBuf>;

    /// The volume, or `None` if it can't be read.
    fn open(&self, path: &Path) -> Option<Input>;
}

struct OnDisk;

impl SetFolder for OnDisk {
    type Identity = FileIdentity;

    fn exists(&self, path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn identity(&self, path: &Path) -> Option<FileIdentity> {
        FileIdentity::of(path).ok()
    }

    fn set_of(&self, volume: &Path) -> Vec<PathBuf> {
        volume_name::find_set(volume)
    }

    fn open(&self, path: &Path) -> Option<Input> {
        Some(path.into())
    }
}

/// The volumes of an older set that a new one of `total` volumes, named by
/// `name`, replaces only in part, in order. The caller removes them once the
/// new set is in place.
///
/// Each is returned only once its headers show that it goes on from the volume
/// before it, back to one the new set replaces: a member is split between the
/// two. Any other file that would be read as part of the new set is an error,
/// since it can't be told whose it is. `password` opens encrypted headers.
pub fn leftover_volumes(
    name: impl Fn(usize) -> Option<PathBuf>,
    total: usize,
    password: Option<&[u8]>,
) -> Result<Vec<PathBuf>> {
    leftover_volumes_in(&OnDisk, name, total, password, &HashSet::new())
}

/// [`leftover_volumes`] for a set repaired from the files `given`, which may be
/// in the folder it is written to. Those that go by another case of a name it
/// writes, as the volumes of a set in mixed case do, are returned as well: the
/// new set holds what they held, and a reader would find both.
pub fn repair_leftovers<'a>(
    name: impl Fn(usize) -> Option<PathBuf>,
    total: usize,
    given: impl IntoIterator<Item = &'a Path>,
) -> Result<Vec<PathBuf>> {
    let given = given
        .into_iter()
        .filter_map(|path| OnDisk.identity(path))
        .collect();
    leftover_volumes_in(&OnDisk, name, total, None, &given)
}

/// [`leftover_volumes`], or [`repair_leftovers`] where files are `given`, for a
/// caller that reaches the files its own way.
pub fn leftover_volumes_in<F: SetFolder>(
    folder: &F,
    name: impl Fn(usize) -> Option<PathBuf>,
    total: usize,
    password: Option<&[u8]>,
    given: &HashSet<F::Identity>,
) -> Result<Vec<PathBuf>> {
    let mut leftovers = Vec::new();
    let mut replaced = Vec::new();
    let mut names: HashSet<OsString> = HashSet::new();
    let mut files = HashSet::new();
    for index in 0.. {
        let Some(path) = name(index) else { break };
        if !folder.exists(&path)? {
            if index < total {
                continue;
            }
            break;
        }
        names.extend(path.file_name().map(OsString::from));
        files.extend(folder.identity(&path));
        if index >= total {
            leftovers.push(path);
        }
    }
    let writes_in_another_case = |path: &Path| {
        (0..total).filter_map(&name).any(|written| {
            let written = written.file_name().unwrap_or_default();
            path.file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(written))
        })
    };
    // The second volume's name, unlike the first's, always tells the set's.
    if let Some(second) = name(1) {
        // Any other file a reader takes for one of the set's volumes.
        let beside = folder.set_of(&second).into_iter().filter(|path| {
            folder.exists(path).is_ok_and(|exists| exists)
                && !volume_name::parse(path).is_some_and(|name| name.self_extracting)
        });
        for path in beside {
            let file = folder.identity(&path);
            let is_in = |set: &HashSet<_>| file.as_ref().is_some_and(|file| set.contains(file));
            // Another case of the same name is the same file, where the file
            // system ignores case.
            if path.file_name().is_some_and(|name| names.contains(name)) || is_in(&files) {
                continue;
            }
            if !is_in(given) || !writes_in_another_case(&path) {
                return Err(unknown(&path));
            }
            replaced.push(path);
        }
    }
    if leftovers.is_empty() {
        return Ok(replaced);
    }
    let options = ArchiveReadOptions::with_optional_password(password);
    let mut session = ReadSession::sharing(Arc::default(), options);
    let mut read = |path: &Path| folder.open(path)?.parse(&mut session).ok();
    let mut previous = total
        .checked_sub(1)
        .and_then(&name)
        .and_then(|path| read(&path));
    for path in &leftovers {
        let volume = read(path);
        match (&previous, &volume) {
            (Some(previous), Some(volume)) if goes_on(previous, volume) => {}
            _ => return Err(unknown(path)),
        }
        previous = volume;
    }
    leftovers.append(&mut replaced);
    Ok(leftovers)
}

fn unknown(path: &Path) -> crate::Error {
    io::Error::other(format!(
        "'{}' would be read as part of the new volume set, but is not known to belong to the one being replaced; move it away first",
        path.display()
    ))
    .into()
}

/// Whether `volume` holds the next part of the member that `previous` ends in.
fn goes_on(previous: &ParsedFile, volume: &ParsedFile) -> bool {
    let (Some(cut), Some(rest)) = (previous.members().last(), volume.members().next()) else {
        return false;
    };
    previous.family() == volume.family()
        && previous.has_next_volume() != Some(false)
        && crate::volume_order::VolumeOrder::after(previous)
            .next(volume)
            .is_ok()
        && cut.meta.is_split_after
        && rest.meta.is_split_before
        && cut.meta.name == rest.meta.name
        && cut.meta.file_time == rest.meta.file_time
}

#[cfg(all(test, feature = "write"))]
mod tests {
    use super::*;
    use crate::volume_name::VolumeNaming;
    use crate::{ArchiveVersion, Builder};

    /// A set of one incompressible member, named from `first`.
    fn write_set(first: &Path, version: ArchiveVersion, len: usize, password: Option<&[u8]>) {
        let mut builder = Builder::new(version)
            .store(true)
            .volume_size(Some(1024))
            .password(password.map(<[u8]>::to_vec))
            .header_encryption(password.is_some());
        builder
            .add_bytes(b"member".to_vec(), vec![b'x'; len], None, None)
            .unwrap();
        builder
            .write_volumes_to_path(first, false, &Default::default(), None)
            .unwrap();
    }

    fn names(root: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn leftovers(first: &Path, version: ArchiveVersion, total: usize) -> Result<Vec<PathBuf>> {
        let naming = VolumeNaming::of(version);
        leftover_volumes(
            |index| volume_name::for_writing(first, naming, index, total),
            total,
            None,
        )
    }

    #[test]
    fn a_set_leaves_the_volumes_its_replacement_does_not_reach() {
        for version in [
            ArchiveVersion::Rar14,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let root = crate::scratch::case("old-volumes-tail");
            let first = root.join("set.rar");
            write_set(&first, version, 4000, None);
            let count = names(&root).len();
            assert!(count >= 4, "{version}: {count}");
            for total in 1..=count + 1 {
                let naming = VolumeNaming::of(version);
                let expected: Vec<_> = (total..count)
                    .map(|index| volume_name::for_writing(&first, naming, index, total).unwrap())
                    .collect();
                assert_eq!(
                    leftovers(&first, version, total).unwrap(),
                    expected,
                    "{version}"
                );
            }
        }
    }

    #[test]
    fn a_volume_that_cannot_be_tied_to_the_set_is_refused() {
        let version = ArchiveVersion::Rar50;
        let part = |root: &Path, index: usize| root.join(format!("set.part{index}.rar"));
        let refused = |root: &Path, total: usize, path: &Path| {
            let before = names(root);
            let error = leftovers(&root.join("set.rar"), version, total)
                .unwrap_err()
                .to_string();
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert_eq!(names(root), before);
        };
        let set = |name: &str| {
            let root = crate::scratch::case(name);
            write_set(&root.join("set.rar"), version, 4000, None);
            root
        };

        let root = set("old-volumes-gap");
        fs::remove_file(part(&root, 3)).unwrap();
        refused(&root, 1, &part(&root, 4));

        let root = set("old-volumes-not-an-archive");
        fs::write(part(&root, 3), b"notes").unwrap();
        refused(&root, 1, &part(&root, 3));
        refused(&root, 2, &part(&root, 3));
        // Replaced itself, it is still what the next volume would go on from.
        refused(&root, 3, &part(&root, 4));

        // A shorter set, then the tail of the longer one it was written over.
        let root = set("old-volumes-mixed");
        let short = crate::scratch::case("old-volumes-mixed-short");
        write_set(&short.join("set.rar"), version, 1200, None);
        assert_eq!(names(&short).len(), 2);
        for index in 1..=2 {
            fs::copy(part(&short, index), part(&root, index)).unwrap();
        }
        refused(&root, 1, &part(&root, 3));

        // A set numbered to another width is not replaced by this one.
        let root = set("old-volumes-width");
        let other = root.join("set.part03.rar");
        fs::copy(part(&root, 3), &other).unwrap();
        refused(&root, 9, &other);
    }

    #[test]
    fn other_sets_and_files_are_passed_over() {
        let root = crate::scratch::case("old-volumes-others");
        for name in [
            "set.part1.exe",
            "set.part03.txt",
            "set.part0.rar",
            "other.part03.rar",
            "set.r05",
            "set.rar",
        ] {
            fs::write(root.join(name), b"other").unwrap();
        }
        let first = root.join("set.rar");
        assert!(leftovers(&first, ArchiveVersion::Rar50, 2)
            .unwrap()
            .is_empty());
        let root = crate::scratch::case("old-volumes-split-zip");
        for name in ["set.z01", "set.zip", "set.part09.rar"] {
            fs::write(root.join(name), b"other").unwrap();
        }
        let first = root.join("set.rar");
        assert!(leftovers(&first, ArchiveVersion::Rar29, 2)
            .unwrap()
            .is_empty());
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn encrypted_headers_need_the_sets_password() {
        let root = crate::scratch::case("old-volumes-encrypted");
        let first = root.join("set.rar");
        write_set(&first, ArchiveVersion::Rar50, 4000, Some(b"secret"));
        let name = |index| volume_name::for_writing(&first, VolumeNaming::Part, index, 1);
        assert!(leftover_volumes(name, 1, None).is_err());
        assert!(leftover_volumes(name, 1, Some(b"wrong")).is_err());
        assert_eq!(
            leftover_volumes(name, 1, Some(b"secret")).unwrap().len(),
            names(&root).len() - 1
        );
    }
}
