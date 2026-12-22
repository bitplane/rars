//! What an older volume set leaves when a new one takes its names.
//!
//! A new set with fewer volumes than the one it replaces leaves the old set's
//! last volumes under names that go on from its own, and readers find a set's
//! volumes by name, so they would take them for part of the new one.

use crate::output_staging::FileIdentity;
use crate::volume_name::{self, VolumeNaming};
use crate::{Archive, ArchiveReadOptions, ArchiveReader, Result};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
    let mut leftovers = Vec::new();
    let mut names: HashSet<OsString> = HashSet::new();
    let mut files = HashSet::new();
    for index in 0.. {
        let Some(path) = name(index) else { break };
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if index < total {
                    continue;
                }
                break;
            }
            Err(error) => return Err(error.into()),
        }
        names.extend(path.file_name().map(OsString::from));
        files.extend(FileIdentity::of(&path).ok());
        if index >= total {
            leftovers.push(path);
        }
    }
    // The second volume's name, unlike the first's, always tells the set's.
    if let Some(second) = name(1) {
        for path in namesakes(&second) {
            let known = path.file_name().is_some_and(|name| names.contains(name))
                // Another case of the same name, where the file system ignores it.
                || FileIdentity::of(&path).is_ok_and(|file| files.contains(&file));
            if !known {
                return Err(unknown(&path));
            }
        }
    }
    if leftovers.is_empty() {
        return Ok(leftovers);
    }
    let read = |path: &Path| {
        let options = ArchiveReadOptions::with_optional_password(password);
        ArchiveReader::read_path_with_options(path, options).ok()
    };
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
    Ok(leftovers)
}

fn unknown(path: &Path) -> crate::Error {
    io::Error::other(format!(
        "'{}' would be read as part of the new volume set, but is not known to belong to the one being replaced; move it away first",
        path.display()
    ))
    .into()
}

/// The files beside `volume` that a reader takes for volumes of its set.
fn namesakes(volume: &Path) -> Vec<PathBuf> {
    let Some(set) = volume_name::parse(volume) else {
        return Vec::new();
    };
    let directory = volume
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // A directory that can't be listed can still be written to.
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            volume_name::parse(path).is_some_and(|name| {
                name.base == set.base
                    && name.naming == set.naming
                    && !name.self_extracting
                    // Past .r99 only an unbroken run is one set, so .z01 can be
                    // a split zip's.
                    && name.index.is_some_and(|index| {
                        name.naming == VolumeNaming::Part || index <= 100
                    })
            })
        })
        .collect();
    found.sort();
    found
}

/// Whether `volume` holds the next part of the member that `previous` ends in.
fn goes_on(previous: &Archive, volume: &Archive) -> bool {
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
        let part = |root: &Path, index: usize| root.join(format!("set.part{index:02}.rar"));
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
        let other = root.join("set.part3.rar");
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
