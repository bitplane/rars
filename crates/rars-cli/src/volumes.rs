use crate::CliResult;
use rars::volume_name;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn sort_volume_paths(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| {
        volume_sort_key(Path::new(a))
            .cmp(&volume_sort_key(Path::new(b)))
            .then_with(|| a.cmp(b))
    });
}

/// Refuses to write a set whose first volume is `first` where a set of that
/// name has volumes already, even ones the new set would not reach.
pub(crate) fn refuse_existing_set(first: &Path) -> CliResult<()> {
    volume_name::find_set(first)
        .iter()
        // One that starts the set there now is not in the new set's way.
        .filter(|path| {
            path.as_path() == first
                || !volume_name::parse(path).is_some_and(|name| name.self_extracting)
        })
        .try_for_each(|path| refuse_existing(path))
}

pub(crate) fn refuse_existing(path: &Path) -> CliResult<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "'{}' already exists; use --overwrite to replace it",
            path.display()
        )
        .into());
    }
    Ok(())
}

/// The first and last name missing at each break in the numbers of sorted volume paths.
pub(crate) fn gaps(paths: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let pairs = paths.windows(2);
    pairs
        .filter_map(|pair| volume_name::missing_between(&pair[0], &pair[1]))
        .collect()
}

/// The volume's place in its set; a self-extracting first volume has none.
fn volume_sort_key(path: &Path) -> Option<usize> {
    volume_name::parse(path)
        .filter(|name| !name.self_extracting)?
        .index
}

#[cfg(test)]
mod tests {
    use super::*;
    use rars::volume_name::VolumeNaming;

    #[test]
    fn generated_volume_names_observe_format_boundaries() {
        let first = Path::new("dir/set.rar");
        for (input, expected) in [
            ("set.RAR", "set.part1.RAR"),
            ("set.Rar", "set.part1.Rar"),
            ("set.PART009.RAR", "set.part001.RAR"),
            ("set.part.rar", "set.part.part1.rar"),
            ("set.partx.rar", "set.partx.part1.rar"),
            ("set", "set.part1.rar"),
            ("set.bin", "set.bin.part1.rar"),
            ("set.part2.part3.rar", "set.part2.part1.rar"),
        ] {
            assert_eq!(
                volume_name::for_writing(Path::new(input), VolumeNaming::Part, 0, 2).unwrap(),
                Path::new(expected)
            );
        }
        assert_eq!(
            volume_name::for_writing(first, VolumeNaming::Part, 9, 100).unwrap(),
            Path::new("dir/set.part010.rar")
        );
        assert!(volume_name::for_writing(Path::new("/"), VolumeNaming::Part, 0, 1).is_none());
    }

    #[test]
    fn volume_indices_reject_invalid_and_out_of_range_names() {
        for (name, expected) in [
            ("set.rar", Some(0)),
            ("set.R99", Some(100)),
            ("set.s00", Some(101)),
            ("set.Z99", Some(900)),
            ("set.q00", None),
            ("set.part2.rar", Some(1)),
            ("set.part0.rar", None),
            ("set.part.rar", None),
            ("set.partx.rar", None),
            ("set.part999999999999999999999999999999.rar", None),
            ("set.rx0", None),
            ("set.r100", None),
            ("set.txt", None),
            ("set", None),
            ("/", None),
        ] {
            assert_eq!(volume_sort_key(Path::new(name)), expected, "{name}");
        }
        let mut paths = vec![
            PathBuf::from("set.part10.rar"),
            PathBuf::from("set.part2.rar"),
            PathBuf::from("set.part1.rar"),
        ];
        sort_volume_paths(&mut paths);
        assert_eq!(
            paths,
            ["set.part1.rar", "set.part2.rar", "set.part10.rar"].map(PathBuf::from)
        );
    }

    #[test]
    fn gaps_in_volume_numbers_name_the_missing_volumes() {
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        for (names, missing) in [
            (
                &["d/data.r02", "d/data.r09"][..],
                &[("d/data.r03", "d/data.r08")][..],
            ),
            (
                &["SET.RAR", "SET.R00", "SET.R02", "SET.R03"],
                &[("SET.R01", "SET.R01")],
            ),
            (
                &["set.part01.rar", "set.part04.rar", "set.part06.rar"],
                &[
                    ("set.part02.rar", "set.part03.rar"),
                    ("set.part05.rar", "set.part05.rar"),
                ],
            ),
            // Unnumbered or unrelated names, and a complete set, have none.
            (&["set.rar", "set.r00", "set.r01"], &[]),
            (&["a.rar", "b.rar"], &[]),
            (&["one.rar", "two.r05"], &[]),
            (&["lone.rar"], &[]),
            (&[], &[]),
        ] {
            let missing = missing
                .iter()
                .map(|(first, last)| (first.into(), last.into()));
            assert_eq!(
                gaps(&paths(names)),
                missing.collect::<Vec<_>>(),
                "{names:?}"
            );
        }
    }

    #[test]
    fn malformed_suffixes_and_equal_indices_have_deterministic_order() {
        assert_eq!(volume_sort_key(Path::new("set.part")), None);
        assert_eq!(volume_sort_key(Path::new("set.partx")), None);
        let mut paths = [
            PathBuf::from("set.part01.rar"),
            PathBuf::from("set.part1.rar"),
        ];
        let expected = paths.clone();
        paths.reverse();
        sort_volume_paths(&mut paths);
        assert_eq!(paths, expected);
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let name = Path::new(OsStr::from_bytes(b"set.part\xff.rar"));
            assert_eq!(volume_sort_key(name), None);
            assert_eq!(
                volume_sort_key(Path::new(OsStr::from_bytes(b"set.\xff"))),
                None
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_volume_names_remain_distinct() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::scratch::case("native-volume-names");
        let raw_names = crate::scratch::supports_raw_byte_names(&dir);
        let first = dir.join(OsStr::from_bytes(if raw_names {
            b"set-\xff.part01.rar"
        } else {
            "set-\u{fffd}.part01.rar".as_bytes()
        }));
        let second = dir.join(OsStr::from_bytes(if raw_names {
            b"set-\xff.part02.rar"
        } else {
            "set-\u{fffd}.part02.rar".as_bytes()
        }));
        let other = dir.join(OsStr::from_bytes(if raw_names {
            b"set-\xfe.part01.rar"
        } else {
            "set-\u{fffc}.part01.rar".as_bytes()
        }));
        for path in [&first, &second, &other] {
            fs::write(path, []).unwrap();
        }
        assert_eq!(
            volume_name::find_set(&first),
            vec![first.clone(), second.clone()]
        );
        assert_eq!(
            volume_name::for_writing(&first, VolumeNaming::Part, 1, 2).unwrap(),
            second
        );
        assert_eq!(volume_name::find_set(&other), vec![other]);
    }
}
