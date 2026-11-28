//! The names RAR gives the volumes of a set, derived from the first volume's path.

use crate::ArchiveVersion;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// How a set names its volume files.
pub enum VolumeNaming {
    /// `name.part01.rar`, `name.part02.rar`, ...
    Part,
    /// `name.rar`, `name.r00`, `name.r01`, ...
    Old,
}

impl VolumeNaming {
    /// The naming this crate's writers give a set written as `version`: part names for RAR 5
    /// and RAR 7, old-style names for earlier versions.
    pub fn of(version: ArchiveVersion) -> Self {
        match version {
            ArchiveVersion::Rar50 | ArchiveVersion::Rar70 => Self::Part,
            _ => Self::Old,
        }
    }
}

/// Volume `index` of a `total`-volume set being written, named from the first volume's path.
///
/// Part numbers are two digits wide, or as wide as `total` needs, so a set of 100 runs
/// `.part001.rar` to `.part100.rar`. `None` when old-style names run out after `.z99`, or when
/// part names need a file name `first` lacks.
pub fn for_writing(
    first: &Path,
    naming: VolumeNaming,
    index: usize,
    total: usize,
) -> Option<PathBuf> {
    match naming {
        VolumeNaming::Old => old_style(first, index),
        VolumeNaming::Part => {
            let width = total.to_string().len().max(2);
            part_style(first, index, width)
        }
    }
}

/// What a volume's file name says about its place in a set; see [`parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeName<'a> {
    /// The name the set's volumes share, as written: before `.partN` or the extension.
    pub base: &'a [u8],
    pub naming: VolumeNaming,
    /// The volume's place in the set, counting the first as 0. `None` for `.part0.rar`, a part
    /// number too large to count, or a `.part` tag not followed by just a number, which fits
    /// neither style.
    pub index: Option<usize>,
    /// The digit count of a part number, 0 for an old-style name.
    pub width: usize,
    /// Named `.exe` or `.sfx` rather than `.rar`, as only a self-extracting first volume is.
    pub self_extracting: bool,
}

/// Reads a volume's place in its set from its file name, case-insensitively: `name.partN.rar`,
/// or `name.rar` then `.r00` to `.z99`. A `.exe` or `.sfx` name reads as `.rar` would, marked
/// [`VolumeName::self_extracting`]. `None` for any other name, and for a name the platform
/// can't represent as bytes.
pub fn parse(path: &Path) -> Option<VolumeName<'_>> {
    let file_name = crate::filename::native_bytes(path.file_name()?).ok()?;
    let (stem, self_extracting) = match file_name.len().checked_sub(4) {
        Some(start) if file_name[start..].eq_ignore_ascii_case(b".rar") => {
            (&file_name[..start], false)
        }
        Some(start) if is_sfx_extension(&file_name[start..]) => (&file_name[..start], true),
        Some(start) if file_name[start] == b'.' => {
            let index = old_style_index(&file_name[start + 1..])?;
            return Some(VolumeName {
                base: &file_name[..start],
                naming: VolumeNaming::Old,
                index: Some(index),
                width: 0,
                self_extracting: false,
            });
        }
        _ => return None,
    };
    let (base, naming, index, width) = match part_number(stem) {
        Some((base, digits)) => {
            // All ASCII digits, so only a number too large for usize fails to parse.
            let number = std::str::from_utf8(digits).ok()?.parse::<usize>().ok();
            let index = number.and_then(|number| number.checked_sub(1));
            (base, VolumeNaming::Part, index, digits.len())
        }
        None if part_tag(stem).is_some() => (stem, VolumeNaming::Old, None, 0),
        None => (stem, VolumeNaming::Old, Some(0), 0),
    };
    Some(VolumeName {
        base,
        naming,
        index,
        width,
        self_extracting,
    })
}

/// Volume `index` as `.r00` on, rolling `.r99` to `.s00` up to `.z99` as rar 4.2's `-vn` does; upper case follows the first extension's.
pub fn old_style(first: &Path, index: usize) -> Option<PathBuf> {
    let Some(number) = index.checked_sub(1) else {
        return Some(first.to_path_buf());
    };
    let step = u8::try_from(number / 100)
        .ok()
        .filter(|&step| step <= b'z' - b'r')?;
    let upper = first
        .extension()
        .and_then(|extension| extension.as_encoded_bytes().first())
        .is_some_and(u8::is_ascii_uppercase);
    let letter = if upper { b'R' } else { b'r' } + step;
    Some(first.with_extension(format!("{}{:02}", letter as char, number % 100)))
}

/// Volume `index` as `name.partN.rar`, keeping the first volume's `.RAR` case as RAR does.
/// A self-extracting first volume (`name.part1.exe`, `.sfx`) is followed by `.rar` volumes.
pub fn part_style(first: &Path, index: usize, width: usize) -> Option<PathBuf> {
    let file_name = crate::filename::native_bytes(first.file_name()?).ok()?;
    let (stem, suffix) = match split_rar_suffix(file_name) {
        (stem, "") => split_sfx_suffix(stem).unwrap_or((stem, "")),
        split => split,
    };
    let stem = part_number(stem).map_or(stem, |(base, _)| base);
    // Removing ASCII suffixes from a native name keeps it native.
    let mut name = crate::filename::native_string(stem).ok()?;
    let suffix = if suffix.is_empty() { ".rar" } else { suffix };
    name.push(format!(".part{:0width$}{suffix}", index + 1));
    Some(first.with_file_name(name))
}

/// The digit count of the first volume's `.partN.rar` (or `.partN.exe`) number, if it has one.
pub fn part_width(first: &Path) -> Option<usize> {
    parse(first)
        .filter(|name| name.naming == VolumeNaming::Part)
        .map(|name| name.width)
}

/// The volume index of an old-style extension without its dot, the reverse of [`old_style`].
fn old_style_index(extension: &[u8]) -> Option<usize> {
    let &[letter, tens, units] = extension else {
        return None;
    };
    let step = letter
        .to_ascii_lowercase()
        .checked_sub(b'r')
        .filter(|&step| step <= b'z' - b'r')?;
    if !tens.is_ascii_digit() || !units.is_ascii_digit() {
        return None;
    }
    Some(1 + usize::from(step) * 100 + usize::from(tens - b'0') * 10 + usize::from(units - b'0'))
}

/// `name.partN` and the `.rar` its later volumes take, when the name is `name.partN.exe` or `.sfx`.
fn split_sfx_suffix(file_name: &[u8]) -> Option<(&[u8], &'static str)> {
    let start = file_name.len().checked_sub(4)?;
    let (stem, extension) = file_name.split_at(start);
    if !is_sfx_extension(extension) {
        return None;
    }
    part_number(stem)?;
    let upper = extension.iter().all(|byte| !byte.is_ascii_lowercase());
    Some((stem, if upper { ".RAR" } else { ".rar" }))
}

/// `.exe` or `.sfx` in any case: the names RAR gives a self-extracting first volume.
pub fn is_sfx_extension(extension: &[u8]) -> bool {
    extension.eq_ignore_ascii_case(b".exe") || extension.eq_ignore_ascii_case(b".sfx")
}

/// The name without a trailing `.rar`, and that `.rar` as written (empty when absent).
fn split_rar_suffix(file_name: &[u8]) -> (&[u8], &str) {
    match file_name.len().checked_sub(4) {
        Some(start) if file_name[start..].eq_ignore_ascii_case(b".rar") => (
            &file_name[..start],
            std::str::from_utf8(&file_name[start..]).expect("ASCII suffix"),
        ),
        _ => (file_name, ""),
    }
}

fn part_number(stem: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = part_tag(stem)?;
    let digits = &stem[pos + 5..];
    (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit)).then(|| (&stem[..pos], digits))
}

fn part_tag(stem: &[u8]) -> Option<usize> {
    stem.windows(5)
        .rposition(|s| s.eq_ignore_ascii_case(b".part"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_style_names_roll_from_r99_to_s00_as_rar_4_does() {
        let first = Path::new("dir/set.rar");
        for (index, expected) in [
            (0, "dir/set.rar"),
            (1, "dir/set.r00"),
            (100, "dir/set.r99"),
            (101, "dir/set.s00"),
            (200, "dir/set.s99"),
            (201, "dir/set.t00"),
            (900, "dir/set.z99"),
        ] {
            assert_eq!(
                old_style(first, index).as_deref(),
                Some(Path::new(expected))
            );
        }
        assert_eq!(old_style(first, 901), None);
        assert_eq!(
            old_style(Path::new("SET.RAR"), 101).as_deref(),
            Some(Path::new("SET.S00"))
        );
        for (input, expected) in [
            ("set.RAR", "set.R00"),
            ("set.Rar", "set.R00"),
            ("set.rAR", "set.r00"),
            ("set", "set.r00"),
            ("set.sfx", "set.r00"),
            ("SET.sfx", "SET.r00"),
            ("SET.EXE", "SET.R00"),
        ] {
            assert_eq!(
                old_style(Path::new(input), 1).as_deref(),
                Some(Path::new(expected))
            );
        }
    }

    #[test]
    fn part_style_names_replace_the_first_part_number() {
        for (input, index, width, expected) in [
            ("set.part01.rar", 1, 2, "set.part02.rar"),
            ("set.part01.rar", 99, 2, "set.part100.rar"),
            ("set.part001.rar", 1, 3, "set.part002.rar"),
            ("set.RAR", 0, 2, "set.part01.RAR"),
            ("set.PART009.RAR", 0, 2, "set.part01.RAR"),
            ("set.part.rar", 0, 2, "set.part.part01.rar"),
            ("set", 0, 2, "set.part01.rar"),
            ("set.bin", 0, 2, "set.bin.part01.rar"),
            ("set.part2.part3.rar", 0, 2, "set.part2.part01.rar"),
            ("dir/set.rar", 9, 3, "dir/set.part010.rar"),
            ("set.part1.sfx", 1, 1, "set.part2.rar"),
            ("set.part01.exe", 12, 2, "set.part13.rar"),
            ("SET.part1.sfx", 1, 1, "SET.part2.rar"),
            ("SET.PART1.EXE", 1, 1, "SET.part2.RAR"),
            ("set.part1.tar.gz", 0, 2, "set.part1.tar.gz.part01.rar"),
            ("set.part1.bin", 0, 2, "set.part1.bin.part01.rar"),
        ] {
            assert_eq!(
                part_style(Path::new(input), index, width).as_deref(),
                Some(Path::new(expected)),
                "{input}"
            );
        }
        assert_eq!(part_style(Path::new("/"), 0, 2), None);
    }

    #[test]
    fn written_part_names_widen_with_the_set() {
        let first = Path::new("dir/set.rar");
        for (total, index, expected) in [
            (1, 0, "dir/set.part01.rar"),
            (9, 8, "dir/set.part09.rar"),
            (99, 98, "dir/set.part99.rar"),
            (100, 0, "dir/set.part001.rar"),
            (100, 99, "dir/set.part100.rar"),
            (1000, 999, "dir/set.part1000.rar"),
        ] {
            assert_eq!(
                for_writing(first, VolumeNaming::Part, index, total).as_deref(),
                Some(Path::new(expected)),
                "{total} {index}"
            );
        }
        assert_eq!(for_writing(Path::new("/"), VolumeNaming::Part, 0, 1), None);
        assert_eq!(
            for_writing(first, VolumeNaming::Old, 101, 102).as_deref(),
            Some(Path::new("dir/set.s00"))
        );
        assert_eq!(for_writing(first, VolumeNaming::Old, 901, 902), None);
        assert_eq!(VolumeNaming::of(ArchiveVersion::Rar50), VolumeNaming::Part);
        assert_eq!(VolumeNaming::of(ArchiveVersion::Rar70), VolumeNaming::Part);
        assert_eq!(VolumeNaming::of(ArchiveVersion::Rar40), VolumeNaming::Old);
        assert_eq!(VolumeNaming::of(ArchiveVersion::Rar14), VolumeNaming::Old);
    }

    #[test]
    fn written_names_parse_back_to_their_index() {
        for total in [1, 2, 99, 100, 101, 1000] {
            for index in 0..total {
                let path = for_writing(Path::new("Set.rar"), VolumeNaming::Part, index, total)
                    .expect("part name");
                let name = parse(&path).expect("parses");
                assert_eq!(
                    (name.base, name.naming, name.index, name.self_extracting),
                    (&b"Set"[..], VolumeNaming::Part, Some(index), false)
                );
                assert_eq!(name.width, total.to_string().len().max(2), "{total}");
            }
        }
        for first in ["Set.rar", "SET.RAR"] {
            for index in 0..=900 {
                let path =
                    for_writing(Path::new(first), VolumeNaming::Old, index, 901).expect("old name");
                let name = parse(&path).expect("parses");
                assert_eq!(
                    (name.naming, name.index, name.width),
                    (VolumeNaming::Old, Some(index), 0),
                    "{}",
                    path.display()
                );
                assert!(name.base.eq_ignore_ascii_case(b"set"));
            }
        }
    }

    #[test]
    fn parse_reads_the_set_and_place_from_a_name() {
        use VolumeNaming::{Old, Part};
        for (input, expected) in [
            ("set.rar", Some(("set", Old, Some(0), 0, false))),
            ("dir/set.RAR", Some(("set", Old, Some(0), 0, false))),
            ("set.r00", Some(("set", Old, Some(1), 0, false))),
            ("set.R99", Some(("set", Old, Some(100), 0, false))),
            ("set.s00", Some(("set", Old, Some(101), 0, false))),
            ("set.Z99", Some(("set", Old, Some(900), 0, false))),
            ("set.part1.r00", Some(("set.part1", Old, Some(1), 0, false))),
            ("set.q00", None),
            ("set.r100", None),
            ("set.rx0", None),
            ("set.part2.rar", Some(("set", Part, Some(1), 1, false))),
            ("Set.PART010.RAR", Some(("Set", Part, Some(9), 3, false))),
            (
                "set.part2.part3.rar",
                Some(("set.part2", Part, Some(2), 1, false)),
            ),
            ("set.part0.rar", Some(("set", Part, None, 1, false))),
            (
                "set.part999999999999999999999999999999.rar",
                Some(("set", Part, None, 30, false)),
            ),
            ("set.part.rar", Some(("set.part", Old, None, 0, false))),
            ("set.partx.rar", Some(("set.partx", Old, None, 0, false))),
            (
                "set.part1foo.rar",
                Some(("set.part1foo", Old, None, 0, false)),
            ),
            ("set.part1.sfx", Some(("set", Part, Some(0), 1, true))),
            ("SET.PART01.EXE", Some(("SET", Part, Some(0), 2, true))),
            ("set.exe", Some(("set", Old, Some(0), 0, true))),
            ("set.part1", None),
            ("set.part1.bin", None),
            ("set.txt", None),
            ("set", None),
            ("/", None),
        ] {
            let parsed = parse(Path::new(input)).map(|name| {
                (
                    std::str::from_utf8(name.base).unwrap(),
                    name.naming,
                    name.index,
                    name.width,
                    name.self_extracting,
                )
            });
            assert_eq!(parsed, expected, "{input}");
        }
    }

    #[test]
    fn part_width_counts_the_first_part_digits() {
        for (input, expected) in [
            ("set.part1.rar", Some(1)),
            ("set.part01.RAR", Some(2)),
            ("set.part001.rar", Some(3)),
            ("set.rar", None),
            ("set.part.rar", None),
            ("set.partx.rar", None),
            ("set.part01", None),
            ("set.part1.sfx", Some(1)),
            ("set.part01.EXE", Some(2)),
            ("set.part1.", None),
            ("set.part1.bin", None),
            ("set.exe", None),
        ] {
            assert_eq!(part_width(Path::new(input)), expected, "{input}");
        }
    }
}
