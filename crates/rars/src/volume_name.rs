//! The names RAR gives the volumes of a set: derived from the first volume's path, and found
//! again from any volume's.

use crate::ArchiveVersion;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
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
/// Part numbers are as wide as `total` needs, as rar's are, so a set of 9 ends in `.part9.rar`
/// and one of 10 starts at `.part01.rar`. A part number in `first` gives the least width, so
/// `set.part01.rar` names itself in any set of up to 99. `None` when old-style names run out after `.z99`, or when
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
            let width = total.to_string().len().max(part_width(first).unwrap_or(1));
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

/// The set `volume` belongs to: the files beside it named as its volumes, in volume order.
///
/// Every volume of a set finds the same files. Volumes that are missing are passed over, which
/// [`VolumeName::index`] of each path tells. Only names are read, but for a self-extracting first
/// volume: `.exe` and `.sfx` files are other programs' too, so one that `volume` doesn't name
/// itself is taken only if no `.rar` starts the set and it holds an archive.
///
/// A set numbered `.r00` on goes past `.r99` only without a break, since `.z01` is also a split
/// zip's. `volume` alone comes back when it has no volume's name, or nothing goes with it.
pub fn find_set(volume: &Path) -> Vec<PathBuf> {
    let set = beside(volume);
    if set.is_empty() {
        return vec![volume.to_path_buf()];
    }
    set.into_iter().map(|place| place.path).collect()
}

/// [`find_set`] for a caller that lists the folder itself: `files` are the names in it, and
/// `there` is whether `volume` is one of them. A self-extracting first volume may be some other
/// program, which is left to check.
pub fn find_set_among(
    volume: &Path,
    files: impl IntoIterator<Item = OsString>,
    there: bool,
) -> Vec<PathBuf> {
    named_as_set(volume, files.into_iter().collect(), there)
        .into_iter()
        .map(|place| place.path)
        .collect()
}

/// The first volume of the set in which `volume` is a later one, or `None` if it is missing, or a
/// volume between the two is, as unrar goes back only through volumes that are there. `None` too
/// for a first volume, whose folder isn't read.
pub fn find_first(volume: &Path) -> Option<PathBuf> {
    is_later(volume)
        .then(|| first_of(volume, &beside(volume)))
        .flatten()
}

/// [`find_first`] for a caller that lists the folder itself: `files` are the names in it.
/// A first volume that isn't named `.rar` may be some other program, which is left to check.
pub fn find_first_among(
    volume: &Path,
    files: impl IntoIterator<Item = OsString>,
) -> Option<PathBuf> {
    is_later(volume)
        .then(|| {
            let set = named_as_set(volume, files.into_iter().collect(), true);
            first_of(volume, &set)
        })
        .flatten()
}

fn is_later(volume: &Path) -> bool {
    parse(volume).is_some_and(|name| name.index.is_some_and(|index| index > 0))
}

/// The set `volume` belongs to, empty where it goes with none of the files beside it.
fn beside(volume: &Path) -> Vec<Place> {
    if parse(volume).is_none() {
        return Vec::new();
    }
    let directory = volume
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let files = entries.flatten().map(|entry| entry.file_name()).collect();
    let mut set = named_as_set(volume, files, fs::symlink_metadata(volume).is_ok());
    set.retain(|place| {
        !place.self_extracting
            || place.path == volume
            || crate::detect::find_archive_start_in_file(&place.path)
                .is_ok_and(|start| start.is_some())
    });
    set
}

/// A file's place in a set.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    index: usize,
    self_extracting: bool,
    path: PathBuf,
}

impl Place {
    /// Where `path` goes in the set that shares `base`, if it does.
    fn in_set(path: PathBuf, base: &[u8], naming: VolumeNaming) -> Option<Self> {
        let name = parse(&path)?;
        let index = match naming {
            VolumeNaming::Part if name.naming == naming && name.base == base => name.index?,
            // Whatever `base` is, `base.rar` comes before `base.r00`: `set.part01.rar` does too.
            VolumeNaming::Old if stem(&path)? == base => match name.naming {
                VolumeNaming::Old => name.index.unwrap_or(0),
                VolumeNaming::Part => 0,
            },
            _ => return None,
        };
        Some(Self {
            index,
            self_extracting: name.self_extracting,
            path,
        })
    }
}

/// The file name without its extension, for any name [`parse`] reads.
fn stem(path: &Path) -> Option<&[u8]> {
    let name = crate::filename::native_bytes(path.file_name()?).ok()?;
    name.len().checked_sub(4).map(|end| &name[..end])
}

/// Those of `files` that make up the set of `volume`, by name alone and in volume order. `there`
/// is whether `volume` is one of them, if perhaps in a case of its own that the file system ignores.
fn named_as_set(volume: &Path, files: Vec<OsString>, there: bool) -> Vec<Place> {
    let own = volume.file_name().unwrap_or_default();
    let listed = files.iter().any(|file| file == own);
    let volume = files
        .iter()
        .find(|file| there && !listed && file.eq_ignore_ascii_case(own))
        .map_or(volume.to_path_buf(), |file| volume.with_file_name(file));
    let Some(name) = parse(&volume) else {
        return Vec::new();
    };
    let sharing = |base: &[u8], naming| {
        let mut set: Vec<Place> = files
            .iter()
            .filter_map(|file| Place::in_set(volume.with_file_name(file), base, naming))
            .collect();
        set.sort();
        set
    };
    let mut naming = name.naming;
    let mut set = sharing(name.base, naming);
    if naming == VolumeNaming::Part && set.len() <= 1 {
        let old = stem(&volume).map_or(Vec::new(), |stem| sharing(stem, VolumeNaming::Old));
        if old.len() > 1 {
            naming = VolumeNaming::Old;
            set = old;
        }
    }
    let plain_first = set
        .iter()
        .any(|place| place.index == 0 && !place.self_extracting);
    let has_later = set.iter().any(|place| place.index > 0);
    set.retain(|place| match (place.index, place.self_extracting) {
        (0, true) if name.self_extracting => place.path == volume,
        (0, true) => has_later && !plain_first,
        (0, false) => !name.self_extracting,
        (_, self_extracting) => !self_extracting,
    });
    if naming == VolumeNaming::Old {
        let mut previous = None;
        set.retain(|place| {
            let kept = place.index <= 100 || previous == Some(place.index - 1);
            if kept {
                previous = Some(place.index);
            }
            kept
        });
    }
    if there && !set.iter().any(|place| place.path == volume) {
        return Vec::new();
    }
    set
}

/// The volume of `set` from whose name RAR numbers on, through files that are there, to `volume`.
fn first_of(volume: &Path, set: &[Place]) -> Option<PathBuf> {
    let naming = parse(volume)?.naming;
    let own = volume.file_name()?;
    let there: HashSet<&Path> = set.iter().map(|place| place.path.as_path()).collect();
    let reaches = |first: &Path| {
        (1..set.len().max(2))
            .map_while(|index| {
                match naming {
                    VolumeNaming::Part => part_style(first, index, part_width(first)?),
                    VolumeNaming::Old => old_style(first, index),
                }
                .filter(|next| there.contains(next.as_path()))
            })
            .any(|next| {
                next.file_name()
                    .is_some_and(|next| next.eq_ignore_ascii_case(own))
            })
    };
    set.iter()
        .filter(|place| place.index == 0)
        .find(|place| reaches(&place.path))
        .map(|place| place.path.clone())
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

/// Counts up the number in `path`, for a set that its headers say is named by parts.
pub(crate) fn count_on(path: &Path, index: usize) -> Option<PathBuf> {
    renumbered(path, number_in(path)?.checked_add(index)?)
}

/// [`find_first`] for a set that [`count_on`] names, which only its headers can tell.
#[doc(hidden)]
pub fn find_first_counted(volume: &Path) -> Option<PathBuf> {
    first_counted(volume, |path| {
        let other_program = parse(path).is_some_and(|name| name.self_extracting)
            && !crate::detect::find_archive_start_in_file(path).is_ok_and(|start| start.is_some());
        path.is_file() && !other_program
    })
}

/// [`find_first_among`] for a set that [`count_on`] names.
pub(crate) fn find_first_counted_among(volume: &Path, files: &[OsString]) -> Option<PathBuf> {
    first_counted(volume, |path| {
        files
            .iter()
            .any(|file| Some(file.as_os_str()) == path.file_name())
    })
}

fn first_counted(volume: &Path, there: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let own = number_in(volume).filter(|&own| own > 1)?;
    let plain = renumbered(volume, 1)?;
    let self_extracting = ["exe", "sfx"].map(|extension| plain.with_extension(extension));
    let first = std::iter::once(plain)
        .chain(self_extracting)
        .find(|first| there(first) && count_on(first, own - 1).as_deref() == Some(volume))?;
    (1..own - 1)
        .all(|index| count_on(&first, index).is_some_and(|between| there(&between)))
        .then_some(first)
}

fn number_in(path: &Path) -> Option<usize> {
    let name = crate::filename::native_bytes(path.file_name()?).ok()?;
    std::str::from_utf8(&name[counted_digits(name)?])
        .ok()?
        .parse()
        .ok()
}

fn renumbered(path: &Path, number: usize) -> Option<PathBuf> {
    let name = crate::filename::native_bytes(path.file_name()?).ok()?;
    let digits = counted_digits(name)?;
    let (before, after) = (&name[..digits.start], &name[digits.end..]);
    // Only a first volume is self-extracting, or goes without an extension.
    let (after, extension) = match after.len().checked_sub(4) {
        Some(at) if is_sfx_extension(&after[at..]) => (&after[..at], ".rar"),
        _ if !name.contains(&b'.') => (after, ".rar"),
        _ => (after, ""),
    };
    let number = format!("{number:0width$}", width = digits.len());
    let renamed = [before, number.as_bytes(), after, extension.as_bytes()].concat();
    Some(path.with_file_name(crate::filename::native_string(&renamed).ok()?))
}

/// The last number, or the one before it where both follow the same dot.
fn counted_digits(name: &[u8]) -> Option<std::ops::Range<usize>> {
    let number_before = |end: usize| {
        let last = name[..end].iter().rposition(u8::is_ascii_digit)?;
        let digits = name[..=last]
            .iter()
            .rev()
            .take_while(|byte| byte.is_ascii_digit());
        Some(last + 1 - digits.count()..last + 1)
    };
    let last = number_before(name.len())?;
    let dot = name[..last.start].iter().rposition(|&byte| byte == b'.');
    let before = dot.and_then(|dot| number_before(last.start).filter(|digits| digits.start > dot));
    Some(before.unwrap_or(last))
}

/// The first and last volumes missing between two of a set, which a self-extracting first volume
/// is part of. `None` when `after` follows on, or their names are not of one set.
#[doc(hidden)]
pub fn missing_between(before: &Path, after: &Path) -> Option<(PathBuf, PathBuf)> {
    let (earlier, later) = (parse(before)?, parse(after)?);
    if (earlier.naming, earlier.base) != (later.naming, later.base) {
        return None;
    }
    let first = earlier.index?.checked_add(1)?;
    let last = later.index?.checked_sub(1)?;
    if first > last {
        return None;
    }
    let name = |index| match part_width(before) {
        Some(width) => part_style(before, index, width),
        None => old_style(before, index),
    };
    Some((name(first)?, name(last)?))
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
    fn a_number_in_a_name_counts_up_as_rar_counts_it() {
        for (name, index, expected) in [
            ("x_1.rar", 1, "x_2.rar"),
            ("x_9.rar", 2, "x_11.rar"),
            ("x_09.rar", 1, "x_10.rar"),
            ("x_1.RAR", 1, "x_2.RAR"),
            ("x_1.cbr", 1, "x_2.cbr"),
            ("x_1.exe", 1, "x_2.rar"),
            ("x_1", 1, "x_2.rar"),
            ("x.001", 1, "x.002"),
            ("x_1.001", 1, "x_1.002"),
            ("x.part0.rar", 1, "x.part1.rar"),
            ("X.PART4.RAR", 1, "X.PART5.RAR"),
            ("x.part1.exe", 1, "x.part2.rar"),
            ("2020.movie.rar", 1, "2021.movie.rar"),
            ("s01e02_x264.rar", 1, "s01e02_x265.rar"),
            ("x3of4.rar", 1, "x3of5.rar"),
            ("9.rar", 1, "10.rar"),
            ("x1a2b3.rar", 1, "x1a2b4.rar"),
            // After a dot, the last number but one.
            ("x.1a2b3.rar", 1, "x.1a3b3.rar"),
            ("x.1a2b3c4.rar", 1, "x.1a2b4c4.rar"),
            ("x.1.2.rar", 1, "x.1.3.rar"),
            ("m.part1of6.x.rar", 1, "m.part2of6.x.rar"),
            ("show.s01e02.web.rar", 1, "show.s02e02.web.rar"),
            ("x_1.a1b2", 1, "x_1.a2b2"),
            ("x.3of4.rar", 1, "x.4of4.rar"),
            ("a7.part1_3.rar", 1, "a7.part2_3.rar"),
            ("x.part1.3.rar", 1, "x.part1.4.rar"),
            ("a7.part_3.rar", 1, "a7.part_4.rar"),
        ] {
            let next = count_on(&Path::new("d1").join(name), index);
            assert_eq!(next, Some(Path::new("d1").join(expected)), "{name}");
        }
        assert_eq!(count_on(Path::new("d1/x.rar"), 1), None);
        let past = Path::new("99999999999999999999999.rar");
        assert_eq!(count_on(past, 1), None);
    }

    #[test]
    fn a_numbered_set_goes_back_to_number_one_through_every_volume() {
        for (volume, there, expected) in [
            ("x_3.rar", &["x_1.rar", "x_2.rar"][..], Some("x_1.rar")),
            ("x_03.rar", &["x_01.rar", "x_02.rar"], Some("x_01.rar")),
            ("x.003", &["x.001", "x.002"], Some("x.001")),
            ("x_3.rar", &["x_1.exe", "x_2.rar"], Some("x_1.exe")),
            ("x_2.rar", &["x_0.rar", "x_1.rar"], Some("x_1.rar")),
            ("x.003", &["x.exe", "x.002"], None),
            ("x_3.rar", &["x_1.rar"], None),
            ("x_03.rar", &["x_1.rar", "x_02.rar"], None),
            ("x_11.rar", &["x_09.rar", "x_10.rar"], None),
            ("x_1.rar", &["x_0.rar"], None),
            ("x_0.rar", &["x_1.rar"], None),
            ("x.rar", &["x_1.rar"], None),
        ] {
            let found = first_counted(Path::new(volume), |path| {
                there.iter().any(|name| path == Path::new(name))
            });
            assert_eq!(found.as_deref(), expected.map(Path::new), "{volume}");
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
            (1, 0, "dir/set.part1.rar"),
            (9, 8, "dir/set.part9.rar"),
            (10, 0, "dir/set.part01.rar"),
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
        for (first, total, expected) in [
            ("set.part1.rar", 3, "set.part2.rar"),
            ("set.part1.rar", 12, "set.part02.rar"),
            ("set.part01.rar", 3, "set.part02.rar"),
            ("set.part01.rar", 100, "set.part002.rar"),
            ("set.part001.rar", 3, "set.part002.rar"),
        ] {
            assert_eq!(
                for_writing(Path::new(first), VolumeNaming::Part, 1, total).as_deref(),
                Some(Path::new(expected)),
                "{first} {total}"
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
        for total in [1, 9, 10, 99, 100, 101, 1000] {
            for index in 0..total {
                let path = for_writing(Path::new("Set.rar"), VolumeNaming::Part, index, total)
                    .expect("part name");
                let name = parse(&path).expect("parses");
                assert_eq!(
                    (name.base, name.naming, name.index, name.self_extracting),
                    (&b"Set"[..], VolumeNaming::Part, Some(index), false)
                );
                assert_eq!(name.width, total.to_string().len(), "{total}");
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

    #[test]
    fn discovery_starts_from_a_self_extracting_first_volume() {
        let dir = crate::scratch::case("volume-discovery-sfx");
        for name in [
            "set.part1.sfx",
            "set.part2.rar",
            "set.part3.rar",
            "old.exe",
            "old.r00",
            "old.r01",
            "OLD.EXE",
            "other.part2.rar",
        ] {
            fs::write(dir.join(name), []).unwrap();
        }
        assert_eq!(
            find_set(&dir.join("set.part1.sfx")),
            ["set.part1.sfx", "set.part2.rar", "set.part3.rar"].map(|name| dir.join(name))
        );
        assert_eq!(
            find_set(&dir.join("old.exe")),
            ["old.exe", "old.r00", "old.r01"].map(|name| dir.join(name))
        );
        let lone = dir.join("lone.exe");
        assert_eq!(find_set(&lone), vec![lone]);
    }

    #[test]
    fn discovery_takes_letters_past_r_only_when_the_set_reaches_them() {
        let dir = crate::scratch::case("volume-discovery-rolled-letters");
        let mut long = vec![dir.join("long.rar")];
        long.extend((1..=102).map(|index| old_style(&dir.join("long.rar"), index).unwrap()));
        for path in &long {
            fs::write(path, []).unwrap();
        }
        for name in ["short.rar", "short.r00", "short.s01", "short.z01"] {
            fs::write(dir.join(name), []).unwrap();
        }
        assert_eq!(find_set(&dir.join("long.rar")), long);
        assert_eq!(
            find_set(&dir.join("short.rar")),
            vec![dir.join("short.rar"), dir.join("short.r00")]
        );
    }

    #[test]
    fn discovery_falls_back_and_excludes_invalid_part_numbers() {
        let dir = crate::scratch::case("volume-discovery-fallbacks");
        for name in [
            "set.part1.rar",
            "set.part02.rar",
            "set.part0.rar",
            "set.partx.rar",
            "set.part999999999999999999999999999999.rar",
            "other.part1.rar",
        ] {
            fs::write(dir.join(name), []).unwrap();
        }
        assert_eq!(
            find_set(&dir.join("set.part1.rar")),
            vec![dir.join("set.part1.rar"), dir.join("set.part02.rar")]
        );
        for path in [
            dir.join("not-a-volume.bin"),
            dir.join("absent.rar"),
            dir.join("missing-parent/set.rar"),
            PathBuf::from("/"),
        ] {
            assert_eq!(find_set(&path), vec![path]);
        }
        assert_eq!(
            find_set(Path::new("not-a-volume.bin")),
            vec![PathBuf::from("not-a-volume.bin")]
        );
    }

    #[test]
    fn a_set_does_not_merge_case_distinct_bases() {
        let dir = crate::scratch::case("rars-volume-case");
        let lower = dir.join("setup.rar");
        let upper = dir.join("Setup.rar");
        fs::write(&lower, []).unwrap();
        fs::write(&upper, []).unwrap();

        let discovered = find_set(&lower);

        assert_eq!(discovered, vec![lower]);
    }

    #[test]
    fn a_set_does_not_merge_part_and_plain_rar_names() {
        let dir = crate::scratch::case("rars-volume-style");
        let plain = dir.join("setup.rar");
        let part = dir.join("setup.part1.rar");
        fs::write(&plain, []).unwrap();
        fs::write(&part, []).unwrap();

        let discovered = find_set(&plain);

        assert_eq!(discovered, vec![plain]);
    }

    fn touch(dir: &Path, names: &[&str]) {
        for name in names {
            fs::write(dir.join(name), []).unwrap();
        }
    }

    #[test]
    fn every_volume_finds_its_set_and_no_other_file() {
        let dir = crate::scratch::case("volume-set-from-any");
        let sets = [
            &["set.part1.rar", "set.part2.rar", "set.part3.rar"][..],
            &["set.rar", "set.r00", "set.r01"],
            &["SET.RAR", "SET.R00"],
            // As RAR 2.9 and 4 number a set started under this name.
            &["odd.part01.rar", "odd.part01.r00", "odd.part01.r01"],
            &["other.part2.rar", "other.part4.rar"],
        ];
        touch(&dir, &["set.rar"]);
        // Where the file system ignores case, the two sets would be the same files.
        let upper = if dir.join("SET.RAR").exists() {
            dir.join("upper")
        } else {
            dir.to_path_buf()
        };
        fs::create_dir_all(&upper).unwrap();
        let folder = |set: &[&str]| if set[0] == "SET.RAR" { &*upper } else { &*dir };
        for set in sets {
            touch(folder(set), set);
        }
        // A split zip's, another program, and names that fit no set.
        touch(
            &dir,
            &[
                "set.zip",
                "set.z01",
                "set.z02",
                "set.exe",
                "set.part1.exe",
                "set.part2.txt",
            ],
        );
        for set in sets {
            let expected: Vec<_> = set.iter().map(|name| folder(set).join(name)).collect();
            for path in &expected {
                assert_eq!(find_set(path), expected, "{}", path.display());
                let first = expected
                    .first()
                    .filter(|first| *first != path && !set[0].starts_with("other"));
                assert_eq!(find_first(path).as_ref(), first, "{}", path.display());
            }
        }
        let split_zip = dir.join("set.z01");
        assert_eq!(find_set(&split_zip), [split_zip.as_path()]);
        assert_eq!(find_first(&split_zip), None);
    }

    #[test]
    fn a_later_volume_finds_a_self_extracting_first_only_where_it_is_an_archive() {
        let dir = crate::scratch::case("volume-set-sfx-first");
        let stubbed = [&[0; 64][..], crate::detect::RAR50_SIGNATURE].concat();
        for (first, later) in [
            ("part.part1.exe", "part.part2.rar"),
            ("part.part1.sfx", "part.part2.rar"),
            ("old.exe", "old.r00"),
        ] {
            touch(&dir, &[later]);
            let (first, later) = (dir.join(first), dir.join(later));
            fs::write(&first, b"MZ some other program").unwrap();
            assert_eq!(find_set(&later), [later.as_path()]);
            assert_eq!(find_first(&later), None);
            fs::write(&first, &stubbed).unwrap();
            assert_eq!(find_set(&later), [first.clone(), later.clone()]);
            assert_eq!(find_first(&later).as_ref(), Some(&first));
            // Not where a `.rar` starts the set, though named itself it does.
            let plain = first.with_extension("rar");
            fs::write(&plain, []).unwrap();
            assert_eq!(find_set(&later), [plain.clone(), later.clone()]);
            assert_eq!(find_first(&later).as_ref(), Some(&plain));
            assert_eq!(find_set(&first), [first.clone(), later.clone()]);
            fs::remove_file(plain).unwrap();
            fs::remove_file(first).unwrap();
        }
    }

    #[test]
    fn going_back_to_the_first_volume_needs_every_name_between() {
        let among = |volume: &str, files: &[&str]| {
            find_first_among(Path::new(volume), files.iter().map(OsString::from))
                .map(|first| first.into_os_string().into_string().unwrap())
        };
        let first = |name: &str| Some(name.to_string());
        let set = ["set.part1.rar", "set.part2.rar", "set.part3.rar"];
        assert_eq!(among("dir/set.part3.rar", &set), first("dir/set.part1.rar"));
        assert_eq!(among("set.part1.rar", &set), None);
        assert_eq!(among("set.part3.rar", &[set[0], set[2]]), None);
        assert_eq!(among("set.part3.rar", &set[1..]), None);
        // RAR goes on from the first volume's own digits and case.
        assert_eq!(
            among("a.part02.rar", &["a.part1.rar", "a.part02.rar"]),
            None
        );
        assert_eq!(among("a.r00", &["a.RAR", "a.r00"]), None);
        assert_eq!(
            find_first_among(
                Path::new("a.part10.rar"),
                (1..=10).map(|part| format!("a.part{part}.rar").into())
            ),
            Some(PathBuf::from("a.part1.rar"))
        );
        assert_eq!(among("a.r01", &["a.exe", "a.r00", "a.r01"]), first("a.exe"));
        // Where the file system ignores case, a volume may not be listed as it was named.
        assert_eq!(among("SET.PART2.rar", &set), first("set.part1.rar"));
        assert_eq!(among("set.txt", &set), None);
    }
}
