//! Repair of a volume set from its recovery volumes (`.rev` files), RAR 3 and
//! RAR 5 alike.

use crate::rar15_40::Rev3Volume;
use crate::rar50::Rev5Volume;
use crate::volume_name::{self, VolumeNaming};
use crate::{Error, Result};
use std::path::{Path, PathBuf};

/// What [`VolumeRepair::repair_to`] did about one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VolumeRepairState {
    /// It was missing or damaged, and is built from the others.
    Rebuilt,
    /// It is the volume that was given, and passed a check.
    Intact,
    /// It is the volume that was given, and nothing could check it: its end
    /// block has no CRC of the volume, or its headers are encrypted, and there
    /// was no recovery volume to spare. RAR 3 only; RAR 5 recovery volumes
    /// hold a checksum of every volume.
    Unchecked,
}

impl VolumeRepairState {
    /// `rebuilt`, `intact` or `unchecked`, for bindings.
    pub fn name(self) -> &'static str {
        match self {
            Self::Rebuilt => "rebuilt",
            Self::Intact => "intact",
            Self::Unchecked => "unchecked",
        }
    }
}

/// One volume of a repaired set.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RepairedVolume<'a> {
    /// The volume's place in the set, counting the first as 0.
    pub index: usize,
    pub state: VolumeRepairState,
    pub data: &'a [u8],
}

/// Rebuilds the missing and damaged volumes of a set from its recovery
/// volumes: RAR 3 or 4 ones, or RAR 5 and later ones, told apart by content.
///
/// The whole set is held in memory, along with the volumes rebuilt.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut repair = rars::VolumeRepair::new();
/// for name in ["set.part1.rar", "set.part3.rar", "set.part1.rev"] {
///     repair.add(Some(name.as_ref()), std::fs::read(name)?)?;
/// }
/// std::fs::create_dir("repaired")?;
/// repair.repair_to(|volume| {
///     let path = std::path::Path::new("repaired").join(repair.volume_name(volume.index)?);
///     Ok(std::fs::write(path, volume.data)?)
/// })?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default)]
pub struct VolumeRepair {
    /// How many files were added, of any kind.
    added: usize,
    volumes: Vec<(Option<PathBuf>, Vec<u8>)>,
    rev3: Vec<Rev3Volume>,
    rev5: Vec<Rev5Volume>,
    damaged: Vec<(usize, Error)>,
    damaged_names: Vec<String>,
}

impl VolumeRepair {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a file of the set, in any order: a volume, damaged or not, or a
    /// recovery volume. A recovery volume too damaged to use is left out of the
    /// repair and listed in [`Self::damaged_recovery`]. Fails on a RAR 3 recovery volume
    /// made for a set of another size.
    ///
    /// `name` is the file's name or path; nothing is read from there. It gives
    /// the volume's place in a RAR 3 set. Without a name that does, that is
    /// read from the volume's own headers, unless it has none that say or they
    /// are encrypted. Old-style RAR 3 recovery volumes (`set_4_2_1.rev`) are
    /// described by their name alone, so they need one. RAR 5 volumes are
    /// placed by checksum. A volume that cannot be placed is left out, as if
    /// missing, and so is a damaged recovery volume without a name that no
    /// longer looks like one.
    pub fn add(&mut self, name: Option<&Path>, data: Vec<u8>) -> Result<()> {
        let position = self.added;
        self.added += 1;
        if Rev5Volume::has_signature(&data) {
            match Rev5Volume::parse(&data) {
                Ok(volume) => self.rev5.push(volume),
                Err(error) => self.leave_out(position, name, error),
            }
        } else if name.map_or_else(|| Rev3Volume::has_trailer(&data), is_rev_name) {
            match Rev3Volume::parse(name, data) {
                Ok(volume) => {
                    if self.rev3.first().is_some_and(|first| {
                        (first.data_count, first.recovery_count)
                            != (volume.data_count, volume.recovery_count)
                    }) {
                        return Err(Error::InvalidHeader(
                            "RAR 3 REV volume metadata differs across files",
                        ));
                    }
                    self.rev3.push(volume);
                }
                Err(error) => self.leave_out(position, name, error),
            }
        } else {
            self.volumes.push((name.map(Path::to_path_buf), data));
        }
        Ok(())
    }

    fn leave_out(&mut self, position: usize, name: Option<&Path>, error: Error) {
        self.damaged.push((position, error));
        self.damaged_names.push(match name {
            Some(name) => name.display().to_string(),
            None => format!("file {}", position + 1),
        });
    }

    /// The recovery volumes too damaged to use, each by its place among the
    /// files added, counting from 0, with what is wrong with it.
    pub fn damaged_recovery(&self) -> &[(usize, Error)] {
        &self.damaged
    }

    /// Names the recovery volumes left out, as they may be what was missing.
    fn without_damaged(&self, error: Error) -> Error {
        if self.damaged.is_empty() {
            return error;
        }
        Error::DamagedRecoveryVolumes {
            files: self.damaged_names.clone(),
            source: Box::new(error),
        }
    }

    /// A file name for volume `index` of the repaired set, following the name
    /// of the first volume added with one, in its case too: `set.part2.rar`,
    /// `SET.PART2.RAR` or `set.r00`. They are `repaired.part1.rar` and on when
    /// it does not name a volume. An index past the last volume gives the name
    /// a longer set goes on with.
    ///
    /// Fails without a usable recovery volume, as the volume count sets the
    /// width of part numbers.
    pub fn volume_name(&self, index: usize) -> Result<String> {
        let total = self.volume_count()?;
        let given = self.volumes.iter().find_map(|(name, _)| name.as_deref());
        Ok(repaired_name(given, index, total))
    }

    /// How many volumes the set has, as its recovery volumes say.
    pub fn volume_count(&self) -> Result<usize> {
        match (self.rev5.first(), self.rev3.first()) {
            (Some(rev), None) => Ok(usize::from(rev.data_count)),
            (None, Some(rev)) => Ok(rev.data_count),
            (None, None) => Err(match self.damaged.first() {
                Some((_, error)) => self.without_damaged(error.clone()),
                None => Error::InvalidArgument("volume repair requires at least one .rev file"),
            }),
            (Some(_), Some(_)) => Err(Error::InvalidArgument(
                "RAR 3 and RAR 5 recovery volumes are not of one set",
            )),
        }
    }

    /// Hands every volume of the set to `write` in order, rebuilt or as it was
    /// given.
    ///
    /// A RAR 5 volume is damaged when it does not match the size and checksum
    /// in the recovery volumes. A RAR 3 one is when it cannot be read as a
    /// volume, or does not match the CRC its end block may carry; a recovery
    /// volume no missing or damaged volume needs checks the rest: one alone
    /// shows that something is wrong, two also find the damaged volume. A
    /// rebuilt RAR 3 volume with encrypted headers keeps the zeros that pad it
    /// to the length of a recovery volume.
    ///
    /// Fails before the first write when more volumes are missing or damaged
    /// than can be rebuilt, or when RAR 3 volumes do not match the recovery
    /// volumes and it is not clear which is wrong. The error is [`Error::DamagedRecoveryVolumes`] when
    /// recovery volumes were left out.
    pub fn repair_to<F>(&self, mut write: F) -> Result<()>
    where
        F: FnMut(RepairedVolume<'_>) -> Result<()>,
    {
        let total = self.volume_count()?;
        let mut writing = false;
        self.repair_volumes(total, |volume| {
            writing = true;
            write(volume)
        })
        .map_err(|error| {
            if writing {
                error
            } else {
                self.without_damaged(error)
            }
        })
    }

    fn repair_volumes<F>(&self, total: usize, mut write: F) -> Result<()>
    where
        F: FnMut(RepairedVolume<'_>) -> Result<()>,
    {
        let mut slots = vec![None; total];
        if let Some(first) = self.rev5.first() {
            for (name, data) in &self.volumes {
                if let Some(index) = first.place(name.as_deref().and_then(named_index), data) {
                    slots[index] = Some(data.as_slice());
                }
            }
            return crate::rar50::repair_rev5_volumes_to(&slots, &self.rev5, |index, data| {
                let state = match slots[index] {
                    Some(_) => VolumeRepairState::Intact,
                    None => VolumeRepairState::Rebuilt,
                };
                write(RepairedVolume { index, state, data })
            });
        }

        for (name, data) in &self.volumes {
            let index = match name.as_deref().and_then(named_index) {
                Some(index) => Some(index),
                None => recorded_index(data),
            };
            if let Some(slot) = index.and_then(|index| slots.get_mut(index)) {
                *slot = Some(data.as_slice());
            }
        }
        let recovery: Vec<(usize, &[u8])> = self
            .rev3
            .iter()
            .map(|volume| (volume.index, volume.payload.as_slice()))
            .collect();
        crate::rar15_40::repair_rev3_volumes_with_states_to(
            &slots,
            self.rev3.first().map_or(0, |first| first.recovery_count),
            &recovery,
            |index, state, data| write(RepairedVolume { index, state, data }),
        )
    }
}

fn is_rev_name(name: &Path) -> bool {
    name.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("rev"))
}

/// The volume's place in its set by its file name; a self-extracting first
/// volume's name does not tell it from any other program.
fn named_index(name: &Path) -> Option<usize> {
    volume_name::parse(name)
        .filter(|name| !name.self_extracting)?
        .index
}

/// The volume's place in its set by its headers.
fn recorded_index(data: &[u8]) -> Option<usize> {
    let archive = crate::ArchiveReader::read(data).ok()?;
    // An archive that is no volume counts as the first.
    archive
        .is_volume()
        .then(|| archive.volume_index())??
        .try_into()
        .ok()
}

fn repaired_name(given: Option<&Path>, index: usize, total: usize) -> String {
    let fallback = || format!("repaired.part{}.rar", index + 1);
    let Some(given) = given
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
    else {
        return fallback();
    };
    let path = Path::new(given);
    match volume_name::parse(path).filter(|name| !name.self_extracting) {
        Some(name) if name.naming == VolumeNaming::Part => {
            let width = name.width.max(total.to_string().len());
            let (stem, extension) = given.split_at(given.len() - ".rar".len());
            let tag = &stem[..name.base.len() + ".part".len()];
            format!("{tag}{:0width$}{extension}", index + 1)
        }
        Some(_) => {
            let first = if given.to_ascii_lowercase().ends_with(".rar") {
                path.to_path_buf()
            } else {
                let upper = given.rsplit('.').next().is_some_and(|extension| {
                    extension.starts_with(|c: char| c.is_ascii_uppercase())
                });
                path.with_extension(if upper { "RAR" } else { "rar" })
            };
            volume_name::old_style(&first, index)
                .and_then(|name| name.into_os_string().into_string().ok())
                .unwrap_or_else(fallback)
        }
        None => fallback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repaired_names_preserve_part_width_and_use_safe_fallbacks() {
        for (input, index, count, expected) in [
            ("dir/Set.PART009.RAR", 1, 1200, "Set.PART0002.RAR"),
            ("SET.Part1.rar", 1, 2, "SET.Part2.rar"),
            ("SET.RAR", 1, 3, "SET.R00"),
            ("SET.R01", 0, 3, "SET.RAR"),
            ("SET.R01", 2, 3, "SET.R01"),
            ("set.partx.rar", 1, 2, "set.partx.r00"),
            ("set.part.rar", 0, 2, "set.part.rar"),
            ("set.part1.bin", 0, 2, "repaired.part1.rar"),
            ("set.rar", 101, 200, "set.s00"),
            ("set.rar", 901, 1000, "repaired.part902.rar"),
            ("set.r01", 2, 3, "set.r01"),
            ("set.rXX", 0, 2, "repaired.part1.rar"),
            ("set.rev", 0, 2, "repaired.part1.rar"),
            ("set.binlong", 0, 2, "repaired.part1.rar"),
            ("set", 0, 2, "repaired.part1.rar"),
            ("/", 0, 2, "repaired.part1.rar"),
        ] {
            assert_eq!(
                repaired_name(Some(Path::new(input)), index, count),
                expected,
                "{input}"
            );
        }
        assert_eq!(repaired_name(None, 1, 2), "repaired.part2.rar");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let path = Path::new(std::ffi::OsStr::from_bytes(b"set-\xff.rar"));
            assert_eq!(repaired_name(Some(path), 0, 2), "repaired.part1.rar");
        }
    }

    #[test]
    fn volumes_are_placed_by_both_naming_styles_but_not_as_programs() {
        for (name, index) in [
            ("archive.part1.rar", Some(0)),
            ("dir/archive.part4.rar", Some(3)),
            ("archive.part1foo.rar", None),
            ("archive.part1", None),
            ("archive.rar", Some(0)),
            ("archive.r02", Some(3)),
            ("archive.exe", None),
            ("archive.part1.sfx", None),
        ] {
            assert_eq!(named_index(Path::new(name)), index, "{name}");
        }
    }

    #[test]
    fn recovery_volume_names_end_in_rev_in_any_case() {
        assert!(is_rev_name(Path::new("set.REV")));
        assert!(!is_rev_name(Path::new("set")));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let path = Path::new(std::ffi::OsStr::from_bytes(b"set.\xff"));
            assert!(!is_rev_name(path));
        }
    }

    #[cfg(feature = "recovery")]
    mod sets {
        use super::*;
        use VolumeRepairState::{Intact, Rebuilt, Unchecked};

        fn fixture(name: &str) -> Vec<u8> {
            std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .join(name),
            )
            .unwrap()
        }

        fn repaired(repair: &VolumeRepair) -> Result<Vec<(VolumeRepairState, Vec<u8>)>> {
            let mut out = Vec::new();
            repair.repair_to(|volume| {
                assert_eq!(volume.index, out.len());
                out.push((volume.state, volume.data.to_vec()));
                Ok(())
            })?;
            Ok(out)
        }

        #[test]
        fn a_set_without_names_is_told_apart_and_placed_by_content() {
            for (prefix, total) in [
                ("rar50/multivol_rev", 5),
                ("rar15_40/rar300/rev_newstyle", 4),
            ] {
                let part = |index: usize| fixture(&format!("{prefix}.part{index}.rar"));
                let mut repair = VolumeRepair::new();
                repair
                    .add(None, fixture(&format!("{prefix}.part1.rev")))
                    .unwrap();
                for index in (1..=total).rev().filter(|&index| index != 2) {
                    repair.add(None, part(index)).unwrap();
                }
                // Neither format can place this, so it takes no volume's slot.
                repair.add(None, vec![0; part(1).len()]).unwrap();
                assert_eq!(repair.volume_count(), Ok(total));
                for index in 0..=total {
                    let name = format!("repaired.part{}.rar", index + 1);
                    assert_eq!(repair.volume_name(index), Ok(name));
                }
                let expected: Vec<_> = (1..=total)
                    .map(|index| (if index == 2 { Rebuilt } else { Intact }, part(index)))
                    .collect();
                assert_eq!(repaired(&repair).unwrap(), expected, "{prefix}");
            }
        }

        #[test]
        fn rar_5_volumes_under_each_others_names_go_by_checksum() {
            let part = |index: usize| fixture(&format!("rar50/multivol_rev.part{index}.rar"));
            let mut repair = VolumeRepair::new();
            for (name, index) in [("a.part1.rar", 3), ("a.part3.rar", 1), ("a.part4.rar", 5)] {
                repair.add(Some(Path::new(name)), part(index)).unwrap();
            }
            for index in 1..=2 {
                repair
                    .add(
                        None,
                        fixture(&format!("rar50/multivol_rev.part{index}.rev")),
                    )
                    .unwrap();
            }
            assert_eq!(repair.volume_name(1).unwrap(), "a.part2.rar");
            let states = [Intact, Rebuilt, Intact, Rebuilt, Intact];
            let expected: Vec<_> = states.into_iter().zip((1..=5).map(part)).collect();
            assert_eq!(repaired(&repair).unwrap(), expected);
        }

        #[test]
        fn old_style_recovery_volumes_go_by_their_names() {
            let part =
                |index: usize| fixture(&format!("rar15_40/rar300/rev_oldstyle.part{index}.rar"));
            let rev = fixture("rar15_40/rar300/rev_oldstyle.part4_2_1.rev");
            let mut repair = VolumeRepair::new();
            for index in [1, 3, 4] {
                let name = format!("in/set.part{index}.rar");
                repair.add(Some(Path::new(&name)), part(index)).unwrap();
            }
            // Nothing in the file itself says what it is.
            repair.add(None, rev.clone()).unwrap();
            assert!(matches!(
                repair.volume_name(0),
                Err(Error::InvalidArgument(_))
            ));
            repair
                .add(Some(Path::new("in/set_4_2_1.rev")), rev)
                .unwrap();
            assert_eq!(repair.volume_name(1).unwrap(), "set.part2.rar");
            let states = [Unchecked, Rebuilt, Unchecked, Unchecked];
            let expected: Vec<_> = states.into_iter().zip((1..=4).map(part)).collect();
            assert_eq!(repaired(&repair).unwrap(), expected);
        }

        #[test]
        fn recovery_volumes_of_different_sets_are_refused() {
            let mut repair = VolumeRepair::new();
            assert!(matches!(
                repair.repair_to(|_| panic!("nothing to write")),
                Err(Error::InvalidArgument(_))
            ));
            repair
                .add(Some(Path::new("set_3_2_1.rev")), vec![])
                .unwrap();
            for name in ["set_3_3_2.rev", "set_4_2_2.rev"] {
                assert!(
                    matches!(
                        repair.add(Some(Path::new(name)), vec![]),
                        Err(Error::InvalidHeader(_))
                    ),
                    "{name}"
                );
            }
            assert_eq!(repair.damaged_recovery(), []);
            repair
                .add(None, fixture("rar50/multivol_rev.part1.rev"))
                .unwrap();
            assert!(matches!(
                repair.volume_name(0),
                Err(Error::InvalidArgument(_))
            ));
        }

        #[test]
        fn damaged_recovery_volumes_stop_only_a_repair_that_needs_them() {
            for (prefix, total, signed) in [
                ("rar50/multivol_rev", 5, true),
                ("rar15_40/rar300/rev_newstyle", 4, false),
            ] {
                let part = |index: usize| fixture(&format!("{prefix}.part{index}.rar"));
                let good = fixture(&format!("{prefix}.part1.rev"));
                let bad = fixture(&format!("{prefix}.part2.rev"));
                let mut flipped = bad.clone();
                let middle = flipped.len() - 100;
                flipped[middle] ^= 1;
                // What tells the file's format: a signature, or a trailer.
                let mut wrecked = bad;
                let trailer = wrecked.len() - 7;
                wrecked[if signed { 0..7 } else { trailer..trailer + 7 }].fill(0xa5);
                for bad in [flipped, wrecked] {
                    // The date is not an old-style name's numbers.
                    let name = Path::new("in/set_24_12_22.part2.rev");
                    let mut repair = VolumeRepair::new();
                    repair.add(None, part(1)).unwrap();
                    repair.add(Some(name), bad.clone()).unwrap();
                    assert_eq!(repair.damaged_recovery().len(), 1, "{prefix}");
                    assert_eq!(repair.damaged_recovery()[0].0, 1);
                    let names_it = |error: Error| {
                        assert!(
                            matches!(&error, Error::DamagedRecoveryVolumes { files, source }
                                if *files == [name.display().to_string()]
                                    && source.kind() == error.kind()),
                            "{error:?}"
                        );
                        assert!(error.to_string().contains("set_24_12_22.part2.rev"));
                    };
                    names_it(repair.volume_count().unwrap_err());

                    repair.add(None, good.clone()).unwrap();
                    for index in 3..total {
                        repair.add(None, part(index)).unwrap();
                    }
                    names_it(repaired(&repair).unwrap_err());

                    repair.add(None, part(total)).unwrap();
                    let expected: Vec<_> = (1..=total)
                        .map(|index| (if index == 2 { Rebuilt } else { Intact }, part(index)))
                        .collect();
                    assert_eq!(repaired(&repair).unwrap(), expected, "{prefix}");
                    // The caller's own error is no fault of theirs.
                    let error = repair.repair_to(|_| Err(Error::Cancelled));
                    assert_eq!(error, Err(Error::Cancelled));
                }
            }
        }

        #[test]
        fn a_damaged_recovery_volume_without_a_name_goes_by_its_place() {
            let mut damaged = fixture("rar50/multivol_rev.part1.rev");
            *damaged.last_mut().unwrap() ^= 1;
            let mut repair = VolumeRepair::new();
            repair.add(None, vec![]).unwrap();
            repair.add(None, damaged).unwrap();
            assert!(matches!(
                repair.damaged_recovery(),
                [(
                    1,
                    Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. })
                )]
            ));
            let error = repair
                .repair_to(|_| panic!("nothing to write"))
                .unwrap_err();
            assert_eq!(error.kind(), crate::ErrorKind::ChecksumMismatch);
            assert!(error.to_string().ends_with("'file 2'"), "{error}");
        }
    }
}
