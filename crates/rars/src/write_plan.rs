//! What each format's writer can be asked for, and one place that says no.
//!
//! Capability is data here, keyed by format and by the shape of the archive
//! being built, and a refusal names the option, the format, and why.

use crate::error::{Error, Result};
use crate::features::{Feature, FeatureSet};
use crate::filter::FilterPolicy;
use crate::version::{ArchiveFamily, ArchiveVersion};

/// How the members of an archive are coded.
///
/// The three arms are the three questions a writer has to answer before it
/// touches a member.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberCoding {
    /// Store every member as it is.
    Stored,
    /// Compress, letting the writer decide how. The RAR 2.9 family looks for a
    /// filter unless PPMd was asked for; RAR 1.3 to 2.0 have none to look for.
    #[default]
    Compressed,
    /// Compress under a filter policy the caller named. RAR 2.9 and later only.
    Filtered(FilterPolicy),
}

impl MemberCoding {
    pub fn compresses(&self) -> bool {
        !matches!(self, Self::Stored)
    }

    pub fn is_filtered(&self) -> bool {
        matches!(self, Self::Filtered(_))
    }

    /// The coding a member gets at `level`. Level 0 stores every member, as
    /// `--store` does, whether or not the archive is solid, so it is written
    /// as a stored member is: from the caller's bytes or its source, never
    /// from a copy of them.
    pub(crate) fn at_level(&self, level: Option<u8>) -> &Self {
        match self {
            Self::Compressed if level == Some(0) => &Self::Stored,
            coding => coding,
        }
    }

    /// The shape of archive this coding produces, so validation and the
    /// capability table are asked the same question the writer will answer.
    pub fn shape(&self) -> PlanShape {
        PlanShape::new()
            .compressed(self.compresses())
            .filtered(self.is_filtered())
    }
}

/// How far back a writer's window has to reach to cover the members it holds
/// when the caller names no dictionary. A solid run is one stream, so its
/// window reaches back across every member; an independent member only looks
/// inside itself. A member of unknown length counts as `u64::MAX`.
pub(crate) fn dictionary_reach(sizes: impl IntoIterator<Item = u64>, solid: bool) -> u64 {
    let sizes = sizes.into_iter();
    if solid {
        sizes.fold(0, u64::saturating_add)
    } else {
        sizes.max().unwrap_or(0)
    }
}

/// What kind of archive is being built. Capability answers depend on this as
/// well as on the format: RAR 2.0 to 4.x take a recovery record in a single
/// archive but not in a volume set, for instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PlanShape {
    pub compressed: bool,
    pub volumes: bool,
    pub filtered: bool,
}

impl PlanShape {
    pub const fn new() -> Self {
        Self {
            compressed: false,
            volumes: false,
            filtered: false,
        }
    }

    pub const fn compressed(mut self, compressed: bool) -> Self {
        self.compressed = compressed;
        self
    }

    pub const fn volumes(mut self, volumes: bool) -> Self {
        self.volumes = volumes;
        self
    }

    pub const fn filtered(mut self, filtered: bool) -> Self {
        self.filtered = filtered;
        self
    }

    /// Every combination, for exhaustively checking capability answers.
    pub fn all() -> Vec<Self> {
        let mut shapes = Vec::with_capacity(8);
        for compressed in [false, true] {
            for volumes in [false, true] {
                for filtered in [false, true] {
                    shapes.push(Self {
                        compressed,
                        volumes,
                        filtered,
                    });
                }
            }
        }
        shapes
    }
}

pub use crate::writer_option::WriterOption;

/// The features this format can honour for an archive of this shape.
///
/// Deliberately blind to what the caller asked for.
pub fn supported_features(target: ArchiveVersion, shape: PlanShape) -> FeatureSet {
    FeatureSet {
        solid: supports(target, WriterOption::Feature(Feature::Solid), shape),
        header_encryption: supports(
            target,
            WriterOption::Feature(Feature::HeaderEncryption),
            shape,
        ),
        quick_open: supports(target, WriterOption::Feature(Feature::QuickOpen), shape),
        blake2sp: supports(target, WriterOption::Feature(Feature::Blake2sp), shape),
    }
}

/// Whether this format's writer can honour `option` for an archive of this
/// shape.
pub fn supports(target: ArchiveVersion, option: WriterOption, shape: PlanShape) -> bool {
    if !cfg!(feature = "encryption")
        && matches!(
            option,
            WriterOption::Password | WriterOption::Feature(Feature::HeaderEncryption)
        )
    {
        return false;
    }

    let family = target.family();
    match option {
        // Solid means compressing members against each other, so there has to
        // be compression for it to mean anything. RAR 5 still writes a stored
        // archive marked solid.
        WriterOption::Feature(Feature::Solid) => {
            shape.compressed || family == ArchiveFamily::Rar50Plus
        }
        WriterOption::Feature(Feature::HeaderEncryption) => matches!(
            target,
            ArchiveVersion::Rar29
                | ArchiveVersion::Rar30
                | ArchiveVersion::Rar40
                | ArchiveVersion::Rar50
                | ArchiveVersion::Rar70
        ),
        // No volume writer emits the quick-open index. With encrypted headers
        // its data is encrypted under the header key, as RAR does.
        WriterOption::Feature(Feature::QuickOpen) => {
            family == ArchiveFamily::Rar50Plus && !shape.volumes
        }
        // The hash record arrived with RAR 5.
        WriterOption::Feature(Feature::Blake2sp) => family == ArchiveFamily::Rar50Plus,
        WriterOption::CompressionLevel => true,
        // PPMd arrived with RAR 2.9 and left again with RAR 5. A split set
        // takes the automatic choice only: the volume writer is handed the
        // method, but asking for one across volumes has never been tested.
        WriterOption::CompressionMethod => target.is_rar29_format() && !shape.volumes,
        WriterOption::DictionarySize => !family_is(family, ArchiveFamily::Rar13),
        // RAR 1.3 and 1.5 have no filters at all; RAR 2.0 predates the VM. The
        // legacy volume writer is handed a policy, but a named filter across
        // a split set has never been tested, so a set searches on its own.
        WriterOption::Filter => {
            !matches!(
                target,
                ArchiveVersion::Rar13
                    | ArchiveVersion::Rar14
                    | ArchiveVersion::Rar15
                    | ArchiveVersion::Rar20
            ) && (family == ArchiveFamily::Rar50Plus || !shape.volumes)
        }
        // RAR 2.0 takes a PROTECT_HEAD block and the 2.9 format an `RR`
        // record. Each volume of a set would need its own, sized into the
        // volume, which the legacy volume writer does not do.
        WriterOption::RecoveryRecord => {
            cfg!(feature = "recovery")
                && (family == ArchiveFamily::Rar50Plus
                    || (matches!(
                        target,
                        ArchiveVersion::Rar20
                            | ArchiveVersion::Rar29
                            | ArchiveVersion::Rar30
                            | ArchiveVersion::Rar40
                    ) && !shape.volumes))
        }
        WriterOption::VolumeSize => true,
        // A CMT block goes in the first volume. An old-style comment has no
        // volume layout here, and the RAR 5 volume writer refuses comments.
        WriterOption::ArchiveComment => !shape.volumes || target.is_rar29_format(),
        // Embedded legacy file comments and RAR5 service comments are supported
        // for single archives; volume writers cannot retain their association.
        WriterOption::FileComment => !shape.volumes,
        WriterOption::ArchiveMetadata => family == ArchiveFamily::Rar50Plus && !shape.volumes,
        // RAR 1.3's volume writer has nowhere to carry the encryption state
        // from one volume to the next.
        WriterOption::Password => !(family_is(family, ArchiveFamily::Rar13) && shape.volumes),
        // Every writer compresses to a budget: RAR 5 sizes its blocks by
        // it, and the older ones use it to decide how many members to have in
        // flight. A RAR 1.3 set holds one member, so has nothing to decide.
        WriterOption::MemoryLimit => !(family_is(family, ArchiveFamily::Rar13) && shape.volumes),
        // Only the RAR 5 writer charges its codec and source allocations to
        // the ceiling, so only it can promise to stay under one.
        WriterOption::MaxMemory => family == ArchiveFamily::Rar50Plus,
        // RAR 5 spools its members; RAR 1.5 to 4.x spool a large one when the
        // output cannot seek back to patch its header, RAR 1.3 whatever the
        // output, a volume set included. A RAR 1.5 to 4.x set can always seek.
        WriterOption::TempDir => {
            family == ArchiveFamily::Rar50Plus
                || family_is(family, ArchiveFamily::Rar13)
                || (matches!(
                    target,
                    ArchiveVersion::Rar13
                        | ArchiveVersion::Rar14
                        | ArchiveVersion::Rar15
                        | ArchiveVersion::Rar20
                        | ArchiveVersion::Rar29
                        | ArchiveVersion::Rar30
                        | ArchiveVersion::Rar40
                ) && !shape.volumes)
        }
    }
}

const fn family_is(family: ArchiveFamily, other: ArchiveFamily) -> bool {
    matches!(
        (family, other),
        (ArchiveFamily::Rar13, ArchiveFamily::Rar13)
            | (ArchiveFamily::Rar15To40, ArchiveFamily::Rar15To40)
            | (ArchiveFamily::Rar50Plus, ArchiveFamily::Rar50Plus)
    )
}

/// Every format whose writer can honour `option` for an archive of this shape.
///
/// Computed rather than stored, so a writer that gains a feature does not leave
/// a stale list behind in an error message.
pub fn formats_supporting(option: WriterOption, shape: PlanShape) -> Vec<ArchiveVersion> {
    ArchiveVersion::ALL
        .into_iter()
        .filter(|&target| supports(target, option, shape))
        .collect()
}

/// Refuses the first feature this format cannot honour.
pub fn validate_features(
    target: ArchiveVersion,
    asked: FeatureSet,
    shape: PlanShape,
) -> Result<()> {
    if asked.header_encryption {
        crate::crypto::require_encryption()?;
    }

    match asked.first_unsupported(supported_features(target, shape)) {
        Some(feature) => Err(Error::UnsupportedWriterOption {
            target,
            option: WriterOption::Feature(feature),
            because: None,
        }),
        None => Ok(()),
    }
}

/// Refuses a compression level outside the range every format shares.
pub fn validate_compression_level(target: ArchiveVersion, level: Option<u8>) -> Result<()> {
    match level {
        None | Some(0..=5) => Ok(()),
        Some(_) => Err(Error::UnsupportedWriterOption {
            target,
            option: WriterOption::CompressionLevel,
            because: Some("levels run from 0 to 5"),
        }),
    }
}

/// Refuses a dictionary size this format's headers cannot record.
pub fn validate_dictionary_size(target: ArchiveVersion, size: u64) -> Result<()> {
    validate_option(target, WriterOption::DictionarySize, PlanShape::new())?;
    if target.family() == ArchiveFamily::Rar50Plus {
        crate::rar50::write::validate_dictionary_size(target, size)
    } else {
        crate::rar15_40::validate_dictionary_size(size)
    }
}

/// Refuses an option this format cannot honour for this shape of archive.
pub fn validate_option(
    target: ArchiveVersion,
    option: WriterOption,
    shape: PlanShape,
) -> Result<()> {
    if !cfg!(feature = "encryption")
        && matches!(
            option,
            WriterOption::Password | WriterOption::Feature(Feature::HeaderEncryption)
        )
    {
        return Err(Error::FeatureDisabled {
            feature: "encryption",
        });
    }
    if !cfg!(feature = "recovery") && matches!(option, WriterOption::RecoveryRecord) {
        return Err(Error::FeatureDisabled {
            feature: "recovery",
        });
    }
    if supports(target, option, shape) {
        Ok(())
    } else {
        Err(Error::UnsupportedWriterOption {
            target,
            option,
            because: None,
        })
    }
}

/// Refuses an archive comment password that would encrypt nothing: without a
/// comment, or in a format that can't encrypt one by itself. RAR 2.9 encrypts a
/// comment only along with the headers.
pub(crate) fn validate_comment_password(
    target: ArchiveVersion,
    password: &[u8],
    has_comment: bool,
    shape: PlanShape,
) -> Result<()> {
    crate::crypto::require_encryption()?;
    if password.is_empty() || !has_comment {
        return Err(Error::InvalidArgument(
            "an archive comment password needs a comment and must not be empty",
        ));
    }
    let takes_one = matches!(
        target,
        ArchiveVersion::Rar30
            | ArchiveVersion::Rar40
            | ArchiveVersion::Rar50
            | ArchiveVersion::Rar70
    );
    if !takes_one || shape.volumes {
        return Err(Error::InvalidArgument(
            "an archive comment password needs a single archive in RAR 3.0 or later",
        ));
    }
    Ok(())
}

/// Whether a compressed member should be written as stored bytes instead.
///
/// Compression that does not shrink a member costs the reader time for nothing.
/// The formats disagree about when that trade is worth making, so what differs
/// between them is parameters here rather than three separate rules.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StoreFallback {
    /// Members below this size stay compressed. Where a stored member costs
    /// enough header of its own, swapping a small one can lose more than the
    /// compression was wasting.
    pub(crate) min_size: u64,
    /// Whether a solid member may be swapped. RAR 5 runs one dictionary across
    /// every member and cannot go back on what it has already fed in; the
    /// RAR 1.5 family rebuilds its encoder at that point instead.
    pub(crate) allow_solid: bool,
    /// A filter the caller named is not discarded because the result did not
    /// shrink. They asked for it.
    pub(crate) filter_requested: bool,
}

impl StoreFallback {
    pub(crate) const fn new() -> Self {
        Self {
            min_size: 0,
            allow_solid: false,
            filter_requested: false,
        }
    }

    pub(crate) const fn min_size(mut self, size: u64) -> Self {
        self.min_size = size;
        self
    }

    pub(crate) const fn allow_solid(mut self, allow: bool) -> Self {
        self.allow_solid = allow;
        self
    }

    pub(crate) const fn filter_requested(mut self, requested: bool) -> Self {
        self.filter_requested = requested;
        self
    }

    pub(crate) fn applies(&self, solid: bool, unpacked: u64, packed: u64) -> bool {
        if packed < unpacked || self.filter_requested {
            return false;
        }
        if solid && !self.allow_solid {
            return false;
        }
        unpacked >= self.min_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The capability table and the validator have to agree everywhere, or a
    /// caller can be told an option is available and then refused it.
    #[test]
    fn asking_and_validating_agree_for_every_combination() {
        for target in ArchiveVersion::ALL {
            for option in WriterOption::ALL {
                for shape in PlanShape::all() {
                    let supported = supports(target, option, shape);
                    let validated = validate_option(target, option, shape);
                    assert_eq!(
                        supported,
                        validated.is_ok(),
                        "{target} {option:?} {shape:?}: supports={supported} validate={validated:?}"
                    );
                    if let Err(Error::UnsupportedWriterOption { option: named, .. }) = validated {
                        assert_eq!(named, option, "the refusal named the wrong option");
                    }
                }
            }
        }
    }

    #[test]
    fn dictionary_sizes_are_told_apart_by_format() {
        use ArchiveVersion::*;
        for (size, formats) in [
            (64 << 10, vec![Rar15, Rar20, Rar29, Rar30, Rar40]),
            (
                4 << 20,
                vec![Rar15, Rar20, Rar29, Rar30, Rar40, Rar50, Rar70],
            ),
            (8 << 20, vec![Rar50, Rar70]),
            (3 << 20, vec![Rar70]),
            (100_000, vec![]),
            (8 << 30, vec![Rar70]),
        ] {
            let accepting: Vec<_> = ArchiveVersion::ALL
                .into_iter()
                .filter(|&target| validate_dictionary_size(target, size).is_ok())
                .collect();
            assert_eq!(accepting, formats, "{size}");
        }
    }

    /// The options table of `docs/writer-limits.md`, so a writer that gains or
    /// loses an option has to update it too.
    #[test]
    #[cfg(all(feature = "encryption", feature = "recovery"))]
    fn writer_limits_table_matches_what_each_format_supports() {
        let doc = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/writer-limits.md");
        // The published crate carries this test but not the document.
        let Ok(doc) = std::fs::read_to_string(doc) else {
            return;
        };
        let columns = [
            ("solid", WriterOption::Feature(Feature::Solid)),
            ("password", WriterOption::Password),
            (
                "encrypted headers",
                WriterOption::Feature(Feature::HeaderEncryption),
            ),
            ("recovery record", WriterOption::RecoveryRecord),
            ("`--memory-limit`", WriterOption::MemoryLimit),
            ("`--temp-dir`", WriterOption::TempDir),
        ];
        let cells = |line: &str| -> Vec<String> {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_string())
                .collect()
        };
        let options = doc
            .split("\n## Options\n")
            .nth(1)
            .expect("an options table");
        let mut rows = options
            .lines()
            .skip_while(|line| !line.starts_with('|'))
            .take_while(|line| line.starts_with('|'))
            .map(cells);
        let header = rows.next().unwrap();
        assert_eq!(header[..2], ["format", "archive"]);
        let names: Vec<_> = columns.iter().map(|(name, _)| *name).collect();
        assert_eq!(header[2..], names);

        let mut documented = Vec::new();
        for row in rows.skip(1) {
            let shapes: &[bool] = match row[1].as_str() {
                "single" => &[false],
                "volumes" => &[true],
                "either" => &[false, true],
                other => panic!("unknown kind of archive {other:?}"),
            };
            for format in row[0].split(", ") {
                // The document names one format for those that behave alike.
                let targets: &[ArchiveVersion] = match format {
                    "`rar14`" => &[ArchiveVersion::Rar13, ArchiveVersion::Rar14],
                    "`rar15`" => &[ArchiveVersion::Rar15],
                    "`rar20`" => &[ArchiveVersion::Rar20],
                    "`rar40`" => &[
                        ArchiveVersion::Rar29,
                        ArchiveVersion::Rar30,
                        ArchiveVersion::Rar40,
                    ],
                    "`rar50`" => &[ArchiveVersion::Rar50],
                    "`rar70`" => &[ArchiveVersion::Rar70],
                    other => panic!("unknown format {other}"),
                };
                for &target in targets {
                    for &volumes in shapes {
                        let shape = PlanShape::new().compressed(true).volumes(volumes);
                        for ((name, option), cell) in columns.iter().zip(&row[2..]) {
                            let supported = supports(target, *option, shape);
                            assert_eq!(
                                cell,
                                if supported { "yes" } else { "no" },
                                "{name} for {target}, volumes: {volumes}"
                            );
                        }
                        documented.push((target, volumes));
                    }
                }
            }
        }
        for target in ArchiveVersion::ALL {
            for volumes in [false, true] {
                let rows = documented.iter().filter(|row| **row == (target, volumes));
                assert_eq!(rows.count(), 1, "rows for {target}, volumes: {volumes}");
            }
        }
    }

    /// A refusal is only useful if it can point somewhere, so every option has
    /// to be available on at least one format.
    #[test]
    fn every_option_is_supported_by_some_format() {
        for option in WriterOption::ALL {
            assert!(!option.name().is_empty());
            let disabled = match option {
                WriterOption::Password | WriterOption::Feature(Feature::HeaderEncryption) => {
                    !cfg!(feature = "encryption")
                }
                WriterOption::RecoveryRecord => !cfg!(feature = "recovery"),
                _ => false,
            };
            assert_eq!(
                PlanShape::all()
                    .into_iter()
                    .any(|shape| !formats_supporting(option, shape).is_empty()),
                !disabled,
                "{option:?} must have a supporting format exactly when its capability is enabled"
            );
        }
    }

    #[test]
    fn feature_capability_matches_the_per_option_answer() {
        for target in ArchiveVersion::ALL {
            for shape in PlanShape::all() {
                let features = supported_features(target, shape);
                for feature in Feature::ALL {
                    assert_eq!(
                        feature_of(features, feature),
                        supports(target, WriterOption::Feature(feature), shape),
                        "{target} {feature:?} {shape:?}"
                    );
                }
            }
        }
    }

    fn feature_of(set: FeatureSet, feature: Feature) -> bool {
        match feature {
            Feature::Solid => set.solid,
            Feature::HeaderEncryption => set.header_encryption,
            Feature::QuickOpen => set.quick_open,
            Feature::Blake2sp => set.blake2sp,
        }
    }

    #[test]
    fn a_member_is_only_stored_when_compressing_it_gained_nothing() {
        let plain = StoreFallback::new();
        assert!(plain.applies(false, 100, 100));
        assert!(plain.applies(false, 100, 120));
        assert!(!plain.applies(false, 100, 99));

        // A named filter survives a result that did not shrink.
        assert!(!plain.filter_requested(true).applies(false, 100, 200));

        // Solid is refused unless the format can rebuild its chain.
        assert!(!plain.applies(true, 100, 100));
        assert!(plain.allow_solid(true).applies(true, 100, 100));

        // The floor keeps small members compressed.
        let floored = plain.min_size(1024);
        assert!(!floored.applies(false, 1023, 1023));
        assert!(floored.applies(false, 1024, 1024));
    }

    #[test]
    fn a_level_above_five_is_refused_by_name() {
        let refused = validate_compression_level(ArchiveVersion::Rar50, Some(9));
        assert!(matches!(
            refused,
            Err(Error::UnsupportedWriterOption {
                option: WriterOption::CompressionLevel,
                ..
            })
        ));
        assert!(validate_compression_level(ArchiveVersion::Rar50, Some(5)).is_ok());
        assert!(validate_compression_level(ArchiveVersion::Rar50, None).is_ok());
    }
}
