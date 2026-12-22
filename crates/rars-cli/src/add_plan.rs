//! Turning a library refusal into one the user can act on.
//!
//! The library knows which formats can do what and says so in its own words:
//! "header encryption is not supported by rar15". The user asked for that with
//! a flag, so the flag is what they need to see, along with a format that would
//! have worked. Both come from the library's own capability data, so the two
//! cannot drift the way a hand-maintained list of messages does.

use crate::cli::TargetFormat;
use crate::error::CliError;
use rars::{ArchiveVersion, Feature, FilterKind, PlanShape, WriterOption};

/// The flag that asks for `option`, as this command's arguments spell it.
///
/// Exhaustive over `WriterOption`, so a new one has to be given a flag here
/// before the CLI will build.
pub(crate) fn flag_for(option: WriterOption, asked: &AskedFilters) -> &'static str {
    match option {
        WriterOption::Feature(Feature::Solid) => "--solid",
        WriterOption::Feature(Feature::HeaderEncryption) => "--encrypt-headers",
        WriterOption::Feature(Feature::QuickOpen) => "--quick-open",
        WriterOption::Feature(Feature::Blake2sp) => "--blake2sp",
        WriterOption::CompressionLevel => "--level",
        WriterOption::CompressionMethod => "--ppmd",
        WriterOption::DictionarySize => "--dict-size",
        WriterOption::Filter => asked.flag(),
        WriterOption::RecoveryRecord => "--recovery-percent",
        WriterOption::VolumeSize => "--volume-size",
        WriterOption::ArchiveComment => "--comment",
        WriterOption::FileComment => "--file-comment",
        WriterOption::ArchiveMetadata => "--archive-name",
        WriterOption::Password => "--password",
        WriterOption::MemoryLimit => "--memory-limit",
        WriterOption::MaxMemory => "--max-memory",
        WriterOption::TempDir => "--temp-dir",
        // WriterOption is non_exhaustive in the library, so this arm cannot be
        // dropped, but every variant above is named deliberately.
        _ => "that option",
    }
}

/// Which filter flag the user typed, so a refusal names it rather than listing
/// every filter flag that exists.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AskedFilters {
    pub(crate) delta: bool,
    pub(crate) e8: bool,
    pub(crate) e8e9: bool,
    pub(crate) itanium: bool,
    pub(crate) rgb: bool,
    pub(crate) audio: bool,
    pub(crate) arm: bool,
}

impl AskedFilters {
    fn flag(&self) -> &'static str {
        if self.delta {
            "--delta-filter"
        } else if self.e8e9 {
            "--e8e9-filter"
        } else if self.e8 {
            "--e8-filter"
        } else if self.itanium {
            "--itanium-filter"
        } else if self.rgb {
            "--rgb-filter"
        } else if self.audio {
            "--audio-filter"
        } else if self.arm {
            "--arm-filter"
        } else {
            "--auto-filter"
        }
    }

    pub(crate) fn count(&self) -> usize {
        usize::from(self.delta)
            + usize::from(self.e8 || self.e8e9)
            + usize::from(self.itanium)
            + usize::from(self.rgb)
            + usize::from(self.audio)
            + usize::from(self.arm)
    }
}

/// The filter each flag names, so a refusal can say which formats write it.
pub(crate) fn asked_filter_kind(filters: &AskedFilters) -> Option<FilterKind> {
    if filters.itanium {
        Some(FilterKind::Itanium)
    } else if filters.rgb {
        Some(FilterKind::Rgb { width: 3, pos_r: 0 })
    } else if filters.audio {
        Some(FilterKind::Audio { channels: 1 })
    } else if filters.arm {
        Some(FilterKind::Arm)
    } else if filters.e8 || filters.e8e9 {
        Some(FilterKind::E8)
    } else if filters.delta {
        Some(FilterKind::Delta { channels: 1 })
    } else {
        None
    }
}

/// Everything the command line asks of the archive, to say which formats can
/// write it.
pub(crate) struct Request {
    pub(crate) shape: PlanShape,
    pub(crate) filters: AskedFilters,
    pub(crate) options: Vec<WriterOption>,
    pub(crate) dictionary_size: Option<u64>,
    /// Adding to an archive that exists, which keeps its format whatever
    /// `--format` says.
    pub(crate) format_is_fixed: bool,
}

impl Request {
    fn asks(&self, option: WriterOption) -> bool {
        self.options.contains(&option)
    }

    /// Whether `target` can write the whole request. The capability table
    /// answers for one option at a time; the rest are rules between two.
    fn is_accepted_by(&self, target: ArchiveVersion) -> bool {
        let modern = target.family() == rars::ArchiveFamily::Rar50Plus;
        let named_filter = asked_filter_kind(&self.filters);
        self.options
            .iter()
            .all(|&option| rars::supports(target, option, self.shape))
            && self
                .dictionary_size
                .is_none_or(|size| rars::write_plan::validate_dictionary_size(target, size).is_ok())
            && named_filter.is_none_or(|kind| kind.is_supported_by(target))
            && reject_filter_with_solid(
                target,
                &self.filters,
                self.asks(WriterOption::Feature(Feature::Solid)),
            )
            .is_ok()
            && (modern
                || !self.asks(WriterOption::FileComment)
                || !self.asks(WriterOption::Feature(Feature::HeaderEncryption)))
            // The filter search measures candidates through LZ.
            && !(self.asks(WriterOption::CompressionMethod)
                && self.asks(WriterOption::Filter)
                && named_filter.is_none())
    }

    /// The formats that would have taken the whole request, in `--format`
    /// spelling. Only formats `--format` actually accepts are offered.
    fn alternatives(&self, refused: ArchiveVersion) -> String {
        if self.format_is_fixed {
            return String::new();
        }
        format_list(
            ArchiveVersion::ALL
                .into_iter()
                .filter(|&target| self.is_accepted_by(target))
                .collect(),
            refused,
        )
    }
}

/// Refuses a filter this format has no way to encode.
///
/// Separate from the option table because every filtering format has filters;
/// what differs is which ones, and the two families are complementary rather
/// than nested, so the suggestion is worth making.
pub(crate) fn reject_unsupported_filter(
    target: ArchiveVersion,
    request: &Request,
) -> Result<(), CliError> {
    let Some(kind) = asked_filter_kind(&request.filters) else {
        return Ok(());
    };
    if kind.is_supported_by(target) {
        return Ok(());
    }
    Err(CliError::usage(format!(
        "{} is not supported by --format {target}{}",
        flag_for(WriterOption::Filter, &request.filters),
        request.alternatives(target),
    )))
}

/// Refuses more than one explicit filter.
///
/// A member carries one transform, so naming two is asking for something no
/// format can do, whichever formats they are.
pub(crate) fn reject_multiple_filters(filters: &AskedFilters) -> Result<(), CliError> {
    if filters.count() > 1 {
        return Err(CliError::usage(
            "only one filter can be asked for at a time",
        ));
    }
    Ok(())
}

/// Refuses a filter or an engine choice on an archive that is not compressed.
///
/// Both exist to make compression go further, so with `--store` they ask for
/// nothing. Saying so beats writing an archive that quietly ignored the flag.
pub(crate) fn reject_coding_without_compression(
    filters: &AskedFilters,
    auto_filter: bool,
    ppmd: bool,
) -> Result<(), CliError> {
    let flag = if ppmd {
        "--ppmd"
    } else if filters.count() > 0 || auto_filter {
        flag_for(WriterOption::Filter, filters)
    } else {
        return Ok(());
    };
    Err(CliError::usage(format!(
        "{flag} needs something to compress; drop --store or --level 0"
    )))
}

/// Refuses the filter requests a solid archive cannot honour.
///
/// RAR 5 and RAR 7 code solid members as one chain, which chooses filters for
/// each run of each member and has nowhere to put one named for the whole
/// archive. The search runs either way, so `--auto-filter` only says what
/// happens already. RAR 2.9 takes a named filter too: its chain measures each
/// candidate against the history so far.
pub(crate) fn reject_filter_with_solid(
    target: ArchiveVersion,
    filters: &AskedFilters,
    solid: bool,
) -> Result<(), CliError> {
    if !solid || target.family() != rars::ArchiveFamily::Rar50Plus {
        return Ok(());
    }
    if filters.count() == 0 {
        return Ok(());
    }
    Err(CliError::usage(format!(
        "{} cannot be used with --solid; a solid archive chooses its own filters",
        flag_for(WriterOption::Filter, filters),
    )))
}

fn format_list(targets: Vec<ArchiveVersion>, exclude: ArchiveVersion) -> String {
    let names: Vec<_> = targets
        .into_iter()
        .filter(|&target| target != exclude)
        .filter(|&target| TargetFormat::from_archive_version(target).is_some())
        .map(|target| format!("--format {target}"))
        .collect();
    match names.len() {
        0 => String::new(),
        1 => format!("; use {}", names[0]),
        _ => format!(
            "; use {} or {}",
            names[..names.len() - 1].join(", "),
            names[names.len() - 1]
        ),
    }
}

/// Renders a library refusal in the command line's own terms.
///
/// Anything that is not a refusal passes through: those already say what went
/// wrong in terms the user can see, like a missing file or a bad password.
pub(crate) fn map_write_error(error: rars::Error, request: &Request) -> CliError {
    match error {
        rars::Error::UnsupportedWriterOption {
            target,
            option,
            because,
        } => CliError::usage(format!(
            "{} is not supported by --format {target}{}{}",
            flag_for(option, &request.filters),
            because.map(|why| format!(" ({why})")).unwrap_or_default(),
            request.alternatives(target),
        )),
        other => CliError::general(other.to_string()),
    }
}

/// Refuses anything the chosen format cannot do, before any input is read.
///
/// The writers check this too, but only once they are writing, and by then the
/// command line has read every input it was given. A refusal is worth arriving
/// before the reading, not after it.
pub(crate) fn reject_unsupported(
    target: ArchiveVersion,
    request: &Request,
) -> Result<(), CliError> {
    let shape = request.shape;
    for &option in &request.options {
        if !rars::supports(target, option, shape) {
            // Several options are refused only once the archive is split, so
            // "not supported by --format rar50" on its own would read as a gap
            // in the format rather than a reason to drop --volume-size.
            let because = (shape.volumes && rars::supports(target, option, without_volumes(shape)))
                .then_some("in a volume set");
            return Err(map_write_error(
                rars::Error::UnsupportedWriterOption {
                    target,
                    option,
                    because,
                },
                request,
            ));
        }
    }
    Ok(())
}

/// The same plan without the split, to ask whether splitting is the reason.
fn without_volumes(shape: PlanShape) -> PlanShape {
    PlanShape::new()
        .compressed(shape.compressed)
        .filtered(shape.filtered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(options: &[WriterOption]) -> Request {
        Request {
            shape: PlanShape::new(),
            filters: AskedFilters::default(),
            options: options.to_vec(),
            dictionary_size: None,
            format_is_fixed: false,
        }
    }

    fn with_filters(filters: AskedFilters) -> Request {
        Request {
            filters,
            ..request(&[WriterOption::Filter])
        }
    }

    #[test]
    fn flags_filters_and_conflicts_have_actionable_messages() {
        let cases = [
            (
                AskedFilters {
                    delta: true,
                    ..Default::default()
                },
                "--delta-filter",
                FilterKind::Delta { channels: 1 },
            ),
            (
                AskedFilters {
                    e8: true,
                    ..Default::default()
                },
                "--e8-filter",
                FilterKind::E8,
            ),
            (
                AskedFilters {
                    e8e9: true,
                    ..Default::default()
                },
                "--e8e9-filter",
                FilterKind::E8,
            ),
            (
                AskedFilters {
                    itanium: true,
                    ..Default::default()
                },
                "--itanium-filter",
                FilterKind::Itanium,
            ),
            (
                AskedFilters {
                    rgb: true,
                    ..Default::default()
                },
                "--rgb-filter",
                FilterKind::Rgb { width: 3, pos_r: 0 },
            ),
            (
                AskedFilters {
                    audio: true,
                    ..Default::default()
                },
                "--audio-filter",
                FilterKind::Audio { channels: 1 },
            ),
            (
                AskedFilters {
                    arm: true,
                    ..Default::default()
                },
                "--arm-filter",
                FilterKind::Arm,
            ),
        ];
        for (filters, flag, kind) in cases {
            assert_eq!(flag_for(WriterOption::Filter, &filters), flag);
            assert_eq!(asked_filter_kind(&filters), Some(kind));
            assert_eq!(filters.count(), 1);
            assert!(reject_multiple_filters(&filters).is_ok());
            assert!(reject_coding_without_compression(&filters, false, false)
                .unwrap_err()
                .to_string()
                .starts_with(flag));
        }
        let none = AskedFilters::default();
        assert_eq!(flag_for(WriterOption::Filter, &none), "--auto-filter");
        assert_eq!(asked_filter_kind(&none), None);
        assert!(reject_coding_without_compression(&none, false, false).is_ok());
        assert!(reject_coding_without_compression(&none, true, false)
            .unwrap_err()
            .to_string()
            .starts_with("--auto-filter"));
        assert!(reject_coding_without_compression(&none, true, true)
            .unwrap_err()
            .to_string()
            .starts_with("--ppmd"));
        let aliases = AskedFilters {
            e8: true,
            e8e9: true,
            ..Default::default()
        };
        assert_eq!(aliases.count(), 1);
        let multiple = AskedFilters {
            delta: true,
            arm: true,
            ..Default::default()
        };
        assert_eq!(
            reject_multiple_filters(&multiple).unwrap_err().exit_code(),
            2
        );
    }

    #[test]
    fn solid_filter_refusals_depend_on_family_and_request() {
        let none = AskedFilters::default();
        let delta = AskedFilters {
            delta: true,
            ..Default::default()
        };
        assert!(reject_filter_with_solid(ArchiveVersion::Rar50, &delta, false).is_ok());
        assert!(reject_filter_with_solid(ArchiveVersion::Rar29, &delta, true).is_ok());
        assert!(reject_filter_with_solid(ArchiveVersion::Rar50, &none, true).is_ok());
        assert!(
            reject_filter_with_solid(ArchiveVersion::Rar70, &delta, true)
                .unwrap_err()
                .to_string()
                .starts_with("--delta-filter")
        );
        assert!(reject_unsupported_filter(ArchiveVersion::Rar50, &with_filters(none)).is_ok());
        assert!(reject_unsupported_filter(ArchiveVersion::Rar50, &with_filters(delta)).is_ok());
    }

    #[test]
    fn refusals_cover_every_current_option_and_preserve_other_errors() {
        let flags = [
            "--solid",
            "--encrypt-headers",
            "--quick-open",
            "--blake2sp",
            "--level",
            "--ppmd",
            "--dict-size",
            "--auto-filter",
            "--recovery-percent",
            "--volume-size",
            "--comment",
            "--file-comment",
            "--archive-name",
            "--password",
            "--memory-limit",
            "--max-memory",
            "--temp-dir",
        ];
        for (option, flag) in WriterOption::ALL.into_iter().zip(flags) {
            assert_eq!(flag_for(option, &AskedFilters::default()), flag);
        }
        let error = map_write_error(rars::Error::InvalidHeader("broken"), &request(&[]));
        assert_eq!(error.exit_code(), 1);
        assert_eq!(
            error.to_string(),
            rars::Error::InvalidHeader("broken").to_string()
        );
        assert_eq!(format_list(vec![], ArchiveVersion::Rar50), "");
        assert_eq!(
            format_list(
                vec![
                    ArchiveVersion::Rar13,
                    ArchiveVersion::Rar50,
                    ArchiveVersion::Rar29
                ],
                ArchiveVersion::Rar50
            ),
            "; use --format rar29"
        );
        let shape = PlanShape::new()
            .compressed(true)
            .filtered(true)
            .volumes(true);
        let error = reject_unsupported(
            ArchiveVersion::Rar50,
            &Request {
                shape,
                ..request(&[WriterOption::ArchiveMetadata])
            },
        )
        .unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("--archive-name"));
        assert!(error.to_string().contains("in a volume set"), "{error}");
    }

    #[test]
    fn a_refusal_names_the_flag_that_was_typed() {
        let filters = AskedFilters {
            rgb: true,
            ..AskedFilters::default()
        };
        let error =
            reject_unsupported_filter(ArchiveVersion::Rar50, &with_filters(filters)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "--rgb-filter is not supported by --format rar50; \
             use --format rar29, --format rar30 or --format rar40"
        );
    }

    #[test]
    fn a_refusal_offers_only_formats_the_argument_accepts() {
        let error = reject_unsupported(
            ArchiveVersion::Rar15,
            &request(&[WriterOption::Feature(Feature::HeaderEncryption)]),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "--encrypt-headers is not supported by --format rar15; \
             use --format rar29, --format rar30, --format rar40, --format rar50 or --format rar70"
        );
        // rar13 exists in the library but --format does not accept it, so it is
        // never suggested.
        assert!(!error.to_string().contains("rar13"));
    }

    /// Every pair of flags on every format.
    #[test]
    fn a_refusal_offers_exactly_the_formats_that_take_the_same_flags() {
        const FLAGS: &[&[&str]] = &[
            &["--solid"],
            &["--encrypt-headers", "--password", "secret"],
            &["--quick-open"],
            &["--blake2sp"],
            &["--store"],
            &["--ppmd"],
            &["--dict-size", "64k"],
            &["--dict-size", "8m"],
            &["--delta-filter", "1"],
            &["--e8-filter"],
            &["--rgb-filter", "3"],
            &["--arm-filter"],
            &["--auto-filter"],
            &["--recovery-percent", "5"],
            &["--comment", "note"],
            &["--file-comment", "note"],
            &["--archive-name", "name"],
            &["--password", "secret"],
            &["--memory-limit", "256m"],
            &["--max-memory", "1g"],
            &["--temp-dir", "."],
        ];
        // Fewer, as each part of a set is synced to disk: those that some
        // formats refuse only in a set, and those that rule formats out.
        const VOLUME_FLAGS: &[&[&str]] = &[
            &["--encrypt-headers", "--password", "secret"],
            &["--ppmd"],
            &["--dict-size", "8m"],
            &["--delta-filter", "1"],
            &["--rgb-filter", "3"],
            &["--recovery-percent", "5"],
            &["--comment", "note"],
            &["--password", "secret"],
            &["--temp-dir", "."],
        ];
        let formats: Vec<_> = ArchiveVersion::ALL
            .into_iter()
            .filter(|&format| TargetFormat::from_archive_version(format).is_some())
            .collect();
        let dir = crate::scratch::case("format-suggestions");
        let source = dir.join("payload.txt");
        std::fs::write(&source, b"payload that compresses a little\n".repeat(8)).unwrap();
        let archive = dir.join("out.rar");
        let add = |format: ArchiveVersion, flags: &[&str]| {
            let _ = std::fs::remove_file(&archive);
            let format = format.to_string();
            let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(
                ["rars", "a", "--format", &format]
                    .iter()
                    .chain(flags)
                    .map(std::ffi::OsString::from)
                    .chain([archive.clone().into(), source.clone().into()]),
            )
            .ok()?;
            let crate::cli::Command::Add(args) = cli.command else {
                unreachable!()
            };
            let progress = crate::CliProgress::new(crate::cli::ProgressMode::Never);
            Some(crate::cmd_add(args, progress).map_err(|error| error.to_string()))
        };

        let mut suggestions = 0;
        for (flag_sets, volumes) in [
            (FLAGS, &[][..]),
            (VOLUME_FLAGS, &["--volume-size", "4k", "--overwrite"]),
        ] {
            for (index, first) in flag_sets.iter().enumerate() {
                for second in &flag_sets[index..] {
                    let mut flags = first.to_vec();
                    if second != first {
                        flags.extend_from_slice(second);
                    }
                    flags.extend_from_slice(volumes);
                    // A pair clap refuses has no format to suggest.
                    let Some(results) = formats
                        .iter()
                        .map(|&format| add(format, &flags))
                        .collect::<Option<Vec<_>>>()
                    else {
                        continue;
                    };
                    let accepting = || {
                        formats
                            .iter()
                            .zip(&results)
                            .filter(|(_, result)| result.is_ok())
                            .map(|(&format, _)| format)
                            .collect()
                    };
                    for (&format, result) in formats.iter().zip(&results) {
                        let Err(message) = result else { continue };
                        let named = message.contains("is not supported by --format");
                        let offered = message.find("; use ").map_or("", |at| &message[at..]);
                        if named {
                            assert_eq!(
                                offered,
                                format_list(accepting(), format),
                                "{format} {flags:?}: {message}"
                            );
                            suggestions += usize::from(!offered.is_empty());
                        }
                    }
                }
            }
        }
        assert!(suggestions > 100, "{suggestions}");
    }

    #[test]
    fn what_the_format_can_do_is_not_refused() {
        assert!(reject_unsupported(
            ArchiveVersion::Rar50,
            &Request {
                shape: PlanShape::new().compressed(true),
                ..request(&[
                    WriterOption::Feature(Feature::Solid),
                    WriterOption::RecoveryRecord,
                    WriterOption::ArchiveMetadata,
                ])
            },
        )
        .is_ok());
    }
}
