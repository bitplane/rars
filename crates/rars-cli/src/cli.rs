use clap::{Args, Parser, Subcommand, ValueEnum};
use rars::ArchiveVersion;

#[derive(Parser)]
#[command(
    name = "rars",
    version,
    about = "Pure-Rust RAR archive toolkit",
    long_about = "rars reads, writes, and repairs RAR archives across the RAR 1.3 through RAR 7.x family.",
    after_help = "Exit codes:\n  \
                  0  success\n  \
                  1  operation failed\n  \
                  2  invalid command line\n  \
                  3  password required, wrong password, or corrupt encrypted data",
    propagate_version = true,
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    /// Worker threads for parallel compression and extraction (default: all available cores)
    #[arg(long, value_name = "N", global = true, value_parser = crate::parse_thread_count)]
    pub threads: Option<usize>,
    /// When to report progress on stderr; info has none to report
    #[arg(long, value_enum, default_value_t = ProgressMode::Auto, global = true)]
    pub progress: ProgressMode,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ProgressMode {
    /// On a terminal; add and delete also report milestones elsewhere
    Auto,
    /// On a terminal or not
    Always,
    /// Not at all
    Never,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum Command {
    /// Display archive metadata
    Info(InfoArgs),
    /// Verify archive integrity by extracting to a sink
    Test(TestArgs),
    /// Extract archive contents
    #[command(visible_alias = "x")]
    Extract(ExtractArgs),
    /// Repair a damaged archive using its recovery record
    Repair(RepairArgs),
    /// Create an archive, or add to one that exists
    ///
    /// An existing archive keeps its members and its settings, apart from
    /// any --solid, --comment, --quick-open or --recovery-percent asked for;
    /// an added member replaces one of the same name. The updated archive is
    /// written beside it and moved into place, so a failure leaves the
    /// original as it was.
    /// Volume sets, and archives whose contents rars cannot carry over
    /// unchanged, are refused.
    #[command(visible_alias = "a")]
    Add(AddArgs),
    /// Delete members from an archive
    ///
    /// A directory goes with everything inside it. The updated archive is
    /// written beside it and moved into place, so a failure leaves the
    /// original as it was; deleting every member deletes the archive. A solid
    /// archive's remaining members are compressed again.
    /// Volume sets, and archives whose contents rars cannot carry over
    /// unchanged, are refused.
    #[command(visible_alias = "d")]
    Delete(DeleteArgs),
}

#[derive(Args)]
pub(crate) struct PasswordArgs {
    /// Archive password, or "-" to read it from stdin (visible in process list — prefer --password-file or the TTY prompt)
    #[arg(short = 'p', long, value_name = "PASSWORD")]
    pub password: Option<String>,
    /// Read password from file ("-" for stdin); trailing newlines are stripped
    #[arg(long, value_name = "PATH", conflicts_with = "password")]
    pub password_file: Option<std::path::PathBuf>,
}

#[derive(Args, Default)]
pub(crate) struct ReadOptionsArgs {
    /// Source encoding for legacy names without Unicode (e.g. cp850 or detect)
    #[arg(long, value_name = "ENCODING")]
    pub legacy_name_encoding: Option<rars::filename::LegacyNameEncoding>,
    /// Maximum RAR 5 member size to decode in memory; larger ones stream (default 16m)
    #[arg(
        long,
        alias = "rar50-buffered-decode-limit",
        value_name = "SIZE",
        value_parser = crate::parse_size_string
    )]
    pub max_rar50_buffered_member_bytes: Option<usize>,
    /// Threads decoding RAR5/7 blocks ahead of the output; 0 decodes serially (default: up to 8)
    #[arg(long, value_name = "N")]
    pub rar50_decode_workers: Option<usize>,
    /// Maximum declared RAR5/7 dictionary size (not total memory)
    #[arg(
        long,
        alias = "rar50-dictionary-size-limit",
        value_name = "SIZE",
        value_parser = crate::parse_size_string
    )]
    pub max_rar50_dictionary_bytes: Option<usize>,
    /// Maximum decoded output per logical member or archive comment
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub max_member_output_bytes: Option<usize>,
    /// Maximum decoded output per extraction/test call, or per archive comment
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub max_total_output_bytes: Option<usize>,
    /// Maximum aggregate reader workspace per call (not process RAM)
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub max_reader_workspace_bytes: Option<usize>,
    /// Maximum top-level headers per physical archive parse
    #[arg(long, value_name = "COUNT")]
    pub max_header_count: Option<u64>,
    /// Maximum plaintext header bytes per physical archive parse
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub max_header_bytes: Option<usize>,
    /// Directory for RAR5 filtered decoding above the buffering threshold
    #[arg(long, value_name = "PATH", requires = "rar50_scratch_bytes")]
    pub rar50_scratch_dir: Option<std::path::PathBuf>,
    /// Maximum temporary bytes for RAR5 scratch decoding
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string, requires = "rar50_scratch_dir")]
    pub rar50_scratch_bytes: Option<usize>,
    /// Maximum workspace per RAR5 scratch filter
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string, requires = "rar50_scratch_dir")]
    pub rar50_filter_memory_limit: Option<usize>,
    /// Run RAR 3 VM filter programs other than the six standard ones. Off by
    /// default: they are arbitrary bytecode from the archive and can use a lot
    /// of CPU time. Enable only for archives you trust.
    #[arg(long)]
    pub allow_rar3_vm: bool,
    /// Read past damage instead of refusing it: set by `x --keep-broken`.
    #[arg(skip)]
    pub salvage: bool,
}

impl ReadOptionsArgs {
    pub fn scratch(&self) -> Option<rars::Rar50Scratch> {
        self.rar50_scratch_dir
            .as_ref()
            .zip(self.rar50_scratch_bytes)
            .map(|(dir, bytes)| {
                let policy = rars::Rar50Scratch::new(dir, bytes as u64);
                match self.rar50_filter_memory_limit {
                    Some(limit) => policy.with_filter_memory_limit(limit as u64),
                    None => policy,
                }
            })
    }
    pub fn options<'a>(
        &self,
        password: Option<&'a [u8]>,
        scratch: Option<&'a rars::Rar50Scratch>,
    ) -> rars::ArchiveReadOptions<'a> {
        let mut options = rars::ArchiveReadOptions::with_optional_password(password);
        options.legacy_name_encoding = self.legacy_name_encoding;
        options.max_header_count = self.max_header_count;
        options.max_header_bytes = self.max_header_bytes.map(|value| value as u64);
        options.max_member_output_bytes = self.max_member_output_bytes.map(|value| value as u64);
        options.max_total_output_bytes = self.max_total_output_bytes.map(|value| value as u64);
        options.max_reader_workspace_bytes =
            self.max_reader_workspace_bytes.map(|value| value as u64);
        options.rar50_dictionary_size_limit =
            self.max_rar50_dictionary_bytes.map(|value| value as u64);
        options.rar50_buffered_decode_limit = self
            .max_rar50_buffered_member_bytes
            .map(|value| value as u64);
        options.rar50_decode_workers = self.rar50_decode_workers;
        options.rar50_scratch = scratch;
        options.allow_rar3_vm_programs = self.allow_rar3_vm;
        options
            .with_salvage(self.salvage)
            .with_member_error_handler(&stop_at_damaged_member)
            .with_cancellation(crate::interrupt::token())
    }
}

/// With a member error handler set, the library reads an archive cut short
/// inside a member up to that member, so `info`, `test` and `x` can still list
/// and read what is before it. This one stops at the first damaged member, as
/// no handler would; `test` and `x` swap in one that carries on.
fn stop_at_damaged_member(
    _: &rars::ArchiveMember,
    _: &rars::Error,
) -> rars::Result<rars::ExtractionErrorAction> {
    Ok(rars::ExtractionErrorAction::Abort)
}

#[derive(Args)]
pub(crate) struct InfoArgs {
    #[command(flatten)]
    pub read_options: ReadOptionsArgs,
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Show all raw block/header fields (the developer-style dump)
    #[arg(short = 'v', long)]
    pub verbose: bool,
    /// One or more archive paths
    #[arg(value_name = "ARCHIVE", required = true)]
    pub paths: Vec<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct TestArgs {
    #[command(flatten)]
    pub password: PasswordArgs,
    #[command(flatten)]
    pub read_options: ReadOptionsArgs,
    /// Archive path (first volume of a multi-part set), optionally followed by sibling parts
    #[arg(value_name = "ARCHIVE", required = true)]
    pub paths: Vec<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct ExtractArgs {
    #[command(flatten)]
    pub password: PasswordArgs,
    #[command(flatten)]
    pub read_options: ReadOptionsArgs,
    /// Behaviour when an extracted file already exists on disk
    #[arg(long, value_enum, default_value_t = OverwriteCli::Never)]
    pub overwrite: OverwriteCli,
    /// Write each file at its destination instead of staging it; a failed or cut-off member's file is removed
    #[arg(long)]
    pub in_place: bool,
    /// Keep a damaged member's file with what could be read of it, like unrar -kb; implies --in-place
    #[arg(long)]
    pub keep_broken: bool,
    /// Write every file straight into the output directory under its base name, creating no directories
    #[arg(long)]
    pub flatten: bool,
    /// Set no file or directory modes, like unrar -ai: files are created 0666 and directories 0777, less the umask; times are still restored
    #[arg(long)]
    pub ignore_attributes: bool,
    /// Which symbolic links and junctions to make, like unrar -ol, -ola and -ol-; hard links and file copies are always made
    #[arg(long, value_enum, default_value_t = SymlinksCli::Inside)]
    pub symlinks: SymlinksCli,
    /// What of the archive's Mark of the Web extracted files carry, like unrar -om and -om1; on macOS, zone and everything carry its quarantine
    #[arg(long, value_enum, default_value_t = MarkOfTheWebCli::Off)]
    pub mark_of_the_web: MarkOfTheWebCli,
    /// Archive (and optional sibling parts) followed by an output directory
    #[arg(value_name = "PATH", required = true, num_args = 2..)]
    pub paths: Vec<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct RepairArgs {
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Replace the repaired archive or volumes if they exist, instead of refusing
    ///
    /// Volumes past the last one written are removed if they clearly belong
    /// to the set being replaced; if that isn't clear, the repair is refused.
    /// So are given volumes that the new ones replace under another case of
    /// their names.
    #[arg(long)]
    pub overwrite: bool,
    /// Either <archive> <repaired-archive>, or <rar-parts-and-rev-files...> <outdir>
    #[arg(value_name = "PATH", required = true, num_args = 2..)]
    pub paths: Vec<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct AddArgs {
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Target archive format (default: rar50, the modern widely-compatible format)
    ///
    /// An existing archive keeps its own format.
    #[arg(long, value_enum)]
    pub format: Option<TargetFormat>,
    /// Store files without compression (equivalent to --level 0)
    #[arg(long)]
    pub store: bool,
    /// Compression level (0..5; 0 implies --store)
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<u8>,
    /// Dictionary size (e.g. 4m, 128k; RAR 1.5+)
    ///
    /// Left unset, the writer fits one to the data: the smallest size that
    /// reaches across the largest member, or the whole archive when --solid
    /// shares one window. A larger dictionary can pack better and always costs
    /// time and memory to search.
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub dict_size: Option<usize>,
    /// Maximum total compression working memory (default: 256m, plus 160m per thread past the first, up to a quarter of RAM or the cgroup limit on Linux)
    ///
    /// At 256m or above, the budget only affects how much work runs at once.
    /// Below 256m it can also change the archive by planning smaller jobs.
    ///
    /// Not available for RAR 1.3 and 1.4 volume sets, which hold a single file.
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub memory_limit: Option<usize>,
    /// Hard managed-allocation ceiling for RAR5/7, separate from estimated workspace
    #[arg(long, value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub max_memory: Option<usize>,
    /// Directory for temporary compressed payloads (not RAR 1.5-4.x volumes)
    #[arg(long, value_name = "PATH")]
    pub temp_dir: Option<std::path::PathBuf>,
    /// Use solid compression (treats inputs as one continuous stream)
    #[arg(long)]
    pub solid: bool,
    /// Encrypt archive headers (RAR 3.x/4.x and RAR 5+) (requires --password)
    #[arg(long = "encrypt-headers")]
    pub encrypt_headers: bool,
    /// Emit a quick-open service block (RAR 5+ only)
    #[arg(long = "quick-open")]
    pub quick_open: bool,
    /// Store a BLAKE2sp hash of each file beside its CRC32 (RAR 5+ only)
    #[arg(long)]
    pub blake2sp: bool,
    /// Archive-level comment
    #[arg(long, value_name = "TEXT")]
    pub comment: Option<String>,
    /// Archive name to embed in archive metadata service (RAR 5+)
    #[arg(long = "archive-name", value_name = "NAME")]
    pub archive_name: Option<String>,
    /// Per-file comment (not in volumes, nor with --encrypt-headers before RAR 5)
    #[arg(long = "file-comment", value_name = "TEXT")]
    pub file_comment: Option<String>,
    /// Add a recovery record at the given percentage (1..100; RAR 2.0+, not RAR 2.0-4.x volumes)
    #[arg(long = "recovery-percent", value_name = "PERCENT")]
    pub recovery_percent: Option<u64>,
    /// Split archive into volumes of this size
    #[arg(long = "volume-size", value_name = "SIZE", value_parser = crate::parse_size_string)]
    pub volume_size: Option<usize>,
    /// Replace the volume set if it exists, instead of refusing
    ///
    /// Volumes of the old set past the new one's last are removed if they
    /// clearly belong to it. If that isn't clear, nothing is replaced. Encrypted
    /// headers are read with the password given for the new set.
    #[arg(long, requires = "volume_size")]
    pub overwrite: bool,
    /// Delta filter with the given channel count (RAR 2.9+)
    #[arg(long = "delta-filter", value_name = "CHANNELS")]
    pub delta_filter: Option<usize>,
    /// E8 x86 call filter (RAR 2.9+)
    #[arg(long = "e8-filter", conflicts_with = "e8e9_filter")]
    pub e8_filter: bool,
    /// E8E9 x86 call/jump filter (RAR 2.9+)
    #[arg(long = "e8e9-filter")]
    pub e8e9_filter: bool,
    /// Itanium filter (RAR 2.9/3.x/4.x only)
    #[arg(long = "itanium-filter")]
    pub itanium_filter: bool,
    /// RGB image filter with the given pixel width (RAR 2.9/3.x/4.x only)
    #[arg(long = "rgb-filter", value_name = "WIDTH")]
    pub rgb_filter: Option<usize>,
    /// Audio filter with the given channel count (RAR 2.9/3.x/4.x only)
    #[arg(long = "audio-filter", value_name = "CHANNELS")]
    pub audio_filter: Option<usize>,
    /// ARM filter (RAR 5+ only)
    #[arg(long = "arm-filter")]
    pub arm_filter: bool,
    /// Auto-detect data filter (RAR 5+ does this by default)
    #[arg(long = "auto-filter")]
    pub auto_filter: bool,
    /// Skip filter detection, compressing the data as it is (RAR 2.9+; the
    /// older formats never look, so the flag passes without comment there)
    #[arg(long = "no-filter", conflicts_with = "auto_filter")]
    pub no_filter: bool,
    /// Use the PPMd compression algorithm (RAR 2.9/3.x/4.x only)
    ///
    /// Cannot be combined with --auto-filter: choosing a filter means measuring
    /// candidates through LZ, which forcing PPMd leaves nothing to measure.
    #[arg(long)]
    pub ppmd: bool,
    /// Read inputs from this directory and store names relative to it
    #[arg(short = 'C', long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<std::path::PathBuf>,
    /// Read more inputs from this file, one per line, like FILE arguments ("-" for stdin)
    ///
    /// Blank lines are skipped and a trailing carriage return is dropped, so
    /// lists written on Windows read the same.
    #[arg(short = 'T', long = "files-from", value_name = "PATH")]
    pub files_from: Option<std::path::PathBuf>,
    /// Store every input under this directory in the archive, like rar -ap
    #[arg(long = "archive-prefix", value_name = "DIR")]
    pub archive_prefix: Option<std::path::PathBuf>,
    /// Code page of the existing archive's legacy names without Unicode (e.g. cp437 or detect)
    ///
    /// An added file replaces a member whose name reads the same in it, as
    /// rar for Windows does with the system's OEM code page. Left unset, such
    /// names are compared as stored bytes, as rar for Linux does.
    #[arg(long, value_name = "ENCODING")]
    pub legacy_name_encoding: Option<rars::filename::LegacyNameEncoding>,
    /// Archive to create, or to add to if it exists
    #[arg(value_name = "ARCHIVE")]
    pub archive: std::path::PathBuf,
    /// Files and directories to add (at least one unless --files-from is given)
    #[arg(value_name = "FILE", required_unless_present = "files_from")]
    pub files: Vec<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct DeleteArgs {
    #[command(flatten)]
    pub password: PasswordArgs,
    /// Directory for temporary compressed payloads
    #[arg(long, value_name = "PATH")]
    pub temp_dir: Option<std::path::PathBuf>,
    /// Read more names from this file, one per line, like NAME arguments ("-" for stdin)
    ///
    /// Blank lines are skipped and a trailing carriage return is dropped, so
    /// lists written on Windows read the same.
    #[arg(short = 'T', long = "files-from", value_name = "PATH")]
    pub files_from: Option<std::path::PathBuf>,
    /// Code page of the archive's legacy names without Unicode (e.g. cp437 or detect)
    ///
    /// A name then also matches a member whose name reads the same in it.
    /// Left unset, such names are compared as stored bytes.
    #[arg(long, value_name = "ENCODING")]
    pub legacy_name_encoding: Option<rars::filename::LegacyNameEncoding>,
    /// Archive to delete from
    #[arg(value_name = "ARCHIVE")]
    pub archive: std::path::PathBuf,
    /// Member names to delete (at least one unless --files-from is given)
    #[arg(value_name = "NAME", required_unless_present = "files_from")]
    pub names: Vec<std::path::PathBuf>,
}

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum TargetFormat {
    Rar14,
    Rar15,
    Rar20,
    Rar29,
    Rar30,
    Rar40,
    Rar50,
    Rar70,
}

impl TargetFormat {
    pub(crate) fn archive_version(self) -> ArchiveVersion {
        match self {
            Self::Rar14 => ArchiveVersion::Rar14,
            Self::Rar15 => ArchiveVersion::Rar15,
            Self::Rar20 => ArchiveVersion::Rar20,
            Self::Rar29 => ArchiveVersion::Rar29,
            Self::Rar30 => ArchiveVersion::Rar30,
            Self::Rar40 => ArchiveVersion::Rar40,
            Self::Rar50 => ArchiveVersion::Rar50,
            Self::Rar70 => ArchiveVersion::Rar70,
        }
    }

    /// The `--format` value for a version, if the argument accepts one.
    /// ArchiveVersion::Rar13 has no spelling here, so it is never suggested.
    pub(crate) fn from_archive_version(version: ArchiveVersion) -> Option<Self> {
        match version {
            ArchiveVersion::Rar14 => Some(Self::Rar14),
            ArchiveVersion::Rar15 => Some(Self::Rar15),
            ArchiveVersion::Rar20 => Some(Self::Rar20),
            ArchiveVersion::Rar29 => Some(Self::Rar29),
            ArchiveVersion::Rar30 => Some(Self::Rar30),
            ArchiveVersion::Rar40 => Some(Self::Rar40),
            ArchiveVersion::Rar50 => Some(Self::Rar50),
            ArchiveVersion::Rar70 => Some(Self::Rar70),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum SymlinksCli {
    /// Only those whose target stays inside the output directory; the rest are skipped and reported
    Inside,
    /// Every one as stored, wherever it leads; nothing is ever written through one
    All,
    /// None
    Skip,
}

impl From<SymlinksCli> for rars::SymlinkPolicy {
    fn from(value: SymlinksCli) -> Self {
        match value {
            SymlinksCli::Inside => Self::Inside,
            SymlinksCli::All => Self::All,
            SymlinksCli::Skip => Self::Skip,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum MarkOfTheWebCli {
    /// None
    Off,
    /// The security zone alone, leaving out the download URLs
    Zone,
    /// The whole Zone.Identifier stream, download URLs included
    Everything,
}

impl From<MarkOfTheWebCli> for rars::MarkOfTheWeb {
    fn from(value: MarkOfTheWebCli) -> Self {
        match value {
            MarkOfTheWebCli::Off => Self::Off,
            MarkOfTheWebCli::Zone => Self::Zone,
            MarkOfTheWebCli::Everything => Self::Everything,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
pub(crate) enum OverwriteCli {
    Never,
    Always,
    /// Write beside an existing file as name(N).ext
    Rename,
}

impl From<OverwriteCli> for crate::output::OverwritePolicy {
    fn from(value: OverwriteCli) -> Self {
        match value {
            OverwriteCli::Never => Self::Never,
            OverwriteCli::Always => Self::Always,
            OverwriteCli::Rename => Self::Rename,
        }
    }
}

pub(crate) fn parse() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            let message = err.to_string();
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    crate::stdout::write(format_args!("{message}"));
                    let failed = crate::stdout::finish();
                    if let Some(err) = &failed {
                        eprintln!("error: failed to write to stdout: {err}");
                    }
                    std::process::exit(i32::from(failed.is_some()));
                }
                _ => {
                    eprint!("{message}");
                    std::process::exit(2);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_formats_round_trip_through_command_line_spelling() {
        for (name, version) in [
            ("rar14", ArchiveVersion::Rar14),
            ("rar15", ArchiveVersion::Rar15),
            ("rar20", ArchiveVersion::Rar20),
            ("rar29", ArchiveVersion::Rar29),
            ("rar30", ArchiveVersion::Rar30),
            ("rar40", ArchiveVersion::Rar40),
            ("rar50", ArchiveVersion::Rar50),
            ("rar70", ArchiveVersion::Rar70),
        ] {
            let cli =
                Cli::try_parse_from(["rars", "a", "--format", name, "out.rar", "input"]).unwrap();
            let Command::Add(args) = cli.command else {
                panic!("expected add command")
            };
            assert_eq!(args.format.unwrap().archive_version(), version);
            assert_eq!(
                TargetFormat::from_archive_version(version)
                    .unwrap()
                    .archive_version(),
                version
            );
        }
        assert!(TargetFormat::from_archive_version(ArchiveVersion::Rar13).is_none());
        assert!(
            Cli::try_parse_from(["rars", "a", "--format", "rar13", "out.rar", "input"]).is_err()
        );
    }

    #[test]
    fn reader_policy_forwards_all_limits_and_optional_password_without_loss() {
        let args = ReadOptionsArgs {
            max_rar50_buffered_member_bytes: Some(0),
            rar50_decode_workers: Some(3),
            max_rar50_dictionary_bytes: Some(11),
            max_member_output_bytes: Some(12),
            max_total_output_bytes: Some(13),
            max_reader_workspace_bytes: Some(14),
            max_header_count: Some(15),
            max_header_bytes: Some(16),
            rar50_scratch_dir: Some("scratch".into()),
            rar50_scratch_bytes: Some(17),
            allow_rar3_vm: true,
            ..Default::default()
        };
        let scratch = args.scratch().unwrap();
        let options = args.options(Some(b""), Some(&scratch));
        assert_eq!(options.password, Some(b"".as_slice()));
        assert_eq!(options.rar50_buffered_decode_limit, Some(0));
        assert_eq!(options.rar50_decode_workers, Some(3));
        assert_eq!(options.rar50_dictionary_size_limit, Some(11));
        assert_eq!(options.max_member_output_bytes, Some(12));
        assert_eq!(options.max_total_output_bytes, Some(13));
        assert_eq!(options.max_reader_workspace_bytes, Some(14));
        assert_eq!(options.max_header_count, Some(15));
        assert_eq!(options.max_header_bytes, Some(16));
        assert!(std::ptr::eq(options.rar50_scratch.unwrap(), &scratch));
        assert!(options.allow_rar3_vm_programs);
        let defaults = ReadOptionsArgs::default();
        assert!(!defaults.options(None, None).allow_rar3_vm_programs);
        assert!(defaults.scratch().is_none());
        assert!(defaults.options(None, None).password.is_none());
        assert!(defaults.options(None, None).rar50_scratch.is_none());
        let with_filter_limit = ReadOptionsArgs {
            rar50_filter_memory_limit: Some(0),
            ..args
        };
        assert!(with_filter_limit.scratch().is_some());
    }

    #[test]
    fn parser_enforces_scratch_pairs_password_conflicts_and_path_counts() {
        for args in [
            vec![
                "rars",
                "test",
                "--rar50-scratch-dir",
                "scratch",
                "input.rar",
            ],
            vec!["rars", "test", "--rar50-scratch-bytes", "1m", "input.rar"],
            vec![
                "rars",
                "test",
                "--password",
                "secret",
                "--password-file",
                "password",
                "input.rar",
            ],
            vec!["rars", "x", "input.rar"],
            vec!["rars", "repair", "input.rar"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        assert!(matches!(
            crate::output::OverwritePolicy::from(OverwriteCli::Never),
            crate::output::OverwritePolicy::Never
        ));
        assert!(matches!(
            crate::output::OverwritePolicy::from(OverwriteCli::Always),
            crate::output::OverwritePolicy::Always
        ));
    }
}
