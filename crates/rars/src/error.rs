use crate::version::{ArchiveFamily, ArchiveVersion};
use std::sync::Arc;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Stable error categories for callers and language bindings. Context wrappers
/// do not change the category; display text remains a diagnostic, not a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidArchive,
    InvalidArgument,
    UnsupportedFormat,
    UnsupportedFeature,
    PasswordRequired,
    BadPassword,
    ChecksumMismatch,
    EntryNotFound,
    DuplicateEntry,
    UnsafePath,
    Io,
    ResourceLimit,
    Cancelled,
    SourceChanged,
    /// Archive construction failed because the writer reached an invalid state.
    WriterFailure,
}

impl ErrorKind {
    /// Stable machine-readable code, independent of diagnostic wording.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidArchive => "INVALID_ARCHIVE",
            Self::InvalidArgument => "INVALID_OPTION",
            Self::UnsupportedFormat => "UNSUPPORTED_FORMAT",
            Self::UnsupportedFeature => "UNSUPPORTED_FEATURE",
            Self::PasswordRequired => "PASSWORD_REQUIRED",
            Self::BadPassword => "BAD_PASSWORD",
            Self::ChecksumMismatch => "CHECKSUM_MISMATCH",
            Self::EntryNotFound => "ENTRY_NOT_FOUND",
            Self::DuplicateEntry => "DUPLICATE_ENTRY",
            Self::UnsafePath => "UNSAFE_ENTRY_NAME",
            Self::Io => "IO",
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::Cancelled => "CANCELLED",
            Self::SourceChanged => "SOURCE_CHANGED",
            Self::WriterFailure => "WRITE_FAILED",
        }
    }
}

/// Which configured limit refused an operation; see [`LimitDetail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LimitKind {
    MemberOutput,
    SolidSkipBudget,
    /// Counted in headers, not bytes.
    HeaderCount,
    HeaderBytes,
    TotalOutput,
    Rar50Dictionary,
    Rar50BufferedDecode,
    Rar50Scratch,
    RewriteStaging,
    Rar50FilterMemory,
    Memory,
    CodecWorkspace,
    RecoveryWorkspace,
}

impl LimitKind {
    /// Stable snake_case name for bindings, independent of diagnostic wording.
    pub fn code(self) -> &'static str {
        match self {
            Self::MemberOutput => "member_output",
            Self::SolidSkipBudget => "solid_skip_budget",
            Self::HeaderCount => "header_count",
            Self::HeaderBytes => "header_bytes",
            Self::TotalOutput => "total_output",
            Self::Rar50Dictionary => "rar50_dictionary",
            Self::Rar50BufferedDecode => "rar50_buffered_decode",
            Self::Rar50Scratch => "rar50_scratch",
            Self::RewriteStaging => "rewrite_staging",
            Self::Rar50FilterMemory => "rar50_filter_memory",
            Self::Memory => "memory",
            Self::CodecWorkspace => "codec_workspace",
            Self::RecoveryWorkspace => "recovery_workspace",
        }
    }
}

/// The limit that refused an operation, and its numbers. Bytes, except for
/// [`LimitKind::HeaderCount`], which counts headers. Sums too big for a `u64`
/// are given as `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LimitDetail {
    pub kind: LimitKind,
    pub limit: u64,
    /// The least the limit would have to be for the refused step: what it asked
    /// for, on top of `used` where that is tracked. Later steps can need more.
    pub required: u64,
    /// What was already in use when the limit refused more, where the limit tracks it.
    pub used: Option<u64>,
    /// The dictionary a [`LimitKind::Memory`] refusal was sized for.
    pub dictionary_size: Option<u64>,
}

impl LimitDetail {
    pub const fn new(kind: LimitKind, limit: u64, required: u64) -> Self {
        Self {
            kind,
            limit,
            required,
            used: None,
            dictionary_size: None,
        }
    }

    pub const fn with_used(mut self, used: u64) -> Self {
        self.used = Some(used);
        self
    }

    pub const fn with_dictionary_size(mut self, dictionary_size: u64) -> Self {
        self.dictionary_size = Some(dictionary_size);
        self
    }
}

impl std::fmt::Display for LimitDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            kind,
            limit,
            required,
            used,
            dictionary_size,
        } = self;
        match kind {
            LimitKind::MemberOutput => write!(f, "member requires {required} output bytes, above the configured limit of {limit} bytes"),
            LimitKind::SolidSkipBudget => write!(f, "skipping solid members requires decoding {required} bytes, above the solid skip budget of {limit} bytes"),
            LimitKind::HeaderCount => write!(f, "parsing requires at least {required} headers, above the configured limit of {limit} headers"),
            LimitKind::HeaderBytes => write!(f, "parsing requires at least {required} header bytes, above the configured limit of {limit} bytes"),
            LimitKind::TotalOutput => {
                write!(f, "extraction requires at least {required} total output bytes, above the configured limit of {limit} bytes")?;
                match used {
                    Some(used) => write!(f, " ({used} bytes already accepted)"),
                    None => Ok(()),
                }
            }
            LimitKind::Rar50Dictionary => write!(f, "RAR 5 member declares a {required}-byte dictionary, above the configured limit of {limit} bytes"),
            LimitKind::Rar50BufferedDecode => write!(f, "RAR 5 filtered member requires buffered decoding of {required} bytes, above the configured limit of {limit} bytes"),
            LimitKind::Rar50Scratch => write!(f, "RAR 5 scratch limit {limit} bytes exceeded (requires {required})"),
            LimitKind::RewriteStaging => write!(f, "rewrite staging limit {limit} bytes exceeded (requires {required})"),
            LimitKind::Rar50FilterMemory => write!(f, "RAR 5 filter workspace limit {limit} bytes exceeded (requires {required})"),
            LimitKind::Memory => {
                write!(f, "compression needs at least {required} bytes of working memory")?;
                if let Some(size) = dictionary_size {
                    write!(f, " for a {size}-byte dictionary")?;
                }
                write!(f, ", above the configured limit of {limit} bytes")
            }
            LimitKind::CodecWorkspace => {
                write!(f, "memory limit of {limit} bytes exceeded (requires {required}")?;
                if let Some(used) = used {
                    write!(f, "; {used} bytes already in use")?;
                }
                f.write_str(")")
            }
            LimitKind::RecoveryWorkspace => write!(f, "RAR 5 recovery repair workspace limit {limit} bytes exceeded (requires {required})"),
        }
    }
}

impl From<&crate::codec::WorkspaceLimitError> for LimitDetail {
    fn from(error: &crate::codec::WorkspaceLimitError) -> Self {
        Self::new(LimitKind::CodecWorkspace, error.limit, error.required).with_used(error.used)
    }
}

/// The checksum that data failed; see [`Error::ChecksumMismatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChecksumDetail {
    /// The 16-bit sum of a RAR 1.3 member, or the low half of the CRC32 that
    /// covers a RAR 1.5-4 header or recovery sector.
    Sum16 {
        expected: u16,
        actual: u16,
    },
    Crc32 {
        expected: u32,
        actual: u32,
    },
    Blake2sp,
}

impl std::fmt::Display for ChecksumDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sum16 { expected, actual } => write!(
                f,
                "checksum mismatch: expected {expected:#06x}, got {actual:#06x}"
            ),
            Self::Crc32 { expected, actual } => write!(
                f,
                "checksum mismatch: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::Blake2sp => f.write_str("checksum mismatch: BLAKE2sp hashes differ"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IoError {
    pub kind: std::io::ErrorKind,
    pub message: String,
    source: Arc<std::io::Error>,
    writing: bool,
    refused: bool,
}

impl IoError {
    pub fn source(&self) -> &(dyn std::error::Error + 'static) {
        self.source.as_ref()
    }
}

impl PartialEq for IoError {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.message == other.message
    }
}

impl Eq for IoError {}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    TooShort,
    UnsupportedSignature,
    InvalidHeader(&'static str),
    InvalidArgument(&'static str),
    EntryNotFound,
    DuplicateEntry,
    InputSymlink,
    UnsafePath(&'static str),
    SourceChanged(&'static str),
    WriterFailure(&'static str),
    /// A recovery repair whose archive didn't parse, and whose fallback, a
    /// repair from the RAR 5 inline recovery record in its raw bytes, failed
    /// too. Classified as the repair error is.
    RepairFallbackFailed {
        parse: Box<Error>,
        repair: Box<Error>,
    },
    /// A [volume set repair](crate::VolumeRepair) that failed without the
    /// recovery volumes too damaged to use. `files` holds their names, as
    /// given, or `file 3` for the third file added when it had none.
    /// Classified as `source` is.
    DamagedRecoveryVolumes {
        files: Vec<String>,
        source: Box<Error>,
    },
    AtArchiveOffset {
        offset: usize,
        source: Box<Error>,
    },
    AtEntry {
        name: Vec<u8>,
        operation: &'static str,
        source: Box<Error>,
    },
    /// A fault traced to one volume of a set, counting the first as 0. The
    /// message counts from 1, as volume file names do.
    InVolume {
        index: usize,
        source: Box<Error>,
    },
    /// The set needs a volume that never arrived; [`Error::InVolume`] around it numbers it.
    MissingVolume,
    /// A volume's recorded number doesn't follow the one before; [`Error::InVolume`] around it numbers it.
    VolumeOutOfOrder,
    /// The archive is solid and was opened from a later volume, without the ones before it. Every
    /// member needs their history, so none was decoded.
    SolidVolumesNotRead,
    UnsupportedVersion(ArchiveVersion),
    /// The requested implementation was omitted at compile time.
    FeatureDisabled {
        feature: &'static str,
    },
    /// Skipping payload decoding would leave solid history unavailable.
    CannotSkipSolidMember,
    /// An earlier member of this solid chain failed, so its history is gone. No reader
    /// returns this: a solid member decodes on from what the failed one left.
    BrokenSolidChain,
    /// A RAR 2.9-4.x member defines a filter program other than the six
    /// standard ones, and `ArchiveReadOptions::allow_rar3_vm_programs` is off.
    Rar3VmProgramRefused,
    /// Something about an archive of this family that rars doesn't read or write.
    UnsupportedFeature {
        family: ArchiveFamily,
        feature: &'static str,
        /// The member's unpack version, when the feature is its compression or encryption.
        unpack_version: Option<u8>,
        /// The member's method byte, when the feature is its compression.
        method: Option<u8>,
    },
    /// A writer option that would change the output, for a format that cannot
    /// honour it.
    UnsupportedWriterOption {
        target: ArchiveVersion,
        option: crate::WriterOption,
        /// Why, when the format alone is not the reason: "in a compressed
        /// archive", "levels run from 0 to 5". Rendered after the format.
        because: Option<&'static str>,
    },
    /// A configured limit refused the operation. [`Error::limit_detail`] finds
    /// this through context wrappers.
    LimitExceeded(LimitDetail),
    /// A member a rewrite cannot carry over: a special file, or a link or
    /// directory whose type or contents the writer cannot reproduce.
    UnrewritableEntry {
        name: Vec<u8>,
    },
    Io(IoError),
    NeedPassword,
    WrongPasswordOrCorruptData,
    /// The password doesn't open this member, though it fits another in the
    /// archive. Only a member error handler is given this; it stands in for
    /// [`Self::WrongPasswordOrCorruptData`].
    WrongMemberPassword,
    /// An encrypted member of a RAR 1.3-4.x archive is damaged, or has another
    /// password than the one shown to open the archive's headers or an earlier
    /// member. Only a member error handler is given this; it stands in for
    /// [`Self::WrongPasswordOrCorruptData`].
    CorruptEncryptedData,
    /// The operation was cancelled by a token or progress callback.
    Cancelled,
    /// Data doesn't match the checksum the archive records for it.
    ChecksumMismatch(ChecksumDetail),
    /// A member's stream ended before its declared size, and the bytes it
    /// did produce match its checksum. Reported only under
    /// `ArchiveReadOptions::strict_member_sizes`; otherwise such a member passes.
    MemberEndedEarly {
        declared: u64,
        decoded: u64,
    },
    /// A member's stream decodes to more than its declared size. Reported
    /// only under `ArchiveReadOptions::salvage`, after the member's declared
    /// bytes were delivered; otherwise the member fails as invalid data, or
    /// in RAR 1.3 to 2.0, which have no end-of-file marker, its checksum.
    MemberRanPastDeclaredSize {
        declared: u64,
    },
    /// The archive's file ends `present` bytes into a member's `packed`
    /// bytes of data. Reported only under `ArchiveReadOptions::salvage`,
    /// after what decoded from those bytes was delivered; otherwise parsing
    /// ends before the member.
    MemberCutShort {
        packed: u64,
        present: u64,
    },
    /// A solid member that follows header damage a salvaging parse resynced
    /// past: members of its solid stream before it were lost, so it decodes
    /// without the history it refers to. Reported only under
    /// `ArchiveReadOptions::salvage`, after what decoded was delivered, and
    /// whether or not that passed its checksum: those bytes are never taken
    /// as verified.
    SolidHistoryLost,
    Codec(crate::codec::Error),
    Rar3Recovery(crate::recovery::rar3::Error),
    Rar5Recovery(crate::recovery::rar5::Error),
    Rar20Crypto(crate::crypto::rar20::Error),
    Rar30Crypto(crate::crypto::rar30::Error),
    Rar50Crypto(crate::crypto::rar50::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "input is too short"),
            Self::UnsupportedSignature => write!(f, "unsupported archive signature"),
            Self::InvalidHeader(msg) => write!(f, "invalid header: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::EntryNotFound => f.write_str("no such archive entry"),
            Self::DuplicateEntry => f.write_str("duplicate archive entry name"),
            Self::InputSymlink => f.write_str("input is a symlink; refusing to follow it"),
            Self::UnsafePath(msg) | Self::SourceChanged(msg) | Self::WriterFailure(msg) => f.write_str(msg),
            Self::RepairFallbackFailed { parse, repair } => write!(f, "failed to parse archive: {parse}; raw inline recovery repair also failed: {repair}"),
            Self::DamagedRecoveryVolumes { files, source } => {
                write!(f, "{source}; damaged recovery volumes left out: '{}'", files.join("', '"))
            }
            Self::AtArchiveOffset { offset, source } => {
                write!(f, "at archive offset {offset:#x}: {source}")
            }
            Self::InVolume { index, source } => write!(f, "in volume {}: {source}", index + 1),
            Self::MissingVolume => f.write_str("volume is missing"),
            Self::VolumeOutOfOrder => f.write_str("volume is out of order"),
            Self::SolidVolumesNotRead => f.write_str(
                "the archive is solid, so its members can't be decoded without the volumes before this one",
            ),
            Self::AtEntry {
                name,
                operation,
                source,
            } => {
                write!(
                    f,
                    "while {operation} entry '{}': {source}",
                    String::from_utf8_lossy(name)
                )
            }
            Self::UnsupportedVersion(version) => write!(f, "unsupported version: {version}"),
            Self::FeatureDisabled { feature } => write!(f, "Cargo feature {feature} is disabled"),
            Self::CannotSkipSolidMember => write!(f, "cannot skip file data in a solid archive"),
            Self::Rar3VmProgramRefused => write!(
                f,
                "archive uses a custom RAR 3 VM filter program; enable allow_rar3_vm_programs to run it"
            ),
            Self::BrokenSolidChain => {
                write!(f, "an earlier member of this solid archive failed to extract")
            }
            Self::UnsupportedFeature {
                family,
                feature,
                unpack_version,
                method,
            } => {
                write!(f, "{family} {feature} is not supported")?;
                if let Some(version) = unpack_version {
                    write!(f, ": unpack version {version}")?;
                }
                if let Some(method) = method {
                    write!(f, ", method {method:#04x}")?;
                }
                Ok(())
            }
            Self::UnsupportedWriterOption {
                target,
                option,
                because,
            } => match because {
                Some(reason) => {
                    write!(f, "{} is not supported by {target} ({reason})", option.name())
                }
                None => write!(f, "{} is not supported by {target}", option.name()),
            },
            Self::LimitExceeded(detail) => write!(f, "{detail}"),
            Self::UnrewritableEntry { name } => write!(
                f,
                "cannot rewrite special entry {:?}: its type or contents cannot be preserved",
                String::from_utf8_lossy(name)
            ),
            Self::Io(error) => write!(f, "I/O error: {}", error.message),
            Self::NeedPassword => write!(f, "a password is required"),
            Self::WrongPasswordOrCorruptData => {
                write!(f, "wrong password or corrupt encrypted data")
            }
            Self::WrongMemberPassword => {
                f.write_str("wrong password for this member, though it fits others in the archive")
            }
            Self::CorruptEncryptedData => {
                f.write_str("corrupt data, or encrypted with another password")
            }
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::ChecksumMismatch(detail) => write!(f, "{detail}"),
            Self::MemberEndedEarly { declared, decoded } => write!(
                f,
                "its data ends after {decoded} of its declared {declared} bytes, though what is there matches its checksum"
            ),
            Self::MemberRanPastDeclaredSize { declared } => write!(
                f,
                "its data runs past its declared {declared} bytes; only those were delivered"
            ),
            Self::MemberCutShort { packed, present } => write!(
                f,
                "the archive ends {present} bytes into its {packed} bytes of data"
            ),
            Self::SolidHistoryLost => write!(
                f,
                "members of its solid stream before it were lost to header damage, so it can't be decoded with certainty"
            ),
            Self::Codec(error) => write!(f, "{error}"),
            Self::Rar3Recovery(error) => write!(f, "{error}"),
            Self::Rar5Recovery(error) => write!(f, "{error}"),
            Self::Rar20Crypto(error) => write!(f, "{error}"),
            Self::Rar30Crypto(error) => write!(f, "{error}"),
            Self::Rar50Crypto(error) => write!(f, "{error}"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        // A reader buried inside a decoder has only `io::Error` to report
        // through, so it wraps the real error. Unwrap it again here, otherwise
        // a checksum mismatch surfaces as an I/O failure.
        let error = match error.downcast::<Self>() {
            Ok(inner) => return inner,
            Err(error) => error,
        };
        Self::Io(IoError {
            kind: error.kind(),
            message: error.to_string(),
            source: Arc::new(error),
            writing: false,
            refused: false,
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AtArchiveOffset { source, .. }
            | Self::AtEntry { source, .. }
            | Self::InVolume { source, .. }
            | Self::DamagedRecoveryVolumes { source, .. } => Some(source),
            Self::Codec(source) => Some(source),
            Self::Rar3Recovery(source) => Some(source),
            Self::Rar5Recovery(source) => Some(source),
            Self::Rar20Crypto(source) => Some(source),
            Self::Rar30Crypto(source) => Some(source),
            Self::Rar50Crypto(source) => Some(source),
            Self::Io(source) => Some(source.source()),
            _ => None,
        }
    }
}

const PUBLISHING: &str = "publishing";

pub(crate) const SAME_OUTPUT_PATH: Error =
    Error::InvalidHeader("multiple archive entries map to the same output path");
pub(crate) const LINK_TARGET_NOT_EXTRACTED: Error =
    Error::InvalidHeader("RAR 5 redirection target was not extracted earlier");

impl Error {
    pub(crate) const fn unsupported(family: ArchiveFamily, feature: &'static str) -> Self {
        Self::UnsupportedFeature {
            family,
            feature,
            unpack_version: None,
            method: None,
        }
    }

    /// The underlying library error, with archive/entry/volume context removed.
    /// The original error still owns and displays every context wrapper.
    pub fn root_cause(&self) -> &Self {
        let mut error = self;
        while let Some(source) = error.context_source() {
            error = source;
        }
        error
    }

    /// The archive offset, member and volume wrappers around the root cause,
    /// outermost first. Each yielded error is one of
    /// [`Error::AtArchiveOffset`], [`Error::AtEntry`] or [`Error::InVolume`].
    pub fn contexts(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |error| error.context_source())
            .take_while(|error| error.context_source().is_some())
    }

    /// Swaps the root cause, keeping the context around it.
    pub(crate) fn with_root_cause(self, root: Self) -> Self {
        match self {
            Self::AtArchiveOffset { offset, source } => {
                source.with_root_cause(root).at_archive_offset(offset)
            }
            Self::AtEntry {
                name,
                operation,
                source,
            } => source.with_root_cause(root).at_entry(name, operation),
            Self::InVolume { index, source } => Self::InVolume {
                index,
                source: Box::new(source.with_root_cause(root)),
            },
            _ => root,
        }
    }

    /// Whether a member that failed with this is a reason to stop, rather
    /// than carry on to the next: an I/O error, the caller's own output
    /// included, or a password not known to open anything in the archive. A
    /// name or symbolic link the file system refuses isn't: it is an I/O
    /// error, but the next member may do. A
    /// [member error handler](crate::ArchiveReadOptions::with_member_error_handler)
    /// can abort on it.
    pub fn ends_extraction(&self) -> bool {
        match self.kind() {
            ErrorKind::Io => !matches!(self.root_cause(), Self::Io(error) if error.refused),
            ErrorKind::BadPassword => !matches!(self.root_cause(), Self::WrongMemberPassword),
            _ => false,
        }
    }

    /// Whether a member failed for where it was to be written, which says nothing of its data.
    #[doc(hidden)]
    pub fn is_of_output(&self) -> bool {
        let root = self.root_cause();
        matches!(self.kind(), ErrorKind::Io | ErrorKind::UnsafePath)
            || *root == SAME_OUTPUT_PATH
            || *root == LINK_TARGET_NOT_EXTRACTED
    }

    fn context_source(&self) -> Option<&Self> {
        match self {
            Self::AtArchiveOffset { source, .. }
            | Self::AtEntry { source, .. }
            | Self::InVolume { source, .. } => Some(source),
            _ => None,
        }
    }

    /// Names the volume a member failed in, counting the first as 0, unless
    /// the error names a volume already or no member. A member that couldn't
    /// be published isn't given one: another thread may have found that out
    /// while the run was already in a later volume.
    pub(crate) fn in_member_volume(self, index: usize) -> Self {
        match self.entry_context() {
            None | Some((_, PUBLISHING)) => self,
            Some(_) => self.in_volume(index),
        }
    }

    /// Marks a failure to write the data of an output already created, for
    /// [`Self::is_write_failure`] to find once `error` is one of these.
    pub(crate) fn writing(error: std::io::Error) -> std::io::Error {
        Self::marked(error, |error| error.writing = true)
    }

    /// Marks the failure to make a symlink the file system refuses, for [`Self::ends_extraction`].
    pub(crate) fn making_symlink(error: std::io::Error) -> std::io::Error {
        if !crate::output_tree::refuses_symlinks(&error) {
            return error;
        }
        Self::marked(error, |error| error.refused = true)
    }

    fn marked(error: std::io::Error, mark: impl FnOnce(&mut IoError)) -> std::io::Error {
        let kind = error.kind();
        let mut error = Self::from(error);
        if let Self::Io(error) = &mut error {
            mark(error);
        }
        std::io::Error::new(kind, error)
    }

    /// Marks the failure to create an output as the file system refusing its
    /// name, if that is what it is, for [`Self::ends_extraction`]. Returns
    /// whether it is, or is one [`Self::making_symlink`] marked.
    pub(crate) fn mark_refused(self) -> (Self, bool) {
        let refused = match self.root_cause() {
            Self::Io(error) if error.refused => return (self, true),
            Self::Io(error)
                if !error.writing && crate::output_tree::refuses_name(&error.source) =>
            {
                Self::Io(IoError {
                    refused: true,
                    ..error.clone()
                })
            }
            _ => return (self, false),
        };
        (self.with_root_cause(refused), true)
    }

    /// Whether an output was created but its data couldn't be written, as on a full disk.
    pub(crate) fn is_write_failure(&self) -> bool {
        matches!(self.root_cause(), Self::Io(error) if error.writing)
    }

    /// Names the member whose verified output couldn't be put in place.
    pub(crate) fn unpublished(self, name: &[u8]) -> Self {
        if self.entry_context().is_some() {
            return self;
        }
        self.at_entry(name.to_vec(), PUBLISHING)
    }

    /// Names the volume the error came from, counting the first as 0, unless
    /// it names one already.
    pub(crate) fn in_volume(self, index: usize) -> Self {
        if self.volume_index().is_some() || matches!(self, Self::Cancelled) {
            return self;
        }
        Self::InVolume {
            index,
            source: Box::new(self),
        }
    }

    /// The outermost member context, if this error identifies a member.
    pub fn entry_context(&self) -> Option<(&[u8], &'static str)> {
        self.contexts().find_map(|error| match error {
            Self::AtEntry {
                name, operation, ..
            } => Some((name.as_slice(), *operation)),
            _ => None,
        })
    }

    /// The volume this error is traced to, counting the first as 0. When
    /// volume contexts nest, the innermost one wins: it is where the fault
    /// is, rather than where reading began.
    pub fn volume_index(&self) -> Option<usize> {
        self.contexts()
            .filter_map(|error| match error {
                Self::InVolume { index, .. } => Some(*index),
                _ => None,
            })
            .last()
    }

    /// Which limit refused the operation and its numbers, looking through
    /// context wrappers; None unless the error's kind is
    /// [`ErrorKind::ResourceLimit`]. For [`Error::RepairFallbackFailed`] and
    /// [`Error::DamagedRecoveryVolumes`] they are those of the error that gave
    /// it its kind.
    pub fn limit_detail(&self) -> Option<LimitDetail> {
        match *self.root_cause() {
            Self::LimitExceeded(detail) => Some(detail),
            Self::Codec(crate::codec::Error::WorkspaceLimitExceeded(ref error)) => {
                Some(error.as_ref().into())
            }
            Self::Codec(crate::codec::Error::Io(ref error))
            | Self::Rar5Recovery(crate::recovery::rar5::Error::TypedIo(ref error)) => {
                error.limit_detail()
            }
            Self::Rar5Recovery(crate::recovery::rar5::Error::RepairWorkspaceLimitExceeded {
                limit,
                required,
            }) => Some(LimitDetail::new(
                LimitKind::RecoveryWorkspace,
                limit,
                required,
            )),
            Self::RepairFallbackFailed { ref repair, .. } => repair.limit_detail(),
            Self::DamagedRecoveryVolumes { ref source, .. } => source.limit_detail(),
            _ => None,
        }
    }

    /// Classify the cause without discarding its diagnostic context.
    pub fn kind(&self) -> ErrorKind {
        match self.root_cause() {
            Self::AtArchiveOffset { .. } | Self::AtEntry { .. } | Self::InVolume { .. } => {
                unreachable!("root cause has no context wrapper")
            }
            Self::UnsupportedSignature | Self::UnsupportedVersion(_) => {
                ErrorKind::UnsupportedFormat
            }
            Self::FeatureDisabled { .. }
            | Self::Rar50Crypto(crate::crypto::rar50::Error::FeatureDisabled)
            | Self::CannotSkipSolidMember
            | Self::BrokenSolidChain
            | Self::Rar3VmProgramRefused
            | Self::UnsupportedFeature { .. }
            | Self::UnsupportedWriterOption { .. }
            | Self::UnrewritableEntry { .. } => ErrorKind::UnsupportedFeature,
            Self::NeedPassword => ErrorKind::PasswordRequired,
            Self::WrongPasswordOrCorruptData
            | Self::WrongMemberPassword
            | Self::Rar50Crypto(crate::crypto::rar50::Error::BadPassword) => ErrorKind::BadPassword,
            Self::ChecksumMismatch(_) => ErrorKind::ChecksumMismatch,
            Self::Rar5Recovery(crate::recovery::rar5::Error::Cancelled) => ErrorKind::Cancelled,
            Self::Io(_) | Self::Rar5Recovery(crate::recovery::rar5::Error::Io(_)) => ErrorKind::Io,
            Self::LimitExceeded(_)
            | Self::Rar5Recovery(crate::recovery::rar5::Error::RepairWorkspaceLimitExceeded {
                ..
            }) => ErrorKind::ResourceLimit,
            Self::Codec(crate::codec::Error::Io(error)) => error.kind(),
            Self::Codec(crate::codec::Error::WorkspaceLimitExceeded(_)) => ErrorKind::ResourceLimit,
            Self::Cancelled | Self::Codec(crate::codec::Error::Cancelled) => ErrorKind::Cancelled,
            Self::EntryNotFound => ErrorKind::EntryNotFound,
            Self::DuplicateEntry => ErrorKind::DuplicateEntry,
            Self::InputSymlink
            | Self::InvalidArgument(_)
            | Self::Rar30Crypto(crate::crypto::rar30::Error::NonUtf8Password) => {
                ErrorKind::InvalidArgument
            }
            Self::UnsafePath(_) => ErrorKind::UnsafePath,
            Self::SourceChanged(_) => ErrorKind::SourceChanged,
            Self::WriterFailure(_) => ErrorKind::WriterFailure,
            Self::RepairFallbackFailed { repair, .. } => repair.kind(),
            Self::DamagedRecoveryVolumes { source, .. } => source.kind(),
            Self::TooShort
            | Self::InvalidHeader(_)
            | Self::MissingVolume
            | Self::VolumeOutOfOrder
            | Self::SolidVolumesNotRead
            | Self::MemberEndedEarly { .. }
            | Self::MemberRanPastDeclaredSize { .. }
            | Self::MemberCutShort { .. }
            | Self::SolidHistoryLost
            | Self::CorruptEncryptedData
            | Self::Codec(_)
            | Self::Rar3Recovery(_)
            | Self::Rar5Recovery(_)
            | Self::Rar20Crypto(_)
            | Self::Rar30Crypto(_)
            | Self::Rar50Crypto(_) => ErrorKind::InvalidArchive,
        }
    }

    pub fn at_archive_offset(self, offset: usize) -> Self {
        Self::AtArchiveOffset {
            offset,
            source: Box::new(self),
        }
    }

    pub fn at_entry(self, name: Vec<u8>, operation: &'static str) -> Self {
        Self::AtEntry {
            name,
            operation,
            source: Box::new(self),
        }
    }
}

impl From<crate::codec::Error> for Error {
    fn from(error: crate::codec::Error) -> Self {
        match error {
            crate::codec::Error::Cancelled => Self::Cancelled,
            crate::codec::Error::Rar3VmProgramRefused => Self::Rar3VmProgramRefused,
            crate::codec::Error::Io(error) => *error,
            crate::codec::Error::WorkspaceLimitExceeded(error) => {
                Self::LimitExceeded(error.as_ref().into())
            }
            error => Self::Codec(error),
        }
    }
}

impl From<crate::recovery::rar5::Error> for Error {
    fn from(error: crate::recovery::rar5::Error) -> Self {
        match error {
            crate::recovery::rar5::Error::Cancelled => Self::Cancelled,
            crate::recovery::rar5::Error::TypedIo(error) => *error,
            crate::recovery::rar5::Error::RepairWorkspaceLimitExceeded { limit, required } => {
                Self::LimitExceeded(LimitDetail::new(
                    LimitKind::RecoveryWorkspace,
                    limit,
                    required,
                ))
            }
            error => Self::Rar5Recovery(error),
        }
    }
}

impl From<crate::recovery::rar3::Error> for Error {
    fn from(error: crate::recovery::rar3::Error) -> Self {
        Self::Rar3Recovery(error)
    }
}

impl From<crate::crypto::rar20::Error> for Error {
    fn from(error: crate::crypto::rar20::Error) -> Self {
        Self::Rar20Crypto(error)
    }
}

impl From<crate::crypto::rar30::Error> for Error {
    fn from(error: crate::crypto::rar30::Error) -> Self {
        Self::Rar30Crypto(error)
    }
}

impl From<crate::crypto::rar50::Error> for Error {
    fn from(error: crate::crypto::rar50::Error) -> Self {
        use crate::crypto::rar50::Error as Crypto;
        match error {
            Crypto::FeatureDisabled => Self::FeatureDisabled {
                feature: "encryption",
            },
            Crypto::KdfCountTooLarge => Self::unsupported(ArchiveFamily::Rar50Plus, "KDF count"),
            Crypto::BadPassword => Self::WrongPasswordOrCorruptData,
            Crypto::UnalignedInput => Self::InvalidHeader("RAR 5 AES input is not block aligned"),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn context_accessors_find_the_innermost_volume_and_outermost_member() {
        use super::{ChecksumDetail, Error};
        let at_entry = |name: &[u8], source| Error::AtEntry {
            name: name.to_vec(),
            operation: "extracting",
            source: Box::new(source),
        };
        let in_volume = |index, source| Error::InVolume {
            index,
            source: Box::new(source),
        };
        let at_offset = |source| Error::AtArchiveOffset {
            offset: 7,
            source: Box::new(source),
        };
        let cases = [
            (Error::MissingVolume, None, None, 0),
            (in_volume(2, Error::MissingVolume), Some(2), None, 1),
            (
                at_entry(
                    b"a",
                    in_volume(
                        1,
                        Error::ChecksumMismatch(ChecksumDetail::Crc32 {
                            expected: 1,
                            actual: 2,
                        }),
                    ),
                ),
                Some(1),
                Some(&b"a"[..]),
                2,
            ),
            (
                in_volume(
                    3,
                    at_entry(
                        b"a",
                        Error::ChecksumMismatch(ChecksumDetail::Crc32 {
                            expected: 1,
                            actual: 2,
                        }),
                    ),
                ),
                Some(3),
                Some(&b"a"[..]),
                2,
            ),
            (
                in_volume(
                    0,
                    at_offset(at_entry(
                        b"outer",
                        at_entry(b"inner", in_volume(4, Error::MissingVolume)),
                    )),
                ),
                Some(4),
                Some(&b"outer"[..]),
                5,
            ),
        ];
        for (error, volume, member, depth) in cases {
            assert_eq!(error.volume_index(), volume, "{error}");
            assert_eq!(
                error.entry_context().map(|(name, _)| name),
                member,
                "{error}"
            );
            assert_eq!(error.contexts().count(), depth, "{error}");
            assert!(error.root_cause().contexts().next().is_none(), "{error}");
        }
    }

    #[test]
    fn machine_readable_codes_remain_stable_and_distinct() {
        let cases = [
            (ErrorKind::InvalidArchive, "INVALID_ARCHIVE"),
            (ErrorKind::InvalidArgument, "INVALID_OPTION"),
            (ErrorKind::UnsupportedFormat, "UNSUPPORTED_FORMAT"),
            (ErrorKind::UnsupportedFeature, "UNSUPPORTED_FEATURE"),
            (ErrorKind::PasswordRequired, "PASSWORD_REQUIRED"),
            (ErrorKind::BadPassword, "BAD_PASSWORD"),
            (ErrorKind::ChecksumMismatch, "CHECKSUM_MISMATCH"),
            (ErrorKind::EntryNotFound, "ENTRY_NOT_FOUND"),
            (ErrorKind::DuplicateEntry, "DUPLICATE_ENTRY"),
            (ErrorKind::UnsafePath, "UNSAFE_ENTRY_NAME"),
            (ErrorKind::Io, "IO"),
            (ErrorKind::ResourceLimit, "RESOURCE_LIMIT"),
            (ErrorKind::Cancelled, "CANCELLED"),
            (ErrorKind::SourceChanged, "SOURCE_CHANGED"),
            (ErrorKind::WriterFailure, "WRITE_FAILED"),
        ];
        let mut codes = std::collections::HashSet::new();
        for (kind, expected) in cases {
            assert_eq!(kind.code(), expected);
            assert!(codes.insert(kind.code()), "duplicate error code {expected}");
        }
    }

    #[test]
    fn resource_diagnostics_retain_required_used_and_limit_values() {
        let cases = [
            (
                Error::LimitExceeded(LimitDetail::new(LimitKind::Rar50Scratch, 11, 23)),
                "RAR 5 scratch limit 11 bytes exceeded (requires 23)",
            ),
            (
                Error::LimitExceeded(LimitDetail::new(LimitKind::Rar50FilterMemory, 11, 23)),
                "RAR 5 filter workspace limit 11 bytes exceeded (requires 23)",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.kind(), ErrorKind::ResourceLimit);
            assert_eq!(error.to_string(), expected);
            assert!(std::error::Error::source(&error).is_none());
        }
        assert_eq!(
            Error::CannotSkipSolidMember.to_string(),
            "cannot skip file data in a solid archive"
        );
        assert_eq!(
            Error::CannotSkipSolidMember.kind(),
            ErrorKind::UnsupportedFeature
        );
        assert!(Error::CannotSkipSolidMember.entry_context().is_none());
        // The archive may be fine: the earlier member could have failed on
        // its sink or been cancelled.
        assert_eq!(
            Error::BrokenSolidChain.kind(),
            ErrorKind::UnsupportedFeature
        );
    }

    #[test]
    fn every_limit_is_one_variant_that_reports_its_numbers() {
        let plain = |kind| LimitDetail::new(kind, 1, 2);
        let cases = [
            (plain(LimitKind::MemberOutput), "member requires 2 output bytes, above the configured limit of 1 bytes"),
            (plain(LimitKind::SolidSkipBudget), "skipping solid members requires decoding 2 bytes, above the solid skip budget of 1 bytes"),
            (plain(LimitKind::HeaderCount), "parsing requires at least 2 headers, above the configured limit of 1 headers"),
            (plain(LimitKind::HeaderBytes), "parsing requires at least 2 header bytes, above the configured limit of 1 bytes"),
            (plain(LimitKind::TotalOutput).with_used(3), "extraction requires at least 2 total output bytes, above the configured limit of 1 bytes (3 bytes already accepted)"),
            (plain(LimitKind::Rar50Dictionary), "RAR 5 member declares a 2-byte dictionary, above the configured limit of 1 bytes"),
            (plain(LimitKind::Rar50BufferedDecode), "RAR 5 filtered member requires buffered decoding of 2 bytes, above the configured limit of 1 bytes"),
            (plain(LimitKind::Rar50Scratch), "RAR 5 scratch limit 1 bytes exceeded (requires 2)"),
            (plain(LimitKind::RewriteStaging), "rewrite staging limit 1 bytes exceeded (requires 2)"),
            (plain(LimitKind::Rar50FilterMemory), "RAR 5 filter workspace limit 1 bytes exceeded (requires 2)"),
            (plain(LimitKind::Memory).with_dictionary_size(4), "compression needs at least 2 bytes of working memory for a 4-byte dictionary, above the configured limit of 1 bytes"),
            (plain(LimitKind::CodecWorkspace).with_used(3), "memory limit of 1 bytes exceeded (requires 2; 3 bytes already in use)"),
            (plain(LimitKind::RecoveryWorkspace), "RAR 5 recovery repair workspace limit 1 bytes exceeded (requires 2)"),
        ];
        for (detail, message) in cases {
            let error = Error::LimitExceeded(detail);
            assert_eq!(error.to_string(), message);
            let wrapped = error.at_entry(b"a".to_vec(), "extracting");
            assert_eq!(wrapped.kind(), ErrorKind::ResourceLimit);
            assert_eq!(wrapped.limit_detail(), Some(detail));
        }
        assert_eq!(Error::NeedPassword.limit_detail(), None);
    }

    #[test]
    fn codec_and_recovery_limits_become_that_variant() {
        use crate::recovery::rar5::Error as Recovery;
        let codec = crate::codec::Error::WorkspaceLimitExceeded(Box::new(
            crate::codec::WorkspaceLimitError {
                limit: 1,
                required: 2,
                used: 3,
            },
        ));
        let recovery = Recovery::RepairWorkspaceLimitExceeded {
            limit: 1,
            required: 2,
        };
        let staging = LimitDetail::new(LimitKind::RewriteStaging, 1, 2);
        for (converted, wrapped, detail) in [
            (
                Error::from(codec.clone()),
                Error::Codec(codec),
                LimitDetail::new(LimitKind::CodecWorkspace, 1, 2).with_used(3),
            ),
            (
                Error::from(recovery.clone()),
                Error::Rar5Recovery(recovery),
                LimitDetail::new(LimitKind::RecoveryWorkspace, 1, 2),
            ),
            (
                Error::from(Recovery::from(Error::LimitExceeded(staging))),
                Error::Rar5Recovery(Recovery::from(Error::LimitExceeded(staging))),
                staging,
            ),
        ] {
            assert_eq!(converted, Error::LimitExceeded(detail));
            assert_eq!(converted.to_string(), wrapped.to_string());
            assert_eq!(wrapped.limit_detail(), Some(detail));
        }
    }

    #[test]
    fn codec_io_transport_retains_library_error_types() {
        for cause in [
            Error::Cancelled,
            Error::NeedPassword,
            Error::LimitExceeded(LimitDetail::new(LimitKind::MemberOutput, 1, 2)),
        ] {
            let transported = crate::codec::Error::from(std::io::Error::other(cause.clone()));
            assert_eq!(Error::from(transported.clone()), cause);
            assert_eq!(Error::Codec(transported).kind(), cause.kind());
        }
    }

    #[test]
    fn codec_workspace_refusal_keeps_its_resource_classification_and_details() {
        let cause = crate::codec::Error::WorkspaceLimitExceeded(Box::new(
            crate::codec::WorkspaceLimitError {
                limit: 12,
                required: 16,
                used: 8,
            },
        ));
        let error = Error::from(cause.clone()).at_archive_offset(42);
        assert_eq!(error.kind(), ErrorKind::ResourceLimit);
        assert_eq!(
            error.limit_detail(),
            Some(LimitDetail::new(LimitKind::CodecWorkspace, 12, 16).with_used(8))
        );
        let transported = std::io::Error::other(error.root_cause().clone());
        assert_eq!(crate::codec::Error::from(transported), cause);
        assert!(error.to_string().contains("memory limit of 12 bytes"));
    }

    use super::*;

    #[test]
    fn classification_survives_every_context_order_without_losing_details() {
        let cases = [
            (Error::NeedPassword, ErrorKind::PasswordRequired),
            (Error::WrongPasswordOrCorruptData, ErrorKind::BadPassword),
            (Error::WrongMemberPassword, ErrorKind::BadPassword),
            (Error::CorruptEncryptedData, ErrorKind::InvalidArchive),
            (
                Error::Rar50Crypto(crate::crypto::rar50::Error::BadPassword),
                ErrorKind::BadPassword,
            ),
            (
                Error::UnsupportedFeature {
                    family: ArchiveFamily::Rar15To40,
                    feature: "compression",
                    unpack_version: Some(99),
                    method: Some(9),
                },
                ErrorKind::UnsupportedFeature,
            ),
            (
                Error::UnsupportedVersion(ArchiveVersion::Rar50),
                ErrorKind::UnsupportedFormat,
            ),
            (
                Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
                ErrorKind::Io,
            ),
            (
                Error::Rar5Recovery(crate::recovery::rar5::Error::Io(
                    std::io::ErrorKind::WriteZero,
                )),
                ErrorKind::Io,
            ),
            (
                Error::LimitExceeded(
                    LimitDetail::new(LimitKind::Memory, 1, 2).with_dictionary_size(1),
                ),
                ErrorKind::ResourceLimit,
            ),
            (
                Error::LimitExceeded(
                    LimitDetail::new(LimitKind::TotalOutput, 100, 110).with_used(60),
                ),
                ErrorKind::ResourceLimit,
            ),
            (
                Error::Codec(crate::codec::Error::Cancelled),
                ErrorKind::Cancelled,
            ),
            (
                Error::LimitExceeded(LimitDetail::new(LimitKind::HeaderCount, 1, 2)),
                ErrorKind::ResourceLimit,
            ),
            (
                Error::LimitExceeded(LimitDetail::new(LimitKind::HeaderBytes, 1, 2)),
                ErrorKind::ResourceLimit,
            ),
            (Error::Cancelled, ErrorKind::Cancelled),
            (
                Error::WriterFailure("layout failure"),
                ErrorKind::WriterFailure,
            ),
            (Error::VolumeOutOfOrder, ErrorKind::InvalidArchive),
            (Error::EntryNotFound, ErrorKind::EntryNotFound),
            (Error::DuplicateEntry, ErrorKind::DuplicateEntry),
            (Error::InputSymlink, ErrorKind::InvalidArgument),
            (Error::UnsafePath("path refusal"), ErrorKind::UnsafePath),
            (
                Error::SourceChanged("changed source"),
                ErrorKind::SourceChanged,
            ),
            (
                Error::InvalidHeader("password is required; unsafe; I/O error"),
                ErrorKind::InvalidArchive,
            ),
            (
                Error::ChecksumMismatch(ChecksumDetail::Blake2sp),
                ErrorKind::ChecksumMismatch,
            ),
        ];
        for (cause, expected) in cases {
            assert_eq!(cause.kind(), expected);
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let mut wrapped = cause.clone();
                for wrapper in order {
                    wrapped = match wrapper {
                        0 => wrapped.at_archive_offset(42),
                        1 => wrapped.at_entry(b"member".to_vec(), "reading"),
                        _ => Error::InVolume {
                            index: 2,
                            source: Box::new(wrapped),
                        },
                    };
                }
                assert_eq!(wrapped.kind(), expected);
                assert_eq!(wrapped.root_cause(), &cause);
                assert_eq!(
                    wrapped.entry_context(),
                    Some((b"member".as_slice(), "reading"))
                );
                assert!(wrapped.to_string().contains("in volume 3"));
                assert!(wrapped.to_string().contains("member"));
            }
        }
    }

    #[test]
    fn archive_offset_context_exposes_source_error() {
        let error = Error::InvalidHeader("bad block").at_archive_offset(0x1234);

        assert_eq!(
            error.to_string(),
            "at archive offset 0x1234: invalid header: bad block"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("invalid header: bad block".to_string())
        );
    }

    #[test]
    fn entry_context_exposes_source_error() {
        let error = Error::ChecksumMismatch(ChecksumDetail::Crc32 {
            expected: 1,
            actual: 2,
        })
        .at_entry(b"hello.txt".to_vec(), "verifying");

        assert_eq!(
            error.to_string(),
            "while verifying entry 'hello.txt': checksum mismatch: expected 0x00000001, got 0x00000002"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("checksum mismatch: expected 0x00000001, got 0x00000002".to_string())
        );
    }

    #[test]
    fn io_error_preserves_error_kind() {
        let error = Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "locked",
        ));

        assert!(matches!(
            error,
            Error::Io(ref source) if source.kind == std::io::ErrorKind::PermissionDenied
        ));
        assert_eq!(error.to_string(), "I/O error: locked");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("locked".to_string())
        );
    }

    #[test]
    fn io_error_partial_eq_compares_kind_and_message_ignoring_source_identity() {
        let permission = Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "locked",
        ));
        let permission_again = Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "locked",
        ));
        let different_kind =
            Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "locked"));
        let different_message = Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "elsewhere",
        ));

        // Same kind + same message → equal even though Arc<io::Error> differs.
        assert_eq!(permission, permission_again);
        // Differing kind or message → not equal.
        assert_ne!(permission, different_kind);
        assert_ne!(permission, different_message);
    }

    #[test]
    fn unsupported_codec_errors_are_not_reported_as_invalid_headers() {
        let member = |feature, method| Error::UnsupportedFeature {
            family: ArchiveFamily::Rar15To40,
            feature,
            unpack_version: Some(14),
            method,
        };
        for (error, message) in [
            (
                member("compression", Some(0x33)),
                "RAR 1.5-4 compression is not supported: unpack version 14, method 0x33",
            ),
            (
                member("encryption", None),
                "RAR 1.5-4 encryption is not supported: unpack version 14",
            ),
            (
                Error::unsupported(ArchiveFamily::Rar13, "recovery repair"),
                "RAR 1.3/1.4 recovery repair is not supported",
            ),
        ] {
            assert_eq!(error.kind(), ErrorKind::UnsupportedFeature);
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn codec_errors_remain_inspectable_without_changing_display_text() {
        let error = Error::from(crate::codec::Error::NeedMoreInput);

        assert!(matches!(
            error,
            Error::Codec(crate::codec::Error::NeedMoreInput)
        ));
        assert_eq!(error.to_string(), "codec input is truncated");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("codec input is truncated".to_string())
        );
    }

    #[test]
    fn recovery_errors_remain_inspectable_without_changing_display_text() {
        let error = Error::from(crate::recovery::rar5::Error::TooManyDamagedShards);

        assert!(matches!(
            error,
            Error::Rar5Recovery(crate::recovery::rar5::Error::TooManyDamagedShards)
        ));
        assert_eq!(
            error.to_string(),
            "RAR 5 recovery data cannot repair this many damaged shards"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("RAR 5 recovery data cannot repair this many damaged shards".to_string())
        );
    }

    #[test]
    fn rar3_recovery_errors_remain_in_source_chain() {
        let error = Error::from(crate::recovery::rar3::Error::DecodeFailed);

        assert_eq!(error.to_string(), "RAR 3 recovery decode failed");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("RAR 3 recovery decode failed".to_string())
        );
    }

    #[test]
    fn rar30_crypto_errors_remain_in_source_chain() {
        let error = Error::from(crate::crypto::rar30::Error::UnalignedInput);

        assert!(matches!(
            error,
            Error::Rar30Crypto(crate::crypto::rar30::Error::UnalignedInput)
        ));
        assert_eq!(error.to_string(), "RAR 3.x AES input is not block aligned");
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("RAR 3.x AES input is not block aligned".to_string())
        );
    }

    #[test]
    fn rar20_crypto_errors_remain_in_source_chain() {
        let error = Error::from(crate::crypto::rar20::Error::UnalignedInput);

        assert!(matches!(
            error,
            Error::Rar20Crypto(crate::crypto::rar20::Error::UnalignedInput)
        ));
        assert_eq!(
            error.to_string(),
            "RAR 2.0 cipher input is not block aligned"
        );
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("RAR 2.0 cipher input is not block aligned".to_string())
        );
    }

    #[test]
    fn rar50_crypto_errors_convert_to_the_errors_callers_match_on() {
        use crate::crypto::rar50::Error as Crypto;
        assert_eq!(
            Error::from(Crypto::BadPassword),
            Error::WrongPasswordOrCorruptData
        );
        for (error, kind) in [
            (Crypto::KdfCountTooLarge, ErrorKind::UnsupportedFeature),
            (Crypto::FeatureDisabled, ErrorKind::UnsupportedFeature),
            (Crypto::BadPassword, ErrorKind::BadPassword),
            (Crypto::UnalignedInput, ErrorKind::InvalidArchive),
        ] {
            assert_eq!(Error::from(error).kind(), kind);
        }
    }

    #[test]
    fn simple_display_variants_render_their_messages() {
        assert_eq!(Error::TooShort.to_string(), "input is too short");
        assert_eq!(
            Error::UnsupportedSignature.to_string(),
            "unsupported archive signature"
        );
        assert_eq!(Error::NeedPassword.to_string(), "a password is required");
        assert_eq!(
            Error::WrongPasswordOrCorruptData.to_string(),
            "wrong password or corrupt encrypted data"
        );
        assert_eq!(
            Error::ChecksumMismatch(ChecksumDetail::Blake2sp).to_string(),
            "checksum mismatch: BLAKE2sp hashes differ"
        );
        assert_eq!(
            Error::ChecksumMismatch(ChecksumDetail::Sum16 {
                expected: 0xabcd,
                actual: 0x1234
            })
            .to_string(),
            "checksum mismatch: expected 0xabcd, got 0x1234"
        );
        assert_eq!(
            Error::UnsupportedVersion(ArchiveVersion::Rar50).to_string(),
            "unsupported version: rar50"
        );
        assert_eq!(
            Error::LimitExceeded(LimitDetail::new(LimitKind::Rar50BufferedDecode, 536_870_912, 734_003_200))
            .to_string(),
            "RAR 5 filtered member requires buffered decoding of 734003200 bytes, above the configured limit of 536870912 bytes"
        );
    }

    #[test]
    fn rar3_recovery_errors_render_messages_through_from_conversion() {
        assert_eq!(
            Error::from(crate::recovery::rar3::Error::InvalidParitySize).to_string(),
            "RAR 3 recovery parity size is invalid"
        );
        assert_eq!(
            Error::from(crate::recovery::rar3::Error::InvalidCodewordSize).to_string(),
            "RAR 3 recovery codeword size is invalid"
        );
        assert_eq!(
            Error::from(crate::recovery::rar3::Error::TooManyErasures).to_string(),
            "RAR 3 recovery data cannot repair this many erasures"
        );
        assert_eq!(
            Error::from(crate::recovery::rar3::Error::DecodeFailed).to_string(),
            "RAR 3 recovery decode failed"
        );
    }

    #[test]
    fn rar5_recovery_errors_render_messages_for_every_named_variant() {
        let cases = [
            (
                crate::recovery::rar5::Error::BadRecoveryChunk,
                "RAR 5 recovery chunk is invalid",
            ),
            (
                crate::recovery::rar5::Error::OddShardSize,
                "RAR 5 recovery shard size is odd",
            ),
            (
                crate::recovery::rar5::Error::PlanOverflow,
                "RAR 5 recovery plan overflows",
            ),
            (
                crate::recovery::rar5::Error::PrefixExceedsPlan,
                "RAR 5 recovery prefix exceeds planned shard capacity",
            ),
            (
                crate::recovery::rar5::Error::ShardSizeMismatch,
                "RAR 5 recovery shard sizes differ",
            ),
            (
                crate::recovery::rar5::Error::TooManyShards,
                "RAR 5 recovery shard count is invalid",
            ),
            (
                crate::recovery::rar5::Error::SingularElement,
                "RAR 5 recovery matrix is singular",
            ),
        ];
        for (variant, expected) in cases {
            assert_eq!(Error::from(variant).to_string(), expected);
        }
    }

    #[test]
    fn codec_invalid_data_display_uses_inner_message() {
        assert_eq!(
            Error::from(crate::codec::Error::InvalidData("bad symbol")).to_string(),
            "bad symbol"
        );
    }
}
