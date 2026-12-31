use crate::version::{ArchiveFamily, ArchiveVersion};
use std::sync::Arc;

pub type Result<T> = std::result::Result<T, Error>;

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

/// Which configured limit refused an operation; see [`Error::limit_detail`].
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
    WriterSpool,
    WriterSpoolMemory,
    WriterPreparedHeader,
    WriterPreparation,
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
            Self::WriterSpool => "writer_spool",
            Self::WriterSpoolMemory => "writer_spool_memory",
            Self::WriterPreparedHeader => "writer_prepared_header",
            Self::WriterPreparation => "writer_preparation",
            Self::Memory => "memory",
            Self::CodecWorkspace => "codec_workspace",
            Self::RecoveryWorkspace => "recovery_workspace",
        }
    }
}

/// The numbers a limit error carries, from [`Error::limit_detail`]. Bytes,
/// except for [`LimitKind::HeaderCount`], which counts headers.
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

#[derive(Debug, Clone)]
pub struct IoError {
    pub kind: std::io::ErrorKind,
    pub message: String,
    source: Arc<std::io::Error>,
    writing: bool,
    refused_name: bool,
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
    UnsupportedFeature {
        version: ArchiveVersion,
        feature: &'static str,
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
    /// `required` is the declared size or the minimum attempted output size.
    MemberOutputLimitExceeded {
        limit: u64,
        required: u64,
    },
    /// Skipped solid members, decoded only to be discarded, would need
    /// `required` bytes in all, above `ArchiveReadOptions::solid_skip_budget`.
    SolidSkipBudgetExceeded {
        limit: u64,
        required: u64,
    },
    /// Cumulative top-level headers required; diagnostic sums saturate at u64::MAX.
    HeaderCountLimitExceeded {
        limit: u64,
        required: u64,
    },
    /// Cumulative plaintext header bytes required, saturated at u64::MAX.
    HeaderBytesLimitExceeded {
        limit: u64,
        required: u64,
    },
    /// Total logical output refusal. `used` is accepted output before refusal;
    /// `required` is used plus the declared size or offered chunk, saturated at
    /// u64::MAX (a lower bound if the attempted sum cannot be represented).
    TotalOutputLimitExceeded {
        limit: u64,
        required: u64,
        used: u64,
    },
    Rar50DictionaryLimitExceeded {
        limit: u64,
        required: u64,
    },
    Rar50BufferedDecodeLimitExceeded {
        limit: u64,
        required: u64,
    },
    Rar50ScratchLimitExceeded {
        limit: u64,
        required: u64,
    },
    /// A member a rewrite cannot carry over: a special file, or a link or
    /// directory whose type or contents the writer cannot reproduce.
    UnrewritableEntry {
        name: Vec<u8>,
    },
    /// Retained rewrite payload bytes, excluding decoder and writer workspace.
    RewriteStagingLimitExceeded {
        limit: u64,
        required: u64,
    },
    Rar50FilterMemoryLimitExceeded {
        limit: u64,
        required: u64,
    },
    /// Aggregate logical spool storage, including in-flight growth reservations.
    /// Diagnostic `required` saturates at u64::MAX on accounting overflow.
    WriterSpoolLimitExceeded {
        limit: u64,
        required: u64,
        used: u64,
    },
    /// Shared capacity of in-memory spool payloads and indexes, including reservations.
    WriterSpoolMemoryLimitExceeded {
        limit: u64,
        required: u64,
        used: u64,
    },
    /// Retained RAR5/7 prepared header image capacity, including reservations.
    WriterPreparedHeaderLimitExceeded {
        limit: u64,
        required: u64,
        used: u64,
    },
    WriterPreparationLimitExceeded {
        limit: u64,
        required: u64,
        used: u64,
    },
    MemoryLimitExceeded {
        limit: u64,
        required: u64,
        dictionary_size: u64,
    },
    UnsupportedFamilyFeature {
        family: ArchiveFamily,
        feature: &'static str,
    },
    UnsupportedCompression {
        family: &'static str,
        unpack_version: u8,
        method: u8,
    },
    UnsupportedEncryption {
        family: &'static str,
        unpack_version: u8,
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
    CrcMismatch {
        expected: u16,
        actual: u16,
    },
    Crc32Mismatch {
        expected: u32,
        actual: u32,
    },
    HashMismatch {
        hash_type: u64,
    },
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
            Self::UnsupportedFeature { version, feature } => {
                write!(f, "feature {feature} is not supported by {version}")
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
            Self::MemberOutputLimitExceeded { limit, required } => write!(f,
                "member requires {required} output bytes, above the configured limit of {limit} bytes"),
            Self::SolidSkipBudgetExceeded { limit, required } => write!(f,
                "skipping solid members requires decoding {required} bytes, above the solid skip budget of {limit} bytes"),
            Self::HeaderCountLimitExceeded { limit, required } => write!(f,
                "parsing requires at least {required} headers, above the configured limit of {limit} headers"),
            Self::HeaderBytesLimitExceeded { limit, required } => write!(f,
                "parsing requires at least {required} header bytes, above the configured limit of {limit} bytes"),
            Self::TotalOutputLimitExceeded { limit, required, used } => write!(f,
                "extraction requires at least {required} total output bytes, above the configured limit of {limit} bytes ({used} bytes already accepted)"),
            Self::Rar50DictionaryLimitExceeded { limit, required } => write!(
                f,
                "RAR 5 member declares a {required}-byte dictionary, above the configured limit of {limit} bytes"
            ),
            Self::Rar50BufferedDecodeLimitExceeded { limit, required } => write!(
                f,
                "RAR 5 filtered member requires buffered decoding of {required} bytes, above the configured limit of {limit} bytes"
            ),
            Self::Rar50ScratchLimitExceeded { limit, required } => write!(f, "RAR 5 scratch limit {limit} bytes exceeded (requires {required})"),
            Self::UnrewritableEntry { name } => write!(
                f,
                "cannot rewrite special entry {:?}: its type or contents cannot be preserved",
                String::from_utf8_lossy(name)
            ),
            Self::RewriteStagingLimitExceeded { limit, required } => write!(f, "rewrite staging limit {limit} bytes exceeded (requires {required})"),
            Self::Rar50FilterMemoryLimitExceeded { limit, required } => write!(f, "RAR 5 filter workspace limit {limit} bytes exceeded (requires {required})"),
            Self::WriterSpoolLimitExceeded { limit, required, used } => write!(f,
                "writer spool limit {limit} bytes exceeded (requires {required}; {used} bytes already retained or reserved)"),
            Self::WriterPreparationLimitExceeded { limit, required, used } => write!(f,
                "writer preparation limit {limit} bytes exceeded (requires {required}; {used} bytes already retained or reserved)"),
            Self::WriterPreparedHeaderLimitExceeded { limit, required, used } => write!(f,
                "writer prepared header limit {limit} bytes exceeded (requires {required}; {used} bytes already retained or reserved)"),
            Self::WriterSpoolMemoryLimitExceeded { limit, required, used } => write!(f,
                "writer spool memory limit {limit} bytes exceeded (requires {required}; {used} bytes already retained or reserved)"),
            Self::MemoryLimitExceeded {
                limit,
                required,
                dictionary_size,
            } => write!(
                f,
                "compression needs at least {required} bytes of working memory for a {dictionary_size}-byte dictionary, above the configured limit of {limit} bytes"
            ),
            Self::UnsupportedFamilyFeature { family, feature } => {
                write!(f, "feature {feature} is not supported by {family}")
            }
            Self::UnsupportedCompression {
                family,
                unpack_version,
                method,
            } => write!(
                f,
                "{family} compression is not supported: unpack version {unpack_version}, method {method:#04x}"
            ),
            Self::UnsupportedEncryption {
                family,
                unpack_version,
            } => write!(
                f,
                "{family} encryption is not supported: unpack version {unpack_version}"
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
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    "checksum mismatch: expected {expected:#06x}, got {actual:#06x}"
                )
            }
            Self::Crc32Mismatch { expected, actual } => {
                write!(
                    f,
                    "checksum mismatch: expected {expected:#010x}, got {actual:#010x}"
                )
            }
            Self::HashMismatch { hash_type } => {
                write!(f, "hash mismatch for hash type {hash_type}")
            }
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
            refused_name: false,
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

impl Error {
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
    /// name the file system refuses, such as one that is too long, isn't: it
    /// is an I/O error, but the next member's name may do. A
    /// [member error handler](crate::ArchiveReadOptions::with_member_error_handler)
    /// can abort on it, as `rars` does.
    pub fn ends_extraction(&self) -> bool {
        match self.kind() {
            ErrorKind::Io => !matches!(self.root_cause(), Self::Io(error) if error.refused_name),
            ErrorKind::BadPassword => !matches!(self.root_cause(), Self::WrongMemberPassword),
            _ => false,
        }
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
        let kind = error.kind();
        std::io::Error::new(
            kind,
            match Self::from(error) {
                Self::Io(error) => Self::Io(IoError {
                    writing: true,
                    ..error
                }),
                other => other,
            },
        )
    }

    /// Marks the failure to create an output as the file system refusing its
    /// name, if that is what it is, for [`Self::ends_extraction`].
    pub(crate) fn mark_refused_name(self) -> (Self, bool) {
        let refused = match self.root_cause() {
            Self::Io(error)
                if !error.writing && crate::output_tree::refuses_name(&error.source) =>
            {
                Self::Io(IoError {
                    refused_name: true,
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
    /// context wrappers; None when the error isn't a limit's, or the limit
    /// carries no numbers. For [`Error::RepairFallbackFailed`] and
    /// [`Error::DamagedRecoveryVolumes`] they are those of the error that gave
    /// it its kind.
    pub fn limit_detail(&self) -> Option<LimitDetail> {
        let detail = |kind, limit, required, used| {
            Some(LimitDetail {
                kind,
                limit,
                required,
                used,
                dictionary_size: None,
            })
        };
        match *self.root_cause() {
            Self::MemberOutputLimitExceeded { limit, required } => {
                detail(LimitKind::MemberOutput, limit, required, None)
            }
            Self::SolidSkipBudgetExceeded { limit, required } => {
                detail(LimitKind::SolidSkipBudget, limit, required, None)
            }
            Self::HeaderCountLimitExceeded { limit, required } => {
                detail(LimitKind::HeaderCount, limit, required, None)
            }
            Self::HeaderBytesLimitExceeded { limit, required } => {
                detail(LimitKind::HeaderBytes, limit, required, None)
            }
            Self::TotalOutputLimitExceeded {
                limit,
                required,
                used,
            } => detail(LimitKind::TotalOutput, limit, required, Some(used)),
            Self::Rar50DictionaryLimitExceeded { limit, required } => {
                detail(LimitKind::Rar50Dictionary, limit, required, None)
            }
            Self::Rar50BufferedDecodeLimitExceeded { limit, required } => {
                detail(LimitKind::Rar50BufferedDecode, limit, required, None)
            }
            Self::Rar50ScratchLimitExceeded { limit, required } => {
                detail(LimitKind::Rar50Scratch, limit, required, None)
            }
            Self::RewriteStagingLimitExceeded { limit, required } => {
                detail(LimitKind::RewriteStaging, limit, required, None)
            }
            Self::Rar50FilterMemoryLimitExceeded { limit, required } => {
                detail(LimitKind::Rar50FilterMemory, limit, required, None)
            }
            Self::WriterSpoolLimitExceeded {
                limit,
                required,
                used,
            } => detail(LimitKind::WriterSpool, limit, required, Some(used)),
            Self::WriterSpoolMemoryLimitExceeded {
                limit,
                required,
                used,
            } => detail(LimitKind::WriterSpoolMemory, limit, required, Some(used)),
            Self::WriterPreparedHeaderLimitExceeded {
                limit,
                required,
                used,
            } => detail(LimitKind::WriterPreparedHeader, limit, required, Some(used)),
            Self::WriterPreparationLimitExceeded {
                limit,
                required,
                used,
            } => detail(LimitKind::WriterPreparation, limit, required, Some(used)),
            Self::MemoryLimitExceeded {
                limit,
                required,
                dictionary_size,
            } => Some(LimitDetail {
                kind: LimitKind::Memory,
                limit,
                required,
                used: None,
                dictionary_size: Some(dictionary_size),
            }),
            Self::Codec(crate::codec::Error::WorkspaceLimitExceeded(ref error)) => detail(
                LimitKind::CodecWorkspace,
                error.limit,
                error.required,
                Some(error.used),
            ),
            Self::Codec(crate::codec::Error::Io(ref error))
            | Self::Rar5Recovery(crate::recovery::rar5::Error::TypedIo(ref error)) => {
                error.limit_detail()
            }
            Self::Rar5Recovery(crate::recovery::rar5::Error::RepairWorkspaceLimitExceeded {
                limit,
                required,
            }) => detail(LimitKind::RecoveryWorkspace, limit, required, None),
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
            | Self::UnsupportedFamilyFeature { .. }
            | Self::UnsupportedCompression { .. }
            | Self::UnsupportedEncryption { .. }
            | Self::UnsupportedWriterOption { .. }
            | Self::UnrewritableEntry { .. } => ErrorKind::UnsupportedFeature,
            Self::NeedPassword => ErrorKind::PasswordRequired,
            Self::WrongPasswordOrCorruptData
            | Self::WrongMemberPassword
            | Self::Rar50Crypto(crate::crypto::rar50::Error::BadPassword) => ErrorKind::BadPassword,
            Self::CrcMismatch { .. } | Self::Crc32Mismatch { .. } | Self::HashMismatch { .. } => {
                ErrorKind::ChecksumMismatch
            }
            Self::Rar5Recovery(crate::recovery::rar5::Error::Cancelled) => ErrorKind::Cancelled,
            Self::Io(_) | Self::Rar5Recovery(crate::recovery::rar5::Error::Io(_)) => ErrorKind::Io,
            Self::Rar50ScratchLimitExceeded { .. }
            | Self::RewriteStagingLimitExceeded { .. }
            | Self::Rar50FilterMemoryLimitExceeded { .. }
            | Self::MemoryLimitExceeded { .. }
            | Self::WriterSpoolLimitExceeded { .. }
            | Self::WriterSpoolMemoryLimitExceeded { .. }
            | Self::WriterPreparedHeaderLimitExceeded { .. }
            | Self::WriterPreparationLimitExceeded { .. }
            | Self::MemberOutputLimitExceeded { .. }
            | Self::SolidSkipBudgetExceeded { .. }
            | Self::HeaderCountLimitExceeded { .. }
            | Self::HeaderBytesLimitExceeded { .. }
            | Self::TotalOutputLimitExceeded { .. }
            | Self::Rar50DictionaryLimitExceeded { .. }
            | Self::Rar50BufferedDecodeLimitExceeded { .. }
            | Self::Rar5Recovery(crate::recovery::rar5::Error::RebuildTooLarge)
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
            error => Self::Codec(error),
        }
    }
}

impl From<crate::recovery::rar5::Error> for Error {
    fn from(error: crate::recovery::rar5::Error) -> Self {
        match error {
            crate::recovery::rar5::Error::Cancelled => Self::Cancelled,
            crate::recovery::rar5::Error::TypedIo(error) => *error,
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
            Crypto::KdfCountTooLarge => Self::UnsupportedFeature {
                version: ArchiveVersion::Rar50,
                feature: "RAR 5 KDF count",
            },
            Crypto::BadPassword => Self::WrongPasswordOrCorruptData,
            Crypto::UnalignedInput => Self::InvalidHeader("RAR 5 AES input is not block aligned"),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn context_accessors_find_the_innermost_volume_and_outermost_member() {
        use super::Error;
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
                        Error::Crc32Mismatch {
                            expected: 1,
                            actual: 2,
                        },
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
                        Error::Crc32Mismatch {
                            expected: 1,
                            actual: 2,
                        },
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
                Error::Rar50ScratchLimitExceeded { limit: 11, required: 23 },
                "RAR 5 scratch limit 11 bytes exceeded (requires 23)",
            ),
            (
                Error::Rar50FilterMemoryLimitExceeded { limit: 11, required: 23 },
                "RAR 5 filter workspace limit 11 bytes exceeded (requires 23)",
            ),
            (
                Error::WriterSpoolLimitExceeded { limit: 11, required: 23, used: 7 },
                "writer spool limit 11 bytes exceeded (requires 23; 7 bytes already retained or reserved)",
            ),
            (
                Error::WriterPreparationLimitExceeded { limit: 11, required: 23, used: 7 },
                "writer preparation limit 11 bytes exceeded (requires 23; 7 bytes already retained or reserved)",
            ),
            (
                Error::WriterPreparedHeaderLimitExceeded { limit: 11, required: 23, used: 7 },
                "writer prepared header limit 11 bytes exceeded (requires 23; 7 bytes already retained or reserved)",
            ),
            (
                Error::WriterSpoolMemoryLimitExceeded { limit: 11, required: 23, used: 7 },
                "writer spool memory limit 11 bytes exceeded (requires 23; 7 bytes already retained or reserved)",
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
    fn every_limit_error_gives_its_numbers() {
        use super::{Error, LimitDetail, LimitKind};
        let two = |limit, required| (limit, required, None);
        let three = |limit, required, used| (limit, required, Some(used));
        let codec = |limit, required, used| {
            Error::Codec(crate::codec::Error::WorkspaceLimitExceeded(Box::new(
                crate::codec::WorkspaceLimitError {
                    limit,
                    required,
                    used,
                },
            )))
        };
        let recovery = |limit, required| {
            Error::Rar5Recovery(crate::recovery::rar5::Error::RepairWorkspaceLimitExceeded {
                limit,
                required,
            })
        };
        let cases = [
            (
                Error::MemberOutputLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::MemberOutput,
                two(1, 2),
            ),
            (
                Error::SolidSkipBudgetExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::SolidSkipBudget,
                two(1, 2),
            ),
            (
                Error::HeaderCountLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::HeaderCount,
                two(1, 2),
            ),
            (
                Error::HeaderBytesLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::HeaderBytes,
                two(1, 2),
            ),
            (
                Error::TotalOutputLimitExceeded {
                    limit: 1,
                    required: 2,
                    used: 3,
                },
                LimitKind::TotalOutput,
                three(1, 2, 3),
            ),
            (
                Error::Rar50DictionaryLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::Rar50Dictionary,
                two(1, 2),
            ),
            (
                Error::Rar50BufferedDecodeLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::Rar50BufferedDecode,
                two(1, 2),
            ),
            (
                Error::Rar50ScratchLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::Rar50Scratch,
                two(1, 2),
            ),
            (
                Error::RewriteStagingLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::RewriteStaging,
                two(1, 2),
            ),
            (
                Error::Rar50FilterMemoryLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                LimitKind::Rar50FilterMemory,
                two(1, 2),
            ),
            (
                Error::WriterSpoolLimitExceeded {
                    limit: 1,
                    required: 2,
                    used: 3,
                },
                LimitKind::WriterSpool,
                three(1, 2, 3),
            ),
            (
                Error::WriterSpoolMemoryLimitExceeded {
                    limit: 1,
                    required: 2,
                    used: 3,
                },
                LimitKind::WriterSpoolMemory,
                three(1, 2, 3),
            ),
            (
                Error::WriterPreparedHeaderLimitExceeded {
                    limit: 1,
                    required: 2,
                    used: 3,
                },
                LimitKind::WriterPreparedHeader,
                three(1, 2, 3),
            ),
            (
                Error::WriterPreparationLimitExceeded {
                    limit: 1,
                    required: 2,
                    used: 3,
                },
                LimitKind::WriterPreparation,
                three(1, 2, 3),
            ),
            (codec(1, 2, 3), LimitKind::CodecWorkspace, three(1, 2, 3)),
            (recovery(1, 2), LimitKind::RecoveryWorkspace, two(1, 2)),
        ];
        for (error, kind, (limit, required, used)) in cases {
            let expected = LimitDetail {
                kind,
                limit,
                required,
                used,
                dictionary_size: None,
            };
            assert_eq!(error.limit_detail(), Some(expected), "{error}");
            let wrapped = error.at_entry(b"a".to_vec(), "extracting");
            assert_eq!(wrapped.limit_detail(), Some(expected), "{wrapped}");
        }
        let memory = Error::MemoryLimitExceeded {
            limit: 1,
            required: 2,
            dictionary_size: 4,
        };
        let detail = memory.limit_detail().unwrap();
        assert_eq!(
            (detail.kind, detail.dictionary_size),
            (LimitKind::Memory, Some(4))
        );
        let typed = Error::Rar5Recovery(crate::recovery::rar5::Error::TypedIo(Box::new(
            Error::RewriteStagingLimitExceeded {
                limit: 1,
                required: 2,
            },
        )));
        assert_eq!(
            typed.limit_detail().unwrap().kind,
            LimitKind::RewriteStaging
        );
        assert_eq!(Error::NeedPassword.limit_detail(), None);
    }

    #[test]
    fn codec_io_transport_retains_library_error_types() {
        for cause in [
            Error::Cancelled,
            Error::NeedPassword,
            Error::MemberOutputLimitExceeded {
                limit: 1,
                required: 2,
            },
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
        assert!(matches!(error.root_cause(), Error::Codec(actual) if actual == &cause));
        assert!(error.to_string().contains("codec workspace limit 12"));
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
                Error::UnsupportedCompression {
                    family: "RAR",
                    unpack_version: 99,
                    method: 9,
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
                Error::MemoryLimitExceeded {
                    limit: 1,
                    required: 2,
                    dictionary_size: 1,
                },
                ErrorKind::ResourceLimit,
            ),
            (
                Error::TotalOutputLimitExceeded {
                    limit: 100,
                    required: 110,
                    used: 60,
                },
                ErrorKind::ResourceLimit,
            ),
            (
                Error::Codec(crate::codec::Error::Cancelled),
                ErrorKind::Cancelled,
            ),
            (
                Error::HeaderCountLimitExceeded {
                    limit: 1,
                    required: 2,
                },
                ErrorKind::ResourceLimit,
            ),
            (
                Error::HeaderBytesLimitExceeded {
                    limit: 1,
                    required: 2,
                },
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
                Error::HashMismatch { hash_type: 0 },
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
        let error = Error::Crc32Mismatch {
            expected: 1,
            actual: 2,
        }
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
        assert_eq!(
            Error::UnsupportedCompression {
                family: "RAR 1.5-4.x",
                unpack_version: 14,
                method: 0x33,
            }
            .to_string(),
            "RAR 1.5-4.x compression is not supported: unpack version 14, method 0x33"
        );
        assert_eq!(
            Error::UnsupportedEncryption {
                family: "RAR 1.5-4.x",
                unpack_version: 14,
            }
            .to_string(),
            "RAR 1.5-4.x encryption is not supported: unpack version 14"
        );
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
            Error::HashMismatch { hash_type: 7 }.to_string(),
            "hash mismatch for hash type 7"
        );
        assert_eq!(
            Error::CrcMismatch {
                expected: 0xabcd,
                actual: 0x1234
            }
            .to_string(),
            "checksum mismatch: expected 0xabcd, got 0x1234"
        );
        assert_eq!(
            Error::UnsupportedVersion(ArchiveVersion::Rar50).to_string(),
            "unsupported version: rar50"
        );
        assert_eq!(
            Error::UnsupportedFeature {
                version: ArchiveVersion::Rar50,
                feature: "quantum compression",
            }
            .to_string(),
            "feature quantum compression is not supported by rar50"
        );
        assert_eq!(
            Error::Rar50BufferedDecodeLimitExceeded {
                limit: 536_870_912,
                required: 734_003_200,
            }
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

    #[test]
    fn unsupported_family_feature_display_renders_family_and_feature() {
        assert_eq!(
            Error::UnsupportedFamilyFeature {
                family: ArchiveFamily::Rar13,
                feature: "recovery repair for RAR 1.3/1.4 archives",
            }
            .to_string(),
            "feature recovery repair for RAR 1.3/1.4 archives is not supported by RAR 1.3/1.4",
        );
    }
}
