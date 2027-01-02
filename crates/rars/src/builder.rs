//! One archive builder for every format.
//!
//! The writers underneath are per-family and take different entry types, and
//! choosing between them is the same twenty decisions in every binding. This
//! module makes that choice once: name the format, add members, ask for bytes
//! or a file or a volume set. The Python extension and the WebAssembly package
//! are thin translations of the type below, which is the point of it living
//! here rather than in one of them.

mod rewrite;

pub(crate) use rewrite::RewriteSource;

use crate::write_progress::{check_cancelled, EmissionWriter, ProgressReporter, ResourceProgress};
use crate::write_stream::CallerOutput;
use crate::{
    rar13, rar15_40, rar50, ArchiveFamily, ArchiveVersion, EntrySource, Error, FeatureSet, Result,
    WriteProgress, WriterResources,
};
use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

struct ConvertedEntries {
    entries: Vec<rar50::ArchiveEntry>,
    _charge: Option<crate::streaming::CapacityCharge>,
}

/// The DOS archive bit, which is what a member gets when the caller offers no
/// mode of its own. Zero would be legal and would read as "no attributes",
/// which no real RAR writer emits.
const DOS_ARCHIVE_ATTR: u32 = 0x20;

// Host IDs are format-specific: legacy RAR uses 3 for Unix, RAR 5 uses 1.
// Keep the host paired with its attributes. Merely correcting the RAR 5 ID
// while retaining DOS_ARCHIVE_ATTR would make reference extractors interpret
// 0x20 as Unix permissions, producing an unexpectedly restricted file.
const RAR15_HOST_UNIX: u8 = 3;
const RAR50_HOST_UNIX: u64 = 1;

pub(crate) type PendingArchive =
    crate::pending_archive::PendingArchive<Option<crate::streaming::CapacityCharge>>;

impl PendingArchive {
    fn path_charge(
        resources: &WriterResources,
        capacity: usize,
    ) -> Result<Option<crate::streaming::CapacityCharge>> {
        let mut charge = resources.execution_charge();
        if let Some(charge) = &mut charge {
            charge.grow_to(capacity as u64)?;
        }
        Ok(charge)
    }

    fn with_resources(destination: &Path, resources: &WriterResources) -> Result<(Self, fs::File)> {
        Self::with_admission(destination, |capacity| {
            Self::path_charge(resources, capacity)
        })
    }

    #[cfg(test)]
    fn with_sequence(
        destination: &Path,
        resources: &WriterResources,
        next_sequence: impl FnMut() -> u64,
    ) -> Result<(Self, fs::File)> {
        Self::create_with_sequence(
            destination,
            |capacity| Self::path_charge(resources, capacity),
            next_sequence,
        )
    }
}

#[derive(Debug, Clone, Copy)]
enum EntryAttributes {
    Dos(u64),
    Unix(u32),
}

/// A member queued for writing.
///
/// The bytes are either held directly or fetched from an [`EntrySource`] when
/// the writer reaches the member. Held bytes are shared with the RAR5/7 writer,
/// not copied. Sources are what keep a large archive off the heap.
#[derive(Debug, Clone)]
struct BuilderEntry {
    id: usize,
    name: Vec<u8>,
    data: Arc<Vec<u8>>,
    source: Option<EntrySource>,
    is_directory: bool,
    times: StoredTimes,
    legacy_unicode_name: Option<Vec<u8>>,
    file_comment: Option<Vec<u8>>,
    encryption: Option<EntryEncryption>,
    redirection: Option<rar50::FileRedirection>,
    redirection_size: Option<u64>,
    attributes: EntryAttributes,
    /// The host a RAR 1.5-4.x member had in the archive being rewritten,
    /// written again while `attributes` are still of that host's kind.
    legacy_host_os: Option<u8>,
    /// Packed data carried over from the archive being rewritten, which the
    /// writer copies instead of reading `source`.
    copied: Option<CopiedData>,
    /// Set on a member that a rewrite brought over.
    carried: Option<Carried>,
}

/// Where a rewrite found a member, which stays with it through edits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Carried {
    /// Its place among the members of the archive or set.
    pub(crate) index: usize,
    /// Whether `source` only stands in for a payload that is still to be staged.
    pub(crate) payload: bool,
}

/// A payload to decode before a builder can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RewritePayload {
    pub(crate) id: usize,
    pub(crate) index: usize,
    pub(crate) size: u64,
}

/// A member's packed data in the archive being rewritten, in the form its
/// family's writer copies.
#[derive(Debug, Clone)]
pub(crate) enum CopiedData {
    Rar50(crate::rar50::write::CopiedPayload),
    Rar15To40(rar15_40::CopiedMember),
    Rar13(rar13::CopiedMember),
}

impl CopiedData {
    fn family(&self) -> ArchiveFamily {
        match self {
            Self::Rar50(_) => ArchiveFamily::Rar50Plus,
            Self::Rar15To40(_) => ArchiveFamily::Rar15To40,
            Self::Rar13(_) => ArchiveFamily::Rar13,
        }
    }
}

/// A member's times in the forms the writers take, encoded once when they're
/// given: RAR 1.3–4.x use `mtime` as a DOS time plus a copied extended-time
/// record; RAR5/7 use Unix seconds, nanoseconds and their own record.
#[derive(Debug, Clone, Default)]
struct StoredTimes {
    mtime: Option<u32>,
    mtime_nanoseconds: Option<u32>,
    record: Option<crate::file_times::TimeRecord>,
    legacy_extended: Option<Vec<u8>>,
}

/// A RAR5/7 member's times in Unix time, from its seconds and its record.
fn rar50_entry_times(entry: &BuilderEntry) -> crate::FileTimes {
    let mut times = entry
        .times
        .record
        .map(crate::file_times::TimeRecord::times)
        .unwrap_or_default();
    if times.modified.is_none() {
        times.modified = entry.times.mtime.and_then(|seconds| {
            crate::Timestamp::new(
                i64::from(seconds),
                entry.times.mtime_nanoseconds.unwrap_or(0),
            )
        });
    }
    times
}

/// Attach a copied RAR5 record as the writer expects: a record's own
/// modification time replaces the seconds field, and fractional seconds
/// move into the record when it carries only other times.
fn attach_time_record(
    entry: &mut BuilderEntry,
    record: Option<crate::file_times::TimeRecord>,
) -> Result<()> {
    if let Some(record) = record {
        record.encode()?;
    }
    if record.is_some_and(|record| record.modified.is_some()) {
        entry.times.mtime = None;
    }
    let record = if let (Some(mut record), Some(seconds), Some(nanoseconds)) =
        (record, entry.times.mtime, entry.times.mtime_nanoseconds)
    {
        record.modified = Some(crate::file_times::RecordTime::Unix {
            seconds,
            nanoseconds,
        });
        record.encode()?;
        entry.times.mtime = None;
        Some(record)
    } else {
        record
    };
    entry.times.mtime_nanoseconds = None;
    entry.times.record = record;
    Ok(())
}

#[derive(Debug, Clone)]
struct EntryEncryption {
    data_password: Option<Vec<u8>>,
    comment_password: Option<Vec<u8>>,
}

impl BuilderEntry {
    fn attributes(&self) -> u64 {
        match self.attributes {
            // add_bytes/add_source can receive permission bits alone, whereas
            // add_path supplies a complete st_mode. Supply regular-file type
            // bits only when absent so both forms describe Unix metadata.
            EntryAttributes::Unix(mode) if mode & 0o170000 == 0 => u64::from(mode | 0o100000),
            EntryAttributes::Unix(mode) => u64::from(mode),
            EntryAttributes::Dos(attributes) => attributes,
        }
    }

    fn rar50_attr(&self) -> u64 {
        self.attributes()
    }

    fn rar15_attr(&self) -> u32 {
        // set_dos_attributes validates the target family's field width.
        self.attributes() as u32
    }

    fn rar13_attr(&self) -> u8 {
        match self.attributes {
            EntryAttributes::Dos(attributes) => attributes as u8,
            EntryAttributes::Unix(_) => DOS_ARCHIVE_ATTR as u8,
        }
    }

    fn rar50_host_os(&self) -> u64 {
        if matches!(self.attributes, EntryAttributes::Unix(_)) {
            RAR50_HOST_UNIX
        } else {
            0 // Windows host, DOS attributes.
        }
    }

    fn rar15_host_os(&self) -> u8 {
        let unix = matches!(self.attributes, EntryAttributes::Unix(_));
        if let Some(host) = self.legacy_host_os {
            let kept = match crate::AttrSource::rar15_40(host) {
                crate::AttrSource::Dos => !unix,
                crate::AttrSource::Unix => unix,
                _ => false,
            };
            if kept {
                return host;
            }
        }
        // The RAR 1.5 writer still downgrades Unix metadata to DOS for old
        // extractor compatibility; RAR 2.x-4.x retain the Unix host and mode.
        if unix {
            RAR15_HOST_UNIX
        } else {
            0 // MS-DOS host, DOS attributes.
        }
    }
}

/// A pending file can seek, so a member's header can be patched after its payload.
enum SingleOutput<'a> {
    Stream(&'a mut dyn Write),
    File(&'a mut fs::File),
}

impl<'a> SingleOutput<'a> {
    fn writer(self) -> &'a mut dyn Write {
        match self {
            Self::Stream(output) => output,
            Self::File(output) => output,
        }
    }
}

/// Assembles an archive from members added one at a time.
///
/// Nothing is encoded until [`to_bytes`](Self::to_bytes),
/// [`write_to_path`](Self::write_to_path) or
/// [`build_volumes`](Self::build_volumes) is called, so the same builder can be
/// written more than once and to more than one format.
///
/// ```no_run
/// # fn main() -> rars::Result<()> {
/// let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
/// builder.add_bytes(b"hello.txt".to_vec(), b"hello".to_vec(), None, None)?;
/// let archive = builder.to_bytes()?;
/// # let _ = archive;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Builder {
    format: ArchiveVersion,
    compression: Option<u8>,
    store: bool,
    solid: bool,
    password: Option<Vec<u8>>,
    encrypt_headers: bool,
    comment: Option<Vec<u8>>,
    comment_password: Option<Vec<u8>>,
    recovery_percent: Option<u64>,
    locked: bool,
    quick_open: bool,
    blake2sp: bool,
    archive_metadata: Option<rar50::ArchiveMetadataRecord>,
    legacy_archive_comment_metadata: Option<(u32, u8)>,
    legacy_unpack_version: Option<u8>,
    dictionary_size: Option<u64>,
    filter_policy: Option<crate::FilterPolicy>,
    compression_method: Option<rar15_40::Rar29Method>,
    archive_name: Option<Vec<u8>>,
    volume_size: Option<usize>,
    // Boxed: moving or removing a member shifts the ones after it, and the
    // entries are large.
    #[allow(clippy::vec_box)]
    entries: Vec<Box<BuilderEntry>>,
    /// Each entry's ID and its place in the queue, sorted by ID, so finding
    /// one reads this rather than every entry.
    positions: Vec<(usize, usize)>,
    next_entry_id: usize,
    allow_duplicate_names: bool,
    /// The archive that carried members are of.
    rewrite_source: Option<Arc<RewriteSource>>,
    staging_directory: Option<std::path::PathBuf>,
    max_staged_bytes: Option<u64>,
}

impl Builder {
    /// A builder for `format`, with the writer's own default compression level.
    pub fn new(format: ArchiveVersion) -> Self {
        Self {
            format,
            compression: None,
            store: false,
            solid: false,
            password: None,
            encrypt_headers: false,
            comment: None,
            comment_password: None,
            recovery_percent: None,
            locked: false,
            quick_open: false,
            blake2sp: false,
            archive_metadata: None,
            legacy_archive_comment_metadata: None,
            legacy_unpack_version: None,
            dictionary_size: None,
            filter_policy: None,
            compression_method: None,
            archive_name: None,
            volume_size: None,
            entries: Vec::new(),
            positions: Vec::new(),
            next_entry_id: 0,
            allow_duplicate_names: false,
            rewrite_source: None,
            staging_directory: None,
            max_staged_bytes: None,
        }
    }

    /// The format this builder writes.
    pub fn format(&self) -> ArchiveVersion {
        self.format
    }

    /// Compression level, 0 to 5. `None` leaves the writer's default in place.
    pub fn compression_level(mut self, level: Option<u8>) -> Self {
        self.compression = level;
        self
    }

    /// Store members without compressing them. Storing is a compression level,
    /// not a kind of member, so this wins over any level set above.
    pub fn store(mut self, store: bool) -> Self {
        self.store = store;
        self
    }

    /// Compress members against each other rather than independently.
    pub fn solid(mut self, solid: bool) -> Self {
        self.solid = solid;
        self
    }

    /// Encrypt member data with `password`.
    pub fn password(mut self, password: Option<Vec<u8>>) -> Self {
        self.password = password;
        self
    }

    /// Encrypt the headers as well as the data, hiding the member names and
    /// the archive and member comments. Needs a password.
    pub fn header_encryption(mut self, encrypt: bool) -> Self {
        self.encrypt_headers = encrypt;
        self
    }

    /// Store a BLAKE2sp hash of each member beside its CRC32, the hash rar's
    /// `-htb` writes. RAR 5 and later only. Off by default, as in rar: readers
    /// check the hash rather than the CRC32, and it costs more to compute.
    pub fn blake2sp(mut self, blake2sp: bool) -> Self {
        self.blake2sp = blake2sp;
        self
    }

    /// An archive comment.
    pub fn comment(mut self, comment: Option<Vec<u8>>) -> Self {
        if comment.is_none() {
            self.legacy_archive_comment_metadata = None;
            self.comment_password = None;
        }
        self.comment = comment;
        self
    }

    pub(crate) fn legacy_unpack_version(mut self, version: Option<u8>) -> Self {
        self.legacy_unpack_version = version;
        self
    }

    /// Dictionary size in bytes, for the formats that let a writer choose
    /// one: RAR 1.5 to 4.x and RAR 5 and later. `None` leaves the writer's
    /// default, which follows the compression level. RAR 1.3 has a fixed
    /// window, so writing it with a size set is refused, and so is a size the
    /// format cannot encode.
    pub fn dictionary_size(mut self, size: Option<u64>) -> Self {
        self.dictionary_size = size;
        self
    }

    /// How members are filtered before they are compressed. `None` leaves
    /// the choice to the writer: RAR 5 and later look for a filter, and the
    /// RAR 2.9 family decides member by member.
    ///
    /// [`FilterPolicy::None`](crate::FilterPolicy::None) turns the search
    /// off, and on a format with no filters asks for what happens anyway.
    /// [`Auto`](crate::FilterPolicy::Auto) or an explicit filter on a format
    /// or volume set that cannot carry one is refused when writing. Stored
    /// members are never filtered. In the RAR 2.9 family an explicit filter
    /// codes with LZ unless [`compression_method`](Self::compression_method)
    /// says otherwise, since PPMd cannot carry a filter.
    pub fn filter_policy(mut self, policy: Option<crate::FilterPolicy>) -> Self {
        self.filter_policy = policy;
        self
    }

    /// The compression engine for RAR 2.9 to 4.x members: LZ, PPMd, or
    /// [`Auto`](rar15_40::Rar29Method::Auto) to try PPMd on text. `None` is
    /// `Auto`, or LZ under an explicit [`filter_policy`](Self::filter_policy).
    /// Asking for LZ or PPMd from any other format, or across a volume set,
    /// is refused when writing.
    pub fn compression_method(mut self, method: Option<rar15_40::Rar29Method>) -> Self {
        self.compression_method = method;
        self
    }

    /// Write a quick-open record, a copy of the headers at the end of the
    /// archive that lets a reader list it without walking every member, as
    /// rar's `-qo` does. RAR 5 and later, single archives only. With header
    /// encryption its data is encrypted under the header key, as RAR 7 does.
    pub fn quick_open(mut self, quick_open: bool) -> Self {
        self.quick_open = quick_open;
        self
    }

    /// Record `name` as the archive's original name, with the time it is
    /// written as its creation time, as rar's `-ams` does. RAR 5 and later,
    /// single archives only. It replaces nothing set by
    /// [`archive_metadata`](Self::archive_metadata); asking for both is
    /// refused when writing.
    pub fn archive_name(mut self, name: Option<Vec<u8>>) -> Self {
        self.archive_name = name;
        self
    }

    pub(crate) fn legacy_archive_comment_metadata(mut self, metadata: Option<(u32, u8)>) -> Self {
        self.legacy_archive_comment_metadata = metadata;
        self
    }

    /// Add a recovery record covering this percentage of the archive, from 1
    /// to 100. RAR 2.0 to 4.x write the record RAR 2.90 and 3.x do, sized as
    /// they size it, on a single archive only; RAR 1.3 to 1.5 have none.
    pub fn recovery_percent(mut self, percent: Option<u64>) -> Self {
        self.recovery_percent = percent;
        self
    }

    /// Whether a volume size is set, so the output is a volume set.
    pub fn splits_into_volumes(&self) -> bool {
        self.volume_size.is_some()
    }

    /// Split the output into volumes of at most this many bytes.
    /// [`build_volumes`](Self::build_volumes) requires it; the single-archive
    /// entry points refuse to run while it is set.
    pub fn volume_size(mut self, size: Option<usize>) -> Self {
        self.volume_size = size;
        self
    }

    /// How many members are queued.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no members are queued.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The queued member names, in the order they will be written.
    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.iter().map(|entry| entry.name.as_slice())
    }

    /// Queue `data` under `name`.
    ///
    /// `name` is archive identity, not display text: legacy byte names are
    /// accepted unchanged. RAR5 names use its wire UTF-8 encoding; use
    /// [`crate::filename::encode_rar50`] for native Unix bytes and Unix `mode`
    /// for those nonportable mapped names. [`Self::add_path`] handles this
    /// conversion automatically for filesystem inputs.
    ///
    /// `mtime` is stored as [`set_times`](Self::set_times) describes.
    ///
    /// `mode` is a Unix mode, with optional file-type bits. Without a mode,
    /// the member uses DOS archive attributes and the extractor's default permissions.
    /// RAR 1.3-1.5 output uses DOS metadata even when a Unix mode is supplied.
    pub fn add_bytes(
        &mut self,
        name: Vec<u8>,
        data: Vec<u8>,
        mtime: Option<crate::Timestamp>,
        mode: Option<u32>,
    ) -> Result<()> {
        let times = self.stored_mtime(mtime)?;
        self.push(BuilderEntry {
            id: 0,
            name: self.validate_name(name)?,
            data: Arc::new(data),
            source: None,
            is_directory: false,
            times,
            legacy_unicode_name: None,
            file_comment: None,
            encryption: None,
            redirection: None,
            redirection_size: None,
            attributes: mode.map_or(
                EntryAttributes::Dos(u64::from(DOS_ARCHIVE_ATTR)),
                EntryAttributes::Unix,
            ),
            legacy_host_os: None,
            copied: None,
            carried: None,
        })
    }

    /// Queue a member whose bytes are fetched from `source` when the writer
    /// reaches it.
    /// `mtime` and `mode` have the same meaning as in [`add_bytes`](Self::add_bytes).
    pub fn add_source(
        &mut self,
        name: Vec<u8>,
        source: EntrySource,
        mtime: Option<crate::Timestamp>,
        mode: Option<u32>,
    ) -> Result<()> {
        let times = self.stored_mtime(mtime)?;
        self.push(BuilderEntry {
            id: 0,
            name: self.validate_name(name)?,
            data: Arc::default(),
            source: Some(source),
            is_directory: false,
            times,
            legacy_unicode_name: None,
            file_comment: None,
            encryption: None,
            redirection: None,
            redirection_size: None,
            attributes: mode.map_or(
                EntryAttributes::Dos(u64::from(DOS_ARCHIVE_ATTR)),
                EntryAttributes::Unix,
            ),
            legacy_host_os: None,
            copied: None,
            carried: None,
        })
    }

    /// Replace a queued file's payload while retaining its position and metadata.
    /// Directories and redirections cannot be changed into payload entries.
    /// The source is opened only when writing. Errors leave the entry unchanged.
    pub fn set_source(&mut self, name: &[u8], source: EntrySource) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_source_by_id(id, source)
    }

    /// Identity-based variant of [`set_source`](Self::set_source).
    pub fn set_source_by_id(&mut self, id: usize, source: EntrySource) -> Result<()> {
        let index = self.index_by_id(id)?;
        let name = self.entries[index].name.clone();

        let entry = &mut self.entries[index];
        if entry.is_directory || entry.redirection.is_some() {
            return Err(
                Error::InvalidArgument("payload source requires a regular entry")
                    .at_entry(name.to_vec(), "replacing payload"),
            );
        }
        entry.data = Arc::default();
        entry.source = Some(source);
        entry.copied = None;
        if let Some(carried) = &mut entry.carried {
            carried.payload = false;
        }
        Ok(())
    }

    /// Queue an explicit RAR1.3–4.x or RAR5/7 directory, including an empty one.
    /// `mode` supplies Unix permission bits; otherwise DOS directory flags are used.
    /// `mtime` is as in [`add_bytes`](Self::add_bytes); legacy volume output
    /// is unsupported.
    pub fn add_directory(
        &mut self,
        name: Vec<u8>,
        mtime: Option<crate::Timestamp>,
        mode: Option<u32>,
    ) -> Result<()> {
        if matches!(
            self.format,
            ArchiveVersion::Rar13 | ArchiveVersion::Rar14 | ArchiveVersion::Rar15
        ) && mode.is_some()
        {
            return Err(Error::InvalidArgument(
                "RAR1.x directory output requires DOS attributes",
            ));
        }
        if self.format.family() == ArchiveFamily::Rar13 && self.volume_size.is_some() {
            return Err(Error::InvalidArgument(
                "explicit directories require RAR 1.5 or later, or single-archive RAR 1.3 output",
            ));
        }
        let times = self.stored_mtime(mtime)?;
        self.push(BuilderEntry {
            id: 0,
            name: self.validate_name(name)?,
            data: Arc::default(),
            source: None,
            is_directory: true,
            times,
            legacy_unicode_name: None,
            file_comment: None,
            encryption: None,
            redirection: None,
            redirection_size: None,
            attributes: mode.map_or(EntryAttributes::Dos(0x10), |mode| {
                EntryAttributes::Unix((mode & 0o7777) | 0o040000)
            }),
            legacy_host_os: None,
            copied: None,
            carried: None,
        })
    }

    /// Queue a RAR2.0–4.x or RAR5/7 Unix symbolic link without following its target.
    /// Name and target use archive wire bytes. Relative targets remain unchanged
    /// through renames; the directory flag describes the target, not this entry.
    /// Legacy targets use native bytes and cannot carry a target-directory flag.
    pub fn add_unix_symlink(
        &mut self,
        name: Vec<u8>,
        target: Vec<u8>,
        target_is_directory: bool,
        mtime: Option<crate::Timestamp>,
        mode: Option<u32>,
    ) -> Result<()> {
        if matches!(
            self.format,
            ArchiveVersion::Rar20
                | ArchiveVersion::Rar29
                | ArchiveVersion::Rar30
                | ArchiveVersion::Rar40
        ) {
            if self.volume_size.is_some()
                || target_is_directory
                || target.is_empty()
                || target.contains(&0)
            {
                return Err(Error::InvalidArgument("legacy symbolic links require single-archive output, a nonempty native target without NUL and no target-directory flag"));
            }
            return self.add_bytes(
                name,
                target,
                mtime,
                Some(0o120000 | (mode.unwrap_or(0o777) & 0o7777)),
            );
        }
        let link = rar50::FileRedirection {
            redirection_type: 1,
            flags: u64::from(target_is_directory),
            target_name: target,
        };
        if self.format.family() != ArchiveFamily::Rar50Plus || !link.is_supported_unix_symlink() {
            return Err(Error::InvalidArgument(
                "symbolic links require RAR5/7 output and a nonempty UTF-8 wire target without NUL",
            ));
        }
        let times = self.stored_mtime(mtime)?;
        self.push(BuilderEntry {
            id: 0,
            name: self.validate_name(name)?,
            data: Arc::default(),
            source: None,
            is_directory: false,
            times,
            legacy_unicode_name: None,
            file_comment: None,
            encryption: None,
            redirection: Some(link),
            redirection_size: None,
            attributes: EntryAttributes::Unix(0o120000 | (mode.unwrap_or(0o777) & 0o7777)),
            legacy_host_os: None,
            copied: None,
            carried: None,
        })
    }

    /// Retain a supported RAR5 redirection and its header metadata, without
    /// reading a target. Archive-internal targets are checked before output.
    pub fn add_archive_redirection(&mut self, member: &crate::ArchiveMember) -> Result<()> {
        let link = member
            .supported_redirection()
            .ok_or(Error::InvalidArgument("unsupported redirection metadata"))?;
        if self.format.family() != ArchiveFamily::Rar50Plus {
            return Err(Error::InvalidArgument("redirections require RAR5/7 output"));
        }
        let meta = &member.meta;
        self.push(BuilderEntry {
            id: 0,
            name: self.validate_name(meta.name.clone())?,
            data: Arc::default(),
            source: None,
            is_directory: meta.is_directory,
            times: StoredTimes {
                mtime: meta.file_time,
                mtime_nanoseconds: meta.mtime_refinement.map(|time| time.nanoseconds),
                ..StoredTimes::default()
            },
            legacy_unicode_name: None,
            file_comment: None,
            encryption: None,
            redirection: Some(link.clone()),
            redirection_size: Some(meta.unpacked_size),
            attributes: if meta.host_os == Some(1) {
                EntryAttributes::Unix(meta.file_attr as u32)
            } else {
                EntryAttributes::Dos(meta.file_attr)
            },
            legacy_host_os: None,
            copied: None,
            carried: None,
        })
    }

    fn check_redirection_targets(&self) -> Result<()> {
        if !self.entries.iter().any(|entry| {
            entry
                .redirection
                .as_ref()
                .is_some_and(|link| link.redirection_type >= 4)
        }) {
            return Ok(());
        }
        let mut preceding = std::collections::HashMap::new();
        for entry in &self.entries {
            let size = entry.redirection_size.unwrap_or(match &entry.source {
                Some(source) => source.len()?,
                None => entry.data.len() as u64,
            });
            if let Some(link) = &entry.redirection {
                if link.redirection_type >= 4 && preceding.get(&link.target_name) != Some(&size) {
                    return Err(Error::InvalidArgument("hard-link and file-copy targets must precede the link and have the same size")
                        .at_entry(entry.name.clone(), "validating redirection target"));
                }
            }
            if !entry.is_directory
                && entry
                    .redirection
                    .as_ref()
                    .is_none_or(|link| link.redirection_type >= 4)
            {
                preceding.insert(entry.name.clone(), size);
            }
        }
        Ok(())
    }

    /// Set per-member encryption for RAR1.3–4.x or RAR5/7 output.
    /// Legacy output supports data passwords only, and RAR 1.3 volume sets none.
    /// Explicit None passwords retain plaintext even when the builder has a default password,
    /// except that encrypted headers take the member's comment with them, under their password.
    pub fn set_entry_encryption(
        &mut self,
        name: &[u8],
        data_password: Option<Vec<u8>>,
        comment_password: Option<Vec<u8>>,
    ) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_entry_encryption_by_id(id, data_password, comment_password)
    }

    /// Identity-based variant of [`set_entry_encryption`](Self::set_entry_encryption).
    pub fn set_entry_encryption_by_id(
        &mut self,
        id: usize,
        data_password: Option<Vec<u8>>,
        comment_password: Option<Vec<u8>>,
    ) -> Result<()> {
        let index = self.index_by_id(id)?;

        if (self.format.family() != ArchiveFamily::Rar50Plus && comment_password.is_some())
            || data_password.as_ref().is_some_and(Vec::is_empty)
            || comment_password.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(Error::InvalidArgument(
                "per-entry encryption requires supported output and nonempty passwords; legacy output supports data encryption only",
            ));
        }
        let entry = &mut self.entries[index];
        // Copied packed data stays encrypted as it was, so a member that is
        // to be encrypted otherwise needs a source to code again.
        if entry
            .encryption
            .as_ref()
            .is_none_or(|encryption| encryption.data_password != data_password)
        {
            entry.copied = None;
        }
        entry.encryption = Some(EntryEncryption {
            data_password,
            comment_password,
        });
        Ok(())
    }

    /// Marks a queued file to carry its packed data over from the archive
    /// being rewritten instead of reading its source.
    pub(crate) fn set_copied_by_id(&mut self, id: usize, copied: CopiedData) -> Result<()> {
        let index = self.index_by_id(id)?;
        let entry = &mut self.entries[index];
        if self.format.family() != copied.family()
            || entry.is_directory
            || entry.redirection.is_some()
        {
            return Err(Error::InvalidArgument(
                "only files of the builder's own family can carry copied packed data",
            ));
        }
        entry.copied = Some(copied);
        Ok(())
    }

    pub(crate) fn set_carried_by_id(&mut self, id: usize, carried: Carried) -> Result<()> {
        let index = self.index_by_id(id)?;
        self.entries[index].carried = Some(carried);
        Ok(())
    }

    /// Retain RAR5/7 archive-level metadata and advisory lock/index settings.
    pub fn archive_metadata(
        mut self,
        metadata: Option<rar50::ArchiveMetadataRecord>,
        locked: bool,
        quick_open: bool,
    ) -> Result<Self> {
        if self.format.family() != ArchiveFamily::Rar50Plus {
            return Err(Error::InvalidArgument(
                "archive metadata settings require RAR5/7",
            ));
        }
        if let Some(metadata) = &metadata {
            rar50::write::headers::retained_archive_metadata(
                metadata,
                &WriterResources::default(),
            )?;
        }
        self.archive_metadata = metadata;
        self.locked = locked;
        self.quick_open = quick_open;
        Ok(self)
    }

    /// Encrypt the archive comment with this password, whether or not anything
    /// else is encrypted. Without one, the comment is encrypted only along with
    /// the headers, under their password. Single archives in RAR 3.0 and later
    /// take one; anything else, or a password without a comment, is refused
    /// when writing.
    pub fn archive_comment_password(mut self, password: Option<Vec<u8>>) -> Self {
        self.comment_password = password;
        self
    }

    /// Retain a validated native Unicode name record for a queued legacy entry.
    /// Renaming re-encodes Unicode; unchanged names retain their original bytes.
    pub fn set_legacy_unicode_name(&mut self, name: &[u8], raw: Vec<u8>) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_legacy_unicode_name_by_id(id, raw)
    }

    /// Identity-based variant of [`set_legacy_unicode_name`](Self::set_legacy_unicode_name).
    pub fn set_legacy_unicode_name_by_id(&mut self, id: usize, raw: Vec<u8>) -> Result<()> {
        let index = self.index_by_id(id)?;
        let name = self.entries[index].name.clone();

        if !matches!(
            self.format,
            ArchiveVersion::Rar20
                | ArchiveVersion::Rar29
                | ArchiveVersion::Rar30
                | ArchiveVersion::Rar40
        ) || self.volume_size.is_some()
        {
            return Err(Error::InvalidArgument(
                "legacy Unicode names require single-archive RAR2–4 output",
            ));
        }
        rar15_40::validate_unicode_name(&raw, &name)?;
        let entry = &mut self.entries[index];
        entry.legacy_unicode_name = Some(raw);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_legacy_extended_times(
        &mut self,
        name: &[u8],
        raw: Option<Vec<u8>>,
    ) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_legacy_extended_times_by_id(id, raw)
    }

    /// Keep a RAR 1.5-4.x member's host for RAR 1.5-4.x output, for as long
    /// as its attributes are of that host's kind. Other output ignores it.
    pub(crate) fn set_legacy_host_os_by_id(&mut self, id: usize, host: u8) -> Result<()> {
        let index = self.index_by_id(id)?;
        self.entries[index].legacy_host_os = Some(host);
        Ok(())
    }

    /// Retain a native RAR2.9–4.x extended-time record, including archival time.
    /// Invalid records or other output leave the entry unchanged.
    pub(crate) fn set_legacy_extended_times_by_id(
        &mut self,
        id: usize,
        raw: Option<Vec<u8>>,
    ) -> Result<()> {
        let index = self.index_by_id(id)?;

        if !self.format.is_rar29_format() || self.volume_size.is_some() {
            return Err(Error::InvalidArgument(
                "legacy extended timestamps require single-archive RAR2.9–4.x output",
            ));
        }
        if let Some(raw) = &raw {
            crate::file_times::validate_legacy_extended_times(raw)?;
        }
        let entry = &mut self.entries[index];
        entry.times.legacy_extended = raw;
        Ok(())
    }

    /// Set a queued member's times. A time given replaces the member's; one
    /// left `None` keeps what the member has. RAR5/7 keep all three to the
    /// nanosecond. RAR 1.3–4.x keep only `modified`, as a local-zone DOS time
    /// in 2-second steps from 1980 to 2107, and refuse `created` and `accessed`.
    /// Errors leave the entry unchanged.
    pub fn set_times(&mut self, name: &[u8], times: crate::FileTimes) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_times_by_id(id, times)
    }

    /// Identity-based variant of [`set_times`](Self::set_times).
    pub fn set_times_by_id(&mut self, id: usize, times: crate::FileTimes) -> Result<()> {
        let index = self.index_by_id(id)?;
        if self.format.family() == ArchiveFamily::Rar50Plus {
            let current = rar50_entry_times(&self.entries[index]);
            let stored = self.store_times(crate::FileTimes {
                modified: times.modified.or(current.modified),
                created: times.created.or(current.created),
                accessed: times.accessed.or(current.accessed),
            })?;
            self.entries[index].times = stored;
        } else {
            let stored = self.store_times(times)?;
            if stored.mtime.is_some() {
                let entry = &mut self.entries[index];
                entry.times.mtime = stored.mtime;
                entry.times.legacy_extended = None;
            }
        }
        Ok(())
    }

    /// Give a queued member `source`'s times exactly as stored, for copying a
    /// member into an archive of the same family unchanged.
    pub fn copy_times_by_id(&mut self, id: usize, source: &crate::ArchiveMember) -> Result<()> {
        let index = self.index_by_id(id)?;
        if source.meta.family != self.format.family() {
            return Err(Error::InvalidArgument(
                "stored times copy only within one archive family",
            ));
        }
        match &source.detail {
            crate::ArchiveMemberDetail::Rar50Plus { file_times, .. } => {
                let entry = &mut self.entries[index];
                entry.times.mtime = source.meta.file_time;
                entry.times.mtime_nanoseconds = source
                    .meta
                    .mtime_refinement
                    .map(|detail| detail.nanoseconds)
                    .filter(|&nanoseconds| nanoseconds != 0);
                if file_times.is_some() {
                    attach_time_record(entry, *file_times)?;
                }
            }
            crate::ArchiveMemberDetail::Rar15To40 { extended_times, .. }
                if !extended_times.is_empty() =>
            {
                self.set_legacy_extended_times_by_id(id, Some(extended_times.clone()))?;
                self.entries[index].times.mtime = source.meta.file_time;
            }
            _ => self.entries[index].times.mtime = source.meta.file_time,
        }
        Ok(())
    }

    /// What `times` become in this builder's format.
    fn store_times(&self, times: crate::FileTimes) -> Result<StoredTimes> {
        if self.format.family() == ArchiveFamily::Rar50Plus {
            if times.created.is_none() && times.accessed.is_none() {
                match times.modified {
                    None => return Ok(StoredTimes::default()),
                    Some(time) => {
                        if let Some(seconds) = time.unix_seconds_u32() {
                            return Ok(StoredTimes {
                                mtime: Some(seconds),
                                mtime_nanoseconds: Some(time.nanoseconds())
                                    .filter(|&nanoseconds| nanoseconds != 0),
                                ..StoredTimes::default()
                            });
                        }
                    }
                }
            }
            let record = crate::file_times::TimeRecord::from_times(times)?;
            record.encode()?;
            return Ok(StoredTimes {
                record: Some(record),
                ..StoredTimes::default()
            });
        }
        if times.created.is_some() || times.accessed.is_some() {
            return Err(Error::InvalidArgument(
                "RAR 1.3–4.x keep only a modification time",
            ));
        }
        let mtime = times
            .modified
            .map(|time| {
                crate::timestamp::dos_time(time).ok_or(Error::InvalidArgument(
                    "RAR 1.3–4.x store modification times from 1980 to 2107 only",
                ))
            })
            .transpose()?;
        Ok(StoredTimes {
            mtime,
            ..StoredTimes::default()
        })
    }

    /// A new member's stored times, from the Unix `mtime` its caller gave.
    fn stored_mtime(&self, mtime: Option<crate::Timestamp>) -> Result<StoredTimes> {
        self.store_times(crate::FileTimes {
            modified: mtime,
            ..crate::FileTimes::default()
        })
    }

    /// Sets or removes a queued member's comment. Comments follow the entry
    /// through renames and reordering; `Some(Vec::new())` is an explicit empty comment.
    /// Volume output does not support comments, nor does output before RAR 5 with
    /// encrypted headers, which is refused when writing. Errors leave the entry unchanged.
    pub fn set_file_comment(&mut self, name: &[u8], comment: Option<Vec<u8>>) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_file_comment_by_id(id, comment)
    }

    /// Identity-based variant of [`set_file_comment`](Self::set_file_comment).
    pub fn set_file_comment_by_id(&mut self, id: usize, comment: Option<Vec<u8>>) -> Result<()> {
        let index = self.index_by_id(id)?;

        if comment.is_some() {
            crate::write_plan::validate_option(
                self.format,
                crate::write_plan::WriterOption::FileComment,
                crate::write_plan::PlanShape::new().volumes(self.volume_size.is_some()),
            )?;
        }
        let entry = &mut self.entries[index];
        entry.file_comment = comment;
        Ok(())
    }

    /// Set DOS/Windows attributes for a queued entry, replacing any Unix mode.
    ///
    /// The output host is paired with these flags. Attribute width is checked
    /// against the target format (8 bits for RAR 1.3/1.4, 32 for RAR 1.5-4.x).
    /// The directory bit must agree with the entry kind: changing attributes
    /// cannot change a file into a directory. Errors leave metadata unchanged.
    pub fn set_dos_attributes(&mut self, name: &[u8], attributes: u64) -> Result<()> {
        let id = self.entry_id(name)?;
        self.set_dos_attributes_by_id(id, attributes)
    }

    /// Identity-based variant of [`set_dos_attributes`](Self::set_dos_attributes).
    pub fn set_dos_attributes_by_id(&mut self, id: usize, attributes: u64) -> Result<()> {
        let index = self.index_by_id(id)?;

        use crate::ArchiveFamily;
        let max = match self.format.family() {
            ArchiveFamily::Rar13 => u64::from(u8::MAX),
            ArchiveFamily::Rar15To40 => u64::from(u32::MAX),
            ArchiveFamily::Rar50Plus => u64::MAX,
        };
        if attributes > max {
            return Err(Error::InvalidArgument(
                "DOS attributes exceed the target format's field width",
            ));
        }
        let entry = &mut self.entries[index];
        if entry
            .redirection
            .as_ref()
            .is_some_and(|link| link.redirection_type == 1)
        {
            return Err(Error::InvalidArgument(
                "Unix symbolic links require Unix attributes",
            ));
        }
        if (attributes & 0x10 != 0) != entry.is_directory {
            return Err(Error::InvalidArgument(
                "DOS directory attributes must match the entry kind",
            ));
        }
        entry.attributes = EntryAttributes::Dos(attributes);
        Ok(())
    }

    /// Queue a file, or a directory and everything under it, named
    /// `archive_name` in the archive. A directory is queued ahead of its
    /// children, empty or not, and the children follow in sorted order so the
    /// same tree gives the same archive twice.
    /// `archive_name` and child names use native filename bytes on Unix and
    /// UTF-8 elsewhere. Legacy output preserves these bytes; RAR5/7 applies
    /// the reversible Unix byte mapping. Member lookup uses the encoded name.
    ///
    /// Symlinks are refused rather than followed, at the root and at every
    /// level below it: a link is a name for someone else's file, and copying
    /// what it points at is not what the caller asked for.
    /// Other special files are refused instead of being silently omitted.
    /// Each entry keeps its modification time, in whole seconds, where the
    /// format can hold it, and its Unix mode where the format keeps one.
    /// A failure names the entry it happened at; entries queued before it
    /// stay queued.
    pub fn add_path(&mut self, path: &Path, archive_name: &[u8]) -> Result<()> {
        let at_entry = |error: Error| error.at_entry(archive_name.to_vec(), "adding");
        let meta = fs::symlink_metadata(path).map_err(|error| at_entry(error.into()))?;
        if meta.file_type().is_symlink() {
            return Err(at_entry(Error::InputSymlink));
        }
        if !meta.is_dir() && !meta.is_file() {
            return Err(at_entry(Error::InvalidArgument(
                "input path is not a regular file or directory",
            )));
        }
        // Validate native path syntax before a RAR5 mapping marker can
        // precede the first component of the encoded archive name.
        crate::filename::validate_relative(archive_name)?;
        let name = if cfg!(unix) && self.format.family() == ArchiveFamily::Rar50Plus {
            crate::filename::encode_rar50(archive_name).into_owned()
        } else {
            archive_name.to_vec()
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|time| crate::Timestamp::try_from(time).ok())
            .map(|time| crate::Timestamp::from_unix_seconds(time.unix_seconds()))
            .filter(|&time| self.stored_mtime(Some(time)).is_ok());
        if meta.is_file() {
            return self.add_source(name, EntrySource::from_path(path), mtime, unix_mode(&meta));
        }
        // RAR 1.3 to 1.5 keep DOS attributes for a directory.
        let mode = unix_mode(&meta).filter(|_| {
            !matches!(
                self.format,
                ArchiveVersion::Rar13 | ArchiveVersion::Rar14 | ArchiveVersion::Rar15
            )
        });
        self.add_directory(name, mtime, mode)?;
        let mut children = fs::read_dir(path)
            .and_then(|children| children.collect::<std::io::Result<Vec<_>>>())
            .map_err(|error| at_entry(error.into()))?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let file_name = child.file_name();
            let file_name = crate::filename::native_bytes(&file_name)?;
            let mut child_name = archive_name.to_vec();
            child_name.push(b'/');
            child_name.extend_from_slice(file_name);
            self.add_path(&child.path(), &child_name)?;
        }
        Ok(())
    }

    /// Stable IDs in current archive order, including directories and links.
    /// IDs survive renames/removals and are never reused within this builder.
    pub fn member_ids(&self) -> impl Iterator<Item = usize> + '_ {
        self.entries.iter().map(|entry| entry.id)
    }

    /// Permit duplicate names when importing entries. Name-based editing still
    /// rejects ambiguity; callers must select those members by ID.
    pub fn allow_duplicate_names(mut self, allow: bool) -> Self {
        self.allow_duplicate_names = allow;
        self
    }

    /// Resolve a unique queued name to its stable ID.
    pub fn entry_id(&self, name: &[u8]) -> Result<usize> {
        let mut matches = self.entries.iter().filter(|entry| entry.name == name);
        let entry = matches
            .next()
            .ok_or_else(|| Error::EntryNotFound.at_entry(name.to_vec(), "selecting"))?;
        if matches.next().is_some() {
            return Err(
                Error::InvalidArgument("ambiguous member name; select by member ID")
                    .at_entry(name.to_vec(), "selecting"),
            );
        }
        Ok(entry.id)
    }

    fn index_by_id(&self, id: usize) -> Result<usize> {
        self.positions
            .binary_search_by_key(&id, |&(id, _)| id)
            .map(|at| self.positions[at].1)
            .map_err(|_| Error::EntryNotFound)
    }

    /// Records where the entries in `span` now are.
    fn reposition(&mut self, span: std::ops::Range<usize>) {
        for index in span {
            let id = self.entries[index].id;
            if let Ok(at) = self.positions.binary_search_by_key(&id, |&(id, _)| id) {
                self.positions[at].1 = index;
            }
        }
    }

    /// Drop the uniquely named member. Ambiguous names are rejected.
    pub fn remove(&mut self, name: &[u8]) -> Result<()> {
        self.remove_by_id(self.entry_id(name)?)
    }

    /// Drop exactly one member, identified by its stable ID.
    pub fn remove_by_id(&mut self, id: usize) -> Result<()> {
        let index = self.index_by_id(id)?;
        let name = &self.entries[index].name;
        if self
            .entries
            .iter()
            .any(|entry| entry.id != id && entry.name == *name)
        {
            for entry in &self.entries[index + 1..] {
                if entry
                    .redirection
                    .as_ref()
                    .is_some_and(|link| link.redirection_type >= 4 && link.target_name == *name)
                {
                    return Err(Error::InvalidArgument(
                        "removing this duplicate would retarget a hard link or file copy",
                    ));
                }
                if entry.name == *name && !entry.is_directory {
                    break;
                }
            }
        }
        self.entries.remove(index);
        self.positions.retain_mut(|(each, at)| {
            if *at > index {
                *at -= 1;
            }
            *each != id
        });
        Ok(())
    }

    /// Move exactly one member so it comes just before the member `before`,
    /// both identified by their stable IDs; the others keep their order.
    /// Hard links and file copies find their target by name among the members
    /// before them, so a move that would change the member one of them
    /// resolves to is rejected and leaves the order as it was.
    pub fn move_before_by_id(&mut self, id: usize, before: usize) -> Result<()> {
        let from = self.index_by_id(id)?;
        let to = self.index_by_id(before)?;
        if from == to {
            return Ok(());
        }
        let targets = self.redirection_targets();
        // The member is at one end of the span and goes to the other end.
        let (span, forward) = if from < to {
            (from..to, true)
        } else {
            (to..from + 1, false)
        };
        fn rotate<T>(items: &mut [T], forward: bool) {
            if forward {
                items.rotate_left(1);
            } else {
                items.rotate_right(1);
            }
        }
        rotate(&mut self.entries[span.clone()], forward);
        if !targets.is_empty() && self.redirection_targets() != targets {
            rotate(&mut self.entries[span], !forward);
            return Err(Error::InvalidArgument(
                "moving this member would retarget a hard link or file copy",
            ));
        }
        self.reposition(span);
        Ok(())
    }

    /// Put each replacement where the first, in queue order, of the members
    /// it replaces is, and drop the members it replaces; the other members
    /// keep their order. `replacements` pairs a replacement's ID with the IDs
    /// of the members it replaces, and a replacement that replaces nothing
    /// stays where it is. This is what
    /// [`move_before_by_id`](Self::move_before_by_id) and
    /// [`remove_by_id`](Self::remove_by_id) do one member at a time, in one
    /// pass over the queue rather than one per member.
    ///
    /// Each ID may appear only once. Every hard link and file copy left must
    /// resolve to the member it resolved to before, so dropping or moving
    /// past the member one resolves to is rejected. Any error leaves the
    /// builder as it was.
    pub fn replace_by_ids(&mut self, replacements: &[(usize, Vec<usize>)]) -> Result<()> {
        #[derive(Clone, Copy)]
        enum Slot {
            Keep,
            Drop,
            Place(usize),
        }
        let find = |id: usize| self.index_by_id(id);
        let mut named = std::collections::HashSet::new();
        let mut slots = vec![Slot::Keep; self.entries.len()];
        for (replacement, replaced) in replacements {
            for &id in std::iter::once(replacement).chain(replaced) {
                if !named.insert(id) {
                    return Err(Error::InvalidArgument(
                        "a member appears more than once among the replacements",
                    ));
                }
            }
            let from = find(*replacement)?;
            let mut first = None;
            for &id in replaced {
                let at = find(id)?;
                slots[at] = Slot::Drop;
                first = Some(first.map_or(at, |first: usize| first.min(at)));
            }
            if let Some(first) = first {
                slots[from] = Slot::Drop;
                slots[first] = Slot::Place(from);
            }
        }
        let order: Vec<usize> = slots
            .iter()
            .enumerate()
            .filter_map(|(at, slot)| match *slot {
                Slot::Keep => Some(at),
                Slot::Drop => None,
                Slot::Place(from) => Some(from),
            })
            .collect();
        self.place(
            &order,
            "these replacements would retarget a hard link or file copy",
        )
    }

    /// Drop every member in `ids`, identified by their stable IDs, in one
    /// pass over the queue; the others keep their order. Each ID may appear
    /// only once. Every hard link and file copy left must resolve to the
    /// member it resolved to before, so dropping the member one resolves to
    /// is rejected. Any error leaves the builder as it was.
    pub fn remove_by_ids(&mut self, ids: &[usize]) -> Result<()> {
        let mut kept = vec![true; self.entries.len()];
        for &id in ids {
            let at = self.index_by_id(id)?;
            if !std::mem::replace(&mut kept[at], false) {
                return Err(Error::InvalidArgument(
                    "a member appears more than once among the removals",
                ));
            }
        }
        let order: Vec<usize> = (0..kept.len()).filter(|&at| kept[at]).collect();
        self.place(
            &order,
            "these removals would retarget a hard link or file copy",
        )
    }

    /// Makes the queue the members at `order`, each named once, unless that
    /// would change the member a hard link or file copy left resolves to.
    fn place(&mut self, order: &[usize], retargets: &'static str) -> Result<()> {
        if self.has_redirection_targets() {
            let mut placed = vec![false; self.entries.len()];
            for &at in order {
                placed[at] = true;
            }
            let before: Vec<_> = Self::redirection_targets_of(self.entries.iter().map(Box::as_ref))
                .into_iter()
                .filter(|&(link, _)| self.index_by_id(link).is_ok_and(|at| placed[at]))
                .collect();
            let after =
                Self::redirection_targets_of(order.iter().map(|&at| self.entries[at].as_ref()));
            if before != after {
                return Err(Error::InvalidArgument(retargets));
            }
        }
        let mut entries: Vec<_> = std::mem::take(&mut self.entries)
            .into_iter()
            .map(Some)
            .collect();
        self.entries = order
            .iter()
            .map(|&at| entries[at].take().expect("each member is placed once"))
            .collect();
        self.positions = self
            .entries
            .iter()
            .enumerate()
            .map(|(at, entry)| (entry.id, at))
            .collect();
        self.positions.sort_unstable();
        Ok(())
    }

    fn has_redirection_targets(&self) -> bool {
        self.entries.iter().any(|entry| {
            entry
                .redirection
                .as_ref()
                .is_some_and(|link| link.redirection_type >= 4)
        })
    }

    /// Each hard link or file copy's ID with the ID of the nearest member
    /// before it that has its target's name, ordered by link ID.
    fn redirection_targets(&self) -> Vec<(usize, Option<usize>)> {
        if !self.has_redirection_targets() {
            return Vec::new();
        }
        Self::redirection_targets_of(self.entries.iter().map(Box::as_ref))
    }

    fn redirection_targets_of<'a>(
        entries: impl Iterator<Item = &'a BuilderEntry>,
    ) -> Vec<(usize, Option<usize>)> {
        let mut targets = Vec::new();
        let mut preceding = std::collections::HashMap::new();
        for entry in entries {
            let link = entry
                .redirection
                .as_ref()
                .filter(|link| link.redirection_type >= 4);
            if let Some(link) = link {
                targets.push((entry.id, preceding.get(&link.target_name).copied()));
            }
            if !entry.is_directory && (entry.redirection.is_none() || link.is_some()) {
                preceding.insert(&entry.name, entry.id);
            }
        }
        targets.sort_unstable();
        targets
    }

    /// Rename the uniquely named member. Ambiguous names are rejected.
    pub fn rename(&mut self, old: &[u8], new: Vec<u8>) -> Result<()> {
        self.rename_by_id(self.entry_id(old)?, new)
    }

    /// Rename exactly one member. A new duplicate name is rejected. Name-based
    /// hard-link/file-copy targets follow the nearest preceding target identity.
    pub fn rename_by_id(&mut self, id: usize, new: Vec<u8>) -> Result<()> {
        let new = self.validate_name(new)?;
        let index = self.index_by_id(id)?;
        let old = self.entries[index].name.clone();
        if old != new {
            self.reject_duplicate_name(&new)?;
        }
        let unicode_name = if old != new && self.entries[index].legacy_unicode_name.is_some() {
            Some(crate::filename::encode_legacy_unicode(&new)?)
        } else {
            self.entries[index].legacy_unicode_name.clone()
        };
        // A later member with the same name shadows this target for later links.
        let mut target = None;
        for entry in &mut self.entries {
            if let Some(link) = &mut entry.redirection {
                if link.redirection_type >= 4 && link.target_name == old && target == Some(id) {
                    link.target_name = new.clone();
                }
            }
            if entry.name == old
                && !entry.is_directory
                && entry
                    .redirection
                    .as_ref()
                    .is_none_or(|link| link.redirection_type >= 4)
            {
                target = Some(entry.id);
            }
        }
        self.entries[index].legacy_unicode_name = unicode_name;
        self.entries[index].name = new;
        Ok(())
    }

    fn validate_name(&self, name: Vec<u8>) -> Result<Vec<u8>> {
        let name = validate_entry_name(name)?;
        if self.format.family() == ArchiveFamily::Rar50Plus && std::str::from_utf8(&name).is_err() {
            return Err(Error::InvalidArgument(
                "RAR5 archive names require wire UTF-8; use filename::encode_rar50 for native Unix bytes",
            ));
        }
        Ok(name)
    }

    fn push(&mut self, mut entry: BuilderEntry) -> Result<()> {
        if !self.allow_duplicate_names {
            self.reject_duplicate_name(&entry.name)?;
        }
        let next = self
            .next_entry_id
            .checked_add(1)
            .ok_or(Error::InvalidArgument("member ID overflow"))?;
        entry.id = self.next_entry_id;
        self.next_entry_id = next;
        self.positions.push((entry.id, self.entries.len()));
        self.entries.push(Box::new(entry));
        Ok(())
    }

    fn reject_duplicate_name(&self, name: &[u8]) -> Result<()> {
        if self.entries.iter().any(|entry| entry.name == name) {
            return Err(Error::AtEntry {
                name: name.to_vec(),
                operation: "adding",
                source: Box::new(Error::DuplicateEntry),
            });
        }
        Ok(())
    }

    /// Encode the whole archive into memory.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.to_bytes_with_progress(None)
    }

    /// As [`to_bytes`](Self::to_bytes), reporting progress as it goes.
    pub fn to_bytes_with_progress(&self, progress: Option<&dyn WriteProgress>) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        self.write_to(&mut output, &WriterResources::default(), progress)?;
        Ok(output)
    }

    /// Encode into a collector that remains charged until handoff or drop.
    pub fn to_output(
        &self,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<crate::WriterOutput> {
        let resources = &resources.for_family(self.format.family());
        let mut output = crate::WriterOutput::new(resources);
        self.write_to(&mut output, resources, progress)?;
        Ok(output)
    }

    /// Encode with an explicit resource policy, transferring output ownership
    /// to the caller when this method returns.
    pub fn to_bytes_with_resources(
        &self,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<Vec<u8>> {
        Ok(self.to_output(resources, progress)?.into_vec())
    }

    /// Write the archive to `output`.
    ///
    /// RAR 5 and RAR 7 stream using the supplied workspace and spool policy;
    /// see [`WriterResources`] for its scope and bare-WASM memory limits.
    /// Legacy families emit headers and members directly. A compressed RAR 1.3
    /// to 4.x member over 64 MiB is coded into a spool in the resources' temp
    /// directory, so its header can carry the sizes; a smaller one is held in
    /// memory while it is coded. Legacy stored sources are read twice to
    /// prepare and verify checksums. [`write_to_path`](Self::write_to_path)
    /// reads them once and codes large members straight into the file.
    /// On failure, `output` may contain a partial archive. Use
    /// [`write_to_path`](Self::write_to_path) for atomic file publication.
    pub fn write_to(
        &self,
        output: &mut dyn Write,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        self.write_single(SingleOutput::Stream(output), resources, progress)
    }

    fn write_single(
        &self,
        output: SingleOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        self.check_single()?;
        Self::staged(Cow::Borrowed(self), resources, progress, |builder| {
            builder.write_staged_single(output, resources, progress)
        })
    }

    fn write_staged_single(
        &self,
        output: SingleOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        if self.streams_rar50() {
            return self.write_rar50(output, resources, progress);
        }
        let resources = &resources.for_family(self.format.family());
        let progress = ResourceProgress::new(resources, progress.map(ProgressReporter));
        let reporting = Some(ProgressReporter(&progress));
        check_cancelled(reporting)?;
        match output {
            SingleOutput::File(output) => {
                let mut output = EmissionWriter::new(output, reporting);
                self.write_legacy_single(
                    crate::write_stream::seekable_output(&mut output),
                    resources,
                    Some(&progress),
                )?;
                output.finish()
            }
            output => {
                let mut output = EmissionWriter::new(output.writer(), reporting);
                self.write_legacy_to(&mut output, resources, Some(&progress))?;
                output.finish()
            }
        }
    }

    /// Write the archive to `path`, streaming where the format allows it.
    /// The completed archive replaces the destination only after writing
    /// succeeds, and is synced first when it replaces an existing file; a new
    /// one is not synced.
    /// Large compressed RAR 1.3 to 4.x members are coded straight
    /// into the file, and RAR 1.3 to 4.x, RAR 5
    /// and RAR 7 stored members are read once, as a file can seek back to fill
    /// in their headers. A recovery record reads the file back.
    ///
    /// Any spooling the writer needs goes beside the output rather than in the
    /// system temporary directory, which is often a memory-backed filesystem
    /// too small for the archive being written.
    pub fn write_to_path(&self, path: &Path, progress: Option<&dyn WriteProgress>) -> Result<()> {
        let resources = match path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => WriterResources::default().with_temp_dir(parent),
            None => WriterResources::default(),
        };
        self.write_to_path_with_resources(path, &resources, progress)
    }

    /// Publish atomically using an explicit writer policy and scratch directory.
    pub fn write_to_path_with_resources(
        &self,
        path: &Path,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        self.write_pending(path, resources, progress)?.publish(path)
    }

    /// Writes beside `path`, leaving the caller to publish it there.
    pub(crate) fn write_pending(
        &self,
        path: &Path,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<PendingArchive> {
        let resources = &resources.for_family(self.format.family());
        let (pending, output) = PendingArchive::with_resources(path, resources)?;
        // Close before rename or cleanup on platforms that disallow removing
        // open files. Declaration order also closes it first during unwinding.
        {
            let mut output = output;
            self.write_single(SingleOutput::File(&mut output), resources, progress)?;
            crate::publish::sync_if_replacing(&output, path)?;
        }
        check_cancelled(progress.map(ProgressReporter))?;
        Ok(pending)
    }

    /// Encode the archive as a volume set, one `Vec` per volume.
    ///
    /// Requires [`volume_size`](Self::volume_size). Naming the parts on disk is
    /// the caller's job, because the two families number them differently.
    pub fn build_volumes(&self, progress: Option<&dyn WriteProgress>) -> Result<Vec<Vec<u8>>> {
        self.build_volumes_with_resources(&WriterResources::default(), progress)
    }

    pub fn build_volumes_with_resources(
        &self,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<Vec<Vec<u8>>> {
        if self.format.family() == ArchiveFamily::Rar50Plus {
            return self.to_volume_output(resources, progress)?.into_vec();
        }
        // Members are read from their sources as the set is written; only the
        // set itself is held, because it is what this returns.
        let mut sink = rar50::CollectedVolumes::new();
        self.write_volumes_to(&mut sink, resources, progress)?;
        Ok(sink.take())
    }

    /// Collect modern volumes, retaining their charges for a binding handoff.
    pub fn to_volume_output(
        &self,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<crate::WriterVolumes> {
        if self.format.family() != ArchiveFamily::Rar50Plus {
            return Err(Error::unsupported(
                self.format.family(),
                "streaming managed volume output",
            ));
        }
        let mut sink = crate::streaming::output::VolumeCollector::new(resources)?;
        self.write_volumes_to(&mut sink, resources, progress)?;
        sink.finish()
    }

    /// Stream volumes to a caller-owned sink, each as it fills.
    ///
    /// Members are read from their sources as they are packed, so neither
    /// the input nor the set is held. RAR 1.5-4.x sets hold any number of
    /// members, a RAR 1.3 set one.
    pub fn write_volumes_to(
        &self,
        sink: &mut dyn rar50::VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        Self::staged(Cow::Borrowed(self), resources, progress, |builder| {
            builder.write_staged_volumes_to(sink, resources, progress)
        })
    }

    fn write_staged_volumes_to(
        &self,
        sink: &mut dyn rar50::VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        if self.format.family() != ArchiveFamily::Rar50Plus {
            return self.write_legacy_volumes_to(sink, resources, progress);
        }
        let volume_size = self.volume_payload_size()?;
        let converted = self.rar50_entries_with_resources(resources)?;
        rar50::write_streaming_volumes_with_progress(
            &converted.entries,
            self.rar50_options(),
            self.rar50_extras(),
            volume_size as u64,
            sink,
            resources,
            progress,
        )
    }

    /// Write the volume set to disk, the parts named from `first` as
    /// [`VolumeNaming::of`](crate::volume_name::VolumeNaming::of) names them
    /// for this format: `name.part1.rar`, `name.part2.rar`, ... for RAR 5 and
    /// later, `name.rar`, `name.r00`, ... before that. Returns the parts'
    /// paths in order.
    ///
    /// Each volume is written to a temporary file beside `first`, and the set
    /// is renamed into place only once every volume is written. A set of
    /// files cannot be published atomically: when a rename fails part way,
    /// the parts already published are removed and the files moved aside are
    /// put back, and when that fails too, the error says where they were
    /// kept. Writing goes as [`write_volumes_to`](Self::write_volumes_to).
    ///
    /// With `replace_existing`, a part replaces an existing file, which is
    /// synced first. An older set with more volumes would leave its last ones
    /// to be read as part of this set, so they are removed too, once their
    /// headers show that they go on from the volumes being replaced; this
    /// builder's password opens encrypted ones. A volume that can't be told
    /// to be the older set's refuses this one before any part is moved.
    /// Without `replace_existing`, an existing part refuses the set before any
    /// is moved, with an [`AlreadyExists`](std::io::ErrorKind::AlreadyExists)
    /// I/O error naming it, and each part is published without replacing a
    /// file that appears meanwhile. Either way a directory in a part's place
    /// refuses the set ([`IsADirectory`](std::io::ErrorKind::IsADirectory)
    /// when replacing), and so does a set larger than its naming scheme can
    /// number ([`Error::InvalidArgument`], before that volume is written).
    pub fn write_volumes_to_path(
        &self,
        first: &Path,
        replace_existing: bool,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<Vec<std::path::PathBuf>> {
        let mut sink = crate::volume_files::VolumeFiles::new(
            first,
            crate::volume_name::VolumeNaming::of(self.format),
        )
        .with_password(self.password.as_deref());
        let result = self.write_volumes_to(&mut sink, resources, progress);
        sink.finish(result, replace_existing)
    }

    fn volume_payload_size(&self) -> Result<usize> {
        self.check_encryption_option()?;
        self.check_comment_password()?;
        self.check_recovery_option()?;
        self.check_format_options()?;
        if self.legacy_unpack_version.is_some() {
            return Err(Error::InvalidArgument(
                "retained legacy unpacker version requires single-archive output",
            ));
        }
        if self.entries.iter().any(|entry| {
            entry.times.legacy_extended.is_some() || entry.legacy_unicode_name.is_some()
        }) {
            return Err(Error::InvalidArgument(
                "legacy extended timestamps and Unicode names are unsupported in volume output",
            ));
        }

        if self.format.family() != ArchiveFamily::Rar50Plus
            && self.entries.iter().any(|entry| {
                matches!(entry.attributes, EntryAttributes::Unix(mode) if mode & 0o170000 == 0o120000)
            })
        {
            return Err(Error::InvalidArgument(
                "legacy symbolic links are unsupported in volume output",
            ));
        }
        if self.format.family() == ArchiveFamily::Rar13
            && self.entries.iter().any(|entry| entry.is_directory)
        {
            return Err(Error::InvalidArgument(
                "RAR 1.3 volume sets hold one regular file",
            ));
        }
        let volume_size = self
            .volume_size
            .ok_or(Error::InvalidArgument("volume_size is required"))?;
        if self
            .entries
            .iter()
            .any(|entry| entry.file_comment.is_some())
        {
            crate::write_plan::validate_option(
                self.format,
                crate::write_plan::WriterOption::FileComment,
                crate::write_plan::PlanShape::new().volumes(true),
            )?;
        }
        if self.entries.is_empty() {
            return Err(Error::InvalidArgument("archive builder has no entries"));
        }
        self.check_redirection_targets()?;
        Ok(volume_size)
    }

    /// Whether writing goes through the streaming RAR 5 writer, which serves
    /// everything this builder can ask for except volume sets. It validates
    /// missing header passwords before opening member sources.
    pub fn streams_rar50(&self) -> bool {
        matches!(self.format, ArchiveVersion::Rar50 | ArchiveVersion::Rar70)
            && self.volume_size.is_none()
    }

    fn check_recovery_option(&self) -> Result<()> {
        if self.recovery_percent.is_some() {
            crate::write_plan::validate_option(
                self.format,
                crate::write_plan::WriterOption::RecoveryRecord,
                crate::write_plan::PlanShape::new().volumes(self.volume_size.is_some()),
            )?;
        }
        Ok(())
    }

    /// The options a format may not have, checked against the shape of what
    /// is being written.
    fn check_format_options(&self) -> Result<()> {
        use crate::write_plan::WriterOption;
        let shape = self.plan_shape();
        let asked = [
            (WriterOption::DictionarySize, self.dictionary_size.is_some()),
            (
                WriterOption::Filter,
                self.filter_policy
                    .as_ref()
                    .is_some_and(|policy| *policy != crate::FilterPolicy::None),
            ),
            (
                WriterOption::CompressionMethod,
                self.compression_method
                    .is_some_and(|method| method != rar15_40::Rar29Method::Auto),
            ),
            (
                WriterOption::Feature(crate::Feature::QuickOpen),
                self.quick_open,
            ),
            (WriterOption::ArchiveComment, self.comment.is_some()),
            (
                WriterOption::ArchiveMetadata,
                self.archive_metadata.is_some() || self.archive_name.is_some(),
            ),
        ];
        for (option, wanted) in asked {
            if wanted {
                crate::write_plan::validate_option(self.format, option, shape)?;
            }
        }
        if self.locked && !self.streams_rar50() {
            return Err(Error::InvalidArgument(
                "archive lock flag is not supported in volume output",
            ));
        }
        Ok(())
    }

    fn plan_shape(&self) -> crate::write_plan::PlanShape {
        crate::write_plan::PlanShape::new()
            .compressed(!self.store)
            .volumes(self.volume_size.is_some())
    }

    fn check_encryption_option(&self) -> Result<()> {
        if cfg!(feature = "encryption") {
            return Ok(());
        }
        let encrypted_entry = self.entries.iter().any(|entry| {
            self.data_password(entry).is_some()
                || (entry.file_comment.is_some() && self.file_comment_password(entry).is_some())
        });
        if self.encrypt_headers || self.comment_password.is_some() || encrypted_entry {
            crate::crypto::require_encryption()?;
        }
        Ok(())
    }

    fn check_comment_password(&self) -> Result<()> {
        match &self.comment_password {
            Some(password) => crate::write_plan::validate_comment_password(
                self.format,
                password,
                self.comment.is_some(),
                self.plan_shape(),
            ),
            None => Ok(()),
        }
    }

    fn check_single(&self) -> Result<()> {
        self.check_encryption_option()?;
        self.check_comment_password()?;
        self.check_recovery_option()?;
        self.check_format_options()?;
        self.check_redirection_targets()?;
        if self.entries.is_empty() && !self.streams_rar50() {
            return Err(Error::InvalidArgument("archive builder has no entries"));
        }
        if self.volume_size.is_some() {
            return Err(Error::InvalidArgument(
                "use build_volumes for multivolume archives",
            ));
        }
        Ok(())
    }

    /// Legacy sets go through the writers the CLI uses, reading each member
    /// from its source as it is packed into the volumes.
    fn write_legacy_volumes_to(
        &self,
        sink: &mut dyn rar50::VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        let resources = &resources.for_family(self.format.family());
        let volume_size = self.volume_payload_size()?;
        if self.entries.iter().any(|entry| entry.copied.is_some()) {
            return Err(Error::InvalidArgument(
                "copied members are not supported in volume output",
            ));
        }
        let coding = self.coding();
        match self.format.family() {
            ArchiveFamily::Rar15To40 => rar15_40::write_retained_volumes_to(
                &self.rar15_entries(),
                self.rar15_options(),
                coding,
                self.comment.as_deref(),
                self.header_password(),
                volume_size,
                sink,
                resources,
                progress,
            ),
            ArchiveFamily::Rar13 => {
                let entry = self.single_volume_entry()?;
                rar13::write_volumes_with_source_to(
                    &self.rar13_entry(entry),
                    self.rar13_options(),
                    coding,
                    volume_size,
                    sink,
                    resources,
                    progress,
                )
            }
            ArchiveFamily::Rar50Plus => unreachable!("RAR 5/7 volumes have their own writer"),
        }
    }

    fn write_legacy_to(
        &self,
        output: &mut dyn Write,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        self.write_legacy_single(
            crate::write_stream::stream_output(output),
            resources,
            progress,
        )
    }

    fn write_legacy_single(
        &self,
        output: CallerOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        match self.format.family() {
            ArchiveFamily::Rar50Plus => unreachable!("RAR 5/7 use the streaming writer"),
            ArchiveFamily::Rar15To40 => self.write_rar15_single(output, resources, progress),
            ArchiveFamily::Rar13 => self.write_rar13_single(output, resources, progress),
        }
    }

    fn features(&self) -> FeatureSet {
        let mut features = FeatureSet::store_only();
        features.solid = self.solid;
        features.header_encryption = self.encrypt_headers;
        features.quick_open = self.quick_open;
        features.blake2sp = self.blake2sp;
        features
    }

    /// Storing is a compression level, not a kind of member, so `store` wins
    /// over any level the caller asked for.
    fn rar50_options(&self) -> rar50::WriterOptions {
        let mut options = rar50::WriterOptions::new(self.format, self.features());
        if let Some(size) = self.dictionary_size {
            options = options.with_dictionary_size(size);
        }
        if let Some(level) = self.compression {
            options = options.with_compression_level(level);
        }
        if self.store {
            options = options.with_compression_level(0);
        }
        options
    }

    /// Whether to look for a data filter, which the archive has to be able to
    /// carry. Every RAR 5 path asks here, so that an archive built from bytes
    /// is filtered as the same archive built from files is.
    fn rar50_filter_policy(&self) -> rar50::FilterPolicy {
        if self.store {
            rar50::FilterPolicy::None
        } else {
            self.filter_policy
                .clone()
                .unwrap_or(rar50::FilterPolicy::Auto)
        }
    }

    /// The archive-level options single archives and volume sets share.
    fn rar50_extras(&self) -> rar50::ArchiveExtras<'_> {
        let mut extras = rar50::ArchiveExtras::default()
            .with_recovery_percent(self.recovery_percent)
            .with_filter_policy(self.rar50_filter_policy());
        if self.encrypt_headers {
            extras.header_password = self.password.as_deref();
        }
        extras
    }

    fn rar50_entries_with_resources(
        &self,
        resources: &WriterResources,
    ) -> Result<ConvertedEntries> {
        let mut charge = resources.execution_charge();
        if let Some(charge) = &mut charge {
            let mut capacity = self
                .entries
                .len()
                .checked_mul(std::mem::size_of::<rar50::ArchiveEntry>())
                .ok_or(Error::InvalidArgument("converted entry capacity overflows"))?;
            for entry in &self.entries {
                let data_password = self.data_password(entry);
                let comment_password = self.file_comment_password(entry);
                for bytes in [
                    entry.name.len(),
                    entry
                        .redirection
                        .as_ref()
                        .map_or(0, |r| r.target_name.len()),
                    data_password.map_or(0, <[u8]>::len),
                ] {
                    capacity = capacity
                        .checked_add(bytes)
                        .ok_or(Error::InvalidArgument("converted entry capacity overflows"))?;
                }
                if let Some(comment) = &entry.file_comment {
                    for bytes in [
                        std::mem::size_of::<rar50::ServiceEntry>(),
                        3,
                        comment.len(),
                        comment_password.map_or(0, <[u8]>::len),
                    ] {
                        capacity = capacity.checked_add(bytes).ok_or(Error::InvalidArgument(
                            "converted service capacity overflows",
                        ))?;
                    }
                }
            }
            charge.grow_to(capacity as u64)?;
        }
        let mut entries = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let copied = match &entry.copied {
                Some(CopiedData::Rar50(copied)) => Some(copied),
                _ => None,
            };
            let source = match (copied, &entry.source) {
                (Some(copied), _) => EntrySource::from_opener(copied.len(), || {
                    Err(Error::InvalidArgument(
                        "a copied member's packed data is not read as a source",
                    ))
                }),
                (None, Some(source)) => source.clone(),
                (None, None) => EntrySource::share_with_writer(&entry.data, resources)?,
            };
            let built = rar50::ArchiveEntry::new(entry.name.clone(), source)
                .with_directory(entry.is_directory)
                .with_redirection(entry.redirection.clone())
                .with_redirection_size(entry.redirection_size)
                .with_mtime(entry.times.mtime)
                .with_mtime_nanoseconds(entry.times.mtime_nanoseconds)
                .with_file_times(entry.times.record)
                .with_attributes(entry.rar50_attr())
                .with_host_os(entry.rar50_host_os());
            let data_password = self.data_password(entry);
            let comment_password = self.file_comment_password(entry);
            let built = match &entry.file_comment {
                Some(comment) => {
                    let service = rar50::ServiceEntry::new(b"CMT".to_vec(), comment.clone());
                    let service = match comment_password {
                        Some(password) => service.with_password(password.to_vec()),
                        None => service,
                    };
                    let mut built = built;
                    built.services = vec![service];
                    built
                }
                None => built,
            };
            let mut built = match data_password {
                Some(password) => built.with_password(password.to_vec()),
                None => built,
            };
            built.copied = copied.cloned();
            entries.push(built);
        }
        Ok(ConvertedEntries {
            entries,
            _charge: charge,
        })
    }

    fn write_rar50(
        &self,
        output: SingleOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        let mut extras = self.rar50_extras();
        extras.metadata_record = self.archive_metadata.as_ref();
        if let Some(name) = self.archive_name.as_deref() {
            extras = extras.with_metadata(rar50::ArchiveMetadataEntry {
                name: Some(name),
                creation_time: Some(crate::timestamp::current_filetime()),
            });
        }
        extras.locked = self.locked;
        if let Some(comment) = self.comment.as_deref() {
            extras = match self.comment_password.as_deref() {
                Some(password) => extras.with_encrypted_comment(comment, password),
                None => extras.with_comment(comment),
            };
        }
        let converted = self.rar50_entries_with_resources(resources)?;
        match output {
            SingleOutput::File(output) => rar50::write_seekable_archive_with_progress(
                &converted.entries,
                self.rar50_options(),
                extras,
                resources,
                progress,
                output,
            ),
            SingleOutput::Stream(output) => rar50::write_streaming_archive_with_progress(
                &converted.entries,
                self.rar50_options(),
                extras,
                resources,
                progress,
                output,
            ),
        }
    }

    fn rar15_options(&self) -> rar15_40::WriterOptions {
        let mut options = rar15_40::WriterOptions::new(self.format, self.features());
        options.archive_comment_metadata = self.legacy_archive_comment_metadata;
        options.recovery_percent = self.recovery_percent;
        if let Some(level) = self.compression {
            options = options.with_compression_level(level);
        }
        if let Some(size) = self.dictionary_size {
            // Past usize the writer refuses it as it would any size it can't encode.
            options = options.with_dictionary_size(usize::try_from(size).unwrap_or(usize::MAX));
        }
        let named_filter = matches!(
            self.coding(),
            crate::write_plan::MemberCoding::Filtered(crate::FilterPolicy::Explicit(_))
        );
        options.with_method(self.compression_method.unwrap_or(if named_filter {
            // A named filter is a request for that filter, not an invitation
            // to weigh it against an engine that cannot carry it.
            rar15_40::Rar29Method::Lz
        } else {
            rar15_40::Rar29Method::Auto
        }))
    }

    /// A filter policy becomes one only where there is a filter search for it
    /// to steer; elsewhere `FilterPolicy::None` asks for what happens anyway,
    /// and anything else has been refused by `check_coding_options`.
    fn coding(&self) -> crate::write_plan::MemberCoding {
        use crate::write_plan::{MemberCoding, WriterOption};
        if self.store {
            return MemberCoding::Stored;
        }
        match &self.filter_policy {
            Some(policy)
                if crate::write_plan::supports(
                    self.format,
                    WriterOption::Filter,
                    self.plan_shape(),
                ) =>
            {
                MemberCoding::Filtered(policy.clone())
            }
            _ => MemberCoding::Compressed,
        }
    }

    fn data_password<'a>(&'a self, entry: &'a BuilderEntry) -> Option<&'a [u8]> {
        entry
            .encryption
            .as_ref()
            .map_or(self.password.as_deref(), |encryption| {
                encryption.data_password.as_deref()
            })
    }

    fn file_comment_password<'a>(&'a self, entry: &'a BuilderEntry) -> Option<&'a [u8]> {
        entry
            .encryption
            .as_ref()
            .map_or(self.password.as_deref(), |encryption| {
                encryption.comment_password.as_deref()
            })
    }

    fn rar15_entries(&self) -> Vec<rar15_40::RetainedFileEntry<'_>> {
        self.entries
            .iter()
            .map(|entry| rar15_40::RetainedFileEntry {
                source: entry.source.as_ref(),
                file: rar15_40::FileEntry {
                    name: &entry.name,
                    data: &entry.data,
                    file_time: entry.times.mtime.unwrap_or(0),
                    file_attr: entry.rar15_attr(),
                    host_os: entry.rar15_host_os(),
                    password: self.data_password(entry),
                    file_comment: entry.file_comment.as_deref(),
                },
                metadata: rar15_40::RetainedMemberMetadata {
                    unicode_name: entry.legacy_unicode_name.as_deref(),
                    unpack_version: self.legacy_unpack_version,
                    extended_times: entry.times.legacy_extended.as_deref(),
                    is_directory: entry.is_directory,
                    // Nothing in RAR 1.5 output is read as a link, so it is coded as a file.
                    is_symlink: self.format != ArchiveVersion::Rar15
                        && matches!(entry.attributes, EntryAttributes::Unix(mode) if mode & 0o170000 == 0o120000),
                },
                copied: match &entry.copied {
                    Some(CopiedData::Rar15To40(copied)) => Some(copied),
                    _ => None,
                },
            })
            .collect()
    }

    /// The archive's own password, where it locks the headers.
    fn header_password(&self) -> Option<&[u8]> {
        self.password.as_deref().filter(|_| self.encrypt_headers)
    }

    fn write_rar15_single(
        &self,
        output: CallerOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        rar15_40::write_archive_with_retained_metadata(
            &self.rar15_entries(),
            self.rar15_options(),
            self.coding(),
            self.comment.as_deref(),
            resources,
            progress,
            self.header_password(),
            self.comment_password.as_deref(),
            output,
        )
    }

    fn rar13_options(&self) -> rar13::WriterOptions {
        let mut options = rar13::WriterOptions::new(self.format, self.features());
        if let Some(level) = self.compression {
            options = options.with_compression_level(level);
        }
        options
    }

    fn rar13_entry<'a>(&'a self, entry: &'a BuilderEntry) -> rar13::BorrowedFileEntry<'a> {
        rar13::BorrowedFileEntry {
            file: rar13::FileEntry {
                name: &entry.name,
                data: &entry.data,
                file_time: entry.times.mtime.unwrap_or(0),
                file_attr: entry.rar13_attr(),
                password: self.data_password(entry),
                file_comment: entry.file_comment.as_deref(),
            },
            source: entry.source.as_ref(),
            copied: match &entry.copied {
                Some(CopiedData::Rar13(copied)) => Some(copied),
                _ => None,
            },
        }
    }

    fn write_rar13_single(
        &self,
        output: CallerOutput<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        let entries: Vec<_> = self
            .entries
            .iter()
            .map(|entry| self.rar13_entry(entry))
            .collect();
        rar13::write_archive_with_sources(
            &entries,
            self.rar13_options(),
            self.coding(),
            self.comment.as_deref(),
            resources,
            progress,
            output,
        )
    }

    /// The RAR 1.3 writer splits one packed payload, so its sets hold one member.
    fn single_volume_entry(&self) -> Result<&BuilderEntry> {
        match self.entries.as_slice() {
            [entry] => Ok(entry),
            _ => Err(Error::InvalidArgument("legacy volumes support one input")),
        }
    }
}

// Retain the established public paths while the implementations live with
// the reader filename utilities.
pub use crate::filename::{entry_relative_path, validate_entry_name};

#[cfg(unix)]
fn unix_mode(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode())
}

#[cfg(not(unix))]
fn unix_mode(_metadata: &fs::Metadata) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn legacy_extended_times_are_validated_before_the_archive_is_written() {
        let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
        builder
            .add_bytes(
                b"file".to_vec(),
                b"payload".to_vec(),
                Some(crate::Timestamp::from_unix_seconds(1_700_000_000)),
                None,
            )
            .unwrap();
        let before = builder.to_bytes().unwrap();
        // No odd-second or fraction control bits may be present without the
        // corresponding timestamp-present bit, in any of the four legacy slots.
        for index in 0..4 {
            for mode in 1..8u16 {
                let flags = mode << (12 - index * 4);
                assert_eq!(
                    builder.set_legacy_extended_times(b"file", Some(flags.to_le_bytes().to_vec())),
                    Err(Error::InvalidArgument(
                        "legacy extended timestamps are incomplete or invalid"
                    ))
                );
                assert_eq!(builder.to_bytes().unwrap(), before);
            }
        }
        assert!(builder
            .set_legacy_extended_times(b"file", Some(vec![0x00, 0x90]))
            .is_err());
        assert_eq!(builder.to_bytes().unwrap(), before);
        builder
            .set_legacy_extended_times(b"file", Some(vec![0x00, 0x90, 0x01]))
            .unwrap();
        let archive = crate::ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
        assert!(archive
            .members()
            .next()
            .unwrap()
            .time_record()
            .unwrap()
            .is_some());

        let mut old = Builder::new(ArchiveVersion::Rar20).store(true);
        old.add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        assert!(old
            .set_legacy_extended_times(b"file", Some(vec![0x00, 0x90, 0x01]))
            .is_err());

        let mut volume = Builder::new(ArchiveVersion::Rar29)
            .store(true)
            .volume_size(Some(512));
        volume
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        assert!(volume
            .set_legacy_extended_times(b"file", Some(vec![0x00, 0x90, 0x01]))
            .is_err());
    }

    #[test]
    fn pending_archive_retries_name_collisions_and_reports_exhaustion() {
        let root = crate::scratch::case("pending-archive-collision");
        let destination = root.join("archive.rar");
        let name = |sequence| format!(".rars-writing-{}-{sequence:016x}", std::process::id());
        std::fs::write(root.join(name(0)), b"occupied").unwrap();
        let resources = crate::WriterResources::default().with_temp_dir(&*root);
        let mut sequence = 0;
        let (pending, file) =
            super::PendingArchive::with_sequence(&destination, &resources, || {
                let value = sequence;
                sequence += 1;
                value
            })
            .unwrap();
        assert_eq!(sequence, 2);
        assert_eq!(pending.path.as_deref(), Some(root.join(name(1)).as_path()));
        drop(file);
        drop(pending);

        for sequence in 1..128 {
            std::fs::write(root.join(name(sequence)), b"occupied").unwrap();
        }
        let mut sequence = 0;
        let error = super::PendingArchive::with_sequence(&destination, &resources, || {
            let value = sequence;
            sequence += 1;
            value
        })
        .err()
        .unwrap();
        assert_eq!(sequence, 128);
        assert_eq!(error.kind(), crate::ErrorKind::Io);
        assert_eq!(std::fs::read(root.join(name(0))).unwrap(), b"occupied");

        let missing = root.join("missing/archive.rar");
        let error = super::PendingArchive::with_sequence(&missing, &resources, || 0)
            .err()
            .unwrap();
        assert_eq!(error.kind(), crate::ErrorKind::Io);
    }

    #[test]
    fn converted_rar50_entries_charge_encrypted_comment_storage() {
        let resources = crate::WriterResources::default().with_memory_limit(1 << 20);
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50);
        builder
            .add_source(
                b"file".to_vec(),
                crate::EntrySource::from_bytes(b"payload".as_slice()),
                None,
                None,
            )
            .unwrap();
        let baseline = builder.rar50_entries_with_resources(&resources).unwrap();
        let baseline_charge = resources.managed_memory_in_use();
        drop(baseline);
        assert_eq!(resources.managed_memory_in_use(), 0);

        let comment = b"private comment";
        let password = b"password";
        builder
            .set_file_comment(b"file", Some(comment.to_vec()))
            .unwrap();
        builder
            .set_entry_encryption(b"file", None, Some(password.to_vec()))
            .unwrap();
        let converted = builder.rar50_entries_with_resources(&resources).unwrap();
        assert_eq!(
            resources.managed_memory_in_use() - baseline_charge,
            (std::mem::size_of::<crate::rar50::ServiceEntry>() + 3 + comment.len() + password.len())
                as u64
        );
        drop(converted);
        assert_eq!(resources.managed_memory_in_use(), 0);
    }

    // #337: the writer shares an `add_bytes` payload instead of copying it,
    // and a memory quota counts it once.
    #[test]
    fn converted_rar50_entries_share_in_memory_payloads() {
        const PAYLOAD: usize = 64 << 10;
        let builder_with = |payload: Vec<u8>| {
            let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50);
            builder
                .add_bytes(b"file".to_vec(), payload, None, None)
                .unwrap();
            builder
        };
        let empty = builder_with(Vec::new());
        let builder = builder_with(vec![42; PAYLOAD]);
        let payload = &builder.entries[0].data;
        for resources in [
            crate::WriterResources::default(),
            crate::WriterResources::default().with_memory_limit(1 << 20),
        ] {
            let baseline = empty.rar50_entries_with_resources(&resources).unwrap();
            let baseline_charge = resources.managed_memory_in_use();
            drop(baseline);

            assert_eq!(Arc::strong_count(payload), 1);
            let converted = builder.rar50_entries_with_resources(&resources).unwrap();
            assert_eq!(Arc::strong_count(payload), 2);
            if resources.execution.is_some() {
                assert_eq!(
                    resources.managed_memory_in_use() - baseline_charge,
                    PAYLOAD as u64
                );
            }
            drop(converted);
            assert_eq!(Arc::strong_count(payload), 1);
            assert_eq!(resources.managed_memory_in_use(), 0);
        }
    }

    #[test]
    fn builder_rejects_legacy_volume_directory_and_metadata_settings() {
        use crate::{ArchiveVersion, Builder, ErrorKind};

        let mut volume = Builder::new(ArchiveVersion::Rar14).volume_size(Some(64));
        assert_eq!(
            volume
                .add_directory(b"dir".to_vec(), None, None)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            Builder::new(ArchiveVersion::Rar29)
                .archive_metadata(None, false, false)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn builder_rejects_invalid_retained_archive_metadata_at_setter() {
        let record = crate::rar50::ArchiveMetadataRecord {
            flags: 2,
            name: None,
            creation_time: None,
        };
        let error = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .archive_metadata(Some(record), false, false)
            .err()
            .unwrap();
        assert_eq!(
            error,
            crate::Error::InvalidArgument("unsupported archive metadata record")
        );
    }

    #[test]
    fn builder_refuses_retained_archive_metadata_in_volume_output() {
        let record = crate::rar50::ArchiveMetadataRecord {
            flags: 2,
            name: None,
            creation_time: Some(123),
        };
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .archive_metadata(Some(record), false, false)
            .unwrap()
            .volume_size(Some(64));
        builder
            .add_source(
                b"file".to_vec(),
                crate::EntrySource::from_opener(1, || panic!("volume refusal opened source")),
                None,
                None,
            )
            .unwrap();
        let refused = crate::Error::UnsupportedWriterOption {
            target: crate::ArchiveVersion::Rar50,
            option: crate::WriterOption::ArchiveMetadata,
            because: None,
        };
        assert_eq!(builder.to_bytes().unwrap_err(), refused);
        assert_eq!(builder.build_volumes(None).unwrap_err(), refused);
    }

    #[test]
    fn renaming_a_member_to_its_existing_name_preserves_its_identity() {
        use crate::{ArchiveVersion, Builder};

        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let id = builder.entry_id(b"file").unwrap();
        builder.rename_by_id(id, b"file".to_vec()).unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(
            archive
                .read(archive.get(b"file").unwrap().unwrap())
                .unwrap(),
            b"payload"
        );
    }

    #[test]
    fn builder_rejects_unsupported_per_entry_password_shapes() {
        use crate::{ArchiveVersion, Builder, ErrorKind};

        for format in [
            ArchiveVersion::Rar13,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(format).store(true);
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            assert_eq!(
                builder
                    .set_entry_encryption(b"file", Some(Vec::new()), None)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument
            );
            assert_eq!(
                builder
                    .set_entry_encryption(b"file", None, Some(Vec::new()))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument
            );
            if format != ArchiveVersion::Rar50 {
                assert_eq!(
                    builder
                        .set_entry_encryption(b"file", None, Some(b"comment".to_vec()))
                        .unwrap_err()
                        .kind(),
                    ErrorKind::InvalidArgument
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn rar13_entry_encryption_override_can_clear_the_builder_password() {
        use crate::{ArchiveVersion, Builder};

        for store in [false, true] {
            let mut builder = Builder::new(ArchiveVersion::Rar13)
                .store(store)
                .password(Some(b"default password".to_vec()));
            builder
                .add_bytes(b"plain".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder.set_entry_encryption(b"plain", None, None).unwrap();
            let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                archive
                    .read(archive.get(b"plain").unwrap().unwrap())
                    .unwrap(),
                b"payload"
            );
        }
    }

    #[test]
    fn legacy_builder_combines_inline_and_source_members() {
        use crate::{ArchiveVersion, Builder, EntrySource};

        let mut builder = Builder::new(ArchiveVersion::Rar29).store(true);
        builder
            .add_bytes(b"bytes".to_vec(), b"in memory".to_vec(), None, None)
            .unwrap();
        builder
            .add_source(
                b"source".to_vec(),
                EntrySource::from_bytes(b"from source".as_slice()),
                None,
                None,
            )
            .unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(
            archive
                .read(archive.get(b"bytes").unwrap().unwrap())
                .unwrap(),
            b"in memory"
        );
        assert_eq!(
            archive
                .read(archive.get(b"source").unwrap().unwrap())
                .unwrap(),
            b"from source"
        );
    }

    #[test]
    fn retained_unpack_version_cannot_be_written_to_legacy_volumes() {
        use crate::{ArchiveVersion, Builder, Error};

        let mut builder = Builder::new(ArchiveVersion::Rar29)
            .store(true)
            .volume_size(Some(64))
            .legacy_unpack_version(Some(29));
        builder
            .add_bytes(b"file".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        assert_eq!(
            builder.build_volumes(None).unwrap_err(),
            Error::InvalidArgument(
                "retained legacy unpacker version requires single-archive output"
            )
        );
    }

    #[test]
    fn replacing_source_keeps_metadata_and_refuses_entry_kind_changes() {
        use crate::{ArchiveVersion, Builder, EntrySource, ErrorKind};
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(
                b"file".to_vec(),
                b"old".to_vec(),
                Some(crate::Timestamp::from_unix_seconds(123)),
                Some(0o640),
            )
            .unwrap();
        builder
            .set_file_comment(b"file", Some(b"comment".to_vec()))
            .unwrap();
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"file".to_vec(), false, None, None)
            .unwrap();
        for name in [b"dir".as_slice(), b"link"] {
            assert_eq!(
                builder
                    .set_source(name, EntrySource::from_bytes(b"bad".as_slice()))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument
            );
        }
        assert_eq!(
            builder
                .set_source(b"missing", EntrySource::from_bytes(b"bad".as_slice()))
                .unwrap_err()
                .kind(),
            ErrorKind::EntryNotFound
        );
        builder
            .set_source(b"file", EntrySource::from_bytes(b"replacement".as_slice()))
            .unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        let members: Vec<_> = archive.members().unwrap().iter().collect();
        assert_eq!(members[0].meta.name, b"file");
        assert_eq!(members[0].meta.file_time, Some(123));
        assert_eq!(members[0].meta.file_attr & 0o7777, 0o640);
        assert_eq!(
            archive
                .member_comment(&archive.members().unwrap()[0])
                .unwrap(),
            Some(b"comment".to_vec())
        );
        assert_eq!(
            archive
                .read(archive.get(b"file").unwrap().unwrap())
                .unwrap(),
            b"replacement"
        );
        assert!(members[1].meta.is_directory);
        assert!(members[2].meta.is_redirection);
    }

    use super::*;

    #[test]
    fn legacy_directory_metadata_and_link_payloads_survive_solid_output() {
        let mut builder = Builder::new(ArchiveVersion::Rar29).solid(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".repeat(100), None, None)
            .unwrap();
        builder
            .add_directory(b"directory".to_vec(), None, Some(0o2750))
            .unwrap();
        builder
            .set_file_comment(b"directory", Some(b"comment".to_vec()))
            .unwrap();
        builder
            .set_legacy_extended_times(b"directory", Some(vec![0, 0xb0, 1, 2, 3]))
            .unwrap();
        builder
            .add_unix_symlink(b"link".to_vec(), b"file".to_vec(), false, None, None)
            .unwrap();
        builder
            .add_bytes(b"last".to_vec(), b"payload".repeat(100), None, None)
            .unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        let members = archive.members().unwrap();
        assert!(archive.rewrite_preservation_issues().is_empty());
        let files: Vec<_> = archive.as_rar15_40().unwrap().files().collect();
        assert!(files[1].is_directory());
        assert_eq!(files[1].attr, 0o042750);
        assert_eq!(files[1].pack_size, 0);
        assert_eq!(files[1].ext_time, [0, 0xb0, 1, 2, 3]);
        assert_eq!(
            archive.member_comment(&members[1]).unwrap(),
            Some(b"comment".to_vec())
        );
        assert!(files[2].is_stored());
        assert_eq!(
            archive.read_link(&members[2]).unwrap(),
            Some(b"file".to_vec())
        );
        assert_eq!(archive.read(&members[3]).unwrap(), b"payload".repeat(100));
        assert!(builder.volume_size(Some(128)).build_volumes(None).is_err());
    }

    #[test]
    fn directories_inside_a_solid_run_are_flagged_solid() {
        // 7-Zip restarts its decoder at any header without FHD_SOLID, so a
        // directory between two members of a run must carry it, or the member
        // after the directory cannot be read there.
        let text = b"shared text ".repeat(200);
        for target in [
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar30,
            ArchiveVersion::Rar40,
        ] {
            let mut builder = Builder::new(target).solid(true);
            builder
                .add_directory(b"first".to_vec(), None, None)
                .unwrap();
            builder
                .add_bytes(b"first/a".to_vec(), text.clone(), None, None)
                .unwrap();
            builder
                .add_directory(b"second".to_vec(), None, None)
                .unwrap();
            builder
                .add_bytes(b"second/b".to_vec(), text.clone(), None, None)
                .unwrap();
            let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
            let flags: Vec<_> = archive
                .as_rar15_40()
                .unwrap()
                .files()
                .map(|file| (file.is_directory(), file.is_solid()))
                .collect();
            // Nothing precedes the first directory or the first member; the
            // second directory and member continue the run.
            assert_eq!(
                flags,
                [(true, false), (false, false), (true, true), (false, true)],
                "{target:?}"
            );
            assert_eq!(
                archive
                    .read(archive.get(b"second/b").unwrap().unwrap())
                    .unwrap(),
                text,
                "{target:?}"
            );
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn legacy_comments_coexist_with_salt_and_extended_times() {
        let mut builder = Builder::new(ArchiveVersion::Rar29)
            .password(Some(b"secret".to_vec()))
            .comment(Some(b"archive".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder
            .set_file_comment(b"file", Some(b"comment".to_vec()))
            .unwrap();
        builder
            .set_legacy_extended_times(b"file", Some(vec![0, 0xb0, 1, 2, 3]))
            .unwrap();
        let archive = crate::Archive::open_with_options(
            builder.to_bytes().unwrap(),
            crate::ReadOptions::new().password(&b"secret"[..]),
        )
        .unwrap();
        assert!(archive.rewrite_preservation_issues().is_empty());
        assert_eq!(
            archive
                .member_comment(&archive.members().unwrap()[0])
                .unwrap(),
            Some(b"comment".to_vec())
        );
        assert_eq!(
            archive
                .read(archive.get(b"file").unwrap().unwrap())
                .unwrap(),
            b"payload"
        );
        assert_eq!(
            archive
                .as_rar15_40()
                .unwrap()
                .files()
                .next()
                .unwrap()
                .ext_time,
            [0, 0xb0, 1, 2, 3]
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn legacy_header_encryption_survives_removing_encrypted_member() {
        let mut builder = Builder::new(ArchiveVersion::Rar30)
            .password(Some(b"secret".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"plain".to_vec(), b"public".to_vec(), None, None)
            .unwrap();
        builder.set_entry_encryption(b"plain", None, None).unwrap();
        builder
            .add_bytes(b"encrypted".to_vec(), b"private".to_vec(), None, None)
            .unwrap();
        // Salt and native extended times must coexist in encrypted file headers.
        builder
            .set_legacy_extended_times(b"encrypted", Some(vec![0, 0xb0, 1, 2, 3]))
            .unwrap();
        for remove in [false, true] {
            if remove {
                builder.remove(b"encrypted").unwrap();
            }
            let data = builder.to_bytes().unwrap();
            assert!(matches!(
                crate::ArchiveReader::read(&data),
                Err(Error::NeedPassword)
            ));
            let archive = crate::Archive::open_with_options(
                data,
                crate::ReadOptions::new().password(&b"secret"[..]),
            )
            .unwrap();
            assert!(archive.rewrite_preservation_issues().is_empty());
            assert!(archive.as_rar15_40().unwrap().main.has_encrypted_headers());
            assert!(!archive
                .as_rar15_40()
                .unwrap()
                .files()
                .next()
                .unwrap()
                .is_encrypted());
            let password = (!remove).then_some(&b"secret"[..]);
            let reading = archive.with(|_| crate::ReadOptions::with_optional_password(password));
            let plain = archive.get(b"plain").unwrap().unwrap();
            assert_eq!(reading.read(plain).unwrap(), b"public");
            if !remove {
                assert_eq!(
                    archive
                        .read(archive.get(b"encrypted").unwrap().unwrap())
                        .unwrap(),
                    b"private"
                );
                assert_eq!(
                    archive
                        .as_rar15_40()
                        .unwrap()
                        .files()
                        .nth(1)
                        .unwrap()
                        .ext_time,
                    [0, 0xb0, 1, 2, 3]
                );
            }
        }
        assert!(builder
            .clone()
            .volume_size(Some(128))
            .build_volumes(None)
            .is_err());
        builder
            .set_entry_encryption(b"plain", Some(b"different".to_vec()), None)
            .unwrap();
        assert!(builder.to_bytes().is_err());
    }

    #[test]
    fn native_legacy_times_survive_writes_and_rejected_changes() {
        // Fractional odd-second mtime and an archival DOS timestamp.
        let raw = vec![0x08, 0xf0, 1, 2, 3, 0, 0, 0, 0];
        for store in [true, false] {
            let mut builder = Builder::new(ArchiveVersion::Rar40).store(store);
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder
                .set_legacy_extended_times(b"file", Some(raw.clone()))
                .unwrap();
            let before = builder.to_bytes().unwrap();
            assert!(builder
                .set_legacy_extended_times(b"file", Some(vec![0, 0xf0]))
                .is_err());
            assert_eq!(builder.to_bytes().unwrap(), before);
            let archive = crate::ArchiveReader::read(&before).unwrap();
            assert_eq!(
                archive
                    .as_rar15_40()
                    .unwrap()
                    .files()
                    .next()
                    .unwrap()
                    .ext_time,
                raw
            );
            assert!(archive.rewrite_preservation_issues().is_empty());
            assert!(builder
                .clone()
                .volume_size(Some(128))
                .build_volumes(None)
                .is_err());
            builder.set_legacy_extended_times(b"file", None).unwrap();
            let archive = crate::ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
            assert!(!archive
                .as_rar15_40()
                .unwrap()
                .files()
                .next()
                .unwrap()
                .has_ext_time());
        }
    }

    #[test]
    fn retained_legacy_comment_metadata_requires_the_comment_to_be_copied() {
        let mut builder = Builder::new(ArchiveVersion::Rar30)
            .store(true)
            .comment(Some(b"archive note".to_vec()));
        builder
            .add_bytes(b"source".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let source = crate::ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
        assert!(source.rewrite_preservation_issues().is_empty());

        let mut preserving = source.preserving_builder(None).unwrap();
        preserving
            .add_bytes(b"source".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        assert!(matches!(
            preserving.to_bytes(),
            Err(crate::Error::InvalidArgument(
                "retained archive comment metadata requires a CMT archive comment"
            ))
        ));
        let output = crate::Archive::open(
            preserving
                .comment(Some(b"archive note".to_vec()))
                .to_bytes()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(output.comment().unwrap(), Some(b"archive note".to_vec()));
    }

    #[test]
    fn empty_rewrites_retain_archive_settings() {
        for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
            for encrypted in crate::test_features::encryption_cases() {
                let password = encrypted.then_some(b"secret".as_slice());
                let builder = Builder::new(format)
                    .solid(true)
                    .password(password.map(<[u8]>::to_vec))
                    .header_encryption(encrypted)
                    .recovery_percent(cfg!(feature = "recovery").then_some(5))
                    .comment(Some(b"comment".to_vec()));
                let options = crate::ArchiveReadOptions {
                    password,
                    ..Default::default()
                };
                let archive =
                    crate::ArchiveReader::read_with_options(&builder.to_bytes().unwrap(), options)
                        .unwrap();
                assert!(archive.rewrite_preservation_issues().is_empty());
                let rewritten = archive
                    .preserving_builder(password)
                    .unwrap()
                    .comment(Some(b"comment".to_vec()))
                    .to_bytes()
                    .unwrap();
                let output = crate::ArchiveReader::read_with_options(&rewritten, options).unwrap();
                let raw = output.as_rar50().unwrap();
                assert!(raw.main.is_solid());
                assert_eq!(raw.main.has_recovery_record(), cfg!(feature = "recovery"));
                assert_eq!(raw.main.encrypted_headers, encrypted);
                assert_eq!(raw.files().count(), 0);
                assert!(output.rewrite_preservation_issues().is_empty());
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn header_encryption_does_not_require_encrypted_members() {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .password(Some(b"secret".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"plain".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder.set_entry_encryption(b"plain", None, None).unwrap();
        let archive = crate::Archive::open_with_options(
            builder.to_bytes().unwrap(),
            crate::ReadOptions::new().password(&b"secret"[..]),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.encrypted_headers);
        assert!(!raw.files().next().unwrap().encrypted);
        assert_eq!(
            archive
                .read(archive.get(b"plain").unwrap().unwrap())
                .unwrap(),
            b"payload"
        );
        assert!(archive.rewrite_preservation_issues().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn add_path_preserves_non_utf8_child_names() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let root = crate::scratch::case("builder-non-utf8-name");
        let raw_source = root.join(OsStr::from_bytes(b"bad-\xff"));
        let native_name = match fs::write(&raw_source, b"payload") {
            Ok(()) => b"bad-\xff".as_slice(),
            Err(error)
                if error.kind() == std::io::ErrorKind::InvalidInput
                    || error.raw_os_error() == Some(libc::EILSEQ) =>
            {
                // Some Unix filesystems reject byte names. The builder must
                // report the missing/unrepresentable source, never queue a
                // substituted filename or silently claim it was archived.
                for format in ArchiveVersion::ALL {
                    let mut builder = Builder::new(format);
                    let error = builder.add_path(&raw_source, b"explicit").unwrap_err();
                    assert_eq!(error.kind(), crate::ErrorKind::Io);
                    assert!(builder.is_empty());
                }
                // Continue exercising collection and explicit naming in every
                // format with a name this filesystem can actually represent.
                let name = "valid-日本語".as_bytes();
                fs::write(root.join(OsStr::from_bytes(name)), b"payload").unwrap();
                name
            }
            Err(error) => panic!("raw filename probe failed unexpectedly: {error}"),
        };
        let source = root.join(OsStr::from_bytes(native_name));
        for format in ArchiveVersion::ALL {
            let mut builder = Builder::new(format);
            for unsafe_name in [b"../bad-\xff".as_slice(), b"/bad-\xff"] {
                assert!(builder.add_path(&source, unsafe_name).is_err());
                assert!(builder.is_empty());
            }
            builder.add_path(&root, b"root").unwrap();
            let native_archive_name = [b"root/".as_slice(), native_name].concat();
            let name = if format.family() == ArchiveFamily::Rar50Plus {
                crate::filename::encode_rar50(&native_archive_name).into_owned()
            } else {
                native_archive_name
            };
            let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                archive.read(archive.get(&name).unwrap().unwrap()).unwrap(),
                b"payload"
            );
            // The same native source can also have an explicit archive name.
            builder.add_path(&source, b"explicit").unwrap();
            assert_eq!(
                builder.names().collect::<Vec<_>>(),
                vec![&b"root"[..], name.as_slice(), &b"explicit"[..]]
            );
        }
    }

    #[test]
    fn add_path_queues_directories_ahead_of_their_sorted_children() {
        let root = crate::scratch::case("builder-add-path-tree");
        let input = root.join("input");
        fs::create_dir_all(input.join("nested")).unwrap();
        fs::create_dir(input.join("empty")).unwrap();
        fs::write(input.join("a-file"), b"a").unwrap();
        fs::write(input.join("nested/z-file"), [7; 17]).unwrap();
        for format in ArchiveVersion::ALL {
            let mut builder = Builder::new(format);
            builder.add_path(&input, b"input").unwrap();
            let queued: Vec<_> = builder
                .entries
                .iter()
                .map(|entry| (entry.name.as_slice(), entry.is_directory))
                .collect();
            assert_eq!(
                queued,
                [
                    (b"input".as_slice(), true),
                    (b"input/a-file", false),
                    (b"input/empty", true),
                    (b"input/nested", true),
                    (b"input/nested/z-file", false),
                ],
                "{format:?}"
            );
            let archive = crate::ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
            assert_eq!(archive.members().count(), 5, "{format:?}");
        }
        let mut builder = Builder::new(ArchiveVersion::Rar50);
        let error = builder
            .add_path(&root.join("missing"), b"missing")
            .unwrap_err();
        assert_eq!(error.entry_context(), Some((&b"missing"[..], "adding")));
        assert_eq!(error.kind(), crate::ErrorKind::Io);
    }

    #[test]
    fn add_path_preserves_unicode_child_names_and_contents() {
        let root = crate::scratch::case("builder-unicode-names");
        fs::create_dir(root.join("日本語")).unwrap();
        for name in ["日本語", "кириллица", "replacement-\u{fffd}"] {
            fs::write(root.join("日本語").join(name), name.as_bytes()).unwrap();
        }
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder.add_path(&root, b"root").unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        for name in ["日本語", "кириллица", "replacement-\u{fffd}"] {
            let member_name = format!("root/日本語/{name}");
            assert_eq!(
                archive
                    .read(archive.get(member_name.as_bytes()).unwrap().unwrap())
                    .unwrap(),
                name.as_bytes()
            );
        }
    }

    fn builder_with(format: ArchiveVersion) -> Builder {
        let mut builder = Builder::new(format);
        builder
            .add_bytes(b"a.txt".to_vec(), b"hello world".repeat(64), None, None)
            .unwrap();
        builder
            .add_bytes(b"dir/b.txt".to_vec(), b"second member".to_vec(), None, None)
            .unwrap();
        builder
    }

    /// Every version this crate can write, which is all of them. The loop is
    /// over `ArchiveVersion::ALL` so a tenth version is a failing test rather
    /// than a gap.
    #[test]
    fn writes_every_family() {
        for format in ArchiveVersion::ALL {
            let archive = builder_with(format).to_bytes().unwrap();
            let read = crate::ArchiveReader::read(&archive).unwrap();
            let names: Vec<_> = read
                .members()
                .map(|member| member.meta.name_bytes().to_vec())
                .collect();
            assert_eq!(
                names,
                vec![b"a.txt".to_vec(), b"dir/b.txt".to_vec()],
                "{format}"
            );
        }
    }

    #[test]
    fn stored_and_compressed_round_trip_to_the_same_bytes() {
        for store in [false, true] {
            let archive = builder_with(ArchiveVersion::Rar50)
                .store(store)
                .to_bytes()
                .unwrap();
            let read = crate::Archive::open(archive).unwrap();
            let data = read.read(read.get(b"a.txt").unwrap().unwrap()).unwrap();
            assert_eq!(data, b"hello world".repeat(64));
        }
    }

    #[test]
    fn rejects_a_duplicate_name() {
        let mut builder = Builder::new(ArchiveVersion::Rar50);
        builder
            .add_bytes(b"a".to_vec(), vec![], None, None)
            .unwrap();
        let error = builder
            .add_bytes(b"a".to_vec(), vec![], None, None)
            .unwrap_err();
        assert!(error.to_string().contains("duplicate archive entry name"));
        assert_eq!(builder.names().collect::<Vec<_>>(), vec![&b"a"[..]]);
    }

    #[test]
    fn rejected_edits_preserve_a_usable_archive() {
        let mut builder = builder_with(ArchiveVersion::Rar50).store(true);
        let before = builder.to_bytes().unwrap();
        assert!(builder.rename(b"a.txt", b"dir/b.txt".to_vec()).is_err());
        assert_eq!(builder.to_bytes().unwrap(), before);
        assert!(builder
            .add_bytes(b"a.txt".to_vec(), b"replacement".to_vec(), None, None)
            .is_err());
        assert_eq!(builder.to_bytes().unwrap(), before);

        builder.rename(b"a.txt", b"a.txt".to_vec()).unwrap();
        assert_eq!(builder.to_bytes().unwrap(), before);
        builder.rename(b"a.txt", b"renamed.txt".to_vec()).unwrap();
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(
            archive
                .read(archive.get(b"renamed.txt").unwrap().unwrap())
                .unwrap(),
            b"hello world".repeat(64)
        );
    }

    #[test]
    fn legacy_byte_identity_survives_edits_without_unicode_validation() {
        for format in ArchiveVersion::ALL {
            if format.family() == ArchiveFamily::Rar50Plus {
                continue;
            }
            let mut builder = Builder::new(format).store(true);
            builder
                .add_bytes(b"old-\xff".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder.rename(b"old-\xff", b"new-\xfe".to_vec()).unwrap();
            let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                archive
                    .read(archive.get(b"new-\xfe").unwrap().unwrap())
                    .unwrap(),
                b"payload"
            );
            builder.remove(b"new-\xfe").unwrap();
            assert!(builder.is_empty());
        }
        let mut modern = Builder::new(ArchiveVersion::Rar50);
        assert!(modern
            .add_bytes(b"old-\xff".to_vec(), vec![], None, None)
            .is_err());
    }

    #[test]
    fn rejects_an_escaping_name() {
        let mut builder = Builder::new(ArchiveVersion::Rar50);
        for name in [&b"../escape"[..], b"/absolute", b"C:\\drive"] {
            assert!(builder
                .add_bytes(name.to_vec(), vec![], None, None)
                .is_err());
        }
    }

    #[test]
    fn renames_and_removes() {
        let mut builder = builder_with(ArchiveVersion::Rar50);
        builder.rename(b"a.txt", b"c.txt".to_vec()).unwrap();
        builder.remove(b"dir/b.txt").unwrap();
        assert_eq!(builder.names().collect::<Vec<_>>(), vec![&b"c.txt"[..]]);
        assert!(builder.remove(b"gone").is_err());
        assert!(builder.rename(b"gone", b"x".to_vec()).is_err());
    }

    #[test]
    fn refuses_a_single_archive_when_a_volume_size_is_set() {
        let error = builder_with(ArchiveVersion::Rar50)
            .volume_size(Some(4096))
            .to_bytes()
            .unwrap_err();
        assert!(error.to_string().contains("build_volumes"));
    }

    #[test]
    fn splits_into_volumes() {
        let mut builder = Builder::new(ArchiveVersion::Rar50);
        builder
            .add_bytes(b"big.bin".to_vec(), vec![7u8; 300_000], None, None)
            .unwrap();
        let volumes = builder
            .store(true)
            .volume_size(Some(64 * 1024))
            .build_volumes(None)
            .unwrap();
        assert!(volumes.len() > 1, "expected a split, got {}", volumes.len());
    }

    /// Text that compresses, with an x86 call pattern a filter can find.
    fn filterable() -> Vec<u8> {
        let mut data = b"the quick brown fox jumps over the lazy dog\n".repeat(400);
        for at in (0..data.len() - 5).step_by(97) {
            data[at] = 0xE8;
        }
        data
    }

    fn one_member(format: ArchiveVersion, data: &[u8]) -> Builder {
        let mut builder = Builder::new(format);
        builder
            .add_bytes(b"member.bin".to_vec(), data.to_vec(), None, None)
            .unwrap();
        builder
    }

    fn round_trips(archive: Vec<u8>, data: &[u8]) {
        let read = crate::Archive::open(archive).unwrap();
        assert_eq!(
            read.read(read.get(b"member.bin").unwrap().unwrap())
                .unwrap(),
            data
        );
    }

    fn refused_option(error: Error) -> crate::WriterOption {
        match error {
            Error::UnsupportedWriterOption { option, .. } => option,
            other => panic!("expected an unsupported option, got {other}"),
        }
    }

    #[test]
    fn dictionary_size_reaches_every_family_that_has_one() {
        let data = filterable();
        let archive = one_member(ArchiveVersion::Rar50, &data)
            .dictionary_size(Some(256 * 1024))
            .to_bytes()
            .unwrap();
        let parsed = rar50::Archive::parse(&archive).unwrap();
        let info = parsed
            .files()
            .next()
            .unwrap()
            .decoded_compression_info()
            .unwrap();
        assert_eq!(info.dictionary_size, 256 * 1024);
        round_trips(archive, &data);

        let default = one_member(ArchiveVersion::Rar29, &data).to_bytes().unwrap();
        let small = one_member(ArchiveVersion::Rar29, &data)
            .dictionary_size(Some(64 * 1024))
            .to_bytes()
            .unwrap();
        assert_ne!(small, default, "the RAR 2.9 header records the window");
        round_trips(small, &data);

        let error = one_member(ArchiveVersion::Rar14, &data)
            .dictionary_size(Some(64 * 1024))
            .to_bytes()
            .unwrap_err();
        assert_eq!(refused_option(error), crate::WriterOption::DictionarySize);
    }

    #[test]
    fn filter_policy_steers_the_search_where_there_is_one() {
        use crate::{FilterKind, FilterPolicy};
        let data = filterable();
        for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
            let off = one_member(format, &data)
                .filter_policy(Some(FilterPolicy::None))
                .to_bytes()
                .unwrap();
            let forced = one_member(format, &data)
                .filter_policy(Some(FilterPolicy::explicit(FilterKind::E8)))
                .to_bytes()
                .unwrap();
            assert_ne!(off, forced, "{format}");
            round_trips(off, &data);
            round_trips(forced, &data);
        }
        // RAR 2.0 has no search to turn off, so `None` changes nothing there.
        assert_eq!(
            one_member(ArchiveVersion::Rar20, &data)
                .filter_policy(Some(FilterPolicy::None))
                .to_bytes()
                .unwrap(),
            one_member(ArchiveVersion::Rar20, &data).to_bytes().unwrap()
        );
        let error = one_member(ArchiveVersion::Rar20, &data)
            .filter_policy(Some(FilterPolicy::Auto))
            .to_bytes()
            .unwrap_err();
        assert_eq!(refused_option(error), crate::WriterOption::Filter);
        // A stored member is never filtered.
        assert_eq!(
            one_member(ArchiveVersion::Rar50, &data)
                .store(true)
                .filter_policy(Some(FilterPolicy::explicit(FilterKind::E8)))
                .to_bytes()
                .unwrap(),
            one_member(ArchiveVersion::Rar50, &data)
                .store(true)
                .to_bytes()
                .unwrap()
        );
    }

    #[test]
    fn a_named_rar29_filter_codes_with_lz_unless_told_otherwise() {
        use crate::{FilterKind, FilterPolicy};
        use rar15_40::Rar29Method;
        let data = filterable();
        let filtered = || {
            one_member(ArchiveVersion::Rar29, &data)
                .filter_policy(Some(FilterPolicy::explicit(FilterKind::E8)))
        };
        assert_eq!(
            filtered().to_bytes().unwrap(),
            filtered()
                .compression_method(Some(Rar29Method::Lz))
                .to_bytes()
                .unwrap()
        );
        let ppmd = one_member(ArchiveVersion::Rar29, &data)
            .compression_method(Some(Rar29Method::Ppmd))
            .to_bytes()
            .unwrap();
        let lz = one_member(ArchiveVersion::Rar29, &data)
            .compression_method(Some(Rar29Method::Lz))
            .to_bytes()
            .unwrap();
        assert_ne!(ppmd, lz);
        round_trips(ppmd, &data);
        let error = one_member(ArchiveVersion::Rar50, &data)
            .compression_method(Some(Rar29Method::Ppmd))
            .to_bytes()
            .unwrap_err();
        assert_eq!(
            refused_option(error),
            crate::WriterOption::CompressionMethod
        );
        // Auto is what every format does already.
        assert_eq!(
            one_member(ArchiveVersion::Rar50, &data)
                .compression_method(Some(Rar29Method::Auto))
                .to_bytes()
                .unwrap(),
            one_member(ArchiveVersion::Rar50, &data).to_bytes().unwrap()
        );
    }

    #[test]
    fn quick_open_writes_its_record_on_rar5_only() {
        let data = filterable();
        let archive = one_member(ArchiveVersion::Rar50, &data)
            .quick_open(true)
            .to_bytes()
            .unwrap();
        let parsed = rar50::Archive::parse(&archive).unwrap();
        assert!(parsed.main.locator().unwrap().quick_open_offset.is_some());
        round_trips(archive, &data);
        assert!(one_member(ArchiveVersion::Rar29, &data)
            .quick_open(true)
            .to_bytes()
            .is_err());
        assert!(one_member(ArchiveVersion::Rar50, &data)
            .quick_open(true)
            .volume_size(Some(4096))
            .build_volumes(None)
            .is_err());
    }

    #[test]
    fn archive_name_is_recorded_with_a_creation_time() {
        let data = filterable();
        let archive = one_member(ArchiveVersion::Rar50, &data)
            .archive_name(Some(b"original.rar".to_vec()))
            .to_bytes()
            .unwrap();
        let parsed = rar50::Archive::parse(&archive).unwrap();
        let metadata = parsed.main.archive_metadata().unwrap();
        assert_eq!(metadata.name.as_deref(), Some(&b"original.rar"[..]));
        assert!(metadata.creation_time.is_some());
        round_trips(archive, &data);
        for builder in [
            one_member(ArchiveVersion::Rar29, &data),
            one_member(ArchiveVersion::Rar50, &data).volume_size(Some(4096)),
        ] {
            let builder = builder.archive_name(Some(b"original.rar".to_vec()));
            let result = if builder.splits_into_volumes() {
                builder.build_volumes(None).map(|_| ())
            } else {
                builder.to_bytes().map(|_| ())
            };
            assert!(result.is_err(), "{}", builder.format());
        }
    }

    #[test]
    fn volume_sets_are_written_under_their_format_names() {
        let root = crate::scratch::case("builder-volume-paths");
        let data: Vec<u8> = (0..40_000u32).flat_map(u32::to_le_bytes).collect();
        for (format, naming) in [
            (ArchiveVersion::Rar29, crate::volume_name::VolumeNaming::Old),
            (
                ArchiveVersion::Rar50,
                crate::volume_name::VolumeNaming::Part,
            ),
        ] {
            let first = root.join(format!("{format}.rar"));
            let builder = one_member(format, &data)
                .store(true)
                .volume_size(Some(64 * 1024));
            let expected = builder.build_volumes(None).unwrap();
            let paths = builder
                .write_volumes_to_path(&first, false, &WriterResources::default(), None)
                .unwrap();
            let refused = builder
                .write_volumes_to_path(&first, false, &WriterResources::default(), None)
                .unwrap_err();
            assert!(
                matches!(refused.root_cause(), Error::Io(error) if error.kind == std::io::ErrorKind::AlreadyExists),
                "{format}: {refused}"
            );
            let replaced = builder
                .write_volumes_to_path(&first, true, &WriterResources::default(), None)
                .unwrap();
            assert_eq!(replaced, paths, "{format}");
            assert_eq!(paths.len(), expected.len(), "{format}");
            for (index, (path, volume)) in paths.iter().zip(&expected).enumerate() {
                assert_eq!(
                    path,
                    &crate::volume_name::for_writing(&first, naming, index, paths.len()).unwrap()
                );
                assert_eq!(&fs::read(path).unwrap(), volume, "{format} volume {index}");
            }
        }
        let staged = fs::read_dir(&root)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with('.')
            })
            .count();
        assert_eq!(staged, 0, "no staging files are left behind");
    }
}

#[cfg(test)]
#[test]
fn parentless_output_path_uses_default_resources_and_publishes_readable_archives() {
    struct Destination(std::path::PathBuf);
    impl Drop for Destination {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    static NEXT: crate::atomic64::AtomicU64 = crate::atomic64::AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let destination = Destination(std::path::PathBuf::from(format!(
        ".rars-parentless-test-{}-{sequence}.rar",
        std::process::id()
    )));
    assert!(destination.0.parent().unwrap().as_os_str().is_empty());
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder.write_to_path(&destination.0, None).unwrap();
        let archive = crate::Archive::open(std::fs::read(&destination.0).unwrap()).unwrap();
        assert_eq!(
            archive
                .read(archive.get(b"file").unwrap().unwrap())
                .unwrap(),
            b"payload"
        );
    }
}

#[cfg(test)]
#[test]
fn converted_redirections_charge_targets_and_preserve_them_in_output() {
    let scratch = crate::scratch::case("converted-redirection-charge");
    let resources = WriterResources::default()
        .with_memory_limit(1 << 20)
        .with_temp_dir(&*scratch);
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), b"a".to_vec(), false, None, None)
        .unwrap();
    let short = builder.rar50_entries_with_resources(&resources).unwrap();
    let short_charge = resources.managed_memory_in_use();
    drop(short);
    assert_eq!(resources.managed_memory_in_use(), 0);
    let target = "destination-😀".as_bytes();
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder
        .add_unix_symlink(b"link".to_vec(), target.to_vec(), false, None, None)
        .unwrap();
    let converted = builder.rar50_entries_with_resources(&resources).unwrap();
    assert_eq!(
        resources.managed_memory_in_use() - short_charge,
        (target.len() - 1) as u64
    );
    assert_eq!(
        converted.entries[0]
            .redirection
            .as_ref()
            .unwrap()
            .target_name,
        target
    );
    drop(converted);
    assert_eq!(resources.managed_memory_in_use(), 0);
    let bytes = builder.to_bytes_with_resources(&resources, None).unwrap();
    let archive = crate::ArchiveReader::read(&bytes).unwrap();
    let member = archive.members().next().unwrap();
    assert_eq!(member.unix_symlink().unwrap().target_name, target);
    assert_eq!(resources.managed_memory_in_use(), 0);
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
#[test]
fn pending_archive_accepts_maximum_sequence_without_a_destination_parent() {
    let destination = Path::new("");
    assert!(destination.parent().is_none());
    let expected = std::path::PathBuf::from(format!(
        ".rars-writing-{}-{:016x}",
        std::process::id(),
        u64::MAX
    ));
    assert!(
        !expected.exists(),
        "unique maximum-sequence path is already occupied"
    );
    let resources = WriterResources::default().with_memory_limit(1 << 20);
    let (pending, file) =
        PendingArchive::with_sequence(destination, &resources, || u64::MAX).unwrap();
    assert_eq!(pending.path.as_ref().unwrap(), &expected);
    assert!(expected.is_file());
    assert!(expected.as_os_str().len() <= 41);
    drop(file);
    drop(pending);
    assert!(!expected.exists());
    assert_eq!(resources.managed_memory_in_use(), 0);
}
