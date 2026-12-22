// The public writers here are deprecated, and still call each other.
#![allow(deprecated)]

use super::*;
use crate::codec::byte_stats::counts_entropy;
use crate::codec::rar13::{
    unpack15_encode_with_options_and_progress, EncodeOptions as Rar15EncodeOptions, Unpack15Encoder,
};
use crate::codec::rar20::{
    unpack20_encode_auto_with_options_and_progress, unpack20_encode_streamed,
    EncodeOptions as Rar20EncodeOptions, Unpack20Encoder,
};
use crate::codec::rar29::{
    named_filter_segments, unpack29_encode, unpack29_encode_with_options,
    unpack29_encode_with_options_and_progress, ChainEngine, EncodeOptions as Rar29EncodeOptions,
    PpmdModelSize, Unpack29Encoder,
};
use crate::crc32::Crc32;
pub use crate::filter::{FilterKind, FilterPolicy, FilterSpec};
use crate::legacy_write::WRITE_WORKSPACE;
pub use crate::streaming::EntrySource;
use crate::streaming::{MemoryPermit, WriterResources};
use crate::write_plan::{MemberCoding, PlanShape, WriterOption};
use crate::write_progress::{ProgressReporter, WorkTracker};
use crate::write_stream::{
    seekable_output, stream_output, CallerOutput, CancellableOutput, MemberBytes, MemberPayload,
    Output, SeekWrite,
};
use crate::FeatureSet;
use crate::{WriteOperation, WriteProgress, WriteProgressEvent};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;

#[cfg(test)]
mod builder_path_tests;
mod recovery;
mod volumes;
pub(crate) use recovery::percent_for as recovery_percent_for;
pub(crate) use volumes::write_retained_volumes_to;
pub use volumes::{write_stored_volumes_to, write_volumes_to, write_volumes_with_comment_to};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriterOptions {
    pub target: ArchiveVersion,
    pub features: FeatureSet,
    pub compression_level: Option<u8>,
    pub dictionary_size: Option<usize>,
    /// Which engine compresses a member. Only the RAR 2.9 family has more than
    /// one, so the other targets ignore anything but the default.
    pub method: Rar29Method,
    /// Retained NewSub comment DOS timestamp and host ID.
    pub(crate) archive_comment_metadata: Option<(u32, u8)>,
    /// The percentage of the archive a recovery record spends.
    pub(crate) recovery_percent: Option<u64>,
}

/// Which compression engine the RAR 2.9 family writer uses for a member.
///
/// PPMd is an alternative to LZ, not a filter. Keeping the two apart is what
/// lets a filter be chosen without also deciding the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Rar29Method {
    /// Let the content decide. Text-shaped members are measured against PPMd;
    /// anything else goes straight to LZ, so a binary member never pays for a
    /// PPMd encode it was always going to lose. Compression levels 1 to 4 skip
    /// the trial entirely, since those settings are asking for speed.
    #[default]
    Auto,
    Lz,
    Ppmd,
}

impl WriterOptions {
    pub const fn new(target: ArchiveVersion, features: FeatureSet) -> Self {
        Self {
            target,
            features,
            compression_level: None,
            dictionary_size: None,
            method: Rar29Method::Auto,
            archive_comment_metadata: None,
            recovery_percent: None,
        }
    }

    pub const fn with_method(mut self, method: Rar29Method) -> Self {
        self.method = method;
        self
    }

    pub const fn with_compression_level(mut self, level: u8) -> Self {
        self.compression_level = Some(level);
        self
    }

    pub const fn with_dictionary_size(mut self, size: usize) -> Self {
        self.dictionary_size = Some(size);
        self
    }
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self {
            target: ArchiveVersion::Rar15,
            features: FeatureSet::store_only(),
            compression_level: None,
            dictionary_size: None,
            method: Rar29Method::Auto,
            archive_comment_metadata: None,
            recovery_percent: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredEntry<'a> {
    pub name: &'a [u8],
    pub data: &'a [u8],
    pub file_time: u32,
    pub file_attr: u32,
    pub host_os: u8,
    pub password: Option<&'a [u8]>,
    pub file_comment: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEntry<'a> {
    pub name: &'a [u8],
    pub data: &'a [u8],
    pub file_time: u32,
    pub file_attr: u32,
    pub host_os: u8,
    pub password: Option<&'a [u8]>,
    pub file_comment: Option<&'a [u8]>,
}

/// One member of an archive written a member at a time.
///
/// The bytes are opened when the member is coded and dropped once it is
/// written, so an archive of many files never holds more than the members
/// being worked on. A stored member is copied straight from its source and
/// never lands on the heap at all.
#[derive(Debug, Clone)]
pub struct StreamingEntry {
    pub name: Vec<u8>,
    pub source: EntrySource,
    pub file_time: u32,
    pub file_attr: u32,
    pub host_os: u8,
    pub password: Option<Vec<u8>>,
    pub file_comment: Option<Vec<u8>>,
}

impl StreamingEntry {
    pub fn new(name: impl Into<Vec<u8>>, source: EntrySource) -> Self {
        Self {
            name: name.into(),
            source,
            file_time: 0,
            file_attr: 0,
            host_os: 3,
            password: None,
            file_comment: None,
        }
    }

    pub fn with_file_time(mut self, file_time: u32) -> Self {
        self.file_time = file_time;
        self
    }

    pub fn with_file_attr(mut self, file_attr: u32) -> Self {
        self.file_attr = file_attr;
        self
    }

    pub fn with_host_os(mut self, host_os: u8) -> Self {
        self.host_os = host_os;
        self
    }

    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_file_comment(mut self, comment: impl Into<Vec<u8>>) -> Self {
        self.file_comment = Some(comment.into());
        self
    }
}

#[cfg(any(test, feature = "encryption"))]
fn checked_align16(value: usize, message: &'static str) -> Result<usize> {
    value
        .checked_add(15)
        .map(|size| size & !15)
        .ok_or(Error::InvalidArgument(message))
}

const AUTO_RGB_WIDTHS: [usize; 4] = [24, 48, 96, 192];
const MIN_STORE_FALLBACK_SIZE: u64 = 1024;
const RAR29_TEXT_SAMPLE_SIZE: usize = 8192;

/// How long a run of NUL has to be before the text screen reads it as padding
/// and stops counting it either way.
///
/// Sixteen is well past what falls out of text (a run of NUL in a source file
/// is already unusual) and well short of the 512 byte blocks tar pads to.
/// The exact number is not load-bearing.
const RAR29_NUL_RUN_IS_PADDING: usize = 16;

/// The level an absent `--level` means for RAR 2.0, matching the method byte
/// `compression_method_for_level` writes for it.
const RAR20_DEFAULT_LEVEL: u8 = 3;
const RAR29_AUDIO_SAMPLE_SIZE: usize = 8192;
/// Sounds often open, pause and end in silence, which says nothing about them.
const RAR29_AUDIO_SAMPLES: usize = 8;
/// How much data one RAR 2.9 LZ block covers.
///
/// Every block carries its own Huffman tables, so this is the distance over
/// which the tables have to fit the data. A binary's code and its data want
/// different tables, and one set fitted to both is worse than either. Below
/// 32K, re-sending the tables starts to cost more than fitting them gains.
const RAR29_LZ_BLOCK_SIZE: usize = 64 * 1024;
use crate::write_stream::{stream_members_above, STREAM_MEMBERS_ABOVE};

/// How much of a member one RAR 2.9 filter search covers. A longer member, or
/// a longer streamed segment, is searched a piece at a time and coded once
/// under every piece's filters, as RAR 5 searches its runs.
///
/// Searched whole, the x86 scanner proposes a handful of regions for the
/// whole member, and judges its tables a window too coarse for the few
/// kilobytes of relocations each file holds.
const RAR29_FILTER_SEARCH_BYTES: usize = 4 * 1024 * 1024;

/// RAR 2.9 binary members longer than this stream even below the default
/// threshold, [`STREAM_MEMBERS_ABOVE`].
///
/// Past [`RAR29_FILTER_SEARCH_BYTES`] a member is searched for filters a piece
/// at a time whether it is held or streamed, so both paths write the same
/// archive. Held whole, a member costs about three bytes per byte (itself, its
/// filtered copy and the parse); streamed, its segment and finder cost the
/// same whatever its length, which a member this long already exceeds. Text is
/// left whole: its PPMd and LZ trial holds the member either way, and costs
/// more time streamed.
const RAR29_STREAM_BINARY_ABOVE: u64 = 16 * 1024 * 1024;

/// How much of a piece the RAR 2.9 table scanner judges at a time.
///
/// rar 3.93 codes delta filters over regions as short as 768 bytes. RAR 5's
/// 256 bytes would cost a filter record per table.
const RAR29_TABLE_SCAN_WINDOW: usize = 2 * 1024;

/// How much of an x86 region each RAR 2.9 screen sample stands for: a
/// quarter of a piece, so a region as long as one is judged on four samples
/// rather than on whatever its middle holds.
const RAR29_X86_REGION_SAMPLE_SPAN: usize = RAR29_FILTER_SEARCH_BYTES / 4;

/// The largest dictionary the format encodes, used when a memory estimate
/// cannot resolve the real one. It has to stay an upper bound, so it does not
/// follow the block size.
const RAR29_MAX_DICTIONARY_SIZE: usize = 4 * 1024 * 1024;
#[cfg(feature = "encryption")]
const RAR15_ALIGN_OVERFLOW: &str = "RAR 1.5 block size overflows usize";

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_stored_archive(
    entries: &[StoredEntry<'_>],
    options: WriterOptions,
) -> Result<Vec<u8>> {
    write_stored_archive_with_comment(entries, options, None)
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_stored_archive_with_comment(
    entries: &[StoredEntry<'_>],
    options: WriterOptions,
    archive_comment: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let members: Vec<_> = entries.iter().map(Member::from_stored).collect();
    collect_archive(
        &members,
        options,
        MemberCoding::Stored,
        archive_comment,
        None,
    )
}

pub(crate) struct RetainedMemberMetadata<'a> {
    pub(crate) unicode_name: Option<&'a [u8]>,
    pub(crate) unpack_version: Option<u8>,
    pub(crate) extended_times: Option<&'a [u8]>,
    pub(crate) is_directory: bool,
    pub(crate) is_symlink: bool,
}

pub(crate) struct RetainedFileEntry<'a> {
    pub(crate) file: FileEntry<'a>,
    pub(crate) source: Option<&'a EntrySource>,
    pub(crate) metadata: RetainedMemberMetadata<'a>,
    /// Packed data carried over from another archive, written in place of
    /// coding the source.
    pub(crate) copied: Option<&'a CopiedMember>,
}

/// A member's packed data in a non-solid RAR 1.5-4.x archive, with the header
/// fields a reader needs to decode it: its method, unpacker version,
/// dictionary bits, CRC and encryption state.
#[derive(Debug, Clone)]
pub(crate) struct CopiedMember {
    method: u8,
    unpack_version: u8,
    dictionary_flags: u16,
    file_crc: u32,
    unpacked_size: u64,
    encrypted: bool,
    salt: Option<[u8; 8]>,
    source: crate::source::ArchiveSource,
    range: std::ops::Range<usize>,
}

impl CopiedMember {
    /// Each of `files`' packed data and the header fields that go with it,
    /// when it decodes on its own.
    ///
    /// RAR 1.5-4.x keeps no password check, so a wrong password would only
    /// show when the data is decoded. An encrypted file is copied only when it
    /// has a salt and, for each salt, the smallest file under it decodes with
    /// `password` to its CRC. RAR draws a salt for each password it encrypts
    /// with, so the files sharing a salt share that file's password. Unsalted
    /// encrypted files, from RAR 1.5 and 2.0, are never copied. An empty file
    /// decodes to nothing under any key and is copied as it is.
    pub(crate) fn of_files(
        archive: &super::Archive,
        files: &[&super::FileHeader],
        password: Option<&[u8]>,
    ) -> Vec<Option<Self>> {
        if archive.main.is_solid() || archive.main.is_volume() {
            return vec![None; files.len()];
        }
        let mut copies: Vec<Option<Self>> = files
            .iter()
            .map(|file| Self::of_file(archive, file))
            .collect();
        let mut checked: Vec<([u8; 8], bool)> = Vec::new();
        for (index, file) in files.iter().enumerate() {
            if copies[index].is_none() || !file.is_encrypted() || file.unp_size == 0 {
                continue;
            }
            let opens = match (file.salt, password) {
                (Some(salt), Some(password)) => {
                    let known = checked.iter().find(|(known, _)| *known == salt);
                    match known {
                        Some(&(_, opens)) => opens,
                        None => {
                            let opens =
                                Self::password_opens(archive, files, &copies, salt, password);
                            checked.push((salt, opens));
                            opens
                        }
                    }
                }
                _ => false,
            };
            if !opens {
                copies[index] = None;
            }
        }
        copies
    }

    /// Whether `password` decodes the smallest copyable file salted with
    /// `salt` to its CRC.
    fn password_opens(
        archive: &super::Archive,
        files: &[&super::FileHeader],
        copies: &[Option<Self>],
        salt: [u8; 8],
        password: &[u8],
    ) -> bool {
        let smallest = files
            .iter()
            .zip(copies)
            .filter(|(file, copy)| {
                copy.is_some()
                    && file.is_encrypted()
                    && file.unp_size != 0
                    && file.salt == Some(salt)
            })
            .min_by_key(|(file, _)| file.unp_size);
        smallest.is_some_and(|(file, _)| {
            file.write_to(archive, Some(password), &mut std::io::sink())
                .is_ok()
        })
    }

    fn of_file(archive: &super::Archive, file: &super::FileHeader) -> Option<Self> {
        if file.is_solid()
            || file.is_split_before()
            || file.is_split_after()
            || file.is_cut_short()
            || file.history_lost
            || file.is_directory()
            || !matches!(file.unp_ver, 15 | 20 | 26 | 29)
            || file.known_unp_size().is_none()
            || file.packed_range.len() as u64 != file.pack_size
            || (file.is_encrypted() != file.salt.is_some() && file.unp_ver >= 29)
            || (file.salt.is_some() && file.unp_ver < 29)
        {
            return None;
        }
        Some(Self {
            method: file.method,
            unpack_version: file.unp_ver,
            dictionary_flags: file.block.flags & FHD_DIRECTORY_MASK,
            file_crc: file.file_crc,
            unpacked_size: file.unp_size,
            encrypted: file.is_encrypted(),
            salt: file.salt,
            source: archive.source.clone(),
            range: file.packed_range.clone(),
        })
    }
}

/// Builder path for retained native metadata and entry kinds. Existing direct
/// entry structs keep their API.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_archive_with_retained_metadata(
    entries: &[RetainedFileEntry<'_>],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
    header_password: Option<&[u8]>,
    archive_comment_password: Option<&[u8]>,
    output: CallerOutput<'_>,
) -> Result<()> {
    // Builder validates retained records at their setters and constructs each
    // file with its metadata, so neither record validity nor array length can
    // change at this private handoff.
    let members: Vec<_> = entries.iter().map(Member::from_builder_entry).collect();
    write_archive_to(
        &members,
        options,
        coding,
        archive_comment,
        resources,
        progress,
        output,
        header_password,
        archive_comment_password,
    )
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_archive(
    entries: &[FileEntry<'_>],
    options: WriterOptions,
) -> Result<Vec<u8>> {
    write_compressed_archive_with_comment(entries, options, None)
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_archive_with_comment(
    entries: &[FileEntry<'_>],
    options: WriterOptions,
    archive_comment: Option<&[u8]>,
) -> Result<Vec<u8>> {
    write_compressed_archive_with_comment_and_progress(entries, options, archive_comment, None)
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_archive_with_comment_and_progress(
    entries: &[FileEntry<'_>],
    options: WriterOptions,
    archive_comment: Option<&[u8]>,
    progress: Option<&dyn WriteProgress>,
) -> Result<Vec<u8>> {
    let members: Vec<_> = entries.iter().map(Member::from_file).collect();
    collect_archive(
        &members,
        options,
        MemberCoding::Compressed,
        archive_comment,
        progress,
    )
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_rar29_compressed_archive_with_filter_policy(
    entries: &[FileEntry<'_>],
    options: WriterOptions,
    policy: FilterPolicy,
) -> Result<Vec<u8>> {
    write_rar29_compressed_archive_with_filter_policy_and_progress(entries, options, policy, None)
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_rar29_compressed_archive_with_filter_policy_and_progress(
    entries: &[FileEntry<'_>],
    options: WriterOptions,
    policy: FilterPolicy,
    progress: Option<&dyn WriteProgress>,
) -> Result<Vec<u8>> {
    let members: Vec<_> = entries.iter().map(Member::from_file).collect();
    collect_archive(
        &members,
        options,
        MemberCoding::Filtered(policy),
        None,
        progress,
    )
}

/// Writes an archive straight to `output`, holding only the members being
/// compressed rather than every input at once.
///
/// `resources` bounds how many members are in flight, which is what keeps the
/// peak flat across an archive of many files. A compressed member over 64 MiB,
/// other than a RAR 2.0 member given an explicit filter, is coded as it is
/// read into a spool in the resources' temp directory, then written behind a
/// header carrying its sizes. Smaller members are compressed whole; one larger
/// than the budget is compressed on its own rather than refused. A stored
/// member's source is read twice, once for its checksum and once to copy it.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_streaming_archive_to(
    entries: &[StreamingEntry],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
    output: &mut dyn Write,
) -> Result<()> {
    let members: Vec<_> = entries.iter().map(Member::from_streaming).collect();
    write_archive_to(
        &members,
        options,
        coding,
        archive_comment,
        resources,
        progress,
        stream_output(output),
        None,
        None,
    )
}

/// Like [`write_streaming_archive_to`], but a large member need not fit in memory.
#[doc(hidden)]
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_seekable_archive_to<W: Write + Seek>(
    entries: &[StreamingEntry],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
    output: &mut W,
) -> Result<()> {
    let members: Vec<_> = entries.iter().map(Member::from_streaming).collect();
    write_archive_to(
        &members,
        options,
        coding,
        archive_comment,
        resources,
        progress,
        seekable_output(output),
        None,
        None,
    )
}

/// Streams one member: patched in place, or spooled first.
#[allow(clippy::too_many_arguments)]
fn stream_to_sink(
    sink: &mut CancellableOutput<'_, '_>,
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    header_key: Option<&HeaderKey>,
    data_keys: &mut DataKeys,
    solid: Option<SolidLink<'_>>,
    resources: &WriterResources,
    admitted: Option<MemoryPermit>,
    progress: &WorkTracker<'_>,
) -> Result<u8> {
    progress.check()?;
    validate_member(member.name, options.target, member.unpacked_size()?)?;
    let continues = solid.as_ref().is_some_and(|link| link.continues);
    match &mut sink.to {
        Output::Seekable(output) => {
            let mut out = InPlace {
                output,
                member,
                options,
                header_key,
                continues,
                salt: None,
                header_at: 0,
                header_len: 0,
            };
            stream_member_admitted(
                &mut out, member, options, coding, data_keys, solid, resources, admitted, progress,
            )
        }
        Output::Stream(output) => {
            let mut out = Spooled {
                output,
                member,
                options,
                header_key,
                continues,
                salt: None,
                spool: None,
                resources,
            };
            stream_member_admitted(
                &mut out, member, options, coding, data_keys, solid, resources, admitted, progress,
            )
        }
    }
}

/// Runs the streaming writer into a buffer, for the callers that want the
/// archive as bytes. The budget still applies, so a many-file archive holds one
/// window of members rather than all of them.
fn collect_archive(
    members: &[Member<'_>],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    progress: Option<&dyn WriteProgress>,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_archive_to(
        members,
        options,
        coding,
        archive_comment,
        &WriterResources::default(),
        progress,
        // The archive is held whole anyway, so its members are too.
        CallerOutput::stream(&mut out),
        None,
        None,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_archive_to(
    members: &[Member<'_>],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
    output: CallerOutput<'_>,
    explicit_header_password: Option<&[u8]>,
    archive_comment_password: Option<&[u8]>,
) -> Result<()> {
    let writer = ArchiveWriter {
        options,
        coding,
        archive_comment,
        explicit_header_password,
        archive_comment_password,
        header_key: None,
        resources,
        stream_above: None,
        patches: false,
        archive_start: std::sync::OnceLock::new(),
    };
    let readable = matches!(
        output.to,
        Output::Seekable(crate::write_stream::SeekableOutput::Readable(_))
    );
    if options.recovery_percent.is_none() || readable {
        return crate::legacy_write::write_archive(writer, members, resources, progress, output);
    }
    // The recovery record reads back what it protects, so an output that
    // cannot be read gets the archive from a spool that can.
    let mut spool = crate::streaming::Spool::create(resources)?;
    let mut spooled = CallerOutput::readable(&mut spool);
    spooled.stream_above = output.stream_above;
    crate::legacy_write::write_archive(writer, members, resources, progress, spooled)?;
    spool.seek(SeekFrom::Start(0))?;
    let mut output = output.cancellable(progress.map(ProgressReporter));
    std::io::copy(&mut spool, output.writer())?;
    Ok(())
}

/// One RAR 1.5-4 archive's settings, for the legacy writers' shared driver.
struct ArchiveWriter<'a> {
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&'a [u8]>,
    explicit_header_password: Option<&'a [u8]>,
    /// The archive comment's own password, or the header password where the
    /// comment is encrypted with it.
    archive_comment_password: Option<&'a [u8]>,
    header_key: Option<HeaderKey>,
    resources: &'a WriterResources,
    stream_above: Option<u64>,
    /// Stored members copied from a source have their CRC patched in.
    patches: bool,
    /// Where the signature went, which a recovery record protects from.
    archive_start: std::sync::OnceLock<u64>,
}

impl ArchiveWriter<'_> {
    /// Reads the archive so far back from the output and writes its recovery
    /// record after it.
    #[cfg(feature = "recovery")]
    fn write_recovery(&self, sink: &mut CancellableOutput<'_, '_>, percent: u64) -> Result<()> {
        let start = *self
            .archive_start
            .get()
            .expect("the head records where a protected archive starts");
        let output = sink
            .as_seekable()
            .expect("a protected archive is written to a readable output");
        let end = output.stream_position()?;
        let progress = output.progress;
        let readable = output
            .inner
            .readable()
            .expect("a protected archive is written to a readable output");
        readable.seek(SeekFrom::Start(start))?;
        let record = recovery::record(
            &mut Read::take(&mut *readable, end - start),
            end - start,
            percent,
            self.options.target,
            self.header_key.as_ref(),
            progress,
        )?;
        readable.seek(SeekFrom::Start(end))?;
        let output = sink.writer();
        output.write_all(&record.header)?;
        output.write_all(&record.data)?;
        Ok(())
    }
}

/// What a solid run carries from one member to the next.
struct SolidRun {
    encoder: Option<SolidEncoder>,
    /// Whether the run has a member for the next to continue.
    has_member: bool,
}

impl<'a> crate::legacy_write::Windowed<'a> for ArchiveWriter<'a> {
    type Member = Member<'a>;
    type Coded = EncodedMember<'a>;

    // A streamed member spreads its coding across the pool when nothing else
    // runs.
    const STREAMS_ALONE: bool = true;

    fn name(member: &'a Member<'a>) -> &'a [u8] {
        member.name
    }

    fn bytes(member: &'a Member<'a>) -> &'a MemberBytes<'a> {
        &member.bytes
    }

    fn is_copied(member: &'a Member<'a>) -> bool {
        member.copied.is_some()
    }

    fn admission(
        &self,
        member: &'a Member<'a>,
        _: bool,
        progress: &WorkTracker<'_>,
    ) -> Result<crate::legacy_write::Admission> {
        admission(
            member,
            self.options,
            &self.coding,
            self.stream_above,
            progress,
        )
        .map_err(|error| crate::write_stream::member_error(error, member.name, "preparing"))
    }

    fn code(
        &self,
        member: &'a Member<'a>,
        unpacked_size: u64,
        mut held: Option<MemoryPermit>,
        progress: &WorkTracker<'_>,
    ) -> Result<EncodedMember<'a>> {
        let prepare = || {
            // A member its samples say will not compress is stored the way
            // `--store` stores it, never loaded.
            let coding = if samples_say_store(member, self.options, &self.coding, progress)? {
                if let Some(permit) = &mut held {
                    permit.shrink_to(WRITE_WORKSPACE);
                }
                &MemberCoding::Stored
            } else {
                &self.coding
            };
            encode_measured(
                member,
                self.options,
                coding,
                &mut None,
                unpacked_size,
                self.patches,
                held,
                self.resources,
                progress,
            )
        };
        prepare()
            .map_err(|error| crate::write_stream::member_error(error, member.name, "preparing"))
    }
}

impl<'a> crate::legacy_write::LegacyWriter<'a> for ArchiveWriter<'a> {
    type Writing = DataKeys;
    type Chain = SolidRun;

    fn encrypts(&self, members: &'a [Member<'a>]) -> bool {
        self.explicit_header_password.is_some()
            || self.archive_comment_password.is_some()
            || members.iter().any(|member| member.password.is_some())
    }

    fn validate(
        &mut self,
        members: &'a [Member<'a>],
        output: &CancellableOutput<'_, '_>,
    ) -> Result<()> {
        let options = self.options;
        crate::write_stream::refuse_managed_memory(self.resources, options.target.family())?;
        // A solid member continues the dictionary of the one before it, which a
        // copied member's packed data never filled.
        if options.features.solid && members.iter().any(|member| member.copied.is_some()) {
            return Err(Error::InvalidArgument(
                "copied members cannot be written into a solid archive",
            ));
        }
        let has_file_comment = members.iter().any(|member| member.file_comment.is_some());
        if has_file_comment && options.features.header_encryption {
            return Err(Error::UnsupportedWriterOption {
                target: options.target,
                option: WriterOption::FileComment,
                because: Some("embedded legacy file comments with header encryption are incompatible with reference readers"),
            });
        }
        validate_plan(
            options,
            self.coding.shape(),
            self.archive_comment.is_some(),
            has_file_comment,
        )?;
        if let MemberCoding::Filtered(policy) = &self.coding {
            validate_rar29_filter_policy(policy, options.method)?;
        }
        let header_password =
            shared_header_password(options, self.explicit_header_password, members)?;
        // RAR encrypts the comment whenever headers are encrypted.
        self.archive_comment_password = self.archive_comment_password.or(header_password);
        self.header_key = header_password.map(HeaderKey::derive).transpose()?;
        self.coding = self.coding.at_level(options.compression_level).clone();
        self.stream_above = output.stream_above;
        self.patches = output.can_seek();
        Ok(())
    }

    fn unpacked_size(member: &'a Member<'a>) -> Result<u64> {
        member.unpacked_size()
    }

    fn fit(&mut self, members: &'a [Member<'a>], sizes: &[u64]) {
        if self.options.dictionary_size.is_some() {
            return;
        }
        let coded = sizes
            .iter()
            .zip(members)
            .filter(|(_, member)| member.copied.is_none())
            .map(|(&size, _)| size);
        let reach = crate::write_plan::dictionary_reach(coded, self.options.features.solid);
        self.options.dictionary_size = Some(fitted_dictionary_size(self.options.target, reach));
    }

    fn write_head(
        &self,
        data_keys: &mut DataKeys,
        sink: &mut CancellableOutput<'_, '_>,
        progress: &WorkTracker<'_>,
    ) -> Result<()> {
        let options = self.options;
        let header_key = self.header_key.as_ref();
        if options.recovery_percent.is_some() {
            if let Some(output) = sink.as_seekable() {
                let _ = self.archive_start.set(output.stream_position()?);
            }
        }
        let output = sink.writer();
        output.write_all(RAR15_SIGNATURE)?;
        let mut main_flags = 0;
        if options.features.solid {
            main_flags |= MHD_SOLID;
        }
        if header_key.is_some() {
            main_flags |= MHD_PASSWORD;
        }
        if self.archive_comment.is_some() && uses_old_style_archive_comment(options.target) {
            main_flags |= MHD_COMMENT;
        }
        if options.recovery_percent.is_some() {
            main_flags |= MHD_PROTECT;
        }
        let mut head = Vec::new();
        write_main_header(&mut head, main_flags);
        output.write_all(&head)?;
        let comment = encode_archive_comment(
            self.archive_comment,
            options,
            header_key,
            self.archive_comment_password,
            data_keys,
        )?;
        write_lead(
            output,
            options.target,
            &comment,
            header_key,
            progress.reporter(),
        )
    }

    fn chain(
        &self,
        members: &'a [Member<'a>],
        progress: &WorkTracker<'_>,
    ) -> Result<Option<SolidRun>> {
        if !self.options.features.solid {
            return Ok(None);
        }
        Ok(Some(SolidRun {
            encoder: Some(SolidEncoder::for_chain(
                members,
                self.options,
                &self.coding,
                self.stream_above,
                self.resources,
                progress,
            )?),
            has_member: false,
        }))
    }

    fn write_chained(
        &self,
        run: &mut SolidRun,
        data_keys: &mut DataKeys,
        sink: &mut CancellableOutput<'_, '_>,
        member: &'a Member<'a>,
        progress: &WorkTracker<'_>,
    ) -> Result<()> {
        let (options, coding) = (self.options, &self.coding);
        let streams = match self.stream_above {
            Some(above) => streams_member(member, options, coding, above).map_err(|error| {
                crate::write_stream::member_error(error, member.name, "preparing")
            })?,
            None => false,
        };
        if streams {
            let method = stream_to_sink(
                sink,
                member,
                options,
                coding,
                self.header_key.as_ref(),
                data_keys,
                Some(SolidLink {
                    encoder: &mut run.encoder,
                    continues: run.has_member,
                }),
                self.resources,
                None,
                progress,
            )
            .map_err(|error| crate::write_stream::member_error(error, member.name, "writing"))?;
            // A streamed member is never empty, so only storing it ends the run.
            run.has_member = method != 0x30;
            return Ok(());
        }
        let encoded = encode_member(
            member,
            options,
            coding,
            &mut run.encoder,
            self.patches,
            self.resources,
            progress,
        )
        .map_err(|error| crate::write_stream::member_error(error, member.name, "preparing"))?;
        // A directory header carries no data but still sits in the chain.
        // 7-Zip restarts its decoder at any header without FHD_SOLID,
        // directories included, so one inside a run must say the run goes
        // on; UnRAR passes over directory headers either way.
        let solid_continuation = (encoded.method != 0x30 || member.is_directory) && run.has_member;
        run.has_member = solid_chain_runs_on(
            run.has_member,
            member.is_directory,
            encoded.method,
            encoded.unpacked_size,
            matches!(&encoded.payload, MemberPayload::Packed(data) if !data.is_empty()),
        );
        write_member(
            sink,
            member,
            encoded,
            options,
            solid_continuation,
            self.header_key.as_ref(),
            data_keys,
            progress,
            self.resources,
        )
        .map_err(|error| crate::write_stream::member_error(error, member.name, "writing"))
    }

    fn write_end(&self, _: &mut DataKeys, sink: &mut CancellableOutput<'_, '_>) -> Result<()> {
        #[cfg(feature = "recovery")]
        if let Some(percent) = self.options.recovery_percent {
            self.write_recovery(sink, percent)?;
        }
        let output = sink.writer();
        if let Some(key) = &self.header_key {
            write_encrypted_end_block(output, &end_block(ENDARC_FLAGS), key)?;
        } else if writes_end_block(self.options.target) {
            output.write_all(&end_block(ENDARC_FLAGS))?;
        }
        Ok(())
    }

    fn write(
        &self,
        data_keys: &mut DataKeys,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Member<'a>,
        coded: EncodedMember<'a>,
        progress: &WorkTracker<'_>,
    ) -> Result<()> {
        write_member(
            output,
            member,
            coded,
            self.options,
            false,
            self.header_key.as_ref(),
            data_keys,
            progress,
            self.resources,
        )
        .map_err(|error| crate::write_stream::member_error(error, member.name, "writing"))
    }

    fn write_copied(
        &self,
        _: &mut DataKeys,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Member<'a>,
        progress: &WorkTracker<'_>,
    ) -> Result<()> {
        write_copied_member(
            output,
            member,
            self.options,
            self.header_key.as_ref(),
            progress,
            self.resources,
        )
        .map_err(|error| crate::write_stream::member_error(error, member.name, "writing"))
    }

    fn stream(
        &self,
        data_keys: &mut DataKeys,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Member<'a>,
        permit: Option<MemoryPermit>,
        progress: &WorkTracker<'_>,
    ) -> Result<()> {
        stream_to_sink(
            output,
            member,
            self.options,
            &self.coding,
            self.header_key.as_ref(),
            data_keys,
            None,
            self.resources,
            permit,
            progress,
        )
        .map(|_| ())
        .map_err(|error| crate::write_stream::member_error(error, member.name, "writing"))
    }
}

/// Measures a member about to join a window, says whether it streams, and
/// what it is charged.
fn admission(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    stream_above: Option<u64>,
    progress: &WorkTracker<'_>,
) -> Result<crate::legacy_write::Admission> {
    let streams = match stream_above {
        _ if member.copied.is_some() => false,
        Some(above) => streams_member(member, options, coding, above)?,
        None => false,
    };
    if streams {
        let unpacked_size = member.unpacked_size()?;
        let ppmd = ppmd_held(member, options, coding, unpacked_size, None)?;
        return Ok(crate::legacy_write::Admission {
            unpacked_size,
            streams,
            charge: Some(streamed_workspace(options, coding, ppmd)),
        });
    }
    let unpacked_size = measure_member(member, options, progress)?;
    let charge = if member.copied.is_some() {
        Some(WRITE_WORKSPACE)
    } else {
        member_charge(member, options, coding, unpacked_size, None)?
    };
    Ok(crate::legacy_write::Admission {
        unpacked_size,
        streams,
        charge,
    })
}

/// Encodes one member, choosing an engine and a filter independently.
///
/// The two are separate questions: which engine compresses this content best,
/// and which transform makes it easier to compress.
#[allow(clippy::too_many_arguments)]
fn encode_rar29_policy_filtered_payload(
    data: &[u8],
    policy: &FilterPolicy,
    method: Rar29Method,
    options: Rar29EncodeOptions,
    lz_method: u8,
    ppmd_trial: bool,
    progress: Option<&WorkTracker<'_>>,
    resources: Option<&WriterResources>,
) -> Result<EncodedPayload> {
    // An empty member is stored whatever was asked for. A filter over it is a
    // 0..0 range, which the codec refuses.
    if lz_method == 0x30 || data.is_empty() {
        return Ok(EncodedPayload::stored());
    }
    // The method byte carries the level that was asked for, not which engine
    // answered. RAR 2.9 signals PPMd inside the stream (our own decoder takes
    // no method byte at all), and WinRAR 3.00 stamps 0x34 on the PPMd archive
    // it writes at -m4.
    let ppmd = |filter: Option<&FilterSpec>| -> Result<EncodedPayload> {
        Ok(EncodedPayload {
            data: encode_rar29_ppmd_member(
                data,
                filter,
                options.max_match_distance,
                ppmd_models_for_level(lz_method.saturating_sub(0x30)),
                progress,
            )?,
            method: lz_method,
        })
    };
    match (method, policy) {
        (Rar29Method::Ppmd, FilterPolicy::None) => ppmd(None),
        (Rar29Method::Ppmd, FilterPolicy::Explicit(filter)) => ppmd(Some(filter)),
        // Filtered writes are rejected before encoding; plain compressed writes
        // use FilterPolicy::None when PPMd is forced.
        (Rar29Method::Ppmd, FilterPolicy::Auto) => unreachable!(),
        (Rar29Method::Lz, FilterPolicy::None) => {
            encode_rar29_lz_member(data, options, lz_method, progress)
        }
        (Rar29Method::Lz, FilterPolicy::Auto) => encode_rar29_auto_filtered_member_with_progress(
            data, options, lz_method, false, progress, resources,
        ),
        (Rar29Method::Lz, FilterPolicy::Explicit(filter)) => Ok(EncodedPayload {
            data: with_codec_progress(progress, |report| {
                Unpack29Encoder::with_options(options).encode_member_with_filters_and_progress(
                    data,
                    0,
                    std::slice::from_ref(filter),
                    Some(report),
                )
            })?,
            method: lz_method,
        }),
        (Rar29Method::Auto, FilterPolicy::Auto) => encode_rar29_auto_filtered_member_with_progress(
            data, options, lz_method, ppmd_trial, progress, resources,
        ),
        (Rar29Method::Auto, policy) => {
            let mut best = match policy {
                FilterPolicy::Explicit(filter) => EncodedPayload {
                    data: with_codec_progress(progress, |report| {
                        Unpack29Encoder::with_options(options)
                            .encode_member_with_filters_and_progress(
                                data,
                                0,
                                std::slice::from_ref(filter),
                                Some(report),
                            )
                    })?,
                    method: lz_method,
                },
                _ => encode_rar29_lz_member(data, options, lz_method, progress)?,
            };
            // Gated on the content, so a binary member never pays for a PPMd
            // encode it was always going to lose.
            if ppmd_trial && is_text_ppmd_candidate(data) {
                let candidate = ppmd(None)?;
                if candidate.packed_len(data.len()) < best.packed_len(data.len()) {
                    best = candidate;
                }
            }
            Ok(best)
        }
    }
}

/// Codes a member as PPMd with escapes under each model in `sizes`, and keeps
/// the smallest, earlier on a tie.
///
/// Only the first model's pass moves the progress bar; the others poll for
/// cancellation, so the bar counts the member once.
fn encode_rar29_ppmd_member(
    data: &[u8],
    filter: Option<&FilterSpec>,
    max_match_distance: usize,
    sizes: &[PpmdModelSize],
    progress: Option<&WorkTracker<'_>>,
) -> Result<Vec<u8>> {
    let mut best: Option<Vec<u8>> = None;
    for (index, &size) in sizes.iter().enumerate() {
        let encode = |report: &mut dyn FnMut(usize) -> bool| {
            crate::codec::rar29::unpack29_encode_ppmd_with_progress(
                data,
                true,
                filter.cloned(),
                max_match_distance,
                size,
                report,
            )
        };
        let packed = if index == 0 {
            with_codec_progress(progress, encode)?
        } else {
            encode(&mut |_| progress.is_none_or(|work| !work.is_cancelled()))
                .map_err(map_codec_cancel)?
        };
        if best.as_ref().is_none_or(|best| packed.len() < best.len()) {
            best = Some(packed);
        }
    }
    best.ok_or(Error::WriterFailure("no PPMd model to code with"))
}

/// Whether this level is willing to encode the member twice to choose an engine.
///
/// Takes the resolved level, so an absent level and `--level 3` agree.
///
/// Levels 1 and 2 ask for speed and skip it. Level 3 is the default, and the
/// trial pays for its second encode on text. WinRAR turns PPMd on one level
/// later, at m4.
fn ppmd_trial_pays(level: u8) -> bool {
    level >= 3
}

fn validate_rar29_filter_policy(policy: &FilterPolicy, method: Rar29Method) -> Result<()> {
    // Searching for a filter means measuring candidates against each other,
    // and the search only knows how to measure them through LZ.
    if matches!(policy, FilterPolicy::Auto) && method == Rar29Method::Ppmd {
        return Err(Error::InvalidArgument(
            "RAR 2.9 cannot search for a filter while PPMd is forced",
        ));
    }
    let filter = match policy {
        FilterPolicy::Explicit(filter) => filter,
        FilterPolicy::None | FilterPolicy::Auto => return Ok(()),
    };
    match filter.kind {
        FilterKind::Delta { channels } => {
            if channels == 0 || channels > 32 {
                return Err(Error::InvalidArgument(
                    "RAR 2.9 DELTA filter channel count is invalid",
                ));
            }
        }
        FilterKind::Audio { channels } => {
            if channels == 0 || channels > 32 {
                return Err(Error::InvalidArgument(
                    "RAR 2.9 AUDIO filter channel count is invalid",
                ));
            }
        }
        FilterKind::Rgb { width, pos_r } => {
            if width == 0 || !width.is_multiple_of(3) || pos_r > 2 {
                return Err(Error::InvalidArgument(
                    "RAR 2.9 RGB filter parameters are invalid",
                ));
            }
        }
        FilterKind::E8 | FilterKind::E8E9 | FilterKind::Itanium => {}
        // Refused here rather than in the codec, so nothing is compressed
        // before the caller is told the filter cannot be written.
        FilterKind::Arm => {
            return Err(Error::UnsupportedFeature {
                version: ArchiveVersion::Rar29,
                feature: "ARM filter",
            })
        }
    }
    Ok(())
}

fn encode_rar29_lz_member(
    data: &[u8],
    options: Rar29EncodeOptions,
    method: u8,
    progress: Option<&WorkTracker<'_>>,
) -> Result<EncodedPayload> {
    let compressed = with_codec_progress(progress, |report| {
        unpack29_encode_with_options_and_progress(data, options, report)
    })?;
    if compressed.len() >= data.len() {
        return Ok(EncodedPayload::stored());
    }
    Ok(EncodedPayload {
        data: compressed,
        method,
    })
}

#[cfg(test)]
fn encode_rar29_filtered_member(
    data: &[u8],
    filter: FilterSpec,
    options: Rar29EncodeOptions,
) -> Result<Vec<u8>> {
    Unpack29Encoder::with_options(options)
        .encode_member_with_filter(data, filter)
        .map_err(Error::from)
}

#[cfg(test)]
fn encode_rar29_filtered_members(
    data: &[u8],
    filters: &[FilterSpec],
    options: Rar29EncodeOptions,
) -> Result<Vec<u8>> {
    Unpack29Encoder::with_options(options)
        .encode_member_with_filters(data, filters)
        .map_err(Error::from)
}

/// How the RAR 2.9 family measures a filter candidate, for the shared search.
#[derive(Clone, Copy)]
struct Rar29Search<'a> {
    /// Where the data searched starts in its member. The x86 filters convert
    /// a call by its position in the file, so a streamed segment has to be
    /// measured at its own: from 0, every call in a later segment looks
    /// convertible and every call back into the file's start looks not.
    file_offset: usize,
    /// Whether every finalist is encoded in full rather than ranked by a
    /// trial, which only level 5 pays for.
    exhaustive: bool,
    effort: SearchEffort,
    /// What comes back from afar in the data around the piece searched, and
    /// which piece that is. `None` where every candidate is coded in full
    /// after what it can reach.
    repeats: Option<(&'a FarRepeats<'a>, usize)>,
}

impl<'a> Rar29Search<'a> {
    /// The search over a whole member.
    const MEMBER: Self = Self {
        file_offset: 0,
        exhaustive: false,
        effort: SearchEffort::Full,
        repeats: None,
    };

    /// The search over `data` starting `file_offset` bytes into its member, for
    /// a member written at `options` and `effort`.
    fn at(file_offset: usize, options: Rar29EncodeOptions, effort: SearchEffort) -> Self {
        // Level 5 is the only level with more than one shortest-path pass.
        Self {
            file_offset,
            exhaustive: options.optimal_parse_passes > 1,
            effort,
            repeats: None,
        }
    }

    fn with_repeats(self, repeats: &'a FarRepeats<'a>, piece: usize) -> Self {
        Self {
            repeats: Some((repeats, piece)),
            ..self
        }
    }

    /// Whether delta would let the piece `data` match what it repeats, or what
    /// repeats it, in a way that this search can't measure.
    fn misses_repeats(&self, data: &[u8], channels: usize) -> bool {
        let compares_whole = self.exhaustive || data.len() <= crate::filter_search::TRIAL_SPAN;
        self.repeats
            .is_some_and(|(repeats, piece)| repeats.matter(piece, channels, !compares_whole))
    }

    fn sample_options(&self, data: &[u8], options: Rar29EncodeOptions) -> Rar29EncodeOptions {
        self.effort.sample_options(data.len(), options)
    }
}

/// How much of the filter search a level pays for.
///
/// Levels 1 and 2 are there to be fast, and the full search is most of level
/// 1's time.
///
/// A piece that looks random is not searched at all. Of the screened kinds,
/// which have no detector and cost a sample encode each per 4 MiB piece, the
/// reduced searches keep delta and the audio a statistic has picked out, and
/// leave out RGB and Itanium. Trusting the scanner costs on large binaries,
/// so level 2 still screens its regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchEffort {
    /// Levels 3 to 5, and an absent level.
    Full,
    /// Level 2.
    Reduced,
    /// Level 1: the reduced search, with the x86 scanner's regions taken as found.
    Least,
}

impl SearchEffort {
    fn for_method(lz_method: u8) -> Self {
        match lz_method.saturating_sub(0x30) {
            1 => Self::Least,
            2 => Self::Reduced,
            _ => Self::Full,
        }
    }

    fn for_options(options: WriterOptions) -> Self {
        Self::for_method(compression_method_for_level(options))
    }

    /// The options a search at this effort encodes `len` bytes at.
    ///
    /// The reduced searches price a sample within what it holds. A sample is
    /// encoded on its own, so no match reaches past it, but a finder sized for
    /// the member's dictionary clears a head per four bytes of that for every
    /// sample: 4 MiB for each of the hundreds a tar of executables screens.
    fn sample_options(self, len: usize, options: Rar29EncodeOptions) -> Rar29EncodeOptions {
        if self == Self::Full {
            return options;
        }
        let within = options.max_match_distance.min(len.max(1));
        options.with_max_match_distance(within)
    }

    /// Whether the search skips `data` outright: a reduced search does not
    /// look for filters in bytes that look random, which none of them shrink.
    ///
    /// Bytes can look random and not be. Noisy samples and pixels spread
    /// across every byte value, but their differences at the sample or pixel
    /// width do not, and that is what a delta filter codes. So bytes are only
    /// taken as random when their differences are too.
    fn skips(self, data: &[u8]) -> bool {
        self != Self::Full
            && crate::codec::rar29::order0_entropy(data) > REDUCED_SEARCH_RANDOM_ABOVE_BITS
            && differences_look_random(data)
    }
}

/// Above this much order-0 entropy, in bits a byte, a reduced search skips
/// a piece; the near matches and the skipped literal runs judge blocks by the
/// same line.
const REDUCED_SEARCH_RANDOM_ABOVE_BITS: f64 = 7.5;

/// Whether the differences between bytes at every stride a reduced search
/// tries a delta filter at, one to four, look as random as the bytes,
/// judged on spread-out samples by the same line.
///
/// Compressed data differences to as much entropy as it has itself, close to
/// eight bits, and so do PNG images, whose pixels are compressed. Sampled
/// sound and raw pixels can reach seven and a half bits a byte as they are,
/// but at their sample or pixel width they difference to far less.
fn differences_look_random(data: &[u8]) -> bool {
    const WINDOWS: usize = 16;
    const WINDOW: usize = 256;
    let segment = data.len() / WINDOWS;
    let mut counts = [[0u32; 256]; 4];
    let mut count = |window: &[u8]| {
        for (index, &byte) in window.iter().enumerate() {
            for (stride, counts) in (1..=index.min(4)).zip(&mut counts) {
                counts[usize::from(byte.wrapping_sub(window[index - stride]))] += 1;
            }
        }
    };
    if segment < WINDOW {
        count(data);
    } else {
        for index in 0..WINDOWS {
            let start = index * segment + (segment - WINDOW) / 2;
            count(&data[start..start + WINDOW]);
        }
    }
    counts
        .iter()
        .all(|counts| counts_entropy(counts) > REDUCED_SEARCH_RANDOM_ABOVE_BITS)
}

impl crate::filter_search::OwnedSearch for Rar29Search<'_> {
    type Options = Rar29EncodeOptions;

    fn allowance(&self) -> &Allowance {
        crate::filter_search::unlimited()
    }

    fn screened_kinds(&self, data: &[u8]) -> Result<Buffer<FilterKind>> {
        let reduced = self.effort != SearchEffort::Full;
        let mut kinds = Vec::new();
        if !reduced {
            kinds.push(FilterKind::Itanium);
        }
        for channels in 1..=4 {
            kinds.push(FilterKind::Delta { channels });
            // Cheap to ask, and it keeps the screened set from doubling.
            if is_audio_filter_candidate(data, channels)
                || (audio_filter_beats_delta(data, channels)
                    && !self.misses_repeats(data, channels))
            {
                kinds.push(FilterKind::Audio { channels });
            }
        }
        if !reduced {
            kinds.extend(
                AUTO_RGB_WIDTHS
                    .into_iter()
                    .filter(|&width| data.len() >= width)
                    .map(|width| FilterKind::Rgb { width, pos_r: 0 }),
            );
        }
        Ok(Buffer::from_vec(kinds))
    }

    /// The VM filter splits a range into blocks it can address, and a delta
    /// block holds whole records, so the channel count is bounded by the block
    /// rather than by a field width the way RAR 5's is.
    fn settings(&self) -> crate::filter_search::SearchSettings {
        crate::filter_search::SearchSettings {
            detects_x86: true,
            table_scan_window: RAR29_TABLE_SCAN_WINDOW,
            x86_region_sample_span: RAR29_X86_REGION_SAMPLE_SPAN,
            exhaustive: self.exhaustive,
            trusts_x86_scanner: self.effort == SearchEffort::Least,
            ..crate::filter_search::SearchSettings::new(
                crate::codec::rar29::MAX_VM_DELTA_FILTER_BLOCK_SIZE,
            )
        }
    }

    /// Unlike RAR 5, a greedy parse here really is cheaper, and it ranks
    /// candidates the same way, so the screens and the trial run reduced and
    /// only the winner pays full price.
    fn screen_options(&self, options: Rar29EncodeOptions) -> Rar29EncodeOptions {
        let mut ranking = Rar29EncodeOptions::new(options.max_match_candidates.min(8))
            .with_lazy_matching(false)
            .with_max_match_distance(options.max_match_distance);
        if let Some(block_size) = options.block_size {
            ranking = ranking.with_block_size(block_size);
        }
        ranking
    }

    fn filtered_bytes(&self, data: &[u8], filters: &[FilterSpec]) -> Result<Buffer<u8>> {
        crate::codec::rar29::filtered_members(data, self.file_offset, filters)
            .map(|filtered| Buffer::from_vec(filtered.data))
            .map_err(Error::from)
    }

    fn filtered_window(
        &self,
        data: &[u8],
        offset: usize,
        filters: &[FilterSpec],
    ) -> Result<Buffer<u8>> {
        crate::codec::rar29::filtered_members(data, self.file_offset + offset, filters)
            .map(|filtered| Buffer::from_vec(filtered.data))
            .map_err(Error::from)
    }

    fn encode_plain(
        &self,
        data: &[u8],
        options: Rar29EncodeOptions,
        progress: Option<&mut dyn FnMut(usize) -> bool>,
    ) -> Result<Buffer<u8>> {
        let options = self.sample_options(data, options);
        match progress {
            Some(progress) => unpack29_encode_with_options_and_progress(data, options, progress)
                .map_err(map_codec_cancel),
            None => unpack29_encode_with_options(data, options).map_err(Error::from),
        }
        .map(Buffer::from_vec)
    }

    fn encode_filtered(
        &self,
        data: &[u8],
        filters: &[FilterSpec],
        options: Rar29EncodeOptions,
        progress: Option<&mut dyn FnMut(usize) -> bool>,
    ) -> Result<Buffer<u8>> {
        let options = self.sample_options(data, options);
        Unpack29Encoder::with_options(options)
            .encode_member_with_filters_and_progress(data, self.file_offset, filters, progress)
            .map(Buffer::from_vec)
            .map_err(map_codec_cancel)
    }
}

/// The filters for `data`, which starts `file_offset` bytes into its member,
/// searched [`RAR29_FILTER_SEARCH_BYTES`] at a time and ranged over `data`.
///
/// Each piece is measured on its own, filtered where it lies in the member,
/// and only the choice is kept: the caller codes the member once under all of
/// them. The search measures with the lazy parse, as every RAR 2.9 search does.
/// A piece that reads as text is not searched, as a whole member is not.
///
/// The pieces are searched [`PIECE_SEARCHES_AT_ONCE`] at a time where there are
/// threads for it, and each piece's search runs its independent encodes side
/// by side in what `room` grants: asked for the bytes of one more encode at a
/// time (see [`rar29_side_encode_workspace`]), and `None` keeps it to one.
/// The encodes beside the searches are no more than the threads the searches
/// at once leave, so a caller that charges each search at once its first
/// encode is never asked for room for more encodes than there are threads.
/// Which filters come back does not depend on how many ran at once, so the
/// archive is the same at any thread count.
fn rar29_piece_filters<R: Send>(
    data: &[u8],
    file_offset: usize,
    options: Rar29EncodeOptions,
    effort: SearchEffort,
    piece: usize,
    cancelled: &(dyn Fn() -> bool + Sync),
    room: &(dyn Fn(u64) -> Option<R> + Sync),
) -> Result<Vec<FilterSpec>> {
    let search_options = options.with_optimal_parse_passes(0);
    let piece = piece.max(1);
    let at_once = if crate::parallel::may_nest() {
        rar29_piece_searches_at_once()
    } else {
        1
    };
    let starts: Vec<usize> = (0..data.len()).step_by(piece).collect();
    // Each search on its own asks for an encode beside its own per thread.
    // The searches share what is left once each has one.
    let beside = crate::parallel::threads().saturating_sub(at_once.min(starts.len()));
    let repeats = FarRepeats::new(data, piece, options.max_match_distance);
    let running = std::sync::atomic::AtomicUsize::new(0);
    let admit = |len: usize| {
        let (slot, taken) = EncodeSlot::enter(&running);
        if taken > beside {
            return None;
        }
        let room = room(rar29_side_encode_workspace(len, search_options, effort))?;
        Some((room, slot))
    };
    let search = |start: usize| -> Result<Vec<FilterSpec>> {
        let end = (start + piece).min(data.len());
        let bytes = &data[start..end];
        if !crate::filter_search::search_applies_throughout(bytes) || effort.skips(bytes) {
            return Ok(Vec::new());
        }
        let found = crate::filter_search::choose_filter_specs(
            &Rar29Search::at(file_offset + start, options, effort)
                .with_repeats(&repeats, start / piece),
            bytes,
            search_options,
            Some(&|_| !cancelled()),
            &admit,
        )?;
        Ok(found
            .into_iter()
            .map(|spec| {
                let range = spec
                    .range
                    .map_or(start..end, |range| start + range.start..start + range.end);
                FilterSpec::range(spec.kind, range)
            })
            .collect())
    };
    let mut specs = Vec::new();
    for wave in starts.chunks(at_once) {
        let (found, failure) = crate::parallel::map_prefix(wave.to_vec(), search);
        if let Some(error) = failure {
            return Err(error);
        }
        specs.extend(found.into_iter().flatten());
    }
    Ok(specs)
}

/// One of the encodes [`rar29_piece_filters`] runs beside its searches,
/// counted until it is dropped.
struct EncodeSlot<'a>(&'a std::sync::atomic::AtomicUsize);

impl<'a> EncodeSlot<'a> {
    /// The slot, and how many are taken counting it.
    fn enter(count: &'a std::sync::atomic::AtomicUsize) -> (Self, usize) {
        let taken = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        (Self(count), taken)
    }
}

impl Drop for EncodeSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// What one encode of up to `len` bytes holds in a filter search measuring at
/// `options`, whether at those settings or the reduced ones its screens use,
/// beside the best encode so far.
fn rar29_search_encode_workspace(len: usize, options: Rar29EncodeOptions) -> u64 {
    use crate::filter_search::OwnedSearch;
    let screen = Rar29Search::MEMBER.screen_options(options);
    crate::codec::rar29::member_encode_workspace(len, options)
        .max(crate::codec::rar29::member_encode_workspace(len, screen))
}

/// [`rar29_search_encode_workspace`] for an encode a search at `effort` runs
/// beside the one that keeps the best so far, with the finder that effort
/// sizes for `len` bytes.
fn rar29_side_encode_workspace(
    len: usize,
    options: Rar29EncodeOptions,
    effort: SearchEffort,
) -> u64 {
    use crate::filter_search::OwnedSearch;
    let options = effort.sample_options(len, options);
    let screen = Rar29Search::MEMBER.screen_options(options);
    crate::codec::rar29::side_encode_workspace(len, options)
        .max(crate::codec::rar29::side_encode_workspace(len, screen))
}

/// How many pieces of one member [`rar29_piece_filters`] searches at once,
/// at most, when there are threads for them.
///
/// Each extra search adds to the peak memory its thread freed and the
/// allocator kept. Two at a time beats rar 3.93 for the least of that.
const PIECE_SEARCHES_AT_ONCE: usize = 2;

#[cfg(test)]
fn encode_rar29_auto_filtered_member(
    data: &[u8],
    options: Rar29EncodeOptions,
    lz_method: u8,
    include_ppmd: bool,
) -> Result<EncodedPayload> {
    encode_rar29_auto_filtered_member_with_progress(
        data,
        options,
        lz_method,
        include_ppmd,
        None,
        None,
    )
}

fn encode_rar29_auto_filtered_member_with_progress(
    data: &[u8],
    options: Rar29EncodeOptions,
    lz_method: u8,
    include_ppmd: bool,
    progress: Option<&WorkTracker<'_>>,
    resources: Option<&WriterResources>,
) -> Result<EncodedPayload> {
    // The search measures the unfiltered member as one of its own candidates
    // and returns the winner's bytes, so encoding the member plainly here as
    // well would be a second full pass over every binary member. Text goes
    // nowhere near the search, so it still needs one.
    let text = text_score(data);
    if include_ppmd && text.reads_as_text() {
        return encode_rar29_text_member(data, options, lz_method, progress);
    }
    let effort = SearchEffort::for_method(lz_method);
    let searching = !text.declines_filter_search()
        && crate::filter_search::search_applies_throughout(data)
        && !effort.skips(data);
    let best = EncodedPayload {
        data: if searching && data.len() > RAR29_FILTER_SEARCH_BYTES {
            // Too long to search whole: searched a piece at a time, then coded
            // once under every piece's filters, at the member's own settings.
            let filters = rar29_piece_filters(
                data,
                0,
                options,
                effort,
                RAR29_FILTER_SEARCH_BYTES,
                &|| progress.is_some_and(WorkTracker::is_cancelled),
                &|bytes| resources.and_then(|resources| resources.try_acquire(bytes)),
            )?;
            with_codec_progress(progress, |report| {
                if filters.is_empty() {
                    unpack29_encode_with_options_and_progress(data, options, report)
                } else {
                    Unpack29Encoder::with_options(options).encode_member_with_filters_and_progress(
                        data,
                        0,
                        &filters,
                        Some(report),
                    )
                }
            })?
        } else if searching {
            // Every finalist is a full encode, so at the levels with a
            // shortest-path parse they are measured by the lazy parse that
            // seeds it, and only the winner is parsed the slow way. Which
            // filter suits the member does not depend on how hard the parse
            // tries, and the lazy encode stays in hand in case it codes smaller.
            let lazy = options.with_optimal_parse_passes(0);
            let repeats = FarRepeats::new(data, data.len(), options.max_match_distance);
            // The member's own charge holds one of the search's encodes.
            // Each one run beside it is charged its own, and only while it runs.
            let (filters, measured) = crate::filter_search::choose_filter_side_by_side(
                &Rar29Search::at(0, options, effort).with_repeats(&repeats, 0),
                data,
                lazy,
                Some(&|walked| {
                    if walked == 0 {
                        !progress.is_some_and(WorkTracker::is_cancelled)
                    } else {
                        progress.is_none_or(|work| work.advance(walked as u64))
                    }
                }),
                &|len| {
                    resources.and_then(|resources| {
                        resources.try_acquire(rar29_side_encode_workspace(len, lazy, effort))
                    })
                },
            )?;
            if options.optimal_parse_passes == 0 {
                measured
            } else {
                use crate::filter_search::OwnedSearch;
                let mut poll = |_| !progress.is_some_and(WorkTracker::is_cancelled);
                let parsed = if filters.is_empty() {
                    Rar29Search::MEMBER.encode_plain(data, options, Some(&mut poll))?
                } else {
                    Rar29Search::MEMBER.encode_filtered(data, &filters, options, Some(&mut poll))?
                }
                .into_vec();
                if parsed.len() < measured.len() {
                    parsed
                } else {
                    measured
                }
            }
        } else {
            with_codec_progress(progress, |report| {
                unpack29_encode_with_options_and_progress(data, options, report)
            })?
        },
        method: lz_method,
    };
    if best.data.len() >= data.len() {
        return Ok(EncodedPayload::stored());
    }
    Ok(best)
}

/// Codes text as LZ and PPMd, the PPMd under each model the level tries; the
/// smallest wins. See [`text_trial`] for which candidates are screened out.
fn encode_rar29_text_member(
    data: &[u8],
    options: Rar29EncodeOptions,
    lz_method: u8,
    progress: Option<&WorkTracker<'_>>,
) -> Result<EncodedPayload> {
    // Encode the whole member with both engines, LZ at least by the screen's
    // parse, and keep the smaller. Neither size nor a sample predicts the
    // winner: a sample narrower than the repeat distance cannot see the
    // repetition, and on a small sample archive overhead dominates. PPMd costs
    // about three times LZ on the same bytes; `ppmd_trial_pays` decides which
    // levels pay for both.
    let models = ppmd_models_for_level(lz_method.saturating_sub(0x30));
    // PPMd wins almost every text member, so the LZ side of the trial is the
    // lazy parse.
    let options = options.with_optimal_parse_passes(0);
    let exhaustive = text_trial_exhaustive(lz_method.saturating_sub(0x30));
    let (_, best) = text_trial(data, options, models, exhaustive, &|encode| {
        with_codec_progress(progress, |report| encode(report))
    })?;
    if best.len() >= data.len() {
        return Ok(EncodedPayload::stored());
    }
    Ok(EncodedPayload {
        data: best,
        method: lz_method,
    })
}

/// One way to run a trial's encode, which decides what its progress reports do.
type TrialRun<'a> = dyn Fn(
        &mut dyn FnMut(&mut dyn FnMut(usize) -> bool) -> crate::codec::Result<Vec<u8>>,
    ) -> Result<Vec<u8>>
    + Sync
    + 'a;

/// How long a text member can be and still have plain PPMd, with no escapes,
/// tried beside PPMd with them.
///
/// The escape tokens price themselves against costs measured off the stream
/// they are shaping, so a member where every escape loses can still ratify a
/// few before the measurements catch up, and a pure-literal stream is the
/// direct check. What that costs is a few escapes, not a share of the member.
/// Past this length it is a whole second PPMd encode for nothing.
const PPMD_LITERAL_TRIAL_BYTES: usize = 256 * 1024;

/// Whether this level's text trial codes every candidate in full rather than
/// screening some of them out. Level 5 spends whatever it takes.
fn text_trial_exhaustive(level: u8) -> bool {
    level >= 5
}

/// Codes text as PPMd with escapes, and plain PPMd where it can still win,
/// under each model size in turn, and as LZ; the smallest wins, LZ first on a
/// tie, then the earlier model.
///
/// LZ is first screened by the reduced parse the filter search ranks with,
/// which costs about a fifth of the lazy one, and only coded in full where that
/// screen comes within a fifth of the best PPMd. A member that repeats beyond
/// what PPMd's escapes reach, which is where LZ wins, wins under the screen as
/// well.
///
/// An exhaustive trial skips both screens and codes every candidate.
///
/// A PPMd engine names the model it won under, so a caller that codes the
/// member again from it starts the same one.
fn text_trial(
    data: &[u8],
    options: Rar29EncodeOptions,
    models: &[PpmdModelSize],
    exhaustive: bool,
    run: &TrialRun<'_>,
) -> Result<(StreamedEngine, Vec<u8>)> {
    let ppmd = |size: PpmdModelSize, escapes: Option<usize>| {
        run(&mut |report| {
            crate::codec::rar29::unpack29_encode_ppmd_with_progress(
                data,
                escapes.is_some(),
                None,
                escapes.unwrap_or(0),
                size,
                report,
            )
        })
    };
    let literals = exhaustive || data.len() <= PPMD_LITERAL_TRIAL_BYTES;
    let models_of = |size: PpmdModelSize| -> (Result<Vec<u8>>, Option<Result<Vec<u8>>>) {
        if literals {
            let (escaped, literals) = crate::parallel::join(
                || ppmd(size, Some(options.max_match_distance)),
                || ppmd(size, None),
            );
            (escaped, Some(literals))
        } else {
            (ppmd(size, Some(options.max_match_distance)), None)
        }
    };
    let lz = |options: Rar29EncodeOptions| {
        run(&mut |report| unpack29_encode_with_options_and_progress(data, options, report))
    };
    let screen = if exhaustive {
        options
    } else {
        use crate::filter_search::OwnedSearch;
        Rar29Search::MEMBER.screen_options(options)
    };
    let (&first, larger) = models
        .split_first()
        .expect("every level that trials PPMd names a model");
    let (screened, first_models) = crate::parallel::join(|| lz(screen), || models_of(first));
    let screened = screened?;
    let mut best: Option<(StreamedEngine, Vec<u8>)> = None;
    let mut consider = |size: PpmdModelSize,
                        (escaped, literals): (Result<Vec<u8>>, Option<Result<Vec<u8>>>)|
     -> Result<()> {
        let escapes = Some(options.max_match_distance);
        for (escapes, candidate) in [(escapes, Some(escaped)), (None, literals)] {
            let Some(candidate) = candidate.transpose()? else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(_, best)| candidate.len() < best.len())
            {
                best = Some((StreamedEngine::Ppmd { escapes, size }, candidate));
            }
        }
        Ok(())
    };
    consider(first, first_models)?;
    // One model at a time, so the trial holds two of them rather than all.
    for &size in larger {
        consider(size, models_of(size))?;
    }
    let (engine, ppmd) = best.expect("the first model was coded");
    let lz = if exhaustive {
        screened
    } else if screened.len().saturating_mul(5) < ppmd.len().saturating_mul(6) {
        drop(screened);
        lz(options)?
    } else {
        return Ok((engine, ppmd));
    };
    Ok(if lz.len() <= ppmd.len() {
        (
            StreamedEngine::Lz {
                filter_search: false,
            },
            lz,
        )
    } else {
        (engine, ppmd)
    })
}

/// The bytes of the largest PPMd model the writer's level tries.
fn largest_ppmd_model(options: WriterOptions) -> u64 {
    ppmd_models_for_options(options)
        .iter()
        .map(|size| size.bytes())
        .max()
        .unwrap_or(crate::codec::rar29::PPMD_MODEL_BYTES)
}

/// The PPMd models the writer's level tries, smallest first.
fn ppmd_models_for_options(options: WriterOptions) -> &'static [PpmdModelSize] {
    ppmd_models_for_level(compression_method_for_level(options).saturating_sub(0x30))
}

/// The PPMd models a level tries on text, smallest first.
///
/// Each level tries everything the level below does and one model more, so a
/// higher level can only find a smaller stream. Order 8 in 25 MB is what rar
/// 3.00 declares at m5. A higher order needs the memory to hold its contexts:
/// order 16 in 40 MB restarts its model partway through 4 MiB of man pages and
/// loses to order 8, and in 64 MB it wins.
///
/// Small members code best as plain literals, where order 16 beats order 8 on
/// headers, logs and docs but loses on the mixed class, which is why order 8
/// stays in the trial rather than being replaced.
///
/// A streamed member is coded under the model that wins on a sample from its
/// middle, and past 64 MiB that sample still ranks the models the way the
/// whole member does.
fn ppmd_models_for_level(level: u8) -> &'static [PpmdModelSize] {
    const ORDER_16: PpmdModelSize = PpmdModelSize {
        order: 16,
        memory_mb: 64,
    };
    const ORDER_25: PpmdModelSize = PpmdModelSize {
        order: 25,
        memory_mb: 128,
    };
    match level {
        0..=3 => &[PpmdModelSize::DEFAULT],
        4 => &[PpmdModelSize::DEFAULT, ORDER_16],
        _ => &[PpmdModelSize::DEFAULT, ORDER_16, ORDER_25],
    }
}

fn is_text_ppmd_candidate(data: &[u8]) -> bool {
    text_score(data).reads_as_text()
}

/// What the text screen reads in a member's sampled windows.
fn text_score(data: &[u8]) -> TextScore {
    score_text_windows(text_sample_offsets(data.len()).map(|start| {
        let end = start.saturating_add(RAR29_TEXT_SAMPLE_SIZE).min(data.len());
        &data[start..end]
    }))
}

/// The text screen's counts over a member's sampled windows. `total` leaves
/// out the runs of NUL it reads as padding, which `padding` counts instead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TextScore {
    printable: usize,
    nul: usize,
    total: usize,
    padding: usize,
}

impl TextScore {
    fn reads_as_text(self) -> bool {
        self.total != 0 && self.nul * 100 <= self.total && self.printable * 100 >= self.total * 85
    }

    /// Whether a member is text the filter search should leave alone.
    ///
    /// Padding is left out of the text screen because it says nothing about
    /// whether PPMd or LZ suits what is around it. It does say something about
    /// filters: the search's own screen counts it against text, and a member
    /// that is a quarter padding or more is laid out in records, not written.
    /// The bench's 4 MiB of one phrase between 4 KiB runs of NUL is half
    /// padding.
    ///
    /// Text that pads less is still left alone, though the search's screen
    /// sees more of a member and can disagree.
    fn declines_filter_search(self) -> bool {
        self.reads_as_text() && self.padding * 4 < self.total + self.padding
    }
}

fn score_text_windows<'a>(windows: impl IntoIterator<Item = &'a [u8]>) -> TextScore {
    windows
        .into_iter()
        .map(score_text_window)
        .fold(TextScore::default(), |sum, window| TextScore {
            printable: sum.printable + window.printable,
            nul: sum.nul + window.nul,
            total: sum.total + window.total,
            padding: sum.padding + window.padding,
        })
}

/// Counts one sampled window as printable, NUL, total and padding bytes.
///
/// A multibyte sequence is as much text as an ASCII letter. Accepting them costs
/// no precision either, because random binary almost never forms one: a lead
/// byte followed by a continuation byte is about 3% of positions, nowhere near
/// enough to carry a binary member over the bar.
fn score_text_window(window: &[u8]) -> TextScore {
    let mut printable = 0usize;
    let mut nul = 0usize;
    let mut total = 0usize;
    let mut padding = 0usize;
    let mut index = 0usize;
    while index < window.len() {
        let byte = window[index];
        if byte == 0 {
            let run = window[index..]
                .iter()
                .take_while(|&&byte| byte == 0)
                .count();
            index += run;
            // A run this long is padding rather than content, and padding says
            // nothing about what surrounds it, so it is left out of the count
            // instead of counted against the member. A tar pads every file to a
            // 512 byte block and ends with a block of nothing. What is left either
            // side of the padding still decides it.
            if run < RAR29_NUL_RUN_IS_PADDING {
                nul += run;
                total += run;
            } else {
                padding += run;
            }
        } else if byte.is_ascii_graphic() || matches!(byte, b'\n' | b'\r' | b'\t' | b' ') {
            printable += 1;
            total += 1;
            index += 1;
        } else if let Some(len) = utf8_sequence_len(window, index) {
            printable += len;
            total += len;
            index += len;
        } else if utf8_lead_len(byte).is_some_and(|len| index + len > window.len()) {
            // The window cut a sequence in half. That is an artefact of where
            // the sample lands, not evidence of binary, so the window ends here.
            break;
        } else {
            total += 1;
            index += 1;
        }
    }
    TextScore {
        printable,
        nul,
        total,
        padding,
    }
}

/// How many bytes the sequence starting with this byte claims, if it can start
/// one. Overlong forms (`0xc0`, `0xc1`) and anything past U+10FFFF cannot.
fn utf8_lead_len(byte: u8) -> Option<usize> {
    match byte {
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

/// The length of the well-formed UTF-8 sequence at `index`, if there is one.
fn utf8_sequence_len(window: &[u8], index: usize) -> Option<usize> {
    let len = utf8_lead_len(window[index])?;
    if index + len > window.len() {
        return None;
    }
    window[index + 1..index + len]
        .iter()
        .all(|byte| (0x80..=0xbf).contains(byte))
        .then_some(len)
}

fn text_sample_offsets(len: usize) -> [usize; 3] {
    [
        0,
        len.saturating_sub(RAR29_TEXT_SAMPLE_SIZE) / 2,
        len.saturating_sub(RAR29_TEXT_SAMPLE_SIZE),
    ]
}

/// Whether neighbouring samples lie close together, where the audio filter and
/// delta both do well.
fn is_audio_filter_candidate(data: &[u8], channels: usize) -> bool {
    if channels == 0 || channels > 4 || data.len() < channels * 64 {
        return false;
    }

    let mut total_delta = 0usize;
    let mut small_delta = 0usize;
    let mut compared = 0usize;
    for start in text_sample_offsets(data.len()) {
        // The admission check leaves at least 64 samples per channel, even
        // for the shortest window, so every window has comparisons to make.
        let end = start
            .saturating_add(RAR29_AUDIO_SAMPLE_SIZE)
            .min(data.len());
        let aligned_start = start + ((channels - start % channels) % channels);
        for channel in 0..channels {
            let mut previous = None;
            let mut index = aligned_start + channel;
            while index < end {
                let byte = data[index];
                if let Some(previous) = previous {
                    let delta = usize::from(byte.abs_diff(previous));
                    let delta = delta.min(256 - delta);
                    total_delta += delta;
                    small_delta += usize::from(delta <= 8);
                    compared += 1;
                }
                previous = Some(byte);
                index += channels;
            }
        }
    }

    total_delta <= compared * 24 && small_delta * 100 >= compared * 55
}

/// Whether the audio filter's predictor leaves less to code, in windows spread
/// over `data`, than the bytes as they are and than the delta filter of the
/// same width, which the search measures anyway.
fn audio_filter_beats_delta(data: &[u8], channels: usize) -> bool {
    if channels == 0 || channels > 4 || data.len() < channels * 64 {
        return false;
    }
    let len = data.len().min(RAR29_AUDIO_SAMPLE_SIZE);
    let windows = (data.len() / len).min(RAR29_AUDIO_SAMPLES);
    let (mut plain, mut delta, mut audio) = (0.0, 0.0, 0.0);
    for index in 0..windows {
        let start = (data.len() - len) * index / (windows - 1).max(1);
        let window = &data[start..start + len];
        let left_by = |kind| {
            crate::codec::rar29::filtered_members(window, 0, &[FilterSpec::whole(kind)])
                .map(|filtered| plane_bits(&filtered.data, channels))
        };
        let (Ok(delta_bits), Ok(audio_bits)) = (
            left_by(FilterKind::Delta { channels }),
            left_by(FilterKind::Audio { channels }),
        ) else {
            return false;
        };
        plain += plane_bits(window, 1);
        delta += delta_bits;
        audio += audio_bits;
        // Most data shows itself early, though a quiet start says nothing.
        let sampled = ((index + 1) * len) as f64;
        if audio > plain * 1.1 && audio > sampled {
            return false;
        }
    }
    // The planes of noise are short enough to look a little less random than
    // the whole, so a hair under the plain bytes proves nothing.
    audio < delta && audio < plain * 0.98
}

/// The order-0 bits in `data`, which holds one channel after another.
fn plane_bits(data: &[u8], channels: usize) -> f64 {
    let mut rest = data;
    (0..channels)
        .map(|channel| {
            let (plane, after) = rest.split_at((data.len() - channel).div_ceil(channels));
            rest = after;
            crate::codec::rar29::order0_entropy(plane) * plane.len() as f64
        })
        .sum()
}

/// The stretches of `data` that delta's output repeats further apart than the
/// samples a filter search packs can show.
///
/// Delta codes a loop, a sample played again or a steady tone to the same bytes
/// each time, and matches reach them across a dictionary. The audio filter
/// adapts to what it has read, so the same sound comes out of it different
/// every time. On samples it can win and still pack several times larger.
struct FarRepeats<'a> {
    data: &'a [u8],
    piece: usize,
    /// How far back a match reaches.
    reach: usize,
    /// For one to four channels, what each piece holds.
    pieces: [std::sync::OnceLock<Vec<PieceRepeats>>; 4],
}

/// How many of a piece's sampled strings come back from afar.
#[derive(Clone, Copy, Default)]
struct PieceRepeats {
    len: usize,
    within: usize,
    /// Shared with another piece, whichever of the two comes first.
    across: usize,
}

impl<'a> FarRepeats<'a> {
    /// No nearer than a trial window is long, and further than the two sides of
    /// a stereo sound lie apart in delta's output, which are often the same.
    const FAR: usize = 64 * 1024;
    /// One string in this many is looked up, picked by its hash, so the same
    /// string is picked wherever it stands.
    const SAMPLED: usize = 64;
    /// Under this share of a piece, one part in so many, the repeats are the
    /// quiet passages any recording has.
    const MATTERS: usize = 160;

    fn new(data: &'a [u8], piece: usize, reach: usize) -> Self {
        Self {
            data,
            piece: piece.max(1),
            reach,
            pieces: Default::default(),
        }
    }

    /// Whether enough of `piece` repeats to settle its filter, with the
    /// repeats inside it counted only if `within`.
    fn matter(&self, piece: usize, channels: usize, within: bool) -> bool {
        if !within && self.data.len() <= self.piece {
            return false;
        }
        let pieces = self.pieces[channels - 1].get_or_init(|| self.count(channels));
        let found = pieces[piece];
        let strings = found.across + if within { found.within } else { 0 };
        strings > found.len / (Self::SAMPLED * Self::MATTERS)
    }

    /// Looks up twelve-byte strings of delta's output by their last eight
    /// bytes. Those that last came up nearby don't count, as a sample shows
    /// them: a quiet passage is made of the same few strings throughout.
    fn count(&self, channels: usize) -> Vec<PieceRepeats> {
        let strings = self.data.len().min(self.reach) / Self::SAMPLED;
        let slots = (strings * 2).next_power_of_two();
        // Where each string last ended, and a check on all twelve bytes.
        let mut last = vec![(0u32, 0u32); slots];
        let mut pieces: Vec<PieceRepeats> = self
            .data
            .chunks(self.piece)
            .map(|piece| PieceRepeats {
                len: piece.len(),
                ..PieceRepeats::default()
            })
            .collect();
        let longest = crate::codec::rar29::MAX_VM_DELTA_FILTER_BLOCK_SIZE;
        let mut coded = 0usize;
        for (index, piece) in self.data.chunks(self.piece).enumerate() {
            for block in piece.chunks(longest - longest % channels) {
                for channel in 0..channels {
                    let mut previous = 0u8;
                    let mut string = 0u128;
                    for &byte in block.iter().skip(channel).step_by(channels) {
                        string = (string << 8) | u128::from(previous.wrapping_sub(byte));
                        previous = byte;
                        coded += 1;
                        let tail = string as u64;
                        let hash = tail.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                        if hash >> (u64::BITS - Self::SAMPLED.ilog2()) != 0 {
                            continue;
                        }
                        let before = u64::from((string >> 64) as u32);
                        let check = (tail ^ before.wrapping_mul(0xd6e8_feb8_6659_fd93))
                            .wrapping_mul(0xbf58_476d_1ce4_e5b9);
                        // Never the check of an empty slot.
                        let check = (check >> 32) as u32 | 1;
                        let slot = &mut last[(hash >> 32) as usize & (slots - 1)];
                        let (seen, seen_check) = std::mem::replace(slot, (coded as u32, check));
                        let distance = (coded as u32).wrapping_sub(seen) as usize;
                        if seen_check != check || !(Self::FAR..=self.reach).contains(&distance) {
                            continue;
                        }
                        let source = (coded - distance - 1) / self.piece;
                        if source == index {
                            pieces[index].within += 1;
                        } else {
                            pieces[index].across += 1;
                            pieces[source].across += 1;
                        }
                    }
                }
            }
        }
        pieces
    }
}

/// One member, however the caller supplied it.
struct Member<'a> {
    unicode_name: Option<&'a [u8]>,
    unpack_version: Option<u8>,
    name: &'a [u8],
    bytes: MemberBytes<'a>,
    file_time: u32,
    file_attr: u32,
    host_os: u8,
    password: Option<&'a [u8]>,
    file_comment: Option<&'a [u8]>,
    extended_times: Option<&'a [u8]>,
    is_directory: bool,
    is_symlink: bool,
    copied: Option<&'a CopiedMember>,
    /// [`Self::unpacked_size`], once asked.
    size: std::sync::OnceLock<u64>,
}

impl<'a> Member<'a> {
    /// A file: a slice entry never writes a directory, whatever its attributes.
    fn from_stored(entry: &StoredEntry<'a>) -> Self {
        Self::from_file(&FileEntry {
            name: entry.name,
            data: entry.data,
            file_time: entry.file_time,
            file_attr: entry.file_attr,
            host_os: entry.host_os,
            password: entry.password,
            file_comment: entry.file_comment,
        })
    }

    /// A file: a slice entry never writes a directory, whatever its attributes.
    fn from_file(entry: &FileEntry<'a>) -> Self {
        Self {
            name: entry.name,
            bytes: MemberBytes::Borrowed(entry.data),
            file_time: entry.file_time,
            file_attr: entry.file_attr,
            host_os: entry.host_os,
            password: entry.password,
            file_comment: entry.file_comment,
            unicode_name: None,
            unpack_version: None,
            extended_times: None,
            is_directory: false,
            is_symlink: false,
            copied: None,
            size: std::sync::OnceLock::new(),
        }
    }

    /// A Builder entry: the Builder says what kind of member it is, and its
    /// bytes come from the source when it has one.
    fn from_builder_entry(entry: &'a RetainedFileEntry<'a>) -> Self {
        let mut member = Self::from_file(&entry.file);
        if let Some(source) = entry.source {
            member.bytes = MemberBytes::NamedSource(source, entry.file.name);
        }
        member.unicode_name = entry.metadata.unicode_name;
        member.unpack_version = entry.metadata.unpack_version;
        member.extended_times = entry.metadata.extended_times;
        member.is_directory = entry.metadata.is_directory;
        member.is_symlink = entry.metadata.is_symlink;
        member.copied = entry.copied;
        member
    }

    /// A directory when the attribute word says so.
    fn from_streaming(entry: &'a StreamingEntry) -> Self {
        Self {
            name: &entry.name,
            bytes: MemberBytes::Source(&entry.source),
            file_time: entry.file_time,
            file_attr: entry.file_attr,
            host_os: entry.host_os,
            password: entry.password.as_deref(),
            file_comment: entry.file_comment.as_deref(),
            unicode_name: None,
            unpack_version: None,
            extended_times: None,
            is_directory: if entry.host_os == 3 {
                entry.file_attr & 0o170000 == 0o040000
            } else {
                entry.file_attr & 0x10 != 0
            },
            is_symlink: false,
            copied: None,
            size: std::sync::OnceLock::new(),
        }
    }

    /// Measured once and kept: a file source answers with a `stat`, and
    /// every stage has to see the size the header was written with. A
    /// source that changes size is still caught where it is read.
    fn unpacked_size(&self) -> Result<u64> {
        if let Some(copied) = self.copied {
            return Ok(copied.unpacked_size);
        }
        if let Some(&size) = self.size.get() {
            return Ok(size);
        }
        let size = self.bytes.len()?;
        Ok(*self.size.get_or_init(|| size))
    }
}

struct EncodedMember<'a> {
    payload: MemberPayload<'a>,
    method: u8,
    unpacked_size: u64,
    /// `None` for a member summed as it is copied, its header patched after.
    file_crc: Option<u32>,
    /// The budget's charge for what waits to be written, released when the
    /// member has been. A directory holds nothing and has none.
    held: Option<MemoryPermit>,
}

/// The PPMd models a RAR 2.9 member holds while it is coded.
///
/// A model's pool is mapped and committed as the model touches it, so a
/// model is charged at its full size: the most it can commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PpmdHeld {
    /// The member builds none and continues no chain that holds one.
    None,
    /// The member codes LZ while its chain keeps the model an earlier member
    /// started.
    Chain,
    /// The member is coded as PPMd: forced, or by the trial against LZ that
    /// text gets at the levels where [`ppmd_trial_pays`].
    Trial,
}

/// Which PPMd models coding `member` holds: the trial's only when the encoder
/// will run one, which under `Auto` it does only for a member that reads as
/// text, judged on the same windows the encoder judges it on. `chain` is the
/// solid chain the member continues.
///
/// Reading those windows from a source opens it once more before it is
/// loaded, so a source is read only where the incompressibility probe would
/// open it too: at least [`crate::incompressible::MIN_MEMBER`] long, with no
/// bound on how many members prepare at once. Any other source is charged
/// the trial whenever the level runs one.
fn ppmd_held(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    unpacked: u64,
    chain: Option<&SolidEncoder>,
) -> Result<PpmdHeld> {
    let level = compression_method_for_level(options).saturating_sub(0x30);
    if member.is_directory
        || !coding.compresses()
        || level == 0
        || !options.target.is_rar29_format()
    {
        return Ok(PpmdHeld::None);
    }
    let codes_ppmd = match options.method {
        Rar29Method::Ppmd => true,
        Rar29Method::Lz => false,
        Rar29Method::Auto => {
            ppmd_trial_pays(level)
                && (!text_is_cheap_to_read(&member.bytes, unpacked)
                    || sampled_text(&member.bytes, unpacked)?.reads_as_text())
        }
    };
    let chain_model =
        matches!(chain, Some(SolidEncoder::Rar29(encoder)) if encoder.has_ppmd_model());
    Ok(if codes_ppmd {
        PpmdHeld::Trial
    } else if chain_model {
        PpmdHeld::Chain
    } else {
        PpmdHeld::None
    })
}

/// Whether the text screen's windows can be read ahead of the member: see
/// [`ppmd_held`].
fn text_is_cheap_to_read(bytes: &MemberBytes<'_>, unpacked: u64) -> bool {
    match bytes.source() {
        None => true,
        Some(source) => {
            unpacked >= crate::incompressible::MIN_MEMBER
                && source.max_preparation_window() == usize::MAX
        }
    }
}

/// Working memory one member needs while it is coded.
///
/// This is the admission weight that decides how many members run at once, not
/// a prediction: the encoder holds the member, what coding it as `coding` asks
/// for, and the PPMd models `ppmd` says.
fn member_workspace(
    options: WriterOptions,
    unpacked: u64,
    coding: &MemberCoding,
    ppmd: PpmdHeld,
) -> u64 {
    if !coding.compresses() {
        // A stored member is never loaded: it is written from the caller's
        // bytes or copied from its source, encrypted as it goes.
        return WRITE_WORKSPACE;
    }
    if options.target.is_rar29_format() {
        return unpacked.saturating_add(rar29_coding_workspace(
            options,
            coding,
            unpacked,
            ppmd,
            Rar29Coded::Member,
        ));
    }
    let dictionary = dictionary_size_for_options(options) as u64;
    // The member and its packed form. RAR 1.5 and 2.0 index and parse a
    // bounded stretch of the member, which `coder_workspace` charges.
    unpacked
        .saturating_mul(2)
        .saturating_add(coder_workspace(options, Some(unpacked), dictionary, 12))
        .saturating_add(CODER_SCRATCH)
}

/// What RAR 1.5 and 2.0 hold beside the parts they charge: tables, headers
/// and small buffers.
const CODER_SCRATCH: u64 = 2 * 1024 * 1024;

/// What a RAR 2.9 coding is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rar29Coded {
    /// A member held whole, alone or in its chain.
    Member,
    /// The sample a streamed member's engine trial codes, on its own.
    Sample,
}

/// What coding `len` bytes of a RAR 2.9 member holds beside them: an LZ
/// encode unless PPMd is forced, and the PPMd coding `ppmd` says.
///
/// The text trial codes the two engines side by side where there are threads
/// for it, LZ by the lazy parse. A member that may go either to it or to the
/// filter search is charged the larger. Otherwise PPMd codes after LZ, while
/// LZ's packed bytes and the filtered copy they were coded from are kept.
fn rar29_coding_workspace(
    options: WriterOptions,
    coding: &MemberCoding,
    len: u64,
    ppmd: PpmdHeld,
    coded: Rar29Coded,
) -> u64 {
    let ppmd_coding = rar29_ppmd_workspace(options, coding, len, ppmd, coded);
    if options.method == Rar29Method::Ppmd {
        return ppmd_coding;
    }
    let Ok(encode) = rar29_encode_options_for_options(options) else {
        return ppmd_coding;
    };
    let bytes = usize::try_from(len).unwrap_or(usize::MAX);
    let kept = len.saturating_add(packed_bound(len));
    let after_lz = |lz: u64| lz.max(kept.saturating_add(ppmd_coding));
    let lazy = rar29_search_encode_workspace(bytes, encode.with_optimal_parse_passes(0));
    let text_trial = match crate::parallel::threads() > 1 {
        true => lazy.saturating_add(ppmd_coding),
        false => after_lz(lazy),
    };
    if coded == Rar29Coded::Sample {
        return text_trial;
    }
    let lz = rar29_lz_workspace(options, coding, len);
    match ppmd {
        PpmdHeld::Trial if rar29_text_trial(options, coding) => lz.max(text_trial),
        PpmdHeld::Trial => after_lz(lz),
        _ => lz.saturating_add(ppmd_coding),
    }
}

/// The most a member's packed bytes come to, a little over the member.
fn packed_bound(len: u64) -> u64 {
    len.saturating_add(len / 8)
}

/// Whether a RAR 2.9 member coded LZ searches for its filters.
fn rar29_searches_filters(options: WriterOptions, coding: &MemberCoding) -> bool {
    options.method != Rar29Method::Ppmd
        && matches!(
            coding,
            MemberCoding::Compressed | MemberCoding::Filtered(FilterPolicy::Auto)
        )
}

/// Whether a RAR 2.9 member held whole that reads as text goes to
/// [`text_trial`] rather than coding LZ and then PPMd.
fn rar29_text_trial(options: WriterOptions, coding: &MemberCoding) -> bool {
    !options.features.solid
        && options.method == Rar29Method::Auto
        && rar29_searches_filters(options, coding)
}

/// An LZ encode of `len` bytes at the writer's settings, with a shortest-path
/// parse for each block parsing at once, or the filter search before it when
/// that holds more: each piece of a member held alone that is searched at once
/// holds the first of its encodes. The encodes a search runs beside those are
/// charged as they run. A chain screens its candidates one at a time.
///
/// A member searched whole encodes its winner whole. A member searched a
/// piece at a time encodes nothing longer than
/// [`crate::filter_search::longest_specs_encode`] of a piece.
fn rar29_lz_workspace(options: WriterOptions, coding: &MemberCoding, len: u64) -> u64 {
    let Ok(encode) = rar29_encode_options_for_options(options) else {
        return 0;
    };
    let bytes = usize::try_from(len).unwrap_or(usize::MAX);
    let at_settings = crate::codec::rar29::member_encode_workspace(bytes, encode)
        .saturating_add(rar29_optimal_parse_workspace(options, len));
    if options.features.solid || !rar29_searches_filters(options, coding) {
        return at_settings;
    }
    if bytes <= RAR29_FILTER_SEARCH_BYTES {
        let lazy = encode.with_optimal_parse_passes(0);
        return at_settings.max(rar29_search_encode_workspace(bytes, lazy));
    }
    let pieces = bytes
        .div_ceil(RAR29_FILTER_SEARCH_BYTES)
        .min(rar29_piece_searches_at_once());
    let search = rar29_piece_search_workspace(options, encode).saturating_mul(pieces as u64);
    at_settings.max(search)
}

/// What one piece's filter search holds for the first of its encodes: no
/// longer than [`crate::filter_search::longest_specs_encode`] of a piece, at
/// the settings the search's effort encodes that at.
fn rar29_piece_search_workspace(options: WriterOptions, encode: Rar29EncodeOptions) -> u64 {
    let lazy = encode.with_optimal_parse_passes(0);
    let effort = SearchEffort::for_options(options);
    let longest = crate::filter_search::longest_specs_encode(
        &Rar29Search::at(0, encode, effort),
        RAR29_FILTER_SEARCH_BYTES,
    );
    rar29_search_encode_workspace(longest, effort.sample_options(longest, lazy))
}

/// How many pieces of one member [`rar29_piece_filters`] may search at once.
fn rar29_piece_searches_at_once() -> usize {
    crate::parallel::threads().clamp(1, PIECE_SEARCHES_AT_ONCE)
}

/// The PPMd coding of `len` bytes that `ppmd` says a RAR 2.9 member holds:
/// the models live at once, and while it codes them, the escape search, the
/// packed bytes each model codes, the smallest coding so far where the level
/// tries more than one model, and the filtered copy a named filter makes.
fn rar29_ppmd_workspace(
    options: WriterOptions,
    coding: &MemberCoding,
    len: u64,
    ppmd: PpmdHeld,
    coded: Rar29Coded,
) -> u64 {
    let model = largest_ppmd_model(options);
    let codings = match ppmd {
        PpmdHeld::None => return 0,
        PpmdHeld::Chain => return model,
        PpmdHeld::Trial => rar29_ppmd_codings(options, coding, len, coded),
    };
    // A chain keeps its model, or the best its first PPMd member has coded
    // so far, beside the coding.
    let kept = match coded == Rar29Coded::Member && options.features.solid {
        true => model,
        false => 0,
    };
    let dictionary = dictionary_size_for_options(options) as u64;
    let reach = usize::try_from(len.min(dictionary)).unwrap_or(usize::MAX);
    let filtered = match coding {
        MemberCoding::Filtered(FilterPolicy::Explicit(_)) => len,
        _ => 0,
    };
    // The models are coded one after another, each beside the best before it.
    let best = match ppmd_models_for_options(options).len() > 1 {
        true => packed_bound(len),
        false => 0,
    };
    model
        .saturating_add(packed_bound(len))
        .saturating_mul(codings)
        .saturating_add(kept)
        .saturating_add(best)
        .saturating_add(crate::codec::rar29::ppmd_search_workspace(reach))
        .saturating_add(filtered)
}

/// How many PPMd codings of a member, each with a model of its own, run at
/// once beside what a chain keeps.
///
/// Forced PPMd codes one model at a time, and so does a member held alone that
/// codes LZ first. [`text_trial`] codes plain PPMd beside PPMd with escapes
/// where it tries both and there are threads for it. A chain's trial keeps the escaped coding while it codes
/// the literals where [`crate::codec::rar29::ppmd_either_way_codings`] says.
fn rar29_ppmd_codings(
    options: WriterOptions,
    coding: &MemberCoding,
    len: u64,
    coded: Rar29Coded,
) -> u64 {
    if options.method == Rar29Method::Ppmd {
        return 1;
    }
    let bytes = usize::try_from(len).unwrap_or(usize::MAX);
    if coded == Rar29Coded::Member && options.features.solid {
        return crate::codec::rar29::ppmd_either_way_codings(bytes);
    }
    let text_trial = coded == Rar29Coded::Sample || rar29_text_trial(options, coding);
    let level = compression_method_for_level(options).saturating_sub(0x30);
    let both = text_trial_exhaustive(level) || bytes <= PPMD_LITERAL_TRIAL_BYTES;
    match text_trial && both && crate::parallel::threads() > 1 {
        true => 2,
        false => 1,
    }
}

/// What the shortest-path parse holds beyond the lazy one: a workspace for
/// each block that parses at once, which is one per thread up to the sixteen
/// a batch spreads over, and no more than the member has blocks.
fn rar29_optimal_parse_workspace(options: WriterOptions, unpacked: u64) -> u64 {
    let parses = rar29_encode_options_for_options(options)
        .ok()
        .filter(|options| options.optimal_parse_passes != 0)
        .map_or(0, |_| {
            let blocks = unpacked.div_ceil(RAR29_LZ_BLOCK_SIZE as u64).max(1);
            blocks.min(crate::parallel::threads().clamp(1, 16) as u64)
        });
    parses.saturating_mul(crate::codec::rar29::OPTIMAL_PARSE_WORKSPACE)
}

/// RAR 1.5 and 2.0's retained dictionary and the codec's own allocation.
fn coder_workspace(
    options: WriterOptions,
    unpacked: Option<u64>,
    dictionary: u64,
    dictionary_factor: u64,
) -> u64 {
    let (dictionary, coding) = match options.target {
        ArchiveVersion::Rar15 => (dictionary, crate::codec::rar13::ENCODER_WORKSPACE),
        ArchiveVersion::Rar20 => {
            let encode_options = rar20_encode_options_for_options(options).unwrap_or_default();
            (
                encode_options.max_match_distance as u64,
                crate::codec::rar20::coding_workspace(
                    encode_options,
                    options.features.solid,
                    unpacked,
                ),
            )
        }
        _ => (dictionary, 0),
    };
    dictionary
        .saturating_mul(dictionary_factor)
        .saturating_add(coding)
}

/// Codes one member, holding its bytes only while it is being coded.
fn encode_member<'a>(
    member: &Member<'a>,
    options: WriterOptions,
    coding: &MemberCoding,
    solid_encoder: &mut Option<SolidEncoder>,
    patches: bool,
    resources: &WriterResources,
    progress: &WorkTracker<'_>,
) -> Result<EncodedMember<'a>> {
    let unpacked_size = measure_member(member, options, progress)?;
    let charge = member_charge(
        member,
        options,
        coding,
        unpacked_size,
        solid_encoder.as_ref(),
    )?;
    // A charge past the budget is clamped to it and the member runs alone,
    // so what the member holds is all that can give: its chain tries the PPMd
    // sizes one model at a time, which codes the same bytes more slowly.
    if let Some(SolidEncoder::Rar29(encoder)) = solid_encoder {
        encoder.set_ppmd_trial_one_model(
            charge.is_some_and(|charge| charge > resources.memory_limit()),
        );
    }
    let permit = charge
        .map(|charge| {
            resources.acquire_serialising_cancellable(charge, &|| progress.is_cancelled())
        })
        .transpose()?;
    encode_measured(
        member,
        options,
        coding,
        solid_encoder,
        unpacked_size,
        patches,
        permit,
        resources,
        progress,
    )
}

/// A member's size, taken once so its header and its charge agree.
fn measure_member(
    member: &Member<'_>,
    options: WriterOptions,
    progress: &WorkTracker<'_>,
) -> Result<u64> {
    progress.check()?;
    let unpacked_size = member.unpacked_size()?;
    validate_member(member.name, options.target, unpacked_size)?;
    if member.is_directory && unpacked_size != 0 {
        return Err(Error::InvalidArgument("directory source must be empty"));
    }
    Ok(unpacked_size)
}

/// What coding a member and then writing it holds; a directory holds nothing.
/// `chain` is the solid chain the member continues.
fn member_charge(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    unpacked_size: u64,
    chain: Option<&SolidEncoder>,
) -> Result<Option<u64>> {
    if member.is_directory {
        return Ok(None);
    }
    let ppmd = ppmd_held(member, options, coding, unpacked_size, chain)?;
    Ok(Some(
        member_workspace(options, unpacked_size, coding, ppmd)
            .saturating_add(rar29_chain_workspace(options, coding, unpacked_size)),
    ))
}

/// What a member coded into a RAR 2.9 solid chain holds beyond
/// [`member_workspace`]: the chain's history, and what coding against it
/// copies. The chain searches filters for the members it codes as
/// [`MemberCoding::Compressed`] or under [`FilterPolicy::Auto`], unless PPMd
/// is forced.
fn rar29_chain_workspace(options: WriterOptions, coding: &MemberCoding, unpacked: u64) -> u64 {
    let chained = options.features.solid
        && coding.compresses()
        && compression_method_for_level(options) != 0x30
        && options.target.is_rar29_format();
    if !chained {
        return 0;
    }
    let Ok(encode) = rar29_encode_options_for_options(options) else {
        return 0;
    };
    let lz = options.method != Rar29Method::Ppmd;
    let searches = lz
        && matches!(
            coding,
            MemberCoding::Compressed | MemberCoding::Filtered(FilterPolicy::Auto)
        );
    crate::codec::rar29::chain_member_workspace(
        usize::try_from(unpacked).unwrap_or(usize::MAX),
        encode,
        lz,
        searches,
    )
}

/// [`encode_member`] once the member is measured and charged for. The charge
/// goes with the coded member and is cut to what it holds once coding is done.
#[allow(clippy::too_many_arguments)]
fn encode_measured<'a>(
    member: &Member<'a>,
    options: WriterOptions,
    coding: &MemberCoding,
    solid_encoder: &mut Option<SolidEncoder>,
    unpacked_size: u64,
    patches: bool,
    mut held: Option<MemoryPermit>,
    resources: &WriterResources,
    progress: &WorkTracker<'_>,
) -> Result<EncodedMember<'a>> {
    if member.is_directory {
        return Ok(EncodedMember {
            payload: MemberPayload::Packed(Vec::new()),
            method: 0x30,
            unpacked_size: 0,
            file_crc: Some(0),
            held,
        });
    }

    // Legacy link targets must not become dependencies of later solid data:
    // reference readers handle links separately from the solid unpacker.
    let coding = if member.is_symlink {
        if options.features.solid {
            *solid_encoder = Some(SolidEncoder::for_target(options)?);
        }
        &MemberCoding::Stored
    } else {
        coding
    };

    // A stored member never needs to be resident: the writer copies it
    // straight through, encrypting as it goes. Its CRC is summed on the way
    // where the header can be patched, and read ahead for where it can't.
    if let (MemberCoding::Stored, Some(source)) = (coding, member.bytes.source()) {
        let file_crc = (!patches)
            .then(|| -> Result<u32> {
                let mut crc = Crc32::new();
                member.bytes.walk_exact_with_progress(
                    unpacked_size,
                    progress.reporter(),
                    |chunk| {
                        crc.update(chunk);
                        progress.advance(chunk.len() as u64);
                    },
                )?;
                Ok(crc.finish())
            })
            .transpose()?;
        return Ok(EncodedMember {
            payload: MemberPayload::Copied(source),
            method: 0x30,
            unpacked_size,
            file_crc,
            held,
        });
    }

    let data = member
        .bytes
        .load_exact_with_progress(unpacked_size, progress.reporter())?;
    let mut crc = Crc32::new();
    for chunk in data.chunks(64 * 1024) {
        progress.check()?;
        crc.update(chunk);
        if !coding.compresses() {
            progress.advance(chunk.len() as u64);
        }
    }
    let file_crc = crc.finish();
    progress.check()?;
    let payload = match coding {
        // The caller's bytes are written as they stand, encrypted as they go
        // out. A copy would hold the member a second time.
        MemberCoding::Stored => {
            return Ok(EncodedMember {
                payload: member.bytes.stored(),
                method: 0x30,
                unpacked_size,
                file_crc: Some(file_crc),
                held,
            })
        }
        MemberCoding::Compressed => encode_or_store_payload(
            &data,
            options,
            solid_encoder,
            Some(progress),
            Some(resources),
        )?,
        MemberCoding::Filtered(policy) => encode_filtered_payload(
            &data,
            policy,
            options,
            solid_encoder,
            Some(progress),
            Some(resources),
        )?,
    };
    // A store verdict writes the member's own bytes: moved when this write
    // loaded them, and the caller's as they stand.
    let mut packed = match (payload.method, data) {
        (0x30, std::borrow::Cow::Owned(data)) => data,
        (0x30, std::borrow::Cow::Borrowed(_)) => {
            if let Some(permit) = &mut held {
                permit.shrink_to(WRITE_WORKSPACE);
            }
            return Ok(EncodedMember {
                payload: member.bytes.stored(),
                method: 0x30,
                unpacked_size,
                file_crc: Some(file_crc),
                held,
            });
        }
        (_, data) => {
            drop(data);
            payload.data
        }
    };
    if let Some(permit) = &mut held {
        // Encryption pads the packed form in place, so make room for that now,
        // while the coder's charge still covers moving it.
        if member.password.is_some() {
            packed.reserve_exact(15);
        }
        permit.shrink_to((packed.capacity() as u64).saturating_add(WRITE_WORKSPACE));
    }
    Ok(EncodedMember {
        payload: MemberPayload::Packed(packed),
        method: payload.method,
        unpacked_size,
        file_crc: Some(file_crc),
        held,
    })
}

/// What a header says about the payload, which a streamed member learns last.
#[derive(Clone, Copy)]
struct HeaderPayload {
    method: u8,
    unpacked_size: u64,
    file_crc: u32,
    packed_size: u64,
}

fn member_header(
    member: &Member<'_>,
    options: WriterOptions,
    solid_continuation: bool,
    salt: Option<[u8; 8]>,
    sizes: HeaderPayload,
) -> Result<Vec<u8>> {
    let mut flags = writer_file_flags(member.password, member.file_comment, solid_continuation);
    if salt.is_some() {
        flags |= FHD_SALT;
    }
    let dictionary_flags = if member.is_directory && options.target != ArchiveVersion::Rar15 {
        FHD_DIRECTORY_MASK
    } else {
        dictionary_flags_for_options(options)?
    };
    file_header(
        member,
        options.target,
        flags,
        dictionary_flags,
        salt,
        sizes,
        member.unpack_version,
    )
}

/// A member's header from its own name, times, attributes and comment, and
/// the coding fields given.
fn file_header(
    member: &Member<'_>,
    target: ArchiveVersion,
    mut flags: u16,
    dictionary_flags: u16,
    salt: Option<[u8; 8]>,
    sizes: HeaderPayload,
    unpack_version: Option<u8>,
) -> Result<Vec<u8>> {
    let wire_name = member.unicode_name.unwrap_or(member.name);
    if member.unicode_name.is_some() {
        flags |= super::FHD_UNICODE;
    }
    let mut extra = encode_file_comment(member.file_comment)?;
    if let Some(raw) = member.extended_times {
        flags |= FHD_EXTTIME;
        extra.extend_from_slice(raw);
    }
    let mut header = Vec::new();
    write_file_header(
        &mut header,
        &FileRecord {
            head_type: FILE_HEAD,
            name: wire_name,
            unpacked_size: sizes.unpacked_size,
            file_crc: sizes.file_crc,
            packed_size: sizes.packed_size,
            file_time: member.file_time,
            file_attr: member.file_attr,
            host_os: member.host_os,
            target,
            method: sizes.method,
            dictionary_flags,
            flags,
            salt,
            extra: &extra,
        },
    )?;
    if let Some(version) = unpack_version {
        header[24] = version;
        write_file_header_crc(&mut header, 0, wire_name.len(), flags);
    }
    Ok(header)
}

/// Whether a member is coded as it is read rather than held whole.
fn streams_member(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    stream_above: u64,
) -> Result<bool> {
    let level = compression_method_for_level(options).saturating_sub(0x30);
    if member.is_directory
        || member.is_symlink
        || level == 0
        || options.target.family() != crate::version::ArchiveFamily::Rar15To40
        || !match coding {
            MemberCoding::Compressed
            | MemberCoding::Filtered(FilterPolicy::None | FilterPolicy::Auto) => true,
            MemberCoding::Filtered(FilterPolicy::Explicit(_)) => {
                options.target != ArchiveVersion::Rar20
            }
            MemberCoding::Stored => false,
        }
    {
        return Ok(false);
    }
    let len = member.unpacked_size()?;
    if len > stream_above {
        return Ok(true);
    }
    // Only under the default threshold: a caller that names its own, as tests
    // do to force either path, gets exactly that.
    let binary_streams = stream_above == STREAM_MEMBERS_ABOVE
        && len > RAR29_STREAM_BINARY_ABOVE
        && options.target.is_rar29_format()
        && options.method == Rar29Method::Auto
        && matches!(
            coding,
            MemberCoding::Compressed
                | MemberCoding::Filtered(FilterPolicy::None | FilterPolicy::Auto)
        );
    Ok(binary_streams && !sampled_text(&member.bytes, len)?.reads_as_text())
}

/// Decided before any of the member is coded, since nothing it codes can be taken back.
#[derive(Clone, Copy)]
enum StreamedEngine {
    Lz {
        filter_search: bool,
    },
    /// `escapes` is how far LZ escapes reach back, `None` for literals only;
    /// `size` is the model a member that starts one starts.
    Ppmd {
        escapes: Option<usize>,
        size: PpmdModelSize,
    },
}

/// A sample of four reaches stands in for the whole member in the in-memory trials.
///
/// That is enough output for the engines to be compared on, which a 128 KiB
/// screen is not, but repeats further apart than the sample stay invisible to
/// it, the other case [`encode_rar29_text_member`] records against sampling.
///
/// `models` is the PPMd models to measure, smallest first. A member that
/// continues a chain's model passes one, since its size is already fixed.
fn streamed_engine(
    member: &Member<'_>,
    len: usize,
    options: WriterOptions,
    coding: &MemberCoding,
    encode_options: Rar29EncodeOptions,
    models: &[PpmdModelSize],
    progress: &WorkTracker<'_>,
) -> Result<StreamedEngine> {
    let (&first, larger) = models
        .split_first()
        .ok_or(Error::WriterFailure("no PPMd model to code with"))?;
    if options.method == Rar29Method::Ppmd {
        let escapes = encode_options.max_match_distance;
        if larger.is_empty() {
            return Ok(StreamedEngine::Ppmd {
                escapes: Some(escapes),
                size: first,
            });
        }
        // Forced PPMd codes with escapes, so that is all the sample measures,
        // under each model the level tries.
        let sample = engine_sample(member, len, options)?;
        let mut best: Option<(usize, PpmdModelSize)> = None;
        for &size in models {
            let packed = crate::codec::rar29::unpack29_encode_ppmd_with_progress(
                &sample,
                true,
                None,
                escapes,
                size,
                &mut |_| !progress.is_cancelled(),
            )
            .map_err(map_codec_cancel)?;
            if best.is_none_or(|(len, _)| packed.len() < len) {
                best = Some((packed.len(), size));
            }
        }
        return Ok(StreamedEngine::Ppmd {
            escapes: Some(escapes),
            size: best.map_or(first, |(_, size)| size),
        });
    }
    // A named filter in a chain is coded LZ, as it is in memory.
    let named = matches!(coding, MemberCoding::Filtered(FilterPolicy::Explicit(_)));
    if named && options.features.solid {
        return Ok(StreamedEngine::Lz {
            filter_search: false,
        });
    }
    let text = sampled_text(&member.bytes, len as u64)?;
    if !(text.reads_as_text() && trials_engines(options)) {
        let policy_searches = match coding {
            MemberCoding::Filtered(policy) => matches!(policy, FilterPolicy::Auto),
            _ => true,
        };
        return Ok(StreamedEngine::Lz {
            filter_search: policy_searches && !text.declines_filter_search(),
        });
    }
    let sample = engine_sample(member, len, options)?;
    // LZ is measured by the lazy parse, as the in-memory trial measures it.
    let level = compression_method_for_level(options).saturating_sub(0x30);
    let (engine, _) = text_trial(
        &sample,
        encode_options.with_optimal_parse_passes(0),
        models,
        text_trial_exhaustive(level),
        &|encode| encode(&mut |_| !progress.is_cancelled()).map_err(map_codec_cancel),
    )?;
    Ok(engine)
}

/// The middle of the member, as much as one segment of the streamed LZ parse codes.
fn engine_sample(member: &Member<'_>, len: usize, options: WriterOptions) -> Result<Vec<u8>> {
    let sample_len = engine_sample_len(options).min(len);
    let mut sample = Vec::with_capacity(sample_len);
    let mut reader = member.bytes.open()?;
    reader.seek(SeekFrom::Start(((len - sample_len) / 2) as u64))?;
    reader
        .by_ref()
        .take(sample_len as u64)
        .read_to_end(&mut sample)?;
    if sample.len() != sample_len {
        return Err(Error::SourceChanged(
            "entry source size changed while compressing",
        ));
    }
    Ok(sample)
}

fn trials_engines(options: WriterOptions) -> bool {
    options.method == Rar29Method::Auto
        && ppmd_trial_pays(compression_method_for_level(options).saturating_sub(0x30))
}

/// As much as one segment of the streamed LZ parse codes.
fn engine_sample_len(options: WriterOptions) -> usize {
    dictionary_size_for_options(options).saturating_mul(4)
}

/// [`text_score`] on the same windows, read without loading the member.
fn sampled_text(bytes: &MemberBytes<'_>, len: u64) -> Result<TextScore> {
    let len = usize::try_from(len)
        .map_err(|_| Error::InvalidArgument("member is larger than this host can hold"))?;
    let mut reader = bytes.open()?;
    let mut windows = Vec::new();
    for start in text_sample_offsets(len) {
        let want = RAR29_TEXT_SAMPLE_SIZE.min(len - start);
        let mut window = Vec::with_capacity(want);
        reader.seek(SeekFrom::Start(start as u64))?;
        reader.by_ref().take(want as u64).read_to_end(&mut window)?;
        if window.len() != want {
            return Err(Error::SourceChanged(
                "entry source size changed while compressing",
            ));
        }
        windows.push(window);
    }
    Ok(score_text_windows(windows.iter().map(Vec::as_slice)))
}

/// What streaming a member holds: for RAR 2.9, the engine trial on a sample,
/// then the coding of whichever engine it may choose, beside a chain's history
/// and its model when `ppmd` says it has or will have one. LZ is
/// [`Rar29StreamedLz::workspace`].
fn streamed_workspace(options: WriterOptions, coding: &MemberCoding, ppmd: PpmdHeld) -> u64 {
    let dictionary = dictionary_size_for_options(options) as u64;
    if !options.target.is_rar29_format() {
        // A window, the parse of each block in a batch, and a chain's history.
        return coder_workspace(options, None, dictionary, 2).saturating_add(CODER_SCRATCH);
    }
    let Ok(encode) = rar29_encode_options_for_options(options) else {
        return dictionary;
    };
    let reach = encode.max_match_distance.min(RAR29_MAX_DICTIONARY_SIZE);
    let model = largest_ppmd_model(options);
    let lz = Rar29StreamedLz::new(options, coding, encode).workspace();
    let ppmd_coding =
        crate::codec::rar29::streamed_ppmd_workspace(Some(reach)).saturating_add(model);
    let coded = match (options.method, ppmd) {
        (Rar29Method::Ppmd, _) => ppmd_coding,
        (_, PpmdHeld::Trial) => lz.max(ppmd_coding),
        _ => lz,
    };
    // The trial codes a sample in memory, as a member that long is coded.
    let sample = engine_sample_len(options) as u64;
    let trial = match ppmd {
        PpmdHeld::Trial => sample.saturating_add(rar29_coding_workspace(
            options,
            coding,
            sample,
            ppmd,
            Rar29Coded::Sample,
        )),
        _ => 0,
    };
    let chain = match (options.features.solid, ppmd) {
        (false, _) => 0,
        (true, PpmdHeld::None) => reach as u64,
        (true, _) => (reach as u64).saturating_add(model),
    };
    coded.max(trial).saturating_add(chain)
}

/// What a RAR 2.9 member streamed through the LZ engine holds beside a chain's
/// history: its window throughout, and either a segment's coding or the
/// filter search over it.
///
/// A segment's filters are chosen before its parser is built, so the search
/// and the coding take turns. The search is charged for each of the
/// segment's pieces searched at once, priced as a member held whole prices
/// its pieces' searches; a segment no longer than one piece runs one search.
/// The coding is the match finder, a parse batch, and the shortest-path parse
/// of each block in a batch that parses at once.
struct Rar29StreamedLz {
    window: u64,
    coding: u64,
    search: u64,
}

impl Rar29StreamedLz {
    fn new(options: WriterOptions, coding: &MemberCoding, encode: Rar29EncodeOptions) -> Self {
        let streamed = crate::codec::rar29::StreamedLzWorkspace::new(encode);
        let search = match rar29_searches_filters(options, coding) {
            true => {
                let pieces = streamed
                    .segment
                    .div_ceil(RAR29_FILTER_SEARCH_BYTES)
                    .min(rar29_piece_searches_at_once());
                rar29_piece_search_workspace(options, encode).saturating_mul(pieces as u64)
            }
            false => 0,
        };
        Self {
            window: streamed.window,
            coding: streamed
                .coding
                .saturating_add(rar29_optimal_parse_workspace(
                    options,
                    streamed.segment as u64,
                )),
            search,
        }
    }

    fn workspace(&self) -> u64 {
        self.window.saturating_add(self.coding.max(self.search))
    }

    /// What it holds while a segment's filters are chosen, before any encode
    /// a piece search runs beside its own.
    fn while_searching(&self) -> u64 {
        self.window.saturating_add(self.search)
    }
}

/// What of `held`, the streamed member's permit, nothing holds while a
/// segment's filters are chosen: past its window, the searches' own encodes
/// and the most a chain holds. A permit cut down to the budget lends less.
fn rar29_streamed_idle_while_searching(
    options: WriterOptions,
    coding: &MemberCoding,
    encode: Rar29EncodeOptions,
    held: u64,
) -> u64 {
    let chain = match options.features.solid {
        true => (encode.max_match_distance.min(RAR29_MAX_DICTIONARY_SIZE) as u64)
            .saturating_add(largest_ppmd_model(options)),
        false => 0,
    };
    let busy = Rar29StreamedLz::new(options, coding, encode)
        .while_searching()
        .saturating_add(chain);
    held.saturating_sub(busy)
}

/// Room for an encode a streamed segment's piece search runs beside its own:
/// lent from what the member's charge holds for the segment's coding, which
/// is idle while the search runs, and taken from the budget past that.
struct LentRoom<'a> {
    idle: &'a std::sync::Mutex<u64>,
    lent: u64,
    _permit: Option<MemoryPermit>,
}

impl<'a> LentRoom<'a> {
    fn take(
        idle: &'a std::sync::Mutex<u64>,
        bytes: u64,
        resources: &WriterResources,
    ) -> Option<Self> {
        let lent = {
            let mut left = idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let lent = bytes.min(*left);
            *left -= lent;
            lent
        };
        // Dropped without a permit, it hands back what was lent.
        let mut room = Self {
            idle,
            lent,
            _permit: None,
        };
        if lent < bytes {
            room._permit = Some(resources.try_acquire(bytes - lent)?);
        }
        Some(room)
    }
}

impl Drop for LentRoom<'_> {
    fn drop(&mut self) {
        let mut left = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *left += self.lent;
    }
}

/// Where a streamed member's packed bytes go: one archive, or the fragments of a volume set.
trait StreamedOut {
    /// Puts out what stands before the payload, with sizes still to be patched.
    fn begin(&mut self, salt: Option<[u8; 8]>, sizes: HeaderPayload) -> Result<()>;
    /// False stores the member instead; `coded` is how far into it the packed bytes reach with `block`.
    fn goes_on(&mut self, packed: u64, block: u64, coded: u64, unpacked: u64) -> bool;
    /// The member will not be stored instead, so nothing needs holding back to allow it.
    fn commit(&mut self) {}
    fn write_packed(&mut self, bytes: &[u8]) -> Result<()>;
    /// Back to the start of the payload; the stored copy is longer than the attempt, so it covers it.
    fn restart(&mut self) -> Result<()>;
    /// Patches the header now the payload's sizes and CRC are known.
    fn finish(&mut self, sizes: HeaderPayload) -> Result<()>;
}

/// A member in a single archive, its header written ahead and patched in place.
struct InPlace<'o, 'm> {
    output: &'o mut dyn SeekWrite,
    member: &'m Member<'m>,
    options: WriterOptions,
    header_key: Option<&'m HeaderKey>,
    continues: bool,
    salt: Option<[u8; 8]>,
    header_at: u64,
    header_len: u64,
}

impl InPlace<'_, '_> {
    fn header(&self, sizes: HeaderPayload) -> Result<Vec<u8>> {
        let continuation = self.continues && sizes.method != 0x30;
        let header = member_header(self.member, self.options, continuation, self.salt, sizes)?;
        let mut out = Vec::new();
        write_header(&mut out, &header, self.header_key)?;
        Ok(out)
    }
}

impl StreamedOut for InPlace<'_, '_> {
    fn begin(&mut self, salt: Option<[u8; 8]>, sizes: HeaderPayload) -> Result<()> {
        self.salt = salt;
        self.header_at = self.output.stream_position()?;
        let header = self.header(sizes)?;
        self.output.write_all(&header)?;
        self.header_len = header.len() as u64;
        Ok(())
    }

    fn goes_on(&mut self, packed: u64, block: u64, _coded: u64, unpacked: u64) -> bool {
        packed + block < unpacked
    }

    fn write_packed(&mut self, bytes: &[u8]) -> Result<()> {
        Ok(self.output.write_all(bytes)?)
    }

    fn restart(&mut self) -> Result<()> {
        self.output
            .seek(SeekFrom::Start(self.header_at + self.header_len))?;
        Ok(())
    }

    fn finish(&mut self, sizes: HeaderPayload) -> Result<()> {
        let header = self.header(sizes)?;
        crate::write_stream::patch_header(
            self.output,
            self.header_at,
            self.header_len,
            &header,
            Error::WriterFailure("legacy file header changed length when patched"),
        )
    }
}

/// A member for an output that cannot seek. Its packed bytes go to a spool
/// on disk; once their sizes are known the header goes out, then the spool.
/// The header is the one [`InPlace`] patches in, so the archive is the same.
struct Spooled<'o, 'm> {
    output: &'o mut dyn Write,
    member: &'m Member<'m>,
    options: WriterOptions,
    header_key: Option<&'m HeaderKey>,
    continues: bool,
    salt: Option<[u8; 8]>,
    spool: Option<crate::streaming::Spool>,
    resources: &'m WriterResources,
}

impl Spooled<'_, '_> {
    fn spool(&mut self) -> Result<&mut crate::streaming::Spool> {
        self.spool.as_mut().ok_or(Error::WriterFailure(
            "spooled member written before it began",
        ))
    }
}

impl StreamedOut for Spooled<'_, '_> {
    fn begin(&mut self, salt: Option<[u8; 8]>, _sizes: HeaderPayload) -> Result<()> {
        self.salt = salt;
        self.spool = Some(crate::streaming::Spool::create(self.resources)?);
        Ok(())
    }

    fn goes_on(&mut self, packed: u64, block: u64, _coded: u64, unpacked: u64) -> bool {
        packed + block < unpacked
    }

    fn write_packed(&mut self, bytes: &[u8]) -> Result<()> {
        Ok(self.spool()?.write_all(bytes)?)
    }

    fn restart(&mut self) -> Result<()> {
        // The stored copy is longer than the attempt, so it overwrites all of it.
        self.spool()?.rewind()
    }

    fn finish(&mut self, sizes: HeaderPayload) -> Result<()> {
        let continuation = self.continues && sizes.method != 0x30;
        let header = member_header(self.member, self.options, continuation, self.salt, sizes)?;
        write_header(self.output, &header, self.header_key)?;
        let mut spool = self.spool.take().ok_or(Error::WriterFailure(
            "spooled member finished before it began",
        ))?;
        if spool.len() != sizes.packed_size {
            return Err(Error::WriterFailure(
                "spooled member is not the size its header gives",
            ));
        }
        spool.copy_to(self.output, self.resources)?;
        Ok(())
    }
}

/// Codes a member into `out` as it reads, storing it instead if the attempt
/// doesn't pay. Charged with `admitted` when the member was let into the
/// budget earlier and for [`streamed_workspace`] here otherwise.
#[allow(clippy::too_many_arguments)]
fn stream_member_admitted(
    out: &mut dyn StreamedOut,
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    data_keys: &mut DataKeys,
    mut solid: Option<SolidLink<'_>>,
    resources: &WriterResources,
    admitted: Option<MemoryPermit>,
    progress: &WorkTracker<'_>,
) -> Result<u8> {
    progress.check()?;
    let unpacked_size = member.unpacked_size()?;
    let len = usize::try_from(unpacked_size)
        .map_err(|_| Error::InvalidArgument("member is larger than this host can hold"))?;
    let permit = match admitted {
        Some(permit) => permit,
        None => {
            let chain = solid.as_ref().and_then(|link| link.encoder.as_ref());
            let ppmd = ppmd_held(member, options, coding, unpacked_size, chain)?;
            resources.acquire_serialising_cancellable(
                streamed_workspace(options, coding, ppmd),
                &|| progress.is_cancelled(),
            )?
        }
    };
    // A member its samples say will not compress is stored without coding
    // any of it, and without choosing an engine for it.
    let judged = samples_judge(member, options, coding)?;
    let sampled_store = judged && samples_say_store(member, options, coding, progress)?;
    // RAR 1.5 and 2.0 have one engine; RAR 2.9 chooses before coding anything.
    let rar29 = match options.target {
        _ if sampled_store => None,
        ArchiveVersion::Rar15 | ArchiveVersion::Rar20 => None,
        _ => {
            let encode_options = rar29_encode_options_for_options(options)?;
            // Forced PPMd with a named filter codes the member on its own, so
            // only it starts a model whatever the chain holds.
            let continues_model = !(options.method == Rar29Method::Ppmd
                && matches!(coding, MemberCoding::Filtered(FilterPolicy::Explicit(_))))
                && matches!(
                    solid.as_ref().and_then(|link| link.encoder.as_ref()),
                    Some(SolidEncoder::Rar29(encoder)) if encoder.has_ppmd_model()
                );
            let models = ppmd_models_for_options(options);
            let models = if continues_model {
                &models[..1]
            } else {
                models
            };
            let engine = streamed_engine(
                member,
                len,
                options,
                coding,
                encode_options,
                models,
                progress,
            )?;
            Some((encode_options, engine))
        }
    };
    let cipher = volumes::CipherPlan::new(options.target, member.password, data_keys)?;
    let mut sizes = HeaderPayload {
        method: compression_method_for_level(options),
        unpacked_size,
        file_crc: 0,
        packed_size: 0,
    };
    out.begin(cipher.salt(), sizes)?;
    // A RAR 1.5 solid member is never swapped for a stored copy, which would
    // break the chain (see `should_store_fallback`), so it goes out whatever
    // it packs to.
    let storable = !(options.target == ArchiveVersion::Rar15 && solid.is_some());
    if !storable {
        out.commit();
    }
    let mut sealed = Sealed::new(cipher.start()?);

    let mut crc = Crc32::new();
    let mut reader = crate::write_progress::CancellableIo {
        inner: member.bytes.open()?,
        progress: progress.reporter(),
    };
    let mut counted = CrcReader {
        inner: &mut reader,
        crc: &mut crc,
        ended: false,
    };
    let mut last = 0usize;
    let mut advance = |position: usize| {
        let delta = position.saturating_sub(last);
        last = last.max(position);
        progress.advance(delta as u64)
    };
    let mut write = |block: &[u8], coded: usize| -> crate::codec::Result<ControlFlow<()>> {
        let size = block.len() as u64;
        if !out.goes_on(sizes.packed_size, size, coded as u64, unpacked_size) && storable {
            return Ok(ControlFlow::Break(()));
        }
        sealed.write(out, block).map_err(|error| match error {
            Error::Cancelled => crate::codec::Error::Cancelled,
            error => crate::codec::Error::Io(Box::new(error)),
        })?;
        sizes.packed_size += size;
        Ok(ControlFlow::Continue(()))
    };
    let unchained_storable = storable && solid.is_none();
    let flow = match rar29 {
        _ if sampled_store => Ok(ControlFlow::Break(())),
        None => match solid.as_mut().and_then(|link| link.encoder.as_mut()) {
            Some(SolidEncoder::Rar15(encoder)) => {
                encoder.encode_member_streamed(&mut counted, len, &mut advance, &mut write)
            }
            Some(SolidEncoder::Rar20(encoder)) => {
                encoder.encode_member_streamed(&mut counted, len, &mut advance, &mut write)
            }
            _ if options.target == ArchiveVersion::Rar15 => Unpack15Encoder::with_options(
                Rar15EncodeOptions::for_level(options.compression_level),
            )
            .encode_member_streamed(&mut counted, len, &mut advance, &mut write),
            // Noise is stored without coding it first: the attempt would only
            // learn that at the end, which for gigabytes is half an hour.
            // A member the shared samples judged has had this probe already
            // if it needed one.
            _ if unchained_storable
                && !judged
                && rar20_samples_expand(member, len, options, progress)? =>
            {
                Ok(ControlFlow::Break(()))
            }
            _ => unpack20_encode_streamed(
                &mut counted,
                len,
                rar20_encode_options_for_options(options)?,
                &mut advance,
                &mut write,
            ),
        },
        Some((encode_options, engine)) => {
            let idle = std::sync::Mutex::new(rar29_streamed_idle_while_searching(
                options,
                coding,
                encode_options,
                permit.bytes(),
            ));
            let mut choose =
                |segment: &[u8], start: usize| -> crate::codec::Result<Vec<FilterSpec>> {
                    if !crate::filter_search::search_applies_throughout(segment) {
                        return Ok(Vec::new());
                    }
                    // Only the choice is kept, so the lazy parse measures it,
                    // a piece at a time as a member held whole is searched.
                    rar29_piece_filters(
                        segment,
                        start,
                        encode_options,
                        SearchEffort::for_options(options),
                        RAR29_FILTER_SEARCH_BYTES,
                        &|| progress.is_cancelled(),
                        &|bytes| LentRoom::take(&idle, bytes, resources),
                    )
                    .map_err(|error| crate::codec::Error::Io(Box::new(error)))
                };
            let explicit = match coding {
                MemberCoding::Filtered(FilterPolicy::Explicit(filter)) => Some(filter),
                _ => None,
            };
            // A named filter is applied to every segment the search would have chosen for.
            let mut named = explicit
                .map(|filter| named_filter_segments(len, filter.clone()))
                .transpose()
                .map_err(map_codec_cancel)?;
            // Forced PPMd filters too, and codes the member on its own as it
            // does in memory, leaving a chain's history and model as they were.
            // A PPMd trial's winner is unfiltered, as its candidate in memory is.
            let ppmd_filter = explicit.filter(|_| options.method == Rar29Method::Ppmd);
            let mut own = None;
            let encoder = match solid
                .as_mut()
                .and_then(|link| link.encoder.as_mut())
                .filter(|_| ppmd_filter.is_none())
            {
                Some(SolidEncoder::Rar29(encoder)) => encoder,
                _ => own.insert(Box::new(Unpack29Encoder::with_options(encode_options))),
            };
            match engine {
                StreamedEngine::Lz { filter_search } => encoder.encode_lz_streamed(
                    &mut counted,
                    len,
                    match (named.as_mut(), filter_search) {
                        (Some(named), _) => Some(named),
                        (None, true) => Some(&mut choose),
                        (None, false) => None,
                    },
                    &mut advance,
                    &mut write,
                ),
                StreamedEngine::Ppmd { escapes, size } => encoder.encode_ppmd_streamed(
                    &mut counted,
                    len,
                    escapes,
                    ppmd_filter.cloned(),
                    size,
                    &mut advance,
                    &mut write,
                ),
            }
        }
    }
    .map_err(|error| match counted.ended {
        true => Error::SourceChanged("entry source size changed while compressing"),
        false => map_codec_cancel(error),
    })?;

    if flow.is_continue() {
        crate::write_stream::check_source_length(
            &mut reader,
            unpacked_size,
            unpacked_size,
            "entry source size changed while compressing",
        )?;
        sealed.finish(out)?;
        sizes.file_crc = crc.finish();
        sizes.packed_size = cipher.packed_len(sizes.packed_size)?;
    } else {
        // Storing a member ends the chain, as it does in memory.
        if let Some(link) = solid {
            *link.encoder = Some(SolidEncoder::for_target(options)?);
        }
        const CHANGED: &str = "entry source size changed while writing";
        out.restart()?;
        let mut crc = Crc32::new();
        let mut source = member.bytes.open()?;
        let mut sealed = Sealed::new(cipher.start()?);
        let mut chunk = vec![0; 64 * 1024];
        let mut remaining = unpacked_size;
        while remaining != 0 {
            let want = remaining.min(chunk.len() as u64) as usize;
            let chunk = &mut chunk[..want];
            crate::write_stream::read_source_exact(&mut source, chunk, CHANGED)?;
            progress.check()?;
            crc.update(chunk);
            sealed.write(out, chunk)?;
            remaining -= want as u64;
        }
        crate::write_stream::check_source_length(
            &mut source,
            unpacked_size,
            unpacked_size,
            CHANGED,
        )?;
        sealed.finish(out)?;
        progress.advance(unpacked_size.saturating_sub(last as u64));
        sizes = HeaderPayload {
            method: 0x30,
            unpacked_size,
            file_crc: crc.finish(),
            packed_size: cipher.packed_len(unpacked_size)?,
        };
    }
    out.finish(sizes)?;
    Ok(sizes.method)
}

/// Whether a member is one its samples can judge (#509), as a RAR 5 member is.
///
/// Only an independent member of [`crate::incompressible::MIN_MEMBER`] or more
/// is sampled. One in a solid chain is coded against the members before it, so
/// a sample coded alone says nothing about what it packs to there, and storing
/// it would end the chain. A filter the caller named is applied whatever it
/// does to the size, as it is when the sizes are compared after coding. A
/// rewrite's sources are staged a window at a time, in order, and opening one
/// ahead to sample it can need staging the members before it still hold.
fn samples_judge(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
) -> Result<bool> {
    if member.is_directory || member.is_symlink {
        return Ok(false);
    }
    crate::incompressible::screens(
        coding,
        options.compression_level,
        options.features.solid,
        member.bytes.source(),
        || member.unpacked_size(),
    )
    .map(|len| len.is_some())
}

/// Whether to store a member without coding it, judged from samples of it.
///
/// RAR 2.0 keeps its own probe beside the shared one where it applies. Its
/// samples are a dictionary long, so they see data that repeats further apart
/// than a shared sample reaches, and a member is stored only when both say so.
fn samples_say_store(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    progress: &WorkTracker<'_>,
) -> Result<bool> {
    if member.is_directory || member.is_symlink {
        return Ok(false);
    }
    let store = crate::legacy_write::samples_say_store(
        coding,
        options.compression_level,
        options.features.solid,
        &member.bytes,
        || member.unpacked_size(),
        progress,
        |sample| probe_packed_len(options.target, sample, &|| progress.is_cancelled()),
    )?;
    if !store || options.target != ArchiveVersion::Rar20 {
        return Ok(store);
    }
    let len = usize::try_from(member.unpacked_size()?)
        .map_err(|_| Error::InvalidArgument("member is larger than this host can hold"))?;
    match rar20_probe_sample(len, options)? {
        Some(_) => rar20_samples_expand(member, len, options, progress),
        None => Ok(true),
    }
}

/// What a probe sample packs to coded on its own at level 1, unfiltered: the
/// cheapest coding each format has, and about the least any level saves.
fn probe_packed_len(
    target: ArchiveVersion,
    sample: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<usize> {
    let mut poll = |_| !cancelled();
    // No match reaches past the sample, so no window is sized beyond it.
    let reach = sample.len().max(1);
    let packed = match target {
        ArchiveVersion::Rar15 => unpack15_encode_with_options_and_progress(
            sample,
            Rar15EncodeOptions::for_level(Some(1)),
            &mut poll,
        ),
        ArchiveVersion::Rar20 => unpack20_encode_auto_with_options_and_progress(
            sample,
            rar20_encode_options_for_level(Some(1))?.with_max_match_distance(reach),
            &mut poll,
        ),
        ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40 => {
            // Every level asks the same question, so the probe looks at every
            // byte whichever level is writing.
            unpack29_encode_with_options_and_progress(
                sample,
                rar29_encode_options_for_level(Some(1))?
                    .with_skip_literal_runs(None)
                    .with_max_match_distance(reach),
                &mut poll,
            )
        }
        target => return Err(Error::UnsupportedVersion(target)),
    }
    .map_err(map_codec_cancel)?;
    Ok(packed.len())
}

/// Samples a streamed RAR 2.0 member codes before it is coded whole.
const RAR20_PROBE_SAMPLES: usize = 4;

/// How long each of RAR 2.0's own samples is: a dictionary.
fn rar20_probe_len(encode_options: Rar20EncodeOptions) -> usize {
    encode_options.max_match_distance.max(64 * 1024)
}

/// How long each of RAR 2.0's own samples of a member is, or `None` for a
/// member under sixteen samples' worth, which that probe leaves alone.
fn rar20_probe_sample(len: usize, options: WriterOptions) -> Result<Option<usize>> {
    let sample = rar20_probe_len(rar20_encode_options_for_options(options)?);
    Ok((len >= sample.saturating_mul(4 * RAR20_PROBE_SAMPLES)).then_some(sample))
}

/// Whether every sample of a large RAR 2.0 member packs no smaller than it
/// is, so the member would be stored after coding it all.
///
/// Each sample is a dictionary long, so it holds every distance a match could
/// reach and data that repeats at long range still shrinks. They sit at the
/// middle of each quarter, so a compressible stretch after a noisy start is
/// still seen, and the first that shrinks ends the probe. A member under
/// sixteen samples' worth is coded whole, which costs little anyway.
fn rar20_samples_expand(
    member: &Member<'_>,
    len: usize,
    options: WriterOptions,
    progress: &WorkTracker<'_>,
) -> Result<bool> {
    let encode_options = rar20_encode_options_for_options(options)?;
    let Some(sample) = rar20_probe_sample(len, options)? else {
        return Ok(false);
    };
    let mut source = member.bytes.open()?;
    let mut bytes = vec![0; sample];
    let stride = len / RAR20_PROBE_SAMPLES;
    for index in 0..RAR20_PROBE_SAMPLES {
        progress.check()?;
        let start = index * stride + (stride - sample) / 2;
        source.seek(SeekFrom::Start(start as u64))?;
        crate::write_stream::read_source_exact(
            &mut source,
            &mut bytes,
            "entry source size changed while compressing",
        )?;
        let packed =
            unpack20_encode_auto_with_options_and_progress(&bytes, encode_options, &mut |_| {
                !progress.is_cancelled()
            })
            .map_err(map_codec_cancel)?;
        if packed.len() < bytes.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A solid run a streamed member codes on from, and whether its header says so.
struct SolidLink<'a> {
    encoder: &'a mut Option<SolidEncoder>,
    continues: bool,
}

/// Encrypts whole cipher blocks as they arrive and pads the last one.
struct Sealed {
    cipher: Option<volumes::Cipher>,
    pending: Vec<u8>,
}

impl Sealed {
    fn new(cipher: Option<volumes::Cipher>) -> Self {
        Self {
            cipher,
            pending: Vec::new(),
        }
    }

    fn write(&mut self, output: &mut dyn StreamedOut, bytes: &[u8]) -> Result<()> {
        let Some(cipher) = &mut self.cipher else {
            return output.write_packed(bytes);
        };
        self.pending.extend_from_slice(bytes);
        let whole = self.pending.len() & !15;
        cipher.encrypt(&mut self.pending[..whole]);
        output.write_packed(&self.pending[..whole])?;
        self.pending.drain(..whole);
        Ok(())
    }

    fn finish(mut self, output: &mut dyn StreamedOut) -> Result<()> {
        if let Some(cipher) = &mut self.cipher {
            if !self.pending.is_empty() {
                if cipher.pads() {
                    self.pending.resize(16, 0);
                }
                cipher.encrypt(&mut self.pending);
                output.write_packed(&self.pending)?;
            }
        }
        Ok(())
    }
}

/// `ended` tells a source that shrank apart from any other read failure.
struct CrcReader<'a, R: Read + ?Sized> {
    inner: &'a mut R,
    crc: &'a mut Crc32,
    ended: bool,
}

impl<R: Read + ?Sized> Read for CrcReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.ended |= read == 0 && !buffer.is_empty();
        self.crc.update(&buffer[..read]);
        Ok(read)
    }
}

/// Writes one member's header and payload, encrypting either if asked.
#[allow(clippy::too_many_arguments)]
fn write_member(
    sink: &mut CancellableOutput<'_, '_>,
    member: &Member<'_>,
    encoded: EncodedMember<'_>,
    options: WriterOptions,
    solid_continuation: bool,
    header_key: Option<&HeaderKey>,
    data_keys: &mut DataKeys,
    progress: &WorkTracker<'_>,
    resources: &WriterResources,
) -> Result<()> {
    // The member's charge goes once it is written.
    let _held = encoded.held;
    let target = options.target;
    let reporter = progress.reporter();
    crate::write_progress::check_cancelled(reporter)?;
    let Some(file_crc) = encoded.file_crc else {
        return copy_in_place(
            sink,
            member,
            encoded.unpacked_size,
            options,
            header_key,
            data_keys,
            progress,
        );
    };
    let output = sink.writer();
    let mut payload = encoded.payload;
    let cipher = volumes::CipherPlan::new(target, member.password, data_keys)?;
    if let MemberPayload::Packed(packed) = &mut payload {
        cipher.encrypt_packed(packed, reporter)?;
    }
    let packed_size = cipher.packed_len(payload.size(encoded.unpacked_size))?;
    let header = member_header(
        member,
        options,
        solid_continuation,
        cipher.salt(),
        HeaderPayload {
            method: encoded.method,
            unpacked_size: encoded.unpacked_size,
            file_crc,
            packed_size,
        },
    )?;
    write_header(output, &header, header_key)?;
    match payload {
        MemberPayload::Copied(_) | MemberPayload::Borrowed(_) if member.password.is_some() => {
            let mut stream = volumes::PackedStream::open(
                &member.bytes,
                encoded.unpacked_size,
                &cipher,
                reporter,
                None,
            )?;
            stream.copy(packed_size, output)?;
            if stream.unpacked_crc() != file_crc {
                return Err(Error::SourceChanged(
                    "entry source contents changed while writing",
                ));
            }
            Ok(())
        }
        MemberPayload::Copied(_) => {
            let mut checksum = Crc32::new();
            payload.write_to(
                &mut CrcWriter {
                    inner: output,
                    crc: &mut checksum,
                },
                packed_size,
                resources,
            )?;
            if checksum.finish() != file_crc {
                return Err(Error::SourceChanged(
                    "entry source contents changed while writing",
                ));
            }
            Ok(())
        }
        _ => payload.write_to(output, packed_size, resources),
    }
}

/// Writes a member whose packed data is copied from another archive as it
/// is, behind a header written again with the source's coding fields.
fn write_copied_member(
    sink: &mut CancellableOutput<'_, '_>,
    member: &Member<'_>,
    options: WriterOptions,
    header_key: Option<&HeaderKey>,
    progress: &WorkTracker<'_>,
    resources: &WriterResources,
) -> Result<()> {
    let copied = member
        .copied
        .expect("only copied members are written as copied");
    progress.check()?;
    let packed_size = copied.range.len() as u64;
    let mut flags = writer_file_flags(None, member.file_comment, false);
    if copied.encrypted {
        flags |= FHD_PASSWORD;
    }
    if copied.salt.is_some() {
        flags |= FHD_SALT;
    }
    let header = file_header(
        member,
        options.target,
        flags,
        copied.dictionary_flags,
        copied.salt,
        HeaderPayload {
            method: copied.method,
            unpacked_size: copied.unpacked_size,
            file_crc: copied.file_crc,
            packed_size,
        },
        Some(copied.unpack_version),
    )?;
    let output = sink.writer();
    write_header(output, &header, header_key)?;
    crate::write_stream::copy_packed_range(
        &copied.source,
        copied.range.clone(),
        output,
        resources,
    )?;
    if !progress.advance(copied.unpacked_size) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

/// Patching the CRC in lets a seekable output read the source once.
fn copy_in_place(
    sink: &mut CancellableOutput<'_, '_>,
    member: &Member<'_>,
    unpacked_size: u64,
    options: WriterOptions,
    header_key: Option<&HeaderKey>,
    data_keys: &mut DataKeys,
    work: &WorkTracker<'_>,
) -> Result<()> {
    let Some(output) = sink.as_seekable() else {
        return Err(Error::WriterFailure(
            "legacy member CRC left to patch on an output that cannot seek",
        ));
    };
    let cipher = volumes::CipherPlan::new(options.target, member.password, data_keys)?;
    let mut sizes = HeaderPayload {
        method: 0x30,
        unpacked_size,
        file_crc: 0,
        packed_size: cipher.packed_len(unpacked_size)?,
    };
    let mut out = InPlace {
        output,
        member,
        options,
        header_key,
        continues: false,
        salt: None,
        header_at: 0,
        header_len: 0,
    };
    out.begin(cipher.salt(), sizes)?;
    let mut stream = volumes::PackedStream::open(
        &member.bytes,
        unpacked_size,
        &cipher,
        work.reporter(),
        Some(work),
    )?;
    stream.copy(sizes.packed_size, out.output)?;
    sizes.file_crc = stream.unpacked_crc();
    out.finish(sizes)
}

/// Splits one member across a volume set. No volume is longer than
/// `volume_size` bytes, headers and end-of-archive block included, as RAR's
/// own `-v` switch counts them.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_stored_volumes(
    entry: StoredEntry<'_>,
    options: WriterOptions,
    volume_size: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut sink = crate::volume_sink::CollectedVolumes::new();
    volumes::split_members(
        &[Member::from_stored(&entry)],
        options,
        &MemberCoding::Stored,
        None,
        volume_size,
        &mut sink,
        &WriterResources::default(),
        None,
    )?;
    Ok(sink.take())
}

/// Splits one member across a volume set. No volume is longer than
/// `volume_size` bytes, headers and end-of-archive block included, as RAR's
/// own `-v` switch counts them.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_volumes(
    entry: FileEntry<'_>,
    options: WriterOptions,
    volume_size: usize,
) -> Result<Vec<Vec<u8>>> {
    write_compressed_volumes_with_progress(entry, options, volume_size, None)
}

#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_volumes_with_progress(
    entry: FileEntry<'_>,
    options: WriterOptions,
    volume_size: usize,
    progress: Option<&dyn WriteProgress>,
) -> Result<Vec<Vec<u8>>> {
    let mut sink = crate::volume_sink::CollectedVolumes::new();
    volumes::split_members(
        &[Member::from_file(&entry)],
        options,
        &MemberCoding::Compressed,
        None,
        volume_size,
        &mut sink,
        &WriterResources::default(),
        progress,
    )?;
    Ok(sink.take())
}

/// Writes each volume to `sink` as it fills; a large RAR 2.9-4.x member's packed form is not held.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_compressed_volumes_to(
    entry: FileEntry<'_>,
    options: WriterOptions,
    volume_size: usize,
    sink: &mut dyn crate::volume_sink::VolumeSink,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    volumes::split_members(
        &[Member::from_file(&entry)],
        options,
        &MemberCoding::Compressed,
        None,
        volume_size,
        sink,
        &WriterResources::default(),
        progress,
    )
}

/// Everything this writer refuses, in one place, before anything is written.
fn validate_plan(
    options: WriterOptions,
    shape: PlanShape,
    has_archive_comment: bool,
    has_file_comment: bool,
) -> Result<()> {
    if options.archive_comment_metadata.is_some()
        && (!has_archive_comment || uses_old_style_archive_comment(options.target))
    {
        return Err(Error::InvalidArgument(
            "retained archive comment metadata requires a CMT archive comment",
        ));
    }
    if options.target.family() != crate::version::ArchiveFamily::Rar15To40 {
        return Err(Error::UnsupportedVersion(options.target));
    }
    crate::write_plan::validate_features(options.target, options.features, shape)?;
    crate::write_plan::validate_compression_level(options.target, options.compression_level)?;
    if options.method == Rar29Method::Ppmd {
        crate::write_plan::validate_option(options.target, WriterOption::CompressionMethod, shape)?;
    }
    // A filter policy routes the member through the RAR 2.9 engine, so the
    // formats without one have to be turned away here.
    if shape.filtered {
        crate::write_plan::validate_option(options.target, WriterOption::Filter, shape)?;
    }
    let _ = dictionary_flags_for_options(options)?;
    if let Some(percent) = options.recovery_percent {
        crate::write_plan::validate_option(options.target, WriterOption::RecoveryRecord, shape)?;
        if !(1..=100).contains(&percent) {
            return Err(Error::InvalidArgument(
                "recovery percent must be in 1..=100",
            ));
        }
    }
    if has_archive_comment {
        crate::write_plan::validate_option(options.target, WriterOption::ArchiveComment, shape)?;
    }
    if has_file_comment {
        crate::write_plan::validate_option(options.target, WriterOption::FileComment, shape)?;
    }
    Ok(())
}

/// RAR 2.9 levels, as the LZ parse each one runs.
///
/// Each level parses at least as well as the one below.
///
/// Lazy matching costs little time, so it starts at level 2. Greedy past
/// eight candidates loses to level 1 on long repeats: the deeper search finds
/// a far match that scores better than the repeat offset it displaces, and
/// pays for it on every period after. The shortest-path parse costs several
/// times the lazy parse, so it takes the top two levels, which differ in how
/// far they search and how often they re-price.
///
/// From level 3 the lazy parse also takes the short matches its chains cannot
/// offer (see `NearMatches`). Levels 1 and 2 take them too, for what their
/// chains miss: they walk few enough candidates that a long member's chains
/// key on six bytes (see `LONG_KEY_MAX_CANDIDATES`).
///
/// Levels 1 and 2 also skip through literal runs in blocks that look random
/// (see `EncodeOptions::skip_literal_runs`), and search for filters less (see
/// `SearchEffort`). On already-compressed data the parse would otherwise walk
/// a chain of collisions at every byte. Level 1 starts skipping after 16
/// misses in a row, level 2 after 128, because level 2 has to stay smaller
/// than `-m2` and the misses cost it bytes.
///
/// An absent level keeps the lazy parse at 128 candidates rather than paying
/// for level 5's.
fn rar29_encode_options_for_level(level: Option<u8>) -> Result<Rar29EncodeOptions> {
    let options = match level {
        None => Rar29EncodeOptions::new(128)
            .with_lazy_matching(true)
            .with_near_matches(true),
        Some(0) => Rar29EncodeOptions::new(0),
        Some(1) => Rar29EncodeOptions::new(8).with_skip_literal_runs(Some(16)),
        Some(2) => Rar29EncodeOptions::new(16)
            .with_lazy_matching(true)
            .with_skip_literal_runs(Some(128)),
        Some(3) => Rar29EncodeOptions::new(64)
            .with_lazy_matching(true)
            .with_near_matches(true),
        Some(4) => Rar29EncodeOptions::new(64)
            .with_lazy_matching(true)
            .with_near_matches(true)
            .with_optimal_parse_passes(1),
        Some(5) => Rar29EncodeOptions::new(128)
            .with_lazy_matching(true)
            .with_near_matches(true)
            .with_optimal_parse_passes(3),
        Some(_) => {
            return Err(Error::InvalidArgument(
                "RAR compression level must be in the range 0..5",
            ))
        }
    };
    // Level 1 is the fast one and keeps one table per block.
    let split_blocks = level.is_none_or(|level| level >= 2);
    Ok(options
        .with_lazy_lookahead(1)
        .with_block_size(RAR29_LZ_BLOCK_SIZE)
        .with_split_blocks(split_blocks))
}

fn rar29_encode_options_for_options(options: WriterOptions) -> Result<Rar29EncodeOptions> {
    Ok(rar29_encode_options_for_level(options.compression_level)?
        .with_max_match_distance(dictionary_size_for_options(options)))
}

/// RAR 2.0 levels: which parse, how many candidates it searches per position,
/// how far a greedy parse looks ahead, and how many extra priced passes.
///
/// The shortest-path parse searches a tree, not a chain, so a few candidates
/// find most of what it can use, and a greedy parse gets nowhere near it at
/// any depth. Past that, more candidates and passes buy little, which is all
/// levels 4 and 5 can still offer; they are spaced by time, as evenly as the
/// levels below. A greedy parse is the faster choice at levels 1 and 2, and
/// there looking one byte ahead with twice the candidates beats looking two
/// ahead in the same time. The shortest path keeps two: its greedy first pass
/// only seeds the prices, and two seeds better on most classes.
fn rar20_encode_options_for_level(level: Option<u8>) -> Result<Rar20EncodeOptions> {
    let level = level.unwrap_or(RAR20_DEFAULT_LEVEL);
    let (candidates, lookahead, shortest_path, extra_passes) = match level {
        0 => return Ok(Rar20EncodeOptions::new(0)),
        1 => (32, 1, false, 0),
        2 => (128, 1, false, 0),
        3 => (16, 2, true, 0),
        4 => (64, 2, true, 1),
        5 => (256, 2, true, 2),
        _ => {
            return Err(Error::InvalidArgument(
                "RAR compression level must be in the range 0..5",
            ))
        }
    };
    Ok(Rar20EncodeOptions::new(candidates)
        .with_lazy_matching(true)
        .with_lazy_lookahead(lookahead)
        .with_optimal_parse(shortest_path)
        .with_extra_priced_passes(extra_passes)
        // The audio trial is a second encode of the member, which is the one
        // thing level 1 is trying not to pay for.
        .with_try_audio(level > 1))
}

fn rar20_encode_options_for_options(options: WriterOptions) -> Result<Rar20EncodeOptions> {
    Ok(rar20_encode_options_for_level(options.compression_level)?
        .with_max_match_distance(dictionary_size_for_options(options)))
}

fn rar20_solid_encode_options(options: WriterOptions) -> Result<Rar20EncodeOptions> {
    let level = options.compression_level.unwrap_or(RAR20_DEFAULT_LEVEL);
    let mut encode = rar20_encode_options_for_options(options)?;
    // The solid chain keeps fixed tables and only runs the greedy parse.
    // Shorter match codes give the higher levels smaller blocks in one pass.
    encode.compact_solid_table = level >= 3;
    if level == 4 {
        encode.max_match_candidates = 32;
    }
    Ok(encode)
}

/// RAR 1.5 levels. Level 5 takes the priced parse RAR 1.4's level 5 has,
/// since the two formats share the coder.
/// The smallest and largest dictionary worth declaring for a target.
///
/// RAR 1.5 and older ignore the field: their decoders have a fixed window, and
/// measuring confirms the packed size does not move with it, so those stay
/// pinned. WinRAR 1.54 writes 64K in every archive we have from it.
fn dictionary_range(target: ArchiveVersion) -> (usize, usize) {
    match target {
        ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40 => {
            (128 * 1024, RAR29_MAX_DICTIONARY_SIZE)
        }
        ArchiveVersion::Rar20 => (64 * 1024, RAR29_MAX_DICTIONARY_SIZE),
        _ => (64 * 1024, 64 * 1024),
    }
}

/// The smallest dictionary the format encodes that reaches past `content`, so a
/// match can span everything the window is meant to cover.
///
/// Picking one number for every archive is the wrong shape: too small loses
/// half the ratio on content whose repeats sit far apart, and too large costs a
/// decoder memory it never needs for a thirty byte file. WinRAR sizes it to the
/// data, and reading the dictionary bits out of its own archives against their
/// largest member shows exactly this rule:
///
/// ```text
/// content   130048   196608   262144   705644   1048576
/// declared    128K     256K     512K    1024K     2048K
/// ```
fn fitted_dictionary_size(target: ArchiveVersion, content: u64) -> usize {
    let (floor, cap) = dictionary_range(target);
    // A test caps the window on its own thread, so a member crosses a
    // segment of the streamed parse without coding 16 MiB in a debug build.
    #[cfg(test)]
    let cap = cap.min(builder_path_tests::DICTIONARY_CAP.get());
    let mut size = floor;
    while size < cap && size as u64 <= content {
        size *= 2;
    }
    size
}

fn rar29_default_dictionary_size(target: ArchiveVersion) -> usize {
    match target {
        ArchiveVersion::Rar29 => 1024 * 1024,
        ArchiveVersion::Rar30 | ArchiveVersion::Rar40 => 128 * 1024,
        _ => 64 * 1024,
    }
}

fn dictionary_size_for_options(options: WriterOptions) -> usize {
    options
        .dictionary_size
        .unwrap_or_else(|| rar29_default_dictionary_size(options.target))
}

fn dictionary_flags_for_options(options: WriterOptions) -> Result<u16> {
    dictionary_flags_for_size(dictionary_size_for_options(options))
}

pub(crate) fn validate_dictionary_size(size: u64) -> Result<()> {
    dictionary_flags_for_size(usize::try_from(size).unwrap_or(usize::MAX)).map(|_| ())
}

fn dictionary_flags_for_size(size: usize) -> Result<u16> {
    let bits =
        match size {
            0x1_0000 => 0,
            0x2_0000 => 1,
            0x4_0000 => 2,
            0x8_0000 => 3,
            0x10_0000 => 4,
            0x20_0000 => 5,
            0x40_0000 => 6,
            _ => return Err(Error::InvalidArgument(
                "RAR 1.5-4.x dictionary size must be one of 64K, 128K, 256K, 512K, 1M, 2M, or 4M",
            )),
        };
    Ok((bits as u16) << 5)
}

// Callers have passed `validate_plan`, including compression-level validation.
/// Whether a solid chain is running once this member is written, so the next
/// compressed one is flagged as continuing it.
///
/// Storing a member rebuilds the encoder, so the chain ends there. An empty
/// member that the encoder wrote nothing for leaves the chain as it was:
/// readers pass over an empty payload without advancing their decoder.
/// RAR 2.9 does code an empty member, though, and its bytes move the encoder
/// on, so like RAR's own writer the member after it continues the chain.
/// Flagging that member as a fresh start sent it as a continuation of tables
/// no reader had, whenever the empty member was the first in the chain.
pub(super) fn solid_chain_runs_on(
    running: bool,
    is_directory: bool,
    method: u8,
    unpacked_size: u64,
    wrote_bytes: bool,
) -> bool {
    if is_directory {
        running
    } else if method == 0x30 {
        false
    } else {
        running || unpacked_size != 0 || wrote_bytes
    }
}

fn compression_method_for_level(options: WriterOptions) -> u8 {
    let Some(level) = options.compression_level else {
        return 0x33;
    };
    0x30 + level
}

enum SolidEncoder {
    Rar15(Box<Unpack15Encoder>),
    Rar20(Unpack20Encoder),
    Rar29(Box<Unpack29Encoder>),
}

impl SolidEncoder {
    fn for_target(options: WriterOptions) -> Result<Self> {
        let encoder = match options.target {
            ArchiveVersion::Rar15 => Self::Rar15(Box::new(Unpack15Encoder::with_options(
                Rar15EncodeOptions::for_level(options.compression_level),
            ))),
            ArchiveVersion::Rar20 => Self::Rar20(Unpack20Encoder::with_options(
                rar20_solid_encode_options(options)?,
            )),
            ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40 => {
                Self::Rar29(Box::new(
                    Unpack29Encoder::with_options(rar29_encode_options_for_options(options)?)
                        .with_ppmd_sizes(ppmd_models_for_options(options)),
                ))
            }
            _ => return Err(Error::UnsupportedVersion(options.target)),
        };
        Ok(encoder)
    }

    /// The encoder a solid run starts with, its PPMd model already chosen.
    ///
    /// A chain keeps the model its first PPMd member starts, and what suits
    /// that member need not suit the run. So the start of the run,
    /// up to [`CHAIN_PPMD_TRIAL_BYTES`], is coded once under each model the
    /// level tries, and the run keeps the model that coded it smallest, earlier
    /// on a tie. A run that fits is coded exactly as its winner was, so a level
    /// that tries more models can't pack it larger. A run that starts with a
    /// member that size or larger leaves the choice to that member, which is
    /// the same choice, and so does a run with only one model to try.
    fn for_chain(
        members: &[Member<'_>],
        options: WriterOptions,
        coding: &MemberCoding,
        stream_above: Option<u64>,
        resources: &WriterResources,
        progress: &WorkTracker<'_>,
    ) -> Result<Self> {
        let encoder = Self::for_target(options)?;
        let models = ppmd_models_for_options(options);
        let codes_ppmd = options.method == Rar29Method::Ppmd || trials_engines(options);
        if !matches!(encoder, Self::Rar29(_))
            || models.len() < 2
            || !codes_ppmd
            || !coding.compresses()
        {
            return Ok(encoder);
        }
        let mut trial = 0usize;
        let mut trial_bytes = 0u64;
        for member in members {
            let streams = match stream_above {
                Some(above) => streams_member(member, options, coding, above)?,
                None => false,
            };
            let len = member.unpacked_size()?;
            let limit = CHAIN_PPMD_TRIAL_BYTES;
            // A test lowers the trial on its own thread, so a member too long
            // for it doesn't take a megabyte of PPMd coding at every level.
            #[cfg(test)]
            let limit = limit.min(CHAIN_PPMD_TRIAL_CAP.get());
            if streams || trial_bytes >= limit || len >= limit {
                break;
            }
            trial_bytes += len;
            trial += 1;
        }
        if trial < 2 {
            return Ok(encoder);
        }
        // The trial's coding is thrown away, so it moves no progress bar, but
        // cancelling still stops it.
        struct CancelOnly<'a>(Option<ProgressReporter<'a>>);
        impl WriteProgress for CancelOnly<'_> {
            fn report(&self, _event: WriteProgressEvent<'_>) {}
            fn is_cancelled(&self) -> bool {
                self.0.is_some_and(ProgressReporter::is_cancelled)
            }
        }
        let quiet = CancelOnly(progress.reporter());
        let quiet = WorkTracker::new(
            Some(ProgressReporter(&quiet)),
            WriteOperation::Compression,
            u64::MAX,
        );
        let mut best: Option<(u64, usize)> = None;
        for index in 0..models.len() {
            let mut chain = Some(Self::Rar29(Box::new(
                Unpack29Encoder::with_options(rar29_encode_options_for_options(options)?)
                    .with_ppmd_sizes(&models[index..=index]),
            )));
            let mut packed = 0u64;
            for member in &members[..trial] {
                let encoded = encode_member(
                    member, options, coding, &mut chain, false, resources, &quiet,
                )
                .map_err(|error| {
                    crate::write_stream::member_error(error, member.name, "preparing")
                })?;
                packed += encoded.payload.size(encoded.unpacked_size);
            }
            if best.is_none_or(|(smallest, _)| packed < smallest) {
                best = Some((packed, index));
            }
            // A run no member of which went PPMd codes the same under any model.
            let ppmd = matches!(&chain, Some(Self::Rar29(chain)) if chain.has_ppmd_model());
            if index == 0 && !ppmd {
                return Ok(encoder);
            }
        }
        let index = best.map_or(0, |(_, index)| index);
        Ok(Self::Rar29(Box::new(
            Unpack29Encoder::with_options(rar29_encode_options_for_options(options)?)
                .with_ppmd_sizes(&models[index..=index]),
        )))
    }
}

/// How much of a solid run [`SolidEncoder::for_chain`] codes under each PPMd model.
const CHAIN_PPMD_TRIAL_BYTES: u64 = 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// The most of a solid run [`SolidEncoder::for_chain`] tries on this thread.
    static CHAIN_PPMD_TRIAL_CAP: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

struct EncodedPayload {
    data: Vec<u8>,
    method: u8,
}

impl EncodedPayload {
    /// Store the member: it is written from its own bytes, so this holds none.
    fn stored() -> Self {
        Self {
            data: Vec::new(),
            method: 0x30,
        }
    }

    /// What the payload puts in the archive for a member of `plain` bytes.
    fn packed_len(&self, plain: usize) -> usize {
        if self.method == 0x30 {
            plain
        } else {
            self.data.len()
        }
    }
}

/// Codes a filtered member, continuing the solid chain when there is one.
fn encode_filtered_payload(
    data: &[u8],
    policy: &FilterPolicy,
    options: WriterOptions,
    solid_encoder: &mut Option<SolidEncoder>,
    progress: Option<&WorkTracker<'_>>,
    resources: Option<&WriterResources>,
) -> Result<EncodedPayload> {
    let lz_method = compression_method_for_level(options);
    // A named filter under forced PPMd is the one request the chain cannot
    // take: its PPMd side codes no filters, and coding the member LZ instead
    // would quietly overrule a flag the caller set.
    let forced_ppmd_filter =
        options.method == Rar29Method::Ppmd && matches!(policy, FilterPolicy::Explicit(_));
    let encoder = match (
        lz_method != 0x30 && !forced_ppmd_filter,
        solid_encoder.as_mut(),
    ) {
        (true, Some(SolidEncoder::Rar29(encoder))) => encoder,
        _ => {
            let payload = encode_rar29_policy_filtered_payload(
                data,
                policy,
                options.method,
                rar29_encode_options_for_options(options)?,
                lz_method,
                ppmd_trial_pays(lz_method.saturating_sub(0x30)),
                progress,
                resources,
            )?;
            return stored_unless_smaller(data, payload, options, solid_encoder);
        }
    };

    // An empty member has no range to filter, and `--no-filter` asked for none,
    // but both still go through the chain's encoder like any other member.
    // Coding either one on its own would leave the encoder's history in place
    // while the headers said the chain had ended, so the member after it would
    // be coded against a dictionary its own flags told the decoder to discard.
    let mut last = 0usize;
    let mut advance = |position: usize| {
        let delta = position.saturating_sub(last);
        last = last.max(position);
        progress.is_none_or(|work| work.advance(delta as u64))
    };
    let packed = match policy {
        FilterPolicy::Explicit(filter) if !data.is_empty() => encoder
            .encode_member_with_filters_and_progress(
                data,
                0,
                std::slice::from_ref(filter),
                Some(&mut advance),
            )
            .map_err(map_codec_cancel)?,
        // Naming a filter, or none, says nothing about which engine should code
        // the member.
        FilterPolicy::Explicit(_) | FilterPolicy::None => {
            encode_rar29_chain_member(data, options, encoder, false, &mut advance)?
        }
        FilterPolicy::Auto => {
            encode_rar29_chain_member(data, options, encoder, true, &mut advance)?
        }
    };

    stored_unless_smaller(
        data,
        EncodedPayload {
            data: packed,
            method: lz_method,
        },
        options,
        solid_encoder,
    )
}

/// Stores a member its coding did not shrink, filtered or not, as the
/// streamed writer does once the packed bytes reach the member's size.
///
/// In a chain this rebuilds the encoder, so the chain ends here and the member
/// after it starts a new one.
fn stored_unless_smaller(
    data: &[u8],
    payload: EncodedPayload,
    options: WriterOptions,
    solid_encoder: &mut Option<SolidEncoder>,
) -> Result<EncodedPayload> {
    let solid = solid_encoder.is_some();
    if payload.method == 0x30
        || !should_store_fallback(options.target, solid, data.len(), payload.data.len())
    {
        return Ok(payload);
    }
    if solid {
        *solid_encoder = Some(SolidEncoder::for_target(options)?);
    }
    Ok(EncodedPayload::stored())
}

fn encode_or_store_payload(
    data: &[u8],
    options: WriterOptions,
    solid_encoder: &mut Option<SolidEncoder>,
    progress: Option<&WorkTracker<'_>>,
    resources: Option<&WriterResources>,
) -> Result<EncodedPayload> {
    let target = options.target;
    if options.compression_level == Some(0) {
        return Ok(EncodedPayload::stored());
    }
    let solid = solid_encoder.is_some();
    if !solid && target.is_rar29_format() {
        let encode_options = rar29_encode_options_for_options(options)?;
        let lz_method = compression_method_for_level(options);
        // Forcing PPMd leaves nothing for a filter search to measure against.
        let policy = if options.method == Rar29Method::Ppmd {
            FilterPolicy::None
        } else {
            FilterPolicy::Auto
        };
        let payload = encode_rar29_policy_filtered_payload(
            data,
            &policy,
            options.method,
            encode_options,
            lz_method,
            ppmd_trial_pays(lz_method.saturating_sub(0x30)),
            progress,
            resources,
        )?;
        return stored_unless_smaller(data, payload, options, solid_encoder);
    }
    let compressed = encode_compressed_payload(data, options, solid_encoder.as_mut(), progress)?;
    stored_unless_smaller(
        data,
        EncodedPayload {
            data: compressed,
            method: compression_method_for_level(options),
        },
        options,
        solid_encoder,
    )
}

/// Codes one member into a RAR 2.9 solid chain, choosing both the engine and,
/// on the LZ side, the filter.
///
/// The engine question and the filter question meet here because they are
/// asked of the same member and only one answer gets written. In practice they
/// barely overlap: the filter search declines text and the PPMd trial only
/// wants text, so a member that reaches one usually walks past the other. That
/// is a fact about the two screens rather than a rule, so the trials are
/// measured against each other rather than sequenced on the assumption.
///
/// `search` is off for a caller who named a filter or asked for none, and for
/// PPMd, which leaves nothing for a filter to be measured through.
fn encode_rar29_chain_member(
    data: &[u8],
    options: WriterOptions,
    encoder: &mut Unpack29Encoder,
    search: bool,
    progress: &mut dyn FnMut(usize) -> bool,
) -> Result<Vec<u8>> {
    // It is the same content question here as in a non-solid archive, so it
    // gets the same answer and the same gate: a level willing to encode the
    // member twice, and content that looks like PPMd will win on it.
    let level = compression_method_for_level(options).saturating_sub(0x30);
    let engine = match options.method {
        Rar29Method::Lz => ChainEngine::Lz,
        Rar29Method::Ppmd => ChainEngine::Ppmd,
        Rar29Method::Auto if ppmd_trial_pays(level) && is_text_ppmd_candidate(data) => {
            ChainEngine::Smaller
        }
        Rar29Method::Auto => ChainEngine::Lz,
    };
    let candidates = if search
        && engine != ChainEngine::Ppmd
        && crate::filter_search::search_applies_throughout(data)
    {
        crate::filter_search::filter_candidates(
            &Rar29Search {
                effort: SearchEffort::for_options(options),
                ..Rar29Search::MEMBER
            },
            data,
            rar29_encode_options_for_options(options)?,
        )?
    } else {
        Vec::new()
    };
    encoder
        .encode_member_with_engine(data, engine, &candidates, progress)
        .map_err(map_codec_cancel)
}

fn encode_compressed_payload(
    data: &[u8],
    options: WriterOptions,
    solid_encoder: Option<&mut SolidEncoder>,
    progress: Option<&WorkTracker<'_>>,
) -> Result<Vec<u8>> {
    let target = options.target;
    let mut last = 0usize;
    let mut advance = |position: usize| {
        if position < last {
            last = 0;
        }
        let delta = position.saturating_sub(last);
        last = position;
        progress.is_none_or(|progress| progress.advance(delta as u64))
    };
    // Non-solid RAR 2.9 members take the policy path in
    // encode_or_store_payload before reaching this solid-chain encoder.
    match (target, solid_encoder) {
        (ArchiveVersion::Rar15, Some(SolidEncoder::Rar15(encoder))) => encoder
            .encode_member_with_progress(data, &mut advance)
            .map_err(map_codec_cancel),
        (ArchiveVersion::Rar15, None) => unpack15_encode_with_options_and_progress(
            data,
            Rar15EncodeOptions::for_level(options.compression_level),
            &mut advance,
        )
        .map_err(map_codec_cancel),
        (ArchiveVersion::Rar20, None) => unpack20_encode_auto_with_options_and_progress(
            data,
            rar20_encode_options_for_options(options)?,
            &mut advance,
        )
        .map_err(map_codec_cancel),
        (ArchiveVersion::Rar20, Some(SolidEncoder::Rar20(encoder))) => encoder
            .encode_member_with_progress(data, &mut advance)
            .map_err(map_codec_cancel),
        (
            ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40,
            Some(SolidEncoder::Rar29(encoder)),
        ) => encode_rar29_chain_member(data, options, encoder, true, &mut advance),
        _ => Err(Error::UnsupportedVersion(target)),
    }
}

fn map_codec_cancel(error: crate::codec::Error) -> Error {
    if error == crate::codec::Error::Cancelled {
        Error::Cancelled
    } else {
        Error::from(error)
    }
}

fn with_codec_progress(
    progress: Option<&WorkTracker<'_>>,
    encode: impl FnOnce(&mut dyn FnMut(usize) -> bool) -> crate::codec::Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if let Some(work) = progress {
        work.check()?;
    }
    let mut last = 0usize;
    let result = encode(&mut |position| {
        if position < last {
            last = 0;
        }
        let delta = position.saturating_sub(last);
        last = position;
        progress.is_none_or(|work| work.advance(delta as u64))
    })
    .map_err(map_codec_cancel)?;
    if let Some(work) = progress {
        work.check()?;
    }
    Ok(result)
}

fn should_store_fallback(
    target: ArchiveVersion,
    solid: bool,
    unpacked_len: usize,
    packed_len: usize,
) -> bool {
    // RAR 2.0 onwards store any member compression did not help. RAR 1.5 pays
    // more header for a stored member, so a small one stays compressed.
    let stores_any_size = !solid
        && matches!(
            target,
            ArchiveVersion::Rar20
                | ArchiveVersion::Rar29
                | ArchiveVersion::Rar30
                | ArchiveVersion::Rar40
        );
    // Storing a member part way through a solid run rebuilds the encoder, so
    // the member after it has to say it starts a fresh chain. Only RAR 2.0
    // onwards can: RAR 1.5 file headers have no solid bit, and readers take
    // every member of a solid RAR 1.5 archive as a continuation whatever the
    // header says. Breaking the chain there writes an archive nothing can read.
    crate::write_plan::StoreFallback::new()
        .allow_solid(target != ArchiveVersion::Rar15)
        .min_size(if stores_any_size {
            0
        } else {
            MIN_STORE_FALLBACK_SIZE
        })
        .applies(solid, unpacked_len as u64, packed_len as u64)
}

fn writer_file_flags(
    password: Option<&[u8]>,
    file_comment: Option<&[u8]>,
    solid_continuation: bool,
) -> u16 {
    let mut flags = 0;
    if password.is_some() {
        flags |= FHD_PASSWORD;
    }
    if file_comment.is_some() {
        flags |= FHD_COMMENT;
    }
    if solid_continuation {
        flags |= FHD_SOLID;
    }
    flags
}

/// Builds the comment block that goes inside a file header.
///
/// RAR 1.3 and 1.4 wrote a bare size and the text. From 1.5 on it is the same
/// comment block the archive comment uses, covered by the file header's size
/// but not by its CRC.
fn encode_file_comment(comment: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_comment_header(&mut out, comment)?;
    Ok(out)
}

/// The password encrypted headers are locked with: the archive's own, or the
/// one its members share. `None` when the headers stay readable.
fn shared_header_password<'a>(
    options: WriterOptions,
    explicit: Option<&'a [u8]>,
    members: &[Member<'a>],
) -> Result<Option<&'a [u8]>> {
    if !options.features.header_encryption {
        return Ok(None);
    }
    let passwords = members.iter().map(|member| member.password);
    match explicit {
        // Members left unencrypted don't stand in the way of the archive's own.
        Some(_) => header_encryption_password(
            std::iter::once(explicit).chain(passwords.filter(Option::is_some)),
        ),
        None => header_encryption_password(passwords),
    }
    .map(Some)
}

fn header_encryption_password<'a>(
    mut passwords: impl Iterator<Item = Option<&'a [u8]>>,
) -> Result<&'a [u8]> {
    let first = passwords.next().flatten().ok_or(Error::NeedPassword)?;
    for password in passwords {
        if password != Some(first) {
            return Err(Error::InvalidArgument(
                "RAR 3.x header-encrypted writer needs one shared password",
            ));
        }
    }
    Ok(first)
}

#[cfg(feature = "encryption")]
fn random_rar30_salt() -> Result<[u8; 8]> {
    let mut salt = [0; 8];
    crate::write_stream::fill_entropy(
        &mut salt,
        "RAR 3.x writer could not generate encryption salt",
    )?;
    Ok(salt)
}

#[cfg(feature = "encryption")]
fn salted_rar30_cipher(password: &[u8]) -> Result<([u8; 8], Rar30Cipher)> {
    let salt = random_rar30_salt()?;
    let cipher = Rar30Cipher::new(password, Some(salt)).map_err(super::map_rar30_crypto_error)?;
    Ok((salt, cipher))
}

/// One data salt per password across a write and its volumes, as RAR does.
#[derive(Default)]
struct DataKeys {
    #[cfg(feature = "encryption")]
    derived: Vec<(zeroize::Zeroizing<Vec<u8>>, [u8; 8], Rar30Cipher)>,
}

#[cfg(feature = "encryption")]
impl DataKeys {
    /// A clone, so every member restarts the CBC chain at the derived IV.
    fn rar30(&mut self, password: &[u8]) -> Result<([u8; 8], Rar30Cipher)> {
        if let Some((_, salt, cipher)) = self
            .derived
            .iter()
            .find(|(known, ..)| known.as_slice() == password)
        {
            return Ok((*salt, cipher.clone()));
        }
        let (salt, cipher) = salted_rar30_cipher(password)?;
        self.derived.push((
            zeroize::Zeroizing::new(password.to_vec()),
            salt,
            cipher.clone(),
        ));
        Ok((salt, cipher))
    }
}

/// Every encrypted header shares one salt, apart from the data salt, as RAR does.
struct HeaderKey {
    #[cfg(feature = "encryption")]
    salt: [u8; 8],
    #[cfg(feature = "encryption")]
    cipher: Rar30Cipher,
}

impl HeaderKey {
    fn derive(password: &[u8]) -> Result<Self> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = password;
            Err(Error::FeatureDisabled {
                feature: "encryption",
            })
        }
        #[cfg(feature = "encryption")]
        {
            let (salt, cipher) = salted_rar30_cipher(password)?;
            Ok(Self { salt, cipher })
        }
    }
}

/// What WinRAR writes on an end-of-archive block. The bit marks the block as
/// one a reader may skip without understanding it.
const ENDARC_FLAGS: u16 = 0x4000;
/// Set on every volume but the last, so a reader knows another follows.
const EARC_NEXT_VOLUME: u16 = 0x0001;
const END_HEADER_SIZE: usize = 7;

/// RAR 3.00 beta 2, the first build writing the 2.9 format, closes with this block; 2.90 did not.
fn writes_end_block(target: ArchiveVersion) -> bool {
    target.is_rar29_format()
}

fn volume_end_flags(more_volumes: bool) -> u16 {
    if more_volumes {
        ENDARC_FLAGS | EARC_NEXT_VOLUME
    } else {
        ENDARC_FLAGS
    }
}

/// Set when a volume's end block carries the CRC32 of the bytes before it.
const EARC_DATACRC: u16 = 0x0002;
/// Set when seven reserved bytes follow, room recovery volumes can use.
const EARC_REVSPACE: u16 = 0x0004;
/// Set when a volume's end block records its place in the set.
const EARC_VOLNUMBER: u16 = 0x0008;

/// The end block RAR 3.93 writes on every volume: the CRC32 of every byte
/// before the block (before its salt, under encrypted headers), the volume's
/// number from 0, and seven reserved bytes. The number lets a reader tell a
/// swapped or renamed volume. RAR 3.93 refuses an encrypted end block with the
/// number but without the other two, so all three go in.
fn volume_end_block(index: u64, more_volumes: bool, data_crc: u32) -> Vec<u8> {
    let size = END_HEADER_SIZE + 13;
    let mut header = Vec::with_capacity(size);
    header.extend_from_slice(&0u16.to_le_bytes());
    header.push(ENDARC_HEAD);
    let flags = volume_end_flags(more_volumes) | EARC_DATACRC | EARC_REVSPACE | EARC_VOLNUMBER;
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(size as u16).to_le_bytes());
    header.extend_from_slice(&data_crc.to_le_bytes());
    // A 16-bit field, so a set past 65,536 volumes counts round again.
    header.extend_from_slice(&(index as u16).to_le_bytes());
    header.extend_from_slice(&[0; 7]);
    write_header_crc(&mut header, 0);
    header
}

fn end_block(flags: u16) -> [u8; END_HEADER_SIZE] {
    let mut header = Vec::with_capacity(END_HEADER_SIZE);
    header.extend_from_slice(&0u16.to_le_bytes());
    header.push(ENDARC_HEAD);
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(END_HEADER_SIZE as u16).to_le_bytes());
    write_header_crc(&mut header, 0);
    header.try_into().expect("end block is seven bytes")
}

fn write_main_header(out: &mut Vec<u8>, flags: u16) {
    let start = out.len();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(MAIN_HEAD);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&13u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    write_header_crc(out, start);
}

fn write_comment_header(out: &mut Vec<u8>, comment: Option<&[u8]>) -> Result<()> {
    let Some(comment) = comment else {
        return Ok(());
    };
    let unp_size = u16::try_from(comment.len())
        .map_err(|_| Error::InvalidArgument("RAR 1.5 comment is longer than 65535 bytes"))?;
    let head_size = 13usize
        .checked_add(comment.len())
        .ok_or(Error::InvalidArgument(
            "RAR 1.5 comment header size overflows",
        ))?;
    let head_size = u16::try_from(head_size)
        .map_err(|_| Error::InvalidArgument("RAR 1.5 comment header size overflows"))?;

    let start = out.len();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(COMM_HEAD);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&head_size.to_le_bytes());
    out.extend_from_slice(&unp_size.to_le_bytes());
    out.push(15);
    out.push(0x30);
    out.extend_from_slice(&((crc32(comment) & 0xffff) as u16).to_le_bytes());
    out.extend_from_slice(comment);
    write_comment_header_crc(out, start);
    Ok(())
}

// Archive-level advisory metadata: header encryption does not conceal its payload.
fn write_producer(
    out: &mut dyn Write,
    target: ArchiveVersion,
    header_key: Option<&HeaderKey>,
    progress: Option<ProgressReporter<'_>>,
) -> Result<()> {
    crate::write_progress::check_cancelled(progress)?;
    if target.family() != crate::version::ArchiveFamily::Rar15To40 {
        return Ok(());
    }
    let data = crate::producer::DATA;
    let mut header = Vec::new();
    write_file_header(
        &mut header,
        &FileRecord {
            head_type: NEWSUB_HEAD,
            name: crate::producer::NAME,
            unpacked_size: data.len() as u64,
            file_crc: crc32(data),
            packed_size: data.len() as u64,
            file_time: 0,
            file_attr: 0,
            host_os: 0,
            target,
            method: 0x30,
            dictionary_flags: 0,
            flags: 0x4000,
            salt: None,
            extra: &[],
        },
    )?;
    write_header(out, &header, header_key)?;
    out.write_all(data)?;
    crate::write_progress::check_cancelled(progress)
}

fn uses_old_style_archive_comment(target: ArchiveVersion) -> bool {
    matches!(target, ArchiveVersion::Rar15 | ArchiveVersion::Rar20)
}

/// RAR 2.9-format builds put CMT before anything else, as old-style comments must be.
fn write_lead(
    out: &mut dyn Write,
    target: ArchiveVersion,
    comment: &[u8],
    header_key: Option<&HeaderKey>,
    progress: Option<ProgressReporter<'_>>,
) -> Result<()> {
    if uses_old_style_archive_comment(target) || target == ArchiveVersion::Rar29 {
        out.write_all(comment)?;
        write_producer(out, target, header_key, progress)
    } else {
        write_producer(out, target, header_key, progress)?;
        out.write_all(comment)?;
        Ok(())
    }
}

fn encode_archive_comment(
    comment: Option<&[u8]>,
    options: WriterOptions,
    header_key: Option<&HeaderKey>,
    password: Option<&[u8]>,
    data_keys: &mut DataKeys,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let Some(comment) = comment else {
        return Ok(out);
    };
    if uses_old_style_archive_comment(options.target) {
        write_comment_header(&mut out, Some(comment))?;
        return Ok(out);
    }
    let mut packed = unpack29_encode(comment)?;
    // Behind encrypted headers RAR gives the comment a data salt apart from
    // the members' one.
    let mut own_keys = DataKeys::default();
    let keys = if header_key.is_some() {
        &mut own_keys
    } else {
        data_keys
    };
    let cipher = volumes::CipherPlan::new(options.target, password, keys)?;
    cipher.encrypt_packed(&mut packed, None)?;
    let metadata = options.archive_comment_metadata;
    let mut header = Vec::new();
    write_file_header(
        &mut header,
        &FileRecord {
            head_type: NEWSUB_HEAD,
            name: b"CMT",
            unpacked_size: comment.len() as u64,
            file_crc: crc32(comment),
            packed_size: packed.len() as u64,
            file_time: metadata.map_or(0, |metadata| metadata.0),
            file_attr: 0,
            host_os: metadata.map_or(3, |metadata| metadata.1),
            target: ArchiveVersion::Rar30,
            method: 0x33,
            dictionary_flags: dictionary_flags_for_target(ArchiveVersion::Rar30),
            flags: if password.is_some() {
                FHD_PASSWORD | FHD_SALT
            } else {
                0
            },
            salt: cipher.salt(),
            extra: &[],
        },
    )?;
    write_header(&mut out, &header, header_key)?;
    out.extend_from_slice(&packed);
    Ok(out)
}

/// Closes a header-encrypted archive or volume with an end-of-archive block in a
/// group of its own.
///
/// Every encrypted header carries its own salt, so a reader that reaches the end
/// of the last member's payload reads eight more bytes looking for the next
/// group's salt. With nothing there it stops on a short read rather than on a
/// clean end, and 7-Zip treats that as a decryption failure and refuses to open
/// the archive at all. WinRAR closes the same way. unrar stops at the last
/// member and never looks, which is why nothing caught this.
fn write_encrypted_end_block(out: &mut dyn Write, end: &[u8], key: &HeaderKey) -> Result<()> {
    write_encrypted_header(out, end, key)
}

fn write_header(out: &mut dyn Write, header: &[u8], key: Option<&HeaderKey>) -> Result<()> {
    match key {
        Some(key) => write_encrypted_header(out, header, key),
        None => Ok(out.write_all(header)?),
    }
}

fn write_encrypted_header(out: &mut dyn Write, header: &[u8], key: &HeaderKey) -> Result<()> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (out, header, key);
        Err(Error::FeatureDisabled {
            feature: "encryption",
        })
    }
    #[cfg(feature = "encryption")]
    {
        let encrypted_size = checked_align16(header.len(), RAR15_ALIGN_OVERFLOW)?;
        let mut encrypted_header = Vec::with_capacity(encrypted_size);
        encrypted_header.extend_from_slice(header);
        encrypted_header.resize(encrypted_size, 0);
        key.cipher
            .clone()
            .encrypt_in_place(&mut encrypted_header)
            .map_err(super::map_rar30_crypto_error)?;
        out.write_all(&key.salt)?;
        out.write_all(&encrypted_header)?;
        Ok(())
    }
}

/// Larger sizes need the FHD_LARGE high halves; 2.9-format members take them sooner.
const MAX_SHORT_SIZE: u64 = u32::MAX as u64;

/// RAR 3.0 onwards gives a 2.9-format member past this the high size fields, zero until 4 GiB.
const RAR29_LARGE_FROM: u64 = 1 << 31;

/// A short unpacked size of all ones reads as unknown to unrar, which then
/// fails a compressed member of exactly that size on its checksum. RAR 2.0
/// gives such a member the high size fields, zero, so the size reads as given.
const RAR20_LARGE_FROM: u64 = u32::MAX as u64;

/// The format spec gives RAR 2.0 members past this UNP_VER 26; RAR 2.9 members keep 29.
const MAX_RAR20_SIZE: u64 = i32::MAX as u64;

/// The high size fields came with UNP_VER 26, which a RAR 1.5 member cannot claim.
const RAR15_LARGE_MEMBER: Error =
    Error::InvalidArgument("RAR 1.5 archives cannot hold a member over 4 GiB");

fn validate_member(name: &[u8], target: ArchiveVersion, unpacked_size: u64) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidArgument("RAR 1.5 file name is empty"));
    }
    if name.len() > u16::MAX as usize {
        return Err(Error::InvalidArgument("RAR 1.5 file name is too long"));
    }
    if unpacked_size > MAX_SHORT_SIZE && target == ArchiveVersion::Rar15 {
        return Err(RAR15_LARGE_MEMBER);
    }
    Ok(())
}

fn validate_volume_member(name: &[u8], target: ArchiveVersion, unpacked_size: u64) -> Result<()> {
    validate_member(name, target, unpacked_size)?;
    if unpacked_size > MAX_SHORT_SIZE {
        return Err(Error::InvalidArgument(
            "compressed legacy volume sets cannot hold a member over 4 GiB",
        ));
    }
    Ok(())
}

struct FileRecord<'a> {
    head_type: u8,
    name: &'a [u8],
    unpacked_size: u64,
    file_crc: u32,
    packed_size: u64,
    file_time: u32,
    file_attr: u32,
    host_os: u8,
    target: ArchiveVersion,
    method: u8,
    dictionary_flags: u16,
    flags: u16,
    salt: Option<[u8; 8]>,
    extra: &'a [u8],
}

fn write_file_header(out: &mut Vec<u8>, record: &FileRecord<'_>) -> Result<()> {
    let start = out.len();
    // A streamed member's header goes out before its packed size is known and
    // must keep its length when patched. Cipher padding can take an encrypted
    // RAR 2.0 member just under 4 GiB past `u32::MAX` once stored, so it takes
    // the high fields from the unpacked size alone.
    let sealed_past_short = record.flags & FHD_PASSWORD != 0
        && (record.unpacked_size.saturating_add(15) & !15) > MAX_SHORT_SIZE;
    let large = record.packed_size > MAX_SHORT_SIZE
        || record.unpacked_size > MAX_SHORT_SIZE
        || (record.target == ArchiveVersion::Rar20
            && (record.unpacked_size >= RAR20_LARGE_FROM || sealed_past_short))
        || (record.target.is_rar29_format() && record.unpacked_size > RAR29_LARGE_FROM);
    if large && record.target == ArchiveVersion::Rar15 {
        return Err(RAR15_LARGE_MEMBER);
    }
    let past_rar20_size = record.packed_size.max(record.unpacked_size) > MAX_RAR20_SIZE;
    let flags = record.flags | record.dictionary_flags | if large { FHD_LARGE } else { 0 };
    let (host_os, file_attr) =
        rar15_compatible_metadata(record.target, record.host_os, record.file_attr);
    let head_size = 32usize
        .checked_add(if large { 8 } else { 0 })
        .and_then(|size| size.checked_add(record.name.len()))
        .and_then(|size| size.checked_add(if record.salt.is_some() { 8 } else { 0 }))
        .and_then(|size| size.checked_add(record.extra.len()))
        .ok_or(Error::InvalidArgument("RAR 1.5 file header size overflows"))?;
    let head_size = u16::try_from(head_size)
        .map_err(|_| Error::InvalidArgument("RAR 1.5 file header size overflows"))?;
    let unp_ver = match record.target {
        ArchiveVersion::Rar15 => 15,
        ArchiveVersion::Rar20 if past_rar20_size => 26,
        ArchiveVersion::Rar20 => 20,
        ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40 => 29,
        _ => return Err(Error::UnsupportedVersion(record.target)),
    };
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(record.head_type);
    out.extend_from_slice(&(LONG_BLOCK | flags).to_le_bytes());
    out.extend_from_slice(&head_size.to_le_bytes());
    out.extend_from_slice(&(record.packed_size as u32).to_le_bytes());
    out.extend_from_slice(&(record.unpacked_size as u32).to_le_bytes());
    out.push(host_os);
    out.extend_from_slice(&record.file_crc.to_le_bytes());
    out.extend_from_slice(&record.file_time.to_le_bytes());
    out.push(unp_ver);
    out.push(record.method);
    out.extend_from_slice(&(record.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&file_attr.to_le_bytes());
    if large {
        out.extend_from_slice(&((record.packed_size >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&((record.unpacked_size >> 32) as u32).to_le_bytes());
    }
    out.extend_from_slice(record.name);
    if let Some(salt) = record.salt {
        out.extend_from_slice(&salt);
    }
    out.extend_from_slice(record.extra);
    write_file_header_crc(out, start, record.name.len(), flags);
    Ok(())
}

fn rar15_compatible_metadata(target: ArchiveVersion, host_os: u8, file_attr: u32) -> (u8, u32) {
    const HOST_DOS: u8 = 0;
    const HOST_UNIX: u8 = 3;
    const DOS_ARCHIVE: u32 = 0x20;
    const DOS_DIRECTORY: u32 = 0x10;
    const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
    const UNIX_DIRECTORY: u32 = 0o040000;

    if target == ArchiveVersion::Rar15 && host_os == HOST_UNIX {
        let dos_attr = if file_attr & UNIX_FILE_TYPE_MASK == UNIX_DIRECTORY {
            DOS_DIRECTORY
        } else {
            DOS_ARCHIVE
        };
        return (HOST_DOS, dos_attr);
    }
    (host_os, file_attr)
}

fn dictionary_flags_for_target(target: ArchiveVersion) -> u16 {
    ((rar29_default_dictionary_size(target).trailing_zeros() - 16) as u16) << 5
}

fn write_header_crc(out: &mut [u8], start: usize) {
    let crc = (crc32(&out[start + 2..]) & 0xffff) as u16;
    out[start..start + 2].copy_from_slice(&crc.to_le_bytes());
}

fn write_file_header_crc(out: &mut [u8], start: usize, name_len: usize, flags: u16) {
    let end = if flags & FHD_COMMENT != 0 {
        // Readers stop the CRC where the fields they parse stop, which leaves
        // out the comment block. Miss the salt out of the range and an
        // encrypted member with a comment gets a CRC nothing agrees with.
        let salt_len = if flags & FHD_SALT != 0 { 8 } else { 0 };
        let large_len = if flags & FHD_LARGE != 0 { 8 } else { 0 };
        start + 32 + large_len + name_len + salt_len
    } else {
        out.len()
    };
    let crc = (crc32(&out[start + 2..end]) & 0xffff) as u16;
    out[start..start + 2].copy_from_slice(&crc.to_le_bytes());
}

fn write_comment_header_crc(out: &mut [u8], start: usize) {
    let end = start + 13;
    let crc = (crc32(&out[start + 2..end]) & 0xffff) as u16;
    out[start..start + 2].copy_from_slice(&crc.to_le_bytes());
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "encryption")]
    struct EncryptedWrite {
        target: crate::ArchiveVersion,
        store: bool,
        header_encryption: bool,
        volume_size: Option<usize>,
    }

    #[cfg(feature = "encryption")]
    impl EncryptedWrite {
        fn cases() -> Vec<Self> {
            let mut cases = Vec::new();
            for target in [
                crate::ArchiveVersion::Rar29,
                crate::ArchiveVersion::Rar30,
                crate::ArchiveVersion::Rar40,
            ] {
                for store in [true, false] {
                    for header_encryption in [false, true] {
                        for volume_size in [None, Some(4096)] {
                            cases.push(Self {
                                target,
                                store,
                                header_encryption,
                                volume_size,
                            });
                        }
                    }
                }
            }
            cases
        }

        fn has_comment(&self) -> bool {
            self.volume_size.is_none()
                && matches!(
                    self.target,
                    crate::ArchiveVersion::Rar30 | crate::ArchiveVersion::Rar40
                )
        }

        fn write(&self) -> Vec<Vec<u8>> {
            let names = [b"a", b"b", b"c", b"d", b"e", b"f"];
            let data = (0..names.len())
                .map(|index| crate::test_data::xorshift(1500, 0x9e37_79b9 + index as u32))
                .collect::<Vec<_>>();
            let Some(volume_size) = self.volume_size else {
                let mut builder = crate::Builder::new(self.target)
                    .store(self.store)
                    .password(Some(b"password".to_vec()))
                    .header_encryption(self.header_encryption);
                if self.has_comment() {
                    builder = builder
                        .comment(Some(b"comment".to_vec()))
                        .archive_comment_password(Some(b"password".to_vec()));
                }
                for (name, data) in names.iter().zip(&data) {
                    builder
                        .add_bytes(name.to_vec(), data.clone(), None, None)
                        .unwrap();
                }
                return vec![builder.to_bytes().unwrap()];
            };
            // The public legacy volume writers take one member, so drive the splitter directly.
            let entries = names
                .iter()
                .zip(&data)
                .map(|(name, data)| super::FileEntry {
                    name: name.as_slice(),
                    data,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                })
                .collect::<Vec<_>>();
            let members = entries
                .iter()
                .map(super::Member::from_file)
                .collect::<Vec<_>>();
            let mut features = crate::FeatureSet::store_only();
            features.header_encryption = self.header_encryption;
            let coding = if self.store {
                crate::MemberCoding::Stored
            } else {
                crate::MemberCoding::Compressed
            };
            let mut sink = crate::volume_sink::CollectedVolumes::new();
            super::volumes::split_members(
                &members,
                super::WriterOptions::new(self.target, features),
                &coding,
                None,
                volume_size,
                &mut sink,
                &crate::WriterResources::default(),
                None,
            )
            .unwrap();
            sink.take()
        }
    }

    #[cfg(feature = "encryption")]
    impl std::fmt::Display for EncryptedWrite {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{:?} store={} header_encryption={} volumes={:?}",
                self.target, self.store, self.header_encryption, self.volume_size
            )
        }
    }

    /// One password derives the data key and the header key once each per
    /// write, members share one data salt, and headers share another. A comment
    /// has a salt of its own behind encrypted headers.
    #[test]
    #[cfg(feature = "encryption")]
    fn members_share_one_data_salt_and_headers_share_another() {
        let derivations = || crate::crypto::rar30::DERIVATIONS.with(std::cell::Cell::get);
        for case in EncryptedWrite::cases() {
            let before = derivations();
            let parts = case.write();
            let comment_salted = case.header_encryption && case.has_comment();
            let expected = 1 + usize::from(case.header_encryption) + usize::from(comment_salted);
            assert_eq!(derivations() - before, expected, "{case}");
            assert_eq!(parts.len() > 1, case.volume_size.is_some(), "{case}");
            let volumes = parts
                .iter()
                .map(|part| crate::rar15_40::Archive::parse_with_password(part, Some(b"password")))
                .collect::<crate::Result<Vec<_>>>()
                .unwrap();
            let mut salts = std::collections::BTreeSet::new();
            let mut names = std::collections::BTreeSet::new();
            for volume in &volumes {
                for file in volume.files() {
                    salts.insert(file.salt.expect("RAR 3 members carry a salt"));
                    names.insert(file.name.clone());
                }
            }
            assert_eq!(names.len(), 6, "{case}");
            assert_eq!(salts.len(), 1, "{case}");
            let data_salt = salts.into_iter().next().unwrap();

            if case.header_encryption {
                // The first encrypted block's salt follows the 7-byte marker and 13-byte main header.
                let header_salts = parts
                    .iter()
                    .map(|part| <[u8; 8]>::try_from(&part[20..28]).unwrap())
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(header_salts.len(), 1, "{case}");
                let header_salt = header_salts.into_iter().next().unwrap();
                assert_ne!(header_salt, data_salt, "{case}");
                // One member header per member, plus at least the producer and end blocks.
                let blocks: usize = parts
                    .iter()
                    .map(|part| part.windows(8).filter(|w| *w == header_salt).count())
                    .sum();
                assert!(blocks >= 6 + 2, "{case}: {blocks} header blocks");
            }

            if case.has_comment() {
                let comment = volumes[0]
                    .archive_comment_with_password(Some(b"password"))
                    .unwrap();
                assert_eq!(comment.as_deref(), Some(&b"comment"[..]), "{case}");
                let cmt = volumes[0]
                    .new_subs()
                    .find(|sub| sub.kind == crate::rar15_40::NewSubKind::ArchiveComment)
                    .unwrap();
                assert_eq!(
                    cmt.file.salt.unwrap() != data_salt,
                    comment_salted,
                    "{case}"
                );
            }

            let mut extracted = 0;
            crate::rar15_40::extract_volumes_to(
                &volumes,
                crate::ArchiveReadOptions::with_password(b"password"),
                |_| {
                    extracted += 1;
                    Ok(Box::new(std::io::sink()))
                },
            )
            .unwrap();
            assert_eq!(extracted, 6, "{case}");
        }
    }

    #[test]
    fn streaming_directory_sources_cannot_discard_payloads() {
        for (host_os, attributes) in [(3, 0o040750), (2, 0x10)] {
            let entry = super::StreamingEntry::new(
                b"directory".to_vec(),
                crate::EntrySource::from_bytes(b"must not be discarded".to_vec()),
            )
            .with_host_os(host_os)
            .with_file_attr(attributes);
            let error = super::write_streaming_archive_to(
                &[entry],
                super::WriterOptions::new(
                    crate::ArchiveVersion::Rar30,
                    crate::FeatureSet::store_only(),
                ),
                crate::MemberCoding::Stored,
                None,
                &crate::WriterResources::default(),
                None,
                &mut Vec::new(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("directory source must be empty"));
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_payload_padding_preserves_cipher_state_across_chunks() {
        for target in [crate::ArchiveVersion::Rar20, crate::ArchiveVersion::Rar30] {
            for length in [0usize, 1, 15, 16, 17, 65535, 65536, 65537] {
                let plaintext: Vec<u8> = (0..length)
                    .map(|index| (index as u8).wrapping_mul(37))
                    .collect();
                let mut data = plaintext.clone();
                let cipher = super::volumes::CipherPlan::new(
                    target,
                    Some(b"pw"),
                    &mut super::DataKeys::default(),
                )
                .unwrap();
                cipher.encrypt_packed(&mut data, None).unwrap();
                let salt = cipher.salt();
                let padded = length.div_ceil(16) * 16;
                assert_eq!(data.len(), padded);
                match target {
                    crate::ArchiveVersion::Rar20 => {
                        assert_eq!(salt, None);
                        super::Rar20Cipher::new(b"pw")
                            .decrypt_in_place(&mut data)
                            .unwrap();
                    }
                    crate::ArchiveVersion::Rar30 => {
                        assert!(salt.is_some());
                        super::Rar30Cipher::new(b"pw", salt)
                            .unwrap()
                            .decrypt_in_place(&mut data)
                            .unwrap();
                    }
                    _ => unreachable!(),
                }
                assert_eq!(&data[..length], plaintext);
                assert!(data[length..].iter().all(|&byte| byte == 0));
            }
        }
    }

    #[test]
    fn member_cancellation_during_workspace_admission_is_preserved() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CancelOnSecondPoll(AtomicUsize);
        impl crate::WriteProgress for CancelOnSecondPoll {
            fn report(&self, _: crate::WriteProgressEvent<'_>) {}

            fn is_cancelled(&self) -> bool {
                self.0.fetch_add(1, Ordering::Relaxed) != 0
            }
        }

        let entry = super::FileEntry {
            name: b"file",
            data: b"payload",
            file_time: 0,
            file_attr: 0x20,
            host_os: 3,
            password: None,
            file_comment: None,
        };
        let callback = CancelOnSecondPoll(AtomicUsize::new(0));
        let work = super::WorkTracker::new(
            Some(super::ProgressReporter(&callback)),
            crate::WriteOperation::Compression,
            7,
        );
        let resources = crate::WriterResources::new(1);
        assert!(matches!(
            super::encode_member(
                &super::Member::from_file(&entry),
                super::WriterOptions::new(
                    crate::ArchiveVersion::Rar29,
                    crate::FeatureSet::store_only(),
                ),
                &crate::MemberCoding::Stored,
                &mut None,
                false,
                &resources,
                &work,
            ),
            Err(crate::Error::Cancelled)
        ));
        assert_eq!(callback.0.load(Ordering::Relaxed), 2);
        assert_eq!(resources.workspace_in_use(), 0);
    }

    #[test]
    #[cfg(feature = "parallel")]
    fn finalists_run_side_by_side_only_in_room_the_budget_grants() {
        // Stereo 16-bit samples, so delta reaches the finalists beside the
        // plain member, and long enough that the plain one runs beside the screens.
        let mut data = Vec::with_capacity(1 << 19);
        let mut noise = 0x2545_f491_u32;
        for frame in 0..(1 << 17) {
            for channel in 0..2 {
                noise ^= noise << 13;
                noise ^= noise >> 17;
                noise ^= noise << 5;
                let wave = ((frame as f64 / (40.0 + 13.0 * channel as f64)).sin() * 12000.0) as i16;
                data.extend_from_slice(&wave.wrapping_add((noise % 64) as i16).to_le_bytes());
            }
        }
        let entry = super::FileEntry {
            name: b"pcm",
            data: &data,
            file_time: 0,
            file_attr: 0x20,
            host_os: 3,
            password: None,
            file_comment: None,
        };
        let mut options =
            super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only());
        // Level 5, whose search encodes every finalist in full. Below it the
        // trial picks one and only that one is encoded.
        options.compression_level = Some(5);
        let lazy = super::rar29_encode_options_for_options(options)
            .unwrap()
            .with_optimal_parse_passes(0);
        let pool = crate::parallel::private_pool(4);
        // Both in the pool the member encodes in: the member's charge grows
        // with the threads its shortest-path parse spreads over.
        let (charge, room) = pool.install(|| {
            (
                super::member_workspace(
                    options,
                    data.len() as u64,
                    &crate::MemberCoding::Compressed,
                    super::PpmdHeld::None,
                ),
                super::rar29_side_encode_workspace(data.len(), lazy, super::SearchEffort::Full),
            )
        });
        let encode = |limit: u64| {
            let resources = crate::WriterResources::new(limit);
            // The budget's own high-water mark: progress events come too
            // seldom to be sure of catching a room while it is held.
            let work = super::WorkTracker::new(
                None,
                crate::WriteOperation::Compression,
                data.len() as u64,
            );
            let encoded = pool
                .install(|| {
                    super::encode_member(
                        &super::Member::from_file(&entry),
                        options,
                        &crate::MemberCoding::Compressed,
                        &mut None,
                        false,
                        &resources,
                        &work,
                    )
                })
                .unwrap();
            // Every finalist's room is handed back; the member keeps a charge
            // for its packed form until it is written.
            let held = encoded.held.as_ref().map_or(0, |permit| permit.bytes());
            assert_eq!(resources.workspace_in_use(), held, "every room handed back");
            let super::MemberPayload::Packed(packed) = encoded.payload else {
                unreachable!("a member held in memory is packed in memory")
            };
            (packed, encoded.method, resources.workspace_peak())
        };
        // Room for nothing beside the member's own charge runs the finalists in turn.
        let (in_turn, method, alone) = encode(charge);
        assert!(alone <= charge, "{alone} against {charge}");
        assert_eq!(method, 0x35);
        // Each encode beside the first is charged while it runs, and the
        // finalists choose and code the same bytes however many run at once.
        for (limit, most) in [(charge + room, charge + room), (u64::MAX, u64::MAX)] {
            let (side_by_side, method, peak) = encode(limit);
            assert!(side_by_side == in_turn, "limit {limit}");
            assert_eq!(method, 0x35);
            assert!(peak > alone && peak <= most, "{peak} for {limit}");
        }
    }

    fn binary_member(len: usize) -> Vec<u8> {
        let mut state = 0x2545_f491_u32;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            match state % 4 {
                0 if out.len() > 4096 => {
                    let from = out.len() - 1 - (state as usize >> 4) % 4096;
                    for index in 0..(8 + state as usize % 56) {
                        out.push(out[from + index % (out.len() - from)]);
                    }
                }
                1 => out.extend_from_slice(&[0, 0, 0xff, (state >> 8) as u8]),
                _ => out.extend_from_slice(&state.to_le_bytes()),
            }
        }
        out.truncate(len);
        out
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    #[derive(Default)]
    struct SeekCounting {
        inner: std::io::Cursor<Vec<u8>>,
        seeks: usize,
    }

    impl std::io::Write for SeekCounting {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.inner.write(buffer)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Seek for SeekCounting {
        fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
            self.seeks += 1;
            self.inner.seek(from)
        }
    }

    fn entries(members: &[(&str, &[u8])]) -> Vec<super::StreamingEntry> {
        members
            .iter()
            .map(|(name, data)| {
                super::StreamingEntry::new(
                    name.as_bytes().to_vec(),
                    crate::EntrySource::from_bytes(data.to_vec()),
                )
            })
            .collect()
    }

    fn rar40() -> super::WriterOptions {
        super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only())
    }

    fn in_memory(entries: &[super::StreamingEntry], coding: crate::MemberCoding) -> Vec<u8> {
        in_memory_with(entries, rar40(), coding)
    }

    fn in_memory_with(
        entries: &[super::StreamingEntry],
        options: super::WriterOptions,
        coding: crate::MemberCoding,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        super::write_streaming_archive_to(
            entries,
            options,
            coding,
            None,
            &crate::WriterResources::default(),
            None,
            &mut out,
        )
        .unwrap();
        out
    }

    fn streamed(
        entries: &[super::StreamingEntry],
        coding: crate::MemberCoding,
        progress: Option<&dyn crate::WriteProgress>,
    ) -> crate::Result<SeekCounting> {
        streamed_with(entries, rar40(), coding, progress)
    }

    fn streamed_with(
        entries: &[super::StreamingEntry],
        options: super::WriterOptions,
        coding: crate::MemberCoding,
        progress: Option<&dyn crate::WriteProgress>,
    ) -> crate::Result<SeekCounting> {
        let mut out = SeekCounting::default();
        let _above = crate::write_stream::StreamAbove::set(256 * 1024);
        super::write_seekable_archive_to(
            entries,
            options,
            coding,
            None,
            &crate::WriterResources::default(),
            progress,
            &mut out,
        )?;
        Ok(out)
    }

    #[test]
    fn a_streamed_member_writes_the_archive_the_in_memory_writer_does() {
        let large = binary_member(1024 * 1024 + 4321);
        let members = entries(&[
            ("small.txt", b"small and below the threshold\n"),
            ("large.bin", &large),
        ]);
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::None);

        let out = streamed(&members, coding(), None).unwrap();

        assert!(out.seeks > 0, "the large member was not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory(&members, coding()));
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        let file = parsed.files().nth(1).unwrap();
        assert_eq!(file.method, 0x33);
        assert!(file.pack_size < large.len() as u64 / 2);
    }

    #[test]
    fn a_member_searched_in_pieces_streams_the_archive_the_in_memory_writer_does() {
        // Past one filter-search piece, so the in-memory writer searches it a
        // piece at a time too.
        let large = binary_member(super::RAR29_FILTER_SEARCH_BYTES + 64 * 1024 + 4321);
        let members = entries(&[
            ("before.txt", b"a member ahead of it on the chain\n"),
            ("large.bin", &large),
            ("after.bin", &large[1000..41000]),
        ]);
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::Auto);
        for (level, solid) in [(3, false), (5, false), (3, true)] {
            let mut options = rar40();
            options.compression_level = Some(level);
            options.features.solid = solid;

            let out = streamed_with(&members, options, coding(), None).unwrap();

            assert!(out.seeks > 0, "level {level}, solid {solid}: not streamed");
            assert_eq!(
                out.inner.into_inner(),
                in_memory_with(&members, options, coding()),
                "level {level}, solid {solid}"
            );
        }
    }

    /// A streamed member's piece searches run their encodes side by side in
    /// the room the budget has, and write the same archive at any thread
    /// count, and with a budget too tight to run any beside another.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn piece_searches_side_by_side_stream_the_archive_one_thread_writes() {
        let piece = super::RAR29_FILTER_SEARCH_BYTES;
        let table = relocations(2048);
        let mut large = x86_calls(piece - table.len());
        large.extend_from_slice(&table);
        large.extend_from_slice(&noisy_stereo(320 * 1024));
        let members = entries(&[("large.bin", &large)]);
        let mut options = rar40();
        options.compression_level = Some(3);
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::Auto);
        let write = |threads: usize, tight: bool| {
            crate::parallel::private_pool(threads).install(|| {
                let resources = if tight {
                    // Room for the member alone: what it is charged is all there is.
                    let member = super::Member::from_streaming(&members[0]);
                    let ppmd =
                        super::ppmd_held(&member, options, &coding(), large.len() as u64, None)
                            .unwrap();
                    crate::WriterResources::new(super::streamed_workspace(options, &coding(), ppmd))
                } else {
                    crate::WriterResources::default()
                };
                let mut out = SeekCounting::default();
                // `install` runs this on a pool thread, which is where the writer reads it.
                let _above = crate::write_stream::StreamAbove::set(256 * 1024);
                super::write_seekable_archive_to(
                    &members,
                    options,
                    coding(),
                    None,
                    &resources,
                    None,
                    &mut out,
                )
                .unwrap();
                assert!(out.seeks > 0, "not streamed");
                assert_eq!(resources.workspace_in_use(), 0, "every room handed back");
                (out.inner.into_inner(), resources.workspace_peak())
            })
        };
        let (archive, alone) = write(1, false);
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        assert!(parsed.files().next().unwrap().pack_size < large.len() as u64 / 2);
        for threads in [2, 4] {
            let (side_by_side, peak) = write(threads, false);
            assert!(side_by_side == archive, "{threads} threads");
            assert!(peak > alone, "{threads} threads ran nothing side by side");
            let (in_turn, _) = write(threads, true);
            assert!(in_turn == archive, "{threads} threads in a tight budget");
        }
    }

    /// Each segment of a streamed member is searched for its own filters, so
    /// the segments have to fall in the same places at any thread count.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_member_searched_a_segment_at_a_time_streams_the_same_at_any_thread_count() {
        // Runs of data that want different filters, shorter than a segment
        // and out of step with one.
        let mut large = Vec::new();
        while large.len() < 5 * 512 * 1024 {
            large.extend(x86_calls(300 * 1024));
            large.extend(relocations(9000));
            large.extend(noisy_stereo(170 * 1024));
        }
        let members = entries(&[("large.bin", &large)]);
        let options = rar40()
            .with_compression_level(1)
            .with_dictionary_size(64 * 1024);
        let write = |threads: usize| {
            crate::parallel::private_pool(threads).install(|| {
                let coding = crate::MemberCoding::Filtered(crate::FilterPolicy::Auto);
                let out = streamed_with(&members, options, coding, None).unwrap();
                assert!(out.seeks > 0, "not streamed");
                out.inner.into_inner()
            })
        };
        let one = write(1);
        for threads in [2, 3, 16] {
            assert!(write(threads) == one, "{threads} threads");
        }
    }

    #[test]
    fn a_long_binary_member_streams_below_the_threshold_and_text_does_not() {
        let len = super::RAR29_STREAM_BINARY_ABOVE as usize + 1;
        let binary = binary_member(len);
        let text = word_text(len);
        let streams = |data: &[u8], options: super::WriterOptions, coding| {
            let entry = &entries(&[("member", data)])[0];
            let member = super::Member::from_streaming(entry);
            super::streams_member(&member, options, &coding, super::STREAM_MEMBERS_ABOVE).unwrap()
        };
        let auto = || crate::MemberCoding::Filtered(crate::FilterPolicy::Auto);

        assert!(streams(&binary, rar40(), auto()));
        assert!(!streams(&text, rar40(), auto()));
        assert!(!streams(&binary[..len - 2], rar40(), auto()));
        assert!(!streams(&binary, rar20(3, false), auto()));
        let mut forced = rar40();
        forced.method = super::Rar29Method::Lz;
        assert!(!streams(&binary, forced, auto()));
    }

    #[test]
    fn an_incompressible_streamed_member_is_stored_with_nothing_left_over() {
        let large = noise(1024 * 1024);
        let members = entries(&[
            ("noise.bin", &large),
            ("after.txt", b"after the stored member"),
        ]);

        let out = streamed(&members, crate::MemberCoding::Compressed, None).unwrap();

        assert!(out.seeks > 0, "the large member was not streamed");
        assert_eq!(
            out.inner.into_inner(),
            in_memory(&members, crate::MemberCoding::Compressed)
        );
    }

    fn word_text(len: usize) -> Vec<u8> {
        let words = [
            &b"model"[..],
            b"predicts",
            b"each",
            b"byte",
            b"from",
            b"context",
            b"escape",
            b"window",
            b"archive",
            b"the",
            b"of",
            b"and",
        ];
        let mut state = 0x2545_f491_u32;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out.extend_from_slice(words[(state >> 7) as usize % words.len()]);
            out.push(if state.is_multiple_of(11) {
                b'\n'
            } else {
                b' '
            });
        }
        out.truncate(len);
        out
    }

    fn streamed_member(archive: &[u8], index: usize, data: &[u8]) -> Vec<u8> {
        let parsed = crate::rar15_40::Archive::parse(archive).unwrap();
        let file = parsed.files().nth(index).unwrap();
        let packed = file.packed_data(&parsed).unwrap();
        assert_eq!(file.method, 0x33);
        assert_eq!(unpack29_decode(&packed, data.len()).unwrap(), data);
        let mut crc = crate::crc32::Crc32::new();
        crc.update(data);
        assert_eq!(file.file_crc, crc.finish());
        packed
    }

    #[test]
    fn text_over_the_threshold_streams_with_the_engine_the_whole_member_trial_picks() {
        // RAR 2.9 opens a PPMd block with its top bit set and an LZ one without.
        let ppmd = |packed: &[u8]| packed[0] & 0x80 != 0;
        let words = word_text(600 * 1024);
        // The trial's answer is close here: plain PPMd against escapes.
        let repeated = word_text(200 * 1024).repeat(3);

        let mut engines = Vec::new();
        for text in [&words, &repeated] {
            let members = entries(&[("text.txt", text)]);
            let out = streamed(&members, crate::MemberCoding::Compressed, None).unwrap();

            assert!(out.seeks > 0, "the text member was not streamed");
            let packed = streamed_member(&out.inner.into_inner(), 0, text);
            let whole = in_memory(&members, crate::MemberCoding::Compressed);
            let whole_packed = streamed_member(&whole, 0, text);
            assert_eq!(ppmd(&packed), ppmd(&whole_packed));
            engines.push(ppmd(&packed));
        }
        assert_eq!(engines, [true, true]);
    }

    // A random walk per channel: no repeats for LZ, small steps for a filter.
    fn audio() -> Vec<u8> {
        let mut audio = Vec::new();
        let (mut state, mut left, mut right) = (0x2545_f491_u32, 0i16, 0i16);
        while audio.len() < 1536 * 1024 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            left = left.wrapping_add((state & 0x3f) as i16 - 32);
            right = right.wrapping_add((state >> 8 & 0x3f) as i16 - 32);
            audio.extend_from_slice(&left.to_le_bytes());
            audio.extend_from_slice(&right.to_le_bytes());
        }
        audio
    }

    #[test]
    fn a_filter_friendly_member_streams_close_to_the_in_memory_ratio() {
        let audio = audio();
        let members = entries(&[("audio.wav", &audio)]);

        let out = streamed(&members, crate::MemberCoding::Compressed, None).unwrap();

        assert!(out.seeks > 0, "the audio member was not streamed");
        let packed = streamed_member(&out.inner.into_inner(), 0, &audio);
        let whole = in_memory(&members, crate::MemberCoding::Compressed);
        let whole = crate::rar15_40::Archive::parse(&whole).unwrap();
        let whole = whole.files().next().unwrap().pack_size;
        let unfiltered = in_memory(
            &members,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
        );
        let unfiltered = crate::rar15_40::Archive::parse(&unfiltered).unwrap();
        let unfiltered = unfiltered.files().next().unwrap().pack_size;
        // Cut into blocks by price, the unfiltered random walk packs a tenth
        // smaller than in one table per 64 KiB, so the filter's margin is
        // three fifths rather than a half.
        assert!(
            (packed.len() as u64) * 5 < unfiltered * 3,
            "{} streamed against {unfiltered} unfiltered",
            packed.len()
        );
        assert!(
            (packed.len() as u64) * 100 <= whole * 102,
            "{} streamed against {whole} in memory",
            packed.len()
        );
    }

    /// x86 code calling the same eight targets near the start of the member
    /// from everywhere in it. The E8 filter turns each call into the target
    /// it reaches, converting from where the call lies in the file, so the
    /// whole member filters to a handful of repeated instructions.
    fn x86_calls(size: usize) -> Vec<u8> {
        const FILLER: [u8; 11] = [
            0x48, 0x89, 0x8b, 0xc3, 0x83, 0x0f, 0x85, 0x31, 0xff, 0x74, 0x41,
        ];
        const TARGETS: [u32; 8] = [0x100, 0x340, 0x800, 0x1000, 0x2345, 0x4000, 0x7f00, 0xf000];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut data = Vec::with_capacity(size);
        while data.len() + 16 <= size {
            data.extend_from_slice(&FILLER);
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let target = TARGETS[(state >> 33) as usize % TARGETS.len()];
            let at = data.len();
            data.push(0xe8);
            data.extend_from_slice(&target.wrapping_sub(at as u32 + 5).to_le_bytes());
        }
        data.resize(size, 0x90);
        data
    }

    #[test]
    fn x86_code_past_the_first_segment_streams_close_to_the_in_memory_ratio() {
        // With a 64 KiB window a segment is 2 MiB, so every segment after the
        // first starts past the targets. Searched as if it began the file, a
        // later segment would see calls back to before its start as calls the
        // filter cannot convert, and leave them unfiltered.
        let code = x86_calls(4 * 1024 * 1024 + 64 * 1024);
        let members = entries(&[("code.bin", &code)]);
        let options = rar40().with_dictionary_size(64 * 1024);

        let out = streamed_with(&members, options, crate::MemberCoding::Compressed, None).unwrap();

        assert!(out.seeks > 0, "the code member was not streamed");
        let packed = streamed_member(&out.inner.into_inner(), 0, &code);
        let whole = pack_size(
            &in_memory_with(&members, options, crate::MemberCoding::Compressed),
            0,
        );
        assert!(
            (packed.len() as u64) * 100 <= whole * 102,
            "{} streamed against {whole} in memory",
            packed.len()
        );
    }

    #[test]
    fn a_segment_is_searched_where_it_lies_in_the_member() {
        use crate::filter_search::OwnedSearch;

        let code = x86_calls(2 * 1024 * 1024);
        let start = 1024 * 1024;
        let at = super::Rar29Search {
            file_offset: start,
            ..super::Rar29Search::MEMBER
        };
        let whole = [FilterSpec::whole(FilterKind::E8)];
        let in_member = super::Rar29Search::MEMBER
            .filtered_bytes(
                &code,
                &[FilterSpec::range(FilterKind::E8, start..code.len())],
            )
            .unwrap();
        assert_eq!(
            at.filtered_bytes(&code[start..], &whole).unwrap()[..],
            in_member[start..]
        );

        let options = super::rar29_encode_options_for_options(rar40())
            .unwrap()
            .with_optimal_parse_passes(0);
        let (specs, _) =
            crate::filter_search::choose_filter(&at, &code[start..], options, None).unwrap();
        assert!(
            specs
                .iter()
                .any(|spec| matches!(spec.kind, FilterKind::E8 | FilterKind::E8E9)),
            "the calls went unfiltered: {specs:?}"
        );
    }

    /// A relocation table: 24-byte records whose fields creep from one record
    /// to the next, so the match finder gets nothing and delta 24 everything.
    fn relocations(records: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(records * 24);
        for index in 0..records as u64 {
            data.extend_from_slice(&(0x7f80_1234_0000 + index * 24).to_le_bytes());
            data.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
            data.extend_from_slice(&(0x4455_6677_0000 | ((index * 7) & 0xffff)).to_le_bytes());
        }
        data
    }

    #[test]
    fn a_member_longer_than_one_search_is_searched_a_piece_at_a_time() {
        // Four pieces of code, each ending in a table a few kilobytes long.
        let piece = 128 * 1024;
        let table = relocations(256);
        let mut data = Vec::new();
        for _ in 0..4 {
            data.extend_from_slice(&x86_calls(piece - table.len()));
            data.extend_from_slice(&table);
        }
        let options = super::rar29_encode_options_for_options(rar40()).unwrap();

        let specs = super::rar29_piece_filters(
            &data,
            0,
            options,
            super::SearchEffort::Full,
            piece,
            &|| false,
            &|_| Some(()),
        )
        .unwrap();

        let ranges: Vec<_> = specs
            .iter()
            .map(|spec| spec.range.clone().expect("every piece's filter is ranged"))
            .collect();
        assert!(
            ranges.windows(2).all(|pair| pair[0].end <= pair[1].start),
            "{specs:?}"
        );
        for start in (0..data.len()).step_by(piece) {
            let within =
                |range: &std::ops::Range<usize>| range.start >= start && range.end <= start + piece;
            assert!(
                specs.iter().zip(&ranges).any(|(spec, range)| {
                    matches!(spec.kind, FilterKind::E8 | FilterKind::E8E9) && within(range)
                }),
                "no x86 filter in the piece at {start}: {specs:?}"
            );
            assert!(
                specs.iter().zip(&ranges).any(|(spec, range)| {
                    spec.kind == (FilterKind::Delta { channels: 24 }) && within(range)
                }),
                "no table in the piece at {start}: {specs:?}"
            );
        }
        // And the member codes back to itself under them.
        let packed = super::Unpack29Encoder::with_options(options)
            .encode_member_with_filters(&data, &specs)
            .unwrap();
        assert_eq!(unpack29_decode(&packed, data.len()).unwrap(), data);
    }

    /// A piece search runs its screens, trials and finalists side by side in
    /// the room it is granted, hands all of it back, and chooses what it
    /// chooses in turn at any thread count and with any room or none.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn piece_searches_choose_alike_side_by_side_and_in_turn() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Room<'a>(&'a AtomicUsize);
        impl Drop for Room<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        // Longer than one trial span, so the trial ranks finalists on
        // windows, and with code, a table and samples for every screen.
        let piece = 320 * 1024;
        let table = relocations(1024);
        let mut data = x86_calls(piece - table.len());
        data.extend_from_slice(&table);
        data.extend_from_slice(&noisy_stereo(piece));
        data.truncate(2 * piece);
        for level in [3, 5] {
            let options = super::rar29_encode_options_for_level(Some(level)).unwrap();
            let search = |threads: usize, granted: usize| {
                let held = AtomicUsize::new(0);
                let peak = AtomicUsize::new(0);
                let specs = crate::parallel::private_pool(threads).install(|| {
                    super::rar29_piece_filters(
                        &data,
                        0,
                        options,
                        super::SearchEffort::Full,
                        piece,
                        &|| false,
                        &|bytes| {
                            assert!(bytes > 0);
                            let room = Room(&held);
                            let now = held.fetch_add(1, SeqCst) + 1;
                            peak.fetch_max(now, SeqCst);
                            (now <= granted).then_some(room)
                        },
                    )
                    .unwrap()
                });
                assert_eq!(held.into_inner(), 0, "room handed back");
                (specs, peak.into_inner())
            };
            let (specs, _) = search(1, 0);
            assert!(!specs.is_empty(), "level {level} found no filter");
            // Two threads are both taken by the pieces' searches, so no
            // encode asks for room and what is granted cannot matter.
            for (threads, granted) in [(2, usize::MAX), (4, 0), (4, 1), (4, usize::MAX)] {
                let (found, peak) = search(threads, granted);
                assert_eq!(found, specs, "level {level}, {threads} threads, {granted}");
                // Beside the two pieces' searches, encodes never
                // outnumber the threads.
                assert!(
                    peak + 2 <= threads,
                    "level {level}, {threads} threads, {granted}"
                );
                if granted == usize::MAX && threads > 2 {
                    assert!(peak > 1, "level {level}, {threads} threads ran in turn");
                }
            }
        }
    }

    /// A piece search below level 5 encodes nothing longer than the bound
    /// its charge is priced by, whatever the piece holds, and level 5's is
    /// the piece.
    #[test]
    fn a_piece_search_encodes_nothing_longer_than_its_bound() {
        use crate::codec::workspace::{Allowance, Buffer};
        use crate::filter_search::{OwnedSearch, SearchSettings};
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        struct Longest(super::Rar29Search<'static>, AtomicUsize);
        impl OwnedSearch for Longest {
            type Options = super::Rar29EncodeOptions;
            fn allowance(&self) -> &Allowance {
                self.0.allowance()
            }
            fn screened_kinds(&self, data: &[u8]) -> crate::Result<Buffer<FilterKind>> {
                self.0.screened_kinds(data)
            }
            fn settings(&self) -> SearchSettings {
                self.0.settings()
            }
            fn screen_options(&self, options: Self::Options) -> Self::Options {
                self.0.screen_options(options)
            }
            fn filtered_bytes(
                &self,
                data: &[u8],
                filters: &[FilterSpec],
            ) -> crate::Result<Buffer<u8>> {
                self.0.filtered_bytes(data, filters)
            }
            fn filtered_window(
                &self,
                data: &[u8],
                offset: usize,
                filters: &[FilterSpec],
            ) -> crate::Result<Buffer<u8>> {
                self.0.filtered_window(data, offset, filters)
            }
            fn encode_plain(
                &self,
                data: &[u8],
                options: Self::Options,
                progress: Option<&mut dyn FnMut(usize) -> bool>,
            ) -> crate::Result<Buffer<u8>> {
                self.1.fetch_max(data.len(), Relaxed);
                self.0.encode_plain(data, options, progress)
            }
            fn encode_filtered(
                &self,
                data: &[u8],
                filters: &[FilterSpec],
                options: Self::Options,
                progress: Option<&mut dyn FnMut(usize) -> bool>,
            ) -> crate::Result<Buffer<u8>> {
                self.1.fetch_max(data.len(), Relaxed);
                self.0.encode_filtered(data, filters, options, progress)
            }
        }
        // Code with a table in it, samples and zeros, so every screen, the
        // trial's windows and the finalists all have something to encode.
        let piece = super::RAR29_FILTER_SEARCH_BYTES;
        let quarter = piece / 4;
        let table = relocations(4096);
        let mut data = x86_calls(quarter - table.len());
        data.extend_from_slice(&table);
        data.extend_from_slice(&noisy_stereo(quarter));
        data.extend_from_slice(&x86_calls(quarter));
        data.resize(piece, 0);
        // A piece no longer than a trial span is encoded whole.
        let short = noisy_stereo(200 * 1024);
        for level in 1..=4 {
            let options = super::rar29_encode_options_for_level(Some(level)).unwrap();
            let effort = super::SearchEffort::for_method(0x30 + level);
            for bytes in [&data[..], &short[..]] {
                let search = Longest(super::Rar29Search::at(0, options, effort), 0.into());
                let bound = crate::filter_search::longest_specs_encode(&search, bytes.len());
                crate::filter_search::choose_filter_specs(
                    &search,
                    bytes,
                    options.with_optimal_parse_passes(0),
                    None,
                    &|_| Some(()),
                )
                .unwrap();
                let longest = search.1.into_inner();
                assert!(longest > 0, "level {level} encoded nothing");
                assert!(
                    longest <= bound,
                    "level {level}: encoded {longest} bytes of {}, bound {bound}",
                    bytes.len()
                );
            }
            assert!(
                crate::filter_search::longest_specs_encode(
                    &super::Rar29Search::at(0, options, effort),
                    piece
                ) < piece
            );
        }
        let options = super::rar29_encode_options_for_level(Some(5)).unwrap();
        let search = super::Rar29Search::at(0, options, super::SearchEffort::Full);
        assert_eq!(
            crate::filter_search::longest_specs_encode(&search, piece),
            piece
        );
    }

    /// Below level 5 a member searched a piece at a time is charged for the
    /// coding after the search, which holds more than the pieces' searches,
    /// two at once. Level 5 encodes its pieces' finalists whole.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_piece_search_below_level_five_is_charged_under_the_coding() {
        let len = 10 * 1024 * 1024;
        crate::parallel::private_pool(4).install(|| {
            for level in 1..=5 {
                let options = rar40()
                    .with_compression_level(level)
                    .with_dictionary_size(4 * 1024 * 1024);
                let encode = super::rar29_encode_options_for_options(options).unwrap();
                let at_settings = crate::codec::rar29::member_encode_workspace(len, encode)
                    .saturating_add(super::rar29_optimal_parse_workspace(options, len as u64));
                let charged = super::rar29_lz_workspace(
                    options,
                    &crate::MemberCoding::Compressed,
                    len as u64,
                );
                let whole_pieces = 2 * super::rar29_search_encode_workspace(
                    super::RAR29_FILTER_SEARCH_BYTES,
                    encode.with_optimal_parse_passes(0),
                );
                if level < 5 {
                    assert!(charged >= at_settings, "level {level}");
                } else {
                    assert!(charged >= whole_pieces, "level {level}");
                }
            }
        });
    }

    /// A streamed member holds its window throughout, and beside it either a
    /// segment's coding or the searches over its pieces, never both. A
    /// segment at a 1 MiB dictionary is one piece, so one search runs; at
    /// 4 MiB it is four, searched two at once. Each search is priced as a
    /// held member's are: below level 5 by the longest encode it runs, at
    /// level 5 by a whole piece.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_streamed_segment_is_searched_or_coded_beside_its_window() {
        use crate::filter_search::longest_specs_encode;
        crate::parallel::private_pool(4).install(|| {
            for (dictionary, pieces) in [(1 << 20, 1), (4 << 20, 2)] {
                for level in 1..=5 {
                    let options = rar40()
                        .with_compression_level(level)
                        .with_dictionary_size(dictionary);
                    let encode = super::rar29_encode_options_for_options(options).unwrap();
                    let lazy = encode.with_optimal_parse_passes(0);
                    let effort = super::SearchEffort::for_options(options);
                    let piece = super::RAR29_FILTER_SEARCH_BYTES;
                    let case = format!("{} MiB, level {level}", dictionary >> 20);

                    let longest =
                        longest_specs_encode(&super::Rar29Search::at(0, encode, effort), piece);
                    let one_search = super::rar29_search_encode_workspace(
                        longest,
                        effort.sample_options(longest, lazy),
                    );
                    let whole_piece = super::rar29_search_encode_workspace(piece, lazy);
                    if level < 5 {
                        assert!(one_search < whole_piece, "{case}");
                    } else {
                        assert_eq!(one_search, whole_piece, "{case}");
                    }

                    let streamed = crate::codec::rar29::StreamedLzWorkspace::new(encode);
                    let lz = super::Rar29StreamedLz::new(
                        options,
                        &crate::MemberCoding::Compressed,
                        encode,
                    );
                    assert_eq!(lz.search, pieces * one_search, "{case}");
                    assert_eq!(lz.window, streamed.window, "{case}");
                    assert_eq!(
                        lz.coding,
                        streamed.coding
                            + super::rar29_optimal_parse_workspace(
                                options,
                                streamed.segment as u64
                            ),
                        "{case}"
                    );
                    let charge =
                        |coding| super::streamed_workspace(options, &coding, super::PpmdHeld::None);
                    assert_eq!(
                        charge(crate::MemberCoding::Compressed),
                        lz.window + lz.coding.max(lz.search),
                        "{case}"
                    );
                    assert_eq!(
                        charge(crate::MemberCoding::Filtered(crate::FilterPolicy::None)),
                        lz.window + lz.coding,
                        "{case}"
                    );
                }
            }
        });
    }

    /// Room for an encode beside a streamed segment's search is lent from
    /// what the member's charge holds idle while it searches, and only what
    /// that falls short of is taken from the budget. Both go back on drop.
    #[test]
    fn a_streamed_search_borrows_its_idle_coding_before_the_budget() {
        let resources = crate::WriterResources::default().with_memory_limit(100);
        let idle = std::sync::Mutex::new(10);
        let left = || *idle.lock().unwrap();
        let first = super::LentRoom::take(&idle, 6, &resources).unwrap();
        assert!(first._permit.is_none());
        assert_eq!(left(), 4);
        assert!(super::LentRoom::take(&idle, 200, &resources).is_none());
        assert_eq!(left(), 4, "a refusal hands back what it would have lent");
        let second = super::LentRoom::take(&idle, 6, &resources).unwrap();
        assert_eq!(
            second._permit.as_ref().map(|permit| permit.bytes()),
            Some(2)
        );
        assert_eq!(left(), 0);
        drop((first, second));
        assert_eq!(left(), 10);
        assert_eq!(resources.workspace_peak(), 2);
        assert!(
            resources.try_acquire(100).is_some(),
            "the budget is whole again"
        );
    }

    /// Sixteen-bit stereo: two tones with noise in the low bits, which as
    /// bytes spread over more than seven and a half bits apiece.
    fn noisy_stereo(len: usize) -> Vec<u8> {
        let mut state = 0x6170_0001_u32;
        let mut data = Vec::with_capacity(len + 4);
        let mut phase = 0.0f64;
        while data.len() < len {
            phase += 0.013;
            for (scale, rate) in [(12000.0, 1.0), (9000.0, 1.5)] {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let sample = (scale * (phase * rate).sin()) as i32 + (state & 0xff) as i32 - 128;
                data.extend_from_slice(&(sample as i16).to_le_bytes());
            }
        }
        data.truncate(len);
        data
    }

    /// The reduced searches skip bytes that look random, which no filter
    /// shrinks. Noisy samples look random byte by byte, but not sample by
    /// sample, which is what a delta filter codes, so they are still searched.
    #[test]
    fn the_reduced_searches_skip_noise_but_not_noisy_samples() {
        let stereo = noisy_stereo(256 * 1024);
        assert!(
            crate::codec::rar29::order0_entropy(&stereo) > super::REDUCED_SEARCH_RANDOM_ABOVE_BITS
        );
        let noise = noise(256 * 1024);
        for effort in [super::SearchEffort::Least, super::SearchEffort::Reduced] {
            assert!(!effort.skips(&stereo), "{effort:?} skipped the samples");
            assert!(effort.skips(&noise), "{effort:?} searched noise");
            // Too short to sample spread out, judged whole.
            assert!(
                !effort.skips(&stereo[..4096]),
                "{effort:?} skipped a few samples"
            );
            assert!(
                effort.skips(&noise[..4096]),
                "{effort:?} searched a little noise"
            );
        }
        assert!(!super::SearchEffort::Full.skips(&noise));
    }

    /// A sound that comes back in a later piece is left to delta in both,
    /// though neither piece repeats anything itself, and at any thread count.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_sound_that_comes_back_in_a_later_piece_gets_no_audio_filter() {
        let piece = 320 * 1024;
        let once = crate::test_data::loud_high_tones(2 * piece);
        let twice = once[..piece].repeat(2);
        let effort = super::SearchEffort::Full;
        for level in [3, 5] {
            let options = super::rar29_encode_options_for_level(Some(level)).unwrap();
            let audio_pieces = |data: &[u8], threads: usize| {
                let specs = crate::parallel::private_pool(threads).install(|| {
                    super::rar29_piece_filters(data, 0, options, effort, piece, &|| false, &|_| {
                        Some(())
                    })
                    .unwrap()
                });
                specs
                    .iter()
                    .filter(|spec| matches!(spec.kind, crate::FilterKind::Audio { .. }))
                    .count()
            };
            assert_eq!(audio_pieces(&once, 2), 2, "level {level}");
            for threads in [1, 2, 8] {
                let found = audio_pieces(&twice, threads);
                assert_eq!(found, 0, "level {level}, {threads} threads");
            }
        }
    }

    /// Level 1 searches its pieces at once, finds the filter the samples
    /// want and none for the noise, and finds the same at any thread count.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn level_one_filters_noisy_samples_alike_on_any_thread_count() {
        let piece = 128 * 1024;
        let stereo = noisy_stereo(2 * piece);
        let noise = noise(2 * piece);
        let data = [
            &stereo[..piece],
            &noise[..piece],
            &stereo[piece..],
            &noise[piece..],
        ]
        .concat();
        let options = super::rar29_encode_options_for_level(Some(1)).unwrap();
        let search = |threads: usize| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| {
                    super::rar29_piece_filters(
                        &data,
                        0,
                        options,
                        super::SearchEffort::Least,
                        piece,
                        &|| false,
                        &|_| Some(()),
                    )
                    .unwrap()
                })
        };
        let specs = search(1);
        for (index, start) in (0..data.len()).step_by(piece).enumerate() {
            let filtered = specs.iter().any(|spec| {
                spec.range
                    .as_ref()
                    .is_some_and(|range| range.start >= start && range.end <= start + piece)
            });
            assert_eq!(filtered, index % 2 == 0, "piece at {start}: {specs:?}");
        }
        for threads in [2, 8] {
            assert_eq!(search(threads), specs, "{threads} threads");
        }
        let plain = super::encode_rar29_lz_member(&data, options, 0x31, None).unwrap();
        let packed = super::Unpack29Encoder::with_options(options)
            .encode_member_with_filters(&data, &specs)
            .unwrap();
        assert!(
            packed.len() * 10 < plain.data.len() * 9,
            "filtered {} bytes, plain {}",
            packed.len(),
            plain.data.len()
        );
        assert_eq!(unpack29_decode(&packed, data.len()).unwrap(), data);
    }

    /// The next xorshift step of `state`.
    fn xorshift(state: &mut u32) -> u32 {
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        *state
    }

    /// Eight-bit mono: two tones with a few steps of noise on every sample.
    fn noisy_mono8(len: usize) -> Vec<u8> {
        let mut state = 0x6d38_0001_u32;
        (1..=len)
            .map(|index| {
                let phase = index as f64 * 0.013;
                let tone = 128.0 + 90.0 * phase.sin() + 20.0 * (phase * 3.7).sin();
                let noise = (xorshift(&mut state) % 9) as f64 - 4.0;
                (tone + noise).clamp(0.0, 255.0) as u8
            })
            .collect()
    }

    /// 24-bit pixels 1024 to a row: red and green ramps with two bits of
    /// noise, blue a clean diagonal.
    fn noisy_rgb(len: usize) -> Vec<u8> {
        let mut state = 0x7267_0001_u32;
        let mut data = Vec::with_capacity(len + 3);
        let mut pixel = 0usize;
        while data.len() < len {
            let (x, y) = (pixel % 1024, pixel / 1024);
            data.push((x as u32 + xorshift(&mut state) % 4) as u8);
            data.push((y as u32 / 2 + xorshift(&mut state) % 4) as u8);
            data.push(((x + y) / 3) as u8);
            pixel += 1;
        }
        data.truncate(len);
        data
    }

    /// Sound the audio filter has turned into small noisy differences codes
    /// smaller as literals than with the short matches noise offers, and no
    /// level codes it larger than literals alone.
    #[test]
    fn no_level_codes_filtered_noise_larger_than_its_literals() {
        let data = noisy_mono8(256 * 1024);
        let filters = [FilterSpec::whole(FilterKind::Audio { channels: 1 })];
        let encode = |options: super::Rar29EncodeOptions| {
            super::Unpack29Encoder::with_options(options)
                .encode_member_with_filters(&data, &filters)
                .unwrap()
        };
        let literals = encode(super::rar29_encode_options_for_level(Some(0)).unwrap());
        for level in 1..=5 {
            let packed = encode(super::rar29_encode_options_for_level(Some(level)).unwrap());
            assert!(
                packed.len() <= literals.len(),
                "level {level}: {} bytes, literals alone {}",
                packed.len(),
                literals.len()
            );
            assert_eq!(unpack29_decode(&packed, data.len()).unwrap(), data);
        }
    }

    /// Noisy pixels through the delta filter, a member long enough for level
    /// 2's chains to key on six bytes. Level 3 keys on six in differences too.
    #[test]
    fn level_three_packs_delta_filtered_pixels_no_larger_than_level_two() {
        let data = noisy_rgb(1200 * 1024);
        let filters = [FilterSpec::whole(FilterKind::Delta { channels: 3 })];
        let encode = |level: u8| {
            super::Unpack29Encoder::with_options(
                super::rar29_encode_options_for_level(Some(level)).unwrap(),
            )
            .encode_member_with_filters(&data, &filters)
            .unwrap()
        };
        let (two, three) = (encode(2), encode(3));
        assert!(
            three.len() <= two.len(),
            "level 3 {} bytes, level 2 {}",
            three.len(),
            two.len()
        );
        assert_eq!(unpack29_decode(&three, data.len()).unwrap(), data);
    }

    /// The literals-alone fallback and six-byte keys over filtered
    /// differences decide per block and per member, never per thread.
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn filtered_noise_codes_alike_on_any_thread_count() {
        let mono = noisy_mono8(256 * 1024);
        let pixels = noisy_rgb(1200 * 1024);
        let cases = [
            (&mono, FilterSpec::whole(FilterKind::Audio { channels: 1 })),
            (
                &pixels,
                FilterSpec::whole(FilterKind::Delta { channels: 3 }),
            ),
        ];
        for (data, filter) in cases {
            for level in 1..=3 {
                let encode = |threads: usize| {
                    rayon::ThreadPoolBuilder::new()
                        .num_threads(threads)
                        .build()
                        .unwrap()
                        .install(|| {
                            super::Unpack29Encoder::with_options(
                                super::rar29_encode_options_for_level(Some(level)).unwrap(),
                            )
                            .encode_member_with_filters(data, std::slice::from_ref(&filter))
                            .unwrap()
                        })
                };
                let one = encode(1);
                for threads in [2, 8] {
                    assert!(
                        encode(threads) == one,
                        "{filter:?} level {level}: {threads} threads changed the member"
                    );
                }
            }
        }
    }

    #[test]
    fn a_long_text_member_is_screened_rather_than_coded_by_every_engine() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let text = word_text(super::PPMD_LITERAL_TRIAL_BYTES + 1);
        let options = super::rar29_encode_options_for_options(rar40())
            .unwrap()
            .with_optimal_parse_passes(0);
        let models = super::ppmd_models_for_level(3);
        let trial = |exhaustive| {
            let runs = AtomicUsize::new(0);
            let (engine, packed) =
                super::text_trial(&text, options, models, exhaustive, &|encode| {
                    runs.fetch_add(1, Ordering::Relaxed);
                    encode(&mut |_| true).map_err(super::map_codec_cancel)
                })
                .unwrap();
            (engine, packed, runs.into_inner())
        };

        // The LZ screen and PPMd with escapes; plain PPMd and the full LZ
        // parse are not worth coding on a member this long.
        let (engine, screened, runs) = trial(false);
        assert!(matches!(
            engine,
            super::StreamedEngine::Ppmd {
                escapes: Some(_),
                ..
            }
        ));
        assert_eq!(runs, 2);
        // Coding every candidate finds the same winner.
        let (_, every, runs) = trial(true);
        assert_eq!(runs, 3);
        assert_eq!(screened, every);
    }

    /// A script that carries its own machine code: 16 KiB of text, then x86
    /// calls for the rest of `size`.
    fn script_then_code(size: usize) -> Vec<u8> {
        let mut data = word_text(16 * 1024);
        let code = x86_calls(size - data.len());
        data.extend_from_slice(&code);
        data
    }

    fn total_pack_size(archive: &[u8]) -> u64 {
        let parsed = crate::rar15_40::Archive::parse(archive).unwrap();
        let total = parsed.files().map(|file| file.pack_size).sum();
        total
    }

    fn assert_holds(archive: &[u8], members: &[(&str, &[u8])]) {
        let reader = crate::ArchiveReader::read(archive).unwrap();
        for (name, data) in members {
            let read = reader.read_member(name.as_bytes(), None).unwrap();
            assert_eq!(read.as_deref(), Some(*data), "{name}");
        }
    }

    #[test]
    fn a_member_that_opens_with_text_is_searched_for_the_code_after_it() {
        let data = script_then_code(1024 * 1024);
        let members = entries(&[("tool", &data)]);
        let options = rar40().with_compression_level(3);

        let searched = in_memory_with(&members, options, crate::MemberCoding::Compressed);
        let unfiltered = in_memory_with(
            &members,
            options,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
        );

        assert_holds(&searched, &[("tool", &data)]);
        let (searched, unfiltered) = (total_pack_size(&searched), total_pack_size(&unfiltered));
        assert!(
            searched * 2 < unfiltered,
            "{searched} searched against {unfiltered} unfiltered"
        );
    }

    #[test]
    fn a_solid_member_that_opens_with_text_is_searched_for_the_code_after_it() {
        let notes = word_text(20_000);
        let data = script_then_code(1024 * 1024);
        let members = entries(&[("notes.txt", &notes), ("tool", &data)]);
        let mut options = rar40().with_compression_level(3);
        options.features.solid = true;

        let searched = in_memory_with(&members, options, crate::MemberCoding::Compressed);
        let unfiltered = in_memory_with(
            &members,
            options,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
        );

        assert_holds(&searched, &[("notes.txt", &notes), ("tool", &data)]);
        let (searched, unfiltered) = (total_pack_size(&searched), total_pack_size(&unfiltered));
        assert!(
            searched * 2 < unfiltered,
            "{searched} searched against {unfiltered} unfiltered"
        );
    }

    #[test]
    fn a_streamed_segment_that_opens_with_text_is_searched_for_the_code_after_it() {
        // With a 64 KiB window a segment is 2 MiB, so the text opens
        // the first segment and the code fills the rest of it.
        let data = script_then_code(2 * 1024 * 1024);
        let members = entries(&[("tool", &data)]);
        let options = rar40()
            .with_compression_level(3)
            .with_dictionary_size(64 * 1024);

        let out = streamed_with(&members, options, crate::MemberCoding::Compressed, None).unwrap();
        assert!(out.seeks > 0, "the member was not streamed");
        let searched = streamed_member(&out.inner.into_inner(), 0, &data).len() as u64;
        let unfiltered = streamed_with(
            &members,
            options,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
            None,
        )
        .unwrap();
        let unfiltered = pack_size(&unfiltered.inner.into_inner(), 0);

        assert!(
            searched * 2 < unfiltered,
            "{searched} searched against {unfiltered} unfiltered"
        );
    }

    /// A script carrying more than 4 MiB of x86 calls, with the middle of the
    /// code given over to `call` instructions that each reach the next one.
    ///
    /// The scanner takes the code, middle and all, for one region. The filter
    /// turns each of those self-calls into a different address, so in the
    /// middle it costs, and a screen that samples the region only there turns
    /// the whole region down. Everywhere else it is worth more than half the
    /// packed size.
    fn script_then_code_with_a_costly_middle() -> Vec<u8> {
        let text = 16 * 1024;
        let mut data = word_text(text);
        data.extend_from_slice(&x86_calls(4 * 1024 * 1024 + 256 * 1024));
        let middle = (text + data.len()) / 2;
        let mut record = [0x90u8; 16];
        record[0] = 0xe8;
        record[1..5].copy_from_slice(&0u32.to_le_bytes());
        for (at, byte) in data[middle - 128 * 1024..middle + 128 * 1024]
            .iter_mut()
            .enumerate()
        {
            *byte = record[at % record.len()];
        }
        data
    }

    #[test]
    fn a_long_code_region_is_screened_across_its_length() {
        use crate::FilterKind;
        let data = script_then_code_with_a_costly_middle();
        for level in [3, 4, 5] {
            let options = super::rar29_encode_options_for_level(Some(level)).unwrap();
            let candidates = crate::filter_search::filter_candidates(
                &super::Rar29Search::MEMBER,
                &data,
                options,
            )
            .unwrap();
            assert!(
                candidates.iter().any(|specs| specs
                    .iter()
                    .any(|spec| matches!(spec.kind, FilterKind::E8 | FilterKind::E8E9))),
                "level {level}: no x86 candidate in {candidates:?}"
            );
        }
    }

    #[test]
    fn a_long_code_region_is_filtered_solid_or_not() {
        let data = script_then_code_with_a_costly_middle();
        let members = entries(&[("tool", &data)]);
        // Level 1 takes the scanner's regions as found, level 2 screens them.
        for level in [1, 2] {
            let options = rar40().with_compression_level(level);
            let unfiltered = in_memory_with(
                &members,
                options,
                crate::MemberCoding::Filtered(crate::FilterPolicy::None),
            );
            let unfiltered = total_pack_size(&unfiltered);
            for solid in [false, true] {
                let mut options = options;
                options.features.solid = solid;
                let archive = in_memory_with(&members, options, crate::MemberCoding::Compressed);
                assert_holds(&archive, &[("tool", &data)]);
                let searched = total_pack_size(&archive);
                assert!(
                    searched * 2 < unfiltered,
                    "level {level}, solid {solid}: {searched} searched against {unfiltered} unfiltered"
                );
            }
        }
    }

    fn named(kind: crate::FilterKind) -> crate::MemberCoding {
        crate::MemberCoding::Filtered(crate::FilterPolicy::explicit(kind))
    }

    fn pack_size(archive: &[u8], index: usize) -> u64 {
        let parsed = crate::rar15_40::Archive::parse(archive).unwrap();
        let size = parsed.files().nth(index).unwrap().pack_size;
        size
    }

    #[test]
    fn the_search_finds_the_audio_filter_on_loud_high_tones() {
        use crate::{FilterKind, FilterPolicy, MemberCoding};
        let data = crate::test_data::loud_high_tones(256 * 1024);
        let members = entries(&[("tones.raw", &data)]);
        for level in [3, 5] {
            let mut options = rar40();
            options.compression_level = Some(level);
            let packed = |coding| pack_size(&in_memory_with(&members, options, coding), 0);
            let audio = packed(named(FilterKind::Audio { channels: 1 }));
            let delta = packed(named(FilterKind::Delta { channels: 1 }));
            let plain = packed(MemberCoding::Filtered(FilterPolicy::None));
            assert!(
                audio * 10 < delta.min(plain) * 9,
                "level {level}: audio {audio}, delta {delta}, plain {plain}"
            );
            let searched = packed(MemberCoding::Compressed);
            assert!(
                searched <= audio,
                "level {level}: {searched} against {audio}"
            );
        }
    }

    /// On samples the audio filter wins, but delta's output repeats further
    /// apart than a sample is long, and packs smaller whole.
    #[test]
    fn the_search_leaves_a_clean_tone_to_delta() {
        use crate::{FilterKind, MemberCoding};
        let data = crate::test_data::clean_tone(512 * 1024);
        let members = entries(&[("tone.raw", &data)]);
        for level in [1, 2, 3, 5] {
            let mut options = rar40();
            options.compression_level = Some(level);
            let packed = |coding| pack_size(&in_memory_with(&members, options, coding), 0);
            let audio = packed(named(FilterKind::Audio { channels: 2 }));
            let delta = packed(named(FilterKind::Delta { channels: 2 }));
            assert!(
                delta * 5 < audio * 4,
                "level {level}: delta {delta}, audio {audio}"
            );
            let searched = packed(MemberCoding::Compressed);
            assert!(
                searched * 100 < delta * 101,
                "level {level}: {searched} against {delta}"
            );
        }
    }

    #[test]
    fn a_member_with_a_named_filter_streams_what_the_in_memory_writer_writes() {
        use crate::FilterKind;
        let large = binary_member(640 * 1024 + 4321);
        let mut audio = audio();
        audio.truncate(768 * 1024);
        let small: &[u8] = b"small and below the threshold\n";
        // Several segments a member, so records meet their boundaries.
        let mut segmented = rar40();
        segmented.dictionary_size = Some(128 * 1024);
        // E8 and delta take the paths E8E9 and audio do; delta is named below.
        for (data, kind) in [
            (&large, FilterKind::E8E9),
            (&audio, FilterKind::Audio { channels: 4 }),
        ] {
            let members = entries(&[("small.txt", small), ("large.bin", data)]);
            for (window, options) in [("fitted", rar40()), ("128K", segmented)] {
                let out = streamed_with(&members, options, named(kind), None).unwrap();

                assert!(out.seeks > 0, "{kind:?} {window}: not streamed");
                let archive = out.inner.into_inner();
                assert_eq!(
                    extracted_set(std::slice::from_ref(&archive), None),
                    [
                        (b"small.txt".to_vec(), small.to_vec()),
                        (b"large.bin".to_vec(), data.to_vec()),
                    ],
                    "{kind:?} {window}"
                );
                let whole = in_memory_with(&members, options, named(kind));
                // An x86 record covers 128 KiB, so segment boundaries fall
                // between records; delta and audio records are cut at them.
                if matches!(kind, FilterKind::E8 | FilterKind::E8E9) || window == "fitted" {
                    assert_eq!(archive, whole, "{kind:?} {window}");
                } else {
                    let (streamed, whole) = (pack_size(&archive, 1), pack_size(&whole, 1));
                    assert!(
                        streamed * 1000 <= whole * 1002,
                        "{kind:?} {window}: {streamed} streamed against {whole} in memory"
                    );
                }
            }
        }
        // Forced PPMd declares each record as it reaches it, and reads a
        // record whole before coding any of it, so even a delta member read in
        // many segments codes what it does in memory. It reads at most 512 KiB
        // a segment at a 128 KiB window, whatever the thread count, so these
        // shorter members still cross a boundary there; PPMd costs ten times
        // what LZ does here.
        for (data, kind) in [
            (&large[..512 * 1024 + 4321], FilterKind::E8E9),
            (
                &audio[..512 * 1024 + 4321],
                FilterKind::Delta { channels: 4 },
            ),
        ] {
            let members = entries(&[("small.txt", small), ("large.bin", data)]);
            for (window, mut options) in [("fitted", rar40()), ("128K", segmented)] {
                options.method = super::Rar29Method::Ppmd;
                let out = streamed_with(&members, options, named(kind), None).unwrap();

                assert!(out.seeks > 0, "PPMd {kind:?} {window}: not streamed");
                let archive = out.inner.into_inner();
                assert_eq!(
                    archive,
                    in_memory_with(&members, options, named(kind)),
                    "PPMd {kind:?} {window}"
                );
                assert_eq!(
                    extracted_set(std::slice::from_ref(&archive), None),
                    [
                        (b"small.txt".to_vec(), small.to_vec()),
                        (b"large.bin".to_vec(), data.to_vec()),
                    ],
                    "PPMd {kind:?} {window}"
                );
            }
        }
        // The filter was applied, not just named.
        let members = entries(&[("audio.wav", &audio)]);
        let unfiltered = streamed_with(
            &members,
            segmented,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
            None,
        )
        .unwrap();
        let filtered = streamed_with(
            &members,
            segmented,
            named(FilterKind::Delta { channels: 4 }),
            None,
        )
        .unwrap();
        assert!(
            pack_size(&filtered.inner.into_inner(), 0) * 5
                < pack_size(&unfiltered.inner.into_inner(), 0) * 3
        );
    }

    /// Each member's method and packed bytes.
    fn packed_members(archive: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let parsed = crate::rar15_40::Archive::parse(archive).unwrap();
        parsed
            .files()
            .map(|file| (file.method, file.packed_data(&parsed).unwrap()))
            .collect()
    }

    #[test]
    fn a_named_filter_streams_on_a_solid_chain_and_through_a_pipe() {
        // Each over the 256 KiB the large members stream and spool above, and
        // no larger: forced PPMd codes them at a few hundred KiB a second.
        let large = binary_member(300 * 1024 + 4321);
        let noise = noise(300 * 1024 + 7);
        let files: [(&str, &[u8]); 4] = [
            ("before.bin", &large[1000..41000]),
            ("large.bin", &large),
            ("after.bin", &large[large.len() - 40000..]),
            ("noise.bin", &noise),
        ];
        let members = entries(&files);
        let expected: Vec<_> = files
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();
        let coding = || named(crate::FilterKind::E8E9);
        let mut solid40 = rar40();
        solid40.features.solid = true;
        // Unchained, a named filter streams in
        // `a_member_with_a_named_filter_streams_what_the_in_memory_writer_writes`
        // and pipes in `a_piped_member_is_spooled_into_the_archive_a_file_gets`.
        let mut solid_ppmd = solid40;
        solid_ppmd.method = super::Rar29Method::Ppmd;
        for (name, options) in [("solid rar40", solid40), ("solid PPMd rar40", solid_ppmd)] {
            let out = streamed_with(&members, options, coding(), None).unwrap();
            assert!(out.seeks > 0, "{name}: not streamed");
            let file = out.inner.into_inner();
            let (piped, spooled) = piped_with(&members, options, coding());
            assert!(spooled, "{name}: the large members were not spooled");
            assert_eq!(piped, file, "{name}");
            let whole = in_memory_with(&members, options, coding());
            // In a chain, forced PPMd codes a named filter's member on its own,
            // as it does in memory, so it streams the bytes it codes there.
            if options.method == super::Rar29Method::Ppmd {
                assert_eq!(file, whole, "{name}");
            }
            // Both store the noise once it outgrows itself, filter or not.
            for archive in [&file, &whole] {
                assert_eq!(
                    packed_members(archive)[3].0,
                    0x30,
                    "{name}: the noise was not stored"
                );
            }
            assert_eq!(extracted_set(&[file], None), expected, "{name}");
            assert_eq!(extracted_set(&[whole], None), expected, "{name}");
        }
    }

    #[test]
    fn a_member_that_does_not_shrink_is_stored_whatever_codes_it() {
        use super::Rar29Method;
        use crate::FilterKind;
        let text = word_text(40_000);
        let noise = noise(20_000);
        let files: [(&str, &[u8]); 3] = [
            ("before.txt", &text),
            ("noise.bin", &noise),
            ("after.txt", &text),
        ];
        let members = entries(&files);
        let expected: Vec<_> = files
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();
        for solid in [false, true] {
            for method in [Rar29Method::Auto, Rar29Method::Lz, Rar29Method::Ppmd] {
                for coding in [
                    crate::MemberCoding::Compressed,
                    named(FilterKind::E8E9),
                    named(FilterKind::Delta { channels: 4 }),
                ] {
                    let mut options = rar40();
                    options.features.solid = solid;
                    options.method = method;
                    let case = format!("solid {solid}, {method:?}, {coding:?}");

                    let archive = in_memory_with(&members, options, coding);

                    let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
                    let headers: Vec<_> = parsed.files().collect();
                    assert_eq!(headers[1].method, 0x30, "{case}");
                    assert_eq!(headers[1].pack_size, noise.len() as u64, "{case}");
                    // Storing ends a chain, so the member after it starts another.
                    assert!(!headers[2].is_solid(), "{case}");
                    assert_ne!(headers[2].method, 0x30, "{case}");
                    assert_eq!(
                        extracted_set(std::slice::from_ref(&archive), None),
                        expected,
                        "{case}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_source_that_shrinks_while_streaming_is_reported_as_changed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for full_opens in [0, 1] {
            let opens = AtomicUsize::new(0);
            let members = vec![super::StreamingEntry::new(
                b"shrinks.bin".to_vec(),
                crate::EntrySource::from_opener(1024 * 1024, move || {
                    let len = match opens.fetch_add(1, Ordering::Relaxed) < full_opens {
                        true => 1024 * 1024,
                        false => 512 * 1024,
                    };
                    Ok(Box::new(std::io::Cursor::new(binary_member(len))))
                }),
            )];
            let coding = crate::MemberCoding::Filtered(crate::FilterPolicy::None);

            let Err(crate::Error::AtEntry { source, .. }) = streamed(&members, coding, None) else {
                panic!("a shrunken source was written");
            };
            assert!(
                matches!(*source, crate::Error::SourceChanged(_)),
                "{source}"
            );
        }
    }

    #[test]
    fn a_streamed_member_reports_progress_and_can_be_cancelled() {
        use crate::atomic64::AtomicU64;
        use std::sync::atomic::Ordering;

        struct CancelPast(u64, AtomicU64);
        impl crate::WriteProgress for CancelPast {
            fn report(&self, event: crate::WriteProgressEvent<'_>) {
                if let crate::WriteProgressEvent::Advanced {
                    completed_bytes, ..
                } = event
                {
                    self.1.fetch_max(completed_bytes, Ordering::Relaxed);
                }
            }

            fn is_cancelled(&self) -> bool {
                self.1.load(Ordering::Relaxed) > self.0
            }
        }

        let large = binary_member(2 * 1024 * 1024);
        let members = entries(&[("large.bin", &large)]);
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::None);

        let finished = CancelPast(u64::MAX, AtomicU64::new(0));
        streamed(&members, coding(), Some(&finished)).unwrap();
        assert_eq!(finished.1.load(Ordering::Relaxed), large.len() as u64);

        let cancelled = CancelPast(512 * 1024, AtomicU64::new(0));
        assert!(matches!(
            streamed(&members, coding(), Some(&cancelled)),
            Err(crate::Error::Cancelled)
        ));
        assert!(cancelled.1.load(Ordering::Relaxed) < large.len() as u64);
    }

    fn extracted(archive: &[u8], password: Option<&[u8]>) -> Vec<(Vec<u8>, Vec<u8>)> {
        extracted_set(&[archive.to_vec()], password)
    }

    fn extracted_set(volumes: &[Vec<u8>], password: Option<&[u8]>) -> Vec<(Vec<u8>, Vec<u8>)> {
        let parsed: Vec<_> = volumes
            .iter()
            .map(|volume| crate::rar15_40::Archive::parse_with_password(volume, password).unwrap())
            .collect();
        let options = match password {
            Some(password) => crate::ArchiveReadOptions::with_password(password),
            None => crate::ArchiveReadOptions::default(),
        };
        crate::sinks::collect(|open| crate::rar15_40::extract_volumes_to(&parsed, options, open))
            .unwrap()
            .into_iter()
            .map(|(meta, data)| (meta.name, data))
            .collect()
    }

    /// The archive written to an output that cannot seek, large members spooled
    /// above the same threshold [`streamed_with`] streams above, and whether a
    /// spool sat in the temp directory while the archive came out.
    fn piped_with(
        entries: &[super::StreamingEntry],
        options: super::WriterOptions,
        coding: crate::MemberCoding,
    ) -> (Vec<u8>, bool) {
        struct Piped {
            out: Vec<u8>,
            dir: std::path::PathBuf,
            saw_spool: bool,
        }
        impl std::io::Write for Piped {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.saw_spool |= std::fs::read_dir(&self.dir)?.next().is_some();
                self.out.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = crate::scratch::case("rar15-40-piped");
        let members: Vec<_> = entries.iter().map(super::Member::from_streaming).collect();
        let write = |resources: &crate::WriterResources| {
            let mut out = Piped {
                out: Vec::new(),
                dir: dir.to_path_buf(),
                saw_spool: false,
            };
            super::write_archive_to(
                &members,
                options,
                coding.clone(),
                None,
                resources,
                None,
                super::CallerOutput::stream(&mut out).streaming_above(256 * 1024),
                None,
                None,
            )
            .unwrap();
            let left = std::fs::read_dir(&*dir).unwrap().count();
            assert_eq!(left, 0, "a spool was left behind");
            (out.out, out.saw_spool)
        };
        let resources = crate::WriterResources::default().with_temp_dir(dir.to_path_buf());
        let (on_disk, saw_spool) = write(&resources.clone().with_spools_on_disk());
        // Members this small spool in memory, to the same archive, give or
        // take the random salts of encrypted ones.
        let (in_memory, saw_memory_spool) = write(&resources);
        assert!(!saw_memory_spool, "a spool went to disk");
        assert_eq!(in_memory.len(), on_disk.len());
        if entries.iter().all(|entry| entry.password.is_none()) {
            assert!(in_memory == on_disk);
        }
        (on_disk, saw_spool)
    }

    #[test]
    fn a_piped_member_is_spooled_into_the_archive_a_file_gets() {
        // Over the 256 KiB members are spooled above.
        let large = binary_member(300 * 1024 + 4321);
        // Noise doesn't pay to compress, so its attempt restarts as stored.
        let noise = noise(300 * 1024 + 7);
        let members = entries(&[
            ("small.txt", b"small and below the threshold\n"),
            ("large.bin", &large),
            ("noise.bin", &noise),
        ]);
        let coding = || crate::MemberCoding::Compressed;
        let mut solid40 = rar40();
        solid40.features.solid = true;
        for (name, options) in [
            ("rar40", rar40()),
            ("solid rar40", solid40),
            ("rar20", rar20(3, false)),
            ("solid rar20", rar20(3, true)),
        ] {
            let (piped, spooled) = piped_with(&members, options, coding());
            assert!(spooled, "{name}: the large members were not spooled");
            let file = streamed_with(&members, options, coding(), None)
                .unwrap()
                .inner
                .into_inner();
            assert_eq!(piped, file, "{name}");
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn a_piped_password_protected_member_is_spooled_and_encrypted() {
        // Over the 256 KiB members are spooled above.
        let large = binary_member(300 * 1024 + 4321);
        let noise = noise(300 * 1024 + 7);
        let members: Vec<_> = entries(&[("large.bin", &large), ("noise.bin", &noise)])
            .into_iter()
            .map(|entry| entry.with_password(b"password".to_vec()))
            .collect();
        let coding = || crate::MemberCoding::Compressed;
        let sizes = |archive: &[u8]| {
            crate::rar15_40::Archive::parse_with_password(archive, Some(b"password"))
                .unwrap()
                .files()
                .map(|file| (file.method, file.pack_size, file.file_crc))
                .collect::<Vec<_>>()
        };
        for header_encryption in [false, true] {
            let mut options = rar40();
            options.features.header_encryption = header_encryption;
            let (piped, spooled) = piped_with(&members, options, coding());
            assert!(spooled, "-hp {header_encryption}");
            let file = streamed_with(&members, options, coding(), None)
                .unwrap()
                .inner
                .into_inner();
            // Salts differ between runs, so compare what they decide.
            assert_eq!(sizes(&piped), sizes(&file), "-hp {header_encryption}");
            assert_eq!(piped.len(), file.len(), "-hp {header_encryption}");
            let expected = [
                (b"large.bin".to_vec(), large.clone()),
                (b"noise.bin".to_vec(), noise.clone()),
            ];
            assert_eq!(extracted(&piped, Some(b"password")), expected);
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn a_password_protected_member_streams_encrypted() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(1024 * 1024 + 7);
        let members: Vec<_> = entries(&[
            ("small.txt", b"small and below the threshold\n"),
            ("large.bin", &large),
            ("noise.bin", &noise),
        ])
        .into_iter()
        .map(|entry| entry.with_password(b"password".to_vec()))
        .collect();
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::None);
        let sizes = |archive: &[u8]| {
            crate::rar15_40::Archive::parse_with_password(archive, Some(b"password"))
                .unwrap()
                .files()
                .map(|file| (file.method, file.pack_size, file.file_crc))
                .collect::<Vec<_>>()
        };

        for header_encryption in [false, true] {
            let mut options = rar40();
            options.features.header_encryption = header_encryption;

            let out = streamed_with(&members, options, coding(), None).unwrap();

            assert!(out.seeks > 0, "the large members were not streamed");
            let archive = out.inner.into_inner();
            let whole = in_memory_with(&members, options, coding());
            assert_eq!(sizes(&archive), sizes(&whole), "-hp {header_encryption}");
            assert_eq!(archive.len(), whole.len(), "-hp {header_encryption}");
            let stored = sizes(&archive)[2];
            assert_eq!(
                (stored.0, stored.1),
                (0x30, (noise.len() as u64).next_multiple_of(16))
            );
            let expected = [
                (
                    b"small.txt".to_vec(),
                    b"small and below the threshold\n".to_vec(),
                ),
                (b"large.bin".to_vec(), large.clone()),
                (b"noise.bin".to_vec(), noise.clone()),
            ];
            assert_eq!(extracted(&archive, Some(b"password")), expected);
        }
    }

    #[test]
    fn solid_members_stream_on_the_chain_and_leave_it_for_the_next() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(1024 * 1024 + 7);
        let mut options = rar40();
        options.features.solid = true;
        let coding = || crate::MemberCoding::Filtered(crate::FilterPolicy::None);
        let members = entries(&[
            ("before.bin", &large[1000..41000]),
            ("large.bin", &large),
            ("after.bin", &large[large.len() - 40000..]),
            ("noise.bin", &noise),
            ("last.bin", &large[5000..45000]),
        ]);

        let out = streamed_with(&members, options, coding(), None).unwrap();

        assert!(out.seeks > 0, "the large members were not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory_with(&members, options, coding()));
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        let after = parsed.files().nth(2).unwrap();
        assert!(after.pack_size < 1000, "{} bytes", after.pack_size);
    }

    fn rar20(level: u8, solid: bool) -> super::WriterOptions {
        let mut options =
            super::WriterOptions::new(ArchiveVersion::Rar20, FeatureSet::store_only());
        options.compression_level = Some(level);
        options.features.solid = solid;
        options
    }

    // Decodes each member in turn, as a solid chain if `solid`.
    fn rar20_members(archive: &[u8], solid: bool, members: &[&[u8]]) {
        let parsed = crate::rar15_40::Archive::parse(archive).unwrap();
        let mut decoder = crate::codec::rar20::Unpack20::new();
        for (file, data) in parsed.files().zip(members) {
            if !solid {
                decoder = crate::codec::rar20::Unpack20::new();
            }
            let packed = file.packed_data(&parsed).unwrap();
            if file.method == 0x30 {
                // A stored member ends a solid chain, as it does on the writer's side.
                assert_eq!(packed, *data);
                decoder = crate::codec::rar20::Unpack20::new();
                continue;
            }
            assert_eq!(decoder.decode_member(&packed, data.len()).unwrap(), *data);
        }
    }

    #[test]
    fn a_streamed_rar20_member_writes_the_archive_the_in_memory_writer_does() {
        // Over two blocks, so its tables change twice.
        let large = binary_member(2 * 1024 * 1024 + 4321);
        let small: &[u8] = b"small and below the threshold\n";
        let members = entries(&[("small.txt", small), ("large.bin", &large)]);
        let coding = || crate::MemberCoding::Compressed;

        let out = streamed_with(&members, rar20(3, false), coding(), None).unwrap();

        assert!(out.seeks > 0, "the large member was not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory_with(&members, rar20(3, false), coding()));
        rar20_members(&archive, false, &[small, &large]);
    }

    #[test]
    fn solid_rar20_members_stream_on_the_chain_and_leave_it_for_the_next() {
        let large = binary_member(1024 * 1024 + 4321);
        let members = [
            &large[1000..41000],
            &large[..],
            &large[large.len() - 40000..],
            &large[5000..45000],
        ];
        let named = entries(&[
            ("before.bin", members[0]),
            ("large.bin", members[1]),
            ("after.bin", members[2]),
            ("last.bin", members[3]),
        ]);
        let coding = || crate::MemberCoding::Compressed;

        let out = streamed_with(&named, rar20(3, true), coding(), None).unwrap();

        assert!(out.seeks > 0, "the large member was not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory_with(&named, rar20(3, true), coding()));
        rar20_members(&archive, true, &members);
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        let after = parsed.files().nth(2).unwrap();
        assert!(after.pack_size < 1000, "{} bytes", after.pack_size);
    }

    fn rar15(level: u8, solid: bool) -> super::WriterOptions {
        let mut options =
            super::WriterOptions::new(ArchiveVersion::Rar15, FeatureSet::store_only());
        options.compression_level = Some(level);
        options.features.solid = solid;
        options
    }

    fn named_contents(contents: &[(&str, &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
        contents
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect()
    }

    #[test]
    fn a_streamed_rar15_member_writes_the_archive_the_in_memory_writer_does() {
        // Over a window, so the member is coded in two.
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(300 * 1024);
        let contents = [
            ("small.txt", &b"small and below the threshold\n"[..]),
            ("large.bin", &large[..]),
            ("noise.bin", &noise[..]),
        ];
        let members = entries(&contents);
        let coding = || crate::MemberCoding::Compressed;
        let routed: Vec<_> = members.iter().map(super::Member::from_streaming).collect();
        assert!(super::streams_member(&routed[1], rar15(3, false), &coding(), 256 * 1024).unwrap());

        let out = streamed_with(&members, rar15(3, false), coding(), None).unwrap();

        assert!(out.seeks > 0, "the large member was not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory_with(&members, rar15(3, false), coding()));
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        let methods: Vec<_> = parsed.files().map(|file| file.method).collect();
        assert_eq!(methods, [0x33, 0x33, 0x30]);
        // An output that cannot seek gets the same archive through a spool.
        let (piped, saw_spool) = piped_with(&members, rar15(3, false), coding());
        assert!(saw_spool, "the large member was not spooled");
        assert!(piped == archive);
        assert_eq!(extracted_set(&[archive], None), named_contents(&contents));
    }

    #[test]
    fn solid_rar15_members_stream_on_the_chain_and_are_never_stored() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(300 * 1024);
        let contents = [
            ("before.bin", &large[1000..41000]),
            ("large.bin", &large[..]),
            ("noise.bin", &noise[..]),
            ("after.bin", &large[large.len() - 40000..]),
        ];
        let members = entries(&contents);
        let coding = || crate::MemberCoding::Compressed;

        let out = streamed_with(&members, rar15(3, true), coding(), None).unwrap();

        assert!(out.seeks > 0, "the large members were not streamed");
        let archive = out.inner.into_inner();
        assert_eq!(archive, in_memory_with(&members, rar15(3, true), coding()));
        // Storing one would break the chain RAR 1.5 readers follow.
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        assert!(parsed.files().all(|file| file.method != 0x30));
        assert_eq!(extracted_set(&[archive], None), named_contents(&contents));
    }

    #[test]
    fn a_streamed_rar15_member_splits_into_the_volumes_the_in_memory_writer_does() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(300 * 1024);
        let contents = [
            ("small.txt", &b"small and below the threshold\n"[..]),
            ("large.bin", &large[..]),
            ("noise.bin", &noise[..]),
        ];
        let members = entries(&contents);
        let coding = || crate::MemberCoding::Compressed;
        for solid in [false, true] {
            let routed: Vec<_> = members.iter().map(super::Member::from_streaming).collect();
            let streams = super::streams_member(&routed[1], rar15(3, solid), &coding(), 256 * 1024);
            assert!(streams.unwrap());

            let streamed = volume_set(
                &members,
                rar15(3, solid),
                coding(),
                100_000,
                256 * 1024,
                None,
            )
            .unwrap();

            let whole =
                volume_set(&members, rar15(3, solid), coding(), 100_000, u64::MAX, None).unwrap();
            assert!(streamed.len() > 2);
            assert!(streamed == whole, "solid: {solid}");
            assert_eq!(extracted_set(&streamed, None), named_contents(&contents));
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn a_password_protected_rar15_member_streams_without_padding() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(300 * 1024 + 5);
        let contents = [("large.bin", &large[..]), ("noise.bin", &noise[..])];
        let members: Vec<_> = entries(&contents)
            .into_iter()
            .map(|entry| entry.with_password(b"password".to_vec()))
            .collect();
        let coding = || crate::MemberCoding::Compressed;
        for solid in [false, true] {
            let out = streamed_with(&members, rar15(3, solid), coding(), None).unwrap();

            assert!(out.seeks > 0, "the large members were not streamed");
            let archive = out.inner.into_inner();
            // The RAR 1.5 cipher works a byte at a time, so nothing is padded,
            // and with no salt the archive is the one written in memory.
            let whole = in_memory_with(&members, rar15(3, solid), coding());
            assert!(archive == whole, "solid: {solid}");
            assert_eq!(
                extracted(&archive, Some(b"password")),
                named_contents(&contents)
            );
        }
    }

    #[test]
    fn rar15_charges_an_index_whatever_the_member_size() {
        for level in [1, 3, 5] {
            let options = rar15(level, false);
            let small = super::member_workspace(
                options,
                1 << 20,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            let large = super::member_workspace(
                options,
                1 << 30,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            // Beyond the bytes it holds, a large member costs what a small one does.
            assert!(large - small <= 2 * ((1 << 30) - (1 << 20)));
            let streamed = super::streamed_workspace(
                options,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            assert!(streamed < 16 * 1024 * 1024, "{streamed}");
        }
    }

    #[test]
    fn rar20_charges_a_block_whatever_the_member_size() {
        // At one thread; each further thread adds a block, up to sixteen.
        let _cap = crate::parallel::ThreadCap::set(Some(1));
        for level in [3, 5] {
            let options = rar20(level, false);
            let small = super::member_workspace(
                options,
                1 << 20,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            let large = super::member_workspace(
                options,
                1 << 30,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            // Beyond the bytes it holds, a large member costs what a small one does.
            assert!(large - small <= 2 * ((1 << 30) - (1 << 20)));
            let streamed = super::streamed_workspace(
                options,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            );
            assert!(streamed < 128 * 1024 * 1024, "{streamed}");
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn solid_text_streams_ppmd_on_the_chain_model() {
        let text = word_text(1024 * 1024);
        let mut options = rar40();
        options.features.solid = true;
        let members: Vec<_> = entries(&[
            ("before.txt", &text[..60000]),
            ("large.txt", &text),
            ("after.txt", &text[text.len() - 60000..]),
        ])
        .into_iter()
        .map(|entry| entry.with_password(b"password".to_vec()))
        .collect();

        let out = streamed_with(&members, options, crate::MemberCoding::Compressed, None).unwrap();

        assert!(out.seeks > 0, "the text member was not streamed");
        let archive = out.inner.into_inner();
        let parsed =
            crate::rar15_40::Archive::parse_with_password(&archive, Some(b"password")).unwrap();
        let after = parsed.files().nth(2).unwrap();
        assert!(after.pack_size < 2000, "{} bytes", after.pack_size);
        let expected = [
            (b"before.txt".to_vec(), text[..60000].to_vec()),
            (b"large.txt".to_vec(), text.clone()),
            (b"after.txt".to_vec(), text[text.len() - 60000..].to_vec()),
        ];
        assert_eq!(extracted(&archive, Some(b"password")), expected);
    }

    /// A chain member charged past its budget tries the PPMd sizes one model
    /// at a time, which codes the archive a large budget codes, at any thread
    /// count.
    #[test]
    #[cfg(feature = "parallel")]
    fn a_solid_chain_charged_past_its_budget_codes_the_same_at_any_thread_count() {
        const TRIAL: u64 = 128 * 1024;
        let text = word_text(TRIAL as usize + 16 * 1024);
        let mut options = rar40().with_compression_level(5);
        options.features.solid = true;
        let coding = crate::MemberCoding::Compressed;
        // The first member is too long for the run's own model trial, so it
        // tries every size the level does itself.
        let (first, after) = text.split_at(TRIAL as usize);
        let members = entries(&[("first.txt", first), ("after.txt", after)]);
        let write = |resources: &crate::WriterResources| {
            // Read on the thread that writes, which `install` picks.
            super::CHAIN_PPMD_TRIAL_CAP.set(TRIAL);
            let mut out = Vec::new();
            super::write_streaming_archive_to(
                &members,
                options,
                coding.clone(),
                None,
                resources,
                None,
                &mut out,
            )
            .unwrap();
            out
        };
        // The least the member is charged, at one thread.
        let one = crate::parallel::ThreadCap::set(Some(1));
        let charge = {
            let member = super::Member::from_streaming(&members[0]);
            let chain = super::SolidEncoder::for_target(options).unwrap();
            super::member_charge(&member, options, &coding, first.len() as u64, Some(&chain))
                .unwrap()
                .unwrap()
        };
        assert!(charge > crate::WriterResources::new(charge / 2).memory_limit());
        let large = write(&crate::WriterResources::new(charge * 4));
        drop(one);
        for threads in [1, 2, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let short = pool.install(|| write(&crate::WriterResources::new(charge / 2)));
            assert!(short == large, "{threads} threads changed the archive");
        }
        // The first member started the chain's PPMd model.
        assert_ne!(packed_members(&large)[0].1[0] & 0x80, 0);
        assert_eq!(
            extracted(&large, None),
            [
                (b"first.txt".to_vec(), first.to_vec()),
                (b"after.txt".to_vec(), after.to_vec()),
            ]
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn a_solid_member_searches_filters_against_the_chain() {
        let audio = audio();
        let mut options = rar40();
        options.features.solid = true;
        options.features.header_encryption = true;
        let members: Vec<_> = entries(&[
            ("before.wav", &audio[..80000]),
            ("audio.wav", &audio),
            ("after.wav", &audio[audio.len() - 80000..]),
        ])
        .into_iter()
        .map(|entry| entry.with_password(b"password".to_vec()))
        .collect();

        let out = streamed_with(&members, options, crate::MemberCoding::Compressed, None).unwrap();

        assert!(out.seeks > 0, "the audio member was not streamed");
        let archive = out.inner.into_inner();
        let unfiltered = in_memory_with(
            &members,
            options,
            crate::MemberCoding::Filtered(crate::FilterPolicy::None),
        );
        assert!(archive.len() * 5 < unfiltered.len() * 3);
        let expected = [
            (b"before.wav".to_vec(), audio[..80000].to_vec()),
            (b"audio.wav".to_vec(), audio.clone()),
            (b"after.wav".to_vec(), audio[audio.len() - 80000..].to_vec()),
        ];
        assert_eq!(extracted(&archive, Some(b"password")), expected);
    }

    fn counted_entries(
        members: &[(&str, &[u8])],
    ) -> (
        Vec<super::StreamingEntry>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let opens = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entries = members
            .iter()
            .map(|(name, data)| {
                let data = data.to_vec();
                let opens = opens.clone();
                super::StreamingEntry::new(
                    name.as_bytes().to_vec(),
                    crate::EntrySource::from_opener(data.len() as u64, move || {
                        opens.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        Ok(Box::new(std::io::Cursor::new(data.clone())))
                    }),
                )
            })
            .collect();
        (entries, opens)
    }

    fn stored_archive(
        entries: &[super::StreamingEntry],
        options: super::WriterOptions,
        seekable: bool,
    ) -> crate::Result<Vec<u8>> {
        let write = || {
            let resources = crate::WriterResources::default();
            let coding = crate::MemberCoding::Stored;
            if seekable {
                let mut output = std::io::Cursor::new(Vec::new());
                super::write_seekable_archive_to(
                    entries,
                    options,
                    coding,
                    Some(b"note"),
                    &resources,
                    None,
                    &mut output,
                )
                .map(|()| output.into_inner())
            } else {
                let mut output = Vec::new();
                super::write_streaming_archive_to(
                    entries,
                    options,
                    coding,
                    Some(b"note"),
                    &resources,
                    None,
                    &mut output,
                )
                .map(|()| output)
            }
        };
        #[cfg(feature = "encryption")]
        return crate::entropy::seeded::with(write);
        #[cfg(not(feature = "encryption"))]
        write()
    }

    fn stored_cases() -> Vec<(String, super::WriterOptions, Option<&'static [u8]>)> {
        let mut cases = Vec::new();
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            let options = super::WriterOptions::new(target, FeatureSet::store_only());
            cases.push((format!("{target:?}"), options, None));
            #[cfg(feature = "encryption")]
            {
                cases.push((format!("{target:?} encrypted"), options, Some(&b"pw"[..])));
                if target == ArchiveVersion::Rar40 {
                    let mut headers = FeatureSet::store_only();
                    headers.header_encryption = true;
                    let options = super::WriterOptions::new(target, headers);
                    cases.push((format!("{target:?} -hp"), options, Some(&b"pw"[..])));
                }
            }
        }
        cases
    }

    #[test]
    fn a_stored_member_to_a_seekable_output_is_opened_once() {
        let noise = noise(70_001);
        let contents: [(&str, &[u8]); 3] = [
            ("noise.bin", &noise),
            ("short.txt", b"short"),
            ("empty", b""),
        ];
        for (case, options, password) in stored_cases() {
            let (entries, opens) = counted_entries(&contents);
            let entries: Vec<_> = entries
                .into_iter()
                .map(|entry| match password {
                    Some(password) => entry.with_password(password.to_vec()),
                    None => entry,
                })
                .collect();
            let count = || opens.swap(0, std::sync::atomic::Ordering::Relaxed);

            let seekable = stored_archive(&entries, options, true).unwrap();
            let seekable_opens = count();
            let streamed = stored_archive(&entries, options, false).unwrap();
            let streamed_opens = count();

            assert_eq!((seekable_opens, streamed_opens), (3, 6), "{case}");
            assert!(seekable == streamed, "{case}: the archives differ");
            let expected: Vec<_> = contents
                .iter()
                .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                .collect();
            assert_eq!(extracted(&seekable, password), expected, "{case}");
        }
    }

    #[test]
    fn a_stored_source_that_changes_length_under_a_seekable_output_is_refused() {
        for (case, options, password) in stored_cases() {
            for (declared, actual) in [(4096, 4000usize), (4096, 4200), (0, 1)] {
                let entry = super::StreamingEntry::new(
                    b"moving.bin".to_vec(),
                    crate::EntrySource::from_opener(declared, move || {
                        Ok(Box::new(std::io::Cursor::new(vec![1u8; actual])))
                    }),
                );
                let entry = match password {
                    Some(password) => entry.with_password(password.to_vec()),
                    None => entry,
                };
                let error = stored_archive(&[entry], options, true).unwrap_err();
                assert!(
                    matches!(error.root_cause(), crate::Error::SourceChanged(_)),
                    "{case}, {actual}: {error:?}"
                );
                assert_eq!(
                    error.entry_context(),
                    Some((&b"moving.bin"[..], "writing")),
                    "{case}, {actual}"
                );
            }
        }
    }

    #[test]
    fn a_level_0_solid_member_to_a_seekable_output_is_opened_once() {
        let noise = noise(70_001);
        let contents: [(&str, &[u8]); 2] = [("noise.bin", &noise), ("short.txt", b"short")];
        for target in [ArchiveVersion::Rar20, ArchiveVersion::Rar40] {
            let mut features = FeatureSet::store_only();
            features.solid = true;
            let options = super::WriterOptions::new(target, features).with_compression_level(0);
            let (entries, opens) = counted_entries(&contents);
            let mut output = std::io::Cursor::new(Vec::new());
            super::write_seekable_archive_to(
                &entries,
                options,
                crate::MemberCoding::Compressed,
                None,
                &crate::WriterResources::default(),
                None,
                &mut output,
            )
            .unwrap();
            assert_eq!(
                opens.load(std::sync::atomic::Ordering::Relaxed),
                2,
                "{target:?}"
            );
            let expected: Vec<_> = contents
                .iter()
                .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                .collect();
            assert_eq!(
                extracted(&output.into_inner(), None),
                expected,
                "{target:?}"
            );
        }
    }

    #[test]
    fn a_stored_source_whose_contents_change_between_reads_to_a_stream_is_refused() {
        for (case, options, password) in stored_cases() {
            let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let entry = super::StreamingEntry::new(
                b"moving.bin".to_vec(),
                crate::EntrySource::from_opener(4096, move || {
                    let fill = opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u8;
                    Ok(Box::new(std::io::Cursor::new(vec![fill; 4096])))
                }),
            );
            let entry = match password {
                Some(password) => entry.with_password(password.to_vec()),
                None => entry,
            };
            let error = stored_archive(&[entry], options, false).unwrap_err();
            assert!(
                matches!(error.root_cause(), crate::Error::SourceChanged(_)),
                "{case}: {error:?}"
            );
        }
    }

    fn volume_set(
        entries: &[super::StreamingEntry],
        options: super::WriterOptions,
        coding: crate::MemberCoding,
        volume_size: usize,
        stream_above: u64,
        progress: Option<&dyn crate::WriteProgress>,
    ) -> crate::Result<Vec<Vec<u8>>> {
        let members: Vec<_> = entries.iter().map(super::Member::from_streaming).collect();
        let mut sink = crate::volume_sink::CollectedVolumes::new();
        let _above = crate::write_stream::StreamAbove::set(stream_above);
        super::volumes::split_members(
            &members,
            options,
            &coding,
            None,
            volume_size,
            &mut sink,
            &crate::WriterResources::default(),
            progress,
        )?;
        Ok(sink.take())
    }

    #[test]
    fn a_streamed_member_splits_into_the_volumes_the_in_memory_writer_does() {
        let large = binary_member(1024 * 1024 + 4321);
        let (members, opens) = counted_entries(&[
            ("small.txt", b"small and below the threshold\n"),
            ("large.bin", &large),
        ]);
        let coding = || crate::MemberCoding::Compressed;

        let streamed = volume_set(&members, rar40(), coding(), 100_000, 256 * 1024, None).unwrap();

        assert!(
            opens.load(std::sync::atomic::Ordering::Relaxed) > 2,
            "the large member was not streamed"
        );
        let whole = volume_set(&members, rar40(), coding(), 100_000, u64::MAX, None).unwrap();
        assert!(streamed.len() > 2);
        assert_eq!(streamed, whole);
    }

    #[test]
    fn a_streamed_rar20_member_splits_into_the_volumes_the_in_memory_writer_does() {
        // Over two blocks, so the set carries the table switches too.
        let large = binary_member(2 * 1024 * 1024 + 4321);
        let small: &[u8] = b"small and below the threshold\n";
        let contents = [("small.txt", small), ("large.bin", &large[..])];
        let (members, opens) = counted_entries(&contents);
        let coding = || crate::MemberCoding::Compressed;
        // RAR 2.0 has one engine, so it opens a member once to sample it and
        // once to code it either way.
        let routed: Vec<_> = members.iter().map(super::Member::from_streaming).collect();
        let streams = super::streams_member(&routed[1], rar20(3, false), &coding(), 256 * 1024);
        assert!(streams.unwrap());

        let streamed = volume_set(
            &members,
            rar20(3, false),
            coding(),
            100_000,
            256 * 1024,
            None,
        )
        .unwrap();

        assert_eq!(opens.load(std::sync::atomic::Ordering::Relaxed), 3);
        let whole =
            volume_set(&members, rar20(3, false), coding(), 100_000, u64::MAX, None).unwrap();
        assert!(streamed.len() > 2);
        assert_eq!(streamed, whole);
        let expected: Vec<_> = contents
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();
        assert_eq!(extracted_set(&streamed, None), expected);
    }

    /// Issue #1172: RAR 1.5 and 2.0 volumes have no end block, so unrar opens
    /// the next one only when the last member in this one continues there. Our
    /// own reader goes on either way.
    fn old_volumes_end_mid_member_when_members_stream(options: super::WriterOptions) {
        const ABOVE: u64 = 1000;
        let text = word_text(3_000);
        let noise = noise(1_500);
        let set = |contents: &[(&str, &[u8])], volume_size, password: Option<&[u8]>, above| {
            let (mut members, _) = counted_entries(contents);
            for member in &mut members {
                member.password = password.map(<[u8]>::to_vec);
            }
            let coding = crate::MemberCoding::Compressed;
            super::volumes::with_commit_growth(u64::MAX, || {
                volume_set(&members, options, coding, volume_size, above, None)
            })
        };
        let encrypts = cfg!(feature = "encryption") && !options.features.solid;
        let passwords: &[Option<&[u8]>] = match encrypts {
            true => &[None, Some(b"password")],
            false => &[None],
        };
        for (one, &password) in [&text, &noise]
            .into_iter()
            .flat_map(|one| passwords.iter().map(move |password| (one, password)))
        {
            let alone = set(&[("one", one)], 1 << 20, password, u64::MAX).unwrap();
            let parsed =
                crate::rar15_40::Archive::parse_with_password(&alone[0], password).unwrap();
            let packed = parsed.files().next().unwrap().pack_size as usize;
            let overhead = alone[0].len() - packed;
            let streams: &[(&str, &[u8])] = &[("one", one), ("two", &noise), ("end", b"end")];
            let small: &[(&str, &[u8])] = &[("one", one), ("nil", b""), ("two", b"two")];
            // Room for the headers up to the next byte of data, and some over.
            for (contents, near) in [(streams, 50), (small, 90)] {
                let expected: Vec<_> = contents
                    .iter()
                    .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                    .collect();
                let mut held_back = 0;
                // The first member ends in its first or its second volume, at
                // each distance from just past the volume's end to `near` short.
                for (parts, spare) in [1, 2]
                    .into_iter()
                    .flat_map(|n| (0..near / n).map(move |s| (n, s)))
                {
                    let volume_size = overhead + packed.div_ceil(parts) + spare - 4;
                    let case = format!(
                        "{:?} {password:?} {} {volume_size}",
                        options.target, contents[1].0
                    );
                    let volumes = set(contents, volume_size, password, ABOVE).expect(&case);
                    let parsed: Vec<_> = volumes
                        .iter()
                        .map(|volume| {
                            crate::rar15_40::Archive::parse_with_password(volume, password).unwrap()
                        })
                        .collect();
                    let (_, rest) = parsed.split_last().unwrap();
                    for volume in rest {
                        assert!(volume.files().last().unwrap().is_split_after(), "{case}");
                    }
                    assert!(volumes.iter().all(|volume| volume.len() <= volume_size));
                    assert!(extracted_set(&volumes, password) == expected, "{case}");
                    let whole = set(contents, volume_size, password, u64::MAX).unwrap();
                    assert!(
                        volumes == whole,
                        "{case}: not the volumes written in memory"
                    );

                    let tail = parsed.iter().flat_map(|volume| volume.files());
                    let tail = tail.filter(|file| file.name == b"one").last().unwrap();
                    if tail.is_split_before() && tail.pack_size == 1 {
                        held_back += 1;
                        if held_back == 1 {
                            unrar_reads_every_member(&volumes, password, contents, &case);
                        }
                    }
                }
                assert!(held_back > 0, "no volume was near enough its end");
            }
        }
    }

    /// Does nothing where unrar is not installed.
    fn unrar_reads_every_member(
        volumes: &[Vec<u8>],
        password: Option<&[u8]>,
        contents: &[(&str, &[u8])],
        case: &str,
    ) {
        let dir = crate::scratch::case("streamed-old-volumes");
        for (index, volume) in volumes.iter().enumerate() {
            let name = match index {
                0 => "set.rar".to_owned(),
                index => format!("set.r{:02}", index - 1),
            };
            std::fs::write(dir.join(name), volume).unwrap();
        }
        let password = match password {
            Some(password) => format!("-p{}", String::from_utf8_lossy(password)),
            None => "-p-".to_owned(),
        };
        let Ok(output) = std::process::Command::new("unrar")
            .args(["t", &password])
            .arg(dir.join("set.rar"))
            .output()
        else {
            return;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{case}: {text}");
        for (name, _) in contents {
            assert!(text.contains(name), "{case}: {name} is missing from {text}");
        }
    }

    #[test]
    fn rar15_volumes_end_mid_member_when_members_stream() {
        for solid in [false, true] {
            old_volumes_end_mid_member_when_members_stream(rar15(1, solid));
        }
    }

    #[test]
    fn rar20_volumes_end_mid_member_when_members_stream() {
        for solid in [false, true] {
            old_volumes_end_mid_member_when_members_stream(rar20(1, solid));
        }
    }

    #[test]
    fn an_incompressible_member_in_a_set_is_stored_with_nothing_left_over() {
        // Under the size members are sampled at, so it is coded as it goes and
        // judged on what that writes.
        let noise = noise(crate::incompressible::MIN_MEMBER as usize - 7);
        let large = binary_member(512 * 1024);
        let coding = || crate::MemberCoding::Compressed;
        // A stored lead leaves the noise most of a volume, or a few bytes, to start in.
        for lead_len in [100, 99_800] {
            let lead = super::tests::noise(lead_len);
            let contents = [
                ("lead.bin", &lead[..]),
                ("noise.bin", &noise[..]),
                ("large.bin", &large[..]),
            ];
            let (members, opens) = counted_entries(&contents);

            // Noise grows by less than the margin, so it is stored only where no growth is allowed.
            let streamed = super::volumes::with_commit_growth(u64::MAX, || {
                volume_set(&members, rar40(), coding(), 100_000, 256 * 1024, None)
            })
            .unwrap();

            assert!(
                opens.load(std::sync::atomic::Ordering::Relaxed) > 4,
                "the large members were not streamed"
            );
            let whole = volume_set(&members, rar40(), coding(), 100_000, u64::MAX, None).unwrap();
            assert_eq!(streamed, whole, "a {lead_len} byte lead");
            let expected: Vec<_> = contents
                .iter()
                .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                .collect();
            assert_eq!(extracted_set(&streamed, None), expected);
        }
    }

    #[test]
    fn a_member_whose_first_volume_does_not_compress_still_compresses_in_a_set() {
        // The noise fills the volume the member starts in, so it is all the member is judged by.
        // RAR 1.5 hands its packed bytes on a 1 MiB window at a time, so it needs more.
        let mut mixed = noise(1_200_000);
        mixed.extend_from_slice(&word_text(256 * 1024));
        let contents = [("mixed.bin", &mixed[..])];
        let (members, _) = counted_entries(&contents);
        let coding = || crate::MemberCoding::Compressed;
        // RAR 1.5 grows noise by about 1% at level 3, past the margin RAR 2.0 on gets.
        for options in [rar40(), rar20(3, false), rar15(3, false)] {
            let streamed =
                volume_set(&members, options, coding(), 100_000, 256 * 1024, None).unwrap();

            let whole = volume_set(&members, options, coding(), 100_000, u64::MAX, None).unwrap();
            assert_eq!(streamed, whole, "{:?}", options.target);
            let first = crate::rar15_40::Archive::parse(&streamed[0]).unwrap();
            assert_ne!(first.files().next().unwrap().method, 0x30);
            let expected = vec![(b"mixed.bin".to_vec(), mixed.clone())];
            assert_eq!(extracted_set(&streamed, None), expected);
        }
    }

    #[test]
    fn an_incompressible_member_in_a_set_grows_by_no_more_than_the_margin() {
        // Under the size members are sampled at, so it is coded as it goes and
        // judged on what that writes.
        let noise = noise(crate::incompressible::MIN_MEMBER as usize - 7);
        let total = |set: &[Vec<u8>]| set.iter().map(Vec::len).sum::<usize>();
        for (options, margin) in [
            (rar40(), 128),
            (rar20(3, false), 128),
            (rar15(3, false), 48),
        ] {
            // The noise starts with most of a volume, or a few bytes, to be judged by.
            for lead_len in [100, 99_800] {
                let lead = super::tests::noise(lead_len);
                let contents = [("lead.bin", &lead[..]), ("noise.bin", &noise[..])];
                let (members, _) = counted_entries(&contents);
                let set = |coding| volume_set(&members, options, coding, 100_000, 256 * 1024, None);

                let compressed = set(crate::MemberCoding::Compressed).unwrap();

                let stored = set(crate::MemberCoding::Stored).unwrap();
                let case = format!("{:?}, a {lead_len} byte lead", options.target);
                assert!(
                    total(&compressed) <= total(&stored) + noise.len() / margin,
                    "{case}: {} bytes against {} stored",
                    total(&compressed),
                    total(&stored)
                );
                assert!(compressed.iter().all(|volume| volume.len() <= 100_000));
                let expected: Vec<_> = contents
                    .iter()
                    .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                    .collect();
                assert_eq!(extracted_set(&compressed, None), expected, "{case}");
            }
        }
    }

    #[test]
    fn a_ppmd_member_starting_at_a_volume_end_waits_to_be_judged() {
        let lead = noise(99_800);
        let text = word_text(1024 * 1024);
        let contents = [("lead.bin", &lead[..]), ("text.txt", &text[..])];
        let (members, _) = counted_entries(&contents);

        let set = volume_set(
            &members,
            rar40(),
            crate::MemberCoding::Compressed,
            100_000,
            256 * 1024,
            None,
        )
        .unwrap();

        let first = crate::rar15_40::Archive::parse(&set[0]).unwrap();
        let start = first.files().nth(1).unwrap();
        assert!(start.pack_size < 34, "{} bytes", start.pack_size);
        assert_eq!(start.method, 0x33);
        let expected: Vec<_> = contents
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();
        assert_eq!(extracted_set(&set, None), expected);
    }

    #[test]
    fn a_member_over_4_gib_streams_into_a_set_but_is_refused_in_memory() {
        use crate::atomic64::AtomicU64;
        use std::sync::atomic::Ordering;

        const SIZE: u64 = (4 << 30) + 4099;
        struct Pattern(u64);
        impl std::io::Read for Pattern {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let count = (SIZE - self.0).min(buffer.len() as u64) as usize;
                for (offset, byte) in buffer[..count].iter_mut().enumerate() {
                    let at = self.0 + offset as u64;
                    *byte = (at ^ (at >> 13)) as u8;
                }
                self.0 += count as u64;
                Ok(count)
            }
        }
        impl std::io::Seek for Pattern {
            fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
                self.0 = match from {
                    std::io::SeekFrom::Start(at) => at,
                    std::io::SeekFrom::End(delta) => SIZE.saturating_add_signed(delta),
                    std::io::SeekFrom::Current(delta) => self.0.saturating_add_signed(delta),
                }
                .min(SIZE);
                Ok(self.0)
            }
        }
        struct CancelPast(AtomicU64);
        impl crate::WriteProgress for CancelPast {
            fn report(&self, event: crate::WriteProgressEvent<'_>) {
                if let crate::WriteProgressEvent::Advanced {
                    completed_bytes, ..
                } = event
                {
                    self.0.fetch_max(completed_bytes, Ordering::Relaxed);
                }
            }

            fn is_cancelled(&self) -> bool {
                self.0.load(Ordering::Relaxed) > 1024 * 1024
            }
        }
        let members = [super::StreamingEntry::new(
            b"big.bin".to_vec(),
            crate::EntrySource::from_opener(SIZE, || Ok(Box::new(Pattern(0)))),
        )];
        // A small window keeps the segment coded before cancellation small.
        let mut options = rar40();
        options.dictionary_size = Some(64 * 1024);
        let set = |stream_above| {
            volume_set(
                &members,
                options,
                crate::MemberCoding::Compressed,
                64 << 20,
                stream_above,
                Some(&CancelPast(AtomicU64::new(0))),
            )
        };

        assert!(matches!(set(256 * 1024), Err(crate::Error::Cancelled)));
        let Err(crate::Error::AtEntry { source, .. }) = set(u64::MAX) else {
            panic!("a member over 4 GiB was coded in memory");
        };
        assert!(
            matches!(*source, crate::Error::InvalidArgument(_)),
            "{source}"
        );
    }

    #[test]
    fn solid_members_stream_into_a_set_on_the_chain() {
        let large = binary_member(1024 * 1024 + 4321);
        let noise = noise(1024 * 1024 + 7);
        let mut options = rar40();
        options.features.solid = true;
        let (members, opens) = counted_entries(&[
            ("before.bin", &large[1000..41000]),
            ("large.bin", &large),
            ("after.bin", &large[large.len() - 40000..]),
            ("noise.bin", &noise),
            ("last.bin", &large[5000..45000]),
        ]);
        let coding = || crate::MemberCoding::Compressed;

        // Allowed no growth, the noise is stored, as it is in memory.
        let streamed = super::volumes::with_commit_growth(u64::MAX, || {
            volume_set(&members, options, coding(), 100_000, 256 * 1024, None)
        })
        .unwrap();

        assert!(
            opens.load(std::sync::atomic::Ordering::Relaxed) > 5,
            "the large members were not streamed"
        );
        let whole = volume_set(&members, options, coding(), 100_000, u64::MAX, None).unwrap();
        assert_eq!(streamed, whole);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn password_protected_members_stream_into_a_set() {
        // Over the 256 KiB members stream above, and several volumes long.
        let large = binary_member(512 * 1024 + 4321);
        let noise = noise(300 * 1024 + 7);
        let contents = [
            ("small.txt", &b"small and below the threshold\n"[..]),
            ("large.bin", &large[..]),
            ("noise.bin", &noise[..]),
        ];
        let (members, opens) = counted_entries(&contents);
        let members: Vec<_> = members
            .into_iter()
            .map(|entry| entry.with_password(b"password".to_vec()))
            .collect();
        let sizes = |volumes: &[Vec<u8>]| {
            volumes
                .iter()
                .flat_map(|volume| {
                    crate::rar15_40::Archive::parse_with_password(volume, Some(b"password"))
                        .unwrap()
                        .files()
                        .map(|file| (file.method, file.pack_size))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let expected: Vec<_> = contents
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();

        for (header_encryption, solid) in [(false, false), (true, false), (true, true)] {
            let mut options = rar40();
            options.features.header_encryption = header_encryption;
            options.features.solid = solid;
            let coding = || crate::MemberCoding::Compressed;
            let case = format!("-hp {header_encryption}, solid {solid}");

            // Allowed no growth, the noise is stored, as it is in memory.
            let streamed = super::volumes::with_commit_growth(u64::MAX, || {
                volume_set(&members, options, coding(), 100_000, 256 * 1024, None)
            })
            .unwrap();

            let whole = volume_set(&members, options, coding(), 100_000, u64::MAX, None).unwrap();
            assert_eq!(sizes(&streamed), sizes(&whole), "{case}");
            assert_eq!(
                streamed.iter().map(Vec::len).collect::<Vec<_>>(),
                whole.iter().map(Vec::len).collect::<Vec<_>>(),
                "{case}"
            );
            assert_eq!(
                extracted_set(&streamed, Some(b"password")),
                expected,
                "{case}"
            );
        }
        assert!(
            opens.load(std::sync::atomic::Ordering::Relaxed) > 12,
            "the large members were not streamed"
        );
    }

    #[test]
    fn a_member_streaming_into_a_set_reports_progress_and_can_be_cancelled() {
        use crate::atomic64::AtomicU64;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct CancelPast {
            limit: u64,
            done: AtomicU64,
            volumes: AtomicUsize,
        }
        impl crate::WriteProgress for CancelPast {
            fn report(&self, event: crate::WriteProgressEvent<'_>) {
                match event {
                    crate::WriteProgressEvent::Advanced {
                        completed_bytes, ..
                    } => {
                        self.done.fetch_max(completed_bytes, Ordering::Relaxed);
                    }
                    crate::WriteProgressEvent::VolumeFinished { .. } => {
                        self.volumes.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }

            fn is_cancelled(&self) -> bool {
                self.done.load(Ordering::Relaxed) > self.limit
            }
        }

        let large = binary_member(2 * 1024 * 1024);
        let members = entries(&[("large.bin", &large)]);
        let coding = || crate::MemberCoding::Compressed;

        let finished = CancelPast {
            limit: u64::MAX,
            ..CancelPast::default()
        };
        let set = volume_set(
            &members,
            rar40(),
            coding(),
            100_000,
            256 * 1024,
            Some(&finished),
        )
        .unwrap();
        assert_eq!(finished.done.load(Ordering::Relaxed), large.len() as u64);
        assert_eq!(finished.volumes.load(Ordering::Relaxed), set.len());

        let cancelled = CancelPast {
            limit: 512 * 1024,
            ..CancelPast::default()
        };
        assert!(matches!(
            volume_set(
                &members,
                rar40(),
                coding(),
                100_000,
                256 * 1024,
                Some(&cancelled)
            ),
            Err(crate::Error::Cancelled)
        ));
        assert!(cancelled.done.load(Ordering::Relaxed) < large.len() as u64);
    }

    #[test]
    fn a_streamed_member_is_charged_what_it_holds_not_its_size() {
        const MIB: u64 = 1024 * 1024;
        let coding = crate::MemberCoding::Compressed;
        let mut independent = rar40();
        independent.dictionary_size = Some(4 * MIB as usize);
        let mut solid = independent;
        solid.features.solid = true;

        for options in [independent, solid] {
            let ppmd = super::PpmdHeld::Trial;
            let charge = super::streamed_workspace(options, &coding, ppmd);
            assert!(charge < 512 * MIB, "{} MiB", charge / MIB);
            assert!(
                charge
                    < super::member_workspace(
                        options,
                        1 << 30,
                        &crate::MemberCoding::Compressed,
                        ppmd
                    )
            );
        }
    }

    #[test]
    fn retained_archive_comment_metadata_requires_rar3_or_4_comment() {
        let mut options = super::WriterOptions::new(
            crate::ArchiveVersion::Rar30,
            crate::FeatureSet::store_only(),
        );
        options.archive_comment_metadata = Some((123, 0));
        let shape = crate::write_plan::PlanShape::new();
        assert_eq!(
            super::validate_plan(options, shape, false, false).unwrap_err(),
            crate::Error::InvalidArgument(
                "retained archive comment metadata requires a CMT archive comment"
            )
        );
        options.target = crate::ArchiveVersion::Rar20;
        assert_eq!(
            super::validate_plan(options, shape, true, false).unwrap_err(),
            crate::Error::InvalidArgument(
                "retained archive comment metadata requires a CMT archive comment"
            )
        );
        options.target = crate::ArchiveVersion::Rar30;
        assert!(super::validate_plan(options, shape, true, false).is_ok());
    }

    #[test]
    fn writer_limits_and_invalid_options_are_not_archive_corruption() {
        for error in [
            super::validate_member(b"", ArchiveVersion::Rar40, 0).unwrap_err(),
            super::validate_member(&vec![b'a'; 65536], ArchiveVersion::Rar40, 0).unwrap_err(),
            super::checked_align16(usize::MAX, "padding overflow").unwrap_err(),
            super::write_comment_header(&mut Vec::new(), Some(&vec![0; 65536])).unwrap_err(),
            super::header_encryption_password([Some(&b"one"[..]), Some(&b"two"[..])].into_iter())
                .unwrap_err(),
            super::validate_rar29_filter_policy(
                &super::FilterPolicy::Auto,
                super::Rar29Method::Ppmd,
            )
            .unwrap_err(),
            super::rar29_encode_options_for_level(Some(6)).unwrap_err(),
            super::rar20_encode_options_for_level(Some(6)).unwrap_err(),
        ] {
            assert_eq!(error.kind(), crate::ErrorKind::InvalidArgument, "{error}");
        }
        assert_eq!(super::checked_align16(17, "padding overflow").unwrap(), 32);
        assert_eq!(
            super::header_encryption_password([None].into_iter()).unwrap_err(),
            crate::Error::NeedPassword
        );
        let large = u64::from(u32::MAX) + 1;
        assert_eq!(
            super::validate_member(b"large", ArchiveVersion::Rar15, large).unwrap_err(),
            crate::Error::InvalidArgument("RAR 1.5 archives cannot hold a member over 4 GiB")
        );
        for target in [
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar30,
            ArchiveVersion::Rar40,
        ] {
            super::validate_member(b"large", target, large).unwrap();
        }
    }

    fn file_header_of_size(target: ArchiveVersion, size: u64, comment: Option<&[u8]>) -> Vec<u8> {
        file_header_of_sizes(target, size, size, comment)
    }

    fn file_header_of_sizes(
        target: ArchiveVersion,
        unpacked: u64,
        packed: u64,
        comment: Option<&[u8]>,
    ) -> Vec<u8> {
        let extra = super::encode_file_comment(comment).unwrap();
        let mut header = Vec::new();
        super::write_file_header(
            &mut header,
            &super::FileRecord {
                head_type: super::FILE_HEAD,
                name: b"big.bin",
                unpacked_size: unpacked,
                file_crc: 0x1234_5678,
                packed_size: packed,
                file_time: 0,
                file_attr: 0x20,
                host_os: 0,
                target,
                method: 0x30,
                dictionary_flags: 0,
                flags: super::writer_file_flags(None, comment, false),
                salt: None,
                extra: &extra,
            },
        )
        .unwrap();
        header
    }

    #[test]
    fn rar29_members_past_2_gib_carry_the_large_size_fields() {
        let large = |header: &[u8]| u16::from_le_bytes([header[3], header[4]]) & 0x0100 != 0;
        let two_gib = 1u64 << 31;
        for target in [
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar30,
            ArchiveVersion::Rar40,
        ] {
            let header = file_header_of_size(target, two_gib, None);
            assert!(!large(&header), "{target} at 2 GiB");
            assert_eq!(header.len(), 32 + b"big.bin".len());

            for size in [two_gib + 1, 3 << 30, u64::from(u32::MAX)] {
                let header = file_header_of_size(target, size, None);
                assert!(large(&header), "{target} at {size}");
                assert_eq!(header.len(), 40 + b"big.bin".len());
                assert_eq!(header[7..11], (size as u32).to_le_bytes());
                assert_eq!(header[32..40], [0; 8]);
            }

            // Compressed or stored and padded past 4 GiB, a member's header is one length.
            let size = u64::from(u32::MAX) - 7;
            let compressed = file_header_of_sizes(target, size, 1000, None);
            let stored = file_header_of_sizes(target, size, size.next_multiple_of(16), None);
            assert_eq!(compressed.len(), stored.len(), "{target}");
        }
    }

    #[test]
    fn an_encrypted_rar20_member_near_4_gib_keeps_its_header_length_when_patched() {
        let header_for = |target: ArchiveVersion, unpacked: u64, packed: u64| {
            let mut header = Vec::new();
            super::write_file_header(
                &mut header,
                &super::FileRecord {
                    head_type: super::FILE_HEAD,
                    name: b"big.bin",
                    unpacked_size: unpacked,
                    file_crc: 0,
                    packed_size: packed,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 0,
                    target,
                    method: 0x33,
                    dictionary_flags: 0,
                    flags: super::writer_file_flags(Some(b"secret"), None, false),
                    salt: None,
                    extra: &[],
                },
            )
            .unwrap();
            header
        };
        let header = |unpacked, packed| header_for(ArchiveVersion::Rar20, unpacked, packed);
        let large = |header: &[u8]| u16::from_le_bytes([header[3], header[4]]) & 0x0100 != 0;
        let max = u64::from(u32::MAX);

        // Begun with no packed size, then patched with a padded compressed or stored one.
        for size in max - 20..max {
            let begun = header(size, 0);
            for packed in [(size - 1).next_multiple_of(16), size.next_multiple_of(16)] {
                assert_eq!(header(size, packed).len(), begun.len(), "{size}: {packed}");
            }
            assert_eq!(large(&begun), size.next_multiple_of(16) > max, "{size}");
        }
        assert!(!large(&header(max - 15, 0)));
        assert!(large(&header(max - 14, 0)));

        // Unencrypted, nothing pads, so the short fields last up to `u32::MAX - 1`.
        assert!(!large(&file_header_of_sizes(
            ArchiveVersion::Rar20,
            max - 1,
            max - 1,
            None
        )));
        // RAR 1.5 encrypts without padding and has no high fields to take.
        assert!(!large(&header_for(ArchiveVersion::Rar15, max - 1, max - 1)));
    }

    /// A member handed over as bytes, for the charge tests below.
    fn handed_over<'a>(data: &'a [u8], password: Option<&'a [u8]>) -> super::FileEntry<'a> {
        super::FileEntry {
            name: b"member.bin",
            data,
            file_time: 0,
            file_attr: 0x20,
            host_os: 3,
            password,
            file_comment: None,
        }
    }

    /// The passwords a test can write with in this build.
    fn passwords() -> Vec<Option<&'static [u8]>> {
        let mut passwords: Vec<Option<&'static [u8]>> = vec![None];
        if cfg!(feature = "encryption") {
            passwords.push(Some(b"password"));
        }
        passwords
    }

    #[test]
    fn a_stored_member_is_written_from_the_bytes_it_was_handed() {
        let data = binary_member(300_000);
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            for password in passwords() {
                let case = format!("{target:?}, password {}", password.is_some());
                let options = super::WriterOptions::new(target, FeatureSet::store_only());
                let entry = handed_over(&data, password);
                let member = super::Member::from_file(&entry);
                let resources = crate::WriterResources::default();
                let work =
                    super::WorkTracker::new(None, crate::WriteOperation::Compression, u64::MAX);
                let encoded = super::encode_member(
                    &member,
                    options,
                    &crate::MemberCoding::Stored,
                    &mut None,
                    false,
                    &resources,
                    &work,
                )
                .unwrap();
                // The payload is the caller's bytes, not a copy of them, so
                // the charge is the buffer it is written through.
                let super::MemberPayload::Borrowed(bytes) = encoded.payload else {
                    panic!("{case}: a stored member was copied");
                };
                assert_eq!(bytes.as_ptr(), data.as_ptr(), "{case}");
                assert_eq!(
                    resources.workspace_in_use(),
                    super::WRITE_WORKSPACE,
                    "{case}"
                );
                drop(encoded);
                assert_eq!(resources.workspace_in_use(), 0, "{case}");

                let archive = super::collect_archive(
                    &[member],
                    options,
                    crate::MemberCoding::Stored,
                    None,
                    None,
                )
                .unwrap();
                assert_eq!(
                    extracted_set(std::slice::from_ref(&archive), password),
                    [(b"member.bin".to_vec(), data.clone())],
                    "{case}"
                );
                // RAR 1.5 and 2.0 draw no salt, so the bytes must match the
                // ones a source copied through the same cipher gives.
                if target != ArchiveVersion::Rar40 {
                    let mut streaming = super::StreamingEntry::new(
                        b"member.bin".to_vec(),
                        super::EntrySource::from_bytes(data.clone()),
                    )
                    .with_file_attr(0x20)
                    .with_host_os(3);
                    if let Some(password) = password {
                        streaming = streaming.with_password(password.to_vec());
                    }
                    let from_source = super::collect_archive(
                        &[super::Member::from_streaming(&streaming)],
                        options,
                        crate::MemberCoding::Stored,
                        None,
                        None,
                    )
                    .unwrap();
                    assert_eq!(archive, from_source, "{case}");
                }
            }
        }
    }

    #[test]
    fn level_zero_writes_a_member_from_the_bytes_it_was_handed() {
        let data = binary_member(300_000);
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            let mut options = super::WriterOptions::new(target, FeatureSet::default());
            options.compression_level = Some(0);
            let entry = handed_over(&data, None);
            let member = super::Member::from_file(&entry);
            let coding = crate::MemberCoding::Compressed.at_level(options.compression_level);
            assert!(matches!(coding, crate::MemberCoding::Stored), "{target:?}");
            let resources = crate::WriterResources::default();
            let work = super::WorkTracker::new(None, crate::WriteOperation::Compression, u64::MAX);
            let encoded = super::encode_member(
                &member, options, coding, &mut None, false, &resources, &work,
            )
            .unwrap();
            let super::MemberPayload::Borrowed(bytes) = encoded.payload else {
                panic!("{target:?}: a level 0 member was copied");
            };
            assert_eq!(bytes.as_ptr(), data.as_ptr(), "{target:?}");
            assert_eq!(resources.workspace_in_use(), super::WRITE_WORKSPACE);
            drop(encoded);

            // Writing it so is writing it stored, as level 0 does.
            let write = |coding| {
                super::collect_archive(
                    &[super::Member::from_file(&entry)],
                    options,
                    coding,
                    None,
                    None,
                )
                .unwrap()
            };
            let archive = write(crate::MemberCoding::Compressed);
            assert_eq!(archive, write(crate::MemberCoding::Stored), "{target:?}");
            assert_eq!(
                extracted_set(&[archive], None),
                [(b"member.bin".to_vec(), data.clone())]
            );
        }
    }

    #[test]
    fn a_coded_member_is_charged_for_its_packed_form_until_it_is_written() {
        let data = binary_member(300_000);
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            for password in passwords() {
                let case = format!("{target:?}, password {}", password.is_some());
                let options = super::WriterOptions::new(target, FeatureSet::default());
                let entry = handed_over(&data, password);
                let member = super::Member::from_file(&entry);
                let resources = crate::WriterResources::default();
                let work =
                    super::WorkTracker::new(None, crate::WriteOperation::Compression, u64::MAX);
                let encoded = super::encode_member(
                    &member,
                    options,
                    &crate::MemberCoding::Compressed,
                    &mut None,
                    false,
                    &resources,
                    &work,
                )
                .unwrap();
                let super::MemberPayload::Packed(packed) = &encoded.payload else {
                    panic!("{case}: a coded member is in memory");
                };
                assert!(packed.len() < data.len(), "{case}");
                if password.is_some() {
                    // Room for the cipher's padding, so encrypting it in
                    // place moves nothing.
                    assert!(packed.capacity() >= packed.len() + 15, "{case}");
                }
                // The coder's charge is cut to the packed form once it is done,
                // and that much stays charged until the member is written.
                let held = encoded.held.as_ref().unwrap().bytes();
                assert!(held >= packed.capacity() as u64, "{case}");
                assert!(
                    held < super::member_charge(
                        &member,
                        options,
                        &crate::MemberCoding::Compressed,
                        data.len() as u64,
                        None
                    )
                    .unwrap()
                    .unwrap(),
                    "{case}"
                );
                assert_eq!(resources.workspace_in_use(), held, "{case}");
                let mut out = Vec::new();
                super::write_member(
                    &mut super::CallerOutput::stream(&mut out).cancellable(None),
                    &member,
                    encoded,
                    options,
                    false,
                    None,
                    &mut super::DataKeys::default(),
                    &work,
                    &resources,
                )
                .unwrap();
                assert_eq!(resources.workspace_in_use(), 0, "{case}");
            }
        }
    }

    #[test]
    fn a_volume_member_is_charged_for_its_packed_form_until_its_last_fragment_is_written() {
        let datas = [binary_member(300_000), binary_member(200_000)];
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            for password in passwords() {
                for solid in [false, true] {
                    let case =
                        format!("{target:?}, password {}, solid {solid}", password.is_some());
                    let mut options = super::WriterOptions::new(target, FeatureSet::default());
                    options.features.solid = solid;
                    // The packed form's charge does not depend on the parse, so
                    // RAR 2.0 codes greedily, not by the default's slower
                    // shortest path.
                    if target == ArchiveVersion::Rar20 {
                        options.compression_level = Some(2);
                    }
                    let entries: Vec<_> = datas
                        .iter()
                        .enumerate()
                        .map(|(index, data)| {
                            let entry = super::StreamingEntry::new(
                                format!("member{index}.bin"),
                                crate::EntrySource::from_bytes(data.clone()),
                            );
                            match password {
                                Some(password) => entry.with_password(password),
                                None => entry,
                            }
                        })
                        .collect();
                    let members: Vec<_> =
                        entries.iter().map(super::Member::from_streaming).collect();
                    let resources = crate::WriterResources::default();
                    let mut sink = crate::volume_sink::ChargedVolumes::new(&resources);
                    super::volumes::split_members(
                        &members,
                        options,
                        &crate::MemberCoding::Compressed,
                        None,
                        40_000,
                        &mut sink,
                        &resources,
                        None,
                    )
                    .unwrap();
                    // Every fragment's payload went out while its member was charged.
                    assert!(sink.payload_writes() > 2, "{case}");
                    assert_eq!(resources.workspace_in_use(), 0, "{case}");

                    let volumes = sink.collected.take();
                    assert!(volumes.len() > 2, "{case}");
                    let names = [b"member0.bin".to_vec(), b"member1.bin".to_vec()];
                    let expected: Vec<_> = names.into_iter().zip(datas.clone()).collect();
                    assert_eq!(extracted_set(&volumes, password), expected, "{case}");
                }
            }
        }
    }

    #[test]
    fn level_zero_volume_members_are_written_as_stored_ones() {
        /// Notes the most the budget had charged whenever the member was read.
        struct Watched {
            data: std::io::Cursor<Vec<u8>>,
            resources: crate::WriterResources,
            charged: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl std::io::Read for Watched {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.charged.fetch_max(
                    self.resources.workspace_in_use() as usize,
                    std::sync::atomic::Ordering::Relaxed,
                );
                self.data.read(buffer)
            }
        }
        impl std::io::Seek for Watched {
            fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
                self.data.seek(from)
            }
        }

        let data = binary_member(300_000);
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            for solid in [false, true] {
                let case = format!("{target:?}, solid {solid}");
                let mut options = super::WriterOptions::new(target, FeatureSet::default());
                options.compression_level = Some(0);
                options.features.solid = solid;
                let resources = crate::WriterResources::default();
                let charged = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let entry = {
                    let (data, resources, charged) =
                        (data.clone(), resources.clone(), charged.clone());
                    super::StreamingEntry::new(
                        "member.bin",
                        crate::EntrySource::from_opener(data.len() as u64, move || {
                            Ok(Box::new(Watched {
                                data: std::io::Cursor::new(data.clone()),
                                resources: resources.clone(),
                                charged: charged.clone(),
                            }))
                        }),
                    )
                };
                let mut sink = crate::volume_sink::CollectedVolumes::new();
                super::volumes::split_members(
                    &[super::Member::from_streaming(&entry)],
                    options,
                    &crate::MemberCoding::Compressed,
                    None,
                    40_000,
                    &mut sink,
                    &resources,
                    None,
                )
                .unwrap();
                // Copied into the volumes as it is read, as a stored member
                // is, rather than loaded under a charge for coding it and
                // handed back as a copy of itself. Like a stored member, it is
                // charged only for the buffer it is copied through.
                let charged = charged.load(std::sync::atomic::Ordering::Relaxed) as u64;
                assert!(
                    charged <= super::WRITE_WORKSPACE,
                    "{case}: read with {charged} bytes charged"
                );
                let volumes = sink.take();
                assert!(volumes.len() > 2, "{case}");
                assert_eq!(
                    extracted_set(&volumes, None),
                    [(b"member.bin".to_vec(), data.clone())],
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn a_stored_volume_member_is_charged_until_its_last_fragment_is_written() {
        let datas = [binary_member(300_000), binary_member(200_000)];
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar40,
        ] {
            for password in passwords() {
                // Stored, and level 0, which is written as stored.
                for (coding, level) in [
                    (crate::MemberCoding::Stored, None),
                    (crate::MemberCoding::Compressed, Some(0)),
                ] {
                    let case = format!(
                        "{target:?}, password {}, level {level:?}",
                        password.is_some()
                    );
                    let mut options = super::WriterOptions::new(target, FeatureSet::default());
                    options.compression_level = level;
                    let entries: Vec<_> = datas
                        .iter()
                        .enumerate()
                        .map(|(index, data)| {
                            let entry = super::StreamingEntry::new(
                                format!("member{index}.bin"),
                                crate::EntrySource::from_bytes(data.clone()),
                            );
                            match password {
                                Some(password) => entry.with_password(password),
                                None => entry,
                            }
                        })
                        .collect();
                    let members: Vec<_> =
                        entries.iter().map(super::Member::from_streaming).collect();
                    let resources = crate::WriterResources::default();
                    let mut sink = crate::volume_sink::ChargedVolumes::new(&resources);
                    super::volumes::split_members(
                        &members, options, &coding, None, 40_000, &mut sink, &resources, None,
                    )
                    .unwrap();
                    // Every fragment's payload went out while its member was
                    // charged for the buffer it is copied through, as a stored
                    // member in a single archive is.
                    assert!(sink.payload_writes() > 2, "{case}");
                    assert_eq!(resources.workspace_in_use(), 0, "{case}");

                    let volumes = sink.collected.take();
                    assert!(volumes.len() > 2, "{case}");
                    let names = [b"member0.bin".to_vec(), b"member1.bin".to_vec()];
                    let expected: Vec<_> = names.into_iter().zip(datas.clone()).collect();
                    assert_eq!(extracted_set(&volumes, password), expected, "{case}");
                }
            }
        }
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_tight_budget_on_many_threads_writes_what_one_thread_writes() {
        /// Fails the test when a payload write isn't covered by the budget, which
        /// is what a member's charge holding until it is written promises.
        struct ChargedWrites<'a> {
            out: std::io::Cursor<Vec<u8>>,
            resources: &'a crate::WriterResources,
            payload_writes: usize,
        }

        impl std::io::Write for ChargedWrites<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // Headers are written outside any charge; payloads aren't.
                if bytes.len() > 512 {
                    self.payload_writes += 1;
                    let charged = self.resources.workspace_in_use();
                    assert!(
                        charged >= bytes.len() as u64,
                        "{} bytes written with {charged} charged",
                        bytes.len()
                    );
                }
                self.out.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl std::io::Seek for ChargedWrites<'_> {
            fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
                self.out.seek(from)
            }
        }

        const STREAM_ABOVE: u64 = 96 * 1024;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Coded members, ones coding doesn't shrink, streamed ones, an
            // empty one and a directory, so every kind of member waits in a
            // window for the ones before it.
            let datas: Vec<Vec<u8>> = (0..30usize)
                .map(|index| match index % 5 {
                    _ if index == 7 || index == 12 => Vec::new(),
                    0 | 2 => binary_member(24_000 + index * 1_500),
                    1 => noise(8_000 + index * 700),
                    3 => binary_member(STREAM_ABOVE as usize + 4_000 + index * 900),
                    _ => b"several threads, a small budget\n".repeat(400 + index * 20),
                })
                .collect();
            let names: Vec<Vec<u8>> = (0..datas.len())
                .map(|index| format!("member-{index:02}").into_bytes())
                .collect();
            let entries: Vec<_> = datas
                .iter()
                .zip(&names)
                .map(|(data, name)| super::FileEntry {
                    name,
                    ..handed_over(data, None)
                })
                .collect();
            let members = || -> Vec<_> {
                entries
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        let mut member = super::Member::from_file(entry);
                        if index == 12 {
                            member.is_directory = true;
                            member.file_attr = 0x10;
                        }
                        member
                    })
                    .collect()
            };
            let mut written = Vec::new();
            for target in [ArchiveVersion::Rar20, ArchiveVersion::Rar40] {
                let mut options = super::WriterOptions::new(target, FeatureSet::default());
                let largest = datas.iter().map(Vec::len).max().unwrap() as u64;
                options.dictionary_size = Some(super::fitted_dictionary_size(target, largest));
                let coding = crate::MemberCoding::Compressed;
                let write = |resources: &crate::WriterResources| {
                    let mut out = ChargedWrites {
                        out: std::io::Cursor::new(Vec::new()),
                        resources,
                        payload_writes: 0,
                    };
                    super::write_archive_to(
                        &members(),
                        options,
                        coding.clone(),
                        None,
                        resources,
                        None,
                        super::CallerOutput::seekable(&mut out).streaming_above(STREAM_ABOVE),
                        None,
                        None,
                    )
                    .unwrap();
                    assert!(out.payload_writes > datas.len() / 2, "{target:?}");
                    out.out.into_inner()
                };
                let one = {
                    let _one = crate::parallel::ThreadCap::set(Some(1));
                    write(&crate::WriterResources::default())
                };
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(4)
                    .build()
                    .unwrap();
                let many = pool.install(|| {
                    // Room for two or three of the largest charges at once, so
                    // windows close early and members wait in them.
                    let largest_charge = members()
                        .iter()
                        .map(|member| {
                            let len = member.unpacked_size().unwrap();
                            let ppmd =
                                super::ppmd_held(member, options, &coding, len, None).unwrap();
                            super::member_charge(member, options, &coding, len, None)
                                .unwrap()
                                .unwrap_or(0)
                                .max(super::streamed_workspace(options, &coding, ppmd))
                        })
                        .max()
                        .unwrap();
                    let resources = crate::WriterResources::new(largest_charge * 5 / 2);
                    let archive = write(&resources);
                    assert_eq!(resources.workspace_in_use(), 0, "{target:?}");
                    archive
                });
                assert!(one == many, "{target:?}: threads changed the archive");
                let directory = b"member-12".as_slice();
                assert_eq!(
                    extracted_set(&[many], None)
                        .into_iter()
                        .filter(|(name, _)| name != directory)
                        .collect::<Vec<_>>(),
                    names
                        .iter()
                        .zip(&datas)
                        .enumerate()
                        .filter(|(index, _)| *index != 12)
                        .map(|(_, (name, data))| (name.clone(), data.clone()))
                        .collect::<Vec<_>>(),
                    "{target:?}"
                );
                written.push(target);
            }
            sender.send(written).unwrap();
        });
        let written = receiver
            .recv_timeout(std::time::Duration::from_secs(600))
            .expect("a window waited on what its own members hold");
        assert_eq!(written, [ArchiveVersion::Rar20, ArchiveVersion::Rar40]);
    }

    #[test]
    fn rar15_and_rar20_parse_levels_are_charged_for_what_they_hold() {
        let size = 8u64 << 20;
        let charge = |target, level| {
            let mut options = super::WriterOptions::new(target, FeatureSet::default());
            options.compression_level = Some(level);
            super::member_workspace(
                options,
                size,
                &crate::MemberCoding::Compressed,
                super::PpmdHeld::None,
            )
        };
        // RAR 2.0 holds the member and its packed form, and a block's parse for
        // each block it codes at once: one per thread, up to sixteen, and no
        // more than the member's eight. Pin one thread for the per-byte bound.
        let blocks = crate::parallel::threads().clamp(1, 16).min(8) as u64;
        for level in [2, 3, 4, 5] {
            let block = crate::codec::rar20::coding_workspace(
                super::rar20_encode_options_for_level(Some(level))
                    .unwrap()
                    .with_max_match_distance(64 * 1024),
                false,
                Some(1 << 20),
            );
            let one = {
                let _cap = crate::parallel::ThreadCap::set(Some(1));
                charge(ArchiveVersion::Rar20, level)
            };
            assert!(one >= 2 * size + block);
            assert!(one < 2 * size + block + (16 << 20));
            assert_eq!(
                charge(ArchiveVersion::Rar20, level) - one,
                (blocks - 1) * block
            );
        }
        // So does RAR 1.5, with a match index over its 64 KiB window.
        for level in [1, 3, 5] {
            let index = crate::codec::rar13::ENCODER_WORKSPACE;
            assert!(charge(ArchiveVersion::Rar15, level) >= 2 * size + index);
            assert!(charge(ArchiveVersion::Rar15, level) < 2 * size + index + (16 << 20));
        }
        // RAR 2.9 holds the member, its encode and its window, and level 5
        // one shortest-path parse per block it parses at once: one per thread,
        // up to sixteen, beside a parse batch that grows with the threads too.
        // Pin one thread for the per-byte bound, so it holds on any machine.
        let one = {
            let _cap = crate::parallel::ThreadCap::set(Some(1));
            charge(ArchiveVersion::Rar29, 5)
        };
        assert!(one < 50 * size, "{one}");
        let parses = crate::parallel::threads().clamp(1, 16) as u64;
        assert!(
            charge(ArchiveVersion::Rar29, 5) - one
                >= (parses - 1) * crate::codec::rar29::OPTIMAL_PARSE_WORKSPACE
        );
    }

    #[test]
    fn a_rar20_member_of_all_ones_bytes_gives_its_size_in_full() {
        let large = |header: &[u8]| u16::from_le_bytes([header[3], header[4]]) & 0x100 != 0;
        let short = file_header_of_size(ArchiveVersion::Rar20, u64::from(u32::MAX) - 1, None);
        assert!(!large(&short));
        let header = file_header_of_size(ArchiveVersion::Rar20, u64::from(u32::MAX), None);
        assert!(large(&header));
        assert_eq!(header[7..11], [0xff; 4]);
        assert_eq!(header[32..40], [0; 8]);
    }

    #[test]
    fn rar20_members_past_2_gib_ask_for_a_large_file_reader() {
        let two_gib = 1u64 << 31;
        for (target, size, unp_ver) in [
            (ArchiveVersion::Rar20, two_gib - 1, 20),
            (ArchiveVersion::Rar20, two_gib, 26),
            (ArchiveVersion::Rar20, two_gib << 2, 26),
            (ArchiveVersion::Rar29, two_gib, 29),
            (ArchiveVersion::Rar40, two_gib << 2, 29),
        ] {
            let header = file_header_of_size(target, size, None);
            assert_eq!(header[24], unp_ver, "{target} at {size}");
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_member_past_4_gib_reads_back_at_its_full_size() {
        use std::io::{Seek, SeekFrom, Write};

        let size = u64::from(u32::MAX) + 2;
        for (target, comment) in [
            (ArchiveVersion::Rar20, None),
            (ArchiveVersion::Rar40, None),
            (ArchiveVersion::Rar40, Some(&b"note"[..])),
        ] {
            let dir = crate::scratch::case("rars-rar15-40-large-header");
            let path = dir.join("big.rar");
            let mut file = std::fs::File::create(&path).unwrap();
            let mut head = super::RAR15_SIGNATURE.to_vec();
            super::write_main_header(&mut head, 0);
            head.extend_from_slice(&file_header_of_size(target, size, comment));
            file.write_all(&head).unwrap();
            // Sparse: the payload is never written, only skipped over.
            file.seek(SeekFrom::Current(size as i64)).unwrap();
            file.write_all(&super::end_block(super::ENDARC_FLAGS))
                .unwrap();
            drop(file);

            let archive = crate::rar15_40::Archive::parse_path(&path).unwrap();
            let member = archive.files().next().unwrap();
            assert_eq!(member.name, b"big.bin");
            assert_eq!((member.pack_size, member.unp_size), (size, size));
            assert_eq!(member.file_crc, 0x1234_5678);
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_member_between_2_and_4_gib_can_be_rewritten() {
        use std::io::{Seek, SeekFrom, Write};

        let size = 3u64 << 30;
        let dir = crate::scratch::case("rars-rar15-40-2-to-4-gib-rewrite");
        let path = dir.join("big.rar");
        let mut file = std::fs::File::create(&path).unwrap();
        let mut head = super::RAR15_SIGNATURE.to_vec();
        super::write_main_header(&mut head, 0);
        head.extend_from_slice(&file_header_of_size(ArchiveVersion::Rar40, size, None));
        file.write_all(&head).unwrap();
        // Sparse: the payload is never written, only skipped over.
        file.seek(SeekFrom::Current(size as i64)).unwrap();
        file.write_all(&super::end_block(super::ENDARC_FLAGS))
            .unwrap();
        drop(file);

        let archive = crate::rar15_40::Archive::parse_path(&path).unwrap();
        assert_eq!(archive.files().next().unwrap().unp_size, size);
        assert_eq!(archive.rewrite_preservation_issues(), Vec::<String>::new());
    }

    use super::{
        audio_filter_beats_delta, encode_rar29_auto_filtered_member, encode_rar29_filtered_member,
        encode_rar29_filtered_members, is_audio_filter_candidate, rar20_encode_options_for_options,
        rar29_encode_options_for_options, FilterKind, FilterSpec,
    };
    use crate::codec::rar29::{unpack29_decode, EncodeOptions};

    /// A member comfortably past 1 MiB.
    const OVER_THE_OLD_TRIAL_LIMIT: usize = 1024 * 1024 + 4096;
    use crate::filter_search::{
        auto_delta_filter_range, disjoint_filter_ranges, AUTO_DELTA_EDGE_SKIP,
    };
    use crate::x86_filter_scan::auto_x86_filter_ranges;
    use crate::{ArchiveVersion, FeatureSet};

    #[test]
    fn auto_x86_filter_ranges_select_dense_opcode_clusters() {
        let mut data = vec![0x41; 20_000];
        for pos in [1024, 1050, 1090, 1130] {
            data[pos] = 0xe8;
        }
        for pos in [12_000, 12_040, 12_080] {
            data[pos] = 0xe9;
        }

        let e8_ranges = auto_x86_filter_ranges(&data, false);
        assert_eq!(e8_ranges.len(), 1);
        assert!(e8_ranges[0].contains(&1024));
        assert!(e8_ranges[0].contains(&(1130 + 4)));
        assert!(!e8_ranges[0].contains(&12_000));

        let e8e9_ranges = auto_x86_filter_ranges(&data, true);
        assert_eq!(e8e9_ranges.len(), 3);
        assert!(e8e9_ranges[0].contains(&1024));
        assert!(e8e9_ranges[0].contains(&12_000));
        assert!(e8e9_ranges.iter().any(|range| range.contains(&1024)));
        assert!(e8e9_ranges.iter().any(|range| range.contains(&12_000)));
    }

    #[test]
    fn large_text_ppmd_candidate_accepts_html_like_payloads() {
        let mut data = vec![b'a'; OVER_THE_OLD_TRIAL_LIMIT];
        for index in (0..data.len()).step_by(79) {
            data[index] = b'\n';
        }
        data[..32].copy_from_slice(b"<html><body>RAR PPMd text sample");

        assert!(super::is_text_ppmd_candidate(&data));
    }

    /// Reading past padding leaves the question of a member that is nothing
    /// else. There is no evidence either way in it, and PPMd is not the answer
    /// to a member the store rule is about to take anyway.
    #[test]
    fn a_member_of_nothing_but_padding_is_not_text() {
        let data = vec![0u8; OVER_THE_OLD_TRIAL_LIMIT];

        assert!(!super::is_text_ppmd_candidate(&data));
    }

    /// Scattered NULs are not padding and still count against the member: a
    /// run has to be long enough to be structure before it is discounted.
    #[test]
    fn scattered_nuls_still_read_as_binary() {
        let mut data = vec![b'A'; OVER_THE_OLD_TRIAL_LIMIT];
        for index in (0..data.len()).step_by(3) {
            data[index] = 0;
        }

        assert!(!super::is_text_ppmd_candidate(&data));
    }

    /// Man pages in other languages are text too.
    #[test]
    fn the_text_screen_reads_multibyte_utf8_as_text() {
        let line = "Überprüfen Sie die Größe der Datei — ändern Sie sie nicht. \
                    日本語のマニュアルページもテキストです。\n";
        let data = line.repeat(4096).into_bytes();

        let high = data.iter().filter(|&&byte| byte >= 0x80).count();
        assert!(
            high * 100 / data.len() > 15,
            "sample must be multibyte enough to have failed the ASCII-only test"
        );
        assert!(super::is_text_ppmd_candidate(&data));
    }

    /// Half padding reads as text, since padding is left out of the count, but
    /// at levels 1 and 2 it still gets the filter search, where delta wins.
    #[test]
    fn padded_text_is_searched_for_filters_at_level_one() {
        let block = [
            vec![0u8; 4096],
            b"the quick brown fox jumps over the lazy dog. ".repeat(91),
        ]
        .concat();
        let data: Vec<u8> = block.iter().copied().cycle().take(1 << 20).collect();
        let score = super::text_score(&data);
        assert!(score.reads_as_text());
        assert!(!score.declines_filter_search());

        let options = super::rar29_encode_options_for_level(Some(1)).unwrap();
        let searched = encode_rar29_auto_filtered_member(&data, options, 0x31, false).unwrap();
        let plain = super::encode_rar29_lz_member(&data, options, 0x31, None).unwrap();
        assert!(
            searched.data.len() < plain.data.len(),
            "searched {} bytes, plain {}",
            searched.data.len(),
            plain.data.len()
        );
    }

    /// A tar of text pads every file, and that much padding still leaves it
    /// text the filter search stays out of.
    #[test]
    fn a_tar_of_text_still_declines_the_filter_search() {
        let mut data = Vec::new();
        for file in 0..64 {
            let mut header = format!("docs/page-{file}.txt").into_bytes();
            header.resize(512, 0);
            data.extend_from_slice(&header);
            data.extend_from_slice(&prose_like_text(3000 + file * 7));
            data.resize(data.len().div_ceil(512) * 512, 0);
        }
        let score = super::text_score(&data);
        assert!(score.padding > 0);
        assert!(score.reads_as_text());
        assert!(score.declines_filter_search());
    }

    /// Accepting multibyte sequences must not accept binary that happens to
    /// contain a few: a lead byte followed by a continuation byte turns up at
    /// random often enough to notice, nowhere near often enough to pass.
    #[test]
    fn the_text_screen_still_rejects_high_entropy_binary() {
        let data = crate::test_data::xorshift(64_000, 0x1234_5678);

        assert!(!super::is_text_ppmd_candidate(&data));
    }

    /// A tar pads every member to a 512 byte block and closes with a block of
    /// nothing, which is 27% NUL in front of a 1% bar.
    #[test]
    fn the_text_screen_reads_past_tar_padding() {
        let mut data = Vec::new();
        for index in 0..512 {
            let mut header = vec![0u8; 512];
            let name = format!("src/module{index}.rs");
            header[..name.len()].copy_from_slice(name.as_bytes());
            data.extend_from_slice(&header);
            let body = format!(
                "pub fn thing{index}(value: usize) -> usize {{\n    value.wrapping_mul({index})\n}}\n"
            );
            data.extend_from_slice(body.as_bytes());
            // Every member is padded out to the next block boundary.
            data.resize(data.len().next_multiple_of(512), 0);
        }
        data.extend_from_slice(&[0u8; 1024]);

        let nul = data.iter().filter(|&&byte| byte == 0).count();
        assert!(
            nul * 100 / data.len() > 15,
            "the padding has to be heavy enough to have failed the old rule"
        );
        assert!(super::is_text_ppmd_candidate(&data));
    }

    /// The other side of that: an object file is full of NUL runs too, and
    /// reading past them must not turn its code into text. A member wrongly
    /// called text skips the x86 filter search, so this one costs bytes.
    #[test]
    fn reading_past_padding_does_not_make_an_object_file_text() {
        let mut state = 0x8badf00du32;
        let mut data = Vec::new();
        for section in 0..64 {
            // Alignment padding, the way a linker leaves it.
            data.resize(data.len() + 64, 0);
            data.extend_from_slice(format!("_ZN4rars{section}E\0").as_bytes());
            for _ in 0..1024 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                data.push(state as u8);
            }
        }

        assert!(!super::is_text_ppmd_candidate(&data));
    }

    /// Naming the level you were already getting must not change the archive.
    /// The default resolves to method 0x33, the same as `--level 3`, so the
    /// trial decision reads the level, not the option.
    #[test]
    fn the_default_level_and_level_three_agree_about_the_ppmd_trial() {
        let options = crate::rar15_40::WriterOptions {
            target: crate::ArchiveVersion::Rar30,
            ..Default::default()
        };
        let default_level = super::compression_method_for_level(options);
        let named_level = super::compression_method_for_level(crate::rar15_40::WriterOptions {
            compression_level: Some(3),
            ..options
        });

        assert_eq!(default_level, named_level);
        assert_eq!(
            super::ppmd_trial_pays(default_level - 0x30),
            super::ppmd_trial_pays(named_level - 0x30),
        );
        assert!(super::ppmd_trial_pays(3));
        assert!(!super::ppmd_trial_pays(2));
    }

    #[test]
    fn auto_ppmd_candidate_rejects_binary_audio_shaped_payloads() {
        let mut data = Vec::new();
        for sample in 0..8192i16 {
            let left = sample.wrapping_mul(5).wrapping_add(200);
            let right = sample.wrapping_mul(7).wrapping_sub(200);
            data.extend_from_slice(&left.to_le_bytes());
            data.extend_from_slice(&right.to_le_bytes());
        }

        assert!(!super::is_text_ppmd_candidate(&data));
    }

    #[test]
    fn auto_ppmd_candidate_accepts_text_payloads() {
        let data = b"fn main() {\n    println!(\"rar ppmd text candidate\");\n}\n".repeat(256);

        assert!(super::is_text_ppmd_candidate(&data));
    }

    #[test]
    fn audio_filter_candidate_accepts_interleaved_pcm_like_payloads() {
        let mut data = Vec::new();
        for sample in 0..4096i16 {
            let left = sample.wrapping_mul(3).wrapping_add(200);
            let right = sample.wrapping_mul(3).wrapping_sub(200);
            data.extend_from_slice(&left.to_le_bytes());
            data.extend_from_slice(&right.to_le_bytes());
        }

        assert!(is_audio_filter_candidate(&data, 4));
        assert!(!is_audio_filter_candidate(&data, 3));
        assert!(!is_audio_filter_candidate(&data, 0));
        assert!(!is_audio_filter_candidate(&data, 5));
    }

    #[test]
    fn audio_filter_candidate_checks_the_smallest_admitted_window() {
        for channels in 1..=4 {
            assert!(!is_audio_filter_candidate(
                &vec![0; channels * 64 - 1],
                channels
            ));
            assert!(is_audio_filter_candidate(&vec![0; channels * 64], channels));
        }
    }

    #[test]
    fn the_audio_filter_beats_delta_on_loud_high_tones() {
        let mono = crate::test_data::loud_high_tones(32 * 1024);
        assert!(audio_filter_beats_delta(&mono, 1));
        assert!(!audio_filter_beats_delta(&mono, 0));
        assert!(!audio_filter_beats_delta(&mono, 5));
        assert!(!audio_filter_beats_delta(&mono[..63], 1));

        let stereo: Vec<u8> = mono
            .iter()
            .zip(mono[1000..].iter())
            .flat_map(|(&left, &right)| [left, right])
            .collect();
        assert!(audio_filter_beats_delta(&stereo, 2));
    }

    #[test]
    fn the_audio_filter_does_not_beat_delta_on_steady_slopes() {
        let mut data = Vec::new();
        for sample in 0..4096i16 {
            let left = sample.wrapping_mul(3).wrapping_add(200);
            let right = sample.wrapping_mul(3).wrapping_sub(200);
            data.extend_from_slice(&left.to_le_bytes());
            data.extend_from_slice(&right.to_le_bytes());
        }
        assert!(!audio_filter_beats_delta(&data, 4));
        assert!(!audio_filter_beats_delta(&vec![0; 32 * 1024], 1));
    }

    #[test]
    fn rar15_unix_directory_and_file_modes_become_dos_attributes() {
        use crate::ArchiveVersion;

        assert_eq!(
            super::rar15_compatible_metadata(ArchiveVersion::Rar15, 3, 0o040755),
            (0, 0x10)
        );
        assert_eq!(
            super::rar15_compatible_metadata(ArchiveVersion::Rar15, 3, 0o100644),
            (0, 0x20)
        );
        assert_eq!(
            super::rar15_compatible_metadata(ArchiveVersion::Rar20, 3, 0o040755),
            (3, 0o040755)
        );
    }

    #[test]
    fn codec_progress_restart_counts_new_work_and_preserves_codec_errors() {
        use crate::write_progress::{ProgressReporter, WorkTracker};
        use crate::{WriteOperation, WriteProgressEvent};
        use std::sync::Mutex;

        let advanced = Mutex::new(Vec::new());
        let reporter = |event: WriteProgressEvent<'_>| {
            if let WriteProgressEvent::Advanced {
                completed_bytes, ..
            } = event
            {
                advanced.lock().unwrap().push(completed_bytes);
            }
        };
        let work = WorkTracker::new(
            Some(ProgressReporter(&reporter)),
            WriteOperation::Compression,
            30,
        );
        let encoded = super::with_codec_progress(Some(&work), |progress| {
            assert!(progress(10));
            assert!(progress(3));
            assert!(progress(5));
            Ok(b"packed".to_vec())
        })
        .unwrap();
        assert_eq!(encoded, b"packed");
        assert_eq!(*advanced.lock().unwrap(), [10, 13, 15]);

        let error = super::with_codec_progress(None, |_| {
            Err(crate::codec::Error::InvalidData("injected codec failure"))
        })
        .unwrap_err();
        assert!(matches!(error, crate::Error::Codec(_)));
    }

    #[test]
    fn audio_filter_candidate_rejects_high_entropy_binary_payloads() {
        let data = crate::test_data::xorshift(16_384, 0xfeed_face);

        for channels in 1..=4 {
            assert!(!is_audio_filter_candidate(&data, channels));
            assert!(!audio_filter_beats_delta(&data, channels));
        }
    }

    /// Prose with no long repeats: PPMd's model has plenty to work with and LZ
    /// has little to match, which is the shape the engine choice exists for.
    fn prose_like_text(len: usize) -> Vec<u8> {
        const WORDS: [&str; 24] = [
            "archive",
            "compression",
            "dictionary",
            "encoder",
            "filter",
            "header",
            "member",
            "method",
            "offset",
            "payload",
            "reader",
            "solid",
            "stream",
            "volume",
            "window",
            "writer",
            "the",
            "of",
            "a",
            "and",
            "to",
            "in",
            "that",
            "with",
        ];
        let mut state = 0x9e37_79b9u32;
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out.extend_from_slice(WORDS[state as usize % WORDS.len()].as_bytes());
            out.push(if state.is_multiple_of(13) {
                b'\n'
            } else {
                b' '
            });
        }
        out.truncate(len);
        out
    }

    /// The method byte cannot tell the two engines apart (PPMd and
    /// `-m5` LZ both write 0x35), so ask for the member both ways instead.
    #[test]
    fn text_over_the_trial_limit_is_measured_against_ppmd() {
        let data = prose_like_text(OVER_THE_OLD_TRIAL_LIMIT);
        assert!(super::is_text_ppmd_candidate(&data));

        let offered =
            encode_rar29_auto_filtered_member(&data, EncodeOptions::default(), 0x35, true).unwrap();
        let lz_only =
            encode_rar29_auto_filtered_member(&data, EncodeOptions::default(), 0x35, false)
                .unwrap();

        assert!(
            offered.data.len() < lz_only.data.len(),
            "PPMd should have won this member: offered {} bytes, LZ alone {}",
            offered.data.len(),
            lz_only.data.len()
        );
    }

    /// The other half of the same rule: winning is measured, not assumed. Text
    /// that is one phrase repeating is all match and belongs to LZ, and the
    /// member has to come back no larger than LZ alone would have made it.
    #[test]
    fn text_ppmd_cannot_lose_to_the_engine_it_replaced() {
        let data = b"the quick brown fox jumps over the lazy dog. "
            .repeat(OVER_THE_OLD_TRIAL_LIMIT / 45 + 64);
        assert!(super::is_text_ppmd_candidate(&data));

        let offered =
            encode_rar29_auto_filtered_member(&data, EncodeOptions::default(), 0x35, true).unwrap();
        let lz_only =
            encode_rar29_auto_filtered_member(&data, EncodeOptions::default(), 0x35, false)
                .unwrap();

        assert!(
            offered.data.len() <= lz_only.data.len(),
            "offering PPMd made the member bigger: {} bytes against {}",
            offered.data.len(),
            lz_only.data.len()
        );

        let plain_auto = super::encode_rar29_policy_filtered_payload(
            &data,
            &super::FilterPolicy::None,
            super::Rar29Method::Auto,
            EncodeOptions::default(),
            0x35,
            true,
            None,
            None,
        )
        .unwrap();
        let forced_ppmd = super::encode_rar29_policy_filtered_payload(
            &data,
            &super::FilterPolicy::None,
            super::Rar29Method::Ppmd,
            EncodeOptions::default(),
            0x35,
            false,
            None,
            None,
        )
        .unwrap();
        assert_eq!(plain_auto.data, forced_ppmd.data);
    }

    #[test]
    fn repeated_high_entropy_text_keeps_lz_when_ppmd_loses() {
        let mut state = 0x9e37_79b9u32;
        let mut block = Vec::with_capacity(64 * 1024);
        for _ in 0..64 * 1024 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            block.push(b' ' + (state % 95) as u8);
        }
        let mut data = block.clone();
        data.extend_from_slice(&block);
        assert!(super::is_text_ppmd_candidate(&data));
        let options = EncodeOptions::default();
        let offered = encode_rar29_auto_filtered_member(&data, options, 0x35, true).unwrap();
        let lz_only = encode_rar29_auto_filtered_member(&data, options, 0x35, false).unwrap();
        assert_eq!(offered.data, lz_only.data);

        let plain_offered = super::encode_rar29_policy_filtered_payload(
            &data,
            &super::FilterPolicy::None,
            super::Rar29Method::Auto,
            options,
            0x35,
            true,
            None,
            None,
        )
        .unwrap();
        let plain_lz = super::encode_rar29_policy_filtered_payload(
            &data,
            &super::FilterPolicy::None,
            super::Rar29Method::Auto,
            options,
            0x35,
            false,
            None,
            None,
        )
        .unwrap();
        assert_eq!(plain_offered.data, plain_lz.data);
    }

    #[test]
    fn auto_x86_filter_ranges_include_code_section_spans() {
        let mut data = vec![0x41; 32_000];
        for pos in [4096, 4128, 4160] {
            data[pos] = 0xe8;
        }
        for pos in [14_000, 14_032, 14_064] {
            data[pos] = 0xe8;
        }

        let ranges = auto_x86_filter_ranges(&data, false);

        assert!(ranges[0].contains(&4096));
        assert!(ranges[0].contains(&14_064));
        assert!(ranges.iter().any(|range| range.contains(&4096)));
        assert!(ranges.iter().any(|range| range.contains(&14_064)));
    }

    #[test]
    fn auto_x86_policy_can_encode_multiple_disjoint_ranges() {
        let mut data = vec![0x41u8; 80_000];
        for cluster_start in [8_000, 60_000] {
            for index in 0..8 {
                let pos = cluster_start + index * 64;
                data[pos] = 0xe8;
                data[pos + 1..pos + 5].copy_from_slice(&(0x2000u32 + index as u32).to_le_bytes());
            }
        }
        let filters: Vec<_> = disjoint_filter_ranges(auto_x86_filter_ranges(&data, false))
            .into_iter()
            .map(|range| FilterSpec::range(FilterKind::E8, range))
            .collect();

        let packed = encode_rar29_filtered_members(&data, &filters, EncodeOptions::default())
            .expect("multi-filter RAR29 member should encode");
        let decoded = unpack29_decode(&packed, data.len()).unwrap();

        assert_eq!(filters.len(), 2);
        assert!(
            decoded == data,
            "RAR 2.9 auto multi-filter E8 round-trip failed"
        );
    }

    #[test]
    fn auto_x86_policy_considers_tight_ranges_inside_sparse_spans() {
        let mut data = Vec::new();
        data.extend((0..1024).map(|index| (index * 37 + 11) as u8));
        let first_cluster_start = data.len();
        for index in 0..16usize {
            data.extend_from_slice(&[0x55, 0x8b, 0xec, 0x83, 0xec, (index & 0x7f) as u8]);
            let call_pos = data.len();
            data.push(0xe8);
            let target = first_cluster_start + 0x500;
            let relative = (target as i64 - (call_pos + 5) as i64) as i32;
            data.extend_from_slice(&relative.to_le_bytes());
            data.extend_from_slice(&[0x83, 0xc4, 0x04, 0x5d, 0xc3]);
        }
        data.extend((0..3200).map(|index| (index * 251 + 17) as u8));
        let second_cluster_start = data.len();
        for index in 0..16usize {
            data.extend_from_slice(&[0x56, 0x8b, 0xf1, 0x83, 0xec, (index & 0x7f) as u8]);
            let call_pos = data.len();
            data.push(0xe8);
            let target = second_cluster_start + 0x500;
            let relative = (target as i64 - (call_pos + 5) as i64) as i32;
            data.extend_from_slice(&relative.to_le_bytes());
            data.extend_from_slice(&[0x83, 0xc4, 0x04, 0x5e, 0xc3]);
        }
        data.extend((0..1024).map(|index| (index * 53 + 7) as u8));

        let ranges = disjoint_filter_ranges(auto_x86_filter_ranges(&data, false));
        let filters: Vec<_> = ranges
            .iter()
            .cloned()
            .map(|range| FilterSpec::range(FilterKind::E8, range))
            .collect();
        let broad_range = first_cluster_start..second_cluster_start + 16 * 16;
        let broad = encode_rar29_filtered_member(
            &data,
            FilterSpec::range(FilterKind::E8, broad_range),
            EncodeOptions::default(),
        )
        .unwrap();
        let tight = encode_rar29_filtered_members(&data, &filters, EncodeOptions::default())
            .expect("tight sparse x86 filters should encode");
        let auto = encode_rar29_auto_filtered_member(&data, EncodeOptions::default(), 0x35, false)
            .unwrap();

        assert!(
            tight.len() < broad.len(),
            "tight x86 ranges should avoid filtering sparse data gaps"
        );
        assert!(auto.data.len() <= tight.len());
        assert_eq!(unpack29_decode(&auto.data, data.len()).unwrap(), data);
    }

    #[test]
    fn auto_delta_filter_range_skips_container_edges_and_aligns_channels() {
        let data = vec![0u8; 512];

        let range = auto_delta_filter_range(&data, 3).unwrap();

        assert!(range.start >= AUTO_DELTA_EDGE_SKIP);
        assert!(range.end <= data.len() - AUTO_DELTA_EDGE_SKIP);
        assert_eq!(range.start % 3, 0);
        assert_eq!((range.end - range.start) % 3, 0);
        assert!(auto_delta_filter_range(&data[..80], 3).is_none());
    }

    #[test]
    fn auto_filter_policy_considers_ranged_delta_candidates() {
        let mut data = vec![0x55u8; AUTO_DELTA_EDGE_SKIP];
        for sample in 0..256u16 {
            let left = sample as u8;
            let right = left.wrapping_add(1);
            data.extend_from_slice(&[left, right]);
        }
        data.extend(std::iter::repeat_n(0xaa, AUTO_DELTA_EDGE_SKIP));
        let options = EncodeOptions::default();

        let plain = crate::codec::rar29::unpack29_encode_with_options(&data, options).unwrap();
        let ranged = encode_rar29_filtered_member(
            &data,
            FilterSpec::range(
                FilterKind::Delta { channels: 2 },
                auto_delta_filter_range(&data, 2).unwrap(),
            ),
            options,
        )
        .unwrap();
        let auto = encode_rar29_auto_filtered_member(&data, options, 0x35, true).unwrap();

        assert!(ranged.len() < plain.len());
        assert!(auto.data.len() <= ranged.len());
    }

    #[test]
    fn rar29_options_cap_match_distance_to_target_dictionary() {
        assert_eq!(
            rar29_encode_options_for_options(
                super::WriterOptions::new(ArchiveVersion::Rar29, FeatureSet::store_only())
                    .with_compression_level(5)
            )
            .unwrap()
            .max_match_distance,
            1024 * 1024
        );
        assert_eq!(
            rar29_encode_options_for_options(
                super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only())
                    .with_compression_level(5)
            )
            .unwrap()
            .max_match_distance,
            128 * 1024
        );
        assert_eq!(
            rar29_encode_options_for_options(
                super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only())
                    .with_compression_level(5)
                    .with_dictionary_size(4 * 1024 * 1024)
            )
            .unwrap()
            .max_match_distance,
            4 * 1024 * 1024
        );
    }

    #[test]
    fn rar20_options_cap_match_distance_to_header_dictionary() {
        assert_eq!(
            rar20_encode_options_for_options(super::WriterOptions::new(
                ArchiveVersion::Rar20,
                FeatureSet::store_only(),
            ))
            .unwrap()
            .max_match_distance,
            64 * 1024
        );
        assert_eq!(
            rar20_encode_options_for_options(
                super::WriterOptions::new(ArchiveVersion::Rar20, FeatureSet::store_only())
                    .with_dictionary_size(1024 * 1024),
            )
            .unwrap()
            .max_match_distance,
            1024 * 1024
        );
    }
    /// Each level tries every PPMd model the level below does, so text can
    /// only come out smaller further up.
    #[test]
    fn each_rar29_level_tries_the_ppmd_models_of_the_one_below() {
        for level in 3..5u8 {
            let below = super::ppmd_models_for_level(level);
            let above = super::ppmd_models_for_level(level + 1);
            assert!(above.starts_with(below), "level {}", level + 1);
        }
        assert_eq!(
            super::ppmd_models_for_level(3),
            &[crate::codec::rar29::PpmdModelSize::DEFAULT]
        );
    }

    /// On runs of zeroes between a repeating phrase, a deeper greedy search
    /// finds far matches that displace the repeat offset.
    #[test]
    fn each_rar29_level_packs_no_larger_than_the_one_below() {
        let mut period = vec![0u8; 4096];
        for _ in 0..91 {
            period.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        let runs: Vec<u8> = period.iter().copied().cycle().take(160 * 1024).collect();
        let samples = [
            ("binary", binary_member(96 * 1024)),
            ("text", word_text(96 * 1024)),
            ("runs", runs),
        ];
        for (name, data) in samples {
            let members = entries(&[(name, &data)]);
            let mut below = usize::MAX;
            for level in 1..=5u8 {
                let mut options =
                    super::WriterOptions::new(ArchiveVersion::Rar29, FeatureSet::store_only());
                options.compression_level = Some(level);
                let archive = in_memory_with(&members, options, crate::MemberCoding::Compressed);
                assert!(
                    archive.len() <= below,
                    "{name}: level {level} packed {} bytes, the level below {below}",
                    archive.len()
                );
                below = archive.len();
            }
        }
    }

    #[test]
    #[cfg(feature = "parallel")]
    fn rar29_levels_are_charged_for_the_models_and_parse_they_hold() {
        const MIB: u64 = 1024 * 1024;
        let at = |level: u8| {
            let mut options =
                super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only());
            options.compression_level = Some(level);
            options
        };
        let trial = super::PpmdHeld::Trial;
        let coding = crate::MemberCoding::Compressed;
        let whole = |options, len| super::member_workspace(options, len, &coding, trial);
        let streamed = |options| super::streamed_workspace(options, &coding, trial);
        let forced = |level| {
            let mut options = at(level);
            options.method = super::Rar29Method::Ppmd;
            options
        };
        let solid = |level| {
            let mut options = at(level);
            options.features.solid = true;
            options
        };
        // Threads for the text trial to code its engines and models side by side.
        crate::parallel::private_pool(4).install(|| {
            // The largest model a level tries, two side by side at level 5,
            // where the trial codes plain PPMd beside PPMd with escapes.
            let charge = |level| whole(at(level), 8 * MIB);
            assert!(charge(4) >= charge(3) + (64 - 25) * MIB);
            assert!(charge(5) >= charge(4) + (2 * 128 - 64) * MIB);
            // A short member is coded both ways at every level, and level 5
            // keeps the smallest coding beside the next model's.
            assert_eq!(
                whole(at(5), 1000) - whole(at(3), 1000),
                2 * (128 - 25) * MIB + super::packed_bound(1000)
            );
            // Streamed, the parse is charged by the block, not by the member.
            assert!(streamed(at(5)) < whole(at(5), 1 << 30));
            // A streamed trial codes a sample as a member that long is coded,
            // and a chain keeps its model between members.
            assert!(streamed(at(5)) >= 2 * 128 * MIB);
            assert!(streamed(at(3)) < 128 * MIB);
            assert!(streamed(solid(5)) >= streamed(at(5)) + 128 * MIB);
            // Forced PPMd codes one model at a time and no LZ at all.
            assert_eq!(
                whole(forced(5), 8 * MIB) - whole(forced(1), 8 * MIB),
                (128 - 25) * MIB + super::packed_bound(8 * MIB)
            );
            assert!(whole(forced(1), 8 * MIB) < whole(at(3), 8 * MIB));
            assert_eq!(streamed(forced(5)) - streamed(forced(3)), (128 - 25) * MIB);
        });
    }

    #[test]
    fn rar29_charges_ppmd_models_only_to_members_that_build_one() {
        const MIB: u64 = 1024 * 1024;
        let text = word_text(MIB as usize);
        let binary: Vec<u8> = (0..MIB as u32)
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let at = |level: u8, method| {
            let mut options =
                super::WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only());
            options.compression_level = Some(level);
            options.method = method;
            options
        };
        let coding = crate::MemberCoding::Compressed;
        let held = |data: &[u8], options, chain: Option<&super::SolidEncoder>| {
            let entry = super::FileEntry {
                name: b"member",
                data,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            };
            super::ppmd_held(
                &super::Member::from_file(&entry),
                options,
                &coding,
                data.len() as u64,
                chain,
            )
            .unwrap()
        };
        use super::PpmdHeld::{Chain, None as Nothing, Trial};
        use super::Rar29Method::{Auto, Lz, Ppmd};
        // The trial runs on text from level 3, and forced PPMd on anything.
        assert_eq!(held(&text, at(3, Auto), None), Trial);
        assert_eq!(held(&text, at(2, Auto), None), Nothing);
        assert_eq!(held(&binary, at(5, Auto), None), Nothing);
        assert_eq!(held(&text, at(5, Lz), None), Nothing);
        assert_eq!(held(&binary, at(1, Ppmd), None), Trial);
        // From a source, the windows are read ahead only of a member the
        // incompressibility probe would open anyway.
        let from_source = |data: &[u8]| {
            let entry = super::StreamingEntry::new(
                b"member".as_slice(),
                crate::EntrySource::from_bytes(data.to_vec()),
            );
            let member = super::Member::from_streaming(&entry);
            let len = data.len() as u64;
            super::ppmd_held(&member, at(5, Auto), &coding, len, None).unwrap()
        };
        assert_eq!(from_source(&binary), Nothing);
        assert_eq!(from_source(&binary[..64 * 1024]), Trial);
        // Binary in a chain is charged the model the chain keeps, once it keeps one.
        let mut solid = at(5, Auto);
        solid.features.solid = true;
        let mut chain = Some(super::SolidEncoder::for_target(solid).unwrap());
        assert_eq!(held(&binary, solid, chain.as_ref()), Nothing);
        super::encode_or_store_payload(&text, solid, &mut chain, None, None).unwrap();
        assert!(
            matches!(&chain, Some(super::SolidEncoder::Rar29(encoder)) if encoder.has_ppmd_model())
        );
        assert_eq!(held(&binary, solid, chain.as_ref()), Chain);
        assert_eq!(held(&text, solid, chain.as_ref()), Trial);
        // What the models add, whole and streamed.
        let options = at(5, Auto);
        let whole = |ppmd| {
            super::member_workspace(options, 8 * MIB, &crate::MemberCoding::Compressed, ppmd)
        };
        // Level 5's trial codes two models side by side where it has the threads.
        let models = match crate::parallel::threads() > 1 {
            true => 2,
            false => 1,
        };
        assert!(whole(Trial) >= 8 * MIB + models * 128 * MIB);
        assert!(whole(Trial) > whole(Nothing));
        let streamed = |options, ppmd| super::streamed_workspace(options, &coding, ppmd);
        assert!(streamed(options, Trial) >= models * 128 * MIB);
        assert_eq!(streamed(solid, Chain), streamed(solid, Nothing) + 128 * MIB);
    }

    /// Windows gives the CLI a 1 MiB main thread, and a chain's PPMd member
    /// has to code on it unoptimised.
    #[test]
    fn a_solid_ppmd_chain_codes_on_a_1_mib_stack() {
        let text = word_text(48 * 1024);
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                let files: [(&str, &[u8]); 2] = [
                    ("one.txt", &text[..16 * 1024]),
                    ("two.txt", &text[16 * 1024..]),
                ];
                let members = entries(&files);
                let expected: Vec<_> = files
                    .iter()
                    .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                    .collect();
                for (level, method) in [
                    (None, super::Rar29Method::Auto),
                    (Some(5), super::Rar29Method::Auto),
                    (Some(5), super::Rar29Method::Ppmd),
                ] {
                    let mut options = rar40();
                    options.features.solid = true;
                    options.compression_level = level;
                    options.method = method;
                    let archive =
                        in_memory_with(&members, options, crate::MemberCoding::Compressed);
                    assert_eq!(
                        extracted_set(std::slice::from_ref(&archive), None),
                        expected,
                        "{level:?} {method:?}"
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Solid chains, forced PPMd and streamed members try the level's PPMd
    /// models too, so none of them packs text larger a level up.
    #[test]
    fn rar29_text_packs_no_larger_a_level_up_in_chains_forced_and_streamed() {
        // Over the 256 KiB the whole member streams above.
        let text = word_text(272 * 1024);
        let parts: [(&str, &[u8]); 3] = [
            ("one.txt", &text[..40 * 1024]),
            ("two.txt", &text[40 * 1024..100 * 1024]),
            ("three.txt", &text[100 * 1024..160 * 1024]),
        ];
        let whole: [(&str, &[u8]); 1] = [("text.txt", &text)];
        let at = |level: u8, solid: bool, method| {
            let mut options =
                super::WriterOptions::new(ArchiveVersion::Rar29, FeatureSet::store_only());
            options.compression_level = Some(level);
            options.features.solid = solid;
            options.method = method;
            options
        };
        for (name, files, streams, solid, method) in [
            ("solid", &parts[..], false, true, super::Rar29Method::Auto),
            (
                "solid PPMd",
                &parts[..],
                false,
                true,
                super::Rar29Method::Ppmd,
            ),
            ("PPMd", &parts[..], false, false, super::Rar29Method::Ppmd),
            (
                "streamed",
                &whole[..],
                true,
                false,
                super::Rar29Method::Auto,
            ),
            (
                "streamed PPMd",
                &whole[..],
                true,
                false,
                super::Rar29Method::Ppmd,
            ),
            (
                "streamed solid",
                &whole[..],
                true,
                true,
                super::Rar29Method::Auto,
            ),
        ] {
            let members = entries(files);
            let expected: Vec<_> = files
                .iter()
                .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
                .collect();
            let mut below = usize::MAX;
            for level in 3..=5u8 {
                let options = at(level, solid, method);
                let coding = crate::MemberCoding::Compressed;
                let archive = if streams {
                    let out = streamed_with(&members, options, coding, None).unwrap();
                    assert!(out.seeks > 0, "{name}: not streamed");
                    out.inner.into_inner()
                } else {
                    in_memory_with(&members, options, coding)
                };
                assert!(
                    archive.len() <= below,
                    "{name}: level {level} packed {} bytes, the level below {below}",
                    archive.len()
                );
                below = archive.len();
                assert_eq!(
                    extracted_set(std::slice::from_ref(&archive), None),
                    expected,
                    "{name}: level {level}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn an_encrypted_stored_member_is_encrypted_as_it_is_copied() {
        let data = binary_member(4 * 1024 * 1024 + 7);
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar40,
        ] {
            let options = super::WriterOptions::new(target, FeatureSet::store_only());
            let held = super::StoredEntry {
                name: b"held.bin",
                data: &data,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            };
            let (source, watch) = crate::write_stream::watched_source(data.clone());
            let copied = super::StreamingEntry::new(b"copy.bin".to_vec(), source)
                .with_password(b"password".to_vec());
            // One write, so both members are encrypted under the same salt.
            let members = [
                super::Member::from_stored(&held),
                super::Member::from_streaming(&copied),
            ];
            let mut archive = Vec::new();
            super::write_archive_to(
                &members,
                options,
                crate::MemberCoding::Stored,
                None,
                &crate::WriterResources::default(),
                None,
                super::stream_output(&mut watch.sink(&mut archive)),
                None,
                None,
            )
            .unwrap();

            let parsed =
                crate::rar15_40::Archive::parse_with_password(&archive, Some(b"password")).unwrap();
            let [held, copied]: [_; 2] = parsed.files().collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(copied.pack_size, held.pack_size, "{target:?}");
            assert_eq!(copied.salt, held.salt, "{target:?}");
            assert_eq!(copied.file_crc, held.file_crc, "{target:?}");
            assert!(
                archive[copied.packed_range.clone()] == archive[held.packed_range.clone()],
                "{target:?}: the copied member's ciphertext differs"
            );
            // Read as it was written, so never held whole.
            let written = watch.written_while_reading();
            assert!(
                written + 1024 * 1024 >= data.len() as u64,
                "{target:?}: only {written} bytes were written while the member was read"
            );
            let extracted = extracted(&archive, Some(b"password"));
            assert_eq!(
                extracted[1],
                (b"copy.bin".to_vec(), data.clone()),
                "{target:?}"
            );
        }
    }

    /// Entries whose sources count every byte read from them.
    fn read_counted(
        members: &[(&str, &[u8])],
    ) -> (
        Vec<super::StreamingEntry>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        struct Counted(
            std::io::Cursor<Vec<u8>>,
            std::sync::Arc<std::sync::atomic::AtomicUsize>,
        );
        impl std::io::Read for Counted {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let read = self.0.read(buffer)?;
                self.1.fetch_add(read, std::sync::atomic::Ordering::Relaxed);
                Ok(read)
            }
        }
        impl std::io::Seek for Counted {
            fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
                self.0.seek(from)
            }
        }
        let read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entries = members
            .iter()
            .map(|(name, data)| {
                let data = data.to_vec();
                let read = read.clone();
                super::StreamingEntry::new(
                    name.as_bytes().to_vec(),
                    crate::EntrySource::from_opener(data.len() as u64, move || {
                        Ok(Box::new(Counted(
                            std::io::Cursor::new(data.clone()),
                            read.clone(),
                        )))
                    }),
                )
            })
            .collect();
        (entries, read)
    }

    #[test]
    fn streamed_rar20_noise_is_stored_without_coding_it_first() {
        // Sixteen dictionaries long or more, so RAR 2.0's own probe runs, and
        // long enough that the shared samples are a small part of it.
        let mut options = rar20(1, false);
        options.dictionary_size = Some(64 * 1024);
        let len = 64 * 64 * 1024 + 4321;
        let coding = || crate::MemberCoding::Compressed;

        let noise = noise(len);
        let (members, read) = read_counted(&[("noise.bin", &noise)]);
        let out = streamed_with(&members, options, coding(), None).unwrap();
        assert!(out.seeks > 0, "the member was not streamed");
        // Its samples and one copy, not a whole coding pass and a copy.
        let read = read.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            read < len + len / 2,
            "read {read} bytes of a {len} byte member"
        );
        let archive = out.inner.into_inner();
        // The archive the in-memory writer stores after coding it all.
        assert_eq!(archive, in_memory_with(&members, options, coding()));
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        assert_eq!(parsed.files().next().unwrap().method, 0x30);

        // A noisy start is not the member: the second sample shrinks.
        let mut mixed = noise[..len / 4].to_vec();
        mixed.extend_from_slice(&binary_member(len - len / 4));
        let members = entries(&[("mixed.bin", &mixed)]);
        let archive = streamed_with(&members, options, coding(), None)
            .unwrap()
            .inner
            .into_inner();
        assert_eq!(archive, in_memory_with(&members, options, coding()));
        let parsed = crate::rar15_40::Archive::parse(&archive).unwrap();
        assert_ne!(parsed.files().next().unwrap().method, 0x30);
        rar20_members(&archive, false, &[&mixed]);
    }

    #[test]
    fn a_member_header_that_changes_length_when_patched_is_refused_unwritten() {
        use super::{
            EntrySource, HeaderPayload, InPlace, Member, StreamedOut, StreamingEntry, WriterOptions,
        };
        use crate::{ArchiveVersion, Error, FeatureSet};
        let entry = StreamingEntry::new(b"data.bin".to_vec(), EntrySource::from_bytes(vec![1; 8]));
        let member = Member::from_streaming(&entry);
        fn sizes(size: u64) -> HeaderPayload {
            HeaderPayload {
                method: 0x30,
                unpacked_size: size,
                file_crc: 0,
                packed_size: size,
            }
        }
        fn begun<'o, 'm>(
            output: &'o mut std::io::Cursor<Vec<u8>>,
            member: &'m Member<'m>,
        ) -> InPlace<'o, 'm> {
            let mut out = InPlace {
                output,
                member,
                options: WriterOptions::new(ArchiveVersion::Rar40, FeatureSet::store_only()),
                header_key: None,
                continues: false,
                salt: None,
                header_at: 0,
                header_len: 0,
            };
            out.begin(None, sizes(8)).unwrap();
            out.write_packed(&[1; 8]).unwrap();
            out
        }
        let mut unpatched = std::io::Cursor::new(Vec::new());
        begun(&mut unpatched, &member);
        let mut output = std::io::Cursor::new(Vec::new());
        // Past 4 GiB the header gains its high size fields.
        let error = begun(&mut output, &member)
            .finish(sizes(u64::from(u32::MAX) + 1))
            .unwrap_err();
        assert_eq!(
            error,
            Error::WriterFailure("legacy file header changed length when patched")
        );
        assert_eq!(output.into_inner(), unpatched.into_inner());
    }

    /// Just over the sampled minimum of each kind of member the sampling has
    /// to tell apart.
    fn sampled_kinds() -> [(&'static str, Vec<u8>); 3] {
        let len = crate::incompressible::MIN_MEMBER as usize + 64 * 1024;
        let mut half = word_text(len / 2);
        half.extend_from_slice(&noise(len / 2));
        [
            ("noise.bin", noise(len)),
            ("text.txt", word_text(len)),
            ("half.bin", half),
        ]
    }

    fn sampled_targets() -> [super::WriterOptions; 3] {
        let mut rar40 = rar40();
        rar40.compression_level = Some(1);
        [rar15(1, false), rar20(1, false), rar40]
    }

    fn sampled_store(
        entry: &super::StreamingEntry,
        options: super::WriterOptions,
        coding: &crate::MemberCoding,
    ) -> bool {
        let work = super::WorkTracker::new(None, super::WriteOperation::Compression, u64::MAX);
        super::samples_say_store(
            &super::Member::from_streaming(entry),
            options,
            coding,
            &work,
        )
        .unwrap()
    }

    /// Only an independent member of a megabyte or more, coded as the level or
    /// the filter search chooses, is judged from its samples, and only noise
    /// is stored.
    #[test]
    fn samples_store_independent_noise_and_nothing_else() {
        use crate::FilterKind;
        let [(_, noise), (_, text), (_, half)] = sampled_kinds();
        let compressed = crate::MemberCoding::Compressed;
        let entry = |data: &[u8]| entries(&[("member", data)]).remove(0);
        for options in sampled_targets() {
            let case = format!("{:?}", options.target);
            assert!(
                sampled_store(&entry(&noise), options, &compressed),
                "{case}"
            );
            assert!(
                !sampled_store(&entry(&text), options, &compressed),
                "{case}"
            );
            assert!(
                !sampled_store(&entry(&half), options, &compressed),
                "{case}"
            );
            let small = &noise[..crate::incompressible::MIN_MEMBER as usize - 1];
            assert!(
                !sampled_store(&entry(small), options, &compressed),
                "{case}"
            );
            let mut solid = options;
            solid.features.solid = true;
            assert!(!sampled_store(&entry(&noise), solid, &compressed), "{case}");
            for policy in [crate::FilterPolicy::None, crate::FilterPolicy::Auto] {
                let coding = crate::MemberCoding::Filtered(policy);
                assert!(sampled_store(&entry(&noise), options, &coding), "{case}");
            }
            let named = named(FilterKind::E8E9);
            assert!(!sampled_store(&entry(&noise), options, &named), "{case}");
        }
    }

    /// A rewrite's scoped source is staged in order, so it is never opened
    /// ahead to be sampled, however large it is.
    #[test]
    fn a_scoped_rewrite_source_is_not_sampled() {
        struct Scoped;
        impl crate::streaming::SourceFactory for Scoped {
            fn max_preparation_window(&self) -> usize {
                1
            }
            fn len(&self) -> crate::Result<u64> {
                Ok(4 * crate::incompressible::MIN_MEMBER)
            }
            fn open(&self) -> crate::Result<Box<dyn crate::EntryReader>> {
                panic!("a scoped rewrite source was opened to be sampled")
            }
        }
        let entry = super::StreamingEntry::new(
            b"member".to_vec(),
            crate::EntrySource::from_factory(Scoped),
        );
        for options in sampled_targets() {
            assert!(
                !sampled_store(&entry, options, &crate::MemberCoding::Compressed),
                "{:?}",
                options.target
            );
        }
    }

    /// Noise in 100 KB blocks, each twice over, packs to half its size, but
    /// no shared sample is long enough to hold a block and its repeat. RAR
    /// 2.0's own samples are a dictionary long, so they see the repeats and
    /// keep the member compressed; the other formats store it.
    #[test]
    fn rar20_keeps_a_member_its_dictionary_long_samples_see_repeat() {
        let block = noise(100_000);
        let mut data = Vec::new();
        let mut index = 0u8;
        while data.len() < 4 * 1024 * 1024 {
            let block: Vec<u8> = block.iter().map(|byte| byte ^ index).collect();
            data.extend_from_slice(&block);
            data.extend_from_slice(&block);
            index = index.wrapping_add(1);
        }
        let entry = entries(&[("repeats.bin", &data)]).remove(0);
        let compressed = crate::MemberCoding::Compressed;
        for mut options in sampled_targets() {
            options.dictionary_size = Some(256 * 1024);
            let store = sampled_store(&entry, options, &compressed);
            assert_eq!(
                store,
                options.target != ArchiveVersion::Rar20,
                "{:?}",
                options.target
            );
        }
    }

    /// A noise member is stored on what its samples say, on every path a
    /// member can take: whole, streamed and split into volumes. What compresses
    /// is coded as before, and every member comes back.
    #[test]
    fn independent_noise_is_stored_from_its_samples_on_every_path() {
        let kinds = sampled_kinds();
        let files: Vec<(&str, &[u8])> = kinds
            .iter()
            .map(|(name, data)| (*name, data.as_slice()))
            .collect();
        let members = entries(&files);
        let expected: Vec<_> = files
            .iter()
            .map(|(name, data)| (name.as_bytes().to_vec(), data.to_vec()))
            .collect();
        let coding = || crate::MemberCoding::Compressed;
        for options in sampled_targets() {
            let whole = in_memory_with(&members, options, coding());
            let streamed = streamed_with(&members, options, coding(), None)
                .unwrap()
                .inner
                .into_inner();
            let volumes = |stream_above| {
                volume_set(&members, options, coding(), 1536 * 1024, stream_above, None).unwrap()
            };
            for (path, set) in [
                ("whole", vec![whole]),
                ("streamed", vec![streamed]),
                ("whole volumes", volumes(u64::MAX)),
                ("streamed volumes", volumes(256 * 1024)),
            ] {
                let case = format!("{:?}, {path}", options.target);
                assert!(set.len() > 1 || !path.ends_with("volumes"), "{case}");
                let methods: Vec<_> = crate::rar15_40::Archive::parse(&set[0])
                    .unwrap()
                    .files()
                    .map(|file| file.method)
                    .collect();
                assert_eq!(methods[0], 0x30, "{case}");
                assert!(methods[1..].iter().all(|&method| method != 0x30), "{case}");
                assert_eq!(extracted_set(&set, None), expected, "{case}");
            }
        }
    }

    /// A streamed noise member is read for its samples and then once to be
    /// stored. Coding it first read it whole twice.
    #[test]
    fn a_streamed_noise_member_is_not_coded_before_it_is_stored() {
        let data = noise(4 * 1024 * 1024);
        for options in sampled_targets() {
            let (members, read) = read_counted(&[("noise.bin", &data)]);
            let archive = streamed_with(&members, options, crate::MemberCoding::Compressed, None)
                .unwrap()
                .inner
                .into_inner();
            let read = read.load(std::sync::atomic::Ordering::Relaxed);
            let samples = 16 * crate::incompressible::SAMPLE_LEN;
            assert!(
                read <= data.len() + samples,
                "{:?}: {read} bytes read",
                options.target
            );
            assert_eq!(
                packed_members(&archive),
                vec![(0x30, data.clone())],
                "{:?}",
                options.target
            );
        }
    }
}

/// Which source decides that a member is a directory, per entry point: the
/// Builder's entry kind, a streaming entry's attribute word, and never for a
/// slice entry or a stored volume set.
#[cfg(test)]
mod directory_rule_tests {
    use super::*;
    use crate::volume_sink::CollectedVolumes;

    const DIR: u32 = 0x10;

    fn options() -> WriterOptions {
        WriterOptions::new(ArchiveVersion::Rar40, crate::FeatureSet::store_only())
    }

    fn directories(archive: &[u8]) -> Vec<bool> {
        super::super::Archive::parse(archive)
            .unwrap()
            .files()
            .map(|file| file.is_directory())
            .collect()
    }

    /// A member with the directory bit set, and a plain file after it.
    fn streaming() -> [StreamingEntry; 2] {
        [
            StreamingEntry::new(b"d".to_vec(), EntrySource::from_bytes(Vec::new()))
                .with_host_os(0)
                .with_file_attr(DIR),
            StreamingEntry::new(b"f".to_vec(), EntrySource::from_bytes(b"x".to_vec())),
        ]
    }

    fn file<'a>() -> FileEntry<'a> {
        FileEntry {
            name: b"d",
            data: b"x",
            file_time: 0,
            file_attr: DIR,
            host_os: 0,
            password: None,
            file_comment: None,
        }
    }

    fn stored<'a>() -> StoredEntry<'a> {
        StoredEntry {
            name: b"d",
            data: b"x",
            file_time: 0,
            file_attr: DIR,
            host_os: 0,
            password: None,
            file_comment: None,
        }
    }

    #[test]
    fn a_slice_entry_is_a_file_whatever_its_attributes() {
        let archive = write_stored_archive(&[stored()], options()).unwrap();
        assert_eq!(directories(&archive), [false]);
        let archive = write_compressed_archive(&[file()], options()).unwrap();
        assert_eq!(directories(&archive), [false]);
        let volumes = write_stored_volumes(stored(), options(), 4096).unwrap();
        assert_eq!(directories(&volumes[0]), [false]);
    }

    #[test]
    fn a_streaming_entry_is_a_directory_when_its_attributes_say_so() {
        let mut archive = Vec::new();
        write_streaming_archive_to(
            &streaming(),
            options(),
            MemberCoding::Stored,
            None,
            &WriterResources::default(),
            None,
            &mut archive,
        )
        .unwrap();
        assert_eq!(directories(&archive), [true, false]);
        let mut sink = CollectedVolumes::new();
        volumes::write_volumes_to(
            &streaming(),
            options(),
            MemberCoding::Stored,
            4096,
            &mut sink,
            &WriterResources::default(),
            None,
        )
        .unwrap();
        assert_eq!(directories(&sink.take()[0]), [true, false]);
    }

    #[test]
    fn a_stored_volume_set_holds_a_file_whatever_its_attributes() {
        let mut sink = CollectedVolumes::new();
        let entry = StreamingEntry::new(b"d".to_vec(), EntrySource::from_bytes(b"x".to_vec()))
            .with_host_os(0)
            .with_file_attr(DIR);
        volumes::write_stored_volumes_to(
            &entry,
            options(),
            4096,
            &mut sink,
            &WriterResources::default(),
            None,
        )
        .unwrap();
        assert_eq!(directories(&sink.take()[0]), [false]);
    }

    #[test]
    fn a_builder_entry_is_a_directory_when_the_builder_added_one() {
        let mut builder = crate::Builder::new(ArchiveVersion::Rar40);
        builder.add_directory(b"d".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"f".to_vec(), b"x".to_vec(), None, Some(0o040755))
            .unwrap();
        assert_eq!(directories(&builder.to_bytes().unwrap()), [true, false]);
        let builder = builder.volume_size(Some(4096));
        let mut sink = CollectedVolumes::new();
        builder
            .write_volumes_to(&mut sink, &WriterResources::default(), None)
            .unwrap();
        assert_eq!(directories(&sink.take()[0]), [true, false]);
    }
}

#[cfg(test)]
mod stored_dictionary_tests {
    use super::*;

    /// The dictionary bits of each file header.
    fn dictionaries(archive: &[u8]) -> Vec<u16> {
        super::super::Archive::parse(archive)
            .unwrap()
            .files()
            .map(|file| file.block.flags & 0xe0)
            .collect()
    }

    #[test]
    fn a_stored_volume_set_declares_the_dictionary_a_stored_archive_does() {
        let data = crate::write_stream::noise(300_000);
        for target in [
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar40,
        ] {
            let entry = StoredEntry {
                name: b"member.bin",
                data: &data,
                file_time: 0,
                file_attr: 0x20,
                host_os: 0,
                password: None,
                file_comment: None,
            };
            let options = WriterOptions::new(target, crate::FeatureSet::store_only());
            let archive = write_stored_archive(&[entry], options).unwrap();
            let volumes = write_stored_volumes(entry, options, 100_000).unwrap();
            assert!(volumes.len() > 1, "{target:?}");
            // 300,000 bytes fit a 512 KiB window.
            assert_eq!(dictionaries(&archive), [0x60], "{target:?}");
            for volume in &volumes {
                assert_eq!(dictionaries(volume), [0x60], "{target:?}");
            }
        }
    }
}

#[cfg(test)]
mod sliding_window_tests {
    use super::*;

    #[test]
    fn a_large_member_among_small_ones_writes_the_same_archive_at_any_thread_count() {
        let large: Vec<u8> = crate::write_stream::noise(200_000)
            .iter()
            .map(|byte| b'a' + byte % 7)
            .collect();
        let small: Vec<Vec<u8>> = (0..40)
            .map(|index| {
                format!("member {index} ")
                    .repeat(50 + index * 7)
                    .into_bytes()
            })
            .collect();
        let names: Vec<String> = (0..=small.len()).map(|index| format!("m{index}")).collect();
        let entries: Vec<FileEntry<'_>> = std::iter::once(&large)
            .chain(&small)
            .zip(&names)
            .map(|(data, name)| FileEntry {
                name: name.as_bytes(),
                data,
                file_time: 0,
                file_attr: 0x20,
                host_os: 0,
                password: None,
                file_comment: None,
            })
            .collect();
        for target in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
            let options = WriterOptions::new(target, crate::FeatureSet::store_only());
            let write = |threads| {
                let _cap = crate::parallel::ThreadCap::set(Some(threads));
                write_compressed_archive(&entries, options).unwrap()
            };
            let one = write(1);
            for threads in [2, 8] {
                assert!(write(threads) == one, "{target:?} at {threads} threads");
            }
        }
    }

    #[test]
    fn a_volume_set_of_many_members_is_the_same_at_any_thread_count_and_budget() {
        let large: Vec<u8> = crate::write_stream::noise(200_000)
            .iter()
            .map(|byte| b'a' + byte % 7)
            .collect();
        let noise = crate::write_stream::noise(1_200_000);
        let mut members = vec![large, noise];
        members.extend((0..40).map(|index| {
            format!("member {index} ")
                .repeat(50 + index * 7)
                .into_bytes()
        }));
        let entries: Vec<StreamingEntry> = members
            .iter()
            .enumerate()
            .map(|(index, data)| {
                StreamingEntry::new(
                    format!("m{index}").into_bytes(),
                    EntrySource::from_bytes(data.clone()),
                )
            })
            .collect();
        for target in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
            let options = WriterOptions::new(target, crate::FeatureSet::store_only());
            let write = |threads, resources: &WriterResources| {
                let _cap = crate::parallel::ThreadCap::set(Some(threads));
                let mut sink = crate::volume_sink::CollectedVolumes::new();
                volumes::write_volumes_to(
                    &entries,
                    options,
                    MemberCoding::Compressed,
                    100_000,
                    &mut sink,
                    resources,
                    None,
                )
                .unwrap();
                assert_eq!(resources.workspace_in_use(), 0, "every charge handed back");
                sink.take()
            };
            let one = write(1, &WriterResources::default());
            assert!(one.len() > 2);
            for threads in [2, 8] {
                assert!(
                    write(threads, &WriterResources::default()) == one,
                    "{target:?} at {threads} threads"
                );
                // Room for a few members at once, so admissions are refused.
                assert!(
                    write(threads, &WriterResources::new(24 * 1024 * 1024)) == one,
                    "{target:?} at {threads} threads in a small budget"
                );
            }
        }
    }
}
