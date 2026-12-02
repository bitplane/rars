//! RAR 1.3/1.4 format parsing and sequential extraction.

#[cfg(feature = "write")]
mod producer;
mod volumes;
#[cfg(feature = "write")]
pub(crate) mod write;
#[cfg(feature = "write")]
pub use crate::volume_sink::{CollectedVolumes, ReadableVolumeOutput, VolumeOutput, VolumeSink};
#[cfg(feature = "write")]
pub(crate) use write::{
    seekable_output, stream_output, write_archive_with_sources, write_volumes_with_source_to,
    BorrowedFileEntry,
};
#[cfg(feature = "write")]
pub use write::{
    write_compressed_archive, write_compressed_archive_with_comment,
    write_compressed_archive_with_comment_and_progress, write_compressed_volumes,
    write_compressed_volumes_with_progress, write_seekable_archive_to, write_stored_archive,
    write_stored_archive_with_comment, write_stored_volumes, write_streaming_archive_to,
    write_volumes_to, EntrySource, FileEntry, MemberCoding, StoredEntry, StreamingEntry,
    WriterOptions, WriterResources,
};

use crate::codec::rar13::Reader15State;
use crate::codec::workspace::{Allowance, Buffer};
use crate::crypto::rar13::{Rar13Cipher, Rar13DecryptReader};
use crate::detect::{find_archive_start, ArchiveSignature, RAR13_SIGNATURE, SFX_SCAN_LIMIT};
use crate::error::{Error, Result};
use crate::io_util::{read_exact_at, read_u16, read_u32};
use crate::member_batches;
pub(crate) use crate::source::ArchiveSource;
use crate::truncation::{TruncatedBlock, Truncation};
use crate::version::ArchiveFamily;
use crate::volume_extract::{LazyChain, VolumeFeed};
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

const MAIN_HEAD_SIZE: u16 = 7;
const FILE_HEAD_BASE_SIZE: usize = 21;
const MHD_VOLUME: u8 = 0x01;
const MHD_COMMENT: u8 = 0x02;
const MHD_SOLID: u8 = 0x08;
const MHD_PACK_COMMENT: u8 = 0x10;
const MHD_AV: u8 = 0x20;
#[cfg(feature = "write")]
const MHD_ALWAYS_SET: u8 = 0x80;
const RAR13_AV_PREFIX: &[u8; 6] = b"\x1ai\x6d\x02\xda\xae";
const LHD_SPLIT_BEFORE: u8 = 0x01;
const LHD_SPLIT_AFTER: u8 = 0x02;
const LHD_PASSWORD: u8 = 0x04;
const LHD_COMMENT: u8 = 0x08;
#[cfg(feature = "write")]
const LHD_SOLID: u8 = 0x10;
const METHOD_STORE: u8 = 0;
#[cfg(feature = "write")]
const METHOD_BEST: u8 = 5;
#[cfg(feature = "write")]
const DEFAULT_UNP_VER: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainHeader {
    pub flags: u8,
    pub head_size: u16,
    pub extra: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHeader {
    pub flags: u8,
    pub pack_size: u32,
    pub unp_size: u32,
    pub file_crc: u16,
    pub file_time: u32,
    pub file_attr: u8,
    pub unp_ver: u8,
    pub method: u8,
    pub head_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    pub header: FileHeader,
    pub name: Vec<u8>,
    pub extra: Vec<u8>,
    pub packed_range: Range<usize>,
    /// Set by a salvaging parse on a member the file ends partway through.
    pub(crate) cut_short: bool,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Archive {
    pub sfx_offset: usize,
    pub main: MainHeader,
    pub entries: Vec<Entry>,
    pub(super) source: ArchiveSource,
    truncation: Option<Truncation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticityVerification {
    pub size: u16,
    pub prefix: [u8; 6],
    pub cipher_body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticityVerificationStatus {
    Absent,
    StructurallyPresent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractedEntryMeta {
    pub name: Vec<u8>,
    pub file_time: u32,
    pub file_attr: u8,
    pub is_directory: bool,
}

impl MainHeader {
    pub fn is_volume(&self) -> bool {
        self.flags & MHD_VOLUME != 0
    }

    pub fn has_archive_comment(&self) -> bool {
        self.flags & MHD_COMMENT != 0
    }

    pub fn has_packed_comment(&self) -> bool {
        self.flags & MHD_PACK_COMMENT != 0
    }

    pub fn is_solid(&self) -> bool {
        self.flags & MHD_SOLID != 0
    }

    pub fn has_authenticity_verification(&self) -> bool {
        self.flags & MHD_AV != 0
    }

    fn parse(input: &[u8]) -> Result<Self> {
        if input.len() < MAIN_HEAD_SIZE as usize {
            return Err(Error::TooShort);
        }
        if !input.starts_with(RAR13_SIGNATURE) {
            return Err(Error::UnsupportedSignature);
        }

        let head_size = read_u16(input, 4)?;
        let flags = input[6];
        if head_size < MAIN_HEAD_SIZE {
            return Err(Error::InvalidHeader(
                "RAR 1.3 main header is shorter than 7 bytes",
            ));
        }
        if head_size as usize > input.len() {
            return Err(Error::TooShort);
        }

        let extra = input[MAIN_HEAD_SIZE as usize..head_size as usize].to_vec();

        Ok(Self {
            flags,
            head_size,
            extra,
        })
    }
}

// Inspect only the fixed prefix before any name/extra allocation or full read.
fn admit_header(
    prefix: &[u8],
    remaining: u64,
    main: bool,
    budget: &mut crate::parse_budget::ParseBudget,
    offset: usize,
) -> Result<()> {
    budget.control.check()?;
    if !budget.is_limited() {
        return Ok(());
    }
    let base = if main {
        MAIN_HEAD_SIZE as usize
    } else {
        FILE_HEAD_BASE_SIZE
    };
    if prefix.len() < base {
        return Err(Error::TooShort);
    }
    if main && !prefix.starts_with(RAR13_SIGNATURE) {
        return Err(Error::UnsupportedSignature);
    }
    let size = read_u16(prefix, if main { 4 } else { 10 })? as usize;
    let minimum = if main {
        base
    } else {
        base + prefix[19] as usize
    };
    if size < minimum {
        return Err(Error::InvalidHeader(if main {
            "RAR 1.3 main header is shorter than 7 bytes"
        } else {
            "RAR 1.3 file header is shorter than its name"
        }));
    }
    if size as u64 > remaining {
        return Err(Error::TooShort);
    }
    budget.admit(size, offset)
}

/// A header whose size field is at `size_at` in its fixed `prefix`, read whole
/// or as far as the file goes, so that its parser tells a header too short to
/// hold its fields from one the end of the file cuts through.
fn read_header(
    file: &mut (impl Read + std::io::Seek),
    offset: usize,
    prefix: &[u8],
    size_at: usize,
    remaining: u64,
) -> Result<Vec<u8>> {
    let size = usize::from(read_u16(prefix, size_at)?).max(prefix.len());
    // HEAD_SIZE is a u16, so the read fits in usize.
    read_exact_at(file, offset, (size as u64).min(remaining) as usize)
}

/// The member whose header or data the end of the file cuts through, from
/// the bytes left at its header, `rest`, which starts at file offset `offset`.
fn cut_member(rest: &[u8], offset: usize) -> Truncation {
    let name = rest
        .get(19)
        .and_then(|&size| rest.get(FILE_HEAD_BASE_SIZE..FILE_HEAD_BASE_SIZE + usize::from(size)))
        .unwrap_or_default();
    Truncation::new(
        offset,
        TruncatedBlock::Member(c_string(name).to_vec()),
        true,
    )
}

/// Whether a salvaging parse keeps a member the file ends partway through,
/// to decode as far as it goes: one that isn't split across volumes.
fn salvages_cut_member(options: &crate::ArchiveReadOptions<'_>, entry: &Entry) -> bool {
    options.salvage && !entry.is_split_before() && !entry.is_split_after()
}

/// The bytes before the first NUL.
fn c_string(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

impl FileHeader {
    fn parse(input: &[u8]) -> Result<(Self, Vec<u8>, Vec<u8>, usize)> {
        if input.len() < FILE_HEAD_BASE_SIZE {
            return Err(Error::TooShort);
        }

        let pack_size = read_u32(input, 0)?;
        let unp_size = read_u32(input, 4)?;
        let file_crc = read_u16(input, 8)?;
        let head_size = read_u16(input, 10)?;
        let file_time = read_u32(input, 12)?;
        let file_attr = input[16];
        let flags = input[17];
        let unp_ver = input[18];
        let name_size = input[19] as usize;
        let method = input[20];
        let minimum_size = FILE_HEAD_BASE_SIZE + name_size;

        if (head_size as usize) < minimum_size {
            return Err(Error::InvalidHeader(
                "RAR 1.3 file header is shorter than its name",
            ));
        }
        if input.len() < head_size as usize {
            return Err(Error::TooShort);
        }

        // A C string, as UnRAR reads it: the name ends at its first NUL.
        let name = c_string(&input[FILE_HEAD_BASE_SIZE..minimum_size]).to_vec();
        let extra = input[minimum_size..head_size as usize].to_vec();
        Ok((
            Self {
                flags,
                pack_size,
                unp_size,
                file_crc,
                file_time,
                file_attr,
                unp_ver,
                method,
                head_size,
            },
            name,
            extra,
            head_size as usize,
        ))
    }
}

impl member_batches::Family for Archive {
    type File = Entry;
    type Meta = ExtractedEntryMeta;

    fn needs_one_session(&self, _: &crate::ArchiveReadOptions<'_>) -> bool {
        self.main.is_solid()
    }

    fn capacity(&self, _: &crate::ArchiveReadOptions<'_>) -> u64 {
        member_batches::LEGACY_BATCH_BYTES
    }

    fn plan(&self, entry: &Entry, run: &member_batches::Run<'_>) -> member_batches::Plan {
        member_batches::legacy_plan(
            entry.is_split_before() || entry.is_split_after(),
            entry.is_directory(),
            u64::from(entry.header.unp_size),
            run,
        )
    }

    fn hint(&self, entry: &Entry, run: &member_batches::Run<'_>) -> u64 {
        let streamed = run.verification || run.on_workers;
        let size = u64::from(entry.header.unp_size);
        if entry.is_directory() || (streamed && entry.is_stored()) {
            return 0;
        }
        if entry.is_stored() {
            return size;
        }
        let output = if streamed {
            size.min(DECODER_WINDOW)
        } else {
            size
        };
        // Packed input is read through a fixed window, not whole.
        let packed = u64::from(entry.header.pack_size)
            .min(crate::codec::packed_window::PACKED_WINDOW as u64);
        output
            .saturating_add(packed)
            .saturating_add(DECODER_WINDOW)
            .saturating_add(8192)
    }

    fn is_link(&self, _: &Entry, _: &member_batches::Run<'_>) -> bool {
        false
    }

    fn link(
        &self,
        _: &Entry,
        _: &member_batches::Run<'_>,
        _: &mut member_batches::OpenOn<'_, ExtractedEntryMeta>,
        _: crate::extraction_links::Links<'_>,
    ) -> Result<()> {
        unreachable!("RAR 1.3 has no links")
    }

    fn meta(&self, entry: &Entry) -> ExtractedEntryMeta {
        entry.metadata()
    }

    fn name(meta: &ExtractedEntryMeta) -> &[u8] {
        &meta.name
    }

    fn check(
        &self,
        entry: &Entry,
        meta: &ExtractedEntryMeta,
        run: &member_batches::Run<'_>,
    ) -> Result<()> {
        if meta.is_directory {
            return Ok(());
        }
        crate::output_limit::OutputBudget::new(run.options)
            .check(u64::from(entry.header.unp_size), &meta.name)
    }

    fn write(
        &self,
        entry: &Entry,
        meta: &ExtractedEntryMeta,
        writer: Box<dyn Write + Send>,
        run: &member_batches::Run<'_>,
    ) -> Result<()> {
        let options = run.options;
        options.check_cancelled()?;
        if meta.is_directory {
            return Ok(());
        }
        let mut budget = crate::output_limit::OutputBudget::new(options);
        let mut decoder = Decoder15::with_allowance(&run.allowance);
        decoder.read_control = budget.control.clone();
        budget.run_verified(&meta.name, writer, |mut writer| {
            self.decode_entry(entry, options.password, &mut decoder, false, &mut writer)
        })?;
        options.check_cancelled()
    }

    fn decode(
        &self,
        entry: &Entry,
        run: &member_batches::Run<'_>,
        allowance: &Allowance,
    ) -> Result<member_batches::Decoded<ExtractedEntryMeta>> {
        let options = run.options;
        options.check_cancelled()?;
        // Split entries are planned inline, never onto a worker.
        let meta = entry.metadata();
        if meta.is_directory {
            return Ok(member_batches::Decoded::Opened(meta));
        }
        let mut budget = crate::output_limit::OutputBudget::new(options);
        budget.check(u64::from(entry.header.unp_size), &meta.name)?;
        let mut decoder = Decoder15::with_allowance(allowance);
        decoder.read_control = budget.control.clone();
        let mut data = Buffer::new(allowance);
        budget.run(&meta.name, &mut data, |mut writer| {
            self.decode_entry(entry, options.password, &mut decoder, false, &mut writer)?;
            options.check_cancelled()
        })?;
        Ok(member_batches::Decoded::File { meta, data })
    }

    fn inline(
        &self,
        entry: &Entry,
        run: &member_batches::Run<'_>,
        open: &mut member_batches::OpenOn<'_, ExtractedEntryMeta>,
        _: crate::extraction_links::Links<'_>,
    ) -> Result<()> {
        let options = run.options;
        options.check_cancelled()?;
        if entry.is_split_before() || entry.is_split_after() {
            return Err(Error::InvalidHeader(
                "RAR 1.3 split entry requires multivolume extraction",
            ));
        }
        let meta = entry.metadata();
        if meta.is_directory {
            options.check_cancelled()?;
            open(&meta)?;
            return options.check_cancelled();
        }
        let mut budget = crate::output_limit::OutputBudget::new(options);
        budget.check(u64::from(entry.header.unp_size), &meta.name)?;
        options.check_cancelled()?;
        let writer = open(&meta)?;
        options.check_cancelled()?;
        let mut decoder = Decoder15::with_allowance(&run.allowance);
        decoder.read_control = budget.control.clone();
        budget.run_verified(&meta.name, writer, |mut writer| {
            self.decode_entry(entry, options.password, &mut decoder, false, &mut writer)
        })
    }

    fn member(entry: &Entry) -> crate::ArchiveMember {
        crate::rar13_member(entry)
    }
}

/// RAR 1.3's sliding window, which a compressed entry's decoder holds.
const DECODER_WINDOW: u64 = 0x10000;

/// Stored members need no dictionary. Delay model allocation until the first
/// compressed member, retaining the same allowance throughout a solid chain.
struct Decoder15 {
    read_control: crate::read_control::ReadControl,
    allowance: Allowance,
    state: Option<Reader15State>,
}
impl Decoder15 {
    fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            read_control: Default::default(),
            allowance: allowance.clone(),
            state: None,
        }
    }
    fn reset(&mut self) {
        self.state = None;
    }
    fn decode_member_from_reader(
        &mut self,
        input: &mut PackedReader<'_>,
        output_size: usize,
        solid: bool,
        input_cut: bool,
        out: &mut impl Write,
    ) -> crate::codec::Result<()> {
        self.read_control.check_codec()?;
        if self.state.is_none() {
            self.state = Some(Reader15State::with_allowance(&self.allowance)?);
        }
        let state = self.state.as_mut().expect("decoder initialized above");
        state.read_control = self.read_control.clone();
        state.input_cut = input_cut;
        state.decode_member_from_reader(input, output_size, solid, out)
    }
}
impl Decoder15 {
    fn new() -> Self {
        Self::with_allowance(&Allowance::default())
    }
}

impl Archive {
    pub fn parse(input: &[u8]) -> Result<Self> {
        Self::parse_with_options(input, crate::ArchiveReadOptions::default())
    }

    pub fn parse_with_options(
        input: &[u8],
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let data: Arc<[u8]> = Arc::from(input.to_vec().into_boxed_slice());
        Self::parse_shared(data, options)
    }

    pub fn parse_owned(input: Vec<u8>) -> Result<Self> {
        Self::parse_owned_with_options(input, crate::ArchiveReadOptions::default())
    }

    pub fn parse_owned_with_options(
        input: Vec<u8>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        Self::parse_shared(Arc::from(input.into_boxed_slice()), options)
    }

    pub fn parse_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::parse_path_with_options(path, crate::ArchiveReadOptions::default())
    }

    pub fn parse_path_with_options(
        path: impl AsRef<Path>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let scan_len = len.min(SFX_SCAN_LIMIT as u64) as usize;
        let mut scan = vec![0; scan_len];
        file.read_exact(&mut scan)?;
        options.check_cancelled()?;
        let sig = find_archive_start(&scan, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        if sig.family != ArchiveFamily::Rar13 {
            return Err(Error::UnsupportedSignature);
        }
        Self::parse_seekable(file, len, sig.offset, ArchiveSource::file(path), options)
    }

    pub fn parse_path_with_signature(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
    ) -> Result<Self> {
        Self::parse_path_with_signature_and_options(
            path,
            signature,
            crate::ArchiveReadOptions::default(),
        )
    }

    pub fn parse_path_with_signature_and_options(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        if signature.family != ArchiveFamily::Rar13 {
            return Err(Error::UnsupportedSignature);
        }
        let path = path.as_ref();
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Self::parse_seekable(
            file,
            len,
            signature.offset,
            ArchiveSource::file(path),
            options,
        )
    }

    fn parse_shared(input: Arc<[u8]>, options: crate::ArchiveReadOptions<'_>) -> Result<Self> {
        options.check_cancelled()?;
        let sig = find_archive_start(&input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        if sig.family != ArchiveFamily::Rar13 {
            return Err(Error::UnsupportedSignature);
        }
        Self::parse_seekable(
            std::io::Cursor::new(&input[..]),
            input.len() as u64,
            sig.offset,
            ArchiveSource::Memory(Arc::clone(&input)),
            options,
        )
    }

    pub(crate) fn parse_seekable(
        file: impl Read + std::io::Seek,
        file_len: u64,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let mut budget = crate::parse_budget::ParseBudget::new(options);
        let mut file = budget.control.reader(file);
        let remaining = file_len
            .checked_sub(sfx_offset as u64)
            .ok_or(Error::TooShort)?;
        if remaining < u64::from(MAIN_HEAD_SIZE) {
            return Err(Error::TooShort);
        }
        let main_prefix = read_exact_at(&mut file, sfx_offset, MAIN_HEAD_SIZE as usize)?;
        admit_header(&main_prefix, remaining, true, &mut budget, 0)?;
        let main_bytes = read_header(&mut file, sfx_offset, &main_prefix, 4, remaining)?;
        let main = MainHeader::parse(&main_bytes)?;
        let mut pos = main.head_size as usize;
        let mut entries = Vec::new();
        let mut truncation = None;

        while (sfx_offset + pos) as u64 + FILE_HEAD_BASE_SIZE as u64 <= file_len {
            let remaining = file_len - (sfx_offset + pos) as u64;
            let prefix = read_exact_at(&mut file, sfx_offset + pos, FILE_HEAD_BASE_SIZE)?;
            let parsed = admit_header(&prefix, remaining, false, &mut budget, pos)
                .and_then(|()| read_header(&mut file, sfx_offset + pos, &prefix, 10, remaining))
                .and_then(|bytes| FileHeader::parse(&bytes));
            let (header, name, extra, consumed) = match parsed {
                Err(Error::TooShort) if options.salvages() => {
                    let rest = read_header(&mut file, sfx_offset + pos, &prefix, 10, remaining)?;
                    truncation = Some(cut_member(&rest, sfx_offset + pos));
                    break;
                }
                parsed => parsed?,
            };
            let data_start = pos + consumed;
            let data_end =
                data_start
                    .checked_add(header.pack_size as usize)
                    .ok_or(Error::InvalidHeader(
                        "RAR 1.3 file data size overflows usize",
                    ))?;
            if (sfx_offset + data_end) as u64 > file_len {
                if options.salvages() {
                    let cut = TruncatedBlock::Member(name.clone());
                    truncation = Some(Truncation::new(sfx_offset + pos, cut, true));
                    let file_end = usize::try_from(file_len)
                        .map_err(|_| Error::InvalidHeader("RAR 1.3 file size overflows usize"))?;
                    let entry = Entry {
                        header,
                        name,
                        extra,
                        packed_range: sfx_offset + data_start..file_end,
                        cut_short: true,
                    };
                    if salvages_cut_member(&options, &entry) {
                        entries.push(entry);
                    }
                    break;
                }
                return Err(Error::TooShort);
            }
            entries.push(Entry {
                header,
                name,
                extra,
                packed_range: sfx_offset + data_start..sfx_offset + data_end,
                cut_short: false,
            });
            pos = data_end;
        }

        options.check_cancelled()?;
        Ok(Self {
            sfx_offset,
            main,
            entries,
            source,
            truncation,
        })
    }

    /// Where the file is cut short through a member, when it was parsed with
    /// a member error handler. See [`crate::Archive::truncation`].
    pub fn truncation(&self) -> Option<&Truncation> {
        self.truncation.as_ref()
    }

    fn copy_range_to(&self, range: Range<usize>, out: &mut impl Write) -> Result<()> {
        self.source.copy_range_to(range, out)
    }

    fn range_reader(&self, range: Range<usize>) -> Result<crate::source::RangeReader<'_>> {
        self.source.range_reader(range)
    }

    /// Streams extracted entries to caller-provided writers.
    pub fn extract_to<F>(&self, password: Option<&[u8]>, open: F) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        self.extract_to_with_options(
            crate::ArchiveReadOptions::with_optional_password(password),
            open,
        )
    }

    /// Extracts members with explicit output policy; default wrappers retain their behavior.
    pub fn extract_to_with_options<F>(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        mut open: F,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        self.extract_impl(options, &mut open, None, None)
            .map(|_| ())
    }

    pub(crate) fn extract_controlled(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        selector: &mut crate::extraction_control::Selector<'_>,
        on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
    ) -> Result<crate::ExtractionOutcome> {
        self.extract_impl(
            options,
            &mut |_| unreachable!("controlled selection supplies writer"),
            Some(selector),
            on_error,
        )
    }

    fn extract_impl(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
    ) -> Result<crate::ExtractionOutcome> {
        self.extract_with_allowance(
            options,
            open,
            selector,
            on_error,
            &options.reader_allowance(),
        )
    }

    fn extract_with_allowance(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        mut selector: Option<&mut crate::extraction_control::Selector<'_>>,
        mut on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
        allowance: &Allowance,
    ) -> Result<crate::ExtractionOutcome> {
        options.check_cancelled()?;
        let password = options.password;
        let mut budget = crate::output_limit::OutputBudget::new(options);
        let mut unpack15 = Decoder15::with_allowance(allowance);
        unpack15.read_control = budget.control.clone();
        let mut extracted_count = 0usize;
        let solid = self.main.is_solid();
        let _read_ahead = self
            .source
            .bound_file_read_ahead(selector.is_some() && !solid);
        for entry in &self.entries {
            let selected = crate::extraction_control::select(
                &mut selector,
                options,
                &mut budget,
                || crate::rar13_member(entry),
                solid,
            )?;
            let mut selected_writer = match selected {
                Some(crate::ExtractionDecision::Skip) => continue,
                Some(crate::ExtractionDecision::Stop) => {
                    return Ok(crate::ExtractionOutcome::Stopped)
                }
                Some(crate::ExtractionDecision::Extract(writer)) => Some(writer),
                None => None,
            };
            let result = (|| {
                options.check_cancelled()?;
                if entry.is_split_before() || entry.is_split_after() {
                    return Err(Error::InvalidHeader(
                        "RAR 1.3 split entry requires multivolume extraction",
                    ));
                }
                let meta = entry.metadata();
                if meta.is_directory {
                    options.check_cancelled()?;
                    let _ = match selected_writer.take() {
                        Some(writer) => writer,
                        None => open(&meta)?,
                    };
                    options.check_cancelled()?;
                    extracted_count += 1;
                    return Ok(());
                }
                budget.check(u64::from(entry.header.unp_size), &meta.name)?;
                options.check_cancelled()?;
                let writer = match selected_writer.take() {
                    Some(writer) => writer,
                    None => open(&meta)?,
                };
                options.check_cancelled()?;
                let solid = self.main.is_solid() && extracted_count != 0;
                budget.run_verified(&meta.name, writer, |mut writer| {
                    self.decode_entry(entry, password, &mut unpack15, solid, &mut writer)
                })?;
                extracted_count += 1;
                Ok(())
            })();
            match crate::extraction_control::finish_member(
                &mut on_error,
                options,
                || crate::rar13_member(entry),
                solid,
                result,
            )? {
                Some(crate::extraction_control::Resume::Fresh) => {
                    unpack15.reset();
                    unpack15.read_control = budget.control.clone();
                    extracted_count = 0;
                }
                Some(crate::extraction_control::Resume::Solid) => extracted_count += 1,
                None => {}
            }
        }
        options.check_cancelled()?;
        Ok(crate::ExtractionOutcome::Complete)
    }

    fn decode_entry(
        &self,
        entry: &Entry,
        password: Option<&[u8]>,
        decoder: &mut Decoder15,
        solid: bool,
        writer: &mut impl Write,
    ) -> Result<()> {
        let result = if entry.is_stored() && !entry.is_encrypted() {
            entry.write_stored_to(self, password, writer, &decoder.allowance)
        } else {
            entry.write_compressed_to(self, password, decoder, solid, writer)
        };
        entry
            .cut_short_result(result)
            .map_err(|error| entry.entry_error("extracting", error))
    }

    /// Decodes entries side by side unless they are a solid chain, publishing in archive order.
    /// RAR 1.3 has no links, so `links` never emits.
    pub(crate) fn extract_parallel(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        links: crate::extraction_links::Links<'_>,
    ) -> Result<()> {
        options.check_cancelled()?;
        if member_batches::decodes_in_one_session(self, &options) {
            return self.extract_impl(options, open, None, None).map(|_| ());
        }
        member_batches::extract_parallel(self, &self.entries, options, open, links, false, None)
    }

    /// [`Self::extract_parallel`] with each output written on its worker and settled in archive order.
    pub(crate) fn extract_settled(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut member_batches::OpenSend<'_, ExtractedEntryMeta>,
        settled: &mut member_batches::Settle<'_, ExtractedEntryMeta>,
    ) -> Result<()> {
        debug_assert_eq!(
            member_batches::Family::settles(self, &options),
            member_batches::Settles::Workers
        );
        options.check_cancelled()?;
        let settling = member_batches::Settling::new(open, settled);
        member_batches::extract_parallel(
            self,
            &self.entries,
            options,
            &mut |meta| settling.open_tracked(meta),
            crate::extraction_links::Links::Skip,
            false,
            Some(&settling),
        )
    }

    #[cfg(feature = "write")]
    pub(crate) fn rewrite_preservation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let exact_comment = |extra: &[u8], present: bool| {
            if present {
                read_u16(extra, 0).is_ok_and(|size| usize::from(size) + 2 == extra.len())
            } else {
                extra.is_empty()
            }
        };
        if self.main.flags & !(MHD_COMMENT | MHD_SOLID | MHD_PACK_COMMENT | MHD_ALWAYS_SET) != 0
            || (self.main.has_packed_comment() && !self.main.has_archive_comment())
            || !producer::replaceable_extra(&self.main.extra, self.main.has_archive_comment())
        {
            issues.push(
                "RAR1.3/1.4 main metadata, volumes or authenticity records are unsupported".into(),
            );
        }
        if self.entries.is_empty() {
            issues.push("empty legacy archive (source format cannot be inferred)".into());
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.header.unp_ver != DEFAULT_UNP_VER
                || entry.header.method > METHOD_BEST
                || entry.header.flags & !(LHD_PASSWORD | LHD_COMMENT | LHD_SOLID) != 0
                || (!self.main.is_solid() && entry.header.flags & LHD_SOLID != 0)
                || !exact_comment(&entry.extra, entry.has_file_comment())
                || (entry.is_directory()
                    && (entry.header.pack_size != 0 || entry.header.unp_size != 0))
            {
                issues.push(format!("RAR1.3/1.4 member {index}: unsupported version, flags, comments or directory payload"));
            }
        }
        if self.entries.last().map(|entry| entry.packed_range.end) != self.source.len().ok() {
            issues.push("RAR1.3/1.4 trailing bytes or incomplete archive".into());
        }
        issues
    }

    pub fn archive_comment(&self) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_options(crate::ArchiveReadOptions::new())
    }

    /// Decodes the archive comment under the same policy as [`crate::Archive::comment_with_options`].
    pub fn archive_comment_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let allowance = &options.reader_allowance();
        options.check_cancelled()?;
        let mut budget = crate::output_limit::OutputBudget::new(options);
        if !self.main.has_archive_comment() {
            return Ok(None);
        }

        let length = read_u16(&self.main.extra, 0)? as usize;
        if self.main.has_packed_comment() {
            if length < 2 {
                return Err(Error::InvalidHeader(
                    "RAR 1.3 packed archive comment is shorter than size field",
                ));
            }
            let unpacked_len = read_u16(&self.main.extra, 2)? as usize;
            let packed_len = length - 2;
            let packed_start = 4usize;
            let packed_end = packed_start
                .checked_add(packed_len)
                .ok_or(Error::InvalidHeader(
                    "RAR 1.3 archive comment size overflows",
                ))?;
            if packed_end > self.main.extra.len() {
                return Err(Error::TooShort);
            }

            budget.check(unpacked_len as u64, b"CMT")?;
            let mut packed = PackedReader::Encrypted(Rar13DecryptReader::new(
                LazyChain::bytes(&self.main.extra[packed_start..packed_end]),
                Rar13Cipher::new_comment(),
            ));
            let mut decoder = Decoder15::with_allowance(allowance);
            decoder.read_control = budget.control.clone();
            let mut data = Vec::new();
            budget.run(b"CMT", &mut data, |writer| {
                decoder.decode_member_from_reader(
                    &mut packed,
                    unpacked_len,
                    false,
                    false,
                    writer,
                )?;
                Ok(())
            })?;
            return Ok(Some(data));
        }

        let comment_start = 2usize;
        let comment_end = comment_start
            .checked_add(length)
            .ok_or(Error::InvalidHeader(
                "RAR 1.3 archive comment size overflows",
            ))?;
        if comment_end > self.main.extra.len() {
            return Err(Error::TooShort);
        }
        budget.check(length as u64, b"CMT")?;
        let mut data = Vec::new();
        budget.run(b"CMT", &mut data, |writer| {
            writer.write_all(&self.main.extra[comment_start..comment_end])?;
            Ok(())
        })?;
        Ok(Some(data))
    }

    pub fn authenticity_verification(&self) -> Result<Option<AuthenticityVerification>> {
        if !self.main.has_authenticity_verification() {
            return Ok(None);
        }
        let size = read_u16(&self.main.extra, 0)?;
        if size < RAR13_AV_PREFIX.len() as u16 {
            return Err(Error::InvalidHeader("RAR 1.3 AV payload is too short"));
        }
        let payload_end = 2usize
            .checked_add(size as usize)
            .ok_or(Error::InvalidHeader("RAR 1.3 AV payload size overflows"))?;
        if payload_end > self.main.extra.len() {
            return Err(Error::TooShort);
        }
        let prefix_bytes = self
            .main
            .extra
            .get(2..2 + RAR13_AV_PREFIX.len())
            .ok_or(Error::TooShort)?;
        let prefix: [u8; 6] = prefix_bytes
            .try_into()
            .expect("RAR 1.3 AV prefix slice has fixed length");
        if &prefix != RAR13_AV_PREFIX {
            return Err(Error::InvalidHeader("RAR 1.3 AV prefix mismatch"));
        }
        Ok(Some(AuthenticityVerification {
            size,
            prefix,
            cipher_body: self.main.extra[2 + RAR13_AV_PREFIX.len()..payload_end].to_vec(),
        }))
    }

    pub fn authenticity_verification_status(&self) -> Result<AuthenticityVerificationStatus> {
        Ok(if self.authenticity_verification()?.is_some() {
            AuthenticityVerificationStatus::StructurallyPresent
        } else {
            AuthenticityVerificationStatus::Absent
        })
    }
}

impl Entry {
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Returns the entry name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_encrypted(&self) -> bool {
        self.header.flags & LHD_PASSWORD != 0
    }

    /// An encrypted member with nothing in it: no data and the checksum of
    /// no data. Every key decrypts it to the same nothing, so without a
    /// password it still passes.
    fn is_empty_without_key(&self, password: Option<&[u8]>) -> bool {
        password.is_none()
            && self.is_encrypted()
            && self.header.unp_size == 0
            && self.header.file_crc == Rar13Checksum::new().finish()
    }

    pub fn is_split_before(&self) -> bool {
        self.header.flags & LHD_SPLIT_BEFORE != 0
    }

    pub fn is_split_after(&self) -> bool {
        self.header.flags & LHD_SPLIT_AFTER != 0
    }

    pub fn is_directory(&self) -> bool {
        self.header.file_attr & 0x10 != 0
    }

    pub fn has_file_comment(&self) -> bool {
        self.header.flags & LHD_COMMENT != 0
    }

    pub fn file_comment(&self) -> Result<Option<Vec<u8>>> {
        if !self.has_file_comment() {
            return Ok(None);
        }
        let length = read_u16(&self.extra, 0)? as usize;
        let comment_start = 2usize;
        let comment_end = comment_start
            .checked_add(length)
            .ok_or(Error::InvalidHeader("RAR 1.3 file comment size overflows"))?;
        if comment_end > self.extra.len() {
            return Err(Error::TooShort);
        }
        Ok(Some(self.extra[comment_start..comment_end].to_vec()))
    }

    pub fn is_stored(&self) -> bool {
        self.header.method == METHOD_STORE
    }

    pub fn packed_data<'a>(&self, archive: &'a Archive) -> Result<&'a [u8]> {
        match &archive.source {
            ArchiveSource::Memory(data) => {
                data.get(self.packed_range.clone()).ok_or(Error::TooShort)
            }
            ArchiveSource::File(_) | ArchiveSource::Reader(_) => Err(Error::InvalidHeader(
                "RAR 1.3 file-backed packed data requires owned read",
            )),
        }
    }

    pub fn write_packed_data(&self, archive: &Archive, out: &mut impl Write) -> Result<()> {
        archive.copy_range_to(self.packed_range.clone(), out)
    }

    pub fn verify_checksum(&self, data: &[u8]) -> Result<()> {
        let actual = file_checksum(data);
        if actual == self.header.file_crc {
            Ok(())
        } else {
            Err(Error::CrcMismatch {
                expected: self.header.file_crc,
                actual,
            })
        }
    }

    pub fn metadata(&self) -> ExtractedEntryMeta {
        ExtractedEntryMeta {
            name: self.name.clone(),
            file_time: self.header.file_time,
            file_attr: self.header.file_attr,
            is_directory: self.is_directory(),
        }
    }

    fn write_stored_to(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
        allowance: &Allowance,
    ) -> Result<()> {
        if self.is_empty_without_key(password) {
            return Ok(());
        }
        let source = LazyChain::single(archive.range_reader(self.packed_range.clone())?);
        let mut reader = if self.is_encrypted() {
            crate::crypto::require_encryption()?;
            let password = password.ok_or(Error::NeedPassword)?;
            PackedReader::Encrypted(Rar13DecryptReader::new(
                source,
                Rar13Cipher::for_password(password)?,
            ))
        } else {
            PackedReader::Plain(source)
        };
        let mut checksum = Rar13Checksum::new();
        crate::stored_copy::copy(
            &mut reader,
            u64::from(self.header.unp_size),
            false,
            &mut |chunk: &[u8]| checksum.update(chunk),
            out,
            allowance,
        )?;
        checksum.verify_stored_length(self.header.unp_size)?;
        let actual = checksum.finish();
        if actual == self.header.file_crc {
            Ok(())
        } else {
            Err(Error::CrcMismatch {
                expected: self.header.file_crc,
                actual,
            })
        }
    }

    fn write_compressed_to(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        unpack15: &mut Decoder15,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        if self.is_stored() || self.is_empty_without_key(password) {
            return self.write_stored_to(archive, password, out, &unpack15.allowance);
        }
        let mut checksum = Rar13Checksum::new();
        let mut checksum_writer = Rar13ChecksumWriter {
            inner: out,
            checksum: &mut checksum,
        };
        let mut packed = if self.is_encrypted() {
            crate::crypto::require_encryption()?;
            let password = password.ok_or(Error::NeedPassword)?;
            let source = LazyChain::single(archive.range_reader(self.packed_range.clone())?);
            PackedReader::Encrypted(Rar13DecryptReader::new(
                source,
                Rar13Cipher::for_password(password)?,
            ))
        } else {
            PackedReader::Plain(LazyChain::single(
                archive.range_reader(self.packed_range.clone())?,
            ))
        };
        unpack15.decode_member_from_reader(
            &mut packed,
            self.header.unp_size as usize,
            solid,
            self.cut_short,
            &mut checksum_writer,
        )?;
        let actual = checksum.finish();
        if actual == self.header.file_crc {
            Ok(())
        } else {
            Err(Error::CrcMismatch {
                expected: self.header.file_crc,
                actual,
            })
        }
    }

    pub fn write_to(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
    ) -> Result<()> {
        self.write_compressed_to(archive, password, &mut Decoder15::new(), false, out)
    }

    /// Under salvage, a member the file ends partway through fails as that,
    /// whatever else stopped it, once what decoded is delivered.
    fn cut_short_result(&self, result: Result<()>) -> Result<()> {
        match result {
            Err(error) if self.cut_short && error.kind() != crate::ErrorKind::Cancelled => {
                Err(Error::MemberCutShort {
                    packed: u64::from(self.header.pack_size),
                    present: self.packed_range.len() as u64,
                })
            }
            result => result,
        }
    }

    fn entry_error(&self, operation: &'static str, error: Error) -> Error {
        if matches!(
            error,
            Error::NeedPassword | Error::WrongPasswordOrCorruptData
        ) {
            return error;
        }
        if self.is_encrypted()
            && !matches!(
                error.kind(),
                crate::ErrorKind::ResourceLimit
                    | crate::ErrorKind::Cancelled
                    | crate::ErrorKind::Io
            )
            && matches!(
                error,
                Error::InvalidHeader(_)
                    | Error::Codec(_)
                    | Error::CrcMismatch { .. }
                    | Error::Crc32Mismatch { .. }
                    | Error::HashMismatch { .. }
            )
        {
            return Error::WrongPasswordOrCorruptData;
        }
        error.at_entry(self.name.clone(), operation)
    }
}

/// Streams a multivolume archive set to caller-provided writers.
pub fn extract_volumes_to<F>(volumes: &[Archive], password: Option<&[u8]>, open: F) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
{
    extract_volumes_to_with_options(
        volumes,
        crate::ArchiveReadOptions::with_optional_password(password),
        open,
    )
}

/// Extracts logical volume members with explicit output policy.
pub fn extract_volumes_to_with_options<F>(
    volumes: &[Archive],
    options: crate::ArchiveReadOptions<'_>,
    mut open: F,
) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
{
    let allowance = &options.reader_allowance();
    let mut volumes = volumes.iter().cloned().map(Ok);
    let mut feed = VolumeFeed::complete(&mut volumes, options);
    volumes::extract(&mut feed, options, &mut open, allowance)
}

/// RAR 1.3 has no links, so `_links` never emits.
pub(crate) fn extract_from_feed(
    feed: &mut VolumeFeed<'_, '_, Archive>,
    options: crate::ArchiveReadOptions<'_>,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    _links: crate::extraction_links::Links<'_>,
) -> Result<()> {
    volumes::extract(feed, options, open, &options.reader_allowance())
}

struct Rar13ChecksumWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    checksum: &'a mut Rar13Checksum,
}

impl<W: Write + ?Sized> Write for Rar13ChecksumWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.checksum.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(super) struct Rar13Checksum {
    value: u16,
    written: u64,
}

impl Rar13Checksum {
    pub(super) fn new() -> Self {
        Self {
            value: 0,
            written: 0,
        }
    }

    pub(super) fn update(&mut self, input: &[u8]) {
        self.written = self.written.saturating_add(input.len() as u64);
        for &byte in input {
            self.value = self.value.wrapping_add(byte as u16).rotate_left(1);
        }
    }

    fn verify_stored_length(&self, expected: u32) -> Result<()> {
        if self.written != u64::from(expected) {
            return Err(Error::InvalidHeader(
                "RAR 1.3 stored file has mismatched packed and unpacked sizes",
            ));
        }
        Ok(())
    }

    pub(super) fn finish(self) -> u16 {
        self.value
    }
}

enum PackedReader<'a> {
    Plain(LazyChain<'a>),
    Encrypted(Rar13DecryptReader<LazyChain<'a>>),
}
impl Read for PackedReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(reader) => reader.read(out),
            Self::Encrypted(reader) => reader.read(out),
        }
    }
}

pub fn file_checksum(input: &[u8]) -> u16 {
    let mut checksum = Rar13Checksum::new();
    checksum.update(input);
    checksum.finish()
}
