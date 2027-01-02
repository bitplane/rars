use crate::codec::rar13::Reader15State;
use crate::codec::rar20::Reader20State;
use crate::codec::workspace::{Allowance, Buffer};
use crate::crc32::{crc32, Crc32};
#[cfg(feature = "encryption")]
use crate::crypto::rar15::Rar15Cipher;
#[cfg(feature = "encryption")]
use crate::crypto::rar20::Rar20Cipher;
#[cfg(all(feature = "encryption", feature = "write"))]
use crate::crypto::rar30::Error as Rar30Error;
#[cfg(feature = "encryption")]
use crate::crypto::rar30::Rar30Cipher;
use crate::detect::{find_archive_start, ArchiveSignature, RAR15_SIGNATURE, SFX_SCAN_LIMIT};
use crate::error::{Error, Result};
use crate::io_util::{read_exact_at, read_u32, zeros_to_end};
use crate::key_cache::KeyCache;
use crate::member_batches::{self, Plan};
pub(crate) use crate::source::ArchiveSource;
use crate::truncation::{TruncatedBlock, Truncation};
use crate::version::ArchiveFamily;
#[cfg(feature = "write")]
use crate::ArchiveVersion;
use crate::VolumeRepairState;
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

pub use crate::filter::{FilterKind, FilterPolicy, FilterSpec};
#[cfg(feature = "write")]
pub use write::Rar29Method;
#[cfg(all(test, feature = "write"))]
pub(crate) use write::{
    write_compressed_archive, write_compressed_archive_with_comment, write_compressed_volumes,
    write_rar29_compressed_archive_with_filter_policy, write_stored_archive, write_stored_volumes,
    write_streaming_archive_to, write_volumes_to, StoredEntry, StreamingEntry,
};
#[cfg(feature = "write")]
pub(crate) use write::{FileEntry, WriterOptions};

mod extract;
#[cfg(feature = "write")]
mod producer;
#[cfg(all(test, feature = "write"))]
mod vm_work_tests;
#[cfg(feature = "write")]
mod write;
use crate::extraction_links::{
    check_legacy_size, divert_legacy_link, is_legacy_symlink, legacy_output, LinkMode, Links,
};
use crate::resync::{salvage_skips, salvage_stops, unreadable, Resync, SIZES_PAST_END};
#[cfg(feature = "write")]
pub use crate::streaming::{EntrySource, WriterResources};
use crate::volume_extract::LazyChain;
#[cfg(feature = "write")]
pub use crate::volume_sink::{CollectedVolumes, VolumeOutput, VolumeSink};
#[cfg(feature = "write")]
pub use crate::write_plan::MemberCoding;
pub use extract::extract_volumes_to;
use extract::{DecoderSession, DecryptingReader, PackedReader};
#[cfg(feature = "write")]
pub(crate) use write::{validate_dictionary_size, write_retained_volumes_to};
#[cfg(feature = "write")]
pub(crate) use write::{
    write_archive_with_retained_metadata, CopiedMember, RetainedFileEntry, RetainedMemberMetadata,
};

const MARK_HEAD: u8 = 0x72;
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const COMM_HEAD: u8 = 0x75;
const SUB_HEAD: u8 = 0x77;
const PROTECT_HEAD: u8 = 0x78;
const NEWSUB_HEAD: u8 = 0x7a;
const ENDARC_HEAD: u8 = 0x7b;
const EARC_NEXT_VOLUME: u16 = 0x0001;
const EARC_DATACRC: u16 = 0x0002;
const EARC_VOLNUMBER: u16 = 0x0008;

const UNIX_OWNER_SUBTYPE: [u8; 2] = [0x01, 0x01];

const LONG_BLOCK: u16 = 0x8000;
const MHD_VOLUME: u16 = 0x0001;
const MHD_COMMENT: u16 = 0x0002;
const MHD_LOCK: u16 = 0x0004;
const MHD_SOLID: u16 = 0x0008;
const MHD_NEWNUMBERING: u16 = 0x0010;
const MHD_PROTECT: u16 = 0x0040;
const MHD_PASSWORD: u16 = 0x0080;
const MHD_FIRSTVOLUME: u16 = 0x0100;
const MHD_ENCRYPTVER: u16 = 0x0200;

const FHD_SPLIT_BEFORE: u16 = 0x0001;
const FHD_SPLIT_AFTER: u16 = 0x0002;
const FHD_PASSWORD: u16 = 0x0004;
const FHD_COMMENT: u16 = 0x0008;
const FHD_SOLID: u16 = 0x0010;
const FHD_LARGE: u16 = 0x0100;
const FHD_UNICODE: u16 = 0x0200;
const FHD_SALT: u16 = 0x0400;
const FHD_EXTTIME: u16 = 0x1000;
const FHD_DIRECTORY_MASK: u16 = 0x00e0;

/// Bytes in a comment block before its data starts.
const COMMENT_HEADER_SIZE: usize = 13;
/// Bytes in a main header before a nested comment block starts.
const MAIN_HEADER_SIZE: usize = 13;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Archive {
    pub sfx_offset: usize,
    pub main: MainHeader,
    pub blocks: Vec<Block>,
    pub(super) source: ArchiveSource,
    // Shared with later volumes parsed in the same session, so keys outlive one call.
    pub(crate) key_cache: Arc<KeyCache>,
    truncation: Option<Truncation>,
    skipped: Vec<SkippedBlock>,
    damage: Vec<crate::HeaderDamage>,
}

/// An optional block the reader passed over because it is malformed: an old
/// authenticity (0x76), recovery (0x78) or signature (0x79) block that is too
/// short, or whose data does not fit its header. No member needs one, so the
/// walk goes on past it by its declared size, as unrar does.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedBlock {
    /// File offset of the block.
    pub offset: u64,
    /// The block's type byte.
    pub head_type: u8,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl std::fmt::Display for SkippedBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "skipped malformed block {:#04x} at offset {}: {}",
            self.head_type, self.offset, self.reason
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainHeader {
    pub head_crc: u16,
    pub flags: u16,
    pub head_size: u16,
    pub reserved1: u16,
    pub reserved2: u32,
    pub encrypt_version: Option<u8>,
}

impl MainHeader {
    pub fn has_archive_comment(&self) -> bool {
        self.flags & MHD_COMMENT != 0
    }

    pub fn is_volume(&self) -> bool {
        self.flags & MHD_VOLUME != 0
    }

    pub fn is_solid(&self) -> bool {
        self.flags & MHD_SOLID != 0
    }

    pub fn is_locked(&self) -> bool {
        self.flags & MHD_LOCK != 0
    }

    pub fn uses_new_numbering(&self) -> bool {
        self.flags & MHD_NEWNUMBERING != 0
    }

    pub fn has_recovery_record(&self) -> bool {
        self.flags & MHD_PROTECT != 0
    }

    pub fn has_encrypted_headers(&self) -> bool {
        self.flags & MHD_PASSWORD != 0
    }

    pub fn is_first_volume(&self) -> bool {
        self.flags & MHD_FIRSTVOLUME != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Block {
    File(FileHeader),
    Comment(CommentHeader),
    Protect(ProtectHeader),
    NewSub(NewSubHeader),
    End(EndHeader),
    Unknown(BlockHeader),
}

/// The block that ends an archive or one volume of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndHeader {
    pub block: BlockHeader,
    /// CRC32 of the volume's bytes before this block, when the writer recorded it.
    pub data_crc: Option<u32>,
    /// The volume's place in its set, from 0, when the writer recorded it (RAR 3.0 on).
    pub volume_number: Option<u16>,
}

impl EndHeader {
    pub fn has_next_volume(&self) -> bool {
        self.block.flags & EARC_NEXT_VOLUME != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockHeader {
    pub head_crc: u16,
    pub head_type: u8,
    pub flags: u16,
    pub head_size: u16,
    pub add_size: Option<u64>,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHeader {
    pub block: BlockHeader,
    pub pack_size: u64,
    pub unp_size: u64,
    pub host_os: u8,
    pub file_crc: u32,
    pub file_time: u32,
    pub unp_ver: u8,
    pub method: u8,
    pub name: Vec<u8>,
    /// Original Unicode wire name, including its legacy fallback when present.
    pub unicode_name: Option<Vec<u8>>,
    pub attr: u32,
    pub salt: Option<[u8; 8]>,
    pub file_comment: Vec<u8>,
    pub ext_time: Vec<u8>,
    pub packed_range: Range<usize>,
    /// Set by a salvaging parse on a member the file ends partway through.
    pub(crate) cut_short: bool,
    /// Set by a salvaging parse on a solid member after members of its
    /// stream were lost to header damage.
    pub(crate) history_lost: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NewSubHeader {
    pub file: FileHeader,
    pub kind: NewSubKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommentHeader {
    pub block: BlockHeader,
    pub unp_size: u16,
    pub unp_ver: u8,
    pub method: u8,
    pub comment_crc: u16,
    pub packed_range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtectHeader {
    pub block: BlockHeader,
    pub version: u8,
    pub rec_sectors: u16,
    pub total_blocks: u32,
    pub mark: [u8; 8],
    pub data_range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NewSubKind {
    ArchiveComment,
    RecoveryRecord,
    Unknown(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractedEntryMeta {
    pub name_is_unicode: bool,
    pub name: Vec<u8>,
    pub file_time: u32,
    /// Sub-second detail the DOS `file_time` cannot express, from the extended
    /// time field. See [`FileHeader::mtime_refinement`].
    pub mtime_refinement: Option<crate::TimeRefinement>,
    pub attr: u32,
    pub host_os: u8,
    pub is_directory: bool,
}

impl FileHeader {
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Returns the file name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_split_before(&self) -> bool {
        self.block.flags & FHD_SPLIT_BEFORE != 0
    }

    pub fn is_split_after(&self) -> bool {
        self.block.flags & FHD_SPLIT_AFTER != 0
    }

    /// Declared unpacked size, unless the header marks it unknown. A volume
    /// set written from stdin sets both size words to all ones on every
    /// fragment but the last, which carries the real size.
    pub fn known_unp_size(&self) -> Option<u64> {
        let unknown =
            self.is_split_after() && self.block.flags & FHD_LARGE != 0 && self.unp_size == u64::MAX;
        (!unknown).then_some(self.unp_size)
    }

    /// Whether the file ends before this member's packed data does, which
    /// only a salvaging parse keeps.
    pub(crate) fn is_cut_short(&self) -> bool {
        self.cut_short
    }

    pub fn is_encrypted(&self) -> bool {
        self.block.flags & FHD_PASSWORD != 0
    }

    /// An encrypted member with nothing in it: no data and the CRC of no
    /// data. RAR 1.5-4 keeps no password check, and every key decrypts this
    /// member to the same nothing, so without a password it still passes.
    pub(crate) fn is_empty_without_key(&self, password: Option<&[u8]>) -> bool {
        password.is_none() && self.is_encrypted() && self.unp_size == 0 && self.file_crc == 0
    }

    /// Whether [`Self::name`] came from a well-formed Unicode name field
    /// rather than the unspecified legacy bytes.
    pub fn name_is_unicode(&self) -> bool {
        self.unicode_name
            .as_deref()
            .is_some_and(unicode_field_decodes)
    }

    pub fn is_solid(&self) -> bool {
        self.block.flags & FHD_SOLID != 0
    }

    pub fn is_directory(&self) -> bool {
        self.block.flags & FHD_DIRECTORY_MASK == FHD_DIRECTORY_MASK
            || (self.unp_ver < 20 && self.attr & 0x10 != 0)
    }

    pub fn has_ext_time(&self) -> bool {
        self.block.flags & FHD_EXTTIME != 0
    }

    pub fn has_file_comment(&self) -> bool {
        self.block.flags & FHD_COMMENT != 0 && !self.file_comment.is_empty()
    }

    /// Decodes the comment block RAR 1.5 to 2.9 stored inside the file header.
    ///
    /// The block is a comment header followed by its data, both covered by the
    /// file header's size but not by its CRC.
    pub fn file_comment(&self) -> Result<Option<Vec<u8>>> {
        self.file_comment_with_options(crate::ArchiveReadOptions::new())
    }

    /// [`Self::file_comment`] under per-call output limits, workspace limit and cancellation.
    pub(crate) fn file_comment_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        options.check_cancelled()?;
        if !self.has_file_comment() {
            return Ok(None);
        }
        let block = parse_block_header(&self.file_comment, 0)?;
        if block.head_type != COMM_HEAD {
            return Err(Error::InvalidHeader(
                "RAR 1.5 file comment is not a comment block",
            ));
        }
        let head_size = block.head_size as usize;
        let header = parse_comment_header(&self.file_comment, block)?;
        // Block admission bounded head_size; comment admission requires >=13.
        let packed = &self.file_comment[COMMENT_HEADER_SIZE..head_size];
        let mut budget = crate::output_limit::OutputBudget::new(options);
        header
            .decode_with_allowance(packed, &mut budget, &options.reader_allowance())
            .map(Some)
    }

    pub fn is_stored(&self) -> bool {
        self.method == 0x30
    }

    pub fn packed_data(&self, archive: &Archive) -> Result<Vec<u8>> {
        archive.read_range(self.packed_range.clone())
    }

    pub fn write_packed_data(&self, archive: &Archive, out: &mut impl Write) -> Result<()> {
        archive.copy_range_to(self.packed_range.clone(), out)
    }

    fn packed_reader_with_allowance<'a>(
        &self,
        archive: &'a Archive,
        password: Option<&[u8]>,
        allowance: &Allowance,
    ) -> Result<PackedReader<'a>> {
        let mut range = self.packed_range.clone();
        if self.is_encrypted() && self.is_cut_short() {
            // Whole cipher blocks only.
            range.end -= range.len() % 16;
        }
        let reader = archive.range_reader(range.clone())?;
        if !self.is_encrypted() {
            return Ok(PackedReader::Plain(LazyChain::single(reader)));
        }
        crate::crypto::require_encryption()?;
        let Some(password) = password else {
            return Err(Error::NeedPassword);
        };
        if (self.unp_ver == 20 || self.unp_ver == 26 || self.unp_ver >= 29)
            && !range.len().is_multiple_of(16)
        {
            return Err(Error::InvalidHeader(
                "RAR encrypted payload is not block aligned",
            ));
        }
        Ok(PackedReader::Encrypted(
            crate::codec::workspace::Boxed::try_new(
                || {
                    DecryptingReader::with_allowance(
                        LazyChain::single(reader),
                        self.unp_ver,
                        password,
                        self.salt,
                        &archive.key_cache,
                        allowance,
                    )
                },
                allowance,
            )?,
        ))
    }

    pub fn verify_crc32(&self, data: &[u8]) -> Result<()> {
        let actual = crc32(data);
        if actual == self.file_crc {
            Ok(())
        } else {
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                expected: self.file_crc,
                actual,
            }))
        }
    }

    /// Decodes the modification time's extended-time detail, if the header
    /// carries any.
    ///
    /// A DOS timestamp counts in two-second steps and holds nothing smaller,
    /// so the extended field adds an odd-second flag and up to three bytes of
    /// 100-nanosecond ticks. Ignoring it costs up to a second of accuracy on
    /// every RAR 1.5-4.x archive that has one.
    ///
    /// The flags word splits into four nibbles, mtime first at bits 15-12,
    /// then ctime, atime and arctime. Within a nibble, `0x8` marks the
    /// timestamp present, `0x4` adds one second, and the low two bits count
    /// the sub-second bytes. Only mtime is decoded here, and it is the first
    /// entry, so nothing after it has to be walked. mtime alone reuses the
    /// header's DOS time rather than carrying its own copy.
    ///
    /// Sub-second bytes arrive high end first: each shifts into the top of a
    /// 24-bit accumulator while what is there shifts down. Fewer bytes mean a
    /// coarser tick, not a smaller number, so one byte resolves to 6.55 ms and
    /// three to the full 100 ns.
    pub fn mtime_refinement(&self) -> Option<crate::TimeRefinement> {
        const PRESENT: u8 = 0x8;
        const ADD_SECOND: u8 = 0x4;
        const TICK_NANOSECONDS: u32 = 100;

        let flag_bytes = self.ext_time.get(..2)?;
        let flags = u16::from_le_bytes([flag_bytes[0], flag_bytes[1]]);
        let rmode = ((flags >> 12) & 0xf) as u8;
        if rmode & PRESENT == 0 {
            return None;
        }
        let mut ticks = 0u32;
        for &byte in self.ext_time.get(2..2 + usize::from(rmode & 0x3))? {
            ticks = (u32::from(byte) << 16) | (ticks >> 8);
        }
        Some(crate::TimeRefinement {
            add_second: rmode & ADD_SECOND != 0,
            nanoseconds: ticks * TICK_NANOSECONDS,
        })
    }

    pub fn metadata(&self) -> ExtractedEntryMeta {
        ExtractedEntryMeta {
            name_is_unicode: self.name_is_unicode(),
            name: self.name.clone(),
            file_time: self.file_time,
            mtime_refinement: self.mtime_refinement(),
            attr: self.attr,
            host_os: self.host_os,
            is_directory: self.is_directory(),
        }
    }

    pub fn write_to(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
    ) -> Result<()> {
        if self.is_directory() {
            return Ok(());
        }
        if self.is_stored() {
            return self.write_stored_to(archive, password, out);
        }
        let mut session = DecoderSession::new_with_password(false, password);
        session.write_file_to(archive, self, out)
    }

    fn write_stored_with_allowance(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
        allowance: &Allowance,
    ) -> Result<()> {
        let result = self.write_whole_stored_with_allowance(archive, password, out, allowance);
        self.cut_short_result(result)
    }

    /// Under salvage, a member the file ends partway through fails as that,
    /// whatever else stopped it, once what decoded is delivered. So does a
    /// solid member whose earlier history was lost, even if it passed.
    pub(crate) fn cut_short_result(&self, result: Result<()>) -> Result<()> {
        let result = match result {
            Err(error) if !crate::header_damage::decoding_failure(&error) => Err(error),
            _ if self.history_lost => Err(Error::SolidHistoryLost),
            result => result,
        };
        match result {
            Err(error) if self.is_cut_short() && error.kind() != crate::ErrorKind::Cancelled => {
                Err(Error::MemberCutShort {
                    packed: self.pack_size,
                    present: self.packed_range.len() as u64,
                })
            }
            result => result,
        }
    }

    fn write_whole_stored_with_allowance(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
        allowance: &Allowance,
    ) -> Result<()> {
        if !self.is_encrypted() && self.pack_size != self.unp_size {
            return Err(Error::InvalidHeader(
                "RAR 1.5 stored file has mismatched packed and unpacked sizes",
            ));
        }
        if self.is_empty_without_key(password) {
            return Ok(());
        }
        let mut reader = self
            .packed_reader_with_allowance(archive, password, allowance)
            .map_err(|error| self.map_encrypted_payload_error(password, error))?;
        let expected_len = usize::try_from(self.unp_size)
            .map_err(|_| Error::InvalidHeader("RAR 1.5 unpacked size overflows usize"))?;
        let mut crc = Crc32::new();
        let copied = match &mut reader {
            PackedReader::Plain(chain) => crate::stored_copy::copy_crc32(
                chain,
                expected_len as u64,
                expected_len as u64,
                &mut crc,
                out,
                allowance,
            )?,
            PackedReader::Encrypted(_) => crate::stored_copy::copy(
                &mut reader.by_ref().take(expected_len as u64),
                expected_len as u64,
                false,
                &mut |chunk: &[u8]| crc.update(chunk),
                out,
                allowance,
            )?,
        };
        if copied != expected_len as u64 {
            return Err(self.map_encrypted_payload_error(
                password,
                Error::InvalidHeader("RAR 1.5 stored file ended before unpacked size"),
            ));
        }
        let actual = crc.finish();
        if actual == self.file_crc {
            Ok(())
        } else {
            Err(self.map_encrypted_payload_error(
                password,
                Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                    expected: self.file_crc,
                    actual,
                }),
            ))
        }
    }

    fn write_stored_to(
        &self,
        archive: &Archive,
        password: Option<&[u8]>,
        out: &mut impl Write,
    ) -> Result<()> {
        self.write_stored_with_allowance(
            archive,
            password,
            out,
            &crate::codec::workspace::Allowance::default(),
        )
    }

    fn map_encrypted_payload_error(&self, password: Option<&[u8]>, error: Error) -> Error {
        if !self.is_encrypted() || password.is_none() {
            return error;
        }
        if matches!(
            error.kind(),
            crate::ErrorKind::ResourceLimit | crate::ErrorKind::Cancelled | crate::ErrorKind::Io
        ) {
            return error;
        }
        match error {
            Error::FeatureDisabled { .. }
            | Error::NeedPassword
            | Error::WrongMemberPassword
            | Error::CorruptEncryptedData
            | Error::UnsupportedSignature
            | Error::UnsupportedVersion(_)
            | Error::UnsupportedFeature { .. }
            | Error::UnsupportedWriterOption { .. }
            | Error::CannotSkipSolidMember
            | Error::BrokenSolidChain
            | Error::LimitExceeded(_)
            | Error::UnrewritableEntry { .. }
            | Error::TooShort
            | Error::Io(_)
            | Error::AtArchiveOffset { .. }
            | Error::AtEntry { .. }
            | Error::InVolume { .. }
            | Error::MissingVolume
            | Error::SolidVolumesNotRead
            | Error::VolumeOutOfOrder
            | Error::MemberEndedEarly { .. }
            | Error::MemberRanPastDeclaredSize { .. }
            | Error::MemberCutShort { .. }
            | Error::SolidHistoryLost
            | Error::Cancelled
            | Error::InvalidArgument(_)
            | Error::WriterFailure(_)
            | Error::RepairFallbackFailed { .. }
            | Error::DamagedRecoveryVolumes { .. }
            | Error::EntryNotFound
            | Error::DuplicateEntry
            | Error::InputSymlink
            | Error::UnsafePath(_)
            | Error::SourceChanged(_) => error,
            Error::InvalidHeader(_)
            | Error::Codec(_)
            | Error::Rar3Recovery(_)
            | Error::Rar5Recovery(_)
            | Error::Rar20Crypto(_)
            | Error::Rar30Crypto(_)
            | Error::Rar50Crypto(_)
            | Error::ChecksumMismatch(_)
            // A wrong password decrypts to noise, which can decode as a filter
            // program definition well before any checksum is reached.
            | Error::Rar3VmProgramRefused
            | Error::WrongPasswordOrCorruptData => Error::WrongPasswordOrCorruptData,
        }
    }

    fn entry_error(&self, operation: &'static str, error: Error) -> Error {
        error.at_entry(self.name.clone(), operation)
    }

    fn crc_result(&self, actual: u32, password: Option<&[u8]>) -> Result<()> {
        if actual == self.file_crc {
            Ok(())
        } else {
            Err(self.map_encrypted_payload_error(
                password,
                Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                    expected: self.file_crc,
                    actual,
                }),
            ))
        }
    }
}

impl NewSubHeader {
    pub fn name_bytes(&self) -> &[u8] {
        self.file.name_bytes()
    }

    /// Returns the service-block name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        self.file.name_lossy()
    }
}

impl CommentHeader {
    #[cfg(feature = "write")]
    fn supports_rewrite(&self) -> bool {
        self.block.head_type == COMM_HEAD
            && self.block.flags == 0
            && self.block.add_size.is_none()
            && self.block.head_size >= COMMENT_HEADER_SIZE as u16
            && usize::from(self.unp_size) <= usize::from(u16::MAX) - COMMENT_HEADER_SIZE
            && (self.method == 0x30
                || ((0x31..=0x35).contains(&self.method) && matches!(self.unp_ver, 15 | 20 | 26)))
    }

    fn decode_with_allowance(
        &self,
        packed: &[u8],
        budget: &mut crate::output_limit::OutputBudget,
        allowance: &Allowance,
    ) -> Result<Vec<u8>> {
        let target = usize::from(self.unp_size);
        budget.check(target as u64, b"CMT")?;
        let control = budget.control.clone();
        let mut data = Vec::new();
        budget.run(b"CMT", &mut data, |writer| {
            if self.method == 0x30 {
                if packed.len() != target {
                    return Err(Error::InvalidHeader(
                        "RAR 1.5 stored comment has mismatched packed and unpacked sizes",
                    ));
                }
                writer.write_all(packed)?;
            } else if self.unp_ver == 15 {
                let mut decoder = crate::codec::workspace::Boxed::try_new(
                    || Reader15State::with_allowance(allowance),
                    allowance,
                )?;
                decoder.read_control = control;
                decoder.decode_member_to(packed, target, false, writer)?;
            } else if self.unp_ver == 20 || self.unp_ver == 26 {
                let mut decoder = crate::codec::workspace::Boxed::try_new(
                    || Ok::<_, crate::codec::Error>(Reader20State::with_allowance(allowance)),
                    allowance,
                )?;
                decoder.read_control = control;
                decoder.decode_member_to(packed, target, writer)?;
            } else {
                return Err(Error::UnsupportedFeature {
                    family: crate::ArchiveFamily::Rar15To40,
                    feature: "comment compression",
                    unpack_version: Some(self.unp_ver),
                    method: Some(self.method),
                });
            }
            Ok(())
        })?;
        let actual = (crc32(&data) & 0xffff) as u16;
        if actual == self.comment_crc {
            budget.control.check()?;
            Ok(data)
        } else {
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
                expected: self.comment_crc,
                actual,
            }))
        }
    }
}

impl Archive {
    /// A copy holding only the member at `index`, which a non-solid archive needs alone to decode,
    /// and the end block, which places the volume in its set.
    pub(crate) fn with_only_member(&self, index: usize) -> Self {
        let mut files = 0;
        let blocks = self
            .blocks
            .iter()
            .filter(|block| {
                let Block::File(_) = block else {
                    return matches!(block, Block::End(_));
                };
                files += 1;
                files - 1 == index
            })
            .cloned()
            .collect();
        Self {
            sfx_offset: self.sfx_offset,
            main: self.main.clone(),
            blocks,
            source: self.source.clone(),
            key_cache: Arc::clone(&self.key_cache),
            truncation: self.truncation.clone(),
            skipped: self.skipped.clone(),
            damage: self.damage.clone(),
        }
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse(input: &[u8]) -> Result<Self> {
        Self::parse_with_options(input, crate::ArchiveReadOptions::default())
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_owned(input: Vec<u8>) -> Result<Self> {
        Self::parse_owned_with_options(input, crate::ArchiveReadOptions::default())
    }

    pub fn parse_with_options(
        input: &[u8],
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let data: Arc<[u8]> = Arc::from(input.to_vec().into_boxed_slice());
        Self::parse_shared(data, options)
    }

    pub fn parse_owned_with_options(
        input: Vec<u8>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        Self::parse_shared(Arc::from(input.into_boxed_slice()), options)
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_with_password(input: &[u8], password: Option<&[u8]>) -> Result<Self> {
        Self::parse_with_options(
            input,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_owned_with_password(input: Vec<u8>, password: Option<&[u8]>) -> Result<Self> {
        Self::parse_owned_with_options(
            input,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::parse_path_with_options(path, crate::ArchiveReadOptions::default())
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_path_with_password(
        path: impl AsRef<Path>,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        Self::parse_path_with_options(
            path,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    pub fn parse_path_with_options(
        path: impl AsRef<Path>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        let path = path.as_ref();
        let (file, len, sig) = crate::open_archive_path(path, &options)?;
        if sig.family != ArchiveFamily::Rar15To40 {
            return Err(Error::UnsupportedSignature);
        }
        Self::parse_seekable(file, len, sig.offset, ArchiveSource::file(path), options)
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_path_with_signature_and_password(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        Self::parse_path_with_signature_cached(
            path,
            signature,
            crate::ArchiveReadOptions::with_optional_password(password),
            Arc::default(),
        )
    }

    #[deprecated(
        since = "0.13.3",
        note = "use rars::Archive, or this type's parse_with_options, parse_owned_with_options or parse_path_with_options; leaves the public API in 0.14.0"
    )]
    pub fn parse_path_with_signature(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_path_with_signature_cached(path, signature, options, Arc::default())
    }

    /// Reads only the main header of the archive at `signature` in `path`.
    /// An archive with encrypted headers keeps this one header in the clear,
    /// so its flags can be read without the password.
    pub fn read_main_header_path(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
    ) -> Result<MainHeader> {
        if signature.family != ArchiveFamily::Rar15To40 {
            return Err(Error::UnsupportedSignature);
        }
        let file = File::open(path.as_ref())?;
        let len = file.metadata()?.len();
        let mut file = std::io::BufReader::new(file);
        let mut budget =
            crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::default());
        let (block, bytes) = read_main_block(&mut file, len, signature.offset, &mut budget)?;
        parse_main_header(&bytes, &relative_block(&block))
    }

    pub(crate) fn parse_path_with_signature_cached(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        if signature.family != ArchiveFamily::Rar15To40 {
            return Err(Error::UnsupportedSignature);
        }
        let path = path.as_ref();
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Self::parse_seekable_cached(
            file,
            len,
            signature.offset,
            ArchiveSource::file(path),
            options,
            key_cache,
        )
    }

    pub(crate) fn parse_source(
        signature: ArchiveSignature,
        source: crate::parse_source::ParseSource<'_>,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        use crate::parse_source::ParseSource;
        match source {
            ParseSource::Borrowed(input) => {
                options.check_cancelled()?;
                Self::parse_memory(signature, Arc::from(input), options, key_cache)
            }
            ParseSource::Shared(input) => Self::parse_memory(signature, input, options, key_cache),
            ParseSource::Reader {
                cursor,
                len,
                source,
            } => Self::parse_seekable_cached(
                cursor,
                len as u64,
                signature.offset,
                source,
                options,
                key_cache,
            ),
            ParseSource::Path(path) => {
                Self::parse_path_with_signature_cached(path, signature, options, key_cache)
            }
        }
    }

    fn parse_shared(input: Arc<[u8]>, options: crate::ArchiveReadOptions<'_>) -> Result<Self> {
        options.check_cancelled()?;
        let sig = find_archive_start(&input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        if sig.family != ArchiveFamily::Rar15To40 {
            return Err(Error::UnsupportedSignature);
        }
        Self::parse_memory(sig, input, options, Arc::default())
    }

    fn parse_memory(
        signature: ArchiveSignature,
        input: Arc<[u8]>,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        Self::parse_seekable_cached(
            std::io::Cursor::new(&input[..]),
            input.len() as u64,
            signature.offset,
            ArchiveSource::Memory(Arc::clone(&input)),
            options,
            key_cache,
        )
    }

    pub(crate) fn parse_seekable(
        file: impl Read + std::io::Seek,
        file_len: u64,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_seekable_cached(file, file_len, sfx_offset, source, options, Arc::default())
    }

    pub(crate) fn parse_seekable_cached(
        file: impl Read + std::io::Seek,
        file_len: u64,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let password = options.password;
        let mut budget = crate::parse_budget::ParseBudget::new(options);
        let mut file = crate::io_util::ReadAhead::new(budget.control.reader(file));
        let (main_block, main_header) =
            read_main_block(&mut file, file_len, sfx_offset, &mut budget)?;
        // File lengths are u64, so even a complete header can cross usize on 32-bit hosts.
        let mut pos = checked_file_block_next(
            sfx_offset,
            &main_block,
            usize::from(main_block.head_size),
            file_len,
        )?;
        let main = parse_main_header(&main_header, &relative_block(&main_block))?;
        let mut blocks = Vec::new();
        if let Some(comment) =
            nested_main_comment(&main_header, &main_block, sfx_offset + main_block.offset)?
        {
            blocks.push(Block::Comment(comment));
        }
        let blocks_before_first_header = blocks.len();
        let mut truncation = None;
        let mut skipped = Vec::new();
        // The archive's length from its start, as a scan counts it.
        let archive_len = usize::try_from(file_len.saturating_sub(sfx_offset as u64))
            .unwrap_or(usize::MAX - sfx_offset);
        let mut salvage = Salvage::new(archive_len, main.is_solid());
        // Under salvage, the next header that checks out after damage at
        // `pos`, if there is one, and where the damage began.
        macro_rules! resume {
            ($pos:expr, $reason:expr) => {
                if options.salvage {
                    salvage.resume(
                        $pos,
                        $reason,
                        archive_len,
                        sfx_offset,
                        &mut blocks,
                        &budget,
                        &mut |at, len| read_exact_at(&mut file, sfx_offset + at, len),
                    )?
                } else {
                    None
                }
            };
        }

        while ((sfx_offset + pos) as u64) < file_len {
            let remaining = file_len - (sfx_offset + pos) as u64;
            // The sizes of a damaged header can lead into the zeros past other members.
            if salvage.resync.suspect.is_none()
                && zeros_to_end(&mut file, sfx_offset + pos, file_len)?
                && blocks.iter().any(|block| matches!(block, Block::File(_)))
            {
                if options.salvage {
                    // An end block may have been here.
                    let error = Error::InvalidHeader("RAR 1.5 block header is too short");
                    unreadable(&budget.control, sfx_offset + pos, &error);
                }
                break;
            }
            let (block, header, total) = if main.has_encrypted_headers() {
                crate::crypto::require_encryption()?;
                let password = password.ok_or(Error::NeedPassword)?;
                // Until one header has checked out, any error may be down to
                // a wrong password.
                let first = blocks.len() == blocks_before_first_header;
                let encrypted = match read_encrypted_header_at(
                    &mut file,
                    file_len,
                    sfx_offset,
                    pos,
                    password,
                    first,
                    &key_cache,
                    &mut budget,
                ) {
                    Err(Error::TooShort) if !first => {
                        let offset = sfx_offset + pos;
                        let rest = cut_encrypted_header(
                            &mut file, offset, remaining, password, &key_cache,
                        )?;
                        match cut_block_header(&rest, offset, options.salvages()) {
                            // A cut leaves the first cipher block whole, so a
                            // type that makes no sense there is damage.
                            Ok(cut) if rest.is_empty() || cut.block != TruncatedBlock::Unknown => {
                                truncation = Some(cut)
                            }
                            _ if options.salvage => {
                                unreadable(&budget.control, offset, &Error::TooShort)
                            }
                            _ => return Err(Error::TooShort),
                        }
                        break;
                    }
                    Err(error) if !first && salvage_stops(&options, &error) => {
                        unreadable(&budget.control, sfx_offset + pos, &error);
                        break;
                    }
                    encrypted => encrypted?,
                };
                (encrypted.block, encrypted.header, encrypted.total_size)
            } else {
                let block =
                    read_block_header_flagged_at(&mut file, file_len, sfx_offset, pos, &mut budget);
                let (block, damaged) = match block {
                    Err(Error::TooShort) => {
                        // A header cut short is under 64 KiB, as HEAD_SIZE is a u16.
                        let rest = read_exact_at(&mut file, sfx_offset + pos, remaining as usize)?;
                        let cut = cut_block_header(&rest, sfx_offset + pos, options.salvages());
                        if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                            pos = next;
                            continue;
                        }
                        match cut {
                            // A whole header whose sizes run past the file.
                            Err(error) if options.salvage => {
                                unreadable(&budget.control, sfx_offset + pos, &error);
                            }
                            cut => truncation = Some(cut?),
                        }
                        break;
                    }
                    Err(error) if salvage_stops(&options, &error) => {
                        let reason = crate::header_damage::record_reason(&error);
                        if let Some((next, _)) = resume!(pos, reason) {
                            pos = next;
                            continue;
                        }
                        unreadable(&budget.control, sfx_offset + pos, &error);
                        break;
                    }
                    block => block?,
                };
                let known = known_block_type(block.head_type);
                if let Some(reason) = salvage.resync.read_header(pos, damaged, known) {
                    if let Some((next, _)) = resume!(pos, reason) {
                        pos = next;
                        continue;
                    }
                }
                let total = block_total_size(&block)?;
                let header = read_exact_at(&mut file, sfx_offset + pos, block.head_size as usize)?;
                (block, header, total)
            };
            match block.head_type {
                FILE_HEAD | NEWSUB_HEAD => {
                    let mut file_header =
                        match parse_file_like_header(&header, relative_block(&block), 0) {
                            Err(error) if salvage_skips(&options, &error) => {
                                unreadable(&budget.control, sfx_offset + pos, &error);
                                salvage.lost |= block.head_type == FILE_HEAD;
                                match checked_file_block_next(sfx_offset, &block, total, file_len) {
                                    Ok(next) => {
                                        pos = next;
                                        continue;
                                    }
                                    Err(_) => {
                                        if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                                            pos = next;
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            }
                            file => file?,
                        };
                    let total = file_block_total_size(&block, total, file_header.pack_size)?;
                    let next = checked_file_block_next(sfx_offset, &block, total, file_len);
                    if block.head_type == NEWSUB_HEAD {
                        let next = match service_block_next(&block, next)? {
                            Some(next) => next,
                            None => {
                                if salvage.resync.suspect.is_some() {
                                    if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                                        pos = next;
                                        continue;
                                    }
                                }
                                let cut = TruncatedBlock::service(&file_header.name);
                                truncation =
                                    Some(Truncation::new(sfx_offset + block.offset, cut, true));
                                break;
                            }
                        };
                        file_header.block.offset = block.offset;
                        file_header.packed_range =
                            packed_range(sfx_offset, next, file_header.pack_size);
                        let kind = classify_new_sub(&file_header.name);
                        blocks.push(Block::NewSub(NewSubHeader {
                            file: file_header,
                            kind,
                        }));
                        pos = next;
                        continue;
                    }
                    file_header.block.offset = block.offset;
                    salvage.mark(&mut file_header);
                    let next = match next {
                        Err(Error::TooShort) if options.salvages() => {
                            let data_start = block.offset + total - file_header.pack_size as usize;
                            if salvage.resync.suspect.is_some() {
                                // A damaged header whose sizes run past the end:
                                // if a header follows, its member's data ends
                                // there.
                                let was_lost = salvage.lost;
                                if let Some((next, start)) = resume!(pos, SIZES_PAST_END) {
                                    if start == pos && next > data_start {
                                        salvage.lost = was_lost;
                                        file_header.packed_range =
                                            sfx_offset + data_start..sfx_offset + next;
                                        blocks.push(Block::File(file_header));
                                    }
                                    pos = next;
                                    continue;
                                }
                            }
                            let cut = TruncatedBlock::Member(file_header.name.clone());
                            if salvages_cut_member(&options, &file_header) {
                                file_header.cut_short = true;
                                file_header.packed_range =
                                    sfx_offset + data_start..file_len as usize;
                                blocks.push(Block::File(file_header));
                            }
                            truncation =
                                Some(Truncation::new(sfx_offset + block.offset, cut, true));
                            break;
                        }
                        next => next?,
                    };
                    file_header.packed_range =
                        packed_range(sfx_offset, next, file_header.pack_size);
                    blocks.push(Block::File(file_header));
                    pos = next;
                }
                COMM_HEAD => {
                    let next = checked_file_block_next(sfx_offset, &block, total, file_len);
                    let Some(next) = service_block_next(&block, next)? else {
                        if salvage.resync.suspect.is_some() {
                            if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                                pos = next;
                                continue;
                            }
                        }
                        let cut = TruncatedBlock::Comment;
                        truncation = Some(Truncation::new(sfx_offset + block.offset, cut, true));
                        break;
                    };
                    let mut comment = match parse_comment_header(&header, relative_block(&block)) {
                        Err(error) if salvage_skips(&options, &error) => {
                            unreadable(&budget.control, sfx_offset + pos, &error);
                            pos = next;
                            continue;
                        }
                        comment => comment?,
                    };
                    comment.block.offset = block.offset;
                    comment.packed_range =
                        sfx_offset + block.offset + 13..sfx_offset + block.offset + total;
                    blocks.push(Block::Comment(comment));
                    pos = next;
                }
                head_type => {
                    let next = checked_file_block_next(sfx_offset, &block, total, file_len);
                    let Some(next) = service_block_next(&block, next)? else {
                        if salvage.resync.suspect.is_some() {
                            if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                                pos = next;
                                continue;
                            }
                        }
                        let cut = match head_type {
                            PROTECT_HEAD => TruncatedBlock::RecoveryRecord,
                            ENDARC_HEAD => TruncatedBlock::End,
                            _ => TruncatedBlock::Unknown,
                        };
                        truncation = Some(Truncation::new(sfx_offset + block.offset, cut, true));
                        break;
                    };
                    match head_type {
                        PROTECT_HEAD => {
                            let offset = sfx_offset + block.offset;
                            let protect = protect_block(
                                &header,
                                block,
                                sfx_offset,
                                total,
                                offset,
                                &mut skipped,
                            );
                            blocks.push(protect?);
                        }
                        ENDARC_HEAD => {
                            blocks.push(Block::End(parse_end_header(&header, block)));
                            break;
                        }
                        _ => {
                            skipped
                                .extend(short_legacy_auth_block(&block, sfx_offset + block.offset));
                            blocks.push(Block::Unknown(block));
                        }
                    }
                    pos = next;
                }
            }
        }

        options.check_cancelled()?;
        let truncation = truncation.map(|cut| cut.after_walk(main.is_volume(), false));
        Ok(Self {
            sfx_offset,
            main,
            blocks,
            source,
            key_cache,
            truncation,
            skipped,
            damage: budget.control.take_damage(),
        })
    }

    /// The highest format requirement present in this container, not its creator release.
    #[cfg(feature = "write")]
    pub(crate) fn preservation_version(&self) -> ArchiveVersion {
        let comment = self
            .new_subs()
            .find(|sub| sub.kind == NewSubKind::ArchiveComment);
        let has_encrypted_headers = self.main.has_encrypted_headers();
        // Only Rar30/Rar40 take a comment password; Rar29 encrypts a comment only with the headers.
        if !has_encrypted_headers && comment.is_some_and(|sub| sub.file.is_encrypted()) {
            return ArchiveVersion::Rar30;
        }
        // Producer records declare their own minimum unpacker version.
        let producer_version = self
            .new_subs()
            .filter(|sub| sub.file.name == crate::producer::NAME)
            .map(|sub| sub.file.unp_ver)
            .max()
            .unwrap_or(15);
        // RAR 3.x and later give stored files unpacker 20 yet extended times,
        // which only the RAR 2.9 format keeps.
        let floor = if has_encrypted_headers
            || comment.is_some()
            || self.files().any(FileHeader::has_ext_time)
            || self.recovery_newsub().is_some()
        {
            29
        } else {
            15
        };
        match self
            .files()
            .map(|file| file.unp_ver)
            .max()
            .unwrap_or(15)
            .max(producer_version)
            .max(floor)
        {
            29.. => ArchiveVersion::Rar29,
            20..=28 => ArchiveVersion::Rar20,
            _ => ArchiveVersion::Rar15,
        }
    }

    #[cfg(feature = "write")]
    fn recovery_newsub(&self) -> Option<&NewSubHeader> {
        self.new_subs()
            .find(|sub| sub.kind == NewSubKind::RecoveryRecord)
    }

    /// The percentage a rewrite gives its fresh recovery record: the smallest
    /// that sizes this archive's record as RAR would, as the record keeps its
    /// sector counts but not the percentage. `None` without exactly one
    /// record, or with one whose sizes do not add up.
    #[cfg(feature = "write")]
    pub(crate) fn rewrite_recovery_percent(&self) -> Option<u64> {
        let mut protects = self.protect_records();
        let (protected, parity) = match (self.recovery_newsub(), protects.next()) {
            (Some(record), None) => {
                let protected = record.file.block.offset as u64;
                let tags = protected.div_ceil(512).checked_mul(2)?;
                let parity = record.file.unp_size.checked_sub(tags)?;
                if parity % 512 != 0 {
                    return None;
                }
                (protected, parity / 512)
            }
            (None, Some(protect)) if protects.next().is_none() => {
                (protect.block.offset as u64, u64::from(protect.rec_sectors))
            }
            _ => return None,
        };
        (parity != 0).then(|| write::recovery_percent_for(protected, parity))
    }

    /// Native metadata checks for the supported RAR 1.5–4.x rewrite subsets.
    #[cfg(feature = "write")]
    pub(crate) fn rewrite_preservation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if self.main.is_volume() {
            issues.push("legacy volume layout".into());
        }
        // A rewrite builds a fresh record, in the form its format takes; the
        // RAR 1.5 format has none.
        let kept_recovery = self.main.has_recovery_record()
            && self.preservation_version() != ArchiveVersion::Rar15
            && self.rewrite_recovery_percent().is_some();
        if self.main.has_recovery_record() && !kept_recovery {
            issues.push("legacy recovery records".into());
        }
        let protect_flag = if kept_recovery { MHD_PROTECT } else { 0 };
        let nested_comment_size = match self.blocks.first() {
            Some(Block::Comment(comment))
                if self.main.has_archive_comment()
                    && self.main.head_size > MAIN_HEADER_SIZE as u16
                    && comment.block.offset == RAR15_SIGNATURE.len() + MAIN_HEADER_SIZE =>
            {
                usize::from(comment.block.head_size)
            }
            _ => 0,
        };
        if self.main.flags & !(MHD_SOLID | MHD_PASSWORD | MHD_COMMENT | protect_flag) != 0
            || usize::from(self.main.head_size) != MAIN_HEADER_SIZE + nested_comment_size
            || self.main.reserved1 != 0
            || self.main.reserved2 != 0
        {
            issues.push("legacy main header settings, comments or extra metadata".into());
        }
        if self.files().next().is_none() {
            issues.push("empty legacy archive (source format cannot be inferred)".into());
        }
        let version = self.preservation_version();
        for (index, file) in self.files().enumerate() {
            let label = format!("legacy member {index} ({:?})", file.name_lossy());
            if !matches!(file.unp_ver, 15 | 20 | 26 | 29) {
                issues.push(format!("{label}: legacy source format requires unpacker {} (only 15, 20, 26 and 29 are supported for preservation)", file.unp_ver));
            }
            if (file.unp_ver < 29 && file.salt.is_some())
                || (file.unp_ver >= 29 && file.is_encrypted() != file.salt.is_some())
            {
                issues.push(format!(
                    "{label}: unsupported legacy encryption salt settings"
                ));
            }
            if file.has_ext_time()
                && crate::file_times::validate_legacy_extended_times(&file.ext_time).is_err()
            {
                issues.push(format!(
                    "{label}: legacy extended timestamps are incomplete or invalid"
                ));
            }
            if version == ArchiveVersion::Rar15 && file.host_os == 3 {
                issues.push(format!(
                    "{label}: RAR1.5 Unix metadata cannot be represented by the compatible writer"
                ));
            }
            if file.block.flags & FHD_COMMENT != 0 {
                if self.main.has_encrypted_headers() {
                    issues.push(format!("{label}: embedded legacy file comments with encrypted headers are incompatible with reference readers"));
                }
                let supported = parse_block_header(&file.file_comment, 0)
                    .and_then(|block| parse_comment_header(&file.file_comment, block))
                    .is_ok_and(|comment| {
                        comment.supports_rewrite()
                            && usize::from(comment.block.head_size) == file.file_comment.len()
                    });
                if !supported {
                    issues.push(format!(
                        "{label}: legacy file comments have unsupported or incomplete metadata"
                    ));
                }
            }
            // FHD_SOLID on a directory only says the run goes on past it, as
            // RAR itself writes it; a directory with data cannot be kept.
            if file.is_directory() && (file.pack_size != 0 || file.unp_size != 0) {
                issues.push(format!(
                    "{label}: unsupported legacy directory payload or compression"
                ));
            }
            if let Some(raw) = &file.unicode_name {
                if version == ArchiveVersion::Rar15
                    || validate_unicode_name(raw, &file.name).is_err()
                {
                    issues.push(format!(
                        "{label}: malformed or unsupported legacy Unicode name"
                    ));
                }
            }
            if !matches!(file.host_os, 0..=3) {
                issues.push(format!("{label}: legacy host metadata"));
            }
            if file.is_solid() && !self.main.is_solid() {
                issues.push(format!(
                    "{label}: solid dependency without archive solid flag"
                ));
            }
            // Only native times, salt and embedded comments are retained. Check
            // the declared length too: the reader tolerates unflagged extras.
            // RAR 3.0 onwards flags the high size fields on any member past 2 GiB.
            if file.block.flags
                & !(LONG_BLOCK
                    | FHD_LARGE
                    | FHD_SOLID
                    | FHD_DIRECTORY_MASK
                    | FHD_EXTTIME
                    | FHD_PASSWORD
                    | FHD_SALT
                    | FHD_COMMENT
                    | FHD_UNICODE)
                != 0
                || usize::from(file.block.head_size)
                    != 32
                        + file.unicode_name.as_ref().map_or(file.name.len(), Vec::len)
                        + file.ext_time.len()
                        + file.file_comment.len()
                        + if file.salt.is_some() { 8 } else { 0 }
                        + if file.block.flags & FHD_LARGE != 0 {
                            8
                        } else {
                            0
                        }
            {
                issues.push(format!("{label}: legacy file flags or extra metadata"));
            }
            if !(0x30..=0x35).contains(&file.method) || file.unp_size > u64::from(u32::MAX) {
                issues.push(format!("{label}: unsupported legacy method or size"));
            }
        }
        let mut archive_comments = 0;
        let mut seen_file = false;
        let mut producer_seen = false;
        let mut recovery_seen = false;
        for block in &self.blocks {
            match block {
                // Only the record's size is kept, so its form does not matter.
                Block::NewSub(sub) if sub.kind == NewSubKind::RecoveryRecord => {
                    if !kept_recovery || std::mem::replace(&mut recovery_seen, true) {
                        issues.push("legacy recovery or other service records".into());
                    }
                }
                Block::Protect(_) => {
                    if !kept_recovery || std::mem::replace(&mut recovery_seen, true) {
                        issues.push("legacy recovery or other service records".into());
                    }
                }
                Block::File(_) => seen_file = true,
                Block::End(_) => {}
                Block::Comment(comment) => {
                    archive_comments += 1;
                    if seen_file || !comment.supports_rewrite() {
                        issues.push(
                            "legacy archive comment location or metadata is unsupported".into(),
                        );
                    }
                }
                Block::NewSub(sub) if sub.file.name == crate::producer::NAME => {
                    if producer_seen
                        || seen_file
                        || !matches!(&sub.kind, NewSubKind::Unknown(name) if name == crate::producer::NAME)
                        || !producer::is_replaceable(&sub.file, self)
                    {
                        issues.push("unsupported legacy producer service".into());
                    }
                    producer_seen = true;
                }
                Block::NewSub(sub) if sub.kind == NewSubKind::ArchiveComment => {
                    archive_comments += 1;
                    let file = &sub.file;
                    if seen_file
                        || file.is_directory()
                        || file.is_encrypted() != file.salt.is_some()
                        || file.block.flags
                            & !(LONG_BLOCK | FHD_DIRECTORY_MASK | 0x4000 | FHD_PASSWORD | FHD_SALT)
                            != 0
                        || file.block.head_size != 35 + if file.salt.is_some() { 8 } else { 0 }
                        || file.unp_ver != 29
                        || !(0x30..=0x35).contains(&file.method)
                        || file.attr != 0
                        || !matches!(file.host_os, 0..=3)
                        || file.unp_size > u64::from(u32::MAX)
                    {
                        issues.push(
                            "legacy CMT service metadata or encryption is unsupported".into(),
                        );
                    }
                }
                _ => issues.push("legacy recovery or other service records".into()),
            }
        }
        if archive_comments > 1 {
            issues.push("duplicate legacy archive comments".into());
        }
        if self.main.has_archive_comment() && archive_comments == 0 {
            issues.push("missing or malformed legacy archive comment".into());
        }
        let complete_end = match self.blocks.last() {
            Some(Block::End(EndHeader { block: end, .. })) => {
                end.flags & !0x4000 == 0
                    && end.head_size == 7
                    && end.add_size.is_none()
                    && end
                        .offset
                        .checked_add(if self.main.has_encrypted_headers() {
                            // Eight-byte salt plus one AES block for this header.
                            24
                        } else {
                            7
                        })
                        .and_then(|end| end.checked_add(self.sfx_offset))
                        .is_some_and(|end| Some(end) == self.source.len().ok())
            }
            // Legacy archives may terminate immediately after the last file.
            Some(Block::File(file)) => Some(file.packed_range.end) == self.source.len().ok(),
            // RAR 2.x closes with its recovery record and no end block.
            Some(Block::Protect(protect)) => {
                kept_recovery && Some(protect.data_range.end) == self.source.len().ok()
            }
            _ => false,
        };
        if !complete_end {
            issues.push("legacy end header metadata or trailing bytes".into());
        }
        issues
    }

    fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>> {
        self.source.read_range(range)
    }

    fn copy_range_to(&self, range: Range<usize>, out: &mut impl Write) -> Result<()> {
        self.source.copy_range_to(range, out)
    }

    fn range_reader(&self, range: Range<usize>) -> Result<crate::source::RangeReader<'_>> {
        self.source.range_reader(range)
    }

    /// The volume number in this volume's end block, from 0, if the writer recorded one.
    pub fn end_volume_number(&self) -> Option<u16> {
        self.blocks.iter().find_map(|block| match block {
            Block::End(end) => end.volume_number,
            _ => None,
        })
    }

    /// The end block's next-volume flag, if there is an end block.
    pub(crate) fn end_has_next_volume(&self) -> Option<bool> {
        self.blocks.iter().find_map(|block| match block {
            Block::End(end) => Some(end.has_next_volume()),
            _ => None,
        })
    }

    /// Where the file ends early, when it is cut short after its last whole
    /// member, such as inside the recovery record or the end block. A file
    /// that stops at a block boundary isn't counted: RAR 1.5 to 2.x wrote no
    /// end block, and later versions can leave it out.
    pub fn truncation(&self) -> Option<&Truncation> {
        self.truncation.as_ref()
    }

    /// The header damage a salvaging parse read past, in file order.
    pub fn header_damage(&self) -> &[crate::HeaderDamage] {
        &self.damage
    }

    /// The malformed optional blocks the reader passed over, in file order.
    pub fn skipped_blocks(&self) -> &[SkippedBlock] {
        &self.skipped
    }

    pub fn files(&self) -> impl Iterator<Item = &FileHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::File(file) => Some(file),
            _ => None,
        })
    }

    pub fn new_subs(&self) -> impl Iterator<Item = &NewSubHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::NewSub(sub) => Some(sub),
            _ => None,
        })
    }

    pub fn protect_records(&self) -> impl Iterator<Item = &ProtectHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::Protect(protect) => Some(protect),
            _ => None,
        })
    }

    pub fn repair_protect_head(&self) -> Result<Vec<u8>> {
        Ok(self.repair_protect_head_with_report()?.data)
    }

    /// Repaired archive bytes plus whether any protected sector was rebuilt.
    pub fn repair_protect_head_with_report(&self) -> Result<crate::RecoveryRepairResult> {
        self.repair_protect_head_with_options(crate::ArchiveReadOptions::new())
    }

    /// Repairs protected sectors with cooperative cancellation; other read limits do not apply.
    pub fn repair_protect_head_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<crate::RecoveryRepairResult> {
        let mut data = Vec::new();
        let report = self.repair_protect_head_to_with_options(&mut data, options)?;
        Ok(crate::RecoveryRepairResult { data, report })
    }

    /// Streams the repaired archive to `writer`, reading the archive twice:
    /// once to find and rebuild damaged sectors, once to copy it with them in
    /// place. Only the recovery record and one sector per parity group are
    /// held. Every check is made before anything is written; a cancellation
    /// while copying can leave partial output.
    pub fn repair_protect_head_to_with_options(
        &self,
        writer: &mut dyn Write,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<crate::RecoveryRepairReport> {
        #[cfg(not(feature = "recovery"))]
        {
            let _ = (self, writer, options);
            Err(Error::FeatureDisabled {
                feature: "recovery",
            })
        }
        #[cfg(feature = "recovery")]
        {
            options.check_cancelled()?;
            let control = crate::read_control::ReadControl::for_options(&options);
            let record = if let Some(recovery) = self
                .new_subs()
                .find(|sub| sub.kind == NewSubKind::RecoveryRecord)
            {
                repair_newsub_recovery(self, recovery, &control)?
            } else {
                let protect = self.protect_records().next().ok_or(Error::InvalidHeader(
                    "RAR 2.x archive does not contain a PROTECT_HEAD recovery record",
                ))?;
                repair_protect_head(self, protect, &control)?
            };
            let next = self.after_record(&record, &control)?;
            let mut cursor = 0usize;
            for (offset, bytes) in &record.sectors {
                self.copy_source_range(cursor..*offset, writer, &control)?;
                control.finish(control.write_all(writer, bytes).map_err(Error::from))?;
                cursor = offset + bytes.len();
            }
            let displaced = next != record.range.end;
            if displaced {
                self.copy_source_range(cursor..record.range.start, writer, &control)?;
                control.finish(control.write_all(writer, &record.data).map_err(Error::from))?;
                cursor = next;
            }
            self.copy_source_range(cursor..self.source.len()?, writer, &control)?;
            control.check()?;
            let data_repaired = !record.sectors.is_empty();
            Ok(crate::RecoveryRepairReport {
                changed: data_repaired || displaced,
                data_repaired,
                recovery_record_rebuilt: displaced,
                ..Default::default()
            })
        }
    }

    /// Where the block after `record` starts, as bytes put into the record push it past the end.
    #[cfg(feature = "recovery")]
    fn after_record(
        &self,
        record: &RepairedRecord,
        control: &crate::read_control::ReadControl,
    ) -> Result<usize> {
        let end = record.range.end;
        let at = end - self.sfx_offset;
        let len = self.source.len()? - self.sfx_offset;
        // The checksum of an old authenticity block can't be relied on.
        let followed = self.blocks.iter().any(|block| {
            block_offset(block) == at
                && (self.truncation.is_none()
                    || !matches!(block, Block::Unknown(block) if !should_validate_header_crc(block.head_type)))
        });
        if at >= len || followed {
            return Ok(end);
        }
        let cut = self.truncation.as_ref().filter(|cut| !cut.members_complete);
        let is_cut_end = cut.is_some_and(|cut| cut.block == TruncatedBlock::End);
        let damaged = record.damaged;
        // What a cut left of an end block is no reason to refuse an intact record.
        let unread =
            (cut.is_some() && (damaged || !is_cut_end)) || (damaged && !self.damage.is_empty());
        let lost = || Error::InvalidHeader(crate::resync::RECORD_BOUNDS_LOST);
        if record.compressed {
            // It can't be written anew.
            return if damaged && unread {
                Err(lost())
            } else {
                Ok(end)
            };
        }
        let mut budget = crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new());
        budget.control = control.clone();
        let mut read = |at: usize, len: usize| {
            let start = self.sfx_offset + at;
            self.source.read_range(start..start + len)
        };
        if !self.main.has_encrypted_headers() {
            let found = crate::resync::scan(
                at + 1,
                len,
                &mut crate::resync::ResyncBudget::new(len),
                control,
                &mut read,
                &resync_probe,
                &mut |at, _| self.blocks_lead_to_the_end(at, len, &budget),
            )?;
            if let Some(next) = found {
                return Ok(self.sfx_offset + next);
            }
        }
        if !unread && !damaged {
            return Ok(end);
        }
        // RAR 2.x writes no end block, so the record can end the archive.
        let last = &record.data[record.data.len().saturating_sub(16)..];
        let start = len.saturating_sub(last.len());
        let ends_archive = read(start, len - start)? == last;
        // No block is shorter than seven bytes.
        if ends_archive || (unread && len - at < 7) {
            Ok(self.sfx_offset + len)
        } else if unread {
            Err(lost())
        } else {
            Ok(end)
        }
    }

    /// One header is not enough: parity can copy a sector, and so a stored archive's headers.
    #[cfg(feature = "recovery")]
    fn blocks_lead_to_the_end(
        &self,
        mut at: usize,
        len: usize,
        budget: &crate::parse_budget::ParseBudget,
    ) -> Result<bool> {
        let read = |at: usize, len: usize| {
            let start = self.sfx_offset + at;
            self.source.read_range(start..start + len)
        };
        // A few blocks at most follow a record. Crafted ones could go on for the whole archive.
        for _ in 0..8 {
            budget.control.check()?;
            if len - at < 7 {
                break;
            }
            let prefix = read(at, 7)?;
            let size = usize::from(u16::from_le_bytes([prefix[5], prefix[6]]));
            if size > len - at {
                return Ok(false);
            }
            let Some(next) = resync_block_end(at, &read(at, size)?, len, budget)? else {
                return Ok(false);
            };
            if prefix[2] == ENDARC_HEAD {
                return Ok(next == len);
            }
            at = next;
        }
        Ok(false)
    }

    #[cfg(feature = "recovery")]
    fn copy_source_range(
        &self,
        range: Range<usize>,
        writer: &mut dyn Write,
        control: &crate::read_control::ReadControl,
    ) -> Result<()> {
        for start in (range.start..range.end).step_by(SECTOR_READ) {
            control.check()?;
            let data = self
                .source
                .read_range(start..start.saturating_add(SECTOR_READ).min(range.end))?;
            control.finish(control.write_all(writer, &data).map_err(Error::from))?;
        }
        Ok(())
    }

    /// Streams extracted entries to caller-provided writers.
    ///
    /// Unix symbolic links are left out: `open` is never called for them.
    /// [`crate::ParsedFile::extract_with_links`] reports them.
    pub fn extract_to<F>(&self, options: crate::ArchiveReadOptions<'_>, mut open: F) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        member_batches::Sequential::sequential(
            self,
            options,
            &mut open,
            Links::Skip,
            None,
            None,
            None,
        )
        .map(|_| ())
    }

    /// Decodes independent members on workers, emitting them in archive order.
    /// Each batch buffers at most 16 MiB of decoded output; larger and split
    /// members stream on the calling thread between batches. Completed members
    /// can have been emitted when a later one fails. Solid archives and a
    /// configured total output ceiling select sequential extraction. Unix
    /// symbolic links are left out, as with [`Self::extract_to`].
    pub fn extract_to_parallel_buffered<F>(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        mut open: F,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        member_batches::parallel(self, options, &mut open, Links::Skip, false, None)
    }

    pub fn archive_comment(&self) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_password(None)
    }

    pub fn archive_comment_with_password(
        &self,
        password: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_options(crate::ArchiveReadOptions::with_optional_password(
            password,
        ))
    }

    /// Decodes the archive comment under the same policy as [`crate::ParsedFile::comment_with_options`].
    pub fn archive_comment_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let allowance = &options.reader_allowance();
        options.check_cancelled()?;
        let mut budget = crate::output_limit::OutputBudget::new(options);
        if let Some(comment) = self.blocks.iter().find_map(|block| match block {
            Block::Comment(comment) => Some(comment),
            _ => None,
        }) {
            budget.check(u64::from(comment.unp_size), b"CMT")?;
            let mut packed = Buffer::new(allowance);
            let mut reader = budget
                .control
                .reader(self.range_reader(comment.packed_range.clone())?);
            packed.read_to_end(&mut reader)?;
            return comment
                .decode_with_allowance(&packed, &mut budget, allowance)
                .map(Some);
        }

        let Some(comment) = self
            .new_subs()
            .find(|sub| sub.kind == NewSubKind::ArchiveComment)
        else {
            return Ok(None);
        };
        let file = &comment.file;
        budget.check(file.unp_size, b"CMT")?;
        let mut data = Vec::new();
        let mut session = DecoderSession::with_allowance(false, options.password, allowance);
        session.read_control = budget.control.clone();
        budget.run(b"CMT", &mut data, |mut writer| {
            if file.is_stored() {
                file.write_stored_with_allowance(self, options.password, &mut writer, allowance)
            } else {
                session.write_file_to(self, file, &mut writer)
            }
        })?;
        Ok(Some(data))
    }
}

impl Archive {
    /// Whether `password` opens the encrypted headers, which another may have
    /// opened when the archive was read.
    fn opens_headers(
        &self,
        password: &[u8],
        options: &crate::ArchiveReadOptions<'_>,
    ) -> Result<bool> {
        let end = self
            .source
            .len()?
            .min(self.sfx_offset + crate::password_check::HEADER_PREFIX_LEN);
        let prefix = self.source.read_range(self.sfx_offset..end)?;
        match first_encrypted_header_offset(&prefix)? {
            Some(offset) => {
                header_password_matches(&prefix, offset, password, &self.key_cache, *options)
            }
            None => Ok(false),
        }
    }
}

impl member_batches::Family for Archive {
    type File = FileHeader;
    type Meta = ExtractedEntryMeta;

    fn password_fits(&self, password: &[u8], options: &crate::ArchiveReadOptions<'_>) -> bool {
        // Headers that can't be checked leave the password unproven.
        self.main.has_encrypted_headers() && self.opens_headers(password, options).unwrap_or(false)
    }

    fn needs_one_session(&self, _: &crate::ArchiveReadOptions<'_>) -> bool {
        self.main.is_solid() || self.files().any(|file| file.is_solid())
    }

    fn plan(&self, file: &FileHeader, run: &member_batches::Run<'_>) -> Plan {
        member_batches::legacy_plan(
            file.is_split_before() || file.is_split_after(),
            file.is_directory(),
            file.unp_size,
            run,
        )
    }

    // Verification keeps no output, so it holds the packed input and at most
    // a 4 MiB window.
    fn hint(&self, file: &FileHeader, run: &member_batches::Run<'_>) -> u64 {
        member_batches::legacy_hint(
            file.is_directory(),
            file.is_stored(),
            file.unp_size,
            file.pack_size,
            run.verification || run.on_workers,
            4 * 1024 * 1024,
            if file.unp_ver == 15 { 65536 } else { 0 },
        )
    }

    fn is_link(&self, file: &FileHeader, run: &member_batches::Run<'_>) -> bool {
        run.links == LinkMode::Emit
            && is_legacy_symlink(
                u64::from(file.host_os),
                u64::from(file.attr),
                file.is_directory(),
            )
    }

    fn link(
        &self,
        file: &FileHeader,
        run: &member_batches::Run<'_>,
        open: &mut member_batches::OpenOn<'_, ExtractedEntryMeta>,
        links: Links<'_>,
    ) -> Result<()> {
        // The target is the member's data, decoded here before any later member opens.
        member_batches::inline(self, file, run.options, run, open, links)
    }

    fn meta(&self, file: &FileHeader) -> ExtractedEntryMeta {
        file.metadata()
    }

    fn unpacked_size(file: &FileHeader) -> u64 {
        file.unp_size
    }

    fn name(meta: &ExtractedEntryMeta) -> &[u8] {
        &meta.name
    }

    fn check(
        &self,
        file: &FileHeader,
        meta: &ExtractedEntryMeta,
        budget: &crate::output_limit::OutputBudget,
        links: LinkMode,
        _: &crate::ArchiveReadOptions<'_>,
    ) -> Result<()> {
        if meta.is_directory {
            return Ok(());
        }
        budget.check(file.unp_size, &file.name)?;
        check_legacy_size(meta, file.unp_size, links)
    }

    fn publish(
        &self,
        _: &FileHeader,
        decoded: ParallelExtractedEntry,
        run: &member_batches::Run<'_>,
        open: &mut member_batches::OpenOn<'_, ExtractedEntryMeta>,
        mut links: Links<'_>,
    ) -> Result<()> {
        member_batches::publish(
            decoded,
            open,
            &run.publication,
            &run.spares,
            |meta| &meta.name,
            |meta, data| divert_legacy_link(meta, data, &mut links, &run.publication),
        )
    }

    fn member(file: &FileHeader) -> crate::ArchiveMember {
        crate::rar15_40_member(file)
    }

    fn common(meta: &ExtractedEntryMeta) -> crate::ExtractedEntryMeta {
        crate::rar15_40_meta(meta)
    }
}

impl member_batches::Sequential for Archive {
    type Session<'o> = DecoderSession<'o>;

    fn solid(&self) -> bool {
        self.main.is_solid() || self.files().any(|file| file.is_solid())
    }

    fn files(&self) -> Vec<&FileHeader> {
        Archive::files(self).collect()
    }

    fn bound_read_ahead(&self, bound: bool) -> Option<crate::source::FileReadAheadLimit<'_>> {
        self.source.bound_file_read_ahead(bound)
    }

    fn session<'o>(
        &self,
        options: &crate::ArchiveReadOptions<'o>,
        allowance: &Allowance,
        control: &crate::read_control::ReadControl,
    ) -> DecoderSession<'o> {
        let mut session =
            DecoderSession::with_allowance(self.main.is_solid(), options.password, allowance);
        session.read_control = control.clone();
        session
    }

    fn passed_over(session: &mut DecoderSession<'_>) {
        session.passed_over();
    }

    fn is_split(file: &FileHeader) -> bool {
        file.is_split_before() || file.is_split_after()
    }

    fn split_error(&self) -> Error {
        Error::InvalidHeader("RAR 1.5 split entry requires multivolume extraction")
    }

    fn is_directory(meta: &ExtractedEntryMeta) -> bool {
        meta.is_directory
    }

    fn decode_into(
        &self,
        file: &FileHeader,
        session: &mut DecoderSession<'_>,
        mut writer: &mut dyn Write,
    ) -> Result<()> {
        let allowance = session.allowance().clone();
        let password = session.password();
        decode_member_into(self, file, password, session, &allowance, &mut writer)
    }

    // A legacy symbolic link's target is its payload, decoded to the link
    // callback through the session, keeping solid history whether or not
    // the link is made.
    fn link_member(
        &self,
        file: &FileHeader,
        options: crate::ArchiveReadOptions<'_>,
        budget: &mut crate::output_limit::OutputBudget,
        session: &mut DecoderSession<'_>,
        links: &mut Links<'_>,
        _: bool,
    ) -> Option<Result<()>> {
        let meta = file.metadata();
        if links.mode() == LinkMode::AsPayload
            || !crate::extraction_links::legacy_meta_is_link(&meta)
            || <Self as member_batches::Sequential>::is_split(file)
        {
            return None;
        }
        Some((|| {
            member_batches::Family::check(self, file, &meta, budget, links.mode(), &options)?;
            options.check_cancelled()?;
            let control = budget.control.clone();
            let allowance = session.allowance().clone();
            let password = session.password();
            legacy_output(
                &meta,
                &allowance,
                &control,
                links,
                || unreachable!("only a link extracted as its payload opens"),
                |writer| {
                    budget.run(&file.name, writer, |writer| {
                        decode_member_into(self, file, password, session, &allowance, writer)
                    })
                },
            )
        })())
    }
}

type ParallelExtractedEntry = member_batches::Decoded<ExtractedEntryMeta>;

/// Decodes one member's payload, stored or compressed, into `writer`.
fn decode_member_into(
    archive: &Archive,
    file: &FileHeader,
    password: Option<&[u8]>,
    session: &mut DecoderSession<'_>,
    allowance: &Allowance,
    writer: &mut impl Write,
) -> Result<()> {
    if file.is_stored() {
        file.write_stored_with_allowance(archive, password, writer, allowance)
    } else {
        session.write_file_to(archive, file, writer)
    }
    .map_err(|error| file.entry_error("extracting", error))
}

fn classify_new_sub(name: &[u8]) -> NewSubKind {
    match name {
        b"CMT" => NewSubKind::ArchiveComment,
        b"RR" => NewSubKind::RecoveryRecord,
        _ => NewSubKind::Unknown(name.to_vec()),
    }
}

fn parse_main_header(input: &[u8], block: &BlockHeader) -> Result<MainHeader> {
    if block.head_size < 13 {
        return Err(Error::InvalidHeader("RAR 1.5 main header is too short"));
    }
    let start = block.offset;
    let head_end = start + block.head_size as usize;
    // Both callers have already read and validated this entire block.
    let fixed = &input[start + 7..start + 13];

    let encrypt_version = if block.flags & MHD_ENCRYPTVER != 0 {
        Some(
            *input
                .get(start + 13..head_end)
                .and_then(|bytes| bytes.first())
                .ok_or(Error::TooShort)?,
        )
    } else {
        None
    };

    Ok(MainHeader {
        head_crc: block.head_crc,
        flags: block.flags,
        head_size: block.head_size,
        reserved1: u16::from_le_bytes([fixed[0], fixed[1]]),
        reserved2: u32::from_le_bytes([fixed[2], fixed[3], fixed[4], fixed[5]]),
        encrypt_version,
    })
}

fn parse_comment_header(input: &[u8], block: BlockHeader) -> Result<CommentHeader> {
    if block.head_size < 13 {
        return Err(Error::InvalidHeader("RAR 1.5 comment header is too short"));
    }
    let start = block.offset;
    // Callers admitted the complete block before its fixed fields are decoded.
    let fixed = &input[start + 7..start + 13];
    Ok(CommentHeader {
        block,
        unp_size: u16::from_le_bytes([fixed[0], fixed[1]]),
        unp_ver: fixed[2],
        method: fixed[3],
        comment_crc: u16::from_le_bytes([fixed[4], fixed[5]]),
        packed_range: 0..0,
    })
}

/// Finds where a comment block starting at `start` ends, or `None` when the
/// bytes there are not one that fits inside `head_end`.
///
/// Old readers skipped what they could not make sense of here rather than
/// rejecting the file, and a comment is never worth losing a member over.
fn comment_block_end(input: &[u8], start: usize, head_end: usize) -> Option<usize> {
    if start + COMMENT_HEADER_SIZE > head_end {
        return None;
    }
    // Callers supply a complete u16-sized header and an in-header position.
    let head_size = u16::from_le_bytes([input[start + 5], input[start + 6]]) as usize;
    let end = start + head_size;
    (input[start + 2] == COMM_HEAD && head_size >= COMMENT_HEADER_SIZE && end <= head_end)
        .then_some(end)
}

/// Reads the archive comment RAR 1.5 to 2.9 could nest inside the main header.
///
/// The main header's size covers the comment block, so the block loop steps
/// straight over it and this is the only place it can be seen. `main` locates
/// the main header inside the archive, `main_header` holds its bytes on their
/// own, and `source_offset` is where those bytes sit in the file.
fn nested_main_comment(
    main_header: &[u8],
    main: &BlockHeader,
    source_offset: usize,
) -> Result<Option<CommentHeader>> {
    if main.flags & MHD_COMMENT == 0 {
        return Ok(None);
    }
    let head_size = main.head_size as usize;
    let Some(end) = comment_block_end(main_header, MAIN_HEADER_SIZE, head_size) else {
        return Ok(None);
    };
    let block = parse_block_header(main_header, MAIN_HEADER_SIZE)?;
    let mut comment = parse_comment_header(main_header, block)?;
    comment.block.offset = main.offset + MAIN_HEADER_SIZE;
    comment.packed_range =
        source_offset + MAIN_HEADER_SIZE + COMMENT_HEADER_SIZE..source_offset + end;
    Ok(Some(comment))
}

/// The data CRC comes first, then the volume number, both inside the header.
fn parse_end_header(header: &[u8], block: BlockHeader) -> EndHeader {
    let size = block.head_size as usize;
    let field = |at: usize, len: usize| header.get(at..at + len).filter(|_| at + len <= size);
    let mut at = 7 + if block.add_size.is_some() { 4 } else { 0 };
    let data_crc = (block.flags & EARC_DATACRC != 0)
        .then(|| field(at, 4))
        .flatten()
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    if block.flags & EARC_DATACRC != 0 {
        at += 4;
    }
    let volume_number = (block.flags & EARC_VOLNUMBER != 0)
        .then(|| field(at, 2))
        .flatten()
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
    EndHeader {
        block,
        data_crc,
        volume_number,
    }
}

fn parse_protect_header(
    input: &[u8],
    block: &BlockHeader,
    archive_offset: usize,
    total_size: usize,
) -> Result<ProtectHeader> {
    if block.head_size != 26 {
        return Err(Error::InvalidHeader(
            "RAR 2.x recovery header size is invalid",
        ));
    }
    let add_size = block.add_size.ok_or(Error::InvalidHeader(
        "RAR 2.x recovery header is missing data size",
    ))?;
    // The parser admitted the complete 26-byte block before dispatching here.
    let fixed = &input[..26];
    let rec_sectors = u16::from_le_bytes([fixed[12], fixed[13]]);
    let total_blocks = u32::from_le_bytes([fixed[14], fixed[15], fixed[16], fixed[17]]);
    // These wire fields are u32 and u16; their maximum sum fits in u64.
    let expected_add_size = u64::from(total_blocks) * 2 + u64::from(rec_sectors) * 512;
    if add_size != expected_add_size {
        return Err(Error::InvalidHeader(
            "RAR 2.x recovery data size does not match header",
        ));
    }
    let mark: [u8; 8] = fixed[18..26].try_into().expect("RAR protect mark size");
    // Both parser callers admitted this entire block's absolute next offset.
    let data_start = archive_offset + block.offset + usize::from(block.head_size);
    let data_end = archive_offset + block.offset + total_size;
    Ok(ProtectHeader {
        block: block.clone(),
        version: fixed[11],
        rec_sectors,
        total_blocks,
        mark,
        data_range: data_start..data_end,
    })
}

/// Bytes read from the archive at a time while repairing: whole sectors.
#[cfg(feature = "recovery")]
const SECTOR_READ: usize = 128 * 512;

/// Byte offsets and bytes of the sectors that were damaged, in order.
#[cfg(feature = "recovery")]
type RepairedSectors = Vec<(usize, Vec<u8>)>;

#[cfg(feature = "recovery")]
struct RepairedRecord {
    sectors: RepairedSectors,
    range: Range<usize>,
    /// Unpacked, and as it has to be rather than as the archive has it.
    data: Vec<u8>,
    damaged: bool,
    compressed: bool,
}

/// Repairs the sectors of a RAR 2.x PROTECT_HEAD record.
#[cfg(feature = "recovery")]
fn repair_protect_head(
    archive: &Archive,
    protect: &ProtectHeader,
    control: &crate::read_control::ReadControl,
) -> Result<RepairedRecord> {
    control.check()?;
    if protect.rec_sectors == 0 {
        return Err(Error::InvalidHeader(
            "RAR 2.x recovery record has no parity sectors",
        ));
    }
    if protect.mark != *b"Protect!" {
        return Err(Error::InvalidHeader("RAR 2.x recovery mark is invalid"));
    }
    let protected_start = archive.sfx_offset;
    // A u32 count fits the supported 32/64-bit host address sizes.
    let declared_blocks = protect.total_blocks as usize;
    let protected_len = declared_blocks
        .checked_mul(512)
        .ok_or(Error::InvalidHeader(
            "RAR 2.x protected sector size overflows",
        ))?;
    let protected_end = protected_start
        .checked_add(protected_len)
        .ok_or(Error::InvalidHeader(
            "RAR 2.x protected sector range overflows",
        ))?;
    if protected_end > archive.source.len()? {
        return Err(Error::InvalidHeader(
            "RAR 2.x protected sector range is invalid",
        ));
    }
    let recovery_data = archive.source.read_range(protect.data_range.clone())?;
    // The successful 512-byte sector calculation also bounds two-byte tags.
    let tag_len = declared_blocks * 2;
    // A u16 sector count needs at most 33553920 parity bytes on either host.
    let parity_len = usize::from(protect.rec_sectors) * 512;
    if recovery_data.len() != tag_len + parity_len {
        return Err(Error::InvalidHeader(
            "RAR 2.x recovery data size is invalid",
        ));
    }
    // RAR 2.50 and 2.90 count a last short sector, which runs into the
    // PROTECT_HEAD block, zero-padded at the block, as the RAR 3 record does.
    let (sectors, data) = SectorParity {
        start: protected_start,
        len: protected_len.min(protect.block.offset),
        tags: &recovery_data[..tag_len],
        parity: &recovery_data[tag_len..],
        slots: usize::from(protect.rec_sectors),
        too_much_damage: "RAR 2.x recovery damage exceeds parity sector count",
        shared_group: "RAR 2.x recovery cannot repair multiple sectors in the same parity group",
    }
    .repair(archive, control)?;
    Ok(RepairedRecord {
        sectors,
        damaged: data != recovery_data,
        range: protect.data_range.clone(),
        data,
        compressed: false,
    })
}

/// Repairs the sectors of a RAR 3.x NEWSUB recovery record.
#[cfg(feature = "recovery")]
fn repair_newsub_recovery(
    archive: &Archive,
    recovery: &NewSubHeader,
    control: &crate::read_control::ReadControl,
) -> Result<RepairedRecord> {
    control.check()?;
    let recovery_data = newsub_recovery_data(archive, recovery, control)?;
    let expected_unpacked = usize::try_from(recovery.file.unp_size)
        .map_err(|_| Error::InvalidHeader("RAR 3.x recovery unpacked size overflows usize"))?;
    if recovery_data.len() != expected_unpacked {
        return Err(Error::InvalidHeader(
            "RAR 3.x recovery data size does not match unpacked size",
        ));
    }
    let protected_start = archive.sfx_offset;
    let protected_end = archive
        .sfx_offset
        .checked_add(recovery.file.block.offset)
        .ok_or(Error::InvalidHeader(
            "RAR 3.x recovery protected range overflows",
        ))?;
    if protected_end > archive.source.len()? {
        return Err(Error::InvalidHeader(
            "RAR 3.x recovery protected range is invalid",
        ));
    }
    let protected_len = protected_end - protected_start;
    let protected_sectors = protected_len.div_ceil(512);
    if protected_sectors == 0 {
        return Err(Error::InvalidHeader(
            "RAR 3.x recovery record has no protected sectors",
        ));
    }
    // Sector count is ceil(an already-admitted physical extent / 512).
    let tag_len = protected_sectors * 2;
    if recovery_data.len() <= tag_len || !(recovery_data.len() - tag_len).is_multiple_of(512) {
        return Err(Error::InvalidHeader(
            "RAR 3.x recovery data size is invalid",
        ));
    }
    let (sectors, data) = SectorParity {
        start: protected_start,
        len: protected_len,
        tags: &recovery_data[..tag_len],
        parity: &recovery_data[tag_len..],
        slots: (recovery_data.len() - tag_len) / 512,
        too_much_damage: "RAR 3.x recovery damage exceeds parity sector count",
        shared_group: "RAR 3.x recovery cannot repair multiple sectors in the same parity group",
    }
    .repair(archive, control)?;
    Ok(RepairedRecord {
        sectors,
        damaged: data != recovery_data,
        range: recovery.file.packed_range.clone(),
        data,
        compressed: !recovery.file.is_stored(),
    })
}

/// XOR parity over 512-byte sectors, as RAR 2.x and 3.x recovery records keep
/// it: sector `i` belongs to parity group `i % slots`, whose parity sector is
/// the XOR of its members, and each sector has a two-byte CRC tag. A last
/// sector shorter than 512 bytes reads zero-padded.
#[cfg(feature = "recovery")]
struct SectorParity<'a> {
    start: usize,
    len: usize,
    tags: &'a [u8],
    parity: &'a [u8],
    slots: usize,
    too_much_damage: &'static str,
    shared_group: &'static str,
}

#[cfg(feature = "recovery")]
impl SectorParity<'_> {
    /// Finds damaged sectors and rebuilds them in one pass over the archive.
    ///
    /// Every sector is XORed into its group as it is read, so a damaged one is
    /// its parity XOR its group XOR itself, without a second walk of the
    /// group. Only those running XORs, the size of the parity itself, and
    /// one damaged sector per group are held. Errors are those, and in the
    /// order, of checking every sector first: too much damage, then two
    /// damaged sectors in one group, then a rebuilt sector failing its tag.
    /// The record the repaired sectors have is returned too.
    fn repair(
        &self,
        archive: &Archive,
        control: &crate::read_control::ReadControl,
    ) -> Result<(RepairedSectors, Vec<u8>)> {
        let mut groups = vec![0u8; self.slots * 512];
        let mut damaged: Vec<(usize, [u8; 512])> = Vec::new();
        let mut shared = false;
        let mut used = vec![false; self.slots];
        let mut index = 0usize;
        for block in (0..self.len).step_by(SECTOR_READ) {
            control.check()?;
            let end = (block + SECTOR_READ).min(self.len);
            let bytes = archive
                .source
                .read_range(self.start + block..self.start + end)?;
            for chunk in bytes.chunks(512) {
                control.check()?;
                let mut sector = [0u8; 512];
                sector[..chunk.len()].copy_from_slice(chunk);
                let actual = (!crc32(&sector) & 0xffff) as u16;
                let expected = u16::from_le_bytes([self.tags[index * 2], self.tags[index * 2 + 1]]);
                let slot = index % self.slots;
                if actual != expected {
                    if damaged.len() == self.slots {
                        return Err(Error::InvalidHeader(self.too_much_damage));
                    }
                    shared |= std::mem::replace(&mut used[slot], true);
                    damaged.push((index, sector));
                }
                for (group, byte) in groups[slot * 512..slot * 512 + 512].iter_mut().zip(sector) {
                    *group ^= byte;
                }
                index += 1;
            }
        }
        if shared {
            return Err(Error::InvalidHeader(self.shared_group));
        }
        let mut repaired = Vec::with_capacity(damaged.len());
        for (index, own) in damaged {
            control.check()?;
            let slot = index % self.slots;
            let mut sector = [0u8; 512];
            for (byte, ((parity, group), own)) in sector.iter_mut().zip(
                self.parity[slot * 512..slot * 512 + 512]
                    .iter()
                    .zip(&groups[slot * 512..slot * 512 + 512])
                    .zip(own),
            ) {
                *byte = parity ^ group ^ own;
            }
            let actual = (!crc32(&sector) & 0xffff) as u16;
            let expected =
                u16::from_le_bytes(self.tags[index * 2..index * 2 + 2].try_into().unwrap());
            if actual != expected {
                return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
                    expected,
                    actual,
                }));
            }
            let offset = index * 512;
            let write_len = 512.min(self.len - offset);
            repaired.push((self.start + offset, sector[..write_len].to_vec()));
        }
        // A group with a repaired sector adds up to the parity that repaired it.
        for (slot, _) in used.iter().enumerate().filter(|(_, used)| **used) {
            let range = slot * 512..slot * 512 + 512;
            groups[range.clone()].copy_from_slice(&self.parity[range]);
        }
        Ok((repaired, [self.tags, &groups].concat()))
    }
}

#[cfg(feature = "recovery")]
fn newsub_recovery_data(
    archive: &Archive,
    recovery: &NewSubHeader,
    control: &crate::read_control::ReadControl,
) -> Result<Vec<u8>> {
    if recovery.file.is_encrypted() {
        return Err(Error::unsupported(
            crate::ArchiveFamily::Rar15To40,
            "encrypted NEWSUB recovery record",
        ));
    }
    if recovery.file.method == 0x30 {
        if recovery.file.pack_size != recovery.file.unp_size {
            return Err(Error::InvalidHeader(
                "RAR 3.x recovery record packed size does not match unpacked size",
            ));
        }
        return recovery.file.packed_data(archive);
    }
    let mut session = DecoderSession::new(false);
    session.read_control = control.clone();
    control.finish(session.decode_file_data(archive, &recovery.file))
}

/// Rebuilds missing and damaged volumes of a RAR 3.x or 4.x set from its
/// recovery volumes, and hands every volume of the set to `write` in order.
///
/// A volume given is damaged when it cannot be read as one, or does not match
/// the CRC its end block may carry. A recovery volume no missing or damaged
/// volume needs checks the rest: one alone shows that something is wrong, two
/// also find the damaged volume. A volume that is not damaged is handed on as
/// it was given.
///
/// Fails before the first write when more volumes are missing or damaged than
/// can be rebuilt, or when the volumes do not match the recovery volumes and
/// it is not clear which is wrong. A rebuilt volume with encrypted headers
/// keeps the zeros that pad it to the length of a recovery volume.
///
/// [`crate::VolumeRepair`] reads the recovery volumes too, and says what was
/// done about each volume.
pub fn repair_rev3_volumes_to<F>(
    data_volumes: &[Option<&[u8]>],
    recovery_count: usize,
    recovery_volumes: &[(usize, &[u8])],
    mut write: F,
) -> Result<()>
where
    F: FnMut(usize, &[u8]) -> Result<()>,
{
    repair_rev3_volumes_with_states_to(
        data_volumes,
        recovery_count,
        recovery_volumes,
        |index, _, bytes| write(index, bytes),
    )
}

pub(crate) fn repair_rev3_volumes_with_states_to<F>(
    data_volumes: &[Option<&[u8]>],
    recovery_count: usize,
    recovery_volumes: &[(usize, &[u8])],
    mut write: F,
) -> Result<()>
where
    F: FnMut(usize, VolumeRepairState, &[u8]) -> Result<()>,
{
    #[cfg(not(feature = "recovery"))]
    {
        let _ = (data_volumes, recovery_volumes, recovery_count, &mut write);
        Err(Error::FeatureDisabled {
            feature: "recovery",
        })
    }
    #[cfg(feature = "recovery")]
    {
        use crate::recovery::rar3::{self, Error as Rev3Error, SpareCheck};

        let mut volumes = data_volumes.to_vec();
        let mut recovery = recovery_volumes.to_vec();
        let mut states = vec![VolumeRepairState::Rebuilt; volumes.len()];
        for (volume, state) in volumes.iter_mut().zip(&mut states) {
            match volume.map(|bytes| check_rev3_volume(bytes).0) {
                Some(VolumeCheck::Intact) => *state = VolumeRepairState::Intact,
                Some(VolumeCheck::Unchecked) => *state = VolumeRepairState::Unchecked,
                Some(VolumeCheck::Damaged) => *volume = None,
                None => {}
            }
        }

        let spares = rar3::check_against_spares(&volumes, recovery_count, &recovery)?;
        match spares {
            SpareCheck::NoSpare | SpareCheck::Agrees => {}
            // Every volume is known to be good, so it is a recovery volume that is not.
            _ if states
                .iter()
                .all(|&state| state == VolumeRepairState::Intact) => {}
            SpareCheck::Damaged(position) if position >= volumes.len() => {
                recovery.retain(|&(index, _)| index != position - volumes.len());
            }
            SpareCheck::Damaged(index) if states[index] == VolumeRepairState::Unchecked => {
                volumes[index] = None;
                states[index] = VolumeRepairState::Rebuilt;
            }
            _ => return Err(Rev3Error::VolumesDisagree.into()),
        }
        if spares != SpareCheck::NoSpare {
            for state in &mut states {
                if *state == VolumeRepairState::Unchecked {
                    *state = VolumeRepairState::Intact;
                }
            }
        }

        let mut rebuilt = rar3::rebuild_missing_volumes(&volumes, recovery_count, &recovery)?;
        for bytes in &mut rebuilt {
            let (check, end) = check_rev3_volume(bytes);
            if check == VolumeCheck::Damaged {
                return Err(Rev3Error::VolumesDisagree.into());
            }
            bytes.truncate(end);
        }

        let mut rebuilt = rebuilt.iter();
        for (index, (volume, state)) in volumes.iter().zip(states).enumerate() {
            let bytes = volume.or_else(|| rebuilt.next().map(Vec::as_slice));
            write(
                index,
                state,
                bytes.expect("one rebuilt for each missing volume"),
            )?;
        }
        Ok(())
    }
}

/// The trailer of a new-style recovery volume: data volumes less one, recovery
/// volumes less one, the volume's index, and a CRC of all before it.
const REV3_TRAILER_LEN: usize = 7;

/// A RAR 3.x or 4.x recovery volume (`.rev` file).
#[derive(Debug)]
pub(crate) struct Rev3Volume {
    /// Its place among the recovery volumes, from 0.
    pub(crate) index: usize,
    pub(crate) recovery_count: usize,
    pub(crate) data_count: usize,
    /// The parity, as long as the file: a trailer is replaced with zeros.
    pub(crate) payload: Vec<u8>,
}

impl Rev3Volume {
    /// Whether `bytes` end in a new-style trailer whose CRC matches.
    pub(crate) fn has_trailer(bytes: &[u8]) -> bool {
        let Some((body, crc)) = bytes.split_last_chunk::<4>() else {
            return false;
        };
        bytes.len() >= REV3_TRAILER_LEN && crc32(body) == u32::from_le_bytes(*crc)
    }

    /// Reads the volume's place from its trailer, or without one from an
    /// old-style name such as `set_4_2_1.rev`: four data volumes, two recovery
    /// volumes, the first of them.
    pub(crate) fn parse(name: Option<&Path>, mut bytes: Vec<u8>) -> Result<Self> {
        if Self::has_trailer(&bytes) {
            let start = bytes.len() - REV3_TRAILER_LEN;
            let trailer = &mut bytes[start..];
            let [data, recovery, index] = [trailer[0], trailer[1], trailer[2]].map(usize::from);
            trailer.fill(0);
            return Ok(Self {
                index,
                recovery_count: recovery + 1,
                data_count: data + 1,
                payload: bytes,
            });
        }
        let (data_count, recovery_count, number) =
            name.and_then(old_style_rev_numbers)
                .ok_or(Error::InvalidHeader(
                    "recovery volume has no RAR 5 signature, valid RAR 3 trailer or old-style name",
                ))?;
        Ok(Self {
            index: number - 1,
            recovery_count,
            data_count,
            payload: bytes,
        })
    }
}

/// The three numbers that end an old-style `.rev` name, each from 1 to 255.
/// A new-style name ends in one, so the date in `set_24_12_22.part1.rev` does
/// not make a damaged one look like an old-style volume.
fn old_style_rev_numbers(name: &Path) -> Option<(usize, usize, usize)> {
    let stem = crate::filename::native_bytes(name.file_stem()?).ok()?;
    let mut fields = stem.rsplitn(3, |&byte| byte == b'_');
    let mut number = |digits_end: bool| {
        let field = fields.next()?;
        // The first number can follow a name straight on, as in `set.part4_2_1`.
        let start = field.iter().rposition(|byte| !byte.is_ascii_digit());
        let digits = match start {
            Some(_) if !digits_end => return None,
            Some(start) => &field[start + 1..],
            None => field,
        };
        let number = std::str::from_utf8(digits).ok()?.parse::<u8>().ok()?;
        (number != 0).then_some(usize::from(number))
    };
    let (index, recovery, data) = (number(false)?, number(false)?, number(true)?);
    Some((data, recovery, index))
}

#[cfg(feature = "recovery")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VolumeCheck {
    Intact,
    Unchecked,
    Damaged,
}

/// Checks one volume on its own, and finds where it ends: zeros may follow,
/// as they do in one rebuilt to the length of a recovery volume.
#[cfg(feature = "recovery")]
fn check_rev3_volume(bytes: &[u8]) -> (VolumeCheck, usize) {
    let options = crate::ArchiveReadOptions::default();
    let archive = match Archive::parse_with_options(bytes, options) {
        Ok(archive) => archive,
        Err(error) => {
            let check = match error.kind() {
                crate::ErrorKind::InvalidArchive
                | crate::ErrorKind::ChecksumMismatch
                | crate::ErrorKind::UnsupportedFormat => VolumeCheck::Damaged,
                // It may be good, but this cannot read it: encrypted headers, mostly.
                _ => VolumeCheck::Unchecked,
            };
            return (check, bytes.len());
        }
    };
    if archive.truncation.is_some() {
        return (VolumeCheck::Damaged, bytes.len());
    }
    let Some(end) = archive.blocks.iter().find_map(|block| match block {
        Block::End(end) => Some(end),
        _ => None,
    }) else {
        // Only salvage reports zeros where an end block may have been.
        let salvaged = Archive::parse_with_options(bytes, options.with_salvage(true));
        let check = match salvaged {
            Ok(archive) if archive.damage.is_empty() => VolumeCheck::Unchecked,
            _ => VolumeCheck::Damaged,
        };
        return (check, bytes.len());
    };
    // Successful parsing admitted this end block and its full physical extent.
    let start = archive.sfx_offset + end.block.offset;
    let past = start + (u64::from(end.block.head_size) + end.block.add_size.unwrap_or(0)) as usize;
    let padded = bytes[past..].iter().all(|&byte| byte == 0);
    let check = match end.data_crc {
        // An SFX module counts, though block offsets start after it.
        Some(expected) if crc32(&bytes[..start]) != expected => VolumeCheck::Damaged,
        Some(_) if padded => VolumeCheck::Intact,
        _ => VolumeCheck::Unchecked,
    };
    (check, if padded { past } else { bytes.len() })
}

struct EncryptedHeader {
    block: BlockHeader,
    header: Vec<u8>,
    total_size: usize,
}

#[cfg(all(feature = "encryption", feature = "write"))]
fn map_rar30_crypto_error(error: Rar30Error) -> Error {
    Error::from(error)
}

/// None when the headers are not encrypted; `input` starts at the signature.
pub(crate) fn first_encrypted_header_offset(input: &[u8]) -> Result<Option<usize>> {
    let marker_size = RAR15_SIGNATURE.len();
    let main_block = parse_block_header(input, marker_size)?;
    if main_block.head_type != MAIN_HEAD {
        return Err(Error::InvalidHeader("RAR 1.5 main header is missing"));
    }
    let end = marker_size + main_block.head_size as usize;
    let main = parse_main_header(input.get(..end).ok_or(Error::TooShort)?, &main_block)?;
    Ok(main.has_encrypted_headers().then_some(end))
}

/// The members whose headers `input` holds, whether it holds their data or not; it starts at the
/// signature of an archive with plaintext headers.
pub(crate) fn leading_files(
    input: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Vec<FileHeader>> {
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    let mut files = Vec::new();
    let mut pos = RAR15_SIGNATURE.len();
    while pos < input.len() {
        let block = match parse_block_header(input, pos) {
            Err(Error::TooShort) => break,
            block => block?,
        };
        budget.admit(block.head_size as usize, pos)?;
        let mut total = block_total_size(&block)?;
        match block.head_type {
            FILE_HEAD => {
                let header = &input[pos..pos + block.head_size as usize];
                let file = parse_file_like_header(header, relative_block(&block), 0)?;
                total = file_block_total_size(&block, total, file.pack_size)?;
                files.push(file);
            }
            ENDARC_HEAD => break,
            _ => {}
        }
        pos = pos.saturating_add(total);
    }
    Ok(files)
}

/// The same first-header test that makes opening raise a wrong password.
pub(crate) fn header_password_matches(
    input: &[u8],
    offset: usize,
    password: &[u8],
    key_cache: &KeyCache,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<bool> {
    let mut budget = crate::parse_budget::ParseBudget::for_key_trial(options);
    match read_encrypted_header_at(
        &mut std::io::Cursor::new(input),
        input.len() as u64,
        0,
        offset,
        password,
        true,
        key_cache,
        &mut budget,
    ) {
        Ok(_) => Ok(true),
        Err(Error::WrongPasswordOrCorruptData) => Ok(false),
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
fn read_encrypted_header_at(
    file: &mut (impl Read + std::io::Seek),
    file_len: u64,
    archive_offset: usize,
    offset: usize,
    password: &[u8],
    first: bool,
    key_cache: &KeyCache,
    budget: &mut crate::parse_budget::ParseBudget,
) -> Result<EncryptedHeader> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (
            file,
            file_len,
            archive_offset,
            offset,
            password,
            first,
            key_cache,
            budget,
        );
        Err(Error::FeatureDisabled {
            feature: "encryption",
        })
    }
    #[cfg(feature = "encryption")]
    {
        let absolute = archive_offset
            .checked_add(offset)
            .ok_or(Error::InvalidHeader("RAR 1.5 block offset overflows usize"))?;
        let remaining = file_len
            .checked_sub(absolute as u64)
            .ok_or(Error::TooShort)?;
        if remaining < 24 {
            return Err(Error::TooShort);
        }
        let prefix = read_exact_at(file, absolute, 24)?;
        let salt = read_header_salt(&prefix, 0)?;
        budget.check_count(offset)?;
        let mut cipher = key_cache.rar30(password, Some(salt))?;
        let mut first_block = [0u8; 16];
        first_block.copy_from_slice(&prefix[8..24]);
        cipher.decrypt_block(&mut first_block);
        let head_size = u16::from_le_bytes([first_block[5], first_block[6]]) as usize;
        if head_size < 7 {
            return Err(first_header_error(
                first,
                Error::InvalidHeader("RAR 1.5 block header is too short"),
            ));
        }
        // A u16 wire length rounds to at most 65536, including on 32-bit hosts.
        let encrypted_header_size = head_size.next_multiple_of(16);
        let encrypted_start = absolute
            .checked_add(8)
            .ok_or(Error::InvalidHeader("RAR 1.5 block offset overflows usize"))?;
        if encrypted_header_size as u64 > remaining - 8 {
            return Err(first_header_error(first, Error::TooShort));
        }
        budget.admit(head_size, offset)?;
        let encrypted_rest_start = encrypted_start
            .checked_add(16)
            .ok_or(Error::InvalidHeader("RAR 1.5 block offset overflows usize"))?;
        let encrypted_rest = read_exact_at(file, encrypted_rest_start, encrypted_header_size - 16)?;
        let mut header = Vec::with_capacity(encrypted_header_size);
        header.extend_from_slice(&first_block);
        header.extend_from_slice(&encrypted_rest);
        // The rounded header minus its first block is a whole number of AES blocks.
        cipher
            .decrypt_in_place(&mut header[16..])
            .expect("rounded header rest is whole blocks");
        header.truncate(head_size);

        let mut block =
            parse_decrypted_header(&header).map_err(|e| first_header_error(first, e))?;
        block.offset = offset;
        // Parsed add_size is a widened wire u32 and fits both supported widths.
        let payload_size = block.add_size.unwrap_or(0) as usize;
        let total_size = 8usize
            .checked_add(encrypted_header_size)
            .and_then(|size| size.checked_add(payload_size))
            .ok_or(Error::InvalidHeader("RAR 1.5 block size overflows usize"))?;
        Ok(EncryptedHeader {
            block,
            header,
            total_size,
        })
    }
}

/// The start of the encrypted header at `absolute`, which the `remaining` bytes
/// of the file cut short: as many whole cipher blocks as are left.
fn cut_encrypted_header(
    file: &mut (impl Read + std::io::Seek),
    absolute: usize,
    remaining: u64,
    password: &[u8],
    key_cache: &KeyCache,
) -> Result<Vec<u8>> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (file, absolute, remaining, password, key_cache);
        Ok(Vec::new())
    }
    #[cfg(feature = "encryption")]
    {
        // The size is a u16, so a header cut short is under 64 KiB.
        let left = (remaining.saturating_sub(8) & !15).min(1 << 16) as usize;
        if left == 0 {
            return Ok(Vec::new());
        }
        let mut rest = read_exact_at(file, absolute, 8 + left)?;
        let mut cipher = key_cache.rar30(password, Some(read_header_salt(&rest, 0)?))?;
        rest.drain(..8);
        cipher
            .decrypt_in_place(&mut rest)
            .expect("whole cipher blocks");
        Ok(rest)
    }
}

/// RAR 1.5-4 has no password check, so a damaged first header reads as a wrong key.
#[cfg(feature = "encryption")]
fn first_header_error(first: bool, error: Error) -> Error {
    match error {
        Error::TooShort
        | Error::InvalidHeader(_)
        | Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 { .. })
            if first =>
        {
            Error::WrongPasswordOrCorruptData
        }
        error => error,
    }
}

/// A wrong key or damage can decrypt to a block type whose CRC is otherwise skipped.
#[cfg(feature = "encryption")]
fn parse_decrypted_header(header: &[u8]) -> Result<BlockHeader> {
    let block = parse_block_header(header, 0)?;
    if !should_validate_header_crc(block.head_type) {
        let crc = |covered: &[u8]| (crc32(covered) & 0xffff) as u16;
        let actual = crc(&header[2..]);
        // WinRAR 2.90 checksums only the first 15 bytes of a signature block.
        let start = header.get(2..15).filter(|_| block.head_type == 0x79);
        if actual != block.head_crc && start.map(crc) != Some(block.head_crc) {
            return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
                expected: block.head_crc,
                actual,
            }));
        }
    }
    Ok(block)
}

#[cfg(feature = "encryption")]
fn read_header_salt(input: &[u8], offset: usize) -> Result<[u8; 8]> {
    input
        .get(offset..offset + 8)
        .ok_or(Error::TooShort)
        .map(|salt| salt.try_into().expect("RAR 3 salt size"))
}

fn parse_file_like_header(
    input: &[u8],
    block: BlockHeader,
    archive_offset: usize,
) -> Result<FileHeader> {
    if block.head_size < 32 {
        return Err(Error::InvalidHeader("RAR 1.5 file header is too short"));
    }
    if block.flags & LONG_BLOCK == 0 {
        return Err(Error::InvalidHeader(
            "RAR 1.5 file header is missing packed data size",
        ));
    }

    let start = block.offset;
    let head_end = start + block.head_size as usize;

    // Complete block admission plus the minimum-size guard bounds base fields.
    let fixed = &input[start..start + 32];
    let pack_low = u32::from_le_bytes([fixed[7], fixed[8], fixed[9], fixed[10]]) as u64;
    let unp_low = u32::from_le_bytes([fixed[11], fixed[12], fixed[13], fixed[14]]) as u64;
    let host_os = fixed[15];
    let file_crc = u32::from_le_bytes([fixed[16], fixed[17], fixed[18], fixed[19]]);
    let file_time = u32::from_le_bytes([fixed[20], fixed[21], fixed[22], fixed[23]]);
    let unp_ver = fixed[24];
    let method = fixed[25];
    let name_size = u16::from_le_bytes([fixed[26], fixed[27]]) as usize;
    let attr = u32::from_le_bytes([fixed[28], fixed[29], fixed[30], fixed[31]]);
    let mut pos = start + 32;

    let (pack_size, unp_size) = if block.flags & FHD_LARGE != 0 {
        let high_pack = read_u32(input, pos)? as u64;
        let high_unp = read_u32(input, pos + 4)? as u64;
        pos += 8;
        ((high_pack << 32) | pack_low, (high_unp << 32) | unp_low)
    } else {
        (pack_low, unp_low)
    };

    // Relative headers start at zero: base+LARGE prefix <=40, name is a u16.
    let name_end = pos + name_size;
    if name_end > head_end {
        return Err(Error::InvalidHeader(
            "RAR 1.5 file name extends beyond header",
        ));
    }
    let unicode_name = (block.flags & FHD_UNICODE != 0).then(|| input[pos..name_end].to_vec());
    let name = decode_file_name(&input[pos..name_end], block.flags);
    pos = name_end;

    let salt = if block.flags & FHD_SALT != 0 {
        // name_end was bounded by the complete u16-sized header above.
        let salt_end = pos + 8;
        if salt_end > head_end {
            return Err(Error::InvalidHeader(
                "RAR 1.5 salt extends beyond file header",
            ));
        }
        let salt_bytes = &input[pos..salt_end];
        pos = salt_end;
        Some(
            salt_bytes
                .try_into()
                .expect("RAR 1.5 salt slice has fixed length"),
        )
    } else {
        None
    };

    let file_comment = if block.flags & FHD_COMMENT != 0 {
        match comment_block_end(input, pos, head_end) {
            Some(comment_end) => {
                let comment = input[pos..comment_end].to_vec();
                pos = comment_end;
                comment
            }
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let ext_time = if block.flags & FHD_EXTTIME != 0 {
        input[pos..head_end].to_vec()
    } else {
        Vec::new()
    };
    let data_start = head_end;
    let data_len = usize::try_from(pack_size)
        .map_err(|_| Error::InvalidHeader("RAR 1.5 packed file size overflows usize"))?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or(Error::InvalidHeader(
            "RAR 1.5 packed file size overflows usize",
        ))?;
    Ok(FileHeader {
        cut_short: false,
        history_lost: false,
        block,
        pack_size,
        unp_size,
        host_os,
        file_crc,
        file_time,
        unp_ver,
        method,
        name,
        unicode_name,
        attr,
        salt,
        file_comment,
        ext_time,
        packed_range: archive_offset + data_start..archive_offset + data_end,
    })
}

#[cfg(any(test, feature = "write"))]
pub(crate) fn validate_unicode_name(raw: &[u8], decoded: &[u8]) -> Result<()> {
    if decode_unicode_field(raw).as_deref() != Some(decoded)
        || std::str::from_utf8(decoded).is_err()
    {
        return Err(Error::InvalidArgument("invalid legacy Unicode filename"));
    }
    crate::filename::validate_relative(decoded)?;
    if let Some(zero) = raw.iter().position(|byte| *byte == 0) {
        crate::filename::validate_relative(&raw[..zero])?;
    }
    Ok(())
}

/// The member name a header's name field gives.
///
/// The field is a C string: the name ends at its first NUL, as UnRAR reads it.
/// With `FHD_UNICODE`, the bytes after that NUL encode the Unicode name. When
/// they are malformed the member keeps its legacy name, raw, rather than a
/// name made from the damaged field.
pub(crate) fn decode_file_name(raw: &[u8], flags: u16) -> Vec<u8> {
    if flags & FHD_UNICODE != 0 {
        if let Some(name) = decode_unicode_field(raw) {
            return name;
        }
    }
    legacy_name_part(raw).to_vec()
}

/// Whether a name field with `FHD_UNICODE` set gives its member a Unicode name.
pub(crate) fn unicode_field_decodes(raw: &[u8]) -> bool {
    decode_unicode_field(raw).is_some()
}

/// The legacy (OEM) name: the field up to its first NUL.
fn legacy_name_part(raw: &[u8]) -> &[u8] {
    raw.split(|byte| *byte == 0).next().unwrap_or_default()
}

/// Decodes an `FHD_UNICODE` name field to UTF-8, or `None` when its Unicode
/// part is malformed: a command cut short, a copy run past the legacy name, a
/// control character (NUL included) or unpaired surrogate in the result, no
/// characters at all, or too few to give the legacy name.
///
/// WinRAR writes this field from a Windows name, which holds no control
/// characters, and makes the legacy name from it in a code page that spends
/// at most three bytes on a UTF-16 unit. Damaged and third-party archives
/// carry junk here instead.
fn decode_unicode_field(raw: &[u8]) -> Option<Vec<u8>> {
    let Some(zero_pos) = raw.iter().position(|byte| *byte == 0) else {
        // A field without a NUL is the name itself, in UTF-8.
        return (!raw.is_empty()).then(|| raw.to_vec());
    };
    let fallback = &raw[..zero_pos];
    let high_byte = *raw.get(zero_pos + 1)?;
    let encoded = &raw[zero_pos + 2..];
    let mut pos = 0usize;
    let mut flag_byte = 0u8;
    let mut flag_bits = 0u8;
    let mut units = Vec::new();

    while pos < encoded.len() {
        if flag_bits == 0 {
            flag_byte = encoded[pos];
            pos += 1;
            flag_bits = 8;
        }
        let mode = flag_byte >> 6;
        flag_byte <<= 2;
        flag_bits -= 2;

        match mode {
            0 => {
                let low = *encoded.get(pos)?;
                pos += 1;
                units.push(u16::from(low));
            }
            1 => {
                let low = *encoded.get(pos)?;
                pos += 1;
                units.push((u16::from(high_byte) << 8) | u16::from(low));
            }
            2 => {
                let (&low, &high) = encoded.get(pos).zip(encoded.get(pos + 1))?;
                pos += 2;
                units.push((u16::from(high) << 8) | u16::from(low));
            }
            // The mode is the top two bits of a byte, so this is mode 3.
            _ => {
                let length_byte = *encoded.get(pos)?;
                pos += 1;
                let (count, correction, high) = if length_byte & 0x80 != 0 {
                    let correction = *encoded.get(pos)?;
                    pos += 1;
                    ((length_byte & 0x7f) as usize + 2, correction, high_byte)
                } else {
                    (length_byte as usize + 2, 0, 0)
                };
                for _ in 0..count {
                    let low = fallback.get(units.len())?.wrapping_add(correction);
                    units.push((u16::from(high) << 8) | u16::from(low));
                }
            }
        }
    }

    if units.is_empty() || units.iter().any(|&unit| unit < 0x20) || fallback.len() > 3 * units.len()
    {
        return None;
    }
    String::from_utf16(&units).ok().map(String::into_bytes)
}

/// The main block after the marker block, and its bytes.
fn read_main_block(
    file: &mut (impl Read + std::io::Seek),
    file_len: u64,
    sfx_offset: usize,
    budget: &mut crate::parse_budget::ParseBudget,
) -> Result<(BlockHeader, Vec<u8>)> {
    let marker = read_block_header_at(file, file_len, sfx_offset, 0, budget)?;
    if marker.head_type != MARK_HEAD || marker.head_size != RAR15_SIGNATURE.len() as u16 {
        return Err(Error::InvalidHeader("RAR 1.5 marker block is invalid"));
    }
    let main_block = read_block_header_at(
        file,
        file_len,
        sfx_offset,
        marker.head_size as usize,
        budget,
    )?;
    if main_block.head_type != MAIN_HEAD {
        return Err(Error::InvalidHeader("RAR 1.5 main header is missing"));
    }
    let bytes = read_exact_at(
        file,
        sfx_offset + main_block.offset,
        main_block.head_size as usize,
    )?;
    Ok((main_block, bytes))
}

fn read_block_header_at(
    file: &mut (impl Read + std::io::Seek),
    file_len: u64,
    archive_offset: usize,
    offset: usize,
    budget: &mut crate::parse_budget::ParseBudget,
) -> Result<BlockHeader> {
    read_block_header_flagged_at(file, file_len, archive_offset, offset, budget)
        .map(|(block, _)| block)
}

/// [`read_block_header_at`], and whether the header's CRC failed.
fn read_block_header_flagged_at(
    file: &mut (impl Read + std::io::Seek),
    file_len: u64,
    archive_offset: usize,
    offset: usize,
    budget: &mut crate::parse_budget::ParseBudget,
) -> Result<(BlockHeader, bool)> {
    let absolute = archive_offset
        .checked_add(offset)
        .ok_or(Error::InvalidHeader("RAR 1.5 block offset overflows usize"))?;
    let remaining = file_len
        .checked_sub(absolute as u64)
        .ok_or(Error::TooShort)?;
    if remaining < 7 {
        return Err(Error::TooShort);
    }
    let base = read_exact_at(file, absolute, 7)?;
    // A successful exact read has admitted the entire fixed prefix.
    let head_size = u16::from_le_bytes([base[5], base[6]]) as usize;
    if head_size < 7 {
        return Err(Error::InvalidHeader("RAR 1.5 block header is too short"));
    }
    if head_size as u64 > remaining {
        return Err(Error::TooShort);
    }
    if offset != 0 {
        budget.admit(head_size, offset)?;
    }
    let mut header = if head_size == 7 {
        base
    } else {
        read_exact_at(file, absolute, head_size)?
    };
    let names = unix_owner_names_size(&header);
    if names != 0 {
        // Two u16 name lengths keep this read under 128 KiB.
        if (head_size + names) as u64 > remaining {
            return Err(Error::TooShort);
        }
        header = read_exact_at(file, absolute, head_size + names)?;
    }
    let (mut block, damaged) = parse_block_header_flagged(&header, 0, &budget.control, absolute)?;
    block.offset = offset;
    Ok((block, damaged))
}

fn relative_block(block: &BlockHeader) -> BlockHeader {
    let mut relative = block.clone();
    relative.offset = 0;
    relative
}

struct CrcWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    crc: &'a mut Crc32,
}

impl<W: Write + ?Sized> Write for CrcWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.crc.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn parse_block_header(input: &[u8], offset: usize) -> Result<BlockHeader> {
    let (block, mismatch) = parse_block_header_unchecked(input, offset)?;
    match mismatch {
        Some((expected, actual)) => Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
            expected,
            actual,
        })),
        None => Ok(block),
    }
}

/// A block header, and whether its CRC failed; under salvage a header whose
/// CRC fails is read as stored, and the damage recorded at `report_offset`.
fn parse_block_header_flagged(
    input: &[u8],
    offset: usize,
    control: &crate::read_control::ReadControl,
    report_offset: usize,
) -> Result<(BlockHeader, bool)> {
    let (block, mismatch) = parse_block_header_unchecked(input, offset)?;
    match mismatch {
        Some((expected, actual)) if control.salvage() => {
            control.report_damage(
                report_offset,
                crate::HeaderDamageKind::Checksum {
                    expected: expected.into(),
                    actual: actual.into(),
                },
            );
            Ok((block, true))
        }
        Some((expected, actual)) => Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
            expected,
            actual,
        })),
        None => Ok((block, false)),
    }
}

/// Whether a block of `head_type` is one the walk reads. Under salvage, a
/// header of any other type whose checksum fails is taken for no header.
fn known_block_type(head_type: u8) -> bool {
    matches!(
        head_type,
        FILE_HEAD | NEWSUB_HEAD | COMM_HEAD | PROTECT_HEAD | ENDARC_HEAD | SUB_HEAD | 0x76 | 0x79
    )
}

/// A block header, and its stored and computed CRCs if they differ.
fn parse_block_header_unchecked(
    input: &[u8],
    offset: usize,
) -> Result<(BlockHeader, Option<(u16, u16)>)> {
    if input.len() < offset + 7 {
        return Err(Error::TooShort);
    }
    let prefix = &input[offset..offset + 7];
    let head_crc = u16::from_le_bytes([prefix[0], prefix[1]]);
    let head_type = prefix[2];
    let flags = u16::from_le_bytes([prefix[3], prefix[4]]);
    let head_size = u16::from_le_bytes([prefix[5], prefix[6]]);
    if head_size < 7 {
        return Err(Error::InvalidHeader("RAR 1.5 block header is too short"));
    }
    let add_size = if flags & LONG_BLOCK != 0 {
        Some(read_u32(input, offset + 7)? as u64)
    } else {
        None
    };
    if offset + head_size as usize > input.len() {
        return Err(Error::TooShort);
    }
    let mut mismatch = None;
    if should_validate_header_crc(head_type) {
        let header_end = header_crc_end(input, offset, head_type, flags, head_size)?;
        let actual = (crc32(&input[offset + 2..header_end]) & 0xffff) as u16;
        if actual != head_crc {
            mismatch = Some((head_crc, actual));
        }
    }
    Ok((
        BlockHeader {
            head_crc,
            head_type,
            flags,
            head_size,
            add_size,
            offset,
        },
        mismatch,
    ))
}

fn header_crc_end(
    input: &[u8],
    offset: usize,
    head_type: u8,
    flags: u16,
    head_size: u16,
) -> Result<usize> {
    let full_end = offset + head_size as usize;
    if head_type == SUB_HEAD {
        let end = full_end + unix_owner_names_size(&input[offset..]);
        if end > input.len() {
            return Err(Error::TooShort);
        }
        return Ok(end);
    }
    let fixed_end = match head_type {
        MAIN_HEAD if flags & MHD_COMMENT != 0 => Some(offset + 13),
        COMM_HEAD => Some(offset + 13),
        FILE_HEAD if flags & FHD_COMMENT != 0 => Some(file_header_comment_crc_end(input, offset)?),
        _ => None,
    };
    Ok(fixed_end.unwrap_or(full_end).min(full_end))
}

/// RAR 2.x checksums the unix-owner names with the header, though they follow HEAD_SIZE.
fn unix_owner_names_size(block: &[u8]) -> usize {
    // Callers pass at least the block's HEAD_SIZE bytes.
    let flags = u16::from_le_bytes([block[3], block[4]]);
    let head_size = u16::from_le_bytes([block[5], block[6]]);
    if block[2] != SUB_HEAD
        || flags & LONG_BLOCK == 0
        || head_size < 18
        || block[11..13] != UNIX_OWNER_SUBTYPE
    {
        return 0;
    }
    let data_size = u32::from_le_bytes([block[7], block[8], block[9], block[10]]) as u64;
    let owner = u16::from_le_bytes([block[14], block[15]]) as usize;
    let group = u16::from_le_bytes([block[16], block[17]]) as usize;
    if (owner + group) as u64 > data_size {
        return 0;
    }
    owner + group
}

fn file_header_comment_crc_end(input: &[u8], offset: usize) -> Result<usize> {
    if input.len() < offset + 32 {
        return Err(Error::TooShort);
    }
    let fixed = &input[offset..offset + 32];
    let flags = u16::from_le_bytes([fixed[3], fixed[4]]);
    let name_size = u16::from_le_bytes([fixed[26], fixed[27]]) as usize;
    let mut end = offset + 32;
    // Offset is within a physical slice; the remaining fields add at most
    // a u16 name length plus two eight-byte fields, so usize cannot overflow.
    if flags & FHD_LARGE != 0 {
        end += 8;
    }
    end += name_size;
    if flags & FHD_SALT != 0 {
        end += 8;
    }
    Ok(end)
}

fn should_validate_header_crc(head_type: u8) -> bool {
    // The marker's CRC field is fixed signature bytes, and historical AV/SIGN
    // blocks carry inconsistent CRC fields in real archives.
    !matches!(head_type, MARK_HEAD | 0x76 | 0x79)
}

/// An old authenticity (0x76) or signature (0x79) block shorter than its fixed
/// fields, as passed over. The walk keeps it as an unknown block either way.
fn short_legacy_auth_block(block: &BlockHeader, offset: usize) -> Option<SkippedBlock> {
    let minimum = match block.head_type {
        0x76 => 21,
        0x79 => 182,
        _ => return None,
    };
    (block.head_size < minimum).then_some(SkippedBlock {
        offset: offset as u64,
        head_type: block.head_type,
        reason: "RAR legacy authenticity block is too short",
    })
}

/// A RAR 2.x recovery block at file offset `offset`. One whose header is
/// malformed is kept as an unknown block and recorded as skipped: no other
/// block depends on it.
fn protect_block(
    header: &[u8],
    block: BlockHeader,
    archive_offset: usize,
    total_size: usize,
    offset: usize,
    skipped: &mut Vec<SkippedBlock>,
) -> Result<Block> {
    match parse_protect_header(header, &block, archive_offset, total_size) {
        Ok(protect) => Ok(Block::Protect(protect)),
        Err(Error::InvalidHeader(reason)) => {
            skipped.push(SkippedBlock {
                offset: offset as u64,
                head_type: block.head_type,
                reason,
            });
            Ok(Block::Unknown(block))
        }
        Err(error) => Err(error),
    }
}

fn block_total_size(block: &BlockHeader) -> Result<usize> {
    let total = block.head_size as u64 + block.add_size.unwrap_or(0);
    usize::try_from(total).map_err(|_| Error::InvalidHeader("RAR 1.5 block size overflows usize"))
}

fn file_block_total_size(
    block: &BlockHeader,
    default_total: usize,
    pack_size: u64,
) -> Result<usize> {
    // Parsed add_size is a widened u32, and default_total already includes it.
    let low_payload_size = block.add_size.unwrap_or(0) as usize;
    let header_prefix = default_total - low_payload_size;
    // Every caller obtained pack_size from parse_file_like_header, which
    // admitted its conversion and relative payload end before returning.
    let pack_size = pack_size as usize;
    header_prefix
        .checked_add(pack_size)
        .ok_or(Error::InvalidHeader("RAR 1.5 block size overflows usize"))
}

/// Whether a salvaging parse keeps a member the file ends partway through,
/// to decode as far as it goes: one that isn't split across volumes.
fn salvages_cut_member(options: &crate::ArchiveReadOptions<'_>, file: &FileHeader) -> bool {
    options.salvage && !file.is_split_before() && !file.is_split_after()
}

/// Where the walk goes after a block that carries no member data, or `None`
/// when that block's data runs past the end of the file. A cut through a
/// trailing recovery record or other service block leaves every member before
/// it intact, so the walk ends there instead of failing the whole archive, as
/// it already does when fewer than seven bytes remain. The header CRC must have
/// been checked, so a damaged size field is still an error.
fn service_block_next(block: &BlockHeader, next: Result<usize>) -> Result<Option<usize>> {
    match next {
        Err(Error::TooShort) if should_validate_header_crc(block.head_type) => Ok(None),
        next => next.map(Some),
    }
}

/// What a salvaging walk keeps to resync past a header that doesn't parse.
struct Salvage {
    resync: Resync,
    /// Whether members were lost since the last that starts a solid stream.
    lost: bool,
    /// Whether the archive is solid.
    solid: bool,
}

impl Salvage {
    fn new(archive_len: usize, solid: bool) -> Self {
        Self {
            resync: Resync::new(archive_len),
            lost: false,
            solid,
        }
    }

    /// Marks `file` if it is a solid member whose history was lost, and
    /// starts a fresh stream at one that doesn't continue the last.
    fn mark(&mut self, file: &mut FileHeader) {
        if file.is_stored() {
            return;
        }
        // As extraction decides it: RAR 1.5 members continue the archive's
        // one stream, later ones say whether they do.
        let continues = self.solid && (file.unp_ver < 20 || file.is_solid());
        if continues {
            file.history_lost = self.lost;
        } else {
            self.lost = false;
        }
    }

    /// [`Resync::resume`] over this archive's `blocks`.
    #[allow(clippy::too_many_arguments)]
    fn resume(
        &mut self,
        pos: usize,
        reason: &'static str,
        archive_len: usize,
        archive_offset: usize,
        blocks: &mut Vec<Block>,
        budget: &crate::parse_budget::ParseBudget,
        read: &mut dyn FnMut(usize, usize) -> Result<Vec<u8>>,
    ) -> Result<Option<(usize, usize)>> {
        let found = self.resync.resume(
            pos,
            reason,
            archive_len,
            archive_offset,
            &budget.control,
            read,
            &resync_probe,
            &mut |at, header| resync_confirm(at, &header, archive_len, budget),
            &mut |start| blocks.retain(|block| block_offset(block) <= start),
        )?;
        if let Some((_, start)) = found {
            // The scan found the first header after the damage that checks
            // out, so a member between is lost only if its own header is: the
            // one the damage began at, unless that was read and kept.
            self.lost |= !blocks.iter().any(|block| block_offset(block) == start);
        }
        Ok(found)
    }
}

/// Where a block starts, relative to the archive.
fn block_offset(block: &Block) -> usize {
    match block {
        Block::File(file) => file.block.offset,
        Block::Comment(comment) => comment.block.offset,
        Block::Protect(protect) => protect.block.offset,
        Block::NewSub(sub) => sub.file.block.offset,
        Block::End(end) => end.block.offset,
        Block::Unknown(block) => block.offset,
    }
}

/// Whether the bytes at an offset, `prefix`, with `left` bytes to the end of
/// the archive, may start a header a resync can take: a file, service or end
/// block that fits. Returns the header's size.
///
/// Only those three are taken: they are what a reader needs after damage,
/// and the others either carry no checksum worth the name or are rare.
fn resync_probe(prefix: &[u8], left: usize) -> Option<usize> {
    let head_type = *prefix.get(2)?;
    let flags = u16::from_le_bytes([*prefix.get(3)?, *prefix.get(4)?]);
    let size = usize::from(u16::from_le_bytes([*prefix.get(5)?, *prefix.get(6)?]));
    if size > left {
        return None;
    }
    match head_type {
        // An end block is a few fixed fields.
        ENDARC_HEAD => (7..=32).contains(&size).then_some(size),
        FILE_HEAD | NEWSUB_HEAD => {
            let fixed = prefix.get(..32)?;
            let name_size = usize::from(u16::from_le_bytes([fixed[26], fixed[27]]));
            // A method from store to best, and a name that fits.
            (size >= 32
                && flags & LONG_BLOCK != 0
                && (0x30..=0x35).contains(&fixed[25])
                && name_size != 0
                && 32 + name_size <= size)
                .then_some(size)
        }
        _ => None,
    }
}

/// Whether `header`, the bytes of a candidate at `at`, is a header a resync
/// can take: its checksum matches, its fields parse, its data ends inside the
/// archive's `archive_len` bytes, and the reader's header limits allow it.
fn resync_confirm(
    at: usize,
    header: &[u8],
    archive_len: usize,
    budget: &crate::parse_budget::ParseBudget,
) -> Result<bool> {
    resync_block_end(at, header, archive_len, budget).map(|end| end.is_some())
}

/// Where the block of a header that [`resync_confirm`] takes ends.
fn resync_block_end(
    at: usize,
    header: &[u8],
    archive_len: usize,
    budget: &crate::parse_budget::ParseBudget,
) -> Result<Option<usize>> {
    if !budget.would_admit(header.len()) {
        return Ok(None);
    }
    let (block, mismatch) = parse_block_header_unchecked(header, 0)?;
    if mismatch.is_some() || usize::from(block.head_size) != header.len() {
        return Ok(None);
    }
    let total = block_total_size(&block)?;
    let total = match block.head_type {
        FILE_HEAD | NEWSUB_HEAD => {
            let file = parse_file_like_header(header, block.clone(), 0)?;
            file_block_total_size(&block, total, file.pack_size)?
        }
        _ => total,
    };
    Ok(at.checked_add(total).filter(|&end| end <= archive_len))
}

/// The block whose header the end of the file cuts short, read from the bytes
/// left at its start, `rest`, which begins at file offset `offset`. A file
/// header whose member is lost stays `TooShort` unless `salvage` is set, and a
/// header that does fit, so failed for another reason, stays `TooShort`.
///
/// Fewer than seven bytes is a cut too, but too few to trust the type byte:
/// old self-extractors often end in a few bytes that are no header at all. Only
/// an end block is named then, and nothing is an error.
fn cut_block_header(rest: &[u8], offset: usize, salvage: bool) -> Result<Truncation> {
    let Some(&[size_low, size_high]) = rest.get(5..7) else {
        let block = match rest.get(2) {
            Some(&ENDARC_HEAD) => TruncatedBlock::End,
            _ => TruncatedBlock::Unknown,
        };
        return Ok(Truncation::new(offset, block, true));
    };
    if usize::from(u16::from_le_bytes([size_low, size_high])) <= rest.len() {
        return Err(Error::TooShort);
    }
    let name = || {
        // LHD_LARGE, 0x100, puts the high halves of both sizes before the name.
        let large = rest.get(4).is_some_and(|flags| flags & 1 != 0);
        let start = if large { 40 } else { 32 };
        let name = rest.get(26..28).and_then(|size| {
            let size = usize::from(u16::from_le_bytes([size[0], size[1]]));
            rest.get(start..start + size)
        });
        // A Unicode name follows the legacy one after a NUL.
        let name = name.unwrap_or_default();
        name.split(|&byte| byte == 0).next().unwrap_or_default()
    };
    let block = match rest[2] {
        FILE_HEAD if salvage => TruncatedBlock::Member(name().to_vec()),
        FILE_HEAD => return Err(Error::TooShort),
        NEWSUB_HEAD => TruncatedBlock::service(name()),
        PROTECT_HEAD => TruncatedBlock::RecoveryRecord,
        COMM_HEAD => TruncatedBlock::Comment,
        ENDARC_HEAD => TruncatedBlock::End,
        _ => TruncatedBlock::Unknown,
    };
    Ok(Truncation::new(offset, block, true))
}

fn checked_file_block_next(
    sfx_offset: usize,
    block: &BlockHeader,
    total: usize,
    file_len: u64,
) -> Result<usize> {
    let next = block
        .offset
        .checked_add(total)
        .ok_or(Error::InvalidHeader("RAR 1.5 block size overflows usize"))?;
    let absolute_next = sfx_offset
        .checked_add(next)
        .ok_or(Error::InvalidHeader("RAR 1.5 block size overflows usize"))?;
    if absolute_next as u64 > file_len {
        return Err(Error::TooShort);
    }
    Ok(next)
}

/// A header block whose every byte the volume map holds, read as the archive walk reads it.
pub(crate) enum MappedBlock {
    Main(MainHeader),
    Block(Block),
}

/// A header's length, or how much of its start is needed to tell.
pub(crate) enum MappedHeaderLen {
    Len(usize),
    Need(usize),
}

pub(crate) fn mapped_header_len(prefix: &[u8]) -> Result<MappedHeaderLen> {
    const OWNER_FIELDS: usize = 18;
    let Some(&[low, high]) = prefix.get(5..7) else {
        return Ok(MappedHeaderLen::Need(7));
    };
    let head_size = usize::from(u16::from_le_bytes([low, high]));
    if head_size < 7 {
        return Err(Error::InvalidHeader("RAR 1.5 block header is too short"));
    }
    let flags = u16::from_le_bytes([prefix[3], prefix[4]]);
    if prefix[2] == SUB_HEAD && flags & LONG_BLOCK != 0 && head_size >= OWNER_FIELDS {
        if prefix.len() < OWNER_FIELDS {
            return Ok(MappedHeaderLen::Need(OWNER_FIELDS));
        }
        return Ok(MappedHeaderLen::Len(
            head_size + unix_owner_names_size(prefix),
        ));
    }
    Ok(MappedHeaderLen::Len(head_size))
}

/// Returns the block at `offset` from the start of the volume, and where the next one starts.
pub(crate) fn parse_mapped_block(
    header: &[u8],
    offset: usize,
    expect_main: bool,
) -> Result<(MappedBlock, usize)> {
    let mut block = parse_block_header(header, 0)?;
    let at = |offset: usize, total: usize| {
        offset
            .checked_add(total)
            .ok_or(Error::InvalidHeader("RAR 1.5 block size overflows usize"))
    };
    if expect_main {
        if block.head_type != MAIN_HEAD {
            return Err(Error::InvalidHeader("RAR 1.5 main header is missing"));
        }
        let main = parse_main_header(header, &block)?;
        // A broken comment in it fails the header, as it does the archive walk.
        nested_main_comment(header, &block, offset)?;
        let next = at(offset, usize::from(block.head_size))?;
        return Ok((MappedBlock::Main(main), next));
    }
    let total = block_total_size(&block)?;
    let relative = block.clone();
    block.offset = offset;
    let (mapped, next) = match block.head_type {
        FILE_HEAD | NEWSUB_HEAD => {
            let mut file = parse_file_like_header(header, relative, 0)?;
            let next = at(
                offset,
                file_block_total_size(&block, total, file.pack_size)?,
            )?;
            file.block.offset = offset;
            file.packed_range = packed_range(0, next, file.pack_size);
            let mapped = if block.head_type == FILE_HEAD {
                Block::File(file)
            } else {
                let kind = classify_new_sub(&file.name);
                Block::NewSub(NewSubHeader { file, kind })
            };
            (mapped, next)
        }
        COMM_HEAD => {
            let mut comment = parse_comment_header(header, relative)?;
            let next = at(offset, total)?;
            comment.block.offset = offset;
            comment.packed_range = offset + COMMENT_HEADER_SIZE..next;
            (Block::Comment(comment), next)
        }
        PROTECT_HEAD => (
            protect_block(header, block, 0, total, offset, &mut Vec::new())?,
            at(offset, total)?,
        ),
        ENDARC_HEAD => (
            Block::End(parse_end_header(header, block)),
            at(offset, total)?,
        ),
        _ => (Block::Unknown(block), at(offset, total)?),
    };
    Ok((MappedBlock::Block(mapped), next))
}

/// An encrypted header's salt and padded ciphertext length, once `prefix` holds its first block.
#[cfg(feature = "encryption")]
pub(crate) fn mapped_encrypted_header_len(
    prefix: &[u8],
    cipher: &crate::crypto::rar30::Rar30Cipher,
) -> Result<MappedHeaderLen> {
    let Some(first) = prefix.get(8..24) else {
        return Ok(MappedHeaderLen::Need(24));
    };
    let mut block: [u8; 16] = first.try_into().expect("one block");
    cipher.clone().decrypt_block(&mut block);
    let head_size = usize::from(u16::from_le_bytes([block[5], block[6]]));
    if head_size < 7 {
        return Err(Error::InvalidHeader("RAR 1.5 block header is too short"));
    }
    Ok(MappedHeaderLen::Len(8 + head_size.next_multiple_of(16)))
}

/// As [`parse_mapped_block`] for a header stored as its salt and ciphertext.
#[cfg(feature = "encryption")]
pub(crate) fn parse_mapped_encrypted_block(
    disk: &[u8],
    offset: usize,
    cipher: &crate::crypto::rar30::Rar30Cipher,
) -> Result<(MappedBlock, usize)> {
    let mut header = disk.get(8..).ok_or(Error::TooShort)?.to_vec();
    cipher.clone().decrypt_in_place(&mut header)?;
    let head_size = usize::from(u16::from_le_bytes([
        *header.get(5).ok_or(Error::TooShort)?,
        *header.get(6).ok_or(Error::TooShort)?,
    ]));
    if head_size > header.len() {
        return Err(Error::TooShort);
    }
    header.truncate(head_size);
    parse_decrypted_header(&header)?;
    let (mut mapped, next) = parse_mapped_block(&header, offset, false)?;
    // The salt and the cipher padding come before the block's data.
    let shift = disk.len() - head_size;
    let moved = |range: &mut Range<usize>| *range = range.start + shift..range.end + shift;
    if let MappedBlock::Block(block) = &mut mapped {
        match block {
            Block::File(file) => moved(&mut file.packed_range),
            Block::NewSub(sub) => moved(&mut sub.file.packed_range),
            Block::Comment(comment) => moved(&mut comment.packed_range),
            _ => {}
        }
    }
    Ok((mapped, next + shift))
}

/// Called only after full packed-size conversion and the next block extent have
/// been admitted. The checked total includes the payload, so subtraction fits.
fn packed_range(archive_offset: usize, next: usize, pack_size: u64) -> Range<usize> {
    let block_end = archive_offset + next;
    block_end - pack_size as usize..block_end
}

#[cfg(all(test, feature = "write"))]
mod tests {
    use crate::FeatureSet;
    #[test]
    fn header_budget_refuses_full_reads_after_plain_and_encrypted_prefixes() {
        use crate::parse_budget::{ParseBudget, PrefixReader};
        let options = crate::ArchiveReadOptions::new().with_max_header_bytes(63);
        let mut plain = [0u8; 16];
        plain[5] = 64;
        let mut prefix = vec![0; 7]; // skipped marker bytes
        prefix.extend_from_slice(&plain[..7]);
        let mut reader = PrefixReader::new(prefix);
        let e = super::read_block_header_at(&mut reader, 128, 0, 7, &mut ParseBudget::new(options))
            .map(|_| ())
            .expect_err("header budget must refuse");
        assert!(matches!(
            e.root_cause(),
            crate::Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::HeaderBytes,
                required: 64,
                ..
            })
        ));
        assert_eq!(reader.reads, [7]);

        #[cfg(feature = "encryption")]
        {
            let mut cipher =
                crate::crypto::rar30::Rar30Cipher::new(b"secret", Some([0; 8])).unwrap();
            cipher.encrypt_in_place(&mut plain).unwrap();
            let mut prefix = vec![0; 8];
            prefix.extend_from_slice(&plain);
            let mut reader = PrefixReader::new(prefix);
            let e = super::read_encrypted_header_at(
                &mut reader,
                128,
                0,
                0,
                b"secret",
                false,
                &KeyCache::default(),
                &mut ParseBudget::new(options),
            )
            .map(|_| ())
            .expect_err("header budget must refuse");
            assert!(matches!(
                e.root_cause(),
                crate::Error::LimitExceeded(crate::LimitDetail {
                    kind: crate::LimitKind::HeaderBytes,
                    required: 64,
                    ..
                })
            ));
            assert_eq!(reader.reads, [24]);
        }
    }
    use super::*;
    use crate::io_util::read_u16;

    #[test]
    fn declared_payload_extents_are_checked_for_each_block_kind() {
        for head_type in [
            FILE_HEAD,
            NEWSUB_HEAD,
            COMM_HEAD,
            PROTECT_HEAD,
            ENDARC_HEAD,
            0x7e,
        ] {
            let size: u16 = match head_type {
                FILE_HEAD | NEWSUB_HEAD => 33,
                PROTECT_HEAD => 26,
                COMM_HEAD => 13,
                _ => 11,
            };
            let mut header = vec![0; usize::from(size)];
            header[2] = head_type;
            header[3..5].copy_from_slice(&LONG_BLOCK.to_le_bytes());
            header[5..7].copy_from_slice(&size.to_le_bytes());
            header[7..11].copy_from_slice(&4u32.to_le_bytes());
            if matches!(head_type, FILE_HEAD | NEWSUB_HEAD) {
                header[24] = 29;
                header[25] = 0x30;
                header[26..28].copy_from_slice(&1u16.to_le_bytes());
                header[32] = b'x';
            } else if head_type == PROTECT_HEAD {
                header[14..18].copy_from_slice(&2u32.to_le_bytes());
                header[18..26].copy_from_slice(b"Protect!");
            }
            test_write_header_crc(&mut header, 0);
            for available in 0..=4 {
                let mut bytes = RAR15_SIGNATURE.to_vec();
                test_write_main_header(&mut bytes, 0);
                bytes.extend_from_slice(&header);
                bytes.resize(bytes.len() + available, 0);
                let result = Archive::parse(&bytes);
                if available < 4 && head_type == FILE_HEAD {
                    assert!(
                        matches!(result, Err(Error::TooShort)),
                        "type {head_type:x}, extent {available}: {result:?}"
                    );
                } else if available < 4 {
                    // A cut service or end block ends the walk without
                    // being kept, and is reported as where the file ends.
                    let archive = result.unwrap();
                    assert!(
                        archive.blocks.is_empty(),
                        "type {head_type:x}, extent {available}"
                    );
                    let truncation = archive.truncation().unwrap();
                    assert_eq!(truncation.offset, 20, "type {head_type:x}");
                    assert!(truncation.started);
                } else {
                    let archive = result.unwrap();
                    assert_eq!(archive.blocks.len(), 1);
                    assert_eq!(archive.truncation(), None);
                }
            }
        }
    }

    #[test]
    fn large_file_totals_refuse_relative_and_encrypted_prefix_overflow() {
        for head_type in [FILE_HEAD, NEWSUB_HEAD] {
            for encrypted in crate::test_features::encryption_cases() {
                let pack_size = u64::MAX - 41;
                let mut header = vec![0; 41];
                header[2] = head_type;
                header[3..5].copy_from_slice(&(LONG_BLOCK | FHD_LARGE).to_le_bytes());
                header[5..7].copy_from_slice(&41u16.to_le_bytes());
                header[7..11].copy_from_slice(&(pack_size as u32).to_le_bytes());
                header[24] = 29;
                header[25] = 0x30;
                header[26..28].copy_from_slice(&1u16.to_le_bytes());
                header[32..36].copy_from_slice(&((pack_size >> 32) as u32).to_le_bytes());
                header[40] = b'x';
                test_write_header_crc(&mut header, 0);
                let mut bytes = RAR15_SIGNATURE.to_vec();
                test_write_main_header(&mut bytes, if encrypted { MHD_PASSWORD } else { 0 });
                if encrypted {
                    #[cfg(feature = "encryption")]
                    {
                        header.resize(48, 0);
                        crate::crypto::rar30::Rar30Cipher::new(b"pw", Some([0; 8]))
                            .unwrap()
                            .encrypt_in_place(&mut header)
                            .unwrap();
                        bytes.extend_from_slice(&[0; 8]);
                    }
                }
                bytes.extend_from_slice(&header);
                let options = crate::ArchiveReadOptions::with_password(b"pw");
                let result = Archive::parse_with_options(&bytes, options);
                // On 64-bit, plain relative FILE size fits exactly, but the
                // containing archive offset (or encrypted physical prefix) does not.
                let expected = if usize::BITS == 32 && !encrypted {
                    "RAR 1.5 packed file size overflows usize"
                } else {
                    "RAR 1.5 block size overflows usize"
                };
                assert!(
                    matches!(result, Err(Error::InvalidHeader(message)) if message == expected),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_source_failures_are_preserved_after_successful_parsing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct FailingSource {
            bytes: std::io::Cursor<Vec<u8>>,
            fail: Arc<AtomicBool>,
        }
        impl Read for FailingSource {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                if self.fail.load(Ordering::Relaxed) {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "recovery source denied",
                    ))
                } else {
                    self.bytes.read(bytes)
                }
            }
        }
        impl std::io::Seek for FailingSource {
            fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
                self.bytes.seek(from)
            }
        }
        for bytes in [
            &include_bytes!("../tests/fixtures/rar15_40/rar250_protect_head_rr1.rar")[..],
            &include_bytes!("../tests/fixtures/rar15_40/rar300/with_recovery_rar300.rar")[..],
        ] {
            let fail = Arc::new(AtomicBool::new(false));
            let source = crate::source::ReaderSource::new(FailingSource {
                bytes: std::io::Cursor::new(bytes.to_vec()),
                fail: fail.clone(),
            })
            .unwrap();
            let archive = Archive::parse_seekable(
                source.cursor(),
                bytes.len() as u64,
                0,
                ArchiveSource::Reader(source),
                crate::ArchiveReadOptions::new(),
            )
            .unwrap();
            fail.store(true, Ordering::Relaxed);
            assert!(
                matches!(archive.repair_protect_head(), Err(Error::Io(error))
                if error.kind == std::io::ErrorKind::PermissionDenied && error.message == "recovery source denied")
            );
        }
        let archive = preservation_seed(ArchiveVersion::Rar29);
        assert!(matches!(
            archive.repair_protect_head(),
            Err(Error::InvalidHeader(
                "RAR 2.x archive does not contain a PROTECT_HEAD recovery record"
            ))
        ));
    }

    #[test]
    fn complete_header_crc_failures_survive_plain_and_encrypted_adapters() {
        for encrypted in crate::test_features::encryption_cases() {
            for corrupt in [false, true] {
                let mut bytes = RAR15_SIGNATURE.to_vec();
                test_write_main_header(&mut bytes, if encrypted { MHD_PASSWORD } else { 0 });
                let mut header = vec![0; 7];
                header[2] = ENDARC_HEAD;
                header[5..7].copy_from_slice(&7u16.to_le_bytes());
                test_write_header_crc(&mut header, 0);
                if corrupt {
                    header[0] ^= 1;
                }
                if encrypted {
                    #[cfg(feature = "encryption")]
                    {
                        header.resize(16, 0);
                        crate::crypto::rar30::Rar30Cipher::new(b"pw", Some([0; 8]))
                            .unwrap()
                            .encrypt_in_place(&mut header)
                            .unwrap();
                        bytes.extend_from_slice(&[0; 8]);
                    }
                }
                bytes.extend_from_slice(&header);
                let options = crate::ArchiveReadOptions::with_password(b"pw");
                let result = Archive::parse_with_options(&bytes, options);
                if corrupt && encrypted {
                    assert!(
                        matches!(result, Err(Error::WrongPasswordOrCorruptData)),
                        "{result:?}"
                    );
                } else if corrupt {
                    assert!(
                        matches!(
                            result,
                            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 { .. }))
                        ),
                        "{result:?}"
                    );
                } else {
                    assert!(matches!(result.unwrap().blocks.last(), Some(Block::End(_))));
                }
            }
        }
    }

    #[test]
    fn rev3_volumes_are_described_by_their_trailer_or_old_style_name() {
        let parse = |name: &str, bytes: &[u8]| {
            Rev3Volume::parse(Some(Path::new(name)), bytes.to_vec())
                .map(|rev| (rev.index, rev.recovery_count, rev.data_count, rev.payload))
        };
        let mut bytes = b"recovery payload".to_vec();
        bytes.extend_from_slice(&[3, 1, 1]);
        let crc = crc32(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        let mut payload = b"recovery payload".to_vec();
        payload.extend_from_slice(&[0; 7]);
        assert_eq!(parse("unnamed.rev", &bytes), Ok((1, 2, 4, payload)));
        bytes[0] ^= 1;
        assert!(parse("unnamed.rev", &bytes).is_err());
        assert_eq!(parse("set_4_2_1.rev", &bytes), Ok((0, 2, 4, bytes.clone())));
        assert!(parse("unnamed.rev", b"short").is_err());
        // Four zeros are their own CRC, but hold no trailer.
        assert!(!Rev3Volume::has_trailer(&[0; 4]));
        for (name, expected) in [
            ("set_4_2_1.rev", Some((4, 2, 1))),
            ("4_2_1.rev", Some((4, 2, 1))),
            ("set9.part4_2_1.rev", Some((4, 2, 1))),
            ("set_255_255_255.rev", Some((255, 255, 255))),
            ("set_0_2_1.rev", None),
            ("set_256_2_1.rev", None),
            ("set_4_2.rev", None),
            ("set.rev", None),
            ("set_24_12_22.part1.rev", None),
            ("set_4_2_1a.rev", None),
            ("set__2_1.rev", None),
            ("123.rev", None),
            (".rev", None),
            ("set_999999999999999999999999999999_2_1.rev", None),
            ("/", None),
        ] {
            assert_eq!(old_style_rev_numbers(Path::new(name)), expected, "{name}");
        }
    }

    #[cfg(feature = "recovery")]
    fn rev_fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/rar15_40/rar300")
                .join(name),
        )
        .unwrap()
    }

    /// The four volumes of a recovery volume fixture set.
    #[cfg(feature = "recovery")]
    fn rev_set(style: &str) -> Vec<Vec<u8>> {
        (1..=4)
            .map(|part| rev_fixture(&format!("rev_{style}.part{part}.rar")))
            .collect()
    }

    #[cfg(feature = "recovery")]
    type Repaired = Result<Vec<(VolumeRepairState, Vec<u8>)>>;

    /// Repairs a set, each recovery volume given with its index.
    #[cfg(feature = "recovery")]
    fn repair_rev3(
        volumes: &[Option<&[u8]>],
        count: usize,
        recovery: &[(usize, &[u8])],
    ) -> Repaired {
        let mut out = Vec::new();
        repair_rev3_volumes_with_states_to(volumes, count, recovery, |index, state, bytes| {
            assert_eq!(index, out.len());
            out.push((state, bytes.to_vec()));
            Ok(())
        })
        .inspect_err(|_| assert!(out.is_empty(), "nothing is written before a failure"))?;
        Ok(out)
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn end_block_crc_checks_the_volume_before_it() {
        for mut volume in rev_set("newstyle") {
            let len = volume.len();
            assert_eq!(check_rev3_volume(&volume), (VolumeCheck::Intact, len));
            volume.extend([0; 40]);
            assert_eq!(check_rev3_volume(&volume), (VolumeCheck::Intact, len));
            volume[len + 3] = 1;
            assert_eq!(
                check_rev3_volume(&volume),
                (VolumeCheck::Unchecked, len + 40)
            );
            volume.truncate(len);
            // The signature, a header, the packed data and the end block itself.
            for at in [0, 25, len / 2, len - 1] {
                volume[at] ^= 0x10;
                assert_eq!(check_rev3_volume(&volume).0, VolumeCheck::Damaged, "{at}");
                volume[at] ^= 0x10;
            }
            assert_eq!(
                check_rev3_volume(&volume[..len - 1]).0,
                VolumeCheck::Damaged
            );
            assert_eq!(
                check_rev3_volume(&volume[..len / 2]).0,
                VolumeCheck::Damaged
            );
        }
        for volume in rev_set("oldstyle") {
            assert_eq!(
                check_rev3_volume(&volume),
                (VolumeCheck::Unchecked, volume.len())
            );
        }
        // Encrypted headers hide the end block.
        let volume = rev_fixture("header_encrypted_multivol_rar300.r00");
        assert_eq!(
            check_rev3_volume(&volume),
            (VolumeCheck::Unchecked, volume.len())
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn rev3_repair_rebuilds_the_volumes_it_finds_damaged() {
        use crate::recovery::rar3::{recovery_volumes_for, Error as Rev3Error};
        use crate::VolumeRepairState::{Intact, Rebuilt, Unchecked};

        let disagree = Err(Error::Rar3Recovery(Rev3Error::VolumesDisagree));
        let too_many = Err(Error::Rar3Recovery(Rev3Error::TooManyErasures));
        for style in ["newstyle", "oldstyle"] {
            let good = rev_set(style);
            let refs: Vec<_> = good.iter().map(Vec::as_slice).collect();
            let parity = recovery_volumes_for(&refs, 2);
            let rev = |index: usize| (index, parity[index].as_slice());
            let mut bad = good[1].clone();
            bad[1024] ^= 0x20;
            let mut zeroed = good[1].clone();
            zeroed[refs[1].len() - 20..].fill(0);
            let checkable = style == "newstyle";
            let given = |second, last| [Some(refs[0]), second, Some(refs[2]), last];
            let expect = |states: [VolumeRepairState; 4]| -> Repaired {
                Ok(states.into_iter().zip(good.clone()).collect())
            };
            let alone = if checkable { Intact } else { Unchecked };

            // Nothing wrong.
            let all = given(Some(refs[1]), Some(refs[3]));
            assert_eq!(repair_rev3(&all, 2, &[rev(0)]), expect([Intact; 4]));
            assert_eq!(repair_rev3(&all, 2, &[rev(0), rev(1)]), expect([Intact; 4]));

            // One missing, which takes the only recovery volume.
            let missing = given(None, Some(refs[3]));
            assert_eq!(
                repair_rev3(&missing, 2, &[rev(0)]),
                expect([alone, Rebuilt, alone, alone])
            );

            // One damaged.
            let damaged = given(Some(&bad), Some(refs[3]));
            let rebuilt = expect([Intact, Rebuilt, Intact, Intact]);
            assert_eq!(repair_rev3(&damaged, 2, &[rev(0), rev(1)]), rebuilt);
            assert_eq!(
                repair_rev3(&damaged, 2, &[rev(1)]),
                if checkable {
                    rebuilt.clone()
                } else {
                    disagree.clone()
                }
            );

            // One whose end block never came.
            if checkable {
                let volumes = given(Some(&zeroed), Some(refs[3]));
                assert_eq!(repair_rev3(&volumes, 2, &[rev(1)]), rebuilt);
            }

            // One damaged and one missing.
            let both = given(Some(&bad), None);
            assert_eq!(
                repair_rev3(&both, 2, &[rev(0), rev(1)]),
                if checkable {
                    expect([Intact, Rebuilt, Intact, Rebuilt])
                } else {
                    disagree.clone()
                }
            );
            if checkable {
                assert_eq!(repair_rev3(&both, 2, &[rev(1)]), too_many);
            }

            // A damaged recovery volume, with one to spare and with every
            // volume there.
            let mut bad_rev = parity[0].clone();
            bad_rev[500] ^= 1;
            assert_eq!(
                repair_rev3(&missing, 2, &[(0, &bad_rev), rev(1)]),
                disagree.clone()
            );
            assert_eq!(
                repair_rev3(&all, 2, &[(0, &bad_rev), rev(1)]),
                expect([Intact; 4])
            );
        }
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn rev3_repair_keeps_volumes_with_encrypted_headers_as_given() {
        use crate::recovery::rar3::{recovery_volumes_for, Error as Rev3Error};
        use crate::VolumeRepairState::{Intact, Rebuilt, Unchecked};

        let first = rev_fixture("header_encrypted_multivol_rar300.rar");
        let last = rev_fixture("header_encrypted_multivol_rar300.r00");
        assert!(last.len() < first.len());
        let parity = recovery_volumes_for(&[&first, &last], 3);
        let rev = |index: usize| (index, parity[index].as_slice());

        assert_eq!(
            repair_rev3(&[None, Some(&last)], 3, &[rev(1)]).unwrap(),
            [(Rebuilt, first.clone()), (Unchecked, last.clone())]
        );
        assert_eq!(
            repair_rev3(&[None, Some(&last)], 3, &[rev(1), rev(2)]).unwrap(),
            [(Rebuilt, first.clone()), (Intact, last.clone())]
        );
        let mut bad = first.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            repair_rev3(&[Some(&bad), Some(&last)], 3, &[rev(0), rev(1)]).unwrap(),
            [(Rebuilt, first), (Intact, last.clone())]
        );
        assert_eq!(
            repair_rev3(&[Some(&bad), Some(&last)], 3, &[rev(0)]),
            Err(Error::Rar3Recovery(Rev3Error::VolumesDisagree))
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn rev3_repair_preserves_reconstruction_and_publication_failures() {
        let mut calls = 0;
        let error = repair_rev3_volumes_to(&[], 1, &[(0, b"data")], |_, _| {
            calls += 1;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(
            error,
            Error::Rar3Recovery(crate::recovery::rar3::Error::InvalidCodewordSize)
        ));
        assert_eq!(calls, 0);

        let set = rev_set("newstyle");
        let volumes: Vec<_> = set.iter().map(|volume| Some(volume.as_slice())).collect();
        let parity = rev_fixture("rev_newstyle.part1.rev");
        let error = repair_rev3_volumes_to(&volumes, 2, &[(0, &parity)], |index, bytes| {
            calls += 1;
            assert_eq!(index, 0);
            assert_eq!(bytes, set[0]);
            Err(
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "publication denied")
                    .into(),
            )
        })
        .unwrap_err();
        assert!(
            matches!(error, Error::Io(ref source) if source.kind == std::io::ErrorKind::PermissionDenied && source.message == "publication denied")
        );
        assert_eq!(calls, 1, "publication stops at the failing volume");
        let mut published = Vec::new();
        repair_rev3_volumes_to(&volumes, 2, &[(0, &parity)], |index, bytes| {
            assert_eq!(index, published.len());
            published.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(published, set);
    }

    #[test]
    fn preservation_refuses_unsafe_unicode_names_and_independent_fallbacks() {
        for unsafe_decoded in [false, true] {
            let mut archive = preservation_seed(ArchiveVersion::Rar29);
            let file = preservation_file(&mut archive);
            if unsafe_decoded {
                file.name = b"../entry".to_vec();
                file.unicode_name = Some(b"../entry\0".to_vec());
            } else {
                let mut raw = crate::filename::encode_legacy_unicode(b"entry").unwrap();
                // Full UTF-16 commands leave the decoded name independent of this fallback.
                raw[..5].copy_from_slice(b"/evil");
                assert_eq!(decode_file_name(&raw, FHD_UNICODE), b"entry");
                file.unicode_name = Some(raw);
            }
            assert!(archive
                .rewrite_preservation_issues()
                .iter()
                .any(|issue| issue.contains("malformed or unsupported legacy Unicode name")));
        }
    }

    #[test]
    fn nested_comment_crc_failure_is_refused() {
        let mut bytes = RAR15_SIGNATURE.to_vec();
        test_write_main_header(&mut bytes, MHD_COMMENT);
        let nested = bytes.len();
        bytes.extend_from_slice(&comment_block(b"note"));
        let main = RAR15_SIGNATURE.len();
        let size = (bytes.len() - main) as u16;
        bytes[main + 5..main + 7].copy_from_slice(&size.to_le_bytes());
        test_write_header_crc(&mut bytes[..main + MAIN_HEADER_SIZE], main);
        for corrupt in [false, true] {
            let mut input = bytes.clone();
            if corrupt {
                input[nested] ^= 1;
            }
            let memory = Archive::parse(&input);
            if corrupt {
                assert!(matches!(
                    memory,
                    Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 { .. }))
                ));
            } else {
                assert_eq!(
                    memory.unwrap().archive_comment().unwrap().as_deref(),
                    Some(&b"note"[..])
                );
            }
        }
    }

    #[test]
    fn edited_archive_comment_range_preserves_source_refusal() {
        let mut builder = crate::Builder::new(ArchiveVersion::Rar15)
            .store(true)
            .comment(Some(b"note".to_vec()));
        builder
            .add_bytes(b"entry".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let mut archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        assert_eq!(
            archive.archive_comment().unwrap().as_deref(),
            Some(&b"note"[..])
        );
        let comment = archive
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::Comment(comment) => Some(comment),
                _ => None,
            })
            .unwrap();
        comment.packed_range = usize::MAX..usize::MAX;
        assert!(matches!(archive.archive_comment(), Err(Error::TooShort)));
    }

    #[cfg(all(target_pointer_width = "32", feature = "encryption"))]
    #[test]
    fn seekable_offsets_above_native_address_size_are_refused() {
        use std::io::{self, Read, Seek, SeekFrom};
        struct HighInput<'a> {
            start: u64,
            position: u64,
            bytes: &'a [u8],
        }
        impl Read for HighInput<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                if !(self.start..self.start + self.bytes.len() as u64).contains(&self.position) {
                    return Ok(0);
                }
                let offset = (self.position - self.start) as usize;
                let length = output.len().min(self.bytes.len() - offset);
                output[..length].copy_from_slice(&self.bytes[offset..offset + length]);
                self.position += length as u64;
                Ok(length)
            }
        }
        impl Seek for HighInput<'_> {
            fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
                match position {
                    SeekFrom::Start(position) => {
                        self.position = position;
                        Ok(position)
                    }
                    _ => Err(io::ErrorKind::Unsupported.into()),
                }
            }
        }
        let mut main = RAR15_SIGNATURE.to_vec();
        test_write_main_header(&mut main, 0);
        for (start, bytes, expected) in [
            (
                u64::from(u32::MAX) - 3,
                &RAR15_SIGNATURE[..],
                "RAR 1.5 block offset overflows usize",
            ),
            (
                u64::from(u32::MAX) - 17,
                &main[..],
                "RAR 1.5 block size overflows usize",
            ),
        ] {
            let result = Archive::parse_seekable(
                HighInput {
                    start,
                    position: 0,
                    bytes,
                },
                start + bytes.len() as u64,
                start as usize,
                ArchiveSource::Memory(Arc::from(&[][..])),
                crate::ArchiveReadOptions::new(),
            );
            assert!(
                matches!(result, Err(Error::InvalidHeader(message)) if message == expected),
                "{result:?}"
            );
        }
        // A complete salt/first AES block may fit the u64 file but leave the
        // address of its (possibly empty) tail beyond native usize.
        let mut header = vec![0; 16];
        header[2] = ENDARC_HEAD;
        header[5..7].copy_from_slice(&7u16.to_le_bytes());
        test_write_header_crc(&mut header[..7], 0);
        Rar30Cipher::new(b"pw", Some([0; 8]))
            .unwrap()
            .encrypt_in_place(&mut header)
            .unwrap();
        let mut bytes = vec![0; 8];
        bytes.extend_from_slice(&header);
        let start = u64::from(u32::MAX) - 10;
        let result = read_encrypted_header_at(
            &mut HighInput {
                start,
                position: 0,
                bytes: &bytes,
            },
            start + bytes.len() as u64,
            start as usize,
            0,
            b"pw",
            false,
            &KeyCache::default(),
            &mut crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new()),
        );
        assert!(matches!(
            result,
            Err(Error::InvalidHeader("RAR 1.5 block offset overflows usize"))
        ));
    }

    /// Issue #489: such a block is passed over, like other malformed ones.
    #[test]
    fn protection_header_without_a_declared_data_size_is_skipped() {
        let mut bytes = RAR15_SIGNATURE.to_vec();
        test_write_main_header(&mut bytes, 0);
        let start = bytes.len();
        let mut header = vec![0; 26];
        header[2] = PROTECT_HEAD;
        header[5..7].copy_from_slice(&26u16.to_le_bytes());
        bytes.extend_from_slice(&header);
        test_write_header_crc(&mut bytes, start);
        let result = Archive::parse(&bytes);
        let archive = result.unwrap();
        let skipped = archive.skipped_blocks();
        assert_eq!(skipped.len(), 1);
        assert_eq!(
            (skipped[0].offset, skipped[0].reason),
            (start as u64, "RAR 2.x recovery header is missing data size")
        );
        assert!(matches!(archive.blocks[..], [Block::Unknown(_)]));
    }

    #[test]
    fn maximum_large_packed_size_is_refused_before_payload_access() {
        let mut bytes = RAR15_SIGNATURE.to_vec();
        test_write_main_header(&mut bytes, 0);
        let start = bytes.len();
        let mut header = vec![0; 41];
        header[2] = FILE_HEAD;
        header[3..5].copy_from_slice(&(LONG_BLOCK | FHD_LARGE).to_le_bytes());
        header[5..7].copy_from_slice(&41u16.to_le_bytes());
        header[7..11].copy_from_slice(&u32::MAX.to_le_bytes());
        header[24] = 29;
        header[25] = 0x30;
        header[26..28].copy_from_slice(&1u16.to_le_bytes());
        header[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        header[40] = b'x';
        bytes.extend_from_slice(&header);
        test_write_header_crc(&mut bytes, start);
        let result = Archive::parse(&bytes);
        let expected = if usize::BITS == 32 {
            // The low u32 payload plus its header already exceeds usize.
            "RAR 1.5 block size overflows usize"
        } else {
            "RAR 1.5 packed file size overflows usize"
        };
        assert!(
            matches!(
                result,
                Err(Error::InvalidHeader(message)) if message == expected
            ),
            "expected {expected}, got {result:?}"
        );
    }

    #[test]
    fn sfx_payload_ranges_agree_for_plain_and_encrypted_headers() {
        for encrypted in crate::test_features::encryption_cases() {
            let mut builder = crate::Builder::new(if encrypted {
                ArchiveVersion::Rar30
            } else {
                ArchiveVersion::Rar29
            })
            .store(true)
            .password(encrypted.then(|| b"secret".to_vec()))
            .header_encryption(encrypted);
            builder
                .add_bytes(
                    b"payload".to_vec(),
                    b"sfx payload bytes".to_vec(),
                    None,
                    None,
                )
                .unwrap();
            let mut bytes = vec![0; 19];
            bytes.extend_from_slice(&builder.to_bytes().unwrap());
            let options = crate::ArchiveReadOptions::with_optional_password(
                encrypted.then_some(&b"secret"[..]),
            );
            let memory = Archive::parse_with_options(&bytes, options).unwrap();
            assert_eq!(memory.sfx_offset, 19);
            let mut output = Vec::new();
            memory
                .files()
                .next()
                .unwrap()
                .write_stored_to(&memory, options.password, &mut output)
                .unwrap();
            assert_eq!(output, b"sfx payload bytes");
        }
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn edited_public_recovery_ranges_keep_typed_refusals() {
        let old = Archive::parse(include_bytes!(
            "../tests/fixtures/rar15_40/rar250_protect_head_rr1.rar"
        ))
        .unwrap();
        let mut out_of_source = old.clone();
        let protect = out_of_source
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::Protect(protect) => Some(protect),
                _ => None,
            })
            .unwrap();
        protect.data_range = usize::MAX..usize::MAX;
        assert!(matches!(
            out_of_source.repair_protect_head(),
            Err(Error::TooShort)
        ));
        let mut overflow = old;
        overflow.sfx_offset = usize::MAX;
        assert!(matches!(
            overflow.repair_protect_head(),
            Err(Error::InvalidHeader(
                "RAR 2.x protected sector range overflows"
            ))
        ));

        let mut modern = Archive::parse(include_bytes!(
            "../tests/fixtures/rar15_40/rar300/with_recovery_rar300.rar"
        ))
        .unwrap();
        modern.sfx_offset = 1;
        let recovery = modern
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::NewSub(sub) if sub.kind == NewSubKind::RecoveryRecord => Some(sub),
                _ => None,
            })
            .unwrap();
        recovery.file.block.offset = usize::MAX;
        assert!(matches!(
            modern.repair_protect_head(),
            Err(Error::InvalidHeader(
                "RAR 3.x recovery protected range overflows"
            ))
        ));
    }

    #[test]
    fn comment_decoders_preserve_limits_and_each_cancellation_checkpoint() {
        let text = b"checkpoint comment";
        for (version, method, packed) in [
            (15, 0x30, text.to_vec()),
            (
                15,
                0x31,
                crate::codec::rar13::unpack15_encode(text).unwrap(),
            ),
            (
                20,
                0x31,
                crate::codec::rar20::unpack20_encode(text).unwrap(),
            ),
            (
                26,
                0x31,
                crate::codec::rar20::unpack20_encode(text).unwrap(),
            ),
        ] {
            let mut block = block_header_with(0);
            block.head_type = COMM_HEAD;
            block.head_size = COMMENT_HEADER_SIZE as u16;
            let comment = CommentHeader {
                block,
                unp_size: text.len() as u16,
                unp_ver: version,
                method,
                comment_crc: (crc32(text) & 0xffff) as u16,
                packed_range: 0..packed.len(),
            };
            let mut budget =
                crate::output_limit::OutputBudget::new(crate::ArchiveReadOptions::new());
            assert_eq!(
                comment
                    .decode_with_allowance(&packed, &mut budget, &Allowance::default())
                    .unwrap(),
                text
            );
            let mut limited = crate::output_limit::OutputBudget::new(
                crate::ArchiveReadOptions::new().with_max_member_output_bytes(0),
            );
            assert!(matches!(
                comment
                    .decode_with_allowance(&packed, &mut limited, &Allowance::default())
                    .unwrap_err()
                    .root_cause(),
                Error::LimitExceeded(crate::LimitDetail {
                    kind: crate::LimitKind::MemberOutput,
                    ..
                })
            ));
            let mut completed = false;
            for checks in 0..128 {
                let token = crate::ReadCancellation::new();
                let mut budget = crate::output_limit::OutputBudget::new(
                    crate::ArchiveReadOptions::new().with_cancellation(&token),
                );
                budget.control.cancel_after_checks(checks);
                match comment.decode_with_allowance(&packed, &mut budget, &Allowance::default()) {
                    Ok(output) => {
                        assert_eq!(output, text);
                        assert!(checks > 2);
                        completed = true;
                        break;
                    }
                    Err(error) => assert!(
                        matches!(error.root_cause(), Error::Cancelled),
                        "version {version}, check {checks}: {error:?}"
                    ),
                }
            }
            assert!(
                completed,
                "version {version}: checkpoint sweep did not finish"
            );
        }
    }

    #[test]
    fn file_comment_rejects_a_complete_but_undersized_comment_header() {
        let mut file = file_header_with(FHD_COMMENT);
        file.file_comment = comment_block(b"note");
        file.file_comment[5..7].copy_from_slice(&12u16.to_le_bytes());
        test_write_header_crc(&mut file.file_comment[..12], 0);
        assert!(matches!(
            file.file_comment(),
            Err(Error::InvalidHeader("RAR 1.5 comment header is too short"))
        ));
    }

    #[test]
    fn directory_callbacks_preserve_failure_and_cancellation_in_both_extractors() {
        let mut builder = crate::Builder::new(ArchiveVersion::Rar29);
        builder
            .add_directory(b"directory".to_vec(), None, None)
            .unwrap();
        let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        for parallel in [false, true] {
            for cancel in [false, true] {
                let token = crate::ReadCancellation::new();
                let mut calls = 0;
                let open = |meta: &ExtractedEntryMeta| -> Result<Box<dyn Write>> {
                    calls += 1;
                    assert!(meta.is_directory);
                    assert_eq!(meta.name, b"directory");
                    if cancel {
                        token.cancel();
                        Ok(Box::new(std::io::sink()))
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "directory refused",
                        )
                        .into())
                    }
                };
                let options = crate::ArchiveReadOptions::new().with_cancellation(&token);
                let error = if parallel {
                    archive.extract_to_parallel_buffered(options, open)
                } else {
                    archive.extract_to(options, open)
                }
                .unwrap_err();
                if cancel {
                    assert!(matches!(error.root_cause(), Error::Cancelled));
                } else {
                    assert!(
                        matches!(error.root_cause(), Error::Io(error) if error.kind == std::io::ErrorKind::PermissionDenied && error.message == "directory refused")
                    );
                }
                assert_eq!(calls, 1);
            }
        }
    }

    #[test]
    fn block_prefix_truncation_returns_too_short_before_field_decoding() {
        let bytes = stored_archive_bytes(b"member", b"payload");
        let file = Archive::parse(&bytes)
            .unwrap()
            .files()
            .next()
            .unwrap()
            .clone();
        let header =
            &bytes[file.block.offset..file.block.offset + usize::from(file.block.head_size)];
        for prefix in 0..header.len() {
            assert!(matches!(
                parse_block_header(&header[..prefix], 0),
                Err(Error::TooShort)
            ));
        }
        assert_eq!(
            parse_block_header(header, 0).unwrap().head_size,
            file.block.head_size
        );
    }

    #[test]
    fn incomplete_large_size_fields_are_refused() {
        for head_type in [FILE_HEAD, NEWSUB_HEAD] {
            for size in 32u16..=40 {
                let mut bytes = RAR15_SIGNATURE.to_vec();
                test_write_main_header(&mut bytes, 0);
                let start = bytes.len();
                let mut header = vec![0; usize::from(size)];
                header[2] = head_type;
                header[3..5].copy_from_slice(&(LONG_BLOCK | FHD_LARGE).to_le_bytes());
                header[5..7].copy_from_slice(&size.to_le_bytes());
                header[24] = 29;
                header[25] = 0x30;
                bytes.extend_from_slice(&header);
                test_write_header_crc(&mut bytes, start);
                let memory = Archive::parse(&bytes);
                if size < 40 {
                    assert!(matches!(memory, Err(Error::TooShort)), "size {size}");
                } else {
                    memory.unwrap();
                }
            }
        }
    }

    #[test]
    fn seekable_parser_preserves_failures_at_each_input_operation() {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        struct FaultReader {
            input: Cursor<Vec<u8>>,
            operations: Arc<AtomicUsize>,
            fail_at: usize,
            cancellation: Option<crate::ReadCancellation>,
        }
        impl FaultReader {
            fn check(&self) -> io::Result<()> {
                let operation = self.operations.fetch_add(1, Ordering::Relaxed);
                if operation == self.fail_at {
                    if let Some(token) = &self.cancellation {
                        token.cancel();
                        return Ok(());
                    }
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "input fault",
                    ))
                } else {
                    Ok(())
                }
            }
        }
        impl Read for FaultReader {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.check()?;
                self.input.read(output)
            }
        }
        impl Seek for FaultReader {
            fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
                self.check()?;
                self.input.seek(position)
            }
        }

        let mut cases = Vec::new();
        for (target, encrypted) in [
            (ArchiveVersion::Rar15, false),
            (ArchiveVersion::Rar20, false),
            (ArchiveVersion::Rar29, false),
            #[cfg(feature = "encryption")]
            (ArchiveVersion::Rar30, true),
            #[cfg(feature = "encryption")]
            (ArchiveVersion::Rar40, true),
        ] {
            let mut builder = crate::Builder::new(target)
                .store(true)
                .comment(Some(b"archive comment".to_vec()))
                .password(encrypted.then(|| b"secret".to_vec()))
                .header_encryption(encrypted);
            builder
                .add_bytes(b"member".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            cases.push((builder.to_bytes().unwrap(), encrypted));
        }
        // Historical recovery records cannot be produced by the legacy writer.
        for bytes in [
            &include_bytes!("../tests/fixtures/rar15_40/rar250_protect_head_rr1.rar")[..],
            &include_bytes!("../tests/fixtures/rar15_40/rar300/with_recovery_rar300.rar")[..],
        ] {
            cases.push((bytes.to_vec(), false));
        }
        for (bytes, encrypted) in cases {
            let options = if encrypted {
                crate::ArchiveReadOptions::with_password(b"secret")
            } else {
                crate::ArchiveReadOptions::new()
            };
            let expected = Archive::parse_with_options(&bytes, options).unwrap();
            let operations = Arc::new(AtomicUsize::new(0));
            let parse = |fail_at, cancellation: Option<&crate::ReadCancellation>| {
                operations.store(0, Ordering::Relaxed);
                Archive::parse_seekable(
                    FaultReader {
                        input: Cursor::new(bytes.clone()),
                        operations: operations.clone(),
                        fail_at,
                        cancellation: cancellation.cloned(),
                    },
                    bytes.len() as u64,
                    0,
                    ArchiveSource::Memory(Arc::from(bytes.clone())),
                    cancellation.map_or(options, |token| options.with_cancellation(token)),
                )
            };
            let archive = parse(usize::MAX, None).unwrap();
            assert_eq!(archive.blocks, expected.blocks);
            assert_eq!(
                archive
                    .archive_comment_with_password(options.password)
                    .unwrap(),
                expected
                    .archive_comment_with_password(options.password)
                    .unwrap()
            );
            let count = operations.load(Ordering::Relaxed);
            let cancelled = crate::ReadCancellation::new();
            cancelled.cancel();
            assert!(matches!(
                parse(usize::MAX, Some(&cancelled))
                    .unwrap_err()
                    .root_cause(),
                Error::Cancelled
            ));
            assert_eq!(operations.load(Ordering::Relaxed), 0);
            assert!(count > 0);
            for operation in 0..count {
                let error = parse(operation, None).unwrap_err();
                match error.root_cause() {
                    Error::Io(error) => {
                        assert_eq!(error.kind, io::ErrorKind::PermissionDenied);
                        assert_eq!(error.message, "input fault");
                    }
                    error => panic!("operation {operation}: {error:?}"),
                }
                assert_eq!(operations.load(Ordering::Relaxed), operation + 1);
                let token = crate::ReadCancellation::new();
                let error = parse(operation, Some(&token)).unwrap_err();
                assert!(matches!(error.root_cause(), Error::Cancelled));
                assert_eq!(operations.load(Ordering::Relaxed), operation + 1);
            }
        }
    }

    #[test]
    fn audit_nested_comments_and_time_fields_preserve_legacy_admission() {
        let mut time = file_header_with(0);
        time.ext_time = 0x0800u16.to_le_bytes().to_vec();
        assert_eq!(time.mtime_refinement(), None);
        for (kind, size) in [(COMM_HEAD, 13u16), (COMM_HEAD, 12), (0x7f, 13)] {
            let mut bytes = RAR15_SIGNATURE.to_vec();
            test_write_main_header(&mut bytes, MHD_COMMENT);
            let nested_start = bytes.len();
            bytes.extend_from_slice(&comment_block(b""));
            bytes[nested_start + 2] = kind;
            bytes[nested_start + 5..nested_start + 7].copy_from_slice(&size.to_le_bytes());
            let main_start = RAR15_SIGNATURE.len();
            let main_len = (bytes.len() - main_start) as u16;
            bytes[main_start + 5..main_start + 7].copy_from_slice(&main_len.to_le_bytes());
            test_write_header_crc(&mut bytes[..main_start + 13], main_start);
            let seekable = Archive::parse_seekable(
                std::io::Cursor::new(&bytes),
                bytes.len() as u64,
                0,
                ArchiveSource::Memory(std::sync::Arc::from(bytes.clone())),
                crate::ArchiveReadOptions::new(),
            )
            .unwrap();
            assert_eq!(
                seekable.blocks.len(),
                usize::from(kind == COMM_HEAD && size == 13)
            );
        }
        assert!(matches!(
            Archive::parse_with_options(
                RAR15_SIGNATURE,
                crate::ArchiveReadOptions::new().with_max_header_bytes(100),
            ),
            Err(Error::TooShort)
        ));
    }

    #[test]
    fn short_comment_blocks_are_refused_and_unknown_blocks_kept() {
        for (kind, size, add_size) in [
            (COMM_HEAD, 13u16, 0u32),
            (0x7f, 11, 0),
            (0x7f, 11, 1),
            (COMM_HEAD, 12, 0),
        ] {
            let mut bytes = RAR15_SIGNATURE.to_vec();
            test_write_main_header(&mut bytes, 0);
            let start = bytes.len();
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.push(kind);
            bytes.extend_from_slice(&0x8000u16.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
            bytes.extend_from_slice(&add_size.to_le_bytes());
            bytes.resize(start + usize::from(size), 0);
            test_write_header_crc(&mut bytes, start);
            let memory = Archive::parse(&bytes);
            assert_eq!(
                memory.is_err(),
                size < 13 && kind == COMM_HEAD,
                "type {kind:x}, size {size}, data {add_size}"
            );
        }
    }

    fn test_write_main_header(out: &mut Vec<u8>, flags: u16) {
        let start = out.len();
        out.extend_from_slice(&0u16.to_le_bytes());
        out.push(MAIN_HEAD);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&13u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        test_write_header_crc(out, start);
    }

    fn test_write_header_crc(out: &mut [u8], start: usize) {
        let crc = (crc32(&out[start + 2..]) & 0xffff) as u16;
        out[start..start + 2].copy_from_slice(&crc.to_le_bytes());
    }

    fn legacy_auth_block(head_type: u8, head_size: u16) -> Vec<u8> {
        let mut block = vec![0; head_size as usize];
        block[2] = head_type;
        block[5..7].copy_from_slice(&head_size.to_le_bytes());
        block
    }

    /// Issue #489: short old authenticity, signature and recovery blocks, and
    /// a recovery block whose data size doesn't match its header, are passed
    /// over by their declared size and reported.
    #[test]
    fn malformed_optional_legacy_blocks_are_skipped_and_reported() {
        const SHORT_AUTH: &str = "RAR legacy authenticity block is too short";
        let mut bytes = RAR15_SIGNATURE.to_vec();
        test_write_main_header(&mut bytes, 0);
        let mut expected = Vec::new();
        for (head_type, head_size, short) in [
            (0x76, 20, true),
            (0x79, 181, true),
            (0x76, 21, false),
            (0x79, 182, false),
        ] {
            if short {
                expected.push((bytes.len() as u64, head_type, SHORT_AUTH));
            }
            bytes.extend_from_slice(&legacy_auth_block(head_type, head_size));
        }
        // Too short, then one whose data size doesn't add up.
        for (head_size, add_size, reason) in [
            (20u16, 8u32, "RAR 2.x recovery header size is invalid"),
            (
                26,
                2 * 2 + 512 - 1,
                "RAR 2.x recovery data size does not match header",
            ),
        ] {
            let start = bytes.len();
            let mut header = vec![0; usize::from(head_size)];
            header[2] = PROTECT_HEAD;
            header[3..5].copy_from_slice(&LONG_BLOCK.to_le_bytes());
            header[5..7].copy_from_slice(&head_size.to_le_bytes());
            header[7..11].copy_from_slice(&add_size.to_le_bytes());
            if head_size == 26 {
                header[12..14].copy_from_slice(&1u16.to_le_bytes());
                header[14..18].copy_from_slice(&2u32.to_le_bytes());
                header[18..26].copy_from_slice(b"Protect!");
            }
            test_write_header_crc(&mut header, 0);
            bytes.extend_from_slice(&header);
            bytes.resize(bytes.len() + add_size as usize, 0);
            expected.push((start as u64, PROTECT_HEAD, reason));
        }
        let archive = Archive::parse(&bytes).unwrap();
        let skipped: Vec<_> = archive
            .skipped_blocks()
            .iter()
            .map(|skip| (skip.offset, skip.head_type, skip.reason))
            .collect();
        assert_eq!(skipped, expected);
        assert_eq!(archive.blocks.len(), 6);
        assert!(archive
            .blocks
            .iter()
            .all(|block| matches!(block, Block::Unknown(_))));
        assert_eq!(archive.truncation(), None);
        assert_eq!(
            archive.skipped_blocks()[0].to_string(),
            format!(
                "skipped malformed block 0x76 at offset {}: {SHORT_AUTH}",
                expected[0].0
            )
        );
    }

    #[test]
    fn accepts_minimum_legacy_auth_block_sizes_with_bad_crc() {
        assert_eq!(
            parse_block_header(&legacy_auth_block(0x76, 21), 0)
                .unwrap()
                .head_size,
            21
        );
        assert_eq!(
            parse_block_header(&legacy_auth_block(0x79, 182), 0)
                .unwrap()
                .head_size,
            182
        );
    }

    #[test]
    fn parses_fhd_large_high_size_fields_from_file_header() {
        let name = b"large.bin";
        let head_size = 32 + 8 + name.len();
        let mut header = Vec::new();
        header.extend_from_slice(&0u16.to_le_bytes());
        header.push(FILE_HEAD);
        header.extend_from_slice(&(LONG_BLOCK | FHD_LARGE).to_le_bytes());
        header.extend_from_slice(&(head_size as u16).to_le_bytes());
        header.extend_from_slice(&0x89ab_cdefu32.to_le_bytes());
        header.extend_from_slice(&0x7654_3210u32.to_le_bytes());
        header.push(3);
        header.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        header.extend_from_slice(&0x5a21_0000u32.to_le_bytes());
        header.push(29);
        header.push(0x35);
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&0x20u32.to_le_bytes());
        header.extend_from_slice(&1u32.to_le_bytes());
        header.extend_from_slice(&2u32.to_le_bytes());
        header.extend_from_slice(name);

        let block = BlockHeader {
            head_crc: 0,
            head_type: FILE_HEAD,
            flags: LONG_BLOCK | FHD_LARGE,
            head_size: head_size as u16,
            add_size: Some(0x89ab_cdef),
            offset: 0,
        };
        let parsed = parse_file_like_header(&header, block, 0);
        if usize::BITS == 32 {
            assert!(matches!(
                parsed,
                Err(Error::InvalidHeader(
                    "RAR 1.5 packed file size overflows usize"
                ))
            ));
            return;
        }
        let file = parsed.unwrap();

        assert_eq!(file.pack_size, 0x0000_0001_89ab_cdef);
        assert_eq!(file.unp_size, 0x0000_0002_7654_3210);
        assert_eq!(file.name, name);
        assert_eq!(
            file.packed_range,
            head_size..head_size + usize::try_from(0x0000_0001_89ab_cdefu64).unwrap()
        );
    }

    #[test]
    fn file_header_rejects_missing_size_and_overlong_optional_fields() {
        let header = [0u8; 32];
        let mut block = block_header_with(LONG_BLOCK);
        block.head_size = 31;
        assert!(matches!(
            parse_file_like_header(&header, block.clone(), 0),
            Err(Error::InvalidHeader("RAR 1.5 file header is too short"))
        ));

        block.head_size = 32;
        block.flags = 0;
        assert!(matches!(
            parse_file_like_header(&header, block.clone(), 0),
            Err(Error::InvalidHeader(
                "RAR 1.5 file header is missing packed data size"
            ))
        ));

        block.flags = LONG_BLOCK;
        let mut with_name = header;
        with_name[26..28].copy_from_slice(&1u16.to_le_bytes());
        assert!(matches!(
            parse_file_like_header(&with_name, block.clone(), 0),
            Err(Error::InvalidHeader(
                "RAR 1.5 file name extends beyond header"
            ))
        ));

        block.flags |= FHD_SALT;
        assert!(matches!(
            parse_file_like_header(&header, block, 0),
            Err(Error::InvalidHeader(
                "RAR 1.5 salt extends beyond file header"
            ))
        ));
    }

    #[test]
    fn fhd_large_archive_extent_uses_high_packed_size_without_underflowing() {
        let name = b"large-zero-low.bin";
        let head_size = 32 + 8 + name.len();
        let mut archive = Vec::from(RAR15_SIGNATURE);
        test_write_main_header(&mut archive, 0);

        let start = archive.len();
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.push(FILE_HEAD);
        archive.extend_from_slice(&(LONG_BLOCK | FHD_LARGE).to_le_bytes());
        archive.extend_from_slice(&(head_size as u16).to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.push(3);
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0x5a21_0000u32.to_le_bytes());
        archive.push(29);
        archive.push(0x35);
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0x20u32.to_le_bytes());
        archive.extend_from_slice(&1u32.to_le_bytes());
        archive.extend_from_slice(&1u32.to_le_bytes());
        archive.extend_from_slice(name);
        test_write_header_crc(&mut archive, start);

        let result = Archive::parse(&archive);
        if usize::BITS == 32 {
            assert!(
                matches!(
                    result,
                    Err(Error::InvalidHeader(
                        "RAR 1.5 packed file size overflows usize"
                    ))
                ),
                "{result:?}"
            );
        } else {
            assert!(matches!(result, Err(Error::TooShort)), "{result:?}");
        }
    }

    fn block_header_with(flags: u16) -> BlockHeader {
        BlockHeader {
            head_crc: 0,
            head_type: FILE_HEAD,
            flags,
            head_size: 32,
            add_size: None,
            offset: 0,
        }
    }

    fn file_header_with(flags: u16) -> FileHeader {
        FileHeader {
            cut_short: false,
            history_lost: false,
            block: block_header_with(flags),
            pack_size: 0,
            unp_size: 0,
            host_os: 0,
            file_crc: 0,
            file_time: 0,
            unp_ver: 29,
            method: 0x30,
            name: b"entry".to_vec(),
            unicode_name: None,
            attr: 0,
            salt: None,
            file_comment: Vec::new(),
            ext_time: Vec::new(),
            packed_range: 0..0,
        }
    }

    fn main_header_with(flags: u16) -> MainHeader {
        MainHeader {
            head_crc: 0,
            flags,
            head_size: 13,
            reserved1: 0,
            reserved2: 0,
            encrypt_version: None,
        }
    }

    #[test]
    fn main_header_predicates_match_each_flag_bit() {
        let cases = [
            (MHD_VOLUME, MainHeader::is_volume as fn(&MainHeader) -> bool),
            (MHD_COMMENT, MainHeader::has_archive_comment),
            (MHD_SOLID, MainHeader::is_solid),
            (MHD_NEWNUMBERING, MainHeader::uses_new_numbering),
            (MHD_PROTECT, MainHeader::has_recovery_record),
            (MHD_PASSWORD, MainHeader::has_encrypted_headers),
            (MHD_FIRSTVOLUME, MainHeader::is_first_volume),
        ];
        let zero = main_header_with(0);
        for (bit, predicate) in cases {
            assert!(
                !predicate(&zero),
                "expected false when bit {bit:#x} is clear"
            );
            let one = main_header_with(bit);
            assert!(predicate(&one), "expected true when bit {bit:#x} is set");
        }
    }

    #[test]
    fn file_header_flag_predicates_track_each_bit() {
        let cases = [
            (
                FHD_SPLIT_BEFORE,
                FileHeader::is_split_before as fn(&FileHeader) -> bool,
            ),
            (FHD_SPLIT_AFTER, FileHeader::is_split_after),
            (FHD_PASSWORD, FileHeader::is_encrypted),
            (FHD_SOLID, FileHeader::is_solid),
            (FHD_EXTTIME, FileHeader::has_ext_time),
        ];
        let zero = file_header_with(0);
        for (bit, predicate) in cases {
            assert!(
                !predicate(&zero),
                "expected false on FileHeader for bit {bit:#x}"
            );
            let one = file_header_with(bit);
            assert!(
                predicate(&one),
                "expected true on FileHeader for bit {bit:#x}"
            );
        }

        let directory = file_header_with(FHD_DIRECTORY_MASK);
        assert!(directory.is_directory());
        assert!(!file_header_with(0).is_directory());

        let stored = file_header_with(0);
        assert!(stored.is_stored());
        let mut packed = file_header_with(0);
        packed.method = 0x33;
        assert!(!packed.is_stored());
    }

    /// A stored comment block holding `text`, as it sits inside a file header.
    fn comment_block(text: &[u8]) -> Vec<u8> {
        let head_size = (COMMENT_HEADER_SIZE + text.len()) as u16;
        let mut block = vec![0, 0, COMM_HEAD, 0, 0];
        block.extend_from_slice(&head_size.to_le_bytes());
        block.extend_from_slice(&(text.len() as u16).to_le_bytes());
        block.push(15);
        block.push(0x30);
        block.extend_from_slice(&((crc32(text) & 0xffff) as u16).to_le_bytes());
        block.extend_from_slice(text);
        let crc = (crc32(&block[2..COMMENT_HEADER_SIZE]) & 0xffff) as u16;
        block[..2].copy_from_slice(&crc.to_le_bytes());
        block
    }

    #[test]
    fn file_header_comment_decodes_the_nested_comment_block() {
        let mut without_flag = file_header_with(0);
        without_flag.file_comment = comment_block(b"abc");
        assert!(!without_flag.has_file_comment());
        assert_eq!(without_flag.file_comment().unwrap(), None);

        let mut with_flag = file_header_with(FHD_COMMENT);
        with_flag.file_comment = comment_block(b"hey");
        assert!(with_flag.has_file_comment());
        assert_eq!(with_flag.file_comment().unwrap().unwrap(), b"hey");

        let mut empty_flagged = file_header_with(FHD_COMMENT);
        empty_flagged.file_comment.clear();
        assert!(!empty_flagged.has_file_comment());

        let mut truncated = file_header_with(FHD_COMMENT);
        truncated.file_comment = comment_block(b"hey");
        truncated.file_comment.pop();
        assert!(matches!(truncated.file_comment(), Err(Error::TooShort)));

        let mut corrupt = file_header_with(FHD_COMMENT);
        corrupt.file_comment = comment_block(b"hey");
        *corrupt.file_comment.last_mut().unwrap() = b'!';
        assert!(matches!(
            corrupt.file_comment(),
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 { .. }))
        ));

        // The bare size and text RAR 1.3 uses, which this writer emitted by
        // mistake until 0.7.
        let mut bare_size = file_header_with(FHD_COMMENT);
        bare_size.file_comment = vec![3, 0, b'h', b'e', b'y'];
        assert!(bare_size.file_comment().is_err());
    }

    #[test]
    fn file_header_comment_rejects_wrong_block_type_and_unsupported_codec() {
        let mut wrong_type = file_header_with(FHD_COMMENT);
        wrong_type.file_comment = comment_block(b"note");
        wrong_type.file_comment[2] = FILE_HEAD;
        test_write_header_crc(&mut wrong_type.file_comment, 0);
        assert!(matches!(
            wrong_type.file_comment(),
            Err(Error::InvalidHeader(
                "RAR 1.5 file comment is not a comment block"
            ))
        ));

        let mut unsupported = file_header_with(FHD_COMMENT);
        unsupported.file_comment = comment_block(b"note");
        unsupported.file_comment[9] = 29;
        unsupported.file_comment[10] = 0x33;
        let crc = (crc32(&unsupported.file_comment[2..COMMENT_HEADER_SIZE]) & 0xffff) as u16;
        unsupported.file_comment[..2].copy_from_slice(&crc.to_le_bytes());
        let result = unsupported.file_comment();
        assert!(
            matches!(
                result,
                Err(Error::UnsupportedFeature {
                    unpack_version: Some(29),
                    method: Some(0x33),
                    ..
                })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn stored_file_comment_rejects_declared_size_mismatch() {
        let mut header = file_header_with(FHD_COMMENT);
        header.file_comment = comment_block(b"note");
        header.file_comment[7..9].copy_from_slice(&3u16.to_le_bytes());
        let crc = (crc32(&header.file_comment[2..COMMENT_HEADER_SIZE]) & 0xffff) as u16;
        header.file_comment[..2].copy_from_slice(&crc.to_le_bytes());

        assert!(matches!(
            header.file_comment(),
            Err(Error::InvalidHeader(
                "RAR 1.5 stored comment has mismatched packed and unpacked sizes"
            ))
        ));
    }

    #[test]
    fn file_header_name_metadata_and_crc_helpers_describe_entry() {
        let mut header = file_header_with(0);
        header.name = b"r\xc3\xa9sum\xc3\xa9.txt".to_vec();
        header.file_crc = crc32(b"hello");
        header.attr = 0x20;
        header.host_os = 3;
        header.file_time = 0x5a21_0000;

        assert_eq!(header.name_bytes(), b"r\xc3\xa9sum\xc3\xa9.txt");
        assert_eq!(header.name_lossy(), "résumé.txt");
        let meta = header.metadata();
        assert_eq!(meta.name, header.name);
        assert_eq!(meta.attr, 0x20);
        assert_eq!(meta.host_os, 3);
        assert_eq!(meta.file_time, 0x5a21_0000);
        assert!(!meta.is_directory);

        header.verify_crc32(b"hello").unwrap();
        match header.verify_crc32(b"different") {
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { expected, actual })) => {
                assert_eq!(expected, header.file_crc);
                assert_ne!(actual, expected);
            }
            other => panic!("expected a CRC32 mismatch, got {other:?}"),
        }

        let directory = file_header_with(FHD_DIRECTORY_MASK);
        assert!(directory.metadata().is_directory);

        // Garbage bytes still produce a String through lossy decoding.
        let mut garbage = file_header_with(0);
        garbage.name = vec![0xff, 0xfe, b'/', 0x80, b'x'];
        let lossy = garbage.name_lossy();
        assert!(lossy.ends_with("/\u{fffd}x"), "got {lossy:?}");
    }

    #[test]
    fn newsub_header_name_lossy_delegates_to_inner_file_header() {
        let mut file = file_header_with(0);
        file.name = b"CMT".to_vec();
        let sub = NewSubHeader {
            file,
            kind: NewSubKind::ArchiveComment,
        };
        assert_eq!(sub.name_lossy(), "CMT");
        assert_eq!(sub.name_bytes(), b"CMT");
    }

    #[test]
    fn writer_options_constructor_and_default_match_documented_targets() {
        let default = WriterOptions::default();
        assert_eq!(default.target, ArchiveVersion::Rar15);
        assert_eq!(default.features, FeatureSet::store_only());

        let explicit = WriterOptions::new(ArchiveVersion::Rar20, FeatureSet::store_only());
        assert_eq!(explicit.target, ArchiveVersion::Rar20);
        assert_eq!(explicit.features, FeatureSet::store_only());
    }

    fn stored_archive_bytes(name: &[u8], data: &[u8]) -> Vec<u8> {
        write_stored_archive(
            &[StoredEntry {
                name,
                data,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            WriterOptions::default(),
        )
        .unwrap()
    }

    fn preservation_seed(target: ArchiveVersion) -> Archive {
        let mut builder = crate::Builder::new(target).store(true);
        builder
            .add_bytes(b"entry".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.rewrite_preservation_issues().is_empty());
        archive
    }

    fn preservation_file(archive: &mut Archive) -> &mut FileHeader {
        archive
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::File(file) => Some(file),
                _ => None,
            })
            .unwrap()
    }

    fn preservation_comment_seed(target: ArchiveVersion) -> Archive {
        let mut builder = crate::Builder::new(target)
            .store(true)
            .comment(Some(b"archive note".to_vec()));
        builder
            .add_bytes(b"entry".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        builder
            .set_file_comment(b"entry", Some(b"member note".to_vec()))
            .unwrap();
        let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.rewrite_preservation_issues().is_empty());
        archive
    }

    #[test]
    fn preservation_old_comment_envelopes_refuse_unsupported_metadata() {
        let seed = preservation_comment_seed(ArchiveVersion::Rar20);
        let comment = seed
            .blocks
            .iter()
            .find_map(|block| match block {
                Block::Comment(comment) => Some(comment),
                _ => None,
            })
            .unwrap();
        assert!(comment.supports_rewrite());
        type Edit = fn(&mut CommentHeader);
        let edits: &[Edit] = &[
            |c| c.block.head_type = FILE_HEAD,
            |c| c.block.flags = 1,
            |c| c.block.add_size = Some(0),
            |c| c.block.head_size = 12,
            |c| c.unp_size = u16::MAX,
            |c| c.method = 0x36,
            |c| {
                c.method = 0x31;
                c.unp_ver = 29;
            },
        ];
        for edit in edits {
            let mut edited = comment.clone();
            edit(&mut edited);
            assert!(!edited.supports_rewrite(), "{edited:?}");
        }
        for version in [15, 20, 26] {
            let mut supported = comment.clone();
            supported.method = 0x35;
            supported.unp_ver = version;
            assert!(supported.supports_rewrite());
        }
    }

    #[test]
    fn preservation_archive_and_member_comments_report_layout_and_envelope_refusals() {
        let standalone = preservation_comment_seed(ArchiveVersion::Rar20);
        // Standalone comments remain preservable even without MHD_COMMENT.
        let mut unflagged = standalone.clone();
        unflagged.main.flags &= !MHD_COMMENT;
        assert!(unflagged.rewrite_preservation_issues().is_empty());
        let Block::Comment(comment) = &standalone.blocks[0] else {
            unreachable!()
        };
        let mut bytes = standalone
            .source
            .read_range(0..standalone.source.len().unwrap())
            .unwrap();
        let start = RAR15_SIGNATURE.len();
        let size = MAIN_HEADER_SIZE as u16 + comment.block.head_size;
        bytes[start + 3..start + 5]
            .copy_from_slice(&(standalone.main.flags | MHD_COMMENT).to_le_bytes());
        bytes[start + 5..start + 7].copy_from_slice(&size.to_le_bytes());
        test_write_header_crc(&mut bytes[start..start + MAIN_HEADER_SIZE], 0);
        let seed = Archive::parse_owned(bytes).unwrap();
        assert!(seed.rewrite_preservation_issues().is_empty());
        type Edit = fn(&mut Archive);
        let cases: &[(&str, Edit)] = &[
            ("legacy main header settings", |a| {
                a.main.flags &= !MHD_COMMENT
            }),
            ("legacy main header settings", |a| {
                a.main.head_size = MAIN_HEADER_SIZE as u16 + 1
            }),
            ("legacy main header settings", |a| {
                if let Block::Comment(c) = &mut a.blocks[0] {
                    c.block.offset += 1;
                }
            }),
            ("archive comment location", |a| {
                let comment = a.blocks.remove(0);
                a.blocks.push(comment);
            }),
            ("archive comment location", |a| {
                if let Block::Comment(c) = &mut a.blocks[0] {
                    c.method = 0x36;
                }
            }),
            ("duplicate legacy archive comments", |a| {
                a.blocks.insert(1, a.blocks[0].clone())
            }),
            ("file comments have unsupported", |a| {
                preservation_file(a).file_comment.clear()
            }),
            ("file comments have unsupported", |a| {
                let c = &mut preservation_file(a).file_comment;
                c[10] = 0x36;
                test_write_header_crc(&mut c[..COMMENT_HEADER_SIZE], 0);
            }),
            ("file comments have unsupported", |a| {
                preservation_file(a).file_comment.push(0)
            }),
            (
                "embedded legacy file comments with encrypted headers",
                |a| a.main.flags |= MHD_PASSWORD,
            ),
        ];
        for &(expected, edit) in cases {
            let mut archive = seed.clone();
            edit(&mut archive);
            let issues = archive.rewrite_preservation_issues();
            assert!(
                issues.iter().any(|issue| issue.contains(expected)),
                "{expected}: {issues:?}"
            );
        }
    }

    #[test]
    fn preservation_cmt_services_refuse_every_unsupported_metadata_field() {
        let seed = preservation_comment_seed(ArchiveVersion::Rar30);
        let index = seed
            .blocks
            .iter()
            .position(|block| {
                matches!(block,
            Block::NewSub(sub) if sub.kind == NewSubKind::ArchiveComment)
            })
            .unwrap();
        type Edit = fn(&mut FileHeader);
        let edits: &[Edit] = &[
            |f| f.block.flags |= FHD_DIRECTORY_MASK,
            |f| f.block.flags |= FHD_PASSWORD,
            |f| f.block.flags |= 0x0800,
            |f| f.block.head_size += 1,
            |f| f.unp_ver = 20,
            |f| f.method = 0x36,
            |f| f.attr = 1,
            |f| f.host_os = 4,
            |f| f.unp_size = u64::from(u32::MAX) + 1,
        ];
        for edit in edits {
            let mut archive = seed.clone();
            let Block::NewSub(sub) = &mut archive.blocks[index] else {
                unreachable!()
            };
            edit(&mut sub.file);
            assert!(archive
                .rewrite_preservation_issues()
                .iter()
                .any(|issue| issue.contains("legacy CMT service metadata or encryption")));
        }
        let mut late = seed.clone();
        let comment = late.blocks.remove(index);
        late.blocks.push(comment);
        assert!(late
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("legacy CMT service metadata")));
        let mut duplicate = seed.clone();
        duplicate
            .blocks
            .insert(index, duplicate.blocks[index].clone());
        assert!(duplicate
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("duplicate legacy archive comments")));
        let mut unknown = seed;
        let Block::NewSub(sub) = &mut unknown.blocks[index] else {
            unreachable!()
        };
        sub.kind = NewSubKind::Unknown(b"future".to_vec());
        assert!(unknown
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("legacy recovery or other service records")));
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn preservation_accepts_encrypted_cmt_with_its_declared_salt() {
        let mut builder = crate::Builder::new(ArchiveVersion::Rar30)
            .store(true)
            .comment(Some(b"archive note".to_vec()))
            .archive_comment_password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"entry".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        let comment = archive
            .new_subs()
            .find(|sub| sub.kind == NewSubKind::ArchiveComment)
            .unwrap();
        assert!(comment.file.is_encrypted());
        assert!(comment.file.salt.is_some());
        assert!(archive.rewrite_preservation_issues().is_empty());
    }

    #[test]
    fn preservation_accepts_unicode_names_and_consistent_compressed_solid_members() {
        let mut builder = crate::Builder::new(ArchiveVersion::Rar29)
            .solid(true)
            .compression_level(Some(1));
        for name in [b"entry".as_slice(), b"second"] {
            builder
                .add_bytes(name.to_vec(), b"payload".repeat(50), None, None)
                .unwrap();
        }
        builder
            .set_legacy_unicode_name(
                b"entry",
                crate::filename::encode_legacy_unicode(b"entry").unwrap(),
            )
            .unwrap();
        let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
        assert!(archive.main.is_solid());
        assert!(archive.files().next().unwrap().unicode_name.is_some());
        assert!(archive.files().nth(1).unwrap().is_solid());
        assert!(archive.rewrite_preservation_issues().is_empty());
    }

    #[test]
    fn preservation_end_records_require_complete_supported_layout() {
        let seed = preservation_seed(ArchiveVersion::Rar29);
        assert!(matches!(seed.blocks.last(), Some(Block::End(_))));
        assert!(seed.rewrite_preservation_issues().is_empty());
        type Edit = fn(&mut BlockHeader);
        let edits: &[Edit] = &[
            |e| e.flags = 1,
            |e| e.head_size = 8,
            |e| e.add_size = Some(0),
            |e| e.offset += 1,
            |e| e.offset = usize::MAX,
        ];
        for edit in edits {
            let mut archive = seed.clone();
            let Some(Block::End(EndHeader { block: end, .. })) = archive.blocks.last_mut() else {
                unreachable!()
            };
            edit(end);
            assert!(archive
                .rewrite_preservation_issues()
                .iter()
                .any(|issue| issue.contains("legacy end header metadata or trailing bytes")));
        }
        let mut encrypted_header = seed.clone();
        encrypted_header.main.flags |= MHD_PASSWORD;
        let Some(Block::End(EndHeader { block: end, .. })) = encrypted_header.blocks.last_mut()
        else {
            unreachable!()
        };
        // Header encryption requires salt plus a padded AES header block.
        assert_eq!(end.offset + 7, encrypted_header.source.len().unwrap());
        assert!(encrypted_header
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("legacy end header metadata or trailing bytes")));
        let mut overflow = seed;
        overflow.sfx_offset = usize::MAX;
        assert!(overflow
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("legacy end header metadata or trailing bytes")));
    }

    #[test]
    fn preservation_accepts_empty_non_solid_directories() {
        for target in [
            ArchiveVersion::Rar15,
            ArchiveVersion::Rar20,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar30,
            ArchiveVersion::Rar40,
        ] {
            let mut builder = crate::Builder::new(target);
            builder
                .add_directory(b"empty".to_vec(), None, None)
                .unwrap();
            let archive = Archive::parse_owned(builder.to_bytes().unwrap()).unwrap();
            let file = archive.files().next().unwrap();
            assert!(file.is_directory());
            assert_eq!((file.pack_size, file.unp_size), (0, 0));
            assert!(!file.is_solid());
            let issues = archive.rewrite_preservation_issues();
            assert!(issues.is_empty(), "{target:?}: {issues:?}");
        }
    }

    #[test]
    fn preservation_preflight_reports_public_main_header_inconsistencies() {
        let seed = preservation_seed(ArchiveVersion::Rar29);
        type Edit = fn(&mut Archive);
        let cases: &[(&str, Edit)] = &[
            ("legacy volume layout", |a| a.main.flags |= MHD_VOLUME),
            ("legacy recovery records", |a| a.main.flags |= MHD_PROTECT),
            ("legacy main header settings", |a| {
                a.main.flags |= MHD_NEWNUMBERING
            }),
            ("legacy main header settings", |a| a.main.head_size += 1),
            ("legacy main header settings", |a| a.main.reserved1 = 1),
            ("legacy main header settings", |a| a.main.reserved2 = 1),
            ("empty legacy archive", |a| {
                a.blocks.retain(|b| !matches!(b, Block::File(_)))
            }),
            ("missing or malformed legacy archive comment", |a| {
                a.main.flags |= MHD_COMMENT
            }),
        ];
        // These fields are public: a caller can edit a parsed archive before
        // preflight. Every such refusal must remain observable and specific.
        for &(expected, edit) in cases {
            let mut archive = seed.clone();
            edit(&mut archive);
            let issues = archive.rewrite_preservation_issues();
            assert!(
                issues.iter().any(|issue| issue.contains(expected)),
                "{expected}: {issues:?}"
            );
        }
    }

    #[test]
    fn preservation_preflight_reports_public_member_metadata_inconsistencies() {
        let mut seed = preservation_seed(ArchiveVersion::Rar29);
        // These mutations infer the archive requirement from member metadata;
        // a producer with unpacker 29 would independently impose that minimum.
        seed.blocks.retain(
            |block| !matches!(block, Block::NewSub(sub) if sub.file.name == crate::producer::NAME),
        );
        type Edit = fn(&mut FileHeader);
        let cases: &[(&str, Edit)] = &[
            ("requires unpacker 21", |f| f.unp_ver = 21),
            ("encryption salt settings", |f| {
                f.unp_ver = 20;
                f.salt = Some([0; 8]);
            }),
            ("encryption salt settings", |f| {
                f.block.flags |= FHD_PASSWORD
            }),
            ("extended timestamps are incomplete", |f| {
                f.block.flags |= FHD_EXTTIME;
                f.ext_time = vec![0];
            }),
            ("legacy host metadata", |f| f.host_os = 4),
            ("solid dependency without archive solid flag", |f| {
                f.block.flags |= FHD_SOLID
            }),
            ("legacy file flags or extra metadata", |f| {
                f.block.flags |= 0x0800
            }),
            ("legacy file flags or extra metadata", |f| {
                f.block.head_size += 1
            }),
            ("unsupported legacy method or size", |f| f.method = 0x36),
            ("unsupported legacy method or size", |f| {
                f.unp_size = u64::from(u32::MAX) + 1
            }),
            ("unsupported legacy directory payload", |f| {
                f.block.flags |= FHD_DIRECTORY_MASK
            }),
            ("unsupported legacy directory payload", |f| {
                f.block.flags |= FHD_DIRECTORY_MASK;
                f.pack_size = 0;
            }),
            // In a solid archive FHD_SOLID on a directory is what RAR writes;
            // this archive is not solid, so it is still refused.
            ("solid dependency without archive solid flag", |f| {
                f.block.flags |= FHD_DIRECTORY_MASK | FHD_SOLID;
                f.pack_size = 0;
                f.unp_size = 0;
            }),
            ("malformed or unsupported legacy Unicode name", |f| {
                f.unicode_name = Some(b"bad".to_vec())
            }),
        ];
        for &(expected, edit) in cases {
            let mut archive = seed.clone();
            edit(preservation_file(&mut archive));
            let issues = archive.rewrite_preservation_issues();
            assert!(
                issues.iter().any(|issue| issue.contains(expected)),
                "{expected}: {issues:?}"
            );
        }
        let mut rar15 = preservation_seed(ArchiveVersion::Rar15);
        preservation_file(&mut rar15).host_os = 3;
        assert!(rar15
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("RAR1.5 Unix metadata")));
        let mut rar15 = preservation_seed(ArchiveVersion::Rar15);
        preservation_file(&mut rar15).unicode_name =
            Some(crate::filename::encode_legacy_unicode(b"entry").unwrap());
        assert!(rar15
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("malformed or unsupported legacy Unicode name")));
    }

    #[test]
    fn extended_times_on_unpacker_20_members_are_preserved_as_rar29() {
        for target in [ArchiveVersion::Rar15, ArchiveVersion::Rar20] {
            let seed = preservation_seed(target);
            assert_eq!(seed.preservation_version(), target, "{target:?}");
            // RAR 3.x writes a stored file so: unpacker 20, with mtime, ctime and atime.
            let mut archive = seed.clone();
            let file = preservation_file(&mut archive);
            file.unp_ver = 20;
            file.block.flags |= FHD_EXTTIME;
            file.ext_time = vec![0x80, 0xc8, 0, 0, 0x22, 0x50, 0, 0, 0x22, 0x50];
            file.block.head_size += file.ext_time.len() as u16;
            assert_eq!(
                archive.preservation_version(),
                ArchiveVersion::Rar29,
                "{target:?}"
            );
            assert!(
                archive.rewrite_preservation_issues().is_empty(),
                "{target:?}: {:?}",
                archive.rewrite_preservation_issues()
            );
        }
    }

    #[test]
    fn flagged_but_missing_file_comment_does_not_hide_the_member() {
        let mut bytes = stored_archive_bytes(b"entry", b"payload");
        let file_start = RAR15_SIGNATURE.len() + MAIN_HEADER_SIZE;
        let head_size = usize::from(u16::from_le_bytes(
            bytes[file_start + 5..file_start + 7].try_into().unwrap(),
        ));
        let flags = u16::from_le_bytes(bytes[file_start + 3..file_start + 5].try_into().unwrap())
            | FHD_COMMENT;
        bytes[file_start + 3..file_start + 5].copy_from_slice(&flags.to_le_bytes());
        test_write_header_crc(&mut bytes[file_start..file_start + head_size], 0);

        let archive = Archive::parse(&bytes).unwrap();
        let file = archive.files().next().unwrap();
        assert_eq!(file.name, b"entry");
        assert!(!file.has_file_comment());
        assert_eq!(file.packed_data(&archive).unwrap(), b"payload");
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn repaired_legacy_volume_keeps_missing_end_block_and_nonzero_trailer() {
        let mut bytes = stored_archive_bytes(b"entry", b"payload");
        let end_start = bytes.len();
        bytes.extend_from_slice(&[0, 0, ENDARC_HEAD, 0, 0, 7, 0]);
        test_write_header_crc(&mut bytes[end_start..], 0);
        let archive = Archive::parse(&bytes).unwrap();
        let end = archive
            .blocks
            .iter()
            .find_map(|block| match block {
                Block::End(EndHeader { block: end, .. }) => Some(end),
                _ => None,
            })
            .unwrap();
        let mut without_end = bytes[..end.offset].to_vec();
        assert!(Archive::parse(&without_end)
            .unwrap()
            .files()
            .next()
            .is_some());
        let unchecked = |len| (VolumeCheck::Unchecked, len);
        assert_eq!(
            check_rev3_volume(&without_end),
            unchecked(without_end.len())
        );

        for zeros in [1, 7, 40] {
            let mut zeroed = without_end.clone();
            zeroed.resize(without_end.len() + zeros, 0);
            assert_eq!(check_rev3_volume(&zeroed).0, VolumeCheck::Damaged);
        }

        without_end = bytes;
        without_end.extend_from_slice(b"not padding");
        assert_eq!(
            check_rev3_volume(&without_end),
            unchecked(without_end.len())
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_headers_check_crc_even_where_plain_headers_skip_it() {
        let crc = |bytes: &[u8]| (crc32(bytes) & 0xffff) as u16;
        for head_type in [MARK_HEAD, 0x76, 0x79] {
            let plain = legacy_auth_block(head_type, 32);
            let whole = crc(&plain[2..]);
            // All that WinRAR 2.90 checksums of a signature block.
            let start = crc(&plain[2..15]);
            for (head_crc, good) in [(whole, true), (start, head_type == 0x79), (!whole, false)] {
                let mut block = plain.clone();
                block[..2].copy_from_slice(&head_crc.to_le_bytes());
                for first in [true, false] {
                    let result = read_encrypted_block(&block, first).map(|read| read.head_type);
                    let case = format!("{head_type:#x} {head_crc:#x} first={first}: {result:?}");
                    match result {
                        Ok(read) => assert!(good && read == head_type, "{case}"),
                        Err(Error::WrongPasswordOrCorruptData) => assert!(!good && first, "{case}"),
                        Err(Error::ChecksumMismatch(_)) => assert!(!good && !first, "{case}"),
                        Err(_) => panic!("{case}"),
                    }
                }
            }
        }
    }

    #[cfg(feature = "encryption")]
    fn read_encrypted_block(plain: &[u8], first: bool) -> Result<BlockHeader> {
        let cache = KeyCache::default();
        let mut bytes = vec![0; 8];
        bytes.extend_from_slice(plain);
        cache
            .rar30(b"pw", Some([0; 8]))
            .unwrap()
            .encrypt_in_place(&mut bytes[8..])
            .unwrap();
        read_encrypted_header_at(
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            0,
            0,
            b"pw",
            first,
            &cache,
            &mut crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new()),
        )
        .map(|read| read.block)
    }

    /// Issue #1435: damage can turn an encrypted header's type into one whose
    /// checksum plaintext headers skip.
    #[test]
    #[cfg(feature = "encryption")]
    fn a_damaged_encrypted_header_is_damage_whatever_type_it_decrypts_to() {
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar29)
            .store(true)
            .password(Some(b"pw".to_vec()))
            .header_encryption(true);
        for name in ["one", "two", "three"] {
            builder
                .add_bytes(name.into(), name.repeat(9).into_bytes(), None, None)
                .unwrap();
        }
        let whole = builder.to_bytes().unwrap();
        let options = crate::ArchiveReadOptions::with_password(b"pw");
        let archive = Archive::parse_with_options(&whole, options).unwrap();
        let header = archive.files().nth(1).unwrap().block.offset;
        // The second member's data, or more than the file has.
        for (add_size, leads_on) in [(None, true), (Some(u32::MAX), false)] {
            for head_type in [MARK_HEAD, 0x76, 0x79] {
                let case = format!("{head_type:#x}, leads on {leads_on}");
                let mut bytes = whole.clone();
                crate::test_features::edit_encrypted_header(&mut bytes, header, b"pw", |block| {
                    block[2] = head_type;
                    if let Some(add_size) = add_size {
                        block[7..11].copy_from_slice(&add_size.to_le_bytes());
                    }
                });

                let strict = Archive::parse_with_options(&bytes, options).map(|_| ());
                let strict = strict.expect_err(&case);
                assert_eq!(strict.kind(), crate::ErrorKind::ChecksumMismatch, "{case}");

                let salvage = options.with_salvage(true);
                let salvaged = Archive::parse_with_options(&bytes, salvage)
                    .unwrap_or_else(|error| panic!("{case}: {error}"));
                let names: Vec<_> = salvaged.files().map(|file| file.name.clone()).collect();
                assert_eq!(names, [b"one"], "{case}");
                let [damage] = salvaged.header_damage() else {
                    panic!("{case}: {:?}", salvaged.header_damage());
                };
                assert_eq!(damage.offset, header as u64, "{case}");
                assert!(
                    matches!(damage.kind, crate::HeaderDamageKind::Unreadable { .. }),
                    "{case}: {damage:?}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_header_reader_rejects_short_prefixes_and_declared_headers() {
        let cache = KeyCache::default();
        let read = |bytes: &[u8]| {
            read_encrypted_header_at(
                &mut std::io::Cursor::new(bytes),
                bytes.len() as u64,
                0,
                0,
                b"pw",
                false,
                &cache,
                &mut crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new()),
            )
            .err()
            .unwrap()
        };
        for size in [0u16, 6, 17, 65] {
            let mut plain = [0; 16];
            plain[5..7].copy_from_slice(&size.to_le_bytes());
            cache
                .rar30(b"pw", Some([0; 8]))
                .unwrap()
                .encrypt_in_place(&mut plain)
                .unwrap();
            let mut bytes = vec![0; 8];
            bytes.extend_from_slice(&plain);
            if size < 7 {
                assert!(matches!(
                    read(&bytes),
                    Error::InvalidHeader("RAR 1.5 block header is too short")
                ));
            } else {
                assert!(matches!(read(&bytes), Error::TooShort));
            }
        }
        for available in [0, 7, 8, 23] {
            assert!(matches!(read(&vec![0; available]), Error::TooShort));
        }
    }

    #[test]
    fn file_comment_crc_boundary_includes_large_sizes_name_and_salt() {
        let mut short = vec![0; 11];
        short[2] = FILE_HEAD;
        short[3..5].copy_from_slice(&(LONG_BLOCK | FHD_COMMENT).to_le_bytes());
        short[5..7].copy_from_slice(&11u16.to_le_bytes());
        assert!(matches!(
            parse_block_header(&short, 0),
            Err(Error::TooShort)
        ));
        for flags in [0, FHD_LARGE, FHD_SALT, FHD_LARGE | FHD_SALT] {
            let name_start = 32 + if flags & FHD_LARGE != 0 { 8 } else { 0 };
            let crc_end = name_start + 4 + if flags & FHD_SALT != 0 { 8 } else { 0 };
            let mut header = vec![0; crc_end + 13];
            header[2] = FILE_HEAD;
            header[3..5].copy_from_slice(&(LONG_BLOCK | FHD_COMMENT | flags).to_le_bytes());
            let size = header.len() as u16;
            header[5..7].copy_from_slice(&size.to_le_bytes());
            header[24] = 29;
            header[25] = 0x30;
            header[26..28].copy_from_slice(&4u16.to_le_bytes());
            header[name_start..name_start + 4].copy_from_slice(b"name");
            header[crc_end + 2] = COMM_HEAD;
            header[crc_end + 5..crc_end + 7].copy_from_slice(&13u16.to_le_bytes());
            assert_eq!(file_header_comment_crc_end(&header, 0).unwrap(), crc_end);
            let crc = (crc32(&header[2..crc_end]) & 0xffff) as u16;
            header[..2].copy_from_slice(&crc.to_le_bytes());
            let block = parse_block_header(&header, 0).unwrap();
            let file = parse_file_like_header(&header, block, 0).unwrap();
            assert_eq!(file.name, b"name");
            assert_eq!(file.file_comment.len(), 13);
        }
    }

    #[test]
    fn main_encrypt_version_cannot_borrow_a_byte_from_the_next_header() {
        let mut bytes = stored_archive_bytes(b"file", b"payload");
        let main_start = RAR15_SIGNATURE.len();
        let main_end = main_start + MAIN_HEADER_SIZE;
        assert_eq!(
            read_u16(&bytes, main_start + 5).unwrap(),
            MAIN_HEADER_SIZE as u16
        );
        let flags = read_u16(&bytes, main_start + 3).unwrap() | MHD_ENCRYPTVER;
        bytes[main_start + 3..main_start + 5].copy_from_slice(&flags.to_le_bytes());
        let crc = (crc32(&bytes[main_start + 2..main_end]) & 0xffff) as u16;
        bytes[main_start..main_start + 2].copy_from_slice(&crc.to_le_bytes());
        let options = crate::ArchiveReadOptions::new();
        assert!(matches!(
            Archive::parse_with_options(&bytes, options),
            Err(Error::TooShort)
        ));
    }

    #[test]
    fn parser_rejects_invalid_file_header_lengths() {
        let original = stored_archive_bytes(b"lengths.txt", b"payload");
        let file_offset = Archive::parse(&original)
            .unwrap()
            .files()
            .next()
            .unwrap()
            .block
            .offset;

        for (head_size, truncated) in [(6u16, false), (u16::MAX, true)] {
            let mut bytes = original.clone();
            bytes[file_offset + 5..file_offset + 7].copy_from_slice(&head_size.to_le_bytes());

            for options in [
                crate::ArchiveReadOptions::default(),
                crate::ArchiveReadOptions::default().with_max_header_bytes(u64::MAX),
            ] {
                let error = Archive::parse_with_options(&bytes, options).unwrap_err();
                if truncated {
                    assert!(matches!(error, Error::TooShort));
                } else {
                    assert!(matches!(error, Error::InvalidHeader(_)));
                }
            }
        }
    }

    #[test]
    fn parser_rejects_a_validly_checksummed_non_main_header() {
        let mut bytes = stored_archive_bytes(b"entry.txt", b"payload");
        let main_offset = RAR15_SIGNATURE.len();
        let main_size =
            u16::from_le_bytes([bytes[main_offset + 5], bytes[main_offset + 6]]) as usize;
        bytes[main_offset + 2] = FILE_HEAD;
        test_write_header_crc(&mut bytes[main_offset..main_offset + main_size], 0);

        assert!(matches!(
            Archive::parse(&bytes).unwrap_err(),
            Error::InvalidHeader("RAR 1.5 main header is missing")
        ));
    }

    #[test]
    fn archive_parse_owned_consumes_buffer_without_changing_dispatch() {
        let bytes = stored_archive_bytes(b"owned.txt", b"hello rar15 owned");
        let archive = Archive::parse_owned(bytes.clone()).unwrap();
        assert_eq!(archive.files().count(), 1);
        let file = archive.files().next().unwrap();
        assert_eq!(file.name, b"owned.txt");

        // Default ArchiveReadOptions delegate also drives the same code path.
        let with_options =
            Archive::parse_owned_with_options(bytes.clone(), crate::ArchiveReadOptions::default())
                .unwrap();
        assert_eq!(with_options.files().count(), 1);

        let no_password = Archive::parse_owned_with_password(bytes, None).unwrap();
        assert_eq!(no_password.files().count(), 1);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn archive_parse_owned_with_password_unlocks_encrypted_archive() {
        let features = FeatureSet::store_only();
        let bytes = write_stored_archive(
            &[StoredEntry {
                name: b"locked.txt",
                data: b"encrypted owned payload",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"pw"),
                file_comment: None,
            }],
            WriterOptions {
                target: ArchiveVersion::Rar20,
                features,
                compression_level: None,
                dictionary_size: None,
                method: Rar29Method::Auto,
                archive_comment_metadata: None,
                recovery_percent: None,
            },
        )
        .unwrap();

        let archive = Archive::parse_owned_with_password(bytes, Some(b"pw")).unwrap();
        let file = archive.files().next().unwrap();
        assert!(file.is_encrypted());
    }

    #[test]
    fn file_header_write_packed_data_streams_through_writer() {
        let payload = b"write_packed_data direct dump";
        let bytes = stored_archive_bytes(b"dump.bin", payload);
        let archive = Archive::parse(&bytes).unwrap();
        let file = archive.files().next().unwrap();

        let mut sink = Vec::new();
        file.write_packed_data(&archive, &mut sink).unwrap();
        assert_eq!(sink, payload);
    }

    #[test]
    fn direct_stored_writer_rejects_inconsistent_and_short_payloads() {
        let bytes = stored_archive_bytes(b"entry", b"payload");
        let archive = Archive::parse(&bytes).unwrap();
        let file = archive.files().next().unwrap();

        let mut inconsistent = file.clone();
        inconsistent.unp_size += 1;
        let mut output = Vec::new();
        assert!(matches!(
            inconsistent.write_to(&archive, None, &mut output),
            Err(Error::InvalidHeader(
                "RAR 1.5 stored file has mismatched packed and unpacked sizes"
            ))
        ));
        assert!(output.is_empty());

        // A valid header can still name a short range when its source is damaged.
        let mut short = file.clone();
        short.packed_range.end -= 1;
        assert!(matches!(
            short.write_to(&archive, None, &mut output),
            Err(Error::InvalidHeader(
                "RAR 1.5 stored file ended before unpacked size"
            ))
        ));
        assert_eq!(output, b"payloa");

        let mut directory = file.clone();
        directory.attr |= 0x10;
        let mut output = Vec::new();
        directory.write_to(&archive, None, &mut output).unwrap();
        assert!(output.is_empty());
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_stored_workspace_refusal_keeps_resource_error() {
        let bytes = write_stored_archive(
            &[StoredEntry {
                name: b"entry",
                data: b"payload",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"secret"),
                file_comment: None,
            }],
            WriterOptions::new(ArchiveVersion::Rar30, FeatureSet::store_only()),
        )
        .unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        let file = archive.files().next().unwrap();
        let mut output = Vec::new();
        let error = file
            .write_stored_with_allowance(
                &archive,
                Some(b"secret"),
                &mut output,
                &Allowance::limited(0),
            )
            .unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::ResourceLimit);
        assert!(output.is_empty());
    }

    #[test]
    fn crc_writer_flush_propagates_to_inner_writer() {
        struct FlushSpy {
            data: Vec<u8>,
            flushed: usize,
        }
        impl Write for FlushSpy {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.data.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushed += 1;
                Ok(())
            }
        }
        let mut inner = FlushSpy {
            data: Vec::new(),
            flushed: 0,
        };
        let mut crc = Crc32::new();
        let mut writer = CrcWriter {
            inner: &mut inner,
            crc: &mut crc,
        };
        writer.write_all(b"hi").unwrap();
        writer.flush().unwrap();
        assert_eq!(inner.data, b"hi");
        assert_eq!(inner.flushed, 1);
    }

    #[test]
    fn parse_main_header_rejects_block_size_below_minimum() {
        let block = BlockHeader {
            head_crc: 0,
            head_type: MAIN_HEAD,
            flags: 0,
            head_size: 12,
            add_size: None,
            offset: 0,
        };
        let err = parse_main_header(&[0u8; 32], &block).unwrap_err();
        assert_eq!(
            err,
            Error::InvalidHeader("RAR 1.5 main header is too short")
        );
    }

    #[test]
    fn parse_main_header_reads_encrypt_version_when_flag_is_set() {
        // Build a synthetic main header at offset 0: 13 bytes of base + 1 byte
        // for the encrypt_version field at position 13.
        let mut input = vec![0u8; 14];
        input[13] = 0x29;
        let block = BlockHeader {
            head_crc: 0,
            head_type: MAIN_HEAD,
            flags: MHD_ENCRYPTVER,
            head_size: 14,
            add_size: None,
            offset: 0,
        };
        let main = parse_main_header(&input, &block).unwrap();
        assert_eq!(main.encrypt_version, Some(0x29));
    }

    #[test]
    fn malformed_unicode_field_keeps_the_raw_legacy_name() {
        for raw in [
            &b"fb\0\0\x80\0\xd8"[..],   // unpaired surrogate
            &b"fb\0\0\x80\x01\xd8"[..], // a different one
            &b"fb\0\0\xc0\x7f"[..],     // copy runs past the legacy name
            &b"fb\0\0\0ab\0c"[..],      // a NUL unit after "ab"
            &b"fb\0|\0\0\x02\0"[..],    // a NUL first unit
            &b"fb\0(\0\x01"[..],        // a lone control character
        ] {
            assert_eq!(decode_file_name(raw, FHD_UNICODE), b"fb", "{raw:?}");
            assert!(!unicode_field_decodes(raw), "{raw:?}");
        }
        // Two characters cannot give a seven-byte legacy name.
        assert_eq!(
            decode_file_name(b"seven-b\0\0\0ab", FHD_UNICODE),
            b"seven-b"
        );
        assert_eq!(decode_file_name(b"six-by\0\0\0ab", FHD_UNICODE), b"ab");
    }

    #[test]
    fn legacy_name_field_ends_at_its_first_nul() {
        assert_eq!(decode_file_name(b"name\0junk", 0), b"name");
        assert_eq!(decode_file_name(b"\0junk", 0), b"");
        assert_eq!(decode_file_name(b"ctl\x12", 0), b"ctl\x12");
    }

    #[test]
    fn decode_file_name_returns_raw_when_unicode_flag_is_clear() {
        let raw = b"plain.txt";
        let decoded = decode_file_name(raw, 0);
        assert_eq!(decoded, raw);
    }

    #[test]
    fn decode_file_name_returns_raw_when_unicode_marker_is_missing() {
        // FHD_UNICODE set but no zero byte to split fallback from encoded
        // payload — the decoder falls back to the raw bytes.
        let raw = b"no-zero-marker";
        let decoded = decode_file_name(raw, FHD_UNICODE);
        assert_eq!(decoded, raw);
    }

    #[test]
    fn decode_file_name_returns_fallback_when_no_encoded_payload_follows_zero() {
        // Zero byte present but nothing after it — the decoder returns just
        // the fallback prefix.
        let mut raw = b"fallback".to_vec();
        raw.push(0);
        let decoded = decode_file_name(&raw, FHD_UNICODE);
        assert_eq!(decoded, b"fallback");
    }

    #[test]
    fn decode_file_name_decodes_mode_zero_low_byte_only_units() {
        // Mode 0 emits one ASCII byte per code unit. Encoded payload format:
        //   high_byte, flag_byte, byte0, byte1, ...
        // flag_byte = 0b00_00_00_00 → four mode-0 emits.
        let mut raw = b"orig".to_vec();
        raw.push(0); // separator
        raw.push(0); // high_byte (unused for mode 0)
        raw.push(0b00_00_00_00); // flag_byte: four mode-0 codes
        raw.extend_from_slice(b"abcd");
        let decoded = decode_file_name(&raw, FHD_UNICODE);
        assert_eq!(decoded, b"abcd");
    }

    #[test]
    fn decode_file_name_decodes_mode_two_full_two_byte_units() {
        // Mode 2 reads (low, high) bytes for a full UTF-16 code unit.
        // Encode "Hi" via mode 2 twice: flag_byte = 0b10_10_00_00.
        let mut raw = b"".to_vec();
        raw.push(0); // separator (zero_pos = 0)
        raw.push(0); // high_byte placeholder
                     // Two mode-2 units, then two mode-0 units which we will not reach.
        raw.push(0b10_10_00_00);
        // First unit 'H' = U+0048: low=0x48, high=0x00
        raw.extend_from_slice(&[0x48, 0x00]);
        // Second unit 'i' = U+0069
        raw.extend_from_slice(&[0x69, 0x00]);
        let decoded = decode_file_name(&raw, FHD_UNICODE);
        assert_eq!(decoded, b"Hi");
    }

    #[test]
    fn decode_file_name_decodes_high_byte_and_copy_commands() {
        assert_eq!(
            decode_file_name(b"old\0\x04\x40\xe9", FHD_UNICODE),
            "\u{4e9}".as_bytes()
        );
        assert_eq!(decode_file_name(b"abc\0\0\xc0\x01", FHD_UNICODE), b"abc");
        assert_eq!(
            decode_file_name(b"ABC\0\x01\xc0\x81\x01", FHD_UNICODE),
            "\u{142}\u{143}\u{144}".as_bytes()
        );
    }

    #[test]
    fn truncated_unicode_commands_keep_the_legacy_name() {
        for raw in [
            &b"x\0\0\0"[..],       // mode 0: missing low byte
            &b"x\0\x01\x40"[..],   // mode 1: missing low byte
            &b"x\0\0\x80A"[..],    // mode 2: missing high byte
            &b"x\0\0\xc0"[..],     // mode 3: missing run length
            &b"x\0\0\xc0\x80"[..], // mode 3: missing correction
            &b"x\0\0\xc0\0"[..],   // mode 3: run exceeds fallback
        ] {
            assert_eq!(decode_file_name(raw, FHD_UNICODE), b"x", "{raw:?}");
        }
    }

    #[test]
    fn main_header_reads_without_the_header_password() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar15_40/rar300/header_encrypted_multivol_rar300.rar");
        let signature = ArchiveSignature {
            family: ArchiveFamily::Rar15To40,
            offset: 0,
            length: RAR15_SIGNATURE.len(),
        };
        let main = Archive::read_main_header_path(&path, signature).unwrap();
        assert!(main.is_volume() && main.has_encrypted_headers());
        assert!(!main.is_solid() && !main.is_locked());

        let rar5 = ArchiveSignature {
            family: ArchiveFamily::Rar50Plus,
            ..signature
        };
        assert!(matches!(
            Archive::read_main_header_path(&path, rar5),
            Err(Error::UnsupportedSignature)
        ));
    }
}
