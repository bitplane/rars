use crate::crc32::crc32;
#[cfg(feature = "encryption")]
use crate::crypto::rar50::Rar50Cipher;
use crate::crypto::rar50::Rar50Keys;
use crate::detect::{find_archive_start, ArchiveSignature, RAR50_SIGNATURE, SFX_SCAN_LIMIT};
use crate::error::{Error, Result};
/// RAR5's own time record: which encoding each time used, kept for exact copies.
pub use crate::file_times::{RecordTime, TimeRecord};
#[cfg(feature = "encryption")]
use crate::io_util::align16 as checked_align16;
use crate::io_util::read_exact_at;
use crate::key_cache::KeyCache;
use crate::password_check::PasswordVerdict;
use crate::resync::{salvage_skips, salvage_stops, unreadable, Resync, SIZES_PAST_END};
pub(crate) use crate::source::ArchiveSource;
use crate::timestamp::{FILETIME_TICKS_PER_SECOND, FILETIME_UNIX_EPOCH_SECONDS};
use crate::truncation::{TruncatedBlock, Truncation};
use crate::version::ArchiveFamily;
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

pub use crate::filter::{FilterKind, FilterPolicy, FilterSpec};

pub(super) mod blake2sp;
#[cfg(any(unix, windows))]
mod block_log;
mod extract;
#[cfg(any(feature = "write", feature = "recovery"))]
mod framing;
#[cfg(feature = "write")]
pub(crate) mod producer;
#[cfg(feature = "write")]
pub(crate) mod write;

#[cfg(any(unix, windows))]
pub(crate) use block_log::{BlockLog, LoggedMember};
pub use extract::{extract_volumes_to, extract_volumes_to_with_redirections};
pub(crate) use extract::{packed_bytes, CommentChecksum};
#[cfg(all(test, feature = "write"))]
pub(crate) use write::write_streaming_volumes_to;
#[cfg(feature = "write")]
pub(crate) use write::{
    write_seekable_archive_with_progress, write_streaming_archive_with_progress,
    write_streaming_volumes_with_progress, ArchiveExtras,
};
#[cfg(feature = "write")]
pub use write::{
    ArchiveEntry, ArchiveMetadataEntry, CollectedVolumes, Rar50Writer, ReadableVolumeOutput,
    ServiceEntry, VolumeOutput, VolumeSink, WriterOptions,
};

const HEAD_MAIN: u64 = 1;
const HEAD_FILE: u64 = 2;
const HEAD_SERVICE: u64 = 3;
const HEAD_CRYPT: u64 = 4;
const HEAD_END: u64 = 5;
const REV5_SIGNATURE: &[u8] = b"Rar!\x1aRev";

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SPLIT_BEFORE: u64 = 0x0008;
const HFL_SPLIT_AFTER: u64 = 0x0010;
/// Asks an updater to drop the block if it does not know the type. RAR sets
/// it on its main, quick-open, recovery and end headers, and keeps an outdated
/// quick-open or recovery record that lacks it when it updates an archive.
#[cfg(any(feature = "write", feature = "recovery"))]
pub(crate) const HFL_SKIP_IF_UNKNOWN: u64 = 0x0004;
/// Without it RAR keeps a file's service, such as its comment, when it deletes the file.
#[cfg(feature = "write")]
pub(crate) const HFL_CHILD: u64 = 0x0020;

/// Set on the end-of-archive block of every volume that is not the last, so a
/// reader knows to look for the next one rather than stopping where the file
/// does.
const EFL_NEXT_VOLUME: u64 = 0x0001;

const MHFL_VOLUME: u64 = 0x0001;
const MHFL_VOLUME_NUMBER: u64 = 0x0002;
const MHFL_SOLID: u64 = 0x0004;
const COMPRESSION_SOLID: u64 = 0x40;
const MHFL_RECOVERY: u64 = 0x0008;
const MHFL_LOCKED: u64 = 0x0010;

const FHFL_DIRECTORY: u64 = 0x0001;
const FHFL_MTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;
const FHFL_UNP_SIZE_UNKNOWN: u64 = 0x0008;

const MHEXTRA_LOCATOR: u64 = 0x01;
const MHEXTRA_LOCATOR_QUICK_OPEN: u64 = 0x0001;
const MHEXTRA_LOCATOR_RECOVERY: u64 = 0x0002;

const FHEXTRA_CRYPT: u64 = 0x01;
const FHEXTRA_HASH: u64 = 0x02;
const FHEXTRA_HTIME: u64 = 0x03;
const FHEXTRA_VERSION: u64 = 0x04;
const FHEXTRA_REDIR: u64 = 0x05;
const FHEXTRA_SUBDATA: u64 = 0x07;
const MHEXTRA_ARCHIVE_METADATA: u64 = 0x02;
const MHEXTRA_ARCHIVE_METADATA_NAME: u64 = 0x0001;
const MHEXTRA_ARCHIVE_METADATA_TIME: u64 = 0x0002;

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
    damage: Vec<crate::HeaderDamage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainHeader {
    pub block: BlockHeader,
    pub archive_flags: u64,
    pub volume_number: Option<u64>,
    pub extras: Vec<MainExtraRecord>,
    /// Whether the archive uses encrypted headers.
    pub encrypted_headers: bool,
    pub(crate) rewrite_metadata_complete: bool,
}

impl MainHeader {
    /// Stands in for a main header a salvaging parse couldn't read, at file
    /// offset `offset`: a plain archive, not a volume, with no records.
    fn lost(offset: usize) -> Self {
        Self {
            block: BlockHeader {
                header_crc: 0,
                header_size: 0,
                header_type: HEAD_MAIN,
                flags: 0,
                extra_area_size: None,
                data_size: None,
                offset,
                header_range: 0..0,
                data_range: offset..offset,
            },
            archive_flags: 0,
            volume_number: None,
            extras: Vec::new(),
            encrypted_headers: false,
            rewrite_metadata_complete: false,
        }
    }

    pub fn is_volume(&self) -> bool {
        self.archive_flags & MHFL_VOLUME != 0
    }

    pub fn is_solid(&self) -> bool {
        self.archive_flags & MHFL_SOLID != 0
    }

    pub fn has_recovery_record(&self) -> bool {
        self.archive_flags & MHFL_RECOVERY != 0
    }

    pub fn is_locked(&self) -> bool {
        self.archive_flags & MHFL_LOCKED != 0
    }

    pub fn locator(&self) -> Option<&LocatorRecord> {
        self.extras.iter().find_map(|record| match record {
            MainExtraRecord::Locator(locator) => Some(locator),
            _ => None,
        })
    }

    pub fn archive_metadata(&self) -> Option<&ArchiveMetadataRecord> {
        self.extras.iter().find_map(|record| match record {
            MainExtraRecord::ArchiveMetadata(metadata) => Some(metadata),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MainExtraRecord {
    Locator(LocatorRecord),
    ArchiveMetadata(ArchiveMetadataRecord),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocatorRecord {
    pub flags: u64,
    pub quick_open_offset: Option<u64>,
    pub recovery_record_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveMetadataRecord {
    pub flags: u64,
    /// Encoded name buffer, including any reserved zero padding. A leading
    /// zero means no original name was stored, even with a nonzero length.
    pub name: Option<Vec<u8>>,
    pub creation_time: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Block {
    File(FileHeader),
    Service(FileHeader),
    End(EndHeader),
    Unknown(BlockHeader),
}

/// The block that closes an archive. Its one field says whether the set carries
/// on into another volume, which a reader has to honour: a volume set is not
/// over because the file is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndHeader {
    pub block: BlockHeader,
    pub flags: u64,
}

impl EndHeader {
    pub fn has_next_volume(&self) -> bool {
        self.flags & EFL_NEXT_VOLUME != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockHeader {
    pub header_crc: u32,
    pub header_size: u64,
    pub header_type: u64,
    pub flags: u64,
    pub extra_area_size: Option<u64>,
    pub data_size: Option<u64>,
    pub offset: usize,
    // Type-specific header bytes are archive-relative. Payload bytes are
    // source-absolute so SFX-prefixed archives can be read directly.
    pub header_range: Range<usize>,
    pub data_range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHeader {
    pub block: BlockHeader,
    pub file_flags: u64,
    pub(crate) rewrite_metadata_complete: bool,
    pub unpacked_size: u64,
    pub attributes: u64,
    pub mtime: Option<u32>,
    /// Modification time from the `FHEXTRA_HTIME` record, in Unix seconds.
    /// `None` when it doesn't fit them; `file_times` has it then.
    ///
    /// Separate from `mtime`, which is the optional base-header field. Modern
    /// WinRAR writes the time here and leaves that field out: 39 of the 40
    /// RAR 5 fixtures in this tree carry `FHEXTRA_HTIME` and one carries the
    /// header field, so a reader that only looks at `mtime` restores nothing
    /// on almost every real archive.
    pub htime_mtime: Option<u32>,
    /// Fractional detail belonging to the extended modification time.
    pub htime_mtime_refinement: Option<crate::TimeRefinement>,
    /// Complete supported time record, retaining FILETIME ticks without narrowing.
    pub file_times: Option<crate::file_times::TimeRecord>,
    pub data_crc32: Option<u32>,
    pub compression_info: u64,
    pub host_os: u64,
    pub name: Vec<u8>,
    pub hash: Option<FileHash>,
    pub redirection: Option<FileRedirection>,
    pub service_data: Option<Vec<u8>>,
    pub encrypted: bool,
    pub encryption: Option<FileEncryption>,
    crypto: Option<FileCryptoState>,
    /// The password the archive was opened with is not this member's.
    pub(crate) wrong_password: bool,
    /// Set by a salvaging parse on a member the file ends partway through.
    pub(crate) cut_short: bool,
    /// Set by a salvaging parse on a solid member after members of its
    /// stream were lost to header damage.
    pub(crate) history_lost: bool,
    /// The number from a file version record (`rar -ver`): an older copy of
    /// a file, whose name carries the same number as a `;N` suffix. `None`
    /// for the latest copy, and for a name that merely ends in `;N`.
    pub version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileRedirection {
    pub redirection_type: u64,
    pub flags: u64,
    pub target_name: Vec<u8>,
}

impl FileRedirection {
    /// Validates the redirection kinds whose metadata the writer can retain.
    pub fn is_supported(&self) -> bool {
        (1..=5).contains(&self.redirection_type)
            && self.flags & !1 == 0
            && (self.redirection_type < 4 || self.flags == 0)
            && !self.target_name.is_empty()
            && !self.target_name.contains(&0)
            && std::str::from_utf8(&self.target_name).is_ok()
    }

    #[cfg(feature = "write")]
    pub(crate) fn supports_header(&self, host: u64, attr: u64, directory: bool) -> bool {
        if !self.is_supported() {
            return false;
        }
        if self.redirection_type == 1 {
            host == 1 && attr & !0o7777 == 0o120000 && !directory
        } else if self.redirection_type <= 3 {
            host == 0
                && attr & 0x400 != 0
                && (attr & 0x10 != 0) == directory
                && (self.redirection_type != 3 || self.flags == 1)
                && directory == (self.flags & 1 != 0)
        } else {
            // is_supported admitted only kinds 1..=5 above.
            !directory
                && match host {
                    0 => attr & (0x400 | 0x10) == 0,
                    1 => attr & !0o7777 == 0o100000,
                    _ => false,
                }
        }
    }

    /// Whether this target can be emitted by the Unix symbolic link writer.
    /// Targets use RAR5 wire bytes and are never resolved against the filesystem.
    pub fn is_supported_unix_symlink(&self) -> bool {
        self.redirection_type == 1
            && self.flags & !1 == 0
            && !self.target_name.is_empty()
            && !self.target_name.contains(&0)
            && std::str::from_utf8(&self.target_name).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHash {
    pub hash_type: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryRecord {
    pub percent: u64,
    pub payload_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileEncryption {
    pub version: u64,
    pub flags: u64,
    pub kdf_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub check_value: Option<[u8; 12]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileCryptoState {
    keys: Rar50Keys,
    iv: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5Volume {
    pub version: u8,
    pub data_count: u16,
    pub recovery_count: u16,
    pub recovery_number: u16,
    pub payload_crc32: u32,
    pub payload_size: u64,
    pub payload: Vec<u8>,
    pub data_volumes: Vec<Rev5DataVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5VolumeMeta {
    pub version: u8,
    pub data_count: u16,
    pub recovery_count: u16,
    pub recovery_number: u16,
    pub payload_crc32: u32,
    pub payload_size: u64,
    pub data_volumes: Vec<Rev5DataVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5DataVolume {
    pub file_size: u64,
    pub crc32: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompressionInfo {
    pub algorithm_version: u8,
    pub solid: bool,
    pub method: u8,
    pub dictionary_power: u8,
    pub dictionary_fraction: u8,
    pub rar5_compat: bool,
    pub dictionary_size: u64,
}

impl CompressionInfo {
    /// The algorithm the member's data is coded with, as the decoder takes
    /// it: 0 for RAR 5, 1 for RAR 7. That is `algorithm_version`, except
    /// that a version 1 header with `rar5_compat` set holds RAR 5 coded
    /// data, whose tables have 64 distance codes rather than RAR 7's 80.
    /// RAR 7 writes such headers when it appends to a solid stream of RAR 5
    /// files with a dictionary only a version 1 header can declare: the
    /// files already there get the new dictionary and keep their data.
    pub fn coding_version(&self) -> u8 {
        if self.rar5_compat {
            0
        } else {
            self.algorithm_version
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractedEntryMeta {
    pub name: Vec<u8>,
    /// Unix modification time in seconds; absence is distinct from epoch.
    pub file_time: Option<u32>,
    pub mtime_refinement: Option<crate::TimeRefinement>,
    /// The modification time as a Windows FILETIME, when it is outside the
    /// range of `file_time`, which is then `None`.
    pub filetime: Option<u64>,
    pub attr: u64,
    pub host_os: u64,
    pub is_directory: bool,
}

impl FileHeader {
    /// Whether this member continues the decoded history of the one before.
    ///
    /// This is the header's solid bit, whether or not the rest of the
    /// compression info decodes.
    pub fn is_solid(&self) -> bool {
        self.compression_info & COMPRESSION_SOLID != 0
    }

    /// Declared logical output size, unless the format marks it unknown.
    /// Early split fragments can have unknown sizes while the final one is known.
    /// This does not imply that the decoder supports unknown-size streams.
    pub fn known_unpacked_size(&self) -> Option<u64> {
        (self.file_flags & FHFL_UNP_SIZE_UNKNOWN == 0).then_some(self.unpacked_size)
    }

    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Whether `password` passes the password check this file's encryption
    /// record carries, without decoding anything. `None` when the file isn't
    /// encrypted or its record has no check value to test against.
    pub fn password_matches(&self, password: &[u8]) -> Result<Option<bool>> {
        let Some(check_value) = self
            .encryption
            .as_ref()
            .and_then(PasswordCheckValue::of_file)
        else {
            return Ok(None);
        };
        check_value
            .matches(password, &KeyCache::default())
            .map(Some)
    }

    /// Returns the file name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_split_before(&self) -> bool {
        self.block.flags & HFL_SPLIT_BEFORE != 0
    }

    pub fn is_split_after(&self) -> bool {
        self.block.flags & HFL_SPLIT_AFTER != 0
    }

    pub fn is_directory(&self) -> bool {
        self.file_flags & FHFL_DIRECTORY != 0
    }

    pub fn is_stored(&self) -> bool {
        compression_method(self.compression_info) == 0
    }

    pub fn is_redirection(&self) -> bool {
        self.redirection.is_some()
    }

    pub fn decoded_compression_info(&self) -> Result<CompressionInfo> {
        decode_compression_info(self.compression_info)
    }

    pub fn packed_size(&self) -> u64 {
        self.block.data_size.unwrap_or(0)
    }

    /// Whether the file ends before this member's packed data does, which
    /// only a salvaging parse keeps.
    pub(crate) fn is_cut_short(&self) -> bool {
        self.cut_short
    }

    pub fn packed_data(&self, archive: &Archive) -> Result<Vec<u8>> {
        archive.read_range(self.block.data_range.clone())
    }

    pub fn verify_crc32(&self, data: &[u8]) -> Result<()> {
        let Some(expected) = self.data_crc32 else {
            return Ok(());
        };
        if self.uses_hash_mac() {
            return Err(Error::InvalidHeader(
                "RAR 5 encrypted CRC32 verification needs encryption keys",
            ));
        }
        let actual = crc32(data);
        if actual == expected {
            Ok(())
        } else {
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                expected,
                actual,
            }))
        }
    }

    pub fn verify_hash(&self, data: &[u8]) -> Result<()> {
        let Some(hash) = &self.hash else {
            return Ok(());
        };
        if self.uses_hash_mac() {
            return Err(Error::InvalidHeader(
                "RAR 5 encrypted hash verification needs encryption keys",
            ));
        }
        match hash.hash_type {
            0 if hash.data.len() == 32 => {
                let actual = blake2sp::hash(data);
                if hash.data == actual {
                    Ok(())
                } else {
                    Err(Error::ChecksumMismatch(crate::ChecksumDetail::Blake2sp))
                }
            }
            0 => Err(Error::InvalidHeader(
                "RAR 5 BLAKE2sp hash record has invalid length",
            )),
            _ => Err(Error::unsupported(
                crate::ArchiveFamily::Rar50Plus,
                "unknown file hash type",
            )),
        }
    }

    /// Checks the authoritative payload checksum, as extraction does.
    pub fn verify_integrity(&self, data: &[u8]) -> Result<()> {
        self.verify_integrity_with_keys(data, None)
    }

    pub(crate) fn uses_hash_mac(&self) -> bool {
        self.encryption
            .as_ref()
            .is_some_and(|encryption| encryption.flags & 0x0002 != 0)
    }

    pub fn recovery_record(&self) -> Result<Option<RecoveryRecord>> {
        if self.name != b"RR" {
            return Ok(None);
        }
        let Some(data) = &self.service_data else {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery service is missing service data",
            ));
        };
        let (percent, len) = read_vint_at(data, 0, data.len())?;
        if len != data.len() {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery service data has trailing bytes",
            ));
        }
        Ok(Some(RecoveryRecord {
            percent,
            payload_size: self.packed_size(),
        }))
    }
}

impl Archive {
    /// A copy holding only the member at `index`, which a non-solid archive needs alone to decode.
    pub(crate) fn with_only_member(&self, index: usize) -> Self {
        let mut files = 0;
        let blocks = self
            .blocks
            .iter()
            .filter(|block| {
                let Block::File(_) = block else {
                    return false;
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
        let (mut file, len, sig) = crate::open_archive_path(path, &options)?;
        if sig.family != ArchiveFamily::Rar50Plus {
            return Err(Error::UnsupportedSignature);
        }
        // The detector found sig.offset inside the scanned prefix of this file.
        let archive_len = usize::try_from(len)
            .map_err(|_| Error::InvalidHeader("RAR 5 archive size overflows usize"))?
            - sig.offset;
        Self::parse_file_backed(
            &mut file,
            archive_len,
            sig.offset,
            ArchiveSource::file(path),
            options,
        )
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

    pub(crate) fn parse_path_with_signature_cached(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        if signature.family != ArchiveFamily::Rar50Plus {
            return Err(Error::UnsupportedSignature);
        }
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let archive_len = usize::try_from(len)
            .map_err(|_| Error::InvalidHeader("RAR 5 archive size overflows usize"))?
            .checked_sub(signature.offset)
            .ok_or(Error::TooShort)?;
        Self::parse_file_backed_cached(
            &mut file,
            archive_len,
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
            // The legacy parsers bound headers by the source length; RAR 5
            // bounds them by the archive's own length, past any SFX prefix.
            ParseSource::Reader {
                mut cursor,
                len,
                source,
            } => Self::parse_file_backed_cached(
                &mut cursor,
                len.checked_sub(signature.offset).ok_or(Error::TooShort)?,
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
        if sig.family != ArchiveFamily::Rar50Plus {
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
        // Signature detection admitted this offset within the immutable input.
        let archive = &input[signature.offset..];
        Self::parse_blocks(
            archive.len(),
            signature.offset,
            ArchiveSource::Memory(Arc::clone(&input)),
            options,
            key_cache,
            |range| Ok(archive[range].to_vec()),
        )
    }

    /// `read` gives a range of the archive, counted from its signature.
    fn parse_blocks(
        archive_len: usize,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
        mut read: impl FnMut(Range<usize>) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let (main, blocks, truncation, damage) = parse_archive_blocks(
            archive_len,
            sfx_offset,
            options,
            &key_cache,
            |offset, len| read(offset..offset + archive_len.saturating_sub(offset).min(len)),
        )?;

        options.check_cancelled()?;
        Ok(Self {
            sfx_offset,
            main,
            blocks,
            source,
            key_cache,
            truncation,
            damage,
        })
    }

    pub(crate) fn parse_file_backed(
        file: &mut (impl Read + std::io::Seek),
        archive_len: usize,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_file_backed_cached(
            file,
            archive_len,
            sfx_offset,
            source,
            options,
            Arc::default(),
        )
    }

    pub(crate) fn parse_file_backed_cached(
        file: &mut (impl Read + std::io::Seek),
        archive_len: usize,
        sfx_offset: usize,
        source: ArchiveSource,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
    ) -> Result<Self> {
        options.check_cancelled()?;
        let signature = read_exact_at(file, sfx_offset, RAR50_SIGNATURE.len())?;
        if signature != RAR50_SIGNATURE {
            return Err(Error::UnsupportedSignature);
        }

        let control = crate::read_control::ReadControl::for_options(&options);
        let mut file = crate::io_util::ReadAhead::new(control.reader(file));
        Self::parse_blocks(
            archive_len,
            sfx_offset,
            source,
            options,
            key_cache,
            |range| read_exact_at(&mut file, sfx_offset + range.start, range.len()),
        )
    }

    fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>> {
        self.source.read_range(range)
    }

    #[cfg(any(all(test, feature = "write"), feature = "recovery"))]
    fn source_len(&self) -> Result<usize> {
        self.source.len()
    }

    fn range_reader(&self, range: Range<usize>) -> Result<crate::source::RangeReader<'_>> {
        self.source.range_reader(range)
    }

    /// The header damage a salvaging parse read past, in file order.
    pub fn header_damage(&self) -> &[crate::HeaderDamage] {
        &self.damage
    }

    /// Where the file ends early, when it is cut short after its last whole
    /// member, such as inside the recovery record or before the end block.
    pub fn truncation(&self) -> Option<&Truncation> {
        self.truncation.as_ref()
    }

    /// The end block's next-volume flag, if there is an end block.
    pub(crate) fn end_has_next_volume(&self) -> Option<bool> {
        self.blocks.iter().find_map(|block| match block {
            Block::End(end) => Some(end.has_next_volume()),
            _ => None,
        })
    }

    pub fn files(&self) -> impl Iterator<Item = &FileHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::File(file) => Some(file),
            _ => None,
        })
    }

    pub fn services(&self) -> impl Iterator<Item = &FileHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::Service(service) => Some(service),
            _ => None,
        })
    }

    /// Decodes the archive-level `CMT` service payload, if any.
    ///
    /// RAR 5 stores comments as `Service` blocks named `CMT`. Archive-level
    /// comments appear before any `File` block; service blocks attached to a
    /// specific file follow that file. This returns only the former.
    pub fn archive_comment(&self) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_password(None)
    }

    /// Same as [`Self::archive_comment`] but supplies a password for
    /// individually-encrypted comment services.
    pub fn archive_comment_with_password(
        &self,
        password: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_options(crate::ArchiveReadOptions::with_optional_password(
            password,
        ))
    }

    /// Decodes the archive comment under the same policy as [`crate::ParsedFile::comment_with_options`].
    /// Its checksum is not checked; [`Self::test_archive_comment_with_options`] checks it.
    pub fn archive_comment_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        self.decoded_archive_comment(options, CommentChecksum::Skip)
    }

    /// Decodes the archive comment, if there is one, and checks it against
    /// its checksum, as [`crate::ParsedFile::test_comment_with_options`] does.
    pub fn test_archive_comment_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<()> {
        self.decoded_archive_comment(options, CommentChecksum::Verify)
            .map(drop)
    }

    fn decoded_archive_comment(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        checksum: CommentChecksum,
    ) -> Result<Option<Vec<u8>>> {
        options.check_cancelled()?;
        for block in &self.blocks {
            match block {
                Block::File(_) => return Ok(None),
                Block::Service(service) if service.name == b"CMT" => {
                    return service
                        .decoded_comment_with_options(self, options, checksum)
                        .map(Some);
                }
                _ => {}
            }
        }
        Ok(None)
    }

    pub fn repair_recovery(&self) -> Result<Vec<u8>> {
        Ok(self.repair_recovery_with_report(None)?.data)
    }

    pub fn repair_recovery_with_report(
        &self,
        password: Option<&[u8]>,
    ) -> Result<crate::RecoveryRepairResult> {
        self.repair_recovery_with_options(crate::ArchiveReadOptions::with_optional_password(
            password,
        ))
    }

    /// Repairs embedded recovery data using password and cancellation only.
    pub fn repair_recovery_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<crate::RecoveryRepairResult> {
        let mut data = Vec::new();
        let report = self.repair_recovery_to_with_options(&mut data, options)?;
        Ok(crate::RecoveryRepairResult { data, report })
    }

    pub fn repair_recovery_to(&self, writer: &mut dyn Write) -> Result<()> {
        self.repair_recovery_to_with_report(writer, None)
            .map(|_| ())
    }

    pub fn repair_recovery_to_with_report(
        &self,
        writer: &mut dyn Write,
        password: Option<&[u8]>,
    ) -> Result<crate::RecoveryRepairReport> {
        self.repair_recovery_to_with_options(
            writer,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    /// Streams repaired bytes with cooperative cancellation; partial output can remain.
    /// Only password and cancellation apply from the read options.
    pub fn repair_recovery_to_with_options(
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
            let password = options.password;
            let control = crate::read_control::ReadControl::for_options(&options);
            let recovery = match self.recovery_service() {
                Ok(recovery) => recovery,
                // The end of the file cut the record short, so its header is
                // gone from the walk. Find its chunks in the raw bytes, as for
                // an archive that doesn't parse.
                Err(_) if self.truncation.is_some() && self.sfx_offset == 0 => {
                    return self.repair_whole_recovery_to(writer, password, None, false, &control);
                }
                Err(error) => return Err(error),
            };
            let recovery_data = recovery.decoded_recovery_data(self, password, &control)?;
            let (available, expected) =
                crate::recovery::rar5::inline_recovery_chunk_counts_with_control(
                    &recovery_data,
                    &control,
                )?;
            let end = self.missing_end_header(password, &control)?;
            let record_end = recovery.block.data_range.end;
            let followed = self
                .blocks
                .iter()
                .any(|block| block_span(block).start == record_end);
            let end_known = followed || end.is_some() || record_end >= self.source_len()?;
            // Headers that are encrypted may come without the password here.
            let keep_record = if available == expected {
                end_known || self.main.encrypted_headers
            } else {
                end_known && self.sfx_offset != 0
            };
            if keep_record {
                return self.repair_recovery_to_legacy(
                    writer,
                    &recovery_data,
                    available,
                    expected,
                    end,
                    &control,
                );
            }
            if let Some(report) =
                self.repair_recovery_to_rebuilding(writer, &recovery_data, end, followed, options)?
            {
                return Ok(report);
            }
            if self.sfx_offset != 0 {
                return Err(Error::InvalidHeader(crate::resync::RECORD_BOUNDS_LOST));
            }
            self.repair_whole_recovery_to(
                writer,
                password,
                Some(recovery.block.data_range.clone()),
                followed,
                &control,
            )
        }
    }

    /// Repairs the archive read whole, as an archive that does not parse is.
    #[cfg(feature = "recovery")]
    fn repair_whole_recovery_to(
        &self,
        writer: &mut dyn Write,
        password: Option<&[u8]>,
        record_range: Option<Range<usize>>,
        followed: bool,
        control: &crate::read_control::ReadControl,
    ) -> Result<crate::RecoveryRepairReport> {
        let bytes = self.read_range(0..self.source_len()?)?;
        let options = crate::recovery::rar5::InlineRepairOptions {
            password,
            control: control.clone(),
            record_range,
            followed,
        };
        let (data, report) =
            crate::recovery::rar5::repair_inline_recovery_archive_with_report(&bytes, &options)?;
        control.finish(control.write_all(writer, &data).map_err(Error::from))?;
        control.check()?;
        Ok(report)
    }

    #[cfg(feature = "recovery")]
    fn recovery_service(&self) -> Result<&FileHeader> {
        self.services()
            .find(|service| matches!(service.recovery_record(), Ok(Some(_))))
            .ok_or(Error::InvalidHeader(
                "RAR 5 archive does not contain an inline recovery record",
            ))
    }

    /// The flags of the end-of-archive header this archive should have. A
    /// volume that splits cleanly on an entry boundary looks like a final one;
    /// unrar and WinRAR both walk such a set from the main header anyway.
    #[cfg(feature = "recovery")]
    fn expected_end_flags(&self) -> EndFlags {
        let continues = self.files().last().is_some_and(FileHeader::is_split_after);
        EndFlags {
            // Set on the recovery record and the end alike, or on neither by rars up to 0.13.7.
            header: self
                .recovery_service()
                .map_or(0, |record| record.block.flags & HFL_SKIP_IF_UNKNOWN),
            archive: if continues { EFL_NEXT_VOLUME } else { 0 },
        }
    }

    /// The end-of-archive header to write, and where, when the file stops
    /// before that header or inside it.
    ///
    /// `None` unless the recovery record is the last block: after any other,
    /// more than the end can be missing.
    #[cfg(feature = "recovery")]
    fn missing_end_header(
        &self,
        password: Option<&[u8]>,
        control: &crate::read_control::ReadControl,
    ) -> Result<Option<(usize, Vec<u8>)>> {
        let (Some(cut), Some(Block::Service(last))) = (&self.truncation, self.blocks.last()) else {
            return Ok(None);
        };
        let at = last.block.data_range.end;
        let source_len = self.source_len()?;
        if !matches!(last.recovery_record(), Ok(Some(_)))
            || !matches!(cut.block, TruncatedBlock::End | TruncatedBlock::Unknown)
            || cut.offset != at as u64
            || source_len - at >= ENCRYPTED_END_LEN
        {
            return Ok(None);
        }
        control.check()?;
        let tail = self.read_range(at..source_len)?;
        let keys = if self.main.encrypted_headers {
            // Far more than the encryption header, which comes first.
            let end = source_len.min(self.sfx_offset + 64 * 1024);
            let start = self.read_range(self.sfx_offset..end)?;
            let options = crate::ArchiveReadOptions::with_optional_password(password);
            archive_header_keys(&archive_first_header(&start, options)?, options)?
        } else {
            None
        };
        let end = frame_end_header(self.expected_end_flags(), &tail, keys.as_ref())?;
        Ok(end.map(|end| (at, end)))
    }

    #[cfg(feature = "recovery")]
    fn repair_recovery_to_legacy(
        &self,
        writer: &mut dyn Write,
        recovery_data: &[u8],
        available: u64,
        expected: u64,
        end: Option<(usize, Vec<u8>)>,
        control: &crate::read_control::ReadControl,
    ) -> Result<crate::RecoveryRepairReport> {
        control.check()?;
        let recovery = self.recovery_service()?;
        let prefix_start = self.sfx_offset;
        let prefix_end = recovery.block.offset;
        let prefix_len = prefix_end
            .checked_sub(prefix_start)
            .ok_or(Error::InvalidHeader(
                "RAR 5 recovery prefix range overflows archive bounds",
            ))?;
        let source_len = self.source_len()?;
        if prefix_end > source_len {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery prefix is out of bounds",
            ));
        }
        let repaired_shards =
            crate::recovery::rar5::repair_inline_recovery_prefix_shards_with_control(
                prefix_len,
                source_len - prefix_start,
                recovery_data,
                |range| {
                    // The repair helper bounds every range by the readable
                    // length, which ends where the source does.
                    let start = prefix_start + range.start;
                    let end = prefix_start + range.end;
                    self.read_range(start..end).map_err(Into::into)
                },
                control,
            )?;

        let read = |range| self.read_range(range);
        copy_source_range(&read, 0..prefix_start, writer, control)?;
        write_repaired_prefix(
            &read,
            prefix_start..prefix_end,
            &repaired_shards,
            writer,
            control,
        )?;
        copy_to_end(&read, prefix_end, source_len, end.as_ref(), writer, control)?;
        let data_repaired = !repaired_shards.is_empty();
        control.check()?;
        Ok(crate::RecoveryRepairReport {
            changed: data_repaired || end.is_some(),
            data_repaired,
            recovery_record_rebuilt: false,
            end_record_rebuilt: end.is_some(),
            available_recovery_shards: Some(available),
            expected_recovery_shards: Some(expected),
        })
    }
    /// Rebuilds a recovery record that lost chunks or was moved by bytes that
    /// went into or out of it, streaming as
    /// [`Self::repair_recovery_to_legacy`] does: the repaired prefix and the
    /// rebuilt record are written as they are made, and only the recovery
    /// chunks and the new record's parity are held. The output is what the
    /// whole-archive repair writes. `followed` says that a block was read right
    /// after the record.
    ///
    /// `None` leaves the repair to the whole-archive path, which can't do an
    /// archive behind other data, before anything is written: a record that is compressed or encrypted, that does not
    /// protect everything before its own block, or that ends the archive, so
    /// an end-of-archive header has to be framed from the repaired bytes.
    #[cfg(feature = "recovery")]
    fn repair_recovery_to_rebuilding(
        &self,
        writer: &mut dyn Write,
        stored: &[u8],
        end: Option<(usize, Vec<u8>)>,
        followed: bool,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Option<crate::RecoveryRepairReport>> {
        use crate::recovery::rar5 as recovery;
        let control = &crate::read_control::ReadControl::for_options(&options);
        control.check()?;
        let service = self.recovery_service()?;
        let mut layout = match recovery::record_layout(
            &|range| Ok(stored[range].to_vec()),
            stored.len(),
            None,
            control,
        ) {
            Ok(layout) => layout,
            Err(recovery::Error::Cancelled) => return Err(Error::Cancelled),
            Err(_) => return Ok(None),
        };
        // From here on, offsets are from the archive start.
        let base = self.sfx_offset;
        let read = |range: Range<usize>| self.read_range(base + range.start..base + range.end);
        let len = self.source_len()? - base;
        let data = service.block.data_range.clone();
        let start = data.start - base;
        layout.record = start + layout.record.start..start + layout.record.end;
        layout.chunks_end += start;
        layout.next = layout.record.end;
        if data.len() != stored.len()
            || layout.protected_size != service.block.offset - base
            || !self.range_holds(data, stored, control)?
        {
            return Ok(None);
        }
        let repaired = recovery::repair_inline_recovery_prefix_shards_with_control(
            layout.protected_size,
            len,
            &layout.recovery_data,
            |range| read(range).map_err(Into::into),
            control,
        )?;
        if !followed {
            let repaired = |range| read_repaired(&read, &repaired, range);
            place_record(&repaired, len, &mut layout, options)?;
        }
        if layout.unsettled {
            // Its header is in place, so the repair leaves what follows as it was read.
            check_unsettled(self)?;
        }
        if layout.record.start < layout.protected_size || layout.record.end >= len {
            return Ok(None);
        }
        copy_source_range(&|range| self.read_range(range), 0..base, writer, control)?;
        let end = end.map(|(at, header)| (at - base, header));
        stream_record_repair(&read, len, &layout, &repaired, end, writer, control).map(Some)
    }

    /// Whether the archive holds `expected` at `range` as it stands, compared
    /// a block at a time.
    #[cfg(feature = "recovery")]
    fn range_holds(
        &self,
        range: Range<usize>,
        expected: &[u8],
        control: &crate::read_control::ReadControl,
    ) -> Result<bool> {
        for (index, start) in (range.start..range.end).step_by(64 * 1024).enumerate() {
            control.check()?;
            let end = start.saturating_add(64 * 1024).min(range.end);
            let offset = index * 64 * 1024;
            if self.read_range(start..end)? != expected[offset..offset + (end - start)] {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Reads a byte range of an archive being repaired.
#[cfg(feature = "recovery")]
type SourceRead<'a> = &'a dyn Fn(Range<usize>) -> Result<Vec<u8>>;

#[cfg(feature = "recovery")]
fn copy_source_range(
    read: SourceRead<'_>,
    range: Range<usize>,
    writer: &mut dyn Write,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    for start in (range.start..range.end).step_by(64 * 1024) {
        control.check()?;
        let data = read(start..(start.saturating_add(64 * 1024)).min(range.end))?;
        control.finish(control.write_all(writer, &data).map_err(Error::from))?;
    }
    control.check()
}

/// Copies the rest of an archive of `len` bytes, with the end-of-archive header
/// `end` in place of anything at its offset.
#[cfg(feature = "recovery")]
fn copy_to_end(
    read: SourceRead<'_>,
    start: usize,
    len: usize,
    end: Option<&(usize, Vec<u8>)>,
    writer: &mut dyn Write,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    let Some((at, header)) = end else {
        return copy_source_range(read, start..len, writer, control);
    };
    copy_source_range(read, start..*at, writer, control)?;
    control.finish(control.write_all(writer, header).map_err(Error::from))
}

/// Copies `prefix` from `read`, with each of `shards`, placed relative to the
/// prefix's start, in place of the bytes it repairs.
#[cfg(feature = "recovery")]
fn write_repaired_prefix(
    read: SourceRead<'_>,
    prefix: Range<usize>,
    shards: &[(Range<usize>, Vec<u8>)],
    writer: &mut dyn Write,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    let mut cursor = prefix.start;
    for (range, bytes) in shards {
        control.check()?;
        copy_source_range(read, cursor..prefix.start + range.start, writer, control)?;
        control.finish(control.write_all(writer, bytes).map_err(Error::from))?;
        cursor = prefix.start + range.end;
    }
    copy_source_range(read, cursor..prefix.end, writer, control)
}

/// [`SourceRead`] of an archive whose prefix has `shards` repaired.
#[cfg(feature = "recovery")]
fn read_repaired(
    read: SourceRead<'_>,
    shards: &[(Range<usize>, Vec<u8>)],
    range: Range<usize>,
) -> Result<Vec<u8>> {
    let mut bytes = read(range.clone())?;
    for (shard, repaired) in shards {
        let (start, end) = (shard.start.max(range.start), shard.end.min(range.end));
        if start < end {
            bytes[start - range.start..end - range.start]
                .copy_from_slice(&repaired[start - shard.start..end - shard.start]);
        }
    }
    Ok(bytes)
}

/// Settles where the record belongs, by its own block's header, and where the
/// next block starts, as bytes put into the record push that one past the end.
/// If the blocks don't tell, the layout stays unsettled for [`check_unsettled`].
#[cfg(feature = "recovery")]
pub(crate) fn place_record(
    read: SourceRead<'_>,
    len: usize,
    layout: &mut crate::recovery::rar5::RecordLayout,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<()> {
    // Salvage would take anything for a header.
    let mut strict = crate::ArchiveReadOptions::with_optional_password(options.password);
    strict.cancellation = options.cancellation;
    let first = archive_first_header(&read(0..len.min(64 * 1024))?, strict);
    strict.check_cancelled()?;
    // What follows the record of something else is its own affair.
    let Ok(first) = first else {
        return Ok(());
    };
    let keys = archive_header_keys(&first, strict)?;
    let mut budget = crate::parse_budget::ParseBudget::new(strict);
    let control = budget.control.clone();
    let mut read_at = |at: usize, count: usize| read(at..at + count);
    let mut header_at = |at: usize| {
        let header = read_block_header(
            &mut |at, count| read(at..at + count),
            at,
            len,
            0,
            keys.as_ref(),
            &mut budget,
            usize::MAX,
        );
        match header {
            Err(error) if crate::resync::candidate_failed(&error) => Ok(None),
            header => header.map(Some),
        }
    };

    let Some(own) = header_at(layout.protected_size)? else {
        layout.unsettled = true;
        return Ok(());
    };
    let data = own.block.data_range.clone();
    if own.block.header_type == HEAD_SERVICE
        && parse_file_header_bytes(&own).is_ok_and(|service| service.name == b"RR")
        && data.len() == layout.record.len()
        && data != layout.record
    {
        layout.in_place = false;
        layout.next = data.end;
        layout.record = data;
    }
    let at = layout.record.end;
    if at < len && header_at(at)?.is_some() {
        return Ok(());
    }
    let found = crate::resync::scan(
        layout.chunks_end,
        len,
        &mut crate::resync::ResyncBudget::new(len),
        &control,
        &mut read_at,
        &|prefix, left| match &keys {
            Some(keys) => encrypted_resync_probe(keys, prefix, left),
            None => resync_probe(prefix, left),
        },
        &mut |at, _| Ok(header_at(at)?.is_some()),
    )?;
    if let Some(found) = found {
        layout.next = found;
        return Ok(());
    }
    let rest = at.min(len)..len;
    let cut_end = rest.len() < ENCRYPTED_END_LEN
        && frame_end_header(EndFlags::default(), &read(rest)?, keys.as_ref())?.is_some();
    layout.unsettled = !cut_end && !layout.complete(len);
    Ok(())
}

/// Refuses a repaired archive whose record [`place_record`] left unsettled,
/// unless every member before that can still be read.
#[cfg(feature = "recovery")]
pub(crate) fn check_unsettled(repaired: &Archive) -> Result<()> {
    let cut = repaired.truncation.as_ref();
    if repaired.damage.is_empty() && cut.is_none_or(|cut| cut.members_complete) {
        Ok(())
    } else {
        Err(Error::InvalidHeader(crate::resync::RECORD_BOUNDS_LOST))
    }
}

/// Writes the `len`-byte archive `read` serves, repaired against the record
/// `layout` places in it: the damaged shards of the protected prefix replaced
/// by `repaired`, and a record that lost chunks or was moved rebuilt where
/// admitted. Streams as
/// [`Archive::repair_recovery_to_legacy`] does; only the surviving chunks and
/// a rebuilt record's parity are held. `end` is an end-of-archive header to
/// write at an offset, in place of what is there. The output is what
/// [`crate::recovery::rar5::repair_inline_recovery_archive_with_report`]
/// writes.
#[cfg(feature = "recovery")]
fn stream_record_repair(
    read: SourceRead<'_>,
    len: usize,
    layout: &crate::recovery::rar5::RecordLayout,
    repaired: &[(Range<usize>, Vec<u8>)],
    end: Option<(usize, Vec<u8>)>,
    writer: &mut dyn Write,
    control: &crate::read_control::ReadControl,
) -> Result<crate::RecoveryRepairReport> {
    use crate::recovery::rar5 as recovery;
    let protected = layout.protected_size;
    let record = layout.record.clone();
    let data_repaired = !repaired.is_empty();
    let complete = layout.complete(len);
    // Refused rebuilds keep the incomplete record, as the whole-archive
    // repair does when its own rebuild is refused.
    let rebuild =
        !complete && recovery::record_rebuild_admitted(layout.plan, protected as u64, len as u64);
    if !rebuild && layout.displaced() {
        recovery::admit_record_rebuild(layout.plan, len as u64)?;
        return Err(recovery::Error::BadRecoveryChunk.into());
    }
    let end = end.filter(|_| complete || rebuild);

    write_repaired_prefix(read, 0..protected, repaired, writer, control)?;
    if rebuild {
        copy_source_range(read, protected..record.start, writer, control)?;
        let mut body = RepairedPrefix {
            read,
            len: protected,
            shards: repaired,
            pos: 0,
            control,
        };
        let written =
            recovery::write_rebuilt_record(&mut body, protected as u64, layout.plan, writer);
        control.check()?;
        written?;
        copy_to_end(
            read,
            layout.next.min(len),
            len,
            end.as_ref(),
            writer,
            control,
        )?;
    } else {
        copy_to_end(read, protected, len, end.as_ref(), writer, control)?;
    }
    control.check()?;
    Ok(crate::RecoveryRepairReport {
        changed: data_repaired || rebuild || end.is_some(),
        data_repaired,
        recovery_record_rebuilt: rebuild,
        end_record_rebuilt: end.is_some(),
        available_recovery_shards: Some(layout.available),
        expected_recovery_shards: Some(layout.plan.recovery_shards),
    })
}

/// The protected prefix as it reads once repaired: the archive's bytes, with
/// each repaired shard in place of the damaged one. Reads stop at
/// cancellation.
#[cfg(feature = "recovery")]
struct RepairedPrefix<'a> {
    read: SourceRead<'a>,
    len: usize,
    /// In order, as the repair returns them.
    shards: &'a [(Range<usize>, Vec<u8>)],
    pos: usize,
    control: &'a crate::read_control::ReadControl,
}

#[cfg(feature = "recovery")]
impl std::io::Read for RepairedPrefix<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.control.check().map_err(std::io::Error::other)?;
        if self.pos >= self.len || buffer.is_empty() {
            return Ok(0);
        }
        let want = buffer.len().min(self.len - self.pos);
        let next = self.shards.iter().find(|(range, _)| range.end > self.pos);
        let count = match next {
            Some((range, bytes)) if range.start <= self.pos => {
                let from = self.pos - range.start;
                let count = want.min(range.end - self.pos);
                buffer[..count].copy_from_slice(&bytes[from..from + count]);
                count
            }
            _ => {
                let until = next.map_or(self.len, |(range, _)| range.start);
                let count = want.min(until - self.pos);
                let bytes =
                    (self.read)(self.pos..self.pos + count).map_err(std::io::Error::other)?;
                buffer[..count].copy_from_slice(&bytes);
                count
            }
        };
        self.pos += count;
        Ok(count)
    }
}

#[cfg(feature = "recovery")]
impl std::io::Seek for RepairedPrefix<'_> {
    fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
        let target = match from {
            std::io::SeekFrom::Start(at) => Some(at),
            std::io::SeekFrom::End(delta) => (self.len as u64).checked_add_signed(delta),
            std::io::SeekFrom::Current(delta) => (self.pos as u64).checked_add_signed(delta),
        }
        .ok_or_else(|| std::io::Error::other("seek before the start of the prefix"))?;
        self.pos = usize::try_from(target).map_err(std::io::Error::other)?;
        Ok(target)
    }
}

impl Rev5Volume {
    pub(crate) fn has_signature(input: &[u8]) -> bool {
        input.starts_with(REV5_SIGNATURE)
    }

    /// The volume of the set that `data` is, by its size and CRC, trying
    /// `named` first.
    pub(crate) fn place(&self, named: Option<usize>, data: &[u8]) -> Option<usize> {
        let len = data.len() as u64;
        if self
            .data_volumes
            .iter()
            .all(|volume| volume.file_size != len)
        {
            return None;
        }
        let crc = crc32(data);
        let is = |volume: &Rev5DataVolume| volume.file_size == len && volume.crc32 == crc;
        named
            .filter(|&index| self.data_volumes.get(index).is_some_and(is))
            .or_else(|| self.data_volumes.iter().position(is))
    }

    pub fn parse(input: &[u8]) -> Result<Self> {
        let (meta, payload_range) = Rev5VolumeMeta::parse_with_payload_range(input)?;
        let payload = &input[payload_range];
        let actual_payload_crc = crc32(payload);
        if actual_payload_crc != meta.payload_crc32 {
            return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                expected: meta.payload_crc32,
                actual: actual_payload_crc,
            }));
        }

        Ok(Self {
            version: meta.version,
            data_count: meta.data_count,
            recovery_count: meta.recovery_count,
            recovery_number: meta.recovery_number,
            payload_crc32: meta.payload_crc32,
            payload_size: meta.payload_size,
            payload: payload.to_vec(),
            data_volumes: meta.data_volumes,
        })
    }
}

impl Rev5VolumeMeta {
    pub fn parse(input: &[u8]) -> Result<Self> {
        Self::parse_with_payload_range(input).map(|(meta, _)| meta)
    }

    fn parse_with_payload_range(input: &[u8]) -> Result<(Self, Range<usize>)> {
        if !Rev5Volume::has_signature(input) {
            return Err(Error::UnsupportedSignature);
        }
        if input.len() < 16 {
            return Err(Error::TooShort);
        }
        // The complete 16-byte REV prefix was admitted above.
        let header_crc = u32::from_le_bytes([input[8], input[9], input[10], input[11]]);
        let header_size = u32::from_le_bytes([input[12], input[13], input[14], input[15]]) as usize;
        if header_size <= 5 || header_size > 0x100000 {
            return Err(Error::InvalidHeader("RAR 5 REV header size is invalid"));
        }
        // The header-size limit above keeps this sum within usize even on 32-bit hosts.
        let header_end = 16 + header_size;
        if header_end > input.len() {
            return Err(Error::TooShort);
        }
        let actual_header_crc = crc32(&input[12..header_end]);
        if actual_header_crc != header_crc {
            return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                expected: header_crc,
                actual: actual_header_crc,
            }));
        }

        let body = &input[16..header_end];
        if body.len() < 11 {
            return Err(Error::TooShort);
        }
        // The complete fixed 11-byte REV prefix was admitted above.
        let version = body[0];
        if version != 1 {
            return Err(Error::unsupported(
                crate::ArchiveFamily::Rar50Plus,
                "REV version",
            ));
        }
        let data_count = u16::from_le_bytes([body[1], body[2]]);
        let recovery_count = u16::from_le_bytes([body[3], body[4]]);
        let recovery_number = u16::from_le_bytes([body[5], body[6]]);
        let payload_crc32 = u32::from_le_bytes([body[7], body[8], body[9], body[10]]);
        let first_recovery_number = u32::from(data_count);
        let recovery_end = first_recovery_number + u32::from(recovery_count);
        let recovery_number = u32::from(recovery_number);
        if recovery_count == 0
            || recovery_number < first_recovery_number
            || recovery_number >= recovery_end
        {
            return Err(Error::InvalidHeader("RAR 5 REV volume number is invalid"));
        }

        // data_count is u16, so the complete table fits in usize on 32-bit hosts.
        let expected_table_end = 11 + data_count as usize * 12;
        if body.len() < expected_table_end {
            return Err(Error::InvalidHeader(
                "RAR 5 REV metadata table size is invalid",
            ));
        }
        let mut data_volumes = Vec::with_capacity(data_count as usize);
        for index in 0..usize::from(data_count) {
            // The whole 12-byte metadata table was admitted above.
            let entry = &body[11 + index * 12..11 + (index + 1) * 12];
            let file_size = u64::from_le_bytes([
                entry[0], entry[1], entry[2], entry[3], entry[4], entry[5], entry[6], entry[7],
            ]);
            let crc = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
            data_volumes.push(Rev5DataVolume {
                file_size,
                crc32: crc,
            });
        }

        Ok((
            Self {
                version,
                data_count,
                recovery_count,
                recovery_number: recovery_number as u16,
                payload_crc32,
                payload_size: (input.len() - header_end) as u64,
                data_volumes,
            },
            header_end..input.len(),
        ))
    }
}

impl From<&Rev5Volume> for Rev5VolumeMeta {
    fn from(volume: &Rev5Volume) -> Self {
        Self {
            version: volume.version,
            data_count: volume.data_count,
            recovery_count: volume.recovery_count,
            recovery_number: volume.recovery_number,
            payload_crc32: volume.payload_crc32,
            payload_size: volume.payload_size,
            data_volumes: volume.data_volumes.clone(),
        }
    }
}

impl From<Rev5Volume> for Rev5VolumeMeta {
    fn from(volume: Rev5Volume) -> Self {
        Self {
            version: volume.version,
            data_count: volume.data_count,
            recovery_count: volume.recovery_count,
            recovery_number: volume.recovery_number,
            payload_crc32: volume.payload_crc32,
            payload_size: volume.payload_size,
            data_volumes: volume.data_volumes,
        }
    }
}

/// Rebuilds missing and damaged volumes of a RAR 5 set from its recovery
/// volumes, and hands every volume of the set to `write` in order. A volume is
/// damaged when it does not match its size and checksum in `recovery_volumes`.
///
/// [`crate::VolumeRepair`] reads and places the files of a set too.
pub fn repair_rev5_volumes_to<F>(
    data_volumes: &[Option<&[u8]>],
    recovery_volumes: &[Rev5Volume],
    mut write: F,
) -> Result<()>
where
    F: FnMut(usize, &[u8]) -> Result<()>,
{
    #[cfg(not(feature = "recovery"))]
    {
        let _ = (data_volumes, recovery_volumes, &mut write);
        Err(Error::FeatureDisabled {
            feature: "recovery",
        })
    }
    #[cfg(feature = "recovery")]
    {
        let first = recovery_volumes.first().ok_or(Error::InvalidHeader(
            "RAR 5 REV recovery volume set is empty",
        ))?;
        let data_count = usize::from(first.data_count);
        if data_volumes.len() != data_count {
            return Err(Error::InvalidHeader(
                "RAR 5 REV data volume count does not match metadata",
            ));
        }
        if recovery_volumes.iter().any(|rev| {
            rev.version != first.version
                || rev.data_count != first.data_count
                || rev.recovery_count != first.recovery_count
                || rev.data_volumes != first.data_volumes
                || rev.payload.len() != first.payload.len()
        }) {
            return Err(Error::InvalidHeader(
                "RAR 5 REV recovery volume metadata differs across files",
            ));
        }

        let mut shards = Vec::with_capacity(data_count);
        for (index, data) in data_volumes.iter().enumerate() {
            let Some(data) = data else {
                shards.push(None);
                continue;
            };
            let meta = &first.data_volumes[index];
            if data.len() as u64 != meta.file_size || crc32(data) != meta.crc32 {
                shards.push(None);
            } else {
                shards.push(Some(*data));
            }
        }

        let recovery_rows: Vec<_> = recovery_volumes
            .iter()
            .map(|rev| {
                let row = usize::from(rev.recovery_number)
                    .checked_sub(data_count)
                    .ok_or(Error::InvalidHeader("RAR 5 REV recovery number is invalid"))?;
                Ok((row, rev.payload.as_slice()))
            })
            .collect::<Result<_>>()?;
        let mut seen_recovery_rows = std::collections::HashSet::with_capacity(recovery_rows.len());
        if recovery_rows
            .iter()
            .any(|(row, _)| !seen_recovery_rows.insert(*row))
        {
            return Err(Error::InvalidHeader(
                "RAR 5 REV recovery volume set contains duplicate recovery rows",
            ));
        }
        let repaired = crate::recovery::rar5::reconstruct_data_shards(&shards, &recovery_rows)?;

        for (index, (mut shard, meta)) in repaired.into_iter().zip(&first.data_volumes).enumerate()
        {
            let file_size = usize::try_from(meta.file_size)
                .map_err(|_| Error::InvalidHeader("RAR 5 REV data volume size overflows usize"))?;
            if shard.len() < file_size {
                return Err(Error::InvalidHeader(
                    "RAR 5 REV repaired shard is shorter than data volume size",
                ));
            }
            shard.truncate(file_size);
            let actual = crc32(&shard);
            if actual != meta.crc32 {
                return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                    expected: meta.crc32,
                    actual,
                }));
            }
            write(index, &shard)?;
        }
        Ok(())
    }
}

pub fn repair_inline_recovery_bytes(input: &[u8]) -> Result<Vec<u8>> {
    Ok(repair_inline_recovery_bytes_with_report(input)?.data)
}

pub fn repair_inline_recovery_bytes_with_report(
    input: &[u8],
) -> Result<crate::RecoveryRepairResult> {
    repair_inline_recovery_bytes_with_options(input, crate::ArchiveReadOptions::new())
}

/// [`repair_inline_recovery_bytes_with_options`] for an archive read from
/// `reader` as needed, published to `path` as
/// [`crate::RecoveryRepairResult::write_to_path`] publishes: written beside
/// it, synced if it replaces an existing file, checked to parse, and renamed
/// over it only then. The destination is
/// untouched on failure.
///
/// Neither the archive nor its repaired copy is held, only the recovery
/// chunks and a rebuilt record's parity. An archive that ends at its recovery
/// record, or a few bytes after it, is still read whole: its end-of-archive
/// header has to be framed from the repaired bytes.
pub fn repair_inline_recovery_to_path_with_options<R: Read + std::io::Seek + Send + 'static>(
    reader: R,
    path: &std::path::Path,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<crate::RecoveryRepairReport> {
    #[cfg(not(feature = "recovery"))]
    {
        let _ = (reader, path, options);
        Err(Error::FeatureDisabled {
            feature: "recovery",
        })
    }
    #[cfg(feature = "recovery")]
    {
        use crate::recovery::rar5 as recovery;
        options.check_cancelled()?;
        let control = crate::read_control::ReadControl::for_options(&options);
        let source =
            crate::source::ArchiveSource::Reader(crate::source::ReaderSource::new(reader)?);
        let len = source.len()?;
        if len < RAR50_SIGNATURE.len()
            || source.read_range(0..RAR50_SIGNATURE.len())? != RAR50_SIGNATURE
        {
            return Err(Error::UnsupportedSignature);
        }
        let read = |range| source.read_range(range);
        let mut layout = recovery::record_layout(
            &|range| read(range).map_err(Into::into),
            len,
            None,
            &control,
        )?;
        // The whole-archive repair refuses these too.
        if layout.protected_size > len {
            return Err(recovery::Error::BadRecoveryChunk.into());
        }
        let shards = recovery::repair_inline_recovery_prefix_shards_with_control(
            layout.protected_size,
            len,
            &layout.recovery_data,
            |range| read(range).map_err(Into::into),
            &control,
        )?;
        let repaired = |range| read_repaired(&read, &shards, range);
        place_record(&repaired, len, &mut layout, options)?;
        if layout.record.start < layout.protected_size {
            return Err(recovery::Error::BadRecoveryChunk.into());
        }
        let protected = layout.protected_size as u64;
        let complete = layout.complete(len);
        let rebuild =
            !complete && recovery::record_rebuild_admitted(layout.plan, protected, len as u64);
        let past_record = len.saturating_sub(layout.next);
        let frames_end = (complete || rebuild)
            && past_record < ENCRYPTED_END_LEN
            && may_be_cut_end(&read(len - past_record..len)?);

        let (mut pending, mut output) = crate::pending_archive::PendingArchive::create(path)?;
        let report = if frames_end {
            let repaired = repair_inline_recovery_bytes_with_options(&read(0..len)?, options)?;
            control.finish(
                control
                    .write_all(&mut output, &repaired.data)
                    .map_err(Error::from),
            )?;
            repaired.report
        } else {
            stream_record_repair(&read, len, &layout, &shards, None, &mut output, &control)?
        };
        crate::publish::sync_if_replacing(&output, path)?;
        drop(output);
        let written = pending
            .path
            .clone()
            .expect("the pending archive is not yet published");
        // Published only if it parses, as the in-memory repair returns only then.
        let repaired = crate::ArchiveReader::read_path_with_options(&written, options)?;
        if let (true, Some(repaired)) = (layout.unsettled, repaired.as_rar50()) {
            check_unsettled(repaired)?;
        }
        control.check()?;
        pending.publish(path)?;
        Ok(report)
    }
}

pub fn repair_inline_recovery_bytes_with_options(
    input: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<crate::RecoveryRepairResult> {
    #[cfg(not(feature = "recovery"))]
    {
        let _ = (input, options);
        Err(Error::FeatureDisabled {
            feature: "recovery",
        })
    }
    #[cfg(feature = "recovery")]
    {
        options.check_cancelled()?;
        if !input.starts_with(RAR50_SIGNATURE) {
            return Err(Error::UnsupportedSignature);
        }
        let repair_options = crate::recovery::rar5::InlineRepairOptions {
            password: options.password,
            control: crate::read_control::ReadControl::for_options(&options),
            ..Default::default()
        };
        let (repaired, report) = crate::recovery::rar5::repair_inline_recovery_archive_with_report(
            input,
            &repair_options,
        )
        .map_err(Error::from)?;
        let parse_target = if repaired == input { input } else { &repaired };
        let _ = Archive::parse_with_options(parse_target, options)?;
        Ok(crate::RecoveryRepairResult {
            data: repaired,
            report,
        })
    }
}

/// Frames a replacement end-of-archive header for the archive in `input`,
/// which stops where the header belongs. `tail` is what follows there; `None`
/// when that is not such a header cut short.
///
/// A volume whose last entry runs into the next part has to keep saying so,
/// and only the parsed blocks show that, so `input` is read back here. It is
/// the repaired archive rather than the damaged one, so the blocks it walks
/// are the ones the caller is about to write.
#[cfg(feature = "recovery")]
pub(crate) fn recovery_end_header(
    input: &[u8],
    tail: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Option<Vec<u8>>> {
    options.check_cancelled()?;
    let flags = match Archive::parse_with_options(input, options) {
        Ok(archive) => archive.expected_end_flags(),
        Err(error) => {
            recovery_end_parse_error(error)?;
            EndFlags::default()
        }
    };
    let first = match archive_first_header(input, options) {
        Ok(first) => first,
        // What follows the record of something else is its own affair.
        Err(_) if !tail.is_empty() => return Ok(None),
        Err(error) => return Err(error),
    };
    let keys = archive_header_keys(&first, options)?;
    frame_end_header(flags, tail, keys.as_ref())
}

/// The first header of the archive that starts `input`.
#[cfg(feature = "recovery")]
fn archive_first_header(
    input: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<ParsedBlockHeader> {
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    parse_block_header_bytes(input, RAR50_SIGNATURE.len(), 0, None, &mut budget)
}

/// The keys an archive's first header holds, if its headers are encrypted.
#[cfg(feature = "recovery")]
fn archive_header_keys(
    first: &ParsedBlockHeader,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Option<Rar50Keys>> {
    if first.block.header_type != HEAD_CRYPT {
        return Ok(None);
    }
    parse_archive_encryption_header(first, options.password, &KeyCache::default())
        .map(|(keys, ..)| Some(keys))
}

/// The flags an archive's other blocks suggest for its end-of-archive header.
#[cfg(feature = "recovery")]
#[derive(Debug, Clone, Copy, Default)]
struct EndFlags {
    header: u64,
    archive: u64,
}

/// An encrypted end-of-archive header is an IV and one cipher block. A plain
/// one is shorter.
#[cfg(feature = "recovery")]
const ENCRYPTED_END_LEN: usize = 32;

/// Whether the bytes after the last block may be an end-of-archive header cut
/// short: they are too few to be anything else that is whole.
#[cfg(feature = "recovery")]
pub(crate) fn may_be_cut_end(tail: &[u8]) -> bool {
    let options = crate::ArchiveReadOptions::new();
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    tail.len() < ENCRYPTED_END_LEN
        && parse_block_header_bytes(tail, 0, 0, None, &mut budget).is_err()
}

/// The end-of-archive header that starts with `tail`, or `None` if there is
/// none. The header holds only flags, and starts with a CRC over them, so one
/// byte of it is enough to tell which are set; without any it gets `flags`.
/// An IV that is still there is used again, which restores the header as it was.
#[cfg(feature = "recovery")]
fn frame_end_header(
    flags: EndFlags,
    tail: &[u8],
    keys: Option<&Rar50Keys>,
) -> Result<Option<Vec<u8>>> {
    let iv: Option<[u8; 16]> = keys.and_then(|_| tail.first_chunk().copied());
    for (header, archive) in [
        (flags.header, flags.archive),
        (flags.header, flags.archive ^ EFL_NEXT_VOLUME),
        (flags.header ^ HFL_SKIP_IF_UNKNOWN, flags.archive),
        (
            flags.header ^ HFL_SKIP_IF_UNKNOWN,
            flags.archive ^ EFL_NEXT_VOLUME,
        ),
    ] {
        let mut specific = framing::HeaderScratch::<10>::new();
        specific.vint(archive);
        let image = framing::HeaderImage::new(HEAD_END, header, None, &specific, &[])?;
        let mut end = vec![0; image.header_len(keys.is_some())?];
        image.render_into_with_iv(keys, iv, &mut end)?;
        // Part of an IV says nothing, and no block is that short.
        let part_of_iv = keys.is_some() && iv.is_none();
        if tail.len() < end.len() && (part_of_iv || end.starts_with(tail)) {
            return Ok(Some(end));
        }
    }
    Ok(None)
}

#[cfg(feature = "recovery")]
fn recovery_end_parse_error(error: Error) -> Result<()> {
    if error.kind() == crate::ErrorKind::Cancelled {
        Err(error)
    } else {
        Ok(())
    }
}

fn parse_main_header_bytes(parsed: &ParsedBlockHeader) -> Result<MainHeader> {
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone());
    let archive_flags = reader.read_vint()?;
    let volume_number = if archive_flags & MHFL_VOLUME_NUMBER != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let (extras, complete) =
        parse_main_extra_area(&parsed.header, parsed.extra_range.clone(), &parsed.control)?;
    Ok(MainHeader {
        block: parsed.block.clone(),
        archive_flags,
        volume_number,
        extras,
        encrypted_headers: false,
        rewrite_metadata_complete: complete && reader.pos == reader.end,
    })
}

fn parse_main_extra_area(
    input: &[u8],
    range: Range<usize>,
    control: &crate::read_control::ReadControl,
) -> Result<(Vec<MainExtraRecord>, bool)> {
    let mut records = Vec::new();
    let mut complete = true;
    let mut seen = std::collections::HashSet::new();
    let parsed_complete =
        parse_extra_records(input, range, false, control, |record_type, data| {
            complete &= seen.insert(record_type);
            match record_type {
                MHEXTRA_LOCATOR => {
                    let mut reader = HeaderReader::new(input, data.start..data.end);
                    let flags = reader.read_vint()?;
                    let quick_open_offset = if flags & MHEXTRA_LOCATOR_QUICK_OPEN != 0 {
                        Some(reader.read_vint()?)
                    } else {
                        None
                    };
                    let recovery_record_offset = if flags & MHEXTRA_LOCATOR_RECOVERY != 0 {
                        Some(reader.read_vint()?)
                    } else {
                        None
                    };
                    complete &= flags & !3 == 0 && reader.pos == reader.end;
                    // LOCATOR records are intentionally forward-compatible: known
                    // offsets are parsed and any trailing bytes remain reserved for
                    // future flags.
                    records.push(MainExtraRecord::Locator(LocatorRecord {
                        flags,
                        quick_open_offset,
                        recovery_record_offset,
                    }));
                    Ok(())
                }
                MHEXTRA_ARCHIVE_METADATA => {
                    let mut reader = HeaderReader::new(input, data.start..data.end);
                    let flags = reader.read_vint()?;
                    let name = if flags & MHEXTRA_ARCHIVE_METADATA_NAME != 0 {
                        let name_len = usize_from_u64(
                            reader.read_vint()?,
                            "RAR 5 archive metadata name length overflows usize",
                        )?;
                        Some(reader.read_bytes(name_len)?.to_vec())
                    } else {
                        None
                    };
                    let creation_time = if flags & MHEXTRA_ARCHIVE_METADATA_TIME != 0 {
                        Some(if flags & 4 != 0 && flags & 8 == 0 {
                            u64::from(reader.read_u32()?)
                        } else {
                            reader.read_u64()?
                        })
                    } else {
                        None
                    };
                    if reader.pos != reader.end {
                        return Err(Error::InvalidHeader(
                            "RAR 5 archive metadata record has trailing bytes",
                        ));
                    }
                    complete &= flags & !15 == 0 && (flags & 8 == 0 || flags & 4 != 0);
                    records.push(MainExtraRecord::ArchiveMetadata(ArchiveMetadataRecord {
                        flags,
                        name,
                        creation_time,
                    }));
                    Ok(())
                }
                _ => {
                    complete = false;
                    Ok(())
                }
            }
        })?;
    Ok((records, complete && parsed_complete))
}

fn parse_file_header_bytes(parsed: &ParsedBlockHeader) -> Result<FileHeader> {
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone());
    let file_flags = reader.read_vint()?;
    let unpacked_size = reader.read_vint()?;
    let attributes = reader.read_vint()?;
    let mtime = if file_flags & FHFL_MTIME != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let data_crc32 = if file_flags & FHFL_CRC32 != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let compression_info = reader.read_vint()?;
    let host_os = reader.read_vint()?;
    let name_len = usize_from_u64(
        reader.read_vint()?,
        "RAR 5 file name length overflows usize",
    )?;
    let name = reader.read_bytes(name_len)?.to_vec();
    let mut file = FileHeader {
        wrong_password: false,
        cut_short: false,
        history_lost: false,
        version: None,
        block: parsed.block.clone(),
        file_flags,
        rewrite_metadata_complete: reader.pos == reader.end,
        unpacked_size,
        attributes,
        mtime,
        htime_mtime: None,
        htime_mtime_refinement: None,
        file_times: None,
        data_crc32,
        compression_info,
        host_os,
        name,
        hash: None,
        redirection: None,
        service_data: None,
        encrypted: false,
        encryption: None,
        crypto: None,
    };
    parse_file_extra_area(
        &parsed.header,
        parsed.extra_range.clone(),
        parsed.block.header_type == HEAD_SERVICE,
        &mut file,
        &parsed.control,
    )?;
    Ok(file)
}

fn parse_file_extra_area(
    input: &[u8],
    range: Range<usize>,
    is_service: bool,
    file: &mut FileHeader,
    control: &crate::read_control::ReadControl,
) -> Result<()> {
    if file.block.extra_area_size.is_none() {
        return Ok(());
    }
    let mut seen = 0u64;
    let complete = parse_extra_records(input, range, is_service, control, |record_type, data| {
        let bit = 1u64
            .checked_shl(record_type as u32)
            .filter(|_| record_type < 64)
            .unwrap_or(0);
        if bit == 0 || seen & bit != 0 {
            file.rewrite_metadata_complete = false;
        }
        seen |= bit;
        let parsed = (|| -> Result<()> {
            match record_type {
                FHEXTRA_CRYPT => {
                    let encryption = parse_file_encryption_record(input, data)?;
                    file.rewrite_metadata_complete &=
                        encryption.version == 0 && encryption.flags & !3 == 0;
                    file.encrypted = true;
                    file.encryption = Some(encryption);
                }
                FHEXTRA_HASH => {
                    let (hash_type, hash_type_len) = read_vint_at(input, data.start, data.end)?;
                    if hash_type == 0 && data.len() != hash_type_len + 32 && control.salvage() {
                        // Without salvage, verification refuses the member.
                        return Err(Error::InvalidHeader(
                            "RAR 5 BLAKE2sp hash record has invalid length",
                        ));
                    }
                    file.rewrite_metadata_complete &=
                        hash_type == 0 && data.len() == hash_type_len + 32;
                    file.hash = Some(FileHash {
                        hash_type,
                        data: input[data.start + hash_type_len..data.end].to_vec(),
                    });
                }
                FHEXTRA_REDIR => {
                    let link = parse_file_redirection_record(input, data)?;
                    if link.target_name.is_empty() && control.salvage() {
                        // Without salvage, extraction refuses the link.
                        return Err(Error::InvalidHeader(
                            "RAR 5 file redirection has an empty target",
                        ));
                    }
                    file.rewrite_metadata_complete &= !is_service && link.is_supported();
                    file.redirection = Some(link);
                }
                FHEXTRA_HTIME => {
                    let flags = read_vint_at(input, data.start, data.end).ok();
                    let times = flags.and_then(|(flags, len)| {
                        crate::file_times::TimeRecord::parse(
                            flags,
                            &input[data.start + len..data.end],
                        )
                    });
                    let parsed = parse_htime_mtime(input, data);
                    file.rewrite_metadata_complete &= times.is_some()
                        && !(file.mtime.is_some()
                            && times.is_some_and(|times| times.modified.is_some()));
                    file.file_times = times;
                    file.htime_mtime = parsed.map(|(seconds, _)| seconds);
                    file.htime_mtime_refinement = parsed.and_then(|(_, detail)| detail);
                }
                FHEXTRA_VERSION => {
                    // RAR 5 file versioning: the record carries a flags vint
                    // (no flags are defined) then the version-number vint.
                    // Adopt the record by appending ";N" to the member name;
                    // the newest version has no record at all. Version 0 is
                    // "no version" and gets no suffix either. Service blocks
                    // never carry versions, so those names must stay untouched.
                    // Reference readers do not fail an archive over a record
                    // they cannot read, so a short record counts as version 0.
                    let flags_len = read_vint_at(input, data.start, data.end)
                        .map(|(_, len)| len)
                        .unwrap_or_default();
                    let version = read_vint_at(input, data.start + flags_len, data.end)
                        .map(|(version, _)| version)
                        .unwrap_or_default();
                    if !is_service && version != 0 {
                        file.name
                            .extend_from_slice(format!(";{version}").as_bytes());
                        file.version = Some(version);
                    }
                    // The in-memory name no longer matches the stored header
                    // bytes, and the writer does not re-emit this record, so a
                    // rewrite could not reproduce the archive faithfully.
                    file.rewrite_metadata_complete = false;
                }
                FHEXTRA_SUBDATA => {
                    file.rewrite_metadata_complete &=
                        is_service && (data.is_empty() || file.name == b"RR");
                    file.service_data = Some(input[data].to_vec());
                }
                _ => {
                    file.rewrite_metadata_complete = false;
                }
            }
            Ok(())
        })();
        match parsed {
            // Salvage drops a malformed optional record and keeps the rest of
            // the header. An encryption record isn't optional.
            Err(error) if control.salvage() && record_type != FHEXTRA_CRYPT => {
                file.rewrite_metadata_complete = false;
                control.report_damage(
                    file.block.offset,
                    crate::HeaderDamageKind::DroppedRecord {
                        record: record_type,
                        reason: crate::header_damage::record_reason(&error),
                    },
                );
                Ok(())
            }
            parsed => parsed,
        }
    })?;
    file.rewrite_metadata_complete &= complete;
    Ok(())
}

/// Reads the modification time out of an `FHEXTRA_HTIME` record.
///
/// Layout is flags, then the present times in the order mtime, ctime, atime,
/// then, when flag `0x0010` is set, one sub-second remainder per time in that
/// same order. Under flag `0x0001` a time is `uint32` Unix seconds; without it
/// a time is a `uint64` Windows FILETIME. Unix modification-time fractions follow
/// all the present whole-second values; FILETIME embeds its fraction in the ticks.
///
/// A malformed whole-second value yields `None`; malformed fractional detail is
/// ignored while retaining valid seconds. The reference
/// readers do not fail an archive over a time they cannot read, and neither
/// should we lose the file over it.
fn parse_htime_mtime(
    input: &[u8],
    range: Range<usize>,
) -> Option<(u32, Option<crate::TimeRefinement>)> {
    // Slice to the record first: malformed time fields must not borrow bytes
    // from a following extra record or the file payload.
    let data = &input[range];
    let (flags, at) = read_vint_at(data, 0, data.len()).ok()?;
    if flags & 2 == 0 {
        return None;
    }
    let (seconds, nanos) = if flags & 1 != 0 {
        let seconds =
            u32::from_le_bytes(data.get(at..at + 4)?.try_into().expect("four-byte slice"));
        // Unix fractions follow ALL present whole-second values, not each value.
        let count = (flags & 0x0e).count_ones() as usize;
        // A vint occupies at most ten bytes; at most three u32 times follow.
        let fraction_at = at + count * 4;
        let nanos = if flags & 0x10 != 0 {
            data.get(fraction_at..fraction_at + 4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("four-byte slice")))
                .filter(|nanos| *nanos < 1_000_000_000)
        } else {
            None
        };
        (seconds, nanos)
    } else {
        let ticks = u64::from_le_bytes(data.get(at..at + 8)?.try_into().expect("eight-byte slice"));
        let seconds =
            (ticks / FILETIME_TICKS_PER_SECOND).checked_sub(FILETIME_UNIX_EPOCH_SECONDS)?;
        let nanos = ((ticks % FILETIME_TICKS_PER_SECOND) * 100) as u32;
        (u32::try_from(seconds).ok()?, Some(nanos))
    };
    Some((
        seconds,
        nanos.map(|nanoseconds| crate::TimeRefinement {
            add_second: false,
            nanoseconds,
        }),
    ))
}

fn parse_file_redirection_record(input: &[u8], range: Range<usize>) -> Result<FileRedirection> {
    let (redirection_type, type_len) = read_vint_at(input, range.start, range.end)?;
    let flags_start = range.start + type_len;
    let (flags, flags_len) = read_vint_at(input, flags_start, range.end)?;
    let name_len_start = flags_start + flags_len;
    let (name_len, name_len_len) = read_vint_at(input, name_len_start, range.end)?;
    let name_start = name_len_start + name_len_len;
    let name_len = usize::try_from(name_len).map_err(|_| {
        Error::InvalidHeader("RAR 5 file redirection target length overflows host address size")
    })?;
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(Error::InvalidHeader(
            "RAR 5 file redirection target length overflows",
        ))?;
    if name_end != range.end {
        return Err(Error::InvalidHeader(
            "RAR 5 file redirection record has trailing bytes",
        ));
    }
    Ok(FileRedirection {
        redirection_type,
        flags,
        target_name: input[name_start..name_end].to_vec(),
    })
}

fn parse_file_encryption_record(input: &[u8], range: Range<usize>) -> Result<FileEncryption> {
    let (version, version_len) = read_vint_at(input, range.start, range.end)?;
    let flags_pos = range.start + version_len;
    let (flags, flags_len) = read_vint_at(input, flags_pos, range.end)?;
    let mut pos = flags_pos + flags_len;
    if pos >= range.end {
        return Err(Error::TooShort);
    }
    let kdf_count = input[pos];
    pos += 1;
    let salt = read_array_at::<16>(input, &mut pos, range.end)?;
    let iv = read_array_at::<16>(input, &mut pos, range.end)?;
    let check_value = if flags & 0x0001 != 0 {
        Some(read_array_at::<12>(input, &mut pos, range.end)?)
    } else {
        None
    };
    if pos != range.end {
        return Err(Error::InvalidHeader(
            "RAR 5 file encryption record has trailing bytes",
        ));
    }
    Ok(FileEncryption {
        version,
        flags,
        kdf_count,
        salt,
        iv,
        check_value,
    })
}

fn parse_archive_encryption_header(
    parsed: &ParsedBlockHeader,
    password: Option<&[u8]>,
    key_cache: &KeyCache,
) -> Result<(Rar50Keys, bool)> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (parsed, password, key_cache);
        Err(Error::FeatureDisabled {
            feature: "encryption",
        })
    }
    #[cfg(feature = "encryption")]
    {
        crate::crypto::require_encryption()?;

        let (record, flags) = archive_encryption_record(parsed, password.is_some())?;
        let password = password.ok_or(Error::NeedPassword)?;
        let keys = key_cache.rar50(password, record.salt, record.kdf_count)?;
        if let Some(check_value) = record.check_value {
            keys.check_password(&check_value)
                .map_err(map_rar50_crypto_error)?;
        }
        Ok((keys, flags & !1 == 0))
    }
}

/// Read apart from opening, so a password check needs no password to find it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchiveEncryptionRecord {
    kdf_count: u8,
    salt: [u8; 16],
    check_value: Option<[u8; 12]>,
}

fn archive_encryption_record(
    parsed: &ParsedBlockHeader,
    has_password: bool,
) -> Result<(ArchiveEncryptionRecord, u64)> {
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone());
    let version = reader.read_vint()?;
    let flags = reader.read_vint()?;
    // The first encrypted-header fields are decoded before password refusal.
    if !has_password {
        return Err(Error::NeedPassword);
    }
    if version != 0 {
        return Err(Error::unsupported(
            crate::ArchiveFamily::Rar50Plus,
            "unknown header encryption version",
        ));
    }
    let kdf_count = reader.read_byte()?;
    let salt = reader.read_array::<16>()?;
    let check_value = if flags & 0x0001 != 0 {
        Some(reader.read_array::<12>()?)
    } else {
        None
    };
    if reader.pos != reader.end {
        return Err(Error::InvalidHeader(
            "RAR 5 archive encryption header has trailing bytes",
        ));
    }
    Ok((
        ArchiveEncryptionRecord {
            kdf_count,
            salt,
            check_value,
        },
        flags,
    ))
}

/// None for a value that proves nothing: a damaged one, or the zeros WinRAR 5.21 and earlier wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PasswordCheckValue {
    salt: [u8; 16],
    kdf_count: u8,
    value: [u8; 12],
}

impl PasswordCheckValue {
    fn new(salt: [u8; 16], kdf_count: u8, value: Option<[u8; 12]>) -> Option<Self> {
        value
            .filter(crate::crypto::rar50::password_check_proves)
            .map(|value| Self {
                salt,
                kdf_count,
                value,
            })
    }

    pub(crate) fn of_file(encryption: &FileEncryption) -> Option<Self> {
        Self::new(
            encryption.salt,
            encryption.kdf_count,
            encryption.check_value,
        )
    }

    pub(crate) fn matches(&self, password: &[u8], key_cache: &KeyCache) -> Result<bool> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (password, key_cache);
            Err(Error::FeatureDisabled {
                feature: "encryption",
            })
        }
        #[cfg(feature = "encryption")]
        {
            let keys = key_cache.rar50(password, self.salt, self.kdf_count)?;
            match keys.check_password(&self.value) {
                Ok(()) => Ok(true),
                Err(crate::crypto::rar50::Error::BadPassword) => Ok(false),
                Err(error) => Err(map_rar50_crypto_error(error)),
            }
        }
    }
}

/// Kept so each candidate is checked against bytes already read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeaderEncryption {
    record: ArchiveEncryptionRecord,
    main_offset: usize,
}

/// None when the headers are not encrypted; `input` starts at the signature.
pub(crate) fn header_encryption(
    input: &[u8],
    sfx_offset: usize,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Option<HeaderEncryption>> {
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    let first =
        parse_block_header_bytes(input, RAR50_SIGNATURE.len(), sfx_offset, None, &mut budget)?;
    if first.block.header_type != HEAD_CRYPT {
        return Ok(None);
    }
    Ok(Some(HeaderEncryption {
        record: archive_encryption_record(&first, true)?.0,
        main_offset: first.next_offset,
    }))
}

/// The members whose headers `input` holds, whether it holds their data or not; it starts at the
/// signature of an archive with plaintext headers.
pub(crate) fn leading_files(
    input: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Vec<FileHeader>> {
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    let mut files = Vec::new();
    let mut pos = RAR50_SIGNATURE.len();
    while pos < input.len() {
        let parsed = read_block_header(
            &mut |offset, len| Ok(input[offset..offset + len].to_vec()),
            pos,
            input.len(),
            0,
            None,
            &mut budget,
            usize::MAX,
        );
        let parsed = match parsed {
            Err(Error::TooShort) => break,
            parsed => parsed?,
        };
        match parsed.block.header_type {
            HEAD_FILE => files.push(parse_file_header_bytes(&parsed)?),
            HEAD_END => break,
            _ => {}
        }
        pos = parsed.next_offset;
    }
    Ok(files)
}

pub(crate) fn header_password_matches(
    input: &[u8],
    sfx_offset: usize,
    encryption: &HeaderEncryption,
    password: &[u8],
    key_cache: &KeyCache,
    options: crate::ArchiveReadOptions<'_>,
) -> Result<bool> {
    let record = &encryption.record;
    if let Some(check_value) =
        PasswordCheckValue::new(record.salt, record.kdf_count, record.check_value)
    {
        return check_value.matches(password, key_cache);
    }
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (input, sfx_offset, options);
        Err(Error::FeatureDisabled {
            feature: "encryption",
        })
    }
    #[cfg(feature = "encryption")]
    {
        // With no check value, the main header's CRC is the only evidence. A
        // damaged main header reads as a wrong password: one CRC can't tell them apart.
        // A header longer than `input` does too: wrong keys often give one, a real one is far shorter.
        let keys = key_cache.rar50(password, record.salt, record.kdf_count)?;
        let mut budget = crate::parse_budget::ParseBudget::for_key_trial(options);
        match parse_block_header_bytes(
            input,
            encryption.main_offset,
            sfx_offset,
            Some(&keys),
            &mut budget,
        ) {
            Ok(_) => Ok(true),
            Err(
                Error::TooShort
                | Error::InvalidHeader(_)
                | Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. }),
            ) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// A password that doesn't fit is left for whoever reads the member to
/// report, as others in the archive may have been encrypted with it.
fn attach_file_crypto(
    file: &mut FileHeader,
    password: Option<&[u8]>,
    key_cache: &KeyCache,
) -> Result<()> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (file, password, key_cache);
        Ok(())
    }
    #[cfg(feature = "encryption")]
    {
        // Called once for each freshly parsed file or service header.
        if !file.encrypted {
            return Ok(());
        }
        let Some(password) = password else {
            return Ok(());
        };
        match file.derive_crypto(password, key_cache) {
            Ok(crypto) => file.crypto = Some(crypto),
            Err(Error::WrongPasswordOrCorruptData) => file.wrong_password = true,
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl FileHeader {
    /// Whether opening the archive tried a password on this member.
    fn key_tried(&self) -> bool {
        self.crypto.is_some() || self.wrong_password
    }
}

impl Archive {
    /// Whether `password` fits any encrypted file, going by their check values.
    pub(crate) fn password_verdict(
        &self,
        password: &[u8],
        options: &crate::ArchiveReadOptions<'_>,
    ) -> Result<PasswordVerdict> {
        let mut verdict = PasswordVerdict::Undetermined;
        let mut unchecked = false;
        for file in self.files().filter(|file| file.encrypted) {
            options.check_cancelled()?;
            let check_value = file
                .encryption
                .as_ref()
                .and_then(PasswordCheckValue::of_file);
            let Some(check_value) = check_value else {
                unchecked = true;
                continue;
            };
            if check_value.matches(password, &self.key_cache)? {
                return Ok(PasswordVerdict::Correct);
            }
            if verdict == PasswordVerdict::Undetermined {
                verdict = PasswordVerdict::Wrong;
                #[cfg(feature = "encryption")]
                derive_keys(self.files(), password, options, &self.key_cache)?;
            }
        }
        Ok(if unchecked {
            PasswordVerdict::Undetermined
        } else {
            verdict
        })
    }
}

#[cfg(feature = "encryption")]
impl FileHeader {
    /// Derives the member's keys from `password` and checks them against its
    /// password check value.
    fn derive_crypto(&self, password: &[u8], key_cache: &KeyCache) -> Result<FileCryptoState> {
        let encryption = self.encryption.as_ref().ok_or(Error::InvalidHeader(
            "RAR 5 encrypted file is missing encryption record",
        ))?;
        if encryption.version != 0 {
            return Err(Error::unsupported(
                crate::ArchiveFamily::Rar50Plus,
                "unknown file encryption version",
            ));
        }
        let keys = key_cache.rar50(password, encryption.salt, encryption.kdf_count)?;
        if let Some(check_value) = encryption.check_value {
            keys.check_password(&check_value)
                .map_err(map_rar50_crypto_error)?;
        }
        Ok(FileCryptoState {
            keys,
            iv: encryption.iv,
        })
    }
}

fn attach_service_crypto(
    service: &mut FileHeader,
    password: Option<&[u8]>,
    key_cache: &KeyCache,
) -> Result<()> {
    // WinRAR can emit encrypted QO metadata whose service-local password
    // check does not validate with the archive password. QuickOpen is an
    // optional cache, so keep archive parsing and file extraction independent
    // from that service.
    if service.name == b"QO" {
        return Ok(());
    }
    attach_file_crypto(service, password, key_cache)
}

/// Derives the first key before fanning out, so members that share a salt cost one derivation.
fn attach_crypto(
    blocks: &mut [Block],
    headers: &[(usize, usize)],
    options: crate::ArchiveReadOptions<'_>,
    key_cache: &KeyCache,
) -> Result<()> {
    let password = options.password;
    let mut warmed = false;
    for &(index, offset) in headers {
        let attached = match &mut blocks[index] {
            Block::File(file) => {
                attach_file_crypto(file, password, key_cache).map(|()| file.key_tried())
            }
            Block::Service(service) => {
                attach_service_crypto(service, password, key_cache).map(|()| service.key_tried())
            }
            _ => continue,
        }
        .map_err(|error| error.at_archive_offset(offset))?;
        if !warmed && attached {
            warmed = true;
            #[cfg(feature = "encryption")]
            if let Some(password) = password {
                let pending = blocks.iter().filter_map(|block| match block {
                    Block::File(file) => Some(file),
                    Block::Service(service) if service.name != b"QO" => Some(service),
                    _ => None,
                });
                derive_keys(
                    pending.filter(|header| !header.key_tried()),
                    password,
                    &options,
                    key_cache,
                )?;
            }
        }
    }
    Ok(())
}

/// Derives the keys of encrypted `headers` side by side, into the cache.
#[cfg(feature = "encryption")]
fn derive_keys<'a>(
    headers: impl Iterator<Item = &'a FileHeader>,
    password: &[u8],
    options: &crate::ArchiveReadOptions<'_>,
    key_cache: &KeyCache,
) -> Result<()> {
    let mut salts: Vec<_> = headers
        .filter(|header| header.encrypted)
        .filter_map(|header| header.encryption.as_ref())
        .filter(|encryption| encryption.version == 0)
        .map(|encryption| (encryption.salt, encryption.kdf_count))
        .collect();
    salts.sort_unstable();
    salts.dedup();
    let _cap = crate::parallel::ThreadCap::set(options.threads);
    // No may_nest: opening never runs inside a fan-out item that can block.
    for window in salts.chunks_mut(crate::parallel::default_window()) {
        options.check_cancelled()?;
        // Failures stay in the cache for whoever asks for the key next.
        crate::parallel::for_each_mut(window, |_, &mut (salt, kdf_count)| {
            let _ = key_cache.rar50(password, salt, kdf_count);
        });
    }
    Ok(())
}

#[cfg(feature = "encryption")]
pub(crate) fn map_rar50_crypto_error(error: crate::crypto::rar50::Error) -> Error {
    Error::from(error)
}

fn read_array_at<const N: usize>(input: &[u8], pos: &mut usize, end: usize) -> Result<[u8; N]> {
    if pos.checked_add(N).is_none_or(|next| next > end) {
        return Err(Error::TooShort);
    }
    let mut out = [0; N];
    out.copy_from_slice(&input[*pos..*pos + N]);
    *pos += N;
    Ok(out)
}

/// What [`parse_archive_blocks`] reads: the main header, the blocks, where
/// the file is cut short and the header damage a salvaging parse went past.
type ParsedArchive = (
    MainHeader,
    Vec<Block>,
    Option<Truncation>,
    Vec<crate::HeaderDamage>,
);

/// Reads the blocks of an archive `archive_len` bytes long that starts at file
/// offset `sfx_offset`. `read` returns up to a length of bytes from an offset
/// into the archive, and fewer only where the archive ends.
fn parse_archive_blocks(
    archive_len: usize,
    sfx_offset: usize,
    options: crate::ArchiveReadOptions<'_>,
    key_cache: &KeyCache,
    mut read: impl FnMut(usize, usize) -> Result<Vec<u8>>,
) -> Result<ParsedArchive> {
    options.check_cancelled()?;
    // Budget refusals already identify the header; do not duplicate its context.
    let at_offset = |error: Error, offset| match error {
        Error::AtArchiveOffset { .. } => error,
        error => error.at_archive_offset(offset),
    };
    let password = options.password;
    let mut budget = crate::parse_budget::ParseBudget::new(options);
    let mut salvage = Salvage::new(archive_len);
    let mut pos = RAR50_SIGNATURE.len();
    let main_pos = pos;
    // A block's data may run past the end of the archive: one cut short by the
    // end of the file can then be told apart from a damaged one.
    let data_limit = usize::MAX - sfx_offset;
    let first = match read_block_header(
        &mut read,
        pos,
        archive_len,
        sfx_offset,
        None,
        &mut budget,
        data_limit,
    ) {
        // Salvage reads on past a plaintext main header that is lost.
        Err(error) if options.salvage && error.kind() == crate::ErrorKind::InvalidArchive => {
            Err(crate::header_damage::record_reason(&error))
        }
        Ok(first)
            if options.salvage && !matches!(first.block.header_type, HEAD_MAIN | HEAD_CRYPT) =>
        {
            Err("it is not a main header")
        }
        // A main header that fails its checksum and then doesn't parse, as
        // when a flipped flag claims an area it hasn't got, is lost too.
        Ok(first)
            if first.damaged
                && first.block.header_type == HEAD_MAIN
                && parse_main_header_bytes(&first).is_err() =>
        {
            Err("its checksum fails and its fields do not parse")
        }
        first => Ok(first.map_err(|error| at_offset(error, pos))?),
    };
    let (mut main, header_keys, main_end) = match first {
        Ok(first) => {
            let (header_keys, header_metadata_complete) = if first.block.header_type == HEAD_CRYPT {
                pos = first.next_offset;
                let (keys, complete) =
                    parse_archive_encryption_header(&first, password, key_cache)?;
                (Some(keys), complete)
            } else {
                (None, true)
            };
            let main_block;
            let first = if let Some(keys) = &header_keys {
                main_block = read_block_header(
                    &mut read,
                    pos,
                    archive_len,
                    sfx_offset,
                    Some(keys),
                    &mut budget,
                    data_limit,
                )
                .map_err(|error| at_offset(error, pos))?;
                &main_block
            } else {
                &first
            };
            if first.block.header_type != HEAD_MAIN {
                return Err(Error::InvalidHeader("RAR 5 main header is missing"));
            }
            let mut main = parse_main_header_bytes(first).map_err(|error| at_offset(error, pos))?;
            main.encrypted_headers = header_keys.is_some();
            main.rewrite_metadata_complete &= header_metadata_complete;
            if first.next_offset > archive_len {
                return Err(at_offset(Error::TooShort, pos));
            }
            pos = first.next_offset;
            (main, header_keys, pos)
        }
        Err(reason) => {
            // Nothing in it is known: the archive is read as a plain one.
            salvage.lost = true;
            salvage.start_lost = true;
            let found = salvage.resume(
                pos,
                reason,
                archive_len,
                sfx_offset,
                &mut Vec::new(),
                &budget,
                &mut read,
            )?;
            match found {
                Some((next, _)) => pos = next,
                None => {
                    salvage.lose(&budget.control, sfx_offset + pos, reason);
                    pos = archive_len;
                }
            }
            // Members may start anywhere after the lost header.
            (MainHeader::lost(sfx_offset + main_pos), None, main_pos + 1)
        }
    };
    let main_pos = if header_keys.is_some() {
        // The main header follows the encryption header.
        main.block.offset - sfx_offset
    } else {
        main_pos
    };
    // Where the locator says the quick-open and recovery blocks start, when
    // that is at or past the end of the file.
    let located_past_end = |offset: Option<u64>| {
        offset
            .map(|offset| (main_pos as u64).saturating_add(offset))
            .filter(|&offset| offset >= archive_len as u64)
    };
    let (quick_open_due, recovery_due) = main.locator().map_or((None, None), |locator| {
        (
            located_past_end(locator.quick_open_offset),
            located_past_end(locator.recovery_record_offset),
        )
    });

    let mut blocks = Vec::new();
    let mut truncation = None;
    let mut is_all_wanted = false;
    // Keys attach after the walk so distinct salts can derive side by side; a
    // header error found later still loses to an earlier member's key error.
    let mut crypto_headers = Vec::new();
    let walked = (|| {
        // Under salvage, the next header that checks out after damage at
        // `pos`, if there is one, and where the damage began.
        macro_rules! resume {
            ($pos:expr, $reason:expr) => {
                if options.salvage && header_keys.is_none() {
                    let found = salvage.resume(
                        $pos,
                        $reason,
                        archive_len,
                        sfx_offset,
                        &mut blocks,
                        &budget,
                        &mut read,
                    )?;
                    if found.is_some() {
                        crypto_headers.retain(|&(index, _)| index < blocks.len());
                    }
                    found
                } else {
                    None
                }
            };
        }
        while pos < archive_len {
            let parsed = read_block_header(
                &mut read,
                pos,
                archive_len,
                sfx_offset,
                header_keys.as_ref(),
                &mut budget,
                data_limit,
            );
            let parsed = match parsed {
                // Salvage resyncs past a plaintext header that doesn't
                // parse, or ends the walk there, keeping the members before
                // it. The main header has proved the password by now.
                Err(error) if salvage_stops(&options, &error) => {
                    let reason = crate::header_damage::record_reason(&error);
                    if let Some((next, _)) = resume!(pos, reason) {
                        pos = next;
                        continue;
                    }
                    salvage.lose(&budget.control, sfx_offset + pos, reason);
                    break;
                }
                Err(Error::TooShort) => {
                    let (rest, left) =
                        cut_header_rest(&mut read, pos, archive_len, header_keys.as_ref())
                            .map_err(|error| at_offset(error, pos))?;
                    if let Some((next, _)) = resume!(pos, SIZES_PAST_END) {
                        pos = next;
                        continue;
                    }
                    let cut = cut_header_block(&rest, left).filter(|block| {
                        // A cut leaves the first cipher block whole, so a type
                        // that makes no sense there is damage.
                        header_keys.is_none()
                            || rest.is_empty()
                            || *block != TruncatedBlock::Unknown
                    });
                    match cut {
                        // A file header: its member is lost.
                        Some(TruncatedBlock::Member(_)) if !options.salvages() => {
                            return Err(at_offset(Error::TooShort, pos))
                        }
                        Some(block) => {
                            truncation = Some(Truncation::new(sfx_offset + pos, block, true));
                            break;
                        }
                        None if options.salvage => {
                            salvage.lose(&budget.control, sfx_offset + pos, SIZES_PAST_END);
                            break;
                        }
                        None => return Err(at_offset(Error::TooShort, pos)),
                    }
                }
                parsed => parsed.map_err(|error| at_offset(error, pos))?,
            };
            let known = matches!(
                parsed.block.header_type,
                HEAD_FILE | HEAD_SERVICE | HEAD_END
            );
            if let Some(reason) = salvage.resync.read_header(pos, parsed.damaged, known) {
                if let Some((next, _)) = resume!(pos, reason) {
                    pos = next;
                    continue;
                }
            }
            let next = parsed.next_offset;
            if next > archive_len {
                if salvage.resync.suspect.is_some() {
                    // A damaged header whose sizes run past the end: if a
                    // header follows, its member's data ends there.
                    if let Some((next, start)) = resume!(pos, SIZES_PAST_END) {
                        let data_start = parsed.block.data_range.start;
                        if start == pos
                            && parsed.block.header_type == HEAD_FILE
                            && sfx_offset + next > data_start
                        {
                            if let Ok(mut file) = parse_file_header_bytes(&parsed) {
                                file.block.data_range.end = sfx_offset + next;
                                crypto_headers.push((blocks.len(), pos));
                                blocks.push(Block::File(file));
                            }
                        }
                        pos = next;
                        continue;
                    }
                }
                // The header is whole but its data is cut. A recovery record or
                // other service block isn't needed to read the members before it.
                let block = match parsed.block.header_type {
                    HEAD_SERVICE => {
                        let service = parse_file_header_bytes(&parsed)
                            .map_err(|error| at_offset(error, pos))?;
                        TruncatedBlock::service(&service.name)
                    }
                    HEAD_END => TruncatedBlock::End,
                    HEAD_FILE if options.salvages() => match parse_file_header_bytes(&parsed) {
                        // Salvage offers what is left of a member that isn't
                        // split, to decode as far as it goes.
                        Ok(mut file)
                            if options.salvage
                                && !file.is_split_before()
                                && !file.is_split_after() =>
                        {
                            let name = file.name.clone();
                            file.block.data_range.end = sfx_offset + archive_len;
                            file.cut_short = true;
                            crypto_headers.push((blocks.len(), pos));
                            blocks.push(Block::File(file));
                            TruncatedBlock::Member(name)
                        }
                        Ok(file) => TruncatedBlock::Member(file.name),
                        // A damaged header whose fields run on into its data.
                        Err(error) if options.salvage => {
                            let reason = crate::header_damage::record_reason(&error);
                            salvage.lose(&parsed.control, sfx_offset + pos, reason);
                            break;
                        }
                        Err(error) => return Err(at_offset(error, pos)),
                    },
                    HEAD_FILE | HEAD_MAIN | HEAD_CRYPT => {
                        return Err(at_offset(Error::TooShort, pos))
                    }
                    _ => TruncatedBlock::Unknown,
                };
                truncation = Some(Truncation::new(sfx_offset + pos, block, true));
                break;
            }
            // Salvage passes over a file or service header whose block reads
            // but whose own fields don't.
            let file_header = |parsed: &ParsedBlockHeader| match parse_file_header_bytes(parsed) {
                Err(error) if salvage_skips(&options, &error) => {
                    unreadable(&parsed.control, sfx_offset + pos, &error);
                    Ok(None)
                }
                parsed => parsed.map(Some).map_err(|error| at_offset(error, pos)),
            };
            match parsed.block.header_type {
                HEAD_FILE => {
                    if let Some(file) = file_header(&parsed)? {
                        let goes_on = options.to_split_member && file.is_split_after();
                        crypto_headers.push((blocks.len(), pos));
                        blocks.push(Block::File(file));
                        if goes_on {
                            is_all_wanted = true;
                            break;
                        }
                    } else {
                        salvage.lost = true;
                    }
                }
                HEAD_SERVICE => {
                    let Some(service) = file_header(&parsed)? else {
                        // No member is lost with it.
                        salvage
                            .passed
                            .push(parsed.block.offset..parsed.block.data_range.end);
                        pos = next;
                        continue;
                    };
                    crypto_headers.push((blocks.len(), pos));
                    blocks.push(Block::Service(service));
                }
                HEAD_CRYPT => {
                    return Err(Error::unsupported(
                        crate::ArchiveFamily::Rar50Plus,
                        "header encryption",
                    ));
                }
                HEAD_END => {
                    main.rewrite_metadata_complete &= next == archive_len;
                    blocks.push(Block::End(end_header(parsed)));
                    break;
                }
                _ => blocks.push(Block::Unknown(parsed.block)),
            }
            pos = next;
        }
        Ok(())
    })();
    attach_crypto(&mut blocks, &crypto_headers, options, key_cache)?;
    walked?;

    let has_end = matches!(blocks.last(), Some(Block::End(_)));
    if truncation.is_none() && !has_end && !is_all_wanted {
        // Every RAR 5 archive ends in an end block, so the file stops at a
        // block boundary before it. When the locator puts a quick-open or
        // recovery block exactly there, that block is what is missing. When it
        // puts one further on, blocks in between are lost too, and they may be
        // members, so the archive is refused.
        let due = |located: Option<u64>| located == Some(pos as u64);
        let block = if due(recovery_due) {
            TruncatedBlock::RecoveryRecord
        } else if due(quick_open_due) {
            TruncatedBlock::service(b"QO")
        } else if recovery_due.is_some() || quick_open_due.is_some() {
            return Err(at_offset(
                Error::InvalidHeader(
                    "RAR 5 main header locator points past the end of the archive",
                ),
                main_pos,
            ));
        } else {
            TruncatedBlock::End
        };
        truncation = Some(Truncation::new(sfx_offset + pos, block, false));
    }
    main.rewrite_metadata_complete &= matches!(blocks.last(), Some(Block::End(_)));
    // Writers put the quick-open block and recovery record after every member.
    let past_trailing_block = blocks.iter().any(|block| {
        matches!(block, Block::Service(service) if matches!(&service.name[..], b"QO" | b"RR"))
    });
    let truncation = truncation.map(|cut| cut.after_walk(main.is_volume(), past_trailing_block));
    if options.salvage && header_keys.is_none() {
        if salvage.lost {
            let found = quick_open_members(
                &blocks,
                &main,
                main_pos,
                main_end,
                archive_len,
                sfx_offset,
                &budget,
                &mut read,
            )?;
            if !found.is_empty() {
                let mut found: Vec<Block> = found.into_iter().map(Block::File).collect();
                let crypto: Vec<_> = (0..found.len())
                    .map(|index| (index, block_span(&found[index]).start - sfx_offset))
                    .collect();
                attach_crypto(&mut found, &crypto, options, key_cache)?;
                blocks.extend(found);
                blocks.sort_by_key(|block| block_span(block).start);
            }
        }
        salvage.mark_history(&mut blocks, sfx_offset + main_end);
    }
    Ok((main, blocks, truncation, budget.control.take_damage()))
}

/// Where a block's header starts and its data ends, in the file.
fn block_span(block: &Block) -> Range<usize> {
    let block = match block {
        Block::File(file) | Block::Service(file) => &file.block,
        Block::End(end) => &end.block,
        Block::Unknown(block) => block,
    };
    block.offset..block.data_range.end.max(block.offset)
}

/// What a salvaging walk keeps to resync past a header that doesn't parse.
struct Salvage {
    resync: Resync,
    /// Whether any member may have been lost.
    lost: bool,
    /// Whether the main header was lost, so members before the first block
    /// found may have been too.
    start_lost: bool,
    /// Blocks passed over that hold no member, in the file.
    passed: Vec<Range<usize>>,
}

impl Salvage {
    fn new(archive_len: usize) -> Self {
        Self {
            resync: Resync::new(archive_len),
            lost: false,
            start_lost: false,
            passed: Vec::new(),
        }
    }

    /// Records a header that can't be read, and that a member may have been lost with it.
    fn lose(
        &mut self,
        control: &crate::read_control::ReadControl,
        offset: usize,
        reason: &'static str,
    ) {
        self.lost = true;
        control.report_damage(offset, crate::HeaderDamageKind::Unreadable { reason });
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
            &mut |at, header| resync_confirm(at, header, archive_len, archive_offset, budget),
            &mut |start| blocks.retain(|block| block_span(block).start <= archive_offset + start),
        )?;
        self.lost |= found.is_some();
        Ok(found)
    }

    /// Marks each solid member whose stream lost an earlier member: one
    /// after a gap between the blocks read, until a member that starts a
    /// fresh stream. `first` is where the first block after the main header
    /// is due.
    fn mark_history(&self, blocks: &mut [Block], first: usize) {
        let mut spans: Vec<(Range<usize>, Option<usize>)> = blocks
            .iter()
            .enumerate()
            .map(|(index, block)| (block_span(block), Some(index)))
            .chain(self.passed.iter().map(|span| (span.clone(), None)))
            .collect();
        spans.sort_by_key(|(span, _)| span.start);
        let mut due = first;
        let mut broken = self.start_lost;
        for (span, index) in spans {
            // A block that starts inside the one before was over-read by a
            // damaged size; only a gap can hide a lost member.
            broken |= span.start > due;
            due = span.end;
            let Some(Block::File(file)) = index.map(|index| &mut blocks[index]) else {
                continue;
            };
            if file.is_stored() {
                continue;
            }
            if file.is_solid() {
                file.history_lost = broken;
            } else {
                broken = false;
            }
        }
    }
}

/// Whether the bytes at an offset, `prefix`, with `left` bytes to the end of
/// the archive, may start a header a resync can take: a file, service or end
/// block whose header fits. Returns the header's size.
fn resync_probe(prefix: &[u8], left: usize) -> Option<usize> {
    // The format keeps the size to three bytes: headers are at most 2 MiB.
    let (size, size_len) = read_vint_at(prefix, 4, prefix.len().min(7)).ok()?;
    let total = 4 + size_len + usize::try_from(size).ok()?;
    let header_type = u64::from(*prefix.get(4 + size_len)?);
    let flags = *prefix.get(5 + size_len)?;
    (size >= 2
        && total <= left
        && matches!(header_type, HEAD_FILE | HEAD_SERVICE | HEAD_END)
        && flags & 0x80 == 0)
        .then_some(total)
}

/// [`resync_probe`] for headers encrypted with `keys`.
#[cfg(feature = "recovery")]
fn encrypted_resync_probe(keys: &Rar50Keys, prefix: &[u8], left: usize) -> Option<usize> {
    #[cfg(not(feature = "encryption"))]
    {
        let _ = (keys, prefix, left);
        None
    }
    #[cfg(feature = "encryption")]
    {
        let (iv, rest) = prefix.split_first_chunk::<16>()?;
        let mut first = *rest.first_chunk::<16>()?;
        Rar50Cipher::new(keys.key, *iv).decrypt_block(&mut first);
        let total = 16 + resync_probe(&first, left - 16)?.next_multiple_of(16);
        (total <= left).then_some(total)
    }
}

/// Whether `header`, the bytes of a candidate at `at`, is a header a resync
/// can take: its checksum matches, its fields parse, its data ends inside the
/// archive's `archive_len` bytes, and the reader's header limits allow it.
fn resync_confirm(
    at: usize,
    header: Vec<u8>,
    archive_len: usize,
    sfx_offset: usize,
    budget: &crate::parse_budget::ParseBudget,
) -> Result<bool> {
    if !budget.would_admit(header.len()) {
        return Ok(false);
    }
    let parsed = parse_strict_header_image(header, at, archive_len, sfx_offset)?;
    match parsed.block.header_type {
        HEAD_FILE | HEAD_SERVICE => parse_file_header_bytes(&parsed).map(|_| true),
        HEAD_END => Ok(true),
        _ => Ok(false),
    }
}

/// A plaintext block header at `at` from its bytes, checksum and all,
/// whatever the read options: salvage reads damaged headers as stored, and
/// headers found past damage have to be whole. Its data must end inside the
/// archive's `archive_len` bytes.
fn parse_strict_header_image(
    header: Vec<u8>,
    at: usize,
    archive_len: usize,
    sfx_offset: usize,
) -> Result<ParsedBlockHeader> {
    let crc = u32::from_le_bytes(
        header
            .get(..4)
            .ok_or(Error::TooShort)?
            .try_into()
            .expect("four bytes"),
    );
    let (size, size_len) = read_vint_at(&header, 4, header.len())?;
    if Some(header.len()) != usize::try_from(size).ok().map(|size| 4 + size_len + size) {
        return Err(Error::InvalidHeader("RAR 5 header size doesn't match"));
    }
    let total = header.len();
    parse_block_header_image(
        header,
        at,
        archive_len,
        sfx_offset,
        HeaderPrefix {
            crc,
            size,
            size_len,
            plaintext: true,
        },
        total,
        &crate::read_control::ReadControl::default(),
    )
}

/// The members a salvaging parse can still read from the quick-open block's
/// copies of their headers, when the walk lost some: those whose block
/// neither overlaps a block the walk read nor is split across volumes. Each
/// copy is checked as a header found by a resync is, and each one taken is
/// reported as [`crate::HeaderDamageKind::QuickOpenCopy`].
///
/// The quick-open block is the one the walk read, or else the one the main
/// header's locator points to. Its records are read one at a time, and each
/// must pass its own checksum.
#[allow(clippy::too_many_arguments)]
fn quick_open_members(
    blocks: &[Block],
    main: &MainHeader,
    main_pos: usize,
    main_end: usize,
    archive_len: usize,
    sfx_offset: usize,
    budget: &crate::parse_budget::ParseBudget,
    read: &mut dyn FnMut(usize, usize) -> Result<Vec<u8>>,
) -> Result<Vec<FileHeader>> {
    let walked = blocks.iter().find_map(|block| match block {
        Block::Service(service) if service.name == b"QO" => Some(service.block.clone()),
        _ => None,
    });
    let mut located = || -> Result<Option<BlockHeader>> {
        let Some(offset) = main.locator().and_then(|locator| locator.quick_open_offset) else {
            return Ok(None);
        };
        let Some(at) = usize::try_from(offset)
            .ok()
            .and_then(|offset| main_pos.checked_add(offset))
            .filter(|&at| at >= main_end && at < archive_len)
        else {
            return Ok(None);
        };
        let prefix = read(at, crate::resync::PROBE_LEN.min(archive_len - at))?;
        let Some(len) = resync_probe(&prefix, archive_len - at) else {
            return Ok(None);
        };
        if !budget.would_admit(len) {
            return Ok(None);
        }
        let Ok(parsed) = parse_strict_header_image(read(at, len)?, at, archive_len, sfx_offset)
        else {
            return Ok(None);
        };
        Ok(match parse_file_header_bytes(&parsed) {
            Ok(service) if parsed.block.header_type == HEAD_SERVICE && service.name == b"QO" => {
                Some(service.block)
            }
            _ => None,
        })
    };
    let Some(quick_open) = (match walked {
        Some(block) => Some(block),
        None => located()?,
    }) else {
        return Ok(Vec::new());
    };

    let quick_open_at = quick_open.offset - sfx_offset;
    let mut taken: Vec<Range<usize>> = blocks.iter().map(block_span).collect();
    let mut found = Vec::new();
    let mut at = quick_open.data_range.start - sfx_offset;
    let end = quick_open.data_range.end - sfx_offset;
    while at < end {
        budget.control.check()?;
        // CRC32, then the size of the rest, which holds three small vints and
        // a header of at most 2 MiB.
        let prefix = read(at, (end - at).min(14))?;
        let Ok((size, size_len)) = read_vint_at(&prefix, 4, prefix.len()) else {
            break;
        };
        let Some(record_len) = usize::try_from(size)
            .ok()
            .map(|size| 4 + size_len + size)
            .filter(|&len| len <= end - at && len <= (2 << 20) + 64)
        else {
            break;
        };
        let record_at = at;
        at += record_len;
        if !budget.would_admit(record_len) {
            continue;
        }
        let record = read(record_at, record_len)?;
        let crc = u32::from_le_bytes(record[..4].try_into().expect("four bytes"));
        if crc32(&record[4..]) != crc {
            continue;
        }
        let mut reader = HeaderReader::new(&record, 4 + size_len..record_len);
        let cached = (|| {
            let _flags = reader.read_vint()?;
            let distance = reader.read_vint()?;
            let len = usize_from_u64(reader.read_vint()?, "RAR 5 quick-open record overflows")?;
            let header = reader.read_bytes(len)?.to_vec();
            let header_at = usize::try_from(distance)
                .ok()
                .and_then(|distance| quick_open_at.checked_sub(distance))
                .filter(|&header_at| header_at >= main_end)
                .ok_or(Error::InvalidHeader(
                    "RAR 5 quick-open record points outside the archive",
                ))?;
            let parsed = parse_strict_header_image(header, header_at, archive_len, sfx_offset)?;
            if parsed.block.header_type != HEAD_FILE {
                return Ok(None);
            }
            parse_file_header_bytes(&parsed).map(Some)
        })();
        let Ok(Some(file)) = cached else {
            continue;
        };
        let span = file.block.offset..file.block.data_range.end;
        if file.is_split_before()
            || file.is_split_after()
            || taken
                .iter()
                .any(|taken| taken.start < span.end && span.start < taken.end)
        {
            continue;
        }
        budget.control.report_damage(
            file.block.offset,
            crate::HeaderDamageKind::QuickOpenCopy {
                name: file.name.clone(),
            },
        );
        taken.push(span);
        found.push(file);
    }
    Ok(found)
}

/// How many bytes [`cut_header_block`] reads to name a block cut short.
const CUT_HEADER_PEEK: usize = 256;

/// The start of the header at `pos` for [`cut_header_block`], and how many of
/// its bytes are left: of an encrypted one, those in whole cipher blocks.
fn cut_header_rest(
    read: &mut impl FnMut(usize, usize) -> Result<Vec<u8>>,
    pos: usize,
    archive_len: usize,
    keys: Option<&Rar50Keys>,
) -> Result<(Vec<u8>, usize)> {
    let left = archive_len - pos;
    #[cfg(feature = "encryption")]
    if let Some(keys) = keys {
        let left = left.saturating_sub(16) & !15;
        if left == 0 {
            return Ok((Vec::new(), 0));
        }
        let iv = read_array_at(&read(pos, 16)?, &mut 0, 16)?;
        let mut rest = read(pos + 16, left.min(CUT_HEADER_PEEK))?;
        Rar50Cipher::new(keys.key, iv)
            .decrypt_in_place(&mut rest)
            .map_err(map_rar50_crypto_error)?;
        return Ok((rest, left));
    }
    #[cfg(not(feature = "encryption"))]
    let _ = keys;
    Ok((read(pos, CUT_HEADER_PEEK)?, left))
}

/// What the block header at the start of `rest` is, when the end of the file
/// cuts it short. `rest` holds up to [`CUT_HEADER_PEEK`] of the `remaining`
/// bytes before the end. `None` when the header is whole, so its error is not a
/// cut. A cut file header is a [`TruncatedBlock::Member`]: its member is lost.
///
/// The header CRC can't be checked, so the type and name are a best reading.
fn cut_header_block(rest: &[u8], remaining: usize) -> Option<TruncatedBlock> {
    let unknown = Some(TruncatedBlock::Unknown);
    let whole = rest.len() == remaining;
    let Ok((size, size_len)) = read_vint_at(rest, 4, rest.len()) else {
        return if whole { unknown } else { None };
    };
    let header_total = (4 + size_len) as u64 + size;
    if header_total <= remaining as u64 {
        return None;
    }
    let mut pos = 4 + size_len;
    let vint = |pos: &mut usize| {
        let (value, len) = read_vint_at(rest, *pos, rest.len()).ok()?;
        *pos += len;
        Some(value)
    };
    let Some(header_type) = vint(&mut pos) else {
        return unknown;
    };
    match header_type {
        HEAD_END => return Some(TruncatedBlock::End),
        HEAD_FILE | HEAD_SERVICE => {}
        _ => return unknown,
    }
    // The fields before a file or service header's name, as parse_file_header_bytes reads them.
    let mut name = || {
        let flags = vint(&mut pos)?;
        for present in [flags & HFL_EXTRA != 0, flags & HFL_DATA != 0] {
            if present {
                vint(&mut pos)?;
            }
        }
        let file_flags = vint(&mut pos)?;
        vint(&mut pos)?;
        vint(&mut pos)?;
        for flag in [FHFL_MTIME, FHFL_CRC32] {
            if file_flags & flag != 0 {
                pos += 4;
            }
        }
        vint(&mut pos)?;
        vint(&mut pos)?;
        let len = usize::try_from(vint(&mut pos)?).ok()?;
        rest.get(pos..pos.checked_add(len)?)
    };
    let name = name().unwrap_or_default();
    Some(if header_type == HEAD_FILE {
        TruncatedBlock::Member(name.to_vec())
    } else {
        TruncatedBlock::service(name)
    })
}

/// Walks the records of a RAR 5 extra area, handing each one to `handle`.
///
/// A record that does not fit the area ends the walk instead of failing the
/// archive. RAR 7.12 and unrar 7.20 both extract normally from headers whose
/// extra area ends in a record claiming more bytes than are left, a size vint
/// cut off by the end of the area, or a record too small to hold its own type
/// vint. Rejecting the archive would throw away file data that is intact.
///
/// On a service header, a single byte left over after a `SUBDATA` record is
/// folded into that record. WinRAR 5.21 and earlier stored the `SUBDATA` size
/// one less than the payload they wrote, and `SUBDATA` is the last record in
/// those headers, so the shortfall surfaces as exactly one dangling byte.
/// Without this, `RR` loses its recovery percent and `STM` loses the last
/// character of the stream name. Note that the reference readers give no way
/// to see the recovered byte from the outside: they accept the short shape,
/// but neither prints the recovery percent, so the byte itself is unverified.
fn parse_extra_records<F>(
    input: &[u8],
    range: Range<usize>,
    is_service: bool,
    control: &crate::read_control::ReadControl,
    mut handle: F,
) -> Result<bool>
where
    F: FnMut(u64, Range<usize>) -> Result<()>,
{
    let mut pos = range.start;
    let mut poller = control.poller();
    while pos < range.end {
        poller.check(pos)?;
        let Ok((record_size, size_len)) = read_vint_at(input, pos, range.end) else {
            break;
        };
        let payload_start = pos + size_len;
        let Ok(record_payload_len) = usize::try_from(record_size) else {
            break;
        };
        let Some(mut record_end) = payload_start.checked_add(record_payload_len) else {
            break;
        };
        if record_end > range.end || record_end <= payload_start {
            break;
        }
        let Ok((record_type, type_len)) = read_vint_at(input, payload_start, record_end) else {
            break;
        };
        if is_service && record_type == FHEXTRA_SUBDATA && range.end - record_end == 1 {
            record_end = range.end;
        }
        handle(record_type, payload_start + type_len..record_end)?;
        pos = record_end;
    }
    Ok(pos == range.end)
}

struct ParsedBlockHeader {
    control: crate::read_control::ReadControl,
    /// Whether the header failed its checksum and was read as stored.
    damaged: bool,
    block: BlockHeader,
    header: Vec<u8>,
    type_specific_range: Range<usize>,
    extra_range: Range<usize>,
    next_offset: usize,
}

struct HeaderPrefix {
    crc: u32,
    size: u64,
    size_len: usize,
    /// Whether the header was stored as is, rather than encrypted.
    plaintext: bool,
}

impl HeaderPrefix {
    /// The longest one is a checksum and a ten-byte size.
    const MAX_LEN: usize = 14;
    /// RAR 5 caps the size field at three bytes, and so a header at 2 MiB.
    const MAX_SIZE_LEN: usize = 3;

    /// The prefix that starts `bytes`, and the length of the whole header.
    fn parse(bytes: &[u8], plaintext: bool) -> Result<(Self, usize)> {
        let crc = read_array_at(bytes, &mut 0, bytes.len()).map(u32::from_le_bytes)?;
        let (size, size_len) = read_vint_at(bytes, 4, bytes.len())?;
        let header_total = usize_from_u64(size, "RAR 5 header size overflows usize")?
            .checked_add(4 + size_len)
            .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
        let prefix = Self {
            crc,
            size,
            size_len,
            plaintext,
        };
        Ok((prefix, header_total))
    }

    /// Refuses a header longer than the format allows, which is not worth reading.
    fn check_size_len(&self) -> Result<()> {
        if self.size_len > Self::MAX_SIZE_LEN {
            return Err(Error::InvalidHeader("RAR 5 header size is too long"));
        }
        Ok(())
    }
}

/// [`read_block_header`] from a buffer that holds the archive from its
/// signature, and has to hold the block's data too.
fn parse_block_header_bytes(
    input: &[u8],
    offset: usize,
    sfx_offset: usize,
    keys: Option<&Rar50Keys>,
    budget: &mut crate::parse_budget::ParseBudget,
) -> Result<ParsedBlockHeader> {
    read_block_header(
        &mut |offset, len| Ok(input[offset..offset + len].to_vec()),
        offset,
        input.len(),
        sfx_offset,
        keys,
        budget,
        input.len(),
    )
}

/// Reads the block header at `offset`, encrypted if there are `keys`.
///
/// `read` is only asked for bytes inside `archive_len`, and for a whole header
/// only once `budget` admits it. The block's data must end by `data_limit`.
fn read_block_header(
    read: &mut impl FnMut(usize, usize) -> Result<Vec<u8>>,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    keys: Option<&Rar50Keys>,
    budget: &mut crate::parse_budget::ParseBudget,
    data_limit: usize,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.saturating_sub(offset);
    let (header, prefix, disk_header_len) = match keys {
        None => {
            if remaining < 5 {
                return Err(Error::TooShort);
            }
            let first = read(offset, remaining.min(HeaderPrefix::MAX_LEN))?;
            let (prefix, header_total) = HeaderPrefix::parse(&first, true)?;
            if header_total > remaining {
                return Err(Error::TooShort);
            }
            prefix.check_size_len()?;
            budget.admit(header_total, offset)?;
            (read(offset, header_total)?, prefix, header_total)
        }
        #[cfg(not(feature = "encryption"))]
        Some(_) => {
            return Err(Error::FeatureDisabled {
                feature: "encryption",
            })
        }
        #[cfg(feature = "encryption")]
        Some(keys) => {
            if remaining < 32 {
                return Err(Error::TooShort);
            }
            budget.check_count(offset)?;
            let first = read(offset, 32)?;
            let mut iv = [0; 16];
            iv.copy_from_slice(&first[..16]);
            let mut first_plain = [0; 16];
            first_plain.copy_from_slice(&first[16..]);
            Rar50Cipher::new(keys.key, iv).decrypt_block(&mut first_plain);
            let (prefix, header_total) = HeaderPrefix::parse(&first_plain, false)?;
            let encrypted_len =
                checked_align16(header_total, "RAR 5 encrypted header size overflows")?;
            let disk_header_len =
                16usize
                    .checked_add(encrypted_len)
                    .ok_or(Error::InvalidHeader(
                        "RAR 5 encrypted header size overflows",
                    ))?;
            if disk_header_len > remaining {
                return Err(Error::TooShort);
            }
            prefix.check_size_len()?;
            budget.admit(header_total, offset)?;
            let mut header = read(offset + 16, encrypted_len)?;
            Rar50Cipher::new(keys.key, iv)
                .decrypt_in_place(&mut header)
                .map_err(map_rar50_crypto_error)?;
            header.truncate(header_total);
            (header, prefix, disk_header_len)
        }
    };
    parse_block_header_image(
        header,
        offset,
        data_limit,
        sfx_offset,
        prefix,
        disk_header_len,
        &budget.control,
    )
}

fn parse_block_header_image(
    header: Vec<u8>,
    offset: usize,
    data_limit: usize,
    sfx_offset: usize,
    prefix: HeaderPrefix,
    disk_header_len: usize,
    control: &crate::read_control::ReadControl,
) -> Result<ParsedBlockHeader> {
    control.check()?;
    let header_total = header.len();
    // Every caller decoded `prefix` from the start of this same header.
    let mut damaged = false;
    match validate_block_header_crc(&header, prefix.crc) {
        // Salvage reads the header as stored, and the walk stops if it
        // doesn't parse.
        // An encrypted header that fails is more likely a wrong password.
        Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { expected, actual }))
            if prefix.plaintext && control.salvage() =>
        {
            damaged = true;
            control.report_damage(
                sfx_offset + offset,
                crate::HeaderDamageKind::Checksum { expected, actual },
            )
        }
        checked => checked?,
    }
    let type_start = 4 + prefix.size_len;
    let mut reader = HeaderReader::new(&header, type_start..header_total);
    let header_type = reader.read_vint()?;
    let flags = reader.read_vint()?;
    let extra_area_size = if flags & HFL_EXTRA != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let data_size = if flags & HFL_DATA != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let extra_len = extra_area_size
        .map(|size| usize_from_u64(size, "RAR 5 extra area size overflows usize"))
        .transpose()?
        .unwrap_or(0);
    if extra_len > header_total.saturating_sub(reader.pos) {
        return Err(Error::TooShort);
    }
    let type_specific_end = header_total - extra_len;
    let data_len = data_size
        .map(|size| usize_from_u64(size, "RAR 5 data size overflows usize"))
        .transpose()?
        .unwrap_or(0);
    let next_offset = offset
        .checked_add(disk_header_len)
        .and_then(|pos| pos.checked_add(data_len))
        .ok_or(Error::InvalidHeader("RAR 5 data size overflows usize"))?;
    if next_offset > data_limit {
        return Err(Error::TooShort);
    }
    let type_specific_start = reader.pos;
    // Every caller sets archive_len = source_len-sfx_offset, and passes it
    // or at most usize::MAX-sfx_offset as data_limit. Since next_offset <=
    // data_limit, these absolute positions fit a usize.
    let data_start = sfx_offset + offset + disk_header_len;
    let data_end = data_start + data_len;

    Ok(ParsedBlockHeader {
        control: control.clone(),
        damaged,
        block: BlockHeader {
            header_crc: prefix.crc,
            header_size: prefix.size,
            header_type,
            flags,
            extra_area_size,
            data_size,
            offset: sfx_offset + offset,
            header_range: (offset + type_specific_start)..(offset + type_specific_end),
            data_range: data_start..data_end,
        },
        header,
        type_specific_range: type_specific_start..type_specific_end,
        extra_range: type_specific_end..header_total,
        next_offset,
    })
}

fn validate_block_header_crc(header: &[u8], expected: u32) -> Result<()> {
    // Every admitted header has a four-byte CRC and at least one size byte.
    let actual = crc32(&header[4..]);
    if actual != expected {
        return Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
            expected,
            actual,
        }));
    }
    Ok(())
}

/// A cursor over one header field area, `input[pos..end]`.
struct HeaderReader<'a> {
    input: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> HeaderReader<'a> {
    /// Callers keep `range` inside `input`.
    fn new(input: &'a [u8], range: Range<usize>) -> Self {
        Self {
            input,
            pos: range.start,
            end: range.end,
        }
    }

    fn read_vint(&mut self) -> Result<u64> {
        let (value, len) = read_vint_at(self.input, self.pos, self.end)?;
        self.pos += len;
        Ok(value)
    }

    fn read_u32(&mut self) -> Result<u32> {
        self.read_array::<4>().map(u32::from_le_bytes)
    }

    fn read_u64(&mut self) -> Result<u64> {
        self.read_array::<8>().map(u64::from_le_bytes)
    }

    fn read_byte(&mut self) -> Result<u8> {
        self.read_array::<1>().map(|[byte]| byte)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        read_array_at::<N>(self.input, &mut self.pos, self.end)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::InvalidHeader("RAR 5 field size overflows usize"))?;
        if end > self.end {
            return Err(Error::TooShort);
        }
        let bytes = &self.input[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }
}

fn read_vint_at(input: &[u8], offset: usize, end: usize) -> Result<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        // Each previous byte was strictly before `end`, so this addition
        // cannot overflow even when a caller supplies an extreme offset.
        let pos = offset + i;
        if pos >= end {
            return Err(Error::TooShort);
        }
        let byte = *input.get(pos).ok_or(Error::TooShort)?;
        if shift == 63 && byte & 0x7e != 0 {
            return Err(Error::InvalidHeader("RAR 5 vint overflows u64"));
        }
        // Each group occupies disjoint bits; the final group's range was
        // checked above, so combining groups cannot overflow.
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(Error::InvalidHeader("RAR 5 vint is too long"))
}

/// A header block whose every byte the volume map holds, read as the archive walk reads it.
pub(crate) enum MappedBlock {
    Main(MainHeader),
    /// Every header after it is encrypted with the key these derive from the password.
    HeaderEncryption {
        salt: [u8; 16],
        kdf_count: u8,
        check: Option<[u8; 12]>,
    },
    Block(Box<Block>),
}

/// None until `prefix` holds the size field, which RAR 5 caps at three bytes.
pub(crate) fn mapped_header_len(prefix: &[u8]) -> Option<Result<usize>> {
    match read_vint_at(prefix, 4, prefix.len()) {
        Ok((size, len)) if len <= HeaderPrefix::MAX_SIZE_LEN => Some(
            usize_from_u64(size, "RAR 5 header size overflows usize").map(|size| 4 + len + size),
        ),
        Ok(_) => Some(Err(Error::InvalidHeader("RAR 5 header size is too long"))),
        Err(Error::TooShort) if prefix.len() < 4 + HeaderPrefix::MAX_SIZE_LEN => None,
        Err(Error::TooShort) => Some(Err(Error::InvalidHeader("RAR 5 header size is too long"))),
        Err(error) => Some(Err(error)),
    }
}

/// Returns the block and where the next one starts, as the archive walk reads it.
pub(crate) fn parse_mapped_block(
    header: Vec<u8>,
    offset: usize,
    expect_main: bool,
) -> Result<(MappedBlock, usize)> {
    let (size, size_len) = read_vint_at(&header, 4, header.len())?;
    let prefix = HeaderPrefix {
        crc: u32::from_le_bytes([header[0], header[1], header[2], header[3]]),
        size,
        size_len,
        plaintext: true,
    };
    let len = header.len();
    let control = crate::read_control::ReadControl::new(None);
    let parsed = parse_block_header_image(header, offset, usize::MAX, 0, prefix, len, &control)?;
    mapped_block(parsed, expect_main)
}

/// An encrypted header's IV and padded ciphertext length, once `prefix` holds its first block.
#[cfg(feature = "encryption")]
pub(crate) fn mapped_encrypted_header_len(prefix: &[u8], key: [u8; 32]) -> Option<Result<usize>> {
    let first = prefix.get(..32)?;
    let mut block: [u8; 16] = first[16..].try_into().expect("one block");
    Rar50Cipher::new(key, first[..16].try_into().expect("an IV")).decrypt_block(&mut block);
    Some(encrypted_header_total(&block).map(|(total, ..)| 16 + total.next_multiple_of(16)))
}

#[cfg(feature = "encryption")]
fn encrypted_header_total(first: &[u8; 16]) -> Result<(usize, u32, u64, usize)> {
    let crc = u32::from_le_bytes([first[0], first[1], first[2], first[3]]);
    let (size, size_len) = read_vint_at(first, 4, first.len())?;
    if size_len > HeaderPrefix::MAX_SIZE_LEN {
        return Err(Error::InvalidHeader("RAR 5 header size is too long"));
    }
    let body = usize_from_u64(size, "RAR 5 header size overflows usize")?;
    let total = (4 + size_len)
        .checked_add(body)
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    Ok((total, crc, size, size_len))
}

/// As [`parse_mapped_block`] for a header stored as its IV and ciphertext.
#[cfg(feature = "encryption")]
pub(crate) fn parse_mapped_encrypted_block(
    disk: &[u8],
    offset: usize,
    key: [u8; 32],
    expect_main: bool,
) -> Result<(MappedBlock, usize)> {
    let iv: [u8; 16] = disk
        .get(..16)
        .ok_or(Error::TooShort)?
        .try_into()
        .expect("an IV");
    let mut header = disk[16..].to_vec();
    Rar50Cipher::new(key, iv)
        .decrypt_in_place(&mut header)
        .map_err(map_rar50_crypto_error)?;
    let first: [u8; 16] = header
        .get(..16)
        .ok_or(Error::TooShort)?
        .try_into()
        .expect("one block");
    let (total, crc, size, size_len) = encrypted_header_total(&first)?;
    if total > header.len() {
        return Err(Error::TooShort);
    }
    header.truncate(total);
    let prefix = HeaderPrefix {
        crc,
        size,
        size_len,
        plaintext: false,
    };
    let control = crate::read_control::ReadControl::new(None);
    let parsed =
        parse_block_header_image(header, offset, usize::MAX, 0, prefix, disk.len(), &control)?;
    mapped_block(parsed, expect_main)
}

fn mapped_block(parsed: ParsedBlockHeader, expect_main: bool) -> Result<(MappedBlock, usize)> {
    let next = parsed.next_offset;
    let block = match parsed.block.header_type {
        HEAD_CRYPT if expect_main => {
            let (record, _) = archive_encryption_record(&parsed, true)?;
            MappedBlock::HeaderEncryption {
                salt: record.salt,
                kdf_count: record.kdf_count,
                check: record.check_value,
            }
        }
        HEAD_MAIN if expect_main => MappedBlock::Main(parse_main_header_bytes(&parsed)?),
        _ if expect_main => return Err(Error::InvalidHeader("RAR 5 main header is missing")),
        HEAD_FILE => MappedBlock::Block(Box::new(Block::File(parse_file_header_bytes(&parsed)?))),
        HEAD_SERVICE => {
            MappedBlock::Block(Box::new(Block::Service(parse_file_header_bytes(&parsed)?)))
        }
        HEAD_CRYPT => {
            return Err(Error::unsupported(
                crate::ArchiveFamily::Rar50Plus,
                "header encryption",
            ))
        }
        HEAD_END => MappedBlock::Block(Box::new(Block::End(end_header(parsed)))),
        _ => MappedBlock::Block(Box::new(Block::Unknown(parsed.block))),
    };
    Ok((block, next))
}

fn end_header(parsed: ParsedBlockHeader) -> EndHeader {
    // A block with no room for the vint reads as no flags rather
    // than as a broken archive. Hand-built and truncated archives
    // do turn up with an empty end block, and the field only says
    // whether to look for another volume.
    let flags = read_vint_at(
        &parsed.header,
        parsed.type_specific_range.start,
        parsed.type_specific_range.end,
    )
    .map(|(flags, _)| flags)
    .unwrap_or(0);
    EndHeader {
        block: parsed.block,
        flags,
    }
}

fn usize_from_u64(value: u64, message: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::InvalidHeader(message))
}

fn compression_method(compression_info: u64) -> u64 {
    (compression_info >> 7) & 0x07
}

fn decode_compression_info(raw: u64) -> Result<CompressionInfo> {
    let algorithm_version = (raw & 0x3f) as u8;
    if algorithm_version > 1 {
        return Err(Error::unsupported(
            crate::ArchiveFamily::Rar50Plus,
            "unknown compression algorithm version",
        ));
    }

    let dictionary_power = ((raw >> 10) & 0x1f) as u8;
    let dictionary_fraction = ((raw >> 15) & 0x1f) as u8;
    let rar5_compat = raw & 0x100000 != 0;
    if algorithm_version == 0 && (dictionary_fraction != 0 || rar5_compat) {
        return Err(Error::InvalidHeader(
            "RAR 5 v0 compression info uses v1 dictionary fields",
        ));
    }
    if algorithm_version == 0 && dictionary_power > 15 {
        return Err(Error::InvalidHeader(
            "RAR 5 v0 dictionary power exceeds 4 GiB limit",
        ));
    }

    // The wire fields are five bits each: v1 shifts by at most 43 and
    // multiplies by at most 63. V0 is restricted above to a shift of 15.
    let dictionary_size = if algorithm_version == 1 {
        u64::from(dictionary_fraction + 32) << (u32::from(dictionary_power) + 12)
    } else {
        (128 * 1024_u64) << u32::from(dictionary_power)
    };

    Ok(CompressionInfo {
        algorithm_version,
        solid: raw & COMPRESSION_SOLID != 0,
        method: ((raw >> 7) & 0x07) as u8,
        dictionary_power,
        dictionary_fraction,
        rar5_compat,
        dictionary_size,
    })
}

#[cfg(all(test, feature = "write"))]
mod tests {
    fn parse_first_header(input: &[u8], keys: Option<&Rar50Keys>) -> Result<ParsedBlockHeader> {
        let mut budget = crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new());
        parse_block_header_bytes(input, 0, 0, keys, &mut budget)
    }

    /// The first header of `file`, for tests that watch what is read from it.
    fn read_block_header_at(
        file: &mut (impl Read + std::io::Seek),
        archive_len: usize,
        keys: Option<&Rar50Keys>,
        budget: &mut crate::parse_budget::ParseBudget,
    ) -> Result<ParsedBlockHeader> {
        read_block_header(
            &mut |offset, len| read_exact_at(file, offset, len),
            0,
            archive_len,
            0,
            keys,
            budget,
            archive_len,
        )
    }

    #[test]
    fn file_encryption_record_accepts_optional_check_and_rejects_truncation() {
        let mut without_check = vec![0, 0, 0]; // Version, flags, KDF count.
        without_check.extend_from_slice(&[7; 16]); // Salt.
        without_check.extend_from_slice(&[9; 16]); // IV.
        let plain = parse_file_encryption_record(&without_check, 0..without_check.len()).unwrap();
        assert_eq!(plain.check_value, None);
        assert_eq!(plain.salt, [7; 16]);
        assert_eq!(plain.iv, [9; 16]);

        let mut with_check = without_check.clone();
        with_check[1] = 1;
        with_check.extend_from_slice(&[3; 12]);
        let checked = parse_file_encryption_record(&with_check, 0..with_check.len()).unwrap();
        assert_eq!(checked.check_value, Some([3; 12]));

        assert!(matches!(
            parse_file_encryption_record(&[0, 0], 0..2),
            Err(Error::TooShort)
        ));
        assert!(matches!(
            parse_file_encryption_record(
                &without_check[..without_check.len() - 1],
                0..without_check.len() - 1
            ),
            Err(Error::TooShort)
        ));
        let mut trailing = without_check;
        trailing.push(0);
        assert!(matches!(
            parse_file_encryption_record(&trailing, 0..trailing.len()),
            Err(Error::InvalidHeader(
                "RAR 5 file encryption record has trailing bytes"
            ))
        ));

        #[cfg(feature = "encryption")]
        {
            let archive = build_archive_with_optional_comment(None);
            let mut file = archive.files().next().unwrap().clone();
            file.encrypted = true;
            file.encryption = Some(plain.clone());
            attach_file_crypto(&mut file, Some(b"password"), &KeyCache::default()).unwrap();
            assert!(file.crypto.is_some());

            let mut unsupported = archive.files().next().unwrap().clone();
            unsupported.encrypted = true;
            unsupported.encryption = Some(FileEncryption {
                version: 1,
                ..plain
            });
            assert!(matches!(
                attach_file_crypto(&mut unsupported, Some(b"password"), &KeyCache::default()),
                Err(Error::UnsupportedFeature {
                    feature: "unknown file encryption version",
                    ..
                })
            ));
        }
    }

    #[test]
    fn duplicate_and_unknown_file_extras_disable_rewrite_preservation() {
        let archive = build_archive_with_optional_comment(None);
        let original = archive.files().next().unwrap();
        let control = crate::read_control::ReadControl::default();
        let mut hash_record = vec![34, FHEXTRA_HASH as u8, 0];
        hash_record.extend_from_slice(&[7; 32]);

        let mut single = original.clone();
        single.block.extra_area_size = Some(hash_record.len() as u64);
        parse_file_extra_area(
            &hash_record,
            0..hash_record.len(),
            false,
            &mut single,
            &control,
        )
        .unwrap();
        assert!(single.rewrite_metadata_complete);
        assert!(single.hash.is_some());

        let duplicate = [hash_record.as_slice(), hash_record.as_slice()].concat();
        let mut repeated = original.clone();
        repeated.block.extra_area_size = Some(duplicate.len() as u64);
        parse_file_extra_area(
            &duplicate,
            0..duplicate.len(),
            false,
            &mut repeated,
            &control,
        )
        .unwrap();
        assert!(!repeated.rewrite_metadata_complete);
        assert!(repeated.hash.is_some());

        let unknown = [1, 64];
        let mut future = original.clone();
        future.block.extra_area_size = Some(unknown.len() as u64);
        parse_file_extra_area(&unknown, 0..unknown.len(), false, &mut future, &control).unwrap();
        assert!(!future.rewrite_metadata_complete);
    }

    #[test]
    fn preservation_preflight_rejects_unknown_parsed_file_and_comment_extras() {
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .store(true)
            .comment(Some(b"archive note".to_vec()));
        builder
            .add_bytes(
                b"payload.txt".to_vec(),
                b"payload bytes".to_vec(),
                None,
                None,
            )
            .unwrap();
        let crate::ParsedFile::Rar50Plus(seed) =
            crate::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
        else {
            panic!("expected RAR5 archive")
        };
        let baseline = crate::ParsedFile::Rar50Plus(seed.clone()).rewrite_preservation_issues();
        assert!(baseline.is_empty(), "{baseline:?}");

        // An extra byte in a CRC-valid main header is readable, but cannot
        // be claimed to survive a rewrite.
        let mut header = vec![4, HEAD_MAIN as u8, 0, 0, 0];
        let mut malformed = RAR50_SIGNATURE.to_vec();
        malformed.extend_from_slice(&crc32(&header).to_le_bytes());
        malformed.append(&mut header);
        let parsed = Archive::parse(&malformed).unwrap();
        assert!(!parsed.main.rewrite_metadata_complete);
        assert!(crate::ParsedFile::Rar50Plus(parsed)
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("main header metadata")));

        let unknown = [1, 64];
        let control = crate::read_control::ReadControl::default();
        for service in [false, true] {
            let mut candidate = seed.clone();
            let file = candidate
                .blocks
                .iter_mut()
                .find_map(|block| match block {
                    Block::File(file) if !service => Some(file),
                    Block::Service(file) if service && file.name == b"CMT" => Some(file),
                    _ => None,
                })
                .unwrap();
            file.block.extra_area_size = Some(unknown.len() as u64);
            parse_file_extra_area(&unknown, 0..unknown.len(), service, file, &control).unwrap();
            assert!(!file.rewrite_metadata_complete);

            let issues = crate::ParsedFile::Rar50Plus(candidate).rewrite_preservation_issues();
            let expected = if service {
                "service record"
            } else {
                "member 0"
            };
            assert!(
                issues.iter().any(|issue| issue.contains(expected)),
                "{issues:?}"
            );
        }

        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .store(true)
            .archive_metadata(None, false, true)
            .unwrap();
        builder
            .add_bytes(
                b"payload.txt".to_vec(),
                b"payload bytes".to_vec(),
                None,
                None,
            )
            .unwrap();
        let crate::ParsedFile::Rar50Plus(mut indexed) =
            crate::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
        else {
            panic!("expected RAR5 archive")
        };
        assert!(crate::ParsedFile::Rar50Plus(indexed.clone())
            .rewrite_preservation_issues()
            .is_empty());
        let quick_open = indexed
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::Service(service) if service.name == b"QO" => Some(service),
                _ => None,
            })
            .unwrap();
        quick_open.block.extra_area_size = Some(unknown.len() as u64);
        parse_file_extra_area(&unknown, 0..unknown.len(), true, quick_open, &control).unwrap();
        assert!(!quick_open.rewrite_metadata_complete);
        assert!(crate::ParsedFile::Rar50Plus(indexed)
            .rewrite_preservation_issues()
            .iter()
            .any(|issue| issue.contains("unsupported derived service")));
    }

    #[test]
    fn file_extra_records_preserve_readable_metadata_and_limit_rewrites() {
        let archive = build_archive_with_optional_comment(None);
        let original = archive.files().next().unwrap();
        let control = crate::read_control::ReadControl::default();
        let parse = |kind: u8, payload: &[u8], service: bool, name: &[u8], mtime| {
            let mut record = vec![(payload.len() + 1) as u8, kind];
            record.extend_from_slice(payload);
            let mut file = original.clone();
            file.name = name.to_vec();
            file.mtime = mtime;
            file.block.extra_area_size = Some(record.len() as u64);
            parse_file_extra_area(&record, 0..record.len(), service, &mut file, &control).unwrap();
            file
        };
        for (kind, size, complete) in [
            (0, 32, true),
            (1, 32, false),
            (0, 31, false),
            (0, 33, false),
        ] {
            let mut payload = vec![kind];
            payload.extend(vec![7; size]);
            let file = parse(FHEXTRA_HASH as u8, &payload, false, b"file", None);
            assert_eq!(file.rewrite_metadata_complete, complete);
            assert_eq!(file.hash.unwrap().data, vec![7; size]);
        }
        for (version, flags, complete) in [(0, 0, true), (0, 2, true), (0, 4, false), (1, 0, false)]
        {
            let mut payload = vec![version, flags, 0];
            payload.extend_from_slice(&[3; 16]);
            payload.extend_from_slice(&[4; 16]);
            let file = parse(FHEXTRA_CRYPT as u8, &payload, false, b"file", None);
            assert!(file.encrypted);
            assert_eq!(file.encryption.unwrap().flags, u64::from(flags));
            assert_eq!(file.rewrite_metadata_complete, complete);
        }
        for (service, kind, complete) in [(false, 1, true), (true, 1, false), (false, 6, false)] {
            let file = parse(
                FHEXTRA_REDIR as u8,
                &[kind, 0, 1, b'x'],
                service,
                b"file",
                None,
            );
            assert_eq!(file.redirection.unwrap().target_name, b"x");
            assert_eq!(file.rewrite_metadata_complete, complete);
        }
        for (service, name, payload, complete) in [
            (false, b"file".as_slice(), b"".as_slice(), false),
            (true, b"CMT".as_slice(), b"".as_slice(), true),
            (true, b"CMT".as_slice(), b"x".as_slice(), false),
            (true, b"RR".as_slice(), b"x".as_slice(), true),
        ] {
            let file = parse(FHEXTRA_SUBDATA as u8, payload, service, name, None);
            assert_eq!(file.service_data.unwrap(), payload);
            assert_eq!(file.rewrite_metadata_complete, complete);
        }
        for (flags, mtime, complete) in [(3, None, true), (3, Some(9), false), (5, Some(9), true)] {
            let mut payload = vec![flags];
            payload.extend_from_slice(&123u32.to_le_bytes());
            let file = parse(FHEXTRA_HTIME as u8, &payload, false, b"file", mtime);
            assert!(file.file_times.is_some());
            assert_eq!(file.htime_mtime, (flags == 3).then_some(123));
            assert_eq!(file.rewrite_metadata_complete, complete);
        }
        for payload in [vec![], vec![0x80], vec![3, 1], vec![0x23, 1, 0, 0, 0]] {
            let file = parse(FHEXTRA_HTIME as u8, &payload, false, b"file", None);
            assert!(file.file_times.is_none());
            assert!(!file.rewrite_metadata_complete);
        }
        // RAR 5 file-version records append ";N" to regular member names;
        // service names stay untouched and the in-memory name no longer matches
        // the stored header bytes, so rewrites refuse to touch these members.
        for (flags, version) in [(0u8, 1u8), (0, 2)] {
            let file = parse(
                FHEXTRA_VERSION as u8,
                &[flags, version],
                false,
                b"f.txt",
                None,
            );
            assert_eq!(file.name, format!("f.txt;{version}").into_bytes());
            assert_eq!(file.version, Some(u64::from(version)));
            assert!(!file.rewrite_metadata_complete);
        }
        assert_eq!(
            parse(FHEXTRA_VERSION as u8, &[0, 1], true, b"CMT", None).name,
            b"CMT"
        );
        // A version of 0 reads as "no version" and gets no suffix.
        {
            let file = parse(FHEXTRA_VERSION as u8, &[0, 0], false, b"f.txt", None);
            assert_eq!(file.name, b"f.txt");
            assert_eq!(file.version, None);
            assert!(!file.rewrite_metadata_complete);
        }
        // A version record too short to parse (empty, or flags without the
        // version number) reads as version 0 instead of failing to open.
        for payload in [vec![], vec![0]] {
            let file = parse(FHEXTRA_VERSION as u8, &payload, false, b"f.txt", None);
            assert_eq!(file.name, b"f.txt");
            assert!(!file.rewrite_metadata_complete);
        }
        // A version needing more than one vint byte exercises the flags
        // offset arithmetic before the version number.
        {
            let file = parse(
                FHEXTRA_VERSION as u8,
                &[0, 0xd0, 0x0f],
                false,
                b"f.txt",
                None,
            );
            assert_eq!(file.name, b"f.txt;2000");
            assert!(!file.rewrite_metadata_complete);
        }
        let mut no_extras = original.clone();
        no_extras.block.extra_area_size = None;
        parse_file_extra_area(&[0x80], 0..1, false, &mut no_extras, &control).unwrap();
        assert!(no_extras.rewrite_metadata_complete);
    }

    #[test]
    fn htime_mtime_retains_valid_seconds_at_format_boundaries() {
        for bytes in [vec![], vec![0x80], vec![1], vec![5, 1, 0, 0, 0], vec![3, 1]] {
            assert_eq!(parse_htime_mtime(&bytes, 0..bytes.len()), None);
        }
        for flags in [0x13u8, 0x17, 0x1b, 0x1f] {
            for nanos in [0u32, 999_999_999] {
                let mut bytes = vec![flags];
                for _ in 0..(flags & 0x0e).count_ones() {
                    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
                }
                bytes.extend_from_slice(&nanos.to_le_bytes());
                let (seconds, detail) = parse_htime_mtime(&bytes, 0..bytes.len()).unwrap();
                assert_eq!(seconds, u32::MAX);
                assert_eq!(detail.unwrap().nanoseconds, nanos);
            }
        }
        let epoch = 116_444_736_000_000_000u64;
        for ticks in [epoch - 1, epoch + (u64::from(u32::MAX) + 1) * 10_000_000] {
            let mut bytes = vec![2];
            bytes.extend_from_slice(&ticks.to_le_bytes());
            assert_eq!(parse_htime_mtime(&bytes, 0..bytes.len()), None);
            // The lossless metadata representation still preserves FILETIME
            // when the convenient u32 Unix-seconds view cannot represent it.
            let archive = build_archive_with_optional_comment(None);
            let mut file = archive.files().next().unwrap().clone();
            let mut record = vec![(bytes.len() + 1) as u8, FHEXTRA_HTIME as u8];
            record.extend_from_slice(&bytes);
            file.block.extra_area_size = Some(record.len() as u64);
            parse_file_extra_area(
                &record,
                0..record.len(),
                false,
                &mut file,
                &crate::read_control::ReadControl::default(),
            )
            .unwrap();
            assert!(file.rewrite_metadata_complete);
            assert_eq!(
                file.file_times.unwrap().modified,
                Some(crate::file_times::RecordTime::WindowsFiletime(ticks))
            );
        }
    }

    #[test]
    fn compression_dictionary_fields_obey_version_and_wire_limits() {
        for raw in [2, 63] {
            assert!(matches!(
                decode_compression_info(raw),
                Err(Error::UnsupportedFeature { .. })
            ));
        }
        for raw in [1 << 15, 0x100000, 31 << 10] {
            assert!(matches!(
                decode_compression_info(raw),
                Err(Error::InvalidHeader(_))
            ));
        }
        for power in 0..=31u64 {
            for fraction in 0..=31u64 {
                let raw = 1 | (power << 10) | (fraction << 15);
                assert_eq!(
                    decode_compression_info(raw).unwrap().dictionary_size,
                    (fraction + 32) * (1u64 << (power + 12))
                );
            }
            if power <= 15 {
                assert_eq!(
                    decode_compression_info(power << 10)
                        .unwrap()
                        .dictionary_size,
                    131_072 * (1u64 << power)
                );
            }
        }
    }

    #[test]
    fn audit_redirection_identity_and_volume_metadata() {
        for (kind, flags, name, supported) in [
            (1, 0, b"target".as_slice(), true),
            (1, 2, b"target", false),
            (4, 1, b"target", false),
            (4, 0, b"target", true),
            (1, 0, b"", false),
            (1, 0, b"a\0b", false),
            (1, 0, b"\xff", false),
            (6, 0, b"target", false),
        ] {
            assert_eq!(
                FileRedirection {
                    redirection_type: kind,
                    flags,
                    target_name: name.to_vec()
                }
                .is_supported(),
                supported
            );
        }
        for (kind, flags, host, attr, directory, expected) in [
            (1, 0, 1, 0o120777, false, true),
            (2, 0, 0, 0x400, false, true),
            (3, 1, 0, 0x410, true, true),
            (4, 0, 0, 0, false, true),
            (5, 0, 1, 0o100644, false, true),
            (6, 0, 1, 0o120777, false, false),
        ] {
            let link = FileRedirection {
                redirection_type: kind,
                flags,
                target_name: b"target".to_vec(),
            };
            assert_eq!(link.supports_header(host, attr, directory), expected);
        }
        let mut archive = build_archive_with_optional_comment(None);
        assert!(!archive.main.is_locked());
        archive.main.archive_flags |= MHFL_LOCKED;
        assert!(archive.main.is_locked());
        archive.main.extras = vec![MainExtraRecord::ArchiveMetadata(ArchiveMetadataRecord {
            flags: 0,
            name: None,
            creation_time: None,
        })];
        assert!(archive.main.locator().is_none());
        archive.main.extras = vec![MainExtraRecord::Locator(LocatorRecord {
            flags: 0,
            quick_open_offset: None,
            recovery_record_offset: None,
        })];
        assert!(archive.main.locator().is_some());
        for block in &mut archive.blocks {
            if let Block::End(end) = block {
                assert!(!end.has_next_volume());
                end.flags |= EFL_NEXT_VOLUME;
                assert!(end.has_next_volume());
            }
        }
    }

    #[test]
    fn explicit_integrity_checks_cover_absent_invalid_and_encrypted_records() {
        let archive = build_archive_with_optional_comment(None);
        let mut file = archive.files().next().unwrap().clone();
        let data = b"payload bytes";
        file.verify_integrity(data).unwrap();
        file.verify_crc32(data).unwrap();
        assert!(matches!(
            file.verify_crc32(b"damaged"),
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. }))
        ));
        file.data_crc32 = None;
        file.verify_crc32(b"anything").unwrap();
        file.hash = None;
        file.verify_hash(b"anything").unwrap();
        file.hash = Some(FileHash {
            hash_type: 0,
            data: blake2sp::hash(data).to_vec(),
        });
        file.verify_hash(data).unwrap();
        assert!(matches!(
            file.verify_hash(b"damaged"),
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Blake2sp))
        ));
        file.hash.as_mut().unwrap().data.pop();
        assert!(matches!(
            file.verify_hash(data),
            Err(Error::InvalidHeader(_))
        ));
        file.hash.as_mut().unwrap().hash_type = 1;
        assert!(matches!(
            file.verify_hash(data),
            Err(Error::UnsupportedFeature { .. })
        ));
        file.encryption = Some(FileEncryption {
            version: 0,
            flags: 2,
            kdf_count: 0,
            salt: [0; 16],
            iv: [0; 16],
            check_value: None,
        });
        assert!(matches!(
            file.verify_hash(data),
            Err(Error::InvalidHeader(_))
        ));
        file.data_crc32 = Some(crc32(data));
        assert!(matches!(
            file.verify_crc32(data),
            Err(Error::InvalidHeader(_))
        ));
    }

    #[test]
    fn combined_integrity_check_uses_authoritative_blake2sp_record() {
        // The fixture is independently accepted by RAR and UnRAR despite its
        // deliberately wrong CRC32 beside the valid BLAKE2sp record.
        let archive = Archive::parse(include_bytes!(
            "../tests/fixtures/rar50/crc32_wrong_beside_blake2sp.rar"
        ))
        .unwrap();
        let file = archive.files().next().unwrap();
        let data = file.packed_data(&archive).unwrap();
        assert!(matches!(
            file.verify_crc32(&data),
            Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. }))
        ));
        file.verify_hash(&data).unwrap();
        file.verify_integrity(&data).unwrap();
    }

    #[test]
    fn winrar_htb_fragments_hash_the_bytes_each_volume_stores() {
        let parts: [&[u8]; 3] = [
            include_bytes!("../tests/fixtures/rar50/htb_multivol.part1.rar"),
            include_bytes!("../tests/fixtures/rar50/htb_multivol.part2.rar"),
            include_bytes!("../tests/fixtures/rar50/htb_multivol.part3.rar"),
        ];
        let mut member = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            let archive = Archive::parse(part).unwrap();
            let file = archive.files().next().unwrap();
            let stored = file.packed_data(&archive).unwrap();
            member.extend_from_slice(&stored);
            assert_eq!(file.data_crc32, None, "volume {}", index + 1);
            let hash = &file.hash.as_ref().unwrap().data;
            match file.is_split_after() {
                true => assert_eq!(hash, &blake2sp::hash(&stored), "volume {}", index + 1),
                false => assert_eq!(hash, &blake2sp::hash(&member)),
            }
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn encrypted_winrar_htb_fragments_hash_their_ciphertext_unkeyed() {
        // Header-encrypted sets key no fragment; `-p` keys only the final one.
        let sets: [(&[&[u8]], bool); 2] = [
            (
                &[
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_p.part1.rar"),
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_p.part2.rar"),
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_p.part3.rar"),
                ],
                true,
            ),
            (
                &[
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_hp.part1.rar"),
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_hp.part2.rar"),
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_hp.part3.rar"),
                    include_bytes!("../tests/fixtures/rar50/htb_multivol_hp.part4.rar"),
                ],
                false,
            ),
        ];
        for (parts, final_keyed) in sets {
            for (index, part) in parts.iter().enumerate() {
                let archive = Archive::parse_with_password(part, Some(b"password")).unwrap();
                let file = archive.files().next().unwrap();
                assert!(file.encrypted);
                assert_eq!(file.data_crc32, None, "volume {}", index + 1);
                if !file.is_split_after() {
                    assert_eq!(file.uses_hash_mac(), final_keyed);
                    continue;
                }
                assert!(!file.uses_hash_mac(), "volume {}", index + 1);
                let stored = file.packed_data(&archive).unwrap();
                let hash = &file.hash.as_ref().unwrap().data;
                assert_eq!(hash, &blake2sp::hash(&stored), "volume {}", index + 1);
            }
        }
    }

    #[test]
    fn recovery_record_distinguishes_other_services_and_rejects_missing_or_extra_data() {
        let archive = build_archive_with_optional_comment(None);
        let mut file = archive.files().next().unwrap().clone();
        assert_eq!(file.recovery_record().unwrap(), None);

        file.name = b"RR".to_vec();
        assert!(matches!(
            file.recovery_record(),
            Err(Error::InvalidHeader(
                "RAR 5 recovery service is missing service data"
            ))
        ));
        file.service_data = Some(Vec::new());
        assert_eq!(file.recovery_record(), Err(Error::TooShort));
        file.service_data = Some(vec![5, 0]);
        assert!(matches!(
            file.recovery_record(),
            Err(Error::InvalidHeader(
                "RAR 5 recovery service data has trailing bytes"
            ))
        ));
        file.service_data = Some(vec![5]);
        let record = file.recovery_record().unwrap().unwrap();
        assert_eq!(record.percent, 5);
        assert_eq!(record.payload_size, file.packed_size());
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_entry_points_preserve_missing_record_and_precancellation() {
        let archive = build_archive_with_optional_comment(None);
        assert!(matches!(
            archive.repair_recovery_to(&mut Vec::new()),
            Err(Error::InvalidHeader(
                "RAR 5 archive does not contain an inline recovery record"
            ))
        ));
        let cancelled = crate::ReadCancellation::new();
        cancelled.cancel();
        let options = crate::ArchiveReadOptions::new().with_cancellation(&cancelled);
        let mut output = Vec::new();
        assert!(matches!(
            archive.repair_recovery_to_with_options(&mut output, options),
            Err(Error::Cancelled)
        ));
        assert!(output.is_empty());
        assert!(matches!(
            repair_inline_recovery_bytes_with_options(RAR50_SIGNATURE, options),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            recovery_end_header(RAR50_SIGNATURE, &[], options),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            repair_inline_recovery_bytes_with_options(
                RAR50_SIGNATURE,
                crate::ArchiveReadOptions::new()
            ),
            Err(Error::Rar5Recovery(
                crate::recovery::rar5::Error::BadRecoveryChunk
            ))
        ));
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_end_header_preserves_split_volume_continuation() {
        let first = include_bytes!("../tests/fixtures/rar50/multivol.part1.rar");
        let last = include_bytes!("../tests/fixtures/rar50/multivol.part3.rar");
        for (bytes, expected) in [(first.as_slice(), EFL_NEXT_VOLUME), (last.as_slice(), 0)] {
            let archive = Archive::parse(bytes).unwrap();
            assert_eq!(
                archive.files().last().unwrap().is_split_after(),
                expected != 0
            );
            let end = recovery_end_header(bytes, &[], crate::ArchiveReadOptions::new())
                .unwrap()
                .unwrap();
            let parsed = parse_first_header(&end, None).unwrap();
            assert_eq!(parsed.block.header_type, HEAD_END);
            let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range);
            assert_eq!(reader.read_vint().unwrap(), expected);
        }

        assert!(matches!(
            recovery_end_header(RAR50_SIGNATURE, &[], crate::ArchiveReadOptions::new()),
            Err(Error::TooShort)
        ));
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_end_header_keeps_parse_cancellation_distinct() {
        assert!(matches!(
            recovery_end_parse_error(Error::Cancelled),
            Err(Error::Cancelled)
        ));
        recovery_end_parse_error(Error::TooShort).unwrap();
    }

    #[test]
    fn header_fields_reject_truncation_overflow_and_unexpected_encryption() {
        let image = |body: &[u8]| {
            assert!(body.len() < 128);
            let mut bytes = vec![body.len() as u8];
            bytes.extend_from_slice(body);
            let mut header = crc32(&bytes).to_le_bytes().to_vec();
            header.extend_from_slice(&bytes);
            header
        };
        let parse = |bytes: &[u8]| parse_first_header(bytes, None);
        for flags in [FHFL_MTIME, FHFL_CRC32] {
            let header = image(&[HEAD_FILE as u8, 0, flags as u8, 0, 0]);
            let parsed = parse(&header).unwrap();
            assert!(matches!(
                parse_file_header_bytes(&parsed),
                Err(Error::TooShort)
            ));
        }
        let header = image(&[HEAD_FILE as u8, 0, 0, 0, 0, 0, 0, 10]);
        assert!(matches!(
            parse_file_header_bytes(&parse(&header).unwrap()),
            Err(Error::TooShort)
        ));
        let header = image(&[HEAD_FILE as u8, HFL_DATA as u8, 1]);
        assert!(matches!(parse(&header), Err(Error::TooShort)));
        let mut empty = RAR50_SIGNATURE.to_vec();
        empty.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, 0]));
        assert!(Archive::parse(&empty).unwrap().blocks.is_empty());
        empty = RAR50_SIGNATURE.to_vec();
        empty.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, 0, 0]));
        assert!(
            !Archive::parse(&empty)
                .unwrap()
                .main
                .rewrite_metadata_complete
        );
        let maximum = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1];
        let mut body = vec![HEAD_FILE as u8, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&maximum);
        let header = image(&body);
        let expected_name_error = if usize::BITS < 64 {
            "RAR 5 file name length overflows usize"
        } else {
            "RAR 5 field size overflows usize"
        };
        assert!(matches!(
            parse_file_header_bytes(&parse(&header).unwrap()),
            Err(Error::InvalidHeader(message)) if message == expected_name_error
        ));
        let header = image(&[HEAD_FILE as u8, HFL_EXTRA as u8, 20, 0]);
        assert!(matches!(parse(&header), Err(Error::TooShort)));
        let mut body = vec![HEAD_FILE as u8, HFL_DATA as u8];
        body.extend_from_slice(&maximum);
        assert!(matches!(parse(&image(&body)), Err(Error::InvalidHeader(_))));

        empty = RAR50_SIGNATURE.to_vec();
        empty.extend_from_slice(&image(&[HEAD_MAIN as u8, HFL_EXTRA as u8, 1, 0, 0]));
        assert!(
            !Archive::parse(&empty)
                .unwrap()
                .main
                .rewrite_metadata_complete
        );

        #[cfg(feature = "encryption")]
        {
            // A crypt header with a valid CRC can still truncate the KDF count,
            // salt or password-check field. Test every field boundary explicitly.
            for flags in [0, 1] {
                let mut body = vec![HEAD_CRYPT as u8, 0, 0, flags, 0];
                body.extend_from_slice(&[0; 16]);
                if flags == 1 {
                    body.extend_from_slice(&[0; 12]);
                }
                for end in 4..body.len() {
                    let header = image(&body[..end]);
                    let parsed = parse(&header).unwrap();
                    assert!(
                        matches!(
                            parse_archive_encryption_header(
                                &parsed,
                                Some(b"pw"),
                                &KeyCache::default()
                            ),
                            Err(Error::TooShort)
                        ),
                        "flags {flags}, end {end}"
                    );
                }
                if flags == 0 {
                    let header = image(&body);
                    parse_archive_encryption_header(
                        &parse(&header).unwrap(),
                        Some(b"pw"),
                        &KeyCache::default(),
                    )
                    .unwrap();
                    body.push(0);
                    let header = image(&body);
                    assert!(matches!(
                        parse_archive_encryption_header(
                            &parse(&header).unwrap(),
                            Some(b"pw"),
                            &KeyCache::default(),
                        ),
                        Err(Error::InvalidHeader(
                            "RAR 5 archive encryption header has trailing bytes"
                        ))
                    ));
                }
            }
        }
        let mut bytes = RAR50_SIGNATURE.to_vec();
        bytes.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, 0]));
        bytes.extend_from_slice(&image(&[HEAD_CRYPT as u8, 0]));
        assert!(matches!(
            Archive::parse(&bytes).unwrap_err().root_cause(),
            Error::UnsupportedFeature {
                feature: "header encryption",
                ..
            }
        ));
    }

    #[test]
    fn oversized_header_declarations_refuse_before_payload_access() {
        fn vint(mut value: u64) -> Vec<u8> {
            let mut bytes = Vec::new();
            loop {
                let byte = (value & 0x7f) as u8;
                value >>= 7;
                bytes.push(byte | if value != 0 { 0x80 } else { 0 });
                if value == 0 {
                    return bytes;
                }
            }
        }

        #[cfg(feature = "encryption")]
        let keys = Rar50Keys::derive(b"pw", [0; 16], 0).unwrap();
        for (declared, _encrypted_expected) in [
            (u64::MAX, "RAR 5 header size overflows usize"),
            (u64::MAX - 28, "RAR 5 encrypted header size overflows"),
            (u64::MAX - 34, "RAR 5 encrypted header size overflows"),
        ] {
            let mut prefix = vec![0; 4];
            prefix.extend_from_slice(&vint(declared));
            assert_eq!(prefix.len(), 14);
            let result = parse_first_header(&prefix, None);
            if usize::BITS == 32 || declared == u64::MAX {
                assert!(matches!(
                    result,
                    Err(Error::InvalidHeader("RAR 5 header size overflows usize"))
                ));
            } else {
                assert!(matches!(result, Err(Error::TooShort)));
            }

            #[cfg(feature = "encryption")]
            {
                let mut first_plain = prefix;
                first_plain.resize(16, 0);
                Rar50Cipher::new(keys.key, [0; 16])
                    .encrypt_in_place(&mut first_plain)
                    .unwrap();
                let mut encrypted = vec![0; 16];
                encrypted.extend_from_slice(&first_plain);
                let result = parse_first_header(&encrypted, Some(&keys));
                let expected = if usize::BITS == 32 {
                    "RAR 5 header size overflows usize"
                } else {
                    _encrypted_expected
                };
                assert!(
                    matches!(result, Err(Error::InvalidHeader(message)) if message == expected)
                );
            }
        }
    }

    #[test]
    fn a_header_longer_than_the_format_allows_is_refused_unread() {
        let refused = |start: &[u8], keys: Option<&Rar50Keys>| {
            // Asked for the whole header, this panics.
            let mut read = |offset: usize, len: usize| Ok(start[offset..offset + len].to_vec());
            let options = crate::ArchiveReadOptions::new();
            let mut budget = crate::parse_budget::ParseBudget::new(options);
            let len = 4 << 20;
            let result = read_block_header(&mut read, 0, len, 0, keys, &mut budget, len);
            matches!(
                result,
                Err(Error::InvalidHeader("RAR 5 header size is too long"))
            )
        };
        // A size of 2 MiB, which takes four bytes.
        let mut start = vec![0, 0, 0, 0, 0x80, 0x80, 0x80, 1];
        start.resize(16, 0);
        assert!(refused(&start, None));
        #[cfg(feature = "encryption")]
        {
            let keys = Rar50Keys::derive(b"pw", [0; 16], 0).unwrap();
            Rar50Cipher::new(keys.key, [0; 16])
                .encrypt_in_place(&mut start)
                .unwrap();
            let disk = [&[0; 16], &start[..]].concat();
            assert!(refused(&disk, Some(&keys)));
            assert!(matches!(
                mapped_encrypted_header_len(&disk, keys.key),
                Some(Err(Error::InvalidHeader("RAR 5 header size is too long")))
            ));
        }
    }

    #[test]
    fn malformed_header_size_vints_and_optional_lengths_are_refused() {
        let mut overlong = vec![0; 4];
        overlong.extend_from_slice(&[0x80; 10]);
        let result = parse_first_header(&overlong, None);
        assert!(matches!(
            result,
            Err(Error::InvalidHeader("RAR 5 vint is too long"))
        ));
        #[cfg(feature = "encryption")]
        {
            let keys = Rar50Keys::derive(b"pw", [0; 16], 0).unwrap();
            let mut first_plain = overlong;
            first_plain.resize(16, 0);
            Rar50Cipher::new(keys.key, [0; 16])
                .encrypt_in_place(&mut first_plain)
                .unwrap();
            let mut encrypted = vec![0; 16];
            encrypted.extend_from_slice(&first_plain);
            let result = parse_first_header(&encrypted, Some(&keys));
            assert!(matches!(
                result,
                Err(Error::InvalidHeader("RAR 5 vint is too long"))
            ));
        }
        let maximum_vint = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1];
        for (flag, expected) in [
            (HFL_EXTRA, "RAR 5 extra area size overflows usize"),
            (HFL_DATA, "RAR 5 data size overflows usize"),
        ] {
            let mut body = vec![HEAD_FILE as u8, flag as u8];
            body.extend_from_slice(&maximum_vint);
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(&body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            let result = parse_first_header(&header, None);
            if flag == HFL_EXTRA && usize::BITS == 64 {
                assert!(matches!(result, Err(Error::TooShort)));
            } else {
                assert!(
                    matches!(result, Err(Error::InvalidHeader(message)) if message == expected)
                );
            }
        }
    }

    #[test]
    fn file_header_field_boundaries_agree_across_reader_adapters() {
        fn image(body: &[u8]) -> Vec<u8> {
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            header
        }
        // Type, block flags, file flags, unpacked size, attributes,
        // compression, host, name length and one name byte.
        let complete = [HEAD_FILE as u8, 0, 0, 0, 0, 0, 0, 1, b'x'];
        for included in 0..=complete.len() {
            let mut bytes = RAR50_SIGNATURE.to_vec();
            bytes.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, 0]));
            bytes.extend_from_slice(&image(&complete[..included]));
            for result in [
                Archive::parse(&bytes),
                Archive::parse_file_backed(
                    &mut std::io::Cursor::new(&bytes),
                    bytes.len(),
                    0,
                    ArchiveSource::Memory(Arc::from(bytes.clone())),
                    crate::ArchiveReadOptions::new(),
                ),
            ] {
                if included < complete.len() {
                    assert!(
                        matches!(result.unwrap_err().root_cause(), Error::TooShort),
                        "field prefix {included}"
                    );
                } else {
                    let archive = result.unwrap();
                    assert_eq!(archive.files().next().unwrap().name, b"x");
                }
            }
        }
    }

    #[test]
    fn optional_block_header_fields_need_their_own_vints() {
        for (body, complete) in [
            (vec![HEAD_FILE as u8, HFL_EXTRA as u8], false),
            (vec![HEAD_FILE as u8, HFL_DATA as u8], false),
            (
                vec![HEAD_FILE as u8, (HFL_EXTRA | HFL_DATA) as u8, 0],
                false,
            ),
            (
                vec![HEAD_FILE as u8, (HFL_EXTRA | HFL_DATA) as u8, 0, 0],
                true,
            ),
        ] {
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(&body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            let result = parse_first_header(&header, None);
            if complete {
                let parsed = result.unwrap();
                assert_eq!(parsed.block.extra_area_size, Some(0));
                assert_eq!(parsed.block.data_size, Some(0));
            } else {
                assert!(matches!(result, Err(Error::TooShort)));
            }
        }
    }

    #[test]
    fn file_extra_field_failures_reach_both_archive_readers() {
        fn image(body: &[u8]) -> Vec<u8> {
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            header
        }
        let mut records = Vec::new();
        for mut crypt in [vec![0, 0, 0], vec![0, 1, 0]] {
            crypt.extend_from_slice(&[0; 32]); // Salt and IV.
            if crypt[1] == 1 {
                crypt.extend_from_slice(&[0; 12]); // Optional password check.
            }
            for included in 0..=crypt.len() {
                records.push((
                    FHEXTRA_CRYPT as u8,
                    crypt[..included].to_vec(),
                    included == crypt.len(),
                ));
            }
        }
        records.extend([
            (FHEXTRA_HASH as u8, vec![], false),
            (FHEXTRA_HASH as u8, vec![0], true),
            (FHEXTRA_REDIR as u8, vec![], false),
            (FHEXTRA_REDIR as u8, vec![1], false),
            (FHEXTRA_REDIR as u8, vec![1, 0], false),
            (FHEXTRA_REDIR as u8, vec![1, 0, 1], false),
            (FHEXTRA_REDIR as u8, vec![1, 0, 1, b'y'], true),
        ]);
        for (kind, record, valid) in records {
            let mut extra = vec![(record.len() + 1) as u8, kind];
            extra.extend_from_slice(&record);
            let mut file_body = vec![
                HEAD_FILE as u8,
                HFL_EXTRA as u8,
                extra.len() as u8,
                0,
                0,
                0,
                0,
                0,
                1,
                b'x',
            ];
            file_body.extend_from_slice(&extra);
            let mut bytes = RAR50_SIGNATURE.to_vec();
            bytes.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, 0]));
            let offset = bytes.len();
            bytes.extend_from_slice(&image(&file_body));
            for result in [
                Archive::parse(&bytes),
                Archive::parse_file_backed(
                    &mut std::io::Cursor::new(&bytes),
                    bytes.len(),
                    0,
                    ArchiveSource::Memory(Arc::from(bytes.clone())),
                    crate::ArchiveReadOptions::new(),
                ),
            ] {
                if valid {
                    assert_eq!(result.unwrap().files().count(), 1);
                } else {
                    let error = result.unwrap_err();
                    assert!(
                        matches!(error, Error::AtArchiveOffset { offset: actual, .. } if actual == offset)
                    );
                    assert!(matches!(
                        error.root_cause(),
                        Error::TooShort | Error::InvalidHeader(_)
                    ));
                }
            }
        }
    }

    #[test]
    fn main_volume_and_first_crypt_fields_reject_truncation() {
        fn image(body: &[u8]) -> Vec<u8> {
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            header
        }
        for body in [
            &[HEAD_MAIN as u8, 0, MHFL_VOLUME_NUMBER as u8][..],
            &[HEAD_CRYPT as u8, 0][..],
            &[HEAD_CRYPT as u8, 0, 0][..],
        ] {
            let mut bytes = RAR50_SIGNATURE.to_vec();
            bytes.extend_from_slice(&image(body));
            for result in [
                Archive::parse(&bytes),
                Archive::parse_file_backed(
                    &mut std::io::Cursor::new(&bytes),
                    bytes.len(),
                    0,
                    ArchiveSource::Memory(Arc::from(bytes.clone())),
                    crate::ArchiveReadOptions::new(),
                ),
            ] {
                let error = result.unwrap_err();
                let expected = if body[0] == HEAD_CRYPT as u8 && !cfg!(feature = "encryption") {
                    Error::FeatureDisabled {
                        feature: "encryption",
                    }
                } else {
                    Error::TooShort
                };
                assert_eq!(error.root_cause(), &expected);
            }
        }
        let mut bytes = RAR50_SIGNATURE.to_vec();
        bytes.extend_from_slice(&image(&[HEAD_MAIN as u8, 0, MHFL_VOLUME_NUMBER as u8, 3]));
        let archive = Archive::parse(&bytes).unwrap();
        assert_eq!(archive.main.volume_number, Some(3));
    }

    #[test]
    fn seekable_parser_preserves_input_faults_and_cancellation() {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FaultReader {
            input: Cursor<Vec<u8>>,
            operations: Arc<AtomicUsize>,
            stop_at: usize,
            cancellation: Option<crate::ReadCancellation>,
        }
        impl FaultReader {
            fn check(&self) -> std::io::Result<()> {
                let operation = self.operations.fetch_add(1, Ordering::Relaxed);
                if operation != self.stop_at {
                    return Ok(());
                }
                if let Some(token) = &self.cancellation {
                    token.cancel();
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "RAR5 input fault",
                    ))
                }
            }
        }
        impl Read for FaultReader {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                self.check()?;
                self.input.read(output)
            }
        }
        impl Seek for FaultReader {
            fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
                self.check()?;
                self.input.seek(from)
            }
        }
        let source = build_archive_with_optional_comment(Some(b"comment"));
        let bytes = source.read_range(0..source.source_len().unwrap()).unwrap();
        let operations = Arc::new(AtomicUsize::new(0));
        let parse = |stop_at, cancellation: Option<&crate::ReadCancellation>| {
            operations.store(0, Ordering::Relaxed);
            Archive::parse_file_backed(
                &mut FaultReader {
                    input: Cursor::new(bytes.clone()),
                    operations: operations.clone(),
                    stop_at,
                    cancellation: cancellation.cloned(),
                },
                bytes.len(),
                0,
                ArchiveSource::Memory(Arc::from(bytes.clone())),
                cancellation.map_or_else(crate::ArchiveReadOptions::new, |token| {
                    crate::ArchiveReadOptions::new().with_cancellation(token)
                }),
            )
        };
        assert_eq!(parse(usize::MAX, None).unwrap().blocks, source.blocks);
        let count = operations.load(Ordering::Relaxed);
        // A seek and a read for the signature, and the same for the window
        // of read-ahead every header of this small archive falls in.
        assert!(count >= 4);
        let pre_cancelled = crate::ReadCancellation::new();
        pre_cancelled.cancel();
        assert!(matches!(
            parse(usize::MAX, Some(&pre_cancelled))
                .unwrap_err()
                .root_cause(),
            Error::Cancelled
        ));
        assert_eq!(operations.load(Ordering::Relaxed), 0);
        for operation in 0..count {
            let error = parse(operation, None).unwrap_err();
            assert!(matches!(error.root_cause(), Error::Io(source)
                if source.kind == std::io::ErrorKind::PermissionDenied && source.message == "RAR5 input fault"));
            assert_eq!(operations.load(Ordering::Relaxed), operation + 1);
            let cancelled = crate::ReadCancellation::new();
            let error = parse(operation, Some(&cancelled)).unwrap_err();
            assert!(
                matches!(error.root_cause(), Error::Cancelled),
                "operation {operation}: {error:?}"
            );
            assert!(cancelled.is_cancelled());
        }

        #[cfg(feature = "encryption")]
        {
            let keys = Rar50Keys::derive(b"pw", [0; 16], 0).unwrap();
            let mut encoded = vec![3, HEAD_MAIN as u8, 0, 0];
            let mut first_plain = crc32(&encoded).to_le_bytes().to_vec();
            first_plain.append(&mut encoded);
            first_plain.resize(16, 0);
            Rar50Cipher::new(keys.key, [0; 16])
                .encrypt_in_place(&mut first_plain)
                .unwrap();
            let mut encrypted = vec![0; 16];
            encrypted.extend_from_slice(&first_plain);
            let parse_encrypted = |stop_at, cancellation: Option<&crate::ReadCancellation>| {
                operations.store(0, Ordering::Relaxed);
                read_block_header_at(
                    &mut FaultReader {
                        input: Cursor::new(encrypted.clone()),
                        operations: operations.clone(),
                        stop_at,
                        cancellation: cancellation.cloned(),
                    },
                    encrypted.len(),
                    Some(&keys),
                    &mut crate::parse_budget::ParseBudget::new(
                        cancellation.map_or_else(crate::ArchiveReadOptions::new, |token| {
                            crate::ArchiveReadOptions::new().with_cancellation(token)
                        }),
                    ),
                )
            };
            assert_eq!(
                parse_encrypted(usize::MAX, None).unwrap().block.header_type,
                HEAD_MAIN
            );
            let count = operations.load(Ordering::Relaxed);
            assert!(count > 1);
            for operation in 0..count {
                let error = parse_encrypted(operation, None)
                    .err()
                    .expect("input fault refused");
                assert!(matches!(error.root_cause(), Error::Io(source)
                if source.kind == std::io::ErrorKind::PermissionDenied && source.message == "RAR5 input fault"));
                assert_eq!(operations.load(Ordering::Relaxed), operation + 1);
                let cancelled = crate::ReadCancellation::new();
                let error = parse_encrypted(operation, Some(&cancelled))
                    .err()
                    .expect("cancellation observed");
                assert!(
                    matches!(error.root_cause(), Error::Cancelled),
                    "encrypted operation {operation}: {error:?}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encryption_key_failures_retain_specific_diagnostics() {
        let mut encoded = vec![HEAD_CRYPT as u8, 0, 0, 0, 25];
        encoded.extend_from_slice(&[0; 16]);
        let mut image = vec![encoded.len() as u8];
        image.extend_from_slice(&encoded);
        let mut bytes = RAR50_SIGNATURE.to_vec();
        bytes.extend_from_slice(&crc32(&image).to_le_bytes());
        bytes.extend_from_slice(&image);
        let options = crate::ArchiveReadOptions::with_password(b"pw");
        for result in [
            Archive::parse_with_options(&bytes, options),
            Archive::parse_file_backed(
                &mut std::io::Cursor::new(&bytes),
                bytes.len(),
                0,
                ArchiveSource::Memory(Arc::from(bytes.clone())),
                options,
            ),
        ] {
            assert!(matches!(
                result.unwrap_err().root_cause(),
                Error::UnsupportedFeature {
                    feature: "KDF count",
                    ..
                }
            ));
        }

        let archive = build_archive_with_optional_comment(None);
        let mut file = archive.files().next().unwrap().clone();
        file.encrypted = true;
        file.encryption = None;
        assert!(matches!(
            attach_file_crypto(&mut file, Some(b"pw"), &KeyCache::default()),
            Err(Error::InvalidHeader(
                "RAR 5 encrypted file is missing encryption record"
            ))
        ));
        file.encryption = Some(FileEncryption {
            version: 0,
            flags: 1,
            kdf_count: 25,
            salt: [0; 16],
            iv: [0; 16],
            check_value: Some([0; 12]),
        });
        assert!(matches!(
            attach_file_crypto(&mut file, Some(b"pw"), &KeyCache::default()),
            Err(Error::UnsupportedFeature {
                feature: "KDF count",
                ..
            })
        ));
        file.encryption.as_mut().unwrap().kdf_count = 0;
        // WinRAR 5.21 and earlier wrote an all-zero password check, which
        // deliberately defers verification to the data checksum.
        attach_file_crypto(&mut file, Some(b"pw"), &KeyCache::default()).unwrap();
        assert!(!file.wrong_password);
        let mut bad_check = file.clone();
        bad_check.crypto = None;
        let other = Rar50Keys::derive(b"other", [0; 16], 0).unwrap();
        bad_check.encryption.as_mut().unwrap().check_value = Some(other.password_check_record());
        attach_file_crypto(&mut bad_check, Some(b"pw"), &KeyCache::default()).unwrap();
        assert!(bad_check.crypto.is_none() && bad_check.wrong_password);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn unknown_archive_encryption_flags_disable_rewrite_preservation() {
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
            .store(true)
            .password(Some(b"pw".to_vec()))
            .header_encryption(true);
        builder
            .add_bytes(b"x".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let parsed = parse_block_header_bytes(
            &bytes,
            RAR50_SIGNATURE.len(),
            0,
            None,
            &mut crate::parse_budget::ParseBudget::new(crate::ArchiveReadOptions::new()),
        )
        .unwrap();
        assert_eq!(parsed.block.header_type, HEAD_CRYPT);
        let options = crate::ArchiveReadOptions::with_password(b"pw");
        assert!(
            Archive::parse_with_options(&bytes, options)
                .unwrap()
                .main
                .rewrite_metadata_complete
        );

        let flags_at = RAR50_SIGNATURE.len() + parsed.type_specific_range.start + 1;
        bytes[flags_at] |= 2; // Retain the check-value bit and add a future flag.
        let crc_at = RAR50_SIGNATURE.len();
        let end = crc_at + parsed.header.len();
        let crc = crc32(&bytes[crc_at + 4..end]);
        bytes[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
        let archive = Archive::parse_with_options(&bytes, options).unwrap();
        assert!(!archive.main.rewrite_metadata_complete);
        assert_eq!(archive.files().next().unwrap().name, b"x");
    }

    #[test]
    fn unknown_header_remains_readable_and_budget_error_keeps_one_offset() {
        let header = |body: &[u8]| {
            let mut encoded = vec![body.len() as u8];
            encoded.extend_from_slice(body);
            let mut header = crc32(&encoded).to_le_bytes().to_vec();
            header.extend_from_slice(&encoded);
            header
        };
        let mut bytes = RAR50_SIGNATURE.to_vec();
        bytes.extend_from_slice(&header(&[HEAD_MAIN as u8, 0, 0]));
        bytes.extend_from_slice(&header(&[127, 0]));
        bytes.extend_from_slice(&header(&[HEAD_END as u8, 0, 0]));

        let archive = Archive::parse(&bytes).unwrap();
        assert!(matches!(
            archive.blocks.as_slice(),
            [Block::Unknown(_), Block::End(_)]
        ));

        let error = Archive::parse_with_options(
            &bytes,
            crate::ArchiveReadOptions::new().with_max_header_bytes(0),
        )
        .unwrap_err();
        let Error::AtArchiveOffset { offset, source } = error else {
            panic!("header refusal needs its physical offset");
        };
        assert_eq!(offset, RAR50_SIGNATURE.len());
        assert!(matches!(
            *source,
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::HeaderBytes,
                ..
            })
        ));
    }

    #[test]
    fn header_reader_u32_obeys_type_specific_boundary() {
        // Extra-area bytes remain physically available in the header image,
        // but must not satisfy a field in the type-specific part.
        let input = [99, 99, 1, 2, 3, 4, 77];
        for available in 0..=4 {
            let mut reader = HeaderReader::new(&input, 2..2 + available);
            let result = reader.read_u32();
            if available < 4 {
                assert!(
                    matches!(result, Err(Error::TooShort)),
                    "available {available}"
                );
                assert_eq!(reader.pos, 2);
            } else {
                assert_eq!(result.unwrap(), 0x0403_0201);
                assert_eq!(reader.pos, 6);
            }
        }
    }

    #[test]
    fn main_extra_records_keep_future_and_duplicate_layouts_readable() {
        let control = crate::read_control::ReadControl::default();
        // Locator zero offsets are retained as wire values; they do not
        // indicate an actual service block at the main header's location.
        for (data, quick_open, recovery, complete) in [
            (vec![0], None, None, true),
            (vec![1, 0], Some(0), None, true),
            (vec![1, 127], Some(127), None, true),
            // A writer reserves the offset's width before it is known.
            (vec![1, 0x85, 0x80, 0], Some(5), None, true),
            (vec![2, 0x80, 1], None, Some(128), true),
            (vec![3, 12, 34], Some(12), Some(34), true),
            (vec![4], None, None, false),
            (vec![4, 99], None, None, false),
            (vec![0, 99], None, None, false),
        ] {
            let extra = [vec![(1 + data.len()) as u8, MHEXTRA_LOCATOR as u8], data].concat();
            let (records, is_complete) =
                parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
            assert_eq!(is_complete, complete);
            assert!(
                matches!(records.as_slice(), [MainExtraRecord::Locator(record)]
                if record.quick_open_offset == quick_open && record.recovery_record_offset == recovery)
            );
        }
        for extra in [
            vec![2, MHEXTRA_LOCATOR as u8, 0, 2, MHEXTRA_LOCATOR as u8, 0],
            vec![
                2,
                MHEXTRA_ARCHIVE_METADATA as u8,
                0,
                2,
                MHEXTRA_ARCHIVE_METADATA as u8,
                0,
            ],
        ] {
            let (records, complete) =
                parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
            assert_eq!(records.len(), 2);
            assert!(
                !complete,
                "duplicate records must not be silently rewritten"
            );
        }
        for (extra, count) in [
            (vec![1, 64], 0),
            (vec![2, MHEXTRA_ARCHIVE_METADATA as u8, 16], 1),
            (vec![1, 64, 2, MHEXTRA_ARCHIVE_METADATA as u8, 16], 1),
        ] {
            let (records, complete) =
                parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
            assert!(!complete);
            assert_eq!(records.len(), count);
            if count != 0 {
                assert!(
                    matches!(records.as_slice(), [MainExtraRecord::ArchiveMetadata(record)]
                    if record.flags == 16 && record.name.is_none() && record.creation_time.is_none())
                );
            }
        }
        let extra = [2, MHEXTRA_LOCATOR as u8, 0, 0x80];
        let (records, complete) = parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
        assert_eq!(records.len(), 1);
        assert!(
            !complete,
            "a malformed tail must not erase preceding records"
        );
    }

    #[test]
    fn main_extra_records_reject_truncated_known_fields_and_metadata_trailing_bytes() {
        let control = crate::read_control::ReadControl::default();
        let truncated = [
            vec![1, MHEXTRA_LOCATOR as u8],             // Missing locator flags.
            vec![2, MHEXTRA_LOCATOR as u8, 1],          // Missing quick-open offset.
            vec![2, MHEXTRA_LOCATOR as u8, 2],          // Missing recovery offset.
            vec![1, MHEXTRA_ARCHIVE_METADATA as u8],    // Missing metadata flags.
            vec![2, MHEXTRA_ARCHIVE_METADATA as u8, 1], // Missing name length.
            vec![4, MHEXTRA_ARCHIVE_METADATA as u8, 1, 2, b'a'], // Short name.
            vec![5, MHEXTRA_ARCHIVE_METADATA as u8, 6, 1, 2, 3], // Short Unix seconds.
            vec![9, MHEXTRA_ARCHIVE_METADATA as u8, 2, 1, 2, 3, 4, 5, 6, 7], // Short FILETIME.
            vec![9, MHEXTRA_ARCHIVE_METADATA as u8, 14, 1, 2, 3, 4, 5, 6, 7], // Short Unix nanoseconds.
        ];
        for extra in truncated {
            // Bytes following the extra area must never satisfy a field read.
            let input = [extra.clone(), vec![0; 16]].concat();
            assert!(
                matches!(
                    parse_main_extra_area(&input, 0..extra.len(), &control),
                    Err(Error::TooShort)
                ),
                "extra {extra:?}"
            );
        }
        let trailing = [3, MHEXTRA_ARCHIVE_METADATA as u8, 0, 99];
        assert!(matches!(
            parse_main_extra_area(&trailing, 0..trailing.len(), &control),
            Err(Error::InvalidHeader(
                "RAR 5 archive metadata record has trailing bytes"
            ))
        ));
        let huge_name = [
            12,
            MHEXTRA_ARCHIVE_METADATA as u8,
            1,
            0xff,
            0xff,
            0xff,
            0xff,
            0xff,
            0xff,
            0xff,
            0xff,
            0xff,
            1,
        ];
        let expected = if usize::BITS < 64 {
            "RAR 5 archive metadata name length overflows usize"
        } else {
            "RAR 5 field size overflows usize"
        };
        assert!(
            matches!(parse_main_extra_area(&huge_name, 0..huge_name.len(), &control),
            Err(Error::InvalidHeader(message)) if message == expected)
        );
    }

    #[test]
    fn main_extra_records_preserve_reserved_name_buffers_and_following_times() {
        let control = crate::read_control::ReadControl::default();
        let time = 0x01d9_0000_0000_0000u64;
        // RARLAB documents padding after renamed archives and a leading zero
        // when the final name did not fit the buffer reserved during archiving.
        for name in [
            b"original.rar".as_slice(),
            b"short.rar\0\0\0",
            b"\0old-name.rar",
            b"",
        ] {
            let mut extra = vec![
                (3 + name.len() + 8) as u8,
                MHEXTRA_ARCHIVE_METADATA as u8,
                3,
                name.len() as u8,
            ];
            extra.extend_from_slice(name);
            extra.extend_from_slice(&time.to_le_bytes());
            let (records, complete) =
                parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
            assert!(complete);
            assert!(
                matches!(records.as_slice(), [MainExtraRecord::ArchiveMetadata(record)]
                if record.name.as_deref() == Some(name) && record.creation_time == Some(time))
            );
        }
    }

    #[test]
    fn archive_metadata_time_flags_follow_rar5_wire_widths() {
        let control = crate::read_control::ReadControl::default();
        // RARLAB technote: 0x04 selects Unix time, and 0x08 widens Unix
        // seconds to nanoseconds. Without 0x04, time is a FILETIME u64.
        for (flags, time, expected, complete) in [
            (
                0x02,
                0x01d9_0000_0000_0000u64.to_le_bytes().to_vec(),
                0x01d9_0000_0000_0000,
                true,
            ),
            (
                0x06,
                1_700_000_000u32.to_le_bytes().to_vec(),
                1_700_000_000,
                true,
            ),
            (
                0x0e,
                1_700_000_000_123_456_789u64.to_le_bytes().to_vec(),
                1_700_000_000_123_456_789,
                true,
            ),
            (
                0x0a,
                1_700_000_000_123_456_789u64.to_le_bytes().to_vec(),
                1_700_000_000_123_456_789,
                false,
            ),
        ] {
            let mut extra = vec![
                (2 + time.len()) as u8,
                MHEXTRA_ARCHIVE_METADATA as u8,
                flags,
            ];
            extra.extend_from_slice(&time);
            let (records, is_complete) =
                parse_main_extra_area(&extra, 0..extra.len(), &control).unwrap();
            assert_eq!(is_complete, complete, "flags {flags:#x}");
            assert!(
                matches!(records.as_slice(), [MainExtraRecord::ArchiveMetadata(record)]
                if record.flags == u64::from(flags) && record.creation_time == Some(expected))
            );
        }
    }

    #[test]
    fn malformed_extra_tail_keeps_preceding_record_and_marks_area_incomplete() {
        let valid = [1, 2]; // Record type 2 with no data.
        let overflowing_size = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let tails: [&[u8]; 5] = [&[0x80], &overflowing_size, &[1, 0x80], &[0], &[9, 2]];
        let control = crate::read_control::ReadControl::default();

        for tail in tails {
            let input = [valid.as_slice(), tail].concat();
            let mut records = Vec::new();
            let complete = super::parse_extra_records(
                &input,
                0..input.len(),
                false,
                &control,
                |record_type, data| {
                    records.push((record_type, input[data].to_vec()));
                    Ok(())
                },
            )
            .unwrap();
            assert!(!complete, "tail {tail:?} must be incomplete");
            assert_eq!(records, [(2, Vec::new())]);
        }
    }

    #[test]
    fn cancellation_interrupts_metadata_record_iteration() {
        let input = [2, 127, 0].repeat(10000);
        let token = crate::ReadCancellation::new();
        let control = crate::read_control::ReadControl::new(Some(&token));
        control.cancel_after_checks(1);
        let mut handled = 0;
        let err = super::parse_extra_records(&input, 0..input.len(), false, &control, |_, _| {
            handled += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::Cancelled);
        assert!(handled > 0 && handled < 10000);
    }
    #[test]
    fn file_extra_cancellation_propagates_from_the_metadata_phase() {
        let archive = build_archive_with_optional_comment(None);
        let file = archive.files().next().unwrap();
        let bytes = archive
            .read_range(file.block.offset..file.block.data_range.end)
            .unwrap();
        let mut parsed = parse_first_header(&bytes, None).unwrap();
        assert!(!parsed.extra_range.is_empty());
        let token = crate::ReadCancellation::new();
        parsed.control = crate::read_control::ReadControl::new(Some(&token));
        token.cancel();
        assert_eq!(
            parse_file_header_bytes(&parsed).unwrap_err().kind(),
            crate::ErrorKind::Cancelled
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_header_extent_rejects_short_prefix_and_declared_ciphertext() {
        let keys = crate::crypto::rar50::Rar50Keys::derive(b"secret", [0; 16], 0).unwrap();
        let mut plain = vec![0; 16];
        plain[4] = 60;
        crate::crypto::rar50::Rar50Cipher::new(keys.key, [0; 16])
            .encrypt_in_place(&mut plain)
            .unwrap();
        let mut bytes = vec![0; 16];
        bytes.extend_from_slice(&plain);
        for len in [31, 32] {
            let input = &bytes[..len];
            let result = parse_first_header(input, Some(&keys))
                .map(|_| ())
                .unwrap_err();
            assert!(matches!(result, crate::Error::TooShort));
        }
    }

    #[test]
    fn header_budget_refuses_full_reads_after_plain_and_encrypted_prefixes() {
        use crate::parse_budget::{ParseBudget, PrefixReader};
        let mut plain = [0u8; 16];
        plain[4] = 60; // 65 plaintext header bytes, larger than the prefix.
        let mut reader = PrefixReader::new(plain[..14].to_vec());
        let options = crate::ArchiveReadOptions::new().with_max_header_bytes(64);
        let e = read_block_header_at(&mut reader, 128, None, &mut ParseBudget::new(options))
            .map(|_| ())
            .expect_err("header budget must refuse");
        assert!(matches!(
            e.root_cause(),
            crate::Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::HeaderBytes,
                required: 65,
                ..
            })
        ));
        assert_eq!(reader.reads, [14]);

        #[cfg(feature = "encryption")]
        {
            let keys = crate::crypto::rar50::Rar50Keys::derive(b"secret", [0; 16], 0).unwrap();
            crate::crypto::rar50::Rar50Cipher::new(keys.key, [0; 16])
                .encrypt_in_place(&mut plain)
                .unwrap();
            let mut prefix = vec![0; 16];
            prefix.extend_from_slice(&plain);
            let mut reader = PrefixReader::new(prefix);
            let e = read_block_header_at(
                &mut reader,
                128,
                Some(&keys),
                &mut ParseBudget::new(options),
            )
            .map(|_| ())
            .expect_err("header budget must refuse");
            assert!(matches!(
                e.root_cause(),
                crate::Error::LimitExceeded(crate::LimitDetail {
                    kind: crate::LimitKind::HeaderBytes,
                    required: 65,
                    ..
                })
            ));
            assert_eq!(reader.reads, [32]);
        }
    }
    use super::*;

    #[test]
    fn read_vint_at_honors_logical_end_before_decoding() {
        assert_eq!(read_vint_at(&[0x01], 0, 0), Err(Error::TooShort));
        assert_eq!(read_vint_at(&[0x81, 0x01], 0, 1), Err(Error::TooShort));
        assert_eq!(read_vint_at(&[0x81, 0x01], 0, 2).unwrap(), (129, 2));
        assert_eq!(
            read_vint_at(&[], usize::MAX, usize::MAX),
            Err(Error::TooShort)
        );
    }

    #[test]
    fn read_vint_at_rejects_overflow_and_overlong_continuations() {
        let max = [0xff; 9].into_iter().chain([0x01]).collect::<Vec<_>>();
        assert_eq!(read_vint_at(&max, 0, max.len()).unwrap(), (u64::MAX, 10));

        let overflow = [0xff; 9].into_iter().chain([0x02]).collect::<Vec<_>>();
        assert_eq!(
            read_vint_at(&overflow, 0, overflow.len()),
            Err(Error::InvalidHeader("RAR 5 vint overflows u64"))
        );

        let overlong = [0x80; 10];
        assert_eq!(
            read_vint_at(&overlong, 0, overlong.len()),
            Err(Error::InvalidHeader("RAR 5 vint is too long"))
        );
    }

    #[test]
    fn read_vint_at_accepts_a_value_padded_wider_than_it_needs() {
        // A writer can reserve a size field before it knows the size.
        assert_eq!(
            read_vint_at(&[0x85, 0x80, 0x80, 0x00], 0, 4).unwrap(),
            (5, 4)
        );
        assert_eq!(read_vint_at(&[0x80, 0x00], 0, 2).unwrap(), (0, 2));
        let padded = [0x80 | 0x7f, 0x80 | 0x01, 0x80, 0x80, 0x80, 0x00];
        assert_eq!(read_vint_at(&padded, 0, padded.len()).unwrap(), (255, 6));
    }

    #[test]
    fn parses_file_redirection_extra_record() {
        let input = [1, 1, 6, b't', b'a', b'r', b'g', b'e', b't'];
        let record = parse_file_redirection_record(&input, 0..input.len()).unwrap();

        assert_eq!(record.redirection_type, 1);
        assert_eq!(record.flags, 1);
        assert_eq!(record.target_name, b"target");
    }

    #[test]
    fn redirection_target_length_cannot_overflow_its_record() {
        let input = [
            1, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1,
        ];
        let expected = if usize::BITS == 64 {
            "RAR 5 file redirection target length overflows"
        } else {
            "RAR 5 file redirection target length overflows host address size"
        };
        assert!(
            matches!(parse_file_redirection_record(&input, 0..input.len()),
            Err(Error::InvalidHeader(message)) if message == expected)
        );
    }

    #[test]
    fn oversized_extra_record_length_keeps_preceding_metadata() {
        let mut extra = vec![2, MHEXTRA_LOCATOR as u8, 0];
        // A valid vint can declare more bytes than a 32-bit process can
        // address; on 64-bit the physical record still cannot contain them.
        extra.extend_from_slice(&[0xff; 9]);
        extra.push(1);
        let (records, complete) = parse_main_extra_area(
            &extra,
            0..extra.len(),
            &crate::read_control::ReadControl::default(),
        )
        .unwrap();
        assert!(!complete);
        assert!(matches!(records.as_slice(), [MainExtraRecord::Locator(_)]));
    }

    #[test]
    fn rejects_file_redirection_record_with_trailing_bytes() {
        let input = [1, 0, 3, b'f', b'o', b'o', 0];

        assert!(matches!(
            parse_file_redirection_record(&input, 0..input.len()),
            Err(Error::InvalidHeader(
                "RAR 5 file redirection record has trailing bytes"
            ))
        ));
    }

    #[test]
    fn htime_precision_respects_record_bounds_and_time_layout() {
        let mut unix = vec![0x1f]; // mtime, ctime, atime, then their fractions
        for value in [123u32, 456, 789, 987_654_321, 111, 222] {
            unix.extend_from_slice(&value.to_le_bytes());
        }
        let (seconds, detail) = parse_htime_mtime(&unix, 0..unix.len()).unwrap();
        assert_eq!(seconds, 123);
        assert_eq!(detail.unwrap().nanoseconds, 987_654_321);
        assert_eq!(parse_htime_mtime(&unix, 0..2), None);
        assert_eq!(parse_htime_mtime(&unix, 0..14), Some((123, None)));
        unix[13..17].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        assert_eq!(parse_htime_mtime(&unix, 0..unix.len()), Some((123, None)));

        let mut filetime = vec![2];
        let ticks = (11_644_473_600u64 + 123) * 10_000_000 + 7_040_883;
        filetime.extend_from_slice(&ticks.to_le_bytes());
        let (seconds, detail) = parse_htime_mtime(&filetime, 0..filetime.len()).unwrap();
        assert_eq!(seconds, 123);
        assert_eq!(detail.unwrap().nanoseconds, 704_088_300);
        assert_eq!(parse_htime_mtime(&filetime, 0..8), None);
    }

    #[test]
    fn file_header_name_bytes_preserve_non_utf8_names() {
        let file = FileHeader {
            wrong_password: false,
            cut_short: false,
            history_lost: false,
            version: None,
            block: BlockHeader {
                header_crc: 0,
                header_size: 0,
                header_type: HEAD_FILE,
                flags: 0,
                extra_area_size: None,
                data_size: Some(0),
                offset: 0,
                header_range: 0..0,
                data_range: 0..0,
            },
            file_flags: 0,
            rewrite_metadata_complete: true,
            unpacked_size: 0,
            attributes: 0,
            mtime: None,
            htime_mtime: None,
            htime_mtime_refinement: None,
            file_times: None,
            data_crc32: None,
            compression_info: 0,
            host_os: 0,
            name: vec![0xff, b'.', b'b', b'i', b'n'],
            hash: None,
            redirection: None,
            service_data: None,
            encrypted: false,
            encryption: None,
            crypto: None,
        };

        assert_eq!(file.name_bytes(), [0xff, b'.', b'b', b'i', b'n']);
        assert_eq!(file.name_lossy(), "\u{fffd}.bin");
    }

    /// Builds a member from bytes the test already holds.
    fn rar50_entry(name: &[u8], data: &[u8]) -> crate::rar50::ArchiveEntry {
        crate::rar50::ArchiveEntry::new(
            name.to_vec(),
            crate::EntrySource::from_bytes(std::sync::Arc::<[u8]>::from(data.to_vec())),
        )
    }

    fn build_archive_with_optional_comment(comment: Option<&[u8]>) -> Archive {
        use crate::FeatureSet;
        // The hash record gives the file header an extra area to parse.
        let features = FeatureSet {
            blake2sp: true,
            ..FeatureSet::store_only()
        };
        let entries = [rar50_entry(b"payload.txt", b"payload bytes")
            .with_attributes(0x20)
            .with_host_os(3)];
        let bytes = crate::rar50::Rar50Writer::new(
            crate::rar50::WriterOptions::new(crate::version::ArchiveVersion::Rar50, features)
                .with_compression_level(0),
        )
        .entries(entries.to_vec())
        .archive_comment(comment)
        .finish()
        .unwrap();
        Archive::parse(&bytes).unwrap()
    }

    #[test]
    fn parser_metadata_failures_retain_physical_header_offsets() {
        fn image(body: &[u8]) -> Vec<u8> {
            assert!(body.len() < 128);
            let mut bytes = vec![body.len() as u8];
            bytes.extend_from_slice(body);
            let mut result = crc32(&bytes).to_le_bytes().to_vec();
            result.extend_from_slice(&bytes);
            result
        }
        let main = image(&[HEAD_MAIN as u8, 0, 0]);
        let mut cases = vec![(
            image(&[HEAD_MAIN as u8, 0]),
            true,
            crate::ErrorKind::InvalidArchive,
        )];
        for kind in [HEAD_FILE, HEAD_SERVICE] {
            cases.push((
                image(&[kind as u8, 0]),
                false,
                crate::ErrorKind::InvalidArchive,
            ));
            // Structurally complete encryption record, unsupported version.
            let mut record = vec![FHEXTRA_CRYPT as u8, 1, 0, 0];
            record.extend_from_slice(&[0; 32]);
            let mut body = vec![
                kind as u8,
                HFL_EXTRA as u8,
                (record.len() + 1) as u8,
                0,
                0,
                0,
                0,
                0,
                1,
                b'x',
                record.len() as u8,
            ];
            body.extend_from_slice(&record);
            cases.push((image(&body), false, crate::ErrorKind::UnsupportedFeature));
        }
        for (header, is_main, expected_kind) in cases {
            let mut bytes = RAR50_SIGNATURE.to_vec();
            if !is_main {
                bytes.extend_from_slice(&main);
            }
            let offset = bytes.len();
            bytes.extend_from_slice(&header);
            let options = crate::ArchiveReadOptions::with_password(b"secret");
            let memory = Archive::parse_with_options(&bytes, options);
            let seekable = Archive::parse_file_backed(
                &mut std::io::Cursor::new(&bytes),
                bytes.len(),
                0,
                ArchiveSource::Memory(std::sync::Arc::from(bytes.clone())),
                options,
            );
            if expected_kind == crate::ErrorKind::UnsupportedFeature
                && !cfg!(feature = "encryption")
            {
                // Without crypto, an unknown encryption version remains readable metadata.
                for archive in [memory, seekable] {
                    let archive = archive.unwrap();
                    let file = match archive.blocks.last().unwrap() {
                        Block::File(file) | Block::Service(file) => file,
                        _ => panic!("expected encryption metadata"),
                    };
                    assert_eq!(file.encryption.as_ref().unwrap().version, 1);
                    assert!(file.crypto.is_none());
                    assert!(!file.rewrite_metadata_complete);
                    for password in [None, Some(b"secret".as_slice())] {
                        let mut output = b"untouched".to_vec();
                        assert_eq!(
                            file.write_to(&archive, password, &mut output)
                                .unwrap_err()
                                .root_cause(),
                            &Error::FeatureDisabled {
                                feature: "encryption"
                            }
                        );
                        assert_eq!(output, b"untouched");
                    }
                }
                continue;
            }
            for error in [memory, seekable] {
                let error = error.unwrap_err();
                assert_eq!(error.kind(), expected_kind, "{error}");
                assert!(
                    matches!(error, Error::AtArchiveOffset { offset: actual, .. } if actual == offset),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn memory_and_file_backed_parsers_reject_a_non_main_first_header() {
        let archive = build_archive_with_optional_comment(None);
        let mut bytes = archive
            .read_range(0..archive.source_len().unwrap())
            .unwrap();
        let start = RAR50_SIGNATURE.len();
        let (body_size, size_len) = read_vint_at(&bytes, start + 4, bytes.len()).unwrap();
        let header_end = start + 4 + size_len + body_size as usize;
        let header_type = start + 4 + size_len;
        assert_eq!(bytes[header_type], HEAD_MAIN as u8);
        bytes[header_type] = HEAD_FILE as u8;
        let crc = crc32(&bytes[start + 4..header_end]);
        bytes[start..start + 4].copy_from_slice(&crc.to_le_bytes());

        let memory = Archive::parse(&bytes).unwrap_err();
        let mut cursor = std::io::Cursor::new(&bytes);
        let file_backed = Archive::parse_file_backed(
            &mut cursor,
            bytes.len(),
            0,
            ArchiveSource::Memory(std::sync::Arc::from(bytes.clone().into_boxed_slice())),
            crate::ArchiveReadOptions::default(),
        )
        .unwrap_err();

        assert!(matches!(
            memory,
            Error::InvalidHeader("RAR 5 main header is missing")
        ));
        assert!(matches!(
            file_backed,
            Error::InvalidHeader("RAR 5 main header is missing")
        ));
    }

    #[test]
    fn memory_and_file_backed_parsers_reject_truncated_first_header() {
        let archive = build_archive_with_optional_comment(None);
        let original = archive
            .read_range(0..archive.source_len().unwrap())
            .unwrap();
        let first_header = RAR50_SIGNATURE.len();

        for len in [first_header + 4, first_header + 5] {
            let bytes = original[..len].to_vec();
            let memory = Archive::parse(&bytes).unwrap_err();
            let mut cursor = std::io::Cursor::new(&bytes);
            let file_backed = Archive::parse_file_backed(
                &mut cursor,
                bytes.len(),
                0,
                ArchiveSource::Memory(std::sync::Arc::from(bytes.clone().into_boxed_slice())),
                crate::ArchiveReadOptions::default(),
            )
            .unwrap_err();

            assert!(
                matches!(memory.root_cause(), Error::TooShort),
                "length {len}"
            );
            assert!(
                matches!(file_backed.root_cause(), Error::TooShort),
                "length {len}"
            );
        }
    }

    #[test]
    fn archive_comment_returns_none_for_archive_without_a_cmt_service() {
        let mut archive = build_archive_with_optional_comment(None);
        assert!(archive.archive_comment().unwrap().is_none());
        for block in &mut archive.blocks {
            if let Block::File(file) = block {
                let mut service = file.clone();
                service.name = b"STM".to_vec();
                *block = Block::Service(service);
            }
        }
        assert!(archive.archive_comment().unwrap().is_none());
    }

    #[test]
    fn archive_comment_decodes_the_cmt_service_payload_text() {
        let comment_text = b"archive comment from rars unit test\n";
        let archive = build_archive_with_optional_comment(Some(comment_text));
        let comment = archive.archive_comment().unwrap();
        assert_eq!(comment.as_deref(), Some(&comment_text[..]));
    }

    #[test]
    fn archive_comment_ignores_cmt_services_attached_to_files() {
        // Service blocks that follow a File block belong to that file, not the
        // archive — archive_comment should not surface them.
        use crate::FeatureSet;
        let entry = rar50_entry(b"payload.txt", b"payload bytes")
            .with_attributes(0x20)
            .with_host_os(3)
            .with_service(crate::rar50::ServiceEntry::new(
                b"CMT".to_vec(),
                b"per-file comment".to_vec(),
            ));
        let features = FeatureSet::store_only();
        let bytes = crate::rar50::Rar50Writer::new(crate::rar50::WriterOptions::new(
            crate::version::ArchiveVersion::Rar50,
            features,
        ))
        .entry(entry)
        .finish()
        .unwrap();
        let archive = Archive::parse(&bytes).unwrap();

        assert!(archive.archive_comment().unwrap().is_none());
    }
}

#[cfg(all(test, feature = "write"))]
#[test]
fn redirection_preservation_refuses_inconsistent_header_metadata() {
    let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50).store(true);
    builder
        .add_bytes(b"link".to_vec(), Vec::new(), None, None)
        .unwrap();
    let archive = crate::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
    let original = archive.members().next().unwrap();
    for (kind, flags, host, attr, directory, supported) in [
        (2, 0, 0, 0x400, false, true),
        (2, 0, 1, 0x400, false, false),
        (2, 0, 0, 0, false, false),
        (2, 0, 0, 0x410, false, false),
        (2, 1, 0, 0x400, false, false),
        (3, 0, 0, 0x400, false, false),
        (3, 1, 0, 0x410, true, true),
        (4, 0, 0, 0, false, true),
        (4, 0, 0, 0, true, false),
        (5, 0, 1, 0o100600, false, true),
        (0, 0, 0, 0, false, false),
        (6, 0, 0, 0, false, false),
    ] {
        let mut member = original.clone();
        member.meta.host_os = Some(host);
        member.meta.file_attr = attr;
        member.meta.is_directory = directory;
        member.meta.is_redirection = true;
        let crate::ArchiveMemberDetail::Rar50Plus { redirection, .. } = &mut member.detail else {
            panic!("expected RAR5 member");
        };
        *redirection = Some(FileRedirection {
            redirection_type: kind,
            flags,
            target_name: b"target".to_vec(),
        });
        assert_eq!(
            member.supported_redirection().is_some(),
            supported,
            "kind={kind}, flags={flags}, host={host}, attr={attr:#x}, directory={directory}"
        );
        if !supported {
            let mut output = crate::Builder::new(crate::ArchiveVersion::Rar50);
            assert_eq!(
                output.add_archive_redirection(&member),
                Err(Error::InvalidArgument("unsupported redirection metadata"))
            );
            assert!(output.is_empty());
        }
    }
}

#[cfg(all(test, feature = "recovery"))]
mod end_header_tests {
    use super::*;

    #[test]
    fn recovery_end_header_requires_keys_for_encrypted_archive() {
        let bytes = include_bytes!("../tests/fixtures/rar50/header_encrypted.rar");
        #[cfg(feature = "encryption")]
        {
            assert!(matches!(
                recovery_end_header(bytes, &[], crate::ArchiveReadOptions::new()),
                Err(Error::NeedPassword)
            ));
            assert!(matches!(
                recovery_end_header(
                    bytes,
                    &[],
                    crate::ArchiveReadOptions::with_password(b"wrong")
                ),
                Err(Error::WrongPasswordOrCorruptData)
            ));
            let password = crate::ArchiveReadOptions::with_password(b"password");
            let end = recovery_end_header(bytes, &[], password).unwrap().unwrap();
            assert_eq!(end.len(), ENCRYPTED_END_LEN);
        }
        #[cfg(not(feature = "encryption"))]
        for options in [
            crate::ArchiveReadOptions::new(),
            crate::ArchiveReadOptions::with_password(b"wrong"),
            crate::ArchiveReadOptions::with_password(b"password"),
        ] {
            let error = recovery_end_header(bytes, &[], options).unwrap_err();
            assert!(
                matches!(
                    error.root_cause(),
                    Error::FeatureDisabled {
                        feature: "encryption"
                    }
                ),
                "{error:?}"
            );
        }
    }
}

#[cfg(all(test, feature = "encryption", feature = "write"))]
mod open_key_tests {
    use super::*;

    #[test]
    fn a_wrong_key_giving_a_header_longer_than_was_read_is_a_wrong_password() {
        let record = ArchiveEncryptionRecord {
            kdf_count: 0,
            salt: [7; 16],
            check_value: None,
        };
        let encryption = HeaderEncryption {
            record,
            main_offset: 0,
        };
        let mut main = [0; 16];
        main[4..8].copy_from_slice(&[3, 1, 0, 0]);
        let crc = crate::crc32::crc32(&main[4..8]);
        main[..4].copy_from_slice(&crc.to_le_bytes());
        let keys = Rar50Keys::derive(b"right", [7; 16], 0).unwrap();
        Rar50Cipher::new(keys.key, [0; 16])
            .encrypt_in_place(&mut main)
            .unwrap();
        let mut input = vec![0; crate::password_check::HEADER_PREFIX_LEN];
        input[16..32].copy_from_slice(&main);

        let matches = |password: &[u8]| {
            let options = crate::ArchiveReadOptions::new().with_max_header_bytes(100);
            let cache = KeyCache::default();
            header_password_matches(&input, 0, &encryption, password, &cache, options)
        };
        assert_eq!(matches(b"right"), Ok(true));
        for wrong in 0..64 {
            assert_eq!(matches(&[wrong]), Ok(false), "{wrong}");
        }
    }

    // One write per member, spliced together, so every member keeps its own salt.
    fn encrypted(password: &[u8], names: &[&str]) -> Vec<u8> {
        let single = |name: &str| {
            let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
                .store(true)
                .password(Some(password.to_vec()));
            builder
                .add_bytes(name.as_bytes().to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            builder.to_bytes().unwrap()
        };
        let span = |bytes: &[u8]| {
            let archive = Archive::parse(bytes).unwrap();
            let file = archive.files().next().unwrap();
            file.block.offset..file.block.data_range.end
        };
        let first = single(names[0]);
        let end = span(&first).end;
        let mut bytes = first[..end].to_vec();
        for name in &names[1..] {
            let part = single(name);
            bytes.extend_from_slice(&part[span(&part)]);
        }
        bytes.extend_from_slice(&first[end..]);
        bytes
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    mod pool {
        use super::*;

        fn derivations() -> usize {
            crate::crypto::rar50::DERIVATIONS.with(std::cell::Cell::get)
        }

        fn derivations_opening(bytes: &[u8]) -> usize {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap();
            let before: usize = pool.broadcast(|_| derivations()).into_iter().sum();
            let archive = pool
                .install(|| {
                    Archive::parse_with_options(
                        bytes,
                        crate::ArchiveReadOptions::with_password(b"password"),
                    )
                })
                .unwrap();
            assert!(archive.files().all(|file| file.crypto.is_some()));
            pool.broadcast(|_| derivations()).into_iter().sum::<usize>() - before
        }

        #[test]
        fn opening_derives_each_distinct_salt_once() {
            let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
            assert_eq!(derivations_opening(&encrypted(b"password", &names)), 8);

            let single = encrypted(b"password", &["a"]);
            let archive = Archive::parse(&single).unwrap();
            let file = archive.files().next().unwrap();
            let member = &single[file.block.offset..file.block.data_range.end];
            let mut shared = single[..file.block.data_range.end].to_vec();
            shared.extend_from_slice(member);
            shared.extend_from_slice(member);
            shared.extend_from_slice(&single[file.block.data_range.end..]);
            assert_eq!(derivations_opening(&shared), 1);
        }

        #[test]
        fn opening_leaves_all_but_the_first_key_to_the_pool() {
            if rayon::current_num_threads() < 2 {
                return;
            }
            // Four salts after the first fill two whole windows, so none runs alone on the caller.
            let bytes = encrypted(b"password", &["a", "b", "c", "d", "e"]);
            let on_caller = std::thread::spawn(move || {
                let before = derivations();
                Archive::parse_with_options(
                    &bytes,
                    crate::ArchiveReadOptions::with_password(b"password").with_threads(2),
                )
                .unwrap();
                derivations() - before
            })
            .join()
            .unwrap();
            assert_eq!(on_caller, 1);
        }
    }

    #[test]
    fn a_password_that_fits_some_members_opens_the_archive_and_reads_those() {
        let right_bytes = encrypted(b"password", &["a", "b"]);
        let wrong_bytes = encrypted(b"other", &["c", "d"]);
        let members = |bytes: &[u8]| {
            let archive = Archive::parse(bytes).unwrap();
            let start = archive.files().next().unwrap().block.offset;
            let end = archive.files().last().unwrap().block.data_range.end;
            start..end
        };
        let (right, wrong) = (members(&right_bytes), members(&wrong_bytes));
        for wrong_first in [false, true] {
            let mut bytes = right_bytes[..right.start].to_vec();
            if wrong_first {
                bytes.extend_from_slice(&wrong_bytes[wrong.clone()]);
            }
            bytes.extend_from_slice(&right_bytes[right.clone()]);
            if !wrong_first {
                bytes.extend_from_slice(&wrong_bytes[wrong.clone()]);
            }
            bytes.extend_from_slice(&right_bytes[right.end..]);

            let options = crate::ArchiveReadOptions::with_password(b"password");
            let archive = Archive::parse_with_options(&bytes, options).unwrap();
            // Read with the password again, and with the keys checked at opening.
            for password in [Some(&b"password"[..]), None] {
                for file in archive.files() {
                    let mut data = Vec::new();
                    let read = file.write_to(&archive, password, &mut data);
                    if file.name == b"a" || file.name == b"b" {
                        read.unwrap();
                        assert_eq!(data, b"payload");
                    } else {
                        assert_eq!(
                            read.unwrap_err().root_cause(),
                            &Error::WrongPasswordOrCorruptData
                        );
                        assert!(data.is_empty());
                    }
                }
            }
            for (password, verdict) in [
                (&b"password"[..], PasswordVerdict::Correct),
                (b"other", PasswordVerdict::Correct),
                (b"neither", PasswordVerdict::Wrong),
            ] {
                assert_eq!(archive.password_verdict(password, &options), Ok(verdict));
            }
        }
    }
}
