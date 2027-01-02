use crate::detect::{RAR13_SIGNATURE, RAR15_SIGNATURE, RAR50_SIGNATURE};
use crate::error::Error;
use crate::volume_name::{self, VolumeNaming};
use crate::{rar15_40, rar50};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

// The smallest header block of either family.
const MIN_HEADER: u64 = 7;
// Enough of a header to find its length in either family.
const HEADER_PREFIX: u64 = 18;
// Enough of an encrypted header to decrypt its first block in either family.
const ENCRYPTED_PREFIX: u64 = 32;
// How far past an unparsed header offered bytes are held, so a header split across pieces needs no re-offer.
const LOOKAHEAD: u64 = 4096;
// The most asked for at a time past zeros, where an old volume may end at any byte.
const MAX_ZEROS_NEEDED: u64 = 64 << 10;
// How often volumes placed may be left out after all, as each time moves data already placed.
const MAX_OUSTED: u32 = 8;

/// A volume of a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VolumeId(usize);

impl VolumeId {
    pub(crate) fn index(self) -> usize {
        self.0
    }

    pub(crate) fn from_index(index: usize) -> Self {
        Self(index)
    }
}

/// A member of the set: the volume its first part is in and where that part's header starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberId {
    volume: VolumeId,
    header: u64,
}

impl MemberId {
    #[cfg(test)]
    pub(crate) fn new(volume: VolumeId, header: u64) -> Self {
        Self { volume, header }
    }

    /// The volume its first part is in.
    pub fn volume(&self) -> VolumeId {
        self.volume
    }

    /// Where the header of its first part starts in that part's volume.
    pub fn header_offset(&self) -> u64 {
        self.header
    }
}

/// Where a run of volume bytes belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// Packed data of `member`, starting `offset` bytes into it: its contents, or their ciphertext.
    Member { member: MemberId, offset: u64 },
    /// Data of a service block, such as a recovery record.
    Service,
    /// Header blocks, or bytes past the end-of-archive block.
    Header,
    /// Not placeable until more headers are known.
    Unknown,
}

/// `len` volume bytes from `start` that share one [`Place`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) start: u64,
    pub(crate) len: u64,
    pub(crate) place: Place,
}

/// The checksum a member's header records for its contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberChecksum {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

/// How a member's packed data is encrypted. Its contents are the decrypted
/// data cut to its size; the cipher pads the last block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberEncryption {
    /// AES-256 CBC from `iv`, keyed from the password by `salt` and `kdf_count`.
    Rar50 {
        salt: [u8; 16],
        kdf_count: u8,
        iv: [u8; 16],
        check: Option<[u8; 12]>,
    },
    /// AES-128 CBC, whose key and IV both come from the password and `salt`.
    Rar30 { salt: Option<[u8; 8]> },
}

/// A RAR 5 checksum stored as an HMAC of the plain one, keyed from the password by these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChecksumMac {
    pub(crate) salt: [u8; 16],
    pub(crate) kdf_count: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MappedMember {
    pub id: MemberId,
    pub name: Vec<u8>,
    /// The size of its contents; 0 until a part that records it is known.
    pub size: u64,
    /// None until the header of its last part is known, or when none is recorded.
    pub checksum: Option<MemberChecksum>,
    /// Set when `checksum` is keyed, as the header of its last part records.
    pub(crate) checksum_mac: Option<ChecksumMac>,
    /// Its packed data is ciphertext, whose plaintext `parts` and placements also count in.
    pub(crate) encryption: Option<MemberEncryption>,
    pub is_directory: bool,
    /// A symbolic link, junction, hard link or file copy rather than a plain file.
    pub is_link: bool,
    /// Its name, time and attributes, as its first part's header records them.
    pub meta: crate::ExtractedEntryMeta,
    /// Its known parts, in order.
    pub parts: Vec<MemberPart>,
    /// Whether the part that ends it is known, so `parts` is all of them.
    pub ends: bool,
}

impl MappedMember {
    /// Whether its packed data, which `parts` count in, is ciphertext.
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }
}

/// The run of a member's contents one volume holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberPart {
    pub volume: VolumeId,
    /// Where the part's data starts in its volume.
    pub volume_offset: u64,
    /// Where the part starts in the member's packed data.
    pub offset: u64,
    pub len: u64,
    /// The CRC32 of this part's packed data alone, which a split member records on every part but its last.
    pub crc32: Option<u32>,
}

/// Why a set stopped being mapped.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopReason {
    /// The header at `offset` fails its checksum. Writing bytes there that
    /// pass lets the volume carry on; nothing past the header is placed until then.
    HeaderChecksum {
        volume: VolumeId,
        offset: u64,
    },
    /// The member whose header is at `offset` is compressed.
    NotStored {
        volume: VolumeId,
        offset: u64,
        name: Vec<u8>,
    },
    Solid {
        volume: VolumeId,
    },
    /// The member whose header is at `offset` is encrypted with a RAR 1.5 or 2.0
    /// cipher, which can't be decrypted from partway through.
    FileEncryption {
        volume: VolumeId,
        offset: u64,
        name: Vec<u8>,
    },
    /// The volume's headers are encrypted and the extraction has no password for them, or one
    /// their check value refuses.
    HeaderEncryption {
        volume: VolumeId,
    },
    /// No volume starts with a RAR signature: SFX volumes, or not RAR at all. One that
    /// does, or bytes written that make `volume` do so, let the set carry on.
    NoSignature {
        volume: VolumeId,
    },
    /// A RAR 1.3 or 1.4 volume.
    Rar13 {
        volume: VolumeId,
    },
    InvalidHeader {
        volume: VolumeId,
        offset: u64,
    },
    /// The volume's headers run to `headers` bytes, not the `size` it was given.
    VolumeSize {
        volume: VolumeId,
        size: u64,
        headers: u64,
    },
}

/// Why a volume is no part of the set it was given for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeftOutReason {
    /// It does not start with a RAR signature: an SFX volume, not RAR at all, or damaged there.
    NoSignature,
    /// It is of another format than most of the volumes, or an archive of its own among them.
    OtherFormat,
    /// The place its headers record is another volume's, or past the set's last. Also given for
    /// one the set was extracted without, until its headers say more.
    NoPlace,
}

/// What a volume with encrypted headers waits on, from [`VolumeMap::header_keys_needed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum HeaderKeyNeed {
    /// The key for a RAR 5 volume's headers, with the check value a password is tested against.
    #[cfg(feature = "encryption")]
    Rar50 {
        salt: [u8; 16],
        kdf_count: u8,
        check: Option<[u8; 12]>,
    },
    /// The key for RAR 2.9 to 4 headers stored with `salt`, which may differ header to header.
    #[cfg(feature = "encryption")]
    Rar30 { salt: [u8; 8] },
}

#[cfg(feature = "encryption")]
impl HeaderKeyNeed {
    /// The key `password` gives; a RAR 5 key whose check value fails is refused as the wrong password.
    pub(crate) fn derive(
        &self,
        password: &[u8],
        cache: &crate::key_cache::KeyCache,
    ) -> crate::Result<HeaderKey> {
        match *self {
            Self::Rar50 {
                salt,
                kdf_count,
                check,
            } => {
                let keys = cache.rar50(password, salt, kdf_count)?;
                if let Some(check) = check {
                    keys.check_password(&check)
                        .map_err(rar50::map_rar50_crypto_error)?;
                }
                Ok(HeaderKey(Key::Rar50 {
                    salt,
                    kdf_count,
                    key: keys.key,
                }))
            }
            Self::Rar30 { salt } => Ok(HeaderKey(Key::Rar30 {
                salt,
                cipher: Box::new(cache.rar30(password, Some(salt))?),
            })),
        }
    }
}

/// A key for encrypted headers, made by [`HeaderKeyNeed::derive`].
pub(crate) struct HeaderKey(Key);

enum Key {
    #[cfg(feature = "encryption")]
    Rar50 {
        salt: [u8; 16],
        kdf_count: u8,
        key: [u8; 32],
    },
    #[cfg(feature = "encryption")]
    Rar30 {
        salt: [u8; 8],
        cipher: Box<crate::crypto::rar30::Rar30Cipher>,
    },
}

impl std::fmt::Debug for HeaderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderKey").finish_non_exhaustive()
    }
}

#[cfg(feature = "encryption")]
impl HeaderKey {
    fn answers(&self, need: &HeaderKeyNeed) -> bool {
        match (&self.0, need) {
            (
                Key::Rar50 {
                    salt, kdf_count, ..
                },
                HeaderKeyNeed::Rar50 {
                    salt: wanted,
                    kdf_count: count,
                    ..
                },
            ) => salt == wanted && kdf_count == count,
            (Key::Rar30 { salt, .. }, HeaderKeyNeed::Rar30 { salt: wanted }) => salt == wanted,
            _ => false,
        }
    }
}

// How a volume's headers after its main header are stored.
#[derive(Debug, Clone, Copy)]
enum HeaderCrypt {
    #[cfg(feature = "encryption")]
    Rar50(HeaderKeyNeed),
    #[cfg(feature = "encryption")]
    Rar30,
}

/// Where each byte of a RAR 1.5 to 4 or RAR 5 volume set of stored members
/// belongs, learnt from header bytes offered in any order. Keeps only header
/// bytes, and does no I/O.
///
/// RAR 1.5 to 4 record a volume's position only in its end block, if at all,
/// so until then its name hint places it, and the end block wins over the hint.
/// Once one hint proves wrong, only recorded positions place volumes.
///
/// Encrypted headers are read with keys the caller gives once
/// [`header_keys_needed`](Self::header_keys_needed) asks for them.
///
/// A volume whose headers show it is not of the set is [left out](Self::left_out), and none of
/// it is placed. Which one that is can change as more headers arrive.
///
/// Every stop but [`StopReason::HeaderChecksum`], [`StopReason::HeaderEncryption`] and
/// [`StopReason::NoSignature`] is permanent and freezes the map: it takes in nothing more,
/// and answers placement as it stood.
#[derive(Debug, Default)]
pub(crate) struct VolumeMap {
    volumes: Vec<Volume>,
    by_position: BTreeMap<u64, VolumeId>,
    stopped: Option<StopReason>,
    header_keys: Vec<HeaderKey>,
    // Reads on past members it can't place, to order a set's volumes and find where each ends.
    any_member: bool,
    // How often a volume placed was left out after all.
    ousted: u32,
    // A volume of the set shows that its volumes have end blocks, so zeros are a lost one.
    has_end_blocks: bool,
}

// Each volume's unknown ranges and where its file parts start, to tell what a change placed.
type Placements = Vec<(Vec<Range<u64>>, Vec<Option<(MemberId, u64)>>)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Rar15,
    Rar50,
}

// What the volumes of one set have in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Format {
    // Taken for true while encrypted headers hide it.
    is_volume: bool,
    encrypted: bool,
    family: Family,
}

#[derive(Debug, Default)]
struct Volume {
    name_hint: Option<String>,
    // Its first bytes are no RAR signature.
    unsigned: bool,
    // Why the map can't place it, which stops the map if it is of the set.
    refused: Option<StopReason>,
    left_out: Option<LeftOutReason>,
    // Offered bytes at and past the cursor that the next header may need.
    pending: BTreeMap<u64, Vec<u8>>,
    family: Option<Family>,
    // Where the next header starts; 0 until the signature is read.
    cursor: u64,
    main_header: Option<MainHeader>,
    entries: Vec<Entry>,
    // For each entry that is a file part, once known, its member and the offset of its data in it.
    starts: Vec<Option<(MemberId, u64)>>,
    ended: bool,
    // How many zeros were read at the cursor, which an old volume can be padded with.
    zeros: u64,
    // Its headers are of RAR 3 or 4, which end each volume with a block.
    is_rar3: bool,
    // The length of the header at the cursor, when it is damaged.
    damaged: Option<u64>,
    header_crypt: Option<HeaderCrypt>,
    // The key the header at the cursor is encrypted with, until it is given.
    waiting: Option<HeaderKeyNeed>,
    // The position its headers record, which no name hint overrides.
    recorded: Option<u64>,
    position: Option<u64>,
    last: bool,
    // Its end block says another volume follows.
    continues: bool,
    size: Option<u64>,
}

#[derive(Debug)]
enum MainHeader {
    Rar15(rar15_40::MainHeader),
    Rar50(rar50::MainHeader),
}

// A header block and the data after it.
#[derive(Debug)]
struct Entry {
    span: Range<u64>,
    data: Range<u64>,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    File(Box<FilePart>),
    Service,
    Other,
}

#[derive(Debug)]
struct FilePart {
    name: Vec<u8>,
    size: Option<u64>,
    split_before: bool,
    split_after: bool,
    is_directory: bool,
    is_link: bool,
    meta: crate::ExtractedEntryMeta,
    checksum: Option<MemberChecksum>,
    checksum_mac: Option<ChecksumMac>,
    encryption: Option<MemberEncryption>,
    part_crc32: Option<u32>,
}

impl Entry {
    fn file_part(&self) -> Option<&FilePart> {
        match &self.kind {
            Kind::File(part) => Some(part),
            _ => None,
        }
    }
}

enum HeaderLen {
    Need(u64),
    Len(u64),
    Bad,
}

impl VolumeMap {
    /// A map that takes compressed, solid and otherwise encrypted members for placeable:
    /// it says how a set's volumes are ordered and where they end, not what their data is.
    pub(crate) fn of_any_member() -> Self {
        Self {
            any_member: true,
            ..Self::default()
        }
    }

    // Whether a volume of which only `len` bytes came may end there, having no end block to say so.
    pub(crate) fn may_end_at(&self, volume: VolumeId, len: u64) -> bool {
        // RAR 5 volumes always have one, and in older sets all do or none does.
        let ended = self.of_set().any(|volume| volume.ended);
        let volume = &self.volumes[volume.0];
        volume.family == Some(Family::Rar15) && !ended && volume.cursor + volume.zeros == len
    }

    // Where the damaged header or missing signature that keeps the volume from being read on starts, if it has one.
    pub(crate) fn damaged(&self, volume: VolumeId) -> Option<u64> {
        let volume = &self.volumes[volume.0];
        (volume.damaged.is_some() || volume.unsigned).then_some(volume.cursor)
    }

    // Where bytes that keep the volume from being read on may have been repaired since.
    pub(crate) fn begun(&self, volume: VolumeId) -> Vec<u64> {
        let volume = &self.volumes[volume.0];
        if volume.ended {
            return Vec::new();
        }
        if volume.zeros > 0 {
            return vec![volume.cursor, volume.cursor + volume.zeros];
        }
        if contiguous(&volume.pending, volume.cursor, 1).is_none() {
            return Vec::new();
        }
        vec![if volume.is_unproven() {
            0
        } else {
            volume.cursor
        }]
    }

    // Whether other bytes than `bytes` may have been read there, as two writes can come at once.
    pub(crate) fn may_have_misread(&self, volume: VolumeId, offset: u64, bytes: &[u8]) -> bool {
        let volume = &self.volumes[volume.0];
        let damage = volume.cursor + volume.zeros;
        let is_damage = volume.zeros > 0
            && volume.damaged.is_some()
            && (offset..offset + bytes.len() as u64).contains(&damage);
        is_damage || volume.overwritten_zero(offset, bytes).is_some()
    }

    // Whether `next`, going by its first member, can't be the volume after `before`, whose headers are all read.
    pub(crate) fn breaks_off(&self, before: VolumeId, next: VolumeId) -> bool {
        let (before, next) = (&self.volumes[before.0], &self.volumes[next.0]);
        next.start_is_known() && before.goes_on() != next.goes_on_from()
    }

    pub(crate) fn is_left_out(&self, volume: VolumeId) -> bool {
        self.volumes[volume.0].left_out.is_some()
    }

    // Leaves out all but `given`, which reading on past a permanent stop found to be the set.
    pub(crate) fn keep_only(&mut self, given: &HashSet<VolumeId>) -> Vec<(VolumeId, Range<u64>)> {
        let before = self.placements();
        self.by_position.retain(|_, id| given.contains(id));
        for (index, volume) in self.volumes.iter_mut().enumerate() {
            if !given.contains(&VolumeId(index)) {
                volume.left_out.get_or_insert(LeftOutReason::NoPlace);
                volume.position = None;
            }
        }
        self.resolve();
        self.changed_since(before)
    }

    pub(crate) fn has_main_header(&self, volume: VolumeId) -> bool {
        self.volumes[volume.0].main_header.is_some()
    }

    // Why the only volume of `stray` is no part of the set whose volumes `given` are.
    pub(crate) fn why_apart(&self, given: &HashSet<VolumeId>, stray: &Self) -> LeftOutReason {
        let set = given.iter().find_map(|id| self.volumes[id.0].format());
        let misfit = stray.volumes[0].misfit(set);
        misfit.unwrap_or(LeftOutReason::NoPlace)
    }

    // Whether it stopped for good.
    pub(crate) fn is_frozen(&self) -> bool {
        self.stopped.is_some()
    }

    pub(crate) fn volume_at(&self, position: u64) -> Option<VolumeId> {
        self.by_position.get(&position).copied()
    }

    /// Registers a volume; `name_hint` is its file name, when the caller has one.
    pub(crate) fn add_volume(&mut self, name_hint: Option<&str>) -> VolumeId {
        self.volumes.push(Volume {
            name_hint: name_hint.map(str::to_owned),
            ..Volume::default()
        });
        VolumeId(self.volumes.len() - 1)
    }

    /// Says how long the volume is, so headers that run past it, or end short of it, stop the map.
    pub(crate) fn set_size(&mut self, volume: VolumeId, size: u64) {
        self.volumes[volume.0].size = Some(size);
        self.check_size(volume);
        self.stop_if_refused();
    }

    /// None until the end block fixes it, since RAR records no volume length up front.
    pub(crate) fn len(&self, volume: VolumeId) -> Option<u64> {
        let volume = &self.volumes[volume.0];
        volume.ended.then_some(volume.cursor)
    }

    /// Where the data of a member that goes on in the next volume ends in `volume`, if nothing
    /// after it there is needed to decode it. `None` before RAR 5, whose volumes say which of
    /// the set they are at their end.
    pub(crate) fn data_goes_on_from(&self, volume: VolumeId) -> Option<u64> {
        let volume = &self.volumes[volume.0];
        if !matches!(volume.main_header, Some(MainHeader::Rar50(_))) {
            return None;
        }
        let entries = volume.entries.iter().rev();
        let mut files = entries.filter_map(|entry| Some((entry, entry.file_part()?)));
        let (last, part) = files.next()?;
        part.split_after.then_some(last.data.end)
    }

    pub(crate) fn name_hint(&self, volume: VolumeId) -> Option<&str> {
        self.volumes[volume.0].name_hint.as_deref()
    }

    /// The volume's place in its set, counting the first as 0, once its headers or name hint say.
    pub(crate) fn position(&self, volume: VolumeId) -> Option<u64> {
        self.volumes[volume.0].position
    }

    /// The volumes that are no part of the set, going by the headers known so far.
    pub(crate) fn left_out(&self) -> Vec<(VolumeId, LeftOutReason)> {
        let volumes = self.volumes.iter().enumerate();
        volumes
            .filter_map(|(index, volume)| Some((VolumeId(index), volume.left_out?)))
            .collect()
    }

    fn of_set(&self) -> impl Iterator<Item = &Volume> {
        let volumes = self.volumes.iter();
        volumes.filter(|volume| volume.left_out.is_none())
    }

    pub(crate) fn family(&self) -> Option<crate::ArchiveFamily> {
        self.of_set()
            .find_map(|volume| volume.family)
            .map(|family| match family {
                Family::Rar15 => crate::ArchiveFamily::Rar15To40,
                Family::Rar50 => crate::ArchiveFamily::Rar50Plus,
            })
    }

    /// The volume whose headers say no volume follows it, which RAR 1.5 to 2.x volumes never say.
    pub(crate) fn last_volume(&self) -> Option<VolumeId> {
        self.volumes
            .iter()
            .position(|volume| volume.last && volume.left_out.is_none())
            .map(VolumeId)
    }

    // Whether a volume is absent before the last one placed or after it, or holds the start of a part.
    pub(crate) fn lacks_volume(&self) -> bool {
        let gap = self
            .by_position
            .last_key_value()
            .is_some_and(|(&last, id)| {
                self.by_position.len() as u64 <= last || self.volumes[id.0].continues
            });
        gap || self.of_set().any(|volume| {
            let mut parts = volume.entries.iter().zip(&volume.starts);
            parts.any(|(entry, start)| matches!(entry.kind, Kind::File(_)) && start.is_none())
        })
    }

    /// Why the map stopped, if it has: a permanent stop, or else the first volume with a damaged header.
    pub(crate) fn stop(&self) -> Option<StopReason> {
        self.stopped.clone().or_else(|| {
            if !self.volumes.is_empty() && self.volumes.iter().all(|volume| volume.unsigned) {
                return Some(StopReason::NoSignature {
                    volume: VolumeId(0),
                });
            }
            self.volumes.iter().enumerate().find_map(|(index, volume)| {
                let volume_id = VolumeId(index);
                if volume.left_out.is_some() {
                    return None;
                }
                match (volume.damaged, volume.waiting) {
                    (Some(_), _) => Some(StopReason::HeaderChecksum {
                        volume: volume_id,
                        offset: volume.cursor,
                    }),
                    (None, Some(_)) => Some(StopReason::HeaderEncryption { volume: volume_id }),
                    (None, None) => None,
                }
            })
        })
    }

    /// Where `len` bytes of `volume` from `offset` belong, in order.
    pub(crate) fn place(&self, volume: VolumeId, offset: u64, len: u64) -> Vec<Segment> {
        let end = offset.saturating_add(len);
        let mut segments: Vec<Segment> = Vec::new();
        let mut pos = offset;
        while pos < end {
            let (stop, place) = self.place_at(volume, pos);
            let stop = stop.min(end);
            match segments.last_mut() {
                Some(last)
                    if last.place == place && matches!(place, Place::Header | Place::Unknown) =>
                {
                    last.len += stop - pos;
                }
                _ => segments.push(Segment {
                    start: pos,
                    len: stop - pos,
                    place,
                }),
            }
            pos = stop;
        }
        segments
    }

    /// The ranges whose bytes the map needs before it can place more, past the end of a volume that has no end block.
    pub(crate) fn needed(&self) -> Vec<(VolumeId, Range<u64>)> {
        if self.stopped.is_some() {
            return Vec::new();
        }
        let mut needed = Vec::new();
        for (index, volume) in self.volumes.iter().enumerate() {
            if volume.ended || volume.damaged.is_some() || volume.waiting.is_some() {
                continue;
            }
            let window = volume.window(&self.header_keys);
            let mut pos = window.start;
            for (&start, bytes) in volume.pending.range(..window.end) {
                let stop = start + bytes.len() as u64;
                if stop <= pos {
                    continue;
                }
                if start > pos {
                    needed.push((VolumeId(index), pos..start));
                }
                pos = stop;
            }
            if pos < window.end {
                needed.push((VolumeId(index), pos..window.end));
            }
        }
        needed
    }

    /// Takes in `bytes` found at `offset` of `volume`, parsing any header they
    /// complete, and returns the ranges whose placement changed: unknown
    /// before and placeable now, or placed before and placed otherwise now,
    /// as when an end block corrects a volume's position.
    pub(crate) fn offer(
        &mut self,
        volume: VolumeId,
        offset: u64,
        bytes: &[u8],
    ) -> Vec<(VolumeId, Range<u64>)> {
        if self.stopped.is_some() || self.volumes[volume.0].ended {
            return Vec::new();
        }
        let before = self.placements();
        {
            let target = &mut self.volumes[volume.0];
            if offset < target.cursor && target.is_unproven() {
                target.unread_signature();
            }
            let skip = target.cursor.saturating_sub(offset);
            if skip < bytes.len() as u64 {
                let (at, bytes) = (offset + skip, &bytes[skip as usize..]);
                if let Some(from) = target.overwritten_zero(at, bytes) {
                    target.unread_zeros(from);
                }
                insert(&mut target.pending, at, bytes);
            }
        }
        self.progress(volume);
        self.changed_since(before)
    }

    /// The keys volumes with encrypted headers wait on.
    pub(crate) fn header_keys_needed(&self) -> Vec<HeaderKeyNeed> {
        let mut needs: Vec<HeaderKeyNeed> = Vec::new();
        for need in self.volumes.iter().filter_map(|volume| volume.waiting) {
            if !needs.contains(&need) {
                needs.push(need);
            }
        }
        needs
    }

    /// Reads the encrypted headers waiting on `key`, and returns the ranges
    /// whose placement changed, as [`offer`](Self::offer) does.
    pub(crate) fn add_header_key(&mut self, key: HeaderKey) -> Vec<(VolumeId, Range<u64>)> {
        if self.stopped.is_some() {
            return Vec::new();
        }
        let before = self.placements();
        self.header_keys.push(key);
        for index in 0..self.volumes.len() {
            if self.volumes[index].waiting.take().is_some() {
                self.progress(VolumeId(index));
            }
        }
        self.changed_since(before)
    }

    fn placements(&self) -> Placements {
        self.volumes
            .iter()
            .map(|volume| (volume.unknown(), volume.starts.clone()))
            .collect()
    }

    fn progress(&mut self, volume: VolumeId) {
        self.advance(volume);
        self.check_size(volume);
        self.reorder();
        self.note_end_blocks();
        self.resolve();
        self.stop_if_refused();
        if self.stopped.is_some() {
            for volume in &mut self.volumes {
                volume.pending.clear();
            }
        } else {
            let target = &mut self.volumes[volume.0];
            let window = target.window(&self.header_keys);
            let held = window.start..window.end.max(window.start + LOOKAHEAD);
            trim(
                &mut target.pending,
                if target.ended { window } else { held },
            );
        }
    }

    fn changed_since(&self, before: Placements) -> Vec<(VolumeId, Range<u64>)> {
        let mut changed = Vec::new();
        for (index, (unknown, starts)) in before.iter().enumerate() {
            let volume = &self.volumes[index];
            let mut ranges: Vec<Range<u64>> = subtract(unknown, &volume.unknown())
                .into_iter()
                .map(|range| range.start..range.end.min(volume.cursor))
                .filter(|range| range.start < range.end)
                .collect();
            for ((entry, now), was) in volume.entries.iter().zip(&volume.starts).zip(starts) {
                if was.is_some() && now != was && !entry.data.is_empty() {
                    ranges.push(entry.data.clone());
                }
            }
            ranges.sort_by_key(|range| range.start);
            changed.extend(ranges.into_iter().map(|range| (VolumeId(index), range)));
        }
        changed
    }

    /// Every member with a part known, in volume set order, then those in volumes not yet placed.
    pub(crate) fn members(&self) -> Vec<MappedMember> {
        let mut order: Vec<VolumeId> = self.by_position.values().copied().collect();
        order.extend(
            (0..self.volumes.len())
                .filter(|&index| self.volumes[index].position.is_none())
                .map(VolumeId),
        );
        let mut members: Vec<MappedMember> = Vec::new();
        let mut index: HashMap<MemberId, usize> = HashMap::new();
        for id in order {
            let volume = &self.volumes[id.0];
            for (entry, start) in volume.entries.iter().zip(&volume.starts) {
                let (Kind::File(part), Some((member, offset))) = (&entry.kind, start) else {
                    continue;
                };
                let at = *index.entry(*member).or_insert_with(|| {
                    members.push(MappedMember {
                        id: *member,
                        name: part.name.clone(),
                        size: 0,
                        checksum: None,
                        checksum_mac: None,
                        encryption: part.encryption,
                        is_directory: part.is_directory,
                        is_link: part.is_link,
                        meta: part.meta.clone(),
                        parts: Vec::new(),
                        ends: false,
                    });
                    members.len() - 1
                });
                let mapped = &mut members[at];
                if let Some(size) = part.size {
                    mapped.size = size;
                }
                if !part.split_after {
                    mapped.checksum = part.checksum;
                    mapped.checksum_mac = part.checksum_mac;
                    mapped.ends = true;
                }
                mapped.parts.push(MemberPart {
                    volume: id,
                    volume_offset: entry.data.start,
                    offset: *offset,
                    len: entry.data.end - entry.data.start,
                    crc32: part.part_crc32,
                });
            }
        }
        members
    }

    fn place_at(&self, id: VolumeId, pos: u64) -> (u64, Place) {
        let volume = &self.volumes[id.0];
        if volume.left_out.is_some() {
            return (u64::MAX, Place::Unknown);
        }
        if pos >= volume.cursor {
            let place = if volume.ended {
                Place::Header
            } else {
                Place::Unknown
            };
            return (u64::MAX, place);
        }
        let first_block = volume
            .entries
            .first()
            .map_or(volume.cursor, |entry| entry.span.start);
        if pos < first_block {
            return (first_block, Place::Header);
        }
        let index = volume
            .entries
            .partition_point(|entry| entry.span.end <= pos);
        let entry = &volume.entries[index];
        if pos < entry.data.start {
            return (entry.data.start, Place::Header);
        }
        let place = match (&entry.kind, volume.starts[index]) {
            (Kind::File(_), Some((member, base))) => Place::Member {
                member,
                offset: base + (pos - entry.data.start),
            },
            (Kind::File(_), None) => Place::Unknown,
            (Kind::Service, _) => Place::Service,
            (Kind::Other, _) => Place::Header,
        };
        (entry.data.end, place)
    }

    // Zeros read before this changes were taken for what they no longer are.
    fn note_end_blocks(&mut self) {
        let has_end_blocks = self.of_set().any(|volume| volume.ended || volume.is_rar3);
        if has_end_blocks == self.has_end_blocks {
            return;
        }
        self.has_end_blocks = has_end_blocks;
        for index in 0..self.volumes.len() {
            let volume = &mut self.volumes[index];
            if volume.zeros > 0 || volume.damaged.is_some() {
                volume.unread_zeros(volume.cursor);
                self.advance(VolumeId(index));
            }
        }
    }

    // Parses every header of `id` that its pending bytes complete.
    fn advance(&mut self, id: VolumeId) {
        while self.stopped.is_none() {
            let volume = &mut self.volumes[id.0];
            if volume.ended || volume.refused.is_some() {
                return;
            }
            let Some(family) = volume.family else {
                volume.read_signature(id);
                if volume.family.is_none() {
                    return;
                }
                continue;
            };
            if !self.has_end_blocks && volume.reads_zeros() {
                return;
            }
            let at = volume.cursor;
            let len = match volume.header_len(&self.header_keys) {
                Err(need) => {
                    volume.waiting = Some(need);
                    return;
                }
                Ok(HeaderLen::Need(_)) => return,
                Ok(HeaderLen::Bad) => {
                    volume.damaged = Some(MIN_HEADER);
                    return;
                }
                Ok(HeaderLen::Len(len)) => len,
            };
            let header = match contiguous(&volume.pending, at, len) {
                Some(header) if header.len() as u64 == len => header.to_vec(),
                _ => return,
            };
            let Ok(offset) = usize::try_from(at) else {
                volume.refused = Some(StopReason::InvalidHeader {
                    volume: id,
                    offset: at,
                });
                return;
            };
            let expect_main = volume.main_header.is_none();
            let parsed = match (volume.header_crypt, family) {
                (None, Family::Rar15) => rar15_40::parse_mapped_block(&header, offset, expect_main)
                    .map(|(block, next)| (Parsed::Rar15(block), next)),
                (None, Family::Rar50) => rar50::parse_mapped_block(header, offset, expect_main)
                    .map(|(block, next)| (Parsed::Rar50(block), next)),
                (Some(crypt), _) => {
                    parse_encrypted(crypt, &header, offset, expect_main, &self.header_keys)
                }
            };
            match parsed {
                Err(Error::ChecksumMismatch(_)) => {
                    volume.damaged = Some(len);
                    return;
                }
                Err(_) => {
                    volume.refused = Some(StopReason::InvalidHeader {
                        volume: id,
                        offset: at,
                    });
                    return;
                }
                Ok((block, next)) => {
                    volume.damaged = None;
                    let accepted = match block {
                        Parsed::Rar15(block) => self.accept_rar15(id, block, at, next as u64),
                        Parsed::Rar50(block) => self.accept_rar50(id, block, at, next as u64),
                    };
                    if let Err(reason) = accepted {
                        self.volumes[id.0].refused = Some(reason);
                        return;
                    }
                    self.volumes[id.0].cursor = next as u64;
                }
            }
        }
    }

    fn accept_rar50(
        &mut self,
        id: VolumeId,
        block: rar50::MappedBlock,
        at: u64,
        next: u64,
    ) -> Result<(), StopReason> {
        let any_member = self.any_member;
        let volume = &mut self.volumes[id.0];
        let block = match block {
            rar50::MappedBlock::HeaderEncryption {
                salt,
                kdf_count,
                check,
            } => {
                #[cfg(feature = "encryption")]
                {
                    volume.header_crypt = Some(HeaderCrypt::Rar50(HeaderKeyNeed::Rar50 {
                        salt,
                        kdf_count,
                        check,
                    }));
                    return Ok(());
                }
                #[cfg(not(feature = "encryption"))]
                {
                    let _ = (salt, kdf_count, check);
                    return Err(StopReason::HeaderEncryption { volume: id });
                }
            }
            rar50::MappedBlock::Main(main) => {
                let solid = main.is_solid() && !any_member;
                volume.recorded = Some(if main.is_volume() {
                    main.volume_number.unwrap_or(0)
                } else {
                    0
                });
                volume.last = !main.is_volume();
                volume.main_header = Some(MainHeader::Rar50(main));
                return refuse_solid(id, solid);
            }
            rar50::MappedBlock::Block(block) => *block,
        };
        let kind = match &block {
            rar50::Block::File(file) => {
                let encryption = rar50_encryption(file);
                if !any_member {
                    refuse(
                        id,
                        at,
                        &file.name,
                        file.encrypted && encryption.is_none(),
                        file.is_solid(),
                        file.is_stored(),
                    )?;
                }
                Kind::File(Box::new(FilePart {
                    name: file.name.clone(),
                    size: Some(file.unpacked_size),
                    split_before: file.is_split_before(),
                    split_after: file.is_split_after(),
                    is_directory: file.is_directory(),
                    is_link: file.redirection.is_some(),
                    meta: crate::rar50_meta(&file.metadata()),
                    checksum: rar50_checksum(file),
                    checksum_mac: file
                        .encryption
                        .as_ref()
                        .filter(|_| file.uses_hash_mac())
                        .map(|encryption| ChecksumMac {
                            salt: encryption.salt,
                            kdf_count: encryption.kdf_count,
                        }),
                    encryption,
                    part_crc32: file
                        .data_crc32
                        .filter(|_| file.is_split_after() && !file.uses_hash_mac()),
                }))
            }
            rar50::Block::Service(_) => Kind::Service,
            rar50::Block::End(end) => {
                volume.ended = true;
                volume.last |= !end.has_next_volume();
                volume.continues = end.has_next_volume();
                Kind::Other
            }
            rar50::Block::Unknown(_) => Kind::Other,
        };
        let data = match &block {
            rar50::Block::File(file) | rar50::Block::Service(file) => {
                file.block.data_range.start as u64..file.block.data_range.end as u64
            }
            _ => next..next,
        };
        volume.push(at..next, data, kind);
        Ok(())
    }

    fn accept_rar15(
        &mut self,
        id: VolumeId,
        block: rar15_40::MappedBlock,
        at: u64,
        next: u64,
    ) -> Result<(), StopReason> {
        let any_member = self.any_member;
        let volume = &mut self.volumes[id.0];
        let block = match block {
            rar15_40::MappedBlock::Main(main) => {
                if main.has_encrypted_headers() {
                    #[cfg(not(feature = "encryption"))]
                    return Err(StopReason::HeaderEncryption { volume: id });
                    #[cfg(feature = "encryption")]
                    {
                        volume.header_crypt = Some(HeaderCrypt::Rar30);
                    }
                }
                // Its first-volume flag shows nothing, as rars sets it in RAR 2 volumes too.
                volume.is_rar3 = main.uses_new_numbering();
                let solid = main.is_solid() && !any_member;
                if !main.is_volume() || main.is_first_volume() {
                    volume.recorded = Some(0);
                }
                volume.last = !main.is_volume();
                volume.main_header = Some(MainHeader::Rar15(main));
                return refuse_solid(id, solid);
            }
            rar15_40::MappedBlock::Block(block) => block,
        };
        let (data, kind) = match &block {
            rar15_40::Block::File(file) => {
                // RAR 1.5 and 2.0 ciphers can't start partway through, so only AES is mapped.
                let encryption = (file.is_encrypted() && file.unp_ver >= 29)
                    .then_some(MemberEncryption::Rar30 { salt: file.salt });
                if !any_member {
                    refuse(
                        id,
                        at,
                        &file.name,
                        file.is_encrypted() && encryption.is_none(),
                        file.is_solid(),
                        file.is_stored(),
                    )?;
                }
                // RAR 3 gives a stored member the version of RAR 2, but extended times.
                volume.is_rar3 |= file.unp_ver >= 29 || file.has_ext_time();
                let last_part = !file.is_split_after();
                let part = FilePart {
                    name: file.name.clone(),
                    size: file.known_unp_size(),
                    split_before: file.is_split_before(),
                    split_after: file.is_split_after(),
                    is_directory: file.is_directory(),
                    is_link: crate::extraction_links::is_legacy_symlink(
                        u64::from(file.host_os),
                        u64::from(file.attr),
                        file.is_directory(),
                    ),
                    meta: crate::rar15_40_meta(&file.metadata()),
                    checksum: (last_part && !file.is_directory())
                        .then_some(MemberChecksum::Crc32(file.file_crc)),
                    checksum_mac: None,
                    encryption,
                    part_crc32: (!last_part).then_some(file.file_crc),
                };
                (u64_range(&file.packed_range), Kind::File(Box::new(part)))
            }
            rar15_40::Block::NewSub(sub) => {
                // rars puts one of its own in the RAR 2 archives it writes.
                volume.is_rar3 |= !matches!(sub.kind, rar15_40::NewSubKind::Unknown(_));
                (u64_range(&sub.file.packed_range), Kind::Service)
            }
            rar15_40::Block::Protect(protect) => (u64_range(&protect.data_range), Kind::Service),
            rar15_40::Block::End(end) => {
                volume.ended = true;
                // RAR 1.5 to 2.x end blocks carry neither a number nor a next-volume flag.
                volume.last |= end.volume_number.is_some() && !end.has_next_volume();
                volume.continues = end.volume_number.is_some() && end.has_next_volume();
                if let Some(number) = end.volume_number {
                    volume.recorded = Some(u64::from(number));
                }
                (next..next, Kind::Other)
            }
            _ => (next..next, Kind::Other),
        };
        volume.push(at..next, data, kind);
        Ok(())
    }

    // The format of most volumes, where archives of their own count only among themselves. On a
    // tie it stays what it was.
    fn set_format(&self) -> Option<Format> {
        let current = self
            .by_position
            .values()
            .find_map(|id| self.volumes[id.0].format());
        if self.ousted >= MAX_OUSTED && current.is_some() {
            return current;
        }
        let mut tally: Vec<(Format, usize)> = Vec::new();
        for format in self.volumes.iter().filter_map(Volume::format) {
            match tally.iter_mut().find(|(other, _)| *other == format) {
                Some((_, count)) => *count += 1,
                None => tally.push((format, 1)),
            }
        }
        let most = tally
            .into_iter()
            .rev()
            .max_by_key(|&(format, count)| (format.is_volume, count, Some(format) == current));
        most.map(|(format, _)| format)
    }

    // Gives each volume of the set the position its headers record, or else the one its
    // name hint gives when no other volume claims it.
    fn reorder(&mut self) {
        if self.stopped.is_some() {
            return;
        }
        if let Some(set) = self.set_format() {
            for volume in &mut self.volumes {
                volume.left_out = volume.misfit(Some(set));
            }
        }
        let mut by_position = self.recorded_positions();
        // One wrong name makes the rest doubtful, and following them could move data again and again.
        let misnamed = self.of_set().any(|volume| {
            volume
                .recorded
                .is_some_and(|position| volume.hinted().is_some_and(|hinted| hinted != position))
        });
        let mut hinted: BTreeMap<u64, Vec<VolumeId>> = BTreeMap::new();
        for (index, volume) in self.volumes.iter().enumerate().filter(|_| !misnamed) {
            if let (None, Some((position, false))) = (volume.left_out, volume.claim()) {
                hinted.entry(position).or_default().push(VolumeId(index));
            }
        }
        for (position, ids) in hinted {
            if let [id] = ids[..] {
                by_position.entry(position).or_insert(id);
            }
        }
        let ousted = self
            .by_position
            .values()
            .any(|id| self.volumes[id.0].left_out.is_some());
        self.ousted += u32::from(ousted);
        for volume in &mut self.volumes {
            volume.position = None;
        }
        for (&position, id) in &by_position {
            self.volumes[id.0].position = Some(position);
        }
        self.by_position = by_position;
    }

    // The volume of the set at each position that headers record, leaving out any other there and any past the last.
    fn recorded_positions(&mut self) -> BTreeMap<u64, VolumeId> {
        let mut by_position = BTreeMap::new();
        let mut contested: BTreeMap<u64, Vec<VolumeId>> = BTreeMap::new();
        for (index, volume) in self.volumes.iter().enumerate() {
            if let (None, Some((position, true))) = (volume.left_out, volume.claim()) {
                let id = VolumeId(index);
                if let Some(other) = by_position.insert(position, id) {
                    let rivals = contested.entry(position).or_insert_with(|| vec![other]);
                    rivals.push(id);
                }
            }
        }
        let mut strays = Vec::new();
        for (position, mut rivals) in contested {
            let best = self.best_at(position, &rivals);
            by_position.insert(position, best);
            rivals.retain(|&id| id != best);
            strays.append(&mut rivals);
        }
        // A stray can be the last of its own set, but the volume before does not run into it.
        let last = by_position.iter().find_map(|(&position, id)| {
            let last = Some(&self.volumes[id.0]).filter(|volume| volume.last)?;
            let before = by_position.get(&position.checked_sub(1)?)?;
            self.volumes[before.0].runs_into(last).then_some(position)
        });
        if let Some(past) = last.and_then(|last| last.checked_add(1)) {
            strays.extend(by_position.split_off(&past).into_values());
        }
        for id in strays {
            self.volumes[id.0].left_out = Some(LeftOutReason::NoPlace);
        }
        by_position
    }

    // Which of `rivals` for `position` goes on from the volume before and into the one after,
    // as a stray does not. A tie keeps the volume already there.
    fn best_at(&self, position: u64, rivals: &[VolumeId]) -> VolumeId {
        let at = |position: Option<u64>| {
            self.of_set().filter(move |volume| {
                position.is_some() && volume.claim().map(|(position, _)| position) == position
            })
        };
        let there = self.by_position.get(&position);
        let settled = self.ousted >= MAX_OUSTED;
        let fit = |id: &VolumeId| {
            let volume = &self.volumes[id.0];
            let before = at(position.checked_sub(1)).any(|before| before.runs_into(volume));
            let after = at(position.checked_add(1)).any(|after| volume.runs_into(after));
            let is_there = there == Some(id);
            let joined = usize::from(before) + usize::from(after);
            (settled && is_there, joined, is_there)
        };
        let best = rivals.iter().rev().max_by_key(|id| fit(id));
        *best.expect("a contested position has volumes")
    }

    // Works out every file part's member, chaining split members through the volumes in set order.
    fn resolve(&mut self) {
        let mut starts: Vec<Vec<Option<(MemberId, u64)>>> = self
            .volumes
            .iter()
            .enumerate()
            .map(|(index, volume)| {
                volume
                    .entries
                    .iter()
                    .map(|entry| match &entry.kind {
                        Kind::File(part) if !part.split_before && volume.left_out.is_none() => {
                            Some((
                                MemberId {
                                    volume: VolumeId(index),
                                    header: entry.span.start,
                                },
                                0,
                            ))
                        }
                        _ => None,
                    })
                    .collect()
            })
            .collect();
        for (&position, id) in &self.by_position {
            let continued = position
                .checked_sub(1)
                .and_then(|previous| self.by_position.get(&previous))
                .and_then(|previous| {
                    continues_into_next(&self.volumes[previous.0], &starts[previous.0])
                });
            let volume = &self.volumes[id.0];
            let first_file = volume
                .entries
                .iter()
                .position(|entry| matches!(entry.kind, Kind::File(_)));
            if let (Some(index), Some((name, member, offset))) = (first_file, continued) {
                if let Kind::File(part) = &volume.entries[index].kind {
                    let data = &volume.entries[index].data;
                    let fits = offset.checked_add(data.end - data.start).is_some();
                    if part.split_before && part.name == name && fits {
                        starts[id.0][index] = Some((member, offset));
                    }
                }
            }
        }
        for (volume, starts) in self.volumes.iter_mut().zip(starts) {
            volume.starts = starts;
        }
    }

    fn check_size(&mut self, id: VolumeId) {
        let volume = &self.volumes[id.0];
        let Some(size) = volume.size else {
            return;
        };
        if volume.cursor > size {
            let headers = volume.cursor;
            self.volumes[id.0]
                .refused
                .get_or_insert(StopReason::VolumeSize {
                    volume: id,
                    size,
                    headers,
                });
        }
    }

    fn stop_if_refused(&mut self) {
        if self.stopped.is_none() {
            let refused = self.of_set().find_map(|volume| volume.refused.clone());
            self.stopped = refused;
        }
    }
}

enum Parsed {
    Rar15(rar15_40::MappedBlock),
    Rar50(rar50::MappedBlock),
}

impl Volume {
    // Sets the family once its first bytes are offered.
    fn read_signature(&mut self, id: VolumeId) {
        let len = RAR50_SIGNATURE.len() as u64;
        let Some(signature) = contiguous(&self.pending, 0, len).filter(|s| s.len() as u64 == len)
        else {
            return;
        };
        let (family, cursor) = if signature.starts_with(RAR50_SIGNATURE) {
            (Family::Rar50, RAR50_SIGNATURE.len())
        } else if signature.starts_with(RAR15_SIGNATURE) {
            (Family::Rar15, RAR15_SIGNATURE.len())
        } else {
            let rar13 = signature.starts_with(RAR13_SIGNATURE);
            self.refused = rar13.then_some(StopReason::Rar13 { volume: id });
            self.unsigned = !rar13;
            return;
        };
        self.unsigned = false;
        self.family = Some(family);
        self.cursor = cursor as u64;
    }

    // Whether no header has passed yet, as none does after a signature damaged into the other family's.
    fn is_unproven(&self) -> bool {
        self.family.is_some() && self.main_header.is_none() && self.header_crypt.is_none()
    }

    // Has the signature read again, with what is offered of it next.
    fn unread_signature(&mut self) {
        let signature: &[u8] = match self.family.take() {
            Some(Family::Rar50) => RAR50_SIGNATURE,
            Some(Family::Rar15) => RAR15_SIGNATURE,
            None => return,
        };
        insert(&mut self.pending, 0, signature);
        self.cursor = 0;
        self.damaged = None;
    }

    // An old volume can end in zeros, which only what follows tells from a damaged header. False if a header is to be read.
    fn reads_zeros(&mut self) -> bool {
        let at = self.cursor + self.zeros;
        let read = contiguous(&self.pending, at, usize::MAX as u64).unwrap_or_default();
        let more = read.iter().take_while(|&&byte| byte == 0).count();
        let goes_on = more < read.len();
        let zeros = self.zeros + more as u64;
        if zeros == 0 || self.family != Some(Family::Rar15) {
            return false;
        }
        // As the archive walk has it, zeros are the end only after a member.
        if !self.entries.iter().any(|entry| entry.file_part().is_some()) {
            return false;
        }
        if goes_on && zeros < MIN_HEADER {
            self.unread_zeros(self.cursor);
            return false;
        }
        self.zeros = zeros;
        self.damaged = goes_on.then_some(MIN_HEADER);
        true
    }

    // Where `bytes` first differ from the zeros already read.
    fn overwritten_zero(&self, offset: u64, bytes: &[u8]) -> Option<u64> {
        let read = self.cursor..self.cursor + self.zeros;
        let mut at = (offset..read.end).zip(bytes);
        at.find(|(at, &byte)| read.contains(at) && byte != 0)
            .map(|(at, _)| at)
    }

    // What was read has been let go of, so the zeros that the next header may need are put back.
    fn unread_zeros(&mut self, from: u64) {
        let again = (self.cursor + self.zeros - from).min(LOOKAHEAD);
        insert(&mut self.pending, from, &vec![0; again as usize]);
        self.zeros = from - self.cursor;
    }

    // None until its headers say.
    fn format(&self) -> Option<Format> {
        let encrypted = self.header_crypt.is_some();
        let is_volume = match &self.main_header {
            Some(MainHeader::Rar15(main)) => main.is_volume(),
            Some(MainHeader::Rar50(main)) => main.is_volume(),
            None if encrypted => true,
            None => return None,
        };
        Some(Format {
            is_volume,
            encrypted,
            family: self.family?,
        })
    }

    // Why it can't be of a set of that format, which RAR 1.3 volumes have none of.
    fn misfit(&self, set: Option<Format>) -> Option<LeftOutReason> {
        if self.unsigned {
            return Some(LeftOutReason::NoSignature);
        }
        let rar13 = matches!(self.refused, Some(StopReason::Rar13 { .. }));
        let format = self.format();
        ((rar13 || format.is_some()) && format != set).then_some(LeftOutReason::OtherFormat)
    }

    // The member that goes on into the next volume.
    fn goes_on(&self) -> Option<&[u8]> {
        let last = self.entries.iter().rev().find_map(Entry::file_part)?;
        last.split_after.then_some(&last.name)
    }

    // The member that goes on from the volume before.
    fn goes_on_from(&self) -> Option<&[u8]> {
        let first = self.entries.iter().find_map(Entry::file_part)?;
        first.split_before.then_some(&first.name)
    }

    fn start_is_known(&self) -> bool {
        self.ended || self.entries.iter().any(|entry| entry.file_part().is_some())
    }

    // Whether `next` starts with what this one ends with, which between two members is nothing.
    fn runs_into(&self, next: &Volume) -> bool {
        (self.ended || self.goes_on().is_some())
            && next.start_is_known()
            && self.goes_on() == next.goes_on_from()
    }

    fn push(&mut self, span: Range<u64>, data: Range<u64>, kind: Kind) {
        self.entries.push(Entry { span, data, kind });
        self.starts.push(None);
    }

    // The position the volume's headers record, or else, marked provisional, the one its name hint gives.
    fn claim(&self) -> Option<(u64, bool)> {
        self.main_header.as_ref()?;
        match self.recorded {
            Some(position) => Some((position, true)),
            None => self.hinted().map(|position| (position, false)),
        }
    }

    fn hinted(&self) -> Option<u64> {
        let MainHeader::Rar15(main) = self.main_header.as_ref()? else {
            return None;
        };
        let name = volume_name::parse(std::path::Path::new(self.name_hint.as_deref()?))?;
        let index = match (main.uses_new_numbering(), name.naming) {
            (true, VolumeNaming::Part) => name.index?,
            (true, VolumeNaming::Old) => return None,
            (false, VolumeNaming::Part) => 0,
            (false, VolumeNaming::Old) => name.index.unwrap_or(0),
        };
        if index == 0 && self.goes_on_from().is_some() {
            return None;
        }
        Some(index as u64)
    }

    // Where the bytes the map waits on in this volume lie.
    fn window(&self, keys: &[HeaderKey]) -> Range<u64> {
        if self.ended {
            return self.cursor..self.cursor;
        }
        if self.family.is_none() {
            return 0..RAR50_SIGNATURE.len() as u64;
        }
        if self.zeros > 0 {
            let start = self.cursor + self.zeros;
            // Few zeros can yet be the start of a header.
            let len = self.zeros.clamp(MIN_HEADER, MAX_ZEROS_NEEDED);
            let size = self.size.unwrap_or(u64::MAX);
            return start..size.clamp(start, start.saturating_add(len));
        }
        let len = self.damaged.unwrap_or_else(|| match self.header_len(keys) {
            Ok(HeaderLen::Len(len) | HeaderLen::Need(len)) => len,
            Ok(HeaderLen::Bad) => MIN_HEADER,
            Err(_) => ENCRYPTED_PREFIX,
        });
        self.cursor..self.cursor + len
    }

    // The length of the header at the cursor, or the key it is encrypted with when that is missing.
    fn header_len(&self, keys: &[HeaderKey]) -> Result<HeaderLen, HeaderKeyNeed> {
        let family = self.family.expect("a volume's family is read first");
        match self
            .header_crypt
            .filter(|_| self.main_header.is_some() || family == Family::Rar50)
        {
            None => Ok(header_len(
                family,
                contiguous(&self.pending, self.cursor, HEADER_PREFIX).unwrap_or_default(),
            )),
            Some(crypt) => encrypted_header_len(
                crypt,
                contiguous(&self.pending, self.cursor, ENCRYPTED_PREFIX).unwrap_or_default(),
                keys,
            ),
        }
    }

    // The ranges not yet placeable, in order.
    fn unknown(&self) -> Vec<Range<u64>> {
        if self.left_out.is_some() {
            return std::iter::once(0..u64::MAX).collect();
        }
        let mut unknown: Vec<Range<u64>> = self
            .entries
            .iter()
            .zip(&self.starts)
            .filter(|(entry, start)| {
                matches!(entry.kind, Kind::File(_)) && start.is_none() && !entry.data.is_empty()
            })
            .map(|(entry, _)| entry.data.clone())
            .collect();
        if !self.ended {
            unknown.push(self.cursor..u64::MAX);
        }
        unknown
    }
}

// The member the volume's last file part continues into the next volume, with
// that part's name and where the next part's data starts in the member.
fn continues_into_next(
    volume: &Volume,
    starts: &[Option<(MemberId, u64)>],
) -> Option<(Vec<u8>, MemberId, u64)> {
    let (entry, start) = volume
        .entries
        .iter()
        .zip(starts)
        .rev()
        .find(|(entry, _)| matches!(entry.kind, Kind::File(_)))?;
    let Kind::File(part) = &entry.kind else {
        return None;
    };
    let (member, offset) = start.filter(|_| part.split_after)?;
    Some((
        part.name.clone(),
        member,
        offset + (entry.data.end - entry.data.start),
    ))
}

fn header_len(family: Family, prefix: &[u8]) -> HeaderLen {
    match family {
        Family::Rar15 => match rar15_40::mapped_header_len(prefix) {
            Ok(rar15_40::MappedHeaderLen::Len(len)) => HeaderLen::Len(len as u64),
            Ok(rar15_40::MappedHeaderLen::Need(len)) => HeaderLen::Need(len as u64),
            Err(_) => HeaderLen::Bad,
        },
        Family::Rar50 => match rar50::mapped_header_len(prefix) {
            None => HeaderLen::Need(MIN_HEADER),
            Some(Ok(len)) => HeaderLen::Len(len as u64),
            Some(Err(_)) => HeaderLen::Bad,
        },
    }
}

#[cfg(feature = "encryption")]
fn encrypted_header_len(
    crypt: HeaderCrypt,
    prefix: &[u8],
    keys: &[HeaderKey],
) -> Result<HeaderLen, HeaderKeyNeed> {
    let need = match crypt {
        HeaderCrypt::Rar50(need) => need,
        HeaderCrypt::Rar30 => match prefix.get(..8) {
            Some(salt) => HeaderKeyNeed::Rar30 {
                salt: salt.try_into().expect("a salt"),
            },
            None => return Ok(HeaderLen::Need(ENCRYPTED_PREFIX)),
        },
    };
    let key = keys.iter().find(|key| key.answers(&need)).ok_or(need)?;
    Ok(match &key.0 {
        Key::Rar50 { key, .. } => match rar50::mapped_encrypted_header_len(prefix, *key) {
            None => HeaderLen::Need(ENCRYPTED_PREFIX),
            Some(Ok(len)) => HeaderLen::Len(len as u64),
            Some(Err(_)) => HeaderLen::Bad,
        },
        Key::Rar30 { cipher, .. } => match rar15_40::mapped_encrypted_header_len(prefix, cipher) {
            Ok(rar15_40::MappedHeaderLen::Len(len)) => HeaderLen::Len(len as u64),
            Ok(rar15_40::MappedHeaderLen::Need(len)) => HeaderLen::Need(len as u64),
            Err(_) => HeaderLen::Bad,
        },
    })
}

#[cfg(not(feature = "encryption"))]
fn encrypted_header_len(
    crypt: HeaderCrypt,
    _prefix: &[u8],
    _keys: &[HeaderKey],
) -> Result<HeaderLen, HeaderKeyNeed> {
    match crypt {}
}

// Its length was found with the key, so the key is there.
#[cfg(feature = "encryption")]
fn parse_encrypted(
    crypt: HeaderCrypt,
    header: &[u8],
    offset: usize,
    expect_main: bool,
    keys: &[HeaderKey],
) -> crate::Result<(Parsed, usize)> {
    let missing = || Error::InvalidHeader("an encrypted header's key is missing");
    match crypt {
        HeaderCrypt::Rar50(need) => {
            let Some(HeaderKey(Key::Rar50 { key, .. })) =
                keys.iter().find(|key| key.answers(&need))
            else {
                return Err(missing());
            };
            rar50::parse_mapped_encrypted_block(header, offset, *key, expect_main)
                .map(|(block, next)| (Parsed::Rar50(block), next))
        }
        HeaderCrypt::Rar30 => {
            let need = HeaderKeyNeed::Rar30 {
                salt: header[..8].try_into().expect("a salt"),
            };
            let Some(HeaderKey(Key::Rar30 { cipher, .. })) =
                keys.iter().find(|key| key.answers(&need))
            else {
                return Err(missing());
            };
            rar15_40::parse_mapped_encrypted_block(header, offset, cipher)
                .map(|(block, next)| (Parsed::Rar15(block), next))
        }
    }
}

#[cfg(not(feature = "encryption"))]
fn parse_encrypted(
    crypt: HeaderCrypt,
    _header: &[u8],
    _offset: usize,
    _expect_main: bool,
    _keys: &[HeaderKey],
) -> crate::Result<(Parsed, usize)> {
    match crypt {}
}

fn refuse_solid(volume: VolumeId, solid: bool) -> Result<(), StopReason> {
    if solid {
        return Err(StopReason::Solid { volume });
    }
    Ok(())
}

// Why a file part stops the map, if it does.
fn refuse(
    volume: VolumeId,
    offset: u64,
    name: &[u8],
    unmapped_cipher: bool,
    solid: bool,
    stored: bool,
) -> Result<(), StopReason> {
    if unmapped_cipher {
        return Err(StopReason::FileEncryption {
            volume,
            offset,
            name: name.to_vec(),
        });
    }
    refuse_solid(volume, solid)?;
    if !stored {
        return Err(StopReason::NotStored {
            volume,
            offset,
            name: name.to_vec(),
        });
    }
    Ok(())
}

fn rar50_encryption(file: &rar50::FileHeader) -> Option<MemberEncryption> {
    let encryption = file.encryption.as_ref().filter(|_| file.encrypted)?;
    (encryption.version == 0).then_some(MemberEncryption::Rar50 {
        salt: encryption.salt,
        kdf_count: encryption.kdf_count,
        iv: encryption.iv,
        check: encryption.check_value,
    })
}

fn rar50_checksum(file: &rar50::FileHeader) -> Option<MemberChecksum> {
    if file.is_split_after() {
        return None;
    }
    let hash = file
        .hash
        .as_ref()
        .filter(|hash| hash.hash_type == 0)
        .and_then(|hash| <[u8; 32]>::try_from(&hash.data[..]).ok());
    hash.map(MemberChecksum::Blake2sp)
        .or(file.data_crc32.map(MemberChecksum::Crc32))
}

fn u64_range(range: &Range<usize>) -> Range<u64> {
    range.start as u64..range.end as u64
}

// Writes `bytes` at `offset` over whatever is pending there, merging touching runs.
fn insert(pending: &mut BTreeMap<u64, Vec<u8>>, offset: u64, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let end = offset + bytes.len() as u64;
    let touching: Vec<u64> = pending
        .range(..=end)
        .filter(|(&start, run)| start + run.len() as u64 >= offset)
        .map(|(&start, _)| start)
        .collect();
    let runs: Vec<(u64, Vec<u8>)> = touching
        .into_iter()
        .filter_map(|start| pending.remove(&start).map(|run| (start, run)))
        .collect();
    let start = runs.iter().map(|(start, _)| *start).fold(offset, u64::min);
    let stop = runs
        .iter()
        .map(|(start, run)| start + run.len() as u64)
        .fold(end, u64::max);
    let mut merged = vec![0; (stop - start) as usize];
    for (run_start, run) in &runs {
        let at = (run_start - start) as usize;
        merged[at..at + run.len()].copy_from_slice(run);
    }
    let at = (offset - start) as usize;
    merged[at..at + bytes.len()].copy_from_slice(bytes);
    pending.insert(start, merged);
}

// Up to `len` pending bytes that run on unbroken from `at`.
fn contiguous(pending: &BTreeMap<u64, Vec<u8>>, at: u64, len: u64) -> Option<&[u8]> {
    let (&start, run) = pending.range(..=at).next_back()?;
    let from = usize::try_from(at - start).ok()?;
    if from >= run.len() {
        return None;
    }
    let to = run
        .len()
        .min(from.saturating_add(usize::try_from(len).ok()?));
    Some(&run[from..to])
}

fn trim(pending: &mut BTreeMap<u64, Vec<u8>>, window: Range<u64>) {
    let runs = std::mem::take(pending);
    for (start, run) in runs {
        let stop = start + run.len() as u64;
        let from = start.max(window.start);
        let to = stop.min(window.end);
        if from < to {
            pending.insert(
                from,
                run[(from - start) as usize..(to - start) as usize].to_vec(),
            );
        }
    }
}

// `from` without `without`; both sorted and disjoint, `without` within `from`.
fn subtract(from: &[Range<u64>], without: &[Range<u64>]) -> Vec<Range<u64>> {
    let mut left = Vec::new();
    for range in from {
        let mut pos = range.start;
        for cut in without {
            if cut.end <= pos || cut.start >= range.end {
                continue;
            }
            if cut.start > pos {
                left.push(pos..cut.start);
            }
            pos = pos.max(cut.end);
        }
        if pos < range.end {
            left.push(pos..range.end);
        }
    }
    left
}

#[cfg(all(test, feature = "write"))]
#[path = "volume_map_tests.rs"]
mod tests;
