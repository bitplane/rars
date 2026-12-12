use crate::detect::RAR50_SIGNATURE;
use crate::error::Error;
use crate::rar50::{self, Block, BlockHeader, FileHeader, MainHeader, MappedBlock};
use std::collections::BTreeMap;
use std::ops::Range;

// The smallest RAR 5 header block, and enough to hold its size field.
const MIN_HEADER: u64 = 7;
// How far past an unparsed header offered bytes are held, so a header split across pieces needs no re-offer.
const LOOKAHEAD: u64 = 4096;

/// A volume registered with a [`VolumeMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VolumeId(usize);

/// A member of the set: the volume its first part is in and where that part's header starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberId {
    position: u64,
    header: u64,
}

/// A service block, such as a recovery record, by its volume and header offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceId {
    volume: VolumeId,
    header: u64,
}

/// Where a run of volume bytes belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Place {
    /// Contents of `member`, starting `offset` bytes into it.
    Member { member: MemberId, offset: u64 },
    /// Data of `service`, starting `offset` bytes into it.
    Service { service: ServiceId, offset: u64 },
    /// Header blocks, or bytes past the end-of-archive block.
    Header,
    /// Not placeable until more headers are known.
    Unknown,
}

/// `len` volume bytes from `start` that share one [`Place`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Segment {
    pub start: u64,
    pub len: u64,
    pub place: Place,
}

/// The checksum a member's header records for its contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberChecksum {
    Crc32(u32),
    /// Check with [`rar50::Blake2sp`].
    Blake2sp([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MappedMember {
    pub id: MemberId,
    pub name: Vec<u8>,
    /// The size of its contents.
    pub size: u64,
    /// None until the header of its last part is known, or when none is recorded.
    pub checksum: Option<MemberChecksum>,
    pub is_directory: bool,
}

/// Why the map stopped placing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopReason {
    /// The header at `offset` fails its checksum. Offering bytes there that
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
    FileEncryption {
        volume: VolumeId,
        offset: u64,
        name: Vec<u8>,
    },
    HeaderEncryption {
        volume: VolumeId,
    },
    /// The volume does not start with a RAR 5 signature: an SFX volume, an
    /// older format, or not RAR at all.
    NoSignature {
        volume: VolumeId,
    },
    /// Another volume already has this position in the set.
    DuplicateVolume {
        volume: VolumeId,
        position: u64,
    },
    InvalidHeader {
        volume: VolumeId,
        offset: u64,
    },
}

/// Where each byte of a RAR 5 volume set of stored members belongs, learnt
/// from header bytes offered in any order. Keeps only header bytes, and does
/// no I/O.
///
/// Every stop but [`StopReason::HeaderChecksum`] is permanent and freezes
/// the map: it takes in nothing more, and answers placement as it stood.
#[derive(Debug, Default)]
pub struct VolumeMap {
    volumes: Vec<Volume>,
    by_position: BTreeMap<u64, VolumeId>,
    stopped: Option<StopReason>,
}

#[derive(Debug, Default)]
struct Volume {
    name_hint: Option<String>,
    // Offered bytes at and past the cursor that the next header may need.
    pending: BTreeMap<u64, Vec<u8>>,
    // Where the next header starts; 0 until the signature is read.
    cursor: u64,
    main: Option<MainHeader>,
    blocks: Vec<Block>,
    // For each file block, once known, its member and the offset of its data in it.
    starts: Vec<Option<(MemberId, u64)>>,
    ended: bool,
    // The length of the header at the cursor, when it is damaged.
    damaged: Option<u64>,
}

impl VolumeMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a volume; `name_hint` is its file name, when the caller has one.
    pub fn add_volume(&mut self, name_hint: Option<&str>) -> VolumeId {
        self.volumes.push(Volume {
            name_hint: name_hint.map(str::to_owned),
            ..Volume::default()
        });
        VolumeId(self.volumes.len() - 1)
    }

    pub fn name_hint(&self, volume: VolumeId) -> Option<&str> {
        self.volumes[volume.0].name_hint.as_deref()
    }

    /// The volume's place in its set, counting the first as 0, once its main header is known.
    pub fn position(&self, volume: VolumeId) -> Option<u64> {
        self.volumes[volume.0].main.as_ref().map(position)
    }

    pub fn first_volume(&self) -> Option<VolumeId> {
        self.by_position.get(&0).copied()
    }

    pub fn last_volume(&self) -> Option<VolumeId> {
        self.volumes
            .iter()
            .position(|volume| {
                volume.main.as_ref().is_some_and(|main| !main.is_volume())
                    || volume
                        .blocks
                        .iter()
                        .any(|block| matches!(block, Block::End(end) if !end.has_next_volume()))
            })
            .map(VolumeId)
    }

    /// Why the map stopped, if it has: a permanent stop, or else the first volume with a damaged header.
    pub fn stop(&self) -> Option<StopReason> {
        self.stopped.clone().or_else(|| {
            self.volumes.iter().enumerate().find_map(|(index, volume)| {
                volume.damaged.map(|_| StopReason::HeaderChecksum {
                    volume: VolumeId(index),
                    offset: volume.cursor,
                })
            })
        })
    }

    /// How many offered bytes the map holds while it waits for the rest of their headers.
    pub fn held_bytes(&self) -> usize {
        self.volumes
            .iter()
            .flat_map(|volume| volume.pending.values())
            .map(Vec::len)
            .sum()
    }

    /// Where `len` bytes of `volume` from `offset` belong, in order.
    pub fn place(&self, volume: VolumeId, offset: u64, len: u64) -> Vec<Segment> {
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

    /// The ranges whose bytes the map needs before it can place more.
    pub fn needed(&self) -> Vec<(VolumeId, Range<u64>)> {
        if self.stopped.is_some() {
            return Vec::new();
        }
        let mut needed = Vec::new();
        for (index, volume) in self.volumes.iter().enumerate() {
            if volume.ended || volume.damaged.is_some() {
                continue;
            }
            let window = volume.window();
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
    /// complete, and returns the ranges that were unknown and now are placeable.
    pub fn offer(
        &mut self,
        volume: VolumeId,
        offset: u64,
        bytes: &[u8],
    ) -> Vec<(VolumeId, Range<u64>)> {
        if self.stopped.is_some() || self.volumes[volume.0].ended {
            return Vec::new();
        }
        let before: Vec<_> = (0..self.volumes.len())
            .map(|index| self.volumes[index].unknown())
            .collect();
        {
            let target = &mut self.volumes[volume.0];
            let skip = target.cursor.saturating_sub(offset);
            if skip < bytes.len() as u64 {
                insert(&mut target.pending, offset + skip, &bytes[skip as usize..]);
            }
        }
        self.advance(volume);
        self.resolve();
        if self.stopped.is_some() {
            for volume in &mut self.volumes {
                volume.pending.clear();
            }
        } else {
            let target = &mut self.volumes[volume.0];
            let window = target.window();
            let held = window.start..window.end.max(window.start + LOOKAHEAD);
            trim(
                &mut target.pending,
                if target.ended { window } else { held },
            );
        }
        let mut placeable = Vec::new();
        for (index, before) in before.iter().enumerate() {
            let volume = &self.volumes[index];
            for range in subtract(before, &volume.unknown()) {
                let end = if range.end == u64::MAX {
                    volume.cursor
                } else {
                    range.end
                };
                if range.start < end {
                    placeable.push((VolumeId(index), range.start..end));
                }
            }
        }
        placeable
    }

    /// Every member with at least one part known, in set order.
    pub fn members(&self) -> Vec<MappedMember> {
        let mut members: BTreeMap<MemberId, MappedMember> = BTreeMap::new();
        for id in self.by_position.values() {
            let volume = &self.volumes[id.0];
            for (block, start) in volume.blocks.iter().zip(&volume.starts) {
                let (Block::File(file), Some((member, _))) = (block, start) else {
                    continue;
                };
                let entry = members.entry(*member).or_insert_with(|| MappedMember {
                    id: *member,
                    name: file.name.clone(),
                    size: file.unpacked_size,
                    checksum: None,
                    is_directory: file.is_directory(),
                });
                if !file.is_split_after() {
                    entry.checksum = checksum(file);
                }
            }
        }
        members.into_values().collect()
    }

    pub fn service_name(&self, service: ServiceId) -> Option<&[u8]> {
        self.volumes[service.volume.0]
            .blocks
            .iter()
            .find_map(|block| match block {
                Block::Service(header) if header.block.offset as u64 == service.header => {
                    Some(&header.name[..])
                }
                _ => None,
            })
    }

    /// The volume as reading it whole describes it, once every header in it is
    /// known. It holds headers only: reading a member from it fails.
    pub fn archive(&self, volume: VolumeId) -> Option<crate::Archive> {
        let volume = &self.volumes[volume.0];
        let main = volume.main.as_ref().filter(|_| volume.ended)?;
        Some(crate::Archive::Rar50Plus(
            rar50::Archive::from_mapped_headers(main.clone(), volume.blocks.clone()),
        ))
    }

    fn place_at(&self, id: VolumeId, pos: u64) -> (u64, Place) {
        let volume = &self.volumes[id.0];
        if pos >= volume.cursor {
            let place = if volume.ended {
                Place::Header
            } else {
                Place::Unknown
            };
            return (u64::MAX, place);
        }
        let first_block = volume
            .blocks
            .first()
            .map_or(volume.cursor, |block| header_of(block).offset as u64);
        if pos < first_block {
            return (first_block, Place::Header);
        }
        let index = volume
            .blocks
            .partition_point(|block| span(header_of(block)).end <= pos);
        let block = &volume.blocks[index];
        let header = header_of(block);
        let data = header.data_range.start as u64..header.data_range.end as u64;
        if pos < data.start {
            return (data.start, Place::Header);
        }
        let place = match (block, volume.starts[index]) {
            (Block::File(_), Some((member, base))) => Place::Member {
                member,
                offset: base + (pos - data.start),
            },
            (Block::File(_), None) => Place::Unknown,
            (Block::Service(_), _) => Place::Service {
                service: ServiceId {
                    volume: id,
                    header: header.offset as u64,
                },
                offset: pos - data.start,
            },
            _ => Place::Header,
        };
        (data.end, place)
    }

    // Parses every header of `id` that its pending bytes complete.
    fn advance(&mut self, id: VolumeId) {
        while self.stopped.is_none() {
            let volume = &mut self.volumes[id.0];
            if volume.ended {
                return;
            }
            if volume.cursor == 0 {
                match contiguous(&volume.pending, 0, RAR50_SIGNATURE.len() as u64) {
                    Some(signature) if signature.len() == RAR50_SIGNATURE.len() => {
                        if signature != RAR50_SIGNATURE {
                            self.stop_with(StopReason::NoSignature { volume: id });
                            return;
                        }
                        volume.cursor = RAR50_SIGNATURE.len() as u64;
                        continue;
                    }
                    _ => return,
                }
            }
            let at = volume.cursor;
            let Some(prefix) = contiguous(&volume.pending, at, MIN_HEADER) else {
                return;
            };
            let len = match rar50::mapped_header_len(prefix) {
                None => return,
                Some(Ok(len)) => len,
                Some(Err(_)) => {
                    volume.damaged = Some(MIN_HEADER);
                    return;
                }
            };
            let header = match contiguous(&volume.pending, at, len as u64) {
                Some(header) if header.len() == len => header.to_vec(),
                _ => return,
            };
            let Ok(offset) = usize::try_from(at) else {
                self.stop_with(StopReason::InvalidHeader {
                    volume: id,
                    offset: at,
                });
                return;
            };
            match rar50::parse_mapped_block(header, offset, volume.main.is_none()) {
                Err(Error::Crc32Mismatch { .. }) => {
                    volume.damaged = Some(len as u64);
                    return;
                }
                Err(_) => {
                    self.stop_with(StopReason::InvalidHeader {
                        volume: id,
                        offset: at,
                    });
                    return;
                }
                Ok((block, next)) => {
                    volume.damaged = None;
                    if let Err(reason) = self.accept(id, block, at) {
                        self.stop_with(reason);
                        return;
                    }
                    self.volumes[id.0].cursor = next as u64;
                }
            }
        }
    }

    fn accept(&mut self, id: VolumeId, block: MappedBlock, at: u64) -> Result<(), StopReason> {
        match block {
            MappedBlock::HeaderEncryption => Err(StopReason::HeaderEncryption { volume: id }),
            MappedBlock::Main(main) => {
                if main.is_solid() {
                    return Err(StopReason::Solid { volume: id });
                }
                let position = position(&main);
                if self.by_position.contains_key(&position) {
                    return Err(StopReason::DuplicateVolume {
                        volume: id,
                        position,
                    });
                }
                self.by_position.insert(position, id);
                self.volumes[id.0].main = Some(main);
                Ok(())
            }
            MappedBlock::Block(block) => {
                let block = *block;
                if let Block::File(file) = &block {
                    let refused = if file.encrypted {
                        Some(StopReason::FileEncryption {
                            volume: id,
                            offset: at,
                            name: file.name.clone(),
                        })
                    } else if file.is_solid() {
                        Some(StopReason::Solid { volume: id })
                    } else if !file.is_stored() {
                        Some(StopReason::NotStored {
                            volume: id,
                            offset: at,
                            name: file.name.clone(),
                        })
                    } else {
                        None
                    };
                    if let Some(reason) = refused {
                        return Err(reason);
                    }
                }
                let volume = &mut self.volumes[id.0];
                volume.ended = matches!(block, Block::End(_));
                volume.blocks.push(block);
                volume.starts.push(None);
                Ok(())
            }
        }
    }

    // Places the file parts whose member is now known, earlier volumes first so chains resolve in one pass.
    fn resolve(&mut self) {
        let order: Vec<(u64, VolumeId)> =
            self.by_position.iter().map(|(&p, &id)| (p, id)).collect();
        for (position, id) in order {
            let continued = position
                .checked_sub(1)
                .and_then(|previous| self.by_position.get(&previous))
                .and_then(|previous| self.volumes[previous.0].continues_into_next());
            let volume = &mut self.volumes[id.0];
            let mut first_file = true;
            for (block, start) in volume.blocks.iter().zip(volume.starts.iter_mut()) {
                let Block::File(file) = block else {
                    continue;
                };
                let is_first = std::mem::replace(&mut first_file, false);
                if start.is_some() {
                    continue;
                }
                *start = if !file.is_split_before() {
                    Some((
                        MemberId {
                            position,
                            header: file.block.offset as u64,
                        },
                        0,
                    ))
                } else {
                    continued
                        .as_ref()
                        .filter(|(name, _, _)| is_first && *name == file.name)
                        .map(|&(_, member, offset)| (member, offset))
                };
            }
        }
    }

    fn stop_with(&mut self, reason: StopReason) {
        self.stopped.get_or_insert(reason);
    }
}

impl Volume {
    // The member its last file part continues into the next volume, with that
    // part's name and where the next part's data starts in the member.
    fn continues_into_next(&self) -> Option<(Vec<u8>, MemberId, u64)> {
        self.blocks
            .iter()
            .zip(&self.starts)
            .rev()
            .find_map(|(block, start)| match block {
                Block::File(file) => Some((file, *start)),
                _ => None,
            })
            .and_then(|(file, start)| {
                let (member, offset) = start.filter(|_| file.is_split_after())?;
                Some((file.name.clone(), member, offset + file.packed_size()))
            })
    }

    // Where the bytes the map waits on in this volume lie.
    fn window(&self) -> Range<u64> {
        if self.ended {
            return self.cursor..self.cursor;
        }
        if self.cursor == 0 {
            return 0..RAR50_SIGNATURE.len() as u64;
        }
        let len = self.damaged.unwrap_or_else(|| {
            contiguous(&self.pending, self.cursor, MIN_HEADER)
                .and_then(rar50::mapped_header_len)
                .and_then(Result::ok)
                .map_or(MIN_HEADER, |len| len as u64)
        });
        self.cursor..self.cursor + len
    }

    // The ranges not yet placeable, in order.
    fn unknown(&self) -> Vec<Range<u64>> {
        let mut unknown: Vec<Range<u64>> = self
            .blocks
            .iter()
            .zip(&self.starts)
            .filter_map(|(block, start)| match block {
                Block::File(file) if start.is_none() => {
                    let data = &file.block.data_range;
                    (!data.is_empty()).then_some(data.start as u64..data.end as u64)
                }
                _ => None,
            })
            .collect();
        if !self.ended {
            unknown.push(self.cursor..u64::MAX);
        }
        unknown
    }
}

fn position(main: &MainHeader) -> u64 {
    if main.is_volume() {
        main.volume_number.unwrap_or(0)
    } else {
        0
    }
}

fn checksum(file: &FileHeader) -> Option<MemberChecksum> {
    let hash = file
        .hash
        .as_ref()
        .filter(|hash| hash.hash_type == 0)
        .and_then(|hash| <[u8; 32]>::try_from(&hash.data[..]).ok());
    hash.map(MemberChecksum::Blake2sp)
        .or(file.data_crc32.map(MemberChecksum::Crc32))
}

fn header_of(block: &Block) -> &BlockHeader {
    match block {
        Block::File(file) | Block::Service(file) => &file.block,
        Block::End(end) => &end.block,
        Block::Unknown(block) => block,
    }
}

fn span(header: &BlockHeader) -> Range<u64> {
    header.offset as u64..header.data_range.end.max(header.offset) as u64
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
