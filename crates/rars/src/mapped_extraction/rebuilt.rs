//! Packed data a journal has let go of, made again from the file it was decoded to.
use super::files::{read_at, relative_path};
use super::ledger::Age;
use super::ranges::Advance;
use super::{journals_removed, Shared, VolumeId};
use crate::codec::rar50::rebuild::{rebuild_block, BlockRecord};
use crate::crc32::crc32;
use crate::rar50::{BlockLog, LoggedMember};
use crate::volume_map::{MappedMember, MemberEncryption, MemberPart};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

// Packed bytes made again at a time, whatever part of them is read.
const GROUP: u64 = 1 << 20;
// How many groups stay in memory for the next read, which is often of the same one. A test's
// whole set would fit.
#[cfg(not(test))]
const CACHED: usize = 8;
#[cfg(test)]
const CACHED: usize = 1;
const CIPHER_BLOCK: u64 = 16;

/// The file a volume's groups were decoded to, and how its packed data was coded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    // Under the output directory.
    output: PathBuf,
    coding_version: u8,
    key: Option<([u8; 16], u8)>,
}

/// A run of volume bytes that the blocks in it give again.
#[derive(Debug)]
pub(super) struct Group {
    origin: Arc<Origin>,
    pub(super) range: Range<u64>,
    // What its blocks decoded to, and the CRC32 of that.
    output: Range<u64>,
    crc: u32,
    last_length: usize,
    // How much of the first block comes before `range`.
    skip: usize,
    // The ciphertext before `range`, where it is encrypted.
    chain: [u8; CIPHER_BLOCK as usize],
    // Where its blocks' records are in the journal.
    pub(super) records: Range<u64>,
}

impl Advance for Arc<Group> {
    fn advance(&self, _: u64) -> Self {
        Arc::clone(self)
    }
}

/// The groups a volume has of one file, with where in `records` each one's are.
pub(super) struct Groups {
    pub(super) groups: Vec<Group>,
    records: Vec<u8>,
}

impl Groups {
    fn saved(&self) -> u64 {
        let given: u64 = self.groups.iter().map(|group| len_of(&group.range)).sum();
        given.saturating_sub(self.records.len() as u64)
    }

    /// The payload of a journal record, and where in it the groups' own records start.
    pub(super) fn to_payload(&self) -> io::Result<(Vec<u8>, u64)> {
        let mut out = Vec::new();
        let origin = &self.groups.first().expect("a group").origin;
        let path = crate::filename::native_bytes(origin.output.as_os_str());
        let path = path.map_err(io::Error::other)?;
        put(&mut out, path.len() as u64);
        out.extend_from_slice(path);
        out.push(origin.coding_version);
        let (salt, kdf_count) = origin.key.unwrap_or_default();
        out.push(u8::from(origin.key.is_some()));
        out.extend_from_slice(&salt);
        out.push(kdf_count);
        put(&mut out, self.groups.len() as u64);
        for group in &self.groups {
            for number in [
                group.range.start,
                group.range.end,
                group.output.start,
                group.output.end,
                u64::from(group.crc),
                group.last_length as u64,
                group.skip as u64,
                group.records.start,
                group.records.end,
            ] {
                put(&mut out, number);
            }
            out.extend_from_slice(&group.chain);
        }
        let start = out.len() as u64;
        out.extend_from_slice(&self.records);
        Ok((out, start))
    }

    /// The groups in `payload`, whose journal has it from `at`.
    pub(super) fn from_payload(payload: &[u8], at: u64) -> Option<Vec<Group>> {
        let mut rest = payload;
        let len = usize::try_from(get(&mut rest)?).ok()?;
        let path = crate::filename::native_str(take(&mut rest, len)?).ok()?;
        let output = relative_path(Path::new(path))?;
        let &[coding_version, encrypted] = take(&mut rest, 2)? else {
            return None;
        };
        let salt = take(&mut rest, 16)?.try_into().ok()?;
        let &[kdf_count] = take(&mut rest, 1)? else {
            return None;
        };
        let origin = Arc::new(Origin {
            output,
            coding_version,
            key: (encrypted != 0).then_some((salt, kdf_count)),
        });
        let count = get(&mut rest)?;
        let mut groups = Vec::new();
        for _ in 0..count {
            let mut numbers = [0; 9];
            for number in &mut numbers {
                *number = get(&mut rest)?;
            }
            let [start, end, from, to, crc, last_length, skip, records, records_end] = numbers;
            groups.push(Group {
                origin: Arc::clone(&origin),
                range: start..end,
                output: from..to,
                crc: crc as u32,
                last_length: last_length as usize,
                skip: skip as usize,
                chain: take(&mut rest, CIPHER_BLOCK as usize)?.try_into().ok()?,
                records: records..records_end,
            });
        }
        let start = at + (payload.len() - rest.len()) as u64;
        for group in &mut groups {
            group.records = start + group.records.start..start + group.records.end;
        }
        Some(groups)
    }
}

/// The groups last made again, the newest first.
pub(super) type Cache = Mutex<VecDeque<(Arc<Group>, Arc<Vec<u8>>)>>;

// A run of blocks to be one group, and the volume bytes it is to give.
struct Candidate<'a> {
    blocks: &'a [BlockRecord],
    range: Range<u64>,
    skip: usize,
    // Where in the volume the ciphertext before `range` is; `None` at the start of the member.
    chain_at: Option<u64>,
}

// A member that was decoded, and what its packed data is made again from.
struct Decoded {
    member: MappedMember,
    blocks: Vec<BlockRecord>,
    origin: Arc<Origin>,
}

impl Shared {
    /// Lets the journals go of the packed data that `log` has a way to make again from `outputs`,
    /// each a member's name and the file it was extracted to.
    pub(super) fn let_go_decoded(&self, log: &BlockLog, outputs: &[(Vec<u8>, PathBuf)]) {
        let members = {
            let state = self.lock();
            if !state.phase.has_journals() {
                return;
            }
            state.headers().members()
        };
        #[cfg(test)]
        super::run_once(&self.before_let_go);
        let mut packed: BTreeMap<VolumeId, u64> = BTreeMap::new();
        for part in members.iter().flat_map(|member| &member.parts) {
            *packed.entry(part.volume).or_default() += part.len;
        }
        let decoded: Vec<_> = members
            .into_iter()
            .filter_map(|member| self.decoded(member, log, outputs))
            .collect();
        for (id, packed) in packed {
            // A journal that can't let go keeps all it has.
            let _ = self.let_go_volume(id, packed, &decoded);
            // There can be more volumes than there may be files open.
            let _ = self.lock().volumes[id.index()].ledger.close();
        }
    }

    fn decoded(
        &self,
        member: MappedMember,
        log: &BlockLog,
        outputs: &[(Vec<u8>, PathBuf)],
    ) -> Option<Decoded> {
        let logged = log.take(&LoggedMember {
            name: member.name.clone(),
            data_start: member.parts.first()?.volume_offset,
        })?;
        let (_, output) = outputs
            .iter()
            .rev()
            .find(|(name, _)| *name == member.name)?;
        let key = match member.encryption {
            Some(MemberEncryption::Rar50 {
                salt, kdf_count, ..
            }) => Some((salt, kdf_count)),
            _ => None,
        };
        let origin = Origin {
            output: output.strip_prefix(&self.out_dir).ok()?.to_path_buf(),
            coding_version: logged.coding_version,
            key,
        };
        Some(Decoded {
            member,
            blocks: logged.blocks,
            origin: Arc::new(origin),
        })
    }

    // Replaces the packed data in a volume's journal, where that saves half of it at least.
    fn let_go_volume(&self, id: VolumeId, packed: u64, decoded: &[Decoded]) -> io::Result<()> {
        let seen = self.lock().volumes[id.index()].ledger.version();
        let mut saved = 0;
        let mut let_go = Vec::new();
        for decoded in decoded {
            for part in decoded.member.parts.iter().filter(|part| part.volume == id) {
                let groups = self.groups(decoded, part)?;
                saved += groups.saved();
                if !groups.groups.is_empty() {
                    let_go.push(groups);
                }
            }
        }
        if saved == 0 || saved < packed.div_ceil(2) {
            return Ok(());
        }
        #[cfg(test)]
        super::run_once(&self.during_let_go);
        let landing = self.lock().volumes[id.index()].ledger.landing();
        let _alone = landing.write().expect("mapped extraction lock poisoned");
        let mut state = self.lock();
        if state.is_released(id) {
            return Err(journals_removed());
        }
        state.volumes[id.index()].ledger.let_go(seen, let_go)
    }

    fn groups(&self, decoded: &Decoded, part: &MemberPart) -> io::Result<Groups> {
        let candidates = candidates(part, &decoded.blocks, decoded.origin.key.is_some());
        let output = File::open(self.out_dir.join(&decoded.origin.output))?;
        let (made, _) = crate::parallel::map_prefix(candidates, |candidate| {
            let made = self.group(decoded, part, &candidate, &output);
            // One that can't be made again stays, and the others go on.
            Ok::<_, std::convert::Infallible>(made.ok().flatten())
        });
        let mut groups = Groups {
            groups: Vec::new(),
            records: Vec::new(),
        };
        for (mut group, records) in made.into_iter().flatten() {
            let start = groups.records.len() as u64;
            group.records = start..start + records.len() as u64;
            groups.records.extend_from_slice(&records);
            groups.groups.push(group);
        }
        Ok(groups)
    }

    // The group of `candidate`, if it gives again what its volume has there.
    fn group(
        &self,
        decoded: &Decoded,
        part: &MemberPart,
        candidate: &Candidate<'_>,
        output: &File,
    ) -> io::Result<Option<(Group, Vec<u8>)>> {
        let (Some(first), Some(last)) = (candidate.blocks.first(), candidate.blocks.last()) else {
            return Ok(None);
        };
        let mut chain = [0; CIPHER_BLOCK as usize];
        match (candidate.chain_at, decoded.member.encryption) {
            (Some(at), Some(_)) => self.read_volume(part.volume, at, &mut chain)?,
            (None, Some(MemberEncryption::Rar50 { iv, .. })) => chain = iv,
            _ => {}
        }
        let from = first.output.start..last.output.end;
        let mut contents = vec![0; len_of(&from) as usize];
        read_at(output, &mut contents, from.start)?;
        let mut records = Vec::new();
        for block in candidate.blocks {
            put(&mut records, len_of(&block.output));
            put(&mut records, block.bytes.len() as u64);
            records.extend_from_slice(&block.bytes);
        }
        let group = Group {
            origin: Arc::clone(&decoded.origin),
            range: candidate.range.clone(),
            output: from,
            crc: crc32(&contents),
            last_length: first.last_length,
            skip: candidate.skip,
            chain,
            records: 0..0,
        };
        let mut received = vec![0; len_of(&group.range) as usize];
        self.read_volume(part.volume, group.range.start, &mut received)?;
        let same = self.make_again(&group, &records, &contents)? == received;
        Ok(same.then_some((group, records)))
    }

    /// Fills `out` with the volume bytes from `at` on, all of them in `group`.
    pub(super) fn read_rebuilt(
        &self,
        journal: &File,
        group: &Arc<Group>,
        at: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let cached = {
            let cache = self.rebuilt.lock().expect("rebuilt groups poisoned");
            let mut cached = cache
                .iter()
                .filter(|(cached, _)| Arc::ptr_eq(cached, group));
            cached.next().map(|(_, bytes)| Arc::clone(bytes))
        };
        let bytes = match cached {
            Some(bytes) => bytes,
            None => {
                let mut records = vec![0; len_of(&group.records) as usize];
                read_at(journal, &mut records, group.records.start)?;
                let contents = self.contents_of(group)?;
                let bytes = Arc::new(self.make_again(group, &records, &contents)?);
                let mut cache = self.rebuilt.lock().expect("rebuilt groups poisoned");
                cache.push_front((Arc::clone(group), Arc::clone(&bytes)));
                cache.truncate(CACHED);
                bytes
            }
        };
        let from = (at - group.range.start) as usize;
        out.copy_from_slice(&bytes[from..from + out.len()]);
        Ok(())
    }

    /// The groups an earlier run left in the journal of `id` at `payloads`, but for those whose
    /// file no longer has what they were decoded to.
    pub(super) fn groups_left(&self, id: VolumeId, payloads: &[Range<u64>]) -> Vec<Group> {
        let mut left = Vec::new();
        for at in payloads {
            let payload = self.lock().volumes[id.index()].ledger.payload(at);
            let groups = payload.ok().and_then(|payload| {
                let groups = Groups::from_payload(&payload, at.start)?;
                Some(groups)
            });
            left.extend(groups.into_iter().flatten());
        }
        left.retain(|group| self.contents_of(group).is_ok());
        left
    }

    // What the blocks of `group` decoded to, if its file still has that.
    fn contents_of(&self, group: &Group) -> io::Result<Vec<u8>> {
        let file = File::open(self.out_dir.join(&group.origin.output))?;
        let mut contents = vec![0; len_of(&group.output) as usize];
        read_at(&file, &mut contents, group.output.start)?;
        if crc32(&contents) != group.crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an extracted file a volume is read back from has changed",
            ));
        }
        Ok(contents)
    }

    fn make_again(&self, group: &Group, records: &[u8], contents: &[u8]) -> io::Result<Vec<u8>> {
        let malformed = || io::Error::new(io::ErrorKind::InvalidData, "a journal is malformed");
        let mut rest = records;
        let mut packed = Vec::new();
        let mut last_length = group.last_length;
        let mut at = 0;
        while !rest.is_empty() {
            let len = get(&mut rest).ok_or_else(malformed)? as usize;
            let size = get(&mut rest).ok_or_else(malformed)? as usize;
            let record = take(&mut rest, size).ok_or_else(malformed)?;
            let output = contents.get(at..at + len).ok_or_else(malformed)?;
            let version = group.origin.coding_version;
            let block = rebuild_block(record, version, &mut last_length, output);
            packed.extend_from_slice(&block.map_err(io::Error::other)?);
            at += len;
        }
        let end = group.skip + len_of(&group.range) as usize;
        if packed.len() < end {
            return Err(malformed());
        }
        packed.truncate(end);
        packed.drain(..group.skip);
        if let Some((salt, kdf_count)) = group.origin.key {
            self.encrypt(&mut packed, salt, kdf_count, group.chain)?;
        }
        Ok(packed)
    }

    #[cfg(feature = "encryption")]
    fn encrypt(
        &self,
        data: &mut [u8],
        salt: [u8; 16],
        kdf_count: u8,
        chain: [u8; 16],
    ) -> io::Result<()> {
        let password = self.password.as_ref();
        let password = password.ok_or_else(|| io::Error::other(crate::Error::NeedPassword))?;
        let keys = self.keys.rar50(password.bytes(), salt, kdf_count);
        let key = keys.map_err(io::Error::other)?.key;
        crate::crypto::rar50::Rar50Cipher::new(key, chain).encrypt_from(chain, data);
        Ok(())
    }

    #[cfg(not(feature = "encryption"))]
    fn encrypt(&self, _: &mut [u8], _: [u8; 16], _: u8, _: [u8; 16]) -> io::Result<()> {
        Err(io::Error::other(crate::Error::NeedPassword))
    }

    /// Puts back in the journals all that was let go of, before a file it is made from goes.
    pub(super) fn take_back_let_go(&self) -> io::Result<()> {
        let volumes = self.lock().volumes.len();
        for id in (0..volumes).map(VolumeId::from_index) {
            loop {
                let landing = self.lock().volumes[id.index()].ledger.landing();
                let _alone = landing.write().expect("mapped extraction lock poisoned");
                let next = self.lock().volumes[id.index()].ledger.next_let_go(GROUP);
                let Some(range) = next else {
                    self.lock().volumes[id.index()].ledger.took_back()?;
                    break;
                };
                let mut bytes = vec![0; len_of(&range) as usize];
                self.read_volume(id, range.start, &mut bytes)?;
                self.journal(id, &bytes, |ledger| {
                    ledger.journal(range.start, &bytes, Age::OLDEST)
                })?;
            }
        }
        Ok(())
    }
}

// Runs of blocks with nothing between them, each of `GROUP` packed bytes or a little more, and
// for ciphertext the whole cipher blocks in them.
fn candidates<'a>(
    part: &MemberPart,
    blocks: &'a [BlockRecord],
    encrypted: bool,
) -> Vec<Candidate<'a>> {
    let end = part.offset + part.len;
    let from = blocks.partition_point(|block| block.packed.start < part.offset);
    let to = blocks.partition_point(|block| block.packed.end <= end);
    let mut rest = &blocks[from.min(to)..to];
    let mut candidates = Vec::new();
    while let Some(first) = rest.first() {
        let full = first.packed.start + GROUP;
        let ends = rest
            .windows(2)
            .position(|pair| {
                pair[0].packed.end >= full || pair[1].packed.start != pair[0].packed.end
            })
            .map_or(rest.len(), |last| last + 1);
        let (blocks, after) = rest.split_at(ends);
        rest = after;
        let mut packed = first.packed.start..blocks[ends - 1].packed.end;
        let mut chain_at = None;
        if encrypted {
            packed.start = packed.start.next_multiple_of(CIPHER_BLOCK);
            // The ciphertext before it has to be in this volume too.
            if packed.start != 0 && packed.start < part.offset + CIPHER_BLOCK {
                packed.start += CIPHER_BLOCK;
            }
            packed.end = packed.end / CIPHER_BLOCK * CIPHER_BLOCK;
        }
        if packed.start >= packed.end {
            continue;
        }
        let in_volume = |offset: u64| part.volume_offset + (offset - part.offset);
        if packed.start != 0 {
            chain_at = encrypted.then(|| in_volume(packed.start - CIPHER_BLOCK));
        }
        candidates.push(Candidate {
            blocks,
            skip: (packed.start - first.packed.start) as usize,
            range: in_volume(packed.start)..in_volume(packed.end),
            chain_at,
        });
    }
    candidates
}

fn len_of(range: &Range<u64>) -> u64 {
    range.end - range.start
}

fn put(out: &mut Vec<u8>, number: u64) {
    let mut left = number;
    while left >= 0x80 {
        out.push(left as u8 | 0x80);
        left >>= 7;
    }
    out.push(left as u8);
}

fn get(from: &mut &[u8]) -> Option<u64> {
    let mut number = 0;
    for shift in (0..64).step_by(7) {
        let &byte = take(from, 1)?.first()?;
        number |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(number);
        }
    }
    None
}

fn take<'a>(from: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (taken, rest) = from.split_at_checked(len)?;
    *from = rest;
    Some(taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_of_ciphertext_never_needs_what_comes_before_its_volume() {
        let part = MemberPart {
            volume: VolumeId::from_index(1),
            volume_offset: 50,
            offset: 1000,
            len: 5000,
            crc32: None,
        };
        let block = |packed: Range<u64>| BlockRecord {
            packed,
            output: 0..1,
            last_length: 0,
            bytes: Vec::new(),
        };
        for start in 990..1040 {
            let blocks = [block(start..3000), block(3000..5990), block(5990..6100)];
            let groups = candidates(&part, &blocks, true);

            let whole = if start < 1000 { 3000 } else { start };
            let [group] = &groups[..] else {
                panic!("one group from {start}");
            };
            let first = group.range.start - 50 + 1000;
            assert_eq!(group.chain_at, Some(group.range.start - 16));
            assert!(group.range.start >= 50 + 16);
            assert_eq!(first, whole + group.skip as u64);
            assert_eq!(
                (first % 16, group.range.end),
                (0, 50 + 5990 / 16 * 16 - 1000)
            );
        }
    }
}
