//! Packed data a journal has let go of, made again from the file it was decoded to.
use super::files::{once_gone, read_at, relative_path, remove_if_present, remove_unused_dir};
use super::ledger::Age;
use super::ranges::Advance;
use super::{journals_removed, Shared, VolumeId};
use crate::codec::rar50::rebuild::{rebuild_block, BlockRecord};
use crate::crc32::crc32;
use crate::rar50::{BlockLog, LoggedMember};
use crate::volume_map::{MappedMember, MemberEncryption, MemberPart};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

// After the name of the first volume a file being decoded is followed in, for that file.
const DECODED_SUFFIX: &str = "-decoded";
// Packed bytes made again at a time, whatever part of them is read. A test's volumes are small.
const GROUP: u64 = if cfg!(test) { 64 << 10 } else { 1 << 20 };
// How many groups are made again at once for a read that goes on from the last, and how many
// stay in memory for the next.
const AHEAD: usize = if cfg!(test) { 3 } else { 16 };
const CACHED: usize = 2 * AHEAD;
const CIPHER_BLOCK: u64 = 16;

/// The file a volume's groups were decoded to, and how its packed data was coded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    // Under the output directory, once it is in place.
    output: PathBuf,
    // Another name for it, in the temporary directory, from before that.
    link: Option<PathBuf>,
    coding_version: u8,
    key: Option<([u8; 16], u8)>,
}

/// A run of volume bytes that the blocks in it give again.
#[derive(Debug, Clone)]
pub(super) struct Group {
    origin: Arc<Origin>,
    pub(super) range: Range<u64>,
    /// Newer than the volume bytes it was compared with.
    pub(super) age: Age,
    // What its blocks decoded to, and the CRC32 of that.
    pub(super) output: Range<u64>,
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
#[derive(Default)]
pub(super) struct Groups {
    pub(super) groups: Vec<Group>,
    records: Vec<u8>,
}

impl Groups {
    // Adds a group whose blocks' records are `records`.
    fn add(&mut self, mut group: Group, records: &[u8]) {
        let start = self.records.len() as u64;
        group.records = start..start + records.len() as u64;
        self.records.extend_from_slice(records);
        self.groups.push(group);
    }

    /// The groups, their records being in the journal from `at`.
    pub(super) fn recorded_at(self, at: u64) -> impl Iterator<Item = Group> {
        self.groups.into_iter().map(move |mut group| {
            group.records = at + group.records.start..at + group.records.end;
            group
        })
    }

    fn saved(&self) -> u64 {
        let given: u64 = self.groups.iter().map(|group| len_of(&group.range)).sum();
        given.saturating_sub(self.records.len() as u64)
    }

    /// The payload of a journal record, and where in it the groups' own records start.
    pub(super) fn to_payload(&self) -> io::Result<(Vec<u8>, u64)> {
        let mut out = Vec::new();
        let origin = &self.groups.first().expect("a group").origin;
        let link = origin.link.as_deref().unwrap_or(Path::new(""));
        for path in [&origin.output, link] {
            let path = crate::filename::native_bytes(path.as_os_str());
            let path = path.map_err(io::Error::other)?;
            put(&mut out, path.len() as u64);
            out.extend_from_slice(path);
        }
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
        let mut path = || {
            let len = usize::try_from(get(&mut rest)?).ok()?;
            let path = crate::filename::native_str(take(&mut rest, len)?).ok()?;
            relative_path(Path::new(path))
        };
        let (output, link) = (path()?, path()?);
        let &[coding_version, encrypted] = take(&mut rest, 2)? else {
            return None;
        };
        let salt = take(&mut rest, 16)?.try_into().ok()?;
        let &[kdf_count] = take(&mut rest, 1)? else {
            return None;
        };
        let origin = Arc::new(Origin {
            output,
            link: (link != Path::new("")).then_some(link),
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
                age: Age::OLDEST,
                output: from..to,
                crc: crc as u32,
                last_length: last_length as usize,
                skip: skip as usize,
                chain: take(&mut rest, CIPHER_BLOCK as usize)?.try_into().ok()?,
                records: records..records_end,
            });
        }
        let start = at + (payload.len() - rest.len()) as u64;
        let groups = Groups {
            groups,
            records: Vec::new(),
        };
        Some(groups.recorded_at(start).collect())
    }
}

/// `groups` with those let go of `earlier` and their records, one for each file.
pub(super) fn with_earlier(
    mut groups: Vec<Groups>,
    earlier: Vec<(Arc<Group>, Vec<u8>)>,
) -> Vec<Groups> {
    for (group, records) in earlier {
        let same = groups.iter().position(|groups| {
            let first = groups.groups.first();
            first.is_some_and(|first| first.origin == group.origin)
        });
        let same = same.unwrap_or_else(|| {
            groups.push(Groups::default());
            groups.len() - 1
        });
        groups[same].add((*group).clone(), &records);
    }
    groups
}

enum Crypt {
    Encrypt,
    Decrypt,
}

type Rebuilt = (Arc<Group>, Arc<Vec<u8>>);

/// The groups last made again.
#[derive(Default)]
pub(super) struct Cache {
    // The newest first.
    groups: Mutex<VecDeque<Rebuilt>>,
    // Held by the one that makes some ahead, as what several did would not fit.
    ahead: Mutex<()>,
}

impl Cache {
    fn get(&self, group: &Arc<Group>) -> Option<Arc<Vec<u8>>> {
        let groups = self.groups.lock().expect("rebuilt groups poisoned");
        let mut found = groups.iter().filter(|(found, _)| Arc::ptr_eq(found, group));
        found.next().map(|(_, bytes)| Arc::clone(bytes))
    }

    #[cfg(all(test, feature = "write"))]
    pub(super) fn ranges(&self) -> Vec<Range<u64>> {
        let groups = self.groups.lock().unwrap();
        let mut ranges: Vec<_> = groups
            .iter()
            .map(|(group, _)| group.range.clone())
            .collect();
        ranges.sort_by_key(|range| range.start);
        ranges
    }

    fn put(&self, group: &Arc<Group>, bytes: &Arc<Vec<u8>>) {
        let mut groups = self.groups.lock().expect("rebuilt groups poisoned");
        groups.push_front((Arc::clone(group), Arc::clone(bytes)));
        groups.truncate(CACHED);
    }
}

// A run of blocks to be one group, and the volume bytes it is to give.
struct Candidate<'a> {
    blocks: &'a [BlockRecord],
    range: Range<u64>,
    skip: usize,
    // Where in the volume the ciphertext before `range` is; `None` at the start of the member.
    chain_at: Option<u64>,
}

impl Candidate<'_> {
    fn packed_end(&self) -> u64 {
        self.blocks.last().map_or(0, |last| last.packed.end)
    }

    fn packed_len(&self) -> u64 {
        let first = self.blocks.first();
        self.packed_end() - first.map_or(0, |first| first.packed.start)
    }
}

// A volume whose journal is to let go, and what of it the decode was not past yet.
struct Following {
    id: VolumeId,
    parts: Vec<Part>,
    waits: Vec<(LoggedMember, u64)>,
}

struct Part {
    member: Arc<MappedMember>,
    logged: LoggedMember,
    part: MemberPart,
}

// The part of a member a volume has, to be made again and compared.
struct Decoded {
    member: Arc<MappedMember>,
    part: MemberPart,
    origin: Arc<Origin>,
    age: Age,
    before: Option<LetGoTo>,
}

// Where in a volume the last group let go of from memory ends, and its last ciphertext, which
// would take all of it to make again.
#[derive(Clone, Copy)]
struct LetGoTo {
    volume: VolumeId,
    end: u64,
    chain: [u8; CIPHER_BLOCK as usize],
}

// A member that is being decoded.
#[derive(Default)]
struct Stream {
    member: Option<Arc<MappedMember>>,
    // Those written that nothing was let go of for yet.
    blocks: Vec<BlockRecord>,
    // How far in its packed data they were looked at for what is held.
    looked: u64,
    let_go: Option<LetGoTo>,
}

// What a decode is at, and what was let go of for it.
struct Follower<'l> {
    log: &'l BlockLog,
    origins: Origins,
    streams: HashMap<LoggedMember, Stream>,
    // The volumes something was let go of from memory for, with how much their journals had of it.
    from_memory: HashMap<VolumeId, u64>,
}

// The files that volumes let go for.
#[derive(Default)]
struct Origins {
    by_member: HashMap<LoggedMember, Arc<Origin>>,
    // Whether a file could not be given another name, as some file systems can't.
    unlinkable: bool,
    // Whether the files are all where they stay.
    in_place: bool,
}

impl Shared {
    /// Lets each journal go of what `log` has a way to make again, once the decode is past its
    /// volume, until the decode ends.
    pub(super) fn let_go_as_decoded(&self, log: &BlockLog) {
        let mut following = Vec::new();
        let mut follower = Follower {
            log,
            origins: Origins::default(),
            streams: HashMap::new(),
            from_memory: HashMap::new(),
        };
        let (mut known, mut seen) = (0, 0);
        loop {
            let (now, ended) = log.wait(seen);
            seen = now;
            // What was let go of still reads back from what a failed decode left.
            if ended == Some(false) {
                return;
            }
            follower.origins.in_place = ended.is_some();
            for member in log.written() {
                // What can't be let go of stays held.
                let _ = self.let_go_held(&member, &mut follower);
            }
            let more = self.passed_from(known);
            known += more.len();
            following.extend(more);
            for mut volume in std::mem::take(&mut following) {
                if self.lock().closed {
                    return;
                }
                volume
                    .waits
                    .retain(|(member, packed)| !log.is_past(member, *packed));
                let is_ready = volume.waits.is_empty() && self.has_origins(&volume, &mut follower);
                if ended.is_none() && !is_ready {
                    following.push(volume);
                    continue;
                }
                // A journal that can't let go keeps all it has.
                let _ = self.let_go_volume(&volume, &mut follower);
                // There can be more volumes than there may be files open.
                let _ = self.lock().volumes[volume.id.index()].ledger.close();
            }
            if ended.is_some() {
                return;
            }
        }
    }

    // Lets go of what is held in memory of the blocks of `logged` that are written, but for the
    // last of them while more are to come.
    fn let_go_held(&self, logged: &LoggedMember, follower: &mut Follower<'_>) -> io::Result<()> {
        let stream = follower.streams.entry(logged.clone()).or_default();
        let written = follower.log.take_written(logged);
        // Decoded from its start again.
        if let (Some(first), Some(last)) = (written.first(), stream.blocks.last()) {
            if first.packed.start < last.packed.end {
                stream.blocks.clear();
                stream.looked = 0;
            }
        }
        stream.blocks.extend(written);
        if !self.rebuilds_packed() {
            stream.blocks.clear();
        }
        let Some(to) = stream.blocks.last().map(|block| block.packed.end) else {
            return Ok(());
        };
        let Some(member) = self.streamed(logged, to, &mut stream.member) else {
            return Ok(());
        };
        for part in &member.parts {
            let end = part.offset + part.len;
            let looked = stream.looked.max(part.offset);
            if looked >= end.min(to) {
                continue;
            }
            let part = Part {
                member: Arc::clone(&member),
                logged: logged.clone(),
                part: *part,
            };
            let Some(origin) = self.origin(&part, follower.log, &mut follower.origins) else {
                return Ok(());
            };
            let from = stream
                .blocks
                .partition_point(|block| block.packed.start < looked);
            let encrypted = origin.key.is_some();
            let mut candidates = candidates(&part.part, &stream.blocks[from..], encrypted);
            let is_past = to >= end || follower.log.is_past(logged, end);
            if !is_past
                && candidates
                    .last()
                    .is_some_and(|last| last.packed_len() < GROUP)
            {
                candidates.pop();
            }
            stream.looked = match candidates.last() {
                _ if is_past => end,
                Some(last) => last.packed_end(),
                None => return Ok(()),
            };
            let volume = part.part.volume;
            let age = {
                let ledger = &mut self.lock().volumes[volume.index()].ledger;
                candidates.retain(|candidate| !ledger.in_memory(&candidate.range).is_empty());
                ledger.compare()
            };
            if candidates.is_empty() {
                continue;
            }
            let groups = self.groups(
                &Decoded {
                    member: Arc::clone(&member),
                    part: part.part,
                    origin,
                    age,
                    before: stream.let_go,
                },
                candidates,
            )?;
            let Some(last) = groups.groups.last().map(|group| group.range.end) else {
                continue;
            };
            let mut chain = [0; CIPHER_BLOCK as usize];
            if encrypted {
                self.read_volume(volume, last - CIPHER_BLOCK, &mut chain)?;
            }
            #[cfg(test)]
            super::run_once(&self.during_let_go_held);
            let (outputs, journaled) = {
                let mut state = self.lock();
                if state.closed || state.is_released(volume) {
                    return Err(journals_removed());
                }
                state.volumes[volume.index()].ledger.let_go_groups(groups)?
            };
            if outputs.is_empty() {
                continue;
            }
            stream.blocks.retain(|block| {
                let mut outputs = outputs.iter();
                !outputs.any(|output| {
                    output.start <= block.output.start && block.output.end <= output.end
                })
            });
            *follower.from_memory.entry(volume).or_default() += journaled;
            // What is left between them would keep the whole of the write it came with in memory.
            let from = match stream.let_go {
                Some(before) if before.volume == volume => before.end,
                _ => part.part.volume_offset,
            };
            self.keep_in_memory(volume, from..last);
            stream.let_go = Some(LetGoTo {
                volume,
                end: last,
                chain,
            });
        }
        Ok(())
    }

    // The member that `logged` is, once the volumes that have it up to `packed` are known.
    fn streamed(
        &self,
        logged: &LoggedMember,
        packed: u64,
        known: &mut Option<Arc<MappedMember>>,
    ) -> Option<Arc<MappedMember>> {
        let reaches = |member: &MappedMember| {
            let last = member.parts.last();
            last.is_some_and(|last| last.offset + last.len >= packed)
        };
        if !known.as_ref().is_some_and(|member| reaches(member)) {
            let members = self.lock().headers().members();
            let member = members.into_iter().find(|member| {
                let first = member.parts.first();
                member.name == logged.name
                    && first.is_some_and(|first| first.volume_offset == logged.data_start)
            });
            *known = Some(Arc::new(member?));
        }
        known.clone()
    }

    // Moves what is held of `range` in memory to the journal.
    fn keep_in_memory(&self, id: VolumeId, range: Range<u64>) {
        let held = self.lock().volumes[id.index()].ledger.in_memory(&range);
        self.keep(id, held);
    }

    // The volumes the decode has read but for the first `known`, with the members in each.
    fn passed_from(&self, known: usize) -> Vec<Following> {
        let state = self.lock();
        let volumes = state.rest.iter().flat_map(|rest| rest.passed());
        let volumes: Vec<_> = volumes.skip(known).collect();
        if volumes.is_empty() {
            return Vec::new();
        }
        let mut following: Vec<_> = volumes
            .into_iter()
            .map(|id| Following {
                id,
                parts: Vec::new(),
                waits: Vec::new(),
            })
            .collect();
        for member in state.headers().members() {
            let Some(first) = member.parts.first() else {
                continue;
            };
            let logged = LoggedMember {
                name: member.name.clone(),
                data_start: first.volume_offset,
            };
            let is_mapped = state
                .outputs
                .member(member.id)
                .is_some_and(|member| member.ends);
            let member = Arc::new(member);
            for volume in &mut following {
                let parts = member.parts.iter();
                for part in parts.filter(|part| part.volume == volume.id) {
                    if is_mapped {
                        continue;
                    }
                    let end = part.offset + part.len;
                    volume.waits.push((logged.clone(), end));
                    volume.parts.push(Part {
                        member: Arc::clone(&member),
                        logged: logged.clone(),
                        part: *part,
                    });
                }
            }
        }
        following
    }

    // Whether each file the volume can be made again from has a name that stays.
    fn has_origins(&self, volume: &Following, follower: &mut Follower<'_>) -> bool {
        volume.parts.iter().all(|part| {
            self.origin(part, follower.log, &mut follower.origins);
            !follower.origins.unlinkable
        })
    }

    // What `part` is made again from; `None` where its member is not one that is.
    fn origin(&self, part: &Part, log: &BlockLog, origins: &mut Origins) -> Option<Arc<Origin>> {
        if let Some(origin) = origins.by_member.get(&part.logged) {
            return Some(Arc::clone(origin));
        }
        let coding_version = log.coding_version(&part.logged)?;
        let output = log.output(&part.logged.name)?;
        let mut link = None;
        if !origins.in_place {
            let set = self.lock().volumes[part.part.volume.index()]
                .ledger
                .identity();
            let number = origins.by_member.len();
            let name = PathBuf::from(format!("{set}{DECODED_SUFFIX}{number}"));
            // Its own name goes should the decode fail, and with it the data were there no other.
            let at = self.temporary.join(&name);
            let linked = std::fs::hard_link(&output.staged, &at)
                .or_else(|_| std::fs::hard_link(&output.path, &at));
            if linked.is_err() {
                origins.unlinkable = true;
                return None;
            }
            link = Some(name);
        }
        let key = match part.member.encryption {
            Some(MemberEncryption::Rar50 {
                salt, kdf_count, ..
            }) => Some((salt, kdf_count)),
            _ => None,
        };
        let origin = Arc::new(Origin {
            output: output.path.strip_prefix(&self.out_dir).ok()?.to_path_buf(),
            link,
            coding_version,
            key,
        });
        origins
            .by_member
            .insert(part.logged.clone(), Arc::clone(&origin));
        Some(origin)
    }

    // Replaces a volume's journal without the packed data that is made again, where that saves
    // half of what it has of it at least.
    fn let_go_volume(&self, volume: &Following, follower: &mut Follower<'_>) -> io::Result<()> {
        let id = volume.id;
        for part in &volume.parts {
            self.let_go_held(&part.logged, follower)?;
        }
        let mut saved = 0;
        if let Some(journaled) = follower.from_memory.remove(&id) {
            saved = journaled;
            // Its headers and the blocks that its ends cut.
            self.keep_in_memory(id, 0..u64::MAX);
        }
        #[cfg(test)]
        super::run_once(&self.before_let_go);
        let (age, seen) = {
            let ledger = &mut self.lock().volumes[id.index()].ledger;
            (ledger.compare(), ledger.version())
        };
        let mut journaled = saved;
        let mut let_go = Vec::new();
        for part in &volume.parts {
            let MemberPart { offset, len, .. } = part.part;
            let Some(stream) = follower.streams.get_mut(&part.logged) else {
                continue;
            };
            let starts_before = |to| move |block: &BlockRecord| block.packed.start < to;
            let from = stream.blocks.partition_point(starts_before(offset));
            let to = stream.blocks.partition_point(starts_before(offset + len));
            let blocks: Vec<_> = stream.blocks.drain(from..to).collect();
            if !self.rebuilds_packed() {
                return Ok(());
            }
            let Some(origin) = self.origin(part, follower.log, &mut follower.origins) else {
                continue;
            };
            let mut candidates = candidates(&part.part, &blocks, origin.key.is_some());
            {
                let ledger = &self.lock().volumes[id.index()].ledger;
                let start = part.part.volume_offset;
                journaled += ledger.kept_len(&(start..start + len));
                candidates.retain(|candidate| !ledger.has_let_go(&candidate.range));
            }
            let groups = self.groups(
                &Decoded {
                    member: Arc::clone(&part.member),
                    part: part.part,
                    origin,
                    age,
                    before: None,
                },
                candidates,
            )?;
            saved += groups.saved();
            if !groups.groups.is_empty() {
                let_go.push(groups);
            }
        }
        if saved == 0 || saved < journaled.div_ceil(2) {
            return Ok(());
        }
        #[cfg(test)]
        super::run_once(&self.during_let_go);
        let landing = self.lock().volumes[id.index()].ledger.landing();
        let _alone = landing.write().expect("mapped extraction lock poisoned");
        let journal = {
            let mut state = self.lock();
            if state.is_released(id) {
                return Err(journals_removed());
            }
            state.volumes[id.index()].ledger.without(seen, let_go)?
        };
        // Written with the set's lock free, as the other volumes go on.
        let Some((let_go, journal)) = journal else {
            return Ok(());
        };
        let journal = journal.write()?;
        let mut state = self.lock();
        if state.is_released(id) {
            return journal.discard();
        }
        state.volumes[id.index()]
            .ledger
            .let_go(seen, let_go, journal)
    }

    /// Removes the names that files being decoded were given, once nothing needs them to be
    /// made again.
    pub(super) fn remove_decoded_links(&self) -> io::Result<()> {
        let ours: HashSet<_> = {
            let state = self.lock();
            let volumes = state.volumes.iter();
            volumes.map(|volume| volume.ledger.identity()).collect()
        };
        let entries = match once_gone(|| std::fs::read_dir(&self.temporary)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let split = name
                .to_str()
                .and_then(|name| name.split_once(DECODED_SUFFIX));
            if split.is_some_and(|(volume, _)| ours.contains(volume)) {
                remove_if_present(&entry.path())?;
            }
        }
        remove_unused_dir(&self.temporary);
        Ok(())
    }

    // The file by whichever of its names it has. It is in place before it loses the other.
    fn open_origin(&self, origin: &Origin) -> io::Result<File> {
        let link = origin.link.as_ref().map(|link| self.temporary.join(link));
        if let Some(Ok(file)) = link.map(File::open) {
            return Ok(file);
        }
        File::open(self.out_dir.join(&origin.output))
    }

    fn groups(&self, decoded: &Decoded, candidates: Vec<Candidate<'_>>) -> io::Result<Groups> {
        let output = self.open_origin(&decoded.origin)?;
        let (made, _) = crate::parallel::map_prefix(candidates, |candidate| {
            let made = self.group(decoded, &candidate, &output);
            // One that can't be made again stays, and the others go on.
            Ok::<_, std::convert::Infallible>(made.ok().flatten())
        });
        let mut groups = Groups::default();
        for (group, records) in made.into_iter().flatten() {
            groups.add(group, &records);
        }
        Ok(groups)
    }

    // The group of `candidate`, if it gives again what its volume has there.
    fn group(
        &self,
        decoded: &Decoded,
        candidate: &Candidate<'_>,
        output: &File,
    ) -> io::Result<Option<(Group, Vec<u8>)>> {
        let (Some(first), Some(last)) = (candidate.blocks.first(), candidate.blocks.last()) else {
            return Ok(None);
        };
        let mut chain = [0; CIPHER_BLOCK as usize];
        let volume = decoded.part.volume;
        let is_before = |before: &LetGoTo| {
            let end = candidate.chain_at.map(|at| at + CIPHER_BLOCK);
            before.volume == volume && Some(before.end) == end
        };
        match (candidate.chain_at, decoded.member.encryption) {
            (Some(at), Some(_)) => match decoded.before.filter(is_before) {
                Some(before) => chain = before.chain,
                None => self.read_volume(volume, at, &mut chain)?,
            },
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
            age: decoded.age,
            output: from,
            crc: crc32(&contents),
            last_length: first.last_length,
            skip: candidate.skip,
            chain,
            records: 0..0,
        };
        let mut received = vec![0; len_of(&group.range) as usize];
        self.read_volume(volume, group.range.start, &mut received)?;
        // Many blocks can be decrypted at once, and only one encrypted.
        self.crypt(Crypt::Decrypt, &group, &mut received)?;
        let same = Self::make_packed(&group, &records, &contents)? == received;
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
        let bytes = match self.rebuilt.get(group) {
            Some(bytes) => bytes,
            None => self.rebuild(journal, group)?,
        };
        let from = (at - group.range.start) as usize;
        out.copy_from_slice(&bytes[from..from + out.len()]);
        Ok(())
    }

    fn rebuild(&self, journal: &File, group: &Arc<Group>) -> io::Result<Arc<Vec<u8>>> {
        let mut records = vec![0; len_of(&group.records) as usize];
        read_at(journal, &mut records, group.records.start)?;
        let contents = self.contents_of(group)?;
        let bytes = Arc::new(self.make_again(group, &records, &contents)?);
        self.rebuilt.put(group, &bytes);
        Ok(bytes)
    }

    /// Makes several groups again at once for a read of `range` that goes on from one before
    /// it, for the reads that are to follow. To be called with no lock held, as other work can
    /// run on this thread meanwhile.
    pub(super) fn rebuild_ahead(&self, id: VolumeId, range: Range<u64>) {
        let (before, mut groups) = self.lock().volumes[id.index()]
            .ledger
            .groups_from(range.start, AHEAD);
        let is_cached = |group: &Arc<Group>| self.rebuilt.get(group).is_some();
        let Some(first) = groups.iter().position(|group| !is_cached(group)) else {
            return;
        };
        let goes_on = first > 0 || before.is_some_and(|before| is_cached(&before));
        if goes_on && groups[first].range.start < range.end {
            self.rebuild_all(id, groups.split_off(first));
        }
    }

    // What can't be made again is for the read of it to say.
    fn rebuild_all(&self, id: VolumeId, mut groups: Vec<Arc<Group>>) {
        let Ok(_alone) = self.rebuilt.ahead.try_lock() else {
            return;
        };
        let Ok(journal) = self.lock().volumes[id.index()].ledger.journal_file() else {
            return;
        };
        groups.retain(|group| self.rebuilt.get(group).is_none());
        crate::parallel::map_prefix(groups, |group| self.rebuild(&journal, &group).map(drop));
    }

    /// The groups an earlier run left in the journal of `id`, by where each of `payloads` starts,
    /// but for those whose file no longer has what they were decoded to.
    pub(super) fn groups_left(
        &self,
        id: VolumeId,
        payloads: Vec<Range<u64>>,
    ) -> HashMap<u64, Vec<Group>> {
        let left = payloads.into_iter().map(|at| {
            let payload = self.lock().volumes[id.index()].ledger.payload(&at);
            let groups = payload.ok();
            let groups = groups.and_then(|payload| Groups::from_payload(&payload, at.start));
            let mut groups = groups.unwrap_or_default();
            groups.retain(|group| self.contents_of(group).is_ok());
            (at.start, groups)
        });
        left.collect()
    }

    // What the blocks of `group` decoded to, if its file still has that.
    fn contents_of(&self, group: &Group) -> io::Result<Vec<u8>> {
        let file = self.open_origin(&group.origin)?;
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

    // The packed data of `group`, before any encryption.
    fn make_packed(group: &Group, records: &[u8], contents: &[u8]) -> io::Result<Vec<u8>> {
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
        Ok(packed)
    }

    fn make_again(&self, group: &Group, records: &[u8], contents: &[u8]) -> io::Result<Vec<u8>> {
        let mut packed = Self::make_packed(group, records, contents)?;
        self.crypt(Crypt::Encrypt, group, &mut packed)?;
        Ok(packed)
    }

    #[cfg(feature = "encryption")]
    fn crypt(&self, way: Crypt, group: &Group, data: &mut [u8]) -> io::Result<()> {
        use crate::stored_copy::CbcDecrypt;

        let Some((salt, kdf_count)) = group.origin.key else {
            return Ok(());
        };
        let password = self.password.as_ref();
        let password = password.ok_or_else(|| io::Error::other(crate::Error::NeedPassword))?;
        let keys = self.keys.rar50(password.bytes(), salt, kdf_count);
        let key = keys.map_err(io::Error::other)?.key;
        let cipher = crate::crypto::rar50::Rar50Cipher::new(key, group.chain);
        match way {
            Crypt::Encrypt => cipher.encrypt_from(group.chain, data),
            Crypt::Decrypt => cipher.decrypt_from(group.chain, data),
        }
        Ok(())
    }

    #[cfg(not(feature = "encryption"))]
    fn crypt(&self, _: Crypt, group: &Group, _: &mut [u8]) -> io::Result<()> {
        match group.origin.key {
            Some(_) => Err(io::Error::other(crate::Error::NeedPassword)),
            None => Ok(()),
        }
    }

    /// Puts back in the journals all that was let go of, before a file it is made from goes.
    pub(super) fn take_back_let_go(&self) -> io::Result<()> {
        let volumes = self.lock().volumes.len();
        for id in (0..volumes).map(VolumeId::from_index) {
            loop {
                let next = self.lock().volumes[id.index()].ledger.next_let_go(GROUP);
                if let Some(next) = next {
                    let (_, groups) = self.lock().volumes[id.index()]
                        .ledger
                        .groups_from(next.start, AHEAD);
                    let first = groups.first();
                    if first.is_some_and(|first| self.rebuilt.get(first).is_none()) {
                        self.rebuild_all(id, groups);
                    }
                }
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
