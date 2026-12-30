use super::files::{once_gone, remove_if_present};
use super::ranges::RangeSet;
use super::{MappedMember, MemberId, Shared, VolumeId};
use crate::crc32::crc32_combine;
use crate::output_staging::with_create_mode;
use crate::volume_map::MemberPart;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

/// A member's output, by its generation.
pub(super) type Target = (MemberId, u64);

/// The members a mapped set knows, and the output of each. It knows nothing of where their bytes
/// come from, or of where an output goes once it is verified.
#[derive(Default)]
pub(super) struct Outputs {
    pub(super) known: Vec<MappedMember>,
    pub(super) by_id: HashMap<MemberId, usize>,
    pub(super) by_member: BTreeMap<MemberId, Output>,
    // Members whose temporary name has been looked for, so a restart finds their outputs.
    pub(super) looked: HashSet<MemberId>,
}

#[derive(Default)]
pub(super) struct Output {
    pub(super) path: Option<PathBuf>,
    pub(super) file: Option<Arc<File>>,
    // Where `extract_rest` put the member, which its volumes read back from and nothing here removes.
    pub(super) extracted: Option<PathBuf>,
    pub(super) written: RangeSet,
    // The CRC32 of each write by member offset, while no two overlap.
    pub(super) crcs: Option<BTreeMap<u64, (u64, u32)>>,
    pub(super) checked_parts: usize,
    // The parts that failed their CRC32, and whether each was written to since.
    pub(super) bad_parts: Vec<(MemberPart, bool)>,
    pub(super) state: OutputState,
    // Written to while it was being verified.
    pub(super) dirty: bool,
    // Whole, and failed to verify. A repair takes many writes, so none of them verifies it again.
    pub(super) refused: Option<Failure>,
    // Written to since it was refused.
    pub(super) recheck: bool,
    // Writes holding its file between opening it and recording what they wrote.
    pub(super) writers: usize,
    // Reserved up to here, or left by an earlier run; `u64::MAX` stops retrying a failure.
    pub(super) reserved: u64,
    // How many before it were given up as misplaced, or looked for in place, so a write that began into one of those holds its bytes again.
    pub(super) generation: u64,
}

impl Output {
    // Whether it failed by its parts alone, not having been verified whole.
    pub(super) fn is_waiting_for_parts(&self) -> bool {
        self.state == OutputState::Failed(Failure::Damaged)
            && self.refused.is_none()
            && !self.bad_parts.is_empty()
    }

    // The one after this, which has nothing yet.
    fn successor(&self) -> Self {
        Self {
            generation: self.generation + 1,
            ..Self::default()
        }
    }

    // Extraction carries on without a reservation where one fails.
    fn reserve_to(&mut self, shared: &Shared, covered: u64) {
        if let Some(file) = &self.file {
            if covered > self.reserved {
                self.reserved = match shared.reserve(file, self.reserved, covered) {
                    Ok(()) => covered,
                    Err(_) => u64::MAX,
                };
            }
        }
    }
}

// What a member that failed needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Damaged,
    // The password is missing, or is not its own.
    Locked,
    // It has its contents, but no place to go.
    Unplaced,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub(super) enum OutputState {
    #[default]
    Writing,
    // A file is where it goes, which is being read to tell whether an earlier run put it there. Its data is held until then.
    Looking,
    Verifying,
    Failed(Failure),
    // A link that has all it needs, made once every other member is in place.
    Linking,
    Done(Option<PathBuf>),
}

/// Where a member's output is staged, and what it is made with.
pub(super) struct Staging {
    pub(super) path: PathBuf,
    pub(super) create_mode: u32,
    /// How many bytes of it there is to be room for.
    pub(super) covered: u64,
}

/// An output's file, with a write to it counted.
pub(super) struct Opened {
    pub(super) file: Arc<File>,
    /// Whether anything had been written of the member, where the file is a new one without it.
    pub(super) lost: Option<bool>,
}

/// What an output was when it was given up, or is if it is in place and stays.
pub(super) struct Former {
    pub(super) file: Option<Arc<File>>,
    pub(super) generation: u64,
    pub(super) written: RangeSet,
    pub(super) is_in_place: bool,
}

/// What came of noting a write.
#[derive(Default)]
pub(super) struct Noted {
    /// The volumes of the parts it completed that fail their CRC32.
    pub(super) bad: Vec<VolumeId>,
    /// Whether it gave the member all its bytes, which are now to be verified.
    pub(super) is_whole: bool,
}

impl Outputs {
    pub(super) fn member(&self, member: MemberId) -> Option<&MappedMember> {
        self.by_id.get(&member).map(|&index| &self.known[index])
    }

    pub(super) fn is_encrypted(&self, member: MemberId) -> bool {
        self.member(member)
            .is_some_and(|mapped| mapped.encryption.is_some())
    }

    pub(super) fn parts(&self, member: MemberId) -> Vec<MemberPart> {
        self.member(member)
            .map_or_else(Vec::new, |mapped| mapped.parts.clone())
    }

    pub(super) fn all_known(&self) -> bool {
        self.known.iter().all(|member| member.ends)
    }

    // Whether the member of this name that is mapped whole and has yet to be put in place, if
    // there is one, and whether it has all its bytes.
    pub(super) fn coming(&self, name: &[u8]) -> Option<(&MappedMember, bool)> {
        let mut named = self
            .known
            .iter()
            .filter(|member| member.ends && member.name == name);
        named.find_map(|member| match self.by_member.get(&member.id) {
            None => Some((member, false)),
            Some(output) => match output.state {
                OutputState::Writing => Some((member, false)),
                OutputState::Looking | OutputState::Verifying => Some((member, true)),
                OutputState::Failed(_) | OutputState::Linking | OutputState::Done(_) => None,
            },
        })
    }

    /// The generation of `member`'s output.
    pub(super) fn generation(&self, member: MemberId) -> u64 {
        let output = self.by_member.get(&member);
        output.map_or(0, |output| output.generation)
    }

    pub(super) fn is_current(&self, (member, generation): Target) -> bool {
        self.by_member
            .get(&member)
            .map_or(0, |output| output.generation)
            == generation
    }

    pub(super) fn is(&self, member: MemberId, state: &OutputState) -> bool {
        self.by_member
            .get(&member)
            .is_some_and(|output| output.state == *state)
    }

    pub(super) fn is_done(&self, member: MemberId) -> bool {
        self.by_member
            .get(&member)
            .is_some_and(|output| matches!(output.state, OutputState::Done(_)))
    }

    // The member's output to read, wherever it is now.
    pub(super) fn reader(&self, member: MemberId) -> io::Result<Option<Arc<File>>> {
        let Some(output) = self.by_member.get(&member) else {
            return Ok(None);
        };
        if let Some(file) = &output.file {
            return Ok(Some(Arc::clone(file)));
        }
        let is_link = self.member(member).is_some_and(|member| member.is_link);
        let path = match &output.state {
            // A link made keeps its data under its temporary name, for the volume to read back from.
            OutputState::Done(path) if !is_link => path.as_ref().or(output.extracted.as_ref()),
            _ => output.path.as_ref(),
        };
        path.map(|path| File::open(path).map(Arc::new)).transpose()
    }

    /// Opens `member`'s output for a write; `None` once it is in place, or when it is missing and
    /// not to `create`. Only one that is not open yet asks for its `staging`.
    pub(super) fn open(
        &mut self,
        shared: &Shared,
        member: MemberId,
        create: bool,
        staging: impl FnOnce(&MappedMember) -> io::Result<Staging>,
    ) -> io::Result<Option<Opened>> {
        if let Some(output) = self.by_member.get_mut(&member) {
            if matches!(output.state, OutputState::Done(_)) {
                return Ok(None);
            }
            if let Some(file) = &output.file {
                output.writers += 1;
                return Ok(Some(Opened {
                    file: Arc::clone(file),
                    lost: None,
                }));
            }
        }
        let Some(index) = self.by_id.get(&member) else {
            return Err(io::Error::other(
                "member data placed before its member is known",
            ));
        };
        let Staging {
            path,
            create_mode,
            covered,
        } = staging(&self.known[*index])?;
        // One given up may still be there, and is never written into again.
        let replaces = self
            .by_member
            .get(&member)
            .is_some_and(|output| output.generation > 0 && output.path.is_none());
        let mut options = with_create_mode(create_mode);
        options.read(true).write(true);
        let open = || options.clone().create_new(create).open(&path);
        let opened = if create {
            shared.create_at(&path, open)
        } else {
            once_gone(open)
        };
        let opened = match opened {
            Err(error) if create && !replaces && error.kind() == io::ErrorKind::AlreadyExists => {
                options.open(&path).map(|file| (file, false))
            }
            opened => opened.map(|file| (file, create)),
        };
        let (file, created) = match opened {
            Ok(opened) => opened,
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // Extraction carries on unmarked where a filesystem has no sparse files.
        #[cfg(windows)]
        if created {
            let _ = shared.mark_sparse(&file);
        }
        // What was written went with the one before it, if that is gone.
        let lost = created.then(|| self.forget_written(member));
        let output = self.by_member.entry(member).or_default();
        if output.written.is_empty() {
            output.crcs = Some(BTreeMap::new());
        }
        let file = Arc::new(file);
        output.file = Some(Arc::clone(&file));
        if created {
            output.reserved = 0;
            output.reserve_to(shared, covered);
        } else {
            output.reserved = output.reserved.max(covered);
        }
        output.path = Some(path);
        output.writers += 1;
        Ok(Some(Opened { file, lost }))
    }

    /// Forgets what was written of a member whose output is gone; whether there was any.
    pub(super) fn forget_written(&mut self, member: MemberId) -> bool {
        let output = self.by_member.entry(member).or_default();
        let had_any = !std::mem::take(&mut output.written).is_empty();
        output.checked_parts = 0;
        output.bad_parts.clear();
        had_any
    }

    /// Reserves space for what more there is room for of the members still being written.
    pub(super) fn grow_reservations(
        &mut self,
        shared: &Shared,
        covered: impl Fn(&MappedMember) -> u64,
    ) {
        for (member, output) in &mut self.by_member {
            if let Some(&index) = self.by_id.get(member) {
                if output.state == OutputState::Writing {
                    output.reserve_to(shared, covered(&self.known[index]));
                }
            }
        }
    }

    /// The members that are not in `now`, or have other parts there.
    pub(super) fn misplaced(&self, now: &HashMap<MemberId, &MappedMember>) -> Vec<MappedMember> {
        self.known
            .iter()
            .filter(|old| {
                now.get(&old.id)
                    .is_none_or(|new| !new.parts.starts_with(&old.parts))
            })
            .cloned()
            .collect()
    }

    /// Deletes `member`'s output and goes on with one that has nothing yet, unless it is in place.
    pub(super) fn give_up(&mut self, member: MemberId) -> Former {
        let file = self.reader(member).ok().flatten();
        let output = self.by_member.entry(member).or_default();
        let former = Former {
            file,
            generation: output.generation,
            written: output.written.clone(),
            is_in_place: matches!(output.state, OutputState::Done(_)),
        };
        if !former.is_in_place {
            if let Some(path) = &output.path {
                let _ = remove_if_present(path);
            }
            *output = output.successor();
        }
        former
    }

    /// The members no output of an earlier run has been looked for yet.
    pub(super) fn unseen(&self) -> Vec<MemberId> {
        self.known
            .iter()
            .map(|member| member.id)
            .filter(|member| !self.looked.contains(member))
            .collect()
    }

    /// How many members an output of an earlier run has been looked for of.
    pub(super) fn looked_for(&self) -> usize {
        self.looked.len()
    }

    pub(super) fn has(&self, member: MemberId) -> bool {
        self.by_member.contains_key(&member)
    }

    /// Whether a file where `member` goes could be it, so that it is worth reading.
    pub(super) fn is_to_look_for(&mut self, member: MemberId) -> bool {
        // Looked at again once its last part, and so its checksum, is known.
        let mapped = &self.known[self.by_id[&member]];
        if !mapped.ends {
            return false;
        }
        match self.by_member.get(&member) {
            Some(output) if output.writers > 0 || output.state == OutputState::Looking => false,
            // One given up has nothing until it is written again.
            Some(output) if output.path.is_some() || output.state != OutputState::Writing => {
                self.looked.insert(member);
                false
            }
            _ => true,
        }
    }

    /// Notes that there is no file where `member` goes that could be it.
    pub(super) fn none_there(&mut self, member: MemberId) {
        self.looked.insert(member);
    }

    /// Holds writes to `member` off until [`end_look`](Self::end_look), as a file is where it goes.
    pub(super) fn start_look(&mut self, member: MemberId) -> Target {
        let output = self.by_member.entry(member).or_default();
        *output = output.successor();
        output.state = OutputState::Looking;
        (member, output.generation)
    }

    /// Ends a look at the file where `member` goes, which is all `whole` bytes of it if it is it.
    pub(super) fn end_look(&mut self, member: MemberId, whole: Option<u64>) {
        let output = self.by_member.entry(member).or_default();
        *output = output.successor();
        if let Some(size) = whole {
            output.written.insert(0..size);
        }
        self.looked.insert(member);
    }

    pub(super) fn writer_done(&mut self, target: Target) {
        if self.is_current(target) {
            if let Some(output) = self.by_member.get_mut(&target.0) {
                output.writers -= 1;
            }
        }
    }

    pub(super) fn record(
        &mut self,
        member: MemberId,
        range: Range<u64>,
        crc: Option<u32>,
    ) -> Noted {
        let output = self.by_member.entry(member).or_default();
        output.writers = output.writers.saturating_sub(1);
        let overlaps = output.written.overlaps(&range);
        output.written.insert(range.clone());
        match (&mut output.crcs, crc) {
            (Some(crcs), Some(crc)) if !overlaps => {
                crcs.insert(range.start, (range.end - range.start, crc));
            }
            _ => output.crcs = None,
        }
        self.recorded(member, &range, true)
    }

    // `range` is of ciphertext, whose CRC32 part headers record, and `decrypted` of the contents.
    pub(super) fn record_encrypted(
        &mut self,
        member: MemberId,
        range: Range<u64>,
        crc: Option<u32>,
        decrypted: &[Range<u64>],
    ) -> Noted {
        let output = self.by_member.entry(member).or_default();
        match (&mut output.crcs, crc) {
            (Some(crcs), Some(crc))
                if !crcs
                    .range(..range.end)
                    .next_back()
                    .is_some_and(|(&start, &(len, _))| start + len > range.start) =>
            {
                crcs.insert(range.start, (range.end - range.start, crc));
            }
            _ => output.crcs = None,
        }
        for blocks in decrypted {
            output.written.insert(blocks.clone());
        }
        self.recorded(member, &range, !decrypted.is_empty())
    }

    // Fails a member with a bad part, and has one verified that what was `added` to its contents completes.
    // `range` is what was written of its packed data.
    fn recorded(&mut self, member: MemberId, range: &Range<u64>, added: bool) -> Noted {
        let mut noted = Noted::default();
        let (Some(&index), Some(output)) =
            (self.by_id.get(&member), self.by_member.get_mut(&member))
        else {
            return noted;
        };
        let mapped = &self.known[index];
        for (part, written) in &mut output.bad_parts {
            *written |= part.offset < range.end && range.start < part.offset + part.len;
        }
        while let Some(part) = failed_part(mapped, output) {
            if output.state == OutputState::Writing || output.is_waiting_for_parts() {
                output.state = OutputState::Failed(Failure::Damaged);
                output.bad_parts.push((part, false));
                noted.bad.push(part.volume);
            }
        }
        if added && output.state == OutputState::Verifying {
            output.dirty = true;
        } else if added
            && matches!(output.state, OutputState::Writing | OutputState::Failed(_))
            && is_complete(mapped, Some(output))
        {
            if output.refused.is_some() {
                output.recheck = true;
            } else {
                output.state = OutputState::Verifying;
                noted.is_whole = true;
            }
        }
        noted
    }

    // The members that have all their bytes and are to be verified, from now on.
    pub(super) fn take_whole(&mut self) -> Vec<MemberId> {
        let complete: Vec<MemberId> = self
            .known
            .iter()
            .filter(|member| {
                let output = self.by_member.get(&member.id);
                is_complete(member, output)
                    && output.is_none_or(|output| output.state == OutputState::Writing)
            })
            .map(|member| member.id)
            .collect();
        for &member in &complete {
            self.by_member.entry(member).or_default().state = OutputState::Verifying;
        }
        complete
    }

    pub(super) fn take_rewritten_parts(&mut self) -> Vec<(Target, MemberPart)> {
        let mut rewritten = Vec::new();
        for (&member, output) in &mut self.by_member {
            if !output.is_waiting_for_parts() {
                continue;
            }
            for (part, written) in &mut output.bad_parts {
                if std::mem::take(written) {
                    rewritten.push(((member, output.generation), *part));
                }
            }
        }
        rewritten
    }

    // With none left that failed, the member is as one still arriving.
    pub(super) fn part_passed(&mut self, target: Target, part: &MemberPart) {
        if !self.is_current(target) {
            return;
        }
        let output = self.by_member.entry(target.0).or_default();
        if !output.is_waiting_for_parts() {
            return;
        }
        // One written to again meanwhile is read again.
        output
            .bad_parts
            .retain(|(bad, written)| bad != part || *written);
        if output.bad_parts.is_empty() {
            output.state = OutputState::Writing;
        }
    }

    pub(super) fn take_rechecks(&mut self) -> Vec<MemberId> {
        let mut again = Vec::new();
        for (&member, output) in &mut self.by_member {
            if std::mem::take(&mut output.recheck) && matches!(output.state, OutputState::Failed(_))
            {
                output.state = OutputState::Verifying;
                again.push(member);
            }
        }
        again
    }

    // Whether nothing came in the way while the lock was let go, or else whether it is to be verified again now.
    pub(super) fn still_verifying(&mut self, target: Target) -> Result<(), Option<MemberId>> {
        let output = self.by_member.entry(target.0).or_default();
        if output.generation != target.1 {
            // Given up meanwhile; the writes that fill its successor verify that.
            return Err(None);
        }
        if let (Some(failure), true) = (output.refused, output.dirty || output.writers > 0) {
            // Still being repaired, so it waits for the next recheck.
            output.recheck |= output.dirty;
            output.state = OutputState::Failed(failure);
            return Err(None);
        }
        if output.dirty {
            return Err(Some(target.0));
        }
        if output.writers > 0 {
            // A write is landing in it now; recording that write verifies it again.
            output.state = OutputState::Writing;
            return Err(None);
        }
        Ok(())
    }
}

pub(super) fn total_len(member: &MappedMember) -> u64 {
    member.parts.iter().map(|part| part.len).sum()
}

// Whether its data is the size it declares, as extraction requires; making a link checks that link's own.
pub(super) fn is_declared_size(member: &MappedMember) -> bool {
    member.is_directory
        || member.is_link
        || match member.encryption {
            Some(_) => total_len(member) >= member.size,
            None => total_len(member) == member.size,
        }
}

// Its output's length: ciphertext is padded to a whole block past it.
pub(super) fn contents_len(member: &MappedMember) -> u64 {
    if member.encryption.is_some() {
        member.size
    } else {
        total_len(member)
    }
}

pub(super) fn is_complete(member: &MappedMember, output: Option<&Output>) -> bool {
    if !member.ends {
        return false;
    }
    let total = total_len(member);
    if member.is_directory || total == 0 {
        return true;
    }
    output.is_some_and(|output| output.written.covers(0..total))
}

// The next fully written part whose CRC32 fails, checking each part once.
pub(super) fn failed_part(member: &MappedMember, output: &mut Output) -> Option<MemberPart> {
    let crcs = output.crcs.as_ref()?;
    while let Some(part) = member.parts.get(output.checked_parts) {
        let range = part.offset..part.offset + part.len;
        if !output.written.covers(range.clone()) {
            return None;
        }
        output.checked_parts += 1;
        let Some(expected) = part.crc32 else {
            continue;
        };
        let within: BTreeMap<u64, (u64, u32)> = crcs
            .range(range.clone())
            .map(|(&start, &run)| (start - range.start, run))
            .collect();
        if combined(&within, part.len).is_some_and(|crc| crc != expected) {
            return Some(*part);
        }
    }
    None
}

// The CRC32 of `len` bytes from the CRC32s of runs that tile them exactly.
pub(super) fn combined(crcs: &BTreeMap<u64, (u64, u32)>, len: u64) -> Option<u32> {
    let mut pos = 0;
    let mut crc = 0;
    for (&start, &(run, run_crc)) in crcs {
        if start != pos {
            return None;
        }
        crc = crc32_combine(crc, run_crc, run);
        pos += run;
    }
    (pos == len).then_some(crc)
}
