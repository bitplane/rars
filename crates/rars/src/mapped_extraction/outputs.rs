use super::files::{once_gone, remove_if_present};
use super::ranges::RangeSet;
use super::set_state::Member as Standing;
use super::{MappedMember, MemberId, MemberState, MemberStatus, Shared, VolumeId};
use crate::crc32::crc32_combine;
use crate::output_staging::with_create_mode;
use crate::volume_map::MemberPart;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A member's output, by its generation.
pub(super) type Target = (MemberId, u64);

/// The members a mapped set knows, and the output of each. Its caller reads the volumes, and puts
/// a verified output in its place.
#[derive(Default)]
pub(super) struct Outputs {
    known: Vec<MappedMember>,
    by_id: HashMap<MemberId, usize>,
    by_member: BTreeMap<MemberId, Output>,
    // Members whose staged output has been looked for, so a restart finds their outputs.
    looked: HashSet<MemberId>,
}

#[derive(Default)]
struct Output {
    path: Option<PathBuf>,
    file: Option<Arc<File>>,
    // Where `extract_rest` put the member, which its volumes read back from and nothing here removes.
    extracted: Option<PathBuf>,
    written: RangeSet,
    // The CRC32 of each write by member offset, while no two overlap.
    crcs: Option<BTreeMap<u64, (u64, u32)>>,
    checked_parts: usize,
    state: OutputState,
    // How many writes have added to its contents, so a check can tell whether any did since it began.
    writes: u64,
    // Shared with each write under way.
    writing: Arc<()>,
    // Reserved up to here, or left by an earlier run; `u64::MAX` stops retrying a failure.
    reserved: u64,
    // How many before it were given up as misplaced, or looked for in place, so a write that began into one of those holds its bytes again.
    generation: u64,
}

impl Output {
    // Where it is, once it is in place.
    fn place(&self) -> Option<&Path> {
        match &self.state {
            OutputState::Done(path) => path.as_deref(),
            _ => None,
        }
    }

    fn is_being_written(&self) -> bool {
        Arc::strong_count(&self.writing) > 1
    }

    fn has_failed(&self) -> bool {
        matches!(
            self.state,
            OutputState::BadParts(_) | OutputState::Refused(..)
        )
    }

    // Begins a write to `member`, whose output this is, if its file is open.
    fn write(&self, member: MemberId) -> Option<Write> {
        let file = self.file.as_ref()?;
        Some(Write {
            file: Arc::clone(file),
            output: (member, self.generation),
            _under_way: Arc::clone(&self.writing),
        })
    }

    // Begins a check of `member`, whose output this is.
    fn check(&self, member: MemberId) -> Check {
        Check {
            output: (member, self.generation),
            writes: self.writes,
        }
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
    // Has all its bytes. If it was refused before, for what.
    Verifying(Option<Failure>),
    // Parts of it that failed their CRC32, each with whether it was written to since.
    BadParts(Vec<(MemberPart, bool)>),
    // Not what it should be as a whole, or without a place, after so many writes. A repair takes many, so none of them verifies it again.
    Refused(Failure, u64),
    // A link that has all it needs, made once every other member is in place.
    Linking,
    Done(Option<PathBuf>),
}

/// Where a member's output is staged, and what it is made with.
pub(super) struct Staging {
    pub(super) path: PathBuf,
    pub(super) create_mode: u32,
    /// The bytes of it its volumes have room for, to reserve.
    pub(super) covered: u64,
}

/// A write to a member's output, which is under way until it is recorded or, if it fails, dropped.
pub(super) struct Write {
    pub(super) file: Arc<File>,
    output: Target,
    _under_way: Arc<()>,
}

/// A write that may have had to make the output's file.
pub(super) struct Opened {
    pub(super) write: Write,
    /// Whether the file had to be made, so that nothing is written of the member.
    pub(super) is_new: bool,
    /// Whether anything had been, before that.
    pub(super) had_any: bool,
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
    /// Whether the member is to be verified now.
    pub(super) is_to_verify: bool,
}

/// A check of an output that has begun. What it finds counts only if the output is still as it was.
#[derive(Clone, Copy)]
pub(super) struct Check {
    output: Target,
    writes: u64,
}

impl Check {
    pub(super) fn member(&self) -> MemberId {
        self.output.0
    }
}

/// A member that has all its bytes, and what tells whether they are right.
pub(super) struct Whole {
    pub(super) check: Check,
    pub(super) member: MappedMember,
    pub(super) file: Option<Arc<File>>,
    pub(super) crcs: Option<BTreeMap<u64, (u64, u32)>>,
}

impl Outputs {
    pub(super) fn known(&self) -> &[MappedMember] {
        &self.known
    }

    pub(super) fn set_known(&mut self, known: Vec<MappedMember>) {
        self.known = known;
        self.by_id = self
            .known
            .iter()
            .enumerate()
            .map(|(index, member)| (member.id, index))
            .collect();
    }

    /// The members after `member`, which has to be known.
    pub(super) fn after(&self, member: MemberId) -> &[MappedMember] {
        &self.known[self.by_id[&member] + 1..]
    }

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
                OutputState::Looking | OutputState::Verifying(_) => Some((member, true)),
                OutputState::BadParts(_)
                | OutputState::Refused(..)
                | OutputState::Linking
                | OutputState::Done(_) => None,
            },
        })
    }

    pub(super) fn generation(&self, member: MemberId) -> u64 {
        let output = self.by_member.get(&member);
        output.map_or(0, |output| output.generation)
    }

    pub(super) fn is_current(&self, (member, generation): Target) -> bool {
        self.generation(member) == generation
    }

    fn is(&self, member: MemberId, state: &OutputState) -> bool {
        self.by_member
            .get(&member)
            .is_some_and(|output| output.state == *state)
    }

    pub(super) fn is_looking(&self, member: MemberId) -> bool {
        self.is(member, &OutputState::Looking)
    }

    pub(super) fn is_linking(&self, member: MemberId) -> bool {
        self.is(member, &OutputState::Linking)
    }

    #[cfg(not(feature = "encryption"))]
    pub(super) fn is_failed(&self, member: MemberId) -> bool {
        let output = self.by_member.get(&member);
        output.is_some_and(|output| output.has_failed())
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
            // A link made keeps its data staged, for the volume to read back from.
            OutputState::Done(path) if !is_link => path.as_ref().or(output.extracted.as_ref()),
            _ => output.path.as_ref(),
        };
        path.map(|path| File::open(path).map(Arc::new)).transpose()
    }

    /// How each member stands, for the state of the set.
    pub(super) fn standings(&self) -> impl Iterator<Item = Standing> + '_ {
        self.known.iter().map(|member| {
            let Some(output) = self.by_member.get(&member.id) else {
                return Standing::Lacking;
            };
            match output.state {
                OutputState::Done(_) => Standing::InPlace,
                OutputState::Looking | OutputState::Verifying(_) => Standing::Pending,
                // A write may be bringing the last of it.
                OutputState::Writing if output.is_being_written() => Standing::Pending,
                OutputState::Writing => Standing::Lacking,
                OutputState::Linking => Standing::Link,
                OutputState::BadParts(_) | OutputState::Refused(Failure::Damaged, _) => {
                    Standing::Damaged
                }
                OutputState::Refused(Failure::Locked, _) => Standing::Locked,
                OutputState::Refused(Failure::Unplaced, _) => Standing::Unplaced,
            }
        })
    }

    pub(super) fn statuses(&self, position: impl Fn(VolumeId) -> Option<u64>) -> Vec<MemberStatus> {
        self.known
            .iter()
            .map(|member| {
                let output = self.by_member.get(&member.id);
                let state = match output {
                    Some(output) if output.has_failed() => MemberState::Failed,
                    Some(output) => match &output.state {
                        OutputState::Done(path) => MemberState::Verified(path.clone()),
                        _ => MemberState::Writing,
                    },
                    None => MemberState::Writing,
                };
                MemberStatus {
                    member: member.clone(),
                    written: output.map_or(0, |output| output.written.len()),
                    staged: output
                        .filter(|output| !matches!(output.state, OutputState::Done(_)))
                        .and_then(|output| output.path.clone()),
                    volume_position: position(member.id.volume()),
                    state,
                }
            })
            .collect()
    }

    /// The path of each output in place, even of a member no longer known.
    pub(super) fn places(&self) -> impl Iterator<Item = &Path> {
        self.by_member.values().filter_map(Output::place)
    }

    pub(super) fn place_of(&self, member: MemberId) -> Option<&Path> {
        self.by_member.get(&member)?.place()
    }

    #[cfg(feature = "encryption")]
    pub(super) fn written(&self, member: MemberId) -> Vec<Range<u64>> {
        let output = self.by_member.get(&member);
        output.map_or_else(Vec::new, |output| output.written.ranges())
    }

    #[cfg(feature = "encryption")]
    pub(super) fn has_written(&self, member: MemberId) -> bool {
        let output = self.by_member.get(&member);
        output.is_some_and(|output| !output.written.is_empty())
    }

    /// Notes that `member` is in place at `path`, or left out.
    pub(super) fn set_done(&mut self, member: MemberId, path: Option<PathBuf>) {
        self.by_member.entry(member).or_default().state = OutputState::Done(path);
    }

    /// Has `member` wait to be written to, and then for [`take_rechecks`](Self::take_rechecks).
    pub(super) fn refuse(&mut self, member: MemberId, failure: Failure) {
        let output = self.by_member.entry(member).or_default();
        output.state = OutputState::Refused(failure, output.writes);
    }

    /// Has `member`, which has all it needs, wait for the members its link may name.
    pub(super) fn link_later(&mut self, member: MemberId) {
        let output = self.by_member.entry(member).or_default();
        output.file = None;
        output.state = OutputState::Linking;
    }

    /// Notes that `extract_rest` put `member` at `path`, to be read from there, and deletes its own output.
    pub(super) fn set_extracted(
        &mut self,
        member: MemberId,
        path: Option<PathBuf>,
    ) -> io::Result<()> {
        let output = self.by_member.entry(member).or_default();
        output.file = None;
        output.extracted = path;
        if let Some(path) = output.path.take() {
            remove_if_present(&path)?;
        }
        Ok(())
    }

    pub(super) fn close_file(&mut self, member: MemberId) {
        self.by_member.entry(member).or_default().file = None;
    }

    pub(super) fn close_files(&mut self) {
        for output in self.by_member.values_mut() {
            output.file = None;
        }
    }

    /// Deletes the data of links, which their volumes read back from until the journals go.
    pub(super) fn remove_link_data(&mut self) -> io::Result<()> {
        for member in self.known.iter().filter(|member| member.is_link) {
            if let Some(output) = self.by_member.get_mut(&member.id) {
                output.file = None;
                if let Some(path) = &output.path {
                    remove_if_present(path)?;
                }
            }
        }
        Ok(())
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
        if let Some(output) = self.by_member.get(&member) {
            if matches!(output.state, OutputState::Done(_)) {
                return Ok(None);
            }
            if let Some(write) = output.write(member) {
                return Ok(Some(Opened {
                    write,
                    is_new: false,
                    had_any: false,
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
        let had_any = created && self.forget_written(member);
        let output = self.by_member.entry(member).or_default();
        if output.written.is_empty() {
            output.crcs = Some(BTreeMap::new());
        }
        output.file = Some(Arc::new(file));
        if created {
            output.reserved = 0;
            output.reserve_to(shared, covered);
        } else {
            output.reserved = output.reserved.max(covered);
        }
        output.path = Some(path);
        Ok(output.write(member).map(|write| Opened {
            write,
            is_new: created,
            had_any,
        }))
    }

    /// Forgets what was written of a member whose output is gone; whether there was any.
    pub(super) fn forget_written(&mut self, member: MemberId) -> bool {
        let output = self.by_member.entry(member).or_default();
        let had_any = !std::mem::take(&mut output.written).is_empty();
        output.checked_parts = 0;
        if matches!(output.state, OutputState::BadParts(_)) {
            output.state = OutputState::Writing;
        }
        had_any
    }

    /// Reserves more space for members still being written, up to what `covered` gives for each.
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

    /// The members whose output from an earlier run has not been looked for yet.
    pub(super) fn not_looked_for(&self) -> Vec<MemberId> {
        self.known
            .iter()
            .map(|member| member.id)
            .filter(|member| !self.looked.contains(member))
            .collect()
    }

    /// How many members have had an earlier run's output looked for.
    pub(super) fn looked_for_count(&self) -> usize {
        self.looked.len()
    }

    pub(super) fn is_looked_for(&self, member: MemberId) -> bool {
        self.looked.contains(&member)
    }

    pub(super) fn has_output(&self, member: MemberId) -> bool {
        self.by_member.contains_key(&member)
    }

    /// Whether to look for a file where `member` goes. One that has an output is noted as looked for.
    pub(super) fn is_to_look_for(&mut self, member: MemberId) -> bool {
        // Looked at again once its last part, and so its checksum, is known.
        let mapped = &self.known[self.by_id[&member]];
        if !mapped.ends {
            return false;
        }
        match self.by_member.get(&member) {
            Some(output) if output.is_being_written() || output.state == OutputState::Looking => {
                false
            }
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
    pub(super) fn start_look(&mut self, member: MemberId) -> Check {
        let output = self.by_member.entry(member).or_default();
        *output = output.successor();
        output.state = OutputState::Looking;
        output.check(member)
    }

    /// Ends a look at the file where a member goes, which may be that member's. False if the output
    /// was given up meanwhile, and its successor is looked for instead.
    pub(super) fn end_look(&mut self, check: Check, is_it: bool) -> bool {
        if !self.is_current(check.output) {
            return false;
        }
        let member = check.member();
        let size = self.member(member).map(|mapped| mapped.size);
        let output = self.by_member.entry(member).or_default();
        *output = output.successor();
        if let (Some(size), true) = (size, is_it) {
            output.written.insert(0..size);
        }
        self.looked.insert(member);
        true
    }

    /// Notes that `write` brought `range` of its member. Its output is still the current one.
    pub(super) fn record(&mut self, write: Write, range: Range<u64>, crc: Option<u32>) -> Noted {
        debug_assert!(self.is_current(write.output));
        let member = write.output.0;
        let output = self.by_member.entry(member).or_default();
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
    // Without a key, or once the member is in place, there is no `write` to its output.
    pub(super) fn record_encrypted(
        &mut self,
        member: MemberId,
        write: Option<Write>,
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
        drop(write);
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
        if let OutputState::BadParts(bad) = &mut output.state {
            for (part, written) in bad {
                *written |= part.offset < range.end && range.start < part.offset + part.len;
            }
        }
        while let Some(part) = failed_part(mapped, output) {
            match &mut output.state {
                OutputState::Writing => output.state = OutputState::BadParts(vec![(part, false)]),
                OutputState::BadParts(bad) => bad.push((part, false)),
                _ => continue,
            }
            noted.bad.push(part.volume);
        }
        if added {
            output.writes += 1;
            if matches!(
                output.state,
                OutputState::Writing | OutputState::BadParts(_)
            ) && is_complete(mapped, Some(output))
            {
                output.state = OutputState::Verifying(None);
                noted.is_to_verify = true;
            }
        }
        noted
    }

    /// Takes the members that have all their bytes, which count as being verified from now on.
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
            self.by_member.entry(member).or_default().state = OutputState::Verifying(None);
        }
        complete
    }

    /// Takes the parts that failed and were written to since.
    pub(super) fn take_rewritten_parts(&mut self) -> Vec<(Check, MemberPart)> {
        let mut rewritten = Vec::new();
        for (&member, output) in &mut self.by_member {
            let check = output.check(member);
            let OutputState::BadParts(bad) = &mut output.state else {
                continue;
            };
            for (part, written) in bad {
                if std::mem::take(written) {
                    rewritten.push((check, *part));
                }
            }
        }
        rewritten
    }

    /// Ends the check of a part that was written to since it failed.
    pub(super) fn end_part(&mut self, check: Check, part: &MemberPart, is_right: bool) {
        if !is_right || !self.is_current(check.output) {
            return;
        }
        let output = self.by_member.entry(check.member()).or_default();
        if let OutputState::BadParts(bad) = &mut output.state {
            // One written to again meanwhile is read again.
            bad.retain(|(bad, written)| bad != part || *written);
            // With none left that failed, the member is as one still arriving.
            if bad.is_empty() {
                output.state = OutputState::Writing;
            }
        }
    }

    /// Takes the members that were refused and written to since, once they have all their bytes.
    pub(super) fn take_rechecks(&mut self) -> Vec<MemberId> {
        let mut again = Vec::new();
        for (&member, output) in &mut self.by_member {
            let OutputState::Refused(failure, writes) = output.state else {
                continue;
            };
            let known = self.by_id.get(&member).map(|&index| &self.known[index]);
            if output.writes != writes
                && known.is_some_and(|known| is_complete(known, Some(output)))
            {
                output.state = OutputState::Verifying(Some(failure));
                again.push(member);
            }
        }
        again
    }

    /// Begins to verify `member`. What is written to it from here on has it verified again.
    pub(super) fn start_verify(&mut self, member: MemberId) -> Option<Whole> {
        let mapped = self.member(member)?.clone();
        let output = self.by_member.entry(member).or_default();
        Some(Whole {
            check: output.check(member),
            member: mapped,
            file: output.file.clone(),
            crcs: output.crcs.clone(),
        })
    }

    /// Whether what `check` found still holds, or else the member to verify again now.
    pub(super) fn still_verifying(&mut self, check: Check) -> Result<(), Option<MemberId>> {
        let output = self.by_member.entry(check.member()).or_default();
        if output.generation != check.output.1 {
            // Given up meanwhile; the writes that fill its successor verify that.
            return Err(None);
        }
        let is_written = output.writes != check.writes;
        if !is_written && !output.is_being_written() {
            return Ok(());
        }
        if let OutputState::Verifying(Some(failure)) = output.state {
            // Still being repaired, so it waits for the next recheck.
            output.state = OutputState::Refused(failure, check.writes);
            return Err(None);
        }
        if is_written {
            return Err(Some(check.member()));
        }
        // A write is landing in it now; recording that write verifies it again.
        output.state = OutputState::Writing;
        Err(None)
    }
}

#[cfg(all(test, feature = "write"))]
impl Outputs {
    pub(super) fn stand_as(&mut self, member: MemberId, state: OutputState) -> Arc<()> {
        let output = self.by_member.get_mut(&member).unwrap();
        output.state = state;
        Arc::clone(&output.writing)
    }

    #[cfg(all(unix, feature = "encryption"))]
    pub(super) fn set_files(&mut self, file: impl Fn(&Path) -> Option<File>) {
        for output in self.by_member.values_mut() {
            output.file = file(output.path.as_ref().unwrap()).map(Arc::new);
        }
    }

    pub(super) fn first_written(&self) -> (PathBuf, u64) {
        let output = self.by_member.values().next().unwrap();
        let path = output.path.clone().unwrap();
        (path, output.written.ranges()[0].start)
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

fn is_complete(member: &MappedMember, output: Option<&Output>) -> bool {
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
fn failed_part(member: &MappedMember, output: &mut Output) -> Option<MemberPart> {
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
