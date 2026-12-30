use super::ranges::{merged, split_by, RangeSet, Runs};
use super::rebuilt::{with_earlier, Group, Groups};
use super::{read_sources, Source, Sources};
use hold::{Data, Hold};
use journal::{Extent, Journal, Payloads, Replacement, Written};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

mod hold;
mod journal;

pub(super) use hold::{Run, Spilling};
pub(super) use journal::{Record, Recorded, Slot};

/// Where each received byte of a volume is: in an output, in its journal, held, or nowhere. It
/// knows offsets in the volume and nothing of what is there, so its caller says where bytes go.
pub(super) struct Ledger {
    journal: Journal,
    // Bytes kept in the journal, and where.
    kept: Payloads,
    // Bytes no header placed when they arrived.
    hold: Hold,
    // Member data whose output holds it, a run for each record that vouches for it.
    placed: Runs<()>,
    // Received bytes not placeable when registered, and not copied out since.
    parked: RangeSet,
    // Member data a run before a restart placed, waiting for the map to place it again.
    claims: Vec<Claim>,
    // The ranges of claims not checked yet. A write there is held until they are, as it would spoil what they are checked against.
    unchecked: Vec<Range<u64>>,
    // The age last given.
    last: Age,
    // The writes under way, each with its range.
    writing: Vec<(Range<u64>, Age)>,
    // Held bytes that were not moved to the journal for a write under way there.
    skipped: Vec<(Range<u64>, Age)>,
    // What was let go of, with what makes it again. All else there is of it is newer.
    rebuilt: Runs<Arc<Group>>,
    // Each write to the journal has a clone while it lasts, so that one that fails is not left counted.
    journaling: Arc<()>,
    // Held for reading by a write, and for writing by a copy, whose older bytes would otherwise go over the write's in the output. Taken before the set's lock.
    landing: Arc<RwLock<()>>,
}

/// How new bytes are, the higher the newer. They keep it wherever they are moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Age(u64);

impl Age {
    /// Of what is read back from an output. All else there is of it is newer, as landing in an output lets go of the rest.
    pub(super) const OLDEST: Self = Self(0);
}

/// Which bytes a ledger had at some moment: another one means that some may have come since.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Version {
    last: Age,
    journal: u64,
}

/// A write, or a copy of what is held and journaled, from when it starts until it is finished.
#[must_use]
pub(super) struct Landing {
    brings: Vec<Brought>,
    // The age of a write, which is under way until it is finished.
    writes: Option<Age>,
}

struct Brought {
    range: Range<u64>,
    age: Age,
    held: bool,
}

impl Landing {
    /// The parts of `range` it brings, and how new each is.
    pub(super) fn within(&self, range: &Range<u64>) -> Vec<(Range<u64>, Age)> {
        self.parts(range, |_| true)
    }

    /// As [`within`](Self::within), of what was held when it started.
    pub(super) fn held_within(&self, range: &Range<u64>) -> Vec<(Range<u64>, Age)> {
        self.parts(range, |brought| brought.held)
    }

    /// What it brings, those parts that touch as one.
    pub(super) fn ranges(&self) -> Vec<Range<u64>> {
        merged(self.brings.iter().map(|part| part.range.clone()).collect())
    }

    fn parts(
        &self,
        range: &Range<u64>,
        wanted: impl Fn(&Brought) -> bool,
    ) -> Vec<(Range<u64>, Age)> {
        let brings = self.brings.iter().filter(|brought| wanted(brought));
        brings
            .map(|part| {
                let both = part.range.start.max(range.start)..part.range.end.min(range.end);
                (both, part.age)
            })
            .filter(|(both, _)| both.start < both.end)
            .collect()
    }
}

/// A placed record replayed from a journal.
pub(super) struct Claim {
    pub(super) range: Range<u64>,
    pub(super) crc: u32,
    age: Age,
    /// Bytes the journal held here before the claim, kept in case the output lost it.
    pub(super) fallback: Vec<Range<u64>>,
}

impl Ledger {
    /// Opens the ledger with its journal at `journal`, or starts one; returns the records an earlier run left there, for [`replay`](Self::replay).
    pub(super) fn open(journal: &Path, spill: PathBuf) -> io::Result<(Self, Vec<Record>)> {
        let (journal, records) = Journal::open(journal)?;
        let ledger = Self {
            journal,
            kept: Payloads::default(),
            hold: Hold::new(spill)?,
            placed: Runs::default(),
            parked: RangeSet::default(),
            claims: Vec::new(),
            unchecked: Vec::new(),
            last: Age::OLDEST,
            writing: Vec::new(),
            skipped: Vec::new(),
            rebuilt: Runs::default(),
            journaling: Arc::default(),
            landing: Arc::default(),
        };
        Ok((ledger, records))
    }

    /// Takes in what an earlier run recorded, with the groups in it by where their record is, but
    /// for those not made again any more; returns the furthest byte of it.
    pub(super) fn replay(
        &mut self,
        records: Vec<Record>,
        mut let_go: HashMap<u64, Vec<Group>>,
    ) -> u64 {
        let mut furthest = 0;
        let mut placed = Vec::new();
        for record in records {
            let age = self.next_age();
            furthest = furthest.max(match &record {
                Record::Bytes { range, .. } | Record::Placed { range, .. } => range.end,
                Record::Rebuilt(_) => 0,
            });
            match record {
                Record::Bytes { range, at } => {
                    self.kept.insert(range, age, at);
                }
                Record::Placed { range, crc } => placed.push((age, range, crc)),
                Record::Rebuilt(at) => {
                    for mut group in let_go.remove(&at.start).unwrap_or_default() {
                        furthest = furthest.max(group.range.end);
                        group.age = age;
                        self.made_again(group);
                    }
                }
            }
        }
        for range in self.journaled(&(0..u64::MAX)) {
            self.parked.insert(range);
        }
        let mut later = RangeSet::default();
        for (age, range, crc) in placed.into_iter().rev() {
            let mut fallback = RangeSet::default();
            for older in self.kept.older_than(&range, age) {
                self.parked.remove(older.clone());
                // What a later claim covers is that claim's to fall back on.
                for (part, is_later) in later.split(older) {
                    if !is_later {
                        fallback.insert(part);
                    }
                }
            }
            later.insert(range.clone());
            self.unchecked.push(range.clone());
            self.claims.push(Claim {
                range,
                crc,
                age,
                fallback: fallback.ranges(),
            });
        }
        self.unchecked.reverse();
        self.claims.reverse();
        furthest
    }

    /// What tells this volume's files from any other's, wherever it is renamed to.
    pub(super) fn identity(&self) -> String {
        self.journal.identity()
    }

    pub(super) fn journal_path(&self) -> &Path {
        self.journal.path()
    }

    /// Goes by other paths from now on, moving the files there; the journal's only while it is still its own.
    pub(super) fn rename(
        &mut self,
        journal: PathBuf,
        spill: PathBuf,
        has_journal: bool,
    ) -> io::Result<()> {
        if has_journal {
            self.journal.flush()?;
            fs::rename(self.journal.path(), &journal)?;
        }
        self.journal.set_path(journal);
        self.hold.rename(spill)
    }

    pub(super) fn flush(&mut self) -> io::Result<()> {
        self.journal.flush()
    }

    /// Closes the journal, which is opened again when it is next used.
    pub(super) fn close(&mut self) -> io::Result<()> {
        self.journal.close()
    }

    pub(super) fn is_open(&self) -> bool {
        self.journal.is_open()
    }

    /// Lets go of what is held and deletes the journal.
    pub(super) fn release(&mut self) -> io::Result<()> {
        self.hold.clear();
        self.rebuilt = Runs::default();
        self.journal.remove()
    }

    /// As [`release`](Self::release), taking the spill file even while a spill is being written to it.
    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.hold.remove()?;
        self.journal.remove()
    }

    pub(super) fn landing(&self) -> Arc<RwLock<()>> {
        Arc::clone(&self.landing)
    }

    fn next_age(&mut self) -> Age {
        // Leaves one between any two, for `compare`.
        self.last.0 += 2;
        self.last
    }

    /// Starts a write of `range`, newer than all there is.
    pub(super) fn start(&mut self, range: Range<u64>) -> Landing {
        let age = self.next_age();
        self.writing.push((range.clone(), age));
        Landing {
            brings: vec![Brought {
                range,
                age,
                held: false,
            }],
            writes: Some(age),
        }
    }

    /// Starts a copy of the newest there is of `range`, held or journaled; returns where to read it.
    pub(super) fn start_copy(&mut self, range: Range<u64>) -> io::Result<(Landing, Sources)> {
        let mut brings = Vec::new();
        for (range, held) in self.hold.pieces(range.clone()) {
            match held {
                Some(run) => brings.push(Brought {
                    range,
                    age: run.age,
                    held: true,
                }),
                None => brings.extend(self.kept.ages(&range).map(|(range, age)| Brought {
                    range,
                    age,
                    held: false,
                })),
            }
        }
        let landing = Landing {
            brings,
            writes: None,
        };
        Ok((landing, self.sources(range)?))
    }

    /// Ends a write or a copy, however much of it landed. What did not is older bytes still, wherever they were.
    pub(super) fn finish(&mut self, landing: Landing) {
        if let Some(age) = landing.writes {
            self.writing.retain(|&(_, writing)| writing != age);
        }
    }

    /// Holds `bytes` at `start`, which `landing` brings, where there is nothing newer; returns what to spill them by.
    pub(super) fn hold(
        &mut self,
        landing: &Landing,
        start: u64,
        bytes: &[u8],
    ) -> Vec<(Range<u64>, Age)> {
        let data = Data::Memory(bytes.into(), 0);
        let range = start..start + bytes.len() as u64;
        let held = landing.within(&range);
        for (part, age) in &held {
            for part in self.kept.none_newer(part, *age) {
                let data = data.from(part.start - start);
                self.hold.insert(part, data, *age);
            }
        }
        held
    }

    /// Notes that an output has the `part` of what `landing` brings, and lets go of what else there is of it, but for newer bytes.
    pub(super) fn landed_in_output(&mut self, landing: &Landing, part: &Range<u64>) {
        for (part, age) in landing.within(part) {
            self.hold.release(&part, age);
            self.kept.let_go_older(&part, age);
        }
    }

    /// Notes that `range`, held or journaled, is to be copied once it can be placed.
    pub(super) fn park(&mut self, range: Range<u64>) {
        self.parked.insert(range);
    }

    /// Queues a record that an output has `range`, whose bytes there have CRC32 `crc`; `crc_of` reads that of what is left of one it goes over in part.
    pub(super) fn placed(
        &mut self,
        range: Range<u64>,
        crc: u32,
        crc_of: impl Fn(&Range<u64>) -> Option<u32>,
    ) -> io::Result<()> {
        self.journal.queue_placed(range.clone(), crc);
        // A record written over in part no longer matches, so what is left of it gets its own, read under the lock so no write there is recorded in between.
        for left in self.placed.left_by(&range) {
            // What is held or journaled as well is no older there, and a restart takes the later record for newer.
            for (left, only) in self.only_in_output(left) {
                if let Some(crc) = only.then(|| crc_of(&left)).flatten() {
                    self.journal.queue_placed(left, crc);
                }
            }
        }
        self.placed.insert(range, ());
        self.journal.flush_full()
    }

    /// Notes that the output of a member that is done has all of `span`. With `whole` nothing else there is of it is needed, not even to read it back.
    pub(super) fn done(&mut self, span: Range<u64>, whole: bool) {
        if whole {
            self.hold.release(&span, self.last);
            self.kept.let_go(&span);
        }
        self.placed.insert(span, ());
    }

    /// Notes that `span` is in no output any more.
    pub(super) fn forget_placed(&mut self, span: &Range<u64>) {
        self.placed.cut(span);
    }

    /// Holds again and parks what an output given up has of `span`, read from where `source` says each offset is. What is journaled as well is left there.
    pub(super) fn take_back(&mut self, span: &Range<u64>, source: impl Fn(u64) -> Option<Source>) {
        for (run, ()) in self.placed.cut(span) {
            let kept = RangeSet::from(self.kept.covered(&run));
            for (piece, journaled) in kept.split(run) {
                if journaled {
                    continue;
                }
                let data = match source(piece.start) {
                    Some(Source::File(file, at)) => Data::Spilled(file, at),
                    Some(Source::Cipher(view, at)) => Data::Cipher(view, at),
                    _ => continue,
                };
                self.hold.insert(piece.clone(), data, Age::OLDEST);
                self.parked.insert(piece);
            }
        }
    }

    /// The parts of `range` waiting to be copied.
    pub(super) fn parked(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.parked.overlapping(range)
    }

    /// Takes from what is parked the parts of `range` that can go to an output now.
    pub(super) fn unpark_for_output(&mut self, range: Range<u64>) -> Vec<Range<u64>> {
        let mut due = Vec::new();
        for (part, unchecked) in self.unchecked_in(&range).split(range) {
            if !unchecked {
                self.parked.remove(part.clone());
                due.push(part);
            }
        }
        due
    }

    /// Takes `range` from what is parked; returns the parts of it the journal does not have yet.
    pub(super) fn unpark_for_journal(&mut self, range: Range<u64>) -> Vec<Range<u64>> {
        self.parked.remove(range.clone());
        self.hold.covered(&range)
    }

    /// Takes the replayed claims whose range `can_check` says can be checked now.
    pub(super) fn take_claims(&mut self, can_check: impl Fn(&Range<u64>) -> bool) -> Vec<Claim> {
        let (ready, waiting) = std::mem::take(&mut self.claims)
            .into_iter()
            .partition(|claim| can_check(&claim.range));
        self.claims = waiting;
        ready
    }

    /// Puts back a claim that can't be checked yet.
    pub(super) fn put_back(&mut self, claim: Claim) {
        self.claims.push(claim);
    }

    /// Notes that an output still has what `claim` says, which then replaces older journal bytes if `outdates`.
    pub(super) fn vouch(&mut self, claim: &Claim, outdates: bool) {
        // Records can overlap, and a write over some of one has to leave the rest of each with a record.
        let mut run = claim.range.clone();
        for left in self.placed.left_by(&claim.range) {
            run = run.start.min(left.start)..run.end.max(left.end);
        }
        self.placed.insert(run, ());
        if outdates {
            self.kept.let_go_older(&claim.range, claim.age);
        }
    }

    /// Lets writes into the range of a claim, now it is checked; returns what was held back from there.
    pub(super) fn checked(&mut self, range: &Range<u64>) -> Vec<Range<u64>> {
        if let Some(index) = self.unchecked.iter().position(|other| other == range) {
            self.unchecked.swap_remove(index);
        }
        self.parked.overlapping(range)
    }

    /// Whether no claim is left to check.
    pub(super) fn is_checked(&self) -> bool {
        self.unchecked.is_empty()
    }

    pub(super) fn unchecked_in(&self, range: &Range<u64>) -> RangeSet {
        let mut unchecked = RangeSet::default();
        for other in &self.unchecked {
            let both = other.start.max(range.start)..other.end.min(range.end);
            if both.start < both.end {
                unchecked.insert(both);
            }
        }
        unchecked
    }

    /// Records `bytes` of `age` at `start` in the journal; returns room reserved for those too big to queue.
    pub(super) fn journal(
        &mut self,
        start: u64,
        bytes: &[u8],
        age: Age,
    ) -> io::Result<Option<Slot>> {
        let range = start..start + bytes.len() as u64;
        self.queue_or_reserve(
            Extent {
                range,
                age,
                moved: false,
                _under_way: Arc::clone(&self.journaling),
            },
            bytes,
        )
    }

    /// As [`journal`](Self::journal), for `bytes` held until now. It leaves them where they are if not all of them still are held, or while a write to some of them is under way.
    pub(super) fn move_to_journal(
        &mut self,
        start: u64,
        bytes: &[u8],
        age: Age,
    ) -> io::Result<Option<Slot>> {
        let range = start..start + bytes.len() as u64;
        if !self.hold.holds(&range, age) {
            return Ok(None);
        }
        let mut writing = self.writing.iter();
        if writing.any(|(other, _)| other.start < range.end && range.start < other.end) {
            // What that write has in the journal already comes before this would, so a restart would take this for newer.
            self.skipped.push((range, age));
            return Ok(None);
        }
        self.queue_or_reserve(
            Extent {
                range,
                age,
                moved: true,
                _under_way: Arc::clone(&self.journaling),
            },
            bytes,
        )
    }

    fn queue_or_reserve(&mut self, extent: Extent, bytes: &[u8]) -> io::Result<Option<Slot>> {
        if !Journal::queues(bytes.len() as u64) {
            return self.journal.reserve(extent).map(Some);
        }
        let recorded = self.journal.queue_bytes(extent, bytes);
        self.recorded(recorded);
        self.journal.flush_full()?;
        Ok(None)
    }

    /// Notes that the journal has what it reserved room for.
    pub(super) fn recorded(&mut self, recorded: Recorded) {
        let Recorded {
            extent: Extent {
                range, age, moved, ..
            },
            at,
        } = recorded;
        if !moved {
            self.kept.insert(range.clone(), age, at);
            self.hold.release(&range, age);
            return;
        }
        // A write may have landed over some of it since, and that been taken back.
        for (part, _) in self.hold.of_age(&range, age) {
            self.kept
                .insert(part.clone(), age, at + (part.start - range.start));
            self.hold.release(&part, age);
        }
    }

    pub(super) fn memory(&self) -> u64 {
        self.hold.memory()
    }

    pub(super) fn let_go_held(&mut self) {
        self.hold.clear();
    }

    /// Moves what is held in memory to the journal; what fails to stays held.
    pub(super) fn keep_held(&mut self) {
        for (range, run) in self.hold.runs(|run| !run.is_spilled()) {
            let _ = self.keep(range, &run);
        }
    }

    // Journals the held `run` of bytes at `range`.
    fn keep(&mut self, range: Range<u64>, run: &Run) -> io::Result<()> {
        let bytes = run.bytes(&range)?;
        if let Some(slot) = self.move_to_journal(range.start, &bytes, run.age)? {
            let recorded = slot.write_bytes(&bytes)?;
            self.recorded(recorded);
        }
        Ok(())
    }

    /// What of `range` is still held and of `age`.
    pub(super) fn held_of_age(&self, range: &Range<u64>, age: Age) -> Vec<(Range<u64>, Run)> {
        self.hold.of_age(range, age)
    }

    /// Takes what [`move_to_journal`](Self::move_to_journal) left for a write under way, to try again.
    pub(super) fn take_skipped(&mut self) -> Vec<(Range<u64>, Age)> {
        std::mem::take(&mut self.skipped)
    }

    /// What is held in the spill file, for its caller to move out and then [`unclaim_spill`](Self::unclaim_spill); `None` without one, or while another does.
    pub(super) fn claim_spill(&mut self) -> Option<Vec<(Range<u64>, Run)>> {
        self.hold
            .claim_spill()
            .then(|| self.hold.runs(Run::is_spilled))
    }

    pub(super) fn unclaim_spill(&mut self) {
        self.hold.unclaim_spill();
    }

    /// Reserves spill room for what is still held in memory of the bytes of `age` held together at `range`.
    pub(super) fn reserve_spill(
        &mut self,
        range: &Range<u64>,
        age: Age,
    ) -> io::Result<Option<Spilling>> {
        self.hold.reserve_spill(range, age)
    }

    pub(super) fn commit_spill(&mut self, spilling: &Spilling, wrote: bool) {
        self.hold.commit_spill(spilling, wrote);
    }

    /// `range` cut where what is held starts or stops, and whether each piece is.
    #[cfg(feature = "encryption")]
    pub(super) fn held_pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, bool)> {
        let pieces = self.hold.pieces(range).into_iter();
        pieces
            .map(|(piece, held)| (piece, held.is_some()))
            .collect()
    }

    pub(super) fn held(&self) -> RangeSet {
        self.hold.ranges()
    }

    /// How many bytes from `start` on are held.
    pub(super) fn held_from(&self, start: u64) -> u64 {
        self.hold.len_from(start)
    }

    /// The parts of `range` the journal has.
    pub(super) fn journaled(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.kept.covered(range)
    }

    /// Bytes from `start` on that wait in the journal for the rest to be extracted.
    pub(super) fn journaled_from(&self, start: u64) -> u64 {
        let parked = self.parked.overlapping(&(start..u64::MAX)).into_iter();
        parked
            .flat_map(|range| self.journaled(&range))
            .map(|run| {
                let held = self.hold.covered(&run);
                run.end - run.start - held.iter().map(|part| part.end - part.start).sum::<u64>()
            })
            .sum()
    }

    pub(super) fn version(&self) -> Version {
        Version {
            last: self.last,
            journal: self.journal.end(),
        }
    }

    // Whether nothing came since `seen`, or is on its way.
    fn is_as_at(&self, seen: Version) -> bool {
        self.version() == seen
            && self.writing.is_empty()
            && Arc::strong_count(&self.journaling) == 1
    }

    /// A journal without what `groups` give again, which were made from what this had at `seen`,
    /// and those with the groups there already. `None` where something came since, or where the
    /// journal says what an output has.
    pub(super) fn without(
        &mut self,
        seen: Version,
        groups: Vec<Groups>,
    ) -> io::Result<Option<(Vec<Groups>, Replacement)>> {
        let is_placed = !self.placed.covered(&(0..u64::MAX)).is_empty();
        if !self.is_as_at(seen) || !self.is_checked() || is_placed {
            return Ok(None);
        }
        let gone = groups.iter().flat_map(|groups| &groups.groups);
        let gone = gone.map(|group| group.range.clone());
        let gone = RangeSet::from(gone.collect::<Vec<_>>());
        let mut left = Vec::new();
        for (run, age, at) in self.kept.runs() {
            for (part, gone) in gone.split(run.clone()) {
                if !gone {
                    left.push((part.clone(), age, at + (part.start - run.start)));
                }
            }
        }
        let earlier: Vec<_> = self
            .rebuilt
            .iter()
            .map(|(_, group)| Arc::clone(group))
            .collect();
        let earlier = earlier.into_iter().map(|group| {
            let records = self.payload(&group.records)?;
            Ok((group, records))
        });
        let groups = with_earlier(groups, earlier.collect::<io::Result<_>>()?);
        let payloads = groups.iter().map(Groups::to_payload);
        let payloads = payloads.collect::<io::Result<_>>()?;
        let journal = self.journal.replacement(left, payloads)?;
        Ok(Some((groups, journal)))
    }

    /// Goes on with `journal`, which has `groups` for some of what this one has and for all that
    /// was let go of before, unless something came since `seen`.
    pub(super) fn let_go(
        &mut self,
        seen: Version,
        groups: Vec<Groups>,
        journal: Written,
    ) -> io::Result<()> {
        if !self.is_as_at(seen) {
            return journal.discard();
        }
        let (kept, starts) = self.journal.replace(journal)?;
        self.kept = Payloads::default();
        for (part, age, at) in kept {
            self.kept.insert(part, age, at);
        }
        self.rebuilt = Runs::default();
        for (groups, at) in groups.into_iter().zip(starts) {
            for group in groups.recorded_at(at) {
                self.made_again(group);
            }
        }
        Ok(())
    }

    /// An age for what is made again and compared with what there is now: newer than all of that,
    /// or just older than the first write under way, whose bytes are yet to be seen.
    pub(super) fn compare(&mut self) -> Age {
        match self.writing.iter().map(|&(_, age)| age).min() {
            Some(Age(first)) => Age(first - 1),
            None => self.next_age(),
        }
    }

    /// Records `groups`, and lets go of what is held and journaled of them. One stays where
    /// something came since it was compared, or is on its way. Returns the others' outputs, and
    /// how much the journal had of them.
    pub(super) fn let_go_groups(
        &mut self,
        mut groups: Groups,
    ) -> io::Result<(Vec<Range<u64>>, u64)> {
        // The journal could have what came since before this record, and a restart would take it
        // for older.
        groups.groups.retain(|group| {
            let range = &group.range;
            let mut writing = self.writing.iter();
            let is_written =
                writing.any(|(other, _)| other.start < range.end && range.start < other.end);
            let mut ages = self.kept.ages(range);
            !is_written
                && !self.hold.has_newer(range, group.age)
                && ages.all(|(_, age)| age < group.age)
        });
        if groups.groups.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let (payload, start) = groups.to_payload()?;
        let at = self.journal.write_rebuilt(&payload)? + start;
        let mut outputs = Vec::new();
        let mut journaled = 0;
        for group in groups.recorded_at(at) {
            journaled += self.kept_len(&group.range);
            outputs.push(group.output.clone());
            self.made_again(group);
        }
        Ok((outputs, journaled))
    }

    // Notes that `group` gives again what there is of it that is no newer, and lets go of that.
    fn made_again(&mut self, group: Group) {
        let range = group.range.clone();
        self.hold.release(&range, group.age);
        self.kept.let_go_older(&range, group.age);
        for (part, elsewhere) in split_by(merged(self.elsewhere(&range)), range.clone()) {
            if !elsewhere {
                self.parked.remove(part);
            }
        }
        self.rebuilt.insert(range, Arc::new(group));
    }

    // What of `range` is held or journaled.
    fn elsewhere(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        let mut elsewhere = self.hold.covered(range);
        elsewhere.extend(self.kept.covered(range));
        elsewhere
    }

    /// How many bytes of `range` the journal has.
    pub(super) fn kept_len(&self, range: &Range<u64>) -> u64 {
        let kept = self.kept.covered(range).into_iter();
        kept.map(|run| run.end - run.start).sum()
    }

    /// Whether any of `range` was let go of.
    pub(super) fn has_let_go(&self, range: &Range<u64>) -> bool {
        !self.rebuilt.overlapping(range).is_empty()
    }

    /// What is held of `range` in memory.
    pub(super) fn in_memory(&self, range: &Range<u64>) -> Vec<(Range<u64>, Run)> {
        self.hold.in_memory(range)
    }

    /// Up to `most` groups from the one at `offset` or the first after it, and the one before.
    pub(super) fn groups_from(
        &self,
        offset: u64,
        most: usize,
    ) -> (Option<Arc<Group>>, Vec<Arc<Group>>) {
        let mut before = None;
        let mut groups = Vec::new();
        for (range, group) in self.rebuilt.iter() {
            if range.end <= offset {
                before = Some(Arc::clone(group));
            } else if groups.len() < most {
                groups.push(Arc::clone(group));
            } else {
                break;
            }
        }
        (before, groups)
    }

    pub(super) fn journal_file(&mut self) -> io::Result<Arc<std::fs::File>> {
        self.journal.file()
    }

    /// Up to `most` bytes that nothing but what was let go of has.
    pub(super) fn next_let_go(&self, most: u64) -> Option<Range<u64>> {
        let elsewhere = merged(self.elsewhere(&(0..u64::MAX)));
        self.rebuilt.iter().find_map(|(range, _)| {
            let mut pieces = split_by(elsewhere.clone(), range);
            let (piece, _) = pieces.find(|(_, elsewhere)| !elsewhere)?;
            Some(piece.start..piece.end.min(piece.start + most))
        })
    }

    /// Notes that nothing is made again any more, the journal having all of it.
    pub(super) fn took_back(&mut self) -> io::Result<()> {
        if self.rebuilt.iter().next().is_none() {
            return Ok(());
        }
        self.rebuilt = Runs::default();
        self.journal.close()
    }

    /// The journal's bytes at `range`, for a record it holds there.
    pub(super) fn payload(&mut self, range: &Range<u64>) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; (range.end - range.start) as usize];
        super::files::read_at(&*self.journal.file()?, &mut bytes, range.start)?;
        Ok(bytes)
    }

    /// What the journal and outputs have, or did.
    pub(super) fn received(&self) -> Vec<Range<u64>> {
        let mut received = self.kept.covered(&(0..u64::MAX));
        received.extend(self.rebuilt.covered(&(0..u64::MAX)));
        received.extend(self.placed.covered(&(0..u64::MAX)));
        merged(received)
    }

    /// Where the run from `pos` that is held, journaled or in an output ends, cut at `end`; `pos` when it is nowhere.
    pub(super) fn received_to(&self, pos: u64, end: u64) -> u64 {
        let mut to = pos;
        while to < end {
            let next = self.run_to(to, end).max(self.placed.run_to(to, end));
            let next = next.max(self.rebuilt.run_to(to, end));
            if next <= to {
                break;
            }
            to = next;
        }
        to
    }

    // Where the held or the journaled run from `pos` ends, whichever is longer, cut at `end`; `pos` when neither is there.
    fn run_to(&self, pos: u64, end: u64) -> u64 {
        let held = self.hold.held_to(pos, end);
        held.max(self.kept.held_to(pos, end))
    }

    /// The run of held or journaled bytes from `start`, cut at `end`.
    pub(super) fn readable_run(&self, start: u64, end: u64) -> Option<Range<u64>> {
        let mut pos = start;
        loop {
            let next = self.run_to(pos, end);
            if next <= pos {
                break;
            }
            pos = next;
        }
        (pos > start).then_some(start..pos)
    }

    /// `range` cut where what is only in an output starts or stops, and whether each piece is. What is held or journaled as well is no older there.
    pub(super) fn only_in_output(&self, range: Range<u64>) -> Vec<(Range<u64>, bool)> {
        let mut pieces = Vec::new();
        for (piece, elsewhere) in split_by(merged(self.elsewhere(&range)), range) {
            match elsewhere {
                true => pieces.push((piece, false)),
                false => pieces.extend(split_by(self.placed.covered(&piece), piece)),
            }
        }
        pieces
    }

    /// Held bytes first, as they are newer than the journal's, then the journal's.
    pub(super) fn sources(&mut self, range: Range<u64>) -> io::Result<Sources> {
        let mut sources = Vec::new();
        for (piece, held) in self.hold.pieces(range) {
            match held.map(|run| run.data) {
                Some(Data::Memory(bytes, from)) => {
                    sources.push((piece, Source::Memory(bytes, from)));
                }
                Some(Data::Spilled(file, at)) => sources.push((piece, Source::File(file, at))),
                Some(Data::Cipher(view, at)) => sources.push((piece, Source::Cipher(view, at))),
                None => sources.extend(self.journaled_sources(piece)?),
            }
        }
        Ok(sources)
    }

    pub(super) fn journaled_sources(&mut self, range: Range<u64>) -> io::Result<Sources> {
        let pieces = self.kept.pieces(range);
        let end = pieces
            .iter()
            .filter_map(|(piece, at)| at.map(|at| at + (piece.end - piece.start)))
            .max();
        let file = match end {
            Some(end) => {
                if !self.journal.written_to(end) {
                    self.journal.flush()?;
                }
                Some(self.journal.file()?)
            }
            None => None,
        };
        let mut sources = Vec::new();
        for (piece, at) in pieces {
            if let (Some(at), Some(file)) = (at, &file) {
                sources.push((piece, Source::File(Arc::clone(file), at)));
                continue;
            }
            for (piece, group) in self.rebuilt.pieces(piece) {
                let source = match group {
                    Some(group) => Source::Rebuilt(self.journal.file()?, group),
                    None => Source::Zeros,
                };
                sources.push((piece, source));
            }
        }
        Ok(sources)
    }

    pub(super) fn read(&mut self, range: Range<u64>, buffer: &mut [u8]) -> io::Result<()> {
        let sources = self.sources(range.clone())?;
        read_sources(&sources, range.start, buffer)
    }
}

#[cfg(test)]
mod tests;
