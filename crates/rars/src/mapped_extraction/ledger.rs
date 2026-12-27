use super::ranges::{RangeSet, Runs};
use super::{read_sources, Source};
use hold::{Data, Hold};
use journal::{Journal, Payloads};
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
    journaled: RangeSet,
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
    // Held for reading by a write, and for writing by what copies older bytes or moves them to the journal, where they would pass for newer than a write under way. Taken before the set's lock.
    landing: Arc<RwLock<()>>,
}

/// A placed record replayed from a journal.
pub(super) struct Claim {
    pub(super) range: Range<u64>,
    pub(super) crc: u32,
    // Its place in the journal.
    order: u64,
    /// Bytes the journal held here before the claim, kept in case the output lost it.
    pub(super) fallback: Vec<Range<u64>>,
}

/// Where bytes kept in a journal come from, which says what is held there that they replace.
#[derive(Clone, Copy)]
pub(super) enum Origin {
    /// A write: all of it.
    Written,
    /// The hold insert of this serial: only that.
    Held(u64),
    /// Rebuilt from an output: nothing, as what is held is yet to be copied over that.
    #[cfg(feature = "encryption")]
    Rebuilt,
}

/// What was held and journaled when a write or a copy began, all of it older than what that puts in an output.
#[derive(Clone, Copy)]
pub(super) struct Before {
    held: u64,
    journaled: u64,
}

impl Ledger {
    /// Opens the ledger with its journal at `journal`, or starts one; returns the records an earlier run left there, for [`replay`](Self::replay).
    pub(super) fn open(journal: &Path, spill: PathBuf) -> io::Result<(Self, Vec<(u64, Record)>)> {
        let (journal, records) = Journal::open(journal)?;
        let ledger = Self {
            journal,
            journaled: RangeSet::default(),
            kept: Payloads::default(),
            hold: Hold::new(spill)?,
            placed: Runs::default(),
            parked: RangeSet::default(),
            claims: Vec::new(),
            unchecked: Vec::new(),
            landing: Arc::default(),
        };
        Ok((ledger, records))
    }

    /// Takes in what an earlier run recorded; returns the furthest byte of it.
    pub(super) fn replay(&mut self, records: Vec<(u64, Record)>) -> u64 {
        let mut furthest = 0;
        let mut placed = Vec::new();
        for (order, record) in records {
            furthest = furthest.max(match &record {
                Record::Bytes { range, .. } | Record::Placed { range, .. } => range.end,
            });
            match record {
                Record::Bytes { range, at } => {
                    self.landed(Recorded { range, order, at }, Origin::Written);
                }
                Record::Placed { range, crc } => placed.push((order, range, crc)),
            }
        }
        for range in self.journaled.ranges() {
            self.parked.insert(range);
        }
        for (index, (order, range, crc)) in placed.iter().enumerate() {
            let mut fallback = RangeSet::default();
            for older in self.kept.older_than(range, *order) {
                self.parked.remove(older.clone());
                fallback.insert(older);
            }
            // What a later claim covers is that claim's to fall back on.
            for (_, later, _) in &placed[index + 1..] {
                fallback.remove(later.clone());
            }
            self.unchecked.push(range.clone());
            self.claims.push(Claim {
                range: range.clone(),
                crc: *crc,
                order: *order,
                fallback: fallback.ranges(),
            });
        }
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

    pub(super) fn before(&self) -> Before {
        Before {
            held: self.hold.last_serial(),
            journaled: self.journal.next_order(),
        }
    }

    /// Holds `bytes` at `start`, over anything held there before; returns its serial.
    pub(super) fn hold(&mut self, start: u64, bytes: &[u8]) -> u64 {
        self.hold.insert(start, bytes.into())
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
            if let Some(crc) = crc_of(&left) {
                self.journal.queue_placed(left, crc);
            }
        }
        self.placed.insert(range, ());
        self.journal.flush_full()
    }

    /// Lets go of what was in `range` when a write to its output began.
    pub(super) fn replaced(&mut self, range: &Range<u64>, before: &Before) {
        self.hold.release_until(range, before.held);
        self.outdate(range, before.journaled);
    }

    /// Lets go of `range` once a copy that began at `before` took it from the hold insert `serial`.
    pub(super) fn copied(&mut self, range: &Range<u64>, serial: u64, before: &Before) {
        self.hold.release(range, serial);
        self.outdate(range, before.journaled);
    }

    /// Notes that `span` is in no output any more.
    pub(super) fn forget_placed(&mut self, span: &Range<u64>) {
        self.placed.cut(span);
    }

    /// Holds again and parks what an output given up had `written`, read from where `source` says each offset is. What is journaled as well is left there.
    pub(super) fn take_back(
        &mut self,
        written: impl Iterator<Item = Range<u64>>,
        source: impl Fn(u64) -> Option<Source>,
    ) {
        for run in written {
            for (piece, journaled) in self.journaled.split(run) {
                if journaled {
                    continue;
                }
                let data = match source(piece.start) {
                    Some(Source::File(file, at)) => Data::Spilled(file, at),
                    Some(Source::Cipher(view, at)) => Data::Cipher(view, at),
                    _ => continue,
                };
                self.hold.insert_data(piece.clone(), data);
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
        self.placed.insert(claim.range.clone(), ());
        if outdates {
            self.outdate(&claim.range, claim.order);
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

    /// Returns room reserved for a record too big to queue; bytes the hold insert they come from let go of are left out.
    pub(super) fn journal_or_reserve(
        &mut self,
        start: u64,
        bytes: &[u8],
        origin: Origin,
    ) -> io::Result<Option<Slot>> {
        let range = start..start + bytes.len() as u64;
        if matches!(origin, Origin::Held(serial) if !self.hold.holds(&range, serial)) {
            return Ok(None);
        }
        if !Journal::queues(range.end - range.start) {
            return self.journal.reserve(range).map(Some);
        }
        let recorded = self.journal.queue_bytes(start, bytes);
        self.landed(recorded, origin);
        self.journal.flush_full()?;
        Ok(None)
    }

    pub(super) fn landed(&mut self, recorded: Recorded, origin: Origin) {
        let Recorded { range, order, at } = recorded;
        match origin {
            Origin::Written => self.hold.release_all(&range),
            Origin::Held(serial) => self.hold.release(&range, serial),
            #[cfg(feature = "encryption")]
            Origin::Rebuilt => {}
        }
        self.kept.insert(range.clone(), order, at);
        self.journaled.insert(range);
    }

    // An output has newer bytes for `range` than records placed before `order`, which nothing is to copy over them.
    fn outdate(&mut self, range: &Range<u64>, order: u64) {
        for older in self.kept.let_go_older(range, order) {
            self.journaled.remove(older);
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
        if let Some(slot) = self.journal_or_reserve(range.start, &bytes, run.origin())? {
            let recorded = slot.write_bytes(&bytes)?;
            self.landed(recorded, run.origin());
        }
        Ok(())
    }

    /// What the hold insert `serial` still holds.
    pub(super) fn held_by(&self, serial: u64) -> Vec<(Range<u64>, Run)> {
        self.hold.runs(|run| run.serial == serial)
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

    /// Reserves spill room for what the hold insert `serial` still holds in memory.
    pub(super) fn reserve_spill(&mut self, serial: u64) -> io::Result<Option<Spilling>> {
        self.hold.reserve_spill(serial)
    }

    pub(super) fn commit_spill(&mut self, spilling: &Spilling, wrote: bool) {
        self.hold.commit_spill(spilling, wrote);
    }

    /// `range` cut into the runs held, each with the serial of its insert, and gaps as `None`.
    pub(super) fn held_pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<u64>)> {
        let pieces = self.hold.pieces(range).into_iter();
        pieces
            .map(|(piece, run)| (piece, run.map(|run| run.serial)))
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
        self.journaled.overlapping(range)
    }

    /// Bytes from `start` on that wait in the journal for the rest to be extracted.
    pub(super) fn journaled_from(&self, start: u64) -> u64 {
        let parked = self.parked.overlapping(&(start..u64::MAX)).into_iter();
        parked
            .flat_map(|range| self.journaled.overlapping(&range))
            .map(|run| {
                let held = self.hold.covered(&run);
                run.end - run.start - held.iter().map(|part| part.end - part.start).sum::<u64>()
            })
            .sum()
    }

    /// What the journal and outputs have.
    pub(super) fn received(&self) -> RangeSet {
        let mut received = self.journaled.clone();
        for (range, ()) in self.placed.iter() {
            received.insert(range);
        }
        received
    }

    /// Where the held or the journaled run from `pos` ends, whichever is longer, cut at `end`; `pos` when neither is there.
    pub(super) fn run_to(&self, pos: u64, end: u64) -> u64 {
        let held = self.hold.held_to(pos, end);
        let journaled = self.journaled.run_from(pos, end);
        journaled.map_or(held, |run| held.max(run.end))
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

    /// Held bytes first, as they are newer than the journal's, then the journal's.
    pub(super) fn sources(&mut self, range: Range<u64>) -> io::Result<Vec<(Range<u64>, Source)>> {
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

    pub(super) fn journaled_sources(
        &mut self,
        range: Range<u64>,
    ) -> io::Result<Vec<(Range<u64>, Source)>> {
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
        let sources = pieces.into_iter().map(|(piece, at)| match (at, &file) {
            (Some(at), Some(file)) => (piece, Source::File(Arc::clone(file), at)),
            _ => (piece, Source::Zeros),
        });
        Ok(sources.collect())
    }

    pub(super) fn read(&mut self, range: Range<u64>, buffer: &mut [u8]) -> io::Result<()> {
        let sources = self.sources(range.clone())?;
        read_sources(&sources, range.start, buffer)
    }
}

#[cfg(test)]
mod tests;
