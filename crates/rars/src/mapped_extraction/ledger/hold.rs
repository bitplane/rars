use super::Origin;
use crate::mapped_extraction::files::{read_at, remove_if_present, write_all_at, PRIVATE};
use crate::mapped_extraction::ranges::{Advance, RangeSet, Runs};
use crate::mapped_extraction::CipherView;
use crate::output_staging::with_create_mode;
use std::borrow::Cow;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

/// One volume's parked bytes: in memory, or in a scratch file once the set is over its budget.
pub(super) struct Hold {
    runs: Runs<Run>,
    memory: u64,
    spilled: u64,
    // Spills reserved and not yet committed, during which the spill file stays.
    spilling: usize,
    last_serial: u64,
    spill_path: PathBuf,
    spill: Option<Arc<File>>,
    spill_end: u64,
    claimed: bool,
}

#[derive(Clone)]
pub(super) enum Data {
    /// The bytes from `.1` on.
    Memory(Arc<[u8]>, usize),
    /// The bytes from `.1` on in the spill file, or in an output given up for being misplaced.
    Spilled(Arc<File>, u64),
    /// The ciphertext from `.1` on of an encrypted member's output, likewise given up.
    Cipher(Arc<CipherView>, u64),
}

/// Held bytes, and the insert they came from, so releasing what a copy read leaves a later insert alone.
#[derive(Clone)]
pub(in crate::mapped_extraction) struct Run {
    pub(super) data: Data,
    pub(super) serial: u64,
}

impl Advance for Run {
    fn advance(&self, by: u64) -> Self {
        let data = match &self.data {
            Data::Memory(bytes, from) => Data::Memory(Arc::clone(bytes), from + by as usize),
            Data::Spilled(file, at) => Data::Spilled(Arc::clone(file), at + by),
            Data::Cipher(view, at) => Data::Cipher(Arc::clone(view), at + by),
        };
        Self {
            data,
            serial: self.serial,
        }
    }
}

impl Run {
    pub(in crate::mapped_extraction) fn origin(&self) -> Origin {
        Origin::Held(self.serial)
    }

    pub(super) fn is_spilled(&self) -> bool {
        matches!(self.data, Data::Spilled(..))
    }

    /// The bytes held for `range`, all of the run.
    pub(in crate::mapped_extraction) fn bytes(
        &self,
        range: &Range<u64>,
    ) -> io::Result<Cow<'_, [u8]>> {
        let len = (range.end - range.start) as usize;
        match &self.data {
            Data::Memory(bytes, from) => Ok(Cow::Borrowed(&bytes[*from..][..len])),
            Data::Spilled(file, at) => {
                let mut bytes = vec![0; len];
                read_at(file, &mut bytes, *at)?;
                Ok(Cow::Owned(bytes))
            }
            Data::Cipher(..) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

/// Held bytes a spill writes out, and where.
pub(in crate::mapped_extraction) struct Spilling {
    serial: u64,
    range: Range<u64>,
    bytes: Arc<[u8]>,
    from: usize,
    file: Arc<File>,
    at: u64,
}

impl Spilling {
    pub(in crate::mapped_extraction) fn write(&self) -> io::Result<()> {
        let len = (self.range.end - self.range.start) as usize;
        write_all_at(&self.file, &self.bytes[self.from..][..len], self.at)
    }
}

impl Hold {
    /// A hold whose spill file is at `spill_path`; one left by an earlier run is removed.
    pub(super) fn new(spill_path: PathBuf) -> io::Result<Self> {
        remove_if_present(&spill_path)?;
        Ok(Self {
            runs: Runs::default(),
            memory: 0,
            spilled: 0,
            spilling: 0,
            last_serial: 0,
            spill_path,
            spill: None,
            spill_end: 0,
            claimed: false,
        })
    }

    pub(super) fn memory(&self) -> u64 {
        self.memory
    }

    /// Bytes held from `start` on, in memory and spilled.
    pub(super) fn len_from(&self, start: u64) -> u64 {
        if start == 0 {
            return self.memory + self.spilled;
        }
        let held = self.runs.overlapping(&(start..u64::MAX)).into_iter();
        held.map(|(run, _)| run.end - run.start).sum()
    }

    /// Holds `bytes` at `start`, over anything held there before; returns its serial.
    pub(super) fn insert(&mut self, start: u64, bytes: Arc<[u8]>) -> u64 {
        let end = start + bytes.len() as u64;
        self.insert_data(start..end, Data::Memory(bytes, 0))
    }

    /// Holds `range`, whose first byte is where `data` starts, over anything held there before.
    pub(super) fn insert_data(&mut self, range: Range<u64>, data: Data) -> u64 {
        self.cut(&range);
        self.last_serial += 1;
        let len = range.end - range.start;
        match data {
            Data::Memory(..) => self.memory += len,
            Data::Spilled(..) | Data::Cipher(..) => self.spilled += len,
        }
        let serial = self.last_serial;
        self.runs.insert(range, Run { data, serial });
        serial
    }

    /// Whether there is a spill file, and nothing has claimed it to empty it yet.
    pub(super) fn claim_spill(&mut self) -> bool {
        self.spill.is_some() && !std::mem::replace(&mut self.claimed, true)
    }

    pub(super) fn unclaim_spill(&mut self) {
        self.claimed = false;
    }

    /// The runs held that are `wanted`.
    pub(super) fn runs(&self, wanted: impl Fn(&Run) -> bool) -> Vec<(Range<u64>, Run)> {
        self.runs
            .iter()
            .filter(|(_, run)| wanted(run))
            .map(|(range, run)| (range, run.clone()))
            .collect()
    }

    /// The serial of the latest insert.
    pub(super) fn last_serial(&self) -> u64 {
        self.last_serial
    }

    /// `range` cut into held runs, and gaps as `None`.
    pub(super) fn pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<Run>)> {
        self.runs.pieces(range)
    }

    pub(super) fn covered(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        let held = self.runs.overlapping(range);
        held.into_iter().map(|(run, _)| run).collect()
    }

    /// Where the held run from `pos` ends, cut at `end`; `pos` when nothing is held there.
    pub(super) fn held_to(&self, pos: u64, end: u64) -> u64 {
        let held = self.runs.overlapping(&(pos..end)).into_iter();
        held.fold(
            pos,
            |to, (run, _)| if run.start == to { run.end } else { to },
        )
    }

    pub(super) fn ranges(&self) -> RangeSet {
        let mut ranges = RangeSet::default();
        for (run, _) in self.runs.iter() {
            ranges.insert(run);
        }
        ranges
    }

    /// Lets go of `range` where the insert `serial` still holds it.
    pub(super) fn release(&mut self, range: &Range<u64>, serial: u64) {
        self.release_where(range, |held| held == serial);
    }

    /// Lets go of `range` where the insert `serial` or one before it holds it.
    pub(super) fn release_until(&mut self, range: &Range<u64>, serial: u64) {
        self.release_where(range, |held| held <= serial);
    }

    fn release_where(&mut self, range: &Range<u64>, serial: impl Fn(u64) -> bool) {
        for (run, held) in self.runs.overlapping(range) {
            if serial(held.serial) {
                self.cut(&run);
            }
        }
    }

    /// Lets go of everything held in `range`.
    pub(super) fn release_all(&mut self, range: &Range<u64>) {
        self.cut(range);
    }

    /// Whether the insert `serial` still holds every byte of `range`.
    pub(super) fn holds(&self, range: &Range<u64>, serial: u64) -> bool {
        self.pieces(range.clone())
            .iter()
            .all(|(_, held)| held.as_ref().is_some_and(|run| run.serial == serial))
    }

    pub(super) fn clear(&mut self) {
        self.cut(&(0..u64::MAX));
    }

    /// Lets go of everything, and of the spill file even while a spill is being written to it.
    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.clear();
        self.spill = None;
        remove_if_present(&self.spill_path)
    }

    /// Reserves spill room for what the insert `serial` still holds in memory.
    pub(super) fn reserve_spill(&mut self, serial: u64) -> io::Result<Option<Spilling>> {
        let mut found: Option<(Range<u64>, Arc<[u8]>, usize)> = None;
        for (run, held) in self.runs.iter().filter(|(_, held)| held.serial == serial) {
            let Data::Memory(bytes, from) = &held.data else {
                continue;
            };
            found = Some(match found {
                None => (run, Arc::clone(bytes), *from),
                Some((first, bytes, from)) => (first.start..run.end, bytes, from),
            });
        }
        let Some((range, bytes, from)) = found else {
            return Ok(None);
        };
        let file = match &self.spill {
            Some(file) => Arc::clone(file),
            None => {
                let file = Arc::new(
                    with_create_mode(PRIVATE)
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&self.spill_path)?,
                );
                self.spill = Some(Arc::clone(&file));
                self.spill_end = 0;
                file
            }
        };
        let at = self.spill_end;
        self.spill_end += range.end - range.start;
        self.spilling += 1;
        Ok(Some(Spilling {
            serial,
            range,
            bytes,
            from,
            file,
            at,
        }))
    }

    /// Ends a spill: once `wrote`, what its insert still holds in memory is read from the spill file instead.
    pub(super) fn commit_spill(&mut self, spilling: &Spilling, wrote: bool) {
        self.spilling -= 1;
        if wrote {
            for (run, held) in self.runs.overlapping(&spilling.range) {
                if held.serial != spilling.serial || !matches!(held.data, Data::Memory(..)) {
                    continue;
                }
                let len = run.end - run.start;
                self.memory -= len;
                self.spilled += len;
                let at = spilling.at + (run.start - spilling.range.start);
                let data = Data::Spilled(Arc::clone(&spilling.file), at);
                self.runs.insert(run, Run { data, ..held });
            }
        }
        // All of it may have been let go of meanwhile.
        self.drop_unused_spill();
    }

    /// Moves the spill file along with its volume.
    pub(super) fn rename(&mut self, spill_path: PathBuf) -> io::Result<()> {
        if self.spill.is_some() {
            std::fs::rename(&self.spill_path, &spill_path)?;
        }
        self.spill_path = spill_path;
        Ok(())
    }

    fn cut(&mut self, range: &Range<u64>) {
        for (run, held) in self.runs.cut(range) {
            let len = run.end - run.start;
            match held.data {
                Data::Memory(..) => self.memory -= len,
                Data::Spilled(..) | Data::Cipher(..) => self.spilled -= len,
            }
        }
        self.drop_unused_spill();
    }

    fn drop_unused_spill(&mut self) {
        if self.spilled == 0 && self.spilling == 0 && self.spill.is_some() {
            // Readers still holding it read the bytes they were given until they drop it.
            self.spill = None;
            self.spill_end = 0;
            let _ = remove_if_present(&self.spill_path);
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.spill.take().is_some() {
            let _ = remove_if_present(&self.spill_path);
        }
    }
}
