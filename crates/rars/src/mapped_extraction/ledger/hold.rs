use super::Age;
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

impl Data {
    /// The bytes from `by` further on.
    pub(super) fn from(&self, by: u64) -> Self {
        match self {
            Self::Memory(bytes, from) => Self::Memory(Arc::clone(bytes), from + by as usize),
            Self::Spilled(file, at) => Self::Spilled(Arc::clone(file), at + by),
            Self::Cipher(view, at) => Self::Cipher(Arc::clone(view), at + by),
        }
    }
}

/// Held bytes, and how new they are.
#[derive(Clone)]
pub(in crate::mapped_extraction) struct Run {
    pub(super) data: Data,
    pub(super) age: Age,
}

impl Advance for Run {
    fn advance(&self, by: u64) -> Self {
        Self {
            data: self.data.from(by),
            age: self.age,
        }
    }
}

impl Run {
    pub(in crate::mapped_extraction) fn age(&self) -> Age {
        self.age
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
    age: Age,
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

    /// Holds `range`, whose first byte is where `data` starts, over anything there that is no newer.
    pub(super) fn insert(&mut self, range: Range<u64>, data: Data, age: Age) {
        let run = Run { data, age };
        for part in self.runs.without(&range, |held| held.age > age) {
            self.cut(&part);
            let len = part.end - part.start;
            match run.data {
                Data::Memory(..) => self.memory += len,
                Data::Spilled(..) | Data::Cipher(..) => self.spilled += len,
            }
            let run = run.advance(part.start - range.start);
            self.runs.insert(part, run);
        }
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

    /// What is held in `range` that is of `age`.
    pub(super) fn of_age(&self, range: &Range<u64>, age: Age) -> Vec<(Range<u64>, Run)> {
        let mut runs = self.runs.overlapping(range);
        runs.retain(|(_, run)| run.age == age);
        runs
    }

    /// What is held of `range` in memory.
    pub(super) fn in_memory(&self, range: &Range<u64>) -> Vec<(Range<u64>, Run)> {
        let mut runs = self.runs.overlapping(range);
        runs.retain(|(_, run)| matches!(run.data, Data::Memory(..)));
        runs
    }

    /// Whether anything held of `range` is newer than `age`.
    pub(super) fn has_newer(&self, range: &Range<u64>, age: Age) -> bool {
        let runs = self.runs.overlapping(range);
        runs.iter().any(|(_, run)| run.age > age)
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
        self.runs.run_to(pos, end)
    }

    pub(super) fn ranges(&self) -> RangeSet {
        self.runs.covered(&(0..u64::MAX)).into()
    }

    /// Lets go of what is held in `range` and no newer than `age`.
    pub(super) fn release(&mut self, range: &Range<u64>, age: Age) {
        for (run, held) in self.runs.overlapping(range) {
            if held.age <= age {
                self.cut(&run);
            }
        }
    }

    /// Whether every byte of `range` is held and of `age`.
    pub(super) fn holds(&self, range: &Range<u64>, age: Age) -> bool {
        self.pieces(range.clone())
            .iter()
            .all(|(_, held)| held.as_ref().is_some_and(|run| run.age == age))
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

    /// Reserves spill room for what is still held in memory of the bytes of `age` held together at `range`.
    pub(super) fn reserve_spill(
        &mut self,
        range: &Range<u64>,
        age: Age,
    ) -> io::Result<Option<Spilling>> {
        let mut found: Option<(Range<u64>, Arc<[u8]>, usize)> = None;
        for (run, held) in self.of_age(range, age) {
            let Data::Memory(bytes, from) = held.data else {
                continue;
            };
            found = Some(match found {
                None => (run, bytes, from),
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
            age,
            range,
            bytes,
            from,
            file,
            at,
        }))
    }

    /// Ends a spill: once `wrote`, what is still held in memory of its bytes is read from the spill file instead.
    pub(super) fn commit_spill(&mut self, spilling: &Spilling, wrote: bool) {
        self.spilling -= 1;
        if wrote {
            for (run, held) in self.of_age(&spilling.range, spilling.age) {
                if !matches!(held.data, Data::Memory(..)) {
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
