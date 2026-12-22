use super::{remove_if_present, RangeSet};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

/// One volume's parked bytes: in memory, or in a scratch file once the set is over its budget.
pub(super) struct Hold {
    pieces: BTreeMap<u64, Piece>,
    memory: u64,
    spilled: u64,
    // Spills reserved and not yet committed, during which the spill file stays.
    spilling: usize,
    last_serial: u64,
    spill_path: PathBuf,
    spill: Option<Arc<File>>,
    spill_end: u64,
}

#[derive(Clone)]
pub(super) enum Data {
    /// The bytes from `.1` on.
    Memory(Arc<[u8]>, usize),
    /// The bytes from `.1` on in the spill file, or in an output given up for being misplaced.
    Spilled(Arc<File>, u64),
    /// The ciphertext from `.1` on of an encrypted member's output, likewise given up.
    Cipher(Arc<super::CipherView>, u64),
}

/// Held bytes, and the insert they came from.
pub(super) struct Run {
    pub(super) data: Data,
    pub(super) serial: u64,
}

#[derive(Clone)]
struct Piece {
    end: u64,
    data: Data,
    // Which insert it came from, so releasing what a copy read leaves a later insert alone.
    serial: u64,
}

/// Held bytes a spill writes out, and where.
pub(super) struct Spilling {
    pub(super) serial: u64,
    pub(super) range: Range<u64>,
    pub(super) bytes: Arc<[u8]>,
    pub(super) from: usize,
    pub(super) file: Arc<File>,
    pub(super) at: u64,
}

impl Hold {
    /// A hold whose spill file is at `spill_path`; one left by an earlier run is removed.
    pub(super) fn new(spill_path: PathBuf) -> io::Result<Self> {
        remove_if_present(&spill_path)?;
        Ok(Self {
            pieces: BTreeMap::new(),
            memory: 0,
            spilled: 0,
            spilling: 0,
            last_serial: 0,
            spill_path,
            spill: None,
            spill_end: 0,
        })
    }

    pub(super) fn memory(&self) -> u64 {
        self.memory
    }

    /// Bytes held, in memory and spilled.
    pub(super) fn len(&self) -> u64 {
        self.memory + self.spilled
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
        self.pieces.insert(
            range.start,
            Piece {
                end: range.end,
                data,
                serial: self.last_serial,
            },
        );
        self.last_serial
    }

    /// `range` cut into held runs, each with its bytes and serial, and gaps as `None`.
    pub(super) fn pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<Run>)> {
        let mut pieces = Vec::new();
        let mut pos = range.start;
        for (start, piece) in self.overlapping(&range) {
            let from = start.max(range.start);
            if pos < from {
                pieces.push((pos..from, None));
            }
            let to = piece.end.min(range.end);
            pieces.push((
                from..to,
                Some(Run {
                    data: advance(&piece.data, from - start),
                    serial: piece.serial,
                }),
            ));
            pos = to;
        }
        if pos < range.end {
            pieces.push((pos..range.end, None));
        }
        pieces
    }

    pub(super) fn covered(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.overlapping(range)
            .into_iter()
            .map(|(start, piece)| start.max(range.start)..piece.end.min(range.end))
            .collect()
    }

    pub(super) fn ranges(&self) -> RangeSet {
        let mut ranges = RangeSet::default();
        for (&start, piece) in &self.pieces {
            ranges.insert(start..piece.end);
        }
        ranges
    }

    /// Lets go of `range` where the insert `serial` still holds it.
    pub(super) fn release(&mut self, range: &Range<u64>, serial: u64) {
        for (start, piece) in self.overlapping(range) {
            if piece.serial == serial {
                self.cut(&(start.max(range.start)..piece.end.min(range.end)));
            }
        }
    }

    /// Lets go of everything held in `range`.
    pub(super) fn release_all(&mut self, range: &Range<u64>) {
        self.cut(range);
    }

    /// Whether the insert `serial` still holds every byte of `range`.
    pub(super) fn holds(&self, range: &Range<u64>, serial: u64) -> bool {
        let mut pos = range.start;
        for (start, piece) in self.overlapping(range) {
            if piece.serial != serial || start > pos {
                return false;
            }
            pos = piece.end;
        }
        pos >= range.end
    }

    pub(super) fn clear(&mut self) {
        self.cut(&(0..u64::MAX));
    }

    /// Reserves spill room for what the insert `serial` still holds in memory.
    pub(super) fn reserve_spill(&mut self, serial: u64) -> io::Result<Option<Spilling>> {
        let mut found: Option<(Range<u64>, Arc<[u8]>, usize)> = None;
        for (&start, piece) in &self.pieces {
            if piece.serial != serial {
                continue;
            }
            let Data::Memory(bytes, from) = &piece.data else {
                continue;
            };
            found = Some(match found {
                None => (start..piece.end, Arc::clone(bytes), *from),
                Some((range, bytes, first)) => (range.start..piece.end, bytes, first),
            });
        }
        let Some((range, bytes, from)) = found else {
            return Ok(None);
        };
        let file = match &self.spill {
            Some(file) => Arc::clone(file),
            None => {
                let file = Arc::new(
                    OpenOptions::new()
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
        if !wrote {
            self.drop_unused_spill();
            return;
        }
        for (start, piece) in self.overlapping(&spilling.range) {
            if piece.serial != spilling.serial || !matches!(piece.data, Data::Memory(..)) {
                continue;
            }
            let len = piece.end - start;
            self.memory -= len;
            self.spilled += len;
            let at = spilling.at + (start - spilling.range.start);
            self.pieces.insert(
                start,
                Piece {
                    data: Data::Spilled(Arc::clone(&spilling.file), at),
                    ..piece
                },
            );
        }
    }

    /// Moves the spill file along with its volume.
    pub(super) fn rename(&mut self, spill_path: PathBuf) -> io::Result<()> {
        if self.spill.is_some() {
            std::fs::rename(&self.spill_path, &spill_path)?;
        }
        self.spill_path = spill_path;
        Ok(())
    }

    fn overlapping(&self, range: &Range<u64>) -> Vec<(u64, Piece)> {
        let before = self
            .pieces
            .range(..range.start)
            .next_back()
            .filter(|(_, piece)| piece.end > range.start);
        before
            .into_iter()
            .chain(self.pieces.range(range.start..range.end))
            .map(|(&start, piece)| (start, piece.clone()))
            .collect()
    }

    fn cut(&mut self, range: &Range<u64>) {
        for (start, piece) in self.overlapping(range) {
            self.pieces.remove(&start);
            let from = start.max(range.start);
            let to = piece.end.min(range.end);
            match piece.data {
                Data::Memory(..) => self.memory -= to - from,
                Data::Spilled(..) | Data::Cipher(..) => self.spilled -= to - from,
            }
            if start < range.start {
                self.pieces.insert(
                    start,
                    Piece {
                        end: range.start,
                        ..piece.clone()
                    },
                );
            }
            if piece.end > range.end {
                self.pieces.insert(
                    range.end,
                    Piece {
                        data: advance(&piece.data, range.end - start),
                        ..piece
                    },
                );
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

fn advance(data: &Data, by: u64) -> Data {
    match data {
        Data::Memory(bytes, from) => Data::Memory(Arc::clone(bytes), from + by as usize),
        Data::Spilled(file, at) => Data::Spilled(Arc::clone(file), at + by),
        Data::Cipher(view, at) => Data::Cipher(Arc::clone(view), at + by),
    }
}
