use super::Age;
use crate::crc32::Crc32;
use crate::mapped_extraction::files::{
    make_private, read_at, remove_if_present, write_all_at, PRIVATE,
};
use crate::mapped_extraction::ranges::{Advance, Runs};
use crate::output_staging::with_create_mode;
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"RARSJNL\x01";
const SALT: usize = 16;
const START: u64 = (MAGIC.len() + SALT) as u64;
// Kind, volume offset, length, CRC32, then the header's own check.
const HEADER: usize = 1 + 8 + 8 + 4 + 4;
const BYTES: u8 = 1;
const PLACED: u8 = 2;
const REBUILT: u8 = 3;
const SCAN_CHUNK: usize = 1 << 20;
// Records wait in memory until this many bytes of them are queued; one lost only means its range is fetched again.
const BATCH: usize = 32 << 10;

/// One volume's append-only record of the bytes kept for it and the member data placed in outputs.
pub(super) struct Journal {
    path: PathBuf,
    file: Option<Arc<File>>,
    // Seeds every header check, so bytes inside a payload cannot pass for a record.
    salt: [u8; SALT],
    end: u64,
    // Queued records, which go in the file from `end - pending.len()`.
    pending: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::mapped_extraction) enum Record {
    /// The volume's bytes at `range`, held in the journal from `at`.
    Bytes { range: Range<u64>, at: u64 },
    /// Member data at `range` was written to its output, whose bytes there have CRC32 `crc`.
    Placed { range: Range<u64>, crc: u32 },
    /// What some of the volume's bytes are made again from, held in the journal at this range.
    Rebuilt(Range<u64>),
}

/// A volume range, how new its bytes are and where in the journal they are.
pub(super) type Located = (Range<u64>, Age, u64);

/// A journal to be written in another's place.
pub(in crate::mapped_extraction) struct Replacement {
    old: Arc<File>,
    path: PathBuf,
    salt: [u8; SALT],
    kept: Vec<Located>,
    // Payloads, each with an offset into it.
    rebuilt: Vec<(Vec<u8>, u64)>,
}

/// One that is written, with where its runs are, cut as they were recorded, and the offsets.
pub(in crate::mapped_extraction) struct Written {
    path: PathBuf,
    file: File,
    kept: Vec<Located>,
    rebuilt: Vec<u64>,
    end: u64,
}

impl Replacement {
    pub(in crate::mapped_extraction) fn write(self) -> io::Result<Written> {
        let file = with_create_mode(PRIVATE)
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&self.path)?;
        let written = self.write_to(&file);
        if written.is_err() {
            let _ = remove_if_present(&self.path);
        }
        let (kept, rebuilt, end) = written?;
        Ok(Written {
            path: self.path,
            file,
            kept,
            rebuilt,
            end,
        })
    }

    fn write_to(&self, file: &File) -> io::Result<(Vec<Located>, Vec<u64>, u64)> {
        let mut head = [0; START as usize];
        head[..MAGIC.len()].copy_from_slice(MAGIC);
        head[MAGIC.len()..].copy_from_slice(&self.salt);
        write_all_at(file, &head, 0)?;
        let mut end = START;
        let mut append = |kind, start, bytes: &[u8]| {
            let mut record = Vec::with_capacity(HEADER + bytes.len());
            let crc = crate::crc32::crc32(bytes);
            record.extend_from_slice(&header(&self.salt, kind, start, bytes.len() as u64, crc));
            record.extend_from_slice(bytes);
            write_all_at(file, &record, end)?;
            let at = end + HEADER as u64;
            end += record.len() as u64;
            Ok::<_, io::Error>(at)
        };
        // First, as a restart takes a later record for newer, and what is kept of these is.
        let mut rebuilt = Vec::new();
        for (payload, offset) in &self.rebuilt {
            rebuilt.push(append(REBUILT, 0, payload)? + offset);
        }
        let mut kept = Vec::new();
        for (range, age, at) in &self.kept {
            for start in range.clone().step_by(SCAN_CHUNK) {
                let part = start..range.end.min(start + SCAN_CHUNK as u64);
                let mut bytes = vec![0; (part.end - part.start) as usize];
                read_at(&self.old, &mut bytes, at + (start - range.start))?;
                kept.push((part, *age, append(BYTES, start, &bytes)?));
            }
        }
        Ok((kept, rebuilt, end))
    }
}

impl Written {
    /// Deletes it, as it is not to be used.
    pub(in crate::mapped_extraction) fn discard(self) -> io::Result<()> {
        drop(self.file);
        remove_if_present(&self.path)
    }
}

/// Where a record goes: its file and offset, reserved but not yet written.
pub(in crate::mapped_extraction) struct Slot {
    extent: Extent,
    file: Arc<File>,
    at: u64,
    salt: [u8; SALT],
}

/// What a bytes record is of: a volume range, how new its bytes are, and whether they were held until then.
pub(super) struct Extent {
    pub(super) range: Range<u64>,
    pub(super) age: Age,
    pub(super) moved: bool,
    // Only counted.
    pub(super) _under_way: Arc<()>,
}

/// A bytes record that is in the journal, and where its payload starts.
pub(in crate::mapped_extraction) struct Recorded {
    pub(super) extent: Extent,
    pub(super) at: u64,
}

impl Journal {
    /// Opens the journal at `path`, or starts one, with its records in the order they were reserved.
    pub(super) fn open(path: &Path) -> io::Result<(Self, Vec<Record>)> {
        let file = with_create_mode(PRIVATE)
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // One that starting over left half written.
        remove_if_present(&successor(path))?;
        let len = file.metadata()?.len();
        let mut head = [0; START as usize];
        if len >= START {
            read_at(&file, &mut head, 0)?;
        }
        let (salt, records, end) = if len >= START && &head[..MAGIC.len()] == MAGIC {
            let salt: [u8; SALT] = head[MAGIC.len()..].try_into().expect("sized above");
            let (records, end) = scan(&file, len, &salt)?;
            (salt, records, end)
        } else if len < START {
            // Started and never finished writing its own header.
            file.set_len(0)?;
            let salt = new_salt(path);
            head[..MAGIC.len()].copy_from_slice(MAGIC);
            head[MAGIC.len()..].copy_from_slice(&salt);
            write_all_at(&file, &head, 0)?;
            (salt, Vec::new(), START)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a mapped extraction journal", path.display()),
            ));
        };
        make_private(path);
        Ok((
            Self {
                path: path.to_path_buf(),
                file: Some(Arc::new(file)),
                salt,
                end,
                pending: Vec::new(),
            },
            records,
        ))
    }

    /// What tells this journal from any other, wherever it is renamed to.
    pub(super) fn identity(&self) -> String {
        self.salt.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn set_path(&mut self, path: PathBuf) {
        self.path = path;
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        let flushed = self.flush();
        self.file = None;
        flushed
    }

    pub(super) fn is_open(&self) -> bool {
        self.file.is_some()
    }

    /// Where the next record goes, which every one of them moves.
    pub(super) fn end(&self) -> u64 {
        self.end
    }

    /// What a journal to take this one's place, with only `kept` of it, is to be written from.
    pub(super) fn replacement(
        &mut self,
        kept: Vec<Located>,
        rebuilt: Vec<(Vec<u8>, u64)>,
    ) -> io::Result<Replacement> {
        self.flush()?;
        Ok(Replacement {
            old: self.file()?,
            path: successor(&self.path),
            salt: self.salt,
            kept,
            rebuilt,
        })
    }

    /// Goes on as `written`, which has to have all that this one has and is still needed.
    pub(super) fn replace(&mut self, written: Written) -> io::Result<(Vec<Located>, Vec<u64>)> {
        std::fs::rename(&written.path, &self.path)?;
        self.file = Some(Arc::new(written.file));
        self.end = written.end;
        Ok((written.kept, written.rebuilt))
    }

    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.file = None;
        remove_if_present(&self.path)
    }

    pub(super) fn file(&mut self) -> io::Result<Arc<File>> {
        if let Some(file) = &self.file {
            return Ok(Arc::clone(file));
        }
        let file = Arc::new(OpenOptions::new().read(true).write(true).open(&self.path)?);
        self.file = Some(Arc::clone(&file));
        Ok(file)
    }

    /// Whether a bytes record of `len` bytes is small enough to queue.
    pub(super) fn queues(len: u64) -> bool {
        (HEADER as u64 + len) < BATCH as u64
    }

    pub(super) fn queue_bytes(&mut self, extent: Extent, bytes: &[u8]) -> Recorded {
        let at = self.end + HEADER as u64;
        self.pending.extend_from_slice(&header(
            &self.salt,
            BYTES,
            extent.range.start,
            bytes.len() as u64,
            crate::crc32::crc32(bytes),
        ));
        self.pending.extend_from_slice(bytes);
        self.end += (HEADER + bytes.len()) as u64;
        Recorded { extent, at }
    }

    /// Writes a record of what some of the volume is made again from; returns where `payload` is.
    pub(super) fn write_rebuilt(&mut self, payload: &[u8]) -> io::Result<u64> {
        let at = self.end + HEADER as u64;
        let crc = crate::crc32::crc32(payload);
        let header = header(&self.salt, REBUILT, 0, payload.len() as u64, crc);
        self.pending.extend_from_slice(&header);
        self.pending.extend_from_slice(payload);
        self.end = at + payload.len() as u64;
        self.flush()?;
        Ok(at)
    }

    pub(super) fn queue_placed(&mut self, range: Range<u64>, crc: u32) {
        self.pending.extend_from_slice(&header(
            &self.salt,
            PLACED,
            range.start,
            range.end - range.start,
            crc,
        ));
        self.end += HEADER as u64;
    }

    /// Writes queued records once a batch of them is waiting.
    pub(super) fn flush_full(&mut self) -> io::Result<()> {
        if self.pending.len() >= BATCH {
            self.flush()?;
        }
        Ok(())
    }

    /// Writes queued records out; kept queued if that fails.
    pub(super) fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let file = self.file()?;
        write_all_at(&file, &self.pending, self.end - self.pending.len() as u64)?;
        self.pending.clear();
        Ok(())
    }

    /// Whether journal bytes before `end` are all in the file.
    pub(super) fn written_to(&self, end: u64) -> bool {
        end <= self.end - self.pending.len() as u64
    }

    /// Reserves room for a record, written with [`Slot::write_bytes`].
    pub(super) fn reserve(&mut self, extent: Extent) -> io::Result<Slot> {
        self.flush()?;
        let file = self.file()?;
        let at = self.end;
        self.end += HEADER as u64 + extent.range.end - extent.range.start;
        Ok(Slot {
            extent,
            file,
            at,
            salt: self.salt,
        })
    }
}

impl Slot {
    /// Writes `bytes`, all of its range.
    pub(in crate::mapped_extraction) fn write_bytes(self, bytes: &[u8]) -> io::Result<Recorded> {
        let mut record = Vec::with_capacity(HEADER + bytes.len());
        record.extend_from_slice(&header(
            &self.salt,
            BYTES,
            self.extent.range.start,
            bytes.len() as u64,
            crate::crc32::crc32(bytes),
        ));
        record.extend_from_slice(bytes);
        write_all_at(&self.file, &record, self.at)?;
        Ok(Recorded {
            extent: self.extent,
            at: self.at + HEADER as u64,
        })
    }
}

fn header(salt: &[u8; SALT], kind: u8, start: u64, len: u64, crc: u32) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[0] = kind;
    header[1..9].copy_from_slice(&start.to_le_bytes());
    header[9..17].copy_from_slice(&len.to_le_bytes());
    header[17..21].copy_from_slice(&crc.to_le_bytes());
    let check = check(salt, &header[..21]);
    header[21..].copy_from_slice(&check.to_le_bytes());
    header
}

fn check(salt: &[u8; SALT], fields: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(salt);
    crc.update(fields);
    crc.finish()
}

fn successor(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-new");
    name.into()
}

fn new_salt(path: &Path) -> [u8; SALT] {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut state = blake2s_simd::State::new();
    state.update(&time.as_nanos().to_le_bytes());
    state.update(&std::process::id().to_le_bytes());
    state.update(path.as_os_str().as_encoded_bytes());
    state.finalize().as_bytes()[..SALT]
        .try_into()
        .expect("a BLAKE2s hash is longer")
}

// Steps a byte at a time over a torn header or a range reserved and never written; also returns where the next record goes.
fn scan(file: &File, len: u64, salt: &[u8; SALT]) -> io::Result<(Vec<Record>, u64)> {
    let mut window = Window::new(file, len);
    let mut records = Vec::new();
    let mut pos = START;
    let mut end = len;
    while pos + HEADER as u64 <= len {
        let header = window.get(pos, HEADER)?;
        let kind = header[0];
        if !matches!(kind, BYTES | PLACED | REBUILT)
            || check(salt, &header[..21]) != u32::from_le_bytes(header[21..].try_into().unwrap())
        {
            pos += 1;
            continue;
        }
        let start = u64::from_le_bytes(header[1..9].try_into().unwrap());
        let size = u64::from_le_bytes(header[9..17].try_into().unwrap());
        let crc = u32::from_le_bytes(header[17..21].try_into().unwrap());
        let Some(range_end) = start.checked_add(size) else {
            pos += 1;
            continue;
        };
        let payload = if kind == PLACED { 0 } else { size };
        let next = pos + HEADER as u64 + payload;
        end = end.max(next);
        if kind == PLACED {
            records.push(Record::Placed {
                range: start..range_end,
                crc,
            });
        } else if next <= len && window.crc(pos + HEADER as u64, size)? == crc {
            let at = pos + HEADER as u64;
            records.push(match kind {
                REBUILT => Record::Rebuilt(at..next),
                _ => Record::Bytes {
                    range: start..range_end,
                    at,
                },
            });
        }
        pos = next;
    }
    Ok((records, end))
}

// A buffered view of the journal for scanning it front to back.
struct Window<'f> {
    file: &'f File,
    len: u64,
    start: u64,
    buffer: Vec<u8>,
}

impl<'f> Window<'f> {
    fn new(file: &'f File, len: u64) -> Self {
        Self {
            file,
            len,
            start: 0,
            buffer: Vec::new(),
        }
    }

    fn get(&mut self, pos: u64, n: usize) -> io::Result<&[u8]> {
        let held = self.start + self.buffer.len() as u64;
        if pos < self.start || pos + n as u64 > held {
            let take = (self.len - pos).min(SCAN_CHUNK.max(n) as u64) as usize;
            self.buffer.resize(take, 0);
            read_at(self.file, &mut self.buffer, pos)?;
            self.start = pos;
        }
        let from = (pos - self.start) as usize;
        Ok(&self.buffer[from..from + n])
    }

    fn crc(&mut self, mut pos: u64, len: u64) -> io::Result<u32> {
        let end = pos + len;
        let mut crc = Crc32::new();
        while pos < end {
            let take = (end - pos).min(SCAN_CHUNK as u64) as usize;
            crc.update(self.get(pos, take)?);
            pos += take as u64;
        }
        Ok(crc.finish())
    }
}

/// Which journal bytes hold each volume byte, the newer where two records overlap.
#[derive(Default)]
pub(super) struct Payloads(Runs<Payload>);

#[derive(Clone, Copy)]
struct Payload {
    age: Age,
    // Where the run's first byte is in the journal.
    at: u64,
}

impl Advance for Payload {
    fn advance(&self, by: u64) -> Self {
        Self {
            at: self.at + by,
            ..*self
        }
    }
}

impl Payloads {
    /// Volume bytes `range`, held from journal offset `at`, where the journal has none newer than `age`.
    pub(super) fn insert(&mut self, range: Range<u64>, age: Age, at: u64) {
        for part in self.none_newer(&range, age) {
            let at = at + (part.start - range.start);
            self.0.insert(part, Payload { age, at });
        }
    }

    /// Each run the journal holds, how new it is and where it is.
    pub(super) fn runs(&self) -> Vec<Located> {
        let runs = self.0.iter();
        runs.map(|(range, payload)| (range, payload.age, payload.at))
            .collect()
    }

    /// The parts of `range` the journal has nothing of that is newer than `age`.
    pub(super) fn none_newer(&self, range: &Range<u64>, age: Age) -> Vec<Range<u64>> {
        self.0.without(range, |payload| payload.age > age)
    }

    /// The parts of `range` the journal holds, and how new each is.
    pub(super) fn ages(&self, range: &Range<u64>) -> impl Iterator<Item = (Range<u64>, Age)> {
        let held = self.0.overlapping(range).into_iter();
        held.map(|(run, payload)| (run, payload.age))
    }

    /// The parts of `range` held that are older than `age`.
    pub(super) fn older_than(&self, range: &Range<u64>, age: Age) -> Vec<Range<u64>> {
        let older = self.ages(range).filter(|&(_, held)| held < age);
        older.map(|(run, _)| run).collect()
    }

    /// Lets go of the parts of `range` that are older than `age`.
    pub(super) fn let_go_older(&mut self, range: &Range<u64>, age: Age) {
        for part in self.older_than(range, age) {
            self.0.cut(&part);
        }
    }

    pub(super) fn let_go(&mut self, range: &Range<u64>) {
        self.0.cut(range);
    }

    /// The parts of `range` the journal holds.
    pub(super) fn covered(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.0.covered(range)
    }

    /// Where the run the journal holds from `pos` ends, cut at `end`; `pos` when it holds none.
    pub(super) fn held_to(&self, pos: u64, end: u64) -> u64 {
        self.0.run_to(pos, end)
    }

    /// `range` cut into the journal runs that hold it, `None` where nothing does.
    pub(super) fn pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<u64>)> {
        self.0
            .pieces(range)
            .into_iter()
            .map(|(piece, payload)| (piece, payload.map(|payload| payload.at)))
            .collect()
    }
}
