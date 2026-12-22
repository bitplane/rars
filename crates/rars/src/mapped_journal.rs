use super::{read_at, write_all_at};
use crate::crc32::Crc32;
use std::collections::BTreeMap;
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
pub(super) enum Record {
    /// The volume's bytes at `range`, held in the journal from `at`.
    Bytes { range: Range<u64>, at: u64 },
    /// Member data at `range` was written to its output, whose bytes there have CRC32 `crc`.
    Placed { range: Range<u64>, crc: u32 },
}

/// Where a record goes: its file and offset, reserved but not yet written.
pub(super) struct Slot {
    file: Arc<File>,
    at: u64,
    salt: [u8; SALT],
}

impl Journal {
    /// Opens the journal at `path`, or starts one, with its records in the order they were reserved.
    pub(super) fn open(path: &Path) -> io::Result<(Self, Vec<(u64, Record)>)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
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

    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.file = None;
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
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

    /// Queues a bytes record; returns its place among the records and where its payload starts.
    pub(super) fn queue_bytes(&mut self, start: u64, bytes: &[u8]) -> (u64, u64) {
        let order = self.end;
        self.pending.extend_from_slice(&header(
            &self.salt,
            BYTES,
            start,
            bytes.len() as u64,
            crate::crc32::crc32(bytes),
        ));
        self.pending.extend_from_slice(bytes);
        self.end += (HEADER + bytes.len()) as u64;
        (order, order + HEADER as u64)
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

    /// Reserves room for a record of `payload` bytes, written with [`Slot::write_bytes`].
    pub(super) fn reserve(&mut self, payload: u64) -> io::Result<Slot> {
        self.flush()?;
        let file = self.file()?;
        let at = self.end;
        self.end += HEADER as u64 + payload;
        Ok(Slot {
            file,
            at,
            salt: self.salt,
        })
    }
}

impl Slot {
    /// The record's place in the journal, which orders it among the others.
    pub(super) fn order(&self) -> u64 {
        self.at
    }

    /// Writes a bytes record; returns where its payload starts.
    pub(super) fn write_bytes(&self, start: u64, bytes: &[u8]) -> io::Result<u64> {
        let mut record = Vec::with_capacity(HEADER + bytes.len());
        record.extend_from_slice(&header(
            &self.salt,
            BYTES,
            start,
            bytes.len() as u64,
            crate::crc32::crc32(bytes),
        ));
        record.extend_from_slice(bytes);
        write_all_at(&self.file, &record, self.at)?;
        Ok(self.at + HEADER as u64)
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

// Reads every record whose header passes its check, stepping a byte at a time over
// anything that does not: a torn header, or a range reserved and never written. A
// bytes record whose payload fails its CRC is skipped by its length. Returns the
// records and where the next one goes, past every reservation a header names.
fn scan(file: &File, len: u64, salt: &[u8; SALT]) -> io::Result<(Vec<(u64, Record)>, u64)> {
    let mut window = Window::new(file, len);
    let mut records = Vec::new();
    let mut pos = START;
    let mut end = len;
    while pos + HEADER as u64 <= len {
        let header = window.get(pos, HEADER)?;
        let kind = header[0];
        if !matches!(kind, BYTES | PLACED)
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
        let payload = if kind == BYTES { size } else { 0 };
        let next = pos + HEADER as u64 + payload;
        end = end.max(next);
        if kind == PLACED {
            records.push((
                pos,
                Record::Placed {
                    range: start..range_end,
                    crc,
                },
            ));
        } else if next <= len && window.crc(pos + HEADER as u64, size)? == crc {
            records.push((
                pos,
                Record::Bytes {
                    range: start..range_end,
                    at: pos + HEADER as u64,
                },
            ));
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

/// Which journal bytes hold each volume byte, the later record winning where two overlap.
#[derive(Default)]
pub(super) struct Held(BTreeMap<u64, Piece>);

#[derive(Clone, Copy)]
struct Piece {
    end: u64,
    // The record's place in the journal.
    order: u64,
    // Where the piece's first byte is in the journal.
    at: u64,
}

impl Held {
    /// Volume bytes `range` held from journal offset `at`, in a record placed at `order`.
    pub(super) fn insert(&mut self, range: Range<u64>, order: u64, at: u64) {
        let mut fill = vec![range.clone()];
        for (start, piece) in self.overlapping(&range) {
            if piece.order > order {
                fill = fill
                    .into_iter()
                    .flat_map(|part| without(part, start..piece.end))
                    .collect();
            }
        }
        for part in fill {
            self.cut(&part);
            self.0.insert(
                part.start,
                Piece {
                    end: part.end,
                    order,
                    at: at + (part.start - range.start),
                },
            );
        }
    }

    /// The parts of `range` held by records placed before `order`.
    pub(super) fn older_than(&self, range: &Range<u64>, order: u64) -> Vec<Range<u64>> {
        self.overlapping(range)
            .into_iter()
            .filter(|(_, piece)| piece.order < order)
            .map(|(start, piece)| start.max(range.start)..piece.end.min(range.end))
            .collect()
    }

    /// `range` cut into the journal runs that hold it, `None` where nothing does.
    pub(super) fn pieces(&self, range: Range<u64>) -> Vec<(Range<u64>, Option<u64>)> {
        let mut pieces = Vec::new();
        let mut pos = range.start;
        for (start, piece) in self.overlapping(&range) {
            let from = start.max(range.start);
            if pos < from {
                pieces.push((pos..from, None));
            }
            let to = piece.end.min(range.end);
            pieces.push((from..to, Some(piece.at + (from - start))));
            pos = to;
        }
        if pos < range.end {
            pieces.push((pos..range.end, None));
        }
        pieces
    }

    fn overlapping(&self, range: &Range<u64>) -> Vec<(u64, Piece)> {
        let before = self
            .0
            .range(..range.start)
            .next_back()
            .filter(|(_, piece)| piece.end > range.start);
        before
            .into_iter()
            .chain(self.0.range(range.start..range.end))
            .map(|(&start, &piece)| (start, piece))
            .collect()
    }

    fn cut(&mut self, range: &Range<u64>) {
        for (start, piece) in self.overlapping(range) {
            self.0.remove(&start);
            if start < range.start {
                self.0.insert(
                    start,
                    Piece {
                        end: range.start,
                        ..piece
                    },
                );
            }
            if piece.end > range.end {
                self.0.insert(
                    range.end,
                    Piece {
                        at: piece.at + (range.end - start),
                        ..piece
                    },
                );
            }
        }
    }
}

fn without(range: Range<u64>, hole: Range<u64>) -> Vec<Range<u64>> {
    let mut parts = Vec::new();
    if range.start < hole.start.min(range.end) {
        parts.push(range.start..hole.start.min(range.end));
    }
    if hole.end.max(range.start) < range.end {
        parts.push(hole.end.max(range.start)..range.end);
    }
    parts
}
