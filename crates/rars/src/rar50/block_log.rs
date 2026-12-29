use crate::codec::rar50::rebuild::BlockRecord;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// What the packed data of an extraction's streamed members can be made again from, and how far
/// each has got, for a thread that follows it.
#[derive(Debug, Default)]
pub(crate) struct BlockLog {
    state: Mutex<Logged>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct Logged {
    members: HashMap<LoggedMember, LoggedBlocks>,
    outputs: HashMap<Vec<u8>, LoggedOutput>,
    changes: u64,
    // Whether the extraction succeeded, once it is over.
    ended: Option<bool>,
}

/// A member by its name and where its packed data starts in its first volume.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LoggedMember {
    pub(crate) name: Vec<u8>,
    pub(crate) data_start: u64,
}

#[derive(Debug, Default)]
struct LoggedBlocks {
    coding_version: u8,
    blocks: VecDeque<BlockRecord>,
    // How much of its output is in its file.
    written: u64,
}

/// Where a member's output goes, and where it is until then.
#[derive(Debug, Clone)]
pub(crate) struct LoggedOutput {
    pub(crate) path: PathBuf,
    pub(crate) staged: PathBuf,
    placed: bool,
}

impl BlockLog {
    /// Starts `member` over; returns what counts the output that `writer` takes.
    pub(super) fn begin<'w>(
        self: &Arc<Self>,
        member: LoggedMember,
        coding_version: u8,
        writer: &'w mut dyn Write,
    ) -> LoggedWriter<'w> {
        let blocks = LoggedBlocks {
            coding_version,
            ..LoggedBlocks::default()
        };
        self.lock().members.insert(member.clone(), blocks);
        LoggedWriter {
            log: Arc::clone(self),
            member,
            writer,
            written: 0,
        }
    }

    pub(crate) fn opened(&self, name: &[u8], path: &Path, staged: &Path) {
        let output = LoggedOutput {
            path: path.to_path_buf(),
            staged: staged.to_path_buf(),
            placed: false,
        };
        self.lock().outputs.insert(name.to_vec(), output);
    }

    pub(crate) fn placed(&self, name: &[u8]) {
        self.change(|logged| {
            if let Some(output) = logged.outputs.get_mut(name) {
                output.placed = true;
            }
        });
    }

    /// What ends the extraction for whoever waits, even should it panic.
    pub(crate) fn ending(&self) -> Ending<'_> {
        Ending {
            log: self,
            succeeded: false,
        }
    }

    /// Waits until more has happened than at `seen`; returns how much, and how it ended if it has.
    pub(crate) fn wait(&self, seen: u64) -> (u64, Option<bool>) {
        let mut logged = self.lock();
        while logged.changes == seen {
            logged = self
                .changed
                .wait(logged)
                .unwrap_or_else(PoisonError::into_inner);
        }
        (logged.changes, logged.ended)
    }

    /// Whether all that `member` has up to `packed` in its packed data is decoded and written.
    pub(crate) fn is_past(&self, member: &LoggedMember, packed: u64) -> bool {
        let logged = self.lock();
        let placed = logged.outputs.get(&member.name);
        placed.is_some_and(|output| output.placed)
            || logged.members.get(member).is_some_and(|logged| {
                let to = logged
                    .blocks
                    .partition_point(|block| block.packed.end <= packed);
                let after = logged.blocks.get(to);
                after.is_some_and(|after| after.output.start <= logged.written)
            })
    }

    pub(crate) fn output(&self, name: &[u8]) -> Option<LoggedOutput> {
        self.lock().outputs.get(name).cloned()
    }

    /// Takes the records of the blocks that start in `packed` of the packed data of `member`.
    pub(crate) fn take(&self, member: &LoggedMember, packed: Range<u64>) -> Vec<BlockRecord> {
        let mut logged = self.lock();
        let Some(logged) = logged.members.get_mut(member) else {
            return Vec::new();
        };
        let starts_before = |to| move |block: &BlockRecord| block.packed.start < to;
        let from = logged.blocks.partition_point(starts_before(packed.start));
        let to = logged.blocks.partition_point(starts_before(packed.end));
        logged.blocks.drain(from..to).collect()
    }

    /// `None` for a member that was not streamed.
    pub(crate) fn coding_version(&self, member: &LoggedMember) -> Option<u8> {
        let logged = self.lock();
        logged
            .members
            .get(member)
            .map(|logged| logged.coding_version)
    }

    fn change(&self, change: impl FnOnce(&mut Logged)) {
        let mut logged = self.lock();
        change(&mut logged);
        logged.changes += 1;
        self.changed.notify_all();
    }

    fn lock(&self) -> MutexGuard<'_, Logged> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct Ending<'l> {
    log: &'l BlockLog,
    pub(crate) succeeded: bool,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.log
            .change(|logged| logged.ended = Some(self.succeeded));
    }
}

pub(super) struct LoggedWriter<'w> {
    log: Arc<BlockLog>,
    member: LoggedMember,
    writer: &'w mut dyn Write,
    written: u64,
}

impl LoggedWriter<'_> {
    /// What takes the member's records.
    pub(super) fn records(&self) -> impl FnMut(BlockRecord) + Send + 'static {
        let (log, member) = (Arc::clone(&self.log), self.member.clone());
        move |record| {
            if let Some(logged) = log.lock().members.get_mut(&member) {
                logged.blocks.push_back(record);
            }
        }
    }
}

impl Write for LoggedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let wrote = self.writer.write(bytes)?;
        self.written += wrote as u64;
        self.log.change(|logged| {
            if let Some(logged) = logged.members.get_mut(&self.member) {
                logged.written = self.written;
            }
        });
        Ok(wrote)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_past_what_its_file_has_and_gives_each_volume_its_own_records() {
        let log = Arc::new(BlockLog::default());
        let member = LoggedMember {
            name: b"clip".to_vec(),
            data_start: 50,
        };
        let mut file = Vec::new();
        let mut writer = log.begin(member.clone(), 0, &mut file);
        let mut record = writer.records();
        for index in 0..4 {
            record(BlockRecord {
                packed: index * 100..(index + 1) * 100,
                output: index * 1000..(index + 1) * 1000,
                last_length: 0,
                bytes: Vec::new(),
            });
        }
        // The block that ends past 150 starts at 1,000 in the file.
        writer.write_all(&[0; 999]).unwrap();
        assert!(!log.is_past(&member, 150));
        writer.write_all(&[0; 1]).unwrap();
        assert!(log.is_past(&member, 150));
        assert!(!log.is_past(&member, 250));
        // Nothing says yet that the member has no more.
        writer.write_all(&[0; 3000]).unwrap();
        assert!(!log.is_past(&member, 400));
        log.opened(b"clip", Path::new("clip"), Path::new("staged"));
        assert!(!log.is_past(&member, 400));
        log.placed(b"clip");
        assert!(log.is_past(&member, 400));

        let starts = |packed| {
            let taken = log.take(&member, packed).into_iter();
            taken.map(|block| block.packed.start).collect::<Vec<_>>()
        };
        assert_eq!(starts(150..400), [200, 300]);
        assert_eq!(starts(0..150), [0, 100]);
        assert_eq!(starts(0..400), []);
    }

    #[test]
    fn an_extraction_that_panics_ends_for_who_waits() {
        let log = BlockLog::default();
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut ending = log.ending();
            ending.succeeded = false;
            panic!("in the extraction");
        }));
        assert!(ended.is_err());
        assert_eq!(log.wait(0), (1, Some(false)));
    }
}
