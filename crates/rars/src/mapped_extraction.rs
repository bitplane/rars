use crate::crc32::{crc32, crc32_combine};
use crate::extract_engine::{restore_output_metadata, ExtractedOutput};
use crate::output_staging::{publish_verified_output, OverwritePolicy, RenameCounters};
use crate::volume_map::{
    MappedMember, MemberChecksum, MemberId, Place, Segment, StopReason, VolumeId, VolumeMap,
};
use crate::Error;
use cipher::{CipherIo, Kept, MemberCipher};
use files::{read_at, remove_if_present, reserve_space, write_all_at, RESERVATION_GROWS};
use hold::{Data, Hold};
use journal::{Journal, Payloads, Record};
use ranges::{RangeSet, Runs};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

// Under the output directory, so a verified output is renamed into place without crossing a filesystem.
const TEMPORARY_DIR: &str = ".rars-mapped";
const COPY_CHUNK: u64 = 1 << 20;
const JOURNAL_SUFFIX: &str = ".rars-journal";
const SPILL_SUFFIX: &str = ".rars-spill";
const DEFAULT_HOLD_BUDGET: u64 = 256 << 20;

/// Extracts stored members while their volumes arrive, so no volume is ever written whole.
pub struct MappedExtraction {
    shared: Arc<Shared>,
}

/// One volume of a [`MappedExtraction`], written through by offset.
#[derive(Clone)]
pub struct MappedVolume {
    shared: Arc<Shared>,
    id: VolumeId,
}

/// Something a write caused, collected with [`MappedExtraction::events`].
#[derive(Debug)]
#[non_exhaustive]
pub enum MappedEvent {
    /// The member's checksum passed and its output is at `path`.
    MemberVerified { member: MemberId, path: PathBuf },
    /// Its output keeps its temporary name, for a repair to write into.
    MemberFailed {
        member: MemberId,
        reason: MemberFailure,
    },
    /// The volume map stopped placing; bytes past the stop are held.
    Stopped(StopReason),
    /// A damaged header was written again and passes, so placing carries on.
    Resumed,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MemberFailure {
    /// Its contents do not match the checksum its header records.
    Checksum,
    /// The part in `volume` does not match the CRC32 its header records.
    PartChecksum { volume: VolumeId },
    /// It is encrypted and the extraction has no password for it, or one its check
    /// value refuses; RAR 2.9-4 has none, so a wrong password there fails as [`Self::Checksum`].
    /// Its ciphertext is kept in the journals, for a restart with the password.
    Password,
    /// Its output could not be put in place.
    Output(Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberState {
    Writing,
    /// Where its output is; `None` when it was left out, or extracted by [`MappedExtraction::extract_rest`].
    Verified(Option<PathBuf>),
    Failed,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MemberStatus {
    pub member: MappedMember,
    /// How many bytes of its contents have been written.
    pub written: u64,
    pub state: MemberState,
    /// Where its output is until it verifies.
    pub temporary: Option<PathBuf>,
    /// Where the volume its first part is in stands in the set, once known.
    pub volume_position: Option<u64>,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MappedStatus {
    pub members: Vec<MemberStatus>,
    pub family: Option<crate::ArchiveFamily>,
    /// The volume ranges the map waits on before it can place more.
    pub needed: Vec<(VolumeId, Range<u64>)>,
    pub stop: Option<StopReason>,
    /// A member failed, a header is damaged, or after [`MappedExtraction::finish`] something never arrived.
    pub needs_repair: bool,
    /// Every member is in place and nothing more is needed.
    pub complete: bool,
    /// Bytes received before the headers that place them, held in memory or spilled;
    /// a downloader throttles the set as this nears its budget.
    pub held: u64,
}

/// Bytes that did not land, and why. Those of the write itself, in its own volume, are to be
/// written again. Any others were held from an earlier write and still are: the next write or
/// [`MappedExtraction::finish`] tries them again.
#[derive(Debug)]
#[non_exhaustive]
pub struct MappedWriteError {
    pub volume: VolumeId,
    pub range: Range<u64>,
    pub error: io::Error,
}

impl std::fmt::Display for MappedWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "writing volume bytes {}..{}: {}",
            self.range.start, self.range.end, self.error
        )
    }
}

impl std::error::Error for MappedWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

// A member's output, by its generation.
type Target = (MemberId, u64);
type Ciphers = HashMap<Target, Arc<Mutex<MemberCipher>>>;

struct Shared {
    out_dir: PathBuf,
    admin: PathBuf,
    temporary: PathBuf,
    // Held bytes past this many in memory are spilled.
    budget: crate::atomic64::AtomicU64,
    password: Option<Password>,
    #[cfg(feature = "encryption")]
    keys: crate::key_cache::KeyCache,
    // Taken before `state`, never while holding it.
    ciphers: Mutex<Ciphers>,
    // Held while links are made. Taken before `state`.
    linking: Mutex<()>,
    state: Mutex<State>,
    #[cfg(test)]
    refuse_reservations: std::sync::atomic::AtomicBool,
    // Between a copy taking its bytes and writing them.
    #[cfg(test)]
    during_copy: Interruption,
    // Between a read finding where its bytes are and reading them.
    #[cfg(test)]
    during_read: Interruption,
}

#[cfg(test)]
type Interruption = Mutex<Option<Box<dyn FnOnce() + Send>>>;

#[cfg(test)]
fn run_once(interruption: &Interruption) {
    let taken = interruption.lock().unwrap().take();
    if let Some(interrupt) = taken {
        interrupt();
    }
}

#[derive(Default)]
struct State {
    map: VolumeMap,
    volumes: Vec<VolumeState>,
    outputs: BTreeMap<MemberId, Output>,
    known: Vec<MappedMember>,
    by_id: HashMap<MemberId, usize>,
    // Members whose temporary name has been looked for, so a restart finds their outputs.
    looked: std::collections::HashSet<MemberId>,
    events: Vec<MappedEvent>,
    // Work that failed, done again before the next write lands so older bytes never replace its.
    unfinished: VecDeque<Work>,
    stop: Option<StopReason>,
    finished: bool,
    complete: bool,
    // The journals are deleted: on completion while volumes arrive, else on `close`.
    released: bool,
    // A stop no longer keeps the set open once `extract_rest` has extracted past it.
    extracted_rest: bool,
    // How many writes and new volumes there have been, which date `absent`.
    arrivals: u64,
    // Whether a set the map stopped in skips a volume, and the arrivals that was read at.
    absent: Option<(u64, bool)>,
    renames: RenameCounters,
    directories: Vec<ExtractedOutput>,
}

struct VolumeState {
    path: PathBuf,
    journal: Journal,
    size: Option<u64>,
    furthest: u64,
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
}

// A placed record replayed from a journal.
struct Claim {
    range: Range<u64>,
    crc: u32,
    // Bytes the journal held here before the claim, kept in case the output lost it.
    fallback: Vec<Range<u64>>,
}

#[derive(Default)]
struct Output {
    path: Option<PathBuf>,
    file: Option<Arc<File>>,
    written: RangeSet,
    // The CRC32 of each write by member offset, while no two overlap.
    crcs: Option<BTreeMap<u64, (u64, u32)>>,
    checked_parts: usize,
    state: OutputState,
    // Written to while it was being verified.
    dirty: bool,
    // Writes holding its file between opening it and recording what they wrote.
    writers: usize,
    // Reserved up to here, or left by an earlier run; `u64::MAX` stops retrying a failure.
    reserved: u64,
    // How many before it were given up as misplaced, so a write that began into one of those holds its bytes again.
    generation: u64,
}

impl Output {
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

#[derive(Default, Clone, PartialEq, Eq)]
enum OutputState {
    #[default]
    Writing,
    Verifying,
    Failed,
    // A link that has all it needs, made once every other member is in place.
    Linking,
    Done(Option<PathBuf>),
}

// Where a run of volume bytes is read back from: an output, journal or spill at an offset, held bytes, an encrypted member's ciphertext, or nowhere yet.
enum Source {
    File(Arc<File>, u64),
    Memory(Arc<[u8]>, usize),
    Cipher(Arc<CipherView>, u64),
    Zeros,
}

// An encrypted member's ciphertext as its output held it at one moment, whatever happens to that output since.
struct CipherView {
    member: MappedMember,
    generation: u64,
    // How the output stood when it was given up; `None` reads it as it is now.
    given_up: Option<GivenUp>,
}

struct GivenUp {
    file: Option<Arc<File>>,
    decrypted: Vec<Range<u64>>,
    // By offset in the member's packed data, as the journals hold it.
    kept: Vec<Range<u64>>,
    cipher: std::sync::OnceLock<Option<MemberCipher>>,
}

struct Unmapped {
    // The volumes in set order, read from their files.
    archives: Vec<crate::Archive>,
    // The runs of members the map did not place: those it does not know, and those it knows only part of.
    runs: Vec<crate::volume_extract::VolumeSelection>,
    // The members it knows only part of, whose outputs are dropped once extracted.
    partial: Vec<MemberId>,
}

// What a change under the lock leaves to do outside it.
#[derive(Default)]
struct Todo {
    work: VecDeque<Work>,
    verify: Vec<MemberId>,
}

enum Work {
    // Copies a parked volume range from the hold or journal into outputs and the journal.
    Copy { volume: VolumeId, range: Range<u64> },
    // Checks a replayed claim against its output.
    Claim { volume: VolumeId, claim: Claim },
}

impl MappedExtraction {
    /// A mapped extraction whose outputs go into `out_dir` and whose journals go into
    /// `admin`, the caller's directory for a download's state, or else beside the
    /// temporary outputs; both are created if missing.
    pub fn new(out_dir: impl AsRef<Path>, admin: Option<&Path>) -> crate::Result<Self> {
        Self::open(out_dir.as_ref(), admin, None)
    }

    /// As [`new`](Self::new), decrypting encrypted members with `password`.
    pub fn with_password(
        out_dir: impl AsRef<Path>,
        admin: Option<&Path>,
        password: &[u8],
    ) -> crate::Result<Self> {
        Self::open(out_dir.as_ref(), admin, Some(password))
    }

    fn open(out_dir: &Path, admin: Option<&Path>, password: Option<&[u8]>) -> crate::Result<Self> {
        let out_dir = out_dir.to_path_buf();
        fs::create_dir_all(&out_dir)?;
        let temporary = crate::filename::checked_output_path(&out_dir, Path::new(TEMPORARY_DIR))?;
        match fs::create_dir(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && temporary.is_dir() => {}
            Err(error) => return Err(error.into()),
        }
        let admin = admin.unwrap_or(&temporary);
        fs::create_dir_all(admin)?;
        Ok(Self {
            shared: Arc::new(Shared {
                out_dir,
                admin: admin.to_path_buf(),
                temporary,
                budget: crate::atomic64::AtomicU64::new(DEFAULT_HOLD_BUDGET),
                password: password.map(Password::new),
                #[cfg(feature = "encryption")]
                keys: crate::key_cache::KeyCache::default(),
                ciphers: Mutex::default(),
                linking: Mutex::default(),
                state: Mutex::new(State::default()),
                #[cfg(test)]
                refuse_reservations: Default::default(),
                #[cfg(test)]
                during_copy: Mutex::default(),
                #[cfg(test)]
                during_read: Mutex::default(),
            }),
        })
    }

    /// A volume named by `path`, whose file name names its journal; nothing is written at
    /// `path`. A journal left by an earlier run is replayed, which is how a restart carries on.
    /// With `size`, outputs have disk space reserved for what the volume holds of them.
    ///
    /// With `present`, the ranges of a plain file already written at `path` are taken in
    /// as received, and the file is then removed: this adopts a file written before its set was known.
    pub fn volume(
        &self,
        path: impl AsRef<Path>,
        name_hint: Option<&str>,
        size: Option<u64>,
        present: Option<&[Range<u64>]>,
    ) -> crate::Result<MappedVolume> {
        let path = path.as_ref().to_path_buf();
        let hint = name_hint.map(str::to_owned).or_else(|| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        let journal_path = self.shared.journal_path(&path)?;
        self.shared.lock().journal_free(&journal_path)?;
        let (journal, records) = Journal::open(&journal_path)?;
        let hold = Hold::new(self.shared.admin_path(&path, SPILL_SUFFIX)?)?;
        let id = {
            let mut state = self.shared.lock();
            state.arrivals += 1;
            let id = state.map.add_volume(hint.as_deref());
            if let Some(size) = size {
                state.map.set_size(id, size);
            }
            state.volumes.push(VolumeState {
                path: path.clone(),
                journal,
                size,
                furthest: 0,
                journaled: RangeSet::default(),
                kept: Payloads::default(),
                hold,
                placed: Runs::default(),
                parked: RangeSet::default(),
                claims: Vec::new(),
            });
            id
        };
        let volume = MappedVolume {
            shared: Arc::clone(&self.shared),
            id,
        };
        self.shared.replay(id, records)?;
        if let Some(present) = present {
            adopt(&volume, &path, present)?;
        }
        Ok(volume)
    }

    /// Holds at most `bytes` of parked bytes in memory, spilling the rest to a scratch
    /// file beside the journals; 256 MiB unless set.
    pub fn set_hold_budget(&self, bytes: u64) {
        self.shared
            .budget
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Takes the events writes have queued since the last call.
    pub fn events(&self) -> Vec<MappedEvent> {
        let mut state = self.shared.lock();
        let _ = state.flush();
        std::mem::take(&mut state.events)
    }

    pub fn status(&self) -> MappedStatus {
        let _ = self.shared.lock().flush();
        Shared::look_for_absent(&self.shared);
        self.shared.lock().status()
    }

    /// Says nothing more is coming, since a missing piece never arrives and older sets never mark their last volume.
    pub fn finish(&self) -> crate::Result<MappedStatus> {
        let mut state = self.shared.lock();
        state.flush()?;
        state.finished = true;
        drop(state);
        self.shared
            .retry()
            .map_err(|error| Error::from(error.error))?;
        Shared::complete(&self.shared, true)?;
        Shared::look_for_absent(&self.shared);
        Ok(self.shared.lock().status())
    }

    /// Extracts what a permanent stop left unmapped, from the held bytes and journals; an error leaves none of it in place, so it can be called again after a repair.
    pub fn extract_rest(&self) -> crate::Result<crate::ExtractedDir> {
        self.shared.lock().flush()?;
        self.shared
            .retry()
            .map_err(|error| Error::from(error.error))?;
        let rest = Shared::unmapped(&self.shared)?;
        Shared::link_if(&self.shared, State::links_ready)?;
        let options = self.shared.extract_options();
        let made = self.shared.lock().made();
        let extracted = crate::extract_dir::extract_volume_runs_to_dir(
            &rest.archives,
            &self.shared.out_dir,
            &options,
            &rest.runs,
            &made,
        )?;
        let mut state = self.shared.lock();
        for member in rest.partial {
            // Done, so a late write into its range no longer opens an output.
            let output = state.outputs.entry(member).or_default();
            output.state = OutputState::Done(None);
            output.file = None;
            if let Some(path) = output.path.take() {
                remove_if_present(&path)?;
            }
        }
        state.extracted_rest = true;
        drop(state);
        Shared::complete(&self.shared, true)?;
        Ok(extracted)
    }

    /// Lets go of held bytes, which a restart reports as not received, and of a complete
    /// set's journals. With `remove`, deletes temporary outputs and journals, for a
    /// download that is deleted.
    pub fn close(self, remove: bool) -> crate::Result<()> {
        let mut state = self.shared.lock();
        if state.complete && !state.released {
            return Ok(state.release(&self.shared)?);
        }
        state.let_go();
        if !remove {
            return Ok(state.flush()?);
        }
        state.remove_link_data()?;
        for output in state.outputs.values_mut() {
            output.file = None;
            if let (false, Some(path)) =
                (matches!(output.state, OutputState::Done(_)), &output.path)
            {
                remove_if_present(path)?;
            }
        }
        for volume in &mut state.volumes {
            volume.journal.remove()?;
        }
        let _ = fs::remove_dir(&self.shared.temporary);
        Ok(())
    }
}

fn adopt(volume: &MappedVolume, path: &Path, present: &[Range<u64>]) -> crate::Result<()> {
    let file = File::open(path)?;
    for range in present {
        let mut pos = range.start;
        while pos < range.end {
            let end = range.end.min(pos + COPY_CHUNK);
            let mut bytes = vec![0; (end - pos) as usize];
            read_at(&file, &mut bytes, pos)?;
            volume
                .write_at(pos, &bytes)
                .map_err(|error| Error::from(error.error))?;
            pos = end;
        }
    }
    drop(file);
    remove_if_present(path)?;
    Ok(())
}

impl MappedVolume {
    pub fn id(&self) -> VolumeId {
        self.id
    }

    pub fn path(&self) -> PathBuf {
        self.shared.lock().volumes[self.id.index()].path.clone()
    }

    /// The size it was given, or else the size its headers fix, or else the furthest byte written.
    pub fn size(&self) -> u64 {
        self.shared.lock().volume_len(self.id)
    }

    /// Sets the volume's size, once.
    pub fn set_size(&self, size: u64) -> crate::Result<()> {
        let mut todo = Todo::default();
        {
            let mut state = self.shared.lock();
            let volume = &mut state.volumes[self.id.index()];
            if volume.size.is_some() {
                return Err(Error::InvalidArgument("the volume's size is already set"));
            }
            volume.size = Some(size);
            // Headers already known may disagree, which stops the map now.
            state.map.set_size(self.id, size);
            state.learn(&self.shared, Vec::new(), &mut todo);
        }
        self.shared
            .work_off(todo)
            .map_err(|error| Error::from(error.error))
    }

    /// Renames the volume and its journal; the volume map knows it by handle, not path.
    pub fn rename(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        let path = path.as_ref().to_path_buf();
        let journal = self.shared.journal_path(&path)?;
        let mut state = self.shared.lock();
        if state.volumes[self.id.index()].journal.path() != journal {
            state.journal_free(&journal)?;
        }
        let released = state.released;
        let volume = &mut state.volumes[self.id.index()];
        if !released {
            volume.journal.flush()?;
            fs::rename(volume.journal.path(), &journal)?;
        }
        volume.journal.set_path(journal);
        volume
            .hold
            .rename(self.shared.admin_path(&path, SPILL_SUFFIX)?)?;
        volume.path = path;
        Ok(())
    }

    /// Closes the volume's journal; a later write opens it again.
    pub fn close(&self) {
        // A record lost here only means its range is fetched again.
        let _ = self.shared.lock().volumes[self.id.index()].journal.close();
    }

    /// The volume ranges whose bytes are kept, in the journal or an output: what a
    /// downloader need not fetch again after a restart. Held bytes are not among them.
    pub fn received(&self) -> Vec<Range<u64>> {
        self.shared.lock().received(self.id).ranges()
    }

    /// The volume as received, for PAR2 to verify; zeros where nothing landed, and an error off member data once the journals are gone.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        self.shared.read_volume(self.id, offset, buffer)
    }

    /// Returns once every byte is in an output, the journal or held. Held bytes are lost
    /// on a crash, and a restart leaves them out of [`received`](Self::received).
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        match self.write(offset, data) {
            // Another write completed the set and removed the journals this one was using.
            Err(_) if self.shared.lock().released => Ok(()),
            wrote => wrote,
        }
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        let shared = &self.shared;
        let retried = shared.retry();
        let mut todo = Todo::default();
        let mut serials = Vec::new();
        let placed = self.place(offset, data, &mut todo, &mut serials);
        let copied = shared.run(&mut todo);
        shared.spill(self.id, &serials);
        shared.verify_all(todo.verify);
        // An end block may come after every member is in place; a journal left behind is tried again next write.
        let finished = shared.lock().finished;
        let _ = Shared::complete(shared, finished);
        placed.and(copied).and(retried)
    }

    // Puts each byte in an output, the journal or the hold, whose inserts go in `serials`.
    fn place(
        &self,
        offset: u64,
        data: &[u8],
        todo: &mut Todo,
        serials: &mut Vec<u64>,
    ) -> Result<(), MappedWriteError> {
        let shared = &self.shared;
        let id = self.id;
        let len = data.len() as u64;
        let bytes_of = |range: &Range<u64>| {
            &data[(range.start - offset) as usize..(range.end - offset) as usize]
        };
        let mut failures = Failures {
            volume: id,
            failed: None,
        };
        let (segments, generations, large, held_before) = {
            let mut state = shared.lock();
            if state.released {
                // Every member is in place, so nothing more is needed.
                return Ok(());
            }
            state.arrivals += 1;
            let volume = &mut state.volumes[id.index()];
            volume.furthest = volume.furthest.max(offset + len);
            let mut segments = state.map.place(id, offset, len);
            if segments.iter().any(needs_offer) {
                for segment in segments.iter().filter(|segment| needs_offer(segment)) {
                    let bytes = slice_of(data, offset, segment);
                    state.offer(shared, id, segment.start, bytes, todo);
                }
                state.settle(shared, todo);
                segments = state.map.place(id, offset, len);
            }
            let generations: Vec<u64> = segments
                .iter()
                .map(|segment| state.generation(segment))
                .collect();
            let volume = &mut state.volumes[id.index()];
            let mut large = Vec::new();
            for run in journal_runs(&segments) {
                let slot = volume.journal_or_reserve(run.start, bytes_of(&run), None);
                if let Some(Some(slot)) = failures.note(&run, slot) {
                    large.push((run, slot));
                }
            }
            (segments, generations, large, volume.hold.last_serial())
        };
        let mut landed = Vec::new();
        for (run, slot) in large {
            let wrote = slot.write_bytes(run.start, bytes_of(&run));
            if let Some(at) = failures.note(&run, wrote) {
                landed.push((run, slot.order(), at));
            }
        }
        let mut placed = Vec::new();
        let mut unplaced = Vec::new();
        for (segment, generation) in segments.iter().zip(generations) {
            let range = segment.start..segment.start + segment.len;
            match segment.place {
                Place::Member { member, offset: at } => {
                    let wrote = shared.write_member(
                        (member, generation),
                        at,
                        bytes_of(&range),
                        Kept::No,
                        &mut todo.verify,
                    );
                    match failures.note(&range, wrote) {
                        Some(true) => placed.push(range),
                        Some(false) => unplaced.push(range),
                        None => {}
                    }
                }
                Place::Unknown => unplaced.push(range),
                _ => {}
            }
        }
        let mut state = shared.lock();
        let volume = &mut state.volumes[id.index()];
        for (range, order, at) in landed {
            volume.landed(range, order, at, None);
        }
        for range in placed {
            volume.hold.release_until(&range, held_before);
        }
        for range in unplaced {
            let volume = &mut state.volumes[id.index()];
            serials.push(volume.hold.insert(range.start, bytes_of(&range).into()));
            volume.parked.insert(range.clone());
            // An offer may have made it placeable since this write placed it.
            state.claim_placeable(id, range, todo);
        }
        state.settle(shared, todo);
        failures.failed.map_or(Ok(()), Err)
    }
}

// What of one write failed, as a single range to write again.
struct Failures {
    volume: VolumeId,
    failed: Option<MappedWriteError>,
}

impl Failures {
    fn note<T>(&mut self, range: &Range<u64>, result: io::Result<T>) -> Option<T> {
        let error = match result {
            Ok(done) => return Some(done),
            Err(error) => error,
        };
        match &mut self.failed {
            Some(failed) => {
                failed.range.start = failed.range.start.min(range.start);
                failed.range.end = failed.range.end.max(range.end);
            }
            None => {
                self.failed = Some(MappedWriteError {
                    volume: self.volume,
                    range: range.clone(),
                    error,
                });
            }
        }
        None
    }
}

fn journal_runs(segments: &[Segment]) -> Vec<Range<u64>> {
    let mut runs = RangeSet::default();
    for segment in segments {
        if matches!(segment.place, Place::Header | Place::Service { .. }) {
            runs.insert(segment.start..segment.start + segment.len);
        }
    }
    runs.ranges()
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("mapped extraction lock poisoned")
    }

    #[cfg(all(test, feature = "write"))]
    fn refuse_reservations(&self) {
        self.refuse_reservations
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn reserve(&self, file: &File, from: u64, to: u64) -> io::Result<()> {
        #[cfg(test)]
        if self
            .refuse_reservations
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::ErrorKind::StorageFull.into());
        }
        reserve_space(file, from, to)
    }

    fn read_volume(&self, id: VolumeId, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        loop {
            let sources = self.lock().sources(id, offset, buffer.len() as u64)?;
            #[cfg(test)]
            run_once(&self.during_read);
            let read = self.read_all(&sources, offset, buffer);
            // A corrected position gives up outputs, whose ciphertext can't then be rebuilt.
            if !sources.iter().any(|(_, source)| self.overtaken(source)) {
                return read;
            }
        }
    }

    // Whether the output `source` reads an encrypted member from was given up since.
    fn overtaken(&self, source: &Source) -> bool {
        match source {
            Source::Cipher(view, _) if view.given_up.is_none() => {
                let target = (view.member.id, view.generation);
                !self.lock().is_current(target)
            }
            _ => false,
        }
    }

    fn journal_path(&self, path: &Path) -> crate::Result<PathBuf> {
        self.admin_path(path, JOURNAL_SUFFIX)
    }

    fn admin_path(&self, path: &Path, suffix: &str) -> crate::Result<PathBuf> {
        let mut name = path
            .file_name()
            .ok_or(Error::InvalidArgument("a volume path needs a file name"))?
            .to_owned();
        name.push(suffix);
        Ok(self.admin.join(name))
    }

    // Each volume is read through the mapping, so a member mapped only in part reads whole from its output.
    fn unmapped(shared: &Arc<Self>) -> crate::Result<Unmapped> {
        let volumes: Vec<VolumeId> = {
            let state = shared.lock();
            // A size the caller got wrong says nothing about what the journals hold.
            if matches!(
                state.map.stop(),
                None | Some(StopReason::HeaderChecksum { .. } | StopReason::VolumeSize { .. })
            ) {
                return Err(Error::InvalidArgument(
                    "the volume map has not stopped for good",
                ));
            }
            (0..state.volumes.len()).map(VolumeId::from_index).collect()
        };
        let order = Self::read_volumes(shared, volumes)?;
        if let Some(absent) = absent_volume(&order) {
            return Err(Error::MissingVolume.in_volume(absent as usize));
        }
        let state = shared.lock();
        let mut by_volume: HashMap<VolumeId, Vec<&MappedMember>> = HashMap::new();
        for member in &state.known {
            by_volume
                .entry(member.id.volume())
                .or_default()
                .push(member);
        }
        for members in by_volume.values_mut() {
            members.sort_by_key(|member| member.id.header_offset());
        }
        let mut runs: Vec<crate::volume_extract::VolumeSelection> = Vec::new();
        let mut partial = Vec::new();
        let mut open = false;
        for (volume, (_, id, archive)) in order.iter().enumerate() {
            let mapped = by_volume.get(id).map_or(&[][..], Vec::as_slice);
            let mut ordinal = 0;
            for (file, member) in archive.members().enumerate() {
                if member.meta.is_split_before {
                    continue;
                }
                // The map parses a volume's headers in order, so it knows the first of its members.
                let chosen = match mapped.get(ordinal) {
                    Some(known) if known.ends => false,
                    Some(known) => {
                        partial.push(known.id);
                        true
                    }
                    None => true,
                };
                ordinal += 1;
                match (chosen, open) {
                    (true, true) => runs.last_mut().expect("a run is open").members += 1,
                    (true, false) => runs.push(crate::volume_extract::VolumeSelection {
                        volume,
                        first_file: file,
                        members: 1,
                    }),
                    (false, _) => {}
                }
                open = chosen;
            }
        }
        drop(state);
        Ok(Unmapped {
            archives: order.into_iter().map(|(.., archive)| archive).collect(),
            runs,
            partial,
        })
    }

    // Only reading every volume's headers can say, as the map reads none past a stop.
    fn look_for_absent(shared: &Arc<Self>) {
        let (volumes, arrivals) = {
            let state = shared.lock();
            let read = state.absent.is_some_and(|(at, _)| at == state.arrivals);
            if read || !state.finished || state.extracted_rest || state.stop.is_none() {
                return;
            }
            // Those need a repair whatever the headers say.
            if state.has_holes() {
                return;
            }
            let volumes = (0..state.volumes.len()).map(VolumeId::from_index).collect();
            (volumes, state.arrivals)
        };
        // One whose headers can't be read says nothing about the others.
        let absent =
            Self::read_volumes(shared, volumes).is_ok_and(|order| absent_volume(&order).is_some());
        shared.lock().absent = Some((arrivals, absent));
    }

    // Each volume's place in the set and headers, in set order.
    fn read_volumes(
        shared: &Arc<Self>,
        volumes: Vec<VolumeId>,
    ) -> crate::Result<Vec<(u64, VolumeId, crate::Archive)>> {
        let mut order = Vec::new();
        for id in volumes {
            let len = shared.lock().volume_len(id);
            let options = crate::ArchiveReadOptions {
                password: shared.password.as_ref().map(Password::bytes),
                ..Default::default()
            };
            let reader = VolumeReader {
                shared: Arc::clone(shared),
                id,
                pos: 0,
                len,
            };
            let archive = crate::ArchiveReader::read_reader_with_options(reader, options)?;
            let position = {
                let map = &shared.lock().map;
                map.position(id)
                    .or(archive.volume_index())
                    .or_else(|| map.named_position(id, &archive))
            };
            let position = position.ok_or(Error::InvalidArgument(
                "a volume's place in the set is unknown",
            ))?;
            order.push((position, id, archive));
        }
        order.sort_by_key(|(position, ..)| *position);
        Ok(order)
    }

    fn extract_options(&self) -> crate::ExtractDirOptions<'_> {
        let mut options = crate::ExtractDirOptions::default();
        options.read.password = self.password.as_ref().map(Password::bytes);
        options
    }

    fn complete(shared: &Arc<Self>, finished: bool) -> crate::Result<()> {
        Self::link_if(shared, |state| {
            state.links_ready() && state.all_known() && state.at_end(finished)
        })?;
        shared.lock().complete_if_done(shared, finished)
    }

    // Member data an earlier run placed is trusted only once its output is seen to hold it.
    fn replay(&self, id: VolumeId, records: Vec<(u64, Record)>) -> crate::Result<()> {
        let mut todo = Todo::default();
        {
            let mut state = self.lock();
            let volume = &mut state.volumes[id.index()];
            let mut placed = Vec::new();
            for (order, record) in records {
                volume.furthest = volume.furthest.max(match &record {
                    Record::Bytes { range, .. } | Record::Placed { range, .. } => range.end,
                });
                match record {
                    Record::Bytes { range, at } => volume.landed(range, order, at, None),
                    Record::Placed { range, crc } => placed.push((order, range, crc)),
                }
            }
            for range in volume.journaled.ranges() {
                volume.parked.insert(range);
            }
            for (index, (order, range, crc)) in placed.iter().enumerate() {
                let mut fallback = RangeSet::default();
                for older in volume.kept.older_than(range, *order) {
                    volume.parked.remove(older.clone());
                    fallback.insert(older);
                }
                // What a later claim covers is that claim's to fall back on.
                for (_, later, _) in &placed[index + 1..] {
                    fallback.remove(later.clone());
                }
                volume.claims.push(Claim {
                    range: range.clone(),
                    crc: *crc,
                    fallback: fallback.ranges(),
                });
            }
            state.settle(self, &mut todo);
            let parked = state.volumes[id.index()].parked.ranges();
            for range in parked {
                state.claim_placeable(id, range, &mut todo);
            }
            state.place_claims(id, None, &mut todo);
        }
        self.work_off(todo)
            .map_err(|error| Error::from(error.error))
    }

    // False when `output` was given up since `bytes` were placed, so they are to be placed again.
    fn write_member(
        &self,
        output: Target,
        at: u64,
        bytes: &[u8],
        kept: Kept,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        if let Some(cipher) = self.cipher(output) {
            return self.write_encrypted(output, &cipher, at, bytes, kept, verify);
        }
        let member = output.0;
        let io = {
            let mut state = self.lock();
            if !state.is_current(output) {
                return Ok(false);
            }
            let parts = state.member(member).map(|mapped| mapped.parts.clone());
            MemberIo {
                shared: self,
                target: output,
                parts: parts.unwrap_or_default(),
                output: state.output_file(self, member, true)?,
                key_mark: 0,
            }
        };
        let Some(file) = &io.output else {
            return Ok(true);
        };
        let wrote = self.write_member_file(&io, file, at, bytes, verify);
        if wrote.is_err() {
            self.lock().writer_done(output);
        }
        wrote
    }

    fn write_member_file(
        &self,
        io: &MemberIo<'_>,
        file: &File,
        at: u64,
        bytes: &[u8],
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        write_all_at(file, bytes, at)?;
        let crc = crc32(bytes);
        self.claim(io, file, at, bytes, crc)?;
        let mut state = self.lock();
        if !state.is_current(io.target) {
            return Ok(false);
        }
        let range = at..at + bytes.len() as u64;
        state.record(io.target.0, range, Some(crc), verify);
        Ok(true)
    }

    // Queues a placed record for each volume run `bytes`, now in `file` at `at`, came from.
    fn claim(
        &self,
        io: &MemberIo<'_>,
        file: &File,
        at: u64,
        bytes: &[u8],
        crc: u32,
    ) -> io::Result<()> {
        let pieces = member_pieces(&io.parts, at, bytes.len() as u64)?;
        let whole = pieces.len() == 1;
        let crcs: Vec<u32> = pieces
            .iter()
            .map(|(_, _, within)| {
                if whole {
                    crc
                } else {
                    crc32(&bytes[within.clone()])
                }
            })
            .collect();
        let mut state = self.lock();
        if !state.is_current(io.target) {
            return Ok(());
        }
        for ((volume, offset, within), crc) in pieces.into_iter().zip(crcs) {
            let volume = &mut state.volumes[volume.index()];
            let range = offset..offset + within.len() as u64;
            volume
                .journal
                .queue_placed(range.clone(), crc ^ io.key_mark);
            // A record written over in part no longer matches, so what is left of it gets its own, read under the lock so no write there is recorded in between.
            for left in volume.placed.left_by(&range) {
                let from = at + within.start as u64 + left.start - offset;
                let mut kept = vec![0; (left.end - left.start) as usize];
                if read_at(file, &mut kept, from).is_ok() {
                    let crc = crc32(&kept) ^ io.key_mark;
                    volume.journal.queue_placed(left, crc);
                }
            }
            volume.placed.insert(range, ());
            volume.journal.flush_full()?;
        }
        Ok(())
    }

    // Bytes from the hold insert `from` go in only while it holds them, so a newer write is never overwritten.
    fn journal_bytes(
        &self,
        id: VolumeId,
        start: u64,
        bytes: &[u8],
        from: Option<u64>,
    ) -> io::Result<()> {
        let range = start..start + bytes.len() as u64;
        let slot = {
            let mut state = self.lock();
            if state.released {
                return Err(journals_removed());
            }
            match state.volumes[id.index()].journal_or_reserve(start, bytes, from)? {
                Some(slot) => slot,
                None => return Ok(()),
            }
        };
        let at = slot.write_bytes(start, bytes)?;
        self.lock().volumes[id.index()].landed(range, slot.order(), at, from);
        Ok(())
    }

    // Reads volume bytes `range` from the hold and journal, which have every byte of it.
    fn read_journal(&self, id: VolumeId, range: Range<u64>, buffer: &mut [u8]) -> io::Result<()> {
        let sources = self.lock().volumes[id.index()].sources(range.clone())?;
        read_sources(&sources, range.start, buffer)
    }

    // Only while the set is over its budget; a spill that fails stays in memory.
    fn spill(&self, id: VolumeId, serials: &[u64]) {
        let budget = self.budget.load(std::sync::atomic::Ordering::Relaxed);
        for &serial in serials {
            let spilling = {
                let mut state = self.lock();
                if state.memory() <= budget {
                    return;
                }
                match state.volumes[id.index()].hold.reserve_spill(serial) {
                    Ok(Some(spilling)) => spilling,
                    _ => continue,
                }
            };
            let len = (spilling.range.end - spilling.range.start) as usize;
            let bytes = &spilling.bytes[spilling.from..spilling.from + len];
            let wrote = write_all_at(&spilling.file, bytes, spilling.at).is_ok();
            self.lock().volumes[id.index()]
                .hold
                .commit_spill(&spilling, wrote);
        }
    }

    // The cipher state of an encrypted member's output, made when its first data is written.
    fn cipher(&self, output: Target) -> Option<Arc<Mutex<MemberCipher>>> {
        let member = output.0;
        let mut ciphers = self
            .ciphers
            .lock()
            .expect("mapped extraction lock poisoned");
        if let Some(cipher) = ciphers.get(&output) {
            return Some(Arc::clone(cipher));
        }
        let (mapped, decrypted) = {
            let state = self.lock();
            let mapped = state.member(member)?.clone();
            mapped.encryption?;
            if !state.is_current(output) {
                return None;
            }
            let decrypted = state
                .outputs
                .get(&member)
                .map(|output| output.written.ranges())
                .unwrap_or_default();
            (mapped, decrypted)
        };
        let (keys, iv) = match self.member_keys(&mapped) {
            Ok((keys, iv)) => (Some(keys), iv),
            Err(reason) => {
                let mut state = self.lock();
                if !state.is_done(member) {
                    state.fail(member, reason);
                }
                (None, [0; 16])
            }
        };
        let cipher = Arc::new(Mutex::new(MemberCipher::new(
            keys,
            iv,
            mapped.size,
            &decrypted,
        )));
        ciphers.insert(output, Arc::clone(&cipher));
        Some(cipher)
    }

    fn member_keys(
        &self,
        member: &MappedMember,
    ) -> Result<(cipher::Keys, [u8; 16]), MemberFailure> {
        let Some(password) = &self.password else {
            return Err(MemberFailure::Password);
        };
        #[cfg(feature = "encryption")]
        {
            use crate::volume_map::MemberEncryption;
            let password = password.bytes();
            let failed = |error: Error| match error {
                Error::WrongPasswordOrCorruptData | Error::NeedPassword => MemberFailure::Password,
                error => MemberFailure::Output(error),
            };
            match member.encryption.expect("only encrypted members have keys") {
                MemberEncryption::Rar50 {
                    salt,
                    kdf_count,
                    iv,
                    check,
                } => {
                    let keys = self.keys.rar50(password, salt, kdf_count).map_err(failed)?;
                    if let Some(check) = check {
                        keys.check_password(&check)
                            .map_err(|_| MemberFailure::Password)?;
                    }
                    let cipher = crate::crypto::rar50::Rar50Cipher::new(keys.key, iv);
                    Ok((cipher::Keys::Rar50(cipher), iv))
                }
                MemberEncryption::Rar30 { salt } => {
                    let cipher = self.keys.rar30(password, salt).map_err(failed)?;
                    let iv = cipher.iv();
                    Ok((cipher::Keys::Rar30(cipher), iv))
                }
            }
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (password, member);
            Err(MemberFailure::Output(Error::FeatureDisabled {
                feature: "encryption",
            }))
        }
    }

    fn write_encrypted(
        &self,
        target: Target,
        cipher: &Mutex<MemberCipher>,
        at: u64,
        bytes: &[u8],
        kept: Kept,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        let member = target.0;
        let mut cipher = cipher.lock().expect("mapped extraction lock poisoned");
        let (parts, output) = {
            let mut state = self.lock();
            if !state.is_current(target) {
                return Ok(false);
            }
            let parts = state.member(member).map(|mapped| mapped.parts.clone());
            let output = if cipher.has_keys() {
                state.output_file(self, member, true)?
            } else {
                None
            };
            (parts.unwrap_or_default(), output)
        };
        let decrypting = output.is_some();
        let io = MemberIo {
            shared: self,
            target,
            parts,
            output,
            key_mark: cipher.key_mark().unwrap_or_default(),
        };
        let wrote = cipher.write(&io, at, bytes, kept);
        let mut state = self.lock();
        if !state.is_current(target) {
            return Ok(false);
        }
        if decrypting {
            state.writer_done(target);
        }
        let decrypted = wrote?;
        let crc = Some(crc32(bytes));
        state.record_encrypted(member, at..at + bytes.len() as u64, crc, &decrypted, verify);
        Ok(true)
    }

    fn read_encrypted(&self, view: &CipherView, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let target = (view.member.id, view.generation);
        let io = |output| MemberIo {
            shared: self,
            target,
            parts: view.member.parts.clone(),
            output,
            key_mark: 0,
        };
        if let Some(given_up) = &view.given_up {
            let cipher = given_up.cipher.get_or_init(|| {
                let (keys, iv) = self.member_keys(&view.member).ok()?;
                let mut cipher =
                    MemberCipher::new(Some(keys), iv, view.member.size, &given_up.decrypted);
                for range in &given_up.kept {
                    cipher.mark_kept(range.clone());
                }
                Some(cipher)
            });
            let cipher = cipher
                .as_ref()
                .ok_or_else(|| io::Error::other("an encrypted member's key is gone"))?;
            return cipher.read(&io(given_up.file.clone()), at, buffer);
        }
        let Some(cipher) = self.cipher(target) else {
            buffer.fill(0);
            return Ok(());
        };
        let cipher = cipher.lock().expect("mapped extraction lock poisoned");
        cipher.read(&io(None), at, buffer)
    }

    fn read_all(
        &self,
        sources: &[(Range<u64>, Source)],
        start: u64,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        for source in sources {
            let (piece, from) = source;
            let out = &mut buffer[(piece.start - start) as usize..(piece.end - start) as usize];
            match from {
                Source::Cipher(view, at) => self.read_encrypted(view, *at, out)?,
                _ => read_sources(std::slice::from_ref(source), piece.start, out)?,
            }
        }
        Ok(())
    }

    // Whether the output's contents match the checksum its header records, MAC'd as RAR 5 encryption may store it.
    fn checksum_matches(&self, file: Option<&File>, member: &MappedMember) -> io::Result<bool> {
        let Some(checksum) = member.checksum else {
            return Ok(true);
        };
        let len = contents_len(member);
        let mut crc = crate::crc32::Crc32::new();
        let mut blake = crate::rar50::blake2sp::Hasher::new();
        if let Some(file) = file {
            let mut pos = 0;
            let mut buffer = vec![0; COPY_CHUNK.min(len) as usize];
            while pos < len {
                let take = (len - pos).min(COPY_CHUNK) as usize;
                read_at(file, &mut buffer[..take], pos)?;
                match checksum {
                    MemberChecksum::Crc32(_) => crc.update(&buffer[..take]),
                    MemberChecksum::Blake2sp(_) => blake.update(&buffer[..take]),
                }
                pos += take as u64;
            }
        }
        let mac = self.checksum_keys(member).map_err(io::Error::other)?;
        Ok(match checksum {
            MemberChecksum::Crc32(expected) => {
                let actual = match &mac {
                    Some(keys) => keys
                        .checked_crc_mac(crc.finish())
                        .map_err(io::Error::other)?,
                    None => crc.finish(),
                };
                actual == expected
            }
            MemberChecksum::Blake2sp(expected) => {
                let actual = match &mac {
                    Some(keys) => keys
                        .checked_hash_mac(blake.finalize())
                        .map_err(io::Error::other)?,
                    None => blake.finalize(),
                };
                actual == expected
            }
        })
    }

    fn header_key(
        &self,
        need: &crate::volume_map::HeaderKeyNeed,
    ) -> Option<crate::volume_map::HeaderKey> {
        #[cfg(feature = "encryption")]
        {
            need.derive_with(self.password.as_ref()?.bytes(), &self.keys)
                .ok()
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = need;
            None
        }
    }

    fn checksum_keys(
        &self,
        member: &MappedMember,
    ) -> crate::Result<Option<crate::crypto::rar50::Rar50Keys>> {
        let Some(mac) = member.checksum_mac else {
            return Ok(None);
        };
        let password = self.password.as_ref().ok_or(Error::NeedPassword)?;
        #[cfg(feature = "encryption")]
        {
            self.keys
                .rar50(password.bytes(), mac.salt, mac.kdf_count)
                .map(Some)
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (password, mac);
            Err(Error::FeatureDisabled {
                feature: "encryption",
            })
        }
    }

    fn work_off(&self, mut todo: Todo) -> Result<(), MappedWriteError> {
        let ran = self.run(&mut todo);
        self.verify_all(todo.verify);
        ran
    }

    fn retry(&self) -> Result<(), MappedWriteError> {
        let work = std::mem::take(&mut self.lock().unfinished);
        self.work_off(Todo {
            work,
            ..Todo::default()
        })
    }

    // Returns the first failure, having done all the work that does not fail.
    fn run(&self, todo: &mut Todo) -> Result<(), MappedWriteError> {
        let mut ran = Ok(());
        while let Some(item) = todo.work.pop_front() {
            match item {
                Work::Copy { volume, range } => {
                    if let Err(error) = self.copy(volume, range.clone(), todo) {
                        self.lock().unfinished.push_back(Work::Copy {
                            volume,
                            range: error.range.start..range.end,
                        });
                        ran = ran.and(Err(error));
                    }
                }
                Work::Claim { volume, claim } => self.check_claim(volume, claim, todo),
            }
        }
        ran
    }

    // The hold lets go of only what was written, so what fails can be copied again.
    fn copy(
        &self,
        volume: VolumeId,
        range: Range<u64>,
        todo: &mut Todo,
    ) -> Result<(), MappedWriteError> {
        let failed = |range: Range<u64>| {
            move |error: io::Error| MappedWriteError {
                volume,
                range,
                error,
            }
        };
        let mut pos = range.start;
        while pos < range.end {
            let end = range.end.min(pos + COPY_CHUNK);
            let (sources, held, segments, generations) = {
                let mut state = self.lock();
                let state = &mut *state;
                let volume_state = &mut state.volumes[volume.index()];
                let held: Vec<(Range<u64>, u64)> = volume_state
                    .hold
                    .pieces(pos..end)
                    .into_iter()
                    .filter_map(|(piece, run)| run.map(|run| (piece, run.serial)))
                    .collect();
                let sources = volume_state.sources(pos..end).map_err(failed(pos..end))?;
                // What a later write placed itself is no longer kept here to copy.
                let segments: Vec<Segment> = sources
                    .iter()
                    .filter(|(_, source)| !matches!(source, Source::Zeros))
                    .fold(RangeSet::default(), |mut kept, (piece, _)| {
                        kept.insert(piece.clone());
                        kept
                    })
                    .ranges()
                    .into_iter()
                    .flat_map(|run| state.map.place(volume, run.start, run.end - run.start))
                    .collect();
                let generations: Vec<u64> = segments
                    .iter()
                    .map(|segment| state.generation(segment))
                    .collect();
                (sources, held, segments, generations)
            };
            let mut bytes = vec![0; (end - pos) as usize];
            self.read_all(&sources, pos, &mut bytes)
                .map_err(failed(pos..end))?;
            #[cfg(test)]
            run_once(&self.during_copy);
            let from_hold = |part: &Range<u64>| -> Vec<(Range<u64>, u64)> {
                held.iter()
                    .map(|(piece, serial)| {
                        (
                            piece.start.max(part.start)..piece.end.min(part.end),
                            *serial,
                        )
                    })
                    .filter(|(overlap, _)| overlap.start < overlap.end)
                    .collect()
            };
            let mut written = Vec::new();
            let mut unplaced = Vec::new();
            let mut copied = Ok(());
            for (segment, generation) in segments.iter().zip(generations) {
                let part = segment.start..segment.start + segment.len;
                let wrote = match segment.place {
                    Place::Unknown => Ok(false),
                    Place::Member { member, offset } => {
                        // Bytes from the journal are kept there already; held ones are not.
                        let kept = if from_hold(&part).is_empty() {
                            Kept::Yes
                        } else {
                            Kept::No
                        };
                        let bytes = slice_of(&bytes, pos, segment);
                        let target = (member, generation);
                        self.write_member(target, offset, bytes, kept, &mut todo.verify)
                            .map_err(failed(part.clone()))
                    }
                    _ => from_hold(&part)
                        .into_iter()
                        .try_for_each(|(run, serial)| {
                            let bytes =
                                &bytes[(run.start - pos) as usize..(run.end - pos) as usize];
                            self.journal_bytes(volume, run.start, bytes, Some(serial))
                                .map_err(failed(run))
                        })
                        .map(|()| true),
                };
                match wrote {
                    Ok(true) => written.push(part),
                    Ok(false) => unplaced.push(part),
                    Err(error) => {
                        copied = Err(error);
                        break;
                    }
                }
            }
            let mut state = self.lock();
            let hold = &mut state.volumes[volume.index()].hold;
            for part in &written {
                for (overlap, serial) in from_hold(part) {
                    hold.release(&overlap, serial);
                }
            }
            for part in unplaced {
                state.volumes[volume.index()].parked.insert(part.clone());
                state.claim_placeable(volume, part, todo);
            }
            drop(state);
            copied?;
            pos = end;
        }
        Ok(())
    }

    // An output may have lost bytes its journal claims, as to a power cut.
    fn check_claim(&self, id: VolumeId, claim: Claim, todo: &mut Todo) {
        let len = claim.range.end - claim.range.start;
        let mut guard = self.lock();
        let segments = guard.map.place(id, claim.range.start, len);
        let (member, at) = match segments.as_slice() {
            [Segment {
                place: Place::Member { member, offset },
                ..
            }] => (*member, *offset),
            _ => {
                drop(guard);
                return self.fall_back(id, &claim, todo);
            }
        };
        let target = (member, guard.generation(&segments[0]));
        let (file, encrypted) = {
            let state = &mut *guard;
            // Plaintext reaching the contents' end carries the padding block past it.
            let encrypted = state
                .member(member)
                .filter(|mapped| mapped.encryption.is_some())
                .map(|mapped| {
                    if at + len >= mapped.size {
                        total_len(mapped)
                    } else {
                        at + len
                    }
                });
            if state
                .outputs
                .get(&member)
                .is_some_and(|output| matches!(output.state, OutputState::Done(_)))
            {
                let volume = &mut state.volumes[id.index()];
                volume.placed.insert(claim.range.clone(), ());
                return;
            }
            let file = state.output_file(self, member, false);
            if matches!(file, Ok(None)) && !state.looked.contains(&member) {
                // Whether it was finalised before the restart is known only once its last part is.
                state.volumes[id.index()].claims.push(claim);
                return;
            }
            (file, encrypted)
        };
        drop(guard);
        let Ok(Some(file)) = file else {
            return self.fall_back(id, &claim, todo);
        };
        // What another key decrypted is not this member's contents, nor can its ciphertext be rebuilt.
        let key_mark = match encrypted {
            Some(_) => self.cipher(target).and_then(|cipher| {
                let cipher = cipher.lock().expect("mapped extraction lock poisoned");
                cipher.key_mark()
            }),
            None => Some(0),
        };
        let mut bytes = vec![0; len as usize];
        let intact = key_mark.is_some_and(|key_mark| {
            read_at(&file, &mut bytes, at).is_ok() && crc32(&bytes) ^ key_mark == claim.crc
        });
        let range = at..at + len;
        {
            let mut state = self.lock();
            if !state.is_current(target) {
                // What it claims went with the output, wherever the map places it now.
                drop(state);
                return self.fall_back(id, &claim, todo);
            }
            if intact {
                let volume = &mut state.volumes[id.index()];
                volume.placed.insert(claim.range.clone(), ());
            }
            if !intact {
                state.writer_done(target);
            } else if let Some(end) = encrypted {
                state.writer_done(target);
                let decrypted = at..end;
                state.record_encrypted(
                    member,
                    range.clone(),
                    None,
                    std::slice::from_ref(&decrypted),
                    &mut todo.verify,
                );
            } else {
                state.record(member, range.clone(), Some(claim.crc), &mut todo.verify);
            }
        }
        if !intact {
            return self.fall_back(id, &claim, todo);
        }
        if encrypted.is_some() {
            let cipher = self
                .ciphers
                .lock()
                .expect("mapped extraction lock poisoned")
                .get(&target)
                .cloned();
            if let Some(cipher) = cipher {
                cipher
                    .lock()
                    .expect("mapped extraction lock poisoned")
                    .mark_decrypted(range);
            }
            // The kept ciphertext under it is copied, so its cipher holds it.
            self.fall_back(id, &claim, todo);
        }
    }

    // Parks again what the journal held under a claim, so it is copied as any parked range is.
    fn fall_back(&self, id: VolumeId, claim: &Claim, todo: &mut Todo) {
        let mut state = self.lock();
        for range in &claim.fallback {
            state.volumes[id.index()].parked.insert(range.clone());
            state.claim_placeable(id, range.clone(), todo);
        }
    }

    fn verify_all(&self, mut verify: Vec<MemberId>) {
        while let Some(member) = verify.pop() {
            let again = self.verify(member);
            verify.extend(again);
        }
    }

    // Returns the member again when it was written to meanwhile.
    fn verify(&self, member: MemberId) -> Option<MemberId> {
        let (mapped, file, crcs, generation) = {
            let mut state = self.lock();
            let mapped = state.member(member)?.clone();
            let output = state.outputs.entry(member).or_default();
            output.dirty = false;
            (
                mapped,
                output.file.clone(),
                output.crcs.clone(),
                output.generation,
            )
        };
        let passed = match (mapped.checksum, crcs, &file) {
            (_, _, _) if mapped.is_directory => Ok(true),
            // What a RAR 5 link's header records is its target's, not data of its own.
            (_, _, _) if mapped.is_link && total_len(&mapped) == 0 => Ok(true),
            (None, _, _) => Ok(true),
            // An encrypted member's CRCs are of its ciphertext.
            (Some(MemberChecksum::Crc32(expected)), Some(crcs), _)
                if mapped.encryption.is_none() =>
            {
                Ok(combined(&crcs, total_len(&mapped)) == Some(expected))
            }
            (Some(_), _, file) => self.checksum_matches(file.as_deref(), &mapped),
        };
        let mut state = self.lock();
        let output = state.outputs.entry(member).or_default();
        if output.generation != generation {
            // Given up meanwhile; the writes that fill its successor verify that.
            return None;
        }
        if output.dirty {
            return Some(member);
        }
        if output.writers > 0 {
            // A write is landing in it now; recording that write verifies it again.
            output.state = OutputState::Writing;
            return None;
        }
        match passed {
            Ok(true) if !is_declared_size(&mapped) => state.fail(
                member,
                MemberFailure::Output(Error::InvalidHeader(
                    "stored member has mismatched packed and unpacked sizes",
                )),
            ),
            Ok(true) if mapped.is_link => {
                output.file = None;
                output.state = OutputState::Linking;
            }
            Ok(true) => {
                output.file = None;
                drop(file);
                match state.finalise(self, &mapped) {
                    Ok(path) => {
                        state.outputs.entry(member).or_default().state =
                            OutputState::Done(path.clone());
                        if let Some(path) = path {
                            state
                                .events
                                .push(MappedEvent::MemberVerified { member, path });
                        }
                    }
                    Err(error) => state.fail(member, MemberFailure::Output(error)),
                }
            }
            Ok(false) => state.fail(member, MemberFailure::Checksum),
            Err(_) if mapped.checksum_mac.is_some() && self.password.is_none() => {
                state.fail(member, MemberFailure::Password);
            }
            Err(error) => state.fail(member, MemberFailure::Output(error.into())),
        }
        None
    }
}

// A clean drop keeps the queued records, so a restart fetches less again.
impl Drop for Shared {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            let _ = state.flush();
        }
    }
}

impl State {
    // Output bytes win over the journal, which may hold parked bytes copied out since.
    fn sources(
        &mut self,
        id: VolumeId,
        offset: u64,
        len: u64,
    ) -> io::Result<Vec<(Range<u64>, Source)>> {
        let mut reads = Vec::new();
        for segment in self.map.place(id, offset, len) {
            let range = segment.start..segment.start + segment.len;
            let Place::Member { member, offset: at } = segment.place else {
                reads.extend(self.journal_sources(id, range)?);
                continue;
            };
            if self
                .member(member)
                .is_some_and(|mapped| mapped.encryption.is_some())
            {
                let mut view = None;
                for (piece, held) in self.volumes[id.index()].hold.pieces(range.clone()) {
                    if held.is_some() {
                        reads.extend(self.journal_sources(id, piece)?);
                        continue;
                    }
                    let view = view.get_or_insert_with(|| {
                        Arc::new(CipherView {
                            member: self.known[self.by_id[&member]].clone(),
                            generation: self.generation(&segment),
                            given_up: None,
                        })
                    });
                    let at = at + (piece.start - range.start);
                    reads.push((piece, Source::Cipher(Arc::clone(view), at)));
                }
                continue;
            }
            let written = self
                .outputs
                .get(&member)
                .map(|output| output.written.split(at..at + segment.len))
                .unwrap_or_else(|| vec![(at..at + segment.len, false)]);
            for (part, in_output) in written {
                let volume_range = range.start + (part.start - at)..range.start + (part.end - at);
                if in_output {
                    if let Some(file) = self.output_reader(member)? {
                        reads.push((volume_range, Source::File(file, part.start)));
                        continue;
                    }
                }
                reads.extend(self.journal_sources(id, volume_range)?);
            }
        }
        Ok(reads)
    }

    fn journal_sources(
        &mut self,
        id: VolumeId,
        range: Range<u64>,
    ) -> io::Result<Vec<(Range<u64>, Source)>> {
        if self.released {
            return Err(journals_removed());
        }
        self.volumes[id.index()].sources(range)
    }

    // Refuses a journal another volume of the set already has, since a journal names one volume.
    fn journal_free(&self, journal: &Path) -> crate::Result<()> {
        if self
            .volumes
            .iter()
            .any(|volume| volume.journal.path() == journal)
        {
            return Err(Error::InvalidArgument(
                "another volume of the set has the same file name",
            ));
        }
        Ok(())
    }

    fn volume_len(&self, id: VolumeId) -> u64 {
        let volume = &self.volumes[id.index()];
        volume
            .size
            .or_else(|| self.map.len(id))
            .unwrap_or(volume.furthest)
    }

    // The generation of the output a member segment is placed in.
    fn generation(&self, segment: &Segment) -> u64 {
        match segment.place {
            Place::Member { member, .. } => self
                .outputs
                .get(&member)
                .map_or(0, |output| output.generation),
            _ => 0,
        }
    }

    fn is_current(&self, (member, generation): Target) -> bool {
        self.outputs
            .get(&member)
            .map_or(0, |output| output.generation)
            == generation
    }

    fn writer_done(&mut self, target: Target) {
        if self.is_current(target) {
            if let Some(output) = self.outputs.get_mut(&target.0) {
                output.writers -= 1;
            }
        }
    }

    // The member's output to read, wherever it is now.
    fn output_reader(&self, member: MemberId) -> io::Result<Option<Arc<File>>> {
        let Some(output) = self.outputs.get(&member) else {
            return Ok(None);
        };
        if let Some(file) = &output.file {
            return Ok(Some(Arc::clone(file)));
        }
        let is_link = self.member(member).is_some_and(|member| member.is_link);
        let path = match &output.state {
            // A link made keeps its data under its temporary name, for the volume to read back from.
            OutputState::Done(path) if !is_link => path.as_ref(),
            _ => output.path.as_ref(),
        };
        path.map(|path| File::open(path).map(Arc::new)).transpose()
    }

    fn offer(&mut self, shared: &Shared, id: VolumeId, offset: u64, bytes: &[u8], todo: &mut Todo) {
        let changed = self.map.offer(id, offset, bytes);
        self.learn(shared, changed, todo);
    }

    // Offers what the map needs from bytes already held or journaled, until it needs none of them.
    fn settle(&mut self, shared: &Shared, todo: &mut Todo) {
        loop {
            let mut offered = false;
            for (id, range) in self.map.needed() {
                let volume = &mut self.volumes[id.index()];
                let Some(held) = volume.readable_run(range.start, range.end) else {
                    continue;
                };
                let mut bytes = vec![0; (held.end - held.start) as usize];
                if volume.read(held.clone(), &mut bytes).is_err() {
                    continue;
                }
                let changed = self.map.offer(id, held.start, &bytes);
                self.learn(shared, changed, todo);
                offered = true;
            }
            if !offered {
                return;
            }
        }
    }

    // Bytes at offsets a corrected position moved are held again, read from the file they went to, so none are fetched again.
    fn give_up_misplaced(&mut self, now: &[MappedMember]) -> Vec<(VolumeId, Range<u64>)> {
        // Only RAR 1.5-4 volumes are ever placed before their headers say where.
        if self.map.family() != Some(crate::ArchiveFamily::Rar15To40) {
            return Vec::new();
        }
        let placed: HashMap<MemberId, &MappedMember> =
            now.iter().map(|member| (member.id, member)).collect();
        let misplaced: Vec<MappedMember> = self
            .known
            .iter()
            .filter(|old| {
                placed
                    .get(&old.id)
                    .is_none_or(|new| !new.parts.starts_with(&old.parts))
            })
            .cloned()
            .collect();
        let mut ranges = Vec::new();
        for old in misplaced {
            let file = self.output_reader(old.id).ok().flatten();
            let output = self.outputs.entry(old.id).or_default();
            let generation = output.generation;
            let written = output.written.clone();
            let done = matches!(output.state, OutputState::Done(_));
            if !done {
                if let Some(path) = &output.path {
                    let _ = remove_if_present(path);
                }
                *output = Output {
                    generation: generation + 1,
                    ..Output::default()
                };
            }
            let view = old.encryption.is_some().then(|| {
                let kept = old.parts.iter().flat_map(|part| {
                    let span = part.volume_offset..part.volume_offset + part.len;
                    self.volumes[part.volume.index()]
                        .journaled
                        .overlapping(&span)
                        .into_iter()
                        .map(|run| {
                            let at = |pos: u64| part.offset + (pos - part.volume_offset);
                            at(run.start)..at(run.end)
                        })
                });
                Arc::new(CipherView {
                    member: old.clone(),
                    generation,
                    given_up: Some(GivenUp {
                        file: file.clone(),
                        decrypted: written.ranges(),
                        kept: kept.collect(),
                        cipher: std::sync::OnceLock::new(),
                    }),
                })
            });
            for part in &old.parts {
                // A finished member keeps its file, which the parts still placed read from.
                if done
                    && placed
                        .get(&old.id)
                        .is_some_and(|new| new.parts.contains(part))
                {
                    continue;
                }
                let span = part.volume_offset..part.volume_offset + part.len;
                let volume = &mut self.volumes[part.volume.index()];
                if !done {
                    volume.placed.cut(&span);
                }
                for run in written.overlapping(&(part.offset..part.offset + part.len)) {
                    let at = |pos: u64| part.volume_offset + (pos - part.offset);
                    for (piece, journaled) in volume.journaled.split(at(run.start)..at(run.end)) {
                        if journaled {
                            continue;
                        }
                        let from = part.offset + (piece.start - part.volume_offset);
                        let data = match (&view, &file) {
                            (Some(view), Some(_)) => Data::Cipher(Arc::clone(view), from),
                            (None, Some(file)) => Data::Spilled(Arc::clone(file), from),
                            (_, None) => continue,
                        };
                        volume.hold.insert_data(piece.clone(), data);
                        volume.parked.insert(piece);
                    }
                }
                for run in volume.journaled.overlapping(&span) {
                    volume.parked.insert(run);
                }
                ranges.push((part.volume, span));
            }
        }
        ranges
    }

    fn learn(&mut self, shared: &Shared, changed: Vec<(VolumeId, Range<u64>)>, todo: &mut Todo) {
        let mut changed = changed;
        // A key whose password fails its check value is not given, so this ends.
        while let Some(key) = self
            .map
            .header_keys_needed()
            .iter()
            .find_map(|need| shared.header_key(need))
        {
            changed.extend(self.map.add_header_key(key));
        }
        let known = self.map.members();
        changed.extend(self.give_up_misplaced(&known));
        for (id, range) in changed {
            for parked in self.volumes[id.index()].parked.overlapping(&range) {
                self.claim_placeable(id, parked, todo);
            }
            self.place_claims(id, Some(&range), todo);
        }
        self.note_stop();
        self.known = known;
        self.by_id = self
            .known
            .iter()
            .enumerate()
            .map(|(index, member)| (member.id, index))
            .collect();
        if RESERVATION_GROWS {
            self.grow_reservations(shared);
        }
        if self.look_for_outputs(shared) {
            for index in 0..self.volumes.len() {
                self.place_claims(VolumeId::from_index(index), None, todo);
            }
        }
        self.queue_complete(todo);
    }

    fn note_stop(&mut self) {
        let stop = self.map.stop();
        if stop != self.stop {
            self.events.push(match &stop {
                Some(reason) => MappedEvent::Stopped(reason.clone()),
                None => MappedEvent::Resumed,
            });
            self.stop = stop;
        }
    }

    // Finds the outputs an earlier run left; whether any member was looked for the last time.
    fn look_for_outputs(&mut self, shared: &Shared) -> bool {
        let unseen: Vec<MemberId> = self
            .known
            .iter()
            .map(|member| member.id)
            .filter(|member| !self.looked.contains(member))
            .collect();
        let looked = self.looked.len();
        for member in unseen {
            if !self.outputs.contains_key(&member) {
                // A failure here shows again when a write opens it.
                if let Ok(Some(_)) = self.output_file(shared, member, false) {
                    if let Some(output) = self.outputs.get_mut(&member) {
                        output.writers -= 1;
                    }
                }
            }
            // Looked at again once its last part, and so its checksum, is known.
            let mapped = &self.known[self.by_id[&member]];
            if !mapped.ends {
                continue;
            }
            match self.outputs.get(&member) {
                None => {}
                Some(output) if output.writers > 0 => continue,
                Some(_) => {
                    self.looked.insert(member);
                    continue;
                }
            }
            self.looked.insert(member);
            let size = mapped.size;
            if let Some(path) = self.finalised_before(shared, mapped) {
                let output = self.outputs.entry(member).or_default();
                output.file = None;
                if let Some(temporary) = output.path.take() {
                    let _ = remove_if_present(&temporary);
                }
                output.written = RangeSet::default();
                output.written.insert(0..size);
                output.state = OutputState::Done(Some(path));
            }
        }
        self.looked.len() > looked
    }

    fn queue_complete(&mut self, todo: &mut Todo) {
        let complete: Vec<MemberId> = self
            .known
            .iter()
            .filter(|member| {
                let output = self.outputs.get(&member.id);
                is_complete(member, output)
                    && output.is_none_or(|output| output.state == OutputState::Writing)
            })
            .map(|member| member.id)
            .collect();
        for member in complete {
            self.outputs.entry(member).or_default().state = OutputState::Verifying;
            todo.verify.push(member);
        }
    }

    fn grow_reservations(&mut self, shared: &Shared) {
        for (member, output) in &mut self.outputs {
            if let Some(&index) = self.by_id.get(member) {
                if output.state == OutputState::Writing {
                    let covered = covered_len(&self.known[index], &self.volumes);
                    output.reserve_to(shared, covered);
                }
            }
        }
    }

    // Leaves the member's output under its temporary name, for a repair to write into.
    fn fail(&mut self, member: MemberId, reason: MemberFailure) {
        self.outputs.entry(member).or_default().state = OutputState::Failed;
        self.events
            .push(MappedEvent::MemberFailed { member, reason });
    }

    fn member(&self, member: MemberId) -> Option<&MappedMember> {
        self.by_id.get(&member).map(|&index| &self.known[index])
    }

    // Headers and service data are copied only from the hold, as the journal has the rest.
    fn claim_placeable(&mut self, id: VolumeId, range: Range<u64>, todo: &mut Todo) {
        for segment in self.map.place(id, range.start, range.end - range.start) {
            let part = segment.start..segment.start + segment.len;
            let volume = &mut self.volumes[id.index()];
            match segment.place {
                Place::Unknown => {}
                Place::Member { .. } => {
                    volume.parked.remove(part.clone());
                    todo.work.push_back(Work::Copy {
                        volume: id,
                        range: part,
                    });
                }
                _ => {
                    volume.parked.remove(part.clone());
                    for held in volume.hold.covered(&part) {
                        todo.work.push_back(Work::Copy {
                            volume: id,
                            range: held,
                        });
                    }
                }
            }
        }
    }

    // Queues the replayed claims of a volume, those overlapping `within` if given, that the map now places.
    fn place_claims(&mut self, id: VolumeId, within: Option<&Range<u64>>, todo: &mut Todo) {
        let volume = &mut self.volumes[id.index()];
        if volume.claims.is_empty() {
            return;
        }
        let claims = std::mem::take(&mut volume.claims);
        let mut waiting = Vec::new();
        for claim in claims {
            let wanted = within
                .is_none_or(|range| claim.range.start < range.end && range.start < claim.range.end);
            let unknown = wanted
                && self
                    .map
                    .place(id, claim.range.start, claim.range.end - claim.range.start)
                    .iter()
                    .any(|segment| segment.place == Place::Unknown);
            if !wanted || unknown {
                waiting.push(claim);
            } else {
                todo.work.push_back(Work::Claim { volume: id, claim });
            }
        }
        self.volumes[id.index()].claims = waiting;
    }

    // Named by its first volume's journal, which a rename or a restart keeps, so no two members share one.
    fn temporary_path(&self, shared: &Shared, member: &MappedMember) -> PathBuf {
        let journal = &self.volumes[member.id.volume().index()].journal;
        shared.temporary.join(format!(
            "{}-{:x}",
            journal.identity(),
            member.id.header_offset()
        ))
    }

    // `None` once it is in place, or when it is missing and not to `create`.
    fn output_file(
        &mut self,
        shared: &Shared,
        member: MemberId,
        create: bool,
    ) -> io::Result<Option<Arc<File>>> {
        if let Some(output) = self.outputs.get_mut(&member) {
            if matches!(output.state, OutputState::Done(_)) {
                return Ok(None);
            }
            if let Some(file) = &output.file {
                output.writers += 1;
                return Ok(Some(Arc::clone(file)));
            }
        }
        let Some(index) = self.by_id.get(&member) else {
            return Err(io::Error::other(
                "member data placed before its member is known",
            ));
        };
        let path = self.temporary_path(shared, &self.known[*index]);
        let covered = covered_len(&self.known[*index], &self.volumes);
        // One given up may still be there, and is never written into again.
        let replaces = self
            .outputs
            .get(&member)
            .is_some_and(|output| output.generation > 0 && output.path.is_none());
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let opened = match options.clone().create_new(create).open(&path) {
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
        let output = self.outputs.entry(member).or_default();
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
        Ok(Some(file))
    }

    fn record(
        &mut self,
        member: MemberId,
        range: Range<u64>,
        crc: Option<u32>,
        verify: &mut Vec<MemberId>,
    ) {
        let output = self.outputs.entry(member).or_default();
        output.writers = output.writers.saturating_sub(1);
        let overlaps = output.written.overlaps(&range);
        output.written.insert(range.clone());
        match (&mut output.crcs, crc) {
            (Some(crcs), Some(crc)) if !overlaps => {
                crcs.insert(range.start, (range.end - range.start, crc));
            }
            _ => output.crcs = None,
        }
        self.recorded(member, true, verify);
    }

    // `range` is of ciphertext, whose CRC32 part headers record, and `decrypted` of the contents.
    fn record_encrypted(
        &mut self,
        member: MemberId,
        range: Range<u64>,
        crc: Option<u32>,
        decrypted: &[Range<u64>],
        verify: &mut Vec<MemberId>,
    ) {
        let output = self.outputs.entry(member).or_default();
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
        self.recorded(member, !decrypted.is_empty(), verify);
    }

    // Fails a member with a bad part, and queues one to verify that what was `added` to its contents completes.
    fn recorded(&mut self, member: MemberId, added: bool, verify: &mut Vec<MemberId>) {
        let (Some(&index), Some(output)) = (self.by_id.get(&member), self.outputs.get_mut(&member))
        else {
            return;
        };
        let mapped = &self.known[index];
        let bad = failed_part(mapped, output).filter(|_| output.state == OutputState::Writing);
        if bad.is_some() {
            output.state = OutputState::Failed;
        }
        if added && output.state == OutputState::Verifying {
            output.dirty = true;
        } else if added
            && matches!(output.state, OutputState::Writing | OutputState::Failed)
            && is_complete(mapped, Some(output))
        {
            output.state = OutputState::Verifying;
            verify.push(member);
        }
        if let Some(volume) = bad {
            self.events.push(MappedEvent::MemberFailed {
                member,
                reason: MemberFailure::PartChecksum { volume },
            });
        }
    }

    // Moves a verified member's output to where extraction puts it; `None` when its name leaves nowhere to.
    fn finalise(
        &mut self,
        shared: &Shared,
        member: &MappedMember,
    ) -> crate::Result<Option<PathBuf>> {
        let temporary = self.temporary_path(shared, member);
        let Some((name, relative, destination)) = self.destination(shared, member)? else {
            remove_if_present(&temporary)?;
            return Ok(None);
        };
        let output = ExtractedOutput {
            name,
            stored: relative.clone(),
            path: destination.clone(),
            meta: member.meta.clone(),
            restore_metadata: true,
            restore_mode: true,
            restore_time: true,
        };
        if member.is_directory {
            fs::create_dir_all(&destination)?;
            self.directories.push(output);
            return Ok(Some(destination));
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        // Again, now its directories exist: one made meanwhile could be a link.
        crate::filename::checked_output_path(&shared.out_dir, &relative)
            .map_err(|error| crate::output_staging::refused_output(error, &member.meta.name))?;
        if !temporary.exists() {
            File::create(&temporary)?;
        }
        let path = publish_verified_output(
            &temporary,
            &destination,
            OverwritePolicy::Never,
            None,
            &mut self.renames,
        )?;
        restore_output_metadata(&[ExtractedOutput {
            path: path.clone(),
            ..output
        }])?;
        Ok(Some(path))
    }

    // Its name and stored path; `None` when its name leaves nowhere to put it.
    fn stored_path(&self, member: &MappedMember) -> crate::Result<Option<(Vec<u8>, PathBuf)>> {
        let family = self
            .map
            .family()
            .expect("a member is known only once a volume's family is");
        let Some((name, relative)) = crate::extract_engine::member_output_path(
            &member.meta,
            family,
            None,
            crate::filename::NameRules::host(),
        )
        .map_err(|error| crate::output_staging::refused_output(error, &member.meta.name))?
        else {
            return Ok(None);
        };
        Ok(Some((name.into_owned(), relative)))
    }

    // Where `member` is put once verified: its name, its stored path and its path on disk.
    fn destination(
        &self,
        shared: &Shared,
        member: &MappedMember,
    ) -> crate::Result<Option<(Vec<u8>, PathBuf, PathBuf)>> {
        let Some((name, relative)) = self.stored_path(member)? else {
            return Ok(None);
        };
        let destination = crate::filename::checked_output_path(&shared.out_dir, &relative)
            .map_err(|error| crate::output_staging::refused_output(error, &member.meta.name))?;
        Ok(Some((name, relative, destination)))
    }

    // A file a run before a restart already verified and put in place, which no write brings again.
    fn finalised_before(&self, shared: &Shared, member: &MappedMember) -> Option<PathBuf> {
        member.checksum?;
        if member.is_directory || member.is_link {
            return None;
        }
        let (_, _, destination) = self.destination(shared, member).ok()??;
        let file = File::open(&destination).ok()?;
        let metadata = file.metadata().ok()?;
        (metadata.is_file()
            && metadata.len() == member.size
            && shared.checksum_matches(Some(&file), member).ok()?)
        .then_some(destination)
    }

    // The journals go now unless `finish` was called, when a repair may still read them.
    fn complete_if_done(&mut self, shared: &Shared, finished: bool) -> crate::Result<()> {
        if self.complete
            || (!self.extracted_rest && (self.map.stop().is_some() || self.known.is_empty()))
        {
            return Ok(());
        }
        let all_done = self.known.iter().all(|member| self.is_done(member.id));
        if !all_done || !self.at_end(finished) {
            return Ok(());
        }
        restore_output_metadata(&self.directories)?;
        self.complete = true;
        if !self.finished {
            self.release(shared)?;
        }
        let _ = fs::remove_dir(&shared.temporary);
        Ok(())
    }

    // Whether the set is known to end, or nothing more of it is coming or needed.
    fn at_end(&self, finished: bool) -> bool {
        if self.extracted_rest {
            return true;
        }
        self.map.stop().is_none() && (self.set_ends() || (finished && !self.lacks_bytes()))
    }

    fn lacks_bytes(&self) -> bool {
        self.map.lacks_volume() || !self.missing().is_empty()
    }

    // Whether a volume has bytes that never arrived, which past a stop the map can't say.
    fn has_holes(&self) -> bool {
        (0..self.volumes.len()).map(VolumeId::from_index).any(|id| {
            let mut arrived = self.received(id);
            for held in self.volumes[id.index()].hold.ranges().ranges() {
                arrived.insert(held);
            }
            let len = self.volume_len(id);
            len == 0 || !arrived.covers(0..len)
        })
    }

    fn is(&self, member: MemberId, state: &OutputState) -> bool {
        self.outputs
            .get(&member)
            .is_some_and(|output| output.state == *state)
    }

    fn is_done(&self, member: MemberId) -> bool {
        self.outputs
            .get(&member)
            .is_some_and(|output| matches!(output.state, OutputState::Done(_)))
    }

    fn all_known(&self) -> bool {
        self.known.iter().all(|member| member.ends)
    }

    fn let_go(&mut self) {
        self.unfinished.clear();
        for volume in &mut self.volumes {
            volume.hold.clear();
        }
    }

    fn release(&mut self, shared: &Shared) -> io::Result<()> {
        self.remove_link_data()?;
        self.let_go();
        for volume in &mut self.volumes {
            volume.journal.remove()?;
        }
        self.released = true;
        let _ = fs::remove_dir(&shared.temporary);
        Ok(())
    }

    // Leaves out the header the map looks for past the end of a volume no end block ends.
    fn missing(&self) -> Vec<(VolumeId, Range<u64>)> {
        self.map
            .needed()
            .into_iter()
            .filter(|(id, range)| {
                let volume = &self.volumes[id.index()];
                range.start == 0 || range.start < volume.size.unwrap_or(volume.furthest)
            })
            .collect()
    }

    fn set_ends(&self) -> bool {
        let Some(last) = self.map.last_volume() else {
            return false;
        };
        let Some(count) = self.map.position(last) else {
            return false;
        };
        let placed = (0..self.volumes.len())
            .map(VolumeId::from_index)
            .filter(|&id| {
                self.map.len(id).is_some()
                    && self
                        .map
                        .position(id)
                        .is_some_and(|position| position <= count)
            })
            .count() as u64;
        placed.checked_sub(1) == Some(count)
    }

    fn status(&self) -> MappedStatus {
        let members: Vec<MemberStatus> = self
            .known
            .iter()
            .map(|member| {
                let output = self.outputs.get(&member.id);
                let state = match output.map(|output| &output.state) {
                    Some(OutputState::Done(path)) => MemberState::Verified(path.clone()),
                    Some(OutputState::Failed) => MemberState::Failed,
                    _ => MemberState::Writing,
                };
                MemberStatus {
                    member: member.clone(),
                    written: output.map_or(0, |output| output.written.len()),
                    temporary: output
                        .filter(|output| !matches!(output.state, OutputState::Done(_)))
                        .and_then(|output| output.path.clone()),
                    volume_position: self.map.position(member.id.volume()),
                    state,
                }
            })
            .collect();
        let stop = self.map.stop();
        let needed = self.map.needed();
        let failed = members
            .iter()
            .any(|member| member.state == MemberState::Failed);
        let lacking = || match &stop {
            Some(_) => {
                let absent = self.absent.is_some_and(|(_, absent)| absent);
                !self.extracted_rest && (absent || self.has_holes())
            }
            None => {
                self.lacks_bytes()
                    || members
                        .iter()
                        .any(|member| !matches!(member.state, MemberState::Verified(_)))
            }
        };
        let needs_repair = failed
            || matches!(stop, Some(StopReason::HeaderChecksum { .. }))
            || (self.finished && lacking());
        MappedStatus {
            members,
            family: self.map.family(),
            needed,
            stop,
            needs_repair,
            complete: self.complete,
            held: self.volumes.iter().map(|volume| volume.hold.len()).sum(),
        }
    }

    fn memory(&self) -> u64 {
        self.volumes.iter().map(|volume| volume.hold.memory()).sum()
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.released {
            return Ok(());
        }
        for volume in &mut self.volumes {
            volume.journal.flush()?;
        }
        Ok(())
    }

    // What the journal and outputs keep of a volume, members put in place included.
    fn received(&self, id: VolumeId) -> RangeSet {
        let volume = &self.volumes[id.index()];
        let mut received = volume.journaled.clone();
        for (range, ()) in volume.placed.iter() {
            received.insert(range);
        }
        for member in &self.known {
            if !self
                .outputs
                .get(&member.id)
                .is_some_and(|output| matches!(output.state, OutputState::Done(_)))
            {
                continue;
            }
            for part in member.parts.iter().filter(|part| part.volume == id) {
                received.insert(part.volume_offset..part.volume_offset + part.len);
            }
        }
        received
    }
}

impl VolumeState {
    // Returns room reserved for a record too big to queue; bytes the hold insert `from` let go of are left out.
    fn journal_or_reserve(
        &mut self,
        start: u64,
        bytes: &[u8],
        from: Option<u64>,
    ) -> io::Result<Option<journal::Slot>> {
        let range = start..start + bytes.len() as u64;
        if from.is_some_and(|serial| !self.hold.holds(&range, serial)) {
            return Ok(None);
        }
        if !Journal::queues(range.end - range.start) {
            return self.journal.reserve(range.end - range.start).map(Some);
        }
        let (order, at) = self.journal.queue_bytes(start, bytes);
        self.landed(range, order, at, from);
        self.journal.flush_full()?;
        Ok(None)
    }

    // Fresh bytes replace what is held there; ones copied `from` a hold insert replace only that.
    fn landed(&mut self, range: Range<u64>, order: u64, at: u64, from: Option<u64>) {
        match from {
            Some(serial) => self.hold.release(&range, serial),
            None => self.hold.release_all(&range),
        }
        self.kept.insert(range.clone(), order, at);
        self.journaled.insert(range);
    }

    // The run of held or journaled bytes from `start`, cut at `end`.
    fn readable_run(&self, start: u64, end: u64) -> Option<Range<u64>> {
        let held = self.hold.ranges();
        let mut pos = start;
        loop {
            let next = [self.journaled.run_from(pos, end), held.run_from(pos, end)]
                .into_iter()
                .flatten()
                .map(|run| run.end)
                .max();
            match next {
                Some(next) if next > pos => pos = next,
                _ => break,
            }
        }
        (pos > start).then_some(start..pos)
    }

    // Held bytes first, as they are newer than the journal's, then the journal's.
    fn sources(&mut self, range: Range<u64>) -> io::Result<Vec<(Range<u64>, Source)>> {
        let mut sources = Vec::new();
        for (piece, held) in self.hold.pieces(range) {
            match held {
                Some(hold::Run {
                    data: Data::Memory(bytes, from),
                    ..
                }) => {
                    sources.push((piece, Source::Memory(bytes, from)));
                }
                Some(hold::Run {
                    data: Data::Spilled(file, at),
                    ..
                }) => sources.push((piece, Source::File(file, at))),
                Some(hold::Run {
                    data: Data::Cipher(view, at),
                    ..
                }) => sources.push((piece, Source::Cipher(view, at))),
                None => {
                    let pieces = self.kept.pieces(piece);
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
                    sources.extend(pieces.into_iter().map(|(piece, at)| match (at, &file) {
                        (Some(at), Some(file)) => (piece, Source::File(Arc::clone(file), at)),
                        _ => (piece, Source::Zeros),
                    }));
                }
            }
        }
        Ok(sources)
    }

    fn read(&mut self, range: Range<u64>, buffer: &mut [u8]) -> io::Result<()> {
        let sources = self.sources(range.clone())?;
        read_sources(&sources, range.start, buffer)
    }
}

// Fills `buffer`, which starts at volume offset `start`, from held and journal `sources`.
fn read_sources(sources: &[(Range<u64>, Source)], start: u64, buffer: &mut [u8]) -> io::Result<()> {
    for (piece, source) in sources {
        let out = &mut buffer[(piece.start - start) as usize..(piece.end - start) as usize];
        match source {
            Source::File(file, at) => read_at(file, out, *at)?,
            Source::Memory(held, from) => out.copy_from_slice(&held[*from..*from + out.len()]),
            Source::Zeros => out.fill(0),
            Source::Cipher(..) => {
                return Err(io::Error::other(
                    "an encrypted member's data is read as what the journals keep",
                ))
            }
        }
    }
    Ok(())
}

fn journals_removed() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "the set is complete and its journals are removed",
    )
}

fn needs_offer(segment: &Segment) -> bool {
    matches!(segment.place, Place::Header | Place::Unknown)
}

fn slice_of<'d>(data: &'d [u8], offset: u64, segment: &Segment) -> &'d [u8] {
    let start = (segment.start - offset) as usize;
    &data[start..start + segment.len as usize]
}

// The place in the set of the first volume missing from `order`.
fn absent_volume(order: &[(u64, VolumeId, crate::Archive)]) -> Option<u64> {
    let mut next = 0;
    for (position, ..) in order {
        if *position > next {
            return Some(next);
        }
        next = position + 1;
    }
    let (.., last) = order.last()?;
    // Volumes before RAR 2.9 don't say another follows, but a member that goes on does.
    let goes_on = last.has_next_volume() == Some(true)
        || last
            .members()
            .last()
            .is_some_and(|member| member.meta.is_split_after);
    goes_on.then_some(next)
}

fn total_len(member: &MappedMember) -> u64 {
    member.parts.iter().map(|part| part.len).sum()
}

// Whether its data is the size it declares, as extraction requires; making a link checks that link's own.
fn is_declared_size(member: &MappedMember) -> bool {
    member.is_directory
        || member.is_link
        || match member.encryption {
            Some(_) => total_len(member) >= member.size,
            None => total_len(member) == member.size,
        }
}

// Its output's length: ciphertext is padded to a whole block past it.
fn contents_len(member: &MappedMember) -> u64 {
    if member.encryption.is_some() {
        member.size
    } else {
        total_len(member)
    }
}

// The bytes of it its volumes have room for, since a poster can forge its own size and its parts'.
fn covered_len(member: &MappedMember, volumes: &[VolumeState]) -> u64 {
    let covered = member.parts.iter().fold(0, |covered: u64, part| {
        let volume = &volumes[part.volume.index()];
        let end = volume.size.unwrap_or(volume.furthest);
        covered.saturating_add(part.len.min(end.saturating_sub(part.volume_offset)))
    });
    covered.min(member.size)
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

// The volume of the first fully written part whose CRC32 fails, checking each part once.
fn failed_part(member: &MappedMember, output: &mut Output) -> Option<VolumeId> {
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
            return Some(part.volume);
        }
    }
    None
}

// The CRC32 of `len` bytes from the CRC32s of runs that tile them exactly.
fn combined(crcs: &BTreeMap<u64, (u64, u32)>, len: u64) -> Option<u32> {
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

struct Password(Vec<u8>);

impl Password {
    fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        #[cfg(feature = "encryption")]
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

// The volume runs holding packed data `at..at + len` of a member with `parts`, each with where it starts in that range.
fn member_pieces(
    parts: &[crate::volume_map::MemberPart],
    at: u64,
    len: u64,
) -> io::Result<Vec<(VolumeId, u64, Range<usize>)>> {
    let end = at + len;
    let mut pieces = Vec::new();
    let mut covered = 0;
    for part in parts {
        let from = at.max(part.offset);
        let to = end.min(part.offset + part.len);
        if from < to {
            pieces.push((
                part.volume,
                part.volume_offset + (from - part.offset),
                (from - at) as usize..(to - at) as usize,
            ));
            covered += to - from;
        }
    }
    if covered != len {
        return Err(io::Error::other(
            "member data is placed before its parts are known",
        ));
    }
    Ok(pieces)
}

// A member's output and, when it is encrypted, its ciphertext in the journals, by the volume runs its parts take.
struct MemberIo<'s> {
    shared: &'s Shared,
    target: Target,
    parts: Vec<crate::volume_map::MemberPart>,
    output: Option<Arc<File>>,
    // Goes into the CRC32 of each placed record; 0 for a member that isn't encrypted.
    key_mark: u32,
}

impl CipherIo for MemberIo<'_> {
    fn keep(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        for (volume, offset, within) in member_pieces(&self.parts, at, bytes.len() as u64)? {
            self.shared
                .journal_bytes(volume, offset, &bytes[within], None)?;
        }
        Ok(())
    }

    fn read_kept(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        for (volume, offset, within) in member_pieces(&self.parts, at, buffer.len() as u64)? {
            if self.shared.lock().released {
                return Err(journals_removed());
            }
            let range = offset..offset + within.len() as u64;
            self.shared
                .read_journal(volume, range, &mut buffer[within])?;
        }
        Ok(())
    }

    fn read_plain(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let file = match &self.output {
            Some(file) => Some(Arc::clone(file)),
            None => self.shared.lock().output_reader(self.target.0)?,
        };
        match file {
            Some(file) => read_at(&file, buffer, at),
            None => {
                buffer.fill(0);
                Ok(())
            }
        }
    }

    fn write_plain(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        match &self.output {
            Some(file) => {
                write_all_at(file, bytes, at)?;
                self.shared.claim(self, file, at, bytes, crc32(bytes))
            }
            None => Ok(()),
        }
    }
}

struct VolumeReader {
    shared: Arc<Shared>,
    id: VolumeId,
    pos: u64,
    len: u64,
}

impl io::Read for VolumeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let take = (self.len.saturating_sub(self.pos)).min(buffer.len() as u64) as usize;
        self.shared
            .read_volume(self.id, self.pos, &mut buffer[..take])?;
        self.pos += take as u64;
        Ok(take)
    }
}

impl io::Seek for VolumeReader {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        let pos = match to {
            io::SeekFrom::Start(pos) => Some(pos),
            io::SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            io::SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        };
        self.pos = pos.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

#[path = "mapped_cipher.rs"]
mod cipher;

#[path = "mapped_files.rs"]
mod files;

#[path = "mapped_hold.rs"]
mod hold;

#[path = "mapped_journal.rs"]
mod journal;

#[path = "mapped_links.rs"]
mod links;

#[path = "mapped_ranges.rs"]
mod ranges;

#[cfg(all(test, feature = "write"))]
#[path = "mapped_extraction_tests.rs"]
mod tests;
