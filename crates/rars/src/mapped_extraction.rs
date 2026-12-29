use crate::crc32::{crc32, crc32_combine};
use crate::extract_engine::{restore_output_metadata, ExtractedOutput};
use crate::output_staging::{
    publish_verified_output, with_create_mode, OverwritePolicy, RenameCounters,
};
use crate::volume_map::{
    LeftOutReason, MappedMember, MemberChecksum, MemberId, MemberPart, Place, Segment, StopReason,
    VolumeId, VolumeMap,
};
use crate::Error;
use encrypted::CipherView;
use files::{
    create_at, make_dir, make_private, once_gone, read_at, remove_dir_if_present,
    remove_if_present, remove_unused_dir, reserve_space, write_all_at, PRIVATE, RESERVATION_GROWS,
};
use ledger::{Age, Claim, Landing, Ledger, Record, Run, Slot};
use ranges::RangeSet;
use rebuilt::Group;
use rest::Rest;
use set_state::{completes, is_for_extract_rest, is_over};
use set_walk::{Missing, SetHeaders, SetWalk, VolumeReader, STARVED};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

pub use rest::RestStatus;
pub use set_state::SetState;

// Under the output directory, so a verified output is renamed into place without crossing a filesystem.
const TEMPORARY_DIR: &str = ".rars-mapped";
const COPY_CHUNK: u64 = 1 << 20;
const JOURNAL_SUFFIX: &str = ".rars-journal";
const SPILL_SUFFIX: &str = ".rars-spill";
// Only members that are streamed can be let go of, and a test's are small.
#[cfg(not(test))]
const STREAMED_ABOVE: Option<u64> = None;
#[cfg(test)]
const STREAMED_ABOVE: Option<u64> = Some(0);
const EXTRACTED_SUFFIX: &str = ".rars-extracted";
const STAGED_SUFFIX: &str = "-rest";
const LINKS_SUFFIX: &str = "-links";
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
    /// Its output keeps its temporary name for a repair to write into, and is verified again by the next call for events or status, or to finish.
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
    pub state: SetState,
    pub members: Vec<MemberStatus>,
    pub family: Option<crate::ArchiveFamily>,
    /// The volume ranges the map waits on before it can place more, or an
    /// [`extract_rest`](MappedExtraction::extract_rest) before it can go on.
    pub needed: Vec<(VolumeId, Range<u64>)>,
    pub stop: Option<StopReason>,
    /// The volumes that are no part of the set, which nothing else here counts. Until the set is
    /// complete, more headers can change which they are. Their bytes can be read until [`MappedExtraction::close`].
    pub left_out: Vec<(VolumeId, LeftOutReason)>,
    /// Bytes in memory or spilled that wait for the headers that place them, or for an
    /// [`extract_rest`](MappedExtraction::extract_rest) to read them. A downloader throttles the
    /// set as this nears its budget, but goes on fetching what is `needed`, or neither moves
    /// again. That can't name a volume not added yet, so it adds them all first, and those of a
    /// RAR 1.3 to 2.x set with their size, as without it they are only read once finished.
    pub held: u64,
    /// Bytes in memory, which [`set_hold_budget`](MappedExtraction::set_hold_budget) limits.
    pub memory: u64,
    /// `None` until [`extract_rest`](MappedExtraction::extract_rest) is called, and once it fails, as it then starts over.
    pub rest: Option<RestStatus>,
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

// Member data on its way to its output: what `landing` brings of `range` in `volume`.
struct Arriving<'a> {
    target: Target,
    at: u64,
    bytes: &'a [u8],
    kept: Kept,
    volume: VolumeId,
    range: Range<u64>,
    landing: &'a Landing,
}

// Whether an encrypted member's ciphertext is in the journals already.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kept {
    No,
    Yes,
}

struct Shared {
    out_dir: PathBuf,
    admin: PathBuf,
    temporary: PathBuf,
    // Held bytes past this many in memory are spilled.
    budget: crate::atomic64::AtomicU64,
    restore_times: std::sync::atomic::AtomicBool,
    restore_modes: std::sync::atomic::AtomicBool,
    keep_journals: std::sync::atomic::AtomicBool,
    rebuild_packed: std::sync::atomic::AtomicBool,
    rebuilt: rebuilt::Cache,
    password: Option<Password>,
    #[cfg(feature = "encryption")]
    keys: crate::key_cache::KeyCache,
    // Taken before `state`, never while holding it.
    #[cfg(feature = "encryption")]
    ciphers: Mutex<encrypted::Ciphers>,
    // Held by `extract_rest`. Taken before `linking` and `state`.
    extracting: Mutex<()>,
    // Held while links are made. Taken before `state`.
    linking: Mutex<()>,
    state: Mutex<State>,
    // Told, with `state`, of every write that landed and of the extraction being sealed.
    arrived: Condvar,
    // A read gave up on bytes that will not arrive, since `extract_rest` began.
    starved: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    refuse_space_calls: std::sync::atomic::AtomicBool,
    // Between a copy taking its bytes and writing them.
    #[cfg(test)]
    during_copy: Interruption,
    // Before the next piece of queued work is done.
    #[cfg(test)]
    before_work: Interruption,
    // Between a write putting its bytes where they go and noting that it did.
    #[cfg(test)]
    during_write: Interruption,
    // Between a read finding where its bytes are and reading them.
    #[cfg(test)]
    during_read: Interruption,
    // Between reading back a file found in a member's place and acting on what it held.
    #[cfg(test)]
    during_look: Interruption,
    // Between making something in a directory sets share and looking for it there.
    #[cfg(test)]
    during_create: Interruption,
    // Between a set being extracted and its journals letting go.
    #[cfg(test)]
    before_let_go: Interruption,
    // Between making a volume's packed data again and its journal letting go of it.
    #[cfg(test)]
    during_let_go: Interruption,
    // Between making held data again and letting go of it.
    #[cfg(test)]
    during_let_go_held: Interruption,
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
    looked: HashSet<MemberId>,
    events: Vec<MappedEvent>,
    // Work that failed, done again before the next write lands so older bytes never replace its.
    unfinished: VecDeque<Work>,
    stop: Option<StopReason>,
    finished: bool,
    closed: bool,
    phase: Phase,
    // The volumes `extract_rest` took for the set's once it has extracted past a stop, which no longer keeps the set open.
    extracted_rest: Option<HashSet<VolumeId>>,
    // Reads the headers past a permanent stop, where `map` takes in no more, once they are asked about.
    past_stop: Option<SetHeaders>,
    // What the `extract_rest` under way has done, or the one that extracted the set.
    rest: Option<Rest>,
    renames: RenameCounters,
    directories: Vec<ExtractedOutput>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Open,
    // Every member is in place. The journals stay until `close`, as `finish` was called and a repair may still read them, or they are to be kept.
    Complete,
    // Every member is in place and the set's journals are deleted. Those of a volume left out stay until `close`.
    Released,
    // Closed with `remove` before it was complete, so its temporary outputs are deleted with the journals, and nothing may be made in their place.
    Removed,
}

impl Phase {
    fn is_complete(self) -> bool {
        matches!(self, Self::Complete | Self::Released)
    }

    fn has_journals(self) -> bool {
        matches!(self, Self::Open | Self::Complete)
    }
}

struct VolumeState {
    path: PathBuf,
    ledger: Ledger,
    size: Option<u64>,
    furthest: u64,
    // `volume` failed to take it in, so asking for it again is no second volume of its name.
    untaken: bool,
    // Why the rest was extracted without it, as far as its headers have said.
    left_out: Option<LeftOutReason>,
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
    // The parts that failed their CRC32, and whether each was written to since.
    bad_parts: Vec<(MemberPart, bool)>,
    state: OutputState,
    // Written to while it was being verified.
    dirty: bool,
    // Whole, and failed to verify. A repair takes many writes, so none of them verifies it again.
    refused: Option<Failure>,
    // Written to since it was refused.
    recheck: bool,
    // Writes holding its file between opening it and recording what they wrote.
    writers: usize,
    // Reserved up to here, or left by an earlier run; `u64::MAX` stops retrying a failure.
    reserved: u64,
    // How many before it were given up as misplaced, or looked for in place, so a write that began into one of those holds its bytes again.
    generation: u64,
}

impl Output {
    // Whether it failed by its parts alone, not having been verified whole.
    fn is_waiting_for_parts(&self) -> bool {
        self.state == OutputState::Failed(Failure::Damaged)
            && self.refused.is_none()
            && !self.bad_parts.is_empty()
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
enum Failure {
    Damaged,
    // The password is missing, or is not its own.
    Locked,
    // It has its contents, but no place to go.
    Unplaced,
}

#[derive(Default, Clone, PartialEq, Eq)]
enum OutputState {
    #[default]
    Writing,
    // A file is where it goes, which is being read to tell whether an earlier run put it there. Its data is held until then.
    Looking,
    Verifying,
    Failed(Failure),
    // A link that has all it needs, made once every other member is in place.
    Linking,
    Done(Option<PathBuf>),
}

type Sources = Vec<(Range<u64>, Source)>;

// Where a run of volume bytes is read back from: an output, journal or spill at an offset, held bytes, an encrypted member's ciphertext, or nowhere yet.
enum Source {
    File(Arc<File>, u64),
    Memory(Arc<[u8]>, usize),
    Cipher(Arc<CipherView>, u64),
    // With the journal its records are in.
    Rebuilt(Arc<File>, Arc<Group>),
    Zeros,
}

struct Unmapped {
    // The set's first volumes, up to where nothing after them was mapped.
    first: Vec<(VolumeId, crate::Archive)>,
    // The runs of members the map did not place: those it does not know, and those it
    // knows only part of. The last goes on to the end of the set.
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
    Copy {
        volume: VolumeId,
        range: Range<u64>,
    },
    // Checks a replayed claim against its output.
    Claim {
        volume: VolumeId,
        claim: Claim,
    },
    // Reads the file at `path`, found where `output` goes.
    Look {
        output: Target,
        file: File,
        path: PathBuf,
    },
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
        make_dir(&temporary)?;
        make_private(&temporary);
        if let Some(admin) = admin {
            fs::create_dir_all(admin)?;
        }
        let admin = admin.unwrap_or(&temporary);
        Ok(Self {
            shared: Arc::new(Shared {
                out_dir,
                admin: admin.to_path_buf(),
                temporary,
                budget: crate::atomic64::AtomicU64::new(DEFAULT_HOLD_BUDGET),
                restore_times: true.into(),
                restore_modes: true.into(),
                keep_journals: false.into(),
                rebuild_packed: false.into(),
                rebuilt: rebuilt::Cache::default(),
                password: password.map(Password::new),
                #[cfg(feature = "encryption")]
                keys: crate::key_cache::KeyCache::default(),
                #[cfg(feature = "encryption")]
                ciphers: Mutex::default(),
                extracting: Mutex::default(),
                linking: Mutex::default(),
                state: Mutex::new(State::default()),
                arrived: Condvar::new(),
                starved: Default::default(),
                #[cfg(test)]
                refuse_space_calls: Default::default(),
                #[cfg(test)]
                during_copy: Mutex::default(),
                #[cfg(test)]
                before_work: Mutex::default(),
                #[cfg(test)]
                during_write: Mutex::default(),
                #[cfg(test)]
                during_read: Mutex::default(),
                #[cfg(test)]
                during_look: Mutex::default(),
                #[cfg(test)]
                during_create: Mutex::default(),
                #[cfg(test)]
                before_let_go: Mutex::default(),
                #[cfg(test)]
                during_let_go: Mutex::default(),
                #[cfg(test)]
                during_let_go_held: Mutex::default(),
            }),
        })
    }

    /// A volume named by `path`, whose file name names its journal; nothing is written at
    /// `path`. A journal left by an earlier run is replayed, which is how a restart carries on.
    /// With `size`, outputs have disk space reserved for what the volume holds of them.
    ///
    /// With `present`, the ranges of a plain file already written at `path` are taken in
    /// as received, and the file is then removed: this adopts a file written before its set was known.
    /// A file that ends before they do is refused and kept.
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
        // Looked at first, so a file that can't be taken in leaves the set as it was.
        let adopting = match present {
            Some(present) => {
                let file = File::open(&path)?;
                let len = file.metadata()?.len();
                if present.iter().any(|range| range.end > len) {
                    return Err(Error::InvalidArgument(
                        "the file ends before what is present of it does",
                    ));
                }
                Some((file, present))
            }
            None => None,
        };
        // What a decode waits for may be in the journal.
        let _landed = Landed(&self.shared);
        let untaken = self.shared.lock().take_untaken(&journal_path);
        let taken = match untaken {
            Some(id) => {
                let volume = self.handle(id);
                let known = self.shared.lock().volumes[id.index()].size;
                match (known, size) {
                    (None, Some(size)) => volume.set_size(size).map(|()| volume),
                    _ => Ok(volume),
                }
            }
            None => {
                let (id, records) = self.add_volume(&path, &journal_path, hint, size)?;
                self.shared.replay(id, records).map(|()| self.handle(id))
            }
        };
        let volume = taken.and_then(|volume| {
            if let Some((file, present)) = adopting {
                adopt(&volume, file, &path, present)?;
            }
            Ok(volume)
        });
        if volume.is_err() {
            self.shared.lock().leave_untaken(&journal_path);
        }
        Shared::complete_if_finished(&self.shared);
        volume
    }

    /// The volume an event or status names, which another thread may still be adding.
    pub fn handle(&self, id: VolumeId) -> MappedVolume {
        MappedVolume {
            shared: Arc::clone(&self.shared),
            id,
        }
    }

    // Returns the records an earlier run left in its journal, to be replayed.
    fn add_volume(
        &self,
        path: &Path,
        journal_path: &Path,
        hint: Option<String>,
        size: Option<u64>,
    ) -> crate::Result<(VolumeId, Vec<Record>)> {
        {
            let state = self.shared.lock();
            if state.is_removed() {
                return Err(removed().into());
            }
            state.journal_free(journal_path)?;
        }
        let spill = self.shared.admin_path(path, SPILL_SUFFIX)?;
        let (mut ledger, records) = self
            .shared
            .create_at(journal_path, || Ledger::open(journal_path, spill.clone()))?;
        let mut state = self.shared.lock();
        if state.is_removed() {
            ledger.remove()?;
            remove_unused_dir(&self.shared.temporary);
            return Err(removed().into());
        }
        let id = state.map.add_volume(hint.as_deref());
        if let Some(size) = size {
            state.map.set_size(id, size);
        }
        state.volumes.push(VolumeState {
            path: path.to_path_buf(),
            ledger,
            size,
            furthest: 0,
            untaken: false,
            left_out: None,
        });
        Ok((id, records))
    }

    /// Holds at most `bytes` of parked bytes in memory, spilling the rest to the journals once the set
    /// has stopped for [`extract_rest`](Self::extract_rest), and before that to a scratch
    /// file beside the journals; 256 MiB unless set. Lowering it spills nothing until more is
    /// written.
    pub fn set_hold_budget(&self, bytes: u64) {
        self.shared
            .budget
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Keeps the journals of a complete set until [`close`](Self::close) with `remove`, so its
    /// volumes still read back whole, after a restart too. Set it before adding a volume. A
    /// compressed set's journals are as large as its volumes, unless
    /// [let go of](Self::set_rebuild_packed).
    pub fn set_keep_journals(&self, keep_journals: bool) {
        self.shared
            .keep_journals
            .store(keep_journals, std::sync::atomic::Ordering::Relaxed);
    }

    /// Has a journal let go of packed data that [`extract_rest`](Self::extract_rest) extracted,
    /// where the extracted file and a small record give it again. For data that barely
    /// compresses, as video, the journals [kept](Self::set_keep_journals) are then small too.
    /// Its volumes read back only while the file stays as it is, where it is. Only larger RAR 5
    /// members have it, and it takes several times the CPU time their decoding does.
    ///
    /// It lets go of each volume as the decode is past it, so the journals shrink as the file
    /// grows, and of what is still in memory about 1 MiB at a time, which is then never written.
    /// So a small [hold budget](Self::set_hold_budget) saves most of the writes, if the decode
    /// keeps up with what arrives.
    ///
    /// Turned off while that goes on, as when a repair will need the volumes, it stops there. A
    /// decode that fails leaves what it had of a file with the temporary outputs, for the
    /// volumes to read back from, and the next one first puts all it let go of back.
    pub fn set_rebuild_packed(&self, rebuild_packed: bool) {
        self.shared
            .rebuild_packed
            .store(rebuild_packed, std::sync::atomic::Ordering::Relaxed);
    }

    /// As [`ExtractDirOptions::restore_times`](crate::ExtractDirOptions::restore_times), for
    /// members put in place from now on.
    pub fn set_restore_times(&self, restore_times: bool) {
        self.shared
            .restore_times
            .store(restore_times, std::sync::atomic::Ordering::Relaxed);
    }

    /// As [`ExtractDirOptions::restore_modes`](crate::ExtractDirOptions::restore_modes). Set it
    /// before adding a volume, and the same after a restart, as an output is created with the
    /// mode it is to have.
    pub fn set_restore_modes(&self, restore_modes: bool) {
        self.shared
            .restore_modes
            .store(restore_modes, std::sync::atomic::Ordering::Relaxed);
    }

    /// Takes the events writes have queued since the last call.
    pub fn events(&self) -> Vec<MappedEvent> {
        let _ = self.shared.lock().flush();
        Shared::recheck(&self.shared);
        std::mem::take(&mut self.shared.lock().events)
    }

    pub fn status(&self) -> MappedStatus {
        let _ = self.shared.lock().flush();
        Shared::recheck(&self.shared);
        self.shared.status()
    }

    /// Says nothing more is coming, since a missing piece never arrives and older sets never mark their last volume.
    pub fn finish(&self) -> crate::Result<MappedStatus> {
        let mut state = self.shared.lock();
        state.flush()?;
        state.finished = true;
        drop(state);
        self.shared.arrived.notify_all();
        self.shared
            .retry()
            .map_err(|error| Error::from(error.error))?;
        Shared::recheck(&self.shared);
        Shared::complete(&self.shared)?;
        Ok(self.shared.status())
    }

    /// Extracts what a permanent stop left unmapped, never reading what was mapped.
    ///
    /// May be called as soon as the set stops: it waits for the bytes it needs, so it is for a
    /// thread that writes no volume. It returns once the set's last volume is extracted. RAR 1.3
    /// to 2.x volumes don't say which is last, so a set of those also waits for
    /// [`finish`](Self::finish), as does a lone archive while other volumes given have yet to show
    /// where they belong. [`status`](Self::status) says how far it has got and what it waits for.
    ///
    /// Bytes still missing once `finish` is called are an [`Error::InvalidArgument`], and a volume
    /// none of which came is an [`Error::MissingVolume`]. After an error no file or link it
    /// extracted is left, though directories are, and it may be called again once what was
    /// missing or damaged is written. [`close`](Self::close) ends it for good.
    ///
    /// Where a file or link goes may hold it already, from before a restart. One that is the same is
    /// kept, and any other is an error.
    pub fn extract_rest(&self) -> crate::Result<crate::ExtractedDir> {
        let _extracting = self
            .shared
            .extracting
            .lock()
            .expect("mapped extraction lock poisoned");
        let shared = &self.shared;
        {
            let mut state = shared.lock();
            if state.extracted_rest.is_some() {
                return Err(Error::InvalidArgument("the rest is already extracted"));
            }
            state.flush()?;
        }
        shared.retry().map_err(|error| Error::from(error.error))?;
        Shared::recheck(shared);
        let extracted = loop {
            shared
                .starved
                .store(false, std::sync::atomic::Ordering::Relaxed);
            shared.lock().rest = Some(Rest::default());
            let mut walk = SetWalk::new(shared);
            let extracted = self.extract_and_let_go(&mut walk);
            if extracted.is_err() {
                shared.lock().rest = None;
            }
            // A volume's name or given size may have been wrong, which its end says.
            if extracted.is_ok() || !walk.was_misled() {
                break extracted;
            }
        };
        if extracted.is_err() && shared.starved.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::InvalidArgument(STARVED));
        }
        let extracted = extracted?;
        // It is extracted whether or not a journal can be removed now, which closing tries again.
        let _ = shared.remove_decoded_links();
        let _ = Shared::complete(shared);
        Ok(extracted)
    }

    fn extract_and_let_go(&self, walk: &mut SetWalk) -> crate::Result<crate::ExtractedDir> {
        if !self.shared.rebuilds_packed() {
            return self.extract_unmapped(walk, None);
        }
        let log = Arc::new(crate::rar50::BlockLog::default());
        let cap = crate::parallel::ThreadCap::current();
        std::thread::scope(|scope| {
            let mut ending = log.ending();
            scope.spawn(|| {
                let _cap = crate::parallel::ThreadCap::set(cap);
                self.shared.let_go_as_decoded(&log);
            });
            let extracted = self.extract_unmapped(walk, Some(&log));
            ending.succeeded = extracted.is_ok();
            extracted
        })
    }

    fn extract_unmapped(
        &self,
        walk: &mut SetWalk,
        log: Option<&Arc<crate::rar50::BlockLog>>,
    ) -> crate::Result<crate::ExtractedDir> {
        let shared = &self.shared;
        let rest = Shared::unmapped(shared, walk)?;
        Shared::link_if(shared, State::links_ready, |_| Ok(rest.first.clone()))?;
        let (made, listed, staged) = {
            let state = shared.lock();
            let (listed, staged) = state.rest_paths(shared, rest.first[0].0);
            (state.made(), listed, staged)
        };
        // What a run cut off by a crash left, which volumes may still be read back from.
        shared.take_back_let_go()?;
        shared.remove_decoded_links()?;
        shared.remove_listed(&listed)?;
        remove_dir_if_present(&staged)?;
        shared.create_at(&staged, || fs::create_dir(&staged))?;
        let mut list = with_create_mode(PRIVATE)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&listed)?;
        let mut last = Vec::new();
        shared.with_rest(Rest::start);
        let placed_by = Arc::clone(shared);
        let directories = Arc::new(Mutex::new(Vec::new()));
        let made_directories = Arc::clone(&directories);
        let asked = Arc::clone(shared);
        let kept_by = Arc::clone(shared);
        let opened_by = log.cloned();
        let placed_in = log.cloned();
        let found_in = log.cloned();
        let volumes: Vec<_> = rest.first.into_iter().map(|(_, archive)| archive).collect();
        let mut options = shared.extract_options();
        if log.is_some() {
            options.read.block_log = log;
            options.read.rar50_buffered_decode_limit = STREAMED_ABOVE;
        }
        let extracted = crate::extract_dir::RestOfSet {
            volumes: &volumes,
            arriving: &mut *walk,
            runs: &rest.runs,
            made,
            link_target: Some(Box::new(move |name| asked.made_with(name))),
            stage_in: Some(staged.clone()),
            opening: opened_by.map(|log| -> Box<crate::extract_engine::OpeningReport> {
                Box::new(move |name, path, staged| log.opened(name, path, staged))
            }),
            placing: Some(Box::new(move |output, at| {
                let placed = at == output.path;
                if placed {
                    placed_by.with_rest(|rest| rest.extracted += 1);
                    if let Some(log) = &placed_in {
                        log.placed(&output.name);
                    }
                }
                if output.meta.is_directory {
                    if placed {
                        let mut made = made_directories.lock().expect("directories poisoned");
                        made.push(output.clone());
                    }
                    return Ok(());
                }
                let mut entry = files::mark(at)?.into_bytes();
                entry.push(b' ');
                entry.extend_from_slice(crate::filename::native_bytes(output.stored.as_os_str())?);
                entry.push(0);
                // Putting it in place gives it another mark only where it has to be copied there.
                if entry != last {
                    io::Write::write_all(&mut list, &entry)?;
                    last = entry;
                }
                Ok(())
            })),
            already_there: Some(Box::new(move |output, staged| {
                let is_there = kept_by.is_from_before(output, staged);
                if is_there {
                    kept_by.with_rest(|rest| rest.extracted += 1);
                    if let Some(log) = &found_in {
                        log.placed(&output.name);
                    }
                }
                is_there
            })),
        }
        .extract_to_dir(&shared.out_dir, &options);
        let _ = remove_dir_if_present(&staged);
        let extracted = match extracted {
            Ok(extracted) => extracted,
            Err(error) => {
                shared.remove_listed(&listed)?;
                return Err(error);
            }
        };
        shared.with_rest(Rest::pass_all);
        let mut state = shared.lock();
        // Restored again on completion, as a mapped member may yet be put in one.
        state
            .directories
            .append(&mut directories.lock().expect("directories poisoned"));
        for member in rest.partial {
            let extracted = state.member(member).and_then(|mapped| {
                let (.., path) = state.destination(shared, mapped).ok()??;
                Some(path)
            });
            // Done, so a late write into its range no longer opens an output.
            state.done(member, None);
            let output = state.outputs.entry(member).or_default();
            output.file = None;
            output.extracted = extracted;
            if let Some(path) = output.path.take() {
                remove_if_present(&path)?;
            }
        }
        let given = walk.given.iter().map(|&(id, _)| id).collect();
        let changed = state.map.keep_only(&given);
        state.extracted_rest = Some(given);
        let mut todo = Todo::default();
        state.learn(shared, changed, &mut todo);
        drop(state);
        // What fails is tried again by the next write or `finish`.
        let _ = shared.work_off(todo);
        Ok(extracted)
    }

    /// Keeps the bytes held in memory in the journals, for a restart, and lets go of a complete
    /// set's journals unless [told to keep them](Self::set_keep_journals). With `remove`, deletes
    /// temporary outputs and journals, for a
    /// download that is deleted; an unfinished set then refuses any later write or volume,
    /// and keeps nothing of one under way. What an earlier run left of a volume not added since
    /// stays. An [`extract_rest`](Self::extract_rest) under way ends first, with an error.
    pub fn close(&self, remove: bool) -> crate::Result<()> {
        // While reads still work, as they end once it is closed.
        if !remove {
            Shared::recheck(&self.shared);
        }
        {
            let mut state = self.shared.lock();
            state.read_strays(&self.shared);
            state.closed = true;
        }
        self.shared.arrived.notify_all();
        let _extracting = self
            .shared
            .extracting
            .lock()
            .expect("mapped extraction lock poisoned");
        // A link being made would otherwise go in place after this returns.
        let _linking = remove.then(|| {
            let linking = self.shared.linking.lock();
            linking.expect("mapped extraction lock poisoned")
        });
        // What a write under way brings is kept as well.
        let volumes: Vec<_> = match remove {
            true => Vec::new(),
            false => {
                let state = self.shared.lock();
                let volumes = state.volumes.iter();
                volumes.map(|volume| volume.ledger.landing()).collect()
            }
        };
        let _landings: Vec<_> = volumes
            .iter()
            .map(|landing| landing.write().expect("mapped extraction lock poisoned"))
            .collect();
        let mut state = self.shared.lock();
        let keep = !remove && self.shared.keeps_journals();
        if (state.phase == Phase::Complete && !keep) || (state.phase == Phase::Released && !remove)
        {
            return Ok(state.release(&self.shared)?);
        }
        if !remove {
            state.keep_held();
        }
        state.let_go();
        if !remove {
            return Ok(state.flush()?);
        }
        if !state.phase.is_complete() {
            state.phase = Phase::Removed;
        }
        state.remove_rest(&self.shared)?;
        for output in state.outputs.values_mut() {
            output.file = None;
        }
        state.remove_temporaries(&self.shared, |_| true)?;
        for volume in &mut state.volumes {
            volume.ledger.remove()?;
        }
        remove_unused_dir(&self.shared.temporary);
        Ok(())
    }
}

fn adopt(
    volume: &MappedVolume,
    file: File,
    path: &Path,
    present: &[Range<u64>],
) -> crate::Result<()> {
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

    /// Sets the volume's size, once. A RAR 5 volume whose size is known is decoded as its data
    /// comes, without waiting for its last headers.
    pub fn set_size(&self, size: u64) -> crate::Result<()> {
        let _landed = Landed(&self.shared);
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
        let worked = self.shared.work_off(todo);
        Shared::complete_if_finished(&self.shared);
        worked.map_err(|error| Error::from(error.error))
    }

    /// Renames the volume and its journal; the volume map knows it by handle, not path.
    pub fn rename(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        let path = path.as_ref().to_path_buf();
        let journal = self.shared.journal_path(&path)?;
        let mut state = self.shared.lock();
        if state.volumes[self.id.index()].ledger.journal_path() != journal {
            state.journal_free(&journal)?;
        }
        let released = state.is_released(self.id);
        let volume = &mut state.volumes[self.id.index()];
        let spill = self.shared.admin_path(&path, SPILL_SUFFIX)?;
        volume.ledger.rename(journal, spill, !released)?;
        volume.path = path;
        Ok(())
    }

    /// Closes the volume's journal; a later write opens it again.
    pub fn close(&self) {
        // A record lost here only means its range is fetched again.
        let _ = self.shared.lock().volumes[self.id.index()].ledger.close();
    }

    /// The volume ranges whose bytes are kept, in the journal or an output: what a
    /// downloader need not fetch again after a restart. Held bytes are not among them.
    pub fn received(&self) -> Vec<Range<u64>> {
        self.shared.lock().volumes[self.id.index()]
            .ledger
            .received()
    }

    /// The volume as received, for PAR2 to verify; zeros where nothing landed, and an error off member data once the journals are gone.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        self.shared
            .rebuild_ahead(self.id, offset..offset + buffer.len() as u64);
        self.shared.read_volume(self.id, offset, buffer)
    }

    /// Returns once every byte is in an output, the journal or held. Held bytes can be lost
    /// on a crash, and a restart then leaves them out of [`received`](Self::received). An error,
    /// with nothing kept, once [`close`](MappedExtraction::close) has deleted an unfinished set.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        match self.write(offset, data) {
            // Another write completed the set and removed the journals this one was using.
            Err(error) if self.shared.lock().needs_nothing(error.volume) => Ok(()),
            wrote => wrote,
        }
    }

    // What a write gets once the journals are deleted.
    fn after_release(&self, state: &State, range: Range<u64>) -> Result<(), MappedWriteError> {
        if state.needs_nothing(self.id) {
            return Ok(());
        }
        Err(MappedWriteError {
            volume: self.id,
            range,
            error: removed(),
        })
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        let shared = &self.shared;
        if offset.checked_add(data.len() as u64).is_none() {
            return Err(MappedWriteError {
                volume: self.id,
                range: offset..u64::MAX,
                error: io::Error::new(io::ErrorKind::InvalidInput, "no volume is that long"),
            });
        }
        let _landed = Landed(shared);
        let retried = shared.retry();
        let mut todo = Todo::default();
        let mut held = Vec::new();
        let placed = self.place(offset, data, &mut todo, &mut held);
        let copied = shared.run(&mut todo);
        shared.spill(self.id, held);
        shared.verify_all(todo.verify);
        // An end block may come after every member is in place; a journal left behind is tried again next write.
        let _ = Shared::complete(shared);
        placed.and(copied).and(retried)
    }

    // Puts each byte in an output, the journal or the hold; what it holds goes in `held`.
    fn place(
        &self,
        offset: u64,
        data: &[u8],
        todo: &mut Todo,
        held: &mut Vec<(Range<u64>, Age)>,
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
        let copies = shared.lock().volumes[id.index()].ledger.landing();
        let _no_copy = copies.read().expect("mapped extraction lock poisoned");
        let (segments, generations, large, landing) = {
            let mut state = shared.lock();
            if state.is_released(id) {
                return self.after_release(&state, offset..offset + len);
            }
            let volume = &mut state.volumes[id.index()];
            volume.furthest = volume.furthest.max(offset + len);
            if !state.phase.has_journals() {
                let ledger = &mut state.volumes[id.index()].ledger;
                let landing = ledger.start(offset..offset + len);
                held.extend(ledger.hold(&landing, offset, data));
                ledger.finish(landing);
                return Ok(());
            }
            let mut segments = state.map.place(id, offset, len);
            if segments.iter().any(needs_offer) {
                for segment in segments.iter().filter(|segment| needs_offer(segment)) {
                    let bytes = slice_of(data, offset, segment);
                    state.offer(shared, id, segment.start, bytes, todo);
                }
                state.settle(shared, todo);
                segments = state.map.place(id, offset, len);
            }
            let segments = state.volumes[id.index()].hold_back(segments);
            let generations: Vec<u64> = segments
                .iter()
                .map(|segment| state.generation(segment))
                .collect();
            let ledger = &mut state.volumes[id.index()].ledger;
            let landing = ledger.start(offset..offset + len);
            let mut large = Vec::new();
            for run in journal_runs(&segments) {
                for (run, age) in landing.within(&run) {
                    let slot = ledger.journal(run.start, bytes_of(&run), age);
                    if let Some(Some(slot)) = failures.note(&run, slot) {
                        large.push((run, slot));
                    }
                }
            }
            (segments, generations, large, landing)
        };
        let mut recorded = Vec::new();
        for (run, slot) in large {
            let wrote = slot.write_bytes(bytes_of(&run));
            recorded.extend(failures.note(&run, wrote));
        }
        let mut unplaced = Vec::new();
        for (segment, generation) in segments.iter().zip(generations) {
            let range = segment.start..segment.start + segment.len;
            match segment.place {
                Place::Member { member, offset: at } => {
                    let data = Arriving {
                        target: (member, generation),
                        at,
                        bytes: bytes_of(&range),
                        kept: Kept::No,
                        volume: id,
                        range: range.clone(),
                        landing: &landing,
                    };
                    let wrote = shared.write_member(&data, &mut todo.verify);
                    if failures.note(&range, wrote) == Some(false) {
                        unplaced.push(range);
                    }
                }
                Place::Unknown => unplaced.push(range),
                _ => {}
            }
        }
        #[cfg(test)]
        run_once(&shared.during_write);
        let mut state = shared.lock();
        if state.is_released(id) {
            state.volumes[id.index()].ledger.finish(landing);
            return self.after_release(&state, offset..offset + len);
        }
        let ledger = &mut state.volumes[id.index()].ledger;
        for recorded in recorded {
            ledger.recorded(recorded);
        }
        for range in &unplaced {
            held.extend(ledger.hold(&landing, range.start, bytes_of(range)));
            ledger.park(range.clone());
        }
        ledger.finish(landing);
        for range in unplaced {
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

// Wakes what waits in `wait_for_more`, however a call that may bring what it waits for ends.
struct Landed<'s>(&'s Shared);

impl Drop for Landed<'_> {
    fn drop(&mut self) {
        self.0.arrived.notify_all();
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
    fn refuse_space_calls(&self) {
        self.refuse_space_calls
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn reserve(&self, file: &File, from: u64, to: u64) -> io::Result<()> {
        #[cfg(test)]
        if self
            .refuse_space_calls
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::ErrorKind::StorageFull.into());
        }
        reserve_space(file, from, to)
    }

    #[cfg(windows)]
    fn mark_sparse(&self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        if self
            .refuse_space_calls
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        crate::unsafe_code::windows::set_sparse(file)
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
            Source::Cipher(view, _) => view
                .reads_from()
                .is_some_and(|target| !self.lock().is_current(target)),
            _ => false,
        }
    }

    fn create_at<T>(&self, path: &Path, create: impl Fn() -> io::Result<T>) -> io::Result<T> {
        create_at(path, || {
            let made = create()?;
            #[cfg(test)]
            run_once(&self.during_create);
            Ok(made)
        })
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

    // Refuses a path into the temporary directory, whose files a member could otherwise replace or be deleted with.
    fn refuse_reserved(&self, name: &[u8], stored: &Path) -> crate::Result<()> {
        let Some(first) = stored.components().next() else {
            return Ok(());
        };
        let identity = |path: &Path| crate::output_staging::FileIdentity::of_entry(path).ok();
        let there = identity(&self.out_dir.join(first));
        // Filesystems differ on which names are the same one.
        if first.as_os_str() != TEMPORARY_DIR
            && (there.is_none() || there != identity(&self.temporary))
        {
            return Ok(());
        }
        let error = Error::UnsafePath("archive path is inside the temporary output directory");
        Err(crate::output_staging::refused_output(error, name))
    }

    // Refuses a member that extraction would put in the temporary directory; it refuses any other bad name itself.
    fn refuse_reserved_member(&self, member: &crate::ArchiveMember) -> crate::Result<()> {
        let meta = crate::output_links::member_meta(member);
        match stored_path(&meta, member.meta.family) {
            Ok(Some((_, stored))) => self.refuse_reserved(&meta.name, &stored),
            _ => Ok(()),
        }
    }

    // Waits for the set's first volumes, up to the last the map placed a member of and
    // then to the first member it did not. Each is read through the mapping, so a member
    // mapped only in part reads whole from its output.
    fn unmapped(shared: &Arc<Self>, walk: &mut SetWalk) -> crate::Result<Unmapped> {
        let mut by_volume: HashMap<VolumeId, Vec<(MemberId, bool)>> = HashMap::new();
        {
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
            for member in &state.known {
                by_volume
                    .entry(member.id.volume())
                    .or_default()
                    .push((member.id, member.ends));
            }
        }
        for members in by_volume.values_mut() {
            members.sort_by_key(|(member, _)| member.header_offset());
        }
        let mut first: Vec<(VolumeId, crate::Archive)> = Vec::new();
        let mut runs: Vec<crate::volume_extract::VolumeSelection> = Vec::new();
        let mut partial = Vec::new();
        let mut open = false;
        while !open || !by_volume.is_empty() {
            let Some((id, archive)) = walk.volume()? else {
                break;
            };
            let mapped = by_volume.remove(&id).unwrap_or_default();
            {
                let state = shared.lock();
                by_volume.retain(|&id, _| !state.headers().is_left_out(id));
            }
            let mut ordinal = 0;
            for (file, member) in archive.members().enumerate() {
                if member.meta.is_split_before {
                    continue;
                }
                // The map parses a volume's headers in order, so it knows the first of its members.
                let chosen = match mapped.get(ordinal) {
                    Some((_, true)) => false,
                    Some((known, false)) => {
                        partial.push(*known);
                        true
                    }
                    None => true,
                };
                ordinal += 1;
                if chosen {
                    shared.refuse_reserved_member(&member)?;
                }
                match (chosen, open) {
                    (true, true) => runs.last_mut().expect("a run is open").members += 1,
                    (true, false) => runs.push(crate::volume_extract::VolumeSelection {
                        volume: first.len(),
                        first_file: file,
                        members: 1,
                    }),
                    (false, _) => {}
                }
                open = chosen;
            }
            first.push((id, archive));
        }
        if first.is_empty() {
            return Err(Error::InvalidHeader("volume set is empty"));
        }
        if open {
            runs.last_mut().expect("a run is open").members = usize::MAX;
        }
        Ok(Unmapped {
            first,
            runs,
            partial,
        })
    }

    fn status(&self) -> MappedStatus {
        let mut state = self.lock();
        state.read_strays(self);
        // Only a finished set asks what it lacks past a stop.
        if state.finished && state.extracted_rest.is_none() && state.map.is_frozen() {
            let _ = state.read_past_stop(self);
        }
        state.status()
    }

    fn read_volumes(
        shared: &Arc<Self>,
        volumes: Vec<VolumeId>,
        gap: &Arc<std::sync::atomic::AtomicBool>,
    ) -> crate::Result<Vec<(VolumeId, crate::Archive)>> {
        let mut order = Vec::new();
        for id in volumes {
            let len = shared.lock().volume_len(id);
            let missing = Missing::Fail(Arc::clone(gap));
            let archive = Self::read_volume_archive(shared, id, len, missing, false)?;
            let position = shared.lock().map.position(id).or(archive.volume_index());
            let position = position.ok_or(Error::InvalidArgument(
                "a volume's place in the set is unknown",
            ))?;
            order.push((position, id, archive));
        }
        order.sort_by_key(|(position, ..)| *position);
        Ok(order
            .into_iter()
            .map(|(_, id, archive)| (id, archive))
            .collect())
    }

    fn read_volume_archive(
        shared: &Arc<Self>,
        id: VolumeId,
        len: u64,
        missing: Missing,
        to_split_member: bool,
    ) -> crate::Result<crate::Archive> {
        let options = crate::ArchiveReadOptions {
            password: shared.password.as_ref().map(Password::bytes),
            to_split_member,
            ..Default::default()
        };
        let reader = VolumeReader {
            shared: Arc::clone(shared),
            id,
            pos: 0,
            len,
            missing,
        };
        let archive = crate::ArchiveReader::read_reader_with_options(reader, options);
        // A set can have more volumes than there may be files open, and its data may not be read for long.
        let _ = shared.lock().volumes[id.index()].ledger.close();
        archive
    }

    fn restores_times(&self) -> bool {
        self.restore_times
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn restores_modes(&self) -> bool {
        self.restore_modes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn keeps_journals(&self) -> bool {
        self.keep_journals
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn rebuilds_packed(&self) -> bool {
        self.rebuild_packed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn extract_options(&self) -> crate::ExtractDirOptions<'_> {
        let mut options = crate::ExtractDirOptions::default()
            .with_restore_times(self.restores_times())
            .with_restore_modes(self.restores_modes());
        options.read.password = self.password.as_ref().map(Password::bytes);
        options
    }

    // A header is known before the write that brought it has stored it, and that write may be waiting for `linking`.
    fn complete(shared: &Arc<Self>) -> crate::Result<()> {
        let gap = Arc::default();
        let due = |state: &State| state.links_ready() && state.all_known() && is_over(state);
        let linked = Self::link_if(shared, due, |volumes| {
            Self::read_volumes(shared, volumes, &gap)
        });
        if linked.is_err() && gap.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        linked?;
        shared.lock().complete_if_done(shared)
    }

    // Where `finish` came while a file was read or a member verified, nothing may come after it to complete the set.
    fn complete_if_finished(shared: &Arc<Self>) {
        if shared.lock().finished {
            let _ = Self::complete(shared);
        }
    }

    // Removes the files and links `listed` tells of, but none that took the place of one, nor
    // one a restart found there and took for a member's output.
    fn remove_listed(&self, listed: &Path) -> crate::Result<()> {
        let entries = match fs::read(listed) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        let made = self.lock().made();
        for entry in entries.split_inclusive(|&byte| byte == 0) {
            let path = self.listed_path(entry);
            if let Some(path) = path.filter(|path| made.iter().all(|(_, made)| made != path)) {
                crate::output_staging::remove_symlink(&path)?;
            }
        }
        remove_if_present(listed)?;
        Ok(())
    }

    // Where an entry's output is, if that is still the one it tells of. The last entry is cut
    // short if writing it was, and then nothing was put there.
    fn listed_path(&self, entry: &[u8]) -> Option<PathBuf> {
        let entry = entry.strip_suffix(&[0])?;
        let space = entry.iter().position(|&byte| byte == b' ')?;
        let stored = Path::new(crate::filename::native_str(&entry[space + 1..]).ok()?);
        let inside = stored
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)));
        let path = self.link_path(stored).ok().filter(|_| inside)?;
        let mark = files::mark(&path).ok()?;
        (mark.as_bytes() == &entry[..space]).then_some(path)
    }

    // Where the members put in place are, once the one a link names is among them, if it is
    // mapped and yet to be.
    fn made_with(&self, name: &[u8]) -> crate::Result<Vec<(PathBuf, PathBuf)>> {
        let mut state = self.lock();
        while let Some((member, verifying)) = state.coming(name) {
            if state.closed || (state.finished && !verifying) {
                return Err(self.starve().into());
            }
            let parts = member.parts.iter();
            let needed = parts
                .map(|part| {
                    (
                        part.volume,
                        part.volume_offset..part.volume_offset + part.len,
                    )
                })
                .collect();
            state = self.wait_for(state, needed);
        }
        Ok(state.made())
    }

    // Until bytes land, a volume is added, a member is verified or the extraction is finished or closed.
    fn wait_for_more<'s>(&self, state: MutexGuard<'s, State>) -> MutexGuard<'s, State> {
        #[cfg(all(test, feature = "parallel"))]
        assert!(
            rayon::current_thread_index().is_none(),
            "a pool thread waits for bytes"
        );
        self.arrived
            .wait(state)
            .expect("mapped extraction lock poisoned")
    }

    // Member data an earlier run placed is trusted only once its output is seen to hold it.
    fn replay(&self, id: VolumeId, records: Vec<Record>) -> crate::Result<()> {
        let let_go = records.iter().filter_map(|record| match record {
            Record::Rebuilt(at) => Some(at.clone()),
            _ => None,
        });
        let let_go = self.groups_left(id, let_go.collect());
        let mut todo = Todo::default();
        {
            let mut state = self.lock();
            let volume = &mut state.volumes[id.index()];
            volume.furthest = volume.furthest.max(volume.ledger.replay(records, let_go));
            state.settle(self, &mut todo);
            let parked = state.volumes[id.index()].ledger.parked(&(0..u64::MAX));
            for range in parked {
                state.claim_placeable(id, range, &mut todo);
            }
            state.place_claims(id, None, &mut todo);
        }
        self.work_off(todo)
            .map_err(|error| Error::from(error.error))
    }

    // False when its output was given up since `data` was placed, so it is to be placed again.
    fn write_member(&self, data: &Arriving, verify: &mut Vec<MemberId>) -> io::Result<bool> {
        let member = data.target.0;
        let (file, to) = {
            let mut state = self.lock();
            if !state.is_current(data.target) || state.is(member, &OutputState::Looking) {
                return Ok(false);
            }
            if state.is_encrypted(member) {
                drop(state);
                return self.write_encrypted(data, verify);
            }
            let to = Placing {
                target: data.target,
                parts: state.parts(member),
                key_mark: 0,
            };
            let Some(file) = state.output_file(self, member, true)? else {
                state.landed(data);
                return Ok(true);
            };
            (file, to)
        };
        let wrote = self.write_member_file(&to, &file, data, verify);
        if wrote.is_err() {
            self.lock().writer_done(data.target);
        }
        wrote
    }

    fn write_member_file(
        &self,
        to: &Placing,
        file: &File,
        data: &Arriving,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        write_all_at(file, data.bytes, data.at)?;
        let placed = to.pieces(data.at, data.bytes)?;
        let crc = match placed.as_slice() {
            [whole] => whole.crc,
            _ => crc32(data.bytes),
        };
        // Not let go of until all of it is noted, as what is placed counts as received and so has to read back.
        let mut state = self.lock();
        if !state.is_current(to.target) {
            return Ok(false);
        }
        state.claim(to, file, &placed)?;
        let range = data.at..data.at + data.bytes.len() as u64;
        state.record(to.target.0, range, Some(crc), verify);
        state.landed(data);
        Ok(true)
    }

    // Keeps ciphertext there is no key for in the journals, for a restart that has one.
    fn keep_ciphertext(&self, data: &Arriving, verify: &mut Vec<MemberId>) -> io::Result<bool> {
        let (member, at) = (data.target.0, data.at);
        let parts = {
            let state = self.lock();
            if !state.is_current(data.target) {
                return Ok(false);
            }
            state.parts(member)
        };
        if data.kept == Kept::No {
            self.journal_ciphertext(&parts, at, data.bytes, Some(data.landing))?;
        }
        let mut state = self.lock();
        if !state.is_current(data.target) {
            return Ok(false);
        }
        let range = at..at + data.bytes.len() as u64;
        state.record_encrypted(member, range, Some(crc32(data.bytes)), &[], verify);
        state.landed(data);
        Ok(true)
    }

    // Of what `landing` brings, or rebuilt from an output without one.
    fn journal_ciphertext(
        &self,
        parts: &[crate::volume_map::MemberPart],
        at: u64,
        bytes: &[u8],
        landing: Option<&Landing>,
    ) -> io::Result<()> {
        for (volume, offset, within) in member_pieces(parts, at, bytes.len() as u64)? {
            let bytes = &bytes[within];
            let range = offset..offset + bytes.len() as u64;
            let ages = match landing {
                Some(landing) => landing.within(&range),
                None => vec![(range, Age::OLDEST)],
            };
            for (piece, age) in ages {
                let bytes = &bytes[(piece.start - offset) as usize..(piece.end - offset) as usize];
                self.journal(volume, bytes, |ledger| {
                    ledger.journal(piece.start, bytes, age)
                })?;
            }
        }
        Ok(())
    }

    // Writes `bytes` in the room that `reserve` finds for them in the journal, if they need any.
    fn journal(
        &self,
        id: VolumeId,
        bytes: &[u8],
        reserve: impl FnOnce(&mut Ledger) -> io::Result<Option<Slot>>,
    ) -> io::Result<()> {
        let slot = {
            let mut state = self.lock();
            if state.is_released(id) {
                return Err(journals_removed());
            }
            match reserve(&mut state.volumes[id.index()].ledger)? {
                Some(slot) => slot,
                None => return Ok(()),
            }
        };
        let recorded = slot.write_bytes(bytes)?;
        self.lock().volumes[id.index()].ledger.recorded(recorded);
        Ok(())
    }

    // Only while the set is over its budget; a spill that fails stays in memory.
    fn spill(&self, id: VolumeId, held: Vec<(Range<u64>, Age)>) {
        let budget = self.budget.load(std::sync::atomic::Ordering::Relaxed);
        let (stopped, mut due) = {
            let mut state = self.lock();
            let skipped = state.volumes[id.index()].ledger.take_skipped();
            (state.stopped_for_rest(), skipped)
        };
        due.extend(held);
        if stopped {
            self.empty_scratch_files();
        }
        for (range, age) in due {
            let spilling = {
                let mut state = self.lock();
                if state.memory() <= budget {
                    return;
                }
                let ledger = &mut state.volumes[id.index()].ledger;
                if stopped {
                    let held = ledger.held_of_age(&range, age);
                    drop(state);
                    self.keep(id, held);
                    continue;
                }
                match ledger.reserve_spill(&range, age) {
                    Ok(Some(spilling)) => spilling,
                    _ => continue,
                }
            };
            let wrote = spilling.write().is_ok();
            self.lock().volumes[id.index()]
                .ledger
                .commit_spill(&spilling, wrote);
        }
    }

    // Once a set has stopped no header will place what it holds, so its place is the journals, which a
    // restart reads. A volume's scratch file from before that would be one more file open, too.
    fn empty_scratch_files(&self) {
        let mut claimed = Vec::new();
        for (index, volume) in self.lock().volumes.iter_mut().enumerate() {
            if let Some(held) = volume.ledger.claim_spill() {
                claimed.push((VolumeId::from_index(index), held));
            }
        }
        for (id, held) in claimed {
            self.keep(id, held);
            self.lock().volumes[id.index()].ledger.unclaim_spill();
        }
    }

    // Moves held runs to the journal; one that fails to stays as it was.
    fn keep(&self, id: VolumeId, held: Vec<(Range<u64>, Run)>) {
        for (range, run) in held {
            if let Ok(bytes) = run.bytes(&range) {
                let _ = self.journal(id, &bytes, |ledger| {
                    ledger.move_to_journal(range.start, &bytes, run.age())
                });
            }
        }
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
                Source::Rebuilt(journal, group) => {
                    self.read_rebuilt(journal, group, piece.start, out)?;
                }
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
        match ran {
            // Another thread completed the set and removed the journals this was reading.
            Err(error) if self.lock().needs_nothing(error.volume) => Ok(()),
            ran => ran,
        }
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
            #[cfg(test)]
            run_once(&self.before_work);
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
                Work::Claim { volume, claim } => {
                    let range = claim.range.clone();
                    if self.check_claim(volume, claim, todo) {
                        self.lock().claim_checked(volume, &range, todo);
                    }
                }
                Work::Look { output, file, path } => self.look(output, &file, path, todo),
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
            let writes = self.lock().volumes[volume.index()].ledger.landing();
            let _no_write = writes.write().expect("mapped extraction lock poisoned");
            let (landing, sources, segments, generations) = {
                let mut state = self.lock();
                let ledger = &mut state.volumes[volume.index()].ledger;
                let (landing, sources) = ledger.start_copy(pos..end).map_err(failed(pos..end))?;
                // What a later write placed itself is no longer kept here to copy.
                let segments: Vec<Segment> = landing
                    .ranges()
                    .into_iter()
                    .flat_map(|run| state.map.place(volume, run.start, run.end - run.start))
                    .collect();
                let generations: Vec<u64> = segments
                    .iter()
                    .map(|segment| state.generation(segment))
                    .collect();
                (landing, sources, segments, generations)
            };
            let mut bytes = vec![0; (end - pos) as usize];
            self.read_all(&sources, pos, &mut bytes)
                .map_err(failed(pos..end))?;
            #[cfg(test)]
            run_once(&self.during_copy);
            let mut unplaced = Vec::new();
            let mut copied = Ok(());
            for (segment, generation) in segments.iter().zip(generations) {
                let part = segment.start..segment.start + segment.len;
                let held = landing.held_within(&part);
                let wrote = match segment.place {
                    Place::Unknown => Ok(false),
                    Place::Member { member, offset } => {
                        let data = Arriving {
                            target: (member, generation),
                            at: offset,
                            bytes: slice_of(&bytes, pos, segment),
                            // Bytes from the journal are kept there already; held ones are not.
                            kept: if held.is_empty() { Kept::Yes } else { Kept::No },
                            volume,
                            range: part.clone(),
                            landing: &landing,
                        };
                        self.write_member(&data, &mut todo.verify)
                            .map_err(failed(part.clone()))
                    }
                    _ => held
                        .into_iter()
                        .try_for_each(|(run, age)| {
                            let bytes =
                                &bytes[(run.start - pos) as usize..(run.end - pos) as usize];
                            self.journal(volume, bytes, |ledger| {
                                ledger.move_to_journal(run.start, bytes, age)
                            })
                            .map_err(failed(run))
                        })
                        .map(|()| true),
                };
                match wrote {
                    Ok(true) => {}
                    Ok(false) => unplaced.push(part),
                    Err(error) => {
                        copied = Err(error);
                        break;
                    }
                }
            }
            let mut state = self.lock();
            state.volumes[volume.index()].ledger.finish(landing);
            for part in unplaced {
                state.volumes[volume.index()].ledger.park(part.clone());
                state.claim_placeable(volume, part, todo);
            }
            drop(state);
            copied?;
            pos = end;
        }
        Ok(())
    }

    // Outside the lock, as the file may be long.
    fn look(&self, target: Target, file: &File, path: PathBuf, todo: &mut Todo) {
        let member = target.0;
        let Some(mapped) = self.lock().member(member).cloned() else {
            return;
        };
        let is_it = self.checksum_matches(Some(file), &mapped).unwrap_or(false);
        #[cfg(test)]
        run_once(&self.during_look);
        let mut state = self.lock();
        // Given up meanwhile, which looks for its successor.
        if !state.is_current(target) {
            return;
        }
        let output = state.outputs.entry(member).or_default();
        *output = output.successor();
        if is_it {
            output.written.insert(0..mapped.size);
            state.done(member, Some(path));
        }
        state.looked.insert(member);
        for part in &mapped.parts {
            let range = part.volume_offset..part.volume_offset + part.len;
            for parked in state.volumes[part.volume.index()].ledger.parked(&range) {
                state.claim_placeable(part.volume, parked, todo);
            }
            state.place_claims(part.volume, Some(&range), todo);
        }
        state.queue_complete(todo);
    }

    // An output may have lost bytes its journal claims, as to a power cut. False while the claim still waits.
    fn check_claim(&self, id: VolumeId, claim: Claim, todo: &mut Todo) -> bool {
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
                self.fall_back(id, &claim, todo);
                return true;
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
                let ledger = &mut state.volumes[id.index()].ledger;
                ledger.vouch(&claim, encrypted.is_none());
                return true;
            }
            let file = state.output_file(self, member, false);
            if matches!(file, Ok(None)) && !state.looked.contains(&member) {
                // Whether it was finalised before the restart is known only once its last part is.
                state.volumes[id.index()].ledger.put_back(claim);
                return false;
            }
            (file, encrypted)
        };
        drop(guard);
        let Ok(Some(file)) = file else {
            self.fall_back(id, &claim, todo);
            return true;
        };
        // What another key decrypted is not this member's contents, nor can its ciphertext be rebuilt.
        let key_mark = match encrypted {
            Some(_) => self.key_mark(target),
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
                self.fall_back(id, &claim, todo);
                return true;
            }
            if intact {
                let ledger = &mut state.volumes[id.index()].ledger;
                // An encrypted member's ciphertext is rebuilt from what is kept of it.
                ledger.vouch(&claim, encrypted.is_none());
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
            self.fall_back(id, &claim, todo);
            return true;
        }
        if encrypted.is_some() {
            self.mark_decrypted(target, range);
            // The kept ciphertext under it is copied, so its cipher holds it.
            self.fall_back(id, &claim, todo);
        }
        true
    }

    // Parks again what the journal held under a claim, so it is copied as any parked range is.
    fn fall_back(&self, id: VolumeId, claim: &Claim, todo: &mut Todo) {
        let mut state = self.lock();
        for range in &claim.fallback {
            state.volumes[id.index()].ledger.park(range.clone());
            state.claim_placeable(id, range.clone(), todo);
        }
    }

    // Verifies what was written into parts that failed and members refused before.
    fn recheck(shared: &Arc<Self>) {
        let rewritten = shared.lock().take_rewritten_parts();
        for (target, part) in rewritten {
            if shared.part_matches(&part).unwrap_or(false) {
                shared.lock().part_passed(target, &part);
            }
        }
        let again = shared.lock().take_rechecks();
        if again.is_empty() {
            return;
        }
        shared.verify_all(again);
        // A journal left behind is tried again by the next call.
        let _ = Self::complete(shared);
    }

    // An encrypted member's part is checked as the ciphertext it came as, which its CRC32 is of.
    fn part_matches(&self, part: &MemberPart) -> io::Result<bool> {
        let mut crc = crate::crc32::Crc32::new();
        let mut buffer = vec![0; part.len.min(COPY_CHUNK) as usize];
        let end = part.volume_offset + part.len;
        let mut pos = part.volume_offset;
        while pos < end {
            let take = (end - pos).min(COPY_CHUNK) as usize;
            self.read_volume(part.volume, pos, &mut buffer[..take])?;
            crc.update(&buffer[..take]);
            pos += take as u64;
        }
        Ok(Some(crc.finish()) == part.crc32)
    }

    fn verify_all(&self, mut verify: Vec<MemberId>) {
        while let Some(member) = verify.pop() {
            let again = self.verify(member);
            verify.extend(again);
        }
    }

    // Returns the member again when it was written to meanwhile.
    fn verify(&self, member: MemberId) -> Option<MemberId> {
        let _landed = Landed(self);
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
        if let Err(again) = state.still_verifying((member, generation)) {
            return again;
        }
        let output = state.outputs.entry(member).or_default();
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
                // Its contents went with it, so writing them again is what helps.
                let is_gone =
                    contents_len(&mapped) > 0 && !state.temporary_path(self, &mapped).exists();
                let mut finalised = state.finalise(self, &mapped);
                if finalised.as_ref().is_err_and(is_taken) {
                    // A crash can lose the records that tell of an output put in place.
                    if let Some((file, path)) = state.may_be_in_place(self, &mapped) {
                        drop(state);
                        let is_it = self.checksum_matches(Some(&file), &mapped);
                        #[cfg(test)]
                        run_once(&self.during_look);
                        state = self.lock();
                        if let Err(again) = state.still_verifying((member, generation)) {
                            return again;
                        }
                        if is_it.unwrap_or(false) {
                            let _ = remove_if_present(&state.temporary_path(self, &mapped));
                            finalised = Ok(Some(path));
                        }
                    }
                }
                match finalised {
                    Ok(path) => {
                        state.done(member, path.clone());
                        if let Some(path) = path {
                            state
                                .events
                                .push(MappedEvent::MemberVerified { member, path });
                        }
                    }
                    Err(error) => {
                        state.fail(member, MemberFailure::Output(error));
                        if is_gone {
                            state.forget_written(member);
                            state.outputs.entry(member).or_default().state =
                                OutputState::Failed(Failure::Damaged);
                        }
                    }
                }
            }
            Ok(false) => state.fail(member, MemberFailure::Checksum),
            Err(_) if mapped.checksum_mac.is_some() && self.password.is_none() => {
                state.fail(member, MemberFailure::Password);
            }
            Err(error) => state.fail(member, MemberFailure::Output(error.into())),
        }
        let output = state.outputs.entry(member).or_default();
        output.refused = match output.state {
            OutputState::Failed(failure) => Some(failure),
            _ => None,
        };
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
    fn sources(&mut self, id: VolumeId, offset: u64, len: u64) -> io::Result<Sources> {
        let mut reads = Vec::new();
        for segment in self.map.place(id, offset, len) {
            let range = segment.start..segment.start + segment.len;
            let Place::Member { member, offset: at } = segment.place else {
                reads.extend(self.journal_sources(id, range)?);
                continue;
            };
            if self.is_encrypted(member) {
                reads.extend(self.cipher_sources(id, &segment, member, at)?);
                continue;
            }
            let pieces = self.volumes[id.index()]
                .ledger
                .only_in_output(range.clone());
            for (piece, in_output) in pieces {
                if in_output {
                    if let Some(file) = self.output_reader(member)? {
                        let at = at + (piece.start - range.start);
                        reads.push((piece, Source::File(file, at)));
                        continue;
                    }
                }
                reads.extend(self.journal_sources(id, piece)?);
            }
        }
        Ok(reads)
    }

    fn journal_sources(&mut self, id: VolumeId, range: Range<u64>) -> io::Result<Sources> {
        if self.is_released(id) {
            return Err(journals_removed());
        }
        self.volumes[id.index()].ledger.sources(range)
    }

    // Whether its journal and held bytes are gone. Those of a volume that was left out are its caller's to read until the extraction closes.
    fn is_released(&self, id: VolumeId) -> bool {
        !self.phase.has_journals() && (self.closed || self.is_taken(id))
    }

    // Whether a complete set has it among its volumes.
    fn is_taken(&self, id: VolumeId) -> bool {
        match &self.extracted_rest {
            Some(given) => given.contains(&id),
            None => self.map.position(id).is_some(),
        }
    }

    // Whether the set is complete with what it has of the volume.
    fn needs_nothing(&self, id: VolumeId) -> bool {
        self.phase == Phase::Released && self.is_taken(id)
    }

    fn left_out(&self) -> Vec<(VolumeId, LeftOutReason)> {
        if let Some(given) = &self.extracted_rest {
            let volumes = self.volumes.iter().enumerate();
            return volumes
                .map(|(index, volume)| (VolumeId::from_index(index), volume.left_out))
                .filter(|(id, _)| !given.contains(id))
                .map(|(id, reason)| (id, reason.unwrap_or(LeftOutReason::NoPlace)))
                .collect();
        }
        match &self.past_stop {
            Some(headers) if self.map.is_frozen() => headers.map().left_out(),
            _ => self.map.left_out(),
        }
    }

    fn of_set(&self) -> impl Iterator<Item = VolumeId> {
        let left_out: HashSet<VolumeId> = self.left_out().into_iter().map(|(id, _)| id).collect();
        (0..self.volumes.len())
            .map(VolumeId::from_index)
            .filter(move |id| !left_out.contains(id))
    }

    fn is_removed(&self) -> bool {
        self.phase == Phase::Removed
    }

    // Refuses a journal another volume of the set already has, since a journal names one volume.
    fn journal_free(&self, journal: &Path) -> crate::Result<()> {
        if self
            .volumes
            .iter()
            .any(|volume| volume.ledger.journal_path() == journal)
        {
            return Err(Error::InvalidArgument(
                "another volume of the set has the same file name",
            ));
        }
        Ok(())
    }

    // The volume with that journal that `volume` last failed to take in, now being tried again.
    fn take_untaken(&mut self, journal: &Path) -> Option<VolumeId> {
        let index = self
            .volumes
            .iter()
            .position(|volume| volume.untaken && volume.ledger.journal_path() == journal)?;
        self.volumes[index].untaken = false;
        Some(VolumeId::from_index(index))
    }

    fn leave_untaken(&mut self, journal: &Path) {
        for volume in &mut self.volumes {
            volume.untaken |= volume.ledger.journal_path() == journal;
        }
    }

    fn volume_len(&self, id: VolumeId) -> u64 {
        let volume = &self.volumes[id.index()];
        volume
            .size
            .or_else(|| self.map.len(id))
            .unwrap_or(volume.furthest)
    }

    // A member put in place, at `path`, or left out. Its volumes then have all of it.
    fn done(&mut self, member: MemberId, path: Option<PathBuf>) {
        // An encrypted one is read back from its ciphertext in the journals as well.
        let whole = path.is_some() && !self.is_encrypted(member);
        for part in self.parts(member) {
            let ledger = &mut self.volumes[part.volume.index()].ledger;
            ledger.done(part.volume_offset..part.volume_offset + part.len, whole);
        }
        self.outputs.entry(member).or_default().state = OutputState::Done(path);
    }

    // Queues a placed record for each volume run of what the output of `to` has in `file` now.
    fn claim(&mut self, to: &Placing, file: &File, placed: &[Placed]) -> io::Result<()> {
        // Its path may name another extraction's journal by now.
        if !self.phase.has_journals() {
            return Ok(());
        }
        for piece in placed {
            let ledger = &mut self.volumes[piece.volume.index()].ledger;
            ledger.placed(piece.range.clone(), piece.crc ^ to.key_mark, |left| {
                let from = piece.at + left.start - piece.range.start;
                let mut kept = vec![0; (left.end - left.start) as usize];
                let read = read_at(file, &mut kept, from);
                read.is_ok().then(|| crc32(&kept) ^ to.key_mark)
            })?;
        }
        Ok(())
    }

    // Of `data` that its output has now.
    fn landed(&mut self, data: &Arriving) {
        let ledger = &mut self.volumes[data.volume.index()].ledger;
        ledger.landed_in_output(data.landing, &data.range);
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
            OutputState::Done(path) if !is_link => path.as_ref().or(output.extracted.as_ref()),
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
        // Which volumes are the set's is settled once their journals are gone.
        while self.phase.has_journals() {
            let mut offered = false;
            for (id, range) in self.map.needed() {
                let ledger = &mut self.volumes[id.index()].ledger;
                let Some(held) = ledger.readable_run(range.start, range.end) else {
                    continue;
                };
                let mut bytes = vec![0; (held.end - held.start) as usize];
                if ledger.read(held.clone(), &mut bytes).is_err() {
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

    // Bytes at offsets a corrected position moved, or of a volume left out after all, are held again, read from the file they went to, so none are fetched again.
    fn give_up_misplaced(&mut self, now: &[MappedMember]) -> Vec<(VolumeId, Range<u64>)> {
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
                *output = output.successor();
            }
            let view = self.given_up_cipher(&old, generation, file.clone(), &written);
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
                let ledger = &mut self.volumes[part.volume.index()].ledger;
                ledger.take_back(&span, |pos| {
                    let from = part.offset + (pos - part.volume_offset);
                    match (&view, &file) {
                        (Some(view), Some(_)) => Some(Source::Cipher(Arc::clone(view), from)),
                        (None, Some(file)) if old.encryption.is_none() => {
                            Some(Source::File(Arc::clone(file), from))
                        }
                        _ => None,
                    }
                });
                for run in ledger.journaled(&span) {
                    ledger.park(run);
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
            for parked in self.volumes[id.index()].ledger.parked(&range) {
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
        if self.look_for_outputs(shared, todo) {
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
    fn look_for_outputs(&mut self, shared: &Shared, todo: &mut Todo) -> bool {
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
                Some(output) if output.writers > 0 || output.state == OutputState::Looking => {
                    continue;
                }
                // One given up has nothing until it is written again.
                Some(output) if output.path.is_some() || output.state != OutputState::Writing => {
                    self.looked.insert(member);
                    continue;
                }
                _ => {}
            }
            let Some((file, path)) = self.found_in_place(shared, mapped) else {
                self.looked.insert(member);
                continue;
            };
            let output = self.outputs.entry(member).or_default();
            *output = output.successor();
            output.state = OutputState::Looking;
            todo.work.push_back(Work::Look {
                output: (member, output.generation),
                file,
                path,
            });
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

    fn take_rewritten_parts(&mut self) -> Vec<(Target, MemberPart)> {
        let mut rewritten = Vec::new();
        for (&member, output) in &mut self.outputs {
            if !output.is_waiting_for_parts() {
                continue;
            }
            for (part, written) in &mut output.bad_parts {
                if std::mem::take(written) {
                    rewritten.push(((member, output.generation), *part));
                }
            }
        }
        rewritten
    }

    // With none left that failed, the member is as one still arriving.
    fn part_passed(&mut self, target: Target, part: &MemberPart) {
        if !self.is_current(target) {
            return;
        }
        let output = self.outputs.entry(target.0).or_default();
        if !output.is_waiting_for_parts() {
            return;
        }
        // One written to again meanwhile is read again.
        output
            .bad_parts
            .retain(|(bad, written)| bad != part || *written);
        if output.bad_parts.is_empty() {
            output.state = OutputState::Writing;
        }
    }

    fn take_rechecks(&mut self) -> Vec<MemberId> {
        let mut again = Vec::new();
        for (&member, output) in &mut self.outputs {
            if std::mem::take(&mut output.recheck) && matches!(output.state, OutputState::Failed(_))
            {
                output.state = OutputState::Verifying;
                again.push(member);
            }
        }
        again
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

    // Whether nothing came in the way while the lock was let go, or else whether it is to be verified again now.
    fn still_verifying(&mut self, target: Target) -> Result<(), Option<MemberId>> {
        if self.is_removed() {
            // Its output is deleted, and an empty one would be put in place.
            return Err(None);
        }
        let output = self.outputs.entry(target.0).or_default();
        if output.generation != target.1 {
            // Given up meanwhile; the writes that fill its successor verify that.
            return Err(None);
        }
        if let (Some(failure), true) = (output.refused, output.dirty || output.writers > 0) {
            // Still being repaired, so it waits for the next recheck.
            output.recheck |= output.dirty;
            output.state = OutputState::Failed(failure);
            return Err(None);
        }
        if output.dirty {
            return Err(Some(target.0));
        }
        if output.writers > 0 {
            // A write is landing in it now; recording that write verifies it again.
            output.state = OutputState::Writing;
            return Err(None);
        }
        Ok(())
    }

    // Leaves the member's output under its temporary name, for a repair to write into.
    fn fail(&mut self, member: MemberId, reason: MemberFailure) {
        let failure = match reason {
            MemberFailure::Checksum | MemberFailure::PartChecksum { .. } => Failure::Damaged,
            MemberFailure::Password => Failure::Locked,
            MemberFailure::Output(_) => Failure::Unplaced,
        };
        self.outputs.entry(member).or_default().state = OutputState::Failed(failure);
        self.events
            .push(MappedEvent::MemberFailed { member, reason });
    }

    fn member(&self, member: MemberId) -> Option<&MappedMember> {
        self.by_id.get(&member).map(|&index| &self.known[index])
    }

    fn is_encrypted(&self, member: MemberId) -> bool {
        self.member(member)
            .is_some_and(|mapped| mapped.encryption.is_some())
    }

    fn parts(&self, member: MemberId) -> Vec<crate::volume_map::MemberPart> {
        self.member(member)
            .map_or_else(Vec::new, |mapped| mapped.parts.clone())
    }

    // Headers and service data are copied only from the hold, as the journal has the rest.
    fn claim_placeable(&mut self, id: VolumeId, range: Range<u64>, todo: &mut Todo) {
        let outputs = &self.outputs;
        let looking = |member: MemberId| {
            let output = outputs.get(&member);
            output.is_some_and(|output| output.state == OutputState::Looking)
        };
        for segment in self.map.place(id, range.start, range.end - range.start) {
            let part = segment.start..segment.start + segment.len;
            let ledger = &mut self.volumes[id.index()].ledger;
            let due = match segment.place {
                Place::Unknown => continue,
                Place::Member { member, .. } if looking(member) => continue,
                Place::Member { .. } => ledger.unpark_for_output(part),
                _ => ledger.unpark_for_journal(part),
            };
            let copies = due.into_iter();
            todo.work
                .extend(copies.map(|range| Work::Copy { volume: id, range }));
        }
    }

    // Lets what was held back from a claim's range into its output.
    fn claim_checked(&mut self, id: VolumeId, range: &Range<u64>, todo: &mut Todo) {
        for parked in self.volumes[id.index()].ledger.checked(range) {
            self.claim_placeable(id, parked, todo);
        }
    }

    // Queues the replayed claims of a volume, those overlapping `within` if given, that the map now places.
    fn place_claims(&mut self, id: VolumeId, within: Option<&Range<u64>>, todo: &mut Todo) {
        let map = &self.map;
        let claims = self.volumes[id.index()].ledger.take_claims(|claimed| {
            let wanted =
                within.is_none_or(|range| claimed.start < range.end && range.start < claimed.end);
            wanted
                && !map
                    .place(id, claimed.start, claimed.end - claimed.start)
                    .iter()
                    .any(|segment| segment.place == Place::Unknown)
        });
        let checks = claims.into_iter();
        todo.work
            .extend(checks.map(|claim| Work::Claim { volume: id, claim }));
    }

    // Named by its first volume's journal, which a rename or a restart keeps, so no two members share one.
    fn temporary_path(&self, shared: &Shared, member: &MappedMember) -> PathBuf {
        let ledger = &self.volumes[member.id.volume().index()].ledger;
        shared.temporary.join(format!(
            "{}-{:x}",
            ledger.identity(),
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
        if self.is_removed() {
            return Err(removed());
        }
        let path = self.temporary_path(shared, &self.known[*index]);
        let covered = covered_len(&self.known[*index], &self.volumes);
        // One given up may still be there, and is never written into again.
        let replaces = self
            .outputs
            .get(&member)
            .is_some_and(|output| output.generation > 0 && output.path.is_none());
        // A mode finalising won't set is left as created; a restart writes to it, whatever its own.
        let mode = crate::output_modes::applied_mode(&self.known[*index].meta)
            .filter(|_| shared.restores_modes());
        let mut options = with_create_mode(mode.map_or(0o666, |mode| mode | 0o600));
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
        if created {
            // What was written went with the one before it, if that is gone.
            self.forget_written(member);
        }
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

    // Of a member whose output is gone, so no volume lists as received what only it held. What the journals have as well is copied again.
    fn forget_written(&mut self, member: MemberId) {
        let output = self.outputs.entry(member).or_default();
        let had_any = !std::mem::take(&mut output.written).is_empty();
        output.checked_parts = 0;
        output.bad_parts.clear();
        for part in self.parts(member) {
            let ledger = &mut self.volumes[part.volume.index()].ledger;
            let span = part.volume_offset..part.volume_offset + part.len;
            ledger.forget_placed(&span);
            if had_any {
                let copies = ledger.journaled(&span).into_iter();
                self.unfinished.extend(copies.map(|range| Work::Copy {
                    volume: part.volume,
                    range,
                }));
            }
        }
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
        self.recorded(member, &range, true, verify);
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
        self.recorded(member, &range, !decrypted.is_empty(), verify);
    }

    // Fails a member with a bad part, and queues one to verify that what was `added` to its contents completes.
    // `range` is what was written of its packed data.
    fn recorded(
        &mut self,
        member: MemberId,
        range: &Range<u64>,
        added: bool,
        verify: &mut Vec<MemberId>,
    ) {
        let (Some(&index), Some(output)) = (self.by_id.get(&member), self.outputs.get_mut(&member))
        else {
            return;
        };
        let mapped = &self.known[index];
        for (part, written) in &mut output.bad_parts {
            *written |= part.offset < range.end && range.start < part.offset + part.len;
        }
        let mut bad = Vec::new();
        while let Some(part) = failed_part(mapped, output) {
            if output.state == OutputState::Writing || output.is_waiting_for_parts() {
                output.state = OutputState::Failed(Failure::Damaged);
                output.bad_parts.push((part, false));
                bad.push(part.volume);
            }
        }
        if added && output.state == OutputState::Verifying {
            output.dirty = true;
        } else if added
            && matches!(output.state, OutputState::Writing | OutputState::Failed(_))
            && is_complete(mapped, Some(output))
        {
            if output.refused.is_some() {
                output.recheck = true;
            } else {
                output.state = OutputState::Verifying;
                verify.push(member);
            }
        }
        for volume in bad {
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
            restore_mode: shared.restores_modes(),
            restore_time: shared.restores_times(),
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
        // Any other member without its output has lost its contents.
        if contents_len(member) == 0 && !temporary.exists() {
            shared.create_at(&temporary, || File::create(&temporary))?;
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
        stored_path(&member.meta, family)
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
        shared.refuse_reserved(&member.meta.name, &relative)?;
        let destination = crate::filename::checked_output_path(&shared.out_dir, &relative)
            .map_err(|error| crate::output_staging::refused_output(error, &member.meta.name))?;
        Ok(Some((name, relative, destination)))
    }

    // A file that a run before a restart may have verified and put in place, which no write brings again.
    fn found_in_place(&self, shared: &Shared, member: &MappedMember) -> Option<(File, PathBuf)> {
        member.checksum?;
        if member.is_directory || member.is_link {
            return None;
        }
        let (_, _, destination) = self.destination(shared, member).ok()??;
        let file = File::open(&destination).ok()?;
        let metadata = file.metadata().ok()?;
        (metadata.is_file() && metadata.len() == member.size).then_some((file, destination))
    }

    // As above, unless it is another member's, as extraction refuses a second one of a name.
    fn may_be_in_place(&self, shared: &Shared, member: &MappedMember) -> Option<(File, PathBuf)> {
        use crate::output_staging::FileIdentity;
        let found = self.found_in_place(shared, member)?;
        let there = FileIdentity::of_entry(&found.1).ok()?;
        (!self.has_made(&there)).then_some(found)
    }

    // The journals go now unless `finish` was called, when a repair may still read them, or they are to be kept.
    fn complete_if_done(&mut self, shared: &Shared) -> crate::Result<()> {
        if !completes(self) {
            return Ok(());
        }
        restore_output_metadata(&self.directories)?;
        // Completing brings back no journal that closing has deleted.
        self.phase = match self.phase {
            Phase::Removed => Phase::Released,
            _ => Phase::Complete,
        };
        if !self.finished && !shared.keeps_journals() {
            self.release(shared)?;
        }
        remove_unused_dir(&shared.temporary);
        Ok(())
    }

    // Every byte of a volume that is kept or held.
    fn arrived(&self, id: VolumeId) -> RangeSet {
        let ledger = &self.volumes[id.index()].ledger;
        let mut arrived = ledger.received();
        arrived.extend(ledger.held().ranges());
        arrived.into()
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

    fn stopped_for_rest(&self) -> bool {
        self.stop.as_ref().is_some_and(is_for_extract_rest)
    }

    // Moves what is held in memory to the journals, for a restart; what fails to is fetched again.
    fn keep_held(&mut self) {
        if !self.phase.has_journals() {
            return;
        }
        for volume in &mut self.volumes {
            volume.ledger.keep_held();
        }
    }

    fn let_go(&mut self) {
        self.unfinished.clear();
        for volume in &mut self.volumes {
            volume.ledger.let_go_held();
        }
    }

    // Where an `extract_rest` lists what it puts in place, and where it stages that. Named by
    // the set's first volume, as sets can share a directory.
    fn rest_paths(&self, shared: &Shared, first: VolumeId) -> (PathBuf, PathBuf) {
        let set = self.volumes[first.index()].ledger.identity();
        (
            shared.admin.join(format!("{set}{EXTRACTED_SUFFIX}")),
            shared.temporary.join(format!("{set}{STAGED_SUFFIX}")),
        )
    }

    // Where the links of `volume` are made to compare with those found in place.
    fn link_scratch(&self, shared: &Shared, volume: VolumeId) -> PathBuf {
        let ledger = &self.volumes[volume.index()].ledger;
        shared
            .temporary
            .join(format!("{}{LINKS_SUFFIX}", ledger.identity()))
    }

    fn remove_rest(&self, shared: &Shared) -> io::Result<()> {
        for index in 0..self.volumes.len() {
            let volume = VolumeId::from_index(index);
            let (listed, staged) = self.rest_paths(shared, volume);
            remove_if_present(&listed)?;
            remove_dir_if_present(&staged)?;
            remove_dir_if_present(&self.link_scratch(shared, volume))?;
        }
        Ok(())
    }

    // By name, as an earlier run may have left some for members this one has not learned of.
    fn remove_temporaries(&self, shared: &Shared, of: impl Fn(VolumeId) -> bool) -> io::Result<()> {
        let journals: HashSet<String> = (0..self.volumes.len())
            .map(VolumeId::from_index)
            .filter(|&id| of(id))
            .map(|id| self.volumes[id.index()].ledger.identity())
            .collect();
        let entries = match once_gone(|| fs::read_dir(&shared.temporary)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let journal = name.to_str().and_then(|name| name.split_once('-'));
            if journal.is_some_and(|(journal, _)| journals.contains(journal)) {
                remove_if_present(&entry.path())?;
            }
        }
        Ok(())
    }

    // Whether the member of this name that is mapped whole and has yet to be put in place, if
    // there is one, and whether it has all its bytes.
    fn coming(&self, name: &[u8]) -> Option<(&MappedMember, bool)> {
        let mut named = self
            .known
            .iter()
            .filter(|member| member.ends && member.name == name);
        named.find_map(|member| match self.outputs.get(&member.id) {
            None => Some((member, false)),
            Some(output) => match output.state {
                OutputState::Writing => Some((member, false)),
                OutputState::Looking | OutputState::Verifying => Some((member, true)),
                OutputState::Failed(_) | OutputState::Linking | OutputState::Done(_) => None,
            },
        })
    }

    fn release(&mut self, shared: &Shared) -> io::Result<()> {
        self.remove_link_data()?;
        self.remove_rest(shared)?;
        // Not a stray volume's, which may be another set's.
        self.remove_temporaries(shared, |id| self.is_taken(id))?;
        self.unfinished.clear();
        for index in 0..self.volumes.len() {
            // Another extraction may have made a journal of the same name since the set's own went.
            let due = if self.is_taken(VolumeId::from_index(index)) {
                self.phase.has_journals()
            } else {
                self.closed
            };
            if due {
                self.volumes[index].ledger.release()?;
            }
        }
        self.phase = Phase::Released;
        remove_unused_dir(&shared.temporary);
        Ok(())
    }

    fn needed(&self) -> Vec<(VolumeId, Range<u64>)> {
        let of_set: HashSet<VolumeId> = self.of_set().collect();
        let mut needed = self.map.needed();
        needed.retain(|(id, _)| of_set.contains(id));
        needed
    }

    fn status(&self) -> MappedStatus {
        let members: Vec<MemberStatus> = self
            .known
            .iter()
            .map(|member| {
                let output = self.outputs.get(&member.id);
                let state = match output.map(|output| &output.state) {
                    Some(OutputState::Done(path)) => MemberState::Verified(path.clone()),
                    Some(OutputState::Failed(_)) => MemberState::Failed,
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
        let mut needed = self.needed();
        needed.extend(self.needed_by_rest());
        MappedStatus {
            state: SetState::of(self),
            members,
            family: self.map.family(),
            needed,
            stop: self.map.stop(),
            left_out: self.left_out(),
            held: self.held(),
            memory: self.memory(),
            rest: self.rest.as_ref().map(Rest::status),
        }
    }

    fn memory(&self) -> u64 {
        self.volumes
            .iter()
            .map(|volume| volume.ledger.memory())
            .sum()
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.phase.has_journals() {
            return Ok(());
        }
        for volume in &mut self.volumes {
            volume.ledger.flush()?;
        }
        Ok(())
    }
}

impl VolumeState {
    // Takes a write's member data for unplaceable where a claim is yet to be checked.
    fn hold_back(&self, segments: Vec<Segment>) -> Vec<Segment> {
        if self.ledger.is_checked() {
            return segments;
        }
        let mut held_back = Vec::new();
        for segment in segments {
            let Place::Member { member, offset } = segment.place else {
                held_back.push(segment);
                continue;
            };
            let whole = segment.start..segment.start + segment.len;
            for (part, unchecked) in self.ledger.unchecked_in(&whole).split(whole) {
                let place = match unchecked {
                    true => Place::Unknown,
                    false => Place::Member {
                        member,
                        offset: offset + (part.start - segment.start),
                    },
                };
                held_back.push(Segment {
                    start: part.start,
                    len: part.end - part.start,
                    place,
                });
            }
        }
        held_back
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
            Source::Rebuilt(..) => {
                return Err(io::Error::other(
                    "packed data that was let go of has no header",
                ))
            }
        }
    }
    Ok(())
}

fn journals_removed() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "the set is complete or closed and its journals are removed",
    )
}

fn removed() -> io::Error {
    io::Error::other("the extraction is closed and what it had written is deleted")
}

fn needs_offer(segment: &Segment) -> bool {
    matches!(segment.place, Place::Header | Place::Unknown)
}

fn slice_of<'d>(data: &'d [u8], offset: u64, segment: &Segment) -> &'d [u8] {
    let start = (segment.start - offset) as usize;
    &data[start..start + segment.len as usize]
}

fn stored_path(
    meta: &crate::ExtractedEntryMeta,
    family: crate::ArchiveFamily,
) -> crate::Result<Option<(Vec<u8>, PathBuf)>> {
    let rules = crate::filename::NameRules::host();
    let path = crate::extract_engine::member_output_path(meta, family, None, rules)
        .map_err(|error| crate::output_staging::refused_output(error, &meta.name))?;
    Ok(path.map(|(name, relative)| (name.into_owned(), relative)))
}

fn total_len(member: &MappedMember) -> u64 {
    member.parts.iter().map(|part| part.len).sum()
}

fn is_taken(error: &Error) -> bool {
    matches!(error, Error::Io(error) if error.kind == io::ErrorKind::AlreadyExists)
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

// What the placed records of a member's data are made from.
struct Placing {
    target: Target,
    parts: Vec<crate::volume_map::MemberPart>,
    // Goes into the CRC32 of each record; 0 for a member that isn't encrypted.
    key_mark: u32,
}

// A volume run of a member's data, where it is in the output and its CRC32.
struct Placed {
    volume: VolumeId,
    range: Range<u64>,
    at: u64,
    crc: u32,
}

impl Placing {
    // The volume runs that `bytes`, which go in the output at `at`, came from.
    fn pieces(&self, at: u64, bytes: &[u8]) -> io::Result<Vec<Placed>> {
        let pieces = member_pieces(&self.parts, at, bytes.len() as u64)?.into_iter();
        Ok(pieces
            .map(|(volume, offset, within)| Placed {
                volume,
                range: offset..offset + within.len() as u64,
                at: at + within.start as u64,
                crc: crc32(&bytes[within]),
            })
            .collect())
    }
}

#[cfg(feature = "encryption")]
mod cipher;

#[cfg(feature = "encryption")]
mod encrypted;

#[cfg(not(feature = "encryption"))]
#[path = "mapped_extraction/encrypted_unavailable.rs"]
mod encrypted;

mod files;
mod ledger;
mod links;
mod ranges;
mod rebuilt;
mod rest;
mod set_state;
mod set_walk;

#[cfg(all(test, feature = "write"))]
mod tests;
