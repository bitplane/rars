use crate::crc32::{crc32, crc32_combine};
use crate::extract_engine::{restore_output_metadata, ExtractedOutput};
use crate::output_staging::{publish_verified_output, OverwritePolicy, RenameCounters};
use crate::volume_map::{
    MappedMember, MemberChecksum, MemberId, Place, Segment, StopReason, VolumeId, VolumeMap,
};
use crate::Error;
use cipher::{CipherIo, Kept, MemberCipher};
use hold::{Data, Hold};
use journal::{Held, Journal, Record};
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
const LINK_SCRATCH: &str = "links";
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
    Verified(PathBuf),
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

/// A write that did not land: the volume range it was writing and why.
#[derive(Debug)]
#[non_exhaustive]
pub struct MappedWriteError {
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
    // Runs once, between a copy taking its bytes and writing them.
    #[cfg(test)]
    during_copy: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
    stop: Option<StopReason>,
    finished: bool,
    complete: bool,
    // The journals are deleted: on completion while volumes arrive, else on `close`.
    released: bool,
    // A stop no longer keeps the set open once `extract_rest` has extracted past it.
    extracted_rest: bool,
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
    kept: Held,
    // Bytes no header placed when they arrived.
    hold: Hold,
    // Member data whose output holds it.
    placed: RangeSet,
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
    // How many outputs before this one were given up for being misplaced. A write
    // that began into one of those finds this changed, and its bytes are held again.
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
    held: Vec<Range<u64>>,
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

// Work queued under the lock and done outside it.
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
            }),
        })
    }

    /// A volume named by `path`, whose file name names its journal; nothing is written at
    /// `path`. A journal left by an earlier run is replayed, which is how a restart carries on.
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
                kept: Held::default(),
                hold,
                placed: RangeSet::default(),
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
        let mut state = self.shared.lock();
        let _ = state.flush();
        state.status()
    }

    /// Says nothing more is coming, since a missing piece never arrives and older sets never mark their last volume.
    pub fn finish(&self) -> crate::Result<MappedStatus> {
        let mut state = self.shared.lock();
        state.flush()?;
        state.finished = true;
        drop(state);
        Shared::complete(&self.shared, true)?;
        Ok(self.shared.lock().status())
    }

    /// Extracts from the held bytes and journals what a permanent stop left unmapped, never reading what was mapped.
    pub fn extract_rest(&self) -> crate::Result<crate::ExtractedDir> {
        self.shared.lock().flush()?;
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
        for volume in &mut state.volumes {
            volume.hold.clear();
        }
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

// Reads `present` from the plain file at `path` through `volume`, then removes the file.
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
        let mut work = VecDeque::new();
        let mut verify = Vec::new();
        {
            let mut state = self.shared.lock();
            let volume = &mut state.volumes[self.id.index()];
            if volume.size.is_some() {
                return Err(Error::InvalidArgument("the volume's size is already set"));
            }
            volume.size = Some(size);
            // Headers already known may disagree, which stops the map now.
            state.map.set_size(self.id, size);
            state.learn(&self.shared, Vec::new(), &mut work, &mut verify);
        }
        self.shared
            .run(work, &mut verify)
            .map_err(|error| Error::from(error.error))?;
        self.shared.verify_all(verify);
        Ok(())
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
            // Another write completed the set and removed the journals this one was
            // using. Every member is in place, so nothing more is needed.
            Err(_) if self.shared.lock().released => Ok(()),
            wrote => wrote,
        }
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        let shared = &self.shared;
        let id = self.id;
        let len = data.len() as u64;
        let whole = offset..offset + len;
        let failed = |range: Range<u64>| move |error: io::Error| MappedWriteError { range, error };
        let mut work = VecDeque::new();
        let mut verify = Vec::new();
        let (segments, generations, large) = {
            let mut state = shared.lock();
            if state.released {
                // Every member is in place, so nothing more is needed.
                return Ok(());
            }
            let volume = &mut state.volumes[id.index()];
            volume.furthest = volume.furthest.max(whole.end);
            let mut segments = state.map.place(id, offset, len);
            if segments.iter().any(needs_offer) {
                for segment in segments.iter().filter(|segment| needs_offer(segment)) {
                    let bytes = slice_of(data, offset, segment);
                    state.offer(shared, id, segment.start, bytes, &mut work, &mut verify);
                }
                state.settle(shared, &mut work, &mut verify);
                segments = state.map.place(id, offset, len);
            }
            let generations: Vec<u64> = segments
                .iter()
                .map(|segment| state.generation(segment))
                .collect();
            let volume = &mut state.volumes[id.index()];
            let mut large = Vec::new();
            for run in journal_runs(&segments) {
                let bytes = &data[(run.start - offset) as usize..(run.end - offset) as usize];
                if let Some(slot) = volume
                    .journal_or_reserve(run.start, bytes, None)
                    .map_err(failed(whole.clone()))?
                {
                    large.push((run, slot));
                }
            }
            (segments, generations, large)
        };
        let mut landed = Vec::new();
        for (run, slot) in &large {
            let at = slot
                .write_bytes(
                    run.start,
                    &data[(run.start - offset) as usize..(run.end - offset) as usize],
                )
                .map_err(failed(run.clone()))?;
            landed.push((run.clone(), slot.order(), at));
        }
        let mut unplaced = Vec::new();
        for (segment, generation) in segments.iter().zip(generations) {
            let range = segment.start..segment.start + segment.len;
            match segment.place {
                Place::Member { member, offset: at } => {
                    let bytes = slice_of(data, offset, segment);
                    if !shared
                        .write_member((member, generation), at, bytes, Kept::No, &mut verify)
                        .map_err(failed(range))?
                    {
                        unplaced.push(segment);
                    }
                }
                Place::Unknown => unplaced.push(segment),
                _ => {}
            }
        }
        let mut serials = Vec::new();
        {
            let mut state = shared.lock();
            for (range, order, at) in landed {
                state.volumes[id.index()].landed(range, order, at, None);
            }
            for segment in unplaced {
                let range = segment.start..segment.start + segment.len;
                let volume = &mut state.volumes[id.index()];
                serials.push(
                    volume
                        .hold
                        .insert(range.start, slice_of(data, offset, segment).into()),
                );
                volume.parked.insert(range.clone());
                // Placed again under the lock: a range an offer made placeable after
                // this write placed it is copied out of the hold by this write.
                state.claim_placeable(id, range, &mut work);
            }
            state.settle(shared, &mut work, &mut verify);
        }
        let copied = shared.run(work, &mut verify);
        shared.spill(id, &serials);
        shared.verify_all(verify);
        // The last bytes of a set may be an end block after every member is in place.
        // A journal it fails to remove is tried again on the next write.
        let finished = shared.lock().finished;
        let _ = Shared::complete(shared, finished);
        copied
    }
}

// The runs of a write's headers and service data, which go into the journal.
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
        let reads = self.lock().sources(id, offset, buffer.len() as u64)?;
        for (range, source) in reads {
            let bytes = &mut buffer[(range.start - offset) as usize..(range.end - offset) as usize];
            match source {
                Source::File(file, at) => read_at(&file, bytes, at)?,
                Source::Memory(held, from) => {
                    bytes.copy_from_slice(&held[from..from + bytes.len()])
                }
                Source::Cipher(view, at) => self.read_encrypted(&view, at, bytes)?,
                Source::Zeros => bytes.fill(0),
            }
        }
        Ok(())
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
        for (volume, (id, archive)) in order.iter().enumerate() {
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
            archives: order.into_iter().map(|(_, archive)| archive).collect(),
            runs,
            partial,
        })
    }

    // The volumes read as archives, in set order.
    fn read_volumes(
        shared: &Arc<Self>,
        volumes: Vec<VolumeId>,
    ) -> crate::Result<Vec<(VolumeId, crate::Archive)>> {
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

    fn extract_options(&self) -> crate::ExtractDirOptions<'_> {
        let mut options = crate::ExtractDirOptions::default();
        options.read.password = self.password.as_ref().map(Password::bytes);
        options
    }

    // Completes the set if nothing more is due, making its links first.
    fn complete(shared: &Arc<Self>, finished: bool) -> crate::Result<()> {
        Self::link_if(shared, |state| {
            state.links_ready() && state.all_known() && state.at_end(finished)
        })?;
        shared.lock().complete_if_done(shared, finished)
    }

    // Makes the links waiting to be made, outside the state's lock, as reading them takes it.
    fn link_if(shared: &Arc<Self>, due: impl Fn(&State) -> bool) -> crate::Result<()> {
        if !due(&shared.lock()) {
            return Ok(());
        }
        let _linking = shared
            .linking
            .lock()
            .expect("mapped extraction lock poisoned");
        let (links, volumes) = {
            let state = shared.lock();
            if !due(&state) {
                return Ok(());
            }
            let links: Vec<MappedMember> = state
                .known
                .iter()
                .filter(|member| state.is(member.id, &OutputState::Linking))
                .cloned()
                .collect();
            let volumes = (0..state.volumes.len())
                .map(VolumeId::from_index)
                .filter(|&id| state.map.position(id).is_some())
                .collect();
            (links, volumes)
        };
        let (ids, archives): (Vec<_>, Vec<_>) =
            Self::read_volumes(shared, volumes)?.into_iter().unzip();
        for link in links {
            let made = shared.make_link(&link, &ids, &archives);
            let mut state = shared.lock();
            let (now, event) = match made {
                Ok(path) => (
                    OutputState::Done(path.clone()),
                    path.map(|path| MappedEvent::MemberVerified {
                        member: link.id,
                        path,
                    }),
                ),
                Err(error) => (
                    OutputState::Failed,
                    Some(MappedEvent::MemberFailed {
                        member: link.id,
                        reason: MemberFailure::Output(error),
                    }),
                ),
            };
            state.outputs.entry(link.id).or_default().state = now;
            state.events.extend(event);
        }
        Ok(())
    }

    // Makes `link` as extraction to a directory does; `None` when that leaves it out.
    fn make_link(
        &self,
        link: &MappedMember,
        ids: &[VolumeId],
        archives: &[crate::Archive],
    ) -> crate::Result<Option<PathBuf>> {
        let (made, ordinal, stored) = {
            let state = self.lock();
            if state.gives_way(link)? {
                return Ok(None);
            }
            // The map parses a volume's headers in order, so its members are the archive's.
            let ordinal = state
                .known
                .iter()
                .filter(|member| {
                    member.id.volume() == link.id.volume()
                        && member.id.header_offset() < link.id.header_offset()
                })
                .count();
            (state.made(), ordinal, state.stored_path(link)?)
        };
        let volume = ids.iter().position(|&id| id == link.id.volume());
        let run = volume.and_then(|volume| {
            let first_file = archives[volume]
                .members()
                .enumerate()
                .filter(|(_, member)| !member.meta.is_split_before)
                .nth(ordinal)?
                .0;
            Some(crate::volume_extract::VolumeSelection {
                volume,
                first_file,
                members: 1,
            })
        });
        let run = run.ok_or(Error::InvalidHeader("a link's header is gone"))?;
        let extract = |dir: &Path| {
            crate::extract_dir::extract_volume_runs_to_dir(
                archives,
                dir,
                &self.extract_options(),
                &[run],
                &made,
            )
            .map(|extracted| extracted.paths.into_iter().next())
        };
        if let Some((_, stored)) = stored {
            let destination = self.link_path(&stored)?;
            // A run that made it before a restart left no word of it but the link itself.
            if fs::symlink_metadata(&destination).is_ok() {
                let scratch = self.temporary.join(LINK_SCRATCH);
                let same =
                    matches!(extract(&scratch), Ok(Some(made)) if same_link(&made, &destination));
                let _ = fs::remove_dir_all(&scratch);
                if same {
                    return Ok(Some(destination));
                }
            }
        }
        extract(&self.out_dir)
    }

    // A link's path on disk, which unlike any other member's may be a symbolic link already.
    fn link_path(&self, stored: &Path) -> crate::Result<PathBuf> {
        let parent = stored.parent().filter(|parent| parent != &Path::new(""));
        let parent = match parent {
            Some(parent) => crate::filename::checked_output_path(&self.out_dir, parent)?,
            None => self.out_dir.clone(),
        };
        Ok(parent.join(stored.file_name().unwrap_or_default()))
    }

    // Takes a journal's records in: bytes as received, and the member data a run before
    // a restart placed, trusted once its output still holds it.
    fn replay(&self, id: VolumeId, records: Vec<(u64, Record)>) -> crate::Result<()> {
        let mut work = VecDeque::new();
        let mut verify = Vec::new();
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
            state.settle(self, &mut work, &mut verify);
            let parked = state.volumes[id.index()].parked.ranges();
            for range in parked {
                state.claim_placeable(id, range, &mut work);
            }
            state.place_claims(id, None, &mut work);
        }
        self.run(work, &mut verify)
            .map_err(|error| Error::from(error.error))?;
        self.verify_all(verify);
        Ok(())
    }

    // Writes packed data of `output`'s member at `at`; false when that output has
    // been given up since it was placed, and the bytes are to be placed again.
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
        let (file, parts) = {
            let mut state = self.lock();
            if !state.is_current(output) {
                return Ok(false);
            }
            let parts = state.member(member).map(|mapped| mapped.parts.clone());
            (state.output_file(self, member, true)?, parts)
        };
        let Some(file) = file else {
            return Ok(true);
        };
        let wrote =
            self.write_member_file(output, &file, &parts.unwrap_or_default(), at, bytes, verify);
        if wrote.is_err() {
            self.lock().writer_done(output);
        }
        wrote
    }

    fn write_member_file(
        &self,
        output: Target,
        file: &File,
        parts: &[crate::volume_map::MemberPart],
        at: u64,
        bytes: &[u8],
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        write_all_at(file, bytes, at)?;
        let crc = crc32(bytes);
        self.claim(output, parts, at, bytes, Some(crc))?;
        let mut state = self.lock();
        if !state.is_current(output) {
            return Ok(false);
        }
        state.record(output.0, at..at + bytes.len() as u64, Some(crc), verify);
        Ok(true)
    }

    // Queues a placed record for each volume run `bytes`, now in `output` at `at`, came from.
    fn claim(
        &self,
        output: Target,
        parts: &[crate::volume_map::MemberPart],
        at: u64,
        bytes: &[u8],
        crc: Option<u32>,
    ) -> io::Result<()> {
        let pieces = member_pieces(parts, at, bytes.len() as u64)?;
        let whole = pieces.len() == 1;
        let crcs: Vec<u32> = pieces
            .iter()
            .map(|(_, _, within)| match crc {
                Some(crc) if whole => crc,
                _ => crc32(&bytes[within.clone()]),
            })
            .collect();
        let mut state = self.lock();
        if !state.is_current(output) {
            return Ok(());
        }
        for ((volume, offset, within), crc) in pieces.into_iter().zip(crcs) {
            let volume = &mut state.volumes[volume.index()];
            let range = offset..offset + within.len() as u64;
            volume.journal.queue_placed(range.clone(), crc);
            volume.placed.insert(range);
            volume.journal.flush_full()?;
        }
        Ok(())
    }

    // Appends volume bytes `start..` to the journal. Bytes from the hold insert
    // `from` go in only while it still holds them, so a newer write is never overwritten.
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

    // Moves what the inserts `serials` still hold in memory to the spill file, while
    // the set holds more in memory than its budget. A spill that fails stays in memory.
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
                let output = state.outputs.entry(member).or_default();
                if !matches!(output.state, OutputState::Done(_)) {
                    output.state = OutputState::Failed;
                    state
                        .events
                        .push(MappedEvent::MemberFailed { member, reason });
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
        };
        if let Some(given_up) = &view.given_up {
            let cipher = given_up.cipher.get_or_init(|| {
                let (keys, iv) = self.member_keys(&view.member).ok()?;
                let mut cipher =
                    MemberCipher::new(Some(keys), iv, view.member.size, &given_up.decrypted);
                for range in &given_up.held {
                    cipher.mark_held(range.clone());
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

    // Fills `buffer`, which starts at volume offset `start`, from held and journal `sources`.
    fn read_held(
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

    fn run(
        &self,
        mut work: VecDeque<Work>,
        verify: &mut Vec<MemberId>,
    ) -> Result<(), MappedWriteError> {
        while let Some(item) = work.pop_front() {
            match item {
                Work::Copy { volume, range } => self.copy(volume, range, &mut work, verify)?,
                Work::Claim { volume, claim } => self.check_claim(volume, claim, &mut work, verify),
            }
        }
        Ok(())
    }

    // Writes a parked range out: member data into outputs, and headers and service data
    // still held into the journal. What it took from the hold is let go once written.
    fn copy(
        &self,
        volume: VolumeId,
        range: Range<u64>,
        work: &mut VecDeque<Work>,
        verify: &mut Vec<MemberId>,
    ) -> Result<(), MappedWriteError> {
        let mut pos = range.start;
        while pos < range.end {
            let end = range.end.min(pos + COPY_CHUNK);
            let failed =
                |range: Range<u64>| move |error: io::Error| MappedWriteError { range, error };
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
                let segments = state.map.place(volume, pos, end - pos);
                let generations: Vec<u64> = segments
                    .iter()
                    .map(|segment| state.generation(segment))
                    .collect();
                (sources, held, segments, generations)
            };
            let mut bytes = vec![0; (end - pos) as usize];
            self.read_held(&sources, pos, &mut bytes)
                .map_err(failed(pos..end))?;
            #[cfg(test)]
            {
                let during = self.during_copy.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
            }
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
            for (segment, generation) in segments.iter().zip(generations) {
                let part = segment.start..segment.start + segment.len;
                match segment.place {
                    Place::Unknown => {
                        unplaced.push(part);
                        continue;
                    }
                    Place::Member { member, offset } => {
                        // Bytes from the journal are kept there already; held ones are not.
                        let kept = if from_hold(&part).is_empty() {
                            Kept::Yes
                        } else {
                            Kept::No
                        };
                        if !self
                            .write_member(
                                (member, generation),
                                offset,
                                slice_of(&bytes, pos, segment),
                                kept,
                                verify,
                            )
                            .map_err(failed(part.clone()))?
                        {
                            unplaced.push(part);
                            continue;
                        }
                    }
                    _ => {
                        for (run, serial) in from_hold(&part) {
                            let run_bytes =
                                &bytes[(run.start - pos) as usize..(run.end - pos) as usize];
                            self.journal_bytes(volume, run.start, run_bytes, Some(serial))
                                .map_err(failed(run.clone()))?;
                        }
                    }
                }
                written.push(part);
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
                state.claim_placeable(volume, part, work);
            }
            drop(state);
            pos = end;
        }
        Ok(())
    }

    // Trusts a replayed claim if its output still holds the bytes it records, and
    // otherwise falls back on what the journal held there before it.
    fn check_claim(
        &self,
        id: VolumeId,
        claim: Claim,
        work: &mut VecDeque<Work>,
        verify: &mut Vec<MemberId>,
    ) {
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
                return self.fall_back(id, &claim, work);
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
                state.volumes[id.index()].placed.insert(claim.range.clone());
                return;
            }
            let file = state.output_file(self, member, false);
            if matches!(file, Ok(None)) && !state.looked.contains(&member) {
                // Its output may have been finalised before the restart, which is
                // known once its last part is: until then the claim waits.
                state.volumes[id.index()].claims.push(claim);
                return;
            }
            (file, encrypted)
        };
        drop(guard);
        let Ok(Some(file)) = file else {
            return self.fall_back(id, &claim, work);
        };
        let mut bytes = vec![0; len as usize];
        let held = read_at(&file, &mut bytes, at).is_ok() && crc32(&bytes) == claim.crc;
        let range = at..at + len;
        {
            let mut state = self.lock();
            if !state.is_current(target) {
                // What it claims went with the output, wherever the map places it now.
                drop(state);
                return self.fall_back(id, &claim, work);
            }
            if held {
                state.volumes[id.index()].placed.insert(claim.range.clone());
            }
            if !held {
                state.writer_done(target);
            } else if let Some(end) = encrypted {
                state.writer_done(target);
                let decrypted = at..end;
                state.record_encrypted(
                    member,
                    range.clone(),
                    None,
                    std::slice::from_ref(&decrypted),
                    verify,
                );
            } else {
                state.record(member, range.clone(), Some(claim.crc), verify);
            }
        }
        if !held {
            return self.fall_back(id, &claim, work);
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
            self.fall_back(id, &claim, work);
        }
    }

    // Parks again what the journal held under a claim, so it is copied as any parked range is.
    fn fall_back(&self, id: VolumeId, claim: &Claim, work: &mut VecDeque<Work>) {
        let mut state = self.lock();
        for range in &claim.fallback {
            state.volumes[id.index()].parked.insert(range.clone());
            state.claim_placeable(id, range.clone(), work);
        }
    }

    fn verify_all(&self, mut verify: Vec<MemberId>) {
        while let Some(member) = verify.pop() {
            let again = self.verify(member);
            verify.extend(again);
        }
    }

    // Checks a complete member and puts it in place; returns it again when
    // it was written to meanwhile.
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
            Ok(true) if mapped.is_link => {
                output.file = None;
                output.state = OutputState::Linking;
            }
            Ok(true) => {
                output.file = None;
                drop(file);
                let placed = state.finalise(self, &mapped);
                let output = state.outputs.entry(member).or_default();
                match placed {
                    Ok(path) => {
                        output.state = OutputState::Done(path.clone());
                        if let Some(path) = path {
                            state
                                .events
                                .push(MappedEvent::MemberVerified { member, path });
                        }
                    }
                    Err(error) => {
                        output.state = OutputState::Failed;
                        state.events.push(MappedEvent::MemberFailed {
                            member,
                            reason: MemberFailure::Output(error),
                        });
                    }
                }
            }
            Ok(false) => {
                output.state = OutputState::Failed;
                state.events.push(MappedEvent::MemberFailed {
                    member,
                    reason: MemberFailure::Checksum,
                });
            }
            Err(_) if mapped.checksum_mac.is_some() && self.password.is_none() => {
                output.state = OutputState::Failed;
                state.events.push(MappedEvent::MemberFailed {
                    member,
                    reason: MemberFailure::Password,
                });
            }
            Err(error) => {
                output.state = OutputState::Failed;
                state.events.push(MappedEvent::MemberFailed {
                    member,
                    reason: MemberFailure::Output(error.into()),
                });
            }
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

    // Whether the output of this generation is still the member's.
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

    // Offers `bytes` to the map and queues what that makes placeable.
    fn offer(
        &mut self,
        shared: &Shared,
        id: VolumeId,
        offset: u64,
        bytes: &[u8],
        work: &mut VecDeque<Work>,
        verify: &mut Vec<MemberId>,
    ) {
        let changed = self.map.offer(id, offset, bytes);
        self.learn(shared, changed, work, verify);
    }

    // Offers what the map needs from bytes already held or journaled, until it needs none of them.
    fn settle(&mut self, shared: &Shared, work: &mut VecDeque<Work>, verify: &mut Vec<MemberId>) {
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
                self.learn(shared, changed, work, verify);
                offered = true;
            }
            if !offered {
                return;
            }
        }
    }

    // Gives up each output holding data at offsets a corrected volume position moved.
    // Its bytes are held again, read from the file it was, until they are placed. Returns their ranges.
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
                let held = old.parts.iter().flat_map(|part| {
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
                        held: held.collect(),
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
                    volume.placed.remove(span.clone());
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

    // Queues the parked ranges `changed` makes placeable, and notes a stop or resume.
    fn learn(
        &mut self,
        shared: &Shared,
        changed: Vec<(VolumeId, Range<u64>)>,
        work: &mut VecDeque<Work>,
        verify: &mut Vec<MemberId>,
    ) {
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
                self.claim_placeable(id, parked, work);
            }
            self.place_claims(id, Some(&range), work);
        }
        let stop = self.map.stop();
        if stop != self.stop {
            match &stop {
                Some(reason) => self.events.push(MappedEvent::Stopped(reason.clone())),
                None => self.events.push(MappedEvent::Resumed),
            }
            self.stop = stop;
        }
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
        if self.looked.len() > looked {
            for index in 0..self.volumes.len() {
                self.place_claims(VolumeId::from_index(index), None, work);
            }
        }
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
            verify.push(member);
        }
    }

    fn grow_reservations(&mut self, shared: &Shared) {
        for (member, output) in &mut self.outputs {
            if let Some(&index) = self.by_id.get(member) {
                if output.state == OutputState::Writing {
                    output.reserve_to(shared, covered_len(&self.known[index]));
                }
            }
        }
    }

    fn member(&self, member: MemberId) -> Option<&MappedMember> {
        self.by_id.get(&member).map(|&index| &self.known[index])
    }

    // Takes the parts of a parked range that are placeable out of `parked`, queuing
    // the member data among them, and the held headers and service data, to be copied.
    fn claim_placeable(&mut self, id: VolumeId, range: Range<u64>, work: &mut VecDeque<Work>) {
        for segment in self.map.place(id, range.start, range.end - range.start) {
            let part = segment.start..segment.start + segment.len;
            let volume = &mut self.volumes[id.index()];
            match segment.place {
                Place::Unknown => {}
                Place::Member { .. } => {
                    volume.parked.remove(part.clone());
                    work.push_back(Work::Copy {
                        volume: id,
                        range: part,
                    });
                }
                _ => {
                    volume.parked.remove(part.clone());
                    for held in volume.hold.covered(&part) {
                        work.push_back(Work::Copy {
                            volume: id,
                            range: held,
                        });
                    }
                }
            }
        }
    }

    // Queues the replayed claims of a volume, those overlapping `within` if given, that the map now places.
    fn place_claims(
        &mut self,
        id: VolumeId,
        within: Option<&Range<u64>>,
        work: &mut VecDeque<Work>,
    ) {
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
                work.push_back(Work::Claim { volume: id, claim });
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

    // The member's output file, opened under its temporary name, and created if
    // `create`; `None` once it is in place, or when it is missing and not created.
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
        let covered = covered_len(&self.known[*index]);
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

    // Notes a write of `range` of a member's contents, with its CRC32 when known,
    // and queues the member to verify once complete.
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
        let Some(&index) = self.by_id.get(&member) else {
            return;
        };
        let mapped = &self.known[index];
        let output = self.outputs.get_mut(&member).expect("inserted above");
        if let Some(volume) = failed_part(mapped, output) {
            if output.state == OutputState::Writing {
                output.state = OutputState::Failed;
                self.events.push(MappedEvent::MemberFailed {
                    member,
                    reason: MemberFailure::PartChecksum { volume },
                });
            }
        }
        let output = self.outputs.get_mut(&member).expect("inserted above");
        match output.state {
            OutputState::Verifying => output.dirty = true,
            OutputState::Writing | OutputState::Failed if is_complete(mapped, Some(output)) => {
                output.state = OutputState::Verifying;
                verify.push(member);
            }
            _ => {}
        }
    }

    // Notes ciphertext `range` of an encrypted member arriving, with its CRC32
    // when known, and the blocks it let decrypt.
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
        let Some(&index) = self.by_id.get(&member) else {
            return;
        };
        let mapped = &self.known[index];
        let output = self.outputs.get_mut(&member).expect("inserted above");
        if let Some(volume) = failed_part(mapped, output) {
            if output.state == OutputState::Writing {
                output.state = OutputState::Failed;
                self.events.push(MappedEvent::MemberFailed {
                    member,
                    reason: MemberFailure::PartChecksum { volume },
                });
            }
        }
        let output = self.outputs.get_mut(&member).expect("inserted above");
        match output.state {
            OutputState::Verifying if !decrypted.is_empty() => output.dirty = true,
            OutputState::Writing | OutputState::Failed
                if !decrypted.is_empty() && is_complete(mapped, Some(output)) =>
            {
                output.state = OutputState::Verifying;
                verify.push(member);
            }
            _ => {}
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

    // Once every member is in place and the set is known to end, or `finished` says
    // nothing more is coming and nothing is needed, gives directories their times. The
    // journals go now unless `finish` was called, when a repair may still read them.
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
        (self.extracted_rest || self.map.stop().is_none())
            && (self.set_ends() || (finished && (self.extracted_rest || self.missing().is_empty())))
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

    // Whether links wait to be made, and on no other member known whole.
    fn links_ready(&self) -> bool {
        let linking = |member: &MappedMember| self.is(member.id, &OutputState::Linking);
        self.known.iter().any(linking)
            && self
                .known
                .iter()
                .all(|member| !member.ends || linking(member) || self.is_done(member.id))
    }

    // Where each member put in place is, by its stored path.
    fn made(&self) -> Vec<(PathBuf, PathBuf)> {
        self.known
            .iter()
            .filter_map(|member| {
                let OutputState::Done(Some(path)) = &self.outputs.get(&member.id)?.state else {
                    return None;
                };
                let (_, relative) = self.stored_path(member).ok()??;
                Some((relative, path.clone()))
            })
            .collect()
    }

    // Whether a later member is stored under `link`, which extraction then replaces with a directory.
    fn gives_way(&self, link: &MappedMember) -> crate::Result<bool> {
        let Some((_, path)) = self.stored_path(link)? else {
            return Ok(false);
        };
        let later = self.known.iter().skip(self.by_id[&link.id] + 1);
        Ok(later
            .filter_map(|member| Some((member, self.stored_path(member).ok()??.1)))
            .any(|(member, stored)| {
                stored.starts_with(&path) && (member.is_directory || stored != path)
            }))
    }

    fn remove_link_data(&mut self) -> io::Result<()> {
        for member in self.known.iter().filter(|member| member.is_link) {
            if let Some(output) = self.outputs.get_mut(&member.id) {
                output.file = None;
                if let Some(path) = &output.path {
                    remove_if_present(path)?;
                }
            }
        }
        Ok(())
    }

    fn release(&mut self, shared: &Shared) -> io::Result<()> {
        self.remove_link_data()?;
        for volume in &mut self.volumes {
            volume.hold.clear();
            volume.journal.remove()?;
        }
        self.released = true;
        let _ = fs::remove_dir(&shared.temporary);
        Ok(())
    }

    // What the map needs inside the volumes as received, leaving out the header it
    // looks for past the end of a volume no end block ends.
    fn missing(&self) -> Vec<(VolumeId, Range<u64>)> {
        self.map
            .needed()
            .into_iter()
            .filter(|(id, range)| {
                let volume = &self.volumes[id.index()];
                range.start < volume.size.unwrap_or(volume.furthest)
            })
            .collect()
    }

    // Whether every volume up to the last is placed and its headers all known.
    fn set_ends(&self) -> bool {
        let Some(last) = self.map.last_volume() else {
            return false;
        };
        let Some(count) = self.map.position(last) else {
            return false;
        };
        let mut positions = vec![false; count as usize + 1];
        for index in 0..self.volumes.len() {
            let id = VolumeId::from_index(index);
            if let Some(position) = self.map.position(id) {
                if position <= count && self.map.archive(id).is_some() {
                    positions[position as usize] = true;
                }
            }
        }
        positions.into_iter().all(|placed| placed)
    }

    fn status(&self) -> MappedStatus {
        let members: Vec<MemberStatus> = self
            .known
            .iter()
            .map(|member| {
                let output = self.outputs.get(&member.id);
                let state = match output.map(|output| &output.state) {
                    Some(OutputState::Done(Some(path))) => MemberState::Verified(path.clone()),
                    Some(OutputState::Done(None)) => MemberState::Verified(PathBuf::new()),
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
        let needs_repair = matches!(stop, Some(StopReason::HeaderChecksum { .. }))
            || members
                .iter()
                .any(|member| member.state == MemberState::Failed)
            || (self.finished
                && (!self.missing().is_empty()
                    || members
                        .iter()
                        .any(|member| !matches!(member.state, MemberState::Verified(_)))));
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
        for range in volume.placed.ranges() {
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
    // Queues a bytes record, or reserves room for one too big to queue. Bytes from
    // the hold insert `from` are left out once it no longer holds all of them.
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

    // Notes volume bytes `range` kept in the journal from `at`, by a record placed at
    // `order`. Fresh bytes replace what is held there; copied ones only their own insert.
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

// The length of its packed data.
fn total_len(member: &MappedMember) -> u64 {
    member.parts.iter().map(|part| part.len).sum()
}

// Its output's length: ciphertext is padded to a whole block past it.
fn contents_len(member: &MappedMember) -> u64 {
    if member.encryption.is_some() {
        member.size
    } else {
        total_len(member)
    }
}

// How far its known parts reach, which unlike its declared size a poster can't inflate.
fn covered_len(member: &MappedMember) -> u64 {
    let reach = member.parts.iter().map(|part| part.offset + part.len).max();
    reach.unwrap_or(0).min(member.size)
}

// Apple's call allocates all of `0..to` again on each call, so it reserves only new outputs.
const RESERVATION_GROWS: bool = cfg!(any(target_os = "linux", target_os = "android"));

// Never zero-fills: the raw syscall, not `posix_fallocate`'s fallback.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn reserve_space(file: &File, from: u64, to: u64) -> io::Result<()> {
    use rustix::fs::FallocateFlags;
    Ok(rustix::fs::fallocate(
        file,
        FallocateFlags::KEEP_SIZE,
        from,
        to - from,
    )?)
}

#[cfg(target_vendor = "apple")]
fn reserve_space(file: &File, _from: u64, to: u64) -> io::Result<()> {
    Ok(rustix::fs::fallocate(
        file,
        rustix::fs::FallocateFlags::empty(),
        0,
        to,
    )?)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn reserve_space(_file: &File, _from: u64, _to: u64) -> io::Result<()> {
    Ok(())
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

// Whether two entries are one symbolic link's target, or one file's contents.
fn same_link(one: &Path, other: &Path) -> bool {
    match (fs::read_link(one), fs::read_link(other)) {
        (Ok(one), Ok(other)) => return one == other,
        (Err(_), Err(_)) => {}
        _ => return false,
    }
    let same = || -> io::Result<bool> {
        let (one, other) = (File::open(one)?, File::open(other)?);
        let (len, other_len) = (one.metadata()?.len(), other.metadata()?.len());
        if len != other_len || !other.metadata()?.is_file() {
            return Ok(false);
        }
        let mut pos = 0;
        while pos < len {
            let take = (len - pos).min(COPY_CHUNK) as usize;
            let mut chunks = (vec![0; take], vec![0; take]);
            read_at(&one, &mut chunks.0, pos)?;
            read_at(&other, &mut chunks.1, pos)?;
            if chunks.0 != chunks.1 {
                return Ok(false);
            }
            pos += take as u64;
        }
        Ok(true)
    };
    same().unwrap_or(false)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn write_all_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, offset)
}

#[cfg(windows)]
fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let written = file.seek_write(bytes, offset)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
        offset += written as u64;
    }
    Ok(())
}

// Fills `buffer` from `offset`, with zeros past the end of the file.
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(
            file,
            &mut buffer[filled..],
            offset + filled as u64,
        );
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(
            file,
            &mut buffer[filled..],
            offset + filled as u64,
        );
        match read {
            Ok(0) => {
                buffer[filled..].fill(0);
                return Ok(());
            }
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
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

// An encrypted member's ciphertext in the journals, by the volume runs its parts take.
struct MemberIo<'s> {
    shared: &'s Shared,
    target: Target,
    parts: Vec<crate::volume_map::MemberPart>,
    output: Option<Arc<File>>,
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
                self.shared.claim(self.target, &self.parts, at, bytes, None)
            }
            None => Ok(()),
        }
    }
}

// A volume read through the mapping, for reading it as an archive.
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

// Disjoint, non-touching ranges.
#[derive(Debug, Default, Clone)]
struct RangeSet(BTreeMap<u64, u64>);

impl RangeSet {
    fn insert(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut start = range.start;
        let mut end = range.end;
        let touching: Vec<u64> = self
            .0
            .range(..=end)
            .filter(|(_, &stop)| stop >= start)
            .map(|(&from, _)| from)
            .collect();
        for from in touching {
            let stop = self.0.remove(&from).expect("listed above");
            start = start.min(from);
            end = end.max(stop);
        }
        self.0.insert(start, end);
    }

    fn remove(&mut self, range: Range<u64>) {
        let cut: Vec<(u64, u64)> = self
            .0
            .range(..range.end)
            .filter(|(_, &stop)| stop > range.start)
            .map(|(&from, &stop)| (from, stop))
            .collect();
        for (from, stop) in cut {
            self.0.remove(&from);
            if from < range.start {
                self.0.insert(from, range.start);
            }
            if stop > range.end {
                self.0.insert(range.end, stop);
            }
        }
    }

    fn overlaps(&self, range: &Range<u64>) -> bool {
        self.0
            .range(..range.end)
            .next_back()
            .is_some_and(|(_, &stop)| stop > range.start)
    }

    fn overlapping(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        self.0
            .range(..range.end)
            .filter(|(_, &stop)| stop > range.start)
            .map(|(&from, &stop)| from.max(range.start)..stop.min(range.end))
            .collect()
    }

    fn covers(&self, range: Range<u64>) -> bool {
        range.is_empty()
            || self
                .0
                .range(..=range.start)
                .next_back()
                .is_some_and(|(_, &stop)| stop >= range.end)
    }

    // `range` cut where the set starts or stops covering it, each piece with whether it is covered.
    fn split(&self, range: Range<u64>) -> Vec<(Range<u64>, bool)> {
        let mut pieces = Vec::new();
        let mut pos = range.start;
        for held in self.overlapping(&range) {
            if pos < held.start {
                pieces.push((pos..held.start, false));
            }
            pos = held.end;
            pieces.push((held, true));
        }
        if pos < range.end {
            pieces.push((pos..range.end, false));
        }
        pieces
    }

    // The run held from `start`, cut at `end`.
    fn run_from(&self, start: u64, end: u64) -> Option<Range<u64>> {
        let (_, &stop) = self.0.range(..=start).next_back()?;
        (stop > start).then(|| start..stop.min(end))
    }

    fn ranges(&self) -> Vec<Range<u64>> {
        self.0.iter().map(|(&from, &stop)| from..stop).collect()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn len(&self) -> u64 {
        self.0.iter().map(|(from, stop)| stop - from).sum()
    }
}

#[path = "mapped_cipher.rs"]
mod cipher;

#[path = "mapped_hold.rs"]
mod hold;

#[path = "mapped_journal.rs"]
mod journal;

#[cfg(all(test, feature = "write"))]
#[path = "mapped_extraction_tests.rs"]
mod tests;
