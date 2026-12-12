use crate::crc32::{crc32, crc32_combine};
use crate::extract_engine::{restore_output_metadata, ExtractedOutput};
use crate::output_staging::{publish_verified_output, OverwritePolicy, RenameCounters};
use crate::volume_map::{
    MappedMember, MemberChecksum, MemberId, Place, Segment, StopReason, VolumeId, VolumeMap,
};
use crate::Error;
use cipher::{CipherIo, Kept, MemberCipher};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

// Under the output directory, so a verified output is renamed into place without crossing a filesystem.
const TEMPORARY_DIR: &str = ".rars-mapped";
const COPY_CHUNK: u64 = 1 << 20;
// How far past a needed run of zeros a restart looks for the rest of the header they end.
const ZERO_TAIL: u64 = 64;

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
    /// The volume map stopped placing; bytes past the stop are kept in the volume files.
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
    /// Its data is kept in the volume files, for a restart with the password.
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
    /// Every member is in place and the volume files are gone.
    pub complete: bool,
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

struct Shared {
    out_dir: PathBuf,
    temporary: PathBuf,
    password: Option<Password>,
    #[cfg(feature = "encryption")]
    keys: crate::key_cache::KeyCache,
    // Taken before `state`, never while holding it.
    ciphers: Mutex<HashMap<MemberId, Arc<Mutex<MemberCipher>>>>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    map: VolumeMap,
    volumes: Vec<VolumeFile>,
    outputs: BTreeMap<MemberId, Output>,
    known: Vec<MappedMember>,
    by_id: HashMap<MemberId, usize>,
    // Members whose temporary name has been looked for, so a restart finds their outputs.
    looked: std::collections::HashSet<MemberId>,
    events: Vec<MappedEvent>,
    stop: Option<StopReason>,
    finished: bool,
    complete: bool,
    // A stop no longer keeps the set open once `extract_rest` has extracted past it.
    extracted_rest: bool,
    renames: RenameCounters,
    directories: Vec<ExtractedOutput>,
}

struct VolumeFile {
    path: PathBuf,
    file: Option<Arc<File>>,
    size: Option<u64>,
    furthest: u64,
    // Bytes held in the volume file.
    received: RangeSet,
    // Received bytes not placeable when registered, and not copied out since.
    parked: RangeSet,
    // Received bytes a restart took from where the filesystem says data is, which may be holes.
    guessed: RangeSet,
}

#[derive(Default)]
struct Output {
    path: Option<PathBuf>,
    file: Option<Arc<File>>,
    written: RangeSet,
    // The CRC32 of each write by member offset, while no two overlap.
    crcs: Option<BTreeMap<u64, (u64, u32)>>,
    // Found under its temporary name, so verified at `finish` whatever its coverage says.
    restarted: bool,
    // `written` may claim bytes never written, from where the filesystem says data is.
    approximate: bool,
    checked_parts: usize,
    state: OutputState,
    // Written to while it was being verified.
    dirty: bool,
    // Writes holding its file between opening it and recording what they wrote.
    writers: usize,
}

#[derive(Default, Clone, PartialEq, Eq)]
enum OutputState {
    #[default]
    Writing,
    Verifying,
    Failed,
    Done(Option<PathBuf>),
}

// Where a run of volume bytes is read back from: a file at an offset, an encrypted member's ciphertext, or nowhere yet.
enum Source {
    File(Arc<File>, u64),
    Cipher(MemberId, u64),
    Zeros,
}

struct Unmapped {
    // The volumes in set order, read from their files.
    archives: Vec<crate::Archive>,
    // The runs of members the map did not place: those it does not know, and those it knows only part of.
    runs: Vec<crate::volume_extract::VolumeSelection>,
    // The members it knows only part of, whose outputs are dropped once extracted.
    partial: Vec<MemberId>,
}

// A volume range to copy into outputs; `merge` keeps output bytes already written.
struct Copy {
    volume: VolumeId,
    range: Range<u64>,
    merge: bool,
}

impl MappedExtraction {
    /// A mapped extraction whose outputs go into `out_dir`, created if missing.
    pub fn new(out_dir: impl AsRef<Path>) -> crate::Result<Self> {
        Self::open(out_dir.as_ref(), None)
    }

    /// As [`new`](Self::new), decrypting encrypted members with `password`.
    pub fn with_password(out_dir: impl AsRef<Path>, password: &[u8]) -> crate::Result<Self> {
        Self::open(out_dir.as_ref(), Some(password))
    }

    fn open(out_dir: &Path, password: Option<&[u8]>) -> crate::Result<Self> {
        let out_dir = out_dir.to_path_buf();
        fs::create_dir_all(&out_dir)?;
        let temporary = crate::filename::checked_output_path(&out_dir, Path::new(TEMPORARY_DIR))?;
        match fs::create_dir(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && temporary.is_dir() => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            shared: Arc::new(Shared {
                out_dir,
                temporary,
                password: password.map(Password::new),
                #[cfg(feature = "encryption")]
                keys: crate::key_cache::KeyCache::default(),
                ciphers: Mutex::default(),
                state: Mutex::new(State::default()),
            }),
        })
    }

    /// A volume at `path`; a file already there is taken as received, which is how a restart or adoption carries on.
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
        let existed = path.exists();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let len = file.metadata()?.len();
        let (received, guessed) = match (existed, present) {
            (_, Some(present)) => (present.to_vec(), false),
            (true, None) => (data_regions(&file)?, true),
            (false, None) => (Vec::new(), false),
        };
        if let Some(size) = size {
            if len < size {
                file.set_len(size)?;
            }
        }
        let id = {
            let mut state = self.shared.lock();
            let id = state.map.add_volume(hint.as_deref());
            if let Some(size) = size {
                state.map.set_size(id, size);
            }
            state.volumes.push(VolumeFile {
                path,
                file: Some(Arc::new(file)),
                size,
                furthest: received.iter().map(|range| range.end).max().unwrap_or(0),
                received: RangeSet::default(),
                parked: RangeSet::default(),
                guessed: RangeSet::default(),
            });
            id
        };
        let volume = MappedVolume {
            shared: Arc::clone(&self.shared),
            id,
        };
        if !received.is_empty() {
            self.shared.adopt(id, &received, guessed)?;
        }
        Ok(volume)
    }

    /// Takes the events writes have queued since the last call.
    pub fn events(&self) -> Vec<MappedEvent> {
        std::mem::take(&mut self.shared.lock().events)
    }

    pub fn status(&self) -> MappedStatus {
        self.shared.lock().status()
    }

    /// Says nothing more is coming, since a missing piece never arrives and older sets never mark their last volume.
    pub fn finish(&self) -> crate::Result<MappedStatus> {
        let restarted: Vec<MemberId> = {
            let mut state = self.shared.lock();
            state.finished = true;
            let restarted: Vec<MemberId> = state
                .outputs
                .iter()
                .filter(|(_, output)| {
                    output.restarted
                        && matches!(output.state, OutputState::Writing | OutputState::Failed)
                })
                .map(|(&member, _)| member)
                .collect();
            for member in &restarted {
                if let Some(output) = state.outputs.get_mut(member) {
                    output.state = OutputState::Verifying;
                }
            }
            restarted
        };
        self.shared.verify_all(restarted);
        let mut state = self.shared.lock();
        state.complete_if_done(&self.shared, true)?;
        Ok(state.status())
    }

    /// Extracts from the volume files what a permanent stop left unmapped, never reading what was mapped.
    pub fn extract_rest(&self) -> crate::Result<crate::ExtractedDir> {
        let rest = self.shared.unmapped()?;
        let mut options = crate::ExtractDirOptions::default();
        options.read.password = self
            .shared
            .password
            .as_ref()
            .map(|password| password.bytes());
        let extracted = crate::extract_dir::extract_volume_runs_to_dir(
            &rest.archives,
            &self.shared.out_dir,
            &options,
            &rest.runs,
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
        state.complete_if_done(&self.shared, true)?;
        Ok(extracted)
    }

    /// With `remove`, deletes temporary outputs and volume files, for a download that is deleted.
    pub fn close(self, remove: bool) -> crate::Result<()> {
        if !remove {
            return Ok(());
        }
        let mut state = self.shared.lock();
        for output in state.outputs.values_mut() {
            output.file = None;
            if let (false, Some(path)) =
                (matches!(output.state, OutputState::Done(_)), &output.path)
            {
                remove_if_present(path)?;
            }
        }
        for volume in &mut state.volumes {
            volume.file = None;
            remove_if_present(&volume.path)?;
        }
        let _ = fs::remove_dir(&self.shared.temporary);
        Ok(())
    }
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
        let state = self.shared.lock();
        let volume = &state.volumes[self.id.index()];
        volume
            .size
            .or_else(|| state.map.len(self.id))
            .unwrap_or(volume.furthest)
    }

    /// Sets the volume's size, once; the file stays sparse.
    pub fn set_size(&self, size: u64) -> crate::Result<()> {
        let (mut copies, mut verify) = (Vec::new(), Vec::new());
        let file = {
            let mut state = self.shared.lock();
            let volume = &mut state.volumes[self.id.index()];
            if volume.size.is_some() {
                return Err(Error::InvalidArgument("the volume's size is already set"));
            }
            volume.size = Some(size);
            let file = volume.open()?;
            // Headers already known may disagree, which stops the map now.
            state.map.set_size(self.id, size);
            state.learn(&self.shared, Vec::new(), &mut copies, &mut verify);
            file
        };
        if file.metadata()?.len() < size {
            file.set_len(size)?;
        }
        self.shared
            .copy_all(copies, &mut verify)
            .map_err(|error| Error::from(error.error))?;
        self.shared.verify_all(verify);
        Ok(())
    }

    /// Moves the volume file; the volume map knows it by handle, not path.
    pub fn rename(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        let mut state = self.shared.lock();
        let volume = &mut state.volumes[self.id.index()];
        fs::rename(&volume.path, path.as_ref())?;
        volume.path = path.as_ref().to_path_buf();
        Ok(())
    }

    /// Closes the volume file; a later write opens it again.
    pub fn close(&self) {
        self.shared.lock().volumes[self.id.index()].file = None;
    }

    /// The volume as received, for PAR2 to verify; zeros where nothing landed, and an error off member data once the set is complete.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        self.shared.read_volume(self.id, offset, buffer)
    }

    /// Returns once every byte is in an output or the volume file, so a caller marks it done as for a plain file.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), MappedWriteError> {
        let shared = &self.shared;
        let id = self.id;
        let len = data.len() as u64;
        let whole = offset..offset + len;
        let failed = |range: Range<u64>| move |error: io::Error| MappedWriteError { range, error };
        let mut copies = Vec::new();
        let mut verify = Vec::new();
        let (segments, file) = {
            let mut state = shared.lock();
            let volume = &mut state.volumes[id.index()];
            volume.furthest = volume.furthest.max(whole.end);
            let mut segments = state.map.place(id, offset, len);
            if segments.iter().any(needs_offer) {
                for segment in segments.iter().filter(|segment| needs_offer(segment)) {
                    let bytes = slice_of(data, offset, segment);
                    state.offer(shared, id, segment.start, bytes, &mut copies, &mut verify);
                }
                state.settle(shared, &mut copies, &mut verify);
                segments = state.map.place(id, offset, len);
            }
            let file = state.volumes[id.index()]
                .open()
                .map_err(failed(whole.clone()))?;
            (segments, file)
        };
        for segment in &segments {
            let bytes = slice_of(data, offset, segment);
            let range = segment.start..segment.start + segment.len;
            match segment.place {
                Place::Member { member, offset: at } => shared
                    .write_member(member, at, bytes, Kept::No, &mut verify)
                    .map_err(failed(range))?,
                _ => write_all_at(&file, bytes, segment.start).map_err(failed(range))?,
            }
        }
        {
            let mut state = shared.lock();
            for segment in &segments {
                let range = segment.start..segment.start + segment.len;
                match segment.place {
                    Place::Member { .. } => {}
                    Place::Unknown => {
                        state.volumes[id.index()].received.insert(range.clone());
                        // Placed again under the lock: a range an offer made placeable
                        // after this write placed it is copied by this write.
                        for now in state.map.place(id, range.start, segment.len) {
                            let part = now.start..now.start + now.len;
                            match now.place {
                                Place::Unknown => state.volumes[id.index()].parked.insert(part),
                                Place::Member { .. } => copies.push(Copy {
                                    volume: id,
                                    range: part,
                                    merge: false,
                                }),
                                _ => {}
                            }
                        }
                    }
                    _ => state.volumes[id.index()].received.insert(range),
                }
            }
            state.settle(shared, &mut copies, &mut verify);
        }
        let copied = shared.copy_all(copies, &mut verify);
        shared.verify_all(verify);
        // The last bytes of a set may be an end block after every member is in place.
        // A volume file it fails to remove is tried again on the next write.
        let _ = shared.lock().complete_if_done(shared, false);
        copied
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("mapped extraction lock poisoned")
    }

    fn temporary_path(&self, member: &MappedMember) -> PathBuf {
        self.temporary.join(format!(
            "{:08x}-{:x}",
            crc32(&member.name),
            member.id.header_offset()
        ))
    }

    fn read_volume(&self, id: VolumeId, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let reads = self.lock().sources(id, offset, buffer.len() as u64)?;
        for (range, source) in reads {
            let bytes = &mut buffer[(range.start - offset) as usize..(range.end - offset) as usize];
            match source {
                Source::File(file, at) => read_at(&file, bytes, at)?,
                Source::Cipher(member, at) => self.read_encrypted(member, at, bytes)?,
                Source::Zeros => bytes.fill(0),
            }
        }
        Ok(())
    }

    // A member mapped only in part has its output bytes put back into the volume files, since the reader reads it whole.
    fn unmapped(&self) -> crate::Result<Unmapped> {
        let paths: Vec<(VolumeId, PathBuf)> = {
            let state = self.lock();
            // A size the caller got wrong says nothing about what the volume files hold.
            if matches!(
                state.map.stop(),
                None | Some(StopReason::HeaderChecksum { .. } | StopReason::VolumeSize { .. })
            ) {
                return Err(Error::InvalidArgument(
                    "the volume map has not stopped for good",
                ));
            }
            state
                .volumes
                .iter()
                .enumerate()
                .map(|(index, volume)| (VolumeId::from_index(index), volume.path.clone()))
                .collect()
        };
        let mut order = Vec::new();
        for (id, path) in paths {
            let options = crate::ArchiveReadOptions {
                password: self.password.as_ref().map(Password::bytes),
                ..Default::default()
            };
            let archive = crate::ArchiveReader::read_path_with_options(&path, options)?;
            let position = self.lock().map.position(id).or(archive.volume_index());
            let position = position.ok_or(Error::InvalidArgument(
                "a volume's place in the set is unknown",
            ))?;
            order.push((position, id, archive));
        }
        order.sort_by_key(|(position, ..)| *position);
        let (runs, partial, restore) = {
            let state = self.lock();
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
            let mut restore = Vec::new();
            for member in &partial {
                let Some(known) = state.member(*member) else {
                    continue;
                };
                let mut volumes: Vec<VolumeId> =
                    known.parts.iter().map(|part| part.volume).collect();
                volumes.dedup();
                for id in volumes {
                    for segment in state.map.place(id, 0, u64::MAX) {
                        if matches!(segment.place, Place::Member { member: at, .. } if at == *member)
                        {
                            restore.push((id, segment.start..segment.start + segment.len));
                        }
                    }
                }
            }
            (runs, partial, restore)
        };
        for (id, range) in restore {
            self.restore(id, range)?;
        }
        Ok(Unmapped {
            archives: order.into_iter().map(|(_, _, archive)| archive).collect(),
            runs,
            partial,
        })
    }

    // Puts what the volume holds at `range`, member data included, into its volume file.
    fn restore(&self, id: VolumeId, range: Range<u64>) -> io::Result<()> {
        let mut pos = range.start;
        while pos < range.end {
            let end = range.end.min(pos + COPY_CHUNK);
            let mut bytes = vec![0; (end - pos) as usize];
            self.read_volume(id, pos, &mut bytes)?;
            let file = self.lock().volumes[id.index()].open()?;
            write_all_at(&file, &bytes, pos)?;
            self.lock().volumes[id.index()].received.insert(pos..end);
            pos = end;
        }
        Ok(())
    }

    // Takes `ranges` of a volume file as received: offers the headers in
    // them, then copies whatever member data they hold into outputs, keeping
    // output bytes already written.
    fn adopt(&self, id: VolumeId, ranges: &[Range<u64>], guessed: bool) -> crate::Result<()> {
        let mut copies = Vec::new();
        let mut verify = Vec::new();
        {
            let mut state = self.lock();
            for range in ranges.iter().filter(|range| range.start < range.end) {
                let volume = &mut state.volumes[id.index()];
                volume.received.insert(range.clone());
                volume.parked.insert(range.clone());
                if guessed {
                    volume.guessed.insert(range.clone());
                }
            }
            state.settle(self, &mut copies, &mut verify);
            let parked = state.volumes[id.index()].parked.ranges();
            for range in parked {
                state.claim_placeable(id, range, &mut copies);
            }
        }
        self.copy_all(copies, &mut verify)
            .map_err(|error| Error::from(error.error))?;
        self.verify_all(verify);
        Ok(())
    }

    // Writes packed data of `member` at `at`. Bytes a restart guessed were
    // written leave bytes the output already holds, since it cannot tell which were.
    fn write_member(
        &self,
        member: MemberId,
        at: u64,
        bytes: &[u8],
        kept: Kept,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<()> {
        if let Some(cipher) = self.cipher(member) {
            return self.write_encrypted(member, &cipher, at, bytes, kept, verify);
        }
        let merge = kept == Kept::Guessed;
        let Some(file) = self.lock().output_file(self, member)? else {
            return Ok(());
        };
        let wrote = self.write_member_file(member, &file, at, bytes, merge, verify);
        if wrote.is_err() {
            if let Some(output) = self.lock().outputs.get_mut(&member) {
                output.writers -= 1;
            }
        }
        wrote
    }

    fn write_member_file(
        &self,
        member: MemberId,
        file: &File,
        at: u64,
        bytes: &[u8],
        merge: bool,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<()> {
        if !merge {
            write_all_at(file, bytes, at)?;
            self.lock().record(
                member,
                at..at + bytes.len() as u64,
                Some(crc32(bytes)),
                verify,
            );
            return Ok(());
        }
        let mut held = vec![0; bytes.len()];
        read_at(file, &mut held, at)?;
        for run in nonzero_runs(bytes) {
            for gap in zero_runs_within(&held, run) {
                write_all_at(file, &bytes[gap.clone()], at + gap.start as u64)?;
            }
        }
        let mut state = self.lock();
        if let Some(output) = state.outputs.get_mut(&member) {
            output.approximate = true;
            output.restarted = true;
        }
        state.record(member, at..at + bytes.len() as u64, None, verify);
        Ok(())
    }

    // The cipher state of an encrypted member, made when its first data is written.
    fn cipher(&self, member: MemberId) -> Option<Arc<Mutex<MemberCipher>>> {
        let mut ciphers = self
            .ciphers
            .lock()
            .expect("mapped extraction lock poisoned");
        if let Some(cipher) = ciphers.get(&member) {
            return Some(Arc::clone(cipher));
        }
        let (mapped, decrypted) = {
            let state = self.lock();
            let mapped = state.member(member)?.clone();
            mapped.encryption?;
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
        ciphers.insert(member, Arc::clone(&cipher));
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
        member: MemberId,
        cipher: &Mutex<MemberCipher>,
        at: u64,
        bytes: &[u8],
        kept: Kept,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<()> {
        let mut cipher = cipher.lock().expect("mapped extraction lock poisoned");
        let (parts, output) = {
            let mut state = self.lock();
            let parts = state.member(member).map(|mapped| mapped.parts.clone());
            let output = if cipher.has_keys() {
                state.output_file(self, member)?
            } else {
                None
            };
            (parts.unwrap_or_default(), output)
        };
        let decrypting = output.is_some();
        let io = MemberIo {
            shared: self,
            member,
            parts,
            output,
        };
        let wrote = cipher.write(&io, at, bytes, kept);
        let mut state = self.lock();
        if decrypting {
            if let Some(output) = state.outputs.get_mut(&member) {
                output.writers -= 1;
            }
        }
        let decrypted = wrote?;
        let crc = (kept != Kept::Guessed).then(|| crc32(bytes));
        state.record_encrypted(member, at..at + bytes.len() as u64, crc, &decrypted, verify);
        Ok(())
    }

    fn read_encrypted(&self, member: MemberId, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let Some(cipher) = self.cipher(member) else {
            buffer.fill(0);
            return Ok(());
        };
        let cipher = cipher.lock().expect("mapped extraction lock poisoned");
        let parts = self
            .lock()
            .member(member)
            .map(|mapped| mapped.parts.clone())
            .unwrap_or_default();
        let io = MemberIo {
            shared: self,
            member,
            parts,
            output: None,
        };
        cipher.read(&io, at, buffer)
    }

    // Whether the output's contents match the checksum its header records, MAC'd as RAR 5 encryption may store it.
    fn checksum_matches(&self, file: Option<&File>, member: &MappedMember) -> io::Result<bool> {
        let Some(checksum) = member.checksum else {
            return Ok(true);
        };
        let len = contents_len(member);
        let mut crc = crate::crc32::Crc32::new();
        let mut blake = crate::rar50::Blake2sp::new();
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

    fn copy_all(
        &self,
        copies: Vec<Copy>,
        verify: &mut Vec<MemberId>,
    ) -> Result<(), MappedWriteError> {
        for copy in copies {
            let file = {
                let mut state = self.lock();
                state.volumes[copy.volume.index()].open()
            }
            .map_err(|error| MappedWriteError {
                range: copy.range.clone(),
                error,
            })?;
            let mut pos = copy.range.start;
            while pos < copy.range.end {
                let end = copy.range.end.min(pos + COPY_CHUNK);
                let failed = |error| MappedWriteError {
                    range: pos..end,
                    error,
                };
                let mut bytes = vec![0; (end - pos) as usize];
                read_at(&file, &mut bytes, pos).map_err(failed)?;
                let segments = self.lock().map.place(copy.volume, pos, end - pos);
                for segment in &segments {
                    if let Place::Member { member, offset } = segment.place {
                        self.write_member(
                            member,
                            offset,
                            slice_of(&bytes, pos, segment),
                            if copy.merge { Kept::Guessed } else { Kept::Yes },
                            verify,
                        )
                        .map_err(|error| MappedWriteError {
                            range: segment.start..segment.start + segment.len,
                            error,
                        })?;
                    }
                }
                pos = end;
            }
        }
        Ok(())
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
        let (mapped, file, crcs, approximate) = {
            let mut state = self.lock();
            let mapped = state.member(member)?.clone();
            let output = state.outputs.entry(member).or_default();
            output.dirty = false;
            (
                mapped,
                output.file.clone(),
                output.crcs.clone(),
                output.approximate,
            )
        };
        let passed = match (mapped.checksum, crcs, &file) {
            (_, _, _) if mapped.is_directory => Ok(true),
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
        let finished = state.finished;
        let output = state.outputs.entry(member).or_default();
        if output.dirty {
            return Some(member);
        }
        if output.writers > 0 {
            // A write is landing in it now; recording that write verifies it again.
            output.state = OutputState::Writing;
            return None;
        }
        match passed {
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
            Ok(false) if approximate && !finished => {
                // Its coverage over-claimed: what is not zero is what is surely written.
                output.approximate = false;
                output.written = RangeSet::default();
                output.state = OutputState::Writing;
                let runs = file
                    .as_deref()
                    .map(|file| nonzero_file_runs(file, total_len(&mapped)));
                if let Some(Ok(runs)) = runs {
                    for run in runs {
                        output.written.insert(run);
                    }
                }
                if is_complete(&mapped, Some(output)) {
                    output.state = OutputState::Failed;
                    state.events.push(MappedEvent::MemberFailed {
                        member,
                        reason: MemberFailure::Checksum,
                    });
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

impl State {
    // Output bytes win over the volume file, whose data regions after a restart may be holes.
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
                reads.push((range.clone(), self.volume_source(id, range.start)?));
                continue;
            };
            if self
                .member(member)
                .is_some_and(|mapped| mapped.encryption.is_some())
            {
                reads.push((range, Source::Cipher(member, at)));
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
                for (piece, received) in self.volumes[id.index()].received.split(volume_range) {
                    let source = if received {
                        self.volume_source(id, piece.start)?
                    } else {
                        Source::Zeros
                    };
                    reads.push((piece, source));
                }
            }
        }
        Ok(reads)
    }

    fn volume_source(&mut self, id: VolumeId, at: u64) -> io::Result<Source> {
        if self.complete {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the set is complete and its volume files are removed",
            ));
        }
        Ok(Source::File(self.volumes[id.index()].open()?, at))
    }

    // The member's output to read, wherever it is now.
    fn output_reader(&self, member: MemberId) -> io::Result<Option<Arc<File>>> {
        let Some(output) = self.outputs.get(&member) else {
            return Ok(None);
        };
        if let Some(file) = &output.file {
            return Ok(Some(Arc::clone(file)));
        }
        let path = match &output.state {
            OutputState::Done(path) => path.as_ref(),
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
        copies: &mut Vec<Copy>,
        verify: &mut Vec<MemberId>,
    ) {
        let changed = self.map.offer(id, offset, bytes);
        self.learn(shared, changed, copies, verify);
    }

    // Offers what the map needs from bytes already in the volume files, until it needs none of them.
    fn settle(&mut self, shared: &Shared, copies: &mut Vec<Copy>, verify: &mut Vec<MemberId>) {
        loop {
            let mut offered = false;
            for (id, range) in self.map.needed() {
                let volume = &mut self.volumes[id.index()];
                let Some(held) = volume.received.run_from(range.start, range.end) else {
                    continue;
                };
                let Ok(file) = volume.open() else {
                    continue;
                };
                let seen = volume
                    .received
                    .run_from(held.start, held.end + ZERO_TAIL)
                    .unwrap_or(held.clone());
                let mut bytes = vec![0; (seen.end - seen.start) as usize];
                if read_at(&file, &mut bytes, seen.start).is_err()
                    || (volume.guessed.overlaps(&seen) && bytes.iter().all(|&b| b == 0))
                {
                    // A hole a restart took for data. No header is all zeros, though
                    // the tail of one may be, so the bytes just past it decide.
                    continue;
                }
                bytes.truncate((held.end - held.start) as usize);
                let changed = self.map.offer(id, held.start, &bytes);
                self.learn(shared, changed, copies, verify);
                offered = true;
            }
            if !offered {
                return;
            }
        }
    }

    // Queues the parked ranges `changed` makes placeable, and notes a stop or resume.
    fn learn(
        &mut self,
        shared: &Shared,
        changed: Vec<(VolumeId, Range<u64>)>,
        copies: &mut Vec<Copy>,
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
        for (id, range) in changed {
            for parked in self.volumes[id.index()].parked.overlapping(&range) {
                self.claim_placeable(id, parked, copies);
            }
        }
        let stop = self.map.stop();
        if stop != self.stop {
            match &stop {
                Some(reason) => self.events.push(MappedEvent::Stopped(reason.clone())),
                None => self.events.push(MappedEvent::Resumed),
            }
            self.stop = stop;
        }
        self.known = self.map.members();
        self.by_id = self
            .known
            .iter()
            .enumerate()
            .map(|(index, member)| (member.id, index))
            .collect();
        let unseen: Vec<MemberId> = self
            .known
            .iter()
            .map(|member| member.id)
            .filter(|member| !self.looked.contains(member))
            .collect();
        for member in unseen {
            let mapped = &self.known[self.by_id[&member]];
            if !self.outputs.contains_key(&member) && shared.temporary_path(mapped).exists() {
                // A failure here shows again when a write opens it.
                if let Ok(Some(_)) = self.output_file(shared, member) {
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
            // Adopting volume files may have opened an output from the holes its data left.
            let unsure = match self.outputs.get(&member) {
                None => true,
                Some(output) if output.writers > 0 => continue,
                Some(output) => output.restarted && output.state == OutputState::Writing,
            };
            self.looked.insert(member);
            if !unsure {
                continue;
            }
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

    fn member(&self, member: MemberId) -> Option<&MappedMember> {
        self.by_id.get(&member).map(|&index| &self.known[index])
    }

    // Takes the parts of a parked range that are placeable out of `parked`,
    // queuing the member data among them to be copied.
    fn claim_placeable(&mut self, id: VolumeId, range: Range<u64>, copies: &mut Vec<Copy>) {
        for segment in self.map.place(id, range.start, range.end - range.start) {
            let part = segment.start..segment.start + segment.len;
            let volume = &mut self.volumes[id.index()];
            match segment.place {
                Place::Unknown => {}
                Place::Member { .. } => {
                    volume.parked.remove(part.clone());
                    let guessed = volume.guessed.overlapping(&part);
                    let mut pos = part.start;
                    for run in guessed {
                        if pos < run.start {
                            copies.push(Copy {
                                volume: id,
                                range: pos..run.start,
                                merge: false,
                            });
                        }
                        pos = run.end;
                        copies.push(Copy {
                            volume: id,
                            range: run,
                            merge: true,
                        });
                    }
                    if pos < part.end {
                        copies.push(Copy {
                            volume: id,
                            range: pos..part.end,
                            merge: false,
                        });
                    }
                }
                _ => volume.parked.remove(part),
            }
        }
    }

    // The member's output file, opened under its temporary name; `None` once it is in place.
    fn output_file(&mut self, shared: &Shared, member: MemberId) -> io::Result<Option<Arc<File>>> {
        let output = self.outputs.entry(member).or_default();
        if matches!(output.state, OutputState::Done(_)) {
            return Ok(None);
        }
        if let Some(file) = &output.file {
            output.writers += 1;
            return Ok(Some(Arc::clone(file)));
        }
        let Some(index) = self.by_id.get(&member) else {
            return Err(io::Error::other(
                "member data placed before its member is known",
            ));
        };
        let path = shared.temporary_path(&self.known[*index]);
        let output = self.outputs.entry(member).or_default();
        let existed = path.exists();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        if existed && output.written.is_empty() {
            output.restarted = true;
            output.approximate = true;
            output.crcs = None;
            for range in data_regions(&file)? {
                output.written.insert(range);
            }
        } else if output.written.is_empty() {
            output.crcs = Some(BTreeMap::new());
        }
        let file = Arc::new(file);
        output.file = Some(Arc::clone(&file));
        output.path = Some(path);
        output.writers += 1;
        Ok(Some(file))
    }

    // Notes a write of `range` of a member's contents, with its CRC32 unless
    // it kept bytes already there, and queues the member to verify once complete.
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
    // unless a restart guessed it, and the blocks it let decrypt.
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
        let temporary = shared.temporary_path(member);
        if member.is_link {
            return Err(Error::InvalidArgument(
                "mapped extraction does not make links",
            ));
        }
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

    // Where `member` is put once verified: its name, its stored path and its path on disk.
    fn destination(
        &self,
        shared: &Shared,
        member: &MappedMember,
    ) -> crate::Result<Option<(Vec<u8>, PathBuf, PathBuf)>> {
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
        let destination = crate::filename::checked_output_path(&shared.out_dir, &relative)
            .map_err(|error| crate::output_staging::refused_output(error, &member.meta.name))?;
        Ok(Some((name.into_owned(), relative, destination)))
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

    // Once every member is in place and the set is known to end, or `finished`
    // says nothing more is coming, deletes the volume files and gives
    // directories their times.
    fn complete_if_done(&mut self, shared: &Shared, finished: bool) -> crate::Result<()> {
        if self.complete
            || (!self.extracted_rest && (self.map.stop().is_some() || self.known.is_empty()))
        {
            return Ok(());
        }
        let all_done = self.known.iter().all(|member| {
            self.outputs
                .get(&member.id)
                .is_some_and(|output| matches!(output.state, OutputState::Done(_)))
        });
        if !all_done || !(finished || self.set_ends()) {
            return Ok(());
        }
        restore_output_metadata(&self.directories)?;
        for volume in &mut self.volumes {
            volume.file = None;
            remove_if_present(&volume.path)?;
        }
        let _ = fs::remove_dir(&shared.temporary);
        self.complete = true;
        Ok(())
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
                && (!needed.is_empty()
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
        }
    }
}

impl VolumeFile {
    fn open(&mut self) -> io::Result<Arc<File>> {
        if let Some(file) = &self.file {
            return Ok(Arc::clone(file));
        }
        let file = Arc::new(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&self.path)?,
        );
        self.file = Some(Arc::clone(&file));
        Ok(file)
    }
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

fn nonzero_runs(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos] == 0 {
            pos += 1;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos] != 0 {
            pos += 1;
        }
        if start < pos {
            runs.push(start..pos);
        }
    }
    runs
}

// The runs of zeros in `bytes` within `range`.
fn zero_runs_within(bytes: &[u8], range: Range<usize>) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut pos = range.start;
    while pos < range.end {
        while pos < range.end && bytes[pos] != 0 {
            pos += 1;
        }
        let start = pos;
        while pos < range.end && bytes[pos] == 0 {
            pos += 1;
        }
        if start < pos {
            runs.push(start..pos);
        }
    }
    runs
}

fn nonzero_file_runs(file: &File, len: u64) -> io::Result<Vec<Range<u64>>> {
    let mut runs = RangeSet::default();
    let mut buffer = vec![0; COPY_CHUNK as usize];
    let mut pos = 0;
    while pos < len {
        let take = (len - pos).min(COPY_CHUNK) as usize;
        read_at(file, &mut buffer[..take], pos)?;
        for run in nonzero_runs(&buffer[..take]) {
            runs.insert(pos + run.start as u64..pos + run.end as u64);
        }
        pos += take as u64;
    }
    Ok(runs.ranges())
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

// The ranges of `file` that hold data, as far as the filesystem says; all of it where it cannot.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn data_regions(file: &File) -> io::Result<Vec<Range<u64>>> {
    use rustix::fs::{seek, SeekFrom};
    let len = file.metadata()?.len();
    let mut regions = Vec::new();
    let mut pos = 0;
    while pos < len {
        let start = match seek(file, SeekFrom::Data(pos)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => break,
            Err(error) => return Err(error.into()),
        };
        let end = seek(file, SeekFrom::Hole(start))?.min(len);
        if start < end {
            regions.push(start..end);
        }
        pos = end.max(start + 1);
    }
    Ok(regions)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn data_regions(file: &File) -> io::Result<Vec<Range<u64>>> {
    let len = file.metadata()?.len();
    Ok(if len == 0 { Vec::new() } else { vec![0..len] })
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

// An encrypted member's ciphertext in the volume files, by the volume runs its parts take.
struct MemberIo<'s> {
    shared: &'s Shared,
    member: MemberId,
    parts: Vec<crate::volume_map::MemberPart>,
    output: Option<Arc<File>>,
}

impl MemberIo<'_> {
    // The volume runs holding packed data `at..at + len`, each with where it starts in that range.
    fn pieces(&self, at: u64, len: u64) -> io::Result<Vec<(VolumeId, u64, Range<usize>)>> {
        let end = at + len;
        let mut pieces = Vec::new();
        let mut covered = 0;
        for part in &self.parts {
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
                "an encrypted member's data is placed before its parts are known",
            ));
        }
        Ok(pieces)
    }

    fn volume_file(&self, volume: VolumeId) -> io::Result<Arc<File>> {
        let mut state = self.shared.lock();
        if state.complete {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the set is complete and its volume files are removed",
            ));
        }
        state.volumes[volume.index()].open()
    }
}

impl CipherIo for MemberIo<'_> {
    fn keep(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        for (volume, offset, within) in self.pieces(at, bytes.len() as u64)? {
            let file = self.volume_file(volume)?;
            write_all_at(&file, &bytes[within.clone()], offset)?;
            self.shared.lock().volumes[volume.index()]
                .received
                .insert(offset..offset + within.len() as u64);
        }
        Ok(())
    }

    fn read_kept(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        for (volume, offset, within) in self.pieces(at, buffer.len() as u64)? {
            let file = self.volume_file(volume)?;
            read_at(&file, &mut buffer[within], offset)?;
        }
        Ok(())
    }

    fn read_plain(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let file = match &self.output {
            Some(file) => Some(Arc::clone(file)),
            None => self.shared.lock().output_reader(self.member)?,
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
            Some(file) => write_all_at(file, bytes, at),
            None => Ok(()),
        }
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

#[cfg(all(test, feature = "write"))]
#[path = "mapped_extraction_tests.rs"]
mod tests;
