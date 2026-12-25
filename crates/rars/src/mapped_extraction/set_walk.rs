use super::{Shared, State};
use crate::volume_map::{StopReason, VolumeId, VolumeMap};
use crate::Error;
use std::io;
use std::path::Path;
use std::sync::Arc;

// A stopped set's volumes in set order, each waited for until its place and its end are
// known. The map took in nothing after it stopped, so another reads the headers.
pub(super) struct SetWalk {
    shared: Arc<Shared>,
    pub(super) headers: VolumeMap,
    // How many volumes `headers` has, by the same ids.
    volumes: usize,
    // The volumes given so far, in order, and how long each was taken to be.
    pub(super) given: Vec<(VolumeId, u64)>,
    // The last of them says another follows, or holds a member that goes on.
    goes_on: bool,
    // One of them turned out not to be of the set.
    displaced: bool,
}

impl SetWalk {
    pub(super) fn new(shared: &Arc<Shared>) -> Self {
        Self {
            shared: Arc::clone(shared),
            headers: VolumeMap::of_any_member(),
            volumes: 0,
            given: Vec::new(),
            goes_on: false,
            displaced: false,
        }
    }

    // The next volume; `None` past the last.
    pub(super) fn volume(&mut self) -> crate::Result<Option<(VolumeId, crate::Archive)>> {
        let shared = Arc::clone(&self.shared);
        let position = self.given.len() as u64;
        let mut state = shared.lock();
        let (id, len) = loop {
            if state.closed {
                return Err(shared.starve().into());
            }
            self.read_headers(&mut state)?;
            if self.is_displaced(&state) {
                self.displaced = true;
                return Err(Error::InvalidHeader("a volume given is not of the set"));
            }
            if self.ends_before(position) {
                return Ok(None);
            }
            // A stray may have come before the volume whose place it takes.
            let id = self
                .volume_at(&state, position)
                .filter(|&id| !self.breaks_off(id));
            if let Some(found) = id.and_then(|id| Some((id, self.len(&state, id)?))) {
                break found;
            }
            // Waiting would be for a repair, which the caller has to be told to make.
            if let Some(damaged) = self.damaged(id) {
                let furthest = state.volumes[damaged.index()].furthest;
                drop(state);
                let missing = Missing::Fail(Arc::default());
                let read = Shared::read_volume_archive(&shared, damaged, furthest, missing);
                let error = read.err();
                let error = error.unwrap_or(Error::InvalidHeader("a volume's header is damaged"));
                return Err(match id {
                    Some(_) => error.in_volume(position as usize),
                    None => error,
                });
            }
            if state.finished {
                return self.end(&state).map(|()| None);
            }
            state = shared.wait_for_more(state);
        };
        drop(state);
        self.given.push((id, len));
        let archive = Shared::read_volume_archive(&shared, id, len, Missing::Wait)?;
        // Volumes before RAR 2.9 don't say another follows, but a member that goes on does.
        self.goes_on = archive.has_next_volume() == Some(true)
            || archive
                .members()
                .last()
                .is_some_and(|member| member.meta.is_split_after);
        Ok(Some((id, archive)))
    }

    // Its headers win over the size it was given, which only lets reading it start sooner.
    fn len(&self, state: &State, id: VolumeId) -> Option<u64> {
        let volume = &state.volumes[id.index()];
        self.headers.len(id).or(volume.size).or_else(|| {
            // Nothing in a RAR 1.3 volume says where it ends.
            let rar13 = matches!(self.headers.stop(), Some(StopReason::Rar13 { .. }));
            let ends = rar13 || self.headers.may_end_at(id, volume.furthest);
            (state.finished && ends).then_some(volume.furthest)
        })
    }

    // The volume `id`, or without one any whose place is not known, if its next header is damaged.
    fn damaged(&self, id: Option<VolumeId>) -> Option<VolumeId> {
        let mut volumes = (0..self.volumes).map(VolumeId::from_index);
        volumes.find(|&volume| {
            let looked_for = match id {
                Some(id) => id == volume,
                None => {
                    self.headers.position(volume).is_none() && !self.headers.is_left_out(volume)
                }
            };
            looked_for && self.headers.damaged(volume).is_some()
        })
    }

    // Nothing more is coming, so the set ends with the volumes given, unless one is missing.
    fn end(&self, state: &State) -> crate::Result<()> {
        let position = self.given.len() as u64;
        let mut others = (0..state.volumes.len())
            .map(VolumeId::from_index)
            .filter(|&id| state.volumes[id.index()].furthest > 0)
            .filter(|&id| self.given.iter().all(|&(given, _)| given != id))
            .filter(|&id| !self.headers.is_left_out(id))
            .peekable();
        let later = others.peek().is_some();
        if others.any(|id| match self.headers.position(id) {
            Some(at) => at == position && !self.breaks_off(id),
            None => true,
        }) {
            return Err(self.shared.starve().into());
        }
        if later || self.goes_on || self.headers.last_volume().is_some() {
            return Err(Error::MissingVolume.in_volume(position as usize));
        }
        Ok(())
    }

    // Whether `id` can't be the volume after the last given, whatever place it records.
    fn breaks_off(&self, id: VolumeId) -> bool {
        let before = self.given.last();
        before.is_some_and(|&(before, _)| self.headers.breaks_off(before, id))
    }

    // Whether what has arrived since says a volume given goes elsewhere, or ends elsewhere.
    pub(super) fn was_misled(&mut self) -> bool {
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        if state.closed || self.read_headers(&mut state).is_err() {
            return false;
        }
        self.displaced
            || self.given.iter().enumerate().any(|(position, &(id, len))| {
                self.volume_at(&state, position as u64) != Some(id)
                    || self.len(&state, id).is_some_and(|now| now != len)
            })
    }

    // Whether a volume given turned out to be a stray, so that what was decoded from it is no use.
    fn is_displaced(&self, state: &State) -> bool {
        self.given.iter().enumerate().any(|(position, &(id, _))| {
            let there = self.volume_at(state, position as u64);
            there != Some(id) && (there.is_some() || self.headers.is_left_out(id))
        })
    }

    // Volumes before RAR 2.9 don't say another follows, but a member that goes on does.
    pub(super) fn lacks_volume(&self) -> bool {
        self.headers.lacks_volume() || self.headers.members().iter().any(|member| !member.ends)
    }

    fn ends_before(&self, position: u64) -> bool {
        self.headers
            .last_volume()
            .and_then(|last| self.headers.position(last))
            .is_some_and(|last| last < position)
    }

    fn volume_at(&self, state: &State, position: u64) -> Option<VolumeId> {
        if !matches!(self.headers.stop(), Some(StopReason::Rar13 { .. })) {
            return self.headers.volume_at(position);
        }
        // RAR 1.3 volumes record no place in their set, so only their names give one.
        let mut named = (0..state.volumes.len())
            .map(VolumeId::from_index)
            .filter(|&id| {
                let name = state.map.name_hint(id).map(Path::new);
                name.and_then(crate::volume_name::parse)
                    .and_then(|name| name.index)
                    .is_some_and(|index| index as u64 == position)
            });
        named.next().filter(|_| named.next().is_none())
    }

    // Offers every header that has arrived, and fails on what no further byte can put right.
    pub(super) fn read_headers(&mut self, state: &mut State) -> crate::Result<()> {
        for index in self.volumes..state.volumes.len() {
            let hint = state.map.name_hint(VolumeId::from_index(index));
            self.headers.add_volume(hint);
        }
        self.volumes = state.volumes.len();
        for id in (0..self.volumes).map(VolumeId::from_index) {
            // It may have been repaired since.
            let Some(at) = self.headers.damaged(id) else {
                continue;
            };
            let volume = &mut state.volumes[id.index()];
            if let Some(held) = volume.readable_run(at, at + REPAIRED_HEADER) {
                let mut bytes = vec![0; (held.end - held.start) as usize];
                volume.read(held.clone(), &mut bytes)?;
                self.headers.offer(id, held.start, &bytes);
            }
        }
        loop {
            let mut offered = false;
            for (id, range) in self.headers.needed() {
                let volume = &mut state.volumes[id.index()];
                let Some(held) = volume.readable_run(range.start, range.end) else {
                    continue;
                };
                let mut bytes = vec![0; (held.end - held.start) as usize];
                volume.read(held.clone(), &mut bytes)?;
                self.headers.offer(id, held.start, &bytes);
                offered = true;
            }
            for need in self.headers.header_keys_needed() {
                let Some(key) = self.shared.header_key(&need) else {
                    return Err(if self.shared.password.is_none() {
                        Error::NeedPassword
                    } else {
                        Error::WrongPasswordOrCorruptData
                    });
                };
                self.headers.add_header_key(key);
                offered = true;
            }
            if !offered {
                break;
            }
        }
        state.left_out_past_stop = Some(self.headers.left_out());
        match self.headers.stop() {
            None | Some(StopReason::HeaderChecksum { .. } | StopReason::Rar13 { .. }) => Ok(()),
            Some(StopReason::NoSignature { .. }) => Err(Error::UnsupportedSignature),
            Some(_) => Err(Error::InvalidHeader("a volume's header is invalid")),
        }
    }
}

impl Iterator for SetWalk {
    type Item = crate::Result<crate::Archive>;

    fn next(&mut self) -> Option<Self::Item> {
        let volume = self.volume().and_then(|volume| {
            let Some((_, archive)) = volume else {
                return Ok(None);
            };
            for member in archive
                .members()
                .filter(|member| !member.meta.is_split_before)
            {
                self.shared.refuse_reserved_member(&member)?;
            }
            Ok(Some(archive))
        });
        volume.transpose()
    }
}

impl Shared {
    pub(super) fn starve(&self) -> io::Error {
        self.starved
            .store(true, std::sync::atomic::Ordering::Relaxed);
        io::Error::other(STARVED)
    }
}

pub(super) const STARVED: &str = "the extraction was finished or closed before every byte arrived";
// How much is read again from where a damaged header starts, as its length may be what was damaged.
const REPAIRED_HEADER: u64 = 1 << 16;

// What a read does whose first byte has not arrived.
#[derive(Clone)]
pub(super) enum Missing {
    // Waits for it, and fails if it is still missing once nothing more is coming.
    Wait,
    // Fails, setting the flag.
    Fail(Arc<std::sync::atomic::AtomicBool>),
}

pub(super) struct VolumeReader {
    pub(super) shared: Arc<Shared>,
    pub(super) id: VolumeId,
    pub(super) pos: u64,
    pub(super) len: u64,
    pub(super) missing: Missing,
}

impl io::Read for VolumeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let end = self.len.min(self.pos + buffer.len() as u64);
        if end <= self.pos {
            return Ok(0);
        }
        let mut state = self.shared.lock();
        let to = loop {
            if state.closed {
                return Err(self.shared.starve());
            }
            let to = state.received_to(self.id, self.pos, end);
            if to > self.pos {
                break to;
            }
            if let Missing::Fail(gap) = &self.missing {
                gap.store(true, std::sync::atomic::Ordering::Relaxed);
                return Err(io::Error::other("volume bytes have not arrived"));
            }
            if state.finished {
                return Err(self.shared.starve());
            }
            state = self.shared.wait_for_more(state);
        };
        drop(state);
        let take = (to - self.pos) as usize;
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
