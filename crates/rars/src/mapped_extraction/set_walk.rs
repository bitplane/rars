use super::{Shared, State, VolumeState};
use crate::volume_map::{StopReason, VolumeId, VolumeMap};
use crate::Error;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

// The headers of a set whose map stopped for good and takes in no more, read on past the stop
// by a map of their own.
pub(super) struct SetHeaders {
    map: VolumeMap,
    // How many volumes `map` has, by the same ids as the set's.
    volumes: usize,
    // Whether all that had arrived when they were last read could be.
    is_read: bool,
}

// A stopped set's volumes in set order, each waited for until its place is known and where it
// ends. The set ends once all of each volume's headers have come too.
pub(super) struct SetWalk {
    shared: Arc<Shared>,
    // The volumes given so far, in order, and how long each was taken to be.
    pub(super) given: Vec<(VolumeId, u64)>,
    // The last of them says another follows, or holds a member that goes on.
    goes_on: bool,
    // One of them turned out not to be of the set.
    displaced: bool,
}

impl SetHeaders {
    fn new() -> Self {
        Self {
            map: VolumeMap::of_any_member(),
            volumes: 0,
            is_read: false,
        }
    }

    pub(super) fn map(&self) -> &VolumeMap {
        &self.map
    }

    // Volumes before RAR 2.9 don't say another follows, but a member that goes on does. One
    // whose headers can't be read says nothing about the others.
    pub(super) fn lacks_volume(&self) -> bool {
        self.is_read
            && (self.map.lacks_volume() || self.map.members().iter().any(|member| !member.ends))
    }

    // Whether it stopped for good too, so only one that starts over sees the header repaired. RAR 1.3 volumes are not mapped, which no repair changes but of a signature.
    fn is_stuck(&self) -> bool {
        let mut ids = (0..self.volumes).map(VolumeId::from_index);
        let rar13 = matches!(self.map.stop(), Some(StopReason::Rar13 { .. }));
        self.map.is_frozen() && (!rar13 || ids.any(|id| self.map.damaged(id).is_some()))
    }

    // Offers every header that has arrived, and fails on what no further byte can put right.
    fn read(&mut self, state: &mut State, shared: &Shared) -> crate::Result<()> {
        for index in self.volumes..state.volumes.len() {
            let hint = state.map.name_hint(VolumeId::from_index(index));
            self.map.add_volume(hint);
        }
        self.volumes = state.volumes.len();
        for id in (0..self.volumes).map(VolumeId::from_index) {
            // It may have been repaired since. A damaged length has it wait for bytes that never come.
            let Some(at) = self.map.begun(id) else {
                continue;
            };
            let ledger = &mut state.volumes[id.index()].ledger;
            if let Some(held) = ledger.readable_run(at, at + REPAIRED_HEADER) {
                let mut bytes = vec![0; (held.end - held.start) as usize];
                ledger.read(held.clone(), &mut bytes)?;
                self.map.offer(id, held.start, &bytes);
            }
        }
        while offer_headers(&mut self.map, &mut state.volumes, shared)? {}
        match self.map.stop() {
            None | Some(StopReason::HeaderChecksum { .. } | StopReason::Rar13 { .. }) => Ok(()),
            Some(StopReason::NoSignature { .. }) => Err(Error::UnsupportedSignature),
            Some(_) => Err(Error::InvalidHeader("a volume's header is invalid")),
        }
    }
}

// Offers `map` what it needs next of `volumes`, which are all it has; whether there was any.
fn offer_headers(
    map: &mut VolumeMap,
    volumes: &mut [VolumeState],
    shared: &Shared,
) -> crate::Result<bool> {
    let mut offered = false;
    for (id, range) in map.needed() {
        let ledger = &mut volumes[id.index()].ledger;
        let Some(held) = ledger.readable_run(range.start, range.end) else {
            continue;
        };
        let mut bytes = vec![0; (held.end - held.start) as usize];
        let was_open = ledger.is_open();
        ledger.read(held.clone(), &mut bytes)?;
        if !was_open {
            // This can go on to every volume there is.
            ledger.close()?;
        }
        map.offer(id, held.start, &bytes);
        offered = true;
    }
    for need in map.header_keys_needed() {
        let Some(key) = shared.header_key(&need) else {
            return Err(if shared.password.is_none() {
                Error::NeedPassword
            } else {
                Error::WrongPasswordOrCorruptData
            });
        };
        map.add_header_key(key);
        offered = true;
    }
    Ok(offered)
}

impl State {
    // Each has a map of its own, as a stray can stop the set's for good, whose volumes may be gone by now.
    pub(super) fn read_strays(&mut self, shared: &Shared) {
        let (Some(given), Some(set)) = (&self.extracted_rest, &self.past_stop) else {
            return;
        };
        if self.closed {
            return;
        }
        for (index, volume) in self.volumes.iter_mut().enumerate() {
            if given.contains(&VolumeId::from_index(index)) {
                continue;
            }
            let mut stray = VolumeMap::of_any_member();
            let id = stray.add_volume(None);
            let mut offered = true;
            while offered && !stray.has_main_header(id) {
                let volumes = std::slice::from_mut(volume);
                offered = offer_headers(&mut stray, volumes, shared).unwrap_or(false);
            }
            volume.left_out = Some(set.map.why_apart(given, &stray));
        }
    }

    pub(super) fn read_past_stop(&mut self, shared: &Shared) -> crate::Result<()> {
        let kept = self.past_stop.take().filter(|kept| !kept.is_stuck());
        let mut headers = kept.unwrap_or_else(SetHeaders::new);
        let read = headers.read(self, shared);
        headers.is_read = read.is_ok();
        self.past_stop = Some(headers);
        read
    }

    pub(super) fn headers(&self) -> &VolumeMap {
        let headers = self.past_stop.as_ref();
        &headers.expect("read_past_stop comes first").map
    }
}

impl SetWalk {
    pub(super) fn new(shared: &Arc<Shared>) -> Self {
        Self {
            shared: Arc::clone(shared),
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
            state.read_past_stop(&shared)?;
            if self.is_displaced(&state) {
                self.displaced = true;
                return Err(Error::InvalidHeader("a volume given is not of the set"));
            }
            if ends_before(state.headers(), position) {
                if let Some(id) = self.lacks_headers(&state) {
                    if state.finished {
                        return Err(shared.starve().into());
                    }
                    let needed = headers_sought(&state, Some(id));
                    state = shared.wait_for(state, needed);
                    continue;
                }
                // No other volume vouches for one on its own, so any not placed yet may show it is a stray.
                if position > 1 || state.finished || !is_any_unplaced(&state) {
                    return Ok(None);
                }
                let needed = headers_sought(&state, None);
                state = shared.wait_for(state, needed);
                continue;
            }
            // A stray may have come before the volume whose place it takes.
            let id = volume_at(&state, position).filter(|&id| !self.breaks_off(&state, id));
            if let Some(found) = id.and_then(|id| Some((id, volume_end(&state, id)?))) {
                break found;
            }
            // Waiting would be for a repair, which the caller has to be told to make.
            if let Some(damaged) = damaged(&state, id) {
                let furthest = state.volumes[damaged.index()].furthest;
                drop(state);
                let missing = Missing::Fail(Arc::default());
                let read = Shared::read_volume_archive(&shared, damaged, furthest, missing, false);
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
            let needed = headers_sought(&state, id);
            state = shared.wait_for(state, needed);
        };
        // Its last headers can be the last of it to come, long after the data before them.
        let headers = state.headers();
        let to_split_member = headers.len(id).is_none() && headers.data_goes_on_from(id).is_some();
        drop(state);
        self.given.push((id, len));
        let archive =
            Shared::read_volume_archive(&shared, id, len, Missing::Wait, to_split_member)?;
        shared.with_rest(|rest| rest.add(id, len));
        // Volumes before RAR 2.9 don't say another follows, but a member that goes on does.
        self.goes_on = archive.has_next_volume() == Some(true)
            || archive
                .members()
                .last()
                .is_some_and(|member| member.meta.is_split_after);
        Ok(Some((id, archive)))
    }

    // The first volume given that some headers of have not come. One can have no end block.
    fn lacks_headers(&self, state: &State) -> Option<VolumeId> {
        let headers = state.headers();
        let mut given = self.given.iter();
        let lacking = given.find(|&&(id, len)| {
            let data_end = headers.data_goes_on_from(id);
            headers.len(id).is_none()
                && data_end.is_some_and(|end| !state.arrived(id).covers(end..len))
        });
        lacking.map(|&(id, _)| id)
    }

    // Nothing more is coming, so the set ends with the volumes given, unless one is missing.
    fn end(&self, state: &State) -> crate::Result<()> {
        let headers = state.headers();
        let position = self.given.len() as u64;
        let mut others = (0..state.volumes.len())
            .map(VolumeId::from_index)
            .filter(|&id| state.volumes[id.index()].furthest > 0)
            .filter(|&id| self.given.iter().all(|&(given, _)| given != id))
            .filter(|&id| !headers.is_left_out(id))
            .peekable();
        let later = others.peek().is_some();
        if others.any(|id| match headers.position(id) {
            Some(at) => at == position && !self.breaks_off(state, id),
            None => true,
        }) {
            return Err(self.shared.starve().into());
        }
        if later || self.goes_on || headers.last_volume().is_some() {
            return Err(Error::MissingVolume.in_volume(position as usize));
        }
        Ok(())
    }

    // Whether `id` can't be the volume after the last given, whatever place it records.
    fn breaks_off(&self, state: &State, id: VolumeId) -> bool {
        let before = self.given.last();
        before.is_some_and(|&(before, _)| state.headers().breaks_off(before, id))
    }

    // Whether what has arrived since says a volume given goes elsewhere, or ends elsewhere.
    pub(super) fn was_misled(&self) -> bool {
        let mut state = self.shared.lock();
        if state.closed || state.read_past_stop(&self.shared).is_err() {
            return false;
        }
        self.displaced
            || self.given.iter().enumerate().any(|(position, &(id, len))| {
                volume_at(&state, position as u64) != Some(id)
                    || volume_end(&state, id).is_some_and(|now| now != len)
            })
    }

    // Whether a volume given turned out to be a stray, so that what was decoded from it is no use.
    fn is_displaced(&self, state: &State) -> bool {
        self.given.iter().enumerate().any(|(position, &(id, _))| {
            let there = volume_at(state, position as u64);
            there != Some(id) && (there.is_some() || state.headers().is_left_out(id))
        })
    }
}

// Its headers win over the size it was given, which only lets reading it start sooner.
fn volume_end(state: &State, id: VolumeId) -> Option<u64> {
    let headers = state.headers();
    let volume = &state.volumes[id.index()];
    headers.len(id).or(volume.size).or_else(|| {
        // Nothing in a RAR 1.3 volume says where it ends.
        let rar13 = matches!(headers.stop(), Some(StopReason::Rar13 { .. }));
        let ends = rar13 || headers.may_end_at(id, volume.furthest);
        (state.finished && ends).then_some(volume.furthest)
    })
}

// Whether `volume` is `id`, or without one may be, as its place is not known.
fn is_sought(headers: &VolumeMap, id: Option<VolumeId>, volume: VolumeId) -> bool {
    match id {
        Some(id) => id == volume,
        None => headers.position(volume).is_none() && !headers.is_left_out(volume),
    }
}

fn is_any_unplaced(state: &State) -> bool {
    let mut volumes = (0..state.volumes.len()).map(VolumeId::from_index);
    volumes.any(|volume| is_sought(state.headers(), None, volume))
}

// The volume sought, if its next header is damaged.
fn damaged(state: &State, id: Option<VolumeId>) -> Option<VolumeId> {
    let headers = state.headers();
    let mut volumes = (0..state.volumes.len()).map(VolumeId::from_index);
    volumes.find(|&volume| is_sought(headers, id, volume) && headers.damaged(volume).is_some())
}

fn headers_sought(state: &State, id: Option<VolumeId>) -> Vec<(VolumeId, Range<u64>)> {
    let headers = state.headers();
    let mut needed = headers.needed();
    needed.retain(|&(volume, _)| is_sought(headers, id, volume));
    needed
}

fn ends_before(headers: &VolumeMap, position: u64) -> bool {
    headers
        .last_volume()
        .and_then(|last| headers.position(last))
        .is_some_and(|last| last < position)
}

fn volume_at(state: &State, position: u64) -> Option<VolumeId> {
    let headers = state.headers();
    if !matches!(headers.stop(), Some(StopReason::Rar13 { .. })) {
        return headers.volume_at(position);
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
            let ledger = &state.volumes[self.id.index()].ledger;
            let to = ledger.received_to(self.pos, end);
            if let (Missing::Wait, Some(rest)) = (&self.missing, &mut state.rest) {
                for passed in rest.read_to(self.id, to) {
                    let _ = state.volumes[passed.index()].ledger.close();
                }
            }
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
            state = self.shared.wait_for(state, vec![(self.id, self.pos..end)]);
        };
        drop(state);
        let take = (to - self.pos) as usize;
        self.shared.rebuild_ahead(self.id, self.pos..to);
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
