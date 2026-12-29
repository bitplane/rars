use super::{Shared, State};
use crate::volume_map::VolumeId;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::MutexGuard;
use std::thread::ThreadId;

/// How far an [`extract_rest`](super::MappedExtraction::extract_rest) has got.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestStatus {
    /// How many members it has put in place, directories and links among them.
    pub extracted: usize,
    /// How far into each volume it has read, in set order up to the one it is reading. Those before that count in full.
    pub read: Vec<(VolumeId, u64)>,
}

#[derive(Default)]
pub(super) struct Rest {
    pub(super) extracted: usize,
    // The volumes whose headers it has read, in set order, and how long each is.
    volumes: Vec<(VolumeId, u64)>,
    // How many of them it is past, and how far it is into the next; `None` until it decodes.
    // It only goes back once a member has failed, to say which part is damaged.
    at: Option<(usize, u64)>,
    pub(super) waits: HashMap<ThreadId, Vec<(VolumeId, Range<u64>)>>,
}

impl Rest {
    pub(super) fn start(&mut self) {
        self.at = Some((0, 0));
    }

    pub(super) fn pass_all(&mut self) {
        if let Some(at) = &mut self.at {
            *at = (self.volumes.len(), 0);
        }
    }

    pub(super) fn add(&mut self, id: VolumeId, len: u64) {
        self.volumes.push((id, len));
    }

    /// The volumes it is past, in set order.
    pub(super) fn passed(&self) -> impl Iterator<Item = VolumeId> + '_ {
        let past = self.at.map_or(0, |(past, _)| past);
        self.volumes[..past].iter().map(|&(id, _)| id)
    }

    /// The volumes this takes it past.
    pub(super) fn read_to(&mut self, id: VolumeId, pos: u64) -> Vec<VolumeId> {
        // One not added yet is having its headers read.
        let index = self.volumes.iter().rposition(|&(volume, _)| volume == id);
        let (Some(at), Some(index)) = (&mut self.at, index) else {
            return Vec::new();
        };
        let past = at.0;
        *at = (*at).max((index, pos));
        let passed = self.volumes[past..at.0].iter();
        passed.map(|&(volume, _)| volume).collect()
    }

    pub(super) fn status(&self) -> RestStatus {
        let (past, pos) = self.at.unwrap_or_default();
        let mut read = self.volumes[..past].to_vec();
        read.extend(self.volumes.get(past).map(|&(id, _)| (id, pos)));
        RestStatus {
            extracted: self.extracted,
            read,
        }
    }
}

impl Shared {
    pub(super) fn with_rest(&self, change: impl FnOnce(&mut Rest)) {
        if let Some(rest) = &mut self.lock().rest {
            change(rest);
        }
    }

    // As `wait_for_more`, with the status saying what for.
    pub(super) fn wait_for<'s>(
        &self,
        mut state: MutexGuard<'s, State>,
        needed: Vec<(VolumeId, Range<u64>)>,
    ) -> MutexGuard<'s, State> {
        let thread = std::thread::current().id();
        if let Some(rest) = &mut state.rest {
            rest.waits.insert(thread, needed);
        }
        let mut state = self.wait_for_more(state);
        if let Some(rest) = &mut state.rest {
            rest.waits.remove(&thread);
        }
        state
    }
}

impl State {
    pub(super) fn needed_by_rest(&self) -> Vec<(VolumeId, Range<u64>)> {
        let waits = self.rest.iter().flat_map(|rest| rest.waits.values());
        let mut needed = Vec::new();
        for (id, range) in waits.flatten() {
            // Some of it may have come.
            let parts = self.arrived(*id).split(range.clone());
            needed.extend(
                parts
                    .into_iter()
                    .filter(|(_, came)| !came)
                    .map(|(part, _)| (*id, part)),
            );
        }
        needed
    }

    pub(super) fn held(&self) -> u64 {
        let read = self.rest.as_ref().map(|rest| rest.status().read);
        let read: HashMap<_, _> = read.into_iter().flatten().collect();
        self.of_set()
            .map(|id| {
                let from = read.get(&id).copied().unwrap_or(0);
                let ledger = &self.volumes[id.index()].ledger;
                let mut held = ledger.held_from(from);
                if self.stopped_for_rest() {
                    held += ledger.journaled_from(from);
                }
                held
            })
            .sum()
    }
}
