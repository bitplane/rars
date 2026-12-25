use super::ranges::RangeSet;
use super::set_walk::SetHeaders;
use super::{Failure, OutputState, State};
use crate::volume_map::{StopReason, VolumeId};
use std::ops::Range;

/// What a mapped extraction's volume set needs from its caller next. Of several, the first
/// listed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SetState {
    /// Every member is in place and nothing more is needed.
    Complete,
    /// The headers or a member need a password that was not given, or another than the one that
    /// was, for an extraction opened again with it. RAR 2.9 to 4.x often can't tell a wrong one
    /// from damage.
    NeedsPassword,
    /// A header or a member is damaged, or something never arrived before
    /// [`finish`](super::MappedExtraction::finish). Writing the right bytes again carries the set on.
    NeedsRepair,
    /// The volume map stopped at a member that can't be mapped. It and those after it are for
    /// [`extract_rest`](super::MappedExtraction::extract_rest), and this until that returns.
    Stopped,
    /// More is still to arrive or to be done.
    Waiting,
    /// Nothing written to it can complete the set, as an output could not be put in place or a
    /// header is invalid. The events and `stop` say which.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Member {
    InPlace,
    // All of it came, and it is being verified.
    Pending,
    // A link, which is made once every other member is in place.
    Link,
    Lacking,
    Damaged,
    Locked,
    // It has its contents, but could not be put in place.
    Unplaced,
}

// Asked one at a time, as some are slow to answer and each write asks whether the set is complete.
pub(super) trait Facts {
    fn is_complete(&self) -> bool;
    fn is_finished(&self) -> bool;
    fn is_rest_extracted(&self) -> bool;
    fn stop(&self) -> Option<StopReason>;
    fn members(&self) -> impl Iterator<Item = Member>;
    // Whether its headers show every volume up to its last.
    fn ends(&self) -> bool;
    // Whether a header, or a volume, has not come.
    fn lacks_headers(&self) -> bool;
    // Whether a volume, or any byte of one, has not come to a set the map stopped in.
    fn lacks_past_stop(&self) -> bool;
}

impl SetState {
    pub(super) fn of(set: &impl Facts) -> Self {
        if set.is_complete() {
            return Self::Complete;
        }
        let stop = set.stop().filter(|_| !set.is_rest_extracted());
        let has = |wanted| set.members().any(|member| member == wanted);
        if has(Member::Locked) || matches!(stop, Some(StopReason::HeaderEncryption { .. })) {
            return Self::NeedsPassword;
        }
        let damaged =
            has(Member::Damaged) || matches!(stop, Some(StopReason::HeaderChecksum { .. }));
        if damaged || (set.is_finished() && lacks(set, stop.as_ref())) {
            return Self::NeedsRepair;
        }
        if stop.as_ref().is_some_and(is_for_extract_rest) {
            return Self::Stopped;
        }
        let coming = !set.is_finished()
            && (has(Member::Lacking) || !(set.is_rest_extracted() || set.ends()));
        let due = coming || has(Member::Pending);
        if (stop.is_some() || has(Member::Unplaced)) && !due {
            return Self::Failed;
        }
        Self::Waiting
    }
}

// Whether the set is known to end, or nothing more of it is coming or needed.
pub(super) fn is_over(set: &impl Facts) -> bool {
    set.is_rest_extracted()
        || (set.stop().is_none() && (set.ends() || (set.is_finished() && !is_cut_short(set))))
}

pub(super) fn completes(set: &impl Facts) -> bool {
    !set.is_complete() && set.members().all(|member| member == Member::InPlace) && is_over(set)
}

fn lacks(set: &impl Facts, stop: Option<&StopReason>) -> bool {
    match stop {
        // Damage to a volume's first bytes looks no different from a file that is not RAR.
        Some(StopReason::NoSignature { .. }) => true,
        Some(_) => set.lacks_past_stop(),
        None => {
            set.members().any(|member| member == Member::Lacking)
                || (!set.is_rest_extracted() && is_cut_short(set))
        }
    }
}

// An older set need not say that it ends, but one without members can't then be told from one
// cut off before its first.
fn is_cut_short(set: &impl Facts) -> bool {
    set.lacks_headers() || (!set.ends() && set.members().next().is_none())
}

fn is_for_extract_rest(stop: &StopReason) -> bool {
    matches!(
        stop,
        StopReason::NotStored { .. }
            | StopReason::Solid { .. }
            | StopReason::FileEncryption { .. }
            | StopReason::Rar13 { .. }
    )
}

impl Facts for State {
    fn is_complete(&self) -> bool {
        self.phase.is_complete()
    }

    fn is_finished(&self) -> bool {
        self.finished
    }

    fn is_rest_extracted(&self) -> bool {
        self.extracted_rest.is_some()
    }

    fn stop(&self) -> Option<StopReason> {
        self.map.stop()
    }

    fn members(&self) -> impl Iterator<Item = Member> {
        self.known.iter().map(|member| {
            let Some(output) = self.outputs.get(&member.id) else {
                return Member::Lacking;
            };
            match output.state {
                OutputState::Done(_) => Member::InPlace,
                OutputState::Verifying => Member::Pending,
                // A write may be bringing the last of it.
                OutputState::Writing if output.writers > 0 => Member::Pending,
                OutputState::Writing => Member::Lacking,
                OutputState::Linking => Member::Link,
                OutputState::Failed(Failure::Damaged) => Member::Damaged,
                OutputState::Failed(Failure::Locked) => Member::Locked,
                OutputState::Failed(Failure::Unplaced) => Member::Unplaced,
            }
        })
    }

    fn ends(&self) -> bool {
        let Some(last) = self.map.last_volume() else {
            return false;
        };
        let Some(count) = self.map.position(last) else {
            return false;
        };
        // One whose headers have not come may yet show that another here is the stray.
        let mut placed = 0u64;
        for id in self.of_set() {
            let position = self.map.position(id);
            if self.map.len(id).is_none() || position.is_none_or(|position| position > count) {
                return false;
            }
            placed += 1;
        }
        placed.checked_sub(1) == Some(count)
    }

    fn lacks_headers(&self) -> bool {
        self.map.lacks_volume() || !self.missing().is_empty()
    }

    fn lacks_past_stop(&self) -> bool {
        self.past_stop
            .as_ref()
            .is_some_and(SetHeaders::lacks_volume)
            || self.has_holes()
    }
}

impl State {
    // Leaves out the header the map looks for past the end of a volume no end block ends.
    fn missing(&self) -> Vec<(VolumeId, Range<u64>)> {
        self.needed()
            .into_iter()
            .filter(|(id, range)| {
                let volume = &self.volumes[id.index()];
                range.start == 0 || range.start < volume.size.unwrap_or(volume.furthest)
            })
            .collect()
    }

    // Whether a volume has bytes that never arrived, which past a stop the map can't say.
    fn has_holes(&self) -> bool {
        self.of_set().any(|id| {
            let mut arrived: RangeSet = self.received(id);
            for held in self.volumes[id.index()].hold.ranges().ranges() {
                arrived.insert(held);
            }
            let len = self.volume_len(id);
            len == 0 || !arrived.covers(0..len)
        })
    }
}

#[cfg(test)]
mod tests;
