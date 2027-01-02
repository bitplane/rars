use crate::extraction_links::LinkMode;
use crate::output_links::is_legacy_symlink_member;
use crate::{ArchiveMember, ArchiveReadOptions};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How a member that a call went through ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemberOutcome {
    /// It was read whole, and passed its checks.
    Verified,
    /// It failed, and an [error handler](crate::ReadOptions::on_member_error)
    /// carried on past it.
    Failed,
    /// It wasn't asked for, or a [`MemberSink`](crate::MemberSink) turned it
    /// down. A solid archive may still have had it decoded, for the members
    /// after it.
    Skipped,
}

/// What a call that reads members has come to.
///
/// `Started` comes first, and `Finished` last if the call succeeds. Members
/// finish in archive order, but several can be under way at once, started in
/// any order. When the call fails, its error says what failed, and members
/// that were under way never finish.
///
/// Members go by [`index`](ArchiveMember::index) as well as by the name they
/// are stored under, since names repeat. One that wasn't asked for is reported
/// only if it is decoded, as in a solid archive for the members after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadProgressEvent<'e> {
    /// What the call is to go through, with what a solid archive has decoded
    /// for it. `None` while volumes are still arriving or one is missing, as
    /// their members aren't known.
    Started {
        total_bytes: Option<u64>,
        total_members: Option<usize>,
    },
    /// A volume of a set has been reached, counting the one the archive is
    /// read from as 0. An archive of one file reports none.
    VolumeStarted {
        volume_index: usize,
    },
    /// A member is about to be read. One skipped unread finishes without this.
    MemberStarted {
        index: usize,
        name: &'e [u8],
    },
    /// The unpacked bytes the call is done with so far, about every mebibyte
    /// and as each member finishes. A member unpacked in memory counts all at
    /// once. All of a member's bytes count once it has finished, whatever its
    /// outcome, as far as its size is known.
    Advanced {
        completed_bytes: u64,
        total_bytes: Option<u64>,
    },
    MemberFinished {
        index: usize,
        name: &'e [u8],
        outcome: MemberOutcome,
    },
    Finished,
}

/// Hears how a call that reads members is getting on. A closure is one.
///
/// It is called for one event at a time, but from any thread the call decodes
/// on. Decoding waits for it, so it should return soon, and it must not read
/// an archive itself. It can't stop the call; a
/// [`ReadCancellation`](crate::ReadCancellation) can.
pub trait ReadProgress: Send + Sync {
    fn report(&self, event: ReadProgressEvent<'_>);
}

impl<F: Fn(ReadProgressEvent<'_>) + Send + Sync> ReadProgress for F {
    fn report(&self, event: ReadProgressEvent<'_>) {
        self(event);
    }
}

const REPORT_EVERY: u64 = 1 << 20;

/// What one call has reported so far.
pub(crate) struct ReadTracker<'a> {
    progress: &'a dyn ReadProgress,
    /// The archive's members, if they are known.
    listed: Option<&'a [ArchiveMember]>,
    /// The members asked for, or None for all of them.
    wanted: Option<&'a HashSet<usize>>,
    is_set: bool,
    total: Option<u64>,
    /// How many bytes to report after, when writes are to be cut to that many too.
    pieces: Option<u64>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    completed: u64,
    reported: u64,
    running: HashMap<usize, Running>,
    volume: Option<usize>,
}

struct Running {
    counted: u64,
    discarded: bool,
}

impl<'a> ReadTracker<'a> {
    pub(crate) fn start(
        progress: &'a dyn ReadProgress,
        listed: Option<&'a [ArchiveMember]>,
        wanted: Option<&'a HashSet<usize>>,
        solid: bool,
        is_set: bool,
    ) -> Self {
        let last = wanted.and_then(|wanted| wanted.iter().max());
        let read = |member: &&ArchiveMember| {
            let history = solid && last > Some(&member.index()) && member.meta.has_payload();
            history || wanted.is_none_or(|wanted| wanted.contains(&member.index()))
        };
        let members = listed.map(|listed| listed.iter().filter(read));
        let total = members
            .clone()
            .map(|members| members.map(size).fold(0, u64::saturating_add));
        progress.report(ReadProgressEvent::Started {
            total_bytes: total,
            total_members: members.map(Iterator::count),
        });
        Self {
            progress,
            listed,
            wanted,
            is_set,
            total,
            pieces: None,
            state: Mutex::default(),
        }
    }

    /// Reports every `bytes`, even within what is written at once, for one who may cancel.
    #[cfg(feature = "write")]
    pub(crate) fn in_pieces_of(mut self, bytes: u64) -> Self {
        self.pieces = Some(bytes);
        self
    }

    fn every(&self) -> u64 {
        self.pieces.unwrap_or(REPORT_EVERY)
    }

    pub(crate) fn finish(self) {
        self.progress.report(ReadProgressEvent::Finished);
    }

    // Held while reporting, so that events come one at a time and in order.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn volume_started(&self, index: usize) {
        let mut state = self.state();
        // Walks that each read part of a set can meet in one volume.
        if self.is_set && Some(index) > state.volume {
            state.volume = Some(index);
            self.progress.report(ReadProgressEvent::VolumeStarted {
                volume_index: index,
            });
        }
    }

    fn started(&self, index: usize, name: &[u8], discarded: bool) {
        let mut state = self.state();
        // One refused for want of workspace is started again.
        state.running.entry(index).or_insert_with(|| {
            self.progress
                .report(ReadProgressEvent::MemberStarted { index, name });
            Running {
                counted: 0,
                discarded,
            }
        });
    }

    fn reached(&self, index: usize, position: u64) {
        let state = &mut *self.state();
        if let Some(running) = state.running.get_mut(&index) {
            state.completed = state
                .completed
                .saturating_add(position.saturating_sub(running.counted));
            running.counted = running.counted.max(position);
            self.advance(state, self.every());
        }
    }

    fn advance(&self, state: &mut State, by: u64) {
        let completed = self
            .total
            .map_or(state.completed, |total| state.completed.min(total));
        if completed - state.reported >= by {
            state.reported = completed;
            self.progress.report(ReadProgressEvent::Advanced {
                completed_bytes: completed,
                total_bytes: self.total,
            });
        }
    }

    fn ended(&self, index: usize, member: &ArchiveMember, mut outcome: MemberOutcome) {
        let state = &mut *self.state();
        let running = state.running.remove(&index);
        let wanted = self.wanted.is_none_or(|wanted| wanted.contains(&index));
        if running.is_none() && !wanted {
            return;
        }
        if outcome == MemberOutcome::Verified
            && (!wanted || running.as_ref().is_some_and(|running| running.discarded))
        {
            outcome = MemberOutcome::Skipped;
        }
        let whole = size(
            self.listed
                .and_then(|listed| listed.get(index))
                .unwrap_or(member),
        );
        let counted = running.map_or(0, |running| running.counted);
        state.completed = state
            .completed
            .saturating_add(whole.saturating_sub(counted));
        self.advance(state, 1);
        self.progress.report(ReadProgressEvent::MemberFinished {
            index,
            name: &member.meta.name,
            outcome,
        });
    }
}

fn size(member: &ArchiveMember) -> u64 {
    if member.meta.has_payload() && !member.place.size_unknown {
        member.meta.unpacked_size
    } else {
        0
    }
}

/// A call's tracker, as the options of the member at hand carry it.
#[derive(Clone, Copy)]
pub(crate) struct Tracking<'a> {
    tracker: &'a ReadTracker<'a>,
    /// The index of the archive's first member in the set that it is part of.
    first: usize,
    member: usize,
}

impl std::fmt::Debug for Tracking<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tracking(..)")
    }
}

impl<'a> ArchiveReadOptions<'a> {
    pub(crate) fn tracked_by(mut self, tracker: &'a ReadTracker<'a>) -> Self {
        self.tracking = Some(Tracking {
            tracker,
            first: 0,
            member: 0,
        });
        self
    }

    /// For an archive made of a set's members from `first` on.
    pub(crate) fn tracked_from(mut self, first: usize) -> Self {
        if let Some(tracking) = &mut self.tracking {
            tracking.first = first;
        }
        self
    }

    /// The options to read the member at `index` with.
    pub(crate) fn at_member(mut self, index: usize) -> Self {
        if let Some(tracking) = &mut self.tracking {
            tracking.member = index;
        }
        self
    }

    pub(crate) fn volume_started(&self, index: usize) {
        if let Some(tracking) = self.tracking {
            tracking.tracker.volume_started(index);
        }
    }

    /// `discarding` when it is decoded in place of being skipped.
    pub(crate) fn member_started(
        &self,
        member: impl Fn() -> ArchiveMember,
        links: LinkMode,
        discarding: bool,
    ) {
        if let Some(tracking) = self.tracking {
            let member = member();
            let link = member.meta.is_redirection || is_legacy_symlink_member(&member.meta);
            let discarded = discarding || link && links == LinkMode::Skip;
            let index = tracking.first + member.index();
            tracking
                .tracker
                .started(index, &member.meta.name, discarded);
        }
    }

    pub(crate) fn member_ended(&self, member: impl Fn() -> ArchiveMember, outcome: MemberOutcome) {
        if let Some(tracking) = self.tracking {
            let member = member();
            let index = tracking.first + member.index();
            tracking.tracker.ended(index, &member, outcome);
        }
    }

    /// `writer`, with what is written to it counted for the [member](Self::at_member) at hand.
    pub(crate) fn counted<W: Write>(&self, writer: W) -> Counted<'a, W> {
        Counted {
            writer,
            tracking: self.tracking,
            position: 0,
            told: 0,
        }
    }
}

pub(crate) struct Counted<'a, W: Write> {
    writer: W,
    tracking: Option<Tracking<'a>>,
    position: u64,
    told: u64,
}

impl<W: Write> Counted<'_, W> {
    fn tell(&mut self) {
        if let Some(tracking) = self.tracking {
            let index = tracking.first + tracking.member;
            tracking.tracker.reached(index, self.position);
        }
        self.told = self.position;
    }
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let (mut bytes, mut every) = (bytes, REPORT_EVERY);
        if let Some(tracking) = self.tracking {
            every = tracking.tracker.every();
            if let Some(piece) = tracking.tracker.pieces {
                let left = piece - (self.position - self.told).min(piece - 1);
                bytes = &bytes[..bytes.len().min(left as usize)];
            }
        }
        let written = self.writer.write(bytes)?;
        self.position += written as u64;
        if self.position - self.told >= every {
            self.tell();
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

impl<W: Write> Drop for Counted<'_, W> {
    fn drop(&mut self) {
        if self.position > self.told {
            self.tell();
        }
    }
}
