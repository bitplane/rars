//! The member loop the RAR 1.3 and RAR 1.5-4 writers share.

use crate::error::Result;
use crate::streaming::{EntrySource, MemoryPermit, WriterResources};
use crate::write_progress::WorkTracker;
use crate::write_stream::{CancellableOutput, MemberBytes};

/// What a family's writer does to each member that does not share an encoder
/// with the one before it. The driver lets members in, has them coded on the
/// pool and writes them in order; this says how.
///
/// Each method reports its own errors against the member, so the stage named
/// in them stays the family's.
pub(crate) trait LegacyWriter<'a>: Sync {
    type Member: Sync + 'a;
    /// A member coded on the pool, waiting to be written.
    type Coded: Send;
    /// What writing a member changes, such as the keys drawn so far.
    type Writing;

    /// Whether a member that streams spreads its coding across the pool, so
    /// nothing is let in behind it until it is written.
    const STREAMS_ALONE: bool;
    /// Whether the driver reports each member's start and finish.
    const REPORTS_ENTRIES: bool;

    fn name(member: &'a Self::Member) -> &'a [u8];
    fn bytes(member: &'a Self::Member) -> &'a MemberBytes<'a>;
    /// Whether its packed data is copied from another archive, not coded.
    fn is_copied(member: &'a Self::Member) -> bool;

    /// Measures a member, says whether it streams, and what letting it in
    /// costs.
    fn admission(&self, member: &'a Self::Member, work: &WorkTracker<'_>) -> Result<Admission>;
    /// Codes a member that neither streams nor is copied, on the pool.
    fn code(
        &self,
        member: &'a Self::Member,
        unpacked_size: u64,
        permit: Option<MemoryPermit>,
        work: &WorkTracker<'_>,
    ) -> Result<Self::Coded>;
    fn write(
        &self,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Self::Member,
        coded: Self::Coded,
        work: &WorkTracker<'_>,
    ) -> Result<()>;
    fn write_copied(
        &self,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Self::Member,
        work: &WorkTracker<'_>,
    ) -> Result<()>;
    /// Codes a member as it is written, holding `permit` until it is.
    fn stream(
        &self,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Self::Member,
        permit: Option<MemoryPermit>,
        work: &WorkTracker<'_>,
    ) -> Result<()>;
}

/// A member's size, whether it streams, and the budget it is charged; a
/// directory holds nothing and is charged nothing.
pub(crate) struct Admission {
    pub(crate) unpacked_size: u64,
    pub(crate) streams: bool,
    pub(crate) charge: Option<u64>,
}

/// A member of a window, ready to write.
enum Prepared<C> {
    Coded(C),
    /// Coded as it is written, with the charge it was let in with.
    Streams(Option<MemoryPermit>),
    Copied(Option<MemoryPermit>),
}

/// Codes `members` a window at a time on the pool and writes them in order as
/// each one lands.
///
/// Each member is charged as it is let into a window, in order, and keeps the
/// charge until it is written: a coded member holds its packed form until
/// then, and a streamed one holds its coder while it is written. Only the
/// member that opens a window waits for room; any other is turned away when
/// there is none, which closes the window, since the room it needs may be held
/// by the members ahead of it.
pub(crate) fn write_windowed<'a, W: LegacyWriter<'a>>(
    family: &W,
    writing: &mut W::Writing,
    members: &'a [W::Member],
    resources: &WriterResources,
    work: &WorkTracker<'_>,
    output: &mut CancellableOutput<'_, '_>,
) -> Result<()> {
    // A rewrite's sources are staged a window at a time, in order.
    let window = members
        .iter()
        .filter_map(|member| W::bytes(member).source())
        .map(EntrySource::max_preparation_window)
        .fold(crate::parallel::sliding_window(), usize::min);
    let streaming = std::cell::Cell::new(false);
    let (mut admitted, mut written) = (0, 0);
    crate::parallel::map_slice_windowed(
        members,
        window,
        |member, opens| {
            if W::STREAMS_ALONE && streaming.get() && !opens {
                return Ok(None);
            }
            let admission = family.admission(member, work)?;
            let Some(permit) = charge(resources, work, admission.charge, opens)? else {
                return Ok(None);
            };
            streaming.set(streaming.get() || admission.streams);
            if W::REPORTS_ENTRIES {
                work.entry_started(
                    admitted,
                    members.len(),
                    W::name(member),
                    admission.unpacked_size,
                );
            }
            admitted += 1;
            Ok(Some((admission, permit)))
        },
        |member, (admission, permit)| {
            let prepared = if admission.streams {
                Prepared::Streams(permit)
            } else if W::is_copied(member) {
                Prepared::Copied(permit)
            } else {
                Prepared::Coded(family.code(member, admission.unpacked_size, permit, work)?)
            };
            Ok((admission.unpacked_size, prepared))
        },
        |member, (unpacked_size, prepared)| {
            match prepared {
                Prepared::Coded(coded) => family.write(writing, output, member, coded, work)?,
                Prepared::Copied(permit) => {
                    let _held = permit;
                    family.write_copied(writing, output, member, work)?;
                }
                Prepared::Streams(permit) => {
                    streaming.set(false);
                    family.stream(writing, output, member, permit, work)?;
                }
            }
            W::bytes(member).release();
            if W::REPORTS_ENTRIES {
                work.entry_finished(written, members.len(), W::name(member), unpacked_size);
            }
            written += 1;
            Ok(())
        },
    )
}

/// Charges the budget for a member about to join a window. The member that
/// opens one waits for room; any other gets `None` when there is none.
pub(crate) fn charge(
    resources: &WriterResources,
    work: &WorkTracker<'_>,
    charge: Option<u64>,
    opens: bool,
) -> Result<Option<Option<MemoryPermit>>> {
    Ok(match charge {
        None => Some(None),
        Some(charge) if opens => Some(Some(
            resources.acquire_serialising_cancellable(charge, &|| work.is_cancelled())?,
        )),
        Some(charge) => resources.try_acquire_serialising(charge)?.map(Some),
    })
}
