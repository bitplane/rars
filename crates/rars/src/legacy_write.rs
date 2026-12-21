//! The archive driver the RAR 1.3 and RAR 1.5-4 writers share.

use crate::error::Result;
use crate::streaming::{EntrySource, MemoryPermit, WriterResources};
use crate::write_progress::{ProgressReporter, WorkTracker};
use crate::write_stream::{CallerOutput, CancellableOutput, MemberBytes};
use crate::{WriteOperation, WriteProgress};

/// How the windowed driver lets a family's members in and codes them.
///
/// Each member's method reports its own errors against the member, so the
/// stage named in them stays the family's.
pub(crate) trait Windowed<'a>: Sync {
    type Member: Sync + 'a;
    /// A member coded on the pool, waiting to be written.
    type Coded: Send;

    /// Whether a member that streams spreads its coding across the pool, so
    /// nothing is let in behind it until it is written.
    const STREAMS_ALONE: bool;

    fn name(member: &'a Self::Member) -> &'a [u8];
    fn bytes(member: &'a Self::Member) -> &'a MemberBytes<'a>;
    /// Whether its packed data is copied from another archive, not coded.
    fn is_copied(member: &'a Self::Member) -> bool;

    /// Measures a member, says whether it streams, and what letting it in
    /// costs. `behind_stream` says a member that streams is waiting ahead of
    /// it to be written.
    fn admission(
        &self,
        member: &'a Self::Member,
        behind_stream: bool,
        work: &WorkTracker<'_>,
    ) -> Result<Admission>;
    /// Codes a member that neither streams nor is copied, on the pool.
    fn code(
        &self,
        member: &'a Self::Member,
        unpacked_size: u64,
        permit: Option<MemoryPermit>,
        work: &WorkTracker<'_>,
    ) -> Result<Self::Coded>;
}

/// What a family's writer does around and to each member. The driver checks
/// the settings, writes what goes ahead of the members, codes a solid run in
/// order and other members on the pool, and closes the archive; this says how.
pub(crate) trait LegacyWriter<'a>: Windowed<'a> {
    /// What writing a member changes, such as the keys drawn so far.
    type Writing: Default;
    /// What a solid run carries from one member to the next.
    type Chain;

    /// Whether writing `members` needs encryption built in.
    fn encrypts(&self, members: &'a [Self::Member]) -> bool;
    /// Checks the settings against `members` before anything is written,
    /// and takes what it needs to know about `output`.
    fn validate(
        &mut self,
        members: &'a [Self::Member],
        output: &CancellableOutput<'_, '_>,
    ) -> Result<()>;
    fn unpacked_size(member: &'a Self::Member) -> Result<u64>;
    /// Settles what follows from the members' sizes.
    fn fit(&mut self, _members: &'a [Self::Member], _sizes: &[u64]) {}
    /// The main header and whatever goes ahead of the first member.
    fn write_head(
        &self,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
        work: &WorkTracker<'_>,
    ) -> Result<()>;
    /// The encoder a solid run shares, or `None` when each member is coded
    /// on its own.
    fn chain(
        &self,
        members: &'a [Self::Member],
        work: &WorkTracker<'_>,
    ) -> Result<Option<Self::Chain>>;
    /// Codes a member into the solid run and writes it.
    fn write_chained(
        &self,
        chain: &mut Self::Chain,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
        member: &'a Self::Member,
        work: &WorkTracker<'_>,
    ) -> Result<()>;
    fn write_end(
        &self,
        writing: &mut Self::Writing,
        output: &mut CancellableOutput<'_, '_>,
    ) -> Result<()>;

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

/// What writing one member holds beyond its payload: the buffer a stored,
/// copied or spooled member is copied and encrypted through.
pub(crate) const WRITE_WORKSPACE: u64 = 1024 * 1024;

/// Writes one archive of `members` to `output`.
pub(crate) fn write_archive<'a, W: LegacyWriter<'a>>(
    mut family: W,
    members: &'a [W::Member],
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
    output: CallerOutput<'_>,
) -> Result<()> {
    if family.encrypts(members) {
        crate::crypto::require_encryption()?;
    }
    let control =
        crate::write_progress::ResourceProgress::new(resources, progress.map(ProgressReporter));
    let reporter = Some(ProgressReporter(&control as &dyn WriteProgress));
    crate::write_progress::check_cancelled(reporter)?;
    let mut output = output.cancellable(reporter);
    family.validate(members, &output)?;

    let sizes = members
        .iter()
        .map(|member| {
            W::unpacked_size(member).map_err(|error| {
                crate::write_stream::member_error(error, W::name(member), "reading source")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let total_bytes = sizes
        .iter()
        .fold(0u64, |total, &size| total.saturating_add(size));
    family.fit(members, &sizes);
    let work = WorkTracker::operation(
        reporter,
        WriteOperation::Compression,
        total_bytes,
        members.len(),
    );

    let mut writing = W::Writing::default();
    family.write_head(&mut writing, &mut output, &work)?;
    // Solid members share one encoder, so they are coded in order.
    match family.chain(members, &work)? {
        Some(mut chain) => {
            for (index, (member, &unpacked_size)) in members.iter().zip(&sizes).enumerate() {
                work.check()?;
                work.entry_started(index, members.len(), W::name(member), unpacked_size);
                family.write_chained(&mut chain, &mut writing, &mut output, member, &work)?;
                W::bytes(member).release();
                work.entry_finished(index, members.len(), W::name(member), unpacked_size);
            }
        }
        None => {
            write_windowed(
                &family,
                members,
                resources,
                &work,
                |_, member, prepared| match prepared {
                    Prepared::Coded(coded) => {
                        family.write(&mut writing, &mut output, member, coded, &work)
                    }
                    Prepared::Copied(permit) => {
                        let _held = permit;
                        family.write_copied(&mut writing, &mut output, member, &work)
                    }
                    Prepared::Streams(permit) => {
                        family.stream(&mut writing, &mut output, member, permit, &work)
                    }
                },
            )?
        }
    }
    family.write_end(&mut writing, &mut output)?;
    work.finish_operation()?;
    work.check()
}

/// A member's size, whether it streams, and the budget it is charged; a
/// directory holds nothing and is charged nothing.
pub(crate) struct Admission {
    pub(crate) unpacked_size: u64,
    pub(crate) streams: bool,
    pub(crate) charge: Option<u64>,
}

/// A member of a window, ready to write.
pub(crate) enum Prepared<C> {
    Coded(C),
    /// Coded as it is written, with the charge it was let in with.
    Streams(Option<MemoryPermit>),
    Copied(Option<MemoryPermit>),
}

/// How many members of `bytes` to prepare side by side. A rewrite's sources
/// are staged a window at a time, in order, so they may allow fewer.
pub(crate) fn preparation_window<'a, 'b: 'a>(
    bytes: impl Iterator<Item = &'a MemberBytes<'b>>,
) -> usize {
    bytes
        .filter_map(MemberBytes::source)
        .map(EntrySource::max_preparation_window)
        .fold(crate::parallel::sliding_window(), usize::min)
}

/// Codes `members` a window at a time on the pool and hands each to `write`,
/// with its index, in order as it lands.
///
/// Each member is charged as it is let into a window, in order, and keeps the
/// charge until it is written: a coded member holds its packed form until
/// then, and a streamed one holds its coder while it is written. Only the
/// member that opens a window waits for room; any other is turned away when
/// there is none, which closes the window, since the room it needs may be held
/// by the members ahead of it.
pub(crate) fn write_windowed<'a, W: Windowed<'a>>(
    family: &W,
    members: &'a [W::Member],
    resources: &WriterResources,
    work: &WorkTracker<'_>,
    mut write: impl FnMut(usize, &'a W::Member, Prepared<W::Coded>) -> Result<()>,
) -> Result<()> {
    let window = preparation_window(members.iter().map(W::bytes));
    // Members let in to stream and not yet written.
    let streaming = std::cell::Cell::new(0usize);
    let (mut admitted, mut written) = (0, 0);
    crate::parallel::map_slice_windowed(
        members,
        window,
        // A member that streams is coded as it is written.
        true,
        |member, opens| {
            if W::STREAMS_ALONE && streaming.get() > 0 && !opens {
                return Ok(None);
            }
            let admission = family.admission(member, streaming.get() > 0, work)?;
            let Some(permit) = charge(resources, work, admission.charge, opens)? else {
                return Ok(None);
            };
            streaming.set(streaming.get() + usize::from(admission.streams));
            work.entry_started(
                admitted,
                members.len(),
                W::name(member),
                admission.unpacked_size,
            );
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
            if matches!(prepared, Prepared::Streams(_)) {
                streaming.set(streaming.get() - 1);
            }
            write(written, member, prepared)?;
            W::bytes(member).release();
            work.entry_finished(written, members.len(), W::name(member), unpacked_size);
            written += 1;
            Ok(())
        },
    )
}

/// Whether a member's samples, each packed alone by `probe`, say to store it
/// rather than code it. A member [`crate::incompressible::screens`] passes
/// over is coded, and `len` is asked only when it doesn't. `charge`, for a
/// caller that holds nothing for the member yet, is the budget the probe's
/// `workspace` is taken from while it runs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn samples_say_store(
    coding: &crate::MemberCoding,
    level: Option<u8>,
    solid: bool,
    bytes: &MemberBytes<'_>,
    len: impl FnOnce() -> Result<u64>,
    charge: Option<&WriterResources>,
    workspace: impl FnOnce() -> Result<u64>,
    work: &WorkTracker<'_>,
    mut probe: impl FnMut(&[u8]) -> Result<usize>,
) -> Result<bool> {
    let Some(len) = crate::incompressible::screens(coding, level, solid, bytes.source(), len)?
    else {
        return Ok(false);
    };
    let _permit = match charge {
        Some(resources) => {
            Some(resources.acquire_serialising_cancellable(workspace()?, &|| work.is_cancelled())?)
        }
        None => None,
    };
    let mut reader = bytes.open()?;
    crate::incompressible::looks_incompressible(&mut *reader, len, |sample| {
        work.check()?;
        probe(sample)
    })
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

#[cfg(test)]
mod tests {
    use crate::streaming::{EntrySource, WriterResources};
    use crate::write_plan::MemberCoding;
    use crate::{ArchiveVersion, FeatureSet, WriteProgressEvent};
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Seen {
        Started(usize, Vec<u8>, u64),
        Finished(usize, Vec<u8>, u64),
    }

    fn members() -> Vec<(&'static str, Vec<u8>, bool)> {
        let text = |lines: usize| {
            (0..lines)
                .flat_map(|line| format!("line {line} of a member that packs\n").into_bytes())
                .collect::<Vec<u8>>()
        };
        let noise = crate::test_data::xorshift(
            crate::incompressible::MIN_MEMBER as usize + 4096,
            0x9e37_79b9,
        );
        vec![
            ("a.txt", text(225), false),
            ("noise.bin", noise, false),
            ("dir", Vec::new(), true),
            ("empty", Vec::new(), false),
            // Above the lowered threshold below, so it streams.
            ("big.txt", text(1000), false),
            ("b.txt", text(30), false),
            ("c.txt", text(500), false),
        ]
    }

    /// Writes `members` with the family's streaming writer, into a volume set
    /// if `volumes`, on a pool of `threads`, and returns the entry events it
    /// reported.
    fn events(target: ArchiveVersion, solid: bool, volumes: bool, threads: usize) -> Vec<Seen> {
        let members = members();
        let seen = Mutex::new(Vec::new());
        let report = |event: WriteProgressEvent<'_>| {
            let event = match event {
                WriteProgressEvent::EntryStarted {
                    index,
                    total_entries,
                    name,
                    input_bytes,
                    ..
                } => {
                    assert_eq!(total_entries, members.len());
                    Seen::Started(index, name.to_vec(), input_bytes)
                }
                WriteProgressEvent::EntryFinished {
                    index,
                    total_entries,
                    name,
                    input_bytes,
                    ..
                } => {
                    assert_eq!(total_entries, members.len());
                    Seen::Finished(index, name.to_vec(), input_bytes)
                }
                _ => return,
            };
            seen.lock().unwrap().push(event);
        };
        let features = FeatureSet {
            solid,
            ..FeatureSet::store_only()
        };
        let write = || {
            // Read on the thread that writes.
            let _above = crate::write_stream::StreamAbove::set(16 * 1024);
            let resources = WriterResources::default();
            let mut out = Vec::new();
            if target.is_rar13_family() {
                let entries: Vec<_> = members
                    .iter()
                    .map(|(name, data, dir)| {
                        crate::rar13::StreamingEntry::new(
                            *name,
                            EntrySource::from_bytes(data.clone()),
                        )
                        .with_file_attr(if *dir { 0x10 } else { 0x20 })
                    })
                    .collect();
                crate::rar13::write_streaming_archive_to(
                    &entries,
                    crate::rar13::WriterOptions::new(target, features),
                    MemberCoding::Compressed,
                    None,
                    &resources,
                    Some(&report),
                    &mut out,
                )
            } else {
                let entries: Vec<_> = members
                    .iter()
                    .map(|(name, data, dir)| {
                        crate::rar15_40::StreamingEntry::new(
                            *name,
                            EntrySource::from_bytes(data.clone()),
                        )
                        .with_file_attr(if *dir { 0x10 } else { 0x20 })
                    })
                    .collect();
                let options = crate::rar15_40::WriterOptions::new(target, features);
                if volumes {
                    let mut sink = crate::volume_sink::CollectedVolumes::new();
                    #[allow(deprecated)]
                    crate::rar15_40::write_volumes_to(
                        &entries,
                        options,
                        MemberCoding::Compressed,
                        64 * 1024,
                        &mut sink,
                        &resources,
                        Some(&report),
                    )
                } else {
                    crate::rar15_40::write_streaming_archive_to(
                        &entries,
                        options,
                        MemberCoding::Compressed,
                        None,
                        &resources,
                        Some(&report),
                        &mut out,
                    )
                }
            }
            .unwrap();
        };
        #[cfg(feature = "parallel")]
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(write);
        #[cfg(not(feature = "parallel"))]
        {
            let _ = threads;
            write();
        }
        seen.into_inner().unwrap()
    }

    #[test]
    fn every_legacy_writer_reports_each_member_in_order() {
        let sizes: Vec<_> = members()
            .into_iter()
            .map(|(name, data, _)| (name.as_bytes().to_vec(), data.len() as u64))
            .collect();
        // One target per family, and a volume set: the events come from the
        // shared writer.
        let writers = [
            (ArchiveVersion::Rar14, false),
            (ArchiveVersion::Rar29, false),
            (ArchiveVersion::Rar29, true),
        ];
        for (target, volumes) in writers {
            for solid in [false, true] {
                for threads in [1, 2, 4] {
                    let seen = events(target, solid, volumes, threads);
                    let case = format!(
                        "{target:?}, volumes {volumes}, solid {solid}, {threads} threads: {seen:?}"
                    );
                    let started: Vec<_> = seen
                        .iter()
                        .filter_map(|event| match event {
                            Seen::Started(index, name, size) => {
                                Some((*index, (name.clone(), *size)))
                            }
                            Seen::Finished(..) => None,
                        })
                        .collect();
                    let finished: Vec<_> = seen
                        .iter()
                        .filter_map(|event| match event {
                            Seen::Finished(index, name, size) => {
                                Some((*index, (name.clone(), *size)))
                            }
                            Seen::Started(..) => None,
                        })
                        .collect();
                    let expected: Vec<_> = sizes.iter().cloned().enumerate().collect();
                    assert_eq!(started, expected, "{case}");
                    assert_eq!(finished, expected, "{case}");
                    // A member is started before it finishes, and finishes
                    // before any member after it does.
                    for index in 0..sizes.len() {
                        let start = seen
                            .iter()
                            .position(|event| matches!(event, Seen::Started(i, ..) if *i == index))
                            .unwrap();
                        let finish = seen
                            .iter()
                            .position(|event| matches!(event, Seen::Finished(i, ..) if *i == index))
                            .unwrap();
                        assert!(start < finish, "{case}");
                        if solid {
                            // A solid run codes one member at a time.
                            assert_eq!(finish, start + 1, "{case}");
                        }
                    }
                }
            }
        }
    }
}
