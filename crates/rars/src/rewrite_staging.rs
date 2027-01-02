//! Verified payload staging for archive rewrites.

use crate::{ArchiveMember, ArchiveReadOptions, EntrySource, Error, ParsedFile, Result};
use std::path::PathBuf;
use std::sync::Arc;

/// Where payloads are staged, and the inclusive limit on how many of their bytes are at once.
#[derive(Debug, Clone)]
pub(crate) struct RewriteStaging {
    pub(crate) directory: PathBuf,
    pub(crate) max_staged_bytes: u64,
}

/// Only a set's last part records a split member's whole size, so it is carried onto the first.
#[derive(Debug, Clone)]
pub(crate) struct VolumeSetMember {
    /// Counting the set's first volume as 0.
    pub(crate) volume_index: usize,
    pub(crate) index_in_volume: usize,
    pub(crate) member: ArchiveMember,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod pipeline;

/// Bare WebAssembly has no threads to overlap staging with writing, so payloads
/// are all staged, in memory, before the write starts and nothing delivers early.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod pipeline {
    use crate::atomic64::AtomicU64;
    use crate::{EntrySource, Result};
    use std::sync::Arc;

    pub(super) enum Delivery {}

    impl Delivery {
        pub(super) fn used(&self) -> &Arc<AtomicU64> {
            match *self {}
        }

        pub(super) fn wait_for(&self, _: usize) -> Result<()> {
            match *self {}
        }

        pub(super) fn publish(&self, _: usize, _: EntrySource) -> Result<()> {
            match *self {}
        }
    }
}

impl ParsedFile {
    /// Set rewrites number members by this list, each counted once however many volumes it spans.
    pub(crate) fn volume_set_members(
        &self,
        later_volumes: &[Arc<ParsedFile>],
    ) -> Result<Vec<VolumeSetMember>> {
        let broken = |volume: usize| Error::InVolume {
            index: volume,
            source: Box::new(Error::InvalidHeader(
                "volume does not continue the member split from the volume before it",
            )),
        };
        let mut members: Vec<VolumeSetMember> = Vec::new();
        let mut pending = false;
        for (volume, archive) in std::iter::once(self)
            .chain(later_volumes.iter().map(Arc::as_ref))
            .enumerate()
        {
            for (index_in_volume, member) in archive.members().enumerate() {
                let split_after = member.meta.is_split_after;
                if member.meta.is_split_before {
                    let first = members
                        .last_mut()
                        .filter(|first| {
                            pending
                                && index_in_volume == 0
                                && first.member.meta.name == member.meta.name
                        })
                        .ok_or_else(|| broken(volume))?;
                    if !split_after {
                        first.member.meta.unpacked_size = member.meta.unpacked_size;
                        first.member.place.size_unknown = member.place.size_unknown;
                    }
                } else if pending {
                    return Err(broken(volume));
                } else {
                    let index = members.len();
                    members.push(VolumeSetMember {
                        volume_index: volume,
                        index_in_volume,
                        member: member.at(index, volume, index_in_volume),
                    });
                }
                pending = split_after;
            }
        }
        if pending {
            return Err(Error::InVolume {
                index: later_volumes.len() + 1,
                source: Box::new(Error::MissingVolume),
            });
        }
        Ok(members)
    }

    /// Indices follow [`Self::volume_set_members`], so a split member stages whole.
    pub(crate) fn with_rewrite_sources_from_volumes<T>(
        &self,
        later_volumes: &[Arc<ParsedFile>],
        indices: &[usize],
        options: ArchiveReadOptions<'_>,
        staging: &RewriteStaging,
        progress: Option<&dyn crate::WriteProgress>,
        consume: impl FnOnce(Vec<EntrySource>) -> Result<T>,
    ) -> Result<T> {
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        {
            pipeline::run(
                self,
                later_volumes,
                indices,
                options,
                staging,
                progress,
                consume,
            )
        }
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        {
            consume(native::stage(
                self,
                later_volumes,
                indices,
                options,
                staging,
                progress,
                None,
            )?)
        }
    }

    /// Members as a rewrite numbers them: this archive's own, or the set's when it continues.
    fn rewrite_members(&self, later_volumes: &[Arc<ParsedFile>]) -> Result<Vec<ArchiveMember>> {
        if later_volumes.is_empty() {
            return Ok(self.members().collect());
        }
        Ok(self
            .volume_set_members(later_volumes)?
            .into_iter()
            .map(|member| member.member)
            .collect())
    }
}

mod native {
    use super::*;
    use crate::atomic64::AtomicU64;
    use crate::extraction_links::Links;
    use crate::read_progress::{ReadProgress, ReadProgressEvent, ReadTracker};
    use crate::volume_extract::VolumeInput;
    use crate::{
        streaming::Spool, Error, ExtractionDecision, ReadCancellation, WriteOperation,
        WriteProgress, WriteProgressEvent, WriterResources,
    };
    use std::sync::atomic::Ordering;
    use std::{
        cell::RefCell,
        collections::{BTreeMap, HashSet},
        io::Write,
        rc::Rc,
    };

    struct Sink {
        spool: Rc<RefCell<Spool>>,
        used: Arc<AtomicU64>,
        limit: u64,
    }

    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let count = bytes.len() as u64;
            let mut used = self.used.load(Ordering::Acquire);
            loop {
                let Some(required) = used
                    .checked_add(count)
                    .filter(|required| *required <= self.limit)
                else {
                    return Err(std::io::Error::other(Error::LimitExceeded(
                        crate::LimitDetail::new(
                            crate::LimitKind::RewriteStaging,
                            self.limit,
                            used.saturating_add(count),
                        ),
                    )));
                };
                match self.used.compare_exchange_weak(
                    used,
                    required,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => used = actual,
                }
            }
            let written = match self.spool.borrow_mut().write(bytes) {
                Ok(written) => written,
                Err(error) => {
                    self.used.fetch_sub(count, Ordering::AcqRel);
                    return Err(error);
                }
            };
            self.used
                .fetch_sub(count - written as u64, Ordering::AcqRel);
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.spool.borrow_mut().flush()
        }
    }

    impl Drop for Sink {
        fn drop(&mut self) {
            self.spool.borrow_mut().park();
        }
    }

    struct Progress<'a> {
        callback: &'a dyn WriteProgress,
        cancellation: &'a ReadCancellation,
        total: u64,
        entries: usize,
    }

    impl Progress<'_> {
        fn check(&self) -> Result<()> {
            if self.callback.is_cancelled() {
                self.cancellation.cancel();
                Err(Error::Cancelled)
            } else {
                Ok(())
            }
        }

        fn report(&self, event: WriteProgressEvent<'_>) -> Result<()> {
            self.check()?;
            self.callback.report(event);
            self.check()
        }

        fn finish_entry(&self, entry: &(usize, Vec<u8>, u64)) -> Result<()> {
            self.report(WriteProgressEvent::EntryFinished {
                operation: WriteOperation::Staging,
                index: entry.0,
                total_entries: self.entries,
                name: &entry.1,
                input_bytes: entry.2,
            })
        }
    }

    impl ReadProgress for Progress<'_> {
        fn report(&self, event: ReadProgressEvent<'_>) {
            if let ReadProgressEvent::Advanced {
                completed_bytes, ..
            } = event
            {
                // Cancelling is how this stops the decoder.
                let _ = self.report(WriteProgressEvent::Advanced {
                    operation: WriteOperation::Staging,
                    completed_bytes,
                    total_bytes: self.total,
                    pass: 1,
                });
            }
        }
    }

    pub(super) fn stage(
        archive: &ParsedFile,
        later_volumes: &[Arc<ParsedFile>],
        indices: &[usize],
        options: ArchiveReadOptions<'_>,
        staging: &RewriteStaging,
        progress: Option<&dyn WriteProgress>,
        delivery: Option<&super::pipeline::Delivery>,
    ) -> Result<Vec<EntrySource>> {
        options.check_cancelled()?;
        if progress
            .as_ref()
            .is_some_and(|progress| progress.is_cancelled())
        {
            return Err(Error::Cancelled);
        }
        let mut selected = BTreeMap::new();
        for &index in indices {
            if selected.insert(index, None).is_some() {
                return Err(Error::DuplicateEntry);
            }
        }
        let Some(&last) = selected.keys().next_back() else {
            return Ok(Vec::new());
        };
        let mut required = 0u64;
        let mut found = 0;
        let solid = archive.is_solid();
        let mut total = 0u64;
        let mut entries = 0;
        let members = archive.rewrite_members(later_volumes)?;
        for (index, member) in members.iter().enumerate() {
            options.check_cancelled()?;
            if index <= last
                && (selected.contains_key(&index) || solid)
                && !member.meta.is_directory
                && !member.meta.is_redirection
            {
                total = total.saturating_add(member.meta.unpacked_size);
                entries += 1;
            }
            if !selected.contains_key(&index) {
                continue;
            }
            let meta = &member.meta;
            // A set's members are listed whole, so only a lone volume's split member is a fragment.
            if meta.is_directory
                || meta.is_redirection
                || meta.is_split_before
                || (meta.is_split_after && later_volumes.is_empty())
            {
                return Err(Error::InvalidArgument(
                    "rewrite staging requires unsplit payload members",
                ));
            }
            let sum = if delivery.is_some() {
                Some(required.max(meta.unpacked_size))
            } else {
                required.checked_add(meta.unpacked_size)
            };
            if sum.is_none_or(|sum| sum > staging.max_staged_bytes) {
                return Err(Error::LimitExceeded(crate::LimitDetail::new(
                    crate::LimitKind::RewriteStaging,
                    staging.max_staged_bytes,
                    sum.unwrap_or(u64::MAX),
                )));
            }
            required = sum.unwrap();
            found += 1;
        }
        if found != selected.len() {
            return Err(Error::EntryNotFound);
        }
        let cancellation = options
            .cancellation
            .map_or_else(ReadCancellation::new, ReadCancellation::child);
        let options = ArchiveReadOptions {
            cancellation: Some(&cancellation),
            ..options
        };
        let progress = progress.map(|callback| Progress {
            callback,
            cancellation: &cancellation,
            total,
            entries,
        });
        if let Some(progress) = &progress {
            progress.report(WriteProgressEvent::OperationStarted {
                operation: WriteOperation::Staging,
                total_bytes: Some(total),
                total_entries: Some(entries),
                pass: 1,
            })?;
        }
        let resources = WriterResources::budgeting(0).with_temp_dir(&staging.directory);
        let used = delivery.map_or_else(
            || Arc::new(AtomicU64::new(0)),
            |delivery| delivery.used().clone(),
        );
        let mut index = 0;
        let mut pending = None;
        let mut decoded = 0;
        let mut staged_pending = None;
        let mut visit = || {
            publish_pending(&mut staged_pending, &mut selected, delivery)?;
            if let Some(progress) = &progress {
                if let Some(entry) = pending.take() {
                    progress.finish_entry(&entry)?;
                }
            }
            let current = index;
            index += 1;
            if current > last {
                return Ok(ExtractionDecision::Stop);
            }
            let member = members.get(current).ok_or(Error::InvalidHeader(
                "extraction passed more members than the archive lists",
            ))?;
            let wanted = selected.contains_key(&current);
            let dependency = solid && !member.meta.is_directory && !member.meta.is_redirection;
            if !wanted && !dependency {
                return Ok(ExtractionDecision::Skip);
            }
            if let Some(delivery) = delivery {
                // Dependencies are decoded only on demand for the next retained member.
                let next = selected
                    .range(current..)
                    .next()
                    .map(|(&index, _)| index)
                    .unwrap_or(last);
                delivery.wait_for(next)?;
            }
            if let Some(progress) = &progress {
                progress.report(WriteProgressEvent::EntryStarted {
                    operation: WriteOperation::Staging,
                    index: decoded,
                    total_entries: entries,
                    name: &member.meta.name,
                    input_bytes: member.meta.unpacked_size,
                })?;
                pending = Some((decoded, member.meta.name.clone(), member.meta.unpacked_size));
            }
            decoded += 1;
            let sink: Box<dyn Write> = if let Some(slot) = selected.get_mut(&current) {
                let spool = Rc::new(RefCell::new(Spool::create(&resources)?));
                *slot = Some(spool.clone());
                staged_pending = Some(current);
                Box::new(Sink {
                    spool,
                    used: used.clone(),
                    limit: staging.max_staged_bytes,
                })
            } else {
                Box::new(std::io::sink())
            };
            Ok(ExtractionDecision::Extract(sink))
        };
        let wanted: HashSet<_> = indices.iter().copied().collect();
        let is_set = !later_volumes.is_empty();
        let tracker = progress.as_ref().map(|progress| {
            ReadTracker::start(progress, Some(&members), Some(&wanted), solid, is_set)
                .in_pieces_of(64 * 1024)
        });
        let options = match &tracker {
            Some(tracker) => options.tracked_by(tracker),
            None => options,
        };
        if later_volumes.is_empty() {
            archive.extract_with_control(options, |_| visit())?;
        } else {
            archive.extract_volume_feed(
                later_volumes
                    .iter()
                    .map(|volume| Ok(ParsedFile::clone(volume))),
                options,
                &mut |_| unreachable!("the selector supplies every writer"),
                Links::AsPayload,
                Some(&mut |_: &crate::ArchiveMember| visit()),
                VolumeInput::ArrivingUpTo(last + 1),
            )?;
        }
        if let Some(progress) = &progress {
            if let Some(entry) = pending.take() {
                progress.finish_entry(&entry)?;
            }
            progress.report(WriteProgressEvent::OperationFinished {
                operation: WriteOperation::Staging,
                total_bytes: Some(total),
                total_entries: Some(entries),
                pass: 1,
            })?;
        }
        publish_pending(&mut staged_pending, &mut selected, delivery)?;
        if delivery.is_some() {
            return Ok(Vec::new());
        }
        indices
            .iter()
            .map(|index| {
                let spool = selected
                    .remove(index)
                    .flatten()
                    .ok_or(Error::InvalidHeader("staged rewrite member disappeared"))?;
                let spool = Rc::try_unwrap(spool)
                    .map_err(|_| Error::InvalidHeader("rewrite sink still active"))?
                    .into_inner();
                Ok(spool.into_source())
            })
            .collect()
    }

    fn publish_pending(
        pending: &mut Option<usize>,
        selected: &mut BTreeMap<usize, Option<Rc<RefCell<Spool>>>>,
        delivery: Option<&super::pipeline::Delivery>,
    ) -> Result<()> {
        if let (Some(index), Some(delivery)) = (pending.take(), delivery) {
            let spool = selected
                .remove(&index)
                .flatten()
                .ok_or(Error::WriterFailure("rewrite spool disappeared"))?;
            let spool = Rc::try_unwrap(spool)
                .map_err(|_| Error::WriterFailure("rewrite sink still active"))?
                .into_inner();
            delivery.publish(index, spool.into_source())?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn runtime_limit_counts_all_sinks_and_refuses_before_writing() {
            let root = crate::scratch::case("rewrite-runtime-limit");
            let resources = WriterResources::budgeting(0).with_temp_dir(&*root);
            let used = Arc::new(AtomicU64::new(0));
            let make_sink = || Sink {
                spool: Rc::new(RefCell::new(Spool::create(&resources).unwrap())),
                used: used.clone(),
                limit: 5,
            };
            let mut first = make_sink();
            let mut second = make_sink();
            first.write_all(b"abc").unwrap();
            second.write_all(b"de").unwrap();
            let error = Error::from(second.write_all(b"f").unwrap_err());
            assert_eq!(
                error,
                Error::LimitExceeded(crate::LimitDetail::new(
                    crate::LimitKind::RewriteStaging,
                    5,
                    6
                ))
            );
            assert_eq!(used.load(Ordering::Acquire), 5);
            assert_eq!(second.spool.borrow().len(), 2);
        }

        #[test]
        fn spool_write_failure_releases_the_provisional_staging_charge() {
            let root = crate::scratch::case("rewrite-spool-write-failure");
            let resources = WriterResources::budgeting(0).with_temp_dir(&*root);
            let used = Arc::new(AtomicU64::new(0));
            let mut sink = Sink {
                spool: Rc::new(RefCell::new(Spool::create_on_disk(&resources).unwrap())),
                used: used.clone(),
                limit: 16,
            };
            sink.flush().unwrap();
            sink.spool.borrow_mut().park();
            let path = std::fs::read_dir(&root)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            std::fs::remove_file(path).unwrap();
            assert_eq!(
                sink.write(b"payload").unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            assert_eq!(used.load(Ordering::Acquire), 0);
        }
    }
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests;
