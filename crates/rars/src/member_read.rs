//! Several selected payloads decoded through one extraction session.

use crate::{Archive, ArchiveReadOptions, ExtractionDecision, Result, SharedBuffer};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Bytes = Arc<Mutex<Option<Vec<u8>>>>;

struct SelectedBuffer {
    first_position: usize,
    duplicates: Vec<usize>,
    bytes: Bytes,
}

struct ReadBatch {
    buffers: BTreeMap<usize, SelectedBuffer>,
    length: usize,
    /// Members the selector was asked about: one that fails is the last of them.
    asked: AtomicUsize,
}

impl ReadBatch {
    fn new(indices: &[usize]) -> Self {
        let mut buffers = BTreeMap::<usize, SelectedBuffer>::new();
        for (position, &index) in indices.iter().enumerate() {
            buffers
                .entry(index)
                .and_modify(|buffer| buffer.duplicates.push(position))
                .or_insert_with(|| SelectedBuffer {
                    first_position: position,
                    duplicates: Vec::new(),
                    bytes: Arc::new(Mutex::new(None)),
                });
        }
        Self {
            buffers,
            length: indices.len(),
            asked: AtomicUsize::new(0),
        }
    }

    /// The index of the member the selector is asked about.
    fn ask(&self) -> usize {
        self.asked.fetch_add(1, Ordering::Relaxed)
    }

    /// Calls `caller` about a member that failed, and empties its buffer, which
    /// holds nothing verified, unless salvaging.
    fn failed(
        &self,
        options: &ArchiveReadOptions<'_>,
        member: &crate::ArchiveMember,
        error: &crate::Error,
    ) -> Result<crate::ExtractionErrorAction> {
        let Some(caller) = options.member_errors else {
            return Ok(crate::ExtractionErrorAction::Abort);
        };
        let action = (caller.0)(member, error)?;
        let index = self.asked.load(Ordering::Relaxed).checked_sub(1);
        let buffer = index.and_then(|index| self.buffers.get(&index));
        if let Some(buffer) = buffer.filter(|_| !options.salvage) {
            let mut bytes = buffer
                .bytes
                .lock()
                .expect("member buffer mutex is not poisoned");
            if let Some(bytes) = bytes.as_mut() {
                bytes.clear();
            }
        }
        Ok(action)
    }

    fn contains(&self, index: usize) -> bool {
        self.buffers.contains_key(&index)
    }

    fn writer(&self, index: usize) -> Option<Box<dyn Write>> {
        let buffer = self.buffers.get(&index)?;
        *buffer
            .bytes
            .lock()
            .expect("member buffer mutex is not poisoned") = Some(Vec::new());
        Some(Box::new(SharedBuffer(Arc::clone(&buffer.bytes))))
    }

    fn finish(self) -> Vec<Option<Vec<u8>>> {
        let mut result = vec![None; self.length];
        for buffer in self.buffers.into_values() {
            if let Some(bytes) = buffer
                .bytes
                .lock()
                .expect("member buffer mutex is not poisoned")
                .take()
            {
                for position in buffer.duplicates {
                    result[position] = Some(bytes.clone());
                }
                // Unique selections transfer their output without a payload copy.
                result[buffer.first_position] = Some(bytes);
            }
        }
        result
    }
}

impl Archive {
    /// Whether archive or member headers declare solid decoding dependencies.
    /// This uses the same conservative policy as controlled extraction.
    pub fn is_solid(&self) -> bool {
        let main_solid = match self {
            Self::Rar13(archive) => archive.main.is_solid(),
            Self::Rar15To40(archive) => archive.main.is_solid(),
            Self::Rar50Plus(archive) => archive.main.is_solid(),
        };
        main_solid || self.member_refs().any(|member| member.is_solid())
    }

    /// A copy holding only the member at `index`.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn only_member(&self, index: usize) -> Self {
        match self {
            Self::Rar13(archive) => Self::Rar13(archive.with_only_member(index)),
            Self::Rar15To40(archive) => Self::Rar15To40(archive.with_only_member(index)),
            Self::Rar50Plus(archive) => Self::Rar50Plus(archive.with_only_member(index)),
        }
    }

    /// Reads several members by archive-order index using one decoder session.
    /// See [`Self::read_members_at_with_options`] for selection and budget rules.
    pub fn read_members_at(
        &self,
        indices: &[usize],
        password: Option<&[u8]>,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        self.read_members_at_with_options(
            indices,
            ArchiveReadOptions::with_optional_password(password),
        )
    }

    /// Reads selected payloads in one pass, avoiding repeated solid-prefix decoding.
    ///
    /// Results follow the requested order, including duplicate indices. Missing
    /// members, directories and RAR 5 redirections without a data area return
    /// `None`. Each selected payload
    /// is decoded once; repeated results copy its verified bytes. Independent
    /// unselected payloads are skipped. Solid predecessors are decoded and
    /// verified once, even when their output is discarded.
    ///
    /// Output budgets are shared across this call and include all decoded bytes;
    /// returning another copy of a selected payload does not decode it again or
    /// consume logical output quota again. Result buffers are caller output, not
    /// decoder workspace. No buffers are returned if any selected payload or
    /// required predecessor fails, unless a
    /// [member error handler](ArchiveReadOptions::with_member_error_handler)
    /// carries on past it: a selected member that failed then comes back empty,
    /// or under [salvage](ArchiveReadOptions::with_salvage) with what was
    /// delivered of it. Cancellation is checked for empty selections.
    pub fn read_members_at_with_options(
        &self,
        indices: &[usize],
        options: ArchiveReadOptions<'_>,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        self.read_members_at_wrapped(indices, options, |_, writer| writer)
    }

    /// Reads as [`Self::read_members_at_with_options`] does, passing each selected
    /// payload's destination through `wrap` before decoding into it, so a caller can
    /// watch the bytes arrive.
    ///
    /// `wrap` is called once per distinct selected payload, in archive order, and the
    /// writer it returns must pass every byte on to the one it was given. Solid
    /// predecessors decoded only for their history are not shown to it.
    pub fn read_members_at_wrapped(
        &self,
        indices: &[usize],
        options: ArchiveReadOptions<'_>,
        mut wrap: impl FnMut(&crate::ArchiveMember, Box<dyn Write>) -> Box<dyn Write>,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        options.check_cancelled()?;
        let batch = ReadBatch::new(indices);
        if indices.is_empty() {
            return Ok(batch.finish());
        }
        let Some(mut selector) = IndexSelector::new(self, |index| batch.contains(index)) else {
            return Ok(batch.finish());
        };
        let handler = |member: &crate::ArchiveMember, error: &crate::Error| {
            batch.failed(&options, member, error)
        };
        let read = match options.member_errors {
            Some(_) => options.with_member_error_handler(&handler),
            None => options,
        };
        self.extract_with_control(read, |member| {
            batch.ask();
            Ok(selector.decide(member, |index| {
                wrap(
                    member,
                    batch.writer(index).expect("only chosen members open"),
                )
            }))
        })?;
        Ok(batch.finish())
    }
}

/// What a read of the members at chosen archive-order indices decodes, member by member: each
/// chosen file into its own writer and, in a solid archive, every file before the last chosen one
/// into a sink, which keeps solid history and charges the discarded bytes to the output limits.
/// Directories and RAR 5 redirections without a data area open nothing.
pub(crate) struct IndexSelector<C> {
    chosen: C,
    last: usize,
    solid: bool,
    next: usize,
}

impl<C: Fn(usize) -> bool> IndexSelector<C> {
    /// `None` when no chosen member has a payload to read.
    pub(crate) fn new(archive: &Archive, chosen: C) -> Option<Self> {
        let last = archive
            .member_refs()
            .enumerate()
            .filter(|(index, member)| chosen(*index) && member.has_payload())
            .map(|(index, _)| index)
            .last()?;
        Some(Self {
            chosen,
            last,
            solid: archive.is_solid(),
            next: 0,
        })
    }

    /// The decision for the next member; `open` supplies a chosen member's writer.
    pub(crate) fn decide(
        &mut self,
        member: &crate::ArchiveMember,
        open: impl FnOnce(usize) -> Box<dyn Write>,
    ) -> ExtractionDecision {
        let index = self.next;
        self.next += 1;
        let meta = &member.meta;
        if index > self.last {
            ExtractionDecision::Stop
        } else if !meta.has_payload() {
            ExtractionDecision::Skip
        } else if (self.chosen)(index) {
            ExtractionDecision::Extract(open(index))
        } else if self.solid {
            ExtractionDecision::Extract(Box::new(std::io::sink()))
        } else {
            ExtractionDecision::Skip
        }
    }
}

// Redirections have logical indices but open a writer only for a data area,
// as links read as payloads do. Continuation headers share the logical index
// of their first fragment.
pub(crate) fn volume_output_indices(archives: &[Archive]) -> impl Iterator<Item = usize> + '_ {
    archives
        .iter()
        .flat_map(Archive::member_refs)
        .filter(|member| !member.is_split_before())
        .enumerate()
        .filter_map(|(index, member)| {
            let opened = match member {
                crate::ArchiveMemberRef::Rar50Plus(file) => {
                    !file.is_redirection() || file.packed_size() > 0
                }
                _ => true,
            };
            opened.then_some(index)
        })
}

/// Reads several logical volume members in one traversal of the volume set.
/// See [`read_volume_members_at_with_options`] for budget and selection rules.
pub fn read_volume_members_at(
    archives: &[Archive],
    indices: &[usize],
    password: Option<&[u8]>,
) -> Result<Vec<Option<Vec<u8>>>> {
    read_volume_members_at_with_options(
        archives,
        indices,
        ArchiveReadOptions::with_optional_password(password),
    )
}

/// Reads selected logical volume members, preserving order and duplicate indices.
///
/// Missing members, directories and RAR 5 redirections without a data area
/// return `None`. Members up to
/// the last selected one are visited. Unselected ones are skipped, except in a
/// solid set or when split across volumes, where they are decoded and
/// verified, and discarded output counts against shared quotas. Each payload is
/// decoded once. Copies returned for repeated indices do not consume
/// additional logical output quota. No result buffers escape on failure, unless
/// a handler carries on past it, as in [`Archive::read_members_at_with_options`].
pub fn read_volume_members_at_with_options(
    archives: &[Archive],
    indices: &[usize],
    options: ArchiveReadOptions<'_>,
) -> Result<Vec<Option<Vec<u8>>>> {
    options.check_cancelled()?;
    crate::check_volume_set(archives)?;
    let batch = ReadBatch::new(indices);
    let Some(&last) = indices.iter().max() else {
        return Ok(batch.finish());
    };
    let solid = archives.first().is_some_and(Archive::is_solid);
    let handler =
        |member: &crate::ArchiveMember, error: &crate::Error| batch.failed(&options, member, error);
    let read = match options.member_errors {
        Some(_) => options.with_member_error_handler(&handler),
        None => options,
    };
    let mut selector = |member: &crate::ArchiveMember| {
        let index = batch.ask();
        let meta = &member.meta;
        if meta.has_payload() {
            if let Some(writer) = batch.writer(index) {
                return Ok(crate::ExtractionDecision::Extract(writer));
            }
        }
        let carried = (solid || meta.is_split_after) && meta.has_payload();
        Ok(if carried {
            crate::ExtractionDecision::Extract(Box::new(std::io::sink()))
        } else {
            crate::ExtractionDecision::Skip
        })
    };
    crate::extract_volume_set(
        archives,
        read,
        &mut |_| unreachable!("the selector supplies every writer"),
        crate::extraction_links::Links::AsPayload,
        Some(&mut selector),
        crate::volume_extract::VolumeInput::Selected(crate::volume_extract::VolumeSelection {
            volume: 0,
            first_file: 0,
            members: last.saturating_add(1),
        }),
    )?;
    Ok(batch.finish())
}
