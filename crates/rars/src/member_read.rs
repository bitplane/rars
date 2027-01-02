//! Several selected payloads decoded through one extraction session.

use crate::{ArchiveReadOptions, ExtractionDecision, ParsedFile, Result, SharedBuffer};
use std::collections::BTreeMap;
use std::io::Write;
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
        }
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
        let buffer = self.buffers.get(&member.index());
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

impl ParsedFile {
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
    pub(crate) fn only_member(&self, index: usize) -> Self {
        match self {
            Self::Rar13(archive) => Self::Rar13(archive.with_only_member(index)),
            Self::Rar15To40(archive) => Self::Rar15To40(archive.with_only_member(index)),
            Self::Rar50Plus(archive) => Self::Rar50Plus(archive.with_only_member(index)),
        }
    }

    /// `None` for a member without a payload, or for no member.
    #[cfg(any(feature = "write", all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn read_member_at_with_options(
        &self,
        index: usize,
        options: ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        options.check_cancelled()?;
        let Some(mut selector) = IndexSelector::new(self, |at| at == index) else {
            return Ok(None);
        };
        let batch = ReadBatch::new(&[index]);
        let handler = |member: &crate::ArchiveMember, error: &crate::Error| {
            batch.failed(&options, member, error)
        };
        self.extract_with_control(options.wrapping_member_errors(&handler), |member| {
            Ok(selector.decide(member, |index| {
                batch.writer(index).expect("only the chosen member opens")
            }))
        })?;
        Ok(batch.finish().pop().flatten())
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
    pub(crate) fn new(archive: &ParsedFile, chosen: C) -> Option<Self> {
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
        } else {
            unchosen(member, self.solid)
        }
    }
}

/// A solid archive's later members need the history of one that nobody asked for.
pub(crate) fn unchosen(member: &crate::ArchiveMember, solid: bool) -> ExtractionDecision {
    if solid && member.meta.has_payload() {
        ExtractionDecision::Extract(Box::new(std::io::sink()))
    } else {
        ExtractionDecision::Skip
    }
}

/// In a `solid` archive the members between are decoded too, for their history.
pub(crate) fn read_selected(
    indices: &[usize],
    options: ArchiveReadOptions<'_>,
    solid: bool,
    walk: impl FnOnce(
        ArchiveReadOptions<'_>,
        &mut crate::extraction_control::Selector<'_>,
    ) -> Result<()>,
) -> Result<Vec<Option<Vec<u8>>>> {
    let batch = ReadBatch::new(indices);
    let handler =
        |member: &crate::ArchiveMember, error: &crate::Error| batch.failed(&options, member, error);
    let read = options.wrapping_member_errors(&handler);
    let mut selector = |member: &crate::ArchiveMember| {
        if member.meta.has_payload() {
            if let Some(writer) = batch.writer(member.index()) {
                return Ok(crate::ExtractionDecision::Extract(writer));
            }
        }
        Ok(unchosen(member, solid))
    };
    walk(read, &mut selector)?;
    Ok(batch.finish())
}
