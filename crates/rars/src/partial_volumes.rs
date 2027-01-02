//! Reading what survives of a volume set with volumes missing.

use crate::filename::{decoded_name, LegacyNameEncoding};
use crate::{ArchiveMemberRef, ParsedFile, Result};
use std::borrow::Cow;

/// Which ends of a split member lie in volumes that were not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MissingPart {
    /// The member starts in an earlier volume.
    Start,
    /// The member continues into a later volume.
    End,
    /// The member starts before and continues after the volumes given.
    Both,
}

/// A split member [`drop_incomplete_members`] removed because part of it is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IncompleteMember {
    /// The stored name of the first fragment present.
    pub name: Vec<u8>,
    /// The format supplied Unicode; legacy encoding overrides must not apply.
    pub name_is_unicode: bool,
    /// Index, among the volumes given, of the first one holding part of the member.
    pub volume: usize,
    pub missing: MissingPart,
}

impl IncompleteMember {
    /// The name decoded as [`ArchiveMember::decoded_name`](crate::ArchiveMember::decoded_name)
    /// would.
    pub fn decoded_name(&self, encoding: Option<LegacyNameEncoding>) -> Result<Cow<'_, [u8]>> {
        decoded_name(&self.name, self.name_is_unicode, encoding)
    }
}

/// Removes the fragments of every split member whose start or end lies
/// outside `volumes`, and returns those members in archive order.
///
/// `volumes` are consecutive volumes of one set, as the volume functions take
/// them, but the set may begin late or end early. Afterwards every member
/// left starts and ends inside them, so they can be tested or extracted as
/// usual: with [`crate::test_volumes_with_options_and_callback`] and
/// [`crate::extract_volumes_with_links`], or on its own for a single volume.
/// A complete set loses nothing. A continuation that does not match the
/// member before it (a different method, encryption or known size) is taken
/// as a break in the set: the member before it is missing its end, and the
/// continuation its start. Archives that are not volumes are left alone.
pub fn drop_incomplete_members(volumes: &mut [ParsedFile]) -> Vec<IncompleteMember> {
    let (incomplete, fragments) = find_incomplete_members(&*volumes, &[]);
    for (index, end) in fragments {
        remove_file(&mut volumes[index], end);
    }
    incomplete
}

/// [`drop_incomplete_members`], where no member goes on into a volume in `after_gaps`.
#[cfg(feature = "write")]
pub(crate) fn drop_incomplete(volumes: &mut [std::sync::Arc<ParsedFile>], after_gaps: &[usize]) {
    let (_, fragments) = find_incomplete_members(volumes.iter().map(|v| &**v), after_gaps);
    for (index, end) in fragments {
        remove_file(std::sync::Arc::make_mut(&mut volumes[index]), end);
    }
}

/// What [`drop_incomplete_members`] removes: the members, and the volume and end of each fragment.
/// No member goes on into a volume in `after_gaps`, whatever its headers match.
pub(crate) fn find_incomplete_members<'v>(
    volumes: impl IntoIterator<Item = &'v ParsedFile>,
    after_gaps: &[usize],
) -> (Vec<IncompleteMember>, Vec<(usize, End)>) {
    let mut incomplete = Vec::new();
    let mut drops = Vec::new();
    let mut running: Option<Chain> = None;
    for (index, volume) in volumes.into_iter().enumerate() {
        let (first, last) = split_ends(volume);
        let carried = running.take().and_then(|mut chain| match &first {
            Some(first) if !after_gaps.contains(&index) && chain.key.continues_as(&first.key) => {
                chain.key.take_size(&first.key);
                Some(chain)
            }
            _ => {
                chain.close(true, &mut incomplete, &mut drops);
                None
            }
        });
        if let Some(first) = first {
            let mut chain = carried.unwrap_or_else(|| Chain::new(index, &first, true));
            chain.fragments.push((index, End::First));
            if first.after {
                running = Some(chain);
                continue;
            }
            chain.close(false, &mut incomplete, &mut drops);
        }
        if let Some(last) = last {
            let mut chain = Chain::new(index, &last, false);
            chain.fragments.push((index, End::Last));
            running = Some(chain);
        }
    }
    if let Some(chain) = running {
        chain.close(true, &mut incomplete, &mut drops);
    }
    (incomplete, drops)
}

/// Removes the fragment `volume` starts with, if it continues a member from the
/// volume before, and returns whether that member goes on into the next volume.
/// For a set read from a later volume, as its volumes arrive: while this returns
/// true, the next volume starts with more of the same member.
pub fn drop_leading_fragment(volume: &mut ParsedFile) -> bool {
    let (Some(first), _) = split_ends(volume) else {
        return false;
    };
    remove_file(volume, End::First);
    first.after
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum End {
    First,
    Last,
}

/// What ties a member's fragments together, since their stored names may differ.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemberKey {
    /// `None` when the header marks it unknown, as a set written from stdin
    /// does on every fragment but the last.
    size: Option<u64>,
    coding: u64,
    encrypted: bool,
}

impl MemberKey {
    pub(crate) fn of(member: ArchiveMemberRef<'_>) -> Self {
        match member {
            ArchiveMemberRef::Rar13(entry) => Self {
                size: Some(u64::from(entry.header.unp_size)),
                coding: u64::from(entry.header.method),
                encrypted: entry.is_encrypted(),
            },
            ArchiveMemberRef::Rar15To40(file) => Self {
                size: file.known_unp_size(),
                coding: u64::from(file.method) | u64::from(file.unp_ver) << 8,
                encrypted: file.is_encrypted(),
            },
            ArchiveMemberRef::Rar50Plus(file) => Self {
                size: file.known_unpacked_size(),
                coding: file.compression_info,
                encrypted: file.encrypted,
            },
        }
    }

    /// Whether `next` can continue a member with this key. An unknown size
    /// matches any size.
    pub(crate) fn continues_as(&self, next: &MemberKey) -> bool {
        let sizes_agree = match (self.size, next.size) {
            (Some(size), Some(next)) => size == next,
            _ => true,
        };
        sizes_agree && self.coding == next.coding && self.encrypted == next.encrypted
    }

    /// Once a fragment states the size, the rest must agree with it.
    pub(crate) fn take_size(&mut self, next: &MemberKey) {
        self.size = self.size.or(next.size);
    }
}

struct Fragment {
    before: bool,
    after: bool,
    name: Vec<u8>,
    name_is_unicode: bool,
    key: MemberKey,
}

/// The fragments of one member found so far, in volume order.
struct Chain {
    name: Vec<u8>,
    name_is_unicode: bool,
    volume: usize,
    key: MemberKey,
    missing_start: bool,
    fragments: Vec<(usize, End)>,
}

impl Chain {
    fn new(volume: usize, fragment: &Fragment, missing_start: bool) -> Self {
        Self {
            name: fragment.name.clone(),
            name_is_unicode: fragment.name_is_unicode,
            volume,
            key: fragment.key,
            missing_start,
            fragments: Vec::new(),
        }
    }

    fn close(
        self,
        missing_end: bool,
        incomplete: &mut Vec<IncompleteMember>,
        drops: &mut Vec<(usize, End)>,
    ) {
        let missing = match (self.missing_start, missing_end) {
            (false, false) => return,
            (true, false) => MissingPart::Start,
            (false, true) => MissingPart::End,
            (true, true) => MissingPart::Both,
        };
        drops.extend(self.fragments);
        incomplete.push(IncompleteMember {
            name: self.name,
            name_is_unicode: self.name_is_unicode,
            volume: self.volume,
            missing,
        });
    }
}

/// A volume's first file if it continues a member, and its last if that runs on.
/// A lone file that does both is returned as the first.
fn split_ends(volume: &ParsedFile) -> (Option<Fragment>, Option<Fragment>) {
    if !volume.is_volume() {
        return (None, None);
    }
    let edges = edges(volume.member_refs().map(|member| Fragment {
        before: member.is_split_before(),
        after: member.is_split_after(),
        name: member.name_bytes().to_vec(),
        name_is_unicode: member.name_is_unicode(),
        key: MemberKey::of(member),
    }));
    match edges {
        None => (None, None),
        Some((first, None)) if first.before => (Some(first), None),
        Some((only, None)) => (None, only.after.then_some(only)),
        Some((mut first, Some(last))) => {
            // Only a lone file can run on from the volume's start.
            first.after = false;
            (first.before.then_some(first), last.after.then_some(last))
        }
    }
}

/// A volume's first file and, when it has more than one, its last.
fn edges(mut files: impl Iterator<Item = Fragment>) -> Option<(Fragment, Option<Fragment>)> {
    let first = files.next()?;
    Some((first, files.last()))
}

fn remove_file(volume: &mut ParsedFile, end: End) {
    fn position<T>(items: &[T], is_file: impl Fn(&T) -> bool, end: End) -> Option<usize> {
        match end {
            End::First => items.iter().position(is_file),
            End::Last => items.iter().rposition(is_file),
        }
    }
    match volume {
        ParsedFile::Rar13(archive) => {
            if let Some(index) = position(&archive.entries, |_| true, end) {
                archive.entries.remove(index);
            }
        }
        ParsedFile::Rar15To40(archive) => {
            let is_file =
                |block: &crate::rar15_40::Block| matches!(block, crate::rar15_40::Block::File(_));
            if let Some(index) = position(&archive.blocks, is_file, end) {
                archive.blocks.remove(index);
            }
        }
        ParsedFile::Rar50Plus(archive) => {
            let is_file =
                |block: &crate::rar50::Block| matches!(block, crate::rar50::Block::File(_));
            if let Some(index) = position(&archive.blocks, is_file, end) {
                archive.blocks.remove(index);
            }
        }
    }
}
