//! A volume set's members, folded one volume at a time.

use crate::partial_volumes::MemberKey;
use crate::{ArchiveFamily, ArchiveMember, ArchiveMemberRef, Error, ParsedFile, Result};

/// Folds a volume set's members as its volumes are read. One that began before the first volume
/// pushed is listed as starting there.
///
/// A member split across volumes is folded into one: its packed sizes are
/// added up, and its unpacked size and checksums come from the part that ends
/// it, the only one that records them for the whole file. Each continuation
/// must be the first member of the next volume, and have the same method,
/// encryption and, where both state it, size. Its stored name may differ,
/// except in RAR 1.3: the member keeps the name of its first part.
/// Volume order itself is checked by [`crate::volume_order::VolumeOrder`].
#[derive(Debug, Clone, Default)]
pub(crate) struct VolumeMembers {
    members: Vec<ArchiveMember>,
    volumes: usize,
    family: Option<ArchiveFamily>,
    /// What a continuation of the last member has to match.
    open: Option<MemberKey>,
}

impl VolumeMembers {
    /// Whether a fragment is the rest of a member that began before the volumes pushed.
    fn starts_late(&self, fragment: ArchiveMemberRef<'_>, index_in_volume: usize) -> bool {
        self.members.is_empty() && index_in_volume == 0 && fragment.is_split_before()
    }

    /// Adds the next volume's members, but those at the positions in `left_out`. On error the
    /// volume is not added and nothing changes; the error doesn't name the volume.
    pub(crate) fn push(&mut self, volume: &ParsedFile, left_out: &[usize]) -> Result<()> {
        let fragments = || {
            let members = volume.member_refs().enumerate();
            members.filter(|(index, _)| !left_out.contains(index))
        };
        if self.family.is_some_and(|family| family != volume.family()) {
            return Err(Error::InvalidHeader("mixed archive families in volume set"));
        }
        let index = self.volumes;
        let open = self.check(fragments())?;
        for (index_in_volume, fragment) in fragments() {
            let split_after = fragment.is_split_after();
            if fragment.is_split_before() && !self.starts_late(fragment, index_in_volume) {
                let member = self.members.last_mut().expect("checked above");
                let fragment = fragment.to_owned();
                member.meta.packed_size = member
                    .meta
                    .packed_size
                    .saturating_add(fragment.meta.packed_size);
                member.meta.is_split_after = split_after;
                member.place.last_volume = index;
                if !split_after {
                    crate::take_whole_member_checks(member, fragment);
                }
            } else {
                let member = fragment.to_owned();
                self.members
                    .push(member.at(self.members.len(), index, index_in_volume));
            }
        }
        self.volumes += 1;
        self.family = Some(volume.family());
        self.open = open;
        Ok(())
    }

    /// Checks that `volume` continues the members pushed so far, and returns
    /// the key of the last member with it added.
    fn check<'v>(
        &self,
        fragments: impl Iterator<Item = (usize, ArchiveMemberRef<'v>)>,
    ) -> Result<Option<MemberKey>> {
        let mut pending = self.is_pending();
        let mut open = self.open;
        for (index_in_volume, fragment) in fragments {
            if fragment.is_split_before() && !self.starts_late(fragment, index_in_volume) {
                if !pending || index_in_volume != 0 {
                    return Err(BROKEN_SPLIT);
                }
                let key = MemberKey::of(fragment);
                match &mut open {
                    Some(open) if open.continues_as(&key) && self.name_continues(fragment) => {
                        open.take_size(&key)
                    }
                    _ => return Err(BROKEN_SPLIT),
                }
            } else if pending {
                return Err(BROKEN_SPLIT);
            } else {
                open = Some(MemberKey::of(fragment));
            }
            pending = fragment.is_split_after();
        }
        Ok(open)
    }

    /// Extraction takes a continuation under another name in every format but
    /// RAR 1.3.
    fn name_continues(&self, fragment: ArchiveMemberRef<'_>) -> bool {
        !matches!(fragment, ArchiveMemberRef::Rar13(_))
            || self
                .members
                .last()
                .is_some_and(|member| member.meta.name == fragment.name_bytes())
    }

    /// Whether the last member continues into a volume not pushed yet.
    pub fn is_pending(&self) -> bool {
        self.members
            .last()
            .is_some_and(|member| member.meta.is_split_after)
    }

    /// The members folded so far, the last one perhaps unfinished.
    pub(crate) fn into_members(self) -> Vec<ArchiveMember> {
        self.members
    }
}

const BROKEN_SPLIT: Error =
    Error::InvalidHeader("volume does not continue the member split from the volume before it");
