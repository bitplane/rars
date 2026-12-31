//! A volume set's members, folded one volume at a time.

use crate::partial_volumes::MemberKey;
use crate::{ArchiveFamily, ArchiveMember, ArchiveMemberRef, Error, ParsedFile, Result};

/// Folds a volume set's members as its volumes arrive, so a caller can list
/// the set without holding every volume. Push the volumes in order, starting
/// with the first.
///
/// A member split across volumes is folded into one: its packed sizes are
/// added up, and its unpacked size and checksums come from the part that ends
/// it, the only one that records them for the whole file. Each continuation
/// must be the first member of the next volume, and have the same method,
/// encryption and, where both state it, size. Its stored name may differ,
/// except in RAR 1.3: the member keeps the name of its first part.
/// Volume order itself is checked by [`crate::volume_order::VolumeOrder`].
#[derive(Debug, Clone, Default)]
pub struct VolumeMembers {
    members: Vec<ArchiveMember>,
    places: Vec<VolumeMemberPlace>,
    volumes: usize,
    family: Option<ArchiveFamily>,
    /// What a continuation of the last member has to match.
    open: Option<MemberKey>,
    /// Whether the volumes may start inside a member.
    may_start_late: bool,
}

/// Where a member folded by [`VolumeMembers`] lies in its set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VolumeMemberPlace {
    /// The volume its first part is in, counting the set's first as 0.
    pub first_volume: usize,
    /// Its position among that volume's members.
    pub index_in_volume: usize,
    /// The volume its last part is in; None while it continues past the
    /// volumes pushed so far.
    pub last_volume: Option<usize>,
}

impl VolumeMembers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lists a member that began before the first volume pushed as starting there.
    pub(crate) fn from_any_volume() -> Self {
        Self {
            may_start_late: true,
            ..Self::default()
        }
    }

    /// Whether a fragment is the rest of a member that began before the volumes pushed.
    fn starts_late(&self, fragment: ArchiveMemberRef<'_>, index_in_volume: usize) -> bool {
        self.may_start_late
            && self.members.is_empty()
            && index_in_volume == 0
            && fragment.is_split_before()
    }

    /// Adds the next volume's members. On error the volume is not added and
    /// nothing changes; the error doesn't name the volume.
    pub fn push(&mut self, volume: &ParsedFile) -> Result<()> {
        self.push_without(volume, &[])
    }

    /// [`Self::push`], passing over the volume's members at the positions in `left_out`.
    pub(crate) fn push_without(&mut self, volume: &ParsedFile, left_out: &[usize]) -> Result<()> {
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
                let place = self.places.last_mut().expect("checked above");
                let fragment = fragment.to_owned();
                member.meta.packed_size = member
                    .meta
                    .packed_size
                    .saturating_add(fragment.meta.packed_size);
                member.meta.is_split_after = split_after;
                member.place.last_volume = index;
                if !split_after {
                    crate::take_whole_member_checks(member, fragment);
                    place.last_volume = Some(index);
                }
            } else {
                let member = fragment.to_owned();
                self.members
                    .push(member.at(self.members.len(), index, index_in_volume));
                self.places.push(VolumeMemberPlace {
                    first_volume: index,
                    index_in_volume,
                    last_volume: (!split_after).then_some(index),
                });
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
                if self.volumes == 0 && index_in_volume == 0 {
                    return Err(Error::InvalidHeader(
                        "volume set starts with a continuation",
                    ));
                }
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

    /// How many volumes have been pushed.
    pub fn volumes(&self) -> usize {
        self.volumes
    }

    /// The members folded so far, in archive order. The last may still be
    /// waiting for its later parts.
    pub fn members(&self) -> &[ArchiveMember] {
        &self.members
    }

    /// Where each of [`Self::members`] lies in the set.
    pub fn places(&self) -> &[VolumeMemberPlace] {
        &self.places
    }

    /// Whether the last member continues into a volume not pushed yet.
    pub fn is_pending(&self) -> bool {
        self.places
            .last()
            .is_some_and(|place| place.last_volume.is_none())
    }

    /// The set's members, or [`Error::MissingVolume`] when the last one
    /// continues past the volumes pushed.
    pub fn finish(self) -> Result<Vec<ArchiveMember>> {
        if self.is_pending() {
            return Err(Error::MissingVolume);
        }
        Ok(self.members)
    }

    /// The members folded so far, the last one perhaps unfinished.
    pub(crate) fn into_members(self) -> Vec<ArchiveMember> {
        self.members
    }
}

const BROKEN_SPLIT: Error =
    Error::InvalidHeader("volume does not continue the member split from the volume before it");
