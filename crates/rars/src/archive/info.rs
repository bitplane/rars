use super::Archive;
use crate::filename::LegacyNameEncoding;
use crate::password_check::{fits_any_member, PasswordVerdict};
use crate::volume_name::VolumeNaming;
#[cfg(feature = "write")]
use crate::ArchiveMember;
use crate::{ArchiveFamily, HeaderDamage, Result, SkippedBlock, Truncation};
use std::path::PathBuf;
use std::sync::Arc;

impl Archive<'_> {
    /// The format, which every volume of a set shares.
    pub fn family(&self) -> ArchiveFamily {
        self.set.start_volume.family()
    }

    /// Where the archive begins in its first file, past any self-extracting stub.
    pub fn sfx_offset(&self) -> usize {
        self.set.start_volume.sfx_offset()
    }

    /// Whether it is read from a volume of a set, even when that is the only one there.
    pub fn is_volume(&self) -> bool {
        self.set.start_volume.is_volume()
    }

    /// The place in its set of the volume it is read from, counting the first as 0. `None` when
    /// the headers don't say, and 0 for an archive that isn't a volume.
    pub fn volume_index(&self) -> Option<u64> {
        self.set.start_volume.volume_index()
    }

    /// Whether the volume it is read from starts its set. `None` when the headers can't tell.
    pub fn is_first_volume(&self) -> Option<bool> {
        self.set.start_volume.is_first_volume()
    }

    /// How the files of its set are named, going by the headers.
    pub fn volume_naming(&self) -> VolumeNaming {
        self.set.start_volume.volume_naming()
    }

    /// The archive's comment, of the volume its set is read from. Only a RAR
    /// 1.5 to 4.x comment has a checksum that is checked.
    pub fn comment(&self) -> Result<Option<Vec<u8>>> {
        let read = self.options.as_read();
        self.set.start_volume.comment_with_options(read)
    }

    /// Checks the comment as far as the format allows, as [`Self::test`] does members. RAR 5 has a
    /// checksum for it that [`Self::comment`] doesn't check.
    #[doc(hidden)]
    pub fn test_comment(&self) -> Result<()> {
        let read = self.options.as_read();
        self.set.start_volume.test_comment_with_options(read)
    }

    /// The comment stored with a member.
    #[cfg(feature = "write")]
    pub fn member_comment(&self, member: &ArchiveMember) -> Result<Option<Vec<u8>>> {
        self.check_own(member)?;
        let read = self.options.as_read();
        let volume = self.set.volume_of(read, member)?;
        volume.member_comment_at_with_options(member.place.file, read)
    }

    /// Where a link points, as it is stored. `None` for a member that isn't a
    /// link, and for a [redirection](crate::ArchiveMemberMeta::is_redirection)
    /// of a kind that can't be read.
    ///
    /// A RAR 5 header names the target. In RAR 2 to 4.x it is the member's
    /// data, which is decoded and verified.
    #[cfg(feature = "write")]
    pub fn read_link(&self, member: &ArchiveMember) -> Result<Option<Vec<u8>>> {
        self.check_own(member)?;
        if let Some(link) = member.readable_redirection() {
            return Ok(Some(link.target_name.clone()));
        }
        if !member.is_legacy_unix_symlink() {
            return Ok(None);
        }
        let read = self.options.as_read();
        let volume = self.set.volume_of(read, member)?;
        volume.legacy_symlink_target_at_with_options(member.place.file, read)
    }

    /// Where the first file that ends early does, with the index of its
    /// volume. Reads the headers that [`Self::members`] does.
    ///
    /// A file cut inside a member can only be opened with
    /// [`ReadOptions::salvage`](crate::ReadOptions::salvage) or an
    /// [error handler](crate::ReadOptions::on_member_error).
    pub fn truncation(&self) -> Result<Option<(usize, Truncation)>> {
        Ok(self.truncations()?.into_iter().next())
    }

    /// [`Self::truncation`] for every file that ends early.
    #[doc(hidden)]
    pub fn truncations(&self) -> Result<Vec<(usize, Truncation)>> {
        let (volumes, _) = self.set.volumes_there(self.options.as_read())?;
        let cut = volumes.iter().enumerate().filter_map(|(index, volume)| {
            let truncation = volume.truncation()?;
            Some((index, truncation.clone()))
        });
        Ok(cut.collect())
    }

    /// The malformed blocks that no member needs, passed over, each with the index of its volume.
    #[doc(hidden)]
    pub fn skipped_blocks(&self) -> Result<Vec<(usize, SkippedBlock)>> {
        let (volumes, _) = self.set.volumes_there(self.options.as_read())?;
        let skipped = volumes.iter().enumerate().flat_map(|(index, volume)| {
            let skipped = volume.skipped_blocks().iter();
            skipped.map(move |skipped| (index, skipped.clone()))
        });
        Ok(skipped.collect())
    }

    /// Whether any member is encrypted. One file isn't listed for it, as its list can be large.
    #[doc(hidden)]
    pub fn has_encrypted_members(&self) -> Result<bool> {
        if self.set.is_set() {
            return Ok(self
                .members()?
                .iter()
                .any(|member| member.meta.is_encrypted));
        }
        let mut members = self.set.start_volume.members();
        Ok(members.any(|member| member.meta.is_encrypted))
    }

    /// Whether the password opens any member of the volumes there are. Undetermined without one.
    #[doc(hidden)]
    pub fn check_password(&self) -> Result<PasswordVerdict> {
        let read = self.options.as_read();
        let Some(password) = read.password else {
            return Ok(PasswordVerdict::Undetermined);
        };
        let (volumes, _) = self.set.volumes_there(read)?;
        fits_any_member(volumes.iter().map(Arc::as_ref), password, read)
    }

    /// The damaged headers that [`ReadOptions::salvage`](crate::ReadOptions::salvage)
    /// read past, each with the index of its volume. Reads the headers that
    /// [`Self::members`] does.
    pub fn header_damage(&self) -> Result<Vec<(usize, HeaderDamage)>> {
        let (volumes, _) = self.set.volumes_there(self.options.as_read())?;
        let damage = volumes.iter().enumerate().flat_map(|(index, volume)| {
            let damage = volume.header_damage().iter();
            damage.map(move |damage| (index, damage.clone()))
        });
        Ok(damage.collect())
    }

    /// Guesses one encoding from every RAR 1.3 to 4.x name in the set that
    /// isn't stored as Unicode, or from those there are when a volume is
    /// missing. See [`LegacyNameEncoding::Detect`] for the detection rules.
    /// Returns `None` when the available names are inconclusive.
    pub fn detect_legacy_name_encoding(&self) -> Option<LegacyNameEncoding> {
        let read = self.options.as_read();
        self.set.detect_name_encoding(read, self.arriving.is_some())
    }

    /// Where volume `index` is, or would be if it is missing, counting the one
    /// the set is read from as 0. `None` for one that isn't read from a path.
    pub fn volume_path(&self, index: usize) -> Option<PathBuf> {
        self.set.path_of(index)
    }

    /// The paths of the volumes there are, in order, up to the first that is
    /// missing, can't be read or isn't read from a path.
    pub fn volume_paths(&self) -> Vec<PathBuf> {
        self.set.readable_paths(self.options.as_read())
    }
}
