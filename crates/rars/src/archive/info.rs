use super::Archive;
use crate::filename::LegacyNameEncoding;
#[cfg(feature = "write")]
use crate::ArchiveMember;
use crate::{ArchiveFamily, HeaderDamage, Result, Truncation};
use std::path::PathBuf;

impl Archive<'_> {
    /// The format, which every volume of a set shares.
    pub fn family(&self) -> ArchiveFamily {
        self.set.start_volume.family()
    }

    /// The archive's comment, of the volume its set is read from. Only a RAR
    /// 1.5 to 4.x comment has a checksum that is checked.
    pub fn comment(&self) -> Result<Option<Vec<u8>>> {
        let read = self.options.as_read();
        self.set.start_volume.comment_with_options(read)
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
    /// volume. Reads the headers of the whole set, as [`Self::members`] does.
    ///
    /// A file cut inside a member can only be opened with
    /// [`ReadOptions::salvage`](crate::ReadOptions::salvage) or an
    /// [error handler](crate::ReadOptions::on_member_error).
    pub fn truncation(&self) -> Result<Option<(usize, Truncation)>> {
        let volumes = self.set.headers(self.options.as_read())?;
        let mut cut = volumes.iter().enumerate().filter_map(|(index, volume)| {
            let truncation = volume.truncation()?;
            Some((index, truncation.clone()))
        });
        Ok(cut.next())
    }

    /// The damaged headers that [`ReadOptions::salvage`](crate::ReadOptions::salvage)
    /// read past, each with the index of its volume. Reads the headers of the
    /// whole set, as [`Self::members`] does.
    pub fn header_damage(&self) -> Result<Vec<(usize, HeaderDamage)>> {
        let volumes = self.set.headers(self.options.as_read())?;
        let damage = volumes.iter().enumerate().flat_map(|(index, volume)| {
            let damage = volume.header_damage().iter();
            damage.map(move |damage| (index, damage.clone()))
        });
        Ok(damage.collect())
    }

    /// Guesses one encoding from every RAR 1.3 to 4.x name in the set that
    /// isn't stored as Unicode, or from those there are when a volume is
    /// missing. `None` when they can't tell.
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
