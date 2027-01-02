use super::set::VolumeSet;
use super::Archive;
use crate::builder::RewriteSource;
use crate::partial_volumes::{drop_incomplete, drop_leading_fragment};
use crate::volume_extract::CutStart;
use crate::{
    ArchiveFamily, ArchiveReadOptions, ArchiveVersion, Builder, Error, ParsedFile, Result,
    TruncatedBlock,
};
use std::sync::Arc;

/// How [`Archive::rewrite`] carries an archive's members over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RewriteMode {
    /// In the archive's own format, with its settings and each member's
    /// encryption. The files of an archive that isn't solid keep their packed
    /// data too, so a small change to a large archive is quick.
    ///
    /// An encrypted file is copied only once the password is shown to open it.
    /// One that can't be copied is compressed again, as is one whose
    /// encryption is changed.
    #[default]
    Keep,
    /// As [`Keep`](Self::Keep), but every file is decoded and compressed
    /// again. Making an archive solid, writing it as volumes, or giving its
    /// files another [compression level](Builder::compression_level) needs this.
    Recompress,
    /// To another format, which must be RAR 5 or 7, neither solid nor
    /// encrypted. The compression level is 3 until the builder is given another.
    ///
    /// This takes volume sets, and most archives that
    /// [`Archive::rewrite_preservation_issues`] finds fault with, but still
    /// refuses special files such as devices.
    Convert(ArchiveVersion),
}

impl Archive<'_> {
    /// What [`RewriteMode::Keep`] and [`RewriteMode::Recompress`] could not
    /// carry over, and so refuse to rewrite. Empty for an archive they take.
    pub fn rewrite_preservation_issues(&self) -> Vec<String> {
        self.set.start_volume.rewrite_preservation_issues()
    }

    /// A builder holding every member, with its name, times, attributes,
    /// comment or link, to edit and write again.
    ///
    /// ```no_run
    /// use rars::{Archive, RewriteMode, WriterResources};
    ///
    /// # fn main() -> rars::Result<()> {
    /// let mut builder = Archive::open("notes.rar")?
    ///     .rewrite(RewriteMode::Keep)?
    ///     .allow_duplicate_names(true);
    /// builder.add_path("today.txt".as_ref(), b"today.txt")?;
    /// builder.replace_same_named()?;
    /// builder.write_over(&WriterResources::default(), None)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A volume set is read whole and written as one archive, which only
    /// [`RewriteMode::Convert`] does. The members that
    /// [`Self::incomplete_members`] lists are left out. Otherwise nothing is:
    /// a missing volume, and a file cut short inside a member, are refused
    /// unless the archive was opened with
    /// [`ReadOptions::salvage`](crate::ReadOptions::salvage).
    ///
    /// Each write reads the archive's files again, so they must not change
    /// until the last. Those to be compressed again are decoded and verified as
    /// the writer reaches them, within the limits the archive was opened with,
    /// and reported as [`WriteOperation::Staging`](crate::WriteOperation::Staging).
    ///
    /// An error handler is not used, as a member that fails would be missing
    /// from the new archive. Cancellation covers this call alone, and a write
    /// has its own.
    pub fn rewrite(&self, mode: RewriteMode) -> Result<Builder> {
        if self.arriving.is_some() {
            return Err(Error::InvalidArgument(
                "a rewrite reads its volumes more than once, so they can't be arriving",
            ));
        }
        if let RewriteMode::Convert(format) = mode {
            if format.family() != ArchiveFamily::Rar50Plus {
                return Err(Error::unsupported(
                    format.family(),
                    "converting another archive to this format",
                ));
            }
        }
        let read = strict(self.options.as_read());
        let volumes = self.set.rewritten_volumes(read)?;
        if !read.salvage {
            refuse_cut_members(&volumes)?;
        }
        let (first, later) = volumes.split_first().expect("a set has a first volume");
        let mut builder = first.rewrite_builder(later, read, mode)?;
        if mode == RewriteMode::Keep && later.is_empty() {
            first.copy_packed_data(read, &mut builder)?;
        }
        let options = self.options.for_rewrite();
        Ok(builder.rewriting(RewriteSource { volumes, options }))
    }
}

/// Passing over a member would leave its data, or the links after it, out of the new archive.
fn strict(read: ArchiveReadOptions<'_>) -> ArchiveReadOptions<'_> {
    ArchiveReadOptions {
        member_errors: None,
        member_verified: None,
        ..read
    }
}

/// An error handler has an archive open that is cut short inside a member.
fn refuse_cut_members(volumes: &[Arc<ParsedFile>]) -> Result<()> {
    for (index, volume) in volumes.iter().enumerate() {
        let cut = volume
            .truncation()
            .filter(|cut| matches!(cut.block, TruncatedBlock::Member(_)));
        if cut.is_some() {
            return Err(Error::TooShort.in_volume(index));
        }
    }
    Ok(())
}

impl VolumeSet {
    /// The whole set, without the members [`Archive::incomplete_members`] lists.
    fn rewritten_volumes(&self, read: ArchiveReadOptions<'_>) -> Result<Vec<Arc<ParsedFile>>> {
        self.check_history(read)?;
        let mut volumes = self.every_volume(read)?;
        if self.is_partial() {
            drop_incomplete(&mut volumes, &self.after_gaps);
            return Ok(volumes);
        }
        let cut = volumes[0].members().next();
        let Some(cut) = cut.filter(|member| member.meta.is_split_before) else {
            return Ok(volumes);
        };
        match self.cut_start() {
            CutStart::Damage => {}
            CutStart::Missing => {
                let error = Error::MissingVolume.at_entry(cut.meta.name, "decoding");
                return Err(error.in_volume(0));
            }
            CutStart::LeftOut => {
                let mut fragments = volumes.iter_mut().map(Arc::make_mut);
                if fragments.all(drop_leading_fragment) {
                    return Err(Error::MissingVolume.in_volume(volumes.len()));
                }
            }
        }
        Ok(volumes)
    }
}
