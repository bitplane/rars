use super::set::{Later, Span};
use super::Archive;
use crate::extract_dir::write_into;
use crate::extract_engine::{
    extract_archive, extract_segments, segments, settle_volumes, DirExtraction,
};
use crate::extraction_control::Select;
use crate::extraction_links::Links;
use crate::filename::LegacyNameEncoding;
use crate::{
    ArchiveMember, ArchiveReadOptions, Error, ExtractError, ExtractOptions, ExtractedDir,
    ExtractionDecision, Result,
};
use std::cell::Cell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

impl Archive<'_> {
    /// Extracts every member into `dir`, creating it if it is missing.
    ///
    /// ```no_run
    /// use rars::Archive;
    ///
    /// # fn main() -> rars::Result<()> {
    /// let archive = Archive::open("game.part1.rar")?;
    /// for path in archive.extract_all("game")?.paths {
    ///     println!("{}", path.display());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Everything stays inside `dir`. A member whose name is absolute or climbs
    /// out with `..` is written under what is left of its name, as RAR does:
    /// `../a/b` and `/a/b` go to `a/b`. One with nothing left, such as `a/..`,
    /// is passed over. A bare `..`, and one whose path crosses a symbolic link
    /// that was already there, are refused with [`Error::UnsafePath`]. A
    /// symbolic link at a destination is never followed.
    ///
    /// Each file is written to private storage in `dir` and moved to its
    /// destination once it verifies. So a member that fails leaves nothing at
    /// its destination. When volumes are [arriving](Self::arriving), every
    /// member before the next one is in place when it is asked for.
    ///
    /// Symbolic links and junctions are made as [`ExtractOptions::symlinks`]
    /// says. A hard link or file copy whose target was not extracted earlier
    /// fails as its own member. On a file system without hard links, the target
    /// is copied instead. Where the platform can't create a symbolic link, the
    /// call fails.
    ///
    /// A member that fails ends the call, leaving those before it in place,
    /// unless an [error handler](crate::ReadOptions::on_member_error) carries on
    /// past it. An error that [ends the extraction](Error::ends_extraction),
    /// such as a file already at a destination, never reaches the handler.
    pub fn extract_all(&self, dir: impl AsRef<Path>) -> Result<ExtractedDir, ExtractError> {
        self.extract_all_with_options(dir, ExtractOptions::new())
    }

    /// Extracts as [`Self::extract_all`] does, with settings: every member, or
    /// those that [`ExtractOptions::members`] chooses.
    ///
    /// [`OverwritePolicy::Always`](crate::OverwritePolicy::Always) replaces a
    /// symbolic link at a destination, and leaves its target alone. Files
    /// written [in place](ExtractOptions::in_place) skip the private storage.
    ///
    /// ```no_run
    /// use rars::{Archive, ExtractOptions, OverwritePolicy};
    ///
    /// # fn main() -> rars::Result<()> {
    /// let archive = Archive::open("game.part1.rar")?;
    /// let options = ExtractOptions::new().overwrite(OverwritePolicy::Rename);
    /// archive.extract_all_with_options("game", options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn extract_all_with_options(
        &self,
        dir: impl AsRef<Path>,
        options: ExtractOptions<'_>,
    ) -> Result<ExtractedDir, ExtractError> {
        let chosen = options.members.map(|members| members.iter().copied());
        let chosen = chosen.map(HashSet::from_iter);
        self.write_members(dir.as_ref(), options, chosen.as_ref())
    }

    /// Extracts one member into `dir` as [`Self::extract_all`] does, and
    /// returns where it was written.
    ///
    /// In a solid archive this decodes every member before it too, so extract
    /// several with [`Self::extract_all_with_options`].
    ///
    /// Fails when nothing is written, even if an
    /// [error handler](crate::ReadOptions::on_member_error) carried on past the
    /// member. A link that is left out, or a member with no name to write it
    /// under, fails with [`Error::InvalidArgument`].
    pub fn extract(
        &self,
        member: &ArchiveMember,
        dir: impl AsRef<Path>,
    ) -> Result<PathBuf, ExtractError> {
        self.extract_with_options(member, dir, ExtractOptions::new())
    }

    /// Extracts one member as [`Self::extract`] does, with settings.
    /// [`ExtractOptions::members`] is ignored.
    pub fn extract_with_options(
        &self,
        member: &ArchiveMember,
        dir: impl AsRef<Path>,
        options: ExtractOptions<'_>,
    ) -> Result<PathBuf, ExtractError> {
        self.check_own(member)?;
        let failure = Mutex::new(None);
        let given = self.options.as_read().member_errors;
        let handler = |failed: &ArchiveMember, error: &Error| {
            let action = (given.expect("installed only over a handler").0)(failed, error)?;
            if failed.index() == member.index() {
                *failure.lock().expect("failure lock poisoned") = Some(error.clone());
            }
            Ok(action)
        };
        let archive = self.with(|options| match given {
            Some(_) => options.on_member_error(&handler),
            None => options,
        });
        let chosen = HashSet::from([member.index()]);
        let extracted = archive.write_members(dir.as_ref(), options, Some(&chosen))?;
        extracted.paths.into_iter().next().ok_or_else(|| {
            let failure = failure.lock().expect("failure lock poisoned").take();
            let left_out = Error::InvalidArgument("member is one that extraction leaves out");
            failure.unwrap_or(left_out).into()
        })
    }

    fn write_members(
        &self,
        dir: &Path,
        options: ExtractOptions<'_>,
        chosen: Option<&HashSet<usize>>,
    ) -> Result<ExtractedDir, ExtractError> {
        let read = self.options.as_read();
        if options.keep_broken && !(read.salvage && read.member_errors.is_some()) {
            return Err(Error::InvalidArgument(
                "keep_broken needs ReadOptions::salvage and ReadOptions::on_member_error",
            )
            .into());
        }
        let wanted = chosen;
        let chosen = match chosen {
            Some(chosen) => match self.set.span_of(read, chosen, self.arriving.is_some())? {
                Some(span) => Some((chosen, span)),
                None => return Ok(self.reading_nothing()?),
            },
            None => None,
        };
        let arriving = self.take_arriving()?;
        self.reading(arriving.is_some(), wanted, |mut read| {
            if read.legacy_name_encoding == Some(LegacyNameEncoding::Detect) {
                read.legacy_name_encoding = self.set.detect_name_encoding(read, arriving.is_some());
            }
            write_into(
                dir,
                &self.set.start_volume,
                read,
                &options,
                |read, outputs| {
                    let arriving = arriving.map(|volumes| settled_first(volumes, outputs));
                    match chosen {
                        Some((chosen, span)) => {
                            self.write_chosen(read, arriving, chosen, span, outputs)
                        }
                        None => self.write_every(read, arriving, outputs),
                    }
                },
            )
        })
    }

    fn write_chosen(
        &self,
        read: ArchiveReadOptions<'_>,
        arriving: Option<Later>,
        chosen: &HashSet<usize>,
        span: Span,
        outputs: &Mutex<DirExtraction<'_>>,
    ) -> Result<()> {
        settle_volumes(read, outputs, |read, open, link| {
            let emitting = Cell::new(false);
            let mut selector = Chosen {
                chosen,
                solid: self.set.solid,
                emitting: &emitting,
            };
            let links = Links::EmitChosen(link, &emitting);
            self.set
                .walk(read, arriving, Some(span), open, links, Some(&mut selector))
        })
    }

    fn write_every(
        &self,
        read: ArchiveReadOptions<'_>,
        arriving: Option<Later>,
        outputs: &Mutex<DirExtraction<'_>>,
    ) -> Result<()> {
        if arriving.is_none() {
            if !self.set.is_set() {
                return extract_archive(&self.set.start_volume, read, None, outputs);
            }
            if let Some(extracted) = self.segmented(read, outputs) {
                return extracted;
            }
        }
        settle_volumes(read, outputs, |read, open, link| {
            self.set
                .walk(read, arriving, None, open, Links::Emit(link), None)
        })
    }

    /// None has the set read in one walk, which also reports what is wrong with it.
    fn segmented(
        &self,
        read: ArchiveReadOptions<'_>,
        outputs: &Mutex<DirExtraction<'_>>,
    ) -> Option<Result<()>> {
        if self.set.solid || read.salvage {
            return None;
        }
        let volumes = self.set.every_volume(read).ok()?;
        let segments = segments(&volumes, &read)?;
        Some(extract_segments(
            &volumes,
            segments,
            read,
            outputs,
            |read, at, open, link| {
                let span = Some(Span::one(at));
                self.set
                    .walk(read, None, span, open, Links::Emit(link), None)
            },
        ))
    }
}

/// What gives the volumes can look at the output directory, and finds every earlier member there.
fn settled_first(mut volumes: Later, outputs: &Mutex<DirExtraction<'_>>) -> Later {
    let outputs = outputs.lock().expect("outputs lock poisoned");
    let published = outputs.publish_waiter();
    Box::new(std::iter::from_fn(move || {
        published();
        volumes.next()
    }))
}

/// Has only `chosen` members extracted, and their links made.
struct Chosen<'c> {
    chosen: &'c HashSet<usize>,
    solid: bool,
    emitting: &'c Cell<bool>,
}

impl Select for Chosen<'_> {
    fn decide(&mut self, member: &ArchiveMember) -> Result<Option<ExtractionDecision>> {
        let chosen = self.chosen.contains(&member.index());
        self.emitting.set(chosen);
        Ok((!chosen).then(|| crate::member_read::unchosen(member, self.solid)))
    }
}
