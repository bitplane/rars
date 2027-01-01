//! Extracting an archive or a volume set into a directory.

use crate::extract_engine::{DirExtraction, DirMode, ExtractedOutput};
use crate::extraction_control::ExtractionErrorAction;
use crate::output_staging::OverwritePolicy;
use crate::{ArchiveMember, ArchiveReadOptions, Error, ParsedFile, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Options for [`ParsedFile::extract_to_dir`] and [`extract_volumes_to_dir`].
///
/// The default refuses to overwrite, restores modification times and modes,
/// carries the source archive's Mark of the Web onto extracted files, and
/// reads with [`ArchiveReadOptions::default`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ExtractDirOptions<'a> {
    /// The password, limits, cancellation, legacy name encoding, salvage and
    /// member error handler to extract with.
    ///
    /// [`ArchiveReadOptions::legacy_name_encoding`] decodes the names of
    /// RAR 1.3-4.x members not stored as Unicode. Unset, their bytes are used
    /// as they are stored.
    ///
    /// With [`ArchiveReadOptions::with_member_error_handler`], a member that
    /// fails is offered to the handler, and when it carries on, the member's
    /// output is dropped. An error that [`Error::ends_extraction`], such as an
    /// existing file `overwrite` refuses or a password that opens nothing in
    /// the archive, still ends the call without reaching the handler. A name
    /// the file system refuses, such as one that is too long, does reach it.
    /// With [`ArchiveReadOptions::salvage`] as well, a
    /// member the handler carries on past keeps what was delivered for it,
    /// under its own name, unless it failed on its password.
    pub read: ArchiveReadOptions<'a>,
    /// What to do with a file already at a destination, whether it was there
    /// before or an earlier member with the same name was written to it.
    /// [`OverwritePolicy::Never`] by default.
    pub overwrite: OverwritePolicy,
    /// Gives each file and directory the modification time the archive
    /// records, once extraction ends. On by default. Symbolic links keep
    /// their own times. One the file system refuses is listed in
    /// [`ExtractedDir::refused_metadata`], as a refused mode is.
    pub restore_times: bool,
    /// Gives each file and directory the permissions the archive records, on
    /// Unix. On by default. A Unix mode is applied as stored, a directory's
    /// less the umask; a DOS read-only file becomes `0o444`; anything else
    /// keeps the default permissions less the umask. Off, every file and
    /// directory keeps those defaults.
    /// Symbolic links keep their own modes.
    pub restore_modes: bool,
    /// Which symbolic links and junctions are made. [`SymlinkPolicy::Inside`] by default.
    pub symlinks: SymlinkPolicy,
    /// What of the source archive's Mark of the Web extracted files carry. See
    /// [`crate::MarkOfTheWeb`]; [`crate::MarkOfTheWeb::Zone`] by default. Only
    /// Windows and macOS mark files; elsewhere this does nothing.
    pub motw: crate::MarkOfTheWeb,
}

/// Which symbolic links and junctions extraction makes, as RAR's `-ol` switches choose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymlinkPolicy {
    /// Those whose target stays inside the directory; the rest are left out and
    /// listed in [`ExtractedDir::skipped_links`]. RAR's default and `-ol`. A hard
    /// link to one is the same symlink, checked again from where it ends up.
    #[default]
    Inside,
    /// Every one, as stored, wherever it leads, as `-ola` does. Extraction
    /// still never writes through a link: a later member stored under one this
    /// run made replaces it with a directory.
    All,
    /// None, as `-ol-` does; a hard link or file copy to one fails as its own member.
    Skip,
}

impl Default for ExtractDirOptions<'_> {
    fn default() -> Self {
        Self {
            read: ArchiveReadOptions::default(),
            overwrite: OverwritePolicy::Never,
            restore_times: true,
            restore_modes: true,
            symlinks: SymlinkPolicy::Inside,
            motw: crate::MarkOfTheWeb::default(),
        }
    }
}

impl<'a> ExtractDirOptions<'a> {
    /// The defaults: refuse to overwrite, restore times and modes, default read options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Extracts with `read`. See [`Self::read`].
    #[must_use]
    pub fn with_read_options(mut self, read: ArchiveReadOptions<'a>) -> Self {
        self.read = read;
        self
    }

    /// Sets what to do with a file already at a destination.
    #[must_use]
    pub fn with_overwrite(mut self, overwrite: OverwritePolicy) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// Sets whether modification times are restored.
    #[must_use]
    pub fn with_restore_times(mut self, restore_times: bool) -> Self {
        self.restore_times = restore_times;
        self
    }

    /// Sets whether file and directory modes are restored. See [`Self::restore_modes`].
    #[must_use]
    pub fn with_restore_modes(mut self, restore_modes: bool) -> Self {
        self.restore_modes = restore_modes;
        self
    }

    /// Sets which symbolic links and junctions are made. See [`Self::symlinks`].
    #[must_use]
    pub fn with_symlinks(mut self, symlinks: SymlinkPolicy) -> Self {
        self.symlinks = symlinks;
        self
    }

    /// Sets what of the source archive's Mark of the Web extracted files carry,
    /// on Windows and macOS. See [`Self::motw`].
    #[must_use]
    pub fn with_motw(mut self, motw: crate::MarkOfTheWeb) -> Self {
        self.motw = motw;
        self
    }
}

/// How [`Archive::extract_all_with_options`](crate::Archive::extract_all_with_options)
/// and [`Archive::extract_with_options`](crate::Archive::extract_with_options) write.
///
/// The password, limits, cancellation, error handler and progress are
/// [`ReadOptions`](crate::ReadOptions).
#[derive(Debug, Clone, Copy)]
pub struct ExtractOptions<'a> {
    pub(crate) overwrite: OverwritePolicy,
    pub(crate) members: Option<&'a [usize]>,
    pub(crate) flatten: bool,
    pub(crate) in_place: bool,
    pub(crate) keep_broken: bool,
    pub(crate) restore_times: bool,
    pub(crate) restore_modes: bool,
    pub(crate) symlinks: SymlinkPolicy,
    pub(crate) mark_of_the_web: crate::MarkOfTheWeb,
    exists_hint: &'static str,
    on_left_out: Option<OnLeftOut<'a>>,
    broken_output: Option<&'a AtomicBool>,
    careful: bool,
}

/// What [`ExtractOptions::on_left_out`] takes.
type LeftOut<'a> = dyn Fn(&[u8], Option<&[u8]>) + Sync + 'a;

#[derive(Clone, Copy)]
pub(crate) struct OnLeftOut<'a>(pub(crate) &'a LeftOut<'a>);

impl std::fmt::Debug for OnLeftOut<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnLeftOut(..)")
    }
}

impl Default for ExtractOptions<'_> {
    fn default() -> Self {
        Self {
            overwrite: OverwritePolicy::Never,
            members: None,
            flatten: false,
            in_place: false,
            keep_broken: false,
            restore_times: true,
            restore_modes: true,
            symlinks: SymlinkPolicy::Inside,
            mark_of_the_web: crate::MarkOfTheWeb::default(),
            exists_hint: "; set ExtractOptions::overwrite to replace it or keep both",
            on_left_out: None,
            broken_output: None,
            careful: false,
        }
    }
}

impl<'a> ExtractOptions<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// What to do with a file already at a destination, whether it was there
    /// before or an earlier member of the same name was written to it.
    /// [`OverwritePolicy::Never`] unless set.
    #[must_use]
    pub fn overwrite(mut self, overwrite: OverwritePolicy) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// Extracts only the members with these [indices](crate::ArchiveMember::index),
    /// in archive order however they are listed.
    ///
    /// The set is listed first, as by [`Archive::members`](crate::Archive::members),
    /// and then read only as far as the last of them. In a solid archive the
    /// members before it are decoded too. An index past the last member is
    /// refused with [`Error::InvalidArgument`] before anything is written.
    ///
    /// A set that can't be listed, as a volume is missing or damaged, is read up
    /// to there. When volumes are [arriving](crate::Archive::arriving), an index
    /// past the last member can't be told until they end, and then fails with
    /// [`Error::MissingVolume`].
    #[must_use]
    pub fn members(mut self, indices: &'a [usize]) -> Self {
        self.members = Some(indices);
        self
    }

    /// Writes every file straight into the directory under its base name, and
    /// makes no directories. A symbolic link is made only when it points at a
    /// bare name.
    #[must_use]
    pub fn flatten(mut self, flatten: bool) -> Self {
        self.flatten = flatten;
        self
    }

    /// Writes each file at its destination, rather than to private storage in
    /// the directory from which it is moved once it verifies.
    ///
    /// An existing file keeps its identity and metadata, and the directory
    /// needn't be writable. The file a failed member was being written to is
    /// removed, even where it replaced one that was there. A link or special
    /// file at a destination is still never written through, except that on
    /// Windows a file's other hard links change with it.
    #[must_use]
    pub fn in_place(mut self, in_place: bool) -> Self {
        self.in_place = in_place;
        self
    }

    /// Keeps the file of each member that an
    /// [error handler](crate::ReadOptions::on_member_error) carries on past,
    /// under its own name and holding what was delivered of it, unless it
    /// failed on its password.
    ///
    /// Refused with [`Error::InvalidArgument`] without that handler, which is
    /// the only record of the files that are broken, or without
    /// [`ReadOptions::salvage`](crate::ReadOptions::salvage).
    #[must_use]
    pub fn keep_broken(mut self, keep_broken: bool) -> Self {
        self.keep_broken = keep_broken;
        self
    }

    /// Whether each file and directory is given the modification time the
    /// archive records, once extraction ends. On unless set. Symbolic links
    /// keep their own times. One the file system refuses is listed in
    /// [`ExtractedDir::refused_metadata`], as a refused mode is.
    #[must_use]
    pub fn restore_times(mut self, restore_times: bool) -> Self {
        self.restore_times = restore_times;
        self
    }

    /// Whether each file and directory is given the permissions the archive
    /// records, on Unix. On unless set.
    ///
    /// A Unix mode is applied as stored, a directory's less the umask. A DOS
    /// read-only file becomes `0o444`. Anything else keeps the default
    /// permissions less the umask, as everything does with this off. Symbolic
    /// links keep their own modes.
    #[must_use]
    pub fn restore_modes(mut self, restore_modes: bool) -> Self {
        self.restore_modes = restore_modes;
        self
    }

    /// Which symbolic links and junctions are made. [`SymlinkPolicy::Inside`]
    /// unless set.
    #[must_use]
    pub fn symlinks(mut self, symlinks: SymlinkPolicy) -> Self {
        self.symlinks = symlinks;
        self
    }

    /// What of the archive's own Mark of the Web the files carry.
    /// [`MarkOfTheWeb::Zone`](crate::MarkOfTheWeb::Zone) unless set. Only
    /// Windows and macOS mark files; elsewhere this does nothing.
    #[must_use]
    pub fn mark_of_the_web(mut self, mark: crate::MarkOfTheWeb) -> Self {
        self.mark_of_the_web = mark;
        self
    }

    /// Follows "`<path>` already exists", to name what allows it: a binding's option isn't ours.
    #[doc(hidden)]
    #[must_use]
    pub fn exists_hint(mut self, hint: &'static str) -> Self {
        self.exists_hint = hint;
        self
    }

    /// Given a link that would lead outside by name and target, or a member with no name by
    /// neither, as each is met: a call that then fails doesn't return them.
    #[doc(hidden)]
    #[must_use]
    pub fn on_left_out(mut self, report: &'a LeftOut<'a>) -> Self {
        self.on_left_out = Some(OnLeftOut(report));
        self
    }

    /// Set, before the error handler is asked about a member, to whether it was given a file, which
    /// [`Self::keep_broken`] can then keep.
    #[doc(hidden)]
    #[must_use]
    pub fn broken_output(mut self, there: &'a AtomicBool) -> Self {
        self.broken_output = Some(there);
        self
    }

    /// Loses less: see [`DirMode::careful`]. What [`Self::keep_broken`] keeps then includes the
    /// file that the end of the call cuts off.
    #[doc(hidden)]
    #[must_use]
    pub fn careful(mut self, careful: bool) -> Self {
        self.careful = careful;
        self
    }
}

/// Why an extraction into a directory failed, and what it left there.
///
/// `?` turns it into an [`Error`] where `written` isn't needed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractError {
    pub error: Error,
    /// The files, directories and links left on disk, listed as
    /// [`ExtractedDir::paths`] is. They are whole, but for any that
    /// [`ExtractOptions::keep_broken`] kept. With [`ExtractOptions::in_place`]
    /// they are followed by any file that never verified and could not be
    /// removed.
    pub written: Vec<PathBuf>,
}

impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for ExtractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

impl From<Error> for ExtractError {
    fn from(error: Error) -> Self {
        Self {
            error,
            written: Vec::new(),
        }
    }
}

impl From<ExtractError> for Error {
    fn from(failed: ExtractError) -> Self {
        failed.error
    }
}

/// What [`ParsedFile::extract_to_dir`] or [`extract_volumes_to_dir`] wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractedDir {
    /// Every file, directory and link written, in archive order, each under
    /// the directory extracted to. Under [`OverwritePolicy::Rename`] a file
    /// is listed where it landed.
    pub paths: Vec<PathBuf>,
    /// Symbolic links and junctions left out because they could lead outside
    /// the directory.
    pub skipped_links: Vec<SkippedLink>,
    /// Times and modes the file system refused to set. Some drives do, such as
    /// an exFAT one owned by another user; what they were for is extracted all
    /// the same.
    pub refused_metadata: Vec<RefusedMetadata>,
    /// Each output with its member's decoded name, one that a later member replaced included.
    #[doc(hidden)]
    pub outputs: Vec<ExtractedOutput>,
}

/// A time or mode the file system refused to set on what was extracted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusedMetadata {
    /// What was extracted, as [`ExtractedDir::paths`] lists it.
    pub path: PathBuf,
    /// What was refused. One path can have both.
    pub kind: MetadataKind,
    /// Why.
    pub error: Error,
}

/// What [`RefusedMetadata`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetadataKind {
    /// The modification time.
    Time,
    /// The permissions.
    Mode,
}

/// A link [`ParsedFile::extract_to_dir`] left out because it could lead outside
/// the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedLink {
    /// The link member's name, as stored.
    pub name: Vec<u8>,
    /// Its target, as stored.
    pub target: Vec<u8>,
}

impl ParsedFile {
    /// Extracts every member into `dir`, creating it if it is missing.
    ///
    /// ```no_run
    /// # fn main() -> rars::Result<()> {
    /// let archive = rars::ArchiveReader::read_path("game.rar")?;
    /// archive.extract_to_dir("game", &rars::ExtractDirOptions::default())?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Every destination stays inside `dir`. A member whose name is absolute
    /// or climbs out with `..` is written inside it under what is left of its
    /// name, as RAR does: `../a/b` and `/a/b` go to `a/b`. One with nothing left,
    /// such as `a/..`, is passed over; a bare `..`, and one whose path crosses a
    /// symbolic link already there, are refused with [`Error::UnsafePath`]. A
    /// symbolic link at the destination itself is never followed:
    /// [`OverwritePolicy::Always`] replaces the link and leaves its target
    /// alone, [`OverwritePolicy::Rename`] goes beside it, and
    /// [`OverwritePolicy::Never`], or a directory member, refuses it.
    /// Directories are created as needed. Each file is written
    /// to private storage inside `dir` and moved to its destination once it
    /// verifies, so a member that fails leaves nothing at its destination; an
    /// existing hard link, FIFO or symbolic link there is never written
    /// through. Modes are restored as [`ExtractDirOptions::restore_modes`]
    /// says. On Windows and macOS each file is stamped as it is created with
    /// the archive's Mark of the Web, as [`ExtractDirOptions::motw`] chooses,
    /// so even the files a failed run keeps carry it.
    ///
    /// Links are created: symbolic links and junctions as
    /// [`ExtractDirOptions::symlinks`] says, by default only when their target
    /// stays inside `dir`, else they are left out and listed in
    /// [`ExtractedDir::skipped_links`]. A hard link or file copy whose
    /// target was not extracted earlier fails as its own member. On a file
    /// system without hard links, a copy of the target is made instead. Where
    /// the platform can't create a symbolic link, the call fails.
    ///
    /// A member that fails ends the call with its error, leaving the members
    /// before it in place, unless `options.read` has a member error handler;
    /// see [`ExtractDirOptions::read`].
    pub fn extract_to_dir(
        &self,
        dir: impl AsRef<Path>,
        options: &ExtractDirOptions<'_>,
    ) -> Result<ExtractedDir> {
        extract_into(dir.as_ref(), self, options, |read, outputs| {
            crate::extract_engine::extract_archive(self, read, None, outputs)
        })
    }
}

/// Extracts every member of a volume set into `dir`, as
/// [`ParsedFile::extract_to_dir`] does. `volumes` are in order, starting with
/// the first.
///
/// ```no_run
/// # fn main() -> rars::Result<()> {
/// let volumes = ["game.part1.rar", "game.part2.rar"]
///     .into_iter()
///     .map(rars::ArchiveReader::read_path)
///     .collect::<rars::Result<Vec<_>>>()?;
/// rars::extract_volumes_to_dir(&volumes, "game", &rars::ExtractDirOptions::default())?;
/// # Ok(())
/// # }
/// ```
pub fn extract_volumes_to_dir(
    volumes: &[ParsedFile],
    dir: impl AsRef<Path>,
    options: &ExtractDirOptions<'_>,
) -> Result<ExtractedDir> {
    let first = volumes
        .first()
        .ok_or(Error::InvalidHeader("volume set is empty"))?;
    extract_into(dir.as_ref(), first, options, |read, outputs| {
        crate::extract_engine::extract_volumes(volumes, read, outputs)
    })
}

/// The members of a volume set that are left to extract, the others being in place already.
#[cfg(any(unix, windows))]
pub(crate) struct RestOfSet<'a> {
    pub volumes: &'a [ParsedFile],
    /// The volumes after `volumes`, into which the last of `runs` goes on.
    pub arriving: &'a mut (dyn Iterator<Item = Result<ParsedFile>> + Send),
    pub runs: &'a [crate::volume_extract::VolumeSelection],
    /// The members in place already, by stored path.
    pub made: Vec<(PathBuf, PathBuf)>,
    /// Asked for members a link names that may only come to be in place meanwhile.
    pub link_target: Option<Box<crate::extract_engine::LinkTarget>>,
    /// Where outputs stage, if not in the directory itself.
    pub stage_in: Option<PathBuf>,
    /// Given each output's member, where it goes and where it is staged, as it opens.
    pub opening: Option<Box<crate::extract_engine::OpeningReport>>,
    /// Given each output and where it is, first staged and then in place. An error leaves
    /// what was put in place, for the caller to remove by this.
    pub placing: Option<Box<crate::extract_engine::PlacingReport>>,
    /// Asked whether what is where an output goes is that output, which is then left as it is.
    pub already_there: Option<Box<crate::extract_engine::AlreadyThere>>,
}

#[cfg(any(unix, windows))]
impl RestOfSet<'_> {
    pub(crate) fn extract_to_dir(
        self,
        dir: &Path,
        options: &ExtractDirOptions<'_>,
    ) -> Result<ExtractedDir> {
        let first = self
            .volumes
            .first()
            .ok_or(Error::InvalidHeader("volume set is empty"))?;
        let set_up = |outputs: &mut DirExtraction<'_>| {
            if let Some(target) = self.link_target {
                outputs.ask_for_link_targets(target);
            }
            let engine = outputs.engine();
            engine.made_before(&self.made);
            if let Some(stage_in) = self.stage_in {
                engine.stage_in(stage_in);
            }
            if let Some(opening) = self.opening {
                engine.report_opening_to(opening);
            }
            if let Some(placing) = self.placing {
                engine.report_placing_to(placing);
            }
            if let Some(already_there) = self.already_there {
                engine.keep_what_is(already_there);
            }
        };
        extract_into(dir, first, options, |read, outputs| {
            set_up(&mut outputs.lock().expect("outputs lock poisoned"));
            crate::extract_engine::extract_volume_runs(
                self.volumes,
                self.arriving,
                self.runs,
                read,
                outputs,
            )
        })
    }
}

fn extract_into(
    dir: &Path,
    source: &ParsedFile,
    options: &ExtractDirOptions<'_>,
    extract: impl FnOnce(ArchiveReadOptions<'_>, &Mutex<DirExtraction<'_>>) -> Result<()>,
) -> Result<ExtractedDir> {
    let write = ExtractOptions {
        overwrite: options.overwrite,
        keep_broken: true,
        restore_times: options.restore_times,
        restore_modes: options.restore_modes,
        symlinks: options.symlinks,
        mark_of_the_web: options.motw,
        exists_hint: "; set ExtractDirOptions::overwrite to replace it or keep both",
        ..ExtractOptions::default()
    };
    write_into(dir, source, options.read, &write, extract).map_err(Error::from)
}

pub(crate) fn write_into(
    dir: &Path,
    source: &ParsedFile,
    read: ArchiveReadOptions<'_>,
    options: &ExtractOptions<'_>,
    extract: impl FnOnce(ArchiveReadOptions<'_>, &Mutex<DirExtraction<'_>>) -> Result<()>,
) -> Result<ExtractedDir, ExtractError> {
    read.check_cancelled()?;
    let caller = read.member_errors;
    let mode = DirMode {
        overwrite: options.overwrite,
        in_place: options.in_place,
        restore_times: options.restore_times,
        restore_modes: options.restore_modes,
        symlinks: options.symlinks,
        flatten: options.flatten,
        exists_hint: options.exists_hint,
        careful: options.careful,
    };
    let mut extraction = DirExtraction::new(dir, source.family(), read.legacy_name_encoding, mode);
    extraction.mark_of_the_web(source, options.mark_of_the_web);
    if caller.is_some() {
        extraction.fail_refused_names_alone();
    }
    if !options.keep_broken {
        extraction.drop_broken();
    }
    if options.careful && options.keep_broken {
        extraction.keep_cut_off();
    }
    if let Some(report) = options.on_left_out {
        extraction.on_left_out(report);
    }
    let outputs = Mutex::new(extraction);
    let handler = |member: &ArchiveMember, error: &Error| {
        let Some(caller) = caller else {
            return Ok(ExtractionErrorAction::Abort);
        };
        if error.ends_extraction() {
            return Ok(ExtractionErrorAction::Abort);
        }
        if let Some(there) = options.broken_output {
            let outputs = outputs.lock().expect("outputs lock poisoned");
            there.store(outputs.next_has_output(), Ordering::Relaxed);
        }
        (caller.0)(member, error)
    };
    let read = read.wrapping_member_errors(&handler);
    let result = extract(read, &outputs);
    outputs
        .into_inner()
        .expect("outputs lock poisoned")
        .finish(result)
}
