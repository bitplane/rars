mod dir;
mod publisher;
mod staged;
mod volumes;

use crate::output_links::{
    create_link_output, hard_linked_symlink_stays_inside, link_source_path, Filesystem,
    OutputTree as _,
};
use crate::output_staging::{check_symlink_at_destination, refused_output};
use crate::output_staging::{ExtractionStaging, FileIdentity, OverwritePolicy};
use crate::output_tree::{OutputTree, TreeEntry};
pub use dir::{
    extract_archive, extract_selected_volumes, extract_volumes, DirExtraction, DirMode, Outputs,
};
pub(crate) use dir::{extract_segments, settle_volumes};
#[cfg(any(unix, windows))]
pub(crate) use dir::{extract_volume_runs, LinkTarget};
#[cfg(any(unix, windows))]
pub(crate) use publisher::{AlreadyThere, PlacingReport};
pub use publisher::{Ended, OutputKind, PublishReport, Uncreated, UncreatedReport};
use publisher::{InPlace, Pending, Publisher, Staged, Unpublished};
use staged::open_output_writer;
pub use staged::{restore_output_metadata, ExtractedOutput};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
pub(crate) use volumes::{read_segments, segments, Segment};
pub use volumes::{
    walk_selected_volumes, walk_volumes, Arriving, LaterVolumes, OpenMember, VolumeSet, Volumes,
};

pub type Selection<'a> = dyn Fn(&crate::ExtractedEntryMeta) -> bool + Send + 'a;

/// What the engine passed over that its caller may want to say.
#[derive(Debug, Clone, Copy)]
pub enum Warning<'w> {
    /// A member with no name was left out; a file settled first, decoded but never written.
    Unnamed,
    /// A link whose target leaves the output directory was left out.
    /// `name` is decoded as the member's output is named; `stored` is as the header has it.
    SkippedLink {
        name: &'w [u8],
        stored: &'w [u8],
        target: &'w [u8],
    },
}

pub type Warn<'a> = dyn FnMut(Warning<'_>) + Send + 'a;

/// Given a member's name, where its output goes and where it is staged.
#[cfg(any(unix, windows))]
pub(crate) type OpeningReport = dyn FnMut(&[u8], &Path, &Path) + Send;

/// Where files stage in the staging storage, each under a name of its own.
const STAGED_FILES: &str = "files";
/// Where links stage in the staging storage, each under its own path.
const STAGED_LINKS: &str = "links";
/// Where names are tried out in the staging storage.
const TRIED_NAMES: &str = "names";

/// Where a member goes under the output directory, with the name it goes by:
/// a RAR 5 name made native, an older one decoded with `encoding`, then
/// rewritten by [`crate::filename::output_relative_path`] to stay inside the
/// directory and follow `rules`, which a binding can take from the host it
/// runs on rather than the one it was built for. `None` when nothing is left of the name.
pub fn member_output_path<'a>(
    meta: &'a crate::ExtractedEntryMeta,
    family: crate::ArchiveFamily,
    encoding: Option<crate::filename::LegacyNameEncoding>,
    rules: crate::filename::NameRules,
) -> crate::Result<Option<(Cow<'a, [u8]>, PathBuf)>> {
    if family == crate::ArchiveFamily::Rar50Plus {
        let windows_host = meta.attr_source == crate::AttrSource::Dos;
        let path = rar50_relative_path(&meta.name, windows_host, meta.is_directory, rules)?;
        return Ok(path.map(|path| (Cow::Borrowed(meta.name.as_slice()), path)));
    }
    let name = crate::filename::decoded_name(&meta.name, meta.name_is_unicode, encoding)?;
    let path = crate::filename::output_relative_path(&name, true, meta.is_directory, rules)?;
    Ok(path.map(|path| (name, path)))
}

/// RAR 5.0 uses `/` as the separator for every host, so a backslash that
/// survives into a stored name is a literal character and not a delimiter.
/// Splitting on it would invent directory levels the archive never declared,
/// turning one entry into a tree.
///
/// Windows cannot hold a backslash in a filename, so it becomes `_` there
/// whatever the archive says. Elsewhere it is an ordinary character: the
/// reference flattens it to `_` for a Windows-host entry, where the byte came
/// from a platform that meant it as a separator, and keeps it verbatim for
/// any other host. Measured on RAR 7.12, WinRAR 7.21's Rar.exe and unrar 7.20.
///
/// This is the opposite of RAR 1.5-4.x, where a backslash **is** the wire
/// separator.
///
/// A name marked with U+FFFE goes back to its bytes for any host, except under
/// Windows rules, where the marked characters are a name Windows can hold.
fn rar50_relative_path(
    name: &[u8],
    windows_host: bool,
    directory: bool,
    rules: crate::filename::NameRules,
) -> crate::Result<Option<PathBuf>> {
    let native = crate::output_links::rar50_name_bytes(name, windows_host, !rules.windows());
    crate::filename::output_relative_path(&native, false, directory, rules)
}

/// Extraction into a directory: a member's output is published only once it settles verified.
pub struct ExtractEngine<'a> {
    out_dir: &'a Path,
    overwrite: OverwritePolicy,
    in_place: bool,
    flatten: bool,
    flat_names: crate::output_staging::FlatNames,
    family: crate::ArchiveFamily,
    legacy_name_encoding: Option<crate::filename::LegacyNameEncoding>,
    unpublished: VecDeque<Unpublished>,
    publisher: Publisher,
    planned_paths: HashSet<PathBuf>,
    /// The stored name behind each planned path, kept only for [`Self::refuse_decoded_repeats`].
    decoded_names: HashMap<PathBuf, Vec<u8>>,
    /// Told where each output goes and is staged, as it opens.
    #[cfg(any(unix, windows))]
    on_opening: Option<Box<OpeningReport>>,
    /// Where the staging storage is made, if not in the output directory.
    stage_in: Option<PathBuf>,
    /// Where the staging storage is, once made: publishing never moves it.
    staging_at: Option<PathBuf>,
    /// The staging storage, walked the same way; present only with `out_tree`.
    staging_tree: Option<OutputTree>,
    /// [`STAGED_FILES`], once a file has staged there, and its path.
    staging_files: Option<(crate::output_tree::FileDir, PathBuf)>,
    look_tree: LookTree,
    /// Names taken in [`STAGED_FILES`].
    staged_count: u64,
    /// Which permission bits files created in [`STAGED_FILES`] keep.
    created_modes: crate::output_modes::CreatedModes,
    restore_modes: bool,
    restore_times: bool,
    /// So a hard link or copy naming a symlink left out fails as its own member.
    skipped_symlinks: Option<HashSet<PathBuf>>,
    /// A symlink or junction whose target leaves the output directory is made as stored.
    every_link: bool,
    /// Symlinks and junctions this run made, by output path: see [`Self::replace_made_links`].
    made_links: HashSet<PathBuf>,
    /// Outputs written in place and dropped unverified: nothing removes them.
    dropped_in_place: Vec<PathBuf>,
    /// Outputs written in place, unverified, and removed: an earlier member's
    /// output they were written over is gone too.
    removed_in_place: HashSet<PathBuf>,
    /// Outputs written in place and never verified are kept, not removed.
    keep_unverified: bool,
    skipped_links: usize,
    /// Members whose header gives no name: a file is decoded and checked, never written.
    skipped_unnamed: usize,
    /// Leaves a file already at its destination alone instead of failing.
    skip_existing: bool,
    /// See [`Self::allow_overwrite_aliases`].
    overwrite_aliases: bool,
    /// Members `skip_existing` left alone.
    kept_existing: usize,
    /// Members outside this set are decoded but not written.
    selected: Option<Box<Selection<'a>>>,
    warn: Option<Box<Warn<'a>>>,
    /// See [`Self::go_past_uncreated`].
    past_uncreated: Option<std::sync::Arc<UncreatedReport>>,
    /// See [`Self::fail_refused_names_alone`].
    refused_names_alone: bool,
    /// Names the file system took, of those it might not have.
    accepted_names: HashSet<std::ffi::OsString>,
    /// Members gone past as they opened.
    unopened: usize,
    exists_hint: &'static str,
    /// A directory member with no time keeps the one already there.
    keep_directory_time: bool,
    refuse_decoded_repeats: bool,
    look_in_made_directories: bool,
    /// Outputs before this index have verified: see [`Self::settle`].
    settled: usize,
    /// Staged files are created as they are written, since the library may write them on other threads.
    written_elsewhere: bool,
    /// Publishing may leave the calling thread, as the opening mode and the caller allow.
    may_publish_on_thread: bool,
    /// What each member opened and not yet settled left.
    unsettled: VecDeque<Opened>,
    /// The source archive's Mark of the Web, stamped on each file as it is created.
    zone: Option<std::sync::Arc<crate::motw::Zone>>,
    /// Members outside this set are written without [`Self::zone`].
    marked: Option<Box<Selection<'a>>>,
}

/// What opening a member left, until it settles.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Opened {
    /// A staged output.
    Output,
    /// Nothing to publish; `unnamed` if left out for having no name.
    Nothing { unnamed: bool },
    /// The open failed.
    Refused,
    /// The file system refused its name, which fails it once it is decoded.
    RefusedName(crate::Error),
}

impl<'a> ExtractEngine<'a> {
    /// In place, a member is written at its destination as it opens instead of staged.
    pub fn new(
        out_dir: &'a Path,
        overwrite: OverwritePolicy,
        in_place: bool,
        flatten: bool,
        family: crate::ArchiveFamily,
    ) -> Self {
        let mut state = Self {
            out_dir,
            overwrite,
            in_place,
            flatten,
            flat_names: Default::default(),
            family,
            legacy_name_encoding: None,
            unpublished: VecDeque::new(),
            publisher: Publisher::new(out_dir, overwrite, in_place),
            planned_paths: HashSet::new(),
            decoded_names: HashMap::new(),
            #[cfg(any(unix, windows))]
            on_opening: None,
            stage_in: None,
            staging_at: None,
            staging_tree: None,
            staging_files: None,
            look_tree: LookTree::default(),
            staged_count: 0,
            created_modes: Default::default(),
            dropped_in_place: Vec::new(),
            removed_in_place: HashSet::new(),
            keep_unverified: false,
            restore_modes: true,
            restore_times: true,
            skipped_symlinks: None,
            every_link: false,
            made_links: HashSet::new(),
            skipped_links: 0,
            skipped_unnamed: 0,
            skip_existing: false,
            overwrite_aliases: false,
            kept_existing: 0,
            selected: None,
            warn: None,
            past_uncreated: None,
            refused_names_alone: false,
            accepted_names: HashSet::new(),
            unopened: 0,
            exists_hint: "",
            keep_directory_time: true,
            refuse_decoded_repeats: false,
            look_in_made_directories: false,
            settled: 0,
            written_elsewhere: false,
            // In place, opening writes the destination; flattened, it claims names publishing keeps.
            may_publish_on_thread: !in_place && !flatten,
            unsettled: VecDeque::new(),
            zone: None,
            marked: None,
        };
        state
            .publisher
            .state()
            .set_aliases_allowed(state.aliases_allowed());
        let on_thread = state.may_publish_on_thread;
        state.publisher.publish_on_thread(on_thread);
        state
    }

    /// Stamps what `policy` keeps of `archive`'s Mark of the Web on each file
    /// written, on Windows and macOS, as [`crate::MarkOfTheWeb`] describes. Off
    /// unless set.
    pub fn mark_of_the_web(&mut self, archive: &crate::ParsedFile, policy: crate::MarkOfTheWeb) {
        self.zone = crate::motw::source_zone(archive, policy).map(std::sync::Arc::new);
    }

    /// Stamps [`Self::mark_of_the_web`] only on the members `marked` selects.
    pub fn mark_only(&mut self, marked: Box<Selection<'a>>) {
        self.marked = Some(marked);
    }

    /// The Mark of the Web a file written for `meta` takes, if any.
    fn zone_for(
        &self,
        meta: &crate::ExtractedEntryMeta,
    ) -> Option<&std::sync::Arc<crate::motw::Zone>> {
        self.zone
            .as_ref()
            .filter(|_| self.marked.as_ref().is_none_or(|marked| marked(meta)))
    }

    /// For callers whose own output follows each publish as it happens.
    pub fn publish_on_calling_thread(&mut self) {
        self.may_publish_on_thread = false;
        self.publisher.publish_on_thread(false);
    }

    /// Parallel opens already overlap publishing; a publish thread only contends with them for directories.
    pub fn opens_in_parallel(&mut self, parallel: bool) {
        self.publisher
            .publish_on_thread(self.may_publish_on_thread && !parallel);
    }

    pub fn ignore_modes(&mut self) {
        self.restore_modes = false;
    }

    /// Leaves every time as extraction leaves it, a directory's included.
    pub fn ignore_times(&mut self) {
        self.restore_times = false;
        self.keep_directory_time = false;
    }

    pub fn symlinks(&mut self, policy: crate::SymlinkPolicy) {
        self.skipped_symlinks = (policy == crate::SymlinkPolicy::Skip).then(HashSet::new);
        self.every_link = policy == crate::SymlinkPolicy::All;
    }

    /// Leaves a file already at a member's destination alone instead of failing.
    pub fn skip_existing(&mut self) {
        self.skip_existing = true;
    }

    /// Under [`OverwritePolicy::Always`] a later member replaces an earlier one
    /// at the very same path. This lets it replace one whose path only the file
    /// system takes for the same too, such as a name in another case.
    pub fn allow_overwrite_aliases(&mut self) {
        self.overwrite_aliases = true;
        self.publisher
            .state()
            .set_aliases_allowed(self.aliases_allowed());
    }

    /// Told about each output once it is verified and in place.
    pub fn report_to(&mut self, report: Box<PublishReport>) {
        self.publisher.report_to(report);
    }

    pub fn warn_to(&mut self, warn: Box<Warn<'a>>) {
        self.warn = Some(warn);
    }

    /// Tells `report` about each output that can't be created and goes on,
    /// decoding a file into nothing so a solid stream stays in step. What can
    /// be told by looking is told before the member's data is read; anything
    /// else as it is published, perhaps on another thread, which may be after
    /// [`Self::report_to`] and later members' opens. Reports come in archive order.
    ///
    /// Failing to write the data of an output that was created still ends the run.
    pub fn go_past_uncreated(&mut self, report: std::sync::Arc<UncreatedReport>) {
        self.publisher.go_past_uncreated(report.clone());
        self.past_uncreated = Some(report);
    }

    /// A file whose name the file system refuses is decoded into nothing, so a
    /// solid stream stays in step, and fails as it settles, with an error that
    /// doesn't [end the extraction](crate::Error::ends_extraction).
    pub fn fail_refused_names_alone(&mut self) {
        self.refused_names_alone = true;
    }

    /// Tries out the names in `relative` that the file system may refuse, in
    /// the staging storage: publishing would find out only once later members
    /// have been opened.
    fn try_names(&mut self, relative: &Path) -> crate::Result<()> {
        if !self.refused_names_alone || self.in_place {
            return Ok(());
        }
        for name in relative.iter() {
            if crate::output_tree::is_plain_name(name) || self.accepted_names.contains(name) {
                continue;
            }
            let dir = self.staging_root().join(TRIED_NAMES);
            fs::create_dir_all(&dir)?;
            let path = dir.join(name);
            match try_name(&path) {
                Err(error) if crate::output_tree::refuses_name(&error) => return Err(error.into()),
                // Anything else is for creating the output itself to find.
                Err(_) => {}
                Ok(()) => {
                    self.accepted_names.insert(name.to_owned());
                }
            }
        }
        Ok(())
    }

    /// Members [`Self::go_past_uncreated`] went past before their data was read.
    pub fn unopened(&self) -> usize {
        self.unopened
    }

    /// Goes past a member that can't be opened, if that is asked for and the
    /// failure is its own.
    fn go_past(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        kind: OutputKind,
        error: crate::Error,
    ) -> crate::Result<()> {
        let Some(report) = self.past_uncreated.clone() else {
            return Err(error);
        };
        if self.publisher.failed() || error.is_write_failure() {
            return Err(error);
        }
        // Those queued before it report first.
        self.queued_failure()?;
        report(&Uncreated {
            meta,
            kind,
            error: &error,
        });
        self.unopened += 1;
        Ok(())
    }

    /// Fails for a member [`Self::go_past_uncreated`] can go past without
    /// reading its data first.
    fn check_creatable(
        &self,
        destination: &Path,
        directory: bool,
        link: bool,
    ) -> crate::Result<()> {
        if self.past_uncreated.is_some() {
            crate::output_tree::check_creatable(
                destination,
                directory,
                link,
                self.in_place,
                self.overwrite,
            )?;
        }
        Ok(())
    }

    /// Members outside `selected` are decoded but not written.
    pub fn select(&mut self, selected: Box<Selection<'a>>) {
        self.selected = Some(selected);
    }

    /// Follows "`<path>` already exists" when `Never` refuses a file.
    pub fn exists_hint(&mut self, hint: &'static str) {
        self.exists_hint = hint;
    }

    /// A directory member with no time of its own takes the time extraction leaves it.
    pub fn leave_directory_time(&mut self) {
        self.keep_directory_time = false;
    }

    pub fn legacy_name_encoding(&mut self, encoding: Option<crate::filename::LegacyNameEncoding>) {
        self.legacy_name_encoding = encoding;
    }

    /// Two names one encoding decodes alike are the encoding's fault, not a repeat to overwrite.
    pub fn refuse_decoded_repeats(&mut self) {
        self.refuse_decoded_repeats = true;
    }

    /// So an entry planted in a directory this run made is refused for what it is, not as a repeat.
    pub fn look_in_made_directories(&mut self) {
        self.look_in_made_directories = true;
    }

    /// For code the run calls out to, which can look at the output directory: waits for what is queued.
    pub fn publish_waiter(&self) -> impl Fn() + Send + Sync + 'static {
        self.publisher.waiter()
    }

    /// Writers are dropped on other threads (RAR 5's write lane): create staged files there.
    pub fn written_elsewhere(&mut self, elsewhere: bool) {
        self.written_elsewhere = elsewhere;
    }

    pub fn in_place(&self) -> bool {
        self.in_place
    }

    /// Whether a member may open before the ones ahead of it settle.
    pub fn can_open_ahead(&self) -> bool {
        // In place, a member opened after a failure would already be at its
        // destination. Flattened, a member can stage where an earlier one is
        // still staged. Both keep opening each member once the last verified.
        !self.in_place && !self.flatten
    }

    /// Outputs opened so far, including those published.
    pub fn opened(&self) -> usize {
        self.publisher.len() + self.unpublished.len()
    }

    pub fn last_opened(&self) -> Option<&ExtractedOutput> {
        self.unpublished
            .back()
            .map(|unpublished| &unpublished.output)
    }

    pub fn skipped_links(&self) -> usize {
        self.skipped_links
    }

    pub fn skipped_unnamed(&self) -> usize {
        self.skipped_unnamed
    }

    pub fn kept_existing(&self) -> usize {
        self.kept_existing
    }

    fn warn(&mut self, warning: Warning<'_>) {
        if let Some(warn) = &mut self.warn {
            warn(warning);
        }
    }

    /// Where a member is to be written, if something is there already, this
    /// run's own output included, for a caller that asks before replacing it.
    /// A directory replaces nothing.
    pub fn occupied(&mut self, meta: &crate::ExtractedEntryMeta) -> crate::Result<Option<PathBuf>> {
        if meta.is_directory {
            return Ok(None);
        }
        let Some((_, stored)) = self.entry_path(meta)? else {
            return Ok(None);
        };
        if self.settled == self.unpublished.len() {
            self.publish_verified()?;
        }
        let relative = self.output_relative(&stored);
        self.wait_for_queued(&relative, false)?;
        let path = self.out_dir.join(relative);
        Ok(fs::symlink_metadata(&path).is_ok().then_some(path))
    }

    pub fn open_settled(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
    ) -> crate::Result<Box<dyn Write + Send>> {
        let outputs = self.opened();
        let kind = if meta.is_directory {
            OutputKind::Directory
        } else {
            OutputKind::File
        };
        let opened = match self.open_entry(meta) {
            Err(error) if self.refused_names_alone => {
                let (error, refused) = error.mark_refused_name();
                let error = if refused {
                    staged::refused_path(error, &meta.name)
                } else {
                    error
                };
                // A directory has nothing to decode.
                if refused && !meta.is_directory {
                    self.unsettled.push_back(Opened::RefusedName(error));
                    return Ok(Box::new(std::io::sink()));
                }
                Err(error)
            }
            Err(error) => self
                .go_past(meta, kind, error)
                .map(|()| Box::new(std::io::sink()) as Box<dyn Write + Send>),
            opened => opened,
        };
        self.unsettled.push_back(match &opened {
            Ok(_) if self.opened() > outputs => Opened::Output,
            Ok(_) => Opened::Nothing {
                unnamed: self.unnamed(meta),
            },
            Err(_) => Opened::Refused,
        });
        opened
    }

    /// A member's open failed before it reached [`Self::open_settled`]; it still settles.
    pub fn refuse(&mut self, error: crate::Error) -> crate::Error {
        self.unsettled.push_back(Opened::Refused);
        error
    }

    /// Opens nothing for a member the caller leaves out; it still settles.
    pub fn pass_over(&mut self) -> Box<dyn Write + Send> {
        self.unsettled.push_back(Opened::Nothing { unnamed: false });
        Box::new(std::io::sink())
    }

    /// The library is done with the oldest member opened and not settled.
    /// A verified member's output now counts as verified and is published,
    /// so a failure to publish it is its own; a failed one's is dropped.
    /// Returns whether its open had failed.
    pub fn settle(&mut self, verified: bool) -> crate::Result<bool> {
        let opened = self
            .unsettled
            .pop_front()
            .expect("the library settles only members it opened");
        let output = opened == Opened::Output;
        match opened {
            Opened::Refused => return Ok(true),
            Opened::RefusedName(_) if !verified => return Ok(false),
            Opened::RefusedName(error) => {
                self.publish_verified()?;
                return Err(error);
            }
            Opened::Output if !verified => {
                self.discard_output(self.settled);
                return Ok(false);
            }
            Opened::Nothing { .. } if !verified => return Ok(false),
            Opened::Nothing { unnamed: true } => self.skip_unnamed(),
            Opened::Output | Opened::Nothing { .. } => {}
        }
        self.publish_verified()?;
        if output {
            self.settled += 1;
            self.publish_verified()?;
        }
        Ok(false)
    }

    /// Whether the member to settle next failed by its name.
    pub(crate) fn next_refused_name(&self) -> bool {
        matches!(self.unsettled.front(), Some(Opened::RefusedName(_)))
    }

    fn skip_unnamed(&mut self) {
        self.warn(Warning::Unnamed);
        self.skipped_unnamed += 1;
    }

    /// Drops an output that is not to be published, and what it staged.
    fn discard_output(&mut self, index: usize) {
        let staged = self.unpublished[index].staged.clone();
        self.publisher.wait();
        self.publisher
            .link_state()
            .forget_created(&self.unpublished, &staged);
        self.unpublished.remove(index);
        if self.in_place {
            self.drop_in_place(staged);
        } else {
            let _ = fs::remove_file(&staged);
        }
    }

    /// Removes an output written in place that never verified, unless kept.
    fn drop_in_place(&mut self, path: PathBuf) {
        if self.keep_unverified || fs::remove_file(&path).is_err() {
            self.dropped_in_place.push(path);
        } else {
            self.removed_in_place.insert(path);
        }
    }

    // Decode names once at the filesystem boundary, retaining the archive's
    // raw identity for errors and publication. RAR5 Unix hosts map to AttrSource::Unix.
    /// `None` for a member whose name leaves nothing to write it under.
    fn entry_path(
        &self,
        meta: &crate::ExtractedEntryMeta,
    ) -> crate::Result<Option<(Vec<u8>, PathBuf)>> {
        let path = member_output_path(
            meta,
            self.family,
            self.legacy_name_encoding,
            crate::filename::NameRules::host(),
        )
        .map_err(|error| refused_output(error, &meta.name))?;
        Ok(path.map(|(name, path)| (name.into_owned(), path)))
    }

    fn open_entry(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
    ) -> crate::Result<Box<dyn Write + Send>> {
        // Publishes links reported since the last settle, unless a member before this one is unsettled.
        if self.settled == self.unpublished.len() {
            self.publish_verified()?;
        }
        self.publisher.publish_failure()?;
        let Some((name, stored)) = self.entry_path(meta)? else {
            return Ok(Box::new(std::io::sink()));
        };
        if self.flatten && meta.is_directory {
            return Ok(Box::new(std::io::sink()));
        }
        let relative = self.output_relative(&stored);
        self.replace_made_links(&relative, meta.is_directory)?;
        self.wait_for_queued(&relative, meta.is_directory)?;
        let refuse = |error| staged::refused_path(error, &meta.name);
        let (destination, existing) = self.checked_destination(&relative).map_err(refuse)?;
        if self.passed_over(meta, &destination, existing.as_ref()) {
            return Ok(Box::new(std::io::sink()));
        }
        if existing == Some(TreeEntry::Symlink) {
            check_symlink_at_destination(meta.is_directory, self.overwrite).map_err(refuse)?;
        }
        self.check_creatable(&destination, meta.is_directory, false)?;
        self.claim_flat_name(&relative, &meta.name)?;
        self.reserve_output_path(&destination, &meta.name)?;
        // Staged, the members before this one may not be published yet: the
        // time is taken as it is published.
        if self.in_place && self.keep_directory_time {
            self.publisher
                .state()
                .record_directory_time(&destination, meta)?;
        }
        self.prepare_staged_path(&destination, meta.is_directory, existing.as_ref())?;
        self.try_names(&relative)?;
        let by_descriptor = self.in_place && self.publisher.state().in_place_tree()?;
        // Each member stages under a name of its own, so only publishing it
        // can meet another member's output.
        let number = std::ffi::OsString::from(self.staged_count.to_string());
        self.staged_count += 1;
        let (path, staged, pending, writer) = match &mut self.staging_tree {
            Some(tree) => {
                if self.staging_files.is_none() {
                    let dir = tree.file_dir(Path::new(STAGED_FILES))?;
                    let root = self.staging_root();
                    self.staging_files = Some((dir, root.join(STAGED_FILES)));
                }
                let (dir, root) = self.staging_files.as_ref().expect("made above");
                let path = root.join(&number);
                let (writer, staged): (Box<dyn Write + Send>, _) = if meta.is_directory {
                    // Publishing creates it.
                    (Box::new(std::io::sink()), None)
                } else {
                    let dir = dir.clone();
                    let (mut file, closed) = staged::StagedFile::deferred(
                        dir.clone(),
                        number.clone(),
                        meta,
                        self.restore_times,
                        self.restore_modes,
                        self.created_modes.clone(),
                    );
                    file.mark(self.zone_for(meta).cloned());
                    if !self.written_elsewhere {
                        file.create()?;
                    }
                    let staged = Staged {
                        dir,
                        name: number,
                        closed,
                    };
                    (Box::new(file), Some(staged))
                };
                (None, path, staged.map(Pending::Staged), writer)
            }
            None if by_descriptor => {
                let (path, pending, writer) = self
                    .open_in_place(&relative, destination.clone(), meta, existing.as_ref())
                    .map_err(refuse)?;
                (Some(path.clone()), path, Some(pending), writer)
            }
            None => {
                let policy = self.staged_policy();
                let root = self.staging_root();
                let staged = if self.in_place {
                    relative
                } else {
                    Path::new(STAGED_FILES).join(number).into()
                };
                let (path, writer) = open_output_writer(
                    &root,
                    &staged,
                    meta.is_directory,
                    staged::file_create_mode(meta, self.restore_modes),
                    policy,
                    self.publisher.state().renames(),
                )
                .map_err(refuse)?;
                // The only way files are created on Windows.
                if let Some(zone) = self.zone_for(meta).filter(|_| !meta.is_directory) {
                    crate::motw::stamp(&path, zone);
                }
                (Some(path.clone()), path, None, writer)
            }
        };
        // In place, `Rename` chose the name when it opened.
        let path = match path {
            Some(path) if self.in_place => path,
            _ => destination,
        };
        self.publisher.note_created(&stored, &staged);
        #[cfg(any(unix, windows))]
        if let Some(report) = &mut self.on_opening {
            report(&name, &path, &staged);
        }
        self.unpublished.push_back(Unpublished {
            output: ExtractedOutput {
                name,
                stored,
                path,
                meta: meta.clone(),
                restore_metadata: true,
                restore_mode: self.restore_modes,
                restore_time: self.restore_times,
            },
            staged,
            pending,
            redirection: false,
            symlink: false,
            hardlink_target: None,
            time_on_publish: !self.in_place && self.keep_directory_time,
            // As macOS's own extractors do, so a bundle is checked as a whole;
            // Windows' leave directories unmarked.
            directory_zone: self
                .zone_for(meta)
                .filter(|_| meta.is_directory && cfg!(target_vendor = "apple"))
                .cloned(),
        });
        Ok(writer)
    }

    /// `report` is given each output's member, where it goes and where it is staged, as it opens.
    #[cfg(any(unix, windows))]
    pub(crate) fn report_opening_to(&mut self, report: Box<OpeningReport>) {
        self.on_opening = Some(report);
    }

    /// Stages in `dir`, on the output directory's filesystem, instead of in that directory.
    #[cfg(any(unix, windows))]
    pub(crate) fn stage_in(&mut self, dir: PathBuf) {
        self.stage_in = Some(dir);
    }

    /// `report` is given each output and where it is, first staged and then in place.
    #[cfg(any(unix, windows))]
    pub(crate) fn report_placing_to(&mut self, report: Box<PlacingReport>) {
        self.publisher.report_placing_to(report);
    }

    /// Leaves an output in place that `already_there` says is, instead of refusing it as it opens.
    #[cfg(any(unix, windows))]
    pub(crate) fn keep_what_is(&mut self, already_there: Box<AlreadyThere>) {
        self.publisher.keep_what_is(already_there);
    }

    /// Members put in place outside this run, by stored path, for hard links and file copies to name.
    #[cfg(any(unix, windows))]
    pub(crate) fn made_before(&mut self, made: &[(PathBuf, PathBuf)]) {
        let mut publisher = self.publisher.link_state();
        let (created_paths, _) = publisher.link_paths(&self.unpublished);
        for (stored, path) in made {
            // One of this run's own by the same name came later.
            created_paths
                .entry(stored.clone())
                .or_insert_with(|| path.clone());
        }
    }

    pub fn create_link(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        link: crate::ExtractedLink<'_>,
    ) -> crate::Result<()> {
        let kind = match link {
            crate::ExtractedLink::HardLink { .. } => OutputKind::HardLink,
            crate::ExtractedLink::FileCopy { .. } => OutputKind::Copy,
            _ => OutputKind::Symlink,
        };
        self.stage_link(meta, link).or_else(|error| {
            if !self.refused_names_alone {
                return self.go_past(meta, kind, error);
            }
            let (error, refused) = error.mark_refused_name();
            Err(if refused {
                staged::refused_path(error, &meta.name)
            } else {
                error
            })
        })
    }

    fn stage_link(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        link: crate::ExtractedLink<'_>,
    ) -> crate::Result<()> {
        if !self.unsettled.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "a link was reported before the members ahead of it settled",
            ));
        }
        self.publish_verified()?;
        // The link finds its target where it was published.
        self.publisher.wait();
        self.publisher.publish_failure()?;
        let Some((name, stored)) = self.entry_path(meta)? else {
            self.skip_unnamed();
            return Ok(());
        };
        if let Some(skipped) = self.skipped_symlinks.as_mut().filter(|_| link.is_symlink()) {
            skipped.insert(stored);
            return Ok(());
        }
        let relative = self.output_relative(&stored);
        self.replace_made_links(&relative, false)?;
        let (destination, symlink) = crate::filename::checked_output_entry(self.out_dir, &relative)
            .map_err(|error| refused_output(error, &meta.name))?;
        if self.passed_over(meta, &destination, None) {
            return Ok(());
        }
        if symlink && !self.publisher.state().may_be_there() {
            check_symlink_at_destination(false, self.overwrite)
                .map_err(|error| refused_output(error, &meta.name))?;
        }
        let target = match crate::output_links::link_target(
            self.out_dir,
            &relative,
            meta,
            link,
            self.family,
            self.flatten,
        )? {
            Some(target) => Some(target),
            None if self.every_link => crate::output_links::stored_symlink_target(
                link,
                self.family,
                crate::filename::NameRules::host(),
            ),
            None => None,
        };
        let target = match target {
            Some(target)
                if matches!(link, crate::ExtractedLink::HardLink { .. })
                    && self.symlink_would_leave(&relative, &target)? =>
            {
                None
            }
            target => target,
        };
        let Some(target) = target else {
            self.warn(Warning::SkippedLink {
                name: &name,
                stored: &meta.name,
                target: link.target(),
            });
            self.skipped_links += 1;
            return Ok(());
        };
        if matches!(
            link,
            crate::ExtractedLink::HardLink { .. } | crate::ExtractedLink::FileCopy { .. }
        ) && self
            .skipped_symlinks
            .as_ref()
            .is_some_and(|skipped| skipped.contains(&target))
        {
            return Err(crate::Error::InvalidArgument(
                "hard link or file copy target is a symbolic link left out",
            ));
        }
        self.check_creatable(&destination, false, true)?;
        self.claim_flat_name(&relative, &meta.name)?;
        self.reserve_output_path(&destination, &meta.name)?;
        let existing = symlink.then_some(TreeEntry::Symlink);
        self.prepare_staged_path(&destination, false, existing.as_ref())?;
        self.try_names(&relative)?;
        let mut staging = self.staging_root();
        if !self.in_place {
            staging.push(STAGED_LINKS);
        }
        let policy = self.staged_policy();
        let mut publisher = self.publisher.link_state();
        let (created_paths, renames) = publisher.link_paths(&self.unpublished);
        let created = create_link_output(
            &staging,
            &relative,
            &target,
            link,
            policy,
            created_paths,
            renames,
            // Owner write stays until the end: macOS stamps the copy by path.
            staged::file_create_mode(meta, self.restore_modes) | 0o200,
        );
        if self.in_place {
            // Made by path, which can remove a directory the walks hold.
            publisher.forget_walks();
        }
        let (path, made) = created?;
        if made == crate::output_links::MadeLink::Symlink {
            self.made_links.insert(relative.to_path_buf());
        }
        let restore_metadata = made.is_file();
        let (created_paths, _) = publisher.link_paths(&self.unpublished);
        let mut hardlink_target = match link {
            crate::ExtractedLink::HardLink { .. } => {
                Some(link_source_path(&target, created_paths)?.to_path_buf())
            }
            _ => None,
        };
        created_paths.insert(stored.clone(), path.clone());
        let mut meta = meta.clone();
        if made == crate::output_links::MadeLink::Copy {
            if let Some(source) = hardlink_target.take() {
                // The copy ends with the mode and time a link would share with its source.
                if let Some(source) = publisher.published_meta(&source) {
                    meta.modified = source.modified;
                    meta.file_attr = source.file_attr;
                    meta.attr_source = source.attr_source;
                }
            }
        }
        if hardlink_target.is_some() {
            publisher.track_hard_links();
        }
        drop(publisher);
        if let Some(zone) = self.zone_for(&meta) {
            if matches!(made, crate::output_links::MadeLink::Copy) {
                crate::motw::stamp(&path, zone);
            }
        }
        self.unpublished.push_back(Unpublished {
            output: ExtractedOutput {
                name,
                stored,
                path: if self.in_place {
                    path.clone()
                } else {
                    destination
                },
                meta,
                restore_metadata,
                // Set by path, it would be the target's.
                restore_mode: self.restore_modes && made != crate::output_links::MadeLink::HardLink,
                restore_time: self.restore_times,
            },
            staged: path,
            pending: None,
            redirection: true,
            symlink: made == crate::output_links::MadeLink::Symlink,
            hardlink_target,
            time_on_publish: false,
            directory_zone: None,
        });
        // The library reports a link once every member before it has settled.
        self.settled = self.unpublished.len();
        Ok(())
    }

    /// Whether a hard link at `relative` to the member stored as `target` would be
    /// a symlink that is to be left out there.
    fn symlink_would_leave(&mut self, relative: &Path, target: &Path) -> crate::Result<bool> {
        if self.every_link {
            return Ok(false);
        }
        let mut publisher = self.publisher.link_state();
        let (created_paths, _) = publisher.link_paths(&self.unpublished);
        let Some(source) = created_paths.get(target) else {
            return Ok(false);
        };
        let Some(points_at) = Filesystem.read_link(source)? else {
            return Ok(false);
        };
        Ok(!hard_linked_symlink_stays_inside(
            &Filesystem,
            self.out_dir,
            relative,
            &points_at,
        )?)
    }

    /// Whether a member has no name to write it under, as when its header's
    /// name field starts with a NUL or it rewrites to nothing. As the reference
    /// does, extraction leaves it out; its data is still decoded, so a solid
    /// stream stays in step.
    fn unnamed(&self, meta: &crate::ExtractedEntryMeta) -> bool {
        // Warned about once it settles, in archive order.
        matches!(self.entry_path(meta), Ok(None))
    }

    /// As the reference does, a link this run made gives way to a directory when
    /// a later member is stored under it, so nothing is ever written through one.
    /// One already there before the run is still refused as crossing a symlink.
    fn replace_made_links(&mut self, relative: &Path, directory: bool) -> crate::Result<()> {
        if self.made_links.is_empty() {
            return Ok(());
        }
        let crossed: Vec<PathBuf> = relative
            .ancestors()
            .skip(usize::from(!directory))
            .filter(|path| self.made_links.contains(*path))
            .map(Path::to_path_buf)
            .collect();
        if crossed.is_empty() {
            return Ok(());
        }
        // Staged, the link is published on the publish thread.
        self.publisher.wait();
        self.publisher.publish_failure()?;
        for link in crossed.into_iter().rev() {
            let path = self.out_dir.join(&link);
            // Renamed, the run's link went beside one that isn't its own.
            if self.publisher.state().published_symlink(&path)
                && fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink())
            {
                crate::output_staging::remove_symlink(&path)?;
            }
            self.made_links.remove(&link);
        }
        self.publisher.state().forget_walks();
        self.look_tree.forget();
        Ok(())
    }

    /// Waits for the outputs queued ahead of a member when one could change
    /// what opening it finds, so it finds what it would at one thread.
    fn wait_for_queued(&mut self, relative: &Path, directory: bool) -> crate::Result<()> {
        if !self.publisher.queued_changes(relative, directory) {
            return Ok(());
        }
        self.queued_failure()
    }

    fn output_relative<'p>(&self, stored: &'p Path) -> std::borrow::Cow<'p, Path> {
        if self.flatten {
            crate::output_staging::flat_relative(stored).into()
        } else {
            stored.into()
        }
    }

    /// Where outputs stage: the extraction storage, or in place the output directory.
    fn staging_root(&self) -> PathBuf {
        match &self.staging_at {
            Some(root) if !self.in_place => root.clone(),
            _ => self.out_dir.to_path_buf(),
        }
    }

    fn claim_flat_name(&mut self, relative: &Path, member: &[u8]) -> crate::Result<()> {
        if !self.flatten {
            return Ok(());
        }
        self.flat_names
            .claim(relative, member, self.overwrite)
            .map_err(|error| refused_output(error, member))
    }

    /// Whether a later member may land where an earlier one did by any name:
    /// beside it, or over it when flattening or [`Self::overwrite_aliases`] allows.
    fn aliases_allowed(&self) -> bool {
        self.overwrite == OverwritePolicy::Rename
            || ((self.flatten || self.overwrite_aliases)
                && self.overwrite == OverwritePolicy::Always)
    }

    /// Where a member goes, refusing a symlink on the way, and whether a
    /// symlink is there now. With the output directory open by descriptor,
    /// also what else is there; except in a directory this run made, where
    /// nothing was before it began. There a path this run used already is
    /// caught as it is reserved, or as it is published, which never follows
    /// anything else put there meanwhile.
    fn checked_destination(
        &mut self,
        relative: &Path,
    ) -> crate::Result<(PathBuf, Option<TreeEntry>)> {
        // Skipping existing files needs to see this run's own directories.
        let look_everywhere = self.skip_existing || self.look_in_made_directories;
        if look_everywhere && !self.in_place {
            let staging = self.staging_tree.as_ref().map(OutputTree::identity);
            let finished = self.publisher.finished();
            let tree = self.look_tree.tree(self.out_dir, staging, finished)?;
            return look_at_destination(self.out_dir, relative, tree, true);
        }
        let mut publisher = self.publisher.state();
        look_at_destination(self.out_dir, relative, publisher.tree()?, look_everywhere)
    }

    /// Whether a member is left unwritten: not selected, or kept out by an existing file,
    /// including one an earlier member is writing.
    fn passed_over(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        destination: &Path,
        existing: Option<&TreeEntry>,
    ) -> bool {
        if self
            .selected
            .as_ref()
            .is_some_and(|selected| !selected(meta))
        {
            return true;
        }
        let kept = self.skip_existing
            && !meta.is_directory
            && (self.planned_paths.contains(destination)
                || match existing {
                    Some(entry) => *entry != TreeEntry::Missing,
                    None => fs::symlink_metadata(destination).is_ok(),
                });
        self.kept_existing += usize::from(kept);
        kept
    }

    /// Refuses a path an earlier member took, unless the policy says what
    /// becomes of a repeat. `member` is the stored name.
    fn reserve_output_path(&mut self, path: &Path, member: &[u8]) -> crate::Result<()> {
        if self.refuse_decoded_repeats
            && self.legacy_name_encoding.is_some()
            && !self.flatten
            && self.overwrite != OverwritePolicy::Rename
        {
            let first = self
                .decoded_names
                .entry(path.to_path_buf())
                .or_insert_with(|| member.to_vec());
            if first != member {
                return Err(crate::Error::InvalidArgument(
                    "multiple entries map to the same decoded output path",
                ));
            }
        }
        if !self.planned_paths.insert(path.to_path_buf())
            && self.overwrite == OverwritePolicy::Never
        {
            return Err(crate::Error::InvalidHeader(
                "multiple archive entries map to the same output path",
            ));
        }
        Ok(())
    }

    /// Checks a member may stage for `destination`, and readies the
    /// [`Self::staging_root`] it stages under. `existing` is what the output
    /// tree found at `destination`; without a tree, the checks go by path.
    fn prepare_staged_path(
        &mut self,
        destination: &Path,
        directory: bool,
        existing: Option<&TreeEntry>,
    ) -> crate::Result<()> {
        if !directory
            && self.overwrite == OverwritePolicy::Never
            && match existing {
                Some(entry) => *entry != TreeEntry::Missing,
                None => fs::symlink_metadata(destination).is_ok(),
            }
        {
            // As publishing would say, had this opened before the run's own
            // output there was published.
            let made_here = match existing {
                Some(TreeEntry::Directory(identity) | TreeEntry::Other(identity)) => {
                    self.publisher.state().made_here(identity)
                }
                Some(_) => false,
                // By path the run's own directories aren't known: one is, if an earlier
                // member's path runs through it, whether or not it is published yet.
                None => match fs::metadata(destination) {
                    Ok(metadata) if metadata.is_dir() => self
                        .planned_paths
                        .iter()
                        .any(|planned| planned != destination && planned.starts_with(destination)),
                    // Not through a symlink that was there before the run.
                    Ok(_) => {
                        fs::symlink_metadata(destination).is_ok_and(|metadata| metadata.is_file())
                            && FileIdentity::of(destination)
                                .is_ok_and(|identity| self.publisher.state().published(&identity))
                    }
                    Err(_) => false,
                },
            };
            if made_here {
                return Err(crate::Error::InvalidHeader(
                    "multiple archive entries map to the same output path",
                ));
            }
            if !self.publisher.state().may_be_there() {
                return Err(self.already_exists(destination));
            }
        }
        if self.in_place {
            // A collision would otherwise overwrite an earlier member before any check.
            let ours = |identity: &FileIdentity| {
                // A directory a walk made for an earlier member's path is
                // the run's own, but a directory member may land on it.
                if directory {
                    self.publisher.state().published(identity)
                } else {
                    self.publisher.state().made_here(identity)
                }
            };
            let ours = match existing {
                Some(TreeEntry::Directory(identity) | TreeEntry::Other(identity)) => ours(identity),
                Some(TreeEntry::Missing) => false,
                Some(TreeEntry::Symlink) | None => {
                    FileIdentity::of_entry(destination).is_ok_and(|identity| {
                        ours(&identity)
                            || self.publisher.state().published_at(&identity, destination)
                    })
                }
            };
            if ours && !self.publisher.state().may_replace(destination, directory) {
                return Err(crate::Error::InvalidHeader(
                    "multiple archive entries map to the same output path",
                ));
            }
            return Ok(());
        }
        if self.staging_at.is_none() {
            let staging = ExtractionStaging::new(self.stage_in.as_deref().unwrap_or(self.out_dir))?;
            let staging_at = staging.root.clone();
            if let Some(out_tree) = self.publisher.state().tree()? {
                self.staging_tree = OutputTree::open(&staging.root)?;
                if let Some(staging_tree) = &self.staging_tree {
                    out_tree.forbid(staging_tree.identity());
                    self.look_tree.forbid(staging_tree.identity());
                }
            }
            let by_descriptor = self.staging_tree.is_some();
            self.publisher.state().start_staging(staging, by_descriptor);
            // Last, so a later member tries again after one this failed for.
            self.staging_at = Some(staging_at);
        }
        // The output tree refused the storage on its walk to the destination.
        let resolvable = match existing {
            None => Some(destination),
            // Resolving it would say where it leads.
            Some(TreeEntry::Symlink) => destination.parent(),
            Some(_) => None,
        };
        if let Some(path) = resolvable {
            let publisher = self.publisher.state();
            publisher
                .staging()
                .expect("staging exists")
                .reject_alias(path)?;
        }
        let root = self.staging_at.as_deref().expect("staging exists");
        if destination.starts_with(root) {
            return Err(crate::Error::InvalidHeader(
                "archive path conflicts with extraction storage",
            ));
        }
        Ok(())
    }

    /// Opens a member at its destination, relative to the output directory
    /// opened by descriptor, by the overwrite policy. Never follows a
    /// symlink, though `Always` replaces one, and never writes through a hard
    /// link or anything but a regular file. `existing` is what
    /// [`Self::checked_destination`] found there. Returns where it was opened.
    fn open_in_place(
        &mut self,
        relative: &Path,
        destination: PathBuf,
        meta: &crate::ExtractedEntryMeta,
        existing: Option<&TreeEntry>,
    ) -> crate::Result<(PathBuf, Pending, Box<dyn Write + Send>)> {
        let mut publisher = self.publisher.state();
        let tree = publisher.opened_tree().expect("opened by in_place_tree");
        if meta.is_directory {
            let identity = tree.create_dirs(relative)?;
            return Ok((
                destination,
                Pending::InPlaceDirectory(identity),
                Box::new(std::io::sink()),
            ));
        }
        let (dir, dir_identity) = tree.parent_dir(relative)?;
        // Nothing was in a directory this run made before it began: a name
        // taken there was taken by this run, or by something racing it.
        let fresh = tree.created(&dir_identity) && !self.look_in_made_directories;
        // Only `Always` opens what is there, so only it needs to know which
        // files this run wrote.
        let tracked = self.overwrite == OverwritePolicy::Always
            && !publisher.may_replace(&destination, false);
        // Later checks take the state again.
        drop(publisher);
        let name = relative.file_name().expect("output path has a name");
        let mode = staged::file_create_mode(meta, self.restore_modes);
        let repeated =
            || crate::Error::InvalidHeader("multiple archive entries map to the same output path");
        let (path, file, created_mode, identity) = match self.overwrite {
            OverwritePolicy::Never => match dir.create_file(name, mode) {
                Ok(file) => (destination, file, Some(mode), None),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // In a directory this run made, another member's
                    // output, as publishing a staged file would say.
                    // Elsewhere, what the checks before opening would have
                    // said, had it been there then.
                    if fresh {
                        return Err(repeated());
                    }
                    return Err(match dir.entry(name)? {
                        TreeEntry::Symlink => {
                            crate::Error::UnsafePath("unsafe archive path crosses symlink")
                        }
                        TreeEntry::Directory(identity)
                            if self.publisher.state().made_here(&identity) =>
                        {
                            repeated()
                        }
                        _ => self.already_exists(&destination),
                    });
                }
                Err(error) => return Err(error.into()),
            },
            OverwritePolicy::Rename => {
                let (path, file) =
                    dir.create_numbered(&destination, mode, self.publisher.state().renames())?;
                (path, file, Some(mode), None)
            }
            OverwritePolicy::Always => {
                let created = match existing {
                    Some(TreeEntry::Symlink) => Some(dir.replace_symlink(name, mode)?),
                    Some(TreeEntry::Missing) => match dir.create_file(name, mode) {
                        Ok(file) => Some(file),
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            if fresh && tracked {
                                return Err(repeated());
                            }
                            None
                        }
                        Err(error) => return Err(error.into()),
                    },
                    _ => None,
                };
                match created {
                    Some(file) => {
                        let identity = tracked
                            .then(|| crate::output_tree::file_identity(&file))
                            .transpose()?;
                        (destination, file, Some(mode), identity)
                    }
                    None => {
                        let opened = dir.open_in_place(name, mode)?;
                        if tracked && self.publisher.state().made_here(&opened.identity) {
                            return Err(repeated());
                        }
                        if opened.len > 0 {
                            opened.file.set_len(0)?;
                        }
                        (destination, opened.file, None, Some(opened.identity))
                    }
                }
            }
        };
        if let Some(zone) = self.zone_for(meta) {
            crate::motw::stamp_file(&file, zone);
        }
        let (writer, done) = crate::output_tree::HeldFile::new(file);
        let pending = Pending::InPlace(InPlace {
            file: done,
            dir: dir_identity,
            created_mode,
            identity,
        });
        Ok((path, pending, Box::new(writer)))
    }

    /// `Never`'s refusal of what is at `destination`, with the caller's hint.
    fn already_exists(&self, destination: &Path) -> crate::Error {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists{}",
                destination.display(),
                self.exists_hint
            ),
        )
        .into()
    }

    /// Staged outputs are always new files; in-place ones follow the caller's policy.
    fn staged_policy(&self) -> OverwritePolicy {
        if self.in_place {
            self.overwrite
        } else {
            OverwritePolicy::Never
        }
    }

    /// Move every settled staged output to its destination. Publishing as
    /// they settle keeps verified members when a later one fails and holds
    /// few members in staging.
    fn publish_verified(&mut self) -> crate::Result<()> {
        for output in self.unpublished.drain(..self.settled) {
            self.publisher.queue(output);
        }
        self.settled = 0;
        self.publisher.publish_failure()
    }

    /// As [`Self::publish_verified`], once everything queued is in place:
    /// a run that ends early still publishes what verified, and says why it could not.
    pub(crate) fn publish_verified_and_wait(&mut self) -> crate::Result<()> {
        let queued = self.publish_verified();
        self.publisher.wait_to_failure();
        queued?;
        self.publisher.publish_failure()
    }

    /// A run that ended well still fails on a member published since its last
    /// open, as it would have at that open had it published there.
    pub fn queued_failure(&mut self) -> crate::Result<()> {
        self.publisher.wait_to_failure();
        self.publisher.publish_failure()
    }

    /// Keeps an output written in place that fails or is cut off, holding what
    /// was delivered of it; otherwise it is removed, as a staged one is.
    pub fn keep_unverified_in_place(&mut self) {
        self.keep_unverified = true;
    }

    /// Ends a failed run: publishes what verified and restores its times and
    /// modes. Returns what the run leaves on disk, and the first failure in
    /// ending it.
    pub fn abandon(mut self) -> (Ended, crate::Result<()>) {
        let published = self.publish_verified_and_wait();
        if self.in_place {
            let unsettled: Vec<_> = self
                .unpublished
                .drain(..)
                .map(|left| left.output.path)
                .collect();
            for path in unsettled {
                self.drop_in_place(path);
            }
        }
        let ended = self
            .publisher
            .abandon()
            .left_in_place(self.dropped_in_place)
            .without(&self.removed_in_place);
        restore_output_metadata(&ended.published);
        (ended, published)
    }

    /// Publish the final member once the whole extraction call has succeeded.
    /// The caller restores the outputs' times and modes, unless this fails.
    pub fn publish(self) -> crate::Result<Vec<ExtractedOutput>> {
        let (ended, published) = self.publish_reporting();
        if published.is_err() {
            restore_output_metadata(&ended.published);
        }
        published.map(|()| ended.published)
    }

    /// As [`Self::publish`], keeping what it left on disk if publishing fails.
    pub(crate) fn publish_reporting(mut self) -> (Ended, crate::Result<()>) {
        let queued = self.publish_verified();
        let (ended, finished) = self.publisher.finish();
        (
            ended
                .left_in_place(self.dropped_in_place)
                .without(&self.removed_in_place),
            queued.and(finished),
        )
    }
}

/// Whether the file system lets a file go by `path`.
fn try_name(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if path
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().contains(&tests::REFUSED_CHARACTER))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    fs::File::create_new(path)?;
    fs::remove_file(path)
}

/// What is at `relative`, refusing a symlink on the way. Without a tree it
/// goes by path, and finds only a symlink.
fn look_at_destination(
    out_dir: &Path,
    relative: &Path,
    tree: Option<&mut OutputTree>,
    everywhere: bool,
) -> crate::Result<(PathBuf, Option<TreeEntry>)> {
    let Some(tree) = tree else {
        let (path, symlink) = crate::filename::checked_output_entry(out_dir, relative)?;
        return Ok((path, symlink.then_some(TreeEntry::Symlink)));
    };
    let entry = if everywhere {
        tree.lstat(relative)?
    } else {
        tree.lstat_unless_created(relative)?
    };
    Ok((out_dir.join(relative), Some(entry)))
}

/// The output directory walked apart from the publisher's, so a look never
/// waits for a publish under way. The directories it holds stay held: a
/// publish removes one only for a file, which a look still finds missing,
/// or for a link the run made, which [`ExtractEngine::replace_made_links`]
/// forgets before a member crosses it.
#[derive(Default)]
struct LookTree {
    tree: Option<OutputTree>,
    /// Publishes finished at the last look: any since may have made what it found missing.
    finished: usize,
}

impl LookTree {
    fn tree(
        &mut self,
        out_dir: &Path,
        staging: Option<FileIdentity>,
        finished: usize,
    ) -> crate::Result<Option<&mut OutputTree>> {
        if self.tree.is_none() {
            self.tree = OutputTree::open(out_dir)?;
            if let Some(staging) = staging {
                self.forbid(staging);
            }
        }
        let Some(tree) = &mut self.tree else {
            return Ok(None);
        };
        if finished != self.finished {
            tree.forget_missing();
            self.finished = finished;
        }
        Ok(Some(tree))
    }

    fn forbid(&mut self, directory: FileIdentity) {
        if let Some(tree) = &mut self.tree {
            tree.forbid(directory);
        }
    }

    fn forget(&mut self) {
        if let Some(tree) = &mut self.tree {
            tree.forget();
        }
    }
}

#[cfg(test)]
mod tests;
