use super::staged::{self as output, ExtractedOutput};
use crate::in_flight::InFlight;
use crate::output_staging::check_symlink_at_destination;
use crate::output_staging::{ExtractionStaging, OverwritePolicy};
use crate::output_staging::{FileIdentity, RenameCounters};
use crate::output_tree::OutputTree;
use crate::publish_queue::{PublishQueue, PublishStep};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};

/// A file staged under a name of its own in a directory held open.
pub(crate) struct Staged {
    pub(crate) dir: crate::output_tree::FileDir,
    pub(crate) name: std::ffi::OsString,
    pub(crate) closed: Arc<output::Closed>,
}

/// What a member opened by descriptor leaves to do once it verifies.
pub(crate) enum Pending {
    /// Publish the file it staged.
    Staged(Staged),
    /// Finish the file it wrote in place.
    InPlace(InPlace),
    /// Record the directory it made in place, whose identity this is.
    InPlaceDirectory(FileIdentity),
}

/// A file written in place through the output tree.
pub(crate) struct InPlace {
    /// The file, once the library is done writing it: see [`crate::output_tree::HeldFile`].
    pub(crate) file: Arc<std::sync::OnceLock<fs::File>>,
    /// The directory it is in.
    pub(crate) dir: FileIdentity,
    /// The permission bits it was created with; `None` if it was there already.
    pub(crate) created_mode: Option<u32>,
    /// Its identity, under `Always`: a later member that reaches it by
    /// another name must not write over it.
    pub(crate) identity: Option<FileIdentity>,
}

/// An output opened and not yet in place, with what publishing it needs.
pub(crate) struct Unpublished {
    pub(crate) output: ExtractedOutput,
    /// Where it was written: in the staging storage, or in place.
    pub(crate) staged: PathBuf,
    pub(crate) pending: Option<Pending>,
    /// A link made by path, published by path.
    pub(crate) redirection: bool,
    /// The link is a symlink or junction.
    pub(crate) symlink: bool,
    /// For a hard link, where its target was when the link was made.
    pub(crate) hardlink_target: Option<PathBuf>,
    /// A directory whose existing time is taken just before it is published.
    pub(crate) time_on_publish: bool,
    /// The Mark of the Web a directory takes once it is published. Files take
    /// theirs as they are created.
    pub(crate) directory_zone: Option<std::sync::Arc<crate::motw::Zone>>,
}

pub type PublishReport = dyn FnMut(&ExtractedOutput) + Send;
/// Given an output and where it is, first staged and then in place.
pub(crate) type PlacingReport = dyn FnMut(&ExtractedOutput, &Path) -> crate::Result<()> + Send;
/// Whether what is where an output goes, from before this run, is what is staged for it.
pub(crate) type AlreadyThere = dyn Fn(&ExtractedOutput, &Path) -> bool + Send;

/// An output that couldn't be created.
pub struct Uncreated<'u> {
    pub meta: &'u crate::ExtractedEntryMeta,
    pub kind: OutputKind,
    pub error: &'u crate::Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    File,
    /// A file made from an earlier member's.
    Copy,
    Directory,
    /// A symlink or junction.
    Symlink,
    HardLink,
}

pub type UncreatedReport = dyn Fn(&Uncreated<'_>) + Send + Sync;

/// What publishing changes, and opening reads: see [`Publisher::state`].
pub(crate) struct PublishState {
    out_dir: PathBuf,
    overwrite: OverwritePolicy,
    in_place: bool,
    /// Whether a member may land on an earlier one's output by any name.
    aliases_allowed: bool,
    /// Where members were published, and whether each is a directory: kept
    /// only under `Always` without `aliases_allowed`.
    replaceable: HashMap<PathBuf, bool>,
    /// The paths of `replaceable` in one case, where a file's identity is its
    /// path: resolving one gives its case as stored only if the file system says it.
    #[cfg(not(unix))]
    folded: HashSet<String>,
    /// The output directory, walked by descriptor where the platform allows.
    out_tree: Option<OutputTree>,
    staging: Option<ExtractionStaging>,
    /// Files staged in the storage are published by descriptor.
    by_descriptor: bool,
    renames: RenameCounters,
    outputs: Vec<ExtractedOutput>,
    identities: HashSet<FileIdentity>,
    /// Where symlinks and junctions this run made were published.
    symlinks: HashSet<PathBuf>,
    /// Where staged outputs were published, once a hard link may need to find one.
    published_paths: Option<HashMap<PathBuf, PathBuf>>,
    /// Where each stored path's latest output is now, for links to resolve.
    /// Built from `outputs` when a link or a discard first needs it, and
    /// kept up to date from then on: most archives have neither.
    created_paths: Option<HashMap<PathBuf, PathBuf>>,
    /// Whether files created in place in a directory with given permission
    /// bits have them, as [`crate::output_modes::CreatedModes`] says for staged files.
    in_place_modes: HashMap<(FileIdentity, u32), bool>,
    directory_times: Vec<(PathBuf, std::time::SystemTime)>,
    /// Told about each output as it is put in place, which an error from it ends.
    on_placing: Option<Box<PlacingReport>>,
    /// Asked about an output whose place is taken, which is otherwise refused as it opens.
    already_there: Option<Box<AlreadyThere>>,
    /// Told about each output once it is verified and in place.
    on_published: Option<Box<PublishReport>>,
    /// Told about each output that couldn't be created, which publishing goes past.
    past_uncreated: Option<Arc<UncreatedReport>>,
}

impl PublishState {
    fn new(out_dir: &Path, overwrite: OverwritePolicy, in_place: bool) -> Self {
        Self {
            out_dir: out_dir.to_path_buf(),
            overwrite,
            in_place,
            aliases_allowed: false,
            replaceable: HashMap::new(),
            #[cfg(not(unix))]
            folded: HashSet::new(),
            out_tree: None,
            staging: None,
            by_descriptor: false,
            renames: Default::default(),
            outputs: Vec::new(),
            identities: HashSet::new(),
            symlinks: HashSet::new(),
            published_paths: None,
            created_paths: None,
            in_place_modes: HashMap::new(),
            directory_times: Vec::new(),
            on_placing: None,
            already_there: None,
            on_published: None,
            past_uncreated: None,
        }
    }

    /// Goes past an output that couldn't be created where that is asked for,
    /// leaving nothing of it for a later link to find.
    fn go_past(&mut self, output: &Unpublished, error: crate::Error) -> crate::Result<()> {
        let Some(report) = &self.past_uncreated else {
            return Err(error);
        };
        if error.is_write_failure() {
            return Err(error);
        }
        report(&Uncreated {
            meta: &output.output.meta,
            kind: if output.output.meta.is_directory {
                OutputKind::Directory
            } else if output.symlink {
                OutputKind::Symlink
            } else if output.hardlink_target.is_some() {
                OutputKind::HardLink
            } else if output.redirection {
                OutputKind::Copy
            } else {
                OutputKind::File
            },
            error: &error,
        });
        if let Some(created) = &mut self.created_paths {
            created.retain(|_, path| *path != output.staged);
        }
        if !self.in_place {
            let _ = fs::remove_file(&output.staged);
        }
        Ok(())
    }

    pub(crate) fn set_aliases_allowed(&mut self, allowed: bool) {
        self.aliases_allowed = allowed;
    }

    /// Whether outputs are tracked, to refuse a member that would replace one by another name.
    fn refuses_aliases(&self) -> bool {
        self.overwrite == OverwritePolicy::Always && !self.aliases_allowed
    }

    /// Whether a member may land on what this run put at `destination`:
    /// without aliases allowed, only on one of its own kind stored for that very path.
    pub(crate) fn may_replace(&self, destination: &Path, directory: bool) -> bool {
        self.aliases_allowed || self.replaceable.get(destination) == Some(&directory)
    }

    /// Whether this run published `identity`, found at `destination`, or a
    /// path that differs from it only by case.
    pub(crate) fn published_at(&self, identity: &FileIdentity, destination: &Path) -> bool {
        #[cfg(not(unix))]
        if self.folded.contains(&folded(destination)) {
            return true;
        }
        let _ = destination;
        self.identities.contains(identity)
    }

    /// The output tree, opened on first use: a queued publish adds to it.
    pub(crate) fn tree(&mut self) -> crate::Result<Option<&mut OutputTree>> {
        if self.out_tree.is_none() {
            self.out_tree = OutputTree::open(&self.out_dir)?;
        }
        Ok(self.out_tree.as_mut())
    }

    /// Whether members are written in place through the output tree,
    /// creating the output directory and opening it if need be.
    pub(crate) fn in_place_tree(&mut self) -> crate::Result<bool> {
        if self.out_tree.is_none() && crate::output_tree::AVAILABLE {
            fs::create_dir_all(&self.out_dir)?;
            self.out_tree = OutputTree::open(&self.out_dir)?;
        }
        Ok(self.out_tree.is_some())
    }

    pub(crate) fn opened_tree(&mut self) -> Option<&mut OutputTree> {
        self.out_tree.as_mut()
    }

    /// Something changed the output directory by path: the walks no longer describe it.
    pub(crate) fn forget_walks(&mut self) {
        if let Some(tree) = &mut self.out_tree {
            tree.forget();
        }
    }

    /// The staging storage. Publishing never changes it.
    pub(crate) fn staging(&self) -> Option<&ExtractionStaging> {
        self.staging.as_ref()
    }

    /// `by_descriptor` when files stage in a staging tree.
    pub(crate) fn start_staging(&mut self, staging: ExtractionStaging, by_descriptor: bool) {
        self.staging = Some(staging);
        self.by_descriptor = by_descriptor;
    }

    /// Opening numbers names only in place, where nothing queues.
    pub(crate) fn renames(&mut self) -> &mut RenameCounters {
        &mut self.renames
    }

    /// Whether this run published `identity`. A queued publish can add it.
    pub(crate) fn published(&self, identity: &FileIdentity) -> bool {
        self.identities.contains(identity)
    }

    /// Whether this run published a symlink at `path`.
    pub(crate) fn published_symlink(&self, path: &Path) -> bool {
        self.symlinks.contains(path)
    }

    /// Whether this run published `identity`, or made it as a directory.
    pub(crate) fn made_here(&self, identity: &FileIdentity) -> bool {
        self.identities.contains(identity)
            || self
                .out_tree
                .as_ref()
                .is_some_and(|tree| tree.created(identity))
    }

    /// A queued publish can create or change `destination`.
    pub(crate) fn record_directory_time(
        &mut self,
        destination: &Path,
        meta: &crate::ExtractedEntryMeta,
    ) -> crate::Result<()> {
        if let Some(time) = directory_time(destination, meta)? {
            self.directory_times.push(time);
        }
        Ok(())
    }

    /// A hard link was made: from now on, remember where staged outputs land.
    pub(crate) fn track_hard_links(&mut self) {
        self.published_paths.get_or_insert_with(HashMap::new);
    }

    /// Builds [`Self::created_paths`] if nothing has needed it yet, from what is
    /// published and `opened`: the caller has waited for what is queued.
    pub(crate) fn link_paths(
        &mut self,
        opened: &VecDeque<Unpublished>,
    ) -> (&mut HashMap<PathBuf, PathBuf>, &mut RenameCounters) {
        let created = self.created_paths.get_or_insert_with(|| {
            let mut created = HashMap::new();
            for output in &self.outputs {
                created.insert(output.stored.clone(), output.path.clone());
            }
            for unpublished in opened {
                created.insert(
                    unpublished.output.stored.clone(),
                    unpublished.staged.clone(),
                );
            }
            created
        });
        (created, &mut self.renames)
    }

    /// The metadata of the output this run published last at `path`.
    pub(crate) fn published_meta(&self, path: &Path) -> Option<&crate::ExtractedEntryMeta> {
        let mut outputs = self.outputs.iter().rev();
        outputs
            .find(|output| output.path == path)
            .map(|output| &output.meta)
    }

    /// A newly opened output for `stored` is at `staged`.
    pub(crate) fn note_created(&mut self, stored: &Path, staged: &Path) {
        if let Some(created) = &mut self.created_paths {
            created.insert(stored.to_path_buf(), staged.to_path_buf());
        }
    }

    /// The output at `staged`, one of `opened`, is dropped.
    pub(crate) fn forget_created(&mut self, opened: &VecDeque<Unpublished>, staged: &Path) {
        let (created, _) = self.link_paths(opened);
        created.retain(|_, path| path != staged);
    }

    pub(crate) fn may_be_there(&self) -> bool {
        self.already_there.is_some()
    }

    /// Whether `next` is in place from before this run, which leaves it as it is. Anything else there is refused.
    fn is_there(&mut self, next: &mut Unpublished) -> crate::Result<bool> {
        let path = &next.output.path;
        let Some(already_there) = &self.already_there else {
            return Ok(false);
        };
        let Ok(identity) = FileIdentity::of_entry(path) else {
            return Ok(false);
        };
        // Publishing says what becomes of one of this run's own.
        if next.output.meta.is_directory || self.made_here(&identity) {
            return Ok(false);
        }
        if !already_there(&next.output, &next.staged) {
            let error = format!("{} already exists", path.display());
            return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, error).into());
        }
        fs::remove_file(&next.staged)?;
        self.identities.insert(identity);
        next.output.restore_metadata = false;
        self.note_placed(next);
        Ok(true)
    }

    fn place(&mut self, next: &mut Unpublished) -> crate::Result<()> {
        if self.is_there(next)? {
            return Ok(());
        }
        if let Some(report) = &mut self.on_placing {
            report(&next.output, &next.staged)?;
        }
        self.publish_one(next)?;
        if let Some(report) = &mut self.on_placing {
            report(&next.output, &next.output.path)?;
        }
        Ok(())
    }

    // Publish new inodes rather than truncating any existing hard-link target.
    fn publish_one(&mut self, next: &mut Unpublished) -> crate::Result<()> {
        if next.time_on_publish {
            self.record_directory_time(&next.output.path, &next.output.meta)?;
            next.time_on_publish = false;
        }
        if self.in_place {
            // Checked and written at its destination when it was opened.
            match next.pending.take() {
                Some(Pending::InPlace(pending)) => self.finish_in_place(pending, &mut next.output),
                Some(Pending::InPlaceDirectory(identity)) => {
                    self.identities.insert(identity);
                }
                _ => self.record_identity(&next.staged),
            }
            return Ok(());
        }
        if !self.publish_by_descriptor(next)? {
            self.publish_by_path(next)?;
        }
        self.note_placed(next);
        Ok(())
    }

    fn note_placed(&mut self, next: &mut Unpublished) {
        let output = &next.output;
        // Later redirections resolve this entry at its published location.
        if let Some(created) = &mut self.created_paths {
            if created.get(&output.stored) == Some(&next.staged) {
                created.insert(output.stored.clone(), output.path.clone());
            }
        }
        // A hard link staged before this was published finds it here.
        if let Some(published) = &mut self.published_paths {
            published.insert(std::mem::take(&mut next.staged), output.path.clone());
        }
    }

    /// Finishes a file written in place once it has verified: records its
    /// identity and sets its time and mode through its descriptor. If it
    /// can't, they wait for the end and are set by path.
    fn finish_in_place(&mut self, pending: InPlace, output: &mut ExtractedOutput) {
        let InPlace {
            file,
            dir,
            created_mode,
            identity,
        } = pending;
        if let Some(identity) = identity {
            self.identities.insert(identity);
        }
        // A writer the library still holds keeps the file to itself.
        let (Some(file), Some((modified, mode))) =
            (file.get(), output::early_file_metadata(output))
        else {
            return;
        };
        let modes = &mut self.in_place_modes;
        let set = (|| {
            if let Some(modified) = modified {
                crate::output_times::set_file_time(file, modified)?;
            }
            if let Some(mode) = mode {
                // Created with its mode, it keeps it unless the umask or the
                // directory's default ACL cleared some.
                let kept = created_mode == Some(mode)
                    && *modes
                        .entry((dir, mode))
                        .or_insert_with(|| crate::output_modes::has_mode(file, mode));
                if !kept {
                    crate::output_modes::set_file_mode(file, mode)?;
                }
            }
            std::io::Result::Ok(())
        })();
        output.restore_metadata &= set.is_err();
    }

    /// Publishes a staged file or directory relative to the open output
    /// directories. `false` leaves it to [`Self::publish_by_path`]: there are
    /// no open directories, it is a redirection, or the filesystem cannot
    /// rename it into place.
    fn publish_by_descriptor(&mut self, next: &mut Unpublished) -> crate::Result<bool> {
        let refuses_aliases = self.refuses_aliases();
        let may_replace = self.may_replace(&next.output.path, next.output.meta.is_directory);
        let (Some(out_tree), true) = (&mut self.out_tree, self.by_descriptor) else {
            return Ok(false);
        };
        if next.redirection {
            return Ok(false);
        }
        let output = &mut next.output;
        let destination = &output.path;
        let relative = destination
            .strip_prefix(&self.out_dir)
            .map_err(|_| crate::Error::InvalidHeader("unsafe archive path"))?;
        let directory = output.meta.is_directory;
        let repeated = || {
            Err(crate::Error::InvalidHeader(
                "multiple archive entries map to the same output path",
            ))
        };
        if directory {
            // Creating a directory already there changes nothing.
            let identity = match out_tree.create_dirs(relative) {
                Ok(identity) => identity,
                Err(error) => {
                    let ours = |identity| self.identities.contains(&identity);
                    if !may_replace
                        && out_tree
                            .identity_of(relative)
                            .is_ok_and(|identity| identity.is_some_and(ours))
                    {
                        return repeated();
                    }
                    return Err(error);
                }
            };
            if !self.identities.insert(identity) && !may_replace {
                return repeated();
            }
            return Ok(true);
        }
        // Only `Always` refuses here a file this run wrote.
        if refuses_aliases && !may_replace {
            if let Some(identity) = out_tree.identity_of(relative)? {
                if self.identities.contains(&identity) || out_tree.created(&identity) {
                    return repeated();
                }
            }
        }
        let Some(Pending::Staged(staged)) = &next.pending else {
            return Ok(false);
        };
        if !staged.closed.created.load(Ordering::Acquire) {
            return Err(crate::output_tree::never_created().into());
        }
        // Refused here, they are left for the end, which says so.
        let early_set = output::early_file_metadata(output).is_some_and(|(modified, mode)| {
            staged.closed.early_set.load(Ordering::Acquire)
                || staged
                    .dir
                    .set_metadata(&staged.name, modified, mode)
                    .is_ok()
        });
        let published = staged
            .dir
            .publish(
                &staged.name,
                out_tree,
                relative,
                destination,
                self.overwrite,
                &mut self.renames,
            )
            .map_err(|error| match error {
                // Opening it refused anything already there, so another
                // member was published there since.
                crate::Error::Io(error)
                    if error.kind == std::io::ErrorKind::AlreadyExists
                        && self.overwrite == OverwritePolicy::Never =>
                {
                    crate::Error::InvalidHeader(
                        "multiple archive entries map to the same output path",
                    )
                }
                error => error,
            })?;
        let Some(published) = published else {
            return Ok(false);
        };
        // `Never` asks of a file in a later member's way whether it was ours.
        if refuses_aliases || self.overwrite == OverwritePolicy::Never {
            if let Some(identity) = out_tree.identity_of(relative)? {
                self.identities.insert(identity);
            }
        }
        output.path = published;
        // Set on the staged file, which keeps them through the rename.
        output.restore_metadata &= !early_set;
        Ok(true)
    }

    fn publish_by_path(&mut self, next: &mut Unpublished) -> crate::Result<()> {
        // Whatever this changes, the open directories no longer describe.
        self.forget_walks();
        let staged = &next.staged;
        let output = &next.output;
        let name = &output.meta.name;
        let relative = output
            .path
            .strip_prefix(&self.out_dir)
            .map_err(|_| crate::Error::InvalidHeader("unsafe archive path"))?;
        let directory = output.meta.is_directory;
        let checked = || -> crate::Result<(PathBuf, bool)> {
            let (path, symlink) = crate::filename::checked_output_entry(&self.out_dir, relative)?;
            if symlink {
                check_symlink_at_destination(directory, self.overwrite)?;
            }
            Ok((path, symlink))
        };
        let (destination, symlink) = checked().map_err(|error| error.unpublished(name))?;
        let existing = match &self.staging {
            // Resolving a symlink would say where it leads.
            Some(staging) if symlink => {
                staging.reject_alias(destination.parent().expect("validated path has parent"))?;
                FileIdentity::of_entry(&destination).ok()
            }
            // The alias check resolves the destination already when it exists.
            Some(staging) => staging
                .reject_alias(&destination)?
                .and_then(|resolved| FileIdentity::resolved(resolved).ok()),
            None => FileIdentity::of_entry(&destination).ok(),
        };
        if let Some(identity) = existing {
            // By path, the directories made for an earlier member's path aren't
            // recorded: one is ours if an output is below it.
            let made_for_an_output = || {
                !output.meta.is_directory
                    && fs::symlink_metadata(&destination).is_ok_and(|found| found.is_dir())
                    && self
                        .outputs
                        .iter()
                        .any(|made| made.path != destination && made.path.starts_with(&destination))
            };
            if !self.may_replace(&destination, output.meta.is_directory)
                && (self.published_at(&identity, &destination) || made_for_an_output())
            {
                return Err(crate::Error::InvalidHeader(
                    "multiple archive entries map to the same output path",
                ));
            }
        }
        if fs::symlink_metadata(staged)?.is_dir() {
            fs::create_dir_all(&destination)?;
        } else {
            fs::create_dir_all(destination.parent().expect("validated path has parent"))?;
            checked().map_err(|error| error.unpublished(name))?;
            if self.overwrite == OverwritePolicy::Always && next.redirection {
                match fs::symlink_metadata(&destination) {
                    Ok(metadata) if metadata.is_dir() => fs::remove_dir(&destination)?,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            // A hard link's target was published before the link was staged.
            let hardlink_target = next.hardlink_target.as_deref().map(|target| {
                self.published_paths
                    .as_ref()
                    .and_then(|published| published.get(target))
                    .map_or(target, PathBuf::as_path)
            });
            let published = crate::output_staging::publish_verified_output(
                staged,
                &destination,
                self.overwrite,
                hardlink_target,
                &mut self.renames,
            )?;
            next.output.path = published;
        }
        let destination = next.output.path.clone();
        self.record_identity(&destination);
        Ok(())
    }

    fn record_identity(&mut self, destination: &Path) {
        if let Ok(identity) = FileIdentity::of_entry(destination) {
            self.identities.insert(identity);
        }
    }
}

#[cfg(not(unix))]
fn folded(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

impl PublishStep for PublishState {
    type Job = Unpublished;

    fn publish(&mut self, mut next: Unpublished) -> crate::Result<()> {
        if let Err(error) = self.place(&mut next) {
            let error = match error {
                crate::Error::UnsafePath(_) | crate::Error::Io(_) => {
                    error.unpublished(&next.output.meta.name)
                }
                other => other,
            };
            return self.go_past(&next, error);
        }
        if next.symlink {
            self.symlinks.insert(next.output.path.clone());
        } else if !self.symlinks.is_empty() {
            self.symlinks.remove(&next.output.path);
        }
        if let Some(zone) = &next.directory_zone {
            crate::motw::stamp(&next.output.path, zone);
        }
        if let Some(report) = &mut self.on_published {
            report(&next.output);
        }
        if self.refuses_aliases() {
            let output = &next.output;
            #[cfg(not(unix))]
            self.folded.insert(folded(&output.path));
            self.replaceable
                .insert(output.path.clone(), output.meta.is_directory);
        }
        self.outputs.push(next.output);
        Ok(())
    }
}

/// Moves verified outputs into place in archive order, on a thread of its own
/// where it may. What publishing changes is read through [`Self::state`], so
/// opening sees it as the publish under way leaves it.
pub(crate) struct Publisher {
    queue: PublishQueue<PublishState>,
    out_dir: PathBuf,
    /// Outputs queued so far.
    queued: usize,
    /// Where outputs queued and not known to be published go, oldest first,
    /// kept here so queueing never waits for the publish under way.
    in_flight: VecDeque<Option<(PathBuf, bool)>>,
    in_flight_paths: InFlight,
    /// Outputs queued before `in_flight`.
    retired: usize,
    /// A link or a discard has needed [`PublishState::link_paths`], so opening notes what it creates.
    notes_created: bool,
    /// A failure was handed on, and the run has not ended: its handler let it go on.
    failure_given: bool,
    /// Where each output queued in place is: one a failure holds back stays there unpublished.
    queued_in_place: Option<Vec<PathBuf>>,
}

/// What a run left on disk.
pub struct Ended {
    pub published: Vec<ExtractedOutput>,
    /// Outputs written in place that never published.
    pub left_in_place: Vec<PathBuf>,
}

impl Ended {
    fn new(published: Vec<ExtractedOutput>, queued_in_place: Option<Vec<PathBuf>>) -> Self {
        let mut ended = Self {
            published,
            left_in_place: Vec::new(),
        };
        if let Some(queued) = queued_in_place {
            let published: HashSet<&Path> =
                ended.published.iter().map(|o| o.path.as_path()).collect();
            let left: Vec<PathBuf> = queued
                .into_iter()
                .filter(|path| !published.contains(path.as_path()))
                .collect();
            ended.left_in_place = left;
        }
        ended
    }

    /// Adds outputs left in place elsewhere, and keeps those still on disk.
    pub(crate) fn left_in_place(mut self, more: Vec<PathBuf>) -> Self {
        self.left_in_place.extend(more);
        self.left_in_place
            .retain(|path| std::fs::symlink_metadata(path).is_ok());
        self
    }

    /// Leaves out what was published at one of the paths `removed` and isn't there now.
    pub(crate) fn without(mut self, removed: &HashSet<PathBuf>) -> Self {
        self.published.retain(|output| {
            !removed.contains(&output.path) || std::fs::symlink_metadata(&output.path).is_ok()
        });
        self
    }
}

impl Publisher {
    pub(crate) fn new(out_dir: &Path, overwrite: OverwritePolicy, in_place: bool) -> Self {
        Self {
            queue: PublishQueue::new(PublishState::new(out_dir, overwrite, in_place)),
            out_dir: out_dir.to_path_buf(),
            queued: 0,
            in_flight: VecDeque::new(),
            in_flight_paths: InFlight::default(),
            retired: 0,
            notes_created: false,
            failure_given: false,
            queued_in_place: in_place.then(Vec::new),
        }
    }

    pub(crate) fn report_to(&mut self, report: Box<PublishReport>) {
        self.state().on_published = Some(report);
    }

    #[cfg(any(unix, windows))]
    pub(crate) fn report_placing_to(&mut self, report: Box<PlacingReport>) {
        self.state().on_placing = Some(report);
    }

    #[cfg(any(unix, windows))]
    pub(crate) fn keep_what_is(&mut self, already_there: Box<AlreadyThere>) {
        self.state().already_there = Some(already_there);
    }

    pub(crate) fn go_past_uncreated(&mut self, report: Arc<UncreatedReport>) {
        self.state().past_uncreated = Some(report);
    }

    /// Whether the last failure was of an output queued earlier.
    pub(crate) fn failed(&self) -> bool {
        self.failure_given
    }

    pub(crate) fn len(&self) -> usize {
        self.queued
    }

    /// Publishes run so far, without waiting for any.
    pub(crate) fn finished(&self) -> usize {
        self.queue.finished()
    }

    /// Whether outputs publish on a thread of their own: only where nothing
    /// opening does depends on the publishes before it.
    pub(crate) fn publish_on_thread(&mut self, allowed: bool) {
        self.queue.publish_on_thread(allowed);
    }

    #[cfg(all(test, feature = "parallel"))]
    pub(crate) fn on_thread(&self) -> bool {
        self.queue.on_thread()
    }

    /// Locks the state; a publish under way holds it, so keep this brief.
    pub(crate) fn state(&self) -> MutexGuard<'_, PublishState> {
        self.queue.state()
    }

    /// The state, for [`PublishState::link_paths`] and [`PublishState::forget_created`].
    pub(crate) fn link_state(&mut self) -> MutexGuard<'_, PublishState> {
        self.notes_created = true;
        self.queue.state()
    }

    /// A newly opened output for `stored` is at `staged`.
    pub(crate) fn note_created(&mut self, stored: &Path, staged: &Path) {
        if self.notes_created {
            self.state().note_created(stored, staged);
        }
    }

    pub(crate) fn waiter(&self) -> impl Fn() + Send + Sync + 'static {
        self.queue.waiter()
    }

    /// Waits for every output queued so far; only a member the run went on to calls it.
    pub(crate) fn wait(&mut self) {
        self.go_on();
        self.queue.wait();
    }

    /// Waits as far as publishing goes, without going past a failure.
    pub(crate) fn wait_to_failure(&self) {
        self.queue.wait();
    }

    /// The run went on past the failure handed on: outputs held behind it publish.
    fn go_on(&mut self) {
        if std::mem::take(&mut self.failure_given) {
            self.queue.resume();
        }
    }

    pub(crate) fn queue(&mut self, verified: Unpublished) {
        self.go_on();
        let output = &verified.output;
        let path = match output.path.strip_prefix(&self.out_dir) {
            Ok(relative) => {
                self.in_flight_paths.add(relative, output.meta.is_directory);
                Some((relative.to_path_buf(), output.meta.is_directory))
            }
            _ => None,
        };
        self.in_flight.push_back(path);
        if let Some(queued) = &mut self.queued_in_place {
            queued.push(output.path.clone());
        }
        self.queued += 1;
        self.queue.submit(verified);
    }

    /// Whether an output still queued can change what opening finds at `relative`.
    pub(crate) fn queued_changes(&mut self, relative: &Path, directory: bool) -> bool {
        let finished = self.queue.finished();
        while self.retired < finished {
            if let Some((path, directory)) = self.in_flight.pop_front().flatten() {
                self.in_flight_paths.remove(&path, directory);
            }
            self.retired += 1;
        }
        self.in_flight_paths.changes(relative, directory)
    }

    /// The first failure of an output queued earlier, naming its member.
    pub(crate) fn publish_failure(&mut self) -> crate::Result<()> {
        match self.queue.take_failure() {
            Some(failure) => {
                self.failure_given = true;
                Err(failure)
            }
            None => Ok(()),
        }
    }

    /// What was published, and the first failure if any.
    pub(crate) fn finish(mut self) -> (Ended, crate::Result<()>) {
        self.go_on();
        let (mut state, failures) = self.queue.finish();
        let outputs = Ended::new(std::mem::take(&mut state.outputs), self.queued_in_place);
        if let Some(failure) = failures.into_iter().next() {
            return (outputs, Err(failure));
        }
        for (path, modified) in &state.directory_times {
            let _ = crate::output_times::set_modified_time(path, *modified);
        }
        (outputs, Ok(()))
    }

    /// What was published before a failure; what is held behind it stays unpublished.
    pub(crate) fn abandon(self) -> Ended {
        let (mut state, _) = self.queue.finish();
        for (path, modified) in &state.directory_times {
            let _ = crate::output_times::set_modified_time(path, *modified);
        }
        Ended::new(std::mem::take(&mut state.outputs), self.queued_in_place)
    }
}

/// The time to restore on a directory member with none of its own: the one
/// already at `destination`, before extraction changes it.
fn directory_time(
    destination: &Path,
    meta: &crate::ExtractedEntryMeta,
) -> crate::Result<Option<(PathBuf, std::time::SystemTime)>> {
    if !meta.is_directory || meta.modified.is_some() {
        return Ok(None);
    }
    match fs::metadata(destination) {
        Ok(metadata) if metadata.is_dir() => {
            Ok(Some((destination.to_path_buf(), metadata.modified()?)))
        }
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn published(path: &Path) -> ExtractedOutput {
        ExtractedOutput {
            name: Vec::new(),
            stored: PathBuf::new(),
            path: path.to_path_buf(),
            meta: crate::ExtractedEntryMeta::new(Vec::new(), None, 0o100600, false),
            restore_metadata: false,
            restore_mode: false,
            restore_time: false,
        }
    }

    #[test]
    fn outputs_held_in_place_behind_a_failure_are_left_if_still_there() {
        let root = crate::scratch::case("publisher-left-in-place");
        for name in ["kept", "failed", "held", "dropped"] {
            fs::write(root.join(name), name).unwrap();
        }
        let queued = ["kept", "failed", "held", "gone"].map(|name| root.join(name));

        let ended = Ended::new(vec![published(&queued[0])], Some(queued.to_vec()))
            .left_in_place(vec![root.join("dropped"), root.join("missing")]);

        assert_eq!(ended.published.len(), 1);
        assert_eq!(
            ended.left_in_place,
            ["failed", "held", "dropped"].map(|name| root.join(name))
        );
    }
}
