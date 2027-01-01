use super::volumes::{
    read_segments, walk_selected_volumes, walk_volumes, Segment, VolumeSet, Volumes,
};
use super::{restore_output_metadata, ExtractEngine, Warning};
use crate::extract_dir::{ExtractError, ExtractedDir, OnLeftOut, SkippedLink};
use crate::member::Place;
use crate::member_batches::Settles;
use crate::output_links::{MakeLink, OpenOutput, Select, Settled};
use crate::output_staging::OverwritePolicy;
use crate::ExtractedLink;
use std::borrow::Borrow;
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// How [`DirExtraction`] writes.
#[derive(Debug, Clone, Copy)]
pub struct DirMode {
    pub overwrite: OverwritePolicy,
    /// Writes each destination itself instead of staging it.
    pub in_place: bool,
    pub restore_times: bool,
    pub restore_modes: bool,
    pub symlinks: crate::SymlinkPolicy,
    /// Writes every file straight into the directory under its base name.
    pub flatten: bool,
    /// Follows "`<path>` already exists" when `overwrite` is `Never` refuses a file.
    pub exists_hint: &'static str,
    /// Refuses to replace a member's file under a name that only the file system takes for its,
    /// and leaves a directory stored with no time the one it had.
    pub careful: bool,
}

/// The engine behind [`crate::ParsedFile::extract_to_dir`] and the Python binding's `extractall`.
/// Stages each file and publishes it once verified, so a hard link or FIFO at the destination
/// is never written through, unless writing in place.
pub struct DirExtraction<'a> {
    engine: ExtractEngine<'a>,
    skipped_links: Arc<Mutex<Vec<SkippedLink>>>,
    /// Under `Always`: a member that replaced an earlier one is listed once.
    listed_once: bool,
    drops_broken: bool,
    /// Asked for the member a hard link or file copy names, which this run may not extract itself.
    #[cfg(any(unix, windows))]
    link_target: Option<Box<LinkTarget>>,
}

/// Given the name a link stores for its target, returns the members put in place outside this
/// run, by stored path, once the target is one of them if it is to be.
#[cfg(any(unix, windows))]
pub(crate) type LinkTarget =
    dyn FnMut(&[u8]) -> crate::Result<Vec<(std::path::PathBuf, std::path::PathBuf)>> + Send;

impl<'a> DirExtraction<'a> {
    pub fn new(
        out_dir: &'a Path,
        family: crate::ArchiveFamily,
        encoding: Option<crate::filename::LegacyNameEncoding>,
        mode: DirMode,
    ) -> Self {
        let mut engine =
            ExtractEngine::new(out_dir, mode.overwrite, mode.in_place, mode.flatten, family);
        engine.legacy_name_encoding(encoding);
        engine.exists_hint(mode.exists_hint);
        if !mode.careful {
            engine.leave_directory_time();
        }
        engine.refuse_decoded_repeats();
        engine.look_in_made_directories();
        if mode.overwrite == OverwritePolicy::Always && !mode.careful {
            engine.allow_overwrite_aliases();
        }
        if !mode.restore_times {
            engine.ignore_times();
        }
        if !mode.restore_modes {
            engine.ignore_modes();
        }
        engine.symlinks(mode.symlinks);
        let mut extraction = Self {
            engine,
            skipped_links: Arc::default(),
            listed_once: mode.overwrite == OverwritePolicy::Always,
            drops_broken: false,
            #[cfg(any(unix, windows))]
            link_target: None,
        };
        extraction.note_left_out(None);
        extraction
    }

    /// See [`ExtractEngine::keep_unverified_in_place`].
    pub(crate) fn keep_cut_off(&mut self) {
        self.engine.keep_unverified_in_place();
    }

    fn note_left_out(&mut self, report: Option<OnLeftOut<'a>>) {
        let skipped = Arc::clone(&self.skipped_links);
        self.engine.warn_to(Box::new(move |warning| {
            let told = match warning {
                Warning::Unnamed => (&[][..], None),
                Warning::SkippedLink {
                    name,
                    stored,
                    target,
                } => {
                    let link = SkippedLink {
                        name: stored.to_vec(),
                        target: target.to_vec(),
                    };
                    let mut skipped = skipped.lock().expect("skipped links lock poisoned");
                    skipped.push(link);
                    (name, Some(target))
                }
            };
            if let Some(OnLeftOut(report)) = report {
                report(told.0, told.1);
            }
        }));
    }

    pub(crate) fn on_left_out(&mut self, report: OnLeftOut<'a>) {
        self.note_left_out(Some(report));
    }

    /// See [`ExtractEngine::mark_of_the_web`].
    pub fn mark_of_the_web(&mut self, archive: &crate::ParsedFile, policy: crate::MarkOfTheWeb) {
        if let Some(path) = archive.file_source_path() {
            self.engine.mark_of_the_web(path, policy);
        }
    }

    /// See [`ExtractEngine::fail_refused_names_alone`]. For a run with a member error handler.
    pub fn fail_refused_names_alone(&mut self) {
        self.engine.fail_refused_names_alone();
    }

    /// Keeps nothing of a member that failed, even of a salvaged one.
    pub(crate) fn drop_broken(&mut self) {
        self.drops_broken = true;
    }

    pub(crate) fn next_has_output(&self) -> bool {
        self.engine.next_has_output()
    }

    /// The engine, to say how this run fits in with what is outside it.
    #[cfg(any(unix, windows))]
    pub(crate) fn engine(&mut self) -> &mut ExtractEngine<'a> {
        &mut self.engine
    }

    #[cfg(any(unix, windows))]
    pub(crate) fn ask_for_link_targets(&mut self, target: Box<LinkTarget>) {
        self.link_target = Some(target);
    }

    /// See [`ExtractEngine::publish_waiter`].
    pub fn publish_waiter(&self) -> impl Fn() + Send + Sync + 'static {
        self.engine.publish_waiter()
    }

    /// Members verified before a failure stay published, with their times and modes, and are
    /// reported with the error; the rest never reach their destinations.
    pub fn finish(mut self, result: crate::Result<()>) -> Result<ExtractedDir, ExtractError> {
        let mut refused_metadata = Vec::new();
        let (ended, result) = match result.and_then(|()| self.engine.queued_failure()) {
            Err(error) => {
                // The extraction error wins over one ending the run.
                let (ended, _) = self.engine.abandon();
                (ended, Err(error))
            }
            Ok(()) => {
                let (ended, published) = self.engine.publish_reporting();
                refused_metadata = restore_output_metadata(&ended.published);
                (ended, published)
            }
        };
        let outputs = ended.published;
        let mut paths: Vec<_> = outputs.iter().map(|output| output.path.clone()).collect();
        if self.listed_once {
            let mut seen = HashSet::new();
            paths.reverse();
            paths.retain(|path| seen.insert(path.clone()));
            paths.reverse();
        }
        if let Err(error) = result {
            for path in ended.left_in_place {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            return Err(ExtractError {
                error,
                written: paths,
            });
        }
        let skipped_links = std::mem::take(
            &mut *self
                .skipped_links
                .lock()
                .expect("skipped links lock poisoned"),
        );
        Ok(ExtractedDir {
            paths,
            skipped_links,
            refused_metadata,
            outputs,
        })
    }
}

/// Where [`extract_archive`] writes: [`DirExtraction`], or a wrapper around an engine.
pub trait Outputs {
    fn open(&mut self, meta: &crate::ExtractedEntryMeta) -> crate::Result<Box<dyn Write + Send>>;
    fn settle(&mut self, outcome: Settled) -> crate::Result<()>;
    fn link(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        link: ExtractedLink<'_>,
    ) -> crate::Result<()>;
    /// See [`ExtractEngine::can_open_ahead`].
    fn can_open_ahead(&self) -> bool;
    /// See [`ExtractEngine::written_elsewhere`].
    fn written_elsewhere(&mut self, elsewhere: bool);
    /// See [`ExtractEngine::opens_in_parallel`].
    fn opens_in_parallel(&mut self, parallel: bool);
}

impl Outputs for DirExtraction<'_> {
    fn open(&mut self, meta: &crate::ExtractedEntryMeta) -> crate::Result<Box<dyn Write + Send>> {
        self.engine.open_settled(meta)
    }

    fn settle(&mut self, outcome: Settled) -> crate::Result<()> {
        // A failed open was the member's own error; the handler decided whether the run goes on.
        // One broken as well as refused by name has nothing to keep.
        let keeps = match outcome {
            Settled::Verified => true,
            Settled::KeptBroken => !self.drops_broken && !self.engine.next_refused_name(),
            Settled::Failed => false,
        };
        self.engine.settle(keeps).map(drop)
    }

    fn link(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        link: ExtractedLink<'_>,
    ) -> crate::Result<()> {
        #[cfg(any(unix, windows))]
        if let (Some(made), ExtractedLink::HardLink { .. } | ExtractedLink::FileCopy { .. }) =
            (&mut self.link_target, link)
        {
            let made = made(link.target())?;
            self.engine.made_before(&made);
        }
        self.engine.create_link(meta, link)
    }

    fn can_open_ahead(&self) -> bool {
        self.engine.can_open_ahead()
    }

    fn written_elsewhere(&mut self, elsewhere: bool) {
        self.engine.written_elsewhere(elsewhere);
    }

    fn opens_in_parallel(&mut self, parallel: bool) {
        self.engine.opens_in_parallel(parallel);
    }
}

/// The one choice of decode path for directory extraction, so the library, Python and the CLI agree.
pub fn extract_archive(
    archive: &crate::ParsedFile,
    read: crate::ArchiveReadOptions<'_>,
    select: Option<&Select<'_>>,
    outputs: &Mutex<impl Outputs + Send>,
) -> crate::Result<()> {
    let lock = || outputs.lock().expect("outputs lock poisoned");
    let open = |meta: &crate::ExtractedEntryMeta| lock().open(meta);
    let link = |meta: &crate::ExtractedEntryMeta, made: ExtractedLink<'_>| lock().link(meta, made);
    let settled = |_: &crate::ExtractedEntryMeta, outcome| lock().settle(outcome);
    let ahead = lock().can_open_ahead();
    let settling_all = ahead && select.is_none() && !read.salvage;
    let settles = if settling_all {
        archive.settles(&read)
    } else {
        Settles::InOrder
    };
    lock().written_elsewhere(settles != Settles::InOrder);
    lock().opens_in_parallel(settles == Settles::Workers);
    if select.is_none() && !ahead {
        return crate::output_links::settle_in_order(
            read,
            open,
            link,
            settled,
            |read, open, link| archive.extract_with_links(read, open, link),
        );
    }
    crate::output_links::extract_settled(archive, read, select, open, link, settled)
}

/// [`extract_archive`] for a volume set, read in one pass. An opened, non-solid set's members
/// that lie wholly inside a volume decode as that volume's own archive would.
pub fn extract_volumes(
    set: impl Volumes,
    read: crate::ArchiveReadOptions<'_>,
    outputs: &Mutex<impl Outputs + Send>,
) -> crate::Result<()> {
    if let Some(volumes) = set.opened() {
        if let Some(segments) = super::volumes::segments(volumes, &[], &[], &read) {
            return extract_segments(volumes, segments, read, outputs, |read, at, open, link| {
                let run = crate::volume_extract::VolumeSelection {
                    volume: at.volume,
                    first_file: at.file,
                    members: 1,
                };
                walk_run(volumes, &mut std::iter::empty(), run, read, open, link)
            });
        }
    }
    settle_volumes(read, outputs, |read, open, link| {
        walk_volumes(set, read, &mut |_, meta| open(meta), link)
    })
}

/// [`extract_volumes`] for the members in `selected`.
pub fn extract_selected_volumes(
    set: VolumeSet<'_>,
    read: crate::ArchiveReadOptions<'_>,
    selected: &HashSet<usize>,
    outputs: &Mutex<impl Outputs + Send>,
) -> crate::Result<()> {
    settle_volumes(read, outputs, |read, open, link| {
        walk_selected_volumes(set, read, selected, &mut |_, meta| open(meta), link)
    })
}

/// Members outside every run are never read, so their data may be missing. The last
/// run goes on into the volumes `arriving` after `volumes`.
#[cfg(any(unix, windows))]
pub(crate) fn extract_volume_runs(
    volumes: &[crate::ParsedFile],
    arriving: &mut (dyn Iterator<Item = crate::Result<crate::ParsedFile>> + Send),
    runs: &[crate::volume_extract::VolumeSelection],
    read: crate::ArchiveReadOptions<'_>,
    outputs: &Mutex<impl Outputs + Send>,
) -> crate::Result<()> {
    let outputs = &Mutex::new(PublishInline(outputs));
    let Some((&last, runs)) = runs.split_last() else {
        return Ok(());
    };
    for &run in runs {
        extract_run(volumes, &mut std::iter::empty(), run, read, outputs)?;
    }
    extract_run(volumes, arriving, last, read, outputs)
}

#[cfg(any(unix, windows))]
fn extract_run(
    volumes: &[crate::ParsedFile],
    arriving: &mut (dyn Iterator<Item = crate::Result<crate::ParsedFile>> + Send),
    run: crate::volume_extract::VolumeSelection,
    read: crate::ArchiveReadOptions<'_>,
    outputs: &Mutex<impl Outputs + Send>,
) -> crate::Result<()> {
    settle_volumes(read, outputs, |read, open, link| {
        walk_run(volumes, arriving, run, read, open, link)
    })
}

fn walk_run(
    volumes: &[crate::ParsedFile],
    arriving: &mut (dyn Iterator<Item = crate::Result<crate::ParsedFile>> + Send),
    run: crate::volume_extract::VolumeSelection,
    read: crate::ArchiveReadOptions<'_>,
    open: &mut OpenOutput<'_>,
    link: &mut MakeLink<'_>,
) -> crate::Result<()> {
    let (first, later) = volumes[run.volume..]
        .split_first()
        .ok_or(crate::Error::InvalidHeader("volume set is empty"))?;
    first.extract_volume_feed(
        later.iter().cloned().map(Ok).chain(arriving),
        read,
        open,
        crate::extraction_links::Links::Emit(link),
        None,
        crate::volume_extract::VolumeInput::Selected(run),
    )
}

/// `walk_split` reads the one member at a place, which goes on into later volumes.
pub(crate) fn extract_segments<V: Borrow<crate::ParsedFile>>(
    volumes: &[V],
    segments: Vec<Segment>,
    read: crate::ArchiveReadOptions<'_>,
    outputs: &Mutex<impl Outputs + Send>,
    walk_split: impl Fn(
        crate::ArchiveReadOptions<'_>,
        &Place,
        &mut OpenOutput<'_>,
        &mut MakeLink<'_>,
    ) -> crate::Result<()>,
) -> crate::Result<()> {
    let alone = segments.len() == 1;
    let inline = &Mutex::new(PublishInline(outputs));
    read_segments(
        volumes,
        segments,
        read,
        |archive, read| match alone {
            true => extract_archive(archive, read, None, outputs),
            false => extract_archive(archive, read, None, inline),
        },
        |read, at| {
            settle_volumes(read, inline, |read, open, link| {
                walk_split(read, at, open, link)
            })
        },
    )
}

/// Publishes on the calling thread throughout: a publish thread, once started for one segment,
/// would take a later segment's publishes too, and report their failures only after members
/// opened ahead of them had published.
struct PublishInline<'o, O>(&'o Mutex<O>);

impl<O: Outputs> PublishInline<'_, O> {
    fn lock(&self) -> std::sync::MutexGuard<'_, O> {
        self.0.lock().expect("outputs lock poisoned")
    }
}

impl<O: Outputs> Outputs for PublishInline<'_, O> {
    fn open(&mut self, meta: &crate::ExtractedEntryMeta) -> crate::Result<Box<dyn Write + Send>> {
        self.lock().open(meta)
    }

    fn settle(&mut self, outcome: Settled) -> crate::Result<()> {
        self.lock().settle(outcome)
    }

    fn link(
        &mut self,
        meta: &crate::ExtractedEntryMeta,
        link: ExtractedLink<'_>,
    ) -> crate::Result<()> {
        self.lock().link(meta, link)
    }

    fn can_open_ahead(&self) -> bool {
        self.lock().can_open_ahead()
    }

    fn written_elsewhere(&mut self, elsewhere: bool) {
        self.lock().written_elsewhere(elsewhere);
    }

    fn opens_in_parallel(&mut self, _: bool) {
        self.lock().opens_in_parallel(true);
    }
}

pub(crate) fn settle_volumes(
    read: crate::ArchiveReadOptions<'_>,
    outputs: &Mutex<impl Outputs + Send>,
    walk: impl for<'r> FnOnce(
        crate::ArchiveReadOptions<'r>,
        &mut OpenOutput<'_>,
        &mut MakeLink<'_>,
    ) -> crate::Result<()>,
) -> crate::Result<()> {
    let lock = || outputs.lock().expect("outputs lock poisoned");
    lock().written_elsewhere(false);
    lock().opens_in_parallel(false);
    crate::output_links::settle_in_order(
        read,
        |meta| lock().open(meta),
        |meta, link| lock().link(meta, link),
        |_, outcome| lock().settle(outcome),
        walk,
    )
}

#[cfg(test)]
#[path = "dir_tests.rs"]
mod tests;
