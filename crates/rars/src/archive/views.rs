use super::set::Rest;
use super::{Archive, Input, VolumeStart};
use crate::extraction_links::Links;
use crate::output_links::{settle_in_order, Settled};
use crate::read_session::close_file;
use crate::{ExtractedEntryMeta, ExtractedLink, Result};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// Shared with the bindings and the CLI; not part of the supported archive API.
impl Archive<'_> {
    /// The volume the set starts from, for what mustn't wait for the others. Members are shared,
    /// but for one cut off by its start, which `start` lists or leaves out.
    #[doc(hidden)]
    pub fn alone(&self, start: VolumeStart) -> Self {
        self.followed_by(Rest::Nowhere, start)
    }

    /// [`Self::arriving`] for more than one pass: `find` is asked for volume `index` until it
    /// gives one that can be read, which is kept.
    #[doc(hidden)]
    pub fn with_volumes<F>(&self, find: F) -> Self
    where
        F: Fn(usize) -> Option<Result<Input>> + Send + Sync + 'static,
    {
        self.followed_by(Rest::Asked(Box::new(find)), self.set.start())
    }

    fn followed_by(&self, rest: Rest, start: VolumeStart) -> Self {
        Self {
            set: Arc::new(self.set.followed_by(rest, start)),
            arriving: None,
            options: self.options.clone(),
        }
    }

    /// Gives a volume that a caller has looked at to another archive, without reading it again.
    #[doc(hidden)]
    pub fn into_input(self) -> Input {
        let file = Arc::clone(&self.set.start_volume);
        drop(self);
        Input::opened(Arc::unwrap_or_clone(file))
    }

    /// [`Self::extract_to`], but opening nothing that the password doesn't, and telling `settled`
    /// of broken members too. `later` is as for [`Self::arriving`], but can borrow.
    #[doc(hidden)]
    pub fn extract_settled<F, L, S>(
        &self,
        later: impl Iterator<Item = Result<Input>> + Send,
        open: F,
        link: L,
        settled: S,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write + Send>>,
        L: FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
        S: FnMut(&ExtractedEntryMeta, Settled) -> Result<()> + Send,
    {
        self.reading(true, None, |read| {
            settle_in_order(read, open, link, settled, |read, open, link| {
                let (later, links) = (Box::new(later), Links::Emit(link));
                self.set.walk(read, Some(later), None, open, links, None)
            })
        })
    }

    /// The first volume of the set in which this, at `path`, is a later one, if it can be reached.
    #[doc(hidden)]
    pub fn first_volume_from(&self, path: &Path) -> Option<PathBuf> {
        self.set.start_volume.first_volume_from(path)
    }

    /// [`Self::first_volume_from`], going by the names of the files beside it.
    #[doc(hidden)]
    pub fn first_volume_among(&self, path: &Path, files: &[OsString]) -> Option<PathBuf> {
        self.set.start_volume.first_volume_among(path, files)
    }

    /// The name of the volume `index` after this one at `path`, whichever of its set this is.
    #[doc(hidden)]
    pub fn volume_path_from(&self, path: &Path, index: usize) -> Option<PathBuf> {
        self.set.start_volume.volume_path_from(path, index)
    }

    /// Whether it is read from a later volume, by its headers or, where they don't say, its name.
    #[doc(hidden)]
    pub fn starts_late(&self) -> bool {
        self.set.starts_late()
    }

    /// A later read opens them again.
    #[doc(hidden)]
    pub fn close_files(&self) {
        close_file(&self.set.start_volume);
        for volume in &*self.set.known() {
            close_file(volume);
        }
    }
}
