use super::set::{Rest, VolumeSet};
use super::{Archive, Input, ReadOptions};
use crate::read_session::close_file;
use crate::{ParsedFile, Result};
use std::sync::Arc;

// Shared with the bindings; not part of the supported archive API.
impl<'a> Archive<'a> {
    /// Takes over a file that was parsed to check its password, with the keys it derived.
    #[doc(hidden)]
    pub fn from_parsed(file: ParsedFile, options: ReadOptions<'a>) -> Result<Self> {
        Ok(Self {
            set: Arc::new(VolumeSet::from_parsed(file, &options)?),
            arriving: None,
            options,
        })
    }

    /// The volume the set starts from, for what mustn't wait for the others. Members are shared.
    #[doc(hidden)]
    pub fn alone(&self) -> Self {
        self.followed_by(Rest::Nowhere)
    }

    /// [`Self::arriving`] for more than one pass: `find` is asked for volume `index` until it
    /// gives one that can be read, which is kept.
    #[doc(hidden)]
    pub fn with_volumes<F>(&self, find: F) -> Self
    where
        F: Fn(usize) -> Option<Result<Input>> + Send + Sync + 'static,
    {
        self.followed_by(Rest::Asked(Box::new(find)))
    }

    fn followed_by(&self, rest: Rest) -> Self {
        Self {
            set: Arc::new(self.set.followed_by(rest)),
            arriving: None,
            options: self.options.clone(),
        }
    }

    #[doc(hidden)]
    pub fn start_volume(&self) -> &ParsedFile {
        &self.set.start_volume
    }

    /// The files of the whole set, without the members that a salvaged one leaves out.
    #[doc(hidden)]
    pub fn parsed_volumes(&self) -> Result<Vec<ParsedFile>> {
        let volumes = self.set.every_volume(self.options.as_read())?;
        let mut volumes: Vec<_> = volumes.into_iter().map(Arc::unwrap_or_clone).collect();
        if self.set.salvage {
            crate::drop_incomplete_members(&mut volumes);
        }
        Ok(volumes)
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
