use super::set::{Rest, VolumeSet};
use super::{Archive, Input, ReadOptions, VolumeStart};
use crate::read_session::close_file;
use crate::volume_extract::CutStart;
use crate::{drop_leading_fragment, Error, ParsedFile, Result};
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

    #[doc(hidden)]
    pub fn start_volume(&self) -> &ParsedFile {
        &self.set.start_volume
    }

    /// The files of the whole set, without the members [`Self::incomplete_members`] lists.
    #[doc(hidden)]
    pub fn parsed_volumes(&self) -> Result<Vec<ParsedFile>> {
        let read = self.options.as_read();
        self.set.check_history(read)?;
        let volumes = self.set.every_volume(read)?;
        let mut volumes: Vec<_> = volumes.into_iter().map(Arc::unwrap_or_clone).collect();
        if self.set.is_partial() {
            crate::partial_volumes::drop_incomplete(&mut volumes, &self.set.after_gaps);
            return Ok(volumes);
        }
        let cut = volumes[0].members().next();
        let Some(cut) = cut.filter(|member| member.meta.is_split_before) else {
            return Ok(volumes);
        };
        match self.set.cut_start() {
            CutStart::Damage => {}
            CutStart::Missing => {
                let error = Error::MissingVolume.at_entry(cut.meta.name, "decoding");
                return Err(error.in_volume(0));
            }
            CutStart::LeftOut => {
                if volumes.iter_mut().all(drop_leading_fragment) {
                    return Err(Error::MissingVolume.in_volume(volumes.len()));
                }
            }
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
