use super::{Builder, RewritePayload};
use crate::filename::{self, LegacyNameEncoding};
use crate::read_session::close_file;
use crate::rewrite_staging::RewriteStaging;
use crate::{
    ArchiveFamily, Error, ParsedFile, ReadOptions, Result, WriteProgress, WriterResources,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The archive that a rewrite's members are of, for writes to read again.
pub(crate) struct RewriteSource {
    /// The first volume, then the others.
    pub(crate) volumes: Vec<Arc<ParsedFile>>,
    pub(crate) options: ReadOptions<'static>,
}

impl std::fmt::Debug for RewriteSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RewriteSource")
            .field("volumes", &self.volumes.len())
            .field("options", &self.options)
            .finish()
    }
}

struct NameAsRead {
    stored: Vec<u8>,
    decoded: Vec<u8>,
}

/// For a builder from [`Archive::rewrite`](crate::Archive::rewrite).
impl Builder {
    pub(crate) fn rewriting(mut self, source: RewriteSource) -> Self {
        self.rewrite_source = Some(Arc::new(source));
        self
    }

    /// Where a rewrite puts the files it decodes, in place of the
    /// [temporary directory](WriterResources::with_temp_dir) of the write.
    ///
    /// It must exist and be trusted: the files hold decoded data, even of
    /// encrypted members, and are opened again by path. They are deleted after
    /// use, but not erased, and a process that is killed leaves them behind.
    /// Bare WebAssembly has no disk, so there the data is held in memory.
    pub fn staging_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.staging_directory = directory;
        self
    }

    /// The most decoded bytes that a rewrite holds at once, by default as many
    /// as all the files it decodes. A file larger than this is refused. Bare
    /// WebAssembly holds them all at once, so there it limits their sum.
    pub fn max_staged_bytes(mut self, limit: Option<u64>) -> Self {
        self.max_staged_bytes = limit;
        self
    }

    /// Hands `write` a builder whose every member can be read, which lasts for one write.
    pub(super) fn staged<T>(
        builder: Cow<'_, Self>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
        write: impl FnOnce(&Builder) -> Result<T>,
    ) -> Result<T> {
        let payloads = builder.rewrite_payloads()?;
        let source = builder.rewrite_source.clone();
        let Some(source) = source.filter(|_| !payloads.is_empty()) else {
            return write(&builder);
        };
        let (first, later) = source
            .volumes
            .split_first()
            .expect("a set has a first volume");
        let sizes = payloads.iter().map(|payload| payload.size);
        let staging = RewriteStaging {
            directory: builder
                .staging_directory
                .as_deref()
                .or(resources.temp_dir())
                .unwrap_or(Path::new("."))
                .to_path_buf(),
            max_staged_bytes: builder
                .max_staged_bytes
                .unwrap_or_else(|| sizes.fold(0, u64::saturating_add)),
        };
        let cancellation = resources.read_cancellation();
        let mut read = source.options.as_read();
        read.cancellation = cancellation.as_ref();
        let indices: Vec<_> = payloads.iter().map(|payload| payload.index).collect();
        let mut builder = builder.into_owned();
        first.with_rewrite_sources_from_volumes(
            later,
            &indices,
            read,
            &staging,
            progress,
            |sources| {
                for (payload, source) in payloads.iter().zip(sources) {
                    builder.set_source_by_id(payload.id, source)?;
                }
                write(&builder)
            },
        )
    }

    /// The payloads still to be staged, in the archive's order.
    pub(crate) fn rewrite_payloads(&self) -> Result<Vec<RewritePayload>> {
        let mut payloads = Vec::new();
        for entry in self.entries.iter().filter(|entry| entry.copied.is_none()) {
            let (Some(carried), Some(source)) = (&entry.carried, &entry.source) else {
                continue;
            };
            if carried.payload {
                payloads.push(RewritePayload {
                    id: entry.id,
                    index: carried.index,
                    size: source.len()?,
                });
            }
        }
        payloads.sort_unstable_by_key(|payload| payload.index);
        Ok(payloads)
    }

    /// Replaces the file of the archive that [`Archive::rewrite`] was called
    /// on, once the new one is complete. On failure it is as it was.
    ///
    /// The new file is written beside it, keeps its permissions, and goes to
    /// where a symbolic link leads. Temporary files go to the directory in
    /// `resources`, or else beside it too. A builder of anything but one file
    /// opened from a path is refused: a new one, a volume set, or an archive
    /// opened from bytes or a reader.
    ///
    /// [`Archive::rewrite`]: crate::Archive::rewrite
    pub fn write_over(
        self,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> Result<()> {
        let refused = Error::InvalidArgument(
            "only an archive of one file, opened from a path, can be written over",
        );
        let Some(source) = self.rewrite_source.clone() else {
            return Err(refused);
        };
        let volume = &source.volumes[0];
        if source.volumes.len() > 1 || volume.is_volume() {
            return Err(refused);
        }
        let path = volume.file_source_path().ok_or(refused)?;
        // Renaming a new copy over a link would leave the archive itself as it was.
        let path = if fs::symlink_metadata(path)?.is_symlink() {
            fs::canonicalize(path)?
        } else {
            path.to_path_buf()
        };
        let beside = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let resources = match resources.temp_dir() {
            Some(_) => resources.clone(),
            None => resources.clone().with_temp_dir(beside),
        };
        let written = Self::staged(Cow::Owned(self), &resources, progress, |builder| {
            builder.write_pending(&path, &resources, progress)
        });
        // Closed before the rename: Windows will not replace a file that is
        // open. The builder, whose copied members read from it too, has gone.
        close_file(volume);
        let mut pending = written?;
        let new = pending.path.as_ref().expect("not yet published");
        fs::set_permissions(new, fs::metadata(&path)?.permissions())?;
        pending.publish(&path).map_err(|error| match error {
            Error::Io(error) => std::io::Error::new(
                error.kind,
                format!(
                    "failed to replace '{}' with its updated copy: {}",
                    path.display(),
                    error.message
                ),
            )
            .into(),
            error => error,
        })
    }

    /// Has each member added since replace those of the archive with its name,
    /// in the place of the first of them. Adding those takes
    /// [`Self::allow_duplicate_names`].
    ///
    /// A legacy name without Unicode is also compared as it reads in
    /// [`ReadOptions::legacy_name_encoding`], when the archive was opened
    /// with that.
    pub fn replace_same_named(&mut self) -> Result<()> {
        let names = self.names_as_read();
        let added: HashMap<&[u8], usize> = self
            .entries
            .iter()
            .filter(|entry| entry.carried.is_none())
            .map(|entry| (entry.name.as_slice(), entry.id))
            .collect();
        let mut replaced: HashMap<usize, Vec<usize>> = HashMap::new();
        for (id, name, decoded) in self.kept(&names) {
            let replacement = added
                .get(name)
                .or_else(|| decoded.and_then(|name| added.get(name)));
            if let Some(&replacement) = replacement {
                replaced.entry(replacement).or_default().push(id);
            }
        }
        let replacements: Vec<_> = replaced.into_iter().collect();
        self.replace_by_ids(&replacements)
    }

    /// Drops the archive's members that `names` name, and everything inside a
    /// directory they name. Members added since stay.
    ///
    /// Names are paths with `/` between components, compared as
    /// [`Self::replace_same_named`] compares them. Returns the indexes of those
    /// that matched nothing.
    pub fn remove_named<N: AsRef<[u8]>>(&mut self, names: &[N]) -> Result<Vec<usize>> {
        let rar50 = self.format().family() == ArchiveFamily::Rar50Plus;
        // RAR 5 marks a whole name that isn't UTF-8, and so the directories in it.
        let unmarked = |name| match rar50 {
            true => filename::decode_rar50(name),
            false => Cow::Borrowed(name),
        };
        let mut wanted: HashMap<Cow<'_, [u8]>, Vec<usize>> = HashMap::new();
        for (index, name) in names.iter().enumerate() {
            wanted
                .entry(unmarked(name.as_ref()))
                .or_default()
                .push(index);
        }
        let mut matched = vec![false; names.len()];
        let read_names = self.names_as_read();
        let mut dropped = Vec::new();
        for (id, name, decoded) in self.kept(&read_names) {
            let mut hit = false;
            for name in std::iter::once(name).chain(decoded) {
                let name = &*unmarked(name);
                // The name itself, and each directory it is inside.
                let parents = name
                    .iter()
                    .enumerate()
                    .filter(|&(_, &byte)| byte == b'/')
                    .map(|(at, _)| &name[..at]);
                for candidate in parents.chain(std::iter::once(name)) {
                    for &index in wanted.get(candidate).into_iter().flatten() {
                        matched[index] = true;
                        hit = true;
                    }
                }
            }
            if hit {
                dropped.push(id);
            }
        }
        self.remove_by_ids(&dropped)?;
        Ok((0..names.len()).filter(|&index| !matched[index]).collect())
    }

    /// The archive's members that are left, each with its ID, name and name as read.
    fn kept<'s>(
        &'s self,
        names: &'s HashMap<usize, NameAsRead>,
    ) -> impl Iterator<Item = (usize, &'s [u8], Option<&'s [u8]>)> {
        self.entries.iter().filter_map(|entry| {
            let name = entry.name.as_slice();
            // A member renamed since is known by its new name alone.
            let read = names.get(&entry.carried?.index);
            let read = read.filter(|read| read.stored == name);
            Some((entry.id, name, read.map(|read| read.decoded.as_slice())))
        })
    }

    /// By place in the archive, as a member can be moved or renamed here.
    fn names_as_read(&self) -> HashMap<usize, NameAsRead> {
        let Some(source) = &self.rewrite_source else {
            return HashMap::new();
        };
        let volumes = || source.volumes.iter().map(Arc::as_ref);
        let encoding = match source.options.as_read().legacy_name_encoding {
            Some(LegacyNameEncoding::Detect) => filename::detect_legacy_name_encoding(volumes()),
            encoding => encoding,
        };
        let Some(encoding) = encoding else {
            return HashMap::new();
        };
        let members = volumes()
            .flat_map(ParsedFile::member_refs)
            .filter(|member| !member.is_split_before());
        let names = members.enumerate().filter_map(|(index, member)| {
            // A name the encoding can't read is only ever matched as stored.
            let decoded = member.decoded_name(Some(encoding)).ok()?;
            let stored = member.name_bytes();
            (*decoded != *stored).then(|| {
                let (stored, decoded) = (stored.to_vec(), decoded.into_owned());
                (index, NameAsRead { stored, decoded })
            })
        });
        names.collect()
    }
}
