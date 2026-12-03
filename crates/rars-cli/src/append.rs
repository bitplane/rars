//! Adding to an archive that already exists: its members are carried into a
//! new copy beside it, which replaces it only once the copy is complete.

use crate::error::{CliError, CliResult};
use crate::password::{classify_rars_error, password_bytes, read_archive_to_rewrite, Password};
use rars::filename::LegacyNameEncoding;
use rars::{Archive, ArchiveReadOptions, Builder, RewritePayload};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// An archive being added to, and the payloads its kept members still need.
pub(crate) struct Existing {
    archive: Archive,
    payloads: Vec<RewritePayload>,
    kept: usize,
}

/// Whether there is an archive at `path` to add to. An empty file is not one:
/// there is nothing in it to keep.
pub(crate) fn exists(path: &Path) -> CliResult<bool> {
    if path == Path::new("-") || path == Path::new("/dev/stdout") {
        return Ok(false);
    }
    match fs::metadata(path) {
        Ok(meta) => Ok(!(meta.is_file() && meta.len() == 0)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(format!("failed to inspect archive '{}': {error}", path.display()).into())
        }
    }
}

/// Opens the archive at `path` to add to it, with its members queued in the
/// builder it returns, or refuses one that cannot be carried over unchanged.
/// With `copy`, members that can keep their packed data do.
pub(crate) fn open(
    path: &Path,
    password: &mut Option<Password>,
    copy: bool,
) -> CliResult<(Existing, Builder)> {
    let archive = read_archive_to_rewrite(path, password)?;
    if archive.is_volume() {
        return Err(format!(
            "cannot add to '{}': it is part of a volume set",
            path.display()
        )
        .into());
    }
    let issues = archive.rewrite_preservation_issues();
    if !issues.is_empty() {
        return Err(format!(
            "cannot add to '{}' without changing what it holds: {}",
            path.display(),
            issues.join("; ")
        )
        .into());
    }
    let options = ArchiveReadOptions::with_optional_password(password_bytes(password));
    let rewritten = if copy {
        archive.rewrite_builder_copying(options)
    } else {
        archive.rewrite_builder(&[], options, true)
    };
    let (builder, payloads) = rewritten.map_err(|error| {
        classify_rars_error(error, |error| {
            format!("failed to read archive '{}': {error}", path.display())
        })
    })?;
    let kept = builder.len();
    Ok((
        Existing {
            archive,
            payloads,
            kept,
        },
        builder,
    ))
}

/// The archive's settings a flag would change but that adding cannot apply
/// to the members kept, so they are refused rather than half applied.
pub(crate) fn reject_settings(asked: &[(&str, bool)]) -> CliResult<()> {
    match asked.iter().find(|(_, asked)| *asked) {
        Some((flag, _)) => Err(CliError::usage(format!(
            "{flag} cannot be used when adding to an existing archive, which keeps its own settings"
        ))),
        None => Ok(()),
    }
}

impl Existing {
    /// Drops each kept member that an added one replaces, and puts the added
    /// one where it was, as rar does. A member is replaced by one with the
    /// same archive name, or with `encoding`, the same name once a legacy name
    /// without Unicode is read in it. Call once the new inputs are queued
    /// after the kept members.
    pub(crate) fn replace_same_named(
        &mut self,
        builder: &mut Builder,
        encoding: Option<LegacyNameEncoding>,
    ) -> CliResult<()> {
        let encoding = match encoding {
            Some(LegacyNameEncoding::Detect) => self.archive.detect_legacy_name_encoding(),
            encoding => encoding,
        };
        // The builder queues the kept members in archive order, under their
        // stored names. A decoded name counts only where the stored names
        // agree, so a member is never dropped for another's name. A name the
        // encoding cannot read is only ever matched as stored.
        let decoded: Vec<(&[u8], Option<Vec<u8>>)> = match encoding {
            Some(encoding) => self
                .archive
                .member_refs()
                .map(|member| {
                    let name = member.decoded_name(Some(encoding));
                    (
                        member.name_bytes(),
                        name.ok().map(std::borrow::Cow::into_owned),
                    )
                })
                .collect(),
            None => Vec::new(),
        };
        let ids: Vec<usize> = builder.member_ids().collect();
        let names: Vec<Vec<u8>> = builder.names().map(<[u8]>::to_vec).collect();
        let added: HashMap<&[u8], usize> = names[self.kept..]
            .iter()
            .map(Vec::as_slice)
            .zip(ids[self.kept..].iter().copied())
            .collect();
        let mut replaced: HashMap<usize, Vec<usize>> = HashMap::new();
        for (index, (id, name)) in ids.iter().zip(&names).take(self.kept).enumerate() {
            let decoded = decoded
                .get(index)
                .filter(|(stored, _)| *stored == name.as_slice())
                .and_then(|(_, decoded)| decoded.as_deref());
            let replacement = added
                .get(name.as_slice())
                .or_else(|| decoded.and_then(|name| added.get(name)));
            if let Some(&replacement) = replacement {
                replaced.entry(replacement).or_default().push(*id);
            }
        }
        let dropped: HashSet<usize> = replaced.values().flatten().copied().collect();
        let replacements: Vec<(usize, Vec<usize>)> = replaced.into_iter().collect();
        // Of kept members sharing a name, the first takes the place.
        builder.replace_by_ids(&replacements)?;
        self.payloads
            .retain(|payload| !dropped.contains(&payload.id));
        Ok(())
    }

    /// Writes the archive to a file beside `path`, then moves it over `path`.
    /// The kept members are read from the original as the copy is written, so
    /// the original is not touched until the copy is complete.
    pub(crate) fn write_over(
        self,
        mut builder: Builder,
        path: &Path,
        password: Option<&[u8]>,
        staging_directory: &Path,
        write: impl FnOnce(&Builder, &Path) -> rars::Result<()>,
        map_error: impl FnOnce(rars::Error) -> CliError,
    ) -> CliResult<()> {
        let pending_path = pending_path(path)?;
        let mut pending = Pending(Some(pending_path.clone()));
        let staging = rars::RewriteStaging {
            directory: staging_directory.to_path_buf(),
            max_staged_bytes: rars::rewrite_payload_bytes(&self.payloads)?,
        };
        let written = self.archive.with_rewrite_payloads(
            &[],
            &self.payloads,
            ArchiveReadOptions::with_optional_password(password),
            &staging,
            None,
            &mut builder,
            |builder| write(builder, &pending_path),
        );
        // Closed before the rename: Windows will not replace a file that is
        // open, and the builder's copied members read from it too.
        drop(builder);
        drop(self.archive);
        written.map_err(map_error)?;
        fs::set_permissions(&pending_path, fs::metadata(path)?.permissions())?;
        fs::rename(&pending_path, path).map_err(|error| {
            format!(
                "failed to replace '{}' with its updated copy: {error}",
                path.display()
            )
        })?;
        pending.0 = None;
        Ok(())
    }
}

/// Removes the copy unless it was moved into place.
struct Pending(Option<PathBuf>);

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn pending_path(path: &Path) -> CliResult<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("archive path '{}' has no file name", path.display()))?;
    let mut pending = std::ffi::OsString::from(".");
    pending.push(name);
    pending.push(format!(".rars-add-{}.tmp", std::process::id()));
    Ok(path.with_file_name(pending))
}
