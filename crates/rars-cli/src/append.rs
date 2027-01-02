//! Opening an archive that already exists, to add to or delete from.

use crate::error::{CliError, CliResult};
use crate::password::{
    classify_rars_error, open_alone, refuse_wrong_password, unlock, PasswordCell,
};
use rars::filename::LegacyNameEncoding;
use rars::{Builder, ReadOptions, RewriteMode};
use std::fs;
use std::path::{Path, PathBuf};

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

/// `action` names the change in a refusal, such as "add to".
pub(crate) fn open(
    path: &PathBuf,
    password: &PasswordCell,
    mode: RewriteMode,
    encoding: Option<LegacyNameEncoding>,
    action: &str,
) -> CliResult<Builder> {
    let options = ReadOptions::new().legacy_name_encoding(encoding);
    let archive = unlock(open_alone(path, password, &options)?, password)?;
    refuse_wrong_password(std::slice::from_ref(path), &archive)?;
    if archive.is_volume() {
        return Err(format!(
            "cannot {action} '{}': it is part of a volume set",
            path.display()
        )
        .into());
    }
    let issues = archive.rewrite_preservation_issues();
    if !issues.is_empty() {
        return Err(format!(
            "cannot {action} '{}' without changing what it holds: {}",
            path.display(),
            issues.join("; ")
        )
        .into());
    }
    archive.rewrite(mode).map_err(|error| {
        classify_rars_error(error, |error| {
            format!("failed to read archive '{}': {error}", path.display())
        })
    })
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
