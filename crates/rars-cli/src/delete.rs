//! Deleting members from an archive that already exists.

use crate::append;
use crate::cli::DeleteArgs;
use crate::error::{CliError, CliResult};
use crate::input;
use crate::interrupt;
use crate::password::{self, PasswordCell};
use crate::progress::CliProgress;
use rars::RewriteMode;

pub(crate) fn cmd_delete(args: DeleteArgs, progress: CliProgress) -> CliResult<()> {
    password::refuse_shared_stdin(args.files_from.as_deref(), &args.password)?;
    let password = crate::resolve_password_args(&args.password)?;
    let password = password.map_or_else(PasswordCell::new, PasswordCell::from);
    let mut paths = args.names;
    if let Some(list) = &args.files_from {
        paths.extend(input::read_files_from(list)?);
    }
    if paths.is_empty() {
        return Err(CliError::usage("no members named to delete"));
    }
    let names = paths
        .iter()
        .map(|path| input::member_name(path))
        .collect::<CliResult<Vec<_>>>()?;
    let archive_path = args.archive;
    if !append::exists(&archive_path)? {
        return Err(format!("archive '{}' does not exist", archive_path.display()).into());
    }

    progress.spinner("Reading archive");
    let mut builder = append::open(
        &archive_path,
        &password,
        RewriteMode::Keep,
        args.legacy_name_encoding,
        "delete from",
    )?;
    let unmatched = builder.remove_named(&names)?;
    if unmatched.len() == names.len() {
        return Err(format!(
            "nothing deleted: no member of '{}' has the names given",
            archive_path.display()
        )
        .into());
    }
    for index in unmatched {
        eprintln!("warning: no member named '{}'", paths[index].display());
    }
    if builder.is_empty() {
        // The archive is read before it goes, so a wrong password or an
        // archive rars cannot carry over still leaves it alone. It is closed
        // first: Windows will not delete a file that is open.
        drop(builder);
        let removed = match std::fs::read_link(&archive_path) {
            Ok(_) => std::fs::canonicalize(&archive_path).and_then(std::fs::remove_file),
            Err(_) => std::fs::remove_file(&archive_path),
        };
        removed.map_err(|error| {
            format!(
                "failed to delete '{}', which has no members left: {error}",
                archive_path.display()
            )
        })?;
        progress.finish("Archive deleted");
        eprintln!("deleted {}", archive_path.display());
        return Ok(());
    }

    let default_temp = archive_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let temp_dir = args.temp_dir.as_deref().or(default_temp);
    let mut resources = rars::WriterResources::default();
    if let Some(directory) = temp_dir {
        resources = resources.with_temp_dir(directory);
    }
    progress.spinner("Preparing archive");
    let _held = interrupt::hold();
    let resources = resources.with_cancellation(interrupt::token().clone().into());
    builder.write_over(&resources, Some(&progress))?;
    progress.finish("Archive written");
    eprintln!("updated {}", archive_path.display());
    Ok(())
}
