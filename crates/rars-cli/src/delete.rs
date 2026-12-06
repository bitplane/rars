//! Deleting members from an archive that already exists.

use crate::append;
use crate::cli::DeleteArgs;
use crate::error::{CliError, CliResult};
use crate::input;
use crate::password::password_bytes;
use crate::progress::CliProgress;
use std::fs;
use std::path::Path;

pub(crate) fn cmd_delete(args: DeleteArgs, progress: CliProgress) -> CliResult<()> {
    let stdin = Path::new("-");
    if args.files_from.as_deref() == Some(stdin)
        && args.password.password_file.as_deref() == Some(stdin)
    {
        return Err(CliError::usage(
            "--files-from and --password-file cannot both read stdin",
        ));
    }
    let mut password = crate::resolve_password_args(&args.password)?;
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
    let (mut existing, mut builder) =
        append::open(&archive_path, &mut password, true, "delete from")?;
    let unmatched = existing.remove_named(&mut builder, &names, args.legacy_name_encoding)?;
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
        // archive rars cannot carry over still leaves it alone.
        drop((existing, builder));
        fs::remove_file(&archive_path).map_err(|error| {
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
    existing.write_over(
        builder,
        &archive_path,
        password_bytes(&password),
        temp_dir.unwrap_or(Path::new(".")),
        |builder, path| builder.write_to_path_with_resources(path, &resources, Some(&progress)),
        CliError::from,
    )?;
    progress.finish("Archive written");
    eprintln!("updated {}", archive_path.display());
    Ok(())
}
