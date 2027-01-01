use crate::{CliError, CliResult};
use rars::password_check::{fits_any_member, PasswordVerdict};
use rars::{
    Archive, ArchiveReadOptions, ArchiveReader, Error, ParsedFile, ReadOptions, VolumeStart,
};
use std::cell::OnceCell;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) type Password = Zeroizing<Vec<u8>>;

/// The password of a command that reads, given or typed, which what it opens borrows.
pub(crate) type PasswordCell = OnceCell<Password>;

pub(crate) fn password_bytes(password: &Option<Password>) -> Option<&[u8]> {
    password.as_deref().map(Vec::as_slice)
}

pub(crate) fn resolve_password(
    inline: Option<&str>,
    path: Option<&Path>,
) -> CliResult<Option<Password>> {
    if let Some(value) = inline {
        return Ok(Some(read_password_value(value)?));
    }
    if let Some(path) = path {
        if path == Path::new("-") {
            return Ok(Some(read_password_value("-")?));
        }
        let bytes = Zeroizing::new(fs::read(path).map_err(|error| {
            CliError::general(format!(
                "failed to read password file '{}': {error}",
                path.display()
            ))
        })?);
        return Ok(Some(trim_password_line(bytes)));
    }
    Ok(None)
}

/// Refuses a list of paths and a password that are both to come from stdin.
pub(crate) fn refuse_shared_stdin(
    files_from: Option<&Path>,
    args: &crate::cli::PasswordArgs,
) -> CliResult<()> {
    let stdin = Path::new("-");
    if files_from != Some(stdin) {
        return Ok(());
    }
    let flag = if args.password.as_deref() == Some("-") {
        "--password"
    } else if args.password_file.as_deref() == Some(stdin) {
        "--password-file"
    } else {
        return Ok(());
    };
    Err(CliError::usage(format!(
        "--files-from and {flag} cannot both read stdin"
    )))
}

fn read_password_value(value: &str) -> CliResult<Password> {
    if value == "-" {
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes)?;
        return Ok(trim_password_line(bytes));
    }
    Ok(Zeroizing::new(value.as_bytes().to_vec()))
}

fn trim_password_line(mut bytes: Password) -> Password {
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    bytes
}

/// Runs `attempt` and, if it needs a password and none was given, asks for one
/// on the terminal and runs it once more. The password given is kept in
/// `password`, and is not asked for again if it turns out to be wrong.
///
/// The outer error is from the prompt, the inner one from the last attempt.
pub(crate) fn with_password_prompt<T>(
    password: &mut Option<Password>,
    attempt: impl FnMut(Option<&[u8]>) -> rars::Result<T>,
) -> CliResult<rars::Result<T>> {
    let cell = password.take().map_or_else(OnceCell::new, OnceCell::from);
    let result = retry_with_password(&cell, prompt_password_if_tty, attempt);
    *password = cell.into_inner();
    result
}

fn retry_with_password<'p, T>(
    password: &'p PasswordCell,
    prompt: impl FnOnce() -> CliResult<Option<Password>>,
    mut attempt: impl FnMut(Option<&'p [u8]>) -> rars::Result<T>,
) -> CliResult<rars::Result<T>> {
    let given = || password.get().map(|password| password.as_slice());
    let result = attempt(given());
    if given().is_none() && result.as_ref().is_err_and(error_needs_password) {
        if let Some(typed) = prompt()? {
            password.get_or_init(|| typed);
            return Ok(attempt(given()));
        }
    }
    Ok(result)
}

/// Opens an archive, or a set from the volumes there are, without the members it has only part of.
pub(crate) fn open_set<'p>(
    paths: &[PathBuf],
    password: &'p PasswordCell,
    settings: &crate::cli::ReadOptionsArgs,
) -> CliResult<Archive<'p>> {
    let options = settings.options().leave_out_incomplete(true);
    let options = match paths {
        // The command has looked for the others already.
        [_] => options.start(VolumeStart::OnlyThis),
        _ => options,
    };
    open(paths, password, options)
}

/// Opens one file by itself, with every member it has part of.
pub(crate) fn open_alone<'p>(
    path: &PathBuf,
    password: &'p PasswordCell,
    options: &ReadOptions<'p>,
) -> CliResult<Archive<'p>> {
    let options = options.clone().start(VolumeStart::OnlyThis);
    open(std::slice::from_ref(path), password, options)
}

fn open<'p>(
    paths: &[PathBuf],
    password: &'p PasswordCell,
    options: ReadOptions<'p>,
) -> CliResult<Archive<'p>> {
    retry_with_password(password, prompt_password_if_tty, |password| {
        let options = options.clone();
        let options = match password {
            Some(password) => options.password(password),
            None => options,
        };
        Archive::open_with_options(paths, options)
    })?
    .map_err(|error| match error {
        Error::InVolume { index, source } => read_archive_cli_error(&paths[index], *source),
        error => read_archive_cli_error(&paths[0], error),
    })
}

/// Asks for the password that members need, if none was given.
pub(crate) fn unlock<'p>(
    archive: Archive<'p>,
    password: &'p PasswordCell,
) -> CliResult<Archive<'p>> {
    // A set that can't be listed fails as it is read.
    let locked = archive
        .members()
        .is_ok_and(|members| members.iter().any(|member| member.meta.is_encrypted));
    if !locked || password.get().is_some() {
        return Ok(archive);
    }
    let Some(typed) = prompt_password_if_tty()? else {
        return Ok(archive);
    };
    let typed = password.get_or_init(|| typed);
    Ok(archive.with(|options| options.password(typed.as_slice())))
}

/// Fails, before anything is read or written, on a password that opens no
/// member. Only RAR 5 members can tell; one that opens some goes on to those.
pub(crate) fn refuse_wrong_password(paths: &[PathBuf], archive: &Archive<'_>) -> CliResult<()> {
    refuse_if_wrong(paths, archive.check_password())
}

fn refuse_if_wrong(paths: &[PathBuf], verdict: rars::Result<PasswordVerdict>) -> CliResult<()> {
    // An error here is the member's own, for reading it to report.
    if let Ok(PasswordVerdict::Wrong) = verdict {
        return Err(CliError::password(format!(
            "failed to open archive '{}': {}",
            crate::display_paths(paths),
            Error::WrongPasswordOrCorruptData
        )));
    }
    Ok(())
}

/// Reads an archive to write it again. Unlike the readers above, this sets no
/// member error handler, so an archive cut short inside a member is refused
/// rather than read up to the damage and written again without the rest.
pub(crate) fn read_archive_to_rewrite(
    path: &Path,
    password: &mut Option<Password>,
) -> CliResult<ParsedFile> {
    let archive = with_password_prompt(password, |password| {
        ArchiveReader::read_path_with_options(
            path,
            ArchiveReadOptions::with_optional_password(password),
        )
    })?
    .map_err(|error| read_archive_cli_error(path, error))?;
    if password.is_none() && archive.members().any(|member| member.meta.is_encrypted) {
        *password = prompt_password_if_tty()?;
    }
    if let Some(password) = password_bytes(password) {
        let options = ArchiveReadOptions::with_optional_password(Some(password));
        let verdict = fits_any_member([&archive], password, options);
        refuse_if_wrong(&[path.to_path_buf()], verdict)?;
    }
    Ok(archive)
}

fn prompt_password_if_tty() -> CliResult<Option<Password>> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let line = rpassword::prompt_password("password: ")?;
    Ok(Some(trim_password_line(Zeroizing::new(line.into_bytes()))))
}

pub(crate) fn error_needs_password(error: &Error) -> bool {
    error.kind() == rars::ErrorKind::PasswordRequired
}

pub(crate) fn error_is_password_class(error: &Error) -> bool {
    matches!(
        error.kind(),
        rars::ErrorKind::PasswordRequired | rars::ErrorKind::BadPassword
    )
}

fn read_archive_error(path: &Path, err: Error) -> String {
    let path = path.display();
    match err.root_cause() {
        Error::Io(_) => format!("failed to read archive '{path}': {err}"),
        Error::UnsupportedSignature => format!("failed to identify archive '{path}': {err}"),
        _ => format!("failed to parse archive '{path}': {err}"),
    }
}

fn read_archive_cli_error(path: &Path, err: Error) -> CliError {
    let message = read_archive_error(path, err.clone());
    if error_is_password_class(&err) {
        CliError::password(message)
    } else {
        CliError::general(message)
    }
}

pub(crate) fn classify_rars_error(
    error: Error,
    message: impl FnOnce(&Error) -> String,
) -> CliError {
    if error_is_password_class(&error) {
        CliError::password(message(&error))
    } else {
        CliError::general(message(&error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_sources_preserve_bytes_spaces_and_explicit_empty_values() {
        let root = crate::scratch::case("password-source-bytes");
        let file = root.join("password");
        for (bytes, expected) in [
            (b" secret \r\n\n".as_slice(), b" secret ".as_slice()),
            (b"\xff\xfe\n", b"\xff\xfe"),
            (b"\r\n", b""),
        ] {
            fs::write(&file, bytes).unwrap();
            let password = resolve_password(None, Some(&file)).unwrap();
            assert_eq!(password_bytes(&password), Some(expected));
        }
        assert_eq!(
            password_bytes(&resolve_password(Some(""), None).unwrap()),
            Some(b"".as_slice())
        );
        assert_eq!(
            password_bytes(&resolve_password(Some("inline"), Some(&root.join("missing"))).unwrap()),
            Some(b"inline".as_slice())
        );
        assert!(resolve_password(None, None).unwrap().is_none());
        let missing = root.join("missing");
        let error = resolve_password(None, Some(&missing)).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("failed to read password file"));
        assert!(error.to_string().contains(&missing.display().to_string()));
    }

    #[test]
    fn read_errors_keep_context_exit_class_and_message() {
        let path = Path::new("archive.rar");
        for (error, class, prefix) in [
            (Error::NeedPassword, 3, "failed to parse archive"),
            (
                Error::WrongPasswordOrCorruptData,
                3,
                "failed to parse archive",
            ),
            (Error::UnsupportedSignature, 1, "failed to identify archive"),
            (
                Error::UnsupportedVersion(rars::ArchiveVersion::Rar50),
                1,
                "failed to parse archive",
            ),
            (
                Error::from(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                )),
                1,
                "failed to read archive",
            ),
        ] {
            let cli = read_archive_cli_error(path, error);
            assert_eq!(cli.exit_code(), class);
            assert!(cli.to_string().starts_with(prefix));
            assert!(cli.to_string().contains("archive.rar"));
        }
    }

    #[test]
    fn a_missing_password_is_prompted_for_once_and_kept() {
        let secret = || Some(Zeroizing::new(b"secret".to_vec()));
        let needed = || Err(Error::NeedPassword);
        let wrong = || Err(Error::WrongPasswordOrCorruptData);
        // Given, typed at the prompt, results in turn, tries, prompts, last result.
        for (given, typed, results, tries, prompts, last) in [
            (None, secret(), vec![Ok(())], 1, 0, "Ok"),
            (None, secret(), vec![needed(), Ok(())], 2, 1, "Ok"),
            (None, secret(), vec![needed(), wrong()], 2, 1, "Wrong"),
            (None, None, vec![needed()], 1, 1, "Need"),
            (None, secret(), vec![wrong()], 1, 0, "Wrong"),
            (secret(), None, vec![wrong()], 1, 0, "Wrong"),
            (secret(), None, vec![needed()], 1, 0, "Need"),
        ] {
            let password = given.clone().map_or_else(OnceCell::new, OnceCell::from);
            let mut results = results.into_iter();
            let mut seen = Vec::new();
            let mut prompted = 0;
            let result = retry_with_password(
                &password,
                || {
                    prompted += 1;
                    Ok(typed.clone())
                },
                |password| {
                    seen.push(password.map(<[u8]>::to_vec));
                    results.next().unwrap()
                },
            )
            .unwrap();
            assert!(format!("{result:?}").contains(last), "{result:?}");
            assert_eq!((seen.len(), prompted), (tries, prompts));
            assert_eq!(seen[0].as_deref(), password_bytes(&given));
            let kept = password.into_inner();
            assert_eq!(seen[tries - 1].as_deref(), password_bytes(&kept));
        }

        let error = retry_with_password::<()>(
            &OnceCell::new(),
            || Err(CliError::general("no terminal")),
            |_| needed(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "no terminal");
    }

    #[test]
    fn path_reading_preserves_passwords_and_stops_on_the_first_error() {
        let root = crate::scratch::case("password-path-read-errors");
        let path = root.join("plain.rar");
        let missing = root.join("missing.rar");
        let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        fs::write(&path, builder.to_bytes().unwrap()).unwrap();
        let settings = crate::cli::ReadOptionsArgs::default();
        let password = PasswordCell::new();
        let archive = open_alone(&path, &password, &settings.options()).unwrap();
        unlock(archive, &password).unwrap();
        assert!(password.get().is_none());
        let error = open_set(&[path.clone(), missing.clone()], &password, &settings);
        let error = error.unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("missing.rar"), "{error}");
        let password = PasswordCell::from(Zeroizing::new(b"secret".to_vec()));
        let error = open_alone(&missing, &password, &settings.options()).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert_eq!(password.get().unwrap().as_slice(), b"secret");
        let error = classify_rars_error(Error::InvalidHeader("broken"), |error| {
            format!("operation: {error}")
        });
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().starts_with("operation:"));
    }
}
