use crate::{CliError, CliResult};
use rars::password_check::{fits_any_member, PasswordVerdict};
use rars::read_session::ReadSession;
use rars::{Archive as DetectedArchive, ArchiveReader, Error};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) type Password = Zeroizing<Vec<u8>>;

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
    retry_with_password(password, prompt_password_if_tty, attempt)
}

fn retry_with_password<T>(
    password: &mut Option<Password>,
    prompt: impl FnOnce() -> CliResult<Option<Password>>,
    mut attempt: impl FnMut(Option<&[u8]>) -> rars::Result<T>,
) -> CliResult<rars::Result<T>> {
    let result = attempt(password_bytes(password));
    if password.is_none() && result.as_ref().is_err_and(error_needs_password) {
        *password = prompt()?;
        if password.is_some() {
            return Ok(attempt(password_bytes(password)));
        }
    }
    Ok(result)
}

pub(crate) fn read_archive_path_prompting_with_options(
    path: &Path,
    password: &mut Option<Password>,
    settings: &crate::cli::ReadOptionsArgs,
) -> CliResult<DetectedArchive> {
    with_password_prompt(password, |password| {
        ArchiveReader::read_path_with_options(path, settings.options(password, None))
    })?
    .map_err(|error| read_archive_cli_error(path, error))
}

/// Reads an archive to write it again. Unlike the readers above, this sets no
/// member error handler, so an archive cut short inside a member is refused
/// rather than read up to the damage and written again without the rest.
pub(crate) fn read_archive_to_rewrite(
    path: &Path,
    password: &mut Option<Password>,
) -> CliResult<DetectedArchive> {
    let archive = with_password_prompt(password, |password| {
        ArchiveReader::read_path_with_options(
            path,
            rars::ArchiveReadOptions::with_optional_password(password),
        )
    })?
    .map_err(|error| read_archive_cli_error(path, error))?;
    ensure_password_for_extract(&archive, password)?;
    refuse_wrong_password(
        &[path.to_path_buf()],
        std::slice::from_ref(&archive),
        password_bytes(password),
        &Default::default(),
    )?;
    Ok(archive)
}

pub(crate) fn parse_archives_prompting(
    paths: &[PathBuf],
    password: &mut Option<Password>,
    settings: &crate::cli::ReadOptionsArgs,
) -> CliResult<Vec<DetectedArchive>> {
    let mut archives = Vec::with_capacity(paths.len());
    for_each_archive_prompting(paths, password, settings, |_, archive, _| {
        archives.push(archive);
        Ok(())
    })?;
    Ok(archives)
}

/// Shares one session per password so a volume set derives its key once.
pub(crate) fn for_each_archive_prompting(
    paths: &[PathBuf],
    password: &mut Option<Password>,
    settings: &crate::cli::ReadOptionsArgs,
    mut each: impl FnMut(&Path, DetectedArchive, Option<&[u8]>) -> CliResult<()>,
) -> CliResult<()> {
    // Outlives an attempt, so the archives read before one that needs a
    // password are not handed to `each` twice.
    let mut next = 0;
    with_password_prompt(password, |password| {
        let mut session = ReadSession::new(settings.options(password, None));
        while let Some(path) = paths.get(next) {
            let archive = session.read_path(path)?;
            next += 1;
            let done = each(path, archive, password);
            if done.is_err() {
                return Ok(done);
            }
        }
        Ok(Ok(()))
    })?
    .map_err(|error| read_archive_cli_error(&paths[next], error))?
}

pub(crate) fn ensure_password_for_archives_extract(
    archives: &[DetectedArchive],
    password: &mut Option<Password>,
) -> CliResult<()> {
    if password.is_none()
        && archives
            .iter()
            .any(|archive| archive.members().any(|member| member.meta.is_encrypted))
    {
        if let Some(prompted) = prompt_password_if_tty()? {
            *password = Some(prompted);
        }
    }
    Ok(())
}

pub(crate) fn ensure_password_for_extract(
    archive: &DetectedArchive,
    password: &mut Option<Password>,
) -> CliResult<()> {
    ensure_password_for_archives_extract(std::slice::from_ref(archive), password)
}

/// Fails, before anything is read or written, on a password that opens no
/// member. Only RAR 5 members can tell; one that opens some goes on to those.
pub(crate) fn refuse_wrong_password(
    paths: &[PathBuf],
    archives: &[DetectedArchive],
    password: Option<&[u8]>,
    settings: &crate::cli::ReadOptionsArgs,
) -> CliResult<()> {
    let Some(password) = password else {
        return Ok(());
    };
    let options = settings.options(Some(password), None);
    // An error here is the member's own, for reading it to report.
    if let Ok(PasswordVerdict::Wrong) = fits_any_member(archives, password, options) {
        return Err(CliError::password(format!(
            "failed to open archive '{}': {}",
            crate::display_paths(paths),
            Error::WrongPasswordOrCorruptData
        )));
    }
    Ok(())
}

fn prompt_password_if_tty() -> CliResult<Option<Password>> {
    if !should_prompt_password(std::io::stdin().is_terminal()) {
        return Ok(None);
    }
    let line = rpassword::prompt_password("password: ")?;
    Ok(Some(trim_password_line(Zeroizing::new(line.into_bytes()))))
}

pub(crate) fn should_prompt_password(stdin_is_terminal: bool) -> bool {
    stdin_is_terminal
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
        assert!(should_prompt_password(true));
        assert!(!should_prompt_password(false));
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
            let mut password = given.clone();
            let mut results = results.into_iter();
            let mut seen = Vec::new();
            let mut prompted = 0;
            let result = retry_with_password(
                &mut password,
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
            assert_eq!(seen[tries - 1].as_deref(), password_bytes(&password));
        }

        let error = retry_with_password::<()>(
            &mut None,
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
        let mut password = None;
        let archive =
            read_archive_path_prompting_with_options(&path, &mut password, &Default::default())
                .unwrap();
        ensure_password_for_extract(&archive, &mut password).unwrap();
        assert!(password.is_none());
        let parsed = parse_archives_prompting(
            std::slice::from_ref(&path),
            &mut password,
            &crate::cli::ReadOptionsArgs::default(),
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        let error = parse_archives_prompting(
            &[path.clone(), missing.clone()],
            &mut password,
            &crate::cli::ReadOptionsArgs::default(),
        )
        .err()
        .unwrap();
        assert_eq!(error.exit_code(), 1);
        password = Some(Zeroizing::new(b"secret".to_vec()));
        let error =
            read_archive_path_prompting_with_options(&missing, &mut password, &Default::default())
                .err()
                .unwrap();
        assert_eq!(error.exit_code(), 1);
        assert_eq!(password_bytes(&password), Some(b"secret".as_slice()));
        let error = classify_rars_error(Error::InvalidHeader("broken"), |error| {
            format!("operation: {error}")
        });
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().starts_with("operation:"));
    }
}
