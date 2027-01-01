use crate::progress::ReadProgress;
use crate::stdout::say;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) use rars::output_staging::OverwritePolicy;

/// The lines of the members that `test` verifies. Off a terminal they wait a
/// moment to be written together, as decoding waits for each to be reported.
pub(crate) struct PassedLines<'p> {
    progress: &'p ReadProgress,
    to_terminal: bool,
    waiting: Mutex<(String, Instant)>,
}

impl<'p> PassedLines<'p> {
    const LONGEST_WAIT: Duration = Duration::from_millis(100);

    pub(crate) fn new(progress: &'p ReadProgress) -> Self {
        Self {
            progress,
            to_terminal: std::io::stdout().is_terminal(),
            waiting: Mutex::new((String::new(), Instant::now())),
        }
    }

    pub(crate) fn print(&self, name: &[u8], is_directory: bool) {
        let name = display_archive_bytes(name);
        let end = if is_directory { "/" } else { "" };
        if self.to_terminal {
            self.progress.suspend(|| say!("OK {name}{end}"));
        } else {
            let (lines, _) = &mut *crate::lock(&self.waiting);
            lines.extend(["OK ", &name, end, "\n"]);
        }
    }

    pub(crate) fn write_if_due(&self) {
        let waited = crate::lock(&self.waiting).1.elapsed();
        if waited >= Self::LONGEST_WAIT {
            self.write();
        }
    }

    /// Before anything goes to stderr, so that the two stay in order.
    pub(crate) fn write(&self) {
        let (lines, written) = &mut *crate::lock(&self.waiting);
        if !lines.is_empty() {
            crate::stdout::write(format_args!("{lines}"));
            lines.clear();
        }
        *written = Instant::now();
    }
}

pub(crate) fn warn_left_out(name: &[u8], target: Option<&[u8]>) {
    match target {
        Some(target) => eprintln!("{}", skipped_link_warning(name, target)),
        None => eprintln!("warning: skipping a member with no name"),
    }
}

/// A drive that refuses one time or mode mostly refuses them all, so each kind gets one line.
pub(crate) fn print_refused_metadata(refused: &[rars::RefusedMetadata]) {
    for (kind, what) in [
        (rars::MetadataKind::Time, "time"),
        (rars::MetadataKind::Mode, "mode"),
    ] {
        let mut refused = refused.iter().filter(|refused| refused.kind == kind);
        if let Some(first) = refused.next() {
            let others = match refused.count() {
                0 => String::new(),
                count => format!(" and {count} more"),
            };
            eprintln!(
                "warning: couldn't set the {what} of '{}'{others}: {}",
                first.path.display(),
                first.error
            );
        }
    }
}

pub(crate) fn incomplete_member_warning(volume: &Path, member: &rars::IncompleteMember) -> String {
    let missing = match member.missing {
        rars::MissingPart::Start => "its start is in a missing earlier volume",
        rars::MissingPart::End => "its end is in a missing later volume",
        _ => "its start and end are in missing volumes",
    };
    format!(
        "warning: {}: skipped split member '{}': {missing}",
        volume.display(),
        display_archive_bytes(&member.name)
    )
}

/// A member `test` or `x` failed on and went past. `hint` follows the error.
pub(crate) fn damaged_member_warning(
    path: &Path,
    name: &[u8],
    error: &rars::Error,
    hint: &str,
) -> String {
    match error.entry_context() {
        Some(_) => format!("warning: {}: {error}{hint}", path.display()),
        None => format!(
            "warning: {}: '{}': {error}{hint}",
            path.display(),
            display_archive_bytes(name)
        ),
    }
}

/// A damaged member `x --keep-broken` kept, with what was read of it.
pub(crate) fn kept_broken_warning(path: &Path, name: &[u8], error: &rars::Error) -> String {
    format!(
        "warning: {}: '{}': kept broken: {}",
        path.display(),
        display_archive_bytes(name),
        error.root_cause()
    )
}

pub(crate) fn truncation_warning(path: &Path, truncation: &rars::Truncation) -> String {
    format!("warning: {}: archive is {truncation}", path.display())
}

/// Warns about each volume that ends early, each malformed block passed over,
/// and each damaged header a salvaging read went past. Returns the volumes
/// whose cut may have lost members.
pub(crate) fn warn_archive_structure(
    paths: &[PathBuf],
    archive: &rars::Archive<'_>,
) -> Vec<PathBuf> {
    // A set whose volumes don't follow on fails as it is read.
    let damage = archive.header_damage().unwrap_or_default();
    let skipped = archive.skipped_blocks().unwrap_or_default();
    let truncations = archive.truncations().unwrap_or_default();
    let mut truncated = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        for (_, damage) in damage.iter().filter(|(volume, _)| *volume == index) {
            eprintln!("warning: {}: {damage}", path.display());
        }
        for (_, skipped) in skipped.iter().filter(|(volume, _)| *volume == index) {
            eprintln!("warning: {}: {skipped}", path.display());
        }
        for (_, truncation) in truncations.iter().filter(|(volume, _)| *volume == index) {
            eprintln!("{}", truncation_warning(path, truncation));
            if !truncation.members_complete {
                truncated.push(path.clone());
            }
        }
    }
    truncated
}

pub(crate) fn skipped_link_warning(name: &[u8], target: &[u8]) -> String {
    format!(
        "warning: skipping link '{}' -> '{}': it would point outside the output directory",
        display_archive_bytes(name),
        display_archive_bytes(target)
    )
}

fn display_archive_text(text: impl AsRef<str>) -> String {
    let mut out = String::new();
    for ch in text.as_ref().chars() {
        // Escape control characters (e.g. terminal escape sequences) so a
        // hostile archive name can't manipulate the terminal, but pass
        // printable Unicode such as Cyrillic or CJK through unchanged.
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

fn display_archive_bytes(bytes: &[u8]) -> String {
    display_archive_text(String::from_utf8_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use super::display_archive_text;

    #[test]
    fn display_archive_text_keeps_unicode_and_escapes_controls() {
        assert_eq!(
            display_archive_text("ваапап/WinRAR.exe"),
            "ваапап/WinRAR.exe"
        );
        assert_eq!(
            display_archive_text("x\u{1b}]0;evil\u{7}"),
            "x\\u{1b}]0;evil\\u{7}"
        );
    }
}
