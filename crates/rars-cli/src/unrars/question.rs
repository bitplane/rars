//! What `x` and `e` ask about a file that is already there, in unrar's words.

use super::{shown_output, technical_time, unrar_text, write_stderr, Out, Overwrite};
use rars::extract_engine::{member_output_path, ExtractEngine};
use rars::filename::{native_bytes, native_string, NameRules};
use std::cell::Cell;
use std::io::{BufRead, Write};
use std::path::{is_separator, Component, Path};

/// Whether files already there are written over, as switches and answers
/// have it so far. "All" and "never" hold for every archive of the run.
pub(super) struct Question {
    terminal: bool,
    answer: Cell<Overwrite>,
    /// Members answers left out since [`Self::take_kept`].
    kept: Cell<usize>,
    stopped: Cell<Option<Stopped>>,
}

/// Why an answer ended the run.
#[derive(Clone, Copy)]
pub(super) enum Stopped {
    Quit,
    /// Nothing more can be read from stdin.
    Closed,
}

/// A member with something at its path.
pub(super) struct Member<'m> {
    pub(super) stored: &'m [u8],
    pub(super) size: u64,
    /// Whether directories are left out of the names members are written under.
    pub(super) flat: bool,
    /// Whether it may be written under another name.
    pub(super) may_rename: bool,
    pub(super) family: rars::ArchiveFamily,
}

impl Default for Question {
    fn default() -> Self {
        Self::new(Overwrite::Ask, false)
    }
}

impl Question {
    pub(super) fn new(overwrite: Overwrite, terminal: bool) -> Self {
        Self {
            terminal,
            answer: Cell::new(overwrite),
            kept: Cell::new(0),
            stopped: Cell::new(None),
        }
    }

    pub(super) fn answer(&self) -> Overwrite {
        self.answer.get()
    }

    pub(super) fn asks(&self) -> bool {
        self.terminal && self.answer() == Overwrite::Ask
    }

    pub(super) fn stopped(&self) -> Option<Stopped> {
        self.stopped.get()
    }

    pub(super) fn take_kept(&self) -> usize {
        self.kept.take()
    }

    /// `written`, perhaps under another name, once nothing is in its way or
    /// what is may be replaced; `None` where that stays. An error ends the
    /// run: see [`Self::stopped`].
    pub(super) fn settle(
        &self,
        state: &mut ExtractEngine<'_>,
        destination: &Path,
        member: Member<'_>,
        mut written: rars::ExtractedEntryMeta,
        out: Out,
    ) -> rars::Result<Option<rars::ExtractedEntryMeta>> {
        while self.answer() != Overwrite::Always {
            let Some(existing) = state.occupied(&written)? else {
                break;
            };
            if self.answer() == Overwrite::Never {
                self.kept.set(self.kept.get() + 1);
                return Ok(None);
            }
            describe(out, &existing, &member, &written);
            match self.choose(out, member.may_rename)? {
                b'y' => break,
                b'n' => {
                    self.kept.set(self.kept.get() + 1);
                    return Ok(None);
                }
                b'a' => self.answer.set(Overwrite::Always),
                b'e' => self.answer.set(Overwrite::Never),
                b'q' => return Err(self.stop(Stopped::Quit)),
                _ => {
                    out.progress(format_args!("Enter new name: "));
                    let name = self.read_line();
                    out.progress(format_args!("\n"));
                    let name = name?;
                    match renamed(&name, &existing, destination, &member, &written) {
                        Some(renamed) => written = renamed,
                        None => out.error(&format!("Cannot create {}", unrar_text(&name, true))),
                    }
                }
            }
        }
        Ok(Some(written))
    }

    /// The letter of an answer, asked for again until it is one of those offered.
    fn choose(&self, out: Out, may_rename: bool) -> rars::Result<u8> {
        let rename = if may_rename { "[R]ename, " } else { "" };
        loop {
            prompt(
                out,
                format_args!("\n[Y]es, [N]o, [A]ll, n[E]ver, {rename}[Q]uit "),
            );
            let letter = self.read_line()?.first().map(u8::to_ascii_lowercase);
            match letter {
                Some(letter @ (b'y' | b'n' | b'a' | b'e' | b'q')) => {
                    prompt(out, format_args!("\n"));
                    return Ok(letter);
                }
                Some(b'r') if may_rename => {
                    prompt(out, format_args!("\n"));
                    return Ok(b'r');
                }
                _ => {}
            }
        }
    }

    /// A line of stdin without its end.
    fn read_line(&self) -> rars::Result<Vec<u8>> {
        let line = crate::interrupt::wait_for(|| {
            let mut line = Vec::new();
            let read = std::io::stdin().lock().read_until(b'\n', &mut line);
            read.map(|_| line)
        });
        match line {
            Some(Ok(mut line)) if !line.is_empty() => {
                for end in *b"\n\r" {
                    line.pop_if(|last| *last == end);
                }
                Ok(line)
            }
            _ => Err(self.stop(Stopped::Closed)),
        }
    }

    fn stop(&self, stopped: Stopped) -> rars::Error {
        self.stopped.set(Some(stopped));
        std::io::Error::other("stopped at a question").into()
    }
}

/// Unlike other messages, `-idq` leaves these in.
fn prompt(out: Out, text: std::fmt::Arguments<'_>) {
    if !out.silent {
        write_stderr(text);
        let _ = std::io::stderr().flush();
    }
}

fn describe(out: Out, existing: &Path, member: &Member<'_>, written: &rars::ExtractedEntryMeta) {
    // Through a symlink, as unrar shows it, unless it leads nowhere.
    let metadata = std::fs::metadata(existing).or_else(|_| std::fs::symlink_metadata(existing));
    let size = metadata.as_ref().map_or(0, std::fs::Metadata::len);
    let modified = metadata
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| rars::Timestamp::try_from(time).ok());
    prompt(
        out,
        format_args!(
            "\nWould you like to replace the existing file {}\n\
             {size:>6} bytes, modified on {}\n\
             with a new one\n\
             {:>6} bytes, modified on {}\n",
            shown_output(member.stored, existing),
            minute(modified),
            member.size,
            minute(written.modified),
        ),
    );
}

/// A time to the minute.
fn minute(time: Option<rars::Timestamp>) -> String {
    let mut text = time
        .and_then(technical_time)
        .unwrap_or_else(|| "????-??-?? ??:??".to_string());
    text.truncate(16);
    text
}

/// `written` under the name typed for it: beside `existing`, unless it has a
/// directory, which is then looked up from the current one, as unrar does.
/// `None` for a name outside the destination, where unrar would write and
/// this engine never does, or one that would not be kept as it was typed.
fn renamed(
    name: &[u8],
    existing: &Path,
    destination: &Path,
    member: &Member<'_>,
    written: &rars::ExtractedEntryMeta,
) -> Option<rars::ExtractedEntryMeta> {
    let name = native_string(name).ok()?;
    if name.is_empty() || name.to_string_lossy().ends_with(is_separator) {
        return None;
    }
    let typed = Path::new(&name);
    let path = if typed.file_name() == Some(name.as_os_str()) {
        existing.with_file_name(&name)
    } else {
        typed.to_path_buf()
    };
    let root = std::path::absolute(Path::new(".").join(destination)).ok()?;
    let path = std::path::absolute(path).ok()?;
    let relative = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return None;
        };
        parts.push(native_bytes(part).ok()?);
    }
    if parts.is_empty() || (member.flat && parts.len() > 1) {
        return None;
    }
    let mut renamed = written.clone();
    renamed.name = parts.join(&b'/');
    renamed.name_is_unicode = true;
    let lands = member_output_path(&renamed, member.family, None, NameRules::host());
    let kept = matches!(&lands, Ok(Some((_, lands))) if lands == relative);
    kept.then_some(renamed)
}
