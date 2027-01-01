//! `unrars`: the part of unrar's command line that other programs call.
//!
//! The commands, switches, output lines and exit codes follow what callers
//! such as python-rarfile and SABnzbd send and parse, as observed from unrar
//! run as a black box. Like unrar, it accepts switches it does not know.

use crate::output::OverwritePolicy;
use crate::password::{error_is_password_class, Password};
use crate::stdout::{
    self, check as check_stdout, closed as stdout_closed, note_error as note_stdout_error,
};
use crate::stdout::{write as write_stdout, BROKEN_PIPE};
use crate::{display_text, interrupt, lock};
use rars::extract_engine::{
    restore_output_metadata, ExtractEngine, ExtractedOutput, OutputKind, Uncreated,
};
use rars::output_links::Settled;
use rars::{Archive, ErrorKind, Input, ReadOptions, VolumeStart};
use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use zeroize::Zeroizing;

mod progress;
use progress::{Counted, Opened, Progress};
mod question;
use question::{Question, Stopped};

// Exit codes, as unrar returns them.
const OK: i32 = 0;
const WARNING: i32 = 1;
const FATAL: i32 = 2;
const CHECKSUM: i32 = 3;
const MISSING_VOLUME: i32 = 6;
const USAGE: i32 = 7;
const CREATE: i32 = 9;
const NO_FILES: i32 = 10;
const BAD_PASSWORD: i32 = 11;
const READ_ERROR: i32 = 12;
const BAD_ARCHIVE: i32 = 13;
const QUIT: i32 = 255;

/// The exit code of a run that had `code` once another error gives `next`. unrar
/// exits with the last error's, but these don't replace every one before them.
fn exit_code(code: i32, next: i32) -> i32 {
    let kept = match next {
        OK => true,
        WARNING => code != OK,
        FATAL => code != OK && code != WARNING,
        CHECKSUM => code == MISSING_VOLUME || code == BAD_PASSWORD,
        _ => false,
    };
    if kept {
        code
    } else {
        next
    }
}

#[doc(hidden)]
pub fn unrars_main() {
    std::process::exit(unrars_run(std::env::args_os().skip(1)));
}

/// Runs `unrars` on `args`, which leave out the program name, and returns the
/// exit code where [`unrars_main`] exits with it. The Python package's
/// `unrars` command runs through this.
#[doc(hidden)]
pub fn unrars_run(args: impl IntoIterator<Item = OsString>) -> i32 {
    stdout::reset();
    let code = match parse(args) {
        Ok(Some(invocation)) => run(&invocation),
        Ok(None) => {
            write_stdout(format_args!("{}", usage()));
            OK
        }
        Err(Refused::Usage) => {
            write_stdout(format_args!("{}", usage()));
            USAGE
        }
        Err(Refused::Switch(switch)) => {
            write_stderr(format_args!(
                "ERROR: unrars does not support the -{} switch yet\n",
                String::from_utf8_lossy(&switch)
            ));
            USAGE
        }
    };
    if let Err(error) = std::io::stdout().flush() {
        note_stdout_error(&error);
    }
    if stdout_closed() {
        return BROKEN_PIPE;
    }
    code
}

/// Writes to stderr, quietly once stdout is gone, and never panicking.
fn write_stderr(text: std::fmt::Arguments<'_>) {
    if !stdout_closed() {
        let _ = std::io::stderr().lock().write_fmt(text);
    }
}

/// `p`'s output: stdout, which stops the run once its reader has gone.
struct PrintedMember;

impl Write for PrintedMember {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if stdout_closed() {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        std::io::stdout()
            .write(bytes)
            .inspect_err(note_stdout_error)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush().inspect_err(note_stdout_error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// `x` keeps stored paths; `e` writes every file straight into the destination.
    Extract {
        flat: bool,
    },
    Test,
    Print,
    List(ListStyle),
}

/// How `l` and its kin show an archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListStyle {
    /// `l`: attributes, size, date and name.
    Plain,
    /// `v`: packed size, ratio and checksum as well.
    Verbose,
    /// `lt`: a block of fields for each member; `lta` for service blocks too.
    Technical { all: bool },
    /// `lb`: names only.
    Bare,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Overwrite {
    /// See [`Question`]; without a terminal to ask on, existing files are kept.
    Ask,
    Always,
    Never,
    /// `-or`: write beside an existing file as `name(1).ext`.
    Rename,
}

#[derive(Debug, PartialEq)]
enum PasswordSwitch {
    /// Ask on a terminal if the archive needs one.
    Unset,
    Never,
    Prompt,
    Given(Password),
}

#[derive(Debug)]
struct Invocation {
    command: Command,
    overwrite: Overwrite,
    password: PasswordSwitch,
    /// `-inul`: no messages at all.
    silent: bool,
    /// `-idq`: errors only.
    quiet: bool,
    /// Off with `-idc`.
    banner: bool,
    /// Off with `-idd`.
    done: bool,
    /// Off with `-idp`: the running percentage on each member's line.
    percentages: bool,
    /// `-kb`: keep a damaged file with what could be read of it, written
    /// where it lands, and read past damaged headers.
    keep_broken: bool,
    /// `-ver`: older copies of a file kept by `rar -ver` are wanted too.
    versions: bool,
    /// `-vp`: ask before each later volume, and wait for the answer.
    pause_volumes: bool,
    /// `-v` with `l`: list every volume of a set, not only the one named.
    all_volumes: bool,
    /// `-n`: only members these masks select.
    include: Vec<Vec<u8>>,
    /// `-x`: never members these masks select.
    exclude: Vec<Vec<u8>>,
    /// `-ap`: members under this path in the archive are extracted without it.
    inside: Option<Vec<u8>>,
    /// `-ad`: extract into a directory named after the archive.
    archive_directory: bool,
    /// `-ol`, `-ola`, `-ol-`.
    symlinks: rars::SymlinkPolicy,
    /// `-om`, `-om1`, `-om-`: off unless asked for, as with unrar.
    mark_of_the_web: rars::MarkOfTheWeb,
    /// `-om=<list>`: only files these masks select are marked.
    marked: Vec<Vec<u8>>,
    /// `-ai`: set no file or directory modes.
    ignore_attributes: bool,
    /// `-ierr`: every message on stderr.
    stderr_only: bool,
    /// May hold `*` and `?`, matched against the files in its directory.
    archive: PathBuf,
    masks: Vec<Vec<u8>>,
    destination: PathBuf,
}

impl Invocation {
    /// Whether the masks, `-n` and `-x` select a member. As with unrar, `-ap`
    /// leaves out only the directory it names; members outside it are
    /// extracted where they are.
    fn selects(&self, name: &[u8], backslash: Backslash) -> bool {
        let name = &unrar_name(name, backslash);
        selected(&self.masks, name)
            && (self.include.is_empty() || selected(&self.include, name))
            && !(!self.exclude.is_empty() && selected(&self.exclude, name))
            && self
                .inside
                .as_ref()
                .is_none_or(|inside| strip_inside(inside, name).is_none_or(|rest| !rest.is_empty()))
    }

    /// The name a member is written under: without the `-ap` path.
    fn output_name<'n>(&self, name: &'n [u8]) -> &'n [u8] {
        self.inside
            .as_ref()
            .and_then(|inside| strip_inside(inside, name))
            .unwrap_or(name)
    }

    /// Where an archive's members go: the destination, and with `-ad` a
    /// directory named after the archive.
    fn destination_for(&self, archive: &Path) -> PathBuf {
        match archive.file_stem() {
            Some(stem) if self.archive_directory => self.destination.join(stem),
            _ => self.destination.clone(),
        }
    }
}

/// What of `name` follows the `-ap` path `inside`, when it is under it.
fn strip_inside<'n>(inside: &[u8], name: &'n [u8]) -> Option<&'n [u8]> {
    let separator = |byte: &u8| *byte == b'/' || *byte == b'\\';
    if name.len() < inside.len()
        || !name
            .iter()
            .zip(inside)
            .all(|(&left, &right)| left == right || (separator(&left) && right == b'/'))
    {
        return None;
    }
    match name.get(inside.len()) {
        None => Some(&name[name.len()..]),
        Some(byte) if separator(byte) => Some(&name[inside.len() + 1..]),
        Some(_) => None,
    }
}

/// Why a command line is refused.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// One unrar would refuse too.
    Usage,
    /// A switch that changes which files are written, or where, that unrars
    /// can't honour yet. Ignoring it would write what the caller asked not to.
    Switch(Vec<u8>),
}

impl From<()> for Refused {
    fn from((): ()) -> Self {
        Self::Usage
    }
}

/// Masks from a switch's argument: the mask itself, or `@` and a list file.
fn switch_masks(argument: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    match argument.strip_prefix(b"@") {
        Some(list) => read_mask_list(list),
        None if argument.is_empty() => Err(()),
        None => Ok(vec![argument.to_vec()]),
    }
}

/// `-om[-|1][=<list>]`, after the `om`: `-` marks nothing, `1` carries the
/// whole stream rather than the zone alone, and the list, separated by `;`,
/// limits marking to those extensions or, holding a wildcard, masks.
fn mark_switch(argument: &[u8]) -> Result<(rars::MarkOfTheWeb, Vec<Vec<u8>>), ()> {
    if argument == b"-" {
        return Ok((rars::MarkOfTheWeb::Off, Vec::new()));
    }
    let (policy, list) = match argument.strip_prefix(b"1") {
        Some(list) => (rars::MarkOfTheWeb::Everything, list),
        None => (rars::MarkOfTheWeb::Zone, argument),
    };
    let masks = match list {
        [] => Vec::new(),
        [b'=', list @ ..] => list
            .split(|&byte| byte == b';')
            .filter(|entry| !entry.is_empty())
            .map(|entry| match has_wildcard(entry) {
                true => entry.to_vec(),
                false => [b"*.", entry].concat(),
            })
            .collect(),
        _ => return Err(()),
    };
    Ok((policy, masks))
}

/// The masks in a list file, one to a line.
fn read_mask_list(list: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let list =
        std::fs::read(OsString::from(String::from_utf8_lossy(list).as_ref())).map_err(|_| ())?;
    Ok(list
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Switches unrars refuses rather than ignores: they filter by time, size,
/// attributes or freshness, rename what is written, or allow absolute paths.
fn refused_switch(lower: &[u8]) -> bool {
    matches!(lower, b"f" | b"u" | b"cl" | b"cu" | b"ad1" | b"ad2")
        || [&b"ta"[..], b"tb", b"tn", b"to", b"sl", b"sm", b"ep", b"e+"]
            .iter()
            .any(|prefix| lower.starts_with(prefix) && lower != b"ep")
        || (lower.starts_with(b"e") && lower.len() > 1 && lower[1].is_ascii_digit())
}

/// `Ok(None)` asks for the usage text.
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Invocation>, Refused> {
    let mut words = Vec::new();
    let mut switches = Vec::new();
    let mut switches_ended = false;
    for arg in args {
        let bytes = arg.as_encoded_bytes();
        if !switches_ended && bytes == b"--" {
            switches_ended = true;
        } else if !switches_ended && bytes.len() > 1 && bytes[0] == b'-' {
            switches.push(arg);
        } else {
            words.push(arg);
        }
    }
    let mut words = words.into_iter();
    let Some(command) = words.next() else {
        return Ok(None);
    };
    let command = match command.to_string_lossy().to_ascii_lowercase().as_str() {
        "x" => Command::Extract { flat: false },
        "e" => Command::Extract { flat: true },
        "t" => Command::Test,
        "p" => Command::Print,
        "l" => Command::List(ListStyle::Plain),
        "v" => Command::List(ListStyle::Verbose),
        "lt" | "vt" => Command::List(ListStyle::Technical { all: false }),
        "lta" | "vta" => Command::List(ListStyle::Technical { all: true }),
        "lb" | "vb" => Command::List(ListStyle::Bare),
        _ => return Err(Refused::Usage),
    };
    let mut invocation = Invocation {
        command,
        overwrite: Overwrite::Ask,
        password: PasswordSwitch::Unset,
        silent: false,
        quiet: false,
        banner: true,
        done: true,
        percentages: true,
        keep_broken: false,
        versions: false,
        pause_volumes: false,
        all_volumes: false,
        include: Vec::new(),
        exclude: Vec::new(),
        inside: None,
        archive_directory: false,
        symlinks: rars::SymlinkPolicy::Inside,
        mark_of_the_web: rars::MarkOfTheWeb::Off,
        marked: Vec::new(),
        ignore_attributes: false,
        stderr_only: false,
        archive: PathBuf::from(words.next().ok_or(())?),
        masks: Vec::new(),
        destination: PathBuf::new(),
    };
    let mut rest: Vec<OsString> = words.collect();
    // The last word is where to extract to if it ends in a separator, or,
    // extracting, if it names a directory that is already there.
    let extracting = matches!(command, Command::Extract { .. });
    if let Some(destination) =
        rest.pop_if(|word| ends_with_separator(word) || (extracting && Path::new(word).is_dir()))
    {
        invocation.destination = PathBuf::from(destination);
    }
    for word in rest {
        match word.as_encoded_bytes().strip_prefix(b"@") {
            Some(list) => invocation.masks.extend(read_mask_list(list)?),
            None => invocation.masks.push(word.as_encoded_bytes().to_vec()),
        }
    }
    let mut help = false;
    for switch in switches {
        let raw = &switch.as_encoded_bytes()[1..];
        let lower = raw.to_ascii_lowercase();
        match lower.as_slice() {
            b"?" => help = true,
            b"y" if invocation.overwrite == Overwrite::Ask => {
                invocation.overwrite = Overwrite::Always
            }
            b"o+" => invocation.overwrite = Overwrite::Always,
            b"o-" => invocation.overwrite = Overwrite::Never,
            b"or" => invocation.overwrite = Overwrite::Rename,
            b"p-" => invocation.password = PasswordSwitch::Never,
            b"p" => invocation.password = PasswordSwitch::Prompt,
            b"inul" => invocation.silent = true,
            b"kb" => invocation.keep_broken = true,
            b"vp" => invocation.pause_volumes = true,
            b"v" => invocation.all_volumes = true,
            b"ad" => invocation.archive_directory = true,
            b"ep" => {
                if let Command::Extract { flat } = &mut invocation.command {
                    *flat = true;
                }
            }
            b"ol" => invocation.symlinks = rars::SymlinkPolicy::Inside,
            b"ola" => invocation.symlinks = rars::SymlinkPolicy::All,
            b"ol-" => invocation.symlinks = rars::SymlinkPolicy::Skip,
            b"ai" => invocation.ignore_attributes = true,
            b"ierr" => invocation.stderr_only = true,
            _ if refused_switch(&lower) => return Err(Refused::Switch(raw.to_vec())),
            _ if lower.starts_with(b"om") => {
                (invocation.mark_of_the_web, invocation.marked) = mark_switch(&raw[2..])?;
            }
            // Masks and paths keep their case.
            _ if lower.starts_with(b"x") => invocation.exclude.extend(switch_masks(&raw[1..])?),
            _ if lower.starts_with(b"n") => invocation.include.extend(switch_masks(&raw[1..])?),
            _ if lower.starts_with(b"ap") => {
                let mut inside: Vec<u8> = raw[2..]
                    .iter()
                    .map(|&byte| if byte == b'\\' { b'/' } else { byte })
                    .collect();
                while inside.ends_with(b"/") {
                    inside.pop();
                }
                // A path in the archive, whether or not it starts at its root.
                let start = inside.iter().take_while(|&&byte| byte == b'/').count();
                inside.drain(..start);
                invocation.inside = (!inside.is_empty()).then_some(inside);
            }
            _ if lower.starts_with(b"op") && raw.len() > 2 => {
                invocation.destination =
                    PathBuf::from(OsString::from(String::from_utf8_lossy(&raw[2..]).as_ref()));
            }
            _ if lower.starts_with(b"ver") => invocation.versions = true,
            _ if lower.starts_with(b"id") => {
                for flag in &lower[2..] {
                    match flag {
                        b'c' => invocation.banner = false,
                        b'd' => invocation.done = false,
                        b'p' => invocation.percentages = false,
                        b'q' => invocation.quiet = true,
                        _ => {}
                    }
                }
            }
            // The password keeps its case.
            _ if lower.starts_with(b"p") => {
                invocation.password = PasswordSwitch::Given(Zeroizing::new(raw[1..].to_vec()));
            }
            _ => {}
        }
    }
    if help {
        return Ok(None);
    }
    Ok(Some(invocation))
}

fn ends_with_separator(word: &OsString) -> bool {
    let bytes = word.as_encoded_bytes();
    bytes.ends_with(b"/") || (cfg!(windows) && bytes.ends_with(b"\\"))
}

fn usage() -> String {
    format!(
        "{}\
Usage: unrars <command> [-<switch>...] <archive> [<files>...] [@<listfile>...] [<path_to_extract/>]

Commands
  x       Extract with full paths
  e       Extract into the destination, without paths
  t       Test archive files
  p       Print files to stdout
  l, v    List archive contents (v includes packed size, ratio and checksum)
  lb, vb  List bare member names
  lt, vt  List technical details for each member
  lta, vta  Include service blocks in the technical listing

Switches
  -?      Show this help
  -o+     Overwrite existing files
  -o-     Keep existing files
  -or     Rename extracted files that would overwrite
  -y      Overwrite existing files unless -o- or -or was given
          With none of these, ask about each file already there, or keep
          them all if stdin is not a terminal
  -p<pwd> Use this password; -p- for none; -p alone to be asked
  -kb     Keep broken extracted files
  -ver    Extract older file versions too
  -v      List volumes starting at the named volume
  -vp     Ask before each later volume, and wait for the answer on stdin
  -x<f>   Exclude files matching <f>; -x@<list> for a list of masks
  -n<f>   Include only files matching <f>; -n@<list> for a list of masks
  -ap<p>  Extract files under <p> in the archive without it
  -ad     Extract into a directory named after the archive
  -ep     Extract without paths, as e does
  -op<p>  Extract into <p>
  -ol     Make symbolic links that stay inside the output; skip the rest
  -ola    Make every symbolic link as stored; nothing is written through one
  -ol-    Leave symbolic links out
  -om     Mark extracted files with the archive's Mark of the Web zone, or on
          macOS its quarantine;
          -om1 with the whole stream; -om=<ext;mask...> only those files;
          -om- not at all, the default
  -ai     Ignore file attributes: set no file or directory modes
  -ierr   Send all messages to stderr
  -inul   No messages
  -idq    Errors only; -idc no banner; -idd no closing \"All OK\";
          -idp no percentages
  --      End of switches

Switches that filter by time, size, attributes or freshness (-ta, -tb, -tn,
-to, -sl, -sm, -e+, -e<number>, -f, -u), change names (-cl, -cu) or change
paths (-ad1, -ad2, -ep1 to -ep4) are refused. Other unrar switches
are accepted and ignored.
",
        banner()
    )
}

fn banner() -> String {
    format!(
        "\nUNRARS {} (rars, Apache-2.0) https://github.com/bitplane/rars\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Where messages go: unrar puts progress on stdout and errors on stderr,
/// or everything on stderr with `-ierr`.
#[derive(Clone, Copy)]
struct Out {
    silent: bool,
    quiet: bool,
    stderr_only: bool,
}

impl Out {
    fn info(self, line: &str) {
        if !self.silent && !self.quiet {
            self.print(format_args!("{line}\n"));
        }
    }

    /// Listings and the banner, which `-idq` leaves alone.
    fn print(self, text: std::fmt::Arguments<'_>) {
        if self.stderr_only {
            write_stderr(text);
        } else {
            write_stdout(text);
        }
    }

    fn error(self, line: &str) {
        if !self.silent {
            write_stderr(format_args!("{line}\n"));
        }
    }

    /// The blank line unrar leaves after some errors: on stdout, unless
    /// `-idq`, `-ierr` or `p` keeps stdout free of messages.
    fn end_error(self, command: Command) {
        if self.silent {
            return;
        }
        if self.quiet || self.stderr_only || command == Command::Print {
            write_stderr(format_args!("\n"));
        } else {
            write_stdout(format_args!("\n"));
        }
    }

    /// Part of a member's line, shown at once rather than when the line ends.
    fn progress(self, text: std::fmt::Arguments<'_>) {
        if self.silent || self.quiet {
            return;
        }
        self.print(text);
        if !self.stderr_only {
            if let Err(error) = std::io::stdout().flush() {
                note_stdout_error(&error);
            }
        }
    }
}

/// What a run has come to, over every archive it read.
#[derive(Default)]
struct Tally {
    /// The errors unrar counts in its closing "Total errors" line.
    errors: usize,
    /// The exit code, as [`exit_code`] settles it.
    code: i32,
    /// Archives that had members to work on.
    worked: usize,
    /// Stdin closed while unrar would still be asking on it: the run stops.
    aborted: bool,
    /// Files named as archives that unrar finds no archive in.
    refused: usize,
    /// The errors of archives none of whose files could be created.
    uncreated: usize,
    /// The errors of sets with a volume missing and nothing to work on.
    idle: usize,
    /// Archives unrar has nothing to work on in, for a main header it can't
    /// read or a missing volume before them.
    unreadable: usize,
    /// The run reads more than one archive, so a listing passes over files
    /// that aren't archives without a word.
    several: bool,
    /// What the run has been told about files already there.
    question: Question,
}

impl Tally {
    /// Stops the run because stdin closed while asking on it, as unrar does.
    /// `gap` is the blank lines unrar leaves before saying so.
    fn abort(&mut self, out: Out, gap: &str) {
        self.stop(out, "Read error in the file stdin", READ_ERROR, gap);
    }

    /// Stops the run as the caller asked. An error or warning before it still
    /// gives the exit code.
    fn quit(&mut self, out: Out) {
        out.info("Program aborted");
        if self.code == OK {
            self.code = QUIT;
        }
        self.aborted = true;
    }

    /// Stops the run on `error`, as unrar does on a later volume it finds
    /// no archive in.
    fn stop(&mut self, out: Out, error: &str, code: i32, gap: &str) {
        out.error(error);
        out.info(&format!("{gap}Program aborted"));
        self.fail(code);
        self.aborted = true;
    }

    /// A file named as an archive that unrar finds no archive in, named
    /// `path`: a listing says so, unless it lists several archives. Anything
    /// else counts it a bad archive if its extension is `.rar`, and
    /// otherwise says so as a listing does and passes over it, so that with
    /// nothing else to work on the run has no files to extract.
    /// `announced` is whether the volume named before it already has its
    /// line out, which ends with the blank line unrar would leave here.
    fn refuse(&mut self, command: Command, out: Out, path: &Path, announced: bool) {
        let not_archive = || format!("\n{} is not RAR archive", shown(path));
        match command {
            Command::List(style) if style == ListStyle::Bare || self.several => {
                self.refused += 1;
            }
            Command::List(_) => {
                self.refused += 1;
                out.info(&not_archive());
            }
            Command::Print if !named_rar(path) => {}
            _ if !named_rar(path) => out.info(&not_archive()),
            _ => {
                self.refused += 1;
                out.error(&format!("\nERROR: Bad archive {}", shown(path)));
                if !(announced && matches!(command, Command::Extract { .. } | Command::Test)) {
                    out.end_error(command);
                }
                self.fail(BAD_ARCHIVE);
            }
        }
    }

    fn fail(&mut self, code: i32) {
        self.code = exit_code(self.code, code);
    }
}

fn run(invocation: &Invocation) -> i32 {
    let out = Out {
        silent: invocation.silent,
        quiet: invocation.quiet,
        stderr_only: invocation.stderr_only,
    };
    let quiet_command = matches!(
        invocation.command,
        Command::List(ListStyle::Bare) | Command::Print
    );
    if invocation.banner && !quiet_command && !out.silent && !out.quiet {
        out.print(format_args!("{}", banner()));
    }
    let opener = Opener::new();
    match &invocation.password {
        PasswordSwitch::Given(password) => opener.passwords.add(password.clone()),
        PasswordSwitch::Prompt => match prompt_password(None) {
            Some(password) => opener.passwords.add(password),
            None => {
                out.error("Read error in the file stdin");
                return READ_ERROR;
            }
        },
        PasswordSwitch::Unset | PasswordSwitch::Never => {}
    }
    let paths = archive_paths(&invocation.archive);
    let listing = matches!(invocation.command, Command::List(_));
    if paths.is_empty() {
        // A wildcard that matches nothing: a listing has nothing to say.
        if listing {
            if invocation.command != Command::List(ListStyle::Bare) {
                out.info("");
            }
            return OK;
        }
        if invocation.command != Command::Print {
            out.end_error(invocation.command);
        }
    }
    let mut tally = Tally {
        several: paths.len() > 1,
        question: Question::new(invocation.overwrite, std::io::stdin().is_terminal()),
        ..Tally::default()
    };
    // Volumes already read as part of a set an earlier archive started.
    let mut read = HashSet::new();
    for path in paths {
        if stdout_closed() {
            return BROKEN_PIPE;
        }
        if !read.contains(&path) {
            run_archive(invocation, out, &path, &opener, &mut tally, &mut read);
        }
        if tally.aborted {
            break;
        }
    }
    if stdout_closed() {
        return BROKEN_PIPE;
    }
    if tally.aborted {
        return tally.code;
    }
    // unrar counts a bad archive, files it couldn't create, or a volume missing
    // where there was nothing to do, as errors only once another archive had
    // something to work on.
    let errors = tally.errors
        + if listing || tally.worked == 0 {
            0
        } else {
            tally.refused + tally.uncreated + tally.idle
        };
    // `p` keeps stdout for the members' data, and unrar doesn't count
    // errors there.
    if errors > 0 && invocation.command != Command::Print {
        out.info(&format!("Total errors: {errors}"));
    }
    let no_files = |out: Out| {
        if !listing && invocation.command != Command::Print {
            out.info("No files to extract");
        }
    };
    if tally.code != OK {
        let unreadable = tally.unreadable + tally.uncreated;
        if tally.worked == 0 && (tally.refused > 0 || (unreadable > 0 && !listing)) {
            no_files(out);
        }
        return tally.code;
    }
    if tally.worked == 0 && !(listing && tally.refused > 0) {
        no_files(out);
        return NO_FILES;
    }
    if invocation.done && matches!(invocation.command, Command::Extract { .. } | Command::Test) {
        out.info("All OK");
    }
    OK
}

/// Lists, extracts, tests or prints one archive, or the volume set it starts.
fn run_archive(
    invocation: &Invocation,
    out: Out,
    path: &Path,
    opener: &Opener,
    tally: &mut Tally,
    read: &mut HashSet<PathBuf>,
) {
    let may_ask = invocation.password == PasswordSwitch::Unset;
    let mut path = path.to_path_buf();
    let opened = open_archive(out, &path, opener, may_ask);
    if let Ok(result) = &opened {
        if let Some((signature, main)) = unreadable_main(&path, result) {
            return report_unreadable_main(invocation.command, out, &path, signature, &main, tally);
        }
        if let Some((signature, main)) = rar13_main(&path, result) {
            return report_rar13_main(invocation.command, out, &path, signature, &main, tally);
        }
    }
    let mut archive = match opened {
        Err(StdinClosed) => return tally.abort(out, "\n\n"),
        Ok(Ok(archive)) => archive,
        Ok(Err(error)) if not_rar(&error) => {
            return tally.refuse(invocation.command, out, &path, false)
        }
        Ok(Err(error)) if error.kind() == ErrorKind::Io => {
            out.error(&format!("\nCannot open {}", shown(&path)));
            // unrar ends the reason's line with the blank line it leaves
            // after an error, which a bare listing leaves out.
            if !out.silent {
                write_stderr(format_args!("{}", io_reason(&error)));
            }
            if invocation.command != Command::List(ListStyle::Bare) {
                out.end_error(invocation.command);
            }
            return;
        }
        Ok(Err(error)) => {
            if let Some(code) = report_open_failure(out, &path, &error) {
                tally.fail(code);
            }
            let listing =
                matches!(invocation.command, Command::List(style) if style != ListStyle::Bare);
            if listing && headers_locked(&error) {
                list_locked_headers(out, &path);
            }
            return;
        }
    };
    let listing = matches!(invocation.command, Command::List { .. });
    // Named by a volume that starts inside a member, a set is read from its
    // first volume; one that starts with a whole member is read from there,
    // both as unrar does.
    if !listing && archive.is_volume() && cut_start(&archive).is_some() {
        if let Some(first) = rars::volume_name::find_first(&path) {
            match open_archive(out, &first, opener, may_ask) {
                Err(StdinClosed) => return tally.abort(out, "\n\n"),
                Ok(Ok(first_archive)) if first_archive.is_first_volume() != Some(false) => {
                    // unrar names the volume it was given before going back.
                    match invocation.command {
                        Command::Extract { .. } => {
                            out.info(&format!("\nExtracting from {}", shown(&path)));
                        }
                        Command::Test => out.info(&format!("\nTesting archive {}", shown(&path))),
                        _ => {}
                    }
                    read.insert(path);
                    path = first;
                    archive = first_archive;
                }
                Ok(Err(error)) if not_rar(&error) => {
                    announce(out, invocation.command, &path);
                    return tally.refuse(invocation.command, out, &first, true);
                }
                _ => {}
            }
        }
    }
    let path = path.as_path();
    // The archive comment, then the first volume's line, come before any
    // password prompt for a member, as unrar prints them.
    if invocation.command != Command::List(ListStyle::Bare)
        && report_comment(invocation, out, path, &archive)
    {
        // A listing doesn't count its errors.
        tally.errors += usize::from(!listing);
        tally.fail(CHECKSUM);
    }
    if !listing {
        announce(out, invocation.command, path);
    }
    // Without the volume before, unrar passes over the member this one starts
    // inside, and goes on with the rest.
    let cut = (!listing).then(|| cut_start(&archive)).flatten();
    let cut_goes_on = cut.as_ref().is_some_and(|meta| meta.is_split_after);
    let passed = usize::from(cut.is_some());
    let cut = cut.filter(|meta| invocation.selects(&meta.name, Backslash::of_meta(meta)));
    if let Some(meta) = &cut {
        out.error(&passed_over_line(meta));
        tally.fail(MISSING_VOLUME);
    }
    if may_ask && !listing && opener.passwords.last().is_none() {
        // With no other member here, its password is the one the rest need.
        let skipped = if cut_goes_on { 0 } else { passed };
        let mut metas = member_refs(&archive)
            .skip(skipped)
            .map(|member| member.to_owned().meta);
        let locked = metas.find(|meta| {
            meta.is_encrypted && invocation.selects(&meta.name, Backslash::of_meta(meta))
        });
        if let Some(meta) = locked {
            let name = display_name(&meta.name, Backslash::of_meta(&meta));
            if let Some(typed) = prompt_password(Some(&name)) {
                opener.passwords.add(typed);
            }
            // unrar asks again while the password fails the member's check.
            let file = archive
                .as_rar50()
                .and_then(|archive| archive.files().find(|file| file.name == meta.name));
            while let (Some(given), Some(file)) = (opener.passwords.last(), file) {
                if file.password_matches(given).ok().flatten() != Some(false) {
                    break;
                }
                incorrect_password(out);
                let Some(typed) = prompt_password(Some(&name)) else {
                    return tally.abort(out, "\n");
                };
                opener.passwords.add(typed);
            }
        }
    }
    match invocation.command {
        Command::List(style) => {
            list_volumes(invocation, out, path, archive, opener, style, tally);
            tally.worked += 1;
        }
        _ => {
            let worked = tally.worked;
            let passed_over = run_members(invocation, out, path, &archive, opener, tally, read);
            let warned = cut.is_some() || passed_over;
            // unrar doesn't count the warning where it had nothing else to do.
            if warned && tally.worked > worked {
                tally.errors += 1;
            } else if warned {
                tally.unreadable += 1;
                tally.idle += 1;
            }
        }
    }
}

/// The archives a name stands for. Like unrar, `*` and `?` in its file name
/// are matched against the files in its directory, so a quoted `*.rar`
/// reads every archive there. A pattern without an extension gets `.rar`,
/// so `*` alone is `*.rar`.
fn archive_paths(archive: &Path) -> Vec<PathBuf> {
    let path = archive_path(archive);
    let pattern = match path.file_name() {
        Some(name) if !path.exists() && has_wildcard(name.as_encoded_bytes()) => {
            name.as_encoded_bytes()
        }
        _ => return vec![path],
    };
    let dir = archive.parent().filter(|dir| !dir.as_os_str().is_empty());
    let Ok(entries) = std::fs::read_dir(dir.unwrap_or(Path::new("."))) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| wildcard(pattern, entry.file_name().as_encoded_bytes()))
        .map(|entry| match dir {
            Some(dir) => dir.join(entry.file_name()),
            None => PathBuf::from(entry.file_name()),
        })
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found
}

fn has_wildcard(text: &[u8]) -> bool {
    text.iter().any(|&byte| byte == b'*' || byte == b'?')
}

/// Whether `path`'s extension is `.rar`, in any case.
fn named_rar(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("rar"))
}

/// unrar adds `.rar` to an archive named without an extension.
fn archive_path(archive: &Path) -> PathBuf {
    if !archive.exists() && archive.extension().is_none() {
        let mut with_extension = archive.as_os_str().to_os_string();
        with_extension.push(".rar");
        return PathBuf::from(with_extension);
    }
    archive.to_path_buf()
}

/// Asks for a password, for `name` if given, as unrar does: on a terminal
/// without echo, otherwise from a line of stdin, so a caller can pipe it in.
fn prompt_password(name: Option<&str>) -> Option<Password> {
    let prompt = match name {
        Some(name) => format!("\nEnter password (will not be echoed) for {name}: "),
        None => "\nEnter password (will not be echoed): ".to_string(),
    };
    if std::io::stdin().is_terminal() {
        let line = rpassword::prompt_password(prompt).ok()?;
        return Some(Zeroizing::new(line.into_bytes()));
    }
    write_stderr(format_args!("{prompt}"));
    let _ = std::io::stderr().flush();
    let mut line = Zeroizing::new(String::new());
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            let password = line.trim_end_matches(['\n', '\r']);
            Some(Zeroizing::new(password.as_bytes().to_vec()))
        }
    }
}

/// Whether testing or extracting reads past damage: always where `-kb` keeps
/// what it reads, and where the archive, or a volume after it, may be
/// damaged. Members are then read one at a time, so an archive that parsed
/// clean is read without it.
fn salvaging(invocation: &Invocation, archive: &Archive<'_>) -> bool {
    invocation.keep_broken
        || archive.is_volume()
        || truncation(archive).is_some()
        || !header_damage(archive).is_empty()
}

/// Opens the files of a run, each by itself.
struct Opener {
    /// Its clones share keys, so that a set derives each once.
    options: ReadOptions<'static>,
    passwords: Passwords,
}

/// The last is in use; the others stay, as what was opened with them borrows them.
#[derive(Default)]
struct Passwords(OnceLock<Box<(Password, Passwords)>>);

impl Passwords {
    fn add(&self, password: Password) {
        match self.0.get() {
            Some(given) => given.1.add(password),
            None => {
                self.0.get_or_init(|| Box::new((password, Self::default())));
            }
        }
    }

    fn last(&self) -> Option<&[u8]> {
        let (password, later) = &**self.0.get()?;
        later.last().or(Some(password.as_slice()))
    }
}

impl Opener {
    fn new() -> Self {
        Self {
            options: ReadOptions::new()
                .salvage(true)
                .start(VolumeStart::OnlyThis),
            passwords: Passwords::default(),
        }
    }

    /// Reads an archive or volume, as unrar does, for whatever it still holds:
    /// past damaged headers, and up to where a cut file ends.
    ///
    /// An archive past an SFX stub where unrar doesn't look for one is refused
    /// as not an archive, as unrar refuses it.
    fn open(&self, path: &Path) -> rars::Result<Archive<'_>> {
        let options = self.unlocked(self.options.clone());
        let result = Archive::open_with_options(path, options);
        let found = match &result {
            Ok(archive) => Some((archive.family(), archive.sfx_offset())),
            Err(error) if error.kind() == ErrorKind::Io || not_rar(error) => None,
            Err(_) => archive_signature(path).map(|found| (found.family, found.offset)),
        };
        match found {
            Some((family, offset)) if !unrar_finds(path, family, offset) => {
                Err(rars::Error::UnsupportedSignature)
            }
            _ => result,
        }
    }

    fn unlocked<'p>(&'p self, options: ReadOptions<'p>) -> ReadOptions<'p> {
        match self.passwords.last() {
            Some(password) => options.password(password),
            None => options,
        }
    }
}

/// Includes the members that the file has only part of, which [`Archive::members`] leaves out.
fn member_refs<'a>(
    archive: &'a Archive<'_>,
) -> impl Iterator<Item = rars::ArchiveMemberRef<'a>> + 'a {
    let rar13 = archive.as_rar13().into_iter();
    let rar15_40 = archive.as_rar15_40().into_iter();
    let rar50 = archive.as_rar50().into_iter();
    rar13
        .flat_map(|archive| archive.entries.iter().map(rars::ArchiveMemberRef::Rar13))
        .chain(rar15_40.flat_map(|archive| archive.files().map(rars::ArchiveMemberRef::Rar15To40)))
        .chain(rar50.flat_map(|archive| archive.files().map(rars::ArchiveMemberRef::Rar50Plus)))
}

/// The member that a volume starts inside, if it does.
fn cut_start(archive: &Archive<'_>) -> Option<rars::ArchiveMemberMeta> {
    let first = member_refs(archive).next()?.to_owned().meta;
    first.is_split_before.then_some(first)
}

fn passed_over_line(meta: &rars::ArchiveMemberMeta) -> String {
    let name = display_name(&meta.name, Backslash::of_meta(meta));
    format!("\nWARNING: You need to start extraction from a previous volume to unpack {name}")
}

/// Only a later volume can fail to give it, and [`Opener`] opens each alone.
fn truncation(archive: &Archive<'_>) -> Option<rars::Truncation> {
    let (_, truncation) = archive.truncation().ok()??;
    Some(truncation)
}

fn header_damage(archive: &Archive<'_>) -> Vec<rars::HeaderDamage> {
    let damage = archive.header_damage().unwrap_or_default();
    damage.into_iter().map(|(_, damage)| damage).collect()
}

/// Stdin closed while asking again for a password.
struct StdinClosed;

/// Opens an archive, asking for the password its headers need if it may, and
/// asking again, as unrar does, while the password given is wrong.
fn open_archive<'p>(
    out: Out,
    path: &Path,
    opener: &'p Opener,
    may_ask: bool,
) -> Result<rars::Result<Archive<'p>>, StdinClosed> {
    let none_given = opener.passwords.last().is_none();
    match opener.open(path) {
        Err(error) if may_ask && none_given && error_is_password_class(&error) => {
            let name = path.as_os_str().to_string_lossy();
            let Some(typed) = prompt_password(Some(&name)) else {
                return Ok(Err(error));
            };
            opener.passwords.add(typed);
            loop {
                match opener.open(path) {
                    Err(error) if error.kind() == ErrorKind::BadPassword => {
                        incorrect_password(out);
                        let typed = prompt_password(Some(&name)).ok_or(StdinClosed)?;
                        opener.passwords.add(typed);
                    }
                    result => return Ok(result),
                }
            }
        }
        result => Ok(result),
    }
}

/// What unrar says before asking again for a password that was wrong.
fn incorrect_password(out: Out) {
    if !out.silent {
        write_stderr(format_args!("\nThe specified password is incorrect."));
    }
}

/// Whether unrar finds the archive where rars found its signature. Past a
/// stub, unrar looks only from offset 7 to 4 MiB - 9, where the signature
/// must end; there it takes a RAR 1.3 signature only at the start, where
/// the stub has `RSFX` at offset 28, or anywhere in a file of at most 38
/// bytes.
fn unrar_finds(path: &Path, family: rars::ArchiveFamily, offset: usize) -> bool {
    const FIRST: usize = 7;
    const END: usize = 4 * 1024 * 1024 - 9;
    if offset == 0 {
        return true;
    }
    // unrar matches the 7 bytes RAR 1.5-4 and RAR 5 signatures share.
    let length = match family {
        rars::ArchiveFamily::Rar13 => 4,
        _ => 7,
    };
    if offset < FIRST || offset + length > END {
        return false;
    }
    family != rars::ArchiveFamily::Rar13
        || offset == FIRST
        || rsfx_marked(path)
        || std::fs::metadata(path).is_ok_and(|metadata| metadata.len() <= 38)
}

/// Whether a RAR 1.3 SFX stub carries `RSFX` at offset 28.
fn rsfx_marked(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut mark = [0; 4];
    std::fs::File::open(path)
        .and_then(|mut file| {
            file.seek(SeekFrom::Start(28))?;
            file.read_exact(&mut mark)
        })
        .is_ok_and(|()| &mark == b"RSFX")
}

/// An error that means unrar would find no archive in the file.
fn not_rar(error: &rars::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnsupportedFormat | ErrorKind::InvalidArchive
    )
}

/// Reports an archive that could not be opened, for a reason other than
/// [`not_rar`], returning the exit code it fails the run with: `None` when
/// it only has no files to give.
fn report_open_failure(out: Out, path: &Path, error: &rars::Error) -> Option<i32> {
    match error.kind() {
        ErrorKind::Io => {
            out.error(&format!("Cannot open {}", shown(path)));
            out.error(&io_reason(error));
            None
        }
        // RAR 1.5-4 headers carry no password check, so unrar can't tell a
        // wrong password from damage.
        _ if headers_locked(error)
            && archive_signature(path).map(|signature| signature.family)
                == Some(rars::ArchiveFamily::Rar15To40) =>
        {
            out.error(&format!(
                "Checksum error in the encrypted file {}. Corrupt file or wrong password.",
                shown(path)
            ));
            Some(CHECKSUM)
        }
        ErrorKind::PasswordRequired | ErrorKind::BadPassword => {
            out.error(&format!("Incorrect password for {}", shown(path)));
            Some(BAD_PASSWORD)
        }
        _ => {
            out.error(&format!("ERROR: {error}"));
            Some(FATAL)
        }
    }
}

/// Whether an archive's headers are encrypted and the password given doesn't open them.
fn headers_locked(error: &rars::Error) -> bool {
    use rars::crypto::rar30::Error::NonUtf8Password;
    // To unrar, a password that isn't UTF-8 is a wrong one like any other.
    error_is_password_class(error)
        || matches!(
            error.root_cause(),
            rars::Error::Rar30Crypto(NonUtf8Password)
        )
}

/// An I/O error's message without Rust's "(os error N)" suffix, as unrar prints it.
fn io_reason(error: &rars::Error) -> String {
    let text = match error.root_cause() {
        rars::Error::Io(io) => io.source().to_string(),
        other => other.to_string(),
    };
    match text.find(" (os error") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}

/// What a listing's members add up to.
#[derive(Clone, Copy, Default)]
struct Totals {
    size: u64,
    packed: u64,
    count: usize,
    /// Every member listed, continued from an earlier volume or not.
    rows: usize,
}

impl Totals {
    fn add(&mut self, other: Self) {
        self.size += other.size;
        self.packed += other.packed;
        self.count += other.count;
        self.rows += other.rows;
    }
}

/// Lists an archive and, with `-v`, each later volume of its set in turn,
/// then their grand total.
fn list_volumes(
    invocation: &Invocation,
    out: Out,
    path: &Path,
    archive: Archive<'_>,
    opener: &Opener,
    style: ListStyle,
    tally: &mut Tally,
) {
    let mut totals = Totals::default();
    let mut listed = 0;
    let mut next = Some((path.to_path_buf(), archive.clone()));
    while let Some((volume_path, volume)) = next.take() {
        if report_header_damage(out, &volume) > 0 {
            tally.fail(CHECKSUM);
        }
        totals.add(list(invocation, out, &volume_path, &volume, style));
        listed += 1;
        if report_truncation(out, volume.family(), truncation(&volume).as_ref()) {
            tally.fail(WARNING);
        }
        if !invocation.all_volumes || !volume.is_volume() {
            break;
        }
        let Some(later) = later_volume(&archive, path, listed).filter(|later| later.is_file())
        else {
            break;
        };
        match opener.open(&later) {
            Ok(volume) => next = Some((later, volume)),
            Err(error) if not_rar(&error) => {
                let error = format!("\nERROR: Bad archive {}", shown(&later));
                return tally.stop(out, &error, BAD_ARCHIVE, "\n");
            }
            Err(error) => {
                if let Some(code) = report_open_failure(out, &later, &error) {
                    tally.fail(code);
                }
            }
        }
    }
    // unrar sets the grand total one column left of each volume's.
    if invocation.all_volumes && totals.rows > 0 {
        match style {
            ListStyle::Plain => {
                out.print(format_args!("{:>21}{:>21}\n", totals.size, totals.count));
            }
            ListStyle::Verbose => out.print(format_args!(
                "{:>21} {:>10} {:>4}{:>31}\n",
                totals.size,
                totals.packed,
                ratio(totals.size, totals.packed),
                totals.count
            )),
            ListStyle::Technical { .. } | ListStyle::Bare => {}
        }
    }
    if !matches!(style, ListStyle::Bare | ListStyle::Technical { .. }) {
        out.print(format_args!("\n"));
    }
}

/// Shows the archive comment, which `p` only checks, or says it is corrupt.
/// Returns whether that counts as an error.
fn report_comment(invocation: &Invocation, out: Out, path: &Path, archive: &Archive<'_>) -> bool {
    let error = match comment_text(path, archive) {
        Ok(comment) => {
            match (invocation.command, comment) {
                (Command::Print, _) | (_, None) => {}
                (Command::List(_), Some(comment)) => {
                    out.print(format_args!("\nArchive comment:\n{comment}\n"));
                }
                (_, Some(comment)) => out.info(&format!("\nArchive comment:\n{comment}")),
            }
            return false;
        }
        Err(error) => error,
    };
    // unrar calls a comment it has no password for corrupt too, but counts no
    // error for it, unless `-p-` said there is none.
    let counted =
        error.kind() != ErrorKind::PasswordRequired || invocation.password == PasswordSwitch::Never;
    // A comment from before RAR 3 is part of the main header, not a block.
    let in_header = archive.as_rar15_40().is_some_and(|archive| {
        let mut blocks = archive.blocks.iter();
        blocks.any(|block| matches!(block, rars::rar15_40::Block::Comment(_)))
    });
    if counted && !in_header {
        out.error("\nERROR: Corrupt CMT data block\nThe archive comment is corrupt");
    } else {
        out.error("\nThe archive comment is corrupt");
    }
    counted
}

/// The archive comment as unrar shows it: control codes as they are, except
/// escape, which shows as `'\033'`, and the C1 controls, which show as `?`,
/// so the comment can't drive a terminal.
fn comment_text(path: &Path, archive: &Archive<'_>) -> rars::Result<Option<String>> {
    let comment = match archive.family() {
        // unrar takes nothing, the comment included, from a RAR 1.3 main
        // header it calls corrupt.
        rars::ArchiveFamily::Rar13 if !header_damage(archive).is_empty() => None,
        rars::ArchiveFamily::Rar13 => read_window(path, archive.sfx_offset() as u64, RAR13_REACH)
            .and_then(|(bytes, _)| rar13_comment(&bytes)),
        _ => {
            archive.test_comment()?;
            archive.comment()?
        }
    };
    let Some(comment) = comment else {
        return Ok(None);
    };
    let text = match archive.family() {
        // unrar shows a RAR 5 comment up to its first byte that isn't UTF-8.
        rars::ArchiveFamily::Rar50Plus => comment
            .utf8_chunks()
            .next()
            .map_or_else(String::new, |chunk| chunk.valid().to_string()),
        family => utf16_comment(family, &comment).unwrap_or_else(|| unrar_text(&comment, true)),
    };
    Ok(Some(shown_comment(&text)))
}

/// Escape as unrar shows it, and C1 controls (U+0080–U+009F) as `?`: some
/// terminals act on those, U+009B in particular, without an escape byte.
fn shown_comment(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{1b}' => shown.push_str("'\\033'"),
            '\u{80}'..='\u{9f}' => shown.push('?'),
            c => shown.push(c),
        }
    }
    shown
}

/// A RAR 3 comment written as UTF-16, as RAR 3.x on Linux writes it: an even
/// number of bytes, at least half of whose high bytes are zero, which text in
/// any byte encoding doesn't have.
fn utf16_comment(family: rars::ArchiveFamily, bytes: &[u8]) -> Option<String> {
    if family != rars::ArchiveFamily::Rar15To40
        || bytes.is_empty()
        || !bytes.len().is_multiple_of(2)
    {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let narrow = units.iter().filter(|&&unit| unit < 0x100).count();
    if narrow * 2 < units.len() {
        return None;
    }
    Some(
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string(),
    )
}

/// What `l` shows of an archive whose headers need a password it hasn't got:
/// what the main header says, which RAR 1.5-4 keeps in the clear.
fn list_locked_headers(out: Out, path: &Path) {
    let signature = archive_signature(path);
    let mut notes = Notes {
        sfx: signature.is_some_and(|signature| signature.offset > 0),
        ..Notes::default()
    };
    let main = signature
        .filter(|signature| signature.family == rars::ArchiveFamily::Rar15To40)
        .and_then(|signature| rars::rar15_40::Archive::read_main_header_path(path, signature).ok());
    if let Some(main) = main {
        notes.note_rar15_40(&main);
        notes.volume = main.is_volume().then(|| "volume".to_string());
    }
    notes.encrypted_headers = true;
    let format = match signature.map(|signature| signature.family) {
        Some(rars::ArchiveFamily::Rar50Plus) => "RAR 5",
        _ => "RAR 1.5",
    };
    out.print(format_args!(
        "\nArchive: {}\nDetails: {}\n  0 files\n\n",
        shown(path),
        notes.line(format)
    ));
}

/// The signature an archive starts with, past any SFX stub.
fn archive_signature(path: &Path) -> Option<rars::ArchiveSignature> {
    rars::detect::find_archive_start_in_file(path)
        .ok()
        .flatten()
}

/// Lists one archive or volume, returning what the files that start in it
/// add up to.
fn list(
    invocation: &Invocation,
    out: Out,
    path: &Path,
    archive: &Archive<'_>,
    style: ListStyle,
) -> Totals {
    // unrar lists the older copies `rar -ver` kept, `-ver` or not.
    let members: Vec<_> = member_refs(archive)
        .filter(|member| invocation.selects(member.name_bytes(), Backslash::of_ref(*member)))
        .collect();
    let mut totals = Totals::default();
    for member in &members {
        let meta = member.to_owned().meta;
        // A member continued from an earlier volume counts where it starts.
        if !meta.is_split_before {
            totals.size += meta.unpacked_size;
            totals.count += 1;
        }
        totals.packed += meta.packed_size;
    }
    totals.rows = members.len();
    if style == ListStyle::Bare {
        for member in &members {
            let name = display_name(member.name_bytes(), Backslash::of_ref(*member));
            out.print(format_args!("{name}\n"));
        }
        return totals;
    }
    let heading = format!(
        "\nArchive: {}\nDetails: {}\n",
        shown(path),
        details(archive)
    );
    if members.is_empty() && matches!(style, ListStyle::Plain | ListStyle::Verbose) {
        out.print(format_args!("{heading}  0 files\n"));
        return totals;
    }
    out.print(format_args!("{heading}\n"));
    match style {
        ListStyle::Technical { all } => {
            list_technical(out, archive, &members, all, &|member| {
                invocation.selects(member.name_bytes(), Backslash::of_ref(member))
            });
            return totals;
        }
        ListStyle::Verbose => {
            out.print(format_args!(
                " Attributes       Size     Packed Ratio    Date    Time   Checksum  Name\n"
            ));
            out.print(format_args!("{VERBOSE_RULE}\n"));
        }
        _ => {
            out.print(format_args!(
                " Attributes       Size     Date    Time   Name\n"
            ));
            out.print(format_args!("{PLAIN_RULE}\n"));
        }
    }
    for member in &members {
        let meta = member.to_owned().meta;
        let marker = if meta.is_encrypted { '*' } else { ' ' };
        let (date, time) = match calendar_time(*member, &meta) {
            Some((year, month, day, hour, minute, _)) => (
                format!("{year:04}-{month:02}-{day:02}"),
                format!("{hour:02}:{minute:02}"),
            ),
            None => ("????-??-??".to_string(), "??:??".to_string()),
        };
        let name = display_name(&meta.name, Backslash::of_meta(&meta));
        let attributes = attributes(&meta);
        if style == ListStyle::Verbose {
            // A directory shows the CRC its header stores, if it stores one.
            let checksum = match (meta.is_directory, member_crc(*member), member) {
                (_, Some((crc, _)), _) => format!("{crc:08X}"),
                // RAR 1.3's checksum isn't a CRC32.
                (false, None, rars::ArchiveMemberRef::Rar13(_)) => "????????".to_string(),
                _ => String::new(),
            };
            out.print(format_args!(
                "{marker}{attributes:>10} {:>10} {:>10} {:>4}  {date} {time}  {checksum:<8}  {name}\n",
                meta.unpacked_size,
                meta.packed_size,
                split_ratio(&meta),
            ));
        } else {
            out.print(format_args!(
                "{marker}{attributes:>10} {:>10}  {date} {time}  {name}\n",
                meta.unpacked_size
            ));
        }
    }
    if style == ListStyle::Verbose {
        out.print(format_args!("{VERBOSE_RULE}\n"));
        out.print(format_args!(
            "{:>22} {:>10} {:>4}{:>31}\n",
            totals.size,
            totals.packed,
            ratio(totals.size, totals.packed),
            totals.count
        ));
    } else {
        out.print(format_args!("{PLAIN_RULE}\n"));
        out.print(format_args!("{:>22}{:>21}\n", totals.size, totals.count));
    }
    totals
}

/// When a member was last changed, as local calendar fields. unrar reads a
/// DOS time of 0, which services and cut headers have, as day 0 of month 0
/// of 1980.
fn calendar_time(
    member: rars::ArchiveMemberRef<'_>,
    meta: &rars::ArchiveMemberMeta,
) -> Option<(u16, u8, u8, u8, u8, u8)> {
    match member {
        rars::ArchiveMemberRef::Rar15To40(file) if file.file_time == 0 => {
            Some((1979, 11, 30, 0, 0, 0))
        }
        rars::ArchiveMemberRef::Rar13(entry) if entry.header.file_time == 0 => {
            Some((1979, 11, 30, 0, 0, 0))
        }
        rars::ArchiveMemberRef::Rar15To40(file) => {
            let (year, month, day, hour, minute, second) = meta
                .stored_modification_time()
                .and_then(|time| time.local_calendar_fields())?;
            // RAR 3.x keeps an odd second in the extended time flags.
            let odd = file.mtime_refinement().is_some_and(|r| r.add_second);
            Some((year, month, day, hour, minute, second + u8::from(odd)))
        }
        _ => meta
            .stored_modification_time()
            .and_then(|time| time.local_calendar_fields()),
    }
}

/// A time as `lt` shows it: local calendar fields and nanoseconds.
fn technical_time(time: rars::Timestamp) -> Option<String> {
    let (year, month, day, hour, minute, second) = time.local_calendar_fields()?;
    let nanoseconds = time.nanoseconds();
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02},{nanoseconds:09}"
    ))
}

const PLAIN_RULE: &str = "----------- ----------  ---------- -----  ----";
const VERBOSE_RULE: &str =
    "----------- ---------- ---------- ----- ---------- -----  --------  ----";

/// The packed size as a share of the unpacked, as unrar rounds it.
fn ratio(size: u64, packed: u64) -> String {
    if size == 0 {
        return "0%".to_string();
    }
    format!("{}%", u128::from(packed) * 100 / u128::from(size))
}

/// A member's ratio, or unrar's arrows for one split across volumes.
fn split_ratio(meta: &rars::ArchiveMemberMeta) -> String {
    match (meta.is_split_before, meta.is_split_after) {
        (true, true) => "<->".to_string(),
        (true, false) => "<--".to_string(),
        (false, true) => "-->".to_string(),
        (false, false) => ratio(meta.unpacked_size, meta.packed_size),
    }
}

/// A member's stored CRC32, and whether it is keyed by the password.
fn member_crc(member: rars::ArchiveMemberRef<'_>) -> Option<(u32, bool)> {
    let mac = matches!(
        member,
        rars::ArchiveMemberRef::Rar50Plus(file)
            if file.encryption.as_ref().is_some_and(|encryption| encryption.flags & 0x0002 != 0)
    );
    member.crc32().map(|crc| (crc, mac))
}

/// `lt`: a block of fields for each member, and with `lta` for each RAR 5
/// service block too.
fn list_technical(
    out: Out,
    archive: &Archive<'_>,
    members: &[rars::ArchiveMemberRef<'_>],
    all: bool,
    selects: &dyn Fn(rars::ArchiveMemberRef<'_>) -> bool,
) {
    // As unrar does, `lta` lists services where they are among the files,
    // then the archive's end.
    let ended = match (archive.as_rar50(), archive.as_rar15_40()) {
        (Some(archive), _) if all => {
            let mut ended = false;
            for block in &archive.blocks {
                match block {
                    rars::rar50::Block::File(file)
                        if selects(rars::ArchiveMemberRef::Rar50Plus(file)) =>
                    {
                        technical_entry(out, rars::ArchiveMemberRef::Rar50Plus(file), false);
                    }
                    rars::rar50::Block::Service(service) => {
                        technical_entry(out, rars::ArchiveMemberRef::Rar50Plus(service), true);
                    }
                    rars::rar50::Block::End(_) => ended = true,
                    _ => {}
                }
            }
            ended
        }
        (_, Some(archive)) if all => {
            let mut ended = false;
            for block in &archive.blocks {
                match block {
                    rars::rar15_40::Block::File(file)
                        if selects(rars::ArchiveMemberRef::Rar15To40(file)) =>
                    {
                        technical_entry(out, rars::ArchiveMemberRef::Rar15To40(file), false);
                    }
                    rars::rar15_40::Block::NewSub(service) => {
                        technical_entry(
                            out,
                            rars::ArchiveMemberRef::Rar15To40(&service.file),
                            true,
                        );
                    }
                    rars::rar15_40::Block::End(_) => ended = true,
                    _ => {}
                }
            }
            ended
        }
        _ => {
            for member in members {
                technical_entry(out, *member, false);
            }
            false
        }
    };
    if ended {
        out.print(format_args!("{:>12}: EOF\n\n", "Service"));
    }
}

fn technical_entry(out: Out, member: rars::ArchiveMemberRef<'_>, service: bool) {
    let owned = member.to_owned();
    let times = owned.times().unwrap_or_default();
    let meta = owned.meta;
    let field = |label: &str, value: &dyn std::fmt::Display| {
        out.print(format_args!("{label:>12}: {value}\n"));
    };
    field("Name", &display_name(&meta.name, Backslash::of_meta(&meta)));
    let link = match member {
        rars::ArchiveMemberRef::Rar50Plus(file) => file.redirection.as_ref(),
        _ => None,
    };
    let kind = if service {
        "Service"
    } else if meta.is_directory {
        "Directory"
    } else {
        match link.map(|link| link.redirection_type) {
            Some(1) => "Unix symbolic link",
            Some(2) => "Windows symbolic link",
            Some(3) => "Windows junction",
            Some(4) => "Hard link",
            Some(5) => "File reference",
            Some(_) => "Link",
            None => "File",
        }
    };
    field("Type", &kind);
    if let Some(link) = link {
        // unrar shows a target as stored, whatever the host.
        field("Target", &display_name(&link.target_name, Backslash::Kept));
    }
    if !meta.is_directory {
        field("Size", &meta.unpacked_size);
        field("Packed size", &meta.packed_size);
        field("Ratio", &split_ratio(&meta));
    }
    if let rars::ArchiveMemberRef::Rar50Plus(file) = member {
        if let Ok(Some(record)) = file.recovery_record() {
            field("RR%", &format!("{}%", record.percent));
        }
    }
    let calendar = calendar_time(member, &meta);
    if let Some((year, month, day, hour, minute, second)) = calendar {
        let nanoseconds = meta
            .modification_time()
            .map_or(0, rars::Timestamp::nanoseconds);
        field(
            "mtime",
            &format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02},{nanoseconds:09}"
            ),
        );
    }
    for (label, time) in [("ctime", times.created), ("atime", times.accessed)] {
        if let Some(text) = time.and_then(technical_time) {
            field(label, &text);
        }
    }
    if service {
        field("Attributes", &".B");
    } else {
        field("Attributes", &attributes(&meta));
    }
    // A part that goes on into the next volume has the checksum of its
    // packed data. A directory shows the CRC its header stores, if it stores
    // one, as a file does.
    match member_crc(member) {
        Some((crc, _)) if meta.is_split_after => field("Pack-CRC32", &format!("{crc:08X}")),
        Some((crc, true)) => field("CRC32 MAC", &format!("{crc:08X}")),
        Some((crc, false)) => field("CRC32", &format!("{crc:08X}")),
        None => {}
    }
    if let Some(host) = host_os(&meta) {
        field("Host OS", &host);
    }
    if let Some(compression) = compression(member, meta.is_directory) {
        field("Compression", &compression);
    }
    let mut flags = String::new();
    if member.is_solid() {
        flags.push_str("solid ");
    }
    if meta.is_encrypted {
        flags.push_str("encrypted ");
    }
    if !flags.is_empty() {
        field("Flags", &flags);
    }
    out.print(format_args!("\n"));
}

fn host_os(meta: &rars::ArchiveMemberMeta) -> Option<&'static str> {
    let host = meta.host_os?;
    Some(match (meta.family, host) {
        (rars::ArchiveFamily::Rar50Plus, 0) => "Windows",
        (rars::ArchiveFamily::Rar50Plus, 1) => "Unix",
        (rars::ArchiveFamily::Rar15To40, 0) => "DOS",
        (rars::ArchiveFamily::Rar15To40, 1) => "OS/2",
        (rars::ArchiveFamily::Rar15To40, 2) => "Windows",
        (rars::ArchiveFamily::Rar15To40, 3) => "Unix",
        (rars::ArchiveFamily::Rar15To40, 4) => "Mac OS",
        (rars::ArchiveFamily::Rar15To40, 5) => "BeOS",
        (rars::ArchiveFamily::Rar15To40, 6) => "WinCE",
        _ => return None,
    })
}

/// The compression line: format and decoder version, method and dictionary.
fn compression(member: rars::ArchiveMemberRef<'_>, directory: bool) -> Option<String> {
    let (format, method, dictionary) = match member {
        rars::ArchiveMemberRef::Rar50Plus(file) => {
            let info = file.decoded_compression_info().ok()?;
            // unrar 7.23 prints the archive format, RAR 5.0, for every
            // member and the coding in parentheses, so a RAR5-compat file
            // reads v50.
            let format = match info.coding_version() {
                0 => "RAR 5.0(v50)",
                _ => "RAR 5.0(v70)",
            };
            (format.to_string(), info.method, info.dictionary_size)
        }
        rars::ArchiveMemberRef::Rar15To40(file) => {
            // Dictionary bits in the file flags: 64 KiB doubled each step.
            let bits = (file.block.flags >> 5) & 7;
            (
                format!("RAR 1.5(v{})", file.unp_ver),
                file.method.saturating_sub(0x30),
                (64 * 1024) << bits,
            )
        }
        // unrar names RAR 1.3's format this way, its version 13 when the
        // header says 2 and 10 otherwise, and gives its method as stored.
        rars::ArchiveMemberRef::Rar13(entry) => (
            format!(
                "RAR 5.0(v{})",
                if entry.header.unp_ver == 2 { 13 } else { 10 }
            ),
            entry.header.method,
            64 * 1024,
        ),
        _ => return None,
    };
    if directory {
        return Some(format!("{format} -m{method}"));
    }
    Some(format!(
        "{format} -m{method} -md={}",
        dictionary_size(dictionary)
    ))
}

/// A dictionary size as unrar writes it: `128k`, `4m`, `1g`.
fn dictionary_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    match bytes {
        _ if bytes >= KIB * KIB * KIB && bytes.is_multiple_of(KIB * KIB * KIB) => {
            format!("{}g", bytes / (KIB * KIB * KIB))
        }
        _ if bytes >= KIB * KIB && bytes.is_multiple_of(KIB * KIB) => {
            format!("{}m", bytes / (KIB * KIB))
        }
        _ => format!("{}k", bytes / KIB),
    }
}

/// The listing's `Details:` line: the format, then what unrar notes about
/// the archive.
fn details(archive: &Archive<'_>) -> String {
    let format = match archive.family() {
        rars::ArchiveFamily::Rar13 => "RAR 1.4",
        rars::ArchiveFamily::Rar15To40 => "RAR 1.5",
        rars::ArchiveFamily::Rar50Plus => "RAR 5",
        _ => "RAR",
    };
    let volume = archive.is_volume().then(|| {
        // unrar numbers RAR 5 volumes only.
        match archive.volume_index() {
            Some(index) if archive.family() == rars::ArchiveFamily::Rar50Plus => {
                format!("volume {}", index + 1)
            }
            _ => "volume".to_string(),
        }
    });
    let mut notes = Notes {
        sfx: archive.sfx_offset() > 0,
        volume,
        ..Notes::default()
    };
    if let Some(archive) = archive.as_rar13() {
        notes.solid = archive.main.is_solid();
        notes.lock = archive.main.is_locked();
    }
    if let Some(archive) = archive.as_rar15_40() {
        notes.note_rar15_40(&archive.main);
    }
    if let Some(archive) = archive.as_rar50() {
        notes.solid = archive.main.is_solid();
        notes.recovery_record = archive.main.has_recovery_record();
        notes.lock = archive.main.is_locked();
        notes.encrypted_headers = archive.main.encrypted_headers;
    }
    notes.line(format)
}

/// What the `Details:` line notes after the format.
#[derive(Default)]
struct Notes {
    solid: bool,
    /// unrar calls any archive that starts past offset 0 SFX, stub or not.
    sfx: bool,
    volume: Option<String>,
    recovery_record: bool,
    lock: bool,
    encrypted_headers: bool,
}

impl Notes {
    fn note_rar15_40(&mut self, main: &rars::rar15_40::MainHeader) {
        self.solid = main.is_solid();
        self.recovery_record = main.has_recovery_record();
        self.lock = main.is_locked();
        self.encrypted_headers = main.has_encrypted_headers();
    }

    /// The line in unrar's order.
    fn line(self, format: &str) -> String {
        let mut line = vec![format.to_string()];
        let flag = |on: bool, word: &str| on.then(|| word.to_string());
        line.extend(flag(self.solid, "solid"));
        line.extend(flag(self.sfx, "SFX"));
        line.extend(self.volume);
        line.extend(flag(self.recovery_record, "recovery record"));
        line.extend(flag(self.lock, "lock"));
        line.extend(flag(self.encrypted_headers, "encrypted headers"));
        line.join(", ")
    }
}

/// What unrar makes of a backslash in a member's name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Backslash {
    /// RAR 1.3-4, where it separates directories: `/`.
    Separator,
    /// RAR 5 from a Windows host: `_`.
    Underscore,
    /// RAR 5 from any other host: an ordinary character.
    Kept,
}

impl Backslash {
    fn of(family: rars::ArchiveFamily, windows_host: bool) -> Self {
        match (family, windows_host) {
            (rars::ArchiveFamily::Rar50Plus, true) => Self::Underscore,
            (rars::ArchiveFamily::Rar50Plus, false) => Self::Kept,
            _ => Self::Separator,
        }
    }

    fn of_meta(meta: &rars::ArchiveMemberMeta) -> Self {
        Self::of(meta.family, meta.host_os == Some(0))
    }

    fn of_ref(member: rars::ArchiveMemberRef<'_>) -> Self {
        match member {
            rars::ArchiveMemberRef::Rar50Plus(file) => {
                Self::of(rars::ArchiveFamily::Rar50Plus, file.host_os == 0)
            }
            _ => Self::Separator,
        }
    }

    /// For a member as extraction or testing reaches it, where a RAR 5
    /// Windows host shows as DOS attributes.
    fn of_extracted(family: rars::ArchiveFamily, meta: &rars::ExtractedEntryMeta) -> Self {
        Self::of(family, meta.attr_source == rars::AttrSource::Dos)
    }

    /// For a member known only by name, as an error names one.
    fn of_name(archive: &Archive<'_>, name: &[u8]) -> Self {
        member_refs(archive)
            .find(|member| member.name_bytes() == name)
            .map_or(Self::of(archive.family(), false), Self::of_ref)
    }
}

/// A member's name as unrar shows it and matches masks against it.
fn unrar_name(name: &[u8], backslash: Backslash) -> Cow<'_, [u8]> {
    let replacement = match backslash {
        Backslash::Separator => b'/',
        Backslash::Underscore => b'_',
        Backslash::Kept => return Cow::Borrowed(name),
    };
    if !name.contains(&b'\\') {
        return Cow::Borrowed(name);
    }
    Cow::Owned(
        name.iter()
            .map(|&byte| if byte == b'\\' { replacement } else { byte })
            .collect(),
    )
}

fn display_name(name: &[u8], backslash: Backslash) -> String {
    display_text(unrar_text(&unrar_name(name, backslash), true))
}

/// Bytes as unrar shows text that may not be UTF-8: each byte that isn't
/// part of a valid sequence as U+E000 plus the byte, with U+FFFE before the
/// first of them when `marked`.
fn unrar_text(bytes: &[u8], marked: bool) -> String {
    let mut text = String::with_capacity(bytes.len());
    let mut mark = marked;
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for &byte in chunk.invalid() {
            if std::mem::take(&mut mark) {
                text.push('\u{fffe}');
            }
            text.extend(char::from_u32(0xe000 + u32::from(byte)));
        }
    }
    text
}

/// A path as unrar shows it: see [`unrar_text`].
fn shown(path: &Path) -> String {
    unrar_text(path.as_os_str().as_encoded_bytes(), true)
}

/// Where a member's output went, as unrar shows it. unrar marks the bytes
/// that aren't UTF-8 in the member's whole name, so a mark in the part of
/// the name the output leaves out, as `e` leaves out its directories, isn't
/// shown.
fn shown_output(member: &[u8], output: &Path) -> String {
    if let Some(shown) = shown_marked_output(member, output) {
        return shown;
    }
    let path = output.as_os_str().as_encoded_bytes();
    let separator = |byte: &u8| *byte == b'/' || *byte == b'\\';
    let kept = member
        .iter()
        .rev()
        .zip(path.iter().rev())
        .take_while(|(left, right)| left == right || (separator(left) && separator(right)))
        .count();
    let left_out = &member[..member.len() - kept];
    unrar_text(
        path,
        left_out
            .utf8_chunks()
            .all(|chunk| chunk.invalid().is_empty()),
    )
}

/// [`shown_output`] for a name marked with U+FFFE, as RAR 5 stores one that
/// isn't UTF-8. unrar shows the part of the name the output keeps as it is
/// stored, mark and all, though the file it writes has the bytes. `None` for
/// a name with no mark.
fn shown_marked_output(member: &[u8], output: &Path) -> Option<String> {
    let name = std::str::from_utf8(member).ok()?;
    if !name.contains('\u{fffe}') {
        return None;
    }
    let mut path = output.as_os_str().as_encoded_bytes();
    let mut kept = Vec::new();
    for ch in name.chars().rev() {
        let mut stored = [0; 4];
        let stored = ch.encode_utf8(&mut stored).as_bytes();
        // Where names are bytes, the output has the byte a marked character
        // stands for, and no mark.
        let byte = [(u32::from(ch).wrapping_sub(0xe000)) as u8];
        let written: &[u8] = match ch {
            '\u{fffe}' => &[],
            '\u{e080}'..='\u{e0ff}' => &byte,
            _ => stored,
        };
        if let Some(rest) = path
            .strip_suffix(stored)
            .or_else(|| path.strip_suffix(written))
        {
            kept.push(ch);
            path = rest;
            continue;
        }
        // A separator as the platform writes it, or a backslash made `_`.
        match (ch, path.split_last()) {
            ('/', Some((&last @ (b'/' | b'\\'), rest)))
            | ('\\', Some((&last @ (b'/' | b'\\' | b'_'), rest))) => {
                kept.push(char::from(last));
                path = rest;
            }
            _ => break,
        }
    }
    let mut shown = unrar_text(path, true);
    shown.extend(kept.into_iter().rev());
    Some(shown)
}

/// `drwxr-xr-x` for attributes from a Unix host, DOS letters for a DOS or
/// Windows one, and `?` for a host whose attributes mean nothing, as unrar
/// prints them.
fn attributes(meta: &rars::ArchiveMemberMeta) -> String {
    match meta.attr_source() {
        rars::AttrSource::Unix => {}
        rars::AttrSource::Dos => return dos_attributes(meta.file_attr),
        _ => return "?".to_string(),
    }
    let mode = meta.file_attr as u32;
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        _ => '-',
    };
    let mut text = String::from(kind);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        text.push(if bits & 4 != 0 { 'r' } else { '-' });
        text.push(if bits & 2 != 0 { 'w' } else { '-' });
        text.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    text
}

fn dos_attributes(file_attr: u64) -> String {
    [
        (0x2000, 'I'),
        (0x800, 'C'),
        (0x20, 'A'),
        (0x10, 'D'),
        (0x04, 'S'),
        (0x02, 'H'),
        (0x01, 'R'),
    ]
    .iter()
    .map(
        |&(bit, letter)| {
            if file_attr & bit != 0 {
                letter
            } else {
                '.'
            }
        },
    )
    .collect()
}

/// Which members a run is after: those its masks select and, of a file
/// `rar -ver` kept older copies of, only the latest unless `-ver` asks for all.
struct Wanted<'i> {
    invocation: &'i Invocation,
    family: rars::ArchiveFamily,
    /// Names of the older copies in the volumes read so far.
    older: Mutex<HashSet<Vec<u8>>>,
    /// Members chosen so far that the command makes something of.
    matched: AtomicUsize,
    named: Mutex<Named>,
    /// A chosen member is being read: it hasn't verified or failed yet.
    reading: AtomicBool,
}

/// What a run has found of the files it names.
#[derive(Default)]
struct Named {
    /// The masks a file has been found for, by their place in the command.
    masks: HashSet<usize>,
    /// Files found: a name given twice waits for a second, as unrar does.
    files: usize,
    /// A mask names a directory, whose contents may be anywhere.
    directory: bool,
}

impl<'i> Wanted<'i> {
    fn new(invocation: &'i Invocation, family: rars::ArchiveFamily) -> Self {
        Self {
            invocation,
            family,
            older: Mutex::default(),
            matched: AtomicUsize::new(0),
            named: Mutex::default(),
            reading: AtomicBool::new(false),
        }
    }

    /// Whether every mask is the plain name of a file and each has been
    /// found, so the run wants nothing more. unrar only counts the files, so
    /// two of one name make it leave out another it was to extract.
    fn all_found(&self) -> bool {
        let masks = &self.invocation.masks;
        let named = lock(&self.named);
        !named.directory && named.files >= masks.len().max(1) && named.masks.len() == masks.len()
    }

    /// Notes a member the run wants, for [`Self::all_found`].
    fn found(&self, name: &[u8], backslash: Backslash, directory: bool) {
        let name = &unrar_name(name, backslash);
        let mut named = lock(&self.named);
        let mut found = false;
        for (index, mask) in self.invocation.masks.iter().enumerate() {
            if !has_wildcard(mask) && same_bytes(&trimmed_mask(mask), name) {
                named.masks.insert(index);
                found = true;
            }
        }
        named.directory |= found && directory;
        named.files += usize::from(found);
    }

    fn chose_nothing(&self) -> bool {
        self.matched.load(Ordering::Relaxed) == 0
    }

    /// Whether the run is done with an archive or set part way through it.
    fn done(&self) -> bool {
        self.all_found() && !self.reading.load(Ordering::Relaxed)
    }

    /// Notes the older copies of files in a volume, before its members are read.
    fn note_versions(&self, archive: &Archive<'_>) {
        if let Some(archive) = archive.as_rar50() {
            lock(&self.older).extend(
                archive
                    .files()
                    .filter(|file| file.version.is_some())
                    .map(|file| file.name.clone()),
            );
        }
    }

    fn wants(&self, name: &[u8], backslash: Backslash) -> bool {
        (self.invocation.versions || !lock(&self.older).contains(name))
            && self.invocation.selects(name, backslash)
    }

    /// Whether the run wants a member it has reached, counting it if so.
    /// `e`, `-ep` and `p` make nothing of a directory, so it doesn't count:
    /// with only directories chosen, unrar has no files to extract.
    fn choose(&self, meta: &rars::ExtractedEntryMeta) -> bool {
        let backslash = Backslash::of_extracted(self.family, meta);
        let wanted = !self.all_found() && self.wants(&meta.name, backslash);
        if wanted {
            self.found(&meta.name, backslash, meta.is_directory);
        }
        let nothing_made = meta.is_directory
            && matches!(
                self.invocation.command,
                Command::Extract { flat: true } | Command::Print
            );
        if wanted && !nothing_made {
            self.matched.fetch_add(1, Ordering::Relaxed);
        }
        wanted
    }
}

/// Whether any mask selects a member, as unrar matches them:
///
/// - a mask with no wildcards is a path from the archive root, and selects a
///   directory's contents with it;
/// - a mask with wildcards and no path is matched against the member's own
///   name, in any directory;
/// - a mask with wildcards and a path is matched against the whole path, and
///   its `*` reaches into subdirectories.
///
/// `name` is as [`unrar_name`] gives it.
fn selected(masks: &[Vec<u8>], name: &[u8]) -> bool {
    if masks.is_empty() {
        return true;
    }
    masks
        .iter()
        .any(|mask| mask_selects(&trimmed_mask(mask), name))
}

/// A mask as a path without a separator at its end.
fn trimmed_mask(mask: &[u8]) -> Vec<u8> {
    // Only Windows reads a backslash in a mask as a separator.
    let mut mask: Vec<u8> = mask
        .iter()
        .map(|&byte| {
            if cfg!(windows) && byte == b'\\' {
                b'/'
            } else {
                byte
            }
        })
        .collect();
    while mask.len() > 1 && mask.ends_with(b"/") {
        mask.pop();
    }
    mask
}

fn mask_selects(mask: &[u8], name: &[u8]) -> bool {
    if !has_wildcard(mask) {
        // A RAR 5 backslash ends the mask as a separator would, though it
        // matches only itself.
        return name.len() >= mask.len()
            && same_bytes(&name[..mask.len()], mask)
            && (name.len() == mask.len() || matches!(name[mask.len()], b'/' | b'\\'));
    }
    let subject = if mask.contains(&b'/') {
        name
    } else {
        name.rsplit(|&byte| byte == b'/').next().unwrap_or(name)
    };
    let base = subject
        .rsplit(|&byte| byte == b'/')
        .next()
        .unwrap_or(subject);
    // As on DOS, `name.*` also matches `name`, and `*.` only names without an extension.
    wildcard(mask, subject)
        || mask
            .strip_suffix(b".*")
            .is_some_and(|stem| wildcard(stem, subject))
        || mask.strip_suffix(b".").is_some_and(|stem| {
            !stem.ends_with(b".") && !base.contains(&b'.') && wildcard(stem, subject)
        })
}

/// Names compare exactly, except that Windows ignores ASCII case as its filesystems do.
fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

/// `*` matches any run of bytes and `?` any one byte.
fn wildcard(mask: &[u8], name: &[u8]) -> bool {
    let (mut m, mut n) = (0, 0);
    let mut star = None;
    while n < name.len() {
        if m < mask.len() && mask[m] == b'*' {
            star = Some((m, n));
            m += 1;
        } else if m < mask.len() && (mask[m] == b'?' || same_bytes(&mask[m..=m], &name[n..=n])) {
            m += 1;
            n += 1;
        } else if let Some((star_m, star_n)) = star {
            m = star_m + 1;
            n = star_n + 1;
            star = Some((star_m, star_n + 1));
        } else {
            return false;
        }
    }
    mask[m..].iter().all(|&byte| byte == b'*')
}

/// The volume `after` places on from the one at `path`, which need not be the first.
fn later_volume(archive: &Archive<'_>, path: &Path, after: usize) -> Option<PathBuf> {
    // The archive gives its whole path, whatever `path` starts from.
    let later = archive.volume_path(after)?;
    Some(path.with_file_name(later.file_name()?))
}

/// Extracts, tests or prints, reading later volumes as the members reach them.
/// One that began before `archive` is passed over; returns whether it took a
/// later volume to find that, and so was reported here.
fn run_members(
    invocation: &Invocation,
    out: Out,
    path: &Path,
    archive: &Archive<'_>,
    opener: &Opener,
    tally: &mut Tally,
    read: &mut HashSet<PathBuf>,
) -> bool {
    let reading = archive.alone(VolumeStart::Here);
    let reading = reading.with(|options| {
        opener
            .unlocked(options)
            .salvage(salvaging(invocation, archive))
            .cancellation(interrupt::token())
    });
    let command = invocation.command;
    let announce = move |volume: &Path| announce(out, command, volume);
    // The first volume's line is already out.
    read.insert(path.to_path_buf());
    let wanted = Wanted::new(invocation, archive.family());
    wanted.note_versions(archive);
    let later_wanted = &wanted;
    let header_errors = AtomicUsize::new(report_header_damage(out, archive));
    let later_header_errors = &header_errors;
    let mut index = 1;
    // The first volume that ends early, of those after the first.
    let truncated = Mutex::new(None);
    let later_truncation = &truncated;
    let later_volumes = Mutex::new(Vec::new());
    let read_later = &later_volumes;
    let pause = invocation.pause_volumes;
    let stdin_closed = AtomicBool::new(false);
    let closed = &stdin_closed;
    // A later volume unrar finds no archive in, which stops the run.
    let refused = Mutex::new(None);
    let refused_volume = &refused;
    let progress = Arc::new(Progress::new(out, invocation.percentages, path, archive));
    let volume_progress = Arc::clone(&progress);
    let failures = Failures::new(&wanted, archive, path);
    let later_failures = &failures;
    let mut any_member = member_refs(archive).next().is_some();
    let volumes = std::iter::from_fn(move || {
        if later_wanted.done() {
            volume_progress.volume_wanted();
            return None;
        }
        let next = later_volume(archive, path, index)?;
        volume_progress.volume_wanted();
        if pause {
            match ask_for_volume(out, &next) {
                Answer::Continue => {}
                Answer::Quit => {
                    volume_progress.volume_missing();
                    return None;
                }
                Answer::Closed => {
                    volume_progress.volume_missing();
                    closed.store(true, Ordering::Relaxed);
                    return None;
                }
            }
        }
        if !next.exists() {
            volume_progress.volume_missing();
            return None;
        }
        volume_progress.volume_found();
        index += 1;
        announce(&next);
        let volume = opener.open(&next);
        if volume.as_ref().is_err_and(not_rar) {
            *lock(refused_volume) = Some(next);
            return None;
        }
        lock(read_later).push(next.clone());
        if let Ok(volume) = &volume {
            later_header_errors.fetch_add(report_header_damage(out, volume), Ordering::Relaxed);
            later_wanted.note_versions(volume);
            if !any_member {
                later_failures.lost_start(out, volume);
                any_member = member_refs(volume).next().is_some();
            }
            if let Some(truncation) = truncation(volume) {
                lock(later_truncation).get_or_insert(truncation);
            }
        }
        volume_progress.volume_starts(&next, volume.as_ref().ok());
        Some(volume.map(Archive::into_input))
    });
    let result = match command {
        Command::Extract { .. } => extract(
            invocation,
            &reading,
            volumes,
            &failures,
            &progress,
            &tally.question,
        ),
        _ => test_or_print(command, &reading, volumes, &failures, &progress)
            .map(|()| Extracted { all_kept: false }),
    };
    // A split member a missing volume cut short, which unrar reports too.
    let refused = refused.into_inner().unwrap_or_else(PoisonError::into_inner);
    let cut = match &result {
        Err(error)
            if missing_volume(error).is_some()
                && !stdin_closed.load(Ordering::Relaxed)
                && refused.is_none() =>
        {
            progress.cut_short()
        }
        _ => None,
    };
    progress.stop();
    read.extend(
        later_volumes
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner),
    );
    let header_errors = header_errors.into_inner();
    let member_errors = failures.errors.count.load(Ordering::Relaxed);
    tally.errors += header_errors + member_errors;
    if header_errors > 0 {
        tally.fail(CHECKSUM);
    }
    let passed_over = failures.passed_over.load(Ordering::Relaxed);
    if passed_over {
        tally.fail(MISSING_VOLUME);
    }
    tally.fail(*lock(&failures.errors.code));
    match result {
        Ok(Extracted { all_kept }) => {
            let later = truncated
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner);
            let truncation = truncation(archive).or(later);
            let truncated = report_truncation(out, archive.family(), truncation.as_ref());
            tally.errors += usize::from(truncated);
            if truncated {
                tally.fail(WARNING);
            }
            let uncreated = failures.errors.uncreated.load(Ordering::Relaxed);
            if wanted.matched.into_inner() > uncreated {
                tally.worked += usize::from(!all_kept);
            } else if uncreated > 0 {
                tally.errors -= member_errors;
                tally.uncreated += member_errors;
            }
        }
        Err(_) if stdin_closed.into_inner() => tally.abort(out, ""),
        Err(_) if tally.question.stopped().is_some() => match tally.question.stopped() {
            Some(Stopped::Quit) => tally.quit(out),
            _ => tally.abort(out, "\n"),
        },
        Err(_) if refused.is_some() => {
            let volume = refused.as_deref().unwrap_or(path);
            // unrar keeps `p`'s output to the members' data.
            let out = Out {
                quiet: out.quiet || command == Command::Print,
                ..out
            };
            let error = format!("\nERROR: Bad archive {}", shown(volume));
            tally.stop(out, &error, BAD_ARCHIVE, "");
        }
        Err(error) if missing_volume(&error).is_some() && wanted.chose_nothing() => {
            tally.fail(report_failure(out, archive, path, &error));
            tally.unreadable += 1;
            // As unrar counts it.
            tally.idle += 2;
        }
        Err(error) => {
            tally.errors += 1;
            let uncreated = failures
                .uncreated
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner);
            tally.fail(match uncreated {
                Some(line) => {
                    out.error(&format!("{line}\n{}", uncreated_reason(&error)));
                    CREATE
                }
                None => report_failure(out, archive, path, &error),
            });
            if let Some((member, encrypted)) = cut {
                let member = display_name(&member, Backslash::of_name(archive, &member));
                out.error(&checksum_line(archive, &member, encrypted));
                tally.errors += 1;
            }
            tally.worked += 1;
        }
    }
    passed_over
}

/// The line that starts each volume's members: `Extracting from` or
/// `Testing archive`.
fn announce(out: Out, command: Command, volume: &Path) {
    match command {
        Command::Extract { .. } => out.info(&format!("\nExtracting from {}\n", shown(volume))),
        Command::Test => out.info(&format!("\nTesting archive {}\n", shown(volume))),
        _ => {}
    }
}

/// What the caller said when `-vp` asked for the next volume.
enum Answer {
    Continue,
    Quit,
    /// Nothing more can be read from stdin.
    Closed,
}

/// `-vp`: asks on stderr before the next volume is opened and waits for an
/// answer on stdin, terminal or not, so a caller can hold the run until the
/// volume is there.
fn ask_for_volume(out: Out, next: &Path) -> Answer {
    if !out.silent {
        write_stderr(format_args!(
            "\nInsert disk with {} [C]ontinue, [Q]uit ",
            shown(next)
        ));
        let _ = std::io::stderr().flush();
    }
    let answer = interrupt::wait_for(|| {
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map(|_| answer)
    });
    match answer {
        Some(Ok(answer)) if !answer.is_empty() => {
            if answer.trim_start().starts_with(['q', 'Q']) {
                Answer::Quit
            } else {
                Answer::Continue
            }
        }
        _ => Answer::Closed,
    }
}

struct Extracted {
    /// Nothing was written: `-o-` or an answer kept every selected file that was already
    /// there, or a member's name left nothing to write it under.
    all_kept: bool,
}

/// The members a run failed on and went past. As unrar does, it reports each
/// one it wants and carries on to the next, and passes over the failures of
/// those it doesn't want without a word.
struct Failures<'r> {
    wanted: &'r Wanted<'r>,
    /// The set's first volume, to name the others by.
    archive: &'r Archive<'r>,
    path: &'r Path,
    errors: Arc<Errors>,
    /// The member being read couldn't be created, which is all unrar says of it.
    uncreatable: AtomicBool,
    /// One of our own callbacks failed, and its error ends the run.
    callback_failed: AtomicBool,
    /// unrar's line for the output the run ended on, if it couldn't be created.
    uncreated: Mutex<Option<String>>,
    /// See [`Self::lost_start`].
    passed_over: AtomicBool,
}

/// The errors of a run's members, also those publishing finds on its own thread.
#[derive(Default)]
struct Errors {
    count: AtomicUsize,
    /// The exit code they give, as [`exit_code`] settles it.
    code: Mutex<i32>,
    /// Files and directories that couldn't be created.
    uncreated: AtomicUsize,
}

impl Errors {
    /// Counts an error that gives the run `code`.
    fn count(&self, code: i32) {
        let mut settled = lock(&self.code);
        *settled = exit_code(*settled, code);
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

/// What to do about a member that failed.
enum Failure {
    /// End the run with its error.
    Abort,
    /// Not a member the run wants: go on without a word.
    Unwanted,
    /// Report this line and go on.
    Report(String),
}

impl<'r> Failures<'r> {
    fn new(wanted: &'r Wanted<'r>, archive: &'r Archive<'r>, path: &'r Path) -> Self {
        Self {
            wanted,
            archive,
            path,
            errors: Arc::default(),
            uncreatable: AtomicBool::new(false),
            callback_failed: AtomicBool::new(false),
            uncreated: Mutex::new(None),
            passed_over: AtomicBool::new(false),
        }
    }

    /// Reports the member that `volume` starts inside when no volume before it
    /// gave one: broken if its start was cut short, and otherwise passed over.
    fn lost_start(&self, out: Out, volume: &Archive<'_>) {
        let Some(meta) = cut_start(volume) else {
            return;
        };
        let backslash = Backslash::of_meta(&meta);
        if !self.wanted.wants(&meta.name, backslash) {
            return;
        }
        let block = truncation(self.archive).map(|truncation| truncation.block);
        if matches!(block, Some(rars::TruncatedBlock::Member(_))) {
            let name = display_name(&meta.name, backslash);
            out.error(&checksum_line(self.archive, &name, meta.is_encrypted));
            self.wanted.matched.fetch_add(1, Ordering::Relaxed);
            self.errors.count(CHECKSUM);
        } else {
            out.error(&passed_over_line(&meta));
            self.passed_over.store(true, Ordering::Relaxed);
        }
    }

    /// Notes that the member being read has verified.
    fn verified(&self) {
        self.uncreatable.store(false, Ordering::Relaxed);
        self.wanted.reading.store(false, Ordering::Relaxed);
    }

    /// A walk that ended for want of a volume the run had no more use for ended well.
    fn walked(&self, result: rars::Result<()>) -> rars::Result<()> {
        result.or_else(|error| {
            if missing_volume(&error).is_some() && self.wanted.done() {
                Ok(())
            } else {
                Err(error)
            }
        })
    }

    /// Counts a member that failed if the run wants it, giving its error line.
    fn fail(&self, member: &rars::ArchiveMember, error: &rars::Error) -> Failure {
        // Reading the archive or writing the output failing ends the run.
        if self.callback_failed.load(Ordering::Relaxed) || error.kind() == ErrorKind::Io {
            return Failure::Abort;
        }
        let read = self.wanted.reading.swap(false, Ordering::Relaxed);
        if self.uncreatable.swap(false, Ordering::Relaxed) {
            return Failure::Unwanted;
        }
        let backslash = Backslash::of_meta(&member.meta);
        if !read {
            // As for a password that doesn't fit it.
            if self.wanted.all_found() || !self.wanted.wants(&member.meta.name, backslash) {
                return Failure::Unwanted;
            }
            let directory = member.meta.is_directory;
            self.wanted.found(&member.meta.name, backslash, directory);
        }
        // It may have failed before its output opened.
        self.wanted.matched.fetch_add(1, Ordering::Relaxed);
        let (line, code) = member_error_line(
            self.archive,
            self.path,
            &display_name(&member.meta.name, Backslash::of_meta(&member.meta)),
            member.meta.is_encrypted,
            error,
        );
        self.errors.count(code);
        Failure::Report(line)
    }

    /// Notes that one of our callbacks failed, so its error is not gone past.
    fn callback<T>(&self, result: rars::Result<T>) -> rars::Result<T> {
        if result.is_err() {
            self.callback_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    /// [`Self::callback`] for one that creates outputs, `member`'s or one opened
    /// before it: notes which an I/O error is about.
    fn creating<T>(
        &self,
        made: &Mutex<MadeDirectories>,
        member: Option<&rars::ExtractedEntryMeta>,
        result: rars::Result<T>,
    ) -> rars::Result<T> {
        if let Err(error) = &result {
            if error.kind() == ErrorKind::Io {
                *lock(&self.uncreated) = lock(made).uncreated(member, error);
            }
        }
        self.callback(result)
    }

    /// Whether a member failed before any of its data was read: a RAR 5
    /// password is checked first. unrar prints no line for such a member.
    fn refused(&self, error: &rars::Error) -> bool {
        self.archive.family() == rars::ArchiveFamily::Rar50Plus && error_is_password_class(error)
    }
}

fn extract(
    invocation: &Invocation,
    archive: &Archive<'_>,
    volumes: impl Iterator<Item = rars::Result<Input>> + Send,
    failures: &Failures<'_>,
    progress: &Arc<Progress>,
    question: &Question,
) -> rars::Result<Extracted> {
    let out = progress.out;
    // Asked before a member's output opens, so what opens is to be written.
    let asks = question.asks();
    let policy = match question.answer() {
        Overwrite::Always => OverwritePolicy::Always,
        Overwrite::Ask if asks => OverwritePolicy::Always,
        Overwrite::Never | Overwrite::Ask => OverwritePolicy::Never,
        Overwrite::Rename => OverwritePolicy::Rename,
    };
    let destination = invocation.destination_for(failures.path);
    let _held = interrupt::hold();
    let mut state = ExtractEngine::new(
        &destination,
        policy,
        invocation.keep_broken,
        invocation.command == (Command::Extract { flat: true }),
        archive.family(),
    );
    // Without a name, unrar tries to create the destination itself as a file.
    // It says nothing where there is none to name, or where `-o-` keeps it.
    let nameless = shown(&destination.join(""));
    let quiet = nameless.is_empty() || invocation.overwrite == Overwrite::Never;
    state.warn_to(Box::new(move |warning| {
        if !quiet && matches!(warning, rars::extract_engine::Warning::Unnamed) {
            out.error(&format!(
                "Cannot create {nameless}\nIs a directory\nDirectory with such name already exists"
            ));
            failures.errors.count(CREATE);
        }
    }));
    let errors = Arc::clone(&failures.errors);
    let outputs = Outputs {
        destination: destination.clone(),
        family: archive.family(),
        flat: invocation.command == (Command::Extract { flat: true }),
    };
    state.go_past_uncreated(Arc::new(move |uncreated| {
        let (lines, code) = outputs.uncreated_lines(uncreated);
        out.error(&lines);
        errors.count(code);
        if matches!(uncreated.kind, OutputKind::File | OutputKind::Directory) {
            errors.uncreated.fetch_add(1, Ordering::Relaxed);
        }
    }));
    if invocation.keep_broken {
        state.keep_unverified_in_place();
    }
    if policy == OverwritePolicy::Never {
        state.skip_existing();
    }
    if invocation.ignore_attributes {
        state.ignore_modes();
    }
    state.symlinks(invocation.symlinks);
    state.mark_of_the_web(failures.path, invocation.mark_of_the_web);
    if !invocation.marked.is_empty() {
        let family = archive.family();
        state.mark_only(Box::new(move |meta| {
            let name = unrar_name(&meta.name, Backslash::of_extracted(family, meta));
            selected(&invocation.marked, &name)
        }));
    }
    // As with unrar, a later member replaces an earlier one the file system
    // takes for the same name.
    state.allow_overwrite_aliases();
    if policy == OverwritePolicy::Rename {
        // A renamed member's line ends as it is published.
        state.publish_on_calling_thread();
    }
    let published = Arc::clone(progress);
    state.report_to(Box::new(move |output: &ExtractedOutput| {
        published.published(&output.meta.name, &output.path);
    }));
    // Goes past a failed member. `-kb` keeps what was read of it; otherwise
    // its output is dropped as it settles.
    let wait_for_published = state.publish_waiter();
    let handler = |member: &rars::ArchiveMember, error: &rars::Error| {
        // An earlier member that can't be created is reported first.
        wait_for_published();
        let line = match failures.fail(member, error) {
            Failure::Abort => return Ok(rars::ExtractionErrorAction::Abort),
            Failure::Unwanted => return Ok(rars::ExtractionErrorAction::Continue),
            Failure::Report(line) => line,
        };
        progress.fail(failures.refused(error));
        out.error(&line);
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let state = Mutex::new(state);
    let made = Mutex::new(MadeDirectories::new(Outputs {
        destination: destination.clone(),
        family: archive.family(),
        flat: invocation.command == (Command::Extract { flat: true }),
    }));
    // Starts the line of a member whose output has just opened, if it has
    // one, after those of the directories `missing` made on the way.
    let opened = |state: &ExtractEngine<'_>,
                  before: usize,
                  member: &[u8],
                  link: bool,
                  missing: Vec<(PathBuf, usize)>| {
        if state.opened() == before {
            progress.pass(member);
            return;
        }
        let output = state.last_opened().expect("an output opened");
        let mut own = None;
        for (shown, below) in lock(&made).made(member, missing) {
            match below {
                0 => own = Some(shown),
                _ => progress.made(&shown),
            }
        }
        if output.meta.is_directory {
            match own {
                Some(shown) => progress.whole("Creating", member, &shown),
                // It was there already.
                None => progress.pass(member),
            }
            return;
        }
        let shown = shown_output(member, &output.path);
        // Staged, an output `-or` renames gets its name when it is published.
        let renamed = policy == OverwritePolicy::Rename
            && !state.in_place()
            && std::fs::symlink_metadata(&output.path).is_ok();
        let how = match (renamed, link) {
            (true, _) => Opened::Renamed,
            (false, true) => Opened::Link,
            (false, false) => Opened::File,
        };
        progress.start("Extracting", member, &output.meta.name, shown, how);
    };
    // The member as it is to be written, unless a file already there stays.
    let wanted_over = |state: &mut ExtractEngine<'_>,
                       meta: &rars::ExtractedEntryMeta,
                       may_rename: bool|
     -> rars::Result<Option<rars::ExtractedEntryMeta>> {
        let member = question::Member {
            stored: &meta.name,
            size: progress.unpacked_size(&meta.name),
            flat: invocation.command == (Command::Extract { flat: true }),
            may_rename,
            family: archive.family(),
        };
        let written = written(invocation, meta).into_owned();
        question.settle(state, &destination, member, written, out)
    };
    let archive = archive.with(|options| options.on_member_error(&handler));
    let result = archive.extract_settled(
        volumes,
        |meta| {
            let mut state = lock(&state);
            check_stdout().map_err(|error| state.refuse(error))?;
            if !failures.wanted.choose(meta) {
                progress.pass(&meta.name);
                return Ok(state.pass_over());
            }
            failures.wanted.reading.store(true, Ordering::Relaxed);
            let written = if asks {
                let wanted = wanted_over(&mut state, meta, true);
                match failures.callback(wanted.map_err(|error| state.refuse(error)))? {
                    Some(written) => Cow::Owned(written),
                    None => {
                        progress.pass(&meta.name);
                        return Ok(state.pass_over());
                    }
                }
            } else {
                written(invocation, meta)
            };
            let missing = lock(&made).missing(&written);
            let before = state.opened();
            let unopened = state.unopened();
            let writer = failures.creating(&made, Some(&*written), state.open_settled(&written))?;
            let uncreatable = state.unopened() > unopened;
            failures.uncreatable.store(uncreatable, Ordering::Relaxed);
            opened(&state, before, &meta.name, false, missing);
            Ok(Box::new(Counted {
                writer,
                progress: Arc::clone(progress),
            }) as Box<dyn Write + Send>)
        },
        |meta, link| {
            if !failures.wanted.choose(meta) {
                progress.pass(&meta.name);
                return Ok(());
            }
            let shown_target = display_name(
                link.target(),
                match link {
                    rars::ExtractedLink::WindowsSymlink { .. }
                    | rars::ExtractedLink::Junction { .. } => Backslash::Separator,
                    _ => Backslash::Kept,
                },
            );
            let link = match link {
                rars::ExtractedLink::HardLink { target } => rars::ExtractedLink::HardLink {
                    target: invocation.output_name(target),
                },
                rars::ExtractedLink::FileCopy { target } => rars::ExtractedLink::FileCopy {
                    target: invocation.output_name(target),
                },
                link => link,
            };
            let mut state = lock(&state);
            let written = if asks {
                // As with unrar, only a member with data of its own can go elsewhere.
                let may_rename = matches!(link, rars::ExtractedLink::FileCopy { .. });
                match failures.callback(wanted_over(&mut state, meta, may_rename))? {
                    Some(written) => Cow::Owned(written),
                    None => {
                        progress.pass(&meta.name);
                        return Ok(());
                    }
                }
            } else {
                written(invocation, meta)
            };
            let missing = lock(&made).missing(&written);
            let before = state.opened();
            let skipped = state.skipped_links();
            failures.creating(&made, Some(&*written), state.create_link(&written, link))?;
            opened(&state, before, &meta.name, true, missing);
            if state.skipped_links() > skipped {
                out.error(&format!(
                    "Skipping the potentially unsafe {} -> {shown_target} link. For archives from a \
                     trustworthy source use -ola to extract it anyway.",
                    display_name(&meta.name, Backslash::of_extracted(archive.family(), meta)),
                ));
                failures.errors.count(WARNING);
            }
            // It opens nothing to settle, but has a line.
            progress.settle();
            Ok(())
        },
        |_, outcome| {
            // Salvage is on for any volume set; only `-kb` keeps a broken member.
            let verified = outcome == Settled::Verified
                || (outcome == Settled::KeptBroken && invocation.keep_broken);
            if verified {
                // Its line ends before publishing it can name a renamed output.
                progress.settle();
            }
            if failures.creating(&made, None, lock(&state).settle(verified))? {
                failures.callback_failed.store(true, Ordering::Relaxed);
            }
            if outcome == Settled::Verified {
                failures.verified();
            }
            Ok(())
        },
    );
    let mut state = state
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(error) = failures
        .walked(result)
        .and_then(|()| failures.creating(&made, None, state.queued_failure()))
    {
        // The extraction error wins over one ending the run.
        let _ = state.abandon();
        return Err(error);
    }
    let passed_over = state.kept_existing() + question.take_kept() + state.skipped_unnamed();
    let outputs = failures.creating(&made, None, state.publish())?;
    // unrar says nothing of a time it can't set, and neither fails the run.
    for refused in restore_output_metadata(&outputs) {
        if refused.kind == rars::MetadataKind::Mode {
            out.error(&format!(
                "WARNING: Cannot change attributes of {}\n{}",
                shown(&refused.path),
                io_reason(&refused.error)
            ));
        }
    }
    Ok(Extracted {
        all_kept: passed_over > 0 && outputs.iter().all(|output| output.meta.is_directory),
    })
}

/// The directories `x` makes on the way to each output, which unrar names
/// in `Creating` lines of their own, outermost first, as it makes them:
/// the destination too, but none that was there before.
struct MadeDirectories {
    outputs: Outputs,
    /// The destination and the directories leading to it that weren't
    /// there at the start, outermost first, until an output opens.
    missing: Vec<PathBuf>,
    /// Directories under the destination already named or found there.
    known: HashSet<PathBuf>,
}

impl MadeDirectories {
    fn new(outputs: Outputs) -> Self {
        let mut missing: Vec<PathBuf> = outputs
            .destination
            .ancestors()
            .take_while(|dir| {
                !dir.as_os_str().is_empty() && std::fs::symlink_metadata(dir).is_err()
            })
            .map(Path::to_path_buf)
            .collect();
        missing.reverse();
        Self {
            outputs,
            missing,
            known: HashSet::new(),
        }
    }

    /// The directories under the destination on the way to `meta`'s output,
    /// and the output itself if it is a directory, that aren't there yet,
    /// each with how many components of the member's name lie below it.
    /// Asked before the output opens, since in place that makes them.
    fn missing(&self, meta: &rars::ExtractedEntryMeta) -> Vec<(PathBuf, usize)> {
        if self.outputs.flat {
            return Vec::new();
        }
        let Ok(Some((_, relative))) = rars::extract_engine::member_output_path(
            meta,
            self.outputs.family,
            None,
            rars::filename::NameRules::host(),
        ) else {
            return Vec::new();
        };
        let depth = relative.components().count();
        let mut path = self.outputs.destination.clone();
        let mut missing = Vec::new();
        for (index, part) in relative.components().enumerate() {
            let below = depth - index - 1;
            if below == 0 && !meta.is_directory {
                break;
            }
            path.push(part);
            if !self.known.contains(&path) && std::fs::symlink_metadata(&path).is_err() {
                missing.push((path.clone(), below));
            }
        }
        missing
    }

    /// How unrar shows each directory made on the way to `member`'s output,
    /// with how many components of the name lie below it: those up to the
    /// destination first, then those `missing` found that no other output
    /// has made since.
    fn made(&mut self, member: &[u8], missing: Vec<(PathBuf, usize)>) -> Vec<(String, usize)> {
        let mut lines: Vec<(String, usize)> = self
            .missing
            .drain(..)
            // As unrar shows it: `out/` is `out`.
            .map(|dir| {
                (
                    shown(&dir).trim_end_matches(['/', '\\']).to_string(),
                    usize::MAX,
                )
            })
            .collect();
        for (path, below) in missing {
            let shown = shown_output(self.parent(member, below), &path);
            if self.known.insert(path) {
                lines.push((shown, below));
            }
        }
        lines
    }

    /// How unrar says it couldn't create the output `error` is about: that of
    /// the member it names, or else of `member`.
    fn uncreated(
        &self,
        member: Option<&rars::ExtractedEntryMeta>,
        error: &rars::Error,
    ) -> Option<String> {
        let named = rars::output_staging::failed_entry_name(error);
        let meta = match (named, member) {
            (Some(name), Some(member)) if member.name == name => member.clone(),
            (Some(name), _) => rars::ExtractedEntryMeta::new(name.to_vec(), None, 0, false),
            (None, member) => member?.clone(),
        };
        self.outputs.uncreated(
            &meta,
            if meta.is_directory {
                OutputKind::Directory
            } else {
                OutputKind::File
            },
        )
    }

    /// `member` without its last `levels` components.
    fn parent<'m>(&self, member: &'m [u8], levels: usize) -> &'m [u8] {
        let rar5 = self.outputs.family == rars::ArchiveFamily::Rar50Plus;
        let separator = |byte: &u8| *byte == b'/' || (!rar5 && *byte == b'\\');
        let mut end = member.len();
        for _ in 0..levels {
            end = member[..end].iter().rposition(separator).unwrap_or(0);
        }
        &member[..end]
    }
}

/// Where a run's outputs go.
struct Outputs {
    destination: PathBuf,
    family: rars::ArchiveFamily,
    flat: bool,
}

impl Outputs {
    /// How unrar says it couldn't create a member's output.
    fn uncreated(&self, meta: &rars::ExtractedEntryMeta, kind: OutputKind) -> Option<String> {
        let (_, relative) = rars::extract_engine::member_output_path(
            meta,
            self.family,
            None,
            rars::filename::NameRules::host(),
        )
        .ok()??;
        let relative = if self.flat {
            rars::output_staging::flat_relative(&relative)
        } else {
            relative
        };
        let shown = shown_output(&meta.name, &self.destination.join(relative));
        let kind = match kind {
            OutputKind::File | OutputKind::Copy => "",
            OutputKind::Directory => "directory ",
            OutputKind::Symlink => "symbolic link ",
            OutputKind::HardLink => "hard link ",
        };
        Some(format!("Cannot create {kind}{shown}"))
    }

    /// What unrar says about an output it couldn't create, and the exit code it gives.
    fn uncreated_lines(&self, uncreated: &Uncreated<'_>) -> (String, i32) {
        let Uncreated { meta, kind, error } = *uncreated;
        let member = || {
            let name = display_name(&meta.name, Backslash::of_extracted(self.family, meta));
            format!("Cannot create {name}")
        };
        // Our refusal of a name or a path through a link.
        if error.kind() == ErrorKind::UnsafePath {
            return (member(), CREATE);
        }
        let line = self.uncreated(meta, kind).unwrap_or_else(member);
        // What a link names wasn't extracted.
        let no_source = matches!(error.root_cause(), rars::Error::InvalidHeader(_));
        let (reason, code) = match kind {
            OutputKind::Symlink => return (line, CREATE),
            OutputKind::HardLink if no_source => (
                "You need to unpack the link target first".to_string(),
                CREATE,
            ),
            OutputKind::Copy if no_source => (
                "You need to unpack the entire archive to create file reference entries."
                    .to_string(),
                MISSING_VOLUME,
            ),
            _ => (uncreated_reason(error), CREATE),
        };
        (format!("{line}\n{reason}"), code)
    }
}

/// Why an output couldn't be created, as unrar says it.
fn uncreated_reason(error: &rars::Error) -> String {
    let mut reason = io_reason(error);
    if matches!(error.root_cause(), rars::Error::Io(io)
        if io.kind == std::io::ErrorKind::IsADirectory)
    {
        reason.push_str("\nDirectory with such name already exists");
    }
    reason
}

/// A member as it is written: without the `-ap` path.
fn written<'m>(
    invocation: &Invocation,
    meta: &'m rars::ExtractedEntryMeta,
) -> Cow<'m, rars::ExtractedEntryMeta> {
    let name = invocation.output_name(&meta.name);
    if name.len() == meta.name.len() {
        return Cow::Borrowed(meta);
    }
    let mut meta = meta.clone();
    meta.name = name.to_vec();
    Cow::Owned(meta)
}

fn test_or_print(
    command: Command,
    archive: &Archive<'_>,
    volumes: impl Iterator<Item = rars::Result<Input>> + Send,
    failures: &Failures<'_>,
    progress: &Arc<Progress>,
) -> rars::Result<()> {
    let visit = |meta: &rars::ExtractedEntryMeta, link: bool| -> bool {
        let chosen = failures.wanted.choose(meta);
        let shown = || display_name(&meta.name, Backslash::of_extracted(archive.family(), meta));
        if !chosen || command != Command::Test {
            progress.pass(&meta.name);
        } else if meta.is_directory {
            progress.whole("Testing", &meta.name, &shown());
        } else {
            let how = if link { Opened::Link } else { Opened::File };
            progress.start("Testing", &meta.name, &meta.name, shown(), how);
        }
        chosen
    };
    let handler = |member: &rars::ArchiveMember, error: &rars::Error| {
        match failures.fail(member, error) {
            Failure::Abort => return Ok(rars::ExtractionErrorAction::Abort),
            Failure::Unwanted => {}
            Failure::Report(line) => {
                progress.fail(failures.refused(error));
                progress.out.error(&line);
            }
        }
        Ok(rars::ExtractionErrorAction::Continue)
    };
    let reading = archive.with(|options| options.on_member_error(&handler));
    let result = reading.extract_settled(
        volumes,
        |meta| {
            check_stdout()?;
            let chosen = visit(meta, false);
            failures.wanted.reading.store(chosen, Ordering::Relaxed);
            Ok(if chosen && command == Command::Print {
                Box::new(PrintedMember) as Box<dyn Write + Send>
            } else {
                Box::new(Counted {
                    writer: Box::new(std::io::sink()),
                    progress: Arc::clone(progress),
                })
            })
        },
        |meta, _link| {
            visit(meta, true);
            progress.settle();
            Ok(())
        },
        |_, outcome| {
            if outcome == Settled::Verified {
                failures.verified();
                progress.settle();
            }
            Ok(())
        },
    );
    failures.walked(result)
}

/// Says that an archive ends early, as unrar does, after its members are done.
///
/// unrar says nothing about a file that stops at a block boundary, so neither
/// does this when the cut can't have lost a member. Nor does it about a
/// RAR 1.4 archive or volume cut short anywhere: the member the cut is in
/// fails its checksum, and that's all.
fn report_truncation(
    out: Out,
    family: rars::ArchiveFamily,
    truncation: Option<&rars::Truncation>,
) -> bool {
    let Some(truncation) = truncation else {
        return false;
    };
    if family == rars::ArchiveFamily::Rar13 {
        return false;
    }
    if truncation.members_complete && !truncation.started {
        return false;
    }
    out.error("Unexpected end of archive");
    match &truncation.block {
        rars::TruncatedBlock::RecoveryRecord => {
            out.error("Truncated at the service block: recovery record");
        }
        rars::TruncatedBlock::Service(name) if !name.is_empty() => {
            out.error(&format!(
                "Truncated at the service block: {}",
                display_name(name, Backslash::of(family, false))
            ));
        }
        _ => {}
    }
    true
}

/// Reports a failure that ended the run, returning its exit code.
fn report_failure(out: Out, archive: &Archive<'_>, path: &Path, error: &rars::Error) -> i32 {
    let member = rars::output_staging::failed_entry_name(error)
        .map(|name| display_name(name, Backslash::of_name(archive, name)));
    if let Some(index) = missing_volume(error) {
        let name = later_volume(archive, path, index).unwrap_or_else(|| path.to_path_buf());
        out.error(&format!("Cannot find volume {}", shown(&name)));
        return MISSING_VOLUME;
    }
    let member = member.unwrap_or_else(|| shown(path));
    let (line, code) = member_error_line(archive, path, &member, false, error);
    out.error(&line);
    code
}

/// What unrar says about a member it failed on, and the exit code it gives.
///
/// `archive` and `path` are the volume's read first, to name a damaged later one by.
fn member_error_line(
    archive: &Archive<'_>,
    path: &Path,
    member: &str,
    encrypted: bool,
    error: &rars::Error,
) -> (String, i32) {
    let legacy = archive.family() != rars::ArchiveFamily::Rar50Plus;
    match error.kind() {
        ErrorKind::ChecksumMismatch | ErrorKind::InvalidArchive => {
            let line = checksum_line(archive, member, encrypted);
            // unrar first names the volume whose packed data failed its own checksum.
            match damaged_volume(error).and_then(|index| later_volume(archive, path, index)) {
                Some(volume) => (
                    format!(
                        "{member:<20} : packed data checksum error in volume {}\n{line}",
                        shown(&volume)
                    ),
                    CHECKSUM,
                ),
                None => (line, CHECKSUM),
            }
        }
        // RAR 1.5-4 store no password check, so a wrong password and a
        // damaged member look the same, and unrar says so.
        ErrorKind::BadPassword if legacy => (encrypted_checksum_line(member), CHECKSUM),
        ErrorKind::PasswordRequired | ErrorKind::BadPassword => {
            (format!("Incorrect password for {member}"), BAD_PASSWORD)
        }
        // Our refusal of a name or a path through a link; unrar writes what it can't create this way.
        ErrorKind::UnsafePath => (format!("Cannot create {member}"), CREATE),
        // Such as a compression method from a later version, or one that
        // damage made up.
        ErrorKind::UnsupportedFeature | ErrorKind::UnsupportedFormat => (
            format!("Unknown method in {member}\nYou may need a newer version of RAR."),
            FATAL,
        ),
        _ => (format!("ERROR: {error}"), FATAL),
    }
}

fn checksum_line(archive: &Archive<'_>, member: &str, encrypted: bool) -> String {
    if encrypted && archive.family() != rars::ArchiveFamily::Rar50Plus {
        encrypted_checksum_line(member)
    } else {
        format!("{member:<20} - checksum error")
    }
}

/// A RAR 1.5-4 encrypted member that fails its checksum, which may be a
/// wrong password as easily as damage.
fn encrypted_checksum_line(member: &str) -> String {
    format!("Checksum error in the encrypted file {member}. Corrupt file or wrong password.")
}

/// Reports the damaged headers read past as unrar does, returning the
/// errors unrar would count for them.
fn report_header_damage(out: Out, archive: &Archive<'_>) -> usize {
    let mut errors = 0;
    let mut last = None;
    for damage in header_damage(archive) {
        // A header can fail more than one way: unrar names it once.
        if last.replace(damage.offset) == Some(damage.offset) {
            continue;
        }
        let Some(name) = header_member(archive, damage.offset) else {
            let main = damage.offset == main_header_offset(archive);
            // unrar names a damaged main header before RAR 5 without the
            // line it gives every other damaged header, and counts an error
            // for each line, except for RAR 1.3's, which has no checksum to
            // fail.
            if !main || archive.family() == rars::ArchiveFamily::Rar50Plus {
                out.error(CORRUPT_HEADER);
                errors += 1;
            }
            if main {
                out.error(MAIN_CORRUPT);
                if archive.family() != rars::ArchiveFamily::Rar13 {
                    errors += 1;
                }
            }
            continue;
        };
        if archive.family() == rars::ArchiveFamily::Rar50Plus {
            out.error("Corrupt header is found");
        }
        out.error(&format!(
            "{} - the file header is corrupt",
            display_name(name, Backslash::of_name(archive, name))
        ));
        // unrar counts a damaged file header as two errors.
        errors += 2;
    }
    errors
}

const UNEXPECTED_END: &str = "Unexpected end of archive";
const CORRUPT_HEADER: &str = "Corrupt header is found";
const MAIN_CORRUPT: &str = "Main archive header is corrupt";

/// What unrar reports of an archive whose main header it can't read, and
/// the code it exits with. It lists no files from it, even where rars reads
/// past the damage to find some.
struct UnreadableMain {
    lines: Vec<&'static str>,
    code: i32,
}

/// The signature and verdict of an archive unrar finds but whose main header
/// it can't read: either rars couldn't open it at all, or opened it past a
/// damaged main header that no readable header follows.
fn unreadable_main(
    path: &Path,
    opened: &rars::Result<Archive<'_>>,
) -> Option<(rars::ArchiveSignature, UnreadableMain)> {
    let signature = match opened {
        Ok(archive) => {
            let main = main_header_offset(archive);
            if !header_damage(archive)
                .iter()
                .any(|damage| damage.offset == main)
            {
                return None;
            }
            archive_signature(path)?
        }
        Err(error) if not_rar(error) => archive_signature(path)
            .filter(|signature| unrar_finds(path, signature.family, signature.offset))?,
        Err(_) => return None,
    };
    // Every header unrar reads here ends within this much of the signature.
    const RAR4_REACH: u64 = 2 * (u16::MAX as u64 + 7);
    let start = (signature.offset + signature.length) as u64;
    let window = match signature.family {
        rars::ArchiveFamily::Rar15To40 => RAR4_REACH,
        rars::ArchiveFamily::Rar50Plus => 1024 * 1024,
        _ => return None,
    };
    let (bytes, rest) = read_window(path, start, window)?;
    let main = match signature.family {
        rars::ArchiveFamily::Rar15To40 => rar4_main(&bytes),
        _ => rar5_main(&bytes, rest),
    }?;
    Some((signature, main))
}

/// Up to `window` bytes of the file from `start`, and how many bytes the
/// file holds from there.
fn read_window(path: &Path, start: u64, window: u64) -> Option<(Vec<u8>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let rest = file.metadata().ok()?.len().saturating_sub(start);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::new();
    file.take(window).read_to_end(&mut bytes).ok()?;
    Some((bytes, rest))
}

/// unrar's verdict on a RAR 1.5-4 main header, given the bytes after the
/// signature: `None` if it reads, or a readable header follows it.
fn rar4_main(bytes: &[u8]) -> Option<UnreadableMain> {
    let unreadable = |lines: Vec<&'static str>| {
        Some(UnreadableMain {
            code: if bytes.is_empty() { WARNING } else { CHECKSUM },
            lines,
        })
    };
    if bytes.is_empty() {
        return unreadable(vec![UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END]);
    }
    if bytes.len() < 7 {
        return unreadable(vec![CORRUPT_HEADER, MAIN_CORRUPT, UNEXPECTED_END]);
    }
    let size = usize::from(u16::from_le_bytes([bytes[5], bytes[6]]));
    // A header too short to hold its own size is passed over as 7 bytes.
    if size < 7 {
        return unreadable(vec![CORRUPT_HEADER, MAIN_CORRUPT, rar4_header(bytes, 7)?]);
    }
    if bytes[2] == 0x73 {
        rar4_header(bytes, 0)?;
        return match rar4_header_after(bytes, size)? {
            Some(next) => unreadable(vec![MAIN_CORRUPT, next, next]),
            None => unreadable(vec![MAIN_CORRUPT]),
        };
    }
    if size > bytes.len() {
        return unreadable(vec![UNEXPECTED_END, MAIN_CORRUPT, rar4_header(bytes, 7)?]);
    }
    match rar4_header_after(bytes, size)? {
        Some(next) => unreadable(vec![next, MAIN_CORRUPT, next]),
        None => unreadable(vec![MAIN_CORRUPT]),
    }
}

/// What unrar says reading a RAR 1.5-4 block header at `at`: `None` if the
/// header reads.
fn rar4_header(bytes: &[u8], at: usize) -> Option<&'static str> {
    let Some(rest) = bytes.get(at..).filter(|rest| !rest.is_empty()) else {
        return Some(UNEXPECTED_END);
    };
    if rest.len() < 7 {
        return Some(CORRUPT_HEADER);
    }
    let size = usize::from(u16::from_le_bytes([rest[5], rest[6]]));
    if size < 7 {
        return Some(CORRUPT_HEADER);
    }
    if size > rest.len() {
        return Some(UNEXPECTED_END);
    }
    let crc = rars::crc32::crc32(&rest[2..size]) as u16;
    (crc != u16::from_le_bytes([rest[0], rest[1]])).then_some(CORRUPT_HEADER)
}

/// [`rar4_header`] for the header after one that ends at `at`, `Some(None)`
/// where the file ends there, and `None` where a readable header follows.
fn rar4_header_after(bytes: &[u8], at: usize) -> Option<Option<&'static str>> {
    if at == bytes.len() {
        return Some(None);
    }
    rar4_header(bytes, at).map(Some)
}

/// What unrar finds reading a RAR 5 header.
enum Rar5Header {
    /// It reads, checksum and all.
    Valid,
    /// It fits in the file but fails its checksum; the next header is at
    /// `next`, past any data the header claims.
    Corrupt { next: u64 },
    /// Its size can't be read, or is 0.
    Unsized,
    /// It runs past the end of the file.
    Cut,
}

/// Reads a RAR 5 header at `at` in `bytes`, the first of `rest` bytes after
/// the signature: `None` where it lies past what was read.
fn rar5_header(bytes: &[u8], rest: u64, at: u64) -> Option<Rar5Header> {
    if rest.saturating_sub(at) < 7 {
        return Some(Rar5Header::Cut);
    }
    let start = usize::try_from(at).ok()?;
    let head = bytes.get(start..)?.get(..7)?;
    // unrar reads the size from at most 3 bytes.
    let Some((size, length)) = vint(&head[4..]).filter(|&(size, _)| size > 0) else {
        return Some(Rar5Header::Unsized);
    };
    let end = at + 4 + length as u64 + size;
    if end > rest {
        return Some(Rar5Header::Cut);
    }
    let block = bytes.get(start..usize::try_from(end).ok()?)?;
    let stored = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    if rars::crc32::crc32(&block[4..]) == stored {
        return Some(Rar5Header::Valid);
    }
    Some(Rar5Header::Corrupt {
        next: end.saturating_add(rar5_data_size(&block[4 + length..])),
    })
}

/// The data size a RAR 5 header claims, read as unrar reads it whatever
/// its checksum: type, flags, then the extra area's size and the data's.
fn rar5_data_size(header: &[u8]) -> u64 {
    let mut fields = header;
    let mut next = || {
        let (value, length) = vint(fields)?;
        fields = &fields[length..];
        Some(value)
    };
    let _kind = next();
    let flags = next().unwrap_or(0);
    if flags & 1 != 0 {
        next();
    }
    if flags & 2 != 0 {
        return next().unwrap_or(0);
    }
    0
}

/// A RAR 5 variable-length integer at the start of `bytes`, and its length.
fn vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// unrar's verdict on a RAR 5 main header, given the first bytes after the
/// signature and how many there are: `None` if a header that reads comes
/// before anything unrar gives up on. Headers that fail their checksum are
/// each reported, and passed over.
fn rar5_main(bytes: &[u8], rest: u64) -> Option<UnreadableMain> {
    let mut lines = Vec::new();
    let mut at = 0;
    loop {
        if at > 0 && at >= rest {
            if at > rest {
                lines.extend([UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END]);
            } else {
                lines.push(MAIN_CORRUPT);
            }
            break;
        }
        match rar5_header(bytes, rest, at)? {
            Rar5Header::Valid => return None,
            Rar5Header::Corrupt { next } => {
                lines.push(CORRUPT_HEADER);
                at = next;
            }
            Rar5Header::Cut => {
                lines.extend([UNEXPECTED_END, MAIN_CORRUPT, UNEXPECTED_END]);
                break;
            }
            Rar5Header::Unsized => {
                // unrar then reads on 7 bytes further.
                let next = match rar5_header(bytes, rest, at + 7)? {
                    Rar5Header::Cut => UNEXPECTED_END,
                    _ => CORRUPT_HEADER,
                };
                lines.extend([CORRUPT_HEADER, MAIN_CORRUPT, next]);
                break;
            }
        }
    }
    let code = if lines.contains(&CORRUPT_HEADER) {
        CHECKSUM
    } else {
        WARNING
    };
    Some(UnreadableMain { lines, code })
}

/// Reports an archive whose main header unrar can't read: what it found
/// wrong, then a listing's header and nothing to list, or for `x`, `e` and
/// `t` the archive's line and no files to extract.
fn report_unreadable_main(
    command: Command,
    out: Out,
    path: &Path,
    signature: rars::ArchiveSignature,
    main: &UnreadableMain,
    tally: &mut Tally,
) {
    for line in &main.lines {
        out.error(line);
    }
    let format = match signature.family {
        rars::ArchiveFamily::Rar50Plus => "RAR 5",
        _ => "RAR 1.5",
    };
    let notes = Notes {
        sfx: signature.offset > 0,
        ..Notes::default()
    };
    let heading = format!(
        "\nArchive: {}\nDetails: {}\n",
        shown(path),
        notes.line(format)
    );
    match command {
        Command::List(ListStyle::Bare) => {}
        Command::List(ListStyle::Technical { .. }) => out.print(format_args!("{heading}\n")),
        Command::List(_) => out.print(format_args!("{heading}  0 files\n\n")),
        _ => announce(out, command, path),
    }
    tally.unreadable += 1;
    tally.fail(main.code);
}

/// What unrar takes from a RAR 1.3 main header that rars can't read. RAR 1.3
/// headers carry no checksum, so unrar reads whatever follows the signature
/// as one, and finds an empty archive where no file header follows it.
struct Rar13Main {
    flags: u8,
    /// Its size is under 7: unrar says so, and reads on from 7 bytes in.
    corrupt: bool,
    comment: Option<Vec<u8>>,
}

const RAR13_VOLUME: u8 = 0x01;
const RAR13_COMMENT: u8 = 0x02;
const RAR13_LOCK: u8 = 0x04;
const RAR13_SOLID: u8 = 0x08;
const RAR13_PACKED_COMMENT: u8 = 0x10;
/// How much of a RAR 1.3 archive unrar reads its main header from: room for
/// the largest, and the size of a file header after it.
const RAR13_REACH: u64 = u16::MAX as u64 + 21;

/// The signature and main header of a RAR 1.3 archive that rars refuses but
/// unrar lists as empty: `None` for any other, or where unrar would find a
/// file header after the main header.
fn rar13_main(
    path: &Path,
    opened: &rars::Result<Archive<'_>>,
) -> Option<(rars::ArchiveSignature, Rar13Main)> {
    if !opened.as_ref().is_err_and(not_rar) {
        return None;
    }
    let signature = archive_signature(path).filter(|signature| {
        signature.family == rars::ArchiveFamily::Rar13
            && unrar_finds(path, signature.family, signature.offset)
    })?;
    let (bytes, _) = read_window(path, signature.offset as u64, RAR13_REACH)?;
    let field = |at: usize| {
        let pair = bytes.get(at..at + 2)?;
        Some(usize::from(u16::from_le_bytes([pair[0], pair[1]])))
    };
    let flags = *bytes.get(6)?;
    let size = field(4)?;
    let corrupt = size < 7;
    // unrar reads a file header whose size field is there and at least 21,
    // however little of the rest of it is.
    let files = if corrupt { 7 } else { size };
    if field(files + 10).is_some_and(|size| size >= 21) {
        return None;
    }
    // unrar takes nothing from a main header it calls corrupt.
    let main = if corrupt {
        Rar13Main {
            flags: 0,
            corrupt,
            comment: None,
        }
    } else {
        Rar13Main {
            flags,
            corrupt,
            comment: rar13_comment(&bytes),
        }
    };
    Some((signature, main))
}

/// A RAR 1.3 archive comment as unrar reads it from `bytes`, the archive
/// from its signature on: to its length or the end of the file, whatever the
/// main header's size says, and shown up to its first NUL.
fn rar13_comment(bytes: &[u8]) -> Option<Vec<u8>> {
    let flags = *bytes.get(6)?;
    if flags & RAR13_COMMENT == 0 {
        return None;
    }
    let length = bytes.get(7..9)?;
    let length = usize::from(u16::from_le_bytes([length[0], length[1]]));
    let stored = &bytes[9..bytes.len().min(9 + length)];
    let mut comment = if flags & RAR13_PACKED_COMMENT != 0 {
        // unrar shows nothing of a packed comment cut within 4 bytes.
        if stored.len() < 4 {
            return None;
        }
        rar13_unpacked_comment(stored)?
    } else {
        stored.to_vec()
    };
    if let Some(end) = comment.iter().position(|&byte| byte == 0) {
        comment.truncate(end);
    }
    (!comment.is_empty()).then_some(comment)
}

/// A packed RAR 1.3 comment, its unpacked size first, unpacked by reading it
/// from an archive that holds nothing else.
fn rar13_unpacked_comment(stored: &[u8]) -> Option<Vec<u8>> {
    let mut stored = stored.to_vec();
    // unrar unpacks a comment the file cuts short as if zero bytes followed.
    stored.resize(usize::from(u16::MAX) - 9, 0);
    let length = u16::try_from(stored.len()).ok()?;
    let mut bytes = b"RE~^".to_vec();
    bytes.extend_from_slice(&(length + 9).to_le_bytes());
    bytes.push(RAR13_COMMENT | RAR13_PACKED_COMMENT);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&stored);
    rars::rar13::Archive::parse_with_options(&bytes, rars::ArchiveReadOptions::default())
        .ok()?
        .archive_comment()
        .ok()?
}

/// Reports a RAR 1.3 archive as unrar lists it from a main header rars can't
/// read: its comment, then the listing's header and nothing to list, or the
/// archive's line for `x`, `e` and `t`, which then have no files to extract.
fn report_rar13_main(
    command: Command,
    out: Out,
    path: &Path,
    signature: rars::ArchiveSignature,
    main: &Rar13Main,
    tally: &mut Tally,
) {
    if main.corrupt {
        out.error(MAIN_CORRUPT);
    }
    let comment = main
        .comment
        .as_deref()
        .map(|comment| shown_comment(&unrar_text(comment, true)));
    let flag = |mask: u8| main.flags & mask != 0;
    let notes = Notes {
        solid: flag(RAR13_SOLID),
        sfx: signature.offset > 0,
        volume: flag(RAR13_VOLUME).then(|| "volume".to_string()),
        lock: flag(RAR13_LOCK),
        ..Notes::default()
    };
    let heading = format!(
        "\nArchive: {}\nDetails: {}\n",
        shown(path),
        notes.line("RAR 1.4")
    );
    match (command, comment) {
        (Command::List(ListStyle::Bare) | Command::Print, _) | (_, None) => {}
        (Command::List(_), Some(comment)) => {
            out.print(format_args!("\nArchive comment:\n{comment}\n"));
        }
        (_, Some(comment)) => out.info(&format!("\nArchive comment:\n{comment}")),
    }
    match command {
        Command::List(ListStyle::Bare) => {}
        Command::List(ListStyle::Technical { .. }) => out.print(format_args!("{heading}\n")),
        Command::List(_) => out.print(format_args!("{heading}  0 files\n\n")),
        _ => announce(out, command, path),
    }
    if matches!(command, Command::List(_)) {
        tally.worked += 1;
    }
}

/// Where the main archive header starts: straight after the signature.
fn main_header_offset(archive: &Archive<'_>) -> u64 {
    let signature = match archive.family() {
        // RAR 1.3's signature starts its main header.
        rars::ArchiveFamily::Rar13 => 0,
        rars::ArchiveFamily::Rar50Plus => rars::detect::RAR50_SIGNATURE.len(),
        _ => rars::detect::RAR15_SIGNATURE.len(),
    };
    (archive.sfx_offset() + signature) as u64
}

/// The name of the file whose header is at `offset`.
fn header_member<'a>(archive: &'a Archive<'_>, offset: u64) -> Option<&'a [u8]> {
    member_refs(archive)
        .find(|member| member.header_offset() == Some(offset))
        .map(|member| member.name_bytes())
}

/// The volume whose packed data failed the checksum its header gives for it,
/// when that is why a split member failed.
fn damaged_volume(error: &rars::Error) -> Option<usize> {
    volume_of_cause(error).filter(|_| {
        matches!(
            error.root_cause(),
            rars::Error::ChecksumMismatch(
                rars::ChecksumDetail::Crc32 { .. } | rars::ChecksumDetail::Blake2sp
            )
        )
    })
}

fn missing_volume(error: &rars::Error) -> Option<usize> {
    volume_of_cause(error).filter(|_| *error.root_cause() == rars::Error::MissingVolume)
}

/// The volume wrapped directly around the root cause. A volume with a member
/// between it and the cause only says where the member failed, not that the
/// volume itself is at fault.
fn volume_of_cause(error: &rars::Error) -> Option<usize> {
    match error.contexts().last()? {
        rars::Error::InVolume { index, .. } => Some(*index),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn comments_cannot_drive_a_terminal() {
        assert_eq!(
            super::shown_comment("a\u{1b}[2Jb\u{9b}2Jc\td\n"),
            "a'\\033'[2Jb?2Jc\td\n"
        );
    }

    use super::*;

    fn invocation(args: &[&str]) -> Invocation {
        parse(args.iter().map(OsString::from)).unwrap().unwrap()
    }

    #[test]
    fn the_last_word_ending_in_a_separator_is_the_destination() {
        let parsed = invocation(&["x", "-o+", "-p-", "set.part1.rar", "*.txt", "out/"]);
        assert_eq!(parsed.command, Command::Extract { flat: false });
        assert_eq!(parsed.overwrite, Overwrite::Always);
        assert_eq!(parsed.password, PasswordSwitch::Never);
        assert_eq!(parsed.archive, PathBuf::from("set.part1.rar"));
        assert_eq!(parsed.masks, vec![b"*.txt".to_vec()]);
        assert_eq!(parsed.destination, PathBuf::from("out/"));
    }

    #[test]
    fn switches_after_a_double_dash_are_names() {
        let parsed = invocation(&["p", "-inul", "-pSecret", "--", "a.rar", "-odd.txt"]);
        assert!(parsed.silent);
        assert_eq!(
            parsed.password,
            PasswordSwitch::Given(Zeroizing::new(b"Secret".to_vec()))
        );
        assert_eq!(parsed.masks, vec![b"-odd.txt".to_vec()]);
    }

    #[test]
    fn om_switches_choose_the_mark_and_the_files_it_goes_on() {
        let mark = |switches: &[&str]| {
            let parsed = invocation(&[&["x"], switches, &["a.rar"]].concat());
            (parsed.mark_of_the_web, parsed.marked)
        };
        assert_eq!(mark(&[]), (rars::MarkOfTheWeb::Off, vec![]));
        assert_eq!(mark(&["-om"]), (rars::MarkOfTheWeb::Zone, vec![]));
        assert_eq!(mark(&["-OM1"]), (rars::MarkOfTheWeb::Everything, vec![]));
        assert_eq!(mark(&["-om1", "-om-"]), (rars::MarkOfTheWeb::Off, vec![]));
        assert_eq!(
            mark(&["-om=doc;EXE;*.b?t;"]),
            (
                rars::MarkOfTheWeb::Zone,
                vec![b"*.doc".to_vec(), b"*.EXE".to_vec(), b"*.b?t".to_vec()]
            )
        );
        assert_eq!(
            mark(&["-om1=exe"]),
            (rars::MarkOfTheWeb::Everything, vec![b"*.exe".to_vec()])
        );
        assert!(parse(["x", "-omx", "a.rar"].map(OsString::from)).is_err());
    }

    #[test]
    fn y_does_not_undo_an_explicit_keep() {
        assert_eq!(
            invocation(&["x", "-o-", "-y", "a.rar"]).overwrite,
            Overwrite::Never
        );
        assert_eq!(
            invocation(&["x", "-y", "a.rar"]).overwrite,
            Overwrite::Always
        );
    }

    #[test]
    fn help_and_bad_commands() {
        assert!(parse(Vec::<OsString>::new()).unwrap().is_none());
        assert!(parse(["-inul", "-?"].map(OsString::from))
            .unwrap()
            .is_none());
        assert!(parse(["q", "a.rar"].map(OsString::from)).is_err());
        assert!(parse(["x"].map(OsString::from)).is_err());
    }

    #[test]
    fn masks_match_paths_or_bare_names() {
        let masks = |list: &[&str]| {
            list.iter()
                .map(|m| m.as_bytes().to_vec())
                .collect::<Vec<_>>()
        };
        assert!(selected(&masks(&[]), b"any/thing"));
        assert!(selected(&masks(&["*.txt"]), b"sub/a.txt"));
        let rar4_name = unrar_name(br"sub\a.txt", Backslash::Separator);
        assert!(selected(&masks(&["sub/a.txt"]), &rar4_name));
        assert!(!selected(&masks(&["other/*.txt"]), b"sub/a.txt"));
        assert!(selected(&masks(&["s?b/*"]), b"sub/b.bin"));
        assert!(!selected(&masks(&["a.txt"]), b"sub/b.txt"));
    }

    /// Issue #564, as unrar matches masks.
    #[test]
    fn masks_match_as_unrar_does() {
        let matches =
            |mask: &str, name: &str| selected(&[mask.as_bytes().to_vec()], name.as_bytes());
        // A plain name is a path from the root, and takes a directory's contents.
        assert!(matches("a.txt", "a.txt"));
        assert!(!matches("a.txt", "sub/a.txt"));
        assert!(matches("sub", "sub"));
        assert!(matches("sub", "sub/deeper/a.txt"));
        assert!(!matches("sub", "subway.txt"));
        assert!(matches("sub/deeper", "sub/deeper/a.txt"));
        assert!(!matches("deeper", "sub/deeper"));
        // Wildcards without a path match the name in any directory, and only it.
        assert!(matches("*.txt", "sub/deeper/a.txt"));
        assert!(matches("s*", "sub"));
        assert!(!matches("s*", "sub/a.txt"));
        assert!(matches("?.txt", "sub/b.txt"));
        // With a path, `*` reaches into subdirectories.
        assert!(matches("sub/*.txt", "sub/deeper/a.txt"));
        assert!(matches("*/a.txt", "sub/deeper/a.txt"));
        assert!(!matches("*/a.txt", "a.txt"));
        // DOS rules for extensions.
        assert!(matches("*.*", "sub"));
        assert!(matches("sub.*", "sub"));
        assert!(matches("*.", "sub/deeper"));
        assert!(!matches("*.", "a.txt"));
        // A separator at the end changes nothing.
        assert!(matches("sub/", "sub/a.txt"));
        // Case and backslashes in masks are the host's.
        assert_eq!(matches("A.TXT", "a.txt"), cfg!(windows));
        assert_eq!(matches(r"sub\a.txt", "sub/a.txt"), cfg!(windows));
    }

    #[test]
    fn an_existing_directory_ends_the_masks() {
        // A directory that is there, named without a trailing separator.
        let dir = env!("CARGO_MANIFEST_DIR");
        let parsed = invocation(&["x", "a.rar", "*.txt", dir]);
        assert_eq!(parsed.destination, PathBuf::from(dir));
        assert_eq!(parsed.masks, vec![b"*.txt".to_vec()]);
        // Only extraction has a destination to find.
        let parsed = invocation(&["t", "a.rar", dir]);
        assert_eq!(parsed.destination, PathBuf::new());
        assert!(invocation(&["x", "-ver", "a.rar"]).versions);
    }
}
