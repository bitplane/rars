//! The `rars` and `unrars` command-line tools. Not a stable API: the binaries are the interface.

/// Where the unit tests write their files. Shared with the integration tests
/// by path rather than by API.
#[cfg(test)]
#[path = "../tests/support/scratch.rs"]
mod scratch;

mod add_plan;
mod append;
mod cli;
mod delete;
mod error;
mod input;
mod output;
mod password;
mod progress;
mod repair;
mod unrars;
use rars::timestamp as time;
pub use unrars::{unrars_main, unrars_run};
mod volumes;

use cli::{AddArgs, Command, ExtractArgs, InfoArgs, PasswordArgs, TestArgs};
use error::{CliError, CliResult};
use input::add_inputs;
use output::{
    damaged_member_warning, incomplete_member_warning, kept_broken_warning, print_ok_entry,
    print_ok_name, restore_output_metadata, warn_archive_structure, OverwritePolicy,
};
use password::{
    classify_rars_error, ensure_password_for_archives_extract, error_is_password_class,
    for_each_archive_prompting, parse_archives_prompting, password_bytes,
    read_archive_path_prompting_with_options, refuse_wrong_password, resolve_password, Password,
};
use progress::{CliProgress, ReadProgress};
use rars::extract_engine::ExtractEngine;
use rars::filename::LegacyNameEncoding;
use rars::output_links::Settled;
use rars::output_staging::failed_entry_name;
use rars::volume_name::{self, VolumeNaming};
use rars::{
    test_volumes_with_options_and_callback, Archive as DetectedArchive, ArchiveReadOptions,
    ArchiveReader, ArchiveVersion,
};
use repair::cmd_repair;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::format_filetime_utc;
use volumes::{discover_sibling_volumes, refuse_existing_set, sort_volume_paths, split_at_gaps};

const RAR50_STRUCTURAL_RR_WARNING: &str =
    "warning: RAR 5 recovery writer emits validation-ready RR metadata; WinRAR recovery layout matching is not expected";

#[doc(hidden)]
pub fn rars_main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(err.exit_code());
    }
}

/// The `rars` command line as clap describes it, for the generator of its man
/// pages and shell completions (crates/rars-manpages).
#[doc(hidden)]
pub fn command() -> clap::Command {
    <cli::Cli as clap::CommandFactory>::command()
}

impl From<rars::Error> for CliError {
    fn from(error: rars::Error) -> Self {
        let message = format!("{error}{}", retry_hint(&error));
        if error_is_password_class(&error) {
            Self::password(message)
        } else {
            Self::general(message)
        }
    }
}

fn run() -> CliResult<()> {
    let cli = cli::parse();
    configure_threads(cli.threads)?;
    match cli.command {
        Command::Info(args) => cmd_info(args),
        Command::Test(args) => cmd_test(args, &ReadProgress::new(cli.progress)),
        Command::Extract(args) => cmd_extract(args, &ReadProgress::new(cli.progress)),
        Command::Repair(args) => cmd_repair(args, CliProgress::for_reading(cli.progress)),
        Command::Add(args) => cmd_add(args, CliProgress::new(cli.progress)),
        Command::Delete(args) => delete::cmd_delete(args, CliProgress::new(cli.progress)),
    }
}

fn configure_threads(threads: Option<usize>) -> CliResult<()> {
    let default_threads = std::thread::available_parallelism()
        .ok()
        .map(std::num::NonZeroUsize::get);
    let mut builder = rayon::ThreadPoolBuilder::new();
    let selected_threads = threads.or(default_threads);
    if let Some(threads) = selected_threads {
        builder = builder.num_threads(threads);
    }
    if selected_threads == Some(1) {
        builder = builder.use_current_thread();
    }
    builder
        .build_global()
        .map_err(|err| CliError::general(format!("failed to configure parallel workers: {err}")))
}

/// A line telling the user which option would let a refused operation run.
fn retry_hint(error: &rars::Error) -> String {
    match error.root_cause() {
        rars::Error::Rar3VmProgramRefused => {
            "\nhint: retry with --allow-rar3-vm if you trust this archive".to_string()
        }
        rars::Error::Rar50BufferedDecodeLimitExceeded { required, .. } => format!(
            "\nhint: retry with --max-rar50-buffered-member-bytes {required} if you trust this archive and have enough memory"
        ),
        _ => String::new(),
    }
}

fn display_text(text: impl AsRef<str>) -> String {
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

fn display_bytes_lossy(bytes: &[u8]) -> String {
    display_text(String::from_utf8_lossy(bytes))
}

fn cmd_info(args: InfoArgs) -> CliResult<()> {
    let scratch = args.read_options.scratch();
    let mut password = resolve_password_args(&args.password)?;
    let mut unread_comment = None;
    for_each_archive_prompting(
        &args.paths,
        &mut password,
        &args.read_options,
        |path, archive, password| {
            refuse_wrong_password(
                &[path.to_path_buf()],
                std::slice::from_ref(&archive),
                password,
                &args.read_options,
            )?;
            let path_display = path.to_string_lossy();
            let path = path_display.as_ref();
            let family = archive.family();
            if args.verbose {
                println!("{path}: {family:?} at offset {}", archive.sfx_offset());
            } else {
                print_terse_header(path, &archive);
            }
            warn_archive_structure(Path::new(path), &archive);
            let mut options = args.read_options.options(password, scratch.as_ref());
            if options.legacy_name_encoding == Some(LegacyNameEncoding::Detect) {
                options.legacy_name_encoding = archive.detect_legacy_name_encoding();
            }
            let comment = info_comment(path, &archive, options, &mut unread_comment);
            let comment = comment.as_deref();
            if !args.verbose {
                return info_terse(&archive, comment, options);
            }
            match archive {
                DetectedArchive::Rar13(archive) => {
                    info_rar13_verbose(path, &archive, comment, options)?
                }
                DetectedArchive::Rar15To40(archive) => {
                    info_rar15_40_verbose(path, &archive, comment, options)?
                }
                DetectedArchive::Rar50Plus(archive) => info_rar50_verbose(&archive, comment)?,
                _ => {
                    return Err(CliError::general(format!(
                        "archive family {family:?} is not handled by info output"
                    )));
                }
            }
            Ok(())
        },
    )?;
    unread_comment.map_or(Ok(()), Err)
}

fn print_terse_header(path: &str, archive: &DetectedArchive) {
    let label = match archive {
        DetectedArchive::Rar13(_) => "RAR 1.3",
        DetectedArchive::Rar15To40(_) => "RAR 1.5-4.x",
        DetectedArchive::Rar50Plus(_) => "RAR 5.0+",
        _ => "unknown",
    };
    let sfx_offset = archive.sfx_offset();
    if sfx_offset > 0 {
        println!("{path}: {label} (SFX, payload at offset {sfx_offset})");
    } else {
        println!("{path}: {label}");
    }
}

fn render_comment_safe(bytes: &[u8]) -> String {
    // Strip trailing NUL terminators, decode lossily, then escape ANSI-dangerous
    // control characters so a hostile comment can't smuggle terminal escapes
    // through us. Tabs and newlines pass through verbatim.
    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let text = String::from_utf8_lossy(&bytes[..end]);
    let trimmed = text.trim_end_matches(['\0', '\r', '\n']);
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch == '\t' || ch == '\n' || !ch.is_control() {
            out.push(ch);
        } else {
            out.push_str(&format!("\\x{:02x}", ch as u32));
        }
    }
    out
}

fn print_comment(indent: &str, bytes: &[u8]) {
    let rendered = render_comment_safe(bytes);
    if rendered.is_empty() {
        return;
    }
    if rendered.contains('\n') {
        println!("{indent}Comment:");
        for line in rendered.lines() {
            println!("{indent}  {line}");
        }
    } else {
        println!("{indent}Comment: {rendered}");
    }
}

fn print_entry_table<I>(rows: I)
where
    I: IntoIterator<Item = (u64, u64, String)>,
{
    let rows: Vec<(u64, u64, String)> = rows.into_iter().collect();
    if rows.is_empty() {
        return;
    }
    let size_w = rows
        .iter()
        .map(|(unp, _, _)| unp.to_string().len())
        .max()
        .expect("entry table is nonempty")
        .max(4);
    let pack_w = rows
        .iter()
        .map(|(_, pack, _)| pack.to_string().len())
        .max()
        .expect("entry table is nonempty")
        .max(6);
    println!("  {:>size_w$}  {:>pack_w$}  Name", "Size", "Packed");
    for (unp, pack, name) in &rows {
        println!("  {unp:>size_w$}  {pack:>pack_w$}  {name}");
    }
}

fn display_legacy_name(
    name: &[u8],
    unicode: bool,
    encoding: Option<rars::filename::LegacyNameEncoding>,
) -> rars::Result<String> {
    Ok(display_bytes_lossy(&rars::filename::decoded_name(
        name, unicode, encoding,
    )?))
}

/// The archive comment for `info` to show. One that is damaged or can't be
/// read is a warning, so the rest still shows; a RAR 5 one shows whatever its
/// checksum says. `unread` takes the error to end with if something other
/// than damage kept it from being read, a password over anything else.
fn info_comment(
    path: &str,
    archive: &DetectedArchive,
    options: ArchiveReadOptions<'_>,
    unread: &mut Option<CliError>,
) -> Option<Vec<u8>> {
    let error = match archive.comment_with_options(options) {
        Ok(comment) => {
            if let Err(error) = archive.test_comment_with_options(options) {
                eprintln!("warning: archive comment in '{path}' is damaged: {error}");
            }
            return comment;
        }
        Err(error) => error,
    };
    eprintln!(
        "warning: failed to decode archive comment '{path}': {error}{}",
        retry_hint(&error)
    );
    let damaged = matches!(
        error.kind(),
        rars::ErrorKind::InvalidArchive | rars::ErrorKind::ChecksumMismatch
    );
    if !damaged && (unread.is_none() || error_is_password_class(&error)) {
        *unread = Some(classify_rars_error(error, |_| {
            format!("the archive comment in '{path}' could not be read")
        }));
    }
    None
}

/// The archive comment and one line per member, then what only one family has:
/// RAR 5 archive metadata ahead, and RAR 1.5-4 subblocks or RAR 5 services after.
fn info_terse(
    archive: &DetectedArchive,
    comment: Option<&[u8]>,
    options: ArchiveReadOptions<'_>,
) -> CliResult<()> {
    if let Some(metadata) = match archive {
        DetectedArchive::Rar50Plus(archive) => archive.main.archive_metadata(),
        _ => None,
    } {
        if let Some(name) = &metadata.name {
            println!("  Archive name: {}", display_bytes_lossy(name));
        }
        if let Some(creation_time) = metadata.creation_time {
            println!("  Created: {}", format_filetime_utc(creation_time));
        }
    }
    if let Some(comment) = comment {
        print_comment("  ", comment);
    }
    print_entry_table(
        archive
            .members()
            .map(|member| {
                let mut name =
                    display_bytes_lossy(&member.decoded_name(options.legacy_name_encoding)?);
                if let rars::ArchiveMemberDetail::Rar50Plus {
                    redirection: Some(redirection),
                    ..
                } = &member.detail
                {
                    name.push_str(" → ");
                    name.push_str(&display_bytes_lossy(&redirection.target_name));
                }
                Ok((member.meta.unpacked_size, member.meta.packed_size, name))
            })
            .collect::<rars::Result<Vec<_>>>()?,
    );
    match archive {
        DetectedArchive::Rar15To40(archive) => {
            let kinds: Vec<String> = archive
                .new_subs()
                .map(|sub| format!("{:?}", sub.kind))
                .collect();
            if !kinds.is_empty() {
                println!("  Subblocks: {}", kinds.join(", "));
            }
        }
        DetectedArchive::Rar50Plus(archive) => {
            // The archive comment is shown above, so its service isn't listed again.
            let names: Vec<String> = archive
                .services()
                .filter(|service| comment.is_none() || service.name != b"CMT")
                .map(|service| service_label(&service.name))
                .collect();
            if !names.is_empty() {
                println!("  Services: {}", names.join(", "));
            }
        }
        _ => {}
    }
    Ok(())
}

fn info_rar13_verbose(
    path: &str,
    archive: &rars::rar13::Archive,
    comment: Option<&[u8]>,
    options: ArchiveReadOptions<'_>,
) -> CliResult<()> {
    println!(
        "  rar13 main: flags={:#04x} head_size={} sfx_offset={}",
        archive.main.flags, archive.main.head_size, archive.sfx_offset
    );
    if archive.main.has_archive_comment() {
        println!(
            "  archive comment extension: {} bytes{}",
            archive.main.extra.len(),
            if archive.main.has_packed_comment() {
                " (packed)"
            } else {
                ""
            }
        );
    }
    if let Some(comment) = comment {
        println!("  comment: {}", display_bytes_lossy(comment));
    }
    if let Some(av) = archive
        .authenticity_verification()
        .map_err(|err| format!("failed to parse authenticity verification in '{path}': {err}"))?
    {
        println!(
            "  authenticity verification: structural size={} cipher_body={} status=not-cryptographically-verified",
            av.size,
            av.cipher_body.len()
        );
    }
    for (index, entry) in archive.entries.iter().enumerate() {
        println!(
            "  #{index}: {} pack={} unp={} method={} flags={:#04x} attr={:#04x} checksum={:#06x}",
            display_legacy_name(&entry.name, false, options.legacy_name_encoding)?,
            entry.header.pack_size,
            entry.header.unp_size,
            entry.header.method,
            entry.header.flags,
            entry.header.file_attr,
            entry.header.file_crc
        );
        if let Some(comment) = entry.file_comment().map_err(|err| {
            format!(
                "failed to decode file comment '{}' in '{path}': {err}",
                display_text(entry.name_lossy())
            )
        })? {
            println!("    comment: {}", display_bytes_lossy(&comment));
        }
    }
    Ok(())
}

fn info_rar15_40_verbose(
    path: &str,
    archive: &rars::rar15_40::Archive,
    comment: Option<&[u8]>,
    options: ArchiveReadOptions<'_>,
) -> CliResult<()> {
    println!(
        "  rar15-40 main: flags={:#06x} head_size={} sfx_offset={}",
        archive.main.flags, archive.main.head_size, archive.sfx_offset
    );
    if let Some(comment) = comment {
        println!("  comment: {}", display_bytes_lossy(comment));
    }
    for (index, file) in archive.files().enumerate() {
        println!(
            "  #{index}: {} pack={} unp={} method={:#04x} flags={:#06x} attr={:#010x} crc={:#010x} ver={}",
            display_legacy_name(&file.name, file.name_is_unicode(), options.legacy_name_encoding)?,
            file.pack_size,
            file.unp_size,
            file.method,
            file.block.flags,
            file.attr,
            file.file_crc,
            file.unp_ver
        );
        if let Some(comment) = file.file_comment().map_err(|err| {
            format!(
                "failed to decode file comment '{}' in '{path}': {err}",
                display_text(file.name_lossy())
            )
        })? {
            println!("    comment: {}", display_bytes_lossy(&comment));
        }
    }
    for sub in archive.new_subs() {
        println!(
            "  subblock: {:?} {} pack={} unp={} method={:#04x} flags={:#06x}",
            sub.kind,
            display_text(sub.name_lossy()),
            sub.file.pack_size,
            sub.file.unp_size,
            sub.file.method,
            sub.file.block.flags
        );
    }
    Ok(())
}

fn service_label(name: &[u8]) -> String {
    match name {
        b"QO" => "quick-open".to_string(),
        b"RR" => "recovery".to_string(),
        b"CMT" => "comment".to_string(),
        b"ACL" => "acl".to_string(),
        b"STM" => "stream".to_string(),
        other => display_bytes_lossy(other),
    }
}

fn info_rar50_verbose(archive: &rars::rar50::Archive, comment: Option<&[u8]>) -> CliResult<()> {
    println!(
        "  rar50 main: flags={:#06x} header_size={} sfx_offset={}",
        archive.main.archive_flags, archive.main.block.header_size, archive.sfx_offset
    );
    if let Some(metadata) = archive.main.archive_metadata() {
        if let Some(name) = &metadata.name {
            println!("  archive name: {}", display_bytes_lossy(name));
        }
        if let Some(creation_time) = metadata.creation_time {
            println!(
                "  archive creation time: {} ({creation_time:#018x})",
                format_filetime_utc(creation_time)
            );
        }
    }
    if let Some(comment) = comment {
        println!("  comment: {}", display_bytes_lossy(comment));
    }
    for (index, file) in archive.files().enumerate() {
        let compression_info = file.decoded_compression_info().map_err(|err| {
            format!(
                "failed to decode RAR 5 compression info for '{}': {err}",
                display_text(file.name_lossy())
            )
        })?;
        println!(
            "  #{index}: {} pack={} unp={} algo={} method={} solid={} dict={} flags={:#06x} attr={:#010x} crc={}",
            display_text(file.name_lossy()),
            file.packed_size(),
            file.unpacked_size,
            compression_info.algorithm_version,
            compression_info.method,
            compression_info.solid,
            compression_info.dictionary_size,
            file.block.flags,
            file.attributes,
            file.data_crc32
                .map(|crc| format!("{crc:#010x}"))
                .unwrap_or_else(|| "none".to_string())
        );
        if let Some(redirection) = &file.redirection {
            println!(
                "       redirection: type={} flags={:#x} target={}",
                redirection.redirection_type,
                redirection.flags,
                display_bytes_lossy(&redirection.target_name)
            );
        }
    }
    let mut suppressed_archive_cmt = comment.is_some();
    for service in archive.services() {
        if suppressed_archive_cmt && service.name == b"CMT" {
            suppressed_archive_cmt = false;
            continue;
        }
        println!(
            "  service: {} pack={} unp={} flags={:#06x}",
            display_text(service.name_lossy()),
            service.packed_size(),
            service.unpacked_size,
            service.block.flags
        );
    }
    Ok(())
}

fn cmd_test(args: TestArgs, progress: &Arc<ReadProgress>) -> CliResult<()> {
    let scratch = args.read_options.scratch();
    let mut password = resolve_password_args(&args.password)?;
    let paths = volume_set_paths(args.paths);
    let (runs, gaps) = split_at_gaps(&paths);
    warn_missing_volumes(&gaps);
    let mut archives = if paths.len() == 1 {
        vec![read_archive_path_prompting_with_options(
            &paths[0],
            &mut password,
            &args.read_options,
        )?]
    } else {
        parse_archives_prompting(&paths, &mut password, &args.read_options)?
    };
    let truncated = warn_truncated(&paths, &archives);
    let mut skipped = 0;
    let mut passed_over = PassedOver::default();
    for run in runs {
        let paths = &paths[run.clone()];
        let archives = &mut archives[run];
        skipped += skip_incomplete_members(paths, archives);
        passed_over += test_volume_run(
            paths,
            archives,
            &mut password,
            &args.read_options,
            scratch.as_ref(),
            progress,
        )?;
    }
    passed_over.password_result(&paths)?;
    incomplete_set_result(gaps.len(), skipped)?;
    passed_over.result(&paths)?;
    truncated_result(&truncated)
}

/// Members a command went past: damaged, or locked without their password.
/// `test` also counts members with no name, and damaged archive comments.
#[derive(Default, Clone, Copy)]
struct PassedOver {
    damaged: usize,
    locked: usize,
    refused: usize,
    unnamed: usize,
    comments: usize,
    /// Damaged headers `x --keep-broken` read past.
    headers: usize,
}

impl std::ops::AddAssign for PassedOver {
    fn add_assign(&mut self, other: Self) {
        self.damaged += other.damaged;
        self.locked += other.locked;
        self.refused += other.refused;
        self.unnamed += other.unnamed;
        self.comments += other.comments;
        self.headers += other.headers;
    }
}

impl PassedOver {
    /// Fails a command that went past members its password didn't open, after
    /// it has done what it could. This has its own exit status, so it comes
    /// before any other result.
    fn password_result(self, paths: &[PathBuf]) -> CliResult<()> {
        let (problem, count) = match self {
            Self { locked: 1.., .. } => ("a password is required", self.locked),
            Self { refused: 1.., .. } => ("the password is wrong", self.refused),
            _ => return Ok(()),
        };
        Err(CliError::password(format!(
            "{problem} for {count} member(s) in '{}'",
            display_paths(paths)
        )))
    }

    /// Fails a command that went past members for any other reason, after it
    /// has done what it could.
    fn result(self, paths: &[PathBuf]) -> CliResult<()> {
        let paths = display_paths(paths);
        let mut problems = Vec::new();
        if self.damaged > 0 {
            problems.push(format!("{} damaged member(s)", self.damaged));
        }
        if self.unnamed > 0 {
            problems.push(format!("{} member(s) with no name", self.unnamed));
        }
        if self.comments > 0 {
            problems.push("a damaged archive comment".to_string());
        }
        if self.headers > 0 {
            problems.push(format!("{} damaged header(s)", self.headers));
        }
        if problems.is_empty() {
            return Ok(());
        }
        Err(CliError::general(format!(
            "{} in '{paths}'",
            problems.join(", ")
        )))
    }
}

/// The members `test` or `x` fails on, as the library reports them: it warns
/// about each and carries on with the next, unless the error says nothing
/// about the member itself. `test` also prints each member that passes, in
/// archive order: one has passed once the next one starts, or the run ends,
/// with no error for it.
struct DamagedMembers<'p> {
    path: &'p Path,
    progress: &'p Arc<ReadProgress>,
    count: AtomicUsize,
    /// Members that need the password no one gave.
    locked: AtomicUsize,
    /// Members the password given doesn't open, though it opens others.
    refused: AtomicUsize,
    /// Members `test` found with no name, which `x` cannot write.
    unnamed: AtomicUsize,
    /// The member `test` last started, not yet known to pass.
    testing: Mutex<Option<rars::ExtractedEntryMeta>>,
    /// One of our own callbacks failed, and its error ends the run.
    callback_failed: AtomicBool,
    /// Under `x --keep-broken`, the member whose output is open.
    keep_broken: Option<&'p KeptBroken>,
}

impl<'p> DamagedMembers<'p> {
    fn new(path: &'p Path, progress: &'p Arc<ReadProgress>) -> Self {
        Self {
            keep_broken: None,
            path,
            progress,
            count: AtomicUsize::new(0),
            locked: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            unnamed: AtomicUsize::new(0),
            testing: Mutex::new(None),
            callback_failed: AtomicBool::new(false),
        }
    }

    /// The library's member error handler.
    fn handle(
        &self,
        member: &rars::ArchiveMember,
        error: &rars::Error,
    ) -> rars::Result<rars::ExtractionErrorAction> {
        self.settle(Some(&member.meta.name));
        // A wrong password, an I/O error or our own output failing ends the run.
        if self.callback_failed.load(Ordering::Relaxed) || error.ends_extraction() {
            return Ok(rars::ExtractionErrorAction::Abort);
        }
        if matches!(error.root_cause(), rars::Error::MemberEndedEarly { .. }) {
            // Only `test` asks for this: the member is whole, its size is wrong.
            self.progress.suspend(|| {
                print_ok_name(&member.meta.name, false);
                eprintln!(
                    "{}",
                    damaged_member_warning(self.path, &member.meta.name, error, "")
                );
            });
            return Ok(rars::ExtractionErrorAction::Continue);
        }
        let password_class = error_is_password_class(error);
        if !password_class
            && self
                .keep_broken
                .is_some_and(|kept| kept.keep(&member.meta.name))
        {
            // Its output stays, and is finished like a verified member's.
            let warning = kept_broken_warning(self.path, &member.meta.name, error);
            self.progress.suspend(|| eprintln!("{warning}"));
            self.count.fetch_add(1, Ordering::Relaxed);
            return Ok(rars::ExtractionErrorAction::Continue);
        }
        // A publish that failed after its member settled is told of at a later one.
        let name = failed_entry_name(error).unwrap_or(&member.meta.name);
        let warning = damaged_member_warning(self.path, name, error, &retry_hint(error));
        self.progress.suspend(|| eprintln!("{warning}"));
        let count = match error.kind() {
            rars::ErrorKind::PasswordRequired => &self.locked,
            rars::ErrorKind::BadPassword => &self.refused,
            _ => &self.count,
        };
        count.fetch_add(1, Ordering::Relaxed);
        Ok(rars::ExtractionErrorAction::Continue)
    }

    /// `test`'s callback, as each member starts. A member with no name is
    /// still checked, but reported, since `x` has no name to write it under.
    fn testing(&self, meta: &rars::ExtractedEntryMeta) {
        self.settle(None);
        self.progress.reached(&meta.name);
        if meta.name.is_empty() {
            self.progress.suspend(|| {
                eprintln!("warning: {}: a member has no name", self.path.display());
            });
            self.unnamed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *lock(&self.testing) = Some(meta.clone());
    }

    /// Prints the member being tested as passed, unless it is the one named as failed.
    fn settle(&self, failed: Option<&[u8]>) {
        if let Some(entry) = lock(&self.testing).take() {
            if failed != Some(entry.name.as_slice()) {
                // Redrawing the bar for each line would slow a redirected listing.
                if std::io::stdout().is_terminal() {
                    self.progress.suspend(|| print_ok_entry(&entry));
                } else {
                    print_ok_entry(&entry);
                }
            }
        }
    }

    /// Notes that one of our callbacks failed, so its error is not gone past.
    fn callback<T>(&self, result: rars::Result<T>) -> rars::Result<T> {
        if result.is_err() {
            self.callback_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    fn passed_over(&self) -> PassedOver {
        PassedOver {
            damaged: self.count.load(Ordering::Relaxed),
            locked: self.locked.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            unnamed: self.unnamed.load(Ordering::Relaxed),
            ..PassedOver::default()
        }
    }
}

/// For `x --keep-broken` and `unrars -kb`: the member whose output the
/// library opened last, so one it fails on after delivering its bytes can be
/// kept. The library reports a member's failure before it opens the next.
#[derive(Default)]
struct KeptBroken {
    open: Mutex<Option<Vec<u8>>>,
}

impl KeptBroken {
    /// Opens a member's output, noting it if there is one to keep.
    fn open(
        &self,
        engine: &mut ExtractEngine<'_>,
        meta: &rars::ExtractedEntryMeta,
    ) -> rars::Result<Box<dyn Write + Send>> {
        *lock(&self.open) = None;
        let outputs = engine.opened();
        let writer = engine.open_settled(meta)?;
        if engine.opened() > outputs {
            *lock(&self.open) = Some(meta.name.clone());
        }
        Ok(writer)
    }

    /// A member that is no file of ours, such as a link, is next.
    fn close(&self) {
        *lock(&self.open) = None;
    }

    /// Whether the member the library failed on has an output to keep. Its
    /// output is then published as a verified member's is.
    fn keep(&self, member: &[u8]) -> bool {
        lock(&self.open).take().is_some_and(|open| open == member)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Nothing panics while holding these locks except printing.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Warns about each archive whose file ends early or that has malformed
/// blocks passed over, returning the paths of those whose cut may have lost
/// members. A cut that can't have, such as one inside the end block, stays a
/// warning: the members decide whether the command fails.
fn warn_truncated(paths: &[PathBuf], archives: &[DetectedArchive]) -> Vec<PathBuf> {
    paths
        .iter()
        .zip(archives)
        .filter_map(|(path, archive)| {
            warn_archive_structure(path, archive);
            let truncation = archive.truncation()?;
            (!truncation.members_complete).then(|| path.clone())
        })
        .collect()
}

/// Fails a command that read a truncated archive, after it has done what it could.
fn truncated_result(truncated: &[PathBuf]) -> CliResult<()> {
    match truncated {
        [] => Ok(()),
        [path] => Err(CliError::general(format!(
            "archive '{}' is truncated",
            path.display()
        ))),
        paths => Err(CliError::general(format!(
            "truncated volumes: {}",
            display_paths(paths)
        ))),
    }
}

/// Tests one archive, or one run of consecutive volumes, printing each
/// member's result as it goes. Returns the members it went past.
fn test_volume_run(
    paths: &[PathBuf],
    archives: &[DetectedArchive],
    password: &mut Option<Password>,
    read_options: &cli::ReadOptionsArgs,
    scratch: Option<&rars::Rar50Scratch>,
    progress: &Arc<ReadProgress>,
) -> CliResult<PassedOver> {
    let damaged = DamagedMembers::new(&paths[0], progress);
    let handler = |member: &rars::ArchiveMember, error: &rars::Error| damaged.handle(member, error);
    let tested = |meta: &rars::ExtractedEntryMeta| {
        damaged.testing(meta);
        Ok(())
    };
    ensure_password_for_archives_extract(archives, password)?;
    refuse_wrong_password(paths, archives, password_bytes(password), read_options)?;
    progress.begin("Testing", archives);
    if let [archive] = archives {
        let options = read_options
            .options(password_bytes(password), scratch)
            .with_strict_member_sizes(true)
            .with_member_error_handler(&handler);
        archive
            .test_with_options_and_callback(options, tested)
            .map_err(|err| {
                classify_rars_error(err, |err| {
                    format!(
                        "failed to test archive '{}': {err}{}",
                        paths[0].display(),
                        retry_hint(err)
                    )
                })
            })?;
    } else {
        let options = read_options
            .options(password_bytes(password), scratch)
            .with_strict_member_sizes(true)
            .with_member_error_handler(&handler);
        test_volumes_with_options_and_callback(archives, options, tested).map_err(|err| {
            classify_rars_error(err, |err| {
                format!(
                    "failed to test volume set '{}': {err}{}",
                    display_paths(paths),
                    retry_hint(err)
                )
            })
        })?;
    }
    damaged.settle(None);
    progress.finish();
    let mut passed_over = damaged.passed_over();
    passed_over += test_archive_comment(&paths[0], &archives[0], password, read_options, scratch)?;
    Ok(passed_over)
}

/// Checks the archive comment, which `test` reports like a damaged member.
/// A run that starts past the first volume has none.
fn test_archive_comment(
    path: &Path,
    archive: &DetectedArchive,
    password: &Option<Password>,
    read_options: &cli::ReadOptionsArgs,
    scratch: Option<&rars::Rar50Scratch>,
) -> CliResult<PassedOver> {
    let options = read_options.options(password_bytes(password), scratch);
    let Err(error) = archive.test_comment_with_options(options) else {
        return Ok(PassedOver::default());
    };
    if matches!(
        error.kind(),
        rars::ErrorKind::Cancelled | rars::ErrorKind::Io
    ) {
        return Err(classify_rars_error(error, |error| {
            format!("failed to test archive '{}': {error}", path.display())
        }));
    }
    eprintln!(
        "warning: {}: archive comment: {error}{}",
        path.display(),
        retry_hint(&error)
    );
    Ok(if error_is_password_class(&error) {
        PassedOver {
            locked: 1,
            ..PassedOver::default()
        }
    } else {
        PassedOver {
            comments: 1,
            ..PassedOver::default()
        }
    })
}

/// The volumes `test` and `x` read: the named archive's whole set, or the paths given, in volume order.
fn volume_set_paths(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    if paths.len() == 1 {
        let discovered = discover_sibling_volumes(&paths[0]);
        if discovered.len() > 1 {
            return discovered;
        }
    } else {
        sort_volume_paths(&mut paths);
    }
    paths
}

fn display_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn warn_missing_volumes(gaps: &[(PathBuf, PathBuf)]) {
    for (first, last) in gaps {
        if first == last {
            eprintln!("warning: volume '{}' is missing", first.display());
        } else {
            eprintln!(
                "warning: volumes '{}' to '{}' are missing",
                first.display(),
                last.display()
            );
        }
    }
}

/// Drops the members a run of volumes holds only part of, warning about each.
fn skip_incomplete_members(paths: &[PathBuf], archives: &mut [DetectedArchive]) -> usize {
    let incomplete = rars::drop_incomplete_members(archives);
    for member in &incomplete {
        eprintln!(
            "{}",
            incomplete_member_warning(&paths[member.volume], member)
        );
    }
    incomplete.len()
}

/// Fails a command that skipped members of a partial volume set, after it has
/// done what it could. A gap in the volume names alone only warns: a member
/// that crosses it is split, and skipped, so with none skipped every member
/// on either side was read whole.
fn incomplete_set_result(gaps: usize, skipped: usize) -> CliResult<()> {
    if skipped == 0 {
        return Ok(());
    }
    let mut problems = Vec::new();
    if gaps > 0 {
        problems.push(format!("{gaps} gap(s) in the volume names"));
    }
    problems.push(format!("{skipped} split member(s) skipped"));
    Err(CliError::general(format!(
        "incomplete volume set: {}",
        problems.join(", ")
    )))
}

fn cmd_extract(mut args: ExtractArgs, progress: &Arc<ReadProgress>) -> CliResult<()> {
    // Kept files are written where they belong, with what was read of them.
    args.read_options.salvage = args.keep_broken;
    let in_place = args.in_place || args.keep_broken;
    let scratch = args.read_options.scratch();
    let mut password = resolve_password_args(&args.password)?;
    let overwrite: OverwritePolicy = args.overwrite.into();
    let mut paths = args.paths;
    reject_ambiguous_extract_target(&paths)?;
    // Invariant: clap enforces at least two positional paths (archive + outdir).
    let out_dir = paths.pop().expect("outdir");
    validate_extract_destination(&out_dir)?;
    let paths = volume_set_paths(paths);
    let (runs, gaps) = split_at_gaps(&paths);
    warn_missing_volumes(&gaps);

    let mut archives = if paths.len() == 1 {
        vec![read_archive_path_prompting_with_options(
            &paths[0],
            &mut password,
            &args.read_options,
        )?]
    } else {
        parse_archives_prompting(&paths, &mut password, &args.read_options)?
    };
    let truncated = warn_truncated(&paths, &archives);
    ensure_password_for_archives_extract(&archives, &mut password)?;
    refuse_wrong_password(
        &paths,
        &archives,
        password_bytes(&password),
        &args.read_options,
    )?;
    let family = archives
        .first()
        .map(DetectedArchive::family)
        .ok_or("no archive parts provided")?;
    let mut engine = ExtractEngine::new(&out_dir, overwrite, in_place, args.flatten, family);
    output::print_engine_warnings(&mut engine, progress);
    if args.ignore_attributes {
        engine.ignore_modes();
    }
    if args.keep_broken {
        engine.keep_unverified_in_place();
    }
    engine.symlinks(args.symlinks.into());
    engine.mark_of_the_web(&archives[0], args.mark_of_the_web.into());
    let kept = KeptBroken::default();
    let mut options = args
        .read_options
        .options(password_bytes(&password), scratch.as_ref());
    if options.legacy_name_encoding == Some(LegacyNameEncoding::Detect) {
        options.legacy_name_encoding = rars::detect_volume_legacy_name_encoding(&archives);
    }
    let mut skipped = 0;
    for run in &runs {
        skipped += skip_incomplete_members(&paths[run.clone()], &mut archives[run.clone()]);
    }
    let mut passed_over = PassedOver::default();
    progress.begin("Extracting", &archives);
    for run in runs {
        let (paths, archives) = (&paths[run.clone()], &archives[run]);
        let mut damaged = DamagedMembers::new(&paths[0], progress);
        damaged.keep_broken = args.keep_broken.then_some(&kept);
        let handler =
            |member: &rars::ArchiveMember, error: &rars::Error| damaged.handle(member, error);
        let options = options.with_member_error_handler(&handler);
        let result = extract_archives(archives, options, &mut engine, &damaged)
            .and_then(|()| engine.queued_failure());
        passed_over += damaged.passed_over();
        result
            .inspect_err(|_| {
                // Keep verified predecessors; retain the extraction error if publication fails.
                if let Err(failure) = engine.publish_verified_and_wait() {
                    progress.suspend(|| eprintln!("warning: {failure}"));
                }
            })
            .map_err(|err| {
                classify_rars_error(err, |err| {
                    if archives.len() == 1 {
                        format!(
                            "failed to write extracted entry to '{}': {err}{}",
                            out_dir.display(),
                            retry_hint(err)
                        )
                    } else {
                        format!(
                            "failed to extract volume set '{}': {err}{}",
                            display_paths(paths),
                            retry_hint(err)
                        )
                    }
                })
            })?;
    }
    let skipped_links = engine.skipped_links();
    let skipped_unnamed = engine.skipped_unnamed();
    // Publishing the last members writes them where they belong, and can
    // fail as writing any member can.
    let outputs = engine.publish().map_err(|err| {
        classify_rars_error(err, |err| {
            format!(
                "failed to write extracted entry to '{}': {err}{}",
                out_dir.display(),
                retry_hint(err)
            )
        })
    })?;
    restore_output_metadata(&outputs).map_err(|err| {
        CliError::general(format!(
            "failed to restore extracted metadata under '{}': {err}",
            out_dir.display()
        ))
    })?;
    progress.finish();
    // Buffered, so the listing is a few writes rather than one per entry.
    let listed =
        |err: std::io::Error| CliError::general(format!("failed to list extracted entries: {err}"));
    let mut listing = std::io::BufWriter::new(std::io::stdout().lock());
    for output in &outputs {
        match output.path.strip_prefix(&out_dir) {
            Ok(relative) if relative != output.stored => writeln!(
                listing,
                "x {} -> {}",
                display_bytes_lossy(&output.name),
                relative.display()
            ),
            _ => writeln!(listing, "x {}", display_bytes_lossy(&output.name)),
        }
        .map_err(listed)?;
    }
    listing.flush().map_err(listed)?;
    drop(listing);
    passed_over.password_result(&paths)?;
    if skipped_links > 0 {
        return Err(CliError::general(format!(
            "skipped {skipped_links} link(s) that would point outside '{}'",
            out_dir.display()
        )));
    }
    if skipped_unnamed > 0 {
        return Err(CliError::general(format!(
            "skipped {skipped_unnamed} member(s) with no name"
        )));
    }
    passed_over.headers = archives
        .iter()
        .map(|archive| archive.header_damage().len())
        .sum();
    incomplete_set_result(gaps.len(), skipped)?;
    passed_over.result(&paths)?;
    truncated_result(&truncated)
}

/// One run of `x` over the engine, as [`DamagedMembers`] sees its callbacks.
struct RunOutputs<'r, 'e, 'p> {
    engine: &'r mut ExtractEngine<'e>,
    damaged: &'r DamagedMembers<'p>,
}

impl rars::extract_engine::Outputs for RunOutputs<'_, '_, '_> {
    fn open(&mut self, meta: &rars::ExtractedEntryMeta) -> rars::Result<Box<dyn Write + Send>> {
        let opened = match self.damaged.keep_broken {
            Some(kept) => kept.open(self.engine, meta),
            None => self.engine.open_settled(meta),
        };
        let progress = self.damaged.progress;
        let counted = opened.map(|writer| progress.counted(&meta.name, writer));
        self.damaged.callback(counted)
    }

    fn settle(&mut self, outcome: Settled) -> rars::Result<()> {
        // `--keep-broken` is what turns salvage on, so a member kept broken is kept.
        let verified = outcome != Settled::Failed;
        // A failed open ends the run once the members before it settle.
        if self.damaged.callback(self.engine.settle(verified))? {
            self.damaged.callback_failed.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    fn link(
        &mut self,
        meta: &rars::ExtractedEntryMeta,
        link: rars::ExtractedLink<'_>,
    ) -> rars::Result<()> {
        if let Some(kept) = self.damaged.keep_broken {
            kept.close();
        }
        self.damaged.callback(self.engine.create_link(meta, link))
    }

    fn can_open_ahead(&self) -> bool {
        self.engine.can_open_ahead()
    }

    fn written_elsewhere(&mut self, elsewhere: bool) {
        self.engine.written_elsewhere(elsewhere);
    }

    fn opens_in_parallel(&mut self, parallel: bool) {
        self.engine.opens_in_parallel(parallel);
    }
}

fn extract_archives(
    archives: &[DetectedArchive],
    options: ArchiveReadOptions<'_>,
    engine: &mut ExtractEngine<'_>,
    damaged: &DamagedMembers<'_>,
) -> rars::Result<()> {
    engine.legacy_name_encoding(options.legacy_name_encoding);
    let outputs = Mutex::new(RunOutputs { engine, damaged });
    match archives {
        [archive] => rars::extract_engine::extract_archive(archive, options, None, &outputs),
        volumes => rars::extract_engine::extract_volumes(volumes, options, &outputs),
    }
}

fn validate_extract_destination(out_dir: &Path) -> CliResult<()> {
    if out_dir.exists() && !out_dir.is_dir() {
        return Err(CliError::general(format!(
            "extract destination '{}' is not a directory",
            out_dir.display()
        )));
    }
    Ok(())
}

fn reject_ambiguous_extract_target(paths: &[PathBuf]) -> CliResult<()> {
    let Some(out_path) = paths.last() else {
        return Ok(());
    };
    if looks_like_archive_path(out_path)? {
        return Err(CliError::usage("ambiguous extract arguments: final argument looks like an archive; pass an explicit output directory"));
    }
    Ok(())
}

fn looks_like_archive_path(path: &Path) -> CliResult<bool> {
    const ARCHIVE_SNIFF_LIMIT: u64 = 128 * 1024;

    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(CliError::general(format!(
                "failed to inspect extract output path '{}': {error}",
                path.display()
            )))
        }
    };
    if metadata.is_dir() {
        return Ok(false);
    }
    if !metadata.is_file() {
        return Err(CliError::general(format!(
            "extract destination '{}' is not a regular file or directory",
            path.display()
        )));
    }

    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            return Err(CliError::general(format!(
                "failed to inspect extract output path '{}': {error}",
                path.display()
            )))
        }
    };
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(ARCHIVE_SNIFF_LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            CliError::general(format!(
                "failed to inspect extract output path '{}': {error}",
                path.display()
            ))
        })?;
    Ok(ArchiveReader::detect(&bytes).is_ok())
}

struct AddCommand {
    password: Option<Password>,
    target: ArchiveVersion,
    format_asked: bool,
    store: bool,
    compression_level: Option<u8>,
    dictionary_size: Option<usize>,
    memory_limit: Option<usize>,
    max_memory: Option<usize>,
    temp_dir: Option<PathBuf>,
    solid: bool,
    header_encryption: bool,
    quick_open: bool,
    blake2sp: bool,
    archive_comment: Option<Vec<u8>>,
    archive_name: Option<Vec<u8>>,
    file_comment: Option<Vec<u8>>,
    recovery_percent: Option<u64>,
    volume_size: Option<usize>,
    overwrite: bool,
    delta_filter: Option<usize>,
    e8_filter: Option<bool>,
    itanium_filter: bool,
    rgb_filter: Option<usize>,
    audio_filter: Option<usize>,
    arm_filter: bool,
    auto_filter: bool,
    no_filter: bool,
    ppmd: bool,
    archive_path: PathBuf,
    base_dir: Option<PathBuf>,
    archive_prefix: Option<PathBuf>,
    legacy_name_encoding: Option<LegacyNameEncoding>,
    input_paths: Vec<PathBuf>,
}

fn build_add_command(args: AddArgs) -> CliResult<AddCommand> {
    let stdin = Path::new("-");
    if args.files_from.as_deref() == Some(stdin)
        && args.password.password_file.as_deref() == Some(stdin)
    {
        return Err(CliError::usage(
            "--files-from and --password-file cannot both read stdin",
        ));
    }
    let password = resolve_password_args(&args.password)?;
    let target = args
        .format
        .map_or(ArchiveVersion::Rar50, cli::TargetFormat::archive_version);
    let mut store = args.store;
    let compression_level = args.level;
    if let Some(level) = compression_level {
        if level > 5 {
            return Err(CliError::usage(
                "compression level must be in the range 0..5",
            ));
        }
        if store && level != 0 {
            return Err(CliError::usage(
                "--store cannot be combined with --level > 0",
            ));
        }
        if level == 0 {
            store = true;
        }
    }
    if args.solid && store {
        return Err(CliError::usage("solid output requires compression"));
    }
    let mut input_paths = args.files;
    if let Some(list) = &args.files_from {
        input_paths.extend(input::read_files_from(list)?);
    }
    let e8_filter = if args.e8e9_filter {
        Some(true)
    } else if args.e8_filter {
        Some(false)
    } else {
        None
    };
    Ok(AddCommand {
        password,
        target,
        format_asked: args.format.is_some(),
        store,
        compression_level,
        dictionary_size: args.dict_size,
        memory_limit: args.memory_limit,
        max_memory: args.max_memory,
        temp_dir: args.temp_dir,
        solid: args.solid,
        header_encryption: args.encrypt_headers,
        quick_open: args.quick_open,
        blake2sp: args.blake2sp,
        archive_comment: args.comment.map(String::into_bytes),
        archive_name: args.archive_name.map(String::into_bytes),
        file_comment: args.file_comment.map(String::into_bytes),
        recovery_percent: args.recovery_percent,
        volume_size: args.volume_size,
        overwrite: args.overwrite,
        delta_filter: args.delta_filter,
        e8_filter,
        itanium_filter: args.itanium_filter,
        rgb_filter: args.rgb_filter,
        audio_filter: args.audio_filter,
        arm_filter: args.arm_filter,
        auto_filter: args.auto_filter,
        no_filter: args.no_filter,
        ppmd: args.ppmd,
        archive_path: args.archive,
        base_dir: args.base_dir,
        archive_prefix: args.archive_prefix,
        legacy_name_encoding: args.legacy_name_encoding,
        input_paths,
    })
}

const RAR13_VOLUME_INPUTS: &str = "RAR 1.3 volume sets hold one regular input file";

fn cmd_add(args: AddArgs, progress: CliProgress) -> CliResult<()> {
    let AddCommand {
        mut password,
        target,
        format_asked,
        store,
        compression_level,
        dictionary_size,
        memory_limit,
        max_memory,
        temp_dir,
        solid,
        header_encryption,
        quick_open,
        blake2sp,
        archive_comment,
        archive_name,
        file_comment,
        recovery_percent,
        volume_size,
        overwrite,
        delta_filter,
        e8_filter,
        itanium_filter,
        rgb_filter,
        audio_filter,
        arm_filter,
        auto_filter,
        no_filter,
        ppmd,
        archive_path,
        base_dir,
        archive_prefix,
        legacy_name_encoding,
        input_paths,
    } = build_add_command(args)?;
    let input_paths = input_paths.as_slice();
    let base_dir = base_dir.as_deref();
    let compress = !store;

    validate_archive_output_path(&archive_path)?;

    let to_stdout = archive_path == Path::new("-") || archive_path == Path::new("/dev/stdout");
    if volume_size.is_some() {
        if to_stdout {
            return Err("volume sets cannot be written to stdout".into());
        }
        // The writer refuses the parts it would replace, but only once it has
        // written them all.
        let first = volume_name::for_writing(&archive_path, VolumeNaming::of(target), 0, 1);
        if let Some(first) = first.filter(|_| !overwrite) {
            refuse_existing_set(&first)?;
        }
    }
    // Clap allows --overwrite only with --volume-size.
    let appending = !overwrite && append::exists(&archive_path)?;
    if appending {
        append::reject_settings(&[
            ("--encrypt-headers", header_encryption),
            ("--blake2sp", blake2sp),
            ("--archive-name", archive_name.is_some()),
            ("--volume-size", volume_size.is_some()),
        ])?;
    }
    let (existing, kept_builder) = if appending {
        // Turning an archive solid codes its kept members again; otherwise
        // they keep their packed data where they can.
        let (existing, builder) = append::open(&archive_path, &mut password, !solid, "add to")?;
        (Some(existing), Some(builder))
    } else {
        (None, None)
    };
    // The archive keeps its own format. Within a family the version is the
    // one its members need, so --format rar40 adds to an archive read as rar29.
    let target = match &kept_builder {
        Some(builder) => {
            let kept = builder.format();
            if format_asked && kept.family() != target.family() {
                return Err(CliError::usage(format!(
                    "--format {target} cannot be used to add to '{}', which is {kept}",
                    archive_path.display()
                )));
            }
            kept
        }
        None => target,
    };

    // Everything the chosen format cannot do is refused here, before a single
    // input is read, and named by the flag that asked for it.
    let asked_filters = add_plan::AskedFilters {
        delta: delta_filter.is_some(),
        e8: e8_filter == Some(false),
        e8e9: e8_filter == Some(true),
        itanium: itanium_filter,
        rgb: rgb_filter.is_some(),
        audio: audio_filter.is_some(),
        arm: arm_filter,
    };
    let shape = rars::PlanShape::new()
        .compressed(compress)
        .volumes(volume_size.is_some())
        .filtered(asked_filters.count() > 0 || auto_filter);
    let options = [
        (rars::WriterOption::Feature(rars::Feature::Solid), solid),
        (
            rars::WriterOption::Feature(rars::Feature::HeaderEncryption),
            header_encryption,
        ),
        (
            rars::WriterOption::Feature(rars::Feature::QuickOpen),
            quick_open,
        ),
        (
            rars::WriterOption::Feature(rars::Feature::Blake2sp),
            blake2sp,
        ),
        (
            rars::WriterOption::DictionarySize,
            dictionary_size.is_some(),
        ),
        (
            rars::WriterOption::Filter,
            asked_filters.count() > 0 || auto_filter,
        ),
        (rars::WriterOption::CompressionMethod, ppmd),
        (
            rars::WriterOption::RecoveryRecord,
            recovery_percent.is_some(),
        ),
        (rars::WriterOption::VolumeSize, volume_size.is_some()),
        (
            rars::WriterOption::ArchiveComment,
            archive_comment.is_some(),
        ),
        (rars::WriterOption::FileComment, file_comment.is_some()),
        (rars::WriterOption::ArchiveMetadata, archive_name.is_some()),
        (rars::WriterOption::Password, password.is_some()),
        (rars::WriterOption::MemoryLimit, memory_limit.is_some()),
        (rars::WriterOption::MaxMemory, max_memory.is_some()),
        (rars::WriterOption::TempDir, temp_dir.is_some()),
    ];
    let request = add_plan::Request {
        shape,
        filters: asked_filters,
        options: options
            .into_iter()
            .filter_map(|(option, wanted)| wanted.then_some(option))
            .collect(),
        dictionary_size: dictionary_size.map(|size| size as u64),
        format_is_fixed: appending,
    };
    // What no format can do comes first, so that a refusal by one format can
    // name others that will take the same flags.
    add_plan::reject_multiple_filters(&asked_filters)?;
    if store {
        add_plan::reject_coding_without_compression(&asked_filters, auto_filter, ppmd)?;
    }
    if header_encryption && password.is_none() {
        return Err(CliError::usage(
            "--encrypt-headers needs a --password to encrypt them with",
        ));
    }
    add_plan::reject_unsupported(target, &request)?;
    if let Some(size) = request.dictionary_size {
        rars::write_plan::validate_dictionary_size(target, size)
            .map_err(|error| CliError::usage(error.to_string()))?;
    }
    add_plan::reject_unsupported_filter(target, &request)?;
    add_plan::reject_filter_with_solid(target, &asked_filters, solid)?;
    let family = target.family();
    // The RAR 1.3 writer splits a single packed payload, so its sets hold one member.
    let rar13_volumes = family == rars::ArchiveFamily::Rar13 && volume_size.is_some();
    if rar13_volumes && input_paths.len() != 1 {
        return Err(RAR13_VOLUME_INPUTS.into());
    }

    if rar13_volumes {
        let input = &input_paths[0];
        let input = base_dir.map_or_else(|| input.clone(), |base| base.join(input));
        if fs::symlink_metadata(&input).is_ok_and(|meta| !meta.is_file()) {
            return Err(RAR13_VOLUME_INPUTS.into());
        }
    }

    progress.spinner("Scanning inputs");
    // Only what was asked for is set on a kept archive's builder: the rest
    // carries its own settings.
    let kept_builder = kept_builder.map(|mut builder| {
        if solid {
            builder = builder.solid(true);
        }
        if quick_open {
            builder = builder.quick_open(true);
        }
        if archive_comment.is_some() {
            builder = builder.comment(archive_comment.clone());
        }
        if recovery_percent.is_some() {
            builder = builder.recovery_percent(recovery_percent);
        }
        builder
    });
    let mut builder = kept_builder.unwrap_or_else(|| {
        rars::Builder::new(target)
            .solid(solid)
            .header_encryption(header_encryption)
            .blake2sp(blake2sp)
            .quick_open(quick_open)
            .comment(archive_comment)
            .archive_name(archive_name)
            .recovery_percent(recovery_percent)
            .volume_size(volume_size)
    });
    if compression_level.is_some() {
        builder = builder.compression_level(compression_level);
    }
    if store {
        builder = builder.store(true);
    }
    if let Some(size) = dictionary_size {
        builder = builder.dictionary_size(Some(size as u64));
    }
    if let Some(password) = &password {
        // A kept member's own encryption is set on it, so this reaches only
        // the members added now.
        builder = builder.password(Some(password.to_vec()));
    }
    let kept = builder.len();
    let mut builder = builder
        .filter_policy(filter_policy(
            auto_filter,
            no_filter,
            delta_filter,
            e8_filter,
            itanium_filter,
            rgb_filter,
            audio_filter,
            arm_filter,
        ))
        .compression_method(ppmd.then_some(rars::rar15_40::Rar29Method::Ppmd))
        // add_inputs refuses duplicate names in one pass at the end; the
        // builder's own check scans the queue for every member.
        .allow_duplicate_names(true);
    add_inputs(
        &mut builder,
        input_paths,
        base_dir,
        archive_prefix.as_deref(),
    )?;
    progress.finish(match builder.len() - kept {
        1 => "Found 1 entry".to_owned(),
        count => format!("Found {count} entries"),
    });
    if let Some(comment) = file_comment {
        let password = password_bytes(&password);
        let ids: Vec<_> = builder.member_ids().skip(kept).collect();
        for id in ids {
            builder.set_file_comment_by_id(id, Some(comment.clone()))?;
            if family == rars::ArchiveFamily::Rar50Plus && password.is_some() {
                // Encrypted data leaves the comment readable; encrypted headers don't.
                builder.set_entry_encryption_by_id(id, password.map(<[u8]>::to_vec), None)?;
            }
        }
    }

    // Spooling goes beside the archive unless --temp-dir says otherwise.
    let default_temp = archive_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let mut resources = rars::WriterResources::default();
    if let Some(limit) = memory_limit {
        // Raising the limit only lets more jobs run at once; each job stays
        // planned within the default, so the archive does not change.
        resources = resources.with_memory_limit(limit as u64);
    }
    if let Some(limit) = max_memory {
        resources = resources.with_max_memory_bytes(limit as u64);
    }
    if let Some(directory) = temp_dir.as_deref().or(default_temp) {
        resources = resources.with_temp_dir(directory);
    }
    let rar50 = family == rars::ArchiveFamily::Rar50Plus;
    if rar50 && recovery_percent.is_some() {
        eprintln!("{RAR50_STRUCTURAL_RR_WARNING}");
    }
    // The writer's progress events carry the byte totals from here on.
    progress.spinner(match (volume_size.is_some() && !rar50, compress) {
        (true, true) => "Compressing volumes",
        (true, false) => "Writing volumes",
        (false, true) => "Preparing compression",
        (false, false) => "Preparing archive",
    });

    if let Some(mut existing) = existing {
        existing.replace_same_named(&mut builder, legacy_name_encoding)?;
        existing.write_over(
            builder,
            &archive_path,
            password_bytes(&password),
            temp_dir
                .as_deref()
                .or(default_temp)
                .unwrap_or(Path::new(".")),
            |builder, path| builder.write_to_path_with_resources(path, &resources, Some(&progress)),
            |error| match error {
                rars::Error::UnsupportedWriterOption { .. } => {
                    add_plan::map_write_error(error, &request)
                }
                other => other.into(),
            },
        )?;
        progress.finish("Archive written");
        eprintln!("updated {}", archive_path.display());
        return Ok(());
    }
    if volume_size.is_some() {
        let paths =
            builder.write_volumes_to_path(&archive_path, overwrite, &resources, Some(&progress))?;
        progress.finish("Volumes written");
        print_created_volumes(&paths);
        return Ok(());
    }
    let written = if to_stdout {
        builder.write_to(&mut std::io::stdout(), &resources, Some(&progress))
    } else {
        builder.write_to_path_with_resources(&archive_path, &resources, Some(&progress))
    };
    if rar50 {
        written?;
        progress.finish("Archive written");
    } else {
        written.map_err(|error| add_plan::map_write_error(error, &request))?;
        progress.finish("100%");
    }
    eprintln!("created {}", archive_path.display());
    Ok(())
}

/// The filter policy the flags ask for, or `None` when nothing filter-related
/// was asked and the writer should choose for itself. Flags a format cannot
/// honour have been refused already.
#[allow(clippy::too_many_arguments)]
fn filter_policy(
    auto_filter: bool,
    no_filter: bool,
    delta_filter: Option<usize>,
    e8_filter: Option<bool>,
    itanium_filter: bool,
    rgb_filter: Option<usize>,
    audio_filter: Option<usize>,
    arm_filter: bool,
) -> Option<rars::FilterPolicy> {
    use rars::{FilterKind, FilterPolicy};

    let kind = if let Some(channels) = delta_filter {
        FilterKind::Delta { channels }
    } else if let Some(include_e9) = e8_filter {
        if include_e9 {
            FilterKind::E8E9
        } else {
            FilterKind::E8
        }
    } else if itanium_filter {
        FilterKind::Itanium
    } else if let Some(width) = rgb_filter {
        FilterKind::Rgb { width, pos_r: 0 }
    } else if let Some(channels) = audio_filter {
        FilterKind::Audio { channels }
    } else if arm_filter {
        FilterKind::Arm
    } else if auto_filter {
        return Some(FilterPolicy::Auto);
    } else if no_filter {
        return Some(FilterPolicy::None);
    } else {
        return None;
    };
    Some(FilterPolicy::explicit(kind))
}

fn validate_archive_output_path(path: &Path) -> CliResult<()> {
    if path == Path::new("-") || path == Path::new("/dev/stdout") {
        return Ok(());
    }
    if path.is_dir() || has_trailing_path_separator(path) {
        return Err(format!(
            "archive output path '{}' is a directory; provide an archive filename",
            path.display()
        )
        .into());
    }
    Ok(())
}

#[cfg(unix)]
fn has_trailing_path_separator(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    path.as_os_str().as_bytes().last() == Some(&b'/')
}

#[cfg(windows)]
fn has_trailing_path_separator(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;

    path.as_os_str()
        .encode_wide()
        .last()
        .is_some_and(|ch| ch == b'/' as u16 || ch == b'\\' as u16)
}

fn print_created_volumes(paths: &[PathBuf]) {
    println!("created {} volumes:", paths.len());
    for path in paths {
        println!("  {}", path.display());
    }
}

fn parse_size(input: &str) -> CliResult<usize> {
    let input = input.trim();
    if input.is_empty() {
        return Err(CliError::usage("size is empty"));
    }
    let (digits, multiplier) = match input.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&input[..input.len() - 1], 1024usize),
        Some(b'm' | b'M') => (&input[..input.len() - 1], 1024usize * 1024),
        Some(b'g' | b'G') => (&input[..input.len() - 1], 1024usize * 1024 * 1024),
        _ => (input, 1usize),
    };
    if digits.is_empty() {
        return Err(CliError::usage(format!("invalid size: {input}")));
    }
    let value = digits
        .parse::<usize>()
        .map_err(|_| CliError::usage(format!("invalid size value: {input}")))?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| CliError::usage(format!("size overflows usize: {input}")))
}

pub(crate) fn parse_size_string(input: &str) -> Result<usize, String> {
    parse_size(input).map_err(|err| err.to_string())
}

pub(crate) fn parse_thread_count(input: &str) -> Result<usize, String> {
    let threads = input
        .parse::<usize>()
        .map_err(|_| format!("invalid thread count: {input}"))?;
    if threads == 0 {
        return Err("thread count must be at least 1".to_string());
    }
    Ok(threads)
}

pub(crate) fn resolve_password_args(args: &PasswordArgs) -> CliResult<Option<Password>> {
    resolve_password(args.password.as_deref(), args.password_file.as_deref())
}

#[cfg(test)]
mod tests {
    fn hidden_progress() -> std::sync::Arc<super::ReadProgress> {
        super::ReadProgress::new(super::cli::ProgressMode::Never)
    }

    #[test]
    fn single_thread_workers_run_on_the_caller_and_drain_panicking_jobs() {
        const CHILD: &str = "RARS_INLINE_POOL_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::single_thread_workers_run_on_the_caller_and_drain_panicking_jobs",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "fresh-process pool probe failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        use rayon::prelude::*;
        use std::sync::atomic::{AtomicBool, Ordering};

        super::configure_threads(Some(1)).unwrap();
        assert_eq!(rayon::current_num_threads(), 1);
        assert_eq!(rayon::current_thread_index(), Some(0));
        let caller = std::thread::current().id();
        let sum: usize = (0..128usize)
            .into_par_iter()
            .map(|value| {
                assert_eq!(std::thread::current().id(), caller);
                let (left, right) = rayon::join(|| value, || value + 1);
                left + right
            })
            .sum();
        assert_eq!(sum, (0..128usize).map(|value| 2 * value + 1).sum());

        let sibling_finished = AtomicBool::new(false);
        let panic = std::panic::catch_unwind(|| {
            rayon::join(
                || panic!("intentional synchronous worker failure"),
                || sibling_finished.store(true, Ordering::SeqCst),
            );
        });
        assert!(panic.is_err());
        assert!(sibling_finished.load(Ordering::SeqCst));
        assert_eq!((0..16usize).into_par_iter().sum::<usize>(), 120);
    }

    fn append_rar50_test_header(bytes: &mut Vec<u8>, body: &[u8]) {
        assert!(body.len() < 128);
        let mut encoded = vec![body.len() as u8];
        encoded.extend_from_slice(body);
        bytes.extend_from_slice(&rars::crc32::crc32(&encoded).to_le_bytes());
        bytes.extend_from_slice(&encoded);
    }

    #[test]
    fn info_preserves_unknown_services_before_an_archive_comment() {
        let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
        append_rar50_test_header(&mut bytes, &[1, 0, 0]);
        // Zero-length stored service records, with an unknown name preceding
        // CMT. The comment search must traverse earlier service headers.
        append_rar50_test_header(&mut bytes, b"\x03\0\0\0\0\0\0\x05OTHER");
        append_rar50_test_header(&mut bytes, b"\x03\0\0\0\0\0\0\x03CMT");
        append_rar50_test_header(&mut bytes, &[5, 0, 0]);
        let archive =
            rars::rar50::Archive::parse_with_options(&bytes, rars::ArchiveReadOptions::default())
                .unwrap();
        assert_eq!(archive.services().count(), 2);
        assert_eq!(archive.archive_comment().unwrap(), Some(Vec::new()));
        super::info_rar50_verbose(&archive, Some(b"")).unwrap();
        super::info_terse(
            &rars::Archive::Rar50Plus(archive),
            Some(b""),
            super::ArchiveReadOptions::new(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn collection_extraction_preserves_fixture_redirections_and_unicode_names() {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures");
        let root = crate::scratch::case("collection-extract-redirections");
        let archive = rars::rar50::Archive::parse_path_with_options(
            fixtures.join("rar50/wild/symlink.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let mut engine = super::ExtractEngine::new(
            &root,
            super::OverwritePolicy::Never,
            false,
            false,
            rars::ArchiveFamily::Rar50Plus,
        );
        super::extract_archives(
            &[super::DetectedArchive::Rar50Plus(archive)],
            super::ArchiveReadOptions::new(),
            &mut engine,
            &super::DamagedMembers::new(&root, &hidden_progress()),
        )
        .unwrap();
        engine.publish().unwrap();
        assert_eq!(
            std::fs::read_link(root.join("symlink.txt")).unwrap(),
            std::path::PathBuf::from("file.txt")
        );
        assert_eq!(
            std::fs::read_link(root.join("dirlink")).unwrap(),
            std::path::PathBuf::from("dir")
        );
        assert!(root.join("file.txt").is_file());

        let root = crate::scratch::case("collection-redirection-refusal");
        std::fs::write(root.join("symlink.txt"), b"existing destination").unwrap();
        let archive = rars::rar50::Archive::parse_path_with_options(
            fixtures.join("rar50/wild/symlink.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let mut engine = super::ExtractEngine::new(
            &root,
            super::OverwritePolicy::Never,
            false,
            false,
            rars::ArchiveFamily::Rar50Plus,
        );
        assert!(super::extract_archives(
            &[super::DetectedArchive::Rar50Plus(archive)],
            super::ArchiveReadOptions::new(),
            &mut engine,
            &super::DamagedMembers::new(&root, &hidden_progress()),
        )
        .is_err());
        assert_eq!(
            std::fs::read(root.join("symlink.txt")).unwrap(),
            b"existing destination"
        );

        let root = crate::scratch::case("collection-extract-unicode");
        let archive = rars::rar15_40::Archive::parse_path_with_options(
            fixtures.join("rar15_40/encrypted/rar4_unicode_name_encrypted.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let mut engine = super::ExtractEngine::new(
            &root,
            super::OverwritePolicy::Never,
            false,
            false,
            rars::ArchiveFamily::Rar15To40,
        );
        let mut options = super::ArchiveReadOptions::with_optional_password(Some(b"test"));
        options.legacy_name_encoding = Some(rars::filename::LegacyNameEncoding::Cp850);
        super::extract_archives(
            &[super::DetectedArchive::Rar15To40(archive)],
            options,
            &mut engine,
            &super::DamagedMembers::new(&root, &hidden_progress()),
        )
        .unwrap();
        engine.publish().unwrap();
        assert_eq!(
            std::fs::read(root.join("新建文本文档.txt")).unwrap(),
            b"aaaaaaaaaa"
        );
    }

    #[test]
    fn repeated_worker_configuration_reports_the_global_pool_error() {
        // Other tests may have initialized Rayon already. Either way, a second
        // attempt must expose the library error through the CLI diagnostic.
        let _ = super::configure_threads(Some(2));
        let error = super::configure_threads(Some(2)).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error
            .to_string()
            .contains("failed to configure parallel workers"));
    }

    #[cfg(unix)]
    #[test]
    fn archive_sniffing_reports_permission_errors_after_successful_metadata() {
        use std::os::unix::fs::PermissionsExt;
        let root = crate::scratch::case("archive-sniff-permissions");
        let path = root.join("private.rar");
        std::fs::write(&path, b"private contents").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0)).unwrap();
        // Privileged runners can still read mode-zero files. Restore the mode
        // before returning so the scratch cleanup always remains possible.
        let privileged = std::fs::File::open(&path).is_ok();
        if !privileged {
            let error = super::looks_like_archive_path(&path)
                .unwrap_err()
                .to_string();
            assert!(error.contains("failed to inspect extract output path"));
            assert!(error.contains(&path.display().to_string()));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!super::looks_like_archive_path(&path).unwrap());
    }

    #[test]
    fn info_accepts_independent_archive_metadata_fields() {
        // The reader admits independent NAME and TIME bits, including neither.
        // Build physical headers because the writer deliberately requires a
        // creation time whenever it emits a name.
        for flags in [0u8, 1, 2, 3] {
            let mut record = vec![2, flags]; // metadata record type, field bits
            if flags & 1 != 0 {
                record.extend_from_slice(b"\x08name.rar");
            }
            if flags & 2 != 0 {
                record.extend_from_slice(&0x01dcd60e662d7a32u64.to_le_bytes());
            }
            let mut extra = vec![record.len() as u8];
            extra.extend_from_slice(&record);
            let mut main = vec![1, 1, extra.len() as u8, 0]; // main, extras, size, archive flags
            main.extend_from_slice(&extra);
            let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
            append_rar50_test_header(&mut bytes, &main);
            append_rar50_test_header(&mut bytes, &[5, 0, 0]); // end header with no flags
            let archive = rars::rar50::Archive::parse_with_options(
                &bytes,
                rars::ArchiveReadOptions::default(),
            )
            .unwrap();
            let metadata = archive.main.archive_metadata().unwrap();
            assert_eq!(
                metadata.name.as_deref(),
                (flags & 1 != 0).then_some(b"name.rar".as_slice())
            );
            assert_eq!(metadata.creation_time.is_some(), flags & 2 != 0);
            super::info_rar50_verbose(&archive, None).unwrap();
            super::info_terse(
                &rars::Archive::Rar50Plus(archive),
                None,
                super::ArchiveReadOptions::new(),
            )
            .unwrap();
        }
    }

    #[test]
    fn verbose_info_reports_lazy_comment_and_compression_errors() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rars/tests/fixtures");
        let mut legacy = rars::rar13::Archive::parse_path_with_options(
            root.join("rar13/FCOMM.RAR"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let entry = legacy
            .entries
            .iter_mut()
            .find(|entry| entry.has_file_comment())
            .unwrap();
        entry.extra.clear();
        let error = super::info_rar13_verbose(
            "broken13.rar",
            &legacy,
            None,
            super::ArchiveReadOptions::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("failed to decode file comment"));
        assert!(error.contains("broken13.rar"));

        let mut authenticity = rars::rar13::Archive::parse_path_with_options(
            root.join("rar13/rar140_av/rar140_av_patched.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        authenticity.main.extra.clear();
        let error = super::info_rar13_verbose(
            "broken-av.rar",
            &authenticity,
            None,
            super::ArchiveReadOptions::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("failed to parse authenticity verification"));
        assert!(error.contains("broken-av.rar"));

        let mut legacy15 = rars::rar15_40::Archive::parse_path_with_options(
            root.join("rar15_40/rars_generated/comments.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let file = legacy15
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                rars::rar15_40::Block::File(file) if file.has_file_comment() => Some(file),
                _ => None,
            })
            .unwrap();
        file.file_comment.truncate(1);
        let error = super::info_rar15_40_verbose(
            "broken15.rar",
            &legacy15,
            None,
            super::ArchiveReadOptions::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("failed to decode file comment"));
        assert!(error.contains("broken15.rar"));

        let mut modern = rars::rar50::Archive::parse_path_with_options(
            root.join("rar50/with_all_services.rar"),
            rars::ArchiveReadOptions::default(),
        )
        .unwrap();
        let file = modern
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                rars::rar50::Block::File(file) => Some(file),
                _ => None,
            })
            .unwrap();
        file.compression_info = u64::MAX;
        let error = super::info_rar50_verbose(&modern, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed to decode RAR 5 compression info"));
        assert!(error.contains("hello.txt"));
    }

    #[test]
    fn add_command_validation_and_filter_selection_preserve_explicit_requests() {
        use clap::Parser;
        let arguments = || {
            let parsed =
                super::cli::Cli::try_parse_from(["rars", "add", "archive.rar", "input.txt"])
                    .unwrap();
            let super::Command::Add(args) = parsed.command else {
                panic!("expected add")
            };
            args
        };
        let mut args = arguments();
        args.level = Some(6);
        assert_eq!(super::build_add_command(args).err().unwrap().exit_code(), 2);
        let mut args = arguments();
        args.store = true;
        args.level = Some(1);
        assert!(super::build_add_command(args)
            .err()
            .unwrap()
            .to_string()
            .contains("--store"));
        let mut args = arguments();
        args.level = Some(0);
        assert!(super::build_add_command(args).unwrap().store);
        let mut args = arguments();
        args.level = Some(0);
        args.store = true;
        assert!(super::build_add_command(args).unwrap().store);
        let mut args = arguments();
        args.store = true;
        args.solid = true;
        assert!(super::build_add_command(args)
            .err()
            .unwrap()
            .to_string()
            .contains("solid output requires compression"));
        use rars::{FilterKind, FilterPolicy};
        let none = super::filter_policy(false, false, None, None, false, None, None, false);
        assert_eq!(none, None, "nothing asked leaves the writer's choice");
        assert_eq!(
            super::filter_policy(false, true, None, None, false, None, None, false),
            Some(FilterPolicy::None)
        );
        assert_eq!(
            super::filter_policy(true, false, None, None, false, None, None, false),
            Some(FilterPolicy::Auto)
        );
        // A named filter wins over --no-filter.
        assert_eq!(
            super::filter_policy(false, true, Some(2), None, false, None, None, false),
            Some(FilterPolicy::explicit(FilterKind::Delta { channels: 2 }))
        );
    }

    #[test]
    fn extraction_destinations_refuse_files_and_duplicate_planned_paths() {
        let root = crate::scratch::case("extract-destination-boundaries");
        let file = root.join("plain.txt");
        std::fs::write(&file, b"not an archive").unwrap();
        assert!(super::validate_extract_destination(&file)
            .unwrap_err()
            .to_string()
            .contains("not a directory"));
        assert!(super::validate_extract_destination(&root).is_ok());
        assert!(super::validate_extract_destination(&root.join("missing")).is_ok());
        assert!(!super::looks_like_archive_path(&file).unwrap());
        assert!(!super::looks_like_archive_path(&root).unwrap());
        assert!(!super::looks_like_archive_path(&root.join("missing")).unwrap());
        assert!(super::reject_ambiguous_extract_target(&[]).is_ok());
        #[cfg(unix)]
        {
            let loop_path = root.join("loop");
            std::os::unix::fs::symlink("loop", &loop_path).unwrap();
            assert!(super::looks_like_archive_path(&loop_path)
                .unwrap_err()
                .to_string()
                .contains("failed to inspect"));
            assert!(super::reject_ambiguous_extract_target(&[loop_path]).is_err());
            assert!(
                super::looks_like_archive_path(std::path::Path::new("/dev/null"))
                    .unwrap_err()
                    .to_string()
                    .contains("not a regular file or directory")
            );
        }
    }

    #[test]
    fn reader_errors_keep_password_exit_classes_and_service_labels() {
        let password_error = super::CliError::from(rars::Error::NeedPassword);
        assert_eq!(password_error.exit_code(), 3);
        assert_eq!(
            super::CliError::from(rars::Error::InvalidHeader("invalid")).exit_code(),
            1
        );
        for (name, label) in [
            (b"QO".as_slice(), "quick-open"),
            (b"RR", "recovery"),
            (b"CMT", "comment"),
            (b"ACL", "acl"),
            (b"STM", "stream"),
            (b"OTHER", "OTHER"),
        ] {
            assert_eq!(super::service_label(name), label);
        }
    }

    #[test]
    fn archive_comments_escape_controls_and_preserve_text() {
        for (bytes, expected) in [
            (b"".as_slice(), ""),
            (b"\0\0", ""),
            (b"hello\r\n\0\0", "hello"),
            (b"first\n\tsecond", "first\n\tsecond"),
            (b"\x1b[31m\r\x7f", "\\x1b[31m\\x0d\\x7f"),
            (b"invalid \xff", "invalid \u{fffd}"),
            ("café\u{0085}".as_bytes(), "café\\x85"),
        ] {
            assert_eq!(super::render_comment_safe(bytes), expected);
            super::print_comment("  ", bytes);
        }
        super::print_entry_table(std::iter::empty());
        super::print_entry_table([(u64::MAX, 0, "large.txt".to_owned())]);
    }

    #[test]
    fn size_and_thread_parsers_reject_invalid_and_overflowing_values() {
        for value in ["", "  ", "k", "M", "G", "-1", "1.5k", "nope"] {
            assert!(super::parse_size_string(value).is_err(), "{value:?}");
        }
        assert_eq!(super::parse_size_string(" 2K ").unwrap(), 2048);
        assert_eq!(super::parse_size_string("0").unwrap(), 0);
        assert_eq!(
            super::parse_size_string(&usize::MAX.to_string()).unwrap(),
            usize::MAX
        );
        assert!(super::parse_size_string(&format!("{}k", usize::MAX))
            .unwrap_err()
            .contains("overflows usize"));
        assert!(super::parse_size_string(&format!("{}0", usize::MAX)).is_err());
        assert_eq!(super::parse_thread_count("1").unwrap(), 1);
        assert_eq!(
            super::parse_thread_count(&usize::MAX.to_string()).unwrap(),
            usize::MAX
        );
        assert_eq!(
            super::parse_thread_count("0").unwrap_err(),
            "thread count must be at least 1"
        );
        for value in ["", "-1", " 1", "1k"] {
            assert!(super::parse_thread_count(value).is_err(), "{value:?}");
        }
    }

    use super::{display_text, parse_size, retry_hint};
    use crate::password::{error_needs_password, should_prompt_password};
    use crate::volumes::{infer_part_index, volume_part_path};
    use rars::Error;
    use std::path::{Path, PathBuf};

    #[test]
    fn display_text_preserves_printable_unicode_but_escapes_control_chars() {
        // Cyrillic and CJK filenames must render as themselves, not \u{...}.
        assert_eq!(display_text("ваапап"), "ваапап");
        assert_eq!(display_text("日本語.txt"), "日本語.txt");
        // Control characters (terminal escape injection) are still escaped.
        assert_eq!(display_text("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(display_text("line\nfeed"), "line\\nfeed");
    }

    #[test]
    fn infer_part_index_accepts_new_and_old_numbered_volume_names() {
        assert_eq!(infer_part_index(Path::new("archive.part1.rar"), 4), Some(0));
        assert_eq!(infer_part_index(Path::new("archive.part4.rar"), 4), Some(3));
        assert_eq!(infer_part_index(Path::new("archive.part1foo.rar"), 4), None);
        assert_eq!(infer_part_index(Path::new("archive.part1"), 4), None);
        assert_eq!(infer_part_index(Path::new("archive.rar"), 4), Some(0));
        assert_eq!(infer_part_index(Path::new("archive.r00"), 4), Some(1));
        assert_eq!(infer_part_index(Path::new("archive.r02"), 4), Some(3));
        assert_eq!(infer_part_index(Path::new("archive.r03"), 4), None);
    }

    #[test]
    fn old_style_volume_writer_rolls_past_r99() {
        assert_eq!(
            volume_part_path(Path::new("archive.rar"), 0).unwrap(),
            PathBuf::from("archive.rar")
        );
        assert_eq!(
            volume_part_path(Path::new("archive.rar"), 1).unwrap(),
            PathBuf::from("archive.r00")
        );
        assert_eq!(
            volume_part_path(Path::new("archive.rar"), 100).unwrap(),
            PathBuf::from("archive.r99")
        );
        assert_eq!(
            volume_part_path(Path::new("archive.rar"), 101).unwrap(),
            PathBuf::from("archive.s00")
        );
        assert!(volume_part_path(Path::new("archive.rar"), 901).is_err());
    }

    #[test]
    fn parse_size_accepts_binary_suffixes() {
        assert_eq!(parse_size("10").unwrap(), 10);
        assert_eq!(parse_size("10k").unwrap(), 10 * 1024);
        assert_eq!(parse_size("10M").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_size("2g").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("m").is_err());
        assert!(parse_size("").is_err());
    }

    #[test]
    fn rar3_vm_refusal_hint_names_cli_option() {
        let error = Error::AtEntry {
            name: b"filtered.bin".to_vec(),
            operation: "decoding",
            source: Box::new(Error::Rar3VmProgramRefused),
        };
        assert_eq!(
            retry_hint(&error),
            "\nhint: retry with --allow-rar3-vm if you trust this archive"
        );
    }

    #[test]
    fn rar50_buffered_decode_limit_hint_names_cli_option() {
        let error = Error::AtEntry {
            name: b"large.bin".to_vec(),
            operation: "decoding",
            source: Box::new(Error::Rar50BufferedDecodeLimitExceeded {
                limit: 512 * 1024 * 1024,
                required: 900 * 1024 * 1024,
            }),
        };

        assert_eq!(
            retry_hint(&error),
            "\nhint: retry with --max-rar50-buffered-member-bytes 943718400 if you trust this archive and have enough memory"
        );
        let offset_context = Error::AtArchiveOffset {
            offset: 123,
            source: Box::new(error),
        };
        assert!(retry_hint(&offset_context).contains("943718400"));
        // A member split across volumes fails inside the volume it ends in.
        let in_volume = Error::InVolume {
            index: 2,
            source: Box::new(offset_context),
        };
        assert!(retry_hint(&in_volume).contains("943718400"));
    }

    #[test]
    fn password_prompt_is_gated_on_terminal_stdin() {
        assert!(!should_prompt_password(false));
        assert!(should_prompt_password(true));
    }

    #[test]
    fn detects_nested_need_password_errors_for_prompt_retry() {
        let nested = Error::AtEntry {
            name: b"secret.txt".to_vec(),
            operation: "decoding",
            source: Box::new(Error::NeedPassword),
        };

        assert!(error_needs_password(&nested));
        assert!(!error_needs_password(&Error::InvalidHeader(
            "not a password error"
        )));
    }
}
