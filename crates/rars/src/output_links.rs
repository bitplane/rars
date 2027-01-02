use crate::filename::{native_str, NameRules};
use crate::output_staging::{create_symlink, OverwritePolicy, RenameCounters};
use crate::{ArchiveFamily, Error, ExtractedLink, Result};
use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// A RAR5 name, whose only separator is `/`, for a filesystem whose names are bytes when `byte_names`, or
/// Unicode otherwise. On the first, a name marked with U+FFFE goes back to its
/// bytes whatever its host, as RAR 7.12 and unrar 7.20 do, though only a Unix
/// host writes the mark, and a backslash stays unless the host is Windows.
/// Windows names can't hold a backslash, so there it is always `_`.
pub(crate) fn rar50_name_bytes(name: &[u8], windows_host: bool, byte_names: bool) -> Cow<'_, [u8]> {
    let name = if byte_names {
        crate::filename::decode_rar50(name)
    } else {
        Cow::Borrowed(name)
    };
    if (!windows_host && byte_names) || !name.contains(&b'\\') {
        return name;
    }
    Cow::Owned(
        name.iter()
            .map(|&byte| if byte == b'\\' { b'_' } else { byte })
            .collect(),
    )
}

/// A symlink or junction's target as stored, for a link made wherever it
/// leads where names follow `rules`; `None` for any other link.
pub fn stored_symlink_target(
    link: ExtractedLink<'_>,
    family: ArchiveFamily,
    rules: NameRules,
) -> Option<PathBuf> {
    let (target, windows) = symlink_parts(link)?;
    let target = symlink_target(target, family, windows, rules);
    if target.is_empty() || target.contains(&0) {
        return None;
    }
    native_str(&target).ok().map(PathBuf::from)
}

/// A symlink or junction's target, and whether it is a Windows path.
fn symlink_parts(link: ExtractedLink<'_>) -> Option<(&[u8], bool)> {
    match link {
        ExtractedLink::Symlink { target, .. } => Some((target, false)),
        ExtractedLink::WindowsSymlink { target, .. } | ExtractedLink::Junction { target } => {
            Some((target, true))
        }
        ExtractedLink::HardLink { .. } | ExtractedLink::FileCopy { .. } => None,
    }
}

/// A symlink or junction target as native bytes. Unlike a member name, its
/// rule follows the link's kind, not the host. A Windows path's `\` separates,
/// and the NT `\??\` prefix it may carry becomes the Win32 `\\?\` in a Windows
/// build and is dropped elsewhere, so `\??\C:\x` reads `C:/x`. A Unix target's
/// `\` is part of a name except under Windows rules, where it separates too.
///
/// A separator comes out as this build's own, which the containment check parses
/// by: the wasm build has only `/`, wherever the link is then made.
fn symlink_target(
    target: &[u8],
    family: ArchiveFamily,
    windows: bool,
    rules: NameRules,
) -> Cow<'_, [u8]> {
    // Legacy targets are native Unix bytes.
    if family != ArchiveFamily::Rar50Plus && (cfg!(windows) || !rules.windows()) {
        return Cow::Borrowed(target);
    }
    let mut native = match target.strip_prefix(br"\??\") {
        Some(path) if windows && cfg!(windows) => [br"\\?\".as_slice(), path].concat(),
        Some(path) if windows => path.to_vec(),
        _ if windows || rules.windows() => target.to_vec(),
        _ => return rar50_name_bytes(target, false, true),
    };
    let (from, to) = if cfg!(windows) {
        (b'/', b'\\')
    } else {
        (b'\\', b'/')
    };
    for byte in &mut native {
        if *byte == from {
            *byte = to;
        }
    }
    Cow::Owned(native)
}

pub fn is_legacy_symlink_member(meta: &crate::ArchiveMemberMeta) -> bool {
    meta.family == ArchiveFamily::Rar15To40
        && meta.host_os.is_some_and(|host| {
            crate::extraction_links::is_legacy_symlink(host, meta.file_attr, meta.is_directory)
        })
}

/// Extracts a RAR 5 archive as [`crate::ParsedFile::extract_with_links`] does,
/// except that outputs are `Send`: a member's output can be written and closed
/// on a worker thread, and members after it opened before it is verified.
///
/// `settled(meta, verified)` follows every call to `open`, on the calling
/// thread and in archive order: `true` once that member is written, verified
/// and its output dropped, `false` when the open or the member failed, before
/// the member error handler hears of it. An error from `settled` is the
/// member's own. A link is reported once every member opened before it has
/// settled, and before any member after it is opened. Only a member that has
/// settled `true` is verified; when the call fails, those opened and not
/// settled are not.
pub fn extract_rar50_settled_with_links<F, L, S>(
    archive: &crate::rar50::Archive,
    options: crate::ArchiveReadOptions<'_>,
    mut open: F,
    mut link: L,
    mut settled: S,
) -> Result<()>
where
    F: FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
    L: FnMut(&crate::ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
    S: FnMut(&crate::ExtractedEntryMeta, bool) -> Result<()>,
{
    let _cap = crate::parallel::ThreadCap::set(options.threads);
    options.check_cancelled()?;
    crate::member_batches::ReadFamily::settled(archive, options, &mut open, &mut link, &mut settled)
}

/// How a member [`extract_settled`] opened ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// Written, verified, and its writer dropped.
    Verified,
    /// Its open or the member failed; what it delivered isn't its own.
    Failed,
    /// Failed under [`crate::ArchiveReadOptions::salvage`], and the member
    /// error handler carried on past it: keep what it delivered.
    KeptBroken,
}

/// Chooses members by index in archive order.
pub type Select<'a> = dyn Fn(usize, &crate::ArchiveMember) -> bool + 'a;

/// [`extract_rar50_settled_with_links`] for every family, so outputs need only the settle protocol; under salvage a member settles once the handler has answered.
pub fn extract_settled<F, L, S>(
    archive: &crate::ParsedFile,
    options: crate::ArchiveReadOptions<'_>,
    select: Option<&Select<'_>>,
    open: F,
    mut link: L,
    settled: S,
) -> Result<()>
where
    F: FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
    L: FnMut(&crate::ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
    S: FnMut(&crate::ExtractedEntryMeta, Settled) -> Result<()> + Send,
{
    if select.is_none()
        && !options.salvage
        && archive.settles(&options) != crate::member_batches::Settles::InOrder
    {
        return settling_all(open, settled, |open, settled| {
            archive.extract_settled(options, open, &mut link, settled)
        });
    }
    settle_in_order(
        options,
        open,
        link,
        settled,
        |read, open, link| match select {
            Some(select) => extract_selected(archive, read, select, open, link),
            None => archive.extract_with_links(read, open, link),
        },
    )
}

pub type OpenOutput<'a> =
    dyn FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write>> + 'a;
pub type MakeLink<'a> = dyn FnMut(&crate::ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()> + 'a;

/// [`extract_settled`]'s settling for a walk it doesn't drive, such as a volume set; members open one at a time, as writing in place needs.
pub fn settle_in_order<F, L, S, R>(
    options: crate::ArchiveReadOptions<'_>,
    mut open: F,
    mut link: L,
    settled: S,
    run: R,
) -> Result<()>
where
    F: FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
    L: FnMut(&crate::ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
    S: FnMut(&crate::ExtractedEntryMeta, Settled) -> Result<()> + Send,
    R: for<'r> FnOnce(
        crate::ArchiveReadOptions<'r>,
        &mut OpenOutput<'_>,
        &mut MakeLink<'_>,
    ) -> Result<()>,
{
    let state = std::sync::Mutex::new(Settling {
        settled,
        opened: None,
    });
    let caller = options.member_errors;
    let salvage = options.salvage;
    // A member settles as it verifies, so one still open is the one that failed.
    let verified = || {
        lock(&state).settle(Settled::Verified)?;
        options.tell_verified()
    };
    let handler = |member: &crate::ArchiveMember, error: &Error| {
        let caller = caller.expect("installed only over the caller's handler");
        if !salvage {
            lock(&state).settle(Settled::Failed)?;
        }
        let action = (caller.0)(member, error)?;
        if salvage {
            let kept = action == crate::ExtractionErrorAction::Continue
                && !matches!(
                    error.kind(),
                    crate::ErrorKind::PasswordRequired | crate::ErrorKind::BadPassword
                );
            lock(&state).settle(if kept {
                Settled::KeptBroken
            } else {
                Settled::Failed
            })?;
        }
        Ok(action)
    };
    let mut read = match caller {
        Some(_) => options.with_member_error_handler(&handler),
        None => options,
    }
    .with_member_verified(&verified);
    read.password_before_open = true;
    let mut open = |meta: &crate::ExtractedEntryMeta| {
        lock(&state).opened = Some(meta.clone());
        open(meta).map(|writer| writer as Box<dyn std::io::Write>)
    };
    let result = run(read, &mut open, &mut link);
    let mut state = state.into_inner().expect("settling lock poisoned");
    if result.is_err() {
        // The extraction's own error wins.
        let _ = state.settle(Settled::Failed);
    }
    result
}

/// Settles what a run left open when it fails, so every member opened settles.
fn settling_all<F, S>(
    mut open: F,
    settled: S,
    run: impl FnOnce(
        &mut dyn FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
        &mut dyn FnMut(&crate::ExtractedEntryMeta, bool) -> Result<()>,
    ) -> Result<()>,
) -> Result<()>
where
    F: FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
    S: FnMut(&crate::ExtractedEntryMeta, Settled) -> Result<()>,
{
    let opened = std::cell::RefCell::new(std::collections::VecDeque::new());
    let settled = std::cell::RefCell::new(settled);
    let result = run(
        &mut |meta| {
            opened.borrow_mut().push_back(meta.clone());
            open(meta)
        },
        &mut |meta, verified| {
            opened.borrow_mut().pop_front();
            let outcome = if verified {
                Settled::Verified
            } else {
                Settled::Failed
            };
            (settled.borrow_mut())(meta, outcome)
        },
    );
    if result.is_err() {
        for meta in opened.take() {
            // The extraction's own error wins.
            let _ = (settled.borrow_mut())(&meta, Settled::Failed);
        }
    }
    result
}

struct Settling<S> {
    settled: S,
    /// The member opened last, until it settles.
    opened: Option<crate::ExtractedEntryMeta>,
}

impl<S: FnMut(&crate::ExtractedEntryMeta, Settled) -> Result<()>> Settling<S> {
    fn settle(&mut self, outcome: Settled) -> Result<()> {
        match self.opened.take() {
            Some(meta) => (self.settled)(&meta, outcome),
            None => Ok(()),
        }
    }
}

/// Extracts what `select` chooses, skipping the rest.
fn extract_selected(
    archive: &crate::ParsedFile,
    read: crate::ArchiveReadOptions<'_>,
    select: &Select<'_>,
    open: &mut dyn FnMut(&crate::ExtractedEntryMeta) -> Result<Box<dyn std::io::Write>>,
    link: &mut dyn FnMut(&crate::ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
) -> Result<()> {
    let chosen: Vec<bool> = archive
        .members()
        .enumerate()
        .map(|(index, member)| select(index, &member))
        .collect();
    let Some(last) = chosen.iter().rposition(|&chosen| chosen) else {
        return Ok(());
    };
    let _cap = crate::parallel::ThreadCap::set(read.threads);
    let solid = archive.is_solid();
    let emitting = std::cell::Cell::new(false);
    let mut index = 0;
    let mut selector = |member: &crate::ArchiveMember| {
        let current = index;
        index += 1;
        if current > last {
            return Ok(crate::ExtractionDecision::Stop);
        }
        let meta = &member.meta;
        emitting.set(chosen[current]);
        if !chosen[current] {
            return Ok(if solid && !meta.is_directory && !meta.is_redirection {
                crate::ExtractionDecision::Extract(Box::new(std::io::sink()))
            } else {
                crate::ExtractionDecision::Skip
            });
        }
        if meta.is_redirection || is_legacy_symlink_member(meta) {
            // The family makes it through `link` and never writes here.
            return Ok(crate::ExtractionDecision::Extract(
                Box::new(std::io::sink()),
            ));
        }
        open(&member_meta(member)).map(crate::ExtractionDecision::Extract)
    };
    archive
        .drivers()
        .sequential(
            read,
            &mut |_| unreachable!("the selector supplies every writer"),
            crate::extraction_links::Links::EmitChosen(link, &emitting),
            Some(&mut selector),
            None,
        )
        .map(|_| ())
}

pub fn member_meta(member: &crate::ArchiveMember) -> crate::ExtractedEntryMeta {
    let meta = &member.meta;
    let mut extracted = crate::ExtractedEntryMeta::new(
        meta.name.clone(),
        meta.modification_time(),
        meta.file_attr,
        meta.is_directory,
    )
    .with_attr_source(meta.attr_source());
    extracted.name_is_unicode = member.name_is_unicode();
    extracted
}

fn lock<T>(state: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    state.lock().expect("settling lock poisoned")
}

/// What the containment check needs to know about the output directory: which
/// paths already there are symbolic links, and where they point. A link already
/// in the output can carry a new one out of it, so the check follows them.
pub trait OutputTree {
    /// The target of the symbolic link at `path`, or `None` when nothing is
    /// there or it is not a link.
    fn read_link(&self, path: &Path) -> std::io::Result<Option<PathBuf>>;
}

/// The output directory as the filesystem has it.
pub struct Filesystem;

impl OutputTree for Filesystem {
    fn read_link(&self, path: &Path) -> std::io::Result<Option<PathBuf>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => fs::read_link(path).map(Some),
            Ok(_) => Ok(None),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// Where `link` at `relative` under `root` points, or `None` for a symlink to skip because it could leave `root`.
pub fn link_target(
    root: &Path,
    relative: &Path,
    meta: &crate::ExtractedEntryMeta,
    link: ExtractedLink<'_>,
    family: ArchiveFamily,
    flat: bool,
) -> Result<Option<PathBuf>> {
    let rules = NameRules::host();
    link_target_in(&Filesystem, root, relative, meta, link, family, flat, rules)
}

/// [`link_target`], asking `tree` about the links already in the output, for a
/// caller that cannot reach the filesystem itself. `rules` are those the members'
/// own names were mapped by.
#[allow(clippy::too_many_arguments)]
pub fn link_target_in(
    tree: &dyn OutputTree,
    root: &Path,
    relative: &Path,
    meta: &crate::ExtractedEntryMeta,
    link: ExtractedLink<'_>,
    family: ArchiveFamily,
    flat: bool,
    rules: NameRules,
) -> Result<Option<PathBuf>> {
    let Some((target, windows)) = symlink_parts(link) else {
        // Hard links and copies name an earlier member, so they follow member-name rules.
        let windows_host = meta.attr_source == crate::AttrSource::Dos;
        let target = match family {
            ArchiveFamily::Rar50Plus => {
                rar50_name_bytes(link.target(), windows_host, !rules.windows())
            }
            // Legacy targets are native Unix bytes, not member names.
            _ => Cow::Borrowed(link.target()),
        };
        return match crate::filename::output_relative_path(&target, false, false, rules) {
            Ok(Some(path)) => Ok(Some(path)),
            _ => Err(Error::InvalidHeader("unsafe archive redirection target")),
        };
    };
    Ok(if flat {
        flat_symlink_target(tree, root, target, family, windows, rules)?
    } else {
        safe_symlink_target(tree, root, relative, target, family, windows, rules)?
    })
}

/// A bare name can still lead out through a link already in `root`, as in nested output.
fn flat_symlink_target(
    tree: &dyn OutputTree,
    root: &Path,
    target: &[u8],
    family: ArchiveFamily,
    windows: bool,
    rules: NameRules,
) -> std::io::Result<Option<PathBuf>> {
    let Some(name) = flat_target(target, family, windows, rules) else {
        return Ok(None);
    };
    let step = Step::Down(name.clone().into_os_string());
    Ok(stays_inside(tree, root, Vec::new(), &[step])?.then_some(name))
}

/// Flat output has no directories, so only a symlink to a bare name still means what it did.
fn flat_target(
    target: &[u8],
    family: ArchiveFamily,
    windows: bool,
    rules: NameRules,
) -> Option<PathBuf> {
    let target = symlink_target(target, family, windows, rules);
    if target.contains(&0)
        || target
            .iter()
            .any(|&byte| std::path::is_separator(byte.into()))
        || starts_with_drive(&target)
    {
        return None;
    }
    let path = Path::new(native_str(&target).ok()?);
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => Some(PathBuf::from(name)),
        _ => None,
    }
}

fn safe_symlink_target(
    tree: &dyn OutputTree,
    root: &Path,
    relative: &Path,
    target: &[u8],
    family: ArchiveFamily,
    windows: bool,
    rules: NameRules,
) -> std::io::Result<Option<PathBuf>> {
    let target = symlink_target(target, family, windows, rules);
    if target.contains(&0) || starts_with_drive(&target) {
        return Ok(None);
    }
    let Ok(text) = native_str(&target) else {
        return Ok(None);
    };
    contained_target(tree, root, relative, Path::new(text))
}

/// Whether the symlink pointing at `target` still can't leave `root` once a hard
/// link gives it the name `relative` too: it is then followed from there.
pub fn hard_linked_symlink_stays_inside(
    tree: &dyn OutputTree,
    root: &Path,
    relative: &Path,
    target: &Path,
) -> std::io::Result<bool> {
    Ok(contained_target(tree, root, relative, target)?.is_some())
}

/// `target` as a symlink at `relative` is given it, or `None` if it could leave `root`.
fn contained_target(
    tree: &dyn OutputTree,
    root: &Path,
    relative: &Path,
    target: &Path,
) -> std::io::Result<Option<PathBuf>> {
    let Some(steps) = path_steps(target) else {
        return Ok(None);
    };
    // `./C:/x` loses its `./` below. Refused on every platform, as `C:/x` is: the
    // wasm build doesn't see a drive in it, wherever the link is then made.
    let on_a_drive = match steps.first() {
        None if target.as_os_str().is_empty() => return Ok(None),
        Some(Step::Down(name)) => starts_with_drive(name.as_encoded_bytes()),
        None | Some(Step::Up) => false,
    };
    if on_a_drive {
        return Ok(None);
    }
    let directory = relative.parent().unwrap_or(Path::new(""));
    let Some(start) = path_steps(directory) else {
        return Ok(None);
    };
    let start = start
        .into_iter()
        .map(|step| match step {
            Step::Down(name) => Some(name),
            Step::Up => None,
        })
        .collect::<Option<Vec<_>>>();
    let Some(start) = start else {
        return Ok(None);
    };
    if !stays_inside(tree, root, start, &steps)? {
        return Ok(None);
    }
    // Nothing but `.` steps leads to the directory the link is in.
    if steps.is_empty() {
        return Ok(Some(PathBuf::from(".")));
    }
    Ok(Some(
        steps
            .into_iter()
            .map(|step| match step {
                Step::Up => OsString::from(".."),
                Step::Down(name) => name,
            })
            .collect(),
    ))
}

fn starts_with_drive(path: &[u8]) -> bool {
    matches!(path, [letter, b':', ..] if letter.is_ascii_alphabetic())
}

#[derive(Clone)]
enum Step {
    Up,
    Down(OsString),
}

fn path_steps(path: &Path) -> Option<Vec<Step>> {
    path.components()
        .filter_map(|component| match component {
            Component::CurDir => None,
            Component::ParentDir => Some(Some(Step::Up)),
            // On Windows `C:` after another part is a name here, and a drive once
            // it is joined to a path.
            Component::Normal(name) => Some(
                matches!(
                    Path::new(name).components().next(),
                    Some(Component::Normal(_))
                )
                .then(|| Step::Down(name.to_os_string())),
            ),
            Component::RootDir | Component::Prefix(_) => Some(None),
        })
        .collect()
}

/// Whether every `..` comes first, where it leaves a directory holding the
/// link. After a name it would leave whatever that name is by then: a later
/// member can make it a link, or point the link there elsewhere.
fn climbs_first(steps: &[Step]) -> bool {
    steps
        .iter()
        .skip_while(|step| matches!(step, Step::Up))
        .all(|step| matches!(step, Step::Down(_)))
}

/// Whether following `steps` from the directory `start`, through the links on
/// the way, never leaves `root`, whatever later members make of those links.
fn stays_inside(
    tree: &dyn OutputTree,
    root: &Path,
    start: Vec<OsString>,
    steps: &[Step],
) -> std::io::Result<bool> {
    if !climbs_first(steps) {
        return Ok(false);
    }
    let mut at = start;
    let mut todo: Vec<Step> = steps.iter().rev().cloned().collect();
    let mut hops = 0;
    while let Some(step) = todo.pop() {
        match step {
            Step::Up => {
                if at.pop().is_none() {
                    return Ok(false);
                }
            }
            Step::Down(name) => {
                at.push(name);
                let path: PathBuf = std::iter::once(root.as_os_str())
                    .chain(at.iter().map(OsString::as_os_str))
                    .collect();
                if let Some(next) = tree.read_link(&path)? {
                    hops += 1;
                    if hops > 40 {
                        return Ok(false);
                    }
                    let Some(next) = path_steps(&next).filter(|next| climbs_first(next)) else {
                        return Ok(false);
                    };
                    at.pop();
                    todo.extend(next.into_iter().rev());
                }
            }
        }
    }
    Ok(true)
}

/// What a link member made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadeLink {
    /// Keeps its own metadata: setting it would follow the link.
    Symlink,
    /// Shares its source's mode.
    HardLink,
    /// A file copy, or what stands in for a hard link the file system can't make.
    Copy,
}

impl MadeLink {
    /// Whether it is a file whose metadata should be restored.
    pub fn is_file(self) -> bool {
        self != Self::Symlink
    }
}

/// Returns the created path and what it is. A file copy is created with the
/// permission bits `copy_mode`, less what the umask clears.
#[allow(clippy::too_many_arguments)]
pub fn create_link_output(
    out_dir: &Path,
    relative: &Path,
    target: &Path,
    link: ExtractedLink<'_>,
    overwrite: OverwritePolicy,
    created_paths: &HashMap<PathBuf, PathBuf>,
    renames: &mut RenameCounters,
    copy_mode: u32,
) -> Result<(PathBuf, MadeLink)> {
    // Resolve hard-link/copy sources before touching an existing destination.
    let source = match link {
        ExtractedLink::HardLink { .. } | ExtractedLink::FileCopy { .. } => {
            Some(link_source_path(target, created_paths)?)
        }
        ExtractedLink::Symlink { .. }
        | ExtractedLink::WindowsSymlink { .. }
        | ExtractedLink::Junction { .. } => None,
    };
    let checked = |root: &Path| {
        crate::output_staging::checked_destination_path(root, relative, false, overwrite)
    };
    let mut out_path = checked(out_dir)?;
    fs::create_dir_all(
        out_path
            .parent()
            .expect("validated output path has a parent"),
    )?;
    out_path = checked(out_dir)?;
    if overwrite == OverwritePolicy::Always
        && source.is_some_and(|source| is_same_path(source, &out_path))
    {
        // A repeat of the member it names: removing that would lose the data.
        // A copy is left as it is too, so it is no more than another link.
        return Ok((out_path, MadeLink::HardLink));
    }
    prepare_link_destination(&out_path, overwrite)?;
    let symlink = |out_path: &Path, directory| {
        create_symlink(target, out_path, directory)
            .map(|()| MadeLink::Symlink)
            .map_err(Error::making_symlink)
    };
    // Each refuses an existing destination, so `Rename` can claim a free name.
    let create = |out_path: &Path| match link {
        ExtractedLink::Symlink { directory, .. }
        | ExtractedLink::WindowsSymlink { directory, .. } => symlink(out_path, directory),
        ExtractedLink::Junction { .. } => symlink(out_path, true),
        ExtractedLink::HardLink { .. } => {
            hard_link_or_copy(source.expect("source checked above"), out_path)
        }
        ExtractedLink::FileCopy { .. } => {
            // Open the source first, so a vanished one leaves no empty destination.
            let mut input = fs::File::open(source.expect("source checked above"))?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, copy_mode);
            #[cfg(not(unix))]
            let _ = copy_mode;
            let mut output = options.open(out_path)?;
            std::io::copy(&mut input, &mut output).map_err(Error::writing)?;
            Ok(MadeLink::Copy)
        }
    };
    if overwrite == OverwritePolicy::Rename {
        return renames.claim(&out_path, create);
    }
    let made = create(&out_path)?;
    Ok((out_path, made))
}

/// Gives `source` the name `out_path` too, only where nothing is. A file system
/// without hard links gets a copy instead, which keeps that. A copy would follow
/// a symlink, so only a file has one.
fn hard_link_or_copy(source: &Path, out_path: &Path) -> std::io::Result<MadeLink> {
    #[cfg(test)]
    let hard_link = |source, out_path| {
        if NO_HARD_LINKS.get() {
            return Err(std::io::ErrorKind::Unsupported.into());
        }
        fs::hard_link(source, out_path)
    };
    #[cfg(not(test))]
    let hard_link = fs::hard_link;
    match hard_link(source, out_path) {
        Ok(()) => Ok(MadeLink::HardLink),
        Err(error)
            if error.kind() == std::io::ErrorKind::AlreadyExists
                || !fs::symlink_metadata(source)?.is_file() =>
        {
            Err(error)
        }
        Err(_) => {
            crate::output_staging::copy_verified_output(source, out_path).map(|()| MadeLink::Copy)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Makes every hard link on this thread fail, as on a file system without them.
    pub(crate) static NO_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes every symlink on this thread fail, as on FAT and exFAT.
    pub(crate) static NO_SYMLINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether two paths name one directory entry, which two hard links to one file
/// don't, nor a symlink and what it points at.
fn is_same_path(left: &Path, right: &Path) -> bool {
    let symlink = |path| fs::symlink_metadata(path).is_ok_and(|found| found.is_symlink());
    if symlink(left) || symlink(right) {
        return left == right;
    }
    matches!(
        (fs::canonicalize(left), fs::canonicalize(right)),
        (Ok(left), Ok(right)) if left == right
    )
}

pub fn link_source_path<'a>(
    target: &Path,
    created_paths: &'a HashMap<PathBuf, PathBuf>,
) -> Result<&'a Path> {
    created_paths
        .get(target)
        .map(PathBuf::as_path)
        .ok_or(crate::error::LINK_TARGET_NOT_EXTRACTED)
}

fn prepare_link_destination(path: &Path, overwrite: OverwritePolicy) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => match overwrite {
            OverwritePolicy::Never => Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "file exists",
            )),
            OverwritePolicy::Rename => Ok(()),
            OverwritePolicy::Always => {
                if metadata.is_symlink() {
                    crate::output_staging::remove_symlink(path)
                } else if metadata.is_dir() {
                    fs::remove_dir(path)
                } else {
                    fs::remove_file(path)
                }
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// An output directory described rather than on disk, as the wasm engine sees it.
    struct Described(HashMap<PathBuf, PathBuf>);

    impl OutputTree for Described {
        fn read_link(&self, path: &Path) -> std::io::Result<Option<PathBuf>> {
            Ok(self.0.get(path).cloned())
        }
    }

    #[test]
    fn a_described_tree_is_followed_like_the_filesystem() {
        let meta = crate::ExtractedEntryMeta::new(b"x".to_vec(), None, 0o120777, false)
            .with_attr_source(crate::AttrSource::Unix);
        let link = ExtractedLink::Symlink {
            target: b"dir/x",
            directory: false,
        };
        let target = |tree: &dyn OutputTree| {
            link_target_in(
                tree,
                Path::new(""),
                Path::new("x"),
                &meta,
                link,
                ArchiveFamily::Rar50Plus,
                false,
                NameRules::ANY,
            )
            .unwrap()
        };
        // Nothing there yet: the target stays inside.
        assert_eq!(
            target(&Described(HashMap::new())),
            Some(PathBuf::from("dir/x"))
        );
        // `dir` is already a link out of the root, so following the target leaves it.
        let escape = Described(HashMap::from([(PathBuf::from("dir"), PathBuf::from(".."))]));
        assert_eq!(target(&escape), None);
        let inside = Described(HashMap::from([(
            PathBuf::from("dir"),
            PathBuf::from("sub"),
        )]));
        assert_eq!(target(&inside), Some(PathBuf::from("dir/x")));
    }

    fn check(root: &Path, link: &str, target: &[u8]) -> Option<PathBuf> {
        safe_symlink_target(
            &Filesystem,
            root,
            Path::new(link),
            target,
            ArchiveFamily::Rar50Plus,
            false,
            NameRules::ANY,
        )
        .unwrap()
    }

    fn redirection(link: ExtractedLink<'_>) -> Result<Option<PathBuf>> {
        let meta = crate::ExtractedEntryMeta::new(b"a/copy".to_vec(), None, 0o100644, false)
            .with_attr_source(crate::AttrSource::Unix);
        link_target_in(
            &Described(HashMap::new()),
            Path::new(""),
            Path::new("a/copy"),
            &meta,
            link,
            ArchiveFamily::Rar50Plus,
            false,
            NameRules::ANY,
        )
    }

    #[test]
    fn hard_links_and_copies_name_members_and_refuse_anything_else() {
        // They point at an earlier member, so they take member-name rules, not
        // a symbolic link's: the target is a path from the root, rewritten as
        // that member's name was.
        for link in [
            |target| ExtractedLink::HardLink { target },
            |target| ExtractedLink::FileCopy { target },
        ] as [fn(&[u8]) -> ExtractedLink<'_>; 2]
        {
            assert_eq!(
                redirection(link(b"b/original")).unwrap(),
                Some(PathBuf::from("b/original"))
            );
            assert_eq!(
                redirection(link(b"./b/original")).unwrap(),
                Some(PathBuf::from("b/original"))
            );
            for (target, rewritten) in [
                (b"../outside".as_slice(), "outside"),
                (b"b/../../outside", "outside"),
                (b"/etc/passwd", "etc/passwd"),
                (b"b\0x", "b"),
            ] {
                assert_eq!(
                    redirection(link(target)).unwrap(),
                    Some(PathBuf::from(rewritten))
                );
            }
            for target in [b"".as_slice(), b"..", b"x/.."] {
                assert!(
                    matches!(
                        redirection(link(target)),
                        Err(Error::InvalidHeader("unsafe archive redirection target"))
                    ),
                    "{target:?}"
                );
            }
        }
    }

    #[test]
    fn current_directory_steps_are_dropped_before_the_containment_check() {
        let root = crate::scratch::case("links-current-directory");
        fs::create_dir(root.join("a")).unwrap();
        assert_eq!(
            check(&root, "a/sym", b"./local.txt"),
            Some(PathBuf::from("local.txt"))
        );
        assert_eq!(
            check(&root, "a/sym", b"./.././c/./target.txt"),
            Some(PathBuf::from("../c/target.txt"))
        );
        // Dropping `.` must not hide a climb out of the root.
        assert_eq!(check(&root, "a/sym", b"./../.././outside"), None);
        for target in [b".".as_slice(), b"./", b"./."] {
            assert_eq!(check(&root, "a/sym", target), Some(PathBuf::from(".")));
            assert_eq!(check(&root, "../sym", target), None);
        }
        assert_eq!(check(&root, "a/sym", b""), None);
    }

    #[test]
    fn a_link_whose_own_path_is_not_a_plain_member_path_is_refused() {
        // Member names are made safe before this, so these cannot come from an
        // archive; the check still refuses to measure from such a place.
        let root = crate::scratch::case("links-own-path");
        assert_eq!(check(&root, "../sym", b"x"), None);
        assert_eq!(check(&root, "a/../sym", b"x"), None);
        assert_eq!(check(&root, "/abs/sym", b"x"), None);
    }

    #[test]
    fn flat_extraction_keeps_only_bare_targets() {
        let flat = |target: &[u8], unix: bool| {
            flat_target(target, ArchiveFamily::Rar50Plus, !unix, NameRules::ANY)
        };
        assert_eq!(flat(b"local.txt", true), Some(PathBuf::from("local.txt")));
        // A Unix symlink's backslash is a literal character.
        assert_eq!(flat(br"odd\name", true), Some(PathBuf::from(r"odd\name")));
        for target in [
            b"../c/target.txt".as_slice(),
            b"c/target.txt",
            b"/etc/hosts",
            b"..",
            b".",
            b"",
            b"C:x",
        ] {
            assert_eq!(flat(target, true), None, "{target:?}");
        }
        for target in [
            br"..\c\target.txt".as_slice(),
            br"C:\x",
            br"\??\C:\x",
            b"C:x",
        ] {
            assert_eq!(flat(target, false), None, "{target:?}");
        }
    }

    #[test]
    fn windows_symlink_targets_are_windows_paths() {
        let root = crate::scratch::case("links-windows-kinds");
        let inside = |target: &[u8], windows: bool| {
            safe_symlink_target(
                &Filesystem,
                &root,
                Path::new("sym"),
                target,
                ArchiveFamily::Rar50Plus,
                windows,
                NameRules::ANY,
            )
            .unwrap()
            .map(PathBuf::into_os_string)
        };
        assert_eq!(inside(br"sub\x", true), Some("sub/x".into()));
        for target in [
            br"..\x".as_slice(),
            br"\x",
            br"\\srv\sh\x",
            br"C:\x",
            br"\??\C:\x",
        ] {
            assert_eq!(inside(target, true), None, "{target:?}");
        }
        // A Unix symlink's backslash is part of a name, whatever the host.
        assert_eq!(inside(br"..\x", false), Some(r"..\x".into()));

        let stored = |link: ExtractedLink<'_>| {
            stored_symlink_target(link, ArchiveFamily::Rar50Plus, NameRules::ANY)
                .map(PathBuf::into_os_string)
        };
        let windows = |target| ExtractedLink::WindowsSymlink {
            target,
            directory: false,
        };
        assert_eq!(stored(windows(br"..\x")), Some("../x".into()));
        assert_eq!(stored(windows(br"\\srv\sh\x")), Some("//srv/sh/x".into()));
        assert_eq!(stored(windows(br"\??\C:\x")), Some("C:/x".into()));
        assert_eq!(
            stored(ExtractedLink::Junction {
                target: br"\??\C:\x"
            }),
            Some("C:/x".into())
        );
        assert_eq!(
            stored(ExtractedLink::Symlink {
                target: br"odd\name",
                directory: false
            }),
            Some(r"odd\name".into())
        );
        assert_eq!(stored(ExtractedLink::HardLink { target: b"x" }), None);
    }

    /// The wasm build runs on Windows too, but parses only `/`.
    #[test]
    fn targets_follow_the_rules_of_the_destination_they_are_given() {
        let tree = Described(HashMap::new());
        let meta = crate::ExtractedEntryMeta::new(b"x".to_vec(), None, 0o100644, false)
            .with_attr_source(crate::AttrSource::Unix);
        let target = |link, family, flat, rules| {
            let root = Path::new("");
            link_target_in(
                &tree,
                root,
                Path::new("x"),
                &meta,
                link,
                family,
                flat,
                rules,
            )
            .unwrap()
            .map(PathBuf::into_os_string)
        };
        let modern = ArchiveFamily::Rar50Plus;
        for link in [
            ExtractedLink::HardLink {
                target: br"dir/a:b\c",
            },
            ExtractedLink::FileCopy {
                target: br"dir/a:b\c",
            },
        ] {
            // What a member of that name is written as.
            for (rules, expected) in [
                (NameRules::ANY, r"dir/a:b\c"),
                (NameRules::WINDOWS, "dir/a_b_c"),
            ] {
                let mut member = meta.clone();
                member.name = link.target().to_vec();
                let (_, path) =
                    crate::extract_engine::member_output_path(&member, modern, None, rules)
                        .unwrap()
                        .unwrap();
                assert_eq!(path.as_os_str(), expected);
                assert_eq!(target(link, modern, false, rules), Some(expected.into()));
            }
        }
        for family in [modern, ArchiveFamily::Rar15To40] {
            let link = |target| ExtractedLink::Symlink {
                target,
                directory: false,
            };
            for (stored, posix, windows) in [
                (br"d\x".as_slice(), Some(r"d\x"), Some("d/x")),
                (br"..\x", Some(r"..\x"), None),
                (br"d\..\..\x", Some(r"d\..\..\x"), None),
                (br"\x", Some(r"\x"), None),
            ] {
                let made = |rules| target(link(stored), family, false, rules);
                assert_eq!(made(NameRules::ANY), posix.map(Into::into));
                assert_eq!(made(NameRules::WINDOWS), windows.map(Into::into));
                let flat = |rules| target(link(stored), family, true, rules);
                assert_eq!(flat(NameRules::ANY), posix.map(Into::into));
                assert_eq!(flat(NameRules::WINDOWS), None);
            }
            let stored = |rules| stored_symlink_target(link(br"..\x"), family, rules);
            assert_eq!(stored(NameRules::ANY), Some(PathBuf::from(r"..\x")));
            assert_eq!(stored(NameRules::WINDOWS), Some(PathBuf::from("../x")));
        }
    }

    #[test]
    fn targets_that_stay_inside_keep_their_parent_components() {
        let root = crate::scratch::case("links-inside");
        fs::create_dir(root.join("a")).unwrap();
        assert_eq!(
            check(&root, "a/sym.txt", b"../c/target.txt"),
            Some(PathBuf::from("../c/target.txt"))
        );
        assert_eq!(
            check(&root, "a/near.txt", b"local.txt"),
            Some(PathBuf::from("local.txt"))
        );
        assert_eq!(check(&root, "a/up", b".."), Some(PathBuf::from("..")));
    }

    #[test]
    fn targets_that_climb_out_or_are_absolute_are_refused() {
        let root = crate::scratch::case("links-outside");
        fs::create_dir(root.join("a")).unwrap();
        for target in [
            b"../../outside".as_slice(),
            b"/etc/passwd",
            b"C:/Windows",
            b"",
        ] {
            assert_eq!(check(&root, "a/sym", target), None, "{target:?}");
        }
        assert_eq!(check(&root, "sym", b".."), None);
        for target in [b"./C:/x".as_slice(), b".//./c:/x", b"./C:x", b"./C:"] {
            assert_eq!(check(&root, "a/sym", target), None, "{target:?}");
        }
        // A name like any other elsewhere, but a drive once joined on Windows.
        for target in [b"b/C:/x".as_slice(), b"../C:/x"] {
            let made = check(&root, "a/sym", target);
            assert_eq!(made.is_none(), cfg!(windows), "{target:?}");
        }
        for (target, rules) in [
            (br".\C:\x".as_slice(), NameRules::ANY),
            (br".\C:\x", NameRules::WINDOWS),
            (b"./C:/x", NameRules::WINDOWS),
        ] {
            let made = safe_symlink_target(
                &Filesystem,
                &root,
                Path::new("a/sym"),
                target,
                ArchiveFamily::Rar50Plus,
                true,
                rules,
            );
            assert_eq!(made.unwrap(), None, "{target:?}");
        }
        let windows = safe_symlink_target(
            &Filesystem,
            &root,
            Path::new("sym"),
            br"C:\Windows",
            ArchiveFamily::Rar50Plus,
            true,
            NameRules::ANY,
        )
        .unwrap();
        assert_eq!(windows, None);
        let legacy = safe_symlink_target(
            &Filesystem,
            &root,
            Path::new("a/sym"),
            b"../../outside",
            ArchiveFamily::Rar15To40,
            false,
            NameRules::ANY,
        )
        .unwrap();
        assert_eq!(legacy, None);
    }

    /// A later member can point `k` at `../..`, which would take a target
    /// climbing out of it to `root`'s parent.
    #[test]
    fn a_target_climbing_out_of_an_earlier_link_is_refused() {
        let root = crate::scratch::case("links-climb-after-link");
        fs::create_dir_all(root.join("d/e")).unwrap();
        symlink("..", root.join("d/e/k")).unwrap();
        assert_eq!(check(&root, "d/e/s", b"k/../x"), None);
        assert_eq!(check(&root, "d/e/s", b"k/x"), Some(PathBuf::from("k/x")));
        symlink("k/../x", root.join("d/e/via")).unwrap();
        assert_eq!(check(&root, "d/e/s", b"via"), None);
    }

    #[test]
    fn a_chain_through_an_earlier_link_cannot_climb_out() {
        let root = crate::scratch::case("links-chain");
        fs::create_dir(root.join("a")).unwrap();
        symlink("..", root.join("a/up")).unwrap();
        // Lexically root/a, but through the real a/up it is root's parent.
        assert_eq!(check(&root, "x", b"a/up/.."), None);
        assert_eq!(check(&root, "x", b"a/up/a"), Some(PathBuf::from("a/up/a")));
    }

    #[test]
    fn parent_components_after_a_missing_or_new_directory_are_refused() {
        let root = crate::scratch::case("links-later");
        fs::create_dir(root.join("empty")).unwrap();
        // Either could still become a link, so `..` out of it is refused.
        assert_eq!(check(&root, "x", b"missing/../y"), None);
        assert_eq!(check(&root, "x", b"empty/../y"), None);
        fs::create_dir_all(root.join("a/b")).unwrap();
        // `a/b/m -> ..` later would take this to root's parent.
        assert_eq!(check(&root, "a/b/k", b"m/../../y"), None);
        assert_eq!(
            check(&root, "a/b/k", b"../../y"),
            Some(PathBuf::from("../../y"))
        );
    }

    #[test]
    fn flat_targets_do_not_follow_existing_links_out_of_the_root() {
        let root = crate::scratch::case("links-flat-existing");
        symlink("/", root.join("escape")).unwrap();
        symlink("local", root.join("inside")).unwrap();
        let flat = |target: &[u8]| {
            flat_symlink_target(
                &Filesystem,
                &root,
                target,
                ArchiveFamily::Rar50Plus,
                false,
                NameRules::ANY,
            )
            .unwrap()
        };
        assert_eq!(flat(b"escape"), None);
        assert_eq!(flat(b"inside"), Some(PathBuf::from("inside")));
        assert_eq!(flat(b"local"), Some(PathBuf::from("local")));
    }

    #[test]
    fn existing_links_that_leave_the_root_are_not_followed() {
        let root = crate::scratch::case("links-existing");
        symlink("/", root.join("escape")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        assert_eq!(check(&root, "x", b"escape/etc"), None);
        assert_eq!(check(&root, "x", b"escape"), None);
        assert_eq!(check(&root, "x", b"loop"), None);
    }
}
