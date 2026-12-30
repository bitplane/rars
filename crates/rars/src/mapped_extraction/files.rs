use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

// Apple's call allocates all of `0..to` again on each call, so it reserves only new outputs.
pub(super) const RESERVATION_GROWS: bool = cfg!(any(target_os = "linux", target_os = "android"));

// For what is kept in the caller's own directory, which other users may be able to read.
pub(super) const PRIVATE: u32 = 0o600;

// Never zero-fills: the raw syscall, not `posix_fallocate`'s fallback.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn reserve_space(file: &File, from: u64, to: u64) -> io::Result<()> {
    use rustix::fs::FallocateFlags;
    Ok(rustix::fs::fallocate(
        file,
        FallocateFlags::KEEP_SIZE,
        from,
        to - from,
    )?)
}

#[cfg(target_vendor = "apple")]
pub(super) fn reserve_space(file: &File, _from: u64, to: u64) -> io::Result<()> {
    Ok(rustix::fs::fallocate(
        file,
        rustix::fs::FallocateFlags::empty(),
        0,
        to,
    )?)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
pub(super) fn reserve_space(_file: &File, _from: u64, _to: u64) -> io::Result<()> {
    Ok(())
}

/// What tells the file or link at `path` from another put there in its place: moving it keeps this.
pub(super) fn mark(path: &Path) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let made = {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino())
    };
    // std has no stable way to ask Windows for a file's id.
    #[cfg(windows)]
    let made = (
        0,
        std::os::windows::fs::MetadataExt::creation_time(&metadata),
    );
    Ok(format!("{:x}-{:x}-{:x}", made.0, made.1, metadata.len()))
}

/// `path` if it stays in the directory it is given relative to.
pub(super) fn relative_path(path: &Path) -> Option<PathBuf> {
    let mut parts = path.components();
    let inside = parts.all(|part| matches!(part, std::path::Component::Normal(_)));
    inside.then(|| path.to_path_buf())
}

pub(super) fn remove_if_present(path: &Path) -> io::Result<()> {
    match once_gone(|| fs::remove_file(path)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

// How often in a row a directory may be found gone, each for another set completing.
const REMAKES: usize = 64;

/// Runs `create`, which makes something at `path`, and makes its directory again if that is gone:
/// a set that shares it removes it on completing, if it is empty then.
pub(super) fn create_at<T>(path: &Path, create: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let dir = path.parent().expect("it is made in a directory");
    let create = || {
        let made = create()?;
        // macOS can remove a directory as a file is made in it, which leaves the file open but nowhere.
        fs::symlink_metadata(path)?;
        Ok(made)
    };
    // While it is being removed, macOS calls it invalid.
    let gone = |error: &io::Error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::InvalidInput => true,
        _ => may_be_going(error),
    };
    for _ in 0..REMAKES {
        match create() {
            Err(error) if gone(&error) => make_dir(dir)?,
            created => return created,
        }
    }
    create()
}

// Windows denies access to a directory while it is being removed, to what was in it, and to making one of its name.
fn may_be_going(error: &io::Error) -> bool {
    cfg!(windows) && error.kind() == io::ErrorKind::PermissionDenied
}

/// Runs `act` again while a directory it goes by may still be being removed.
pub(super) fn once_gone<T>(mut act: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..REMAKES {
        match act() {
            Err(error) if may_be_going(&error) => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            done => return done,
        }
    }
    act()
}

/// Makes `path`, for its owner only, unless a directory is there, which may be gone again by the time this returns.
pub(super) fn make_dir(path: &Path) -> io::Result<()> {
    once_gone(|| try_make_dir(path))
}

fn try_make_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            match fs::symlink_metadata(path) {
                Ok(there) if !there.is_dir() => Err(error),
                _ => Ok(()),
            }
        }
        made => made,
    }
}

/// Closes to other users what an earlier version left open to them, where it is this user's.
pub(super) fn make_private(path: &Path) {
    #[cfg(unix)]
    if let Ok(metadata) = fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & !0o077));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub(super) fn remove_dir_if_present(path: &Path) -> io::Result<()> {
    match once_gone(|| fs::remove_dir_all(path)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// By name, from a directory that another set may remove meanwhile.
pub(super) fn remove_named(dir: &Path, ours: impl Fn(&str) -> bool) -> io::Result<()> {
    let names = names_if_present(|| Ok(fs::read_dir(dir)?.map(|entry| Ok(entry?.file_name()))))?;
    for name in names {
        if name.to_str().is_some_and(&ours) {
            remove_if_present(&dir.join(name))?;
        }
    }
    Ok(())
}

// Only an empty directory is removed, so one that goes while it is read holds nothing to remove.
pub(super) fn names_if_present<I>(
    mut list: impl FnMut() -> io::Result<I>,
) -> io::Result<Vec<OsString>>
where
    I: Iterator<Item = io::Result<OsString>>,
{
    match once_gone(|| list()?.collect()) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        listed => listed,
    }
}

// Finder leaves a file in each folder it shows. Anything of another set's keeps the directory.
pub(super) fn remove_unused_dir(path: &Path) {
    let _ = fs::remove_file(path.join(".DS_Store"));
    let _ = fs::remove_dir(path);
}

#[cfg(unix)]
pub(super) fn write_all_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, offset)
}

#[cfg(windows)]
pub(super) fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let written = file.seek_write(bytes, offset)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
        offset += written as u64;
    }
    Ok(())
}

// Fills `buffer` from `offset`, with zeros past the end of the file.
pub(super) fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(
            file,
            &mut buffer[filled..],
            offset + filled as u64,
        );
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(
            file,
            &mut buffer[filled..],
            offset + filled as u64,
        );
        match read {
            Ok(0) => {
                buffer[filled..].fill(0);
                return Ok(());
            }
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
