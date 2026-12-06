use crate::{CliError, CliResult};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Queues each input under the name it takes in the archive: its path as
/// given, relative to `base_dir` when there is one, or its file name when
/// absolute, under `prefix` when there is one. Members already queued are
/// left alone: a name only has to be unique among the inputs.
///
/// Relative inputs that come to one name are one file, so an input inside a
/// directory that is also an input is added once, as rar does: a file manager's
/// list names a directory and everything in it.
pub(crate) fn add_inputs(
    builder: &mut rars::Builder,
    paths: &[PathBuf],
    base_dir: Option<&Path>,
    prefix: Option<&Path>,
) -> CliResult<()> {
    let prefix = prefix.map(archive_prefix).transpose()?.flatten();
    let queued = builder.len();
    if let Some(base) = base_dir {
        let meta = fs::metadata(base)
            .map_err(|err| format!("failed to stat base directory '{}': {err}", base.display()))?;
        if !meta.is_dir() {
            return Err(format!("base path '{}' is not a directory", base.display()).into());
        }
    }
    let mut from_relative = HashSet::new();
    for path in paths {
        if base_dir.is_some() && path.is_absolute() {
            return Err(format!(
                "inputs must be relative when --base-dir is given: '{}'",
                path.display()
            )
            .into());
        }
        let mut name = input_archive_base(path)?;
        if let Some(prefix) = &prefix {
            name = prefix.join(name);
        }
        let archive_name = archive_path_bytes(&name)?;
        let relative = !path.is_absolute();
        if relative && from_relative.contains(&archive_name) {
            continue;
        }
        let source = base_dir.map(|base| base.join(path));
        let before = builder.len();
        builder.add_path(source.as_deref().unwrap_or(path), &archive_name)?;
        if relative {
            let added: Vec<(usize, Vec<u8>)> = builder
                .member_ids()
                .zip(builder.names())
                .skip(before)
                .map(|(id, name)| (id, name.to_vec()))
                .collect();
            for (id, name) in added {
                if !from_relative.insert(name) {
                    builder.remove_by_id(id)?;
                }
            }
        }
    }
    if builder.len() == queued {
        return Err("no input files or directories found".into());
    }
    reject_duplicate_input_names(builder.names().skip(queued))
}

/// The prefix as normal components, or `None` when it names no directory at all.
fn archive_prefix(prefix: &Path) -> CliResult<Option<PathBuf>> {
    let mut out = PathBuf::new();
    for component in prefix.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => {
                return Err(CliError::usage(format!(
                    "--archive-prefix must be a relative path inside the archive: '{}'",
                    prefix.display()
                )))
            }
        }
    }
    Ok((!out.as_os_str().is_empty()).then_some(out))
}

/// A member's name in the archive as given on the command line: its
/// components joined with `/`, with `.` components and trailing separators
/// dropped.
pub(crate) fn member_name(path: &Path) -> CliResult<Vec<u8>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(rars::filename::native_bytes(part)?),
            Component::CurDir => {}
            _ => {
                return Err(CliError::usage(format!(
                    "'{}' is not a path inside the archive",
                    path.display()
                )))
            }
        }
    }
    if parts.is_empty() {
        return Err(CliError::usage(format!(
            "'{}' names no member",
            path.display()
        )));
    }
    Ok(parts.join(&b'/'))
}

/// Reads a `--files-from` list: one input per line, from stdin for `-`.
pub(crate) fn read_files_from(path: &Path) -> CliResult<Vec<PathBuf>> {
    let bytes = if path == Path::new("-") {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes)
            .map_err(|err| format!("failed to read the input list from stdin: {err}"))?;
        bytes
    } else {
        fs::read(path)
            .map_err(|err| format!("failed to read input list '{}': {err}", path.display()))?
    };
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    bytes
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(list_path)
        .collect()
}

#[cfg(unix)]
fn list_path(line: &[u8]) -> CliResult<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(line)))
}

#[cfg(not(unix))]
fn list_path(line: &[u8]) -> CliResult<PathBuf> {
    std::str::from_utf8(line).map(PathBuf::from).map_err(|_| {
        format!(
            "input list line is not UTF-8: '{}'",
            String::from_utf8_lossy(line)
        )
        .into()
    })
}

fn input_archive_base(path: &Path) -> CliResult<PathBuf> {
    if path.is_absolute() {
        return path
            .file_name()
            .map(PathBuf::from)
            .ok_or_else(|| "input path has no file name".into());
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return Err(format!("unsafe input archive path: {}", path.display()).into()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("input path has no file name".into());
    }
    Ok(out)
}

// Called only with a nonempty name from input_archive_base, whose components are
// all normal; revalidating here is redundant.
fn archive_path_bytes(path: &Path) -> CliResult<Vec<u8>> {
    let parts = path
        .components()
        .map(|component| rars::filename::native_bytes(component.as_os_str()))
        .collect::<rars::Result<Vec<_>>>()?;
    Ok(parts.join(&b'/'))
}

fn reject_duplicate_input_names<'a>(entries: impl IntoIterator<Item = &'a [u8]>) -> CliResult<()> {
    let mut seen = HashSet::new();
    for entry in entries {
        if !seen.insert(entry.to_vec()) {
            return Err(format!(
                "multiple input entries map to archive name '{}'",
                String::from_utf8_lossy(entry)
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn added(paths: &[PathBuf], base_dir: Option<&Path>) -> CliResult<Vec<Vec<u8>>> {
        let mut builder =
            rars::Builder::new(rars::ArchiveVersion::Rar29).allow_duplicate_names(true);
        add_inputs(&mut builder, paths, base_dir, None)?;
        Ok(builder.names().map(<[u8]>::to_vec).collect())
    }

    #[test]
    fn inputs_must_be_relative_with_a_base() {
        let root = crate::scratch::case("input-absolute-with-base");
        let input = root.join("file");
        fs::write(&input, b"payload").unwrap();
        let error = added(&[input], Some(&root)).unwrap_err();
        assert!(error
            .to_string()
            .contains("inputs must be relative when --base-dir is given"));
    }

    #[test]
    fn inputs_are_named_relative_to_the_base() {
        let root = crate::scratch::case("input-relative-with-base");
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("dir/file"), b"payload").unwrap();
        let names = added(&[PathBuf::from("./dir/./file")], Some(&root)).unwrap();
        assert_eq!(names, [b"dir/file"]);
    }

    #[test]
    fn empty_unsafe_missing_and_duplicate_inputs_are_refused() {
        let root = crate::scratch::case("input-collection-errors");
        assert_eq!(
            added(&[], None).unwrap_err().to_string(),
            "no input files or directories found"
        );
        for path in ["", ".", "./"] {
            assert_eq!(
                added(&[PathBuf::from(path)], None).unwrap_err().to_string(),
                "input path has no file name"
            );
        }
        for path in ["../file", "dir/../file"] {
            assert!(added(&[PathBuf::from(path)], None)
                .unwrap_err()
                .to_string()
                .contains("unsafe input archive path"));
        }
        assert!(added(&[root.join("missing")], None)
            .unwrap_err()
            .to_string()
            .contains("'missing'"));
        for parent in ["one", "two"] {
            fs::create_dir(root.join(parent)).unwrap();
            fs::write(root.join(parent).join("same"), parent).unwrap();
        }
        let error = added(&[root.join("one/same"), root.join("two/same")], None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "multiple input entries map to archive name 'same'"
        );
    }

    #[test]
    fn a_list_skips_blank_lines_and_line_ending_and_bom_bytes() {
        let root = crate::scratch::case("input-files-from");
        let list = root.join("list");
        fs::write(&list, b"\xef\xbb\xbfone\r\n\n two \r\ndir/three").unwrap();
        assert_eq!(
            read_files_from(&list).unwrap(),
            [
                PathBuf::from("one"),
                PathBuf::from(" two "),
                PathBuf::from("dir/three")
            ]
        );
        assert!(read_files_from(&root.join("missing"))
            .unwrap_err()
            .to_string()
            .contains("failed to read input list"));
    }

    #[test]
    fn a_directory_and_what_is_in_it_are_added_once() {
        let root = crate::scratch::case("input-overlapping");
        fs::create_dir_all(root.join("dir/sub")).unwrap();
        fs::write(root.join("dir/sub/file"), b"payload").unwrap();
        fs::write(root.join("top"), b"payload").unwrap();
        let inputs = ["dir/sub/file", "dir", "dir/sub", "top", "./top"].map(PathBuf::from);
        let mut names = added(&inputs, Some(&root)).unwrap();
        names.sort();
        assert_eq!(names, [&b"dir"[..], b"dir/sub", b"dir/sub/file", b"top"]);
    }

    #[test]
    fn a_prefix_that_names_no_directory_adds_nothing() {
        for prefix in ["", ".", "./"] {
            assert_eq!(archive_prefix(Path::new(prefix)).unwrap(), None);
        }
        assert_eq!(
            archive_prefix(Path::new("./a/./b/")).unwrap(),
            Some(PathBuf::from("a/b"))
        );
        assert_eq!(
            archive_prefix(Path::new("a/../b")).unwrap_err().exit_code(),
            2
        );
    }

    #[test]
    fn validation_failure_names_what_was_wrong() {
        #[cfg(unix)]
        assert_eq!(
            input_archive_base(Path::new("/")).unwrap_err().to_string(),
            "input path has no file name"
        );
        for (path, name) in [
            ("./dir/./file", b"dir/file".as_slice()),
            ("name", b"name".as_slice()),
        ] {
            let base = input_archive_base(Path::new(path)).unwrap();
            assert_eq!(archive_path_bytes(&base).unwrap(), name);
        }
    }
}
