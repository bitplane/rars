use crate::CliResult;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Queues each input under the name it takes in the archive: its path as
/// given, relative to `base_dir` when there is one, or its file name when
/// absolute.
pub(crate) fn add_inputs(
    builder: &mut rars::Builder,
    paths: &[PathBuf],
    base_dir: Option<&Path>,
) -> CliResult<()> {
    if let Some(base) = base_dir {
        let meta = fs::metadata(base)
            .map_err(|err| format!("failed to stat base directory '{}': {err}", base.display()))?;
        if !meta.is_dir() {
            return Err(format!("base path '{}' is not a directory", base.display()).into());
        }
    }
    for path in paths {
        if base_dir.is_some() && path.is_absolute() {
            return Err(format!(
                "inputs must be relative when --base-dir is given: '{}'",
                path.display()
            )
            .into());
        }
        let archive_name = archive_path_bytes(&input_archive_base(path)?)?;
        let source = base_dir.map(|base| base.join(path));
        builder.add_path(source.as_deref().unwrap_or(path), &archive_name)?;
    }
    if builder.is_empty() {
        return Err("no input files or directories found".into());
    }
    reject_duplicate_input_names(builder.names())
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
        add_inputs(&mut builder, paths, base_dir)?;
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
