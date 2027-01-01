use crate::cli::RepairArgs;
use crate::password::{classify_rars_error, with_password_prompt};
use crate::progress::CliProgress;
use crate::stdout::say;
use crate::volumes::{refuse_existing, refuse_existing_set};
use crate::{interrupt, resolve_password_args, CliError, CliResult};
use rars::{Error, VolumeRepair, VolumeRepairState};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn cmd_repair(args: RepairArgs, progress: CliProgress) -> CliResult<()> {
    let mut password = resolve_password_args(&args.password)?;
    let paths = args.paths;
    if paths.len() > 2 {
        if password.is_some() {
            return Err("REV repair does not use archive passwords".into());
        }
        progress.spinner("Repairing volumes");
        cmd_repair_volumes(&paths, args.overwrite, &progress)?;
        progress.finish("Repair complete");
        return Ok(());
    }
    if !args.overwrite {
        refuse_existing(&paths[1])?;
    }
    let report = with_password_prompt(&mut password, |password| {
        progress.spinner("Repairing archive");
        let _held = interrupt::hold();
        let mut options = rars::ReadOptions::new().cancellation(interrupt::token());
        if let Some(password) = password {
            options = options.password(password);
        }
        rars::repair_to_path_with_options(&paths[0], &paths[1], options)
            .inspect_err(|_| progress.clear())
    })?
    .map_err(|error| repair_error(&paths[0], error))?;
    progress.finish("Repair complete");
    print_repair_report(&paths[1], report);
    Ok(())
}

fn repair_error(path: &Path, error: Error) -> CliError {
    let path = path.display();
    classify_rars_error(error, |error| {
        match error.root_cause() {
        Error::UnsupportedSignature => format!("failed to identify archive '{path}': {error}"),
        Error::RepairFallbackFailed { parse, repair } => format!(
            "failed to parse archive '{path}': {parse}; raw inline recovery repair also failed: {repair}"
        ),
        _ => format!("failed to repair archive '{path}': {error}"),
    }
    })
}

fn print_repair_report(path: &Path, report: rars::RecoveryRepairReport) {
    let path = path.display();
    let mut actions = Vec::new();
    if report.data_repaired {
        actions.push("repaired protected data");
    }
    if report.recovery_record_rebuilt {
        actions.push("rebuilt recovery record");
    }
    if report.end_record_rebuilt {
        actions.push("rebuilt archive end");
    }
    if actions.is_empty() {
        say!("no repair needed; wrote {path}");
    } else {
        say!("{}; wrote {path}", actions.join(", "));
    }
}

fn cmd_repair_volumes(paths: &[PathBuf], overwrite: bool, progress: &CliProgress) -> CliResult<()> {
    // Invariant: cmd_repair dispatches here only after checking at least two paths.
    let (out_dir, input_paths) = paths.split_last().expect("outdir");
    fs::create_dir_all(out_dir)?;
    let mut repair = VolumeRepair::new();
    for path in input_paths {
        repair.add(Some(path), fs::read(path)?).map_err(|error| {
            CliError::general(format!(
                "failed to use REV volume '{}': {error}",
                path.display()
            ))
        })?;
    }
    if !repair.damaged_recovery().is_empty() {
        progress.clear();
        for (index, error) in repair.damaged_recovery() {
            eprintln!(
                "warning: left out damaged REV volume '{}': {error}",
                input_paths[*index].display()
            );
        }
        progress.spinner("Repairing volumes");
    }

    let failed =
        |error: Error| CliError::general(format!("failed to repair RAR volume set: {error}"));
    let total = repair.volume_count().map_err(failed)?;
    let output = |index| -> rars::Result<PathBuf> { Ok(out_dir.join(repair.volume_name(index)?)) };
    let leftovers = check_repaired_names(output, total, input_paths, overwrite)?;
    repair
        .repair_to(|volume| {
            progress.clear();
            let path = output(volume.index)?;
            let _held = interrupt::hold();
            rars::publish::write_file(&path, volume.data)?;
            let path = path.display();
            match volume.state {
                VolumeRepairState::Rebuilt => say!("repaired {path}"),
                VolumeRepairState::Unchecked => {
                    say!("copied {path} unchecked: nothing in the set can verify it")
                }
                _ => say!("copied {path}"),
            }
            Ok(())
        })
        .map_err(failed)?;
    remove_leftovers(&leftovers)
}

/// Checks the names a repair of `total` volumes writes, before it writes any.
/// Returns the volumes to remove once they are written: those an older, longer
/// set would leave past them, and the `given` ones they replace under another
/// case of their names.
fn check_repaired_names(
    name: impl Fn(usize) -> rars::Result<PathBuf>,
    total: usize,
    given: &[PathBuf],
    overwrite: bool,
) -> CliResult<Vec<PathBuf>> {
    if overwrite {
        return Ok(rars::old_volumes::repair_leftovers(
            |index| name(index).ok(),
            total,
            given.iter().map(PathBuf::as_path),
        )?);
    }
    (0..total).try_for_each(|index| refuse_existing(&name(index)?))?;
    refuse_existing_set(&name(0)?)?;
    Ok(Vec::new())
}

fn remove_leftovers(leftovers: &[PathBuf]) -> CliResult<()> {
    for path in leftovers {
        fs::remove_file(path).map_err(|error| {
            format!(
                "failed to remove '{}', left from the set replaced: {error}",
                path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd_repair(args: RepairArgs) -> CliResult<()> {
        super::cmd_repair(args, CliProgress::new(crate::cli::ProgressMode::Never))
    }

    const RAR50_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

    fn fixture(family: &str, name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../rars/tests/fixtures")
            .join(family)
            .join(name)
    }

    fn args(paths: Vec<PathBuf>, overwrite: bool) -> RepairArgs {
        RepairArgs {
            password: crate::cli::PasswordArgs {
                password: None,
                password_file: None,
            },
            overwrite,
            paths,
        }
    }

    fn repair_set(paths: Vec<PathBuf>) -> CliResult<()> {
        cmd_repair(args(paths, false))
    }

    #[test]
    fn a_volume_repair_replaces_a_set_only_when_asked_and_leaves_none_of_its_volumes() {
        for (family, inputs, outputs, longer) in [
            (
                "rar50",
                [1, 3, 4, 5]
                    .map(|index| format!("multivol_rev.part{index}.rar"))
                    .to_vec(),
                5,
                "multivol_rev.part1.rev",
            ),
            (
                "rar15_40",
                [1, 3, 4]
                    .map(|index| format!("rar300/rev_oldstyle.part{index}.rar"))
                    .to_vec(),
                4,
                "rar300/rev_oldstyle.part4_2_1.rev",
            ),
        ] {
            let root = crate::scratch::case("repair-overwrites-a-set");
            let out = root.join("out");
            fs::create_dir(&out).unwrap();
            let mut paths: Vec<_> = inputs.iter().map(|name| fixture(family, name)).collect();
            paths.push(fixture(family, longer));
            paths.push(out.clone());
            let base = if family == "rar50" {
                "multivol_rev"
            } else {
                "rev_oldstyle"
            };
            let part = |index: usize| out.join(format!("{base}.part{index}.rar"));

            // Past the volumes the repair writes, but read as part of them.
            let stray = part(outputs + 1);
            fs::write(&stray, b"not a volume").unwrap();
            for overwrite in [false, true] {
                let error = cmd_repair(args(paths.clone(), overwrite)).unwrap_err();
                assert!(error.to_string().contains(&stray.display().to_string()));
                assert_eq!(fs::read(&stray).unwrap(), b"not a volume");
                assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
            }
            fs::remove_file(&stray).unwrap();

            cmd_repair(args(paths.clone(), false)).unwrap();
            fs::write(part(2), b"existing").unwrap();
            let error = cmd_repair(args(paths.clone(), false)).unwrap_err();
            assert!(error.to_string().contains("--overwrite"), "{error}");
            assert_eq!(fs::read(part(2)).unwrap(), b"existing");
            cmd_repair(args(paths, true)).unwrap();
            assert_ne!(fs::read(part(2)).unwrap(), b"existing");
            assert_eq!(fs::read_dir(&out).unwrap().count(), outputs);
        }
    }

    /// Copies the fixture volumes `parts` of a set to `root` as `names`, and
    /// returns the paths a repair of the set in `root` itself is given.
    fn copy_set(
        root: &Path,
        family: &str,
        base: &str,
        rev: (&str, &str),
        names: &[(usize, &str)],
    ) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for (from, to) in names
            .iter()
            .map(|(part, name)| (format!("{base}.part{part}.rar"), *name))
            .chain([(rev.0.to_owned(), rev.1)])
        {
            paths.push(root.join(to));
            fs::copy(fixture(family, &from), root.join(to)).unwrap();
        }
        paths.push(root.to_path_buf());
        paths
    }

    #[test]
    fn a_set_in_any_case_is_repaired_in_place_under_one_set_of_names() {
        let new = (
            "rar50",
            "multivol_rev",
            ("multivol_rev.part1.rev", "SET.PART1.REV"),
        );
        let old = (
            "rar15_40",
            "rar300/rev_oldstyle",
            ("rar300/rev_oldstyle.part4_2_1.rev", "SET_4_2_1.REV"),
        );
        type Named<'a> = &'a [(usize, &'a str)];
        let cases: [(_, Named, &[&str]); 4] = [
            (
                new,
                &[
                    (1, "SET.PART1.RAR"),
                    (3, "SET.PART3.RAR"),
                    (4, "SET.PART4.RAR"),
                    (5, "SET.PART5.RAR"),
                ],
                &[
                    "SET.PART1.RAR",
                    "SET.PART2.RAR",
                    "SET.PART3.RAR",
                    "SET.PART4.RAR",
                    "SET.PART5.RAR",
                ],
            ),
            (
                new,
                &[
                    (1, "SET.part1.rar"),
                    (3, "SET.PART3.RAR"),
                    (4, "SET.part4.RAR"),
                    (5, "SET.part5.rar"),
                ],
                &[
                    "SET.part1.rar",
                    "SET.part2.rar",
                    "SET.part3.rar",
                    "SET.part4.rar",
                    "SET.part5.rar",
                ],
            ),
            (
                old,
                &[(1, "SET.RAR"), (3, "SET.R01"), (4, "SET.R02")],
                &["SET.RAR", "SET.R00", "SET.R01", "SET.R02"],
            ),
            (
                old,
                &[(1, "SET.rar"), (3, "SET.R01"), (4, "SET.r02")],
                &["SET.rar", "SET.r00", "SET.r01", "SET.r02"],
            ),
        ];
        for ((family, base, rev), given, expected) in cases {
            let root = crate::scratch::case("repair-any-case");
            let paths = copy_set(&root, family, base, rev, given);
            cmd_repair(args(paths, true)).unwrap();
            let mut left: Vec<_> = fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            left.sort_by_key(|name| name.to_ascii_lowercase());
            let mut names: Vec<_> = expected.iter().copied().chain([rev.1]).collect();
            names.sort_by_key(|name| name.to_ascii_lowercase());
            if fs::metadata(root.join(rev.1.to_ascii_lowercase())).is_ok() {
                // The file system ignores case, and may keep the old one.
                left.iter_mut().for_each(|name| name.make_ascii_lowercase());
                let names: Vec<_> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
                assert_eq!(left, names);
            } else {
                assert_eq!(left, names);
            }
            for (index, name) in expected.iter().enumerate() {
                let original = fixture(family, &format!("{base}.part{}.rar", index + 1));
                assert!(
                    fs::read(root.join(name)).unwrap() == fs::read(original).unwrap(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_volume_in_another_case_that_was_not_given_is_refused() {
        let root = crate::scratch::case("repair-other-case-stranger");
        let given = [
            (1, "set.part1.rar"),
            (3, "set.part3.rar"),
            (4, "set.part4.rar"),
            (5, "set.part5.rar"),
        ];
        let rev = ("multivol_rev.part1.rev", "set.part1.rev");
        let paths = copy_set(&root, "rar50", "multivol_rev", rev, &given);
        if fs::metadata(root.join("SET.PART1.REV")).is_ok() {
            // The file system ignores case, so there is only one file to replace.
            return;
        }
        let stranger = root.join("set.PART2.RAR");
        fs::write(&stranger, b"precious").unwrap();
        let error = cmd_repair(args(paths, true)).unwrap_err().to_string();
        assert!(error.contains(&stranger.display().to_string()), "{error}");
        assert_eq!(fs::read(&stranger).unwrap(), b"precious");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 6);
    }

    #[test]
    fn legacy_repair_recovers_missing_first_part_without_name_collisions() {
        let root = crate::scratch::case("repair-missing-first-old-name");
        let mut paths = Vec::new();
        for index in 1..4 {
            let path = root.join(format!("set.r{:02}", index - 1));
            fs::copy(
                fixture(
                    "rar15_40",
                    &format!("rar300/rev_oldstyle.part{}.rar", index + 1),
                ),
                &path,
            )
            .unwrap();
            paths.push(path);
        }
        let rev = root.join("set_4_2_1.rev");
        fs::copy(
            fixture("rar15_40", "rar300/rev_oldstyle.part4_2_1.rev"),
            &rev,
        )
        .unwrap();
        paths.push(rev);
        let output = root.join("out");
        paths.push(output.clone());
        repair_set(paths).unwrap();
        for index in 0..4 {
            let name = if index == 0 {
                "set.rar".to_owned()
            } else {
                format!("set.r{:02}", index - 1)
            };
            assert_eq!(
                fs::read(output.join(name)).unwrap(),
                fs::read(fixture(
                    "rar15_40",
                    &format!("rar300/rev_oldstyle.part{}.rar", index + 1)
                ))
                .unwrap()
            );
        }
        assert_eq!(fs::read_dir(output).unwrap().count(), 4);
    }

    #[test]
    fn rev3_rejects_missing_malformed_and_conflicting_recovery_inputs() {
        let root = crate::scratch::case("repair-rev3-refusals");
        for (names, expected) in [
            (["set.rar", "set.r00"], "requires at least one .rev"),
            (
                ["set.rar", "bad.rev"],
                "damaged recovery volumes left out: '",
            ),
            (
                ["set_3_2_1.rev", "set_3_3_2.rev"],
                "metadata differs across files",
            ),
            (
                ["set_3_2_1.rev", "set_4_2_2.rev"],
                "metadata differs across files",
            ),
            (
                ["set.rar", "set_3_2_1.rev"],
                "failed to repair RAR volume set",
            ),
            (
                ["unknown.bin", "set_3_2_1.rev"],
                "failed to repair RAR volume set",
            ),
        ] {
            let mut paths = Vec::new();
            for name in names {
                let path = root.join(name);
                fs::write(&path, []).unwrap();
                paths.push(path);
            }
            let output = root.join("out");
            paths.push(output.clone());
            assert!(repair_set(paths)
                .unwrap_err()
                .to_string()
                .contains(expected));
            assert_eq!(fs::read_dir(output).unwrap().count(), 0);
        }
    }

    #[test]
    fn rev5_identifies_renamed_parts_by_crc_and_rejects_bad_recovery() {
        let root = crate::scratch::case("repair-rev5-identification");
        let mut paths = Vec::new();
        for index in [1, 3, 4, 5] {
            let path = root.join(format!("unknown-{index}.bin"));
            fs::copy(
                fixture("rar50", &format!("multivol_rev.part{index}.rar")),
                &path,
            )
            .unwrap();
            paths.push(path);
        }
        let unknown = root.join("not-a-volume.bin");
        fs::write(
            &unknown,
            vec![0; fs::metadata(&paths[0]).unwrap().len() as usize],
        )
        .unwrap();
        paths.push(unknown);
        let recovery = root.join("set.rev");
        fs::copy(fixture("rar50", "multivol_rev.part1.rev"), &recovery).unwrap();
        paths.push(recovery.clone());
        let output = root.join("out");
        paths.push(output.clone());
        repair_set(paths.clone()).unwrap();
        for index in 1..=5 {
            assert_eq!(
                fs::read(output.join(format!("repaired.part{index}.rar"))).unwrap(),
                fs::read(fixture("rar50", &format!("multivol_rev.part{index}.rar"))).unwrap()
            );
        }
        let bad = root.join("bad.rev");
        let mut bytes = fs::read(&recovery).unwrap();
        *bytes.last_mut().unwrap() ^= 0xff;
        fs::write(&bad, bytes).unwrap();
        paths.insert(paths.len() - 1, bad.clone());
        // Left out, it is only missed with another volume gone.
        cmd_repair(args(paths.clone(), true)).unwrap();
        paths.remove(0);
        let error = cmd_repair(args(paths, true)).unwrap_err().to_string();
        assert!(error.contains(&bad.display().to_string()), "{error}");
    }

    #[test]
    fn repair_refuses_volume_passwords_and_missing_paths() {
        let root = crate::scratch::case("repair-input-refusals");
        let paths = vec![
            root.join("missing.rev"),
            root.join("missing.rar"),
            root.join("out"),
        ];
        let error = cmd_repair(RepairArgs {
            password: crate::cli::PasswordArgs {
                password: Some("secret".into()),
                password_file: None,
            },
            overwrite: false,
            paths: paths.clone(),
        })
        .unwrap_err();
        assert!(error.to_string().contains("does not use archive passwords"));
        assert!(repair_set(paths).is_err());
        for data in [b"".as_slice(), b"Rar!", RAR50_SIGNATURE, b"not rar"] {
            let input = root.join("input");
            fs::write(&input, data).unwrap();
            let output = root.join("existing");
            fs::write(&output, b"keep").unwrap();
            let error = repair(&input, &output).unwrap_err().to_string();
            assert_eq!(
                error.contains("raw inline recovery repair also failed"),
                data == RAR50_SIGNATURE
            );
            assert_eq!(fs::read(&output).unwrap(), b"keep");
        }
    }

    #[test]
    fn raw_inline_repair_restores_headers_and_preserves_clean_output() {
        let root = crate::scratch::case("repair-raw-headers");
        for encrypted in [false, true] {
            let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50)
                .store(true)
                .recovery_percent(Some(20))
                .password(encrypted.then(|| b"secret".to_vec()));
            builder
                .add_bytes(b"file".to_vec(), vec![b'p'; 4096], None, None)
                .unwrap();
            let original = builder.to_bytes().unwrap();
            let raw = rars::rar50::Archive::parse_with_options(
                &original,
                rars::ArchiveReadOptions::with_optional_password(
                    encrypted.then_some(b"secret".as_slice()),
                ),
            )
            .unwrap();
            let mut damaged = original.clone();
            damaged[raw.files().next().unwrap().block.offset] ^= 0xff;
            assert!(rars::rar50::Archive::parse_with_options(
                &damaged,
                rars::ArchiveReadOptions::default()
            )
            .is_err());
            let input = root.join("input.rar");
            let output = root.join("output.rar");
            fs::write(&input, &damaged).unwrap();
            fs::write(&output, b"previous output").unwrap();
            cmd_repair(RepairArgs {
                password: crate::cli::PasswordArgs {
                    password: encrypted.then(|| "secret".into()),
                    password_file: None,
                },
                overwrite: true,
                paths: vec![input.clone(), output.clone()],
            })
            .unwrap();
            assert_eq!(fs::read(&output).unwrap(), original);
            assert_eq!(fs::read(&input).unwrap(), damaged);
            // A clean input is still copied, with no repair action reported.
            cmd_repair(RepairArgs {
                password: crate::cli::PasswordArgs {
                    password: encrypted.then(|| "secret".into()),
                    password_file: None,
                },
                overwrite: true,
                paths: vec![output, input.clone()],
            })
            .unwrap();
            assert_eq!(fs::read(input).unwrap(), original);
        }
    }

    #[test]
    fn repair_propagates_input_and_output_filesystem_errors() {
        let root = crate::scratch::case("repair-filesystem-errors");
        let input = root.join("input.rar");
        let output = root.join("output.rar");
        fs::write(&input, b"invalid archive").unwrap();
        fs::write(&output, b"keep").unwrap();
        assert!(cmd_repair(RepairArgs {
            password: crate::cli::PasswordArgs {
                password: None,
                password_file: Some(root.join("missing-password")),
            },
            overwrite: true,
            paths: vec![input.clone(), output.clone()],
        })
        .is_err());
        assert!(repair(&root.join("missing-input"), &output).is_err());
        #[cfg(unix)]
        assert!(repair(&root, &output).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"keep");

        for (family, rev, data) in [
            ("rar50", "multivol_rev.part1.rev", "multivol_rev.part1.rar"),
            (
                "rar15_40",
                "rar300/rev_oldstyle.part4_2_1.rev",
                "rar300/rev_oldstyle.part1.rar",
            ),
        ] {
            let paths = vec![fixture(family, rev), fixture(family, data), output.clone()];
            assert!(repair_set(paths).is_err());
            assert_eq!(fs::read(&output).unwrap(), b"keep");
            // Dispatch can find a valid REV before encountering a missing data input.
            let out_dir = root.join(family);
            assert!(repair_set(vec![
                fixture(family, rev),
                root.join("missing-data"),
                out_dir.clone()
            ])
            .is_err());
            assert_eq!(fs::read_dir(out_dir).unwrap().count(), 0);
        }
    }

    #[test]
    fn raw_repair_publication_failure_keeps_input_and_destination() {
        let root = crate::scratch::case("repair-raw-publication-error");
        let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50)
            .store(true)
            .recovery_percent(Some(20));
        builder
            .add_bytes(b"file".to_vec(), vec![b'p'; 4096], None, None)
            .unwrap();
        let mut damaged = builder.to_bytes().unwrap();
        let offset =
            rars::rar50::Archive::parse_with_options(&damaged, rars::ArchiveReadOptions::default())
                .unwrap()
                .files()
                .next()
                .unwrap()
                .block
                .offset;
        damaged[offset] ^= 0xff;
        let input = root.join("input.rar");
        fs::write(&input, &damaged).unwrap();
        let output = root.join("destination");
        fs::create_dir(&output).unwrap();
        fs::write(output.join("keep"), b"keep").unwrap();
        assert!(repair(&input, &output).is_err());
        assert_eq!(fs::read(&input).unwrap(), damaged);
        assert_eq!(fs::read(output.join("keep")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn volume_publication_failure_preserves_destinations() {
        let root = crate::scratch::case("repair-volume-publication-failure");
        for (family, names, first_output) in [
            (
                "rar50",
                vec![
                    "multivol_rev.part1.rar",
                    "multivol_rev.part3.rar",
                    "multivol_rev.part4.rar",
                    "multivol_rev.part5.rar",
                    "multivol_rev.part1.rev",
                ],
                "multivol_rev.part1.rar",
            ),
            (
                "rar15_40",
                vec![
                    "rar300/rev_oldstyle.part1.rar",
                    "rar300/rev_oldstyle.part3.rar",
                    "rar300/rev_oldstyle.part4.rar",
                    "rar300/rev_oldstyle.part4_2_1.rev",
                ],
                "rev_oldstyle.part1.rar",
            ),
        ] {
            let out = root.join(family);
            fs::create_dir(&out).unwrap();
            let blocked = out.join(first_output);
            fs::create_dir(&blocked).unwrap();
            fs::write(blocked.join("keep"), b"keep").unwrap();
            let mut paths: Vec<_> = names.iter().map(|name| fixture(family, name)).collect();
            paths.push(out.clone());
            let error = cmd_repair(args(paths, true)).unwrap_err().to_string();
            assert!(error.contains("failed to repair RAR"));
            assert_eq!(fs::read(blocked.join("keep")).unwrap(), b"keep");
            assert_eq!(fs::read_dir(out).unwrap().count(), 1);
        }
        let bad = root.join("no-inputs.rev");
        fs::copy(fixture("rar50", "multivol_rev.part1.rev"), &bad).unwrap();
        let unknown = root.join("unknown.bin");
        fs::write(&unknown, b"unknown").unwrap();
        assert!(repair_set(vec![bad, unknown, root.join("insufficient")])
            .unwrap_err()
            .to_string()
            .contains("failed to repair RAR volume set"));
    }

    fn repair(input: &Path, output: &Path) -> CliResult<()> {
        cmd_repair(args(vec![input.to_path_buf(), output.to_path_buf()], true))
    }

    fn destinations(root: &Path, input: &Path) -> Vec<PathBuf> {
        let output = root.join("existing.rar");
        fs::write(&output, b"existing destination").unwrap();
        let paths = vec![output, input.to_path_buf()];
        #[cfg(unix)]
        let paths = {
            let mut paths = paths;
            let hard = root.join("hard.rar");
            fs::hard_link(input, &hard).unwrap();
            let symbolic = root.join("symbolic.rar");
            std::os::unix::fs::symlink(input, &symbolic).unwrap();
            paths.extend([hard, symbolic]);
            paths
        };
        paths
    }

    #[test]
    fn repair_failure_preserves_existing_files() {
        let root = crate::scratch::case("repair-preserves-failure");
        let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
            .unwrap();
        let original = builder.to_bytes().unwrap();
        let input = root.join("input.rar");
        fs::write(&input, &original).unwrap();
        for output in destinations(&root, &input) {
            let previous = fs::read(&output).unwrap();
            let error = repair(&input, &output).unwrap_err();
            assert!(error.to_string().contains("failed to repair archive"));
            assert_eq!(fs::read(&output).unwrap(), previous);
            assert_eq!(fs::read(&input).unwrap(), original);
        }
        assert!(fs::read_dir(&*root).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".rars-writing-")));
    }

    #[test]
    fn repair_success_replaces_destination_without_truncating_aliases() {
        let root = crate::scratch::case("repair-safe-aliases");
        let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50)
            .store(true)
            .recovery_percent(Some(20));
        builder
            .add_bytes(b"file".to_vec(), vec![b'p'; 4096], None, None)
            .unwrap();
        let original = builder.to_bytes().unwrap();
        let archive = rars::ArchiveReader::read_owned(original.clone()).unwrap();
        let range = archive
            .as_rar50()
            .unwrap()
            .files()
            .next()
            .unwrap()
            .block
            .data_range
            .clone();
        let mut damaged = original.clone();
        damaged[range.start + 16..range.start + 32].fill(0xa5);
        let input = root.join("input.rar");
        fs::write(&input, &damaged).unwrap();
        let paths = destinations(&root, &input);
        for output in paths
            .iter()
            .filter(|path| **path != input)
            .chain(std::iter::once(&input))
        {
            let before = fs::read(output).unwrap();
            let error = repair_set(vec![input.clone(), output.clone()]).unwrap_err();
            assert!(error.to_string().contains("--overwrite"), "{error}");
            assert_eq!(fs::read(output).unwrap(), before);
            repair(&input, output).unwrap();
            assert_eq!(fs::read(output).unwrap(), original);
            if output != &input {
                assert_eq!(fs::read(&input).unwrap(), damaged);
            }
            assert!(!fs::symlink_metadata(output)
                .unwrap()
                .file_type()
                .is_symlink());
        }
        assert!(fs::read_dir(&*root).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".rars-writing-")));
    }
}
