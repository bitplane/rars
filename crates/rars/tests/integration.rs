//! Every integration test that can share a process, in one binary, so the
//! library is linked once rather than once per file.

// Tests still use the deprecated per-family parsers.
#![allow(deprecated)]

#[path = "support/data.rs"]
mod data;
#[cfg(feature = "write")]
#[path = "support/family_writers.rs"]
mod family_writers;
#[path = "support/fixtures.rs"]
mod fixtures;
#[cfg(feature = "write")]
#[path = "support/golden.rs"]
mod golden;
#[path = "support/reading.rs"]
mod reading;
#[cfg(feature = "write")]
#[path = "support/rewriting.rs"]
mod rewriting;
#[path = "support/scratch.rs"]
mod scratch;
#[path = "support/sinks.rs"]
mod sinks;
#[cfg(feature = "write")]
#[path = "support/sources.rs"]
mod sources;
#[cfg(feature = "write")]
#[path = "support/unrar.rs"]
mod unrar;
#[path = "support/vint.rs"]
mod vint;
#[path = "support/volume_size.rs"]
mod volume_size;

mod archive_extract;
mod archive_info;
mod archive_rewrite;
mod archive_sets;
mod builder_directories;
mod builder_file_comments;
mod builder_identity;
mod builder_metadata;
mod builder_output;
mod builder_symlinks;
mod builder_timestamps;
mod comment_options;
mod crypto_api;
mod extract_settled;
mod extract_to_dir;
mod extract_with_volumes;
mod extraction_control;
mod extraction_flush;
mod extraction_links;
mod legacy_builder_path_streaming;
mod legacy_builder_sources;
mod legacy_codec_adapters;
mod legacy_compressed_volumes;
mod legacy_end_block;
mod legacy_large_members;
mod legacy_large_volumes;
mod legacy_name_encoding;
mod legacy_name_fields;
mod legacy_recovery_record;
mod legacy_streaming_volumes;
mod legacy_volume_set_members;
mod legacy_writer_cancellation;
mod legacy_writer_errors;
mod member_reader;
mod member_selection;
mod partial_volume_sets;
mod ppmd_regressions;
mod producer_marker;
mod producer_marker_legacy;
mod producer_marker_old;
mod rar13_builder_path;
mod rar13_fixtures;
mod rar15_40_fixtures;
mod rar29_cmt_comments;
mod rar50_checksum_choice;
mod rar50_encrypted_volumes;
mod rar50_fixtures;
mod rar50_golden;
mod rar50_header_flags;
mod rar50_large_member_filters;
mod rar50_ledger_auto_threads;
mod rar50_memory_ceiling;
mod rar50_recovery_read_back;
mod rar50_seekable_stored;
mod rar50_shared_block_windows;
mod rar50_short_matches;
mod rar50_solid_filters;
mod rar50_split_limits;
mod rar50_write_order;
mod rarvm_regressions;
mod read_progress;
mod reader_32bit_lengths;
mod reader_cancellation;
mod reader_decode_workers;
mod reader_dictionary_limit;
mod reader_failure_output;
mod reader_failure_paths;
mod reader_header_limits;
mod reader_legacy_leniency;
mod reader_output_limit;
mod reader_salvage_mode;
mod reader_scratch;
mod reader_signatures;
mod reader_source;
mod reader_stored_lengths;
mod reader_verification;
mod reader_workspace;
mod refused_volumes;
mod repair;
mod repair_cancellation;
mod repair_streaming;
mod rewrite_bytes;
mod rewrite_header_encrypted_quick_open;
mod rewrite_rar7_sources;
mod rewrite_settings;
mod rewrite_staging;
mod salvage;
mod shrinking_source;
mod solid_first_member;
mod source_consistency;
mod split_continuation_names;
mod stdin_volume_sets;
mod truncated_volumes;
mod unsafe_code_policy;
mod volume_member_access;
mod volume_names;
mod volume_size_ceiling;
mod walk_volumes;
mod write_progress;
mod writer_aggregate_limit;
mod writer_memory_limit;
mod writer_memory_spools;
mod writer_stored_residency;
mod zero_tails;

// With `autotests = false`, cargo builds a test file only if something names
// it, so one added without a `mod` line here would silently never run.
#[test]
fn every_test_file_is_built() {
    let manifest = include_str!("../Cargo.toml");
    let this = include_str!("integration.rs");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut unbuilt = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        if stem != "integration"
            && !this.contains(&format!("\nmod {stem};"))
            && !manifest.contains(&format!("path = \"tests/{stem}.rs\""))
        {
            unbuilt.push(stem);
        }
    }
    assert!(
        unbuilt.is_empty(),
        "add these to tests/integration.rs as modules, or as [[test]] targets in Cargo.toml: {unbuilt:?}"
    );
}

// A name that no longer matches is silent: a renamed slow test goes back into
// every pull request, and a removed one stays on the list.
#[test]
fn every_test_kept_out_of_pull_requests_exists() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The published crate carries this test but not the workspace around it.
    let Ok(config) = std::fs::read_to_string(repo.join(".config/nextest.toml")) else {
        return;
    };
    let mut listed = 0;
    let mut missing = Vec::new();
    for entry in config.split("(binary_id(").skip(1) {
        let (binary, rest) = entry.split_once(") & test(=").expect("one test per entry");
        let test = rest.split_once(')').expect("a closed test name").0;
        listed += 1;
        let mut path: Vec<_> = test.split("::").collect();
        let name = path.pop().unwrap();
        let (package, target) = binary.split_once("::").unwrap_or((binary, ""));
        let package = repo.join("crates").join(package);
        // A library module's file can be named by a `#[path]`, so any will do.
        let source = match target {
            "" => package.join("src"),
            "integration" => package.join(format!("tests/{}.rs", path.join("/"))),
            _ => package.join(format!("tests/{target}.rs")),
        };
        if !defines_test(&source, name) {
            missing.push(format!("{binary} {test}"));
        }
    }
    assert!(listed > 0, "found no tests in .config/nextest.toml");
    assert!(
        missing.is_empty(),
        "remove or rename these in .config/nextest.toml: {missing:#?}"
    );
}

#[test]
fn every_test_the_writer_limits_name_exists() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The published crate carries this test but not the workspace around it.
    let Ok(doc) = std::fs::read_to_string(repo.join("docs/writer-limits.md")) else {
        return;
    };
    // Every other name in backticks has a character a function's can't have,
    // or no underscore.
    let mut names: Vec<_> = doc
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|name| name.contains('_'))
        .filter(|name| name.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .collect();
    names.sort_unstable();
    names.dedup();
    assert!(!names.is_empty(), "found no tests in docs/writer-limits.md");
    names.retain(|name| !defines_test(&repo.join("crates"), name));
    assert!(
        names.is_empty(),
        "docs/writer-limits.md names tests that don't exist: {names:#?}"
    );
}

/// Whether the source file at `path`, or one below it, has a function `name`.
fn defines_test(path: &std::path::Path, name: &str) -> bool {
    if path.is_dir() {
        return std::fs::read_dir(path)
            .unwrap()
            .any(|entry| defines_test(&entry.unwrap().path(), name));
    }
    path.extension().is_some_and(|ext| ext == "rs")
        && std::fs::read_to_string(path).is_ok_and(|source| source.contains(&format!("fn {name}(")))
}
