#![cfg(feature = "write")]

//! Byte-for-byte golden fixtures for structural RAR 5/7 writer output.
//!
//! These cover *stored* archives only. Their bytes exercise header layout,
//! locator records, quick-open, recovery records, comments, metadata and
//! volume splitting without involving the LZ encoder, so they must stay
//! identical across writer refactors. Compressed output is deliberately
//! excluded: block granularity is an implementation detail that the streaming
//! writer is expected to change, and it is covered by round-trip and external
//! `unrar` tests instead.
//!
//! Regenerate after an intentional format change with:
//! `RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration rar50_golden::`
//! Producer records include the library version, so a version bump also requires
//! regenerating these fixtures (including their recovery parity). The release
//! hook does this automatically for rars version bumps.

use rars::rar50::{ArchiveEntry, ArchiveMetadataEntry, Rar50Writer, WriterOptions};
use rars::{ArchiveVersion, EntrySource, Error, FeatureSet, WriterResources};
// Only the recovery digest uses sha2, which the encryption feature links.
#[cfg(all(feature = "recovery", feature = "encryption"))]
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden")
}

fn blessing() -> bool {
    std::env::var_os("RARS_BLESS_GOLDEN").is_some()
}

/// Deterministic, mildly compressible bytes so recovery parity has real work
/// to do while fixtures stay reviewable.
fn deterministic_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|index| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if index % 7 == 0 {
                b'A' + (index % 23) as u8
            } else {
                (state >> 24) as u8
            }
        })
        .collect()
}

fn entry(name: &[u8], data: &[u8]) -> ArchiveEntry {
    ArchiveEntry::new(
        name.to_vec(),
        EntrySource::from_bytes(std::sync::Arc::<[u8]>::from(data.to_vec())),
    )
    .with_mtime(Some(0x5000_0000))
    .with_attributes(0x20)
}

fn assert_golden(name: &str, produced: &[u8]) {
    let path = golden_dir().join(name);
    if blessing() {
        std::fs::create_dir_all(golden_dir()).expect("create golden fixture directory");
        std::fs::write(&path, produced).expect("write golden fixture");
        return;
    }

    let expected = std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "missing golden fixture {}: {error}\n\
             regenerate with RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration rar50_golden::",
            path.display()
        )
    });

    if expected == produced {
        return;
    }

    let first_difference = expected
        .iter()
        .zip(produced)
        .position(|(left, right)| left != right);
    panic!(
        "{} changed: golden is {} bytes, produced {} bytes, first difference at {:?}\n\
         if this change is intentional, regenerate with \
         RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration rar50_golden::",
        name,
        expected.len(),
        produced.len(),
        first_difference
    );
}

/// Large fixtures are pinned by digest rather than stored whole, so the repo
/// does not carry hundreds of kilobytes of binary per case.
#[cfg(all(feature = "recovery", feature = "encryption"))]
fn assert_golden_digest(name: &str, produced: &[u8]) {
    let hash = Sha256::digest(produced)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let digest = format!("{hash}  {} bytes\n", produced.len());
    let path = golden_dir().join(name);
    if blessing() {
        std::fs::create_dir_all(golden_dir()).expect("create golden fixture directory");
        std::fs::write(&path, digest).expect("write golden digest");
        return;
    }

    let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "missing golden digest {}: {error}\n\
             regenerate with RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration rar50_golden::",
            path.display()
        )
    });
    assert_eq!(
        expected, digest,
        "{name} digest changed; if intentional, regenerate with \
         RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration rar50_golden::"
    );
}

fn stored_options(target: ArchiveVersion) -> WriterOptions {
    WriterOptions::new(target, FeatureSet::store_only()).with_compression_level(0)
}

fn write_stored(entries: &[ArchiveEntry], options: WriterOptions) -> Result<Vec<u8>, Error> {
    Rar50Writer::new(options).entries(entries.to_vec()).finish()
}

#[test]
fn golden_stored_archive_layout_is_stable() {
    let first = deterministic_bytes(4096, 1);
    let second = deterministic_bytes(37, 2);
    let entries = [entry(b"first.bin", &first), entry(b"second.bin", &second)];

    assert_golden(
        "stored_rar50.rar",
        &write_stored(&entries, stored_options(ArchiveVersion::Rar50)).unwrap(),
    );
    assert_golden(
        "stored_rar70.rar",
        &write_stored(&entries, stored_options(ArchiveVersion::Rar70)).unwrap(),
    );
}

#[test]
fn golden_comment_and_metadata_layout_is_stable() {
    let data = deterministic_bytes(1024, 3);
    let entries = [entry(b"payload.bin", &data)];

    let features = FeatureSet::store_only();
    let options = WriterOptions::new(ArchiveVersion::Rar50, features);

    let commented = Rar50Writer::new(options)
        .entries(entries.to_vec())
        .archive_comment(Some(b"golden archive comment"))
        .finish()
        .unwrap();
    assert_golden("stored_comment.rar", &commented);

    let with_metadata = Rar50Writer::new(options)
        .entries(entries.to_vec())
        .archive_comment(Some(b"golden archive comment"))
        .archive_metadata(Some(ArchiveMetadataEntry {
            name: Some(b"golden.rar"),
            creation_time: Some(0x01D9_0000_0000_0000),
        }))
        .finish()
        .unwrap();
    assert_golden("stored_comment_metadata.rar", &with_metadata);
}

#[test]
fn golden_quick_open_layout_is_stable() {
    let data = deterministic_bytes(2048, 4);
    let entries = [
        entry(b"alpha.bin", &data),
        entry(b"beta.bin", &data[..512]),
        entry(b"gamma.bin", &data[..7]),
    ];

    let mut features = FeatureSet::store_only();
    features.quick_open = true;
    let options = WriterOptions::new(ArchiveVersion::Rar50, features);

    assert_golden(
        "stored_quick_open.rar",
        &write_stored(&entries, options).unwrap(),
    );
}

#[test]
#[cfg(feature = "recovery")]
fn golden_recovery_record_layout_is_stable() {
    let data = deterministic_bytes(8192, 5);
    let entries = [entry(b"protected.bin", &data)];

    let options = stored_options(ArchiveVersion::Rar50);

    for percent in [1u64, 5, 10, 50] {
        let archive = Rar50Writer::new(options)
            .entries(entries.to_vec())
            .recovery_percent(Some(percent))
            .finish()
            .unwrap();
        assert_golden(&format!("stored_recovery_{percent}.rar"), &archive);
    }
}

#[test]
#[cfg(all(feature = "recovery", feature = "encryption"))]
fn golden_recovery_record_over_200kib_is_stable() {
    // Above 200 KiB the recovery planner switches to the fixed 200-data-shard
    // layout, which is the case real archives hit.
    let data = deterministic_bytes(300 * 1024, 6);
    let entries = [entry(b"large.bin", &data)];

    let options = stored_options(ArchiveVersion::Rar50);

    let archive = Rar50Writer::new(options)
        .entries(entries.to_vec())
        .recovery_percent(Some(10))
        .finish()
        .unwrap();
    assert_golden_digest("stored_recovery_large.sha256", &archive);
}

#[test]
fn golden_volume_set_layout_is_stable() {
    let data = deterministic_bytes(5000, 7);
    let options = stored_options(ArchiveVersion::Rar50);

    let mut sink = rars::rar50::CollectedVolumes::new();
    rars::rar50::write_streaming_volumes_to(
        &[entry(b"split.bin", &data)],
        options,
        rars::rar50::ArchiveExtras::default(),
        1500,
        &mut sink,
        &WriterResources::default(),
    )
    .unwrap();
    let volumes = sink.take();

    assert!(volumes.len() > 1, "expected a multi-volume set");
    for (index, volume) in volumes.iter().enumerate() {
        assert_golden(&format!("stored_volume_{index}.rar"), volume);
    }
}

fn write_seekable(
    entries: &[ArchiveEntry],
    options: WriterOptions,
    extras: rars::rar50::ArchiveExtras<'_>,
) -> Vec<u8> {
    let mut output = std::io::Cursor::new(Vec::new());
    rars::rar50::write_seekable_archive_to(
        entries,
        options,
        extras,
        &WriterResources::default(),
        &mut output,
    )
    .unwrap();
    output.into_inner()
}

#[test]
fn seekable_stored_archives_match_the_golden_layouts() {
    use rars::rar50::ArchiveExtras;
    let first = deterministic_bytes(4096, 1);
    let second = deterministic_bytes(37, 2);
    let entries = [entry(b"first.bin", &first), entry(b"second.bin", &second)];
    for (name, target) in [
        ("stored_rar50.rar", ArchiveVersion::Rar50),
        ("stored_rar70.rar", ArchiveVersion::Rar70),
    ] {
        assert_golden(
            name,
            &write_seekable(&entries, stored_options(target), ArchiveExtras::default()),
        );
    }

    let data = deterministic_bytes(1024, 3);
    let entries = [entry(b"payload.bin", &data)];
    let options = WriterOptions::new(ArchiveVersion::Rar50, FeatureSet::store_only());
    let commented = ArchiveExtras::default().with_comment(b"golden archive comment");
    assert_golden(
        "stored_comment.rar",
        &write_seekable(&entries, options, commented.clone()),
    );
    assert_golden(
        "stored_comment_metadata.rar",
        &write_seekable(
            &entries,
            options,
            commented.with_metadata(ArchiveMetadataEntry {
                name: Some(b"golden.rar"),
                creation_time: Some(0x01D9_0000_0000_0000),
            }),
        ),
    );

    let data = deterministic_bytes(2048, 4);
    let entries = [
        entry(b"alpha.bin", &data),
        entry(b"beta.bin", &data[..512]),
        entry(b"gamma.bin", &data[..7]),
    ];
    let mut features = FeatureSet::store_only();
    features.quick_open = true;
    assert_golden(
        "stored_quick_open.rar",
        &write_seekable(
            &entries,
            WriterOptions::new(ArchiveVersion::Rar50, features),
            ArchiveExtras::default(),
        ),
    );
}

#[test]
#[cfg(feature = "recovery")]
fn seekable_recovery_records_match_the_golden_layouts() {
    let data = deterministic_bytes(8192, 5);
    let entries = [entry(b"protected.bin", &data)];
    for percent in [1u64, 5, 10, 50] {
        assert_golden(
            &format!("stored_recovery_{percent}.rar"),
            &write_seekable(
                &entries,
                stored_options(ArchiveVersion::Rar50),
                rars::rar50::ArchiveExtras::default().with_recovery_percent(Some(percent)),
            ),
        );
    }
    #[cfg(feature = "encryption")]
    {
        let data = deterministic_bytes(300 * 1024, 6);
        assert_golden_digest(
            "stored_recovery_large.sha256",
            &write_seekable(
                &[entry(b"large.bin", &data)],
                stored_options(ArchiveVersion::Rar50),
                rars::rar50::ArchiveExtras::default().with_recovery_percent(Some(10)),
            ),
        );
    }
}
