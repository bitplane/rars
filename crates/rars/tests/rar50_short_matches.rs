#![cfg(all(feature = "write", feature = "parallel"))]

//! The shortest-path levels write matches of two and three bytes, which each
//! block looks up in what comes just before it. Where a run's window starts
//! turns on the threads there are, and the archive must not.

use rars::rar50::{self, ArchiveEntry, ArchiveExtras, WriterOptions};
use rars::{ArchiveReader, ArchiveVersion, EntrySource, FeatureSet, WriterResources};

/// Records of four-byte integers and short words: little in them repeats for
/// four bytes, and much for two or three.
fn records(size: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut data = Vec::with_capacity(size + 16);
    while data.len() < size {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let pick = (state >> 33) as u32;
        if data.len() % 100_000 < 50_000 {
            data.extend_from_slice(&(0x4010_2000 | pick & 0x3ff).to_le_bytes());
        } else {
            data.extend_from_slice([&b"if "[..], b"to ", b"x1", b"9", b"\n"][pick as usize % 5]);
        }
    }
    data.truncate(size);
    data
}

fn write(members: &[(&'static str, Vec<u8>)], level: u8, solid: bool, threads: usize) -> Vec<u8> {
    let entries: Vec<_> = members
        .iter()
        .map(|(name, data)| ArchiveEntry::new(*name, EntrySource::from_bytes(data.clone())))
        .collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    let mut features = FeatureSet::store_only();
    features.solid = solid;
    let mut bytes = Vec::new();
    pool.install(|| {
        rar50::write_streaming_archive_with_progress(
            &entries,
            WriterOptions::new(ArchiveVersion::Rar50, features)
                .with_compression_level(level)
                .with_dictionary_size(128 * 1024),
            ArchiveExtras::default(),
            &WriterResources::new(4 << 30),
            None,
            &mut bytes,
        )
    })
    .unwrap();
    bytes
}

#[test]
fn short_matches_are_the_same_at_any_thread_count() {
    let members = [
        ("first.dat", records(500_000, 1)),
        ("second.dat", records(150_001, 2)),
    ];
    for (level, solid) in [(3, false), (3, true), (5, true)] {
        let alone = write(&members, level, solid, 1);
        for threads in [2, 8] {
            assert!(
                write(&members, level, solid, threads) == alone,
                "level {level}, solid {solid}: {threads} threads changed the archive"
            );
        }
        let archive = ArchiveReader::read(&alone).unwrap();
        for (name, data) in &members {
            let read = archive.read_member(name.as_bytes(), None).unwrap().unwrap();
            assert!(read == *data, "level {level}, solid {solid}: {name}");
        }
    }
}
