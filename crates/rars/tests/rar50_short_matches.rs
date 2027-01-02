#![cfg(all(feature = "write", feature = "parallel"))]

//! Blocks look matches up in windows whose start and length turn on the threads
//! and the memory there are, and the archive must not.

use crate::family_writers::rar50::ArchiveExtras;
use crate::reading;
use rars::rar50::{ArchiveEntry, WriterOptions};
use rars::{Archive, ArchiveVersion, EntrySource, FeatureSet, WriterResources};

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

/// Slowly moving 16-bit samples of two channels, which a delta filter suits.
fn samples(size: usize) -> Vec<u8> {
    let noise = records(size / 4, 9);
    let mut at = [900i16, -4000];
    (noise.iter().enumerate())
        .flat_map(|(index, &byte)| {
            let channel = &mut at[index % 2];
            *channel = channel.wrapping_add(i16::from(byte & 63) - 29);
            channel.to_le_bytes()
        })
        .chain(noise.iter().copied())
        .collect()
}

fn write(members: &[(&'static str, Vec<u8>)], level: u8, solid: bool, threads: usize) -> Vec<u8> {
    write_within(members, level, solid, threads, 128 * 1024, 4 << 30)
}

fn write_within(
    members: &[(&'static str, Vec<u8>)],
    level: u8,
    solid: bool,
    threads: usize,
    dictionary: u64,
    memory: u64,
) -> Vec<u8> {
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
        crate::family_writers::rar50::write_streaming_archive_with_progress(
            &entries,
            WriterOptions::new(ArchiveVersion::Rar50, features)
                .with_compression_level(level)
                .with_dictionary_size(dictionary),
            ArchiveExtras::default(),
            &WriterResources::new(memory),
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
        let archive = Archive::open(alone.clone()).unwrap();
        for (name, data) in &members {
            let read = reading::read(&archive, name.as_bytes()).unwrap().unwrap();
            assert!(read == *data, "level {level}, solid {solid}: {name}");
        }
    }
}

#[test]
fn the_fast_levels_write_the_same_at_any_thread_count_and_budget() {
    // Long enough to be coded in runs, some of them filtered.
    let mut mixed = records(1_200_000, 3);
    mixed.extend(samples(1_800_000));
    mixed.extend(records(1_300_003, 3));
    let members = [
        ("mixed.dat", mixed),
        ("small.dat", records(70_000, 4)),
        ("samples.dat", samples(300_000)),
    ];
    let cases = [
        (1, false, 2 << 20),
        (1, true, 1 << 20),
        (2, false, 128 * 1024),
        (2, false, 2 << 20),
        (2, true, 1 << 20),
    ];
    for (level, solid, dictionary) in cases {
        let write =
            |threads, memory| write_within(&members, level, solid, threads, dictionary, memory);
        let case = format!("level {level}, solid {solid}, dictionary {dictionary}");
        let alone = write(1, 4 << 30);
        for (threads, memory) in [(2, 4 << 30), (8, 4 << 30), (8, 110 << 20)] {
            assert!(
                write(threads, memory) == alone,
                "{case}: {threads} threads and {memory} bytes changed the archive"
            );
        }
        let archive = Archive::open(alone.clone()).unwrap();
        for (name, data) in &members {
            let read = reading::read(&archive, name.as_bytes()).unwrap().unwrap();
            assert!(read == *data, "{case}: {name}");
        }
    }
}
