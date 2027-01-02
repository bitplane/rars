#![cfg(feature = "write")]

use crate::data::xorshift;
use rars::{Archive, ArchiveVersion, Builder, RewriteMode};

fn source(version: ArchiveVersion, solid: bool, volume_size: Option<usize>) -> Vec<Vec<u8>> {
    let text: Vec<u8> = (0..1500u32)
        .flat_map(|line| format!("line {} of {}\n", line, line * 7919 % 1013).into_bytes())
        .collect();
    let mut builder = Builder::new(version)
        .compression_level(Some(3))
        .solid(solid)
        .volume_size(volume_size);
    for (name, data) in [
        ("text", text.clone()),
        ("dropped", xorshift(5000, 3)),
        ("noise", xorshift(12_000, 7)),
        ("empty", Vec::new()),
        ("renamed", text[1000..20_000].to_vec()),
    ] {
        // No times, as older formats store them in the local zone.
        builder.add_bytes(name.into(), data, None, None).unwrap();
    }
    match volume_size {
        Some(_) => builder.build_volumes(None).unwrap(),
        None => vec![builder.to_bytes().unwrap()],
    }
}

fn rewritten(volumes: Vec<Vec<u8>>, mode: RewriteMode) -> Vec<u8> {
    let mut rewrite = Archive::open(volumes).unwrap().rewrite(mode).unwrap();
    let builder = &mut rewrite;
    builder.remove(b"dropped").unwrap();
    builder.rename(b"renamed", b"new name".to_vec()).unwrap();
    builder
        .add_bytes(b"added".to_vec(), b"added text\n".repeat(900), None, None)
        .unwrap();
    rewrite.to_bytes().unwrap()
}

/// Lengths and CRC-32s, by version, then solidity, then mode with a converted set last.
const EXPECTED: [(usize, u32); 46] = [
    (24927, 0x4916ce47),
    (24927, 0x4916ce47),
    (19950, 0x3520abf6),
    (25271, 0xa3b044cf),
    (25271, 0xa3b044cf),
    (19950, 0x3520abf6),
    (25021, 0xa113cfbe),
    (25021, 0xa113cfbe),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (25365, 0xc61ce072),
    (25365, 0xc61ce072),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19187, 0x51766afe),
    (19187, 0x51766afe),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (27196, 0x0036a7e5),
    (27196, 0x0036a7e5),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (20543, 0xd96c09f6),
    (20543, 0xd96c09f6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (20558, 0xa7f0893e),
    (20558, 0xa7f0893e),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (16591, 0x8a50d1aa),
    (16591, 0x8a50d1aa),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
    (16591, 0x8a50d1aa),
    (16591, 0x8a50d1aa),
    (19950, 0x3520abf6),
    (19950, 0x3520abf6),
];

#[test]
fn rewrites_are_the_same_bytes_at_any_thread_count() {
    let mut cases = Vec::new();
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
        ArchiveVersion::Rar70,
    ] {
        for solid in [false, true] {
            let archive = source(version, solid, None);
            for mode in [
                RewriteMode::Keep,
                RewriteMode::Recompress,
                RewriteMode::Convert(ArchiveVersion::Rar50),
            ] {
                cases.push((archive.clone(), mode));
            }
            // A RAR 1.3 or 1.4 set holds one member.
            if version != ArchiveVersion::Rar14 {
                let set = source(version, solid, Some(8192));
                assert!(set.len() > 2);
                cases.push((set, RewriteMode::Convert(ArchiveVersion::Rar50)));
            }
        }
    }
    let run = || {
        let fingerprints = cases.iter().map(|(volumes, mode)| {
            let bytes = rewritten(volumes.clone(), *mode);
            (bytes.len(), rars::crc32::crc32(&bytes))
        });
        let found: Vec<_> = fingerprints.collect();
        assert_eq!(found, EXPECTED);
    };
    #[cfg(feature = "parallel")]
    for threads in [1, 2, 8] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(run);
    }
    #[cfg(not(feature = "parallel"))]
    run();
}
