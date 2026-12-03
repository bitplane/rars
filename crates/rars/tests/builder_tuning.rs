#![cfg(feature = "write")]

use rars::{ArchiveReader, ArchiveVersion, Builder, CompressionTuning};

fn sample() -> Vec<u8> {
    let mut x = 0x1234_5678u32;
    let words: [&[u8]; 6] = [
        b"alpha ", b"beta ", b"gamma ", b"delta ", b"rar ", b"tuning ",
    ];
    let mut data = Vec::new();
    while data.len() < 256 * 1024 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        data.extend_from_slice(words[(x >> 16) as usize % words.len()]);
    }
    data
}

fn write(format: ArchiveVersion, level: u8, tuning: CompressionTuning) -> Vec<u8> {
    let mut builder = Builder::new(format)
        .compression_level(Some(level))
        .compression_tuning(tuning);
    builder
        .add_bytes(b"sample.txt".to_vec(), sample(), None, None)
        .unwrap();
    builder.to_bytes().unwrap()
}

#[test]
fn rar_like_archives_read_back_at_every_level() {
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        for level in 0..=5 {
            let bytes = write(format, level, CompressionTuning::RarLike);
            let archive = ArchiveReader::read_owned(bytes).unwrap();
            let data = archive.read_member(b"sample.txt", None).unwrap().unwrap();
            assert_eq!(data, sample(), "{format:?} level {level}");
        }
    }
}

#[test]
fn the_tunings_differ_only_above_level_two() {
    for level in 0..=2 {
        assert_eq!(
            write(ArchiveVersion::Rar50, level, CompressionTuning::RarLike),
            write(ArchiveVersion::Rar50, level, CompressionTuning::Rars),
            "level {level}"
        );
    }
    for level in 3..=5 {
        assert_ne!(
            write(ArchiveVersion::Rar50, level, CompressionTuning::RarLike),
            write(ArchiveVersion::Rar50, level, CompressionTuning::Rars),
            "level {level}"
        );
    }
    assert_eq!(
        write(ArchiveVersion::Rar50, 3, CompressionTuning::default()),
        write(ArchiveVersion::Rar50, 3, CompressionTuning::Rars)
    );
}

#[test]
fn older_formats_ignore_the_tuning() {
    for level in [1, 3, 5] {
        assert_eq!(
            write(ArchiveVersion::Rar29, level, CompressionTuning::RarLike),
            write(ArchiveVersion::Rar29, level, CompressionTuning::Rars),
            "level {level}"
        );
    }
}
