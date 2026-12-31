#![cfg(feature = "write")]

use rars::{ArchiveReader, ArchiveVersion, Builder, ParsedFile};

const SOLID: u64 = 0x40;

fn text(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b"abcdefgh \n"[(x >> 16) as usize % 10]
        })
        .collect()
}

fn solid_flags(bytes: Vec<u8>) -> Vec<(String, bool)> {
    let archive = ArchiveReader::read_owned(bytes).unwrap();
    let ParsedFile::Rar50Plus(indexed) = &archive else {
        panic!("not a RAR 5 archive");
    };
    indexed
        .files()
        .map(|file| {
            (
                String::from_utf8_lossy(&file.name).into_owned(),
                file.compression_info & SOLID != 0,
            )
        })
        .collect()
}

#[test]
fn a_solid_stream_starts_at_the_first_member_with_data() {
    for level in [1, 3] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .compression_level(Some(level))
            .solid(true);
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        builder
            .add_bytes(b"dir/empty.txt".to_vec(), Vec::new(), None, None)
            .unwrap();
        builder
            .add_bytes(b"dir/first.txt".to_vec(), text(1, 64 * 1024), None, None)
            .unwrap();
        builder
            .add_bytes(b"dir/later-empty.txt".to_vec(), Vec::new(), None, None)
            .unwrap();
        builder
            .add_bytes(b"dir/second.txt".to_vec(), text(2, 64 * 1024), None, None)
            .unwrap();
        let bytes = builder.to_bytes().unwrap();

        let flags = solid_flags(bytes.clone());
        let flag = |name: &str| flags.iter().find(|(n, _)| n == name).unwrap().1;
        assert!(!flag("dir"), "level {level}");
        assert!(!flag("dir/empty.txt"), "level {level}");
        assert!(!flag("dir/first.txt"), "level {level}");
        assert!(flag("dir/later-empty.txt"), "level {level}");
        assert!(flag("dir/second.txt"), "level {level}");

        let archive = ArchiveReader::read_owned(bytes).unwrap();
        for (name, seed) in [("dir/first.txt", 1), ("dir/second.txt", 2)] {
            let data = archive.read_member(name.as_bytes(), None).unwrap().unwrap();
            assert_eq!(data, text(seed, 64 * 1024), "level {level} {name}");
        }
    }
}
