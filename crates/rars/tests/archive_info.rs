#![cfg(feature = "write")]

use crate::archive_sets::{plain_sets, set};
use crate::scratch;

use rars::{
    Archive, ArchiveVersion, Builder, ErrorKind, HeaderDamageKind, ReadOptions, TruncatedBlock,
    VolumeStart,
};

const LINKED: [ArchiveVersion; 3] = [
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

#[test]
fn a_link_is_read_from_the_volume_it_is_in() {
    for version in LINKED {
        let build = |volume_size| {
            let mut builder = Builder::new(version).store(true).volume_size(volume_size);
            builder
                .add_bytes(b"large".to_vec(), vec![7; 9_000], None, None)
                .unwrap();
            builder
                .add_unix_symlink(b"link".to_vec(), b"large".to_vec(), false, None, None)
                .unwrap();
            builder
        };
        let mut archives =
            vec![Archive::open(build(None).to_bytes().unwrap(), ReadOptions::new()).unwrap()];
        // The writer puts no link in a set of an older version.
        if version == ArchiveVersion::Rar50 {
            let volumes = build(Some(4096)).build_volumes(None).unwrap();
            archives.push(Archive::open(volumes, ReadOptions::new()).unwrap());
        }
        for (archive, set) in archives.iter().zip([false, true]) {
            let case = format!("{version:?} set={set}");
            assert_eq!(archive.family(), version.family(), "{case}");
            assert_eq!(archive.comment().unwrap(), None, "{case}");
            let [large, link] = archive.members().unwrap() else {
                panic!("{case}")
            };
            assert_eq!(link.volume_index() > 0, set, "{case}");
            assert_eq!(
                archive.read_link(link).unwrap().unwrap(),
                b"large",
                "{case}"
            );
            assert_eq!(archive.read_link(large).unwrap(), None, "{case}");
            assert_eq!(archive.member_comment(link).unwrap(), None, "{case}");
            let other = Archive::open(build(None).to_bytes().unwrap(), ReadOptions::new()).unwrap();
            for refused in [other.read_link(link), other.member_comment(link)] {
                assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidArgument);
            }
        }
    }
}

#[test]
fn a_member_comment_is_its_own() {
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .comment(Some(b"about it all".to_vec()));
    for name in [b"a", b"b"] {
        builder
            .add_bytes(name.to_vec(), name.repeat(20), None, None)
            .unwrap();
    }
    builder
        .set_file_comment(b"b", Some(b"about b".to_vec()))
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap(), ReadOptions::new()).unwrap();
    let comments: Vec<_> = archive
        .members()
        .unwrap()
        .iter()
        .map(|member| archive.member_comment(member).unwrap())
        .collect();
    assert_eq!(comments, [None, Some(b"about b".to_vec())]);
    let comment = archive.comment().unwrap();
    assert_eq!(comment.unwrap(), b"about it all");
}

#[test]
fn damage_says_which_volume_it_is_in() {
    let mut set = set(ArchiveVersion::Rar50, true, false);
    let whole = Archive::open(set.volumes.clone(), ReadOptions::new()).unwrap();
    assert_eq!(whole.truncation().unwrap(), None);
    assert_eq!(whole.header_damage().unwrap(), []);

    // The first header of the second volume, after its signature, and then the end of the third.
    set.volumes[1][8 + 5] ^= 0x40;
    let cut = set.volumes[2].len() - 200;
    set.volumes[2].truncate(cut);
    let options = ReadOptions::new().salvage(true);
    let archive = Archive::open(set.volumes[..3].to_vec(), options).unwrap();
    let damage = archive.header_damage().unwrap();
    assert!(!damage.is_empty());
    assert!(damage.iter().all(|(volume, _)| *volume == 1), "{damage:?}");
    assert!(damage
        .iter()
        .any(|(_, damage)| matches!(damage.kind, HeaderDamageKind::Checksum { .. })));
    let (volume, truncation) = archive.truncation().unwrap().unwrap();
    assert_eq!(volume, 2);
    assert!(matches!(truncation.block, TruncatedBlock::Member(_)));
    // Its first volume alone has neither.
    assert_eq!(archive.alone(VolumeStart::Set).header_damage().unwrap(), []);
    assert_eq!(archive.alone(VolumeStart::Set).truncation().unwrap(), None);
}

#[test]
fn volume_paths_go_as_far_as_the_set_can_be_read() {
    for set in plain_sets() {
        let case = &set.label;
        let dir = scratch::case("archive-paths");
        let count = set.volumes.len();
        let paths = set.write(&dir, 0..count);
        let open = || Archive::open(&paths[1], ReadOptions::new()).unwrap();
        assert_eq!(open().volume_paths(), paths, "{case}");
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(open().volume_path(index).as_ref(), Some(path), "{case}");
        }

        let archive = Archive::open(&paths[0], ReadOptions::new()).unwrap();
        std::fs::write(&paths[2], b"not a volume").unwrap();
        assert_eq!(archive.volume_paths(), paths[..2], "{case}");
        std::fs::remove_file(&paths[2]).unwrap();
        assert_eq!(archive.volume_paths(), paths[..2], "{case}");
        // Where a missing one would be.
        assert_eq!(archive.volume_path(2).as_ref(), Some(&paths[2]), "{case}");

        assert_eq!(
            archive.alone(VolumeStart::Set).volume_paths(),
            paths[..1],
            "{case}"
        );
        assert_eq!(
            archive.alone(VolumeStart::Set).volume_path(1),
            None,
            "{case}"
        );
        let bytes = Archive::open(set.volumes.clone(), ReadOptions::new()).unwrap();
        assert_eq!(bytes.volume_paths(), Vec::<std::path::PathBuf>::new());
        assert_eq!(bytes.volume_path(0), None, "{case}");
    }
}

#[test]
#[cfg(feature = "cjk-names")]
fn an_encoding_is_guessed_from_the_names_there_are() {
    let name = "漫画の冒険と旅の物語";
    let legacy = [
        0x96, 0x9f, 0x89, 0xe6, 0x82, 0xcc, 0x96, 0x60, 0x8c, 0xaf, 0x82, 0xc6, 0x97, 0xb7, 0x82,
        0xcc, 0x95, 0xa8, 0x8c, 0xea,
    ];
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .volume_size(Some(1024));
    builder
        .add_bytes(b"cover".to_vec(), vec![1; 2_500], None, None)
        .unwrap();
    for index in 0..20 {
        let name = [&legacy[..], format!("{index:02}").as_bytes()].concat();
        builder.add_bytes(name, vec![2; 200], None, None).unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let archive = Archive::open(volumes.clone(), ReadOptions::new()).unwrap();
    let guessed = archive.detect_legacy_name_encoding();
    let member = &archive.members().unwrap()[1];
    let decoded = member.decoded_name(guessed).unwrap();
    assert_eq!(String::from_utf8_lossy(&decoded), format!("{name}00"));
    assert_eq!(
        archive
            .alone(VolumeStart::Set)
            .detect_legacy_name_encoding(),
        None
    );

    // A member left out is named as those listed are.
    let cut = (1..volumes.len()).find_map(|start| {
        let salvage = ReadOptions::new().salvage(true);
        let archive = Archive::open(volumes[start..].to_vec(), salvage).unwrap();
        let mut incomplete = archive.incomplete_members().unwrap().iter();
        incomplete.find(|cut| cut.name != b"cover").cloned()
    });
    let cut = cut.expect("a volume starts inside a page");
    assert_eq!(cut.missing, rars::MissingPart::Start);
    let decoded = cut.decoded_name(guessed).unwrap();
    assert!(
        String::from_utf8_lossy(&decoded).starts_with(name),
        "{cut:?}"
    );
}
