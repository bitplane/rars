#![cfg(feature = "write")]

use crate::archive_sets::{plain_sets, set};
use crate::scratch;

use rars::password_check::PasswordVerdict;
use rars::volume_name::VolumeNaming;
use rars::{
    Archive, ArchiveFamily, ArchiveVersion, Builder, ErrorKind, HeaderDamageKind, ReadOptions,
    TruncatedBlock, VolumeStart,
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
        let mut archives = vec![Archive::open(build(None).to_bytes().unwrap()).unwrap()];
        // The writer puts no link in a set of an older version.
        if version == ArchiveVersion::Rar50 {
            let volumes = build(Some(4096)).build_volumes(None).unwrap();
            archives.push(Archive::open(volumes).unwrap());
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
            let other = Archive::open(build(None).to_bytes().unwrap()).unwrap();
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
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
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
    let whole = Archive::open(set.volumes.clone()).unwrap();
    assert_eq!(whole.truncation().unwrap(), None);
    assert_eq!(whole.header_damage().unwrap(), []);

    // The first header of the second volume, after its signature, and then the end of the third.
    set.volumes[1][8 + 5] ^= 0x40;
    let cut = set.volumes[2].len() - 200;
    set.volumes[2].truncate(cut);
    let options = ReadOptions::new().salvage(true);
    let archive = Archive::open_with_options(set.volumes[..3].to_vec(), options).unwrap();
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
fn every_volume_cut_short_or_with_a_block_passed_over_is_listed() {
    let mut cut = set(ArchiveVersion::Rar50, true, false);
    for volume in [1, 3] {
        let end = cut.volumes[volume].len() - 200;
        cut.volumes[volume].truncate(end);
    }
    let options = ReadOptions::new().salvage(true);
    let archive = Archive::open_with_options(cut.volumes.clone(), options).unwrap();
    let truncations = archive.truncations().unwrap();
    let places: Vec<_> = truncations.iter().map(|(volume, _)| *volume).collect();
    assert_eq!(places, [1, 3]);
    assert_eq!(archive.truncation().unwrap().as_ref(), truncations.first());
    assert_eq!(archive.skipped_blocks().unwrap(), []);

    let mut old = set(ArchiveVersion::Rar20, true, false);
    // An authenticity block too short to be one, after the 7 byte signature and 13 byte main header.
    let mut block = vec![0, 0, 0x76, 0, 0, 20, 0];
    block.resize(20, 0);
    let crc = rars::crc32::crc32(&block[2..]) as u16;
    block[..2].copy_from_slice(&crc.to_le_bytes());
    old.volumes[2].splice(20..20, block);
    let archive = Archive::open(old.volumes).unwrap();
    let skipped = archive.skipped_blocks().unwrap();
    let places: Vec<_> = skipped
        .iter()
        .map(|(volume, skipped)| (*volume, skipped.offset))
        .collect();
    assert_eq!(places, [(2, 20)]);
    assert_eq!(archive.truncations().unwrap(), []);
}

#[test]
fn a_damaged_comment_fails_its_test_though_rar_5_still_reads_it() {
    let text = b"a comment long enough to be packed, a comment long enough to be packed";
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).comment(Some(text.to_vec()));
        builder
            .add_bytes(b"a".to_vec(), b"some data".to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let whole = Archive::open(bytes.clone()).unwrap();
        whole.test_comment().unwrap();
        let data = match whole.as_rar50() {
            Some(archive) => {
                let mut services = archive.services();
                let comment = services.find(|service| service.name == b"CMT");
                comment.unwrap().block.data_range.clone()
            }
            None => {
                let subs = whole.as_rar15_40().unwrap().new_subs();
                subs.map(|sub| sub.file.packed_range.clone())
                    .next()
                    .unwrap()
            }
        };
        bytes[data.start + data.len() / 2] ^= 1;
        let archive = Archive::open(bytes).unwrap();
        assert!(archive.test_comment().is_err(), "{version:?}");
        let read = archive.comment();
        assert_eq!(read.is_ok(), version == ArchiveVersion::Rar50);
    }
}

#[test]
fn a_password_that_opens_no_member_of_the_set_is_known_before_one_is_read() {
    let build = |version, passwords: &[&[u8]]| {
        let volumes = passwords.iter().map(|password| {
            let mut builder = Builder::new(version)
                .store(true)
                .password(Some(password.to_vec()));
            builder
                .add_bytes(b"a".to_vec(), b"some data".to_vec(), None, None)
                .unwrap();
            builder.to_bytes().unwrap()
        });
        volumes.collect::<Vec<_>>()
    };
    let check = |volumes: Vec<Vec<u8>>, password: &[u8]| {
        let options = ReadOptions::new().password(password.to_vec());
        let archive = Archive::open_with_options(volumes, options).unwrap();
        archive.check_password().unwrap()
    };
    let both = build(ArchiveVersion::Rar50, &[b"one", b"two"]);
    for (password, verdict) in [
        (b"one", PasswordVerdict::Correct),
        (b"two", PasswordVerdict::Correct),
        (b"six", PasswordVerdict::Wrong),
    ] {
        assert_eq!(check(both.clone(), password), verdict);
    }
    // Only RAR 5 keeps anything to check.
    let old = build(ArchiveVersion::Rar29, &[b"one"]);
    assert_eq!(check(old, b"six"), PasswordVerdict::Undetermined);
    let archive = Archive::open(both).unwrap();
    assert_eq!(
        archive.check_password().unwrap(),
        PasswordVerdict::Undetermined
    );
}

#[test]
fn volume_paths_go_as_far_as_the_set_can_be_read() {
    for set in plain_sets() {
        let case = &set.label;
        let dir = scratch::case("archive-paths");
        let count = set.volumes.len();
        let paths = set.write(&dir, 0..count);
        let open = || Archive::open(&paths[1]).unwrap();
        assert_eq!(open().volume_paths(), paths, "{case}");
        for (index, path) in paths.iter().enumerate() {
            assert_eq!(open().volume_path(index).as_ref(), Some(path), "{case}");
        }

        let archive = Archive::open(&paths[0]).unwrap();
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
        let bytes = Archive::open(set.volumes.clone()).unwrap();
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
    let archive = Archive::open(volumes.clone()).unwrap();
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
        let archive = Archive::open_with_options(volumes[start..].to_vec(), salvage).unwrap();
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

#[test]
fn a_volume_says_where_it_is_in_its_set() {
    for set in plain_sets() {
        let dir = scratch::case("archive-volume-facts");
        let count = set.volumes.len();
        let paths = set.write(&dir, 0..count);
        for (at, path) in paths.iter().enumerate() {
            let case = format!("{} volume {at}", set.label);
            let only = ReadOptions::new().start(VolumeStart::OnlyThis);
            let volume = Archive::open_with_options(path, only).unwrap();
            assert!(volume.is_volume(), "{case}");
            assert_eq!(volume.sfx_offset(), 0, "{case}");
            let part = path.to_string_lossy().contains(".part");
            let naming = if part {
                VolumeNaming::Part
            } else {
                VolumeNaming::Old
            };
            assert_eq!(volume.volume_naming(), naming, "{case}");
            // The formats before RAR 2.9 number none.
            match volume.volume_index() {
                Some(index) => assert_eq!(index, at as u64, "{case}"),
                None => assert!(matches!(volume.is_first_volume(), None | Some(false))),
            }
            if volume.family() == ArchiveFamily::Rar50Plus {
                assert_eq!(volume.is_first_volume(), Some(at == 0), "{case}");
            }
            // The set is asked about the volume it is read from.
            let whole = Archive::open(path).unwrap();
            assert_ne!(whole.is_first_volume(), Some(false), "{case}");
        }
    }
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"a".to_vec(), b"alone".to_vec(), None, None)
            .unwrap();
        let bytes = [&[b'x'; 40][..], &builder.to_bytes().unwrap()].concat();
        let archive = Archive::open(bytes).unwrap();
        assert!(!archive.is_volume());
        assert_eq!(archive.volume_index(), Some(0));
        assert_eq!(archive.is_first_volume(), Some(true));
        assert_eq!(archive.sfx_offset(), 40);
    }
}

#[test]
fn a_volume_read_alone_names_the_ones_after_it() {
    for set in plain_sets() {
        let dir = scratch::case("archive-alone-paths");
        let count = set.volumes.len();
        let paths = set.write(&dir, 0..count);
        for at in 0..count {
            let case = format!("{} volume {at}", set.label);
            let only = ReadOptions::new().start(VolumeStart::OnlyThis);
            let volume = Archive::open_with_options(&paths[at], only.clone()).unwrap();
            for (after, path) in paths[at..].iter().enumerate() {
                assert_eq!(volume.volume_path(after).as_ref(), Some(path), "{case}");
            }
            assert_eq!(volume.volume_paths(), paths[at..=at], "{case}");
            let bytes = Archive::open_with_options(set.volumes[at].clone(), only).unwrap();
            assert_eq!(bytes.volume_path(1), None, "{case}");
        }
    }
}

// As RAR numbers them on from whatever name the first has.
#[test]
fn a_set_goes_on_from_the_number_its_first_volume_has() {
    for set in plain_sets() {
        let dir = scratch::case("archive-numbered-on");
        let name = |index: usize| {
            let part = set.volumes[0].starts_with(b"Rar!\x1a\x07\x01");
            dir.join(match part {
                true => format!("movie.part{}.rar", index + 4),
                false => format!("movie.r{:02}", index + 4),
            })
        };
        for (index, bytes) in set.volumes.iter().enumerate() {
            std::fs::write(name(index), bytes).unwrap();
        }
        let case = &set.label;
        let archive = Archive::open(name(0)).unwrap();
        assert_eq!(archive.volume_path(1), Some(name(1)), "{case}");
        let members = archive.members().unwrap();
        assert_eq!(members.len(), set.members.len(), "{case}");
        archive.test().unwrap();
    }
}

#[test]
fn a_later_volume_goes_on_though_its_name_has_no_number() {
    for set in plain_sets() {
        let dir = scratch::case("archive-unnumbered");
        let count = set.volumes.len();
        let naming = Archive::open(set.volumes[1].clone())
            .unwrap()
            .volume_naming();
        let name = |index: usize| match (naming, index) {
            (_, 0) => dir.join("movie.rar"),
            (VolumeNaming::Part, _) => dir.join(format!("movie.part{:02}.rar", index + 1)),
            (VolumeNaming::Old, _) => dir.join(format!("movie.r{:02}", index - 1)),
        };
        for (index, bytes) in set.volumes[1..].iter().enumerate() {
            std::fs::write(name(index), bytes).unwrap();
        }
        let case = &set.label;
        let paths: Vec<_> = (0..count - 1).map(name).collect();
        for start in [VolumeStart::Here, VolumeStart::OnlyThis] {
            let options = ReadOptions::new().start(start);
            let archive = Archive::open_with_options(&paths[0], options).unwrap();
            for (index, path) in paths.iter().enumerate() {
                assert_eq!(archive.volume_path(index).as_ref(), Some(path), "{case}");
            }
            if start == VolumeStart::Here {
                assert_eq!(archive.volume_paths(), paths, "{case}");
            }
        }
    }
}

// Only a set that is named by parts has its place in one.
#[test]
fn a_later_volume_of_an_old_style_set_is_not_numbered_by_a_part_in_its_name() {
    let set = set(ArchiveVersion::Rar29, true, false);
    let dir = scratch::case("archive-part-in-old-name");
    let path = dir.join("movie.part2.rar");
    std::fs::write(&path, &set.volumes[1]).unwrap();
    let here = ReadOptions::new().start(VolumeStart::Here);
    let archive = Archive::open_with_options(&path, here).unwrap();
    assert_eq!(archive.is_first_volume(), Some(false));
    assert_eq!(archive.volume_path(1), Some(dir.join("movie.part2.r00")));
}

#[test]
fn a_set_goes_on_from_a_number_in_upper_case() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let dir = scratch::case("archive-numbered-in-capitals");
    let path = dir.join("MOVIE.PART4.RAR");
    std::fs::write(&path, &set.volumes[0]).unwrap();
    let next = Archive::open(&path).unwrap().volume_path(1).unwrap();
    let name = next.file_name().unwrap();
    assert!(name.eq_ignore_ascii_case("movie.part5.rar"), "{name:?}");
}

// Each volume of a set renamed so that only a number in its name tells them apart.
#[test]
fn a_set_named_by_plain_numbers_is_read_from_any_of_its_volumes() {
    for version in [ArchiveVersion::Rar50, ArchiveVersion::Rar29] {
        let set = set(version, true, false);
        let dir = scratch::case("archive-plain-numbers");
        let name = |index: usize| dir.join(format!("x_{:02}.rar", index + 1));
        for (index, bytes) in set.volumes.iter().enumerate() {
            std::fs::write(name(index), bytes).unwrap();
        }
        let first = Archive::open(name(0)).unwrap();
        if version == ArchiveVersion::Rar29 {
            // Old-style sets aren't named so, whatever the number.
            assert_eq!(first.volume_path(1), Some(dir.join("x_01.r00")));
            continue;
        }
        let paths: Vec<_> = (0..set.volumes.len()).map(name).collect();
        for path in &paths {
            let archive = Archive::open(path).unwrap();
            assert_eq!(archive.volume_paths(), paths);
            assert_eq!(archive.members().unwrap().len(), set.members.len());
            archive.test().unwrap();
        }
        std::fs::remove_file(&paths[1]).unwrap();
        let cut = Archive::open(&paths[2]).unwrap();
        assert_eq!(cut.volume_path(0).as_ref(), Some(&paths[2]));
        assert_eq!(cut.volume_path(1).as_ref(), Some(&paths[3]));
    }
}

#[test]
fn a_set_named_by_parts_keeps_to_old_style_names_it_was_given() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let dir = scratch::case("archive-parts-past-r99");
    for (index, bytes) in set.volumes[1..].iter().enumerate() {
        let name = rars::volume_name::old_style(&dir.join("m.rar"), index + 100).unwrap();
        std::fs::write(name, bytes).unwrap();
    }
    let here = ReadOptions::new().start(VolumeStart::Here);
    let archive = Archive::open_with_options(dir.join("m.r99"), here).unwrap();
    assert_eq!(archive.volume_path(1), Some(dir.join("m.s00")));
    assert_eq!(archive.volume_paths().len(), set.volumes.len() - 1);
}
