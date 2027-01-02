use super::*;

fn legacy_volume_set(
    version: ArchiveVersion,
    members: &[(&[u8], Vec<u8>)],
    size: usize,
) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version).store(true).volume_size(Some(size));
    for (name, data) in members {
        builder
            .add_bytes(name.to_vec(), data.clone(), None, None)
            .unwrap();
    }
    builder.build_volumes(None).unwrap()
}

fn old_names(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| {
            crate::volume_name::old_style(std::path::Path::new("set.rar"), index)
                .unwrap()
                .display()
                .to_string()
        })
        .collect()
}

// Registration order is shuffled so ids never line up with positions.
fn map_named(
    volumes: &[Vec<u8>],
    names: &[String],
    order: &[(usize, u64, usize)],
) -> (VolumeMap, Vec<VolumeId>) {
    let mut map = VolumeMap::default();
    let mut ids = vec![None; volumes.len()];
    for index in shuffled((0..volumes.len()).collect(), 31) {
        ids[index] = Some(map.add_volume(Some(&names[index])));
    }
    let ids: Vec<VolumeId> = ids.into_iter().map(Option::unwrap).collect();
    for &(volume, start, len) in order {
        if needs_offer(&map, ids[volume], start, len) {
            map.offer(
                ids[volume],
                start,
                &volumes[volume][start as usize..][..len],
            );
        }
    }
    settle(&mut map, &ids, volumes);
    (map, ids)
}

#[test]
fn shuffled_pieces_of_old_style_volume_sets_place_every_member_byte() {
    let members = three_members();
    for version in [
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar40,
    ] {
        let volumes = legacy_volume_set(version, &members, 1500);
        assert!(volumes.len() > 4, "{version:?}");
        let names = old_names(volumes.len());
        let (map, ids) = map_named(&volumes, &names, &shuffled(pieces(&volumes, 37), 7));

        let outputs = rebuild(&map, &ids, &volumes);
        for (name, data) in &members {
            assert_eq!(outputs.get(*name), Some(data), "{version:?}");
        }
        for (index, &id) in ids.iter().enumerate() {
            assert_eq!(map.position(id), Some(index as u64), "{version:?}");
        }
        assert!(map.stop().is_none(), "{version:?}: {:?}", map.stop());
    }
}

fn flag_part_style_naming(volumes: &mut [Vec<u8>]) {
    for volume in volumes {
        let header = 7..7 + 13;
        volume[header.start + 3] |= 0x10;
        let crc = crate::crc32::crc32(&volume[header.start + 2..header.end]) as u16;
        volume[header.start..header.start + 2].copy_from_slice(&crc.to_le_bytes());
    }
}

fn part_names(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("set.part{}.rar", index + 1))
        .collect()
}

#[test]
fn part_style_names_order_a_volume_set_flagged_for_them() {
    let members = three_members();
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar40] {
        let mut volumes = legacy_volume_set(version, &members, 1500);
        flag_part_style_naming(&mut volumes);
        let names = part_names(volumes.len());
        let (map, ids) = map_named(&volumes, &names, &shuffled(pieces(&volumes, 41), 3));

        let outputs = rebuild(&map, &ids, &volumes);
        for (name, data) in &members {
            assert_eq!(outputs.get(*name), Some(data), "{version:?}");
        }
        for (index, &id) in ids.iter().enumerate() {
            assert_eq!(map.position(id), Some(index as u64), "{version:?}");
        }
    }
}

#[test]
fn old_style_names_do_not_order_a_volume_set_flagged_part_style() {
    let mut volumes = legacy_volume_set(ArchiveVersion::Rar20, &three_members(), 1500);
    flag_part_style_naming(&mut volumes);
    let names = old_names(volumes.len());
    let (map, ids) = map_named(&volumes, &names, &pieces(&volumes, 41));

    assert_eq!(map.position(ids[0]), Some(0));
    for &id in &ids[1..] {
        assert_eq!(map.position(id), None);
    }
}

fn end_blocks(volumes: &[Vec<u8>]) -> Vec<u64> {
    volumes
        .iter()
        .map(|volume| {
            let archive = crate::ArchiveReader::read(volume).unwrap();
            archive
                .as_rar15_40()
                .unwrap()
                .blocks
                .iter()
                .find_map(|block| match block {
                    crate::rar15_40::Block::End(end) => Some(end.block.offset as u64),
                    _ => None,
                })
                .unwrap()
        })
        .collect()
}

fn unknown_bytes(map: &VolumeMap, id: VolumeId, volume: &[u8]) -> u64 {
    map.place(id, 0, volume.len() as u64)
        .iter()
        .filter(|segment| segment.place == Place::Unknown)
        .map(|segment| segment.len)
        .sum()
}

#[test]
fn obfuscated_names_leave_the_order_unknown_until_the_end_blocks_arrive() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![(b"big.bin", contents(9000, 5))];
    let volumes = legacy_volume_set(ArchiveVersion::Rar29, &members, 2000);
    assert!(volumes.len() >= 4);
    let names: Vec<String> = (0..volumes.len())
        .map(|index| format!("{:08x}.bin", index * 7919 + 17))
        .collect();
    let mut map = VolumeMap::default();
    let ids: Vec<VolumeId> = names
        .iter()
        .map(|name| map.add_volume(Some(name)))
        .collect();
    let ends = end_blocks(&volumes);
    let missing: Vec<_> = ends
        .iter()
        .enumerate()
        .map(|(index, &end)| (index, end..u64::MAX))
        .collect();
    settle_except(&mut map, &ids, &volumes, &missing);

    assert_eq!(map.position(ids[0]), Some(0));
    assert_eq!(
        unknown_bytes(&map, ids[0], &volumes[0][..ends[0] as usize]),
        0
    );
    for (index, &id) in ids.iter().enumerate().skip(1) {
        assert_eq!(map.position(id), None);
        assert!(unknown_bytes(&map, id, &volumes[index][..ends[index] as usize]) > 0);
        assert!(map.needed().contains(&(id, ends[index]..ends[index] + 7)));
    }

    settle(&mut map, &ids, &volumes);
    for (index, &id) in ids.iter().enumerate() {
        assert_eq!(map.position(id), Some(index as u64));
    }
    assert_eq!(map.last_volume(), ids.last().copied());
    assert_eq!(rebuild(&map, &ids, &volumes)[&b"big.bin"[..]], members[0].1);
}

fn member_data(map: &VolumeMap, id: VolumeId, volume: &[u8]) -> Vec<std::ops::Range<u64>> {
    map.place(id, 0, volume.len() as u64)
        .iter()
        .filter(|segment| matches!(segment.place, Place::Member { .. }))
        .map(|segment| segment.start..segment.start + segment.len)
        .collect()
}

#[test]
fn an_end_block_corrects_a_name_hint_and_reports_what_moved() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![(b"big.bin", contents(9000, 6))];
    let volumes = legacy_volume_set(ArchiveVersion::Rar40, &members, 2000);
    assert!(volumes.len() >= 4);
    let mut names = old_names(volumes.len());
    names.swap(1, 2);
    let mut map = VolumeMap::default();
    let ids: Vec<VolumeId> = names
        .iter()
        .map(|name| map.add_volume(Some(name)))
        .collect();
    let ends = end_blocks(&volumes);
    let missing: Vec<_> = (0..volumes.len())
        .map(|index| (index, ends[index]..u64::MAX))
        .collect();
    settle_except(&mut map, &ids, &volumes, &missing);
    assert_eq!(map.position(ids[1]), Some(2));
    assert_eq!(map.position(ids[2]), Some(1));
    let misplaced = member_data(&map, ids[1], &volumes[1]);
    assert!(!misplaced.is_empty());

    let end = ends[1] as usize..volumes[1].len();
    let changed = map.offer(ids[1], end.start as u64, &volumes[1][end]);

    assert_eq!(map.position(ids[1]), Some(1));
    assert_eq!(map.position(ids[2]), None);
    for range in misplaced {
        assert!(changed.contains(&(ids[1], range.clone())), "{changed:?}");
    }
    settle(&mut map, &ids, &volumes);
    for (index, &id) in ids.iter().enumerate() {
        assert_eq!(map.position(id), Some(index as u64));
    }
    assert_eq!(rebuild(&map, &ids, &volumes)[&b"big.bin"[..]], members[0].1);
}

#[test]
fn a_split_member_reports_the_crc_of_each_part() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"lead.bin", contents(100, 9)),
        (b"split.bin", contents(5000, 10)),
    ];
    let volumes = legacy_volume_set(ArchiveVersion::Rar29, &members, 1500);
    let (map, ids) = map_named(
        &volumes,
        &old_names(volumes.len()),
        &shuffled(pieces(&volumes, 53), 37),
    );
    let split = map
        .members()
        .into_iter()
        .find(|member| member.name == b"split.bin")
        .unwrap();
    let data = &members[1].1;

    assert!(split.parts.len() >= 3, "{:?}", split.parts);
    let (last, rest) = split.parts.split_last().unwrap();
    let mut next = 0;
    for part in rest {
        assert_eq!(part.offset, next);
        let slice = &data[part.offset as usize..][..part.len as usize];
        assert_eq!(part.crc32, Some(crate::crc32::crc32(slice)));
        next += part.len;
    }
    assert_eq!((last.offset, last.offset + last.len), (next, 5000));
    assert_eq!(last.crc32, None);
    assert_eq!(last.volume, *ids.last().unwrap());
    assert_eq!(
        split.checksum,
        Some(MemberChecksum::Crc32(crate::crc32::crc32(data)))
    );
    assert_eq!(split.size, 5000);
}

#[test]
fn a_volume_set_without_end_blocks_maps_from_its_names_and_never_ends() {
    let members = three_members();
    let volumes = legacy_volume_set(ArchiveVersion::Rar20, &members, 1500);
    assert!(end_blocks_absent(&volumes));
    let (map, ids) = map_named(
        &volumes,
        &old_names(volumes.len()),
        &shuffled(pieces(&volumes, 29), 41),
    );

    let outputs = rebuild(&map, &ids, &volumes);
    for (name, data) in &members {
        assert_eq!(outputs.get(*name), Some(data));
    }
    assert_eq!(map.last_volume(), None);
    assert_eq!(map.len(ids[0]), None);
    assert_eq!(map.stop(), None);
}

fn end_blocks_absent(volumes: &[Vec<u8>]) -> bool {
    volumes.iter().all(|volume| {
        let archive = crate::ArchiveReader::read(volume).unwrap();
        let archive = archive.as_rar15_40().unwrap();
        !archive
            .blocks
            .iter()
            .any(|block| matches!(block, crate::rar15_40::Block::End(_)))
    })
}

#[test]
fn a_rar_1_3_volume_is_refused() {
    let mut volume = crate::detect::RAR13_SIGNATURE.to_vec();
    volume.extend_from_slice(&[0; 60]);
    let mut map = VolumeMap::default();
    let id = map.add_volume(Some("old.rar"));
    settle(&mut map, &[id], &[volume]);

    assert_eq!(map.stop(), Some(StopReason::Rar13 { volume: id }));
}

#[test]
fn a_stray_volume_is_left_out_of_a_legacy_set() {
    let volumes = legacy_volume_set(ArchiveVersion::Rar40, &three_members(), 1000);
    let others: Vec<(&[u8], Vec<u8>)> = vec![(b"other.bin", contents(40_000, 9))];
    let other = legacy_volume_set(ArchiveVersion::Rar40, &others, 1500);
    for (what, stray, reason) in [
        ("first", other[0].clone(), LeftOutReason::NoPlace),
        ("inner", other[2].clone(), LeftOutReason::NoPlace),
        ("past", other[20].clone(), LeftOutReason::NoPlace),
        (
            "RAR 5",
            stored_set(&others, 1500)[1].clone(),
            LeftOutReason::OtherFormat,
        ),
        ("not RAR", contents(3000, 8), LeftOutReason::NoSignature),
    ] {
        for named in [false, true] {
            for at in [0, 2, volumes.len()] {
                let mut names = old_names(volumes.len());
                if !named {
                    names = (0..volumes.len()).map(|n| format!("{n:x}")).collect();
                }
                let mut given = volumes.clone();
                given.insert(at, stray.clone());
                names.insert(at, "stray".into());
                let mut orders = vec![pieces(&given, 1 << 20)];
                orders.extend((1..6).map(|seed| shuffled(pieces(&given, 170), seed)));
                for (order, offered) in orders.iter().enumerate() {
                    let (map, mut ids) = map_named(&given, &names, offered);
                    let case = format!("{what} at {at}, named {named}, order {order}");

                    assert_eq!(map.stop(), None, "{case}");
                    assert_eq!(map.left_out(), [(ids.remove(at), reason)], "{case}");
                    let rebuilt = rebuild(&map, &ids, &volumes);
                    for (name, contents) in three_members() {
                        assert!(rebuilt[name] == contents, "{case}");
                    }
                    assert_eq!(map.last_volume(), ids.last().copied(), "{case}");
                }
            }
        }
    }
}

fn legacy_stop(version: ArchiveVersion, configure: impl FnOnce(Builder) -> Builder) -> StopReason {
    let members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"stored.bin", contents(2000, 21)),
        (b"packed.txt", vec![b'a'; 4000]),
    ];
    let mut builder = configure(Builder::new(version)).volume_size(Some(100_000));
    for (name, data) in &members {
        builder
            .add_bytes(name.to_vec(), data.clone(), None, None)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let (map, _) = map_named(&volumes, &old_names(volumes.len()), &pieces(&volumes, 500));
    map.stop().unwrap()
}

#[test]
fn compressed_and_solid_volume_sets_are_refused() {
    let compressed = legacy_stop(ArchiveVersion::Rar29, |builder| builder);
    assert!(
        matches!(&compressed, StopReason::NotStored { name, .. } if name == b"packed.txt"),
        "{compressed:?}"
    );
    let solid = legacy_stop(ArchiveVersion::Rar29, |builder| builder.solid(true));
    assert!(matches!(solid, StopReason::Solid { .. }), "{solid:?}");
}

#[cfg(feature = "encryption")]
#[test]
fn rar_2_0_encryption_is_refused() {
    let files = legacy_stop(ArchiveVersion::Rar20, |builder| {
        builder.store(true).password(Some(b"secret".to_vec()))
    });
    assert!(
        matches!(files, StopReason::FileEncryption { .. }),
        "{files:?}"
    );
}

#[cfg(feature = "encryption")]
#[test]
fn aes_encrypted_legacy_members_are_placed_as_ciphertext() {
    let password = b"secret".to_vec();
    let members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"one.bin", contents(3000, 1)),
        (b"two.bin", contents(20, 2)),
        (b"three.bin", contents(5000, 3)),
    ];
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .password(Some(password.clone()))
        .volume_size(Some(1500));
    for (name, data) in &members {
        builder
            .add_bytes(name.to_vec(), data.clone(), None, None)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let (map, ids) = map_named(
        &volumes,
        &old_names(volumes.len()),
        &shuffled(pieces(&volumes, 100), 29),
    );
    assert_eq!(map.stop(), None);
    let packed = packed_data(&map, &ids, &volumes);
    for (member, (name, data)) in map.members().iter().zip(&members) {
        let Some(MemberEncryption::Rar30 { salt }) = member.encryption else {
            panic!("{:?}", member.encryption);
        };
        let mut plain = packed[&member.name].clone();
        crate::crypto::rar30::Rar30Cipher::new(&password, salt)
            .unwrap()
            .decrypt_in_place(&mut plain)
            .unwrap();
        assert_eq!(&plain[..data.len()], &data[..], "{:?}", name);
        assert_eq!(
            member.checksum,
            Some(MemberChecksum::Crc32(crate::crc32::crc32(data)))
        );
        assert_eq!(member.checksum_mac, None);
    }
}

#[test]
fn a_legacy_volume_from_the_map_matches_reading_it_whole() {
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .comment(Some(b"set comment".to_vec()))
        .volume_size(Some(1500));
    for (name, data) in three_members() {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let (map, ids) = map_named(
        &volumes,
        &old_names(volumes.len()),
        &shuffled(pieces(&volumes, 45), 43),
    );
    assert_maps_as_read(&map, &ids, &volumes);
}

#[test]
fn a_main_header_with_a_damaged_comment_in_it_stops_the_map_until_its_bytes_pass() {
    let mut builder = Builder::new(ArchiveVersion::Rar20)
        .store(true)
        .comment(Some(b"set comment".to_vec()));
    builder
        .add_bytes(b"only.bin".to_vec(), contents(300, 2), None, None)
        .unwrap();
    let mut whole = builder.to_bytes().unwrap();
    // The builder writes the comment after the main header, which is made to run over it.
    let (main, comment) = (7, 7 + 13);
    let len = 13 + u16::from_le_bytes([whole[comment + 5], whole[comment + 6]]);
    whole[main + 5..main + 7].copy_from_slice(&len.to_le_bytes());
    let crc = crate::crc32::crc32(&whole[main + 2..comment]) as u16;
    whole[main..main + 2].copy_from_slice(&crc.to_le_bytes());
    let mut damaged = whole.clone();
    damaged[comment + 7] ^= 0x40;
    assert!(crate::ArchiveReader::read(&damaged).is_err());
    let mut map = VolumeMap::default();
    let id = map.add_volume(None);

    map.offer(id, 0, &damaged);
    let stop = map.stop();
    map.offer(id, 0, &whole);

    let damage = StopReason::HeaderChecksum {
        volume: id,
        offset: 7,
    };
    assert_eq!(stop, Some(damage));
    assert_eq!(map.stop(), None);
    assert_eq!(map.members().len(), 1);
}

#[test]
fn a_damaged_legacy_header_resumes_once_its_bytes_pass() {
    let volumes = legacy_volume_set(ArchiveVersion::Rar40, &three_members(), 1500);
    let (index, start, len) = (0..volumes.len())
        .find_map(|index| {
            let archive = crate::ArchiveReader::read(&volumes[index]).unwrap();
            let file = archive
                .as_rar15_40()
                .unwrap()
                .files()
                .find(|file| file.name == b"three.bin" && !file.is_split_before())
                .cloned()?;
            Some((index, file.block.offset, usize::from(file.block.head_size)))
        })
        .unwrap();
    let mut damaged = volumes.clone();
    damaged[index][start + len - 2] ^= 0x40;
    let names = old_names(volumes.len());
    let (mut map, ids) = map_named(&damaged, &names, &shuffled(pieces(&damaged, 31), 47));
    assert_eq!(
        map.stop(),
        Some(StopReason::HeaderChecksum {
            volume: ids[index],
            offset: start as u64
        })
    );

    let placeable = map.offer(
        ids[index],
        start as u64,
        &volumes[index][start..start + len],
    );
    assert!(placeable
        .iter()
        .any(|(volume, range)| *volume == ids[index] && range.start == start as u64));
    settle(&mut map, &ids, &volumes);
    assert_eq!(map.stop(), None);
    let (clean, clean_ids) = map_named(&volumes, &names, &pieces(&volumes, 31));
    assert_eq!(
        placements(&map, &ids, &volumes),
        placements(&clean, &clean_ids, &volumes)
    );
}

#[cfg(feature = "encryption")]
#[test]
fn a_damaged_encrypted_legacy_header_resumes_whatever_type_it_decrypts_to() {
    let mut builder = Builder::new(ArchiveVersion::Rar40)
        .store(true)
        .password(Some(b"pw".to_vec()))
        .header_encryption(true);
    for (name, data) in three_members() {
        builder.add_bytes(name.to_vec(), data, None, None).unwrap();
    }
    let whole = builder.to_bytes().unwrap();
    let options = crate::ArchiveReadOptions::with_optional_password(Some(b"pw"));
    let archive = crate::ArchiveReader::read_with_options(&whole, options).unwrap();
    let mut files = archive.as_rar15_40().unwrap().files();
    let at = files.nth(1).unwrap().block.offset;
    for head_type in [0x72, 0x76, 0x79] {
        let mut damaged = whole.clone();
        crate::test_features::edit_encrypted_header(&mut damaged, at, b"pw", |block| {
            block[2] = head_type;
        });
        let mut map = VolumeMap::default();
        let id = map.add_volume(None);
        let keys = crate::key_cache::KeyCache::default();
        let mut offer = |bytes: &[u8]| {
            map.offer(id, 0, bytes);
            while let Some(need) = map.header_keys_needed().first().copied() {
                map.add_header_key(need.derive(b"pw", &keys).unwrap());
                map.offer(id, 0, bytes);
            }
            (map.stop(), map.members().len())
        };

        let stopped = offer(&damaged);
        let resumed = offer(&whole);

        let damage = StopReason::HeaderChecksum {
            volume: id,
            offset: at as u64,
        };
        assert_eq!(stopped, (Some(damage), 1), "{head_type:#x}");
        assert_eq!(resumed, (None, 3), "{head_type:#x}");
    }
}

#[test]
fn unnumbered_end_blocks_neither_order_nor_end_a_volume_set() {
    let members = three_members();
    let mut volumes = legacy_volume_set(ArchiveVersion::Rar20, &members, 1500);
    for volume in &mut volumes {
        let mut end = vec![0, 0, 0x7b, 0, 0, 7, 0];
        let crc = crate::crc32::crc32(&end[2..]) as u16;
        end[..2].copy_from_slice(&crc.to_le_bytes());
        volume.extend_from_slice(&end);
    }
    let (map, ids) = map_named(&volumes, &old_names(volumes.len()), &pieces(&volumes, 64));

    assert_eq!(map.last_volume(), None);
    for (index, &id) in ids.iter().enumerate() {
        assert_eq!(map.position(id), Some(index as u64));
    }
    let outputs = rebuild(&map, &ids, &volumes);
    for (name, data) in &members {
        assert_eq!(outputs.get(*name), Some(data));
    }
}

#[test]
fn an_archive_that_is_no_volume_is_the_last_of_its_set() {
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"only.bin".to_vec(), contents(300, 2), None, None)
            .unwrap();
        let mut map = VolumeMap::default();
        let id = map.add_volume(Some("only.rar"));

        map.offer(id, 0, &builder.to_bytes().unwrap());

        assert_eq!(map.last_volume(), Some(id), "{version:?}");
    }
}
