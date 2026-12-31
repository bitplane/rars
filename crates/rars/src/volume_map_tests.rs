use super::*;
use crate::builder::Builder;
use crate::version::ArchiveVersion;
use std::collections::HashMap;

fn stored_set(members: &[(&[u8], Vec<u8>)], volume_size: usize) -> Vec<Vec<u8>> {
    build_set(members, volume_size, |builder| builder.store(true))
}

fn build_set(
    members: &[(&[u8], Vec<u8>)],
    volume_size: usize,
    configure: impl FnOnce(Builder) -> Builder,
) -> Vec<Vec<u8>> {
    let mut builder = configure(Builder::new(ArchiveVersion::Rar50)).volume_size(Some(volume_size));
    for (name, data) in members {
        builder
            .add_bytes(name.to_vec(), data.clone(), None, None)
            .unwrap();
    }
    builder.build_volumes(None).unwrap()
}

fn three_members() -> Vec<(&'static [u8], Vec<u8>)> {
    vec![
        (b"one.bin", contents(3000, 1)),
        (b"two.bin", contents(20, 2)),
        (b"three.bin", contents(5000, 3)),
    ]
}

fn contents(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn shuffled<T>(mut items: Vec<T>, seed: u64) -> Vec<T> {
    let mut state = seed | 1;
    for index in (1..items.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        items.swap(index, (state % (index as u64 + 1)) as usize);
    }
    items
}

fn pieces(volumes: &[Vec<u8>], piece: usize) -> Vec<(usize, u64, usize)> {
    volumes
        .iter()
        .enumerate()
        .flat_map(|(volume, bytes)| {
            (0..bytes.len())
                .step_by(piece)
                .map(move |start| (volume, start as u64, piece.min(bytes.len() - start)))
        })
        .collect()
}

fn needs_offer(map: &VolumeMap, volume: VolumeId, offset: u64, len: usize) -> bool {
    map.place(volume, offset, len as u64)
        .iter()
        .any(|segment| matches!(segment.place, Place::Header | Place::Unknown))
}

fn slice(bytes: &[u8], range: &std::ops::Range<u64>) -> Vec<u8> {
    let end = (range.end as usize).min(bytes.len());
    let start = (range.start as usize).min(end);
    bytes[start..end].to_vec()
}

// Offers what the map says it needs from `volumes` until it needs nothing they hold.
fn settle(map: &mut VolumeMap, ids: &[VolumeId], volumes: &[Vec<u8>]) {
    settle_except(map, ids, volumes, &[]);
}

// `settle`, with the `missing` ranges never received.
fn settle_except(
    map: &mut VolumeMap,
    ids: &[VolumeId],
    volumes: &[Vec<u8>],
    missing: &[(usize, std::ops::Range<u64>)],
) {
    loop {
        let mut offered = false;
        for (volume, range) in map.needed() {
            let index = ids.iter().position(|&id| id == volume).unwrap();
            let mut end = range.end;
            for (_, gap) in missing
                .iter()
                .filter(|(gap_volume, _)| *gap_volume == index)
            {
                if gap.start <= range.start && range.start < gap.end {
                    end = range.start;
                } else if range.start < gap.start {
                    end = end.min(gap.start);
                }
            }
            let bytes = slice(&volumes[index], &(range.start..end));
            if !bytes.is_empty() {
                map.offer(volume, range.start, &bytes);
                offered = true;
            }
        }
        if !offered {
            return;
        }
    }
}

// Registers every volume, offers each piece whose placement needs it, in the given order, then settles.
fn map_pieces(volumes: &[Vec<u8>], order: &[(usize, u64, usize)]) -> (VolumeMap, Vec<VolumeId>) {
    let mut map = VolumeMap::default();
    let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
    for &(volume, start, len) in order {
        if needs_offer(&map, ids[volume], start, len) {
            let bytes = &volumes[volume][start as usize..start as usize + len];
            map.offer(ids[volume], start, bytes);
        }
    }
    settle(&mut map, &ids, volumes);
    (map, ids)
}

// Rebuilds each member's contents from the map's placements, by name.
fn rebuild(map: &VolumeMap, ids: &[VolumeId], volumes: &[Vec<u8>]) -> HashMap<Vec<u8>, Vec<u8>> {
    let names: HashMap<MemberId, MappedMember> = map
        .members()
        .into_iter()
        .map(|member| (member.id, member))
        .collect();
    let mut outputs: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for (index, bytes) in volumes.iter().enumerate() {
        for segment in map.place(ids[index], 0, bytes.len() as u64) {
            let data = &bytes[segment.start as usize..(segment.start + segment.len) as usize];
            match segment.place {
                Place::Member { member, offset } => {
                    let member = &names[&member];
                    let output = outputs
                        .entry(member.name.clone())
                        .or_insert_with(|| vec![0; member.size as usize]);
                    output[offset as usize..offset as usize + data.len()].copy_from_slice(data);
                }
                Place::Header | Place::Service => {}
                Place::Unknown => panic!("volume {index} has unknown bytes at {}", segment.start),
            }
        }
    }
    outputs
}

#[test]
fn shuffled_pieces_place_every_member_byte() {
    let members = three_members();
    let volumes = stored_set(&members, 1500);
    assert!(volumes.len() > 4);
    let order = shuffled(pieces(&volumes, 37), 7);
    let (map, ids) = map_pieces(&volumes, &order);

    let outputs = rebuild(&map, &ids, &volumes);
    for (name, data) in &members {
        assert_eq!(
            outputs.get(*name),
            Some(data),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    assert_eq!(outputs.len(), members.len());
    assert!(map.stop().is_none());
}

fn placements(map: &VolumeMap, ids: &[VolumeId], volumes: &[Vec<u8>]) -> Vec<Vec<Segment>> {
    ids.iter()
        .zip(volumes)
        .map(|(&id, bytes)| map.place(id, 0, bytes.len() as u64))
        .collect()
}

fn pending_bytes(map: &VolumeMap) -> usize {
    let pending = map
        .volumes
        .iter()
        .flat_map(|volume| volume.pending.values());
    pending.map(Vec::len).sum()
}

#[cfg(feature = "recovery")]
#[test]
fn recovery_record_is_service_data_and_never_held() {
    let members = three_members();
    let volumes = build_set(&members, 1500, |builder| {
        builder.store(true).recovery_percent(Some(20))
    });
    let mut map = VolumeMap::default();
    let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
    let mut most_held = 0;
    for (volume, start, len) in shuffled(pieces(&volumes, 64), 3) {
        if needs_offer(&map, ids[volume], start, len) {
            map.offer(
                ids[volume],
                start,
                &volumes[volume][start as usize..start as usize + len],
            );
            most_held = most_held.max(pending_bytes(&map));
        }
    }
    settle(&mut map, &ids, &volumes);

    let mut recovery = 0;
    for segments in placements(&map, &ids, &volumes) {
        for segment in segments {
            if segment.place == Place::Service {
                recovery += segment.len;
            }
        }
    }
    assert!(recovery > 1000, "only {recovery} recovery bytes");
    assert!(most_held <= volumes.len() * 4096, "held {most_held} bytes");
    assert_eq!(pending_bytes(&map), 0);
    let outputs = rebuild(&map, &ids, &volumes);
    for (name, data) in &members {
        assert_eq!(outputs.get(*name), Some(data));
    }
}

#[test]
fn a_map_fed_only_what_it_needs_answers_like_the_original() {
    let volumes = build_set(&three_members(), 1500, |builder| {
        builder
            .store(true)
            .recovery_percent(cfg!(feature = "recovery").then_some(10))
    });
    let (original, ids) = map_pieces(&volumes, &shuffled(pieces(&volumes, 50), 11));

    let mut fresh = VolumeMap::default();
    let fresh_ids: Vec<_> = volumes.iter().map(|_| fresh.add_volume(None)).collect();
    settle(&mut fresh, &fresh_ids, &volumes);

    assert_eq!(fresh.needed(), Vec::new());
    assert_eq!(
        placements(&fresh, &fresh_ids, &volumes),
        placements(&original, &ids, &volumes)
    );
    assert_eq!(fresh.members(), original.members());
    for (&a, &b) in ids.iter().zip(&fresh_ids) {
        assert_eq!(original.position(a), fresh.position(b));
    }
}

#[test]
fn a_withheld_first_piece_holds_back_its_volume_and_the_split_member_after_it() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![(b"big.bin", contents(12_000, 4))];
    let volumes = stored_set(&members, 2000);
    assert!(volumes.len() >= 5);
    let middle = volumes.len() / 2;
    let withheld = 0..40u64;
    let mut map = VolumeMap::default();
    let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
    for (volume, start, len) in shuffled(pieces(&volumes, 40), 5) {
        if !(volume == middle && start == withheld.start)
            && needs_offer(&map, ids[volume], start, len)
        {
            map.offer(
                ids[volume],
                start,
                &volumes[volume][start as usize..][..len],
            );
        }
    }
    settle_except(&mut map, &ids, &volumes, &[(middle, withheld.clone())]);

    let unknown = |map: &VolumeMap, volume: usize| {
        map.place(ids[volume], 0, volumes[volume].len() as u64)
            .iter()
            .filter(|segment| segment.place == Place::Unknown)
            .map(|segment| segment.len)
            .sum::<u64>()
    };
    assert_eq!(unknown(&map, middle), volumes[middle].len() as u64);
    assert!(unknown(&map, middle + 1) > 0);
    assert_eq!(unknown(&map, middle - 1), 0);
    assert!(map
        .needed()
        .iter()
        .any(|(volume, range)| *volume == ids[middle] && range.start < withheld.end));

    let placeable = map.offer(ids[middle], 0, &volumes[middle][..withheld.end as usize]);
    settle(&mut map, &ids, &volumes);
    assert!(placeable.iter().any(|(volume, _)| *volume == ids[middle]));
    assert_eq!(unknown(&map, middle), 0);
    assert_eq!(unknown(&map, middle + 1), 0);
    assert_eq!(rebuild(&map, &ids, &volumes)[&b"big.bin"[..]], members[0].1);
}

#[test]
fn offering_a_withheld_piece_reports_the_ranges_it_frees() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![(b"big.bin", contents(6000, 8))];
    let volumes = stored_set(&members, 2000);
    let mut map = VolumeMap::default();
    let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
    let first = 0..volumes[0].len() as u64;
    settle_except(&mut map, &ids, &volumes, &[(0, first)]);
    let second = map.place(ids[1], 0, volumes[1].len() as u64);
    let held_back: Vec<_> = second
        .iter()
        .filter(|segment| segment.place == Place::Unknown)
        .map(|segment| segment.start..segment.start + segment.len)
        .collect();
    assert_eq!(held_back.len(), 1);

    let mut freed = Vec::new();
    while let Some((_, range)) = map
        .needed()
        .into_iter()
        .find(|(volume, _)| *volume == ids[0])
    {
        freed.extend(map.offer(ids[0], range.start, &slice(&volumes[0], &range)));
    }
    assert!(freed.contains(&(ids[1], held_back[0].clone())), "{freed:?}");
}

#[test]
fn volumes_are_ordered_from_their_headers_not_their_names() {
    let volumes = stored_set(&three_members(), 1500);
    let order = shuffled((0..volumes.len()).collect(), 13);
    let mut map = VolumeMap::default();
    let mut ids = vec![None; volumes.len()];
    for &index in &order {
        ids[index] = Some(map.add_volume(Some(&format!("{:08x}.bin", index * 7919 + 17))));
    }
    let ids: Vec<VolumeId> = ids.into_iter().map(Option::unwrap).collect();
    assert_eq!(map.name_hint(ids[0]), Some("00000011.bin"));
    settle(&mut map, &ids, &volumes);

    for (index, &id) in ids.iter().enumerate() {
        assert_eq!(map.position(id), Some(index as u64));
    }
    assert_eq!(map.last_volume(), Some(*ids.last().unwrap()));
}

#[test]
fn a_member_split_across_three_volumes_lands_at_its_offsets() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"lead.bin", contents(100, 9)),
        (b"split.bin", contents(2500, 10)),
    ];
    let volumes = stored_set(&members, 1200);
    let (map, ids) = map_pieces(&volumes, &shuffled(pieces(&volumes, 29), 17));
    let split = map
        .members()
        .into_iter()
        .find(|member| member.name == b"split.bin")
        .unwrap();

    let mut parts = Vec::new();
    for (index, segments) in placements(&map, &ids, &volumes).into_iter().enumerate() {
        for segment in segments {
            if let Place::Member { member, offset } = segment.place {
                if member == split.id {
                    let read = &volumes[index][segment.start as usize..][..segment.len as usize];
                    assert_eq!(
                        read,
                        &members[1].1[offset as usize..][..segment.len as usize]
                    );
                    parts.push((index, offset, segment.len));
                }
            }
        }
    }
    assert!(parts.len() >= 3, "{parts:?}");
    let mut next = 0;
    for &(_, offset, len) in &parts {
        assert_eq!(offset, next);
        next += len;
    }
    assert_eq!(next, 2500);
    let (last, rest) = split.parts.split_last().unwrap();
    for part in rest {
        let slice = &members[1].1[part.offset as usize..][..part.len as usize];
        assert_eq!(part.crc32, Some(crate::crc32::crc32(slice)));
    }
    assert_eq!(last.crc32, None);
}

#[test]
fn members_report_the_checksums_of_their_contents() {
    let members = three_members();
    for blake2sp in [false, true] {
        let volumes = build_set(&members, 1500, |builder| {
            builder.store(true).blake2sp(blake2sp)
        });
        let (map, _) = map_pieces(&volumes, &shuffled(pieces(&volumes, 100), 19));
        let mapped = map.members();
        assert_eq!(mapped.len(), members.len());
        for (member, (name, data)) in mapped.iter().zip(&members) {
            assert_eq!(&member.name[..], *name);
            assert_eq!(member.size, data.len() as u64);
            let expected = if blake2sp {
                let mut hasher = crate::rar50::blake2sp::Hasher::new();
                for chunk in data.chunks(77) {
                    hasher.update(chunk);
                }
                MemberChecksum::Blake2sp(hasher.finalize())
            } else {
                MemberChecksum::Crc32(crate::crc32::crc32(data))
            };
            assert_eq!(member.checksum, Some(expected));
        }
    }
}

#[test]
fn a_compressed_member_stops_the_map_for_good() {
    let members: Vec<(&[u8], Vec<u8>)> = vec![
        (b"stored.bin", contents(2000, 21)),
        (b"packed.txt", vec![b'a'; 4000]),
    ];
    let volumes = build_set(&members, 100_000, |builder| builder);
    assert_eq!(volumes.len(), 1);
    let (mut map, ids) = map_pieces(&volumes, &pieces(&volumes, 500));

    let Some(StopReason::NotStored { volume, name, .. }) = map.stop() else {
        panic!("{:?}", map.stop());
    };
    assert_eq!((volume, &name[..]), (ids[0], &b"packed.txt"[..]));
    let outputs = rebuild_known(&map, &ids, &volumes);
    assert_eq!(outputs[&b"stored.bin"[..]], members[0].1);
    assert!(!outputs.contains_key(&b"packed.txt"[..]));

    let before = placements(&map, &ids, &volumes);
    assert_eq!(map.offer(ids[0], 0, &volumes[0]), Vec::new());
    assert_eq!(map.needed(), Vec::new());
    assert_eq!(placements(&map, &ids, &volumes), before);
    assert!(matches!(map.stop(), Some(StopReason::NotStored { .. })));
}

// `rebuild` for a map that may leave some bytes unknown.
fn rebuild_known(
    map: &VolumeMap,
    ids: &[VolumeId],
    volumes: &[Vec<u8>],
) -> HashMap<Vec<u8>, Vec<u8>> {
    let names: HashMap<MemberId, MappedMember> = map
        .members()
        .into_iter()
        .map(|member| (member.id, member))
        .collect();
    let mut outputs: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for (index, segments) in placements(map, ids, volumes).into_iter().enumerate() {
        for segment in segments {
            if let Place::Member { member, offset } = segment.place {
                let member = &names[&member];
                let output = outputs
                    .entry(member.name.clone())
                    .or_insert_with(|| vec![0; member.size as usize]);
                output[offset as usize..][..segment.len as usize].copy_from_slice(
                    &volumes[index][segment.start as usize..][..segment.len as usize],
                );
            }
        }
    }
    outputs
}

// The volume and offset of the second file header, and its length.
fn second_file_header(volumes: &[Vec<u8>]) -> (usize, usize, usize) {
    for (index, volume) in volumes.iter().enumerate() {
        let archive = crate::ArchiveReader::read(volume).unwrap();
        let files: Vec<_> = archive.as_rar50().unwrap().files().cloned().collect();
        if let Some(file) = files
            .iter()
            .find(|file| !file.is_split_before() && file.name == b"three.bin")
        {
            let start = file.block.offset;
            return (index, start, file.block.data_range.start - start);
        }
    }
    panic!("no header for three.bin");
}

#[test]
fn a_damaged_header_stops_the_map_until_its_bytes_pass() {
    let volumes = stored_set(&three_members(), 1500);
    let (index, start, len) = second_file_header(&volumes);
    let mut damaged = volumes.clone();
    damaged[index][start + len - 2] ^= 0x40;
    let (mut map, ids) = map_pieces(&damaged, &shuffled(pieces(&damaged, 31), 23));

    assert_eq!(
        map.stop(),
        Some(StopReason::HeaderChecksum {
            volume: ids[index],
            offset: start as u64
        })
    );
    let after = map.place(ids[index], (start + len) as u64, 1);
    assert_eq!(after[0].place, Place::Unknown);

    let mut other = volumes[index][start..start + len].to_vec();
    other[1] ^= 0x01;
    assert_eq!(map.offer(ids[index], start as u64, &other), Vec::new());
    assert!(matches!(
        map.stop(),
        Some(StopReason::HeaderChecksum { .. })
    ));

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

    let (clean, clean_ids) = map_pieces(&volumes, &pieces(&volumes, 31));
    assert_eq!(
        placements(&map, &ids, &volumes),
        placements(&clean, &clean_ids, &volumes)
    );
}

fn assert_maps_as_read(map: &VolumeMap, ids: &[VolumeId], volumes: &[Vec<u8>]) {
    let mut members: Vec<MappedMember> = Vec::new();
    for (&volume, bytes) in ids.iter().zip(volumes) {
        let archive = crate::ArchiveReader::read(bytes).unwrap();
        assert_eq!(map.position(volume), archive.volume_index());
        assert_eq!(map.len(volume), Some(bytes.len() as u64));
        let files: Vec<(usize, Range<usize>)> = match &archive {
            crate::ParsedFile::Rar50Plus(archive) => archive
                .files()
                .map(|file| (file.block.offset, file.block.data_range.clone()))
                .collect(),
            crate::ParsedFile::Rar15To40(archive) => archive
                .files()
                .map(|file| (file.block.offset, file.packed_range.clone()))
                .collect(),
            _ => unreachable!(),
        };
        for ((header, data), read) in files.into_iter().zip(archive.members()) {
            let meta = &read.meta;
            if !meta.is_split_before {
                let mut recorded = crate::ExtractedEntryMeta::new(
                    meta.name.clone(),
                    meta.modification_time(),
                    meta.file_attr,
                    meta.is_directory,
                )
                .with_attr_source(meta.attr_source());
                recorded.name_is_unicode = read.name_is_unicode();
                members.push(MappedMember {
                    id: MemberId::new(volume, header as u64),
                    name: meta.name.clone(),
                    size: meta.unpacked_size,
                    checksum: None,
                    checksum_mac: None,
                    encryption: None,
                    is_directory: meta.is_directory,
                    is_link: meta.is_redirection,
                    meta: recorded,
                    parts: Vec::new(),
                    ends: false,
                });
            }
            let member = members.last_mut().unwrap();
            member.parts.push(MemberPart {
                volume,
                volume_offset: data.start as u64,
                offset: member.parts.iter().map(|part| part.len).sum(),
                len: data.len() as u64,
                crc32: read.crc32().filter(|_| meta.is_split_after),
            });
            if !meta.is_split_after {
                member.checksum = read.crc32().map(MemberChecksum::Crc32);
                member.ends = true;
            }
        }
    }
    assert_eq!(map.members(), members);
    assert!(!map.members().iter().any(MappedMember::is_encrypted));
}

#[test]
fn a_volume_from_the_map_matches_reading_it_whole() {
    let volumes = build_set(&three_members(), 1500, |builder| {
        builder
            .store(true)
            .recovery_percent(cfg!(feature = "recovery").then_some(10))
    });
    let (map, ids) = map_pieces(&volumes, &shuffled(pieces(&volumes, 45), 29));
    assert_maps_as_read(&map, &ids, &volumes);
}

#[test]
fn headers_split_across_pieces_parse_without_being_offered_again() {
    let volumes = stored_set(&three_members(), 1500);
    let mut map = VolumeMap::default();
    let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
    let mut order = pieces(&volumes, 5);
    order.reverse();
    for (volume, start, len) in order {
        if needs_offer(&map, ids[volume], start, len) {
            map.offer(
                ids[volume],
                start,
                &volumes[volume][start as usize..][..len],
            );
        }
    }
    assert_eq!(map.needed(), Vec::new());
    assert_eq!(pending_bytes(&map), 0);
    assert_eq!(rebuild(&map, &ids, &volumes).len(), 3);
}

#[path = "volume_map_rar15_40_tests.rs"]
mod rar15_40;

// A 32-bit build refuses headers with sizes this large.
#[cfg(target_pointer_width = "64")]
#[test]
fn parts_whose_offsets_overflow_are_left_unplaced() {
    const FORGED: u64 = (1 << 63) + 1;
    let mut volumes = stored_set(&[(b"only.bin", contents(9000, 4))], 4000);
    let (whole, whole_ids) = map_pieces(&volumes, &pieces(&volumes, 4000));
    for (volume, id) in volumes[..2].iter_mut().zip(whole_ids) {
        // A file header: CRC32, size, type, flags, extra size if flagged, data size.
        let entries = &whole.volumes[id.0].entries;
        let file = entries
            .iter()
            .find(|entry| matches!(entry.kind, Kind::File(_)));
        let at = file.unwrap().span.start as usize;
        let size = usize::from(volume[at + 4]);
        let field = at + 7 + usize::from(volume[at + 6] & 1);
        assert_ne!(volume[at + 6] & 2, 0);
        let stored = 1 + volume[field..]
            .iter()
            .position(|byte| byte & 0x80 == 0)
            .unwrap();
        let forged: Vec<u8> = (0..10)
            .map(|index| (FORGED >> (7 * index)) as u8 & 0x7f | if index < 9 { 0x80 } else { 0 })
            .collect();
        volume.splice(field..field + stored, forged);
        let grown = size + 10 - stored;
        volume[at + 4] = u8::try_from(grown).unwrap();
        let crc = crate::crc32::crc32(&volume[at + 4..at + 5 + grown]);
        volume[at..at + 4].copy_from_slice(&crc.to_le_bytes());
    }
    let mut map = VolumeMap::default();
    let ids: Vec<VolumeId> = volumes.iter().map(|_| map.add_volume(None)).collect();

    for (&id, bytes) in ids.iter().zip(&volumes) {
        map.offer(id, 0, bytes);
    }

    let parts = &map.members()[0].parts;
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].len, FORGED);
}

#[test]
fn a_volume_runs_to_its_end_block_and_a_size_that_disagrees_stops_the_map() {
    let volumes = stored_set(&three_members(), 4000);
    let len = volumes[0].len() as u64;
    let mut map = VolumeMap::default();
    let first = map.add_volume(None);
    map.offer(first, 0, &volumes[0][..100]);
    assert_eq!(map.len(first), None);

    map.offer(first, 0, &volumes[0]);
    assert_eq!(map.len(first), Some(len));
    map.set_size(first, len);
    assert_eq!(map.stop(), None);

    let second = map.add_volume(None);
    map.set_size(second, 50);
    map.offer(second, 0, &volumes[1]);
    assert_eq!(
        map.stop(),
        Some(StopReason::VolumeSize {
            volume: second,
            size: 50,
            headers: volumes[1].len() as u64,
        })
    );
}

#[cfg(feature = "encryption")]
fn packed_data(
    map: &VolumeMap,
    ids: &[VolumeId],
    volumes: &[Vec<u8>],
) -> HashMap<Vec<u8>, Vec<u8>> {
    let names: HashMap<MemberId, MappedMember> = map
        .members()
        .into_iter()
        .map(|member| (member.id, member))
        .collect();
    let mut packed: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for (index, bytes) in volumes.iter().enumerate() {
        for segment in map.place(ids[index], 0, bytes.len() as u64) {
            let Place::Member { member, offset } = segment.place else {
                assert_ne!(segment.place, Place::Unknown);
                continue;
            };
            let member = &names[&member];
            let len: u64 = member.parts.iter().map(|part| part.len).sum();
            let data = packed
                .entry(member.name.clone())
                .or_insert_with(|| vec![0; len as usize]);
            data[offset as usize..][..segment.len as usize].copy_from_slice(
                &bytes[segment.start as usize..(segment.start + segment.len) as usize],
            );
        }
    }
    packed
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_members_are_placed_as_ciphertext_with_how_to_decrypt_it() {
    let password = b"secret".to_vec();
    let members = three_members();
    let volumes = build_set(&members, 1500, |builder| {
        builder.store(true).password(Some(password.clone()))
    });
    let (map, ids) = map_pieces(&volumes, &shuffled(pieces(&volumes, 100), 23));
    assert_eq!(map.stop(), None);
    let mapped = map.members();
    let packed = packed_data(&map, &ids, &volumes);
    assert_eq!(mapped.len(), members.len());
    for (member, (name, data)) in mapped.iter().zip(&members) {
        assert_eq!(member.size, data.len() as u64);
        assert!(member.is_encrypted());
        let Some(MemberEncryption::Rar50 {
            salt,
            kdf_count,
            iv,
            check,
        }) = member.encryption
        else {
            panic!("{:?}", member.encryption);
        };
        let keys = crate::crypto::rar50::Rar50Keys::derive(&password, salt, kdf_count).unwrap();
        if let Some(check) = check {
            keys.check_password(&check).unwrap();
        }
        let mut plain = packed[&member.name].clone();
        assert_eq!(plain.len(), data.len().next_multiple_of(16));
        crate::crypto::rar50::Rar50Cipher::new(keys.key, iv)
            .decrypt_in_place(&mut plain)
            .unwrap();
        assert_eq!(&plain[..data.len()], &data[..], "{:?}", name);
        let mac = member
            .checksum_mac
            .expect("rars keys an encrypted member's checksum");
        let keys =
            crate::crypto::rar50::Rar50Keys::derive(&password, mac.salt, mac.kdf_count).unwrap();
        assert_eq!(
            member.checksum,
            Some(MemberChecksum::Crc32(
                keys.mac_crc32(crate::crc32::crc32(data))
            ))
        );
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_header_encrypted_set_waits_for_its_keys_then_places_every_member() {
    let password = b"secret".to_vec();
    let members = three_members();
    for (version, volume_size) in [(ArchiveVersion::Rar50, 1500), (ArchiveVersion::Rar29, 1500)] {
        let mut builder = Builder::new(version)
            .store(true)
            .password(Some(password.clone()))
            .header_encryption(true)
            .volume_size(Some(volume_size));
        for (name, data) in &members {
            builder
                .add_bytes(name.to_vec(), data.clone(), None, None)
                .unwrap();
        }
        let volumes = builder.build_volumes(None).unwrap();
        let mut map = VolumeMap::default();
        let ids: Vec<_> = (0..volumes.len())
            .map(|index| {
                let name =
                    crate::volume_name::old_style(std::path::Path::new("set.rar"), index).unwrap();
                map.add_volume(Some(&name.display().to_string()))
            })
            .collect();
        for &(volume, start, len) in &shuffled(pieces(&volumes, 100), 31) {
            if needs_offer(&map, ids[volume], start, len) {
                map.offer(
                    ids[volume],
                    start,
                    &volumes[volume][start as usize..][..len],
                );
            }
        }
        settle(&mut map, &ids, &volumes);
        assert!(
            matches!(map.stop(), Some(StopReason::HeaderEncryption { .. })),
            "{version:?}: {:?}",
            map.stop()
        );
        assert!(map.members().is_empty(), "{version:?}");

        let keys = crate::key_cache::KeyCache::default();
        let wrong = map.header_keys_needed()[0];
        if version == ArchiveVersion::Rar50 {
            assert!(wrong.derive(b"wrong", &keys).is_err(), "{version:?}");
        }
        while let Some(need) = map.header_keys_needed().first().copied() {
            map.add_header_key(need.derive(&password, &keys).unwrap());
            settle(&mut map, &ids, &volumes);
        }

        assert_eq!(map.stop(), None, "{version:?}");
        let packed = packed_data(&map, &ids, &volumes);
        let mapped = map.members();
        assert_eq!(mapped.len(), members.len(), "{version:?}");
        for (member, (_, data)) in mapped.iter().zip(&members) {
            let mut plain = packed[&member.name].clone();
            match member.encryption.unwrap() {
                MemberEncryption::Rar50 {
                    salt,
                    kdf_count,
                    iv,
                    ..
                } => {
                    let keys = crate::crypto::rar50::Rar50Keys::derive(&password, salt, kdf_count)
                        .unwrap();
                    crate::crypto::rar50::Rar50Cipher::new(keys.key, iv)
                        .decrypt_in_place(&mut plain)
                        .unwrap();
                }
                MemberEncryption::Rar30 { salt } => {
                    crate::crypto::rar30::Rar30Cipher::new(&password, salt)
                        .unwrap()
                        .decrypt_in_place(&mut plain)
                        .unwrap();
                }
            }
            assert_eq!(&plain[..data.len()], &data[..], "{version:?}");
        }
    }
}

fn strays() -> Vec<(&'static str, Vec<u8>, LeftOutReason)> {
    let others: Vec<(&[u8], Vec<u8>)> = vec![(b"other.bin", contents(40_000, 9))];
    let other = stored_set(&others, 1500);
    let with_text = |version: ArchiveVersion| {
        let mut builder = Builder::new(version).store(true);
        let text = b"other text ".repeat(300);
        builder
            .add_bytes(b"other.txt".to_vec(), text, None, None)
            .unwrap();
        builder
    };
    let archive = |version| with_text(version).to_bytes().unwrap();
    let old = with_text(ArchiveVersion::Rar40).volume_size(Some(1500));
    vec![
        ("not RAR", contents(3000, 8), LeftOutReason::NoSignature),
        ("short", b"text".repeat(3), LeftOutReason::NoSignature),
        ("first", other[0].clone(), LeftOutReason::NoPlace),
        ("inner", other[2].clone(), LeftOutReason::NoPlace),
        ("past", other[20].clone(), LeftOutReason::NoPlace),
        ("end", other.last().unwrap().clone(), LeftOutReason::NoPlace),
        (
            "archive",
            archive(ArchiveVersion::Rar50),
            LeftOutReason::OtherFormat,
        ),
        (
            "old archive",
            archive(ArchiveVersion::Rar40),
            LeftOutReason::OtherFormat,
        ),
        (
            "old volume",
            old.build_volumes(None).unwrap().remove(1),
            LeftOutReason::OtherFormat,
        ),
    ]
}

#[test]
fn a_stray_volume_is_left_out_whenever_it_arrives() {
    let volumes = stored_set(&three_members(), 1000);
    let (alone, alone_ids) = map_pieces(&volumes, &pieces(&volumes, 700));
    let expected = rebuild(&alone, &alone_ids, &volumes);
    for (what, stray, reason) in strays() {
        for at in [0, 3, volumes.len()] {
            let mut given = volumes.clone();
            given.insert(at, stray.clone());
            // Volume by volume in order, so the stray comes first, among them or last; then in shuffled pieces.
            let mut orders = vec![pieces(&given, 700), pieces(&given, 1 << 20)];
            orders.extend((1..6).map(|seed| shuffled(pieces(&given, 170), seed)));
            for (order, offered) in orders.iter().enumerate() {
                let (map, mut ids) = map_pieces(&given, offered);
                let case = format!("{what} at {at}, order {order}");

                assert_eq!(map.stop(), None, "{case}");
                assert_eq!(map.left_out(), [(ids[at], reason)], "{case}");
                assert_eq!(map.position(ids[at]), None, "{case}");
                let unknown = map.place(ids[at], 0, stray.len() as u64);
                assert!(
                    unknown.iter().all(|part| part.place == Place::Unknown),
                    "{case}"
                );
                ids.remove(at);
                assert!(rebuild(&map, &ids, &volumes) == expected, "{case}");
                for (index, id) in ids.iter().enumerate() {
                    assert_eq!(map.position(*id), Some(index as u64), "{case}");
                }
                assert_eq!(map.last_volume(), ids.last().copied(), "{case}");
                assert_eq!(map.members().len(), 3, "{case}");
            }
        }
    }
}

#[test]
fn a_volume_given_twice_is_left_out_once() {
    let mut volumes = stored_set(&three_members(), 1000);
    volumes.push(volumes[2].clone());
    let (map, ids) = map_pieces(&volumes, &pieces(&volumes, 700));

    assert_eq!(map.stop(), None);
    assert_eq!(
        map.left_out(),
        [(*ids.last().unwrap(), LeftOutReason::NoPlace)]
    );
    let set = volumes.len() - 1;
    assert_eq!(rebuild(&map, &ids[..set], &volumes[..set]).len(), 3);
}

#[test]
fn a_volume_damaged_at_its_start_is_taken_in_once_its_bytes_are_right() {
    let volumes = stored_set(&three_members(), 1000);
    let mut damaged = volumes.clone();
    damaged[1][..4].fill(0x55);
    let (mut map, ids) = map_pieces(&damaged, &pieces(&damaged, 700));
    assert_eq!(map.stop(), None);
    assert_eq!(map.left_out(), [(ids[1], LeftOutReason::NoSignature)]);
    assert!(map.lacks_volume());

    map.offer(ids[1], 0, &volumes[1][..8]);
    settle(&mut map, &ids, &volumes);

    assert_eq!(map.left_out(), []);
    assert!(!map.lacks_volume());
    assert_eq!(rebuild(&map, &ids, &volumes).len(), 3);
}

#[test]
fn part_of_a_signature_offered_again_loses_nothing() {
    let volumes = stored_set(&three_members(), 2000);
    for at in 0..8 {
        let mut map = VolumeMap::default();
        let ids: Vec<_> = volumes.iter().map(|_| map.add_volume(None)).collect();
        // No header is whole yet.
        map.offer(ids[0], 0, &volumes[0][..12]);
        let needed = map.needed();

        map.offer(ids[0], at as u64, &volumes[0][at..=at]);

        assert_eq!(map.needed(), needed, "byte {at}");
        settle(&mut map, &ids, &volumes);
        assert_eq!(rebuild(&map, &ids, &volumes).len(), three_members().len());
    }
}

#[test]
fn volumes_without_a_signature_stop_the_map_until_one_has_one() {
    let volumes = stored_set(&three_members(), 1000);
    let mut map = VolumeMap::default();
    let stray = map.add_volume(None);
    map.offer(stray, 0, b"not a RAR volume");
    assert_eq!(map.stop(), Some(StopReason::NoSignature { volume: stray }));
    assert_eq!(map.left_out(), []);

    let first = map.add_volume(None);
    map.offer(first, 0, &volumes[0]);

    assert_eq!(map.stop(), None);
    assert_eq!(map.left_out(), [(stray, LeftOutReason::NoSignature)]);
}

#[test]
fn volumes_of_two_formats_by_turns_change_what_the_set_is_only_so_often() {
    let modern = stored_set(&[(b"new.bin", contents(60_000, 1))], 1000);
    let older = {
        let mut builder = Builder::new(ArchiveVersion::Rar40)
            .store(true)
            .volume_size(Some(1000));
        builder
            .add_bytes(b"old.bin".to_vec(), contents(60_000, 2), None, None)
            .unwrap();
        builder.build_volumes(None).unwrap()
    };
    let mut map = VolumeMap::default();
    let mut changes = 0;
    let mut family = None;
    let (mut new, mut old) = (modern.iter(), older.iter());
    // One more of the one, then two more of the other than it had, and so on.
    'turns: for turn in 0.. {
        for _ in 0..if turn == 0 { 1 } else { 2 } {
            let next = if turn % 2 == 0 {
                new.next()
            } else {
                old.next()
            };
            let Some(volume) = next else { break 'turns };
            let id = map.add_volume(None);
            map.offer(id, 0, volume);
            changes += usize::from(map.family() != family);
            family = map.family();
        }
    }

    assert!((3..=20).contains(&changes), "{changes}");
}

#[test]
fn a_stray_volume_is_told_from_the_one_whose_place_it_takes_wherever_members_end() {
    let others = stored_set(&[(b"other.bin", contents(40_000, 9))], 1500);
    let mut between_members = 0;
    for volume_size in (700..900).step_by(9) {
        let volumes = stored_set(&three_members(), volume_size);
        for at in 1..volumes.len() {
            let mut given = volumes.clone();
            given.insert(0, others[at].clone());
            let (map, ids) = map_pieces(&given, &pieces(&given, 1 << 20));
            let volume = &map.volumes[ids[at + 1].0];
            between_members += usize::from(volume.goes_on_from().is_none());

            assert_eq!(map.stop(), None);
            let expected = [(ids[0], LeftOutReason::NoPlace)];
            assert_eq!(map.left_out(), expected, "{volume_size}, volume {at}");
        }
    }
    assert!(between_members > 0);
}

#[test]
fn two_strays_of_one_set_are_both_left_out() {
    let volumes = stored_set(&three_members(), 1000);
    let others = stored_set(&[(b"other.bin", contents(40_000, 9))], 1500);
    for seed in 0..20 {
        let mut given = others[1..3].to_vec();
        given.extend(volumes.iter().cloned());
        let (map, ids) = map_pieces(&given, &shuffled(pieces(&given, 170), seed));

        assert_eq!(map.stop(), None);
        let left_out: Vec<_> = map.left_out().into_iter().map(|(id, _)| id).collect();
        assert_eq!(left_out, ids[..2], "{seed}");
        assert_eq!(rebuild(&map, &ids[2..], &volumes).len(), 3, "{seed}");
    }
}
