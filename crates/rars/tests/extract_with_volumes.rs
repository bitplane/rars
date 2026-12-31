#![cfg(feature = "write")]

use crate::data;
use crate::sinks;
use data::noise;
use sinks::CollectByName;

use rars::{ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, ParsedFile};
use std::collections::BTreeMap;
use std::io::{Read, Seek, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const VOLUME_SIZE: usize = 4096;

const VERSIONS: [ArchiveVersion; 5] = [
    ArchiveVersion::Rar13,
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

fn cases() -> impl Iterator<Item = (ArchiveVersion, bool)> {
    VERSIONS
        .into_iter()
        .flat_map(|version| [(version, true), (version, false)])
}

type Members = BTreeMap<Vec<u8>, Vec<u8>>;
type Outputs = Arc<Mutex<Members>>;

fn build_set(version: ArchiveVersion, stored: bool) -> (Members, Vec<Vec<u8>>) {
    let mut builder = Builder::new(version)
        .store(stored)
        .volume_size(Some(VOLUME_SIZE));
    let mut expected = BTreeMap::new();
    // Legacy volume writing takes one member, so those sets are one long split.
    let lengths: &[usize] = if version.family() == rars::ArchiveFamily::Rar50Plus {
        &[200, 30_000, 900, 9_000]
    } else {
        &[30_000]
    };
    for (index, &len) in lengths.iter().enumerate() {
        let name = format!("m{index}").into_bytes();
        let data = noise(index as u32, len);
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
        expected.insert(name, data);
    }
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 4, "{version:?}: need many volumes");
    (expected, volumes)
}

fn recording<'a>(
    pulled: &'a mut Vec<usize>,
    mut next: impl FnMut(usize) -> Option<rars::Result<ParsedFile>> + Send + 'a,
) -> impl Iterator<Item = rars::Result<ParsedFile>> + Send + 'a {
    let mut index = 0;
    std::iter::from_fn(move || {
        index += 1;
        pulled.push(index);
        next(index)
    })
}

fn collector() -> (
    Outputs,
    impl FnMut(&rars::ExtractedEntryMeta) -> rars::Result<Box<dyn Write>>,
) {
    let outputs: Outputs = Arc::default();
    let sink = outputs.clone();
    (outputs, move |meta| {
        sink.lock().unwrap().insert(meta.name.clone(), Vec::new());
        Ok(Box::new(CollectByName(sink.clone(), meta.name.clone())) as Box<dyn Write>)
    })
}

#[test]
fn extracts_a_set_pulling_each_later_volume_in_order() {
    for (version, stored) in cases() {
        let (expected, volumes) = build_set(version, stored);
        let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
        let mut pulled = Vec::new();
        let (outputs, open) = collector();

        first
            .extract_with_volumes(
                recording(&mut pulled, |index| {
                    volumes
                        .get(index)
                        .map(|bytes| ArchiveReader::read_owned(bytes.clone()))
                }),
                ArchiveReadOptions::new(),
                open,
            )
            .unwrap();

        assert_eq!(
            *outputs.lock().unwrap(),
            expected,
            "{version:?} stored={stored}"
        );
        // RAR 1.3 to 2.0 volumes have no end block to mark the last, so the iterator ending ends the set.
        let mut wanted: Vec<_> = (1..volumes.len()).collect();
        if matches!(
            version,
            ArchiveVersion::Rar13 | ArchiveVersion::Rar15 | ArchiveVersion::Rar20
        ) {
            wanted.push(volumes.len());
        }
        assert_eq!(pulled, wanted, "{version:?} stored={stored}");
    }
}

struct Retirable {
    data: std::io::Cursor<Vec<u8>>,
    retired: Arc<AtomicBool>,
}

impl Read for Retirable {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.retired.load(Ordering::SeqCst) {
            return Err(std::io::Error::other(
                "volume read after a later one was pulled",
            ));
        }
        self.data.read(buf)
    }
}

impl Seek for Retirable {
    fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
        self.data.seek(from)
    }
}

fn retirable(bytes: &[u8]) -> (ParsedFile, Arc<AtomicBool>) {
    let retired = Arc::new(AtomicBool::new(false));
    let archive = ArchiveReader::read_reader(Retirable {
        data: std::io::Cursor::new(bytes.to_vec()),
        retired: retired.clone(),
    })
    .unwrap();
    (archive, retired)
}

#[test]
fn never_reads_a_volume_again_once_the_next_is_pulled() {
    for (version, stored) in cases() {
        let (expected, volumes) = build_set(version, stored);
        let (first, first_retired) = retirable(&volumes[0]);
        let mut retired = vec![first_retired];
        let mut pulled = Vec::new();
        let (outputs, open) = collector();

        first
            .extract_with_volumes(
                recording(&mut pulled, |index| {
                    retired[index - 1].store(true, Ordering::SeqCst);
                    let (volume, flag) = retirable(volumes.get(index)?);
                    retired.push(flag);
                    Some(Ok(volume))
                }),
                ArchiveReadOptions::new(),
                open,
            )
            .unwrap();

        assert_eq!(
            *outputs.lock().unwrap(),
            expected,
            "{version:?} stored={stored}"
        );
    }
}

fn extract_from_bytes(
    volumes: &[Vec<u8>],
    options: ArchiveReadOptions<'_>,
    mut deliver: impl FnMut(usize, ParsedFile) -> Option<ParsedFile> + Send,
) -> (rars::Result<()>, Vec<usize>) {
    let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
    let mut pulled = Vec::new();
    let (_, open) = collector();
    let result = first.extract_with_volumes(
        recording(&mut pulled, |index| {
            let volume = ArchiveReader::read_owned(volumes.get(index)?.clone()).unwrap();
            deliver(index, volume).map(Ok)
        }),
        options,
        open,
    );
    (result, pulled)
}

#[test]
fn a_write_error_stops_a_stored_split_member_before_its_other_volumes() {
    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // More than a copy reads ahead of its output on one thread.
    let data = noise(1, 6 << 20);
    for version in VERSIONS {
        let mut builder = Builder::new(version)
            .store(true)
            .volume_size(Some(256 << 10));
        builder
            .add_bytes(b"m0".to_vec(), data.clone(), None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
        let mut pulled = Vec::new();
        let error = first
            .extract_with_volumes(
                recording(&mut pulled, |index| {
                    let bytes = volumes.get(index)?;
                    Some(ArchiveReader::read_owned(bytes.clone()))
                }),
                ArchiveReadOptions::new().with_threads(1),
                |_| Ok(Box::new(Full) as Box<dyn Write>),
            )
            .unwrap_err();
        assert!(
            matches!(error.root_cause(), rars::Error::Io(io) if io.kind == std::io::ErrorKind::StorageFull),
            "{version:?}: {error:?}"
        );
        assert!(
            pulled.len() < volumes.len() / 2,
            "{version:?}: asked for {} of {}",
            pulled.len(),
            volumes.len()
        );
    }
}

#[test]
fn volumes_ending_early_abort_the_set() {
    for (version, stored) in cases() {
        let (_, volumes) = build_set(version, stored);
        let (result, pulled) =
            extract_from_bytes(&volumes, ArchiveReadOptions::new(), |index, volume| {
                (index != 2).then_some(volume)
            });

        assert!(result.is_err(), "{version:?} stored={stored}");
        assert_eq!(pulled, [1, 2], "{version:?} stored={stored}");
    }
}

#[test]
fn cancelling_while_waiting_for_a_volume_stops_before_the_next() {
    for (version, stored) in cases() {
        let (_, volumes) = build_set(version, stored);
        let token = rars::ReadCancellation::new();
        let mut options = ArchiveReadOptions::new();
        options.cancellation = Some(&token);
        let (result, pulled) = extract_from_bytes(&volumes, options, |index, volume| {
            if index == 2 {
                token.cancel();
            }
            Some(volume)
        });

        assert_eq!(
            result.unwrap_err().kind(),
            rars::ErrorKind::Cancelled,
            "{version:?} stored={stored}"
        );
        assert_eq!(pulled, [1, 2], "{version:?} stored={stored}");
    }
}

fn fixture(path: &str) -> ParsedFile {
    ArchiveReader::read_path(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(path),
    )
    .unwrap()
}

#[test]
fn extracts_sets_made_by_rar_without_pulling_past_the_last_volume() {
    let sets: [&[&str]; 2] = [
        &[
            "rar50/multivol.part1.rar",
            "rar50/multivol.part2.rar",
            "rar50/multivol.part3.rar",
        ],
        &[
            "rar15_40/rar300/compressed_multivol_prng_rar300.rar",
            "rar15_40/rar300/compressed_multivol_prng_rar300.r00",
            "rar15_40/rar300/compressed_multivol_prng_rar300.r01",
            "rar15_40/rar300/compressed_multivol_prng_rar300.r02",
            "rar15_40/rar300/compressed_multivol_prng_rar300.r03",
        ],
    ];
    for set in sets {
        let volumes: Vec<_> = set.iter().map(|path| fixture(path)).collect();
        let (expected, open) = collector();
        rars::extract_volumes_to(&volumes, None, open).unwrap();
        let (outputs, open) = collector();
        let mut pulled = Vec::new();

        volumes[0]
            .extract_with_volumes(
                recording(&mut pulled, |index| volumes.get(index).cloned().map(Ok)),
                ArchiveReadOptions::new(),
                open,
            )
            .unwrap();

        assert_eq!(
            *outputs.lock().unwrap(),
            *expected.lock().unwrap(),
            "{}",
            set[0]
        );
        assert_eq!(pulled, (1..volumes.len()).collect::<Vec<_>>(), "{}", set[0]);
    }
}

#[test]
fn waits_for_volumes_delivered_by_another_thread() {
    for (version, stored) in cases() {
        let (expected, volumes) = build_set(version, stored);
        let (send, receive) = std::sync::mpsc::channel();
        let feeder = {
            let volumes = volumes.clone();
            std::thread::spawn(move || {
                for bytes in &volumes[1..] {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    send.send(bytes.clone()).unwrap();
                }
            })
        };
        let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
        let (outputs, open) = collector();

        first
            .extract_with_volumes(
                receive.into_iter().map(ArchiveReader::read_owned),
                ArchiveReadOptions::new(),
                open,
            )
            .unwrap();
        feeder.join().unwrap();

        assert_eq!(
            *outputs.lock().unwrap(),
            expected,
            "{version:?} stored={stored}"
        );
    }
}

#[test]
fn refuses_a_rar5_volume_out_of_order() {
    let (_, volumes) = build_set(ArchiveVersion::Rar50, true);
    let (result, pulled) =
        extract_from_bytes(&volumes, ArchiveReadOptions::new(), |index, volume| {
            if index == 2 {
                Some(ArchiveReader::read_owned(volumes[3].clone()).unwrap())
            } else {
                Some(volume)
            }
        });

    assert!(
        matches!(&result, Err(error @ rars::Error::InVolume { index: 2, .. })
            if error.root_cause() == &rars::Error::VolumeOutOfOrder),
        "{result:?}"
    );
    assert_eq!(pulled, [1, 2]);
}

#[test]
fn reads_rar3_end_block_volume_numbers_and_refuses_a_volume_out_of_order() {
    // rars writes the end block RAR 3.93 does, with each volume's number.
    let (expected, volumes) = build_set(ArchiveVersion::Rar29, true);
    let last = ArchiveReader::read_owned(volumes[3].clone()).unwrap();
    let rars::ParsedFile::Rar15To40(archive) = &last else {
        panic!("a RAR 2.9 volume");
    };
    assert_eq!(archive.end_volume_number(), Some(3));

    let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
    let (outputs, open) = collector();
    first
        .extract_with_volumes(
            volumes[1..]
                .iter()
                .map(|volume| ArchiveReader::read_owned(volume.clone())),
            ArchiveReadOptions::new(),
            open,
        )
        .unwrap();
    assert_eq!(*outputs.lock().unwrap(), expected);

    let (result, pulled) =
        extract_from_bytes(&volumes, ArchiveReadOptions::new(), |index, volume| {
            if index == 2 {
                Some(ArchiveReader::read_owned(volumes[3].clone()).unwrap())
            } else {
                Some(volume)
            }
        });
    assert!(
        matches!(&result, Err(error @ rars::Error::InVolume { index: 2, .. })
            if error.root_cause() == &rars::Error::VolumeOutOfOrder),
        "{result:?}"
    );
    assert_eq!(pulled, [1, 2]);
}

#[test]
fn a_set_given_whole_reports_a_swapped_volume_from_every_reader() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let (_, volumes) = build_set(version, true);
        let mut archives: Vec<ParsedFile> = volumes
            .iter()
            .map(|volume| ArchiveReader::read_owned(volume.clone()).unwrap())
            .collect();
        archives.swap(1, 2);
        let out_of_order = |result: rars::Result<()>| {
            assert!(
                matches!(&result, Err(error @ rars::Error::InVolume { index: 1, .. })
                    if error.root_cause() == &rars::Error::VolumeOutOfOrder),
                "{version:?}: {result:?}"
            );
        };
        out_of_order(rars::volume_members(&archives).map(drop));
        let (_, open) = collector();
        out_of_order(rars::extract_volumes_to(&archives, None, open));
        out_of_order(rars::test_volumes_with_options(
            &archives,
            ArchiveReadOptions::new(),
        ));
        out_of_order(rars::read_volume_member_at(&archives, 0, None).map(drop));
    }
}

#[test]
fn volumes_without_a_recorded_number_cannot_be_reported_out_of_order() {
    for version in [ArchiveVersion::Rar13, ArchiveVersion::Rar20] {
        let (_, volumes) = build_set(version, true);
        let (result, _) =
            extract_from_bytes(&volumes, ArchiveReadOptions::new(), |index, volume| {
                if index == 2 {
                    Some(ArchiveReader::read_owned(volumes[3].clone()).unwrap())
                } else {
                    Some(volume)
                }
            });
        let error = result.expect_err("a swapped set fails somewhere");
        assert_ne!(
            error.root_cause(),
            &rars::Error::VolumeOutOfOrder,
            "{version:?}"
        );
        assert_eq!(
            error.kind(),
            rars::ErrorKind::ChecksumMismatch,
            "{version:?}: {error:?}"
        );
    }
}

#[test]
fn a_missing_volume_is_reported_the_same_inside_and_between_members() {
    let (_, volumes) = build_set(ArchiveVersion::Rar50, true);
    for missing in 1..volumes.len() {
        let (result, _) =
            extract_from_bytes(&volumes, ArchiveReadOptions::new(), |index, volume| {
                (index != missing).then_some(volume)
            });
        assert!(
            matches!(&result, Err(error @ rars::Error::InVolume { index, .. })
                if *index == missing && error.root_cause() == &rars::Error::MissingVolume),
            "volume {missing}: {result:?}"
        );
    }
}

#[test]
fn a_later_volume_whose_headers_cannot_be_read_is_named() {
    for version in VERSIONS {
        let (_, volumes) = build_set(version, true);
        let mut damages = vec![volumes[2][..10].to_vec()];
        // Past the marker, in the first header's checksum, where 1.3 records none.
        if version != ArchiveVersion::Rar13 {
            let mut flipped = volumes[2].clone();
            flipped[8] ^= 0xff;
            damages.push(flipped);
        }
        for damaged in damages {
            let unreadable = ArchiveReader::read_owned(damaged.clone()).unwrap_err();
            let first = ArchiveReader::read_owned(volumes[0].clone()).unwrap();
            let later = volumes[1..].iter().enumerate().map(|(index, volume)| {
                ArchiveReader::read_owned(if index == 1 { &damaged } else { volume }.clone())
            });
            let (_, open) = collector();
            let error = first
                .extract_with_volumes(later, ArchiveReadOptions::new(), open)
                .unwrap_err();
            assert_eq!(error.volume_index(), Some(2), "{version:?}: {error}");
            assert_eq!(error.root_cause(), unreadable.root_cause(), "{version:?}");
            assert!(error.to_string().starts_with("in volume 3: "), "{error}");
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn rar3_volumes_rars_writes_record_their_numbers() {
    // Each volume's number, after checking its end block's data CRC covers
    // every byte before the block, as RAR 3.93's does.
    let numbers = |volumes: &[Vec<u8>], password: Option<&[u8]>| -> Vec<Option<u16>> {
        volumes
            .iter()
            .map(|volume| {
                let archive =
                    rars::rar15_40::Archive::parse_with_password(volume, password).unwrap();
                let Some(rars::rar15_40::Block::End(end)) = archive.blocks.last() else {
                    panic!("the volume ends in its end block");
                };
                assert_eq!(end.data_crc.is_some(), end.volume_number.is_some());
                if let Some(crc) = end.data_crc {
                    assert_eq!(crc, rars::crc32::crc32(&volume[..end.block.offset]));
                }
                end.volume_number
            })
            .collect()
    };
    // Stored sets go through the streaming packer, compressed ones through the
    // in-memory split, and header encryption has its own path.
    for stored in [true, false] {
        let (_, volumes) = build_set(ArchiveVersion::Rar29, stored);
        let expected: Vec<_> = (0..volumes.len() as u16).map(Some).collect();
        assert_eq!(numbers(&volumes, None), expected, "stored={stored}");
    }
    for stored in [true, false] {
        let mut builder = Builder::new(ArchiveVersion::Rar30)
            .store(stored)
            .password(Some(b"pw".to_vec()))
            .header_encryption(true)
            .volume_size(Some(VOLUME_SIZE));
        builder
            .add_bytes(b"m".to_vec(), noise(7, 30_000), None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        let expected: Vec<_> = (0..volumes.len() as u16).map(Some).collect();
        assert_eq!(
            numbers(&volumes, Some(b"pw")),
            expected,
            "encrypted stored={stored}"
        );
    }

    // A single archive closes with the plain block, as RAR 3.93's do.
    let mut single = Vec::new();
    let mut builder = Builder::new(ArchiveVersion::Rar29);
    builder
        .add_bytes(b"m".to_vec(), noise(7, 3_000), None, None)
        .unwrap();
    builder
        .write_to(&mut single, &rars::WriterResources::default(), None)
        .unwrap();
    assert_eq!(numbers(&[single], None), [None]);
}

#[test]
fn completion_releases_prefetched_volumes_after_the_split_member() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let data = noise(7, 30_000);
        let mut builder = Builder::new(version)
            .store(true)
            .volume_size(Some(VOLUME_SIZE));
        builder
            .add_bytes(b"split".to_vec(), data.clone(), None, None)
            .unwrap();
        let bytes = builder.build_volumes(None).unwrap();
        let last = bytes.len() - 1;
        assert!(last >= 2);
        let (archives, retired): (Vec<_>, Vec<_>) = bytes
            .iter()
            .enumerate()
            .map(|(index, bytes)| {
                let (mut archive, retired) = retirable(bytes);
                if index != last {
                    // Stdin volumes carry the unpacked size only in the final header.
                    match &mut archive {
                        ParsedFile::Rar15To40(volume) => {
                            for block in &mut volume.blocks {
                                if let rars::rar15_40::Block::File(file) = block {
                                    file.block.flags |= 0x0100;
                                    file.unp_size = u64::MAX;
                                    assert_eq!(file.known_unp_size(), None);
                                }
                            }
                        }
                        ParsedFile::Rar50Plus(volume) => {
                            for block in &mut volume.blocks {
                                if let rars::rar50::Block::File(file) = block {
                                    file.file_flags |= 0x0008;
                                    assert_eq!(file.known_unpacked_size(), None);
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                (archive, retired)
            })
            .unzip();
        let completed = Mutex::new(Vec::new());
        let (outputs, open) = collector();
        archives[0]
            .extract_with_volumes_and_completion(
                archives[1..].iter().map(|archive| {
                    assert!(completed.lock().unwrap().is_empty());
                    Ok(archive.clone())
                }),
                ArchiveReadOptions::new().with_max_total_output_bytes(data.len() as u64),
                open,
                |index| {
                    retired[index].store(true, Ordering::SeqCst);
                    completed.lock().unwrap().push(index);
                },
            )
            .unwrap();
        assert_eq!(outputs.lock().unwrap()[b"split".as_slice()], data);
        assert_eq!(
            completed.into_inner().unwrap(),
            (0..archives.len()).collect::<Vec<_>>()
        );
    }
}

fn stored_split_on_disk(
    version: ArchiveVersion,
    root: &std::path::Path,
) -> (Vec<u8>, Vec<std::path::PathBuf>, Vec<std::path::PathBuf>) {
    let data = noise(66, (14 << 20) + 4321);
    let mut builder = Builder::new(version)
        .store(true)
        .volume_size(Some((3 << 20) + 777));
    builder
        .add_bytes(b"stored".to_vec(), data.clone(), None, None)
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() > 3, "{version:?}: need several volumes");
    let write = |name: &str, volumes: &[Vec<u8>]| -> Vec<std::path::PathBuf> {
        volumes
            .iter()
            .enumerate()
            .map(|(index, bytes)| {
                let path = root.join(format!("{name}.{index:02}"));
                std::fs::write(&path, bytes).unwrap();
                path
            })
            .collect()
    };
    let intact = write("intact", &volumes);
    let mut corrupt = volumes.clone();
    let middle = &mut corrupt[volumes.len() / 2];
    let probe = &data[7 << 20..(7 << 20) + 64];
    let start = middle
        .windows(probe.len())
        .position(|window| window == probe)
        .expect("the middle volume holds the member's middle");
    middle[start + 10] ^= 0x40;
    (data, intact, write("corrupt", &corrupt))
}

fn extract_paths(paths: &[std::path::PathBuf], threads: usize) -> (Members, Option<String>) {
    let volumes: Vec<ParsedFile> = paths
        .iter()
        .map(|path| ArchiveReader::read_path(path).unwrap())
        .collect();
    let outputs: Outputs = Arc::default();
    let result = volumes[0].extract_with_volumes_and_completion(
        volumes[1..].iter().cloned().map(Ok),
        ArchiveReadOptions::default().with_threads(threads),
        |meta| Ok(Box::new(CollectByName(outputs.clone(), meta.name.clone())) as Box<dyn Write>),
        |_| {},
    );
    let members = std::mem::take(&mut *outputs.lock().unwrap());
    (members, result.err().map(|error| error.to_string()))
}

#[test]
fn stored_split_members_on_disk_give_one_output_and_verdict_at_any_thread_count() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let root = crate::scratch::case(&format!("stored-split-threads-{version:?}"));
        let (data, intact, corrupt) = stored_split_on_disk(version, &root);
        let mut verdicts = Vec::new();
        for threads in [1, 2, 8] {
            let (members, error) = extract_paths(&intact, threads);
            assert_eq!(error, None, "{version:?} threads {threads}");
            assert!(
                members[&b"stored".to_vec()] == data,
                "{version:?} threads {threads}"
            );
            let (members, error) = extract_paths(&corrupt, threads);
            let error = error.unwrap_or_else(|| panic!("{version:?} threads {threads}: no error"));
            assert!(
                error.contains("checksum mismatch"),
                "{version:?} threads {threads}: {error}"
            );
            verdicts.push((members, error));
        }
        assert!(
            verdicts.windows(2).all(|pair| pair[0] == pair[1]),
            "{version:?}: outputs or verdicts differ across thread counts"
        );
    }
}
