#![cfg(feature = "write")]

//! Volume sets written from stdin (`rar a -v... -si`): every fragment but
//! the last says its member's size is unknown, and the last says what it is.
//! The sets here are built by our writer and patched to match.

use crate::data;
use crate::reading;
use crate::sinks;
use crate::vint;
use data::xorshift;
use sinks::{CollectLast, Outputs};
use vint::{read_vint, vint};

use rars::{Archive, ArchiveVersion, Builder, ExtractedEntryMeta, Input, MissingPart, ReadOptions};
use std::io::Write;
use std::sync::{Arc, Mutex};

const NAME: &[u8] = b"data.txt";

/// One member split across every volume of the set.
pub(crate) fn build_set(version: ArchiveVersion, stored: bool, data: &[u8]) -> Vec<Vec<u8>> {
    let mut builder = Builder::new(version).store(stored).volume_size(Some(4096));
    builder
        .add_bytes(NAME.to_vec(), data.to_vec(), None, None)
        .unwrap();
    let volumes = builder.build_volumes(None).unwrap();
    assert!(volumes.len() >= 3, "{version:?}: need a middle volume");
    volumes
}

/// What each patch does to a volume's one file header.
#[derive(Clone, Copy)]
enum Size {
    Unknown,
    Known(u64),
}

fn set_size(volume: &mut Vec<u8>, size: Size) {
    let archive = Archive::open(volume.clone()).unwrap();
    if let Some(archive) = archive.as_rar15_40() {
        set_rar4_size(volume, only(archive.files()), size);
    } else {
        let archive = archive.as_rar50().unwrap();
        set_rar5_size(volume, only(archive.files()).block.offset, size);
    }
}

fn only<T>(mut files: impl Iterator<Item = T>) -> T {
    let file = files.next().unwrap();
    assert!(files.next().is_none());
    file
}

const FHD_LARGE: u16 = 0x0100;
const FLAGS_AT: usize = 3;
const HEAD_SIZE_AT: usize = 5;
const UNP_SIZE_AT: usize = 11;
const FILE_CRC_AT: usize = 16;
const HIGH_SIZES_AT: usize = 32;

/// RAR 4 marks an unknown size with all ones in both size words.
fn set_rar4_size(volume: &mut Vec<u8>, file: &rars::rar15_40::FileHeader, size: Size) {
    let start = file.block.offset;
    let mut head_size = usize::from(file.block.head_size);
    if file.block.flags & FHD_LARGE == 0 {
        let high_pack = u32::try_from(file.pack_size >> 32).unwrap();
        let at = start + HIGH_SIZES_AT;
        volume.splice(at..at, high_pack.to_le_bytes().into_iter().chain([0; 4]));
        head_size += 8;
        let flags = file.block.flags | FHD_LARGE;
        volume[start + FLAGS_AT..start + FLAGS_AT + 2].copy_from_slice(&flags.to_le_bytes());
        volume[start + HEAD_SIZE_AT..start + HEAD_SIZE_AT + 2]
            .copy_from_slice(&u16::try_from(head_size).unwrap().to_le_bytes());
    }
    let unp_size = match size {
        Size::Unknown => u64::MAX,
        Size::Known(size) => size,
    };
    volume[start + UNP_SIZE_AT..start + UNP_SIZE_AT + 4]
        .copy_from_slice(&(unp_size as u32).to_le_bytes());
    let high_unp = start + HIGH_SIZES_AT + 4;
    volume[high_unp..high_unp + 4].copy_from_slice(&((unp_size >> 32) as u32).to_le_bytes());
    reseal_rar4(volume, start, head_size);
}

fn reseal_rar4(volume: &mut [u8], start: usize, head_size: usize) {
    let crc = rars::crc32::crc32(&volume[start + 2..start + head_size]) as u16;
    volume[start..start + 2].copy_from_slice(&crc.to_le_bytes());
}

const HFL_EXTRA: u64 = 0x01;
const HFL_DATA: u64 = 0x02;
const FHFL_MTIME: u64 = 0x02;
const FHFL_CRC32: u64 = 0x04;
const FHFL_UNP_SIZE_UNKNOWN: u64 = 0x08;
/// What RAR writes in the size field it marks unknown.
const RAR5_UNKNOWN_SIZE: u64 = 0x7fff_ffff_7fff_ffff;

/// RAR 5 marks an unknown size with a file flag.
fn set_rar5_size(volume: &mut Vec<u8>, start: usize, size: Size) {
    edit_rar5_header(volume, start, |body, flags_at| {
        let mut at = flags_at;
        let flags = read_vint(body, &mut at);
        read_vint(body, &mut at);
        let (flags, unp_size) = match size {
            Size::Unknown => (flags | FHFL_UNP_SIZE_UNKNOWN, RAR5_UNKNOWN_SIZE),
            Size::Known(size) => (flags & !FHFL_UNP_SIZE_UNKNOWN, size),
        };
        body.splice(flags_at..at, [vint(flags), vint(unp_size)].concat());
    });
}

fn edit_rar5_header(volume: &mut Vec<u8>, start: usize, edit: impl FnOnce(&mut Vec<u8>, usize)) {
    let mut at = start + 4;
    let head_size = read_vint(volume, &mut at) as usize;
    let end = at + head_size;
    let mut body = volume[at..end].to_vec();
    let mut at = 0;
    read_vint(&body, &mut at);
    let flags = read_vint(&body, &mut at);
    for size in [HFL_EXTRA, HFL_DATA] {
        if flags & size != 0 {
            read_vint(&body, &mut at);
        }
    }
    edit(&mut body, at);
    let header = [vint(body.len() as u64), body].concat();
    let crc = rars::crc32::crc32(&header).to_le_bytes();
    volume.splice(start..end, [&crc[..], &header].concat());
}

fn edit_rar5_crc(
    volume: &mut Vec<u8>,
    start: usize,
    edit: impl FnOnce(&mut Vec<u8>, usize, usize),
) {
    edit_rar5_header(volume, start, |body, flags_at| {
        let mut at = flags_at;
        let flags = read_vint(body, &mut at);
        read_vint(body, &mut at); // unpacked size
        read_vint(body, &mut at); // attributes
        if flags & FHFL_MTIME != 0 {
            at += 4;
        }
        assert_ne!(flags & FHFL_CRC32, 0);
        edit(body, flags_at, at);
    });
}

pub(crate) fn remove_rar5_crc(volume: &mut Vec<u8>, start: usize) {
    edit_rar5_crc(volume, start, |body, flags_at, at| {
        body.drain(at..at + 4);
        body[flags_at] &= !(FHFL_CRC32 as u8);
    });
}

/// Patches the set as `rar -si` writes it: every fragment that runs on has
/// an unknown size.
pub(crate) fn from_stdin(mut volumes: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let last = volumes.len() - 1;
    for volume in &mut volumes[..last] {
        set_size(volume, Size::Unknown);
    }
    volumes
}

fn extract(archive: &Archive<'_>) -> rars::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let outputs: Outputs = Arc::default();
    archive.extract_to(reading::writers(collect_into(&outputs)))?;
    let outputs = outputs.lock().unwrap().clone();
    Ok(outputs)
}

fn collect_into(
    outputs: &Outputs,
) -> impl FnMut(&ExtractedEntryMeta) -> rars::Result<Box<dyn Write>> {
    let sink = outputs.clone();
    move |meta| {
        sink.lock().unwrap().push((meta.name.clone(), Vec::new()));
        Ok(Box::new(CollectLast(sink.clone())))
    }
}

fn incomplete(archive: &Archive<'_>) -> Vec<(Vec<u8>, usize, MissingPart)> {
    let incomplete = archive.incomplete_members().unwrap().iter();
    incomplete
        .map(|member| (member.name.clone(), member.volume, member.missing))
        .collect()
}

fn leave_out_incomplete(volumes: &[Vec<u8>]) -> Archive<'static> {
    let options = ReadOptions::new().leave_out_incomplete(true);
    Archive::open_with_options(volumes, options).unwrap()
}

pub(crate) fn cases() -> impl Iterator<Item = (ArchiveVersion, bool)> {
    [ArchiveVersion::Rar29, ArchiveVersion::Rar50]
        .into_iter()
        .flat_map(|version| [true, false].map(|stored| (version, stored)))
}

#[test]
fn a_set_written_from_stdin_is_complete() {
    let data = xorshift(30_000, 0x9e37_79b9);
    for (version, stored) in cases() {
        let case = format!("{version:?} stored={stored}");
        let volumes = from_stdin(build_set(version, stored, &data));
        let archive = leave_out_incomplete(&volumes);

        assert_eq!(incomplete(&archive), [], "{case}");
        let extracted = extract(&archive).unwrap_or_else(|error| panic!("{case}: {error}"));
        assert_eq!(extracted, [(NAME.to_vec(), data.clone())], "{case}");
        archive
            .test()
            .unwrap_or_else(|error| panic!("{case}: {error}"));
    }
}

#[test]
fn a_set_from_stdin_missing_its_last_volume_is_still_incomplete() {
    let data = xorshift(30_000, 0x9e37_79b9);
    for (version, stored) in cases() {
        let case = format!("{version:?} stored={stored}");
        let volumes = from_stdin(build_set(version, stored, &data));
        let reported = incomplete(&leave_out_incomplete(&volumes[..volumes.len() - 1]));
        assert_eq!(reported, [(NAME.to_vec(), 0, MissingPart::End)], "{case}");
    }
}

fn broken_before_last(volumes: &[Vec<u8>]) -> Vec<(Vec<u8>, usize, MissingPart)> {
    let last = volumes.len() - 1;
    vec![
        (NAME.to_vec(), 0, MissingPart::End),
        (NAME.to_vec(), last, MissingPart::Start),
    ]
}

#[test]
fn a_known_size_that_changes_still_breaks_the_set() {
    let data = xorshift(30_000, 0x9e37_79b9);
    let wrong = Size::Known(data.len() as u64 + 1);
    for (version, stored) in cases() {
        let case = format!("{version:?} stored={stored}");
        let mut sized = build_set(version, stored, &data);
        let last = sized.len() - 1;
        set_size(&mut sized[last], wrong);

        // Every fragment states its size and the last one disagrees.
        // From stdin, a middle fragment states one size and the last another.
        let mut from_stdin = from_stdin(build_set(version, stored, &data));
        set_size(&mut from_stdin[1], Size::Known(data.len() as u64));
        set_size(&mut from_stdin[last], wrong);

        for (variant, volumes) in [("sized", sized), ("from stdin", from_stdin)] {
            let case = format!("{case} {variant}");
            let reported = incomplete(&leave_out_incomplete(&volumes));
            assert_eq!(reported, broken_before_last(&volumes), "{case}");

            assert!(
                extract(&Archive::open(volumes).unwrap()).is_err(),
                "{case}: the reader took the changed size"
            );
        }
    }
}

/// Issues #582 and #602: a member whose first part doesn't record its size
/// is decoded as its volumes arrive, so a caller asked for each volume in
/// turn, as `unrars -vp` asks, sees output before the last one, as with a
/// known size. An encrypted stored member still fetches them all first: only
/// its size tells its data from the cipher padding. So does a compressed
/// RAR 2.0 one, whose stream has no end-of-file marker to stop at.
#[test]
fn a_set_from_stdin_is_decoded_as_its_volumes_arrive() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Past the size at which output goes out a chunk at a time, and
    // compressible, so that it isn't stored instead, but not so much that it
    // packs into the megabyte a RAR 1.5-4 decoder reads ahead.
    let data: Vec<u8> = xorshift(3 << 20, 0x9e37_79b9)
        .into_iter()
        .enumerate()
        .map(|(at, byte)| if at % 2 == 0 { byte } else { b"text "[at % 5] })
        .collect();
    let password = b"secret".as_slice();
    let rar20 = [
        (ArchiveVersion::Rar20, true, None),
        (ArchiveVersion::Rar20, false, None),
    ];
    for (version, stored, password) in [ArchiveVersion::Rar29, ArchiveVersion::Rar50]
        .into_iter()
        .flat_map(|version| {
            [
                (version, true, None),
                (version, false, None),
                (version, false, Some(password)),
                (version, true, Some(password)),
            ]
        })
        // The encrypted cases need the `encryption` feature; leave them out
        // of a build that only enables `write`, so the unencrypted runs below
        // still test that a member is decoded as its volumes arrive.
        .chain(rar20)
        .filter(|&(_, _, with_password)| with_password.is_none() || cfg!(feature = "encryption"))
    {
        let case = format!(
            "{version:?} stored={stored} encrypted={}",
            password.is_some()
        );
        // Level 1 packs the noise no tighter and writes the set fastest.
        let mut builder = Builder::new(version)
            .store(stored)
            .compression_level(Some(1))
            .password(password.map(<[u8]>::to_vec))
            .volume_size(Some(128 << 10));
        builder
            .add_bytes(NAME.to_vec(), data.clone(), None, None)
            .unwrap();
        let volumes = from_stdin(builder.build_volumes(None).unwrap());
        assert!(volumes.len() >= 4, "{case}");

        let written = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&written);
        // How much was written by the time each later volume was asked for.
        let asked = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&asked);
        let count = volumes.len() - 1;
        let later: Vec<_> = volumes[1..].iter().cloned().map(Input::from).collect();
        let later = later.into_iter().map(move |volume| {
            // A caller asked for the last volume waits a while for it, as a
            // person at a prompt does, which gives output written on another
            // thread time to arrive.
            let start = std::time::Instant::now();
            let mut record = record.lock().unwrap();
            while record.len() + 1 == count
                && seen.load(Ordering::Relaxed) == 0
                && start.elapsed() < std::time::Duration::from_secs(1)
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            record.push(seen.load(Ordering::Relaxed));
            Ok(volume)
        });
        let output = Arc::new(Mutex::new(Vec::new()));
        // On one thread the decoder writes as it goes. With more, the
        // compressed member's output reaches the writer in larger pieces,
        // later, as it does for a member whose size is known.
        let options = reading::password(password).threads(1);
        Archive::open_with_options(volumes[0].clone(), options)
            .unwrap()
            .arriving(later)
            .extract_to(reading::writers(|_| {
                struct Counted(Arc<AtomicUsize>, Arc<Mutex<Vec<u8>>>);
                impl Write for Counted {
                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                        self.0.fetch_add(buf.len(), Ordering::Relaxed);
                        self.1.lock().unwrap().extend_from_slice(buf);
                        Ok(buf.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                Ok(Box::new(Counted(Arc::clone(&written), Arc::clone(&output))))
            }))
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert!(*output.lock().unwrap() == data, "{case}");
        let asked = asked.lock().unwrap();
        assert_eq!(asked.len(), volumes.len() - 1, "{case}");
        let lazy = if stored {
            password.is_none()
        } else {
            version != ArchiveVersion::Rar20
        };
        assert_eq!(*asked.last().unwrap() > 0, lazy, "{case}: {asked:?}");
    }
}

fn compressible(len: usize) -> Vec<u8> {
    data::half_noise(len, 0x9e37_79b9, b"text ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checksum {
    Right,
    Wrong,
    Missing,
}

fn set_checksum(volumes: &mut [Vec<u8>], checksum: Checksum) {
    let last = volumes.len() - 1;
    for (index, volume) in volumes.iter_mut().enumerate() {
        if checksum == Checksum::Right || checksum == Checksum::Wrong && index != last {
            continue;
        }
        let archive = Archive::open(volume.clone()).unwrap();
        if let Some(archive) = archive.as_rar15_40() {
            if checksum == Checksum::Wrong {
                let block = &only(archive.files()).block;
                volume[block.offset + FILE_CRC_AT] ^= 1;
                reseal_rar4(volume, block.offset, usize::from(block.head_size));
            }
            continue;
        }
        let start = only(archive.as_rar50().unwrap().files()).block.offset;
        if checksum == Checksum::Wrong {
            edit_rar5_crc(volume, start, |body, _, at| body[at] ^= 1);
        } else {
            remove_rar5_crc(volume, start);
        }
    }
}

fn weigh(
    volumes: &[Vec<u8>],
    checksum: Checksum,
    options: &ReadOptions<'_>,
) -> (Option<rars::Error>, Vec<u8>) {
    let mut volumes = volumes.to_vec();
    set_checksum(&mut volumes, checksum);
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&written);
    let result = Archive::open(volumes)
        .unwrap()
        .with(|_| options.clone())
        .extract_to(reading::writers(move |_| {
            Ok(Box::new(sinks::SyncCapture(Arc::clone(&sink))))
        }));
    let written = written.lock().unwrap().clone();
    (result.err(), written)
}

fn root(error: Option<rars::Error>) -> Option<rars::Error> {
    error.map(|error| error.root_cause().clone())
}

/// Issues #582 and #602: decoded as its volumes arrive, a member from stdin
/// is still weighed as one that every volume gives the size of.
#[test]
fn a_set_from_stdin_that_ends_before_its_size_is_weighed_as_any_other() {
    let data = compressible(30_000);
    let declared = data.len() as u64 + 1;
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut sized = build_set(version, false, &data);
        for volume in &mut sized {
            set_size(volume, Size::Known(declared));
        }
        let unsized_ = from_stdin(sized.clone());
        for checksum in [Checksum::Right, Checksum::Wrong, Checksum::Missing] {
            if checksum == Checksum::Missing && version == ArchiveVersion::Rar29 {
                continue;
            }
            for strict in [false, true] {
                let case = format!("{version:?} {checksum:?} strict={strict}");
                let options = ReadOptions::new().strict_member_sizes(strict);
                let (error, written) = weigh(&unsized_, checksum, &options);
                assert_eq!(written, data, "{case}");
                let error = root(error);
                assert_eq!(error, root(weigh(&sized, checksum, &options).0), "{case}");
                let ended_early = rars::Error::MemberEndedEarly {
                    declared,
                    decoded: data.len() as u64,
                };
                match checksum {
                    Checksum::Right if strict => assert_eq!(error, Some(ended_early), "{case}"),
                    Checksum::Right => assert_eq!(error, None, "{case}"),
                    _ => assert!(error.is_some_and(|error| error != ended_early), "{case}"),
                }
            }
        }
    }
}

#[test]
fn a_set_from_stdin_that_goes_on_past_its_size_is_not_said_to_be_cut_to_it() {
    let data = compressible(30_000);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut volumes = from_stdin(build_set(version, false, &data));
        let last = volumes.len() - 1;
        set_size(&mut volumes[last], Size::Known(data.len() as u64 - 1));
        for salvage in [false, true] {
            let case = format!("{version:?} salvage={salvage}");
            let options = ReadOptions::new().salvage(salvage);
            for checksum in [Checksum::Right, Checksum::Missing] {
                let (error, written) = weigh(&volumes, checksum, &options);
                assert_eq!(written, data, "{case}");
                let error = root(error);
                assert!(
                    matches!(error, Some(rars::Error::InvalidHeader(_))),
                    "{case} {checksum:?}: {error:?}"
                );
            }
            let error = root(weigh(&volumes, Checksum::Wrong, &options).0);
            assert!(
                matches!(
                    error,
                    Some(rars::Error::ChecksumMismatch(
                        rars::ChecksumDetail::Crc32 { .. }
                    ))
                ),
                "{case}: {error:?}"
            );
        }
    }
}

#[test]
fn a_stored_set_from_stdin_must_be_as_long_as_its_last_part_says() {
    let data = xorshift(30_000, 0x9e37_79b9);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let right = from_stdin(build_set(version, true, &data));
        let error = root(weigh(&right, Checksum::Wrong, &ReadOptions::new()).0);
        assert!(
            matches!(
                error,
                Some(rars::Error::ChecksumMismatch(
                    rars::ChecksumDetail::Crc32 { .. }
                ))
            ),
            "{version:?}: {error:?}"
        );
        for wrong in [data.len() as u64 - 1, data.len() as u64 + 1] {
            for strict in [false, true] {
                let case = format!("{version:?} size={wrong} strict={strict}");
                let mut volumes = right.clone();
                let last = volumes.len() - 1;
                set_size(&mut volumes[last], Size::Known(wrong));
                let options = ReadOptions::new().strict_member_sizes(strict);
                // Damage in a volume is no reason for headers to disagree.
                let mut damaged = volumes.clone();
                let middle = damaged[1].len() / 2;
                damaged[1][middle] ^= 1;
                for volumes in [volumes, damaged] {
                    let error = root(weigh(&volumes, Checksum::Right, &options).0);
                    assert!(
                        matches!(error, Some(rars::Error::InvalidHeader(_))),
                        "{case}: {error:?}"
                    );
                }
            }
        }
    }
}

/// Damage can end a stream early, which says nothing about the size.
#[test]
fn a_damaged_set_from_stdin_is_never_taken_for_one_of_a_wrong_size() {
    let data = compressible(20_000);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let whole = from_stdin(build_set(version, false, &data));
        let packed: Vec<_> = whole
            .iter()
            .map(|volume| {
                let archive = Archive::open(volume.clone()).unwrap();
                match archive.as_rar15_40() {
                    Some(archive) => only(archive.files()).packed_range.clone(),
                    None => {
                        let archive = archive.as_rar50().unwrap();
                        only(archive.files()).block.data_range.clone()
                    }
                }
            })
            .collect();
        let options = ReadOptions::new().strict_member_sizes(true);
        for (try_, random) in xorshift(4 * 200, 0x51ed_270b).chunks(4).enumerate() {
            let random = u32::from_le_bytes(random.try_into().unwrap()) as usize;
            let volume = random % whole.len();
            let at = packed[volume].start + (random >> 8) % packed[volume].len();
            let mut volumes = whole.clone();
            volumes[volume][at] ^= 1 << (try_ % 8);
            let case = format!("{version:?} volume {volume} byte {at} bit {}", try_ % 8);
            let (error, written) = weigh(&volumes, Checksum::Right, &options);
            let Some(error) = error else {
                assert_eq!(written, data, "{case}");
                continue;
            };
            assert!(
                !matches!(error.root_cause(), rars::Error::MemberEndedEarly { .. }),
                "{case}: {error}"
            );
            let named = error.contexts().any(
                |context| matches!(context, rars::Error::InVolume { index, .. } if *index == volume),
            );
            assert!(named, "{case}: {error}");
        }
    }
}

/// The decoder's last step can run on past the bytes there are, so what it
/// made of them isn't the member's.
#[test]
fn salvage_keeps_only_the_members_own_bytes_up_to_a_missing_volume() {
    let data: Vec<u8> = xorshift(60_000, 0x9e37_79b9)
        .into_iter()
        .enumerate()
        .map(|(at, byte)| if at % 7 == 0 { byte } else { b"text "[at % 5] })
        .collect();
    for version in [
        ArchiveVersion::Rar13,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
    ] {
        let mut builder = Builder::new(version).volume_size(Some(1024));
        builder
            .add_bytes(NAME.to_vec(), data.clone(), None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() >= 10, "{version:?}: {}", volumes.len());
        for present in 1..volumes.len() {
            let case = format!("{version:?} with {present} of {}", volumes.len());
            let outputs: Outputs = Arc::default();
            Archive::open(&volumes[..present])
                .unwrap()
                .with(|options| options.salvage(true))
                .extract_to(reading::writers(collect_into(&outputs)))
                .expect_err(&case);
            let (_, kept) = outputs.lock().unwrap().pop().expect(&case);
            assert!(!kept.is_empty() && kept.len() < data.len(), "{case}");
            assert!(kept == data[..kept.len()], "{case}: not a prefix");
        }
    }
}

/// Issue #611: salvaging an encrypted split member that a missing volume
/// cuts short keeps what decoded before the gap, whether or not its first
/// part records its size, though the gap falls inside a cipher block. The
/// call fails as it does without salvage. RAR 5 is checked alongside.
#[cfg(feature = "encryption")]
#[test]
fn salvage_keeps_an_encrypted_split_member_up_to_a_missing_volume() {
    let data: Vec<u8> = xorshift(60_000, 0x9e37_79b9)
        .into_iter()
        .enumerate()
        .map(|(at, byte)| if at % 7 == 0 { byte } else { b"text "[at % 5] })
        .collect();
    let password = b"secret".as_slice();
    for (version, stored) in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ]
    .into_iter()
    .flat_map(|version| [(version, false), (version, true)])
    {
        let mut builder = Builder::new(version)
            .store(stored)
            .password(Some(password.to_vec()))
            .volume_size(Some(2048));
        builder
            .add_bytes(NAME.to_vec(), data.clone(), None, None)
            .unwrap();
        let sized = builder.build_volumes(None).unwrap();
        assert!(sized.len() >= 4, "{version:?}: {}", sized.len());
        // A RAR 2.0 stream has no end marker to decode an unknown size to.
        let unknown = (version != ArchiveVersion::Rar20).then(|| from_stdin(sized.clone()));
        for (variant, volumes) in [("sized", Some(sized)), ("from stdin", unknown)] {
            let Some(volumes) = volumes else { continue };
            for gap in 1..volumes.len() - 1 {
                let case = format!("{version:?} stored={stored} {variant} gap={gap}");
                let archive = Archive::open(&volumes[..gap]).unwrap();
                let run = |salvage| {
                    let outputs: Outputs = Arc::default();
                    let error = archive
                        .with(|_| ReadOptions::new().password(password).salvage(salvage))
                        .extract_to(reading::writers(collect_into(&outputs)))
                        .expect_err(&case);
                    let kept = outputs.lock().unwrap().pop().map(|(_, kept)| kept);
                    (error, kept.unwrap_or_default())
                };
                let (strict, _) = run(false);
                let (error, kept) = run(true);
                assert_eq!(error, strict, "{case}");
                // A compressed RAR 5 member this small is decoded whole
                // before any of it is written, encrypted or not.
                if version != ArchiveVersion::Rar50 || stored {
                    assert!(!kept.is_empty(), "{case}");
                }
                assert!(kept.len() < data.len(), "{case}: kept {}", kept.len());
                assert!(kept == data[..kept.len()], "{case}: not a prefix");
            }
        }
    }
}
