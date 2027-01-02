use super::*;
#[cfg(feature = "write")]
use crate::ArchiveReadOptions;

fn fixture(name: impl AsRef<Path>) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[cfg(feature = "write")]
fn stored_with_recovery(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50)
        .store(true)
        .recovery_percent(Some(20));
    builder
        .add_bytes(name.to_vec(), data.to_vec(), None, None)
        .unwrap();
    builder.to_bytes().unwrap()
}

#[test]
#[cfg(feature = "write")]
fn rar50_recovery_rejects_a_public_service_offset_past_the_archive() {
    let bytes = stored_with_recovery(b"recoverable.txt", b"payload protected by recovery");
    let mut archive = Archive::parse(&bytes).unwrap();
    let service = archive
        .blocks
        .iter_mut()
        .find_map(|block| match block {
            Block::Service(service) if service.name == b"RR" => Some(service),
            _ => None,
        })
        .unwrap();
    service.block.offset = bytes.len() + 1;

    assert!(matches!(
        archive.repair_recovery_to_with_options(&mut Vec::new(), ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 5 recovery prefix is out of bounds"
        ))
    ));

    let mut archive = Archive::parse(&bytes).unwrap();
    archive.sfx_offset = bytes.len() + 1;
    assert!(matches!(
        archive.repair_recovery_to_with_options(&mut Vec::new(), ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 5 recovery prefix range overflows archive bounds"
        ))
    ));
}

#[test]
#[cfg(feature = "write")]
fn rar50_recovery_reports_output_failure_before_a_late_repaired_shard() {
    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let bytes = stored_with_recovery(b"recoverable.txt", &vec![b'A'; 32 * 1024]);
    let archive = Archive::parse(&bytes).unwrap();
    let data_range = archive.files().next().unwrap().block.data_range.clone();
    let mut damaged = bytes;
    damaged[data_range.end - 64..data_range.end - 32].fill(0xa5);

    let damaged_archive = Archive::parse(&damaged).unwrap();
    let error = damaged_archive
        .repair_recovery_to_with_options(&mut FailingWriter, ArchiveReadOptions::new())
        .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::Io);
}

#[test]
#[cfg(feature = "write")]
fn rar50_recovery_observes_cancellation_from_output_in_both_repair_paths() {
    struct CancellingWriter<'a>(&'a crate::ReadCancellation);
    impl Write for CancellingWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.cancel();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let bytes = stored_with_recovery(b"recoverable.txt", &vec![b'A'; 32 * 1024]);
    let archive = Archive::parse(&bytes).unwrap();
    let recovery_range = archive
        .services()
        .find(|service| service.name != b"RARS")
        .unwrap()
        .block
        .data_range
        .clone();
    let mut damaged = bytes.clone();
    damaged[recovery_range.start + 0x48] ^= 1;

    for source in [&bytes[..], &damaged[..]] {
        let archive = Archive::parse(source).unwrap();
        let token = crate::ReadCancellation::new();
        let options = ArchiveReadOptions {
            cancellation: Some(&token),
            ..Default::default()
        };
        assert!(matches!(
            archive.repair_recovery_to_with_options(&mut CancellingWriter(&token), options),
            Err(Error::Cancelled)
        ));
        assert!(token.is_cancelled());
    }
}

#[cfg(target_pointer_width = "32")]
#[test]
fn rar50_rev5_repair_rejects_data_size_above_native_range() {
    let data: Vec<_> = (1..=5)
        .map(|index| std::fs::read(fixture(format!("rar50/multivol_rev.part{index}.rar"))).unwrap())
        .collect();
    let mut rev =
        Rev5Volume::parse(&std::fs::read(fixture("rar50/multivol_rev.part1.rev")).unwrap())
            .unwrap();
    rev.data_volumes[0].file_size = u32::MAX as u64 + 1;
    let inputs: Vec<_> = data.iter().map(|volume| Some(volume.as_slice())).collect();
    assert!(matches!(
        repair_rev5_volumes_to(&inputs, &[rev], |_, _| panic!("unexpected write")),
        Err(Error::InvalidHeader(
            "RAR 5 REV data volume size overflows usize"
        ))
    ));
}

#[test]
fn rejects_rar50_rev5_repair_inputs_with_inconsistent_metadata() {
    let rev = Rev5Volume::parse(&std::fs::read(fixture("rar50/multivol_rev.part1.rev")).unwrap())
        .unwrap();
    let data = [None; 5];
    assert!(matches!(
        repair_rev5_volumes_to(&data[..4], std::slice::from_ref(&rev), |_, _| Ok(())),
        Err(Error::InvalidHeader(
            "RAR 5 REV data volume count does not match metadata"
        ))
    ));

    for field in 0..5 {
        let mut inconsistent = rev.clone();
        match field {
            0 => inconsistent.version ^= 1,
            1 => inconsistent.data_count += 1,
            2 => inconsistent.recovery_count += 1,
            3 => inconsistent.data_volumes[0].crc32 ^= 1,
            4 => inconsistent.payload.pop().map(|_| ()).unwrap(),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                repair_rev5_volumes_to(&data, &[rev.clone(), inconsistent], |_, _| Ok(())),
                Err(Error::InvalidHeader(
                    "RAR 5 REV recovery volume metadata differs across files"
                ))
            ),
            "metadata field {field}"
        );
    }

    let mut invalid_number =
        Rev5Volume::parse(&std::fs::read(fixture("rar50/multivol_rev.part1.rev")).unwrap())
            .unwrap();
    invalid_number.recovery_number = 0;
    assert!(matches!(
        repair_rev5_volumes_to(&data, &[invalid_number], |_, _| Ok(())),
        Err(Error::InvalidHeader("RAR 5 REV recovery number is invalid"))
    ));
}

#[test]
fn rejects_rar50_rev5_repaired_data_with_wrong_size_or_checksum() {
    let data: Vec<_> = (1..=5)
        .map(|index| std::fs::read(fixture(format!("rar50/multivol_rev.part{index}.rar"))).unwrap())
        .collect();
    let rev = Rev5Volume::parse(&std::fs::read(fixture("rar50/multivol_rev.part1.rev")).unwrap())
        .unwrap();
    let inputs = [
        None,
        Some(data[1].as_slice()),
        Some(data[2].as_slice()),
        Some(data[3].as_slice()),
        Some(data[4].as_slice()),
    ];

    let mut oversized = rev.clone();
    oversized.data_volumes[0].file_size = oversized.payload_size + 1;
    assert!(matches!(
        repair_rev5_volumes_to(&inputs, &[oversized], |_, _| Ok(())),
        Err(Error::InvalidHeader(
            "RAR 5 REV repaired shard is shorter than data volume size"
        ))
    ));

    let mut wrong_crc = rev;
    wrong_crc.data_volumes[0].crc32 ^= 1;
    let mut written = false;
    assert!(matches!(
        repair_rev5_volumes_to(&inputs, &[wrong_crc], |_, _| {
            written = true;
            Ok(())
        }),
        Err(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. }))
    ));
    assert!(!written, "invalid reconstructed data must not be published");
}

#[cfg(feature = "write")]
/// Fails with an OS error once it has taken `room` bytes.
struct Full {
    room: usize,
}

#[cfg(feature = "write")]
impl std::io::Write for Full {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.room == 0 {
            return Err(std::io::Error::from_raw_os_error(28));
        }
        let count = bytes.len().min(self.room);
        self.room -= count;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
#[cfg(feature = "write")]
fn a_failed_write_is_reported_as_the_os_error_it_was() {
    let payload: Vec<u8> = (0..600_000u32).map(|i| (i * 7 + (i >> 9)) as u8).collect();
    let original = stored_with_recovery(b"file", &payload);
    let chunks: Vec<_> = (0..original.len())
        .filter(|&at| original[at..].starts_with(b"{RB}"))
        .collect();
    let record = chunks[0];
    let mut damaged = original.clone();
    let data = original.len() / 3;
    assert!(data < record);
    damaged[data..data + 64]
        .iter_mut()
        .for_each(|byte| *byte ^= 0xff);
    damaged[chunks[1] + 200] ^= 0xff;

    let archive = Archive::parse(&damaged).unwrap();
    // The prefix, the rebuilt record and the end after it.
    for room in [1000, record + 10, record + 5000, original.len() - 1] {
        let error = archive
            .repair_recovery_to_with_options(&mut Full { room }, ArchiveReadOptions::new())
            .unwrap_err();
        let Error::Io(source) = error.root_cause() else {
            panic!("{room}: {error:?}");
        };
        let source = source.source().downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(source.raw_os_error(), Some(28), "{room}: {error:?}");
    }
}
