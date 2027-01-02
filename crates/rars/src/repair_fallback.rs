//! Recovery repair of an archive that may not parse: the archive's own
//! recovery record when it parses, and otherwise the RAR 5 inline recovery
//! record found in its raw bytes.

use crate::read_control::ReadControl;
use crate::source::ReaderSource;
use crate::{
    ArchiveReadOptions, ArchiveReader, Error, ErrorKind, Input, ParsedFile, ReadOptions, ReadSeek,
    RecoveryRepairReport, RecoveryRepairResult, Result,
};
use std::borrow::Cow;
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const RAR50_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// Repairs one archive file from the recovery record in it, and returns it whole.
///
/// It need not open: a RAR 5 or 7 archive that starts with its signature is
/// repaired even when its headers are too damaged to read. If that fails too, the
/// error is [`Error::RepairFallbackFailed`], with why it didn't open and why it
/// couldn't be repaired. An undamaged archive comes back as it was, but one
/// without a recovery record is an error.
///
/// [`VolumeRepair`](crate::VolumeRepair) rebuilds the volumes of a set from its
/// recovery volumes.
///
/// ```no_run
/// # fn main() -> rars::Result<()> {
/// let repaired = rars::repair("damaged.rar")?;
/// if repaired.report.data_repaired {
///     println!("repaired {} bytes", repaired.data.len());
/// }
/// # Ok(())
/// # }
/// ```
pub fn repair(input: impl Into<Input>) -> Result<RecoveryRepairResult> {
    repair_with_options(input, ReadOptions::new())
}

/// Repairs as [`repair`] does, with settings such as a password.
///
/// An archive with encrypted headers needs its password.
/// [`cancellation`](ReadOptions::cancellation), [`salvage`](ReadOptions::salvage) and the
/// limits on headers count too. Those last two apply as the archive is opened, and again
/// to the result if it didn't open. A compressed RAR 3 or 4 recovery record can need
/// [`rar3_vm_programs`](ReadOptions::rar3_vm_programs). Limits on what members unpack
/// to, or take to decode, don't apply.
pub fn repair_with_options(
    input: impl Into<Input>,
    options: ReadOptions<'_>,
) -> Result<RecoveryRepairResult> {
    repair_input(input.into(), options.as_read())
}

/// Repairs as [`repair`] does, into a file at `path`.
///
/// It is written beside `path` and renamed over it once the repair succeeds, so
/// a file already there is replaced, or untouched on failure. `path` may be the
/// archive's own. Neither archive is held in memory, but for one given as bytes and the
/// few RAR 5 or 7 repairs that need the whole of it.
pub fn repair_to_path(
    input: impl Into<Input>,
    path: impl AsRef<Path>,
) -> Result<RecoveryRepairReport> {
    repair_to_path_with_options(input, path, ReadOptions::new())
}

/// Repairs as [`repair_to_path`] does, with the settings that
/// [`repair_with_options`] takes.
pub fn repair_to_path_with_options(
    input: impl Into<Input>,
    path: impl AsRef<Path>,
    options: ReadOptions<'_>,
) -> Result<RecoveryRepairReport> {
    repair_input_to_path(input.into(), path.as_ref(), options.as_read())
}

fn repair_input(input: Input, options: ArchiveReadOptions<'_>) -> Result<RecoveryRepairResult> {
    fall_back(
        input,
        options,
        |archive| archive.repair_recovery_with_options(options),
        |raw| {
            crate::rar50::repair_inline_recovery_bytes_with_options(&raw.whole(&options)?, options)
        },
    )
}

fn repair_input_to_path(
    input: Input,
    path: &Path,
    options: ArchiveReadOptions<'_>,
) -> Result<RecoveryRepairReport> {
    fall_back(
        input,
        options,
        |archive| archive.repair_recovery_to_path_with_options(path, options),
        |raw| crate::rar50::repair_inline_recovery_to_path_with_options(raw.open()?, path, options),
    )
}

impl ArchiveReader {
    /// Repairs `input` from its recovery data. An archive that parses is
    /// repaired as [`ParsedFile::repair_recovery_with_options`] repairs it. One
    /// that doesn't, but starts with the RAR 5 signature, is repaired from
    /// the inline recovery record in its raw bytes, which can restore damaged
    /// headers. A cancelled parse stops there. When the raw repair fails too,
    /// the error is [`Error::RepairFallbackFailed`], carrying both causes.
    pub fn repair_with_options(
        input: &[u8],
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        repair_input(Input::Bytes(input.to_vec()), options)
    }

    /// [`ArchiveReader::repair_with_options`], published to `path` as
    /// [`ParsedFile::repair_recovery_to_path_with_options`] publishes. The
    /// destination is untouched on failure.
    pub fn repair_to_path_with_options(
        input: &[u8],
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        repair_input_to_path(Input::Bytes(input.to_vec()), path, options)
    }

    /// [`ArchiveReader::repair_with_options`] for the archive at `source`,
    /// read as needed. Only the raw fallback reads it whole, as it returns
    /// the repaired archive whole.
    pub fn repair_path_with_options(
        source: impl AsRef<Path>,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        repair_input(source.as_ref().into(), options)
    }

    /// [`ArchiveReader::repair_path_with_options`], published to `path` as
    /// [`ParsedFile::repair_recovery_to_path_with_options`] publishes. Neither
    /// archive is held whole, apart from the cases those repairs read whole.
    pub fn repair_path_to_path_with_options(
        source: impl AsRef<Path>,
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        repair_input_to_path(source.as_ref().into(), path, options)
    }

    /// [`ArchiveReader::repair_path_with_options`] for an archive read from
    /// `reader`.
    pub fn repair_reader_with_options<R: Read + Seek + Send + 'static>(
        reader: R,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        repair_input(Input::reader(reader), options)
    }

    /// [`ArchiveReader::repair_path_to_path_with_options`] for an archive read
    /// from `reader`.
    pub fn repair_reader_to_path_with_options<R: Read + Seek + Send + 'static>(
        reader: R,
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        repair_input_to_path(Input::reader(reader), path, options)
    }
}

/// An input kept past a parse that failed.
enum Raw {
    Path(PathBuf),
    Bytes(Arc<[u8]>),
    Reader(Arc<ReaderSource>),
}

impl Raw {
    fn open(&self) -> Result<Box<dyn ReadSeek>> {
        Ok(match self {
            Self::Path(path) => Box::new(std::fs::File::open(path)?),
            Self::Bytes(bytes) => Box::new(Cursor::new(Arc::clone(bytes))),
            Self::Reader(source) => Box::new(source.cursor()),
        })
    }

    fn whole(&self, options: &ArchiveReadOptions<'_>) -> Result<Cow<'_, [u8]>> {
        Ok(match self {
            Self::Bytes(bytes) => Cow::Borrowed(bytes),
            _ => Cow::Owned(read_whole(self.open()?, options)?),
        })
    }
}

fn fall_back<T>(
    input: Input,
    options: ArchiveReadOptions<'_>,
    repair: impl FnOnce(ParsedFile) -> Result<T>,
    repair_raw: impl FnOnce(Raw) -> Result<T>,
) -> Result<T> {
    let (parsed, raw) = match input {
        Input::Path(path) => (
            ArchiveReader::read_path_with_options(&path, options),
            Raw::Path(path),
        ),
        Input::Bytes(bytes) => {
            let bytes: Arc<[u8]> = bytes.into();
            (
                ArchiveReader::read_owned_cached(Arc::clone(&bytes), options, Arc::default()),
                Raw::Bytes(bytes),
            )
        }
        Input::Reader(reader) => {
            let source = ReaderSource::new(reader)?;
            (
                ArchiveReader::read_reader_with_options(source.cursor(), options),
                Raw::Reader(source),
            )
        }
        Input::Opened(file) => return repair(file.0),
    };
    let parse = match parsed {
        Ok(archive) => return repair(archive),
        Err(error) => error,
    };
    // An unreadable start is no RAR 5 archive to repair; the parse error says why.
    let starts_as_rar50 = || starts_with_signature(raw.open()?);
    if parse.kind() == ErrorKind::Cancelled || !starts_as_rar50().unwrap_or(false) {
        return Err(parse);
    }
    repair_raw(raw).map_err(|repair| {
        if repair.kind() == ErrorKind::Cancelled {
            return repair;
        }
        Error::RepairFallbackFailed {
            parse: Box::new(parse),
            repair: Box::new(repair),
        }
    })
}

fn starts_with_signature(mut reader: impl Read) -> Result<bool> {
    let mut start = [0; RAR50_SIGNATURE.len()];
    match reader.read_exact(&mut start) {
        Ok(()) => Ok(start == RAR50_SIGNATURE),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read_whole(reader: impl Read, options: &ArchiveReadOptions<'_>) -> Result<Vec<u8>> {
    let control = ReadControl::for_options(options);
    let mut input = Vec::new();
    control.finish(
        control
            .reader(reader)
            .read_to_end(&mut input)
            .map_err(Error::from),
    )?;
    Ok(input)
}

#[cfg(all(test, feature = "recovery", feature = "write"))]
mod tests {
    use super::*;
    use crate::{ArchiveVersion, Builder};

    fn recoverable() -> Vec<u8> {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .recovery_percent(Some(10));
        builder
            .add_bytes(b"file".to_vec(), vec![b'p'; 64 * 1024], None, None)
            .unwrap();
        builder.to_bytes().unwrap()
    }

    #[test]
    fn every_source_and_output_repairs_alike() {
        let original = recoverable();
        for damage_header in [false, true] {
            let mut damaged = original.clone();
            if damage_header {
                // The main header's CRC: only the raw fallback can read past it.
                damaged[8] ^= 1;
                assert!(ArchiveReader::read(&damaged).is_err());
            } else {
                let middle = damaged.len() / 2;
                damaged[middle..middle + 64]
                    .iter_mut()
                    .for_each(|b| *b ^= 0xff);
            }
            let options = ArchiveReadOptions::new();
            let expected = ArchiveReader::repair_with_options(&damaged, options).unwrap();
            assert_eq!(expected.data, original, "{damage_header}");
            let dir = crate::scratch::case("repair-fallback-sources");
            let source = dir.join("damaged.rar");
            std::fs::write(&source, &damaged).unwrap();
            let reader = || std::io::Cursor::new(damaged.clone());
            for repaired in [
                ArchiveReader::repair_path_with_options(&source, options).unwrap(),
                ArchiveReader::repair_reader_with_options(reader(), options).unwrap(),
            ] {
                assert_eq!(repaired, expected);
            }
            let out = dir.join("repaired.rar");
            let writes: [&dyn Fn() -> Result<RecoveryRepairReport>; 3] = [
                &|| ArchiveReader::repair_to_path_with_options(&damaged, &out, options),
                &|| ArchiveReader::repair_path_to_path_with_options(&source, &out, options),
                &|| ArchiveReader::repair_reader_to_path_with_options(reader(), &out, options),
            ];
            for write in writes {
                assert_eq!(write().unwrap(), expected.report);
                assert_eq!(std::fs::read(&out).unwrap(), original);
                std::fs::remove_file(&out).unwrap();
            }
        }
    }

    /// The start and end of the recovery record's chunks, and the size of one.
    fn record_chunks(archive: &[u8]) -> (std::ops::Range<usize>, usize) {
        let chunks: Vec<usize> = (0..archive.len() - 4)
            .filter(|&at| &archive[at..at + 4] == b"{RB}")
            .collect();
        let options = ArchiveReadOptions::new();
        let parsed = crate::rar50::Archive::parse_with_options(archive, options).unwrap();
        let record = parsed.services().find(|service| service.name == b"RR");
        let end = record.unwrap().block.data_range.end;
        let size = chunks
            .get(1)
            .map_or(end - chunks[0], |next| next - chunks[0]);
        (chunks[0]..end, size)
    }

    /// Repairs from memory and, to a file, as a stream.
    fn repair_both_ways(input: &[u8], password: Option<&[u8]>) -> Result<RecoveryRepairResult> {
        let options = ArchiveReadOptions::with_optional_password(password);
        let memory = ArchiveReader::repair_with_options(input, options);
        let dir = crate::scratch::case("repair-both-ways");
        let out = dir.join("repaired.rar");
        let reader = std::io::Cursor::new(input.to_vec());
        let streamed = ArchiveReader::repair_reader_to_path_with_options(reader, &out, options);
        match (&memory, streamed) {
            (Ok(memory), Ok(report)) => {
                assert_eq!(report, memory.report);
                // Only a fresh IV can make two repairs differ.
                if std::fs::read(&out).unwrap() != memory.data {
                    assert!(password.is_some() && report.end_record_rebuilt);
                }
            }
            (Err(memory), Err(streamed)) => assert_eq!(&streamed, memory),
            (memory, streamed) => panic!("{memory:?}\n{streamed:?}"),
        }
        memory
    }

    fn small_volumes() -> Vec<Vec<u8>> {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .volume_size(Some(3000))
            .recovery_percent(Some(20));
        let data: Vec<u8> = (0..5000u32).map(|i| ((i * i) >> 5) as u8).collect();
        builder
            .add_bytes(b"file".to_vec(), data, None, None)
            .unwrap();
        let volumes = builder.build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        volumes
    }

    #[test]
    fn every_cut_up_to_the_recovery_record_restores_the_archive() {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .recovery_percent(Some(40));
        builder
            .add_bytes(b"file".to_vec(), vec![b'p'; 9000], None, None)
            .unwrap();
        let mut archives = small_volumes();
        archives.push(builder.to_bytes().unwrap());
        for winrar in [
            &include_bytes!("../tests/fixtures/rar50/with_recovery.rar")[..],
            include_bytes!("../tests/fixtures/rar50/rar723_unix_qo_rr_comment.rar"),
            include_bytes!("../tests/fixtures/rar50/with_all_services.rar"),
        ] {
            archives.push(winrar.to_vec());
        }
        for (index, original) in archives.iter().enumerate() {
            let (record, chunk) = record_chunks(original);
            assert_eq!(original.len(), record.end + 8, "archive {index}");
            let healthy = repair_both_ways(original, None).unwrap();
            assert!(healthy.data == *original && !healthy.report.end_record_rebuilt);
            // Only the archive from the builder keeps chunks after a cut into its record.
            assert_eq!(chunk < record.len(), index + 4 == archives.len());
            // The pool mostly waits on archives this small.
            let _cap = crate::parallel::ThreadCap::set(Some(1));
            for cut in 1..original.len() - record.start {
                let context = format!("archive {index}, cut {cut}");
                let len = original.len() - cut;
                let repaired = repair_both_ways(&original[..len], None);
                if len < record.start + chunk {
                    assert!(repaired.is_err(), "{context}");
                    continue;
                }
                let RecoveryRepairResult { data, report } = repaired.expect(&context);
                assert!(data == *original, "{context}");
                assert!(report.changed && report.end_record_rebuilt, "{context}");
                assert_eq!(report.recovery_record_rebuilt, cut > 8, "{context}");
            }
        }
    }

    fn rar_files(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rar_files(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rar") {
                found.push(path);
            }
        }
    }

    #[test]
    fn an_intact_archive_needs_no_repair() {
        let mut paths = Vec::new();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        rar_files(&fixtures, &mut paths);
        let mut checked = Vec::new();
        for path in paths {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            // Its record is broken on purpose.
            if name == "with_compressed_recovery_header_synthetic.rar" {
                continue;
            }
            let input = std::fs::read(&path).unwrap();
            let password = (name == "rar723_unix_hp_qo_rr.rar").then_some(&b"rars"[..]);
            let options = ArchiveReadOptions::with_optional_password(password);
            let Ok(archive) = ArchiveReader::read_with_options(&input, options) else {
                continue;
            };
            if !archive.has_recovery_record() {
                continue;
            }
            let repaired = repair_both_ways(&input, password).expect(&name);
            assert!(repaired.data == input, "{name}");
            let report = repaired.report;
            assert!(!report.changed && !report.data_repaired, "{name}");
            checked.push(name);
        }
        for name in [
            "with_recovery.rar",
            "with_all_services.rar",
            "subdata_size_underflow.rar",
            "rar723_unix_qo_rr_comment.rar",
            "stored_recovery_5.rar",
            "with_recovery_rar300.rar",
        ] {
            assert!(checked.iter().any(|checked| checked == name), "{name}");
        }
        #[cfg(feature = "encryption")]
        assert!(checked
            .iter()
            .any(|name| name == "rar723_unix_hp_qo_rr.rar"));
    }

    #[test]
    fn damage_to_the_last_shard_of_rars_own_records_is_repaired() {
        for original in [
            &include_bytes!("../tests/fixtures/rar50/with_recovery.rar")[..],
            include_bytes!("../tests/fixtures/rar50/with_all_services.rar"),
            include_bytes!("../tests/fixtures/rar50/rar723_unix_qo_rr_comment.rar"),
        ] {
            let (record, _) = record_chunks(original);
            let field = original[record.start + 0x22..][..8].try_into().unwrap();
            let protected = u64::from_le_bytes(field) as usize;
            // The signature is what says this is an archive to repair.
            for at in 8..protected {
                let mut damaged = original.to_vec();
                damaged[at] ^= 0x40;
                let repaired = repair_both_ways(&damaged, None).unwrap();
                assert!(repaired.data == original, "damage at {at}");
                let report = repaired.report;
                assert!(report.changed && report.data_repaired, "damage at {at}");
            }
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn an_open_archive_with_encrypted_headers_is_repaired_without_the_password() {
        let original = include_bytes!("../tests/fixtures/rar50/rar723_unix_hp_qo_rr.rar");
        let options = ArchiveReadOptions::with_password(b"rars");
        let parsed = crate::rar50::Archive::parse_with_options(original, options).unwrap();
        let data = parsed.files().next().unwrap().block.data_range.clone();
        let mut damaged = original.to_vec();
        damaged[data.start] ^= 1;
        let archive = ArchiveReader::read_with_options(&damaged, options).unwrap();
        let dir = crate::scratch::case("repair-without-password");
        let out = dir.join("repaired.rar");
        let report = archive
            .repair_recovery_to_path_with_options(&out, ArchiveReadOptions::new())
            .unwrap();
        assert!(report.data_repaired);
        assert!(std::fs::read(&out).unwrap() == original);
    }

    #[test]
    fn a_missing_end_is_rebuilt_beside_other_damage() {
        let original = recoverable();
        let (record, _) = record_chunks(&original);
        // The data, the main header, and a chunk of the record.
        for (at, end) in [
            (5000, 5064),
            (8, 9),
            (record.start + 0x48, record.start + 0x49),
        ] {
            for cut in 1..=8 {
                let mut damaged = original[..original.len() - cut].to_vec();
                damaged[at..end].iter_mut().for_each(|byte| *byte ^= 0xff);
                let repaired = repair_both_ways(&damaged, None).unwrap();
                assert!(repaired.data == original, "damage at {at}, cut {cut}");
                assert!(repaired.report.end_record_rebuilt);
                assert_eq!(repaired.report.data_repaired, at < record.start);
                assert_eq!(repaired.report.recovery_record_rebuilt, at > record.start);
            }
        }
    }

    #[test]
    fn a_missing_end_is_rebuilt_without_the_skip_flag_if_the_record_lacks_it() {
        let mut original = recoverable();
        let parsed = crate::rar50::Archive::parse(&original).unwrap();
        let record = parsed.services().find(|service| service.name == b"RR");
        let record = record.unwrap().block.clone();
        let end = original.len() - 8;
        for header in [record.offset..record.data_range.start, end..end + 8] {
            // A CRC32, the size, the type and the flags.
            original[header.start + 6] &= !(crate::rar50::HFL_SKIP_IF_UNKNOWN as u8);
            let crc = crate::crc32::crc32(&original[header.start + 4..header.end]);
            original[header.start..header.start + 4].copy_from_slice(&crc.to_le_bytes());
        }
        assert_eq!(original[end + 4..], [3, 5, 0, 0]);
        for cut in 1..=8 {
            let repaired = repair_both_ways(&original[..original.len() - cut], None).unwrap();
            assert!(repaired.data == original, "cut {cut}");
            assert!(repaired.report.end_record_rebuilt);
        }
    }

    #[test]
    fn a_missing_end_is_rebuilt_behind_a_self_extracting_module() {
        let mut original = b"MZ, a self-extracting module".to_vec();
        original.extend(recoverable());
        for cut in 1..=8 {
            let repaired = repair_both_ways(&original[..original.len() - cut], None).unwrap();
            assert!(repaired.data == original, "cut {cut}");
            assert!(repaired.report.end_record_rebuilt);
        }
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn a_missing_encrypted_end_is_rebuilt() {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .password(Some(b"password".to_vec()))
            .header_encryption(true)
            .recovery_percent(Some(20));
        builder
            .add_bytes(b"file".to_vec(), vec![b'p'; 3000], None, None)
            .unwrap();
        let ours = builder.to_bytes().unwrap();
        let winrar = include_bytes!("../tests/fixtures/rar50/rar723_unix_hp_qo_rr.rar");
        for (original, password) in [(&ours[..], &b"password"[..]), (winrar, b"rars")] {
            for cut in 1..=32 {
                let len = original.len() - cut;
                let repaired = repair_both_ways(&original[..len], Some(password)).unwrap();
                assert!(repaired.report.end_record_rebuilt, "cut {cut}");
                assert_eq!(repaired.data.len(), original.len(), "cut {cut}");
                // Up to there the header's IV is left, and so what it was.
                let same = if cut <= 16 {
                    original.len()
                } else {
                    original.len() - 32
                };
                assert!(repaired.data[..same] == original[..same], "cut {cut}");
                let options = ArchiveReadOptions::with_password(password);
                let archive = ArchiveReader::read_with_options(&repaired.data, options).unwrap();
                assert_eq!(archive.truncation(), None, "cut {cut}");
            }
        }
    }

    #[test]
    fn bytes_after_the_record_that_are_no_cut_end_are_kept() {
        let original = recoverable();
        let without_end = &original[..original.len() - 8];
        let follows: [&[u8]; 4] = [
            // A whole end, and data after it.
            &original[original.len() - 8..],
            &[&original[original.len() - 8..], b"more"].concat(),
            &[&original[original.len() - 8..], &[0; 100][..]].concat(),
            // No end, and something else.
            b"more",
        ];
        for tail in follows {
            let input = [without_end, tail].concat();
            let repaired = repair_both_ways(&input, None).unwrap();
            assert!(repaired.data == input, "{tail:?}");
            assert!(!repaired.report.changed && !repaired.report.end_record_rebuilt);
        }
    }

    #[test]
    fn only_a_rar5_start_falls_back_and_a_failed_fallback_keeps_both_causes() {
        let not_rar = ArchiveReader::repair_with_options(b"not rar", ArchiveReadOptions::new());
        assert_eq!(not_rar.unwrap_err(), Error::UnsupportedSignature);
        let error = ArchiveReader::repair_with_options(RAR50_SIGNATURE, ArchiveReadOptions::new())
            .unwrap_err();
        let Error::RepairFallbackFailed { parse, repair } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(**parse, ArchiveReader::read(RAR50_SIGNATURE).unwrap_err());
        assert_eq!(error.kind(), repair.kind());
        assert!(error.to_string().contains(&parse.to_string()));
        assert!(error.to_string().contains(&repair.to_string()));
    }

    #[test]
    fn a_cancelled_parse_does_not_fall_back() {
        let token = crate::ReadCancellation::new();
        token.cancel();
        let options = ArchiveReadOptions::new().with_cancellation(&token);
        let error = ArchiveReader::repair_with_options(RAR50_SIGNATURE, options).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
    }
}
