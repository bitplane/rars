//! Recovery repair of an archive that may not parse: the archive's own
//! recovery record when it parses, and otherwise the RAR 5 inline recovery
//! record found in its raw bytes.

use crate::read_control::ReadControl;
use crate::source::ReaderSource;
use crate::{
    Archive, ArchiveReadOptions, ArchiveReader, Error, ErrorKind, RecoveryRepairReport,
    RecoveryRepairResult, Result,
};
use std::io::{Read, Seek};
use std::path::Path;

const RAR50_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

impl ArchiveReader {
    /// Repairs `input` from its recovery data. An archive that parses is
    /// repaired as [`Archive::repair_recovery_with_options`] repairs it. One
    /// that doesn't, but starts with the RAR 5 signature, is repaired from
    /// the inline recovery record in its raw bytes, which can restore damaged
    /// headers. A cancelled parse stops there. When the raw repair fails too,
    /// the error is [`Error::RepairFallbackFailed`], carrying both causes.
    pub fn repair_with_options(
        input: &[u8],
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        fall_back(
            Self::read_with_options(input, options),
            |archive| archive.repair_recovery_with_options(options),
            || Ok(input.starts_with(RAR50_SIGNATURE)),
            || crate::rar50::repair_inline_recovery_bytes_with_options(input, options),
        )
    }

    /// [`ArchiveReader::repair_with_options`], published to `path` as
    /// [`Archive::repair_recovery_to_path_with_options`] publishes. The
    /// destination is untouched on failure.
    pub fn repair_to_path_with_options(
        input: &[u8],
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        fall_back(
            Self::read_with_options(input, options),
            |archive| archive.repair_recovery_to_path_with_options(path, options),
            || Ok(input.starts_with(RAR50_SIGNATURE)),
            || {
                crate::rar50::repair_inline_recovery_to_path_with_options(
                    std::io::Cursor::new(input.to_vec()),
                    path,
                    options,
                )
            },
        )
    }

    /// [`ArchiveReader::repair_with_options`] for the archive at `source`,
    /// read as needed. Only the raw fallback reads it whole, as it returns
    /// the repaired archive whole.
    pub fn repair_path_with_options(
        source: impl AsRef<Path>,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        let source = source.as_ref();
        fall_back(
            Self::read_path_with_options(source, options),
            |archive| archive.repair_recovery_with_options(options),
            || starts_with_signature(std::fs::File::open(source)?),
            || {
                let input = read_whole(std::fs::File::open(source)?, &options)?;
                crate::rar50::repair_inline_recovery_bytes_with_options(&input, options)
            },
        )
    }

    /// [`ArchiveReader::repair_path_with_options`], published to `path` as
    /// [`Archive::repair_recovery_to_path_with_options`] publishes. Neither
    /// archive is held whole, apart from the cases those repairs read whole.
    pub fn repair_path_to_path_with_options(
        source: impl AsRef<Path>,
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        let source = source.as_ref();
        fall_back(
            Self::read_path_with_options(source, options),
            |archive| archive.repair_recovery_to_path_with_options(path, options),
            || starts_with_signature(std::fs::File::open(source)?),
            || {
                crate::rar50::repair_inline_recovery_to_path_with_options(
                    std::fs::File::open(source)?,
                    path,
                    options,
                )
            },
        )
    }

    /// [`ArchiveReader::repair_path_with_options`] for an archive read from
    /// `reader`.
    pub fn repair_reader_with_options<R: Read + Seek + Send + 'static>(
        reader: R,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        let source = ReaderSource::new(reader)?;
        fall_back(
            Self::read_reader_with_options(source.cursor(), options),
            |archive| archive.repair_recovery_with_options(options),
            || starts_with_signature(source.cursor()),
            || {
                let input = read_whole(source.cursor(), &options)?;
                crate::rar50::repair_inline_recovery_bytes_with_options(&input, options)
            },
        )
    }

    /// [`ArchiveReader::repair_path_to_path_with_options`] for an archive read
    /// from `reader`.
    pub fn repair_reader_to_path_with_options<R: Read + Seek + Send + 'static>(
        reader: R,
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        let source = ReaderSource::new(reader)?;
        fall_back(
            Self::read_reader_with_options(source.cursor(), options),
            |archive| archive.repair_recovery_to_path_with_options(path, options),
            || starts_with_signature(source.cursor()),
            || {
                crate::rar50::repair_inline_recovery_to_path_with_options(
                    source.cursor(),
                    path,
                    options,
                )
            },
        )
    }
}

fn fall_back<T>(
    parsed: Result<Archive>,
    repair: impl FnOnce(Archive) -> Result<T>,
    rar50: impl FnOnce() -> Result<bool>,
    raw: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let parse = match parsed {
        Ok(archive) => return repair(archive),
        Err(error) => error,
    };
    // An unreadable start is no RAR 5 archive to repair; the parse error says why.
    if parse.kind() == ErrorKind::Cancelled || !rar50().unwrap_or(false) {
        return Err(parse);
    }
    raw().map_err(|repair| {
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
