use crate::detect::{find_archive_start, SFX_SCAN_LIMIT};
use crate::error::{Error, Result};
use crate::key_cache::KeyCache;
use crate::version::ArchiveFamily;
use crate::{rar15_40, rar50, ArchiveReadOptions, ArchiveReader, Input, ParsedFile, ReadOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Room for RAR 1.5-4's marker, largest main header and largest first encrypted header.
pub(crate) const HEADER_PREFIX_LEN: usize = 7 + 65535 + 8 + 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerdict {
    Correct,
    Wrong,
    Undetermined,
}

/// Read once, so candidates are checked in memory. An archive opened with a clone of the options
/// reuses their keys.
pub struct PasswordProbe {
    source: Source,
    evidence: Evidence,
    archive: Option<ParsedFile>,
    key_cache: Arc<KeyCache>,
    allow_truncated: bool,
}

enum Source {
    Path(PathBuf),
    Bytes(Vec<u8>),
}

enum Evidence {
    Unencrypted,
    Undetermined,
    Rar50Files(Vec<rar50::PasswordCheckValue>),
    Rar50Headers {
        prefix: Vec<u8>,
        sfx_offset: usize,
        encryption: rar50::HeaderEncryption,
    },
    Rar15To40Headers {
        prefix: Vec<u8>,
        offset: usize,
    },
}

impl PasswordProbe {
    /// With `allow_truncated`, a volume cut short goes by the member headers it holds.
    pub fn read_path(
        path: impl AsRef<Path>,
        options: &ReadOptions<'_>,
        allow_truncated: bool,
    ) -> Result<Self> {
        let path = path.as_ref();
        let key_cache = options.key_cache();
        let options = options.as_read();
        let (mut file, len, signature) = crate::open_archive_path(path, &options)?;
        let available = (len - signature.offset as u64).min(HEADER_PREFIX_LEN as u64) as usize;
        let prefix = crate::io_util::read_exact_at(&mut file, signature.offset, available)?;
        Self::read(
            Source::Path(path.to_path_buf()),
            signature.family,
            prefix,
            signature.offset,
            options,
            key_cache,
            allow_truncated,
        )
    }

    /// As [`read_path`](Self::read_path), from a volume's bytes.
    pub fn read_owned(
        input: Vec<u8>,
        options: &ReadOptions<'_>,
        allow_truncated: bool,
    ) -> Result<Self> {
        let key_cache = options.key_cache();
        let options = options.as_read();
        options.check_cancelled()?;
        let signature =
            find_archive_start(&input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        let end = input.len().min(signature.offset + HEADER_PREFIX_LEN);
        let prefix = input[signature.offset..end].to_vec();
        Self::read(
            Source::Bytes(input),
            signature.family,
            prefix,
            signature.offset,
            options,
            key_cache,
            allow_truncated,
        )
    }

    fn read(
        source: Source,
        family: ArchiveFamily,
        prefix: Vec<u8>,
        sfx_offset: usize,
        options: ArchiveReadOptions<'_>,
        key_cache: Arc<KeyCache>,
        allow_truncated: bool,
    ) -> Result<Self> {
        let header_evidence = match family {
            ArchiveFamily::Rar50Plus => rar50::header_encryption(&prefix, sfx_offset, options)?
                .map(|encryption| Evidence::Rar50Headers {
                    prefix: prefix.clone(),
                    sfx_offset,
                    encryption,
                }),
            ArchiveFamily::Rar15To40 => {
                rar15_40::first_encrypted_header_offset(&prefix)?.map(|offset| {
                    Evidence::Rar15To40Headers {
                        prefix: prefix.clone(),
                        offset,
                    }
                })
            }
            ArchiveFamily::Rar13 => None,
        };
        let mut probe = Self {
            source,
            evidence: Evidence::Unencrypted,
            archive: None,
            key_cache,
            allow_truncated,
        };
        match header_evidence {
            Some(evidence) => probe.evidence = evidence,
            None => match probe.parse(options) {
                Err(error) if allow_truncated && is_cut_short(&error) => {
                    probe.evidence = leading_evidence(family, &prefix, options)?.ok_or(error)?;
                }
                archive => {
                    let archive = archive?;
                    probe.evidence = file_evidence(&archive);
                    probe.archive = Some(archive);
                }
            },
        }
        Ok(probe)
    }

    pub fn needs_password(&self) -> bool {
        !matches!(self.evidence, Evidence::Unencrypted)
    }

    /// Its member list needs the password too.
    pub fn headers_encrypted(&self) -> bool {
        matches!(
            self.evidence,
            Evidence::Rar50Headers { .. } | Evidence::Rar15To40Headers { .. }
        )
    }

    pub fn check(&self, password: &[u8], options: &ReadOptions<'_>) -> Result<PasswordVerdict> {
        let options = options.as_read();
        options.check_cancelled()?;
        let correct = match &self.evidence {
            Evidence::Unencrypted | Evidence::Undetermined => {
                return Ok(PasswordVerdict::Undetermined)
            }
            Evidence::Rar50Files(check_values) => {
                for check_value in check_values {
                    if !check_value.matches(password, &self.key_cache)? {
                        return Ok(PasswordVerdict::Wrong);
                    }
                }
                true
            }
            Evidence::Rar50Headers {
                prefix,
                sfx_offset,
                encryption,
            } => rar50::header_password_matches(
                prefix,
                *sfx_offset,
                encryption,
                password,
                &self.key_cache,
                options,
            )?,
            Evidence::Rar15To40Headers { prefix, offset } => rar15_40::header_password_matches(
                prefix,
                *offset,
                password,
                &self.key_cache,
                options,
            )?,
        };
        Ok(if correct {
            PasswordVerdict::Correct
        } else {
            PasswordVerdict::Wrong
        })
    }

    /// Reads the volume with `password`, reusing the keys checking derived; None for one
    /// cut short, where that is allowed.
    pub fn open(&self, password: &[u8], options: &ReadOptions<'_>) -> Result<Option<Input>> {
        let archive = self.parse(ArchiveReadOptions {
            password: Some(password),
            ..options.as_read()
        });
        match archive {
            Err(error) if self.allow_truncated && is_cut_short(&error) => Ok(None),
            archive => archive.map(|archive| Some(Input::opened(archive))),
        }
    }

    /// None when the headers are encrypted, since it was read without a password, or when the
    /// volume is cut short.
    pub fn into_input(self) -> Option<Input> {
        self.archive.map(Input::opened)
    }

    fn parse(&self, options: ArchiveReadOptions<'_>) -> Result<ParsedFile> {
        let key_cache = Arc::clone(&self.key_cache);
        match &self.source {
            Source::Path(path) => ArchiveReader::read_path_cached(path, options, key_cache),
            Source::Bytes(bytes) => {
                ArchiveReader::read_owned_cached(bytes.clone(), options, key_cache)
            }
        }
    }
}

/// Whether `password` fits any encrypted member of `archives`, going by the
/// check values RAR 5 members carry. Wrong only when it can fit none of them.
pub(crate) fn fits_any_member<'f>(
    archives: impl IntoIterator<Item = &'f ParsedFile>,
    password: &[u8],
    options: ArchiveReadOptions<'_>,
) -> Result<PasswordVerdict> {
    let mut wrong = false;
    let mut unchecked = false;
    for archive in archives {
        if !archive.members().any(|member| member.meta.is_encrypted) {
            continue;
        }
        let verdict = match archive {
            ParsedFile::Rar50Plus(archive) => archive.password_verdict(password, &options)?,
            _ => PasswordVerdict::Undetermined,
        };
        match verdict {
            PasswordVerdict::Correct => return Ok(verdict),
            PasswordVerdict::Wrong => wrong = true,
            PasswordVerdict::Undetermined => unchecked = true,
        }
    }
    Ok(if wrong && !unchecked {
        PasswordVerdict::Wrong
    } else {
        PasswordVerdict::Undetermined
    })
}

fn is_cut_short(error: &Error) -> bool {
    matches!(error.root_cause(), Error::TooShort)
}

fn file_evidence(archive: &ParsedFile) -> Evidence {
    match archive {
        ParsedFile::Rar50Plus(archive) => rar50_evidence(archive.files()),
        _ => unchecked_evidence(archive.members().any(|member| member.meta.is_encrypted)),
    }
}

/// What the members at the start of a volume cut short say; None when no member's header is whole.
fn leading_evidence(
    family: ArchiveFamily,
    prefix: &[u8],
    options: ArchiveReadOptions<'_>,
) -> Result<Option<Evidence>> {
    Ok(match family {
        ArchiveFamily::Rar50Plus => {
            let files = rar50::leading_files(prefix, options)?;
            (!files.is_empty()).then(|| rar50_evidence(files.iter()))
        }
        ArchiveFamily::Rar15To40 => {
            let files = rar15_40::leading_files(prefix, options)?;
            (!files.is_empty())
                .then(|| unchecked_evidence(files.iter().any(rar15_40::FileHeader::is_encrypted)))
        }
        ArchiveFamily::Rar13 => None,
    })
}

fn unchecked_evidence(encrypted: bool) -> Evidence {
    if encrypted {
        Evidence::Undetermined
    } else {
        Evidence::Unencrypted
    }
}

fn rar50_evidence<'a>(files: impl Iterator<Item = &'a rar50::FileHeader>) -> Evidence {
    let mut encrypted = false;
    let mut check_values = Vec::new();
    for file in files {
        encrypted |= file.encrypted;
        let check_value = file
            .encryption
            .as_ref()
            .and_then(rar50::PasswordCheckValue::of_file);
        if let Some(check_value) = check_value {
            if !check_values.contains(&check_value) {
                check_values.push(check_value);
            }
        }
    }
    if check_values.is_empty() {
        unchecked_evidence(encrypted)
    } else {
        Evidence::Rar50Files(check_values)
    }
}
