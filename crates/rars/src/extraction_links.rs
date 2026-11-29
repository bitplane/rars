//! Common link extraction without changing the byte-oriented extraction APIs.
use crate::codec::workspace::Allowance;
use crate::codec::workspace::Buffer;
use crate::{Archive, ArchiveReadOptions, Error, ExtractedEntryMeta, Result};
use std::io::Write;

/// A link to recreate. Targets are borrowed only for the callback.
///
/// Legacy symbolic-link targets are native Unix bytes, not legacy-encoded
/// member names. RAR5 targets retain their wire encoding. No filesystem path
/// resolution or link creation is performed by the library. Legacy records do
/// not carry a target-directory hint, so their `Symlink::directory` is false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractedLink<'a> {
    /// A Unix symbolic link: its target is a Unix path, whatever the host.
    Symlink {
        target: &'a [u8],
        directory: bool,
    },
    /// A Windows symbolic link: its target is a Windows path, separated by `\`
    /// and perhaps starting with the NT `\??\` prefix, whatever the host.
    WindowsSymlink {
        target: &'a [u8],
        directory: bool,
    },
    /// A Windows junction, whose target is a Windows path like a
    /// [`WindowsSymlink`](Self::WindowsSymlink)'s.
    Junction {
        target: &'a [u8],
    },
    HardLink {
        target: &'a [u8],
    },
    FileCopy {
        target: &'a [u8],
    },
}

impl<'a> ExtractedLink<'a> {
    pub fn target(self) -> &'a [u8] {
        match self {
            Self::Symlink { target, .. }
            | Self::WindowsSymlink { target, .. }
            | Self::Junction { target }
            | Self::HardLink { target }
            | Self::FileCopy { target } => target,
        }
    }

    /// Whether it is a symbolic link or junction, which a symlink policy governs.
    pub fn is_symlink(self) -> bool {
        matches!(
            self,
            Self::Symlink { .. } | Self::WindowsSymlink { .. } | Self::Junction { .. }
        )
    }

    pub(crate) fn rar50(link: &'a crate::rar50::FileRedirection) -> Result<Self> {
        let target = link.target_name.as_slice();
        let directory = link.flags & 1 != 0;
        Ok(match link.redirection_type {
            1 => Self::Symlink { target, directory },
            2 => Self::WindowsSymlink { target, directory },
            3 => Self::Junction { target },
            4 => Self::HardLink { target },
            5 => Self::FileCopy { target },
            _ => {
                return Err(Error::UnsupportedFeature {
                    version: crate::ArchiveVersion::Rar50,
                    feature: "RAR 5 unsupported file redirection type",
                })
            }
        })
    }
}

impl Archive {
    /// Extract files and directories to writers, and report links separately.
    ///
    /// Legacy link payloads are decoded and integrity-checked before `link` is
    /// called, with the operation's output and workspace limits. Targets larger
    /// than 64 KiB are refused before decoding. Only Unix-host legacy records
    /// become links; BeOS mode bits retain their ordinary-data interpretation.
    /// Link targets are not path-checked:
    /// the caller chooses its filesystem confinement and overwrite policies.
    ///
    /// Independent members may be decoded in parallel; callbacks arrive in
    /// archive order. Solid archives and total-output-limited operations use
    /// sequential decoding, as does RAR5 with a scratch policy. Earlier
    /// callback side effects are retained on failure; ordinary file writers have
    /// the staging requirements of [`Archive::extract_to`]. Metadata retains raw
    /// archive names, including in errors. The writer-only APIs such as
    /// [`Archive::extract_to`] leave links out in every format.
    pub fn extract_with_links<F, L>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut open: F,
        mut link: L,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        L: FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        options.check_cancelled()?;
        match self {
            Self::Rar13(archive) => {
                archive.extract_to_with_options(options, |meta| open(&crate::rar13_meta(meta)))
            }
            Self::Rar15To40(archive) => archive.extract_parallel_with_links(
                options,
                &mut |meta| open(&crate::rar15_40_meta(meta)),
                Some(&mut |meta, target| {
                    link(
                        &crate::rar15_40_meta(meta),
                        ExtractedLink::Symlink {
                            target,
                            directory: false,
                        },
                    )
                }),
            ),
            Self::Rar50Plus(archive) => archive.extract_parallel_with_redirections(
                options,
                &mut |meta| open(&crate::rar50_meta(meta)),
                &mut |meta, redirection| {
                    ExtractedLink::rar50(redirection)
                        .and_then(|kind| link(&crate::rar50_meta(meta), kind))
                        .map_err(|error| link_error(error, &meta.name))
                },
            ),
        }
    }
}

/// Extract a volume set with the link and staging semantics of
/// [`Archive::extract_with_links`]. Split legacy targets are verified after
/// reassembly, and reported once at the final fragment.
pub fn extract_volumes_with_links<F, L>(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
    mut open: F,
    mut link: L,
) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    L: FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()>,
{
    let _cap = crate::parallel::ThreadCap::set(options.threads);
    options.check_cancelled()?;
    let first = archives
        .first()
        .ok_or(Error::InvalidHeader("volume set is empty"))?;
    match first.family() {
        crate::ArchiveFamily::Rar13 => {
            crate::extract_volumes_to_with_options(archives, options, open)
        }
        crate::ArchiveFamily::Rar15To40 => crate::rar15_40::extract_volumes_with_links(
            &crate::rar15_40_volumes(archives)?,
            options,
            &mut |meta| open(&crate::rar15_40_meta(meta)),
            Some(&mut |meta, target| {
                link(
                    &crate::rar15_40_meta(meta),
                    ExtractedLink::Symlink {
                        target,
                        directory: false,
                    },
                )
            }),
        ),
        crate::ArchiveFamily::Rar50Plus => crate::rar50::extract_volumes_to_with_redirections(
            &crate::rar50_volumes(archives)?,
            options,
            |meta| open(&crate::rar50_meta(meta)),
            |meta, redirection| {
                ExtractedLink::rar50(redirection)
                    .and_then(|kind| link(&crate::rar50_meta(meta), kind))
                    .map_err(|error| link_error(error, &meta.name))
            },
        ),
    }
}

pub(crate) type ArchiveLink<'a> =
    dyn FnMut(&ExtractedEntryMeta, ExtractedLink<'_>) -> Result<()> + 'a;

pub(crate) fn emit_rar50_link(
    meta: &crate::rar50::ExtractedEntryMeta,
    redirection: &crate::rar50::FileRedirection,
    link: &mut ArchiveLink<'_>,
) -> Result<()> {
    ExtractedLink::rar50(redirection)
        .and_then(|kind| link(&crate::rar50_meta(meta), kind))
        .map_err(|error| link_error(error, &meta.name))
}

pub(crate) type LegacyLink<'a> =
    dyn FnMut(&crate::rar15_40::ExtractedEntryMeta, &[u8]) -> Result<()> + 'a;

// Only HOST_UNIX records have the legacy symbolic-link interpretation. BeOS
// uses Unix mode bits for permissions but UnRAR treats its payloads as files.
pub(crate) fn is_legacy_symlink(host: u64, attr: u64, directory: bool) -> bool {
    host == 3 && attr & !0o7777 == 0o120000 && !directory
}

pub(crate) fn validate_legacy_target(target: &[u8], name: &[u8]) -> Result<()> {
    if target.is_empty() || target.contains(&0) {
        return Err(
            Error::InvalidArgument("legacy symbolic link target is empty or contains NUL")
                .at_entry(name.to_vec(), "reading link target"),
        );
    }
    Ok(())
}

pub(crate) const LEGACY_TARGET_LIMIT: u64 = 64 * 1024;

pub(crate) fn check_legacy_size(
    meta: &crate::rar15_40::ExtractedEntryMeta,
    size: u64,
    links: bool,
) -> Result<()> {
    if links && legacy_meta_is_link(meta) && size > LEGACY_TARGET_LIMIT {
        return Err(
            Error::InvalidHeader("legacy symbolic link target exceeds 64 KiB")
                .at_entry(meta.name.clone(), "reading link target"),
        );
    }
    Ok(())
}

pub(crate) fn legacy_meta_is_link(meta: &crate::rar15_40::ExtractedEntryMeta) -> bool {
    is_legacy_symlink(
        u64::from(meta.host_os),
        u64::from(meta.attr),
        meta.is_directory,
    )
}

/// Wraps a byte-oriented `open` so legacy symbolic links never reach it, as
/// RAR 5 redirections never do. A link's payload is still decoded, into a
/// sink, so its checksum is verified and a solid stream keeps its history.
pub(crate) fn skip_legacy_links(
    open: &mut dyn FnMut(&crate::rar15_40::ExtractedEntryMeta) -> Result<Box<dyn Write>>,
) -> impl FnMut(&crate::rar15_40::ExtractedEntryMeta) -> Result<Box<dyn Write>> + '_ {
    move |meta| {
        if legacy_meta_is_link(meta) {
            Ok(Box::new(std::io::sink()))
        } else {
            open(meta)
        }
    }
}

pub(crate) fn emit_legacy_link(
    meta: &crate::rar15_40::ExtractedEntryMeta,
    target: &[u8],
    links: &mut Option<&mut LegacyLink<'_>>,
    control: &crate::read_control::ReadControl,
) -> Result<bool> {
    if !legacy_meta_is_link(meta) {
        return Ok(false);
    }
    let Some(link) = links.as_mut() else {
        return Ok(false);
    };
    (|| {
        control.check()?;
        validate_legacy_target(target, &meta.name)?;
        link(meta, target)?;
        control.check()
    })()
    .map_err(|error| link_error(error, &meta.name))?;
    Ok(true)
}

fn link_error(error: Error, name: &[u8]) -> Error {
    if error.entry_context().is_none() {
        error.at_entry(name.to_vec(), "extracting link")
    } else {
        error
    }
}

// Decode through the same budget/session exactly once. Target storage remains
// charged to the decoder's allowance until after the verified link callback.
pub(crate) fn legacy_output(
    meta: &crate::rar15_40::ExtractedEntryMeta,
    allowance: &Allowance,
    control: &crate::read_control::ReadControl,
    links: &mut Option<&mut LegacyLink<'_>>,
    open: impl FnOnce() -> Result<Box<dyn Write>>,
    decode: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    if let Some(mut writer) = decode_legacy_output(meta, allowance, control, links, open, decode)? {
        crate::extraction_control::flush_verified(control, &meta.name, &mut *writer)?;
    }
    Ok(())
}

pub(crate) fn decode_legacy_output(
    meta: &crate::rar15_40::ExtractedEntryMeta,
    allowance: &Allowance,
    control: &crate::read_control::ReadControl,
    links: &mut Option<&mut LegacyLink<'_>>,
    open: impl FnOnce() -> Result<Box<dyn Write>>,
    decode: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<Option<Box<dyn Write>>> {
    if links.is_some() && legacy_meta_is_link(meta) {
        let mut target = Buffer::new(allowance);
        decode(&mut target)?;
        emit_legacy_link(meta, &target, links, control)?;
        Ok(None)
    } else {
        let mut writer = open()?;
        decode(&mut *writer)?;
        Ok(Some(writer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::workspace::Allowance;
    use std::cell::Cell;

    fn meta() -> crate::rar15_40::ExtractedEntryMeta {
        crate::rar15_40::ExtractedEntryMeta {
            name_is_unicode: false,
            name: b"link".to_vec(),
            file_time: 0,
            mtime_refinement: None,
            attr: 0o120777,
            host_os: 3,
            is_directory: false,
        }
    }

    #[test]
    fn rar5_redirection_types_map_to_their_links_and_unknown_types_are_refused() {
        let redirection = |redirection_type, flags| crate::rar50::FileRedirection {
            redirection_type,
            flags,
            target_name: b"target".to_vec(),
        };
        let target = b"target".as_slice();
        // Bit 0 of the flags marks a symbolic link to a directory.
        for (kind, flags, expected) in [
            (
                1,
                0,
                ExtractedLink::Symlink {
                    target,
                    directory: false,
                },
            ),
            (
                2,
                0,
                ExtractedLink::WindowsSymlink {
                    target,
                    directory: false,
                },
            ),
            (
                2,
                1,
                ExtractedLink::WindowsSymlink {
                    target,
                    directory: true,
                },
            ),
            (3, 0, ExtractedLink::Junction { target }),
            (4, 0, ExtractedLink::HardLink { target }),
            (5, 0, ExtractedLink::FileCopy { target }),
        ] {
            let record = redirection(kind, flags);
            assert_eq!(
                ExtractedLink::rar50(&record).unwrap(),
                expected,
                "type {kind}"
            );
        }
        for kind in [0, 6, u64::MAX] {
            let record = redirection(kind, 0);
            assert!(
                matches!(
                    ExtractedLink::rar50(&record),
                    Err(Error::UnsupportedFeature {
                        feature: "RAR 5 unsupported file redirection type",
                        ..
                    })
                ),
                "type {kind}"
            );
        }
    }

    #[test]
    fn target_storage_refusals_and_late_cancellation_do_not_emit_links() {
        for cancel_after_decode in [false, true] {
            let allowance = Allowance::refusing(if cancel_after_decode { usize::MAX } else { 0 });
            let token = crate::ReadCancellation::new();
            let control = crate::read_control::ReadControl::new(Some(&token));
            let calls = Cell::new(0);
            let mut callback = |_: &crate::rar15_40::ExtractedEntryMeta, _: &[u8]| {
                calls.set(calls.get() + 1);
                Ok(())
            };
            let result = legacy_output(
                &meta(),
                &allowance,
                &control,
                &mut Some(&mut callback),
                || panic!("link must not open file output"),
                |writer| {
                    writer.write_all(b"target")?;
                    if cancel_after_decode {
                        token.cancel();
                    }
                    Ok(())
                },
            );
            assert_eq!(result.unwrap_err().kind(), crate::ErrorKind::Cancelled);
            assert_eq!(calls.get(), 0);
            assert_eq!(allowance.used(), 0);
        }
    }

    #[test]
    fn target_charge_is_live_during_callback_and_released_on_callback_error() {
        let allowance = Allowance::refusing(usize::MAX);
        let control = crate::read_control::ReadControl::default();
        let mut callback = |_: &crate::rar15_40::ExtractedEntryMeta, target: &[u8]| {
            assert_eq!(target, b"target");
            assert!(allowance.used() >= target.len() as u64);
            Err(Error::InvalidArgument("callback refused"))
        };
        let error = legacy_output(
            &meta(),
            &allowance,
            &control,
            &mut Some(&mut callback),
            || panic!(),
            |writer| {
                writer.write_all(b"target")?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(
            error.root_cause(),
            Error::InvalidArgument("callback refused")
        ));
        assert!(error.entry_context().is_some());
        assert_eq!(allowance.used(), 0);
    }
}
