//! A builder that writes an existing archive again, for bindings to edit before writing.

use crate::builder::CopiedData;
use crate::extract_engine::{walk_selected_volumes, Arriving, VolumeSet};
use crate::output_links::is_legacy_symlink_member;
use crate::volume_order::VolumeOrder;
use crate::{
    filename, ArchiveFamily, ArchiveMemberDetail, ArchiveReadOptions, ArchiveVersion, AttrSource,
    Builder, EntrySource, Error, ParsedFile, Result, RewriteStaging,
};
use std::collections::HashMap;
use std::sync::Arc;

/// A member of a rewrite builder whose payload is still to be read from the
/// source: its builder id, its place among the source set's members, and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RewritePayload {
    pub id: usize,
    pub index: usize,
    pub size: u64,
}

impl ParsedFile {
    /// A builder holding every member of this archive, or of the volume set it
    /// begins with `later_volumes`, with names, times, attributes, comments and
    /// links carried over, and the payloads it still needs.
    ///
    /// `preserve` keeps the source's format and settings, as
    /// [`ParsedFile::preserving_builder`] reads them, and each member's encryption;
    /// callers check [`ParsedFile::rewrite_preservation_issues`] first. Otherwise
    /// the builder writes RAR 5 at level 3 and older names are decoded with
    /// `options.legacy_name_encoding`. Payloads are placeholders until
    /// [`ParsedFile::with_rewrite_payloads`] stages them; removing a member from
    /// the builder means dropping its payload from the list too.
    pub fn rewrite_builder(
        &self,
        later_volumes: &[ParsedFile],
        options: ArchiveReadOptions<'_>,
        preserve: bool,
    ) -> Result<(Builder, Vec<RewritePayload>)> {
        let mut options = options;
        if !preserve && options.legacy_name_encoding == Some(filename::LegacyNameEncoding::Detect) {
            options.legacy_name_encoding =
                filename::detect_legacy_name_encoding(std::iter::once(self).chain(later_volumes));
        }
        let password = options.password;
        let mut read = std::iter::once(self)
            .chain(later_volumes)
            .map(|volume| {
                Ok((
                    volume.member_comments_with_options(options)?,
                    volume.member_comment_encryption(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let members = self.volume_set_members(later_volumes)?;
        if !options.salvage {
            self.check_whole_set(later_volumes)?;
        }
        let mut links = self.set_symlink_targets(later_volumes, &members, options)?;
        let inner = if preserve {
            self.preserving_builder(password)?
        } else {
            Builder::new(ArchiveVersion::Rar50).compression_level(Some(3))
        };
        let format = inner.format();
        let legacy_preservation = preserve && format.family() != ArchiveFamily::Rar50Plus;
        let mut builder = inner
            .comment(self.comment_with_options(options)?)
            .allow_duplicate_names(true);
        let mut payloads = Vec::new();
        for (member_index, set_member) in members.into_iter().enumerate() {
            let (comments, encrypted) = &mut read[set_member.volume_index];
            let at = set_member.index_in_volume;
            let comment = comments[at].take();
            let legacy_link = links.remove(&member_index);
            let comment_encrypted = encrypted[at];
            let member = set_member.member;
            let legacy_unicode_name = match &member.detail {
                ArchiveMemberDetail::Rar15To40 { unicode_name, .. } if legacy_preservation => {
                    unicode_name.clone()
                }
                _ => None,
            };
            // Within one family the stored times copy exactly; across families
            // they go through Unix time.
            let (copied_times, converted_times) = if member.meta.family == format.family() {
                (Some(member.clone()), None)
            } else {
                (None, Some(member.times()?))
            };
            let converted_name = (!legacy_preservation
                && member.meta.family != ArchiveFamily::Rar50Plus)
                .then(|| {
                    member
                        .decoded_name(options.legacy_name_encoding)
                        .map(std::borrow::Cow::into_owned)
                })
                .transpose()?;
            let link = member.supported_redirection().cloned();
            let retained_link = link.as_ref().map(|_| member.clone());
            // A BeOS member with a symlink's mode is the file extraction writes.
            let symlink_mode = member.is_legacy_unix_symlink();
            let info = member.meta;
            // A builder mode is Unix metadata, not generic archive attributes.
            // Reuse extraction's host rules: e.g. legacy host 1 is DOS, but
            // RAR5 host 1 is Unix. DOS 0x20 must not become Unix mode 0040.
            let attr_source = info.attr_source();
            let output_name = match converted_name {
                Some(name) if attr_source == AttrSource::Unix => {
                    crate::builder::validate_entry_name(name.clone())?;
                    filename::encode_rar50(&name).into_owned()
                }
                Some(name) => name,
                None => info.name.clone(),
            };
            if link.is_none() && !symlink_mode && crate::rewrite::special_entry(&info) {
                return Err(Error::UnrewritableEntry { name: info.name });
            }
            let mode = (attr_source == AttrSource::Unix).then_some(if legacy_preservation {
                info.file_attr as u32
            } else {
                (info.file_attr & 0o7777) as u32
            });
            if let Some(member) = retained_link {
                builder.add_archive_redirection(&member)?;
            } else if let Some(target) = legacy_link {
                let target = if legacy_preservation {
                    target
                } else {
                    filename::encode_rar50(&target).into_owned()
                };
                builder.add_unix_symlink(output_name, target, false, None, mode)?;
            } else if info.is_directory {
                builder.add_directory(output_name, None, mode)?;
            } else {
                // Replaced once the payloads are staged in one verified traversal;
                // members are never decoded one by one.
                let source = EntrySource::from_opener(info.unpacked_size, || {
                    Err(Error::InvalidArgument("rewrite payload was not staged"))
                });
                builder.add_source(output_name, source, None, mode)?;
                payloads.push(RewritePayload {
                    id: builder
                        .member_ids()
                        .last()
                        .expect("a member was just added"),
                    index: member_index,
                    size: info.unpacked_size,
                });
            }
            let id = builder
                .member_ids()
                .last()
                .expect("a member was just added");
            builder.set_file_comment_by_id(id, comment)?;
            if let Some(source) = &copied_times {
                builder.copy_times_by_id(id, source)?;
            }
            if let Some(times) = converted_times {
                builder.set_times_by_id(id, times)?;
            }
            if preserve {
                let password = password.map(<[u8]>::to_vec);
                builder.set_entry_encryption_by_id(
                    id,
                    password.clone().filter(|_| info.is_encrypted),
                    password.filter(|_| comment_encrypted),
                )?;
            }
            if let Some(raw) = legacy_unicode_name {
                builder.set_legacy_unicode_name_by_id(id, raw)?;
            }
            if attr_source == AttrSource::Dos {
                builder.set_dos_attributes_by_id(id, info.file_attr)?;
            }
            if legacy_preservation && info.family == ArchiveFamily::Rar15To40 {
                if let Some(host) = info.host_os.and_then(|host| u8::try_from(host).ok()) {
                    builder.set_legacy_host_os_by_id(id, host)?;
                }
            }
        }
        Ok((builder.allow_duplicate_names(false), payloads))
    }

    /// Refuses a set with a volume missing where no member is split, which its members don't show.
    fn check_whole_set(&self, later_volumes: &[ParsedFile]) -> Result<()> {
        let mut order = VolumeOrder::after(self);
        for (index, volume) in later_volumes.iter().enumerate() {
            order
                .next(volume)
                .map_err(|error| error.in_volume(index + 1))?;
        }
        if later_volumes.last().unwrap_or(self).has_next_volume() == Some(true) {
            return Err(Error::MissingVolume.in_volume(later_volumes.len() + 1));
        }
        Ok(())
    }

    /// The targets of the legacy symlinks among `members`, this set's, by their place there.
    fn set_symlink_targets(
        &self,
        later_volumes: &[ParsedFile],
        members: &[crate::rewrite_staging::VolumeSetMember],
        options: ArchiveReadOptions<'_>,
    ) -> Result<HashMap<usize, Vec<u8>>> {
        let links: Vec<usize> = (0..members.len())
            .filter(|&index| is_legacy_symlink_member(&members[index].member.meta))
            .collect();
        let selected = links.iter().copied().collect();
        let mut targets = Vec::new();
        walk_selected_volumes(
            VolumeSet::Arriving(Arriving {
                first: self,
                later: &mut later_volumes.iter().cloned().map(Ok),
            }),
            // A link passed over would leave the rest under the wrong members.
            ArchiveReadOptions {
                member_errors: None,
                member_verified: None,
                ..options
            },
            &selected,
            &mut |_, _| unreachable!("only links are selected"),
            &mut |_, link| {
                targets.push(link.target().to_vec());
                Ok(())
            },
        )?;
        Ok(links.into_iter().zip(targets).collect())
    }

    /// As [`ParsedFile::rewrite_builder`] with `preserve`, for this archive alone,
    /// but the files of a non-solid archive carry their packed data over as
    /// it is, behind headers written again, and are left out of the payloads.
    /// Adding to an archive then costs the new members, not the archive.
    ///
    /// A copied file stays encrypted as it was, so `options.password` must
    /// open it: a RAR 5 or RAR 7 file must pass its password check, and a
    /// RAR 2.9 to 4.x one is copied when the smallest file under its salt
    /// decodes with the password. Encrypted RAR 1.3 to 2.0 files, which have
    /// neither check nor salt, are coded again. Its packed data is read from
    /// this archive when the builder writes, so the archive must not change
    /// until then. Setting its source, or changing its encryption, has it
    /// coded from that source again; a solid builder or volume output refuses
    /// copied files. A file that can't be copied keeps a payload, as from
    /// `rewrite_builder`.
    pub fn rewrite_builder_copying(
        &self,
        options: ArchiveReadOptions<'_>,
    ) -> Result<(Builder, Vec<RewritePayload>)> {
        let (mut builder, payloads) = self.rewrite_builder(&[], options, true)?;
        let copies: Vec<Option<CopiedData>> = match self {
            ParsedFile::Rar50Plus(archive) => {
                let files: Vec<_> = archive.files().collect();
                payloads
                    .iter()
                    .map(|payload| match files.get(payload.index) {
                        Some(file) => Ok(crate::rar50::write::CopiedPayload::of_file(
                            archive,
                            file,
                            options.password,
                        )?
                        .map(CopiedData::Rar50)),
                        None => Ok(None),
                    })
                    .collect::<Result<_>>()?
            }
            ParsedFile::Rar15To40(archive) => {
                let files: Vec<_> = archive.files().collect();
                let payload_files: Vec<_> = payloads
                    .iter()
                    .filter_map(|payload| files.get(payload.index).copied())
                    .collect();
                if payload_files.len() != payloads.len() {
                    return Ok((builder, payloads));
                }
                crate::rar15_40::CopiedMember::of_files(archive, &payload_files, options.password)
                    .into_iter()
                    .map(|copied| copied.map(CopiedData::Rar15To40))
                    .collect()
            }
            ParsedFile::Rar13(archive) => {
                let payload_entries: Vec<_> = payloads
                    .iter()
                    .filter_map(|payload| archive.entries.get(payload.index))
                    .collect();
                if payload_entries.len() != payloads.len() {
                    return Ok((builder, payloads));
                }
                crate::rar13::CopiedMember::of_entries(archive, &payload_entries)
                    .into_iter()
                    .map(|copied| copied.map(CopiedData::Rar13))
                    .collect()
            }
        };
        let mut kept = Vec::with_capacity(payloads.len());
        for (payload, copied) in payloads.into_iter().zip(copies) {
            match copied {
                Some(copied) => builder.set_copied_by_id(payload.id, copied)?,
                None => kept.push(payload),
            }
        }
        Ok((builder, kept))
    }

    /// Stages `payloads` in one verified pass over the source, puts each into
    /// `builder` as its member's source, and hands the builder to `consume`
    /// for one write. The staged sources go when this returns.
    #[allow(clippy::too_many_arguments)] // The staging call's own, plus the builder.
    pub fn with_rewrite_payloads<T>(
        &self,
        later_volumes: &[ParsedFile],
        payloads: &[RewritePayload],
        options: ArchiveReadOptions<'_>,
        staging: &RewriteStaging,
        progress: Option<Arc<dyn crate::WriteProgress>>,
        builder: &mut Builder,
        consume: impl FnOnce(&Builder) -> Result<T>,
    ) -> Result<T> {
        let mut payloads = payloads.to_vec();
        payloads.sort_unstable_by_key(|payload| payload.index);
        let indices: Vec<_> = payloads.iter().map(|payload| payload.index).collect();
        self.with_rewrite_sources_from_volumes(
            later_volumes,
            &indices,
            options,
            staging,
            progress,
            |sources| {
                for (payload, source) in payloads.iter().zip(sources) {
                    builder.set_source_by_id(payload.id, source)?;
                }
                consume(builder)
            },
        )
    }
}

/// The sum of `payloads`' sizes, the staging limit that holds all of them at once.
pub fn rewrite_payload_bytes(payloads: &[RewritePayload]) -> Result<u64> {
    payloads.iter().try_fold(0u64, |sum, payload| {
        sum.checked_add(payload.size)
            .ok_or(Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::RewriteStaging,
                u64::MAX,
                u64::MAX,
            )))
    })
}
