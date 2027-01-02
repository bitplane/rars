//! The builder that [`crate::Archive::rewrite`] gives to edit before writing.

use crate::builder::{Carried, CopiedData};
use crate::extraction_links::Links;
use crate::output_links::is_legacy_symlink_member;
use crate::volume_extract::VolumeInput;
use crate::volume_order::VolumeOrder;
use crate::{
    filename, ArchiveFamily, ArchiveMember, ArchiveMemberDetail, ArchiveReadOptions, AttrSource,
    Builder, EntrySource, Error, ExtractedEntryMeta, ExtractedLink, ExtractionDecision, ParsedFile,
    Result, RewriteMode,
};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

impl ParsedFile {
    /// For this archive, or the volume set it begins with `later_volumes`.
    pub(crate) fn rewrite_builder(
        &self,
        later_volumes: &[Arc<ParsedFile>],
        options: ArchiveReadOptions<'_>,
        mode: RewriteMode,
    ) -> Result<Builder> {
        let converted = match mode {
            RewriteMode::Convert(format) => Some(format),
            RewriteMode::Keep | RewriteMode::Recompress => None,
        };
        let preserve = converted.is_none();
        let volumes = || std::iter::once(self).chain(later_volumes.iter().map(Arc::as_ref));
        let mut options = options;
        if !preserve && options.legacy_name_encoding == Some(filename::LegacyNameEncoding::Detect) {
            options.legacy_name_encoding = filename::detect_legacy_name_encoding(volumes());
        }
        let password = options.password;
        let mut read = volumes()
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
        let inner = match converted {
            None => self.preserving_builder(password)?,
            Some(format) => Builder::new(format).compression_level(Some(3)),
        };
        let format = inner.format();
        let legacy_preservation = preserve && format.family() != ArchiveFamily::Rar50Plus;
        let mut builder = inner
            .comment(self.comment_with_options(options)?)
            .allow_duplicate_names(true);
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
            let mut payload = false;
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
                payload = true;
            }
            let id = builder
                .member_ids()
                .last()
                .expect("a member was just added");
            let carried = Carried {
                index: member_index,
                payload,
            };
            builder.set_carried_by_id(id, carried)?;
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
        Ok(builder.allow_duplicate_names(false))
    }

    /// Refuses a set with a volume missing where no member is split, which its members don't show.
    fn check_whole_set(&self, later_volumes: &[Arc<ParsedFile>]) -> Result<()> {
        let mut order = VolumeOrder::after(self);
        for (index, volume) in later_volumes.iter().enumerate() {
            order
                .next(volume)
                .map_err(|error| error.in_volume(index + 1))?;
        }
        if later_volumes
            .last()
            .map_or(self, Arc::as_ref)
            .has_next_volume()
            == Some(true)
        {
            return Err(Error::MissingVolume.in_volume(later_volumes.len() + 1));
        }
        Ok(())
    }

    /// The targets of the legacy symlinks among `members`, this set's, by their place there.
    fn set_symlink_targets(
        &self,
        later_volumes: &[Arc<ParsedFile>],
        members: &[crate::rewrite_staging::VolumeSetMember],
        options: ArchiveReadOptions<'_>,
    ) -> Result<HashMap<usize, Vec<u8>>> {
        let links: Vec<usize> = (0..members.len())
            .filter(|&index| is_legacy_symlink_member(&members[index].member.meta))
            .collect();
        let Some(&last) = links.last() else {
            return Ok(HashMap::new());
        };
        let mut targets = Vec::new();
        let mut link = |_: &ExtractedEntryMeta, link: ExtractedLink<'_>| {
            targets.push(link.target().to_vec());
            Ok(())
        };
        let solid = self.is_solid();
        let emitting = Cell::new(false);
        let mut next = 0;
        let mut selector = |member: &ArchiveMember| {
            let is_link = links.binary_search(&next).is_ok();
            next += 1;
            emitting.set(is_link);
            // Solid history is read regardless.
            let history = solid && !member.meta.is_directory && !member.meta.is_redirection;
            Ok(if is_link || history {
                ExtractionDecision::Extract(Box::new(std::io::sink()))
            } else {
                ExtractionDecision::Skip
            })
        };
        self.extract_volume_feed(
            later_volumes
                .iter()
                .map(|volume| Ok(ParsedFile::clone(volume))),
            options,
            &mut |_| unreachable!("the selector supplies every writer"),
            Links::EmitChosen(&mut link, &emitting),
            Some(&mut selector),
            VolumeInput::ArrivingUpTo(last + 1),
        )?;
        Ok(links.into_iter().zip(targets).collect())
    }

    /// Has the files of a non-solid archive keep their packed data as it is,
    /// where [`Self::rewrite_builder`] left payloads to decode.
    ///
    /// A copied file stays encrypted as it was, so `options.password` must
    /// open it: a RAR 5 or RAR 7 file must pass its password check, and a
    /// RAR 2.9 to 4.x one is copied when the smallest file under its salt
    /// decodes with the password. Encrypted RAR 1.3 to 2.0 files, which have
    /// neither check nor salt, are coded again.
    pub(crate) fn copy_packed_data(
        &self,
        options: ArchiveReadOptions<'_>,
        builder: &mut Builder,
    ) -> Result<()> {
        let payloads = builder.rewrite_payloads()?;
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
                    return Ok(());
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
                    return Ok(());
                }
                crate::rar13::CopiedMember::of_entries(archive, &payload_entries)
                    .into_iter()
                    .map(|copied| copied.map(CopiedData::Rar13))
                    .collect()
            }
        };
        for (payload, copied) in payloads.into_iter().zip(copies) {
            if let Some(copied) = copied {
                builder.set_copied_by_id(payload.id, copied)?;
            }
        }
        Ok(())
    }
}
