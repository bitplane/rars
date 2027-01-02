//! Conservative preflight for the currently supported rewrite model.

use crate::{ArchiveMemberMeta, AttrSource, ParsedFile};
use std::collections::HashSet;

impl ParsedFile {
    /// Decodes comments in member order with one metadata traversal. Like
    /// `member_comment_at`, this does not retain resource limits from parsing.
    pub fn member_comments(&self, password: Option<&[u8]>) -> crate::Result<Vec<Option<Vec<u8>>>> {
        self.member_comments_with_options(crate::ArchiveReadOptions::with_optional_password(
            password,
        ))
    }

    /// [`Self::member_comments`] under per-comment output limits, decoder limits and cancellation.
    pub fn member_comments_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> crate::Result<Vec<Option<Vec<u8>>>> {
        options.check_cancelled()?;
        match self {
            ParsedFile::Rar13(a) => a
                .entries
                .iter()
                .map(|entry| {
                    let comment = entry.file_comment()?;
                    if let Some(comment) = &comment {
                        crate::output_limit::OutputBudget::new(options)
                            .check(comment.len() as u64, b"CMT")?;
                    }
                    Ok(comment)
                })
                .collect(),
            ParsedFile::Rar15To40(a) => a
                .files()
                .map(|file| file.file_comment_with_options(options))
                .collect(),
            ParsedFile::Rar50Plus(a) => {
                let mut comments: Vec<Option<&crate::rar50::FileHeader>> = Vec::new();
                for block in &a.blocks {
                    match block {
                        crate::rar50::Block::File(_) => comments.push(None),
                        crate::rar50::Block::Service(service) if service.name == b"CMT" => {
                            if let Some(comment) = comments.last_mut() {
                                if comment.replace(service).is_some() {
                                    return Err(crate::Error::InvalidHeader(
                                        "duplicate member comment records",
                                    ));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                comments
                    .into_iter()
                    .map(|comment| {
                        options.check_cancelled()?;
                        comment
                            .map(|service| {
                                service.decoded_comment_with_options(
                                    a,
                                    options,
                                    crate::rar50::CommentChecksum::Verify,
                                )
                            })
                            .transpose()
                    })
                    .collect()
            }
        }
    }

    /// Decodes a member comment by original archive index, including directories.
    /// Missing comments return `None`; an invalid index returns `EntryNotFound`.
    /// Duplicate RAR5 CMT records are refused rather than silently dropping one.
    /// This helper does not retain parsing/extraction resource policies.
    pub fn member_comment_at(
        &self,
        index: usize,
        password: Option<&[u8]>,
    ) -> crate::Result<Option<Vec<u8>>> {
        self.member_comment_at_with_options(
            index,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    /// [`Self::member_comment_at`] under per-call output limits, decoder limits and cancellation.
    pub fn member_comment_at_with_options(
        &self,
        index: usize,
        options: crate::ArchiveReadOptions<'_>,
    ) -> crate::Result<Option<Vec<u8>>> {
        options.check_cancelled()?;
        match self {
            ParsedFile::Rar13(a) => {
                let comment = a
                    .entries
                    .get(index)
                    .ok_or(crate::Error::EntryNotFound)?
                    .file_comment()?;
                if let Some(comment) = &comment {
                    crate::output_limit::OutputBudget::new(options)
                        .check(comment.len() as u64, b"CMT")?;
                }
                Ok(comment)
            }
            ParsedFile::Rar15To40(a) => a
                .files()
                .nth(index)
                .ok_or(crate::Error::EntryNotFound)?
                .file_comment_with_options(options),
            ParsedFile::Rar50Plus(a) => {
                let mut current = None;
                let mut next = 0;
                let mut found = false;
                let mut comment = None;
                for block in &a.blocks {
                    match block {
                        crate::rar50::Block::File(_) => {
                            if found {
                                break;
                            }
                            current = Some(next);
                            next += 1;
                            found = current == Some(index);
                        }
                        crate::rar50::Block::Service(service)
                            if current == Some(index) && service.name == b"CMT" =>
                        {
                            if comment.is_some() {
                                return Err(crate::Error::InvalidHeader(
                                    "duplicate member comment records",
                                ));
                            }
                            comment = Some(service);
                        }
                        _ => {}
                    }
                }
                if !found {
                    return Err(crate::Error::EntryNotFound);
                }
                comment
                    .map(|service| {
                        service.decoded_comment_with_options(
                            a,
                            options,
                            crate::rar50::CommentChecksum::Verify,
                        )
                    })
                    .transpose()
            }
        }
    }

    /// Decode the native target bytes carried as a legacy Unix symlink payload.
    /// This never follows a filesystem link. Payload integrity is checked, and a
    /// target larger than 64 KiB is refused before decoding.
    pub fn legacy_symlink_target_at(
        &self,
        index: usize,
        password: Option<&[u8]>,
    ) -> crate::Result<Option<Vec<u8>>> {
        self.legacy_symlink_target_at_with_options(
            index,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    /// [`Self::legacy_symlink_target_at`] under per-call output limits, decoder limits and cancellation.
    pub fn legacy_symlink_target_at_with_options(
        &self,
        index: usize,
        options: crate::ArchiveReadOptions<'_>,
    ) -> crate::Result<Option<Vec<u8>>> {
        options.check_cancelled()?;
        let member = self
            .members()
            .nth(index)
            .ok_or(crate::Error::EntryNotFound)?;
        if !member.is_legacy_unix_symlink() {
            return Ok(None);
        }
        let meta = &member.meta;
        crate::extraction_links::check_legacy_target_size(meta.unpacked_size, &meta.name)?;
        let target = self
            .read_member_at_with_options(index, options)?
            .ok_or(crate::Error::EntryNotFound)?;
        crate::extraction_links::validate_legacy_target(&target, &meta.name)?;
        Ok(Some(target))
    }

    /// Decode all legacy Unix link targets with one controlled traversal.
    /// Results follow original member order, including `None` for directories,
    /// ordinary files and modern redirections. No payloads are read when there
    /// are no legacy links. This never follows filesystem links.
    ///
    /// Independent non-link payloads are skipped. Solid predecessors through the
    /// last link are decoded and verified, but discarded. All collected targets
    /// must pass integrity and target validation before any are returned, and one
    /// larger than 64 KiB is refused before anything is decoded. Targets
    /// are retained in memory; this password-only helper uses default extraction
    /// policies and does not retain limits supplied during parsing.
    pub fn legacy_symlink_targets(
        &self,
        password: Option<&[u8]>,
    ) -> crate::Result<Vec<Option<Vec<u8>>>> {
        self.legacy_symlink_targets_with_options(crate::ArchiveReadOptions::with_optional_password(
            password,
        ))
    }

    /// [`Self::legacy_symlink_targets`] under per-call output limits, decoder limits and cancellation.
    pub fn legacy_symlink_targets_with_options(
        &self,
        options: crate::ArchiveReadOptions<'_>,
    ) -> crate::Result<Vec<Option<Vec<u8>>>> {
        use crate::{Error, ExtractionDecision, SharedBuffer};
        use std::sync::{Arc, Mutex};

        let ParsedFile::Rar15To40(legacy) = self else {
            return Ok(self.members().map(|_| None).collect());
        };
        let members: Vec<_> = self.members().collect();
        let Some(last) = members
            .iter()
            .rposition(|member| member.is_legacy_unix_symlink())
        else {
            return Ok((0..members.len()).map(|_| None).collect());
        };
        for member in members.iter().filter(|m| m.is_legacy_unix_symlink()) {
            let meta = &member.meta;
            crate::extraction_links::check_legacy_target_size(meta.unpacked_size, &meta.name)?;
        }
        let mut targets: Vec<Option<SharedBuffer>> = (0..members.len()).map(|_| None).collect();
        let solid = legacy.main.is_solid();
        let mut index = 0;
        self.extract_with_control(options, |member| {
            let current = index;
            index += 1;
            if current > last {
                return Ok(ExtractionDecision::Stop);
            }
            // Finding a legacy link above confines this traversal to
            // RAR1.5–4, whose member metadata has no redirection flag.
            if member.is_legacy_unix_symlink() {
                let bytes = Arc::new(Mutex::new(Some(Vec::new())));
                targets[current] = Some(SharedBuffer(bytes.clone()));
                Ok(ExtractionDecision::Extract(Box::new(SharedBuffer(bytes))))
            } else if solid && !member.meta.is_directory {
                Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
            } else {
                Ok(ExtractionDecision::Skip)
            }
        })?;
        targets
            .into_iter()
            .zip(members)
            .map(|(target, member)| {
                if !member.is_legacy_unix_symlink() {
                    return Ok(None);
                }
                let target =
                    target
                        .and_then(|target| target.lock().take())
                        .ok_or(Error::InvalidHeader(
                            "legacy link target disappeared while reading",
                        ))?;
                crate::extraction_links::validate_legacy_target(&target, &member.meta.name)?;
                Ok(Some(target))
            })
            .collect()
    }

    /// Configure a builder with supported source format, solid and encryption settings.
    /// Member data/comment passwords are retained separately when entries are copied.
    pub(crate) fn preserving_builder(
        &self,
        password: Option<&[u8]>,
    ) -> crate::Result<crate::Builder> {
        let issues = self.rewrite_preservation_issues();
        if !issues.is_empty() {
            return Err(crate::Error::InvalidArgument(
                "archive has unsupported preservation settings",
            ));
        }
        match self {
            ParsedFile::Rar13(archive) => {
                let password = if archive.entries.iter().any(|entry| entry.is_encrypted()) {
                    Some(
                        password
                            .filter(|value| !value.is_empty())
                            .ok_or(crate::Error::NeedPassword)?
                            .to_vec(),
                    )
                } else {
                    None
                };
                Ok(crate::Builder::new(crate::ArchiveVersion::Rar14)
                    .compression_level(Some(3))
                    .solid(archive.main.is_solid())
                    .password(password))
            }
            ParsedFile::Rar15To40(archive) => {
                let encrypted = archive.main.has_encrypted_headers()
                    || archive.files().any(|file| file.is_encrypted())
                    || archive.new_subs().any(|sub| sub.file.is_encrypted());
                let password = if encrypted {
                    Some(
                        password
                            .filter(|password| !password.is_empty())
                            .ok_or(crate::Error::NeedPassword)?
                            .to_vec(),
                    )
                } else {
                    None
                };
                let version = archive.preservation_version();
                Ok(crate::Builder::new(version)
                    .compression_level(Some(3))
                    .legacy_unpack_version(
                        (version == crate::ArchiveVersion::Rar20
                            && archive.files().any(|file| file.unp_ver == 26))
                        .then_some(26),
                    )
                    .solid(archive.main.is_solid())
                    // Preflight accepts one producer and at most one CMT record.
                    // Rar29 encrypts its comment with the headers rather than by a password of its own.
                    .archive_comment_password(
                        (version != crate::ArchiveVersion::Rar29
                            && archive.new_subs().any(|sub| sub.file.is_encrypted()))
                        .then(|| password.clone())
                        .flatten(),
                    )
                    .password(password)
                    .header_encryption(archive.main.has_encrypted_headers())
                    .legacy_archive_comment_metadata(
                        archive
                            .new_subs()
                            .find(|sub| sub.kind == crate::rar15_40::NewSubKind::ArchiveComment)
                            .map(|sub| (sub.file.file_time, sub.file.host_os)),
                    )
                    .recovery_percent(archive.rewrite_recovery_percent()))
            }
            ParsedFile::Rar50Plus(archive) => {
                let version = if archive
                    .files()
                    .any(|file| file.compression_info & 0x3f == 1)
                {
                    crate::ArchiveVersion::Rar70
                } else {
                    crate::ArchiveVersion::Rar50
                };
                let rar7_dictionary_size = archive
                    .files()
                    .find(|file| file.compression_info & 0x3f == 1)
                    .map(|file| {
                        file.decoded_compression_info()
                            .map(|info| info.dictionary_size)
                    })
                    .transpose()?;
                let encrypted = archive.main.encrypted_headers
                    || archive.blocks.iter().any(|block| match block {
                        crate::rar50::Block::File(file) | crate::rar50::Block::Service(file) => {
                            file.encrypted
                        }
                        _ => false,
                    });
                let password = if encrypted {
                    Some(
                        password
                            .filter(|password| !password.is_empty())
                            .ok_or(crate::Error::NeedPassword)?
                            .to_vec(),
                    )
                } else {
                    None
                };
                let archive_comment_encrypted = archive.blocks.iter().take_while(|block| !matches!(block, crate::rar50::Block::File(_)))
            .any(|block| matches!(block, crate::rar50::Block::Service(service) if service.name == b"CMT" && service.encrypted));
                let mut quick_open = false;
                let mut recovery_percent = None;
                for block in &archive.blocks {
                    if let crate::rar50::Block::Service(service) = block {
                        if service.name == b"QO" || service.name == b"RR" {
                            // An encrypted quick-open record is written anew
                            // and not read: RAR 7 can give it a password check
                            // value that does not match the password.
                            if !(service.name == b"QO" && service.encrypted) {
                                service.write_to(
                                    archive,
                                    password.as_deref(),
                                    &mut std::io::sink(),
                                )?;
                            }
                            quick_open |= service.name == b"QO";
                            if service.name == b"RR" {
                                recovery_percent =
                                    service.recovery_record()?.map(|record| record.percent);
                            }
                        }
                    }
                }
                let metadata = archive.main.extras.iter().find_map(|extra| match extra {
                    crate::rar50::MainExtraRecord::ArchiveMetadata(metadata) => {
                        Some(metadata.clone())
                    }
                    _ => None,
                });
                // Keep the checksum the members were written with.
                let blake2sp = archive.files().any(|file| file.hash.is_some());
                crate::Builder::new(version)
                    .compression_level(Some(3))
                    .dictionary_size(rar7_dictionary_size)
                    .solid(archive.main.is_solid())
                    .blake2sp(blake2sp)
                    .password(password.clone())
                    .header_encryption(archive.main.encrypted_headers)
                    .archive_comment_password(if archive_comment_encrypted {
                        password
                    } else {
                        None
                    })
                    .recovery_percent(recovery_percent)
                    .archive_metadata(metadata, archive.main.is_locked(), quick_open)
            }
        }
    }

    /// Whether each member's comment payload is encrypted, in archive member order.
    pub fn member_comment_encryption(&self) -> Vec<bool> {
        let ParsedFile::Rar50Plus(archive) = self else {
            return self.members().map(|_| false).collect();
        };
        let mut encrypted = Vec::new();
        for block in &archive.blocks {
            match block {
                crate::rar50::Block::File(_) => encrypted.push(false),
                crate::rar50::Block::Service(service) if service.name == b"CMT" => {
                    if let Some(last) = encrypted.last_mut() {
                        *last = service.encrypted;
                    }
                }
                _ => {}
            }
        }
        encrypted
    }

    /// Properties the current rewrite adapters cannot promise to preserve.
    ///
    /// An empty list certifies only the supported metadata subset, not payload
    /// integrity or byte-identical output. Legacy preservation accepts only
    /// ordinary unpacker-29 files with supported native metadata and encryption.
    /// Parsed unknown/incomplete RAR5 extras remain visible to this check even
    /// though ordinary extraction tolerates them. Source files must stay stable.
    pub(crate) fn rewrite_preservation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if self.sfx_offset() != 0 {
            issues.push("SFX executable prefix".into());
        }
        let mut link_targets = std::collections::HashMap::new();
        for (index, member) in self.members().enumerate() {
            let meta = &member.meta;
            let label = format!("member {index} ({:?})", String::from_utf8_lossy(&meta.name));
            let link = member.supported_redirection();
            if let Some(link) = link.filter(|link| link.redirection_type >= 4) {
                if link_targets.get(&link.target_name) != Some(&meta.unpacked_size) {
                    issues.push(format!(
                        "{label}: missing, forward or inconsistent redirection target"
                    ));
                }
            }
            if !meta.is_directory
                && (!meta.is_redirection || link.is_some_and(|link| link.redirection_type >= 4))
            {
                link_targets.insert(meta.name.clone(), meta.unpacked_size);
            }
            if crate::builder::validate_entry_name(meta.name.clone()).is_err() {
                issues.push(format!("{label}: unsupported output name"));
            }

            if meta.is_split_before || meta.is_split_after {
                issues.push(format!("{label}: split-volume layout"));
            }
            if meta.attr_source() == AttrSource::Unknown {
                issues.push(format!("{label}: unknown host attributes"));
            }
            if special_entry(meta)
                && member.supported_redirection().is_none()
                && !member.is_legacy_unix_symlink()
            {
                issues.push(format!("{label}: special entry type or directory contents"));
            }
            if (meta.attr_source() == AttrSource::Unix
                && (meta.file_attr & !0o177777 != 0
                    || (meta.is_directory && meta.file_attr & 0o170000 == 0o100000)))
                || (meta.attr_source() == AttrSource::Dos
                    && (meta.file_attr & 0x10 != 0) != meta.is_directory)
            {
                issues.push(format!("{label}: unsupported or inconsistent attributes"));
            }
        }
        match self {
            ParsedFile::Rar13(archive) => {
                issues.extend(archive.rewrite_preservation_issues());
            }
            ParsedFile::Rar15To40(archive) => {
                issues.extend(archive.rewrite_preservation_issues());
            }
            ParsedFile::Rar50Plus(archive) => {
                use crate::rar50::Block;
                let main = &archive.main;

                if main.is_volume() || main.volume_number.is_some() {
                    issues.push("volume layout".into());
                }

                use crate::rar50::{HFL_CHILD, HFL_SKIP_IF_UNKNOWN};
                // Service headers are written again with the writer's host,
                // so the source's Windows or Unix host is not metadata to keep.
                let known_host = |host: u64| matches!(host, 0 | 1);

                if !main.rewrite_metadata_complete
                    || main.archive_flags & !0x1f != 0
                    || main.block.flags & !(1 | HFL_SKIP_IF_UNKNOWN) != 0
                    || main.block.data_size.unwrap_or(0) != 0
                {
                    issues.push("main header metadata, extra records or unknown flags".into());
                }
                let mut derived_services = HashSet::new();
                for extra in &main.extras {
                    if let crate::rar50::MainExtraRecord::ArchiveMetadata(metadata) = extra {
                        if crate::rar50::write::headers::retained_archive_metadata(
                            metadata,
                            &crate::WriterResources::default(),
                        )
                        .is_err()
                        {
                            issues.push("unsupported archive metadata".into());
                        }
                    }
                }
                let mut index = 0;
                let mut comment_seen = false;
                let mut producer_seen = false;
                // Behind encrypted headers with a quick-open record the
                // producer block follows the files.
                let mut producer_after_files = false;
                for block in &archive.blocks {
                    match block {
                        Block::File(file) => {
                            if producer_after_files {
                                issues.push("unsupported producer service".into());
                            }
                            comment_seen = false;
                            if !file.rewrite_metadata_complete
                                || file.file_flags & !7 != 0
                                || file.block.flags & !0x1b != 0
                                || file.compression_info
                                    & if file.compression_info & 0x3f == 0 {
                                        !0x7fff
                                    } else {
                                        !0x1fffff
                                    }
                                    != 0
                            {
                                issues.push(format!(
                                    "member {index}: unsupported, duplicate or incomplete metadata"
                                ));
                            }
                            if file.compression_info & 0x3f > 1 {
                                issues.push(format!(
                                    "member {index}: source format requires an unsupported compression algorithm"
                                ));
                            }
                            if file.is_solid() && !main.is_solid() {
                                issues.push(format!(
                                    "member {index}: solid dependency without a solid archive"
                                ));
                            }
                            index += 1;
                        }
                        Block::Service(service) => {
                            if service.name == crate::rar50::producer::NAME {
                                if producer_seen
                                    || !crate::rar50::producer::is_replaceable(service, archive)
                                {
                                    issues.push("unsupported producer service".into());
                                }
                                producer_seen = true;
                                producer_after_files = index != 0;
                                continue;
                            }
                            if service.name == b"QO" || service.name == b"RR" {
                                // With encrypted headers RAR encrypts the
                                // quick-open data under the header key.
                                let encryption_allowed =
                                    service.name == b"QO" && main.encrypted_headers;
                                if !derived_services.insert(service.name.clone())
                                    || !service.rewrite_metadata_complete
                                    || service.encrypted && !encryption_allowed
                                    || service.modification_time().is_some()
                                    || service.file_times.is_some()
                                    || service.file_flags & !4 != 0
                                    || service.block.flags & !(3 | HFL_SKIP_IF_UNKNOWN) != 0
                                    || service.attributes != 0
                                    || !known_host(service.host_os)
                                    || service.compression_info != 0
                                    || (service.name == b"RR"
                                        && !service.recovery_record().ok().flatten().is_some_and(
                                            |record| (1..=100).contains(&record.percent),
                                        ))
                                {
                                    issues.push(format!(
                                        "unsupported derived service {:?}",
                                        String::from_utf8_lossy(&service.name)
                                    ));
                                }
                                continue;
                            }
                            // One CMT per owner (archive or preceding member).
                            // Other services and ambiguous duplicates remain rejected.
                            if comment_seen
                                || service.name != b"CMT"
                                || !service.rewrite_metadata_complete
                                || service.modification_time().is_some()
                                || service.file_times.is_some()
                                || service.file_flags & !4 != 0
                                || service.block.flags & !(3 | HFL_SKIP_IF_UNKNOWN | HFL_CHILD) != 0
                                || service.attributes != 0
                                || !known_host(service.host_os)
                                || service.compression_info & !0x7fff != 0
                                || service.compression_info & 0x7f != 0
                            {
                                issues.push(format!(
                                    "service record {:?}",
                                    String::from_utf8_lossy(&service.name)
                                ));
                            }
                            comment_seen = true;
                        }
                        Block::End(end) => {
                            // Canonical end headers contain only type, block flags
                            // and end flags. Reject extra fields instead of silently
                            // certifying metadata this reader does not expose.
                            if end.flags != 0
                                || end.block.flags & !HFL_SKIP_IF_UNKNOWN != 0
                                || end.block.header_size != 3
                            {
                                issues.push(
                                    "end header flags, volume continuation or extra metadata"
                                        .into(),
                                );
                            }
                        }
                        Block::Unknown(_) => issues.push("unknown archive block".into()),
                    }
                }
                if main.has_recovery_record() != derived_services.contains(b"RR".as_slice()) {
                    issues.push("recovery flag and service disagree".into());
                }
                for extra in &main.extras {
                    if let crate::rar50::MainExtraRecord::Locator(locator) = extra {
                        if locator.quick_open_offset.is_some_and(|offset| offset != 0)
                            && !derived_services.contains(b"QO".as_slice())
                            || locator
                                .recovery_record_offset
                                .is_some_and(|offset| offset != 0)
                                && !derived_services.contains(b"RR".as_slice())
                        {
                            issues.push("locator refers to a missing service".into());
                        }
                    }
                }
            }
        }
        issues
    }
}

pub(crate) fn special_entry(meta: &ArchiveMemberMeta) -> bool {
    let kind = meta.file_attr & 0o170000;
    meta.is_redirection
        || (meta.is_directory && meta.unpacked_size != 0)
        || (meta.attr_source() == AttrSource::Unix
            && !matches!(kind, 0 | 0o100000)
            && !(meta.is_directory && kind == 0o040000))
        || (meta.attr_source() == AttrSource::Dos && meta.file_attr & 0x400 != 0)
}

impl crate::ArchiveMember {
    /// Legacy Unix links store the native target as ordinary member data.
    pub fn is_legacy_unix_symlink(&self) -> bool {
        // Preserve this inspection API's historical Unix-attribute interpretation,
        // including BeOS. Filesystem extraction follows the wire host instead.
        self.meta.family == crate::ArchiveFamily::Rar15To40
            && self.meta.attr_source() == AttrSource::Unix
            && self.meta.file_attr & !0o7777 == 0o120000
            && !self.meta.is_directory
    }

    /// A redirection whose known kind and header metadata can be retained.
    pub fn supported_redirection(&self) -> Option<&crate::rar50::FileRedirection> {
        let crate::ArchiveMemberDetail::Rar50Plus {
            redirection: Some(link),
            ..
        } = &self.detail
        else {
            return None;
        };
        (link.supports_header(
            self.meta.host_os?,
            self.meta.file_attr,
            self.meta.is_directory,
        ) && (link.redirection_type != 1 || self.unix_symlink().is_some())
            && self.meta.packed_size == 0)
            .then_some(link)
    }

    /// Supported RAR5 Unix symbolic link metadata. No filesystem lookup occurs.
    pub fn unix_symlink(&self) -> Option<&crate::rar50::FileRedirection> {
        let crate::ArchiveMemberDetail::Rar50Plus {
            redirection: Some(link),
            ..
        } = &self.detail
        else {
            return None;
        };
        (link.is_supported_unix_symlink()
            && self.meta.host_os == Some(1)
            && self.meta.file_attr & !0o7777 == 0o120000
            && !self.meta.is_directory
            && (self.meta.unpacked_size == 0
                || self.meta.unpacked_size
                    == crate::filename::decode_rar50(&link.target_name).len() as u64)
            && self.meta.packed_size == 0)
            .then_some(link)
    }
}
