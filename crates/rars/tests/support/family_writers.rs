//! Writes archives through [`Builder`] from the fields of one family's headers, for tests that
//! say what goes into each header rather than how a member was added.
//!
//! What `Builder` refuses is refused here too. A test that needs an archive no writer should
//! make, such as one with a name that climbs out of the output directory, edits the bytes after.

#![allow(dead_code)]

use rars::{
    ArchiveVersion, Builder, EntrySource, FeatureSet, MemberCoding, Timestamp, WriteProgress,
    WriterResources,
};
use std::io::Write;
use std::path::Path;

const UNIX_TYPE_BITS: u32 = 0o170000;
const DOS_DIRECTORY: u32 = 0x10;

/// The time `Builder` stores as `dos`. Zero is how a header says there is none.
fn dos_timestamp(dos: u32) -> Option<Timestamp> {
    fn seconds(dos: u32) -> i64 {
        let field = |shift: u32, bits: u32| i64::from((dos >> shift) & ((1 << bits) - 1));
        // Only differences between nearby times matter, so every month can have 31 days.
        let days = (field(25, 7) * 12 + field(21, 4)) * 31 + field(16, 5);
        days * 86_400 + field(11, 5) * 3600 + field(5, 6) * 60 + field(0, 5) * 2
    }
    if dos == 0 {
        return None;
    }
    let mut at = 315_532_800 + i64::from((dos >> 25) * 366 * 86_400);
    for _ in 0..64 {
        let stored = rars::timestamp::dos_time(Timestamp::from_unix_seconds(at))
            .unwrap_or_else(|| panic!("no time is stored as {dos:#010x}"));
        if stored == dos {
            return Some(Timestamp::from_unix_seconds(at));
        }
        at += seconds(dos) - seconds(stored);
    }
    panic!("no time is stored as {dos:#010x}");
}

struct Member<'a> {
    name: &'a [u8],
    source: EntrySource,
    file_time: u32,
    file_attr: u32,
    unix: bool,
    password: Option<&'a [u8]>,
    file_comment: Option<&'a [u8]>,
}

struct Settings<'a> {
    target: ArchiveVersion,
    features: FeatureSet,
    compression_level: Option<u8>,
    dictionary_size: Option<usize>,
    method: rars::rar15_40::Rar29Method,
    coding: MemberCoding,
    comment: Option<&'a [u8]>,
    volume_size: Option<usize>,
}

fn builder(members: Vec<Member<'_>>, settings: Settings<'_>) -> rars::Result<Builder> {
    let features = settings.features;
    let mut builder = Builder::new(settings.target)
        .allow_duplicate_names(true)
        .solid(features.solid)
        .header_encryption(features.header_encryption)
        .compression_level(settings.compression_level)
        .dictionary_size(settings.dictionary_size.map(|size| size as u64))
        .compression_method(Some(settings.method))
        .comment(settings.comment.map(<[u8]>::to_vec))
        .volume_size(settings.volume_size);
    builder = match settings.coding {
        MemberCoding::Stored => builder.store(true),
        MemberCoding::Filtered(policy) => builder.filter_policy(Some(policy)),
        _ => builder,
    };
    if features.header_encryption {
        let password = members.iter().find_map(|member| member.password);
        builder = builder.password(password.map(<[u8]>::to_vec));
    }
    for member in members {
        let name = member.name.to_vec();
        let mtime = dos_timestamp(member.file_time);
        let mode = member.unix.then_some(member.file_attr);
        let directory = match mode {
            Some(mode) => mode & UNIX_TYPE_BITS == 0o040000,
            None => member.file_attr & DOS_DIRECTORY != 0,
        };
        if directory {
            builder.add_directory(name, mtime, mode)?;
        } else {
            builder.add_source(name, member.source, mtime, mode)?;
        }
        let id = builder.member_ids().last().expect("a member was added");
        if mode.is_none() {
            builder.set_dos_attributes_by_id(id, u64::from(member.file_attr))?;
        }
        builder.set_entry_encryption_by_id(id, member.password.map(<[u8]>::to_vec), None)?;
        if let Some(comment) = member.file_comment {
            builder.set_file_comment_by_id(id, Some(comment.to_vec()))?;
        }
    }
    Ok(builder)
}

/// The writers both older families have, over that family's own entry types.
macro_rules! legacy_writers {
    () => {
        fn archive<'a>(
            members: Vec<Member<'a>>,
            options: WriterOptions,
            coding: MemberCoding,
            comment: Option<&'a [u8]>,
        ) -> rars::Result<Vec<u8>> {
            builder(members, options.settings(coding, comment, None))?.to_bytes()
        }

        pub fn write_stored_archive(
            entries: &[StoredEntry<'_>],
            options: WriterOptions,
        ) -> rars::Result<Vec<u8>> {
            write_stored_archive_with_comment(entries, options, None)
        }

        pub fn write_stored_archive_with_comment(
            entries: &[StoredEntry<'_>],
            options: WriterOptions,
            comment: Option<&[u8]>,
        ) -> rars::Result<Vec<u8>> {
            let members = entries.iter().map(FileEntry::member).collect();
            archive(members, options, MemberCoding::Stored, comment)
        }

        pub fn write_compressed_archive(
            entries: &[FileEntry<'_>],
            options: WriterOptions,
        ) -> rars::Result<Vec<u8>> {
            write_compressed_archive_with_comment(entries, options, None)
        }

        pub fn write_compressed_archive_with_comment(
            entries: &[FileEntry<'_>],
            options: WriterOptions,
            comment: Option<&[u8]>,
        ) -> rars::Result<Vec<u8>> {
            let members = entries.iter().map(FileEntry::member).collect();
            archive(members, options, MemberCoding::Compressed, comment)
        }

        pub fn write_streaming_archive_to(
            entries: &[StreamingEntry],
            options: WriterOptions,
            coding: MemberCoding,
            comment: Option<&[u8]>,
            resources: &WriterResources,
            progress: Option<&dyn WriteProgress>,
            output: &mut dyn Write,
        ) -> rars::Result<()> {
            let members = entries.iter().map(StreamingEntry::member).collect();
            builder(members, options.settings(coding, comment, None))?
                .write_to(output, resources, progress)
        }

        pub fn write_stored_volumes(
            entry: StoredEntry<'_>,
            options: WriterOptions,
            volume_size: usize,
        ) -> rars::Result<Vec<Vec<u8>>> {
            let settings = options.settings(MemberCoding::Stored, None, Some(volume_size));
            builder(vec![entry.member()], settings)?.build_volumes(None)
        }

        pub fn write_compressed_volumes(
            entry: FileEntry<'_>,
            options: WriterOptions,
            volume_size: usize,
        ) -> rars::Result<Vec<Vec<u8>>> {
            write_compressed_volumes_with_progress(entry, options, volume_size, None)
        }

        pub fn write_compressed_volumes_with_progress(
            entry: FileEntry<'_>,
            options: WriterOptions,
            volume_size: usize,
            progress: Option<&dyn WriteProgress>,
        ) -> rars::Result<Vec<Vec<u8>>> {
            let settings = options.settings(MemberCoding::Compressed, None, Some(volume_size));
            builder(vec![entry.member()], settings)?.build_volumes(progress)
        }
    };
}

pub mod rar13 {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    pub struct FileEntry<'a> {
        pub name: &'a [u8],
        pub data: &'a [u8],
        pub file_time: u32,
        pub file_attr: u8,
        pub password: Option<&'a [u8]>,
        pub file_comment: Option<&'a [u8]>,
    }

    pub type StoredEntry<'a> = FileEntry<'a>;

    impl FileEntry<'_> {
        fn member(&self) -> Member<'_> {
            Member {
                name: self.name,
                source: EntrySource::from_bytes(self.data.to_vec()),
                file_time: self.file_time,
                file_attr: self.file_attr.into(),
                unix: false,
                password: self.password,
                file_comment: self.file_comment,
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct StreamingEntry {
        pub name: Vec<u8>,
        pub source: EntrySource,
    }

    impl StreamingEntry {
        pub fn new(name: impl Into<Vec<u8>>, source: EntrySource) -> Self {
            let name = name.into();
            Self { name, source }
        }

        fn member(&self) -> Member<'_> {
            Member {
                name: &self.name,
                source: self.source.clone(),
                file_time: 0,
                file_attr: 0,
                unix: false,
                password: None,
                file_comment: None,
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct WriterOptions {
        pub target: ArchiveVersion,
        pub features: FeatureSet,
        pub compression_level: Option<u8>,
    }

    impl Default for WriterOptions {
        fn default() -> Self {
            Self::new(ArchiveVersion::Rar14, FeatureSet::store_only())
        }
    }

    impl WriterOptions {
        pub fn new(target: ArchiveVersion, features: FeatureSet) -> Self {
            Self {
                target,
                features,
                compression_level: None,
            }
        }

        pub fn with_compression_level(mut self, level: u8) -> Self {
            self.compression_level = Some(level);
            self
        }

        fn settings<'a>(
            self,
            coding: MemberCoding,
            comment: Option<&'a [u8]>,
            volume_size: Option<usize>,
        ) -> Settings<'a> {
            Settings {
                target: self.target,
                features: self.features,
                compression_level: self.compression_level,
                dictionary_size: None,
                method: Default::default(),
                coding,
                comment,
                volume_size,
            }
        }
    }

    legacy_writers!();

    /// Gives the member `from` a name of the same length that `Builder` would refuse.
    pub fn rename_member(archive: &mut [u8], from: &[u8], to: &[u8]) {
        assert_eq!(from.len(), to.len());
        let at = archive
            .windows(from.len())
            .position(|window| window == from)
            .expect("the member is in the archive");
        // These headers have no checksum.
        archive[at..at + to.len()].copy_from_slice(to);
    }
}

pub mod rar15_40 {
    use super::*;
    use rars::rar15_40::Rar29Method;
    use rars::rar15_40::VolumeSink;
    use rars::FilterPolicy;

    #[derive(Debug, Clone, Copy)]
    pub struct FileEntry<'a> {
        pub name: &'a [u8],
        pub data: &'a [u8],
        pub file_time: u32,
        pub file_attr: u32,
        pub host_os: u8,
        pub password: Option<&'a [u8]>,
        pub file_comment: Option<&'a [u8]>,
    }

    pub type StoredEntry<'a> = FileEntry<'a>;

    /// Edits the header of the file `name`, keeping its checksum right.
    fn edit_file_header(archive: &mut [u8], name: &[u8], edit: impl FnOnce(&mut [u8])) {
        let parsed =
            rars::rar15_40::Archive::parse_with_options(archive, rars::ArchiveReadOptions::new())
                .unwrap();
        let file = parsed.files().find(|file| file.name == name).unwrap();
        let header = &mut archive[file.block.offset..];
        let size = usize::from(u16::from_le_bytes([header[5], header[6]]));
        edit(&mut header[..size]);
        let crc = rars::crc32::crc32(&header[2..size]) as u16;
        header[..2].copy_from_slice(&crc.to_le_bytes());
    }

    /// Changes what wrote the file `name`, and the attributes it wrote. `Builder` names only MS-DOS
    /// and Unix, and doesn't compress a link or split one across volumes.
    pub fn set_host(archive: &mut [u8], name: &[u8], host_os: u8, file_attr: u32) {
        edit_file_header(archive, name, |header| {
            header[15] = host_os;
            header[28..32].copy_from_slice(&file_attr.to_le_bytes());
        });
    }

    /// `Builder` writes Unix attributes with a Unix host and DOS ones without.
    fn is_unix(host_os: u8, file_attr: u32) -> bool {
        host_os == 3 && file_attr & UNIX_TYPE_BITS != 0
    }

    impl FileEntry<'_> {
        fn member(&self) -> Member<'_> {
            Member {
                name: self.name,
                source: EntrySource::from_bytes(self.data.to_vec()),
                file_time: self.file_time,
                file_attr: self.file_attr,
                unix: is_unix(self.host_os, self.file_attr),
                password: self.password,
                file_comment: self.file_comment,
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct StreamingEntry {
        pub name: Vec<u8>,
        pub source: EntrySource,
        pub file_time: u32,
        pub file_attr: u32,
        pub host_os: u8,
        pub password: Option<Vec<u8>>,
    }

    impl StreamingEntry {
        pub fn new(name: impl Into<Vec<u8>>, source: EntrySource) -> Self {
            Self {
                name: name.into(),
                source,
                file_time: 0,
                file_attr: 0,
                host_os: 3,
                password: None,
            }
        }

        pub fn with_file_time(mut self, file_time: u32) -> Self {
            self.file_time = file_time;
            self
        }

        pub fn with_file_attr(mut self, file_attr: u32) -> Self {
            self.file_attr = file_attr;
            self
        }

        pub fn with_host_os(mut self, host_os: u8) -> Self {
            self.host_os = host_os;
            self
        }

        pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
            self.password = Some(password.into());
            self
        }

        fn member(&self) -> Member<'_> {
            Member {
                name: &self.name,
                source: self.source.clone(),
                file_time: self.file_time,
                file_attr: self.file_attr,
                unix: is_unix(self.host_os, self.file_attr),
                password: self.password.as_deref(),
                file_comment: None,
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct WriterOptions {
        pub target: ArchiveVersion,
        pub features: FeatureSet,
        pub compression_level: Option<u8>,
        pub dictionary_size: Option<usize>,
        pub method: Rar29Method,
    }

    impl Default for WriterOptions {
        fn default() -> Self {
            Self::new(ArchiveVersion::Rar15, FeatureSet::store_only())
        }
    }

    impl WriterOptions {
        pub fn new(target: ArchiveVersion, features: FeatureSet) -> Self {
            Self {
                target,
                features,
                compression_level: None,
                dictionary_size: None,
                method: Rar29Method::Auto,
            }
        }

        pub fn with_method(mut self, method: Rar29Method) -> Self {
            self.method = method;
            self
        }

        pub fn with_compression_level(mut self, level: u8) -> Self {
            self.compression_level = Some(level);
            self
        }

        pub fn with_dictionary_size(mut self, size: usize) -> Self {
            self.dictionary_size = Some(size);
            self
        }

        fn settings<'a>(
            self,
            coding: MemberCoding,
            comment: Option<&'a [u8]>,
            volume_size: Option<usize>,
        ) -> Settings<'a> {
            Settings {
                target: self.target,
                features: self.features,
                compression_level: self.compression_level,
                dictionary_size: self.dictionary_size,
                method: self.method,
                coding,
                comment,
                volume_size,
            }
        }
    }

    legacy_writers!();

    pub fn write_rar29_compressed_archive_with_filter_policy(
        entries: &[FileEntry<'_>],
        options: WriterOptions,
        policy: FilterPolicy,
    ) -> rars::Result<Vec<u8>> {
        write_rar29_compressed_archive_with_filter_policy_and_progress(
            entries, options, policy, None,
        )
    }

    pub fn write_rar29_compressed_archive_with_filter_policy_and_progress(
        entries: &[FileEntry<'_>],
        options: WriterOptions,
        policy: FilterPolicy,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<Vec<u8>> {
        let members = entries.iter().map(FileEntry::member).collect();
        builder(
            members,
            options.settings(MemberCoding::Filtered(policy), None, None),
        )?
        .to_bytes_with_progress(progress)
    }

    pub fn write_compressed_volumes_to(
        entry: FileEntry<'_>,
        options: WriterOptions,
        volume_size: usize,
        sink: &mut dyn VolumeSink,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<()> {
        let settings = options.settings(MemberCoding::Compressed, None, Some(volume_size));
        builder(vec![entry.member()], settings)?.write_volumes_to(
            sink,
            &WriterResources::default(),
            progress,
        )
    }

    pub fn write_stored_volumes_to(
        entry: &StreamingEntry,
        options: WriterOptions,
        volume_size: usize,
        sink: &mut dyn VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<()> {
        write_volumes_to(
            std::slice::from_ref(entry),
            options,
            MemberCoding::Stored,
            volume_size,
            sink,
            resources,
            progress,
        )
    }

    pub fn write_volumes_to(
        entries: &[StreamingEntry],
        options: WriterOptions,
        coding: MemberCoding,
        volume_size: usize,
        sink: &mut dyn VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<()> {
        write_volumes_with_comment_to(
            entries,
            options,
            coding,
            None,
            volume_size,
            sink,
            resources,
            progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_volumes_with_comment_to(
        entries: &[StreamingEntry],
        options: WriterOptions,
        coding: MemberCoding,
        comment: Option<&[u8]>,
        volume_size: usize,
        sink: &mut dyn VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<()> {
        let members = entries.iter().map(StreamingEntry::member).collect();
        builder(
            members,
            options.settings(coding, comment, Some(volume_size)),
        )?
        .write_volumes_to(sink, resources, progress)
    }
}

pub mod rar50 {
    use super::*;
    use rars::rar15_40::VolumeSink;
    use rars::rar50::{ArchiveEntry, ArchiveMetadataEntry, Rar50Writer, WriterOptions};
    use rars::FilterPolicy;

    #[derive(Debug, Clone, Default)]
    pub struct ArchiveExtras<'a> {
        pub comment: Option<&'a [u8]>,
        pub metadata: Option<ArchiveMetadataEntry<'a>>,
        pub filter_policy: FilterPolicy,
        pub recovery_percent: Option<u64>,
    }

    impl<'a> ArchiveExtras<'a> {
        pub fn with_comment(mut self, comment: &'a [u8]) -> Self {
            self.comment = Some(comment);
            self
        }

        pub fn with_metadata(mut self, metadata: ArchiveMetadataEntry<'a>) -> Self {
            self.metadata = Some(metadata);
            self
        }

        pub fn with_filter_policy(mut self, policy: FilterPolicy) -> Self {
            self.filter_policy = policy;
            self
        }

        pub fn with_recovery_percent(mut self, percent: Option<u64>) -> Self {
            self.recovery_percent = percent;
            self
        }
    }

    pub fn builder(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
    ) -> rars::Result<Builder> {
        assert!(extras.metadata.is_none(), "use Rar50Writer for metadata");
        let features = options.features;
        let mut builder = Builder::new(options.target)
            .allow_duplicate_names(true)
            .solid(features.solid)
            .quick_open(features.quick_open)
            .blake2sp(features.blake2sp)
            .header_encryption(features.header_encryption)
            .compression_level(options.compression_level)
            .dictionary_size(options.dictionary_size)
            .filter_policy(Some(extras.filter_policy))
            .recovery_percent(extras.recovery_percent)
            .comment(extras.comment.map(<[u8]>::to_vec));
        if features.header_encryption {
            let password = entries.iter().find_map(|entry| entry.password.clone());
            builder = builder.password(password);
        }
        for entry in entries {
            assert!(
                entry.redirection.is_none() && entry.file_times.is_none(),
                "use Rar50Writer for redirections and time records"
            );
            let name = entry.name.clone();
            let mtime = entry.mtime.map(|seconds| {
                Timestamp::new(seconds.into(), entry.mtime_nanoseconds.unwrap_or(0))
                    .expect("nanoseconds below a second")
            });
            let mode = (entry.host_os == 1).then_some(entry.attributes as u32);
            if entry.is_directory {
                builder.add_directory(name, mtime, mode)?;
            } else {
                builder.add_source(name, entry.source.clone(), mtime, mode)?;
            }
            let id = builder.member_ids().last().expect("a member was added");
            if mode.is_none() && !entry.is_directory {
                builder.set_dos_attributes_by_id(id, entry.attributes)?;
            }
            let mut comment_password = None;
            for service in &entry.services {
                assert_eq!(service.name, b"CMT", "use Rar50Writer for other services");
                builder.set_file_comment_by_id(id, Some(service.data.clone()))?;
                comment_password = service.password.clone();
            }
            builder.set_entry_encryption_by_id(id, entry.password.clone(), comment_password)?;
        }
        Ok(builder)
    }

    /// Written to a file, which the writer seeks in and reads back where a stream can't be.
    pub fn write_archive_to_path(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
        resources: &WriterResources,
        path: &Path,
    ) -> rars::Result<Vec<u8>> {
        builder(entries, options, extras)?.write_to_path_with_resources(path, resources, None)?;
        Ok(std::fs::read(path)?)
    }

    pub fn write_streaming_archive_to(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
        resources: &WriterResources,
        output: &mut dyn Write,
    ) -> rars::Result<()> {
        write_streaming_archive_with_progress(entries, options, extras, resources, None, output)
    }

    pub fn write_streaming_archive_with_progress(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
        output: &mut dyn Write,
    ) -> rars::Result<()> {
        let mut writer = Rar50Writer::new(options)
            .entries(entries.iter().cloned())
            .archive_comment(extras.comment)
            .archive_metadata(extras.metadata)
            .filter_policy(extras.filter_policy)
            .recovery_percent(extras.recovery_percent);
        if let Some(progress) = progress {
            writer = writer.progress(progress);
        }
        writer.write_to(output, resources)
    }

    pub fn write_streaming_volumes_to(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
        volume_size: u64,
        sink: &mut dyn VolumeSink,
        resources: &WriterResources,
    ) -> rars::Result<()> {
        write_streaming_volumes_with_progress(
            entries,
            options,
            extras,
            volume_size,
            sink,
            resources,
            None,
        )
    }

    pub fn write_streaming_volumes_with_progress(
        entries: &[ArchiveEntry],
        options: WriterOptions,
        extras: ArchiveExtras<'_>,
        volume_size: u64,
        sink: &mut dyn VolumeSink,
        resources: &WriterResources,
        progress: Option<&dyn WriteProgress>,
    ) -> rars::Result<()> {
        builder(entries, options, extras)?
            .volume_size(Some(volume_size as usize))
            .write_volumes_to(sink, resources, progress)
    }
}
