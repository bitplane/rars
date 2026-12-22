// The public writers here are deprecated, and still call each other.
#![allow(deprecated)]

use super::*;
use crate::crc32::crc32_combine;
use crate::legacy_write::Prepared;
use crate::volume_sink::VolumeSink;
use std::io::{Read, Seek, SeekFrom};

/// A multiple of the cipher block, so only the last piece is ever padded.
const STREAM_CHUNK: usize = 64 * 1024;

/// Splits a stored member across volumes as it reads, so neither it nor the set is held.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_stored_volumes_to(
    entry: &StreamingEntry,
    options: WriterOptions,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    let mut member = Member::from_streaming(entry);
    // A stored volume set holds one file, whatever the attribute word says.
    member.is_directory = false;
    split_members(
        &[member],
        options,
        &MemberCoding::Stored,
        None,
        volume_size,
        sink,
        resources,
        progress,
    )
}

/// Packs members into one set in order, so one can end mid-volume and the next start there.
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_volumes_to(
    entries: &[StreamingEntry],
    options: WriterOptions,
    coding: MemberCoding,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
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

/// The comment goes in the first volume only, as RAR writes it.
#[allow(clippy::too_many_arguments)]
#[deprecated(
    since = "0.13.3",
    note = "use rars::Builder, which writes every format (store(true) for stored members); this becomes crate-private in 0.14.0"
)]
pub fn write_volumes_with_comment_to(
    entries: &[StreamingEntry],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    let members: Vec<_> = entries.iter().map(Member::from_streaming).collect();
    split_members(
        &members,
        options,
        &coding,
        archive_comment,
        volume_size,
        sink,
        resources,
        progress,
    )
}

/// The Builder's members, each read from its source as it is packed. The
/// Builder refuses retained metadata other than the directory flag in a
/// volume set, as the fragment headers have nowhere to carry it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_retained_volumes_to(
    entries: &[RetainedFileEntry<'_>],
    options: WriterOptions,
    coding: MemberCoding,
    archive_comment: Option<&[u8]>,
    header_password: Option<&[u8]>,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    if entries.iter().any(|entry| entry.copied.is_some()) {
        return Err(Error::InvalidArgument(
            "copied members are not supported in volume output",
        ));
    }
    let members: Vec<_> = entries.iter().map(Member::from_builder_entry).collect();
    split_locked_members(
        &members,
        options,
        &coding,
        archive_comment,
        header_password,
        volume_size,
        sink,
        resources,
        progress,
    )
}

/// Encrypted headers take the members' shared password.
#[allow(clippy::too_many_arguments)]
pub(super) fn split_members(
    members: &[Member<'_>],
    options: WriterOptions,
    coding: &MemberCoding,
    archive_comment: Option<&[u8]>,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    split_locked_members(
        members,
        options,
        coding,
        archive_comment,
        None,
        volume_size,
        sink,
        resources,
        progress,
    )
}

/// Members larger than [`stream_members_above`] are coded into the volumes
/// as they are read. `header_password` is the archive's own, if it has one.
#[allow(clippy::too_many_arguments)]
fn split_locked_members(
    members: &[Member<'_>],
    options: WriterOptions,
    coding: &MemberCoding,
    archive_comment: Option<&[u8]>,
    header_password: Option<&[u8]>,
    volume_size: usize,
    sink: &mut dyn VolumeSink,
    resources: &WriterResources,
    progress: Option<&dyn WriteProgress>,
) -> Result<()> {
    crate::write_stream::refuse_managed_memory(resources, options.target.family())?;
    let control =
        crate::write_progress::ResourceProgress::new(resources, progress.map(ProgressReporter));
    let progress = ProgressReporter(&control);
    crate::write_progress::check_cancelled(Some(progress))?;
    let plan = SetPlan::new(
        members,
        options,
        coding,
        archive_comment,
        header_password,
        volume_size,
    )?;

    let operation = if coding.compresses() {
        WriteOperation::Compression
    } else {
        WriteOperation::Emission
    };
    let total_bytes = plan
        .sizes
        .iter()
        .fold(0u64, |total, &size| total.saturating_add(size));
    let work = WorkTracker::operation(Some(progress), operation, total_bytes, members.len());
    let chain = if plan.solid && plan.codes {
        Some(SolidEncoder::for_chain(
            members,
            plan.options,
            coding,
            Some(plan.stream_above),
            resources,
            &work,
        )?)
    } else {
        None
    };
    let windowed = plan.codes && chain.is_none();
    let mut set = SetWriter {
        plan: &plan,
        coding,
        resources,
        work: &work,
        progress,
        sink: Some(sink),
        packer: None,
        data_keys: DataKeys::default(),
        chain,
        chain_continues: false,
    };
    if windowed {
        let window = VolumeWindow {
            options: plan.options,
            coding,
            stream_above: plan.stream_above,
            resources,
        };
        crate::legacy_write::write_windowed(
            &window,
            members,
            resources,
            &work,
            |index, member, prepared| match prepared {
                Prepared::Streams(admitted) => set.stream(index, member, admitted),
                Prepared::Coded(coded) => set.write(index, member, coded),
                Prepared::Copied(_) => unreachable!("a volume set refuses copied members"),
            },
        )?;
    } else {
        set.write_in_turn(members)?;
    }
    set.packer.expect("a set has a member").finish()?;
    work.finish_operation()?;
    crate::write_progress::check_cancelled(Some(progress))
}

/// What a set is written with, settled before anything is.
struct SetPlan<'m> {
    /// With the dictionary size filled in.
    options: WriterOptions,
    archive_comment: Option<&'m [u8]>,
    volume_size: u64,
    /// Whether any member is coded. Level 0 stores every member, so each is
    /// written from its own bytes as a stored one is, rather than loaded and
    /// handed back as a copy of itself. The set is still a compressed one:
    /// its headers are unchanged.
    codes: bool,
    solid: bool,
    stream_above: u64,
    header_password: Option<&'m [u8]>,
    /// Each member's unpacked size.
    sizes: Vec<u64>,
    /// See [`boundary_reserves`].
    reserves: Vec<u64>,
}

impl<'m> SetPlan<'m> {
    /// Checks the settings and every member against them.
    fn new(
        members: &[Member<'m>],
        mut options: WriterOptions,
        coding: &MemberCoding,
        archive_comment: Option<&'m [u8]>,
        header_password: Option<&'m [u8]>,
        volume_size: usize,
    ) -> Result<Self> {
        let stream_above = stream_members_above();
        validate_plan(
            options,
            coding.shape().volumes(true),
            archive_comment.is_some(),
            false,
        )?;
        if let MemberCoding::Filtered(policy) = coding {
            validate_rar29_filter_policy(policy, options.method)?;
        }
        let codes = coding.at_level(options.compression_level).compresses();
        let sizes = members
            .iter()
            .map(|member| measure_volume_member(member, options, coding, codes, stream_above))
            .collect::<Result<Vec<_>>>()?;
        let header_password = shared_header_password(options, header_password, members)?;
        if members.is_empty() {
            return Err(Error::InvalidArgument("a volume set needs a member"));
        }
        if volume_size == 0 {
            return Err(Error::InvalidArgument("volume size must be non-zero"));
        }
        let solid = options.features.solid && coding.compresses();
        if options.dictionary_size.is_none() {
            let reach = crate::write_plan::dictionary_reach(sizes.iter().copied(), solid);
            options.dictionary_size = Some(fitted_dictionary_size(options.target, reach));
        }
        let reserves = if writes_end_block(options.target) {
            vec![0; members.len()]
        } else {
            boundary_reserves(members, options.target)?
        };
        Ok(Self {
            options,
            archive_comment,
            volume_size: volume_size as u64,
            codes,
            solid,
            stream_above,
            header_password,
            sizes,
            reserves,
        })
    }
}

/// A member's size, once it is known to be one a volume set can hold.
fn measure_volume_member(
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    codes: bool,
    stream_above: u64,
) -> Result<u64> {
    let at = |stage| move |error| crate::write_stream::member_error(error, member.name, stage);
    let len = member.unpacked_size().map_err(at("reading source"))?;
    // A member coded in memory keeps to 32-bit sizes; one that streams holds neither copy.
    let in_memory = codes
        && !streams_member(member, options, coding, stream_above)
            .map_err(at("preparing volume member"))?;
    let validate = if in_memory {
        validate_volume_member
    } else {
        validate_member
    };
    validate(member.name, options.target, len).map_err(at("preparing volume member"))?;
    if member.file_comment.is_some() {
        return Err(Error::UnsupportedFeature {
            version: options.target,
            feature: "volume_file_comment",
        });
    }
    Ok(len)
}

/// Packs prepared members into the set, in order, on the calling thread.
struct SetWriter<'a> {
    plan: &'a SetPlan<'a>,
    coding: &'a MemberCoding,
    resources: &'a WriterResources,
    work: &'a WorkTracker<'a>,
    progress: ProgressReporter<'a>,
    /// Taken by `packer` when it opens.
    sink: Option<&'a mut dyn VolumeSink>,
    /// Opened once the first member's key is derived, so a bad password names the member.
    packer: Option<VolumePacker<'a>>,
    data_keys: DataKeys,
    /// The encoder a solid set shares.
    chain: Option<SolidEncoder>,
    /// Whether the next member continues the solid run.
    chain_continues: bool,
}

impl<'a> SetWriter<'a> {
    /// Codes and writes members one at a time: each member of a solid run
    /// needs the one before it, and a stored set has nothing to code.
    fn write_in_turn(&mut self, members: &[Member<'_>]) -> Result<()> {
        let (plan, coding, work) = (self.plan, self.coding, self.work);
        for (index, member) in members.iter().enumerate() {
            let name = member.name;
            let at = |stage| move |error| crate::write_stream::member_error(error, name, stage);
            work.entry_started(index, members.len(), name, plan.sizes[index]);
            let streams = plan.codes
                && streams_member(member, plan.options, coding, plan.stream_above)
                    .map_err(at("preparing volume member"))?;
            if streams {
                self.stream(index, member, None)?;
            } else if plan.codes && !member.is_directory {
                let encoded = encode_member(
                    member,
                    plan.options,
                    coding,
                    &mut self.chain,
                    false,
                    self.resources,
                    work,
                )
                .map_err(at("compressing volume member"))?;
                self.write(index, member, VolumeCoded::Encoded(encoded))?;
            } else {
                // Charged as a stored member in a single archive is: for the
                // buffer it goes through.
                let stored = &MemberCoding::Stored;
                let len = member.unpacked_size()?;
                let held = member_charge(member, plan.options, stored, len, None)?
                    .map(|charge| {
                        self.resources
                            .acquire_serialising_cancellable(charge, &|| work.is_cancelled())
                    })
                    .transpose()?;
                self.write(index, member, VolumeCoded::Copied(held))?;
            }
            member.bytes.release();
            work.entry_finished(index, members.len(), name, plan.sizes[index]);
        }
        Ok(())
    }

    fn open_packer(&mut self, name: &[u8]) -> Result<VolumePacker<'a>> {
        let plan = self.plan;
        let header_key = plan
            .header_password
            .map(HeaderKey::derive)
            .transpose()
            .map_err(|error| {
                crate::write_stream::member_error(error, name, "encrypting volume member")
            })?;
        let comment = encode_archive_comment(
            plan.archive_comment,
            plan.options,
            header_key.as_ref(),
            plan.header_password,
            &mut DataKeys::default(),
        )?;
        VolumePacker::new(
            self.sink.take().expect("the packer opens once"),
            plan.volume_size,
            plan.options.target,
            if plan.solid { MHD_SOLID } else { 0 },
            comment,
            header_key,
            self.progress,
        )
    }

    /// Codes a member into the volumes as it is read.
    fn stream(
        &mut self,
        index: usize,
        member: &Member<'_>,
        admitted: Option<MemoryPermit>,
    ) -> Result<()> {
        if self.packer.is_none() {
            self.packer = Some(self.open_packer(member.name)?);
        }
        let method = stream_member_into(
            self.packer.as_mut().expect("opened above"),
            member,
            self.plan.options,
            self.coding,
            &mut self.data_keys,
            self.plan.reserves[index],
            self.plan.solid.then_some(SolidLink {
                encoder: &mut self.chain,
                continues: self.chain_continues,
            }),
            self.resources,
            admitted,
            self.work,
        )
        .map_err(|error| {
            crate::write_stream::member_error(error, member.name, "compressing volume member")
        })?;
        // A streamed member is never empty, so only storing it ends the run.
        self.chain_continues = method != 0x30;
        Ok(())
    }

    /// Writes a member that was coded whole, or is copied from its own bytes.
    fn write(&mut self, index: usize, member: &Member<'_>, coded: VolumeCoded<'_>) -> Result<()> {
        let name = member.name;
        let options = self.plan.options;
        // Coding a member counted its bytes as work; copying one counts them as it goes.
        let copy_work = matches!(coded, VolumeCoded::Copied(_)).then_some(self.work);
        // The member's charge goes once its last fragment is written.
        let (packed, unpacked_size, method, final_crc, _held) = match coded {
            VolumeCoded::Encoded(encoded) => {
                let packed = match encoded.payload {
                    MemberPayload::Packed(packed) => Some(packed),
                    // Stored as it stands: its own bytes go into the volumes.
                    MemberPayload::Borrowed(_) | MemberPayload::Copied(_) => None,
                };
                (
                    packed,
                    encoded.unpacked_size,
                    encoded.method,
                    encoded.file_crc,
                    encoded.held,
                )
            }
            VolumeCoded::Copied(held) => {
                let len = member.unpacked_size()?;
                if member.is_directory && len != 0 {
                    return Err(crate::write_stream::member_error(
                        Error::InvalidArgument("directory source must be empty"),
                        name,
                        "preparing volume member",
                    ));
                }
                (None, len, 0x30, None, held)
            }
        };
        let packed_bytes = packed.as_deref().map(MemberBytes::Borrowed);
        let bytes = packed_bytes.as_ref().unwrap_or(&member.bytes);
        // Chained as the plain writer chains them: see `solid_chain_runs_on`.
        let solid_continuation =
            self.plan.solid && (method != 0x30 || member.is_directory) && self.chain_continues;
        self.chain_continues = solid_chain_runs_on(
            self.chain_continues,
            member.is_directory,
            method,
            unpacked_size,
            packed.as_ref().is_some_and(|data| !data.is_empty()),
        );
        let encrypting =
            |error| crate::write_stream::member_error(error, name, "encrypting volume member");
        let cipher = CipherPlan::new(options.target, member.password, &mut self.data_keys)
            .map_err(encrypting)?;
        let packed_source_len = match &packed {
            Some(packed) => packed.len() as u64,
            None => member.unpacked_size()?,
        };
        let packed_len = cipher.packed_len(packed_source_len)?;
        let payload = PackedStream::open(
            bytes,
            packed_source_len,
            &cipher,
            Some(self.progress),
            copy_work,
        )
        .map_err(encrypting)?;
        let volume_member = VolumeMember {
            head: FragmentHead {
                name,
                target: options.target,
                unpacked_size,
                file_time: member.file_time,
                file_attr: member.file_attr,
                host_os: member.host_os,
                method,
                dictionary_flags: if member.is_directory && options.target != ArchiveVersion::Rar15
                {
                    FHD_DIRECTORY_MASK
                } else {
                    dictionary_flags_for_options(options)?
                },
                file_flags: writer_file_flags(member.password, None, solid_continuation)
                    | if cipher.salt().is_some() { FHD_SALT } else { 0 },
                salt: cipher.salt(),
            },
            packed_len,
            final_crc,
            payload,
        };
        if self.packer.is_none() {
            let mut opened = self.open_packer(name)?;
            if self.plan.sizes.len() == 1 {
                opened.expect_only(&volume_member)?;
            }
            self.packer = Some(opened);
        }
        self.packer
            .as_mut()
            .expect("opened above")
            .write_member(volume_member, self.plan.reserves[index])
    }
}

/// RAR 1.5 and 2.0 volumes have no end block, so a reader moves to the next
/// volume only when the last member in one continues there. Each entry is the
/// room to leave after that member's last byte so the next member with data
/// starts in the same volume; empty members between them have no data to
/// split, so their headers are counted too.
fn boundary_reserves(members: &[Member<'_>], target: ArchiveVersion) -> Result<Vec<u64>> {
    let mut reserves = vec![0u64; members.len()];
    for index in (0..members.len().saturating_sub(1)).rev() {
        let next = &members[index + 1];
        let header = header_len_bound(next, target)?;
        reserves[index] = if next.unpacked_size()? == 0 {
            header.saturating_add(reserves[index + 1])
        } else {
            header.saturating_add(1)
        };
    }
    Ok(reserves)
}

/// At least the length of a member's RAR 1.5 or 2.0 file header, which has no
/// salt: only the name and whether the sizes need high words change it.
fn header_len_bound(member: &Member<'_>, target: ArchiveVersion) -> Result<u64> {
    let unpacked_size = member.unpacked_size()?;
    let mut header = Vec::new();
    write_file_header(
        &mut header,
        &FileRecord {
            head_type: FILE_HEAD,
            name: member.name,
            unpacked_size,
            file_crc: 0,
            // Coding or cipher padding can make the packed size the larger.
            packed_size: unpacked_size.saturating_add(64),
            file_time: 0,
            file_attr: 0,
            host_os: 0,
            target,
            method: 0x30,
            dictionary_flags: 0,
            flags: 0,
            salt: None,
            extra: &[],
        },
    )?;
    Ok(header.len() as u64)
}

/// What every fragment header of a member says, apart from the fragment's size and CRC.
struct FragmentHead<'a> {
    name: &'a [u8],
    target: ArchiveVersion,
    unpacked_size: u64,
    file_time: u32,
    file_attr: u32,
    host_os: u8,
    method: u8,
    dictionary_flags: u16,
    file_flags: u16,
    salt: Option<[u8; 8]>,
}

impl FragmentHead<'_> {
    fn header(
        &self,
        split_before: bool,
        split_after: bool,
        packed_size: u64,
        file_crc: u32,
        header_key: Option<&HeaderKey>,
    ) -> Result<Vec<u8>> {
        let mut flags = self.file_flags;
        if split_before {
            flags |= FHD_SPLIT_BEFORE;
        }
        if split_after {
            flags |= FHD_SPLIT_AFTER;
        }
        let mut header = Vec::new();
        write_file_header(
            &mut header,
            &FileRecord {
                head_type: FILE_HEAD,
                name: self.name,
                unpacked_size: self.unpacked_size,
                file_crc,
                packed_size,
                file_time: self.file_time,
                file_attr: self.file_attr,
                host_os: self.host_os,
                target: self.target,
                method: self.method,
                dictionary_flags: self.dictionary_flags,
                flags,
                salt: self.salt,
                extra: &[],
            },
        )?;
        let mut out = Vec::new();
        write_header(&mut out, &header, header_key)?;
        Ok(out)
    }
}

/// A member's header fields and a reader over its packed bytes.
struct VolumeMember<'a> {
    head: FragmentHead<'a>,
    packed_len: u64,
    /// Known when packing worked it out; otherwise found while copying the payload.
    final_crc: Option<u32>,
    payload: PackedStream<'a>,
}

/// A fragment just written behind its placeholder header.
struct Fragment {
    header_len: u64,
    continued: bool,
    split_after: bool,
    len: u64,
    crc: u32,
}

/// Packs members into volumes; end blocks wait for the close, when it is known whether more follow.
struct VolumePacker<'a> {
    sink: &'a mut dyn VolumeSink,
    volume_size: u64,
    target: ArchiveVersion,
    /// Flags beyond the volume ones every main header carries, such as solid.
    main_flags: u16,
    /// Built once, so every look at the first volume's head sees the same salt.
    comment: Vec<u8>,
    header_key: Option<HeaderKey>,
    progress: ProgressReporter<'a>,
    tail_len: u64,
    open: Option<OpenVolume>,
    index: u64,
    total_volumes: Option<usize>,
}

struct OpenVolume {
    out: Box<dyn crate::volume_sink::VolumeOutput>,
    used: u64,
    fragments: u64,
    /// The last fragment in it finishes its member.
    ends_member: bool,
    /// CRC32 of the volume's bytes so far, as they end up once headers are patched.
    crc: u32,
}

impl<'a> VolumePacker<'a> {
    fn new(
        sink: &'a mut dyn VolumeSink,
        volume_size: u64,
        target: ArchiveVersion,
        main_flags: u16,
        comment: Vec<u8>,
        header_key: Option<HeaderKey>,
        progress: ProgressReporter<'a>,
    ) -> Result<Self> {
        let mut packer = Self {
            sink,
            volume_size,
            target,
            main_flags,
            comment,
            header_key,
            progress,
            tail_len: 0,
            open: None,
            index: 0,
            total_volumes: None,
        };
        packer.tail_len = packer.tail(0, false, 0)?.len() as u64;
        Ok(packer)
    }

    /// Works out the set's size up front when `member` is the only one.
    fn expect_only(&mut self, member: &VolumeMember<'_>) -> Result<()> {
        let header_len = self
            .header_len(&member.head, member.packed_len)
            .map_err(|error| {
                crate::write_stream::member_error(error, member.head.name, "writing volume member")
            })?;
        let overhead = self.head(0)?.len() as u64 + header_len + self.tail_len;
        if let Some(payload) = self.volume_size.checked_sub(overhead).filter(|&p| p > 0) {
            let total = member.packed_len.div_ceil(payload).max(1);
            self.sink.expect_volumes(total)?;
            self.total_volumes = usize::try_from(total).ok();
        }
        Ok(())
    }

    /// Payload room left in the open volume once `ahead` more bytes are in it.
    fn room_after(&self, ahead: u64) -> u64 {
        let used = self.open.as_ref().map_or(0, |volume| volume.used);
        self.volume_size
            .saturating_sub(used + self.tail_len + ahead)
    }

    /// Header length depends only on the member, not on the fragment.
    fn header_len(&self, head: &FragmentHead<'_>, packed_len: u64) -> Result<u64> {
        let probe = packed_len.min(self.volume_size);
        Ok(head
            .header(false, true, probe, 0, self.header_key.as_ref())?
            .len() as u64)
    }

    /// `reserve` is the room to leave after the member's last byte, or it goes on into the next volume.
    fn write_member(&mut self, mut member: VolumeMember<'_>, reserve: u64) -> Result<()> {
        let name = member.head.name;
        self.write_fragments(&mut member, reserve).map_err(|error| {
            crate::write_stream::member_error(error, name, "writing volume member")
        })
    }

    fn write_fragments(&mut self, member: &mut VolumeMember<'_>, reserve: u64) -> Result<()> {
        let header_len = self.header_len(&member.head, member.packed_len)?;
        let mut start = 0;
        // A fragment can be empty, so `start` alone doesn't say whether one came before.
        let mut continued = false;
        loop {
            crate::write_progress::check_cancelled(Some(self.progress))?;
            if self.open.is_none() {
                self.start_volume()?;
            }
            let volume = self.open.as_ref().expect("volume started");
            let room = self
                .volume_size
                .saturating_sub(volume.used)
                .saturating_sub(self.tail_len)
                .saturating_sub(header_len);
            let remaining = member.packed_len - start;
            // A member with no data still needs room for its header.
            let header_fits = volume.used + self.tail_len + header_len <= self.volume_size;
            if !header_fits || (room == 0 && remaining > 0) {
                self.close_full_volume()?;
                continue;
            }
            let len = self.fragment_len(remaining, room, reserve)?;
            let split_after = start + len < member.packed_len;
            // The header carries the CRC of what follows it, so it goes out as
            // a placeholder and is patched once the payload has been copied.
            let volume = self.open.as_mut().expect("volume started");
            volume.out.write_all(&vec![0; header_len as usize])?;
            let fragment_crc = member.payload.copy(len, &mut *volume.out)?;
            let file_crc = match (split_after, member.final_crc) {
                (true, _) => fragment_crc,
                (false, Some(crc)) => crc,
                (false, None) => member.payload.unpacked_crc(),
            };
            self.close_fragment(
                &member.head,
                Fragment {
                    header_len,
                    continued,
                    split_after,
                    len,
                    crc: fragment_crc,
                },
                file_crc,
            )?;
            start += len;
            continued = true;
            if !split_after {
                return Ok(());
            }
            self.close_volume(true)?;
        }
    }

    /// Closes the open volume because the next fragment does not fit in it.
    fn close_full_volume(&mut self) -> Result<()> {
        let volume = self.open.as_ref().expect("volume open");
        if volume.fragments == 0 {
            return Err(Error::InvalidArgument(
                "volume size is too small to hold the volume headers",
            ));
        }
        // Readers would stop at this volume: see `boundary_reserves`.
        if volume.ends_member && !writes_end_block(self.target) {
            return Err(Error::InvalidArgument(
                "volume size is too small to hold the end of one member and the start of the next",
            ));
        }
        self.close_volume(true)
    }

    /// How many of a member's `remaining` bytes go into the fragment about to
    /// close in the open volume, which has `room` for them. The last byte goes
    /// on into the next volume if it would leave less than `reserve` after it.
    fn fragment_len(&self, remaining: u64, room: u64, reserve: u64) -> Result<u64> {
        if remaining == 0 || remaining > room || room - remaining >= reserve {
            return Ok(remaining.min(room));
        }
        let volume = self.open.as_ref().expect("volume open");
        if remaining == 1 && volume.fragments == 0 {
            // A fresh volume would do the same again.
            return Err(Error::InvalidArgument(
                "volume size is too small to hold the end of one member and the start of the next",
            ));
        }
        Ok(remaining - 1)
    }

    /// Patches the header of the fragment just written behind it and counts it into the volume.
    fn close_fragment(
        &mut self,
        head: &FragmentHead<'_>,
        fragment: Fragment,
        file_crc: u32,
    ) -> Result<()> {
        let Fragment {
            header_len,
            continued,
            split_after,
            len,
            crc,
        } = fragment;
        let header = head.header(
            continued,
            split_after,
            len,
            file_crc,
            self.header_key.as_ref(),
        )?;
        let volume = self.open.as_mut().expect("volume started");
        let header_at = volume.out.stream_position()? - len - header_len;
        crate::write_stream::patch_header(
            &mut volume.out,
            header_at,
            header_len,
            &header,
            Error::WriterFailure("legacy file header changed length when patched"),
        )?;
        volume.crc = crc32_combine(volume.crc, crc32(&header), header_len);
        volume.crc = crc32_combine(volume.crc, crc, len);
        volume.used += header_len + len;
        volume.fragments += 1;
        volume.ends_member = !split_after;
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        if self.open.is_some() {
            self.close_volume(false)?;
        }
        Ok(())
    }

    fn head(&self, index: u64) -> Result<Vec<u8>> {
        let mut main_flags = MHD_VOLUME | self.main_flags;
        if self.header_key.is_some() {
            main_flags |= MHD_PASSWORD;
        }
        if index == 0 {
            main_flags |= MHD_FIRSTVOLUME;
        }
        let mut head = Vec::new();
        head.extend_from_slice(RAR15_SIGNATURE);
        write_main_header(&mut head, main_flags);
        // Later volumes carry it in their tail instead: see `tail`.
        if index == 0 {
            write_lead(
                &mut head,
                self.target,
                &self.comment,
                self.header_key.as_ref(),
                Some(self.progress),
            )?;
        }
        Ok(head)
    }

    fn start_volume(&mut self) -> Result<()> {
        self.tail_len = self.tail(self.index, false, 0)?.len() as u64;
        let head = self.head(self.index)?;
        let mut out = self.sink.start_volume(self.index)?;
        out.write_all(&head)?;
        self.open = Some(OpenVolume {
            out,
            used: head.len() as u64,
            fragments: 0,
            ends_member: false,
            crc: crc32(&head),
        });
        Ok(())
    }

    fn close_volume(&mut self, more: bool) -> Result<()> {
        let mut volume = self.open.take().expect("volume open");
        let tail = self.tail(self.index, more, volume.crc)?;
        let len = volume.used + tail.len() as u64;
        if len > self.volume_size {
            return Err(Error::WriterFailure(
                "legacy volume came out longer than the volume size",
            ));
        }
        volume.out.write_all(&tail)?;
        volume.out.flush()?;
        drop(volume.out);
        self.sink.finish_volume(self.index, len)?;
        self.progress.report(WriteProgressEvent::VolumeFinished {
            volume_index: self.index as usize,
            total_volumes: if more {
                self.total_volumes
            } else {
                Some(self.index as usize + 1)
            },
            bytes: len,
        });
        self.index += 1;
        crate::write_progress::check_cancelled(Some(self.progress))
    }

    /// A later volume's producer record goes after its files, so a split
    /// member's header comes first, as RAR writes it and python-rarfile reads it.
    /// `data_crc` covers the volume up to the tail; the end block's CRC takes in the producer record too.
    fn tail(&self, index: u64, more: bool, data_crc: u32) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if index > 0 {
            write_producer(
                &mut out,
                self.target,
                self.header_key.as_ref(),
                Some(self.progress),
            )?;
        }
        let data_crc = crc32_combine(data_crc, crc32(&out), out.len() as u64);
        match &self.header_key {
            Some(key) => {
                write_encrypted_end_block(&mut out, &volume_end_block(index, more, data_crc), key)?
            }
            None if writes_end_block(self.target) => {
                out.extend_from_slice(&volume_end_block(index, more, data_crc))
            }
            None => {}
        }
        Ok(out)
    }
}

/// Room kept past a streamed block for cipher bytes held from the last one and the final padding.
const SEAL_MARGIN: u64 = 32;

/// A streamed member commits to compression when its first volume fills
/// unless what it has coded by then grew by more than 1/`COMMIT_GROWTH`.
/// That much of the member is only a sample: LZ grows random bytes by a
/// fraction of a percent, so carrying on costs little, while storing gives up
/// whatever the rest would have saved.
const COMMIT_GROWTH: u64 = 128;

/// RAR 1.5's adaptive Huffman grows random bytes by about 1.0-1.2% at the
/// levels that code literal runs (3 to 5), more than RAR 2.0 to 4.x's LZ
/// does, so 1/128 stored any member whose first volume was noise. Levels 1
/// and 2 code no literal runs and grow noise by about 12%, so a noisy first
/// volume still stores there: committing would cost that on all-noise input.
const RAR15_COMMIT_GROWTH: u64 = 48;

#[cfg(test)]
std::thread_local! {
    static COMMIT_GROWTH_HERE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Runs `write` with members committing if they grew by at most 1/`growth`; `u64::MAX` allows none.
#[cfg(test)]
pub(super) fn with_commit_growth<T>(growth: u64, write: impl FnOnce() -> T) -> T {
    let was = COMMIT_GROWTH_HERE.replace(Some(growth));
    let result = write();
    COMMIT_GROWTH_HERE.set(was);
    result
}

/// The growth, as a fraction 1/n, a member's first volume may show and still commit.
fn commit_growth(target: ArchiveVersion) -> u64 {
    #[cfg(test)]
    if let Some(growth) = COMMIT_GROWTH_HERE.get() {
        return growth;
    }
    match target {
        ArchiveVersion::Rar15 => RAR15_COMMIT_GROWTH,
        _ => COMMIT_GROWTH,
    }
}

/// Codes a member into the set as it reads; volumes are handed on as they fill.
#[allow(clippy::too_many_arguments)]
fn stream_member_into(
    packer: &mut VolumePacker<'_>,
    member: &Member<'_>,
    options: WriterOptions,
    coding: &MemberCoding,
    data_keys: &mut DataKeys,
    reserve: u64,
    solid: Option<SolidLink<'_>>,
    resources: &WriterResources,
    admitted: Option<MemoryPermit>,
    progress: &WorkTracker<'_>,
) -> Result<u8> {
    let mut out = StreamedFragments {
        head: FragmentHead {
            name: member.name,
            target: options.target,
            unpacked_size: member.unpacked_size()?,
            file_time: member.file_time,
            file_attr: member.file_attr,
            host_os: member.host_os,
            method: 0x30,
            dictionary_flags: dictionary_flags_for_options(options)?,
            file_flags: 0,
            salt: None,
        },
        packer,
        password: member.password,
        continues: solid.as_ref().is_some_and(|link| link.continues),
        header_len: 0,
        continued: false,
        len: 0,
        crc: Crc32::new(),
        first_at: None,
        committed: false,
        held: Vec::new(),
        reserve,
        last: None,
    };
    stream_member_admitted(
        &mut out, member, options, coding, data_keys, solid, resources, admitted, progress,
    )
}

/// Rewinding for a stored copy only works in the open volume, so a member commits when its first one fills.
struct StreamedFragments<'p, 'a, 'm> {
    packer: &'p mut VolumePacker<'a>,
    head: FragmentHead<'m>,
    password: Option<&'m [u8]>,
    continues: bool,
    header_len: u64,
    /// The open fragment follows one in an earlier volume.
    continued: bool,
    len: u64,
    crc: Crc32,
    /// Where the payload starts, while the member is still in its first volume.
    first_at: Option<u64>,
    committed: bool,
    /// Opening bytes that did not fit before anything was coded to judge the member by.
    held: Vec<u8>,
    /// The room to leave after the member's last byte: see [`boundary_reserves`].
    reserve: u64,
    /// A byte that would leave less than `reserve` after it, kept until it is
    /// known whether it is the member's last.
    last: Option<u8>,
}

impl StreamedFragments<'_, '_, '_> {
    fn set_method(&mut self, method: u8) {
        self.head.method = method;
        let continuation = self.continues && method != 0x30;
        self.head.file_flags = writer_file_flags(self.password, None, continuation)
            | if self.head.salt.is_some() {
                FHD_SALT
            } else {
                0
            };
    }

    /// Payload room left in the open volume, once `last` is in it too.
    fn room(&self) -> u64 {
        let last = u64::from(self.last.is_some());
        self.packer.room_after(self.header_len + self.len + last)
    }

    /// Writes a placeholder header where payload fits after it, in a fresh volume if this one is full.
    fn open_fragment(&mut self) -> Result<()> {
        loop {
            crate::write_progress::check_cancelled(Some(self.packer.progress))?;
            if self.packer.open.is_none() {
                self.packer.start_volume()?;
            }
            if self.packer.room_after(self.header_len) > 0 {
                break;
            }
            self.packer.close_full_volume()?;
        }
        let volume = self.packer.open.as_mut().expect("volume started");
        volume.out.write_all(&vec![0; self.header_len as usize])?;
        if !self.continued {
            self.first_at = Some(volume.used + self.header_len);
        }
        self.len = 0;
        self.crc = Crc32::new();
        Ok(())
    }

    fn fragment(&self, split_after: bool) -> Fragment {
        Fragment {
            header_len: self.header_len,
            continued: self.continued,
            split_after,
            len: self.len,
            crc: self.crc.finish(),
        }
    }
}

impl StreamedOut for StreamedFragments<'_, '_, '_> {
    fn begin(&mut self, salt: Option<[u8; 8]>, sizes: HeaderPayload) -> Result<()> {
        self.head.salt = salt;
        self.set_method(sizes.method);
        self.header_len = self.packer.header_len(&self.head, sizes.unpacked_size)?;
        self.open_fragment()
    }

    fn goes_on(&mut self, packed: u64, block: u64, coded: u64, unpacked: u64) -> bool {
        if self.committed {
            return true;
        }
        if packed + block >= unpacked {
            return false;
        }
        // A PPMd member's opening bytes code nothing yet, so they wait in `held` for evidence.
        if coded == 0 || self.held.len() as u64 + block + SEAL_MARGIN <= self.room() {
            return true;
        }
        self.committed = packed + block <= coded + coded / commit_growth(self.head.target);
        self.committed
    }

    fn commit(&mut self) {
        self.committed = true;
    }

    fn write_packed(&mut self, bytes: &[u8]) -> Result<()> {
        if !self.committed && (!self.held.is_empty() || self.room() < bytes.len() as u64) {
            self.held.extend_from_slice(bytes);
            return Ok(());
        }
        let held = std::mem::take(&mut self.held);
        self.write_through(&held)?;
        self.write_through(bytes)
    }

    fn restart(&mut self) -> Result<()> {
        let at = self.first_at.ok_or(Error::WriterFailure(
            "streamed volume member restarted after its first volume closed",
        ))?;
        let volume = self.packer.open.as_mut().expect("fragment open");
        volume.out.seek(SeekFrom::Start(at))?;
        self.len = 0;
        self.crc = Crc32::new();
        self.held.clear();
        self.last = None;
        self.committed = true;
        self.set_method(0x30);
        Ok(())
    }

    fn finish(&mut self, sizes: HeaderPayload) -> Result<()> {
        // A member that ends uncommitted has packed smaller than it is, so it keeps what it holds.
        self.committed = true;
        let held = std::mem::take(&mut self.held);
        self.write_through(&held)?;
        self.set_method(sizes.method);
        while let Some(last) = self.last.take() {
            let remaining = self.len + 1;
            let room = self.len + self.room();
            if self.packer.fragment_len(remaining, room, self.reserve)? == remaining {
                self.put(&[last])?;
            } else {
                self.next_volume()?;
                self.last = Some(last);
            }
        }
        let fragment = self.fragment(false);
        self.packer
            .close_fragment(&self.head, fragment, sizes.file_crc)
    }
}

impl StreamedFragments<'_, '_, '_> {
    /// Writes committed bytes, all but the last if it may have to go on into the next volume.
    fn write_through(&mut self, bytes: &[u8]) -> Result<()> {
        let Some((&end, before)) = bytes.split_last() else {
            return Ok(());
        };
        if let Some(last) = self.last.take() {
            self.put(&[last])?;
        }
        if self.room() >= bytes.len() as u64 + self.reserve {
            return self.put(bytes);
        }
        self.put(before)?;
        if self.room() > self.reserve {
            return self.put(&[end]);
        }
        self.last = Some(end);
        Ok(())
    }

    /// Writes bytes as they are, closing each volume as it fills.
    fn put(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let room = self.room();
            if room == 0 {
                self.next_volume()?;
                continue;
            }
            let take = room.min(bytes.len() as u64) as usize;
            let volume = self.packer.open.as_mut().expect("fragment open");
            volume.out.write_all(&bytes[..take])?;
            self.crc.update(&bytes[..take]);
            self.len += take as u64;
            bytes = &bytes[take..];
        }
        Ok(())
    }

    /// Ends the open fragment and its volume, and goes on in the next.
    fn next_volume(&mut self) -> Result<()> {
        if !self.committed {
            return Err(Error::WriterFailure(
                "streamed volume member split before it committed",
            ));
        }
        let fragment = self.fragment(true);
        let crc = fragment.crc;
        self.packer.close_fragment(&self.head, fragment, crc)?;
        self.packer.close_volume(true)?;
        self.continued = true;
        self.first_at = None;
        self.open_fragment()
    }
}

/// Fixed once so both reads of the source produce the same ciphertext.
pub(super) struct CipherPlan<'a> {
    target: ArchiveVersion,
    password: Option<&'a [u8]>,
    #[cfg(feature = "encryption")]
    rar30: Option<([u8; 8], Rar30Cipher)>,
}

impl<'a> CipherPlan<'a> {
    pub(super) fn new(
        target: ArchiveVersion,
        password: Option<&'a [u8]>,
        data_keys: &mut DataKeys,
    ) -> Result<Self> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = data_keys;
            match password {
                None => Ok(Self { target, password }),
                Some(_) => Err(Error::FeatureDisabled {
                    feature: "encryption",
                }),
            }
        }
        #[cfg(feature = "encryption")]
        {
            let rar30 = match (password, target) {
                (None, _) | (Some(_), ArchiveVersion::Rar15 | ArchiveVersion::Rar20) => None,
                (
                    Some(secret),
                    ArchiveVersion::Rar29 | ArchiveVersion::Rar30 | ArchiveVersion::Rar40,
                ) => Some(data_keys.rar30(secret)?),
                _ => return Err(Error::UnsupportedVersion(target)),
            };
            Ok(Self {
                target,
                password,
                rar30,
            })
        }
    }

    pub(super) fn salt(&self) -> Option<[u8; 8]> {
        #[cfg(feature = "encryption")]
        {
            self.rar30.as_ref().map(|(salt, _)| *salt)
        }
        #[cfg(not(feature = "encryption"))]
        None
    }

    /// RAR 2.0 onwards encrypts in 16-byte blocks and pads the last one.
    pub(super) fn pads(&self) -> bool {
        self.password.is_some() && self.target != ArchiveVersion::Rar15
    }

    pub(super) fn packed_len(&self, unpacked: u64) -> Result<u64> {
        if self.pads() {
            unpacked
                .checked_add(15)
                .map(|len| len & !15)
                .ok_or(Error::InvalidArgument("RAR 1.5 block size overflows"))
        } else {
            Ok(unpacked)
        }
    }

    /// Encrypts a whole member's packed data where it lies, padded if it must be.
    pub(super) fn encrypt_packed(
        &self,
        data: &mut Vec<u8>,
        progress: Option<ProgressReporter<'_>>,
    ) -> Result<()> {
        let Some(mut cipher) = self.start()? else {
            return Ok(());
        };
        if cipher.pads() {
            data.resize(data.len().next_multiple_of(16), 0);
        }
        for chunk in data.chunks_mut(STREAM_CHUNK) {
            crate::write_progress::check_cancelled(progress)?;
            cipher.encrypt(chunk);
        }
        Ok(())
    }

    pub(super) fn start(&self) -> Result<Option<Cipher>> {
        let Some(password) = self.password else {
            return Ok(None);
        };
        #[cfg(not(feature = "encryption"))]
        {
            let _ = password;
            Err(Error::FeatureDisabled {
                feature: "encryption",
            })
        }
        #[cfg(feature = "encryption")]
        {
            Ok(Some(match (&self.rar30, self.target) {
                (Some((_, cipher)), _) => Cipher::Rar30(Box::new(cipher.clone())),
                (None, ArchiveVersion::Rar15) => Cipher::Rar15(Rar15Cipher::new(password)),
                (None, _) => Cipher::Rar20(Box::new(Rar20Cipher::new(password))),
            }))
        }
    }
}

pub(super) enum Cipher {
    #[cfg(feature = "encryption")]
    Rar15(Rar15Cipher),
    #[cfg(feature = "encryption")]
    Rar20(Box<Rar20Cipher>),
    #[cfg(feature = "encryption")]
    Rar30(Box<Rar30Cipher>),
}

impl Cipher {
    /// RAR 2.0 onwards encrypts whole 16-byte blocks; RAR 1.5 a byte at a
    /// time, so its last bytes go out as they are.
    pub(super) fn pads(&self) -> bool {
        match self {
            #[cfg(feature = "encryption")]
            Self::Rar15(_) => false,
            #[cfg(feature = "encryption")]
            Self::Rar20(_) | Self::Rar30(_) => true,
            #[cfg(not(feature = "encryption"))]
            _ => unreachable!("no cipher without the encryption feature"),
        }
    }

    pub(super) fn encrypt(&mut self, data: &mut [u8]) {
        match self {
            #[cfg(feature = "encryption")]
            Self::Rar15(cipher) => cipher.crypt_in_place(data),
            #[cfg(feature = "encryption")]
            Self::Rar20(cipher) => cipher
                .encrypt_in_place(data)
                .expect("chunks are block aligned"),
            #[cfg(feature = "encryption")]
            Self::Rar30(cipher) => cipher
                .encrypt_in_place(data)
                .expect("chunks are block aligned"),
            #[cfg(not(feature = "encryption"))]
            _ => {
                let _ = data;
                unreachable!("no cipher without the encryption feature")
            }
        }
    }
}

/// The member as stored: read in pieces, encrypted and padded if asked.
pub(super) struct PackedStream<'a> {
    reader: Box<dyn Read + 'a>,
    expected: u64,
    left: u64,
    cipher: Option<Cipher>,
    pads: bool,
    buffer: Vec<u8>,
    position: usize,
    unpacked_crc: Crc32,
    progress: Option<ProgressReporter<'a>>,
    work: Option<&'a WorkTracker<'a>>,
}

impl<'a> PackedStream<'a> {
    pub(super) fn open(
        bytes: &MemberBytes<'a>,
        expected: u64,
        cipher: &CipherPlan<'_>,
        progress: Option<ProgressReporter<'a>>,
        work: Option<&'a WorkTracker<'a>>,
    ) -> Result<Self> {
        let mut reader = bytes.open()?;
        // An empty member is never filled, so it is checked for growth here.
        if expected == 0 {
            crate::write_stream::check_source_length(
                &mut reader,
                0,
                0,
                "entry source size changed while writing",
            )?;
        }
        Ok(Self {
            reader,
            expected,
            left: expected,
            cipher: cipher.start()?,
            pads: cipher.pads(),
            buffer: Vec::with_capacity(STREAM_CHUNK + 16),
            position: 0,
            unpacked_crc: Crc32::new(),
            progress,
            work,
        })
    }

    pub(super) fn unpacked_crc(&self) -> u32 {
        self.unpacked_crc.finish()
    }

    /// Copies the next `len` packed bytes to `out`, returning their CRC.
    pub(super) fn copy(&mut self, mut len: u64, out: &mut dyn Write) -> Result<u32> {
        let mut crc = Crc32::new();
        while len > 0 {
            if self.position == self.buffer.len() {
                self.fill()?;
            }
            let take = len.min((self.buffer.len() - self.position) as u64) as usize;
            let bytes = &self.buffer[self.position..self.position + take];
            crc.update(bytes);
            out.write_all(bytes)?;
            self.position += take;
            len -= take as u64;
        }
        Ok(crc.finish())
    }

    fn fill(&mut self) -> Result<()> {
        const CHANGED: &str = "entry source size changed while writing";
        crate::write_progress::check_cancelled(self.progress)?;
        if self.left == 0 {
            return Err(Error::WriterFailure(
                "legacy volume payload ran past the member",
            ));
        }
        let want = self.left.min(STREAM_CHUNK as u64) as usize;
        self.buffer.clear();
        self.buffer.resize(want, 0);
        crate::write_stream::read_source_exact(&mut self.reader, &mut self.buffer, CHANGED)?;
        self.left -= want as u64;
        self.unpacked_crc.update(&self.buffer);
        if let Some(work) = self.work {
            work.advance(want as u64);
        }
        if self.left == 0 {
            crate::write_stream::check_source_length(
                &mut self.reader,
                self.expected,
                self.expected,
                CHANGED,
            )?;
            if self.pads {
                self.buffer.resize(want.next_multiple_of(16), 0);
            }
        }
        if let Some(cipher) = &mut self.cipher {
            cipher.encrypt(&mut self.buffer);
        }
        self.position = 0;
        Ok(())
    }
}

/// A member ready for a volume set.
enum VolumeCoded<'a> {
    Encoded(EncodedMember<'a>),
    /// Written from its own bytes, with the charge for copying them.
    Copied(Option<MemoryPermit>),
}

/// Lets a volume set's independent members into a window and codes them.
struct VolumeWindow<'o> {
    options: WriterOptions,
    coding: &'o MemberCoding,
    stream_above: u64,
    resources: &'o WriterResources,
}

impl<'a> crate::legacy_write::Windowed<'a> for VolumeWindow<'_> {
    type Member = Member<'a>;
    type Coded = VolumeCoded<'a>;

    // A streamed member spreads its coding across the pool when nothing else
    // runs.
    const STREAMS_ALONE: bool = true;

    fn name(member: &'a Member<'a>) -> &'a [u8] {
        member.name
    }

    fn bytes(member: &'a Member<'a>) -> &'a MemberBytes<'a> {
        &member.bytes
    }

    fn is_copied(_: &'a Member<'a>) -> bool {
        false
    }

    fn admission(
        &self,
        member: &'a Member<'a>,
        _: bool,
        work: &WorkTracker<'_>,
    ) -> Result<crate::legacy_write::Admission> {
        admission(
            member,
            self.options,
            self.coding,
            Some(self.stream_above),
            work,
        )
        .map_err(|error| {
            crate::write_stream::member_error(error, member.name, "preparing volume member")
        })
    }

    fn code(
        &self,
        member: &'a Member<'a>,
        unpacked_size: u64,
        mut held: Option<MemoryPermit>,
        work: &WorkTracker<'_>,
    ) -> Result<VolumeCoded<'a>> {
        let (options, coding) = (self.options, self.coding);
        let code = || {
            // A member its samples say will not compress is copied into the
            // set as a stored member is, never loaded, and keeps the charge a
            // copy needs.
            if member.is_directory || samples_say_store(member, options, coding, work)? {
                let stored = &MemberCoding::Stored;
                match (
                    member_charge(member, options, stored, unpacked_size, None)?,
                    &mut held,
                ) {
                    (Some(charge), Some(permit)) => permit.shrink_to(charge),
                    (None, _) => held = None,
                    (Some(_), None) => {}
                }
                return Ok(VolumeCoded::Copied(held));
            }
            encode_measured(
                member,
                options,
                coding,
                &mut None,
                unpacked_size,
                false,
                held,
                self.resources,
                work,
            )
            .map(VolumeCoded::Encoded)
        };
        code().map_err(|error| {
            crate::write_stream::member_error(error, member.name, "compressing volume member")
        })
    }
}
