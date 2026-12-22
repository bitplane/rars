use super::*;
use crate::extraction_links::{decode_legacy_output, legacy_meta_is_link, LinkMode};
use crate::output_limit::OutputBudget;
use crate::source::{ArchiveSource, RangeReader};
use crate::stored_copy::CopyError;
use crate::volume_extract::{
    check_decoded_size, settle_split, LazyChain, SplitFailure, SplitFormat, VolumeEnd, VolumeFeed,
};
use std::ops::Range;

impl crate::volume_extract::VolumeFamily for Archive {
    const EMPTY: &'static str = "RAR 1.5 volume set is empty";
    const SPLIT_BEFORE: &'static str = "RAR 1.5 split entry is missing its first part";
    const INTERRUPTED: &'static str = "RAR 1.5 split entry is interrupted by a regular entry";

    fn of(archive: crate::Archive) -> Option<Self> {
        match archive {
            crate::Archive::Rar15To40(archive) => Some(archive),
            _ => None,
        }
    }

    fn split_before(file: &FileHeader) -> bool {
        file.is_split_before()
    }

    fn split_after(file: &FileHeader) -> bool {
        file.is_split_after()
    }

    fn solid_member(&self, file: &FileHeader) -> bool {
        self.main.is_solid() || file.is_solid()
    }

    fn volume_end(&self) -> VolumeEnd {
        VolumeEnd::of(self.main.is_volume(), self.end_has_next_volume())
    }

    fn extract_split<'o>(
        &self,
        first: &FileHeader,
        feed: &mut VolumeFeed<'_, 'o, Self>,
        session: &mut <Self as crate::member_batches::Sequential>::Session<'o>,
        budget: &mut OutputBudget,
        open: &mut crate::member_batches::OpenOn<'_, ExtractedEntryMeta>,
        links: &mut Links<'_>,
    ) -> std::result::Result<Self, SplitFailure<Self>> {
        let options = feed.options();
        extract_split(self, first, feed, options, session, budget, open, links)
    }
}

/// Decodes a split member while its later volumes arrive; returns the volume holding its end.
///
/// When it fails with a member error handler set, the rest of its volumes
/// are still read, so the walk can go on to the members after it.
#[allow(clippy::too_many_arguments)]
fn extract_split(
    volume: &Archive,
    first: &FileHeader,
    feed: &mut VolumeFeed<'_, '_, Archive>,
    options: crate::ArchiveReadOptions<'_>,
    session: &mut DecoderSession<'_>,
    budget: &mut OutputBudget,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    links: &mut Links<'_>,
) -> std::result::Result<Archive, SplitFailure<Archive>> {
    validate_split_fragment(first, session.password)?;
    let allowance = session.allowance.clone();
    let mut walk = SplitWalk::new(feed, volume, first, &allowance)?;
    let salvage = options.salvage;
    let walked = extract_split_walk(
        volume, first, &mut walk, salvage, session, budget, open, links,
    );
    settle_split(
        walked,
        move || walk.into_last_volume(),
        &options,
        &budget.control,
        &first.name,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_split_walk(
    volume: &Archive,
    first: &FileHeader,
    walk: &mut SplitWalk<'_, '_, '_>,
    salvage: bool,
    session: &mut DecoderSession<'_>,
    budget: &mut OutputBudget,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    links: &mut Links<'_>,
) -> Result<Option<Box<dyn Write>>> {
    let password = session.password;
    let allowance = session.allowance.clone();
    let meta = ExtractedEntryMeta {
        name_is_unicode: first.name_is_unicode(),
        name: first.name.clone(),
        file_time: first.file_time,
        mtime_refinement: first.mtime_refinement(),
        attr: first.attr,
        host_os: first.host_os,
        is_directory: false,
    };
    // Parts written before the size was known record it only in the last header.
    let lazy = first.known_unp_size().is_none()
        && decodes_unsized(
            first,
            budget,
            links.mode() == LinkMode::Emit && legacy_meta_is_link(&meta),
        );
    let sized;
    let first = if lazy {
        // Its volumes are fetched as the decoder reaches them, and its size
        // checked against the last one's header at the end.
        let mut header = first.clone();
        header.unp_size = UNSIZED;
        sized = header;
        &sized
    } else if first.known_unp_size().is_none() {
        let mut header = first.clone();
        match walk.prefetch() {
            Ok(last) => header.unp_size = last.unp_size,
            // Salvaging, the volumes there are are still decoded, size
            // unknown, until the walk's failure stops the decoder.
            Err(_) if salvage => header.unp_size = UNSIZED,
            Err(error) => return Err(error),
        }
        sized = header;
        &sized
    } else {
        first
    };
    budget.check(first.unp_size, &first.name)?;
    check_legacy_size(&meta, first.unp_size, links.mode())?;
    let first_reader = volume
        .source
        .owned_range_reader(first.packed_range.clone())?;
    let control = budget.control.clone();
    decode_legacy_output(
        &meta,
        &allowance,
        &control,
        links,
        || open(&meta),
        |writer| {
            budget.run(&first.name, writer, |mut writer| {
                if first.is_stored() {
                    return write_stored(
                        first,
                        lazy,
                        first_reader,
                        walk,
                        password,
                        &volume.key_cache,
                        &mut writer,
                        &allowance,
                    )
                    .map_err(|error| match walk.explanation(&error) {
                        Some(explained) => first.entry_error("extracting", explained),
                        None => error,
                    });
                }
                let decoded = {
                    let salvage = walk.options.salvage;
                    let mut reader = packed_reader(
                        LazyChain::new(&mut *walk, first_reader),
                        first,
                        password,
                        &volume.key_cache,
                        &allowance,
                        salvage,
                    )?;
                    session.decode_split_to(&mut reader, first, &mut writer)
                };
                let decoded = decoded
                    .map_err(|error| first.entry_error("extracting", walk.explain(error)))?;
                let last = walk
                    .finish()
                    .map_err(|error| first.entry_error("extracting", error))?;
                if lazy {
                    // Decoded to its stream's end-of-file marker.
                    return check_decoded_size(last.unp_size, Some(decoded.len))
                        .and_then(|()| last.crc_result(decoded.crc, password))
                        .map_err(|error| first.entry_error("extracting", walk.explain(error)));
                }
                last.decoded_result(decoded, password).map_err(|error| {
                    let error = match error {
                        // The member's own CRC matched, whatever its fragments' say.
                        Error::MemberEndedEarly { .. } => error,
                        error => walk.explain(error),
                    };
                    first.entry_error("extracting", error)
                })
            })
        },
    )
    .map_err(|error| walk.failure.take().unwrap_or(error))
}

/// The size an unsized split member is decoded to: its stream's end, or the
/// volumes' end for a stored one.
const UNSIZED: u64 = usize::MAX as u64;

/// Whether a split member whose first part doesn't record its size can be
/// decoded as its volumes arrive, so that a caller asked for each volume in
/// turn sees its output between them. RAR 2.9 and later streams end with an
/// end-of-file marker for the decoder to stop at; RAR 1.5 and 2.0 ones need
/// the size. So do an output limit, a symbolic link's target, which is read
/// whole, and an encrypted stored member, whose cipher padding only the size
/// tells from its data. Their volumes are all fetched before decoding.
fn decodes_unsized(first: &FileHeader, budget: &OutputBudget, link: bool) -> bool {
    !budget.is_limited()
        && !link
        && if first.is_stored() {
            !first.is_encrypted()
        } else {
            first.unp_ver >= 29
        }
}

#[allow(clippy::too_many_arguments)]
fn write_stored(
    first: &FileHeader,
    lazy: bool,
    first_reader: RangeReader<'static>,
    walk: &mut SplitWalk<'_, '_, '_>,
    password: Option<&[u8]>,
    key_cache: &KeyCache,
    writer: &mut dyn Write,
    allowance: &Allowance,
) -> Result<()> {
    if lazy {
        return write_unsized_stored(first, first_reader, walk, writer, allowance);
    }
    let expected_len = usize::try_from(first.unp_size)
        .map_err(|_| Error::InvalidHeader("RAR 1.5 split unpacked size overflows usize"))?;
    // Salvaged without its size, which only a missing volume held, the
    // member is copied to where its volumes end, short of the cipher
    // padding, and the walk's failure ends it before the size is checked.
    let unsized_salvage = walk.options.salvage && first.unp_size == UNSIZED;
    let padded = first.is_encrypted() && first.unp_ver >= 20 && !unsized_salvage;
    let expected_packed_len = if padded {
        expected_len
            .checked_add(15)
            .map(|len| len & !15)
            .ok_or(Error::InvalidHeader(
                "RAR 2.x encrypted split stored size overflows",
            ))?
    } else {
        expected_len
    };
    let mut crc = Crc32::new();
    let salvage = walk.options.salvage;
    let copied = match password {
        #[cfg(feature = "encryption")]
        Some(password) if padded && first.unp_ver >= 29 => {
            let cipher = key_cache.rar30(password, first.salt)?;
            crate::stored_copy::copy_cbc_crc32(
                &mut LazyChain::new(&mut *walk, first_reader),
                &cipher,
                cipher.iv(),
                expected_len as u64,
                &mut crc,
                writer,
                allowance,
                (!salvage).then_some(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "RAR encrypted payload is not block aligned",
                    )
                }),
            )
        }
        _ => match packed_reader(
            LazyChain::new(&mut *walk, first_reader),
            first,
            password,
            key_cache,
            allowance,
            salvage,
        )? {
            PackedReader::Plain(mut chain) => crate::stored_copy::copy_crc32(
                &mut chain,
                expected_len as u64,
                expected_len as u64,
                &mut crc,
                writer,
                allowance,
            ),
            reader => crate::stored_copy::copy(
                &mut reader.take(expected_len as u64),
                expected_len as u64,
                false,
                &mut |chunk: &[u8]| crc.update(chunk),
                writer,
                allowance,
            ),
        },
    };
    let copied = write_error_first(copied)?;
    let last = walk.finish()?.clone();
    if walk.state.0 != expected_packed_len {
        return Err(Error::InvalidHeader(
            "RAR 1.5 split stored file has wrong reassembled size",
        ));
    }
    if copied? != expected_len as u64 {
        return Err(Error::InvalidHeader(
            "RAR 1.5 split stored file ended before unpacked size",
        ));
    }
    last.crc_result(crc.finish(), password)
        .map_err(|error| last.entry_error("extracting", error))
}

/// Fails at once for output that can't be written. Any other failed copy waits
/// for the rest of the member's volumes, whose headers may explain it better.
fn write_error_first(
    copied: std::result::Result<u64, CopyError>,
) -> Result<std::result::Result<u64, CopyError>> {
    match copied {
        Err(error @ CopyError::Write(_)) => Err(error.into()),
        copied => Ok(copied),
    }
}

/// Copies an unencrypted stored member of unknown size to the end of its
/// last fragment, then checks its length and CRC against the last header.
fn write_unsized_stored(
    first: &FileHeader,
    first_reader: RangeReader<'static>,
    walk: &mut SplitWalk<'_, '_, '_>,
    writer: &mut dyn Write,
    allowance: &Allowance,
) -> Result<()> {
    debug_assert!(!first.is_encrypted());
    let mut crc = Crc32::new();
    let copied = crate::stored_copy::copy_crc32(
        &mut LazyChain::new(&mut *walk, first_reader),
        UNSIZED,
        UNSIZED,
        &mut crc,
        writer,
        allowance,
    );
    let copied = write_error_first(copied)?;
    let last = walk.finish()?.clone();
    let copied = copied?;
    check_decoded_size(last.unp_size, Some(copied))?;
    last.crc_result(crc.finish(), None)
        .map_err(|error| last.entry_error("extracting", error))
}

pub(super) fn packed_reader<'a>(
    chain: LazyChain<'a>,
    first: &FileHeader,
    password: Option<&[u8]>,
    key_cache: &KeyCache,
    allowance: &Allowance,
    salvage: bool,
) -> Result<PackedReader<'a>> {
    if !first.is_encrypted() {
        return Ok(PackedReader::Plain(chain));
    }
    let password = password.expect("encrypted split fragments were admitted with a password");
    Ok(PackedReader::Encrypted(Boxed::try_new(
        || {
            DecryptingReader::with_allowance(
                chain,
                first.unp_ver,
                password,
                first.salt,
                key_cache,
                allowance,
            )
            .map(|reader| reader.dropping_cut_block(salvage))
        },
        allowance,
    )?))
}

pub(super) fn validate_split_fragment(file: &FileHeader, password: Option<&[u8]>) -> Result<()> {
    if file.is_directory() {
        return Err(Error::InvalidHeader(
            "RAR 1.5 split directory entry is invalid",
        ));
    }
    if file.is_encrypted() {
        crate::crypto::require_encryption()?;
    }
    if file.is_encrypted() && password.is_none() {
        return Err(Error::NeedPassword);
    }
    Ok(())
}

/// Where a fragment's packed data is, and the CRC32 its header gives for it.
pub(super) struct Fragment {
    volume: usize,
    source: ArchiveSource,
    range: Range<usize>,
    /// Only a fragment the member goes on past has one: the last holds
    /// the CRC32 of the member's output instead. RAR 1.5 writes all ones.
    crc: Option<u32>,
}

impl Fragment {
    fn of(volume: usize, archive: &Archive, file: &FileHeader) -> Self {
        Self {
            volume,
            source: archive.source.clone(),
            range: file.packed_range.clone(),
            crc: file
                .is_split_after()
                .then_some(file.file_crc)
                .filter(|&crc| crc != u32::MAX),
        }
    }

    /// The CRC32 of its packed data, when its volume can still be read.
    fn actual_crc(&self) -> Option<u32> {
        let mut crc = Crc32::new();
        let mut sink = CrcWriter {
            inner: &mut std::io::sink(),
            crc: &mut crc,
        };
        self.source
            .copy_range_to(self.range.clone(), &mut sink)
            .ok()
            .map(|()| crc.finish())
    }
}

/// RAR 1.5 to 4.x split members, for the shared [`SplitWalk`](crate::volume_extract::SplitWalk).
pub(super) enum Rar15To40 {}

pub(super) type SplitWalk<'f, 'p, 'o> = crate::volume_extract::SplitWalk<'f, 'p, 'o, Rar15To40>;

/// How much packed data a member's fragments hold so far.
#[derive(Default)]
pub(super) struct PackedLen(pub(super) usize);

impl SplitFormat for Rar15To40 {
    type Archive = Archive;
    type Header = FileHeader;
    type Fragment = Fragment;
    type State = PackedLen;
    const INCOMPLETE: &'static str = "RAR 1.5 split entry is incomplete";
    const INTERRUPTED: &'static str = "RAR 1.5 split entry is interrupted by a regular entry";

    fn first_header(volume: &Archive) -> Option<&FileHeader> {
        volume.files().next()
    }
    fn header_count(volume: &Archive) -> usize {
        volume.files().count()
    }
    fn known_size(file: &FileHeader) -> Option<u64> {
        file.known_unp_size()
    }
    fn is_split_after(file: &FileHeader) -> bool {
        file.is_split_after()
    }
    fn reader(volume: &Archive, file: &FileHeader) -> Result<RangeReader<'static>> {
        volume.source.owned_range_reader(file.packed_range.clone())
    }
    fn fragment(index: usize, volume: &Archive, file: &FileHeader) -> Fragment {
        Fragment::of(index, volume, file)
    }
    fn record(state: &mut PackedLen, file: &FileHeader) -> Result<()> {
        state.0 = packed_len(state.0, file)?;
        Ok(())
    }

    fn validate_continuation(walk: &SplitWalk<'_, '_, '_>, file: &FileHeader) -> Result<()> {
        if !file.is_split_before() {
            return Err(Error::InvalidHeader(Self::INTERRUPTED));
        }
        validate_split_fragment(file, walk.options.password)?;
        let first = &walk.first;
        // The stored name may differ; size, method and CRC still tie the fragment to its member.
        if let (Some(size), Some(known)) = (file.known_unp_size(), walk.size) {
            if size != known {
                return Err(Error::InvalidHeader(
                    "RAR 1.5 split entry unpacked size changed",
                ));
            }
        }
        if file.method != first.method {
            return Err(Error::InvalidHeader(
                "RAR 1.5 split entry compression method changed",
            ));
        }
        if file.unp_ver != first.unp_ver {
            return Err(Error::InvalidHeader(
                "RAR 1.5 split entry unpack version changed",
            ));
        }
        if file.is_encrypted() != first.is_encrypted() {
            return Err(Error::InvalidHeader(
                "RAR 1.5 split entry encryption flag changed",
            ));
        }
        if first.is_encrypted() && first.unp_ver >= 29 && file.salt != first.salt {
            return Err(Error::InvalidHeader("RAR 3.x split entry salt changed"));
        }
        Ok(())
    }
}

impl SplitWalk<'_, '_, '_> {
    /// Turns a failed member's error into the checksum mismatch of the
    /// fragment whose packed data disagrees with its header, if one does.
    /// Sink and reader I/O, limits, cancellation and headers that contradict
    /// each other keep their own meaning.
    fn explain(&self, error: Error) -> Error {
        self.explanation(&error).unwrap_or(error)
    }

    /// The fragment checksum mismatch [`Self::explain`] gives for `error`.
    fn explanation(&self, error: &Error) -> Option<Error> {
        if matches!(
            error.kind(),
            crate::ErrorKind::Io
                | crate::ErrorKind::ResourceLimit
                | crate::ErrorKind::Cancelled
                | crate::ErrorKind::UnsupportedFeature
        ) || matches!(error.root_cause(), Error::InvalidHeader(_))
        {
            return None;
        }
        self.checksum_error()
    }

    /// Re-reads every fragment that carries a CRC32 of its own packed data
    /// and reports the first that disagrees.
    ///
    /// Only consulted once a member has already failed, as for RAR 5: a
    /// fragment CRC32 that says something other than what is there does not
    /// stop a member that decodes to its own checksum. A volume the caller
    /// has since removed is skipped.
    fn checksum_error(&self) -> Option<Error> {
        self.fragments.iter().find_map(|fragment| {
            let expected = fragment.crc?;
            let actual = fragment.actual_crc()?;
            (actual != expected).then(|| Error::InVolume {
                index: fragment.volume,
                source: Box::new(Error::Crc32Mismatch { expected, actual }),
            })
        })
    }
}

pub(super) fn packed_len(total: usize, file: &FileHeader) -> Result<usize> {
    total
        .checked_add(
            usize::try_from(file.pack_size)
                .map_err(|_| Error::InvalidHeader("RAR 1.5 split packed size overflows usize"))?,
        )
        .ok_or(Error::InvalidHeader(
            "RAR 1.5 split packed size overflows usize",
        ))
}

#[cfg(all(test, feature = "write"))]
pub(super) fn with_walk<T>(
    volumes: &[Archive],
    password: Option<&[u8]>,
    run: impl FnOnce(&Archive, &FileHeader, &mut SplitWalk<'_, '_, '_>) -> Result<T>,
) -> Result<T> {
    let mut volumes = volumes.iter().cloned().map(Ok);
    let options = crate::ArchiveReadOptions::with_optional_password(password);
    let mut feed = VolumeFeed::complete(&mut volumes, options);
    let volume = feed.next()?.expect("a first volume");
    let first = volume.files().next().expect("a first fragment");
    let mut walk = SplitWalk::new(&mut feed, &volume, first, &Default::default())?;
    run(&volume, first, &mut walk)
}
