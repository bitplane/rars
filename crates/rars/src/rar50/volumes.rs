use super::*;
use crate::output_limit::OutputBudget;
use crate::rar50::FHFL_UNP_SIZE_UNKNOWN;
use crate::source::{ArchiveSource, RangeReader};
use crate::volume_extract::{
    check_decoded_size, settle_split, LazyChain, SplitFailure, SplitFormat, VolumeEnd, VolumeFeed,
};
use std::ops::Range;

impl crate::volume_extract::VolumeFamily for Archive {
    const EMPTY: &'static str = "RAR 5 volume set is empty";
    const SPLIT_BEFORE: &'static str = "RAR 5 split entry is missing its first part";
    const INTERRUPTED: &'static str = "RAR 5 split entry is interrupted by a regular entry";

    fn of(archive: crate::Archive) -> Option<Self> {
        match archive {
            crate::Archive::Rar50Plus(archive) => Some(archive),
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

    // Split members are terminal, so keep admission ahead of their
    // structural, decryption and checksum errors.
    fn check_split(
        &self,
        file: &FileHeader,
        options: &crate::ArchiveReadOptions<'_>,
    ) -> Result<()> {
        file.check_dictionary_limit(options.rar50_dictionary_size_limit)
    }

    fn volume_end(&self) -> VolumeEnd {
        VolumeEnd::of(self.main.is_volume(), self.end_has_next_volume())
    }

    fn end_volume(session: &mut DecoderSession<'_>) {
        session.end_volume();
    }

    fn extract_split<'o>(
        &self,
        first: &FileHeader,
        feed: &mut VolumeFeed<'_, 'o, Self>,
        session: &mut <Self as crate::member_batches::Sequential>::Session<'o>,
        budget: &mut OutputBudget,
        open: &mut crate::member_batches::OpenOn<'_, ExtractedEntryMeta>,
        _: &mut Links<'_>,
    ) -> std::result::Result<Self, SplitFailure<Self>> {
        let options = feed.options();
        extract_split(self, first, feed, options, session, budget, open)
    }
}

/// Decodes a split member while its later volumes arrive; returns the volume holding its end.
///
/// When it fails with a member error handler set, the rest of its volumes
/// are still read, so the walk can go on to the members after it.
fn extract_split(
    volume: &Archive,
    first: &FileHeader,
    feed: &mut VolumeFeed<'_, '_, Archive>,
    options: crate::ArchiveReadOptions<'_>,
    session: &mut DecoderSession<'_>,
    budget: &mut OutputBudget,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
) -> std::result::Result<Archive, SplitFailure<Archive>> {
    validate_split_fragment(first, options.password)?;
    let mut walk = SplitWalk::new(feed, volume, first, &session.allowance)?;
    let salvage = options.salvage;
    let walked = extract_split_walk(volume, first, &mut walk, salvage, session, budget, open);
    settle_split(
        walked.map(Some),
        move || walk.into_last_volume(),
        &options,
        &budget.control,
        &first.name,
    )
}

fn extract_split_walk(
    volume: &Archive,
    first: &FileHeader,
    walk: &mut SplitWalk<'_, '_, '_>,
    salvage: bool,
    session: &mut DecoderSession<'_>,
    budget: &mut OutputBudget,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
) -> Result<Box<dyn Write>> {
    // Parts written before the size was known record it only in the last header.
    let sized;
    let first = if first.known_unpacked_size().is_none() {
        let mut header = first.clone();
        if decodes_unsized(first, budget, session.scratch.is_some()) {
            // Its volumes are fetched as the decoder reaches them, and its
            // size checked against the last one's header at the end.
            header.unpacked_size = usize::MAX as u64;
        } else {
            match walk.prefetch() {
                Ok(last) => {
                    header.unpacked_size = last.unpacked_size;
                    header.file_flags = (first.file_flags & !FHFL_UNP_SIZE_UNKNOWN)
                        | (last.file_flags & FHFL_UNP_SIZE_UNKNOWN);
                }
                // Salvaging, the volumes there are are still decoded, size
                // unknown, until the walk's failure stops the decoder.
                Err(_) if salvage => header.unpacked_size = u64::MAX,
                Err(error) => return Err(error),
            }
        }
        sized = header;
        &sized
    } else {
        first
    };
    first.check_output_limit(budget)?;
    budget.control.check()?;
    let decryptor = split_decryptor(volume, first, session)?;
    budget.control.check()?;
    let first_reader = volume
        .source
        .owned_range_reader(first.block.data_range.clone())?;
    let meta = ExtractedEntryMeta {
        name: first.name.clone(),
        file_time: first.modification_time(),
        mtime_refinement: first.modification_time_refinement(),
        filetime: first.modification_filetime(),
        attr: first.attributes,
        host_os: first.host_os,
        is_directory: false,
    };
    let mut writer = open(&meta)?;
    budget
        .run(&first.name, &mut writer, |mut writer| {
            if first.is_stored() {
                let allowance = session.allowance.clone();
                return write_stored(
                    first,
                    walk,
                    first_reader,
                    decryptor.as_ref(),
                    &mut writer,
                    &allowance,
                )
                .map_err(|error| {
                    if error.kind() == crate::ErrorKind::Io {
                        error
                    } else {
                        walk.checksum_error().unwrap_or(error)
                    }
                })
                .map_err(|error| first.entry_error("extracting", error));
            }
            session.write_lazy_split_to(first, walk, first_reader, decryptor.as_ref(), writer)
        })
        .map_err(|error| walk.failure.take().unwrap_or(error))?;
    Ok(writer)
}

/// Whether a split member whose first part doesn't record its size can be
/// decoded as its volumes arrive, so that a caller asked for each volume in
/// turn sees its output between them. The decoder stops at the stream's last
/// block. An output limit needs the size first, as do the scratch decoder and
/// an encrypted stored member, whose cipher padding only the size tells from
/// its data; their volumes are all fetched before decoding.
fn decodes_unsized(first: &FileHeader, budget: &OutputBudget, scratch: bool) -> bool {
    !budget.is_limited() && !scratch && !(first.is_stored() && first.encrypted)
}

fn split_decryptor(
    volume: &Archive,
    first: &FileHeader,
    session: &DecoderSession<'_>,
) -> Result<Option<SplitDecryptor>> {
    if !first.encrypted {
        return Ok(None);
    }
    let keys = first.encryption_keys_cached(session.password, &volume.key_cache)?;
    Ok(Some(SplitDecryptor {
        keys,
        iv: first.encryption_iv()?,
    }))
}

pub(super) fn packed_reader<'a>(
    chain: LazyChain<'a>,
    decryptor: Option<&SplitDecryptor>,
    allowance: &Allowance,
    salvage: bool,
) -> Result<PackedReader<'a>> {
    let Some(decryptor) = decryptor else {
        return Ok(PackedReader::Plain(chain));
    };
    Ok(PackedReader::Encrypted(Boxed::try_new(
        || {
            Rar50DecryptingReader::with_keys(chain, decryptor.keys.key, decryptor.iv)
                .map(|reader| reader.dropping_cut_block(salvage))
        },
        allowance,
    )?))
}

/// Running checksums over a split member's output, checked once its last header is known.
struct SplitChecksums {
    crc: Crc32,
    hash: Option<blake2sp::Hasher>,
}

impl SplitChecksums {
    fn new(first: &FileHeader) -> Self {
        // Every fragment carries the hash record, so the first says whether to hash.
        Self {
            crc: Crc32::new(),
            hash: first.hash.is_some().then(blake2sp::Hasher::new),
        }
    }

    fn update(&mut self, chunk: &[u8]) {
        self.crc.update(chunk);
        if let Some(hasher) = &mut self.hash {
            hasher.update(chunk);
        }
    }

    fn verify(self, last: &FileHeader, decryptor: Option<&SplitDecryptor>) -> Result<()> {
        let hash = match (streaming_hash_verifier(last)?, self.hash) {
            (Some((expected, _)), Some(hasher)) => Some((expected, hasher)),
            (Some(_), None) => {
                return Err(Error::InvalidHeader(
                    "RAR 5 split entry hash record changed",
                ))
            }
            (None, _) => None,
        };
        last.verify_streaming_integrity(self.crc, hash, decryptor.map(|decryptor| &decryptor.keys))
    }
}

pub(super) fn write_stored(
    first: &FileHeader,
    walk: &mut SplitWalk<'_, '_, '_>,
    first_reader: RangeReader<'static>,
    decryptor: Option<&SplitDecryptor>,
    writer: &mut dyn Write,
    allowance: &Allowance,
) -> Result<()> {
    let mut sums = SplitChecksums::new(first);
    let salvage = walk.options.salvage;
    let written = match decryptor {
        #[cfg(feature = "encryption")]
        Some(decryptor) if sums.hash.is_none() => {
            let cipher = crate::crypto::rar50::Rar50Cipher::new(decryptor.keys.key, decryptor.iv);
            crate::stored_copy::copy_cbc_crc32(
                &mut LazyChain::new(&mut *walk, first_reader),
                &cipher,
                cipher.iv(),
                first.unpacked_size,
                &mut sums.crc,
                writer,
                allowance,
                (!salvage).then_some(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated RAR 5 encrypted stream",
                    )
                }),
            )?
        }
        _ => {
            let mut reader = packed_reader(
                LazyChain::new(&mut *walk, first_reader),
                decryptor,
                allowance,
                salvage,
            )?;
            match (&mut reader, &sums.hash) {
                (PackedReader::Plain(chain), None) => crate::stored_copy::copy_crc32(
                    chain,
                    first.unpacked_size,
                    u64::MAX,
                    &mut sums.crc,
                    writer,
                    allowance,
                )?,
                // Padding after the unpacked size may hold any bytes.
                _ => crate::stored_copy::copy(
                    &mut reader,
                    first.unpacked_size,
                    first.encrypted,
                    &mut |chunk: &[u8]| sums.update(chunk),
                    writer,
                    allowance,
                )?,
            }
        }
    };
    let last = walk.finish()?;
    if written != last.unpacked_size {
        return Err(Error::InvalidHeader(
            "RAR 5 stored split file has mismatched packed and unpacked sizes",
        ));
    }
    sums.verify(last, decryptor)
}

impl DecoderSession<'_> {
    pub(super) fn write_lazy_split_to(
        &mut self,
        first: &FileHeader,
        walk: &mut SplitWalk<'_, '_, '_>,
        first_reader: RangeReader<'static>,
        decryptor: Option<&SplitDecryptor>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        self.guard_solid_chain(first, |session| {
            if first.known_unpacked_size().is_none()
                || first.should_stream_decode(session.buffered_decode_limit)
            {
                return session
                    .stream_lazy_split_to(first, walk, first_reader, decryptor, writer)
                    .map_err(|error| first.entry_error("decoding", error));
            }
            let write = |writer: &mut dyn Write, data: &[u8]| {
                writer
                    .write_all(data)
                    .map_err(Error::from)
                    .map_err(|error| first.entry_error("writing", error))
            };
            let data = match session.decode_lazy_split(first, walk, first_reader, decryptor) {
                Ok(data) => data,
                Err(error) => {
                    // Salvage delivers what decoded before the failure.
                    if let Some(partial) = session.decoder.take_salvaged() {
                        write(writer, &partial)?;
                    }
                    return Err(first.entry_error("decoding", error));
                }
            };
            let checked = walk.finish().map(|last| {
                last.ended_early_result(
                    &session.decoder,
                    last.verify_integrity_with_keys(
                        &data,
                        decryptor.map(|decryptor| &decryptor.keys),
                    ),
                )
            });
            let verified = match checked {
                Ok(Ok(())) => Ok(()),
                // A whole member that strict sizes fail is still written.
                Ok(Err(error @ Error::MemberEndedEarly { .. })) => {
                    write(writer, &data)?;
                    return Err(first.entry_error("verifying", error));
                }
                Ok(Err(error)) => {
                    Err(first.entry_error("verifying", walk.checksum_error().unwrap_or(error)))
                }
                Err(error) => Err(first.entry_error("decoding", error)),
            };
            // Salvage writes the member even when it fails, then its error.
            if verified.is_ok() || session.decoder.read_control.salvage() {
                write(writer, &data)?;
            }
            verified
        })
    }

    pub(super) fn stream_lazy_split_to(
        &mut self,
        first: &FileHeader,
        walk: &mut SplitWalk<'_, '_, '_>,
        first_reader: RangeReader<'static>,
        decryptor: Option<&SplitDecryptor>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let control = self.decoder.read_control.clone();
        control.check()?;
        // The last fragment's header holds the checksums; check them once it is read.
        let mut unchecked = first.clone();
        unchecked.data_crc32 = None;
        unchecked.hash = None;
        let mut sums = SplitChecksums::new(first);
        let (decoder, decoded) = {
            let salvage = walk.options.salvage;
            let mut packed = packed_reader(
                LazyChain::new(&mut *walk, first_reader),
                decryptor,
                &self.allowance,
                salvage,
            )?;
            let mut decoder = self.decoder.take_for_stream(first.is_solid());
            let decoded = control.finish(unchecked.stream_packed_with_crc_policy::<true>(
                &mut packed,
                None,
                &mut decoder,
                self.buffered_decode_limit,
                self.scratch,
                Some(&mut |chunk: &[u8]| sums.update(chunk)),
                writer,
            ));
            (decoder, decoded)
        };
        let size_unknown = first.known_unpacked_size().is_none();
        let result = decoded
            .and_then(|()| walk.finish())
            .and_then(|last| {
                if size_unknown {
                    check_decoded_size(
                        last.unpacked_size,
                        decoder.ended_early().map(|decoded| decoded as u64),
                    )?;
                    return sums.verify(last, decryptor);
                }
                last.ended_early_result(&decoder, sums.verify(last, decryptor))
            })
            .map_err(|error| match error {
                // Sink/reader I/O and the intentional filter limit must retain their
                // own meaning. Fragment diagnostics are for decode/integrity failure.
                error
                    if matches!(
                        error.kind(),
                        crate::ErrorKind::Io
                            | crate::ErrorKind::ResourceLimit
                            | crate::ErrorKind::Cancelled
                            | crate::ErrorKind::UnsupportedFeature
                    ) =>
                {
                    error
                }
                // The member's own checksum matched, whatever its fragments' say.
                Error::MemberEndedEarly { .. } if !size_unknown => error,
                error => walk.checksum_error().unwrap_or(error),
            });
        // A failed member's history is kept for a caller that goes past it.
        self.decoder = decoder;
        result
    }

    pub(super) fn decode_lazy_split(
        &mut self,
        first: &FileHeader,
        walk: &mut SplitWalk<'_, '_, '_>,
        first_reader: RangeReader<'static>,
        decryptor: Option<&SplitDecryptor>,
    ) -> Result<Buffer<u8>> {
        let info = first.decoded_compression_info()?;
        let dictionary_size = usize::try_from(info.dictionary_size).map_err(|_| {
            Error::InvalidHeader("RAR 5 dictionary size overflows host address size")
        })?;
        let output_size = checked_unpacked_size(first.unpacked_size)?;
        let allowance = self.decoder.allowance();
        let decoded = {
            let salvage = walk.options.salvage;
            let mut reader = packed_reader(
                LazyChain::new(&mut *walk, first_reader),
                decryptor,
                &allowance,
                salvage,
            )?;
            self.decoder
                .decode_member_from_reader_with_dictionary(
                    &mut reader,
                    info.coding_version(),
                    output_size,
                    dictionary_size,
                    info.solid,
                    DecodeMode::Lz,
                )
                .map_err(Error::from)
        };
        // A damaged volume usually derails the decoder before the fragment it
        // sits in is read to its end, so the reader's own check never fires and
        // the member fails as "truncated" instead. Checking the fragments here
        // turns that into the checksum mismatch it is.
        match decoded {
            Err(error)
                if matches!(
                    error.kind(),
                    crate::ErrorKind::ResourceLimit
                        | crate::ErrorKind::Cancelled
                        | crate::ErrorKind::Io
                        | crate::ErrorKind::UnsupportedFeature
                ) =>
            {
                Err(error)
            }
            Err(error) => Err(walk.checksum_error().unwrap_or(error)),
            decoded => decoded,
        }
    }
}

pub(super) struct Fragment {
    volume: usize,
    source: ArchiveSource,
    range: Range<usize>,
    check: Option<FragmentCheck>,
}

impl Fragment {
    fn feed(&self, update: impl FnMut(&[u8])) -> bool {
        self.source
            .copy_range_to(self.range.clone(), &mut UpdateSink(update))
            .is_ok()
    }
}

/// WinRAR's `-htb` volumes drop the CRC32 and keep only a hash record.
enum FragmentCheck {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

impl FragmentCheck {
    fn of(file: &FileHeader) -> Option<Self> {
        // A MAC'd CRC32 or hash needs the password; RAR 7 and rars key only the final fragment.
        if file.uses_hash_mac() {
            return None;
        }
        if let Some(crc) = file.data_crc32 {
            return Some(Self::Crc32(crc));
        }
        let hash = file.hash.as_ref()?;
        (hash.hash_type == 0)
            .then(|| hash.data.as_slice().try_into().ok())
            .flatten()
            .map(Self::Blake2sp)
    }
}

/// RAR 5 split members, for the shared [`SplitWalk`](crate::volume_extract::SplitWalk).
pub(super) enum Rar50 {}

pub(super) type SplitWalk<'f, 'p, 'o> = crate::volume_extract::SplitWalk<'f, 'p, 'o, Rar50>;

impl SplitFormat for Rar50 {
    type Archive = Archive;
    type Header = FileHeader;
    type Fragment = Fragment;
    type State = ();
    const INCOMPLETE: &'static str = "RAR 5 split entry is incomplete";
    const INTERRUPTED: &'static str = "RAR 5 split entry is interrupted by a regular entry";

    fn first_header(volume: &Archive) -> Option<&FileHeader> {
        volume.files().next()
    }
    fn header_count(volume: &Archive) -> usize {
        volume.files().count()
    }
    fn known_size(file: &FileHeader) -> Option<u64> {
        file.known_unpacked_size()
    }
    fn is_split_after(file: &FileHeader) -> bool {
        file.is_split_after()
    }
    fn reader(volume: &Archive, file: &FileHeader) -> Result<RangeReader<'static>> {
        volume
            .source
            .owned_range_reader(file.block.data_range.clone())
    }
    fn fragment(index: usize, volume: &Archive, file: &FileHeader) -> Fragment {
        Fragment {
            volume: index,
            source: volume.source.clone(),
            range: file.block.data_range.clone(),
            check: FragmentCheck::of(file),
        }
    }

    fn validate_continuation(walk: &SplitWalk<'_, '_, '_>, file: &FileHeader) -> Result<()> {
        if !file.is_split_before() {
            return Err(Error::InvalidHeader(Self::INTERRUPTED));
        }
        file.check_dictionary_limit(walk.options.rar50_dictionary_size_limit)?;
        validate_split_fragment(file, walk.options.password)?;
        // The stored name may differ; size, compression info and checksums still tie it to its member.
        if let (Some(size), Some(known)) = (file.known_unpacked_size(), walk.size) {
            if size != known {
                return Err(Error::InvalidHeader(
                    "RAR 5 split entry unpacked size changed",
                ));
            }
        }
        if file.compression_info != walk.first.compression_info {
            return Err(Error::InvalidHeader(
                "RAR 5 split entry compression info changed",
            ));
        }
        if file.encrypted != walk.first.encrypted {
            return Err(Error::InvalidHeader(
                "RAR 5 split entry encryption flag changed",
            ));
        }
        Ok(())
    }
}

impl SplitWalk<'_, '_, '_> {
    /// Re-reads every fragment that carries a checksum over its own stored
    /// bytes and reports the first that disagrees.
    ///
    /// Only consulted once a member has already failed. Checking as the
    /// fragments are read would reject an archive whose fragment checksums say
    /// something other than what rars and WinRAR put there, and unrar and RAR
    /// 7.12 both extract those. Reading the set a second time to explain a
    /// failure is worth it; refusing a member that would have come out intact
    /// is not. A volume the caller has since removed is skipped.
    pub(super) fn checksum_error(&self) -> Option<Error> {
        let last = self.fragments.len().saturating_sub(1);
        for (index, fragment) in self.fragments.iter().enumerate() {
            if index == last && !self.split_after {
                break;
            }
            let Some(check) = &fragment.check else {
                continue;
            };
            let source = match check {
                FragmentCheck::Crc32(expected) => {
                    let mut crc = Crc32::new();
                    if !fragment.feed(|buf| crc.update(buf)) {
                        continue;
                    }
                    let actual = crc.finish();
                    if actual == *expected {
                        continue;
                    }
                    Error::Crc32Mismatch {
                        expected: *expected,
                        actual,
                    }
                }
                FragmentCheck::Blake2sp(expected) => {
                    let mut hash = blake2sp::Hasher::new();
                    if !fragment.feed(|buf| hash.update(buf)) || hash.finalize() == *expected {
                        continue;
                    }
                    Error::HashMismatch { hash_type: 0 }
                }
            };
            return Some(Error::InVolume {
                index: fragment.volume,
                source: Box::new(source),
            });
        }
        None
    }
}

#[cfg(all(test, feature = "write"))]
pub(super) fn with_walk<T>(
    volumes: &[Archive],
    options: crate::ArchiveReadOptions<'_>,
    allowance: &Allowance,
    run: impl FnOnce(&Archive, &FileHeader, &mut SplitWalk<'_, '_, '_>) -> Result<T>,
) -> Result<T> {
    let mut volumes = volumes.iter().cloned().map(Ok);
    let mut feed = VolumeFeed::complete(&mut volumes, options);
    let volume = feed.next()?.expect("a first volume");
    let first = volume.files().next().expect("a first fragment");
    let mut walk = SplitWalk::new(&mut feed, &volume, first, allowance)?;
    run(&volume, first, &mut walk)
}
