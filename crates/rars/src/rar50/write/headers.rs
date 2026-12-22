//! RAR 5 header serialization.
//!
//! Plain header encodings and lengths depend only on their inputs, letting the
//! layout resolver predict positions before emission. Encrypted headers obtain
//! fresh IVs. Prepared images additionally reserve their allocation capacity
//! against the writer resource policy.

use super::ArchiveMetadataEntry;
#[cfg(test)]
use crate::crc32::crc32;
#[cfg(all(test, feature = "encryption"))]
use crate::crypto::rar50::Rar50Cipher;
use crate::crypto::rar50::{Rar50Keys, WRITE_KDF_COUNT_LOG};
use crate::rar50::framing::{checked_image_len, image_size_error, HeaderImage, HeaderScratch};
use crate::rar50::{
    FileEncryption, FHEXTRA_CRYPT, FHEXTRA_HASH, FHEXTRA_SUBDATA, FHFL_CRC32, FHFL_DIRECTORY,
    FHFL_MTIME, HEAD_CRYPT, HEAD_END, HEAD_MAIN, HFL_EXTRA, MHEXTRA_ARCHIVE_METADATA,
    MHEXTRA_ARCHIVE_METADATA_NAME, MHEXTRA_ARCHIVE_METADATA_TIME, MHEXTRA_LOCATOR,
    MHEXTRA_LOCATOR_QUICK_OPEN, MHEXTRA_LOCATOR_RECOVERY,
};
use crate::streaming::preparation::Bytes;
use crate::WriterResources;
use crate::{Error, Result};

pub(crate) trait HeaderOutput {
    fn append(&mut self, bytes: &[u8]) -> Result<()>;
    fn vint(&mut self, value: u64) -> Result<()>;
}
impl HeaderOutput for Bytes {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.extend_from_slice(bytes)
    }
    fn vint(&mut self, value: u64) -> Result<()> {
        self.vint(value)
    }
}
#[cfg(test)]
impl HeaderOutput for Vec<u8> {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.extend_from_slice(bytes);
        Ok(())
    }
    fn vint(&mut self, value: u64) -> Result<()> {
        write_vint(self, value);
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn write_vint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub(super) fn write_extra_record(
    out: &mut impl HeaderOutput,
    record_type: u64,
    data: &[u8],
) -> Result<()> {
    let mut kind = HeaderScratch::<10>::new();
    kind.vint(record_type);
    // A slice length is at most isize::MAX, so adding a ten-byte vint fits u64.
    out.vint(data.len() as u64 + kind.len() as u64)?;
    out.append(kind.as_slice())?;
    out.append(data)?;

    Ok(())
}

pub(super) fn write_hash_record_with_value(
    out: &mut impl HeaderOutput,
    hash: [u8; 32],
) -> Result<()> {
    let mut record = HeaderScratch::<33>::new();
    record.vint(0);
    record.extend_from_slice(&hash);
    write_extra_record(out, FHEXTRA_HASH, record.as_slice())?;

    Ok(())
}

/// The header's CRC32 and hash are MACs keyed by the password.
pub(super) const HASH_MAC: u64 = 0x0002;

/// What the writer's own encryption records say: the password check value is
/// present, and the checksums are MACs.
pub(super) fn file_encryption(
    salt: [u8; 16],
    iv: [u8; 16],
    check_value: [u8; 12],
) -> FileEncryption {
    FileEncryption {
        version: 0,
        flags: 0x0001 | HASH_MAC,
        kdf_count: WRITE_KDF_COUNT_LOG,
        salt,
        iv,
        check_value: Some(check_value),
    }
}

pub(super) fn write_file_encryption_record(
    out: &mut impl HeaderOutput,
    encryption: &FileEncryption,
) -> Result<()> {
    let mut record = HeaderScratch::<65>::new();
    record.vint(encryption.version);
    record.vint(encryption.flags);
    record.extend_from_slice(&[encryption.kdf_count]);
    record.extend_from_slice(&encryption.salt);
    record.extend_from_slice(&encryption.iv);
    if let Some(check_value) = &encryption.check_value {
        record.extend_from_slice(check_value);
    }
    write_extra_record(out, FHEXTRA_CRYPT, record.as_slice())?;

    Ok(())
}

/// How quick-open data is encrypted when the headers are: with the header
/// key's salt and password check value and an IV of its own.
#[derive(Clone, Copy)]
pub(super) struct QuickOpenEncryption {
    pub(super) salt: [u8; 16],
    pub(super) iv: [u8; 16],
    pub(super) check_value: [u8; 12],
}

/// The type-specific fields and extra area of a quick-open service header for
/// `data_len` bytes of data. Encrypted data carries an encryption record, and
/// its CRC32 is a MAC.
pub(super) fn quick_open_parts(
    data_len: u64,
    data_crc32: u32,
    encryption: Option<QuickOpenEncryption>,
    resources: &WriterResources,
) -> Result<(Bytes, Bytes)> {
    let mut extra = Bytes::new(resources);
    write_extra_record(&mut extra, FHEXTRA_SUBDATA, &[])?;
    if let Some(encryption) = encryption {
        write_file_encryption_record(
            &mut extra,
            &file_encryption(encryption.salt, encryption.iv, encryption.check_value),
        )?;
    }
    let specific = stored_file_specific(b"QO", data_len, data_crc32, 0, None, 0, resources)?;
    Ok((specific, extra))
}

fn join_record(parts: &[&[u8]], resources: &WriterResources) -> Result<Bytes> {
    let len = parts
        .iter()
        .try_fold(0usize, |total, part| total.checked_add(part.len()))
        .ok_or_else(image_size_error)?;
    let mut out = Bytes::zeroed(checked_image_len(&[len])?, resources)?;
    let mut offset = 0;
    for part in parts {
        out[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    Ok(out)
}

impl HeaderImage<'_> {
    fn render(
        &self,
        keys: Option<&Rar50Keys>,
        data: &[u8],
        resources: &WriterResources,
    ) -> Result<Bytes> {
        self.render_with_iv(keys, None, data, resources)
    }

    fn render_with_iv(
        &self,
        keys: Option<&Rar50Keys>,
        iv: Option<[u8; 16]>,
        data: &[u8],
        resources: &WriterResources,
    ) -> Result<Bytes> {
        let mut out = Bytes::zeroed(self.image_len(keys.is_some(), data.len())?, resources)?;
        self.render_into_with_iv(keys, iv, data, &mut out)?;
        Ok(out)
    }
}

/// A whole header block: `iv || ciphertext` under `keys`, plain without them.
///
/// Each encrypted block gets its own IV and its own CBC chain, so headers can
/// be built and emitted one at a time without any cross-block state.
pub(super) fn block_header_image(
    header_type: u64,
    flags: u64,
    data_size: Option<u64>,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &WriterResources,
) -> Result<Bytes> {
    HeaderImage::new(header_type, flags, data_size, type_specific, extra)?.render(
        keys.map(|keys| &keys.keys),
        &[],
        resources,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_block(
    out: &mut impl HeaderOutput,
    header_type: u64,
    flags: u64,
    data_size: Option<u64>,
    type_specific: &[u8],
    extra: &[u8],
    data: &[u8],
    resources: &WriterResources,
) -> Result<()> {
    let header = block_header_image(
        header_type,
        flags,
        data_size,
        type_specific,
        extra,
        None,
        resources,
    )?;
    out.append(&header)?;
    out.append(data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_header_admission_failure_leaves_output_empty() {
        let resources = WriterResources::default().with_max_preparation_bytes(0);
        let mut output = Bytes::new(&resources);
        let error =
            write_block(&mut output, HEAD_MAIN, 0, None, &[], &[], &[], &resources).unwrap_err();
        assert!(matches!(
            error,
            Error::WriterPreparationLimitExceeded {
                limit: 0,
                used: 0,
                ..
            }
        ));
        assert!(output.is_empty());
    }

    #[test]
    fn archive_metadata_extra_releases_each_refused_preparation_charge() {
        let metadata = ArchiveMetadataEntry {
            name: Some(b"archive"),
            creation_time: Some(1),
        };
        let mut limit = 0;
        let mut refusals = 0;
        loop {
            let resources = WriterResources::default().with_max_preparation_bytes(limit);
            match resolved_main_extra(Some(metadata), None, 0, None, 0, &resources) {
                Ok(extra) => {
                    assert!(!extra.is_empty());
                    break;
                }
                Err(Error::WriterPreparationLimitExceeded { required, .. }) => {
                    assert!(required > limit);
                    refusals += 1;
                    drop(Bytes::zeroed(limit as usize, &resources).unwrap());
                    limit = required;
                    assert!(limit < 4096);
                }
                Err(error) => panic!("unexpected metadata error: {error}"),
            }
        }
        assert!(refusals > 2);
    }
}

pub(super) fn stored_file_specific(
    name: &[u8],
    unpacked_size: u64,
    data_crc32: u32,
    attributes: u64,
    mtime: Option<u32>,
    host_os: u64,
    resources: &WriterResources,
) -> Result<Bytes> {
    file_specific(
        name,
        unpacked_size,
        data_crc32,
        attributes,
        mtime,
        0,
        host_os,
        false,
        resources,
    )
}

// Keep the on-disk file header fields explicit at this serialization boundary.
#[allow(clippy::too_many_arguments)]
pub(super) fn file_specific(
    name: &[u8],
    unpacked_size: u64,
    data_crc32: u32,
    attributes: u64,
    mtime: Option<u32>,
    compression_info: u64,
    host_os: u64,
    is_directory: bool,
    resources: &WriterResources,
) -> Result<Bytes> {
    file_specific_with_crc(
        name,
        unpacked_size,
        Some(data_crc32),
        attributes,
        mtime,
        compression_info,
        host_os,
        is_directory,
        resources,
    )
}

/// As [`file_specific`], leaving the CRC32 out when there is none, as a
/// member checked by its BLAKE2sp hash alone has.
#[allow(clippy::too_many_arguments)]
pub(super) fn file_specific_with_crc(
    name: &[u8],
    unpacked_size: u64,
    data_crc32: Option<u32>,
    attributes: u64,
    mtime: Option<u32>,
    compression_info: u64,
    host_os: u64,
    is_directory: bool,
    resources: &WriterResources,
) -> Result<Bytes> {
    if name.is_empty() {
        return Err(Error::InvalidArgument("RAR 5 file name is empty"));
    }
    let mut file_flags = 0;
    if data_crc32.is_some() {
        file_flags |= FHFL_CRC32;
    }
    if is_directory {
        file_flags |= FHFL_DIRECTORY;
    }
    if mtime.is_some() {
        file_flags |= FHFL_MTIME;
    }

    let mut specific = HeaderScratch::<68>::new();
    specific.vint(file_flags);
    specific.vint(unpacked_size);
    specific.vint(attributes);
    if let Some(mtime) = mtime {
        specific.extend_from_slice(&mtime.to_le_bytes());
    }
    if let Some(data_crc32) = data_crc32 {
        specific.extend_from_slice(&data_crc32.to_le_bytes());
    }
    specific.vint(compression_info);
    specific.vint(host_os);
    specific.vint(name.len() as u64);
    join_record(&[specific.as_slice(), name], resources)
}

pub(super) fn write_mtime_record(
    extra: &mut impl HeaderOutput,
    seconds: Option<u32>,
    nanos: Option<u32>,
) -> Result<()> {
    if let (Some(seconds), Some(nanos)) = (seconds, nanos) {
        // Unix time + mtime + nanoseconds. Emit the complete timestamp here,
        // with no base-header time competing with the higher precision record.
        let mut record = HeaderScratch::<9>::new();
        record.extend_from_slice(&[0x13]);
        record.extend_from_slice(&seconds.to_le_bytes());
        record.extend_from_slice(&nanos.to_le_bytes());
        write_extra_record(extra, super::super::FHEXTRA_HTIME, record.as_slice())?;
    }

    Ok(())
}

fn metadata_image(
    flags: u64,
    name: Option<&[u8]>,
    time: &[u8],
    resources: &WriterResources,
) -> Result<Bytes> {
    let mut fields = HeaderScratch::<20>::new();
    fields.vint(flags);
    if let Some(name) = name {
        fields.vint(name.len() as u64);
    }
    let name = name.unwrap_or_default();
    let mut kind = HeaderScratch::<10>::new();
    kind.vint(MHEXTRA_ARCHIVE_METADATA);
    let body_len = checked_image_len(&[kind.len(), fields.len(), name.len(), time.len()])?;
    let mut size = HeaderScratch::<10>::new();
    size.vint(body_len as u64);
    join_record(
        &[
            size.as_slice(),
            kind.as_slice(),
            fields.as_slice(),
            name,
            time,
        ],
        resources,
    )
}

pub(super) fn archive_metadata_record(
    metadata: ArchiveMetadataEntry<'_>,
    resources: &WriterResources,
) -> Result<Bytes> {
    if metadata.name.is_none() && metadata.creation_time.is_none() {
        return Err(Error::InvalidArgument(
            "RAR 5 archive metadata writer needs a name or creation time",
        ));
    }
    if metadata.name.is_some() && metadata.creation_time.is_none() {
        return Err(Error::InvalidArgument(
            "RAR 5 archive metadata name needs a creation time",
        ));
    }
    let mut flags = 0;
    if metadata.name.is_some() {
        flags |= MHEXTRA_ARCHIVE_METADATA_NAME;
    }
    // A creation time is required, with or without a name.
    flags |= MHEXTRA_ARCHIVE_METADATA_TIME;

    if metadata.name.is_some_and(|name| name.is_empty()) {
        return Err(Error::InvalidArgument(
            "RAR 5 archive metadata name is empty",
        ));
    }
    let time = metadata.creation_time.map(u64::to_le_bytes);
    metadata_image(
        flags,
        metadata.name,
        time.as_ref().map_or(&[], |bytes| bytes.as_slice()),
        resources,
    )
}

/// The quick-open offset is padded to `quick_open_width`, so it can be patched in place.
pub(super) fn write_locator_record(
    out: &mut impl HeaderOutput,
    quick_open_offset: Option<u64>,
    quick_open_width: usize,
    recovery_record_offset: Option<u64>,
    recovery_width: usize,
) -> Result<()> {
    let mut flags = 0;
    if quick_open_offset.is_some() {
        flags |= MHEXTRA_LOCATOR_QUICK_OPEN;
    }
    if recovery_record_offset.is_some() {
        flags |= MHEXTRA_LOCATOR_RECOVERY;
    }

    let mut record = HeaderScratch::<21>::new();
    record.vint(flags);
    if let Some(quick_open_offset) = quick_open_offset {
        record.vint_padded(quick_open_offset, quick_open_width);
    }
    if let Some(recovery_record_offset) = recovery_record_offset {
        record.vint_padded(recovery_record_offset, recovery_width);
    }
    write_extra_record(out, MHEXTRA_LOCATOR, record.as_slice())?;

    Ok(())
}

pub(super) fn resolved_main_extra(
    archive_metadata: Option<ArchiveMetadataEntry<'_>>,
    quick_open_offset: Option<u64>,
    quick_open_width: usize,
    recovery_offset: Option<u64>,
    recovery_width: usize,
    resources: &WriterResources,
) -> Result<Bytes> {
    let mut main_extra = Bytes::new(resources);
    let locator_quick_open_offset = quick_open_offset.or_else(|| archive_metadata.map(|_| 0));
    if locator_quick_open_offset.is_some() || recovery_offset.is_some() {
        write_locator_record(
            &mut main_extra,
            locator_quick_open_offset,
            quick_open_width,
            recovery_offset,
            recovery_width,
        )?;
    }
    if let Some(archive_metadata) = archive_metadata {
        main_extra.extend_from_slice(&archive_metadata_record(archive_metadata, resources)?)?;
    }
    Ok(main_extra)
}

/// A main or end header. The plain one is appended to a growing buffer, which
/// charges more preparation than the exact allocation of an encrypted one.
fn archive_header_block(
    header_type: u64,
    iv: Option<[u8; 16]>,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &WriterResources,
) -> Result<Bytes> {
    let flags = if extra.is_empty() { 0 } else { HFL_EXTRA };
    if let Some(keys) = keys {
        return HeaderImage::new(header_type, flags, None, type_specific, extra)?.render_with_iv(
            Some(&keys.keys),
            iv,
            &[],
            resources,
        );
    }
    let mut out = Bytes::new(resources);
    write_block(
        &mut out,
        header_type,
        flags,
        None,
        type_specific,
        extra,
        &[],
        resources,
    )?;
    Ok(out)
}

/// The IV is drawn early when the header is rendered after the members.
pub(super) fn main_header_block(
    iv: Option<[u8; 16]>,
    archive_flags: u64,
    volume_number: Option<u64>,
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &WriterResources,
) -> Result<Bytes> {
    let mut specific = HeaderScratch::<20>::new();
    specific.vint(archive_flags);
    if let Some(volume_number) = volume_number {
        specific.vint(volume_number);
    }
    archive_header_block(HEAD_MAIN, iv, &specific, extra, keys, resources)
}

pub(crate) struct HeaderEncryptionKeys {
    pub(super) keys: Rar50Keys,
    pub(super) salt: [u8; 16],
}

pub(super) fn header_encryption_keys<'p>(
    write_keys: &mut WriteKeys<'p>,
    password: &'p [u8],
) -> Result<HeaderEncryptionKeys> {
    crate::crypto::require_encryption()?;
    let (salt, keys) = write_keys.for_password(password)?;
    Ok(HeaderEncryptionKeys { keys, salt })
}

/// One salt per password per write, as RAR does, so each password derives once.
#[derive(Default)]
pub(super) struct WriteKeys<'p> {
    derived: Vec<(&'p [u8], [u8; 16], Rar50Keys)>,
}

impl<'p> WriteKeys<'p> {
    pub(super) fn for_password(&mut self, password: &'p [u8]) -> Result<([u8; 16], Rar50Keys)> {
        if let Some((_, salt, keys)) = self.derived.iter().find(|(known, ..)| *known == password) {
            return Ok((*salt, keys.clone()));
        }
        let mut salt = [0u8; 16];
        crate::write_stream::fill_entropy(
            &mut salt,
            "RAR 5 writer could not generate encryption salt",
        )?;
        let keys = Rar50Keys::derive(password, salt, WRITE_KDF_COUNT_LOG).map_err(Error::from)?;
        self.derived.push((password, salt, keys.clone()));
        Ok((salt, keys))
    }
}

pub(super) fn fresh_iv() -> Result<[u8; 16]> {
    let mut iv = [0u8; 16];
    crate::write_stream::fill_entropy(&mut iv, "RAR 5 writer could not generate encryption IV")?;
    Ok(iv)
}

/// Header encryption covers the whole archive, so every member, service and
/// comment has to be locked with the same password.
pub(super) fn header_encryption_password<'a>(
    mut passwords: impl Iterator<Item = &'a [u8]>,
) -> Result<&'a [u8]> {
    let first = passwords.next().ok_or(Error::NeedPassword)?;
    for password in passwords {
        if password != first {
            return Err(Error::InvalidArgument(
                "RAR 5 header-encrypted writer needs one shared password",
            ));
        }
    }
    Ok(first)
}

pub(super) fn write_head_crypt(
    out: &mut impl HeaderOutput,
    header_keys: &HeaderEncryptionKeys,
    resources: &WriterResources,
) -> Result<()> {
    let mut specific = HeaderScratch::<31>::new();
    specific.vint(0);
    specific.vint(0x0001);
    specific.extend_from_slice(&[WRITE_KDF_COUNT_LOG]);
    specific.extend_from_slice(&header_keys.salt);
    specific.extend_from_slice(&header_keys.keys.checked_password_record()?);
    write_block(
        out,
        HEAD_CRYPT,
        0,
        None,
        specific.as_slice(),
        &[],
        &[],
        resources,
    )
}

pub(super) fn end_header_block(
    end_flags: u64,
    keys: Option<&HeaderEncryptionKeys>,
    resources: &WriterResources,
) -> Result<Bytes> {
    let mut specific = HeaderScratch::<10>::new();
    specific.vint(end_flags);
    archive_header_block(HEAD_END, None, &specific, &[], keys, resources)
}

pub(crate) fn retained_archive_metadata(
    metadata: &crate::rar50::ArchiveMetadataRecord,
    resources: &WriterResources,
) -> Result<Bytes> {
    if metadata.flags & !15 != 0
        || (metadata.flags & 8 != 0 && metadata.flags & 4 == 0)
        || (metadata.flags & 1 != 0) != metadata.name.is_some()
        || (metadata.flags & 2 != 0) != metadata.creation_time.is_some()
        || metadata.flags & 3 == 0
        || metadata
            .name
            .as_ref()
            .is_some_and(|name| name.is_empty() || std::str::from_utf8(name).is_err())
    {
        return Err(Error::InvalidArgument(
            "unsupported archive metadata record",
        ));
    }
    let mut time_bytes = HeaderScratch::<8>::new();
    if let Some(time) = metadata.creation_time {
        if metadata.flags & 4 != 0 && metadata.flags & 8 == 0 {
            time_bytes.extend_from_slice(
                &u32::try_from(time)
                    .map_err(|_| Error::InvalidArgument("archive Unix timestamp exceeds 32 bits"))?
                    .to_le_bytes(),
            );
        } else {
            time_bytes.extend_from_slice(&time.to_le_bytes());
        }
    }
    metadata_image(
        metadata.flags,
        metadata.name.as_deref(),
        time_bytes.as_slice(),
        resources,
    )
}

/// An immutable final header image. Free bytes before releasing admission.
pub(super) struct PreparedHeader {
    bytes: Bytes,
    _charge: Option<crate::streaming::StorageCharge>,
}

impl std::ops::Deref for PreparedHeader {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn prepared_header_image(
    header_type: u64,
    flags: u64,
    data_size: Option<u64>,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &crate::WriterResources,
) -> Result<PreparedHeader> {
    prepared_header_image_at_least(
        0,
        None,
        header_type,
        flags,
        data_size,
        type_specific,
        extra,
        keys,
        resources,
    )
}

/// A header written over a longer one is padded to cover it, and may take its IV.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepared_header_image_at_least(
    len: usize,
    iv: Option<[u8; 16]>,
    header_type: u64,
    flags: u64,
    data_size: Option<u64>,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &crate::WriterResources,
) -> Result<PreparedHeader> {
    let mut width = 0;
    let image = loop {
        let image = HeaderImage::with_data_size_width(
            header_type,
            flags,
            data_size,
            width,
            type_specific,
            extra,
        )?;
        if image.header_len(keys.is_some())? >= len {
            break image;
        }
        // A vint holds 64 bits in ten bytes and readers take no more.
        if width >= 10 || data_size.is_none() {
            return Err(Error::InvalidArgument(
                "RAR 5 header cannot be padded to cover the one before it",
            ));
        }
        width = width.max(1) + 1;
    };
    let length = image.header_len(keys.is_some())?;
    let charge = resources.reserve_prepared_header(length as u64)?;
    let bytes = image.render_with_iv(keys.map(|keys| &keys.keys), iv, &[], resources)?;
    Ok(PreparedHeader {
        bytes,
        _charge: charge,
    })
}

/// Keeps the prepared image's IV, so a patched header draws no entropy and matches a streamed one.
#[allow(clippy::too_many_arguments)]
pub(super) fn repeated_header_image(
    prepared: &[u8],
    header_type: u64,
    flags: u64,
    data_size: Option<u64>,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    resources: &crate::WriterResources,
) -> Result<Bytes> {
    let image = HeaderImage::new(header_type, flags, data_size, type_specific, extra)?;
    let mut out = Bytes::zeroed(image.image_len(keys.is_some(), 0)?, resources)?;
    let iv: Option<[u8; 16]> = match (keys, prepared.get(..16)) {
        (Some(_), Some(iv)) => Some(iv.try_into().expect("sixteen bytes")),
        _ => None,
    };
    image.render_into_with_iv(keys.map(|keys| &keys.keys), iv, &[], &mut out)?;
    if out.len() != prepared.len() {
        return Err(Error::InvalidArgument(
            "RAR 5 header changed length when patched",
        ));
    }
    Ok(out)
}

/// A provisional header and its patch share `iv` and `width`, so they match in length.
#[allow(clippy::too_many_arguments)]
pub(super) fn reserved_header_image(
    header_type: u64,
    flags: u64,
    data_size: u64,
    width: usize,
    type_specific: &[u8],
    extra: &[u8],
    keys: Option<&HeaderEncryptionKeys>,
    iv: Option<[u8; 16]>,
    resources: &crate::WriterResources,
) -> Result<Bytes> {
    let image = HeaderImage::with_data_size_width(
        header_type,
        flags,
        Some(data_size),
        width,
        type_specific,
        extra,
    )?;
    image.render_with_iv(keys.map(|keys| &keys.keys), iv, &[], resources)
}

#[cfg(test)]
mod prepared_header_tests {
    use super::*;
    use crate::{ErrorKind, WriterResources};

    #[test]
    fn a_patched_header_that_changes_length_is_refused() {
        let resources = WriterResources::default();
        let prepared = prepared_header_image(
            crate::rar50::HEAD_FILE,
            0,
            Some(1),
            b"file",
            &[],
            None,
            &resources,
        )
        .unwrap();
        // A data size past 127 takes a second vint byte.
        let error = repeated_header_image(
            &prepared,
            crate::rar50::HEAD_FILE,
            0,
            Some(128),
            b"file",
            &[],
            None,
            &resources,
        )
        .unwrap_err();
        assert_eq!(
            error,
            Error::InvalidArgument("RAR 5 header changed length when patched")
        );
    }

    #[test]
    fn exact_images_match_existing_serialization_and_include_encryption_padding() {
        #[cfg(feature = "encryption")]
        let keys = header_encryption_keys(&mut WriteKeys::default(), b"secret").unwrap();
        for len in [0, 1, 15, 16, 120, 127, 128, 16384] {
            let specific = vec![0x51; len];
            for encrypted in crate::test_features::encryption_cases() {
                let key = {
                    #[cfg(feature = "encryption")]
                    {
                        encrypted.then_some(&keys)
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        None
                    }
                };
                let expected = block_header_image(
                    2,
                    HFL_EXTRA,
                    Some(u64::MAX),
                    &specific,
                    b"extra",
                    None,
                    &crate::WriterResources::default(),
                )
                .unwrap();
                let size = if encrypted {
                    16 + expected.len().div_ceil(16) * 16
                } else {
                    expected.len()
                };
                let limited =
                    WriterResources::default().with_max_prepared_header_bytes(size as u64 - 1);
                let error = prepared_header_image(
                    2,
                    HFL_EXTRA,
                    Some(u64::MAX),
                    &specific,
                    b"extra",
                    key,
                    &limited,
                )
                .err()
                .unwrap();
                assert_eq!(error.kind(), ErrorKind::ResourceLimit);
                assert_eq!(
                    error,
                    Error::WriterPreparedHeaderLimitExceeded {
                        limit: size as u64 - 1,
                        required: size as u64,
                        used: 0
                    }
                );
                let resources =
                    WriterResources::default().with_max_prepared_header_bytes(size as u64);
                let header = prepared_header_image(
                    2,
                    HFL_EXTRA,
                    Some(u64::MAX),
                    &specific,
                    b"extra",
                    key,
                    &resources,
                )
                .unwrap();
                assert_eq!(header.bytes.capacity(), size);
                assert!(resources.clone().reserve_prepared_header(1).is_err());
                if encrypted {
                    #[cfg(feature = "encryption")]
                    {
                        let iv = header[..16].try_into().unwrap();
                        let mut plain = header[16..].to_vec();
                        Rar50Cipher::new(keys.keys.key, iv)
                            .decrypt_in_place(&mut plain)
                            .unwrap();
                        assert_eq!(&plain[..expected.len()], expected.as_slice());
                        assert!(plain[expected.len()..].iter().all(|byte| *byte == 0));
                    }
                } else {
                    assert_eq!(&*header, expected.as_slice());
                }
                drop(header);
                assert!(resources.reserve_prepared_header(size as u64).is_ok());
            }
        }
    }

    #[test]
    fn shared_header_quota_is_released_on_unwind() {
        let resources = WriterResources::default().with_max_prepared_header_bytes(1024);
        let failure = std::panic::catch_unwind(|| {
            let _header =
                prepared_header_image(2, 0, None, b"data", &[], None, &resources).unwrap();
            assert!(resources.reserve_prepared_header(1024).is_err());
            panic!("injected failure");
        });
        assert!(failure.is_err());
        assert!(resources.reserve_prepared_header(1024).is_ok());
    }
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    fn buffered_record(kind: u64, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        write_vint(&mut body, kind);
        body.extend_from_slice(data);
        let mut out = Vec::new();
        write_vint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn stack_framing_matches_buffered_encoding_at_vint_boundaries() {
        for len in [0, 1, 127, 128, 16384] {
            let data = vec![0xa5; len];
            for kind in [0, 127, 128, u64::MAX] {
                let mut record = vec![0x5a];
                write_extra_record(&mut record, kind, &data).unwrap();
                let mut expected = vec![0x5a];
                expected.extend(buffered_record(kind, &data));
                assert_eq!(record, expected);
                for flags in [0, HFL_EXTRA, u64::MAX] {
                    for size in [None, Some(u64::MAX)] {
                        let mut body = Vec::new();
                        write_vint(&mut body, kind);
                        write_vint(&mut body, flags);
                        if flags & HFL_EXTRA != 0 {
                            write_vint(&mut body, data.len() as u64);
                        }
                        if let Some(size) = size {
                            write_vint(&mut body, size);
                        }
                        body.extend_from_slice(b"specific");
                        body.extend_from_slice(&data);
                        let mut expected = vec![0; 4];
                        write_vint(&mut expected, body.len() as u64);
                        expected.extend_from_slice(&body);
                        let crc = crc32(&expected[4..]);
                        expected[..4].copy_from_slice(&crc.to_le_bytes());
                        assert_eq!(
                            block_header_image(
                                kind,
                                flags,
                                size,
                                b"specific",
                                &data,
                                None,
                                &crate::WriterResources::default()
                            )
                            .unwrap(),
                            expected
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn fixed_records_fit_their_stack_capacity_and_keep_wire_bytes() {
        let mut actual = Vec::new();
        let written = file_encryption([1; 16], [2; 16], [3; 12]);
        write_file_encryption_record(&mut actual, &written).unwrap();
        let mut body = vec![0, 3, WRITE_KDF_COUNT_LOG];
        body.extend_from_slice(&[1; 16]);
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(&[3; 12]);
        assert_eq!(actual, buffered_record(FHEXTRA_CRYPT, &body));
        actual.clear();
        let widest = FileEncryption {
            version: u64::MAX,
            flags: u64::MAX,
            ..written
        };
        write_file_encryption_record(&mut actual, &widest).unwrap();
        actual.clear();
        write_hash_record_with_value(&mut actual, [7; 32]).unwrap();
        let mut body = vec![0];
        body.extend_from_slice(&[7; 32]);
        assert_eq!(actual, buffered_record(FHEXTRA_HASH, &body));
        actual.clear();
        write_mtime_record(&mut actual, Some(u32::MAX), Some(u32::MAX)).unwrap();
        let mut body = vec![0x13];
        body.extend_from_slice(&[0xff; 8]);
        assert_eq!(
            actual,
            buffered_record(super::super::super::FHEXTRA_HTIME, &body)
        );
        actual.clear();
        write_locator_record(&mut actual, Some(u64::MAX), 0, Some(u64::MAX), 0).unwrap();
        let mut body = Vec::new();
        write_vint(
            &mut body,
            MHEXTRA_LOCATOR_QUICK_OPEN | MHEXTRA_LOCATOR_RECOVERY,
        );
        write_vint(&mut body, u64::MAX);
        write_vint(&mut body, u64::MAX);
        assert_eq!(actual, buffered_record(MHEXTRA_LOCATOR, &body));
    }
}

#[cfg(test)]
mod image_tests {
    use super::*;

    #[test]
    fn header_length_checks_reject_overflow_without_allocating() {
        assert_eq!(checked_image_len(&[0, 7]).unwrap(), 7);
        for parts in [[usize::MAX, 1], [isize::MAX as usize, 1]] {
            assert_eq!(
                checked_image_len(&parts).unwrap_err(),
                Error::InvalidArgument("RAR 5 header size overflows")
            );
        }
    }

    #[test]
    fn invalid_archive_metadata_is_rejected_at_serialization() {
        let resources = crate::WriterResources::default();
        for (name, time, reason) in [
            (
                None,
                None,
                "RAR 5 archive metadata writer needs a name or creation time",
            ),
            (
                Some(b"name".as_slice()),
                None,
                "RAR 5 archive metadata name needs a creation time",
            ),
            (
                Some(b"".as_slice()),
                Some(1),
                "RAR 5 archive metadata name is empty",
            ),
        ] {
            let error = archive_metadata_record(
                ArchiveMetadataEntry {
                    name,
                    creation_time: time,
                },
                &resources,
            )
            .unwrap_err();
            assert_eq!(error, Error::InvalidArgument(reason));
        }
        assert_eq!(
            file_specific(b"", 0, 0, 0, None, 0, 0, false, &resources).unwrap_err(),
            Error::InvalidArgument("RAR 5 file name is empty")
        );
    }

    #[test]
    fn retained_metadata_rejects_inconsistent_flags_and_names() {
        let resources = crate::WriterResources::default();
        for (flags, name, time) in [
            (16, None, None),
            (8, None, None),
            (1, None, None),
            (2, None, None),
            (0, Some(b"name".to_vec()), None),
            (0, None, Some(1)),
            (4, None, None),
            (1, Some(Vec::new()), None),
            (1, Some(vec![0xff]), None),
        ] {
            let record = crate::rar50::ArchiveMetadataRecord {
                flags,
                name,
                creation_time: time,
            };
            assert_eq!(
                retained_archive_metadata(&record, &resources).unwrap_err(),
                Error::InvalidArgument("unsupported archive metadata record"),
                "flags {flags}"
            );
        }
        let record = crate::rar50::ArchiveMetadataRecord {
            flags: 6,
            name: None,
            creation_time: Some(u64::from(u32::MAX) + 1),
        };
        assert_eq!(
            retained_archive_metadata(&record, &resources).unwrap_err(),
            Error::InvalidArgument("archive Unix timestamp exceeds 32 bits")
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn encrypted_images_match_buffered_ciphertext_and_leave_trailing_data_plain() {
        let keys = header_encryption_keys(&mut WriteKeys::default(), b"secret").unwrap();
        for size in [0, 1, 15, 16, 17, 127, 128, 16384] {
            let specific = vec![0x35; size];
            let data = b"unencrypted trailing payload";
            let actual = HeaderImage::new(
                u64::MAX,
                HFL_EXTRA,
                Some(data.len() as u64),
                &specific,
                b"extra",
            )
            .unwrap()
            .render(Some(&keys.keys), data, &crate::WriterResources::default())
            .unwrap();
            let iv = actual[..16].try_into().unwrap();
            let expected = block_header_image(
                u64::MAX,
                HFL_EXTRA,
                Some(data.len() as u64),
                &specific,
                b"extra",
                None,
                &crate::WriterResources::default(),
            )
            .unwrap();
            let mut expected = expected.to_vec();
            expected.resize(expected.len().div_ceil(16) * 16, 0);
            Rar50Cipher::new(keys.keys.key, iv)
                .encrypt_in_place(&mut expected)
                .unwrap();
            assert_eq!(&actual[16..16 + expected.len()], expected.as_slice());
            assert_eq!(&actual[16 + expected.len()..], data);
            assert_eq!(actual.capacity(), actual.len());
        }
    }

    #[test]
    fn metadata_images_keep_all_supported_time_encodings_and_name_lengths() {
        for length in [1, 127, 128, 16384] {
            let name = vec![b'n'; length];
            for flags in [1, 2, 3, 6, 7, 14, 15] {
                let time = if flags & 4 != 0 && flags & 8 == 0 {
                    u32::MAX as u64
                } else {
                    u64::MAX
                };
                let record = crate::rar50::ArchiveMetadataRecord {
                    flags,
                    name: (flags & 1 != 0).then(|| name.clone()),
                    creation_time: (flags & 2 != 0).then_some(time),
                };
                let mut body = Vec::new();
                write_vint(&mut body, flags);
                if let Some(name) = &record.name {
                    write_vint(&mut body, name.len() as u64);
                    body.extend_from_slice(name);
                }
                if record.creation_time.is_some() {
                    if flags & 4 != 0 && flags & 8 == 0 {
                        body.extend_from_slice(&(time as u32).to_le_bytes());
                    } else {
                        body.extend_from_slice(&time.to_le_bytes());
                    }
                }
                let mut expected = Vec::new();
                write_extra_record(&mut expected, MHEXTRA_ARCHIVE_METADATA, &body).unwrap();
                let actual =
                    retained_archive_metadata(&record, &crate::WriterResources::default()).unwrap();
                assert_eq!(actual, expected);
                assert_eq!(actual.capacity(), actual.len());
                if flags == 2 || flags == 3 {
                    assert_eq!(
                        archive_metadata_record(
                            ArchiveMetadataEntry {
                                name: record.name.as_deref(),
                                creation_time: record.creation_time,
                            },
                            &crate::WriterResources::default()
                        )
                        .unwrap(),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn file_specific_fields_keep_maximum_widths_without_growing_the_record() {
        let name = vec![b'n'; 16384];
        let actual = file_specific(
            &name,
            u64::MAX,
            u32::MAX,
            u64::MAX,
            Some(u32::MAX),
            u64::MAX,
            u64::MAX,
            true,
            &crate::WriterResources::default(),
        )
        .unwrap();
        let mut expected = Vec::new();
        for value in [FHFL_CRC32 | FHFL_DIRECTORY | FHFL_MTIME, u64::MAX, u64::MAX] {
            write_vint(&mut expected, value);
        }
        expected.extend_from_slice(&[0xff; 8]);
        for value in [u64::MAX, u64::MAX, name.len() as u64] {
            write_vint(&mut expected, value);
        }
        expected.extend_from_slice(&name);
        assert_eq!(actual, expected);
        assert_eq!(actual.capacity(), actual.len());
    }
}
