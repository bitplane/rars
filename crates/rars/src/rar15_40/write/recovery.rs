//! The recovery record RAR closes a RAR 2.0 to 4.x archive with: a two-byte
//! tag per 512-byte sector of everything before it, then parity sectors, each
//! the XOR of every sector whose index leaves its remainder. The reader's
//! repair (`SectorParity`) is the other half.

#[cfg(feature = "recovery")]
use super::{
    write_encrypted_header, write_file_header, write_header_crc, FileRecord, HeaderKey, LONG_BLOCK,
    NEWSUB_HEAD, PROTECT_HEAD,
};
#[cfg(feature = "recovery")]
use crate::crc32::{crc32, crc32_combine};
#[cfg(feature = "recovery")]
use crate::error::{Error, Result};
#[cfg(feature = "recovery")]
use crate::write_progress::ProgressReporter;
#[cfg(feature = "recovery")]
use crate::{ArchiveVersion, WriteOperation, WriteProgressEvent};
#[cfg(feature = "recovery")]
use std::io::Read;

const SECTOR: usize = 512;
/// Sectors read and tagged at a time.
#[cfg(feature = "recovery")]
const BATCH_SECTORS: usize = 2048;
/// The flag RAR sets on a block a reader may skip without understanding.
#[cfg(feature = "recovery")]
const SKIP_IF_UNKNOWN: u16 = 0x4000;
/// What RAR 3.93 for Linux writes as the record's host.
#[cfg(feature = "recovery")]
const HOST_UNIX: u8 = 3;

/// The parity sectors RAR 3.93 gives `percent` of `protected` bytes. The
/// percentage pays for the tags as well, which it counts in thousands of bytes
/// against kibibytes of archive. Neither is documented; both were read off
/// rar 3.93's output across sizes and percentages.
pub(crate) fn parity_sectors(protected: u64, percent: u64) -> u64 {
    let sectors = protected.div_ceil(SECTOR as u64);
    let budget = u128::from(protected) * u128::from(percent) / 100;
    let tags = u128::from(sectors) * 2 * 1024 / 1000;
    let requested = budget.saturating_sub(tags) / SECTOR as u128 + 2;
    fit_parity_sectors(u64::try_from(requested).unwrap_or(u64::MAX), sectors)
}

/// RAR caps the parity at one sector per protected sector, then rounds five
/// or more up to an odd count, so `-rr200` on 196 sectors gives 197.
fn fit_parity_sectors(requested: u64, sectors: u64) -> u64 {
    let parity = requested.min(sectors);
    if parity >= 5 {
        parity | 1
    } else {
        parity
    }
}

/// The smallest percentage RAR 3.93 would give `parity` sectors over
/// `protected` bytes, or 100 when even that falls short; what a rewrite keeps
/// of a record that names its sectors but not its percentage.
pub(crate) fn percent_for(protected: u64, parity: u64) -> u64 {
    (1..=100)
        .find(|&percent| parity_sectors(protected, percent) >= parity)
        .unwrap_or(100)
}

/// A recovery record's header, encrypted when the archive's headers are, and
/// its data, which never is.
#[cfg(feature = "recovery")]
pub(super) struct Record {
    pub(super) header: Vec<u8>,
    pub(super) data: Vec<u8>,
}

/// Builds the record over the `protected` bytes `prefix` yields, ready to be
/// written straight after them: RAR 2.x's `PROTECT_HEAD` block for a RAR 2.0
/// archive, as WinRAR 2.90 writes, and RAR 3.x's `RR` service record for a
/// 2.9-format one. Both hold the same tags and parity, sized the same way.
#[cfg(feature = "recovery")]
pub(super) fn record(
    prefix: &mut dyn Read,
    protected: u64,
    percent: u64,
    target: ArchiveVersion,
    header_key: Option<&HeaderKey>,
    progress: Option<ProgressReporter<'_>>,
) -> Result<Record> {
    let sectors = protected.div_ceil(SECTOR as u64);
    let parity_count = parity_sectors(protected, percent);
    if parity_count == 0 {
        return Err(Error::InvalidArgument(
            "a recovery record needs something to protect",
        ));
    }
    let protect_head = target == ArchiveVersion::Rar20;
    let too_large = || Error::InvalidArgument("the recovery record would be too large");
    let tag_len = usize::try_from(sectors)
        .ok()
        .and_then(|sectors| sectors.checked_mul(2))
        .ok_or_else(too_large)?;
    let parity_len = usize::try_from(parity_count)
        .ok()
        .and_then(|count| count.checked_mul(SECTOR))
        .ok_or_else(too_large)?;
    let data_len = tag_len.checked_add(parity_len).ok_or_else(too_large)?;
    // PROTECT_HEAD counts in narrower fields than the `RR` record does.
    let (parity_field, sectors_field, data_field) = if protect_head {
        (
            u64::from(u16::try_from(parity_count).map_err(|_| too_large())?),
            u64::from(u32::try_from(sectors).map_err(|_| too_large())?),
            u32::try_from(data_len).map_err(|_| too_large())?,
        )
    } else {
        (
            u64::from(u32::try_from(parity_count).map_err(|_| too_large())?),
            sectors,
            0,
        )
    };
    let mut data = vec![0u8; data_len];
    let (tags, parity) = data.split_at_mut(tag_len);
    encode(prefix, protected, tags, parity, progress)?;

    let mut header = Vec::new();
    if protect_head {
        header.extend_from_slice(&0u16.to_le_bytes());
        header.push(PROTECT_HEAD);
        header.extend_from_slice(&(LONG_BLOCK | SKIP_IF_UNKNOWN).to_le_bytes());
        header.extend_from_slice(&26u16.to_le_bytes());
        header.extend_from_slice(&data_field.to_le_bytes());
        // The unpacker version of the archive it protects.
        header.push(20);
        header.extend_from_slice(&(parity_field as u16).to_le_bytes());
        header.extend_from_slice(&(sectors_field as u32).to_le_bytes());
        header.extend_from_slice(b"Protect!");
        write_header_crc(&mut header, 0);
        return Ok(Record { header, data });
    }
    let mut extra = Vec::with_capacity(20);
    extra.extend_from_slice(b"Protect+");
    extra.extend_from_slice(&(parity_field as u32).to_le_bytes());
    extra.extend_from_slice(&sectors_field.to_le_bytes());
    let mut plain = Vec::new();
    write_file_header(
        &mut plain,
        &FileRecord {
            head_type: NEWSUB_HEAD,
            name: b"RR",
            unpacked_size: data_len as u64,
            // RAR starts this checksum from 0xf0000000 rather than from nothing.
            // Nothing checks it, but a record that matches RAR's has it too.
            file_crc: crc32_combine(0xf000_0000, crc32(&data), data_len as u64),
            packed_size: data_len as u64,
            file_time: 0,
            file_attr: 0,
            host_os: HOST_UNIX,
            target: ArchiveVersion::Rar30,
            method: 0x30,
            dictionary_flags: 0,
            flags: SKIP_IF_UNKNOWN,
            salt: None,
            extra: &extra,
        },
    )?;
    match header_key {
        Some(key) => write_encrypted_header(&mut header, &plain, key)?,
        None => header = plain,
    }
    Ok(Record { header, data })
}

/// Fills in the tags and parity of `protected` bytes read from `prefix`. A
/// last short sector counts zero-padded in both.
#[cfg(feature = "recovery")]
fn encode(
    prefix: &mut dyn Read,
    protected: u64,
    tags: &mut [u8],
    parity: &mut [u8],
    progress: Option<ProgressReporter<'_>>,
) -> Result<()> {
    let slots = parity.len() / SECTOR;
    let report = |event| {
        crate::write_progress::check_cancelled(progress)?;
        if let Some(progress) = progress {
            progress.report(event);
        }
        crate::write_progress::check_cancelled(progress)
    };
    report(WriteProgressEvent::OperationStarted {
        operation: WriteOperation::Recovery,
        total_bytes: Some(protected),
        total_entries: None,
        pass: 1,
    })?;
    let mut batch = vec![0u8; BATCH_SECTORS * SECTOR];
    let mut batch_tags = vec![0u16; BATCH_SECTORS];
    let mut done = 0u64;
    let mut index = 0usize;
    while done < protected {
        // A batch is at most a few MiB, so the remaining length fits once capped.
        let len = (protected - done).min(batch.len() as u64) as usize;
        prefix.read_exact(&mut batch[..len])?;
        let count = len.div_ceil(SECTOR);
        batch[len..count * SECTOR].fill(0);
        let batch = &batch[..count * SECTOR];
        crate::parallel::for_each_mut(&mut batch_tags[..count], |sector, tag| {
            let bytes = &batch[sector * SECTOR..(sector + 1) * SECTOR];
            *tag = (!crc32(bytes) & 0xffff) as u16;
        });
        for (sector, (bytes, tag)) in batch
            .as_chunks::<SECTOR>()
            .0
            .iter()
            .zip(&batch_tags)
            .enumerate()
        {
            let at = index + sector;
            tags[at * 2..at * 2 + 2].copy_from_slice(&tag.to_le_bytes());
            let slot = at % slots;
            for (byte, source) in parity[slot * SECTOR..(slot + 1) * SECTOR]
                .iter_mut()
                .zip(bytes)
            {
                *byte ^= source;
            }
        }
        index += count;
        done += len as u64;
        report(WriteProgressEvent::Advanced {
            operation: WriteOperation::Recovery,
            completed_bytes: done,
            total_bytes: protected,
            pass: 1,
        })?;
    }
    report(WriteProgressEvent::OperationFinished {
        operation: WriteOperation::Recovery,
        total_bytes: Some(protected),
        total_entries: None,
        pass: 1,
    })
}

#[cfg(test)]
mod tests {
    use super::{parity_sectors, percent_for};

    /// RAR 3.93's counts for one-member stored archives of random bytes,
    /// `(protected bytes, percent, parity sectors)`.
    #[test]
    fn parity_matches_rar393_across_sizes_and_percentages() {
        for (protected, percent, parity) in [
            (357, 50, 1),
            (1064, 1, 2),
            (1064, 50, 3),
            (1064, 100, 3),
            (2134, 50, 4),
            (3911, 50, 5),
            (5062, 50, 7),
            (5062, 100, 11),
            (11019, 10, 4),
            (39453, 3, 4),
            (51263, 1, 2),
            (51263, 3, 4),
            (51263, 5, 7),
            (85653, 1, 3),
            (100064, 1, 3),
            (100064, 26, 53),
            (100064, 27, 53),
            (100064, 70, 139),
            (100064, 71, 139),
            (100064, 100, 197),
            (300064, 1, 5),
            (300064, 11, 65),
            (300064, 12, 69),
            (300064, 100, 585),
            (1000065, 1, 13),
            (1000065, 100, 1947),
            (10000066, 1, 119),
            (10000066, 2, 315),
            (10000066, 100, 19455),
        ] {
            assert_eq!(
                parity_sectors(protected, percent),
                parity,
                "{protected} bytes at {percent}%"
            );
        }
    }

    #[test]
    fn a_percentage_comes_back_from_the_parity_it_gave() {
        for protected in [357, 5062, 100064, 300064, 10000066] {
            for percent in 1..=100 {
                let parity = parity_sectors(protected, percent);
                let back = percent_for(protected, parity);
                assert!(back <= percent);
                assert_eq!(parity_sectors(protected, back), parity);
            }
        }
        assert_eq!(percent_for(100064, 10_000), 100);
    }
}
