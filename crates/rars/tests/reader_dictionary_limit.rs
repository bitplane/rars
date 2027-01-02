#![cfg(feature = "write")]

#[cfg(feature = "encryption")]
use crate::data::xorshift;
use crate::reading;
use crate::sinks::SyncCapture;
use crate::vint::{read_vint, vint};

use std::sync::{Arc, Mutex};

use rars::{Archive, ArchiveVersion, Builder, ErrorKind, ReadOptions};

#[test]
#[cfg(feature = "encryption")]
fn dictionary_limit_covers_streaming_and_encrypted_split_members() {
    let noise = xorshift(4096, 0x1234_5678);
    for format in [ArchiveVersion::Rar50, ArchiveVersion::Rar70] {
        let mut builder = Builder::new(format).password(Some(b"secret".to_vec()));
        builder
            .add_bytes(b"file".to_vec(), noise.repeat(3), None, None)
            .unwrap();
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let file = archive.as_rar50().unwrap().files().next().unwrap();
        assert!(!file.is_stored());
        let required = file.decoded_compression_info().unwrap().dictionary_size;
        let volumes = builder.volume_size(Some(512)).build_volumes(None).unwrap();
        assert!(volumes.len() > 1);
        let set = Archive::open(volumes).unwrap();
        for buffered in [0, u64::MAX] {
            for split in [false, true] {
                for reject in [false, true] {
                    // A missing password on refusal proves admission precedes decryption.
                    let options = reading::password(if reject {
                        None
                    } else {
                        Some(b"secret".as_slice())
                    })
                    .max_rar50_buffered_member_bytes(buffered)
                    .max_rar50_dictionary_bytes(if reject { 0 } else { required });
                    let mut opened = 0;
                    let written = Arc::new(Mutex::new(Vec::new()));
                    let open = |_: &rars::ExtractedEntryMeta| {
                        opened += 1;
                        Ok(Box::new(SyncCapture(written.clone())) as Box<dyn std::io::Write>)
                    };
                    let archive = if split { &set } else { &archive };
                    let result = archive.with(|_| options).extract_to(reading::writers(open));
                    if reject {
                        let error = result.unwrap_err();
                        assert_eq!(error.kind(), ErrorKind::ResourceLimit);
                        assert_eq!(error.entry_context().unwrap().0, b"file");
                        assert!(written.lock().unwrap().is_empty());
                    } else {
                        result.unwrap();
                        assert_eq!(opened, 1);
                    }
                }
            }
        }
    }
}

#[test]
fn zero_dictionary_limit_allows_stored_members_and_directories() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_bytes(b"dir/file".to_vec(), vec![42; 32], None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let mut opened = 0;
    archive
        .with(|_| ReadOptions::new().max_rar50_dictionary_bytes(0))
        .extract_to(reading::writers(|_| {
            opened += 1;
            Ok(Box::new(std::io::sink()))
        }))
        .unwrap();
    assert_eq!(opened, 2);
}

#[test]
fn invalid_compression_info_keeps_member_context_during_dictionary_admission() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).compression_level(Some(1));
    builder
        .add_bytes(b"file".to_vec(), b"data".repeat(32), None, None)
        .unwrap();
    let bytes = builder.to_bytes().unwrap();
    let archive = Archive::open(bytes.clone()).unwrap();
    let file = archive.as_rar50().unwrap().files().next().unwrap();
    let mut start = file.block.offset + 4;
    let size = read_vint(&bytes, &mut start);
    let end = start + usize::try_from(size).unwrap();
    // The host OS and the name, with its length, follow it.
    let info = end - 8..end - 6;
    assert_eq!(bytes[info.clone()], vint(file.compression_info));
    for raw in [2 | 128, (1 << 15) | 128, (16 << 10) | 128] {
        let fields = [&bytes[start..info.start], &vint(raw), &bytes[info.end..end]].concat();
        let header = [vint(fields.len() as u64), fields].concat();
        let crc = rars::crc32::crc32(&header).to_le_bytes();
        let invalid = [
            &bytes[..file.block.offset],
            &crc,
            &header,
            &bytes[file.block.data_range.start..],
        ];
        let invalid = Archive::open(invalid.concat()).unwrap();
        let file = invalid.as_rar50().unwrap().files().next().unwrap();
        assert_eq!(file.compression_info, raw);
        let written = Arc::new(Mutex::new(Vec::new()));
        let error = invalid
            .with(|_| ReadOptions::new().max_rar50_dictionary_bytes(u64::MAX))
            .extract_to(reading::writers(|_| {
                Ok(Box::new(SyncCapture(written.clone())))
            }))
            .unwrap_err();
        assert!(written.lock().unwrap().is_empty());
        assert_eq!(
            error.entry_context(),
            Some((b"file".as_slice(), "checking dictionary limit"))
        );
        assert_eq!(
            error.kind(),
            if raw & 0x3f == 2 {
                ErrorKind::UnsupportedFeature
            } else {
                ErrorKind::InvalidArchive
            }
        );
    }
}
