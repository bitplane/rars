#![cfg(feature = "write")]

use crate::extraction_control::spoil_checksum;
use crate::fixtures;
use crate::reading;
use crate::volume_size;
use rars::{rar50, Archive, Error};
use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;

use crate::scratch;
use crate::sinks;
use sinks::Capture;

fn fixtures(prefix: &str, count: usize, padded: bool) -> Vec<Vec<u8>> {
    (1..=count)
        .map(|index| {
            let number = if padded {
                format!("{index:02}")
            } else {
                index.to_string()
            };
            let path = fixtures::fixture(format!("rar50/{prefix}.part{number}.rar"));
            std::fs::read(path).unwrap()
        })
        .collect()
}

fn open<'a>(volumes: &[Vec<u8>], limit: u64, password: Option<&'a [u8]>) -> Archive<'a> {
    let options = reading::password(password).max_rar50_buffered_member_bytes(limit);
    Archive::open_with_options(volumes, options).unwrap()
}

fn collect(
    volumes: &[Vec<u8>],
    limit: u64,
    password: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut outputs = Vec::new();
    open(volumes, limit, password).extract_to(reading::writers(|_| {
        let data = Rc::new(RefCell::new(Vec::new()));
        outputs.push(data.clone());
        Ok(Box::new(Capture(data)))
    }))?;
    Ok(outputs
        .into_iter()
        .map(|data| data.borrow().clone())
        .collect())
}

#[test]
fn streamed_split_members_match_buffered_plain_encrypted_and_solid_fixtures() {
    for (prefix, count, padded, password) in [
        ("multivol", 3, false, None),
        ("encrypted_multivol", 3, false, Some(b"password".as_slice())),
        ("solid_multivol", 6, true, None),
    ] {
        if password.is_some() && !cfg!(feature = "encryption") {
            continue;
        }
        let volumes = fixtures(prefix, count, padded);
        let expected = collect(&volumes, u64::MAX, password).unwrap();
        let streamed = collect(&volumes, 1, password).unwrap();
        assert_eq!(streamed, expected, "{prefix}");
        assert!(!streamed.is_empty());
    }
}

#[test]
fn oversized_filtered_split_member_streams_like_unsplit() {
    let payload = b"\xe8\0\0\0\0filtered payload block\n".repeat(256);
    let entry = rar50::ArchiveEntry::new(
        b"filtered".to_vec(),
        rars::EntrySource::from_bytes(payload.clone()),
    );
    let root = scratch::case("filtered-split-limit");
    let volumes = volume_size::sized_for_payload(32, |volume_size| {
        let mut sink = rar50::CollectedVolumes::new();
        crate::family_writers::rar50::write_streaming_volumes_to(
            std::slice::from_ref(&entry),
            rar50::WriterOptions::new(rars::ArchiveVersion::Rar50, rars::FeatureSet::store_only()),
            crate::family_writers::rar50::ArchiveExtras::default()
                .with_filter_policy(rar50::FilterPolicy::explicit(rar50::FilterKind::E8)),
            volume_size as u64,
            &mut sink,
            &rars::WriterResources::new(128 * 1024 * 1024).with_temp_dir(root.to_path_buf()),
        )?;
        Ok::<_, rars::Error>(sink.take())
    })
    .unwrap();
    assert!(volumes.len() > 1);
    let first = rar50::Archive::parse(&volumes[0]).unwrap();
    assert!(first.files().next().unwrap().is_split_after());
    assert_eq!(
        collect(&volumes, payload.len() as u64, None).unwrap(),
        vec![payload.clone()]
    );
    assert_eq!(
        collect(&volumes, payload.len() as u64 - 1, None).unwrap(),
        vec![payload]
    );
}

#[test]
fn split_streaming_integrity_failure_can_follow_partial_emission() {
    let mut volumes = fixtures("multivol", 3, false);
    let expected = collect(&volumes, u64::MAX, None).unwrap();
    let name = rar50::Archive::parse(&volumes[2]).unwrap();
    let name = name.files().next().unwrap().name.clone();
    spoil_checksum(volumes.last_mut().unwrap(), &name);
    for limit in [1, u64::MAX] {
        let emitted = Rc::new(RefCell::new(Vec::new()));
        let error = open(&volumes, limit, None)
            .extract_to(reading::writers(|_| Ok(Box::new(Capture(emitted.clone())))))
            .unwrap_err();
        assert!(
            matches!(
                error.root_cause(),
                Error::ChecksumMismatch(rars::ChecksumDetail::Blake2sp)
            ),
            "{error:?}"
        );
        if limit == 1 {
            assert_eq!(*emitted.borrow(), expected[0]);
        } else {
            assert!(emitted.borrow().is_empty());
        }
    }
}

#[test]
fn split_streaming_preserves_sink_io_failure() {
    struct Refuse;
    impl Write for Refuse {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sink refused",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let volumes = fixtures("multivol", 3, false);
    let error = open(&volumes, 1, None)
        .extract_to(reading::writers(|_| Ok(Box::new(Refuse))))
        .unwrap_err();
    assert!(
        matches!(error.root_cause(), Error::Io(error) if error.kind == io::ErrorKind::PermissionDenied),
        "{error:?}"
    );
}

#[test]
fn stored_split_member_reads_its_source_at_most_twice() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    struct Counted(io::Cursor<Vec<u8>>, Arc<AtomicUsize>);
    impl io::Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let read = self.0.read(buf)?;
            self.1.fetch_add(read, Ordering::SeqCst);
            Ok(read)
        }
    }
    impl io::Seek for Counted {
        fn seek(&mut self, from: io::SeekFrom) -> io::Result<u64> {
            self.0.seek(from)
        }
    }
    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 31 + i / 7) as u8).collect();
    let read = Arc::new(AtomicUsize::new(0));
    let source = {
        let (payload, read) = (payload.clone(), read.clone());
        rars::EntrySource::from_opener(payload.len() as u64, move || {
            Ok(Box::new(Counted(
                io::Cursor::new(payload.clone()),
                read.clone(),
            )))
        })
    };
    let root = scratch::case("stored-split-reads");
    let mut sink = rar50::CollectedVolumes::new();
    crate::family_writers::rar50::write_streaming_volumes_to(
        &[rar50::ArchiveEntry::new(b"stored".to_vec(), source)],
        rar50::WriterOptions::new(rars::ArchiveVersion::Rar50, rars::FeatureSet::store_only())
            .with_compression_level(0),
        crate::family_writers::rar50::ArchiveExtras::default(),
        4096,
        &mut sink,
        &rars::WriterResources::default().with_temp_dir(root.to_path_buf()),
    )
    .unwrap();
    let volumes = sink.take();
    assert!(volumes.len() > 10);
    assert_eq!(
        collect(&volumes, payload.len() as u64, None).unwrap(),
        vec![payload.clone()]
    );
    assert!(read.load(Ordering::SeqCst) <= 2 * payload.len() + 1);
}
