#![cfg(all(feature = "write", feature = "recovery"))]

use crate::family_writers::rar50::{
    write_archive_to_path, write_streaming_archive_to, ArchiveExtras,
};
use rars::rar50::{self, ArchiveEntry, WriterOptions};
use rars::{ArchiveVersion, Builder, EntrySource, FeatureSet, WriterResources};

use crate::data;
use crate::scratch;
use data::xorshift;

fn text(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|offset| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if offset % 3 == 0 {
                (state >> 24) as u8
            } else {
                b'a' + (offset % 7) as u8
            }
        })
        .collect()
}

fn entries(members: &[Vec<u8>], password: Option<&[u8]>) -> Vec<ArchiveEntry> {
    members
        .iter()
        .enumerate()
        .map(|(index, data)| {
            let entry = ArchiveEntry::new(
                format!("member{index:02}.bin").into_bytes(),
                EntrySource::from_bytes(data.clone()),
            )
            .with_mtime(Some(0x5000_0000));
            match password {
                Some(password) => entry.with_password(password.to_vec()),
                None => entry,
            }
        })
        .collect()
}

fn options(quick_open: bool, header_encryption: bool) -> WriterOptions {
    let mut features = FeatureSet::store_only();
    features.quick_open = quick_open;
    features.header_encryption = header_encryption;
    WriterOptions::new(ArchiveVersion::Rar50, features).with_compression_level(1)
}

fn extras() -> ArchiveExtras<'static> {
    ArchiveExtras::default().with_recovery_percent(Some(5))
}

/// A file is read back to build the record from; a stream has to be mirrored.
fn to_path(
    entries: &[ArchiveEntry],
    options: WriterOptions,
    resources: &WriterResources,
) -> rars::Result<Vec<u8>> {
    let root = scratch::case("recovery-to-path");
    write_archive_to_path(
        entries,
        options,
        extras(),
        resources,
        &root.join("archive.rar"),
    )
}

fn streamed(
    entries: &[ArchiveEntry],
    options: WriterOptions,
    resources: &WriterResources,
) -> rars::Result<Vec<u8>> {
    let mut output = Vec::new();
    write_streaming_archive_to(entries, options, extras(), resources, &mut output)?;
    Ok(output)
}

fn on_two_threads<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    #[cfg(feature = "parallel")]
    return rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap()
        .install(work);
    #[cfg(not(feature = "parallel"))]
    work()
}

#[test]
fn a_file_needs_no_mirror_of_the_archive() {
    // With nowhere to put a file, the members in flight are held in memory but
    // a mirror would be too large to be.
    let root = scratch::case("recovery-no-mirror");
    let members: Vec<_> = (0..80)
        .map(|index| xorshift(64 * 1024, index | 1))
        .collect();
    let entries = entries(&members, None);
    // Stored members hashed on their copy are held as sources, so at level 0
    // only a mirror needs a file.
    for compression_level in [1, 0] {
        let options = options(false, false).with_compression_level(compression_level);
        let resources = || WriterResources::default().with_temp_dir(root.join("missing"));
        let archive = on_two_threads(|| to_path(&entries, options, &resources())).unwrap();
        assert!(archive.len() > 4 * 1024 * 1024);
        rars::ArchiveReader::read(&archive)
            .unwrap()
            .test(None)
            .unwrap();

        let error = on_two_threads(|| streamed(&entries, options, &resources())).unwrap_err();
        assert_eq!(
            error.kind(),
            rars::ErrorKind::Io,
            "level {compression_level}: {error}"
        );
    }
}

#[test]
fn a_record_read_back_matches_one_built_from_a_mirror() {
    let members: Vec<_> = [0, 1, 200_000, 40_000, 400_000]
        .iter()
        .enumerate()
        .map(|(index, &len)| text(len, index as u32))
        .collect();
    let entries = entries(&members, None);
    for solid in [false, true] {
        for quick_open in [false, true] {
            for compression_level in [1, 0] {
                let mut options =
                    options(quick_open, false).with_compression_level(compression_level);
                options.features.solid = solid;
                let case =
                    format!("solid {solid}, quick open {quick_open}, level {compression_level}");
                let resources = WriterResources::default();
                let mirrored = streamed(&entries, options, &resources).unwrap();
                let read_back = to_path(&entries, options, &resources).unwrap();
                assert!(read_back == mirrored, "{case}: read back differs");
            }
        }
    }
}

#[test]
fn a_damaged_copy_written_to_a_path_repairs_from_its_record() {
    let members: Vec<_> = (0..6).map(|index| text(60_000, index)).collect();
    let header_encryption = if cfg!(feature = "encryption") {
        vec![false, true]
    } else {
        vec![false]
    };
    for quick_open in [false, true] {
        for &header_encryption in &header_encryption {
            let password = header_encryption.then_some(b"secret".as_slice());
            let case = format!("quick open {quick_open}, header encryption {header_encryption}");
            let archive = to_path(
                &entries(&members, password),
                options(quick_open, header_encryption),
                &WriterResources::default(),
            )
            .unwrap();
            let mut damaged = archive.clone();
            let at = archive.len() / 3;
            damaged[at..at + 64]
                .iter_mut()
                .for_each(|byte| *byte ^= 0xff);
            let read_options = match password {
                Some(password) => rars::ArchiveReadOptions::with_password(password),
                None => rars::ArchiveReadOptions::new(),
            };
            let repaired =
                rar50::repair_inline_recovery_bytes_with_options(&damaged, read_options).unwrap();
            assert!(repaired.report.data_repaired, "{case}");
            assert!(repaired.data == archive, "{case}: not repaired");
        }
    }
}

#[test]
fn a_builder_writing_to_a_path_reads_its_record_back() {
    let root = scratch::case("recovery-read-back");
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .compression_level(Some(1))
        .recovery_percent(Some(5));
    for index in 0..80 {
        builder
            .add_bytes(
                format!("member{index:02}.bin").into_bytes(),
                xorshift(64 * 1024, index | 1),
                None,
                None,
            )
            .unwrap();
    }
    let resources = || WriterResources::default().with_temp_dir(root.join("missing"));
    let destination = root.join("protected.rar");
    on_two_threads(|| builder.write_to_path_with_resources(&destination, &resources(), None))
        .unwrap();
    rars::ArchiveReader::read(&std::fs::read(&destination).unwrap())
        .unwrap()
        .test(None)
        .unwrap();

    let error =
        on_two_threads(|| builder.write_to(&mut Vec::new(), &resources(), None)).unwrap_err();
    assert_eq!(error.kind(), rars::ErrorKind::Io, "{error}");
}
