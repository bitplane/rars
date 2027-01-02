#![cfg(all(
    feature = "write",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]

use crate::reading;
use crate::vint::read_vint;
use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ErrorKind, ExtractionErrorAction,
    Input, MemberReader, ReadCancellation, ReadOptions,
};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const CHUNK: usize = 64 * 1024;
const PASSWORD: &[u8] = b"member reader password";

fn build(builder: Builder, members: &[Vec<u8>]) -> Vec<u8> {
    let mut builder = builder;
    for (index, bytes) in members.iter().enumerate() {
        builder
            .add_bytes(
                format!("member-{index:03}").into_bytes(),
                bytes.clone(),
                None,
                None,
            )
            .unwrap();
    }
    builder.to_bytes().unwrap()
}

fn samples() -> Vec<Vec<u8>> {
    (0..3)
        .map(|index| {
            format!("Synthetic member {index}: alpha beta gamma delta\n")
                .repeat(2100)
                .into_bytes()
        })
        .collect()
}

fn packed_range(archive: &Archive<'_>, index: usize) -> Range<usize> {
    if let Some(archive) = archive.as_rar13() {
        return archive.entries[index].packed_range.clone();
    }
    if let Some(archive) = archive.as_rar15_40() {
        return archive.files().nth(index).unwrap().packed_range.clone();
    }
    let archive = archive.as_rar50().unwrap();
    archive.files().nth(index).unwrap().block.data_range.clone()
}

fn is_solid(archive: &Archive<'_>) -> bool {
    archive.as_rar13().is_some_and(|it| it.main.is_solid())
        || archive.as_rar15_40().is_some_and(|it| it.main.is_solid())
        || archive.as_rar50().is_some_and(|it| it.main.is_solid())
}

fn mark_solid(bytes: &mut [u8]) {
    let archive = Archive::open(bytes.to_vec()).unwrap();
    if archive.as_rar13().is_some() {
        bytes[6] |= 0x08;
    } else if let Some(archive) = archive.as_rar15_40() {
        let end = 7 + usize::from(archive.main.head_size);
        bytes[10] |= 0x08;
        let crc = rars::crc32::crc32(&bytes[9..end]) as u16;
        bytes[7..9].copy_from_slice(&crc.to_le_bytes());
    } else {
        let block = &archive.as_rar50().unwrap().main.block;
        bytes[block.header_range.start] |= 0x04;
        let start = block.offset + 4;
        let mut end = start;
        let size = read_vint(bytes, &mut end) as usize;
        let crc = rars::crc32::crc32(&bytes[start..end + size]);
        bytes[block.offset..start].copy_from_slice(&crc.to_le_bytes());
    }
}

fn read_in_chunks(mut reader: impl Read, size: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; size];
    let mut output = Vec::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(output);
        }
        output.extend_from_slice(&buf[..n]);
    }
}

fn check_single_members(version: ArchiveVersion, store: bool, solid: bool, encrypted: bool) {
    let password = encrypted.then_some(PASSWORD);
    let inputs = samples();
    let mut bytes = build(
        Builder::new(version)
            .store(store)
            .solid(solid && !store)
            .password(password.map(<[u8]>::to_vec)),
        &inputs,
    );
    // Builder requires compression for solid output. Mark the main header
    // solid to exercise stored payloads under the same admission policy.
    if solid && store {
        mark_solid(&mut bytes);
    }
    let archive = Archive::open(bytes).unwrap();
    assert_eq!(is_solid(&archive), solid);
    let archive = archive.with(|_| reading::password(password));
    for (index, (member, input)) in archive.members().unwrap().iter().zip(inputs).enumerate() {
        let context = format!(
            "{version}, store={store}, solid={solid}, encrypted={encrypted}, index={index}"
        );
        assert_eq!(member.meta.is_stored, store, "{context}");
        assert_eq!(member.meta.is_encrypted, encrypted, "{context}");
        let expected = archive.read(member).unwrap();
        assert_eq!(input, expected, "{context}");
        for chunk in [1, 7, CHUNK + 3] {
            let reader = archive.open_member(member).unwrap();
            assert_eq!(reader.is_seekable(), store && !encrypted, "{context}");
            assert_eq!(
                read_in_chunks(reader, chunk).unwrap(),
                expected,
                "{context}"
            );
        }
    }
}

#[test]
fn matches_read_member_at_across_formats() {
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar15,
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        for solid in [false, true] {
            for store in [false, true] {
                check_single_members(version, store, solid, false);
            }
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn matches_read_member_at_with_owned_password() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for solid in [false, true] {
            for store in [false, true] {
                check_single_members(version, store, solid, true);
            }
        }
    }
    let mut password = PASSWORD.to_vec();
    let inputs = samples();
    let archive = Archive::open(build(
        Builder::new(ArchiveVersion::Rar50).password(Some(password.clone())),
        &inputs,
    ))
    .unwrap();
    let readers: Vec<_> = {
        let opened = archive.with(|options| options.password(&password));
        let members = archive.members().unwrap().iter();
        members
            .map(|member| opened.open_member(member).unwrap())
            .collect()
    };
    password.fill(0);
    drop(archive);
    for (reader, input) in readers.into_iter().zip(&inputs) {
        assert_eq!(&read_in_chunks(reader, 7).unwrap(), input);
    }
}

#[test]
fn stored_seeks_match_cursor_on_memory_and_reader_sources() {
    let data: Vec<u8> = (0..9000).map(|i| (i ^ (i >> 7)) as u8).collect();
    let bytes = build(
        Builder::new(ArchiveVersion::Rar50).store(true),
        std::slice::from_ref(&data),
    );
    for archive in [
        Archive::open(bytes.clone()).unwrap(),
        Archive::open(Input::reader(Cursor::new(bytes))).unwrap(),
    ] {
        let mut reader = archive.open_member(&archive.members().unwrap()[0]).unwrap();
        drop(archive);
        assert!(reader.is_seekable());
        let mut expected = Cursor::new(&data);
        let mut random = 42_u32;
        for _ in 0..32 {
            random = random.wrapping_mul(1664525).wrapping_add(1013904223);
            let position = u64::from(random % 8500) + 100;
            for from in [
                SeekFrom::Start(position),
                SeekFrom::Current(-29),
                SeekFrom::End(position as i64 - 9000),
            ] {
                assert_eq!(reader.seek(from).unwrap(), expected.seek(from).unwrap());
                let mut actual = [0; 17];
                let mut wanted = [0; 17];
                reader.read_exact(&mut actual).unwrap();
                expected.read_exact(&mut wanted).unwrap();
                assert_eq!(actual, wanted);
            }
        }
        assert_eq!(reader.seek(SeekFrom::End(20)).unwrap(), 9020);
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        assert_eq!(
            reader.seek(SeekFrom::End(-9001)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(reader.stream_position().unwrap(), 9020);
    }
}

#[test]
fn compressed_seeks_only_to_current_position() {
    let data = samples();
    let archive = Archive::open(build(Builder::new(ArchiveVersion::Rar50), &data)).unwrap();
    let mut reader = archive.open_member(&archive.members().unwrap()[0]).unwrap();
    assert!(!reader.is_seekable());
    assert_eq!(reader.stream_position().unwrap(), 0);
    let mut first = [0; 7];
    reader.read_exact(&mut first).unwrap();
    assert_eq!(reader.stream_position().unwrap(), 7);
    assert_eq!(reader.seek(SeekFrom::Start(7)).unwrap(), 7);
    assert_eq!(
        reader
            .seek(SeekFrom::End(7 - data[0].len() as i64))
            .unwrap(),
        7
    );
    for from in [SeekFrom::Start(0), SeekFrom::Current(1), SeekFrom::End(0)] {
        assert_eq!(
            reader.seek(from).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    assert_eq!(read_in_chunks(reader, CHUNK + 3).unwrap(), &data[0][7..]);
}

fn damaged_archive(store: bool, blake2sp: bool) -> (Archive<'static>, Vec<Vec<u8>>) {
    let inputs = samples();
    let mut bytes = build(
        Builder::new(ArchiveVersion::Rar50)
            .store(store)
            .blake2sp(blake2sp),
        &inputs,
    );
    let archive = Archive::open(bytes.clone()).unwrap();
    let range = packed_range(&archive, 1);
    if store {
        bytes[range.start] ^= 1;
        return (Archive::open(bytes).unwrap(), inputs);
    }
    // Find a packed-bit change that leaves a decodable stream with bad data.
    // Other mutations can damage the code tables and fail before the checksum.
    for offset in range {
        for bit in 0..8 {
            bytes[offset] ^= 1 << bit;
            let damaged = Archive::open(bytes.clone()).unwrap();
            if reading::read_at(&damaged, 1)
                .is_err_and(|error| error.kind() == ErrorKind::ChecksumMismatch)
            {
                return (damaged, inputs);
            }
            bytes[offset] ^= 1 << bit;
        }
    }
    panic!("no packed bit produced a checksum mismatch");
}

fn checksum_error(error: io::Error) -> Error {
    let error = error.downcast::<Error>().unwrap();
    assert_eq!(error.kind(), ErrorKind::ChecksumMismatch);
    error
}

#[test]
fn stored_checksums_fail_on_the_read_that_reaches_the_end() {
    for blake2sp in [false, true] {
        let (archive, inputs) = damaged_archive(true, blake2sp);
        let members = archive.members().unwrap();
        let mut reader = archive.open_member(&members[1]).unwrap();
        reader
            .read_exact(&mut vec![0; inputs[1].len() - 1])
            .unwrap();
        let error = checksum_error(reader.read(&mut [0; 7]).unwrap_err());
        assert_eq!(
            matches!(
                error.root_cause(),
                Error::ChecksumMismatch(rars::ChecksumDetail::Blake2sp)
            ),
            blake2sp
        );
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        let mut reader = archive.open_member(&members[1]).unwrap();
        assert_eq!(reader.stream_position().unwrap(), 0);
        let data = read_in_chunks(reader, 7).unwrap();
        assert_eq!(data.len(), inputs[1].len());
        assert_ne!(data, inputs[1]);
        for index in [0, 2] {
            assert_eq!(
                read_in_chunks(archive.open_member(&members[index]).unwrap(), 7).unwrap(),
                inputs[index]
            );
        }
    }
}

#[test]
fn compressed_checksum_failure_follows_the_decoded_prefix() {
    let (archive, inputs) = damaged_archive(false, false);
    let archive = archive.with(|options| options.threads(1).max_rar50_buffered_member_bytes(0));
    let members = archive.members().unwrap();
    let mut reader = archive.open_member(&members[1]).unwrap();
    let mut output = Vec::new();
    checksum_error(reader.read_to_end(&mut output).unwrap_err());
    assert_eq!(output.len(), inputs[1].len());
    assert_ne!(output, inputs[1]);
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    for index in [0, 2] {
        assert_eq!(
            read_in_chunks(archive.open_member(&members[index]).unwrap(), 7).unwrap(),
            inputs[index]
        );
    }
}

#[test]
fn large_member_streams_and_can_be_dropped_mid_read() {
    let data = b"0123456789abcdef".repeat(16 * 1024 * 1024 / 16);
    let archive = Archive::open(build(
        Builder::new(ArchiveVersion::Rar50),
        std::slice::from_ref(&data),
    ))
    .unwrap();
    assert!(!archive.members().unwrap()[0].meta.is_stored);
    let archive = archive.with(|options| options.threads(1).max_rar50_buffered_member_bytes(0));
    let members = archive.members().unwrap();
    let mut reader = archive.open_member(&members[0]).unwrap();
    let mut buffer = vec![0; CHUNK + 3];
    let mut offset = 0;
    loop {
        let count = reader.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        assert_eq!(&buffer[..count], &data[offset..offset + count]);
        offset += count;
    }
    assert_eq!(offset, data.len());

    let mut reader = archive.open_member(&members[0]).unwrap();
    reader.read_exact(&mut [0; 7]).unwrap();
    // Leave the consumer idle while the producer has megabytes left to send.
    std::thread::sleep(Duration::from_millis(100));
    assert_prompt_drop(reader);
}

fn assert_prompt_drop(value: impl Send) {
    let (done, finished) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            drop(value);
            done.send(()).unwrap();
        });
        finished.recv_timeout(Duration::from_secs(10)).unwrap();
    });
}

struct ObservedSource {
    bytes: Cursor<Vec<u8>>,
    reads: Arc<Mutex<Vec<Range<usize>>>>,
}

impl Read for ObservedSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.bytes.position() as usize;
        let count = self.bytes.read(buf)?;
        if count != 0 {
            self.reads.lock().unwrap().push(start..start + count);
        }
        Ok(count)
    }
}

impl Seek for ObservedSource {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.bytes.seek(from)
    }
}

#[test]
fn solid_iterator_traverses_each_packed_payload_once() {
    let inputs: Vec<_> = (0..200)
        .map(|i| {
            format!("Page {i} in a synthetic text archive.\n")
                .repeat(30)
                .into_bytes()
        })
        .collect();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let archive = Archive::open(Input::reader(ObservedSource {
        bytes: Cursor::new(build(
            Builder::new(ArchiveVersion::Rar29).solid(true),
            &inputs,
        )),
        reads: Arc::clone(&reads),
    }))
    .unwrap();
    let members = archive.members().unwrap();
    assert!(members[1..].iter().all(|member| member.is_solid()));
    assert_eq!(archive.read_many(members).unwrap(), inputs);
    let mut unordered: Vec<_> = (0..200).rev().collect();
    unordered.extend([8, 9]);
    reads.lock().unwrap().clear();
    let actual = archive
        .with(|options| options.threads(1))
        .read_many(unordered.iter().map(|&index| &members[index]))
        .unwrap();
    assert_eq!(actual.len(), unordered.len());
    for (index, bytes) in unordered.into_iter().zip(actual) {
        assert_eq!(bytes, inputs[index]);
    }

    let reads = reads.lock().unwrap();
    for index in 0..members.len() {
        let packed = packed_range(&archive, index);
        let bytes_read: usize = reads
            .iter()
            .map(|read| {
                packed
                    .end
                    .min(read.end)
                    .saturating_sub(packed.start.max(read.start))
            })
            .sum();
        assert_eq!(bytes_read, packed.len(), "packed input for member {index}");
    }
}

#[test]
fn sparse_solid_reads_keep_history_and_charge_predecessors() {
    let inputs = samples();
    let archive = Archive::open(build(
        Builder::new(ArchiveVersion::Rar50).solid(true),
        &inputs,
    ))
    .unwrap();
    let members = archive.members().unwrap();
    assert_eq!(
        archive.read_many([&members[2], &members[2]]).unwrap(),
        [inputs[2].clone(), inputs[2].clone()]
    );

    let limited = archive.with(|options| options.max_total_output_bytes(inputs[0].len() as u64));
    assert_eq!(
        limited.read_many([&members[2]]).unwrap_err().kind(),
        ErrorKind::ResourceLimit
    );
    let mut reader = limited.open_member(&members[2]).unwrap();
    assert_eq!(
        reader
            .read(&mut [0; 1])
            .unwrap_err()
            .downcast::<Error>()
            .unwrap()
            .kind(),
        ErrorKind::ResourceLimit
    );
    assert_prompt_drop(archive.open_member(&members[2]).unwrap());
}

#[test]
fn independent_iterator_recovers_after_member_error() {
    let (archive, inputs) = damaged_archive(false, false);
    let members = archive.members().unwrap();
    let failures = Mutex::new(Vec::new());
    let handler = |member: &ArchiveMember, error: &Error| {
        failures
            .lock()
            .unwrap()
            .push((member.index(), error.kind()));
        Ok(ExtractionErrorAction::Continue)
    };
    let read = archive
        .with(|options| options.on_member_error(&handler))
        .read_many([2, 0, 1, 2].map(|index| &members[index]))
        .unwrap();
    assert_eq!(
        read,
        [
            inputs[2].clone(),
            inputs[0].clone(),
            Vec::new(),
            inputs[2].clone()
        ]
    );
    assert_eq!(
        failures.into_inner().unwrap(),
        [(1, ErrorKind::ChecksumMismatch)]
    );
}

#[test]
fn options_and_non_payload_indices() {
    let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
    builder.add_directory(b"dir".to_vec(), None, None).unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"dir".to_vec(), true, None, None)
        .unwrap();
    let archive = Archive::open(build(builder, &[Vec::new()])).unwrap();
    let token = ReadCancellation::new();
    let handler =
        |_: &ArchiveMember, _: &Error| -> rars::Result<_> { panic!("no member fails here") };
    let members = archive.members().unwrap();
    assert_eq!(members.len(), 3);
    for options in [
        ReadOptions::new(),
        ReadOptions::new().cancellation(&token),
        ReadOptions::new().on_member_error(&handler),
    ] {
        let archive = archive.with(|_| options);
        for member in members {
            if member.meta.is_directory || member.meta.is_redirection {
                for error in [
                    archive.open_member(member).err().unwrap(),
                    archive.read_many([member]).unwrap_err(),
                ] {
                    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
                }
            } else {
                let reader = archive.open_member(member).unwrap();
                assert!(read_in_chunks(reader, 7).unwrap().is_empty());
                assert!(archive.read(member).unwrap().is_empty());
            }
        }
    }
    let other = Archive::open(build(Builder::new(ArchiveVersion::Rar50), &[Vec::new()])).unwrap();
    assert_eq!(
        archive
            .open_member(&other.members().unwrap()[0])
            .err()
            .unwrap()
            .kind(),
        ErrorKind::InvalidArgument
    );
}

#[cfg(feature = "parallel")]
#[test]
fn bytes_match_at_one_two_and_many_threads() {
    let inputs: Vec<_> = samples()
        .into_iter()
        .map(|bytes| bytes.repeat(12))
        .collect();
    let archive = Archive::open(build(
        Builder::new(ArchiveVersion::Rar50).solid(true),
        &inputs,
    ))
    .unwrap();
    for threads in [1, 2, 8] {
        let archive =
            archive.with(|options| options.threads(threads).max_rar50_buffered_member_bytes(0));
        let members = archive.members().unwrap();
        let reader = archive.open_member(&members[2]).unwrap();
        assert_eq!(read_in_chunks(reader, CHUNK + 3).unwrap(), inputs[2]);
        assert_eq!(archive.read_many(members).unwrap(), inputs);
    }
}

#[test]
fn readers_are_send_and_static() {
    fn require<T: Send + 'static>() {}
    require::<MemberReader>();
}

#[test]
fn each_member_of_a_non_solid_archive_reads_and_fails_as_a_whole_read_does() {
    let members: Vec<Vec<u8>> = (0..6)
        .map(|index| format!("member {index} body ").repeat(40).into_bytes())
        .collect();
    let last = members.len() - 1;
    for version in [
        ArchiveVersion::Rar14,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        let mut bytes = build(Builder::new(version), &members);
        let archive = Archive::open(bytes.clone()).unwrap();
        assert!(!is_solid(&archive), "{version:?}");
        let listed = archive.members().unwrap();
        for (index, expected) in members.iter().enumerate() {
            let mut read = Vec::new();
            archive
                .open_member(&listed[index])
                .unwrap()
                .read_to_end(&mut read)
                .unwrap();
            assert_eq!(&read, expected, "{version:?} member {index}");
        }
        // The first byte back from the end whose damage the headers survive and the last member doesn't.
        let (archive, whole) = (0..bytes.len())
            .rev()
            .find_map(|at| {
                bytes[at] ^= 0x55;
                let damaged = Archive::open(bytes.clone()).ok();
                bytes[at] ^= 0x55;
                let damaged = damaged?;
                let error = reading::read_at(&damaged, last).err()?;
                Some((damaged, error))
            })
            .unwrap();
        let mut read = Vec::new();
        let streamed = archive
            .open_member(&archive.members().unwrap()[last])
            .unwrap()
            .read_to_end(&mut read)
            .unwrap_err();
        assert_eq!(
            streamed.downcast::<Error>().unwrap().kind(),
            whole.kind(),
            "{version:?}"
        );
    }
}
