use super::ahead_test_data::{lz_stream, prose};
use super::rebuild::{rebuild_block, BlockRecord};
use super::{
    encode_compressed_block, encode_table_lengths_with_bit_count, DecodedChunk, TableLengths,
    Unpack50Decoder, Unpack50Encoder, ALIGN_TABLE_SIZE, DISTANCE_TABLE_SIZE_50, LENGTH_TABLE_SIZE,
    MAIN_TABLE_SIZE,
};
use crate::codec::bit_writer::BitWriter;
use crate::{FilterKind, FilterSpec};
use std::sync::{Arc, Mutex};

const DICTIONARY: usize = 1 << 20;
const WORKERS: [usize; 4] = [0, 1, 2, 8];

struct Decoded {
    output: Vec<u8>,
    records: Vec<BlockRecord>,
    error: bool,
}

impl Decoded {
    // A block's output may still wait to be delivered when a later one fails.
    fn delivered(&self) -> &[BlockRecord] {
        let len = self.output.len() as u64;
        let count = self
            .records
            .partition_point(|record| record.output.end <= len);
        &self.records[..count]
    }
}

fn decode(stream: &[u8], version: u8, output_size: usize, workers: usize) -> Decoded {
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let mut decoder = Unpack50Decoder::new()
        .with_decode_workers(workers)
        .with_block_records(move |record| sink.lock().unwrap().push(record));
    let mut output = Vec::new();
    let decoded = decode_member(
        &mut decoder,
        stream,
        version,
        output_size,
        false,
        &mut output,
    );
    let records = std::mem::take(&mut *records.lock().unwrap());
    Decoded {
        output,
        records,
        error: decoded.is_err(),
    }
}

fn decode_member(
    decoder: &mut Unpack50Decoder,
    stream: &[u8],
    version: u8,
    output_size: usize,
    solid: bool,
    output: &mut Vec<u8>,
) -> Result<(), super::StreamDecodeError<()>> {
    decoder.decode_member_from_reader_with_dictionary_to_sink(
        &mut &*stream,
        version,
        output_size,
        DICTIONARY,
        solid,
        |chunk| {
            match chunk {
                DecodedChunk::Bytes(bytes) => output.extend_from_slice(bytes),
                DecodedChunk::Repeated { byte, len } => output.resize(output.len() + len, byte),
            }
            Ok(())
        },
    )
}

// Decodes at every worker count and checks that each record gives the bytes it stands for.
fn assert_rebuilds(stream: &[u8], version: u8, data: &[u8]) -> Vec<BlockRecord> {
    let serial = decode(stream, version, data.len(), 0);
    assert!(!serial.error);
    assert!(serial.output == data);
    for workers in WORKERS {
        let ahead = decode(stream, version, data.len(), workers);
        assert!(ahead.records == serial.records, "workers={workers}");
    }
    assert_records(&serial.records, stream, version, data);
    serial.records
}

fn rebuild(
    record: &[u8],
    version: u8,
    mut last_length: usize,
    output: &[u8],
) -> crate::codec::Result<Vec<u8>> {
    rebuild_block(record, version, &mut last_length, output)
}

fn assert_records(records: &[BlockRecord], stream: &[u8], version: u8, data: &[u8]) {
    for record in records {
        let packed = &stream[record.packed.start as usize..record.packed.end as usize];
        let output = &data[record.output.start as usize..];
        let rebuilt = rebuild(&record.bytes, version, record.last_length, output).unwrap();
        assert!(rebuilt == packed, "{:?}", record.packed);
        assert!(record.bytes.len() * 2 <= packed.len());
        let exact = &output[..(record.output.end - record.output.start) as usize];
        assert!(rebuild(&record.bytes, version, record.last_length, exact) == Ok(rebuilt));
    }
}

fn covered(records: &[BlockRecord]) -> u64 {
    records
        .iter()
        .map(|record| record.packed.end - record.packed.start)
        .sum()
}

// Random bytes, with a phrase that came before about once in `every`.
fn video(len: usize, seed: u32, every: u32) -> Vec<u8> {
    let phrases = prose(4_000, seed);
    let mut state = seed;
    let mut data = Vec::with_capacity(len + 64);
    while data.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let byte = (state >> 16) as u8;
        if (state >> 20).is_multiple_of(every) {
            let at = (state >> 8) as usize % 3_900;
            data.extend_from_slice(&phrases[at..at + 20]);
        } else {
            data.push(if state >> 28 == 1 { byte & 15 } else { byte });
        }
    }
    data.truncate(len);
    data
}

#[test]
fn blocks_that_barely_compress_are_all_made_again_from_a_small_record() {
    let data = video(400_000, 3, 256);
    for block_len in [4_000, 16_000, 150_000] {
        let stream = lz_stream(&data, &[], block_len);
        let records = assert_rebuilds(&stream, 0, &data);
        assert_eq!(records.len(), data.len().div_ceil(block_len));
        assert_eq!(covered(&records), stream.len() as u64);
        let kept: usize = records.iter().map(|record| record.bytes.len()).sum();
        assert!(kept * 8 < stream.len(), "{kept} of {}", stream.len());
    }
}

#[test]
fn blocks_with_many_matches_are_made_again_until_they_save_too_little() {
    let recorded = [24, 12, 6, 3].map(|every| {
        let data = video(100_000, 5, every);
        let stream = lz_stream(&data, &[], 5_000);
        assert_rebuilds(&stream, 0, &data).len()
    });
    assert_eq!(recorded, [20, 20, 0, 0]);
    let data = prose(60_000, 5);
    for block_len in [500, 7_000, 60_000] {
        assert_eq!(
            assert_rebuilds(&lz_stream(&data, &[], block_len), 0, &data),
            []
        );
    }
}

#[test]
fn rar_7_blocks_are_made_again() {
    let data = video(80_000, 9, 200);
    let stream = Unpack50Encoder::new().encode_member(&data, 1).unwrap();
    assert!(!assert_rebuilds(&stream, 1, &data).is_empty());
}

#[test]
fn blocks_that_winrar_wrote_are_made_again() {
    let archive = include_bytes!("../../../tests/fixtures/rar50/barely_compressible.rar");
    let archive = crate::rar50::Archive::parse(archive).unwrap();
    let file = archive.files().next().unwrap();
    let stream = file.packed_data(&archive).unwrap();
    let data = decode(&stream, 0, file.unpacked_size as usize, 0).output;
    file.verify_crc32(&data).unwrap();
    let records = assert_rebuilds(&stream, 0, &data);
    assert_eq!(covered(&records), stream.len() as u64);
}

// Tables for A, B, a repeat of the last length and a match of 5, each two bits, then `symbols`.
fn block(symbols: &str, has_tables: bool, is_last: bool) -> Vec<u8> {
    let mut lengths = TableLengths {
        main: vec![0; MAIN_TABLE_SIZE],
        distance: vec![0; DISTANCE_TABLE_SIZE_50],
        align: vec![0; ALIGN_TABLE_SIZE],
        length: vec![0; LENGTH_TABLE_SIZE],
    };
    for symbol in [usize::from(b'A'), usize::from(b'B'), 257, 265] {
        lengths.main[symbol] = 2;
    }
    lengths.distance[..2].fill(1);
    let (tables, table_bits) = encode_table_lengths_with_bit_count(&lengths, 0).unwrap();
    let mut writer = BitWriter::default();
    if has_tables {
        writer = BitWriter::resume(tables, table_bits);
    }
    for symbol in symbols.chars() {
        match symbol {
            'A' => writer.write_bits(0, 2),
            'B' => writer.write_bits(1, 2),
            'r' => writer.write_bits(2, 2),
            // At a distance of 2.
            _ => writer.write_bits(0b111, 3),
        }
    }
    let bits = writer.bit_len();
    encode_compressed_block(&writer.finish(), bits, has_tables, is_last).unwrap()
}

#[test]
fn a_block_that_repeats_the_length_of_one_before_it_is_made_again() {
    let literals = "AABAB".repeat(60);
    let stream = [
        block(&format!("{literals}m"), true, false),
        block(&format!("r{literals}rr"), true, false),
        block(&format!("{literals}r"), true, true),
    ]
    .concat();
    let text = "AABAB".repeat(60);
    let data = [
        &format!("{text}ABABA"),
        &format!("BABAB{text}"),
        "ABABA",
        "BABAB",
        &text,
        "ABABA",
    ]
    .concat();
    let records = assert_rebuilds(&stream, 0, data.as_bytes());
    let lengths: Vec<_> = records.iter().map(|record| record.last_length).collect();
    assert_eq!(lengths, [0, 5, 5]);
    assert_eq!(covered(&records), stream.len() as u64);
}

#[test]
fn a_last_symbol_that_runs_on_into_the_padding_is_made_again() {
    let literals = "AABAB".repeat(60);
    for last in ["B", "m"] {
        let whole = block(&format!("{literals}{last}"), true, true);
        // The block's flags are its first byte, their low bits the last byte's bits less one.
        let bits = whole[0] & 7;
        let mut stream = whole;
        assert!(bits > 0);
        stream[0] -= 1;
        stream[1] ^= bits ^ (bits - 1);
        let text = if last == "B" { "B" } else { "ABABA" };
        let data = [&literals, text].concat();
        let records = assert_rebuilds(&stream, 0, data.as_bytes());
        assert_eq!(covered(&records), stream.len() as u64);
    }
}

#[test]
fn a_block_without_tables_of_its_own_is_left_and_the_next_is_still_made_again() {
    let literals = "AABAB".repeat(60);
    let blocks = [
        block(&format!("{literals}m"), true, false),
        block(&format!("r{literals}"), false, false),
        block(&format!("{literals}r"), true, true),
    ];
    let data = [&literals, "ABABA", "BABAB", &literals, &literals, "ABABA"].concat();
    let records = assert_rebuilds(&blocks.concat(), 0, data.as_bytes());
    let packed: Vec<_> = records.iter().map(|record| record.packed.clone()).collect();
    let first = blocks[0].len() as u64;
    let last = first + blocks[1].len() as u64;
    assert_eq!(packed, [0..first, last..last + blocks[2].len() as u64]);
}

#[test]
fn a_solid_member_starts_from_the_length_the_last_one_left() {
    let literals = "AABAB".repeat(60);
    let first = block(&format!("{literals}m"), true, true);
    let second = block(&format!("{literals}r"), true, true);
    for workers in WORKERS {
        let records = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&records);
        let mut decoder = Unpack50Decoder::new()
            .with_decode_workers(workers)
            .with_block_records(move |record| sink.lock().unwrap().push(record));
        let mut data = Vec::new();
        decode_member(&mut decoder, &first, 0, 305, false, &mut data).unwrap();
        records.lock().unwrap().clear();
        data.clear();
        decode_member(&mut decoder, &second, 0, 305, true, &mut data).unwrap();
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].last_length, 5);
        assert_eq!(records[0].output, 0..305);
        assert_records(&records, &second, 0, &data);
    }
}

#[test]
fn a_block_whose_output_a_filter_changed_is_left() {
    let mut data = video(120_000, 11, 200);
    for at in (0..data.len() - 5).step_by(97) {
        data[at] = 0xe8;
    }
    let filters = [FilterSpec::range(FilterKind::E8, 50_000..60_000)];
    let stream = Unpack50Encoder::new()
        .encode_member_with_filters(&data, 0, &filters)
        .unwrap();
    let records = assert_rebuilds(&stream, 0, &data);
    assert!(records
        .iter()
        .all(|record| record.output.end <= 50_000 || record.output.start >= 60_000));
}

#[test]
fn a_member_that_fails_gives_only_records_of_what_it_decoded() {
    let data = video(60_000, 13, 200);
    let stream = lz_stream(&data, &[], 3_000);
    for at in (0..stream.len()).step_by(977) {
        let mut damaged = stream.clone();
        damaged[at] ^= 1 << (at % 8);
        for workers in WORKERS {
            let decoded = decode(&damaged, 0, data.len(), workers);
            assert_records(decoded.delivered(), &damaged, 0, &decoded.output);
        }
    }
    for output_size in [0, 1, 2_999, 3_000, 40_001, data.len() + 1] {
        for workers in WORKERS {
            let decoded = decode(&stream, 0, output_size, workers);
            assert_records(decoded.delivered(), &stream, 0, &decoded.output);
        }
    }
}

#[test]
fn a_record_of_other_output_or_a_damaged_one_never_panics_or_passes_for_the_block() {
    let data = video(3_000, 17, 200);
    let stream = lz_stream(&data, &[], 3_000);
    let [record] = &assert_rebuilds(&stream, 0, &data)[..] else {
        panic!("one block");
    };
    let rebuild = |bytes: &[u8], output: &[u8]| rebuild(bytes, 0, 0, output);
    for len in 0..data.len() {
        assert!(rebuild(&record.bytes, &data[..len]).is_err(), "len={len}");
    }
    for at in (0..data.len()).step_by(7) {
        let mut other = data.clone();
        other[at] ^= 0x41;
        let _ = rebuild(&record.bytes, &other);
    }
    for len in 0..record.bytes.len() {
        assert!(rebuild(&record.bytes[..len], &data).is_err(), "len={len}");
    }
    // The last byte's padding says nothing.
    for at in 0..record.bytes.len() - 1 {
        for bit in 0..8 {
            let mut damaged = record.bytes.clone();
            damaged[at] ^= 1 << bit;
            assert!(rebuild(&damaged, &data) != Ok(stream.clone()), "at={at}");
        }
    }
}
