use super::tests::recovery_test_bytes;
use super::*;
use std::io::Cursor;

const DATA_SHARDS: usize = 8;
const RECOVERY_SHARDS: usize = 3;
const WIDTH: usize = 150_002;
const HEADER: usize = 0x48 + 8 * DATA_SHARDS;
const SLICE: usize = 65_536;

fn sliced_plan() -> InlineRecoveryPlan {
    InlineRecoveryPlan {
        data_shards: DATA_SHARDS as u64,
        recovery_shards: RECOVERY_SHARDS as u64,
        group_count: WIDTH as u64,
        header_size: HEADER as u64,
        shard_size: (3 * HEADER + WIDTH) as u64,
    }
}

fn wide_plan() -> InlineRecoveryPlan {
    InlineRecoveryPlan {
        shard_size: (HEADER + WIDTH) as u64,
        ..sliced_plan()
    }
}

fn body() -> Vec<u8> {
    recovery_test_bytes(DATA_SHARDS * WIDTH - 1001, 3)
}

fn record(body: &[u8], plan: InlineRecoveryPlan) -> Vec<u8> {
    build_inline_recovery_data_for_plan(body, plan).unwrap()
}

fn field(chunk: &[u8], at: usize, width: usize) -> u64 {
    chunk[at..at + width]
        .iter()
        .rev()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

fn flip(bytes: &mut [u8], at: usize) {
    for byte in &mut bytes[at..at + 16] {
        *byte ^= 0x5a;
    }
}

fn data_at(shard: usize, slice: usize) -> usize {
    shard * WIDTH + slice * SLICE + 100
}

fn chunk_at(shard: usize, slice: usize) -> usize {
    shard * (3 * HEADER + WIDTH) + slice * (HEADER + SLICE)
}

fn outcome(archive: &[u8], record: &[u8]) -> Result<SliceRepairs> {
    repair_inline_recovery_slices(
        archive.len(),
        archive.len(),
        record,
        |range| Ok(archive[range].to_vec()),
        &crate::read_control::ReadControl::default(),
        u64::MAX,
    )
}

#[test]
fn a_sliced_record_frames_each_slice_of_the_wide_parity_with_its_own_checksums() {
    let body = body();
    let sliced = record(&body, sliced_plan());
    let wide = record(&body, wide_plan());
    assert_eq!(sliced.len() as u64, sliced_plan().payload_size().unwrap());
    let mut at = 0;
    for shard in 0..RECOVERY_SHARDS {
        for (start, end) in [(0, SLICE), (SLICE, 2 * SLICE), (2 * SLICE, WIDTH)] {
            let chunk = &sliced[at..at + HEADER + end - start];
            assert_eq!(&chunk[..4], b"{RB}");
            assert_eq!(field(chunk, 0x04, 8), crc64_xz(&chunk[0x0c..]));
            assert_eq!(field(chunk, 0x0c, 4), chunk.len() as u64);
            assert_eq!(field(chunk, 0x10, 4), HEADER as u64);
            assert_eq!(field(chunk, 0x16, 8), start as u64);
            let last = (WIDTH - 1001).min(end).saturating_sub(start);
            assert_eq!(field(chunk, 0x1e, 4), last as u64);
            assert_eq!(field(chunk, 0x22, 8), body.len() as u64);
            assert_eq!(field(chunk, 0x2a, 8), WIDTH as u64);
            assert_eq!(field(chunk, 0x32, 8), (3 * HEADER + WIDTH) as u64);
            assert_eq!(field(chunk, 0x3e, 2), shard as u64);
            for data in 0..DATA_SHARDS {
                let from = data * WIDTH + start;
                let to = (data * WIDTH + end).min(body.len());
                assert_eq!(
                    field(chunk, 0x40 + 8 * data, 8),
                    crc64_rar_state(&body[from..to]),
                );
            }
            let parity = shard * (HEADER + WIDTH) + HEADER;
            assert!(chunk[HEADER..] == wide[parity + start..parity + end]);
            at += chunk.len();
        }
    }
    assert_eq!(at, sliced.len());
}

#[test]
fn a_planned_record_is_the_one_rar_writes() {
    // `rar 7.30 a -m0 -rr1%` of these bytes: what it put around them, and the
    // CRC32 of its record. That leaves out the last header field, which rar
    // doesn't check and rars fills in its own way, and so the chunk's CRC.
    const FILE: &[u8] = b"\xff\x5c\x65\xd0\x2a\x02\x03\x0b\x81\xbf\xd6\x86\x80\x00\x04\x81\xbf\xd6\
        \x86\x80\x00\xa4\x83\x02\x56\xfa\xe8\xbf\x80\x00\x01\x04data\x0a\x03\x13\xe2\x36\x38\x6b\
        \x65\x5c\x5a\x29";
    let mut body = b"Rar!\x1a\x07\x01\x00\x27\xf4\x9f\xfc\x13\x01\x05\x0f\x08\x0e\x01\x03\xc8\xbf\
        \xd6\x86\x80\x00\x95\xc0\xd6\x86\x80\x00"
        .to_vec();
    body.extend_from_slice(FILE);
    body.extend_from_slice(&recovery_test_bytes(14_000_001, 11));
    body.extend_from_slice(
        b"\xd5\x8d\xfc\x45\x0e\x03\x06\xba\x00\x00\xba\x00\x00\x80\x00\x01\x02\x51\x4f\xad\xa0\
        \x26\x72\x35\x00\xb0\xbf\xd6\x06\x2f",
    );
    body.extend_from_slice(FILE);
    assert_eq!(body.len(), 14_000_157);

    let plan = plan_inline_recovery(body.len() as u64, 1).unwrap();
    let mut record = record(&body, plan);
    let mut at = 0;
    let mut chunks = 0;
    while at < record.len() {
        let size = field(&record[at..], 0x0c, 4) as usize;
        let header = field(&record[at..], 0x10, 4) as usize;
        record[at + 4..at + 0x0c].fill(0);
        record[at + header - 8..at + header].fill(0);
        at += size;
        chunks += 1;
    }
    assert_eq!(
        (chunks, record.len(), crate::crc32::crc32(&record)),
        (4, 146_692, 400_630_733)
    );
}

#[test]
fn records_up_to_one_full_chunk_a_shard_and_wide_ones_are_unchanged() {
    // Captured from rars 0.13.7.
    let edge = recovery_test_bytes(200 * SLICE, 5);
    let plan = plan_inline_recovery(edge.len() as u64, 1).unwrap();
    let edge = record(&edge, plan);
    assert_eq!(
        (edge.len(), crate::crc32::crc32(&edge)),
        (134_416, 3_661_456_861)
    );
    let wide = record(&body(), wide_plan());
    assert_eq!(
        (wide.len(), crate::crc32::crc32(&wide)),
        (450_414, 1_492_580_310)
    );
}

#[test]
fn a_sliced_record_is_the_same_bytes_at_any_thread_count_and_stripe() {
    fn streamed(body: &[u8], mode: RecoveryMemoryMode) -> Vec<u8> {
        let mut scratch = Cursor::new(Vec::new());
        let mut out = Vec::new();
        let built = build_streamed_inline_recovery_for_plan(
            &mut Cursor::new(body),
            body.len() as u64,
            sliced_plan(),
            mode,
            Some(&mut scratch),
            &mut out,
            None,
            1,
        )
        .unwrap();
        assert_eq!(built.payload_len, out.len() as u64);
        assert_eq!(built.payload_crc32, crate::crc32::crc32(&out));
        out
    }
    let body = body();
    let expected = record(&body, sliced_plan());
    // None of the stripes divides a slice, and one holds more than a slice.
    for mode in [
        RecoveryMemoryMode::Resident,
        RecoveryMemoryMode::Striped { stripe_len: 9_998 },
        RecoveryMemoryMode::Striped {
            stripe_len: 100_000,
        },
    ] {
        {
            let _one = crate::parallel::ThreadCap::set(Some(1));
            assert!(streamed(&body, mode) == expected, "{mode:?}, one thread");
        }
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        for threads in [2, 8] {
            let pool = crate::parallel::private_pool(threads);
            assert!(
                pool.install(|| streamed(&body, mode)) == expected,
                "{mode:?}, {threads} threads"
            );
        }
    }
}

#[test]
fn more_damaged_shards_than_recovery_shards_are_repaired_when_no_slice_has_more() {
    let body = body();
    let record = record(&body, sliced_plan());
    assert_eq!(repair_inline_recovery_prefix(&body, &record).unwrap(), body);
    let mut damaged = body.clone();
    for (shard, slice) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (3, 1),
        (4, 1),
        (5, 1),
        (6, 2),
        (7, 2),
        (0, 2),
    ] {
        flip(&mut damaged, data_at(shard, slice));
    }
    assert!(repair_inline_recovery_prefix(&damaged, &record).unwrap() == body);

    let repaired = outcome(&damaged, &record).unwrap();
    assert!(repaired.failed.is_empty());
    assert_eq!(repaired.repaired.len(), 9);
    assert!(repaired.repaired.is_sorted_by_key(|(range, _)| range.start));
    assert!(repaired
        .repaired
        .iter()
        .all(|(range, bytes)| range.len() <= SLICE && body[range.clone()] == **bytes));
}

#[test]
fn a_slice_that_cannot_be_repaired_leaves_the_others_their_repairs() {
    let body = body();
    let sound = record(&body, sliced_plan());
    let mut damaged = body.clone();
    flip(&mut damaged, data_at(5, 0));
    for shard in 0..=RECOVERY_SHARDS {
        flip(&mut damaged, data_at(shard, 1));
    }
    flip(&mut damaged, data_at(2, 2));
    let mut lost = sound.clone();
    for shard in 0..RECOVERY_SHARDS {
        flip(&mut lost, chunk_at(shard, 1) + HEADER);
    }
    let mut conflicting = sound.clone();
    let chunk = &mut conflicting[chunk_at(1, 1)..chunk_at(1, 2)];
    chunk[0x40] ^= 1;
    let crc = crc64_xz(&chunk[0x0c..]);
    chunk[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());
    for (record, error) in [
        (&sound, Error::TooManyDamagedShards),
        (&lost, Error::BadRecoveryChunk),
        (&conflicting, Error::BadRecoveryChunk),
    ] {
        let repairs = outcome(&damaged, record).unwrap();
        assert_eq!(repairs.failed, [(1, error.clone())]);
        let ranges: Vec<_> = repairs.repaired.iter().map(|(range, _)| range).collect();
        assert_eq!(
            ranges,
            [
                &(2 * WIDTH + 2 * SLICE..3 * WIDTH),
                &(5 * WIDTH..5 * WIDTH + SLICE)
            ]
        );
        for (range, bytes) in &repairs.repaired {
            assert!(body[range.clone()] == **bytes);
        }
        assert_eq!(repair_inline_recovery_prefix(&damaged, record), Err(error));
    }
}

#[test]
fn lost_chunks_cost_their_own_slice_a_recovery_shard() {
    let body = body();
    let mut record = record(&body, sliced_plan());
    flip(&mut record, chunk_at(0, 0) + HEADER);
    flip(&mut record, chunk_at(1, 2) + HEADER);
    let mut damaged = body.clone();
    for (shard, slice) in [(0, 0), (1, 0), (0, 1), (1, 1), (2, 1), (6, 2), (7, 2)] {
        flip(&mut damaged, data_at(shard, slice));
    }
    assert!(repair_inline_recovery_prefix(&damaged, &record).unwrap() == body);
    flip(&mut damaged, data_at(3, 0));
    assert_eq!(
        repair_inline_recovery_prefix(&damaged, &record),
        Err(Error::TooManyDamagedShards)
    );
}

#[test]
fn an_archive_whose_record_lost_a_chunk_gets_back_the_record_it_had() {
    for plan in [sliced_plan(), wide_plan()] {
        let body = body();
        let mut archive = body.clone();
        archive.extend_from_slice(b"header");
        archive.extend_from_slice(&record(&body, plan));
        archive.extend_from_slice(&[0; 200]);
        let mut damaged = archive.clone();
        flip(&mut damaged, data_at(7, 1));
        // A chunk of each of two recovery shards, which leaves one whole.
        let record = body.len() + 6;
        flip(&mut damaged, record + HEADER);
        flip(&mut damaged, record + 2 * plan.shard_size as usize + 90_000);
        let (repaired, report) =
            repair_inline_recovery_archive_with_report(&damaged, &InlineRepairOptions::default())
                .unwrap();
        assert!(repaired == archive);
        assert!(report.data_repaired && report.recovery_record_rebuilt);
        assert_eq!(report.available_recovery_shards, Some(1));
        assert_eq!(report.expected_recovery_shards, Some(3));

        let (untouched, report) =
            repair_inline_recovery_archive_with_report(&archive, &InlineRepairOptions::default())
                .unwrap();
        assert!(untouched == archive && !report.changed);
        assert_eq!(report.available_recovery_shards, Some(3));
    }
}

#[test]
fn a_chunk_is_read_only_as_one_of_its_plans_slices() {
    let control = crate::read_control::ReadControl::default();
    let body = body();
    let sliced = record(&body, sliced_plan());
    let wide = record(&body, wide_plan());
    let edited = |chunk: &[u8], at: usize, value: u64| {
        let mut chunk = chunk.to_vec();
        chunk[at..at + 8].copy_from_slice(&value.to_le_bytes());
        let crc = crc64_xz(&chunk[0x0c..]);
        chunk[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());
        parse_inline_recovery_chunk_with_control(&chunk, &control).map(|chunk| chunk.header.slice)
    };
    let first = &sliced[..HEADER + SLICE];
    let last = &sliced[chunk_at(0, 2)..chunk_at(1, 0)];
    let wide = &wide[..HEADER + WIDTH];
    assert_eq!(edited(first, 0x16, SLICE as u64), Ok(1));
    assert_eq!(edited(last, 0x16, 2 * SLICE as u64), Ok(2));
    assert_eq!(edited(wide, 0x16, 0), Ok(0));
    for (chunk, at, value) in [
        (first, 0x16, 2),
        (first, 0x16, 2 * SLICE as u64),
        (first, 0x16, 3 * SLICE as u64),
        (first, 0x16, u64::MAX - 65_535),
        (last, 0x16, 0),
        (wide, 0x16, SLICE as u64),
        (first, 0x32, (HEADER + WIDTH) as u64),
        (first, 0x2a, u64::MAX - 1),
    ] {
        assert_eq!(
            edited(chunk, at, value),
            Err(Error::BadRecoveryChunk),
            "{value} at {at:#x}"
        );
    }
}

#[test]
fn slices_past_the_protected_bytes_are_not_visited() {
    // One shard declared 2^47 bytes wide, in a record whose first chunk is there.
    let width = 1u64 << 47;
    let plan = InlineRecoveryPlan {
        data_shards: 1,
        recovery_shards: 1,
        group_count: SLICE as u64,
        header_size: 80,
        shard_size: 80 + SLICE as u64,
    };
    let body = recovery_test_bytes(1000, 9);
    let mut chunk = record(&body, plan);
    chunk[0x2a..0x32].copy_from_slice(&width.to_le_bytes());
    chunk[0x32..0x3a].copy_from_slice(&(width + (width >> 16) * 80).to_le_bytes());
    let crc = crc64_xz(&chunk[0x0c..]);
    chunk[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());
    let mut damaged = body.clone();
    flip(&mut damaged, 500);
    let repaired = outcome(&damaged, &chunk);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(repaired.unwrap().repaired, [(0..1000, body)]);
    #[cfg(not(target_pointer_width = "64"))]
    assert!(repaired.is_err());
}
