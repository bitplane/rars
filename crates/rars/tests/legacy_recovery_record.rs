//! The `RR` recovery record the RAR 2.9 to 4.x writer closes an archive with,
//! repaired from by rars' own reader, and rebuilt by a rewrite.
#![cfg(all(feature = "write", feature = "recovery"))]
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use rars::rar15_40::{self, NewSubKind};
use rars::{Archive, ArchiveReadOptions, ArchiveReader, ArchiveVersion, Builder, RewriteStaging};

#[path = "support/fixtures.rs"]
mod fixtures;
#[path = "support/scratch.rs"]
mod scratch;
use fixtures::fixture;

fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn text(lines: usize) -> Vec<u8> {
    (0..lines)
        .flat_map(|line| format!("line {line} of the synthetic text\n").into_bytes())
        .collect()
}

fn builder(version: ArchiveVersion, percent: u64) -> Builder {
    let mut builder = Builder::new(version).recovery_percent(Some(percent));
    builder
        .add_bytes(b"noise.bin".to_vec(), noise(150_000, 1), None, None)
        .unwrap();
    builder
        .add_bytes(b"text.txt".to_vec(), text(4000), None, None)
        .unwrap();
    builder
        .add_bytes(b"small.bin".to_vec(), noise(77, 2), None, None)
        .unwrap();
    builder
}

/// The record's header offset, parity sector count and protected sectors.
fn record(archive: &rar15_40::Archive) -> (usize, u64, u64) {
    if let Some(protect) = archive.protect_records().next() {
        assert_eq!(&protect.mark, b"Protect!");
        assert_eq!(protect.version, 20);
        let offset = protect.block.offset;
        assert_eq!(
            u64::from(protect.total_blocks),
            (offset as u64).div_ceil(512)
        );
        return (
            offset,
            protect.rec_sectors.into(),
            protect.total_blocks.into(),
        );
    }
    let rr = archive
        .new_subs()
        .find(|sub| sub.kind == NewSubKind::RecoveryRecord)
        .expect("an RR record");
    assert_eq!(rr.file.method, 0x30);
    assert_eq!(rr.file.unp_ver, 29);
    assert_eq!(rr.file.pack_size, rr.file.unp_size);
    let offset = rr.file.block.offset;
    let sectors = (offset as u64).div_ceil(512);
    let parity = (rr.file.unp_size - 2 * sectors) / 512;
    (offset, parity, sectors)
}

fn repaired(damaged: Vec<u8>) -> Vec<u8> {
    rar15_40::Archive::parse_owned(damaged)
        .unwrap()
        .repair_protect_head()
        .unwrap()
}

#[test]
fn a_written_record_repairs_a_damaged_run_of_sectors() {
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar30,
        ArchiveVersion::Rar40,
    ] {
        let bytes = builder(version, 5).to_bytes().unwrap();
        let archive = rar15_40::Archive::parse(&bytes).unwrap();
        assert!(archive.main.has_recovery_record());
        let (offset, parity, sectors) = record(&archive);
        assert!(parity >= 5 && parity % 2 == 1, "{version:?}: {parity}");
        assert!(parity < sectors / 10, "{version:?}: {parity} of {sectors}");

        let mut damaged = bytes.clone();
        let middle = offset / 2;
        for byte in &mut damaged[middle..middle + 1500] {
            *byte ^= 0x5a;
        }
        assert_eq!(repaired(damaged), bytes, "{version:?}");
        // The protected range ends at the record's own header.
        let mut tail = bytes.clone();
        tail[offset - 1] ^= 1;
        assert_eq!(repaired(tail), bytes, "{version:?}");
    }
}

#[test]
fn solid_and_header_encrypted_archives_repair_too() {
    let solid = builder(ArchiveVersion::Rar30, 3).solid(true);
    let encrypted = builder(ArchiveVersion::Rar40, 3)
        .password(Some(b"secret".to_vec()))
        .header_encryption(true);
    for (built, password) in [(solid, None), (encrypted, Some(&b"secret"[..]))] {
        let bytes = built.to_bytes().unwrap();
        let mut damaged = bytes.clone();
        damaged[9000..9100].fill(0);
        let repaired = rar15_40::Archive::parse_owned_with_password(damaged, password)
            .unwrap()
            .repair_protect_head()
            .unwrap();
        assert_eq!(repaired, bytes);
        let reader = ArchiveReader::read_owned_with_options(
            repaired,
            ArchiveReadOptions::with_optional_password(password),
        )
        .unwrap();
        assert_eq!(
            reader.read_member(b"text.txt", password).unwrap().unwrap(),
            text(4000)
        );
    }
}

#[test]
fn a_legacy_recovery_record_is_the_same_at_any_thread_count() {
    let dir = scratch::case("legacy-recovery-threads");
    let mut seen = Vec::new();
    for threads in [1, 2, 8] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        // A pipe spools the archive to read it back; a file is read back.
        let piped = pool.install(|| builder(ArchiveVersion::Rar40, 10).to_bytes().unwrap());
        let path = dir.join(format!("threads-{threads}.rar"));
        pool.install(|| {
            builder(ArchiveVersion::Rar40, 10)
                .write_to_path(&path, None)
                .unwrap()
        });
        assert_eq!(std::fs::read(&path).unwrap(), piped, "{threads} threads");
        seen.push(piped);
    }
    assert!(seen.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn volumes_and_formats_without_a_record_refuse_one() {
    for version in [ArchiveVersion::Rar14, ArchiveVersion::Rar15] {
        assert!(builder(version, 5).to_bytes().is_err(), "{version:?}");
    }
    assert!(builder(ArchiveVersion::Rar40, 5)
        .volume_size(Some(64 * 1024))
        .build_volumes(None)
        .is_err());
    assert!(builder(ArchiveVersion::Rar40, 0).to_bytes().is_err());
    assert!(builder(ArchiveVersion::Rar40, 101).to_bytes().is_err());
}

#[test]
fn a_rewrite_rebuilds_the_record_at_the_source_percentage() {
    let root = scratch::case("legacy-recovery-rewrite");
    let source_bytes = builder(ArchiveVersion::Rar40, 7).to_bytes().unwrap();
    let source = ArchiveReader::read_owned(source_bytes.clone()).unwrap();
    assert_eq!(source.rewrite_preservation_issues(), Vec::<String>::new());
    let options = ArchiveReadOptions::new;
    let (mut builder, payloads) = source.rewrite_builder_copying(options()).unwrap();
    builder
        .add_bytes(b"added.bin".to_vec(), noise(40_000, 3), None, None)
        .unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: rars::rewrite_payload_bytes(&payloads).unwrap(),
    };
    let bytes = source
        .with_rewrite_payloads(
            &[],
            &payloads,
            options(),
            &staging,
            None,
            &mut builder,
            |builder| builder.to_bytes(),
        )
        .unwrap();

    let Archive::Rar15To40(output) = ArchiveReader::read_owned(bytes.clone()).unwrap() else {
        panic!("a legacy source stays legacy");
    };
    assert!(output.main.has_recovery_record());
    let (offset, parity, _) = record(&output);
    let Archive::Rar15To40(input) = &source else {
        unreachable!()
    };
    let (source_offset, source_parity, _) = record(input);
    // The record grew with the archive, at the rate it was made at.
    assert!(offset > source_offset && parity > source_parity);
    let rate = |parity: u64, offset: usize| parity as f64 * 512.0 / offset as f64;
    assert!((rate(parity, offset) - rate(source_parity, source_offset)).abs() < 0.01);

    let mut damaged = bytes.clone();
    damaged[offset - 3000..offset - 2900].fill(0xff);
    assert_eq!(repaired(damaged), bytes);
    let reread = ArchiveReader::read_owned(bytes).unwrap();
    assert_eq!(
        reread.read_member(b"added.bin", None).unwrap().unwrap(),
        noise(40_000, 3)
    );
    assert!(reread.rewrite_preservation_issues().is_empty());
}

#[test]
fn a_rar250_protect_head_archive_rewrites_with_a_fresh_one() {
    let root = scratch::case("legacy-recovery-rar250");
    let source = ArchiveReader::read_path(fixture("rar15_40/rar250_protect_head_rr5.rar")).unwrap();
    assert_eq!(source.rewrite_preservation_issues(), Vec::<String>::new());
    let Archive::Rar15To40(input) = &source else {
        unreachable!()
    };
    let (source_offset, source_parity, _) = record(input);
    let options = ArchiveReadOptions::new;
    let (mut builder, payloads) = source.rewrite_builder_copying(options()).unwrap();
    builder
        .add_bytes(b"ADDED.BIN".to_vec(), noise(20_000, 4), None, None)
        .unwrap();
    let staging = RewriteStaging {
        directory: root.to_path_buf(),
        max_staged_bytes: rars::rewrite_payload_bytes(&payloads).unwrap(),
    };
    let bytes = source
        .with_rewrite_payloads(
            &[],
            &payloads,
            options(),
            &staging,
            None,
            &mut builder,
            |builder| builder.to_bytes(),
        )
        .unwrap();
    let Archive::Rar15To40(output) = ArchiveReader::read_owned(bytes.clone()).unwrap() else {
        panic!("a legacy source stays legacy");
    };
    let (offset, parity, _) = record(&output);
    assert!(offset > source_offset && parity >= source_parity);
    let mut damaged = bytes.clone();
    damaged[1000..1100].fill(0);
    assert_eq!(repaired(damaged), bytes);
}

#[test]
fn a_rar250_record_repairs_the_group_of_its_short_last_sector() {
    let bytes = std::fs::read(fixture("rar15_40/rar250_protect_head_rr5.rar")).unwrap();
    let archive = rar15_40::Archive::parse(&bytes).unwrap();
    let protect = archive.protect_records().next().unwrap();
    let short = protect.block.offset / 512;
    assert_ne!(protect.block.offset % 512, 0);
    let mut damaged = bytes.clone();
    let same_group = (short - 5) * 512;
    damaged[same_group + 7..same_group + 300].fill(0);
    assert_eq!(repaired(damaged), bytes);
}
