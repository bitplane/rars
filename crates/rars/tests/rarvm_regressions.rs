use crate::fixtures;
use crate::reading;
use crate::sinks;
use fixtures::fixture;

use rars::crc32::crc32;
use rars::{Archive, Error, ErrorKind, ReadOptions, Result};

struct CollectedEntry {
    name: Vec<u8>,
    data: Vec<u8>,
}

fn collect_extract(archive: &Archive) -> Result<Vec<CollectedEntry>> {
    collect_extract_with(archive, ReadOptions::new())
}

fn collect_extract_with(
    archive: &Archive,
    options: ReadOptions<'_>,
) -> Result<Vec<CollectedEntry>> {
    let entries = sinks::collect(|open| {
        let archive = archive.with(|_| options);
        archive.extract_to(reading::writers(open)).map(drop)
    })?;
    Ok(entries
        .into_iter()
        .map(|(meta, data)| CollectedEntry {
            name: meta.name,
            data,
        })
        .collect())
}

#[test]
fn solid_e8_filters_use_member_relative_offsets() {
    let expected_lead = std::fs::read(fixture("rar15_40/rarvm/solid_e8_filter_lead.txt")).unwrap();
    let expected_exe =
        std::fs::read(fixture("rar15_40/rarvm/solid_e8_filter_payload.exe")).unwrap();
    let archive =
        Archive::open(fixture("rar15_40/rarvm/solid_e8_filter_member_offset.rar")).unwrap();
    let files: Vec<_> = archive.as_rar15_40().unwrap().files().collect();

    assert!(archive.as_rar15_40().unwrap().main.is_solid());
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].name, b"lead.txt");
    assert_eq!(files[0].pack_size, 76);
    assert_eq!(files[0].unp_size, 800);
    assert_eq!(files[1].name, b"tiny_e8e9.exe");
    assert_eq!(files[1].pack_size, 295);
    assert_eq!(files[1].unp_size, 5_884);
    assert!(files[1].is_solid());

    let extracted = collect_extract(&archive).unwrap();
    assert_eq!(extracted.len(), 2);
    assert_eq!(extracted[0].data, expected_lead);
    assert_eq!(extracted[1].data, expected_exe);
}

#[test]
fn non_standard_vm_filter_uses_generic_executor() {
    let archive =
        Archive::open(fixture("rar15_40/rarvm/generic_delta_padding_mutation.rar")).unwrap();
    let files: Vec<_> = archive.as_rar15_40().unwrap().files().collect();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, b"itanium_synthetic_bundles.bin");
    assert_eq!(files[0].unp_size, 1_048_576);
    assert_eq!(files[0].file_crc, 0x3908_6451);

    let options = ReadOptions::new().rar3_vm_programs(true);
    let extracted = collect_extract_with(&archive, options).unwrap();
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].data.len(), 1_048_576);
    assert_eq!(crc32(&extracted[0].data), 0x3908_6451);
}

#[test]
fn non_standard_vm_filter_is_refused_by_default() {
    let archive =
        Archive::open(fixture("rar15_40/rarvm/generic_delta_padding_mutation.rar")).unwrap();

    let error = match collect_extract(&archive) {
        Err(error) => error,
        Ok(_) => panic!("a non-standard program ran without being allowed"),
    };
    assert_eq!(error.kind(), ErrorKind::UnsupportedFeature);
    assert_eq!(error.root_cause(), &Error::Rar3VmProgramRefused);
    assert!(
        error.to_string().contains("allow_rar3_vm_programs"),
        "{error}"
    );
}

#[test]
fn standard_filters_run_without_allowing_vm_programs() {
    // Every other fixture here uses only the six standard programs, which run
    // as native code whatever the option says.
    let archive = Archive::open(fixture("rar15_40/rarvm/ppmd_embedded_vm_filter.rar")).unwrap();
    let extracted = collect_extract(&archive).unwrap();
    assert_eq!(crc32(&extracted[0].data), 0xa0fa_ad59);
}

#[test]
fn ppmd_embedded_vm_filter_is_applied() {
    // Generated with RAR 3.00 using `-m5 -mc10:16t+ -mce+`: text/PPMd is
    // forced for the member while the x86 executable filter is also forced,
    // so the filter record is carried by PPMd escape 3 instead of LZ symbols.
    let archive = Archive::open(fixture("rar15_40/rarvm/ppmd_embedded_vm_filter.rar")).unwrap();
    let files: Vec<_> = archive.as_rar15_40().unwrap().files().collect();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, b"ppmd_branch_mix.bin");
    assert_eq!(files[0].pack_size, 3_351);
    assert_eq!(files[0].unp_size, 710_400);
    assert_eq!(files[0].file_crc, 0xa0fa_ad59);

    let extracted = collect_extract(&archive).unwrap();
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].data.len(), 710_400);
    assert_eq!(crc32(&extracted[0].data), 0xa0fa_ad59);
}

#[test]
fn wide_e8e9_filter_blocks_use_32_bit_encoded_sizes() {
    // WinRAR 6.02 (`-ma4 -m5 -mcE+`) cuts 64 KiB E8E9 blocks over a synthetic
    // executable image. A block size of 0x10000 does not fit the 16-bit
    // integer form, so the filter control stream carries 32-bit integers.
    let archive = Archive::open(fixture("rar15_40/rarvm/x86_e8e9_64k_blocks_rar602.rar")).unwrap();
    let extracted = collect_extract(&archive).unwrap();

    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, b"synthetic.exe");
    assert_eq!(extracted[0].data.len(), 204_288);
    assert_eq!(crc32(&extracted[0].data), 0xb077_02c9);
}

#[test]
fn vm_delta_filter_accepts_more_than_thirty_two_channels() {
    let mut expected = Vec::with_capacity(400 * 64);
    for row in 0..400u32 {
        for channel in 0..64u32 {
            expected.push((channel * 7 + row * 3) as u8);
        }
    }
    let archive = Archive::open(fixture("rar15_40/rarvm/delta_64_channels.rar")).unwrap();

    let extracted = collect_extract(&archive).unwrap();

    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, b"delta64.bin");
    assert_eq!(extracted[0].data, expected);
}

#[test]
fn generic_program_reads_static_data_through_a_called_subroutine() {
    let line = b"RAR VM static data and CALL/RET fixture line\n";
    let table = [0x5a, 0xa5, 0x3c, 0xc3];
    let expected: Vec<u8> = line
        .iter()
        .cycle()
        .take(4096)
        .enumerate()
        .map(|(index, byte)| byte ^ table[index & 3])
        .collect();
    let archive =
        Archive::open(fixture("rar15_40/rarvm/generic_static_data_call_ret.rar")).unwrap();

    let options = ReadOptions::new().rar3_vm_programs(true);
    let extracted = collect_extract_with(&archive, options).unwrap();

    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, b"static_call.bin");
    assert_eq!(extracted[0].data, expected);
}
