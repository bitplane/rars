use super::*;
use crate::ArchiveReadOptions;

#[test]
fn rar250_repair_rejects_inconsistent_public_protection_metadata() {
    let bytes = include_bytes!("../../tests/fixtures/rar15_40/rar250_protect_head_rr5.rar");
    let mut archive = Archive::parse(bytes).unwrap();
    let protect = archive
        .blocks
        .iter_mut()
        .find_map(|block| match block {
            Block::Protect(protect) => Some(protect),
            _ => None,
        })
        .unwrap();
    protect.data_range.end -= 1;

    assert!(matches!(
        archive.repair_protect_head_with_options(ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 2.x recovery data size is invalid"
        ))
    ));
}

#[test]
fn rar300_repair_rejects_inconsistent_public_recovery_metadata() {
    fn recovery_file(archive: &mut Archive) -> &mut FileHeader {
        archive
            .blocks
            .iter_mut()
            .find_map(|block| match block {
                Block::NewSub(sub) if sub.kind == NewSubKind::RecoveryRecord => Some(&mut sub.file),
                _ => None,
            })
            .unwrap()
    }

    let bytes = include_bytes!("../../tests/fixtures/rar15_40/rar300/with_recovery_rar300.rar");
    let original = Archive::parse(bytes).unwrap();

    let mut short_payload = original.clone();
    recovery_file(&mut short_payload).packed_range.end -= 1;
    assert!(matches!(
        short_payload.repair_protect_head_with_options(ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 3.x recovery data size does not match unpacked size"
        ))
    ));

    let mut past_source = original.clone();
    recovery_file(&mut past_source).block.offset = bytes.len() + 1;
    assert!(matches!(
        past_source.repair_protect_head_with_options(ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 3.x recovery protected range is invalid"
        ))
    ));

    let mut no_protected_sectors = original;
    recovery_file(&mut no_protected_sectors).block.offset = 0;
    assert!(matches!(
        no_protected_sectors.repair_protect_head_with_options(ArchiveReadOptions::new()),
        Err(Error::InvalidHeader(
            "RAR 3.x recovery record has no protected sectors"
        ))
    ));
}
