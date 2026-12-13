use std::io::Cursor;

use rars::{ArchiveReadOptions, ArchiveReader, Error};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}

#[test]
fn reader_refuses_incomplete_rar5_metadata() {
    let input = bytes("526172211a070100c51a333203010000f836c60f25020302020402a48302c4f2c7f600011374657874757265732f77696e6e65722e6464730405620a19b23a3503050000");
    assert!(ArchiveReader::read_reader(Cursor::new(input.clone())).is_ok());
    let options = ArchiveReadOptions::new().with_strict_rar5_extra_records(true);
    match ArchiveReader::read_reader_with_options(Cursor::new(input), options) {
        Err(error) if matches!(error.root_cause(), Error::InvalidHeader(_)) => {}
        _ => panic!("Incomplete RAR5 metadata must be refused before extraction"),
    }
}

#[test]
fn reader_accepts_valid_rar5() {
    let input = bytes("526172211a070100c51a333203010000e8ee1dca220202020402a48302c4f2c7f600011374657874757265732f77696e6e65722e646473620a19b23a3503050000");
    let options = ArchiveReadOptions::new().with_strict_rar5_extra_records(true);
    let archive = ArchiveReader::read_reader_with_options(Cursor::new(input), options).unwrap();
    let mut reader = archive.open_member(0, options).unwrap();
    let mut output = Vec::new();
    std::io::copy(&mut reader, &mut output).unwrap();
    assert_eq!(output, b"b\n");
}
