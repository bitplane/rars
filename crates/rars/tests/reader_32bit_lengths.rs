use crate::reading;
use crate::vint;
use vint::vint;

use rars::{Archive, Error, ReadOptions};
use std::io;

fn block(body: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    encoded.extend(vint(body.len() as u64));
    encoded.extend_from_slice(body);
    let mut block = rars::crc32::crc32(&encoded).to_le_bytes().to_vec();
    block.extend_from_slice(&encoded);
    block
}

fn advertised_member(unpacked_size: u64, compression_info: u64, split_flags: u8) -> Vec<u8> {
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&block(&[1, 0, u8::from(split_flags != 0)]));

    // FILE block: type, header flags, file flags, unpacked size, attributes,
    // compression info, host OS, and the one-byte name. No payload is needed
    // because the advertised lengths must be rejected before decoding.
    let mut file = vec![2, split_flags, 0];
    file.extend(vint(unpacked_size));
    file.push(0);
    file.extend(vint(compression_info));
    file.extend_from_slice(&[0, 1, b'x']);
    bytes.extend_from_slice(&block(&file));
    bytes
}

fn assert_invalid_header(error: Error, expected: &'static str) {
    assert!(
        matches!(error.root_cause(), Error::InvalidHeader(message) if *message == expected),
        "expected {expected:?}, got {error:?}"
    );
}

#[test]
fn compressed_declarations_exceeding_32_bit_usize_fail_before_decode() {
    // v0 method 1 with dictionary power 15 advertises exactly 4 GiB. Neither
    // case has a payload large enough to satisfy its declared requirements.
    for (unpacked_size, compression_info, expected) in [
        (
            1u64 << 32,
            0x80,
            "RAR 5 unpacked size overflows host address size",
        ),
        (
            1,
            0x3c80,
            "RAR 5 dictionary size overflows host address size",
        ),
    ] {
        let archive = Archive::open(advertised_member(unpacked_size, compression_info, 0))
            .expect("the size declaration must parse");
        let file = &archive.members().unwrap()[0];
        assert_eq!(file.meta.unpacked_size, unpacked_size);
        if usize::BITS >= 64 {
            continue;
        }

        let options = ReadOptions::new().max_rar50_buffered_member_bytes(u64::MAX);
        assert_invalid_header(
            archive
                .with(|_| options.clone())
                .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
                .unwrap_err(),
            expected,
        );

        let volumes = [
            advertised_member(unpacked_size, compression_info, 0x10),
            advertised_member(unpacked_size, compression_info, 0x08),
        ];
        assert_invalid_header(
            Archive::open_with_options(volumes, options)
                .expect("the size declaration must parse")
                .extract_to(reading::writers(|_| Ok(Box::new(io::sink()))))
                .unwrap_err(),
            expected,
        );
    }
}
