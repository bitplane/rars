#![no_main]

//! The RAR 1.3, 1.5 and 2.0 ciphers must give back what they encrypted.

use libfuzzer_sys::fuzz_target;
use rars::crypto::rar13::Rar13Cipher;
use rars::crypto::rar15::Rar15Cipher;
use rars::crypto::rar20::Rar20Cipher;

const MAX_DATA_SIZE: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let Some((&password_len, rest)) = data.split_first() else {
        return;
    };
    // Up to 255 bytes, past the 127 a RAR password keeps.
    let (password, payload) = rest.split_at(rest.len().min(usize::from(password_len)));
    let payload = &payload[..payload.len().min(MAX_DATA_SIZE)];

    let mut data = payload.to_vec();
    Rar13Cipher::new(password).encrypt_in_place(&mut data);
    Rar13Cipher::new(password).decrypt_in_place(&mut data);
    assert_eq!(data, payload, "RAR 1.3");

    Rar15Cipher::new(password).crypt_in_place(&mut data);
    Rar15Cipher::new(password).crypt_in_place(&mut data);
    assert_eq!(data, payload, "RAR 1.5");

    let encrypted = Rar20Cipher::new(password).encrypt_in_place(&mut data);
    let decrypted = Rar20Cipher::new(password).decrypt_in_place(&mut data);
    let aligned = payload.len().is_multiple_of(16);
    assert_eq!(encrypted.is_ok(), aligned);
    assert_eq!(decrypted.is_ok(), aligned);
    assert_eq!(data, payload, "RAR 2.0");
});
