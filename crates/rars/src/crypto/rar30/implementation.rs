use super::{Error, Result};

use aes::cipher::KeyInit;
use aes::Aes128;
use sha1::{Digest, Sha1 as FastSha1};
use std::str;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const HASH_ROUNDS: u32 = 0x40000;

thread_local! {
    pub(crate) static DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, ZeroizeOnDrop)]
pub struct Rar30Cipher {
    cipher: Aes128,
    iv: [u8; 16],
}

impl Rar30Cipher {
    pub fn new(password: &[u8], salt: Option<[u8; 8]>) -> Result<Self> {
        DERIVATIONS.with(|count| count.set(count.get() + 1));
        let (mut key, iv) = derive_key_iv(password, salt)?;
        let cipher = Aes128::new(&key.into());
        key.zeroize();
        Ok(Self { cipher, iv })
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::UnalignedInput);
        }
        crate::crypto::cbc_decrypt(&self.cipher, &mut self.iv, data.as_chunks_mut().0);
        Ok(())
    }

    #[cfg(any(test, feature = "write"))]
    pub fn encrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(16) {
            return Err(Error::UnalignedInput);
        }
        crate::crypto::cbc_encrypt(&self.cipher, &mut self.iv, data.as_chunks_mut().0);
        Ok(())
    }

    pub(crate) fn decrypt_block(&mut self, block: &mut [u8; 16]) {
        crate::crypto::cbc_decrypt(&self.cipher, &mut self.iv, std::slice::from_mut(block));
    }

    /// The IV the next decryption chains from.
    pub(crate) fn iv(&self) -> [u8; 16] {
        self.iv
    }
}

// Mapped extraction rebuilds received ciphertext from its plaintext.
#[cfg(any(unix, windows))]
impl Rar30Cipher {
    pub(crate) fn encrypt_from(&self, mut iv: [u8; 16], blocks: &mut [u8]) {
        crate::crypto::cbc_encrypt(&self.cipher, &mut iv, blocks.as_chunks_mut().0);
    }
}

impl crate::stored_copy::CbcDecrypt for Rar30Cipher {
    fn decrypt_from(&self, mut iv: [u8; 16], blocks: &mut [u8]) {
        crate::crypto::cbc_decrypt(&self.cipher, &mut iv, blocks.as_chunks_mut().0);
    }
}

fn derive_key_iv(password: &[u8], salt: Option<[u8; 8]>) -> Result<([u8; 16], [u8; 16])> {
    let password = crate::crypto::clamp_password(password);
    // The reference password ceiling is in Unicode scalar values. Each can
    // contribute at most two UTF-16 units, followed by an optional eight-byte salt.
    let mut storage = Zeroizing::new([0u8; crate::crypto::MAX_PASSWORD_CHARS * 4 + 8]);
    let mut used = 0;
    let password = str::from_utf8(password).map_err(|_| Error::NonUtf8Password)?;
    for code_unit in password.encode_utf16() {
        storage[used..used + 2].copy_from_slice(&code_unit.to_le_bytes());
        used += 2;
    }
    if let Some(salt) = salt {
        storage[used..used + salt.len()].copy_from_slice(&salt);
        used += salt.len();
    }

    let raw = &mut storage[..used];

    // RAR 3.x mutates password/salt bytes only when the repeated KDF input
    // crosses complete SHA-1 blocks. The stock SHA-1 path is equivalent while
    // the password+salt material never fills a 64-byte block.
    if raw.len() < 64 {
        return Ok(derive_key_iv_fast(raw));
    }

    Ok(derive_key_iv_slow(raw))
}

fn derive_key_iv_slow(raw: &mut [u8]) -> ([u8; 16], [u8; 16]) {
    let raw_size = raw.len();
    let mut storage = Zeroizing::new([0u8; crate::crypto::MAX_PASSWORD_CHARS * 4 + 8 + 64]);
    storage[..raw_size].copy_from_slice(raw);
    let raw = &mut storage[..raw_size + 64];
    let mut sha1 = FastSha1::new();
    let mut iv = [0; 16];
    let mut pos = 0u32;
    for i in 0..HASH_ROUNDS {
        sha1.update(&raw[..raw_size]);
        let end_pos = (pos + raw_size as u32) & !(64 - 1);
        if end_pos > pos + 64 {
            let mut cur_pos = (pos & !(64 - 1)) + 64;
            while cur_pos != end_pos {
                let offset = (cur_pos - pos) as usize;
                update_password_data_sha1(&mut raw[offset..offset + 64]);
                cur_pos += 64;
            }
        }
        pos = pos.wrapping_add(raw_size as u32);

        sha1.update([
            (i & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            ((i >> 16) & 0xff) as u8,
        ]);
        pos = pos.wrapping_add(3);
        if i.is_multiple_of(HASH_ROUNDS / 16) {
            let digest = sha1.clone().finalize();
            iv[(i / (HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }

    let digest = sha1.finalize();
    let mut key = [0; 16];
    for (word_index, chunk) in digest[..16].as_chunks::<4>().0.iter().enumerate() {
        key[word_index * 4..word_index * 4 + 4]
            .copy_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    (key, iv)
}

fn update_password_data_sha1(data: &mut [u8]) {
    let mut w = [0u32; 80];
    for (i, chunk) in data.as_chunks::<4>().0.iter().take(16).enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    for (i, word) in w[64..80].iter().enumerate() {
        data[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn derive_key_iv_fast(raw: &[u8]) -> ([u8; 16], [u8; 16]) {
    // Raw never changes on this path, so one SHA-1 update can absorb many rounds.
    let record = raw.len() + 3;
    let mut staging = Zeroizing::new([0u8; 1024]);
    let records_per_buffer = staging.len() / record;
    for slot in staging[..records_per_buffer * record].chunks_exact_mut(record) {
        slot[..raw.len()].copy_from_slice(raw);
    }

    let mut sha1 = FastSha1::new();
    let mut iv = [0; 16];
    let mut staged = 0;
    for i in 0..HASH_ROUNDS {
        let counter_at = staged * record + raw.len();
        staging[counter_at..counter_at + 3].copy_from_slice(&i.to_le_bytes()[..3]);
        staged += 1;
        let sample = i.is_multiple_of(HASH_ROUNDS / 16);
        if sample || staged == records_per_buffer {
            sha1.update(&staging[..staged * record]);
            staged = 0;
        }
        if sample {
            let digest = sha1.clone().finalize();
            iv[(i / (HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    sha1.update(&staging[..staged * record]);

    let digest = sha1.finalize();
    let mut key = [0; 16];
    for (word_index, chunk) in digest[..16].as_chunks::<4>().0.iter().enumerate() {
        key[word_index * 4..word_index * 4 + 4]
            .copy_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    (key, iv)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key and IV for the longest password the reference tools keep, all of
    /// it supplementary characters, salted with `longsalt`. Each derivation of
    /// it takes most of a second, so the tests share the answer instead of
    /// deriving it again to compare against.
    const MAXIMUM_PASSWORD_KEY_IV: ([u8; 16], [u8; 16]) = (
        [
            0x73, 0xb0, 0xc0, 0x1f, 0x35, 0xff, 0x15, 0xca, 0xd9, 0xae, 0xbf, 0x9f, 0xca, 0xa6,
            0x6e, 0xa8,
        ],
        [
            0x44, 0xd9, 0x4e, 0x6c, 0xa0, 0xfe, 0xfe, 0x85, 0xc9, 0xfa, 0xe7, 0x4f, 0x19, 0x41,
            0x43, 0xc0,
        ],
    );

    #[test]
    fn maximum_supplementary_unicode_password_fits_bounded_kdf_scratch() {
        // One character over is clamped back to the longest password, so it
        // has to fill the bounded scratch and come out with that password's
        // key, which `kdf_keys_and_ivs_match_known_vectors` pins.
        let longer = "🙂".repeat(crate::crypto::MAX_PASSWORD_CHARS + 1);
        assert_eq!(
            derive_key_iv(longer.as_bytes(), Some(*b"longsalt")).unwrap(),
            MAXIMUM_PASSWORD_KEY_IV
        );
    }

    fn raw_kdf_material(password: &[u8], salt: Option<[u8; 8]>) -> Vec<u8> {
        let mut raw = Vec::with_capacity(password.len() * 2 + 8);
        let password = str::from_utf8(password).unwrap();
        for code_unit in password.encode_utf16() {
            raw.extend_from_slice(&code_unit.to_le_bytes());
        }
        if let Some(salt) = salt {
            raw.extend_from_slice(&salt);
        }
        raw
    }

    #[test]
    fn rar30_aes_encrypt_decrypt_round_trips_blocks() {
        let salt = Some([1, 2, 3, 4, 5, 6, 7, 8]);
        let mut data = *b"0123456789abcdefRAR AES CBC data";
        let plain = data;

        Rar30Cipher::new(b"password", salt)
            .unwrap()
            .encrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(
            data,
            [
                0x5e, 0x59, 0xce, 0xa1, 0x16, 0xca, 0xa2, 0x1d, 0x4d, 0xc5, 0x05, 0xeb, 0xa9, 0x3f,
                0x7b, 0xcd, 0x0d, 0x04, 0xff, 0xea, 0x60, 0x67, 0x3d, 0xaf, 0x6a, 0x8f, 0x02, 0xb2,
                0x03, 0xc8, 0x7d, 0xde,
            ]
        );

        Rar30Cipher::new(b"password", salt)
            .unwrap()
            .decrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn rar30_aes_round_trips_with_long_password_slow_path() {
        // Password long enough that utf-16(password) + 8-byte salt >= 64,
        // forcing derive_key_iv to use the RAR3 password-buffer mutation path
        // instead of derive_key_iv_fast.
        let password = b"this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16";
        let salt = Some(*b"longsalt");
        let mut data = *b"0123456789abcdefRAR AES CBC data";
        let plain = data;

        Rar30Cipher::new(password, salt)
            .unwrap()
            .encrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(
            data,
            [
                0xb9, 0xa7, 0xac, 0x4b, 0x81, 0x0a, 0x5c, 0xf1, 0x6e, 0xd4, 0x5a, 0x4c, 0xbc, 0x1e,
                0x2e, 0xef, 0x53, 0x7b, 0x89, 0x63, 0x7a, 0xc5, 0x7a, 0x1e, 0xfc, 0x43, 0x3c, 0x18,
                0xea, 0xfd, 0x54, 0xed,
            ]
        );

        Rar30Cipher::new(password, salt)
            .unwrap()
            .decrypt_in_place(&mut data)
            .unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn rar30_aes_decrypts_long_buffers_in_uneven_pieces() {
        let salt = Some(*b"rarsalt!");
        let plain: Vec<u8> = (0..16 * 203).map(|i| (i * 7 + i / 251) as u8).collect();
        let mut encrypting = Rar30Cipher::new(b"password", salt).unwrap();
        let mut decrypting = encrypting.clone();
        let mut data = plain.clone();
        encrypting.encrypt_in_place(&mut data).unwrap();

        let mut rest = data.as_mut_slice();
        for blocks in [1, 33, 64, 2, 103] {
            let (piece, tail) = rest.split_at_mut(blocks * 16);
            decrypting.decrypt_in_place(piece).unwrap();
            rest = tail;
        }
        assert!(rest.is_empty());
        assert_eq!(data, plain);
    }

    #[test]
    fn rar30_aes_rejects_partial_tail() {
        let mut data = *b"partial block!!";

        assert_eq!(
            Rar30Cipher::new(b"password", None)
                .unwrap()
                .encrypt_in_place(&mut data),
            Err(Error::UnalignedInput)
        );
        assert_eq!(
            Rar30Cipher::new(b"password", None)
                .unwrap()
                .decrypt_in_place(&mut data),
            Err(Error::UnalignedInput)
        );
    }

    #[test]
    fn rejects_non_utf8_passwords() {
        assert!(matches!(
            Rar30Cipher::new(b"\xffpassword", None),
            Err(Error::NonUtf8Password)
        ));
    }

    #[test]
    fn kdf_keys_and_ivs_match_known_vectors() {
        let max = "🙂".repeat(crate::crypto::MAX_PASSWORD_CHARS);
        type Case<'a> = (&'a [u8], Option<[u8; 8]>, [u8; 16], [u8; 16]);
        let cases: [Case; 5] = [
            (
                b"",
                None,
                [
                    0x1c, 0xa3, 0xe7, 0xbf, 0x37, 0xbd, 0x39, 0x5f, 0xb3, 0x3d, 0x33, 0x91, 0x34,
                    0x4b, 0x44, 0x66,
                ],
                [
                    0x7d, 0xaa, 0x41, 0xef, 0x28, 0xe1, 0x2a, 0xf5, 0x20, 0xdc, 0x5b, 0x9e, 0x0e,
                    0x33, 0x17, 0xe5,
                ],
            ),
            (
                b"password",
                Some(*b"rarsalt!"),
                [
                    0x83, 0x23, 0x26, 0x91, 0x20, 0xf7, 0x6f, 0xcb, 0x29, 0x95, 0xbd, 0xdf, 0x24,
                    0xc3, 0xbb, 0x4a,
                ],
                [
                    0xef, 0x87, 0x2f, 0xb1, 0xe2, 0xef, 0x91, 0x7d, 0x20, 0x24, 0x52, 0x8e, 0x6d,
                    0x38, 0x5e, 0xbf,
                ],
            ),
            (
                b"abcdefghijklmnopqrstuvwxyz01234",
                None,
                [
                    0xde, 0x5b, 0x6b, 0xfb, 0x0d, 0xdf, 0x08, 0x0e, 0x16, 0x4e, 0x39, 0x47, 0xbf,
                    0x6b, 0xb6, 0x92,
                ],
                [
                    0xf6, 0xd2, 0x14, 0x4c, 0x96, 0xe0, 0xfc, 0xd4, 0xb7, 0x13, 0xe3, 0x43, 0xd6,
                    0xe8, 0x6c, 0x73,
                ],
            ),
            (
                b"abcdefghijklmnopqrstuvwxyz012345",
                None,
                [
                    0x03, 0x6f, 0x38, 0xca, 0xeb, 0x01, 0x07, 0xc1, 0x90, 0x6c, 0xe2, 0x4c, 0xf8,
                    0xb5, 0x3c, 0xc3,
                ],
                [
                    0x8e, 0x7b, 0xa4, 0xb5, 0xe2, 0xe5, 0x15, 0x38, 0x74, 0x15, 0xa6, 0xc0, 0x2a,
                    0x87, 0x6a, 0x82,
                ],
            ),
            (
                max.as_bytes(),
                Some(*b"longsalt"),
                MAXIMUM_PASSWORD_KEY_IV.0,
                MAXIMUM_PASSWORD_KEY_IV.1,
            ),
        ];
        for (password, salt, key, iv) in cases {
            assert_eq!(derive_key_iv(password, salt).unwrap(), (key, iv));
        }
    }

    #[test]
    fn rar30_fast_kdf_matches_reference_path_for_short_material() {
        for (password, salt) in [
            (b"".as_slice(), None),
            (b"password".as_slice(), Some(*b"rarsalt!")),
            ("páss".as_bytes(), Some([1, 2, 3, 4, 5, 6, 7, 8])),
        ] {
            let raw = raw_kdf_material(password, salt);
            assert!(
                raw.len() < 64,
                "case should exercise the fast-path precondition"
            );

            let fast = derive_key_iv_fast(&raw);
            let mut reference_raw = raw.clone();
            let reference = derive_key_iv_slow(&mut reference_raw);

            assert_eq!(fast, reference);
        }

        let raw: Vec<u8> = (0..63).collect();
        assert_eq!(
            derive_key_iv_fast(&raw),
            derive_key_iv_slow(&mut raw.clone())
        );
    }
}
