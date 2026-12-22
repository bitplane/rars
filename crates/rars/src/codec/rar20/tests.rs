#[test]
fn reader20_workspace_refusals_release_lz_audio_input_and_checkpoints() {
    use crate::codec::workspace::assert_each_refusal;
    let data = b"resource accounting for legacy audio and LZ\n".repeat(24);
    let streams = [
        super::unpack20_encode(&data).unwrap(),
        super::encode_audio_member(&data, 4).unwrap(),
    ];
    for packed in streams {
        for streaming in [false, true] {
            assert_each_refusal(
                format_args!("streaming={streaming}"),
                11,
                |budget| -> super::Result<()> {
                    let mut decoder = super::Reader20State::with_allowance(budget);
                    if streaming {
                        let mut output = super::Buffer::new(budget);
                        decoder.decode_member_from_reader(
                            &mut packed.as_slice(),
                            data.len(),
                            &mut output,
                        )?;
                        assert_eq!(&*output, &data);
                    } else {
                        let output = decoder.decode_member_owned(&packed, data.len())?;
                        assert_eq!(&*output, &data);
                    }
                    let checkpoint = decoder.try_clone()?;
                    assert_eq!(checkpoint.output, decoder.output);
                    Ok(())
                },
            );
        }
    }
}

#[test]
fn reader_decoding_stays_in_a_workspace_that_does_not_grow_with_the_member() {
    // Literal noise, so the packed input is as large as the output. Holding
    // both whole would need over 4 MiB.
    let mut seed = 1u64;
    let data: Vec<u8> = (0..2 << 20)
        .map(|_| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 56) as u8
        })
        .collect();
    // Packs the literals as they are; noise has no match worth searching for.
    let tokens: Vec<_> = data
        .iter()
        .map(|&byte| EncodeToken::Literal(byte))
        .collect();
    let tables = super::table_lengths_for_tokens(&tokens, None, false).unwrap();
    let mut bits = BitWriter::default();
    super::write_lz_block(&mut bits, &tokens, true, None, &tables, false).unwrap();
    let packed = bits.finish();
    assert!(packed.len() > data.len() * 9 / 10);
    let budget = super::Allowance::limited(3 << 20);
    let mut state = super::Reader20State::with_allowance(&budget);
    let mut out = Vec::new();
    state
        .decode_member_from_reader(&mut packed.as_slice(), data.len(), &mut out)
        .unwrap();
    assert!(out == data);
    drop(state);
    assert_eq!(budget.used(), 0);
}

#[test]
fn reader20_workspace_keeps_returned_data_charged_after_decoder_drop() {
    let data = b"owned legacy result".repeat(32);
    let packed = unpack20_encode(&data).unwrap();
    let ledger = super::Allowance::limited(256 * 1024);
    let mut decoder = super::Reader20State::with_allowance(&ledger);
    let output = decoder.decode_member_owned(&packed, data.len()).unwrap();
    assert!(ledger.used() > output.capacity() as u64);
    drop(decoder);
    assert_eq!(ledger.used(), output.capacity() as u64);
    assert_eq!(&*output, &data);
    drop(output);
    assert_eq!(ledger.used(), 0);
}

#[test]
fn cancellation_interrupts_buffered_symbol_work() {
    let data = b"cancellable legacy symbols ".repeat(16384);
    let packed = unpack20_encode(&data).unwrap();
    let token = crate::ReadCancellation::new();
    let mut decoder = Unpack20::new();
    decoder.read_control = crate::read_control::ReadControl::new(Some(&token));
    decoder.read_control.cancel_after_checks(7);
    assert_eq!(
        decoder.decode_member(&packed, data.len()).unwrap_err(),
        Error::Cancelled
    );
    assert!(decoder.current_pos() > 0 && decoder.current_pos() < data.len());
}
type Unpack20 = super::Reader20State;
use super::{
    encode_tokens_with_progress, level_code_lengths_for_used_symbols, unpack20_decode,
    unpack20_encode, BitWriter, CostModel, EncodeOptions, EncodeToken, Error, Huffman,
    Unpack20Encoder, LEVEL_COUNT,
};

/// 7-Zip builds the RAR pre-table with `k_BuildMode_Full` and refuses a
/// code that leaves part of the code space unassigned, where unrar takes
/// it. Giving every used symbol the same length only fills the space when
/// the count is a power of two, so a flat table is under-full for 3, 5, 6, 7,
/// 9 symbols and so on, and 7-Zip rejects the archive before decoding a byte.
#[test]
fn the_pre_table_fills_its_code_space_for_every_symbol_count() {
    for count in 1..=LEVEL_COUNT {
        let mut used = [false; LEVEL_COUNT];
        for slot in used.iter_mut().take(count) {
            *slot = true;
        }
        let lengths = level_code_lengths_for_used_symbols(used);

        let longest = lengths.iter().copied().max().unwrap();
        let kraft: u32 = lengths
            .iter()
            .filter(|&&len| len != 0)
            .map(|&len| 1u32 << (longest - len))
            .sum();
        assert_eq!(
            kraft,
            1 << longest,
            "{count} symbols gave the incomplete code {lengths:?}"
        );
    }
}

fn encode_tokens(
    input: &[u8],
    history: &[u8],
    options: EncodeOptions,
    cost_model: Option<&CostModel>,
) -> Vec<EncodeToken> {
    let history = &history[history.len().saturating_sub(options.max_match_distance)..];
    let combined = [history, input].concat();
    encode_tokens_with_progress(&combined, history.len(), options, cost_model, None, None)
        .expect("encoding without cancellation cannot be cancelled")
}

const AUTOREJ_PACKED: &[u8] = &[
    0x09, 0x14, 0x0c, 0x94, 0x00, 0x00, 0x00, 0x00, 0x00, 0xce, 0xf8, 0x1f, 0xc1, 0xe6, 0x05, 0xfc,
    0x39, 0xc3, 0x50, 0x65, 0x08, 0x41, 0x94, 0xc4, 0x1d, 0xf3, 0xcd, 0x0d, 0x8e, 0x20, 0xf5, 0x9d,
    0x8e, 0x76, 0x1d, 0xc5, 0x19, 0xde, 0x16, 0x5b, 0x52, 0xb8, 0x8e, 0x75, 0xcd, 0xaf, 0x1f, 0xfc,
    0x9e, 0xf7, 0x00, 0x01, 0xbe, 0x90,
];

#[test]
fn decodes_rar20_lz_member() {
    assert_eq!(
        unpack20_decode(AUTOREJ_PACKED, expected_text().len()).unwrap(),
        expected_text()
    );
}

#[test]
fn rejects_oversubscribed_rar20_huffman_tables() {
    assert!(matches!(
        Huffman::<true>::from_lengths(&[1, 1, 1]),
        Err(Error::InvalidData("RAR 2.0 oversubscribed Huffman table"))
    ));
}

#[test]
fn rejects_an_empty_main_huffman_table() {
    let mut bits = BitWriter::default();
    bits.write_bits(0, 2); // LZ block with fresh tables.
    for symbol in 0..LEVEL_COUNT {
        bits.write_bits(u32::from(symbol == 0 || symbol == 18), 4);
    }
    for run in [138u32, 138, 98] {
        bits.write_bit(true); // Pre-table symbol 18.
        bits.write_bits(run - 11, 7);
    }

    assert_eq!(
        Unpack20::new()
            .decode_member(&bits.finish(), 1)
            .unwrap_err(),
        Error::InvalidData("RAR 2.0 empty Huffman table")
    );
}

#[test]
fn internal_bit_and_huffman_helpers_reject_out_of_range_requests() {
    assert!(matches!(
        Huffman::<true>::from_lengths(&[16]),
        Err(Error::InvalidData("RAR 2.0 Huffman length is too large"))
    ));
    assert!(matches!(
        super::canonical_codes(&[16]),
        Err(Error::InvalidData("RAR 2.0 Huffman length is too large"))
    ));
    assert_eq!(
        super::BitReader::new().peek_bits(25).unwrap_err(),
        Error::InvalidData("RAR 2.0 bit read is too wide")
    );
}

#[test]
fn decode_member_from_reader_accepts_incremental_input() {
    struct TinyReader<'a> {
        input: &'a [u8],
    }

    impl std::io::Read for TinyReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.input.is_empty() {
                return Ok(0);
            }
            let len = self.input.len().min(out.len()).min(3);
            out[..len].copy_from_slice(&self.input[..len]);
            self.input = &self.input[len..];
            Ok(len)
        }
    }

    let mut decoder = Unpack20::new();
    let mut reader = TinyReader {
        input: AUTOREJ_PACKED,
    };
    let mut output = Vec::new();
    decoder
        .decode_member_from_reader(&mut reader, expected_text().len(), &mut output)
        .unwrap();

    assert_eq!(output, expected_text());
}

#[test]
fn decode_member_from_reader_rejects_a_truncated_payload() {
    for end in [AUTOREJ_PACKED.len() / 2, AUTOREJ_PACKED.len() - 1] {
        let mut decoder = Unpack20::new();
        let mut packed = &AUTOREJ_PACKED[..end];
        assert_eq!(
            decoder
                .decode_member_from_reader(&mut packed, expected_text().len(), &mut Vec::new())
                .unwrap_err(),
            Error::InvalidData("RAR 2.0 bitstream is truncated")
        );
    }
}

/// Decodes `packed`, which holds `data`, with a larger declared size, and ends
/// it where it held `data`, as its checksum would.
fn decode_short(decoder: &mut Unpack20, packed: &[u8], data: &[u8]) {
    use crate::codec::HeldBack;
    let mut out = Vec::new();
    let result = decoder.decode_member_holding_back(&mut &*packed, data.len() + 100, &mut out);
    // A long enough padding can decode as all of a declared size.
    if result.is_ok() {
        assert!(decoder.encrypted);
    } else {
        assert_eq!(result, Err(crate::codec::RAR20_ENDED_EARLY));
    }
    let rest = data
        .strip_prefix(&out[..])
        .expect("only data before the padding");
    let end = (0..decoder.ends()).find(|&end| decoder.held_back(Some(end)).concat() == rest);
    let end = end.unwrap_or_else(|| panic!("{} bytes have no end", data.len()));
    decoder.end_at(end, &mut out).unwrap();
    assert!(out == data);
}

/// `A` is the all-zero code here, so a member that ends in it, or in `B`, has
/// several places it may end at, or one.
#[test]
fn the_padding_of_a_member_shorter_than_declared_is_not_decoded() {
    let mut tables = [0; super::TABLE_COUNT];
    tables[usize::from(b'A')] = 1;
    tables[usize::from(b'B')] = 2;
    tables[269] = 2;
    // One literal at a time, bursts of them, and either side of a flush.
    for len in (4..40).chain([700, 262_130, 262_200]) {
        for last in *b"AB" {
            let mut data = vec![b'A'; len];
            for at in (0..len).step_by(3) {
                data[at] = b'B';
            }
            data[len - 1] = last;
            let tokens: Vec<_> = data
                .iter()
                .map(|&byte| EncodeToken::Literal(byte))
                .collect();
            let mut bits = BitWriter::default();
            super::write_lz_block(&mut bits, &tokens, true, None, &tables, false).unwrap();
            let mut decoder = Unpack20::new();
            decode_short(&mut decoder, &bits.finish(), &data);
            // AABAAAB under the same tables: a solid successor carries on
            // inside the block.
            let mut out = Vec::new();
            decoder
                .decode_member_from_reader(&mut &[0b0010_0001, 0][..], 7, &mut out)
                .unwrap();
            assert_eq!(out, b"AABAAAB", "{len}");
            assert_eq!(decoder.current_pos(), len + 7);
        }
    }
}

/// An encrypted stream is padded to a whole cipher block, and what that
/// decodes as need not be valid. Whether the declared size is too large or too
/// small, the checksum says where the data ended.
#[test]
fn an_encrypted_member_ends_before_its_cipher_padding() {
    use crate::crc32::crc32;
    let text = expected_text();
    for len in (200..260).chain([text.len()]) {
        let data = &text[..len];
        let streams = [
            super::unpack20_encode(data).unwrap(),
            super::encode_audio_member(data, 2).unwrap(),
        ];
        for (packed, padding) in streams
            .iter()
            .flat_map(|packed| [(packed, 0), (packed, 0xa5)])
        {
            let mut padded = packed.clone();
            padded.resize(packed.len().next_multiple_of(16), padding);
            let mut exact = Unpack20::new();
            exact.decode_member(packed, len).unwrap();
            let same = |decoder: &Unpack20, case: &str| {
                assert!(*decoder.output == *exact.output, "{len} {padding} {case}");
                assert_eq!(decoder.old_offsets, exact.old_offsets, "{len} {padding}");
                assert_eq!(decoder.cur_channel, exact.cur_channel, "{len} {padding}");
                assert_eq!(
                    format!("{:?}", decoder.audio),
                    format!("{:?}", exact.audio),
                    "{len} {padding} {case}"
                );
            };
            let mut long = Unpack20::new();
            long.encrypted = true;
            decode_short(&mut long, &padded, data);
            same(&long, "too large");
            for declared in [len - 1, len - 60, 1] {
                let mut short = Unpack20::new();
                short.encrypted = true;
                let mut input = padded.as_slice();
                short
                    .decode_member_from_reader(&mut input, declared, &mut Vec::new())
                    .unwrap();
                let rest = &data[declared..];
                let fits = |crc, len| len == rest.len() as u64 && crc == crc32(rest);
                assert!(short.run_on(&mut input, fits));
                same(&short, "too small");
            }
        }
    }
}

/// An audio member's predictors go back with its output.
#[test]
fn the_padding_of_a_short_audio_member_leaves_its_predictors_alone() {
    let input = interleaved_pcm_like_payload();
    for len in input.len() - 40..input.len() {
        let data = &input[..len];
        let packed = super::encode_audio_member(data, 4).unwrap();
        let mut short = Unpack20::new();
        decode_short(&mut short, &packed, data);
        let mut exact = Unpack20::new();
        exact
            .decode_member_from_reader(&mut &*packed, len, &mut Vec::new())
            .unwrap();
        assert_eq!(short.cur_channel, exact.cur_channel, "{len}");
        assert_eq!(short.channel_delta, exact.channel_delta, "{len}");
        assert_eq!(
            format!("{:?}", short.audio),
            format!("{:?}", exact.audio),
            "{len}"
        );
    }
}

#[test]
fn decode_member_from_reader_accepts_an_empty_member() {
    let mut decoder = Unpack20::new();
    let mut input = &[][..];
    let mut output = Vec::new();
    decoder
        .decode_member_from_reader(&mut input, 0, &mut output)
        .unwrap();
    assert!(output.is_empty());
}

#[test]
fn decoder_reports_truncated_tables_and_member_payloads() {
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&[0], 1).unwrap_err(),
        Error::InvalidData("RAR 2.0 bitstream is truncated")
    );

    let input = expected_text();
    for packed in [
        &AUTOREJ_PACKED[..1],
        &AUTOREJ_PACKED[..AUTOREJ_PACKED.len() / 2],
    ] {
        let mut decoder = Unpack20::new();
        assert_eq!(
            decoder.decode_member(packed, input.len()).unwrap_err(),
            Error::InvalidData("RAR 2.0 bitstream is truncated")
        );
    }
}

#[test]
fn a_slice_that_ends_early_writes_what_it_held() {
    let input = expected_text();
    let mut decoder = Unpack20::new();
    let mut out = Vec::new();
    let result = decoder.decode_member_to(AUTOREJ_PACKED, input.len() + 1000, &mut out);
    assert_eq!(result, Err(crate::codec::RAR20_ENDED_EARLY));
    assert!(out.starts_with(&input));
}

#[test]
fn rejects_a_table_repeat_without_a_previous_level() {
    let mut bits = BitWriter::default();
    bits.write_bits(0, 2); // LZ, new tables.
    for symbol in 0..LEVEL_COUNT {
        bits.write_bits(u32::from(symbol == 0 || symbol == 16), 4);
    }
    bits.write_bit(true); // Pre-table symbol 16 at position zero.
    assert_eq!(
        Unpack20::new()
            .decode_member(&bits.finish(), 1)
            .unwrap_err(),
        Error::InvalidData("RAR 2.0 table repeat at start")
    );
}

#[test]
fn empty_member_does_not_try_to_decode_an_absent_main_table() {
    let mut decoder = Unpack20::new();
    decoder.in_block = true;
    assert_eq!(decoder.decode_member(&[0; 5], 0).unwrap(), b"");

    decoder.audio_block = true;
    assert_eq!(decoder.decode_member(&[0; 5], 0).unwrap(), b"");
}

#[test]
fn audio_table_resets_the_channel_when_channel_count_shrinks() {
    let mut decoder = Unpack20::new();
    decoder.channels = 4;
    decoder.cur_channel = 3;
    assert_eq!(
        decoder.decode_member(&synthetic_audio_block(1), 1).unwrap(),
        b"\0"
    );
    assert_eq!(decoder.cur_channel, 0);
}

#[test]
fn audio_lookahead_keeps_a_block_without_an_end_marker() {
    let mut packed = synthetic_audio_block(4);
    packed.extend_from_slice(&[0; 5]);
    let mut decoder = Unpack20::new();
    assert_eq!(decoder.decode_member(&packed, 4).unwrap(), vec![0; 4]);
    assert!(decoder.in_block);
}

#[test]
fn audio_predictor_coefficients_stop_at_their_format_limits() {
    for winning_difference in 1..=10 {
        let mut decoder = Unpack20::new();
        let state = &mut decoder.audio[0];
        state.byte_count = 31;
        state.dif = [u32::MAX / 4; 11];
        state.dif[winning_difference] = 0;
        let coefficient = (winning_difference - 1) / 2;
        state.k[coefficient] = if winning_difference % 2 == 1 { -17 } else { 16 };
        let before = state.k;

        decoder.decode_audio(0);
        assert_eq!(
            decoder.audio[0].k, before,
            "difference {winning_difference}"
        );
    }
}

#[test]
fn copy_match_zero_fills_an_offset_that_reaches_past_the_stream() {
    let mut decoder = Unpack20::new();
    decoder.output.extend_from_slice(b"AB").unwrap();

    decoder.copy_match(4, 9, 6).unwrap();

    assert_eq!(&*decoder.output, b"AB\0\0\0\0");
}

#[test]
fn split_matches_preserve_zero_fill_and_copy_decisions_in_checkpoints() {
    for base in [0, super::MAX_HISTORY] {
        for offset in [super::UNSET_OLD_OFFSET, 1, 2, 3] {
            // Once history has been trimmed, real encoded distances cannot
            // reach before the stream. Exercise normal copies at that base.
            if base != 0 && offset == 3 {
                continue;
            }
            let mut initial = Unpack20::new();
            initial.base_offset = base;
            initial.output.extend_from_slice(b"AB").unwrap();
            let end = base + 12;
            let mut whole = initial.clone();
            whole.copy_match(10, offset, end).unwrap();
            let expected = if offset >= 3 {
                b"AB\0\0\0\0\0\0\0\0\0\0".as_slice()
            } else if offset == 2 {
                b"ABABABABABAB".as_slice()
            } else {
                b"ABBBBBBBBBBB".as_slice()
            };
            assert_eq!(&*whole.output, expected);
            for split in 0..=10 {
                let target = base + 2 + split;
                let mut decoder = initial.clone();
                decoder.copy_match(10, offset, target).unwrap();
                for mut resumed in [decoder.clone(), decoder] {
                    // A no-progress drain must also preserve the decision.
                    resumed.drain_pending_match(target).unwrap();
                    for next in target + 1..=end {
                        resumed.drain_pending_match(next).unwrap();
                    }
                    assert_eq!(
                        &*resumed.output, expected,
                        "base={base}, offset={offset}, split={split}"
                    );
                    assert!(resumed.pending_match.is_none());
                }
            }
        }
    }
}

#[test]
fn encoded_zero_fill_match_survives_member_boundaries() {
    // Two literals followed by a ten-byte match at distance three. It starts
    // before the stream, so the entire match must remain zero-filled.
    let mut table = [0u8; super::TABLE_COUNT];
    table[b'A' as usize] = 2;
    table[b'B' as usize] = 2;
    table[277] = 1; // length slot 7: 7 + 3, no extra bits.
    table[super::MAIN_COUNT + 2] = 1; // offset slot 2: distance 3.
    let tokens = super::encode_table_level_tokens(&table);
    let levels = super::level_code_lengths_for_tokens(&tokens);
    let codes = super::canonical_codes(&levels).unwrap();
    let main = super::canonical_codes(&table[..super::MAIN_COUNT]).unwrap();
    let mut bits = BitWriter::default();
    bits.write_bits(0, 2);
    for len in levels {
        bits.write_bits(u32::from(len), 4);
    }
    for token in tokens {
        let code = codes.get(token.symbol).unwrap();
        bits.write_bits(u32::from(code.code), code.len);
        bits.write_bits(u32::from(token.extra_value), token.extra_bits);
    }
    for symbol in [b'A' as usize, b'B' as usize, 277] {
        let code = main.get(symbol).unwrap();
        bits.write_bits(u32::from(code.code), code.len);
    }
    bits.write_bits(0, 1); // The only offset code.
    let packed = bits.finish();
    let expected = b"AB\0\0\0\0\0\0\0\0\0\0";
    assert_eq!(
        Unpack20::new().decode_member(&packed, 12).unwrap(),
        expected
    );
    // A shorter declared size truncates the output, and the window still
    // holds the whole zero-filled match.
    for split in 3..12 {
        let mut decoder = Unpack20::new();
        let first = decoder.decode_member(&packed, split).unwrap();
        assert_eq!(first, expected[..split], "split={split}");
        assert_eq!(&*decoder.output, expected, "split={split}");
        assert!(decoder.pending_match.is_none());

        let mut decoder = Unpack20::new();
        let mut output = Vec::new();
        decoder
            .decode_member_from_reader(&mut packed.as_slice(), split, &mut output)
            .unwrap();
        assert_eq!(output, expected[..split], "split={split}");
        assert_eq!(&*decoder.output, expected, "split={split}");
    }
}

#[test]
fn a_match_crossing_the_declared_size_truncates_and_keeps_the_overrun() {
    let first = b"repeated tail ".repeat(256);
    let second = b"repeated tail, then a fresh ending".to_vec();
    let mut encoder = Unpack20Encoder::new();
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(&second).unwrap();
    let declared = first.len() - 5;

    let mut from_slice = Unpack20::new();
    assert_eq!(
        from_slice.decode_member(&first_packed, declared).unwrap(),
        first[..declared]
    );
    assert_eq!(
        from_slice
            .decode_member(&second_packed, second.len())
            .unwrap(),
        second
    );

    let mut from_reader = Unpack20::new();
    for (packed, size, expected) in [
        (&first_packed, declared, &first[..declared]),
        (&second_packed, second.len(), &second[..]),
    ] {
        let mut out = Vec::new();
        from_reader
            .decode_member_from_reader(&mut packed.as_slice(), size, &mut out)
            .unwrap();
        assert_eq!(out, expected);
    }
}

#[test]
fn repeat_last_without_a_previous_match_is_a_no_op() {
    let mut lengths = [0u8; super::MAIN_COUNT];
    lengths[0] = 1;
    lengths[256] = 1;
    let mut decoder = Unpack20::new();
    decoder.main = Huffman::from_lengths(&lengths).unwrap();
    decoder.in_block = true;
    decoder.bits.append(&[0b1000_0000]).unwrap(); // Repeat last, then literal zero.

    decoder.decode_until(1, &mut std::io::empty()).unwrap();
    assert_eq!(&*decoder.output, b"\0");
    assert_eq!(decoder.last_length, 0);
}

#[test]
fn old_offset_match_applies_the_long_distance_length_adjustment() {
    let mut main_lengths = [0u8; super::MAIN_COUNT];
    main_lengths[0] = 1;
    main_lengths[257] = 1;
    let mut length_lengths = [0u8; super::LENGTH_COUNT];
    length_lengths[0] = 1;
    let mut decoder = Unpack20::new();
    decoder.main = Huffman::from_lengths(&main_lengths).unwrap();
    decoder.lengths = Huffman::from_lengths(&length_lengths).unwrap();
    decoder.old_offsets[0] = 0x40000;
    decoder.in_block = true;
    decoder.bits.append(&[0b1000_0000]).unwrap(); // Old offset 0, length slot 0.

    decoder.decode_until(1, &mut std::io::empty()).unwrap();
    assert_eq!(&*decoder.output, b"\0");
    assert_eq!(decoder.last_length, 5); // 2 + three distance adjustments.
    assert_eq!(decoder.pending_match, Some((4, 0x40000, true)));
}

#[test]
fn unset_old_offset_match_uses_the_first_dictionary_byte() {
    let mut main_lengths = [0u8; super::MAIN_COUNT];
    main_lengths[0] = 1;
    main_lengths[257] = 1;
    let mut length_lengths = [0u8; super::LENGTH_COUNT];
    length_lengths[0] = 1;
    let mut decoder = Unpack20::new();
    decoder.main = Huffman::from_lengths(&main_lengths).unwrap();
    decoder.lengths = Huffman::from_lengths(&length_lengths).unwrap();
    decoder.in_block = true;
    decoder.bits.append(&[0b1000_0000]).unwrap();

    decoder.decode_until(2, &mut std::io::empty()).unwrap();
    assert_eq!(&*decoder.output, b"\0\0");
    assert_eq!(decoder.last_offset, super::UNSET_OLD_OFFSET);
}

#[test]
fn unset_old_offset_match_after_output_zero_fills_three_bytes_longer() {
    let mut main_lengths = [0u8; super::MAIN_COUNT];
    main_lengths[b'a' as usize] = 1;
    main_lengths[257] = 1;
    let mut length_lengths = [0u8; super::LENGTH_COUNT];
    length_lengths[0] = 1;
    let mut decoder = Unpack20::new();
    decoder.main = Huffman::from_lengths(&main_lengths).unwrap();
    decoder.lengths = Huffman::from_lengths(&length_lengths).unwrap();
    decoder.in_block = true;
    decoder.bits.append(&[0b0100_0000]).unwrap(); // 'a', old offset 0, length slot 0.

    decoder.decode_until(6, &mut std::io::empty()).unwrap();
    assert_eq!(&*decoder.output, b"a\0\0\0\0\0");
    assert_eq!(
        (decoder.last_offset, decoder.last_length),
        (super::UNSET_OLD_OFFSET, 5)
    );
}

#[test]
fn offset_slot_without_extra_bits_decodes_the_first_distance() {
    let mut decoder = Unpack20::new();
    decoder.offsets = Huffman::from_lengths(&[1, 1]).unwrap();
    decoder.bits.append(&[0]).unwrap();
    assert_eq!(decoder.read_offset().unwrap(), 1);
}

#[test]
fn encoder_slot_tables_cover_their_entire_format_ranges() {
    for length in 3..=super::MAX_ENCODER_MATCH_LENGTH {
        let (slot, extra) = super::length_slot_for_match(length).unwrap();
        assert_eq!(super::LENGTH_BASES[slot] + extra + 3, length);
        assert!(extra < 1usize << super::LENGTH_BITS[slot]);
    }
    for offset in 1..=256 {
        let (slot, extra) = super::short_slot_for_match(offset).unwrap();
        assert_eq!(super::SHORT_BASES[slot] + extra + 1, offset);
        assert!(extra < 1usize << super::SHORT_BITS[slot]);
    }
    for slot in 0..super::OFFSET_COUNT {
        for extra in [0, (1usize << super::OFFSET_BITS[slot]) - 1] {
            let offset = super::OFFSET_BASES[slot] + extra + 1;
            let (actual_slot, actual_extra) = super::offset_slot_for_match(offset).unwrap();
            assert_eq!((actual_slot, actual_extra), (slot, extra));
        }
    }
    assert_eq!(
        super::OFFSET_BASES[super::OFFSET_COUNT - 1] + 65536,
        super::MAX_HISTORY
    );

    assert!(super::length_slot_for_match(2).is_err());
    assert!(super::length_slot_for_match(259).is_err());
    assert!(super::offset_slot_for_match(0).is_err());
    assert!(super::offset_slot_for_match(super::MAX_HISTORY + 1).is_err());
    assert!(super::short_slot_for_match(0).is_err());
    assert!(super::short_slot_for_match(257).is_err());

    for offset in [1, 0x40000] {
        let adjustment = super::old_length_adjustment(offset);
        for adjusted in 0..=255 {
            let length = adjusted + 2 + adjustment;
            let (slot, extra) = super::old_length_slot_for_match(length, offset).unwrap();
            assert_eq!(super::LENGTH_BASES[slot] + extra, adjusted);
        }
        assert!(super::old_length_slot_for_match(258 + adjustment, offset).is_err());
    }
}

#[test]
fn generated_huffman_lengths_are_canonical_for_rar20_table_sizes() {
    fn check<const N: usize>() {
        let mut seed = 0x9e37_79b9u32;
        for round in 0..128 {
            let mut frequencies = [0usize; N];
            for frequency in &mut frequencies {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                if !seed.is_multiple_of(5) {
                    *frequency = 1 + (seed as usize % (1 + round * round));
                }
            }
            if round % 2 == 0 {
                frequencies[0] = 1 << 24;
            }
            let lengths = super::huffman::lengths_for_frequency_array(&frequencies, 15);
            assert!(
                super::canonical_codes(&lengths).is_ok(),
                "size {N}, round {round}"
            );
        }
    }
    check::<{ super::MAIN_COUNT }>();
    check::<{ super::OFFSET_COUNT }>();
    check::<{ super::LENGTH_COUNT }>();
}

#[test]
fn decodes_synthetic_audio_block() {
    let packed = synthetic_audio_block(8);
    let mut decoder = Unpack20::new();

    assert_eq!(decoder.decode_member(&packed, 8).unwrap(), vec![0; 8]);
}

#[test]
fn audio_encoder_round_trips_interleaved_pcm_like_payload() {
    let input = interleaved_pcm_like_payload();
    let packed = super::encode_audio_member(&input, 4).unwrap();
    let decoded = unpack20_decode(&packed, input.len()).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn auto_encoder_uses_audio_when_it_beats_lz() {
    let input = interleaved_pcm_like_payload();
    let lz = unpack20_encode(&input).unwrap();
    let auto = super::unpack20_encode_auto(&input).unwrap();
    let decoded = unpack20_decode(&auto, input.len()).unwrap();

    assert!(auto.len() < lz.len());
    assert_eq!(decoded, input);
}

#[test]
fn short_auto_encoded_members_skip_audio_candidates() {
    let input = b"short";
    let packed = super::unpack20_encode_auto(input).unwrap();
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);

    let packed = super::unpack20_encode_auto_with_options(
        input,
        EncodeOptions::default().with_try_audio(false),
    )
    .unwrap();
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);

    let mut always_continue = |_| true;
    let packed = super::unpack20_encode_auto_with_options_and_progress(
        input,
        EncodeOptions::default(),
        &mut always_continue,
    )
    .unwrap();
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_checks_cancellation_after_the_last_symbol() {
    let mut calls = 0;
    let mut cancel_at_end = |_| {
        calls += 1;
        calls == 1
    };
    assert_eq!(
        super::unpack20_encode_auto_with_options_and_progress(
            b"end",
            EncodeOptions::new(0).with_try_audio(false),
            &mut cancel_at_end,
        )
        .unwrap_err(),
        Error::Cancelled
    );
    assert_eq!(calls, 2);
}

#[test]
fn encoder_checks_cancellation_during_refinement() {
    let mut calls = 0;
    let mut cancel_during_refinement = |_| {
        calls += 1;
        calls <= 2
    };
    assert_eq!(
        super::unpack20_encode_auto_with_options_and_progress(
            b"ABCDABCDABCD",
            EncodeOptions::default().with_try_audio(false),
            &mut cancel_during_refinement,
        )
        .unwrap_err(),
        Error::Cancelled
    );
    assert_eq!(calls, 3);
}

#[test]
fn the_optimal_parse_checks_cancellation_before_its_search_and_each_pass() {
    let input = b"ABCDABCDABCD";
    let encode = |stop: usize| {
        let mut reports = Vec::new();
        let result = super::unpack20_encode_auto_with_options_and_progress(
            input,
            EncodeOptions::default()
                .with_try_audio(false)
                .with_optimal_parse(true),
            &mut |at| {
                reports.push(at);
                reports.len() < stop
            },
        );
        (result, reports)
    };
    let (whole, reports) = encode(usize::MAX);
    assert!(whole.is_ok());
    assert_eq!(reports[0], 0);
    // The first pass and the member end there, and a re-parse starts there.
    let at_end = reports.iter().filter(|&&at| at == input.len()).count();
    assert!(at_end > 2, "{reports:?}");
    for stop in 1..=reports.len() {
        let (result, seen) = encode(stop);
        assert_eq!(result, Err(Error::Cancelled), "{stop}");
        assert_eq!(seen, reports[..stop]);
    }
}

#[test]
fn encoder_rejects_matches_beyond_the_configured_distance() {
    let input = b"abcXYabc";
    let mut finder = super::Rar20MatchFinder::new(input.len());
    finder.insert(input, 0);
    assert_eq!(
        super::best_match(
            input,
            5,
            input.len(),
            &super::FreshMatches::Chain(finder),
            EncodeOptions::default().with_max_match_distance(2),
            None,
        ),
        None
    );
}

#[test]
fn missing_literal_code_has_a_nonzero_refinement_cost() {
    let lengths = [0u8; super::TABLE_COUNT];
    let prices = CostModel::new(&lengths);
    assert_eq!(prices.literal_bits(b"x", 0, 1), super::ABSENT_SYMBOL_BITS);
}

#[test]
fn old_offset_ties_prefer_the_shorter_distance() {
    let lengths = [0u8; super::TABLE_COUNT];
    let prices = CostModel::new(&lengths);
    assert!(super::is_better_old_offset_match(
        Some(&prices),
        b"aaa",
        0,
        1,
        3,
        1,
        Some((0, 3, 2)),
    ));
    assert!(!super::is_better_old_offset_match(
        Some(&prices),
        b"aaa",
        0,
        1,
        3,
        3,
        Some((0, 3, 2)),
    ));

    // One extra bit for a longer match can exactly cancel the extra
    // literal it saves. On that score tie, prefer the longer match.
    let mut lengths = [0u8; super::TABLE_COUNT];
    lengths[b'a' as usize] = 1;
    lengths[super::MAIN_COUNT + super::OFFSET_COUNT + 2] = 1;
    let prices = CostModel::new(&lengths);
    let short = super::SelectedMatch::OldOffset {
        index: 0,
        length: 3,
        offset: 1,
    };
    let long = super::SelectedMatch::OldOffset {
        index: 1,
        length: 4,
        offset: 1,
    };
    assert_eq!(
        prices.selected_score(short, b"aaaa", 0),
        prices.selected_score(long, b"aaaa", 0)
    );
    assert!(super::is_better_old_offset_match(
        Some(&prices),
        b"aaaa",
        0,
        1,
        4,
        1,
        Some((0, 3, 1)),
    ));
    assert!(!super::is_better_old_offset_match(
        Some(&prices),
        b"aaaa",
        0,
        0,
        3,
        1,
        Some((1, 4, 1)),
    ));
}

#[test]
fn audio_encoder_rejects_channel_counts_outside_the_format() {
    for channels in [0, 5] {
        assert_eq!(
            super::encode_audio_member(b"audio", channels).unwrap_err(),
            Error::InvalidData("RAR 2.0 audio channel count is invalid")
        );
    }
}

#[test]
fn default_encode_options_match_legacy_entry_points() {
    let input = b"rar20 option plumbing preserves default output ".repeat(128);
    assert_eq!(
        unpack20_encode(&input).unwrap(),
        super::unpack20_encode_with_options(&input, EncodeOptions::default()).unwrap()
    );
    assert_eq!(
        super::unpack20_encode_auto(&input).unwrap(),
        super::unpack20_encode_auto_with_options(&input, EncodeOptions::default()).unwrap()
    );

    let first = b"solid rar20 option seed ".repeat(64);
    let second = b"solid rar20 option seed with suffix ".repeat(32);
    let mut legacy = Unpack20Encoder::new();
    let mut explicit = Unpack20Encoder::with_options(EncodeOptions::default());
    assert_eq!(
        legacy.encode_member(&first).unwrap(),
        explicit.encode_member(&first).unwrap()
    );
    assert_eq!(
        legacy.encode_member(&second).unwrap(),
        explicit.encode_member(&second).unwrap()
    );
}

#[test]
fn direct_option_field_assignment_cannot_exceed_rar20_distance_limit() {
    let mut options = EncodeOptions::new(1);
    options.max_match_distance = super::MAX_ENCODER_MATCH_OFFSET + 1;
    assert_eq!(
        options.constrained().max_match_distance,
        super::MAX_ENCODER_MATCH_OFFSET
    );
    assert_eq!(
        Unpack20Encoder::with_options(options)
            .options
            .max_match_distance,
        super::MAX_ENCODER_MATCH_OFFSET
    );
}

#[test]
fn optimal_parser_skips_an_out_of_format_fresh_match() {
    let start = super::MAX_ENCODER_MATCH_OFFSET + 1;
    let end = start + 5;
    let mut input = vec![b'X'; end];
    input[..5].copy_from_slice(b"abcde");
    input[start..].copy_from_slice(b"abcde");
    let mut options = EncodeOptions::new(1).with_optimal_parse(true);
    options.max_match_distance = start;
    let lengths = [0u8; super::TABLE_COUNT];
    let prices = CostModel::new(&lengths);

    let matches = super::collect_match_lists(&input, start, end, options, &mut || true).unwrap();
    let tokens =
        super::encode_tokens_optimal(&input, start, end, &matches, &prices, &mut || true).unwrap();
    assert_eq!(tokens.len(), 5);
    assert!(tokens
        .iter()
        .all(|token| matches!(token, EncodeToken::Literal(_))));
}

#[test]
fn optimal_parser_covers_a_long_repeat_with_full_length_matches() {
    let input: Vec<u8> = b"abcdefg".iter().cycle().take(64 * 1024).copied().collect();
    let options = EncodeOptions::new(1024).with_optimal_parse(true);
    let lengths = [0u8; super::TABLE_COUNT];
    let prices = CostModel::new(&lengths);

    let matches =
        super::collect_match_lists(&input, 0, input.len(), options, &mut || true).unwrap();
    let tokens =
        super::encode_tokens_optimal(&input, 0, input.len(), &matches, &prices, &mut || true)
            .unwrap();
    let mut decoded = Vec::new();
    for token in &tokens {
        match *token {
            EncodeToken::Literal(byte) => decoded.push(byte),
            EncodeToken::Match { length, offset }
            | EncodeToken::OldOffset { length, offset, .. } => {
                for _ in 0..length {
                    decoded.push(decoded[decoded.len() - offset as usize]);
                }
            }
            ref other => panic!("unexpected token {other:?}"),
        }
    }
    assert_eq!(decoded, input);
    // 7 literals, then 258-byte matches; anything near one token per byte means the parse broke up the run.
    assert!(
        tokens.len() <= 7 + input.len() / 258 + 2,
        "{} tokens",
        tokens.len()
    );
}

#[test]
fn encode_options_can_disable_fresh_lz_matches() {
    let input = b"abcdefabcdefabcdefabcdef";
    let default_tokens = encode_tokens(input, &[], EncodeOptions::default(), None);
    let literalish_tokens = encode_tokens(input, &[], EncodeOptions::new(0), None);

    assert!(default_tokens
        .iter()
        .any(|token| matches!(token, EncodeToken::Match { .. })));
    assert!(!literalish_tokens
        .iter()
        .any(|token| matches!(token, EncodeToken::Match { .. })));
}

#[test]
fn table_level_encoder_uses_rar20_run_symbols() {
    let lengths = [0, 0, 0, 0, 5, 5, 5, 5, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let tokens = super::encode_level_tokens(&lengths);

    assert_eq!(
        tokens,
        vec![
            super::LevelToken::zero_run_short(4),
            super::LevelToken::plain(5),
            super::LevelToken::repeat_previous(3),
            super::LevelToken::plain(7),
            super::LevelToken::zero_run_short(10),
            super::LevelToken::plain(2),
        ]
    );
}

#[test]
fn decodes_back_to_back_fresh_audio_blocks() {
    // No real RAR 2.x encoder we tested emits a mid-stream `audio_block,
    // !keep_tables` transition; reference encoders always either keep the
    // existing audio tables across boundaries or switch out to LZ. The
    // decoder branch that rebuilds `audio_tables` from a freshly-read level
    // table inside an audio sequence is therefore only reachable via a
    // hand-crafted fixture.
    let mut bits = BitWriter::default();
    write_fresh_audio_block(&mut bits, 4, /*emit_end_sentinel=*/ true);
    write_fresh_audio_block(&mut bits, 4, /*emit_end_sentinel=*/ false);
    let packed = bits.finish();

    let mut decoder = Unpack20::new();

    assert_eq!(decoder.decode_member(&packed, 8).unwrap(), vec![0; 8]);
}

#[test]
fn a_member_reads_the_trailing_table_for_the_next_solid_member() {
    let [(_, lz), (_, audio)] = TRAILING_HEADER_BLOCKS;
    for (own, next, next_is_audio) in [(lz, audio, true), (audio, lz, false)] {
        let mut bits = BitWriter::default();
        own(&mut bits, 4, true);
        next(&mut bits, 0, false);
        let packed = bits.finish();

        let mut decoder = Unpack20::new();
        assert_eq!(decoder.decode_member(&packed, 4).unwrap(), vec![0; 4]);
        assert_eq!(decoder.audio_block, next_is_audio);
        // A zero bit is one zero symbol under either table; the member has
        // no header of its own.
        assert_eq!(decoder.decode_member(&[0], 4).unwrap(), vec![0; 4]);
    }
}

#[test]
fn a_complete_rar20_member_passes_when_the_header_after_it_is_cut() {
    for (name, write_block) in TRAILING_HEADER_BLOCKS {
        for packed in members_with_a_cut_trailing_header(write_block) {
            let mut decoder = Unpack20::new();
            assert_eq!(
                decoder.decode_member(&packed, 4).unwrap(),
                vec![0; 4],
                "{name} buffered, cut at {}",
                packed.len()
            );

            let mut decoder = Unpack20::new();
            let mut output = Vec::new();
            decoder
                .decode_member_from_reader(&mut packed.as_slice(), 4, &mut output)
                .unwrap();
            assert_eq!(
                output,
                vec![0; 4],
                "{name} streamed, cut at {}",
                packed.len()
            );
        }
    }
}

#[test]
fn a_solid_follower_after_a_cut_trailing_header_keeps_the_old_tables() {
    for (name, write_block) in TRAILING_HEADER_BLOCKS {
        for packed in members_with_a_cut_trailing_header(write_block) {
            // Under the old tables a zero bit is one zero symbol; a fresh
            // header could not be read from one byte.
            let mut decoder = Unpack20::new();
            decoder.decode_member(&packed, 4).unwrap();
            assert_eq!(
                decoder.decode_member(&[0], 4).unwrap(),
                vec![0; 4],
                "{name} buffered, cut at {}",
                packed.len()
            );

            let mut decoder = Unpack20::new();
            decoder
                .decode_member_from_reader(&mut packed.as_slice(), 4, &mut Vec::new())
                .unwrap();
            let mut output = Vec::new();
            decoder
                .decode_member_from_reader(&mut &[0u8][..], 4, &mut output)
                .unwrap();
            assert_eq!(
                output,
                vec![0; 4],
                "{name} streamed, cut at {}",
                packed.len()
            );
        }
    }
}

#[test]
fn a_cut_trailing_header_still_sets_the_block_kind_and_channels_it_read() {
    let mut bits = BitWriter::default();
    write_fresh_lz_zero_block(&mut bits, 4, true);
    bits.write_bits(0b10, 2); // audio block, do not keep previous tables.
    bits.write_bits(1, 2); // two channels.
    for symbol in 0..LEVEL_COUNT {
        bits.write_bits(if symbol < 16 { 4 } else { 0 }, 4);
    }
    let packed = bits.finish();

    let mut decoder = Unpack20::new();
    assert_eq!(decoder.decode_member(&packed, 4).unwrap(), vec![0; 4]);
    assert!(decoder.audio_block);
    assert_eq!(decoder.channels, 2);
}

#[test]
fn kept_audio_tables_survive_an_lz_block_between_them() {
    // RAR 2.50 writes a member whose blocks go LZ, two-channel audio, LZ,
    // four-channel audio, each keeping the previous tables (issue #360).
    // An LZ block reads 374 lengths, which replace only the start of the
    // 1028-entry old table: the second channel's lengths past 374 survive
    // it, and the next audio block's deltas apply to them, not to zero.
    let text = b"text, not audio. ";
    let samples = 64;
    let mut ch0 = vec![0u8; super::AUDIO_COUNT];
    ch0[0] = 1; // delta 0
    ch0[256] = 1; // end of block
    let mut ch1 = vec![0u8; super::AUDIO_COUNT];
    ch1[200] = 1; // delta 200, at old-table position 457
    ch1[256] = 1; // end of block, at old-table position 513
    let audio_lengths = [ch0, ch1].concat();
    let mut lz_lengths = vec![0u8; super::TABLE_COUNT];
    for symbol in *b"te " {
        lz_lengths[usize::from(symbol)] = 3;
    }
    for symbol in *b"x,noaudi." {
        lz_lengths[usize::from(symbol)] = 4;
    }
    lz_lengths[269] = 4; // end of block

    let member = |keep_last_audio_tables: bool| {
        let mut bits = BitWriter::default();
        let mut old = [0u8; super::OLD_LEVEL_COUNT];
        write_plain_level_block(&mut bits, Some(2), false, &mut old, &audio_lengths);
        write_audio_samples(&mut bits, &audio_lengths, samples, true);
        write_plain_level_block(&mut bits, None, true, &mut old, &lz_lengths);
        let main_codes = super::canonical_codes(&lz_lengths[..super::MAIN_COUNT]).unwrap();
        let symbols = text.iter().map(|&byte| usize::from(byte));
        for symbol in symbols.chain([269]) {
            let code = main_codes.get(symbol).unwrap();
            bits.write_bits(u32::from(code.code), code.len);
        }
        let keep = keep_last_audio_tables;
        write_plain_level_block(&mut bits, Some(2), keep, &mut old, &audio_lengths);
        write_audio_samples(&mut bits, &audio_lengths, samples, false);
        bits.finish()
    };
    let size = 2 * samples + text.len() + 2 * samples;

    let fresh = Unpack20::new().decode_member(&member(false), size).unwrap();
    assert_eq!(&fresh[2 * samples..2 * samples + text.len()], text);
    let kept = Unpack20::new().decode_member(&member(true), size).unwrap();
    assert_eq!(kept, fresh);
}

/// Writes a block header whose code lengths are all coded as plain deltas
/// against `old`, then records them there as the reader does.
fn write_plain_level_block(
    bits: &mut BitWriter,
    audio_channels: Option<usize>,
    keep_tables: bool,
    old: &mut [u8; super::OLD_LEVEL_COUNT],
    lengths: &[u8],
) {
    bits.write_bit(audio_channels.is_some());
    bits.write_bit(keep_tables);
    if let Some(channels) = audio_channels {
        bits.write_bits(channels as u32 - 1, 2);
    }
    if !keep_tables {
        *old = [0; super::OLD_LEVEL_COUNT];
    }
    // Level symbols 0..=15 at four bits each, so each code is its symbol.
    for symbol in 0..LEVEL_COUNT {
        bits.write_bits(if symbol < 16 { 4 } else { 0 }, 4);
    }
    for (old, &len) in old.iter_mut().zip(lengths) {
        bits.write_bits(u32::from(len.wrapping_sub(*old) & 0x0f), 4);
        *old = len;
    }
}

/// Writes `samples` frames of the first coded delta on each channel, then
/// optionally the end-of-block symbol on the first channel.
fn write_audio_samples(bits: &mut BitWriter, lengths: &[u8], samples: usize, end: bool) {
    let codes: Vec<_> = lengths
        .chunks(super::AUDIO_COUNT)
        .map(|table| super::canonical_codes(table).unwrap())
        .collect();
    for _ in 0..samples {
        for channel in &codes {
            let code = channel.iter().take(256).flatten().next().unwrap();
            bits.write_bits(u32::from(code.code), code.len);
        }
    }
    if end {
        let code = codes[0].get(256).unwrap();
        bits.write_bits(u32::from(code.code), code.len);
    }
}

type WriteBlock = fn(&mut BitWriter, usize, bool);

const TRAILING_HEADER_BLOCKS: [(&str, WriteBlock); 2] = [
    ("lz", write_fresh_lz_zero_block),
    ("audio", write_fresh_audio_block),
];

fn members_with_a_cut_trailing_header(write_block: WriteBlock) -> Vec<Vec<u8>> {
    let mut bits = BitWriter::default();
    write_block(&mut bits, 4, true);
    let member_end = bits.finish().len();

    let mut bits = BitWriter::default();
    write_block(&mut bits, 4, true);
    write_block(&mut bits, 0, false);
    let header = bits.finish();
    // The decoder skips a trailing header with fewer than 5 bytes left.
    assert!(member_end + 4 < header.len());
    (member_end + 4..header.len())
        .map(|cut| header[..cut].to_vec())
        .collect()
}

fn write_fresh_lz_zero_block(bits: &mut BitWriter, count: usize, end: bool) {
    let mut table = [0u8; super::TABLE_COUNT];
    table[0] = 1;
    table[269] = 1;
    let level_tokens = super::encode_table_level_tokens(&table);
    let level_lengths = super::level_code_lengths_for_tokens(&level_tokens);
    let level_codes = super::canonical_codes(&level_lengths).unwrap();
    let main_codes = super::canonical_codes(&table[..super::MAIN_COUNT]).unwrap();

    bits.write_bits(0, 2);
    for &len in &level_lengths {
        bits.write_bits(len as u32, 4);
    }
    for token in level_tokens {
        let code = level_codes.get(token.symbol).unwrap();
        bits.write_bits(code.code as u32, code.len);
        bits.write_bits(token.extra_value as u32, token.extra_bits);
    }
    let zero = main_codes.get(0).unwrap();
    for _ in 0..count {
        bits.write_bits(zero.code as u32, zero.len);
    }
    if end {
        let end_code = main_codes.get(269).unwrap();
        bits.write_bits(end_code.code as u32, end_code.len);
    }
}

#[test]
fn decoder_batches_trimming_while_encoder_keeps_only_the_last_window() {
    let first = vec![b'A'; super::MAX_HISTORY / 2 + 64];
    let second = vec![b'B'; super::MAX_HISTORY / 2 + 64];
    let mut encoder = Unpack20Encoder::with_options(EncodeOptions::new(0));
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(&second).unwrap();
    assert_eq!(encoder.history.len(), super::MAX_HISTORY);

    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&first_packed, first.len()).unwrap(),
        first
    );
    assert_eq!(
        decoder.decode_member(&second_packed, second.len()).unwrap(),
        second
    );
    let current = first.len() + second.len();
    assert_eq!(decoder.current_pos(), current);
    assert!(
        (super::MAX_HISTORY..super::MAX_HISTORY + super::HISTORY_TRIM_BATCH)
            .contains(&decoder.output.len())
    );
    assert_eq!(
        decoder.raw_range(current - super::MAX_HISTORY, current),
        encoder.history
    );
}

fn expected_text() -> Vec<u8> {
    b"Hello text not audio.\r\n".repeat(100)
}

fn interleaved_pcm_like_payload() -> Vec<u8> {
    let mut input = Vec::new();
    for sample in 0..8192i16 {
        let left = sample.wrapping_mul(3).wrapping_add(200);
        let right = sample.wrapping_mul(3).wrapping_sub(200);
        input.extend_from_slice(&left.to_le_bytes());
        input.extend_from_slice(&right.to_le_bytes());
    }
    input
}

fn synthetic_audio_block(samples: usize) -> Vec<u8> {
    let mut bits = BitWriter::default();

    bits.write_bits(0b10, 2); // audio block, do not keep previous tables.
    bits.write_bits(0, 2); // one channel.

    for symbol in 0..19 {
        let len = if symbol == 1 || symbol == 18 { 1 } else { 0 };
        bits.write_bits(len, 4);
    }

    bits.write_bit(false); // level symbol 1: audio delta 0 has code length 1.
    bits.write_bit(true); // level symbol 18: 138 zeros.
    bits.write_bits(127, 7);
    bits.write_bit(true); // level symbol 18: 118 zeros.
    bits.write_bits(107, 7);

    for _ in 0..samples {
        bits.write_bit(false); // audio delta 0.
    }

    bits.finish()
}

fn write_fresh_audio_block(bits: &mut BitWriter, samples: usize, emit_end_sentinel: bool) {
    bits.write_bits(0b10, 2); // audio block, do not keep previous tables.
    bits.write_bits(0, 2); // one channel.

    for symbol in 0..19 {
        let len = if symbol == 1 || symbol == 18 { 1 } else { 0 };
        bits.write_bits(len, 4);
    }

    // Audio table: symbol 0 (delta 0) = "0", symbol 256 (block end) = "1".
    bits.write_bit(false); // level symbol 1: audio delta 0 has code length 1.
    bits.write_bit(true); // level symbol 18: 138 zeros (audio symbols 1..=138).
    bits.write_bits(127, 7);
    bits.write_bit(true); // level symbol 18: 117 zeros (audio symbols 139..=255).
    bits.write_bits(106, 7);
    bits.write_bit(false); // level symbol 1: block-end (256) has code length 1.

    for _ in 0..samples {
        bits.write_bit(false); // audio delta 0.
    }
    if emit_end_sentinel {
        bits.write_bit(true); // audio symbol 256: end of audio block.
    }
}

#[test]
fn encoder_emits_rar20_offset_one_matches_for_repeated_bytes() {
    let input = b"A".repeat(1024);
    let packed = unpack20_encode(&input).unwrap();

    assert!(packed.len() < input.len() / 4);
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_emits_rar20_repeat_last_matches_for_regular_streams() {
    let input = b"\x00\x01\x02\x03".repeat(4096);
    let tokens = encode_tokens(&input, &[], EncodeOptions::default(), None);
    let packed = unpack20_encode(&input).unwrap();

    assert!(tokens
        .iter()
        .any(|token| matches!(token, EncodeToken::RepeatLast)));
    assert!(packed.len() < input.len() / 8);
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_emits_rar20_minimum_length_fresh_matches() {
    let input = b"abcabc";
    let tokens = encode_tokens(input, &[], EncodeOptions::default(), None);
    let packed = unpack20_encode(input).unwrap();

    assert!(matches!(
        tokens.as_slice(),
        [
            EncodeToken::Literal(b'a'),
            EncodeToken::Literal(b'b'),
            EncodeToken::Literal(b'c'),
            EncodeToken::Match {
                length: 3,
                offset: 3
            }
        ]
    ));
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_emits_rar20_short_offset_matches() {
    let input = b"abab";
    let tokens = encode_tokens(input, &[], EncodeOptions::default(), None);
    let packed = unpack20_encode(input).unwrap();

    assert!(matches!(
        tokens.as_slice(),
        [
            EncodeToken::Literal(b'a'),
            EncodeToken::Literal(b'b'),
            EncodeToken::ShortOffset { offset: 2 }
        ]
    ));
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_emits_rar20_old_offset_matches() {
    let input = b"abcdabcdXYZXYZwxyzwxyz";
    let tokens = encode_tokens(input, &[], EncodeOptions::default(), None);
    let packed = unpack20_encode(input).unwrap();

    assert!(tokens
        .iter()
        .any(|token| matches!(token, EncodeToken::OldOffset { .. })));
    assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn encoder_finds_rar20_matches_beyond_near_offsets() {
    let phrase = b"long-distance repeated phrase for rar20 match finder.";
    let mut input = Vec::new();
    input.extend_from_slice(phrase);
    input.extend(std::iter::repeat_n(0, 300 * 1024));
    input.extend_from_slice(phrase);
    input.extend_from_slice(phrase);
    let tokens = encode_tokens(&input, &[], EncodeOptions::default(), None);
    let packed = unpack20_encode(&input).unwrap();

    assert!(tokens.iter().any(|token| matches!(
        token,
        EncodeToken::Match { offset, .. } if *offset > 0x40000
    )));
    assert!(packed.len() < input.len());
    let decoded = unpack20_decode(&packed, input.len()).unwrap();
    assert!(
        decoded == input,
        "RAR 2.0 long-distance match round-trip failed"
    );
}

#[test]
fn solid_encoder_emits_rar20_matches_against_previous_member_history() {
    let first = b"solid rar20 shared phrase alpha beta gamma ".repeat(4);
    let second = b"solid rar20 shared phrase alpha beta gamma ".repeat(2);
    let independent = unpack20_encode(&second).unwrap();
    let mut encoder = Unpack20Encoder::new();
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(&second).unwrap();

    assert!(second_packed.len() < independent.len());
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&first_packed, first.len()).unwrap(),
        first
    );
    assert_eq!(
        decoder.decode_member(&second_packed, second.len()).unwrap(),
        second
    );
}

#[test]
fn the_optimal_parse_never_loses_to_the_greedy_one() {
    // Repeated phrases at varying distances with literal noise between
    // them, which is where committing to the first match found costs
    // something: the greedy parse takes a short match that a later, longer
    // one would have covered for free.
    let mut input = Vec::new();
    for round in 0..64u8 {
        input.extend_from_slice(b"the quick brown fox jumps over the lazy dog");
        input.extend_from_slice(&[round, round ^ 0x5a, round.wrapping_mul(31)]);
        input.extend_from_slice(b"over the lazy dog and the quick brown fox");
        input.push(round ^ 0xa5);
    }

    let greedy_options = EncodeOptions::new(256)
        .with_lazy_matching(true)
        .with_lazy_lookahead(2);
    let greedy = super::unpack20_encode_with_options(&input, greedy_options).unwrap();
    let optimal =
        super::unpack20_encode_with_options(&input, greedy_options.with_optimal_parse(true))
            .unwrap();

    assert!(
        optimal.len() <= greedy.len(),
        "optimal {} greedy {}",
        optimal.len(),
        greedy.len()
    );
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&optimal, input.len()).unwrap(),
        input,
        "the optimal parse produced something the decoder disagrees with"
    );
}

#[test]
fn the_optimal_parse_decodes_whatever_it_is_given() {
    // Shapes that stress different corners of the parse: nothing to match,
    // one long run, matches that reach back exactly to the rep offsets, and
    // bytes with no structure at all.
    let mut noise = Vec::new();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..8192 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        noise.push(seed as u8);
    }
    let cases: Vec<Vec<u8>> = vec![
        b"a".to_vec(),
        b"abc".to_vec(),
        vec![0u8; 5000],
        (0u8..=255).cycle().take(4096).collect(),
        b"xyzzy".repeat(700),
        noise,
    ];

    for input in cases {
        let options = EncodeOptions::new(256)
            .with_lazy_matching(true)
            .with_lazy_lookahead(2)
            .with_optimal_parse(true);
        let packed = super::unpack20_encode_with_options(&input, options).unwrap();
        let mut decoder = Unpack20::new();
        assert_eq!(
            decoder.decode_member(&packed, input.len()).unwrap(),
            input,
            "round trip failed for a {} byte member",
            input.len()
        );
    }
}

#[test]
fn solid_encoder_reuses_rar20_tables_at_member_boundary() {
    let first: Vec<_> = (0u8..=255).cycle().take(4096).collect();
    let second = b"short literal member after reused rar20 table boundary\n";
    // The same member started afresh, so with the fixed table sent first.
    let independent = Unpack20Encoder::new().encode_member(second).unwrap();
    let mut encoder = Unpack20Encoder::new();
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(second).unwrap();

    assert!(second_packed.len() < independent.len());
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&first_packed, first.len()).unwrap(),
        first
    );
    assert_eq!(
        decoder.decode_member(&second_packed, second.len()).unwrap(),
        second
    );
}

#[test]
fn solid_encoder_matches_immediately_after_rar20_table_boundary() {
    let phrase = b"rar20 table boundary match phrase with enough bytes ";
    let first = phrase.repeat(128);
    let second = phrase.repeat(8);
    let independent = unpack20_encode(&second).unwrap();
    let mut encoder = Unpack20Encoder::new();
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(&second).unwrap();
    let tokens = encode_tokens(&second, &first, EncodeOptions::default(), None);

    assert!(matches!(tokens.first(), Some(EncodeToken::Match { .. })));
    assert!(second_packed.len() < independent.len());
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&first_packed, first.len()).unwrap(),
        first
    );
    assert_eq!(
        decoder.decode_member(&second_packed, second.len()).unwrap(),
        second
    );
}

#[test]
fn solid_encoder_carries_rar20_history_across_multiple_members() {
    let first = b"rar20 multi member solid seed ".repeat(512);
    let second = b"rar20 multi member solid seed with middle tail ".repeat(128);
    let third = b"with middle tail ".repeat(64);
    let independent = unpack20_encode(&third).unwrap();
    let mut encoder = Unpack20Encoder::new();
    let first_packed = encoder.encode_member(&first).unwrap();
    let second_packed = encoder.encode_member(&second).unwrap();
    let third_packed = encoder.encode_member(&third).unwrap();

    assert!(third_packed.len() < independent.len());
    let mut decoder = Unpack20::new();
    assert_eq!(
        decoder.decode_member(&first_packed, first.len()).unwrap(),
        first
    );
    assert_eq!(
        decoder.decode_member(&second_packed, second.len()).unwrap(),
        second
    );
    assert_eq!(
        decoder.decode_member(&third_packed, third.len()).unwrap(),
        third
    );
}

#[test]
fn decode_member_to_streams_decoded_payload_through_writer_sink() {
    let input = b"abcabcabcabcabcabcabcabcabcabcabcabc";
    let packed = unpack20_encode(input).unwrap();

    let mut decoder = Unpack20::new();
    let mut sink = Vec::new();
    decoder
        .decode_member_to(&packed, input.len(), &mut sink)
        .unwrap();
    assert_eq!(sink, input);

    // The error-mapping closure inside decode_member_to fires when the
    // sink's write_all returns Err — feed it a writer that always fails.
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut decoder = Unpack20::new();
    let err = decoder
        .decode_member_to(&packed, input.len(), &mut FailingWriter)
        .unwrap_err();
    assert_eq!(err, Error::from(std::io::Error::other("disk full")));
}

fn windowed_payload(len: usize) -> Vec<u8> {
    let sources: [&[u8]; 3] = [
        include_bytes!("../../../tests/fixtures/rar15_40/ppmd/binary_64k.bin"),
        include_bytes!("../../../tests/fixtures/rar15_40/ppmd/escape_64k.bin"),
        include_bytes!("../../../tests/fixtures/rar15_40/ppmd/lorem_127k.txt"),
    ];
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = Vec::with_capacity(len);
    let mut round = 0usize;
    while out.len() < len {
        let source = sources[round % sources.len()];
        let offset = (next() % (source.len() - 4096) as u64) as usize;
        out.extend_from_slice(&source[offset..offset + 4096]);
        out.extend((0..1024).map(|_| next() as u8));
        round += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn priced_parses_code_to_the_unpruned_search_bytes() {
    let windowed = windowed_payload(64 * 1024);
    let text = &include_bytes!("../../../tests/fixtures/rar15_40/ppmd/lorem_127k.txt")[..32 * 1024];
    let level = |candidates, optimal| {
        EncodeOptions::new(candidates)
            .with_lazy_matching(true)
            .with_lazy_lookahead(2)
            .with_optimal_parse(optimal)
            .with_try_audio(false)
    };
    let cases = [
        (&windowed[..], level(1024, true)),
        (text, level(1024, true)),
        (&windowed[..], level(256, false)),
        (text, level(256, false)),
    ];
    let fingerprints: Vec<_> = cases
        .iter()
        .map(|&(input, options)| {
            let packed = super::unpack20_encode_with_options(input, options).unwrap();
            assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
            (packed.len(), crate::crc32::crc32(&packed))
        })
        .collect();

    assert_eq!(
        fingerprints,
        [
            (32_358, 1_534_072_347),
            (5_515, 1_502_738_075),
            (32_572, 3_375_507_439),
            (5_945, 2_977_992_424),
        ]
    );
}

#[test]
fn level_ladder_codes_to_the_bytes_it_always_has() {
    let level = |level: u8| {
        EncodeOptions::new([16, 256, 1024][usize::from(level / 2)])
            .with_lazy_matching(true)
            .with_lazy_lookahead(2)
            .with_optimal_parse(level >= 4)
            .with_try_audio(false)
    };
    let text = include_bytes!("../../../tests/fixtures/rar15_40/ppmd/lorem_127k.txt");
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let random: Vec<u8> = (0..160 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let windowed = windowed_payload(192 * 1024);

    let mut fingerprints = Vec::new();
    for level_number in [1, 3, 5] {
        let options = level(level_number);
        for (input, options) in [
            (&text[..], options),
            (&random[..], options),
            (&windowed[..], options.with_max_match_distance(16 * 1024)),
        ] {
            let packed = super::unpack20_encode_with_options(input, options).unwrap();
            assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
            fingerprints.push((packed.len(), crate::crc32::crc32(&packed)));
        }
        for distance in [1024 * 1024, 16 * 1024] {
            let (first, second) = (&text[..64 * 1024], &text[32 * 1024..]);
            let mut encoder =
                Unpack20Encoder::with_options(options.with_max_match_distance(distance));
            let first_packed = encoder.encode_member(first).unwrap();
            let second_packed = encoder.encode_member(second).unwrap();
            let mut decoder = Unpack20::new();
            assert_eq!(
                decoder.decode_member(&first_packed, first.len()).unwrap(),
                first
            );
            assert_eq!(
                decoder.decode_member(&second_packed, second.len()).unwrap(),
                second
            );
            fingerprints.push((second_packed.len(), crate::crc32::crc32(&second_packed)));
        }
    }

    // Per level: text, random, windowed, then the second solid member at a
    // full and a 16 KiB window.
    assert_eq!(
        fingerprints,
        [
            (25_859, 2_641_971_409),
            (164_029, 839_806_478),
            (103_480, 2_967_299_663),
            (21_255, 3_686_877_865),
            (31_358, 4_238_223_832),
            (22_246, 2_253_461_410),
            (164_029, 839_806_478),
            (102_255, 2_444_247_513),
            (16_600, 3_409_808_212),
            (25_963, 4_073_131_303),
            (20_087, 2_779_185_340),
            (164_028, 3_930_170_070),
            (101_648, 3_016_247_063),
            (15_486, 1_553_409_529),
            (25_937, 4_031_144_444),
        ]
    );
}

#[test]
fn shortest_path_levels_code_to_known_bytes() {
    let text = include_bytes!("../../../tests/fixtures/rar15_40/ppmd/lorem_127k.txt");
    let windowed = windowed_payload(192 * 1024);
    let mut fingerprints = Vec::new();
    for extra in [0, 2] {
        let options = EncodeOptions::new(512)
            .with_lazy_matching(true)
            .with_lazy_lookahead(2)
            .with_optimal_parse(true)
            .with_extra_priced_passes(extra)
            .with_try_audio(false);
        for input in [&text[..], &windowed[..]] {
            let packed = super::unpack20_encode_with_options(input, options).unwrap();
            assert_eq!(unpack20_decode(&packed, input.len()).unwrap(), input);
            fingerprints.push((packed.len(), crate::crc32::crc32(&packed)));
        }
    }

    // Levels 4 and 5 as the writer sets them, text then windowed. Captured
    // from master f223f8e0, then moved once the greedy seed read the match
    // lists instead of searching, which gives the first priced pass new tables.
    assert_eq!(
        fingerprints,
        [
            (20_087, 2_779_185_340),
            (88_635, 3_316_369_193),
            (20_040, 4_210_419_601),
            (88_626, 59_302_239),
        ]
    );
}

#[test]
fn a_match_that_copies_the_last_one_becomes_a_repeat() {
    let mut tokens = [
        EncodeToken::Match {
            length: 5,
            offset: 300,
        },
        EncodeToken::Literal(b'x'),
        EncodeToken::OldOffset {
            index: 0,
            length: 5,
            offset: 300,
        },
        EncodeToken::ShortOffset { offset: 4 },
        EncodeToken::ShortOffset { offset: 4 },
        EncodeToken::Match {
            length: 6,
            offset: 4,
        },
    ];
    assert!(super::use_repeats(&mut tokens));
    assert_eq!(
        tokens,
        [
            EncodeToken::Match {
                length: 5,
                offset: 300,
            },
            EncodeToken::Literal(b'x'),
            EncodeToken::RepeatLast,
            EncodeToken::ShortOffset { offset: 4 },
            EncodeToken::RepeatLast,
            EncodeToken::Match {
                length: 6,
                offset: 4,
            },
        ]
    );
}

#[test]
fn the_pre_table_codes_common_levels_shorter() {
    let mut table = [0u8; super::TABLE_COUNT];
    for (symbol, length) in table[..256].iter_mut().enumerate() {
        *length = [8, 8, 8, 9, 10, 11, 12, 13][symbol % 8];
    }
    table[256] = 7;
    let tokens = super::encode_table_level_tokens(&table);
    let lengths = super::level_code_lengths_for_tokens(&tokens);
    let mut used = [false; LEVEL_COUNT];
    for token in &tokens {
        used[token.symbol] = true;
    }
    let flat = level_code_lengths_for_used_symbols(used);
    let bits = |lengths: &[u8; LEVEL_COUNT]| -> usize {
        tokens
            .iter()
            .map(|token| usize::from(lengths[token.symbol]))
            .sum()
    };
    assert!(bits(&lengths) < bits(&flat), "{lengths:?} against {flat:?}");
    let kraft: u32 = lengths
        .iter()
        .filter(|&&len| len != 0)
        .map(|&len| 1u32 << (15 - len))
        .sum();
    assert_eq!(kraft, 1 << 15, "{lengths:?} leaves part of the code unused");
}

/// A search and a priced parse each ask on the way whether to go on, and end
/// there when they are not to.
#[test]
fn a_search_and_a_parse_stop_part_way() {
    let input: Vec<u8> = b"abcdefg"
        .iter()
        .cycle()
        .take(3 * super::POLL_STEP)
        .copied()
        .collect();
    let options = EncodeOptions::new(4).with_optimal_parse(true);
    let lengths = [0u8; super::TABLE_COUNT];
    let prices = CostModel::new(&lengths);
    let end = input.len();

    let mut asked = 0;
    let mut second = || {
        asked += 1;
        asked < 2
    };
    let searched = super::collect_match_lists(&input, 0, end, options, &mut second);
    assert!(matches!(searched, Err(Error::Cancelled)));
    assert_eq!(asked, 2);

    let matches = super::collect_match_lists(&input, 0, end, options, &mut || true).unwrap();
    let mut asked = 0;
    let mut second = || {
        asked += 1;
        asked < 2
    };
    let parsed = super::encode_tokens_optimal(&input, 0, end, &matches, &prices, &mut second);
    assert!(matches!(parsed, Err(Error::Cancelled)));
    assert_eq!(asked, 2);
}
