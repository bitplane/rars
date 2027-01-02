use super::*;
type Unpack15 = Reader15State;
type BitReader = ReaderBits;

/// The options the RAR 1.3 writer uses at its default level.
fn rar13_options() -> EncodeOptions {
    EncodeOptions::new()
        .with_old_distance_tokens(false)
        .with_lazy_matching(false)
}

fn encode_solid_run(members: &[&[u8]], options: EncodeOptions) -> Vec<Vec<u8>> {
    let mut encoder = Unpack15Encoder::with_options(options);
    members
        .iter()
        .map(|member| encoder.encode_member(member).unwrap())
        .collect()
}

fn decode_solid_run(packed: &[Vec<u8>], members: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut decoder = Unpack15::new();
    packed
        .iter()
        .zip(members)
        .map(|(packed, member)| {
            decoder
                .decode_member(packed, member.len(), true)
                .unwrap()
                .into_vec()
        })
        .collect()
}

#[cfg(feature = "write")]
fn long_literal_runs_ladder(format: crate::ArchiveVersion) {
    let noise = crate::test_data::xorshift(20_000, 1);
    let pack = |level| {
        let mut builder = crate::Builder::new(format)
            .solid(true)
            .compression_level(Some(level));
        builder
            .add_bytes(b"noise".to_vec(), noise.clone(), None, None)
            .unwrap();
        let mut packed = Vec::new();
        builder
            .write_to(&mut packed, &crate::WriterResources::default(), None)
            .unwrap();
        packed.len()
    };
    let three = pack(3);
    let four = pack(4);
    assert!(
        four <= three,
        "level 4 packed {four} bytes against level 3's {three}"
    );
}

#[cfg(feature = "write")]
#[test]
fn rar14_long_literal_runs_ladder() {
    long_literal_runs_ladder(crate::ArchiveVersion::Rar14);
}

#[cfg(feature = "write")]
#[test]
fn rar15_long_literal_runs_ladder() {
    long_literal_runs_ladder(crate::ArchiveVersion::Rar15);
}

/// The short-LZ literal run does not survive a member boundary: the decoder
/// clears it for every member, solid or not, so the encoder must too: a member
/// ending mid-run would open the next with a break bit nothing reads.
///
/// This pair is the smallest one that ends a member with the run at two.
#[test]
fn a_member_boundary_clears_the_short_lz_literal_run() {
    let first: Vec<u8> = b"abcdefgh".iter().cycle().take(128).copied().collect();
    let second = vec![0u8; 16];
    let members: Vec<&[u8]> = vec![&first, &second];

    let packed = encode_solid_run(&members, rar13_options());
    let decoded = decode_solid_run(&packed, &members);

    assert_eq!(decoded[0], first);
    assert_eq!(
        decoded[1], second,
        "the second member decoded a bit out of step"
    );
}

/// A decoder handed a solid member first skips the non-solid reset, so
/// whatever it was constructed with is what decodes the member.
#[test]
fn a_first_member_marked_solid_decodes_against_real_tables() {
    let member = b"the quick brown fox jumps over the lazy dog\n".repeat(40);
    let members: Vec<&[u8]> = vec![&member];
    let packed = encode_solid_run(&members, rar13_options());

    let mut fresh = Unpack15::new();
    let solid = fresh.decode_member(&packed[0], member.len(), true).unwrap();
    assert_eq!(solid, member);

    // And it agrees with the same member read as a fresh one.
    let mut other = Unpack15::new();
    let plain = other
        .decode_member(&packed[0], member.len(), false)
        .unwrap();
    assert_eq!(plain, member);
}

/// Several members in a row, with the shapes that move the adaptive state
/// around: a long run, incompressible bytes, a short member and an empty
/// one.
#[test]
fn a_long_solid_run_round_trips() {
    let repetitive = b"solid chain payload ".repeat(500);
    let counted: Vec<u8> = (0..30_000u32)
        .map(|index| (index * 7 % 251) as u8)
        .collect();
    let short = b"tail".to_vec();
    let empty = Vec::new();
    let members: Vec<&[u8]> = vec![&repetitive, &counted, &short, &empty, &repetitive];

    for options in [
        rar13_options(),
        EncodeOptions::new().with_lazy_matching(false),
    ] {
        let packed = encode_solid_run(&members, options);
        let decoded = decode_solid_run(&packed, &members);
        for (index, (got, want)) in decoded.iter().zip(&members).enumerate() {
            assert_eq!(got, want, "member {index} did not survive the solid run");
        }
    }
}

#[test]
fn final_encoder_progress_report_can_cancel() {
    let mut encoder = Unpack15Encoder::new();
    let mut reports = Vec::new();
    let error = encoder
        .encode_member_with_progress(b"nonempty", &mut |position| {
            reports.push(position);
            reports.len() == 1
        })
        .unwrap_err();
    assert_eq!(error, Error::Cancelled);
    assert_eq!(reports, [8, 8]);
}

#[test]
fn literal_only_encoder_exits_stmode_without_literal_runs() {
    let input: Vec<_> = (0..128).map(|index| (index * 73 + 19) as u8).collect();
    let mut encoder =
        Unpack15Encoder::with_options(EncodeOptions::new().with_stmode_literal_runs(false));
    let packed = encoder.encode_literals_only_member(&input);
    assert_eq!(unpack15_decode(&packed, input.len()).unwrap(), input);
}

#[test]
fn default_encoder_round_trips_low_rank_literal_history() {
    let input = vec![b'x'; 4096];
    let mut encoder = Unpack15Encoder::default();
    let packed = encoder.encode_literals_only_member(&input);
    assert_eq!(unpack15_decode(&packed, input.len()).unwrap(), input);
    assert!(encoder.avr_plc <= 0x0dff);
}

#[test]
fn long_match_search_rejects_zero_history_or_distance_budget() {
    let input = b"repeated repeated";
    assert_eq!(find_long_lz(input, 0, 16), None);
    assert_eq!(find_long_lz(input, 9, 0), None);
    let mut buckets = long_lz_buckets(input);
    assert_eq!(
        find_long_lz_with_buckets(input, 9, 0, &mut buckets, 8),
        None
    );
}

#[test]
fn equal_length_match_candidates_keep_nearest_distance() {
    assert_eq!(
        super::find_long_lz(&[0; 24], 11, 11),
        Some(super::LongLz {
            distance: 1,
            length: 13
        })
    );
    let short = b"abcXabcYabcZ";
    assert_eq!(
        find_short_lz(short, 8),
        Some(ShortLz {
            distance: 4,
            length: 3,
        })
    );

    let prefix = b"abcdefghijkl";
    let mut long = Vec::new();
    for suffix in *b"XYZ" {
        long.extend_from_slice(prefix);
        long.push(suffix);
    }
    let mut buckets = long_lz_buckets(&long);
    assert_eq!(
        find_long_lz_with_buckets(&long, 26, 0x7fff, &mut buckets, 64),
        Some(LongLz {
            distance: 13,
            length: 12,
        })
    );
}

#[test]
fn decoder_refuses_literal_past_declared_output_size() {
    let mut decoder = Unpack15::new();
    decoder.target = 0;
    assert_eq!(
        decoder.put_byte(b'x'),
        Err(Error::InvalidData("RAR 1.3 literal exceeds output size"))
    );
}

#[test]
fn number_prefix_search_rejects_unrepresentable_candidates() {
    assert_eq!(
        super::encode_decode_num_prefix(u32::MAX, 4, super::DEC_HF0, super::POS_HF0),
        None
    );
    assert_eq!(
        super::decode_num_bit_cost(256, 2, super::DEC_L1, super::POS_L1),
        None
    );
    assert_eq!(
        super::decode_num_bit_cost(256, 3, super::DEC_L2, super::POS_L2),
        None
    );
}

#[test]
fn decoder_reads_far_short_match_token() {
    let mut encoder = Unpack15Encoder::new();
    encoder.emit_short_lz_code(10);
    emit_decode_num(&mut encoder.bits, 0xff, 2, DEC_L1, POS_L1);
    encoder.emit_short_lz_code(14);
    emit_decode_num(&mut encoder.bits, 0, 3, DEC_L2, POS_L2);
    encoder.bits.write_bits(0, 15);

    let mut decoder = Unpack15::new();
    decoder.bits = BitReader::new(&encoder.bits.finish());
    decoder.target = 0x8000 + 5;
    decoder.output_written = 0x8000;
    decoder.unp_ptr = 0x8000;
    decoder.window[..5].copy_from_slice(b"abcde");
    let mut output = Vec::new();
    decoder.short_lz().unwrap();
    decoder.flush_output(&mut output).unwrap();
    assert_eq!(decoder.buf60, 1);
    assert!(output.is_empty(), "Buf60 toggle emits no match");
    decoder.short_lz().unwrap();
    decoder.flush_output(&mut output).unwrap();
    assert_eq!(output, b"abcde");
    assert_eq!(decoder.token_stats.short_matches, 1);
}

#[test]
fn short_lz_prefix_tables_cover_every_byte_with_each_buf60_state() {
    // RAR13_FORMAT_SPECIFICATION.md §6.13: Buf60 changes one prefix in
    // each table. Completeness must hold for both wire states.
    for (lengths, prefixes, adjusted) in [
        (&super::SHORT_LEN1, &super::SHORT_XOR1, 1),
        (&super::SHORT_LEN2, &super::SHORT_XOR2, 3),
    ] {
        for buf60 in 0..=1 {
            for byte in 0..=u8::MAX {
                assert!(
                    prefixes.iter().enumerate().any(|(index, &prefix)| {
                        let len = if index == adjusted {
                            buf60 + 3
                        } else {
                            lengths[index]
                        };
                        (byte ^ prefix) & (!(0xffu16 >> len) as u8) == 0
                    }),
                    "byte {byte:#04x}, Buf60={buf60}, adjusted prefix={adjusted}"
                );
            }
        }
    }
}

#[test]
fn old_distance_all_ones_length_does_not_toggle_buf60_for_other_codes() {
    // The historical decoder reserves length 257 only for code 10.
    // Current encoders avoid this symbol, but old/crafted streams can
    // carry it with the other old-distance codes (§6.13).
    for code in 11..=13 {
        let mut encoder = Unpack15Encoder::new();
        encoder.emit_short_lz_code(code);
        emit_decode_num(&mut encoder.bits, 0xff, 2, DEC_L1, POS_L1);
        let mut decoder = Unpack15::new();
        decoder.bits = BitReader::new(&encoder.bits.finish());
        decoder.target = 257;
        decoder.unp_ptr = 1;
        decoder.window[0] = b'a';
        decoder.old_dist[(0usize.wrapping_sub(code - 9)) & 3] = 1;
        let mut output = Vec::new();
        decoder.short_lz().unwrap();
        decoder.flush_output(&mut output).unwrap();
        assert_eq!(output, vec![b'a'; 257]);
        assert_eq!(decoder.buf60, 0);
    }
}

#[test]
fn zero_distance_after_window_wrap_retains_historical_zero_fill() {
    let mut decoder = Unpack15::new();
    decoder.first_win_done = true;
    decoder.target = 3;
    let mut output = Vec::new();
    decoder.copy_string(0, 3).unwrap();
    decoder.flush_output(&mut output).unwrap();
    assert_eq!(output, [0; 3]);
}

#[test]
fn decoder_reads_stmode_short_match_token() {
    for length in [3, 4] {
        let mut bits = BitWriter::default();
        emit_decode_num(&mut bits, 0, 5, DEC_HF1, POS_HF1);
        bits.write_bits(0, 1); // ST-mode match rather than exit.
        bits.write_bits(u32::from(length == 4), 1); // Three- or four-byte match.
        emit_decode_num(&mut bits, 0, 5, DEC_HF2, POS_HF2);
        bits.write_bits(1, 5); // Distance one.

        let mut decoder = Unpack15::new();
        decoder.bits = BitReader::new(&bits.finish());
        decoder.st_mode = true;
        decoder.target = 1 + length;
        decoder.output_written = 1;
        decoder.unp_ptr = 1;
        decoder.window[0] = b'A';
        let mut output = Vec::new();
        decoder.huff_decode().unwrap();
        decoder.flush_output(&mut output).unwrap();
        assert_eq!(output, vec![b'A'; length]);
        assert_eq!(decoder.token_stats.st_matches, 1);
    }
}

fn assert_same_state(encoder: &Unpack15Encoder, decoder: &Unpack15, context: &str) {
    macro_rules! same {
        ($($field:ident)+) => {
            $(assert_eq!(encoder.$field, decoder.$field, "{} after {context}", stringify!($field));)+
        };
    }
    same!(ch_set ch_set_a ch_set_b ch_set_c n_to_pl n_to_pl_b n_to_pl_c);
    same!(avr_plc avr_plc_b avr_ln1 avr_ln2 avr_ln3 max_dist3 nhfb nlzb num_huf);
    same!(old_dist old_dist_ptr last_dist last_length);
}

#[test]
fn small_solid_members_leave_the_decoder_where_the_encoder_is() {
    let mut roll = 0x5eed_0a15u32;
    let mut next = |below: u32| {
        roll ^= roll << 13;
        roll ^= roll >> 17;
        roll ^= roll << 5;
        roll % below
    };
    for level in 1..=5 {
        for chain in 0..30 {
            let mut encoder = Unpack15Encoder::with_options(EncodeOptions::for_level(Some(level)));
            let mut decoder = Unpack15::new();
            for member in 0..6 {
                let len = 1 + next(if member % 2 == 0 { 900 } else { 24 }) as usize;
                let seed = next(u32::MAX) | 1;
                let mut data = match next(3) {
                    0 => crate::test_data::half_noise(len, seed, b"small solid members "),
                    1 => crate::test_data::xorshift(len, seed),
                    _ => b"small solid members, "
                        .iter()
                        .cycle()
                        .take(len)
                        .copied()
                        .collect(),
                };
                // End on bytes from earlier on, for a match to finish the member.
                let copied = next(6) as usize;
                if len > 2 * copied {
                    let from = next((len - 2 * copied) as u32) as usize;
                    data.copy_within(from..from + copied, len - copied);
                }
                let context =
                    format!("level {level}, chain {chain}, member {member} of {len} bytes");
                let packed = encoder.encode_member(&data).unwrap();
                let decoded = decoder.decode_member(&packed, len, member > 0).unwrap();
                assert!(decoded == data, "{context} decoded wrong");
                assert_same_state(&encoder, &decoder, &context);
            }
        }
    }
}

/// The second member's first eight literals fill a flags byte, where a decoder
/// that has counted sixteen literals goes into stmode.
#[cfg(feature = "write")]
#[test]
fn a_member_that_ends_in_a_stmode_match_leaves_the_next_one_readable() {
    let mut first = crate::test_data::noise(1, 200);
    first.extend_from_within(100..104);
    let members = [first, b"123456789".to_vec()];
    for format in [crate::ArchiveVersion::Rar14, crate::ArchiveVersion::Rar15] {
        let mut builder = crate::Builder::new(format).solid(true);
        for (index, member) in members.iter().enumerate() {
            builder
                .add_bytes(vec![b'0' + index as u8], member.clone(), None, None)
                .unwrap();
        }
        let archive = crate::Archive::open(builder.to_bytes().unwrap()).unwrap();
        for (index, member) in members.iter().enumerate() {
            let name = [b'0' + index as u8];
            let read = archive.read(archive.get(&name).unwrap().unwrap());
            assert_eq!(read.unwrap(), *member, "{format:?} member {index}");
        }
    }
}
