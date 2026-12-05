use super::*;
use std::convert::Infallible;

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

// Reused distances come out as repeat symbols.
fn mixed_tokens(
    rng: &mut Rng,
    count: usize,
    literal_alphabet: usize,
    mut produced: usize,
    farthest: usize,
) -> Vec<EncodeToken> {
    let mut tokens = Vec::with_capacity(count);
    let mut recent = [1usize; 4];
    while tokens.len() < count {
        if produced < 4 || rng.below(3) == 0 {
            tokens.push(EncodeToken::Literal(rng.below(literal_alphabet) as u8));
            produced += 1;
            continue;
        }
        let distance = match rng.below(6) {
            0 => 1,
            1 => 2 + rng.below(14),
            2 => recent[rng.below(4)],
            3 => 16 + rng.below(240),
            _ => 1 + rng.below(produced),
        }
        .min(produced)
        .min(farthest);
        let length = match rng.below(5) {
            0 => 65 + rng.below(400),
            1 => 17 + rng.below(48),
            _ => 2 + rng.below(15),
        }
        .max(2 + length_bonus(distance));
        recent[rng.below(4)] = distance;
        tokens.push(EncodeToken::Match { length, distance });
        produced += length;
    }
    tokens
}

fn model(mut bytes: Vec<u8>, tokens: &[EncodeToken]) -> Vec<u8> {
    for token in tokens {
        match *token {
            EncodeToken::Literal(byte) => bytes.push(byte),
            EncodeToken::Match { length, distance } => {
                for _ in 0..length {
                    bytes.push(bytes[bytes.len() - distance]);
                }
            }
            EncodeToken::Filter(_) => unreachable!(),
        }
    }
    bytes
}

fn streamed(
    decoder: &mut Unpack50Decoder,
    packed: &[u8],
    output_size: usize,
    dictionary: usize,
    solid: bool,
) -> Vec<u8> {
    let mut output = Vec::new();
    decoder
        .decode_member_from_reader_with_dictionary_to_sink(
            &mut &packed[..],
            0,
            output_size,
            dictionary,
            solid,
            |chunk| {
                match chunk {
                    DecodedChunk::Bytes(bytes) => output.extend_from_slice(bytes),
                    DecodedChunk::Repeated { byte, len } => {
                        output.extend(std::iter::repeat_n(byte, len))
                    }
                }
                Ok::<(), Infallible>(())
            },
        )
        .unwrap();
    output
}

#[test]
fn every_symbol_kind_decodes_across_the_edge_of_the_fast_region() {
    // Each prefix ends its block at a different symbol, so every kind of
    // symbol in turn straddles the bytes at the payload's end that only the
    // checked loop reads.
    for (seed, literal_alphabet) in [(1, 256), (2, 26)] {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let tokens = mixed_tokens(&mut rng, 700, literal_alphabet, 0, usize::MAX);
        for count in 560..=700 {
            let tokens = &tokens[..count];
            let expected = model(Vec::new(), tokens);
            let packed = encode_token_block(tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
            assert_eq!(
                decode_lz(&packed, 0, expected.len()).unwrap(),
                expected,
                "buffered, seed={seed}, count={count}"
            );
            assert_eq!(
                streamed(
                    &mut Unpack50Decoder::new(),
                    &packed,
                    expected.len(),
                    DEFAULT_DICTIONARY_SIZE,
                    false
                ),
                expected,
                "streamed, seed={seed}, count={count}"
            );
        }
    }
}

#[test]
fn matches_into_a_solid_predecessor_decode_as_the_model() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ 3);
    let first = mixed_tokens(&mut rng, 3000, 26, 0, usize::MAX);
    let first_bytes = model(Vec::new(), &first);
    let second = mixed_tokens(&mut rng, 3000, 26, first_bytes.len(), usize::MAX);
    let both = model(first_bytes.clone(), &second);
    let second_bytes = &both[first_bytes.len()..];
    let first = encode_token_block(&first, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
    let second = encode_token_block(&second, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
    let dictionary = DEFAULT_DICTIONARY_SIZE;

    let mut buffered = Unpack50Decoder::new();
    for (packed, bytes, solid) in [
        (&first, &first_bytes[..], false),
        (&second, second_bytes, true),
    ] {
        let decoded = buffered
            .decode_member_with_dictionary(
                packed,
                0,
                bytes.len(),
                dictionary,
                solid,
                DecodeMode::Lz,
            )
            .unwrap();
        assert_eq!(decoded, bytes, "buffered, solid={solid}");
    }
    let mut streaming = Unpack50Decoder::new();
    for (packed, bytes, solid) in [
        (&first, &first_bytes[..], false),
        (&second, second_bytes, true),
    ] {
        let decoded = streamed(&mut streaming, packed, bytes.len(), dictionary, solid);
        assert_eq!(decoded, bytes, "streamed, solid={solid}");
    }
}

#[test]
fn matches_across_a_wrapped_ring_decode_as_the_model() {
    // Many times the dictionary and the ring's flush room, so sources wrap.
    let dictionary = 4096;
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ 4);
    let tokens = mixed_tokens(&mut rng, 40_000, 256, 0, dictionary);
    let expected = model(Vec::new(), &tokens);
    assert!(expected.len() > 8 * (dictionary + STREAM_FLUSH_THRESHOLD));
    let packed = encode_token_block(&tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
    assert_eq!(
        streamed(
            &mut Unpack50Decoder::new(),
            &packed,
            expected.len(),
            dictionary,
            false
        ),
        expected
    );
    let buffered = Unpack50Decoder::new()
        .decode_member_with_dictionary(
            &packed,
            0,
            expected.len(),
            dictionary,
            false,
            DecodeMode::Lz,
        )
        .unwrap();
    assert_eq!(buffered, expected);
}

#[test]
fn symbols_handed_back_mid_region_decode_as_the_model() {
    // A filter over bytes with no E8 in them changes nothing, and a match
    // from before the stream's start zero-fills: both leave the region.
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ 5);
    let mut tokens = mixed_tokens(&mut rng, 400, 26, 0, usize::MAX);
    let produced = model(Vec::new(), &tokens).len();
    tokens.push(EncodeToken::Filter(EncodeFilter {
        offset: 0,
        length: 4096,
        filter_type: FilterType::E8,
        channels: 0,
    }));
    tokens.extend(mixed_tokens(&mut rng, 400, 26, produced, usize::MAX));
    let produced = model(
        Vec::new(),
        &tokens
            .iter()
            .copied()
            .filter(|token| !matches!(token, EncodeToken::Filter(_)))
            .collect::<Vec<_>>(),
    )
    .len();
    tokens.push(EncodeToken::Match {
        length: 40,
        distance: produced + 1000,
    });
    tokens.extend(mixed_tokens(&mut rng, 400, 26, produced + 40, usize::MAX));

    let mut expected = Vec::new();
    for token in &tokens {
        match *token {
            EncodeToken::Match { length, distance } if distance > expected.len() => {
                expected.resize(expected.len() + length, 0);
            }
            EncodeToken::Filter(_) => {}
            token => expected = model(expected, &[token]),
        }
    }
    let packed = encode_token_block(&tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
    assert_eq!(decode_lz(&packed, 0, expected.len()).unwrap(), expected);
    assert_eq!(
        streamed(
            &mut Unpack50Decoder::new(),
            &packed,
            expected.len(),
            DEFAULT_DICTIONARY_SIZE,
            false
        ),
        expected
    );
}

// Decode-ahead's workers decode operations through the same fast region,
// and its replay copies them through lanes that stop at each flush.
#[test]
fn every_symbol_kind_decodes_ahead_across_the_edge_of_the_fast_region() {
    for (seed, literal_alphabet) in [(1, 256), (2, 26)] {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let tokens = mixed_tokens(&mut rng, 700, literal_alphabet, 0, usize::MAX);
        for count in 560..=700 {
            let tokens = &tokens[..count];
            let expected = model(Vec::new(), tokens);
            let packed = encode_token_block(tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
            for workers in [1, 7] {
                assert_eq!(
                    streamed(
                        &mut Unpack50Decoder::new().with_decode_workers(workers),
                        &packed,
                        expected.len(),
                        DEFAULT_DICTIONARY_SIZE,
                        false
                    ),
                    expected,
                    "seed={seed}, count={count}, workers={workers}"
                );
            }
        }
    }
}

#[test]
fn replay_through_a_wrapped_ring_matches_the_model_at_one_two_and_many_threads() {
    for dictionary in [4096, DEFAULT_DICTIONARY_SIZE] {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ 6);
        let tokens = mixed_tokens(&mut rng, 40_000, 256, 0, dictionary);
        let expected = model(Vec::new(), &tokens);
        assert!(expected.len() > 8 * STREAM_FLUSH_THRESHOLD);
        let packed = encode_token_block(&tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
        // No workers is one thread; one worker is two, with the calling thread.
        for workers in [0, 1, 7] {
            assert_eq!(
                streamed(
                    &mut Unpack50Decoder::new().with_decode_workers(workers),
                    &packed,
                    expected.len(),
                    dictionary,
                    false
                ),
                expected,
                "dictionary={dictionary}, workers={workers}"
            );
        }
    }
}

#[test]
fn a_list_opening_on_repeats_reads_the_state_the_last_left() {
    // Tests cap a list at 48 operations, so after the first four distances
    // every match is a repeat and later lists open on the incoming state.
    let mut tokens: Vec<EncodeToken> = (0..64u8).map(EncodeToken::Literal).collect();
    let distances = [5, 17, 33, 61];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ 7);
    for index in 0..300 {
        let distance = distances[if index < 4 { index } else { rng.below(4) }];
        tokens.push(EncodeToken::Match {
            length: 2 + index % 7,
            distance,
        });
        tokens.push(EncodeToken::Literal(index as u8));
    }
    let expected = model(Vec::new(), &tokens);
    let packed = encode_token_block(&tokens, 0, DISTANCE_TABLE_SIZE_50, true).unwrap();
    for workers in [0, 1, 7] {
        assert_eq!(
            streamed(
                &mut Unpack50Decoder::new().with_decode_workers(workers),
                &packed,
                expected.len(),
                DEFAULT_DICTIONARY_SIZE,
                false
            ),
            expected,
            "workers={workers}"
        );
    }
}
