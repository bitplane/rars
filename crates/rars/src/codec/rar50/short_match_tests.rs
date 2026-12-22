use super::short_matches::{ShortMatches, THREE_REACH, TWO_REACH};
use super::*;

fn word(input: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap())
}

/// Bytes of `symbols` kinds in no order.
fn noise(seed: u64, len: usize, symbols: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) % symbols) as u8
        })
        .collect()
}

/// Four-byte integers whose top two bytes hardly change, and whose third
/// comes from a few.
fn integers(count: usize) -> Vec<u8> {
    noise(5, count * 2, 256)
        .as_chunks::<2>()
        .0
        .iter()
        .flat_map(|&[low, high]| [low, 0x20 + high % 4, 0x10, 0x40])
        .collect()
}

fn nearest(input: &[u8], pos: usize, length: usize, reach: usize) -> usize {
    (1..=reach.min(pos))
        .find(|&back| input[pos - back..pos - back + length] == input[pos..pos + length])
        .unwrap_or(0)
}

#[test]
fn short_matches_are_real_and_mostly_the_nearest() {
    for symbols in [2, 16, 64, 256] {
        let input = noise(symbols, 20_000, symbols);
        for start in [0, 1, 300, THREE_REACH + 100] {
            let mut finder = ShortMatches::new(&input, start);
            let (mut there, mut found) = ([0usize; 2], [0usize; 2]);
            for pos in start..input.len() - 3 {
                let at = finder.at(&input, pos, word(&input, pos), pos);
                for (kind, (length, reach)) in
                    [(2, TWO_REACH), (3, THREE_REACH)].into_iter().enumerate()
                {
                    let back = at[kind] as usize;
                    let near = nearest(&input, pos, length, reach);
                    there[kind] += usize::from(near != 0);
                    found[kind] += usize::from(back != 0 && back == near);
                    if back != 0 {
                        assert!(back <= reach && back >= near && near != 0);
                        assert_eq!(
                            input[pos - back..pos - back + length],
                            input[pos..pos + length]
                        );
                    }
                }
            }
            for kind in 0..2 {
                assert!(
                    found[kind] * 10 >= there[kind] * 6,
                    "{symbols} symbols from {start}: the nearest {} of {} times",
                    found[kind],
                    there[kind],
                );
            }
        }
    }
}

#[test]
fn short_matches_reach_as_far_as_the_format_codes_them() {
    for (length, reach) in [(2, TWO_REACH), (3, THREE_REACH)] {
        for (back, expected) in [(reach, reach), (reach + 1, 0)] {
            // Zeros between two copies, which nothing else in them matches.
            let mut input = vec![0; back + 16];
            for at in [0, back] {
                input[at..at + length].copy_from_slice(&[7, 8, 9][..length]);
            }
            for start in [0, back] {
                let mut finder = ShortMatches::new(&input, start);
                let mut at = [0; 2];
                for pos in start..=back {
                    at = finder.at(&input, pos, word(&input, pos), pos);
                }
                assert_eq!(at[length - 2] as usize, expected, "{length} from {start}");
            }
        }
    }
    let input = noise(1, 400, 2);
    let mut finder = ShortMatches::new(&input, 300);
    for pos in 300..390 {
        let at = finder.at(&input, pos, word(&input, pos), 3);
        assert!(at.iter().all(|&back| back <= 3));
    }
}

/// What a block finds must not turn on what its window holds before what the
/// block can reach, or on which positions the parse asked after.
#[test]
fn short_matches_are_the_same_in_any_window_and_after_any_step() {
    let input = noise(9, 200_000, 48);
    let start = 60_000;
    let walk = |window: &[u8], start: usize, stepped: bool| {
        let mut finder = ShortMatches::new(window, start);
        (0..window.len() - start - 3)
            .filter(|index| !stepped || index % 4096 < 40)
            .map(|index| {
                let pos = start + index;
                (index, finder.at(window, pos, word(window, pos), 4000))
            })
            .collect::<Vec<_>>()
    };
    let whole = walk(&input, start, false);
    for cut in [1, 4097, start - THREE_REACH] {
        assert_eq!(walk(&input[cut..], start - cut, false), whole, "cut={cut}");
    }
    for (index, at) in walk(&input, start, true) {
        assert_eq!(at, whole[index].1, "index={index}");
    }
}

/// How many matches of two and three bytes at fresh and at remembered
/// distances `tokens` hold.
fn short_tokens(tokens: &[EncodeToken], distance_size: usize) -> [[usize; 2]; 2] {
    let mut state = EncoderMatchState::default();
    let mut counts = [[0; 2]; 2];
    for token in tokens {
        if let EncodeToken::Match { length, distance } = *token {
            let coded = state.encode_match(length, distance, distance_size).unwrap();
            if length < 4 {
                let remembered = !matches!(coded, EncodedMatch::New { .. });
                counts[length - 2][usize::from(remembered)] += 1;
                if !remembered {
                    assert!(distance <= [TWO_REACH, THREE_REACH][length - 2]);
                }
            }
            state.remember(length, distance);
        }
    }
    counts
}

#[test]
fn the_shortest_path_parse_writes_short_matches_that_decode() {
    let options = EncodeOptions::new(8)
        .with_optimal_parse(true)
        .with_parse_passes(2);
    let mut words = Vec::new();
    for pick in noise(3, 12_000, 9) {
        words.extend_from_slice(
            [
                &b"if "[..],
                b"to ",
                b"at",
                b"x1",
                b"of ",
                b", ",
                b"the",
                b"9",
                b"\n",
            ][usize::from(pick)],
        );
    }
    let mut seen = [[0; 2]; 2];
    for (version, distance_size) in [(0, DISTANCE_TABLE_SIZE_50), (1, DISTANCE_TABLE_SIZE_70)] {
        for data in [&integers(10_000), &words, &noise(4, 40_000, 40)] {
            let packed = encode_lz_member_with_options(data, version, options).unwrap();
            assert_eq!(&decode_lz(&packed, version, data.len()).unwrap(), data);

            let mut scratch = ParseScratch::new(&Allowance::default());
            let block = 0..data.len();
            let matches = OptimalCollector::new(data, 0, options)
                .collect(data, block.clone(), options)
                .unwrap();
            let tokens = optimal_tokens_for_matches(
                data,
                block,
                options,
                distance_size,
                &[],
                &matches,
                &mut scratch,
            )
            .unwrap();
            for (sum, count) in seen
                .as_flattened_mut()
                .iter_mut()
                .zip(short_tokens(tokens, distance_size).as_flattened())
            {
                *sum += count;
            }
        }
    }
    assert!(
        seen.as_flattened().iter().all(|&count| count > 100),
        "two and three bytes, at fresh and at remembered distances: {seen:?}"
    );
}

/// In a small block the codes for short matches can cost more than they save.
#[test]
fn a_small_blocks_first_pass_takes_no_short_matches() {
    let options = EncodeOptions::new(8).with_optimal_parse(true);
    for (bytes, expected) in [
        (GUESSED_SHORT_BLOCK - 1, false),
        (GUESSED_SHORT_BLOCK, true),
    ] {
        let data = &integers(GUESSED_SHORT_BLOCK)[..bytes];
        let matches = OptimalCollector::new(data, 0, options)
            .collect(data, 0..bytes, options)
            .unwrap();
        let mut workspace = OptimalWorkspace::new(&Allowance::default());
        let tokens = optimal_tokens_in_workspace(
            data,
            0..bytes,
            options,
            DISTANCE_TABLE_SIZE_50,
            None,
            &matches,
            &mut workspace,
        )
        .unwrap();
        let short = short_tokens(&tokens, DISTANCE_TABLE_SIZE_50);
        assert_eq!(
            short.as_flattened().iter().any(|&count| count > 0),
            expected
        );
    }
}

/// The workspace is charged by the most bits a byte can take, which every
/// code being fifteen bits long gives.
#[test]
fn no_match_costs_more_bits_than_its_bytes_are_charged() {
    let longest = [15u8; MAIN_TABLE_SIZE];
    let prices = TokenPrices {
        lengths: LengthSlices {
            main: &longest,
            distance: &longest[..DISTANCE_TABLE_SIZE_70],
            align: &longest[..ALIGN_TABLE_SIZE],
            length: &longest[..LENGTH_TABLE_SIZE],
        },
    };
    let state = EncoderMatchState {
        reps: [5; 4],
        last_length: 0,
    };
    let farthest = 1usize << 30;
    let options = EncodeOptions::new(8)
        .with_optimal_parse(true)
        .with_max_match_distance(farthest);
    for distance in (0..=30).flat_map(|bits| [(1 << bits) - 1, 1 << bits, (1 << bits) + 1]) {
        for length in 2..=MAX_ENCODER_MATCH_LENGTH {
            if distance == 0 || distance > farthest {
                continue;
            }
            let Ok(bits) = prices.match_cost(&state, length, distance, DISTANCE_TABLE_SIZE_70)
            else {
                continue;
            };
            assert!(
                bits as u64 <= unfiltered_payload_bytes(options, length as u64) * 8,
                "{bits} bits for {length} bytes from {distance} back"
            );
        }
    }
}
