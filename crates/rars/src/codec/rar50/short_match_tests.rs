use super::short_matches::SHORT_BLOCK;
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

fn nearest(input: &[u8], length: usize, reach: usize) -> Vec<usize> {
    let mut last = std::collections::HashMap::new();
    input
        .windows(length)
        .enumerate()
        .map(|(pos, bytes)| {
            let back = last.insert(bytes, pos).map_or(0, |at| pos - at);
            if back <= reach {
                back
            } else {
                0
            }
        })
        .collect()
}

#[test]
fn short_matches_are_real_and_mostly_the_nearest() {
    for symbols in [2, 16, 64, 256] {
        let input = noise(symbols, 20_000, symbols);
        let copies = [
            nearest(&input, 2, TWO_REACH),
            nearest(&input, 3, THREE_REACH),
        ];
        for start in [0, 1, 300, THREE_REACH + 100] {
            let mut finder = ShortMatches::new(&input, start);
            let (mut there, mut found) = ([0usize; 2], [0usize; 2]);
            for pos in start..input.len() - 3 {
                let at = finder.at(&input, pos, word(&input, pos), pos);
                for (kind, (length, reach)) in
                    [(2, TWO_REACH), (3, THREE_REACH)].into_iter().enumerate()
                {
                    let back = at[kind] as usize;
                    let near = copies[kind][pos];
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

/// The bytes `tokens` stand for, after `history`.
fn replay(history: &[u8], tokens: &[EncodeToken]) -> Vec<u8> {
    let mut out = history.to_vec();
    for token in tokens {
        match *token {
            EncodeToken::Literal(byte) => out.push(byte),
            EncodeToken::Match { length, distance } => {
                for _ in 0..length {
                    out.push(out[out.len() - distance]);
                }
            }
            EncodeToken::Filter(_) => unreachable!("a parse writes no filters"),
        }
    }
    out.split_off(history.len())
}

#[test]
fn seed_tokens_can_all_be_coded_and_stand_for_their_block() {
    let mut far = noise(7, 300_000, 256);
    // Matches of four bytes and up, from further back than each length bonus.
    for (at, back) in [(0x2000, 300), (0x5000, 0x4000), (0x46000, 0x45000)] {
        for index in 0..200 {
            let to = at + index * 40;
            let length = 4 + index % 4;
            far.copy_within(to - back..to - back + length, to);
        }
    }
    for data in [
        integers(20_000),
        noise(4, 40_000, 40),
        noise(6, 5_000, 2),
        vec![0; 50_000],
        far,
    ] {
        for (start, end) in [
            (0, data.len()),
            (0, 3),
            (0, 1000),
            (4000, data.len()),
            (4000, 4000 + SHORT_BLOCK),
            (4000, 4000 + SHORT_BLOCK - 1),
        ] {
            if end > data.len() {
                continue;
            }
            let options = EncodeOptions::new(8).with_optimal_parse(true);
            let matches = OptimalCollector::new(&data, start, options)
                .collect(&data, start..end, options)
                .unwrap();
            let mut tokens = Buffer::new(&Allowance::default());
            seed_tokens(&data, start..end, options, &matches, &mut tokens).unwrap();
            assert!(replay(&data[..start], &tokens) == data[start..end]);
            // Counting them codes every match.
            let short = short_tokens(&tokens, DISTANCE_TABLE_SIZE_50);
            if end - start < SHORT_BLOCK {
                assert_eq!(short, [[0; 2]; 2], "a small block takes no short matches");
            }
        }
    }
}

#[test]
fn the_seed_of_a_block_large_enough_takes_short_matches() {
    let options = EncodeOptions::new(8).with_optimal_parse(true);
    let data = [integers(SHORT_BLOCK), noise(4, 100_000, 24)].concat();
    let matches = OptimalCollector::new(&data, 0, options)
        .collect(&data, 0..data.len(), options)
        .unwrap();
    let mut tokens = Buffer::new(&Allowance::default());
    seed_tokens(&data, 0..data.len(), options, &matches, &mut tokens).unwrap();
    let [twos, threes] = short_tokens(&tokens, DISTANCE_TABLE_SIZE_50);
    assert!(
        twos[1] > 100 && threes[0] > 100 && threes[1] > 100,
        "{twos:?} {threes:?}"
    );
}

/// Records that repeat best at a distance no single match shows to be worth
/// changing to.
#[test]
fn the_seed_changes_to_the_distance_records_keep_to() {
    let mut data = Vec::new();
    for index in 0..700u32 {
        data.extend_from_slice(b"abc");
        data.push((index as u8).wrapping_mul(37));
        data.extend_from_slice(b" near same-hash decoy ");
        data.extend_from_slice(&index.to_le_bytes());
    }
    let options = EncodeOptions::new(8).with_optimal_parse(true);
    let matches = OptimalCollector::new(&data, 0, options)
        .collect(&data, 0..data.len(), options)
        .unwrap();
    let mut tokens = Buffer::new(&Allowance::default());
    seed_tokens(&data, 0..data.len(), options, &matches, &mut tokens).unwrap();
    let settled = &tokens[tokens.len() - 400..];
    assert!(
        settled.iter().all(|token| match *token {
            EncodeToken::Match { distance, .. } => distance == 256 * 30,
            _ => true,
        }),
        "{:?}",
        &settled[..8]
    );
}

/// A member is linked a stretch at a time where its caller has not linked it.
#[test]
fn blocks_parse_alike_over_their_own_links_and_the_whole_windows() {
    let mut data = Vec::new();
    for index in 0..60_000u32 {
        data.extend_from_slice(&(index.wrapping_mul(2_654_435_761) >> 21).to_le_bytes());
        data.extend_from_slice([&b"left "[..], b"right ", b"up\n"][index as usize % 3]);
    }
    for (candidates, greedy) in [(4, true), (8, false)] {
        let options = EncodeOptions::new(candidates)
            .with_greedy(greedy)
            .with_lazy_matching(!greedy)
            .with_max_match_distance(100_000);
        let allowance = Allowance::default();
        let links = ChainLinks::build(&data, 0..data.len(), 100_000, &allowance).unwrap();
        for start in [0, 65_536, 262_144] {
            let block = start..start + 65_536;
            let parse = |search| {
                encode_lz_block_in_window(
                    &data,
                    block.clone(),
                    search,
                    0,
                    &[],
                    options,
                    false,
                    None,
                )
                .unwrap()
            };
            assert_eq!(
                parse(MemberSearch::Fresh),
                parse(MemberSearch::Lazy(&links)),
                "greedy {greedy}, from {start}"
            );
        }
    }
}

#[test]
fn a_member_linked_in_stretches_matches_back_into_the_one_before() {
    let mut state = 5u32;
    let half: Vec<u8> = (0..800_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    let data = [&half[..], &half].concat();
    for greedy in [true, false] {
        let options = EncodeOptions::new(8)
            .with_greedy(greedy)
            .with_max_match_distance(1 << 20);
        assert!(data.len() > linked_stretch(options));
        let packed = encode_lz_member_with_options(&data, 0, options).unwrap();
        // The copy costs next to nothing.
        assert!(
            packed.len() < half.len() * 21 / 20,
            "greedy {greedy}: {} bytes",
            packed.len()
        );
    }
}
