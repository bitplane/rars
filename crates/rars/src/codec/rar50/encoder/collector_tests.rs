use super::*;

#[test]
fn packed_collector_preserves_frontiers_across_committed_interiors_and_blocks() {
    let mut state = 0x5e91_d742_037b_a6cdu64;
    let mut input = vec![0; 1024 * 1024];
    for byte in &mut input {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    // Two blocks behind a long history, which keeps chains rather than a tree.
    let start = input.len() - 2 * LZ_BLOCK_SIZE;
    input.copy_within(0..LZ_BLOCK_SIZE, start);
    input.copy_within(0..LZ_BLOCK_SIZE / 2, start + LZ_BLOCK_SIZE);
    let allowance = Allowance::default();
    let options = EncodeOptions {
        max_match_distance: 4 * 1024 * 1024,
        max_match_candidates: 128,
        optimal_parse: true,
        ..EncodeOptions::default()
    };
    let mut packed = OptimalCollector::with_allowance(&input, start, options, &allowance).unwrap();
    assert!(matches!(&packed.finder, CollectorFinder::Packed(_)));
    let mut ordinary = OptimalCollector {
        finder: CollectorFinder::Chains(
            member_finder_with_allowance(&input, start, options, &allowance).unwrap(),
        ),
        noise: NoiseScan::with_cells(start),
        journal: None,
        scratch: ParseScratch::new(&allowance),
    };
    for block in [
        start..start + LZ_BLOCK_SIZE,
        start + LZ_BLOCK_SIZE..start + 2 * LZ_BLOCK_SIZE,
    ] {
        let expected = ordinary.collect(&input, block.clone(), options).unwrap();
        let actual = packed.collect(&input, block, options).unwrap();
        assert_eq!(actual.starts.len(), expected.starts.len());
        for (offset, (a, e)) in actual
            .starts
            .windows(2)
            .zip(expected.starts.windows(2))
            .enumerate()
        {
            let actual_runs = &actual.runs[a[0] as usize..a[1] as usize];
            let expected_runs = &expected.runs[e[0] as usize..e[1] as usize];
            assert!(
                actual_runs.iter().copied().eq(expected_runs
                    .iter()
                    .copied()
                    .filter(|&(length, _)| length >= 4)),
                "legal frontier at position {offset}"
            );
        }
    }
    let small =
        OptimalCollector::with_allowance(&input[..1024 * 1024 - 1], start, options, &allowance)
            .unwrap();
    assert!(matches!(&small.finder, CollectorFinder::Chains(_)));
    let short_dictionary = EncodeOptions {
        max_match_distance: 128 * 1024,
        ..options
    };
    // A tail under a quarter of its history, so not a tree; and a window
    // past twice the dictionary, so not the packed index.
    let bounded = OptimalCollector::with_allowance(
        &input,
        input.len() - LZ_BLOCK_SIZE / 4,
        short_dictionary,
        &allowance,
    )
    .unwrap();
    assert!(matches!(&bounded.finder, CollectorFinder::Chains(_)));
}

/// A run at least as long as the history behind it searches a tree, seeded
/// with that history, and the tree then answers what one that had parsed the
/// history itself would: same matches at every position of the run.
#[test]
fn a_seeded_tree_collects_what_a_tree_that_parsed_the_history_does() {
    let mut state = 0x0b5e_55ed_7ee5_1234u64;
    let mut input: Vec<u8> = (0..512 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // Few symbols, so chains and trees both get busy.
            b"abcd"[(state % 4) as usize]
        })
        .collect();
    // Long copies make the parse commit and step over their interiors, which
    // the tree must still hold for the third copy to find the second.
    input.copy_within(0..64 * 1024, 100 * 1024);
    input.copy_within(100 * 1024..164 * 1024, 300 * 1024);
    let options = EncodeOptions {
        max_match_distance: 256 * 1024,
        max_match_candidates: 32,
        optimal_parse: true,
        ..EncodeOptions::default()
    }
    .with_nice_match_length(64);
    let allowance = Allowance::default();
    let start = 256 * 1024;
    assert!(searches_tree(input.len(), 0, options));
    assert!(searches_tree(input.len(), start, options));
    assert!(!searches_tree(start + 1024, start, options));

    let mut seeded = OptimalCollector::with_allowance(&input, start, options, &allowance).unwrap();
    assert!(matches!(&seeded.finder, CollectorFinder::Tree(..)));
    let mut parsed = OptimalCollector::with_allowance(&input, 0, options, &allowance).unwrap();
    for block in (0..start).step_by(LZ_BLOCK_SIZE) {
        parsed
            .collect(&input, block..block + LZ_BLOCK_SIZE, options)
            .unwrap();
    }
    let mut found = 0;
    for block in (start..input.len()).step_by(LZ_BLOCK_SIZE) {
        let block = block..block + LZ_BLOCK_SIZE;
        let expected = parsed.collect(&input, block.clone(), options).unwrap();
        let actual = seeded.collect(&input, block, options).unwrap();
        assert!(actual.starts[..] == expected.starts[..]);
        assert!(actual.runs[..] == expected.runs[..]);
        found += actual.runs.len();
    }
    assert!(found > 0);
}

/// A run's tree handed on to the next run of its member codes that run as
/// the tree it would seed does, for a run whose window starts with the member
/// and one a dictionary in, which takes the tree on again, and a filtered run
/// coded on its own. Noise and long copies cross each seam, and the parse
/// prices more than once.
#[test]
fn a_handed_tree_codes_the_next_run_as_a_seeded_one() {
    const KIB: usize = 1024;
    let run = 256 * KIB;
    let mut state = 0x0b5e_55ed_7ee5_1234u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut input: Vec<u8> = (0..3 * run)
        .map(|_| b"abcd"[(next() % 4) as usize])
        .collect();
    for seam in [run, 2 * run] {
        for byte in &mut input[seam - 20 * KIB..seam + 20 * KIB] {
            *byte = next() as u8;
        }
        input.copy_within(seam - 100 * KIB..seam - 90 * KIB, seam - 5 * KIB);
        input.copy_within(seam - 60 * KIB..seam - 59 * KIB, seam - 300);
        input.copy_within(seam - 80 * KIB..seam - 79 * KIB, seam - 40);
    }
    let options = EncodeOptions {
        max_match_distance: run,
        max_match_candidates: 16,
        optimal_parse: true,
        ..EncodeOptions::default()
    }
    .with_nice_match_length(64)
    .with_parse_passes(2);
    let allowance = Allowance::default();
    let blocks: Vec<(usize, bool)> = (1..=run / LZ_BLOCK_SIZE)
        .map(|block| (block * LZ_BLOCK_SIZE, false))
        .collect();
    let code = |window: &[u8], start: usize, offset: usize, handed: Option<HandedTree>| {
        streaming_blocks_handing_on(
            window,
            start,
            offset,
            handed,
            true,
            &blocks,
            None,
            &BlockCoding::new(0, options, &allowance),
            None,
        )
        .unwrap()
    };
    let seeded = |window: &[u8], start: usize| {
        streaming_blocks_in_window(
            window,
            start,
            &blocks,
            None,
            &BlockCoding::new(0, options, &allowance),
            None,
        )
        .unwrap()
    };
    let same = |a: &Buffer<Buffer<u8>>, b: &Buffer<Buffer<u8>>| {
        a.iter()
            .map(|block| &block[..])
            .eq(b.iter().map(|block| &block[..]))
    };
    let adopted = adopted_trees();
    let (first, handed) = code(&input[..run], 0, 0, None);
    assert!(same(&first, &seeded(&input[..run], 0)));
    let (second, handed) = code(&input[..2 * run], run, 0, handed);
    assert!(same(&second, &seeded(&input[..2 * run], run)));
    let (third, handed) = code(&input[run..], run, run, handed);
    assert!(same(&third, &seeded(&input[run..], run)));
    assert!(handed.is_some());
    assert_eq!(adopted_trees() - adopted, 2);
    // A tree is taken only by the run that starts where its own ended.
    let (_, handed) = code(&input[..run], 0, 0, None);
    let (_, handed) = code(&input[run..], run, run, handed);
    assert!(handed.is_some());
    assert_eq!(adopted_trees() - adopted, 2);
}
