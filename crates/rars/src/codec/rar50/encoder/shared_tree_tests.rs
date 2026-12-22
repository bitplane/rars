use super::*;

const KIB: usize = 1024;
const RUN: usize = 256 * KIB;

fn rng(mut state: u64) -> impl FnMut() -> u64 {
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

/// `len` bytes of a few symbols, with copies over the runs' ends, zeroes, and
/// noise that starts and ends inside runs.
fn input(len: usize, seed: u64) -> Vec<u8> {
    let mut next = rng(seed);
    let mut input: Vec<u8> = (0..len)
        .map(|_| b"abcdefgh"[(next() % 8) as usize])
        .collect();
    for seam in (RUN..len).step_by(RUN) {
        input.copy_within(seam - 60 * KIB..seam - 55 * KIB, seam - 300);
        input[seam - 9000..seam - 3000].fill(0);
        for byte in &mut input[seam - 150 * KIB..seam - 80 * KIB] {
            *byte = (next() >> 32) as u8;
        }
    }
    input
}

fn options() -> EncodeOptions {
    EncodeOptions {
        max_match_distance: RUN,
        max_match_candidates: 8,
        optimal_parse: true,
        ..EncodeOptions::default()
    }
    .with_nice_match_length(64)
    .with_parse_passes(2)
    .with_tree_impatience(1)
}

fn blocks(len: usize) -> Vec<(usize, bool)> {
    let count = len.div_ceil(60 * KIB);
    (1..=count)
        .map(|block| ((block * 60 * KIB).min(len), false))
        .collect()
}

fn bytes(blocks: &Buffer<Buffer<u8>>) -> Vec<Vec<u8>> {
    blocks.iter().map(|block| block.to_vec()).collect()
}

/// Runs of two windows code on one tree what each codes on its own, however
/// many threads there are, with the tree handed on from the runs before, and
/// where a run starts off the grid of noise cells the one before counted.
fn code_as_they_do_alone(options: EncodeOptions) {
    let allowance = Allowance::default();
    let coding = BlockCoding::new(0, options, &allowance);
    // The second window's runs are cut off the grid.
    let windows = [input(5 * RUN + 9000, 1), input(3 * RUN, 2)];
    let cuts: [&[usize]; 2] = [
        &[0, RUN, 2 * RUN, 3 * RUN, 4 * RUN, 5 * RUN + 9000],
        &[0, RUN + 777, 2 * RUN + 1001, 3 * RUN],
    ];
    let mut ranges = Vec::new();
    for (window, cuts) in cuts.iter().enumerate() {
        for cut in cuts.windows(2) {
            ranges.push((window, cut[0]..cut[1], blocks(cut[1] - cut[0])));
        }
    }
    let alone: Vec<_> = ranges
        .iter()
        .map(|(window, range, blocks)| {
            let window = &windows[*window][..range.end];
            bytes(
                &streaming_blocks_in_window(window, range.start, blocks, None, &coding, None)
                    .unwrap(),
            )
        })
        .collect();
    for threads in [1, 2, 8] {
        crate::parallel::private_pool(threads).install(|| {
            // The first group ends inside the first window, and the next
            // counts its positions from later on in it.
            let mut coded = Vec::new();
            let mut handed = None;
            let adopted = adopted_trees();
            for group in [0..3, 3..ranges.len()] {
                let from = ranges[group.start].1.start;
                let from = from.saturating_sub(options.max_match_distance);
                let runs: Vec<_> = group
                    .clone()
                    .map(|index| {
                        let (window, range, blocks) = &ranges[index];
                        let from = if *window == 0 { from } else { 0 };
                        TreeRun {
                            window: &windows[*window][from..],
                            range: range.start - from..range.end - from,
                            offset: from,
                            follows: index > group.start && ranges[index - 1].0 == *window,
                            blocks,
                            records: None,
                        }
                    })
                    .collect();
                let done = AtomicUsize::new(0);
                let (blocks, tree) = code_runs_on_shared_tree(
                    &runs,
                    handed.take(),
                    true,
                    least_shared_matches(),
                    &coding,
                    &|bytes| {
                        done.fetch_add(bytes, Ordering::Relaxed);
                        true
                    },
                    &|| false,
                )
                .unwrap();
                let len: usize = runs.iter().map(|run| run.range.len()).sum();
                assert_eq!(done.into_inner(), len);
                handed = tree;
                coded.extend(blocks.iter().map(bytes));
            }
            assert!(handed.is_some());
            assert_eq!(adopted_trees() - adopted, 1);
            assert!(coded == alone, "{threads} threads changed a run");
        });
    }
}

#[test]
fn runs_on_one_tree_code_as_they_do_alone() {
    code_as_they_do_alone(options());
}

/// A window and a cut deep enough for shares to take descents in turns and to
/// follow the trail of the one before.
#[test]
fn deep_runs_on_one_tree_code_as_they_do_alone() {
    let options = EncodeOptions {
        max_match_distance: 16 * KIB * KIB,
        max_match_candidates: 128,
        ..options()
    };
    code_as_they_do_alone(options.with_nice_match_length(512).with_tree_impatience(0));
}

/// What a shared tree and its matches are charged for holds them on data
/// whose positions each find as many runs as they can, in blocks of any
/// length, and a refused allocation or a caller that says stop ends the runs
/// with an error.
#[test]
fn a_shared_tree_keeps_to_its_charge() {
    let mut next = rng(3);
    let mut window: Vec<u8> = (0..5 * MAX_LZ_BLOCK_SIZE / 2)
        .map(|_| (next() >> 40) as u8 & 1)
        .collect();
    // Literals, which take a token each.
    for byte in &mut window[3 * MAX_LZ_BLOCK_SIZE / 2..2 * MAX_LZ_BLOCK_SIZE] {
        *byte = (next() >> 40) as u8 & 63;
    }
    let options = options().with_max_match_distance(MAX_LZ_BLOCK_SIZE);
    let half = MAX_LZ_BLOCK_SIZE / 2;
    let layouts = [
        vec![(2 * half, false), (3 * half, false), (5 * half, false)],
        (1..=5 * half / LZ_BLOCK_SIZE)
            .map(|block| (block * LZ_BLOCK_SIZE, false))
            .collect(),
    ];
    crate::parallel::private_pool(8).install(|| {
        for blocks in &layouts {
            let run = |allowance: &Allowance, stop: usize| {
                let done = AtomicUsize::new(0);
                code_runs_on_shared_tree(
                    &[TreeRun {
                        window: &window,
                        range: 0..window.len(),
                        offset: 0,
                        follows: false,
                        blocks,
                        records: None,
                    }],
                    None,
                    false,
                    least_shared_matches(),
                    &BlockCoding::new(0, options, allowance),
                    &|bytes| done.fetch_add(bytes, Ordering::Relaxed) + bytes < stop,
                    &|| false,
                )
                .map(|(blocks, _)| blocks.iter().map(bytes).collect::<Vec<_>>())
            };
            let expected = run(&Allowance::default(), usize::MAX).unwrap();
            // Beside them are the packed blocks.
            let charge = shared_tree_bytes(options, window.len())
                + least_shared_matches()
                + window.len() as u64;
            let limited = Allowance::limited(charge);
            assert!(run(&limited, usize::MAX).unwrap() == expected);
            assert_eq!(limited.used(), 0);
            let short = Allowance::limited(charge / 8);
            assert!(matches!(
                run(&short, usize::MAX),
                Err(Error::WorkspaceLimitExceeded(_))
            ));
            assert_eq!(short.used(), 0);
            assert!(matches!(
                run(&Allowance::default(), window.len() / 2),
                Err(Error::Cancelled)
            ));
        }
    });
}

/// A caller that says stop while the first chunk is searched is heeded before
/// the search ends: every share asks once more at most, no block is coded, and
/// nothing stays charged.
#[test]
fn shares_stop_inside_their_search() {
    let window = input(CHUNK, 4);
    let blocks = blocks(window.len());
    for threads in [1, 2, 8] {
        crate::parallel::private_pool(threads).install(|| {
            const LAST: usize = 3;
            let allowance = Allowance::limited(u64::MAX);
            let asked = AtomicUsize::new(0);
            let coded = code_runs_on_shared_tree(
                &[TreeRun {
                    window: &window,
                    range: 0..window.len(),
                    offset: 0,
                    follows: false,
                    blocks: &blocks,
                    records: None,
                }],
                None,
                true,
                least_shared_matches(),
                &BlockCoding::new(0, options(), &allowance),
                &|_| panic!("a block was coded"),
                &|| asked.fetch_add(1, Ordering::Relaxed) >= LAST,
            );
            assert!(matches!(coded, Err(Error::Cancelled)));
            let asked = asked.into_inner();
            assert!(asked > LAST);
            assert!(asked <= LAST + threads * SHARES_PER_THREAD, "{asked}");
            assert_eq!(allowance.used(), 0);
        });
    }
}
