use super::super::{resolve, Cut, Links, Son, TreeMatchFinder, WindowIndex, NO_POSITION};
use super::{Chunk, Manner, RunCursor, Split, StretchLinks};
use crate::codec::noise::{NoiseScan, CELL};
use crate::codec::workspace::{Allowance, Buffer};
use std::ops::Range;
use std::sync::atomic::Ordering::Relaxed;

const RUN: usize = 2 * CELL;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Four runs and a bit of what trees find hard to split: a few symbols, runs
/// of zeroes long and short, noise, a period, and copies over the runs' ends.
fn input() -> Vec<u8> {
    let mut rng = Rng(0x5eed_7ee5_0b5e_1234);
    let mut input: Vec<u8> = (0..4 * RUN + 1000)
        .map(|_| b"abcd"[(rng.next() % 4) as usize])
        .collect();
    for (index, chunk) in input[..RUN].chunks_mut(40).enumerate() {
        chunk[..8 + index % 5].fill(0);
    }
    input[RUN - 700..RUN + 900].fill(0);
    input[RUN + 5000..RUN + 5300].fill(0);
    input[RUN + 5400..RUN + 5600].fill(0);
    // The first falls out of a window of two runs while the second passes.
    input[5000..5060].fill(b'x');
    input[2 * RUN + 5020..2 * RUN + 5220].fill(b'x');
    for byte in &mut input[RUN + CELL - 9000..RUN + CELL + 9000] {
        *byte = (rng.next() >> 32) as u8;
    }
    for at in 2 * RUN + 10_000..2 * RUN + 40_000 {
        input[at] = input[at - 911];
    }
    for seam in [2 * RUN, 3 * RUN] {
        input.copy_within(seam - 60_000..seam - 59_000, seam - 300);
    }
    input
}

fn runs(input: &[u8]) -> Vec<Range<usize>> {
    (0..input.len())
        .step_by(RUN)
        .map(|start| start..(start + RUN).min(input.len()))
        .collect()
}

/// What each position of `run` finds on a tree of the run's own.
fn alone(
    input: &[u8],
    run: &Range<usize>,
    reach: usize,
    nice: usize,
    cut: Cut,
) -> Vec<Vec<(u32, u32)>> {
    let base = run.start.saturating_sub(reach);
    let own = &input[base..run.end];
    let start = run.start - base;
    let limit = |pos: usize| (own.len() - pos).min(nice);
    let allowance = Allowance::default();
    let mut tree = TreeMatchFinder::seeded(reach, own, 0..start, limit, cut, &allowance).unwrap();
    let mut noise = NoiseScan::with_cells(start);
    let mut out = Buffer::new(&allowance);
    (start..own.len())
        .map(|pos| {
            out.clear();
            if own.len() - pos >= 4 && !noise.skips(own, pos) {
                tree.matches(own, pos, limit(pos), pos.min(reach), cut, &mut out)
                    .unwrap();
            }
            out.to_vec()
        })
        .collect()
}

/// A chunk of the run of `input` from `start`.
fn part<'a>(
    input: &'a [u8],
    start: usize,
    positions: Range<usize>,
    tail: Range<usize>,
    blocks: Option<&'a [usize]>,
    (reach, nice, cut): (usize, usize, Cut),
) -> Chunk<'a> {
    Chunk {
        input,
        tail,
        positions,
        blocks,
        oldest: start.saturating_sub(reach),
        taken_back: match blocks {
            Some(_) => input.len() + 1 - nice,
            None => usize::MAX,
        },
        cells: start,
        nice,
        max_distance: reach,
        cut,
    }
}

/// Each position a descent from `end` on can reach, with its two children. The
/// slots of the others hold whatever the manner of searching left there.
fn reachable(tree: &TreeMatchFinder, end: usize, reach: usize) -> Vec<(usize, [usize; 2])> {
    let oldest = end.saturating_sub(reach);
    let mut reachable = Vec::new();
    let mut below = Vec::new();
    for head in tree.head.iter() {
        below.push(resolve(end - 1, head.load(Relaxed)));
        while let Some(pos) = below.pop() {
            if pos == NO_POSITION || pos < oldest {
                continue;
            }
            let pair = tree.slot(pos) << 1;
            let children = [pair, pair + 1].map(|index| match &tree.son {
                Links::Wide(son) => son.child(end - 1, pos, index),
                Links::Narrow(son) => son.child(end - 1, pos, index),
            });
            for child in children {
                assert!(child == NO_POSITION || child < pos);
            }
            reachable.push((pos, children));
            below.extend(children);
        }
    }
    reachable
}

/// The shares of each chunk, searched on the pool in any order, find together
/// what one thread finds on a tree seeded for each run, at every position:
/// for chunks and blocks of any length, with links of either kind, whether a
/// run takes up the tree the one before left or puts its history in again,
/// when the tree is counted from a later position in between, and in each
/// manner of searching, which all leave the same tree.
#[test]
fn shares_find_what_one_thread_finds() {
    let input = input();
    let runs = runs(&input);
    let allowance = Allowance::default();
    for (reach, nice, cut, wide) in [
        (RUN, 64, Cut::new(8, 1), false),
        (RUN, 48, Cut::new(12, 2), true),
        (2 * RUN, 300, Cut::new(32, 0), false),
        // A reach that is not a power of two.
        (RUN + 5000, 64, Cut::new(8, 0), false),
    ] {
        let expected: Vec<_> = runs
            .iter()
            .map(|run| alone(&input, run, reach, nice, cut))
            .collect();
        // One descent at a time, then pausing before every node, and only
        // before a few. An impatient descent leaves no trail to follow. The
        // last does without the noise verdicts, as a share does that gives up
        // waiting for them.
        let manners = [
            (None, false, true),
            (Some(0), true, true),
            (Some(30_000), false, false),
        ]
        .map(|(far, trails, judged)| (Manner { far, trails }, judged))
        .into_iter()
        .filter(|(manner, _)| !manner.trails || cut.impatience == 0);
        let layouts = [
            (1, 1, 7 * 1024, false, false),
            (2, 5, 20_000, true, false),
            (8, 16, RUN, false, true),
            (8, 3, 50_000, false, false),
        ];
        let mut trees = [const { None }; 4];
        for ((manner, judged), (layout, (threads, shares, chunk, refill, rebase))) in manners
            .flat_map(|manner| {
                layouts
                    .into_iter()
                    .enumerate()
                    .map(move |layout| (manner, layout))
            })
        {
            crate::parallel::private_pool(threads).install(|| {
                let room = chunk + nice;
                let mut tree = TreeMatchFinder::with_room(reach, room, &allowance).unwrap();
                if wide {
                    tree.widen();
                }
                assert_eq!(matches!(tree.son, Links::Wide(_)), wide);
                // How far on the tree's positions are counted from.
                let mut base = 0;
                let mut held = true;
                for (run, expected) in runs.iter().zip(&expected) {
                    if rebase && run.start > reach {
                        let on = run.start - reach - base;
                        tree.rebase(on, run.start - 1 - base);
                        base += on;
                    }
                    let own = &input[base..run.end];
                    let start = run.start - base;
                    let oldest = start.saturating_sub(reach);
                    let sizes = (reach, nice, cut);
                    let search = |chunk: &Chunk<'_>| {
                        tree.open_chunk(chunk);
                        let mut split = Split::new(chunk, shares, &allowance).unwrap();
                        if !judged {
                            split.verdicts = None;
                        }
                        let found: Vec<_> = (0..split.shares())
                            .map(|_| std::sync::OnceLock::new())
                            .collect();
                        crate::parallel::spread(split.shares(), |share| {
                            let runs = tree.search_share_as(manner, chunk, &split, share, &allowance, &|| false);
                            assert!(found[share].set(runs.unwrap()).is_ok());
                        });
                        let found: Vec<_> =
                            found.into_iter().map(|f| f.into_inner().unwrap()).collect();
                        (split, found)
                    };
                    let mut tail = if start == 0 {
                        0..0
                    } else {
                        start + 1 - nice..start
                    };
                    if refill || !held {
                        tree.forget();
                        for from in (oldest..start).step_by(chunk) {
                            let positions = from..(from + chunk).min(start);
                            search(&part(own, start, positions, from..from, None, sizes));
                        }
                        tail = start..start;
                    }
                    held = own.len() - start >= nice;
                    let mut from = start;
                    while from < own.len() {
                        let mut to = (from + chunk).min(own.len());
                        if own.len() - to < nice {
                            to = own.len();
                        }
                        let ends: Vec<usize> = (from..to)
                            .step_by(6000)
                            .map(|at| (at + 6000).min(to))
                            .collect();
                        let first = std::mem::replace(&mut tail, to..to);
                        let first = if first.is_empty() { from..from } else { first };
                        let chunk = part(own, start, from..to, first, Some(&ends), sizes);
                        let (split, found) = search(&chunk);
                        let mut at = from;
                        for (block, &end) in ends.iter().enumerate() {
                            let mut cursors: Vec<RunCursor> =
                                found.iter().map(|share| share.block(block)).collect();
                            let counted: usize =
                                found.iter().map(|share| share.count_in(block)).sum();
                            let mut taken = 0;
                            for pos in at..end {
                                let (share, count) = split.found(pos - from);
                                let runs = match count {
                                    0 => &[][..],
                                    _ => found[share].take(&mut cursors[share], count),
                                };
                                taken += count;
                                assert_eq!(
                                    runs,
                                    &expected[pos - start][..],
                                    "position {}, reach {reach}, {cut:?}, {manner:?}, {shares} shares, \
                                     chunks of {} at {threads} threads",
                                    base + pos,
                                    chunk.positions.len()
                                );
                            }
                            assert_eq!(taken, counted);
                            at = end;
                        }
                        from = to;
                    }
                }
                let left = reachable(&tree, input.len() - base, reach);
                let expected = trees[layout].get_or_insert(left.clone());
                assert!(
                    left == *expected,
                    "{cut:?} leaves another tree {manner:?} at {threads} threads"
                );
            });
        }
    }
}

/// What an index of stretches answered at a position can be worked out from
/// its links once it has moved on, for chunks and runs of any length, with
/// slots that stretches share, and when positions are counted from a later
/// one in between.
#[test]
fn stretch_links_say_what_the_index_held() {
    const SPAN: usize = 100;
    const AHEAD: usize = 8;
    let mut rng = Rng(77);
    let mut input: Vec<u8> = (0..40_000)
        .map(|_| b"ab"[(rng.next() % 2) as usize])
        .collect();
    for at in (9_000..38_000).step_by(1_700) {
        let from = (rng.next() % (at as u64 - 1_000)) as usize;
        input.copy_within(from..from + 900, at);
    }
    let allowance = Allowance::default();
    // Small enough for stretches to lose their slots to each other.
    let window = 8 * 1024;
    let mut links = StretchLinks::with_allowance(window, SPAN, &allowance).unwrap();
    let mut base = 0;
    let (mut found, mut ahead_found) = (0, 0);
    for start in (0..input.len()).step_by(10_000) {
        let end = start + 10_000;
        if start == 20_000 {
            links.rebase(start - window);
            base = start - window;
        }
        let own = &input[base..end];
        let oldest = (start - base).saturating_sub(window);
        let mut index = WindowIndex::with_allowance(window, SPAN, &allowance).unwrap();
        for pos in oldest..start - base {
            index.insert(own, pos);
        }
        for from in (start - base..own.len()).step_by(3_000) {
            let to = (from + 3_000).min(own.len());
            let chunk = links
                .link(own, from..to, oldest, AHEAD, &allowance)
                .unwrap();
            let link = |pos: usize| match chunk[pos - from] {
                StretchLinks::NONE => NO_POSITION,
                link if (link as usize) < oldest => NO_POSITION,
                link => link as usize,
            };
            for pos in from..to {
                let expected = match index.insert(own, pos) {
                    NO_POSITION => NO_POSITION,
                    previous if previous < oldest => NO_POSITION,
                    previous => previous,
                };
                assert_eq!(link(pos), expected, "position {pos}");
                found += usize::from(expected != NO_POSITION);
                let mut expected = [0; AHEAD];
                index.distances_ahead(own, pos, &mut expected);
                for (step, expected) in (1..).zip(expected) {
                    let start = pos + step;
                    if start + SPAN > own.len() {
                        assert_eq!(expected, NO_POSITION);
                        continue;
                    }
                    let mut copy = link(start);
                    while copy != NO_POSITION && copy > pos {
                        copy = link(copy);
                    }
                    let distance = if copy < pos {
                        start - copy
                    } else {
                        NO_POSITION
                    };
                    assert_eq!(distance, expected, "{step} ahead of position {pos}");
                    ahead_found += usize::from(expected != NO_POSITION);
                }
            }
        }
    }
    assert!(
        found > 5_000 && ahead_found > 5_000,
        "{found}, {ahead_found}"
    );
    assert_eq!(resolve(5, super::NO_LINK), NO_POSITION);
}
