use super::*;

fn runs_of(bytes: &[bool]) -> Vec<Range<u64>> {
    let mut at = 0;
    let runs = bytes.chunk_by(|one, next| one == next).map(|run| {
        at += run.len();
        (run[0], (at - run.len()) as u64..at as u64)
    });
    runs.filter(|(is_in, _)| *is_in)
        .map(|(_, run)| run)
        .collect()
}

#[test]
fn a_range_set_has_the_bytes_put_in_and_not_taken_out() {
    const LEN: usize = 12;
    let mut random = 1u64;
    let mut below = |bound: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 11) as usize % bound
    };
    let (mut set, mut bytes) = (RangeSet::default(), [false; LEN]);
    for _ in 0..2000 {
        let start = below(LEN);
        let end = start + 1 + below((LEN - start).min(4));
        let range = start as u64..end as u64;
        let is_put_in = below(2) == 0;
        bytes[start..end].fill(is_put_in);
        match is_put_in {
            true => set.insert(range),
            false => set.remove(range),
        }

        assert_eq!(set.ranges(), runs_of(&bytes));
        for start in 0..LEN {
            for end in start + 1..=LEN {
                let range = start as u64..end as u64;
                let mut within = [false; LEN];
                within[start..end].copy_from_slice(&bytes[start..end]);
                assert_eq!(set.overlapping(&range), runs_of(&within));
                assert_eq!(set.overlaps(&range), within.contains(&true));
                assert_eq!(set.covers(range), !bytes[start..end].contains(&false));
            }
        }
    }
}
