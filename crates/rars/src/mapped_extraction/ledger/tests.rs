use super::*;

// Too big for the journal to queue, so room is reserved for it first.
const LARGE: usize = 40 << 10;

struct Volume {
    root: crate::scratch::Scratch,
    ledger: Ledger,
}

impl Volume {
    fn new(case: &str) -> Self {
        let root = crate::scratch::case(case);
        let (ledger, records) = open(&root);
        assert!(records.is_empty());
        Self { root, ledger }
    }

    fn restart(&mut self) {
        self.ledger.close().unwrap();
        let (ledger, records) = open(&self.root);
        self.ledger = ledger;
        self.ledger.replay(records);
    }

    fn journal(&mut self, start: u64, bytes: &[u8], origin: Origin) {
        let slot = self.ledger.journal_or_reserve(start, bytes, origin);
        if let Some(slot) = slot.unwrap() {
            let recorded = slot.write_bytes(bytes).unwrap();
            self.ledger.landed(recorded, origin);
        }
    }

    fn place(&mut self, range: Range<u64>) {
        self.ledger.placed(range, 0, |_| Some(0)).unwrap();
    }

    // Every byte of `range`, as the length of each run of one value and that value.
    fn read(&mut self, range: Range<u64>) -> Vec<(usize, u8)> {
        let mut bytes = vec![0xaa; (range.end - range.start) as usize];
        self.ledger.read(range, &mut bytes).unwrap();
        let runs = bytes.chunk_by(|one, next| one == next);
        runs.map(|run| (run.len(), run[0])).collect()
    }

    fn received(&self) -> Vec<(u64, u64)> {
        pairs(self.ledger.received())
    }

    fn held(&self) -> Vec<(u64, u64)> {
        pairs(self.ledger.held().ranges())
    }

    fn journaled(&self) -> Vec<(u64, u64)> {
        pairs(self.ledger.journaled(&(0..u64::MAX)))
    }

    fn parked(&self) -> Vec<(u64, u64)> {
        pairs(self.ledger.parked(&(0..u64::MAX)))
    }

    fn has_spill(&self) -> bool {
        self.root.join("volume.spill").exists()
    }
}

fn pairs(ranges: Vec<Range<u64>>) -> Vec<(u64, u64)> {
    let pairs = ranges.into_iter().map(|range| (range.start, range.end));
    pairs.collect()
}

fn open(root: &Path) -> (Ledger, Vec<(u64, Record)>) {
    Ledger::open(&root.join("volume.journal"), root.join("volume.spill")).unwrap()
}

#[test]
fn held_bytes_are_read_before_journaled_ones_until_a_write_replaces_them() {
    let mut volume = Volume::new("ledger-reads");
    volume.journal(0, &[1; 100], Origin::Written);
    volume.ledger.hold(50, &[2; 100]);

    assert_eq!(volume.read(0..200), [(50, 1), (100, 2), (50, 0)]);
    assert_eq!(volume.ledger.readable_run(0, 200), Some(0..150));
    assert_eq!(volume.ledger.readable_run(60, 90), Some(60..90));
    assert_eq!(volume.ledger.readable_run(150, 200), None);
    assert_eq!(volume.received(), [(0, 100)]);

    volume.journal(80, &[3; 40], Origin::Written);

    assert_eq!(volume.read(0..150), [(50, 1), (30, 2), (40, 3), (30, 2)]);
    assert_eq!(volume.held(), [(50, 80), (120, 150)]);
    assert_eq!(volume.received(), [(0, 120)]);
}

#[test]
fn of_two_records_of_the_same_bytes_the_later_reserved_wins_whichever_lands_first() {
    let mut volume = Volume::new("ledger-record-order");
    let mut reserve = |byte| {
        let bytes = [byte; LARGE];
        let slot = volume.ledger.journal_or_reserve(0, &bytes, Origin::Written);
        slot.unwrap().unwrap().write_bytes(&bytes).unwrap()
    };
    let (earlier, later) = (reserve(1), reserve(2));

    volume.ledger.landed(later, Origin::Written);
    volume.ledger.landed(earlier, Origin::Written);

    let len = LARGE as u64;
    assert_eq!(volume.read(0..len), [(LARGE, 2)]);
    volume.restart();
    assert_eq!(volume.read(0..len), [(LARGE, 2)]);
}

#[test]
fn a_write_to_an_output_replaces_only_what_was_there_when_it_began() {
    let mut volume = Volume::new("ledger-replaced");
    volume.journal(0, &[1; 100], Origin::Written);
    volume.ledger.hold(100, &[1; 100]);
    let before = volume.ledger.before();
    volume.journal(20, &[2; 20], Origin::Written);
    volume.ledger.hold(120, &[2; 20]);

    volume.place(10..190);
    volume.ledger.replaced(&(10..190), &before);

    assert_eq!(volume.journaled(), [(0, 10), (20, 40)]);
    assert_eq!(volume.held(), [(120, 140), (190, 200)]);
    assert_eq!(volume.received(), [(0, 190)]);

    volume.ledger.forget_placed(&(0..200));
    assert_eq!(volume.received(), [(0, 10), (20, 40)]);
}

#[test]
fn a_copy_lets_go_only_of_what_it_took() {
    let mut volume = Volume::new("ledger-copied");
    let taken = volume.ledger.hold(0, &[1; 100]);
    let before = volume.ledger.before();
    let newer = volume.ledger.hold(40, &[2; 20]);
    assert_eq!(
        volume.ledger.held_pieces(0..120),
        [
            (0..40, Some(taken)),
            (40..60, Some(newer)),
            (60..100, Some(taken)),
            (100..120, None)
        ]
    );

    volume.ledger.copied(&(0..100), taken, &before);

    assert_eq!(volume.held(), [(40, 60)]);
    assert_eq!(volume.read(40..60), [(20, 2)]);
}

#[test]
fn held_bytes_go_in_the_journal_only_while_all_of_them_are_still_held() {
    let mut volume = Volume::new("ledger-kept");
    let serial = volume.ledger.hold(0, &[1; 100]);
    volume.ledger.hold(200, &[2; 100]);
    volume.ledger.hold(50, &[3; 10]);

    volume.journal(0, &[1; 100], Origin::Held(serial));
    assert!(volume.received().is_empty());

    volume.ledger.keep_held();
    assert_eq!(volume.ledger.memory(), 0);
    volume.restart();
    assert_eq!(volume.received(), [(0, 100), (200, 300)]);
    assert_eq!(volume.read(0..100), [(50, 1), (10, 3), (40, 1)]);
}

#[test]
fn what_is_parked_goes_to_an_output_once_checked_and_to_the_journal_once() {
    let mut volume = Volume::new("ledger-parked");
    volume.place(100..200);
    volume.restart();
    let claims = volume.ledger.take_claims(|_| true);
    assert_eq!(claims.len(), 1);
    volume.journal(0, &[1; 50], Origin::Written);
    volume.ledger.hold(50, &[2; 200]);
    volume.ledger.park(0..250);

    assert_eq!(
        pairs(volume.ledger.unpark_for_output(20..250)),
        [(20, 100), (200, 250)],
        "without what is still to be checked"
    );
    assert_eq!(volume.parked(), [(0, 20), (100, 200)]);
    assert_eq!(pairs(volume.ledger.checked(&(100..200))), [(100, 200)]);
    assert!(volume.ledger.is_checked());
    assert_eq!(
        pairs(volume.ledger.unpark_for_output(100..200)),
        [(100, 200)],
        "once it is"
    );

    volume.ledger.park(0..100);
    assert_eq!(pairs(volume.ledger.unpark_for_journal(0..100)), [(50, 100)]);
    assert!(volume.parked().is_empty());
}

#[test]
fn a_claim_falls_back_on_what_was_journaled_before_it_and_no_later_claim_covers() {
    let mut volume = Volume::new("ledger-claims");
    volume.journal(0, &[1; 100], Origin::Written);
    volume.place(0..80);
    volume.place(20..40);
    volume.journal(60, &[2; 10], Origin::Written);
    volume.restart();

    assert_eq!(volume.parked(), [(60, 70), (80, 100)]);
    assert!(!volume.ledger.is_checked());
    let told = |claims: &[Claim]| -> Vec<_> {
        let told = claims.iter().map(|claim| {
            (
                claim.range.start,
                claim.range.end,
                pairs(claim.fallback.clone()),
            )
        });
        told.collect()
    };
    let first = volume.ledger.take_claims(|range| range.start < 40);
    // What was left of the first by the second got a record, and so a claim, of its own.
    assert_eq!(
        told(&first),
        [
            (0, 80, vec![]),
            (20, 40, vec![(20, 40)]),
            (0, 20, vec![(0, 20)])
        ]
    );
    let mut last = volume.ledger.take_claims(|_| true);
    assert_eq!(told(&last), [(40, 80, vec![(40, 60), (70, 80)])]);

    volume.ledger.put_back(last.remove(0));
    let last = volume.ledger.take_claims(|_| true).pop().unwrap();
    volume.ledger.vouch(&last, true);
    assert_eq!(volume.journaled(), [(0, 40), (60, 70), (80, 100)]);
    assert_eq!(volume.received(), [(0, 100)]);
}

#[test]
fn a_spill_is_read_from_and_goes_once_nothing_in_it_is_held() {
    let mut volume = Volume::new("ledger-spill");
    let serial = volume.ledger.hold(0, &[1; 100]);
    let spilling = volume.ledger.reserve_spill(serial).unwrap().unwrap();
    volume.ledger.hold(40, &[2; 20]);
    spilling.write().unwrap();
    volume.ledger.commit_spill(&spilling, true);

    assert_eq!(volume.ledger.memory(), 20);
    assert_eq!(volume.ledger.held_from(0), 100);
    assert_eq!(volume.ledger.held_from(50), 50);
    assert_eq!(volume.read(0..100), [(40, 1), (20, 2), (40, 1)]);

    let spilled = volume.ledger.claim_spill().unwrap();
    assert!(volume.ledger.claim_spill().is_none(), "while it is emptied");
    for (range, run) in spilled {
        let bytes = run.bytes(&range).unwrap().into_owned();
        volume.journal(range.start, &bytes, run.origin());
    }
    volume.ledger.unclaim_spill();
    assert!(!volume.has_spill());
    assert_eq!(volume.received(), [(0, 40), (60, 100)]);
    assert_eq!(volume.read(0..100), [(40, 1), (20, 2), (40, 1)]);
}

#[test]
fn what_an_output_given_up_had_is_held_from_it_but_where_the_journal_has_it() {
    let mut volume = Volume::new("ledger-taken-back");
    let output = volume.root.join("output");
    std::fs::write(&output, [9; 100]).unwrap();
    let output = Arc::new(std::fs::File::open(&output).unwrap());
    volume.journal(120, &[1; 10], Origin::Written);
    volume.place(100..200);

    volume.ledger.forget_placed(&(100..200));
    let written = [100..150, 160..200].into_iter();
    volume.ledger.take_back(written, |pos| {
        Some(Source::File(Arc::clone(&output), pos - 100))
    });

    assert_eq!(
        volume.read(100..200),
        [(20, 9), (10, 1), (20, 9), (10, 0), (40, 9)]
    );
    assert_eq!(volume.parked(), [(100, 120), (130, 150), (160, 200)]);
    assert_eq!(volume.received(), [(120, 130)]);
    assert_eq!(volume.ledger.memory(), 0);
}

#[test]
fn bytes_that_wait_in_the_journal_and_are_held_too_count_once() {
    let mut volume = Volume::new("ledger-waiting");
    volume.journal(0, &[1; 100], Origin::Written);
    assert_eq!(
        volume.ledger.journaled_from(0),
        0,
        "a header is not waiting"
    );

    volume.ledger.park(20..100);
    volume.ledger.hold(50, &[2; 100]);

    assert_eq!(volume.ledger.journaled_from(0), 30);
    assert_eq!(volume.ledger.journaled_from(40), 10);
    assert_eq!(volume.ledger.held_from(40), 100);
}

#[test]
fn renaming_takes_the_files_along_and_removing_leaves_none() {
    let mut volume = Volume::new("ledger-renamed");
    let serial = volume.ledger.hold(100, &[2; 50]);
    let spilling = volume.ledger.reserve_spill(serial).unwrap().unwrap();
    spilling.write().unwrap();
    volume.ledger.commit_spill(&spilling, true);
    volume.journal(0, &[1; 100], Origin::Written);
    let identity = volume.ledger.identity();
    let names = || {
        let entries = std::fs::read_dir(&*volume.root).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let (journal, spill) = (volume.root.join("b.journal"), volume.root.join("b.spill"));

    volume.ledger.rename(journal.clone(), spill, true).unwrap();

    assert_eq!(names(), ["b.journal", "b.spill"]);
    assert_eq!(volume.ledger.journal_path(), journal);
    assert_eq!(volume.ledger.identity(), identity);
    let mut bytes = [0; 150];
    volume.ledger.read(0..150, &mut bytes).unwrap();
    assert_eq!((bytes[0], bytes[149]), (1, 2));

    volume.ledger.remove().unwrap();
    assert!(names().is_empty());
}

#[test]
fn a_spill_whose_bytes_are_let_go_of_meanwhile_leaves_no_file() {
    let root = crate::scratch::case("mapped-spill-overtaken");
    let path = root.join("volume.rars-spill");
    let mut hold = Hold::new(path.clone()).unwrap();
    for wrote in [false, true] {
        let serial = hold.insert(0, [1; 100].into());
        let spilling = hold.reserve_spill(serial).unwrap().unwrap();
        hold.release(&(0..100), serial);
        assert!(path.exists());
        hold.commit_spill(&spilling, wrote);
        assert!(!path.exists(), "{wrote}");
    }
}
