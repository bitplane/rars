use super::*;

mod model;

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
        self.ledger.replay(records, HashMap::new());
    }

    fn start(&mut self, start: u64, len: usize) -> Landing {
        self.ledger.start(start..start + len as u64)
    }

    fn journal_as(&mut self, landing: &Landing, start: u64, bytes: &[u8]) {
        let slot = self.ledger.journal(start, bytes, landing.brings[0].age);
        if let Some(slot) = slot.unwrap() {
            let recorded = slot.write_bytes(bytes).unwrap();
            self.ledger.recorded(recorded);
        }
    }

    fn journal(&mut self, start: u64, bytes: &[u8]) {
        let landing = self.start(start, bytes.len());
        self.journal_as(&landing, start, bytes);
        self.ledger.finish(landing);
    }

    fn hold(&mut self, start: u64, bytes: &[u8]) -> (Range<u64>, Age) {
        let landing = self.start(start, bytes.len());
        let mut held = self.ledger.hold(&landing, start, bytes);
        self.ledger.finish(landing);
        held.remove(0)
    }

    fn move_out(&mut self, (range, age): &(Range<u64>, Age)) {
        for (range, run) in self.ledger.held_of_age(range, *age) {
            let bytes = run.bytes(&range).unwrap().into_owned();
            let slot = self.ledger.move_to_journal(range.start, &bytes, run.age());
            if let Some(slot) = slot.unwrap() {
                let recorded = slot.write_bytes(&bytes).unwrap();
                self.ledger.recorded(recorded);
            }
        }
    }

    fn place(&mut self, range: Range<u64>) {
        self.ledger.placed(range, 0, |_| Some(0)).unwrap();
    }

    fn write_out(&mut self, range: Range<u64>) {
        let landing = self.ledger.start(range.clone());
        self.place(range.clone());
        self.ledger.landed_in_output(&landing, &range);
        self.ledger.finish(landing);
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

fn open(root: &Path) -> (Ledger, Vec<Record>) {
    Ledger::open(&root.join("volume.journal"), root.join("volume.spill")).unwrap()
}

#[test]
fn held_bytes_are_read_before_journaled_ones_until_a_write_replaces_them() {
    let mut volume = Volume::new("ledger-reads");
    volume.journal(0, &[1; 100]);
    volume.hold(50, &[2; 100]);

    assert_eq!(volume.read(0..200), [(50, 1), (100, 2), (50, 0)]);
    assert_eq!(volume.ledger.readable_run(0, 200), Some(0..150));
    assert_eq!(volume.ledger.readable_run(60, 90), Some(60..90));
    assert_eq!(volume.ledger.readable_run(150, 200), None);
    assert_eq!(volume.received(), [(0, 100)]);

    volume.journal(80, &[3; 40]);

    assert_eq!(volume.read(0..150), [(50, 1), (30, 2), (40, 3), (30, 2)]);
    assert_eq!(volume.held(), [(50, 80), (120, 150)]);
    assert_eq!(volume.received(), [(0, 120)]);
}

#[test]
fn of_two_writes_of_the_same_bytes_the_later_started_wins_whichever_lands_first() {
    let mut volume = Volume::new("ledger-write-order");
    let len = LARGE as u64;
    let (earlier, later) = (volume.start(0, LARGE), volume.start(0, LARGE));
    let mut reserve = |landing: &Landing, byte| {
        let bytes = [byte; LARGE];
        let slot = volume.ledger.journal(0, &bytes, landing.brings[0].age);
        slot.unwrap().unwrap().write_bytes(&bytes).unwrap()
    };
    let records = [reserve(&earlier, 1), reserve(&later, 2)];
    for (landing, recorded) in [later, earlier].into_iter().zip(records.into_iter().rev()) {
        volume.ledger.recorded(recorded);
        volume.ledger.finish(landing);
    }
    assert_eq!(volume.read(0..len), [(LARGE, 2)]);

    let (earlier, later) = (volume.start(0, 100), volume.start(20, 40));
    volume.ledger.hold(&later, 20, &[4; 40]);
    volume.ledger.hold(&earlier, 0, &[3; 100]);
    volume.ledger.finish(later);
    volume.ledger.finish(earlier);
    assert_eq!(volume.read(0..101), [(20, 3), (40, 4), (40, 3), (1, 2)]);

    volume.ledger.keep_held();
    volume.restart();
    assert_eq!(volume.read(0..101), [(20, 3), (40, 4), (40, 3), (1, 2)]);

    let earlier = volume.start(0, 100);
    volume.journal(30, &[6; 40]);
    volume.ledger.hold(&earlier, 0, &[5; 100]);
    volume.ledger.finish(earlier);
    assert_eq!(volume.read(0..101), [(30, 5), (40, 6), (30, 5), (1, 2)]);
}

#[test]
fn a_write_to_an_output_lets_go_of_what_is_older_and_a_failed_one_of_nothing() {
    let mut volume = Volume::new("ledger-landed");
    volume.journal(0, &[1; 100]);
    volume.hold(100, &[1; 100]);
    let landing = volume.start(10, 180);
    volume.journal(20, &[2; 20]);
    volume.hold(120, &[2; 20]);
    let failed = volume.start(0, 200);
    volume.ledger.finish(failed);
    assert_eq!(volume.journaled(), [(0, 100)]);
    assert_eq!(volume.held(), [(100, 200)]);

    volume.place(10..190);
    volume.ledger.landed_in_output(&landing, &(10..190));
    volume.ledger.finish(landing);

    assert_eq!(volume.journaled(), [(0, 10), (20, 40)]);
    assert_eq!(volume.held(), [(120, 140), (190, 200)]);
    assert_eq!(volume.received(), [(0, 190)]);

    volume.ledger.forget_placed(&(0..200));
    assert_eq!(volume.received(), [(0, 10), (20, 40)]);
}

#[test]
fn a_copy_brings_the_newest_of_each_byte_and_lets_go_only_of_that() {
    let mut volume = Volume::new("ledger-copied");
    volume.journal(0, &[1; 100]);
    volume.hold(50, &[2; 100]);

    let (landing, sources) = volume.ledger.start_copy(0..200).unwrap();
    assert_eq!(pairs(landing.ranges()), [(0, 150)]);
    let mut bytes = [0xaa; 200];
    read_sources(&sources, 0, &mut bytes).unwrap();
    assert_eq!((bytes[49], bytes[50], bytes[149], bytes[150]), (1, 2, 2, 0));
    let held = landing.held_within(&(0..120));
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, 50..120);
    let newer = volume.start(60, 10);
    volume.ledger.hold(&newer, 60, &[3; 10]);
    volume.ledger.finish(newer);

    volume.ledger.landed_in_output(&landing, &(0..120));
    volume.ledger.finish(landing);

    assert_eq!(volume.held(), [(60, 70), (120, 150)]);
    assert_eq!(volume.read(60..70), [(10, 3)]);
    assert_eq!(volume.journaled(), [(0, 50)], "older than what was held");
}

#[test]
fn held_bytes_are_moved_to_the_journal_only_while_all_of_them_are_still_held() {
    let mut volume = Volume::new("ledger-moved");
    let (_, age) = volume.hold(0, &[1; 100]);
    volume.hold(200, &[2; 100]);
    volume.hold(50, &[3; 10]);

    let slot = volume.ledger.move_to_journal(0, &[1; 100], age).unwrap();
    assert!(slot.is_none());
    assert!(volume.received().is_empty());

    volume.ledger.keep_held();
    assert_eq!(volume.ledger.memory(), 0);
    volume.restart();
    assert_eq!(volume.received(), [(0, 100), (200, 300)]);
    assert_eq!(volume.read(0..100), [(50, 1), (10, 3), (40, 1)]);
}

#[test]
fn held_bytes_are_not_moved_under_a_write_but_once_it_ends() {
    let mut volume = Volume::new("ledger-moved-under");
    let held = volume.hold(0, &[1; LARGE]);
    volume.hold(LARGE as u64, &[1; 10]);
    let landing = volume.start(0, LARGE);
    // Its record is before any that the move would make.
    let bytes = [2; LARGE];
    let slot = volume.ledger.journal(0, &bytes, landing.brings[0].age);

    volume.move_out(&held);
    assert!(volume.received().is_empty());
    volume.ledger.keep_held();
    assert_eq!(volume.journaled(), [(LARGE as u64, LARGE as u64 + 10)]);

    let recorded = slot.unwrap().unwrap().write_bytes(&bytes).unwrap();
    volume.ledger.recorded(recorded);
    volume.ledger.finish(landing);
    for skipped in volume.ledger.take_skipped() {
        volume.move_out(&skipped);
    }
    assert_eq!(volume.read(0..LARGE as u64), [(LARGE, 2)]);
    volume.restart();
    assert_eq!(volume.read(0..LARGE as u64), [(LARGE, 2)]);
}

#[test]
fn what_is_left_for_a_write_that_fails_is_moved_after_it() {
    let mut volume = Volume::new("ledger-moved-after");
    let held = volume.hold(0, &[1; 100]);
    let landing = volume.start(50, 100);
    volume.move_out(&held);
    volume.ledger.finish(landing);
    assert_eq!(volume.ledger.memory(), 100);

    let skipped = volume.ledger.take_skipped();
    assert_eq!(skipped, [held]);
    volume.move_out(&skipped[0]);

    assert_eq!(volume.ledger.memory(), 0);
    assert!(volume.ledger.take_skipped().is_empty());
    assert_eq!(volume.received(), [(0, 100)]);
}

#[test]
fn a_move_that_a_write_overtakes_leaves_what_that_brought() {
    let mut volume = Volume::new("ledger-moved-late");
    let (range, age) = volume.hold(0, &[1; LARGE]);
    let bytes = [1; LARGE];
    let slot = volume.ledger.move_to_journal(0, &bytes, age).unwrap();
    let landing = volume.start(100, 100);
    volume.place(100..200);
    volume.ledger.landed_in_output(&landing, &(100..200));
    volume.ledger.finish(landing);

    let recorded = slot.unwrap().write_bytes(&bytes).unwrap();
    volume.ledger.recorded(recorded);

    assert!(volume.held().is_empty());
    assert_eq!(volume.journaled(), [(0, 100), (200, range.end)]);
}

#[test]
fn what_is_left_of_a_record_gets_no_newer_one_than_the_journal_has() {
    let mut volume = Volume::new("ledger-left-over");
    volume.write_out(0..100);
    let held = volume.hold(0, &[2; 40]);
    volume.move_out(&held);

    volume.write_out(60..100);
    volume.restart();

    let mut claims = volume.ledger.take_claims(|_| true);
    let last = claims.pop().unwrap();
    assert_eq!(last.range, 40..60, "not the newer bytes the journal has");
    for claim in claims {
        assert!(!claim.fallback.contains(&(0..40)));
    }
    assert_eq!(volume.parked(), [(0, 40)]);
    assert_eq!(volume.read(0..41), [(40, 2), (1, 0)]);
}

#[test]
fn what_is_left_of_a_record_gets_no_newer_one_than_a_move_under_way() {
    let mut volume = Volume::new("ledger-left-moving");
    let len = LARGE as u64;
    volume.write_out(0..len + 100);
    let (_, age) = volume.hold(0, &[2; LARGE]);
    let slot = volume.ledger.move_to_journal(0, &[2; LARGE], age).unwrap();

    volume.write_out(len..len + 100);
    let recorded = slot.unwrap().write_bytes(&[2; LARGE]).unwrap();
    volume.ledger.recorded(recorded);
    volume.restart();

    let claims = volume.ledger.take_claims(|_| true);
    let last = claims.last().unwrap();
    assert_eq!(last.range, len..len + 100, "not the newer bytes that moved");
    assert_eq!(volume.read(0..len), [(LARGE, 2)]);
}

#[test]
fn a_move_that_is_overtaken_lets_go_of_nothing_taken_back_since() {
    let mut volume = Volume::new("ledger-moved-taken-back");
    let output = volume.root.join("output");
    std::fs::write(&output, [9; LARGE]).unwrap();
    let output = Arc::new(std::fs::File::open(&output).unwrap());
    let len = LARGE as u64;
    let (_, age) = volume.hold(0, &[1; LARGE]);
    let slot = volume.ledger.move_to_journal(0, &[1; LARGE], age).unwrap();
    volume.write_out(0..len);
    volume.ledger.take_back(&(0..len), |pos| {
        Some(Source::File(Arc::clone(&output), pos))
    });

    let recorded = slot.unwrap().write_bytes(&[1; LARGE]).unwrap();
    volume.ledger.recorded(recorded);

    assert!(volume.received().is_empty());
    assert_eq!(volume.read(0..len), [(LARGE, 9)]);
}

#[test]
fn records_that_overlap_are_checked_in_any_order() {
    for last in [0..50, 0..100] {
        let mut volume = Volume::new("ledger-checked-order");
        volume.place(0..50);
        volume.place(0..100);
        volume.restart();
        let mut claims = volume.ledger.take_claims(|_| true);
        claims.sort_by_key(|claim| claim.range == last);
        for claim in claims {
            volume.ledger.vouch(&claim, true);
            volume.ledger.checked(&claim.range);
        }

        volume.write_out(0..50);
        volume.restart();

        let claims = volume.ledger.take_claims(|_| true);
        let ranges = claims.into_iter().map(|claim| claim.range);
        let since = pairs(ranges.collect()).split_off(2);
        assert_eq!(since, [(0, 50), (50, 100)], "{last:?} checked last");
    }
}

#[test]
fn what_is_rebuilt_from_an_output_replaces_nothing_held() {
    let mut volume = Volume::new("ledger-rebuilt");
    volume.hold(0, &[1; 100]);

    let slot = volume.ledger.journal(50, &[2; 100], Age::OLDEST).unwrap();
    assert!(slot.is_none());

    assert_eq!(volume.held(), [(0, 100)]);
    assert_eq!(volume.read(0..150), [(100, 1), (50, 2)]);
    volume.journal(120, &[3; 10]);
    let slot = volume.ledger.journal(50, &[2; 100], Age::OLDEST).unwrap();
    assert!(slot.is_none());
    assert_eq!(volume.read(100..150), [(20, 2), (10, 3), (20, 2)]);
}

#[test]
fn what_is_parked_goes_to_an_output_once_checked_and_to_the_journal_once() {
    let mut volume = Volume::new("ledger-parked");
    volume.place(100..200);
    volume.restart();
    let claims = volume.ledger.take_claims(|_| true);
    assert_eq!(claims.len(), 1);
    volume.journal(0, &[1; 50]);
    volume.hold(50, &[2; 200]);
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
    volume.journal(0, &[1; 100]);
    volume.write_out(0..80);
    volume.write_out(20..40);
    volume.journal(60, &[2; 10]);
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
    let (range, age) = volume.hold(0, &[1; 100]);
    let spilling = volume.ledger.reserve_spill(&range, age).unwrap().unwrap();
    volume.hold(40, &[2; 20]);
    spilling.write().unwrap();
    volume.ledger.commit_spill(&spilling, true);

    assert_eq!(volume.ledger.memory(), 20);
    assert_eq!(volume.ledger.held_from(0), 100);
    assert_eq!(volume.ledger.held_from(50), 50);
    assert_eq!(volume.read(0..100), [(40, 1), (20, 2), (40, 1)]);

    let spilled = volume.ledger.claim_spill().unwrap();
    assert!(volume.ledger.claim_spill().is_none(), "while it is emptied");
    for (range, run) in spilled {
        volume.move_out(&(range, run.age()));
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
    volume.journal(120, &[1; 10]);
    volume.place(100..150);
    volume.place(160..200);
    volume.hold(140, &[2; 10]);

    volume.ledger.take_back(&(90..200), |pos| {
        Some(Source::File(Arc::clone(&output), pos - 100))
    });

    assert_eq!(
        volume.read(100..200),
        [(20, 9), (10, 1), (10, 9), (10, 2), (10, 0), (40, 9)]
    );
    assert_eq!(volume.parked(), [(100, 120), (130, 150), (160, 200)]);
    assert_eq!(volume.received(), [(120, 130)]);
    assert_eq!(volume.ledger.memory(), 10);
}

#[test]
fn an_output_is_read_only_for_what_is_nowhere_else() {
    let mut volume = Volume::new("ledger-outputs");
    volume.journal(0, &[1; 20]);
    volume.place(10..100);
    volume.hold(50, &[2; 10]);
    volume.hold(100, &[2; 10]);

    assert_eq!(
        volume.ledger.only_in_output(0..120),
        [
            (0..20, false),
            (20..50, true),
            (50..60, false),
            (60..100, true),
            (100..110, false),
            (110..120, false)
        ]
    );
    assert_eq!(volume.ledger.received_to(5, 200), 110);
    assert_eq!(volume.ledger.received_to(5, 55), 55);
    assert_eq!(volume.ledger.received_to(110, 200), 110);
    assert_eq!(volume.ledger.readable_run(0, 200), Some(0..20));
}

#[test]
fn a_member_that_is_done_has_all_its_bytes_in_its_output() {
    for whole in [false, true] {
        let mut volume = Volume::new("ledger-done");
        volume.journal(0, &[1; 30]);
        volume.hold(25, &[2; 25]);

        volume.ledger.done(10..100, whole);

        assert_eq!(volume.received(), [(0, 100)]);
        let (journaled, held) = match whole {
            true => (vec![(0, 10)], vec![]),
            // Its ciphertext may be needed to read it back.
            false => (vec![(0, 30)], vec![(25, 50)]),
        };
        assert_eq!(volume.journaled(), journaled);
        assert_eq!(volume.held(), held);
    }
}

#[test]
fn bytes_that_wait_in_the_journal_and_are_held_too_count_once() {
    let mut volume = Volume::new("ledger-waiting");
    volume.journal(0, &[1; 100]);
    assert_eq!(
        volume.ledger.journaled_from(0),
        0,
        "a header is not waiting"
    );

    volume.ledger.park(20..100);
    volume.hold(50, &[2; 100]);

    assert_eq!(volume.ledger.journaled_from(0), 30);
    assert_eq!(volume.ledger.journaled_from(40), 10);
    assert_eq!(volume.ledger.held_from(40), 100);
}

#[test]
fn renaming_takes_the_files_along_and_removing_leaves_none() {
    let mut volume = Volume::new("ledger-renamed");
    let (range, age) = volume.hold(100, &[2; 50]);
    let spilling = volume.ledger.reserve_spill(&range, age).unwrap().unwrap();
    spilling.write().unwrap();
    volume.ledger.commit_spill(&spilling, true);
    volume.journal(0, &[1; 100]);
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
        let (range, age) = (0..100, Age(1));
        hold.insert(range.clone(), Data::Memory([1; 100].into(), 0), age);
        let spilling = hold.reserve_spill(&range, age).unwrap().unwrap();
        hold.release(&range, age);
        assert!(path.exists());
        hold.commit_spill(&spilling, wrote);
        assert!(!path.exists(), "{wrote}");
    }
}

#[test]
fn a_journal_can_be_replaced_after_a_write_to_it_that_failed() {
    let mut volume = Volume::new("ledger-failed-write");
    volume.journal(0, &[1; 100]);
    let is_replaceable = |volume: &mut Volume| {
        let seen = volume.ledger.version();
        volume.ledger.without(seen, Vec::new()).unwrap().is_some()
    };
    assert!(is_replaceable(&mut volume));

    let slot = volume.ledger.journal(100, &[2; LARGE], Age(9)).unwrap();
    assert!(!is_replaceable(&mut volume));
    drop(slot);
    assert!(is_replaceable(&mut volume));

    volume.ledger.close().unwrap();
    let journal = volume.root.join("volume.journal");
    let away = volume.root.join("away");
    fs::rename(&journal, &away).unwrap();
    assert!(volume.ledger.journal(100, &[2; LARGE], Age(9)).is_err());
    fs::rename(&away, &journal).unwrap();
    assert!(is_replaceable(&mut volume));
}

#[test]
fn what_a_write_under_way_brings_is_newer_than_what_is_compared_meanwhile() {
    let mut volume = Volume::new("ledger-under-way");
    let [first, second, third] = [0, 100, 200].map(|start| volume.start(start, 100));
    let ages = [&first, &second, &third].map(|landing| landing.brings[0].age);

    volume.ledger.finish(first);
    let compared = volume.ledger.compare();
    assert!(ages[0] < compared && compared < ages[1]);
    volume.ledger.finish(third);
    assert_eq!(volume.ledger.compare(), compared);
    volume.ledger.finish(second);
    assert!(ages[2] < volume.ledger.compare());
}
