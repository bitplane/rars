use super::*;
use crate::crc32::crc32;
use std::fs::File;

const CELLS: u64 = 12;

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % bound
    }

    fn one_in(&mut self, times: u64) -> bool {
        self.below(times) == 0
    }

    fn pick<T>(&mut self, from: &mut Vec<T>) -> Option<T> {
        if from.is_empty() {
            return None;
        }
        let index = self.below(from.len() as u64) as usize;
        Some(from.swap_remove(index))
    }
}

// What one write brought, told apart by its value, and when.
struct Write {
    cells: Range<u64>,
    began: usize,
    ended: Option<usize>,
    // One that failed may have landed in part.
    failed: bool,
}

// A stretch of cells the headers say is all a header, or all of one member.
struct Zone {
    cells: Range<u64>,
    member: bool,
    known: bool,
    generation: u32,
}

struct UnderWay {
    value: u8,
    landing: Landing,
    slots: Vec<(Slot, Vec<u8>)>,
    // What was to go in an output when it began, and into which.
    parts: Vec<(Range<u64>, usize, u32)>,
    unplaced: Vec<Range<u64>>,
    in_outputs: bool,
}

struct Copying {
    landing: Landing,
    bytes: Vec<u8>,
    range: Range<u64>,
    zone: usize,
    generation: u32,
}

struct Model {
    volume: Volume,
    random: Random,
    cell: u64,
    step: usize,
    zones: Vec<Zone>,
    outputs: Vec<u8>,
    writes: Vec<Write>,
    under_way: Vec<UnderWay>,
    copying: Option<Copying>,
    due: Vec<Range<u64>>,
    held: Vec<(Range<u64>, Age)>,
    moves: Vec<(Slot, Vec<u8>)>,
    spills: Vec<Spilling>,
    claims: Vec<Claim>,
    given_up: usize,
    crashed_at: usize,
}

impl Model {
    fn new(seed: u64) -> Self {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut zones = Vec::new();
        let mut at = 0;
        while at < CELLS {
            let end = CELLS.min(at + 1 + random.below(4));
            zones.push(Zone {
                cells: at..end,
                member: random.one_in(2),
                known: random.one_in(3),
                generation: 0,
            });
            at = end;
        }
        // Small records are queued, and room is reserved for large ones.
        let cell = [7, 17_001][random.below(2) as usize];
        Self {
            volume: Volume::new("ledger-model"),
            random,
            cell,
            step: 0,
            zones,
            outputs: vec![0; (CELLS * cell) as usize],
            writes: Vec::new(),
            under_way: Vec::new(),
            copying: None,
            due: Vec::new(),
            held: Vec::new(),
            moves: Vec::new(),
            spills: Vec::new(),
            claims: Vec::new(),
            given_up: 0,
            crashed_at: 0,
        }
    }

    fn bytes_of(&self, cells: &Range<u64>) -> Range<u64> {
        cells.start * self.cell..cells.end * self.cell
    }

    fn index(range: &Range<u64>) -> Range<usize> {
        range.start as usize..range.end as usize
    }

    // `range` cut by zone, each part with the zone it is in.
    fn by_zone(&self, range: &Range<u64>) -> Vec<(Range<u64>, usize)> {
        let zones = self.zones.iter().enumerate();
        zones
            .map(|(index, zone)| {
                let zone = self.bytes_of(&zone.cells);
                (zone.start.max(range.start)..zone.end.min(range.end), index)
            })
            .filter(|(part, _)| part.start < part.end)
            .collect()
    }

    // What can go where it belongs now is due to be copied there.
    fn find_due(&mut self, range: &Range<u64>) {
        for (part, zone) in self.by_zone(range) {
            if !self.zones[zone].known {
                continue;
            }
            for parked in self.volume.ledger.parked(&part) {
                self.due.extend(match self.zones[zone].member {
                    true => self.volume.ledger.unpark_for_output(parked),
                    false => self.volume.ledger.unpark_for_journal(parked),
                });
            }
        }
    }

    fn begin_write(&mut self) {
        let start = self.random.below(CELLS);
        let end = start + 1 + self.random.below(5.min(CELLS - start));
        let value = self.writes.len() as u8 + 1;
        self.writes.push(Write {
            cells: start..end,
            began: self.step,
            ended: None,
            failed: false,
        });
        let range = self.bytes_of(&(start..end));
        let landing = self.volume.ledger.start(range.clone());
        let mut under_way = UnderWay {
            value,
            landing,
            slots: Vec::new(),
            parts: Vec::new(),
            unplaced: Vec::new(),
            in_outputs: false,
        };
        for (part, zone) in self.by_zone(&range) {
            if !self.zones[zone].known {
                under_way.unplaced.push(part);
            } else if self.zones[zone].member {
                let unchecked = self.volume.ledger.unchecked_in(&part);
                for (part, unchecked) in unchecked.split(part) {
                    match unchecked {
                        true => under_way.unplaced.push(part),
                        false => {
                            let generation = self.zones[zone].generation;
                            under_way.parts.push((part, zone, generation));
                        }
                    }
                }
            } else {
                let bytes = vec![value; (part.end - part.start) as usize];
                let (_, age) = under_way.landing.within(&part).remove(0);
                let slot = self.volume.ledger.journal(part.start, &bytes, age);
                let slot = slot.unwrap().map(|slot| (slot, bytes));
                under_way.slots.extend(slot);
            }
        }
        self.under_way.push(under_way);
    }

    fn go_on_with_write(&mut self) {
        let Some(mut write) = self.random.pick(&mut self.under_way) else {
            return;
        };
        if !write.in_outputs {
            for (part, zone, generation) in &write.parts {
                if self.zones[*zone].generation == *generation {
                    self.outputs[Self::index(part)].fill(write.value);
                }
            }
            write.in_outputs = true;
            self.under_way.push(write);
            return;
        }
        for (slot, bytes) in write.slots.drain(..) {
            let recorded = slot.write_bytes(&bytes).unwrap();
            self.volume.ledger.recorded(recorded);
        }
        for (part, zone, generation) in std::mem::take(&mut write.parts) {
            if self.zones[zone].generation != generation {
                write.unplaced.push(part);
                continue;
            }
            self.land_in_output(&write.landing, &part);
        }
        for part in &write.unplaced {
            let bytes = vec![write.value; (part.end - part.start) as usize];
            let held = self.volume.ledger.hold(&write.landing, part.start, &bytes);
            self.held.extend(held);
            self.volume.ledger.park(part.clone());
        }
        self.volume.ledger.finish(write.landing);
        self.writes[write.value as usize - 1].ended = Some(self.step);
        for part in write.unplaced {
            self.find_due(&part);
        }
    }

    fn land_in_output(&mut self, landing: &Landing, part: &Range<u64>) {
        let outputs = &self.outputs;
        let crc_of = |range: &Range<u64>| crc32(&outputs[Self::index(range)]);
        let ledger = &mut self.volume.ledger;
        ledger
            .placed(part.clone(), crc_of(part), |left| Some(crc_of(left)))
            .unwrap();
        ledger.landed_in_output(landing, part);
    }

    fn fail_write(&mut self) {
        // One that has begun to write to its outputs has spoilt what they had.
        let failing = self.under_way.iter().position(|write| !write.in_outputs);
        if let Some(index) = failing {
            let write = self.under_way.swap_remove(index);
            self.volume.ledger.finish(write.landing);
            let failed = &mut self.writes[write.value as usize - 1];
            failed.ended = Some(self.step);
            failed.failed = true;
        }
    }

    // As its lock has it, no write is under way while bytes are copied.
    fn go_on_with_copy(&mut self) {
        if let Some(copy) = self.copying.take() {
            self.end_copy(copy);
            return;
        }
        if !self.under_way.is_empty() {
            return;
        }
        let Some(range) = self.random.pick(&mut self.due) else {
            return;
        };
        for (range, zone) in self.by_zone(&range) {
            if self.copying.is_some() {
                self.due.push(range);
                continue;
            }
            let (landing, sources) = self.volume.ledger.start_copy(range.clone()).unwrap();
            let mut bytes = vec![0; (range.end - range.start) as usize];
            read_sources(&sources, range.start, &mut bytes).unwrap();
            self.copying = Some(Copying {
                landing,
                bytes,
                range,
                zone,
                generation: self.zones[zone].generation,
            });
        }
    }

    fn end_copy(&mut self, copy: Copying) {
        let zone = &self.zones[copy.zone];
        let is_member = zone.member;
        let is_current = zone.known && zone.generation == copy.generation;
        let of = |part: &Range<u64>| {
            let start = copy.range.start;
            (part.start - start) as usize..(part.end - start) as usize
        };
        let mut unplaced = Vec::new();
        for part in copy.landing.ranges() {
            if !is_current {
                unplaced.push(part);
            } else if is_member {
                self.outputs[Self::index(&part)].copy_from_slice(&copy.bytes[of(&part)]);
                self.land_in_output(&copy.landing, &part);
                continue;
            } else {
                for (part, age) in copy.landing.held_within(&part) {
                    let bytes = &copy.bytes[of(&part)];
                    let slot = self.volume.ledger.move_to_journal(part.start, bytes, age);
                    if let Some(slot) = slot.unwrap() {
                        let recorded = slot.write_bytes(bytes).unwrap();
                        self.volume.ledger.recorded(recorded);
                    }
                }
            }
        }
        self.volume.ledger.finish(copy.landing);
        for part in unplaced {
            self.volume.ledger.park(part.clone());
            self.find_due(&part);
        }
    }

    fn go_on_with_move(&mut self) {
        if self.moves.len() > 3 || self.random.one_in(4) {
            self.end_move();
            return;
        }
        self.held.extend(self.volume.ledger.take_skipped());
        let Some((range, age)) = self.random.pick(&mut self.held) else {
            return;
        };
        for (range, run) in self.volume.ledger.held_of_age(&range, age) {
            let bytes = run.bytes(&range).unwrap().into_owned();
            let ledger = &mut self.volume.ledger;
            let slot = ledger.move_to_journal(range.start, &bytes, age).unwrap();
            self.moves.extend(slot.map(|slot| (slot, bytes)));
        }
    }

    fn end_move(&mut self) {
        if let Some((slot, bytes)) = self.random.pick(&mut self.moves) {
            let recorded = slot.write_bytes(&bytes).unwrap();
            self.volume.ledger.recorded(recorded);
        }
    }

    fn go_on_with_spill(&mut self) {
        if let Some(spilling) = self.random.pick(&mut self.spills) {
            let wrote = !self.random.one_in(4) && spilling.write().is_ok();
            self.volume.ledger.commit_spill(&spilling, wrote);
        } else if let Some((range, age)) = self.random.pick(&mut self.held) {
            let spilling = self.volume.ledger.reserve_spill(&range, age).unwrap();
            self.spills.extend(spilling);
            self.held.push((range, age));
        }
    }

    fn learn(&mut self) {
        let zone = self.random.below(self.zones.len() as u64) as usize;
        self.zones[zone].known = true;
        let range = self.bytes_of(&self.zones[zone].cells);
        self.find_due(&range);
    }

    // The map was wrong about where a member is, so its output is given up.
    fn give_up(&mut self) {
        let index = self.random.below(self.zones.len() as u64) as usize;
        let span = self.bytes_of(&self.zones[index].cells);
        let zone = &mut self.zones[index];
        if !zone.member || !zone.known || !self.volume.ledger.is_checked() {
            return;
        }
        zone.known = false;
        zone.generation += 1;
        self.given_up += 1;
        let path = self.volume.root.join(format!("output-{}", self.given_up));
        std::fs::write(&path, &self.outputs).unwrap();
        let file = Arc::new(File::open(path).unwrap());
        self.outputs[Self::index(&span)].fill(0);
        let ledger = &mut self.volume.ledger;
        ledger.take_back(&span, |pos| Some(Source::File(Arc::clone(&file), pos)));
        for run in ledger.journaled(&span) {
            ledger.park(run);
        }
        self.held.push((span, Age::OLDEST));
    }

    fn restart(&mut self) {
        while !self.under_way.is_empty() {
            self.go_on_with_write();
        }
        if let Some(copy) = self.copying.take() {
            self.end_copy(copy);
        }
        while !self.moves.is_empty() {
            self.end_move();
        }
        while !self.claims.is_empty() {
            self.check_claim();
        }
        if self.random.one_in(4) {
            // What is only held is lost, and older bytes the journal has can come back.
            self.crashed_at = self.step;
        } else {
            // Closing keeps only what is in memory.
            for (range, run) in self.volume.ledger.hold.runs(|_| true) {
                self.volume.move_out(&(range, run.age()));
            }
        }
        self.spills.clear();
        self.held.clear();
        self.due.clear();
        self.volume.restart();
        self.find_due(&(0..CELLS * self.cell));
        self.claims = self.volume.ledger.take_claims(|_| true);
    }

    fn check_claim(&mut self) {
        let Some(claim) = self.random.pick(&mut self.claims) else {
            return;
        };
        let range = claim.range.clone();
        if crc32(&self.outputs[Self::index(&range)]) == claim.crc {
            self.volume.ledger.vouch(&claim, true);
        } else {
            for range in &claim.fallback {
                self.volume.ledger.park(range.clone());
                self.find_due(range);
            }
        }
        for parked in self.volume.ledger.checked(&range) {
            self.find_due(&parked);
        }
    }

    // The values `cell` may have, and whether it must have one of them.
    fn expected(&self, cell: u64) -> (Vec<u8>, bool) {
        let over = || {
            let writes = self.writes.iter().enumerate();
            writes.filter(|(_, write)| write.cells.contains(&cell))
        };
        let ended = |write: &Write| write.ended.unwrap_or(usize::MAX);
        let is_kept = |write: &Write| {
            write.ended.is_some_and(|ended| ended > self.crashed_at) && !write.failed
        };
        let kept = over().filter(|(_, write)| is_kept(write));
        let last = kept.map(|(_, write)| write.began).max();
        // One that ended before the last began is replaced by that.
        let values = over()
            .filter(|(_, write)| last.is_none_or(|last| ended(write) >= last))
            .map(|(index, _)| index as u8 + 1);
        (values.collect(), last.is_some())
    }

    fn check(&mut self, seed: u64) {
        let len = CELLS * self.cell;
        let mut read = vec![0; len as usize];
        for (piece, in_output) in self.volume.ledger.only_in_output(0..len) {
            let into = &mut read[Self::index(&piece)];
            match in_output {
                true => into.copy_from_slice(&self.outputs[Self::index(&piece)]),
                false => self.volume.ledger.read(piece, into).unwrap(),
            }
        }
        let received = RangeSet::from(self.volume.ledger.received());
        let held = self.volume.ledger.held();
        for cell in 0..CELLS {
            let range = self.bytes_of(&(cell..cell + 1));
            // Until what an output is to have there is checked, it is what the journal had before.
            let is_checked = self.volume.ledger.unchecked_in(&range).is_empty();
            let (values, must) = self.expected(cell);
            let bytes = &read[Self::index(&range)];
            let told = format!("seed {seed}, step {}, cell {cell}", self.step);
            assert!(bytes.iter().all(|byte| *byte == bytes[0]), "{told}: torn");
            let is_there = received.covers(range.clone()) || held.covers(range.clone());
            if must && is_checked {
                assert!(is_there, "{told}: lost, not one of {values:?}");
            }
            if is_there {
                assert!(
                    !is_checked || values.contains(&bytes[0]),
                    "{told}: {} is not one of {values:?}",
                    bytes[0]
                );
            } else {
                assert_eq!(bytes[0], 0, "{told}: neither held nor received");
            }
        }
    }

    fn run(mut self, seed: u64) {
        while self.step < 200 && self.writes.len() < 250 {
            self.step += 1;
            match self.random.below(30) {
                0..=3 if self.copying.is_none() => self.begin_write(),
                4..=8 => self.go_on_with_write(),
                9 => self.fail_write(),
                10..=12 => self.go_on_with_copy(),
                13..=19 => self.go_on_with_move(),
                20 => self.go_on_with_spill(),
                21..=22 => self.learn(),
                23..=24 => self.give_up(),
                25..=27 => self.check_claim(),
                _ => self.restart(),
            }
            self.check(seed);
        }
    }
}

#[test]
fn whatever_the_order_a_volume_has_the_newest_write_that_ended() {
    for seed in 1..=100 {
        Model::new(seed).run(seed);
    }
}
