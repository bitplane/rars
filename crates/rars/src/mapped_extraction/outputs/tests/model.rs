use super::super::super::random::Random;
use super::*;

const CELL: usize = 3;

struct Truth {
    right: MappedMember,
    contents: Vec<u8>,
    place: PathBuf,
    // The cells that a write brought, and none has failed over since.
    landed: Vec<bool>,
    // What a restart is told was written, and where.
    journaled: Vec<(usize, Vec<u8>)>,
}

struct UnderWay {
    write: Write,
    index: usize,
    at: usize,
    bytes: Vec<u8>,
    is_in_file: bool,
}

impl UnderWay {
    fn cells(&self) -> std::ops::Range<usize> {
        self.at / CELL..(self.at + self.bytes.len()) / CELL
    }
}

enum Reading {
    Whole(Box<WholeCheck>),
    Part(Target, BadPart),
    Found(MemberId, Check),
}

struct Model {
    case: Case,
    random: Random,
    truths: Vec<Truth>,
    writes: Vec<UnderWay>,
    // Each with what it found, once it has read.
    checks: Vec<(Reading, Option<bool>)>,
    due: Vec<MemberId>,
    told: String,
}

impl Model {
    fn new(seed: u64) -> Self {
        let mut random = Random::new(seed);
        let case = Case::new("outputs-model", Vec::new());
        let mut truths = Vec::new();
        for index in 0..1 + random.below(2) {
            let mut parts = Vec::new();
            for part in 0..1 + random.below(3) {
                let first = ((index + 1) * 50 + part * 16) as u8;
                let len = CELL as u8 * (1 + random.below(2) as u8);
                parts.push((first..first + len).collect());
            }
            let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let contents = slices.concat();
            truths.push(Truth {
                right: member(index, &slices),
                landed: vec![false; contents.len() / CELL],
                contents,
                place: case.root.join(format!("place-{index}")),
                journaled: Vec::new(),
            });
        }
        let mut model = Self {
            case,
            random,
            truths,
            writes: Vec::new(),
            checks: Vec::new(),
            due: Vec::new(),
            told: String::new(),
        };
        model.learn(false);
        model
    }

    fn id(&self, index: usize) -> MemberId {
        self.truths[index].right.id
    }

    fn any(&mut self) -> usize {
        self.random.below(self.truths.len() as u64) as usize
    }

    // The map learns that a member has other parts than it took it to have.
    fn learn(&mut self, is_right: bool) {
        let mut now: Vec<MappedMember> = Vec::new();
        for truth in &self.truths {
            let mut mapped = truth.right.clone();
            if !is_right && mapped.parts.len() > 1 && self.random.one_in(3) {
                let first = mapped.parts.remove(0);
                let parts = mapped.parts.iter_mut();
                parts.for_each(|part| part.offset -= first.len);
            }
            now.push(mapped);
        }
        let placed = now.iter().map(|mapped| (mapped.id, mapped)).collect();
        for old in self.case.outputs.misplaced(&placed) {
            self.case.outputs.give_up(old.id);
            self.forget(old.id.header_offset() as usize);
        }
        self.case.outputs.set_known(now);
        for id in self.case.outputs.not_looked_for() {
            if !self.case.outputs.has_output(id) {
                self.case.open(id, false).unwrap();
            }
            let place = &self.truths[id.header_offset() as usize].place;
            if self.case.outputs.is_to_look_for(id) && place.exists() {
                let check = self.case.outputs.start_look(id);
                self.checks.push((Reading::Found(id, check), None));
            }
        }
        self.due.extend(self.case.outputs.take_whole());
    }

    fn forget(&mut self, index: usize) {
        self.truths[index].landed.fill(false);
        self.truths[index].journaled.clear();
    }

    // Now and then with a byte wrong.
    fn begin_write(&mut self) {
        let index = self.any();
        let known = self.case.outputs.member(self.id(index)).unwrap();
        let from = self.truths[index].contents.len() - total_len(known) as usize;
        let cells = total_len(known) / CELL as u64;
        let first = self.random.below(cells);
        let count = 1 + self.random.below(3.min(cells - first));
        let at = first as usize * CELL;
        let mut bytes = self.truths[index].contents[from + at..][..count as usize * CELL].to_vec();
        if self.random.one_in(5) {
            bytes[0] ^= 0x80;
        }
        self.begin(index, at, bytes);
    }

    fn begin(&mut self, index: usize, at: usize, bytes: Vec<u8>) {
        let id = self.id(index);
        if self.case.outputs.is_looking(id) {
            return;
        }
        if let Some(opened) = self.case.open(id, true).unwrap() {
            if opened.is_new {
                self.forget(index);
            }
            let (write, is_in_file) = (opened.write, false);
            self.writes.push(UnderWay {
                write,
                index,
                at,
                bytes,
                is_in_file,
            });
        }
    }

    fn go_on_with_write(&mut self, fails: bool) {
        let Some(mut it) = self.random.pick(&mut self.writes) else {
            return;
        };
        let is_current = self.case.outputs.is_current(it.write.output);
        if fails {
            // Its caller is told, and writes all of it again.
            let half = &it.bytes[..it.bytes.len() / 2];
            write_all_at(&it.write.file, half, it.at as u64).unwrap();
            if is_current {
                self.truths[it.index].landed[it.cells()].fill(false);
            }
        } else if !it.is_in_file {
            write_all_at(&it.write.file, &it.bytes, it.at as u64).unwrap();
            it.is_in_file = true;
            self.writes.push(it);
        } else if is_current {
            let journaled = &mut self.truths[it.index].journaled;
            journaled.push((it.at, it.bytes.clone()));
            self.record(it);
        }
    }

    fn record(&mut self, it: UnderWay) {
        self.truths[it.index].landed[it.cells()].fill(true);
        let range = it.at as u64..(it.at + it.bytes.len()) as u64;
        let noted = self
            .case
            .outputs
            .record(it.write, range, Some(crc32(&it.bytes)));
        if noted.is_to_verify {
            self.due.push(self.id(it.index));
        }
    }

    // As a call for events does.
    fn take_due(&mut self) {
        for (output, bad) in self.case.outputs.take_rewritten_parts() {
            self.checks.push((Reading::Part(output, bad), None));
        }
        self.due.extend(self.case.outputs.take_rechecks());
    }

    fn read(&self, reading: &Reading) -> bool {
        let crc_of = |file: Option<Arc<File>>, at: u64, len: u64| {
            let (file, mut bytes) = (file?, vec![0; len as usize]);
            read_at(&file, &mut bytes, at).ok()?;
            Some(crc32(&bytes))
        };
        match reading {
            Reading::Whole(whole) => {
                let len = total_len(&whole.member);
                let crc = match &whole.crcs {
                    Some(crcs) => combined(crcs, len),
                    None => crc_of(whole.file.clone(), 0, len),
                };
                crc.map(MemberChecksum::Crc32) == whole.member.checksum
            }
            Reading::Part(output, BadPart { part, .. }) => {
                let file = self.case.outputs.reader(output.0).ok().flatten();
                crc_of(file, part.offset, part.len) == part.crc32
            }
            Reading::Found(..) => true,
        }
    }

    // It begins, reads and answers at a step each.
    fn go_on_with_check(&mut self) {
        if let Some(id) = self.random.pick(&mut self.due) {
            let whole = self.case.outputs.start_verify(id);
            let reading = whole.map(|whole| Reading::Whole(Box::new(whole)));
            self.checks.extend(reading.map(|reading| (reading, None)));
        }
        let Some((reading, found)) = self.random.pick(&mut self.checks) else {
            return;
        };
        let Some(is_right) = found else {
            let found = Some(self.read(&reading));
            self.checks.push((reading, found));
            return;
        };
        let outputs = &mut self.case.outputs;
        match reading {
            Reading::Whole(whole) => match outputs.still_verifying(whole.check) {
                Err(again) => self.due.extend(again),
                Ok(()) if !is_right => outputs.refuse(whole.member.id, Failure::Damaged),
                Ok(()) => {
                    drop(whole.file);
                    self.put_in_place(whole.member.id);
                }
            },
            Reading::Part(output, bad) => outputs.end_part(output, bad, is_right),
            Reading::Found(id, check) => {
                if outputs.end_look(check, true) {
                    outputs.set_done(id, None);
                }
            }
        }
    }

    fn put_in_place(&mut self, id: MemberId) {
        let (staged, index) = (self.case.staged(id), id.header_offset() as usize);
        self.case.outputs.close_file(id);
        if let Ok(found) = std::fs::read(&staged) {
            let truth = &self.truths[index];
            assert_eq!(found, truth.contents, "{}: {id:?}", self.told);
            std::fs::rename(&staged, &truth.place).unwrap();
            self.case.outputs.set_done(id, None);
        } else {
            self.case.outputs.forget_written(id);
            self.forget(index);
            self.case.outputs.refuse(id, Failure::Damaged);
        }
    }

    // As another program may, while nothing here has it open.
    fn delete_staged(&mut self) {
        let id = self.id(0);
        if self.writes.is_empty() && self.checks.is_empty() {
            self.case.outputs.close_file(id);
            let _ = std::fs::remove_file(self.case.staged(id));
        }
    }

    // The files stay, and are checked for what the journals say was written there.
    fn restart(&mut self) {
        self.writes.clear();
        self.checks.clear();
        self.due.clear();
        self.case.outputs = Outputs::default();
        self.learn(true);
        for index in 0..self.truths.len() {
            self.truths[index].landed.fill(false);
            for (at, bytes) in self.truths[index].journaled.clone() {
                let id = self.id(index);
                if self.case.outputs.is_looking(id) {
                    continue;
                }
                let Some(opened) = self.case.open(id, false).unwrap() else {
                    continue;
                };
                let (write, is_in_file) = (opened.write, true);
                let mut found = vec![0; bytes.len()];
                let read = read_at(&write.file, &mut found, at as u64);
                if read.is_ok() && found == bytes {
                    self.record(UnderWay {
                        write,
                        index,
                        at,
                        bytes,
                        is_in_file,
                    });
                }
            }
        }
    }

    // Ends all that is under way. A member with all it needs is in place then.
    fn settle(&mut self) {
        self.take_due();
        while !(self.writes.is_empty() && self.checks.is_empty() && self.due.is_empty()) {
            if self.random.one_in(2) {
                self.go_on_with_write(false);
            } else {
                self.go_on_with_check();
            }
            self.take_due();
        }
        for truth in &self.truths {
            let id = truth.right.id;
            let is_right = std::fs::read(self.case.staged(id)).is_ok_and(|b| b == truth.contents)
                && self.case.outputs.member(id) == Some(&truth.right)
                && truth.landed.iter().all(|landed| *landed);
            assert!(
                !is_right || self.case.outputs.is_done(id),
                "{}: {id:?}",
                self.told
            );
        }
    }

    // Writes what is wrong or has not come.
    fn repair(&mut self) {
        for index in 0..self.truths.len() {
            let staged = std::fs::read(self.case.staged(self.id(index))).unwrap_or_default();
            for cell in 0..self.truths[index].landed.len() {
                let (truth, range) = (&self.truths[index], cell * CELL..(cell + 1) * CELL);
                let right = truth.contents[range.clone()].to_vec();
                if !truth.landed[cell] || staged.get(range.clone()) != Some(&right[..]) {
                    self.begin(index, range.start, right);
                }
            }
        }
    }

    fn run(mut self, seed: u64) {
        for step in 0..100 {
            self.told = format!("seed {seed}, step {step}");
            match self.random.below(36) {
                0..=8 => self.begin_write(),
                9..=17 => self.go_on_with_write(false),
                18..=20 => self.go_on_with_write(true),
                21..=22 => self.take_due(),
                23..=29 => self.go_on_with_check(),
                30 => self.delete_staged(),
                31 => self.learn(false),
                32 => self.learn(true),
                33..=34 => self.settle(),
                _ => self.restart(),
            }
        }
        self.learn(true);
        self.settle();
        self.repair();
        self.settle();
        for truth in &self.truths {
            assert_eq!(
                std::fs::read(&truth.place).ok().as_ref(),
                Some(&truth.contents),
                "seed {seed}"
            );
        }
    }
}

#[test]
fn whatever_the_order_a_member_is_put_in_place_once_it_is_right_and_only_then() {
    for seed in 1..=1000 {
        Model::new(seed).run(seed);
    }
}
