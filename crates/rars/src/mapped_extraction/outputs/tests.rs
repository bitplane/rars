use super::super::files::{read_at, write_all_at};
use super::super::{MappedExtraction, MappedOptions};
use super::*;
use crate::crc32::crc32;
use crate::volume_map::{MemberChecksum, MemberEncryption};

mod model;

const FIRST: &[u8] = b"the first part, ";
const LAST: &[u8] = b"and the last";

struct Case {
    root: crate::scratch::Scratch,
    set: MappedExtraction,
    outputs: Outputs,
}

impl Case {
    fn new(case: &str, known: Vec<MappedMember>) -> Self {
        let root = crate::scratch::case(case);
        let set = MappedExtraction::new(root.join("out"), MappedOptions::default()).unwrap();
        let mut outputs = Outputs::default();
        outputs.set_known(known);
        Self { root, set, outputs }
    }

    fn staged(&self, id: MemberId) -> PathBuf {
        self.root.join(format!("staged-{}", id.header_offset()))
    }

    fn open(&mut self, id: MemberId, create: bool) -> io::Result<Option<Opened>> {
        let (path, create_mode) = (self.staged(id), 0o666);
        let staging = |member: &MappedMember| {
            let covered = total_len(member);
            Ok(Staging {
                path,
                create_mode,
                covered,
            })
        };
        self.outputs.open(&self.set.shared, id, create, staging)
    }

    fn begin(&mut self, id: MemberId) -> Write {
        self.open(id, true).unwrap().unwrap().write
    }

    fn write(&mut self, id: MemberId, at: usize, bytes: &[u8]) -> Noted {
        let write = self.begin(id);
        write_all_at(&write.file, bytes, at as u64).unwrap();
        let range = at as u64..(at + bytes.len()) as u64;
        self.outputs.record(write, range, Some(crc32(bytes)))
    }

    fn check(&self, id: MemberId) -> Check {
        self.outputs.start_verify(id).unwrap().check
    }

    fn assert_verifies(&mut self, id: MemberId) {
        let check = self.check(id);
        assert_eq!(self.outputs.still_verifying(check), Ok(()));
    }

    fn stands(&self) -> Standing {
        self.outputs.standings().next().unwrap()
    }
}

// Each part is in a volume of its own, and all but the last record their CRC32.
fn member(header: u64, parts: &[&[u8]]) -> MappedMember {
    let (whole, name) = (parts.concat(), format!("member-{header}").into_bytes());
    let mut offset = 0;
    let part = |(index, data): (usize, &&[u8])| {
        offset += data.len() as u64;
        MemberPart {
            volume: VolumeId::from_index(index),
            volume_offset: 100,
            offset: offset - data.len() as u64,
            len: data.len() as u64,
            crc32: (index + 1 < parts.len()).then(|| crc32(data)),
        }
    };
    MappedMember {
        id: MemberId::new(VolumeId::from_index(0), header),
        name: name.clone(),
        size: whole.len() as u64,
        checksum: Some(MemberChecksum::Crc32(crc32(&whole))),
        checksum_mac: None,
        encryption: None,
        is_directory: false,
        is_link: false,
        meta: crate::ExtractedEntryMeta::new(name, None, 0, false),
        parts: parts.iter().enumerate().map(part).collect(),
        ends: true,
    }
}

fn case_of(case: &str, parts: &[&[u8]]) -> (Case, MemberId) {
    let member = member(7, parts);
    let id = member.id;
    (Case::new(case, vec![member]), id)
}

#[test]
fn a_member_written_to_during_its_check_is_checked_again() {
    let (mut case, id) = case_of("outputs-during-check", &[LAST]);
    assert!(!case.write(id, 4, &LAST[4..]).is_to_verify);
    assert_eq!(case.stands(), Standing::Lacking);
    assert!(case.write(id, 0, &LAST[..4]).is_to_verify);
    let check = case.check(id);
    assert!(
        !case.write(id, 2, &LAST[2..5]).is_to_verify,
        "it is due one"
    );
    assert_eq!(case.outputs.still_verifying(check), Err(Some(id)));

    let check = case.check(id);
    let write = case.begin(id);
    assert_eq!(case.outputs.still_verifying(check), Err(None));
    assert_eq!(case.stands(), Standing::Pending, "left to that write");
    assert!(case.outputs.record(write, 0..1, None).is_to_verify);
    case.assert_verifies(id);
}

#[test]
fn a_check_left_to_a_write_that_fails_or_brings_nothing_is_not_lost() {
    for (refused, fails) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut locked = member(7, &[LAST]);
        locked.encryption = Some(MemberEncryption::Rar30 { salt: None });
        let id = locked.id;
        let mut case = Case::new("outputs-left-to-write", vec![locked]);
        case.write(id, 0, LAST);
        if refused {
            case.outputs.refuse(id, Failure::Damaged);
            case.write(id, 0, LAST);
            assert_eq!(case.outputs.take_rechecks(), [id]);
        }
        let check = case.check(id);
        let write = case.begin(id);
        assert_eq!(case.outputs.still_verifying(check), Err(None));
        assert!(case.outputs.take_rechecks().is_empty(), "it may yet land");

        let is_to_verify = if fails {
            drop(write);
            false
        } else {
            let outputs = &mut case.outputs;
            let noted = outputs.record_encrypted(id, Some(write), 0..4, None, &[]);
            noted.is_to_verify
        };

        assert_eq!(is_to_verify, !refused && !fails);
        if !is_to_verify {
            assert_eq!(case.outputs.take_rechecks(), [id]);
        }
        case.assert_verifies(id);
    }
}

#[test]
fn a_refused_member_is_checked_again_when_asked_and_once_for_all_its_writes() {
    let (mut case, id) = case_of("outputs-refused", &[LAST]);
    case.write(id, 0, LAST);
    case.outputs.refuse(id, Failure::Unplaced);
    assert!(case.outputs.take_rechecks().is_empty(), "nothing written");
    for at in 0..3 {
        assert!(!case.write(id, at, &LAST[at..at + 1]).is_to_verify);
    }
    assert_eq!(case.stands(), Standing::Unplaced);
    assert_eq!(case.outputs.take_rechecks(), [id]);
    let check = case.check(id);
    case.write(id, 0, LAST);
    assert_eq!(case.outputs.still_verifying(check), Err(None));
    assert_eq!(case.stands(), Standing::Unplaced, "still being repaired");
    assert_eq!(case.outputs.take_rechecks(), [id]);
    case.assert_verifies(id);
}

#[test]
fn a_write_that_fails_has_the_file_read_again_and_one_that_only_read_does_not() {
    let (mut case, id) = case_of("outputs-failed-write", &[LAST]);
    case.write(id, 0, LAST);
    let check = case.check(id);
    drop(case.open(id, false).unwrap());
    assert_eq!(case.outputs.still_verifying(check), Ok(()));
    assert!(case.outputs.start_verify(id).unwrap().crcs.is_some());

    drop(case.begin(id));

    assert_eq!(case.outputs.still_verifying(check), Err(Some(id)));
    let crcs = case.outputs.start_verify(id).unwrap().crcs;
    assert!(crcs.is_none(), "they are of what was there before");
}

#[test]
fn a_bad_part_is_told_of_once_and_passes_only_by_a_check_after_its_last_write() {
    let (mut case, id) = case_of("outputs-bad-part", &[FIRST, LAST]);
    let bad = [0; FIRST.len()];
    assert_eq!(case.write(id, 0, &bad).bad, [VolumeId::from_index(0)]);
    assert_eq!(case.stands(), Standing::Damaged);
    assert!(case.outputs.take_rewritten_parts().is_empty());
    assert!(case.write(id, 0, FIRST).bad.is_empty());
    let (output, first) = case.outputs.take_rewritten_parts()[0];
    assert!(case.outputs.take_rewritten_parts().is_empty(), "taken");
    case.write(id, 0, &bad);
    case.outputs.end_part(output, first, true);
    assert_eq!(case.stands(), Standing::Damaged, "it read what was before");
    let (_, second) = case.outputs.take_rewritten_parts()[0];
    case.outputs.end_part(output, first, true);
    assert_eq!(case.stands(), Standing::Damaged, "nor once taken again");
    case.outputs.end_part(output, second, true);
    assert_eq!(case.stands(), Standing::Lacking, "as one still arriving");
    assert!(case.write(id, FIRST.len(), LAST).is_to_verify);
}

#[test]
fn nothing_begun_before_a_member_was_given_up_counts_for_its_successor() {
    let (mut case, id) = case_of("outputs-given-up", &[FIRST, LAST]);
    let bad = [0; FIRST.len()];
    case.write(id, 0, &bad);
    case.write(id, 0, &bad);
    let (output, part) = case.outputs.take_rewritten_parts()[0];
    let write = case.begin(id);
    case.outputs.give_up(id);
    assert!(!case.outputs.is_current(write.output));
    assert_eq!(
        case.stands(),
        Standing::Lacking,
        "that write is not its own"
    );
    case.write(id, 0, &bad);
    case.write(id, 0, &bad);
    assert_eq!(case.outputs.take_rewritten_parts().len(), 1);
    case.outputs.end_part(output, part, true);
    assert_eq!(case.stands(), Standing::Damaged, "its own part is bad");

    assert!(case.write(id, FIRST.len(), LAST).is_to_verify);
    let check = case.check(id);
    case.outputs.give_up(id);
    assert!(case.outputs.start_verify(id).is_none(), "due before");
    case.write(id, 0, &[FIRST, LAST].concat());
    assert_eq!(case.outputs.still_verifying(check), Err(None));
    case.assert_verifies(id);
}

#[test]
fn giving_a_member_up_keeps_its_file_in_place_and_never_writes_on_in_one_left_staged() {
    let (mut case, id) = case_of("outputs-given-up-files", &[LAST]);
    let staged = case.staged(id);
    case.write(id, 0, LAST);
    case.outputs.give_up(id);
    assert!(!staged.exists());
    std::fs::write(&staged, b"one that could not be deleted").unwrap();
    assert!(case.open(id, true).is_err());

    case.outputs.set_done(id, Some(staged.clone()));
    assert!(case.outputs.give_up(id).is_in_place && staged.exists());
}

#[test]
fn a_file_found_in_place_holds_writes_off_until_it_is_read() {
    let (mut case, id) = case_of("outputs-found", &[LAST]);
    let before = case.outputs.start_look(id);
    assert!(case.outputs.is_looking(id));
    case.outputs.give_up(id);
    assert!(!case.outputs.end_look(before, true), "given up meanwhile");
    assert_eq!(case.outputs.not_looked_for(), [id]);
    let check = case.outputs.start_look(id);
    assert_eq!(case.stands(), Standing::Pending);
    assert!(case.outputs.end_look(check, true));
    assert!(case.outputs.is_looked_for(id));
    assert_eq!(case.outputs.take_whole(), [id]);
}

#[test]
fn a_staged_file_that_is_gone_takes_what_was_known_of_it() {
    for parts in [&[LAST] as &[&[u8]], &[FIRST, LAST]] {
        let (mut case, id) = case_of("outputs-gone", parts);
        case.write(id, 0, &[0; FIRST.len()][..parts[0].len()]);
        let check = case.outputs.start_verify(id).map(|whole| whole.check);
        case.outputs.close_file(id);
        std::fs::remove_file(case.staged(id)).unwrap();

        let opened = case.open(id, true).unwrap().unwrap();

        assert!(opened.is_new && opened.had_any);
        drop(opened);
        assert_eq!(case.stands(), Standing::Lacking);
        let stale = check.map(|check| case.outputs.still_verifying(check));
        assert_eq!(stale, (parts.len() == 1).then_some(Err(None)));
        case.outputs.give_up(id);
        case.write(id, 1, &parts[0][1..3]);
        case.outputs.close_file(id);
        std::fs::remove_file(case.staged(id)).unwrap();
        assert!(case.write(id, 0, &parts.concat()).is_to_verify);
        let crcs = case.outputs.start_verify(id).unwrap().crcs.unwrap();
        assert!(combined(&crcs, total_len(&member(7, parts))).is_some());
    }
}
