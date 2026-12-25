use super::*;

#[derive(Clone, Debug, Default)]
struct Table {
    complete: bool,
    finished: bool,
    rest_extracted: bool,
    stop: Option<StopReason>,
    members: Vec<Member>,
    ends: bool,
    lacks_headers: bool,
    lacks_past_stop: bool,
}

impl Facts for Table {
    fn is_complete(&self) -> bool {
        self.complete
    }

    fn is_finished(&self) -> bool {
        self.finished
    }

    fn is_rest_extracted(&self) -> bool {
        self.rest_extracted
    }

    fn stop(&self) -> Option<StopReason> {
        self.stop.clone()
    }

    fn members(&self) -> impl Iterator<Item = Member> {
        self.members.iter().copied()
    }

    fn ends(&self) -> bool {
        self.ends
    }

    fn lacks_headers(&self) -> bool {
        self.lacks_headers
    }

    fn lacks_past_stop(&self) -> bool {
        self.lacks_past_stop
    }
}

fn with(members: &[Member]) -> Table {
    Table {
        members: members.to_vec(),
        ..Table::default()
    }
}

fn stopped_by(stop: StopReason) -> Table {
    Table {
        stop: Some(stop),
        ..with(&[Member::InPlace])
    }
}

fn compressed() -> StopReason {
    StopReason::NotStored {
        volume: VolumeId::from_index(0),
        offset: 0,
        name: Vec::new(),
    }
}

fn finished(table: Table) -> Table {
    Table {
        finished: true,
        ..table
    }
}

#[test]
fn a_set_that_goes_on_waits() {
    use Member::{InPlace, Lacking};
    for table in [
        Table::default(),
        with(&[Lacking]),
        with(&[InPlace]),
        Table {
            lacks_headers: true,
            ..with(&[InPlace])
        },
        Table {
            ends: true,
            ..with(&[InPlace, Lacking])
        },
        Table {
            rest_extracted: true,
            ..Table {
                members: vec![Lacking],
                ..stopped_by(compressed())
            }
        },
    ] {
        assert_eq!(SetState::of(&table), SetState::Waiting, "{table:?}");
        assert!(!completes(&table), "{table:?}");
    }
}

#[test]
fn a_set_completes_once_its_members_are_in_place_and_no_more_is_coming() {
    let whole = with(&[Member::InPlace, Member::InPlace]);
    for (table, complete) in [
        (whole.clone(), false),
        (
            Table {
                ends: true,
                ..whole.clone()
            },
            true,
        ),
        (finished(whole.clone()), true),
        (
            finished(Table {
                lacks_headers: true,
                ..whole.clone()
            }),
            false,
        ),
        (finished(stopped_by(compressed())), false),
        (
            Table {
                rest_extracted: true,
                ..stopped_by(compressed())
            },
            true,
        ),
        (
            Table {
                rest_extracted: true,
                members: Vec::new(),
                ..stopped_by(compressed())
            },
            true,
        ),
        (
            Table {
                ends: true,
                ..with(&[Member::InPlace, Member::Damaged])
            },
            false,
        ),
        (
            Table {
                complete: true,
                ends: true,
                ..whole
            },
            false,
        ),
    ] {
        assert_eq!(completes(&table), complete, "{table:?}");
    }
}

#[test]
fn a_set_without_members_completes_only_once_its_headers_say_it_ends() {
    let mut empty = Table::default();
    assert_eq!(SetState::of(&empty), SetState::Waiting);
    assert_eq!(
        SetState::of(&finished(empty.clone())),
        SetState::NeedsRepair
    );
    assert!(!completes(&empty) && !completes(&finished(empty.clone())));
    empty.ends = true;
    assert!(completes(&empty) && completes(&finished(empty)));
}

#[test]
fn damage_asks_for_a_repair_at_once_and_what_never_came_once_the_set_is_finished() {
    let damaged_header = StopReason::HeaderChecksum {
        volume: VolumeId::from_index(0),
        offset: 0,
    };
    for damaged in [with(&[Member::Damaged]), stopped_by(damaged_header)] {
        assert_eq!(SetState::of(&damaged), SetState::NeedsRepair, "{damaged:?}");
    }
    let past_stop = Table {
        lacks_past_stop: true,
        ..stopped_by(compressed())
    };
    for (table, before) in [
        (with(&[Member::Lacking]), SetState::Waiting),
        (
            Table {
                lacks_headers: true,
                ..with(&[Member::InPlace])
            },
            SetState::Waiting,
        ),
        (past_stop, SetState::Stopped),
        (
            Table {
                rest_extracted: true,
                members: vec![Member::Lacking],
                ..stopped_by(compressed())
            },
            SetState::Waiting,
        ),
    ] {
        assert_eq!(SetState::of(&table), before, "{table:?}");
        let table = finished(table);
        assert_eq!(SetState::of(&table), SetState::NeedsRepair, "{table:?}");
    }
}

#[test]
fn what_only_waits_for_the_extraction_itself_is_not_lacking() {
    use Member::{InPlace, Lacking, Link, Pending, Unplaced};
    for (members, before, after) in [
        (&[Pending][..], SetState::Waiting, SetState::Waiting),
        (&[InPlace, Link], SetState::Waiting, SetState::Waiting),
        (&[Pending, Unplaced], SetState::Waiting, SetState::Waiting),
        (&[Link, Unplaced], SetState::Waiting, SetState::Failed),
        (
            &[Pending, Lacking],
            SetState::Waiting,
            SetState::NeedsRepair,
        ),
    ] {
        assert_eq!(SetState::of(&with(members)), before, "{members:?}");
        let table = finished(with(members));
        assert_eq!(SetState::of(&table), after, "{members:?}");
        assert!(!completes(&table), "{members:?}");
    }
}

#[test]
fn an_output_with_no_place_fails_the_set_once_nothing_else_is_due() {
    use Member::{Damaged, InPlace, Lacking, Unplaced};
    for (members, before, after) in [
        (
            &[InPlace, Unplaced][..],
            SetState::Waiting,
            SetState::Failed,
        ),
        (
            &[Lacking, Unplaced],
            SetState::Waiting,
            SetState::NeedsRepair,
        ),
        (
            &[Damaged, Unplaced],
            SetState::NeedsRepair,
            SetState::NeedsRepair,
        ),
    ] {
        assert_eq!(SetState::of(&with(members)), before, "{members:?}");
        assert_eq!(SetState::of(&finished(with(members))), after, "{members:?}");
    }
    let ended = Table {
        ends: true,
        ..with(&[InPlace, Unplaced])
    };
    assert_eq!(SetState::of(&ended), SetState::Failed);
    assert!(!completes(&ended));
    let stopped = Table {
        members: vec![Unplaced],
        ..stopped_by(compressed())
    };
    assert_eq!(SetState::of(&stopped), SetState::Stopped);
    let extracted = Table {
        rest_extracted: true,
        ..stopped
    };
    assert_eq!(SetState::of(&extracted), SetState::Failed);
}

#[test]
fn a_stop_is_for_extract_rest_unless_that_fails_on_it_too() {
    let (volume, offset, name) = (VolumeId::from_index(0), 0, Vec::new());
    for (stop, before, after) in [
        (compressed(), SetState::Stopped, SetState::Stopped),
        (
            StopReason::Solid { volume },
            SetState::Stopped,
            SetState::Stopped,
        ),
        (
            StopReason::FileEncryption {
                volume,
                offset,
                name,
            },
            SetState::Stopped,
            SetState::Stopped,
        ),
        (
            StopReason::Rar13 { volume },
            SetState::Stopped,
            SetState::Stopped,
        ),
        (
            StopReason::HeaderEncryption { volume },
            SetState::NeedsPassword,
            SetState::NeedsPassword,
        ),
        (
            StopReason::NoSignature { volume },
            SetState::Waiting,
            SetState::NeedsRepair,
        ),
        (
            StopReason::InvalidHeader { volume, offset },
            SetState::Waiting,
            SetState::Failed,
        ),
        (
            StopReason::VolumeSize {
                volume,
                size: 1,
                headers: 2,
            },
            SetState::Waiting,
            SetState::Failed,
        ),
    ] {
        let table = stopped_by(stop);
        assert_eq!(SetState::of(&table), before, "{table:?}");
        let table = finished(table);
        assert_eq!(SetState::of(&table), after, "{table:?}");
    }
}

#[test]
fn of_several_states_the_one_to_act_on_first_is_given() {
    let mut table = finished(Table {
        complete: true,
        members: vec![Member::Locked, Member::Damaged, Member::Lacking],
        lacks_past_stop: true,
        ..stopped_by(compressed())
    });
    assert_eq!(SetState::of(&table), SetState::Complete);
    table.complete = false;
    assert_eq!(SetState::of(&table), SetState::NeedsPassword);
    table.members.remove(0);
    assert_eq!(SetState::of(&table), SetState::NeedsRepair);
    table.members = vec![Member::InPlace, Member::Lacking];
    table.lacks_past_stop = false;
    assert_eq!(SetState::of(&table), SetState::Stopped);
}
