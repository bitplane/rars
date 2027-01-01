#![cfg(feature = "write")]

use crate::archive_sets::{later, members, plain_sets, set, single, solid_sets};
use crate::data::xorshift;
use crate::scratch;
use crate::stdin_volume_sets::{build_set, cases, from_stdin};

use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ExtractOptions, ExtractionDecision,
    ExtractionErrorAction, MemberOutcome, ReadOptions, ReadProgress, ReadProgressEvent,
};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use MemberOutcome::{Failed, Skipped, Verified};

const THREADS: [usize; 3] = [1, 2, 8];
const FORMATS: [ArchiveVersion; 3] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

type Totals = (Option<u64>, Option<usize>);

// Keeps what is reported, checking what holds of every call.
#[derive(Default)]
struct Watch {
    busy: AtomicBool,
    seen: Mutex<Seen>,
}

#[derive(Default, Debug, Clone, PartialEq)]
struct Seen {
    totals: Option<Totals>,
    volumes: Vec<usize>,
    running: Vec<(usize, Vec<u8>)>,
    most_running: usize,
    started: usize,
    finished: Vec<(usize, MemberOutcome)>,
    completed: u64,
    advances: usize,
    ended: bool,
}

impl ReadProgress for Watch {
    fn report(&self, event: ReadProgressEvent<'_>) {
        assert!(!self.busy.swap(true, Ordering::SeqCst), "two at once");
        let seen = &mut *self.seen.lock().unwrap();
        assert!(!seen.ended, "{event:?} after the end");
        assert_eq!(
            seen.totals.is_none(),
            matches!(event, ReadProgressEvent::Started { .. })
        );
        match event {
            ReadProgressEvent::Started {
                total_bytes,
                total_members,
            } => seen.totals = Some((total_bytes, total_members)),
            ReadProgressEvent::VolumeStarted { volume_index } => seen.volumes.push(volume_index),
            ReadProgressEvent::MemberStarted { index, name } => {
                seen.running.push((index, name.to_vec()));
                seen.most_running = seen.most_running.max(seen.running.len());
                seen.started += 1;
            }
            ReadProgressEvent::Advanced {
                completed_bytes,
                total_bytes,
            } => {
                assert_eq!(Some(total_bytes), seen.totals.map(|(bytes, _)| bytes));
                assert!(completed_bytes > seen.completed);
                seen.completed = completed_bytes;
                seen.advances += 1;
            }
            ReadProgressEvent::MemberFinished {
                index,
                name,
                outcome,
            } => {
                let running = seen.running.iter().position(|(at, _)| *at == index);
                match running {
                    Some(at) => assert_eq!(seen.running.remove(at).1, name),
                    None => assert_eq!(outcome, Skipped, "{index} never started"),
                }
                seen.finished.push((index, outcome));
            }
            ReadProgressEvent::Finished => seen.ended = true,
            _ => panic!("{event:?}"),
        }
        self.busy.store(false, Ordering::SeqCst);
    }
}

fn watched<T>(archive: &Archive<'_>, read: impl FnOnce(Archive<'_>) -> T) -> (T, Seen) {
    let watch = Watch::default();
    let result = read(archive.with(|options| options.progress(&watch)));
    let seen = watch.seen.into_inner().unwrap();
    (result, seen)
}

// What a call that went through every member and failed at none reports.
fn whole(sizes: &[usize]) -> impl Fn(Seen, &str) + '_ {
    |seen, case| {
        let total = sizes.iter().sum::<usize>() as u64;
        assert_eq!(
            seen.totals,
            Some((Some(total), Some(sizes.len()))),
            "{case}"
        );
        let every: Vec<_> = (0..sizes.len()).map(|index| (index, Verified)).collect();
        assert_eq!(seen.finished, every, "{case}");
        assert_eq!(seen.started, sizes.len(), "{case}");
        assert_eq!((seen.completed, seen.ended), (total, true), "{case}");
    }
}

fn keep_all(_: &ArchiveMember) -> rars::Result<ExtractionDecision> {
    Ok(ExtractionDecision::Extract(Box::new(io::sink())))
}

#[test]
fn every_call_reports_each_member_when_names_repeat() {
    let dir = scratch::case("progress-repeated");
    let twins: [(&[u8], &[u8]); 4] = [
        (b"twin", b"the first"),
        (b"other", b"else"),
        (b"twin", b"and the second"),
        (b"twin", b""),
    ];
    let check = whole(&[9, 4, 14, 0]);
    for version in FORMATS {
        for threads in THREADS {
            let case = &format!("{version:?} on {threads}");
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(single(&twins, version), options).unwrap();
            let (result, seen) = watched(&archive, |archive| archive.test());
            result.unwrap();
            assert_eq!(seen.volumes, [], "{case}");
            check(seen, case);
            let (result, seen) = watched(&archive, |archive| archive.extract_to(keep_all));
            result.unwrap();
            check(seen, case);
            let every = archive.members().unwrap();
            let (result, seen) = watched(&archive, |archive| archive.read_many(every));
            result.unwrap();
            check(seen, case);
            let options = ExtractOptions::new().overwrite(rars::OverwritePolicy::Always);
            for options in [
                options,
                options.in_place(true),
                options.members(&[0, 1, 2, 3]),
            ] {
                let (result, seen) = watched(&archive, |archive| {
                    archive.extract_all_with_options(&*dir, options)
                });
                result.unwrap();
                check(seen, case);
            }
        }
    }
}

#[test]
fn a_set_reports_its_volumes_and_totals_at_any_thread_count() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let sizes: Vec<_> = set.members.iter().map(|(_, data)| data.len()).collect();
        let every: Vec<_> = (0..set.volumes.len()).collect();
        for threads in THREADS {
            let case = &format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
            let (result, tested) = watched(&archive, |archive| archive.test());
            result.unwrap();
            assert_eq!(tested.volumes, every, "{case}");
            whole(&sizes)(tested, case);
            let out = scratch::case("progress-set");
            let options = ExtractOptions::new();
            let (result, seen) = watched(&archive, |archive| {
                archive.extract_all_with_options(&*out, options)
            });
            result.unwrap();
            assert_eq!(seen.volumes, every, "{case}");
            whole(&sizes)(seen, case);
        }
    }
}

#[test]
fn arriving_volumes_have_no_totals() {
    for set in plain_sets().iter().chain(&solid_sets()) {
        let every: Vec<_> = (0..set.volumes.len()).collect();
        let total: usize = set.members.iter().map(|(_, data)| data.len()).sum();
        for threads in THREADS {
            let case = &format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let first = Archive::open_with_options(set.volumes[0].clone(), options).unwrap();
            let out = scratch::case("progress-arriving");
            let (result, seen) = watched(&first, |first| {
                first.arriving(later(&set.volumes)).extract_all(&*out)
            });
            result.unwrap();
            assert_eq!(seen.totals, Some((None, None)), "{case}");
            assert_eq!(seen.volumes, every, "{case}");
            let verified = (0..set.members.len()).map(|index| (index, Verified));
            assert_eq!(seen.finished, verified.collect::<Vec<_>>(), "{case}");
            assert_eq!((seen.completed, seen.ended), (total as u64, true), "{case}");
        }
    }
}

#[test]
fn arriving_members_count_whole_when_they_fail_or_are_skipped() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut set = set(version, false, false);
        let split: Vec<_> = (0..set.members.len())
            .filter(|&index| set.spans[index].len() > 1)
            .collect();
        let (broken, skipped) = (split[0], split[1]);
        // Inside its packed data, a volume before the one that it ends in.
        let volume = &mut set.volumes[set.spans[broken].start];
        let at = volume.len() - 200;
        volume[at] ^= 0x55;
        let handler = |_: &ArchiveMember, _: &Error| Ok(ExtractionErrorAction::Continue);
        let options = ReadOptions::new().on_member_error(&handler);
        let first = Archive::open_with_options(set.volumes[0].clone(), options).unwrap();
        let (result, seen) = watched(&first, |first| {
            let arriving = first.arriving(later(&set.volumes));
            arriving.extract_to(|member: &ArchiveMember| {
                if member.index() == skipped {
                    return Ok(ExtractionDecision::Skip);
                }
                keep_all(member)
            })
        });
        result.unwrap();
        assert!(seen.finished.contains(&(broken, Failed)), "{version:?}");
        assert!(seen.finished.contains(&(skipped, Skipped)), "{version:?}");
        let total: usize = set.members.iter().map(|(_, data)| data.len()).sum();
        assert_eq!(seen.completed, total as u64, "{version:?}");
    }
}

#[test]
fn a_member_of_unknown_size_counts_what_it_unpacks_to() {
    let data = xorshift(30_000, 0x9e37_79b9);
    for (version, stored) in cases() {
        let case = &format!("{version:?} stored={stored}");
        let volumes = from_stdin(build_set(version, stored, &data));
        let archive = Archive::open(volumes.clone()).unwrap();
        let (result, seen) = watched(&archive, |archive| archive.test());
        result.unwrap();
        whole(&[data.len()])(seen, case);

        let first = Archive::open(volumes[0].clone()).unwrap();
        let (result, seen) = watched(&first, |first| first.arriving(later(&volumes)).test());
        result.unwrap();
        assert_eq!(seen.totals, Some((None, None)), "{case}");
        assert_eq!(seen.completed, data.len() as u64, "{case}");
    }
}

#[cfg(feature = "parallel")]
#[test]
fn whole_members_of_a_volume_are_extracted_side_by_side() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let archive = Archive::open(set.volumes).unwrap();
    for (threads, together) in [(1, false), (8, rayon::current_num_threads() > 1)] {
        let archive = archive.with(|options| options.threads(threads));
        let out = scratch::case("progress-side-by-side");
        let (result, seen) = watched(&archive, |archive| archive.extract_all(&*out));
        result.unwrap();
        assert_eq!(seen.most_running > 1, together, "{threads}");
    }
}

#[test]
fn a_solid_member_decoded_to_be_skipped_is_skipped() {
    let sizes = [300, 200, 100];
    let mut builder = Builder::new(ArchiveVersion::Rar50).solid(true);
    for (name, data) in members(&sizes) {
        builder.add_bytes(name, data, None, None).unwrap();
    }
    let options = ReadOptions::new().solid_skip_budget(200);
    let archive = Archive::open_with_options(builder.to_bytes().unwrap(), options).unwrap();
    let (result, seen) = watched(&archive, |archive| {
        archive.extract_to(|member: &ArchiveMember| match member.index() {
            1 => Ok(ExtractionDecision::Skip),
            _ => keep_all(member),
        })
    });
    result.unwrap();
    assert_eq!(seen.finished, [(0, Verified), (1, Skipped), (2, Verified)]);
    assert_eq!((seen.started, seen.completed), (3, 600));
}

#[test]
fn a_call_with_nothing_to_read_still_starts_and_finishes() {
    let archive = single(&[(b"a", b"data")], ArchiveVersion::Rar50);
    let archive = Archive::open(archive).unwrap();
    let out = scratch::case("progress-nothing");
    let none = ExtractOptions::new().members(&[]);
    for (_, seen) in [
        watched(&archive, |archive| archive.read_many([]).map(drop).unwrap()),
        watched(&archive, |archive| {
            archive
                .extract_all_with_options(&*out, none)
                .map(drop)
                .unwrap()
        }),
        watched(&archive, |archive| {
            archive.extract_members_to(&[], keep_all).map(drop).unwrap()
        }),
    ] {
        assert_eq!(seen.totals, Some((Some(0), Some(0))));
        assert!(seen.ended && seen.finished.is_empty());
    }
}

#[test]
fn a_link_a_closure_leaves_out_is_skipped_even_when_decoded() {
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        for solid in [false, true] {
            let mut builder = Builder::new(version).solid(solid);
            for name in [b"file", b"next"] {
                builder
                    .add_bytes(name.to_vec(), b"data".to_vec(), None, None)
                    .unwrap();
            }
            builder
                .add_unix_symlink(b"link".to_vec(), b"file".to_vec(), false, None, None)
                .unwrap();
            let bytes = builder.to_bytes().unwrap();
            let archive = Archive::open(bytes).unwrap();
            let (result, seen) = watched(&archive, |archive| archive.extract_to(keep_all));
            result.unwrap();
            let outcomes = [(0, Verified), (1, Verified), (2, Skipped)];
            assert_eq!(seen.finished, outcomes, "{version:?} solid={solid}");
        }
    }
}

#[test]
fn a_set_with_a_volume_missing_has_no_totals_and_does_not_finish() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let dir = scratch::case("progress-missing");
    let paths = set.write(&dir, 0..set.volumes.len() - 1);
    let archive = Archive::open(&paths[0]).unwrap();
    let (result, seen) = watched(&archive, |archive| archive.test());
    assert_eq!(*result.unwrap_err().root_cause(), Error::MissingVolume);
    assert_eq!(seen.totals, Some((None, None)));
    assert!(!seen.ended);
    assert!(seen.finished.len() < set.members.len());
    assert!(seen.finished.contains(&(0, Verified)));
}

#[test]
fn members_listed_from_a_set_with_a_volume_missing_have_totals() {
    let set = set(ArchiveVersion::Rar50, true, false);
    let dir = scratch::case("progress-short");
    let paths = set.write(&dir, 0..set.volumes.len() - 1);
    let archive = Archive::open(&paths[0]).unwrap();
    let listed = archive.members().unwrap();
    let (read, seen) = watched(&archive, |archive| archive.read(&listed[0]));
    assert!(read.unwrap() == set.members[0].1);
    let size = set.members[0].1.len() as u64;
    assert_eq!(seen.totals, Some((Some(size), Some(1))));
    assert_eq!((seen.completed, seen.ended), (size, true));

    let (past, seen) = watched(&archive, |archive| {
        archive.extract_members_to(&[0, listed.len()], keep_all)
    });
    assert_eq!(*past.unwrap_err().root_cause(), Error::MissingVolume);
    assert_eq!(seen.totals, Some((None, None)));
}

#[test]
fn a_member_gone_past_has_failed_and_one_turned_down_is_skipped() {
    let dir = scratch::case("progress-failed");
    let four: [(&[u8], &[u8]); 4] = [
        (b"one", b"first"),
        (b"two", b"the broken one"),
        (b"three", b"third"),
        (b"four", b"last"),
    ];
    for version in FORMATS {
        let mut bytes = single(&four, version);
        let at = bytes.windows(14).position(|window| window == four[1].1);
        bytes[at.unwrap()] ^= 1;
        for threads in THREADS {
            let case = format!("{version:?} on {threads}");
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(bytes.clone(), options).unwrap();
            let handler = |_: &ArchiveMember, _: &Error| Ok(ExtractionErrorAction::Continue);
            let forgiving = archive.with(|options| options.on_member_error(&handler));
            let (result, seen) = watched(&forgiving, |archive| {
                archive.extract_to(|member: &ArchiveMember| match member.index() {
                    2 => Ok(ExtractionDecision::Skip),
                    _ => keep_all(member),
                })
            });
            result.unwrap();
            let outcomes = [(0, Verified), (1, Failed), (2, Skipped), (3, Verified)];
            assert_eq!(seen.finished, outcomes, "{case}");
            assert_eq!(seen.started, 3, "{case}");
            // What a member doesn't give is done with too.
            assert_eq!((seen.completed, seen.ended), (28, true), "{case}");

            let out = dir.join(format!("{version:?}-{threads}"));
            let (result, seen) = watched(&forgiving, |archive| archive.extract_all(&out));
            result.unwrap();
            let outcomes = [(0, Verified), (1, Failed), (2, Verified), (3, Verified)];
            assert_eq!(seen.finished, outcomes, "{case}");
            assert_eq!((seen.completed, seen.ended), (28, true), "{case}");

            // The error of a call that fails says which member it was.
            let (result, seen) = watched(&archive, |archive| archive.test());
            result.unwrap_err();
            assert_eq!(seen.finished, [(0, Verified)], "{case}");
            assert!(!seen.ended, "{case}");
        }
    }
}

#[test]
fn a_member_not_asked_for_is_reported_only_when_it_is_decoded() {
    let sizes = [300, 200, 100, 50];
    let made = members(&sizes);
    for solid in [false, true] {
        let mut builder = Builder::new(ArchiveVersion::Rar50).solid(solid);
        for (name, data) in &made {
            builder
                .add_bytes(name.clone(), data.clone(), None, None)
                .unwrap();
        }
        let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
        let every = archive.members().unwrap();
        let out = scratch::case("progress-chosen");
        let options = ExtractOptions::new().members(&[0, 2]);
        for (_, seen) in [
            watched(&archive, |archive| {
                archive.read_many([&every[2], &every[0]]).map(drop).unwrap()
            }),
            watched(&archive, |archive| {
                archive
                    .extract_all_with_options(&*out, options)
                    .map(drop)
                    .unwrap()
            }),
            watched(&archive, |archive| {
                archive
                    .extract_members_to(&[0, 2], keep_all)
                    .map(drop)
                    .unwrap()
            }),
        ] {
            let (totals, outcomes) = if solid {
                let outcomes = vec![(0, Verified), (1, Skipped), (2, Verified)];
                ((Some(600), Some(3)), outcomes)
            } else {
                ((Some(400), Some(2)), vec![(0, Verified), (2, Verified)])
            };
            assert_eq!(seen.totals, Some(totals), "solid={solid}");
            assert_eq!(seen.finished, outcomes, "solid={solid}");
            assert_eq!(seen.started, seen.finished.len(), "solid={solid}");
            assert_eq!(Some(seen.completed), totals.0, "solid={solid}");
        }
    }
}

#[test]
fn a_large_member_advances_while_it_is_read() {
    let dir = scratch::case("progress-large");
    let sizes = [5 << 20, 10];
    let made = members(&sizes);
    for (solid, volume) in [(false, None), (true, None), (false, Some(1 << 20))] {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(!solid)
            .solid(solid)
            .volume_size(volume);
        for (name, data) in &made {
            builder
                .add_bytes(name.clone(), data.clone(), None, None)
                .unwrap();
        }
        let volumes = match volume {
            Some(_) => builder.build_volumes(None).unwrap(),
            None => vec![builder.to_bytes().unwrap()],
        };
        for threads in THREADS {
            let case = &format!("solid={solid} volume={volume:?} on {threads}");
            // A member no larger than this is unpacked in memory, and counts at once.
            let options = ReadOptions::new()
                .threads(threads)
                .max_rar50_buffered_member_bytes(1 << 20);
            let archive = Archive::open_with_options(volumes.clone(), options).unwrap();
            let options = ExtractOptions::new().overwrite(rars::OverwritePolicy::Always);
            for (_, seen) in [
                watched(&archive, |archive| archive.test().unwrap()),
                watched(&archive, |archive| {
                    archive
                        .extract_all_with_options(&*dir, options)
                        .map(drop)
                        .unwrap()
                }),
            ] {
                assert!(seen.advances >= 3, "{case}: {}", seen.advances);
                whole(&sizes)(seen, case);
            }
        }
    }
}

#[test]
fn a_closure_can_be_told() {
    let archive = single(&[(b"a", b"data")], ArchiveVersion::Rar50);
    let names = Mutex::new(Vec::new());
    let progress = |event: ReadProgressEvent<'_>| {
        if let ReadProgressEvent::MemberStarted { name, .. } = event {
            names.lock().unwrap().push(name.to_vec());
        }
    };
    let options = ReadOptions::new().progress(&progress);
    Archive::open_with_options(archive, options)
        .unwrap()
        .test()
        .unwrap();
    assert_eq!(*names.lock().unwrap(), [b"a"]);
}
