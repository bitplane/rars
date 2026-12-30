use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// Random bytes with now and then a phrase that came before, as video compresses.
fn video(len: usize, seed: u32) -> Vec<u8> {
    let phrase = b"a phrase that comes again and again ";
    let mut data = contents(len, seed);
    for at in (500..len - phrase.len()).step_by(3000) {
        data[at..at + phrase.len()].copy_from_slice(phrase);
    }
    data
}

fn video_members() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("clip.mkv", video(2_300_000, 41)),
        ("sub/", Vec::new()),
        ("sub/notes.txt", b"compressible ".repeat(800)),
        ("sub/extra.mkv", video(900_000, 42)),
    ]
}

fn video_set(case: &str, volume_size: usize, configure: impl FnOnce(Builder) -> Builder) -> Set {
    let volumes = build(
        ArchiveVersion::Rar50,
        &video_members(),
        volume_size,
        |builder| configure(builder.store(false)),
    );
    let names = names(&volumes);
    Set::new(case, volumes, names)
}

fn open_rebuilding(set: &Set) -> (MappedExtraction, Vec<MappedVolume>) {
    let extraction = set.extraction();
    extraction.set_keep_journals(true);
    extraction.set_rebuild_packed(true);
    extraction.set_hold_budget(0);
    let volume = |index| extraction.volume(set.path(index), None, None, None);
    let volumes = (0..set.volumes.len())
        .map(|index| volume(index).unwrap())
        .collect();
    (extraction, volumes)
}

fn journals_len(set: &Set) -> u64 {
    (0..set.volumes.len())
        .map(|index| set.journal_len(index))
        .sum()
}

fn volumes_len(set: &Set) -> u64 {
    set.volumes.iter().map(|volume| volume.len() as u64).sum()
}

fn assert_extracted(set: &Set, case: &str) {
    let expected = set.root.join("expected");
    let expected = if expected.exists() {
        tree(&expected)
    } else {
        set.expected()
    };
    let out = tree(&set.out());
    let differ: Vec<_> = expected
        .iter()
        .filter(|(path, entry)| out.get(*path) != Some(entry))
        .map(|(path, _)| path)
        .collect();
    assert!(out == expected, "{case}: {differ:?}");
}

fn extracted(set: &Set) -> (MappedExtraction, Vec<MappedVolume>) {
    let (extraction, mapped) = open_rebuilding(set);
    set.write(&mapped, &shuffled(pieces(&set.volumes, 70_000), 3));
    extraction.extract_rest().unwrap();
    assert_eq!(extraction.status().state, SetState::Complete);
    (extraction, mapped)
}

#[test]
fn an_extracted_sets_journals_are_small_and_its_volumes_still_read_back_whole() {
    let set = video_set("mapped-rebuilt", 700_000, |builder| builder);
    let (extraction, mapped) = extracted(&set);

    assert_extracted(&set, "extracted");
    assert_reads_back_whole(&set.volumes, &mapped, "rebuilt");
    let (journals, volumes) = (journals_len(&set), volumes_len(&set));
    assert!(journals * 3 < volumes, "{journals} of {volumes}");
    for (volume, bytes) in mapped.iter().zip(&set.volumes) {
        assert_eq!(
            volume.received(),
            std::slice::from_ref(&(0..bytes.len() as u64))
        );
        for start in (0..bytes.len() - 333).step_by(61_111) {
            let mut some = vec![0; 333];
            volume.read_at(start as u64, &mut some).unwrap();
            assert!(some == bytes[start..start + 333], "start={start}");
        }
    }

    extraction.close(true).unwrap();
    assert_eq!(set.volume_files_left(), 0);
    assert_extracted(&set, "closed");
}

#[test]
fn a_set_that_compresses_well_keeps_its_journals() {
    let members = [
        ("one.txt", b"compressible, ".repeat(60_000)),
        ("two.txt", {
            let words = contents(300_000, 5);
            words
                .iter()
                .map(|byte| b"etaoin shrdlu.,\n"[usize::from(byte & 15)])
                .collect()
        }),
    ];
    let volumes = build(ArchiveVersion::Rar50, &members, 60_000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rebuilt-text", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = extracted(&set);

    assert_reads_back_whole(&volumes, &mapped, "text");
    assert!(journals_len(&set) > volumes_len(&set));
}

#[cfg(feature = "encryption")]
#[test]
fn an_encrypted_set_reads_back_whole_wherever_its_volumes_cut_a_cipher_block() {
    for volume_size in 700_000..700_004 {
        let set = video_set("mapped-rebuilt-encrypted", volume_size, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        })
        .with_password(PASSWORD);
        let (extraction, mapped) = extracted(&set);

        let case = format!("volumes of {volume_size}");
        assert_extracted(&set, &case);
        assert_reads_back_whole(&set.volumes, &mapped, &case);
        assert!(journals_len(&set) * 3 < volumes_len(&set), "{case}");
        extraction.close(false).unwrap();

        let (_extraction, mapped) = open_rebuilding(&set);
        assert_reads_back_whole(&set.volumes, &mapped, &format!("{case}, restarted"));
    }
}

#[test]
fn a_restarted_set_reads_back_whole_and_extracts_again_from_the_files_it_made() {
    let set = video_set("mapped-rebuilt-restart", 700_000, |builder| builder);
    let (extraction, mapped) = extracted(&set);
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (extraction, mapped) = open_rebuilding(&set);
    for (volume, bytes) in mapped.iter().zip(&set.volumes) {
        assert_eq!(
            volume.received(),
            std::slice::from_ref(&(0..bytes.len() as u64))
        );
    }
    extraction.extract_rest().unwrap();

    assert_eq!(extraction.status().state, SetState::Complete);
    assert_extracted(&set, "extracted again");
    assert_reads_back_whole(&set.volumes, &mapped, "extracted again");
    assert!(journals_len(&set) * 3 < volumes_len(&set));
}

#[test]
fn a_file_changed_or_lost_before_a_restart_leaves_only_what_was_made_from_it_unreceived() {
    let set = video_set("mapped-rebuilt-changed", 700_000, |builder| builder);
    let clip = set.out().join("clip.mkv");
    for change in ["a byte", "cut short", "removed"] {
        let (extraction, mapped) = extracted(&set);
        extraction.close(false).unwrap();
        drop((extraction, mapped));
        let mut bytes = fs::read(&clip).unwrap();
        bytes[1_300_000] ^= 1;
        match change {
            "a byte" => fs::write(&clip, &bytes).unwrap(),
            "cut short" => fs::write(&clip, &bytes[..1_300_000]).unwrap(),
            _ => fs::remove_file(&clip).unwrap(),
        }

        let (extraction, mapped) = open_rebuilding(&set);
        let received = received_sets(&mapped);
        let lost: u64 = received
            .iter()
            .zip(&set.volumes)
            .map(|(received, bytes)| bytes.len() as u64 - received.len())
            .sum();
        assert!(lost > 0, "{change}");
        assert!(change != "a byte" || lost < 1_200_000, "{lost}");
        for (index, received) in received.iter().enumerate() {
            for range in received.ranges() {
                let mut some = vec![0; (range.end - range.start) as usize];
                mapped[index].read_at(range.start, &mut some).unwrap();
                let expected = &set.volumes[index][range.start as usize..range.end as usize];
                assert!(some == expected, "{change}: volume {index}");
            }
        }
        set.write_unreceived(&mapped, &pieces(&set.volumes, 50_000));
        assert_reads_back_whole(&set.volumes, &mapped, change);
        if change == "cut short" {
            // Another file than the one it made, so it is not its to replace.
            assert!(extraction.extract_rest().is_err());
            fs::remove_file(&clip).unwrap();
        }
        extraction.extract_rest().unwrap();
        assert_extracted(&set, change);
        extraction.close(true).unwrap();
        fs::remove_dir_all(set.out()).unwrap();
    }
}

#[test]
fn a_file_that_changes_under_an_open_set_is_never_read_back_wrong() {
    let set = video_set("mapped-rebuilt-under", 700_000, |builder| builder);
    let (_extraction, mapped) = extracted(&set);
    let clip = set.out().join("clip.mkv");
    let mut bytes = fs::read(&clip).unwrap();
    bytes[1_300_000] ^= 1;
    fs::write(&clip, &bytes).unwrap();

    let failed = mapped
        .iter()
        .zip(&set.volumes)
        .filter(|(volume, bytes)| {
            let mut read = vec![0; bytes.len()];
            match volume.read_at(0, &mut read) {
                Ok(()) => {
                    assert!(read == **bytes);
                    false
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    true
                }
            }
        })
        .count();
    assert_eq!(failed, 1);
}

#[test]
fn a_block_repaired_where_the_data_was_let_go_of_reads_back_as_written() {
    let set = video_set("mapped-rebuilt-repair", 700_000, |builder| builder);
    let (extraction, mapped) = extracted(&set);
    let mut volumes = set.volumes.clone();
    let hole = 300_001..350_003;
    volumes[1][hole.clone()].fill(0x5a);
    mapped[1]
        .write_at(hole.start as u64, &volumes[1][hole])
        .unwrap();
    assert_reads_back_whole(&volumes, &mapped, "written");
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (_extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&volumes, &mapped, "restarted");
}

#[test]
fn the_same_is_let_go_of_at_any_thread_count() {
    let set = video_set("mapped-rebuilt-threads", 700_000, |builder| builder);
    let let_go = [1, 2, 8].map(|threads| {
        let _cap = crate::parallel::ThreadCap::set(Some(threads));
        let (extraction, mapped) = extracted(&set);
        assert_reads_back_whole(&set.volumes, &mapped, &format!("{threads} threads"));
        let state = extraction.shared.lock();
        let ledgers = state.volumes.iter().map(|volume| &volume.ledger);
        let let_go: Vec<Vec<_>> = ledgers
            .map(|ledger| {
                let (_, groups) = ledger.groups_from(0, usize::MAX);
                groups.iter().map(|group| group.range.clone()).collect()
            })
            .collect();
        drop(state);
        extraction.close(true).unwrap();
        fs::remove_dir_all(set.out()).unwrap();
        let_go
    });
    assert!(let_go[0].iter().all(|groups| groups.len() > 1));
    assert!(let_go[0] == let_go[1] && let_go[1] == let_go[2]);
}

#[test]
fn volumes_that_also_have_a_stored_members_data_keep_it_and_read_back_whole() {
    // Small enough to be stored for not compressing.
    let stored: Vec<_> = (0..180).map(|index| format!("stored{index}.bin")).collect();
    let mut members: Vec<_> = stored
        .iter()
        .map(|name| (name.as_str(), contents(5_000, 7)))
        .collect();
    members.extend(video_members());
    let volumes = build(ArchiveVersion::Rar50, &members, 700_000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rebuilt-mixed", volumes.clone(), names(&volumes));
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&volumes, 70_000));
    assert_eq!(extraction.status().members.len(), stored.len());
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "mixed");
    assert_reads_back_whole(&volumes, &mapped, "mixed");
    // The first two have those members, so the second keeps what else it has.
    assert!(set.journal_len(1) > 400_000, "{}", set.journal_len(1));
    let after: u64 = (2..volumes.len()).map(|index| set.journal_len(index)).sum();
    let packed: usize = volumes[2..].iter().map(Vec::len).sum();
    assert!(after * 3 < packed as u64, "{after} of {packed}");
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&volumes, &mapped, "restarted");
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "extracted again");
    assert_reads_back_whole(&volumes, &mapped, "extracted again");
}

#[test]
fn writes_that_race_with_letting_go_are_not_lost() {
    let set = video_set("mapped-rebuilt-race", 700_000, |builder| builder);
    let mut volumes = set.volumes.clone();
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    // Written over again and again with other bytes, once the decode is past them.
    let hole = 200_000..200_900;
    let done = std::sync::atomic::AtomicBool::new(false);
    let last = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            while !extraction.status().state.eq(&SetState::Complete) {
                std::thread::yield_now();
            }
            let mut fill = 0u8;
            loop {
                let over = done.load(std::sync::atomic::Ordering::Relaxed);
                fill = fill.wrapping_add(1);
                for volume in &mapped {
                    volume
                        .write_at(hole.start as u64, &vec![fill; hole.len()])
                        .unwrap();
                }
                if over {
                    return fill;
                }
            }
        });
        extraction.extract_rest().unwrap();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap()
    });
    for volume in &mut volumes {
        if volume.len() > hole.end {
            volume[hole.clone()].fill(last);
        }
    }
    let whole = volumes.len() - 1;
    assert_reads_back_whole(&volumes[..whole], &mapped, "raced");
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (_extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&volumes[..whole], &mapped, "restarted");
}

#[test]
fn a_crash_while_a_journal_is_replaced_or_filled_again_loses_nothing() {
    let set = video_set("mapped-rebuilt-crash", 700_000, |builder| builder);
    let journal = |index: usize| {
        let name = format!("{}{JOURNAL_SUFFIX}", set.names[index]);
        set.admin().join(name)
    };
    let (extraction, mapped) = extracted(&set);
    extraction.close(false).unwrap();
    drop((extraction, mapped));
    let small = fs::read(journal(1)).unwrap();
    // Half of the one that was to replace it, from before a rename that never came.
    let half = journal(1).with_extension("rars-journal-new");
    fs::write(&half, &small[..small.len() / 2]).unwrap();

    let (extraction, mapped) = open_rebuilding(&set);
    assert!(!half.exists());
    assert_reads_back_whole(&set.volumes, &mapped, "replacing");
    extraction.shared.take_back_let_go().unwrap();
    assert_reads_back_whole(&set.volumes, &mapped, "taken back");
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    // Cut off while its data was put back, with the file it is made from still there.
    let full = fs::read(journal(1)).unwrap();
    assert!(full.len() > 2 * small.len());
    fs::write(journal(1), &full[..full.len() * 2 / 3]).unwrap();
    let (extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&set.volumes, &mapped, "filling");
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "extracted again");
    extraction.close(true).unwrap();
    assert_eq!(set.volume_files_left(), 0);
}

#[test]
fn a_write_just_before_a_journal_lets_go_keeps_the_journal() {
    let set = video_set("mapped-rebuilt-late", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let mut volumes = set.volumes.clone();
    volumes[0][300_000..300_100].fill(0x5a);
    let late = extraction.handle(mapped[0].id());
    *extraction.shared.during_let_go.lock().unwrap() = Some(Box::new(move || {
        late.write_at(300_000, &[0x5a; 100]).unwrap()
    }));
    extraction.extract_rest().unwrap();

    assert_reads_back_whole(&volumes, &mapped, "late");
    assert!(set.journal_len(0) > volumes[0].len() as u64);
    assert!(set.journal_len(1) * 3 < volumes[1].len() as u64);
}

// Returns what starts a write and holds it up before its bytes are noted, and what lets it finish.
fn write_held_up(
    volume: MappedVolume,
    offset: u64,
    bytes: Vec<u8>,
) -> (impl FnOnce() + Send, impl FnOnce() + Send) {
    let (is_held_up, held_up) = std::sync::mpsc::channel();
    let (go_on, told_to) = std::sync::mpsc::channel();
    let (writing, writer) = std::sync::mpsc::channel();
    let start = move || {
        *volume.shared.during_write.lock().unwrap() = Some(Box::new(move || {
            is_held_up.send(()).unwrap();
            // Not for ever, so that a test that fails ends.
            let _ = told_to.recv_timeout(std::time::Duration::from_secs(30));
        }));
        let write = move || volume.write_at(offset, &bytes).unwrap();
        writing.send(std::thread::spawn(write)).unwrap();
        held_up.recv().unwrap();
    };
    let end = move || {
        let _ = go_on.send(());
        writer.recv().unwrap().join().unwrap();
    };
    (start, end)
}

#[test]
fn a_write_under_way_as_a_journal_lets_go_is_not_lost() {
    let set = video_set("mapped-rebuilt-under-way", 700_000, |builder| builder);
    let mut volumes = set.volumes.clone();
    volumes[0][300_000..300_100].fill(0x5a);
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    extraction.set_hold_budget(BUDGET);
    let (start, end) = write_held_up(mapped[0].clone(), 300_000, vec![0x5a; 100]);
    *extraction.shared.before_let_go.lock().unwrap() = Some(Box::new(start));
    *extraction.shared.during_let_go.lock().unwrap() = Some(Box::new(end));
    extraction.extract_rest().unwrap();

    assert_reads_back_whole(&volumes, &mapped, "under way");
    assert!(journals_len(&set) * 3 < volumes_len(&set));
    extraction.close(false).unwrap();
    drop((extraction, mapped));
    let (_extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&volumes, &mapped, "restarted");
}

fn assert_a_late_change_stays(case: &str, set: Set) {
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let mut volumes = set.volumes.clone();
    volumes[0][300_000..300_100].fill(0x5a);
    let late = extraction.handle(mapped[0].id());
    *extraction.shared.before_let_go.lock().unwrap() = Some(Box::new(move || {
        late.write_at(300_000, &[0x5a; 100]).unwrap()
    }));
    extraction.extract_rest().unwrap();

    assert_reads_back_whole(&volumes, &mapped, case);
    assert!(journals_len(&set) * 3 < volumes_len(&set), "{case}");
}

#[test]
fn what_a_late_write_changed_is_not_let_go_of() {
    let set = video_set("mapped-rebuilt-changed-volume", 700_000, |builder| builder);
    assert_a_late_change_stays("late", set);
}

#[cfg(feature = "encryption")]
#[test]
fn ciphertext_a_late_write_changed_is_not_let_go_of() {
    let set = video_set("mapped-rebuilt-changed-cipher", 700_000, |builder| {
        builder.password(Some(PASSWORD.to_vec()))
    });
    assert_a_late_change_stays("late ciphertext", set.with_password(PASSWORD));
}

#[test]
fn blocks_a_filter_changed_stay_and_the_rest_is_let_go_of() {
    use crate::{FilterKind, FilterPolicy, FilterSpec};

    let mut clip = video(2_300_000, 41);
    // Calls to near addresses, which the filter changes.
    for at in (400_000..1_000_000).step_by(97) {
        clip[at] = 0xe8;
        clip[at + 3..at + 5].fill(0);
    }
    let mapped_with = |case: &str, policy| {
        let members = [("clip.mkv", clip.clone())];
        let volumes = build(ArchiveVersion::Rar50, &members, 700_000, |builder| {
            builder.store(false).filter_policy(Some(policy))
        });
        let case = format!("mapped-rebuilt-filter-{case}");
        let set = Set::new(&case, volumes.clone(), names(&volumes));
        let (extraction, mapped) = extracted(&set);
        assert_extracted(&set, &case);
        assert_reads_back_whole(&volumes, &mapped, &case);
        extraction.close(false).unwrap();
        drop((extraction, mapped));
        let (_extraction, mapped) = open_rebuilding(&set);
        assert_reads_back_whole(&volumes, &mapped, &case);
        let lens = (0..volumes.len()).map(|index| set.journal_len(index));
        lens.collect::<Vec<_>>()
    };

    let without = mapped_with("none", FilterPolicy::None);
    // In the middle of the first volume, and over the whole blocks either side of where it ends.
    for range in [500_000..510_000, 640_000..760_000] {
        let policy = FilterPolicy::Explicit(FilterSpec::range(FilterKind::E8, range.clone()));
        let with = mapped_with(&format!("{}", range.start), policy);
        let kept = with[0] + with[1] - without[0] - without[1];
        // The blocks it is in, of 64 KiB each, and no more.
        let blocks = range.start / 65536 * 65536..range.end.next_multiple_of(65536);
        assert!(
            kept >= range.len() as u64 && kept <= blocks.len() as u64,
            "{range:?}: {kept}"
        );
        assert!(
            with[2] < without[2] + 1000,
            "{range:?}: {with:?} {without:?}"
        );
    }
    let delta = FilterPolicy::explicit(FilterKind::Delta { channels: 2 });
    let all = mapped_with("all", delta);
    assert!(all[..3].iter().all(|&len| len > 700_000), "{all:?}");
}

#[test]
fn a_volume_that_would_save_less_than_half_keeps_its_journal() {
    let words = contents(1_200_000, 5);
    let text = words
        .iter()
        .map(|byte| b"etaoin shrdlu.,\n"[usize::from(byte & 15)])
        .collect();
    let members = [("clip.mkv", video(300_000, 6)), ("text.txt", text)];
    let volumes = build(ArchiveVersion::Rar50, &members, 850_000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rebuilt-half", volumes.clone(), names(&volumes));
    let (_extraction, mapped) = extracted(&set);

    assert_reads_back_whole(&volumes, &mapped, "half");
    assert!(set.journal_len(0) > volumes[0].len() as u64);
}

#[test]
fn a_journal_that_once_failed_to_be_written_still_lets_go() {
    let set = video_set("mapped-rebuilt-failed", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    let order = pieces(&set.volumes, 70_000);
    set.write(&mapped, &order[..1]);
    mapped[0].close();
    let journal = set.journal_path(0);
    let away = journal.with_extension("away");
    fs::rename(&journal, &away).unwrap();
    set.write(&mapped, &order[1..2]);
    assert_eq!(mapped[0].received(), std::slice::from_ref(&(0..70_000)));
    fs::rename(&away, &journal).unwrap();
    set.write(&mapped, &order[2..]);
    extraction.extract_rest().unwrap();

    assert_extracted(&set, "failed");
    assert_reads_back_whole(&set.volumes, &mapped, "failed");
    for (index, volume) in set.volumes.iter().enumerate() {
        let len = set.journal_len(index);
        assert!(len * 3 < volume.len() as u64, "volume {index}: {len}");
    }
}

fn write_volumes(set: &Set, mapped: &[MappedVolume], indexes: Range<usize>) {
    let mut pieces = pieces(&set.volumes, 70_000);
    pieces.retain(|(index, ..)| indexes.contains(index));
    set.write(mapped, &pieces);
}

// Writes all but the last volume of `set`, with a wrong byte at 300,000 in the one before it;
// returns what the set is once the last is written too, and the index of the wrong one.
fn write_damaged(set: &Set, mapped: &[MappedVolume]) -> (Vec<Vec<u8>>, usize) {
    let last = set.volumes.len() - 1;
    write_volumes(set, mapped, 0..last);
    let mut volumes = set.volumes.clone();
    volumes[last - 1][300_000] ^= 1;
    let wrong = &volumes[last - 1][300_000..300_001];
    mapped[last - 1].write_at(300_000, wrong).unwrap();
    (volumes, last - 1)
}

// Ends a decode that would wait for ever for what a failed test no longer writes.
struct ClosesOnPanic<'e>(&'e MappedExtraction);

impl Drop for ClosesOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Its lock may be poisoned.
            let close = std::panic::AssertUnwindSafe(|| self.0.close(false));
            let _ = std::panic::catch_unwind(close);
        }
    }
}

// Extracts a set that waits for something, and does `then` once its first `count` volumes are
// let go of.
fn extract_past(
    set: &Set,
    extraction: &MappedExtraction,
    count: usize,
    then: impl FnOnce(),
) -> crate::Result<crate::ExtractedDir> {
    std::thread::scope(|scope| {
        let _closes = ClosesOnPanic(extraction);
        let extracting = scope.spawn(|| extraction.extract_rest());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let is_full = |index| set.journal_len(index) * 3 > set.volumes[index].len() as u64;
        while (0..count).any(is_full) {
            assert!(!extracting.is_finished() && std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        then();
        extracting.join().unwrap()
    })
}

fn decoded_links(set: &Set) -> usize {
    let entries = fs::read_dir(set.out().join(".rars-mapped"));
    let names = entries.into_iter().flatten().map(|entry| entry.unwrap());
    names
        .filter(|entry| entry.file_name().to_string_lossy().contains("-decoded"))
        .count()
}

#[test]
fn a_volume_is_let_go_of_while_the_ones_after_it_are_decoded() {
    let set = video_set("mapped-rebuilt-during", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    let last = set.volumes.len() - 1;
    write_volumes(&set, &mapped, 0..last);
    // It can't end before the last volume is there.
    let extracted = extract_past(&set, &extraction, 1, || {
        assert!(!set.out().join("sub/extra.mkv").exists());
        assert!(decoded_links(&set) > 0);
        assert_reads_back_whole(&set.volumes[..last], &mapped[..last], "decoding");
        write_volumes(&set, &mapped, last..last + 1);
    });
    extracted.unwrap();
    assert_extracted(&set, "extracted");
    assert_eq!(decoded_links(&set), 0);
    assert_reads_back_whole(&set.volumes, &mapped, "extracted");
}

#[test]
fn a_failed_decode_leaves_volumes_that_read_back_whole_and_extract_once_repaired() {
    for restarts in [false, true] {
        let set = video_set("mapped-rebuilt-failed", 700_000, |builder| builder);
        let (mut extraction, mut mapped) = open_rebuilding(&set);
        let (volumes, index) = write_damaged(&set, &mapped);
        let last = index + 1..index + 2;
        let failed = extract_past(&set, &extraction, index, || {
            write_volumes(&set, &mapped, last)
        });
        assert_eq!(
            failed.unwrap_err().kind(),
            crate::ErrorKind::ChecksumMismatch
        );

        assert!(!set.out().join("clip.mkv").exists());
        assert_reads_back_whole(&volumes, &mapped, "failed");
        if restarts {
            extraction.close(false).unwrap();
            drop((extraction, mapped));
            (extraction, mapped) = open_rebuilding(&set);
            assert_reads_back_whole(&volumes, &mapped, "restarted");
        }
        mapped[index]
            .write_at(300_000, &set.volumes[index][300_000..300_001])
            .unwrap();
        extraction.extract_rest().unwrap();
        assert_extracted(&set, "repaired");
        assert_eq!(decoded_links(&set), 0);
        assert!(journals_len(&set) * 3 < volumes_len(&set));
        assert_reads_back_whole(&set.volumes, &mapped, "repaired");
    }
}

#[test]
fn a_failed_decode_of_volumes_padded_past_their_end_is_not_done_again() {
    let mut set = video_set("mapped-rebuilt-padded", 700_000, |builder| builder);
    let last = set.volumes.len() - 1;
    for volume in &mut set.volumes[..last] {
        volume.extend([0; 18]);
    }
    let extraction = set.extraction();
    extraction.set_keep_journals(true);
    extraction.set_rebuild_packed(true);
    extraction.set_hold_budget(0);
    let mapped: Vec<_> = (0..=last)
        .map(|index| {
            let size = set.volumes[index].len() as u64;
            let volume = extraction.volume(set.path(index), None, Some(size), None);
            volume.unwrap()
        })
        .collect();
    let replaced = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&replaced);
    before_each_is_replaced(
        &extraction.shared,
        Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let mut volumes = set.volumes.clone();
    let wrong = last - 1;
    volumes[wrong][300_000] ^= 1;
    // Where a volume ends is known only once it is being decoded.
    let end = |index: usize| volumes[index].len() - 30;
    for index in 0..last {
        mapped[index]
            .write_at(0, &volumes[index][..end(index)])
            .unwrap();
    }
    let failed = while_it_waits(&extraction, || {
        for index in 0..last {
            let rest = &volumes[index][end(index)..];
            mapped[index].write_at(end(index) as u64, rest).unwrap();
        }
        mapped[last].write_at(0, &volumes[last]).unwrap();
    });
    assert_eq!(
        failed.unwrap_err().kind(),
        crate::ErrorKind::ChecksumMismatch
    );
    // Each volume's journal once.
    let replaced = replaced.load(Ordering::Relaxed);
    assert!((1..=last + 1).contains(&replaced), "{replaced}");
    assert_reads_back_whole(&volumes, &mapped, "failed");

    let right = &set.volumes[wrong][300_000..300_001];
    mapped[wrong].write_at(300_000, right).unwrap();
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "repaired");
    assert_reads_back_whole(&set.volumes, &mapped, "repaired");
}

#[test]
fn nothing_is_made_again_to_explain_a_volume_that_is_missing() {
    let set = video_set("mapped-rebuilt-missing", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    // The clip ends in the volume before last.
    let there = set.volumes.len() - 2;
    write_volumes(&set, &mapped, 0..there);
    let failed = extract_past(&set, &extraction, 1, || {
        extraction.finish().unwrap();
    });
    assert_eq!(
        failed.unwrap_err().root_cause(),
        &crate::Error::MissingVolume
    );
    assert_eq!(extraction.shared.rebuilt.ranges(), []);
    assert_reads_back_whole(&set.volumes[..there], &mapped[..there], "missing");
}

#[test]
fn closing_after_a_failed_decode_leaves_nothing_of_it() {
    let set = video_set("mapped-rebuilt-failed-closed", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    let (_, index) = write_damaged(&set, &mapped);
    let last = index + 1..index + 2;
    extract_past(&set, &extraction, index, || {
        write_volumes(&set, &mapped, last)
    })
    .unwrap_err();
    assert!(decoded_links(&set) > 0);
    extraction.close(true).unwrap();
    assert_eq!((decoded_links(&set), set.volume_files_left()), (0, 0));
}

#[test]
fn told_not_to_while_it_decodes_it_lets_go_of_no_more() {
    let set = video_set("mapped-rebuilt-told", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let shared = Arc::clone(&extraction.shared);
    *extraction.shared.during_let_go.lock().unwrap() = Some(Box::new(move || {
        shared
            .rebuild_packed
            .store(false, std::sync::atomic::Ordering::Relaxed)
    }));
    extraction.extract_rest().unwrap();

    assert_extracted(&set, "extracted");
    assert!(set.journal_len(0) * 3 < set.volumes[0].len() as u64);
    for (index, volume) in set.volumes.iter().enumerate().skip(1) {
        assert!(set.journal_len(index) > volume.len() as u64, "{index}");
    }
    assert_reads_back_whole(&set.volumes, &mapped, "told");
}

#[test]
fn where_files_can_have_no_second_name_volumes_are_let_go_of_at_the_end() {
    let set = video_set("mapped-rebuilt-unlinkable", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let volume = extraction.shared.lock().volumes[0].ledger.identity();
    let taken = set.out().join(format!(".rars-mapped/{volume}-decoded0"));
    let takes = taken.clone();
    *extraction.shared.during_create.lock().unwrap() =
        Some(Box::new(move || fs::create_dir_all(takes).unwrap()));
    extraction.extract_rest().unwrap();

    assert!(taken.is_dir());
    assert!(journals_len(&set) * 3 < volumes_len(&set));
    assert_reads_back_whole(&set.volumes, &mapped, "unlinkable");
}

#[test]
fn reading_on_makes_what_follows_again_and_reading_elsewhere_does_not() {
    let set = video_set("mapped-rebuilt-ahead", 1_400_000, |builder| builder);
    let (extraction, mapped) = extracted(&set);
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let (extraction, mapped) = open_rebuilding(&set);
    let (_, groups) = extraction.shared.lock().volumes[1]
        .ledger
        .groups_from(0, usize::MAX);
    let ranges: Vec<_> = groups.iter().map(|group| group.range.clone()).collect();
    assert!(ranges.len() > 6);
    let read = |range: Range<u64>| {
        let mut bytes = vec![0; (range.end - range.start) as usize];
        mapped[1].read_at(range.start, &mut bytes).unwrap();
        assert!(bytes == set.volumes[1][range.start as usize..range.end as usize]);
        extraction.shared.rebuilt.ranges()
    };
    assert_eq!(read(ranges[0].start..ranges[0].start + 100), ranges[..1]);
    // Starts in the one that is there and ends in the next.
    let across = ranges[1].start - 50..ranges[1].start + 50;
    assert_eq!(read(across), ranges[..3]);
    assert_eq!(read(ranges[2].clone()), ranges[..3]);
    let elsewhere = [&ranges[..3], &ranges[5..6]].concat();
    assert_eq!(read(ranges[5].clone()), elsewhere);
}

#[test]
fn closing_ends_a_decode_and_a_restart_goes_on_from_what_it_let_go_of() {
    let set = video_set("mapped-rebuilt-closed", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    let last = set.volumes.len() - 1;
    write_volumes(&set, &mapped, 0..last);
    let closed = extract_past(&set, &extraction, 1, || extraction.close(false).unwrap());
    closed.unwrap_err();
    drop((extraction, mapped));

    let (extraction, mapped) = open_rebuilding(&set);
    assert!(set.journal_len(0) * 3 < set.volumes[0].len() as u64);
    assert_reads_back_whole(&set.volumes[..last], &mapped[..last], "restarted");
    write_volumes(&set, &mapped, last..last + 1);
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "restarted");
    assert_eq!(decoded_links(&set), 0);
    assert_reads_back_whole(&set.volumes, &mapped, "extracted");
}

#[test]
fn a_decode_after_a_failed_one_lets_go_as_it_goes_too() {
    let set = video_set("mapped-rebuilt-again", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    let last = set.volumes.len() - 1;
    write_volumes(&set, &mapped, 0..last - 1);
    let right = &set.volumes[1][300_000..300_001];
    mapped[1].write_at(300_000, &[right[0] ^ 1]).unwrap();
    // The clip ends in the volume before last.
    let failed = extract_past(&set, &extraction, 1, || {
        write_volumes(&set, &mapped, last - 1..last)
    });
    failed.unwrap_err();
    assert_eq!(decoded_links(&set), 1);
    mapped[1].write_at(300_000, right).unwrap();

    let let_go = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lets_go = Arc::clone(&let_go);
    *extraction.shared.during_let_go.lock().unwrap() = Some(Box::new(move || {
        lets_go.store(true, std::sync::atomic::Ordering::Relaxed)
    }));
    std::thread::scope(|scope| {
        let _closes = ClosesOnPanic(&extraction);
        let extracting = scope.spawn(|| extraction.extract_rest());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        // It can't end, as the last volume is not there.
        while !let_go.load(std::sync::atomic::Ordering::Relaxed) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        write_volumes(&set, &mapped, last..last + 1);
        extracting.join().unwrap().unwrap();
    });
    assert_extracted(&set, "extracted again");
    assert_reads_back_whole(&set.volumes, &mapped, "extracted again");
}

const BLOCK: usize = 50_000;

// PAR2's first recovery block, which adds up all the data blocks as they are.
fn add_up<'b>(blocks: impl Iterator<Item = &'b [u8]>) -> Vec<u8> {
    let mut sum = vec![0; BLOCK];
    for block in blocks {
        for (sum, byte) in sum.iter_mut().zip(block) {
            *sum ^= byte;
        }
    }
    sum
}

// Repairs the one block of `set` that is damaged as PAR2 does, from the others as they read back.
fn repair(set: &Set, mapped: &[MappedVolume]) {
    let block = |volumes: &[Vec<u8>], (index, start, len): (usize, u64, usize)| {
        volumes[index][start as usize..start as usize + len].to_vec()
    };
    let blocks = pieces(&set.volumes, BLOCK);
    let recovery = add_up(
        blocks
            .iter()
            .map(|&(index, start, len)| &set.volumes[index][start as usize..start as usize + len]),
    );
    let volumes = mapped.iter().zip(&set.volumes);
    let read: Vec<_> = volumes
        .map(|(volume, bytes)| read_back(volume, bytes.len()))
        .collect();
    let (good, damaged): (Vec<_>, Vec<_>) = blocks.into_iter().partition(|&at| {
        crate::crc32::crc32(&block(&read, at)) == crate::crc32::crc32(&block(&set.volumes, at))
    });
    let [(index, start, len)] = damaged[..] else {
        panic!("not one damaged block but {damaged:?}");
    };
    let others = good
        .iter()
        .map(|&(index, start, len)| &read[index][start as usize..start as usize + len]);
    let repaired = add_up(others.chain([&recovery[..]]));
    mapped[index].write_at(start, &repaired[..len]).unwrap();
}

fn assert_repairs(case: &str, configure: impl Fn(Builder) -> Builder, password: Option<&[u8]>) {
    let open = |damage: &str| {
        let mut set = video_set(
            &format!("mapped-rebuilt-par2-{case}-{damage}"),
            700_000,
            &configure,
        );
        set.password = password.map(<[u8]>::to_vec);
        let (extraction, mapped) = open_rebuilding(&set);
        (set, extraction, mapped)
    };
    let assert_repaired = |set: &Set, mapped: &[MappedVolume], damage: &str| {
        assert_extracted(set, damage);
        assert_reads_back_whole(&set.volumes, mapped, damage);
        assert!(journals_len(set) * 3 < volumes_len(set), "{damage}");
        assert_eq!(decoded_links(set), 0);
    };
    let but_one = |set: &Set| {
        let mut blocks = pieces(&set.volumes, BLOCK);
        blocks.retain(|&(index, start, _)| (index, start) != (3, 300_000));
        blocks
    };

    // The decode waits for a block that never comes, and carries on once it is repaired.
    let (set, extraction, mapped) = open("missing");
    set.write(&mapped, &but_one(&set));
    let extracted = extract_past(&set, &extraction, 3, || repair(&set, &mapped));
    extracted.unwrap();
    assert_repaired(&set, &mapped, "missing");

    // It ends without that block, and is done again.
    let (set, extraction, mapped) = open("finished");
    set.write(&mapped, &but_one(&set));
    let ended = extract_past(&set, &extraction, 3, || {
        extraction.finish().unwrap();
    });
    ended.unwrap_err();
    repair(&set, &mapped);
    extraction.extract_rest().unwrap();
    assert_repaired(&set, &mapped, "finished");

    // Only the checksum of a file shows that a block is wrong.
    let (set, extraction, mapped) = open("wrong");
    let (_, index) = write_damaged(&set, &mapped);
    let failed = extract_past(&set, &extraction, index, || {
        write_volumes(&set, &mapped, index + 1..index + 2)
    });
    failed.unwrap_err();
    repair(&set, &mapped);
    extraction.extract_rest().unwrap();
    assert_repaired(&set, &mapped, "wrong");
}

#[test]
fn a_block_is_repaired_from_the_others_of_volumes_that_were_let_go_of() {
    assert_repairs("plain", |builder| builder, None);
}

#[cfg(feature = "encryption")]
#[test]
fn a_block_of_ciphertext_is_repaired_from_the_others_of_volumes_that_were_let_go_of() {
    let configure = |builder: Builder| builder.password(Some(PASSWORD.to_vec()));
    assert_repairs("encrypted", configure, Some(PASSWORD));
}

// Copies what is in `from`, but for what goes meanwhile.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).into_iter().flatten().flatten() {
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if from.is_dir() {
            copy_dir(&from, &to);
        } else if let Err(error) = fs::copy(&from, &to) {
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }
}

// What a crash would leave of `set` now.
fn crashed(set: &Set, case: &str) -> Set {
    let mut left = Set::new(case, set.volumes.clone(), set.names.clone());
    left.password = set.password.clone();
    copy_dir(&set.admin(), &left.admin());
    copy_dir(&set.out(), &left.out());
    left
}

// Calls `each` whenever a journal is about to be replaced.
fn before_each_is_replaced(shared: &Arc<Shared>, each: Arc<dyn Fn() + Send + Sync>) {
    let next = Arc::clone(shared);
    *shared.during_let_go.lock().unwrap() = Some(Box::new(move || {
        each();
        before_each_is_replaced(&next, each);
    }));
}

#[test]
fn a_crash_at_any_step_of_replacing_a_journal_has_nothing_fetched_again() {
    let set = Arc::new(video_set("mapped-rebuilt-steps", 700_000, |builder| {
        builder
    }));
    let journal = |set: &Set, index: usize| {
        let name = format!("{}{JOURNAL_SUFFIX}", set.names[index]);
        set.admin().join(name)
    };
    let steps = Arc::new(Mutex::new(Vec::new()));
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let (taken, of) = (Arc::clone(&steps), Arc::clone(&set));
    before_each_is_replaced(
        &extraction.shared,
        Arc::new(move || {
            let mut steps = taken.lock().unwrap();
            let case = format!("mapped-rebuilt-step-{}", steps.len());
            steps.push(crashed(&of, &case));
        }),
    );
    extraction.extract_rest().unwrap();
    *extraction.shared.during_let_go.lock().unwrap() = None;
    extraction.close(false).unwrap();
    drop((extraction, mapped));

    let assert_whole = |set: &Set, case: &str| {
        let (extraction, mapped) = open_rebuilding(set);
        for (volume, bytes) in mapped.iter().zip(&set.volumes) {
            let whole = std::slice::from_ref(&(0..bytes.len() as u64)).to_vec();
            assert_eq!(volume.received(), whole, "{case}");
        }
        assert_reads_back_whole(&set.volumes, &mapped, case);
        (extraction, mapped)
    };
    let assert_extracts = |set: &Set, case: &str| {
        let (extraction, mapped) = assert_whole(set, case);
        extraction.extract_rest().unwrap();
        let out = tree(&set.out());
        for (name, contents) in video_members() {
            if !name.ends_with('/') {
                assert!(
                    out[Path::new(name)].0.as_deref() == Some(&contents),
                    "{case}: {name}"
                );
            }
        }
        assert_eq!(decoded_links(set), 0, "{case}");
        assert!(journals_len(set) * 3 < volumes_len(set), "{case}");
        assert_reads_back_whole(&set.volumes, &mapped, case);
    };
    let steps = std::mem::take(&mut *steps.lock().unwrap());
    assert_eq!(steps.len(), set.volumes.len());
    for (index, left) in steps.iter().enumerate() {
        for (other, volume) in set.volumes.iter().enumerate() {
            let is_full = left.journal_len(other) > volume.len() as u64;
            assert_eq!(is_full, other >= index, "{other} at {index}");
        }
        let new = fs::read(journal(&set, index)).unwrap();
        let replaced = crashed(left, &format!("mapped-rebuilt-step-{index}-replaced"));
        fs::write(journal(&replaced, index), &new).unwrap();
        assert_extracts(&replaced, &format!("{index} replaced"));

        // While the new one was written, up to where only its name was still to change.
        let successor = journal(left, index).with_extension("rars-journal-new");
        for len in [0, 10, 100, new.len() / 2, new.len() - 1, new.len()] {
            fs::write(&successor, &new[..len]).unwrap();
            let case = format!("{index} with {len} of {}", new.len());
            drop(assert_whole(left, &case));
            assert!(!successor.exists(), "{case}");
        }
        assert_extracts(left, &format!("{index} not replaced"));
    }
}

const BUDGET: u64 = 100_000_000;

fn memory(extraction: &MappedExtraction) -> u64 {
    extraction.status().memory
}

fn let_go_ranges(extraction: &MappedExtraction, index: usize) -> Vec<Range<u64>> {
    let state = extraction.shared.lock();
    let (_, groups) = state.volumes[index].ledger.groups_from(0, usize::MAX);
    groups.iter().map(|group| group.range.clone()).collect()
}

// What a decode that waits for a set's last volume can have in memory: what it has read and not
// written yet, and the last blocks written, which more could be added to.
const LAG: u64 = 700_000;

// Extracts a set that waits for something, and does `then` once it has at most `most` in memory.
fn extract_until_held(
    extraction: &MappedExtraction,
    most: u64,
    then: impl FnOnce(),
) -> crate::Result<crate::ExtractedDir> {
    std::thread::scope(|scope| {
        let _closes = ClosesOnPanic(extraction);
        let extracting = scope.spawn(|| extraction.extract_rest());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while memory(extraction) > most {
            assert!(!extracting.is_finished() && std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        then();
        extracting.join().unwrap()
    })
}

// Writes the volumes of `indexes` with every other piece in a journal and the rest in memory.
fn write_mixed(
    set: &Set,
    extraction: &MappedExtraction,
    mapped: &[MappedVolume],
    indexes: Range<usize>,
) {
    let mut pieces = pieces(&set.volumes, 70_000);
    pieces.retain(|(index, ..)| indexes.contains(index));
    for (number, piece) in pieces.into_iter().enumerate() {
        let budget = if number % 2 == 0 { 0 } else { BUDGET };
        extraction.set_hold_budget(budget);
        set.write(mapped, &[piece]);
    }
}

// What a crash now would leave: all that is received then is right. Returns that, by volume.
fn received_after_crash(set: &Set, volumes: &[Vec<u8>], case: &str) -> Vec<RangeSet> {
    let left = crashed(set, case);
    let (_extraction, mapped) = open_rebuilding(&left);
    let received = received_sets(&mapped);
    for ((volume, received), bytes) in mapped.iter().zip(&received).zip(volumes) {
        for range in received.ranges() {
            let mut read = vec![0; (range.end - range.start) as usize];
            volume.read_at(range.start, &mut read).unwrap();
            assert!(
                read == bytes[range.start as usize..range.end as usize],
                "{case}: {range:?}"
            );
        }
    }
    received
}

fn assert_never_journals(case: &str, set: Set) {
    let last = set.volumes.len() - 1;
    let (extraction, mapped) = open_rebuilding(&set);
    extraction.set_hold_budget(BUDGET);
    write_volumes(&set, &mapped, 0..last);
    let held = memory(&extraction);
    assert!(held > 2_000_000);
    let extracted = extract_until_held(&extraction, LAG, || {
        assert_reads_back_whole(&set.volumes[..last], &mapped[..last], case);
        assert!(
            journals_len(&set) * 3 < held,
            "{case}: {}",
            journals_len(&set)
        );
        // A few bytes left between two groups would keep all they were written with in memory.
        let has_gaps = |index| {
            let let_go = let_go_ranges(&extraction, index);
            let held = extraction.shared.lock().volumes[index].ledger.held();
            let ends = let_go.first().zip(let_go.last());
            ends.is_some_and(|(first, last)| held.overlaps(&(first.start..last.end)))
        };
        // The last of these has the headers of other members between them.
        until("kept what is between them", || !(0..last - 1).any(has_gaps));
        let let_go: Vec<_> = (0..last)
            .map(|index| let_go_ranges(&extraction, index))
            .collect();
        let received = received_after_crash(&set, &set.volumes, &format!("{case}-crashed"));
        for (received, let_go) in received.iter().zip(let_go) {
            for range in let_go {
                assert!(received.covers(range), "{case}");
            }
        }
        let received: u64 = received.iter().map(RangeSet::len).sum();
        assert!(received < held, "{case}");
        write_volumes(&set, &mapped, last..last + 1);
    });
    extracted.unwrap();
    assert_extracted(&set, case);
    assert_eq!(memory(&extraction), 0, "{case}");
    assert!(journals_len(&set) * 3 < volumes_len(&set), "{case}");
    assert_reads_back_whole(&set.volumes, &mapped, case);
    // With nothing in memory a crash loses nothing.
    let received = received_after_crash(&set, &set.volumes, &format!("{case}-ended"));
    for (received, volume) in received.iter().zip(&set.volumes) {
        assert!(received.covers(0..volume.len() as u64), "{case}");
    }
}

#[test]
fn held_data_is_let_go_of_as_it_is_decoded_and_never_journaled() {
    for threads in [1, 2, 8] {
        let _cap = crate::parallel::ThreadCap::set(Some(threads));
        let case = format!("mapped-rebuilt-held-{threads}");
        assert_never_journals(&case, video_set(&case, 700_000, |builder| builder));
    }
}

#[cfg(feature = "encryption")]
#[test]
fn held_ciphertext_is_let_go_of_as_it_is_decoded_and_never_journaled() {
    for volume_size in 700_000..700_004 {
        let case = format!("mapped-rebuilt-held-encrypted-{volume_size}");
        let set = video_set(&case, volume_size, |builder| {
            builder.password(Some(PASSWORD.to_vec()))
        });
        assert_never_journals(&case, set.with_password(PASSWORD));
    }
}

#[test]
fn a_volume_partly_held_and_partly_journaled_ends_as_small_as_one_all_journaled() {
    let journaled = {
        let set = video_set("mapped-rebuilt-unmixed", 700_000, |builder| builder);
        let _extracted = extracted(&set);
        journals_len(&set)
    };
    let set = Arc::new(video_set(
        "mapped-rebuilt-mixed-volume",
        700_000,
        |builder| builder,
    ));
    let last = set.volumes.len() - 1;
    let (extraction, mapped) = open_rebuilding(&set);
    write_mixed(&set, &extraction, &mapped, 0..last);
    let held = memory(&extraction);
    assert!((1_000_000..2_000_000).contains(&held), "{held}");
    let steps = Arc::new(Mutex::new(0));
    let (of, counted) = (Arc::clone(&set), Arc::clone(&steps));
    let shared = Arc::clone(&extraction.shared);
    before_each_is_replaced(
        &extraction.shared,
        Arc::new(move || {
            shared.lock().flush().unwrap();
            let mut step = counted.lock().unwrap();
            let case = format!("mapped-rebuilt-mixed-step-{step}");
            let received = received_after_crash(&of, &of.volumes, &case);
            let volume = &of.volumes[*step];
            assert!(received[*step].covers(0..volume.len() as u64), "{case}");
            *step += 1;
        }),
    );
    let extracted = extract_until_held(&extraction, LAG / 2, || {
        assert_reads_back_whole(&set.volumes[..last], &mapped[..last], "decoding");
        write_mixed(&set, &extraction, &mapped, last..last + 1);
    });
    extracted.unwrap();
    *extraction.shared.during_let_go.lock().unwrap() = None;

    assert_eq!(*steps.lock().unwrap(), set.volumes.len());
    assert_extracted(&set, "mixed");
    assert_eq!(memory(&extraction), 0);
    let mixed = journals_len(&set);
    assert!(
        mixed * 10 < journaled * 11,
        "{mixed}, and {journaled} all journaled"
    );
    assert_reads_back_whole(&set.volumes, &mapped, "mixed");
    drop((extraction, mapped));
    let (_extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&set.volumes, &mapped, "restarted");
}

#[test]
fn a_repair_held_over_a_wrong_piece_in_the_journal_outlasts_what_is_let_go_of() {
    let set = Arc::new(video_set(
        "mapped-rebuilt-repaired-held",
        700_000,
        |builder| builder,
    ));
    let last = set.volumes.len() - 1;
    let (extraction, mapped) = open_rebuilding(&set);
    write_volumes(&set, &mapped, 0..last);
    mapped[1].write_at(280_000, &[0x5a; 70_000]).unwrap();
    // The right bytes are newer, and in memory.
    extraction.set_hold_budget(BUDGET);
    set.write(&mapped, &[(1, 280_000, 70_000)]);
    assert_eq!(memory(&extraction), 70_000);
    let of = Arc::clone(&set);
    let volume = Mutex::new(0);
    before_each_is_replaced(
        &extraction.shared,
        Arc::new(move || {
            let mut volume = volume.lock().unwrap();
            // Until it is let go of, a crash loses the repair with all that is held.
            if *volume > 0 {
                let case = format!("mapped-rebuilt-repaired-held-crashed-{volume}");
                received_after_crash(&of, &of.volumes, &case);
            }
            *volume += 1;
        }),
    );
    let extracted = extract_until_held(&extraction, 0, || {
        assert_reads_back_whole(&set.volumes[..last], &mapped[..last], "decoding");
        write_volumes(&set, &mapped, last..last + 1);
    });
    extracted.unwrap();
    *extraction.shared.during_let_go.lock().unwrap() = None;
    assert_reads_back_whole(&set.volumes, &mapped, "extracted");
    received_after_crash(&set, &set.volumes, "mapped-rebuilt-repaired-held-ended");
}

#[test]
fn a_write_over_held_data_that_was_let_go_of_outlasts_its_journals_replacement() {
    for budget in [0, BUDGET] {
        let case = format!("mapped-rebuilt-over-{budget}");
        let set = video_set(&case, 700_000, |builder| builder);
        let mut volumes = set.volumes.clone();
        let (extraction, mapped) = open_rebuilding(&set);
        write_mixed(&set, &extraction, &mapped, 0..set.volumes.len());
        extraction.set_hold_budget(budget);
        let shared = Arc::clone(&extraction.shared);
        let late = extraction.handle(mapped[0].id());
        let over = 300_000..300_100;
        *extraction.shared.before_let_go.lock().unwrap() = Some(Box::new(move || {
            let ledger = &shared.lock().volumes[0].ledger;
            assert!(ledger.has_let_go(&(300_000..300_100)));
        }));
        let before = extraction
            .shared
            .before_let_go
            .lock()
            .unwrap()
            .take()
            .unwrap();
        *extraction.shared.before_let_go.lock().unwrap() = Some(Box::new(move || {
            before();
            late.write_at(300_000, &[0x5a; 100]).unwrap();
        }));
        volumes[0][over].fill(0x5a);
        extraction.extract_rest().unwrap();

        assert!(set.journal_len(0) * 3 < volumes[0].len() as u64, "{case}");
        assert_reads_back_whole(&volumes, &mapped, &case);
        extraction.close(false).unwrap();
        drop((extraction, mapped));
        let (_extraction, mapped) = open_rebuilding(&set);
        assert_reads_back_whole(&volumes, &mapped, &format!("{case}, restarted"));
    }
}

#[test]
fn a_write_as_held_data_is_let_go_of_keeps_only_what_it_is_over() {
    for budget in [0, BUDGET] {
        let case = format!("mapped-rebuilt-as-{budget}");
        let set = video_set(&case, 700_000, |builder| builder);
        let last = set.volumes.len() - 1;
        let mut volumes = set.volumes.clone();
        let (extraction, mapped) = open_rebuilding(&set);
        extraction.set_hold_budget(BUDGET);
        write_volumes(&set, &mapped, 0..last);
        let shared = Arc::clone(&extraction.shared);
        let late = extraction.handle(mapped[0].id());
        let end = volumes[0][600_000..].to_vec();
        *extraction.shared.during_let_go_held.lock().unwrap() = Some(Box::new(move || {
            shared
                .budget
                .store(budget, std::sync::atomic::Ordering::Relaxed);
            late.write_at(100_000, &[0x5a; 100]).unwrap();
            // The same again, elsewhere in the volume.
            late.write_at(600_000, &end).unwrap();
            shared
                .budget
                .store(BUDGET, std::sync::atomic::Ordering::Relaxed);
        }));
        volumes[0][100_000..100_100].fill(0x5a);
        let extracted = extract_until_held(&extraction, LAG, || {
            write_volumes(&set, &mapped, last..last + 1)
        });
        extracted.unwrap();

        let let_go = let_go_ranges(&extraction, 0);
        let is_let_go = |at| let_go.iter().any(|range| range.contains(&at));
        assert!(!is_let_go(100_000), "{case}: {let_go:?}");
        assert!(
            is_let_go(200_000) && is_let_go(500_000),
            "{case}: {let_go:?}"
        );
        assert_reads_back_whole(&volumes, &mapped, &case);
        extraction.close(false).unwrap();
        drop((extraction, mapped));
        let (_extraction, mapped) = open_rebuilding(&set);
        assert_reads_back_whole(&volumes, &mapped, &format!("{case}, restarted"));
    }
}

#[test]
fn a_write_under_way_as_held_data_is_let_go_of_is_not_lost() {
    let set = video_set("mapped-rebuilt-under-way-held", 700_000, |builder| builder);
    let last = set.volumes.len() - 1;
    let mut volumes = set.volumes.clone();
    volumes[0][100_000..100_100].fill(0x5a);
    let (extraction, mapped) = open_rebuilding(&set);
    extraction.set_hold_budget(BUDGET);
    write_volumes(&set, &mapped, 0..last);
    let (start, end) = write_held_up(mapped[0].clone(), 100_000, vec![0x5a; 100]);
    // Once extraction makes its folder, so before anything is compared.
    *extraction.shared.during_create.lock().unwrap() = Some(Box::new(start));
    *extraction.shared.during_let_go_held.lock().unwrap() = Some(Box::new(end));
    let extracted = extract_until_held(&extraction, LAG, || {
        write_volumes(&set, &mapped, last..last + 1)
    });
    extracted.unwrap();

    let let_go = let_go_ranges(&extraction, 0);
    let is_let_go = |at| let_go.iter().any(|range| range.contains(&at));
    assert_reads_back_whole(&volumes, &mapped, "under way");
    assert!(!is_let_go(100_000) && is_let_go(300_000), "{let_go:?}");
    extraction.close(false).unwrap();
    drop((extraction, mapped));
    let (_extraction, mapped) = open_rebuilding(&set);
    assert_reads_back_whole(&volumes, &mapped, "restarted");
}

#[test]
fn a_failed_decode_of_held_data_leaves_volumes_that_read_back_and_extract_once_repaired() {
    let set = video_set("mapped-rebuilt-held-failed", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    extraction.set_hold_budget(BUDGET);
    let (volumes, index) = write_damaged(&set, &mapped);
    let failed = extract_until_held(&extraction, LAG, || {
        write_volumes(&set, &mapped, index + 1..index + 2)
    });
    assert_eq!(
        failed.unwrap_err().kind(),
        crate::ErrorKind::ChecksumMismatch
    );
    assert_reads_back_whole(&volumes, &mapped, "failed");
    repair(&set, &mapped);
    extraction.extract_rest().unwrap();
    assert_extracted(&set, "repaired");
    assert_reads_back_whole(&set.volumes, &mapped, "repaired");
}

#[test]
fn held_data_that_compresses_well_stays_held() {
    let words = contents(1_200_000, 5);
    let text = words
        .iter()
        .map(|byte| b"etaoin shrdlu.,\n"[usize::from(byte & 15)])
        .collect();
    let members = [("text.txt", text)];
    let volumes = build(ArchiveVersion::Rar50, &members, 200_000, |builder| {
        builder.store(false)
    });
    let set = Set::new("mapped-rebuilt-held-text", volumes.clone(), names(&volumes));
    let (extraction, mapped) = open_rebuilding(&set);
    extraction.set_hold_budget(BUDGET);
    write_volumes(&set, &mapped, 0..volumes.len());
    let held = memory(&extraction);
    extraction.extract_rest().unwrap();
    assert_eq!(memory(&extraction), held);
    assert!(journals_len(&set) < 2000);
    assert_reads_back_whole(&volumes, &mapped, "text");
}
