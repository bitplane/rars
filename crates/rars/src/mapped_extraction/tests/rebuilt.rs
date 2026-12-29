use super::*;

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

#[test]
fn what_a_late_write_changed_is_not_let_go_of() {
    let set = video_set("mapped-rebuilt-changed-volume", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    set.write(&mapped, &pieces(&set.volumes, 70_000));
    let mut volumes = set.volumes.clone();
    volumes[0][300_000..300_100].fill(0x5a);
    let late = extraction.handle(mapped[0].id());
    *extraction.shared.before_let_go.lock().unwrap() = Some(Box::new(move || {
        late.write_at(300_000, &[0x5a; 100]).unwrap()
    }));
    extraction.extract_rest().unwrap();

    assert_reads_back_whole(&volumes, &mapped, "late");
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

// Writes `set` with a wrong byte at 300,000 in the volume before last; returns what it is then
// and the index of that volume.
fn write_damaged(set: &Set, mapped: &[MappedVolume]) -> (Vec<Vec<u8>>, usize) {
    set.write(mapped, &pieces(&set.volumes, 70_000));
    let mut volumes = set.volumes.clone();
    let index = volumes.len() - 2;
    volumes[index][300_000] ^= 1;
    let wrong = &volumes[index][300_000..300_001];
    mapped[index].write_at(300_000, wrong).unwrap();
    (volumes, index)
}

// Ends a decode that would wait for ever for what a failed test no longer writes.
struct ClosesOnPanic<'e>(&'e MappedExtraction);

impl Drop for ClosesOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.close(false);
        }
    }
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
    set.write(&mapped[..last], &pieces(&set.volumes[..last], 70_000));
    std::thread::scope(|scope| {
        let _closes = ClosesOnPanic(&extraction);
        let extracting = scope.spawn(|| extraction.extract_rest());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        // It can't end, as the last volume is not there.
        while set.journal_len(0) * 3 > set.volumes[0].len() as u64 {
            assert!(!extracting.is_finished() && std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!set.out().join("sub/extra.mkv").exists());
        assert_eq!(decoded_links(&set), 1);
        assert_reads_back_whole(&set.volumes[..1], &mapped[..1], "decoding");
        for (offset, piece) in set.volumes[last].chunks(70_000).enumerate() {
            mapped[last]
                .write_at(offset as u64 * 70_000, piece)
                .unwrap();
        }
        extracting.join().unwrap().unwrap();
    });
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
        let error = extraction.extract_rest().unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::ChecksumMismatch);

        assert!(!set.out().join("clip.mkv").exists());
        assert!(set.journal_len(0) * 3 < volumes[0].len() as u64);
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
fn closing_after_a_failed_decode_leaves_nothing_of_it() {
    let set = video_set("mapped-rebuilt-failed-closed", 700_000, |builder| builder);
    let (extraction, mapped) = open_rebuilding(&set);
    write_damaged(&set, &mapped);
    extraction.extract_rest().unwrap_err();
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
    set.write(&mapped[..last], &pieces(&set.volumes[..last], 70_000));
    std::thread::scope(|scope| {
        let _closes = ClosesOnPanic(&extraction);
        let extracting = scope.spawn(|| extraction.extract_rest());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while set.journal_len(0) * 3 > set.volumes[0].len() as u64 {
            assert!(!extracting.is_finished() && std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        extraction.close(false).unwrap();
        extracting.join().unwrap().unwrap_err();
    });
    drop((extraction, mapped));

    let (extraction, mapped) = open_rebuilding(&set);
    assert!(set.journal_len(0) * 3 < set.volumes[0].len() as u64);
    assert_reads_back_whole(&set.volumes[..last], &mapped[..last], "restarted");
    set.write(&mapped, &pieces(&set.volumes, 70_000)[last * 10..]);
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
    set.write(&mapped[..last], &pieces(&set.volumes[..last], 70_000));
    let right = &set.volumes[1][300_000..300_001];
    mapped[1].write_at(300_000, &[right[0] ^ 1]).unwrap();
    extraction.extract_rest().unwrap_err();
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
        set.write(&mapped, &pieces(&set.volumes, 70_000)[last * 10..]);
        extracting.join().unwrap().unwrap();
    });
    assert_extracted(&set, "extracted again");
    assert_reads_back_whole(&set.volumes, &mapped, "extracted again");
}
