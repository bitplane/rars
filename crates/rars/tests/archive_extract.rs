#![cfg(feature = "write")]

use crate::archive_sets::{later, members, plain_sets, set, single, solid_sets, Member, Set};
use crate::scratch;

use rars::filename::LegacyNameEncoding;
#[cfg(unix)]
use rars::SymlinkPolicy;
use rars::{
    Archive, ArchiveMember, ArchiveVersion, Builder, Error, ErrorKind, ExtractOptions,
    ExtractionErrorAction, OverwritePolicy, ReadOptions,
};
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

const THREADS: [usize; 3] = [1, 2, 8];

fn files(dir: &Path) -> Vec<Member> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap().into_bytes();
        found.push((name, std::fs::read(entry.path()).unwrap()));
    }
    found.sort();
    found
}

fn sorted(members: &[Member]) -> Vec<Member> {
    let mut members = members.to_vec();
    members.sort();
    members
}

fn all_sets() -> Vec<Set> {
    let mut sets = plain_sets();
    sets.extend(solid_sets());
    sets
}

fn destinations(dir: &Path, members: &[Member]) -> Vec<PathBuf> {
    members
        .iter()
        .map(|(name, _)| dir.join(std::str::from_utf8(name).unwrap()))
        .collect()
}

#[test]
fn a_set_extracts_whole_at_any_thread_count() {
    let dir = scratch::case("extract-all-sets");
    for (number, set) in all_sets().iter().enumerate() {
        for threads in THREADS {
            let case = format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options.clone()).unwrap();
            let out = dir.join(format!("{number}-{threads}"));
            let extracted = archive.extract_all(&out).unwrap();
            assert_eq!(extracted.paths, destinations(&out, &set.members), "{case}");
            assert!(files(&out) == sorted(&set.members), "{case}");

            let out = dir.join(format!("{number}-{threads}-arriving"));
            let first = Archive::open_with_options(set.volumes[0].clone(), options).unwrap();
            let extracted = first
                .arriving(later(&set.volumes))
                .extract_all(&out)
                .unwrap();
            assert_eq!(extracted.paths, destinations(&out, &set.members), "{case}");
            assert!(files(&out) == sorted(&set.members), "{case}");
        }
    }
}

// Flips a byte of a stored member's data.
fn damage(set: &mut Set, index: usize) {
    let data = &set.members[index].1;
    let start = &data[..data.len().min(32)];
    let volume = &mut set.volumes[set.spans[index].start];
    let at = volume
        .windows(start.len())
        .position(|window| window == start)
        .unwrap();
    volume[at] ^= 1;
}

fn all_but(members: &[Member], left_out: &[usize]) -> Vec<Member> {
    let kept = members.iter().enumerate();
    kept.filter(|(index, _)| !left_out.contains(index))
        .map(|(_, member)| member.clone())
        .collect()
}

fn picked(members: &[Member], indices: &[usize]) -> Vec<Member> {
    indices
        .iter()
        .map(|&index| members[index].clone())
        .collect()
}

const STORED: [ArchiveVersion; 4] = [
    ArchiveVersion::Rar15,
    ArchiveVersion::Rar20,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

#[test]
fn a_member_that_fails_in_a_set_is_reported_as_the_sets_own() {
    let dir = scratch::case("extract-all-failed");
    for version in STORED {
        let mut set = set(version, true, false);
        // One before a split member, one after, and one split itself.
        let damaged = [0, 5, 6];
        for index in damaged {
            damage(&mut set, index);
        }
        for threads in THREADS {
            let case = format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
            let failed = Mutex::new(Vec::new());
            let handler = |member: &ArchiveMember, _: &Error| {
                assert_eq!(member.volume_index(), set.spans[member.index()].start);
                assert!(archive.read(member).is_err(), "{case}");
                failed.lock().unwrap().push(member.index());
                Ok(ExtractionErrorAction::Continue)
            };
            let out = dir.join(format!("{version:?}-{threads}"));
            let extracted = archive
                .with(|options| options.on_member_error(&handler))
                .extract_all(&out)
                .unwrap();
            let kept = all_but(&set.members, &damaged);
            assert_eq!(*failed.lock().unwrap(), damaged, "{case}");
            assert_eq!(extracted.paths, destinations(&out, &kept), "{case}");
            assert!(files(&out) == sorted(&kept), "{case}");
        }
    }
}

// Stored members in volumes that hold several whole and split others, each with a password.
#[cfg(feature = "encryption")]
fn encrypted_set(version: ArchiveVersion, passwords: &[&[u8]]) -> (Vec<Member>, Vec<Vec<u8>>) {
    let sizes = [100, 200, 9_000, 120, 300, 40, 9_000, 700, 60];
    let members = members(&sizes);
    let mut builder = Builder::new(version)
        .store(true)
        .password(Some(b"mine".to_vec()))
        .volume_size(Some(4096));
    for ((name, data), password) in members.iter().zip(passwords) {
        builder
            .add_bytes(name.clone(), data.clone(), None, None)
            .unwrap();
        if *password != b"mine" {
            let password = Some(password.to_vec()).filter(|password| !password.is_empty());
            builder.set_entry_encryption(name, password, None).unwrap();
        }
    }
    (members, builder.build_volumes(None).unwrap())
}

// The members that failed, and the files there are.
#[cfg(feature = "encryption")]
type GonePast = (Vec<(usize, Error)>, Vec<Member>);

// Extracts a set in one walk and, where it can be, in segments, going past what fails. The last
// is by the function that Archive is to replace.
#[cfg(feature = "encryption")]
fn gone_past(volumes: &[Vec<u8>], out: &Path, threads: usize) -> [GonePast; 3] {
    ["arriving", "given", "old"].map(|how| {
        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, error: &Error| {
            let name = std::str::from_utf8(&member.meta.name[1..]).unwrap();
            let index = name.parse().unwrap();
            // The old function doesn't say which of the set's members it is.
            assert!(how == "old" || member.index() == index);
            let error = error.root_cause().clone();
            failed.lock().unwrap().push((index, error));
            Ok(ExtractionErrorAction::Continue)
        };
        let out = out.join(format!("{threads}-{how}"));
        let options = ReadOptions::new()
            .password(&b"mine"[..])
            .threads(threads)
            .on_member_error(&handler);
        if how == "old" {
            let volumes: Vec<_> = volumes
                .iter()
                .map(|volume| rars::ArchiveReader::read(volume).unwrap())
                .collect();
            let read = rars::ArchiveReadOptions::with_password(b"mine")
                .with_threads(threads)
                .with_member_error_handler(&handler);
            let options = rars::ExtractDirOptions::new().with_read_options(read);
            rars::extract_volumes_to_dir(&volumes, &out, &options).unwrap();
        } else {
            let given = if how == "given" {
                volumes
            } else {
                &volumes[..1]
            };
            let mut archive = Archive::open_with_options(given.to_vec(), options).unwrap();
            if how == "arriving" {
                archive = archive.arriving(later(volumes));
            }
            archive.extract_all(&out).unwrap();
        }
        (failed.into_inner().unwrap(), files(&out))
    })
}

#[cfg(feature = "encryption")]
#[test]
fn a_password_that_opened_one_volumes_member_is_known_in_the_next() {
    let dir = scratch::case("extract-encrypted-damage");
    for version in [ArchiveVersion::Rar20, ArchiveVersion::Rar29] {
        let (members, mut volumes) = encrypted_set(version, &[&b"mine"[..]; 9]);
        // The first member of a later volume that starts there.
        let damaged = 3;
        let place = Archive::open(volumes.clone()).unwrap();
        let place = place.members().unwrap()[damaged].volume_index();
        assert!(place > 0);
        let volume = rars::ArchiveReader::read(&volumes[place]).unwrap();
        let member = volume
            .member_refs()
            .find(|member| member.name_bytes() == members[damaged].0);
        let at = member.unwrap().packed_range().start as usize;
        volumes[place][at] ^= 1;
        for threads in THREADS {
            let out = dir.join(format!("{version:?}"));
            for (failed, there) in gone_past(&volumes, &out, threads) {
                assert_eq!(failed, [(damaged, Error::CorruptEncryptedData)]);
                assert!(there == sorted(&all_but(&members, &[damaged])));
            }
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn members_with_another_password_are_gone_past_wherever_they_are() {
    let dir = scratch::case("extract-other-passwords");
    let (ours, other) = (&b"mine"[..], &b"other"[..]);
    let after = [ours, ours, ours, other, other, other, ours, other, other];
    // The first volume's only member of ours is the one that goes on into the next.
    let before = [other, other, ours, other, ours, ours, ours, ours, ours];
    for (number, passwords) in [after, before].iter().enumerate() {
        let (members, volumes) = encrypted_set(ArchiveVersion::Rar50, passwords);
        let others: Vec<_> = (0..9).filter(|&index| passwords[index] == other).collect();
        let expected: Vec<_> = others
            .iter()
            .map(|&index| (index, Error::WrongMemberPassword))
            .collect();
        for threads in THREADS {
            let out = dir.join(number.to_string());
            for (failed, there) in gone_past(&volumes, &out, threads) {
                assert_eq!(failed, expected, "{number} on {threads}");
                assert!(there == sorted(&all_but(&members, &others)));
            }
        }
    }
}

#[cfg(feature = "encryption")]
#[test]
fn a_password_that_opens_nothing_ends_the_call_wherever_it_is_found_out() {
    let dir = scratch::case("extract-wrong-password");
    for version in [
        ArchiveVersion::Rar20,
        ArchiveVersion::Rar29,
        ArchiveVersion::Rar50,
    ] {
        // Members that need no password say nothing for it.
        let plain = &b""[..];
        let passwords = [
            plain, plain, plain, b"mine", b"mine", b"mine", plain, plain, plain,
        ];
        let (members, volumes) = encrypted_set(version, &passwords);
        for threads in THREADS {
            let handler = |member: &ArchiveMember, _: &Error| -> rars::Result<_> {
                panic!("asked about {}", member.index())
            };
            let options = ReadOptions::new()
                .password(&b"wrong"[..])
                .threads(threads)
                .on_member_error(&handler);
            let archive = Archive::open_with_options(volumes.clone(), options).unwrap();
            let out = dir.join(format!("{version:?}-{threads}"));
            let failed = archive.extract_all(&out);
            let failed = failed.unwrap_err();
            assert_eq!(
                *failed.error.root_cause(),
                Error::WrongPasswordOrCorruptData
            );
            assert_eq!(failed.written, destinations(&out, &members[..3]));
        }
    }
}

#[test]
fn a_failure_returns_what_was_written_before_it() {
    let dir = scratch::case("extract-all-written");
    for version in STORED {
        let mut set = set(version, true, false);
        damage(&mut set, 4);
        for threads in THREADS {
            let case = format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
            let out = dir.join(format!("{version:?}-{threads}"));
            let failed = archive.extract_all(&out);
            let failed = failed.unwrap_err();
            assert_eq!(failed.written, destinations(&out, &set.members[..4]));
            assert!(files(&out) == sorted(&set.members[..4]), "{case}");
            let source = std::error::Error::source(&failed).unwrap().to_string();
            assert_ne!(source, failed.to_string(), "{case}");
            let error = Error::from(failed);
            assert_eq!(
                source,
                std::error::Error::source(&error).unwrap().to_string()
            );
            assert_eq!(error.kind(), ErrorKind::ChecksumMismatch, "{case}");
            assert_eq!(error.volume_index(), Some(set.spans[4].start), "{case}");
            assert_eq!(error.entry_context().unwrap().0, set.members[4].0);
        }
    }
}

#[test]
fn a_missing_last_volume_leaves_the_members_before_it() {
    let dir = scratch::case("extract-all-missing");
    for (number, set) in all_sets().iter().enumerate() {
        let case = &set.label;
        let volumes = set.volumes.len() - 1;
        let home = dir.join(number.to_string());
        std::fs::create_dir(&home).unwrap();
        let paths = set.write(&home, 0..volumes);
        let archive = Archive::open(&paths[0]).unwrap();
        let out = home.join("out");
        let failed = archive.extract_all(&out);
        let failed = failed.unwrap_err();
        assert_eq!(*failed.error.root_cause(), Error::MissingVolume, "{case}");
        let members = set.members.iter().zip(&set.spans);
        let whole: Vec<_> = members
            .filter(|(_, span)| span.end <= volumes)
            .map(|(member, _)| member.clone())
            .collect();
        assert_eq!(failed.written, destinations(&out, &whole), "{case}");
        assert!(files(&out) == sorted(&whole), "{case}");
    }
}

#[test]
fn only_the_members_chosen_are_extracted() {
    let dir = scratch::case("extract-chosen");
    for (number, set) in all_sets().iter().enumerate() {
        // Out of order and repeated; RAR 1.4 sets hold one member.
        let chosen: &[usize] = match set.members.len() {
            1 => &[0, 0],
            _ => &[5, 1, 2, 5],
        };
        let mut expected = chosen.to_vec();
        expected.sort_unstable();
        expected.dedup();
        let expected = picked(&set.members, &expected);
        for threads in THREADS {
            let case = format!("{} on {threads}", set.label);
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(set.volumes.clone(), options.clone()).unwrap();
            let out = dir.join(format!("{number}-{threads}"));
            let options = ExtractOptions::new().members(chosen);
            let extracted = archive.extract_all_with_options(&out, options).unwrap();
            assert_eq!(extracted.paths, destinations(&out, &expected), "{case}");
            assert!(files(&out) == sorted(&expected), "{case}");
        }

        // No volume past the last one chosen is asked for.
        let last = set.spans[*chosen.iter().max().unwrap()].end;
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        let out = dir.join(format!("{number}-arriving"));
        first
            .arriving(later(&set.volumes[..last]))
            .extract_all_with_options(&out, ExtractOptions::new().members(chosen))
            .unwrap();
        assert!(files(&out) == sorted(&expected), "{}", set.label);
    }
}

#[test]
fn chosen_members_extract_without_the_volumes_after_them() {
    let dir = scratch::case("extract-chosen-early");
    for (number, set) in all_sets().iter().enumerate() {
        let chosen: &[usize] = if set.members.len() == 1 {
            &[0]
        } else {
            &[0, 1]
        };
        let there = set.spans[*chosen.last().unwrap()].end;
        let made = dir.join(format!("{number}-made"));
        std::fs::create_dir(&made).unwrap();
        let paths = set.write(&made, 0..there);
        let archive = Archive::open(&paths[0]).unwrap();

        let out = dir.join(format!("{number}"));
        let options = ExtractOptions::new().members(chosen);
        let extracted = archive.extract_all_with_options(&out, options).unwrap();
        let expected = picked(&set.members, chosen);
        assert_eq!(
            extracted.paths,
            destinations(&out, &expected),
            "{}",
            set.label
        );
        assert!(files(&out) == sorted(&expected), "{}", set.label);

        if there < set.volumes.len() {
            // One that needs a volume that isn't there fails once the ones before it are written.
            let out = dir.join(format!("{number}-past"));
            let options = ExtractOptions::new().members(&[0, usize::MAX]);
            let failed = archive.extract_all_with_options(&out, options).unwrap_err();
            assert_eq!(
                *failed.error.root_cause(),
                Error::MissingVolume,
                "{}",
                set.label
            );
            assert_eq!(
                failed.written,
                destinations(&out, &set.members[..1]),
                "{}",
                set.label
            );
        }
    }
}

#[test]
fn damage_past_the_members_chosen_is_not_met() {
    let dir = scratch::case("extract-chosen-damaged-later");
    for version in STORED {
        let mut set = set(version, true, false);
        // Its headers can't be read, so neither can the whole set be listed.
        let damaged = set.volumes.len() - 1;
        set.volumes[damaged] = b"not a volume".to_vec();
        let count = set.volumes.len();
        let made = dir.join(format!("{version:?}-made"));
        std::fs::create_dir(&made).unwrap();
        let paths = set.write(&made, 0..count);
        let archive = Archive::open(&paths[0]).unwrap();
        archive.members().unwrap_err();

        let out = dir.join(format!("{version:?}"));
        let options = ExtractOptions::new().members(&[0, 1]);
        archive.extract_all_with_options(&out, options).unwrap();
        assert!(files(&out) == sorted(&set.members[..2]), "{version:?}");

        let out = dir.join(format!("{version:?}-met"));
        let last = [0, set.members.len() - 1];
        let failed = archive
            .extract_all_with_options(&out, ExtractOptions::new().members(&last))
            .unwrap_err();
        assert_eq!(failed.error.volume_index(), Some(damaged), "{version:?}");
        assert_eq!(failed.written, destinations(&out, &set.members[..1]));
    }
}

#[test]
fn choosing_no_member_or_one_there_is_not_writes_nothing() {
    let dir = scratch::case("extract-none");
    let set = set(ArchiveVersion::Rar50, true, false);
    let archive = Archive::open(set.volumes.clone()).unwrap();
    let extracted = archive
        .extract_all_with_options(&*dir, ExtractOptions::new().members(&[]))
        .unwrap();
    assert_eq!(extracted, rars::ExtractedDir::default());
    let past = [0, set.members.len()];
    let failed = archive
        .extract_all_with_options(&*dir, ExtractOptions::new().members(&past))
        .unwrap_err();
    assert_eq!(failed.error.kind(), ErrorKind::InvalidArgument);
    assert_eq!(failed.written, Vec::<PathBuf>::new());
    assert_eq!(files(&dir), []);

    let first = Archive::open(set.volumes[0].clone()).unwrap();
    let failed = first
        .arriving(later(&set.volumes))
        .extract_all_with_options(&*dir, ExtractOptions::new().members(&past))
        .unwrap_err();
    assert_eq!(*failed.error.root_cause(), Error::MissingVolume);
    assert_eq!(failed.written, destinations(&dir, &set.members[..1]));
}

#[test]
fn a_chosen_member_that_fails_can_be_gone_past() {
    let dir = scratch::case("extract-chosen-failed");
    for version in STORED {
        let mut set = set(version, true, false);
        damage(&mut set, 2);
        // Not chosen, so its damage is never seen.
        damage(&mut set, 3);
        let failed = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            failed.lock().unwrap().push(member.index());
            Ok(ExtractionErrorAction::Continue)
        };
        let options = ReadOptions::new().on_member_error(&handler);
        let archive = Archive::open_with_options(set.volumes.clone(), options).unwrap();
        let out = dir.join(format!("{version:?}"));
        archive
            .extract_all_with_options(&out, ExtractOptions::new().members(&[1, 2, 4]))
            .unwrap();
        assert_eq!(*failed.lock().unwrap(), [2], "{version:?}");
        assert!(files(&out) == sorted(&picked(&set.members, &[1, 4])));
    }
}

#[test]
fn one_member_extracts_to_the_path_returned() {
    let dir = scratch::case("extract-one");
    for (number, set) in all_sets().iter().enumerate() {
        let archive = Archive::open(set.volumes.clone()).unwrap();
        for member in archive.members().unwrap() {
            let out = dir.join(format!("{number}-{}", member.index()));
            let one = &set.members[member.index()..][..1];
            // The member given is the one extracted, whatever the options choose.
            let options = ExtractOptions::new().members(&[]);
            let path = archive.extract_with_options(member, &out, options).unwrap();
            assert_eq!([path], *destinations(&out, one), "{}", set.label);
            assert!(files(&out) == one, "{}", set.label);
        }
    }
}

#[test]
fn a_member_that_leaves_no_path_is_an_error() {
    let dir = scratch::case("extract-one-failed");
    let mut damaged = set(ArchiveVersion::Rar50, true, false);
    damage(&mut damaged, 2);
    let archive = Archive::open(damaged.volumes.clone()).unwrap();
    let member = &archive.members().unwrap()[2];
    let handler = |_: &ArchiveMember, _: &Error| Ok(ExtractionErrorAction::Continue);
    for archive in [
        archive.clone(),
        archive.with(|options| options.on_member_error(&handler)),
    ] {
        let failed = archive.extract(member, &*dir);
        let failed = failed.unwrap_err();
        assert_eq!(failed.error.kind(), ErrorKind::ChecksumMismatch);
        assert_eq!(files(&dir), []);
    }

    let bytes = single(&[(b"a", b"same")], ArchiveVersion::Rar50);
    let other = Archive::open(bytes).unwrap();
    let failed = other.extract(member, &*dir);
    assert_eq!(failed.unwrap_err().error.kind(), ErrorKind::InvalidArgument);

    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_unix_symlink(b"out".to_vec(), b"../../away".to_vec(), false, None, None)
        .unwrap();
    let archive = Archive::open(builder.to_bytes().unwrap()).unwrap();
    let link = &archive.members().unwrap()[0];
    let failed = archive.extract(link, &*dir);
    assert_eq!(failed.unwrap_err().error.kind(), ErrorKind::InvalidArgument);
    assert_eq!(files(&dir), []);
}

// Every file under `dir` by its path there, and every directory with no contents.
fn tree(dir: &Path) -> Vec<(String, Option<String>)> {
    fn walk(root: &Path, dir: &Path, found: &mut Vec<(String, Option<String>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            let name = name.replace('\\', "/");
            if path.is_dir() {
                found.push((name, None));
                walk(root, &path, found);
            } else {
                found.push((name, Some(std::fs::read_to_string(&path).unwrap())));
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.sort();
    found
}

fn expected(entries: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    let owned = entries
        .iter()
        .map(|&(name, data)| (name.to_owned(), data.map(str::to_owned)));
    owned.collect()
}

const FORMATS: [ArchiveVersion; 3] = [
    ArchiveVersion::Rar14,
    ArchiveVersion::Rar29,
    ArchiveVersion::Rar50,
];

// Runs `check` on an archive of each family, at each thread count, with a directory of its own.
fn on_each(
    name: &str,
    build: impl Fn(ArchiveVersion) -> Vec<u8>,
    check: impl Fn(Archive<'_>, &Path),
) {
    let dir = scratch::case(name);
    for version in FORMATS {
        let bytes = build(version);
        for threads in THREADS {
            let out = dir.join(format!("{version:?}-{threads}"));
            std::fs::create_dir(&out).unwrap();
            let options = ReadOptions::new().threads(threads);
            check(
                Archive::open_with_options(bytes.clone(), options).unwrap(),
                &out,
            );
        }
    }
}

fn three_files(version: ArchiveVersion) -> Vec<u8> {
    single(
        &[
            (b"one", b"first"),
            (b"two", b"second"),
            (b"three", b"third"),
        ],
        version,
    )
}

#[test]
fn overwrite_says_what_becomes_of_a_file_that_is_there() {
    on_each("extract-overwrite", three_files, |archive, out| {
        std::fs::write(out.join("two"), "mine").unwrap();
        let failed = archive.extract_all(out).unwrap_err();
        assert!(
            failed.to_string().contains("set ExtractOptions::overwrite"),
            "{failed}"
        );
        assert_eq!(failed.written, [out.join("one")]);
        assert_eq!(
            tree(out),
            expected(&[("one", Some("first")), ("two", Some("mine"))])
        );

        let options = ExtractOptions::new().overwrite(OverwritePolicy::Rename);
        let extracted = archive.extract_all_with_options(out, options).unwrap();
        let landed = ["one(1)", "two(1)", "three"].map(|name| out.join(name));
        assert_eq!(extracted.paths, landed);

        let options = ExtractOptions::new().overwrite(OverwritePolicy::Always);
        archive.extract_all_with_options(out, options).unwrap();
        let there = [
            ("one", Some("first")),
            ("one(1)", Some("first")),
            ("three", Some("third")),
            ("two", Some("second")),
            ("two(1)", Some("second")),
        ];
        assert_eq!(tree(out), expected(&there));
    });
}

#[test]
fn flatten_leaves_the_directories_out() {
    let build = |version| {
        let mut builder = Builder::new(version).store(true);
        builder.add_directory(b"dir".to_vec(), None, None).unwrap();
        for (name, data) in [("dir/one", "first"), ("dir/deep/two", "second")] {
            builder
                .add_bytes(name.into(), data.into(), None, None)
                .unwrap();
        }
        builder.to_bytes().unwrap()
    };
    on_each("extract-flatten", build, |archive, out| {
        let nested = out.join("nested");
        archive.extract_all(&nested).unwrap();
        let whole = [
            ("dir", None),
            ("dir/deep", None),
            ("dir/deep/two", Some("second")),
            ("dir/one", Some("first")),
        ];
        assert_eq!(tree(&nested), expected(&whole));

        let flat = out.join("flat");
        let extracted =
            archive.extract_all_with_options(&flat, ExtractOptions::new().flatten(true));
        assert_eq!(
            extracted.unwrap().paths,
            [flat.join("one"), flat.join("two")]
        );
        let files = [("one", Some("first")), ("two", Some("second"))];
        assert_eq!(tree(&flat), expected(&files));
    });
}

#[cfg(unix)]
#[test]
fn in_place_writes_the_file_that_is_there() {
    on_each("extract-in-place", three_files, |archive, out| {
        for (in_place, seen) in [(false, "mine"), (true, "second")] {
            std::fs::write(out.join("two"), "mine").unwrap();
            let mut held = std::fs::File::open(out.join("two")).unwrap();
            let options = ExtractOptions::new()
                .overwrite(OverwritePolicy::Always)
                .in_place(in_place);
            archive.extract_all_with_options(out, options).unwrap();
            let mut read = String::new();
            held.read_to_string(&mut read).unwrap();
            assert_eq!(read, seen);
        }
    });
}

fn broken_second(version: ArchiveVersion) -> Vec<u8> {
    let mut bytes = three_files(version);
    let at = bytes.windows(6).position(|window| window == b"second");
    bytes[at.unwrap()] = b'$';
    bytes
}

#[test]
fn a_broken_members_file_is_kept_only_when_asked() {
    on_each("extract-keep-broken", broken_second, |archive, out| {
        let handler = |member: &ArchiveMember, _: &Error| {
            assert_eq!(member.index(), 1);
            Ok(ExtractionErrorAction::Continue)
        };
        let keep = ExtractOptions::new().keep_broken(true);
        let salvaging = archive.with(|options| options.salvage(true));
        let telling = archive.with(|options| options.on_member_error(&handler));
        for archive in [&archive, &salvaging, &telling] {
            let refused = archive.extract_all_with_options(out, keep).unwrap_err();
            assert_eq!(refused.error.kind(), ErrorKind::InvalidArgument);
        }
        let both = telling.with(|options| options.salvage(true));
        for in_place in [false, true] {
            let dropped = out.join(format!("dropped-{in_place}"));
            let options = ExtractOptions::new().in_place(in_place);
            both.extract_all_with_options(&dropped, options).unwrap();
            let rest = [("one", Some("first")), ("three", Some("third"))];
            assert_eq!(tree(&dropped), expected(&rest));

            let kept = out.join(format!("kept-{in_place}"));
            let extracted = both
                .extract_all_with_options(&kept, keep.in_place(in_place))
                .unwrap();
            assert_eq!(
                extracted.paths,
                ["one", "two", "three"].map(|name| kept.join(name))
            );
            let whole = [rest[0], rest[1], ("two", Some("$econd"))];
            assert_eq!(tree(&kept), expected(&whole));
        }
        let member = &both.members().unwrap()[1];
        let alone = out.join("alone");
        assert_eq!(
            both.extract_with_options(member, &alone, keep).unwrap(),
            alone.join("two")
        );
    });
}

#[test]
fn a_set_is_flattened_written_in_place_and_kept_broken_too() {
    let dir = scratch::case("extract-set-options");
    let sizes = [300, 9_000, 120, 2_500, 40, 6_000];
    let made = members(&sizes);
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true).volume_size(Some(4096));
        for (name, data) in &made {
            let name = [b"dir/", &name[..]].concat();
            builder.add_bytes(name, data.clone(), None, None).unwrap();
        }
        let mut volumes = builder.build_volumes(None).unwrap();
        // Two whole members in one volume, so that they extract side by side.
        let start = &made[2].1[..32];
        let at = volumes.iter().enumerate().find_map(|(volume, bytes)| {
            let at = bytes.windows(32).position(|window| window == start);
            at.map(|at| (volume, at))
        });
        let (volume, at) = at.unwrap();
        volumes[volume][at] ^= 1;
        let mut broken = made.clone();
        broken[2].1[0] ^= 1;

        let handler = |member: &ArchiveMember, _: &Error| {
            assert_eq!(member.index(), 2);
            Ok(ExtractionErrorAction::Continue)
        };
        for threads in THREADS {
            let options = ReadOptions::new()
                .threads(threads)
                .on_member_error(&handler);
            let archive = Archive::open_with_options(volumes.clone(), options).unwrap();
            for in_place in [false, true] {
                let options = ExtractOptions::new().flatten(true).in_place(in_place);
                let out = dir.join(format!("{version:?}-{threads}-{in_place}"));
                archive.extract_all_with_options(&out, options).unwrap();
                assert!(files(&out) == sorted(&all_but(&made, &[2])));

                let salvaging = archive.with(|options| options.salvage(true));
                let out = dir.join(format!("{version:?}-{threads}-{in_place}-kept"));
                salvaging
                    .extract_all_with_options(&out, options.keep_broken(true))
                    .unwrap();
                assert!(files(&out) == sorted(&broken));
            }
        }
    }
}

#[test]
fn times_are_restored_unless_turned_off() {
    let build = |version| {
        let mut builder = Builder::new(version).store(true);
        let time = Some(rars::Timestamp::from_unix_seconds(1_600_000_000));
        builder
            .add_bytes(b"old".to_vec(), b"data".to_vec(), time, None)
            .unwrap();
        builder.to_bytes().unwrap()
    };
    on_each("extract-times", build, |archive, out| {
        let member = &archive.members().unwrap()[0];
        let stored = SystemTime::try_from(member.meta.modification_time().unwrap()).unwrap();
        for restore in [true, false] {
            let options = ExtractOptions::new()
                .overwrite(OverwritePolicy::Always)
                .restore_times(restore);
            archive.extract_all_with_options(out, options).unwrap();
            let modified = std::fs::metadata(out.join("old")).unwrap().modified();
            assert_eq!(modified.unwrap() == stored, restore);
        }
    });
}

#[cfg(unix)]
#[test]
fn modes_are_restored_unless_turned_off() {
    use std::os::unix::fs::PermissionsExt;
    let build = |version| {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"tool".to_vec(), b"data".to_vec(), None, Some(0o100711))
            .unwrap();
        builder.to_bytes().unwrap()
    };
    on_each("extract-modes", build, |archive, out| {
        // RAR 1.4 keeps no Unix mode.
        let kept = archive.as_rar13().is_none();
        for restore in [true, false] {
            let options = ExtractOptions::new()
                .overwrite(OverwritePolicy::Always)
                .restore_modes(restore);
            archive.extract_all_with_options(out, options).unwrap();
            let mode = std::fs::metadata(out.join("tool")).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777 == 0o711, restore && kept);
        }
    });
}

#[cfg(unix)]
#[test]
fn symlinks_are_made_as_the_policy_says() {
    let dir = scratch::case("extract-symlinks");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        builder
            .add_bytes(b"file".to_vec(), b"data".to_vec(), None, None)
            .unwrap();
        for (name, target) in [("in", "file"), ("out", "../away")] {
            builder
                .add_unix_symlink(name.into(), target.into(), false, None, None)
                .unwrap();
        }
        let bytes = builder.to_bytes().unwrap();
        for threads in THREADS {
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(bytes.clone(), options).unwrap();
            for (policy, made, skipped) in [
                (SymlinkPolicy::Inside, &["in"][..], 1),
                (SymlinkPolicy::All, &["in", "out"], 0),
                (SymlinkPolicy::Skip, &[], 0),
            ] {
                let out = dir.join(format!("{version:?}-{threads}-{policy:?}"));
                let options = ExtractOptions::new().symlinks(policy);
                let extracted = archive.extract_all_with_options(&out, options).unwrap();
                assert_eq!(extracted.skipped_links.len(), skipped, "{policy:?}");
                for name in ["in", "out"] {
                    assert_eq!(out.join(name).is_symlink(), made.contains(&name));
                }
                // A link not chosen isn't made either.
                let out = dir.join(format!("{version:?}-{threads}-{policy:?}-chosen"));
                let options = options.members(&[0, 2]);
                archive.extract_all_with_options(&out, options).unwrap();
                assert!(!out.join("in").is_symlink());
                assert_eq!(out.join("out").is_symlink(), made.contains(&"out"));
            }
        }
    }
}

#[test]
fn what_was_extracted_is_listed_with_its_stored_name() {
    let build = |version: ArchiveVersion| match version {
        ArchiveVersion::Rar50 => single(
            &[("caf\u{e9}".as_bytes(), b"first"), (b"two", b"second")],
            version,
        ),
        _ => single(&[(b"caf\x82", b"first"), (b"two", b"second")], version),
    };
    on_each("extract-outputs", build, |archive, out| {
        std::fs::write(out.join("two"), "mine").unwrap();
        let options = ExtractOptions::new().overwrite(OverwritePolicy::Rename);
        let extracted = archive
            .with(|o| o.legacy_name_encoding(LegacyNameEncoding::Cp850))
            .extract_all_with_options(out, options)
            .unwrap();
        let outputs: Vec<_> = extracted
            .outputs
            .iter()
            .map(|output| (&*output.name, &*output.stored, output.path.clone()))
            .collect();
        let expected = [
            ("caf\u{e9}", out.join("caf\u{e9}")),
            ("two", out.join("two(1)")),
        ];
        let expected = expected.map(|(name, path)| (name.as_bytes(), Path::new(name), path));
        assert_eq!(outputs, expected);
    });
}

#[test]
fn each_member_left_out_is_told_of_as_it_is_met() {
    let dir = scratch::case("extract-left-out");
    for version in [ArchiveVersion::Rar29, ArchiveVersion::Rar50] {
        let mut builder = Builder::new(version).store(true);
        for (name, target) in [("up", "../away"), ("in", "file")] {
            builder
                .add_unix_symlink(name.into(), target.into(), false, None, None)
                .unwrap();
        }
        builder
            .add_bytes(b"file".to_vec(), b"some data".to_vec(), None, None)
            .unwrap();
        let mut bytes = builder.to_bytes().unwrap();
        let at = bytes.windows(9).position(|window| window == b"some data");
        bytes[at.unwrap()] ^= 1;
        for threads in THREADS {
            let told = Mutex::new(Vec::new());
            let tell = |name: &[u8], target: Option<&[u8]>| {
                let told = &mut *told.lock().unwrap();
                told.push((name.to_vec(), target.map(<[u8]>::to_vec)));
            };
            let options = ReadOptions::new().threads(threads);
            let archive = Archive::open_with_options(bytes.clone(), options).unwrap();
            let out = dir.join(format!("{version:?}-{threads}"));
            let options = ExtractOptions::new().on_left_out(&tell);
            // A call that fails has told of it too.
            archive.extract_all_with_options(&out, options).unwrap_err();
            let expected = (b"up".to_vec(), Some(b"../away".to_vec()));
            assert_eq!(told.into_inner().unwrap(), [expected]);
        }
    }
}

#[test]
fn a_handler_can_know_whether_a_broken_member_has_a_file_to_keep() {
    let told = |archive: Archive<'_>, out: &Path| {
        let there = AtomicBool::new(false);
        let told = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, _: &Error| {
            let there = there.load(Ordering::Relaxed);
            told.lock().unwrap().push((member.index(), there));
            Ok(ExtractionErrorAction::Continue)
        };
        let keep = ExtractOptions::new().keep_broken(true);
        archive
            .with(|options| options.salvage(true).on_member_error(&handler))
            .extract_all_with_options(out, keep.broken_output(&there))
            .unwrap();
        told.into_inner().unwrap()
    };
    on_each("extract-broken-output", broken_second, |archive, out| {
        assert_eq!(told(archive, out), [(1, true)]);
        assert_eq!(files(out).len(), 3);
    });

    // Refused for its dictionary, a member is never opened.
    let dir = scratch::case("extract-no-output");
    let mut builder = Builder::new(ArchiveVersion::Rar50);
    builder
        .add_bytes(b"packed".to_vec(), vec![b'x'; 10_000], None, None)
        .unwrap();
    let options = ReadOptions::new().max_rar50_dictionary_bytes(0);
    let archive = Archive::open_with_options(builder.to_bytes().unwrap(), options).unwrap();
    assert_eq!(told(archive, &dir), [(0, false)]);
    assert_eq!(files(&dir), []);
}

#[test]
fn a_member_with_nowhere_to_go_is_told_from_a_damaged_one() {
    let build = |version| {
        let mut bytes = single(
            &[
                (b"a/b/c", b"inner"),
                (b"a/b", b"outer"),
                (b"bad", b"broken"),
                (b"z", b"after"),
            ],
            version,
        );
        let at = bytes.windows(6).position(|window| window == b"broken");
        bytes[at.unwrap()] ^= 1;
        bytes
    };
    on_each("extract-nowhere-to-go", build, |archive, out| {
        let told = Mutex::new(Vec::new());
        let handler = |member: &ArchiveMember, error: &Error| {
            told.lock()
                .unwrap()
                .push((member.index(), error.is_of_output()));
            Ok(ExtractionErrorAction::Continue)
        };
        let extracted = archive
            .with(|options| options.on_member_error(&handler))
            .extract_all(out)
            .unwrap();
        assert_eq!(extracted.paths, [out.join("a/b/c"), out.join("z")]);
        assert_eq!(told.into_inner().unwrap(), [(1, true), (2, false)]);
    });
}

#[test]
fn legacy_names_are_decoded_as_asked() {
    let build = |version: ArchiveVersion| match version {
        ArchiveVersion::Rar50 => single(&[("caf\u{e9}".as_bytes(), b"menu")], version),
        _ => single(&[(b"caf\x82", b"menu")], version),
    };
    on_each("extract-encoding", build, |archive, out| {
        let stored = archive.members().unwrap()[0].meta.name.clone();
        let decoding = archive.with(|o| o.legacy_name_encoding(LegacyNameEncoding::Cp850));
        let decoded = decoding.extract_all(out).unwrap();
        assert_eq!(decoded.paths, [out.join("caf\u{e9}")]);
        assert_eq!(decoding.members().unwrap()[0].meta.name, stored);
    });
}

#[cfg(feature = "cjk-names")]
#[test]
fn an_encoding_is_detected_from_every_name_in_the_set() {
    let dir = scratch::case("extract-detected-encoding");
    // The first volume's one name says nothing about the encoding.
    let names = [
        "plain",
        "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30d5}\u{30a1}\u{30a4}\u{30eb}\u{540d}",
    ];
    let stored: [&[u8]; 2] = [
        b"plain",
        b"\x93\xfa\x96\x7b\x8c\xea\x82\xcc\x83\x74\x83\x40\x83\x43\x83\x8b\x96\xbc",
    ];
    let mut builder = Builder::new(ArchiveVersion::Rar29)
        .store(true)
        .volume_size(Some(4096));
    for name in stored {
        builder
            .add_bytes(name.to_vec(), vec![b'x'; 6_000], None, None)
            .unwrap();
    }
    let volumes = builder.build_volumes(None).unwrap();
    let options = ReadOptions::new().legacy_name_encoding(LegacyNameEncoding::Detect);
    let archive = Archive::open_with_options(volumes, options).unwrap();
    let extracted = archive.extract_all(&*dir).unwrap();
    assert_eq!(extracted.paths, names.map(|name| dir.join(name)));
}

#[test]
fn members_are_in_place_before_the_next_volume_is_asked_for() {
    let dir = scratch::case("extract-arriving-in-place");
    for (number, set) in plain_sets().into_iter().enumerate() {
        let out = dir.join(number.to_string());
        let (seen, spans) = (out.clone(), set.spans.clone());
        let members = set.members.clone();
        let mut next = 1;
        let first = Archive::open(set.volumes[0].clone()).unwrap();
        let volumes = later(&set.volumes).into_iter().inspect(move |_| {
            let done = members
                .iter()
                .zip(&spans)
                .filter(|(_, span)| span.end < next);
            let done: Vec<_> = done.map(|(member, _)| member.clone()).collect();
            for ((_, data), path) in done.iter().zip(destinations(&seen, &done)) {
                assert!(std::fs::read(path).unwrap() == *data);
            }
            next += 1;
        });
        first.arriving(volumes).extract_all(&out).unwrap();
        assert!(files(&out) == sorted(&set.members), "{}", set.label);
    }
}

// What a caller with outputs of its own hears, in order.
fn settled(archive: &Archive<'_>, volumes: &[Vec<u8>]) -> (Vec<String>, rars::Result<()>) {
    let heard = Mutex::new(Vec::new());
    let hear = |what: &str, name: &[u8]| {
        let name = String::from_utf8_lossy(name);
        heard.lock().unwrap().push(format!("{what} {name}"));
    };
    let handler = |member: &ArchiveMember, _: &Error| {
        hear("failed", &member.meta.name);
        Ok(ExtractionErrorAction::Continue)
    };
    let result = archive
        .with(|options| options.on_member_error(&handler))
        .extract_settled(
            volumes.iter().map(|volume| Ok(volume.clone().into())),
            |meta| {
                hear("open", &meta.name);
                Ok(Box::new(std::io::sink()))
            },
            |meta, link| {
                hear("link", &meta.name);
                assert_eq!(link.target(), b"one");
                Ok(())
            },
            |meta, outcome| {
                hear(&format!("{outcome:?}"), &meta.name);
                Ok(())
            },
        );
    (heard.into_inner().unwrap(), result)
}

#[test]
fn a_caller_that_settles_outputs_hears_what_became_of_each() {
    let dir = scratch::case("extract-settled");
    for version in FORMATS {
        let bytes = broken_second(version);
        let path = dir.join(format!("{version:?}.rar"));
        std::fs::write(&path, &bytes).unwrap();
        for (threads, salvage) in THREADS.into_iter().flat_map(|n| [(n, false), (n, true)]) {
            let case = format!("{version:?} on {threads}, salvage={salvage}");
            let options = ReadOptions::new().threads(threads).salvage(salvage);
            let archive = Archive::open_with_options(&path, options).unwrap();
            let broken = match salvage {
                true => ["failed two", "KeptBroken two"],
                false => ["Failed two", "failed two"],
            };
            let (heard, result) = settled(&archive, &[]);
            result.unwrap();
            let (before, after) = (["open one", "Verified one", "open two"], "open three");
            let expected = [&before[..], &broken, &[after, "Verified three"]].concat();
            assert_eq!(heard, expected, "{case}");
        }
    }
    for set in plain_sets() {
        for threads in THREADS {
            let options = ReadOptions::new().threads(threads);
            let first = Archive::open_with_options(set.volumes[0].clone(), options).unwrap();
            let (heard, result) = settled(&first, &set.volumes[1..]);
            result.unwrap();
            let names = set.members.iter().map(|(name, _)| name);
            let expected = names.flat_map(|name| {
                let name = String::from_utf8_lossy(name);
                [format!("open {name}"), format!("Verified {name}")]
            });
            assert!(heard.into_iter().eq(expected), "{} on {threads}", set.label);
        }
    }
}

#[test]
#[cfg(feature = "encryption")]
fn a_member_its_password_does_not_open_is_never_opened_by_a_caller_that_settles() {
    let mut builder = Builder::new(ArchiveVersion::Rar50)
        .store(true)
        .password(Some(b"mine".to_vec()));
    for name in [b"one", b"two"] {
        builder
            .add_bytes(name.to_vec(), b"some data".to_vec(), None, None)
            .unwrap();
    }
    builder
        .set_entry_encryption(b"two", Some(b"other".to_vec()), None)
        .unwrap();
    builder
        .add_unix_symlink(b"link".to_vec(), b"one".to_vec(), false, None, None)
        .unwrap();
    let options = ReadOptions::new().password(&b"mine"[..]);
    let archive = Archive::open_with_options(builder.to_bytes().unwrap(), options).unwrap();
    let (heard, result) = settled(&archive, &[]);
    result.unwrap();
    assert_eq!(
        heard,
        ["open one", "Verified one", "failed two", "link link"]
    );
}
