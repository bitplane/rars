#![cfg(feature = "write")]
// A counting global allocator has to implement `GlobalAlloc`, an unsafe
// trait. Every method it implements forwards to `System` unchanged.
#![allow(unsafe_code)]

//! Every writer's memory charge against what it allocates.
//!
//! A writer charges its `WriterResources` budget an estimate of what each job
//! holds. This measures both sides of one write:
//!
//! - **allocated**: the high-water mark of live heap bytes during the write,
//!   above the level when it began, counted by the global allocator below,
//!   plus the PPMd pools alive at the time. The members' bytes and the thread
//!   pool exist before that point, and the archive goes to `io::sink()`, so
//!   neither counts.
//! - **charged**: the most the write held against its budget at once,
//!   [`WriterResources::workspace_peak`].
//!
//! and asserts, for each case:
//!
//! 1. **covered**: allocated ≤ charged, with a budget far above the charge.
//!    The legacy writers clamp a member's charge to the budget, so a small
//!    budget would say nothing about the formula.
//! 2. **inside the budget**: allocated ≤ the default budget's
//!    `memory_limit()` for the thread count. A case whose charge fits that
//!    budget is admitted there exactly as it was under the large one, so the
//!    first run already answers this; a case whose charge does not fit is
//!    written again at the default budget and measured.
//!
//! How much a charge overestimates is not checked: a charge only decides how
//! many jobs run at once.
//!
//! A case is about a second in a test build, so the default run takes a
//! sample of the 1 MiB matrix. The whole matrix, and the matrix again at each
//! level's fitted dictionary, are `#[ignore]`d and run by hand.
//!
//! Resident memory (what the allocator keeps after a free, glibc's arenas)
//! is not counted by the allocator; on Linux, `resident` measures it a cell
//! at a time, by hand. A PPMd model's pool is an anonymous mapping of its own
//! on Unix and Windows rather than a heap allocation, and commits its pages as
//! the model reaches them. It is counted at its mapped size, the most it can
//! commit, since the inputs here reach only part of it and a charge has to
//! hold for one that reaches all of it.

#[path = "support/family_writers.rs"]
mod family_writers;
use family_writers::rar50::ArchiveExtras;
use rars::rar15_40::{MemberCoding, Rar29Method};
use rars::rar50::ArchiveEntry;
use rars::{ArchiveVersion, EntrySource, FeatureSet, FilterPolicy, WriterResources};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[path = "support/scratch.rs"]
mod scratch;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// Far above every charge, so no charge is clamped to the budget. It keeps
/// the default planning limit, so the archive is the default one.
const LARGE_BUDGET: u64 = 8 * 1024 * MIB;

/// `realloc` is left to the trait's default, which allocates the new block,
/// copies and frees the old one through the methods here. A realloc that
/// moves holds both blocks while it copies, and whether `System` grows a block
/// in place depends on the heap around it, so every realloc is counted as one
/// that moves: old plus new size at its peak, then the new size.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// Live heap and PPMd pools. A pool is mapped with heap allocations either
/// side of it, so sampling it as the heap grows sees it.
fn grew(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(live + rars::codec::pool_mapped_bytes(), Ordering::Relaxed);
}

fn shrank(bytes: usize) {
    LIVE.fetch_sub(bytes, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            grew(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            grew(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        shrank(layout.size());
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// One measurement at a time, whichever harness runs the tests.
static MEASURING: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    /// An explicit 1 MiB dictionary and 2.5 MiB members, or ten windows for
    /// RAR 1.3 and 1.5.
    Small,
    /// Each level's fitted dictionary, members two and a half of it long.
    Fitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writer {
    Rar13,
    Rar15,
    Rar20,
    /// RAR 4, the 2.9 codec.
    Rar4,
    Rar5,
    Rar7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    /// One member coded whole: RAR 4 without a filter search, and the only
    /// path RAR 1.3 to 2.0 have.
    Whole,
    /// One member, filters searched. RAR 5 codes a member this short whole.
    FiltersAuto,
    /// RAR 5 and 7: one member without filters, coded in block jobs.
    Blocks,
    /// RAR 4 with PPMd forced.
    Ppmd,
    /// Three members in a solid chain.
    Solid,
    /// RAR 4: one binary member long enough to be coded as it is read,
    /// filters searched a segment at a time.
    Streamed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Input {
    /// Words from a small vocabulary.
    Text,
    /// Repeating records with counters, absolute addresses and calls.
    Binary,
    Random,
    TwoSymbol,
    ThreeSymbol,
    Zeros,
    /// Characters drawn from 64 symbols: they compress, but so rarely match
    /// that an LZ parse codes them a literal at a time, a token per byte.
    Literals,
}

const WRITERS: [Writer; 6] = [
    Writer::Rar13,
    Writer::Rar15,
    Writer::Rar20,
    Writer::Rar4,
    Writer::Rar5,
    Writer::Rar7,
];

const INPUTS: [Input; 7] = [
    Input::Text,
    Input::Binary,
    Input::Random,
    Input::TwoSymbol,
    Input::ThreeSymbol,
    Input::Zeros,
    Input::Literals,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assertion {
    Covered,
    InsideBudget,
}

#[derive(Clone, Copy, Debug)]
struct Case {
    writer: Writer,
    path: Path,
    level: u8,
    threads: usize,
    input: Input,
}

fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

impl Input {
    /// RAR 4 holds a member that reads as text whole, however long, so only
    /// the rest take [`Path::Streamed`].
    fn streams(self) -> bool {
        !matches!(self, Self::Text | Self::Literals)
    }

    fn bytes(self, size: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d;
        let mut data = Vec::with_capacity(size);
        match self {
            Self::Text => {
                const WORDS: [&str; 48] = [
                    "the",
                    "of",
                    "and",
                    "archive",
                    "member",
                    "window",
                    "match",
                    "length",
                    "distance",
                    "block",
                    "header",
                    "volume",
                    "budget",
                    "charge",
                    "memory",
                    "writer",
                    "reader",
                    "filter",
                    "delta",
                    "audio",
                    "image",
                    "text",
                    "binary",
                    "solid",
                    "chain",
                    "thread",
                    "pool",
                    "level",
                    "dictionary",
                    "search",
                    "parse",
                    "tree",
                    "hash",
                    "token",
                    "symbol",
                    "table",
                    "model",
                    "order",
                    "escape",
                    "context",
                    "range",
                    "coder",
                    "bit",
                    "byte",
                    "word",
                    "line",
                    "page",
                    "file",
                ];
                let mut words = 0;
                while data.len() < size {
                    let word = WORDS[(lcg(&mut state) >> 33) as usize % WORDS.len()];
                    data.extend_from_slice(word.as_bytes());
                    words += 1;
                    data.push(if words % 12 == 0 { b'\n' } else { b' ' });
                }
            }
            Self::Binary => {
                let mut record = 0u32;
                while data.len() < size {
                    let at = data.len() as u32;
                    data.extend_from_slice(&record.to_le_bytes());
                    data.extend_from_slice(&(0x0040_1000 + at).to_le_bytes());
                    // A call to a fixed routine, relative as x86 codes it.
                    data.push(0xe8);
                    let call = 0x0001_0000u32.wrapping_sub(at + 13);
                    data.extend_from_slice(&call.to_le_bytes());
                    data.extend_from_slice(&[0x8b, 0x45, 0xfc, 0x89, 0xc1, 0x00, 0x00]);
                    data.extend_from_slice(&((record % 7) as u16).to_le_bytes());
                    data.extend_from_slice(&[0x90; 8]);
                    record += 1;
                }
            }
            Self::Random => {
                while data.len() < size {
                    data.push((lcg(&mut state) >> 33) as u8);
                }
            }
            Self::TwoSymbol => {
                while data.len() < size {
                    data.push((lcg(&mut state) >> 63) as u8);
                }
            }
            Self::ThreeSymbol => {
                while data.len() < size {
                    data.push(((lcg(&mut state) >> 33) % 3) as u8);
                }
            }
            Self::Zeros => data.resize(size, 0),
            Self::Literals => {
                while data.len() < size {
                    data.push(b'0' + ((lcg(&mut state) >> 33) % 64) as u8);
                }
            }
        }
        data.truncate(size);
        data
    }
}

impl Writer {
    fn version(self) -> ArchiveVersion {
        match self {
            Self::Rar13 => ArchiveVersion::Rar13,
            Self::Rar15 => ArchiveVersion::Rar15,
            Self::Rar20 => ArchiveVersion::Rar20,
            Self::Rar4 => ArchiveVersion::Rar40,
            Self::Rar5 => ArchiveVersion::Rar50,
            Self::Rar7 => ArchiveVersion::Rar70,
        }
    }

    fn levels(self) -> &'static [u8] {
        match self {
            Self::Rar13 | Self::Rar15 | Self::Rar20 => &[1, 3, 5],
            Self::Rar4 | Self::Rar5 => &[1, 2, 3, 4, 5],
            Self::Rar7 => &[3, 5],
        }
    }

    fn paths(self) -> &'static [Path] {
        match self {
            Self::Rar13 | Self::Rar15 => &[Path::Whole],
            Self::Rar20 => &[Path::Whole, Path::Solid],
            Self::Rar4 => &[
                Path::Whole,
                Path::FiltersAuto,
                Path::Ppmd,
                Path::Solid,
                Path::Streamed,
            ],
            Self::Rar5 => &[Path::FiltersAuto, Path::Blocks, Path::Solid],
            Self::Rar7 => &[Path::Blocks],
        }
    }

    /// The dictionary a tier writes with, `None` for RAR 1.3 and 1.5's fixed
    /// 64 KiB window.
    fn dictionary(self, tier: Tier, level: u8) -> Option<u64> {
        match (self, tier) {
            (Self::Rar13 | Self::Rar15, _) => None,
            (_, Tier::Small) => Some(MIB),
            // The legacy writers fit up to 4 MiB, RAR 5 and 7 up to a
            // dictionary that grows with the level.
            (Self::Rar20 | Self::Rar4, Tier::Fitted) => Some(4 * MIB),
            (Self::Rar5 | Self::Rar7, Tier::Fitted) => Some(
                match level {
                    1 | 2 => 1,
                    3 => 4,
                    4 => 8,
                    _ => 16,
                } * MIB,
            ),
        }
    }

    fn tiers(self) -> &'static [Tier] {
        match self {
            // A 64 KiB window is the same in both tiers.
            Self::Rar13 | Self::Rar15 => &[Tier::Small],
            _ => &[Tier::Small, Tier::Fitted],
        }
    }
}

/// RAR 4 streams a binary member longer than this rather than holding it.
const RAR4_STREAMS_BINARY_ABOVE: u64 = 16 * MIB;

/// RAR 1.3 and 1.5's fixed window.
const FIXED_WINDOW: u64 = 64 * KIB;

fn member_size(writer: Writer, path: Path, tier: Tier, level: u8) -> usize {
    let size = match (writer.dictionary(tier, level), tier) {
        // Ten windows wrap the window as often as a longer member does, and
        // these coders are slow enough that 2.5 MiB dominates the sample.
        (None, _) => 10 * FIXED_WINDOW,
        (_, Tier::Small) => 5 * MIB / 2,
        (Some(dictionary), Tier::Fitted) => dictionary * 5 / 2,
    };
    match path {
        Path::Streamed => (RAR4_STREAMS_BINARY_ABOVE + size) as usize,
        _ => size as usize,
    }
}

fn thread_counts() -> &'static [usize] {
    if cfg!(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    )) {
        &[1, 4]
    } else {
        &[1]
    }
}

/// Runs `run` on a pool of `threads` built beforehand, and returns what it
/// returns with the most live heap it added at once.
fn measure<T: Send>(threads: usize, run: impl FnOnce() -> T + Send) -> (T, u64) {
    let counted = move || {
        let before = LIVE.load(Ordering::Relaxed) + rars::codec::pool_mapped_bytes();
        PEAK.store(before, Ordering::Relaxed);
        let result = run();
        let peak = PEAK.load(Ordering::Relaxed);
        (result, peak.saturating_sub(before) as u64)
    };
    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(counted)
    }
    #[cfg(any(
        not(feature = "parallel"),
        all(target_arch = "wasm32", target_os = "unknown")
    ))]
    {
        assert_eq!(threads, 1);
        counted()
    }
}

/// The members of one case, made before anything is counted.
fn members(case: &Case, tier: Tier) -> Vec<(String, EntrySource)> {
    let count = if case.path == Path::Solid { 3 } else { 1 };
    let size = member_size(case.writer, case.path, tier, case.level);
    (0..count)
        .map(|member| {
            let data = case.input.bytes(size, member + 1);
            (format!("member{member}.bin"), EntrySource::from_bytes(data))
        })
        .collect()
}

/// Writes one case's archive to a sink under `resources`.
fn write(
    case: &Case,
    dictionary: Option<u64>,
    members: &[(String, EntrySource)],
    resources: &WriterResources,
) {
    // A writer whose member outgrows its memory budget spools to disk, in
    // the resources' default temp directory, which is the process working
    // directory. Tests do not run from a writable working directory, so keep
    // the spools in a scratch directory like the rest of the suite. The clone
    // shares its budget with the caller's, so a caller's `workspace_peak()`
    // still sees what the writer charged.
    let scratch = scratch::case("charge-covers-peak");
    let resources = &resources.clone().with_temp_dir(&*scratch);
    let mut features = FeatureSet::store_only();
    features.solid = case.path == Path::Solid;
    let version = case.writer.version();
    let sink = &mut std::io::sink();
    match case.writer {
        Writer::Rar13 => {
            let entries: Vec<_> = members
                .iter()
                .map(|(name, source)| {
                    family_writers::rar13::StreamingEntry::new(name.as_str(), source.clone())
                })
                .collect();
            family_writers::rar13::write_streaming_archive_to(
                &entries,
                family_writers::rar13::WriterOptions::new(version, features)
                    .with_compression_level(case.level),
                MemberCoding::Compressed,
                None,
                resources,
                None,
                sink,
            )
            .unwrap();
        }
        Writer::Rar15 | Writer::Rar20 | Writer::Rar4 => {
            let entries: Vec<_> = members
                .iter()
                .map(|(name, source)| {
                    family_writers::rar15_40::StreamingEntry::new(name.as_str(), source.clone())
                })
                .collect();
            let mut options = family_writers::rar15_40::WriterOptions::new(version, features)
                .with_compression_level(case.level);
            if let Some(dictionary) = dictionary {
                options = options.with_dictionary_size(dictionary as usize);
            }
            let coding = match case.path {
                Path::Whole if case.writer == Writer::Rar4 => {
                    MemberCoding::Filtered(FilterPolicy::None)
                }
                Path::Ppmd => {
                    options = options.with_method(Rar29Method::Ppmd);
                    MemberCoding::Compressed
                }
                _ => MemberCoding::Compressed,
            };
            family_writers::rar15_40::write_streaming_archive_to(
                &entries, options, coding, None, resources, None, sink,
            )
            .unwrap();
        }
        Writer::Rar5 | Writer::Rar7 => {
            let entries: Vec<_> = members
                .iter()
                .map(|(name, source)| ArchiveEntry::new(name.as_str(), source.clone()))
                .collect();
            let policy = match case.path {
                Path::Blocks => FilterPolicy::None,
                _ => FilterPolicy::Auto,
            };
            let mut options = rars::rar50::WriterOptions::new(version, features)
                .with_compression_level(case.level);
            if let Some(dictionary) = dictionary {
                options = options.with_dictionary_size(dictionary);
            }
            family_writers::rar50::write_streaming_archive_with_progress(
                &entries,
                options,
                ArchiveExtras::default().with_filter_policy(policy),
                resources,
                None,
                sink,
            )
            .unwrap();
        }
    }
}

struct Measured {
    case: Case,
    allocated: u64,
    charged: u64,
    /// The default budget for the thread count, and what the case allocated
    /// written under it when its charge does not fit.
    default_limit: u64,
    allocated_at_default: Option<u64>,
}

fn run_case(case: Case, tier: Tier) -> Measured {
    let _one = MEASURING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let members = members(&case, tier);
    let dictionary = case.writer.dictionary(tier, case.level);
    let ((charged, default_limit), allocated) = measure(case.threads, || {
        let resources = WriterResources::default().with_memory_limit(LARGE_BUDGET);
        write(&case, dictionary, &members, &resources);
        (
            resources.workspace_peak(),
            WriterResources::default().memory_limit(),
        )
    });
    let allocated_at_default = (charged > default_limit).then(|| {
        measure(case.threads, || {
            write(&case, dictionary, &members, &WriterResources::default());
        })
        .1
    });
    Measured {
        case,
        allocated,
        charged,
        default_limit,
        allocated_at_default,
    }
}

fn mib(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / MIB as f64)
}

fn all_cases(tier: Tier) -> Vec<Case> {
    let mut cases = Vec::new();
    for writer in WRITERS {
        if !writer.tiers().contains(&tier) {
            continue;
        }
        for &path in writer.paths() {
            for &level in writer.levels() {
                for &threads in thread_counts() {
                    for input in INPUTS {
                        if path == Path::Streamed && !input.streams() {
                            continue;
                        }
                        cases.push(Case {
                            writer,
                            path,
                            level,
                            threads,
                            input,
                        });
                    }
                }
            }
        }
    }
    cases
}

/// A sample of the 1 MiB matrix that runs in seconds: every writer and path
/// once, on two-symbol noise, the input that holds the most on most of them.
fn quick_cases() -> Vec<Case> {
    let both = thread_counts();
    let four: &[usize] = if both.contains(&4) { &[4] } else { &[1] };
    let one: &[usize] = &[1];
    let sample: [(Writer, Path, u8, &[usize]); 12] = [
        (Writer::Rar13, Path::Whole, 1, both),
        (Writer::Rar15, Path::Whole, 1, both),
        (Writer::Rar20, Path::Whole, 1, both),
        (Writer::Rar20, Path::Solid, 1, both),
        (Writer::Rar4, Path::Whole, 3, both),
        (Writer::Rar4, Path::FiltersAuto, 3, both),
        (Writer::Rar4, Path::Ppmd, 1, both),
        (Writer::Rar4, Path::Solid, 1, both),
        // A member this short is coded whole, on one thread at any count.
        (Writer::Rar5, Path::FiltersAuto, 3, one),
        (Writer::Rar5, Path::Blocks, 3, both),
        (Writer::Rar5, Path::Solid, 2, four),
        // The RAR 5 encoder behind RAR 7's headers.
        (Writer::Rar7, Path::Blocks, 3, four),
    ];
    let mut cases = Vec::new();
    for (writer, path, level, threads) in sample {
        for &threads in threads {
            cases.push(Case {
                writer,
                path,
                level,
                threads,
                input: Input::TwoSymbol,
            });
        }
    }
    cases
}

fn check(tier: Tier, cases: Vec<Case>) {
    let started = std::time::Instant::now();
    let mut results = Vec::new();
    for case in cases {
        let case_started = std::time::Instant::now();
        let measured = run_case(case, tier);
        eprintln!(
            "{:?} {:?} L{} t{} {:?}: allocated {} charged {} MiB{} ({:.2} s)",
            case.writer,
            case.path,
            case.level,
            case.threads,
            case.input,
            mib(measured.allocated),
            mib(measured.charged),
            measured
                .allocated_at_default
                .map(|bytes| format!(
                    "; allocated {} MiB at the default {} MiB budget",
                    mib(bytes),
                    mib(measured.default_limit)
                ))
                .unwrap_or_default(),
            case_started.elapsed().as_secs_f64()
        );
        results.push(measured);
    }

    let mut problems = Vec::new();
    for measured in &results {
        let case = &measured.case;
        if measured.allocated > measured.charged {
            problems.push((
                *case,
                Assertion::Covered,
                format!(
                    "allocated {} MiB > charged {} MiB",
                    mib(measured.allocated),
                    mib(measured.charged)
                ),
            ));
        }
        let at_default = measured.allocated_at_default.unwrap_or(measured.allocated);
        if at_default > measured.default_limit {
            problems.push((
                *case,
                Assertion::InsideBudget,
                format!(
                    "allocated {} MiB > default budget {} MiB",
                    mib(at_default),
                    mib(measured.default_limit)
                ),
            ));
        }
    }

    eprintln!(
        "{tier:?} tier: {} cases in {:.1} s",
        results.len(),
        started.elapsed().as_secs_f64()
    );
    let problems: Vec<String> = problems
        .iter()
        .map(|(case, assertion, detail)| format!("{case:?} {assertion:?}: {detail}"))
        .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn charges_cover_what_writers_allocate_on_a_sample() {
    check(Tier::Small, quick_cases());
}

/// The member opens with zeros, which code far faster than noise at level 5,
/// and ends in noise coded behind a full dictionary of history.
#[test]
fn rar5_level5_fitted_dictionary_charge_covers_three_symbol_noise() {
    let case = Case {
        writer: Writer::Rar5,
        path: Path::FiltersAuto,
        level: 5,
        threads: 1,
        input: Input::ThreeSymbol,
    };
    let _one = MEASURING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let size = member_size(case.writer, case.path, Tier::Fitted, case.level);
    let zeros = case.writer.dictionary(Tier::Fitted, case.level).unwrap() as usize * 3 / 2;
    let mut data = vec![0; zeros];
    data.extend(case.input.bytes(size - zeros, 1));
    let members = [("member0.bin".to_string(), EntrySource::from_bytes(data))];
    let (charged, allocated) = measure(case.threads, || {
        let resources = WriterResources::default();
        write(&case, None, &members, &resources);
        resources.workspace_peak()
    });
    eprintln!(
        "allocated {} MiB, charged {} MiB",
        mib(allocated),
        mib(charged)
    );
    assert!(charged <= rars::DEFAULT_WRITER_MEMORY_LIMIT);
    assert!(allocated <= charged);
}

/// RAR 4's level 2 searches a member longer than a piece a piece at a time,
/// two pieces at once, each running sample encodes beside its first.
#[test]
fn rar4_level2_fitted_piece_search_charge_covers_every_input() {
    let cases = thread_counts()
        .iter()
        .flat_map(|&threads| {
            INPUTS.map(|input| Case {
                writer: Writer::Rar4,
                path: Path::FiltersAuto,
                level: 2,
                threads,
                input,
            })
        })
        .collect();
    check(Tier::Fitted, cases);
}

/// RAR 4 streams a binary member past [`RAR4_STREAMS_BINARY_ABOVE`] and
/// searches each segment for filters a piece at a time, up to two at once.
/// Level 1's search isn't exhaustive, so its pieces are charged for its
/// longest encode, not a whole piece each.
#[test]
fn rar4_level1_streamed_piece_search_charge_covers_and_fits() {
    let cases = thread_counts()
        .iter()
        .flat_map(|&threads| {
            [Input::Binary, Input::TwoSymbol].map(|input| Case {
                writer: Writer::Rar4,
                path: Path::Streamed,
                level: 1,
                threads,
                input,
            })
        })
        .collect();
    check(Tier::Small, cases);
}

/// Every writer, path, level, thread count and input at a 1 MiB dictionary.
/// Run by hand with `--ignored`.
#[test]
#[ignore = "tens of minutes in a test build; run by hand"]
fn charges_cover_what_writers_allocate_at_a_one_mib_dictionary() {
    check(Tier::Small, all_cases(Tier::Small));
}

/// Each level's fitted dictionary. Level 5 makes this hours long even in a
/// release build; run it by hand with `--ignored`.
#[test]
#[ignore = "hours in a release build; run by hand"]
fn charges_cover_what_writers_allocate_at_fitted_dictionaries() {
    check(Tier::Fitted, all_cases(Tier::Fitted));
}

/// Resident memory against the charge, which the counter above can't see:
/// allocator slack and fragmentation, pages a free hands back late, and
/// whatever bypasses the global allocator. `ru_maxrss` can't be reset, and
/// the heap one case frees stays resident for the next, so each cell runs in
/// a process of its own: the test binary again, running [`rss_cell_child`]
/// with [`RSS_CELL`] naming the cell.
#[cfg(target_os = "linux")]
mod resident {
    use super::*;

    /// The cell a child process measures, an index into [`rss_cells`].
    const RSS_CELL: &str = "RARS_CHARGE_RSS_CELL";
    const REPORT: &str = "RSS_CELL";

    /// What a cell may hold resident past its charge for things no charge
    /// covers: worker stacks, and allocator bookkeeping. Pages of the test
    /// binary's code are file-backed and left out by measuring them apart.
    const ALLOWANCE: u64 = 8 * MIB;

    fn rss_cells() -> Vec<(Case, Tier)> {
        let cell = |writer, path, level, threads, input, tier| {
            (
                Case {
                    writer,
                    path,
                    level,
                    threads,
                    input,
                },
                tier,
            )
        };
        use Input::{Binary, Text, ThreeSymbol, TwoSymbol};
        use Path::{Blocks, FiltersAuto, Ppmd, Solid, Streamed, Whole};
        use Tier::{Fitted, Small};
        use Writer::{Rar13, Rar15, Rar20, Rar4, Rar5, Rar7};
        vec![
            cell(Rar13, Whole, 1, 1, TwoSymbol, Small),
            cell(Rar13, Whole, 5, 4, Text, Small),
            cell(Rar15, Whole, 5, 1, TwoSymbol, Small),
            cell(Rar15, Whole, 5, 4, Text, Small),
            cell(Rar20, Whole, 5, 1, TwoSymbol, Small),
            cell(Rar20, Whole, 5, 4, TwoSymbol, Fitted),
            cell(Rar20, Solid, 1, 4, Text, Fitted),
            cell(Rar4, Whole, 3, 1, TwoSymbol, Small),
            cell(Rar4, FiltersAuto, 3, 4, Binary, Fitted),
            cell(Rar4, Ppmd, 5, 4, Text, Small),
            cell(Rar4, Solid, 1, 4, TwoSymbol, Fitted),
            cell(Rar4, Streamed, 1, 4, Binary, Small),
            cell(Rar5, Blocks, 3, 1, TwoSymbol, Small),
            cell(Rar5, Blocks, 3, 4, TwoSymbol, Small),
            cell(Rar5, FiltersAuto, 5, 1, ThreeSymbol, Fitted),
            cell(Rar5, Blocks, 4, 4, Text, Fitted),
            cell(Rar5, Solid, 2, 4, TwoSymbol, Small),
            cell(Rar7, Blocks, 5, 4, TwoSymbol, Fitted),
        ]
    }

    /// A `/proc/self/status` field, in bytes.
    fn status(field: &str) -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
            .and_then(|value| value.trim().strip_suffix("kB"))
            .map(|kib| kib.trim().parse::<u64>().unwrap() * KIB)
            .unwrap_or_else(|| panic!("no {field} in /proc/self/status"))
    }

    /// One cell's numbers, as the child prints them.
    struct Resident {
        charged: u64,
        counted: u64,
        /// The high-water mark of resident memory during the write, above
        /// what was resident when it began.
        rss: u64,
        /// How much of that is the binary's own code, paged in as the write
        /// first runs it.
        code: u64,
    }

    #[test]
    fn rss_cell_child() {
        let Ok(index) = std::env::var(RSS_CELL) else {
            return;
        };
        let (case, tier) = rss_cells()[index.parse::<usize>().unwrap()];
        let members = members(&case, tier);
        let dictionary = case.writer.dictionary(tier, case.level);
        let ((charged, rss, code), counted) = measure(case.threads, || {
            // Writing 5 resets VmHWM to what is resident now.
            std::fs::write("/proc/self/clear_refs", "5").unwrap();
            let (baseline, code_before) = (status("VmRSS"), status("RssFile"));
            let resources = WriterResources::default().with_memory_limit(LARGE_BUDGET);
            write(&case, dictionary, &members, &resources);
            (
                resources.workspace_peak(),
                status("VmHWM").saturating_sub(baseline),
                status("RssFile").saturating_sub(code_before),
            )
        });
        println!("{REPORT} {charged} {counted} {rss} {code}");
    }

    fn run_cell(index: usize) -> Resident {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "resident::rss_cell_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(RSS_CELL, index.to_string())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let numbers: Vec<u64> = stdout
            .lines()
            // libtest prints the test's name on the same line, ahead of it.
            .find_map(|line| Some(line.split_once(REPORT)?.1))
            .unwrap_or_else(|| {
                panic!(
                    "cell {index} reported nothing:\n{stdout}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                )
            })
            .split_whitespace()
            .map(|number| number.parse().unwrap())
            .collect();
        let [charged, counted, rss, code] = numbers[..] else {
            panic!("cell {index} reported {numbers:?}");
        };
        Resident {
            charged,
            counted,
            rss,
            code,
        }
    }

    /// Each cell's resident high-water mark, less the code it paged in, is
    /// within its charge and [`ALLOWANCE`]. A cell that goes over reports how
    /// far, and how much of its resident memory the counted heap doesn't
    /// account for.
    #[test]
    #[ignore = "minutes in a release build, one process per cell; run by hand"]
    fn resident_memory_stays_within_the_charge() {
        let mut problems = Vec::new();
        for (index, (case, tier)) in rss_cells().into_iter().enumerate() {
            let cell = run_cell(index);
            let anonymous = cell.rss.saturating_sub(cell.code);
            let unseen = anonymous as i64 - cell.counted as i64;
            eprintln!(
                "{:?} {:?} L{} t{} {:?} {tier:?}: charged {} counted {} resident {} \
                 (code {}) MiB, {:+.1} MiB resident past the counted heap",
                case.writer,
                case.path,
                case.level,
                case.threads,
                case.input,
                mib(cell.charged),
                mib(cell.counted),
                mib(anonymous),
                mib(cell.code),
                unseen as f64 / MIB as f64,
            );
            if anonymous > cell.charged + ALLOWANCE {
                problems.push(format!(
                    "{case:?} {tier:?}: resident {} MiB > charged {} MiB + {} MiB",
                    mib(anonymous),
                    mib(cell.charged),
                    mib(ALLOWANCE)
                ));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
}
