//! High-level RAR archive API.
//!
//! This crate is the supported public Rust API for `rars`. It is the facade
//! over the version-specific format modules, detects archive families, exposes
//! common member metadata, and streams extraction or recovery output to
//! caller-provided writers without requiring callers to buffer whole archives
//! in memory. New Rust users should depend on this crate rather than the
//! lower-level `rars-*` implementation crates, which ended at 0.3.x.
//!
//! All capabilities are enabled by default. Set `default-features = false` for
//! sequential parsing and decoding without encoders, recovery algorithms, crypto
//! dependencies, Rayon or CJK codepages for legacy names. Select `write`,
//! `recovery`, `encryption`, `parallel` and `cjk-names` independently as needed.
//! Encrypted writing needs `write` and `encryption`;
//! writing recovery records needs `write` and `recovery`. Recovery repair does
//! not require `write`. Unavailable encrypted or recovery operations report
//! [`Error::FeatureDisabled`], while metadata remains readable where the format
//! permits it. Buffered extraction falls back to sequential execution without
//! `parallel`, and on bare WebAssembly.

// Tests still build archives with the deprecated per-family writers and parsers.
#![cfg_attr(test, allow(deprecated))]

/// Where the unit tests write their files. Shared with the integration tests
/// by path rather than by API.
#[cfg(test)]
#[path = "../tests/support/scratch.rs"]
mod scratch;

#[cfg(test)]
mod test_features;

#[cfg(all(test, feature = "write"))]
#[path = "../tests/support/volume_size.rs"]
mod volume_test_support;

#[cfg(all(test, feature = "write", feature = "encryption"))]
#[path = "../tests/support/read_errors.rs"]
mod read_errors;

// Shared with the CLI and bindings; not part of the supported archive API.
#[doc(hidden)]
pub mod atomic64;
#[cfg(feature = "write")]
pub mod builder;
#[doc(hidden)]
pub mod codec;
pub mod crc32;
#[doc(hidden)]
pub mod crypto;
pub mod detect;
#[cfg(any(feature = "write", all(feature = "recovery", feature = "encryption")))]
mod entropy;
pub mod error;
pub mod features;
pub mod filename;
pub mod filter;
mod header_damage;
mod resync;
pub use header_damage::{HeaderDamage, HeaderDamageKind};
#[doc(hidden)]
pub mod extract_engine;
#[cfg(feature = "write")]
mod filter_search;
#[cfg(feature = "write")]
mod filter_stats;
#[doc(hidden)]
pub mod in_flight;
#[cfg(feature = "write")]
mod incompressible;
mod io_util;
mod key_cache;
#[cfg(feature = "write")]
mod legacy_write;
mod member;
mod member_batches;
pub use member::{ArchiveIndex, ArchiveMemberRef, ArchiveMemberRefs};
pub use volume_members::{VolumeMemberPlace, VolumeMembers};
mod member_read;
mod member_reader;
pub use member_read::{read_volume_members_at, read_volume_members_at_with_options};
pub use member_reader::{MemberReader, MembersIter};
mod output_limit;
#[doc(hidden)]
pub mod output_links;
#[doc(hidden)]
pub mod output_modes;
#[doc(hidden)]
pub mod output_staging;
#[doc(hidden)]
pub mod output_times;
#[doc(hidden)]
pub mod output_tree;
mod parallel;
mod parse_budget;
mod parse_source;
mod partial_volumes;
pub use partial_volumes::{drop_incomplete_members, IncompleteMember, MissingPart};
#[doc(hidden)]
pub mod password_check;
#[cfg(any(feature = "write", feature = "recovery"))]
mod pending_archive;
#[cfg(feature = "write")]
mod producer;
#[cfg(any(feature = "write", feature = "recovery"))]
mod progress;
#[doc(hidden)]
pub mod publish;
#[doc(hidden)]
pub mod publish_queue;
mod read_control;
#[doc(hidden)]
pub mod read_session;
pub use read_control::ReadCancellation;
mod extract_dir;
pub use extract_dir::{
    extract_volumes_to_dir, ExtractDirOptions, ExtractedDir, SkippedLink, SymlinkPolicy,
};
mod extraction_control;
mod extraction_links;
mod file_times;
pub mod rar13;
pub mod rar15_40;
pub mod rar50;
mod reader_scratch;
#[doc(hidden)]
pub mod recovery;
mod repair_fallback;
#[cfg(feature = "write")]
mod rewrite;
#[cfg(feature = "write")]
mod rewrite_plan;
#[cfg(feature = "write")]
pub use rewrite_plan::{rewrite_payload_bytes, RewritePayload};
#[cfg(feature = "write")]
mod rewrite_staging;
#[cfg(feature = "write")]
pub use rewrite_staging::RewriteStaging;
mod local_zone;
mod memory_limit;
mod motw;
mod output_pipeline;
mod simd;
mod source;
mod stored_copy;
#[cfg(feature = "write")]
mod streaming;
mod temp_file;
pub mod timestamp;
mod truncation;
#[doc(hidden)]
mod volume_members;
pub mod volume_order;
pub use file_times::{FileTimes, Timestamp};
// Windows has no zone database, so there it is only built to be tested.
#[cfg(any(unix, windows))]
pub mod mapped_extraction;
#[cfg(any(not(windows), test))]
#[cfg_attr(windows, allow(dead_code))]
mod tzif;
pub mod version;
mod volume_extract;
#[cfg(feature = "write")]
mod volume_files;
pub mod volume_map;
pub mod volume_name;
#[cfg(feature = "write")]
mod volume_sink;
#[cfg(feature = "write")]
pub mod write_plan;
#[cfg(feature = "write")]
mod write_progress;
mod writer_option;
pub use writer_option::WriterOption;
#[cfg(feature = "write")]
mod write_stream;
#[cfg(feature = "write")]
mod x86_filter_scan;

#[cfg(feature = "write")]
pub use builder::Builder;
pub use detect::{detect_archive_family, find_archive_start, ArchiveSignature, SFX_SCAN_LIMIT};
pub use error::{Error, ErrorKind, LimitDetail, LimitKind, Result};
pub use extraction_control::{ExtractionDecision, ExtractionErrorAction, ExtractionOutcome};
pub use extraction_links::{extract_volumes_with_links, ExtractedLink};
pub use features::{Feature, FeatureSet};
pub use filename::{entry_relative_path, validate_entry_name};
pub use filter::{
    formats_supporting_filter, FilterKind, FilterPolicy, FilterSpec, UnsupportedFilterKind,
};
pub use motw::MarkOfTheWeb;
pub use output_staging::OverwritePolicy;
#[cfg(any(feature = "write", feature = "recovery"))]
pub use progress::{WriteOperation, WriteProgress, WriteProgressEvent};
pub use rar15_40::SkippedBlock;
pub use reader_scratch::Rar50Scratch;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "write")]
pub use streaming::output::{WriterOutput, WriterVolumes};
#[cfg(feature = "write")]
pub use streaming::{
    default_writer_memory_limit, EntryReader, EntrySource, WriteCancellation, WriterResources,
    DEFAULT_WRITER_MEMORY_LIMIT, DEFAULT_WRITER_MEMORY_PER_THREAD, DEFAULT_WRITER_PLANNING_LIMIT,
};
pub use timestamp::StoredTimestamp;
pub use truncation::{TruncatedBlock, Truncation};
pub use version::{ArchiveFamily, ArchiveVersion};
pub use volume_extract::detect_volume_legacy_name_encoding;
#[cfg(feature = "write")]
pub use write_plan::{formats_supporting, supported_features, supports, MemberCoding, PlanShape};

#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
/// Options used while parsing archives, extracting members, decoding comments or repairing.
pub struct ArchiveReadOptions<'a> {
    /// Filename interpretation for application display/path adapters. Parsing and
    /// core extraction callbacks retain original names; use `filename::decoded_name`.
    pub legacy_name_encoding: Option<filename::LegacyNameEncoding>,
    /// Password bytes used for encrypted headers or payloads.
    pub password: Option<&'a [u8]>,
    /// Cooperative cancellation for this parsing, extraction or repair call. Parsing
    /// does not retain the token for later extraction. A cancelled token stays
    /// cancelled; use a new token for a new operation. Partial output may remain.
    /// Blocked caller I/O and indivisible library work cannot be preempted.
    pub cancellation: Option<&'a ReadCancellation>,
    /// Inclusive top-level header count for one physical archive parse.
    /// Counts main, encryption, file/directory, service, unknown and end headers;
    /// standalone signatures/markers and nested records are not separate headers.
    /// None preserves defaults; zero refuses even an empty archive's main header.
    /// Each parsing call (including each independently parsed volume) starts fresh.
    /// Extraction does not apply this policy retroactively.
    pub max_header_count: Option<u64>,
    /// Inclusive cumulative plaintext header bytes for one physical archive parse.
    /// Includes CRC/size fields, names and extras; nested records count once in
    /// their enclosing header. Excludes payloads, SFX and standalone signatures,
    /// and encryption salt/IV/padding. RAR1.3's embedded signature counts as part
    /// of its main header. Encrypted sizes require first-block decryption.
    ///
    /// Admission precedes full-header allocation; bounded prefixes and encryption
    /// framing can consume additional space. This is not a total RAM/CPU limit:
    /// source copies, metadata overhead and key derivation are outside the quota.
    /// None preserves defaults; zero refuses the main header. Resets per parse,
    /// not across a caller's separately parsed volume set. No partial Archive is
    /// returned on refusal. Existing end-record and tolerant-tail handling stays.
    pub max_header_bytes: Option<u64>,
    /// Optional RAR 5 whole-member buffered decode limit, including logical
    /// members split across volumes; 16 MiB when unset. This does not bound
    /// decoder dictionaries.
    ///
    /// Compressed members above this limit use the streaming path, which holds
    /// each filtered block in the reader workspace until it is complete and then
    /// applies the filter. Without `rar50_scratch`, a filter the stream cannot
    /// hold (a block over 4 MiB, one starting before the previous one ends, or
    /// more than 8192 pending) returns a typed buffered-decode-limit error. With
    /// scratch enabled, member bytes and filter records live on disk and each
    /// filter uses the scratch policy's separate workspace limit.
    pub rar50_buffered_decode_limit: Option<u64>,
    /// Optional disk-backed decoding above the whole-member buffering threshold.
    /// Uses separate scratch-disk and filter-workspace quotas; it does not bound
    /// dictionaries or aggregate process RAM. Scratch-backed members publish only
    /// after integrity verification and parallel entry points run sequentially.
    pub rar50_scratch: Option<&'a Rar50Scratch>,
    /// Inclusive ceiling on a compressed RAR5/7 member's declared dictionary size.
    /// `None` leaves dictionary sizes unrestricted; zero rejects compressed members.
    /// Stored entries, directories and redirections are exempt. This is not a
    /// total-memory budget: history copies, buffered output and parallel jobs
    /// consume additional memory.
    ///
    /// Supply this option to extraction, including volume extraction. Parsing
    /// does not retain it. Options-aware comment decoding also applies it.
    /// Legacy formats, recovery helpers and direct
    /// codec calls are outside its scope. Earlier members may already be emitted
    /// when a later member exceeds the limit; its output callback is not opened.
    pub rar50_dictionary_size_limit: Option<u64>,
    /// The most pool threads that decode RAR5/7 blocks ahead of the output:
    /// one streamed member's, and in a solid archive, the members after the
    /// one being written; zero decodes on the calling thread alone. Unset
    /// uses as many as the pool's threads, at most eight, and none at one.
    ///
    /// Output, errors and the point where a damaged member stops are the same
    /// at every setting. Each worker holds one batch of blocks, about 256 KiB
    /// packed (a single larger block is at most 16 MiB), and up to 8 MiB of
    /// decoded operations. About 32 MiB of a streamed member's packed input
    /// is read ahead at most. A solid archive's later members are read ahead
    /// up to three more than there are workers, while their packed input and
    /// decoded operations stay under about 12 MiB; one larger member is still
    /// taken. Buffered members of an archive that is not solid, readers with
    /// `max_reader_workspace_bytes` and calls made from inside the thread pool
    /// decode serially. Needs the `parallel` feature.
    pub rar50_decode_workers: Option<usize>,
    /// Caps one extraction or test's members decoded side by side, and a large
    /// RAR5/7 member's block decoders (see `rar50_decode_workers`). 0 or 1 keeps
    /// the whole call on the calling thread. Unset follows the thread pool's
    /// size. Needs the `parallel` feature.
    pub threads: Option<usize>,
    /// Inclusive logical member output ceiling for every archive family, independent of RAM usage.
    /// None preserves defaults; zero permits empty output. Apply to extraction,
    /// not parsing. Known oversized members and unsupported unknown-size members
    /// are refused before opening output. Runtime failures can leave partial output.
    /// The ceiling resets per logical member, not per volume fragment. Discarding
    /// a solid member's bytes does not exempt it; retries and history copies are
    /// not counted twice. Direct codecs, password-only default wrappers and
    /// recovery helpers are outside this explicit policy. Options-aware comment
    /// decoding treats the archive comment as one logical member.
    pub max_member_output_bytes: Option<u64>,
    /// Inclusive total logical output ceiling for one extraction call, across
    /// all members and volumes. Counts bytes accepted by output writers, including
    /// discarded solid contents; retries and history copies do not count twice.
    /// None preserves defaults; zero permits empty output. Known sizes are
    /// admitted before opening output; unknown-size logical members are refused.
    /// Errors can leave earlier output and a failing member's prefix.
    /// Short writes charge only accepted bytes; refused chunks need not fill
    /// the remaining allowance. A per-member refusal takes precedence when both
    /// output ceilings reject the same admission or write. Separate extraction
    /// calls, including calls for nested archives, do not share this budget.
    ///
    /// Configuring this option makes parallel entry points extract sequentially
    /// for deterministic admission and accounting. This can reduce throughput.
    /// It is not a CPU/RAM budget: buffered decoding can precede the output guard.
    /// Parsing does not retain policy; password-only wrappers, direct codecs and
    /// recovery helpers keep defaults. Each extraction starts a new budget.
    /// Options-aware comment decoding starts a separate single-comment budget.
    pub max_total_output_bytes: Option<u64>,
    /// Bytes a controlled extraction may decode only to throw away, so it can
    /// skip a member of a solid archive. None, the default, refuses such a
    /// skip with [`Error::CannotSkipSolidMember`].
    ///
    /// With a budget, a solid member the selector skips is decoded into a sink:
    /// later members need its history. It must still be readable (a password,
    /// for one that is encrypted), and a failure decoding it is as fatal as
    /// for any solid member. Its bytes charge this budget, cumulatively across
    /// the extraction, instead of [`Self::max_member_output_bytes`] and
    /// [`Self::max_total_output_bytes`]. A member whose declared size, or whose
    /// decoded output, would exceed what is left stops the extraction with
    /// [`Error::SolidSkipBudgetExceeded`]. Memory is that of extracting to a
    /// sink; bound the time with [`Self::cancellation`].
    pub solid_skip_budget: Option<u64>,
    /// Aggregate capacity ceiling for reader-owned payload workspace in one
    /// extraction or options-aware comment call, across all members and volumes.
    /// Includes decoder/model state, packed and cipher staging, filter scratch,
    /// checkpoints, split cursors and queued parallel results. None is unlimited.
    /// Capacity growth charges old and replacement allocations while both live.
    /// Parsed archive/source storage, metadata, caller sinks and collected final
    /// output, allocator overhead and executor/control storage are excluded.
    /// This is not a process RAM limit. Parsing and direct codecs do not apply it.
    /// Parallel jobs receive fixed allowances before dispatch; a worker cannot
    /// borrow a sibling's spare. Insufficient allowance returns ResourceLimit;
    /// increase the limit or use sequential extraction. Partial output can remain.
    pub max_reader_workspace_bytes: Option<u64>,
    /// Run RAR 2.9-4.x filter programs other than the six standard ones
    /// (E8, E8E9, Itanium, Delta, RGB and Audio). Off by default.
    ///
    /// The standard filters always run, as native code. Any other program is
    /// arbitrary RARVM bytecode from the archive. It runs in a sandbox with no
    /// I/O. One run may execute up to 25 million instructions. All the runs in
    /// a member may execute 512 for each byte they filter plus about a
    /// million, and all those in one extraction 512 a byte plus about four
    /// million. A run that would go past either fails its member as invalid
    /// data; under [`Self::salvage`] it is skipped instead, leaving its bytes
    /// unfiltered, and the member is reported once it has decoded. Even so, an
    /// untrusted archive can cost far more CPU time than one using only the
    /// standard filters. When this is off, a member that defines such a
    /// program fails with [`Error::Rar3VmProgramRefused`], whose
    /// [`ErrorKind`] is `UnsupportedFeature`. Current WinRAR and unrar do not
    /// run these programs either; WinRAR 3.x did. Enable this for trusted
    /// archives that need them. Parsing does not retain it.
    pub allow_rar3_vm_programs: bool,
    /// Fail a member whose stream ends before its declared size with
    /// [`Error::MemberEndedEarly`], even when the bytes it produced match its
    /// checksum. Off by default: such a member passes, since its data is whole
    /// and only the declared size is wrong. Either way the next member of a
    /// solid archive continues from where the stream ended. `rars test` turns
    /// this on to report such members.
    pub strict_member_sizes: bool,
    /// Read a damaged archive for what it still holds. Off by default; see
    /// [`Self::with_salvage`].
    pub salvage: bool,
    /// Set by [`Self::with_member_error_handler`].
    pub(crate) member_errors: Option<extraction_control::MemberErrorHandler<'a>>,
}

impl<'a> ArchiveReadOptions<'a> {
    /// Uses a shared cancellation signal without retaining policy in the archive.
    pub fn with_cancellation(mut self, token: &'a ReadCancellation) -> Self {
        self.cancellation = Some(token);
        self
    }

    pub(crate) fn check_cancelled(&self) -> Result<()> {
        if self
            .cancellation
            .is_some_and(ReadCancellation::is_cancelled)
        {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
    /// Creates read options without a password.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the top-level header ceiling for each physical archive parse.
    pub fn with_max_header_count(mut self, limit: u64) -> Self {
        self.max_header_count = Some(limit);
        self
    }

    /// Sets the cumulative plaintext-header byte ceiling for each parse.
    pub fn with_max_header_bytes(mut self, limit: u64) -> Self {
        self.max_header_bytes = Some(limit);
        self
    }

    /// Creates read options with a password.
    pub fn with_password(password: &'a [u8]) -> Self {
        Self {
            password: Some(password),
            ..Self::default()
        }
    }

    /// Creates read options with an optional password.
    pub fn with_optional_password(password: Option<&'a [u8]>) -> Self {
        Self {
            password,
            ..Self::default()
        }
    }

    /// Sets the aggregate reader workspace capacity ceiling for each call.
    pub fn with_max_reader_workspace_bytes(mut self, limit: u64) -> Self {
        self.max_reader_workspace_bytes = Some(limit);
        self
    }

    /// The workspace one call may use: up to `max_reader_workspace_bytes`,
    /// or unlimited.
    pub(crate) fn reader_allowance(&self) -> crate::codec::workspace::Allowance {
        self.max_reader_workspace_bytes.map_or_else(
            crate::codec::workspace::Allowance::default,
            crate::codec::workspace::Allowance::limited,
        )
    }

    /// Sets the logical member output ceiling.
    pub fn with_max_member_output_bytes(mut self, limit: u64) -> Self {
        self.max_member_output_bytes = Some(limit);
        self
    }

    /// Sets the total logical output ceiling and selects sequential extraction.
    pub fn with_max_total_output_bytes(mut self, limit: u64) -> Self {
        self.max_total_output_bytes = Some(limit);
        self
    }

    /// Lets a controlled extraction skip solid members by decoding and
    /// discarding up to `bytes` of them; see [`Self::solid_skip_budget`].
    pub fn with_solid_skip_budget(mut self, bytes: u64) -> Self {
        self.solid_skip_budget = Some(bytes);
        self
    }

    /// Sets the RAR5/7 declared dictionary-size ceiling for member extraction.
    pub fn with_max_rar50_dictionary_bytes(mut self, limit: u64) -> Self {
        self.rar50_dictionary_size_limit = Some(limit);
        self
    }

    #[deprecated(since = "0.13.3", note = "renamed with_max_rar50_dictionary_bytes")]
    pub fn with_rar50_dictionary_size_limit(self, limit: u64) -> Self {
        self.with_max_rar50_dictionary_bytes(limit)
    }

    /// Caps the threads decoding one RAR5/7 member's blocks; zero is serial.
    pub fn with_rar50_decode_workers(mut self, workers: usize) -> Self {
        self.rar50_decode_workers = Some(workers);
        self
    }

    /// Caps one extraction or test's parallelism; 0 or 1 keeps it on the calling thread.
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = Some(threads);
        self
    }

    /// Sets the RAR 5 whole-member buffered decode limit.
    pub fn with_max_rar50_buffered_member_bytes(mut self, limit: u64) -> Self {
        self.rar50_buffered_decode_limit = Some(limit);
        self
    }

    #[deprecated(
        since = "0.13.3",
        note = "renamed with_max_rar50_buffered_member_bytes"
    )]
    pub fn with_rar50_buffered_decode_limit(self, limit: u64) -> Self {
        self.with_max_rar50_buffered_member_bytes(limit)
    }

    /// Enables caller-configured disk scratch for large RAR5/7 members.
    pub fn with_rar50_scratch(mut self, scratch: &'a Rar50Scratch) -> Self {
        self.rar50_scratch = Some(scratch);
        self
    }

    /// Reads past damaged members instead of stopping at the first one.
    ///
    /// When a test or extraction fails on a member, `handler` is called with
    /// the member and the error, on the calling thread and in archive order,
    /// before any later member is opened. [`ExtractionErrorAction::Continue`]
    /// carries on with the next member and `Abort` returns the error. The
    /// call then succeeds once it has been through every member, so the
    /// handler is the only record of which ones failed. The failed member's
    /// writer may already hold some of its bytes.
    ///
    /// In a solid archive the members after a failed one need its output.
    /// They are still decoded, from the decoder state the failed member left,
    /// as unrar does, and may fail too. A non-solid member's output, dictionary,
    /// buffered-decode, scratch, filter-memory or reader-workspace limit is
    /// offered to the handler. Cancellation, operation-wide or unknown limits
    /// and every solid-member limit still stop the call. So does a member split
    /// across volumes, except when the volume holding the member's end can
    /// still be read: its remaining volumes are read past, and the handler can
    /// carry on to the members after it.
    ///
    /// Parsing with a handler also reads an archive whose file is cut short
    /// inside a member's data or file header, up to that member, and records
    /// the cut in [`Archive::truncation`] as [`TruncatedBlock::Member`]
    /// where it would otherwise fail with [`Error::TooShort`].
    pub fn with_member_error_handler<F>(mut self, handler: &'a F) -> Self
    where
        F: Fn(&ArchiveMember, &Error) -> Result<ExtractionErrorAction> + Sync,
    {
        self.member_errors = Some(extraction_control::MemberErrorHandler(handler));
        self
    }

    /// Whether a member error handler or salvage is set, so parsing reads up
    /// to a cut member.
    pub(crate) fn salvages(&self) -> bool {
        self.member_errors.is_some() || self.salvage
    }

    /// Allows RAR 2.9-4.x filter programs other than the six standard ones to
    /// run. See [`ArchiveReadOptions::allow_rar3_vm_programs`].
    pub fn with_rar3_vm_programs(mut self, allow: bool) -> Self {
        self.allow_rar3_vm_programs = allow;
        self
    }

    /// Fails members whose stream ends before their declared size. See
    /// [`ArchiveReadOptions::strict_member_sizes`].
    pub fn with_strict_member_sizes(mut self, strict: bool) -> Self {
        self.strict_member_sizes = strict;
        self
    }

    /// Reads a damaged archive for what it still holds, rather than refusing
    /// what fails a check. Off by default.
    ///
    /// Pass the same options to parsing and to the test or extraction call.
    /// Parsing then reads past header damage and records it in
    /// [`Archive::header_damage`]:
    ///
    /// - a header whose checksum fails is read as it is stored, if it still
    ///   parses ([`HeaderDamageKind::Checksum`]);
    /// - a malformed optional record, such as a RAR 5 redirection or hash
    ///   record, is dropped and the rest of its header kept
    ///   ([`HeaderDamageKind::DroppedRecord`]);
    /// - a plaintext block header that doesn't parse, or a damaged one that
    ///   sends the walk astray, is resynced past: the walk scans on for the
    ///   next header whose checksum and fields check out, and carries on there
    ///   ([`HeaderDamageKind::Resynced`]). With nothing to resync to, the walk
    ///   ends there ([`HeaderDamageKind::Unreadable`]). A RAR 5 main header
    ///   that doesn't parse is resynced past as well, and the archive read as
    ///   a plain one;
    /// - when members were lost that way, a RAR 5 member whose header is in
    ///   the quick-open block is read from that copy
    ///   ([`HeaderDamageKind::QuickOpenCopy`]). The copies are never read
    ///   otherwise.
    ///
    /// Testing and extraction deliver each member's bytes even when it fails:
    ///
    /// - a member whose checksum fails is written whole, then its error is
    ///   reported;
    /// - a member that fails partway through gets every byte decoded before
    ///   the failure, then the error;
    /// - a member the file ends partway through, unless it is split across
    ///   volumes, is listed, and gets what decodes from the bytes there are,
    ///   then [`Error::MemberCutShort`]; [`Archive::truncation`] names it;
    /// - a member split across volumes, one of which is missing or refused,
    ///   gets what decodes from the volumes before it, then that volume's
    ///   error;
    /// - a member whose stream decodes past its declared size gets its
    ///   declared bytes, and [`Error::MemberRanPastDeclaredSize`]. The rest
    ///   of the stream is decoded into the window only, so that a solid
    ///   successor starts where the stream ends. For RAR 5 that run-on stops
    ///   at [`Self::max_member_output_bytes`] in all, if it is set; bound the
    ///   time with [`Self::cancellation`] otherwise;
    /// - a solid member after members of its stream were lost to header
    ///   damage gets what decodes without their history, then
    ///   [`Error::SolidHistoryLost`], even if it passed its checksum.
    ///
    /// The error goes where it always does: to the
    /// [`Self::with_member_error_handler`] handler, which can carry on to the
    /// next member, or else it ends the call. So a member is complete and
    /// verified when its output was opened and the handler was not called for
    /// it, and salvaged when the handler was called after its output was
    /// opened. A member that fails before any of it is decoded, such as one
    /// needing a password or above a limit, gets no bytes, as before.
    ///
    /// Bytes past the point of damage are whatever the decoder made of the
    /// damaged stream; only the bytes before it are the member's own. Test
    /// and extraction run members one at a time on the calling thread under
    /// this option, so the bytes a failed member gets don't depend on timing.
    pub fn with_salvage(mut self, salvage: bool) -> Self {
        self.salvage = salvage;
        self
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
/// A parsed RAR archive, preserving the concrete archive family.
pub enum Archive {
    /// RAR 1.3/1.4 archive.
    Rar13(rar13::Archive),
    /// RAR 1.5 through RAR 4.x archive.
    Rar15To40(rar15_40::Archive),
    /// RAR 5.0 or later archive, including RAR 7 archives.
    Rar50Plus(rar50::Archive),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Metadata supplied to extraction and verification callbacks.
pub struct ExtractedEntryMeta {
    /// The format supplied Unicode; legacy encoding overrides must not apply.
    pub name_is_unicode: bool,
    /// Raw entry name bytes as stored by the archive family.
    pub name: Vec<u8>,
    /// Modification time in Unix time, with any odd second or fraction the
    /// archive keeps. `None` when the entry has no usable time.
    pub modified: Option<Timestamp>,
    /// File attributes widened to a common integer type, exactly as stored.
    pub file_attr: u64,
    /// How to read `file_attr`, from the host OS the entry records.
    pub attr_source: AttrSource,
    /// Whether the entry is a directory.
    pub is_directory: bool,
}

impl ExtractedEntryMeta {
    /// Creates common metadata for extraction callbacks.
    pub fn new(
        name: Vec<u8>,
        modified: Option<Timestamp>,
        file_attr: u64,
        is_directory: bool,
    ) -> Self {
        Self {
            name_is_unicode: false,
            name,
            modified,
            file_attr,
            attr_source: AttrSource::Unknown,
            is_directory,
        }
    }

    /// Records how `file_attr` should be read.
    #[must_use]
    pub fn with_attr_source(mut self, attr_source: AttrSource) -> Self {
        self.attr_source = attr_source;
        self
    }

    /// Raw entry name bytes as stored by the archive family.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Returns the entry name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Common member view plus family-specific detail.
pub struct ArchiveMember {
    /// Metadata shared across archive families.
    pub meta: ArchiveMemberMeta,
    /// Extra metadata that is meaningful only for one archive family.
    pub detail: ArchiveMemberDetail,
}

impl ArchiveMember {
    /// The stored CRC-32 of the unpacked data. `None` for RAR 1.3/1.4, whose
    /// checksum is 16 bits, and for a RAR 5 member that stores only a BLAKE2sp
    /// hash.
    pub fn crc32(&self) -> Option<u32> {
        match self.detail {
            ArchiveMemberDetail::Rar15To40 { crc32, .. } => Some(crc32),
            ArchiveMemberDetail::Rar50Plus { crc32, .. } => crc32,
            _ => None,
        }
    }

    /// The member's times in Unix time, from whichever records its format
    /// keeps. Legacy DOS fields use the established local-zone policy.
    pub fn times(&self) -> crate::Result<crate::FileTimes> {
        let mut times = self
            .time_record()?
            .map(crate::file_times::TimeRecord::times)
            .unwrap_or_default();
        if times.modified.is_none() {
            times.modified = self.meta.modification_time();
        }
        Ok(times)
    }

    /// The times as RAR5 records them: legacy extended times are converted.
    pub(crate) fn time_record(&self) -> crate::Result<Option<crate::file_times::TimeRecord>> {
        match &self.detail {
            crate::ArchiveMemberDetail::Rar50Plus { file_times, .. } => Ok(*file_times),
            crate::ArchiveMemberDetail::Rar15To40 { extended_times, .. } => {
                crate::file_times::TimeRecord::legacy(extended_times, self.meta.file_time)
            }
            _ => Ok(None),
        }
    }

    /// A RAR 5 redirection of a known kind, with the target its header names.
    ///
    /// Unlike `supported_redirection`, which asks whether a rewrite can keep
    /// the link, this holds when the member's attributes disagree with its
    /// kind or when it also stores data, as the record names the target either
    /// way.
    pub fn readable_redirection(&self) -> Option<&rar50::FileRedirection> {
        match &self.detail {
            ArchiveMemberDetail::Rar50Plus {
                redirection: Some(link),
                ..
            } => link.is_supported().then_some(link),
            _ => None,
        }
    }

    /// Whether this member declares a dependency on preceding decoded history.
    /// RAR 1.3 has no member-level solid flag; consult its archive main header.
    pub fn is_solid(&self) -> bool {
        match &self.detail {
            ArchiveMemberDetail::Rar15To40 { solid, .. } => *solid,
            ArchiveMemberDetail::Rar50Plus {
                compression_info, ..
            } => compression_info & 0x40 != 0,
            ArchiveMemberDetail::Rar13 { .. } => false,
        }
    }

    /// Name interpretation for display or destination adapters. Stored bytes and
    /// rewrite identity remain unchanged; Unicode metadata takes precedence.
    pub fn decoded_name(
        &self,
        encoding: Option<filename::LegacyNameEncoding>,
    ) -> Result<std::borrow::Cow<'_, [u8]>> {
        filename::decoded_name(&self.meta.name, self.name_is_unicode(), encoding)
    }

    /// Whether the format supplied Unicode rather than unspecified legacy bytes.
    pub fn name_is_unicode(&self) -> bool {
        match &self.detail {
            ArchiveMemberDetail::Rar13 { .. } => false,
            ArchiveMemberDetail::Rar15To40 { unicode_name, .. } => unicode_name
                .as_deref()
                .is_some_and(rar15_40::unicode_field_decodes),
            _ => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Family-independent metadata for a file-like archive member.
pub struct ArchiveMemberMeta {
    /// Archive family that produced this member.
    pub family: ArchiveFamily,
    /// Raw entry name bytes as stored by the archive.
    pub name: Vec<u8>,
    /// Packed payload size in bytes.
    pub packed_size: u64,
    /// Unpacked file size in bytes.
    pub unpacked_size: u64,
    /// The stored modification time: DOS local wall-clock fields for RAR
    /// 1.3-4.x, Unix seconds for RAR5, including the extended modification-time
    /// fallback. Read it through [`Self::modification_time`] or
    /// [`Self::stored_modification_time`].
    pub(crate) file_time: Option<u32>,
    /// Odd-second and subsecond detail, kept separate from the raw time field.
    pub(crate) mtime_refinement: Option<TimeRefinement>,
    /// File attributes widened to a common integer type.
    pub file_attr: u64,
    /// Host OS discriminator when present in the archive format.
    pub host_os: Option<u64>,
    /// Whether the member is a directory.
    pub is_directory: bool,
    /// Whether the member carries a RAR5 link or other redirection record.
    pub is_redirection: bool,
    /// Whether the member payload is encrypted.
    pub is_encrypted: bool,
    /// Whether the member payload is stored without compression.
    pub is_stored: bool,
    /// Whether the member continues from a previous volume.
    pub is_split_before: bool,
    /// Whether the member continues into the next volume.
    pub is_split_after: bool,
}

impl ArchiveMemberMeta {
    /// Whether reading the member gives bytes: a file, or a RAR 5 redirection that stores data.
    pub fn has_payload(&self) -> bool {
        !self.is_directory && (!self.is_redirection || self.packed_size > 0)
    }

    /// Stored modification time with its encoding attached, before refinements.
    ///
    /// Legacy DOS values remain local wall-clock fields; RAR5 values are Unix
    /// seconds, including the existing extended-time fallback. This accessor
    /// does not validate or reinterpret the raw value. Absence stays `None`,
    /// and odd-second/subsecond detail remains in `mtime_refinement`.
    pub fn stored_modification_time(&self) -> Option<StoredTimestamp> {
        self.file_time
            .map(|raw| StoredTimestamp::from_family(self.family, raw))
    }

    /// Modification time in Unix time. Legacy DOS values use the same local
    /// zone and refinement policy as CLI extraction; RAR5 values are absolute.
    pub fn modification_time(&self) -> Option<Timestamp> {
        timestamp::stored_to_unix(self.family, self.file_time, self.mtime_refinement)
    }

    /// How to interpret this member's attributes, using the archive family's
    /// host numbering and the same compatibility rules as extraction.
    pub fn attr_source(&self) -> AttrSource {
        match self.family {
            ArchiveFamily::Rar13 => AttrSource::Dos,
            ArchiveFamily::Rar15To40 => self
                .host_os
                .and_then(|host| u8::try_from(host).ok())
                .map(AttrSource::rar15_40)
                .unwrap_or_default(),
            ArchiveFamily::Rar50Plus => self.host_os.map(AttrSource::rar50).unwrap_or_default(),
        }
    }

    /// Raw member name bytes as stored by the archive family.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Returns the member name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Family-specific member metadata.
pub enum ArchiveMemberDetail {
    /// RAR 1.3/1.4 member fields.
    #[non_exhaustive]
    Rar13 {
        /// Compression method byte from the file header.
        method: u8,
        /// Minimum unpacker version byte from the file header.
        unpack_version: u8,
        /// Legacy 16-bit file checksum.
        file_checksum: u16,
        /// Whether the member carries a file-comment extension.
        has_file_comment: bool,
    },
    /// RAR 1.5 through RAR 4.x member fields.
    #[non_exhaustive]
    Rar15To40 {
        /// Compression method byte from the file header.
        method: u8,
        /// Minimum unpacker version byte from the file header.
        unpack_version: u8,
        /// Stored CRC-32 of the unpacked data.
        crc32: u32,
        /// Whether this member participates in a solid stream.
        solid: bool,
        /// Original Unicode wire name, including the legacy fallback.
        unicode_name: Option<Vec<u8>>,
        /// Raw legacy extended timestamp record.
        extended_times: Vec<u8>,
        /// Per-file salt when file encryption is used.
        salt: Option<[u8; 8]>,
        /// Whether the member carries a file-comment extension.
        has_file_comment: bool,
    },
    /// RAR 5.0 and later member fields.
    #[non_exhaustive]
    Rar50Plus {
        /// Raw compression-info field from the RAR5 file header.
        compression_info: u64,
        /// Stored CRC-32 when present.
        crc32: Option<u32>,
        /// Complete supported RAR5 high-precision file times.
        file_times: Option<file_times::TimeRecord>,
        /// Redirection metadata, including the raw target name.
        redirection: Option<rar50::FileRedirection>,
        /// Strong file hash when present.
        hash: Option<ArchiveMemberHash>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Strong hash metadata attached to an archive member.
pub enum ArchiveMemberHash {
    /// RAR5 BLAKE2sp file hash.
    Blake2sp([u8; 32]),
    /// Unknown hash record retained for inspection.
    Other { hash_type: u64, data: Vec<u8> },
}

#[derive(Debug, Clone)]
#[non_exhaustive]
/// Lazy iterator returned by [`Archive::members`].
pub struct ArchiveMembers<'a> {
    inner: ArchiveMemberRefs<'a>,
}

impl Iterator for ArchiveMembers<'_> {
    type Item = ArchiveMember;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|member| member.to_owned())
    }

    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        self.inner.nth(n).map(|member| member.to_owned())
    }
}

/// A `Write` that appends into a buffer someone else holds, for the extraction
/// callbacks that hand their writer away and need the bytes back.
struct SharedBuffer(std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>);

impl SharedBuffer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Vec<u8>>> {
        // Only private buffer operations run under this lock. A panic while
        // appending unwinds extraction before its owner can read the result;
        // no callback runs with the guard held or can resume that extraction.
        self.0.lock().expect("member buffer mutex is not poisoned")
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.lock()
            .get_or_insert_with(Vec::new)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Archive {
    /// Returns the detected archive family.
    pub fn family(&self) -> ArchiveFamily {
        match self {
            Self::Rar13(_) => ArchiveFamily::Rar13,
            Self::Rar15To40(_) => ArchiveFamily::Rar15To40,
            Self::Rar50Plus(_) => ArchiveFamily::Rar50Plus,
        }
    }

    /// The path an archive read from a file reads, so code beside the archive
    /// can find filesystem metadata such as its Mark of the Web. `None` for an
    /// archive read from memory or another reader, where the zone to propagate
    /// is for the caller to know.
    pub(crate) fn file_source_path(&self) -> Option<&Path> {
        match self {
            Self::Rar13(archive) => archive.source.file_path(),
            Self::Rar15To40(archive) => archive.source.file_path(),
            Self::Rar50Plus(archive) => archive.source.file_path(),
        }
    }

    /// Where the file ends early, when it is cut short after its last whole
    /// member, such as inside the recovery record. The members before the cut
    /// still test and extract. For RAR 1.3, which has no blocks after its
    /// members, only a cut member is recorded, and only when parsing with a
    /// member error handler.
    pub fn truncation(&self) -> Option<&Truncation> {
        match self {
            Self::Rar13(archive) => archive.truncation(),
            Self::Rar15To40(archive) => archive.truncation(),
            Self::Rar50Plus(archive) => archive.truncation(),
        }
    }

    /// The header damage that parsing with
    /// [`ArchiveReadOptions::with_salvage`] read past, in file order. Empty
    /// for an archive whose headers are whole, and always without salvage,
    /// which fails on such damage instead.
    pub fn header_damage(&self) -> &[HeaderDamage] {
        match self {
            Self::Rar13(archive) => archive.header_damage(),
            Self::Rar15To40(archive) => archive.header_damage(),
            Self::Rar50Plus(archive) => archive.header_damage(),
        }
    }

    /// The malformed optional blocks the reader passed over, in file order.
    /// Only RAR 1.5 to 4.x archives have any: old authenticity, recovery and
    /// signature blocks, which no member needs.
    pub fn skipped_blocks(&self) -> &[rar15_40::SkippedBlock] {
        match self {
            Self::Rar15To40(archive) => archive.skipped_blocks(),
            Self::Rar13(_) | Self::Rar50Plus(_) => &[],
        }
    }

    /// Settled extraction of every member, where [`Self::settles`] isn't [`member_batches::Settles::InOrder`].
    pub(crate) fn extract_settled(
        &self,
        options: ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn std::io::Write + Send>>,
        link: &mut output_links::MakeLink<'_>,
        settled: &mut dyn FnMut(&ExtractedEntryMeta, bool) -> Result<()>,
    ) -> Result<()> {
        let _cap = parallel::ThreadCap::set(options.threads);
        options.check_cancelled()?;
        self.drivers().settled(options, open, link, settled)
    }

    /// Where settled extraction writes and settles this archive's outputs.
    pub(crate) fn settles(&self, options: &ArchiveReadOptions<'_>) -> member_batches::Settles {
        self.drivers().settles(options)
    }

    /// This archive's extraction drivers.
    pub(crate) fn drivers(&self) -> &dyn member_batches::ReadFamily {
        match self {
            Self::Rar13(archive) => archive,
            Self::Rar15To40(archive) => archive,
            Self::Rar50Plus(archive) => archive,
        }
    }

    /// Whether this archive is one volume of a set.
    pub fn is_volume(&self) -> bool {
        match self {
            Self::Rar13(archive) => archive.main.is_volume(),
            Self::Rar15To40(archive) => archive.main.is_volume(),
            Self::Rar50Plus(archive) => archive.main.is_volume(),
        }
    }

    /// This volume's place in its set, counting the first as 0, as the headers
    /// store it; None when they don't record it.
    pub fn volume_index(&self) -> Option<u64> {
        if !self.is_volume() {
            return Some(0);
        }
        match self {
            Self::Rar13(_) => None,
            // WinRAR 3.00 marks every part-named volume first, so a continued member overrules the flag.
            Self::Rar15To40(archive) => archive.end_volume_number().map(u64::from).or_else(|| {
                (archive.main.is_first_volume() && !self.first_member_continues()).then_some(0)
            }),
            Self::Rar50Plus(archive) => Some(archive.main.volume_number.unwrap_or(0)),
        }
    }

    /// Whether this volume starts its set, or None when its headers can't tell.
    pub fn is_first_volume(&self) -> Option<bool> {
        match self.volume_index() {
            Some(index) => Some(index == 0),
            None => self.first_member_continues().then_some(false),
        }
    }

    /// Whether another volume follows this one: `Some(false)` for an archive
    /// that isn't a volume, the end block's next-volume flag when it has one,
    /// and None when the headers don't say, as with RAR 1.3 volumes and
    /// volumes written without an end block.
    pub fn has_next_volume(&self) -> Option<bool> {
        if !self.is_volume() {
            return Some(false);
        }
        match self {
            Self::Rar13(_) => None,
            Self::Rar15To40(archive) => archive.end_has_next_volume(),
            Self::Rar50Plus(archive) => archive.end_has_next_volume(),
        }
    }

    /// Read from the headers, since an obfuscated file name no longer says.
    pub fn volume_naming(&self) -> volume_name::VolumeNaming {
        match self {
            Self::Rar15To40(archive) if archive.main.uses_new_numbering() => {
                volume_name::VolumeNaming::Part
            }
            Self::Rar50Plus(_) => volume_name::VolumeNaming::Part,
            Self::Rar13(_) | Self::Rar15To40(_) => volume_name::VolumeNaming::Old,
        }
    }

    fn first_member_continues(&self) -> bool {
        self.member_refs()
            .next()
            .is_some_and(|member| member.is_split_before())
    }

    /// Volume `index` of the set this first volume begins, named as RAR names it beside `first_path`.
    pub fn volume_path(&self, first_path: &Path, index: usize) -> Option<std::path::PathBuf> {
        let part_names = match self {
            Self::Rar13(_) => false,
            // Only RAR 3.0 and later mark the first volume, and only they name volumes by part.
            Self::Rar15To40(archive) => {
                archive.main.uses_new_numbering() && archive.main.is_first_volume()
            }
            Self::Rar50Plus(_) => true,
        };
        if index == 0 || !part_names {
            return volume_name::old_style(first_path, index);
        }
        let width = volume_name::part_width(first_path).unwrap_or(2);
        volume_name::part_style(first_path, index, width)
    }

    /// Returns the byte offset where the RAR archive begins after any SFX stub.
    pub fn sfx_offset(&self) -> usize {
        match self {
            Self::Rar13(archive) => archive.sfx_offset,
            Self::Rar15To40(archive) => archive.sfx_offset,
            Self::Rar50Plus(archive) => archive.sfx_offset,
        }
    }

    /// The signature the archive starts with, after any SFX stub.
    pub fn signature(&self) -> ArchiveSignature {
        let (family, length) = match self {
            Self::Rar13(_) => (ArchiveFamily::Rar13, detect::RAR13_SIGNATURE.len()),
            Self::Rar15To40(_) => (ArchiveFamily::Rar15To40, detect::RAR15_SIGNATURE.len()),
            Self::Rar50Plus(_) => (ArchiveFamily::Rar50Plus, detect::RAR50_SIGNATURE.len()),
        };
        ArchiveSignature {
            family,
            offset: self.sfx_offset(),
            length,
        }
    }

    /// Whether the main header marks the archive solid. [`Self::is_solid`]
    /// also counts the members' own solid flags.
    pub fn has_solid_flag(&self) -> bool {
        match self {
            Self::Rar13(archive) => archive.main.is_solid(),
            Self::Rar15To40(archive) => archive.main.is_solid(),
            Self::Rar50Plus(archive) => archive.main.is_solid(),
        }
    }

    /// Whether the main header marks the archive locked against changes.
    pub fn is_locked(&self) -> bool {
        match self {
            Self::Rar13(archive) => archive.main.is_locked(),
            Self::Rar15To40(archive) => archive.main.is_locked(),
            Self::Rar50Plus(archive) => archive.main.is_locked(),
        }
    }

    /// Whether the main header says the archive has a recovery record.
    /// RAR 1.3 archives have none.
    pub fn has_recovery_record(&self) -> bool {
        match self {
            Self::Rar13(_) => false,
            Self::Rar15To40(archive) => archive.main.has_recovery_record(),
            Self::Rar50Plus(archive) => archive.main.has_recovery_record(),
        }
    }

    /// Whether the archive encrypts its headers, not just member data.
    pub fn has_encrypted_headers(&self) -> bool {
        match self {
            Self::Rar13(_) => false,
            Self::Rar15To40(archive) => archive.main.has_encrypted_headers(),
            Self::Rar50Plus(archive) => archive.main.encrypted_headers,
        }
    }

    /// Where the end-of-archive block starts in the file, if there is one.
    /// RAR 1.3 archives have none.
    pub fn end_block_offset(&self) -> Option<u64> {
        match self {
            Self::Rar13(_) => None,
            Self::Rar15To40(archive) => archive.blocks.iter().find_map(|block| match block {
                rar15_40::Block::End(end) => Some(end.block.offset as u64),
                _ => None,
            }),
            Self::Rar50Plus(archive) => archive.blocks.iter().find_map(|block| match block {
                rar50::Block::End(end) => Some(end.block.offset as u64),
                _ => None,
            }),
        }
    }

    /// Iterates over file-like members using a common cross-version metadata view.
    pub fn members(&self) -> ArchiveMembers<'_> {
        ArchiveMembers {
            inner: self.member_refs(),
        }
    }

    /// Guesses one encoding for the archive's legacy member names without Unicode.
    ///
    /// Returns a concrete encoding only if there are non-ASCII legacy names and
    /// every legacy name decodes under the guess. Requires the `cjk-names` feature.
    pub fn detect_legacy_name_encoding(&self) -> Option<filename::LegacyNameEncoding> {
        detect_volume_legacy_name_encoding(std::slice::from_ref(self))
    }

    /// Traverses member headers without allocating names or copying metadata.
    /// The borrow prevents mutation of the archive while these views are in use.
    pub fn member_refs(&self) -> ArchiveMemberRefs<'_> {
        ArchiveMemberRefs::new(self)
    }

    /// Builds an optional zero-copy metadata index for repeated lookup.
    /// The archive cannot be mutated while this index remains in use.
    ///
    /// ```compile_fail
    /// # fn example(archive: &mut rars::Archive) {
    /// let index = archive.index();
    /// if let rars::Archive::Rar13(legacy) = archive {
    ///     legacy.entries.clear();
    /// }
    /// println!("{}", index.len());
    /// # }
    /// ```
    pub fn index(&self) -> ArchiveIndex<'_> {
        ArchiveIndex::new(self)
    }

    /// Streams extracted entries to caller-provided writers.
    ///
    /// `open` receives files and directories only. Links are left out in every
    /// format: RAR 5 redirections (Unix and Windows symbolic links, junctions,
    /// hard links and file copies) and RAR 1.5-4.x Unix symbolic links. A
    /// legacy link's payload is still decoded and checked. Use
    /// [`Self::extract_with_links`] to receive links as well, or
    /// [`Self::extract_to_dir`] to extract into a directory.
    ///
    /// Output is not transactional: integrity checks can fail after all bytes of
    /// a member have been written, and decode/filter or sink failures can leave
    /// a partial member. Earlier entries and callback side effects are not rolled
    /// back. The amount written before an error depends on the decoding path;
    /// even a complete payload must not be treated as verified on failure.
    ///
    /// For verified publication, write to caller-owned staging storage and
    /// publish it only after extraction succeeds. Output quotas do not provide
    /// staging or rollback. Each file writer is flushed once after all data has
    /// been written and any checksum has passed. A flush error fails the member
    /// like a write error. The library never syncs the writer. Durability via
    /// `sync_all` is the caller's responsibility.
    pub fn extract_to<F>(&self, password: Option<&[u8]>, open: F) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        self.extract_to_with_options(read_options(password), open)
    }

    /// Streams extracted entries to caller-provided writers with read options.
    /// Has the link handling, failure and staging semantics of [`Self::extract_to`].
    pub fn extract_to_with_options<F>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut open: F,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        options.check_cancelled()?;
        self.drivers()
            .sequential(
                options,
                &mut open,
                extraction_links::Links::Skip,
                None,
                None,
            )
            .map(|_| ())
    }

    /// Extracts the volume set this first volume begins, pulling each later
    /// volume from `volumes` only when extraction reaches it.
    ///
    /// `volumes` yields the second volume onwards, in order, and is advanced
    /// once per volume. It may block until that volume is complete. Running out
    /// is an error while the set still needs a volume. It is not advanced past
    /// a volume marked as the last; RAR 1.3 to 2.0 volumes carry no such mark,
    /// so it is advanced once more there and must end rather than wait.
    /// Volumes are read front to back: once volume N+1 is pulled, nothing reads
    /// volume N again in the ordinary streaming path. Split members may fetch
    /// later volumes to learn their size or reread earlier fragments to diagnose
    /// damage. Use [`Self::extract_with_volumes_and_completion`] to know when
    /// a source can be removed.
    /// It may be advanced from a worker thread, and cancellation cannot
    /// interrupt it while it blocks.
    ///
    /// When a split member is decoded as its volumes arrive, its writer opens
    /// at its first part. A later volume that turns out wrong can leave partial
    /// output, as with [`Self::extract_to`].
    /// The writer is flushed after the reassembled member has been verified.
    /// Links are left out, as there.
    pub fn extract_with_volumes<V, F>(
        &self,
        volumes: V,
        options: ArchiveReadOptions<'_>,
        mut open: F,
    ) -> Result<()>
    where
        V: IntoIterator<Item = Result<Archive>>,
        V::IntoIter: Send,
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        self.extract_arriving(volumes, options, &mut open, extraction_links::Links::Skip)
    }

    /// Extracts as [`Self::extract_with_volumes`] does and reports spent volumes.
    ///
    /// After `completed(index)` is called, extraction will never read that
    /// volume again. Indices start at zero for `self` and are reported in order,
    /// including the final volume on success. A split member may delay completion
    /// of earlier volumes until its verification and any diagnostic reads finish.
    /// As with the volume provider, the callback may run on a worker thread.
    pub fn extract_with_volumes_and_completion<V, F, C>(
        &self,
        volumes: V,
        options: ArchiveReadOptions<'_>,
        mut open: F,
        completed: C,
    ) -> Result<()>
    where
        V: IntoIterator<Item = Result<Archive>>,
        V::IntoIter: Send,
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        C: FnMut(usize) + Send,
    {
        self.extract_volume_feed(
            volumes,
            options,
            &mut open,
            extraction_links::Links::Skip,
            None,
            volume_extract::VolumeInput::Arriving(Some(Box::new(completed))),
        )
    }

    pub(crate) fn extract_arriving<V>(
        &self,
        volumes: V,
        options: ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        links: extraction_links::Links<'_>,
    ) -> Result<()>
    where
        V: IntoIterator<Item = Result<Archive>>,
        V::IntoIter: Send,
    {
        self.extract_volume_feed(
            volumes,
            options,
            open,
            links,
            None,
            volume_extract::VolumeInput::Arriving(None),
        )
    }

    pub(crate) fn extract_volume_feed<V>(
        &self,
        volumes: V,
        options: ArchiveReadOptions<'_>,
        open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
        links: extraction_links::Links<'_>,
        selector: Option<&mut extraction_control::Selector<'_>>,
        input: volume_extract::VolumeInput<'_>,
    ) -> Result<()>
    where
        V: IntoIterator<Item = Result<Archive>>,
        V::IntoIter: Send,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        let mut volumes = volumes.into_iter();
        options.check_cancelled()?;
        self.drivers()
            .volumes(&mut volumes, options, open, links, selector, input)
    }

    /// Visits members in archive order, choosing whether to extract, skip or stop.
    ///
    /// The callback receives full metadata before payload limits, dictionary
    /// admission, password checks or decoding. It can skip an oversized or
    /// encrypted independent member without reading its payload. Skipped output
    /// does not consume output quotas and is not verified. Parsing limits and
    /// passwords needed to read encrypted headers still apply before this call.
    /// See [`ArchiveReader::read_reader`] for the source truncation guarantee
    /// when extracting one member of a non-solid archive.
    ///
    /// `Extract` uses the same decoding, output accounting and writer flushing
    /// as [`Self::extract_to`].
    /// Its writer can already have been opened when admission fails. Callback,
    /// source, decoding, integrity and sink errors stop extraction immediately;
    /// partial output has the failure semantics documented on that method.
    /// `Stop` returns [`ExtractionOutcome::Stopped`], distinct from reaching the end.
    /// Cancellation takes precedence over a successful callback decision.
    ///
    /// Skipping file data in a solid archive is refused with
    /// [`Error::CannotSkipSolidMember`] unless
    /// [`ArchiveReadOptions::solid_skip_budget`] is set, in which case the
    /// member is decoded and discarded, charging that budget instead of the
    /// output quotas. Returning `Extract(Box::new(std::io::sink()))` also
    /// discards solid output while retaining history, but counts against output
    /// quotas.
    /// Directories can be skipped. A link extracts as the data it stores, as
    /// testing reads it: a RAR 1.5-4 symbolic link's data is its target, and a
    /// RAR 5 redirection without a data area cannot be extracted through this
    /// writer-only callback.
    /// This sequential API handles a single physical archive; extracting split
    /// members still requires the existing multivolume extraction API.
    ///
    /// ```
    /// # fn scan(archive: &rars::Archive) -> rars::Result<()> {
    /// use rars::{ArchiveReadOptions, ExtractionDecision};
    /// archive.extract_with_control(ArchiveReadOptions::new(), |member| {
    ///     if member.meta.is_encrypted || member.meta.unpacked_size > 1024 * 1024 {
    ///         Ok(ExtractionDecision::Skip)
    ///     } else {
    ///         Ok(ExtractionDecision::Extract(Box::new(std::io::sink())))
    ///     }
    /// })?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn extract_with_control<F>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut decide: F,
    ) -> Result<ExtractionOutcome>
    where
        F: FnMut(&ArchiveMember) -> Result<ExtractionDecision>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        self.extract_controlled(options, &mut decide, None)
    }

    /// Like [`Self::extract_with_control`], with explicit recovery after independent
    /// member failures. `on_error` can return [`ExtractionErrorAction::Continue`]
    /// to attempt the next member with fresh decoder state. Partial output is not
    /// removed, and bytes already accepted remain charged to the total quota.
    /// `Complete` means the traversal ended, not that every member was verified.
    ///
    /// Solid or split-member failures, resource-limit failures, cancellation and
    /// errors returned by either callback are fatal and cannot be continued.
    /// Parsing errors occur before this API and cannot be recovered here.
    pub fn extract_with_control_and_errors<F, E>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut decide: F,
        mut on_error: E,
    ) -> Result<ExtractionOutcome>
    where
        F: FnMut(&ArchiveMember) -> Result<ExtractionDecision>,
        E: FnMut(&ArchiveMember, &Error) -> Result<ExtractionErrorAction>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        self.extract_controlled(options, &mut decide, Some(&mut on_error))
    }

    /// Controlled extraction: the selector supplies every writer, and a link reads as the data it stores.
    fn extract_controlled(
        &self,
        options: ArchiveReadOptions<'_>,
        selector: &mut extraction_control::Selector<'_>,
        on_error: Option<&mut extraction_control::ErrorHandler<'_>>,
    ) -> Result<ExtractionOutcome> {
        self.drivers().sequential(
            options,
            &mut |_| unreachable!("controlled selection supplies writer"),
            extraction_links::Links::AsPayload,
            Some(selector),
            on_error,
        )
    }

    /// Extracts independent non-solid members in parallel, buffering decoded
    /// file bytes before replaying writes in archive order, with the writer
    /// flushing semantics of [`Self::extract_to`].
    /// Batches are published before decoding the next batch, so a later failure
    /// can leave earlier output published. Legacy RAR 1.3–4.0 batches retain at
    /// most one result per worker; this is not a byte or total-memory ceiling.
    ///
    /// Solid archives, split members and multivolume sets use the regular
    /// streaming extractor. Links are left out, as
    /// with [`Self::extract_to`].
    pub fn extract_to_parallel_buffered<F>(&self, password: Option<&[u8]>, open: F) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        self.extract_to_parallel_buffered_with_options(read_options(password), open)
    }

    /// Extracts independent non-solid members in parallel with read options.
    /// Uses the batch publication semantics of [`Self::extract_to_parallel_buffered`].
    /// A configured total output ceiling selects sequential extraction.
    pub fn extract_to_parallel_buffered_with_options<F>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut open: F,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        self.drivers()
            .parallel(options, &mut open, extraction_links::Links::Skip, false)
    }

    /// Returns one member's decoded bytes, or `None` when the archive has no
    /// file of that name.
    ///
    /// Only the selected payload and solid predecessors are decoded and verified.
    /// Unrelated independent files and later payloads are skipped. Use [`test`](Self::test)
    /// to verify the whole archive. Duplicate names select the last payload member;
    /// use [`read_member_at`](Self::read_member_at) for unambiguous identity.
    /// Reading several solid members separately repeats predecessor decoding;
    /// use [`extract_to`](Self::extract_to) to take them all in one pass.
    pub fn read_member(&self, name: &[u8], password: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        self.read_member_with_options(name, read_options(password))
    }

    /// Read one named payload with cancellation and extraction resource policies.
    /// Selection matches [`read_member`](Self::read_member): the last payload with
    /// this name, plus required solid predecessors. Output budgets include those
    /// predecessors even though their bytes are discarded. Parsing-only limits
    /// are not reapplied. No partial byte buffer is returned on failure.
    pub fn read_member_with_options(
        &self,
        name: &[u8],
        options: ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        options.check_cancelled()?;
        let index = self
            .member_refs()
            .enumerate()
            .filter(|(_, member)| member.name_bytes() == name && member.has_payload())
            .map(|(index, _)| index)
            .last();
        match index {
            Some(index) => self.read_member_at_with_options(index, options),
            None => Ok(None),
        }
    }

    /// Returns one member's decoded bytes by archive-order index.
    ///
    /// Unlike name lookup this remains unambiguous when an archive contains
    /// duplicate names or names that are not valid UTF-8.
    /// Directories and RAR 5 redirections without a data area return `None`; a
    /// redirection that stores data returns that data, as controlled extraction
    /// reads it. Missing indices also return `None` without decoding. Only the selected
    /// payload and solid predecessors are verified; later payloads are not read.
    pub fn read_member_at(&self, index: usize, password: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        self.read_member_at_with_options(index, read_options(password))
    }

    /// Opens a payload by its archive-order index, as reported by [`Self::members`].
    ///
    /// Missing indices, directories, RAR 5 redirections without a data area and
    /// split payloads are rejected.
    /// Stored, unencrypted payloads read directly from the source and can seek.
    /// They verify the checksum only when read sequentially to the end without
    /// any seek. Other payloads stream on native targets and can only seek to
    /// their current position. On bare WebAssembly they decode at open time and
    /// are seekable in memory.
    ///
    /// Drop the reader to cancel background extraction. Options containing a
    /// cancellation token or member error handler return [`Error::InvalidArgument`].
    /// Native streaming failures come back from [`Read::read`] after any bytes
    /// already produced. A stored checksum failure comes back from the read
    /// that reaches the end. In either case, the I/O error wraps the archive error.
    pub fn open_member(
        &self,
        index: usize,
        options: ArchiveReadOptions<'_>,
    ) -> Result<MemberReader> {
        member_reader::open_member(self, index, options)
    }

    /// Reads selected payloads of a single archive in order through one decoder session.
    ///
    /// Indices may be unsorted or repeated. Each selected payload is yielded once.
    /// Missing indices, directories and RAR 5 redirections without a data area
    /// are ignored. Solid
    /// predecessors are decoded once and their discarded bytes count toward the
    /// ordinary output limits.
    ///
    /// Each item is a complete verified buffer or a member error. Independent
    /// members can continue after a member error. A fatal error is yielded last.
    /// Drop the iterator to cancel background extraction. Options containing a
    /// cancellation token or member error handler return [`Error::InvalidArgument`].
    /// Extraction errors come back from [`Iterator::next`].
    ///
    /// On bare WebAssembly the selection is decoded into memory at construction,
    /// using [`Self::read_members_at_with_options`]. A decode failure yields one
    /// error and no buffers there.
    pub fn read_members_iter(
        &self,
        indices: &[usize],
        options: ArchiveReadOptions<'_>,
    ) -> Result<MembersIter> {
        member_reader::read_members_iter(self, indices, options)
    }

    /// Identity-based counterpart to [`read_member_with_options`](Self::read_member_with_options).
    /// Directories and RAR 5 redirections without a data area return `None`.
    /// Cancellation is checked even for a missing or non-payload selection.
    /// A failed call returns no buffer; each call starts fresh output budgets.
    pub fn read_member_at_with_options(
        &self,
        index: usize,
        options: ArchiveReadOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let mut read = self.read_members_at_with_options(&[index], options)?;
        Ok(read.pop().flatten())
    }

    /// Decodes every member and discards the bytes, so a bad checksum or a
    /// wrong password is reported and nothing is written.
    pub fn test(&self, password: Option<&[u8]>) -> Result<()> {
        self.test_with_options(read_options(password))
    }

    /// Verify all member payloads with cancellation and extraction resource policies.
    /// Discarding output does not exempt it from member or total output limits.
    /// Parsing-only limits are not reapplied; comments and recovery are outside
    /// this payload test ([`Self::test_comment_with_options`] checks the archive
    /// comment). Each call starts fresh output budgets.
    pub fn test_with_options(&self, options: ArchiveReadOptions<'_>) -> Result<()> {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        self.test_with_options_and_callback(options, |_| Ok(()))
    }

    /// Verifies payloads and reports regular entries and directories once, in
    /// archive order. Redirections are skipped, as in ordinary extraction,
    /// except that a RAR 5 redirection carrying a data area has that data
    /// checked, and is reported like a regular entry.
    ///
    /// Callbacks do not receive payload bytes. A callback can precede that
    /// member's verification; earlier callbacks can have run when the call fails.
    /// Only successful completion verifies every payload. Cancellation is checked
    /// around callbacks, and a callback error aborts the operation.
    ///
    /// RAR5 verification discards each worker's decoded output rather than
    /// retaining another buffer for publication. Buffered, streaming and scratch
    /// decoding retain their extraction routing. All output, dictionary and
    /// workspace limits also apply to discarded output.
    pub fn test_with_options_and_callback<F>(
        &self,
        options: ArchiveReadOptions<'_>,
        mut tested: F,
    ) -> Result<()>
    where
        F: FnMut(&ExtractedEntryMeta) -> Result<()>,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        self.drivers().parallel(
            options,
            &mut |meta| {
                tested(meta)?;
                Ok(Box::new(std::io::sink()) as Box<dyn Write>)
            },
            extraction_links::Links::AsPayload,
            true,
        )
    }

    /// The archive comment, decrypting its payload with the supplied password.
    pub fn comment(&self, password: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        self.comment_with_options(ArchiveReadOptions::with_optional_password(password))
    }

    /// Decodes the archive comment with per-call cancellation and output limits.
    /// Both output ceilings apply to this single comment, with fresh budgets.
    /// Admission precedes payload allocation; no partial comment is returned.
    /// RAR5 dictionary and buffered/scratch policies also apply. Parsing limits
    /// are not reapplied. Existing format-specific checksum behaviour is retained.
    /// The default RAR5 comment path remains buffered; set an explicit buffering
    /// threshold to use streaming/scratch decoding. The returned Vec, packed input
    /// and decoder workspace are not an aggregate RAM quota. Unknown-size RAR5
    /// comments are refused when either output ceiling is configured.
    ///
    /// ```no_run
    /// # fn example(archive: &rars::Archive) -> rars::Result<()> {
    /// let options = rars::ArchiveReadOptions::new()
    ///     .with_max_member_output_bytes(64 * 1024)
    ///     .with_max_rar50_dictionary_bytes(8 * 1024 * 1024);
    /// let comment = archive.comment_with_options(options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn comment_with_options(&self, options: ArchiveReadOptions<'_>) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Rar13(archive) => archive.archive_comment_with_options(options),
            Self::Rar15To40(archive) => archive.archive_comment_with_options(options),
            Self::Rar50Plus(archive) => archive.archive_comment_with_options(options),
        }
    }

    /// Decodes the archive comment, if there is one, and checks it as far as
    /// the format allows, as [`Self::test_with_options`] does for members.
    /// [`Self::comment_with_options`] already checks RAR 1.5-4 comments; this
    /// also checks a RAR 5 comment's checksum, which it skips. A RAR 1.3
    /// comment has no checksum, so only its decoding is checked.
    pub fn test_comment_with_options(&self, options: ArchiveReadOptions<'_>) -> Result<()> {
        match self {
            Self::Rar50Plus(archive) => archive.test_archive_comment_with_options(options),
            _ => self.comment_with_options(options).map(drop),
        }
    }

    /// Returns full repaired archive bytes using the archive's embedded
    /// recovery records.
    pub fn repair_recovery(&self) -> Result<Vec<u8>> {
        Ok(self.repair_recovery_with_report(None)?.data)
    }

    /// Repaired archive bytes together with what the repair had to change.
    ///
    /// `password` unlocks the recovery record of a header-encrypted RAR 5
    /// archive, and frames its replacement end-of-archive header.
    pub fn repair_recovery_with_report(
        &self,
        password: Option<&[u8]>,
    ) -> Result<RecoveryRepairResult> {
        self.repair_recovery_with_options(ArchiveReadOptions::with_optional_password(password))
    }

    /// Repairs embedded recovery data with a password and cooperative cancellation.
    /// Only password and cancellation apply; parsing and member-output limits do
    /// not describe repair workspace or the complete repaired archive.
    pub fn repair_recovery_with_options(
        &self,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairResult> {
        if !cfg!(feature = "recovery") {
            return Err(Error::FeatureDisabled {
                feature: "recovery",
            });
        }
        options.check_cancelled()?;
        match self {
            Self::Rar15To40(archive) => archive.repair_protect_head_with_options(options),
            Self::Rar50Plus(archive) => archive.repair_recovery_with_options(options),
            Self::Rar13(_) => Err(Error::UnsupportedFamilyFeature {
                family: ArchiveFamily::Rar13,
                feature: "recovery repair for RAR 1.3/1.4 archives",
            }),
        }
    }

    /// Streams full repaired archive bytes to `writer` using embedded recovery
    /// records.
    pub fn repair_recovery_to(&self, writer: &mut dyn Write) -> Result<()> {
        self.repair_recovery_to_with_report(writer, None)
            .map(|_| ())
    }

    pub fn repair_recovery_to_with_report(
        &self,
        writer: &mut dyn Write,
        password: Option<&[u8]>,
    ) -> Result<RecoveryRepairReport> {
        if !cfg!(feature = "recovery") {
            return Err(Error::FeatureDisabled {
                feature: "recovery",
            });
        }
        match self {
            Self::Rar15To40(archive) => {
                archive.repair_protect_head_to_with_options(writer, ArchiveReadOptions::new())
            }
            Self::Rar50Plus(archive) => archive.repair_recovery_to_with_report(writer, password),
            Self::Rar13(_) => Err(Error::UnsupportedFamilyFeature {
                family: ArchiveFamily::Rar13,
                feature: "recovery repair for RAR 1.3/1.4 archives",
            }),
        }
    }

    /// Repairs into `path`, published as [`RecoveryRepairResult::write_to_path`]
    /// publishes: written beside it, synced if it replaces an existing file,
    /// and renamed over it only once the repair succeeds and a final
    /// cancellation check passes. The destination
    /// is untouched on failure. Only password and cancellation apply from the
    /// read options.
    ///
    /// The repair streams through, so an archive opened from a path or reader
    /// is held neither whole nor as its repaired copy. A RAR 5 archive that
    /// ends at its recovery record, whose end-of-archive header has to be
    /// framed from the repaired bytes, is still read whole.
    pub fn repair_recovery_to_path_with_options(
        &self,
        path: &Path,
        options: ArchiveReadOptions<'_>,
    ) -> Result<RecoveryRepairReport> {
        #[cfg(not(feature = "recovery"))]
        {
            let _ = (self, path, options);
            Err(Error::FeatureDisabled {
                feature: "recovery",
            })
        }
        #[cfg(feature = "recovery")]
        {
            options.check_cancelled()?;
            if let Self::Rar13(_) = self {
                return Err(Error::UnsupportedFamilyFeature {
                    family: ArchiveFamily::Rar13,
                    feature: "recovery repair for RAR 1.3/1.4 archives",
                });
            }
            let control = crate::read_control::ReadControl::for_options(&options);
            let (mut pending, mut output) = crate::pending_archive::PendingArchive::create(path)?;
            let report = match self {
                Self::Rar50Plus(archive) => {
                    archive.repair_recovery_to_with_options(&mut output, options)?
                }
                Self::Rar15To40(archive) => {
                    archive.repair_protect_head_to_with_options(&mut output, options)?
                }
                Self::Rar13(_) => unreachable!("refused above"),
            };
            crate::publish::sync_if_replacing(&output, path)?;
            drop(output);
            control.check()?;
            std::fs::rename(pending.path.as_ref().unwrap(), path)?;
            pending.path = None;
            Ok(report)
        }
    }

    /// Returns the concrete RAR 1.3/1.4 archive when this archive has that family.
    pub fn as_rar13(&self) -> Option<&rar13::Archive> {
        match self {
            Self::Rar13(archive) => Some(archive),
            Self::Rar15To40(_) => None,
            Self::Rar50Plus(_) => None,
        }
    }

    /// Returns the concrete RAR 1.5 through RAR 4.x archive when applicable.
    pub fn as_rar15_40(&self) -> Option<&rar15_40::Archive> {
        match self {
            Self::Rar13(_) => None,
            Self::Rar15To40(archive) => Some(archive),
            Self::Rar50Plus(_) => None,
        }
    }

    /// Returns the concrete RAR 5.0 or later archive when applicable.
    pub fn as_rar50(&self) -> Option<&rar50::Archive> {
        match self {
            Self::Rar13(_) | Self::Rar15To40(_) => None,
            Self::Rar50Plus(archive) => Some(archive),
        }
    }
}

fn rar13_member(entry: &rar13::Entry) -> ArchiveMember {
    ArchiveMember {
        meta: ArchiveMemberMeta {
            family: ArchiveFamily::Rar13,
            name: entry.name.clone(),
            packed_size: u64::from(entry.header.pack_size),
            unpacked_size: u64::from(entry.header.unp_size),
            file_time: Some(entry.header.file_time),
            mtime_refinement: None,
            file_attr: u64::from(entry.header.file_attr),
            host_os: None,
            is_directory: entry.is_directory(),
            is_redirection: false,
            is_encrypted: entry.is_encrypted(),
            is_stored: entry.is_stored(),
            is_split_before: entry.is_split_before(),
            is_split_after: entry.is_split_after(),
        },
        detail: ArchiveMemberDetail::Rar13 {
            method: entry.header.method,
            unpack_version: entry.header.unp_ver,
            file_checksum: entry.header.file_crc,
            has_file_comment: entry.has_file_comment(),
        },
    }
}

fn rar15_40_member(file: &rar15_40::FileHeader) -> ArchiveMember {
    ArchiveMember {
        meta: ArchiveMemberMeta {
            family: ArchiveFamily::Rar15To40,
            name: file.name.clone(),
            packed_size: file.pack_size,
            unpacked_size: file.unp_size,
            file_time: Some(file.file_time),
            mtime_refinement: file.mtime_refinement(),
            file_attr: u64::from(file.attr),
            host_os: Some(u64::from(file.host_os)),
            is_directory: file.is_directory(),
            is_redirection: false,
            is_encrypted: file.is_encrypted(),
            is_stored: file.is_stored(),
            is_split_before: file.is_split_before(),
            is_split_after: file.is_split_after(),
        },
        detail: ArchiveMemberDetail::Rar15To40 {
            method: file.method,
            unpack_version: file.unp_ver,
            crc32: file.file_crc,
            solid: file.is_solid(),
            salt: file.salt,
            unicode_name: file.unicode_name.clone(),
            extended_times: file.ext_time.clone(),
            has_file_comment: file.has_file_comment(),
        },
    }
}

fn rar50_member(file: &rar50::FileHeader) -> ArchiveMember {
    ArchiveMember {
        meta: ArchiveMemberMeta {
            family: ArchiveFamily::Rar50Plus,
            name: file.name.clone(),
            packed_size: file.packed_size(),
            unpacked_size: file.unpacked_size,
            file_time: file.modification_time(),
            mtime_refinement: file.modification_time_refinement(),
            file_attr: file.attributes,
            host_os: Some(file.host_os),
            is_directory: file.is_directory(),
            is_redirection: file.is_redirection(),
            is_encrypted: file.encrypted,
            is_stored: file.is_stored(),
            is_split_before: file.is_split_before(),
            is_split_after: file.is_split_after(),
        },
        detail: ArchiveMemberDetail::Rar50Plus {
            compression_info: file.compression_info,
            crc32: file.data_crc32,
            hash: file.hash.as_ref().map(rar50_member_hash),
            redirection: file.redirection.clone(),
            file_times: file.file_times,
        },
    }
}

fn rar50_member_hash(hash: &rar50::FileHash) -> ArchiveMemberHash {
    match hash.hash_type {
        0 if hash.data.len() == 32 => {
            let mut data = [0; 32];
            data.copy_from_slice(&hash.data);
            ArchiveMemberHash::Blake2sp(data)
        }
        _ => ArchiveMemberHash::Other {
            hash_type: hash.hash_type,
            data: hash.data.clone(),
        },
    }
}

#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
/// Archive reader facade with signature-based dispatch.
pub struct ArchiveReader;

/// Describes what an embedded recovery repair changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryRepairReport {
    pub changed: bool,
    pub data_repaired: bool,
    pub recovery_record_rebuilt: bool,
    pub end_record_rebuilt: bool,
    pub available_recovery_shards: Option<u64>,
    pub expected_recovery_shards: Option<u64>,
}

/// Repaired archive bytes together with a precise repair report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRepairResult {
    pub data: Vec<u8>,
    pub report: RecoveryRepairReport,
}

#[cfg(feature = "recovery")]
impl RecoveryRepairResult {
    /// Publishes repaired bytes beside the destination, replacing it only after
    /// writing and a final cancellation check succeed. The repaired copy is
    /// synced first when it replaces an existing file. Cancellation
    /// after the final check cannot interrupt the rename. Temporary output is
    /// removed on failure; the destination is untouched until publication.
    pub fn write_to_path(
        &self,
        path: &std::path::Path,
        cancellation: Option<&ReadCancellation>,
    ) -> Result<()> {
        let control = crate::read_control::ReadControl::new(cancellation);
        self.write_to_path_controlled(path, &control)
    }

    fn write_to_path_controlled(
        &self,
        path: &std::path::Path,
        control: &crate::read_control::ReadControl,
    ) -> Result<()> {
        control.check()?;
        let (mut pending, output) = crate::pending_archive::PendingArchive::create(path)?;
        {
            let mut output = output;
            control.finish(
                control
                    .write_all(&mut output, &self.data)
                    .map_err(Error::from),
            )?;
            crate::publish::sync_if_replacing(&output, path)?;
        }
        control.check()?;
        std::fs::rename(pending.path.as_ref().unwrap(), path)?;
        pending.path = None;
        Ok(())
    }
}

impl ArchiveReader {
    /// Detects the archive signature in a byte slice.
    pub fn detect(input: &[u8]) -> Result<ArchiveSignature> {
        detect_archive_family(input).ok_or(Error::UnsupportedSignature)
    }

    /// Parses an archive from memory with default read options.
    pub fn read(input: &[u8]) -> Result<Archive> {
        Self::read_with_options(input, ArchiveReadOptions::default())
    }

    /// Parses an archive from an owned memory buffer with default read options.
    pub fn read_owned(input: Vec<u8>) -> Result<Archive> {
        Self::read_owned_with_options(input, ArchiveReadOptions::default())
    }

    /// Parses an archive from memory using explicit read options.
    pub fn read_with_options(input: &[u8], options: ArchiveReadOptions<'_>) -> Result<Archive> {
        options.check_cancelled()?;
        let signature =
            find_archive_start(input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        parse_source::parse(
            signature,
            parse_source::ParseSource::Borrowed(input),
            options,
            Arc::default(),
        )
    }

    /// Parses an archive from an owned memory buffer using explicit read options.
    pub fn read_owned_with_options(
        input: Vec<u8>,
        options: ArchiveReadOptions<'_>,
    ) -> Result<Archive> {
        Self::read_owned_cached(input, options, Arc::default())
    }

    fn read_owned_cached(
        input: Vec<u8>,
        options: ArchiveReadOptions<'_>,
        key_cache: Arc<crate::key_cache::KeyCache>,
    ) -> Result<Archive> {
        options.check_cancelled()?;
        let signature =
            find_archive_start(&input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        parse_source::parse(
            signature,
            parse_source::ParseSource::Owned(input),
            options,
            key_cache,
        )
    }

    /// Parses an archive from a path with default read options.
    ///
    /// See [`Self::read_reader`] to retain an already-open file handle instead.
    pub fn read_path(path: impl AsRef<Path>) -> Result<Archive> {
        Self::read_path_with_options(path, ArchiveReadOptions::default())
    }

    /// Parses an owned seekable source without copying the complete archive.
    ///
    /// Reads from offset zero regardless of the source's initial position. The
    /// archive and its clones retain the source until they are dropped.
    /// For solid archives, the source's contents and length must remain unchanged.
    /// After parsing a non-solid archive, selecting one member with
    /// [`Archive::extract_with_control`] and skipping every other member reads no
    /// bytes at or past the end of the selected member's packed data. This also
    /// applies to [`Self::read_path`]. A caller extracting in reverse order may
    /// truncate away members it has already extracted and keep using the parsed
    /// archive for these selections. The source must otherwise remain unchanged.
    /// Sources borrowed from a shorter-lived owner are not supported; an owned
    /// file, memory-map wrapper, or shared virtual-file handle can be supplied.
    ///
    /// Source I/O is serialized, with a separate position per reader; parallel
    /// decoding still runs concurrently. Parsing reads the signature scan and
    /// headers, while extraction reads payloads on demand. Individual codecs
    /// may buffer payloads. Cancellation cannot interrupt a blocked source call.
    ///
    /// ```no_run
    /// # fn example() -> rars::Result<()> {
    /// let file = std::fs::File::open("archive.rar")?;
    /// let archive = rars::ArchiveReader::read_reader(file)?;
    /// archive.extract_to(None, |_| Ok(Box::new(std::io::sink())))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_reader<R: Read + std::io::Seek + Send + 'static>(reader: R) -> Result<Archive> {
        Self::read_reader_with_options(reader, ArchiveReadOptions::default())
    }

    /// Parses an owned seekable source with the same policies as [`Self::read_with_options`].
    /// Ownership, positioning, concurrency and source truncation follow [`Self::read_reader`].
    pub fn read_reader_with_options<R: Read + std::io::Seek + Send + 'static>(
        reader: R,
        options: ArchiveReadOptions<'_>,
    ) -> Result<Archive> {
        Self::read_reader_cached(reader, options, Arc::default())
    }

    fn read_reader_cached<R: Read + std::io::Seek + Send + 'static>(
        reader: R,
        options: ArchiveReadOptions<'_>,
        key_cache: Arc<crate::key_cache::KeyCache>,
    ) -> Result<Archive> {
        options.check_cancelled()?;
        let reader = crate::source::ReaderSource::new(reader)?;
        let source = crate::source::ArchiveSource::Reader(reader.clone());
        let len = source.len()?;
        let mut cursor = reader.cursor();
        let signature = read_archive_signature(
            &mut crate::read_control::ReadControl::for_options(&options).reader(&mut cursor),
            len.min(SFX_SCAN_LIMIT),
        )?;
        options.check_cancelled()?;
        let signature = signature.ok_or(Error::UnsupportedSignature)?;
        parse_source::parse(
            signature,
            parse_source::ParseSource::Reader {
                cursor,
                len,
                source,
            },
            options,
            key_cache,
        )
    }

    /// Parses an archive from a path using explicit read options.
    pub fn read_path_with_options(
        path: impl AsRef<Path>,
        options: ArchiveReadOptions<'_>,
    ) -> Result<Archive> {
        Self::read_path_cached(path, options, Arc::default())
    }

    fn read_path_cached(
        path: impl AsRef<Path>,
        options: ArchiveReadOptions<'_>,
        key_cache: Arc<crate::key_cache::KeyCache>,
    ) -> Result<Archive> {
        options.check_cancelled()?;
        let path = path.as_ref();
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        let signature = read_archive_signature(&mut file, len.min(SFX_SCAN_LIMIT as u64) as usize)?;
        options.check_cancelled()?;
        let signature = signature.ok_or(Error::UnsupportedSignature)?;
        parse_source::parse(
            signature,
            parse_source::ParseSource::Path(path),
            options,
            key_cache,
        )
    }
}

fn read_archive_signature(
    reader: &mut impl Read,
    scan_len: usize,
) -> Result<Option<ArchiveSignature>> {
    let mut prefix = [0; 8];
    let prefix_len = scan_len.min(prefix.len());
    reader.read_exact(&mut prefix[..prefix_len])?;
    if let Some(signature) = detect_archive_family(&prefix[..prefix_len])
        .filter(|signature| signature.family != ArchiveFamily::Rar13)
    {
        // The first strong signature wins the full scan too. RAR 1.3 still
        // scans because a later RAR 1.5/5 signature takes precedence over it.
        return Ok(Some(signature));
    }
    if scan_len <= prefix.len() {
        return Ok(find_archive_start(&prefix[..prefix_len], SFX_SCAN_LIMIT));
    }
    let mut scan = vec![0; scan_len];
    scan[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
    reader.read_exact(&mut scan[prefix_len..])?;
    Ok(find_archive_start(&scan, SFX_SCAN_LIMIT))
}

#[cfg(test)]
#[path = "reader_signature_tests.rs"]
mod reader_signature_tests;

fn read_options(password: Option<&[u8]>) -> ArchiveReadOptions<'_> {
    match password {
        Some(password) => ArchiveReadOptions::with_password(password),
        None => ArchiveReadOptions::new(),
    }
}

/// Streams a multivolume archive set to caller-provided writers.
/// Has the link handling, failure and staging semantics of
/// [`Archive::extract_to`], including partial output from a split member when
/// a later volume fails. The writer is flushed after the reassembled member
/// has been verified.
pub fn extract_volumes_to<F>(archives: &[Archive], password: Option<&[u8]>, open: F) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
{
    extract_volumes_to_with_options(archives, read_options(password), open)
}

/// Streams a multivolume archive set to caller-provided writers with read options.
/// Has the link handling, failure and staging semantics of [`Archive::extract_to`].
pub fn extract_volumes_to_with_options<F>(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
    mut open: F,
) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
{
    extract_volumes_impl(archives, options, &mut open, extraction_links::Links::Skip)
}

pub(crate) fn extract_volumes_impl(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    links: extraction_links::Links<'_>,
) -> Result<()> {
    extract_volume_set(
        archives,
        options,
        open,
        links,
        None,
        volume_extract::VolumeInput::Complete,
    )
}

/// The set's first volume, once the set is known not to be empty, mixed or out of order.
pub(crate) fn check_volume_set(archives: &[Archive]) -> Result<&Archive> {
    let Some(first) = archives.first() else {
        return Err(Error::InvalidHeader("volume set is empty"));
    };
    volume_order::check_set(archives)?;
    if archives
        .iter()
        .any(|archive| archive.family() != first.family())
    {
        return Err(Error::InvalidHeader("mixed archive families in volume set"));
    }
    Ok(first)
}

/// [`extract_volumes_impl`] with a selector, and `input` saying how the volumes are fed.
pub(crate) fn extract_volume_set(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
    open: &mut dyn FnMut(&ExtractedEntryMeta) -> Result<Box<dyn Write>>,
    links: extraction_links::Links<'_>,
    selector: Option<&mut extraction_control::Selector<'_>>,
    input: volume_extract::VolumeInput<'_>,
) -> Result<()> {
    let _cap = crate::parallel::ThreadCap::set(options.threads);
    options.check_cancelled()?;
    let first = check_volume_set(archives)?;
    first.drivers().volumes(
        &mut archives[1..].iter().cloned().map(Ok),
        options,
        open,
        links,
        selector,
        input,
    )
}

/// Verifies every logical payload in a volume set and discards decoded output.
/// Has the resource and cancellation policies of [`Archive::test_with_options`].
pub fn test_volumes_with_options(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
) -> Result<()> {
    let _cap = crate::parallel::ThreadCap::set(options.threads);
    test_volumes_with_options_and_callback(archives, options, |_| Ok(()))
}

/// Verifies a volume set with metadata callbacks. Split members produce one
/// callback at their final fragment, in logical archive order. Has the callback
/// and failure semantics of [`Archive::test_with_options_and_callback`].
pub fn test_volumes_with_options_and_callback<F>(
    archives: &[Archive],
    options: ArchiveReadOptions<'_>,
    mut tested: F,
) -> Result<()>
where
    F: FnMut(&ExtractedEntryMeta) -> Result<()>,
{
    extract_volumes_impl(
        archives,
        options,
        &mut |meta| {
            tested(meta)?;
            Ok(Box::new(std::io::sink()) as Box<dyn Write>)
        },
        extraction_links::Links::AsPayload,
    )
}

/// Returns the logical members in a volume set in archive order.
///
/// Continuation headers are folded into the member that began on an earlier
/// volume. Packed sizes are accumulated across all fragments. The unpacked
/// size and checksums come from the fragment that ends the member, the only
/// one that records them for the whole file.
///
/// [`VolumeMembers`] does the same one volume at a time.
pub fn volume_members(archives: &[Archive]) -> Result<Vec<ArchiveMember>> {
    check_volume_members(archives)?;
    let mut members = VolumeMembers::new();
    for (index, archive) in archives.iter().enumerate() {
        members.push(archive).map_err(|error| match index {
            0 => error,
            index => Error::InVolume {
                index,
                source: Box::new(error),
            },
        })?;
    }
    Ok(members.into_members())
}

/// Earlier fragments of a split member checksum only their own packed data,
/// and a RAR5 one may leave its size unknown.
pub(crate) fn take_whole_member_checks(merged: &mut ArchiveMember, last: ArchiveMember) {
    merged.meta.unpacked_size = last.meta.unpacked_size;
    match (&mut merged.detail, last.detail) {
        (
            ArchiveMemberDetail::Rar13 { file_checksum, .. },
            ArchiveMemberDetail::Rar13 {
                file_checksum: last,
                ..
            },
        ) => *file_checksum = last,
        (
            ArchiveMemberDetail::Rar15To40 { crc32, .. },
            ArchiveMemberDetail::Rar15To40 { crc32: last, .. },
        ) => *crc32 = last,
        (
            ArchiveMemberDetail::Rar50Plus { crc32, hash, .. },
            ArchiveMemberDetail::Rar50Plus {
                crc32: last_crc32,
                hash: last_hash,
                ..
            },
        ) => {
            *crc32 = last_crc32;
            *hash = last_hash;
        }
        _ => {}
    }
}

fn check_volume_members(archives: &[Archive]) -> Result<()> {
    let Some(first) = archives.first() else {
        return Err(Error::InvalidHeader("volume set is empty"));
    };
    if archives
        .iter()
        .any(|archive| archive.family() != first.family())
    {
        return Err(Error::InvalidHeader("mixed archive families in volume set"));
    }
    volume_order::check_set(archives)?;
    if volume_fragments(archives)
        .next()
        .is_some_and(|(_, _, member)| member.is_split_before())
    {
        return Err(Error::InvalidHeader(
            "volume set starts with a continuation",
        ));
    }
    Ok(())
}

fn volume_fragments(
    archives: &[Archive],
) -> impl Iterator<Item = (usize, usize, ArchiveMemberRef<'_>)> {
    archives.iter().enumerate().flat_map(|(volume, archive)| {
        archive
            .member_refs()
            .enumerate()
            .map(move |(file, member)| (volume, file, member))
    })
}

/// Returns one logical member from a volume set by archive-order index.
/// See [`read_volume_member_at_with_options`] for decoding and quota rules.
pub fn read_volume_member_at(
    archives: &[Archive],
    index: usize,
    password: Option<&[u8]>,
) -> Result<Option<Vec<u8>>> {
    read_volume_member_at_with_options(
        archives,
        index,
        ArchiveReadOptions::with_optional_password(password),
    )
}

/// Reads one logical volume member with per-call policies. For a non-solid set,
/// only the selected member is decoded and only its fragment sources are read.
/// Solid sets also decode the preceding members to keep their compression
/// history. Their discarded output counts against quotas. Missing members,
/// directories and RAR 5 redirections without a data area return `None`.
pub fn read_volume_member_at_with_options(
    archives: &[Archive],
    index: usize,
    options: ArchiveReadOptions<'_>,
) -> Result<Option<Vec<u8>>> {
    options.check_cancelled()?;
    check_volume_members(archives)?;
    let Some((volume, file, member)) = volume_fragments(archives)
        .filter(|(_, _, member)| !member.is_split_before())
        .nth(index)
    else {
        return Ok(None);
    };
    if !member.has_payload() {
        return Ok(None);
    }

    let solid = archives.iter().any(Archive::is_solid);
    let selection = if solid {
        volume_extract::VolumeSelection {
            volume: 0,
            first_file: 0,
            members: index + 1,
        }
    } else {
        volume_extract::VolumeSelection {
            volume,
            first_file: file,
            members: 1,
        }
    };
    let mut output_indices = member_read::volume_output_indices(archives);
    let collected = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let (first, later) = archives[selection.volume..]
        .split_first()
        .expect("selected volume exists");
    first.extract_volume_feed(
        later.iter().cloned().map(Ok),
        options,
        &mut |_| {
            if solid && output_indices.next() != Some(index) {
                return Ok(Box::new(std::io::sink()) as Box<dyn Write>);
            }
            let sink = SharedBuffer(std::sync::Arc::clone(&collected));
            *sink.lock() = Some(Vec::new());
            Ok(Box::new(sink) as Box<dyn Write>)
        },
        extraction_links::Links::AsPayload,
        None,
        volume_extract::VolumeInput::Selected(selection),
    )?;
    let taken = collected
        .lock()
        .expect("member buffer mutex is not poisoned")
        .take();
    Ok(taken)
}

/// Detail a coarse timestamp cannot hold, carried alongside it.
///
/// A DOS timestamp counts in two-second steps, so RAR 1.5-4.x archives put the
/// odd second and any sub-second precision in a separate extended field. This
/// is that field decoded: add [`add_second`](Self::add_second) whole seconds
/// and then [`nanoseconds`](Self::nanoseconds) to the base time.
/// RAR5 extended times also use this detail, with `add_second` always false.
///
/// Kept apart from the timestamp rather than folded into it because
/// [`ArchiveMemberMeta::stored_modification_time`] is the DOS value as
/// stored, which has nowhere to put either part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeRefinement {
    /// Whether the true time is one second later than the DOS value.
    pub add_second: bool,
    /// Sub-second remainder, below 1_000_000_000.
    pub nanoseconds: u32,
}

/// How to read [`ExtractedEntryMeta::file_attr`], which depends on the host
/// that wrote the entry.
///
/// The grouping is measured, not assumed, because it is not the obvious one.
/// Against RAR 7.12 on Linux at umask 022, extracting one file with only
/// `HOST_OS` and `ATTR` changed:
///
/// | RAR 1.5-4.x `HOST_OS` | attr `0x21` | reading |
/// |---|---|---|
/// | 0 MS-DOS, 1 OS/2, 2 Win32, 4 Mac OS | 444 | DOS attributes |
/// | 3 Unix, 5 BeOS | 041 | raw `st_mode` |
/// | 6 WinCE, 7+ | 644 | ignored |
///
/// Mac OS sits with the DOS hosts and BeOS with the Unix ones, the reverse of
/// how the two are usually grouped. RAR 5.0 numbers its hosts separately: 0 is
/// Windows, 1 is Unix, and RAR 7.12 ignores the attributes of anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AttrSource {
    /// Windows `FILE_ATTRIBUTE_*` bits.
    Dos,
    /// POSIX `st_mode`.
    Unix,
    /// A host this build does not know; attributes carry no meaning.
    #[default]
    Unknown,
}

impl AttrSource {
    fn rar15_40(host_os: u8) -> Self {
        match host_os {
            0 | 1 | 2 | 4 => Self::Dos,
            3 | 5 => Self::Unix,
            _ => Self::Unknown,
        }
    }

    fn rar50(host_os: u64) -> Self {
        match host_os {
            0 => Self::Dos,
            1 => Self::Unix,
            _ => Self::Unknown,
        }
    }
}

fn rar13_meta(meta: &rar13::ExtractedEntryMeta) -> ExtractedEntryMeta {
    ExtractedEntryMeta {
        name_is_unicode: false,
        name: meta.name.clone(),
        // RAR 1.3/1.4 predates the extended time field.
        modified: timestamp::stored_to_unix(ArchiveFamily::Rar13, Some(meta.file_time), None),
        file_attr: u64::from(meta.file_attr),
        // RAR 1.3/1.4 is MS-DOS only.
        attr_source: AttrSource::Dos,
        is_directory: meta.is_directory,
    }
}

pub(crate) fn rar15_40_meta(meta: &rar15_40::ExtractedEntryMeta) -> ExtractedEntryMeta {
    ExtractedEntryMeta {
        name_is_unicode: meta.name_is_unicode,
        name: meta.name.clone(),
        modified: timestamp::stored_to_unix(
            ArchiveFamily::Rar15To40,
            Some(meta.file_time),
            meta.mtime_refinement,
        ),
        file_attr: u64::from(meta.attr),
        attr_source: AttrSource::rar15_40(meta.host_os),
        is_directory: meta.is_directory,
    }
}

/// Converts RAR 5.0 entry metadata into the common form, resolving the
/// attributes against the host OS as extraction needs them.
///
/// Public so a caller doing its own extraction gets the same resolution the
/// built-in paths do; getting it wrong loses the read-only bit or applies a
/// Windows attribute word as a Unix mode.
pub fn rar50_meta(meta: &rar50::ExtractedEntryMeta) -> ExtractedEntryMeta {
    ExtractedEntryMeta {
        name_is_unicode: true,
        name: meta.name.clone(),
        modified: timestamp::stored_to_unix(
            ArchiveFamily::Rar50Plus,
            meta.file_time,
            meta.mtime_refinement,
        ),
        file_attr: meta.attr,
        attr_source: AttrSource::rar50(meta.host_os),
        is_directory: meta.is_directory,
    }
}

#[cfg(all(test, feature = "write"))]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    #[test]
    fn facade_buffer_flush_preserves_written_bytes() {
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut writer = SharedBuffer(bytes.clone());
        writer.flush().unwrap();
        assert!(bytes.lock().unwrap().is_none());
        assert_eq!(writer.write(b"").unwrap(), 0);
        writer.write_all(b"a").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"bc").unwrap();
        writer.flush().unwrap();
        writer.flush().unwrap();
        assert_eq!(*bytes.lock().unwrap(), Some(b"abc".to_vec()));
    }

    #[test]
    fn facade_family_accessors_and_public_hash_models_preserve_information() {
        for version in [
            ArchiveVersion::Rar13,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(version).store(true);
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            let mut archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(
                archive.as_rar13().is_some(),
                version == ArchiveVersion::Rar13
            );
            assert_eq!(
                archive.as_rar15_40().is_some(),
                version == ArchiveVersion::Rar29
            );
            assert_eq!(
                archive.as_rar50().is_some(),
                version == ArchiveVersion::Rar50
            );
            if !matches!(archive, Archive::Rar50Plus(_)) {
                continue;
            }
            for (hash_type, data) in [
                (0, vec![7; 32]),
                (0, vec![7; 31]),
                (0, vec![7; 33]),
                (1, vec![7; 32]),
                (u64::MAX, vec![]),
            ] {
                let Archive::Rar50Plus(modern) = &mut archive else {
                    unreachable!()
                };
                let file = modern
                    .blocks
                    .iter_mut()
                    .find_map(|block| match block {
                        rar50::Block::File(file) => Some(file),
                        _ => None,
                    })
                    .unwrap();
                file.hash = Some(rar50::FileHash {
                    hash_type,
                    data: data.clone(),
                });
                let member = archive.members().next().unwrap();
                let ArchiveMemberDetail::Rar50Plus { hash, .. } = member.detail else {
                    panic!("modern member must retain its family")
                };
                let expected = if hash_type == 0 && data.len() == 32 {
                    ArchiveMemberHash::Blake2sp([7; 32])
                } else {
                    ArchiveMemberHash::Other { hash_type, data }
                };
                assert_eq!(hash, Some(expected));
            }
        }
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_publication_rename_failure_preserves_destination_and_cleans_staging() {
        let root = crate::scratch::case("recovery-publication-rename-failure");
        let destination = root.join("destination");
        std::fs::create_dir(&destination).unwrap();
        let sentinel = destination.join("existing");
        std::fs::write(&sentinel, b"keep these bytes").unwrap();
        let result = RecoveryRepairResult {
            data: b"repaired bytes".to_vec(),
            report: RecoveryRepairReport::default(),
        };
        let error = result.write_to_path(&destination, None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep these bytes");
        assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn recovery_publication_cancellation_at_each_checkpoint_preserves_destination() {
        let root = crate::scratch::case("recovery-publication-checkpoints");
        let destination = root.join("archive.rar");
        let result = RecoveryRepairResult {
            // Three writes, including a partial final chunk.
            data: vec![7; 2 * 64 * 1024 + 1],
            report: RecoveryRepairReport::default(),
        };
        for successful_checks in 0..=6 {
            std::fs::write(&destination, b"original archive").unwrap();
            let token = ReadCancellation::new();
            let control = crate::read_control::ReadControl::new(Some(&token));
            control.cancel_after_checks(successful_checks);
            let published = result.write_to_path_controlled(&destination, &control);
            if successful_checks < 6 {
                assert_eq!(published.unwrap_err(), Error::Cancelled);
                assert!(token.is_cancelled());
                assert_eq!(std::fs::read(&destination).unwrap(), b"original archive");
            } else {
                published.unwrap();
                assert!(!token.is_cancelled());
                assert_eq!(std::fs::read(&destination).unwrap(), result.data);
            }
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        }
    }

    #[test]
    fn member_mtime_matches_rar50_extraction_without_losing_absence() {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"time".to_vec(), vec![], None, None)
            .unwrap();
        let archive = rar50::Archive::parse(&builder.to_bytes().unwrap()).unwrap();
        let mut file = archive.files().next().unwrap().clone();
        for (base, extended, expected) in [
            (None, None, None),
            (Some(0), None, Some(0)),
            (None, Some(0), Some(0)),
            (None, Some(1_700_000_002), Some(1_700_000_002)),
            (Some(123), Some(456), Some(123)),
            (Some(0), Some(456), Some(0)),
        ] {
            file.mtime = base;
            file.htime_mtime = extended;
            assert_eq!(rar50_member(&file).meta.file_time, expected);
            assert_eq!(
                rar50_member(&file).meta.stored_modification_time(),
                expected.map(StoredTimestamp::UnixSeconds)
            );
            assert_eq!(file.metadata().file_time, expected);
        }
    }

    struct CollectWriter {
        data: Rc<RefCell<Vec<u8>>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    // Historical numeric snapshots; timestamp presence has dedicated regression tests.
    struct CollectedEntry {
        name: Vec<u8>,
        data: Vec<u8>,
        modified: Option<Timestamp>,
        file_attr: u64,
        is_directory: bool,
    }

    fn deterministic_noise(len: usize) -> Vec<u8> {
        let mut state = 0x1234_5678u32;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    fn rar15_40_fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar15_40")
            .join(name)
    }

    /// Which hosts store DOS attributes and which store `st_mode` is measured
    /// against RAR 7.12, and the grouping is not the obvious one: Mac OS reads
    /// as a DOS host and BeOS as a Unix one.
    #[test]
    fn attr_source_follows_the_measured_host_grouping() {
        for host in [0u8, 1, 2, 4] {
            assert_eq!(AttrSource::rar15_40(host), AttrSource::Dos, "host {host}");
        }
        for host in [3u8, 5] {
            assert_eq!(AttrSource::rar15_40(host), AttrSource::Unix, "host {host}");
        }
        for host in [6u8, 7, 255] {
            assert_eq!(
                AttrSource::rar15_40(host),
                AttrSource::Unknown,
                "host {host}"
            );
        }

        assert_eq!(AttrSource::rar50(0), AttrSource::Dos);
        assert_eq!(AttrSource::rar50(1), AttrSource::Unix);
        for host in [2u64, 5, 99] {
            assert_eq!(AttrSource::rar50(host), AttrSource::Unknown, "host {host}");
        }

        // A caller building metadata by hand gets no host, and no host means
        // no attribute is applied rather than one guessed at.
        assert_eq!(
            ExtractedEntryMeta::new(b"x".to_vec(), None, 0x21, false).attr_source,
            AttrSource::Unknown
        );
    }

    #[test]
    fn extracted_entry_meta_exposes_raw_and_lossy_names() {
        let meta = ExtractedEntryMeta {
            name_is_unicode: false,
            name: vec![0xff, b'.', b't', b'x', b't'],
            modified: None,
            file_attr: 0,
            attr_source: AttrSource::Unknown,
            is_directory: false,
        };

        assert_eq!(meta.name_bytes(), [0xff, b'.', b't', b'x', b't']);
        assert_eq!(meta.name_lossy(), "\u{fffd}.txt");
    }

    impl Write for CollectWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.data.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn collect_extract(archive: &Archive, password: Option<&[u8]>) -> Result<Vec<CollectedEntry>> {
        let entries = RefCell::new(Vec::new());
        archive.extract_to(password, |meta| {
            let data = Rc::new(RefCell::new(Vec::new()));
            entries.borrow_mut().push((meta.clone(), Rc::clone(&data)));
            Ok(Box::new(CollectWriter { data }))
        })?;
        Ok(entries
            .into_inner()
            .into_iter()
            .map(|(meta, data)| CollectedEntry {
                name: meta.name,
                data: data.borrow().clone(),
                modified: meta.modified,
                file_attr: meta.file_attr,
                is_directory: meta.is_directory,
            })
            .collect())
    }

    fn collect_rar15_40(archive: &rar15_40::Archive) -> Result<Vec<CollectedEntry>> {
        let entries = RefCell::new(Vec::new());
        archive.extract_to(ArchiveReadOptions::default(), |meta| {
            let data = Rc::new(RefCell::new(Vec::new()));
            entries.borrow_mut().push((meta.clone(), Rc::clone(&data)));
            Ok(Box::new(CollectWriter { data }))
        })?;
        Ok(entries
            .into_inner()
            .into_iter()
            .map(|(meta, data)| CollectedEntry {
                name: meta.name,
                data: data.borrow().clone(),
                modified: timestamp::stored_to_unix(
                    ArchiveFamily::Rar15To40,
                    Some(meta.file_time),
                    meta.mtime_refinement,
                ),
                file_attr: u64::from(meta.attr),
                is_directory: meta.is_directory,
            })
            .collect())
    }

    fn collect_rar15_40_volumes(
        archives: &[rar15_40::Archive],
        password: Option<&[u8]>,
    ) -> Result<Vec<CollectedEntry>> {
        let entries = RefCell::new(Vec::new());
        rar15_40::extract_volumes_to(archives, read_options(password), |meta| {
            let data = Rc::new(RefCell::new(Vec::new()));
            entries.borrow_mut().push((meta.clone(), Rc::clone(&data)));
            Ok(Box::new(CollectWriter { data }))
        })?;
        Ok(entries
            .into_inner()
            .into_iter()
            .map(|(meta, data)| CollectedEntry {
                name: meta.name,
                data: data.borrow().clone(),
                modified: timestamp::stored_to_unix(
                    ArchiveFamily::Rar15To40,
                    Some(meta.file_time),
                    meta.mtime_refinement,
                ),
                file_attr: u64::from(meta.attr),
                is_directory: meta.is_directory,
            })
            .collect())
    }

    fn collect_rar50_volumes(
        archives: &[rar50::Archive],
        password: Option<&[u8]>,
    ) -> Result<Vec<CollectedEntry>> {
        let entries = RefCell::new(Vec::new());
        rar50::extract_volumes_to(archives, read_options(password), |meta| {
            let data = Rc::new(RefCell::new(Vec::new()));
            entries.borrow_mut().push((meta.clone(), Rc::clone(&data)));
            Ok(Box::new(CollectWriter { data }))
        })?;
        Ok(entries
            .into_inner()
            .into_iter()
            .map(|(meta, data)| CollectedEntry {
                name: meta.name,
                data: data.borrow().clone(),
                modified: timestamp::stored_to_unix(
                    ArchiveFamily::Rar50Plus,
                    meta.file_time,
                    meta.mtime_refinement,
                ),
                file_attr: meta.attr,
                is_directory: meta.is_directory,
            })
            .collect())
    }

    fn collect_rar50_file(
        archive: &rar50::Archive,
        file: &rar50::FileHeader,
    ) -> Result<CollectedEntry> {
        let meta = file.metadata();
        let data = Rc::new(RefCell::new(Vec::new()));
        file.write_to(
            archive,
            None,
            &mut CollectWriter {
                data: Rc::clone(&data),
            },
        )?;
        let data = data.borrow().clone();
        Ok(CollectedEntry {
            name: meta.name,
            data,
            modified: timestamp::stored_to_unix(
                ArchiveFamily::Rar50Plus,
                meta.file_time,
                meta.mtime_refinement,
            ),
            file_attr: meta.attr,
            is_directory: meta.is_directory,
        })
    }

    fn rar13_options(target: ArchiveVersion) -> rar13::WriterOptions {
        rar13::WriterOptions::new(target, FeatureSet::store_only())
    }

    fn rar15_options(target: ArchiveVersion) -> rar15_40::WriterOptions {
        rar15_options_with_features(target, FeatureSet::store_only())
    }

    fn rar15_options_with_features(
        target: ArchiveVersion,
        features: FeatureSet,
    ) -> rar15_40::WriterOptions {
        rar15_40::WriterOptions::new(target, features)
    }

    fn rar50_options(target: ArchiveVersion) -> rar50::WriterOptions {
        rar50_options_with_features(target, FeatureSet::store_only())
    }

    fn rar50_options_with_features(
        target: ArchiveVersion,
        features: FeatureSet,
    ) -> rar50::WriterOptions {
        rar50::WriterOptions::new(target, features)
    }

    /// Builds a member from bytes the test already holds.
    fn rar50_entry(name: &[u8], data: &[u8]) -> rar50::ArchiveEntry {
        rar50::ArchiveEntry::new(
            name.to_vec(),
            EntrySource::from_bytes(std::sync::Arc::<[u8]>::from(data.to_vec())),
        )
    }

    /// Writes a set whose volumes carry about `payload` bytes of member data
    /// each, so the tests can force many small volumes.
    fn write_rar50_volume_set(
        entries: &[rar50::ArchiveEntry],
        options: rar50::WriterOptions,
        payload: usize,
        recovery_percent: Option<u64>,
    ) -> Vec<Vec<u8>> {
        crate::volume_test_support::sized_for_payload(payload, |volume_size| {
            let mut sink = rar50::CollectedVolumes::new();
            rar50::write_streaming_volumes_to(
                entries,
                options,
                rar50::ArchiveExtras::default().with_recovery_percent(recovery_percent),
                volume_size as u64,
                &mut sink,
                &WriterResources::default(),
            )?;
            Ok::<_, Error>(sink.take())
        })
        .unwrap()
    }

    fn write_rar29_filter(
        options: rar15_40::WriterOptions,
        entries: &[rar15_40::FileEntry<'_>],
        kind: rar15_40::FilterKind,
    ) -> Result<Vec<u8>> {
        rar15_40::write_rar29_compressed_archive_with_filter_policy(
            entries,
            options,
            rar15_40::FilterPolicy::Explicit(rar15_40::FilterSpec::whole(kind)),
        )
    }

    fn write_rar29_filter_range(
        options: rar15_40::WriterOptions,
        entries: &[rar15_40::FileEntry<'_>],
        kind: rar15_40::FilterKind,
        range: std::ops::Range<usize>,
    ) -> Result<Vec<u8>> {
        rar15_40::write_rar29_compressed_archive_with_filter_policy(
            entries,
            options,
            rar15_40::FilterPolicy::Explicit(rar15_40::FilterSpec::range(kind, range)),
        )
    }

    #[cfg(feature = "recovery")]
    fn assert_rar50_volume_recovery_records(archives: &[rar50::Archive], percent: u64) {
        assert!(archives.iter().all(|archive| archive.main.is_volume()));
        assert!(archives
            .iter()
            .all(|archive| archive.main.has_recovery_record()));
        for archive in archives {
            let service = archive
                .services()
                .find(|service| service.name != b"RARS")
                .unwrap();
            assert_eq!(service.name, b"RR");
            assert_eq!(service.recovery_record().unwrap().unwrap().percent, percent);
            let data = collect_rar50_file(archive, service).unwrap().data;
            assert!(data.starts_with(b"{RB}"));
            assert_eq!(
                u32::from_le_bytes(data[0x0c..0x10].try_into().unwrap()) as usize,
                data.len()
            );
        }
    }

    #[test]
    fn direct_writer_creates_rar15_stored_archive() {
        let bytes = rar15_40::write_stored_archive(
            &[rar15_40::StoredEntry {
                name: b"hello.txt",
                data: b"hello via facade\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar15),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar15To40);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].data, b"hello via facade\n");
    }

    #[test]
    fn archive_reader_accepts_owned_buffers_without_changing_dispatch() {
        let rar13_bytes = rar13::write_stored_archive(
            &[rar13::StoredEntry {
                name: b"old.txt",
                data: b"owned rar13\n",
                file_time: 0,
                file_attr: 0x20,
                password: None,
                file_comment: None,
            }],
            rar13_options(ArchiveVersion::Rar14),
        )
        .unwrap();
        let rar13_archive = ArchiveReader::read_owned(rar13_bytes).unwrap();
        assert_eq!(rar13_archive.family(), ArchiveFamily::Rar13);
        assert_eq!(
            collect_extract(&rar13_archive, None).unwrap()[0].data,
            b"owned rar13\n"
        );

        let rar15_bytes = rar15_40::write_stored_archive(
            &[rar15_40::StoredEntry {
                name: b"mid.txt",
                data: b"owned rar15\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar15),
        )
        .unwrap();
        let rar15_archive = ArchiveReader::read_owned(rar15_bytes).unwrap();
        assert_eq!(rar15_archive.family(), ArchiveFamily::Rar15To40);
        assert_eq!(
            collect_extract(&rar15_archive, None).unwrap()[0].data,
            b"owned rar15\n"
        );

        let rar50_bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries(
                    [rar50_entry(b"new.txt", b"owned rar50\n")
                        .with_attributes(0x20)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .finish()
                .unwrap();
        let rar50_archive = ArchiveReader::read_owned(rar50_bytes).unwrap();
        assert_eq!(rar50_archive.family(), ArchiveFamily::Rar50Plus);
        assert_eq!(
            collect_extract(&rar50_archive, None).unwrap()[0].data,
            b"owned rar50\n"
        );
    }

    #[test]
    fn direct_writer_keeps_rar13_methods_version_typed() {
        let err =
            rar13::write_stored_archive(&[], rar13_options(ArchiveVersion::Rar15)).unwrap_err();

        assert!(matches!(
            err,
            Error::UnsupportedVersion(ArchiveVersion::Rar15)
        ));
    }

    #[test]
    fn each_family_says_how_its_outputs_settle() {
        use member_batches::Settles;
        let rar13 = ArchiveReader::read_owned(
            rar13::write_stored_archive(
                &[rar13::StoredEntry {
                    name: b"old.txt",
                    data: b"rar13\n",
                    file_time: 0,
                    file_attr: 0x20,
                    password: None,
                    file_comment: None,
                }],
                rar13_options(ArchiveVersion::Rar14),
            )
            .unwrap(),
        )
        .unwrap();
        let rar15 = ArchiveReader::read_owned(
            rar15_40::write_stored_archive(
                &[rar15_40::StoredEntry {
                    name: b"mid.txt",
                    data: b"rar15\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                }],
                rar15_options(ArchiveVersion::Rar15),
            )
            .unwrap(),
        )
        .unwrap();
        let rar50 = ArchiveReader::read_owned(
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries([rar50_entry(b"new.txt", b"rar50\n")].to_vec())
                .finish()
                .unwrap(),
        )
        .unwrap();
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let solid50 = ArchiveReader::read_owned(
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"a.txt", &b"solid rar50\n".repeat(64)),
                        rar50_entry(b"b.txt", &b"solid rar50\n".repeat(64)),
                    ]
                    .to_vec(),
                )
                .finish()
                .unwrap(),
        )
        .unwrap();
        let many = ArchiveReadOptions::default().with_threads(8);
        let one = ArchiveReadOptions::default().with_threads(1);
        for archive in [&rar13, &rar15, &rar50, &solid50] {
            assert_eq!(archive.settles(&one), Settles::InOrder);
        }
        // Where the write lane would not start, outputs settle as they are written.
        for options in [
            ArchiveReadOptions {
                salvage: true,
                ..many
            },
            many.with_max_member_output_bytes(1 << 20),
            many.with_max_total_output_bytes(1 << 20),
            ArchiveReadOptions {
                max_reader_workspace_bytes: Some(1 << 30),
                ..many
            },
        ] {
            assert_eq!(solid50.settles(&options), Settles::InOrder);
        }
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        {
            for archive in [&rar13, &rar15, &rar50] {
                assert_eq!(archive.settles(&many), Settles::Workers);
            }
            assert_eq!(solid50.settles(&many), Settles::Lane);
        }
    }

    #[test]
    fn archive_members_exposes_rar13_common_metadata_and_typed_detail() {
        let bytes = rar13::write_stored_archive(
            &[rar13::StoredEntry {
                name: b"old.txt",
                data: b"old rar member",
                file_time: 0x1234_5678,
                file_attr: 0x20,
                password: None,
                file_comment: Some(b"note"),
            }],
            rar13_options(ArchiveVersion::Rar14),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let members: Vec<_> = archive.members().collect();

        assert_eq!(members.len(), 1);
        assert_eq!(members[0].meta.family, ArchiveFamily::Rar13);
        assert_eq!(members[0].meta.name, b"old.txt");
        assert_eq!(members[0].meta.name_bytes(), b"old.txt");
        assert_eq!(members[0].meta.name_lossy(), "old.txt");
        assert_eq!(members[0].meta.packed_size, b"old rar member".len() as u64);
        assert_eq!(
            members[0].meta.unpacked_size,
            b"old rar member".len() as u64
        );
        assert_eq!(members[0].meta.file_time, Some(0x1234_5678));
        assert_eq!(members[0].meta.file_attr, 0x20);
        assert_eq!(members[0].meta.host_os, None);
        assert!(members[0].meta.is_stored);
        assert!(!members[0].meta.is_encrypted);
        assert!(!members[0].meta.is_split_before);
        assert!(!members[0].meta.is_split_after);
        assert!(matches!(
            members[0].detail,
            ArchiveMemberDetail::Rar13 {
                method: 0,
                unpack_version: _,
                file_checksum: _,
                has_file_comment: true,
                ..
            }
        ));
    }

    #[test]
    fn archive_members_exposes_rar15_40_common_metadata_and_typed_detail() {
        let features = FeatureSet::store_only();
        let payload = b"rar 2.9 member metadata ".repeat(32);
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"newer.txt",
                data: &payload,
                file_time: 0x0102_0304,
                file_attr: 0x20,
                host_os: 2,
                password: None,
                file_comment: Some(b"rar29 note"),
            }],
            rar15_options_with_features(ArchiveVersion::Rar29, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let members: Vec<_> = archive.members().collect();

        assert_eq!(members.len(), 1);
        assert_eq!(members[0].meta.family, ArchiveFamily::Rar15To40);
        assert_eq!(members[0].meta.name, b"newer.txt");
        assert_eq!(members[0].meta.unpacked_size, payload.len() as u64);
        assert_eq!(members[0].meta.file_time, Some(0x0102_0304));
        assert_eq!(members[0].meta.file_attr, 0x20);
        assert_eq!(members[0].meta.host_os, Some(2));
        assert!(!members[0].meta.is_stored);
        assert!(!members[0].meta.is_encrypted);
        assert!(matches!(
            members[0].detail,
            ArchiveMemberDetail::Rar15To40 {
                method: 0x33 | 0x35,
                unpack_version: 29,
                solid: false,
                salt: None,
                has_file_comment: true,
                ..
            }
        ));
    }

    #[test]
    fn archive_members_exposes_rar50_common_metadata_and_typed_detail() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries(
                    [rar50_entry(b"five.txt", b"rar 5 member metadata")
                        .with_mtime(Some(0x1111_2222))
                        .with_attributes(0x1_0000_0020)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let members: Vec<_> = archive.members().collect();

        assert_eq!(members.len(), 1);
        assert_eq!(members[0].meta.family, ArchiveFamily::Rar50Plus);
        assert_eq!(members[0].meta.name, b"five.txt");
        assert_eq!(
            members[0].meta.packed_size,
            b"rar 5 member metadata".len() as u64
        );
        assert_eq!(
            members[0].meta.unpacked_size,
            b"rar 5 member metadata".len() as u64
        );
        assert_eq!(members[0].meta.file_time, Some(0x1111_2222));
        assert_eq!(members[0].meta.file_attr, 0x1_0000_0020);
        assert_eq!(members[0].meta.host_os, Some(3));
        assert!(members[0].meta.is_stored);
        assert!(!members[0].meta.is_encrypted);
        assert!(matches!(
            members[0].detail,
            ArchiveMemberDetail::Rar50Plus { .. }
        ));
    }

    #[test]
    fn extraction_metadata_preserves_rar50_u64_file_attributes() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries(
                    [rar50_entry(b"wide-attrs.txt", b"wide RAR5 file attributes")
                        .with_mtime(Some(0))
                        .with_attributes(0x1_0000_0020)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();

        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].name, b"wide-attrs.txt");
        assert_eq!(extracted[0].file_attr, 0x1_0000_0020);
    }

    #[test]
    fn direct_writer_creates_rar15_compressed_archive() {
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"text.txt",
                data: b"facade compressed facade compressed facade compressed\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar15),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar15To40);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade compressed facade compressed facade compressed\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar29_compressed_archive_with_default_auto_policy() {
        let payload =
            b"facade rar29 default auto text alpha beta gamma alpha beta gamma\n".repeat(256);
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar29-default-auto.txt",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar29),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        // The byte is the level that was asked for, and nothing here asked for
        // one, so it is the default 0x33. Which engine answered is signalled in
        // the stream, which is why the round trip below is what proves PPMd
        // read back. WinRAR stamps 0x34 on the PPMd archive it writes at -m4.
        assert_eq!(raw.files().next().unwrap().method, 0x33);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_e8_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar29 e8 filter payload\n".repeat(12);
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-e8.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::E8,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_auto_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar29 auto filter payload\n".repeat(12);
        let bytes = rar15_40::write_rar29_compressed_archive_with_filter_policy(
            &[rar15_40::FileEntry {
                name: b"rar29-auto.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar29),
            rar15_40::FilterPolicy::Auto,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_ppmd_compressed_archive() {
        let payload = b"facade rar29 ppmd text payload alpha beta gamma\n".repeat(64);
        let bytes = rar15_40::write_rar29_compressed_archive_with_filter_policy(
            &[rar15_40::FileEntry {
                name: b"rar29-ppmd.txt",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar29).with_method(rar15_40::Rar29Method::Ppmd),
            rar15_40::FilterPolicy::None,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        // Forcing PPMd does not change the level, so this is still the default
        // 0x33; extracting it is what shows PPMd was used.
        assert_eq!(file.method, 0x33);
        assert_eq!(collect_extract(&archive, None).unwrap()[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_segmented_e8_filtered_compressed_archive() {
        let mut payload = b"facade unfiltered prefix before x86 segment ".to_vec();
        let filter_start = payload.len();
        payload.extend_from_slice(b"\xe8\0\0\0\0facade segmented e8 filter payload\n");
        let filter_end = payload.len();
        payload.extend_from_slice(b"facade unfiltered suffix after x86 segment\n");
        let bytes = write_rar29_filter_range(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-segmented-e8.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::E8,
            filter_start..filter_end,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_solid_e8_filtered_compressed_archive() {
        let first = b"\xe8\0\0\0\0facade rar29 solid e8 first payload\n".repeat(12);
        let second = b"\xe8\0\0\0\0facade rar29 solid e8 second payload\n".repeat(12);
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let bytes = write_rar29_filter(
            rar15_options_with_features(ArchiveVersion::Rar29, features),
            &[
                rar15_40::FileEntry {
                    name: b"rar29-solid-e8-first.bin",
                    data: &first,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_40::FileEntry {
                    name: b"rar29-solid-e8-second.bin",
                    data: &second,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
            ],
            rar15_40::FilterKind::E8,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let files: Vec<_> = raw.files().collect();
        assert!(raw.main.is_solid());
        assert!(!files[0].is_solid());
        assert!(files[1].is_solid());
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar29_encrypted_e8_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar29 encrypted e8 payload\n".repeat(12);
        let features = FeatureSet::store_only();
        let bytes = write_rar29_filter(
            rar15_options_with_features(ArchiveVersion::Rar29, features),
            &[rar15_40::FileEntry {
                name: b"rar29-encrypted-e8.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_40::FilterKind::E8,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert!(file.is_encrypted());
        assert!(file.salt.is_some());
        assert!(matches!(
            collect_extract(&archive, Some(b"wrong")),
            Err(Error::WrongPasswordOrCorruptData)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_header_encrypted_e8_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar30 header encrypted e8 payload\n".repeat(12);
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = write_rar29_filter(
            rar15_options_with_features(ArchiveVersion::Rar30, features),
            &[rar15_40::FileEntry {
                name: b"rar30-header-encrypted-e8.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_40::FilterKind::E8,
        )
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(raw.main.has_encrypted_headers());
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_e8e9_filtered_compressed_archive() {
        let payload = b"\xe9\0\0\0\0facade rar29 e8e9 filter payload\n".repeat(12);
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-e8e9.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::E8E9,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_delta_filtered_compressed_archive() {
        let payload: Vec<u8> = (0..384).map(|index| (index * 19 + 5) as u8).collect();
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-delta.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Delta { channels: 3 },
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_segmented_delta_filtered_compressed_archive() {
        let mut payload = b"facade unfiltered prefix before delta segment ".to_vec();
        let filter_start = payload.len();
        payload.extend((0..384).map(|index| (index * 19 + 5) as u8));
        let filter_end = payload.len();
        payload.extend_from_slice(b"facade unfiltered suffix after delta segment\n");
        let bytes = write_rar29_filter_range(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-segmented-delta.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Delta { channels: 3 },
            filter_start..filter_end,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_itanium_filtered_compressed_archive() {
        let mut payload = vec![0u8; 48];
        payload[16] = 22;
        payload[21] = 20;
        payload.extend_from_slice(b"facade rar29 itanium filter payload\n");
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-itanium.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Itanium,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_segmented_itanium_filtered_compressed_archive() {
        let mut payload = b"facade unfiltered prefix before itanium segment ".to_vec();
        let filter_start = payload.len();
        payload.extend_from_slice(&[0; 48]);
        payload[filter_start + 16] = 22;
        payload[filter_start + 21] = 20;
        payload.extend_from_slice(b"facade segmented itanium filter payload\n");
        let filter_end = payload.len();
        payload.extend_from_slice(b"facade unfiltered suffix after itanium segment\n");
        let bytes = write_rar29_filter_range(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-segmented-itanium.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Itanium,
            filter_start..filter_end,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_rgb_filtered_compressed_archive() {
        let width = 12;
        let payload: Vec<u8> = (0..96).map(|index| (index * 37 + 17) as u8).collect();
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-rgb.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Rgb { width, pos_r: 0 },
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_segmented_rgb_filtered_compressed_archive() {
        let width = 12;
        let mut payload = b"facade unfiltered prefix before rgb segment ".to_vec();
        let filter_start = payload.len();
        payload.extend((0..96).map(|index| (index * 37 + 17) as u8));
        let filter_end = payload.len();
        payload.extend_from_slice(b"facade unfiltered suffix after rgb segment\n");
        let bytes = write_rar29_filter_range(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-segmented-rgb.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Rgb { width, pos_r: 0 },
            filter_start..filter_end,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_audio_filtered_compressed_archive() {
        let payload: Vec<u8> = (0..160)
            .map(|index| (index * 11 + index / 7) as u8)
            .collect();
        let bytes = write_rar29_filter(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-audio.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Audio { channels: 2 },
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_segmented_audio_filtered_compressed_archive() {
        let mut payload = b"facade unfiltered prefix before audio segment ".to_vec();
        let filter_start = payload.len();
        payload.extend((0..160).map(|index| (index * 11 + index / 7) as u8));
        let filter_end = payload.len();
        payload.extend_from_slice(b"facade unfiltered suffix after audio segment\n");
        let bytes = write_rar29_filter_range(
            rar15_options(ArchiveVersion::Rar29),
            &[rar15_40::FileEntry {
                name: b"rar29-segmented-audio.bin",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_40::FilterKind::Audio { channels: 2 },
            filter_start..filter_end,
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar20_compressed_archive() {
        let payload = b"facade rar20 literal compressed payload\n".repeat(32);
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar20.txt",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar20),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar15To40);
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 20);
        assert_eq!(file.method, 0x33);
        assert_eq!(collect_extract(&archive, None).unwrap()[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_compressed_archive() {
        let payload = b"facade rar29 literal compressed payload\n".repeat(32);
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar29.txt",
                data: &payload,
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar29),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar15To40);
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 29);
        assert!(matches!(file.method, 0x33 | 0x35));
        assert_eq!(collect_extract(&archive, None).unwrap()[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar29_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let bytes = rar15_40::write_compressed_archive(
            &[
                rar15_40::FileEntry {
                    name: b"one.txt",
                    data: b"facade rar29 solid one alpha beta\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_40::FileEntry {
                    name: b"two.txt",
                    data: b"facade rar29 solid two alpha beta\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
            ],
            rar15_options_with_features(ArchiveVersion::Rar29, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(raw.main.is_solid());
        let files: Vec<_> = raw.files().collect();
        assert!(!files[0].is_solid());
        assert!(files[1].is_solid());
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar29 solid one alpha beta\n");
        assert_eq!(extracted[1].data, b"facade rar29 solid two alpha beta\n");
    }

    #[test]
    fn direct_writer_creates_rar20_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let first = b"facade rar20 solid shared line alpha beta gamma\n".repeat(48);
        let second = b"facade rar20 solid shared line alpha beta gamma\nsecond\n".repeat(24);
        let bytes = rar15_40::write_compressed_archive(
            &[
                rar15_40::FileEntry {
                    name: b"one.txt",
                    data: &first,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_40::FileEntry {
                    name: b"two.txt",
                    data: &second,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
            ],
            rar15_options_with_features(ArchiveVersion::Rar20, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(raw.main.is_solid());
        let files: Vec<_> = raw.files().collect();
        assert_eq!(files[0].unp_ver, 20);
        assert_eq!(files[1].unp_ver, 20);
        assert!(!files[0].is_solid());
        assert!(files[1].is_solid());
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    fn direct_writer_creates_rar15_archive_comment() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive_with_comment(
            &[rar15_40::FileEntry {
                name: b"commented.txt",
                data: b"facade commented payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar15, features),
            Some(b"facade note\n"),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let archive = archive.as_rar15_40().unwrap();
        assert_eq!(
            archive.archive_comment().unwrap().as_deref(),
            Some(&b"facade note\n"[..])
        );
        assert_eq!(
            collect_rar15_40(archive).unwrap()[0].data,
            b"facade commented payload\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar15_file_comment() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_stored_archive(
            &[rar15_40::StoredEntry {
                name: b"file-comment.txt",
                data: b"facade file comment payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: Some(b"facade file note"),
            }],
            rar15_options_with_features(ArchiveVersion::Rar15, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let archive = archive.as_rar15_40().unwrap();
        let file = archive.files().next().unwrap();
        assert_eq!(
            file.file_comment().unwrap().as_deref(),
            Some(&b"facade file note"[..])
        );
        assert_eq!(
            collect_rar15_40(archive).unwrap()[0].data,
            b"facade file comment payload\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar20_old_style_comments() {
        let archive_features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive_with_comment(
            &[rar15_40::FileEntry {
                name: b"rar20-commented.txt",
                data: b"facade rar20 archive comment payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar20, archive_features),
            Some(b"facade rar20 archive note"),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(raw.main.has_archive_comment());
        assert_eq!(
            raw.archive_comment().unwrap().as_deref(),
            Some(b"facade rar20 archive note".as_slice())
        );

        let file_features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar20-file-commented.txt",
                data: b"facade rar20 file comment payload payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: Some(b"facade rar20 file note"),
            }],
            rar15_options_with_features(ArchiveVersion::Rar20, file_features),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 20);
        assert_eq!(
            file.file_comment().unwrap().as_deref(),
            Some(b"facade rar20 file note".as_slice())
        );
    }

    #[test]
    fn direct_writer_creates_rar29_comments() {
        let archive_features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive_with_comment(
            &[rar15_40::FileEntry {
                name: b"rar29-commented.txt",
                data: b"facade rar29 archive comment payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar29, archive_features),
            Some(b"facade rar29 archive note"),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(!raw.main.has_archive_comment());
        assert_eq!(
            raw.archive_comment().unwrap().as_deref(),
            Some(b"facade rar29 archive note".as_slice())
        );

        let file_features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar29-file-commented.txt",
                data: b"facade rar29 file comment payload payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: Some(b"facade rar29 file note"),
            }],
            rar15_options_with_features(ArchiveVersion::Rar29, file_features),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 29);
        assert_eq!(
            file.file_comment().unwrap().as_deref(),
            Some(b"facade rar29 file note".as_slice())
        );
    }

    #[test]
    fn direct_writer_creates_rar30_newsub_archive_comment() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive_with_comment(
            &[rar15_40::FileEntry {
                name: b"rar30-commented.txt",
                data: b"facade rar30 NEWSUB archive comment payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar30, features),
            Some(b"facade rar30 NEWSUB note"),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(!raw.main.has_archive_comment());
        let subblock = raw.new_subs().find(|sub| sub.file.name == b"CMT").unwrap();
        assert_eq!(subblock.kind, rar15_40::NewSubKind::ArchiveComment);
        assert_eq!(subblock.file.name, b"CMT");
        assert_eq!(
            raw.archive_comment().unwrap().as_deref(),
            Some(b"facade rar30 NEWSUB note".as_slice())
        );
    }

    #[test]
    fn direct_writer_creates_rar15_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let bytes = rar15_40::write_compressed_archive(
            &[
                rar15_40::FileEntry {
                    name: b"one.txt",
                    data: b"shared facade prefix one\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_40::FileEntry {
                    name: b"two.txt",
                    data: b"shared facade prefix two\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
            ],
            rar15_options_with_features(ArchiveVersion::Rar15, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"shared facade prefix one\n");
        assert_eq!(extracted[1].data, b"shared facade prefix two\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar15_encrypted_compressed_archive() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"secret.txt",
                data: b"facade encrypted payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar15, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert!(matches!(
            collect_extract(&archive, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, b"facade encrypted payload\n");
    }

    #[test]
    fn direct_writer_creates_rar15_stored_volumes() {
        let parts = crate::volume_test_support::sized_for_payload(10, |volume_size| {
            rar15_40::write_stored_volumes(
                rar15_40::StoredEntry {
                    name: b"split.bin",
                    data: b"abcdefghijklmnopqrstuvwxyz0123456789",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_options(ArchiveVersion::Rar15),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();
        let extracted = collect_rar15_40_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split.bin");
        assert_eq!(extracted[0].data, b"abcdefghijklmnopqrstuvwxyz0123456789");
    }

    #[test]
    fn direct_writer_creates_rar20_compressed_volumes() {
        let data = b"facade rar20 split phrase alpha beta gamma\n".repeat(32);
        let parts = crate::volume_test_support::sized_for_payload(8, |volume_size| {
            rar15_40::write_compressed_volumes(
                rar15_40::FileEntry {
                    name: b"split-rar20.txt",
                    data: &data,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_options(ArchiveVersion::Rar20),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();
        let first_file = archives[0].files().next().unwrap();
        assert_eq!(first_file.unp_ver, 20);
        assert!(first_file.is_split_after());

        let extracted = collect_rar15_40_volumes(&archives, None).unwrap();
        assert_eq!(extracted[0].name, b"split-rar20.txt");
        assert_eq!(extracted[0].data, data);
    }

    #[test]
    fn direct_writer_creates_rar29_compressed_volumes() {
        let data = b"facade rar29 split phrase alpha beta gamma\n".repeat(32);
        let parts = crate::volume_test_support::sized_for_payload(8, |volume_size| {
            rar15_40::write_compressed_volumes(
                rar15_40::FileEntry {
                    name: b"split-rar29.txt",
                    data: &data,
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: None,
                    file_comment: None,
                },
                rar15_options(ArchiveVersion::Rar29),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();
        let first_file = archives[0].files().next().unwrap();
        assert_eq!(first_file.unp_ver, 29);
        assert!(first_file.is_split_after());

        let extracted = collect_rar15_40_volumes(&archives, None).unwrap();
        assert_eq!(extracted[0].name, b"split-rar29.txt");
        assert_eq!(extracted[0].data, data);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar29_encrypted_compressed_volumes() {
        let features = FeatureSet::store_only();
        let parts = crate::volume_test_support::sized_for_payload(8, |volume_size| {
            rar15_40::write_compressed_volumes(
                rar15_40::FileEntry {
                    name: b"split-rar29-secret.txt",
                    data: b"facade rar29 encrypted split facade rar29 encrypted split\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                },
                rar15_options_with_features(ArchiveVersion::Rar29, features),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();

        assert!(matches!(
            collect_rar15_40_volumes(&archives, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_rar15_40_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-rar29-secret.txt");
        assert_eq!(
            extracted[0].data,
            b"facade rar29 encrypted split facade rar29 encrypted split\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar15_encrypted_compressed_volumes() {
        let features = FeatureSet::store_only();
        let parts = crate::volume_test_support::sized_for_payload(8, |volume_size| {
            rar15_40::write_compressed_volumes(
                rar15_40::FileEntry {
                    name: b"split-secret.txt",
                    data: b"facade encrypted split facade encrypted split\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                },
                rar15_options_with_features(ArchiveVersion::Rar15, features),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();

        assert!(matches!(
            collect_rar15_40_volumes(&archives, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_rar15_40_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-secret.txt");
        assert_eq!(
            extracted[0].data,
            b"facade encrypted split facade encrypted split\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_encrypted_compressed_volumes() {
        let features = FeatureSet::store_only();
        let parts = crate::volume_test_support::sized_for_payload(8, |volume_size| {
            rar15_40::write_compressed_volumes(
                rar15_40::FileEntry {
                    name: b"split-rar30-secret.txt",
                    data: b"facade rar30 encrypted split facade rar30 encrypted split\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                },
                rar15_options_with_features(ArchiveVersion::Rar30, features),
                volume_size,
            )
        })
        .unwrap();
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse(part).unwrap())
            .collect();

        assert!(matches!(
            collect_rar15_40_volumes(&archives, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_rar15_40_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-rar30-secret.txt");
        assert_eq!(
            extracted[0].data,
            b"facade rar30 encrypted split facade rar30 encrypted split\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_header_encrypted_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let entry = rar15_40::FileEntry {
            name: b"split-rar30-header-secret.txt",
            data: b"facade rar30 header encrypted split facade rar30 header encrypted split\n",
            file_time: 0,
            file_attr: 0x20,
            host_os: 3,
            password: Some(b"password"),
            file_comment: None,
        };
        let options = rar15_options_with_features(ArchiveVersion::Rar30, features);
        let parts = crate::volume_test_support::sized_for_payload_probed(
            8,
            |volume_size| {
                let probe = rar15_40::FileEntry {
                    data: &entry.data[..1],
                    ..entry
                };
                rar15_40::write_compressed_volumes(probe, options, volume_size)
            },
            |volume_size| rar15_40::write_compressed_volumes(entry, options, volume_size),
        )
        .unwrap();
        assert!(matches!(
            rar15_40::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar15_40::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();

        let extracted = collect_rar15_40_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-rar30-header-secret.txt");
        assert_eq!(
            extracted[0].data,
            b"facade rar30 header encrypted split facade rar30 header encrypted split\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_aes_encrypted_compressed_archive() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar30-secret.txt",
                data: b"facade rar30 aes encrypted payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar30, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert!(matches!(
            collect_extract(&archive, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, b"facade rar30 aes encrypted payload\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar29_aes_encrypted_compressed_archive() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar29-secret.txt",
                data: b"facade rar29 aes encrypted payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar29, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 29);
        assert!(file.is_encrypted());
        assert!(file.salt.is_some());
        assert!(matches!(
            collect_extract(&archive, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, b"facade rar29 aes encrypted payload\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar20_encrypted_compressed_archive() {
        let features = FeatureSet::store_only();
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar20-secret.txt",
                data: b"facade rar20 encrypted payload payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar20, features),
        )
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar15_40().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.unp_ver, 20);
        assert!(file.is_encrypted());
        assert!(matches!(
            collect_extract(&archive, None),
            Err(Error::NeedPassword)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar20 encrypted payload payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_header_encrypted_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar15_40::write_compressed_archive(
            &[rar15_40::FileEntry {
                name: b"rar30-header-secret.txt",
                data: b"facade rar30 header encrypted payload\n",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: Some(b"password"),
                file_comment: None,
            }],
            rar15_options_with_features(ArchiveVersion::Rar30, features),
        )
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar15_40().unwrap();
        assert!(raw.main.has_encrypted_headers());
        assert_eq!(raw.files().next().unwrap().name, b"rar30-header-secret.txt");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar30 header encrypted payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar30_solid_header_encrypted_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        features.solid = true;
        let bytes = rar15_40::write_compressed_archive(
            &[
                rar15_40::FileEntry {
                    name: b"solid-header-one.txt",
                    data: b"facade solid header encrypted one one one\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                },
                rar15_40::FileEntry {
                    name: b"solid-header-two.txt",
                    data: b"facade solid header encrypted two two two\n",
                    file_time: 0,
                    file_attr: 0x20,
                    host_os: 3,
                    password: Some(b"password"),
                    file_comment: None,
                },
            ],
            rar15_options_with_features(ArchiveVersion::Rar30, features),
        )
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade solid header encrypted one one one\n"
        );
        assert_eq!(
            extracted[1].data,
            b"facade solid header encrypted two two two\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar50_stored_archive() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries(
                    [
                        rar50_entry(b"rar5-store.txt", b"facade rar5 stored payload\n")
                            .with_mtime(Some(0))
                            .with_attributes(0x20)
                            .with_host_os(3),
                    ]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar50Plus);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 stored payload\n");
    }

    #[test]
    fn direct_writer_creates_rar50_compressed_archive() {
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50))
            .entries(
                [rar50_entry(
                    b"rar5-compressed.txt",
                    b"facade rar5 compressed payload\nfacade rar5 compressed payload\n",
                )
                .with_mtime(Some(0))
                .with_attributes(0x20)
                .with_host_os(3)]
                .to_vec(),
            )
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let file = raw.files().next().unwrap();
        assert_eq!(file.decoded_compression_info().unwrap().method, 3);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 compressed payload\nfacade rar5 compressed payload\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar50_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let first = b"facade rar50 solid shared phrase alpha beta gamma\n".repeat(16);
        let second = b"facade rar50 solid shared phrase alpha beta gamma\nsecond\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-solid-one.txt", &first)
                            .with_mtime(Some(0))
                            .with_attributes(0x20)
                            .with_host_os(3),
                        rar50_entry(b"rar5-solid-two.txt", &second)
                            .with_mtime(Some(0))
                            .with_attributes(0x20)
                            .with_host_os(3),
                    ]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let files: Vec<_> = raw.files().collect();
        assert!(raw.main.is_solid());
        assert!(!files[0].decoded_compression_info().unwrap().solid);
        assert!(files[1].decoded_compression_info().unwrap().solid);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    fn direct_writer_creates_rar50_delta_filtered_compressed_archive() {
        let payload: Vec<u8> = (0..180)
            .map(|index| (index * 11 + index / 5) as u8)
            .collect();
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50))
            .entries(
                [rar50_entry(b"rar5-delta-filtered.bin", &payload)
                    .with_mtime(Some(0))
                    .with_attributes(0x20)
                    .with_host_os(3)]
                .to_vec(),
            )
            .filter_policy(rar50::FilterPolicy::explicit(rar50::FilterKind::Delta {
                channels: 3,
            }))
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_e8_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar5 e8 filter payload".to_vec();
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50))
            .entries(
                [rar50_entry(b"rar5-e8-filtered.bin", &payload)
                    .with_mtime(Some(0))
                    .with_attributes(0x20)
                    .with_host_os(3)]
                .to_vec(),
            )
            .filter_policy(rar50::FilterPolicy::explicit(rar50::FilterKind::E8))
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_arm_filtered_compressed_archive() {
        let payload = [0x04, 0x00, 0x00, 0xeb, b'A', b'R', b'M', b'!'];
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50))
            .entries(
                [rar50_entry(b"rar5-arm-filtered.bin", &payload)
                    .with_mtime(Some(0))
                    .with_attributes(0x20)
                    .with_host_os(3)]
                .to_vec(),
            )
            .filter_policy(rar50::FilterPolicy::explicit(rar50::FilterKind::Arm))
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_auto_filtered_compressed_archive() {
        let payload = b"\xe8\0\0\0\0facade rar5 auto filter payload\n".repeat(16);
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50))
            .entries(
                [rar50_entry(b"rar5-auto-filtered.bin", &payload)
                    .with_mtime(Some(0))
                    .with_attributes(0x20)
                    .with_host_os(3)]
                .to_vec(),
            )
            .filter_policy(rar50::FilterPolicy::Auto)
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_stored_archive_with_comment_service() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [
                rar50_entry(b"rar5-commented.txt", b"facade rar5 comment payload\n")
                    .with_attributes(0x20)
                    .with_host_os(3),
            ]
            .to_vec(),
        )
        .archive_comment(Some(b"facade rar5 comment\n"))
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let services: Vec<_> = raw
            .services()
            .filter(|service| service.name != b"RARS")
            .collect();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, b"CMT");
        assert_eq!(
            collect_rar50_file(raw, services[0]).unwrap().data,
            b"facade rar5 comment\n"
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 comment payload\n");
    }

    #[test]
    fn direct_writer_creates_rar50_stored_file_comment_service() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entry(
                    rar50_entry(
                        b"rar5-file-commented.txt",
                        b"facade rar5 file comment payload\n",
                    )
                    .with_attributes(0x20)
                    .with_host_os(3)
                    .with_service(rar50::ServiceEntry::new(
                        b"CMT".to_vec(),
                        b"facade rar5 file comment\n".to_vec(),
                    )),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let services: Vec<_> = raw
            .services()
            .filter(|service| service.name != b"RARS")
            .collect();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, b"CMT");
        assert_eq!(
            collect_rar50_file(raw, services[0]).unwrap().data,
            b"facade rar5 file comment\n"
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 file comment payload\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_stored_file_comment_service() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entry(
            rar50_entry(
                b"rar5-encrypted-file-commented.txt",
                b"facade encrypted rar5 file comment payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())
            .with_service(
                rar50::ServiceEntry::new(
                    b"CMT".to_vec(),
                    b"facade encrypted rar5 file comment\n".to_vec(),
                )
                .with_password(b"password".to_vec()),
            ),
        )
        .finish()
        .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let service = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(service.data, b"facade encrypted rar5 file comment\n");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade encrypted rar5 file comment payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_stored_file_comment_service() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entry(
            rar50_entry(
                b"rar5-header-file-commented.txt",
                b"facade header encrypted rar5 file comment payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())
            .with_service(
                rar50::ServiceEntry::new(
                    b"CMT".to_vec(),
                    b"facade header encrypted rar5 file comment\n".to_vec(),
                )
                .with_password(b"password".to_vec()),
            ),
        )
        .finish()
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let service = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(service.data, b"facade header encrypted rar5 file comment\n");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade header encrypted rar5 file comment payload\n"
        );
    }

    #[test]
    fn direct_writer_creates_rar50_stored_archive_with_quick_open_service() {
        let mut features = FeatureSet::store_only();
        features.quick_open = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [
                rar50_entry(b"rar5-qo.txt", b"facade rar5 quick-open payload\n")
                    .with_attributes(0x20)
                    .with_host_os(3),
            ]
            .to_vec(),
        )
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.locator().unwrap().quick_open_offset.unwrap() > 0);
        let services: Vec<_> = raw
            .services()
            .filter(|service| service.name != b"RARS")
            .collect();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, b"QO");
        assert!(!collect_rar50_file(raw, services[0])
            .unwrap()
            .data
            .is_empty());
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 quick-open payload\n");
    }

    #[test]
    fn rar50_quick_open_wrapper_checksums_the_block_size_vint() {
        // The wrapper is CRC32 || BlockSize || body and the checksum covers
        // BlockSize too, which is easy to miss because the length is written
        // after the checksum it belongs to. Checksumming the body alone is
        // invisible from inside rars: nothing here reads a quick-open index
        // back, and a reference reader that rejects the wrapper just walks the
        // block chain instead and calls the archive fine.
        let mut features = FeatureSet::store_only();
        features.quick_open = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [
                rar50_entry(b"a.txt", b"one\n").with_host_os(3),
                rar50_entry(b"b.txt", b"two\n").with_host_os(3),
            ]
            .to_vec(),
        )
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"QO");
        let payload = collect_rar50_file(raw, service).unwrap().data;

        let mut pos = 0usize;
        let mut wrappers = 0usize;
        while pos + 4 < payload.len() {
            let stored = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
            let (block_size, size_len) = {
                let (mut value, mut shift, mut len) = (0u64, 0u32, 0usize);
                loop {
                    let byte = payload[pos + 4 + len];
                    value |= u64::from(byte & 0x7f) << shift;
                    shift += 7;
                    len += 1;
                    if byte & 0x80 == 0 {
                        break (value, len);
                    }
                }
            };
            let framed_start = pos + 4;
            let framed_end = framed_start + size_len + block_size as usize;
            let framed = &payload[framed_start..framed_end];

            assert_eq!(
                crate::crc32::crc32(framed),
                stored,
                "wrapper {wrappers}: checksum must span the BlockSize vint and the body"
            );
            assert_ne!(
                crate::crc32::crc32(&framed[size_len..]),
                stored,
                "wrapper {wrappers}: checksum must not be over the body alone"
            );

            pos = framed_end;
            wrappers += 1;
        }
        assert_eq!(wrappers, 2);
    }

    #[test]
    fn direct_writer_creates_rar50_stored_archive_with_file_services() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entry(
                    rar50_entry(b"rar5-services.txt", b"facade rar5 service payload\n")
                        .with_attributes(0x20)
                        .with_host_os(3)
                        .with_service(rar50::ServiceEntry::new(
                            b"ACL".to_vec(),
                            b"facade acl".to_vec(),
                        ))
                        .with_service(rar50::ServiceEntry::new(
                            b"STM".to_vec(),
                            b"facade stream".to_vec(),
                        )),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let services: Vec<_> = raw
            .services()
            .filter(|service| service.name != b"RARS")
            .collect();
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].name, b"ACL");
        assert_eq!(services[1].name, b"STM");
        assert_eq!(
            collect_rar50_file(raw, services[0]).unwrap().data,
            b"facade acl"
        );
        assert_eq!(
            collect_rar50_file(raw, services[1]).unwrap().data,
            b"facade stream"
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 service payload\n");
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_stored_archive_with_recovery_service() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [
                rar50_entry(b"rar5-recovery.txt", b"facade rar5 recovery payload\n")
                    .with_attributes(0x20)
                    .with_host_os(3),
            ]
            .to_vec(),
        )
        .recovery_percent(Some(9))
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        let recovery = service.recovery_record().unwrap().unwrap();
        assert_eq!(recovery.percent, 9);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 recovery payload\n");
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_repairs_rar50_inline_recovery_damage() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 repair payload\n".repeat(64);
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(b"rar5-repair.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)]
            .to_vec(),
        )
        .recovery_percent(Some(20))
        .finish()
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let data_range = archive
            .as_rar50()
            .unwrap()
            .files()
            .next()
            .unwrap()
            .block
            .data_range
            .clone();
        let mut damaged = bytes.clone();
        damaged[data_range.start + 4..data_range.start + 80].fill(0xa5);
        let damaged_archive = ArchiveReader::read(&damaged).unwrap();
        assert!(collect_extract(&damaged_archive, None).is_err());

        let mut repaired = Vec::new();
        damaged_archive.repair_recovery_to(&mut repaired).unwrap();

        assert_eq!(repaired, bytes);
        let repaired_archive = ArchiveReader::read(&repaired).unwrap();
        assert_eq!(
            collect_extract(&repaired_archive, None).unwrap()[0].data,
            payload
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_reports_rar13_family_for_unsupported_recovery_repair() {
        let bytes = rar13::write_stored_archive(
            &[rar13::StoredEntry {
                name: b"old.txt",
                data: b"old rar payload",
                file_time: 0,
                file_attr: 0x20,
                password: None,
                file_comment: None,
            }],
            rar13_options(ArchiveVersion::Rar13),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let mut repaired = Vec::new();
        let err = archive.repair_recovery_to(&mut repaired).unwrap_err();

        assert_eq!(
            err,
            Error::UnsupportedFamilyFeature {
                family: ArchiveFamily::Rar13,
                feature: "recovery repair for RAR 1.3/1.4 archives"
            }
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_repairs_rar15_40_recovery_as_full_archive_bytes() {
        let bytes = std::fs::read(rar15_40_fixture("rar250_protect_head_rr5.rar")).unwrap();
        let mut damaged = bytes.clone();
        damaged[512 + 16..512 + 80].fill(0xa5);
        let damaged_archive = ArchiveReader::read(&damaged).unwrap();
        assert!(collect_extract(&damaged_archive, None).is_err());

        let mut repaired = Vec::new();
        damaged_archive.repair_recovery_to(&mut repaired).unwrap();

        assert_eq!(repaired, bytes);
        let repaired_archive = ArchiveReader::read(&repaired).unwrap();
        assert_eq!(
            collect_extract(&repaired_archive, None).unwrap()[0].name,
            b"BIG.BIN"
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_repairs_rar3_newsub_recovery_as_full_archive_bytes() {
        let bytes = std::fs::read(rar15_40_fixture("rar300/with_recovery_rar300.rar")).unwrap();
        let mut damaged = bytes.clone();
        damaged[512 + 16..512 + 80].fill(0xa5);
        let damaged_archive = ArchiveReader::read(&damaged).unwrap();
        assert!(collect_extract(&damaged_archive, None).is_err());

        let mut repaired = Vec::new();
        damaged_archive.repair_recovery_to(&mut repaired).unwrap();

        assert_eq!(repaired, bytes);
        let repaired_archive = ArchiveReader::read(&repaired).unwrap();
        assert_eq!(
            collect_extract(&repaired_archive, None).unwrap()[0].name,
            b"bigtext_64k.bin"
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_compressed_archive_with_recovery_service() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 compressed recovery payload repeated repeated\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [rar50_entry(b"rar5-compressed-recovery.txt", &payload)
                        .with_attributes(0x20)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .recovery_percent(Some(9))
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        assert_eq!(service.recovery_record().unwrap().unwrap().percent, 9);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar70_stored_archive_with_metadata() {
        let bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar70).with_compression_level(0))
                .entries(
                    [
                        rar50_entry(b"rar7-metadata.txt", b"facade rar7 metadata payload\n")
                            .with_attributes(0x20)
                            .with_host_os(3),
                    ]
                    .to_vec(),
                )
                .archive_metadata(Some(rar50::ArchiveMetadataEntry {
                    name: Some(b"facade-metadata.rar"),
                    creation_time: Some(0x01dcd60e_662d7a32),
                }))
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, b"facade rar7 metadata payload\n");
    }

    #[test]
    fn direct_writer_creates_rar70_compressed_archive_with_metadata() {
        let payload = b"facade rar7 compressed metadata payload repeated\n".repeat(8);
        let bytes = rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar70))
            .entries(
                [rar50_entry(b"rar7-compressed-metadata.txt", &payload)
                    .with_attributes(0x20)
                    .with_host_os(3)]
                .to_vec(),
            )
            .archive_metadata(Some(rar50::ArchiveMetadataEntry {
                name: Some(b"facade-compressed-metadata.rar"),
                creation_time: Some(0x01dcd60e_662d7a32),
            }))
            .finish()
            .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-compressed-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_compressed_archive_with_comment() {
        let payload = b"facade rar5 compressed archive comment payload repeated\n".repeat(8);
        let features = FeatureSet::store_only();
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [rar50_entry(b"rar5-compressed-comment.txt", &payload)
                        .with_attributes(0x20)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .archive_comment(Some(b"facade compressed comment\n"))
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let comment = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comment.data, b"facade compressed comment\n");
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar70_encrypted_stored_archive_with_metadata() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar70, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar7-encrypted-metadata.txt",
                b"facade rar7 encrypted metadata payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .archive_metadata(Some(rar50::ArchiveMetadataEntry {
            name: Some(b"facade-encrypted-metadata.rar"),
            creation_time: Some(0x01dcd60e_662d7a32),
        }))
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-encrypted-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar7 encrypted metadata payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar70_encrypted_compressed_archive_with_metadata() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar7 encrypted compressed metadata payload repeated\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar70, features))
                .entries(
                    [
                        rar50_entry(b"rar7-encrypted-compressed-metadata.txt", &payload)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .archive_metadata(Some(rar50::ArchiveMetadataEntry {
                    name: Some(b"facade-encrypted-compressed-metadata.rar"),
                    creation_time: Some(0x01dcd60e_662d7a32),
                }))
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-encrypted-compressed-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar70_header_encrypted_stored_archive_with_metadata() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar70, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar7-header-metadata.txt",
                b"facade rar7 header encrypted metadata payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .archive_metadata(Some(rar50::ArchiveMetadataEntry {
            name: Some(b"facade-header-metadata.rar"),
            creation_time: Some(0x01dcd60e_662d7a32),
        }))
        .finish()
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-header-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar7 header encrypted metadata payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar70_header_encrypted_compressed_archive_with_metadata() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload =
            b"facade rar7 header encrypted compressed metadata payload repeated\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar70, features))
                .entries(
                    [
                        rar50_entry(b"rar7-header-compressed-metadata.txt", &payload)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .archive_metadata(Some(rar50::ArchiveMetadataEntry {
                    name: Some(b"facade-header-compressed-metadata.rar"),
                    creation_time: Some(0x01dcd60e_662d7a32),
                }))
                .finish()
                .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let metadata = archive.as_rar50().unwrap().main.archive_metadata().unwrap();
        assert_eq!(
            metadata.name.as_deref(),
            Some(b"facade-header-compressed-metadata.rar".as_slice())
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_stored_archive() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-secret.txt",
                b"facade rar5 encrypted stored payload\n",
            )
            .with_mtime(Some(0))
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .finish()
        .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        assert!(matches!(
            collect_extract(&archive, None),
            Err(Error::AtEntry { source, .. }) if matches!(*source, Error::NeedPassword)
        ));
        assert!(matches!(
            collect_extract(&archive, Some(b"wrong")),
            Err(Error::AtEntry { source, .. })
                if matches!(*source, Error::WrongPasswordOrCorruptData)
        ));
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 encrypted stored payload\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_compressed_archive() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted compressed\n".repeat(16);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [rar50_entry(b"rar5-secret-compressed.txt", &payload)
                        .with_attributes(0x20)
                        .with_host_os(3)
                        .with_password(b"password".to_vec())]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let file = raw.files().next().unwrap();
        assert!(file.encrypted);
        assert_eq!(file.decoded_compression_info().unwrap().method, 3);
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let first = b"facade rar50 encrypted solid shared phrase alpha beta gamma\n".repeat(12);
        let second =
            b"facade rar50 encrypted solid shared phrase alpha beta gamma\nsecond\n".repeat(6);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-encrypted-solid-one.txt", &first)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                        rar50_entry(b"rar5-encrypted-solid-two.txt", &second)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar50().unwrap();
        let files: Vec<_> = raw.files().collect();
        assert!(raw.main.is_solid());
        assert!(files.iter().all(|file| file.encrypted));
        assert!(!files[0].decoded_compression_info().unwrap().solid);
        assert!(files[1].decoded_compression_info().unwrap().solid);
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
            .entries([rar50_entry(b"rar5-header-secret-compressed.txt", b"facade rar5 header encrypted compressed\nfacade rar5 header encrypted compressed\n").with_attributes(0x20).with_host_os(3).with_password(b"password".to_vec())].to_vec())
            .finish()
            .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let file = raw.files().next().unwrap();
        assert!(file.encrypted);
        assert_eq!(file.decoded_compression_info().unwrap().method, 3);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 header encrypted compressed\nfacade rar5 header encrypted compressed\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_solid_compressed_archive() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        features.solid = true;
        let first =
            b"facade rar50 header encrypted solid shared phrase alpha beta gamma\n".repeat(12);
        let second =
            b"facade rar50 header encrypted solid shared phrase alpha beta gamma\nsecond\n"
                .repeat(6);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-header-solid-one.txt", &first)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                        rar50_entry(b"rar5-header-solid-two.txt", &second)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .finish()
                .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let files: Vec<_> = raw.files().collect();
        assert!(raw.main.is_solid());
        assert!(files.iter().all(|file| file.encrypted));
        assert!(!files[0].decoded_compression_info().unwrap().solid);
        assert!(files[1].decoded_compression_info().unwrap().solid);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_stored_archive_with_comment() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-secret.txt",
                b"facade rar5 encrypted stored payload\n",
            )
            .with_mtime(Some(0))
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .encrypted_archive_comment(b"facade encrypted comment\n", b"password")
        .finish()
        .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let comment = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comment.data, b"facade encrypted comment\n");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, b"facade rar5 encrypted stored payload\n");
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_compressed_archive_with_comment() {
        let payload = b"facade rar5 encrypted compressed comment payload\n".repeat(8);
        let features = FeatureSet::store_only();
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-encrypted-compressed-comment.txt", &payload)
                            .with_mtime(Some(0))
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .encrypted_archive_comment(b"facade encrypted compressed comment\n", b"password")
                .finish()
                .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let comment = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comment.data, b"facade encrypted compressed comment\n");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_stored_archive() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-header-secret.txt",
                b"facade rar5 header encrypted stored payload\n",
            )
            .with_mtime(Some(0))
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .finish()
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        assert!(matches!(
            ArchiveReader::read_with_options(&bytes, ArchiveReadOptions::with_password(b"wrong")),
            Err(Error::WrongPasswordOrCorruptData)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 header encrypted stored payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_stored_archive_with_comment() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-header-comment-secret.txt",
                b"facade rar5 header encrypted comment payload\n",
            )
            .with_mtime(Some(0))
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .encrypted_archive_comment(b"facade header encrypted comment\n", b"password")
        .finish()
        .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let comment = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comment.data, b"facade header encrypted comment\n");
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 header encrypted comment payload\n"
        );
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_compressed_archive_with_comment() {
        let payload = b"facade rar5 header encrypted compressed comment payload\n".repeat(8);
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-header-compressed-comment-secret.txt", &payload)
                            .with_mtime(Some(0))
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .encrypted_archive_comment(
                    b"facade header encrypted compressed comment\n",
                    b"password",
                )
                .finish()
                .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        let comment = collect_rar50_file(
            raw,
            raw.services()
                .find(|service| service.name != b"RARS")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            comment.data,
            b"facade header encrypted compressed comment\n"
        );
        let extracted = collect_extract(&archive, Some(b"password")).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "recovery")]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_stored_archive_with_recovery() {
        let features = FeatureSet::store_only();
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-encrypted-recovery.txt",
                b"facade rar5 encrypted recovery payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .recovery_percent(Some(6))
        .finish()
        .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        assert_eq!(service.recovery_record().unwrap().unwrap().percent, 6);
        let recovery_data = collect_rar50_file(raw, service).unwrap().data;
        assert!(recovery_data.starts_with(b"{RB}"));
        assert_eq!(
            u32::from_le_bytes(recovery_data[0x0c..0x10].try_into().unwrap()) as usize,
            recovery_data.len()
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 encrypted recovery payload\n"
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_compressed_archive_with_recovery() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted compressed recovery payload repeated\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-encrypted-compressed-recovery.txt", &payload)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .recovery_percent(Some(6))
                .finish()
                .unwrap();

        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        assert_eq!(service.recovery_record().unwrap().unwrap().percent, 6);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "recovery")]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_stored_archive_with_recovery() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let bytes = rar50::Rar50Writer::new(
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
        )
        .entries(
            [rar50_entry(
                b"rar5-header-recovery.txt",
                b"facade rar5 header encrypted recovery payload\n",
            )
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())]
            .to_vec(),
        )
        .recovery_percent(Some(4))
        .finish()
        .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        assert!(!service.encrypted);
        assert_eq!(service.recovery_record().unwrap().unwrap().percent, 4);
        let recovery_data = collect_rar50_file(raw, service).unwrap().data;
        assert!(recovery_data.starts_with(b"{RB}"));
        assert_eq!(
            u32::from_le_bytes(recovery_data[0x0c..0x10].try_into().unwrap()) as usize,
            recovery_data.len()
        );
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(
            extracted[0].data,
            b"facade rar5 header encrypted recovery payload\n"
        );
    }

    #[test]
    #[cfg(feature = "recovery")]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_compressed_archive_with_recovery() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload =
            b"facade rar5 header encrypted compressed recovery payload repeated\n".repeat(8);
        let bytes =
            rar50::Rar50Writer::new(rar50_options_with_features(ArchiveVersion::Rar50, features))
                .entries(
                    [
                        rar50_entry(b"rar5-header-compressed-recovery.txt", &payload)
                            .with_attributes(0x20)
                            .with_host_os(3)
                            .with_password(b"password".to_vec()),
                    ]
                    .to_vec(),
                )
                .recovery_percent(Some(4))
                .finish()
                .unwrap();

        assert!(matches!(
            ArchiveReader::read(&bytes),
            Err(Error::NeedPassword)
        ));
        let archive = ArchiveReader::read_with_options(
            &bytes,
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap();
        let raw = archive.as_rar50().unwrap();
        assert!(raw.main.has_recovery_record());
        let service = raw
            .services()
            .find(|service| service.name != b"RARS")
            .unwrap();
        assert_eq!(service.name, b"RR");
        assert!(!service.encrypted);
        assert_eq!(service.recovery_record().unwrap().unwrap().percent, 4);
        let extracted = collect_extract(&archive, None).unwrap();
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_stored_volumes() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-secret50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec())],
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
            16,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-secret50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_encrypted_stored_volumes_with_recovery() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted recovery split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-secret50-rr.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec())],
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
            16,
            Some(8),
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-secret50-rr.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_header_encrypted_stored_volumes_with_recovery() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload = b"facade rar5 header encrypted recovery split payload\n".repeat(4);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-header-secret50-rr.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec())],
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
            16,
            Some(8),
        );
        assert!(matches!(
            rar50::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-header-secret50-rr.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_stored_volumes() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload = b"facade rar5 header encrypted split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-header-secret50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec())],
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
            16,
            None,
        );
        assert!(matches!(
            rar50::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-header-secret50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_compressed_volumes() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted compressed split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-secret-compressed50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec())],
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-secret-compressed50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_encrypted_compressed_volumes_with_recovery() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 encrypted compressed recovery split payload\n".repeat(12);
        let entries = [rar50_entry(b"split-secret-compressed50-rr.txt", &payload)
            .with_attributes(0x20)
            .with_host_os(3)
            .with_password(b"password".to_vec())];
        let parts = write_rar50_volume_set(
            &entries,
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            Some(8),
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-secret-compressed50-rr.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_header_encrypted_compressed_volumes_with_recovery() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload =
            b"facade rar5 header encrypted compressed recovery split payload\n".repeat(12);
        let entries = [
            rar50_entry(b"split-header-secret-compressed50-rr.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)
                .with_password(b"password".to_vec()),
        ];
        let parts = write_rar50_volume_set(
            &entries,
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            Some(8),
        );
        assert!(matches!(
            rar50::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(
            extracted[0].name,
            b"split-header-secret-compressed50-rr.txt"
        );
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_encrypted_solid_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let payload = b"facade rar5 encrypted solid compressed split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[
                rar50_entry(b"split-solid-secret-compressed50.txt", &payload)
                    .with_attributes(0x20)
                    .with_host_os(3)
                    .with_password(b"password".to_vec()),
            ],
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        assert!(archives.iter().all(|archive| archive.main.is_solid()));

        let extracted = collect_rar50_volumes(&archives, Some(b"password")).unwrap();
        assert_eq!(extracted[0].name, b"split-solid-secret-compressed50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        let payload: Vec<u8> = (0..512).map(|index| (index * 37 + 11) as u8).collect();
        let parts = write_rar50_volume_set(
            &[
                rar50_entry(b"split-header-secret-compressed50.txt", &payload)
                    .with_attributes(0x20)
                    .with_host_os(3)
                    .with_password(b"password".to_vec()),
            ],
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            64,
            None,
        );
        assert!(matches!(
            rar50::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();

        let extracted = collect_rar50_volumes(&archives, None).unwrap();
        assert_eq!(extracted[0].name, b"split-header-secret-compressed50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "encryption")]
    fn direct_writer_creates_rar50_header_encrypted_solid_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.header_encryption = true;
        features.solid = true;
        let payload = b"facade rar5 header encrypted solid compressed split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[
                rar50_entry(b"split-header-solid-secret-compressed50.txt", &payload)
                    .with_attributes(0x20)
                    .with_host_os(3)
                    .with_password(b"password".to_vec()),
            ],
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            None,
        );
        assert!(matches!(
            rar50::Archive::parse(&parts[0]),
            Err(Error::NeedPassword)
        ));
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse_with_password(part, Some(b"password")).unwrap())
            .collect();
        assert!(archives.iter().all(|archive| archive.main.is_solid()));

        let extracted = collect_rar50_volumes(&archives, None).unwrap();
        assert_eq!(
            extracted[0].name,
            b"split-header-solid-secret-compressed50.txt"
        );
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_stored_volumes() {
        let payload = b"facade rar5 stored split payload\n".repeat(20);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)],
            rar50_options(ArchiveVersion::Rar50).with_compression_level(0),
            80,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_stored_volumes_with_recovery() {
        let features = FeatureSet::store_only();
        let payload = b"facade rar5 stored recovery split payload\n".repeat(20);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split50-rr.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)],
            rar50_options_with_features(ArchiveVersion::Rar50, features).with_compression_level(0),
            80,
            Some(8),
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split50-rr.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_compressed_volumes() {
        let payload: Vec<u8> = (0..512).map(|index| (index * 53 + 17) as u8).collect();
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-compressed50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)],
            rar50_options(ArchiveVersion::Rar50),
            64,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split-compressed50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn direct_writer_creates_rar50_compressed_volumes_with_recovery() {
        let features = FeatureSet::store_only();
        let payload: Vec<u8> = (0..512).map(|index| (index * 53 + 17) as u8).collect();
        let entries = [rar50_entry(b"split-compressed50-rr.txt", &payload)
            .with_attributes(0x20)
            .with_host_os(3)];
        let parts = write_rar50_volume_set(
            &entries,
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            64,
            Some(8),
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        assert_rar50_volume_recovery_records(&archives, 8);
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split-compressed50-rr.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_solid_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let payload = b"facade rar5 solid compressed split payload\n".repeat(12);
        let parts = write_rar50_volume_set(
            &[rar50_entry(b"split-solid-compressed50.txt", &payload)
                .with_attributes(0x20)
                .with_host_os(3)],
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            32,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        assert!(archives.iter().all(|archive| archive.main.is_solid()));
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"split-solid-compressed50.txt");
        assert_eq!(extracted[0].data, payload);
    }

    #[test]
    fn direct_writer_creates_rar50_multi_file_solid_compressed_volumes() {
        let mut features = FeatureSet::store_only();
        features.solid = true;
        let mut first = b"facade rar5 multi-file solid split shared phrase\n"
            .repeat(8)
            .to_vec();
        first.extend_from_slice(&deterministic_noise(2048));
        let mut second = b"facade rar5 multi-file solid split shared phrase\nsecond\n"
            .repeat(8)
            .to_vec();
        second.extend_from_slice(&deterministic_noise(2048));
        let entries = [
            rar50_entry(b"solid-volume-one.txt", &first)
                .with_attributes(0x20)
                .with_host_os(3),
            rar50_entry(b"solid-volume-two.txt", &second)
                .with_attributes(0x20)
                .with_host_os(3),
        ];
        let parts = write_rar50_volume_set(
            &entries,
            rar50_options_with_features(ArchiveVersion::Rar50, features),
            512,
            None,
        );
        let archives: Vec<_> = parts
            .iter()
            .map(|part| rar50::Archive::parse(part).unwrap())
            .collect();
        assert!(archives.iter().all(|archive| archive.main.is_solid()));
        let extracted = collect_rar50_volumes(&archives, None).unwrap();

        assert_eq!(extracted[0].name, b"solid-volume-one.txt");
        assert_eq!(extracted[0].data, first);
        assert_eq!(extracted[1].name, b"solid-volume-two.txt");
        assert_eq!(extracted[1].data, second);
    }

    #[test]
    fn archive_as_rar13_returns_some_only_for_rar13_family() {
        let bytes = rar13::write_stored_archive(
            &[rar13::StoredEntry {
                name: b"old.txt",
                data: b"r13 downcast",
                file_time: 0,
                file_attr: 0x20,
                password: None,
                file_comment: None,
            }],
            rar13_options(ArchiveVersion::Rar14),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        let raw = archive.as_rar13().unwrap();
        assert_eq!(raw.entries[0].name, b"old.txt");
        assert!(archive.as_rar15_40().is_none());
        assert!(archive.as_rar50().is_none());

        // Other-family archives should refuse the rar13 downcast.
        let rar15_bytes = rar15_40::write_stored_archive(
            &[rar15_40::StoredEntry {
                name: b"mid.txt",
                data: b"r15 downcast",
                file_time: 0,
                file_attr: 0x20,
                host_os: 3,
                password: None,
                file_comment: None,
            }],
            rar15_options(ArchiveVersion::Rar15),
        )
        .unwrap();
        let rar15_archive = ArchiveReader::read(&rar15_bytes).unwrap();
        assert!(rar15_archive.as_rar13().is_none());

        let rar50_bytes =
            rar50::Rar50Writer::new(rar50_options(ArchiveVersion::Rar50).with_compression_level(0))
                .entries(
                    [rar50_entry(b"new.txt", b"r50 downcast")
                        .with_attributes(0x20)
                        .with_host_os(3)]
                    .to_vec(),
                )
                .finish()
                .unwrap();
        let rar50_archive = ArchiveReader::read(&rar50_bytes).unwrap();
        assert!(rar50_archive.as_rar13().is_none());
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_repair_recovery_returns_full_repaired_archive_bytes() {
        let bytes = std::fs::read(rar15_40_fixture("rar250_protect_head_rr5.rar")).unwrap();
        let mut damaged = bytes.clone();
        damaged[512 + 16..512 + 80].fill(0xa5);
        let damaged_archive = ArchiveReader::read(&damaged).unwrap();

        let repaired = damaged_archive.repair_recovery().unwrap();
        assert_eq!(repaired, bytes);
    }

    #[test]
    #[cfg(feature = "recovery")]
    fn archive_facade_repair_recovery_rejects_rar13_archives() {
        let bytes = rar13::write_stored_archive(
            &[rar13::StoredEntry {
                name: b"old.txt",
                data: b"old data",
                file_time: 0,
                file_attr: 0x20,
                password: None,
                file_comment: None,
            }],
            rar13_options(ArchiveVersion::Rar14),
        )
        .unwrap();
        let archive = ArchiveReader::read(&bytes).unwrap();
        assert_eq!(
            archive.repair_recovery(),
            Err(Error::UnsupportedFamilyFeature {
                family: ArchiveFamily::Rar13,
                feature: "recovery repair for RAR 1.3/1.4 archives",
            })
        );
    }

    #[test]
    fn archive_reader_read_path_dispatches_to_default_options() {
        // Existing tests cover read_path_with_options; this ensures the
        // zero-arg convenience wrapper actually delegates to it.
        let archive =
            ArchiveReader::read_path(rar15_40_fixture("rar250_protect_head_rr5.rar")).unwrap();
        assert_eq!(archive.family(), ArchiveFamily::Rar15To40);
        assert!(archive.as_rar15_40().unwrap().main.has_recovery_record());
    }

    #[test]
    fn archive_member_can_be_read_by_index() {
        let mut builder = Builder::new(ArchiveVersion::Rar50).store(true);
        builder
            .add_bytes(b"first.txt".to_vec(), b"first".to_vec(), None, None)
            .unwrap();
        builder
            .add_bytes(b"second.txt".to_vec(), b"second".to_vec(), None, None)
            .unwrap();
        let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();

        assert_eq!(archive.read_member_at(1, None).unwrap().unwrap(), b"second");
        assert_eq!(archive.read_member_at(2, None).unwrap(), None);
    }

    #[test]
    fn volume_facade_rejects_empty_and_every_mixed_family_ordering() {
        let never_open = |_: &ExtractedEntryMeta| -> Result<Box<dyn Write>> {
            panic!("invalid volume set must be rejected before opening output")
        };
        let empty = Error::InvalidHeader("volume set is empty");
        assert_eq!(volume_members(&[]).unwrap_err(), empty);
        assert_eq!(read_volume_members_at(&[], &[], None).unwrap_err(), empty);
        assert_eq!(
            extract_volumes_to(&[], None, never_open).unwrap_err(),
            empty
        );
        let cancellation = ReadCancellation::new();
        cancellation.cancel();
        assert_eq!(
            extract_volumes_to_with_options(
                &[],
                ArchiveReadOptions::new().with_cancellation(&cancellation),
                never_open,
            )
            .unwrap_err(),
            Error::Cancelled
        );

        let archives: Vec<_> = [
            ArchiveVersion::Rar13,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ]
        .into_iter()
        .map(|version| {
            let mut builder = Builder::new(version).store(true);
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()
        })
        .collect();
        for first in 0..archives.len() {
            for second in 0..archives.len() {
                if first == second {
                    continue;
                }
                let mixed = [archives[first].clone(), archives[second].clone()];
                let error = Error::InvalidHeader("mixed archive families in volume set");
                assert_eq!(volume_members(&mixed).unwrap_err(), error);
                assert_eq!(
                    extract_volumes_to(&mixed, None, never_open).unwrap_err(),
                    error
                );
            }
        }
    }

    #[test]
    fn members_report_a_crc32_where_their_format_stores_one() {
        let payload = b"payload".to_vec();
        let crc = crate::crc32::crc32(&payload);
        for (builder, expected) in [
            (Builder::new(ArchiveVersion::Rar13), None),
            (Builder::new(ArchiveVersion::Rar29), Some(crc)),
            (Builder::new(ArchiveVersion::Rar50), Some(crc)),
        ] {
            let mut builder = builder.store(true);
            builder
                .add_bytes(b"file".to_vec(), payload.clone(), None, None)
                .unwrap();
            let archive = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
            let member = archive.member_refs().next().unwrap();
            assert_eq!(member.crc32(), expected);
            assert_eq!(member.to_owned().crc32(), expected);
        }
    }

    #[test]
    fn archive_flags_and_offsets_read_alike_in_each_family() {
        for version in [
            ArchiveVersion::Rar13,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(version).store(true);
            builder
                .add_bytes(b"file".to_vec(), vec![7; 4096], None, None)
                .unwrap();
            let bytes = builder.to_bytes().unwrap();
            let archive = ArchiveReader::read(&bytes).unwrap();
            assert!(!archive.has_solid_flag(), "{version:?}");
            assert!(!archive.is_locked(), "{version:?}");
            assert!(!archive.has_encrypted_headers(), "{version:?}");
            assert!(!archive.has_recovery_record(), "{version:?}");
            let signature = archive.signature();
            assert_eq!(signature.family, archive.family());
            assert_eq!(ArchiveReader::detect(&bytes).unwrap(), signature);
            let member = archive.member_refs().next().unwrap();
            assert_eq!(
                member.packed_range().end - member.packed_range().start,
                4096
            );
            match version {
                ArchiveVersion::Rar13 => {
                    assert_eq!(member.header_offset(), None);
                    assert_eq!(archive.end_block_offset(), None);
                }
                _ => {
                    let header = member.header_offset().unwrap();
                    assert!(header > (signature.offset + signature.length) as u64);
                    assert!(header < member.packed_range().start);
                    assert!(archive.end_block_offset().unwrap() >= member.packed_range().end);
                }
            }
        }
        let fixture = |name| {
            ArchiveReader::read_path(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .join(name),
            )
            .unwrap()
        };
        assert!(fixture("rar13/SOLID.RAR").has_solid_flag());
        assert!(fixture("rar50/wild/rarfile_solid.rar").has_solid_flag());
        assert!(fixture("rar50/with_recovery.rar").has_recovery_record());
        assert!(fixture("rar15_40/rar250_protect_head_rr1.rar").has_recovery_record());
    }

    #[test]
    fn volume_index_reads_skip_directories_and_absent_indices_in_each_family() {
        for version in [
            ArchiveVersion::Rar13,
            ArchiveVersion::Rar29,
            ArchiveVersion::Rar50,
        ] {
            let mut builder = Builder::new(version).store(true);
            builder.add_directory(b"dir".to_vec(), None, None).unwrap();
            builder
                .add_bytes(b"file".to_vec(), b"payload".to_vec(), None, None)
                .unwrap();
            let archives = [ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap()];
            assert_eq!(read_volume_member_at(&archives, 0, None).unwrap(), None);
            assert_eq!(
                read_volume_member_at(&archives, 1, None).unwrap(),
                Some(b"payload".to_vec())
            );
            assert_eq!(read_volume_member_at(&archives, 2, None).unwrap(), None);
        }
    }

    #[test]
    fn has_next_volume_reads_each_family_end_block() {
        for (version, last) in [
            (ArchiveVersion::Rar13, None),
            (ArchiveVersion::Rar29, Some(false)),
            (ArchiveVersion::Rar50, Some(false)),
        ] {
            let mut builder = Builder::new(version).store(true);
            builder
                .add_bytes(b"big.bin".to_vec(), vec![7; 1000], None, None)
                .unwrap();
            let whole = ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
            assert_eq!(whole.has_next_volume(), Some(false), "{version:?}");

            let mut builder = Builder::new(version)
                .store(true)
                .volume_size(Some(64 * 1024));
            builder
                .add_bytes(b"big.bin".to_vec(), vec![7; 200_000], None, None)
                .unwrap();
            let volumes: Vec<_> = builder
                .build_volumes(None)
                .unwrap()
                .into_iter()
                .map(|part| ArchiveReader::read_owned(part).unwrap())
                .map(|volume| volume.has_next_volume())
                .collect();
            let (end, earlier) = volumes.split_last().unwrap();
            assert!(!earlier.is_empty(), "{version:?}");
            let more = last.map(|_| true);
            assert!(earlier.iter().all(|next| *next == more), "{version:?}");
            assert_eq!(*end, last, "{version:?}");
        }
    }

    #[test]
    fn volume_members_and_index_reads_fold_split_fragments() {
        let payload = vec![7; 200_000];
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .volume_size(Some(64 * 1024));
        builder
            .add_bytes(b"big.bin".to_vec(), payload.clone(), None, None)
            .unwrap();
        let archives: Vec<_> = builder
            .build_volumes(None)
            .unwrap()
            .into_iter()
            .map(|part| ArchiveReader::read_owned(part).unwrap())
            .collect();

        let members = volume_members(&archives).unwrap();
        assert_eq!(
            volume_members(&archives[1..]).unwrap_err(),
            Error::InvalidHeader("volume set starts with a continuation")
        );
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].meta.name, b"big.bin");
        assert_eq!(
            read_volume_member_at(&archives, 0, None).unwrap().unwrap(),
            payload
        );
        assert_eq!(
            read_volume_members_at(&archives, &[0, 0, usize::MAX], None).unwrap(),
            vec![Some(payload.clone()), Some(payload), None]
        );
    }

    #[cfg(feature = "encryption")]
    fn rar50_fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar50")
            .join(name)
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn read_session_derives_each_volume_set_key_once() {
        // WinRAR 7.12 salts a whole set once, so every volume shares one key.
        for stem in ["encrypted_multivol", "header_encrypted_stored_multivol"] {
            let before = derivations();
            let mut session = crate::read_session::ReadSession::new(
                ArchiveReadOptions::with_password(b"password"),
            );
            let volumes = (1..=3)
                .map(|part| {
                    session
                        .read_path(rar50_fixture(&format!("{stem}.part{part}.rar")))
                        .unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(derivations() - before, 1, "{stem}");

            let mut extracted = 0;
            extract_volumes_to(&volumes, Some(b"password"), |_| {
                extracted += 1;
                Ok(Box::new(std::io::sink()))
            })
            .unwrap();
            assert!(extracted > 0, "{stem}");
        }
    }

    #[cfg(feature = "encryption")]
    fn derivations() -> usize {
        crate::crypto::rar50::DERIVATIONS.with(std::cell::Cell::get)
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn extracting_a_set_parsed_without_its_password_derives_its_key_once() {
        let mut session = crate::read_session::ReadSession::new(ArchiveReadOptions::new());
        let volumes = (1..=4)
            .map(|part| {
                session
                    .read_path(rar50_fixture(&format!(
                        "encrypted_members_multivol.part{part}.rar"
                    )))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let before = derivations();
        let outputs = Rc::new(RefCell::new(Vec::new()));
        extract_volumes_to(&volumes, Some(b"password"), |_| {
            let output = Rc::new(RefCell::new(Vec::new()));
            outputs.borrow_mut().push(output.clone());
            Ok(Box::new(CollectWriter { data: output }))
        })
        .unwrap();
        assert_eq!(derivations() - before, 1);
        let crcs = outputs
            .borrow()
            .iter()
            .map(|output| crc32fast::hash(&output.borrow()))
            .collect::<Vec<_>>();
        assert_eq!(crcs, [0x2d62b28b, 0x9ac9e626, 0xe8045ecc, 0x64c8dbc2]);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn read_session_reports_a_wrong_password_on_every_volume() {
        for stem in ["encrypted_multivol", "header_encrypted_stored_multivol"] {
            let mut session =
                crate::read_session::ReadSession::new(ArchiveReadOptions::with_password(b"wrong"));
            for part in 1..=3 {
                let error = session
                    .read_path(rar50_fixture(&format!("{stem}.part{part}.rar")))
                    .unwrap_err();
                assert!(
                    matches!(error.root_cause(), Error::WrongPasswordOrCorruptData),
                    "{stem} part {part}: {error:?}"
                );
            }
        }
    }
}

#[cfg(all(test, feature = "encryption"))]
mod key_cache_extraction_tests {
    use super::*;
    use crate::read_session::ReadSession;
    fn archive() -> Archive {
        ArchiveReader::read_path(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/rar50/encrypted_members_multivol.part1.rar"),
        )
        .unwrap()
    }
    fn derivations() -> usize {
        crate::crypto::rar50::DERIVATIONS.with(std::cell::Cell::get)
    }
    #[test]
    fn skipping_members_does_not_derive_keys() {
        let archive = archive();
        let before = derivations();
        archive
            .extract_with_control(ArchiveReadOptions::with_password(b"password"), |_| {
                Ok(ExtractionDecision::Skip)
            })
            .unwrap();
        assert_eq!(derivations() - before, 0);
    }
    #[test]
    fn stopping_before_first_member_does_not_derive_keys() {
        let archive = archive();
        let before = derivations();
        archive
            .extract_with_control(ArchiveReadOptions::with_password(b"password"), |_| {
                Ok(ExtractionDecision::Stop)
            })
            .unwrap();
        assert_eq!(derivations() - before, 0);
    }
    #[test]
    fn cancelled_controlled_extraction_does_not_derive_keys() {
        let archive = archive();
        let token = ReadCancellation::new();
        token.cancel();
        let before = derivations();
        let error = archive
            .extract_with_control(
                ArchiveReadOptions::with_password(b"password").with_cancellation(&token),
                |_| panic!("cancelled operation called selector"),
            )
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
        assert_eq!(derivations() - before, 0);
    }
    #[cfg(feature = "write")]
    fn independent_archive() -> Archive {
        ArchiveReader::read_owned(independent_bytes()).unwrap()
    }

    #[cfg(feature = "write")]
    fn independent_bytes() -> Vec<u8> {
        let mut builder = Builder::new(ArchiveVersion::Rar50)
            .store(true)
            .password(Some(b"password".to_vec()));
        for name in [b"first".to_vec(), b"second".to_vec()] {
            builder
                .add_bytes(name, b"payload".to_vec(), None, None)
                .unwrap();
        }
        builder.to_bytes().unwrap()
    }

    #[cfg(feature = "write")]
    #[test]
    fn selection_derives_only_the_selected_members_key() {
        let archive = independent_archive();
        let before = derivations();
        archive
            .extract_with_control(ArchiveReadOptions::with_password(b"password"), |member| {
                Ok(if member.meta.name_bytes() == b"first" {
                    ExtractionDecision::Extract(Box::new(std::io::sink()))
                } else {
                    ExtractionDecision::Skip
                })
            })
            .unwrap();
        assert_eq!(derivations() - before, 1);
    }

    #[cfg(feature = "write")]
    #[test]
    fn resource_refusal_does_not_derive_keys() {
        let archive = independent_archive();
        let before = derivations();
        let error = archive
            .extract_to_with_options(
                ArchiveReadOptions::with_password(b"password").with_max_member_output_bytes(0),
                |_| panic!("refused member opened output"),
            )
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceLimit);
        assert_eq!(derivations() - before, 0);
    }

    #[cfg(feature = "write")]
    fn opened_with_password() -> Archive {
        ArchiveReader::read_owned_with_options(
            independent_bytes(),
            ArchiveReadOptions::with_password(b"password"),
        )
        .unwrap()
    }

    #[cfg(feature = "write")]
    #[test]
    fn an_archive_reuses_the_keys_it_checked_at_open() {
        let archive = opened_with_password();
        let before = derivations();
        for options in [
            ArchiveReadOptions::new().with_threads(1),
            ArchiveReadOptions::with_password(b"password").with_threads(1),
        ] {
            for _ in 0..2 {
                archive.test_with_options(options).unwrap();
                archive
                    .extract_to_parallel_buffered_with_options(options, |_| {
                        Ok(Box::new(std::io::sink()))
                    })
                    .unwrap();
            }
        }
        assert_eq!(derivations() - before, 0);
    }

    #[cfg(feature = "write")]
    #[test]
    fn a_call_password_wins_over_the_open_password() {
        let archive = opened_with_password();
        let before = derivations();
        for _ in 0..2 {
            let error = archive
                .read_member_at_with_options(0, ArchiveReadOptions::with_password(b"wrong"))
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::BadPassword);
        }
        assert_eq!(
            archive
                .read_member_at_with_options(0, ArchiveReadOptions::new())
                .unwrap()
                .unwrap(),
            b"payload"
        );
        assert_eq!(derivations() - before, 1);
    }

    #[test]
    fn a_session_continuing_a_volume_reuses_its_keys() {
        let fixture = |part| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "tests/fixtures/rar50/encrypted_multivol.part{part}.rar"
            ))
        };
        let options = ArchiveReadOptions::with_password(b"password");
        let before = derivations();
        let first = ArchiveReader::read_path_with_options(fixture(1), options).unwrap();
        let mut session = ReadSession::continuing(&first, options);
        let volumes = vec![
            first.clone(),
            session.read_path(fixture(2)).unwrap(),
            session
                .read_owned(std::fs::read(fixture(3)).unwrap())
                .unwrap(),
        ];
        extract_volumes_to(&volumes, Some(b"password"), |_| {
            Ok(Box::new(std::io::sink()))
        })
        .unwrap();
        assert_eq!(derivations() - before, 1);
    }

    #[cfg(feature = "write")]
    #[test]
    fn wrong_password_fails_before_deriving_later_members() {
        for parallel_fallback in [false, true] {
            let archive = independent_archive();
            let before = derivations();
            let options =
                ArchiveReadOptions::with_password(b"wrong").with_max_total_output_bytes(100);
            let error = if parallel_fallback {
                archive.extract_to_parallel_buffered_with_options(options, |_| {
                    Ok(Box::new(std::io::sink()))
                })
            } else {
                archive.extract_to_with_options(options, |_| Ok(Box::new(std::io::sink())))
            }
            .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::BadPassword);
            assert_eq!(derivations() - before, 1);
        }
    }
    #[test]
    fn read_session_debug_does_not_expose_password_bytes() {
        let session = ReadSession::new(ArchiveReadOptions::with_password(b"secret"));
        assert_eq!(
            format!("{session:?}"),
            "ReadSession { has_password: true, .. }"
        );
    }

    #[test]
    fn cache_distinguishes_passwords_salts_and_kdf_counts() {
        let cache = crate::key_cache::KeyCache::default();
        let before = derivations();
        let first = cache.rar50(b"password", [1; 16], 0).unwrap();
        let other_salt = cache.rar50(b"password", [2; 16], 0).unwrap();
        let other_count = cache.rar50(b"password", [1; 16], 1).unwrap();
        let other_password = cache.rar50(b"other", [1; 16], 0).unwrap();
        assert_ne!(first, other_salt);
        assert_ne!(first, other_count);
        assert_ne!(first, other_password);
        assert_eq!(first, cache.rar50(b"password", [1; 16], 0).unwrap());
        assert_eq!(other_password, cache.rar50(b"other", [1; 16], 0).unwrap());
        assert_eq!(derivations() - before, 4);
    }
}
