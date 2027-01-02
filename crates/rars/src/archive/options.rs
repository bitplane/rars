use crate::extraction_control::MemberErrorHandler;
use crate::filename::LegacyNameEncoding;
use crate::key_cache::KeyCache;
use crate::{
    ArchiveMember, ArchiveReadOptions, Error, ExtractionErrorAction, Rar50Scratch,
    ReadCancellation, ReadProgress, Result,
};
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;

/// Which of a set's volumes an [`Archive`](crate::Archive) reads when it is
/// opened from one of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum VolumeStart {
    /// The whole set. A later volume goes back to the first, if that and every
    /// volume between are beside it. Otherwise the set starts at the volume
    /// given, and a member that began before it fails with
    /// [`Error::MissingVolume`], which an
    /// [error handler](ReadOptions::on_member_error) can carry on past.
    #[default]
    Set,
    /// From the volume given on, even when earlier ones are there. A member
    /// that began before it is left out, and listed by
    /// [`Archive::incomplete_members`](crate::Archive::incomplete_members).
    Here,
    /// Only the file given. A member it holds part of is listed, and fails
    /// with [`Error::MissingVolume`] when read.
    OnlyThis,
}

/// What [`ReadOptions::on_member_error`] takes.
type OnMemberError<'a> =
    &'a (dyn Fn(&ArchiveMember, &Error) -> Result<ExtractionErrorAction> + Sync);

/// How an [`Archive`](crate::Archive) is opened and read.
///
/// Given at opening, these are the defaults for every later call, and
/// [`Archive::with`](crate::Archive::with) changes them for one. Limits are
/// unset unless said otherwise. A setter that takes an [`Option`] also takes the
/// plain value, and `None` unsets it.
///
/// Archives opened with clones of one share the keys they derive from the
/// password, which takes a while.
#[derive(Clone, Default)]
pub struct ReadOptions<'a> {
    password: Option<Cow<'a, [u8]>>,
    cancellation: Option<ReadCancellation>,
    rar50_scratch: Option<Rar50Scratch>,
    pub(super) start: VolumeStart,
    pub(super) file_name: Option<PathBuf>,
    pub(super) leave_out_incomplete: bool,
    pub(super) keys: Arc<KeyCache>,
    pub(super) progress: Option<&'a dyn ReadProgress>,
    /// The settings that own nothing. The ones above are never set here.
    read: ArchiveReadOptions<'a>,
}

impl<'a> ReadOptions<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// For encrypted headers and members.
    ///
    /// A wrong one fails opening only when the headers are encrypted.
    /// Otherwise each member it doesn't open fails as it is read, since a RAR
    /// archive can hold members with different passwords.
    pub fn password(mut self, password: impl Into<Cow<'a, [u8]>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// The most threads one call decodes on; 0 or 1 keeps it on the calling
    /// thread. Unset follows the thread pool's size. Output and errors are the
    /// same at any number. Needs the `parallel` feature.
    pub fn threads(mut self, threads: impl Into<Option<usize>>) -> Self {
        self.read.threads = threads.into();
        self
    }

    /// Reads a damaged archive for what it still holds.
    ///
    /// Header damage is read past, and a member that fails still gets every
    /// byte decoded before its error. Members that a missing volume cuts are
    /// left out, and listed by
    /// [`Archive::incomplete_members`](crate::Archive::incomplete_members).
    /// The other members of a solid set whose start is missing are decoded
    /// without the history they need, rather than refused.
    ///
    /// What it does for headers and missing volumes is settled when the archive
    /// is opened. Changing it for one call changes only how members decode.
    pub fn salvage(mut self, salvage: bool) -> Self {
        self.read = self.read.with_salvage(salvage);
        self
    }

    /// Where a set starts. Settled when the archive is opened.
    pub fn start(mut self, start: VolumeStart) -> Self {
        self.start = start;
        self
    }

    /// Leaves out the members that a missing volume cuts, as [`Self::salvage`] does, without
    /// reading past damage. With either, a list of paths may skip volumes, as their names show.
    #[doc(hidden)]
    pub fn leave_out_incomplete(mut self, leave_out: bool) -> Self {
        self.leave_out_incomplete = leave_out;
        self
    }

    /// The first file's, if not opened by path: only it tells a later volume of RAR 3.00 or older.
    #[doc(hidden)]
    pub fn file_name(mut self, name: impl Into<Option<PathBuf>>) -> Self {
        self.file_name = name.into();
        self
    }

    /// Stops the call once `cancellation` is cancelled, with [`Error::Cancelled`].
    pub fn cancellation<'c>(
        mut self,
        cancellation: impl Into<Option<&'c ReadCancellation>>,
    ) -> Self {
        self.cancellation = cancellation.into().cloned();
        self
    }

    /// Asks `handler` whether to carry on when a member fails.
    ///
    /// It is called on the calling thread and in archive order, before any
    /// later member is opened. The call then succeeds once it has been through
    /// every member, so the handler is the only record of which ones failed.
    ///
    /// In a solid archive the members after a failed one need its output, and
    /// may fail too. Cancellation and limits on the whole call still stop it.
    /// So does a member that goes on past the last volume there is.
    pub fn on_member_error(mut self, handler: OnMemberError<'a>) -> Self {
        self.read.member_errors = Some(MemberErrorHandler(handler));
        self
    }

    /// Tells `progress` how each call that reads members is getting on, but for
    /// [`Archive::open_member`](crate::Archive::open_member), whose caller sees
    /// the bytes arrive.
    pub fn progress(mut self, progress: &'a dyn ReadProgress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// How RAR 1.3 to 4.x names not stored as Unicode are decoded into the names
    /// of the files extracted. Unset, their bytes are used as they are stored.
    ///
    /// [`LegacyNameEncoding::Detect`] guesses one from every such name in the
    /// set, or those in the volumes given at opening when the rest are
    /// [arriving](crate::Archive::arriving), and is as unset when it can't
    /// tell. Members are still listed by the names stored, which
    /// [`ArchiveMember::decoded_name`] decodes.
    pub fn legacy_name_encoding(mut self, encoding: impl Into<Option<LegacyNameEncoding>>) -> Self {
        self.read.legacy_name_encoding = encoding.into();
        self
    }

    /// The most headers one file may have. Applies as each is opened.
    pub fn max_header_count(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.max_header_count = limit.into();
        self
    }

    /// The most header bytes one file may have. Applies as each is opened.
    pub fn max_header_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.max_header_bytes = limit.into();
        self
    }

    /// The most one member may unpack to.
    pub fn max_member_output_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.max_member_output_bytes = limit.into();
        self
    }

    /// The most one call may unpack, counting what it decodes only for later
    /// members of a solid archive. Members are then decoded one at a time.
    pub fn max_total_output_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.max_total_output_bytes = limit.into();
        self
    }

    /// The most memory one call may use to decode, across its threads.
    pub fn max_reader_workspace_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.max_reader_workspace_bytes = limit.into();
        self
    }

    /// The largest dictionary a RAR 5 or 7 member may declare.
    pub fn max_rar50_dictionary_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.rar50_dictionary_size_limit = limit.into();
        self
    }

    /// The largest RAR 5 or 7 member decoded whole in memory, 16 MiB unless
    /// set. Larger ones are streamed.
    pub fn max_rar50_buffered_member_bytes(mut self, limit: impl Into<Option<u64>>) -> Self {
        self.read.rar50_buffered_decode_limit = limit.into();
        self
    }

    /// Lets a [`MemberSink`](crate::MemberSink) skip members of a solid
    /// archive, by decoding up to `bytes` of them only to throw away. Such a
    /// skip is otherwise refused with [`Error::CannotSkipSolidMember`].
    pub fn solid_skip_budget(mut self, bytes: impl Into<Option<u64>>) -> Self {
        self.read.solid_skip_budget = bytes.into();
        self
    }

    /// The most threads that decode one RAR 5 or 7 member's blocks; 0 is none.
    pub fn rar50_decode_workers(mut self, workers: impl Into<Option<usize>>) -> Self {
        self.read.rar50_decode_workers = workers.into();
        self
    }

    /// Decodes large RAR 5 and 7 members through files on disk.
    pub fn rar50_scratch(mut self, scratch: impl Into<Option<Rar50Scratch>>) -> Self {
        self.rar50_scratch = scratch.into();
        self
    }

    /// Runs RAR 2.9-4.x filter programs other than the six standard ones,
    /// which only WinRAR 3.x did. Such a program is bytecode from the archive,
    /// run in a sandbox, and can cost far more time than a standard filter.
    /// Without this, a member that needs one fails with
    /// [`Error::Rar3VmProgramRefused`].
    pub fn rar3_vm_programs(mut self, allow: bool) -> Self {
        self.read = self.read.with_rar3_vm_programs(allow);
        self
    }

    /// Fails a member that ends before its declared size even when it matches
    /// its checksum, with [`Error::MemberEndedEarly`].
    pub fn strict_member_sizes(mut self, strict: bool) -> Self {
        self.read = self.read.with_strict_member_sizes(strict);
        self
    }

    /// Without salvage, as what a member is missing would be missing from the new archive.
    #[cfg(feature = "write")]
    pub(super) fn for_rewrite(&self) -> ReadOptions<'static> {
        let read = self.read;
        ReadOptions {
            password: self
                .password
                .as_deref()
                .map(|password| Cow::Owned(password.to_vec())),
            cancellation: None,
            rar50_scratch: self.rar50_scratch.clone(),
            start: self.start,
            file_name: None,
            leave_out_incomplete: false,
            keys: Arc::clone(&self.keys),
            progress: None,
            read: ArchiveReadOptions {
                legacy_name_encoding: read.legacy_name_encoding,
                max_header_count: read.max_header_count,
                max_header_bytes: read.max_header_bytes,
                rar50_buffered_decode_limit: read.rar50_buffered_decode_limit,
                rar50_dictionary_size_limit: read.rar50_dictionary_size_limit,
                rar50_decode_workers: read.rar50_decode_workers,
                threads: read.threads,
                max_member_output_bytes: read.max_member_output_bytes,
                max_total_output_bytes: read.max_total_output_bytes,
                solid_skip_budget: read.solid_skip_budget,
                max_reader_workspace_bytes: read.max_reader_workspace_bytes,
                allow_rar3_vm_programs: read.allow_rar3_vm_programs,
                strict_member_sizes: read.strict_member_sizes,
                ..ArchiveReadOptions::default()
            },
        }
    }

    pub(crate) fn with_optional_password(password: Option<&'a [u8]>) -> Self {
        Self {
            password: password.map(Cow::Borrowed),
            ..Self::default()
        }
    }

    pub(crate) fn key_cache(&self) -> Arc<KeyCache> {
        Arc::clone(&self.keys)
    }

    pub(crate) fn as_read(&self) -> ArchiveReadOptions<'_> {
        ArchiveReadOptions {
            password: self.password.as_deref(),
            cancellation: self.cancellation.as_ref(),
            rar50_scratch: self.rar50_scratch.as_ref(),
            ..self.read
        }
    }
}

impl std::fmt::Debug for ReadOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOptions")
            .field("has_password", &self.password.is_some())
            .field("has_scratch", &self.rar50_scratch.is_some())
            .field("start", &self.start)
            .field("read", &self.read)
            .finish_non_exhaustive()
    }
}
