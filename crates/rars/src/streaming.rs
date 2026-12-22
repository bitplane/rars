use crate::{Error, Result};
#[cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]
mod memory_spool;
pub(crate) mod output;
pub(crate) mod preparation;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod spool_store;
#[cfg(test)]
use crate::atomic64::AtomicU64;
use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Default aggregate compression workspace budget at one thread (256 MiB).
///
/// The larger of [`DEFAULT_WRITER_PLANNING_LIMIT`], so one thread can admit the
/// largest job a default writer plans in full, and the 256 MiB threshold for
/// whole-member coding and filter routing, so one thread routes members as
/// more threads do.
pub const DEFAULT_WRITER_MEMORY_LIMIT: u64 =
    if DEFAULT_WRITER_PLANNING_LIMIT > DEFAULT_WRITER_ROUTING_LIMIT {
        DEFAULT_WRITER_PLANNING_LIMIT
    } else {
        DEFAULT_WRITER_ROUTING_LIMIT
    };

/// The budget for fitting a RAR 5 or RAR 7 dictionary with default resources
/// (251 MiB): enough to admit the largest job a default writer plans, a RAR 5
/// level 5 block job at its fitted 16 MiB dictionary with filters searched.
///
/// This covers a full block job's admission charge, including the workspace
/// held by the coordinator. The budget is the same at every thread count.
/// Default resources use a separate 256 MiB threshold for whole-member coding
/// and filter routing to preserve the archive bytes.
pub const DEFAULT_WRITER_PLANNING_LIMIT: u64 = 251 * 1024 * 1024;

const DEFAULT_WRITER_ROUTING_LIMIT: u64 = 256 * 1024 * 1024;

/// What each worker thread past the first adds to the default budget: one RAR 5
/// block job at the default level and dictionary, so every thread can hold one.
pub const DEFAULT_WRITER_MEMORY_PER_THREAD: u64 = 160 * 1024 * 1024;

/// The default compression workspace budget for the current thread count.
///
/// [`DEFAULT_WRITER_MEMORY_LIMIT`] plus [`DEFAULT_WRITER_MEMORY_PER_THREAD`] for
/// each thread past the first. On Linux it stops at a quarter of physical
/// memory, or of the cgroup's memory limit when that is lower, but never below
/// the one-thread default.
pub fn default_writer_memory_limit() -> u64 {
    scaled_writer_memory_limit(
        crate::parallel::threads(),
        crate::memory_limit::physical_memory(),
    )
}

fn scaled_writer_memory_limit(threads: usize, physical: Option<u64>) -> u64 {
    let extra = u64::try_from(threads.saturating_sub(1)).unwrap_or(u64::MAX);
    let scaled = DEFAULT_WRITER_MEMORY_LIMIT
        .saturating_add(DEFAULT_WRITER_MEMORY_PER_THREAD.saturating_mul(extra));
    physical.map_or(scaled, |total| {
        scaled.min((total / 4).max(DEFAULT_WRITER_MEMORY_LIMIT))
    })
}

/// A rewindable input reader used by streaming archive writers.
pub trait EntryReader: Read + Seek + Send {}
impl<T: Read + Seek + Send> EntryReader for T {}

pub(crate) trait SourceFactory: Send + Sync {
    /// Bound simultaneous preparation when a scoped producer retains plaintext.
    fn max_preparation_window(&self) -> usize {
        usize::MAX
    }
    fn release(&self) {}
    fn len(&self) -> Result<u64>;
    fn open(&self) -> Result<Box<dyn EntryReader>>;
}

#[derive(Clone)]
/// A reopenable byte source for an archive member.
///
/// Reopening is not a snapshot: callers must keep the source stable for the
/// duration of a write. Writers check emitted stored data against the prepared
/// size and archive checksums. A mismatch fails the write, but a caller-provided
/// output stream can already contain partial data when the error is returned.
pub struct EntrySource(Arc<dyn SourceFactory>);

impl fmt::Debug for EntrySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntrySource")
            .field("len", &self.len().ok())
            .finish_non_exhaustive()
    }
}

impl EntrySource {
    pub(crate) fn from_factory(factory: impl SourceFactory + 'static) -> Self {
        Self(Arc::new(factory))
    }

    pub(crate) fn max_preparation_window(&self) -> usize {
        self.0.max_preparation_window()
    }

    /// Release a session-owned payload once this write will never reopen it.
    pub(crate) fn release(&self) {
        self.0.release();
    }

    pub fn from_bytes(data: impl Into<Arc<[u8]>>) -> Self {
        Self::from_factory(MemorySource(data.into()))
    }

    /// Share a builder's in-memory payload with the writer without copying it.
    ///
    /// Under a memory quota the payload is charged once, for as long as the
    /// writer or one of its readers holds it.
    pub(crate) fn share_with_writer(
        data: &Arc<Vec<u8>>,
        resources: &WriterResources,
    ) -> Result<Self> {
        let Some(mut charge) = resources.execution_charge() else {
            return Ok(Self::from_factory(MemorySource(SharedBytes(Arc::clone(
                data,
            )))));
        };
        let bytes = data
            .len()
            .checked_add(std::mem::size_of::<WriterMemoryData>())
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<WriterMemorySource>()))
            .ok_or(Error::InvalidArgument("writer source capacity overflows"))?;
        charge.grow_to(bytes as u64)?;
        let data = Arc::new(WriterMemoryData {
            bytes: Arc::clone(data),
            _charge: charge,
        });
        Ok(Self::from_factory(WriterMemorySource {
            data,
            resources: resources.clone(),
        }))
    }

    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self::from_factory(PathSource(path.into()))
    }

    pub fn from_opener<F>(len: u64, open: F) -> Self
    where
        F: Fn() -> Result<Box<dyn EntryReader>> + Send + Sync + 'static,
    {
        Self::from_factory(OpenerSource {
            len,
            open: Arc::new(open),
        })
    }

    pub fn len(&self) -> Result<u64> {
        self.0.len()
    }

    pub fn is_empty(&self) -> Result<bool> {
        self.len().map(|len| len == 0)
    }

    pub fn open(&self) -> Result<Box<dyn EntryReader>> {
        self.0.open()
    }
}

struct MemorySource<B>(B);

impl<B> SourceFactory for MemorySource<B>
where
    B: AsRef<[u8]> + Clone + Send + Sync + 'static,
{
    fn len(&self) -> Result<u64> {
        Ok(self.0.as_ref().len() as u64)
    }

    fn open(&self) -> Result<Box<dyn EntryReader>> {
        Ok(Box::new(Cursor::new(self.0.clone())))
    }
}

/// A builder's payload, shared rather than copied. `Cursor` needs
/// `AsRef<[u8]>`, which `Arc<Vec<u8>>` lacks.
#[derive(Clone)]
struct SharedBytes(Arc<Vec<u8>>);

impl AsRef<[u8]> for SharedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// The shared owner keeps both its bytes and its charge alive if a reader
// outlives the converted entry. Reader boxes get separate capacity charges.
// The bytes are the builder's, shared rather than copied; the charge counts
// them once while the write can still read them.
struct WriterMemoryData {
    bytes: Arc<Vec<u8>>,
    _charge: CapacityCharge,
}
struct WriterMemorySource {
    data: Arc<WriterMemoryData>,
    resources: WriterResources,
}
struct WriterMemoryReader {
    data: Arc<WriterMemoryData>,
    position: u64,
    _charge: CapacityCharge,
}
impl SourceFactory for WriterMemorySource {
    fn len(&self) -> Result<u64> {
        Ok(self.data.bytes.len() as u64)
    }
    fn open(&self) -> Result<Box<dyn EntryReader>> {
        // WriterMemorySource is constructed only after share_with_writer has
        // admitted an execution charge from these same resources.
        let mut charge = self
            .resources
            .execution_charge()
            .expect("writer memory source has an execution allowance");
        charge.grow_to(std::mem::size_of::<WriterMemoryReader>() as u64)?;
        Ok(Box::new(WriterMemoryReader {
            data: self.data.clone(),
            position: 0,
            _charge: charge,
        }))
    }
}
impl Read for WriterMemoryReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut cursor = Cursor::new(self.data.bytes.as_slice());
        cursor.set_position(self.position);
        let count = cursor.read(out)?;
        self.position = cursor.position();
        Ok(count)
    }
}
impl Seek for WriterMemoryReader {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let mut cursor = Cursor::new(self.data.bytes.as_slice());
        cursor.set_position(self.position);
        self.position = cursor.seek(from)?;
        Ok(self.position)
    }
}

struct PathSource(PathBuf);

struct OpenerSource {
    len: u64,
    open: Arc<dyn Fn() -> Result<Box<dyn EntryReader>> + Send + Sync>,
}

impl SourceFactory for OpenerSource {
    fn len(&self) -> Result<u64> {
        Ok(self.len)
    }

    fn open(&self) -> Result<Box<dyn EntryReader>> {
        (self.open)()
    }
}

impl SourceFactory for PathSource {
    fn len(&self) -> Result<u64> {
        Ok(std::fs::metadata(&self.0)?.len())
    }

    fn open(&self) -> Result<Box<dyn EntryReader>> {
        Ok(Box::new(File::open(&self.0)?))
    }
}

/// A shared, one-way cancellation signal for archive writes.
///
/// Clone the token for another thread, or cancel it from an input/output callback.
/// Cancellation is cooperative: it is checked between chunks and during resource
/// waits; it cannot interrupt a caller's blocked I/O or an individual codec step.
#[derive(Clone, Debug, Default)]
pub struct WriteCancellation(Arc<AtomicBool>);

impl WriteCancellation {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug)]
/// Shared compression-workspace and temporary-file policy for streaming writers.
///
/// Native RAR5 writers retain packed payloads in spools and bound active input and
/// spool handles by compression concurrency, rather than the archive entry count.
/// A native spool stays in memory while it holds at most 4 MiB and this workspace
/// budget has that memory free, charged to the budget as it grows; past either it
/// moves to a temporary file. A job that needs the room moves held spools to disk
/// rather than waiting for them, so spools never delay or refuse work.
/// The workspace limit is not a total process-RAM or temporary-disk quota. On bare
/// WebAssembly (`wasm32-unknown-unknown`), spools stay in memory and their retained
/// payloads are additional to this limit. `with_max_spool_bytes` separately caps
/// logical spool contents on both backends. `with_max_spool_memory_bytes` caps
/// bare-WASM spool payload and index capacity, excluding other writer memory.
pub struct WriterResources {
    memory_limit: u64,
    planning_limit: u64,
    routing_limit: u64,
    temp_dir: Option<Arc<PathBuf>>,
    budget: Arc<MemoryBudget>,
    spool_budget: Option<Arc<StorageBudget>>,
    spool_memory_budget: Option<Arc<StorageBudget>>,
    prepared_header_budget: Option<Arc<StorageBudget>>,
    preparation_budget: Option<Arc<StorageBudget>>,
    cancellation: Option<WriteCancellation>,
    pub(crate) execution: Option<crate::codec::workspace::Limited>,
    /// Starts every spool on disk, for tests that watch spool files.
    #[cfg(test)]
    spools_on_disk: bool,
}

impl Default for WriterResources {
    /// Budgets [`default_writer_memory_limit`] for the thread count at the time
    /// of the call. Each job is still planned within
    /// [`DEFAULT_WRITER_PLANNING_LIMIT`], so threads add room for more jobs at
    /// once and never change the archive written.
    fn default() -> Self {
        Self::with_default_planning(default_writer_memory_limit())
    }
}

impl WriterResources {
    /// A budget of `memory_limit` whose jobs are planned as a default writer's.
    pub(crate) fn with_default_planning(memory_limit: u64) -> Self {
        let mut resources = Self::new(memory_limit);
        resources.planning_limit = DEFAULT_WRITER_PLANNING_LIMIT.min(memory_limit);
        resources.routing_limit = DEFAULT_WRITER_ROUTING_LIMIT.min(memory_limit);
        resources
    }

    /// A budget of `memory_limit`, with each job planned within the same limit.
    ///
    /// Unlike [`WriterResources::default`], which plans within
    /// [`DEFAULT_WRITER_PLANNING_LIMIT`] and caps whole-member coding and filter
    /// routing at 256 MiB, this uses `memory_limit` for both decisions.
    pub fn new(memory_limit: u64) -> Self {
        Self {
            memory_limit,
            planning_limit: memory_limit,
            routing_limit: memory_limit,
            temp_dir: None,
            budget: Arc::new(MemoryBudget::new(memory_limit)),
            spool_budget: None,
            spool_memory_budget: None,
            prepared_header_budget: None,
            preparation_budget: None,
            cancellation: None,
            execution: None,
            #[cfg(test)]
            spools_on_disk: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_spools_on_disk(mut self) -> Self {
        self.spools_on_disk = true;
        self
    }

    /// Replace the compression workspace budget, keeping the rest of the policy.
    ///
    /// Unlike [`WriterResources::new`], each job is still planned within the
    /// limit it had, or within `limit` when that is lower. On a default writer,
    /// a budget at or above [`DEFAULT_WRITER_MEMORY_LIMIT`] therefore changes
    /// only how many jobs run at once, never the archive written; a lower one
    /// also plans smaller jobs.
    /// Configure before execution; clones share the new budget.
    pub fn with_memory_limit(mut self, limit: u64) -> Self {
        self.planning_limit = self.planning_limit.min(limit);
        self.routing_limit = self.routing_limit.min(limit);
        self.set_workspace_budget(limit);
        self
    }

    /// Budgets the jobs run at once within `limit`, and within the hard
    /// ceiling when there is one, so that jobs admitted side by side by their
    /// estimates fit under it together. Planning is left as it was, so the
    /// archive written does not change.
    fn set_workspace_budget(&mut self, limit: u64) {
        self.memory_limit = self
            .execution
            .as_ref()
            .map_or(limit, |ceiling| limit.min(ceiling.limit()));
        self.budget = Arc::new(MemoryBudget::new(self.memory_limit));
    }

    /// Set a hard ceiling on managed writer allocation capacity for RAR5/7.
    /// Includes active work, retained spools/headers, conversion and owned output.
    /// Caller-owned inputs and external sinks, allocator/runtime overhead, stacks
    /// and OS memory are excluded. This is not a process-RAM limit.
    /// Legacy writers refuse this policy. Jobs run side by side only while their
    /// estimated workspace fits under this as well as the workspace budget, so
    /// [`Self::memory_limit`] reports the lower of the two; the archive written
    /// does not change. Spools start in temporary files under this ceiling rather
    /// than borrowing workspace memory. Configure before execution; clones share
    /// the new ledger.
    pub fn with_max_memory_bytes(mut self, limit: u64) -> Self {
        self.execution = Some(crate::codec::workspace::Allowance::limited(limit));
        self.set_workspace_budget(self.memory_limit);
        self
    }

    /// What every writer allocation is charged to: the hard ceiling when one
    /// is set, otherwise a budget that only counts.
    pub(crate) fn allowance(&self) -> crate::codec::workspace::Allowance {
        self.execution.clone().unwrap_or_default()
    }

    pub fn max_memory_bytes(&self) -> Option<u64> {
        self.execution
            .as_ref()
            .map(crate::codec::workspace::Limited::limit)
    }

    /// Live managed capacity plus reservations for admitted workers.
    pub fn managed_memory_in_use(&self) -> u64 {
        self.execution
            .as_ref()
            .map_or(0, crate::codec::workspace::Limited::used)
    }

    pub(crate) fn execution_charge(&self) -> Option<CapacityCharge> {
        CapacityCharge::new(self, &None)
    }

    /// Cap the sum of live logical spool lengths, including reserved growth.
    /// Native spools use the workspace budget's free memory, then files; bare-WASM
    /// spools use memory. This does not cap
    /// filesystem allocation, Vec capacity, codec workspace or final output.
    /// Zero allows empty spools only. Growth fails immediately rather than waiting.
    ///
    /// Configuring this creates a fresh quota group; subsequent clones share it.
    /// Configure before dispatching work. Parking a spool or returning from a
    /// write does not release storage still owned by an EntrySource or reader.
    /// Failed native cleanup retains its charge conservatively in this group.
    pub fn with_max_spool_bytes(mut self, limit: u64) -> Self {
        self.spool_budget = Some(Arc::new(StorageBudget {
            resource: StorageResource::LogicalBytes,
            limit,
            used: Mutex::new(0),
            #[cfg(test)]
            refusal: None,
        }));
        self
    }

    /// The optional logical spool quota, independent of `memory_limit()`.
    pub fn max_spool_bytes(&self) -> Option<u64> {
        self.spool_budget.as_ref().map(|budget| budget.limit)
    }

    /// Cap shared in-memory spool payload and index capacity on bare WASM.
    /// Bounded spools allocate zeroed 4096-byte blocks and a boxed index. Growth
    /// reserves both old and replacement indexes before allocation. Allocator
    /// overhead, codec workspace and output are not included.
    /// This is not an aggregate managed-memory or process-RAM ceiling.
    ///
    /// Native file spools have no in-memory payload charge. The default remains
    /// an unbounded Vec backend on WASM; zero permits only empty memory spools.
    /// Configuring creates a fresh group, shared by subsequent resource clones.
    /// Logical spool lengths remain independently limited by `max_spool_bytes`.
    pub fn with_max_spool_memory_bytes(mut self, limit: u64) -> Self {
        self.spool_memory_budget = Some(Arc::new(StorageBudget {
            resource: StorageResource::PayloadMemory,
            limit,
            used: Mutex::new(0),
            #[cfg(test)]
            refusal: None,
        }));
        self
    }

    /// The optional memory-spool payload and index capacity quota.
    pub fn max_spool_memory_bytes(&self) -> Option<u64> {
        self.spool_memory_budget.as_ref().map(|budget| budget.limit)
    }

    /// Cap final RAR5/7 member and service header images retained by single-archive
    /// preparation. Counts encryption IVs and padding, with admission before
    /// allocation. Serializer scratch, main/end headers, volume fragment headers,
    /// legacy headers and coordinator records are outside this quota.
    /// Defaults to unlimited. Configuring creates a fresh group shared by clones.
    pub fn with_max_prepared_header_bytes(mut self, limit: u64) -> Self {
        self.prepared_header_budget = Some(Arc::new(StorageBudget {
            resource: StorageResource::PreparedHeaders,
            limit,
            used: Mutex::new(0),
            #[cfg(test)]
            refusal: None,
        }));
        self
    }

    /// The optional quota for retained RAR5/7 prepared header images.
    pub fn max_prepared_header_bytes(&self) -> Option<u64> {
        self.prepared_header_budget
            .as_ref()
            .map(|budget| budget.limit)
    }

    pub(crate) fn reserve_prepared_header(&self, bytes: u64) -> Result<Option<StorageCharge>> {
        self.prepared_header_budget
            .as_ref()
            .map(|budget| {
                let mut charge = StorageCharge {
                    budget: budget.clone(),
                    bytes: 0,
                };
                charge.grow_to(bytes)?;
                Ok(charge)
            })
            .transpose()
    }

    /// Bound RAR5/7 engine header scratch and images, including volume and
    /// recovery headers. Capacity is reserved before allocation, including
    /// old/replacement overlap on growth. Configuring creates a new ledger shared
    /// by resource clones; default is unlimited. Legacy writers explicitly refuse
    /// this policy.
    ///
    /// Coordinator bookkeeping, input/history and codec payload buffers,
    /// codec/KDF/recovery workspace, input conversion, source/sink callbacks,
    /// collectors, diagnostics and allocator overhead are outside this quota.
    /// This is not a total writer-memory cap.
    pub fn with_max_preparation_bytes(mut self, limit: u64) -> Self {
        self.preparation_budget = Some(Arc::new(StorageBudget {
            resource: StorageResource::Preparation,
            limit,
            used: Mutex::new(0),
            #[cfg(test)]
            refusal: None,
        }));
        self
    }

    #[cfg(test)]
    pub(crate) fn refuse_preparation_growth_at(
        self,
        fail_at: usize,
    ) -> (Self, Arc<std::sync::atomic::AtomicUsize>) {
        let mut resources = self.with_max_preparation_bytes(u64::MAX);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Arc::get_mut(resources.preparation_budget.as_mut().unwrap())
            .unwrap()
            .refusal = Some((attempts.clone(), fail_at));
        (resources, attempts)
    }

    /// The optional shared RAR5/7 engine preparation capacity limit.
    pub fn max_preparation_bytes(&self) -> Option<u64> {
        self.preparation_budget.as_ref().map(|budget| budget.limit)
    }

    pub(crate) fn preparation_charge(&self) -> Option<CapacityCharge> {
        CapacityCharge::new(self, &self.preparation_budget)
    }

    /// Charges `bytes` of preparation capacity held elsewhere, as [`preparation::Bytes`] charges its own.
    pub(crate) fn reserve_preparation(&self, bytes: u64) -> Result<Option<CapacityCharge>> {
        let mut charge = self.preparation_charge();
        if let Some(charge) = &mut charge {
            charge.grow_to(bytes)?;
        }
        Ok(charge)
    }

    #[cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]
    fn spool_capacity_charge(&self) -> Option<CapacityCharge> {
        CapacityCharge::new(self, &self.spool_memory_budget)
    }

    /// Charges this writer's allocations to `allowance`.
    #[cfg(test)]
    pub(crate) fn with_execution_allowance(
        mut self,
        allowance: crate::codec::workspace::Limited,
    ) -> Self {
        self.execution = Some(allowance);
        self
    }

    /// Place temporary spools in this existing directory (default: the current
    /// directory). Use a directory whose contents untrusted users cannot replace:
    /// idle spools are closed and later reopened by path.
    ///
    /// Spools may contain unencrypted compressed data even for encrypted output.
    /// Files are created exclusively, with owner-only access on Unix (0600 before
    /// applying the umask); other platforms use inherited directory permissions.
    /// Dropping a spool closes its handle before attempting removal, including on
    /// errors and unwind. Removal is best-effort, not secure erasure, and process
    /// termination can leave files behind. Bare WASM ignores this setting.
    pub fn with_temp_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.temp_dir = Some(Arc::new(path.into()));
        self
    }

    /// Attach a cancellation token to archive writes using this policy.
    /// The token works without a progress callback. Cancellation returns
    /// [`Error::Cancelled`]; a direct output sink may already contain partial data.
    pub fn with_cancellation(mut self, cancellation: WriteCancellation) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub(crate) fn has_cancellation(&self) -> bool {
        self.cancellation.is_some()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(WriteCancellation::is_cancelled)
    }

    pub fn memory_limit(&self) -> u64 {
        self.memory_limit
    }

    /// The one-job budget for fitting the dictionary.
    pub(crate) fn planning_memory_limit(&self) -> u64 {
        self.planning_limit
    }

    /// The one-job threshold for whole-member coding and per-run filters.
    pub(crate) fn routing_memory_limit(&self) -> u64 {
        self.routing_limit
    }

    pub fn temp_dir(&self) -> Option<&Path> {
        self.temp_dir.as_deref().map(PathBuf::as_path)
    }

    #[cfg(test)]
    pub(crate) fn workspace_in_use(&self) -> u64 {
        *self.budget.used.lock().unwrap()
    }

    /// The most compression workspace ever held against this budget at once,
    /// shared by every clone. Tests compare it with what the writers allocate.
    #[doc(hidden)]
    pub fn workspace_peak(&self) -> u64 {
        self.budget.peak.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn preparation_in_use(&self) -> u64 {
        self.preparation_budget
            .as_ref()
            .map_or(0, |budget| *budget.used.lock().unwrap())
    }

    #[cfg(test)]
    pub(crate) fn acquire(&self, required: u64, dictionary_size: u64) -> Result<MemoryPermit> {
        self.acquire_cancellable(required, dictionary_size, &|| false)
    }

    pub(crate) fn acquire_cancellable(
        &self,
        required: u64,
        dictionary_size: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MemoryPermit> {
        let cancelled = || self.is_cancelled() || cancelled();
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if required > self.memory_limit {
            return Err(Error::MemoryLimitExceeded {
                limit: self.memory_limit,
                required,
                dictionary_size,
            });
        }
        self.budget.acquire_cancellable(required, &cancelled)
    }

    /// Reserves what a member needs, or the whole budget if one member needs
    /// more than that.
    ///
    /// The RAR 1.3 to 4.x codecs compress a member as a unit, so there is no
    /// smaller piece to fall back to when one does not fit. Here the budget
    /// decides how many members are compressed at once rather than whether the
    /// job can run at all, and a member larger than the budget runs alone.
    pub(crate) fn acquire_serialising_cancellable(
        &self,
        required: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MemoryPermit> {
        self.budget
            .acquire_cancellable(required.min(self.memory_limit), &|| {
                self.is_cancelled() || cancelled()
            })
    }

    /// Reserves `required` if the budget has that much free now, and never
    /// waits for it.
    ///
    /// For work that can run in the time it is admitted or wait for work in
    /// flight instead: a member asking for more beside what it already holds
    /// must not queue behind members waiting for what it holds.
    pub(crate) fn try_acquire(&self, required: u64) -> Option<MemoryPermit> {
        self.budget.try_acquire(required)
    }

    /// [`Self::acquire_serialising_cancellable`] without the wait: `None` when
    /// the budget has no room for it yet.
    pub(crate) fn try_acquire_serialising(&self, required: u64) -> Result<Option<MemoryPermit>> {
        if self.is_cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(self.budget.try_acquire(required.min(self.memory_limit)))
    }
}

/// Live storage and reservations share one ledger across resource clones.
/// No waiter can make progress by waiting for spools it must itself retain.
#[derive(Debug, Clone, Copy)]
enum StorageResource {
    LogicalBytes,
    PayloadMemory,
    PreparedHeaders,
    Preparation,
}

#[derive(Debug)]
struct StorageBudget {
    resource: StorageResource,
    limit: u64,
    used: Mutex<u64>,
    #[cfg(test)]
    refusal: Option<(Arc<std::sync::atomic::AtomicUsize>, usize)>,
}

#[derive(Debug)]
pub(crate) struct StorageCharge {
    budget: Arc<StorageBudget>,
    bytes: u64,
}

impl StorageCharge {
    fn new(resources: &WriterResources) -> Option<Self> {
        resources.spool_budget.as_ref().map(|budget| Self {
            budget: budget.clone(),
            bytes: 0,
        })
    }

    pub(crate) fn grow_to(&mut self, bytes: u64) -> Result<()> {
        let growth = bytes.saturating_sub(self.bytes);
        if growth == 0 {
            return Ok(());
        }
        #[cfg(test)]
        if let Some((attempts, fail_at)) = &self.budget.refusal {
            if attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == *fail_at {
                return Err(Error::WriterFailure(
                    "injected preparation admission failure",
                ));
            }
        }
        let mut used = self.budget.used.lock().expect("spool budget lock poisoned");
        let required = used.checked_add(growth);
        if required.is_none_or(|required| required > self.budget.limit) {
            let required = required.unwrap_or(u64::MAX);
            return Err(match self.budget.resource {
                StorageResource::LogicalBytes => Error::WriterSpoolLimitExceeded {
                    limit: self.budget.limit,
                    required,
                    used: *used,
                },
                StorageResource::Preparation => Error::WriterPreparationLimitExceeded {
                    limit: self.budget.limit,
                    required,
                    used: *used,
                },
                StorageResource::PreparedHeaders => Error::WriterPreparedHeaderLimitExceeded {
                    limit: self.budget.limit,
                    required,
                    used: *used,
                },
                StorageResource::PayloadMemory => Error::WriterSpoolMemoryLimitExceeded {
                    limit: self.budget.limit,
                    required,
                    used: *used,
                },
            });
        }
        *used = required.unwrap();
        self.bytes = bytes;
        Ok(())
    }

    fn shrink_to(&mut self, bytes: u64) {
        let released = self.bytes - bytes;
        if released != 0 {
            let mut used = self.budget.used.lock().expect("spool budget lock poisoned");
            *used -= released;
            self.bytes = bytes;
        }
    }
}

impl Drop for StorageCharge {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

/// A capacity owner can satisfy its existing class quota and an execution
/// reservation together. Failed admission rolls both ledgers back.
#[derive(Debug)]
pub(crate) enum CapacityCharge {
    Storage(StorageCharge),
    Execution {
        storage: Option<StorageCharge>,
        charge: crate::codec::workspace::Charge,
    },
}
impl CapacityCharge {
    fn new(_resources: &WriterResources, budget: &Option<Arc<StorageBudget>>) -> Option<Self> {
        let storage = budget.as_ref().map(|budget| StorageCharge {
            budget: budget.clone(),
            bytes: 0,
        });
        if let Some(allowance) = &_resources.execution {
            return Some(Self::Execution {
                storage,
                charge: allowance.charge(),
            });
        }
        storage.map(Self::Storage)
    }
    fn bytes(&self) -> u64 {
        match self {
            Self::Storage(storage) => storage.bytes,
            Self::Execution { charge, .. } => charge.bytes(),
        }
    }
    pub(crate) fn grow_to(&mut self, bytes: u64) -> Result<()> {
        if bytes <= self.bytes() {
            return Ok(());
        }
        match self {
            Self::Storage(storage) => storage.grow_to(bytes),
            Self::Execution { storage, charge } => {
                use crate::codec::workspace::Limited;
                let old = charge.bytes();
                Limited::resize(charge, bytes)?;
                if let Some(storage) = storage {
                    if let Err(error) = storage.grow_to(bytes) {
                        Limited::resize(charge, old).expect("rolling back capacity cannot fail");
                        return Err(error);
                    }
                }
                Ok(())
            }
        }
    }
    fn shrink_to(&mut self, bytes: u64) {
        match self {
            Self::Storage(storage) => storage.shrink_to(bytes),
            Self::Execution { storage, charge } => {
                use crate::codec::workspace::Limited;
                if let Some(storage) = storage {
                    storage.shrink_to(bytes);
                }
                Limited::resize(charge, bytes).expect("releasing capacity cannot fail");
            }
        }
    }
}

struct MemoryBudget {
    limit: u64,
    used: Mutex<u64>,
    changed: Condvar,
    /// The most ever in use at once.
    peak: crate::atomic64::AtomicU64,
    /// Acquirers waiting for room. Spools held in memory do not grow while
    /// any are.
    waiting: std::sync::atomic::AtomicUsize,
    /// Spools that may hold memory against this budget, to move to disk when
    /// an acquirer needs the room.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    spools: Mutex<Vec<std::sync::Weak<Mutex<spool_store::Backing>>>>,
}

impl fmt::Debug for MemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryBudget")
            .field("limit", &self.limit)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

/// Counts an acquirer as waiting for as long as it lives.
struct Waiting<'b>(&'b std::sync::atomic::AtomicUsize);

impl<'b> Waiting<'b> {
    fn new(waiting: &'b std::sync::atomic::AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::SeqCst);
        Self(waiting)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl MemoryBudget {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            used: Mutex::new(0),
            changed: Condvar::new(),
            peak: crate::atomic64::AtomicU64::new(0),
            waiting: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            spools: Mutex::new(Vec::new()),
        }
    }

    fn acquire_cancellable(
        self: &Arc<Self>,
        bytes: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MemoryPermit> {
        let mut waiting = None;
        // Call user cancellation code outside the budget mutex: a callback can
        // release a permit, and must not deadlock with its own admission wait.
        loop {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let used = self.used.lock().expect("memory budget lock poisoned");
            let used = match self.admit(used, bytes) {
                Ok(permit) => return Ok(permit),
                Err(used) => used,
            };
            waiting.get_or_insert_with(|| Waiting::new(&self.waiting));
            drop(used);
            if self.reclaim(bytes) {
                continue;
            }
            let used = self.used.lock().expect("memory budget lock poisoned");
            let used = match self.admit(used, bytes) {
                Ok(permit) => return Ok(permit),
                Err(used) => used,
            };
            // Tokens and progress callbacks need not notify this condition
            // variable, so wake periodically even while all permits are held.
            drop(
                self.changed
                    .wait_timeout(used, std::time::Duration::from_millis(25))
                    .expect("memory budget lock poisoned while waiting"),
            );
        }
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn register_spool(&self, backing: &Arc<Mutex<spool_store::Backing>>) {
        let mut spools = self.spools.lock().expect("spool registry lock poisoned");
        // Drop dead entries whenever the list doubles, so it stays in
        // proportion to the spools alive.
        if spools.len().is_power_of_two() {
            spools.retain(|spool| spool.strong_count() != 0);
        }
        spools.push(Arc::downgrade(backing));
    }

    /// Moves spools held in memory to disk until `bytes` are free. Says
    /// whether any moved.
    ///
    /// Moves none if all of them would still leave too little free. A spool
    /// that cannot move, because its temporary file cannot be made or
    /// written, stays in memory and is tried again on the next call.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn reclaim(&self, bytes: u64) -> bool {
        let spools: Vec<_> = {
            let mut spools = self.spools.lock().expect("spool registry lock poisoned");
            spools.retain(|spool| spool.strong_count() != 0);
            spools.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        let lock = spool_store::lock;
        let free = || {
            self.limit
                .saturating_sub(*self.used.lock().expect("memory budget lock poisoned"))
        };
        let held: u64 = spools.iter().map(|spool| lock(spool).held_bytes()).sum();
        if held == 0 || free().saturating_add(held) < bytes {
            return false;
        }
        let mut moved = false;
        for spool in &spools {
            if free() >= bytes {
                break;
            }
            let mut backing = lock(spool);
            if backing.held_bytes() != 0 && backing.spill().is_ok_and(|file| file.is_some()) {
                moved = true;
            }
        }
        moved
    }

    /// Bare WebAssembly spools are not charged here, so there is nothing to move.
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    fn reclaim(&self, _bytes: u64) -> bool {
        false
    }
}

pub(crate) struct MemoryPermit {
    budget: Arc<MemoryBudget>,
    bytes: u64,
}

impl MemoryBudget {
    /// Takes `bytes` if they fit, handing the lock back if they don't.
    fn admit<'g>(
        self: &Arc<Self>,
        mut used: std::sync::MutexGuard<'g, u64>,
        bytes: u64,
    ) -> std::result::Result<MemoryPermit, std::sync::MutexGuard<'g, u64>> {
        if self.limit.saturating_sub(*used) < bytes {
            return Err(used);
        }
        *used += bytes;
        self.peak
            .fetch_max(*used, std::sync::atomic::Ordering::Relaxed);
        Ok(MemoryPermit {
            budget: Arc::clone(self),
            bytes,
        })
    }

    fn try_acquire(self: &Arc<Self>, bytes: u64) -> Option<MemoryPermit> {
        let used = self.used.lock().expect("memory budget lock poisoned");
        if let Ok(permit) = self.admit(used, bytes) {
            return Some(permit);
        }
        // Counted as waiting so the room reclaimed is not taken back by a
        // spool growing before it is admitted.
        let _waiting = Waiting::new(&self.waiting);
        if !self.reclaim(bytes) {
            return None;
        }
        let used = self.used.lock().expect("memory budget lock poisoned");
        self.admit(used, bytes).ok()
    }
}

impl MemoryPermit {
    /// What it holds against the budget.
    #[cfg(any(test, feature = "write"))]
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Extends a running wave without waiting while it holds workspace.
    ///
    /// Like [`MemoryBudget::try_acquire`], it moves spools held in memory to
    /// disk when that makes room, and moves none when it would not.
    #[cfg(feature = "write")]
    pub(crate) fn try_grow_to(&mut self, bytes: u64) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        if self.grow_if_free(bytes) {
            return true;
        }
        // Counted as waiting so the room reclaimed is not taken back by a
        // spool growing before this permit does.
        let budget = Arc::clone(&self.budget);
        let _waiting = Waiting::new(&budget.waiting);
        budget.reclaim(bytes - self.bytes) && self.grow_if_free(bytes)
    }

    /// [`Self::try_grow_to`], taking only what nothing holds.
    #[cfg(feature = "write")]
    pub(crate) fn grow_if_free(&mut self, bytes: u64) -> bool {
        let mut used = self
            .budget
            .used
            .lock()
            .expect("memory budget lock poisoned");
        let extra = bytes.saturating_sub(self.bytes);
        if extra > self.budget.limit.saturating_sub(*used) {
            return false;
        }
        *used += extra;
        self.bytes += extra;
        self.budget.peak.fetch_max(*used, Ordering::Relaxed);
        true
    }

    /// Hands back all but `bytes` of the charge, once the work that needed the
    /// rest is done. A permit never grows.
    pub(crate) fn shrink_to(&mut self, bytes: u64) {
        if bytes >= self.bytes {
            return;
        }
        let mut used = self
            .budget
            .used
            .lock()
            .expect("memory budget lock poisoned");
        *used = used.saturating_sub(self.bytes - bytes);
        self.bytes = bytes;
        self.budget.changed.notify_all();
    }

    /// Grows the charge to `bytes` if that much is free now and no acquirer
    /// is waiting for room. Spools held in memory grow this way, so they only
    /// ever take memory nobody else is asking for.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn try_grow_for_spool(&mut self, bytes: u64) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        let mut used = self
            .budget
            .used
            .lock()
            .expect("memory budget lock poisoned");
        let growth = bytes - self.bytes;
        if self.budget.waiting.load(Ordering::SeqCst) != 0
            || self.budget.limit.saturating_sub(*used) < growth
        {
            return false;
        }
        *used += growth;
        self.budget
            .peak
            .fetch_max(*used, std::sync::atomic::Ordering::Relaxed);
        self.bytes = bytes;
        true
    }
}

/// Where a spool keeps its bytes.
///
/// On every real platform, memory while the spool is small and the workspace
/// budget has room for it, and a temporary file past that: the RAR 5 writer
/// spools so that a member larger than the memory budget still gets written.
/// Bare WebAssembly has no filesystem, so there it is a buffer, and the budget
/// stops covering their retained storage. The optional logical spool quota
/// applies to both backends, independently of Vec capacity. Both are
/// `Read + Write + Seek`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
type SpoolStore = spool_store::SpoolStore;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
type SpoolStore = memory_spool::MemorySpool;

/// Owns a temporary payload until drop; parking releases only its handle.
/// Writes are unbuffered, so parking requires no flush and preserves the cursor.
/// The payload must live until assembly finishes, even when no handle is open.
pub(crate) struct Spool {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    _path_charge: Option<CapacityCharge>,
    file: SpoolStore,
    len: u64,
    pos: u64,
    charge: Option<StorageCharge>,
}

impl Spool {
    /// A spool held in memory against the workspace budget until it outgrows
    /// what one spool may hold or the budget refuses it, then a temporary file.
    ///
    /// A managed allocation ceiling ([`WriterResources::with_max_memory_bytes`])
    /// refuses rather than lends, so spools under one go straight to disk.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn create(resources: &WriterResources) -> Result<Self> {
        #[cfg(test)]
        if resources.spools_on_disk {
            return Self::create_on_disk(resources);
        }
        if resources.execution.is_some() {
            return Self::create_on_disk(resources);
        }
        let backing =
            spool_store::Backing::in_memory(&resources.budget, resources.temp_dir.clone());
        Ok(Self {
            _path_charge: None,
            file: SpoolStore::writer(backing, None),
            len: 0,
            pos: 0,
            charge: StorageCharge::new(resources),
        })
    }

    /// A spool that starts in a temporary file.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn create_on_disk(resources: &WriterResources) -> Result<Self> {
        Self::create_with_sequence(resources, crate::temp_file::next_sequence)
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn create_with_sequence(
        resources: &WriterResources,
        next_sequence: impl FnMut() -> u64,
    ) -> Result<Self> {
        let directory = resources.temp_dir().unwrap_or_else(|| Path::new("."));
        let (path, file, path_charge) = crate::temp_file::create_with_sequence(
            directory,
            |capacity| {
                let mut charge = CapacityCharge::new(resources, &None);
                if let Some(charge) = &mut charge {
                    charge.grow_to(capacity as u64)?;
                }
                Ok(charge)
            },
            next_sequence,
        )?;
        Ok(Self {
            _path_charge: path_charge,
            file: SpoolStore::writer(spool_store::Backing::on_disk(path), Some(file)),
            len: 0,
            pos: 0,
            charge: StorageCharge::new(resources),
        })
    }

    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    pub(crate) fn create(resources: &WriterResources) -> Result<Self> {
        crate::temp_file::next_sequence();
        Ok(Self {
            file: memory_spool::MemorySpool::new(resources),
            len: 0,
            pos: 0,
            charge: StorageCharge::new(resources),
        })
    }

    /// Allocate a spool whose handle is not retained while waiting for work.
    pub(crate) fn create_parked(resources: &WriterResources) -> Result<Self> {
        let mut spool = Self::create(resources)?;
        spool.park();
        Ok(spool)
    }

    /// Release the OS handle, retaining ownership of the file and its cursor.
    /// Bare WASM has no handle to release and must retain the in-memory bytes.
    pub(crate) fn park(&mut self) {
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        self.file.park();
    }

    fn file(&mut self) -> std::io::Result<&mut SpoolStore> {
        Ok(&mut self.file)
    }

    #[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
    fn path_capacity(&self) -> usize {
        self.file.backing().lock().unwrap().path_capacity()
    }

    /// The spool's temporary file, if its bytes are on disk.
    #[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
    pub(crate) fn path(&self) -> Option<PathBuf> {
        self.file
            .backing()
            .lock()
            .unwrap()
            .path()
            .map(Path::to_path_buf)
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn rewind(&mut self) -> Result<()> {
        self.seek_to(0)
    }

    /// Moves the read/write cursor to an absolute offset.
    pub(crate) fn seek_to(&mut self, pos: u64) -> Result<()> {
        self.seek(SeekFrom::Start(pos))?;
        Ok(())
    }

    pub(crate) fn copy_to(
        &mut self,
        output: &mut dyn Write,
        resources: &WriterResources,
    ) -> Result<u64> {
        let result = (|| {
            self.rewind()?;
            let len = self.len();
            crate::write_stream::copy_in_blocks(self, len, output, resources)
        })();
        self.park();
        result
    }

    /// Copies `len` bytes starting at `start` to `output`, which is how a
    /// volume set takes one fragment of a member at a time.
    pub(crate) fn copy_range_to(
        &mut self,
        start: u64,
        len: u64,
        output: &mut dyn Write,
        resources: &WriterResources,
    ) -> Result<u64> {
        let result = (|| {
            self.seek_to(start)?;
            let copied = crate::write_stream::copy_in_blocks(self, len, output, resources)?;
            if copied != len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "spooled range is shorter than expected",
                )
                .into());
            }
            Ok(copied)
        })();
        self.park();
        result
    }
}

impl Spool {
    // Keep reservation/reconciliation identical for native and memory stores.
    // The operation also permits deterministic short-write regression tests.
    fn write_with(
        &mut self,
        buffer: &[u8],
        write: impl FnOnce(&mut SpoolStore, &[u8]) -> std::io::Result<usize>,
    ) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let end = self.pos.checked_add(buffer.len() as u64).ok_or_else(|| {
            std::io::Error::other(Error::InvalidArgument("spool length overflows u64"))
        })?;
        if let Some(charge) = &mut self.charge {
            charge
                .grow_to(self.len.max(end))
                .map_err(std::io::Error::other)?;
        }
        // Keep the reservation while the backing store grows. Release only the
        // unwritten allowance on errors or short writes; overwrites cost nothing.
        let result = self.file().and_then(|file| write(file, buffer));
        match result {
            Ok(written) if written != 0 => {
                self.pos += written as u64;
                self.len = self.len.max(self.pos);
            }
            _ => {}
        }
        if let Some(charge) = &mut self.charge {
            charge.shrink_to(self.len);
        }
        result
    }
}

impl Write for Spool {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.write_with(buffer, |file, bytes| file.write(bytes))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file()?.flush()
    }
}

impl Read for Spool {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.file()?.read(buffer)?;
        self.pos = self.pos.saturating_add(read as u64);
        Ok(read)
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Spool {
    pub(crate) fn into_source(mut self) -> EntrySource {
        self.park();
        let backing = self.file.backing().clone();
        let owner = Arc::new(self);
        EntrySource::from_opener(owner.len(), move || {
            Ok(Box::new(SpoolReader {
                file: SpoolStore::reader(backing.clone()),
                _owner: owner.clone(),
            }))
        })
    }
}

/// Bare WebAssembly's spool is already memory: its bytes become the source.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl Spool {
    pub(crate) fn into_source(mut self) -> EntrySource {
        let mut bytes = Vec::with_capacity(usize::try_from(self.len).unwrap_or(0));
        let read = self
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.read_to_end(&mut bytes));
        match read {
            Ok(_) => EntrySource::from_bytes(bytes),
            Err(error) => {
                let message = error.to_string();
                EntrySource::from_opener(self.len, move || {
                    Err(std::io::Error::other(message.clone()).into())
                })
            }
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
struct SpoolReader {
    file: SpoolStore,
    _owner: Arc<Spool>,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Read for SpoolReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buffer)
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Seek for SpoolReader {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        self.file.seek(from)
    }
}

impl Seek for Spool {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        self.pos = self.file()?.seek(from)?;
        Ok(self.pos)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        self.file.park();
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        let path = self
            .file
            .backing()
            .lock()
            .map_or(None, |mut backing| backing.close());
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        if let Some(Err(error)) = path.map(std::fs::remove_file) {
            if error.kind() != std::io::ErrorKind::NotFound {
                // The backing file may still occupy storage. Keep that debt in
                // the shared quota group instead of admitting replacement bytes.
                if let Some(charge) = &mut self.charge {
                    charge.bytes = 0;
                }
            }
        }
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        let mut used = self
            .budget
            .used
            .lock()
            .expect("memory budget lock poisoned");
        *used = used.saturating_sub(self.bytes);
        self.budget.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_default_budget_grows_with_threads_up_to_a_quarter_of_memory() {
        use super::*;

        const MIB: u64 = 1024 * 1024;
        let one = DEFAULT_WRITER_MEMORY_LIMIT;
        assert_eq!(scaled_writer_memory_limit(1, None), one);
        assert_eq!(scaled_writer_memory_limit(0, None), one);
        assert_eq!(scaled_writer_memory_limit(8, None), one + 7 * 160 * MIB);
        assert_eq!(
            scaled_writer_memory_limit(32, Some(8 * 1024 * MIB)),
            2 * 1024 * MIB
        );
        // A small machine keeps the one-thread default rather than shrinking it.
        assert_eq!(scaled_writer_memory_limit(32, Some(512 * MIB)), one);
        assert_eq!(scaled_writer_memory_limit(usize::MAX, None), u64::MAX);
        // A 2 GiB container on a 32-thread host gets a quarter of its limit.
        assert_eq!(scaled_writer_memory_limit(32, Some(2048 * MIB)), 512 * MIB);
    }

    #[test]
    fn a_new_budget_keeps_jobs_planned_as_before_unless_it_is_smaller() {
        use super::*;

        const MIB: u64 = 1024 * 1024;
        let raised = WriterResources::default().with_memory_limit(4096 * MIB);
        assert_eq!(raised.memory_limit(), 4096 * MIB);
        assert_eq!(
            raised.planning_memory_limit(),
            DEFAULT_WRITER_PLANNING_LIMIT
        );
        assert_eq!(raised.routing_memory_limit(), DEFAULT_WRITER_ROUTING_LIMIT);
        let at_default = WriterResources::default().with_memory_limit(DEFAULT_WRITER_MEMORY_LIMIT);
        assert_eq!(
            at_default.planning_memory_limit(),
            DEFAULT_WRITER_PLANNING_LIMIT
        );
        assert_eq!(
            at_default.routing_memory_limit(),
            DEFAULT_WRITER_ROUTING_LIMIT
        );
        let one_thread =
            WriterResources::with_default_planning(scaled_writer_memory_limit(1, None));
        assert_eq!(one_thread.memory_limit(), DEFAULT_WRITER_MEMORY_LIMIT);
        assert_eq!(
            one_thread.planning_memory_limit(),
            DEFAULT_WRITER_PLANNING_LIMIT
        );
        assert_eq!(
            one_thread.routing_memory_limit(),
            DEFAULT_WRITER_ROUTING_LIMIT
        );
        let lowered = WriterResources::default().with_memory_limit(64 * MIB);
        assert_eq!(lowered.memory_limit(), 64 * MIB);
        assert_eq!(lowered.planning_memory_limit(), 64 * MIB);
        assert_eq!(lowered.routing_memory_limit(), 64 * MIB);
        let quota = WriterResources::default()
            .with_max_memory_bytes(MIB)
            .with_memory_limit(512 * MIB);
        assert_eq!(quota.max_memory_bytes(), Some(MIB));
    }

    #[test]
    fn entry_source_length_helpers_handle_empty_data_and_length_errors() {
        use super::*;

        let empty = EntrySource::from_bytes(Arc::<[u8]>::from(&b""[..]));
        assert!(empty.is_empty().unwrap());
        assert!(format!("{empty:?}").contains("len: Some(0)"));

        let nonempty = EntrySource::from_bytes(Arc::<[u8]>::from(&b"x"[..]));
        assert!(!nonempty.is_empty().unwrap());

        let missing =
            EntrySource::from_path(crate::scratch::case("missing-source").join("missing"));
        assert!(missing.is_empty().is_err());
        assert!(format!("{missing:?}").contains("len: None"));
    }

    #[test]
    fn preparation_refusal_is_one_shot_and_releases_the_charge() {
        use super::preparation::Bytes;
        use super::*;
        use std::sync::atomic::Ordering;

        let (resources, attempts) = WriterResources::default().refuse_preparation_growth_at(0);
        assert_eq!(
            Bytes::zeroed(1, &resources).unwrap_err(),
            Error::WriterFailure("injected preparation admission failure")
        );
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert_eq!(
            *resources
                .preparation_budget
                .as_ref()
                .unwrap()
                .used
                .lock()
                .unwrap(),
            0
        );
        drop(Bytes::zeroed(1, &resources).unwrap());
        assert_eq!(
            *resources
                .preparation_budget
                .as_ref()
                .unwrap()
                .used
                .lock()
                .unwrap(),
            0
        );
    }
    #[test]
    fn workspace_admission_reports_preexisting_cancellation_before_budget_checks() {
        use super::*;

        let cancellation = WriteCancellation::new();
        cancellation.cancel();
        let resources = WriterResources::new(1).with_cancellation(cancellation);
        assert!(matches!(
            resources.acquire_cancellable(2, 0, &|| false),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            resources.acquire_cancellable(1, 0, &|| true),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            resources.acquire_serialising_cancellable(1, &|| {
                panic!("pre-cancelled resources called the progress callback")
            }),
            Err(Error::Cancelled)
        ));
        assert_eq!(resources.workspace_in_use(), 0);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_rejects_length_overflow_before_writing_or_charging() {
        use super::*;

        let root = crate::scratch::case("spool-length-overflow");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(16);
        let mut spool = Spool::create(&resources).unwrap();
        spool.pos = u64::MAX;
        let error = spool.write(b"ab").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(spool.len, 0);
        assert_eq!(spool_used(&resources), 0);
    }

    #[test]
    fn writer_memory_reader_retains_payload_after_source_drop() {
        use super::*;
        let resources = WriterResources::default().with_max_memory_bytes(8192);
        let payload = Arc::new(vec![42; 4096]);
        let source = EntrySource::share_with_writer(&payload, &resources).unwrap();
        let retained = resources.managed_memory_in_use();
        assert!(retained >= 4096);
        let mut reader = source.open().unwrap();
        drop(source);
        assert!(resources.managed_memory_in_use() > retained);
        assert_eq!(Arc::strong_count(&payload), 2);
        let mut bytes = [0; 4096];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [42; 4096]);
        drop(reader);
        assert_eq!(resources.managed_memory_in_use(), 0);
        assert_eq!(Arc::strong_count(&payload), 1);
    }

    #[test]
    fn shared_writer_payload_is_the_callers_buffer_with_or_without_a_quota() {
        use super::*;
        for resources in [
            WriterResources::default(),
            WriterResources::default().with_max_memory_bytes(8192),
        ] {
            let payload = Arc::new((0..4096).map(|byte| byte as u8).collect::<Vec<_>>());
            let source = EntrySource::share_with_writer(&payload, &resources).unwrap();
            assert_eq!(Arc::strong_count(&payload), 2);
            assert_eq!(source.len().unwrap(), 4096);
            let mut bytes = Vec::new();
            source.open().unwrap().read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, *payload);
            drop(source);
            assert_eq!(Arc::strong_count(&payload), 1);
            assert_eq!(resources.managed_memory_in_use(), 0);
        }
    }

    use super::*;
    fn spool_used(resources: &WriterResources) -> u64 {
        *resources
            .spool_budget
            .as_ref()
            .unwrap()
            .used
            .lock()
            .unwrap()
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_path_capacity_survives_parking_and_refuses_before_file_creation() {
        let root = crate::scratch::case("spool-path-capacity");
        let limited = crate::codec::workspace::Allowance::limited(1);
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_execution_allowance(limited.clone());
        assert_eq!(
            Spool::create(&resources).err().unwrap().kind(),
            crate::ErrorKind::ResourceLimit
        );
        assert_eq!(limited.used(), 0);
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
        let ledger = crate::codec::workspace::Allowance::limited(4096);
        let resources = resources.with_execution_allowance(ledger.clone());
        let mut spool = Spool::create(&resources).unwrap();
        let capacity = spool.path_capacity() as u64;
        assert_eq!(ledger.used(), capacity);
        spool.write_all(b"payload").unwrap();
        spool.park();
        assert_eq!(ledger.used(), capacity);
        let mut copied = Vec::new();
        spool
            .copy_to(&mut copied, &crate::WriterResources::default())
            .unwrap();
        assert_eq!(copied, b"payload");
        assert_eq!(ledger.used(), capacity);
        drop(spool);
        assert_eq!(ledger.used(), 0);
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
    }

    #[test]
    fn spool_reservations_refuse_arithmetic_overflow() {
        let resources = WriterResources::default().with_max_spool_bytes(u64::MAX);
        let mut first = StorageCharge::new(&resources).unwrap();
        let mut second = StorageCharge::new(&resources).unwrap();
        first.grow_to(u64::MAX).unwrap();
        assert_eq!(
            second.grow_to(1).unwrap_err(),
            Error::WriterSpoolLimitExceeded {
                limit: u64::MAX,
                required: u64::MAX,
                used: u64::MAX,
            }
        );
        drop(first);
        second.grow_to(1).unwrap();
        assert_eq!(spool_used(&resources), 1);
    }

    #[test]
    fn spool_quota_counts_live_extents_across_parking_and_overwrites() {
        let root = crate::scratch::case("spool-quota-extents");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(10);
        let mut first = Spool::create(&resources).unwrap();
        first.write_all(b"abcdef").unwrap();
        first.park();
        let mut second = Spool::create(&resources.clone()).unwrap();
        second.write_all(b"1234").unwrap();
        assert_eq!(spool_used(&resources), 10);
        let error = Error::from(second.write(b"x").unwrap_err());
        assert_eq!(
            error,
            Error::WriterSpoolLimitExceeded {
                limit: 10,
                required: 11,
                used: 10
            }
        );
        assert_eq!(second.len(), 4);
        first.seek_to(1).unwrap();
        first.write_all(b"XY").unwrap();
        assert_eq!(spool_used(&resources), 10);
        drop(second);
        assert_eq!(spool_used(&resources), 6);
        first.seek_to(9).unwrap();
        assert_eq!(spool_used(&resources), 6);
        first.write_all(b"Z").unwrap(); // charge the hole as well
        assert_eq!(spool_used(&resources), 10);
        let mut bytes = Vec::new();
        first
            .copy_to(&mut bytes, &crate::WriterResources::default())
            .unwrap();
        assert_eq!(bytes, b"aXYdef\0\0\0Z");
        drop(first);
        assert_eq!(spool_used(&resources), 0);
    }

    #[test]
    fn spool_short_writes_hold_then_reconcile_the_growth_reservation() {
        let root = crate::scratch::case("spool-quota-short-write");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(10);
        let mut spool = Spool::create(&resources).unwrap();
        let written = spool
            .write_with(b"0123456789", |file, bytes| {
                assert_eq!(spool_used(&resources), 10);
                file.write(&bytes[..3])
            })
            .unwrap();
        assert_eq!(written, 3);
        assert_eq!(spool.len(), 3);
        assert_eq!(spool_used(&resources), 3);
        spool.seek_to(9).unwrap();
        assert_eq!(
            spool
                .write_with(b"x", |_, _| {
                    assert_eq!(spool_used(&resources), 10);
                    Ok(0)
                })
                .unwrap(),
            0
        );
        assert_eq!(spool.len(), 3);
        assert_eq!(spool_used(&resources), 3);
        assert!(spool
            .write_with(b"xx", |_, _| panic!("refusal must precede backing I/O"))
            .is_err());
        assert_eq!(spool_used(&resources), 3);
    }

    #[test]
    fn spool_zero_limit_allows_empty_writes_but_no_growth() {
        let root = crate::scratch::case("spool-quota-zero");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(0);
        let mut spool = Spool::create(&resources).unwrap();
        spool.seek_to(100).unwrap();
        assert_eq!(spool.write(b"").unwrap(), 0);
        assert_eq!(spool.len(), 0);
        assert_eq!(spool_used(&resources), 0);
        assert!(matches!(
            Error::from(spool.write(b"x").unwrap_err()),
            Error::WriterSpoolLimitExceeded {
                limit: 0,
                required: 101,
                used: 0
            }
        ));
        assert_eq!(spool.len(), 0);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn failed_backing_write_releases_only_its_reservation() {
        let root = crate::scratch::case("spool-quota-io");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(10);
        let mut spool = Spool::create_on_disk(&resources).unwrap();
        spool.write_all(b"abc").unwrap();
        spool.park();
        let mut read_only = File::open(spool.path().unwrap()).unwrap();
        read_only.seek(SeekFrom::Start(3)).unwrap();
        spool.file.replace_file(read_only);
        assert!(spool.write_all(b"1234567").is_err());
        assert_eq!(spool_used(&resources), 3);
        assert_eq!(spool.len(), 3);
        spool.park();
        spool.write_all(b"1234567").unwrap();
        assert_eq!(spool_used(&resources), 10);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_sources_and_readers_retain_their_charge() {
        let root = crate::scratch::case("spool-quota-source");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(3);
        let mut spool = Spool::create(&resources).unwrap();
        spool.write_all(b"abc").unwrap();
        let source = spool.into_source();
        let mut reader = source.open().unwrap();
        drop(source);
        assert_eq!(spool_used(&resources), 3);
        let mut another = Spool::create(&resources).unwrap();
        assert!(another.write(b"x").is_err());
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
        drop(reader);
        another.write_all(b"xyz").unwrap();
        assert_eq!(spool_used(&resources), 3);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn concurrent_spool_growth_cannot_overbook_shared_resources() {
        let root = crate::scratch::case("spool-quota-concurrent");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(10);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let tx = tx.clone();
                let resources = resources.clone();
                scope.spawn(move || {
                    let mut spool = Spool::create(&resources).unwrap();
                    let result = spool.write_all(b"1234567").map_err(Error::from);
                    tx.send((spool, result)).unwrap();
                });
            }
        });
        drop(tx);
        let outcomes: Vec<_> = rx.into_iter().collect();
        assert_eq!(
            outcomes.iter().filter(|(_, result)| result.is_ok()).count(),
            1
        );
        assert_eq!(spool_used(&resources), 7);
        for (_, result) in &outcomes {
            if let Err(error) = result {
                assert_eq!(error.kind(), crate::ErrorKind::ResourceLimit);
            }
        }
        drop(outcomes);
        assert_eq!(spool_used(&resources), 0);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_cleanup_failure_retains_debt_in_the_quota_group() {
        let root = crate::scratch::case("spool-quota-cleanup");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(3);
        let mut spool = Spool::create_on_disk(&resources).unwrap();
        spool.write_all(b"abc").unwrap();
        spool.park();
        let original = spool.path().unwrap();
        // Force removal to fail without relying on root/Windows permissions.
        std::fs::rename(&original, root.join("orphan")).unwrap();
        std::fs::create_dir(&original).unwrap();
        drop(spool);
        assert_eq!(spool_used(&resources), 3);
        let mut another = Spool::create(&resources).unwrap();
        assert!(another.write_all(b"x").is_err());
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_cleanup_failure_without_quota_does_not_panic() {
        let root = crate::scratch::case("spool-unlimited-cleanup");
        let resources = WriterResources::default().with_temp_dir(&*root);
        let mut spool = Spool::create_on_disk(&resources).unwrap();
        spool.write_all(b"abc").unwrap();
        let original = spool.path().unwrap();
        std::fs::rename(&original, root.join("orphan")).unwrap();
        std::fs::create_dir(&original).unwrap();
        drop(spool);
        assert!(original.is_dir());
        assert_eq!(std::fs::read(root.join("orphan")).unwrap(), b"abc");
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_creation_accepts_the_maximum_sequence() {
        let root = crate::scratch::case("spool-max-sequence");
        let resources = WriterResources::default().with_temp_dir(&*root);
        let spool = Spool::create_with_sequence(&resources, || u64::MAX).unwrap();
        let path = root.join(format!(
            ".rars-spool-{}-ffffffffffffffff",
            std::process::id()
        ));
        assert_eq!(spool.path().unwrap(), path);
        assert!(path.is_file());
        drop(spool);
        assert!(!path.exists());
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_creation_retries_collisions_and_reports_exhaustion() {
        let root = crate::scratch::case("spool-name-collision");
        let name = |sequence| format!(".rars-spool-{}-{sequence:016x}", std::process::id());
        std::fs::write(root.join(name(0)), b"occupied").unwrap();
        let resources = WriterResources::default().with_temp_dir(&*root);
        let mut sequence = 0;
        let spool = Spool::create_with_sequence(&resources, || {
            let value = sequence;
            sequence += 1;
            value
        })
        .unwrap();
        assert_eq!(sequence, 2);
        assert_eq!(spool.path().unwrap(), root.join(name(1)));
        drop(spool);

        for sequence in 1..128 {
            std::fs::write(root.join(name(sequence)), b"occupied").unwrap();
        }
        let mut sequence = 0;
        let error = Spool::create_with_sequence(&resources, || {
            let value = sequence;
            sequence += 1;
            value
        })
        .err()
        .unwrap();
        assert_eq!(sequence, 128);
        assert_eq!(error.kind(), crate::ErrorKind::Io);
        assert_eq!(std::fs::read(root.join(name(0))).unwrap(), b"occupied");

        let missing = WriterResources::default().with_temp_dir(root.join("missing"));
        let error = Spool::create_with_sequence(&missing, || 0).err().unwrap();
        assert_eq!(error.kind(), crate::ErrorKind::Io);
    }

    #[test]
    fn spool_quota_is_released_on_unwind() {
        let root = crate::scratch::case("spool-quota-unwind");
        let resources = WriterResources::default()
            .with_temp_dir(&*root)
            .with_max_spool_bytes(3);
        let result = std::panic::catch_unwind(|| {
            let mut spool = Spool::create(&resources).unwrap();
            spool.write_all(b"abc").unwrap();
            panic!("injected unwind");
        });
        assert!(result.is_err());
        assert_eq!(spool_used(&resources), 0);
    }

    #[test]
    fn byte_sources_are_rewindable_without_copying() {
        let source = EntrySource::from_bytes(Arc::<[u8]>::from(&b"hello"[..]));
        let mut first = source.open().unwrap();
        let mut second = source.open().unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        first.read_to_end(&mut a).unwrap();
        second.read_to_end(&mut b).unwrap();
        assert_eq!(a, b"hello");
        assert_eq!(b, b"hello");
    }

    #[test]
    fn spool_tracks_length_across_seeks_and_overwrites() {
        let scratch = crate::scratch::case("rars-spool");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        let mut spool = Spool::create(&resources).unwrap();
        spool.write_all(b"0123456789").unwrap();
        assert_eq!(spool.len(), 10);

        // Rewriting earlier bytes must not extend the spool.
        spool.seek_to(4).unwrap();
        spool.write_all(b"ab").unwrap();
        assert_eq!(spool.len(), 10);

        // Writing past the end does extend it.
        spool.seek_to(9).unwrap();
        spool.write_all(b"xyz").unwrap();
        assert_eq!(spool.len(), 12);

        let mut copied = Vec::new();
        spool
            .copy_to(&mut copied, &crate::WriterResources::default())
            .unwrap();
        assert_eq!(copied, b"0123ab678xyz");
    }

    #[test]
    fn spool_reads_from_the_seeked_position() {
        let scratch = crate::scratch::case("rars-spool");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        let mut spool = Spool::create(&resources).unwrap();
        spool.write_all(b"abcdefgh").unwrap();
        spool.seek(SeekFrom::Start(3)).unwrap();

        let mut buffer = [0u8; 4];
        spool.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"defg");
        assert_eq!(spool.stream_position().unwrap(), 7);
    }

    #[test]
    fn parked_spools_preserve_cursor_and_release_handles_after_copy_errors() {
        let scratch = crate::scratch::case("parked-spool");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        let mut spool = Spool::create_parked(&resources).unwrap();
        spool.write_all(b"abcdef").unwrap();
        spool.seek_to(2).unwrap();
        spool.park();
        spool.write_all(b"XY").unwrap();
        spool.park();
        spool.write_all(b"Z").unwrap();
        assert_eq!(spool.len(), 6);
        let mut bytes = Vec::new();
        spool
            .copy_range_to(1, 4, &mut bytes, &crate::WriterResources::default())
            .unwrap();
        assert_eq!(bytes, b"bXYZ");
        struct FailingSink;
        impl Write for FailingSink {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(spool
            .copy_to(&mut FailingSink, &crate::WriterResources::default())
            .is_err());
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        assert!(spool.file.is_parked());
        assert!(spool
            .copy_range_to(0, 7, &mut Vec::new(), &crate::WriterResources::default())
            .is_err());
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        assert!(spool.file.is_parked());
        bytes.clear();
        spool
            .copy_to(&mut bytes, &crate::WriterResources::default())
            .unwrap();
        assert_eq!(bytes, b"abXYZf");
        drop(spool);
        assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    mod held_spools {
        use super::super::spool_store::MEMORY_SPOOL_LIMIT;
        use super::*;

        fn files(dir: &Path) -> usize {
            std::fs::read_dir(dir).unwrap().count()
        }

        #[test]
        fn a_small_spool_is_charged_memory_and_makes_no_file() {
            let root = crate::scratch::case("held-spool-small");
            let resources = WriterResources::default().with_temp_dir(&*root);
            let mut spool = Spool::create_parked(&resources).unwrap();
            spool.write_all(b"abcdef").unwrap();
            spool.seek_to(2).unwrap();
            spool.park();
            spool.write_all(b"XY").unwrap();
            spool.seek_to(9).unwrap();
            spool.write_all(b"!").unwrap();
            assert_eq!(spool.len(), 10);
            assert_eq!(files(&root), 0);
            assert!(spool.path().is_none());
            assert_eq!(resources.workspace_in_use(), 4096);
            let mut bytes = Vec::new();
            spool
                .copy_range_to(1, 4, &mut bytes, &crate::WriterResources::default())
                .unwrap();
            assert_eq!(bytes, b"bXYe");
            let source = spool.into_source();
            let mut read = Vec::new();
            source.open().unwrap().read_to_end(&mut read).unwrap();
            assert_eq!(read, b"abXYef\0\0\0!");
            assert_eq!(files(&root), 0);
            drop(source);
            assert_eq!(resources.workspace_in_use(), 0);
        }

        #[test]
        fn a_spool_past_the_limit_moves_to_disk_mid_write() {
            let root = crate::scratch::case("held-spool-large");
            let resources = WriterResources::default()
                .with_temp_dir(&*root)
                .with_max_spool_bytes(u64::MAX);
            let data: Vec<u8> = (0..MEMORY_SPOOL_LIMIT + 5000).map(|i| i as u8).collect();
            let mut spool = Spool::create(&resources).unwrap();
            let (head, tail) = data.split_at(MEMORY_SPOOL_LIMIT - 3000);
            spool.write_all(head).unwrap();
            assert_eq!(files(&root), 0);
            assert!(resources.workspace_in_use() >= head.len() as u64);
            spool.write_all(tail).unwrap();
            assert_eq!(files(&root), 1);
            assert_eq!(resources.workspace_in_use(), 0);
            assert_eq!(spool_used(&resources), data.len() as u64);
            let mut copied = Vec::new();
            spool
                .copy_to(&mut copied, &crate::WriterResources::default())
                .unwrap();
            assert!(copied == data);
            drop(spool);
            assert_eq!(files(&root), 0);
            assert_eq!(spool_used(&resources), 0);
        }

        #[test]
        fn a_budget_refusing_growth_sends_the_spool_to_disk() {
            let root = crate::scratch::case("held-spool-tight");
            let limit = 8 * 1024;
            let resources = WriterResources::new(limit).with_temp_dir(&*root);
            let mut spool = Spool::create(&resources).unwrap();
            spool.write_all(&[1; 4096]).unwrap();
            assert_eq!(files(&root), 0);
            // Doubling would hold the old 4 KiB beside a new 8 KiB.
            spool.write_all(&[2; 4096]).unwrap();
            assert_eq!(files(&root), 1);
            assert_eq!(resources.workspace_in_use(), 0);
            assert!(resources.workspace_peak() <= limit);
            let mut copied = Vec::new();
            spool
                .copy_to(&mut copied, &crate::WriterResources::default())
                .unwrap();
            assert_eq!(copied[..4096], [1; 4096]);
            assert_eq!(copied[4096..], [2; 4096]);
        }

        #[test]
        fn a_held_spool_does_not_grow_while_an_acquirer_waits() {
            let resources = WriterResources::new(1 << 20);
            let budget = resources.budget.clone();
            let _waiting = Waiting::new(&budget.waiting);
            let root = crate::scratch::case("held-spool-waiter");
            let resources = resources.with_temp_dir(&*root);
            let mut spool = Spool::create(&resources).unwrap();
            spool.write_all(b"payload").unwrap();
            assert_eq!(files(&root), 1);
            assert_eq!(resources.workspace_in_use(), 0);
        }

        #[test]
        fn acquirers_move_held_spools_to_disk_for_room() {
            let root = crate::scratch::case("held-spool-reclaim");
            let limit = 1 << 20;
            let resources = WriterResources::new(limit).with_temp_dir(&*root);
            let mut first = Spool::create(&resources).unwrap();
            first.write_all(&[3; 300 * 1024]).unwrap();
            let mut second = Spool::create(&resources).unwrap();
            second.write_all(&[4; 1000]).unwrap();
            let source = second.into_source();
            let mut reader = source.open().unwrap();
            let mut start = [0; 10];
            reader.read_exact(&mut start).unwrap();
            assert_eq!(files(&root), 0);

            // A non-waiting acquirer takes the room it needs and no more.
            let permit = resources.try_acquire(limit - 4096).unwrap();
            assert_eq!(files(&root), 1);
            drop(permit);
            // A waiting one moves the rest.
            let permit = resources.acquire(limit, 0).unwrap();
            assert_eq!(files(&root), 2);
            assert_eq!(resources.workspace_in_use(), limit);
            drop(permit);

            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).unwrap();
            assert_eq!(start.len() + rest.len(), 1000);
            assert!(rest.iter().all(|&byte| byte == 4));
            first.write_all(b"tail").unwrap();
            assert_eq!(first.len(), 300 * 1024 + 4);
            let mut copied = Vec::new();
            first
                .copy_to(&mut copied, &crate::WriterResources::default())
                .unwrap();
            assert!(copied[..300 * 1024].iter().all(|&byte| byte == 3));
            assert_eq!(&copied[300 * 1024..], b"tail");
            drop((first, reader, source));
            assert_eq!(files(&root), 0);
            assert_eq!(resources.workspace_in_use(), 0);
        }

        #[cfg(feature = "write")]
        #[test]
        fn a_growing_wave_moves_held_spools_to_disk_for_room() {
            let root = crate::scratch::case("held-spool-wave");
            let limit = 1 << 20;
            let resources = WriterResources::new(limit).with_temp_dir(&*root);
            let mut wave = resources.try_acquire(limit / 2).unwrap();
            let mut first = Spool::create(&resources).unwrap();
            first.write_all(&[5; 200 * 1024]).unwrap();
            let mut second = Spool::create(&resources).unwrap();
            second.write_all(&[6; 100 * 1024]).unwrap();
            assert_eq!(files(&root), 0);
            let held = resources.workspace_in_use() - limit / 2;
            assert!(held > limit / 4);

            // More than the budget holds, even with every spool moved: none move.
            assert!(!wave.try_grow_to(limit + 1));
            assert_eq!(files(&root), 0);
            assert_eq!(wave.bytes(), limit / 2);

            // Room for the next job once one spool is on disk: only that one moves.
            let free = limit - resources.workspace_in_use();
            assert!(wave.try_grow_to(limit / 2 + free + 1));
            assert_eq!(files(&root), 1);
            assert_eq!(wave.bytes(), limit / 2 + free + 1);
            assert!(resources.workspace_peak() <= limit);

            first.write_all(b"tail").unwrap();
            let mut copied = Vec::new();
            first
                .copy_to(&mut copied, &crate::WriterResources::default())
                .unwrap();
            assert!(copied[..200 * 1024].iter().all(|&byte| byte == 5));
            assert_eq!(&copied[200 * 1024..], b"tail");
            drop((first, second, wave));
            assert_eq!(files(&root), 0);
            assert_eq!(resources.workspace_in_use(), 0);
        }

        #[test]
        fn a_dropped_spool_is_never_moved_to_disk() {
            let root = crate::scratch::case("held-spool-closed");
            let resources = WriterResources::default().with_temp_dir(&*root);
            let mut spool = Spool::create(&resources).unwrap();
            spool.write_all(b"payload").unwrap();
            let backing = spool.file.backing().clone();
            drop(spool);
            assert!(backing.lock().unwrap().spill().unwrap().is_none());
            assert_eq!(files(&root), 0);
        }
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn spool_cleanup_owns_both_active_and_parked_files() {
        let scratch = crate::scratch::case("spool-cleanup");
        let resources = WriterResources::default().with_temp_dir(&*scratch);
        for parked in [false, true] {
            let mut spool = Spool::create_on_disk(&resources).unwrap();
            spool.write_all(b"private compressed payload").unwrap();
            let path = spool.path().unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
                    0
                );
            }
            if parked {
                spool.park();
            }
            assert!(path.exists());
            drop(spool);
            assert!(!path.exists());
        }
        let unwind = std::panic::catch_unwind(|| {
            let mut spool = Spool::create(&resources).unwrap();
            spool.write_all(b"unfinished").unwrap();
            panic!("injected failure");
        });
        assert!(unwind.is_err());
        assert_eq!(std::fs::read_dir(&*scratch).unwrap().count(), 0);
    }

    /// The legacy writers' rule: a member costing more than the whole limit is
    /// admitted, not refused, but only alone. The limit bounds how many run at
    /// once, never how large one is.
    #[test]
    fn an_oversized_member_is_admitted_alone_rather_than_refused() {
        let resources = WriterResources::new(100);
        let alone = resources
            .acquire_serialising_cancellable(10_000, &|| false)
            .unwrap();
        assert_eq!(*resources.budget.used.lock().unwrap(), 100);
        // A second one would have to wait for the first; asked not to wait, it
        // is cancelled rather than admitted beside it.
        let polls = AtomicU64::new(0);
        assert_eq!(
            resources
                .acquire_serialising_cancellable(10_000, &|| {
                    polls.fetch_add(1, Ordering::Relaxed) >= 2
                })
                .map(|_| ()),
            Err(Error::Cancelled)
        );
        drop(alone);
        assert!(resources
            .acquire_serialising_cancellable(10_000, &|| false)
            .is_ok());
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn admission_waits_can_be_cancelled_without_releasing_the_held_permit() {
        use std::sync::mpsc;
        use std::time::Duration;
        for via_callback in [false, true] {
            let cancel = WriteCancellation::new();
            let resources = WriterResources::new(100).with_cancellation(if via_callback {
                WriteCancellation::new()
            } else {
                cancel.clone()
            });
            let held = resources.acquire(100, 0).unwrap();
            let (entered_tx, entered_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let callback_cancel = cancel.clone();
            let worker = std::thread::spawn(move || {
                let polls = AtomicU64::new(0);
                let result = resources.acquire_cancellable(1, 0, &|| {
                    // Admission checks once before entering the budget and
                    // again before locking. The third poll proves a timed
                    // wait occurred while the permit was still held.
                    if polls.fetch_add(1, Ordering::Relaxed) >= 2 {
                        let _ = entered_tx.send(());
                    }
                    via_callback && callback_cancel.is_cancelled()
                });
                done_tx.send(result.map(|_| ())).unwrap();
                resources
            });
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            cancel.cancel();
            assert_eq!(
                done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Err(Error::Cancelled)
            );
            let resources = worker.join().unwrap();
            assert_eq!(*resources.budget.used.lock().unwrap(), 100);
            drop(held);
            assert_eq!(*resources.budget.used.lock().unwrap(), 0);
        }
    }

    #[test]
    fn oversized_workspace_is_rejected_before_waiting() {
        let resources = WriterResources::new(1024);
        assert!(matches!(
            resources.acquire(1025, 512),
            Err(Error::MemoryLimitExceeded { .. })
        ));
    }
}
