//! Cooperative reader cancellation, with observation local to an operation.
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

/// A shared one-way cancellation signal for archive readers.
/// Clone the token to cancel from another thread or an input/output callback.
/// Supply it through [`crate::ArchiveReadOptions::with_cancellation`]. A token
/// cannot be reset; create a new one for another operation after cancellation.
/// Parsing does not retain the token or apply it to later extraction.
///
/// Readers check before starting work, between headers and members, around
/// output callbacks, during bounded reads/writes, and periodically in decoder,
/// filter and VM loops. Parallel extraction joins admitted workers before
/// returning; workers check the signal before decoding and during codec work.
///
/// Cancellation is cooperative, without a wall-clock deadline. Blocked caller
/// I/O, key derivation, allocation, copies and individual checksum/crypto library
/// operations cannot be preempted. Once observed, cancellation returns
/// [`Error::Cancelled`] (possibly with entry/volume context). An unrelated error
/// is not replaced merely because the signal was set concurrently.
///
/// Partial output and earlier extracted members can remain. The call aborts;
/// it does not resume solid state, roll back sinks or refund output budgets.
#[derive(Clone, Debug, Default)]
pub struct ReadCancellation(Arc<AtomicBool>, Option<Arc<ReadCancellation>>);

/// Cancelled once `flag` is true, for one that something else sets, such as a
/// signal handler.
impl From<Arc<AtomicBool>> for ReadCancellation {
    fn from(flag: Arc<AtomicBool>) -> Self {
        Self(flag, None)
    }
}

impl ReadCancellation {
    /// Creates an uncancelled signal.
    pub fn new() -> Self {
        Self::default()
    }
    /// Create a signal which observes this token as well as its own cancellation.
    /// Cancelling the child never cancels its parent or siblings. This lets a
    /// scoped operation stop its workers without poisoning a caller-owned token.
    pub fn child(&self) -> Self {
        Self(
            Arc::new(AtomicBool::new(false)),
            Some(Arc::new(self.clone())),
        )
    }
    /// Signals cancellation to every clone. Calling this repeatedly is harmless.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    /// Returns whether any clone has signalled cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
            || self.1.as_ref().is_some_and(|parent| parent.is_cancelled())
    }
}

/// Per-operation cancellation, plus the read policy decoders need to see
/// without each one taking the whole of [`crate::ArchiveReadOptions`].
#[derive(Clone, Debug, Default)]
pub(crate) struct ReadControl {
    observation: Option<Arc<Observation>>,
    rar3_vm_programs: Rar3VmPrograms,
    decode_workers: DecodeWorkers,
    /// Fails a member whose stream ends short of its declared size even when
    /// its checksum matches; see `ArchiveReadOptions::strict_member_sizes`.
    strict_member_sizes: bool,
    /// Set under `ArchiveReadOptions::salvage`, to collect the header damage
    /// a parse reads past.
    damage: Option<Arc<crate::header_damage::DamageLog>>,
    /// `ArchiveReadOptions::max_member_output_bytes`, which under salvage
    /// also bounds how far a stream that runs past its declared size is
    /// decoded on into the window.
    run_on_limit: Option<u64>,
    /// What custom RAR 3 filter programs may still run in this operation,
    /// across all its members; set when they may run at all.
    vm_work: Option<Arc<Mutex<crate::codec::rarvm::VmWork>>>,
    /// Takes the block records of streamed RAR 5 members, for a mapped extraction.
    #[cfg(any(unix, windows))]
    pub(crate) block_log: Option<Arc<crate::rar50::BlockLog>>,
}

/// Whether RAR 3 decoding may run filter programs other than the six
/// standard ones, which always run as native code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Rar3VmPrograms {
    #[default]
    Refuse,
    Run,
}

/// Serial by default, so direct codec calls read no input past a member's end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DecodeWorkers {
    #[default]
    Serial,
    Auto,
    AtMost(usize),
}

#[derive(Debug)]
struct Observation {
    token: ReadCancellation,
    observed: AtomicBool,
    #[cfg(test)]
    checks_remaining: std::sync::atomic::AtomicUsize,
}

impl ReadControl {
    #[cfg(feature = "recovery")]
    pub(crate) fn cancellation(&self) -> Option<&ReadCancellation> {
        self.observation.as_ref().map(|state| &state.token)
    }
    pub(crate) fn is_enabled(&self) -> bool {
        self.observation.is_some()
    }
    pub(crate) fn for_options(options: &crate::ArchiveReadOptions<'_>) -> Self {
        let mut control = Self::new(options.cancellation);
        if options.allow_rar3_vm_programs {
            control.rar3_vm_programs = Rar3VmPrograms::Run;
            control.vm_work = Some(Arc::new(Mutex::new(
                crate::codec::rarvm::VmWork::with_floor(crate::codec::rarvm::VM_WORK_ARCHIVE_FLOOR),
            )));
        }
        control.decode_workers = options
            .rar50_decode_workers
            .map_or(DecodeWorkers::Auto, DecodeWorkers::AtMost);
        control.strict_member_sizes = options.strict_member_sizes;
        #[cfg(any(unix, windows))]
        {
            control.block_log = options.block_log.cloned();
        }
        if options.salvage {
            // A failed member's bytes must not depend on how far ahead
            // workers had decoded.
            control.decode_workers = DecodeWorkers::Serial;
            control.damage = Some(crate::header_damage::DamageLog::new());
            control.run_on_limit = options.max_member_output_bytes;
        }
        control
    }
    /// Whether to salvage: deliver what decodes and read past header damage.
    pub(crate) fn salvage(&self) -> bool {
        self.damage.is_some()
    }
    /// How many bytes a member's stream may decode to in all, under salvage,
    /// when it runs past its declared size and is decoded on into the window
    /// for a solid successor: the member output ceiling, if there is one.
    pub(crate) fn run_on_limit(&self) -> usize {
        self.run_on_limit.map_or(usize::MAX, |limit| {
            usize::try_from(limit).unwrap_or(usize::MAX)
        })
    }
    /// Records header damage a salvaging parse read past.
    pub(crate) fn report_damage(&self, offset: usize, kind: crate::HeaderDamageKind) {
        if let Some(log) = &self.damage {
            log.push(crate::HeaderDamage {
                offset: offset as u64,
                kind,
            });
        }
    }
    /// Drops the damage recorded for offsets in `range`.
    pub(crate) fn retract_damage(&self, range: std::ops::Range<usize>) {
        if let Some(log) = &self.damage {
            log.retract(range.start as u64..range.end as u64);
        }
    }
    /// The header damage recorded so far, in file order.
    pub(crate) fn take_damage(&self) -> Vec<crate::HeaderDamage> {
        self.damage
            .as_ref()
            .map(|log| log.take())
            .unwrap_or_default()
    }
    /// Checks a member that passed its checksum, but whose stream ended after
    /// `decoded` of its `declared` bytes. It passes unless sizes are strict.
    pub(crate) fn ended_early(&self, declared: u64, decoded: u64) -> Result<()> {
        if self.strict_member_sizes {
            Err(Error::MemberEndedEarly { declared, decoded })
        } else {
            Ok(())
        }
    }
    #[cfg_attr(
        any(
            not(feature = "parallel"),
            all(target_arch = "wasm32", target_os = "unknown")
        ),
        allow(dead_code)
    )]
    pub(crate) fn decode_workers(&self) -> DecodeWorkers {
        self.decode_workers
    }
    pub(crate) fn set_decode_workers(&mut self, workers: DecodeWorkers) {
        self.decode_workers = workers;
    }
    pub(crate) fn rar3_vm_programs(&self) -> Rar3VmPrograms {
        self.rar3_vm_programs
    }
    pub(crate) fn set_rar3_vm_programs(&mut self, programs: Rar3VmPrograms) {
        self.rar3_vm_programs = programs;
    }
    /// Makes this control draw custom VM program work from the same
    /// operation-wide budget as `other`, for members decoded under controls
    /// of their own.
    pub(crate) fn share_vm_work(&mut self, other: &Self) {
        self.vm_work.clone_from(&other.vm_work);
    }
    /// Runs `f` on the operation-wide custom VM program budget, if there is
    /// one.
    pub(crate) fn with_vm_work<T>(
        &self,
        f: impl FnOnce(&mut crate::codec::rarvm::VmWork) -> T,
    ) -> Option<T> {
        self.vm_work.as_ref().map(|work| {
            let mut work = work.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            f(&mut work)
        })
    }
    pub(crate) fn new(token: Option<&ReadCancellation>) -> Self {
        Self {
            observation: token.map(|token| {
                Arc::new(Observation {
                    token: token.clone(),
                    observed: AtomicBool::new(false),
                    #[cfg(test)]
                    checks_remaining: std::sync::atomic::AtomicUsize::new(usize::MAX),
                })
            }),
            ..Self::default()
        }
    }
    pub(crate) fn check(&self) -> Result<()> {
        if let Some(state) = &self.observation {
            #[cfg(test)]
            {
                let mut remaining = state.checks_remaining.load(Ordering::Relaxed);
                while remaining != usize::MAX {
                    match state.checks_remaining.compare_exchange_weak(
                        remaining,
                        remaining.saturating_sub(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(0) => {
                            state.token.cancel();
                            break;
                        }
                        Ok(_) => break,
                        Err(actual) => remaining = actual,
                    }
                }
            }
            if state.token.is_cancelled() {
                state.observed.store(true, Ordering::Relaxed);
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }
    /// Test-only checkpoint scheduling avoids races and wall-clock sleeps.
    #[cfg(test)]
    pub(crate) fn cancel_after_checks(&self, successful_checks: usize) {
        self.observation
            .as_ref()
            .expect("configured token")
            .checks_remaining
            .store(successful_checks, Ordering::Relaxed);
    }
    pub(crate) fn finish<T>(&self, result: Result<T>) -> Result<T> {
        // Do not turn a real error into cancellation just because the token was
        // signalled later. Restore only cancellation actually observed by this work.
        if self
            .observation
            .as_ref()
            .is_some_and(|s| s.observed.load(Ordering::Relaxed))
        {
            match result {
                Err(e) if e.kind() == crate::ErrorKind::Cancelled => Err(e),
                _ => Err(Error::Cancelled),
            }
        } else {
            result
        }
    }
    pub(crate) fn check_codec(&self) -> crate::codec::Result<()> {
        self.check().map_err(|_| crate::codec::Error::Cancelled)
    }
    pub(crate) fn reader<R>(&self, reader: R) -> ControlledReader<R> {
        ControlledReader {
            reader,
            control: self.clone(),
        }
    }
    pub(crate) fn write_all(
        &self,
        writer: &mut (impl Write + ?Sized),
        bytes: &[u8],
    ) -> io::Result<()> {
        if !self.is_enabled() {
            return writer.write_all(bytes);
        }
        let mut remaining = bytes;
        while !remaining.is_empty() {
            self.check().map_err(io::Error::other)?;
            match writer.write(&remaining[..remaining.len().min(64 * 1024)]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => remaining = &remaining[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.check().map_err(io::Error::other)
    }
    pub(crate) fn poller(&self) -> Poller {
        Poller {
            control: self.clone(),
            steps: 0,
            next_position: 0,
        }
    }
}

pub(crate) struct ControlledReader<R> {
    reader: R,
    control: ReadControl,
}
impl<R: Read> Read for ControlledReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.control.observation.is_none() {
            return self.reader.read(bytes);
        }
        self.control.check().map_err(io::Error::other)?;
        let len = bytes.len().min(64 * 1024);
        self.reader.read(&mut bytes[..len])
    }
}
impl<R: Seek> Seek for ControlledReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.control.check().map_err(io::Error::other)?;
        self.reader.seek(pos)
    }
}

pub(crate) struct Poller {
    control: ReadControl,
    steps: usize,
    next_position: usize,
}
impl Poller {
    // Bound both no-output symbol work and runs that expand large matches.
    // Inlined: decoders call this once per symbol, and without a control it
    // is a single test that should cost no call.
    #[inline]
    pub(crate) fn check(&mut self, position: usize) -> Result<()> {
        if self.control.observation.is_none() {
            return Ok(());
        }
        if self.steps == 0 || position >= self.next_position {
            self.control.check()?;
            self.steps = 4096;
            self.next_position = position.saturating_add(64 * 1024);
        }
        self.steps -= 1;
        Ok(())
    }
    #[inline]
    pub(crate) fn check_codec(&mut self, position: usize) -> crate::codec::Result<()> {
        self.check(position)
            .map_err(|_| crate::codec::Error::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block workers decode ahead of a failure, so a salvaged member's bytes
    /// would depend on how far they got.
    #[test]
    fn salvage_decodes_serially_whatever_workers_are_asked_for() {
        let options = crate::ArchiveReadOptions::new()
            .with_rar50_decode_workers(8)
            .with_salvage(true);
        assert_eq!(
            ReadControl::for_options(&options).decode_workers(),
            DecodeWorkers::Serial
        );
    }

    #[test]
    fn child_cancellation_is_local_but_parent_cancellation_propagates() {
        let parent = ReadCancellation::new();
        let first = parent.child();
        let second = parent.child();
        let nested = second.child();
        first.cancel();
        assert!(!parent.is_cancelled());
        assert!(!second.is_cancelled());
        assert!(!nested.is_cancelled());
        parent.cancel();
        assert!(second.is_cancelled());
        assert!(nested.is_cancelled());
        assert!(parent.child().is_cancelled());
    }

    #[test]
    fn a_token_follows_the_flag_it_was_made_from() {
        let flag = Arc::new(AtomicBool::new(false));
        let token = ReadCancellation::from(Arc::clone(&flag));
        assert!(!token.is_cancelled());
        flag.store(true, Ordering::SeqCst);
        assert!(token.is_cancelled());
        assert!(token.child().is_cancelled());
    }

    #[test]
    fn cancellation_observation_is_local_and_survives_error_adapters() {
        let token = ReadCancellation::new();
        let observed = ReadControl::new(Some(&token));
        let unrelated = ReadControl::new(Some(&token));
        token.clone().cancel();
        assert!(observed.check().is_err());
        assert_eq!(
            observed
                .finish::<()>(Err(Error::WrongPasswordOrCorruptData))
                .unwrap_err()
                .kind(),
            crate::ErrorKind::Cancelled
        );
        assert!(matches!(
            unrelated.finish::<()>(Err(Error::WrongPasswordOrCorruptData)),
            Err(Error::WrongPasswordOrCorruptData)
        ));
    }

    #[test]
    fn reader_bounds_reads_and_preserves_the_cancellation_sentinel() {
        struct Source {
            token: ReadCancellation,
            calls: usize,
        }
        impl Read for Source {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                assert!(bytes.len() <= 64 * 1024);
                self.token.cancel();
                bytes.fill(42);
                Ok(bytes.len())
            }
        }
        let token = ReadCancellation::new();
        let control = ReadControl::new(Some(&token));
        let mut source = Source { token, calls: 0 };
        let mut reader = control.reader(&mut source);
        let mut bytes = vec![0; 128 * 1024];
        assert_eq!(reader.read(&mut bytes).unwrap(), 64 * 1024);
        let err = Error::from(reader.read(&mut bytes).unwrap_err());
        assert_eq!(err.kind(), crate::ErrorKind::Cancelled);
        assert_eq!(source.calls, 1);
    }

    #[test]
    fn polling_bounds_both_output_and_no_output_work() {
        for output in [false, true] {
            let token = ReadCancellation::new();
            let control = ReadControl::new(Some(&token));
            control.cancel_after_checks(1);
            let mut poller = control.poller();
            poller.check(0).unwrap();
            if output {
                assert!(poller.check(64 * 1024).is_err());
            } else {
                for _ in 1..4096 {
                    poller.check(0).unwrap();
                }
                assert!(poller.check(0).is_err());
            }
        }
    }

    #[test]
    fn controlled_write_retries_interrupts_and_preserves_failures() {
        struct ScriptedWriter {
            replies: std::collections::VecDeque<io::Result<usize>>,
            written: Vec<u8>,
        }
        impl Write for ScriptedWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let count = self.replies.pop_front().expect("unexpected write")?;
                self.written.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let token = ReadCancellation::new();
        let control = ReadControl::new(Some(&token));
        let mut writer = ScriptedWriter {
            replies: [Err(io::ErrorKind::Interrupted.into()), Ok(1), Ok(2)].into(),
            written: Vec::new(),
        };
        control.write_all(&mut writer, b"abc").unwrap();
        assert_eq!(writer.written, b"abc");
        assert!(writer.replies.is_empty());

        for (reply, kind) in [
            (Ok(0), io::ErrorKind::WriteZero),
            (
                Err(io::ErrorKind::BrokenPipe.into()),
                io::ErrorKind::BrokenPipe,
            ),
        ] {
            let mut writer = ScriptedWriter {
                replies: [reply].into(),
                written: Vec::new(),
            };
            assert_eq!(
                control.write_all(&mut writer, b"x").unwrap_err().kind(),
                kind
            );
            assert!(writer.written.is_empty());
        }

        struct CancelAfterWrite(ReadCancellation);
        impl Write for CancelAfterWrite {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.cancel();
                Ok(bytes.len().min(1))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let error = control
            .write_all(&mut CancelAfterWrite(token), b"abc")
            .unwrap_err();
        assert_eq!(Error::from(error).kind(), crate::ErrorKind::Cancelled);
    }
}
