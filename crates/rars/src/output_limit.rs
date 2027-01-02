//! Output admission and a writer guard whose error survives I/O adapters.
#[cfg(test)]
use crate::ArchiveReadOptions;
use crate::{Error, Result};
use std::io::{self, Write};

pub(crate) fn check(limit: Option<u64>, required: u64, name: &[u8]) -> Result<()> {
    if let Some(limit) = limit.filter(|limit| required > *limit) {
        return Err(error(limit, required, name));
    }
    Ok(())
}

fn error(limit: u64, required: u64, name: &[u8]) -> Error {
    Error::LimitExceeded(crate::LimitDetail::new(
        crate::LimitKind::MemberOutput,
        limit,
        required,
    ))
    .at_entry(name.to_vec(), "limiting output")
}

/// Owned by one sequential extraction operation, including all its volumes.
/// Declarations admit work; only bytes accepted by the logical output sink charge it.
pub(crate) struct OutputBudget {
    pub(crate) control: crate::read_control::ReadControl,
    member_limit: Option<u64>,
    total_limit: Option<u64>,
    used: u64,
    skip_limit: Option<u64>,
    skipped: u64,
    /// The current member is a solid one decoded only to be thrown away: it
    /// charges the skip budget instead of the output ceilings.
    discarding: bool,
}

impl OutputBudget {
    pub(crate) fn new(options: crate::ArchiveReadOptions<'_>) -> Self {
        Self {
            control: crate::read_control::ReadControl::for_options(&options),
            member_limit: options.max_member_output_bytes,
            total_limit: options.max_total_output_bytes,
            used: 0,
            skip_limit: options.solid_skip_budget,
            skipped: 0,
            discarding: false,
        }
    }

    pub(crate) fn is_limited(&self) -> bool {
        self.member_limit.is_some() || self.total_limit.is_some() || self.discarding
    }

    /// Whether a skipped solid member may be decoded and discarded instead.
    pub(crate) fn can_discard(&self) -> bool {
        self.skip_limit.is_some()
    }

    pub(crate) fn is_discarding(&self) -> bool {
        self.discarding
    }

    /// Sets whether the next member is decoded only to be discarded.
    pub(crate) fn set_discarding(&mut self, discarding: bool) {
        self.discarding = discarding && self.can_discard();
    }

    fn skip_error(&self, limit: u64, additional: u64) -> Error {
        Error::LimitExceeded(crate::LimitDetail::new(
            crate::LimitKind::SolidSkipBudget,
            limit,
            self.skipped.saturating_add(additional),
        ))
    }

    pub(crate) fn check(&self, required: u64, name: &[u8]) -> Result<()> {
        self.control.check()?;
        if self.discarding {
            let limit = self.skip_limit.unwrap_or(u64::MAX);
            if required > limit - self.skipped {
                return Err(self
                    .skip_error(limit, required)
                    .at_entry(name.to_vec(), "limiting output"));
            }
            return Ok(());
        }
        check(self.member_limit, required, name)?;
        if let Some(limit) = self.total_limit {
            if required > limit - self.used {
                return Err(self
                    .total_error(limit, required)
                    .at_entry(name.to_vec(), "limiting output"));
            }
        }
        Ok(())
    }

    fn total_error(&self, limit: u64, additional: u64) -> Error {
        Error::LimitExceeded(
            crate::LimitDetail::new(
                crate::LimitKind::TotalOutput,
                limit,
                self.used.saturating_add(additional),
            )
            .with_used(self.used),
        )
    }

    pub(crate) fn run<W: Write, T>(
        &mut self,
        name: &[u8],
        writer: W,
        work: impl FnOnce(&mut LimitedWriter<'_, W>) -> Result<T>,
    ) -> Result<T> {
        self.control.check()?;
        let mut guarded = LimitedWriter {
            writer,
            budget: self,
            written: 0,
            exceeded: None,
            sink_error: None,
        };
        let result = work(&mut guarded);
        let (exceeded, sink_error) = (guarded.exceeded, guarded.sink_error);
        self.conclude(name, exceeded, sink_error, result)
    }

    pub(crate) fn run_verified<W: Write>(
        &mut self,
        name: &[u8],
        mut writer: W,
        work: impl FnOnce(&mut LimitedWriter<'_, &mut W>) -> Result<()>,
    ) -> Result<()> {
        self.run(name, &mut writer, work)?;
        crate::extraction_control::flush_verified(&self.control, name, &mut writer)
    }

    /// Shared with a member written on another thread, so its errors read as [`Self::run`]'s.
    pub(crate) fn conclude<T>(
        &self,
        name: &[u8],
        exceeded: Option<Error>,
        sink_error: Option<Error>,
        result: Result<T>,
    ) -> Result<T> {
        // Older decoders/error adapters may wrap or replace the sentinel. Keep
        // the refusal out of band so it cannot become bad-password/checksum/I/O.
        // Also preserve destination failures that legacy codecs turn into
        // generic decode errors, including the original I/O source.
        match (exceeded, sink_error) {
            (Some(error), _) => Err(error.at_entry(name.to_vec(), "limiting output")),
            (None, Some(error)) => Err(error.at_entry(name.to_vec(), "extracting")),
            (None, None) => self
                .control
                .finish(result)
                .and_then(|value| self.control.check().map(|()| value))
                .map_err(|error| {
                    if error.kind() == crate::ErrorKind::Cancelled
                        && error.entry_context().is_none()
                    {
                        error.at_entry(name.to_vec(), "extracting")
                    } else {
                        error
                    }
                }),
        }
    }
}

#[cfg(test)]
pub(crate) fn run<W: Write, T>(
    limit: Option<u64>,
    name: &[u8],
    writer: W,
    work: impl FnOnce(&mut LimitedWriter<'_, W>) -> Result<T>,
) -> Result<T> {
    let mut options = ArchiveReadOptions::new();
    options.max_member_output_bytes = limit;
    OutputBudget::new(options).run(name, writer, work)
}

pub(crate) struct LimitedWriter<'a, W> {
    writer: W,
    budget: &'a mut OutputBudget,
    written: u64,
    exceeded: Option<Error>,
    sink_error: Option<Error>,
}

impl<W: Write> LimitedWriter<'_, W> {
    fn remember_sink_result<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|error| {
            // write_all retries Interrupted; it is not a terminal sink failure.
            if error.kind() == io::ErrorKind::Interrupted {
                return error;
            }
            let kind = error.kind();
            let error = Error::from(error);
            self.sink_error.get_or_insert_with(|| error.clone());
            io::Error::new(kind, error)
        })
    }

    fn write_sink(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = match self.writer.write(bytes) {
            Ok(0) if !bytes.is_empty() => Err(io::ErrorKind::WriteZero.into()),
            result => result,
        };
        self.remember_sink_result(result)
    }
}

impl<W: Write> Write for LimitedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.budget.control.check().map_err(io::Error::other)?;
        if !self.budget.is_limited() {
            let len = if self.budget.control.is_enabled() {
                bytes.len().min(64 * 1024)
            } else {
                bytes.len()
            };
            return self.write_sink(&bytes[..len]);
        }
        if self.budget.discarding {
            let limit = self.budget.skip_limit.unwrap_or(u64::MAX);
            let count = bytes.len() as u64;
            if self.exceeded.is_none() && count > limit - self.budget.skipped {
                self.exceeded = Some(self.budget.skip_error(limit, count));
            }
            if self.exceeded.is_some() {
                return Err(io::Error::other("solid skip budget exceeded"));
            }
            let n = self.write_sink(&bytes[..bytes.len().min(64 * 1024)])?;
            self.budget.skipped += n as u64;
            return Ok(n);
        }
        if self.exceeded.is_none() {
            let count = bytes.len() as u64;
            if let Some(limit) = self.budget.member_limit {
                if count > limit - self.written {
                    self.exceeded = Some(Error::LimitExceeded(crate::LimitDetail::new(
                        crate::LimitKind::MemberOutput,
                        limit,
                        self.written.saturating_add(count),
                    )));
                }
            }
            if self.exceeded.is_none() {
                if let Some(limit) = self.budget.total_limit {
                    if count > limit - self.budget.used {
                        self.exceeded = Some(self.budget.total_error(limit, count));
                    }
                }
            }
        }
        if self.exceeded.is_some() {
            return Err(io::Error::other("output limit exceeded"));
        }
        let len = if self.budget.control.is_enabled() {
            bytes.len().min(64 * 1024)
        } else {
            bytes.len()
        };
        let n = self.write_sink(&bytes[..len])?;
        if self.budget.member_limit.is_some() {
            self.written += n as u64;
        }
        if self.budget.total_limit.is_some() {
            self.budget.used += n as u64;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.budget.control.check().map_err(io::Error::other)?;
        let result = self.writer.flush();
        self.remember_sink_result(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_sink_writes_retry_without_latching_a_failure() {
        struct InterruptedOnce(bool);
        impl Write for InterruptedOnce {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, false) {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            max_total_output_bytes: Some(3),
            ..Default::default()
        });
        budget
            .run(b"member", InterruptedOnce(true), |w| {
                w.write_all(b"abc").map_err(Error::from)
            })
            .unwrap();
        assert_eq!(budget.used, 3);
    }

    #[test]
    fn zero_writes_and_flush_errors_survive_lossy_codec_adapters() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        for flush in [false, true] {
            let mut budget = OutputBudget::new(ArchiveReadOptions::new());
            let error = budget
                .run(b"member", Broken, |w| {
                    assert_eq!(w.write(b"").unwrap(), 0);
                    if flush {
                        assert!(w.flush().is_err());
                    } else {
                        assert!(w.write_all(b"a").is_err());
                    }
                    Err::<(), _>(Error::InvalidHeader("lossy adapter"))
                })
                .unwrap_err();
            let expected = if flush {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::WriteZero
            };
            assert!(matches!(error.root_cause(), Error::Io(e) if e.kind == expected));
            assert_eq!(error.entry_context().unwrap().0, b"member");
        }
    }

    #[test]
    fn cancellation_survives_adapters_without_refunding_or_hiding_quota_refusal() {
        let token = crate::ReadCancellation::new();
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            cancellation: Some(&token),
            max_total_output_bytes: Some(4),
            ..Default::default()
        });
        let err = budget
            .run(b"member", io::sink(), |w| {
                w.write_all(b"ab")?;
                token.cancel();
                assert!(w.write_all(b"c").is_err());
                Err::<(), _>(Error::WrongPasswordOrCorruptData)
            })
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::Cancelled);
        assert_eq!(err.entry_context().unwrap().0, b"member");
        assert_eq!(budget.used, 2);

        let token = crate::ReadCancellation::new();
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            cancellation: Some(&token),
            max_total_output_bytes: Some(0),
            ..Default::default()
        });
        let err = budget
            .run(b"member", io::sink(), |w| {
                assert!(w.write_all(b"a").is_err());
                token.cancel();
                assert!(w.write_all(b"b").is_err());
                Err::<(), _>(Error::WrongPasswordOrCorruptData)
            })
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::ResourceLimit);
        assert_eq!(budget.used, 0);
    }
    #[test]
    fn total_accounting_survives_short_writes_and_later_errors() {
        struct Short;
        impl Write for Short {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                Ok(b.len().min(1))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            max_total_output_bytes: Some(6),
            ..Default::default()
        });
        budget.check(6, b"first").unwrap();
        // Admission is not a charge, and short writes do not count offered bytes twice.
        assert_eq!(budget.used, 0);
        let err = budget
            .run(b"first", Short, |w| {
                w.write_all(b"abc")?;
                Err::<(), _>(Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
                    expected: 1,
                    actual: 2,
                }))
            })
            .unwrap_err();
        assert!(matches!(
            err,
            Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { .. })
        ));
        assert_eq!(budget.used, 3);
        budget.check(3, b"second").unwrap();
        let err = budget
            .run(b"second", io::sink(), |w| {
                w.write_all(b"d")?;
                assert!(w.write_all(b"efg").is_err());
                assert!(w.write_all(b"x").is_err());
                Err::<(), _>(Error::WrongPasswordOrCorruptData)
            })
            .unwrap_err();
        let err = Error::InVolume {
            index: 1,
            source: Box::new(err),
        };
        assert_eq!(budget.used, 4);
        assert_eq!(err.kind(), crate::ErrorKind::ResourceLimit);
        assert_eq!(err.entry_context().unwrap().0, b"second");
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::TotalOutput,
                limit: 6,
                used: Some(4),
                required: 7,
                ..
            })
        ));
    }

    #[test]
    fn total_admission_and_runtime_use_overflow_safe_arithmetic() {
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            max_total_output_bytes: Some(u64::MAX),
            ..Default::default()
        });
        budget.used = u64::MAX - 1;
        budget.check(1, b"member").unwrap();
        let err = budget.check(2, b"member").unwrap_err();
        assert!(
            matches!(err.root_cause(), Error::LimitExceeded(crate::LimitDetail { kind: crate::LimitKind::TotalOutput, limit:u64::MAX, required:u64::MAX, used: Some(used), .. }) if *used == u64::MAX - 1)
        );
        budget
            .run(b"member", io::sink(), |w| {
                w.write_all(b"x")?;
                Ok(())
            })
            .unwrap();
        budget.check(0, b"empty").unwrap();
        let err = budget
            .run(b"member", io::sink(), |w| {
                w.write_all(b"x")?;
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::TotalOutput,
                used: Some(u64::MAX),
                ..
            })
        ));
    }

    #[test]
    fn member_precedence_and_total_only_refusal() {
        for (member, expected_member) in [(2, true), (3, false)] {
            let mut budget = OutputBudget::new(ArchiveReadOptions {
                max_member_output_bytes: Some(member),
                max_total_output_bytes: Some(2),
                ..Default::default()
            });
            for err in [
                budget.check(3, b"member").unwrap_err(),
                budget
                    .run(b"member", io::sink(), |w| {
                        w.write_all(b"abc")?;
                        Ok(())
                    })
                    .unwrap_err(),
            ] {
                assert_eq!(
                    matches!(
                        err.root_cause(),
                        Error::LimitExceeded(crate::LimitDetail {
                            kind: crate::LimitKind::MemberOutput,
                            ..
                        })
                    ),
                    expected_member
                );
                assert_eq!(err.kind(), crate::ErrorKind::ResourceLimit);
            }
            assert_eq!(budget.used, 0);
        }
    }

    #[test]
    fn total_guard_keeps_real_sink_errors_and_empty_output() {
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            max_total_output_bytes: Some(3),
            ..Default::default()
        });
        let mut empty = [].as_mut_slice();
        let err = budget
            .run(b"member", &mut empty, |w| {
                w.write_all(b"a")?;
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(err.root_cause(), Error::Io(e) if e.kind == io::ErrorKind::WriteZero));
        assert_eq!(budget.used, 0);
        let mut zero = OutputBudget::new(ArchiveReadOptions {
            max_total_output_bytes: Some(0),
            ..Default::default()
        });
        zero.run(b"empty", io::sink(), |w| {
            assert_eq!(w.write(b"")?, 0);
            Ok(())
        })
        .unwrap();
        assert_eq!(zero.used, 0);
    }
    #[test]
    fn refusal_is_latched_and_restored_after_error_remapping() {
        let mut out = Vec::new();
        let err = run(Some(3), b"member", &mut out, |w| {
            w.write_all(b"ab")?;
            assert!(w.write_all(b"cd").is_err());
            assert!(w.write_all(b"x").is_err());
            Err::<(), _>(Error::WrongPasswordOrCorruptData)
        })
        .unwrap_err();
        assert_eq!(out, b"ab");
        assert!(matches!(
            err.root_cause(),
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::MemberOutput,
                limit: 3,
                required: 4,
                ..
            })
        ));
        assert_eq!(err.kind(), crate::ErrorKind::ResourceLimit);
    }
    #[test]
    fn partial_writes_count_only_accepted_bytes_and_keep_sink_errors() {
        struct Short(Vec<u8>);
        impl Write for Short {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if self.0.len() == 3 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let n = b.len().min(1);
                self.0.extend_from_slice(&b[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut out = Short(Vec::new());
        let err = run(Some(4), b"member", &mut out, |w| {
            w.write_all(b"abcd")?;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(out.0, b"abc");
        assert!(
            matches!(err.root_cause(), Error::Io(e) if e.kind == io::ErrorKind::PermissionDenied)
        );
        let mut out = Vec::new();
        run(Some(3), b"member", &mut out, |w| {
            w.write_all(b"abc")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(out, b"abc");
        check(Some(u64::MAX), u64::MAX, b"member").unwrap();
    }

    #[test]
    fn discarded_output_charges_the_skip_budget_cumulatively_and_not_the_ceilings() {
        let mut budget = OutputBudget::new(ArchiveReadOptions {
            max_member_output_bytes: Some(2),
            max_total_output_bytes: Some(2),
            solid_skip_budget: Some(7),
            ..Default::default()
        });
        budget.set_discarding(true);
        budget.check(4, b"one").unwrap();
        budget
            .run(b"one", io::sink(), |writer| Ok(writer.write_all(b"1234")?))
            .unwrap();
        // Three left: a declared four is refused before decoding...
        let refused = budget.check(4, b"two").unwrap_err();
        assert!(matches!(
            refused.root_cause(),
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::SolidSkipBudget,
                limit: 7,
                required: 8,
                ..
            })
        ));
        // ...and so is output past what was declared.
        let error = budget
            .run(b"two", io::sink(), |writer| Ok(writer.write_all(b"5678")?))
            .unwrap_err();
        assert!(matches!(
            error.root_cause(),
            Error::LimitExceeded(crate::LimitDetail {
                kind: crate::LimitKind::SolidSkipBudget,
                limit: 7,
                ..
            })
        ));
        assert_eq!(error.entry_context().unwrap().0, b"two");

        // Kept output still charges the ceilings, not the skip budget.
        budget.set_discarding(false);
        budget.check(2, b"kept").unwrap();
        assert!(budget.check(3, b"kept").is_err());

        // Without a budget, nothing is discarded.
        let mut unbudgeted = OutputBudget::new(ArchiveReadOptions::new());
        unbudgeted.set_discarding(true);
        assert!(!unbudgeted.can_discard() && !unbudgeted.is_limited());
    }
}
