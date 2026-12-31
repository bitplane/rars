use crate::{ArchiveFamily, ArchiveMember, ArchiveReadOptions, Error, MemberOutcome, Result};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

/// Decision made before a member's payload is admitted or decoded.
pub enum ExtractionDecision {
    /// Decode and verify the member, writing its contents to this destination.
    Extract(Box<dyn Write>),
    /// Do not read, decrypt, decode or verify this member's payload.
    Skip,
    /// Finish successfully without processing this member or any later member.
    Stop,
}

/// Whether a controlled extraction visited every member or stopped by request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionOutcome {
    /// Reached the end; skipped members and explicitly continued failures were not verified.
    Complete,
    /// The callback requested an early stop.
    Stopped,
}

/// Response to a failed independent member's extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionErrorAction {
    /// Return the original extraction error.
    Abort,
    /// Keep any partial output and attempt the next independent member.
    Continue,
}

pub(crate) type ErrorHandler<'a> =
    dyn FnMut(&ArchiveMember, &Error) -> Result<ExtractionErrorAction> + 'a;

/// Completes a writer after all its data has been written and verified.
pub(crate) fn flush_verified(
    control: &crate::read_control::ReadControl,
    name: &[u8],
    writer: &mut dyn Write,
) -> Result<()> {
    control
        .check()
        .and_then(|()| writer.flush().map_err(Error::from))
        .map_err(|error| error.at_entry(name.to_vec(), "extracting"))
}

/// The handler [`ArchiveReadOptions::with_member_error_handler`] sets.
#[derive(Clone, Copy)]
pub(crate) struct MemberErrorHandler<'a>(
    pub(crate) &'a (dyn Fn(&ArchiveMember, &Error) -> Result<ExtractionErrorAction> + Sync),
);

impl std::fmt::Debug for MemberErrorHandler<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberErrorHandler(..)")
    }
}

/// What [`ArchiveReadOptions::with_member_verified`] sets.
#[derive(Clone, Copy)]
pub(crate) struct MemberVerified<'a>(pub(crate) &'a (dyn Fn() -> Result<()> + Sync));

impl std::fmt::Debug for MemberVerified<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberVerified(..)")
    }
}

/// Whether a resource limit belongs only to the member which raised it.
///
/// Continuing is safe only when the next member starts from fresh decoder
/// state. Operation-wide budgets and unknown future limit variants remain
/// terminal by default.
fn is_member_local_limit(error: &Error) -> bool {
    let Error::LimitExceeded(detail) = error.root_cause() else {
        return false;
    };
    matches!(
        detail.kind,
        crate::LimitKind::MemberOutput
            | crate::LimitKind::Rar50Dictionary
            | crate::LimitKind::Rar50BufferedDecode
            | crate::LimitKind::Rar50Scratch
            | crate::LimitKind::Rar50FilterMemory
            | crate::LimitKind::CodecWorkspace
    )
}

/// How the next member starts after a failed one the caller chose to pass over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resume {
    /// From fresh decoder state.
    Fresh,
    /// From the decoder state the failed member left, as unrar does, so a
    /// solid successor keeps what history there is.
    Solid,
}

/// Whether a run's password is known to open something in the archive, which
/// tells one member it doesn't open from a password that is wrong throughout.
#[derive(Debug, Default)]
pub(crate) struct PasswordProof(AtomicBool);

impl PasswordProof {
    fn is_known(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Asks `fits` about the archive, or a set's next volume, unless the
    /// password is proven already or no handler will be asked about a member.
    pub(crate) fn seek(
        &self,
        options: &ArchiveReadOptions<'_>,
        asks_handler: bool,
        fits: impl FnOnce(&[u8]) -> bool,
    ) {
        if self.is_known() || !asks_handler {
            return;
        }
        if let Some(password) = options.password {
            self.0.store(fits(password), Ordering::Relaxed);
        }
    }

    /// Told of each member that verified, in archive order, so that what
    /// follows is taken the same way at any thread count.
    pub(crate) fn verified(
        &self,
        options: &ArchiveReadOptions<'_>,
        member: impl FnOnce() -> ArchiveMember,
    ) {
        if self.is_known() || options.password.is_none() {
            return;
        }
        let meta = member().meta;
        // A wrong password can get a few bytes right by chance.
        let opened = meta.is_encrypted && !meta.is_directory && meta.unpacked_size >= 4;
        self.0.store(opened, Ordering::Relaxed);
    }

    /// What a failed member's error says once the password is taken into
    /// account. Only RAR 5 keeps a check that tells damage from another password.
    fn weigh(&self, member: &ArchiveMember, error: Error) -> Error {
        if !matches!(error.root_cause(), Error::WrongPasswordOrCorruptData) {
            return error;
        }
        let error = match (self.is_known(), member.meta.family) {
            (false, _) => error,
            (true, ArchiveFamily::Rar50Plus) => error.with_root_cause(Error::WrongMemberPassword),
            (true, _) => error.with_root_cause(Error::CorruptEncryptedData),
        };
        match error.entry_context() {
            Some(_) => error,
            None => error.at_entry(member.meta.name.clone(), "decoding"),
        }
    }
}

/// `None` when the member succeeded. Otherwise asks a handler whether to carry
/// on past it: the one passed to [`crate::ParsedFile::extract_with_control_and_errors`],
/// which refuses solid members, or else the one in the read options. With
/// neither, or when the handler aborts, returns the error.
pub(crate) fn finish_member(
    handler: &mut Option<&mut ErrorHandler<'_>>,
    options: ArchiveReadOptions<'_>,
    member: impl Fn() -> ArchiveMember,
    solid: bool,
    proof: &PasswordProof,
    result: Result<()>,
) -> Result<Option<Resume>> {
    finish(handler, options, member, solid, proof, result, false)
}

/// [`finish_member`] for a member split across volumes, once the volume
/// holding its end has been read, so that the walk can carry on past it.
/// Only the handler in the read options is asked, and never about a limit.
pub(crate) fn finish_split_member(
    options: ArchiveReadOptions<'_>,
    member: impl Fn() -> ArchiveMember,
    solid: bool,
    proof: &PasswordProof,
    error: Error,
) -> Result<Resume> {
    if error.kind() == crate::ErrorKind::ResourceLimit {
        return Err(error);
    }
    finish(&mut None, options, member, solid, proof, Err(error), true)
        .map(|resume| resume.expect("a failed member resumes or fails"))
}

fn finish(
    handler: &mut Option<&mut ErrorHandler<'_>>,
    options: ArchiveReadOptions<'_>,
    member: impl Fn() -> ArchiveMember,
    solid: bool,
    proof: &PasswordProof,
    result: Result<()>,
    split: bool,
) -> Result<Option<Resume>> {
    let resume = settle(handler, options, &member, solid, proof, result, split)?;
    let outcome = match resume {
        None => MemberOutcome::Verified,
        Some(_) => MemberOutcome::Failed,
    };
    options.member_ended(member, outcome);
    Ok(resume)
}

fn settle(
    handler: &mut Option<&mut ErrorHandler<'_>>,
    options: ArchiveReadOptions<'_>,
    member: impl FnOnce() -> ArchiveMember,
    solid: bool,
    proof: &PasswordProof,
    result: Result<()>,
    split: bool,
) -> Result<Option<Resume>> {
    let Err(error) = result.and_then(|()| options.tell_verified()) else {
        proof.verified(&options, member);
        return Ok(None);
    };
    let explicit = handler.is_some();
    if error.kind() == crate::ErrorKind::Cancelled
        || (error.kind() == crate::ErrorKind::ResourceLimit
            && (explicit || solid || !is_member_local_limit(&error)))
    {
        return Err(error);
    }
    if explicit && solid {
        return Err(error);
    }
    if !explicit && options.member_errors.is_none() {
        return Err(error);
    }
    options.check_cancelled()?;
    let member = member();
    if !split && (member.meta.is_split_before || member.meta.is_split_after) {
        return Err(error);
    }
    let error = proof.weigh(&member, error);
    let action = match (handler.as_mut(), options.member_errors) {
        (Some(handler), _) => handler(&member, &error)?,
        (None, Some(MemberErrorHandler(handler))) => handler(&member, &error)?,
        (None, None) => unreachable!("checked above"),
    };
    options.check_cancelled()?;
    match action {
        ExtractionErrorAction::Abort => Err(error),
        ExtractionErrorAction::Continue if solid => Ok(Some(Resume::Solid)),
        ExtractionErrorAction::Continue => Ok(Some(Resume::Fresh)),
    }
}

/// [`finish_member`] for an independent member, decoded with state of its
/// own, so nothing carries over to the next one.
pub(crate) fn finish_independent(
    options: ArchiveReadOptions<'_>,
    member: impl Fn() -> ArchiveMember,
    proof: &PasswordProof,
    result: Result<()>,
) -> Result<()> {
    finish_member(&mut None, options, member, false, proof, result).map(|_| ())
}

/// Whether a worker's error is held for the member error handler, to be
/// raised in archive order, instead of stopping the batch. Cancellation and
/// operation-wide resource limits always stop it. So does a workspace refusal:
/// a worker holds only a share of the workspace, so the batch ends there and
/// the member streams inline with all of it, as sequential extraction would.
pub(crate) fn holds_for_handler(options: &ArchiveReadOptions<'_>, error: &Error) -> bool {
    options.member_errors.is_some()
        && error.kind() != crate::ErrorKind::Cancelled
        && (error.kind() != crate::ErrorKind::ResourceLimit || is_member_local_limit(error))
        && !crate::codec::workspace::is_refusal(error)
}

/// Decides about each member before any of it is read. A closure is one.
pub(crate) trait Select {
    /// None has the member opened as if there were no selector, so that failing to is its own.
    fn decide(&mut self, member: &ArchiveMember) -> Result<Option<ExtractionDecision>>;

    /// Hears that the member last decided about verified; an error is the member's own.
    fn verified(&mut self) -> Result<()> {
        Ok(())
    }
}

impl<F: FnMut(&ArchiveMember) -> Result<ExtractionDecision>> Select for F {
    fn decide(&mut self, member: &ArchiveMember) -> Result<Option<ExtractionDecision>> {
        self(member).map(Some)
    }
}

pub(crate) type Selector<'a> = dyn Select + 'a;

pub(crate) fn tell_selector(
    selector: &mut Option<&mut Selector<'_>>,
    result: Result<()>,
) -> Result<()> {
    result.and_then(|()| match selector {
        Some(selector) => selector.verified(),
        None => Ok(()),
    })
}

/// Asks the selector about the next member. A solid member it skips is
/// refused, or, with a solid skip budget, decoded into a sink that charges
/// that budget so the solid history still reaches the members after it.
pub(crate) fn select(
    selector: &mut Option<&mut Selector<'_>>,
    options: ArchiveReadOptions<'_>,
    budget: &mut crate::output_limit::OutputBudget,
    member: impl FnOnce() -> ArchiveMember,
    solid: bool,
) -> Result<Option<ExtractionDecision>> {
    budget.set_discarding(false);
    let Some(selector) = selector.as_mut() else {
        return Ok(None);
    };
    options.check_cancelled()?;
    let member = member();
    let decision = selector.decide(&member).map_err(|error| {
        if error.entry_context().is_none() {
            error.at_entry(member.meta.name.clone(), "selecting")
        } else {
            error
        }
    })?;
    options.check_cancelled()?;
    let Some(decision) = decision else {
        return Ok(None);
    };
    if matches!(decision, ExtractionDecision::Skip)
        && solid
        && !member.meta.is_directory
        && !member.meta.is_redirection
    {
        if !budget.can_discard() {
            return Err(Error::CannotSkipSolidMember.at_entry(member.meta.name, "selecting"));
        }
        budget.set_discarding(true);
        return Ok(Some(ExtractionDecision::Extract(Box::new(std::io::sink()))));
    }
    if matches!(decision, ExtractionDecision::Skip) {
        options.member_ended(|| member.clone(), MemberOutcome::Skipped);
    }
    Ok(Some(decision))
}

#[cfg(test)]
mod tests {
    use super::is_member_local_limit;
    use crate::Error;

    #[test]
    fn only_member_local_resource_limits_are_recoverable() {
        for error in [
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::MemberOutput,
                8,
                9,
            )),
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::Rar50Dictionary,
                8,
                16,
            )),
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::Rar50BufferedDecode,
                8,
                16,
            )),
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::Rar50Scratch,
                8,
                16,
            )),
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::Rar50FilterMemory,
                8,
                16,
            )),
            Error::LimitExceeded(
                crate::LimitDetail::new(crate::LimitKind::CodecWorkspace, 8, 16).with_used(0),
            ),
        ] {
            assert!(is_member_local_limit(&error), "{error}");
        }

        for error in [
            Error::LimitExceeded(
                crate::LimitDetail::new(crate::LimitKind::TotalOutput, 8, 9).with_used(8),
            ),
            Error::LimitExceeded(crate::LimitDetail::new(
                crate::LimitKind::SolidSkipBudget,
                8,
                9,
            )),
            Error::LimitExceeded(crate::LimitDetail::new(crate::LimitKind::HeaderCount, 8, 9)),
            Error::LimitExceeded(crate::LimitDetail::new(crate::LimitKind::HeaderBytes, 8, 9)),
            Error::LimitExceeded(
                crate::LimitDetail::new(crate::LimitKind::Memory, 8, 9).with_dictionary_size(0),
            ),
        ] {
            assert!(!is_member_local_limit(&error), "{error}");
        }
    }
}
