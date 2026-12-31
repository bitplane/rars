//! The parallel extraction driver shared by every format that has one.
//!
//! Members are handled in archive order. A member a worker can decode alone
//! and cheaply joins a batch. Any other member (split, too large to buffer)
//! is decoded inline on the calling thread, after the batches before it have
//! been published. One large member therefore does not serialize the whole
//! archive, and inline members leave the worker pool idle for any parallelism
//! inside their own decode.

use crate::codec::workspace::{Buffer, Limited, Spares};
use crate::extraction_links::{LinkMode, Links};
use crate::read_control::ReadControl;
use crate::read_progress::Counted;
use crate::{Error, Result};
use std::cell::Cell;
use std::io::Write;

/// Archive-wide byte budget for a batch of legacy members whose decoded output
/// is buffered for in-order publication. Larger members stream inline.
pub(crate) const LEGACY_BATCH_BYTES: u64 = 16 * 1024 * 1024;

/// How the driver handles one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Decode on a worker. The cost counts against the batch's byte budget.
    Batch(u64),
    /// Decode on the calling thread, between batches.
    Inline,
}

/// Feeds each run of batchable members to `batches` and each inline member to
/// `inline`, in archive order. `ctx` is the state both share, such as the
/// caller's writer factory. `batches` returns how many members it published;
/// a member refused within a worker's share of the workspace goes inline, and
/// the members after it are batched again.
pub(crate) fn run<T: Copy, C: ?Sized>(
    items: impl IntoIterator<Item = T>,
    ctx: &mut C,
    mut plan: impl FnMut(T) -> Plan,
    mut batches: impl FnMut(&mut C, &[(T, u64)]) -> Result<usize>,
    mut inline: impl FnMut(&mut C, T) -> Result<()>,
) -> Result<()> {
    let mut pending = Vec::new();
    for item in items {
        match plan(item) {
            Plan::Batch(cost) => pending.push((item, cost)),
            Plan::Inline => {
                flush(ctx, &pending, &mut batches, &mut inline)?;
                pending.clear();
                inline(ctx, item)?;
            }
        }
    }
    flush(ctx, &pending, &mut batches, &mut inline)
}

fn flush<T: Copy, C: ?Sized>(
    ctx: &mut C,
    mut pending: &[(T, u64)],
    batches: &mut impl FnMut(&mut C, &[(T, u64)]) -> Result<usize>,
    inline: &mut impl FnMut(&mut C, T) -> Result<()>,
) -> Result<()> {
    while !pending.is_empty() {
        let published = batches(ctx, pending)?;
        let Some(&(refused, _)) = pending.get(published) else {
            break;
        };
        inline(ctx, refused)?;
        pending = &pending[published + 1..];
    }
    Ok(())
}

/// What a worker hands back for in-order publication.
pub(crate) enum Decoded<M> {
    /// Nothing to publish, such as a redirection that is not extracted.
    Nothing,
    /// Published by opening its writer: a directory, or a verified member.
    Opened(M),
    /// Decoded output, written once the members before it are published.
    File { meta: M, data: Buffer<u8> },
}

impl<M> Decoded<M> {
    /// Decodes to a sink when only verifying, else into a spare that [`publish`] returns, so members reuse allocations.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode(
        meta: M,
        name: impl Fn(&M) -> &[u8],
        verification: bool,
        options: &crate::ArchiveReadOptions<'_>,
        budget: &mut crate::output_limit::OutputBudget,
        allowance: &crate::codec::workspace::Allowance,
        spares: &Spares,
        size: u64,
        decode: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<Self> {
        if verification {
            let sink = options.counted(std::io::sink());
            budget.run(name(&meta), sink, |writer| decode(writer))?;
            return Ok(Self::Opened(meta));
        }
        let mut data = spares.take(usize::try_from(size).unwrap_or(usize::MAX), allowance);
        budget.run(name(&meta), &mut data, |writer| decode(writer))?;
        Ok(Self::File { meta, data })
    }
}

/// Publishes one worker result through `open`. `divert` can take a file's
/// output instead, as legacy symbolic links do; it returns whether it did.
pub(crate) fn publish<M>(
    entry: Decoded<M>,
    open: &mut dyn FnMut(&M) -> Result<Box<dyn Write>>,
    control: &ReadControl,
    spares: &Spares,
    name: impl Fn(&M) -> &[u8],
    divert: impl FnOnce(&M, &[u8]) -> Result<bool>,
) -> Result<()> {
    control.check()?;
    match entry {
        Decoded::Nothing => {}
        Decoded::Opened(meta) => {
            open(&meta)?;
        }
        Decoded::File { meta, data } => {
            let written = write_decoded(&meta, &data, open, control, name, divert);
            spares.give(data);
            written?;
        }
    }
    control.check()
}

fn write_decoded<M>(
    meta: &M,
    data: &[u8],
    open: &mut dyn FnMut(&M) -> Result<Box<dyn Write>>,
    control: &ReadControl,
    name: impl Fn(&M) -> &[u8],
    divert: impl FnOnce(&M, &[u8]) -> Result<bool>,
) -> Result<()> {
    if divert(meta, data)? {
        return Ok(());
    }
    let mut writer = open(meta)?;
    control.check()?;
    control
        .write_all(&mut writer, data)
        .map_err(|error| Error::from(error).at_entry(name(meta).to_vec(), "extracting"))?;
    crate::extraction_control::flush_verified(control, name(meta), &mut *writer)
}

/// Workspace, by the members' hints, that the members an unlimited policy has
/// running may hold together: 1 GiB, or a quarter of the memory this process
/// may use when that is less. Sequential extraction holds one member's; this
/// lets several streaming members, each with its own window, run side by side
/// without one window per thread. One member can always run alone.
pub(crate) fn running_workspace() -> u64 {
    scaled_running_workspace(crate::memory_limit::physical_memory())
}

fn scaled_running_workspace(physical: Option<u64>) -> u64 {
    const CEILING: u64 = 1024 * 1024 * 1024;
    physical.map_or(CEILING, |total| CEILING.min(total / 4))
}

/// What the members a parallel run has admitted hold: the planned cost of
/// the results not yet published, and the workspace of those running, by
/// their hints.
pub(crate) struct Room {
    held: Cell<(u128, u128)>,
    capacity: u64,
    running: u64,
}

impl Room {
    /// Room for results costing `capacity` and members running in `running`.
    pub(crate) fn new(capacity: u64, running: u64) -> Self {
        Self {
            held: Cell::new((0, 0)),
            capacity,
            running,
        }
    }

    /// Whether a member of `cost` that runs in `workspace` may start, and if
    /// so takes its room. One always may when `idle`, with nothing held;
    /// otherwise each must fit, unless nothing of its kind is held.
    pub(crate) fn admit(&self, cost: u64, workspace: u64, idle: bool) -> bool {
        let fits = |held: u128, more: u64, limit: u64| {
            held == 0 || held + u128::from(more) <= u128::from(limit)
        };
        let (bytes, running) = self.held.get();
        let admitted =
            idle || (fits(bytes, cost, self.capacity) && fits(running, workspace, self.running));
        if admitted {
            self.held
                .set((bytes + u128::from(cost), running + u128::from(workspace)));
        }
        admitted
    }

    /// A member admitted with `cost` and `workspace` has finished running. Its
    /// cost stays held until [`Self::published`] if its result is `retained`.
    pub(crate) fn finished(&self, cost: u64, workspace: u64, retained: bool) {
        let (bytes, running) = self.held.get();
        let done = if retained { 0 } else { u128::from(cost) };
        self.held
            .set((bytes - done, running - u128::from(workspace)));
    }

    /// A member's `retained` result of `cost` has been published.
    pub(crate) fn published(&self, cost: u64, retained: bool) {
        if retained {
            let (bytes, running) = self.held.get();
            self.held.set((bytes - u128::from(cost), running));
        }
    }
}

impl Limited {
    /// Decodes `members` on workers and publishes them in archive order. The
    /// members ahead of a failure are published before it returns. Returns how
    /// many were published: fewer than all means the next was refused by a
    /// limited workspace even when it ran alone, so the caller can decode it
    /// another way.
    ///
    /// The workers share this workspace, so a member may be refused only
    /// because others ran beside it. It runs again alone before it is handed
    /// back, and the members after it carry on.
    ///
    /// At most one member runs per worker. The results not yet published
    /// hold at most `capacity` bytes of cost, which a member holds until it is
    /// published, or with `retained` false only while it decodes. The members
    /// running hold, by their hints, at most [`running_workspace`], or what a
    /// limited workspace has free. A member over either waits until that one
    /// is empty. Where this thread may wait on workers, members start as soon
    /// as there is room, so a slow member holds back only the publication of
    /// those after it; otherwise they run a batch at a time.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn batches<T: Copy + Send, O: Send, C: ?Sized>(
        &self,
        members: &[(T, u64)],
        capacity: u64,
        retained: bool,
        ctx: &mut C,
        hint: impl Fn(T) -> u64,
        check: impl Fn() -> Result<()> + Sync,
        decode: impl Fn(T, &Self) -> Result<O> + Sync + Send,
        mut publish: impl FnMut(&mut C, O) -> Result<()>,
    ) -> Result<usize> {
        check()?;
        let window = crate::parallel::default_window().max(1);
        let running = if self.is_limited() {
            self.available()
        } else {
            running_workspace()
        };
        // A refused member is `None`, to run again alone or hand back.
        let decode = |member| {
            check()?;
            match decode(member, self) {
                Err(error) if crate::codec::workspace::is_refusal(&error) => Ok(None),
                decoded => decoded.map(Some),
            }
        };
        let mut published = 0;
        while published < members.len() {
            let rest = &members[published..];
            let (count, refused) = side_by_side(
                rest,
                window,
                Room::new(capacity, running),
                retained,
                &hint,
                &decode,
                &mut |output| publish(ctx, output),
            )?;
            published += count;
            match refused {
                None => break,
                Some(false) => return Ok(published),
                Some(true) => match decode(rest[count].0)? {
                    Some(output) => {
                        publish(ctx, output)?;
                        published += 1;
                    }
                    None => return Ok(published),
                },
            }
        }
        Ok(published)
    }
}

/// Decodes `members` side by side within `room` and publishes them in order,
/// as [`Limited::batches`] does, until one is refused. Returns how many were
/// published, and for the refused member, if any, whether another member ran
/// beside it.
fn side_by_side<T: Copy + Send, O: Send>(
    members: &[(T, u64)],
    window: usize,
    room: Room,
    retained: bool,
    hint: &dyn Fn(T) -> u64,
    decode: &(dyn Fn(T) -> Result<Option<O>> + Sync),
    publish: &mut dyn FnMut(O) -> Result<()>,
) -> Result<(usize, Option<bool>)> {
    let (mut published, mut refused) = (0, None);
    if window > 1 && members.len() > 1 && crate::parallel::may_spawn() {
        // Which members ran beside another, and those running now.
        let shared = std::cell::RefCell::new((vec![false; members.len()], Vec::new()));
        let items: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(index, &(member, _))| (index, member))
            .collect();
        let result = crate::parallel::map_ordered(
            &items,
            window,
            |(index, member), idle| {
                if !room.admit(members[index].1, hint(member), idle) {
                    return false;
                }
                let (beside, running) = &mut *shared.borrow_mut();
                if !running.is_empty() {
                    beside[index] = true;
                    running
                        .iter()
                        .for_each(|&other: &usize| beside[other] = true);
                }
                running.push(index);
                true
            },
            |(index, member)| {
                room.finished(members[index].1, hint(member), retained);
                shared.borrow_mut().1.retain(|&other| other != index);
            },
            |(index, _)| room.published(members[index].1, retained),
            |(index, member)| decode(member).map(|output| (index, output)),
            |(index, output)| {
                let Some(output) = output else {
                    refused = Some(shared.borrow().0[index]);
                    return Err(Error::Cancelled);
                };
                publish(output)?;
                published += 1;
                Ok(())
            },
        );
        return match result {
            Err(_) if refused.is_some() => Ok((published, refused)),
            result => result.map(|()| (published, None)),
        };
    }
    let mut rest = members;
    while !rest.is_empty() {
        // Each batch is published whole before the next is admitted.
        let room = Room::new(room.capacity, room.running);
        let len = rest
            .iter()
            .take(window)
            .enumerate()
            .take_while(|&(index, &(member, cost))| room.admit(cost, hint(member), index == 0))
            .count();
        let (batch, tail) = rest.split_at(len);
        rest = tail;
        let batch = batch.iter().map(|&(member, _)| member).collect();
        let (outputs, failure) = crate::parallel::map_prefix(batch, decode);
        for output in outputs {
            let Some(output) = output else {
                return Ok((published, Some(len > 1)));
            };
            publish(output)?;
            published += 1;
        }
        if let Some(error) = failure {
            return Err(error);
        }
    }
    Ok((published, None))
}

/// Whether settled extraction can open members as they are admitted and write them on the workers.
pub(crate) fn opens_on_workers(allowance: &crate::codec::workspace::Allowance) -> bool {
    !allowance.is_limited() && crate::parallel::default_window() > 1 && crate::parallel::may_spawn()
}

/// The caller's callbacks for settled extraction.
pub(crate) struct Settling<'a, M> {
    open: std::cell::RefCell<&'a mut OpenSend<'a, M>>,
    settled: std::cell::RefCell<&'a mut Settle<'a, M>>,
    /// The member a path writing on this thread opened last, until it settles.
    opened: std::cell::RefCell<Option<M>>,
}

pub(crate) type OpenSend<'a, M> = dyn FnMut(&M) -> Result<Box<dyn Write + Send>> + 'a;
pub(crate) type Settle<'a, M> = dyn FnMut(&M, bool) -> Result<()> + 'a;

impl<'a, M: Clone> Settling<'a, M> {
    pub(crate) fn new(open: &'a mut OpenSend<'a, M>, settled: &'a mut Settle<'a, M>) -> Self {
        Self {
            open: std::cell::RefCell::new(open),
            settled: std::cell::RefCell::new(settled),
            opened: std::cell::RefCell::new(None),
        }
    }

    pub(crate) fn open(&self, meta: &M) -> Result<Box<dyn Write + Send>> {
        (self.open.borrow_mut())(meta)
    }

    /// Opens a member's output for a path that writes it on this thread, and
    /// remembers to settle it.
    pub(crate) fn open_tracked(&self, meta: &M) -> Result<Box<dyn Write>> {
        *self.opened.borrow_mut() = Some(meta.clone());
        self.open(meta).map(|writer| writer as Box<dyn Write>)
    }

    pub(crate) fn settle(&self, meta: &M, result: Result<()>) -> Result<()> {
        let mut settled = self.settled.borrow_mut();
        match result {
            Ok(()) => settled(meta, true),
            Err(error) => {
                settled(meta, false)?;
                Err(error)
            }
        }
    }
}

/// Settles the member a path writing on this thread opened, if it opened one.
pub(crate) fn settled<M: Clone>(
    settling: Option<&Settling<'_, M>>,
    result: Result<()>,
) -> Result<()> {
    let Some(settling) = settling else {
        return result;
    };
    let opened = settling.opened.borrow_mut().take();
    match opened {
        Some(meta) => settling.settle(&meta, result),
        None => result,
    }
}

/// What a member admitted by [`write_on_workers`] takes to its worker.
pub(crate) enum Ticket<M> {
    /// Failed before its output was opened.
    Refused(Error),
    /// A link, made as it was admitted.
    Linked(Result<()>),
    /// Its output, or why that could not be opened.
    Opened(M, Result<Box<dyn Write + Send>>),
}

impl<M> Ticket<M> {
    fn failed(&self) -> bool {
        matches!(
            self,
            Self::Refused(_) | Self::Linked(Err(_)) | Self::Opened(_, Err(_))
        )
    }
}

/// What a worker hands back to [`write_on_workers`].
enum Written<M> {
    /// A link, or a member that failed before its output was opened.
    Unopened(Result<()>),
    /// A member whose output was opened, and whether it was written and verified.
    Opened(M, Result<()>),
}

type Numbered<'f, F> = (usize, &'f <F as Family>::File);

/// Runs `members` as [`Limited::batches`] does for an unlimited workspace,
/// except that each member's output is opened on this thread as the member
/// is admitted, in archive order, and written and closed on its worker;
/// publishing it only settles it. A link is admitted only once every member
/// before it has settled, so the caller sees each link once the members
/// before it are verified and before any member after it is opened, as in
/// sequential extraction.
fn write_on_workers<F: Sequential>(
    family: &F,
    members: &[(Numbered<'_, F>, u64)],
    run: &Run<'_>,
    open: &mut OpenOn<'_, F::Meta>,
    mut links: Links<'_>,
    settling: &Settling<'_, F::Meta>,
    proof: &crate::extraction_control::PasswordProof,
) -> Result<usize> {
    use crate::extraction_control::{finish_independent, holds_for_handler};
    let options = run.options;
    options.check_cancelled()?;
    let window = crate::parallel::default_window().max(1);
    // Nothing is held once a member is written.
    let room = Room::new(run.capacity, running_workspace());
    // Once a member fails before it is decoded, as when its output cannot
    // be opened, nothing after it is opened until it has settled.
    let failed = Cell::new(false);
    let mut admit = |index: usize, file: &F::File| {
        options.member_started(|| F::member(file).numbered(index), run.links, false);
        if family.is_link(file, run) {
            return Ticket::Linked(family.link(file, run, &mut *open, links.reborrow()));
        }
        let meta = family.meta(file);
        let checked = options.check_cancelled().and_then(|()| {
            let budget = crate::output_limit::OutputBudget::new(options);
            family.check(file, &meta, &budget, run.links, &options)
        });
        if let Err(error) = checked {
            return Ticket::Refused(error);
        }
        let opened = settling
            .open(&meta)
            .and_then(|writer| options.check_cancelled().map(|()| writer));
        Ticket::Opened(meta, opened)
    };
    crate::parallel::map_ordered_with_tickets(
        members,
        window,
        |((index, file), cost), idle| {
            let admitted = (idle || (!failed.get() && !family.is_link(file, run)))
                && room.admit(cost, family.hint(file, run), idle);
            if !admitted {
                return None;
            }
            let ticket = admit(index, file);
            failed.set(ticket.failed());
            Some(ticket)
        },
        |((_, file), cost)| room.finished(cost, family.hint(file, run), false),
        |_| {},
        |(numbered, _), ticket| {
            let (index, file) = numbered;
            let written = match ticket {
                Ticket::Refused(error) => Written::Unopened(Err(error)),
                Ticket::Linked(result) => Written::Unopened(result),
                Ticket::Opened(meta, Ok(writer)) => {
                    let writer = options.at_member(index).counted(writer);
                    let result = family.write(file, &meta, writer, run);
                    Written::Opened(meta, result)
                }
                // Raised as the member settles, as when it was published.
                Ticket::Opened(meta, Err(error)) => {
                    return Ok((numbered, Written::Opened(meta, Err(error))))
                }
            };
            match written {
                Written::Unopened(Err(error)) | Written::Opened(_, Err(error))
                    if !holds_for_handler(&options, &error) =>
                {
                    Err(error)
                }
                written => Ok((numbered, written)),
            }
        },
        |((index, file), written)| {
            let result = match written {
                Written::Unopened(result) => result,
                Written::Opened(meta, result) => settling.settle(&meta, result),
            };
            let member = || F::member(file).numbered(index);
            finish_independent(options, member, proof, result)
        },
    )?;
    Ok(members.len())
}

/// What a run of [`extract_parallel`] decides once, and every member sees.
pub(crate) struct Run<'r> {
    pub(crate) options: crate::ArchiveReadOptions<'r>,
    /// Shared by the run's members, as sequential extraction shares one.
    pub(crate) publication: ReadControl,
    pub(crate) allowance: crate::codec::workspace::Allowance,
    /// From [`Family::capacity`].
    pub(crate) capacity: u64,
    /// Members are decoded to a sink; nothing is opened.
    pub(crate) verification: bool,
    pub(crate) links: LinkMode,
    /// Outputs are opened as members are admitted and written on the workers.
    pub(crate) on_workers: bool,
    pub(crate) spares: Spares,
}

pub(crate) type OpenOn<'a, M> = dyn FnMut(&M) -> Result<Box<dyn Write>> + 'a;

/// What differs between format families in [`extract_parallel`], which owns the order members open, settle and publish in.
pub(crate) trait Family: Sync {
    type File: Sync;
    type Meta: Clone + Send;

    /// Whether `password` is known to open an encrypted member, whichever one is read.
    fn password_fits(&self, _password: &[u8], _options: &crate::ArchiveReadOptions<'_>) -> bool {
        false
    }
    /// What the family alone needs one session in archive order for, as a solid chain does.
    fn needs_one_session(&self, options: &crate::ArchiveReadOptions<'_>) -> bool;
    /// Where outputs settle when members can't open on the workers.
    fn off_workers(&self, _options: &crate::ArchiveReadOptions<'_>) -> Settles {
        Settles::InOrder
    }
    fn settles(&self, options: &crate::ArchiveReadOptions<'_>) -> Settles
    where
        Self: Sized,
    {
        let _cap = crate::parallel::ThreadCap::set(options.threads);
        if !decodes_in_one_session(self, options) && opens_on_workers(&options.reader_allowance()) {
            Settles::Workers
        } else {
            self.off_workers(options)
        }
    }
    /// What decoded results not yet published may hold together.
    fn capacity(&self, _options: &crate::ArchiveReadOptions<'_>) -> u64 {
        LEGACY_BATCH_BYTES
    }
    fn plan(&self, file: &Self::File, run: &Run<'_>) -> Plan;
    /// What a member holds while it decodes, for workspace admission.
    fn hint(&self, file: &Self::File, run: &Run<'_>) -> u64;
    /// Admitted only once every member before it has settled, and made as it is.
    fn is_link(&self, _file: &Self::File, _run: &Run<'_>) -> bool {
        false
    }
    fn link(
        &self,
        _file: &Self::File,
        _run: &Run<'_>,
        _open: &mut OpenOn<'_, Self::Meta>,
        _links: Links<'_>,
    ) -> Result<()> {
        unreachable!("only a member is_link takes is linked")
    }
    fn meta(&self, file: &Self::File) -> Self::Meta;
    /// The bytes a member decodes to.
    fn unpacked_size(file: &Self::File) -> u64;
    fn name(meta: &Self::Meta) -> &[u8];
    /// What sequential extraction checks before it opens a member's output.
    fn check(
        &self,
        file: &Self::File,
        meta: &Self::Meta,
        budget: &crate::output_limit::OutputBudget,
        links: LinkMode,
        options: &crate::ArchiveReadOptions<'_>,
    ) -> Result<()>;
    /// Writes and closes a member's output on its worker, through a session
    /// of its own. Members reach workers only when they decode independently,
    /// so the session never carries a solid chain.
    fn write(
        &self,
        file: &Self::File,
        meta: &Self::Meta,
        writer: Counted<'_, Box<dyn Write + Send>>,
        run: &Run<'_>,
    ) -> Result<()>
    where
        Self: Sequential + Sized,
    {
        let options = run.options;
        options.check_cancelled()?;
        if Self::is_directory(meta) {
            return Ok(());
        }
        let mut budget = crate::output_limit::OutputBudget::new(options);
        budget.control.share_vm_work(&run.publication);
        let mut session = self.session(&options, &run.allowance, &budget.control);
        budget.run_verified(Self::name(meta), writer, |writer| {
            self.decode_into(file, &mut session, writer)
        })?;
        options.check_cancelled()
    }
    /// Decodes a member on its worker, through a session of its own.
    fn decode(
        &self,
        file: &Self::File,
        options: crate::ArchiveReadOptions<'_>,
        run: &Run<'_>,
        allowance: &crate::codec::workspace::Allowance,
    ) -> Result<Decoded<Self::Meta>>
    where
        Self: Sequential + Sized,
    {
        options.check_cancelled()?;
        // Split members are planned inline, never onto a worker.
        let meta = self.meta(file);
        if Self::is_directory(&meta) {
            return Ok(Decoded::Opened(meta));
        }
        let mut budget = crate::output_limit::OutputBudget::new(options);
        // Members on workers draw custom VM program work from one budget for
        // the whole extraction, as sequential extraction does.
        budget.control.share_vm_work(&run.publication);
        self.check(file, &meta, &budget, run.links, &options)?;
        let mut session = self.session(&options, allowance, &budget.control);
        Decoded::decode(
            meta,
            Self::name,
            run.verification,
            &options,
            &mut budget,
            allowance,
            &run.spares,
            Self::unpacked_size(file),
            |writer| {
                self.decode_into(file, &mut session, writer)?;
                options.check_cancelled()
            },
        )
    }
    fn publish(
        &self,
        _: &Self::File,
        decoded: Decoded<Self::Meta>,
        run: &Run<'_>,
        open: &mut OpenOn<'_, Self::Meta>,
        _: Links<'_>,
    ) -> Result<()> {
        publish(
            decoded,
            open,
            &run.publication,
            &run.spares,
            Self::name,
            |_, _| Ok(false),
        )
    }
    /// Decodes and writes a member on this thread, as sequential extraction does.
    fn inline(
        &self,
        file: &Self::File,
        options: crate::ArchiveReadOptions<'_>,
        run: &Run<'_>,
        open: &mut OpenOn<'_, Self::Meta>,
        links: Links<'_>,
    ) -> Result<()>
    where
        Self: Sequential + Sized,
    {
        inline(self, file, options, run, open, links)
    }
    fn member(file: &Self::File) -> crate::ArchiveMember;
    /// A member's details as every family reports them.
    fn common(meta: &Self::Meta) -> crate::ExtractedEntryMeta;
}

/// [`Family::plan`] for the legacy families, whose buffered members are held whole.
pub(crate) fn legacy_plan(split: bool, directory: bool, size: u64, run: &Run<'_>) -> Plan {
    if split {
        // Fails inline, as sequential extraction does.
        Plan::Inline
    } else if directory || run.verification || run.on_workers {
        // Streamed to a sink or to an output opened for it, so only
        // the decoder is held.
        Plan::Batch(0)
    } else if size > LEGACY_BATCH_BYTES {
        Plan::Inline
    } else {
        Plan::Batch(size)
    }
}

/// [`Family::hint`] for the legacy families: a stored member is held whole
/// unless `streamed` to a sink or an opened output, and a compressed one
/// holds its output, capped at `streamed_cap` when streamed, a packed window
/// and its decoder's `window`.
pub(crate) fn legacy_hint(
    directory: bool,
    stored: bool,
    size: u64,
    packed: u64,
    streamed: bool,
    streamed_cap: u64,
    window: u64,
) -> u64 {
    if directory || (streamed && stored) {
        return 0;
    }
    if stored {
        return size;
    }
    let output = if streamed {
        size.min(streamed_cap)
    } else {
        size
    };
    // Packed input is read through a fixed window, not whole.
    let packed = packed.min(crate::codec::packed_window::PACKED_WINDOW as u64);
    output
        .saturating_add(packed)
        .saturating_add(window)
        .saturating_add(8192)
}

/// Whether members decode in one session in archive order rather than independently.
pub(crate) fn decodes_in_one_session<F: Family>(
    family: &F,
    options: &crate::ArchiveReadOptions<'_>,
) -> bool {
    // Ordered total-output charging and salvage need it whatever the family.
    options.max_total_output_bytes.is_some() || options.salvage || family.needs_one_session(options)
}

/// Where settled extraction writes members' outputs, for [`Family::settles`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settles {
    /// Opened, written and dropped on the decode workers, side by side.
    Workers,
    /// Opened in archive order and handed to RAR 5's write lane to write.
    Lane,
    /// Opened, written and settled one at a time on the calling thread.
    InOrder,
}

/// Extracts `files`, which decode independently, side by side; with `settling`, outputs open on the workers where they can.
pub(crate) fn extract_parallel<'f, F: Sequential>(
    family: &F,
    files: impl IntoIterator<Item = &'f F::File>,
    options: crate::ArchiveReadOptions<'_>,
    open: &mut OpenOn<'_, F::Meta>,
    mut links: Links<'_>,
    verification: bool,
    settling: Option<&Settling<'_, F::Meta>>,
) -> Result<()>
where
    F::File: 'f,
{
    use crate::extraction_control::{finish_independent, holds_for_handler, PasswordProof};
    let own = PasswordProof::default();
    let proof = options.password_proof.unwrap_or(&own);
    proof.seek(&options, options.member_errors.is_some(), |password| {
        family.password_fits(password, &options)
    });
    let allowance = options.reader_allowance();
    let on_workers = settling.filter(|_| opens_on_workers(&allowance));
    let run = Run {
        options,
        publication: ReadControl::for_options(&options),
        capacity: family.capacity(&options),
        allowance,
        verification,
        links: links.mode(),
        on_workers: on_workers.is_some(),
        spares: Default::default(),
    };
    let run = &run;
    self::run(
        files.into_iter().enumerate(),
        &mut (open, &mut links),
        |(_, file)| family.plan(file, run),
        |(open, links), members| {
            if let Some(settling) = on_workers {
                return write_on_workers(
                    family,
                    members,
                    run,
                    &mut **open,
                    links.reborrow(),
                    settling,
                    proof,
                );
            }
            run.allowance.batches(
                members,
                run.capacity,
                !verification,
                &mut (open, links),
                |(_, file)| family.hint(file, run),
                || options.check_cancelled(),
                |(index, file), local| {
                    options.member_started(|| F::member(file).numbered(index), run.links, false);
                    match family.decode(file, options.at_member(index), run, local) {
                        Err(error) if !holds_for_handler(&options, &error) => Err(error),
                        decoded => Ok(((index, file), decoded)),
                    }
                },
                |(open, links), ((index, file), decoded)| {
                    let published = decoded.and_then(|decoded| {
                        family.publish(file, decoded, run, &mut ***open, links.reborrow())
                    });
                    let settled = settled(settling, published);
                    let member = || F::member(file).numbered(index);
                    finish_independent(options, member, proof, settled)
                },
            )
        },
        |(open, links), (index, file)| {
            let member = || F::member(file).numbered(index);
            options.member_started(member, run.links, false);
            let options = options.at_member(index);
            let extracted = family.inline(file, options, run, &mut **open, links.reborrow());
            let settled = settled(settling, extracted);
            finish_independent(options, member, proof, settled)
        },
    )?;
    options.check_cancelled()
}

/// What differs between format families in [`extract_sequential`], so selection, control, checks and resumption behave alike in each.
pub(crate) trait Sequential: Family {
    /// Decoder state carried from one member to the next, as a solid chain needs.
    type Session<'o>;

    /// Whether selection and the error handler treat members as one solid chain.
    fn solid(&self) -> bool;
    fn files(&self) -> Vec<&Self::File>;
    fn bound_read_ahead(&self, bound: bool) -> Option<crate::source::FileReadAheadLimit<'_>>;
    fn session<'o>(
        &self,
        options: &crate::ArchiveReadOptions<'o>,
        allowance: &crate::codec::workspace::Allowance,
        control: &ReadControl,
    ) -> Self::Session<'o>;
    /// Hands an independent member's session the allocations earlier members left.
    fn start_on<'o>(_session: &mut Self::Session<'o>, _spares: &'o Spares, _file: &Self::File) {}
    /// Returns the allocations [`Self::start_on`] lent, for later members.
    fn finish_on(_session: Self::Session<'_>) {}
    /// Carries on past a failed member, keeping the history it left for a solid successor.
    fn passed_over(_session: &mut Self::Session<'_>) {}
    fn is_split(file: &Self::File) -> bool;
    fn split_error(&self) -> Error;
    fn is_directory(meta: &Self::Meta) -> bool;
    /// Decodes one member's payload through `session`, checking it as it goes.
    fn decode_into(
        &self,
        file: &Self::File,
        session: &mut Self::Session<'_>,
        writer: &mut dyn Write,
    ) -> Result<()>;
    /// A member `links` takes in place of an output, before its split check; None to extract it as usual.
    fn link_member(
        &self,
        _file: &Self::File,
        _options: crate::ArchiveReadOptions<'_>,
        _budget: &mut crate::output_limit::OutputBudget,
        _session: &mut Self::Session<'_>,
        _links: &mut Links<'_>,
        _selected: bool,
    ) -> Option<Result<()>> {
        None
    }
    /// Prepares `session` for `files[index]`, as RAR 5 starts reading a solid member ahead.
    fn read_ahead(&self, _session: &mut Self::Session<'_>, _files: &[&Self::File], _index: usize) {}
    /// [`extract_sequential`] over every member, through the family's write lane where it has one.
    fn sequential(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, Self::Meta>,
        links: Links<'_>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
        settling: Option<&Settling<'_, Self::Meta>>,
    ) -> Result<crate::ExtractionOutcome>
    where
        Self: Sized,
    {
        extract_sequential(
            self,
            options,
            &options.reader_allowance(),
            open,
            links,
            selector,
            on_error,
            settling,
            |_| None::<NoLane>,
        )
    }
}

/// Extracts members side by side where they decode independently, and in one session otherwise.
pub(crate) fn parallel<F: Sequential>(
    family: &F,
    options: crate::ArchiveReadOptions<'_>,
    open: &mut OpenOn<'_, F::Meta>,
    links: Links<'_>,
    verification: bool,
    settling: Option<&Settling<'_, F::Meta>>,
) -> Result<()> {
    options.check_cancelled()?;
    if decodes_in_one_session(family, &options) {
        return family
            .sequential(options, open, links, None, None, settling)
            .map(|_| ());
    }
    extract_parallel(
        family,
        family.files(),
        options,
        open,
        links,
        verification,
        settling,
    )
}

/// One family's extraction drivers, reached through [`crate::ParsedFile::drivers`]
/// with members' details in the form every family shares.
pub(crate) trait ReadFamily {
    /// Every member in archive order; `selector` can supply writers, skip and stop.
    fn sequential(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
    ) -> Result<crate::ExtractionOutcome>;
    /// [`parallel`]; `verification` decodes members to a sink after `open`.
    fn parallel(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        verification: bool,
    ) -> Result<()>;
    /// [`parallel`] with links emitted, telling `settled` how each member
    /// `open` was called for ended, in archive order.
    fn settled(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenSend<'_, crate::ExtractedEntryMeta>,
        link: &mut crate::output_links::MakeLink<'_>,
        settled: &mut Settle<'_, crate::ExtractedEntryMeta>,
    ) -> Result<()>;
    fn settles(&self, options: &crate::ArchiveReadOptions<'_>) -> Settles;
    /// [`Family::password_fits`].
    fn password_fits(&self, password: &[u8], options: &crate::ArchiveReadOptions<'_>) -> bool;
    /// [`crate::volume_extract::extract`] over this volume and `later` ones of the same family.
    fn volumes(
        &self,
        later: &mut (dyn Iterator<Item = Result<crate::ParsedFile>> + Send + '_),
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        input: crate::volume_extract::VolumeInput<'_>,
    ) -> Result<()>;
}

impl<F: crate::volume_extract::VolumeFamily> ReadFamily for F {
    fn sequential(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
    ) -> Result<crate::ExtractionOutcome> {
        Sequential::sequential(
            self,
            options,
            &mut |meta| open(&F::common(meta)),
            links,
            selector,
            on_error,
            None,
        )
    }

    fn parallel(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        verification: bool,
    ) -> Result<()> {
        parallel(
            self,
            options,
            &mut |meta| open(&F::common(meta)),
            links,
            verification,
            None,
        )
    }

    fn settled(
        &self,
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenSend<'_, crate::ExtractedEntryMeta>,
        link: &mut crate::output_links::MakeLink<'_>,
        settled: &mut Settle<'_, crate::ExtractedEntryMeta>,
    ) -> Result<()> {
        let mut open = |meta: &F::Meta| open(&F::common(meta));
        let mut settled = |meta: &F::Meta, verified| settled(&F::common(meta), verified);
        let settling = Settling::new(&mut open, &mut settled);
        parallel(
            self,
            options,
            &mut |meta| settling.open_tracked(meta),
            Links::Emit(link),
            false,
            Some(&settling),
        )
    }

    fn settles(&self, options: &crate::ArchiveReadOptions<'_>) -> Settles {
        Family::settles(self, options)
    }

    fn password_fits(&self, password: &[u8], options: &crate::ArchiveReadOptions<'_>) -> bool {
        Family::password_fits(self, password, options)
    }

    fn volumes(
        &self,
        later: &mut (dyn Iterator<Item = Result<crate::ParsedFile>> + Send + '_),
        options: crate::ArchiveReadOptions<'_>,
        open: &mut OpenOn<'_, crate::ExtractedEntryMeta>,
        links: Links<'_>,
        selector: Option<&mut crate::extraction_control::Selector<'_>>,
        input: crate::volume_extract::VolumeInput<'_>,
    ) -> Result<()> {
        let names_volumes = input.names_volumes();
        let mut set = std::iter::once(Ok(self.clone())).chain(later.map(|volume| {
            F::of(volume?).ok_or(Error::InvalidHeader("mixed archive families in volume set"))
        }));
        let mut feed = input.feed(&mut set, options);
        crate::volume_extract::extract(
            &mut feed,
            options,
            &mut |meta| open(&F::common(meta)),
            links,
            selector,
        )
        .map_err(|error| {
            if names_volumes {
                error.in_member_volume(feed.current_index())
            } else {
                error
            }
        })
    }
}

/// Writes a member decoded on the calling thread on another thread, while the next one decodes.
pub(crate) trait Lane<'f, F: Sequential> {
    type Decoded;
    /// None for a member the lane doesn't take, which is extracted in place.
    fn decode(
        &self,
        family: &F,
        file: &'f F::File,
        options: crate::ArchiveReadOptions<'_>,
        links: LinkMode,
        budget: &crate::output_limit::OutputBudget,
        session: &mut F::Session<'_>,
    ) -> Option<Self::Decoded>;
    /// Opens a decoded member's output and queues its write; Some when it settled at once.
    fn write(
        &mut self,
        decoded: Self::Decoded,
        options: crate::ArchiveReadOptions<'_>,
        budget: &crate::output_limit::OutputBudget,
    ) -> Option<Result<()>>;
    /// The member whose write is queued, once written.
    fn settle(
        &mut self,
        budget: &crate::output_limit::OutputBudget,
    ) -> Option<(&'f F::File, Result<()>)>;
}

/// The lane of a family without one.
pub(crate) enum NoLane {}

impl<'f, F: Sequential> Lane<'f, F> for NoLane {
    type Decoded = NoLane;
    fn decode(
        &self,
        _: &F,
        _: &'f F::File,
        _: crate::ArchiveReadOptions<'_>,
        _: LinkMode,
        _: &crate::output_limit::OutputBudget,
        _: &mut F::Session<'_>,
    ) -> Option<NoLane> {
        match *self {}
    }
    fn write(
        &mut self,
        decoded: NoLane,
        _: crate::ArchiveReadOptions<'_>,
        _: &crate::output_limit::OutputBudget,
    ) -> Option<Result<()>> {
        match decoded {}
    }
    fn settle(
        &mut self,
        _: &crate::output_limit::OutputBudget,
    ) -> Option<(&'f F::File, Result<()>)> {
        match *self {}
    }
}

/// Extracts members in archive order through one decoder session, as a solid chain needs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_sequential<'f, 'o, F: Sequential, L: Lane<'f, F>>(
    family: &'f F,
    options: crate::ArchiveReadOptions<'o>,
    allowance: &crate::codec::workspace::Allowance,
    open: &mut OpenOn<'_, F::Meta>,
    mut links: Links<'_>,
    mut selector: Option<&mut crate::extraction_control::Selector<'_>>,
    mut on_error: Option<&mut crate::extraction_control::ErrorHandler<'_>>,
    settling: Option<&Settling<'_, F::Meta>>,
    lane: impl FnOnce(&crate::output_limit::OutputBudget) -> Option<L>,
) -> Result<crate::ExtractionOutcome> {
    use crate::extraction_control::{select, tell_selector};
    use crate::ExtractionDecision;
    options.check_cancelled()?;
    let mut budget = crate::output_limit::OutputBudget::new(options);
    let fresh =
        |control: &ReadControl| -> F::Session<'o> { family.session(&options, allowance, control) };
    let mut session = fresh(&budget.control);
    let solid = family.solid();
    let _read_ahead = family.bound_read_ahead(selector.is_some() && !solid);
    let mut lane = lane(&budget);
    let files = family.files();
    let own = crate::extraction_control::PasswordProof::default();
    let proof = options.password_proof.unwrap_or(&own);
    let asks_handler = on_error.is_some() || options.member_errors.is_some();
    proof.seek(&options, asks_handler, |password| {
        family.password_fits(password, &options)
    });
    let mut finish = |(index, file): (usize, &F::File),
                      result,
                      session: &mut F::Session<'o>,
                      budget: &crate::output_limit::OutputBudget| {
        use crate::extraction_control::{finish_member, Resume};
        let member = || F::member(file).numbered(index);
        match finish_member(&mut on_error, options, member, solid, proof, result)? {
            Some(Resume::Fresh) => *session = fresh(&budget.control),
            Some(Resume::Solid) => F::passed_over(session),
            None => {}
        }
        Ok::<_, Error>(())
    };
    // The member before the one at hand is the only one the lane can hold.
    let mut queued = 0;
    for (index, &file) in files.iter().enumerate() {
        let selected = match select(
            &mut selector,
            options,
            &mut budget,
            || F::member(file).numbered(index),
            solid,
        )? {
            Some(ExtractionDecision::Skip) => continue,
            Some(ExtractionDecision::Stop) => return Ok(crate::ExtractionOutcome::Stopped),
            Some(ExtractionDecision::Extract(writer)) => Some(writer),
            None => None,
        };
        let member = || F::member(file).numbered(index);
        options.member_started(member, links.mode(), budget.is_discarding());
        family.read_ahead(&mut session, &files, index);
        let decoded = lane
            .as_ref()
            .filter(|_| selected.is_none())
            .and_then(|lane| {
                lane.decode(family, file, options, links.mode(), &budget, &mut session)
            });
        // The member on the lane settles before anything of this one is seen.
        if let Some((written, result)) = lane.as_mut().and_then(|lane| lane.settle(&budget)) {
            finish((queued, written), result, &mut session, &budget)?;
        }
        let result = match decoded {
            Some(decoded) => {
                let lane = lane.as_mut().expect("decoded on the lane");
                match lane.write(decoded, options, &budget) {
                    Some(result) => result,
                    None => {
                        queued = index;
                        continue;
                    }
                }
            }
            None => {
                let extracted = extract_member(
                    family,
                    file,
                    options.at_member(index),
                    &mut budget,
                    &mut session,
                    &mut links,
                    selected,
                    open,
                );
                settled(settling, tell_selector(&mut selector, extracted))
            }
        };
        finish((index, file), result, &mut session, &budget)?;
    }
    if let Some((written, result)) = lane.as_mut().and_then(|lane| lane.settle(&budget)) {
        finish((queued, written), result, &mut session, &budget)?;
    }
    options.check_cancelled()?;
    Ok(crate::ExtractionOutcome::Complete)
}

/// Extracts one member through `session` to the selector's writer, or else to one `open` returns.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_member<F: Sequential>(
    family: &F,
    file: &F::File,
    options: crate::ArchiveReadOptions<'_>,
    budget: &mut crate::output_limit::OutputBudget,
    session: &mut F::Session<'_>,
    links: &mut Links<'_>,
    mut selected: Option<Box<dyn Write>>,
    open: &mut OpenOn<'_, F::Meta>,
) -> Result<()> {
    options.check_cancelled()?;
    if let Some(made) =
        family.link_member(file, options, budget, session, links, selected.is_some())
    {
        return made;
    }
    if F::is_split(file) {
        return Err(family.split_error());
    }
    let meta = family.meta(file);
    let mut open = || match selected.take() {
        Some(writer) => Ok(writer),
        None => open(&meta),
    };
    if F::is_directory(&meta) {
        options.check_cancelled()?;
        open()?;
        return options.check_cancelled();
    }
    family.check(file, &meta, budget, links.mode(), &options)?;
    options.check_cancelled()?;
    let writer = options.counted(open()?);
    options.check_cancelled()?;
    budget.run_verified(F::name(&meta), writer, |writer| {
        family.decode_into(file, session, writer)
    })
}

/// [`Family::inline`] for a family whose sequential extraction can take one member alone.
pub(crate) fn inline<F: Sequential>(
    family: &F,
    file: &F::File,
    options: crate::ArchiveReadOptions<'_>,
    run: &Run<'_>,
    open: &mut OpenOn<'_, F::Meta>,
    mut links: Links<'_>,
) -> Result<()> {
    let mut budget = crate::output_limit::OutputBudget::new(options);
    // Custom VM program work is drawn from one budget for the whole run.
    budget.control.share_vm_work(&run.publication);
    let mut session = family.session(&options, &run.allowance, &budget.control);
    F::start_on(&mut session, &run.spares, file);
    let extracted = extract_member(
        family,
        file,
        options,
        &mut budget,
        &mut session,
        &mut links,
        None,
        open,
    );
    F::finish_on(session);
    extracted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::workspace::Allowance;
    use crate::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn a_published_member_hands_its_output_allocation_to_the_next() {
        let options = crate::ArchiveReadOptions::default();
        let spares = Spares::default();
        let control = ReadControl::default();
        let mut first_output = None;
        // A larger second member could reallocate even when the buffer was reused.
        for member in [b"first".as_slice(), b"next"] {
            let mut budget = crate::output_limit::OutputBudget::new(options);
            let decoded = Decoded::decode(
                (),
                |_| b"member",
                false,
                &options,
                &mut budget,
                &Allowance::default(),
                &spares,
                member.len() as u64,
                |writer| Ok(writer.write_all(member)?),
            )
            .unwrap();
            let Decoded::File { data, .. } = &decoded else {
                panic!("a buffered member keeps its output");
            };
            let output = data.as_ptr();
            assert_eq!(*first_output.get_or_insert(output), output);
            publish(
                decoded,
                &mut |_| Ok(Box::new(std::io::sink())),
                &control,
                &spares,
                |_| b"member",
                |_, _| Ok(false),
            )
            .unwrap();
        }
    }

    #[test]
    fn inline_members_split_runs_and_keep_archive_order() {
        let mut log = Vec::new();
        run(
            [1u32, 2, 30, 4, 50, 60, 7],
            &mut log,
            |n| {
                if n >= 10 {
                    Plan::Inline
                } else {
                    Plan::Batch(1)
                }
            },
            |log, run| {
                log.push(format!(
                    "batch {:?}",
                    run.iter().map(|m| m.0).collect::<Vec<_>>()
                ));
                Ok(run.len())
            },
            |log, n| {
                log.push(format!("inline {n}"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            log,
            [
                "batch [1, 2]",
                "inline 30",
                "batch [4]",
                "inline 50",
                "inline 60",
                "batch [7]",
            ]
        );
    }

    #[test]
    fn a_member_a_batch_hands_back_goes_inline_and_the_rest_batch_again() {
        let mut log = Vec::new();
        run(
            [1u32, 2, 3, 4],
            &mut log,
            |_| Plan::Batch(1),
            |log, run| {
                let run = run.iter().map(|m| m.0).collect::<Vec<_>>();
                log.push(format!("batch {run:?}"));
                // The first batch publishes one member and hands back the next.
                Ok(if run[0] == 1 { 1 } else { run.len() })
            },
            |log, n| {
                log.push(format!("inline {n}"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(log, ["batch [1, 2, 3, 4]", "inline 2", "batch [3, 4]"]);
    }

    #[test]
    fn an_inline_failure_stops_later_members() {
        let mut seen = Vec::new();
        let error = run(
            [1u32, 20, 3],
            &mut seen,
            |n| {
                if n >= 10 {
                    Plan::Inline
                } else {
                    Plan::Batch(0)
                }
            },
            |seen, run| {
                seen.extend(run.iter().map(|m| m.0));
                Ok(run.len())
            },
            |_, _| Err(Error::Cancelled),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(seen, [1]);
    }

    #[test]
    fn running_workspace_is_a_quarter_of_memory_up_to_a_gibibyte() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(scaled_running_workspace(None), 1024 * MIB);
        assert_eq!(scaled_running_workspace(Some(64 * 1024 * MIB)), 1024 * MIB);
        assert_eq!(scaled_running_workspace(Some(4096 * MIB)), 1024 * MIB);
        // A 512 MiB container, as SABnzbd often runs in.
        assert_eq!(scaled_running_workspace(Some(512 * MIB)), 128 * MIB);
        assert_eq!(scaled_running_workspace(Some(0)), 0);
    }

    #[test]
    fn room_admits_what_fits_and_always_one_member_alone() {
        let admitted = |costs: &[u64]| {
            let room = Room::new(10, u64::MAX);
            costs
                .iter()
                .enumerate()
                .take_while(|&(index, &cost)| room.admit(cost, 0, index == 0))
                .count()
        };
        assert_eq!(admitted(&[6, 4, 1]), 2);
        assert_eq!(admitted(&[6, 5]), 1);
        // One member over the budget still runs, alone.
        assert_eq!(admitted(&[20, 1]), 1);
        // Exactly full is full.
        assert_eq!(admitted(&[10, 1]), 1);
        assert_eq!(admitted(&[4, 6, 1]), 2);

        // The running members' workspace is free once each finishes.
        let room = Room::new(u64::MAX, 10);
        assert!(room.admit(0, 6, true));
        assert!(!room.admit(0, 5, false));
        room.finished(0, 6, true);
        assert!(room.admit(0, 5, false));

        // A retained result holds its cost until it is published.
        let room = Room::new(10, u64::MAX);
        assert!(room.admit(8, 0, true));
        room.finished(8, 0, true);
        assert!(!room.admit(4, 0, false));
        room.published(8, true);
        assert!(room.admit(4, 0, false));
    }

    #[test]
    fn a_hint_above_a_limited_workspace_runs_alone_with_all_of_it() {
        let ledger = Allowance::limited(1 << 20);
        let members = [(0usize, 0), (1, 0), (2, 0)];
        let mut published = Vec::new();
        let count = ledger
            .batches(
                &members,
                u64::MAX,
                true,
                &mut published,
                |index| if index == 1 { u64::MAX } else { 16 },
                || Ok(()),
                |index, ledger| {
                    let len = if index == 1 { 900 << 10 } else { 16 };
                    Ok(Buffer::filled(len, 0u8, ledger)?)
                },
                |published, data| {
                    published.push(data.len());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(published, [16, 900 << 10, 16]);
        assert_eq!(ledger.used(), 0);
    }

    #[test]
    fn a_refusal_leaves_the_member_and_those_after_it_to_the_caller() {
        let ledger = Allowance::limited(1 << 20);
        let members = [(0usize, 0), (1, 0), (2, 0)];
        let finished = AtomicUsize::new(0);
        let mut seen = Vec::new();
        let count = ledger
            .batches(
                &members,
                u64::MAX,
                true,
                &mut seen,
                |_| 16,
                || Ok(()),
                |index, ledger| {
                    if index < 2 {
                        let data = Buffer::filled(16, 0u8, ledger)?;
                        finished.fetch_add(1, Ordering::SeqCst);
                        return Ok((index, data));
                    }
                    // Refused only once the others are done, so none is skipped.
                    while finished.load(Ordering::SeqCst) < 2 {
                        std::hint::spin_loop();
                    }
                    // Larger than the whole workspace, so refused however the
                    // members run side by side.
                    Ok((index, Buffer::filled(2 << 20, 0u8, ledger)?))
                },
                |seen, (index, _)| {
                    seen.push(index);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(seen, [0, 1]);
        assert_eq!(ledger.used(), 0);
    }

    #[test]
    fn a_member_refused_beside_others_runs_again_alone() {
        let ledger = Allowance::limited(1 << 20);
        let refused_once = std::sync::atomic::AtomicBool::new(false);
        let mut published = Vec::new();
        let count = ledger
            .batches(
                &[(0u32, 0), (1, 0)],
                u64::MAX,
                true,
                &mut published,
                |_| 16,
                || Ok(()),
                |member, ledger| {
                    if member == 1 && !refused_once.swap(true, Ordering::SeqCst) {
                        // As if the member beside it had taken the room.
                        Buffer::filled(2 << 20, 0u8, ledger)?;
                    }
                    Ok(member)
                },
                |published, member| {
                    published.push(member);
                    Ok(())
                },
            )
            .unwrap();
        // One worker runs one member at a time, so it was refused alone.
        let side_by_side = crate::parallel::default_window() > 1;
        assert_eq!(count, if side_by_side { 2 } else { 1 });
        assert_eq!(published, if side_by_side { vec![0, 1] } else { vec![0] });
        assert_eq!(ledger.used(), 0);
    }

    #[test]
    fn an_underestimated_hint_is_refused_without_publishing() {
        let ledger = Allowance::limited(8192);
        let count = ledger
            .batches(
                &[(0u32, 0), (1, 0)],
                u64::MAX,
                true,
                &mut (),
                |_| 1,
                || Ok(()),
                |_, ledger| Ok(Buffer::filled(16384, 0u8, ledger)?),
                |_, _| panic!("a refused result was published"),
            )
            .unwrap();
        assert_eq!(count, 0, "the refused member is left to the caller");
        assert_eq!(ledger.used(), 0);
    }

    #[test]
    fn decode_and_publish_failures_release_what_the_workers_hold() {
        for publish_fails in [false, true] {
            let ledger = Allowance::limited(8192);
            let members: Vec<_> = (0..100u32).map(|index| (index, 0)).collect();
            let mut published = 0;
            let error = ledger
                .batches(
                    &members,
                    u64::MAX,
                    true,
                    &mut published,
                    |_| 256,
                    || Ok(()),
                    |_, ledger| {
                        let data = Buffer::filled(256, 0u8, ledger)?;
                        if publish_fails {
                            Ok(data)
                        } else {
                            Err(Error::Cancelled)
                        }
                    },
                    |published, _| {
                        *published += 1;
                        Err(Error::Cancelled)
                    },
                )
                .unwrap_err();
            assert_eq!(error, Error::Cancelled);
            assert_eq!(published, usize::from(publish_fails));
            assert_eq!(ledger.used(), 0);
        }
    }

    #[test]
    fn windows_publish_the_prefix_ahead_of_a_failure() {
        let members = [(0u32, 0), (1, 0), (2, 0)];
        let mut published = Vec::new();
        let error = Allowance::default()
            .batches(
                &members,
                10,
                true,
                &mut published,
                |_| 0,
                || Ok(()),
                |member, _| {
                    if member == 1 {
                        Err(Error::Cancelled)
                    } else {
                        Ok(member)
                    }
                },
                |published, member| {
                    published.push(member);
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(published, [0]);
    }
}
