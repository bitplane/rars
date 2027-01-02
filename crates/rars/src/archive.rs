mod extract;
mod info;
mod input;
mod options;
#[cfg(feature = "write")]
mod rewrite;
mod set;
mod views;

pub use input::{Input, ReadSeek, Source};
pub use options::{ReadOptions, VolumeStart};
#[cfg(feature = "write")]
pub use rewrite::RewriteMode;

use crate::extract_engine::read_segments;
use crate::extraction_control::Select;
use crate::extraction_links::Links;
use crate::member::ArchiveId;
use crate::read_progress::ReadTracker;
use crate::{
    rar13, rar15_40, rar50, ArchiveMember, ArchiveReadOptions, Error, ExtractedEntryMeta,
    ExtractedLink, ExtractionDecision, ExtractionOutcome, IncompleteMember, MemberReader, Result,
};
use set::{Later, Listing, Span, VolumeSet};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

/// A RAR archive: one file, or a set of volumes read as one.
///
/// Opening reads the headers of the file given. A set's later volumes are
/// looked for when a call first needs them, by name beside a volume opened
/// from a path. So listing a set can fail, and can succeed later once a
/// volume that was missing is there. A set that has been listed stays as it
/// was, and volumes that turn up or are repaired afterwards need it to be
/// opened again.
///
/// ```no_run
/// use rars::{Archive, ReadOptions};
///
/// # fn main() -> rars::Result<()> {
/// let options = ReadOptions::new().password(&b"secret"[..]);
/// let archive = Archive::open_with_options("game.part1.rar", options)?;
/// for member in archive.members()? {
///     if member.meta.has_payload() {
///         println!("{}: {} bytes", member.meta.name_lossy(), archive.read(member)?.len());
///     }
/// }
/// archive.with(|options| options.threads(1)).test()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Archive<'a> {
    set: Arc<VolumeSet>,
    arriving: Option<Arc<Mutex<Option<Later<'static>>>>>,
    options: ReadOptions<'a>,
}

/// Takes what [`Archive::extract_to`] reads, member by member in archive order.
///
/// A closure from a member to an [`ExtractionDecision`] is one that leaves
/// links out.
pub trait MemberSink {
    /// Decides about a file or directory before any of it is read.
    ///
    /// A member split across volumes is described by the header of its first
    /// fragment, as the volumes after it may not be there yet.
    fn member(&mut self, member: &ArchiveMember) -> Result<ExtractionDecision>;

    /// Takes a link, in place of [`Self::member`]. Its target is not checked
    /// for leading outside a directory.
    fn link(&mut self, member: &ArchiveMember, link: ExtractedLink<'_>) -> Result<()> {
        let _ = (member, link);
        Ok(())
    }

    /// Called once a member [`Self::member`] took has verified and its writer
    /// is closed, before anything is asked about the next. Without this call,
    /// what was written for a member can't be relied on. An error counts as
    /// the member's own.
    fn finished(&mut self, member: &ArchiveMember) -> Result<()> {
        let _ = member;
        Ok(())
    }

    /// False leaves links out, and unread but for the history that a solid archive needs of them.
    #[doc(hidden)]
    fn takes_links(&self) -> bool {
        true
    }
}

impl<F: FnMut(&ArchiveMember) -> Result<ExtractionDecision>> MemberSink for F {
    fn member(&mut self, member: &ArchiveMember) -> Result<ExtractionDecision> {
        self(member)
    }

    fn takes_links(&self) -> bool {
        false
    }
}

impl<'a> Archive<'a> {
    /// Opens a path, bytes or a reader, or a list of a set's volumes in order.
    ///
    /// Two or more volumes are read as given, with nothing looked for by name.
    /// A list of one is the same as that input alone.
    pub fn open(source: impl Into<Source>) -> Result<Self> {
        Self::open_with_options(source, ReadOptions::new())
    }

    /// Opens as [`Self::open`] does, with settings such as a password.
    pub fn open_with_options(source: impl Into<Source>, options: ReadOptions<'a>) -> Result<Self> {
        Ok(Self {
            set: Arc::new(VolumeSet::open(source.into(), &options)?),
            arriving: None,
            options,
        })
    }

    /// The same archive with other settings, such as for one call. Its members
    /// are this archive's too.
    pub fn with<'b>(&self, change: impl FnOnce(ReadOptions<'b>) -> ReadOptions<'b>) -> Archive<'b>
    where
        'a: 'b,
    {
        let options: ReadOptions<'b> = self.options.clone();
        Archive {
            set: Arc::clone(&self.set),
            arriving: self.arriving.clone(),
            options: change(options),
        }
    }

    /// The same archive with its later volumes taken from `volumes` as a call
    /// reaches them, for a set still being received.
    ///
    /// They follow the volume the set starts from, or the last of a list given
    /// at opening. A later volume opened from a path may start from one before
    /// it, unless it is opened with [`VolumeStart::Here`].
    ///
    /// `volumes` may block until each is there, which cancellation can't
    /// interrupt. It isn't asked for one past a volume marked as the last. RAR
    /// 1.3 to 2.0 volumes carry no such mark, so there it must end. Ending
    /// while the set goes on fails with [`Error::MissingVolume`].
    ///
    /// They are read once, by the first call that reads members, and each is
    /// dropped when finished with. [`Self::members`] and the other listings
    /// don't read them. With [`VolumeStart::OnlyThis`] that call is refused.
    pub fn arriving<I>(&self, volumes: I) -> Self
    where
        I: IntoIterator<Item = Result<Input>>,
        I::IntoIter: Send + 'static,
    {
        Self {
            arriving: Some(Arc::new(Mutex::new(Some(Box::new(volumes.into_iter()))))),
            ..self.clone()
        }
    }

    /// Every member of the volumes there are, in archive order. One split
    /// across volumes is listed once.
    ///
    /// When a later volume isn't there the list ends before it, and
    /// [`Self::missing_volume`] says so. A member that goes on into that volume
    /// is listed, and reading it fails with [`Error::MissingVolume`]. Once the
    /// volume is there, this lists its members too. A volume opened from bytes
    /// or a reader has no name to find others by.
    pub fn members(&self) -> Result<&[ArchiveMember]> {
        Ok(&self.listing()?.members)
    }

    /// The last member stored under exactly `name`, which is the one that is
    /// left when an archive is extracted over itself.
    pub fn get(&self, name: &[u8]) -> Result<Option<&ArchiveMember>> {
        Ok(self.listing()?.last_named(name))
    }

    /// Members left out of [`Self::members`] because a volume with part of
    /// them isn't read: with [`ReadOptions::salvage`] or [`VolumeStart::Here`].
    pub fn incomplete_members(&self) -> Result<&[IncompleteMember]> {
        self.set.incomplete(self.options.as_read())
    }

    /// The volume that [`Self::members`] stops short of, counting the one the
    /// set is read from as 0. `None` when the set is whole, or is read with
    /// [`VolumeStart::OnlyThis`].
    ///
    /// RAR 1.3 to 2.0 volumes don't record that another follows, so there only
    /// a member that goes on into it tells.
    pub fn missing_volume(&self) -> Result<Option<usize>> {
        Ok(self.listing()?.missing)
    }

    fn listing(&self) -> Result<&Listing> {
        self.set.listing(self.options.as_read())
    }

    /// Reads one member into memory, and verifies it.
    ///
    /// In a solid archive this decodes every member before it too, so read
    /// several with [`Self::read_many`]. A directory, or a link that stores no
    /// data, is refused with [`Error::InvalidArgument`].
    ///
    /// When it fails and an [error handler](ReadOptions::on_member_error)
    /// carries on, this returns no bytes, or with [`ReadOptions::salvage`]
    /// those that were decoded.
    pub fn read(&self, member: &ArchiveMember) -> Result<Vec<u8>> {
        let mut read = self.read_many([member])?;
        Ok(read.pop().expect("one buffer for each member"))
    }

    /// Reads members as [`Self::read`] does, in one pass. The buffers are in
    /// the order asked for, and a member may be asked for twice.
    pub fn read_many<'m>(
        &self,
        members: impl IntoIterator<Item = &'m ArchiveMember>,
    ) -> Result<Vec<Vec<u8>>> {
        let members: Vec<_> = members.into_iter().collect();
        for member in &members {
            self.check_readable(member)?;
        }
        let Some(span) = self.set.span(&members) else {
            return self.reading_nothing();
        };
        let indices: Vec<_> = members.iter().map(|member| member.index()).collect();
        let arriving = self.take_arriving()?;
        let wanted = indices.iter().copied().collect();
        let read = self.reading(arriving.is_some(), Some(&wanted), |read| {
            crate::member_read::read_selected(&indices, read, self.set.solid, |read, selector| {
                self.set
                    .walk_chosen(read, arriving, Some(span), Links::AsPayload, selector)
            })
        })?;
        // One that failed before it was opened, which the handler went on past, has none.
        Ok(read.into_iter().map(Option::unwrap_or_default).collect())
    }

    /// Opens a member to be read as a stream.
    ///
    /// A stored, unencrypted member in one file can seek, unless volumes are
    /// [arriving](Self::arriving). Any other is decoded as it is read, on a
    /// thread of its own, and can't. Errors come from
    /// [`Read::read`](std::io::Read::read), so an
    /// [error handler](ReadOptions::on_member_error) isn't asked.
    pub fn open_member(&self, member: &ArchiveMember) -> Result<MemberReader> {
        self.check_readable(member)?;
        let read = self.options.as_read();
        self.set.check_history(read)?;
        let arriving = self.take_arriving()?;
        let split = member.meta.is_split_before || member.runs_on();
        let needs_set = self.set.is_set()
            && self.set.solid
            && (!member.meta.is_stored || member.meta.is_encrypted);
        if !split && arriving.is_none() && !needs_set {
            let volume = self.set.volume_of(read, member)?;
            return crate::member_reader::open_whole_member(&volume, member.place.file, read);
        }
        if member.meta.is_split_before {
            return Err(Error::MissingVolume.at_entry(member.meta.name.clone(), "opening"));
        }
        let set = Arc::clone(&self.set);
        let index = member.index();
        let span = self.set.span(&[member]);
        // Volumes that are still arriving may never come, so dropping the reader can't wait for them.
        let waits = arriving.is_none();
        crate::member_reader::open_walked_member(
            member.meta.unpacked_size,
            read,
            waits,
            move |read, open| {
                let mut selector = |member: &ArchiveMember| {
                    Ok(if member.index() == index {
                        ExtractionDecision::Extract(open())
                    } else {
                        crate::member_read::unchosen(member, set.solid)
                    })
                };
                set.walk_chosen(read, arriving, span, Links::AsPayload, &mut selector)
            },
        )
    }

    /// Decodes and verifies every member, and keeps nothing.
    pub fn test(&self) -> Result<()> {
        let arriving = self.take_arriving()?;
        let mut discard = |_: &ExtractedEntryMeta| {
            let nowhere: Box<dyn std::io::Write> = Box::new(std::io::sink());
            Ok(nowhere)
        };
        self.reading(arriving.is_some(), None, |read| {
            if !self.set.is_set() {
                return self.set.start_volume.test_with_options(read);
            }
            let in_segments = match arriving {
                None => self.set.segments(read),
                Some(_) => None,
            };
            if let Some((volumes, segments)) = in_segments {
                return read_segments(
                    &volumes,
                    segments,
                    read,
                    |file, read| file.test_with_options(read),
                    |read, at| {
                        let span = Some(Span::one(at));
                        let links = Links::AsPayload;
                        self.set.walk(read, None, span, &mut discard, links, None)
                    },
                );
            }
            self.set
                .walk(read, arriving, None, &mut discard, Links::AsPayload, None)
        })
    }

    /// Reads every member in archive order into the writers `sink` gives,
    /// which can also skip members or stop.
    ///
    /// Nothing is undone on failure: earlier members, and part of the one that
    /// failed, may have been written. Skipping a file in a solid archive is
    /// refused unless [`ReadOptions::solid_skip_budget`] allows it.
    pub fn extract_to(&self, sink: impl MemberSink) -> Result<ExtractionOutcome> {
        self.extract_into(None, sink)
    }

    /// Reads as [`Self::extract_to`] does, but only the members with these
    /// [indices](ArchiveMember::index), and no volume past the last of them.
    ///
    /// `sink` isn't asked about the others. A solid archive has those before
    /// the last one chosen decoded too, and they count towards the limits.
    pub fn extract_members_to(
        &self,
        members: &[usize],
        sink: impl MemberSink,
    ) -> Result<ExtractionOutcome> {
        self.extract_into(Some(&members.iter().copied().collect()), sink)
    }

    fn extract_into(
        &self,
        chosen: Option<&HashSet<usize>>,
        sink: impl MemberSink,
    ) -> Result<ExtractionOutcome> {
        let span = match chosen {
            Some(chosen) => {
                let read = self.options.as_read();
                let Some(span) = self.set.span_of(read, chosen, self.arriving.is_some())? else {
                    self.reading_nothing::<()>()?;
                    return Ok(ExtractionOutcome::Complete);
                };
                Some(span)
            }
            None => None,
        };
        let arriving = self.take_arriving()?;
        let takes_links = sink.takes_links();
        let taking = RefCell::new(Taking {
            sink,
            member: None,
            link: None,
            stopped: false,
        });
        let mut link = |_: &ExtractedEntryMeta, link: ExtractedLink<'_>| {
            let taking = &mut *taking.borrow_mut();
            let member = taking.link.take().expect("a link is asked about first");
            taking.sink.link(&member, link)
        };
        let emitting = Cell::new(true);
        self.reading(arriving.is_some(), chosen, |read| {
            let mut selector = SinkSelector {
                archive: &self.set.id,
                solid: self.set.solid,
                taking: &taking,
                takes_links,
                chosen,
                emitting: &emitting,
            };
            let links = if takes_links {
                Links::EmitChosen(&mut link, &emitting)
            } else {
                Links::Skip
            };
            self.set
                .walk_chosen(read, arriving, span, links, &mut selector)
        })?;
        Ok(if taking.into_inner().stopped {
            ExtractionOutcome::Stopped
        } else {
            ExtractionOutcome::Complete
        })
    }

    /// The headers of a RAR 1.3 or 1.4 archive: of the volume its set is read from.
    pub fn as_rar13(&self) -> Option<&rar13::Archive> {
        self.set.start_volume.as_rar13()
    }

    /// The headers of a RAR 1.5 to 4.x archive: of the volume its set is read from.
    pub fn as_rar15_40(&self) -> Option<&rar15_40::Archive> {
        self.set.start_volume.as_rar15_40()
    }

    /// The headers of a RAR 5 or 7 archive: of the volume its set is read from.
    pub fn as_rar50(&self) -> Option<&rar50::Archive> {
        self.set.start_volume.as_rar50()
    }

    /// What waits for the end of a call hears of one with nothing to do too.
    fn reading_nothing<T: Default>(&self) -> Result<T> {
        let arriving = self.arriving.is_some();
        self.reading(arriving, Some(&HashSet::new()), |read| {
            read.check_cancelled()?;
            Ok(T::default())
        })
    }

    /// An error handler is given members that this archive knows as its own.
    fn reading<T, E>(
        &self,
        arriving: bool,
        wanted: Option<&HashSet<usize>>,
        read: impl FnOnce(ArchiveReadOptions<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let options = self.options.as_read();
        let caller = options.member_errors;
        let handler = |member: &ArchiveMember, error: &Error| {
            let caller = caller.expect("installed only over a handler");
            (caller.0)(&member.clone().of(&self.set.id), error)
        };
        let options = options.wrapping_member_errors(&handler);
        let Some(progress) = self.options.progress else {
            return read(options);
        };
        // A set that can't be listed, or not whole, is read as far as it goes, with no totals.
        let listing = (!arriving).then(|| self.listing().ok()).flatten();
        let listed = listing.map(|listing| listing.members.as_slice());
        let listed = listed.filter(|members| {
            let wanted = wanted.is_some_and(|wanted| wanted.iter().all(|&at| at < members.len()));
            wanted
                || options.salvage
                || self.set.is_partial()
                || listing.is_some_and(|listing| listing.missing.is_none())
        });
        let (solid, is_set) = (self.set.solid, self.set.is_set());
        let tracker = ReadTracker::start(progress, listed, wanted, solid, is_set);
        let result = read(options.tracked_by(&tracker))?;
        tracker.finish();
        Ok(result)
    }

    fn take_arriving(&self) -> Result<Option<Later<'static>>> {
        let Some(arriving) = &self.arriving else {
            return Ok(None);
        };
        if self.set.is_alone() {
            return Err(Error::InvalidArgument(
                "VolumeStart::OnlyThis reads one file, not volumes that arrive",
            ));
        }
        let mut arriving = arriving.lock().unwrap_or_else(PoisonError::into_inner);
        match arriving.take() {
            Some(volumes) => Ok(Some(volumes)),
            None => Err(Error::InvalidArgument(
                "the arriving volumes were read by an earlier call",
            )),
        }
    }

    fn check_own(&self, member: &ArchiveMember) -> Result<()> {
        if !member.is_of(&self.set.id) {
            return Err(Error::InvalidArgument("member is of another archive"));
        }
        Ok(())
    }

    fn check_readable(&self, member: &ArchiveMember) -> Result<()> {
        self.check_own(member)?;
        if !member.meta.has_payload() {
            return Err(Error::InvalidArgument("member has no file payload"));
        }
        if self.arriving.is_none() {
            self.set.check_whole(self.options.as_read(), member)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Archive<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("family", &self.set.start_volume.family())
            .field("options", &self.options)
            .field("arriving", &self.arriving.is_some())
            .finish_non_exhaustive()
    }
}

struct Taking<S> {
    sink: S,
    member: Option<ArchiveMember>,
    link: Option<ArchiveMember>,
    stopped: bool,
}

struct SinkSelector<'s, S> {
    archive: &'s ArchiveId,
    solid: bool,
    taking: &'s RefCell<Taking<S>>,
    takes_links: bool,
    chosen: Option<&'s HashSet<usize>>,
    emitting: &'s Cell<bool>,
}

impl<S: MemberSink> Select for SinkSelector<'_, S> {
    fn decide(&mut self, member: &ArchiveMember) -> Result<Option<ExtractionDecision>> {
        let taking = &mut *self.taking.borrow_mut();
        (taking.member, taking.link) = (None, None);
        let chosen = self
            .chosen
            .is_none_or(|chosen| chosen.contains(&member.index()));
        self.emitting.set(chosen);
        if !chosen {
            return Ok(Some(crate::member_read::unchosen(member, self.solid)));
        }
        let member = member.clone().of(self.archive);
        let meta = &member.meta;
        if meta.is_redirection || crate::output_links::is_legacy_symlink_member(meta) {
            if !self.takes_links && (meta.is_redirection || !self.solid) {
                return Ok(Some(ExtractionDecision::Skip));
            }
            taking.link = Some(member);
            // What a link stores is never written here, only decoded.
            return Ok(Some(ExtractionDecision::Extract(Box::new(std::io::sink()))));
        }
        let decision = taking.sink.member(&member)?;
        match decision {
            ExtractionDecision::Extract(_) => taking.member = Some(member),
            ExtractionDecision::Skip => {}
            ExtractionDecision::Stop => taking.stopped = true,
        }
        Ok(Some(decision))
    }

    fn verified(&mut self) -> Result<()> {
        let taking = &mut *self.taking.borrow_mut();
        match taking.member.take() {
            Some(member) => taking.sink.finished(&member),
            None => Ok(()),
        }
    }
}
