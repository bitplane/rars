use super::input::{Input, Source};
use super::options::{ReadOptions, VolumeStart};
use crate::extract_engine::{segments, Segment};
use crate::extraction_control::Selector;
use crate::extraction_links::Links;
use crate::filename::{detect_legacy_name_encoding, LegacyNameEncoding};
use crate::member::{ArchiveId, Place};
use crate::member_batches::OpenOn;
use crate::partial_volumes::{find_incomplete_members, End};
use crate::read_session::ReadSession;
use crate::volume_extract::{
    CutStart, FeedRules, FragmentPlace, SetFeed, VolumeInput, VolumeSelection,
};
use crate::volume_name;
use crate::volume_order::VolumeOrder;
use crate::{
    ArchiveMember, ArchiveReadOptions, Error, ErrorKind, ExtractedEntryMeta, IncompleteMember,
    MissingPart, ParsedFile, Result, VolumeMembers,
};
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

pub(super) type Later<'l> = Box<dyn Iterator<Item = Result<Input>> + Send + 'l>;

type FindVolume = dyn Fn(usize) -> Option<Result<Input>> + Send + Sync;

/// Where the volumes after the first come from.
pub(super) enum Rest {
    /// None are looked for: bytes and readers have no name to look beside, and one volume may
    /// be wanted alone.
    Nowhere,
    /// They were given with the first.
    Given,
    /// Named after this path, the first volume's.
    Beside(PathBuf),
    /// The caller gives each when it is needed.
    Asked(Box<FindVolume>),
}

/// An archive's files, and what has been read of them so far.
pub(super) struct VolumeSet {
    pub(super) id: ArchiveId,
    pub(super) start_volume: Arc<ParsedFile>,
    pub(super) solid: bool,
    rest: Rest,
    start: VolumeStart,
    salvage: bool,
    leaves_out_incomplete: bool,
    /// The volumes that don't follow on from the one before, as volumes between are missing.
    pub(super) after_gaps: Vec<usize>,
    /// Whether the set has volumes before `start_volume`, which are not read.
    starts_late: bool,
    /// The volumes after `start_volume`, as far as they have been read.
    later: Mutex<Vec<Arc<ParsedFile>>>,
    listing: OnceLock<Box<Listing>>,
    /// The members a partial set leaves out when it can't be listed.
    unlisted: OnceLock<Vec<IncompleteMember>>,
}

pub(super) struct Listing {
    pub(super) members: Vec<ArchiveMember>,
    pub(super) incomplete: Vec<IncompleteMember>,
    /// Indices of `members` in order of name, then of index.
    by_name: OnceLock<Vec<usize>>,
    /// How many volumes the members were listed from.
    volumes: usize,
    pub(super) missing: Option<usize>,
    /// What replaces this once the missing volume turns up. Callers may still hold members of it.
    longer: OnceLock<Box<Listing>>,
    /// The fragments of a partial set's `incomplete` members.
    left_out: Vec<FragmentPlace>,
}

impl Listing {
    pub(super) fn last_named(&self, name: &[u8]) -> Option<&ArchiveMember> {
        let name_of = |index: usize| self.members[index].meta.name.as_slice();
        let by_name = self.by_name.get_or_init(|| {
            let mut indices: Vec<_> = (0..self.members.len()).collect();
            indices.sort_by_key(|&index| name_of(index));
            indices
        });
        let end = by_name.partition_point(|&index| name_of(index) <= name);
        let last = *by_name.get(end.checked_sub(1)?)?;
        (name_of(last) == name).then(|| &self.members[last])
    }
}

/// The stretch of members a walk reads.
pub(super) struct Span {
    from: Place,
    members: usize,
}

impl Span {
    pub(super) fn one(at: &Place) -> Self {
        Self {
            from: at.clone(),
            members: 1,
        }
    }
}

impl VolumeSet {
    pub(super) fn open(source: Source, options: &ReadOptions<'_>) -> Result<Self> {
        let mut inputs = source.0.into_iter();
        let input = inputs
            .next()
            .ok_or(Error::InvalidHeader("volume set is empty"))?;
        let given = inputs.len() > 0;
        let start = options.start;
        if given && start == VolumeStart::OnlyThis {
            return Err(Error::InvalidArgument(
                "VolumeStart::OnlyThis takes one file, not a list of volumes",
            ));
        }
        let read = options.as_read();
        let mut session = ReadSession::sharing(Arc::clone(&options.keys), read);
        let first = input.parse(&mut session)?;
        let later = inputs
            .enumerate()
            .map(|(index, input)| {
                let volume = input.parse(&mut session);
                volume
                    .map(Arc::new)
                    .map_err(|error| error.in_volume(index + 1))
            })
            .collect::<Result<Vec<_>>>()?;
        if given {
            return Ok(Self::new(first, Rest::Given, later, options));
        }
        Self::find_from(first, &mut session, options)
    }

    pub(super) fn from_parsed(file: ParsedFile, options: &ReadOptions<'_>) -> Result<Self> {
        let mut session = ReadSession::continuing(&file, options.as_read());
        Self::find_from(file, &mut session, options)
    }

    /// The set `given` is of, whose other volumes are found by name.
    fn find_from(
        given: ParsedFile,
        session: &mut ReadSession<'_>,
        options: &ReadOptions<'_>,
    ) -> Result<Self> {
        let first = match options.start {
            VolumeStart::Set => go_back(session, &given)?.unwrap_or(given),
            VolumeStart::Here | VolumeStart::OnlyThis => given,
        };
        let rest = match first.file_source_path() {
            Some(path) if first.is_volume() && options.start != VolumeStart::OnlyThis => {
                Rest::Beside(path.to_path_buf())
            }
            _ => Rest::Nowhere,
        };
        Ok(Self::new(first, rest, Vec::new(), options))
    }

    fn new(
        first: ParsedFile,
        rest: Rest,
        later: Vec<Arc<ParsedFile>>,
        options: &ReadOptions<'_>,
    ) -> Self {
        let name = first.file_source_path().or(options.file_name.as_deref());
        let salvage = options.as_read().salvage;
        let after_gaps = match rest {
            Rest::Given if salvage || options.leave_out_incomplete => after_gaps(&first, &later),
            _ => Vec::new(),
        };
        Self {
            id: ArchiveId::default(),
            solid: first.is_solid(),
            starts_late: first.starts_late(name),
            start_volume: Arc::new(first),
            rest,
            start: options.start,
            salvage,
            leaves_out_incomplete: options.leave_out_incomplete,
            after_gaps,
            later: Mutex::new(later),
            listing: OnceLock::new(),
            unlisted: OnceLock::new(),
        }
    }

    pub(super) fn followed_by(&self, rest: Rest, start: VolumeStart) -> Self {
        Self {
            id: self.id.clone(),
            solid: self.solid,
            starts_late: self.starts_late,
            start_volume: Arc::clone(&self.start_volume),
            rest,
            start,
            salvage: self.salvage,
            leaves_out_incomplete: self.leaves_out_incomplete,
            after_gaps: Vec::new(),
            later: Mutex::default(),
            listing: OnceLock::new(),
            unlisted: OnceLock::new(),
        }
    }

    /// Whether it is read as volumes, rather than as one plain archive.
    pub(super) fn is_set(&self) -> bool {
        self.start_volume.is_volume() || matches!(self.rest, Rest::Given)
    }

    /// Whether the members that a missing volume cuts are left out, not errors.
    pub(super) fn is_partial(&self) -> bool {
        self.salvage || self.leaves_out_incomplete
    }

    pub(super) fn is_alone(&self) -> bool {
        self.start == VolumeStart::OnlyThis
    }

    /// Refuses a solid set that starts late, whose every member needs history from the start.
    /// Salvaging, or reading what there is of a set, gives what decodes without it.
    pub(super) fn check_history(&self, read: ArchiveReadOptions<'_>) -> Result<()> {
        if self.starts_late && self.solid && !read.salvage && !self.leaves_out_incomplete {
            return Err(Error::SolidVolumesNotRead);
        }
        Ok(())
    }

    pub(super) fn known(&self) -> MutexGuard<'_, Vec<Arc<ParsedFile>>> {
        self.later.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Volume `index`, or None if there isn't one yet.
    fn volume(
        &self,
        session: &mut ReadSession<'_>,
        index: usize,
    ) -> Option<Result<Arc<ParsedFile>>> {
        let Some(at) = index.checked_sub(1) else {
            return Some(Ok(Arc::clone(&self.start_volume)));
        };
        // One that turned up since would have members that the listing doesn't.
        let listing = self.last_listing();
        if listing.is_some_and(|listing| !self.may_grow(listing) && index >= listing.volumes) {
            return None;
        }
        if let Some(volume) = self.known().get(at) {
            return Some(Ok(Arc::clone(volume)));
        }
        let input = match &self.rest {
            Rest::Nowhere | Rest::Given => return None,
            Rest::Beside(path) => {
                let path = self.start_volume.volume_path_from(path, index)?;
                Ok(Input::Path(path.is_file().then_some(path)?))
            }
            Rest::Asked(find) => find(index)?,
        };
        let read = input.and_then(|input| input.parse(session)).map(Arc::new);
        if let Ok(volume) = &read {
            let mut known = self.known();
            if known.len() == at {
                known.push(Arc::clone(volume));
            }
        }
        Some(read)
    }

    /// Later volumes are read as the set was opened, whatever one call salvages.
    fn session<'o>(&self, read: ArchiveReadOptions<'o>) -> ReadSession<'o> {
        ReadSession::continuing(&self.start_volume, read.with_salvage(self.salvage))
    }

    fn volumes_from<'s>(
        &'s self,
        mut session: ReadSession<'s>,
        volume: &ParsedFile,
        mut next: usize,
    ) -> impl Iterator<Item = Result<Arc<ParsedFile>>> + Send + 's {
        // Volumes given are all read. A file found after the last volume is another set's.
        let ends = |volume: &ParsedFile| {
            !matches!(self.rest, Rest::Given) && volume.has_next_volume() == Some(false)
        };
        let mut ended = ends(volume);
        std::iter::from_fn(move || {
            if ended {
                return None;
            }
            let volume = self.volume(&mut session, next)?;
            next += 1;
            ended = volume.as_ref().map_or(true, |volume| ends(volume));
            Some(volume)
        })
    }

    fn last_listing(&self) -> Option<&Listing> {
        let mut last = self.listing.get()?;
        while let Some(longer) = last.longer.get() {
            last = longer;
        }
        Some(last)
    }

    /// A partial set stays as it was listed, without the members it left out.
    fn may_grow(&self, listing: &Listing) -> bool {
        listing.missing.is_some() && !self.is_partial()
    }

    pub(super) fn listing(&self, read: ArchiveReadOptions<'_>) -> Result<&Listing> {
        let last = self.last_listing();
        if let Some(listing) = last {
            let grown = self.may_grow(listing)
                && self
                    .volume(&mut self.session(read), listing.volumes)
                    .is_some();
            if !grown {
                return Ok(listing);
            }
        }
        read.check_cancelled()?;
        let listing = Box::new(self.list(read)?);
        let Some(last) = last else {
            return Ok(self.listing.get_or_init(|| listing));
        };
        // What follows a volume marked as the last is another set's.
        if listing.volumes == last.volumes {
            return Ok(last);
        }
        Ok(last.longer.get_or_init(|| listing))
    }

    /// The members that a missing volume cuts in `volumes`, and their fragments there.
    fn cut_in(&self, volumes: &[Arc<ParsedFile>]) -> (Vec<IncompleteMember>, Vec<FragmentPlace>) {
        let there = volumes.iter().map(Arc::as_ref);
        let (members, fragments) = find_incomplete_members(there, &self.after_gaps);
        let fragments = fragments.into_iter().map(|(volume, end)| FragmentPlace {
            volume,
            file: match end {
                End::First => 0,
                End::Last => volumes[volume].member_refs().count() - 1,
            },
        });
        (members, fragments.collect())
    }

    /// [`Self::cut_in`] the volumes that reading a set gets to before it fails, when that is also
    /// why it can't be listed.
    fn cut_before_failing(
        &self,
        read: ArchiveReadOptions<'_>,
    ) -> (Vec<IncompleteMember>, Vec<FragmentPlace>) {
        let volumes: Vec<_> = self.in_order(read).map_while(Result::ok).collect();
        self.cut_in(&volumes)
    }

    pub(super) fn incomplete(&self, read: ArchiveReadOptions<'_>) -> Result<&[IncompleteMember]> {
        match self.listing(read) {
            Ok(listing) => Ok(&listing.incomplete),
            Err(error) if !self.is_partial() || error.kind() == ErrorKind::Cancelled => Err(error),
            Err(_) => {
                let cut = || self.cut_before_failing(read).0;
                Ok(self.unlisted.get_or_init(cut))
            }
        }
    }

    /// The fragments of the members that a partial set leaves out.
    fn left_out(&self, read: ArchiveReadOptions<'_>) -> Cow<'_, [FragmentPlace]> {
        if !self.is_partial() {
            return Cow::Borrowed(&[]);
        }
        match self.listing(read) {
            Ok(listing) => Cow::Borrowed(&listing.left_out),
            Err(_) => Cow::Owned(self.cut_before_failing(read).1),
        }
    }

    /// The stretches that the set's members can be read in, for more of them to decode at once.
    /// None has it read in one walk, which also reports what is wrong with it.
    pub(super) fn segments(
        &self,
        read: ArchiveReadOptions<'_>,
    ) -> Option<(Vec<Arc<ParsedFile>>, Vec<Segment>)> {
        // A solid set is read in one go, unless it is all in one volume.
        let goes_on = self.start_volume.has_next_volume() != Some(false);
        if read.salvage || self.solid && goes_on || self.check_history(read).is_err() {
            return None;
        }
        let volumes = self.every_volume(read).ok()?;
        let left_out = self.left_out(read);
        let segments = segments(&volumes, &left_out, &self.after_gaps, &read)?;
        Some((volumes, segments))
    }

    fn list(&self, read: ArchiveReadOptions<'_>) -> Result<Listing> {
        let mut incomplete = Vec::new();
        let mut left_out = Vec::new();
        let mut members: Vec<_>;
        let mut count = 1;
        let mut missing;
        if self.is_set() && (self.is_partial() || !matches!(self.rest, Rest::Nowhere)) {
            let volumes;
            (volumes, missing) = self.volumes_there(read)?;
            count = volumes.len();
            if self.is_partial() {
                (incomplete, left_out) = self.cut_in(&volumes);
            }
            let mut set = VolumeMembers::from_any_volume();
            for (index, volume) in volumes.iter().enumerate() {
                let here = left_out.iter().filter(|place| place.volume == index);
                let here: Vec<_> = here.map(|place| place.file).collect();
                set.push_without(volume, &here)
                    .map_err(|error| error.in_volume(index))?;
            }
            missing = missing.or(set.is_pending().then_some(count));
            members = set.into_members();
        } else {
            members = self.start_volume.members().collect();
            let goes_on = self.start_volume.has_next_volume() == Some(true)
                || members.last().is_some_and(|last| last.meta.is_split_after);
            missing = goes_on.then_some(count);
        }
        if self.is_alone() {
            missing = None;
        }
        if self.cut_start() == CutStart::LeftOut
            && members
                .first()
                .is_some_and(|member| member.meta.is_split_before)
        {
            let cut = members.remove(0);
            let name_is_unicode = cut.name_is_unicode();
            let cut = cut.meta;
            incomplete.push(IncompleteMember {
                name: cut.name,
                name_is_unicode,
                volume: 0,
                missing: if cut.is_split_after {
                    MissingPart::Both
                } else {
                    MissingPart::Start
                },
            });
        }
        for (index, member) in members.iter_mut().enumerate() {
            member.place.index = index;
            member.place.archive = Some(self.id.clone());
        }
        Ok(Listing {
            members,
            incomplete,
            by_name: OnceLock::new(),
            volumes: count,
            missing,
            longer: OnceLock::new(),
            left_out,
        })
    }

    /// Every volume there is, with an error in place of one that doesn't follow on.
    fn in_order<'s>(
        &'s self,
        read: ArchiveReadOptions<'s>,
    ) -> impl Iterator<Item = Result<Arc<ParsedFile>>> + 's {
        let mut order = VolumeOrder::after(&self.start_volume);
        let later = self.volumes_from(self.session(read), &self.start_volume, 1);
        let later = later.enumerate().map(move |(at, volume)| {
            let volume = volume?;
            order.next_past(&self.after_gaps, at + 1, &volume)?;
            Ok(volume)
        });
        std::iter::once(Ok(Arc::clone(&self.start_volume))).chain(later)
    }

    /// The whole set, which may end early only when partial.
    pub(super) fn every_volume(
        &self,
        read: ArchiveReadOptions<'_>,
    ) -> Result<Vec<Arc<ParsedFile>>> {
        match self.volumes_there(read)? {
            (_, Some(missing)) if !self.is_partial() => {
                Err(Error::MissingVolume.in_volume(missing))
            }
            (volumes, _) => Ok(volumes),
        }
    }

    /// The volumes up to the first that is missing, and its index.
    pub(super) fn volumes_there(
        &self,
        read: ArchiveReadOptions<'_>,
    ) -> Result<(Vec<Arc<ParsedFile>>, Option<usize>)> {
        let mut volumes = Vec::new();
        for volume in self.in_order(read) {
            volumes.push(volume.map_err(|error| error.in_volume(volumes.len()))?);
        }
        let goes_on = volumes.last().and_then(|last| last.has_next_volume()) == Some(true);
        let missing = goes_on.then_some(volumes.len());
        Ok((volumes, missing))
    }

    pub(super) fn path_of(&self, index: usize) -> Option<PathBuf> {
        let Some(at) = index.checked_sub(1) else {
            return self.start_volume.file_source_path().map(Path::to_path_buf);
        };
        let named = match &self.rest {
            Rest::Beside(path) => Some(path.as_path()),
            _ if self.is_alone() => self.start_volume.file_source_path(),
            _ => None,
        };
        if let Some(path) = named {
            return self.start_volume.volume_path_from(path, index);
        }
        let known = self.known();
        known.get(at)?.file_source_path().map(Path::to_path_buf)
    }

    pub(super) fn readable_paths(&self, read: ArchiveReadOptions<'_>) -> Vec<PathBuf> {
        self.in_order(read)
            .map_while(|volume| volume.ok()?.file_source_path().map(Path::to_path_buf))
            .collect()
    }

    /// By the names there are to go by.
    pub(super) fn detect_name_encoding(
        &self,
        read: ArchiveReadOptions<'_>,
        arriving: bool,
    ) -> Option<LegacyNameEncoding> {
        let whole = (!arriving).then(|| self.every_volume(read).ok()).flatten();
        let volumes = whole.unwrap_or_else(|| {
            let first = std::iter::once(Arc::clone(&self.start_volume));
            first.chain(self.known().iter().cloned()).collect()
        });
        detect_legacy_name_encoding(volumes.iter().map(Arc::as_ref))
    }

    pub(super) fn start(&self) -> VolumeStart {
        self.start
    }

    pub(super) fn cut_start(&self) -> CutStart {
        if self.start == VolumeStart::Here {
            CutStart::LeftOut
        } else if !self.starts_late {
            CutStart::Damage
        } else if self.is_partial() {
            CutStart::LeftOut
        } else {
            CutStart::Missing
        }
    }

    /// What reading only `members`, which the set listed, has to walk.
    pub(super) fn span(&self, members: &[&ArchiveMember]) -> Option<Span> {
        let places = || members.iter().map(|member| &member.place);
        let last = places().map(|place| place.index).max()?;
        let from = if self.solid {
            Place::default()
        } else {
            places().min_by_key(|place| place.index)?.clone()
        };
        Some(Span {
            members: last - from.index + 1,
            from,
        })
    }

    /// [`Self::span`] by index. Which members volumes still `arriving` have isn't known yet.
    pub(super) fn span_of(
        &self,
        read: ArchiveReadOptions<'_>,
        indices: &HashSet<usize>,
        arriving: bool,
    ) -> Result<Option<Span>> {
        // A set that can't be listed, or not that far, can still be read up to what is wrong with it.
        let listing = (!arriving).then(|| self.listing(read).ok()).flatten();
        let listing = listing.filter(|listing| {
            let listed = |&index: &usize| index < listing.members.len();
            listing.missing.is_none() || indices.iter().all(listed)
        });
        let Some(listing) = listing else {
            return Ok(indices.iter().max().map(|last| Span {
                from: Place::default(),
                members: last.saturating_add(1),
            }));
        };
        let listed = &listing.members;
        let members = indices.iter().map(|&index| {
            listed
                .get(index)
                .ok_or(Error::InvalidArgument("no member has the index chosen"))
        });
        Ok(self.span(&members.collect::<Result<Vec<_>>>()?))
    }

    /// Reads members in order, in one pass over the volumes: those `arriving`, or else the set's own.
    pub(super) fn walk(
        &self,
        read: ArchiveReadOptions<'_>,
        arriving: Option<Later<'_>>,
        span: Option<Span>,
        open: &mut OpenOn<'_, ExtractedEntryMeta>,
        links: Links<'_>,
        selector: Option<&mut Selector<'_>>,
    ) -> Result<()> {
        let _cap = crate::parallel::ThreadCap::set(read.threads);
        read.check_cancelled()?;
        self.check_history(read)?;
        let wants_all = span.is_some();
        let span = match span {
            // Arriving volumes come from the start, whichever members are wanted.
            Some(span) if arriving.is_some() => Span {
                members: span.from.index + span.members,
                from: Place::default(),
            },
            Some(span) => span,
            None => Span {
                members: usize::MAX,
                from: Place::default(),
            },
        };
        let left_out = match &arriving {
            None => self.left_out(read).into_owned(),
            Some(_) => Vec::new(),
        };
        let mut selection = VolumeSelection {
            volume: span.from.volume,
            first_file: span.from.file,
            members: span.members,
        };
        let mut rules = FeedRules {
            stop_at_last: arriving.is_some(),
            needs_last: arriving.is_some() || !self.is_partial(),
            alone: self.is_alone(),
            cut_start: self.cut_start(),
            left_out,
            after_gaps: self.after_gaps.clone(),
            first_member: span.from.index,
            files_before: 0,
            wants_all,
        };
        let mut session = self.session(read);
        let mut first;
        let mut later: Box<dyn Iterator<Item = Result<ParsedFile>> + Send + '_>;
        if let Some(arriving) = arriving {
            first = Arc::clone(&self.start_volume);
            let given = match self.rest {
                Rest::Given => self.known().clone(),
                Rest::Nowhere | Rest::Beside(_) | Rest::Asked(_) => Vec::new(),
            };
            let given = given.into_iter().map(|volume| Ok((*volume).clone()));
            later = Box::new(given.chain(
                arriving.map(move |input| input.and_then(|input| input.parse(&mut session))),
            ));
        } else {
            first = self.volume_there(&mut session, selection.volume)?;
            let volumes = self.volumes_from(session, &first, selection.volume + 1);
            later = Box::new(volumes.map(|volume| volume.map(|volume| (*volume).clone())));
            if !self.solid && selection.members == 1 {
                // The walk copies the headers it starts from, too many to copy for each member read.
                first = Arc::new(first.only_member(selection.first_file));
                rules.files_before = std::mem::take(&mut selection.first_file);
            }
        }
        first.drivers().volumes(
            &mut *later,
            read,
            open,
            links,
            selector,
            VolumeInput::Set(SetFeed {
                selection,
                rules,
                is_set: self.is_set(),
            }),
        )
    }

    /// [`Self::walk`] where the selector gives every member read its writer.
    pub(super) fn walk_chosen(
        &self,
        read: ArchiveReadOptions<'_>,
        arriving: Option<Later<'_>>,
        span: Option<Span>,
        links: Links<'_>,
        selector: &mut Selector<'_>,
    ) -> Result<()> {
        let open = &mut |_: &ExtractedEntryMeta| unreachable!("the selector gives every writer");
        self.walk(read, arriving, span, open, links, Some(selector))
    }

    fn volume_there(&self, session: &mut ReadSession<'_>, index: usize) -> Result<Arc<ParsedFile>> {
        self.volume(session, index)
            .unwrap_or(Err(Error::MissingVolume))
            .map_err(|error| error.in_volume(index))
    }

    pub(super) fn volume_of(
        &self,
        read: ArchiveReadOptions<'_>,
        member: &ArchiveMember,
    ) -> Result<Arc<ParsedFile>> {
        self.volume_there(&mut self.session(read), member.place.volume)
    }

    /// Refuses a member that arriving volumes had whole, but a partial set of its own doesn't.
    pub(super) fn check_whole(
        &self,
        read: ArchiveReadOptions<'_>,
        member: &ArchiveMember,
    ) -> Result<()> {
        let place = FragmentPlace {
            volume: member.place.volume,
            file: member.place.file,
        };
        if self.left_out(read).contains(&place) {
            let name = member.meta.name.clone();
            return Err(Error::MissingVolume.at_entry(name, "reading"));
        }
        Ok(())
    }
}

fn after_gaps(first: &ParsedFile, later: &[Arc<ParsedFile>]) -> Vec<usize> {
    let volumes = std::iter::once(first).chain(later.iter().map(Arc::as_ref));
    let paths: Vec<_> = volumes.map(ParsedFile::file_source_path).collect();
    let skips = |pair: &[Option<&Path>]| {
        matches!(*pair, [Some(before), Some(after)]
            if volume_name::missing_between(before, after).is_some())
    };
    let pairs = paths.windows(2).enumerate();
    pairs
        .filter(|(_, pair)| skips(pair))
        .map(|(at, _)| at + 1)
        .collect()
}

/// The first volume of the set `given` is a later one of, if it can be reached.
fn go_back(session: &mut ReadSession<'_>, given: &ParsedFile) -> Result<Option<ParsedFile>> {
    if !given.starts_late(given.file_source_path()) {
        return Ok(None);
    }
    let path = given.file_source_path();
    let Some(path) = path.and_then(|path| given.first_volume_from(path)) else {
        return Ok(None);
    };
    let first = session
        .read_path(&path)
        .map_err(|error| error.in_volume(0))?;
    // A file of another set may have the name.
    let starts = first.is_volume()
        && first.is_first_volume() != Some(false)
        && first.family() == given.family();
    Ok(starts.then_some(first))
}
