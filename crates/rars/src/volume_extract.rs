use crate::crc32::Crc32;
use crate::extraction_control::{
    finish_member, finish_split_member, tell_selector, PasswordProof, Resume,
};
use crate::extraction_links::Links;
use crate::member_batches::{extract_member, Family, OpenOn, Sequential};
use crate::output_limit::{LimitedWriter, OutputBudget};
use crate::rar50::blake2sp;
use crate::read_progress::Counted;
use crate::source::{ArchiveSource, RangeReader};
use std::io::{Read, Result, Write};
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Guesses one encoding for the legacy member names across all the volumes.
/// The same rules apply as for [`crate::ParsedFile::detect_legacy_name_encoding`].
pub fn detect_volume_legacy_name_encoding(
    archives: &[crate::ParsedFile],
) -> Option<crate::filename::LegacyNameEncoding> {
    crate::filename::detect_legacy_name_encoding(archives.iter())
}

pub(crate) type Volumes<'p, A> = dyn Iterator<Item = crate::Result<A>> + Send + 'p;
pub(crate) type VolumeCompletion<'p> = dyn FnMut(usize) + Send + 'p;

#[derive(Clone, Copy)]
pub(crate) struct VolumeSelection {
    pub(crate) volume: usize,
    pub(crate) first_file: usize,
    pub(crate) members: usize,
}

pub(crate) enum VolumeInput<'a> {
    Complete,
    Arriving(Option<Box<VolumeCompletion<'a>>>),
    /// Arriving, and ending after this many members without asking for a volume past them.
    ArrivingUpTo(usize),
    Selected(VolumeSelection),
    /// As a [`crate::Archive`] reads its volumes.
    Set(SetFeed),
}

pub(crate) struct SetFeed {
    pub(crate) selection: VolumeSelection,
    pub(crate) rules: FeedRules,
    /// Whether errors name the volume, which one plain archive has no use for.
    pub(crate) is_set: bool,
}

/// How a feed takes a set whose volumes may not all be there.
pub(crate) struct FeedRules {
    /// Volumes may still be arriving, so none is asked for past one marked as the last.
    pub(crate) stop_at_last: bool,
    /// Whether running out of volumes while the set goes on is an error.
    pub(crate) needs_last: bool,
    /// Whether the set's other volumes are left unread, so that they aren't missed.
    pub(crate) alone: bool,
    pub(crate) cut_start: CutStart,
    /// The fragments of members that aren't all there.
    pub(crate) left_out: Vec<FragmentPlace>,
    /// The volumes that don't follow on from the one before.
    pub(crate) after_gaps: Vec<usize>,
    /// The index of the selection's first member among the archive's.
    pub(crate) first_member: usize,
    /// Members left out of the copy of the volume the walk starts from.
    pub(crate) files_before: usize,
    /// Whether every member selected is known to be there, so ending before the last is an error.
    pub(crate) wants_all: bool,
}

impl Default for FeedRules {
    fn default() -> Self {
        Self {
            stop_at_last: false,
            needs_last: false,
            alone: false,
            cut_start: CutStart::Damage,
            left_out: Vec::new(),
            after_gaps: Vec::new(),
            first_member: 0,
            files_before: 0,
            wants_all: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FragmentPlace {
    pub(crate) volume: usize,
    /// Its position among the volume's members.
    pub(crate) file: usize,
}

/// What becomes of a member that began before the volume a walk starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutStart {
    /// That is the set's first volume, so its headers are damaged.
    Damage,
    /// It fails with [`crate::Error::MissingVolume`].
    Missing,
    LeftOut,
}

impl<'a> VolumeInput<'a> {
    pub(crate) fn feed<'p, 'o, A: PlacedVolume>(
        self,
        volumes: &'p mut Volumes<'p, A>,
        options: crate::ArchiveReadOptions<'o>,
    ) -> VolumeFeed<'p, 'o, A>
    where
        'a: 'p,
    {
        match self {
            Self::Complete => VolumeFeed::complete(volumes, options),
            Self::Arriving(completion) => {
                VolumeFeed::arriving(volumes, options).with_completion(completion)
            }
            Self::ArrivingUpTo(members) => {
                VolumeFeed::arriving(volumes, options).with_selection(VolumeSelection {
                    volume: 0,
                    first_file: 0,
                    members,
                })
            }
            Self::Selected(selection) => {
                VolumeFeed::complete(volumes, options).with_selection(selection)
            }
            Self::Set(set) => {
                let mut feed = VolumeFeed::complete(volumes, options).with_selection(set.selection);
                feed.rules = set.rules;
                feed
            }
        }
    }

    pub(crate) fn names_volumes(&self) -> bool {
        match self {
            Self::Arriving(_) | Self::ArrivingUpTo(_) => true,
            Self::Complete | Self::Selected(_) => false,
            Self::Set(set) => set.is_set,
        }
    }
}

/// A failed split member and the volume to go on from, if available.
pub(crate) struct SplitFailure<A> {
    pub(crate) error: crate::Error,
    pub(crate) last: Option<Box<A>>,
}

impl<A> From<crate::Error> for SplitFailure<A> {
    fn from(error: crate::Error) -> Self {
        Self { error, last: None }
    }
}

/// Weighs a split member against the size its last header declares, as it was
/// decoded without one. `decoded` is `None` if no end to it was found.
pub(crate) fn weigh_unsized(
    declared: u64,
    decoded: Option<u64>,
    verified: crate::Result<()>,
    ended_early: impl FnOnce(crate::Result<()>) -> crate::Result<()>,
) -> crate::Result<()> {
    match decoded {
        Some(decoded) if decoded == declared => verified,
        Some(decoded) if decoded < declared => ended_early(verified),
        // Every byte of it is written by now, unlike one stopped at its size.
        _ => verified.and(Err(crate::Error::InvalidHeader(
            "split entry decodes to more than the size its last volume declares",
        ))),
    }
}

fn damage_explains(error: &crate::Error) -> bool {
    use crate::{Error, ErrorKind};
    match error.root_cause() {
        // Headers that contradict each other, and a member that matches its
        // checksum but not its size, fail whatever the data.
        Error::InvalidHeader(_) | Error::MemberEndedEarly { .. } => false,
        _ => matches!(
            error.kind(),
            ErrorKind::InvalidArchive | ErrorKind::ChecksumMismatch | ErrorKind::BadPassword
        ),
    }
}

pub(crate) struct Fragment {
    volume: usize,
    source: ArchiveSource,
    range: Range<usize>,
    check: FragmentCheck,
}

/// WinRAR's `-htb` volumes drop the CRC32 and keep only a hash record.
pub(crate) enum FragmentCheck {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

/// False if the fragment's volume can no longer be read.
fn reread(
    source: &ArchiveSource,
    range: Range<usize>,
    options: &crate::ArchiveReadOptions<'_>,
    update: impl FnMut(&[u8]),
) -> crate::Result<bool> {
    match source.copy_range_to(range, &mut Reread { options, update }) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == crate::ErrorKind::Cancelled => Err(error),
        Err(_) => Ok(false),
    }
}

struct Reread<'a, 'o, F> {
    options: &'a crate::ArchiveReadOptions<'o>,
    update: F,
}

impl<F: FnMut(&[u8])> Write for Reread<'_, '_, F> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        self.options
            .check_cancelled()
            .map_err(std::io::Error::other)?;
        // A volume in memory comes in one piece.
        let bytes = &bytes[..bytes.len().min(1 << 20)];
        (self.update)(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Settles a split member once its walk is over, flushing its output.
///
/// A flush failure, or a member error the caller collects, keeps the volume
/// to go on from so extraction can resume there. Cancellation, I/O errors and
/// resource limits stop the extraction.
pub(crate) fn settle_split<F: VolumeFamily>(
    walked: crate::Result<Option<Box<dyn Write>>>,
    walk: SplitWalk<'_, '_, '_, F>,
    control: &crate::read_control::ReadControl,
    name: &[u8],
) -> std::result::Result<F, SplitFailure<F>> {
    let error = match walked {
        Ok(None) => return Ok(walk.into_last_volume()?),
        Ok(Some(mut writer)) => {
            let last = walk.into_last_volume()?;
            match crate::extraction_control::flush_verified(control, name, &mut *writer) {
                Ok(()) => return Ok(last),
                Err(error) => {
                    return Err(SplitFailure {
                        error,
                        last: Some(Box::new(last)),
                    })
                }
            }
        }
        Err(error)
            if walk.options.member_errors.is_none()
                || matches!(
                    error.kind(),
                    crate::ErrorKind::Cancelled
                        | crate::ErrorKind::Io
                        | crate::ErrorKind::ResourceLimit
                ) =>
        {
            return Err(error.into())
        }
        Err(error) => error,
    };
    Err(SplitFailure {
        error,
        last: walk.volume_to_go_on_from()?.map(Box::new),
    })
}

/// Where a volume's headers place it in its set.
#[derive(Debug, Clone, Copy)]
pub(crate) enum VolumeNumber {
    /// RAR 1.5-4's end block: one more than the volume before's, wrapping at 16 bits.
    Relative(u16),
    /// RAR 5's main header: the volume's place counting the set's first as 0, which records none.
    Absolute(u64),
}

/// A volume that may record its place in its set.
pub(crate) trait PlacedVolume {
    fn volume_number(&self) -> Option<VolumeNumber> {
        None
    }
}

impl PlacedVolume for crate::rar13::Archive {}

impl PlacedVolume for crate::rar50::Archive {
    fn volume_number(&self) -> Option<VolumeNumber> {
        self.main.volume_number.map(VolumeNumber::Absolute)
    }
}

impl PlacedVolume for crate::rar15_40::Archive {
    fn volume_number(&self) -> Option<VolumeNumber> {
        self.end_volume_number().map(VolumeNumber::Relative)
    }
}

impl PlacedVolume for crate::ParsedFile {
    fn volume_number(&self) -> Option<VolumeNumber> {
        match self {
            Self::Rar13(archive) => archive.volume_number(),
            Self::Rar15To40(archive) => archive.volume_number(),
            Self::Rar50Plus(archive) => archive.volume_number(),
        }
    }
}

/// Hands out a set's volumes front to back, each exactly once.
pub(crate) struct VolumeFeed<'p, 'o, A> {
    volumes: &'p mut Volumes<'p, A>,
    index: usize,
    /// Checks each volume handed out after the first.
    order: Option<crate::volume_order::VolumeOrder>,
    rules: FeedRules,
    ended: bool,
    options: crate::ArchiveReadOptions<'o>,
    completion: Option<Box<VolumeCompletion<'p>>>,
    completed: usize,
    selection: Option<VolumeSelection>,
}

impl<'p, 'o, A: PlacedVolume> VolumeFeed<'p, 'o, A> {
    /// Volumes may still be arriving, so it is not advanced past one marked last.
    pub(crate) fn arriving(
        volumes: &'p mut Volumes<'p, A>,
        options: crate::ArchiveReadOptions<'o>,
    ) -> Self {
        let mut feed = Self::complete(volumes, options);
        feed.rules.stop_at_last = true;
        feed.rules.needs_last = true;
        feed
    }

    pub(crate) fn complete(
        volumes: &'p mut Volumes<'p, A>,
        options: crate::ArchiveReadOptions<'o>,
    ) -> Self {
        Self {
            volumes,
            index: 0,
            order: None,
            rules: FeedRules::default(),
            ended: false,
            options,
            completion: None,
            completed: 0,
            selection: None,
        }
    }

    pub(crate) fn with_completion(mut self, completion: Option<Box<VolumeCompletion<'p>>>) -> Self {
        self.completion = completion;
        self
    }

    pub(crate) fn with_selection(mut self, selection: VolumeSelection) -> Self {
        self.index = selection.volume;
        self.selection = Some(selection);
        self
    }

    pub(crate) fn first_file(&self) -> usize {
        self.selection.map_or(0, |selection| selection.first_file)
    }

    pub(crate) fn take_member(&mut self) -> bool {
        match &mut self.selection {
            Some(selection) if selection.members == 0 => false,
            Some(selection) => {
                selection.members -= 1;
                true
            }
            None => true,
        }
    }

    pub(crate) fn selection_finished(&self) -> bool {
        self.selection
            .is_some_and(|selection| selection.members == 0)
    }

    /// Split extraction may retain earlier sources until the member is checked.
    pub(crate) fn finished_split(&mut self) {
        self.finish_before(self.current_index());
    }

    fn finish_before(&mut self, index: usize) {
        if let Some(completion) = &mut self.completion {
            for finished in self.completed..index {
                completion(finished);
            }
            self.completed = index;
        }
    }

    pub(crate) fn options(&self) -> crate::ArchiveReadOptions<'o> {
        self.options
    }

    /// Says which member the split one extracted next is.
    fn at_member(&mut self, index: usize) {
        self.options = self.options.at_member(index);
    }

    /// Where the volume handed out last has the member at `index` of those handed out with it.
    fn place(&self, index: usize) -> FragmentPlace {
        let volume = self.current_index();
        let starts = self
            .selection
            .is_none_or(|selection| selection.volume == volume);
        FragmentPlace {
            volume,
            file: index + if starts { self.rules.files_before } else { 0 },
        }
    }

    /// Zero-based index of the volume most recently handed out.
    pub(crate) fn current_index(&self) -> usize {
        self.index.saturating_sub(1)
    }

    /// Whether volumes are missing before the one most recently handed out.
    fn is_after_gap(&self) -> bool {
        self.rules.after_gaps.contains(&self.current_index())
    }

    /// Once the set has ended, the iterator is never advanced again.
    pub(crate) fn next(&mut self) -> crate::Result<Option<A>> {
        self.options.check_cancelled()?;
        if self.ended {
            return Ok(None);
        }
        let volume = self.volumes.next().transpose();
        self.ended = !matches!(volume, Ok(Some(_)));
        let volume = volume.map_err(|error| error.in_volume(self.index))?;
        self.index += 1;
        if let Some(volume) = &volume {
            self.options.volume_started(self.index - 1);
            let number = volume.volume_number();
            if self.is_after_gap() {
                self.order = None;
            }
            match &mut self.order {
                None => self.order = Some(crate::volume_order::VolumeOrder::starting(number)),
                Some(order) => {
                    if let Err(error) = order.follows(number) {
                        self.ended = true;
                        return Err(crate::Error::InVolume {
                            index: self.index - 1,
                            source: Box::new(error),
                        });
                    }
                }
            }
        }
        self.options.check_cancelled()?;
        Ok(volume)
    }

    /// The volume after one whose members are all done, unless it says it was the last.
    pub(crate) fn after(&mut self, end: VolumeEnd) -> crate::Result<Option<A>> {
        self.finish_before(self.index);
        if self.selection_finished() || self.rules.alone {
            return Ok(None);
        }
        match end {
            VolumeEnd::Last if self.rules.stop_at_last => Ok(None),
            VolumeEnd::Last | VolumeEnd::Unknown => self.next(),
            VolumeEnd::More => self.next_part(),
        }
    }

    fn needs_more(&self) -> bool {
        self.rules.needs_last && !self.rules.alone && !self.selection_finished()
    }

    /// The error for a member that continues past the volumes there are.
    pub(crate) fn missing_next(&self) -> crate::Error {
        crate::Error::InVolume {
            index: self.index,
            source: Box::new(crate::Error::MissingVolume),
        }
    }

    /// A volume the set still needs; running out fails the same way wherever it happens.
    pub(crate) fn next_part(&mut self) -> crate::Result<Option<A>> {
        let index = self.index;
        match self.next()? {
            None if self.rules.needs_last => Err(crate::Error::InVolume {
                index,
                source: Box::new(crate::Error::MissingVolume),
            }),
            volume => Ok(volume),
        }
    }
}

/// What a volume's own headers say about the volumes after it.
pub(crate) enum VolumeEnd {
    Last,
    More,
    /// Volumes without an end record; the iterator ending ends the set.
    Unknown,
}

impl VolumeEnd {
    /// From whether the archive is a volume and its end record's next-volume flag, if it has one.
    pub(crate) fn of(volume: bool, next: Option<bool>) -> Self {
        match (volume, next) {
            (false, _) => Self::Last,
            (true, Some(true)) => Self::More,
            (true, Some(false)) => Self::Last,
            (true, None) => Self::Unknown,
        }
    }
}

/// What reading a volume set adds to a family's sequential driver.
pub(crate) trait VolumeFamily:
    Sequential + SplitFormat<Header = <Self as Family>::File> + Clone + Sync
{
    const EMPTY: &'static str;
    /// A set's first member continuing from a volume before it.
    const SPLIT_BEFORE: &'static str;
    fn of(archive: crate::ParsedFile) -> Option<Self>;
    fn split_before(file: &Self::File) -> bool;
    /// What [`finish_member`] calls solid for one member.
    fn solid_member(&self, file: &Self::File) -> bool;
    /// Admission ahead of a split member's structural errors.
    fn check_split(
        &self,
        _file: &Self::File,
        _options: &crate::ArchiveReadOptions<'_>,
    ) -> crate::Result<()> {
        Ok(())
    }
    fn volume_end(&self) -> VolumeEnd;
    fn end_volume(_session: &mut Self::Session<'_>) {}
    /// Decodes a split member while its later volumes arrive; returns the volume holding its end.
    #[allow(clippy::too_many_arguments)]
    fn extract_split<'o>(
        &self,
        first: &Self::File,
        feed: &mut VolumeFeed<'_, 'o, Self>,
        session: &mut Self::Session<'o>,
        budget: &mut OutputBudget,
        open: &mut OpenOn<'_, Self::Meta>,
        links: &mut Links<'_>,
    ) -> std::result::Result<Self, SplitFailure<Self>>;
}

/// Extracts a volume set's members in order, through the members' own sequential driver.
pub(crate) fn extract<'o, F: VolumeFamily>(
    feed: &mut VolumeFeed<'_, 'o, F>,
    options: crate::ArchiveReadOptions<'o>,
    open: &mut OpenOn<'_, F::Meta>,
    mut links: Links<'_>,
    mut selector: Option<&mut crate::extraction_control::Selector<'_>>,
) -> crate::Result<()> {
    use crate::ExtractionDecision;
    options.check_cancelled()?;
    let allowance = options.reader_allowance();
    let Some(mut volume) = feed.next()? else {
        return Err(crate::Error::InvalidHeader(F::EMPTY));
    };
    let mut budget = OutputBudget::new(options);
    let mut session = volume.session(&options, &allowance, &budget.control);
    let mut skip = feed.first_file();
    let mut goes_on = false;
    if skip == 0 && feed.rules.cut_start == CutStart::LeftOut {
        (skip, goes_on) = passed_over(&volume);
    }
    let mut next_member = feed.rules.first_member;
    let mut at_start = true;
    let own = PasswordProof::default();
    let proof = options.password_proof.unwrap_or(&own);
    loop {
        proof.seek(&options, options.member_errors.is_some(), |password| {
            volume.password_fits(password, &options)
        });
        let mut resume = None;
        let files = volume.files();
        let count = files.len();
        for (index, &file) in files.iter().enumerate().skip(skip) {
            options.check_cancelled()?;
            let place = feed.place(index);
            if feed.rules.left_out.contains(&place) {
                continue;
            }
            if !feed.take_member() {
                return Ok(());
            }
            let solid = volume.solid_member(file);
            let member_index = next_member;
            next_member += 1;
            let member = || F::member(file).at(member_index, place.volume, place.file);
            let may_be_cut =
                std::mem::take(&mut at_start) && feed.rules.cut_start == CutStart::Missing;
            let mut selected = match crate::extraction_control::select(
                &mut selector,
                options,
                &mut budget,
                member,
                solid,
            )? {
                Some(ExtractionDecision::Skip) if F::is_split_after(file) && feed.rules.alone => {
                    continue;
                }
                // The next member is in the volume this one ends in.
                Some(ExtractionDecision::Skip) if F::is_split_after(file) => {
                    resume = Some(pass_split(feed)?);
                    break;
                }
                Some(ExtractionDecision::Skip) => continue,
                Some(ExtractionDecision::Stop) => return Ok(()),
                Some(ExtractionDecision::Extract(writer)) => Some(writer),
                None => None,
            };
            options.member_started(member, links.mode(), budget.is_discarding());
            if F::is_split(file) {
                volume.check_split(file, &options)?;
            }
            if F::split_before(file) && !may_be_cut {
                return Err(crate::Error::InvalidHeader(F::SPLIT_BEFORE));
            }
            if F::is_split_after(file) && index + 1 != count {
                return Err(crate::Error::InvalidHeader(F::INTERRUPTED));
            }
            let resumed = if F::split_before(file) {
                let name = F::member(file).meta.name;
                let error = crate::Error::MissingVolume.at_entry(name, "decoding");
                goes_on = F::is_split_after(file);
                Some(finish_split_member(options, member, solid, proof, error)?)
            } else if F::is_split_after(file) {
                let mut open = |meta: &F::Meta| match selected.take() {
                    Some(writer) => Ok(writer),
                    None => open(meta),
                };
                feed.at_member(member_index);
                let extracted = volume.extract_split(
                    file,
                    feed,
                    &mut session,
                    &mut budget,
                    &mut open,
                    &mut links,
                );
                let told = extracted.and_then(|last| {
                    match tell_selector(&mut selector, Ok(()))
                        .and_then(|()| options.tell_verified())
                    {
                        Ok(()) => Ok(last),
                        Err(error) => Err(SplitFailure {
                            error,
                            last: Some(Box::new(last)),
                        }),
                    }
                });
                match told {
                    Ok(last) => {
                        proof.verified(&options, member);
                        options.member_ended(member, crate::MemberOutcome::Verified);
                        resume = Some(last);
                        break;
                    }
                    Err(SplitFailure { error, last: None }) => return Err(error),
                    // The volume to go on from is in hand, so a member error
                    // handler can carry on there, as for any other member.
                    Err(SplitFailure {
                        error,
                        last: Some(last),
                    }) => {
                        resume = Some(*last);
                        Some(finish_split_member(options, member, solid, proof, error)?)
                    }
                }
            } else {
                if !feed.selection_finished() {
                    volume.read_ahead(&mut session, &files, index);
                }
                let result = extract_member(
                    &volume,
                    file,
                    options.at_member(member_index),
                    &mut budget,
                    &mut session,
                    &mut links,
                    selected,
                    open,
                );
                let result = tell_selector(&mut selector, result);
                finish_member(&mut None, options, member, solid, proof, result)?
            };
            match resumed {
                Some(Resume::Fresh) => {
                    session = volume.session(&options, &allowance, &budget.control);
                }
                Some(Resume::Solid) => F::passed_over(&mut session),
                None => {}
            }
            if resume.is_some() {
                break;
            }
        }
        F::end_volume(&mut session);
        if let Some(last) = resume {
            feed.finished_split();
            (skip, goes_on) = passed_over(&last);
            volume = last;
            continue;
        }
        let missing = feed.missing_next();
        match feed.after(volume.volume_end())? {
            Some(next) => {
                // A member that failed may go on past others in its volume.
                (skip, goes_on) = if goes_on {
                    passed_over(&next)
                } else {
                    (0, false)
                };
                volume = next;
                if feed.is_after_gap() {
                    session = volume.session(&options, &allowance, &budget.control);
                }
            }
            None if feed.rules.wants_all && !feed.selection_finished() => return Err(missing),
            // Older volumes don't say that another follows, so only the member shows it.
            None if goes_on && feed.needs_more() && volume.first_header().is_some() => {
                return Err(missing);
            }
            None => break,
        }
    }
    options.check_cancelled()
}

/// How many members to skip in a volume for one that began before it, and whether that goes on.
fn passed_over<F: VolumeFamily>(volume: &F) -> (usize, bool) {
    // A continuation is always the first member of its volume.
    match volume.first_header() {
        Some(file) if F::split_before(file) => (1, F::is_split_after(file)),
        Some(_) => (0, false),
        None => (0, true),
    }
}

/// The volume holding the end of a split member, whose data is left unread.
fn pass_split<F: VolumeFamily>(feed: &mut VolumeFeed<'_, '_, F>) -> crate::Result<F> {
    loop {
        let missing = feed.missing_next();
        let volume = feed.next_part()?.ok_or(missing)?;
        let files = volume.files();
        let Some(&file) = files.first() else {
            continue;
        };
        let more = F::is_split_after(file);
        if !F::split_before(file) || (more && files.len() != 1) {
            return Err(crate::Error::InvalidHeader(F::INTERRUPTED));
        }
        if !more {
            return Ok(volume);
        }
    }
}

/// Yields a split member's packed fragments, fetching later volumes on demand.
pub(crate) trait FragmentWalk: Send {
    fn next_fragment(&mut self) -> crate::Result<Option<RangeReader<'static>>>;
}

/// Reads one packed range and follows continuation fragments when present.
pub(crate) struct LazyChain<'w> {
    walk: Option<&'w mut dyn FragmentWalk>,
    current: Option<RangeReader<'w>>,
}

impl<'w> LazyChain<'w> {
    pub(crate) fn single(reader: RangeReader<'w>) -> Self {
        Self {
            walk: None,
            current: Some(reader),
        }
    }

    pub(crate) fn bytes(bytes: &'w [u8]) -> Self {
        Self::single(RangeReader::Memory(std::io::Cursor::new(bytes)))
    }

    pub(crate) fn new(walk: &'w mut dyn FragmentWalk, first: RangeReader<'static>) -> Self {
        Self {
            walk: Some(walk),
            current: Some(first),
        }
    }

    /// The unread rest of the current fragment, or the next one; the chain moves past it.
    pub(crate) fn take_fragment(&mut self) -> Result<Option<RangeReader<'w>>> {
        if let Some(reader) = self.current.take() {
            return Ok(Some(reader));
        }
        match &mut self.walk {
            Some(walk) => walk.next_fragment().map_err(std::io::Error::other),
            None => Ok(None),
        }
    }
}

impl Read for LazyChain<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while let Some(reader) = &mut self.current {
            let read = reader.read(out)?;
            if read != 0 {
                return Ok(read);
            }
            // Drop the spent fragment before pulling the next volume.
            self.current = None;
            if let Some(walk) = &mut self.walk {
                self.current = walk.next_fragment().map_err(std::io::Error::other)?;
            }
        }
        Ok(0)
    }
}

/// What a format supplies to [`SplitWalk`]: how its volumes' first headers
/// are read, what each fragment records, and what ties a continuation to the
/// member it continues.
pub(crate) trait SplitFormat: PlacedVolume + Send + Sized {
    type Header: Clone + Send;
    /// What the format keeps across a member's fragments beyond the walk's own.
    type State: Default + Send;
    const INCOMPLETE: &'static str;
    /// A split member followed by another in its volume.
    const INTERRUPTED: &'static str;
    fn first_header(&self) -> Option<&Self::Header>;
    fn header_count(&self) -> usize;
    fn known_size(file: &Self::Header) -> Option<u64>;
    fn is_split_after(file: &Self::Header) -> bool;
    fn source(&self) -> &ArchiveSource;
    fn packed_range(file: &Self::Header) -> Range<usize>;
    /// `None` if the header gives no checksum of the packed data that can be checked.
    fn fragment_check(_file: &Self::Header) -> Option<FragmentCheck> {
        None
    }
    /// An error when `file` cannot be a later fragment of the member `walk` follows.
    fn validate_continuation(
        walk: &SplitWalk<'_, '_, '_, Self>,
        file: &Self::Header,
    ) -> crate::Result<()>;
    /// Takes note of a fragment the walk has accepted, the first included.
    fn record(_state: &mut Self::State, _file: &Self::Header) -> crate::Result<()> {
        Ok(())
    }
}

/// Fetches a split member's later volumes as its reader reaches each fragment's end.
pub(crate) struct SplitWalk<'f, 'p, 'o, F: SplitFormat> {
    feed: &'f mut VolumeFeed<'p, 'o, F>,
    pub(crate) options: crate::ArchiveReadOptions<'o>,
    pub(crate) first: F::Header,
    /// The member's size, once a fragment states it.
    pub(crate) size: Option<u64>,
    pub(crate) split_after: bool,
    last: Option<F>,
    refused: Option<F>,
    prefetched: std::collections::VecDeque<RangeReader<'static>>,
    /// Each fragment read so far, charged to the reader workspace.
    fragments: crate::codec::workspace::Buffer<Option<Fragment>>,
    /// A refused or missing volume, reported as itself rather than as a decode failure.
    failure: Option<crate::Error>,
    pub(crate) state: F::State,
}

impl<'f, 'p, 'o, F: SplitFormat> SplitWalk<'f, 'p, 'o, F> {
    pub(crate) fn new(
        feed: &'f mut VolumeFeed<'p, 'o, F>,
        volume: &F,
        first: &F::Header,
        allowance: &crate::codec::workspace::Allowance,
    ) -> crate::Result<Self> {
        let mut walk = Self {
            options: feed.options(),
            feed,
            first: first.clone(),
            size: F::known_size(first),
            split_after: true,
            last: None,
            refused: None,
            prefetched: Default::default(),
            fragments: crate::codec::workspace::Buffer::with_capacity(0, allowance)?,
            failure: None,
            state: F::State::default(),
        };
        walk.keep(volume, first)?;
        Ok(walk)
    }

    fn keep(&mut self, volume: &F, file: &F::Header) -> crate::Result<()> {
        // Only a fragment the member goes on past has one: the last holds
        // the checksum of the member's output instead.
        let check = F::is_split_after(file).then(|| F::fragment_check(file));
        let fragment = check.flatten().map(|check| Fragment {
            volume: self.feed.current_index(),
            source: volume.source().clone(),
            range: F::packed_range(file),
            check,
        });
        self.fragments.try_push(fragment)?;
        F::record(&mut self.state, file)
    }

    /// Decodes around `work`, so that no failure before it, nor of `writer`, is put down to a volume.
    pub(crate) fn decode<W: Write>(
        &mut self,
        budget: &mut OutputBudget,
        name: &[u8],
        writer: W,
        work: impl FnOnce(&mut Self, &mut LimitedWriter<'_, Counted<'o, W>>) -> crate::Result<()>,
    ) -> crate::Result<()> {
        let writer = self.options.counted(writer);
        budget.run(name, writer, |writer| {
            work(self, writer).map_err(|error| self.explain(name, error))
        })
    }

    fn explain(&self, name: &[u8], error: crate::Error) -> crate::Error {
        // A volume that is missing or refused is reported whatever the others hold.
        if let Some(failure) = &self.failure {
            return failure.clone();
        }
        if !damage_explains(&error) {
            return error;
        }
        // A damaged volume usually derails the decoder before the fragment it
        // sits in is read to its end, so the reader's own check never fires and
        // the member fails as "truncated" instead. Checking the fragments here
        // turns that into the checksum mismatch it is.
        let found = match self.checksum_error() {
            Ok(None) => return error,
            // A search that was cancelled is what the member ends with.
            Ok(Some(found)) | Err(found) => found,
        };
        let operation = error
            .entry_context()
            .map_or("extracting", |(_, operation)| operation);
        found.at_entry(name.to_vec(), operation)
    }

    /// `None` has the member decoded to its end, for want of a size to stop it at.
    pub(crate) fn sized_header(
        &mut self,
        lazily: bool,
        capped: bool,
    ) -> crate::Result<Option<&F::Header>> {
        if F::known_size(&self.first).is_some() {
            return Ok(Some(&self.first));
        }
        if lazily {
            // Its volumes are fetched as the decoder reaches them, and its
            // size checked against the last one's header at the end.
            return Ok(None);
        }
        let salvage = self.options.salvage;
        // Parts written before the size was known record it only in the last header.
        match self.prefetch() {
            Ok(last) => Ok(Some(last)),
            // Salvaging, the volumes there are are still decoded, size
            // unknown, until the walk's failure stops the decoder. Its output
            // can't be held to a cap without it.
            Err(_) if salvage && !capped => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Re-reads every fragment that carries a checksum over its own stored
    /// bytes and reports the first that disagrees.
    ///
    /// Only consulted once a member has already failed. Checking as the
    /// fragments are read would reject an archive whose fragment checksums say
    /// something other than what rars and WinRAR put there, and unrar and RAR
    /// 7.12 both extract those. Reading the set a second time to explain a
    /// failure is worth it; refusing a member that would have come out intact
    /// is not. A volume the caller has since removed is skipped.
    fn checksum_error(&self) -> crate::Result<Option<crate::Error>> {
        for fragment in self.fragments.iter().flatten() {
            let (data, range) = (&fragment.source, fragment.range.clone());
            let mismatch = match &fragment.check {
                &FragmentCheck::Crc32(expected) => {
                    let mut crc = Crc32::new();
                    let read = reread(data, range, &self.options, |bytes| crc.update(bytes))?;
                    let actual = crc.finish();
                    (read && actual != expected).then_some(crate::Error::ChecksumMismatch(
                        crate::ChecksumDetail::Crc32 { expected, actual },
                    ))
                }
                FragmentCheck::Blake2sp(expected) => {
                    let mut hash = blake2sp::Hasher::new();
                    let read = reread(data, range, &self.options, |bytes| hash.update(bytes))?;
                    (read && hash.finalize() != *expected).then_some(
                        crate::Error::ChecksumMismatch(crate::ChecksumDetail::Blake2sp),
                    )
                }
            };
            if let Some(source) = mismatch {
                return Ok(Some(crate::Error::InVolume {
                    index: fragment.volume,
                    source: Box::new(source),
                }));
            }
        }
        Ok(None)
    }

    /// Reads past any fragments the decoder did not need and returns the member's last header.
    pub(crate) fn finish(&mut self) -> crate::Result<&F::Header> {
        while self.next_fragment()?.is_some() {}
        // Salvaging, a failure ends the fragments rather than failing.
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.last_header()
    }

    pub(crate) fn last_header(&self) -> crate::Result<&F::Header> {
        self.last
            .as_ref()
            .and_then(F::first_header)
            .ok_or(crate::Error::InvalidHeader(F::INCOMPLETE))
    }

    /// Fetches every remaining volume of the member before any of its data is read.
    pub(crate) fn prefetch(&mut self) -> crate::Result<&F::Header> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        while let Some(reader) = self
            .advance()
            .inspect_err(|error| self.failure = Some(error.clone()))?
        {
            self.prefetched.push_back(reader);
        }
        self.last_header()
    }

    pub(crate) fn into_last_volume(mut self) -> crate::Result<F> {
        self.finish()?;
        Ok(self.last.expect("finish found the last fragment"))
    }

    fn advance(&mut self) -> crate::Result<Option<RangeReader<'static>>> {
        if !self.split_after {
            return Ok(None);
        }
        loop {
            let missing = self.feed.missing_next();
            let Some(volume) = self.feed.next_part()? else {
                // The volumes given ran out while the member continues.
                return Err(missing);
            };
            let Some(file) = volume.first_header() else {
                continue;
            };
            let reader = self.admit(&volume, file);
            match reader {
                Ok(_) => self.last = Some(volume),
                Err(_) => self.refused = Some(volume),
            }
            return reader.map(Some);
        }
    }

    fn admit(&mut self, volume: &F, file: &F::Header) -> crate::Result<RangeReader<'static>> {
        F::validate_continuation(self, file)?;
        if F::is_split_after(file) && volume.header_count() != 1 {
            return Err(crate::Error::InvalidHeader(F::INTERRUPTED));
        }
        self.size = self.size.or(F::known_size(file));
        let reader = volume.source().owned_range_reader(F::packed_range(file))?;
        self.keep(volume, file)?;
        self.split_after = F::is_split_after(file);
        Ok(reader)
    }
}

impl<F: VolumeFamily> SplitWalk<'_, '_, '_, F> {
    /// A volume that doesn't fit may still be the member's, or have the start of the next one.
    fn volume_to_go_on_from(mut self) -> crate::Result<Option<F>> {
        use crate::ErrorKind::{Cancelled, Io};
        if !self.split_after {
            return Ok(self.last);
        }
        let goes_through =
            |volume: &F| volume.header_count() == 1 && passed_over(volume) == (1, true);
        let refused = self.refused.is_some();
        // Its name may be what it was refused for.
        let mut next = self.refused.take().filter(|volume| !goes_through(volume));
        loop {
            if let Some(volume) = next {
                match volume.first_header() {
                    Some(file) if !F::split_before(file) => return Ok(Some(volume)),
                    // Going on past another member's volume would lose it without a word.
                    Some(file) if !self.is_of_member(file) => return Ok(None),
                    Some(_) if !goes_through(&volume) => return Ok(Some(volume)),
                    _ => {}
                }
            }
            next = match self.feed.next_part() {
                Ok(None) => return Ok(None),
                Ok(volume) => volume,
                Err(error) if error.kind() == Cancelled => return Err(error),
                Err(error) if error.kind() == Io && refused => return Err(error),
                // The member's own failure says more than what is wrong with a volume after it.
                Err(_) => return Ok(None),
            };
        }
    }

    fn is_of_member(&self, file: &F::Header) -> bool {
        F::validate_continuation(self, file).is_ok()
            || F::member(file).meta.name == F::member(&self.first).meta.name
    }
}

impl<F: SplitFormat> FragmentWalk for SplitWalk<'_, '_, '_, F> {
    fn next_fragment(&mut self) -> crate::Result<Option<RangeReader<'static>>> {
        // Fragments fetched before a failure are still read, when salvaging.
        if let Some(reader) = self.prefetched.pop_front() {
            return Ok(Some(reader));
        }
        let error = match &self.failure {
            Some(error) => error.clone(),
            None => match self.advance() {
                Ok(reader) => return Ok(reader),
                Err(error) => {
                    self.failure = Some(error.clone());
                    error
                }
            },
        };
        // Salvaging, the member's data ends where its volumes give out, so
        // the decoder delivers what it decoded first. The failure is still
        // the member's, once it is decoded.
        if self.options.salvage {
            return Ok(None);
        }
        Err(error)
    }
}

/// A walk whose owner can read the member's last header while a reader still
/// holds the fragments before it. A member is known to have failed only by
/// that header, and what the reader has left may then still be wanted.
pub(crate) struct SharedWalk<'w, W>(Mutex<&'w mut W>);

impl<'w, W> SharedWalk<'w, W> {
    pub(crate) fn new(walk: &'w mut W) -> Self {
        Self(Mutex::new(walk))
    }

    fn walk(&self) -> MutexGuard<'_, &'w mut W> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<F: SplitFormat> SharedWalk<'_, SplitWalk<'_, '_, '_, F>> {
    /// Fetches the member's remaining volumes for its last header.
    pub(crate) fn last_header(&self) -> crate::Result<F::Header> {
        self.walk().prefetch().cloned()
    }
}

impl<W: FragmentWalk> FragmentWalk for &SharedWalk<'_, W> {
    fn next_fragment(&mut self) -> crate::Result<Option<RangeReader<'static>>> {
        self.walk().next_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;

    struct Fragments(VecDeque<crate::Result<RangeReader<'static>>>);

    impl FragmentWalk for Fragments {
        fn next_fragment(&mut self) -> crate::Result<Option<RangeReader<'static>>> {
            self.0.pop_front().transpose()
        }
    }

    fn fragment(bytes: &[u8]) -> RangeReader<'static> {
        ArchiveSource::Memory(Arc::from(bytes))
            .owned_range_reader(0..bytes.len())
            .unwrap()
    }

    #[derive(Clone, Copy)]
    enum Says {
        Nothing,
        Crc32(bool),
        Blake2sp(bool),
    }

    #[derive(Clone)]
    struct Part {
        source: ArchiveSource,
        range: Range<usize>,
        says: Says,
        last: bool,
    }

    impl PlacedVolume for Part {}

    impl SplitFormat for Part {
        type Header = Self;
        type State = ();
        const INCOMPLETE: &'static str = "incomplete";
        const INTERRUPTED: &'static str = "interrupted";

        fn first_header(&self) -> Option<&Self> {
            Some(self)
        }
        fn header_count(&self) -> usize {
            1
        }
        fn known_size(_: &Self) -> Option<u64> {
            None
        }
        fn is_split_after(part: &Self) -> bool {
            !part.last
        }
        fn source(&self) -> &ArchiveSource {
            &self.source
        }
        fn packed_range(part: &Self) -> Range<usize> {
            part.range.clone()
        }
        fn fragment_check(part: &Self) -> Option<FragmentCheck> {
            match part.says {
                Says::Nothing => None,
                Says::Crc32(right) => {
                    let crc = crate::crc32::crc32(b"packed");
                    Some(FragmentCheck::Crc32(crc ^ u32::from(!right)))
                }
                Says::Blake2sp(right) => {
                    let mut hash = blake2sp::hash(b"packed");
                    hash[31] ^= u8::from(!right);
                    Some(FragmentCheck::Blake2sp(hash))
                }
            }
        }
        fn validate_continuation(_: &SplitWalk<'_, '_, '_, Self>, _: &Self) -> crate::Result<()> {
            Ok(())
        }
    }

    fn parts(says: &[Says]) -> Vec<Part> {
        let mut parts: Vec<_> = says
            .iter()
            .map(|&says| Part {
                source: ArchiveSource::Memory(Arc::from(&b"packed"[..])),
                range: 0..6,
                says,
                last: false,
            })
            .collect();
        parts.last_mut().unwrap().last = true;
        parts
    }

    fn walk_parts<T>(
        parts: &[Part],
        options: crate::ArchiveReadOptions<'_>,
        run: impl FnOnce(&mut SplitWalk<'_, '_, '_, Part>) -> T,
    ) -> T {
        let mut volumes = parts.iter().cloned().map(Ok);
        let mut feed = VolumeFeed::complete(&mut volumes, options);
        let first = feed.next().unwrap().unwrap();
        let allowance = crate::codec::workspace::Allowance::default();
        run(&mut SplitWalk::new(&mut feed, &first, &first, &allowance).unwrap())
    }

    fn damaged_fragment(parts: &[Part], before: impl FnOnce()) -> Option<(usize, crate::Error)> {
        let found = walk_parts(parts, crate::ArchiveReadOptions::new(), |walk| {
            walk.finish().unwrap();
            before();
            walk.checksum_error().unwrap()
        });
        found.map(|error| match error {
            crate::Error::InVolume { index, source } => (index, *source),
            error => panic!("{error:?} names no volume"),
        })
    }

    #[test]
    fn the_first_fragment_to_fail_its_checksum_is_found() {
        use Says::{Blake2sp, Crc32, Nothing};
        let actual = crate::crc32::crc32(b"packed");
        let expected = actual ^ 1;
        let crc = crate::Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 { expected, actual });
        let hash = crate::Error::ChecksumMismatch(crate::ChecksumDetail::Blake2sp);
        for (says, found) in [
            (&[Crc32(false), Crc32(true), Nothing][..], Some((0, &crc))),
            (
                &[Crc32(true), Crc32(false), Blake2sp(false), Nothing],
                Some((1, &crc)),
            ),
            (
                &[Nothing, Blake2sp(true), Blake2sp(false), Nothing],
                Some((2, &hash)),
            ),
            (&[Crc32(true), Blake2sp(true), Nothing], None),
            (&[Nothing, Nothing], None),
            // The last one has the checksum of the whole member.
            (&[Crc32(true), Crc32(false)], None),
            (&[Crc32(true), Blake2sp(false)], None),
        ] {
            let found = found.map(|(index, source)| (index, source.clone()));
            assert_eq!(damaged_fragment(&parts(says), || ()), found);
        }
    }

    #[test]
    fn a_fragment_that_can_no_longer_be_read_is_passed_over() {
        let scratch = crate::scratch::case("split-fragment-removed");
        let removed = scratch.join("removed.part");
        std::fs::write(&removed, b"packed").unwrap();
        let mut parts = parts(&[Says::Crc32(false), Says::Crc32(false), Says::Nothing]);
        assert_eq!(damaged_fragment(&parts, || ()).unwrap().0, 0);
        for (start, end) in [(6, 0), (0, 7)] {
            parts[0].range = Range { start, end };
            assert_eq!(damaged_fragment(&parts, || ()).unwrap().0, 1);
        }
        parts[0].range = 0..6;
        for says in [Says::Crc32(false), Says::Blake2sp(false)] {
            parts[0].says = says;
            parts[0].source = ArchiveSource::file(&removed);
            std::fs::write(&removed, b"packed").unwrap();
            let remove = || std::fs::remove_file(&removed).unwrap();
            assert_eq!(damaged_fragment(&parts, remove).unwrap().0, 1);
        }
    }

    #[test]
    fn a_volume_is_kept_only_for_a_fragment_that_can_be_checked() {
        let bytes: Arc<[u8]> = Arc::from(&b"packed"[..]);
        for (says, kept) in [(Says::Nothing, 0), (Says::Crc32(true), 2)] {
            let mut parts = parts(&[says, says, says]);
            for part in &mut parts {
                part.source = ArchiveSource::Memory(bytes.clone());
            }
            let held = Arc::strong_count(&bytes);
            let fragments = walk_parts(&parts, crate::ArchiveReadOptions::new(), |walk| {
                walk.finish().unwrap();
                let kept = walk.fragments.iter().flatten().count();
                (walk.fragments.len(), kept)
            });
            assert_eq!(fragments, (3, kept));
            assert_eq!(Arc::strong_count(&bytes), held);
        }
    }

    fn decode_parts(
        parts: &[Part],
        options: crate::ArchiveReadOptions<'_>,
        writer: impl Write,
        work: impl FnOnce(&mut dyn Write) -> crate::Result<()>,
    ) -> crate::Error {
        walk_parts(parts, options, |walk| {
            let mut budget = OutputBudget::new(options);
            let result = walk.decode(&mut budget, b"m", writer, |walk, writer| {
                while walk.next_fragment()?.is_some() {}
                work(writer)
            });
            result.unwrap_err()
        })
    }

    #[test]
    fn a_member_that_damage_can_have_failed_is_put_down_to_its_damaged_volume() {
        let sound = parts(&[Says::Crc32(true), Says::Crc32(true), Says::Nothing]);
        let damaged = parts(&[Says::Crc32(true), Says::Blake2sp(false), Says::Nothing]);
        let found = crate::Error::InVolume {
            index: 1,
            source: Box::new(crate::Error::ChecksumMismatch(
                crate::ChecksumDetail::Blake2sp,
            )),
        };
        let truncated = crate::Error::Codec(crate::codec::Error::NeedMoreInput);
        let sizes = crate::Error::InvalidHeader("sizes disagree");
        let password = crate::Error::Rar30Crypto(crate::crypto::rar30::Error::NonUtf8Password);
        let options = crate::ArchiveReadOptions::new();
        for (parts, error, cause) in [
            (&damaged, &truncated, &found),
            (&damaged, &crate::Error::WrongPasswordOrCorruptData, &found),
            (&damaged, &sizes, &sizes),
            (&damaged, &password, &password),
            (&sound, &truncated, &truncated),
        ] {
            let decode = |error| decode_parts(parts, options, std::io::sink(), |_| Err(error));
            let decoding = |error: &crate::Error| error.clone().at_entry(b"m".to_vec(), "decoding");
            assert_eq!(decode(decoding(error)), decoding(cause));
            let bare = decode(error.clone());
            assert_eq!(bare.root_cause(), cause.root_cause());
            assert_eq!(bare.entry_context().is_some(), cause == &found);
        }
    }

    #[test]
    fn a_failure_of_the_output_is_not_put_down_to_a_damaged_volume() {
        struct Refuses;
        impl Write for Refuses {
            fn write(&mut self, _: &[u8]) -> Result<usize> {
                Err(std::io::Error::other(crate::Error::ChecksumMismatch(
                    crate::ChecksumDetail::Sum16 {
                        expected: 9,
                        actual: 8,
                    },
                )))
            }
            fn flush(&mut self) -> Result<()> {
                Ok(())
            }
        }
        let damaged = parts(&[Says::Crc32(false), Says::Nothing]);
        let options = crate::ArchiveReadOptions::new();
        let error = decode_parts(&damaged, options, Refuses, |writer| {
            writer.write_all(b"decoded").map_err(crate::Error::from)
        });
        let refused = crate::Error::ChecksumMismatch(crate::ChecksumDetail::Sum16 {
            expected: 9,
            actual: 8,
        });
        assert_eq!(error, refused.at_entry(b"m".to_vec(), "extracting"));
    }

    #[test]
    fn no_volume_is_searched_for_damage_when_one_is_missing() {
        let mut damaged = parts(&[Says::Crc32(false), Says::Crc32(true)]);
        damaged[1].last = false;
        for salvage in [false, true] {
            let options = crate::ArchiveReadOptions::new().with_salvage(salvage);
            let truncated = crate::Error::Codec(crate::codec::Error::NeedMoreInput);
            let error = decode_parts(&damaged, options, std::io::sink(), |_| {
                Err(truncated.clone())
            });
            let missing = crate::Error::InVolume {
                index: 2,
                source: Box::new(crate::Error::MissingVolume),
            };
            assert_eq!(error, missing);
        }
    }

    #[test]
    fn an_unsized_member_is_given_the_last_header_unless_it_is_decoded_lazily() {
        let mut parts = parts(&[Says::Nothing; 3]);
        let options = crate::ArchiveReadOptions::new();
        walk_parts(&parts, options, |walk| {
            assert!(walk.sized_header(true, false).unwrap().is_none());
            assert_eq!(walk.fragments.len(), 1);
            assert!(walk.sized_header(false, false).unwrap().unwrap().last);
        });
        parts.pop();
        let missing = crate::Error::InVolume {
            index: 2,
            source: Box::new(crate::Error::MissingVolume),
        };
        let salvage = options.with_salvage(true);
        for (options, capped, header) in [
            (options, false, Err(missing.clone())),
            (salvage, false, Ok(false)),
            (salvage, true, Err(missing)),
        ] {
            walk_parts(&parts, options, |walk| {
                let found = walk.sized_header(false, capped);
                assert_eq!(found.map(|header| header.is_some()), header);
            });
        }
    }

    #[test]
    fn damage_explains_a_failed_decode_or_checksum_and_nothing_else() {
        use crate::Error;
        let mismatch = Error::ChecksumMismatch(crate::ChecksumDetail::Crc32 {
            expected: 1,
            actual: 2,
        });
        let truncated = Error::Codec(crate::codec::Error::NeedMoreInput);
        let ran_past = Error::MemberRanPastDeclaredSize { declared: 1 };
        let ended_early = Error::MemberEndedEarly {
            declared: 2,
            decoded: 1,
        };
        let over_limit = Error::LimitExceeded(crate::LimitDetail::new(
            crate::LimitKind::MemberOutput,
            1,
            2,
        ));
        for (error, explained) in [
            (mismatch, true),
            (
                Error::ChecksumMismatch(crate::ChecksumDetail::Blake2sp),
                true,
            ),
            (truncated, true),
            (ran_past, true),
            (Error::WrongPasswordOrCorruptData, true),
            (ended_early, false),
            (Error::InvalidHeader("sizes disagree"), false),
            (Error::Cancelled, false),
            (std::io::Error::other("disk full").into(), false),
            (Error::FeatureDisabled { feature: "x" }, false),
            (over_limit, false),
        ] {
            assert_eq!(damage_explains(&error), explained, "{error:?}");
            let error = error.at_entry(b"m".to_vec(), "extracting");
            assert_eq!(damage_explains(&error), explained, "{error:?}");
        }
    }

    #[test]
    fn rereading_a_volume_in_memory_stops_once_cancelled() {
        let source = ArchiveSource::Memory(Arc::from(vec![7; 3 << 20]));
        let token = crate::ReadCancellation::new();
        let options = crate::ArchiveReadOptions::new().with_cancellation(&token);
        let mut read = 0;
        assert_eq!(
            reread(&source, 0..3 << 20, &options, |bytes| read += bytes.len()),
            Ok(true)
        );
        assert_eq!(read, 3 << 20);
        assert_eq!(reread(&source, 1..4 << 20, &options, |_| ()), Ok(false));

        let mut read = 0;
        let cancelled = reread(&source, 0..3 << 20, &options, |bytes| {
            read += bytes.len();
            token.cancel();
        });
        assert_eq!(cancelled, Err(crate::Error::Cancelled));
        assert_eq!(read, 1 << 20);
    }

    #[test]
    fn lazy_chain_reads_every_fragment_in_order_and_skips_empty_ones() {
        let mut walk = Fragments(VecDeque::from([Ok(fragment(b"")), Ok(fragment(b"two"))]));
        let mut reader = LazyChain::new(&mut walk, fragment(b"one"));
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"onetwo");
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn lazy_chain_reports_the_walk_error_as_itself() {
        let mut walk = Fragments(VecDeque::from([Err(crate::Error::InvalidHeader(
            "refused",
        ))]));
        let mut reader = LazyChain::new(&mut walk, fragment(b"one"));
        let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(
            crate::Error::from(error),
            crate::Error::InvalidHeader("refused")
        );
    }
}
