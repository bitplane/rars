use crate::extraction_control::{finish_member, finish_split_member, PasswordProof, Resume};
use crate::extraction_links::Links;
use crate::member_batches::{extract_member, Family, OpenOn, Sequential};
use crate::output_limit::OutputBudget;
use crate::source::{ArchiveSource, RangeReader};
use std::io::{Read, Result, Write};
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Guesses one encoding for the legacy member names across all the volumes.
/// The same rules apply as for [`crate::Archive::detect_legacy_name_encoding`].
pub fn detect_volume_legacy_name_encoding(
    archives: &[crate::Archive],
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
        }
    }

    pub(crate) fn is_arriving(&self) -> bool {
        matches!(self, Self::Arriving(_) | Self::ArrivingUpTo(_))
    }
}

/// A failed split member and the volume holding its end, if available.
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

/// What explains a split member that failed with `error` better than that does.
pub(crate) fn explanation(
    error: &crate::Error,
    damaged_fragment: impl FnOnce() -> crate::Result<Option<crate::Error>>,
) -> Option<crate::Error> {
    if !damage_explains(error) {
        return None;
    }
    // A search that was cancelled is what the member ends with.
    damaged_fragment().unwrap_or_else(Some)
}

fn damage_explains(error: &crate::Error) -> bool {
    use crate::{Error, ErrorKind};
    // Sink and reader I/O, limits and cancellation must keep their own meaning.
    // Headers that contradict each other, and a member that matches its
    // checksum but not its size, fail whatever the data.
    !matches!(
        error.kind(),
        ErrorKind::Io
            | ErrorKind::ResourceLimit
            | ErrorKind::Cancelled
            | ErrorKind::UnsupportedFeature
    ) && !matches!(
        error.root_cause(),
        Error::InvalidHeader(_) | Error::MemberEndedEarly { .. }
    )
}

/// False if the fragment's volume can no longer be read.
pub(crate) fn reread(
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
/// holding the member's end so extraction can resume from it. Cancellation, I/O
/// errors and resource limits stop the extraction.
pub(crate) fn settle_split<F: SplitFormat>(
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
        last: walk.into_last_volume().ok().map(Box::new),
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

impl PlacedVolume for crate::Archive {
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
    stop_at_last: bool,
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
        feed.stop_at_last = true;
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
            stop_at_last: false,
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

    /// Zero-based index of the volume most recently handed out.
    pub(crate) fn current_index(&self) -> usize {
        self.index.saturating_sub(1)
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
            let number = volume.volume_number();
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
        if self.selection_finished() {
            return Ok(None);
        }
        if !self.stop_at_last {
            return self.next();
        }
        match end {
            VolumeEnd::Last => Ok(None),
            VolumeEnd::Unknown => self.next(),
            VolumeEnd::More => self.next_part(),
        }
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
            None if self.stop_at_last => Err(crate::Error::InVolume {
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
    fn of(archive: crate::Archive) -> Option<Self>;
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
    let proof = PasswordProof::default();
    loop {
        proof.seek(&options, options.member_errors.is_some(), |password| {
            volume.password_fits(password, &options)
        });
        let mut resume = None;
        let files = volume.files();
        let count = files.len();
        for (index, &file) in files.iter().enumerate().skip(skip) {
            options.check_cancelled()?;
            if !feed.take_member() {
                return Ok(());
            }
            let solid = volume.solid_member(file);
            let mut selected = match crate::extraction_control::select(
                &mut selector,
                options,
                &mut budget,
                || F::member(file),
                solid,
            )? {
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
            if F::is_split(file) {
                volume.check_split(file, &options)?;
            }
            if F::split_before(file) {
                return Err(crate::Error::InvalidHeader(F::SPLIT_BEFORE));
            }
            let resumed = if F::is_split_after(file) {
                if index + 1 != count {
                    return Err(crate::Error::InvalidHeader(F::INTERRUPTED));
                }
                let mut open = |meta: &F::Meta| match selected.take() {
                    Some(writer) => Ok(writer),
                    None => open(meta),
                };
                let extracted = volume.extract_split(
                    file,
                    feed,
                    &mut session,
                    &mut budget,
                    &mut open,
                    &mut links,
                );
                let told = extracted.and_then(|last| match options.tell_verified() {
                    Ok(()) => Ok(last),
                    Err(error) => Err(SplitFailure {
                        error,
                        last: Some(Box::new(last)),
                    }),
                });
                match told {
                    Ok(last) => {
                        proof.verified(&options, || F::member(file));
                        resume = Some(last);
                        break;
                    }
                    Err(SplitFailure { error, last: None }) => return Err(error),
                    // The member's last volume is in hand, so a member error
                    // handler can carry on past it, as for any other member.
                    Err(SplitFailure {
                        error,
                        last: Some(last),
                    }) => {
                        resume = Some(*last);
                        Some(finish_split_member(
                            options,
                            || F::member(file),
                            solid,
                            &proof,
                            error,
                        )?)
                    }
                }
            } else {
                if !feed.selection_finished() {
                    volume.read_ahead(&mut session, &files, index);
                }
                let result = extract_member(
                    &volume,
                    file,
                    options,
                    &mut budget,
                    &mut session,
                    &mut links,
                    selected,
                    open,
                );
                finish_member(
                    &mut None,
                    options,
                    || F::member(file),
                    solid,
                    &proof,
                    result,
                )?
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
            // A continuation is always the first member of its volume.
            volume = last;
            skip = 1;
            continue;
        }
        match feed.after(volume.volume_end())? {
            Some(next) => {
                volume = next;
                skip = 0;
            }
            None => break,
        }
    }
    options.check_cancelled()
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
    /// What the walk keeps of each fragment, to explain a member that fails.
    type Fragment: Send;
    /// What the format keeps across a member's fragments beyond the walk's own.
    type State: Default + Send;
    const INCOMPLETE: &'static str;
    /// A split member followed by another in its volume.
    const INTERRUPTED: &'static str;
    /// Fragments to charge for before any is pushed; 0 leaves it to the buffer's growth.
    const FRAGMENTS_RESERVED: usize = 0;
    fn first_header(&self) -> Option<&Self::Header>;
    fn header_count(&self) -> usize;
    fn known_size(file: &Self::Header) -> Option<u64>;
    fn is_split_after(file: &Self::Header) -> bool;
    fn reader(&self, file: &Self::Header) -> crate::Result<RangeReader<'static>>;
    fn fragment(&self, index: usize, file: &Self::Header) -> Self::Fragment;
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
    prefetched: std::collections::VecDeque<RangeReader<'static>>,
    /// Each fragment read so far, charged to the reader workspace.
    pub(crate) fragments: crate::codec::workspace::Buffer<F::Fragment>,
    /// A refused or missing volume, reported as itself rather than as a decode failure.
    pub(crate) failure: Option<crate::Error>,
    pub(crate) state: F::State,
}

impl<'f, 'p, 'o, F: SplitFormat> SplitWalk<'f, 'p, 'o, F> {
    pub(crate) fn new(
        feed: &'f mut VolumeFeed<'p, 'o, F>,
        volume: &F,
        first: &F::Header,
        allowance: &crate::codec::workspace::Allowance,
    ) -> crate::Result<Self> {
        let mut fragments =
            crate::codec::workspace::Buffer::with_capacity(F::FRAGMENTS_RESERVED, allowance)?;
        fragments.try_push(volume.fragment(feed.current_index(), first))?;
        let mut state = F::State::default();
        F::record(&mut state, first)?;
        Ok(Self {
            options: feed.options(),
            feed,
            first: first.clone(),
            size: F::known_size(first),
            split_after: true,
            last: None,
            prefetched: Default::default(),
            fragments,
            failure: None,
            state,
        })
    }

    /// The fragments whose damage can explain that the member failed. None where a volume did, as
    /// [`failure`](Self::failure) is reported then whatever they have.
    pub(crate) fn suspects(&self) -> &[F::Fragment] {
        match self.failure {
            Some(_) => &[],
            None => &self.fragments,
        }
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
            F::validate_continuation(self, file)?;
            if F::is_split_after(file) && volume.header_count() != 1 {
                return Err(crate::Error::InvalidHeader(F::INTERRUPTED));
            }
            self.size = self.size.or(F::known_size(file));
            let reader = volume.reader(file)?;
            self.fragments
                .try_push(volume.fragment(self.feed.current_index(), file))?;
            F::record(&mut self.state, file)?;
            self.split_after = F::is_split_after(file);
            self.last = Some(volume);
            return Ok(Some(reader));
        }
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

    #[test]
    fn damage_explains_a_failed_decode_or_checksum_and_nothing_else() {
        use crate::Error;
        let mismatch = Error::Crc32Mismatch {
            expected: 1,
            actual: 2,
        };
        let truncated = Error::Codec(crate::codec::Error::NeedMoreInput);
        let ran_past = Error::MemberRanPastDeclaredSize { declared: 1 };
        let ended_early = Error::MemberEndedEarly {
            declared: 2,
            decoded: 1,
        };
        let over_limit = Error::MemberOutputLimitExceeded {
            limit: 1,
            required: 2,
        };
        for (error, explained) in [
            (mismatch, true),
            (Error::HashMismatch { hash_type: 0 }, true),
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
