use crate::extraction_control::PasswordProof;
use crate::extraction_links::Links;
use crate::member::Place;
use crate::output_links::{MakeLink, OpenOutput};
use crate::volume_extract::FragmentPlace;
use crate::{
    ArchiveReadOptions, Error, ExtractedEntryMeta, ExtractionDecision, ParsedFile, Result,
};
use std::borrow::Borrow;
use std::cell::Cell;
use std::collections::HashSet;
use std::io::Write;

pub type LaterVolumes<'a> = dyn Iterator<Item = Result<ParsedFile>> + Send + 'a;

/// Opens member `index`'s output, counting the set's members from 0 in archive order.
pub type OpenMember<'a> = dyn FnMut(usize, &ExtractedEntryMeta) -> Result<Box<dyn Write>> + 'a;

/// A volume set [`walk_volumes`] reads: opened up front as `&[ParsedFile]`, [`Arriving`], or
/// [`VolumeSet`] when which is only known at run time. A build links only the walks its callers
/// name.
pub trait Volumes {
    /// The volumes, when every one is open already.
    fn opened(&self) -> Option<&[ParsedFile]> {
        None
    }

    fn walk(
        self,
        read: ArchiveReadOptions<'_>,
        open: &mut OpenOutput<'_>,
        link: &mut MakeLink<'_>,
    ) -> Result<()>;
}

/// Every volume, in order from the first. Nothing more is waited for, so a salvaged set may end
/// early.
impl Volumes for &[ParsedFile] {
    fn opened(&self) -> Option<&[ParsedFile]> {
        Some(self)
    }

    fn walk(
        self,
        read: ArchiveReadOptions<'_>,
        open: &mut OpenOutput<'_>,
        link: &mut MakeLink<'_>,
    ) -> Result<()> {
        crate::extract_volumes_with_links(self, read, open, link)
    }
}

/// The first volume, then each later one taken from `later` only once the walk reaches it, so a
/// caller can hand volumes over as they arrive. RAR 5 volumes must follow on.
pub struct Arriving<'a> {
    pub first: &'a ParsedFile,
    pub later: &'a mut LaterVolumes<'a>,
}

impl Volumes for Arriving<'_> {
    fn walk(
        self,
        read: ArchiveReadOptions<'_>,
        open: &mut OpenOutput<'_>,
        link: &mut MakeLink<'_>,
    ) -> Result<()> {
        self.first
            .extract_arriving(self.later, read, open, Links::Emit(link))
    }
}

pub enum VolumeSet<'a> {
    Opened(&'a [ParsedFile]),
    Arriving(Arriving<'a>),
}

impl Volumes for VolumeSet<'_> {
    fn opened(&self) -> Option<&[ParsedFile]> {
        match self {
            Self::Opened(volumes) => Some(volumes),
            Self::Arriving(_) => None,
        }
    }

    fn walk(
        self,
        read: ArchiveReadOptions<'_>,
        open: &mut OpenOutput<'_>,
        link: &mut MakeLink<'_>,
    ) -> Result<()> {
        match self {
            Self::Opened(volumes) => volumes.walk(read, open, link),
            Self::Arriving(arriving) => arriving.walk(read, open, link),
        }
    }
}

/// Extracts a volume set in one pass, so solid history and split members decode once.
pub fn walk_volumes(
    set: impl Volumes,
    read: ArchiveReadOptions<'_>,
    open: &mut OpenMember<'_>,
    link: &mut MakeLink<'_>,
) -> Result<()> {
    let next = Cell::new(0);
    let mut open = |meta: &ExtractedEntryMeta| open(next.replace(next.get() + 1), meta);
    let mut link = |meta: &ExtractedEntryMeta, made: crate::ExtractedLink<'_>| {
        next.set(next.get() + 1);
        link(meta, made)
    };
    set.walk(read, &mut open, &mut link)
}

/// [`walk_volumes`] for the members in `selected`, as [`OpenMember`] counts them. The rest are
/// skipped, or decoded into a sink where solid history needs them. The walk stops
/// once the last chosen member verifies, without asking `later` for volumes past it.
pub fn walk_selected_volumes(
    set: VolumeSet<'_>,
    read: ArchiveReadOptions<'_>,
    selected: &HashSet<usize>,
    open: &mut OpenMember<'_>,
    link: &mut MakeLink<'_>,
) -> Result<()> {
    match set {
        VolumeSet::Opened(volumes) => {
            let (first, rest) = volumes
                .split_first()
                .ok_or(Error::InvalidHeader("volume set is empty"))?;
            let mut later = rest.iter().cloned().map(Ok);
            walk_selected(first, &mut later, read, selected, open, link)
        }
        VolumeSet::Arriving(Arriving { first, later }) => {
            walk_selected(first, later, read, selected, open, link)
        }
    }
}

fn walk_selected(
    first: &ParsedFile,
    volumes: &mut LaterVolumes<'_>,
    read: ArchiveReadOptions<'_>,
    selected: &HashSet<usize>,
    open: &mut OpenMember<'_>,
    link: &mut MakeLink<'_>,
) -> Result<()> {
    let Some(&last) = selected.iter().max() else {
        return Ok(());
    };
    let solid = first.is_solid();
    let emitting = Cell::new(false);
    let mut next = 0;
    let mut selector = |member: &crate::ArchiveMember| {
        let index = next;
        next += 1;
        let meta = &member.meta;
        let chosen = selected.contains(&index);
        emitting.set(chosen);
        if !chosen {
            // Solid history is read regardless.
            return Ok(if solid && !meta.is_directory && !meta.is_redirection {
                ExtractionDecision::Extract(Box::new(std::io::sink()))
            } else {
                ExtractionDecision::Skip
            });
        }
        if meta.is_redirection || crate::output_links::is_legacy_symlink_member(meta) {
            // The family makes it through `link` and never writes here.
            return Ok(ExtractionDecision::Extract(Box::new(std::io::sink())));
        }
        open(index, &crate::output_links::member_meta(member)).map(ExtractionDecision::Extract)
    };
    first.extract_volume_feed(
        volumes,
        read,
        &mut |_| unreachable!("the selector supplies every writer"),
        Links::EmitChosen(link, &emitting),
        Some(&mut selector),
        crate::volume_extract::VolumeInput::ArrivingUpTo(last + 1),
    )
}

/// A stretch of an opened volume set that is extracted in one call.
pub(crate) enum Segment {
    /// The members lying wholly inside one volume, as an archive of their own, from this one on.
    Whole(Box<ParsedFile>, Place),
    /// A member that continues into later volumes.
    Split(Place),
}

/// A set cut where members cross volumes, so the members between can decode as a single
/// archive's do. None leaves the set to one walk: one solid over several volumes, salvaged, or
/// limited in total output, which per-call budgets would reset, one whose split members don't
/// line up, which the walk reports, and one with no volume holding two whole members.
/// The fragments in `left_out` are passed over, and no order is asked of `after_gaps`.
pub(crate) fn segments<V: Borrow<ParsedFile>>(
    volumes: &[V],
    left_out: &[FragmentPlace],
    after_gaps: &[usize],
    read: &ArchiveReadOptions<'_>,
) -> Option<Vec<Segment>> {
    if read.salvage
        || read.max_total_output_bytes.is_some()
        || volumes.len() > 1 && volumes.iter().any(|volume| volume.borrow().is_solid())
        || crate::check_volume_set(volumes, after_gaps).is_err()
    {
        return None;
    }
    let mut segments = Vec::new();
    let mut continuing = false;
    let mut worthwhile = false;
    let mut members = 0;
    for (index, volume) in volumes.iter().map(Borrow::borrow).enumerate() {
        let is_read = |file: usize| {
            let place = FragmentPlace {
                volume: index,
                file,
            };
            !left_out.contains(&place)
        };
        let files = volume.member_refs().enumerate();
        let files: Vec<_> = files.filter(|(file, _)| is_read(*file)).collect();
        if files.is_empty() && !is_read(0) && !continuing {
            continue;
        }
        let last = files.len().checked_sub(1)?;
        let mut whole = 0;
        for (at, (_, member)) in files.iter().enumerate() {
            if member.is_split_before() != (continuing && at == 0)
                || (member.is_split_after() && at != last)
            {
                return None;
            }
            whole += usize::from(!member.is_split_before() && !member.is_split_after());
        }
        if whole > 0 {
            let first = Place::new(members, index, files[usize::from(continuing)].0);
            let archive = Box::new(without_split_members(volume));
            segments.push(Segment::Whole(archive, first));
            members += whole;
        }
        worthwhile |= whole > 1;
        let (file, member) = &files[last];
        let ends_split = member.is_split_after();
        if ends_split && !(continuing && last == 0) {
            segments.push(Segment::Split(Place::new(members, index, *file)));
            members += 1;
        }
        continuing = ends_split;
    }
    (!continuing && worthwhile).then_some(segments)
}

/// Reads the members in order: `whole` is given an archive of whole ones, and `split` the place
/// of one that goes on into later volumes.
pub(crate) fn read_segments<V: Borrow<ParsedFile>>(
    volumes: &[V],
    segments: Vec<Segment>,
    read: ArchiveReadOptions<'_>,
    mut whole: impl FnMut(&ParsedFile, ArchiveReadOptions<'_>) -> Result<()>,
    mut split: impl FnMut(ArchiveReadOptions<'_>, &Place) -> Result<()>,
) -> Result<()> {
    // One walk would know the password by what it opened in the volumes before.
    let proof = PasswordProof::default();
    let read = ArchiveReadOptions {
        password_proof: Some(&proof),
        ..read
    };
    for segment in segments {
        let (Segment::Whole(_, first) | Segment::Split(first)) = &segment;
        proof.seek(&read, read.member_errors.is_some(), |password| {
            let volume = volumes[first.volume].borrow();
            volume.drivers().password_fits(password, &read)
        });
        match &segment {
            Segment::Whole(archive, first) => {
                let handler = |member: &crate::ArchiveMember, error: &Error| {
                    let at = member.index();
                    let member = member.clone();
                    let member = member.at(first.index + at, first.volume, first.file + at);
                    let caller = read.member_errors.expect("installed only over a handler");
                    (caller.0)(&member, error)
                };
                read.volume_started(first.volume);
                let read = read
                    .tracked_from(first.index)
                    .wrapping_member_errors(&handler);
                whole(archive, read).map_err(|error| error.in_member_volume(first.volume))?;
            }
            Segment::Split(at) => split(read, at)?,
        }
    }
    Ok(())
}

fn without_split_members(volume: &ParsedFile) -> ParsedFile {
    let split = |before: bool, after: bool| before || after;
    let mut volume = volume.clone();
    match &mut volume {
        ParsedFile::Rar13(archive) => archive
            .entries
            .retain(|entry| !split(entry.is_split_before(), entry.is_split_after())),
        ParsedFile::Rar15To40(archive) => archive.blocks.retain(|block| {
            !matches!(block, crate::rar15_40::Block::File(file)
                if split(file.is_split_before(), file.is_split_after()))
        }),
        ParsedFile::Rar50Plus(archive) => archive.blocks.retain(|block| {
            !matches!(block, crate::rar50::Block::File(file)
                if split(file.is_split_before(), file.is_split_after()))
        }),
    }
    volume
}
