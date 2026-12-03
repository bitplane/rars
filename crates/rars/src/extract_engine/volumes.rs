use crate::extraction_links::Links;
use crate::output_links::{MakeLink, OpenOutput};
use crate::{Archive, ArchiveReadOptions, Error, ExtractedEntryMeta, ExtractionDecision, Result};
use std::cell::Cell;
use std::collections::HashSet;
use std::io::Write;

pub type LaterVolumes<'a> = dyn Iterator<Item = Result<Archive>> + Send + 'a;

/// Opens member `index`'s output, counting the set's members from 0 in archive order.
pub type OpenMember<'a> = dyn FnMut(usize, &ExtractedEntryMeta) -> Result<Box<dyn Write>> + 'a;

/// A volume set [`walk_volumes`] reads: opened up front as `&[Archive]`, [`Arriving`], or
/// [`VolumeSet`] when which is only known at run time. A build links only the walks its callers
/// name.
pub trait Volumes {
    fn walk(
        self,
        read: ArchiveReadOptions<'_>,
        open: &mut OpenOutput<'_>,
        link: &mut MakeLink<'_>,
    ) -> Result<()>;
}

/// Every volume, in order from the first. Nothing more is waited for, so a salvaged set may end
/// early.
impl Volumes for &[Archive] {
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
    pub first: &'a Archive,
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
    Opened(&'a [Archive]),
    Arriving(Arriving<'a>),
}

impl Volumes for VolumeSet<'_> {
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

/// Members chosen by index, as [`OpenMember`] counts them, for [`walk_selected_volumes`].
#[derive(Debug, Clone)]
pub struct VolumeSelection<'a> {
    pub members: &'a HashSet<usize>,
    /// Unused: the walk ends where the last chosen member does.
    pub last_volume: Option<usize>,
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

/// [`walk_volumes`] for the members `select` chooses. The rest are skipped, or decoded into a sink
/// where solid history or a split member needs them. The walk stops once the last chosen member
/// verifies, without asking `later` for volumes past it.
pub fn walk_selected_volumes(
    set: VolumeSet<'_>,
    read: ArchiveReadOptions<'_>,
    select: &VolumeSelection<'_>,
    open: &mut OpenMember<'_>,
    link: &mut MakeLink<'_>,
) -> Result<()> {
    match set {
        VolumeSet::Opened(volumes) => {
            let (first, rest) = volumes
                .split_first()
                .ok_or(Error::InvalidHeader("volume set is empty"))?;
            let mut later = rest.iter().cloned().map(Ok);
            walk_selected(first, &mut later, read, select, open, link)
        }
        VolumeSet::Arriving(Arriving { first, later }) => {
            walk_selected(first, later, read, select, open, link)
        }
    }
}

fn walk_selected(
    first: &Archive,
    volumes: &mut LaterVolumes<'_>,
    read: ArchiveReadOptions<'_>,
    select: &VolumeSelection<'_>,
    open: &mut OpenMember<'_>,
    link: &mut MakeLink<'_>,
) -> Result<()> {
    let selected = select.members;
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
            // Solid history and a split member's later volumes are read regardless.
            let carried = (solid || meta.is_split_after) && !meta.is_directory;
            return Ok(if carried && !meta.is_redirection {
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
