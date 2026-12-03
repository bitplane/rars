use crate::extraction_links::Links;
use crate::output_links::{MakeLink, OpenOutput};
use crate::{Archive, ArchiveReadOptions, Error, ExtractedEntryMeta, Result};
use std::cell::Cell;
use std::collections::HashSet;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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
    /// How many volumes the last chosen member reaches into; without it, a first-volume member
    /// ends where a volume's first member stops continuing.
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

/// [`walk_volumes`] for the members `select` chooses: the rest decode into a sink, and the walk
/// stops once the last chosen member verifies, without asking `later` for volumes past it.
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
    let last = selected.iter().copied().max().unwrap_or_default();
    let finished = AtomicBool::new(false);
    let mut last_volume_seen = false;
    let mut pulled = 0;
    let mut volumes = std::iter::from_fn(|| {
        // Asking past the volume where the last chosen member ends means it has verified.
        if last_volume_seen {
            finished.store(true, Ordering::Relaxed);
            return None;
        }
        let volume = volumes.next()?;
        pulled += 1;
        last_volume_seen = match select.last_volume {
            Some(last_volume) => pulled >= last_volume,
            None => volume.as_ref().is_ok_and(|volume| {
                volume
                    .members()
                    .next()
                    .is_some_and(|member| !member.meta.is_split_after)
            }),
        };
        Some(volume)
    });
    // The last chosen member's output is flushed only once it has verified.
    let verified = Arc::new(AtomicBool::new(false));
    // The extractor calls `open` or `link` once per member, in archive order.
    let next = Cell::new(0);
    let advance = || {
        let index = next.replace(next.get() + 1);
        if index > last {
            // A later member is asked for only once the earlier ones verified.
            finished.store(true, Ordering::Relaxed);
            return Err(Error::InvalidArgument("selection is complete"));
        }
        Ok(index)
    };
    let result = first.extract_arriving(
        &mut volumes as &mut LaterVolumes<'_>,
        read,
        &mut |meta| {
            let index = advance()?;
            if !selected.contains(&index) {
                return Ok(Box::new(std::io::sink()));
            }
            let writer = open(index, meta)?;
            if index != last {
                Ok(writer)
            } else if meta.is_directory {
                // A directory has no data to verify, and its output is never flushed.
                verified.store(true, Ordering::Relaxed);
                Ok(writer)
            } else {
                Ok(Box::new(FlushedOnceVerified {
                    inner: writer,
                    verified: Arc::clone(&verified),
                }))
            }
        },
        Links::Emit(&mut |meta, made| {
            let index = advance()?;
            if selected.contains(&index) {
                link(meta, made)?;
                if index == last {
                    verified.store(true, Ordering::Relaxed);
                }
            }
            Ok(())
        }),
    );
    match result {
        _ if finished.load(Ordering::Relaxed) => Ok(()),
        // A later member's admission checks run before it opens, once the last chosen one verified.
        Err(_) if verified.load(Ordering::Relaxed) => Ok(()),
        result => result,
    }
}

/// The last chosen member's output, which the extractor flushes only after the member verified.
struct FlushedOnceVerified {
    inner: Box<dyn Write>,
    verified: Arc<AtomicBool>,
}

impl Write for FlushedOnceVerified {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()?;
        self.verified.store(true, Ordering::Relaxed);
        Ok(())
    }
}
