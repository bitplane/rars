use crate::extraction_control::PasswordProof;
use crate::member::Place;
use crate::volume_extract::FragmentPlace;
use crate::{ArchiveReadOptions, Error, ParsedFile, Result};
use std::borrow::Borrow;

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
