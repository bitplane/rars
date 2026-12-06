use crate::codec::workspace::Allowance;
use crate::crc32::{Crc32, Crc32Shift};
use crate::source::Span;
use crate::volume_extract::LazyChain;
use std::cell::Cell;
use std::io::{ErrorKind, Read, Write};
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

use crate::output_pipeline::{self, PipeError};

#[derive(Debug)]
pub(crate) enum CopyError {
    Read(std::io::Error),
    Write(std::io::Error),
}

impl From<CopyError> for crate::Error {
    fn from(error: CopyError) -> Self {
        match error {
            CopyError::Read(error) | CopyError::Write(error) => error.into(),
        }
    }
}

/// Returns bytes written; a `padded` member's bytes past `size` are cipher padding, read but dropped.
pub(crate) fn copy<R, C>(
    reader: &mut R,
    size: u64,
    padded: bool,
    check: &mut C,
    writer: &mut dyn Write,
    allowance: &Allowance,
) -> Result<u64, CopyError>
where
    R: Read + Send,
    C: FnMut(&[u8]) + Send,
{
    let limit = if padded { size } else { u64::MAX };
    if let Some(_charge) = output_pipeline::admit(size, allowance) {
        return output_pipeline::run(|chunks| produce(reader, limit, chunks), check, writer)
            .map_err(|error| match error {
                PipeError::Produce(error) => CopyError::Read(error),
                PipeError::Write(error) => CopyError::Write(error),
            });
    }
    inline(reader, limit, check, writer)
}

/// A piece read and checksummed on its own. At most `PIECE * PIECES_PER_THREAD`
/// bytes per thread are held at once, and charged to the allowance.
const PIECE: usize = 1 << 20;
const PIECES_PER_THREAD: usize = 2;
/// Pieces handed to one fan-out; a fragment longer than this takes several.
const BATCH: usize = 1024;

/// As [`copy`] for an unencrypted member of `size` bytes checked by CRC32
/// alone, taking at most `limit` bytes. Fragments whose bytes other threads
/// can read are cut into pieces read and checksummed on the pool, and written
/// in order here.
pub(crate) fn copy_crc32(
    chain: &mut LazyChain<'_>,
    size: u64,
    limit: u64,
    crc: &mut Crc32,
    writer: &mut dyn Write,
    allowance: &Allowance,
) -> Result<u64, CopyError> {
    let pieces_held = crate::parallel::default_window().saturating_mul(PIECES_PER_THREAD);
    let charge = output_pipeline::admit_with(size.min(limit), |_| {
        let mut charge = allowance.charge();
        Allowance::resize(&mut charge, pieces_held.saturating_mul(PIECE) as u64).ok()?;
        Some(charge)
    });
    let Some(_charge) = charge else {
        return copy(
            &mut chain.take(limit),
            size.min(limit),
            false,
            &mut |chunk: &[u8]| crc.update(chunk),
            writer,
            allowance,
        );
    };
    let mut written = 0u64;
    while written < limit {
        let Some(mut fragment) = chain.take_fragment().map_err(CopyError::Read)? else {
            break;
        };
        let wanted = limit - written;
        written += match fragment.span() {
            Some(span) => copy_span(&span, wanted, pieces_held, crc, writer)?,
            None => inline(
                &mut (&mut fragment).take(wanted),
                u64::MAX,
                &mut |chunk: &[u8]| crc.update(chunk),
                writer,
            )?,
        };
    }
    Ok(written)
}

struct Piece {
    /// None when the span's own bytes can be written.
    bytes: Option<Vec<u8>>,
    range: Range<usize>,
    crc: u32,
    /// The read failed after `range`.
    error: Option<std::io::Error>,
}

fn copy_span(
    span: &Span<'_>,
    wanted: u64,
    pieces_held: usize,
    crc: &mut Crc32,
    writer: &mut dyn Write,
) -> Result<u64, CopyError> {
    let len = usize::try_from(wanted).map_or(span.len(), |wanted| wanted.min(span.len()));
    let pieces: Vec<usize> = (0..len.div_ceil(PIECE)).collect();
    let piece_shift = Crc32Shift::new(PIECE as u64);
    let spares = Mutex::new(Vec::new());
    let in_flight = Cell::new(0usize);
    let mut written = 0u64;
    for batch in pieces.chunks(BATCH) {
        crate::parallel::map_ordered(
            batch,
            crate::parallel::default_window(),
            |_, idle| {
                let admit = idle || in_flight.get() < pieces_held;
                in_flight.set(in_flight.get() + usize::from(admit));
                admit
            },
            |_| {},
            |_| in_flight.set(in_flight.get() - 1),
            |index| {
                let range = index * PIECE..len.min((index + 1) * PIECE);
                Ok(read_piece(span, range, &spares))
            },
            |piece: Piece| {
                let bytes = match &piece.bytes {
                    Some(bytes) => &bytes[..piece.range.len()],
                    None => match span {
                        Span::Bytes(bytes) => &bytes[piece.range.clone()],
                        Span::Source(..) => unreachable!("a source's pieces are read into buffers"),
                    },
                };
                writer.write_all(bytes).map_err(CopyError::Write)?;
                written += bytes.len() as u64;
                if let Some(error) = piece.error {
                    return Err(CopyError::Read(error));
                }
                if bytes.len() == PIECE {
                    crc.append(&piece_shift, piece.crc);
                } else {
                    crc.append(&Crc32Shift::new(bytes.len() as u64), piece.crc);
                }
                if let Some(buffer) = piece.bytes {
                    spares
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(buffer);
                }
                Ok(())
            },
        )?;
    }
    Ok(written)
}

fn read_piece(span: &Span<'_>, range: Range<usize>, spares: &Mutex<Vec<Vec<u8>>>) -> Piece {
    let source = match span {
        Span::Bytes(bytes) => {
            return Piece {
                bytes: None,
                crc: crate::crc32::crc32(&bytes[range.clone()]),
                range,
                error: None,
            }
        }
        Span::Source(source, whole) => (source, whole.start + range.start),
    };
    let (source, start) = source;
    let mut buffer = spares
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop()
        .unwrap_or_default();
    buffer.resize(PIECE, 0);
    let wanted = range.len();
    let (filled, error) = match source.owned_range_reader(start..start + wanted) {
        Ok(mut reader) => fill(&mut reader, &mut buffer[..wanted]),
        Err(error) => (0, Some(std::io::Error::other(error))),
    };
    Piece {
        crc: crate::crc32::crc32(&buffer[..filled]),
        bytes: Some(buffer),
        range: range.start..range.start + filled,
        error,
    }
}

/// Bytes read before any failure, and the failure.
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> (usize, Option<std::io::Error>) {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => return (filled, Some(crate::source::ended_early())),
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return (filled, Some(error)),
        }
    }
    (filled, None)
}

fn produce<R: Read>(
    reader: &mut R,
    limit: u64,
    chunks: &mut output_pipeline::Chunks<'_>,
) -> std::io::Result<u64> {
    let mut read = 0u64;
    let mut written = 0u64;
    loop {
        let count = match reader.read(chunks.space()?) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            count => count?,
        };
        if count == 0 {
            return Ok(written);
        }
        let kept = kept_len(read, count, limit);
        read = read.saturating_add(count as u64);
        written += kept as u64;
        chunks.commit(kept)?;
    }
}

fn inline<R: Read, C: FnMut(&[u8])>(
    reader: &mut R,
    limit: u64,
    check: &mut C,
    writer: &mut dyn Write,
) -> Result<u64, CopyError> {
    let mut buf = [0u8; 64 * 1024];
    let mut read = 0u64;
    let mut written = 0u64;
    loop {
        let count = match reader.read(&mut buf) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            count => count.map_err(CopyError::Read)?,
        };
        if count == 0 {
            return Ok(written);
        }
        let chunk = &buf[..kept_len(read, count, limit)];
        read = read.saturating_add(count as u64);
        written += chunk.len() as u64;
        if !chunk.is_empty() {
            check(chunk);
            writer.write_all(chunk).map_err(CopyError::Write)?;
        }
    }
}

fn kept_len(read: u64, count: usize, limit: u64) -> usize {
    usize::try_from(limit.saturating_sub(read)).map_or(count, |left| count.min(left))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::workspace::Allowance;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn copies_every_byte_in_order_and_checks_what_it_emits() {
        for len in [0, 1000, 3 << 20] {
            let data = pattern(len);
            let mut checked = Vec::new();
            let mut out = Vec::new();
            let written = copy(
                &mut data.as_slice(),
                len as u64,
                false,
                &mut |chunk: &[u8]| checked.extend_from_slice(chunk),
                &mut out,
                &Allowance::default(),
            )
            .unwrap();
            assert_eq!(written, len as u64);
            assert_eq!(out, data);
            assert_eq!(checked, data);
        }
    }

    #[test]
    fn only_padded_members_drop_bytes_past_their_size() {
        for (len, size) in [(1000, 900), ((3 << 20) + 16, 3 << 20)] {
            let data = pattern(len);
            for padded in [true, false] {
                let mut checked = Vec::new();
                let mut out = Vec::new();
                let written = copy(
                    &mut data.as_slice(),
                    size as u64,
                    padded,
                    &mut |chunk: &[u8]| checked.extend_from_slice(chunk),
                    &mut out,
                    &Allowance::default(),
                )
                .unwrap();
                let kept = if padded { size } else { len };
                assert_eq!(written, kept as u64);
                assert_eq!(out, data[..kept]);
                assert_eq!(checked, data[..kept]);
            }
        }
    }

    struct Tracing<'a> {
        data: &'a [u8],
        threads: Vec<std::thread::ThreadId>,
    }

    impl Read for Tracing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.threads.push(std::thread::current().id());
            self.data.read(buf)
        }
    }

    fn read_on_caller(len: usize, allowance: &Allowance) -> bool {
        let data = pattern(len);
        let mut reader = Tracing {
            data: &data,
            threads: Vec::new(),
        };
        let mut out = Vec::new();
        copy(
            &mut reader,
            len as u64,
            false,
            &mut |_: &[u8]| {},
            &mut out,
            allowance,
        )
        .unwrap();
        assert_eq!(out, data);
        let caller = std::thread::current().id();
        reader.threads.iter().all(|thread| *thread == caller)
    }

    #[test]
    fn small_members_and_refused_budgets_stay_on_the_caller() {
        assert!(read_on_caller(256 << 10, &Allowance::default()));
        assert!(read_on_caller(4 << 20, &Allowance::limited(1 << 20)));
    }

    #[test]
    fn a_thread_cap_of_one_keeps_large_members_on_the_caller() {
        let _cap = crate::parallel::ThreadCap::set(Some(1));
        assert!(read_on_caller(4 << 20, &Allowance::default()));
    }

    #[test]
    fn large_members_are_read_off_the_caller() {
        if crate::parallel::may_spawn() {
            assert!(!read_on_caller(4 << 20, &Allowance::default()));
            assert!(!read_on_caller(4 << 20, &Allowance::limited(64 << 20)));
        }
    }

    struct Endless<'a>(&'a std::sync::atomic::AtomicUsize);

    impl Read for Endless<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0
                .fetch_add(buf.len(), std::sync::atomic::Ordering::Relaxed);
            Ok(buf.len())
        }
    }

    pub(super) struct FailsAfter(pub(super) usize);

    impl Write for FailsAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0 < buf.len() {
                return Err(std::io::Error::other("disk full"));
            }
            self.0 -= buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_write_failure_stops_reading_the_member() {
        for (size, room) in [(64 << 10, 1000), (1 << 40, 5 << 20)] {
            let pulled = std::sync::atomic::AtomicUsize::new(0);
            let error = copy(
                &mut Endless(&pulled),
                size,
                false,
                &mut |_: &[u8]| {},
                &mut FailsAfter(room),
                &Allowance::default(),
            )
            .unwrap_err();
            assert!(matches!(error, CopyError::Write(error) if error.to_string() == "disk full"));
            assert!(pulled.into_inner() < 16 << 20);
        }
    }

    struct PanicsAfter(usize);

    impl Write for PanicsAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0 < buf.len() {
                // Lets the producer use up every buffer first.
                std::thread::sleep(std::time::Duration::from_millis(100));
                panic!("writer panicked");
            }
            self.0 -= buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_panicking_writer_unwinds_instead_of_hanging() {
        let pulled = std::sync::atomic::AtomicUsize::new(0);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            copy(
                &mut Endless(&pulled),
                1 << 40,
                false,
                &mut |_: &[u8]| {},
                &mut PanicsAfter(5 << 20),
                &Allowance::default(),
            )
        }));
        assert!(unwound.is_err());
        assert!(pulled.into_inner() < 16 << 20);
    }

    #[test]
    fn a_read_failure_follows_the_bytes_read_before_it() {
        for len in [1000, 3 << 20] {
            let data = pattern(len);
            let mut reader = data.as_slice().chain(Failing);
            let mut out = Vec::new();
            let error = copy(
                &mut reader,
                (len * 2) as u64,
                true,
                &mut |_: &[u8]| {},
                &mut out,
                &Allowance::default(),
            )
            .unwrap_err();
            assert!(matches!(error, CopyError::Read(error) if error.to_string() == "truncated"));
            assert_eq!(out, data);
        }
    }

    /// Interrupts every other read, as a signal arriving mid-read does.
    struct Interrupting<'a> {
        data: &'a [u8],
        interrupt: bool,
    }

    impl Read for Interrupting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(ErrorKind::Interrupted.into());
            }
            self.data.read(buf)
        }
    }

    #[test]
    fn interrupted_reads_are_retried() {
        for len in [1000, 3 << 20] {
            let data = pattern(len);
            let mut out = Vec::new();
            let written = copy(
                &mut Interrupting {
                    data: &data,
                    interrupt: false,
                },
                len as u64,
                false,
                &mut |_: &[u8]| {},
                &mut out,
                &Allowance::default(),
            )
            .unwrap();
            assert_eq!(written, len as u64);
            assert_eq!(out, data);
        }
    }

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("truncated"))
        }
    }
}

#[cfg(test)]
mod piece_tests {
    use super::*;
    use crate::codec::workspace::Allowance;
    use crate::crc32::{crc32, Crc32};
    use crate::source::{ArchiveSource, RangeReader};
    use crate::volume_extract::{FragmentWalk, LazyChain};
    use std::collections::VecDeque;

    fn pattern(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i + seed) * 131 % 251) as u8).collect()
    }

    struct Fragments(VecDeque<RangeReader<'static>>);

    impl FragmentWalk for Fragments {
        fn next_fragment(&mut self) -> crate::Result<Option<RangeReader<'static>>> {
            Ok(self.0.pop_front())
        }
    }

    enum Kind {
        File,
        Memory,
        Reader,
    }

    fn fragments(
        scratch: &crate::scratch::Scratch,
        parts: &[(Kind, Vec<u8>, usize)],
    ) -> VecDeque<RangeReader<'static>> {
        parts
            .iter()
            .enumerate()
            .map(|(index, (kind, data, claim))| {
                // A header before the data, as a volume has.
                let mut volume = pattern(100, index);
                volume.extend_from_slice(data);
                let range = 100..100 + data.len() + claim;
                let source = match kind {
                    Kind::File => {
                        let path = scratch.join(format!("part{index}.rar"));
                        std::fs::write(&path, &volume).unwrap();
                        ArchiveSource::file(&path)
                    }
                    Kind::Memory => ArchiveSource::Memory(volume.into()),
                    Kind::Reader => ArchiveSource::Reader(
                        crate::source::ReaderSource::new(std::io::Cursor::new(volume)).unwrap(),
                    ),
                };
                source.owned_range_reader(range).unwrap()
            })
            .collect()
    }

    fn run(
        scratch: &crate::scratch::Scratch,
        parts: &[(Kind, Vec<u8>, usize)],
        limit: u64,
        threads: Option<usize>,
    ) -> (Vec<u8>, Result<u64, String>, u32) {
        let _cap = crate::parallel::ThreadCap::set(threads);
        let mut walk = Fragments(fragments(scratch, parts));
        let first = walk.0.pop_front().unwrap();
        let mut chain = LazyChain::new(&mut walk, first);
        let mut crc = Crc32::new();
        let mut out = Vec::new();
        let written = copy_crc32(
            &mut chain,
            limit,
            limit,
            &mut crc,
            &mut out,
            &Allowance::default(),
        )
        .map_err(|error| match error {
            CopyError::Read(error) => format!("read: {error}"),
            CopyError::Write(error) => format!("write: {error}"),
        });
        (out, written, crc.finish())
    }

    #[test]
    fn pieces_join_in_order_at_any_thread_count() {
        let scratch = crate::scratch::case("wide-copy-in-order");
        let parts = [
            (Kind::File, pattern((5 << 20) + 12_345, 1), 0),
            (Kind::Memory, pattern(3 << 20, 2), 0),
            (Kind::Reader, pattern(1 << 20, 3), 0),
            (Kind::File, pattern(0, 4), 0),
            (Kind::File, pattern((2 << 20) + 1, 5), 0),
        ];
        let whole: Vec<u8> = parts.iter().flat_map(|(_, data, _)| data.clone()).collect();
        for threads in [Some(1), Some(2), None] {
            let (out, written, crc) = run(&scratch, &parts, u64::MAX, threads);
            assert_eq!(written, Ok(whole.len() as u64), "threads {threads:?}");
            assert!(out == whole, "threads {threads:?}");
            assert_eq!(crc, crc32(&whole), "threads {threads:?}");
        }
    }

    #[test]
    fn a_limit_stops_the_copy_mid_fragment() {
        let scratch = crate::scratch::case("wide-copy-limit");
        let parts = [
            (Kind::File, pattern(3 << 20, 1), 0),
            (Kind::File, pattern(4 << 20, 2), 0),
        ];
        let whole: Vec<u8> = parts.iter().flat_map(|(_, data, _)| data.clone()).collect();
        let limit = (5 << 20) + 7;
        for threads in [Some(1), Some(2), None] {
            let (out, written, crc) = run(&scratch, &parts, limit as u64, threads);
            assert_eq!(written, Ok(limit as u64), "threads {threads:?}");
            assert!(out == whole[..limit], "threads {threads:?}");
            assert_eq!(crc, crc32(&whole[..limit]), "threads {threads:?}");
        }
    }

    #[test]
    fn a_short_fragment_writes_what_it_holds_then_fails_alike_at_any_thread_count() {
        let scratch = crate::scratch::case("wide-copy-short");
        let parts = [
            (Kind::File, pattern(3 << 20, 1), 0),
            (Kind::File, pattern((4 << 20) + 99, 2), 1 << 20),
            (Kind::File, pattern(2 << 20, 3), 0),
        ];
        let held: Vec<u8> = parts[..2]
            .iter()
            .flat_map(|(_, data, _)| data.clone())
            .collect();
        let mut results = Vec::new();
        for threads in [Some(1), Some(2), None] {
            let (out, written, _) = run(&scratch, &parts, u64::MAX, threads);
            assert!(out == held, "threads {threads:?}");
            assert!(
                matches!(&written, Err(error) if error.starts_with("read: archive volume ended")),
                "threads {threads:?}: {written:?}"
            );
            results.push(written);
        }
        assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn a_write_failure_stops_the_copy() {
        let scratch = crate::scratch::case("wide-copy-write-failure");
        let parts = [(Kind::File, pattern(16 << 20, 1), 0)];
        let _cap = crate::parallel::ThreadCap::set(None);
        let mut walk = Fragments(fragments(&scratch, &parts));
        let first = walk.0.pop_front().unwrap();
        let mut chain = LazyChain::new(&mut walk, first);
        let error = copy_crc32(
            &mut chain,
            u64::MAX,
            u64::MAX,
            &mut Crc32::new(),
            &mut super::tests::FailsAfter(3 << 20),
            &Allowance::default(),
        )
        .unwrap_err();
        assert!(matches!(error, CopyError::Write(error) if error.to_string() == "disk full"));
    }
}
