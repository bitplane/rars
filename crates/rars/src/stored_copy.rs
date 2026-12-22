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
    let piece_shift = Crc32Shift::new(PIECE as u64);
    let mut written = 0u64;
    run_pieces(
        len.div_ceil(PIECE),
        pieces_held,
        |index, spares| {
            let range = index * PIECE..len.min((index + 1) * PIECE);
            read_piece(span, range, spares)
        },
        |piece: Piece, spares| {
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
                spares.give(buffer);
            }
            Ok(())
        },
    )?;
    Ok(written)
}

/// Reads `count` pieces on the pool, at most `pieces_held` at once, and
/// hands each to `write` in order.
fn run_pieces<P: Send>(
    count: usize,
    pieces_held: usize,
    read: impl Fn(usize, &Spares) -> P + Sync,
    mut write: impl FnMut(P, &Spares) -> Result<(), CopyError>,
) -> Result<(), CopyError> {
    let pieces: Vec<usize> = (0..count).collect();
    let spares = Spares::default();
    let in_flight = Cell::new(0usize);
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
            |index| Ok(read(index, &spares)),
            |piece| write(piece, &spares),
        )?;
    }
    Ok(())
}

/// Piece buffers written out and ready for another read.
#[derive(Default)]
struct Spares(Mutex<Vec<Vec<u8>>>);

impl Spares {
    fn take(&self, len: usize) -> Vec<u8> {
        let mut buffer = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_default();
        buffer.resize(len, 0);
        buffer
    }

    fn give(&self, buffer: Vec<u8>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(buffer);
    }
}

fn read_piece(span: &Span<'_>, range: Range<usize>, spares: &Spares) -> Piece {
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
    let mut buffer = spares.take(PIECE);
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

/// A CBC cipher that can start at any block, given the ciphertext block before it.
#[cfg(feature = "encryption")]
pub(crate) trait CbcDecrypt: Sync {
    fn decrypt_from(&self, iv: [u8; BLOCK], blocks: &mut [u8]);
}

#[cfg(feature = "encryption")]
const BLOCK: usize = 16;

/// As [`copy_crc32`] for a member encrypted with a CBC block cipher, keeping
/// the first `limit` plaintext bytes and dropping the cipher padding after
/// them. Each piece is read, decrypted and checksummed on the pool, chained
/// from the ciphertext block in front of it. Ciphertext that ends short of a
/// block fails with `cut_block`, or without one is dropped, as salvage stops
/// a member wherever its volumes give out.
#[cfg(feature = "encryption")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_cbc_crc32(
    chain: &mut LazyChain<'_>,
    cipher: &dyn CbcDecrypt,
    iv: [u8; BLOCK],
    limit: u64,
    crc: &mut Crc32,
    writer: &mut dyn Write,
    allowance: &Allowance,
    cut_block: Option<impl FnOnce() -> std::io::Error>,
) -> Result<u64, CopyError> {
    let pieces_held = crate::parallel::default_window().saturating_mul(PIECES_PER_THREAD);
    let charge = output_pipeline::admit_with(limit, |_| {
        let mut charge = allowance.charge();
        Allowance::resize(
            &mut charge,
            pieces_held
                .saturating_mul(PIECE + BLOCK)
                .saturating_add(PIECE) as u64,
        )
        .ok()?;
        Some(charge)
    });
    let mut out = CbcOutput {
        cipher,
        iv,
        carry: [0; BLOCK],
        carried: 0,
        written: 0,
        limit,
        crc,
        writer,
    };
    let mut buffer = vec![0u8; if charge.is_some() { PIECE } else { 64 * 1024 }];
    while let Some(mut fragment) = chain.take_fragment().map_err(CopyError::Read)? {
        if charge.is_some() {
            if let Some(span) = fragment.span() {
                out.feed_span(&span, pieces_held, &mut buffer)?;
                continue;
            }
        }
        out.feed_reader(&mut fragment, &mut buffer)?;
    }
    match cut_block {
        Some(cut_block) if out.carried != 0 => Err(CopyError::Read(cut_block())),
        _ => Ok(out.written),
    }
}

/// The chain and any ciphertext short of a whole block, carried across fragments.
#[cfg(feature = "encryption")]
struct CbcOutput<'a> {
    cipher: &'a dyn CbcDecrypt,
    iv: [u8; BLOCK],
    carry: [u8; BLOCK],
    carried: usize,
    written: u64,
    limit: u64,
    crc: &'a mut Crc32,
    writer: &'a mut dyn Write,
}

#[cfg(feature = "encryption")]
impl CbcOutput<'_> {
    fn feed_reader(&mut self, reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), CopyError> {
        loop {
            let count = match reader.read(buffer) {
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                count => count.map_err(CopyError::Read)?,
            };
            if count == 0 {
                return Ok(());
            }
            self.feed(&mut buffer[..count])?;
        }
    }

    fn feed(&mut self, mut data: &mut [u8]) -> Result<(), CopyError> {
        if self.carried > 0 {
            let take = (BLOCK - self.carried).min(data.len());
            self.carry[self.carried..self.carried + take].copy_from_slice(&data[..take]);
            self.carried += take;
            data = &mut data[take..];
            if self.carried < BLOCK {
                return Ok(());
            }
            let mut block = self.carry;
            self.carried = 0;
            self.decrypt_and_emit(&mut block)?;
        }
        let whole = data.len() / BLOCK * BLOCK;
        let (blocks, rest) = data.split_at_mut(whole);
        if !blocks.is_empty() {
            self.decrypt_and_emit(blocks)?;
        }
        self.carry[..rest.len()].copy_from_slice(rest);
        self.carried = rest.len();
        Ok(())
    }

    fn decrypt_and_emit(&mut self, blocks: &mut [u8]) -> Result<(), CopyError> {
        let next = last_block(blocks);
        self.cipher.decrypt_from(self.iv, blocks);
        self.iv = next;
        let keep = kept_len(self.written, blocks.len(), self.limit);
        self.crc.update(&blocks[..keep]);
        self.emit(&blocks[..keep])
    }

    fn emit(&mut self, plain: &[u8]) -> Result<(), CopyError> {
        self.writer.write_all(plain).map_err(CopyError::Write)?;
        self.written += plain.len() as u64;
        Ok(())
    }

    /// Feeds the head that completes a carried block and the tail past the
    /// last whole block on this thread, and the whole blocks between on the pool.
    fn feed_span(
        &mut self,
        span: &Span<'_>,
        pieces_held: usize,
        buffer: &mut [u8],
    ) -> Result<(), CopyError> {
        let len = span.len();
        let head = if self.carried > 0 {
            (BLOCK - self.carried).min(len)
        } else {
            0
        };
        if head > 0 {
            read_exact_range(span, 0..head, &mut buffer[..head])?;
            self.feed(&mut buffer[..head])?;
        }
        let body = head..head + (len - head) / BLOCK * BLOCK;
        if !body.is_empty() {
            self.feed_pieces(span, body.clone(), pieces_held)?;
        }
        let tail = body.end..len;
        if !tail.is_empty() {
            let tail_len = tail.len();
            read_exact_range(span, tail, &mut buffer[..tail_len])?;
            self.feed(&mut buffer[..tail_len])?;
        }
        Ok(())
    }

    fn feed_pieces(
        &mut self,
        span: &Span<'_>,
        body: Range<usize>,
        pieces_held: usize,
    ) -> Result<(), CopyError> {
        debug_assert_eq!(self.carried, 0);
        let start = CbcStart {
            cipher: self.cipher,
            iv: self.iv,
            body: body.clone(),
            written: self.written,
            limit: self.limit,
        };
        let piece_shift = Crc32Shift::new(PIECE as u64);
        run_pieces(
            body.len().div_ceil(PIECE),
            pieces_held,
            |index, spares| start.decrypt_piece(span, index, spares),
            |piece: CbcPiece, spares| {
                let plain = &piece.buffer[BLOCK..BLOCK + piece.kept];
                self.emit(plain)?;
                if piece.kept == PIECE {
                    self.crc.append(&piece_shift, piece.crc);
                } else {
                    self.crc
                        .append(&Crc32Shift::new(piece.kept as u64), piece.crc);
                }
                self.iv = piece.last;
                if let Some(error) = piece.error {
                    return Err(CopyError::Read(error));
                }
                spares.give(piece.buffer);
                Ok(())
            },
        )
    }
}

/// What every piece of one span's whole blocks needs to decrypt on its own.
#[cfg(feature = "encryption")]
struct CbcStart<'a> {
    cipher: &'a dyn CbcDecrypt,
    iv: [u8; BLOCK],
    body: Range<usize>,
    written: u64,
    limit: u64,
}

#[cfg(feature = "encryption")]
struct CbcPiece {
    /// The block before the piece's ciphertext, then its plaintext.
    buffer: Vec<u8>,
    kept: usize,
    crc: u32,
    last: [u8; BLOCK],
    error: Option<std::io::Error>,
}

#[cfg(feature = "encryption")]
impl CbcStart<'_> {
    fn decrypt_piece(&self, span: &Span<'_>, index: usize, spares: &Spares) -> CbcPiece {
        let offset = index * PIECE;
        let range = self.body.start + offset..self.body.end.min(self.body.start + offset + PIECE);
        let len = range.len();
        let mut buffer = spares.take(BLOCK + PIECE);
        let prefix = if index == 0 { 0 } else { BLOCK };
        if index == 0 {
            buffer[..BLOCK].copy_from_slice(&self.iv);
        }
        let (filled, error) = read_range(
            span,
            range.start - prefix..range.end,
            &mut buffer[BLOCK - prefix..BLOCK + len],
        );
        // A failed read still yields the whole blocks before it, as a serial read would.
        let len = (filled.saturating_sub(prefix)) / BLOCK * BLOCK;
        let (iv, blocks) = buffer[..BLOCK + len].split_at_mut(BLOCK);
        let iv: [u8; BLOCK] = (&*iv).try_into().expect("one block");
        let last = if len == 0 { iv } else { last_block(blocks) };
        self.cipher.decrypt_from(iv, blocks);
        let kept = kept_len(self.written + offset as u64, len, self.limit);
        let crc = crate::crc32::crc32(&blocks[..kept]);
        CbcPiece {
            buffer,
            kept,
            crc,
            last,
            error,
        }
    }
}

#[cfg(feature = "encryption")]
fn last_block(blocks: &[u8]) -> [u8; BLOCK] {
    blocks[blocks.len() - BLOCK..]
        .try_into()
        .expect("whole blocks")
}

/// Bytes of `range` read into `out` before any failure, and the failure.
#[cfg(feature = "encryption")]
fn read_range(
    span: &Span<'_>,
    range: Range<usize>,
    out: &mut [u8],
) -> (usize, Option<std::io::Error>) {
    match span {
        Span::Bytes(bytes) => {
            out.copy_from_slice(&bytes[range]);
            (out.len(), None)
        }
        Span::Source(source, whole) => {
            let start = whole.start + range.start;
            match source.owned_range_reader(start..start + range.len()) {
                Ok(mut reader) => fill(&mut reader, out),
                Err(error) => (0, Some(std::io::Error::other(error))),
            }
        }
    }
}

#[cfg(feature = "encryption")]
fn read_exact_range(span: &Span<'_>, range: Range<usize>, out: &mut [u8]) -> Result<(), CopyError> {
    match read_range(span, range, out) {
        (_, Some(error)) => Err(CopyError::Read(error)),
        _ => Ok(()),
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

    #[cfg(feature = "encryption")]
    fn run_cbc(
        scratch: &crate::scratch::Scratch,
        parts: &[(Kind, Vec<u8>, usize)],
        limit: u64,
        threads: Option<usize>,
        salvage: bool,
    ) -> (Vec<u8>, Result<u64, String>, u32) {
        let _cap = crate::parallel::ThreadCap::set(threads);
        let mut walk = Fragments(fragments(scratch, parts));
        let first = walk.0.pop_front().unwrap();
        let mut chain = LazyChain::new(&mut walk, first);
        let cipher = crate::crypto::rar50::Rar50Cipher::new([7; 32], [9; 16]);
        let mut crc = Crc32::new();
        let mut out = Vec::new();
        let written = copy_cbc_crc32(
            &mut chain,
            &cipher,
            cipher.iv(),
            limit,
            &mut crc,
            &mut out,
            &Allowance::default(),
            (!salvage).then_some(|| std::io::Error::other("cut block")),
        )
        .map_err(|error| match error {
            CopyError::Read(error) => format!("read: {error}"),
            CopyError::Write(error) => format!("write: {error}"),
        });
        (out, written, crc.finish())
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn the_cbc_copy_charges_every_buffer_it_holds() {
        struct Used<'a>(&'a Allowance, u64);
        impl Write for Used<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.1 = self.1.max(self.0.used());
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        if !crate::parallel::may_spawn() {
            return;
        }
        let data = encrypted(&pattern(PIECE, 1));
        let cipher = crate::crypto::rar50::Rar50Cipher::new([7; 32], [9; 16]);
        let allowance = Allowance::limited(u64::MAX);
        let mut writer = Used(&allowance, 0);
        copy_cbc_crc32(
            &mut LazyChain::bytes(&data),
            &cipher,
            cipher.iv(),
            PIECE as u64,
            &mut Crc32::new(),
            &mut writer,
            &allowance,
            None::<fn() -> std::io::Error>,
        )
        .unwrap();
        let buffers = crate::parallel::default_window() * PIECES_PER_THREAD + 1;
        assert!(writer.1 >= (buffers * PIECE) as u64, "charged {}", writer.1);
        assert_eq!(allowance.used(), 0);
    }

    #[cfg(feature = "encryption")]
    fn encrypted(plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        crate::crypto::rar50::Rar50Cipher::new([7; 32], [9; 16])
            .encrypt_in_place(&mut data)
            .unwrap();
        data
    }

    /// Cuts `data` into parts of the given lengths, the last taking the rest.
    #[cfg(feature = "encryption")]
    fn cut(data: &[u8], kinds: Vec<Kind>, lens: &[usize]) -> Vec<(Kind, Vec<u8>, usize)> {
        let mut start = 0;
        kinds
            .into_iter()
            .enumerate()
            .map(|(index, kind)| {
                let end = lens.get(index).map_or(data.len(), |len| start + len);
                let part = data[start..end].to_vec();
                start = end;
                (kind, part, 0)
            })
            .collect()
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn cbc_pieces_decrypt_in_order_across_unaligned_fragments_at_any_thread_count() {
        let scratch = crate::scratch::case("cbc-copy-in-order");
        let plain = pattern((9 << 20) + 4096, 1);
        let cipher = encrypted(&plain);
        let parts = cut(
            &cipher,
            vec![
                Kind::File,
                Kind::File,
                Kind::Memory,
                Kind::File,
                Kind::Reader,
                Kind::File,
            ],
            &[(3 << 20) + 5, 7, (2 << 20) + 9, 0, (1 << 20) + 3],
        );
        let limit = plain.len() - 11;
        for threads in [Some(1), Some(2), None] {
            let (out, written, crc) = run_cbc(&scratch, &parts, limit as u64, threads, false);
            assert_eq!(written, Ok(limit as u64), "threads {threads:?}");
            assert!(out == plain[..limit], "threads {threads:?}");
            assert_eq!(crc, crc32(&plain[..limit]), "threads {threads:?}");
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn cbc_copy_refuses_a_partial_last_block() {
        let scratch = crate::scratch::case("cbc-copy-cut");
        let cipher = encrypted(&pattern(3 << 20, 2));
        let parts = cut(
            &cipher[..cipher.len() - 5],
            vec![Kind::File, Kind::File],
            &[(2 << 20) + 1],
        );
        for threads in [Some(1), Some(2), None] {
            let (_, written, _) = run_cbc(&scratch, &parts, u64::MAX, threads, false);
            assert_eq!(
                written,
                Err("read: cut block".into()),
                "threads {threads:?}"
            );
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn cbc_salvage_drops_a_partial_last_block_at_any_thread_count() {
        let scratch = crate::scratch::case("cbc-copy-salvage-cut");
        let plain = pattern(3 << 20, 4);
        let cipher = encrypted(&plain);
        let parts = cut(
            &cipher[..cipher.len() - 5],
            vec![Kind::File, Kind::File],
            &[(2 << 20) + 1],
        );
        let whole = plain.len() - 16;
        for threads in [Some(1), Some(2), None] {
            let (out, written, crc) = run_cbc(&scratch, &parts, u64::MAX, threads, true);
            assert_eq!(written, Ok(whole as u64), "threads {threads:?}");
            assert!(out == plain[..whole], "threads {threads:?}");
            assert_eq!(crc, crc32(&plain[..whole]), "threads {threads:?}");
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn cbc_short_fragment_writes_its_whole_blocks_then_fails_alike_at_any_thread_count() {
        let scratch = crate::scratch::case("cbc-copy-short");
        let plain = pattern(7 << 20, 3);
        let cipher = encrypted(&plain);
        let mut parts = cut(
            &cipher,
            vec![Kind::File, Kind::File, Kind::File],
            &[3 << 20, (3 << 20) + 99],
        );
        parts[1].2 = 1 << 20;
        let held = (6 << 20) + 96;
        let mut results = Vec::new();
        for threads in [Some(1), Some(2), None] {
            let (out, written, _) = run_cbc(&scratch, &parts, u64::MAX, threads, false);
            assert!(
                out == plain[..held],
                "threads {threads:?}: {} bytes",
                out.len()
            );
            assert!(
                matches!(&written, Err(error) if error.starts_with("read: archive volume ended")),
                "threads {threads:?}: {written:?}"
            );
            results.push(written);
        }
        assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    }
}
