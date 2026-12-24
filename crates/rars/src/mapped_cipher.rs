use super::ranges::RangeSet;
use crate::crc32::crc32;
use std::io;
use std::ops::Range;

const BLOCK: u64 = 16;
// One ciphertext block kept per stride bounds how far a read back re-encrypts.
const CHECKPOINT: u64 = 1 << 20;
const CHUNK: u64 = 1 << 16;

/// Where an encrypted member's ciphertext and plaintext live, by offset in its packed data.
pub(super) trait CipherIo {
    /// Writes ciphertext into the journals.
    fn keep(&self, at: u64, bytes: &[u8]) -> io::Result<()>;
    fn read_kept(&self, at: u64, buffer: &mut [u8]) -> io::Result<()>;
    fn read_plain(&self, at: u64, buffer: &mut [u8]) -> io::Result<()>;
    fn write_plain(&self, at: u64, bytes: &[u8]) -> io::Result<()>;
}

/// Whether bytes given to [`MemberCipher::write`] are already in the journals.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    No,
    Yes,
}

pub(super) enum Keys {
    #[cfg(feature = "encryption")]
    Rar50(crate::crypto::rar50::Rar50Cipher),
    #[cfg(feature = "encryption")]
    Rar30(crate::crypto::rar30::Rar30Cipher),
}

impl Keys {
    fn decrypt(&self, iv: [u8; 16], blocks: &mut [u8]) {
        #[cfg(feature = "encryption")]
        {
            use crate::stored_copy::CbcDecrypt;
            match self {
                Self::Rar50(cipher) => cipher.decrypt_from(iv, blocks),
                Self::Rar30(cipher) => cipher.decrypt_from(iv, blocks),
            }
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (iv, blocks);
            match *self {}
        }
    }

    fn encrypt(&self, iv: [u8; 16], blocks: &mut [u8]) {
        #[cfg(feature = "encryption")]
        match self {
            Self::Rar50(cipher) => cipher.encrypt_from(iv, blocks),
            Self::Rar30(cipher) => cipher.encrypt_from(iv, blocks),
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (iv, blocks);
            match *self {}
        }
    }
}

/// Keeps the ciphertext of each write's edge blocks, which its neighbours decrypt from, and of one block per [`CHECKPOINT`], which the rest is rebuilt from.
pub(super) struct MemberCipher {
    keys: Option<Keys>,
    iv: [u8; 16],
    // Contents length; plaintext past it is cipher padding, and the block holding it is always kept.
    size: u64,
    kept: RangeSet,
    decrypted: RangeSet,
}

impl MemberCipher {
    /// `decrypted` is what its output already holds, from a run before a restart.
    pub(super) fn new(
        keys: Option<Keys>,
        iv: [u8; 16],
        size: u64,
        decrypted: &[Range<u64>],
    ) -> Self {
        let mut cipher = Self {
            keys,
            iv,
            size,
            kept: RangeSet::default(),
            decrypted: RangeSet::default(),
        };
        for range in decrypted {
            cipher.mark_decrypted(range.clone());
        }
        cipher
    }

    /// Notes that the output holds plaintext `range`, the whole blocks within it and the padding past its end.
    pub(super) fn mark_decrypted(&mut self, range: Range<u64>) {
        let end = if range.end >= self.size {
            self.size.next_multiple_of(BLOCK)
        } else {
            range.end / BLOCK * BLOCK
        };
        self.decrypted
            .insert(range.start.next_multiple_of(BLOCK)..end);
    }

    /// Notes that the journals hold ciphertext `range`.
    pub(super) fn mark_kept(&mut self, range: Range<u64>) {
        self.kept.insert(range);
    }

    pub(super) fn has_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// Differs between keys, so a restart can tell which one decrypted a range; `None` without one.
    pub(super) fn key_mark(&self) -> Option<u32> {
        let mut block = [0; BLOCK as usize];
        self.keys.as_ref()?.encrypt(self.iv, &mut block);
        Some(crc32(&block))
    }

    /// Takes ciphertext `bytes` at `at` and returns the block ranges it decrypted into the output.
    pub(super) fn write(
        &mut self,
        io: &dyn CipherIo,
        at: u64,
        bytes: &[u8],
        kept: Kept,
    ) -> io::Result<Vec<Range<u64>>> {
        let end = at + bytes.len() as u64;
        if at == end {
            return Ok(Vec::new());
        }
        if self.keys.is_none() {
            if kept == Kept::No {
                io.keep(at, bytes)?;
            }
            self.kept.insert(at..end);
            return Ok(Vec::new());
        }
        if kept == Kept::No {
            self.save_before_rewrite(io, at, end)?;
            for range in self.kept_ranges(at, end) {
                io.keep(range.start, slice(bytes, at, &range))?;
                self.kept.insert(range);
            }
        } else {
            self.kept.insert(at..end);
        }
        let mut fresh = Vec::new();
        let decrypted = self.decrypt_new(io, at, bytes, &mut fresh);
        if decrypted.is_err() {
            // The caller never hears of these, so they decrypt again when it writes again.
            for range in &fresh {
                self.decrypted.remove(range.clone());
            }
        }
        decrypted.map(|()| fresh)
    }

    // Decrypts what `bytes` at `at` completes, adding each block range to `fresh`.
    fn decrypt_new(
        &mut self,
        io: &dyn CipherIo,
        at: u64,
        bytes: &[u8],
        fresh: &mut Vec<Range<u64>>,
    ) -> io::Result<()> {
        let end = at + bytes.len() as u64;
        let first = at.next_multiple_of(BLOCK);
        let interior = first + BLOCK..end / BLOCK * BLOCK;
        if interior.start < interior.end && !self.decrypted.covers(interior.clone()) {
            let chain = block_of(slice(bytes, at, &(first..first + BLOCK)));
            let mut blocks = slice(bytes, at, &interior).to_vec();
            self.keys().decrypt(chain, &mut blocks);
            self.put(io, interior.start, &blocks)?;
            fresh.push(interior);
        }
        let last = end / BLOCK * BLOCK;
        let mut work = vec![
            at / BLOCK * BLOCK,
            first,
            last.saturating_sub(BLOCK),
            last,
            end.next_multiple_of(BLOCK),
        ];
        work.sort_unstable_by(|a, b| b.cmp(a));
        work.dedup();
        while let Some(block) = work.pop() {
            if self.decrypt_kept(io, block, at, bytes)? {
                fresh.push(block..block + BLOCK);
                if work.last() != Some(&(block + BLOCK)) {
                    work.push(block + BLOCK);
                }
            }
        }
        Ok(())
    }

    /// The ciphertext as received: kept bytes, rebuilt blocks, or zeros where nothing arrived.
    pub(super) fn read(&self, io: &dyn CipherIo, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let end = at + buffer.len() as u64;
        for (piece, kept) in self.kept.split(at..end) {
            let out = &mut buffer[(piece.start - at) as usize..(piece.end - at) as usize];
            if kept {
                io.read_kept(piece.start, out)?;
                continue;
            }
            let blocks = piece.start / BLOCK * BLOCK..piece.end.next_multiple_of(BLOCK);
            for (run, decrypted) in self.decrypted.split(blocks) {
                let from = run.start.max(piece.start);
                let to = run.end.min(piece.end);
                let out = &mut out[(from - piece.start) as usize..(to - piece.start) as usize];
                if decrypted && self.keys.is_some() {
                    let cipher = self.rebuild(io, run.clone())?;
                    out.copy_from_slice(
                        &cipher[(from - run.start) as usize..(to - run.start) as usize],
                    );
                } else {
                    out.fill(0);
                }
            }
        }
        Ok(())
    }

    fn keys(&self) -> &Keys {
        self.keys.as_ref().expect("only called with keys")
    }

    // Whatever was kept before is kept again, as the journals would otherwise give its old bytes.
    fn kept_ranges(&self, at: u64, end: u64) -> Vec<Range<u64>> {
        let first = at.next_multiple_of(BLOCK);
        let last = end / BLOCK * BLOCK;
        let mut ranges = RangeSet::default();
        ranges.insert(at..end.min(first + BLOCK));
        ranges.insert(at.max(last.saturating_sub(BLOCK))..end);
        let mut stride = (at / CHECKPOINT + 1) * CHECKPOINT;
        while stride <= end {
            if stride - BLOCK >= at {
                ranges.insert(stride - BLOCK..stride);
            }
            stride += CHECKPOINT;
        }
        for range in self.kept.overlapping(&(at..end)) {
            ranges.insert(range);
        }
        ranges.ranges()
    }

    // A write over decrypted blocks replaces part of its edge blocks and the chain of the one after, which must decrypt again.
    fn save_before_rewrite(&mut self, io: &dyn CipherIo, at: u64, end: u64) -> io::Result<()> {
        let touched = at / BLOCK * BLOCK..end.next_multiple_of(BLOCK) + BLOCK;
        if !self.decrypted.overlaps(&touched) {
            return Ok(());
        }
        let after = end.next_multiple_of(BLOCK);
        let head = at / BLOCK * BLOCK;
        let tail = end / BLOCK * BLOCK;
        let mut saves = Vec::new();
        for (block, keep) in [
            (after, after..after + BLOCK),
            (head, head..at),
            (tail, end..tail + BLOCK),
        ] {
            if keep.start < keep.end
                && !self.kept.covers(keep.clone())
                && self.decrypted.covers(block..block + BLOCK)
            {
                let cipher = self.rebuild(io, block..block + BLOCK)?;
                saves.push((keep.clone(), slice(&cipher, block, &keep).to_vec()));
            }
        }
        for (range, bytes) in saves {
            io.keep(range.start, &bytes)?;
            self.kept.insert(range);
        }
        self.decrypted.remove(touched);
        Ok(())
    }

    // Decrypts the block at `block` from kept ciphertext once it and its chain are known.
    fn decrypt_kept(
        &mut self,
        io: &dyn CipherIo,
        block: u64,
        at: u64,
        bytes: &[u8],
    ) -> io::Result<bool> {
        let range = block..block + BLOCK;
        if self.decrypted.covers(range.clone()) || !self.kept.covers(range.clone()) {
            return Ok(false);
        }
        let chain = if block == 0 {
            self.iv
        } else if self.kept.covers(block - BLOCK..block) {
            self.kept_block(io, block - BLOCK, at, bytes)?
        } else if self.decrypted.covers(block - BLOCK..block) {
            block_of(&self.rebuild(io, block - BLOCK..block)?)
        } else {
            return Ok(false);
        };
        let mut plain = self.kept_block(io, block, at, bytes)?;
        self.keys().decrypt(chain, &mut plain);
        self.put(io, block, &plain)?;
        Ok(true)
    }

    fn kept_block(
        &self,
        io: &dyn CipherIo,
        block: u64,
        at: u64,
        bytes: &[u8],
    ) -> io::Result<[u8; 16]> {
        let end = at + bytes.len() as u64;
        if at <= block && block + BLOCK <= end {
            return Ok(block_of(slice(bytes, at, &(block..block + BLOCK))));
        }
        let mut cipher = [0; 16];
        io.read_kept(block, &mut cipher)?;
        Ok(cipher)
    }

    fn put(&mut self, io: &dyn CipherIo, at: u64, plain: &[u8]) -> io::Result<()> {
        if at < self.size {
            let len = (self.size - at).min(plain.len() as u64) as usize;
            io.write_plain(at, &plain[..len])?;
        }
        self.decrypted.insert(at..at + plain.len() as u64);
        Ok(())
    }

    // The ciphertext of decrypted blocks `range`, encrypted forward from the nearest kept block before them.
    fn rebuild(&self, io: &dyn CipherIo, range: Range<u64>) -> io::Result<Vec<u8>> {
        let mut from = range.start;
        let mut chain = loop {
            if from == 0 {
                break self.iv;
            }
            if self.kept.covers(from - BLOCK..from) {
                let mut block = [0; 16];
                io.read_kept(from - BLOCK, &mut block)?;
                break block;
            }
            if !self.decrypted.covers(from - BLOCK..from) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no ciphertext to rebuild an encrypted member's blocks from",
                ));
            }
            from -= BLOCK;
        };
        let mut out = Vec::with_capacity((range.end - range.start) as usize);
        let mut pos = from;
        while pos < range.end {
            let stop = range.end.min(pos + CHUNK);
            let mut blocks = vec![0; (stop - pos) as usize];
            io.read_plain(pos, &mut blocks)?;
            self.keys().encrypt(chain, &mut blocks);
            chain = block_of(&blocks[blocks.len() - BLOCK as usize..]);
            if stop > range.start {
                let skip = range.start.saturating_sub(pos) as usize;
                out.extend_from_slice(&blocks[skip..]);
            }
            pos = stop;
        }
        Ok(out)
    }
}

fn slice<'b>(bytes: &'b [u8], at: u64, range: &Range<u64>) -> &'b [u8] {
    &bytes[(range.start - at) as usize..(range.end - at) as usize]
}

fn block_of(bytes: &[u8]) -> [u8; 16] {
    bytes.try_into().expect("a whole cipher block")
}
