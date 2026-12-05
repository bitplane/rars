use std::io::Read;

const DECRYPT_WINDOW: usize = 64 * 1024;

/// A member payload's cipher, as [`DecryptingReader`] drives it.
pub(crate) trait PayloadCipher {
    /// The unit the cipher decrypts in: 1 for a stream cipher.
    fn block_len(&self) -> usize;

    /// Decrypts `data`, a whole number of blocks, carrying on from the last call.
    fn decrypt(&mut self, data: &mut [u8]);

    /// The error for a payload that ends partway through a block.
    fn cut_block(&self) -> std::io::Error;
}

/// Decrypts a member's packed data as it is read.
///
/// The source is usually an unbuffered `File::take`, so every `read` here is a
/// syscall, and this reads a window rather than one cipher block at a time.
///
/// `window[pos..plain_end]` is decrypted and not yet handed out, and
/// `window[plain_end..filled]` is ciphertext short of a whole block.
pub(crate) struct DecryptingReader<R, C> {
    inner: R,
    cipher: C,
    window: [u8; DECRYPT_WINDOW],
    pos: usize,
    plain_end: usize,
    filled: usize,
    eof: bool,
    /// Salvaging a member whose volumes gave out: the cipher block cut at
    /// the gap ends the stream rather than failing the read.
    drop_cut_block: bool,
}

impl<R: Read, C: PayloadCipher> DecryptingReader<R, C> {
    pub(crate) fn with_cipher(inner: R, cipher: C) -> Self {
        Self {
            inner,
            cipher,
            window: [0; DECRYPT_WINDOW],
            pos: 0,
            plain_end: 0,
            filled: 0,
            eof: false,
            drop_cut_block: false,
        }
    }

    /// Ends the stream at a final partial cipher block instead of failing.
    /// Only for salvage, where the walk stops a member's data at a missing
    /// volume, wherever in a block that falls. The whole blocks before it
    /// still decrypt, and the member's own failure is still reported.
    pub(crate) fn dropping_cut_block(mut self, drop: bool) -> Self {
        self.drop_cut_block = drop;
        self
    }

    #[cfg(all(test, feature = "write"))]
    pub(crate) fn inner(&self) -> &R {
        &self.inner
    }

    /// Refills the window once everything decrypted has been handed out.
    /// Returns false at a clean end of stream.
    fn fill_window(&mut self) -> std::io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        self.window.copy_within(self.plain_end..self.filled, 0);
        self.filled -= self.plain_end;
        self.pos = 0;
        self.plain_end = 0;
        // Stops at one whole block, not a full window, so a source that
        // returns short reads is never waited on for more than is needed.
        // Bytes already read stay in the window if the source errors, so a
        // retry (read_to_end retries Interrupted) loses nothing.
        let block = self.cipher.block_len();
        while self.filled < block {
            let count = self.inner.read(&mut self.window[self.filled..])?;
            if count == 0 {
                if self.filled != 0 && !self.drop_cut_block {
                    return Err(self.cipher.cut_block());
                }
                self.filled = 0;
                self.eof = true;
                return Ok(false);
            }
            self.filled += count;
        }
        let whole = self.filled / block * block;
        self.cipher.decrypt(&mut self.window[..whole]);
        self.plain_end = whole;
        Ok(true)
    }
}

impl<R: Read, C: PayloadCipher> Read for DecryptingReader<R, C> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.plain_end && !self.fill_window()? {
            return Ok(0);
        }
        let count = out.len().min(self.plain_end - self.pos);
        out[..count].copy_from_slice(&self.window[self.pos..self.pos + count]);
        self.pos += count;
        Ok(count)
    }
}
