#[cfg(feature = "write")]
mod encoder;
#[cfg(feature = "write")]
pub(crate) use encoder::{
    coding_workspace, unpack20_encode_auto_with_options_and_progress, unpack20_encode_streamed,
};
#[cfg(feature = "write")]
pub use encoder::{
    unpack20_encode, unpack20_encode_auto, unpack20_encode_auto_with_options,
    unpack20_encode_with_options, EncodeOptions, Unpack20Encoder,
};
#[cfg(feature = "write")]
#[allow(deprecated)]
pub use encoder::{unpack20_encode_literals, unpack20_encode_literals_with_options};

#[cfg(test)]
mod bit_lookup_tests;
#[cfg(test)]
mod history_tests;
#[cfg(test)]
mod match_copy_tests;

use super::bit_reader::{self, fill_levels, BitFormat};
use super::lz_copy::{self, LITERAL_BURST};
use super::lz_slots::{
    LENGTH_BASES, LENGTH_BITS, LENGTH_COUNT, OFFSET_BASES, OFFSET_BITS, SHORT_BASES, SHORT_BITS,
};
use super::packed_window::DRAINED;
use super::workspace::{Allowance, Buffer};
use super::{Error, HeldBack, Result, RAR20_ENDED_EARLY};
use crate::crc32::Crc32;
use std::io::{Read, Write};

const MAIN_COUNT: usize = 298;
const OFFSET_COUNT: usize = 48;
const LEVEL_COUNT: usize = 19;
const TABLE_COUNT: usize = MAIN_COUNT + OFFSET_COUNT + LENGTH_COUNT;
const AUDIO_COUNT: usize = 257;
const MAX_CHANNELS: usize = 4;
const OLD_LEVEL_COUNT: usize = AUDIO_COUNT * MAX_CHANNELS;
const MAX_HISTORY: usize = 1024 * 1024;
// Maximum obsolete history retained between successful unlimited member reads.
const HISTORY_TRIM_BATCH: usize = 64 * 1024;
// Reader-based decoding writes and trims its history this often, so its
// memory does not grow with the member.
const STREAM_CHUNK: usize = 256 * 1024;
// The most history a streamed member holds: the window, up to a quarter
// window not yet trimmed, and the chunk being decoded.
const STREAM_HISTORY: usize = MAX_HISTORY + MAX_HISTORY / 4 + STREAM_CHUNK;

// The most bits that pad a stream: its last byte's, and up to a cipher block's.
const PADDING_BITS: usize = 7;
const ENCRYPTED_PADDING_BITS: usize = 127;

// RAR 7.12 and UnRAR 7.20 read an old offset never set as a distance past
// every adjustment and before the stream: a repeat of it zero-fills a match
// three bytes longer than its length slot says.
const UNSET_OLD_OFFSET: usize = usize::MAX;

pub fn unpack20_decode(input: &[u8], output_size: usize) -> Result<Vec<u8>> {
    let mut decoder = Unpack20::new();
    decoder.decode_member(input, output_size)
}

#[derive(Debug, Clone)]
pub struct Unpack20 {
    pub(crate) read_control: crate::read_control::ReadControl,
    state: Reader20State,
}
impl Clone for Reader20State {
    fn clone(&self) -> Self {
        self.try_clone().expect("unlimited legacy decoder copy")
    }
}
impl Unpack20 {
    pub fn new() -> Self {
        Self {
            read_control: crate::read_control::ReadControl::default(),
            state: Reader20State::with_allowance(&Allowance::default()),
        }
    }
    pub fn decode_member(&mut self, input: &[u8], output_size: usize) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        self.state
            .decode_member_owned(input, output_size)
            .map(Buffer::into_vec)
    }
    pub fn decode_member_to(
        &mut self,
        input: &[u8],
        output_size: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        self.state.read_control = self.read_control.clone();
        self.state.decode_member_to(input, output_size, out)
    }
    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        output_size: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        self.state.read_control = self.read_control.clone();
        self.state
            .decode_member_from_reader(input, output_size, out)
    }
}
#[cfg(all(test, feature = "write"))]
impl Reader20State {
    fn new() -> Self {
        Self::with_allowance(&Allowance::default())
    }
    fn decode_member(&mut self, input: &[u8], output_size: usize) -> Result<Vec<u8>> {
        self.decode_member_owned(input, output_size)
            .map(Buffer::into_vec)
    }
}
#[derive(Debug)]
pub(crate) struct Reader20State {
    pub(crate) read_control: crate::read_control::ReadControl,
    bits: BitReader,
    levels: [u8; OLD_LEVEL_COUNT],
    main: Huffman,
    offsets: BitwiseHuffman,
    lengths: BitwiseHuffman,
    audio_tables: [BitwiseHuffman; MAX_CHANNELS],
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    audio: [AudioState; MAX_CHANNELS],
    channel_delta: i32,
    old_offsets: [usize; 4],
    last_offset: usize,
    last_length: usize,
    pending_match: Option<(usize, usize, bool)>,
    in_block: bool,
    output: Buffer<u8>,
    base_offset: usize,
    /// Set for an encrypted member, whose packed data fills whole blocks.
    pub(crate) encrypted: bool,
    // Bit position to look for the padding at: where the window refills, then
    // the last bits of the packed data.
    watch_at: usize,
    // Where the member may end, if its declared size is wrong.
    tails: Buffer<Tail>,
    // Where the last chunk of output ended.
    end: usize,
}

/// What a step can change, kept where only padding may have been left.
#[derive(Debug, Clone, Copy)]
struct Tail {
    pos: usize,
    bit_pos: usize,
    in_block: bool,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    audio: [AudioState; MAX_CHANNELS],
    channel_delta: i32,
    old_offsets: [usize; 4],
    last_offset: usize,
    last_length: usize,
}

impl Reader20State {
    pub(crate) fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            read_control: crate::read_control::ReadControl::default(),
            bits: BitReader::with_allowance(allowance),
            levels: [0; OLD_LEVEL_COUNT],
            main: Huffman::with_allowance(allowance),
            offsets: BitwiseHuffman::with_allowance(allowance),
            lengths: BitwiseHuffman::with_allowance(allowance),
            audio_tables: std::array::from_fn(|_| BitwiseHuffman::with_allowance(allowance)),
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            audio: [AudioState::default(); MAX_CHANNELS],
            channel_delta: 0,
            old_offsets: [UNSET_OLD_OFFSET; 4],
            last_offset: 0,
            last_length: 0,
            pending_match: None,
            in_block: false,
            output: Buffer::new(allowance),
            base_offset: 0,
            encrypted: false,
            watch_at: 0,
            tails: Buffer::new(allowance),
            end: 0,
        }
    }

    pub(crate) fn try_clone(&self) -> Result<Self> {
        // A future match needs only the last window. Do not copy deferred
        // bytes into a checkpoint.
        let drain = self.output.len().saturating_sub(MAX_HISTORY);
        Ok(Self {
            read_control: self.read_control.clone(),
            bits: self.bits.try_clone()?,
            levels: self.levels,
            main: self.main.try_clone()?,
            offsets: self.offsets.try_clone()?,
            lengths: self.lengths.try_clone()?,
            audio_tables: [
                self.audio_tables[0].try_clone()?,
                self.audio_tables[1].try_clone()?,
                self.audio_tables[2].try_clone()?,
                self.audio_tables[3].try_clone()?,
            ],
            audio_block: self.audio_block,
            channels: self.channels,
            cur_channel: self.cur_channel,
            audio: self.audio,
            channel_delta: self.channel_delta,
            old_offsets: self.old_offsets,
            last_offset: self.last_offset,
            last_length: self.last_length,
            pending_match: self.pending_match,
            in_block: self.in_block,
            output: Buffer::copied(&self.output[drain..], &self.output.allowance())?,
            base_offset: self.base_offset + drain,
            encrypted: self.encrypted,
            watch_at: 0,
            tails: Buffer::copied(&self.tails, &self.output.allowance())?,
            end: self.end,
        })
    }
    pub fn decode_member_owned(&mut self, input: &[u8], output_size: usize) -> Result<Buffer<u8>> {
        let mut out = Buffer::new(&self.output.allowance());
        self.decode_member_to(input, output_size, &mut out)?;
        Ok(out)
    }

    pub fn decode_member_to(
        &mut self,
        mut input: &[u8],
        output_size: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        self.decode_member_from_reader(&mut input, output_size, out)
    }

    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        output_size: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        let result = self.decode_member_holding_back(input, output_size, out);
        self.keep(result.is_err(), out)?;
        result
    }

    /// Decodes a member, but for the bytes after the first of its
    /// [`ends`](HeldBack::ends).
    pub(crate) fn decode_member_holding_back(
        &mut self,
        input: &mut impl Read,
        output_size: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        self.read_control.check_codec()?;
        let control = self.read_control.clone();
        let input = &mut control.reader(input);
        let start = self.current_pos();
        let target = start
            .checked_add(output_size)
            .ok_or(Error::InvalidData("RAR 2.0 output size overflows"))?;
        let src: &mut dyn Read = input;
        self.bits = BitReader::streaming(&self.output.allowance());
        self.drop_tails();
        self.end = start;
        self.bits.top_up(src)?;
        if !self.in_block && self.bits.remaining_bytes_from_current() > 0 {
            self.read_tables().map_err(truncated)?;
            self.in_block = true;
        }
        let mut flushed = start;
        while self.current_pos() < target {
            let end = self.current_pos().saturating_add(STREAM_CHUNK).min(target);
            // A member that will fill the window gets its steady size at once,
            // rather than growing through copies that briefly hold both.
            let len = self.output.len();
            let next = end.saturating_sub(self.current_pos());
            let rest = target.saturating_sub(self.current_pos());
            let total = (len + rest).min(STREAM_HISTORY).max(len + next);
            self.output.reserve_up_to(total, STREAM_HISTORY)?;
            let result = self.decode_until(end, src).map_err(|error| match error {
                // Padding need not decode.
                Error::InvalidData(_) if self.tails.first().is_some_and(|t| t.pos > start) => {
                    RAR20_ENDED_EARLY
                }
                error => truncated(error),
            });
            self.end = self.current_pos().min(end);
            match result {
                // The packed data holds no more of this member. Write what it
                // did hold, for its CRC to say whether that is the whole file
                // and only the declared size is wrong.
                Ok(()) | Err(RAR20_ENDED_EARLY) => {
                    let held = self.tails.first().map_or(self.end, |tail| tail.pos);
                    out.write_all(self.raw_range(flushed, held))
                        .map_err(Error::from)?;
                    flushed = held;
                    result?;
                }
                Err(error) => {
                    self.drop_tails();
                    if self.read_control.salvage() {
                        // Salvage delivers what decoded before the failure.
                        out.write_all(self.raw_range(flushed, self.end))
                            .map_err(Error::from)?;
                    }
                    return Err(error);
                }
            }
            // Keep the window and drop the rest, a quarter window at a time
            // so the move is amortized.
            if flushed.saturating_sub(MAX_HISTORY) >= self.base_offset + MAX_HISTORY / 4 {
                self.trim_history(flushed, flushed);
            }
        }
        match self.read_last_tables(src) {
            // Padding need not decode.
            Err(Error::InvalidData(_)) if !self.tails.is_empty() => {}
            result => result?,
        }
        if self.tails.is_empty() {
            // New tables have dropped the ends.
            out.write_all(self.raw_range(flushed, self.end))
                .map_err(Error::from)?;
        }
        self.keep_overrun()?;
        self.finish_history();
        Ok(())
    }

    /// Refills the packed window, and once it holds the end of the data looks
    /// for the padding from there on.
    #[cold]
    fn watch(&mut self, src: &mut dyn Read) -> Result<()> {
        self.bits.top_up(src)?;
        self.watch_at = if self.bits.refill_at == DRAINED {
            self.note_tail(self.current_pos())?;
            (self.bits.input.len() * 8).saturating_sub(self.padding_bits())
        } else {
            self.bits.refill_at
        };
        Ok(())
    }

    fn padding_bits(&self) -> usize {
        if self.encrypted {
            ENCRYPTED_PADDING_BITS
        } else {
            PADDING_BITS
        }
    }

    /// Frees the ends, which an encrypted member may have over 100 of.
    fn drop_tails(&mut self) {
        if !self.tails.is_empty() {
            self.tails = Buffer::new(&self.output.allowance());
        }
    }

    /// Keeps the state, with the output ending at `pos`, if only padding may
    /// be left: the member may end there. An end the workspace has no room for
    /// is not offered.
    fn note_tail(&mut self, pos: usize) -> Result<()> {
        if self.bits.input.len() * 8 > self.bits.bit_pos + self.padding_bits() {
            return Ok(());
        }
        let noted = self.tails.try_push(Tail {
            pos,
            bit_pos: self.bits.bit_pos,
            in_block: self.in_block,
            audio_block: self.audio_block,
            channels: self.channels,
            cur_channel: self.cur_channel,
            audio: self.audio,
            channel_delta: self.channel_delta,
            old_offsets: self.old_offsets,
            last_offset: self.last_offset,
            last_length: self.last_length,
        });
        match noted {
            Err(Error::WorkspaceLimitExceeded(_)) => Ok(()),
            noted => noted,
        }
    }

    /// Looks for the padding among the literals of a burst that began at
    /// `bit_pos` and `pos`. They change nothing else a [`Tail`] keeps.
    #[cold]
    fn watch_burst(&mut self, bit_pos: usize, mut pos: usize) -> Result<()> {
        if self.bits.refill_at != DRAINED {
            return Ok(());
        }
        let end = std::mem::replace(&mut self.bits.bit_pos, bit_pos);
        while self.bits.bit_pos < end {
            self.note_tail(pos)?;
            self.main.decode(&mut self.bits)?;
            pos += 1;
        }
        Ok(())
    }

    // A final match's bytes past the declared size go to the window only.
    fn keep_overrun(&mut self) -> Result<()> {
        self.drain_pending_match(usize::MAX)
    }

    /// Decodes the rest of a failed member's packed data into the window
    /// only. RAR 2.0 has no end-of-file marker, so a member whose declared
    /// size is short of its stream would otherwise leave a solid successor
    /// starting from the middle of it.
    ///
    /// `fits` says whether the member's checksum matches if this many bytes
    /// with this CRC32 follow the declared ones. If it never does, the run-on
    /// is kept only if it ends cleanly, where only the zero bits that pad the
    /// last byte are left. Damage that has thrown the decoder out of step with
    /// the stream usually ends some other way, and then the declared size is
    /// the better guess at where the next member starts. A cipher block's
    /// zeros don't count: any stream ends cleanly in those.
    ///
    /// Returns whether the stream went on cleanly past the declared size.
    pub(crate) fn run_on(
        &mut self,
        input: &mut impl Read,
        fits: impl Fn(u32, u64) -> bool,
    ) -> bool {
        const RUN_ON_CHUNK: usize = 64 * 1024;
        let allowance = self.output.allowance();
        let bits = std::mem::replace(&mut self.bits, BitReader::with_allowance(&allowance));
        let saved = self.try_clone().ok();
        self.bits = bits;
        let control = self.read_control.clone();
        let src: &mut dyn Read = &mut control.reader(input);
        // The last match's bytes past the declared size are in the window.
        let declared_end = self.end;
        let overrun_end = self.current_pos();
        let mut crc = Crc32::new();
        let mut checked = declared_end;
        self.drop_tails();
        loop {
            let ended = self
                .decode_until(self.current_pos().saturating_add(RUN_ON_CHUNK), src)
                .is_err();
            let ready = self.tails.first().map_or(self.current_pos(), |t| t.pos);
            crc.update(self.raw_range(checked, ready));
            checked = ready;
            if ended {
                break;
            }
            if checked.saturating_sub(MAX_HISTORY) >= self.base_offset + MAX_HISTORY / 4 {
                self.trim_history(checked, checked);
            }
        }
        let fitting = self.tails.iter().position(|tail| {
            let mut crc = crc;
            crc.update(self.raw_range(checked, tail.pos));
            fits(crc.finish(), (tail.pos - declared_end) as u64)
        });
        let padded = || {
            self.tails
                .iter()
                .position(|tail| self.bits.ends_in_zeros(tail.bit_pos))
        };
        if let Some(end) = fitting.or_else(padded) {
            let went_on = fitting.is_some() || self.tails[end].pos > overrun_end;
            self.go_back(end);
            self.finish_history();
            return went_on;
        }
        self.drop_tails();
        match saved {
            Some(saved) => *self = saved,
            // Nothing of this member may reach the next one's output.
            None => {
                let _ = self.keep_overrun();
                self.finish_history();
            }
        }
        false
    }

    /// Goes back to end `index`.
    fn go_back(&mut self, index: usize) {
        let tail = self.tails[index];
        self.drop_tails();
        self.output.truncate(tail.pos - self.base_offset);
        self.pending_match = None;
        self.in_block = tail.in_block;
        self.audio_block = tail.audio_block;
        self.channels = tail.channels;
        self.cur_channel = tail.cur_channel;
        self.audio = tail.audio;
        self.channel_delta = tail.channel_delta;
        self.old_offsets = tail.old_offsets;
        self.last_offset = tail.last_offset;
        self.last_length = tail.last_length;
    }

    fn decode_until(&mut self, target: usize, src: &mut dyn Read) -> Result<()> {
        let mut poller = self.read_control.poller();
        while self.current_pos() < target {
            poller.check_codec(self.current_pos())?;
            self.drain_pending_match(target)?;
            if self.current_pos() >= target {
                break;
            }
            self.bits.top_up(src)?;
            if !self.in_block {
                self.read_tables()?;
                self.in_block = true;
            }
            // `top_up` may have moved the packed window.
            self.watch_at = 0;
            self.decode_lz(target, src)?;
        }
        Ok(())
    }

    fn read_tables(&mut self) -> Result<()> {
        let bit_field = self.bits.peek_bits(16)?;
        self.audio_block = bit_field & 0x8000 != 0;
        let keep_tables = bit_field & 0x4000 != 0;
        self.bits.read_bits(2)?;
        // Padding can read as the end of a block, and then as tables that
        // don't parse. An end before it still needs the old ones.
        if !keep_tables && self.tails.is_empty() {
            self.levels = [0; OLD_LEVEL_COUNT];
        }

        let table_size = if self.audio_block {
            self.channels = ((bit_field >> 12) as usize & 3) + 1;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            self.bits.read_bits(2)?;
            AUDIO_COUNT * self.channels
        } else {
            TABLE_COUNT
        };

        let level_lengths = Self::read_level_lengths(&mut self.bits)?;
        let level_decoder = BitwiseHuffman::with_lengths(&level_lengths, &self.output.allowance())?;
        let mut new_levels = [0u8; OLD_LEVEL_COUNT];
        let mut pos = 0usize;
        while pos < table_size {
            let symbol = level_decoder.decode(&mut self.bits)?;
            match symbol {
                0..=15 => {
                    let old = if keep_tables { self.levels[pos] } else { 0 };
                    new_levels[pos] = old.wrapping_add(symbol as u8) & 0x0f;
                    pos += 1;
                }
                16 => {
                    if pos == 0 {
                        return Err(Error::InvalidData("RAR 2.0 table repeat at start"));
                    }
                    let count = 3 + self.bits.read_bits(2)? as usize;
                    let value = new_levels[pos - 1];
                    fill_levels::<Rar20Bits>(&mut new_levels, &mut pos, count, value)?;
                }
                17 => {
                    let count = 3 + self.bits.read_bits(3)? as usize;
                    fill_levels::<Rar20Bits>(&mut new_levels, &mut pos, count, 0)?;
                }
                _ => {
                    // 18: the pre-table contains exactly 19 symbols.
                    let count = 11 + self.bits.read_bits(7)? as usize;
                    fill_levels::<Rar20Bits>(&mut new_levels, &mut pos, count, 0)?;
                }
            }
        }

        // An end keeps no tables, so it can't come before new ones.
        self.drop_tails();
        if !keep_tables {
            self.levels = [0; OLD_LEVEL_COUNT];
        }
        // A block replaces only the lengths it read, a run past the table
        // included. An LZ block between two audio blocks leaves the later
        // channels' lengths for the next block's deltas to build on.
        self.levels[..pos].copy_from_slice(&new_levels[..pos]);
        if self.audio_block {
            for channel in 0..self.channels {
                let start = channel * AUDIO_COUNT;
                self.audio_tables[channel] = BitwiseHuffman::with_lengths(
                    &self.levels[start..start + AUDIO_COUNT],
                    &self.output.allowance(),
                )?;
            }
        } else {
            self.main =
                Huffman::with_lengths(&self.levels[..MAIN_COUNT], &self.output.allowance())?;
            self.offsets = BitwiseHuffman::with_lengths(
                &self.levels[MAIN_COUNT..MAIN_COUNT + OFFSET_COUNT],
                &self.output.allowance(),
            )?;
            self.lengths = BitwiseHuffman::with_lengths(
                &self.levels[MAIN_COUNT + OFFSET_COUNT..TABLE_COUNT],
                &self.output.allowance(),
            )?;
        }
        Ok(())
    }

    fn read_level_lengths(bits: &mut BitReader) -> Result<[u8; LEVEL_COUNT]> {
        let mut lengths = [0u8; LEVEL_COUNT];
        for length in &mut lengths {
            *length = bits.read_bits(4)? as u8;
        }
        Ok(lengths)
    }

    fn decode_lz(&mut self, output_size: usize, src: &mut dyn Read) -> Result<()> {
        let mut poller = self.read_control.poller();
        let mut literals = [0u8; LITERAL_BURST];
        while self.current_pos() < output_size {
            poller.check_codec(self.current_pos())?;
            if self.bits.bit_pos >= self.watch_at {
                self.watch(src)?;
            }
            if self.audio_block {
                self.decode_audio_byte()?;
                if !self.in_block {
                    return Ok(());
                }
                continue;
            }
            let symbol = self.main.decode(&mut self.bits)?;
            match symbol {
                0..=255 => {
                    self.output.try_push(symbol as u8)?;
                    if !lz_copy::literal_follows(&self.main.state, &self.bits) {
                        continue;
                    }
                    let from = (self.bits.bit_pos, self.current_pos());
                    let room = output_size - from.1;
                    lz_copy::literal_burst(
                        &self.main.state,
                        &mut self.bits,
                        &mut literals,
                        room,
                        &mut self.output,
                    )?;
                    if self.bits.bit_pos > self.watch_at {
                        self.watch_burst(from.0, from.1)?;
                    }
                }
                256 => {
                    if self.last_length != 0 {
                        let length = self.last_length;
                        let offset = self.last_offset;
                        self.push_old_offset(offset);
                        self.copy_match(length, offset, output_size)?;
                    }
                }
                257..=260 => {
                    let index = symbol - 257;
                    let offset = self.old_offsets[index];
                    let length_slot = self.lengths.decode(&mut self.bits)?;
                    let mut length = LENGTH_BASES[length_slot] + 2;
                    if LENGTH_BITS[length_slot] != 0 {
                        length += self.bits.read_bits(LENGTH_BITS[length_slot])? as usize;
                    }
                    if offset >= 0x101 {
                        length += 1;
                    }
                    if offset >= 0x2000 {
                        length += 1;
                    }
                    if offset >= 0x40000 {
                        length += 1;
                    }
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = length;
                    self.copy_match(length, offset, output_size)?;
                }
                261..=268 => {
                    let index = symbol - 261;
                    let mut offset = SHORT_BASES[index] + 1;
                    offset += self.bits.read_bits(SHORT_BITS[index])? as usize;
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = 2;
                    self.copy_match(2, offset, output_size)?;
                }
                269 => {
                    self.in_block = false;
                    return Ok(());
                }
                _ => {
                    // 270..=297: the main table contains exactly 298 symbols.
                    let length_slot = symbol - 270;
                    let mut length = LENGTH_BASES[length_slot] + 3;
                    if LENGTH_BITS[length_slot] != 0 {
                        length += self.bits.read_bits(LENGTH_BITS[length_slot])? as usize;
                    }
                    let offset = self.read_offset()?;
                    if offset >= 0x2000 {
                        length += 1;
                    }
                    if offset >= 0x40000 {
                        length += 1;
                    }
                    self.push_old_offset(offset);
                    self.last_offset = offset;
                    self.last_length = length;
                    self.copy_match(length, offset, output_size)?;
                }
            }
        }
        Ok(())
    }

    fn decode_audio_byte(&mut self) -> Result<()> {
        let symbol = self.audio_tables[self.cur_channel].decode(&mut self.bits)?;
        if symbol == 256 {
            self.in_block = false;
            return Ok(());
        }
        let byte = self.decode_audio(symbol as u8);
        self.output.try_push(byte)?;
        self.cur_channel += 1;
        if self.cur_channel == self.channels {
            self.cur_channel = 0;
        }
        Ok(())
    }

    fn decode_audio(&mut self, delta: u8) -> u8 {
        let state = &mut self.audio[self.cur_channel];
        state.byte_count = state.byte_count.wrapping_add(1);
        state.d4 = state.d3;
        state.d3 = state.d2;
        state.d2 = state.last_delta - state.d1;
        state.d1 = state.last_delta;

        let predicted = 8 * state.last_char
            + state.k[0] * state.d1
            + state.k[1] * state.d2
            + state.k[2] * state.d3
            + state.k[3] * state.d4
            + state.k[4] * self.channel_delta;
        let predicted = (predicted >> 3) & 0xff;
        let byte = predicted.wrapping_sub(delta as i32) as u8;

        let d = (delta as i8 as i32) << 3;
        state.dif[0] = state.dif[0].wrapping_add(d.unsigned_abs());
        state.dif[1] = state.dif[1].wrapping_add((d - state.d1).unsigned_abs());
        state.dif[2] = state.dif[2].wrapping_add((d + state.d1).unsigned_abs());
        state.dif[3] = state.dif[3].wrapping_add((d - state.d2).unsigned_abs());
        state.dif[4] = state.dif[4].wrapping_add((d + state.d2).unsigned_abs());
        state.dif[5] = state.dif[5].wrapping_add((d - state.d3).unsigned_abs());
        state.dif[6] = state.dif[6].wrapping_add((d + state.d3).unsigned_abs());
        state.dif[7] = state.dif[7].wrapping_add((d - state.d4).unsigned_abs());
        state.dif[8] = state.dif[8].wrapping_add((d + state.d4).unsigned_abs());
        state.dif[9] = state.dif[9].wrapping_add((d - self.channel_delta).unsigned_abs());
        state.dif[10] = state.dif[10].wrapping_add((d + self.channel_delta).unsigned_abs());

        self.channel_delta = (byte.wrapping_sub(state.last_char as u8)) as i8 as i32;
        state.last_delta = self.channel_delta;
        state.last_char = byte as i32;

        if state.byte_count & 0x1f == 0 {
            let mut min_dif = state.dif[0];
            let mut num_min_dif = 0usize;
            state.dif[0] = 0;
            for index in 1..state.dif.len() {
                if state.dif[index] < min_dif {
                    min_dif = state.dif[index];
                    num_min_dif = index;
                }
                state.dif[index] = 0;
            }
            match num_min_dif {
                1 if state.k[0] >= -16 => state.k[0] -= 1,
                2 if state.k[0] < 16 => state.k[0] += 1,
                3 if state.k[1] >= -16 => state.k[1] -= 1,
                4 if state.k[1] < 16 => state.k[1] += 1,
                5 if state.k[2] >= -16 => state.k[2] -= 1,
                6 if state.k[2] < 16 => state.k[2] += 1,
                7 if state.k[3] >= -16 => state.k[3] -= 1,
                8 if state.k[3] < 16 => state.k[3] += 1,
                9 if state.k[4] >= -16 => state.k[4] -= 1,
                10 if state.k[4] < 16 => state.k[4] += 1,
                _ => {}
            }
        }

        byte
    }

    fn read_offset(&mut self) -> Result<usize> {
        let slot = self.offsets.decode(&mut self.bits)?;
        let mut offset = OFFSET_BASES[slot] + 1;
        if OFFSET_BITS[slot] != 0 {
            offset += self.bits.read_bits(OFFSET_BITS[slot])? as usize;
        }
        Ok(offset)
    }

    fn copy_match(&mut self, length: usize, offset: usize, output_size: usize) -> Result<()> {
        // A match reaching past the start of the stream writes zeroes rather
        // than failing. WinRAR never clears its window and guards the copy
        // with a first-wrap flag instead, so those bytes read as zero there,
        // and an archive that leans on it stays readable here. The decision
        // is taken once for the whole match, as it is there: a copy does not
        // start on zeroes and cross into real bytes partway, even when it
        // pauses at an output boundary and resumes later.
        let before_window = offset > self.current_pos();
        self.copy_match_with_window(length, offset, output_size, before_window)
    }

    fn copy_match_with_window(
        &mut self,
        length: usize,
        offset: usize,
        output_size: usize,
        before_window: bool,
    ) -> Result<()> {
        let now = length.min(output_size.saturating_sub(self.current_pos()));
        if now > 0 {
            if before_window {
                self.output.resize(self.output.len() + now, 0)?;
            } else {
                // Coded distances reach at most the window, which trimming
                // keeps.
                lz_copy::append_match(&mut self.output, offset, now)?;
            }
        }
        if now < length {
            self.pending_match = Some((length - now, offset, before_window));
        }
        Ok(())
    }

    fn drain_pending_match(&mut self, output_size: usize) -> Result<()> {
        let Some((length, offset, before_window)) = self.pending_match.take() else {
            return Ok(());
        };
        self.copy_match_with_window(length, offset, output_size, before_window)
    }

    fn read_last_tables(&mut self, src: &mut dyn Read) -> Result<()> {
        self.bits.top_up(src)?;
        if self.bits.remaining_bytes_from_current() < 5 {
            return Ok(());
        }
        let symbol_start = self.bits.bit_pos;
        if self.audio_block {
            if self.audio_tables[self.cur_channel].state.is_empty() {
                return Ok(());
            }
            if self.audio_tables[self.cur_channel].decode(&mut self.bits)? == 256 {
                return self.read_trailing_tables();
            }
        } else {
            if self.main.state.is_empty() {
                return Ok(());
            }
            if self.main.decode(&mut self.bits)? == 269 {
                return self.read_trailing_tables();
            }
        }
        // Left unread, for `run_on`.
        self.bits.bit_pos = symbol_start;
        Ok(())
    }

    // The trailing header only feeds the next member, so a cut one must not fail this one.
    fn read_trailing_tables(&mut self) -> Result<()> {
        match self.read_tables() {
            Ok(()) => {
                self.in_block = true;
                Ok(())
            }
            Err(Error::NeedMoreInput) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn push_old_offset(&mut self, offset: usize) {
        self.old_offsets[3] = self.old_offsets[2];
        self.old_offsets[2] = self.old_offsets[1];
        self.old_offsets[1] = self.old_offsets[0];
        self.old_offsets[0] = offset;
    }

    fn current_pos(&self) -> usize {
        self.base_offset + self.output.len()
    }

    /// The most output a member decoded next may declare: what the solid
    /// stream before it leaves of the position range.
    pub(crate) fn output_room(&self) -> usize {
        usize::MAX - self.current_pos()
    }

    fn raw_range(&self, start: usize, end: usize) -> &[u8] {
        // Callers take the range before trimming the completed member.
        let rel_start = start - self.base_offset;
        let rel_end = end - self.base_offset;
        &self.output[rel_start..rel_end]
    }

    fn finish_history(&mut self) {
        // Amortize window moves across small members using existing capacity.
        if self.output.len().saturating_sub(MAX_HISTORY) >= HISTORY_TRIM_BATCH {
            // The member may still go back to its first end.
            let first = self.tails.first().map(|tail| tail.pos);
            let current = first.unwrap_or(self.current_pos());
            self.trim_history(current, current);
        }
    }

    fn trim_history(&mut self, flushed_pos: usize, current_pos: usize) {
        let keep_from = current_pos.saturating_sub(MAX_HISTORY).min(flushed_pos);
        if keep_from <= self.base_offset {
            return;
        }
        let drain = keep_from - self.base_offset;
        self.output.discard_prefix(drain);
        self.base_offset = keep_from;
    }
}

impl HeldBack for Reader20State {
    fn ends(&self) -> usize {
        self.tails.len()
    }

    fn held_back(&self, end: Option<usize>) -> [&[u8]; 2] {
        let Some(first) = self.tails.first() else {
            return [&[]; 2];
        };
        let end = end.map_or(self.end, |end| self.tails[end].pos);
        [self.raw_range(first.pos, end), &[]]
    }

    fn end_at(&mut self, end: usize, out: &mut dyn Write) -> Result<()> {
        out.write_all(self.held_back(Some(end))[0])
            .map_err(Error::from)?;
        self.go_back(end);
        Ok(())
    }

    fn keep(&mut self, _ended_early: bool, out: &mut dyn Write) -> Result<()> {
        out.write_all(self.held_back(None)[0])
            .map_err(Error::from)?;
        self.drop_tails();
        Ok(())
    }
}

impl Default for Unpack20 {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AudioState {
    k: [i32; 5],
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    last_char: i32,
    byte_count: u32,
    dif: [u32; 11],
}

#[derive(Debug)]
struct Huffman<const LOOKUP: bool = true> {
    state: super::canonical::Huffman,
}

// Accelerate the large LZ alphabet. Keep metadata and audio bitwise to
// avoid lookup setup for small tables and extra work for one-bit audio codes.
type BitwiseHuffman = Huffman<false>;

impl<const LOOKUP: bool> Huffman<LOOKUP> {
    fn with_allowance(allowance: &Allowance) -> Self {
        Self {
            state: super::canonical::Huffman::with_allowance(allowance),
        }
    }
    fn with_lengths(lengths: &[u8], allowance: &Allowance) -> Result<Self> {
        let mut count = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(Error::InvalidData("RAR 2.0 Huffman length is too large"));
            }
            if len != 0 {
                count[len as usize] += 1;
            }
        }
        if count.iter().all(|&value| value == 0) {
            return Ok(Self::with_allowance(allowance));
        }
        validate_huffman_counts(&count)?;

        Ok(Self {
            state: if LOOKUP {
                super::canonical::Huffman::from_counts_with_lookup(lengths, count, allowance)?
            } else {
                super::canonical::Huffman::from_counts(lengths, count, allowance)?
            },
        })
    }
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            state: self.state.try_clone()?,
        })
    }
    #[inline]
    fn decode(&self, bits: &mut BitReader) -> Result<usize> {
        if !LOOKUP {
            return self.state.decode(
                || bits.read_bit().map(u16::from),
                "RAR 2.0 empty Huffman table",
                "RAR 2.0 invalid Huffman code",
            );
        }
        let (peek, available) = bits.peek15();
        let (symbol, len) = self.state.decode_peeked_checked(
            peek,
            available,
            "RAR 2.0 empty Huffman table",
            "RAR 2.0 invalid Huffman code",
        )?;
        bits.bit_pos += len;
        Ok(symbol)
    }
}

#[cfg(all(test, feature = "write"))]
impl<const LOOKUP: bool> Huffman<LOOKUP> {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        Self::with_lengths(lengths, &Allowance::default())
    }
}

fn validate_huffman_counts(count: &[u16; 16]) -> Result<()> {
    super::canonical::validate_counts(count, "RAR 2.0 oversubscribed Huffman table")
}

#[derive(Debug)]
struct Rar20Bits;

impl BitFormat for Rar20Bits {
    const TOO_WIDE: &'static str = "RAR 2.0 bit read is too wide";
    const TABLE_RUN_OVERFLOWS: &'static str = "RAR 2.0 table run overflows";
}

type BitReader = bit_reader::BitReader<Rar20Bits>;

impl BitReader {
    fn remaining_bytes_from_current(&self) -> usize {
        self.input.len().saturating_sub(self.bit_pos / 8)
    }

    /// Whether all the packed data holds from bit `at` on is the zero bits
    /// that pad its last byte.
    fn ends_in_zeros(&self, at: usize) -> bool {
        let left = (self.input.len() * 8).saturating_sub(at);
        left == 0 || left < 8 && self.input[self.input.len() - 1] << (8 - left) == 0
    }
}

fn truncated(error: Error) -> Error {
    match error {
        Error::NeedMoreInput => RAR20_ENDED_EARLY,
        error => error,
    }
}
