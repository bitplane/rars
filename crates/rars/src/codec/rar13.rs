#[cfg(feature = "write")]
mod encoder;
#[cfg(feature = "write")]
pub use encoder::{
    find_long_lz, unpack15_encode, unpack15_encode_with_options, EncodeOptions, LongLz,
    Unpack15Encoder,
};
#[cfg(feature = "write")]
pub(crate) use encoder::{unpack15_encode_with_options_and_progress, ENCODER_WORKSPACE};

#[cfg(all(test, feature = "write"))]
mod streaming_tests;

use super::packed_window::DRAINED;
use super::workspace::{Allowance, Boxed, Buffer};
use super::{Error, HeldBack, Result, RAR15_ENDED_EARLY};
use crate::crc32::Crc32;
use std::io::{Read, Write};

const DEC_L1: &[u16] = &[
    0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
];
const POS_L1: &[u16] = &[0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32];
const DEC_L2: &[u16] = &[
    0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
];
const POS_L2: &[u16] = &[0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36];
const DEC_HF0: &[u16] = &[
    0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
];
const POS_HF0: &[u16] = &[0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33];
const DEC_HF1: &[u16] = &[
    0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
];
const POS_HF1: &[u16] = &[0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127];
const DEC_HF2: &[u16] = &[
    0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
];
const POS_HF2: &[u16] = &[0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0];
const DEC_HF3: &[u16] = &[0x0800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff];
const POS_HF3: &[u16] = &[0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0];
const DEC_HF4: &[u16] = &[0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff];
const POS_HF4: &[u16] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0];

const WINDOW_SIZE: usize = 0x10000;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
/// Decoded output is handed on once this much is pending. One step writes
/// at most a few hundred bytes, so the pending bytes never wrap onto
/// themselves in the 64 KiB window.
const FLUSH_PENDING_AT: usize = 0x8000;
/// The most bits a member's stream is followed by. RAR 1.54 leaves noise in
/// them, and a whole byte of it after a stream that fills its last one.
const PADDING_BITS: usize = 8;
/// A step reads at least one bit, so one may start before each padding bit
/// and one after them all.
const MAX_ENDS: usize = PADDING_BITS + 1;
/// The most the steps that start in the padding write: 267 bytes each.
const PADDING_OUTPUT: usize = PADDING_BITS * 267;

const SHORT_LEN1: [u8; 16] = [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR1: [u8; 15] = [
    0x00, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
];
const SHORT_LEN2: [u8; 16] = [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR2: [u8; 15] = [
    0x00, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
];

pub fn unpack15_decode(input: &[u8], output_size: usize) -> Result<Vec<u8>> {
    let mut decoder = Unpack15::new();
    decoder.decode_member(input, output_size, false)
}

#[derive(Clone)]
pub struct Unpack15 {
    pub(crate) read_control: crate::read_control::ReadControl,
    state: Reader15State,
}
impl Clone for Reader15State {
    fn clone(&self) -> Self {
        self.try_clone().expect("unlimited legacy decoder copy")
    }
}
impl Unpack15 {
    pub fn new() -> Self {
        Self {
            read_control: crate::read_control::ReadControl::default(),
            state: Reader15State::with_allowance(&Allowance::default())
                .expect("unlimited legacy decoder"),
        }
    }
    pub fn decode_member(&mut self, input: &[u8], target: usize, solid: bool) -> Result<Vec<u8>> {
        self.state.read_control = self.read_control.clone();
        self.state
            .decode_member(input, target, solid)
            .map(Buffer::into_vec)
    }
    pub fn decode_member_to(
        &mut self,
        input: &[u8],
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        self.state.read_control = self.read_control.clone();
        self.state.decode_member_to(input, target, solid, out)
    }
    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        self.state.read_control = self.read_control.clone();
        self.state
            .decode_member_from_reader(input, target, solid, out)
    }
}
#[cfg(all(test, feature = "write"))]
impl Reader15State {
    fn new() -> Self {
        Self::with_allowance(&Allowance::default()).unwrap()
    }
}
pub(crate) struct Reader15State {
    pub(crate) read_control: crate::read_control::ReadControl,
    bits: ReaderBits,
    target: usize,
    output_written: usize,
    // Where the last step began, to drop a step that ran past the end of a
    // member the file is cut through.
    step_start: usize,
    /// Set for a member the file ends partway through, under salvage.
    pub(crate) input_cut: bool,
    window: Buffer<u8>,
    unp_ptr: usize,
    // Decoded bytes still to be handed to the caller's writer: the last
    // `pending` bytes written to the window from `pending_start`.
    pending_start: usize,
    pending: usize,
    prev_ptr: usize,
    first_win_done: bool,
    // State names follow RAR13_FORMAT_SPECIFICATION.md §6 so the codec state
    // lines up directly with the documented Unpack15 tables and traces.
    ch_set: [u16; 256],
    ch_set_a: [u16; 256],
    ch_set_b: [u16; 256],
    ch_set_c: [u16; 256],
    n_to_pl: [u8; 256],
    n_to_pl_b: [u8; 256],
    n_to_pl_c: [u8; 256],
    avr_plc: u32,
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    max_dist3: u32,
    nhfb: u32,
    nlzb: u32,
    num_huf: u32,
    buf60: u32,
    st_mode: bool,
    l_count: u32,
    flag_buf: u32,
    flags_cnt: i32,
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    // Bit position to look for the padding at: where the packed window
    // refills, then the last bits of the packed data.
    watch_at: usize,
    // Where the member may end, if its declared size is wrong.
    tail: Option<Boxed<Tail>>,
    #[cfg(all(test, feature = "write"))]
    token_stats: DecodeTokenStats,
}

/// The state as the first step that may only have read padding began. Later
/// ends are reached by taking the steps up to them again.
struct Tail {
    // Its window holds only the bytes those steps overwrite.
    state: Reader15State,
    // The output and the packed bits before each step from there on.
    ends: [(usize, usize); MAX_ENDS],
    len: usize,
}

impl Tail {
    fn ends(&self) -> &[(usize, usize)] {
        &self.ends[..self.len]
    }
}

#[cfg(all(test, feature = "write"))]
#[derive(Clone, Copy, Default)]
struct DecodeTokenStats {
    st_matches: u64,
    short_matches: u64,
}

impl Reader15State {
    /// A decoder ready to read either a fresh member or a solid continuation.
    ///
    /// It starts reset because a first member carrying the solid flag skips the
    /// reset, and would decode against zeroed tables.
    pub(crate) fn with_allowance(allowance: &Allowance) -> Result<Self> {
        let mut decoder = Self {
            read_control: crate::read_control::ReadControl::default(),
            bits: ReaderBits::with_allowance(&[], allowance)?,
            target: 0,
            output_written: 0,
            step_start: 0,
            input_cut: false,
            window: Buffer::filled(WINDOW_SIZE, 0, allowance)?,
            unp_ptr: 0,
            pending_start: 0,
            pending: 0,
            prev_ptr: 0,
            first_win_done: false,
            ch_set: [0; 256],
            ch_set_a: [0; 256],
            ch_set_b: [0; 256],
            ch_set_c: [0; 256],
            n_to_pl: [0; 256],
            n_to_pl_b: [0; 256],
            n_to_pl_c: [0; 256],
            avr_plc: 0,
            avr_plc_b: 0,
            avr_ln1: 0,
            avr_ln2: 0,
            avr_ln3: 0,
            max_dist3: 0,
            nhfb: 0,
            nlzb: 0,
            num_huf: 0,
            buf60: 0,
            st_mode: false,
            l_count: 0,
            flag_buf: 0,
            flags_cnt: 0,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            watch_at: 0,
            tail: None,
            #[cfg(all(test, feature = "write"))]
            token_stats: DecodeTokenStats::default(),
        };
        decoder.reset_non_solid();
        Ok(decoder)
    }

    pub(crate) fn try_clone(&self) -> Result<Self> {
        let window = Buffer::copied(&self.window, &self.window.allowance())?;
        Ok(self.clone_around(window, self.bits.try_clone()?))
    }

    fn clone_around(&self, window: Buffer<u8>, bits: ReaderBits) -> Self {
        Self {
            read_control: self.read_control.clone(),
            bits,
            target: self.target,
            output_written: self.output_written,
            step_start: self.step_start,
            input_cut: self.input_cut,
            window,
            unp_ptr: self.unp_ptr,
            // A copy is only ever resumed after the original's output was
            // flushed, so it starts with nothing pending.
            pending_start: self.unp_ptr,
            pending: 0,
            prev_ptr: self.prev_ptr,
            first_win_done: self.first_win_done,
            ch_set: self.ch_set,
            ch_set_a: self.ch_set_a,
            ch_set_b: self.ch_set_b,
            ch_set_c: self.ch_set_c,
            n_to_pl: self.n_to_pl,
            n_to_pl_b: self.n_to_pl_b,
            n_to_pl_c: self.n_to_pl_c,
            avr_plc: self.avr_plc,
            avr_plc_b: self.avr_plc_b,
            avr_ln1: self.avr_ln1,
            avr_ln2: self.avr_ln2,
            avr_ln3: self.avr_ln3,
            max_dist3: self.max_dist3,
            nhfb: self.nhfb,
            nlzb: self.nlzb,
            num_huf: self.num_huf,
            buf60: self.buf60,
            st_mode: self.st_mode,
            l_count: self.l_count,
            flag_buf: self.flag_buf,
            flags_cnt: self.flags_cnt,
            old_dist: self.old_dist,
            old_dist_ptr: self.old_dist_ptr,
            last_dist: self.last_dist,
            last_length: self.last_length,
            watch_at: self.watch_at,
            tail: None,
            #[cfg(all(test, feature = "write"))]
            token_stats: self.token_stats,
        }
    }
    pub fn decode_member(
        &mut self,
        input: &[u8],
        target: usize,
        solid: bool,
    ) -> Result<Buffer<u8>> {
        self.read_control.check_codec()?;
        let mut output = Buffer::with_capacity(target, &self.window.allowance())?;
        self.decode_member_to(input, target, solid, &mut output)?;
        Ok(output)
    }

    pub fn decode_member_to(
        &mut self,
        mut input: &[u8],
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        self.decode_member_from_reader(&mut input, target, solid, out)
    }

    pub fn decode_member_from_reader(
        &mut self,
        input: &mut impl Read,
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        let result = self.decode_member_holding_back(input, target, solid, out);
        self.keep(result.is_err(), out)?;
        result
    }

    /// Decodes a member, but for the bytes after the first of its
    /// [`ends`](HeldBack::ends).
    pub(crate) fn decode_member_holding_back(
        &mut self,
        input: &mut impl Read,
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        let result = self.decode_chunks(input, target, solid, out);
        if !matches!(result, Ok(()) | Err(RAR15_ENDED_EARLY)) {
            self.tail = None;
            self.pending = 0;
        }
        result
    }

    fn decode_chunks(
        &mut self,
        input: &mut impl Read,
        target: usize,
        solid: bool,
        out: &mut impl Write,
    ) -> Result<()> {
        self.read_control.check_codec()?;
        let control = self.read_control.clone();
        let input = &mut control.reader(input);
        const OUTPUT_CHUNK: usize = 64 * 1024;

        self.init_member(target, solid);
        self.bits = ReaderBits::streaming(&self.window.allowance());
        // Read even for an empty member, so a failing source still surfaces.
        self.bits.top_up(input)?;

        let allowance = self.window.allowance();
        let mut chunk = Buffer::new(&allowance);
        while self.output_written < self.target {
            let chunk_target = self
                .output_written
                .saturating_add(OUTPUT_CHUNK)
                .min(self.target);
            let capacity = chunk_target - self.output_written;
            if chunk.capacity() < capacity {
                // Release the previous charge before admitting its replacement.
                drop(chunk);
                chunk = Buffer::with_capacity(capacity, &allowance)?;
            }
            let chunk_start = self.output_written;
            if let Err(error) = self.decode_loop_until(chunk_target, &mut chunk, input) {
                if error == RAR15_ENDED_EARLY {
                    // The packed data holds no more of this member. Write
                    // what it did hold, for its CRC to say whether that is
                    // the whole file and only the declared size is wrong.
                    if self.tail.is_none() && self.input_cut && self.bits.read_past_end() {
                        // The last step ran on past the bytes there are.
                        chunk.truncate(self.step_start.saturating_sub(chunk_start));
                    }
                    out.write_all(&chunk).map_err(Error::from)?;
                } else if self.read_control.salvage() {
                    // Salvage delivers what decoded before the failure.
                    chunk.truncate(chunk_target - chunk_start);
                    out.write_all(&chunk).map_err(Error::from)?;
                }
                return Err(error);
            }
            out.write_all(&chunk).map_err(Error::from)?;
            chunk.clear();
        }
        Ok(())
    }

    /// A copy of the state without its packed input, and with only the window's
    /// next `ahead` bytes to be written.
    fn checkpoint(&self, ahead: usize) -> Result<Self> {
        let allowance = self.window.allowance();
        let at = self.unp_ptr & WINDOW_MASK;
        let first = ahead.min(WINDOW_SIZE - at);
        let mut window = Buffer::with_capacity(ahead, &allowance)?;
        window.extend_from_slice(&self.window[at..at + first])?;
        window.extend_from_slice(&self.window[..ahead - first])?;
        Ok(self.clone_around(window, ReaderBits::streaming(&allowance)))
    }

    /// Goes back to a [`checkpoint`](Self::checkpoint), since which no more
    /// than the bytes it holds were written.
    fn restore(&mut self, mut saved: Self) {
        let at = saved.unp_ptr & WINDOW_MASK;
        let first = saved.window.len().min(WINDOW_SIZE - at);
        let (ahead, wrapped) = saved.window.split_at(first);
        self.window[at..at + first].copy_from_slice(ahead);
        self.window[..wrapped.len()].copy_from_slice(wrapped);
        std::mem::swap(&mut saved.window, &mut self.window);
        std::mem::swap(&mut saved.bits, &mut self.bits);
        *self = saved;
    }

    /// Refills the packed window, and once it holds the end of the data looks
    /// for the padding from there on.
    #[cold]
    fn watch(&mut self, src: &mut dyn Read) -> Result<()> {
        // Bits past the end read as zeros, so the window is topped up well
        // before a read runs short.
        self.bits.top_up(src)?;
        if self.bits.refill_at != DRAINED {
            self.watch_at = self.bits.refill_at;
            return Ok(());
        }
        let end = self.bits.input.len() * 8;
        self.watch_at = end.saturating_sub(PADDING_BITS);
        if (self.watch_at..=end).contains(&self.bits.bit_pos) {
            self.note_end()?;
        }
        // A step may finish in the zeros past the end, but not start in them:
        // that would decode bytes the packed data does not hold, and leave a
        // solid successor out of step.
        if self.bits.bit_pos >= end {
            return Err(RAR15_ENDED_EARLY);
        }
        Ok(())
    }

    /// Keeps this place as one where the member may end. One the workspace
    /// has no room for is not offered.
    fn note_end(&mut self) -> Result<()> {
        if self.tail.is_none() {
            let allowance = self.window.allowance();
            let tail = Boxed::try_new(
                || {
                    Ok::<_, Error>(Tail {
                        state: self.checkpoint(PADDING_OUTPUT)?,
                        ends: [(0, 0); MAX_ENDS],
                        len: 0,
                    })
                },
                &allowance,
            );
            self.tail = match tail {
                Ok(tail) => Some(tail),
                Err(Error::WorkspaceLimitExceeded(_)) => return Ok(()),
                Err(error) => return Err(error),
            };
        }
        let end = (self.output_written, self.bits.bit_pos);
        if let Some(tail) = self.tail.as_deref_mut() {
            tail.ends[tail.len] = end;
            tail.len += 1;
        }
        Ok(())
    }

    /// The first end with nothing but zeros after it.
    fn zero_padded_end(&self) -> Option<usize> {
        let ends = self.tail.as_ref()?.ends();
        ends.iter().position(|&(_, at)| self.bits.ends_in_zeros(at))
    }

    /// Goes back to end `index`.
    fn go_back(&mut self, index: usize) -> Result<()> {
        let Some(tail) = self.tail.take() else {
            return Ok(());
        };
        let tail = tail.into_inner();
        self.restore(tail.state);
        self.bits.bit_pos = tail.ends[0].1;
        for _ in 0..index {
            self.decode_step()?;
        }
        self.pending = 0;
        Ok(())
    }

    /// Decodes the rest of a failed member's packed data into the window
    /// only. RAR 1.5 has no end-of-file marker, so a member whose declared
    /// size is short of its stream would otherwise leave a solid successor
    /// starting from the middle of it.
    ///
    /// `fits` says whether the member's checksum matches if this many bytes
    /// with this CRC32 follow the declared ones. If it never does, the run-on
    /// is kept only if it ends cleanly, where only the zero bits that pad the
    /// last byte are left. Damage that has thrown the decoder out of step with
    /// the stream usually ends some other way, and then the declared size is
    /// the better guess at where the next member starts.
    ///
    /// Returns whether the stream went on cleanly past the declared size.
    pub(crate) fn run_on(
        &mut self,
        input: &mut impl Read,
        fits: impl Fn(u32, u64) -> bool,
    ) -> bool {
        self.tail = None;
        let allowance = self.window.allowance();
        let saved = Boxed::try_new(|| self.checkpoint(WINDOW_SIZE), &allowance).ok();
        // The last step's bytes past the declared size went to the window.
        let overrun = if self.output_written == 0 {
            0
        } else {
            (self.unp_ptr.wrapping_sub(self.prev_ptr) & WINDOW_MASK)
                - (self.output_written - self.step_start)
        };
        self.pending = overrun;
        self.pending_start = self.unp_ptr.wrapping_sub(overrun) & WINDOW_MASK;
        self.output_written = overrun;
        self.target = usize::MAX;

        let control = self.read_control.clone();
        let mut crc = CrcSink(Crc32::new());
        let ended = self.decode_loop_until(usize::MAX, &mut crc, &mut control.reader(input));
        let end = match ended {
            Err(RAR15_ENDED_EARLY) => self.end_of_run_on(overrun, crc.0, fits),
            _ => None,
        };
        let went_on = match end {
            Some((Some(end), went_on)) => self.go_back(end).is_ok() && went_on,
            Some((None, went_on)) => went_on,
            None => {
                if let Some(saved) = saved {
                    self.restore(saved.into_inner());
                }
                false
            }
        };
        self.pending = 0;
        self.tail = None;
        went_on
    }

    /// Where a run-on that began with `overrun` bytes ended, none being after
    /// all that decoded, and whether that is past the declared size. `crc` is
    /// of the bytes not held back.
    fn end_of_run_on(
        &self,
        overrun: usize,
        crc: Crc32,
        fits: impl Fn(u32, u64) -> bool,
    ) -> Option<(Option<usize>, bool)> {
        let len = |end: Option<usize>| match (end, &self.tail) {
            (Some(end), Some(tail)) => tail.ends[end].0,
            _ => self.output_written,
        };
        let matches = |&end: &Option<usize>| {
            let mut crc = crc;
            for run in self.held_back(end) {
                crc.update(run);
            }
            fits(crc.finish(), len(end) as u64)
        };
        (0..self.ends())
            .map(Some)
            .chain([None])
            .find(matches)
            .map(|end| (end, true))
            .or_else(|| {
                let end = self.zero_padded_end().map(Some)?;
                Some((end, len(end) > overrun))
            })
    }

    fn init_member(&mut self, target: usize, solid: bool) {
        self.target = target;
        self.output_written = 0;
        self.flags_cnt = -2;
        self.flag_buf = 0;
        self.st_mode = false;
        self.l_count = 0;
        self.step_start = 0;
        self.pending = 0;
        self.watch_at = 0;
        self.tail = None;

        if !solid {
            self.reset_non_solid();
        }
    }

    fn decode_loop_until(
        &mut self,
        target: usize,
        out: &mut impl Write,
        src: &mut dyn Read,
    ) -> Result<()> {
        let result = self.decode_steps_until(target, out, src);
        // The caller truncates `out` by `output_written` after a failure, so
        // everything decoded must have reached it by then.
        let flushed = self.flush_output(out);
        result.and(flushed)
    }

    fn decode_steps_until(
        &mut self,
        target: usize,
        out: &mut impl Write,
        src: &mut dyn Read,
    ) -> Result<()> {
        let mut poller = self.read_control.poller();
        while self.output_written < target {
            poller.check_codec(self.output_written)?;
            if self.bits.bit_pos >= self.watch_at {
                self.watch(src)?;
            }
            self.step_start = self.output_written;
            self.decode_step()?;
            if self.pending >= FLUSH_PENDING_AT {
                self.flush_output(out)?;
            }
        }
        if self.output_written == self.target && self.bits.read_past_end() {
            // The declared size was reached only by decoding zeros past the
            // end of the packed data.
            return Err(RAR15_ENDED_EARLY);
        }
        Ok(())
    }

    fn decode_step(&mut self) -> Result<()> {
        if self.flags_cnt == -2 {
            self.get_flags_buf()?;
            self.flags_cnt = 8;
        }

        self.unp_ptr &= 0xffff;
        self.first_win_done |= self.prev_ptr > self.unp_ptr;
        self.prev_ptr = self.unp_ptr;

        if self.st_mode {
            return self.huff_decode();
        }

        self.flags_cnt -= 1;
        if self.flags_cnt < 0 {
            self.get_flags_buf()?;
            self.flags_cnt = 7;
        }

        if self.flag_buf & 0x80 != 0 {
            self.flag_buf = (self.flag_buf << 1) & 0xff;
            if self.nlzb > self.nhfb {
                self.long_lz()
            } else {
                self.huff_decode()
            }
        } else {
            self.flag_buf = (self.flag_buf << 1) & 0xff;
            self.flags_cnt -= 1;
            if self.flags_cnt < 0 {
                self.get_flags_buf()?;
                self.flags_cnt = 7;
            }
            if self.flag_buf & 0x80 != 0 {
                self.flag_buf = (self.flag_buf << 1) & 0xff;
                if self.nlzb > self.nhfb {
                    self.huff_decode()
                } else {
                    self.long_lz()
                }
            } else {
                self.flag_buf = (self.flag_buf << 1) & 0xff;
                self.short_lz()
            }
        }
    }

    fn reset_non_solid(&mut self) {
        self.window.fill(0);
        self.unp_ptr = 0;
        self.prev_ptr = 0;
        self.first_win_done = false;
        self.avr_plc_b = 0;
        self.avr_ln1 = 0;
        self.avr_ln2 = 0;
        self.avr_ln3 = 0;
        self.num_huf = 0;
        self.buf60 = 0;
        self.avr_plc = 0x3500;
        self.max_dist3 = 0x2001;
        self.nhfb = 0x80;
        self.nlzb = 0x80;
        self.old_dist = [u32::MAX; 4];
        self.old_dist_ptr = 0;
        self.last_dist = u32::MAX;
        self.last_length = 0;
        self.init_huff();
    }

    fn short_lz(&mut self) -> Result<()> {
        self.num_huf = 0;
        let mut bit_field = self.bits.get_bits();
        if self.l_count == 2 {
            self.bits.add_bits(1);
            if bit_field >= 0x8000 {
                self.copy_string(self.last_dist, self.last_length)?;
                return Ok(());
            }
            bit_field = (bit_field << 1) & 0xffff;
            self.l_count = 0;
        }

        let bit_byte = (bit_field >> 8) as u8;
        let mut length = 0usize;
        // Both prefix tables cover every byte in either Buf60 state.
        // The exhaustive table test verifies that a matching entry always exists.
        if self.avr_ln1 < 37 {
            loop {
                let short_len = self.short_len1(length);
                let mask = (!(0xffu16 >> short_len)) as u8;
                if ((bit_byte ^ SHORT_XOR1[length]) & mask) == 0 {
                    break;
                }
                length += 1;
            }
            self.bits.add_bits(self.short_len1(length) as usize);
        } else {
            loop {
                let short_len = self.short_len2(length);
                let mask = (!(0xffu16 >> short_len)) as u8;
                if ((bit_byte ^ SHORT_XOR2[length]) & mask) == 0 {
                    break;
                }
                length += 1;
            }
            self.bits.add_bits(self.short_len2(length) as usize);
        }

        let mut length = length as u32;
        if length >= 9 {
            if length == 9 {
                self.l_count += 1;
                self.copy_string(self.last_dist, self.last_length)?;
                return Ok(());
            }
            if length == 14 {
                self.l_count = 0;
                length = self.decode_num(self.bits.get_bits(), 3, DEC_L2, POS_L2) + 5;
                let distance = (self.bits.get_bits() >> 1) | 0x8000;
                self.bits.add_bits(15);
                self.last_length = length;
                self.last_dist = distance;
                #[cfg(all(test, feature = "write"))]
                {
                    self.token_stats.short_matches += 1;
                }
                self.copy_string(distance, length)?;
                return Ok(());
            }

            self.l_count = 0;
            let save_length = length;
            let distance =
                self.old_dist[(self.old_dist_ptr.wrapping_sub((length - 9) as usize)) & 3];
            length = self.decode_num(self.bits.get_bits(), 2, DEC_L1, POS_L1) + 2;
            if length == 0x101 && save_length == 10 {
                self.buf60 ^= 1;
                return Ok(());
            }
            if distance > 256 {
                length += 1;
            }
            if distance >= self.max_dist3 {
                length += 1;
            }

            self.remember_match(distance, length);
            self.copy_string(distance, length)?;
            return Ok(());
        }

        self.l_count = 0;
        self.avr_ln1 += length;
        self.avr_ln1 -= self.avr_ln1 >> 4;

        let distance_place =
            (self.decode_num(self.bits.get_bits(), 5, DEC_HF2, POS_HF2) & 0xff) as usize;
        let mut distance = self.ch_set_a[distance_place] as u32;
        if distance_place > 0 {
            let last_distance = self.ch_set_a[distance_place - 1];
            self.ch_set_a[distance_place] = last_distance;
            self.ch_set_a[distance_place - 1] = distance as u16;
        }
        length += 2;
        distance += 1;
        self.remember_match(distance, length);
        #[cfg(all(test, feature = "write"))]
        {
            self.token_stats.short_matches += 1;
        }
        self.copy_string(distance, length)
    }

    fn long_lz(&mut self) -> Result<()> {
        self.num_huf = 0;
        self.nlzb += 16;
        if self.nlzb > 0xff {
            self.nlzb = 0x90;
            self.nhfb >>= 1;
        }
        let old_avr2 = self.avr_ln2;

        let bit_field = self.bits.get_bits();
        let mut length = if self.avr_ln2 >= 122 {
            self.decode_num(bit_field, 3, DEC_L2, POS_L2)
        } else if self.avr_ln2 >= 64 {
            self.decode_num(bit_field, 2, DEC_L1, POS_L1)
        } else if bit_field < 0x100 {
            self.bits.add_bits(16);
            bit_field
        } else {
            let mut length = 0u32;
            while ((bit_field << length) & 0x8000) == 0 {
                length += 1;
            }
            self.bits.add_bits((length + 1) as usize);
            length
        };

        self.avr_ln2 += length;
        self.avr_ln2 -= self.avr_ln2 >> 5;

        let bit_field = self.bits.get_bits();
        let distance_place = if self.avr_plc_b > 0x28ff {
            self.decode_num(bit_field, 5, DEC_HF2, POS_HF2)
        } else if self.avr_plc_b > 0x06ff {
            self.decode_num(bit_field, 5, DEC_HF1, POS_HF1)
        } else {
            self.decode_num(bit_field, 4, DEC_HF0, POS_HF0)
        };

        self.avr_plc_b += distance_place;
        self.avr_plc_b -= self.avr_plc_b >> 8;

        let idx = (distance_place & 0xff) as usize;
        let mut distance;
        let mut new_distance_place;
        loop {
            distance = self.ch_set_b[idx] as u32;
            new_distance_place = self.n_to_pl_b[(distance & 0xff) as usize] as usize;
            self.n_to_pl_b[(distance & 0xff) as usize] =
                self.n_to_pl_b[(distance & 0xff) as usize].wrapping_add(1);
            distance += 1;
            if distance & 0xff == 0 {
                corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
            } else {
                break;
            }
        }

        self.ch_set_b[idx] = self.ch_set_b[new_distance_place];
        self.ch_set_b[new_distance_place] = distance as u16;

        distance = ((distance & 0xff00) | (self.bits.get_bits() >> 8)) >> 1;
        self.bits.add_bits(7);

        let old_avr3 = self.avr_ln3;
        if length != 1 && length != 4 {
            if length == 0 && distance <= self.max_dist3 {
                self.avr_ln3 += 1;
                self.avr_ln3 -= self.avr_ln3 >> 8;
            } else if self.avr_ln3 > 0 {
                self.avr_ln3 -= 1;
            }
        }
        length += 3;
        if distance >= self.max_dist3 {
            length += 1;
        }
        if distance <= 256 {
            length += 8;
        }
        if old_avr3 > 0xb0 || (self.avr_plc >= 0x2a00 && old_avr2 < 0x40) {
            self.max_dist3 = 0x7f00;
        } else {
            self.max_dist3 = 0x2001;
        }

        self.remember_match(distance, length);
        self.copy_string(distance, length)
    }

    fn huff_decode(&mut self) -> Result<()> {
        let bit_field = self.bits.get_bits();

        let (start_pos, dec_tab, pos_tab) = literal_codebook(self.avr_plc);
        let mut byte_place = self.decode_num(bit_field, start_pos, dec_tab, pos_tab) & 0xff;

        if self.st_mode {
            if byte_place == 0 && bit_field > 0x0fff {
                byte_place = 0x100;
            }
            if byte_place == 0 {
                let bit_field = self.bits.get_bits();
                self.bits.add_bits(1);
                if bit_field & 0x8000 != 0 {
                    self.num_huf = 0;
                    self.st_mode = false;
                    return Ok(());
                }

                let length = if bit_field & 0x4000 != 0 { 4 } else { 3 };
                self.bits.add_bits(1);
                let mut distance = self.decode_num(self.bits.get_bits(), 5, DEC_HF2, POS_HF2);
                distance = (distance << 5) | (self.bits.get_bits() >> 11);
                self.bits.add_bits(5);
                #[cfg(all(test, feature = "write"))]
                {
                    self.token_stats.st_matches += 1;
                }
                self.copy_string(distance, length)?;
                return Ok(());
            }
            byte_place -= 1;
        } else {
            if self.num_huf >= 16 && self.flags_cnt == 0 {
                self.st_mode = true;
            }
            self.num_huf += 1;
        }

        self.avr_plc += byte_place;
        self.avr_plc -= self.avr_plc >> 8;
        self.nhfb += 16;
        if self.nhfb > 0xff {
            self.nhfb = 0x90;
            self.nlzb >>= 1;
        }

        let byte = (self.ch_set[byte_place as usize] >> 8) as u8;
        if self.output_written < self.target {
            self.put_byte(byte)?;
        } else {
            // Past the declared size, kept only for the next solid member.
            self.push_window(byte);
        }

        let idx = byte_place as usize;
        let mut cur_byte;
        let mut new_byte_place;
        loop {
            cur_byte = self.ch_set[idx] as u32;
            new_byte_place = self.n_to_pl[(cur_byte & 0xff) as usize] as usize;
            self.n_to_pl[(cur_byte & 0xff) as usize] =
                self.n_to_pl[(cur_byte & 0xff) as usize].wrapping_add(1);
            cur_byte += 1;
            if cur_byte & 0xff > 0xa1 {
                corr_huff(&mut self.ch_set, &mut self.n_to_pl);
            } else {
                break;
            }
        }

        self.ch_set[idx] = self.ch_set[new_byte_place];
        self.ch_set[new_byte_place] = cur_byte as u16;
        Ok(())
    }

    fn get_flags_buf(&mut self) -> Result<()> {
        let flags_place = self.decode_num(self.bits.get_bits(), 5, DEC_HF2, POS_HF2) as usize;
        if flags_place >= self.ch_set_c.len() {
            return Ok(());
        }

        let mut flags;
        let mut new_flags_place;
        loop {
            flags = self.ch_set_c[flags_place] as u32;
            new_flags_place = self.n_to_pl_c[(flags & 0xff) as usize] as usize;
            self.n_to_pl_c[(flags & 0xff) as usize] =
                self.n_to_pl_c[(flags & 0xff) as usize].wrapping_add(1);
            self.flag_buf = flags >> 8;
            flags += 1;
            if flags & 0xff == 0 {
                corr_huff(&mut self.ch_set_c, &mut self.n_to_pl_c);
            } else {
                break;
            }
        }

        self.ch_set_c[flags_place] = self.ch_set_c[new_flags_place];
        self.ch_set_c[new_flags_place] = flags as u16;
        Ok(())
    }

    fn decode_num(
        &mut self,
        num: u32,
        mut start_pos: u32,
        dec_tab: &[u16],
        pos_tab: &[u16],
    ) -> u32 {
        let num = num & 0xfff0;
        let mut i = 0usize;
        while dec_tab[i] as u32 <= num {
            start_pos += 1;
            i += 1;
        }
        self.bits.add_bits(start_pos as usize);
        ((num - if i > 0 { dec_tab[i - 1] as u32 } else { 0 }) >> (16 - start_pos))
            + pos_tab[start_pos as usize] as u32
    }

    fn copy_string(&mut self, distance: u32, length: u32) -> Result<()> {
        let length = length as usize;
        let distance = distance as usize;
        let zero_fill = (!self.first_win_done && distance > self.unp_ptr)
            || distance > 0x10000
            || distance == 0;
        // Bytes past the declared size go to the window only, for the next
        // solid member.
        let output = length.min(self.target.saturating_sub(self.output_written));
        if output > 0 && self.pending == 0 {
            self.pending_start = self.unp_ptr;
        }
        let dst = self.unp_ptr;
        if zero_fill {
            if dst + length <= WINDOW_SIZE {
                self.window[dst..dst + length].fill(0);
            } else {
                for index in 0..length {
                    self.window[(dst + index) & WINDOW_MASK] = 0;
                }
            }
        } else {
            let src = dst.wrapping_sub(distance) & WINDOW_MASK;
            if distance >= length && src + length <= WINDOW_SIZE && dst + length <= WINDOW_SIZE {
                self.window.copy_within(src..src + length, dst);
            } else {
                for index in 0..length {
                    self.window[(dst + index) & WINDOW_MASK] =
                        self.window[(src + index) & WINDOW_MASK];
                }
            }
        }
        self.unp_ptr = (dst + length) & WINDOW_MASK;
        self.pending += output;
        self.output_written += output;
        Ok(())
    }

    fn put_byte(&mut self, byte: u8) -> Result<()> {
        if self.output_written >= self.target {
            return Err(Error::InvalidData("RAR 1.3 literal exceeds output size"));
        }
        if self.pending == 0 {
            self.pending_start = self.unp_ptr;
        }
        self.push_window(byte);
        self.pending += 1;
        self.output_written += 1;
        Ok(())
    }

    fn push_window(&mut self, byte: u8) {
        self.window[self.unp_ptr] = byte;
        self.unp_ptr = (self.unp_ptr + 1) & WINDOW_MASK;
    }

    /// The first `len` decoded bytes not yet written, in two runs where they
    /// wrap around the window.
    fn pending_runs(&self, len: usize) -> [&[u8]; 2] {
        let start = self.pending_start;
        let end = start + len;
        if end <= WINDOW_SIZE {
            [&self.window[start..end], &[]]
        } else {
            [&self.window[start..], &self.window[..end - WINDOW_SIZE]]
        }
    }

    /// Hands the decoded bytes not yet written to `out`, up to the first place
    /// the member may end.
    fn flush_output(&mut self, out: &mut (impl Write + ?Sized)) -> Result<()> {
        let first = self.tail.as_ref().and_then(|tail| tail.ends().first());
        let held = first.map_or(0, |&(first, _)| self.output_written - first);
        let ready = self.pending.saturating_sub(held);
        for run in self.pending_runs(ready) {
            out.write_all(run).map_err(Error::from)?;
        }
        self.pending -= ready;
        self.pending_start = (self.pending_start + ready) & WINDOW_MASK;
        Ok(())
    }

    fn remember_match(&mut self, distance: u32, length: u32) {
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_length = length;
        self.last_dist = distance;
    }

    fn short_len1(&self, pos: usize) -> u32 {
        if pos == 1 {
            self.buf60 + 3
        } else {
            SHORT_LEN1[pos] as u32
        }
    }

    fn short_len2(&self, pos: usize) -> u32 {
        if pos == 3 {
            self.buf60 + 3
        } else {
            SHORT_LEN2[pos] as u32
        }
    }

    fn init_huff(&mut self) {
        for i in 0..256 {
            self.ch_set[i] = (i as u16) << 8;
            self.ch_set_b[i] = (i as u16) << 8;
            self.ch_set_a[i] = i as u16;
            self.ch_set_c[i] = (0u8.wrapping_sub(i as u8) as u16) << 8;
        }
        self.n_to_pl = [0; 256];
        self.n_to_pl_b = [0; 256];
        self.n_to_pl_c = [0; 256];
        corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }
}

impl HeldBack for Reader15State {
    fn ends(&self) -> usize {
        self.tail.as_ref().map_or(0, |tail| tail.len)
    }

    fn held_back(&self, end: Option<usize>) -> [&[u8]; 2] {
        let ends = self.tail.as_ref().map_or(&[][..], |tail| tail.ends());
        self.pending_runs(end.map_or(self.pending, |end| ends[end].0 - ends[0].0))
    }

    fn end_at(&mut self, end: usize, out: &mut dyn Write) -> Result<()> {
        for run in self.held_back(Some(end)) {
            out.write_all(run).map_err(Error::from)?;
        }
        self.go_back(end)
    }

    fn keep(&mut self, ended_early: bool, out: &mut dyn Write) -> Result<()> {
        if ended_early {
            // The steps since decoded the padding, and the zeros read past the
            // end, as if they were data.
            let cut = self.input_cut && self.bits.read_past_end();
            let last = self.ends().checked_sub(1).filter(|_| cut);
            if let Some(end) = self.zero_padded_end().or(last) {
                return self.end_at(end, out);
            }
        }
        self.tail = None;
        self.flush_output(out)
    }
}

impl Default for Unpack15 {
    fn default() -> Self {
        Self::new()
    }
}

/// The literal codebook for `avr_plc`.
fn literal_codebook(avr_plc: u32) -> (u32, &'static [u16], &'static [u16]) {
    if avr_plc > 0x75ff {
        (8, DEC_HF4, POS_HF4)
    } else if avr_plc > 0x5dff {
        (6, DEC_HF3, POS_HF3)
    } else if avr_plc > 0x35ff {
        (5, DEC_HF2, POS_HF2)
    } else if avr_plc > 0x0dff {
        (5, DEC_HF1, POS_HF1)
    } else {
        (4, DEC_HF0, POS_HF0)
    }
}

fn corr_huff(char_set: &mut [u16; 256], num_to_place: &mut [u8; 256]) {
    let mut pos = 0usize;
    for rank in (0..=7).rev() {
        for _ in 0..32 {
            char_set[pos] = (char_set[pos] & !0xff) | rank;
            pos += 1;
        }
    }
    *num_to_place = [0; 256];
    for rank in (0..=6).rev() {
        num_to_place[rank] = ((7 - rank) * 32) as u8;
    }
}

/// Takes the CRC32 of what is written to it.
struct CrcSink(Crc32);

impl Write for CrcSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ReaderBits {
    input: Buffer<u8>,
    bit_pos: usize,
    // Bit position to refill the window at; `DRAINED` once the source is.
    refill_at: usize,
}

impl ReaderBits {
    fn with_allowance(input: &[u8], allowance: &Allowance) -> Result<Self> {
        Ok(Self {
            input: Buffer::copied(input, allowance)?,
            bit_pos: 0,
            refill_at: DRAINED,
        })
    }

    fn streaming(allowance: &Allowance) -> Self {
        Self {
            input: Buffer::new(allowance),
            bit_pos: 0,
            refill_at: 0,
        }
    }

    #[inline]
    fn top_up(&mut self, src: &mut dyn Read) -> Result<()> {
        if self.bit_pos >= self.refill_at {
            self.refill_at = super::packed_window::refill(&mut self.input, &mut self.bit_pos, src)?;
        }
        Ok(())
    }
    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            input: Buffer::copied(&self.input, &self.input.allowance())?,
            bit_pos: self.bit_pos,
            refill_at: self.refill_at,
        })
    }

    /// The next 16 bits, most significant first. Bits past the end of the
    /// input read as zeros.
    #[inline]
    fn get_bits(&self) -> u32 {
        let byte = self.bit_pos / 8;
        let word = match self.input.get(byte..byte + 3) {
            Some(bytes) => u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]),
            None => {
                let at = |index| u32::from(self.input.get(byte + index).copied().unwrap_or(0));
                (at(0) << 16) | (at(1) << 8) | at(2)
            }
        };
        (word >> (8 - self.bit_pos % 8)) & 0xffff
    }

    fn add_bits(&mut self, count: usize) {
        self.bit_pos += count;
    }

    /// Whether a step has read zeros past the end of the packed data.
    fn read_past_end(&self) -> bool {
        self.refill_at == DRAINED && self.bit_pos > self.input.len() * 8
    }

    /// Whether all the packed data holds from bit `at` on is the zero bits
    /// that pad its last byte.
    fn ends_in_zeros(&self, at: usize) -> bool {
        let left = (self.input.len() * 8).saturating_sub(at);
        left == 0 || left < 8 && self.input[self.input.len() - 1] << (8 - left) == 0
    }
}

#[cfg(all(test, feature = "write"))]
impl ReaderBits {
    fn new(input: &[u8]) -> Self {
        Self::with_allowance(input, &Allowance::default()).unwrap()
    }
}
