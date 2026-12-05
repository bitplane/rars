//! Pool threads decode batches of blocks to operations; the calling thread
//! reads ahead and replays them, so output and errors match the serial decoder.
use super::block_ops::{skip_symbols, BlockOps, Reached, Repeats, Replay, Stop, Walked};
use super::{
    end_past_declared, enter, enter_reusing, read_compressed_block_salvaging,
    read_table_lengths_with_allowance, refuse_stream_past_declared, BitReader, DecodedChunk, Error,
    OwnedCompressedBlock, PendingFilter, ReaderState, ReaderTables, Result, StreamDecodeError,
    StreamingOutput,
};
use crate::codec::workspace::Allowance;
use std::collections::VecDeque;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

// Packed bytes read ahead of the output, whatever the worker count.
const MAX_AHEAD_BYTES: usize = 32 * 1024 * 1024;
// Packed bytes that make a batch worth a task of its own.
#[cfg(not(any(test, fuzzing)))]
pub(super) const BATCH_BYTES: usize = 256 * 1024;
#[cfg(any(test, fuzzing))]
pub(super) const BATCH_BYTES: usize = 256;

pub(super) type Tables = Arc<ReaderTables>;

/// Fresh tables per block, freed on the replaying thread, leave pages in every core's malloc cache.
#[derive(Default)]
pub(super) struct Spare {
    ops: Mutex<Vec<BlockOps>>,
    tables: Mutex<Vec<ReaderTables>>,
}

impl Spare {
    fn ops(&self) -> BlockOps {
        let mut ops = lock(&self.ops).pop().unwrap_or_default();
        ops.clear();
        ops
    }

    fn enter(
        &self,
        block: &OwnedCompressedBlock,
        algorithm_version: u8,
        previous: Option<&Tables>,
    ) -> Result<(Tables, usize)> {
        let reuse = block
            .header
            .has_tables
            .then(|| lock(&self.tables).pop())
            .flatten();
        enter_reusing(block, algorithm_version, previous, reuse)
    }

    pub(super) fn keep(&self, ops: BlockOps, tables: Vec<Tables>) {
        lock(&self.ops).push(ops);
        let mut spare = lock(&self.tables);
        spare.extend(
            tables
                .into_iter()
                .filter_map(|tables| Arc::try_unwrap(tables).ok()),
        );
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Operations for a batch's blocks up to `stop`, which ended block `index`.
pub(super) struct Decoded {
    pub(super) ops: BlockOps,
    pub(super) index: usize,
    pub(super) stop: Stop,
    // The tables of each block begun, in order.
    pub(super) tables: Vec<Tables>,
}

enum Turn {
    Queued,
    Running,
    Done(Decoded),
}

/// Consecutive blocks decoded as one task.
pub(super) struct Batch {
    pub(super) blocks: Vec<OwnedCompressedBlock>,
    pub(super) algorithm_version: u8,
    // The tables in effect before the first block, if it needs them.
    inherited: Option<Tables>,
    turn: Mutex<Turn>,
    ready: Condvar,
}

impl Batch {
    pub(super) fn new(
        blocks: Vec<OwnedCompressedBlock>,
        algorithm_version: u8,
        inherited: Option<Tables>,
    ) -> Self {
        Self {
            blocks,
            algorithm_version,
            inherited,
            turn: Mutex::new(Turn::Queued),
            ready: Condvar::new(),
        }
    }

    /// Decodes blocks from `index` on until one does not end cleanly.
    pub(super) fn decode_from(
        &self,
        spare: &Spare,
        index: usize,
        ops: &mut BlockOps,
        tables: &mut Vec<Tables>,
    ) -> (usize, Stop) {
        for index in index..self.blocks.len() {
            let block = &self.blocks[index];
            let previous = tables.last().or(self.inherited.as_ref());
            let (entered, bit_pos) = match spare.enter(block, self.algorithm_version, previous) {
                Ok(entered) => entered,
                Err(error) => return (index, Stop::Failed(error)),
            };
            ops.begin_block();
            let stop = ops.decode(&entered, &block.payload, bit_pos, block.header.payload_bits);
            tables.push(entered);
            if !matches!(stop, Stop::BlockEnd) {
                return (index, stop);
            }
        }
        (self.blocks.len() - 1, Stop::BlockEnd)
    }

    fn decode(&self, spare: &Spare) -> Decoded {
        let mut ops = spare.ops();
        let mut tables = Vec::with_capacity(self.blocks.len());
        let (index, stop) = self.decode_from(spare, 0, &mut ops, &mut tables);
        Decoded {
            ops,
            index,
            stop,
            tables,
        }
    }

    /// A worker's turn: skipped if the batch was claimed or the decode ended.
    pub(super) fn run(&self, spare: &Spare, abandoned: &AtomicBool) {
        {
            let mut turn = self.turn.lock().unwrap();
            if abandoned.load(Ordering::Relaxed) || !matches!(*turn, Turn::Queued) {
                return;
            }
            *turn = Turn::Running;
        }
        // If decoding unwinds, hand the batch back rather than strand the replay.
        let mut finished = Finish(self, Turn::Queued);
        finished.1 = Turn::Done(self.decode(spare));
    }

    /// Decodes here if no worker has started, so this never waits on idle work.
    pub(super) fn take(&self, spare: &Spare) -> Decoded {
        let mut turn = self.turn.lock().unwrap();
        loop {
            match std::mem::replace(&mut *turn, Turn::Running) {
                Turn::Queued => {
                    drop(turn);
                    return self.decode(spare);
                }
                Turn::Running => turn = self.ready.wait(turn).unwrap(),
                Turn::Done(decoded) => return decoded,
            }
        }
    }
}

struct Finish<'a>(&'a Batch, Turn);

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        let turn = std::mem::replace(&mut self.1, Turn::Queued);
        if let Ok(mut slot) = self.0.turn.lock() {
            *slot = turn;
        }
        self.0.ready.notify_all();
    }
}

/// Reads blocks into batches, leaving their tables to whoever decodes them.
struct Scan<'a, R> {
    input: &'a mut R,
    algorithm_version: u8,
    allowance: Allowance,
    // The tables before the next batch, unless `unparsed` supersedes them.
    inherited: Option<Tables>,
    // The newest block with tables, which only its batch's decoder has parsed.
    unparsed: Option<(Arc<Batch>, usize)>,
    done: bool,
}

impl<R: Read> Scan<'_, R> {
    /// The next batch, then the failure that ended the scan, if any.
    fn next(&mut self) -> (Option<Arc<Batch>>, Option<Error>) {
        let mut blocks = Vec::new();
        let mut bytes = 0;
        let mut failure = None;
        while !self.done && bytes < BATCH_BYTES {
            match read_compressed_block_salvaging(self.input, &self.allowance, false) {
                Ok(block) => {
                    bytes += held_bytes(&block);
                    self.done = block.header.is_last;
                    blocks.push(block);
                }
                Err(error) => {
                    self.done = true;
                    failure = Some(error);
                }
            }
        }
        let Some(first) = blocks.first() else {
            return (None, failure);
        };
        if !first.header.has_tables {
            if let Some((batch, index)) = self.unparsed.take() {
                // Parsed again here rather than wait; a failure surfaces at that block first.
                self.inherited = enter(&batch.blocks[index], self.algorithm_version, None)
                    .ok()
                    .map(|(tables, _)| tables);
            }
        }
        let newest_tables = blocks.iter().rposition(|block| block.header.has_tables);
        let batch = Arc::new(Batch::new(
            blocks,
            self.algorithm_version,
            self.inherited.clone(),
        ));
        if let Some(index) = newest_tables {
            self.unparsed = Some((Arc::clone(&batch), index));
        }
        (Some(batch), failure)
    }
}

/// Just the workers, since idle threads of a larger pool spin-yield on every spawn; shared so concurrent members stay within them.
pub(super) fn decode_pool(workers: usize) -> Option<Arc<rayon::ThreadPool>> {
    static POOLS: Mutex<DecodePools> = Mutex::new(DecodePools::new());
    POOLS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(workers)
}

/// Readers with different worker counts would otherwise rebuild one pool back and forth.
const DECODE_POOL_SIZES: usize = 4;

/// One pool per recent worker count, most recently used last.
struct DecodePools(Vec<(usize, Arc<rayon::ThreadPool>)>);

impl DecodePools {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn get(&mut self, workers: usize) -> Option<Arc<rayon::ThreadPool>> {
        if let Some(index) = self.0.iter().position(|(size, _)| *size == workers) {
            let entry = self.0.remove(index);
            let pool = Arc::clone(&entry.1);
            self.0.push(entry);
            return Some(pool);
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|index| format!("rars-block-decode-{index}"))
            .build()
            .ok()
            .map(Arc::new)?;
        if self.0.len() == DECODE_POOL_SIZES {
            self.0.remove(0);
        }
        self.0.push((workers, Arc::clone(&pool)));
        Some(pool)
    }
}

fn in_place_scope<'scope, R>(
    pool: Option<&rayon::ThreadPool>,
    op: impl FnOnce(&rayon::Scope<'scope>) -> R,
) -> R {
    match pool {
        Some(pool) => pool.in_place_scope(op),
        None => rayon::in_place_scope(op),
    }
}

// Counting the block itself bounds a run of empty blocks too.
pub(super) fn held_bytes(block: &OwnedCompressedBlock) -> usize {
    block.payload.len() + std::mem::size_of::<OwnedCompressedBlock>()
}

fn batch_bytes(batch: &Batch) -> usize {
    batch.blocks.iter().map(held_bytes).sum()
}

/// The serial decoder's check, from where it would have stopped in the newest block.
pub(super) fn refuse_past_declared_in_batch(
    batch: &Batch,
    tables: &[Tables],
    reached: &Reached,
) -> Result<()> {
    let Some(index) = reached.blocks.checked_sub(1) else {
        return Ok(());
    };
    let block = &batch.blocks[index];
    let start = if block.header.has_tables {
        let allowance = block.payload.allowance();
        read_table_lengths_with_allowance(&block.payload, batch.algorithm_version, &allowance)?.1
    } else {
        0
    };
    let bits = skip_symbols(&tables[index], &block.payload, start, reached.symbols)?;
    refuse_stream_past_declared(&tables[index], bits, block.header.payload_bits)
}

/// As [`ReaderState::read_blocks_past_declared`] reads them, so a solid successor gets the same tables.
pub(super) fn enter_blocks_past_declared<'a>(
    blocks: impl IntoIterator<Item = &'a OwnedCompressedBlock>,
    algorithm_version: u8,
    tables: &mut Option<Tables>,
) -> Result<()> {
    for block in blocks {
        let (entered, bit_pos) = enter(block, algorithm_version, tables.as_ref())?;
        // A refused block leaves no tables, as a failure among symbols does.
        *tables = None;
        let bits = BitReader::at(&block.payload, bit_pos);
        refuse_stream_past_declared(&entered, bits, block.header.payload_bits)?;
        *tables = Some(entered);
    }
    Ok(())
}

impl ReaderState {
    /// Leaves `reached_tables` as the serial decoder would; returns how many blocks were reached.
    pub(super) fn replay_batch(
        &mut self,
        batch: &Batch,
        spare: &Spare,
        out: &mut Replay<'_, '_>,
        reached_tables: &mut Option<Tables>,
    ) -> (Result<()>, usize) {
        let mut poller = self.read_control.poller();
        let Decoded {
            mut ops,
            mut index,
            mut stop,
            mut tables,
        } = batch.take(spare);
        let mut reached = Reached::default();
        let mut in_symbols = false;
        let replayed = loop {
            let walked = match ops.apply_buffered(self, out, &mut poller, &mut reached) {
                Ok(walked) => walked,
                Err(error) => {
                    in_symbols = true;
                    break Err(error);
                }
            };
            if out.full() {
                // A block whose every symbol was replayed has nothing past the declared size.
                if walked == Walked::BlockEnd
                    || walked == Walked::All && matches!(stop, Stop::BlockEnd)
                {
                    break Ok(());
                }
                let refused = refuse_past_declared_in_batch(batch, &tables, &reached);
                in_symbols = refused.is_err();
                break refused;
            }
            ops.clear();
            (index, stop) = match stop {
                Stop::Failed(error) => {
                    in_symbols = tables.len() > index;
                    break Err(error);
                }
                Stop::Full(bit_pos) => {
                    let block = &batch.blocks[index];
                    let stop = ops.decode(
                        &tables[tables.len() - 1],
                        &block.payload,
                        bit_pos,
                        block.header.payload_bits,
                    );
                    (index, stop)
                }
                Stop::BlockEnd if index + 1 == batch.blocks.len() => break Ok(()),
                Stop::BlockEnd => batch.decode_from(spare, index + 1, &mut ops, &mut tables),
            };
        };
        if let Some(reached) = reached.blocks.checked_sub(1) {
            *reached_tables = Some(Arc::clone(&tables[reached]));
        }
        if in_symbols {
            *reached_tables = None;
        }
        spare.keep(ops, tables);
        (replayed, reached.blocks)
    }

    pub(super) fn decode_blocks_ahead<E>(
        &mut self,
        workers: usize,
        input: &mut impl Read,
        algorithm_version: u8,
        output: &mut StreamingOutput,
        sink: &mut impl FnMut(DecodedChunk<'_>) -> std::result::Result<(), E>,
        filters: &mut Option<&mut dyn FnMut(PendingFilter) -> std::result::Result<(), E>>,
    ) -> std::result::Result<(), StreamDecodeError<E>> {
        let output_size = output.output_limit;
        let control = self.read_control.clone();
        let mut repeats = Repeats {
            distances: &mut self.reps,
            last_length: &mut self.last_length,
        };
        let mut reached_tables = self.tables.take();
        let mut scan = Scan {
            input,
            algorithm_version,
            allowance: output.ring.allowance(),
            inherited: reached_tables.clone(),
            unparsed: None,
            done: false,
        };
        let spare = Spare::default();
        let abandoned = AtomicBool::new(false);

        let pool = decode_pool(workers);
        let result = in_place_scope(pool.as_deref(), |scope| {
            // A read failure waits in line behind the blocks before it.
            let mut queue: VecDeque<Result<Arc<Batch>>> = VecDeque::new();
            let mut ahead_bytes = 0;
            let mut replay = || loop {
                while !scan.done && queue.len() <= workers && ahead_bytes < MAX_AHEAD_BYTES {
                    let (batch, failure) = scan.next();
                    if let Some(batch) = batch {
                        ahead_bytes += batch_bytes(&batch);
                        // The batch at the head is decoded here unless more follow.
                        if !queue.is_empty() {
                            let batch = Arc::clone(&batch);
                            let (spare, abandoned) = (&spare, &abandoned);
                            scope.spawn(move |_| batch.run(spare, abandoned));
                        }
                        queue.push_back(Ok(batch));
                    }
                    queue.extend(failure.map(Err));
                }
                let batch = queue.pop_front().expect("a batch or the scan's error")?;
                ahead_bytes -= batch_bytes(&batch);
                let mut poller = control.poller();
                let Decoded {
                    mut ops,
                    mut index,
                    mut stop,
                    mut tables,
                } = batch.take(&spare);
                let mut reached = Reached::default();
                let mut in_symbols = false;
                let replayed = loop {
                    let applied = ops.apply(
                        &mut repeats,
                        output,
                        &mut poller,
                        sink,
                        filters,
                        &mut reached,
                    );
                    // As in the serial decoder, a failure among symbols leaves no tables.
                    if applied.is_err() {
                        in_symbols = true;
                        break applied;
                    }
                    if output.written() >= output_size {
                        let refused = refuse_past_declared_in_batch(&batch, &tables, &reached);
                        in_symbols = refused.is_err();
                        break refused.map_err(Into::into);
                    }
                    // Whatever the worker left is decoded here, a list at a time.
                    ops.clear();
                    (index, stop) = match stop {
                        Stop::Failed(error) => {
                            in_symbols = tables.len() > index;
                            break Err(error.into());
                        }
                        Stop::Full(bit_pos) => {
                            let block = &batch.blocks[index];
                            let stop = ops.decode(
                                &tables[tables.len() - 1],
                                &block.payload,
                                bit_pos,
                                block.header.payload_bits,
                            );
                            (index, stop)
                        }
                        Stop::BlockEnd if index + 1 == batch.blocks.len() => break Ok(()),
                        Stop::BlockEnd => {
                            batch.decode_from(&spare, index + 1, &mut ops, &mut tables)
                        }
                    };
                };
                if let Some(reached) = reached.blocks.checked_sub(1) {
                    reached_tables = Some(Arc::clone(&tables[reached]));
                }
                if in_symbols {
                    reached_tables = None;
                }
                replayed?;
                spare.keep(ops, tables);
                if output.written() >= output_size {
                    let mut rest = enter_blocks_past_declared(
                        &batch.blocks[reached.blocks..],
                        algorithm_version,
                        &mut reached_tables,
                    );
                    while rest.is_ok() {
                        let next = match queue.pop_front() {
                            Some(next) => next,
                            None => match scan.next() {
                                (Some(batch), failure) => {
                                    queue.extend(failure.map(Err));
                                    Ok(batch)
                                }
                                (None, Some(failure)) => Err(failure),
                                (None, None) => break,
                            },
                        };
                        let next = match next {
                            Ok(next) => next,
                            Err(error) => {
                                rest = end_past_declared(error);
                                break;
                            }
                        };
                        rest = enter_blocks_past_declared(
                            &next.blocks,
                            algorithm_version,
                            &mut reached_tables,
                        );
                    }
                    return rest.map_err(Into::into);
                }
                if scan.done && queue.is_empty() {
                    return Ok(());
                }
            };
            let result = replay();
            abandoned.store(true, Ordering::Relaxed);
            result
        });

        drop(scan);
        self.tables = reached_tables;
        result
    }
}

#[cfg(all(test, feature = "write"))]
#[path = "blocks_ahead_tests.rs"]
mod tests;
