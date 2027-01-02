//! Fan-out helpers, and the one place that knows whether there is anything to
//! fan out to.
//!
//! Without the `parallel` feature these helpers run sequentially.
//! Bare WebAssembly also has no threads: `wasm32-unknown-unknown` has no way to
//! start one, so rayon's pool panics the first time it is touched rather than
//! degrading. The `sequential` module below is the same functions done in
//! sequence, and rayon is not compiled in at all for that target.

#[cfg(any(
    not(feature = "parallel"),
    all(target_arch = "wasm32", target_os = "unknown")
))]
pub(crate) use sequential::*;
#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
pub(crate) use threaded::*;

/// Maps `items` on the pool, at most `window` at a time, and hands each
/// result to `consume` in order, on the calling thread. Unlike a batch, a
/// slow item holds back only the consumption of the items after it: they
/// keep starting, as far as `admit` lets them, up to `LOOKAHEAD` windows
/// ahead of it.
///
/// `admit(item, idle)` is asked, in order, whether the next item may
/// start. `idle` means nothing has started that is not consumed, and then
/// it must say yes. `finished(item)` follows the end of its mapping, and
/// `consumed(item)` its consumption, so `admit` can count what a running
/// item holds apart from what its result holds. The last item is mapped on
/// the calling thread, which would otherwise wait, and which may spawn
/// work of its own where an item in the pool may not. A failure, from `map`
/// or `consume`, is returned once the items before it are consumed; items
/// not yet started are skipped and those running are waited for.
///
/// Call it only where [`may_spawn`] holds: it blocks the calling thread.
pub(crate) fn map_ordered<T, O, E, F, A, D, R, C>(
    items: &[T],
    window: usize,
    mut admit: A,
    finished: D,
    consumed: R,
    map: F,
    consume: C,
) -> Result<(), E>
where
    T: Copy + Send,
    O: Send,
    E: Send,
    F: Fn(T) -> Result<O, E> + Sync,
    A: FnMut(T, bool) -> bool,
    D: FnMut(T),
    R: FnMut(T),
    C: FnMut(O) -> Result<(), E>,
{
    map_ordered_with_tickets(
        items,
        window,
        |item, idle| admit(item, idle).then_some(()),
        finished,
        consumed,
        |item, ()| map(item),
        consume,
    )
}

thread_local! {
    static CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Caps this thread's fan-out until dropped; `None` leaves the cap it finds.
pub(crate) struct ThreadCap(Option<Option<usize>>);

impl ThreadCap {
    pub(crate) fn set(threads: Option<usize>) -> Self {
        Self(threads.map(|threads| CAP.replace(Some(threads.max(1)))))
    }

    /// The cap in force here, for a helper thread to take on.
    #[cfg_attr(
        any(
            not(feature = "parallel"),
            all(target_arch = "wasm32", target_os = "unknown")
        ),
        allow(dead_code)
    )]
    pub(crate) fn current() -> Option<usize> {
        CAP.get()
    }
}

impl Drop for ThreadCap {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            CAP.set(previous);
        }
    }
}

#[cfg(all(
    feature = "parallel",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
mod threaded {
    use rayon::prelude::*;
    #[cfg(any(test, feature = "write", feature = "recovery"))]
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Windows of several items in the pool, whose items may block on what their siblings hold.
    #[cfg(any(test, feature = "write", feature = "recovery"))]
    static FANNED_OUT: AtomicUsize = AtomicUsize::new(0);

    #[cfg(any(test, feature = "write"))]
    struct FanOut;

    #[cfg(any(test, feature = "write"))]
    impl FanOut {
        fn start() -> Self {
            #[cfg(test)]
            assert!(
                !PRIVATE_POOL.get(),
                "a private pool ignores windows elsewhere, so it must not open one"
            );
            FANNED_OUT.fetch_add(1, Ordering::SeqCst);
            Self
        }
    }

    // Unit tests share one process, and with it FANNED_OUT: a window one test
    // opens turns nesting off in every other test's pool, though its items can
    // only block threads of the pool they run in. A test that needs nesting on
    // runs in a private pool, whose workers count only their own windows, and
    // they open none.
    #[cfg(test)]
    thread_local! {
        static PRIVATE_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A pool for one test, where other tests' windows do not turn nesting off.
    #[cfg(test)]
    #[cfg_attr(not(feature = "write"), allow(dead_code))]
    pub(crate) fn private_pool(threads: usize) -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .start_handler(|_| PRIVATE_POOL.set(true))
            .build()
            .unwrap()
    }

    // A pool's workers start with every thread local at its default, so the
    // test's own setting, and being private, have to be set on each.
    #[cfg(all(test, feature = "write"))]
    pub(crate) fn with_setting<T: Send>(
        setting: &'static std::thread::LocalKey<std::cell::Cell<usize>>,
        value: usize,
        run: impl FnOnce() -> T + Send,
    ) -> T {
        let was = setting.replace(value);
        let private = PRIVATE_POOL.get();
        let result = rayon::ThreadPoolBuilder::new()
            .num_threads(rayon::current_num_threads())
            .start_handler(move |_| {
                setting.set(value);
                PRIVATE_POOL.set(private);
            })
            .build()
            .unwrap()
            .install(run);
        setting.set(was);
        result
    }

    #[cfg(any(test, feature = "write"))]
    impl Drop for FanOut {
        fn drop(&mut self) {
            FANNED_OUT.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Process preallocated slots without allocating a separate result vector.
    /// Returns only after every admitted callback has finished.
    #[cfg(any(feature = "write", feature = "encryption", feature = "recovery"))]
    pub(crate) fn for_each_mut<T, F>(items: &mut [T], apply: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync + Send,
    {
        if items.len() == 1 {
            return apply(0, &mut items[0]);
        }
        items
            .par_iter_mut()
            .enumerate()
            .for_each(|(index, item)| apply(index, item));
    }

    /// Maps `items` in parallel and returns, in order, the outputs before the
    /// first failure together with that failure, so a caller can still publish
    /// the successful prefix.
    pub(crate) fn map_prefix<T, O, E, F>(items: Vec<T>, map: F) -> (Vec<O>, Option<E>)
    where
        T: Send,
        O: Send,
        E: Send,
        F: Fn(T) -> Result<O, E> + Sync + Send,
    {
        if let [_] = items.as_slice() {
            let item = items.into_iter().next().expect("one item");
            return match map(item) {
                Ok(output) => (vec![output], None),
                Err(error) => (Vec::new(), Some(error)),
            };
        }
        let mut outputs = Vec::with_capacity(items.len());
        for result in items.into_par_iter().map(map).collect::<Vec<_>>() {
            match result {
                Ok(output) => outputs.push(output),
                Err(error) => return (outputs, Some(error)),
            }
        }
        (outputs, None)
    }

    /// How many windows of items [`map_ordered_with_tickets`] starts ahead of the oldest
    /// one it has not consumed.
    const LOOKAHEAD: usize = 64;

    /// As [`super::map_ordered`], with `admit` handing each item it admits a ticket,
    /// on the calling thread and in order, which goes with the item to `map`:
    /// an output opened for it, say. A ticket of an item skipped after a
    /// failure is dropped unmapped.
    pub(crate) fn map_ordered_with_tickets<T, K, O, E, F, A, D, R, C>(
        items: &[T],
        window: usize,
        mut admit: A,
        finished: D,
        consumed: R,
        map: F,
        mut consume: C,
    ) -> Result<(), E>
    where
        T: Copy + Send,
        K: Send,
        O: Send,
        E: Send,
        F: Fn(T, K) -> Result<O, E> + Sync,
        A: FnMut(T, bool) -> Option<K>,
        D: FnMut(T),
        R: FnMut(T),
        C: FnMut(O) -> Result<(), E>,
    {
        let window = window.max(1);
        slide(
            items,
            window,
            window.saturating_mul(LOOKAHEAD),
            false,
            false,
            |item, idle| Ok(admit(item, idle)),
            finished,
            consumed,
            map,
            |_, output| consume(output),
        )
    }

    /// The engine of [`map_ordered_with_tickets`] and [`map_slice_windowed`]:
    /// at most `window` items mapping and `ahead` started but not consumed.
    ///
    /// With `fans_out`, items may block on what their siblings hold, so work
    /// inside them may not fan out while more than one is running. An item
    /// that starts alone, because `admit` would let nothing in beside it, may
    /// fan out, and nothing else is admitted until it is done.
    ///
    /// A failed admission is a failure at that item: nothing after it is
    /// admitted, and it is returned once the items before it are consumed.
    ///
    /// The last item maps on the calling thread when nothing is left ahead of
    /// it to consume. Otherwise, with `heavy_consume`, it goes to the pool
    /// like the others, so consuming what is ahead of it can overlap with it;
    /// without, the calling thread maps it at once.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn slide<T, K, O, E, F, A, D, R, C>(
        items: &[T],
        window: usize,
        ahead: usize,
        fans_out: bool,
        heavy_consume: bool,
        mut admit: A,
        mut finished: D,
        mut consumed: R,
        map: F,
        mut consume: C,
    ) -> Result<(), E>
    where
        T: Copy + Send,
        K: Send,
        O: Send,
        E: Send,
        F: Fn(T, K) -> Result<O, E> + Sync,
        A: FnMut(T, bool) -> Result<Option<K>, E>,
        D: FnMut(T),
        R: FnMut(T),
        C: FnMut(T, O) -> Result<(), E>,
    {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;

        // A task's result, or None when it was skipped or panicked.
        type Report<O, E> = (usize, Option<Result<O, E>>);
        // Reports None if the task unwinds, so the calling thread stops
        // waiting for it; leaving the scope then raises the panic.
        struct Reporter<O, E> {
            index: usize,
            sender: Option<mpsc::Sender<Report<O, E>>>,
        }
        impl<O, E> Reporter<O, E> {
            fn send(mut self, result: Option<Result<O, E>>) {
                if let Some(sender) = self.sender.take() {
                    let _ = sender.send((self.index, result));
                }
            }
        }
        impl<O, E> Drop for Reporter<O, E> {
            fn drop(&mut self) {
                if let Some(sender) = self.sender.take() {
                    let _ = sender.send((self.index, None));
                }
            }
        }
        enum Slot<O, E> {
            Running,
            Done(Option<Result<O, E>>),
        }
        // A caller inside the pool runs the pool's work while it waits, or
        // a pool of one would never start what it spawned.
        fn wait<O, E>(receiver: &mpsc::Receiver<Report<O, E>>) -> Report<O, E> {
            if rayon::current_thread_index().is_none() {
                return receiver.recv().expect("this thread holds a sender");
            }
            loop {
                match receiver.try_recv() {
                    Ok(report) => return report,
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        unreachable!("this thread holds a sender")
                    }
                }
                if rayon::yield_now() != Some(rayon::Yield::Executed) {
                    if let Ok(report) = receiver.recv_timeout(std::time::Duration::from_micros(200))
                    {
                        return report;
                    }
                }
            }
        }

        let window = window.max(1);
        let ahead = ahead.max(window);
        let stop = AtomicBool::new(false);
        let (map, stop) = (&map, &stop);
        let (sender, receiver) = mpsc::channel::<Report<O, E>>();
        // Tasks keep this thread's cap on any fan-out of their own.
        let cap = super::ThreadCap::current();
        rayon::in_place_scope(|scope| {
            // The started items not yet consumed, from `head` on.
            let mut slots = VecDeque::new();
            let (mut head, mut next, mut running) = (0, 0, 0);
            // Admitted this round, started together once the round ends.
            let mut round = Vec::new();
            // An item running alone, which may fan out, holds admission shut.
            let mut alone = false;
            let (mut failed, mut failure) = (false, None);
            #[cfg(any(test, feature = "write"))]
            let mut fan_out: Option<FanOut> = None;
            let finish = |result| {
                stop.store(true, Ordering::Release);
                result
            };
            loop {
                while !failed
                    && !alone
                    && next < items.len()
                    && running + round.len() < window
                    && next - head < ahead
                {
                    let item = items[next];
                    let idle = next == head;
                    match admit(item, idle) {
                        Ok(Some(ticket)) => round.push((next, ticket)),
                        Ok(None) => {
                            assert!(!idle, "an idle call always admits");
                            break;
                        }
                        Err(error) => {
                            failed = true;
                            failure = Some(error);
                        }
                    }
                    next += 1;
                }
                if fans_out && !round.is_empty() {
                    if running == 0 && round.len() == 1 {
                        alone = true;
                    } else {
                        #[cfg(any(test, feature = "write"))]
                        if fan_out.is_none() {
                            fan_out = Some(FanOut::start());
                        }
                    }
                }
                for (index, ticket) in round.drain(..) {
                    let item = items[index];
                    if index + 1 == items.len() && (index == head || !heavy_consume) {
                        slots.push_back(Slot::Done(Some(map(item, ticket))));
                        finished(item);
                    } else {
                        slots.push_back(Slot::Running);
                        running += 1;
                        let reporter = Reporter {
                            index,
                            sender: Some(sender.clone()),
                        };
                        scope.spawn(move |_| {
                            let _cap = super::ThreadCap::set(cap);
                            let stopped = stop.load(Ordering::Acquire);
                            reporter.send((!stopped).then(|| map(item, ticket)));
                        });
                    }
                }
                if let Some(error) = failure.take() {
                    slots.push_back(Slot::Done(Some(Err(error))));
                }
                match slots.front() {
                    None => return Ok(()),
                    Some(Slot::Done(_)) => {}
                    Some(Slot::Running) => {
                        let (index, result) = wait(&receiver);
                        slots[index - head] = Slot::Done(result);
                        running -= 1;
                        alone = false;
                        #[cfg(any(test, feature = "write"))]
                        if running == 0 {
                            fan_out = None;
                        }
                        finished(items[index]);
                        continue;
                    }
                }
                let Some(Slot::Done(Some(result))) = slots.pop_front() else {
                    // A task panicked; leaving the scope raises it.
                    return finish(Ok(()));
                };
                // With nothing running beside it, consuming may fan out.
                #[cfg(any(test, feature = "write"))]
                if running == 0 {
                    fan_out = None;
                }
                match result.and_then(|output| consume(items[head], output)) {
                    Ok(()) => consumed(items[head]),
                    Err(error) => return finish(Err(error)),
                }
                head += 1;
            }
        })
    }

    /// Maps `items` on the pool and hands each result to `consume` in order,
    /// on the calling thread, keeping at most `window` items started and not
    /// yet consumed, and mapping no more at once than there are threads. A
    /// slow item holds back only the consumption of the items after it: they
    /// keep starting until the window is full.
    ///
    /// `admit` lets each item in, in order and on the calling thread, and
    /// what it returns goes with the item until it is consumed: a budget's
    /// permit, say, held until the item's result is written. An item may not
    /// wait on what an earlier unconsumed item holds. `admit(item, true)`
    /// comes with nothing of this call's held, and may wait; `admit(item,
    /// false)` returns `None` rather than wait, and is asked again once
    /// something more has finished or been consumed.
    ///
    /// `heavy_consume` says consuming an item can take as long as mapping
    /// one, so the last item maps on the pool while there is something ahead
    /// of it to consume. Otherwise the calling thread maps it, where it may
    /// spawn work of its own.
    #[cfg(any(test, feature = "write"))]
    pub(crate) fn map_slice_windowed<'a, T, A, O, E, D, F, C>(
        items: &'a [T],
        window: usize,
        heavy_consume: bool,
        admit: D,
        map: F,
        consume: C,
    ) -> Result<(), E>
    where
        T: Sync + 'a,
        A: Send,
        O: Send,
        E: Send,
        D: FnMut(&'a T, bool) -> Result<Option<A>, E>,
        F: Fn(&'a T, A) -> Result<O, E> + Sync + Send,
        C: FnMut(&'a T, O) -> Result<(), E>,
    {
        let window = window.max(1);
        let items: Vec<&'a T> = items.iter().collect();
        slide(
            &items,
            window.min(threads()),
            window,
            true,
            heavy_consume,
            admit,
            |_| {},
            |_| {},
            map,
            consume,
        )
    }

    /// How many members to keep in flight at once.
    pub(crate) fn default_window() -> usize {
        threads()
    }

    /// The window [`map_slice_windowed`] keeps by default: a member mapping
    /// on each thread, and three more per thread that may finish behind a
    /// slow one. Their outputs wait in memory until they are written.
    #[cfg(feature = "write")]
    pub(crate) fn sliding_window() -> usize {
        threads().saturating_mul(4)
    }

    /// Runs both, side by side when there is a thread free.
    #[cfg(feature = "write")]
    pub(crate) fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        if !may_nest() {
            return (a(), b());
        }
        rayon::join(a, b)
    }

    /// Runs `run` for each index below `count`, `0` on this thread and the
    /// rest on whichever threads are free.
    ///
    /// For items that never wait on anything themselves. A thread that waits
    /// in the pool takes on whatever work it finds, however long, before it
    /// goes back to what it was waiting in. [`for_each_mut`] splits its items
    /// in halves, and leaves a thread waiting at every split; here only this
    /// thread waits, once its own item is done, so giving it the longest keeps
    /// the wait short.
    #[cfg(feature = "write")]
    pub(crate) fn spread<F>(count: usize, run: F)
    where
        F: Fn(usize) + Sync,
    {
        if count <= 1 {
            (0..count).for_each(run);
            return;
        }
        let run = &run;
        rayon::scope(|scope| {
            for index in 1..count {
                scope.spawn(move |_| run(index));
            }
            run(0);
        });
    }

    /// Tasks that spawn the tasks after them, for work whose steps wait on
    /// each other: nothing waits inside a task, so no thread takes on other
    /// work in the middle of one.
    #[cfg(feature = "write")]
    pub(crate) use rayon::Scope;

    /// Runs `start`, and returns once every task spawned from it is done.
    #[cfg(feature = "write")]
    pub(crate) fn scope<'s>(start: impl FnOnce(&Scope<'s>) + Send) {
        rayon::scope(start);
    }

    /// How many members can be worked on at the same time, within this thread's cap.
    pub(crate) fn threads() -> usize {
        let pool = rayon::current_num_threads().max(1);
        super::ThreadCap::current().map_or(pool, |cap| cap.min(pool))
    }

    /// Whether work inside an item may fan out: not while blocking siblings wait in the pool.
    #[cfg(any(feature = "write", feature = "recovery"))]
    pub(crate) fn may_nest() -> bool {
        #[cfg(test)]
        if PRIVATE_POOL.get() {
            return threads() > 1;
        }
        threads() > 1 && FANNED_OUT.load(Ordering::SeqCst) == 0
    }

    /// Not inside the pool, where members already run side by side, nor at one thread.
    pub(crate) fn may_spawn() -> bool {
        rayon::current_thread_index().is_none() && threads() > 1
    }

    const DEFAULT_BLOCK_DECODE_WORKERS: usize = 8;

    /// None under a cap of one. Members decoding side by side in the pool
    /// share one pool of these workers, so together they add only that many
    /// threads, and the largest of them no longer decodes alone.
    pub(crate) fn block_decode_workers(policy: crate::read_control::DecodeWorkers) -> usize {
        use crate::read_control::DecodeWorkers;
        if super::ThreadCap::current() == Some(1) {
            return 0;
        }
        match policy {
            DecodeWorkers::Serial => 0,
            DecodeWorkers::AtMost(cap) => cap.min(threads()),
            // A worker per thread: the calling thread mostly waits on them.
            // Unit tests take the worker path even on one core.
            DecodeWorkers::Auto if threads() == 1 => usize::from(cfg!(test)),
            DecodeWorkers::Auto => threads().min(DEFAULT_BLOCK_DECODE_WORKERS),
        }
    }
}

#[cfg(any(
    test,
    not(feature = "parallel"),
    all(target_arch = "wasm32", target_os = "unknown")
))]
mod sequential {
    #[cfg(all(
        test,
        feature = "write",
        any(
            not(feature = "parallel"),
            all(target_arch = "wasm32", target_os = "unknown")
        )
    ))]
    pub(crate) fn with_setting<T>(
        setting: &'static std::thread::LocalKey<std::cell::Cell<usize>>,
        value: usize,
        run: impl FnOnce() -> T,
    ) -> T {
        let was = setting.replace(value);
        let result = run();
        setting.set(was);
        result
    }

    /// Process preallocated slots without allocating a separate result vector.
    /// Returns only after every admitted callback has finished.
    #[cfg(any(test, feature = "write", feature = "encryption", feature = "recovery"))]
    pub(crate) fn for_each_mut<T, F>(items: &mut [T], apply: F)
    where
        T: Send,
        F: Fn(usize, &mut T) + Sync + Send,
    {
        items
            .iter_mut()
            .enumerate()
            .for_each(|(index, item)| apply(index, item));
    }

    pub(crate) fn map_prefix<T, O, E, F>(items: Vec<T>, map: F) -> (Vec<O>, Option<E>)
    where
        T: Send,
        O: Send,
        E: Send,
        F: Fn(T) -> Result<O, E> + Sync + Send,
    {
        let mut outputs = Vec::with_capacity(items.len());
        for item in items {
            match map(item) {
                Ok(output) => outputs.push(output),
                Err(error) => return (outputs, Some(error)),
            }
        }
        (outputs, None)
    }

    /// One at a time, in order.
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn map_ordered_with_tickets<T, K, O, E, F, A, D, R, C>(
        items: &[T],
        _window: usize,
        mut admit: A,
        mut finished: D,
        mut consumed: R,
        map: F,
        mut consume: C,
    ) -> Result<(), E>
    where
        T: Copy + Send,
        K: Send,
        O: Send,
        E: Send,
        F: Fn(T, K) -> Result<O, E> + Sync,
        A: FnMut(T, bool) -> Option<K>,
        D: FnMut(T),
        R: FnMut(T),
        C: FnMut(O) -> Result<(), E>,
    {
        for &item in items {
            let ticket = admit(item, true).expect("an idle call always admits");
            let output = map(item, ticket);
            finished(item);
            consume(output?)?;
            consumed(item);
        }
        Ok(())
    }

    /// One at a time, so the window only decides how much output is alive at
    /// once rather than how much work runs at once. Each item opens its own
    /// window, so each is admitted with nothing else of this call's held.
    #[cfg(any(test, feature = "write"))]
    pub(crate) fn map_slice_windowed<'a, T, A, O, E, D, F, C>(
        items: &'a [T],
        _window: usize,
        _heavy_consume: bool,
        mut admit: D,
        map: F,
        mut consume: C,
    ) -> Result<(), E>
    where
        T: Sync + 'a,
        A: Send,
        O: Send,
        E: Send,
        D: FnMut(&'a T, bool) -> Result<Option<A>, E>,
        F: Fn(&'a T, A) -> Result<O, E> + Sync + Send,
        C: FnMut(&'a T, O) -> Result<(), E>,
    {
        for item in items {
            let Some(ticket) = admit(item, true)? else {
                unreachable!("the item that opens a window is always admitted")
            };
            let output = map(item, ticket)?;
            consume(item, output)?;
        }
        Ok(())
    }

    pub(crate) fn default_window() -> usize {
        1
    }

    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn sliding_window() -> usize {
        1
    }

    pub(crate) fn may_spawn() -> bool {
        false
    }

    #[cfg(any(feature = "write", feature = "recovery"))]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn may_nest() -> bool {
        false
    }

    #[cfg(any(test, feature = "write", feature = "recovery"))]
    pub(crate) fn threads() -> usize {
        1
    }

    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        (a(), b())
    }

    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn spread<F>(count: usize, run: F)
    where
        F: Fn(usize) + Sync,
    {
        (0..count).for_each(run);
    }

    #[cfg(feature = "write")]
    type Task<'s> = Box<dyn FnOnce(&Scope<'s>) + 's>;

    /// The tasks still to run.
    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) struct Scope<'s>(std::cell::RefCell<Vec<Task<'s>>>);

    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    impl<'s> Scope<'s> {
        pub(crate) fn spawn(&self, task: impl FnOnce(&Self) + 's) {
            self.0.borrow_mut().push(Box::new(task));
        }
    }

    #[cfg(feature = "write")]
    #[cfg_attr(all(test, feature = "parallel"), allow(dead_code))]
    pub(crate) fn scope<'s>(start: impl FnOnce(&Scope<'s>)) {
        let scope = Scope(std::cell::RefCell::default());
        start(&scope);
        loop {
            let task = scope.0.borrow_mut().pop();
            let Some(task) = task else { return };
            task(&scope);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sequential;

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_thread_cap_bounds_fan_out_until_dropped() {
        use super::{block_decode_workers, default_window, may_spawn, threads, ThreadCap};
        use crate::read_control::DecodeWorkers;
        let uncapped = threads();
        {
            let _one = ThreadCap::set(Some(1));
            assert_eq!(default_window(), 1);
            assert!(!may_spawn());
            assert_eq!(block_decode_workers(DecodeWorkers::Auto), 0);
            assert_eq!(block_decode_workers(DecodeWorkers::AtMost(4)), 0);
            {
                let _unset = ThreadCap::set(None);
                assert_eq!(threads(), 1);
                let _two = ThreadCap::set(Some(2));
                assert_eq!(threads(), uncapped.min(2));
                assert!(block_decode_workers(DecodeWorkers::AtMost(8)) <= 2);
                assert_eq!(block_decode_workers(DecodeWorkers::Auto), threads());
            }
            assert_eq!(threads(), 1);
        }
        assert_eq!(ThreadCap::current(), None);
        assert_eq!(threads(), uncapped);
        let _zero = ThreadCap::set(Some(0));
        assert!(!may_spawn());
    }

    #[cfg(feature = "write")]
    #[test]
    fn read_entry_points_cap_the_calling_thread_for_the_call() {
        use super::ThreadCap;
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar50);
        builder
            .add_bytes(b"a".to_vec(), b"x".to_vec(), None, None)
            .unwrap();
        let archive = crate::ArchiveReader::read(&builder.to_bytes().unwrap()).unwrap();
        let options = crate::ArchiveReadOptions {
            threads: Some(1),
            ..Default::default()
        };
        crate::Archive::open(crate::Input::opened(archive.clone()))
            .unwrap()
            .with(|options| options.threads(1))
            .extract_to(|_: &crate::ArchiveMember| {
                assert_eq!(ThreadCap::current(), Some(1));
                Ok(crate::ExtractionDecision::Extract(
                    Box::new(std::io::sink()),
                ))
            })
            .unwrap();
        archive
            .test_with_options_and_callback(options, |_| {
                assert_eq!(ThreadCap::current(), Some(1));
                Ok(())
            })
            .unwrap();
        assert_eq!(ThreadCap::current(), None);
    }

    #[test]
    fn sequential_slots_and_collect_keep_order_and_stop_on_error() {
        let mut slots = [7, 7, 7];
        sequential::for_each_mut(&mut slots, |index, slot| *slot += index);
        assert_eq!(slots, [7, 8, 9]);
        sequential::for_each_mut::<usize, _>(&mut [], |_, _| panic!("empty callback"));
        let mapped = sequential::map_prefix(vec![3, 1, 2], |x| Ok::<_, ()>(x * 2));
        assert_eq!(mapped, (vec![6, 2, 4], None));
        let empty = sequential::map_prefix(Vec::<usize>::new(), |_| -> Result<usize, ()> {
            panic!("empty map")
        });
        assert_eq!(empty, (vec![], None));
        let visited = std::sync::Mutex::new(Vec::new());
        let mapped = sequential::map_prefix(vec![3, 1, 2], |x| {
            visited.lock().unwrap().push(x);
            if x == 1 {
                Err(11)
            } else {
                Ok(x)
            }
        });
        assert_eq!(mapped, (vec![3], Some(11)));
        assert_eq!(*visited.lock().unwrap(), [3, 1]);
        assert_eq!(sequential::default_window(), 1);
        assert_eq!(sequential::threads(), 1);
        assert!(!sequential::may_spawn());
    }

    #[test]
    fn sequential_windows_publish_in_order_and_preserve_both_failure_kinds() {
        let input = [3, 1, 2];
        for window in [0, 1, 8] {
            let mut emitted = vec![];
            let result: Result<(), ()> = sequential::map_slice_windowed(
                &input,
                window,
                true,
                |_, _| Ok(Some(())),
                |x, ()| Ok(x * 2),
                |x, y| {
                    emitted.push((*x, y));
                    Ok(())
                },
            );
            assert_eq!(result, Ok(()));
            assert_eq!(emitted, [(3, 6), (1, 2), (2, 4)]);
        }
        let mut emitted = vec![];
        let result = sequential::map_slice_windowed(
            &input,
            2,
            true,
            |_, _| Ok(Some(())),
            |x, ()| if *x == 1 { Err(11) } else { Ok(x * 2) },
            |x, y| {
                emitted.push((*x, y));
                Ok(())
            },
        );
        assert_eq!(result, Err(11));
        assert_eq!(emitted, [(3, 6)]);
        let mut emitted = vec![];
        let visited = std::sync::Mutex::new(Vec::new());
        let result = sequential::map_slice_windowed(
            &input,
            2,
            true,
            |_, _| Ok(Some(())),
            |x, ()| {
                visited.lock().unwrap().push(*x);
                Ok(x * 2)
            },
            |x, y| {
                emitted.push((*x, y));
                if *x == 1 {
                    Err(12)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result, Err(12));
        assert_eq!(emitted, [(3, 6), (1, 2)]);
        assert_eq!(*visited.lock().unwrap(), [3, 1]);
        let empty: Result<(), ()> = sequential::map_slice_windowed::<usize, (), usize, _, _, _, _>(
            &[],
            0,
            true,
            |_, _| Ok(Some(())),
            |_, ()| panic!("empty map"),
            |_, _| panic!("empty consume"),
        );
        assert_eq!(empty, Ok(()));
    }

    /// What a windowed map did, in order: `A` for an admission (and whether
    /// it opened a window), `R` for one refused, `C` for a consumption.
    fn admission_log(
        windowed: impl FnOnce(
            &mut dyn FnMut(&usize, bool) -> Result<Option<usize>, ()>,
            &mut dyn FnMut(&usize, usize) -> Result<(), ()>,
        ) -> Result<(), ()>,
    ) -> Vec<String> {
        let log = std::cell::RefCell::new(Vec::new());
        // Refuses 3 and 5 unless they open a window, as a full budget would.
        let mut admit = |item: &usize, opens: bool| {
            let admitted = opens || (*item != 3 && *item != 5);
            let mark = if admitted { "A" } else { "R" };
            log.borrow_mut()
                .push(format!("{mark}{item}{}", if opens { "*" } else { "" }));
            Ok(admitted.then_some(*item * 10))
        };
        let mut consume = |item: &usize, output: usize| {
            assert_eq!(output, item * 10 + 1);
            log.borrow_mut().push(format!("C{item}"));
            Ok(())
        };
        windowed(&mut admit, &mut consume).unwrap();
        log.into_inner()
    }

    #[test]
    fn a_refused_admission_waits_until_nothing_is_held() {
        let input = [1, 2, 3, 4, 5, 6];
        // One at a time, every item is admitted with nothing held and may wait.
        let sequential = admission_log(|admit, consume| {
            sequential::map_slice_windowed(
                &input,
                4,
                true,
                admit,
                |_, ticket| Ok(ticket + 1),
                consume,
            )
        });
        assert_eq!(
            sequential,
            ["A1*", "C1", "A2*", "C2", "A3*", "C3", "A4*", "C4", "A5*", "C5", "A6*", "C6"]
        );
        #[cfg(all(
            feature = "parallel",
            not(all(target_arch = "wasm32", target_os = "unknown"))
        ))]
        {
            // A refused item is asked again as items finish, and is let in
            // with nothing held once everything before it is written. How
            // often it is refused first depends on timing.
            let threaded = admission_log(|admit, consume| {
                super::threaded::map_slice_windowed(
                    &input,
                    4,
                    true,
                    admit,
                    |_, ticket| Ok(ticket + 1),
                    consume,
                )
            });
            let threaded: Vec<_> = threaded
                .into_iter()
                .filter(|entry| !entry.starts_with('R'))
                .collect();
            assert_eq!(
                threaded,
                ["A1*", "A2", "C1", "C2", "A3*", "A4", "C3", "C4", "A5*", "A6", "C5", "C6"]
            );
        }
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn windowed_maps_start_past_a_slow_item_and_consume_in_order() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let fifth_done = AtomicBool::new(false);
        let waited = AtomicBool::new(false);
        let items: Vec<usize> = (0..12).collect();
        let mut consumed = Vec::new();
        let run = || {
            super::threaded::map_slice_windowed(
                &items,
                8,
                true,
                |_, _| Ok::<_, ()>(Some(())),
                |&item, ()| {
                    if item == 0 {
                        // A window consumed whole would never start item 5 while this runs.
                        let start = Instant::now();
                        while !fifth_done.load(Ordering::Acquire)
                            && start.elapsed() < Duration::from_secs(10)
                        {
                            std::thread::yield_now();
                        }
                        waited.store(fifth_done.load(Ordering::Acquire), Ordering::Release);
                    }
                    if item == 5 {
                        fifth_done.store(true, Ordering::Release);
                    }
                    Ok(item)
                },
                |&item, output| {
                    assert_eq!(item, output);
                    consumed.push(item);
                    Ok(())
                },
            )
        };
        pool.install(run).unwrap();
        assert!(waited.load(Ordering::Acquire));
        assert_eq!(consumed, items);
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn windowed_maps_return_a_failed_admission_after_the_items_before_it() {
        let items: Vec<usize> = (0..8).collect();
        let mut consumed = Vec::new();
        let mut asked = Vec::new();
        let result = super::threaded::map_slice_windowed(
            &items,
            3,
            true,
            |&item, _| {
                asked.push(item);
                if item == 4 {
                    Err(item)
                } else {
                    Ok(Some(()))
                }
            },
            |&item, ()| Ok(item),
            |&item, _| {
                consumed.push(item);
                Ok(())
            },
        );
        assert_eq!(result, Err(4));
        assert_eq!(consumed, [0, 1, 2, 3]);
        assert_eq!(
            asked,
            [0, 1, 2, 3, 4],
            "nothing is admitted after a failure"
        );
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_windowed_map_inside_a_pool_of_one_runs_what_it_spawned() {
        let pool = super::private_pool(1);
        let items: Vec<usize> = (0..6).collect();
        for heavy_consume in [false, true] {
            let mut consumed = Vec::new();
            pool.install(|| {
                super::threaded::slide(
                    &items,
                    3,
                    3,
                    false,
                    heavy_consume,
                    |_, _| Ok::<_, ()>(Some(())),
                    |_| {},
                    |_| {},
                    |item, ()| Ok(item),
                    |item, output| {
                        assert_eq!(item, output);
                        consumed.push(item);
                        Ok(())
                    },
                )
            })
            .unwrap();
            assert_eq!(consumed, items);
        }
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn a_heavy_consume_runs_beside_the_last_item_mapping() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        // Mapping the last item on the calling thread before consuming the
        // first would leave each of these waiting out the timeout. The pool
        // is shared with every other test, so it may be slow to pick up the
        // last item; the timeout is long, and passing never waits it out.
        fn waits_for(flag: &AtomicBool) -> bool {
            let start = Instant::now();
            while !flag.load(Ordering::Acquire) {
                if start.elapsed() > Duration::from_secs(60) {
                    return false;
                }
                std::thread::yield_now();
            }
            true
        }
        let caller = std::thread::current().id();
        let (consuming, mapping_last) = (AtomicBool::new(false), AtomicBool::new(false));
        let mut overlapped = Vec::new();
        super::threaded::map_slice_windowed(
            &[0, 1],
            2,
            true,
            |_, _| Ok::<_, ()>(Some(())),
            |&item, ()| {
                if item == 0 {
                    return Ok(true);
                }
                mapping_last.store(true, Ordering::Release);
                Ok(waits_for(&consuming) && std::thread::current().id() != caller)
            },
            |&item, overlapped_here| {
                if item == 0 {
                    consuming.store(true, Ordering::Release);
                    overlapped.push(waits_for(&mapping_last));
                } else {
                    overlapped.push(overlapped_here);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(overlapped, [true, true]);

        // With nothing ahead of it, or a light consume, the calling thread
        // maps the last item, and may spawn work of its own there.
        let on_caller = |items: &[usize], heavy_consume| {
            let mut last = None;
            super::threaded::map_slice_windowed(
                items,
                2,
                heavy_consume,
                |_, _| Ok::<_, ()>(Some(())),
                |_, ()| Ok(std::thread::current().id() == caller),
                |_, on_caller| {
                    last = Some(on_caller);
                    Ok(())
                },
            )
            .unwrap();
            last
        };
        assert_eq!(on_caller(&[0], true), Some(true));
        assert_eq!(on_caller(&[0, 1], false), Some(true));

        // One thread at a time still maps every item and consumes in order.
        let _one = super::ThreadCap::set(Some(1));
        let items: Vec<usize> = (0..6).collect();
        let mut consumed = Vec::new();
        super::threaded::map_slice_windowed(
            &items,
            4,
            true,
            |_, _| Ok::<_, ()>(Some(())),
            |&item, ()| Ok(item),
            |&item, output| {
                assert_eq!(item, output);
                consumed.push(item);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(consumed, items);
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn ordered_maps_start_past_a_slow_item_and_consume_in_order() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let fourth_done = AtomicBool::new(false);
        let waited = AtomicBool::new(false);
        let mut consumed = Vec::new();
        let (mut admitted, mut finished, mut released) = (0, 0, 0);
        let mut last_on_caller = false;
        pool.install(|| {
            let caller = std::thread::current().id();
            super::map_ordered(
                &[0, 1, 2, 3, 4, 5, 6],
                2,
                |_, _| {
                    admitted += 1;
                    true
                },
                |_| finished += 1,
                |_| released += 1,
                |item| {
                    if item == 0 {
                        // A batch of two would never start item 4 while this runs.
                        let start = Instant::now();
                        while !fourth_done.load(Ordering::Acquire)
                            && start.elapsed() < Duration::from_secs(10)
                        {
                            std::thread::yield_now();
                        }
                        waited.store(fourth_done.load(Ordering::Acquire), Ordering::Release);
                    }
                    if item == 4 {
                        fourth_done.store(true, Ordering::Release);
                    }
                    Ok::<_, ()>((item, std::thread::current().id() == caller))
                },
                |(item, on_caller)| {
                    consumed.push(item);
                    last_on_caller = on_caller;
                    Ok(())
                },
            )
        })
        .unwrap();
        assert!(waited.load(Ordering::Acquire));
        assert_eq!(consumed, [0, 1, 2, 3, 4, 5, 6]);
        assert!(last_on_caller, "the last item maps on the calling thread");
        assert_eq!((admitted, finished, released), (7, 7, 7));
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn ordered_maps_consume_the_prefix_ahead_of_a_failure() {
        for fail_in_consume in [false, true] {
            let mut consumed = Vec::new();
            let result = super::map_ordered(
                &[0, 1, 2, 3, 4, 5, 6, 7],
                3,
                |_, _| true,
                |_| {},
                |_| {},
                |item| {
                    if item == 3 && !fail_in_consume {
                        Err(item)
                    } else {
                        Ok(item)
                    }
                },
                |item| {
                    if item == 3 {
                        return Err(30);
                    }
                    consumed.push(item);
                    Ok(())
                },
            );
            assert_eq!(result, Err(if fail_in_consume { 30 } else { 3 }));
            assert_eq!(consumed, [0, 1, 2]);
        }
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn ordered_maps_wait_for_room_and_admit_when_idle() {
        use std::cell::Cell;
        // Each item holds one unit until consumed, against a limit of two;
        // item 2 is over the limit alone and starts only when nothing is held.
        let held = Cell::new(0u32);
        let mut most = 0;
        let mut consumed = Vec::new();
        let costs = [1u32, 1, 5, 1, 1, 1];
        super::map_ordered(
            &[0usize, 1, 2, 3, 4, 5],
            4,
            |item, idle| {
                let cost = costs[item];
                if !idle && held.get() + cost > 2 {
                    return false;
                }
                assert!(!idle || held.get() == 0);
                held.set(held.get() + cost);
                most = most.max(held.get());
                true
            },
            |_| {},
            |item| held.set(held.get() - costs[item]),
            Ok::<_, ()>,
            |item| {
                consumed.push(item);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(consumed, [0, 1, 2, 3, 4, 5]);
        assert_eq!(held.get(), 0);
        assert_eq!(most, 5);
    }

    #[cfg(all(
        feature = "parallel",
        not(all(target_arch = "wasm32", target_os = "unknown"))
    ))]
    #[test]
    fn threaded_windows_preserve_order_and_wait_for_admitted_callbacks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        let input = [3, 1, 2, 4];
        let active = AtomicUsize::new(0);
        struct Active<'a>(&'a AtomicUsize);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        for window in [0, 1, 2, 8] {
            let mut emitted = Vec::new();
            let result: Result<(), ()> = super::threaded::map_slice_windowed(
                &input,
                window,
                true,
                |_, _| Ok(Some(())),
                |x, ()| {
                    active.fetch_add(1, Ordering::Relaxed);
                    let _active = Active(&active);
                    Ok(x * 2)
                },
                |x, y| {
                    emitted.push((*x, y));
                    Ok(())
                },
            );
            assert_eq!(result, Ok(()));
            assert_eq!(emitted, [(3, 6), (1, 2), (2, 4), (4, 8)]);
            assert_eq!(active.load(Ordering::Acquire), 0);
        }
        let mut emitted = Vec::new();
        let result = super::threaded::map_slice_windowed(
            &input,
            2,
            true,
            |_, _| Ok(Some(())),
            |x, ()| {
                active.fetch_add(1, Ordering::Relaxed);
                let _active = Active(&active);
                if *x == 2 {
                    Err(11)
                } else {
                    Ok(x * 2)
                }
            },
            |x, y| {
                emitted.push((*x, y));
                Ok(())
            },
        );
        assert_eq!(result, Err(11));
        // A mapping failure is returned after the items before it are
        // published, and every admitted mapping has returned.
        assert_eq!(emitted, [(3, 6), (1, 2)]);
        assert_eq!(active.load(Ordering::Acquire), 0);

        let visited = Mutex::new(Vec::new());
        emitted.clear();
        let result = super::threaded::map_slice_windowed(
            &input,
            2,
            true,
            |_, _| Ok(Some(())),
            |x, ()| {
                visited.lock().unwrap().push(*x);
                Ok(x * 2)
            },
            |x, y| {
                emitted.push((*x, y));
                if *x == 1 {
                    Err(12)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result, Err(12));
        assert_eq!(emitted, [(3, 6), (1, 2)]);
        let visited = visited.into_inner().unwrap();
        // 2 may have started beside 1 before 1's output failed; 4 is past the
        // window while 1 is unconsumed, so it never starts.
        assert!(visited.contains(&3) && visited.contains(&1), "{visited:?}");
        assert!(
            !visited.contains(&4),
            "nothing past the window starts after a consumer failure"
        );

        emitted.clear();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), ()> = super::threaded::map_slice_windowed(
                &input,
                2,
                true,
                |_, _| Ok(Some(())),
                |x, ()| {
                    active.fetch_add(1, Ordering::Relaxed);
                    let _active = Active(&active);
                    assert_ne!(*x, 2, "injected map panic");
                    Ok(x * 2)
                },
                |x, y| {
                    emitted.push((*x, y));
                    Ok(())
                },
            );
        }));
        assert!(result.is_err());
        assert_eq!(emitted, [(3, 6), (1, 2)]);
        assert_eq!(active.load(Ordering::Acquire), 0);
        let empty: Result<(), ()> =
            super::threaded::map_slice_windowed::<usize, (), usize, _, _, _, _>(
                &[],
                0,
                true,
                |_, _| Ok(Some(())),
                |_, ()| panic!("empty map"),
                |_, _| panic!("empty consume"),
            );
        assert_eq!(empty, Ok(()));
    }
}
