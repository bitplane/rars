// What an extraction that stopped left on disk, on whatever it threw that can carry it.
function withWritten(error, written) {
  if (written !== undefined && typeof error === "object" && error !== null) {
    try { error.written = written; } catch {}
  }
  return error;
}

export function createClient(spawnWorker) {
  let worker;
  let sequence = 0;
  let active;
  let idleTimer;
  const queue = [];
  let errorFactory = (error) => error;

  function stopWorker() {
    const stopped = worker;
    worker = undefined;
    stopped?.terminate();
  }

  function detach(task) {
    if (task.signal && task.abort) task.signal.removeEventListener("abort", task.abort);
  }

  function ensureWorker() {
    if (idleTimer !== undefined) {
      clearTimeout(idleTimer);
      idleTimer = undefined;
    }
    if (worker) return worker;
    const current = spawnWorker();
    worker = current;
    current.onMessage((message) => {
      if (worker === current) handleMessage(message);
    });
    current.onError((error) => {
      if (worker !== current) return;
      const failed = active;
      stopWorker();
      // A worker script that can't be loaded is an event without a message.
      if (failed) finish(failed, () => failed.reject(errorFactory({
        code: "WORKER_FAILED", message: error.message ?? "the worker could not be loaded",
      })));
    });
    return worker;
  }

  function finish(task, callback) {
    detach(task);
    active = undefined;
    callback();
    runNext();
    if (!active && queue.length === 0 && worker) {
      idleTimer = setTimeout(() => {
        stopWorker();
        idleTimer = undefined;
      }, 30_000);
      idleTimer.unref?.();
    }
  }

  // Ends the active task with `error`. One that can stop where it can say what it wrote
  // is asked to, and the error carries that; any other is stopped wherever it has got to.
  function stopTask(task, error) {
    if (task.stop === undefined) {
      stopWorker();
      finish(task, () => task.reject(error));
      return;
    }
    if (task.stopping !== undefined) return;
    task.stopping = error;
    detach(task);
    Atomics.store(task.stop, 0, 1);
  }

  function handleMessage(message) {
    if (!active || message.id !== active.id) return;
    const task = active;
    if (task.stopping !== undefined) {
      if (message.progress || message.memberError) return;
      const written = message.error ? message.error.written : message.result?.written;
      finish(task, () => task.reject(withWritten(task.stopping, written)));
      return;
    }
    if (message.progress) {
      try {
        task.onProgress?.(message.progress);
      } catch (error) {
        if (active === task) stopTask(task, error);
      }
      return;
    }
    // A failed member the engine went past. What the callback throws ends the call; the
    // engine doesn't wait for the callback, so it stops wherever it has got to.
    if (message.memberError) {
      try {
        task.onMemberError?.(errorFactory(message.memberError));
      } catch (error) {
        if (active === task) stopTask(task, error);
      }
      return;
    }
    if (message.error) {
      finish(task, () => task.reject(errorFactory(message.error)));
    } else {
      finish(task, () => task.resolve(message.result));
    }
  }

  function abortTask(task) {
    const abortError = new DOMException("The operation was aborted", "AbortError");
    if (active === task) {
      stopTask(task, abortError);
      return;
    }
    const index = queue.indexOf(task);
    if (index >= 0) queue.splice(index, 1);
    detach(task);
    task.reject(withWritten(abortError, task.stop === undefined ? undefined : []));
  }

  function runNext() {
    while (!active && queue.length > 0) {
      const task = queue.shift();
      active = task;
      try {
        // The engine reports bytes only to a caller that asked for progress, and carries
        // on past failed members only for one that asked to hear of them.
        ensureWorker().post({
          id: task.id, operation: task.operation, payload: task.payload,
          progress: typeof task.onProgress === "function",
          memberErrors: typeof task.onMemberError === "function",
        }, task.transfer ?? []);
      } catch (error) {
        if (active !== task) continue;
        stopWorker();
        detach(task);
        active = undefined;
        task.reject(errorFactory({ code: "WORKER_FAILED", message: error.message }));
      }
    }
  }

  return {
    setErrorFactory(factory) { errorFactory = factory; },
    request(operation, payload, options = {}) {
      return new Promise((resolve, reject) => {
        const stop = options.stoppable && typeof SharedArrayBuffer === "function"
          ? new Int32Array(new SharedArrayBuffer(4))
          : undefined;
        const task = {
          id: ++sequence,
          operation,
          payload: stop === undefined ? payload : { ...payload, stop },
          stop,
          resolve,
          reject,
          signal: options.signal,
          onProgress: options.onProgress,
          onMemberError: options.onMemberError,
          transfer: options.transfer,
        };
        if (task.signal?.aborted) {
          reject(withWritten(new DOMException("The operation was aborted", "AbortError"), stop && []));
          return;
        }
        task.abort = () => abortTask(task);
        task.signal?.addEventListener("abort", task.abort, { once: true });
        queue.push(task);
        runNext();
      });
    },
  };
}
