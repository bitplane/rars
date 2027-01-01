//! Progress reported to a JavaScript callback while one engine call runs.
//!
//! The core's progress trait must be `Send + Sync`, which a JavaScript function
//! isn't. The engine runs on one thread, so the callback lives in a thread-local
//! for the length of the call, and what the core holds only reports to it.

use std::cell::RefCell;
use std::sync::Mutex;
use wasm_bindgen::prelude::*;

thread_local! {
    static CALLBACK: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
}

/// Runs `run` with `callback` receiving `(phase, completed, total)`, `total` undefined while unknown.
pub(crate) fn watching<T>(callback: Option<js_sys::Function>, run: impl FnOnce() -> T) -> T {
    CALLBACK.with(|slot| *slot.borrow_mut() = callback);
    let result = run();
    CALLBACK.with(|slot| *slot.borrow_mut() = None);
    result
}

pub(crate) fn active() -> bool {
    CALLBACK.with(|slot| slot.borrow().is_some())
}

/// Returns what the callback threw. Only a read stops for that; the worker stops writes.
fn report(phase: &str, completed: u64, total: Option<u64>) -> Result<(), JsValue> {
    CALLBACK.with(|slot| {
        let slot = slot.borrow();
        let Some(callback) = slot.as_ref() else {
            return Ok(());
        };
        let total = total.map_or(JsValue::UNDEFINED, |total| (total as f64).into());
        let completed = (completed as f64).into();
        callback
            .call3(&JsValue::NULL, &phase.into(), &completed, &total)
            .map(drop)
    })
}

/// The core's write progress, named with Python's phases.
pub(crate) struct WriteReporter;

fn phase(operation: rars_rs::WriteOperation) -> &'static str {
    match operation {
        rars_rs::WriteOperation::Staging => "staging",
        rars_rs::WriteOperation::Compression => "compressing",
        rars_rs::WriteOperation::Recovery => "protecting",
        _ => "writing",
    }
}

impl rars_rs::WriteProgress for WriteReporter {
    fn report(&self, event: rars_rs::WriteProgressEvent<'_>) {
        use rars_rs::WriteProgressEvent as Event;
        let _ = match event {
            Event::OperationStarted {
                operation,
                total_bytes,
                ..
            } => report(phase(operation), 0, total_bytes),
            Event::Advanced {
                operation,
                completed_bytes,
                total_bytes,
                ..
            } => report(phase(operation), completed_bytes, Some(total_bytes)),
            Event::BytesWritten { completed_bytes } => report("writing", completed_bytes, None),
            Event::OperationFinished {
                operation,
                total_bytes: Some(total),
                ..
            } => report(phase(operation), total, Some(total)),
            _ => Ok(()),
        };
    }
}

/// The core's read progress, for a call that stops when the callback throws.
pub(crate) struct ReadReporter {
    phase: &'static str,
    pub(crate) stop: rars_rs::ReadCancellation,
    completed: Mutex<u64>,
}

impl ReadReporter {
    pub(crate) fn new(phase: &'static str) -> Self {
        Self {
            phase,
            stop: rars_rs::ReadCancellation::new(),
            completed: Mutex::new(0),
        }
    }
}

impl rars_rs::ReadProgress for ReadReporter {
    fn report(&self, event: rars_rs::ReadProgressEvent<'_>) {
        use rars_rs::ReadProgressEvent as Event;
        let mut completed = self.completed.lock().expect("one thread reports");
        let total = match event {
            Event::Started { total_bytes, .. } => total_bytes,
            Event::Advanced {
                completed_bytes,
                total_bytes,
            } => {
                *completed = completed_bytes;
                total_bytes
            }
            // While volumes were arriving there was no total.
            Event::Finished => Some(*completed),
            _ => return,
        };
        if let Err(thrown) = report(self.phase, *completed, total) {
            crate::callbacks::keep(thrown);
            self.stop.cancel();
        }
    }
}
