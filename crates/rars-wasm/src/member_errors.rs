//! Members that fail, reported to a JavaScript callback while one engine call
//! carries on past them.
//!
//! The core's member error handler must be `Sync`, which a JavaScript function
//! isn't. The engine runs on one thread, so the callback lives in a
//! thread-local for the length of the call, as the progress callback does, and
//! what the core holds is a plain function.

use crate::{callbacks, delivery};
use rars_rs::filename::LegacyNameEncoding;
use rars_rs::{ArchiveMember, Error, ErrorKind, ExtractionErrorAction as Action, Result};
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

#[derive(Clone)]
struct Report {
    callback: js_sys::Function,
    encoding: Option<LegacyNameEncoding>,
    keep_broken: bool,
}

thread_local! {
    static REPORT: RefCell<Option<Report>> = const { RefCell::new(None) };
}

/// One call's report, in force until it is dropped.
pub(crate) struct Reporting(());

impl Reporting {
    /// Starts reporting to `callback`, or returns `None` without one, when a
    /// failed member ends the call.
    pub(crate) fn start(
        callback: Option<js_sys::Function>,
        encoding: Option<LegacyNameEncoding>,
        keep_broken: bool,
    ) -> Option<Self> {
        let callback = callback?;
        REPORT.with(|slot| {
            *slot.borrow_mut() = Some(Report {
                callback,
                encoding,
                keep_broken,
            })
        });
        Some(Self(()))
    }
}

impl Drop for Reporting {
    fn drop(&mut self) {
        REPORT.with(|slot| *slot.borrow_mut() = None);
    }
}

/// Gives the callback the error, naming the member, and carries on unless it
/// throws. A password that opens nothing or an I/O error ends the call, as in
/// Python and the CLI.
pub(crate) fn handle(member: &ArchiveMember, error: &Error) -> Result<Action> {
    if error.ends_extraction() {
        return Ok(Action::Abort);
    }
    // Taken out of the slot so the callback runs with nothing borrowed.
    let Some(report) = REPORT.with(|slot| slot.borrow().clone()) else {
        return Ok(Action::Abort);
    };
    let name = match member.decoded_name(report.encoding) {
        Ok(name) => String::from_utf8_lossy(&name).into_owned(),
        Err(_) => String::from_utf8_lossy(&member.meta.name).into_owned(),
    };
    // What the worker refused the member for, if it did, says more than the core's error.
    let record =
        callbacks::take_raised().unwrap_or_else(|| crate::js_error(delivery::cause(error.clone())));
    crate::set_error_field(&record, "member", &name.into());
    if let Err(thrown) = report.callback.call1(&JsValue::NULL, &record) {
        callbacks::keep(thrown);
        return Ok(Action::Abort);
    }
    // A member that failed on its password has nothing of its own to keep.
    let password = matches!(
        error.kind(),
        ErrorKind::PasswordRequired | ErrorKind::BadPassword
    );
    delivery::failed(report.keep_broken && !password)?;
    Ok(Action::Continue)
}
