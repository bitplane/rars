use rars_rs::{Error, Input, Result};
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

// What the core calls back must be `Send` or `Sync`, which nothing of JavaScript's is. The
// engine has one thread, so they are kept here while a call needs them.
thread_local! {
    static RAISED: RefCell<Option<JsValue>> = const { RefCell::new(None) };
    static LATER_VOLUME: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
}

/// An error that ends the call, which then throws what the callback threw.
pub(crate) fn raise(thrown: JsValue) -> Error {
    keep(thrown);
    std::io::Error::other("a callback threw").into()
}

pub(crate) fn keep(thrown: JsValue) {
    RAISED.with(|slot| {
        slot.borrow_mut().get_or_insert(thrown);
    });
}

pub(crate) fn take_raised() -> Option<JsValue> {
    RAISED.with(|slot| slot.borrow_mut().take())
}

/// What a call throws: what a callback threw, if one did, for the error it caused.
pub(crate) fn outcome<T>(result: Result<T>) -> std::result::Result<T, JsValue> {
    match take_raised() {
        Some(thrown) => Err(thrown),
        None => result.map_err(crate::js_error),
    }
}

/// Has [`later_volume`] ask `find(index)` for as long as this lives.
pub(crate) struct LaterVolumes(());

impl LaterVolumes {
    pub(crate) fn from(find: js_sys::Function) -> Self {
        LATER_VOLUME.with(|slot| *slot.borrow_mut() = Some(find));
        Self(())
    }
}

impl Drop for LaterVolumes {
    fn drop(&mut self) {
        LATER_VOLUME.with(|slot| *slot.borrow_mut() = None);
    }
}

/// Volume `index` of the set, counting the first as 0, or None when there is no more of it.
pub(crate) fn later_volume(index: usize) -> Option<Result<Input>> {
    let find = LATER_VOLUME.with(|slot| slot.borrow().clone())?;
    match find.call1(&JsValue::NULL, &(index as f64).into()) {
        Ok(volume) if volume.is_undefined() || volume.is_null() => None,
        Ok(volume) => Some(match volume.dyn_into::<js_sys::Uint8Array>() {
            Ok(bytes) => Ok(Input::Bytes(bytes.to_vec())),
            Err(_) => Err(Error::InvalidArgument("a volume must be a Uint8Array")),
        }),
        Err(thrown) => Some(Err(raise(thrown))),
    }
}
