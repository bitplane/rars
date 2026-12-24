// Exporting a C function table means dereferencing the pointers a C caller
// passes in; that is all the `unsafe` here does.
#![allow(unsafe_code)]

use pyo3::prelude::*;
use pyo3::types::PyCapsule;
use std::ffi::{c_int, c_void, CStr};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

const CAPSULE: &CStr = c"rars_positional_io";
const VERSION: u32 = 1;

const OS: i32 = 1;
const CLOSED: i32 = 2;
const OTHER: i32 = 3;
const HELD: i32 = 4;

/// Something a C caller reads and writes by offset without the GIL.
pub(crate) trait PositionalIo: Send + Sync + 'static {
    fn size(&self) -> Result<u64, Fault>;
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<(), Fault>;
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), Fault>;
}

pub(crate) enum Fault {
    Os(i32, String),
    Closed,
    Other(String),
    /// All of this write landed, but not bytes held from an earlier one; with its errno, if any.
    Held(i32, String),
}

impl Fault {
    pub(crate) fn io(error: &io::Error, message: String) -> Self {
        match error.raw_os_error() {
            Some(code) => Self::Os(code, message),
            None => Self::Other(message),
        }
    }
}

#[repr(C)]
struct CFault {
    kind: i32,
    code: i32,
    message: [u8; 256],
}

#[repr(C)]
struct Table {
    version: u32,
    struct_size: u32,
    // `void *self`: an integer, so the table is `Send` for the capsule to own.
    target: usize,
    size: extern "C" fn(*const c_void, *mut u64, *mut CFault) -> c_int,
    read_at: extern "C" fn(*const c_void, u64, *mut c_void, usize, *mut CFault) -> c_int,
    write_at: extern "C" fn(*const c_void, u64, *const c_void, usize, *mut CFault) -> c_int,
}

// The table first, so the capsule's pointer is the table's.
#[repr(C)]
struct Owned<T> {
    table: Table,
    // Keeps the table's `self` alive for as long as the capsule is.
    _target: Arc<T>,
}

pub(crate) fn capsule<'py, T: PositionalIo>(
    py: Python<'py>,
    target: &Arc<T>,
) -> PyResult<Bound<'py, PyCapsule>> {
    let table = Table {
        version: VERSION,
        struct_size: std::mem::size_of::<Table>() as u32,
        target: Arc::as_ptr(target) as usize,
        size: size::<T>,
        read_at: read_at::<T>,
        write_at: write_at::<T>,
    };
    let owned = Owned {
        table,
        _target: Arc::clone(target),
    };
    PyCapsule::new_with_value(py, owned, CAPSULE)
}

fn call<T: PositionalIo>(
    target: *const c_void,
    error: *mut CFault,
    body: impl FnOnce(&T) -> Result<(), Fault>,
) -> c_int {
    if target.is_null() {
        return report(error, Fault::Other("null self pointer".into()));
    }
    // SAFETY: `target` came from `capsule`, and the protocol has the caller
    // hold the capsule's object, which owns an `Arc` of it, while it calls.
    let target = unsafe { &*target.cast::<T>() };
    match catch_unwind(AssertUnwindSafe(|| body(target))) {
        Ok(Ok(())) => 0,
        Ok(Err(fault)) => report(error, fault),
        Err(_) => report(error, Fault::Other("positional I/O call panicked".into())),
    }
}

fn report(error: *mut CFault, fault: Fault) -> c_int {
    if error.is_null() {
        return -1;
    }
    let (kind, code, message) = match fault {
        Fault::Os(code, message) => (OS, code, message),
        Fault::Closed => (CLOSED, 0, String::new()),
        Fault::Other(message) => (OTHER, 0, message),
        Fault::Held(code, message) => (HELD, code, message),
    };
    let mut filled = CFault {
        kind,
        code,
        message: [0; 256],
    };
    let mut end = message.len().min(filled.message.len() - 1);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    filled.message[..end].copy_from_slice(&message.as_bytes()[..end]);
    // SAFETY: the caller passes a writable `rars_positional_io_error`.
    unsafe { error.write(filled) };
    -1
}

extern "C" fn size<T: PositionalIo>(
    target: *const c_void,
    out: *mut u64,
    error: *mut CFault,
) -> c_int {
    call::<T>(target, error, |target| {
        let size = target.size()?;
        if out.is_null() {
            return Err(Fault::Other("null size pointer".into()));
        }
        // SAFETY: non-null, and the caller passes a writable `uint64_t`.
        unsafe { out.write(size) };
        Ok(())
    })
}

extern "C" fn read_at<T: PositionalIo>(
    target: *const c_void,
    offset: u64,
    buffer: *mut c_void,
    length: usize,
    error: *mut CFault,
) -> c_int {
    call::<T>(target, error, |target| {
        if length == 0 {
            return target.read_at(offset, &mut []);
        }
        if buffer.is_null() {
            return Err(Fault::Other("null buffer".into()));
        }
        let buffer = buffer.cast::<u8>();
        // SAFETY: the caller passes `length` writable bytes it does not touch
        // during the call; zeroed first, as C need not have initialised them.
        let buffer = unsafe {
            buffer.write_bytes(0, length);
            std::slice::from_raw_parts_mut(buffer, length)
        };
        target.read_at(offset, buffer)
    })
}

extern "C" fn write_at<T: PositionalIo>(
    target: *const c_void,
    offset: u64,
    data: *const c_void,
    length: usize,
    error: *mut CFault,
) -> c_int {
    call::<T>(target, error, |target| {
        if length == 0 {
            return target.write_at(offset, &[]);
        }
        if data.is_null() {
            return Err(Fault::Other("null buffer".into()));
        }
        // SAFETY: the caller passes `length` readable bytes it does not change during the call.
        let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
        target.write_at(offset, data)
    })
}
