// The one module allowed `unsafe`. Callers outside it see only safe functions.
#![allow(unsafe_code)]

pub(crate) mod positional_io;
