// The one module allowed `unsafe`. Callers outside it see only safe functions.
#![allow(unsafe_code)]

pub(crate) mod simd;
#[cfg(windows)]
pub(crate) mod windows;
