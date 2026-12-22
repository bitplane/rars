//! Writing to stdout without the panic `println!` answers a failed write with.

use std::io::{Error, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The status unrar ends with when the reader of its stdout goes away: it
/// dies of SIGPIPE, which a shell reports as 128 + 13. Raising the signal
/// needs `unsafe`, so this exits with the number instead.
pub(crate) const BROKEN_PIPE: i32 = 141;

/// Set once whatever reads stdout has closed it. Nothing more is written to it.
static CLOSED: AtomicBool = AtomicBool::new(false);

/// The first other error, such as a full disk behind a redirected stdout.
static FAILED: Mutex<Option<Error>> = Mutex::new(None);

/// Forgets what an earlier run in this process noted.
pub(crate) fn reset() {
    CLOSED.store(false, Ordering::Relaxed);
    crate::lock(&FAILED).take();
}

pub(crate) fn closed() -> bool {
    CLOSED.load(Ordering::Relaxed)
}

pub(crate) fn note_error(error: &Error) {
    if error.kind() == ErrorKind::BrokenPipe {
        CLOSED.store(true, Ordering::Relaxed);
    } else {
        crate::lock(&FAILED).get_or_insert_with(|| {
            error
                .raw_os_error()
                .map_or_else(|| error.kind().into(), Error::from_raw_os_error)
        });
    }
}

/// Flushes stdout and returns the first error writing to it, other than its
/// reader having gone.
pub(crate) fn finish() -> Option<Error> {
    if let Err(error) = std::io::stdout().flush() {
        note_error(&error);
    }
    crate::lock(&FAILED).take()
}

pub(crate) fn write(text: std::fmt::Arguments<'_>) {
    if closed() {
        return;
    }
    if let Err(error) = std::io::stdout().lock().write_fmt(text) {
        note_error(&error);
    }
}

/// Fails once stdout is gone, to end a run that only prints.
pub(crate) fn check() -> rars::Result<()> {
    if closed() {
        return Err(Error::from(ErrorKind::BrokenPipe).into());
    }
    Ok(())
}

/// `println!`, noting a failed write rather than panicking.
macro_rules! say {
    ($($text:tt)*) => {
        $crate::stdout::write(format_args!("{}\n", format_args!($($text)*)))
    };
}
pub(crate) use say;
