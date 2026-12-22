//! What Ctrl-C and SIGTERM do while a command has temporary files or
//! half-written ones out: the work is cancelled, which removes them, and then
//! the process ends by the signal, so callers see what they would have seen
//! had it not been caught. A second signal ends it at once.
//!
//! No handler is installed until [`hold`] is first called, and outside of a
//! hold a signal acts as if there were none.

use rars::ReadCancellation;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, LazyLock, OnceLock};
use std::time::Duration;

/// The status of a Windows process that Ctrl-C ended.
#[cfg(windows)]
const CONTROL_C_EXIT: i32 = 0xC000_013A_u32 as i32;

/// Off while something holds signals.
static NOT_HELD: AtomicBool = AtomicBool::new(true);
/// The signal that came during a hold, or 0.
static CAUGHT: AtomicUsize = AtomicUsize::new(0);

/// Set once a signal has been caught.
struct Stop {
    flag: Arc<AtomicBool>,
    token: ReadCancellation,
}

static STOP: LazyLock<Stop> = LazyLock::new(|| {
    let flag = Arc::new(AtomicBool::new(false));
    Stop {
        token: Arc::clone(&flag).into(),
        flag,
    }
});

/// Cancelled once a signal has been caught.
pub(crate) fn token() -> &'static ReadCancellation {
    &STOP.token
}

/// While this lives, a signal only cancels [`token`]; dropping it then ends
/// the process. Whatever cleans up has to be dropped before it.
pub(crate) struct Held(());

pub(crate) fn hold() -> Held {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        [SIGINT, SIGTERM]
            .into_iter()
            .all(|signal| ignored(signal) || install(signal).is_ok())
    });
    NOT_HELD.store(!installed, Ordering::SeqCst);
    Held(())
}

impl Drop for Held {
    fn drop(&mut self) {
        NOT_HELD.store(true, Ordering::SeqCst);
        let signal = CAUGHT.load(Ordering::SeqCst);
        if signal != 0 {
            end(signal as i32);
        }
    }
}

/// Handlers run in the order they are registered.
fn install(signal: i32) -> std::io::Result<()> {
    end_if(signal, &NOT_HELD)?;
    end_if(signal, Arc::clone(&STOP.flag))?;
    flag::register_usize(signal, &CAUGHT, signal as usize)?;
    flag::register(signal, Arc::clone(&STOP.flag))?;
    Ok(())
}

/// Ends the process at the signal if `condition` is true by then.
fn end_if<F>(signal: i32, condition: F) -> std::io::Result<()>
where
    F: flag::BorrowSignalSafe<AtomicBool> + Send + Sync + 'static,
{
    #[cfg(windows)]
    flag::register_conditional_shutdown(signal, CONTROL_C_EXIT, condition)?;
    #[cfg(not(windows))]
    flag::register_conditional_default(signal, condition)?;
    Ok(())
}

fn end(signal: i32) -> ! {
    #[cfg(windows)]
    let status = {
        let _ = signal;
        CONTROL_C_EXIT
    };
    #[cfg(not(windows))]
    let status = {
        let _ = signal_hook::low_level::emulate_default_handler(signal);
        128 + signal
    };
    std::process::exit(status)
}

/// Whether the process was started with `signal` ignored, as a shell script
/// starts a job in the background: a handler would make it stop the job.
/// Only Linux says without `unsafe`.
fn ignored(signal: i32) -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .is_some_and(|mask| mask & (1 << (signal - 1)) != 0)
        })
}

/// Runs `read`, which waits for an answer, giving it up once a signal has
/// been caught: that doesn't interrupt a read of stdin.
pub(crate) fn wait_for<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    if NOT_HELD.load(Ordering::SeqCst) {
        return Some(read());
    }
    let (sender, answer) = mpsc::channel();
    std::thread::spawn(move || sender.send(read()));
    loop {
        match answer.recv_timeout(Duration::from_millis(20)) {
            Ok(answer) => return Some(answer),
            Err(mpsc::RecvTimeoutError::Timeout) if !token().is_cancelled() => {}
            Err(_) => return None,
        }
    }
}
