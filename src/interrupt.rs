//! Ctrl-C (and SIGTERM, SIGHUP): the first asks the running IDA operation
//! to stop (`/cancel_operation`); a second exits at once.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

static REQUESTED: AtomicBool = AtomicBool::new(false);
static HANDLED: AtomicBool = AtomicBool::new(false);
static INSTALL: Once = Once::new();

extern "C" fn on_signal(_: libc::c_int) {
    if REQUESTED.swap(true, Ordering::SeqCst) {
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(130) };
    }
}

pub fn install() {
    INSTALL.call_once(|| {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the handler only touches an atomic and calls _exit.
            unsafe { libc::signal(sig, on_signal as *const () as libc::sighandler_t) };
        }
    });
}

/// Ctrl-C asked the command to stop, and it has not taken that yet
/// (`handled`): IDA calls are cancelled.
#[must_use]
pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst) && !HANDLED.load(Ordering::SeqCst)
}

/// The command stops for the Ctrl-C: the IDA calls that end its work (the
/// close of a process it started) run uncancelled. A second Ctrl-C still
/// exits at once.
pub fn handled() {
    HANDLED.store(true, Ordering::SeqCst);
}
