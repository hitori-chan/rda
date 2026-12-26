//! Ctrl-C (and SIGTERM, SIGHUP): the first asks the running IDA operation
//! to stop (`/cancel_operation`); a second exits at once. SIGTERM is what
//! `timeout 60 rda …` sends: what the command was building then goes on in
//! the background (`Session::leave_behind`), or the next one under the
//! same `timeout` would start it again, for ever.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// When the first signal came (`now_ms`); 0: none did.
static FIRST: AtomicU64 = AtomicU64::new(0);
static TERMINATED: AtomicBool = AtomicBool::new(false);
static HANDLED: AtomicBool = AtomicBool::new(false);
static INSTALL: Once = Once::new();

/// Signals this close together are one: `timeout` signals its child, then
/// the child's process group. Nobody presses Ctrl-C twice as fast.
const ONE: u64 = 100;

/// Milliseconds of the monotonic clock, never 0. Async-signal-safe.
fn now_ms() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills a timespec of ours, and is async-signal-safe.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    let ms = t.tv_sec * 1000 + t.tv_nsec / 1_000_000;
    u64::try_from(ms).unwrap_or(0).max(1)
}

extern "C" fn on_signal(sig: libc::c_int) {
    let now = now_ms();
    match FIRST.compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => TERMINATED.store(sig == libc::SIGTERM, Ordering::SeqCst),
        Err(first) if now.saturating_sub(first) < ONE => {}
        // SAFETY: _exit is async-signal-safe.
        Err(_) => unsafe { libc::_exit(130) },
    }
}

pub fn install() {
    INSTALL.call_once(|| {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the handler only touches atomics, reads the clock and calls _exit.
            unsafe { libc::signal(sig, on_signal as *const () as libc::sighandler_t) };
        }
    });
}

/// Ctrl-C asked the command to stop, and it has not taken that yet
/// (`handled`): IDA calls are cancelled.
#[must_use]
pub fn requested() -> bool {
    FIRST.load(Ordering::SeqCst) != 0 && !HANDLED.load(Ordering::SeqCst)
}

/// It was SIGTERM that asked: a time limit from outside, not a person who
/// wants the work to stop.
#[must_use]
pub fn terminated() -> bool {
    requested() && TERMINATED.load(Ordering::SeqCst)
}

/// The command stops for the Ctrl-C: the IDA calls that end its work (the
/// close of a process it started) run uncancelled. A second Ctrl-C still
/// exits at once.
pub fn handled() {
    HANDLED.store(true, Ordering::SeqCst);
}
