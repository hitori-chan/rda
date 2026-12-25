"""A guard against a deadlock in ida-nexus 0.15 (`ida_nexus/_runtime.py`).

ida-nexus stops a call at its deadline, or when its client cancels it, by
injecting an exception into IDA's main thread (`_interrupt_thread`:
`PyThreadState_SetAsyncExc`) while it holds the runtime's `_active_lock`.
If the call has just returned, the main thread is waiting for that lock in
`call_function`'s `finally`. It gets the exception as the lock's
`__enter__` returns, before the `with` block is entered (CPython raises a
pending async exception right after a C call), so the lock is never
released; `invoke`'s handler then takes it again, and the main thread waits
on itself forever, with every later request waiting on it. rda's calls end
close to their deadline by design (the package spends the time it is
given), and agents cancel calls (`timeout rda …`), so the race comes up.

The guard replaces `_interrupt_thread` (with a copy of its few lines and a
check before them; ida-nexus is MIT, by Hex-Rays): once an rda call has returned in
the current operation (`done`), nothing is injected; an interrupt injected
before then is raised in rda's frame, which holds no ida-nexus lock,
because `done` makes a Python call after it marks the operation.
"""

import sys

_done = [None]  # the operation (ida-nexus's generation) whose rda call has returned
_rt = [None]  # ida-nexus's runtime; False: none found here


def runtime():
    """ida-nexus's runtime, from the frames that run this call (a GUI's
    plugin's too). False: none (another ida-nexus)."""
    if _rt[0] is None:
        found = False
        f = sys._getframe()
        while f is not None:
            try:
                v = f.f_locals.get("self")
            except Exception:  # noqa: BLE001 - a frame that can't show its locals
                v = None
            if v is not None and type(v).__name__ == "IDARuntime" and hasattr(v, "_active_generation"):
                found = v
                break
            f = f.f_back
        _rt[0] = found
    return _rt[0]


def install() -> bool:
    """Wrap ida-nexus's `_interrupt_thread` (once per package: a newer one
    wraps the original again). False: not this ida-nexus."""
    rt = runtime()
    try:
        import ida_nexus._runtime as R
    except ImportError:
        return False
    orig = getattr(R, "_rda_original_interrupt", None) or getattr(R, "_interrupt_thread", None)
    set_exc = getattr(R, "_set_async_exc", None)
    interrupt = getattr(R, "_OperationInterrupt", None)
    if not rt or orig is None or set_exc is None or interrupt is None:
        return False
    if getattr(R._interrupt_thread, "_rda_guard", None) is _done:
        return True

    def _interrupt_thread(thread_id: int) -> bool:
        # No eval-breaker point between the check and the injection (the C
        # call), so the main thread can't mark the call done in between.
        if _done[0] == rt._active_generation:
            return False
        count = set_exc(thread_id, id(interrupt))
        if count > 1:
            set_exc(thread_id, None)
            raise RuntimeError("CPython matched multiple Nexus execution threads")
        return count == 1

    _interrupt_thread._rda_guard = _done
    R._rda_original_interrupt = orig
    R._interrupt_thread = _interrupt_thread
    return True


def _flush() -> None:
    """A call: CPython raises a pending async exception at its start."""


def done() -> None:
    """The rda call returns: no interrupt from now on in this operation; one
    injected before is raised here."""
    rt = _rt[0]
    if rt:
        _done[0] = rt._active_generation
    _flush()
