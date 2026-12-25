"""The running call: its notes, its slice (long work ends one before it)
and its time in IDA (`timeout.call`: work it cannot slice stops before
it)."""

import time


class Call:
    def __init__(self, limits: dict):
        self.notes = []
        self.t0 = time.monotonic()
        self.slice = float(limits.get("slice", 0.25))
        self.timeout = float(limits.get("timeout", 0))  # seconds; 0: none
        self.verbose = bool(limits.get("verbose"))  # -v: notes in full
        self.analysed_first = False  # the code it read was analysed before it ran

    def over(self) -> bool:
        """The slice's time is up: return a `continue` reply."""
        return time.monotonic() - self.t0 > self.slice

    def left(self) -> float | None:
        """Seconds until the call's time is up (None: no limit)."""
        return self.timeout - (time.monotonic() - self.t0) if self.timeout else None


_current = None


def begin(limits: dict) -> Call:
    global _current
    _current = Call(limits)
    return _current


def end() -> None:
    global _current
    _current = None


def current() -> Call:
    return _current or Call({})


def note(msg: str) -> None:
    """A line for stderr: a guess the answer made, or what it cannot see."""
    c = current()
    if msg not in c.notes:
        c.notes.append(msg)
