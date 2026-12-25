"""What this IDA process is doing, for the rda processes outside it.

An IDA process whose main thread runs a long command answers nothing
until it ends, and one that is stuck never does: the rda waiting for it
can't ask what it runs. So the package keeps a record in a file (its path
comes with each request: `$XDG_CACHE_HOME/rda/workers/<pid>.json`): the
call it runs (the client's command line and pid, the operation's id, since
when), what it does in it (`decompiling F`), and, in a process rda started,
the keeper's samples of the main thread's CPU time. rda reads it to say
what a busy process runs, to tell a long decompile (its CPU time grows)
from a stuck process (it doesn't), in `rda status`, and in what `rda close
--force` reports.

The file is two halves of `HALF` bytes, each JSON padded with spaces: the
first is the main thread's, the second the keeper thread's, so neither
waits for the other. A reader that catches a half mid-write reads again.
"""

import json
import os
import threading
import time

HALF = 2048
_ARGV = 400  # characters of the client's command line kept

_file = {"fd": None, "path": None}
_call: dict = {}
_watch = {"cpu": None, "moved": None, "grew": None, "owed": False}


def _open(path: str) -> int | None:
    if _file["path"] == path and _file["fd"] is not None:
        return _file["fd"]
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        os.ftruncate(fd, 2 * HALF)
    except OSError:
        return None
    if _file["fd"] is not None:
        try:
            os.close(_file["fd"])
        except OSError:
            pass
    _file.update(fd=fd, path=path)
    return fd


def _write(half: int, d: dict) -> None:
    fd = _file["fd"]
    if fd is None:
        return
    data = json.dumps(d, separators=(",", ":")).encode()
    if len(data) >= HALF:  # long names, as JSON escapes them: the record stays whole
        d = {k: v for k, v in d.items() if k not in ("doing", "argv", "last")}
        data = json.dumps(d, separators=(",", ":")).encode()
    try:
        os.pwrite(fd, data.ljust(HALF, b" "), half * HALF)
    except OSError:
        pass


def _starttime(tid: int | None = None) -> int:
    """The process's (or thread's) start, in clock ticks since boot: with
    the pid, it names this process even once the pid is reused."""
    path = f"/proc/self/task/{tid}/stat" if tid else "/proc/self/stat"
    try:
        with open(path, "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return 0


def _ident() -> dict:
    try:
        import ida_loader

        idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
    except ImportError:  # the unit tests: no IDA
        idb = ""
    return {"pid": os.getpid(), "started": _starttime(), "idb": idb}


def begin(req: dict) -> None:
    """A call starts: record it (the main thread's half)."""
    if not _open_for(req):
        return
    origin = req.get("origin") or {}
    last = _call.get("last")
    _call.clear()
    _call.update(_ident())
    _call.update(
        cmd=req.get("cmd", ""),
        argv=str(origin.get("argv") or "")[:_ARGV],
        client=origin.get("pid"),
        op=req.get("op"),
        since=time.time(),
    )
    if origin.get("background"):
        _call["background"] = True
    if last:
        _call["last"] = last
    _watch["moved"] = time.time()
    _write(0, _call)


def _open_for(req: dict) -> bool:
    path = req.get("record")
    return bool(path) and _open(path) is not None


def end() -> None:
    """The call ended: the process is idle; its last call is kept."""
    if _file["fd"] is None or "since" not in _call:
        return
    last = {k: _call[k] for k in ("cmd", "argv", "client", "background") if _call.get(k) is not None}
    _call.clear()
    _call.update(_ident(), ended=time.time(), last=last)
    _watch["moved"] = time.time()
    _write(0, _call)


def doing(what: str | None) -> None:
    """What the call does now that may take long (`decompiling F`); None:
    that ended."""
    if "since" not in _call:
        return
    if what is None:
        if _call.pop("doing", None) is None:
            return
        _call.pop("doing_since", None)
    else:
        _call.update(doing=what, doing_since=time.time())
    _write(0, _call)


def main_cpu() -> int | None:
    """The main thread's CPU time, in clock ticks."""
    tid = threading.main_thread().native_id
    try:
        with open(f"/proc/self/task/{tid}/stat", "rb") as f:
            fields = f.read().rsplit(b")", 1)[1].split()
        return int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError):
        return None


def sample(owed: bool, stall: float, leaving: bool = False) -> float:
    """The keeper's sample (its half): the main thread's CPU time, when it
    last grew (`grew`), whether work waits on that thread (`owed`), since
    when it is counted idle (`moved`: it grew, or a call began or ended,
    or work began to wait), after how long idle that is stuck (`stall`),
    and whether it exits early (`leaving`: `keeper.leave`). Seconds idle."""
    now = time.time()
    cpu = main_cpu()
    if cpu is None:
        return 0.0
    if _watch["cpu"] is not None and cpu != _watch["cpu"]:
        _watch["grew"] = now
    if cpu != _watch["cpu"] or _watch["moved"] is None or (owed and not _watch["owed"]):
        _watch.update(cpu=cpu, moved=now)  # it grew, or work began to wait: counted from now
    _watch["owed"] = owed
    d = {"t": now, "cpu": cpu, "moved": _watch["moved"], "grew": _watch["grew"], "owed": owed, "stall": stall}
    _write(1, {**d, "leaving": True} if leaving else d)
    return now - _watch["moved"]


def stacks() -> str:
    """Every thread's Python stack, the main thread's first; threads with
    the same stack (ida-nexus's request threads, waiting) once, counted."""
    import sys
    import traceback

    frames = sys._current_frames()
    names = {t.ident: t.name for t in threading.enumerate()}
    main = threading.main_thread().ident
    groups: dict[str, list[str]] = {}
    for ident in sorted(frames, key=lambda i: i != main):
        stack = "".join(traceback.format_stack(frames[ident])[-16:])
        groups.setdefault(stack, []).append(names.get(ident, f"{ident:#x}") + (" (main)" if ident == main else ""))
    out = []
    for stack, who in groups.items():
        head = who[0] if len(who) == 1 else f"{len(who)} threads: {', '.join(who[:3])}{', …' if len(who) > 3 else ''}"
        out.append(f"Thread {head}:\n{stack}")
    return "\n".join(out)


def stopping(why: str, stalled: float, **more) -> None:
    """The keeper stops this process: what the next rda finds (`more`: what
    it says, as for a damaged save)."""
    _call["stopped"] = {"t": time.time(), "why": why, "stalled": round(stalled), **more}
    _write(0, _call)


def cache_dir() -> str | None:
    """rda's cache directory, where the record is
    (`$XDG_CACHE_HOME/rda/workers/<pid>.json`)."""
    p = _file["path"]
    return os.path.dirname(os.path.dirname(p)) if p else None
