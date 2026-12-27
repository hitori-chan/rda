"""The keeper: a lease this IDA process holds on its own ida-nexus server,
and a watch on its main thread.

A managed worker exits when its last lease goes, after that lease's
keepalive; another nexus client releasing with keepalive 0 (ida-mcp does)
would stop it under rda. The keeper's lease outlives every client's, and
once no rda call has run for `idle` seconds (a call running is never idle)
the keeper lets the process go, never with a save nothing checks:

- Nothing changed since the save this process opened or the last one rda
  checked: it exits without saving (ida-nexus #67: the save of a session
  that only read made a database unloadable).
- Otherwise the keeper saves, and opens a copy of the save with idalib in a
  child process, as `rda save` does (idacheck.rs). A save IDA can't open is
  made again, once; if that fails too the damaged save goes aside, the one
  before it comes back, and the next command says so.

"Changed": an IDB event (a hook watching for the first after each call,
then unhooked: it costs nothing while the database changes), or a call
that may write what IDA's events don't tell (Hex-Rays' local variables;
`py`). What Hex-Rays changes as rda decompiles (`hooks.hexrays()`: a
frame's members, the prototypes it guesses) is none: the next process's
Hex-Rays makes it again, and a session that only read saves nothing. When
another nexus client holds a lease too, the keeper only releases its own:
the process saves as it exits, unchecked, the save before it kept as
`<idb>.i64.prev` for the next open to put back.

The keeper also samples the main thread's CPU time every few seconds
(`worker.sample`). A main thread that owes work (an rda call runs, or
ida-nexus handed it an operation) and uses no CPU is stuck: no answer
comes, and ida-nexus can't stop it, since it closes a worker only between
operations. After `STALL` seconds (half of `idle`, if less) it is called
stuck and the keeper writes the threads' stacks to the worker's log; after
`idle` seconds it kills the process, which nothing else would: the next
rda command reopens the last save and says why.
"""

import contextlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid

from . import unsaved

STALL = 60.0  # seconds a main thread owing work may use no CPU before it is stuck (its stacks logged)
TICK = 5.0
SAVE_WAIT = 600.0  # seconds the idle exit's save may take, and the check of it

_lock = threading.Lock()
_state = {
    "thread": None,
    "last": time.monotonic(),  # when the last rda call ended (or began, while it runs)
    "idle": 1800.0,
    "busy": False,  # an rda call runs
    "stopped": False,  # released for good: `rda close`, or a newer package took over
    "want": False,  # a call came: hold a lease (again, after an idle release)
    "runtime": None,  # ida-nexus's runtime, for the operation it handed the main thread
    "tried": None,  # the idle period (`last`) whose exit the keeper tried
    "again": 0,  # how often it saved again in that period, for a change made after the save
    "leave": False,  # exit as after `idle` seconds, at the next tick (`leave`)
}
# Whether the database may differ from the save this process opened or the
# last one rda checked; `saved`: a save was made since the last change
# (checked, it makes the database unchanged).
_changes = {
    "changed": True,
    "saved": False,
    "saving": None,
    "armed": False,
    "hooked": False,
    "watch": None,
    "saves": None,
    "told": None,  # what the next change calls (`telling`)
    "before": False,  # an older copy of rda in this IDA may have changed it (`take_over`)
}
# IDB events that change nothing a save keeps
_NOT_CHANGES = {
    "auto_empty",
    "auto_empty_finally",
    "closebase",
    "savebase",
    "flow_chart_created",
    "kernel_config_loaded",
}


def touch(cfg: dict | None) -> None:
    """A call begins: it is not idle; start the keeper if this worker is
    managed (`cfg`: the instance's port and token) and has none."""
    _state["last"] = time.monotonic()
    _state["busy"] = True
    _state["leave"] = False
    if not cfg:
        return
    import ida_loader

    _state["idle"] = float(cfg.get("idle", 1800))
    _state["idb"] = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)  # here: IDA's API is the main thread's
    _changes["saving"] = None  # a save in progress ended before this call
    if _changes["saves"] is None:
        _watch_changes(_state["idb"])
        unsaved.opened(_state["idb"], missed=_changes["before"])
        if not _changes["changed"]:  # the save it opened: what was kept for it holds while…
            from . import persist

            persist.opened(_state["idb"])  # …what each depends on stays
    else:
        if not _changes["hooked"]:  # after `stop`: what changed since was not seen
            changed()
        _hook()
    if _state["runtime"] is None:
        from . import guard

        _state["runtime"] = guard.runtime()
    with _lock:
        _state.update(port=int(cfg["port"]), token=cfg["token"], stopped=False, want=True)
        _state.update(close_saves=None, close_token=None)  # of a close that did not go through
        t = _state["thread"]
        if t is not None and t.is_alive():
            return
        t = threading.Thread(target=_watch, name="rda-keeper", daemon=True)
        _state["thread"] = t
        t.start()


def leave() -> None:
    """Exit as after `idle` seconds without a call, unless one comes first:
    another IDA process needs the memory (the CLI's room.rs)."""
    _state["leave"] = True


def done() -> None:
    """The call ended: idle from now, and a change until the next one is
    another program's."""
    _state["busy"] = False
    _state["last"] = time.monotonic()
    if _changes["hooked"]:
        _arm()


def take_over(old) -> None:
    """This copy replaces `old`, an older one in this IDA (an upgraded
    rda's first call): a change it saw, or one it could not tell (it never
    watched, or keeps no `_changes`), is a change, which the idle exit
    saves. Else what an older copy wrote went with the process."""
    ch = getattr(old, "_changes", None)
    if not (isinstance(ch, dict) and ch.get("saves") is not None and ch.get("changed") is False):
        _changes["before"] = True


def _watch_changes(idb: str | None) -> None:
    """Start telling changes (the main thread, at the first call): none yet
    if this process opened a save, IDA has no analysis queued, and no older
    copy of rda here changed it."""
    import ida_auto
    import ida_idp

    from . import hooks

    def first(self, *_args):
        if hooks.in_hexrays():
            return 0  # what Hex-Rays changes as rda decompiles: made again from the code, unsaved
        if in_save():
            return 0  # IDA's own update as it saves (`function_updated`): in the save
        _changes.update(changed=True, saved=False, armed=False)
        self.unhook()
        if _changes["told"]:
            _changes["told"]()
        elif not _state["busy"] and _owed() and ida_auto.get_auto_state() == ida_auto.AU_NONE:
            unsaved.others()  # in another client's operation, not as IDA closes the database
        return 0

    events = [n for n in dir(ida_idp.IDB_Hooks) if not n.startswith("_") and n not in ("hook", "unhook", "thisown")]
    watch = type("FirstChange", (ida_idp.IDB_Hooks,), dict.fromkeys(set(events) - _NOT_CHANGES, first))()

    class Saves(ida_idp.IDB_Hooks):
        def savebase(self):
            if _changes["changed"]:  # a change after this save makes it stale
                _changes["saved"] = True
                _changes["saving"] = sys._getframe(1)  # what called IDA's save, while it runs
                _arm()
            return 0

    _changes.update(watch=watch, saves=Saves())
    _changes["changed"] = _changes["before"] or not (idb and os.path.isfile(idb) and ida_auto.auto_is_ok())
    _hook()


def in_save() -> bool:
    """IDA is saving the database, in a call still running: what an IDB
    event tells now is IDA's own update, no change."""
    saving = _changes["saving"]
    if saving is None:
        return False
    f = sys._getframe(1)
    while f is not None and f is not saving:
        f = f.f_back
    if f is None:
        _changes["saving"] = None
    return f is not None


def _hook() -> None:
    if not _changes["hooked"]:
        _changes["hooked"] = bool(_changes["saves"].hook())
    if not _changes["changed"]:
        _arm()


def _unhook() -> None:
    """A retired copy's hooks go (the main thread)."""
    if _changes["hooked"]:
        _changes["saves"].unhook()
        _changes["hooked"] = False
    if _changes["armed"]:
        _changes["watch"].unhook()
        _changes["armed"] = False


def _arm() -> None:
    if not _changes["armed"] and _changes["watch"] is not None:
        _changes["armed"] = bool(_changes["watch"].hook())


def changed() -> None:
    """A call that may change what IDA's events don't tell (the main
    thread)."""
    _changes.update(changed=True, saved=False)
    if _changes["armed"]:
        _changes["armed"] = False
        _changes["watch"].unhook()


@contextlib.contextmanager
def telling(told):
    """Around `rda py`'s code: `told()` once an event says that it changed
    the database (the main thread)."""
    _changes["told"] = told
    _arm()
    try:
        yield
    finally:
        _changes["told"] = None


def checked() -> None:
    """IDA opens the last save (rda checked a copy): unchanged, if nothing
    changed since it was made."""
    if _changes["saved"]:
        _changes.update(changed=False, saved=False, saving=None)
    unsaved.saved()


def on_disk() -> bool:
    """The database in memory is the save on disk: the one this process
    opened, or the last one rda checked, with no change since (a managed
    worker's keeper tells; elsewhere, never)."""
    return _changes["saves"] is not None and not _changes["changed"]


def keep_builds() -> None:
    """Write what long builds made to disk, for the next process that
    opens this save (persist.py), when the database is that save."""
    if on_disk():
        from . import persist

        persist.saved(_state.get("idb"))


def stop(close: bool | None = None, token: str | None = None) -> None:
    """Release the lease now: before `rda close` (ida-nexus shuts a worker
    down only for its last lease), or when an upgraded package's keeper
    takes over. No save is kept: `rda close` checks the one it asks for.
    `close`: whether that close saves (`closed()`), `token` its own."""
    _state["close_saves"] = close
    _state["close_token"] = token
    _state["stopped"] = True
    _state["want"] = False
    _unhook()
    t = _state["thread"]
    if t is None or not t.is_alive():
        return
    _release()
    t.join(2 * TICK)


def closed() -> None:
    """IDA closes the database (`closebase`, after the save of `rda close`
    or the idle exit's): what long builds made goes to disk for the save
    there is, if the database in memory is it. Without `rda close`'s save,
    only if nothing changed since. What the last save lacks goes on
    purpose, or was nothing; after a save nothing checked yet, the next rda
    finds what it should hold."""
    if _state.get("close_saves") is False or not _changes["changed"]:
        unsaved.closed()
    if _state.get("close_saves") and _state.get("close_token"):
        from . import persist

        persist.saved(_state.get("idb"), pending=_state["close_token"])
    else:
        keep_builds()


def status() -> dict:
    t = _state["thread"]
    idle = 0 if _state["busy"] else time.monotonic() - _state["last"]
    return {
        "held": bool(t and t.is_alive() and _state.get("lease")),
        "idle": round(idle),
        "exits_after": round(_state["idle"]),
    }


def keep_previous(idb: str | None) -> str | None:
    """Keep `idb`'s save as `<idb>.prev` (as `store::keep_prev`): a
    link, IDA writing each save to a new file, else a copy. The path, or
    None: no save, or it could not be kept."""
    if not idb or not os.path.isfile(idb):
        return None
    prev = os.path.splitext(idb)[0] + ".i64.prev"
    try:
        if os.path.lexists(prev):
            os.remove(prev)
        os.link(idb, prev)
    except OSError:
        try:
            shutil.copy2(idb, prev)
        except OSError:
            with contextlib.suppress(OSError):
                os.remove(prev)  # a part of it is no save
            return None
    return prev


def _owed() -> bool:
    """Work waits on the main thread: an rda call, or an operation ida-nexus
    handed it."""
    if _state["busy"]:
        return True
    rt = _state["runtime"]
    return bool(rt) and getattr(rt, "_active_kind", None) is not None


def _request(port: int, token: str, head: str, body: bytes = b"") -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(
        (
            f"{head} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode()
        + body
    )
    return s


def _release() -> None:
    lease = _state.pop("lease", None)
    if lease is None:
        return
    try:
        r = _request(_state["port"], _state["token"], "POST /release_lease", f'{{"lease_id":"{lease}"}}'.encode())
        r.recv(4096)
        r.close()
    except OSError:
        pass


def _watch() -> None:
    from . import worker

    s = None
    logged = False  # this stall's stacks are in the log
    try:
        while not _state["stopped"]:
            if s is None and _state["want"]:
                _state["want"] = False
                lease = "rda-keeper-" + uuid.uuid4().hex
                try:
                    s = _request(_state["port"], _state["token"], f"GET /health?sse=1&lease_id={lease}&keepalive=0")
                    s.settimeout(TICK)
                    _state["lease"] = lease
                except OSError:
                    s = None
            if s is not None:
                try:
                    if not s.recv(4096):  # the server closed it: shutting down
                        s.close()
                        s = None
                        _state.pop("lease", None)
                except TimeoutError:
                    pass
                except OSError:
                    s.close()
                    s = None
                    _state.pop("lease", None)
            else:
                time.sleep(TICK)
            if _state["stopped"]:
                break
            owed = _owed()
            stall = min(STALL, _state["idle"] / 2)
            stalled = worker.sample(owed, stall, _state["leave"])
            if owed and stalled >= stall:
                if not logged:
                    logged = True
                    _log_stacks(f"its main thread has used no CPU for {stalled:.0f} s with work waiting on it")
                if stalled >= _state["idle"]:
                    _stuck(stalled)
            else:
                logged = False
            idle = _state["leave"] or time.monotonic() - _state["last"] >= _state["idle"]
            if s is not None and not _state["busy"] and idle:
                if _idle_exit():
                    s.close()
                    s = None
    finally:
        if s is not None:
            s.close()


def _idle_exit() -> bool:
    """Let the idle process go (the keeper's thread), saved and checked if
    it changed: True once it goes. False: a call came meanwhile, or a
    request is in flight (the next tick tries again)."""
    last, idb = _state["last"], _state.get("idb")
    if _state["tried"] != last:
        _state["tried"] = last
        _state["verdict"] = _save_checked(idb) if _changes["changed"] else "unchanged"
        if _state["verdict"] in ("checked", "unchanged") and not _state["busy"] and _state["last"] == last:
            keep_builds()
    if _state["busy"] or _state["last"] != last:
        return False
    verdict = _state["verdict"]
    if verdict in ("checked", "unchanged") and _changes["changed"]:
        # another client changed it since (a GUI's or a script's call, which
        # `touch` doesn't see): that is not in the save yet
        if _state["again"] < 3:
            _state["again"] += 1
            _state["tried"] = None
            return False
        keep_previous(idb)
        verdict = None  # it goes on changing: IDA saves it as it exits
    _state["again"] = 0
    if verdict is not None:
        if isinstance(verdict, dict):
            from . import worker

            worker.stopping("damaged_save", 0, **verdict)
        answer = _post("/shutdown_database", {"lease_id": _state.get("lease"), "save": False}, 30)
        if answer.get("ok"):
            _state["want"] = False
            _state.pop("lease", None)
            return True
        e = answer.get("error")
        if isinstance(e, dict) and e.get("code") == "instance_busy":
            return False
        if _state["leave"]:  # another client's lease: its database stays open, and so does this keeper
            _state["leave"] = False
            return False
        keep_previous(idb)  # the last good save, for the next open, if the exit's is not
    # Not saved (or not checked), or another client's lease (an ida-nexus
    # without the request): the process exits when that goes, saving as it does
    _state["want"] = False
    _release()
    return True


def _save_checked(idb: str | None):
    """Save and check the save, twice if IDA can't open the first:
    "checked"; None, when it could not save or check (the save before kept
    for the next open); a dict, when IDA can't open either save (the
    damaged one aside, the one before back in place): what the next command
    says."""
    if not idb:
        return None
    prev = keep_previous(idb)
    c = None
    for _ in range(2):
        if not _post("/save_database", {"lease_id": _state.get("lease")}, SAVE_WAIT).get("ok"):
            return None
        c = check(idb)
        if c is None:
            return None
        if c[0] == 0:
            checked()
            if prev:
                _remove(prev)
            return "checked"
    _changes.update(changed=True, saved=False)  # what is on disk is not what IDA has
    if not prev:
        return None
    aside = idb + f".damaged-{int(time.time())}"
    try:
        os.makedirs(aside, exist_ok=True)
        os.rename(idb, os.path.join(aside, os.path.basename(idb)))
        os.rename(prev, idb)
    except OSError:
        return None
    return {"summary": _summary(c), "aside": aside}


def _summary(c: tuple[int, list[str]]) -> str:
    """As idacheck.rs's: `error 4: Database is empty`."""
    rc, why = c
    return "; ".join(why) if rc < 0 else f"error {rc}: {'; '.join(why)}"


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


_CHECK = """
import sys
import idapro
path, log = sys.argv[1], sys.argv[2]
rc = idapro.open_database(path, False, "-L" + log)
print("rc", rc, flush=True)
if rc == 0:
    import ida_netnode
    print("root", int(ida_netnode.netnode("Root Node", 0, False).index() != ida_netnode.BADNODE), flush=True)
    idapro.close_database(False)
"""


def check(idb: str) -> tuple[int, list[str]] | None:
    """Whether IDA opens `idb` as saved, as rda's idacheck.rs tells: a copy
    of the `.i64` alone, opened by idalib in a child process. (`open_database`'s
    code: 0 opened, -1 IDA ended the child, -2 it opened without its root
    node twice; IDA's last log lines.) None: it could not be checked."""
    c = _check_once(idb)
    if c is not None and c[0] == -2:
        time.sleep(2)  # the open may have lost it, not the save
        c = _check_once(idb)
    return c


def _check_once(idb: str) -> tuple[int, list[str]] | None:
    from . import worker

    base = worker.cache_dir()
    if base is None:
        return None
    d = os.path.join(base, "check", f"{os.getpid()}-{time.time_ns()}")
    copy, log = os.path.join(d, "check.i64"), os.path.join(d, "ida.log")
    try:
        os.makedirs(d)
        shutil.copyfile(idb, copy)
        p = subprocess.run(
            [sys.executable, "-I", "-c", _CHECK, copy, log],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=SAVE_WAIT,
            check=False,
        )
        if -p.returncode in (signal.SIGKILL, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            return None  # stopped from outside (out of memory): that says nothing of the save
        out = p.stdout.decode(errors="replace").splitlines()
        field = {
            x.split()[0]: int(x.split()[1]) for x in out if len(x.split()) == 2 and x.split()[1].lstrip("-").isdigit()
        }
        rc = field.get("rc")
        if rc == 0 and field.get("root") == 0:
            return -2, ["it opens without its root node: no input file, processor or hashes"]
        try:
            with open(log, errors="replace") as f:
                text = f.read()
        except OSError:
            text = ""
        if rc is None:
            if not text.strip():
                return None  # idalib never ran: that says nothing of the save
            rc = -1
        why = [x.replace(copy, idb) for x in _reasons(text)]
        return rc, why[-3:]
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _reasons(log: str) -> list[str]:
    """IDA's log lines that say why, without its chatter (as idacheck.rs's)."""
    out = []
    for line in log.splitlines():
        t = line.strip().removesuffix("-> OK").rstrip()
        if not t or t.startswith("-") or t.startswith("Flushing buffers") or "memory" in t or "pages size" in t:
            continue
        out.append(t)
    return out


def _post(path: str, body: dict, timeout: float) -> dict:
    """A request to this process's ida-nexus server: its JSON answer ({}
    when there was none)."""
    import http.client

    try:
        c = http.client.HTTPConnection("127.0.0.1", _state["port"], timeout=timeout)
        c.request(
            "POST",
            path,
            json.dumps(body),
            {"Authorization": f"Bearer {_state['token']}", "Content-Type": "application/json"},
        )
        r = c.getresponse()
        data = r.read()
        c.close()
        return json.loads(data or b"{}")
    except (OSError, ValueError, http.client.HTTPException):
        return {}


def _log_stacks(why: str) -> None:
    """Into the worker's log: fd 2 (sys.stderr may be a call's capture:
    ida-nexus redirects it while code runs)."""
    from . import worker

    try:
        os.write(2, f"[rda] IDA process {os.getpid()}: {why}; its threads:\n{worker.stacks()}\n".encode())
    except Exception:  # noqa: BLE001 - the log is a courtesy
        pass


def _stuck(stalled: float) -> None:
    """Kill this process: its main thread is stuck (the reason recorded,
    the stacks logged). Never returns."""
    from . import worker

    worker.stopping("stuck", stalled)
    _log_stacks(f"stuck for {stalled:.0f} s (no CPU with work waiting): rda stops it without saving")
    os.kill(os.getpid(), signal.SIGKILL)
