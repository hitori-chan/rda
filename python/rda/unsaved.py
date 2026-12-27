"""What this IDA process changed that the save on disk lacks, in a file
beside the database (`<name>.i64.unsaved`): a process that is killed (out
of memory, a crash) can't say what went with it, so the next rda reads it
there (src/store/unsaved.rs).

The file's first line says which process this is. Each line after it is a
change, written before IDA makes it, with the save there was then
(`persist.stamp`). While that is still the save on disk, the change and
those after it are in none: IDA writes each save to a new file. It holds
for the save before, too, put back when IDA can't open the last one.

Only in a process rda manages: who closes a GUI's knows what goes. A
file that can't be written stops nothing; the next rda then can't tell,
and says so."""

import json
import os

from . import worker

_LONGEST = 200  # characters of a change's label kept
OTHERS = "changes made without rda"

_state: dict = {"path": None, "idb": None}
_lines: list[dict] = []  # the changes, oldest first


def opened(idb: str | None, missed: bool) -> None:
    """The first call here of this copy of the package: the file starts
    over, or goes on, if an older copy in this process wrote it. `missed`:
    an older copy may have changed the database, and kept no file."""
    if not idb:
        return
    _state.update(idb=idb, path=os.path.splitext(idb)[0] + ".i64.unsaved")
    _lines.clear()
    head, lines = _read()
    if {k: head.get(k) for k in ("pid", "started")} == _process():
        _lines.extend(lines)
        return
    _write()
    if missed:
        add(OTHERS)


def _save():
    """The save on disk now, by its stamp. None: there is none."""
    from . import persist  # needs IDA, as the unit tests don't have it

    return persist.stamp(_state["idb"]) if _state["idb"] else None


def _process() -> dict:
    return {"pid": os.getpid(), "started": worker.starttime()}


def _read() -> tuple[dict, list[dict]]:
    try:
        with open(_state["path"], encoding="utf-8") as f:
            head, *lines = map(json.loads, f)
        return head, lines
    except (OSError, ValueError, UnicodeError):
        return {}, []


def _text(rows: list[dict]) -> bytes:
    return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows).encode()


def _write() -> None:
    path = _state["path"]
    if path is None:
        return
    tmp = path + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(_text([_process(), *_lines]))
        os.replace(tmp, path)
    except OSError:
        closed()  # rather none than one that is wrong


def add(what: str, sure: bool = True) -> None:
    """A change about to be made; not `sure`: `rda py`'s code, which may
    change nothing."""
    if _state["path"] is None:
        return
    line = {"save": _save(), "edit": what[:_LONGEST]}
    if not sure:
        line["maybe"] = True
    _lines.append(line)
    try:
        fd = os.open(_state["path"], os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, _text([line]))
        finally:
            os.close(fd)
    except OSError:
        _write()


def take_back() -> None:
    """The last change was not made, or is undone."""
    if _lines:
        _lines.pop()
        _write()


def sure() -> None:
    """The last change, `rda py`'s, is one."""
    if _lines and _lines[-1].pop("maybe", None):
        _write()


def undone(label: str) -> None:
    """The change `label` is undone: a change itself, if a save has it."""
    last = _lines[-1] if _lines else {}
    if last.get("edit") == label[:_LONGEST] and last["save"] == _save():
        take_back()
    else:
        add(f"undo ({label})")


def others() -> None:
    """Another program changed the database (told once a save)."""
    now = _save()
    if not any(x["edit"] == OTHERS and x["save"] == now for x in _lines):
        add(OTHERS)


def saved() -> None:
    """IDA opens the save on disk: what it holds is safe."""
    if not _lines:
        return
    now = _save()
    kept = [x for x in _lines if x["save"] == now]
    if len(kept) != len(_lines):
        _lines[:] = kept
        _write()


def closed() -> None:
    """IDA closes the database, and nothing is lost with it."""
    path, _state["path"] = _state["path"], None
    for p in (path, f"{path}.tmp") if path else ():
        try:
            os.remove(p)
        except OSError:
            pass
