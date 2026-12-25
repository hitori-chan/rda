"""What a long build made, kept on disk past its IDA process.

The C of every function (`find c`: ctext.py) takes minutes to make on a
large database, the indexes of its code (`find const`, `find insn`:
codeindex.py) 17 s each on a kernelcache's, what every function accesses
(`xref to '*($p + N)'`: addrs.py) minutes, and all lived as long as the
IDA process: one that exited idle (`worker.idle`) took them along, and
the next search made them again. So rda writes each to
`<cache>/rda/<kind>/<key>/` once the database in memory is the save on
disk:

- after a save rda checked (`rda save`), or at the keeper's idle exit,
  which saves and checks what changed, or saves nothing when nothing did;
- of the database as it is: the build's revision is the current one.

What a build is kept for is a save (the file's size, modification time
and inode: IDA writes each save to a new file), and what it depends on
beside the database (the package, which makes it; IDA; Hex-Rays).
At its first call, the process notes the save it opened and the
revision each build depends on (`opened`: `hooks.basis`); while that
revision stays, the build kept for that save is the process's
database's, whatever else changed (what Hex-Rays changes as it
decompiles moves no C revision, yet makes the keeper save), but for a
few of its items the log of its edits names (one function's C, the lines
that print a name: the kind makes those again). A save made while the
revision stays carries the build over to the new save, with the edits
made since (`saved`: the record re-stamped). Anything else, and the build
starts over.

At an idle exit the write runs on the keeper's thread, while no call
runs: it uses no IDA API, only copies of the build's objects. A kind
offers `snapshot()`: None (nothing to keep), or its identity, the items
(a dict, written in parts of so many), more for the record (`edits`: those
its items don't have yet), and whether the items differ from what was
written last. An item in a part of its own may be one on disk already
(`Part`).
"""

import contextlib
import hashlib
import json
import marshal
import os
import uuid
import zlib

from . import hooks

FORMAT = 2
KINDS = ("ctext", "operands", "text", "accesses")  # what is kept (the CLI knows them too: store.rs's KEPT)
EDITS = 2000  # edits a build is worth carrying over with: past them, it starts over
_kinds: dict = {}
# the save the kept builds hold for (`stamp`), and each kind's revision and
# number of edits then (`at`: hooks.basis)
_basis: dict = {}


class Part(str):
    """An item that is on disk already: its part's path."""


def offer(kind: str, snapshot, written, part: int) -> None:
    """`kind`'s build is worth keeping: `snapshot()` as above;
    `written(token, parts)` once its snapshot's items are on disk (`parts`:
    where each is, in parts of one); `part`: items a part, read back one
    part at a time, between slices."""
    _kinds[kind] = (snapshot, written, part)


def stamp(path: str) -> list | None:
    """What tells one save of `path` from another: IDA writes each save to
    a new file."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_size, st.st_mtime_ns, st.st_ino]


def folder(kind: str, idb: str) -> str:
    """`<cache>/rda/<kind>/<key>/`: the key as `paths.for_database`'s (the
    first 16 hex digits of the SHA-256 of the database's real path), so the
    CLI finds it too (`rda prune`)."""
    from .paths import cache_root

    real = os.path.realpath(idb)
    return os.path.join(cache_root(), kind, hashlib.sha256(real.encode()).hexdigest()[:16])


def _now() -> dict:
    return {kind: hooks.basis(kind) for kind in KINDS}


def opened(idb: str) -> None:
    """The process's database is the save `idb` holds now (its first call,
    while the keeper sees no change)."""
    if not _basis and (st := stamp(idb)) is not None:
        hooks.install()
        _basis.update(stamp=st, at=_now())
        if _stamped("ctext", idb, st):
            hooks.hold_c()  # a write before the first search: its functions, not all


def _stamped(kind: str, idb: str, st: list) -> bool:
    m = _meta(os.path.join(folder(kind, idb), "meta.json"))
    return m is not None and m.get("stamp") == st


def saved(idb: str | None, pending: str | None = None) -> None:
    """`idb` is now the database in memory, saved or not (any thread; no
    IDA API): what was kept for the save before goes over to this one if
    its revision stayed, with the edits since; then each kind's build is
    written. A kind that can't be written is made again by the next
    process, as before. `pending`: the
    save is still to come (`rda close`'s, as IDA closes the database): the
    record holds that close's token instead of a stamp, and that close's
    CLI stamps it once it has checked the save."""
    st = stamp(idb) if idb else None
    if st is None:
        return
    new = None if pending else st
    was, now, same = _basis.get("at") or {}, _now(), new is not None and _basis.get("stamp") == new
    since: dict[str, list] = {}  # the edits the save lacks: Hex-Rays', which make no save
    for kind in KINDS:
        if kind not in was or was[kind][0] != now[kind][0]:
            continue
        log = hooks.logged(kind, was[kind][1])
        if same:
            since[kind] = log
        elif len(log) <= EDITS:
            with contextlib.suppress(OSError, ValueError):
                _restamp(kind, idb, _basis["stamp"], new, pending, log)
    if not same:
        _basis.update(stamp=new, at=now)
    for kind, (snapshot, written, part) in list(_kinds.items()):
        if same and kind not in since:
            continue  # what the build holds for changed since the save
        try:
            got = snapshot()
            if got is not None:
                ident, items, extra, changed, token = got
                extra["edits"] = [*(extra.get("edits") or []), *since.get(kind, [])]
                if len(extra["edits"]) <= EDITS:
                    written(token, _write(kind, idb, new, ident, items, extra, changed, pending, part))
        except Exception:  # noqa: BLE001, S112 - a cache that can't be kept is made again
            continue


def _write(
    kind: str,
    idb: str,
    st: list | None,
    ident: dict,
    items: dict,
    extra: dict,
    changed: bool,
    pending: str | None,
    part: int,
) -> dict:
    d = folder(kind, idb)
    os.makedirs(d, exist_ok=True)
    meta_path = os.path.join(d, "meta.json")
    old = _meta(meta_path)
    if not changed and old is not None and old.get("ident") == ident and _parts_there(d, old):
        parts = old["parts"]  # the same items: only the save they are for moved
        extra["first"] = old.get("first")
    else:
        gen = uuid.uuid4().hex[:8]
        keys = sorted(k for k, v in items.items() if not isinstance(v, Part) or os.path.isfile(v))
        parts = []
        for i in range(0, len(keys), part):
            of = keys[i : i + part]
            if isinstance(items[of[0]], Part):
                parts.append(os.path.basename(items[of[0]]))
                continue
            name = f"{gen}-{i // part}.z"
            blob = zlib.compress(marshal.dumps({k: items[k] for k in of}), 1)
            _replace(os.path.join(d, name), blob)
            parts.append(name)
        extra["first"] = keys[::part]  # each part's first item: one can read a part alone
        if part == 1:
            extra["keys"] = keys
    meta = {"format": FORMAT, "idb": idb, "stamp": st, "ident": ident, "parts": parts, **extra}
    if st is None:
        meta["pending"] = pending  # for the save `rda close` makes: its CLI stamps it
    _replace(meta_path, json.dumps(meta).encode())
    for f in os.listdir(d):
        if f != "meta.json" and f not in parts:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(d, f))
    return {k: Part(os.path.join(d, p)) for k, p in zip(extra.get("keys") or (), parts, strict=False)}


def _restamp(kind: str, idb: str, old: list, new: list | None, pending: str | None, log: list) -> None:
    path = os.path.join(folder(kind, idb), "meta.json")
    m = _meta(path)
    if m is not None and m.get("stamp") == old and m.get("idb") == idb:
        m["stamp"] = new
        m["edits"] = [*(m.get("edits") or []), *log]
        if len(m["edits"]) > EDITS:
            return
        if new is None:
            m["pending"] = pending
        _replace(path, json.dumps(m).encode())


def _replace(path: str, data: bytes) -> None:
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _meta(path: str) -> dict | None:
    try:
        with open(path) as f:
            m = json.load(f)
    except (OSError, ValueError):
        return None
    return m if isinstance(m, dict) and m.get("format") == FORMAT else None


def _parts_there(d: str, meta: dict) -> bool:
    return all(os.path.isfile(os.path.join(d, p)) for p in meta.get("parts") or [])


def kept(kind: str, idb: str, ident: dict) -> dict | None:
    """The record of `kind`'s build kept for this process's database (the
    save it holds, its revision unmoved since), by this `ident`, with
    `parts` as paths, `edits` those its items lack, and `since`: how many
    this process had logged at that save (those after it, they lack too).
    None when there is none."""
    was = (_basis.get("at") or {}).get(kind)
    if was is None or was[0] != hooks.basis(kind)[0]:
        return None
    d = folder(kind, idb)
    m = _meta(os.path.join(d, "meta.json"))
    if m is None or m.get("stamp") != _basis["stamp"] or m.get("ident") != ident or m.get("idb") != idb:
        return None
    if not _parts_there(d, m):
        return None
    m["parts"] = [Part(os.path.join(d, p)) for p in m["parts"]]
    m["edits"] = m.get("edits") or []
    m["since"] = was[1]
    return m


def read(part: str) -> dict:
    """One part's items."""
    with open(part, "rb") as f:
        return marshal.loads(zlib.decompress(f.read()))
