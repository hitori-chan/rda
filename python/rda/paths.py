"""Where rda keeps what it computes about a database outside it: beside
the package, in rda's cache directory (`<cache>/rda/py/<hash>/rda_<hash>/`
is the package)."""

import hashlib
import os

import ida_loader


def cache_root() -> str:
    pkg = os.path.dirname(os.path.abspath(__file__))
    if os.path.basename(pkg).startswith("rda_"):
        return os.path.dirname(os.path.dirname(os.path.dirname(pkg)))
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")  # a checkout, imported by hand
    return os.path.join(base, "rda")


def for_database(kind: str) -> str:
    """A file for this database's `kind` of cache."""
    idb = os.path.realpath(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "")
    key = hashlib.sha256(idb.encode()).hexdigest()[:16]
    d = os.path.join(cache_root(), kind)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, key + ".json")
