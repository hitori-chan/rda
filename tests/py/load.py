"""The package's modules without IDA, one file at a time."""

import importlib.util
import pathlib
import sys
import types

_PACKAGE = pathlib.Path(__file__).resolve().parents[2] / "python/rda"


def module(path):
    """python/rda/PATH, loaded alone: its imports must not need IDA."""
    if "rda" not in sys.modules:  # for its `from . import`: the package without its `__init__`
        sys.modules["rda"] = types.ModuleType("rda")
        sys.modules["rda"].__path__ = [str(_PACKAGE)]
    spec = importlib.util.spec_from_file_location("rda." + path.removesuffix(".py").replace("/", "."), _PACKAGE / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m
