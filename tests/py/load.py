"""The package's modules without IDA, one file at a time."""

import importlib.util
import pathlib
import sys
import types

_PACKAGE = pathlib.Path(__file__).resolve().parents[2] / "python/rda"


def module(path):
    """python/rda/PATH, loaded alone: its imports must not need IDA."""
    name = "rda." + path.removesuffix(".py").replace("/", ".")
    for at in range(len(folders := name.split(".")[:-1])):  # for its `from . import`: packages without their `__init__`
        package = ".".join(folders[: at + 1])
        if package not in sys.modules:
            sys.modules[package] = types.ModuleType(package)
            sys.modules[package].__path__ = [str(_PACKAGE.joinpath(*folders[1 : at + 1]))]
    spec = importlib.util.spec_from_file_location(name, _PACKAGE / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m
