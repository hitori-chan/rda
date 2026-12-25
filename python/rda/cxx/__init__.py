"""C++ in the database: classes from vtable symbols and OSMetaClass
registrations, virtual call sites, and on arm64e the method each call's
discriminator names. The algorithms are gd's (`Vtables`, `VirtualCalls`,
`Ptrauth`, `Metaclasses`); `current()` holds what they find, rebuilt after
the database changes. rda's commands use it: `class`, `xref to`, `cg`,
`dis`, and the recovery passes that write it into the database (call
references, vtable types)."""

from .model import Model, current

__all__ = ["Model", "current"]
