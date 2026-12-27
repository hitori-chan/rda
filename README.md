<div align="center">

# rda

**IDA from the command line**

[![check](https://img.shields.io/github/actions/workflow/status/hitori-chan/rda/check.yml?branch=main&style=flat-square&label=check)](https://github.com/hitori-chan/rda/actions/workflows/check.yml)
[![IDA Pro
9.5](https://img.shields.io/badge/IDA_Pro-9.5-2a78d6?style=flat-square)](docs/INSTALL.md#requirements)
[![Platform:
Linux](https://img.shields.io/badge/platform-Linux-555?style=flat-square)](docs/INSTALL.md)
[![Rust
1.101+](https://img.shields.io/badge/Rust-1.101+-b7410e?style=flat-square)](docs/INSTALL.md#build-it)
[![License:
GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-1baf7a?style=flat-square)](LICENSE)

[Install](#installation) · [Quick start](#quick-start) ·
[Guide](docs/GUIDE.md) · [Commands](docs/COMMANDS.md)

</div>

rda asks IDA one question per command: what a function does, who calls
it, who writes a structure's member, what a vtable holds. IDA runs
headless in the background, one process per database, and stays up
between commands. rda can also work on the database you have open in
IDA's GUI.

<p align="center">
  <img src="docs/img/demo.svg" width="100%" alt="Four rda commands on a macOS kernel extension: the callers of a virtual method as a tree; a structure's member given its type; the decompiled C, which now reads this->fw->bootFirmware(this->fw); and the three places that write the member">
</p>

## Highlights

- **Fast**: a command takes about 5 ms once IDA is running.
- **Made for pipes**: tables on a terminal, compact rows in a pipe, and
  JSON, CSV or TSV on request.
- **[What IDA leaves out](docs/PASSES.md)**, added as a binary is
  opened: functions from an ELF's or a Windows program's unwind table
  and from pointers, an object file's relocations, calls that never
  return.
- **C++ and [virtual calls](docs/GUIDE.md#find-virtual-calls)**:
  classes from vtables, RTTI and IOKit, and arm64e virtual calls resolved
  to their methods.
- **[Memory references](docs/GUIDE.md#find-what-reads-and-writes-memory)
  IDA doesn't list**: who reads and writes a structure's member, or memory
  behind a global pointer.
- **[Search](docs/GUIDE.md#search-code-and-data)** of strings, bytes,
  constants, instructions, system registers, and every function's C at
  once.
- **[Apple binaries](docs/USAGE.md#kernelcaches)**: kernelcaches and dyld
  shared caches, Objective-C message sends, IOKit external methods and
  system calls.
- **[Linux kernels and modules](docs/GUIDE.md#a-linux-kernel-module)**:
  prototypes and structures from the types they carry (BTF), and the code
  behind static keys.
- **[Go programs](docs/GUIDE.md#read-a-go-program)**: exact parameters,
  typed receivers and struct tags.
- **[Undo and replay](docs/GUIDE.md#keep-your-work-across-rebuilds)**:
  changes can be undone, and your work exports as commands that rebuild
  it on a fresh database.
- **[Builds compared](docs/GUIDE.md#compare-two-builds)**: every
  function matched with another build's, stripped or not, and two whole
  kernelcaches in seconds, without IDA.
- **[Python](docs/GUIDE.md#script-with-python)** when no command answers:
  `rda py 'CODE'` runs in the database's IDA process, and prints rows as
  the commands do.

## Installation

rda needs Linux and IDA Pro 9.5 with the Hex-Rays decompiler
([Requirements](docs/INSTALL.md#requirements)). [Set up
idalib](docs/INSTALL.md#set-up-idalib), IDA as a library, first. Then
build it with [Rust](https://rustup.rs):

```sh
uv tool install ida-nexus==0.15.0   # starts and finds the IDA processes
git clone https://github.com/hitori-chan/rda && cd rda
cargo install --path . --locked
rda doctor                          # checks the setup
```

No Rust? Each [release](https://github.com/hitori-chan/rda/releases) has a
[pre-built binary](docs/INSTALL.md#pre-built-binary) for x86-64, which runs
on any distribution.

## Quick start

```sh
rda open kext.macho                                    # analyse a binary, once
rda fn ls firmware                                     # functions by name
rda dec AGXArmFirmware::bootFirmware                   # decompiled C
rda find calls AGXFirmware::bootFirmware               # every call, virtual ones too
rda type field AGXAccelerator 0x550 fw 'AGXFirmware *' # give a member its type
rda xref to AGXAccelerator.fw                          # who reads and writes it
rda export --out notes.rda                             # your work, as commands
```

`rda --help` lists the commands, and `rda help COMMAND` explains one. The
Guide starts with [which command answers which
question](docs/GUIDE.md#which-command).

> [!NOTE]
> rda is at 0.x: a minor release can change commands and their output. It
> has been used most on Apple's arm64e binaries.

## Documentation

| To use rda | |
|---|---|
| [Install](docs/INSTALL.md) | requirements, packages, IDA's GUI, upgrading |
| [Guide](docs/GUIDE.md) | reverse engineering by task, with examples |
| [Usage](docs/USAGE.md) | databases, IDA processes, settings, when something fails |
| [Commands](docs/COMMANDS.md) | every command, its options and fields |
| [Syntax](docs/SYNTAX.md) | targets, filters, output formats, exit codes |

| How it works | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | the parts, and the decisions behind them |
| [Recovery passes](docs/PASSES.md) | what rda adds to IDA's analysis, and how it decides |
| [IDA notes](docs/IDA.md) | what IDA and ida-nexus do that isn't documented |
| [Research](docs/RESEARCH.md) | what was measured of IDA and rda |

[Contributing](CONTRIBUTING.md) has the setup, the tests and the
conventions, and the [Plan](docs/PLAN.md) what comes next.

## Also try

**[gd](https://github.com/hitori-chan/gd)** does for Ghidra what rda does
for IDA, with much the same commands, filters and output. Use it without
an IDA licence, or beside rda: where the two answers differ is where to
look closer.

## License

[GPL-3.0](LICENSE) or later, with [a permission](LICENSE-EXCEPTION) to
combine rda with IDA. Copyright (C) 2026 hitori-chan. rda is an
independent project, not affiliated with Hex-Rays.
