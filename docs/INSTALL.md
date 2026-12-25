# Install

rda runs on Linux, with IDA Pro 9.5.

- [Requirements](#requirements)
- [Set up idalib](#set-up-idalib)
- [Install the binary](#install-the-binary)
- [Build it](#build-it)
- [Check the setup](#check-the-setup)
- [IDA's GUI](#idas-gui)
- [BinDiff and llvm-mc](#bindiff-and-llvm-mc)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)

## Requirements

| Component | Version | For |
|---|---|---|
| [IDA Pro](https://hex-rays.com/ida-pro) with Hex-Rays | 9.5 | everything; idalib runs the headless IDA processes |
| [ida-nexus](https://github.com/HexRaysSA/ida-nexus) | 0.15.0 (protocol 11) | starting and finding the IDA processes; needs Python 3.11 or later |
| [Rust](https://rustup.rs) | 1.101 or later | building rda, if you do |
| [BinDiff](https://github.com/google/bindiff) and [BinExport](https://github.com/google/binexport) | built for IDA 9.5 | `diff prog`, `diff addr` and `export --for` only |
| [LLVM](https://llvm.org)'s `llvm-mc` | 19 or later | `patch asm` on AArch64 only |

## Set up idalib

ida-nexus runs IDA through idalib, IDA as a library, which must know where
IDA is. Do this first.

1. Run the activation script in your IDA's directory, once. It writes
   `~/.idapro/ida-config.json`:

   ```sh
   python /opt/ida-pro-9.5/idalib/python/py-activate-idalib.py
   ```

2. Start IDA once and accept its licence agreement. Until then, idalib
   refuses to run
   (`License not yet accepted, cannot run in batch mode`).

## Install the binary

Each [release](https://github.com/hitori-chan/rda/releases) has one for
x86-64. It needs no library of the system's, so it runs on any
distribution:

```sh
uv tool install ida-nexus==0.15.0     # or: pipx install ida-nexus==0.15.0
mkdir -p ~/.local/bin                 # a directory on your PATH
curl -fL https://github.com/hitori-chan/rda/releases/latest/download/rda-x86_64-unknown-linux-musl.tar.gz |
  tar -xz -C ~/.local/bin --strip-components=1 rda/rda
```

`ida-nexus` must be on `PATH`. rda is one file: it carries its Python
package.

## Build it

For the newest commit, with ida-nexus installed as above:

```sh
git clone https://github.com/hitori-chan/rda && cd rda
cargo install --path . --locked       # into ~/.cargo/bin
```

## Check the setup

```console
$ rda doctor
check           ok  detail
rda             ok  0.56.1 at /home/me/.cargo/bin/rda
ida-nexus       ok  0.15.0, protocol 11: idalib starts
IDA             ok  /opt/ida-pro-9.5
nexus state     ok  /home/me/.idapro/nexus
IDA processes   ok  0 live (any client's)
database store  ok  /home/me/.local/share/rda/db
package cache   ok  /home/me/.cache/rda
package         ok  rda_307abaf1f980
gui plugin      -   not installed: `rda gui install` shares the GUI's database with rda
BinExport       ok  /opt/bindiff/plugins/idapro/binexport12_ida.so
BinDiff         ok  BinDiff 8 (/usr/bin/bindiff)
llvm-mc         ok  LLVM version 23.1.7 (llvm-mc)
```

A failing line says what to fix; `-` is something optional. Then [get
started on a binary](GUIDE.md#get-started-on-a-binary).

## IDA's GUI

```sh
rda gui install       # the plugin; rda gui uninstall removes it
```

rda then works on the databases you open in the GUI
([Usage](USAGE.md#idas-gui)). The plugin needs ida-nexus in the Python
that IDA uses, where `uv tool` and `pipx` don't put it:

```sh
python -m pip install --user ida-nexus==0.15.0
```

pip asks for `--break-system-packages` where the distribution manages
that Python. IDA's Output window says when ida-nexus is missing.

## BinDiff and llvm-mc

`diff prog`, `diff addr` and `export --for` run BinExport in each
database's IDA process, then BinDiff on the two exports. Both must be
built for IDA 9.5; Google's own releases are older (BinExport's last is
of April 2024), so build them from source. `patch asm` on AArch64 runs
LLVM's assembler; x86 needs nothing.

rda looks for `bindiff` and `llvm-mc` on `PATH`, and for BinExport in
`/opt/bindiff`. `rda cfg set KEY PATH` names another place, KEY being
`diff.bindiff`, `patch.llvm_mc` or `diff.binexport`
([Settings](USAGE.md#settings)).

## Upgrade

Install it again, the same way.

When the new rda needs a new ida-nexus, first close what `rda status`
lists (`rda -d NAME close`): it can't reach an IDA that runs the old one.
Other IDA processes take the new rda at the next command, and each
database reruns only the recovery passes that changed, once ([The
first open](USAGE.md#the-first-open)).

## Uninstall

First [export the work](GUIDE.md#keep-your-work-across-rebuilds) you want
to keep, and close the IDA processes that `rda status` lists (`rda -d NAME
close`). Then:

```sh
rda gui uninstall
rm ~/.local/bin/rda                   # or, if you built it: cargo uninstall rda
uv tool uninstall ida-nexus           # unless something else uses it
```

Last, delete rda's directories:

| Directory | Holds |
|---|---|
| `~/.local/share/rda` (`$XDG_DATA_HOME/rda`) | the databases and the copies of their inputs |
| `~/.cache/rda` (`$XDG_CACHE_HOME/rda`) | caches |
| `~/.config/rda` (`$XDG_CONFIG_HOME/rda`) | the global settings |

Each workspace also has its `.rda.toml`, and `.rda.local.toml` where rda
made one.
