# Agent instructions

rda is a command line for IDA: a Rust CLI, and a Python package that runs
inside a headless IDA, reached through ida-nexus. It asks IDA and prints
what IDA knows; it is no other decompiler. Linux only.

- [CONTRIBUTING.md](CONTRIBUTING.md) is the guide: its setup, tests, rules
  and conventions apply to you.
- [Architecture](docs/ARCHITECTURE.md) says how it works, and
  [Recovery passes](docs/PASSES.md) what each pass does. Read the
  [Decisions](docs/ARCHITECTURE.md#decisions) and the [IDA
  notes](docs/IDA.md) before changing behaviour.
- The [Plan](docs/PLAN.md) says what is next, and what was declined.

## Versions

Only the latest of everything: IDA, ida-nexus, Rust, the crates. A new
release replaces the old one in the code, the docs and the package
together. No code for older ones, for a command's former spelling, or for
files an older rda left. One exception: a database made since 0.41 still
opens, and the work in it is kept.

## Never

- Skip a test, or make one depend on the environment.
- Touch an IDA process rda didn't start, or a database someone else is
  using. Run rda, tests and QA on copies, with `XDG_DATA_HOME`,
  `XDG_CACHE_HOME`, `XDG_CONFIG_HOME` and `IDA_NEXUS_STATE_DIR` at
  absolute scratch paths, and `rda gui install` not at all: it writes to
  `~/.idapro`. Close and delete your scratch databases when done.
- Edit `~/.idapro/cfg/hexrays.cfg`: Hex-Rays options are set per process
  with `change_hexrays_config`.
- Make the binary read the source tree: `build.rs` embeds the package.
- Change a recovery pass without bumping its version in `recover.PASSES`
  (a language's: its `passes`).
- Change a request or reply shape in only one of `src/` and
  `python/rda/`, or without a test.
- Put anything of IDA in `crates/common`: gd, rda's sibling for Ghidra,
  uses it too.
- Block IDA's main thread: long work returns `continue` slices.
- Give a partial or uncertain answer that reads like a whole one: fail,
  or say so in a note.

## IDA pitfalls

The commonest; [IDA notes](docs/IDA.md) has the rest.

- After an edit to `python/rda/`, `cargo build`: the binary carries it.
- Use `python/rda/ida.py` (`seg`, `functions`, `string`, …) and the `_ea`
  functions. `getseg`, `get_func`, `idautils.Functions` and the like are
  deprecated, and `idc`'s defaults surprise: its string length of -1
  reads past the string's end.
- Give a prototype a name before `parse_decl`: without one it drops the
  parameters' names (`int (int x)` → `int (int)`).
- An undo takes back `change_hexrays_config` settings (`decomp.ready`).
- One function's decompile can't be sliced, only timed out:
  `decomp._budget` says after how long, and `decomp.EACH` caps it in a
  pass over many.
- A kernelcache's segments are `bundle:SEG.section` (`ida.section`,
  `ida.image`); kexts load through the kcu plugin (`kc.py`).

## Before you commit

1. `./scripts/dev.sh check` and the subjects your change touches pass:
   `cargo test --test e2e code::`. All of `cargo test` runs once, before a
   push, when nothing more is to change: not after each fix.
2. The change follows [Commits and
   versions](CONTRIBUTING.md#commits-and-versions): one logical change,
   a conventional message with a short body and no tool attribution, a
   test for changed behaviour, the version and
   [Commands](docs/COMMANDS.md) for changed input or output, and
   [Recovery passes](docs/PASSES.md) for a changed pass.
3. No databases, scratch files, or binaries you may not redistribute.
