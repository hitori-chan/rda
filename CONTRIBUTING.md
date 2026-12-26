# Contributing

How to build, test and change rda. [Architecture](docs/ARCHITECTURE.md)
says how it works and [what each file
does](docs/ARCHITECTURE.md#source-layout): read its
[Decisions](docs/ARCHITECTURE.md#decisions) and the [IDA
notes](docs/IDA.md) before changing behaviour. The [Plan](docs/PLAN.md)
says what comes next, and what was declined.

- [Set up](#set-up)
- [Test](#test)
- [Rules](#rules)
- [Conventions](#conventions)
- [Commits and versions](#commits-and-versions)

## Set up

You need all that [Install](docs/INSTALL.md) lists (the tests use
BinDiff, BinExport and `llvm-mc` too), [uv](https://docs.astral.sh/uv/)
for ruff, and a C compiler (`cc`).

```sh
cargo build
cargo run -- doctor
```

Try a change away from your own databases and IDA processes: on copies
of binaries, with rda's directories and ida-nexus's registry at absolute
scratch paths:

```sh
export S=$(mktemp -d) RDA=$PWD/target/debug/rda
export XDG_DATA_HOME=$S/data XDG_CACHE_HOME=$S/cache XDG_CONFIG_HOME=$S/config
export IDA_NEXUS_STATE_DIR=$S/nexus
cp tests/fixtures/shapes $S && cd $S && $RDA open shapes
$RDA close                      # stops its IDA process
```

`rda gui install` writes to IDA's own directory (`$IDAUSR`, else
`~/.idapro`) all the same.

## Test

```sh
./scripts/dev.sh check           # all that needs no IDA: formats, lints, unit, file and docs tests
cargo test --test e2e store::    # one subject
cargo test                       # everything, about six minutes
```

While you work, run the check and the subjects your change touches. Run
everything once, when nothing more is to change: before a push, and
before a release after its review, with [retruth](#retruth).

IDA waits for the disk at each save, so the e2e tests take half the time
with their directories in memory. Where `/tmp` isn't, set
`TMPDIR=/dev/shm`. Each test at work needs some 300 MB;
`-- --test-threads N` runs fewer at once.

| Suite | Where | Runs against |
|---|---|---|
| unit tests | `src/` | the Rust code alone |
| file tests | `tests/files.rs` | the crate and the built `rda` on scratch directories, no IDA |
| docs tests | `tests/docs.rs` | the pages' links, and each command, option and setting `rda` has |
| Python tests | `tests/py/`, run by `tests/py.rs` | the package's modules that need no IDA |
| e2e tests | `tests/e2e/` | real IDA and ida-nexus, on the fixtures in `tests/fixtures` |

GitHub runs `./scripts/dev.sh check` on each push to `main` and each pull
request. The e2e tests need IDA, so run those yourself: without IDA,
ida-nexus, BinDiff or `llvm-mc` they fail. Their harness,
`tests/e2e/main.rs`, gives each test a workspace and directories of its
own. A fixture's source says how it was built. One file per subject:

| Subject | Covers |
|---|---|
| `basics` | lists, code, data, search, `py`, formats, errors; reopening; a busy process, one without its database's root node |
| `code` | AArch64 calls and strings, an offset from any pointer (x86, ARM), pointer slots, imports, `patch asm`, `fn mem`, `dec --mba`, call arguments, member references, where functions end (Linux, Windows), object files, strings, the `execs` pass |
| `cxx` | classes, virtual calls, calls across images, dispatch tables, thinned kexts |
| `objc`, `golang` | Objective-C sends; a Go program |
| `write` | every write, its undo and its export |
| `firmware` | fold rules, tables of records, switches, raw images |
| `diff` | two builds compared, `export --for`, `diff images` |
| `worker` | starts, idle exits, closes, waits, interrupts; what is cached and when it is dropped |
| `store` | `prune`, `rm`, what counts as work, export and restore, databases named from elsewhere, fat files' slices |

### retruth

[retruth](https://github.com/hitori-chan/retruth) is a suite rda shares
with [gd](README.md#also-try): small C, C++ and Rust programs for 12
targets, for three of them as object files too, and questions about them
whose answers come from the compiler, not from either tool. rda's known
gaps are listed in it. Run it before a release, in its folder, two
minutes: `RDA=/path/to/rda python -m retruth run rda`.

### QA on real binaries

Four scripts check rda on binaries that can't be redistributed. Run
them by hand, on copies, in the database's workspace. Each exits 1 when
a check fails (`kext.py`: on a difference from gd it can't explain).
Results: [Research](docs/RESEARCH.md#qa).

```sh
python tests/qa/kext.py --gd-db DB --rda-db D     # against gd, on the same kext
python tests/qa/llvm.py --db AGXG15C --image com.apple.AGXG15C   # calls, constants, accesses and C against llvm-objdump
python tests/qa/kc.py --db AGXG15C                # a kext's database from a kernelcache
python tests/qa/dsc.py --db BiometricSupport --cache PATH   # an image's from a dyld shared cache
```

gd needs its own `XDG_STATE_HOME` and `GD_PROJECTS_DIR`.

## Rules

A change that breaks one needs a reason in
[Architecture](docs/ARCHITECTURE.md#decisions).

1. **Tests never skip** or depend on the environment.
2. **The package call is a contract** ([its
   shape](docs/ARCHITECTURE.md#the-package-contract)). It changes in
   `src/` and `python/rda/` together, with a test. The package is
   installed by content hash, so there are no version checks.
3. **The binary never reads the source tree.** `build.rs` embeds
   `python/rda/**/*.py`, and the GUI plugin is `include_str!`ed.
   `CARGO_MANIFEST_DIR` appears only in `build.rs` and tests.
4. **Python runs on IDA's main thread**, one operation at a time, and a
   GUI freezes while it runs. Long work returns `continue` slices, and
   nothing on the main thread waits on the nexus HTTP server.
5. **A recovery pass changes only with its version bumped**
   (`recover.PASSES`, or its language's `passes`): databases rerun
   exactly the passes that changed.
6. **What rda keeps in a database goes in a netnode named `$ rda …`**,
   so IDA's undo covers it. `rda export` writes what differs from the
   baseline, never IDA's own work.
7. **rda never writes next to an input**, never opens a database someone
   else is using, and never touches an IDA process it didn't start. It
   never edits `~/.idapro/cfg/hexrays.cfg`: Hex-Rays options are set per
   process, and not in a GUI.
8. **A table on a terminal, compact rows in a pipe** (`dis` and `dec`
   print their text in both). Only `-o`, `--json` and the `format`
   setting change that.

## Conventions

### Output

- Rows and numbers are as in [Output
  formats](docs/SYNTAX.md#output-formats).
- stderr carries only notes that change what an answer means, as `[rda]
  …` lines.
- An error says what to do next: `error: MSG`, then a `tip:` line for
  each way on (the package's `hint`).

### CLI

- One name per command. Required values are positional. Listings are `ls
  [PATTERN]`. A comparison's other side is one `OTHER`.
- `rda --help` is built from the clap docs, and `GROUPS` and `EXAMPLES`
  in `src/cli/help.rs`. A command's doc comment is one short line
  starting with a verb; a second paragraph would switch `--help` to
  clap's long layout.
- Parse with `cli::parse` or `cli::try_parse_from`.

### Rust

- Rust 2024. `#[must_use]` on infallible accessors.
- No `unwrap()` outside tests and `build.rs`. `error::Error` maps to the
  exit codes.
- `crates/common` (`rda-common`) is what rda and [gd](README.md#also-try)
  share. Nothing of IDA or Ghidra goes in it. gd names a commit of this
  repository, so a change there reaches gd once gd takes the commit; run
  gd's tests with it too.

### Python

- The standard library and IDA's modules only, one concern per module.
- A handler is `@command("name") def f(args) -> dict`, and raises
  `err.Err`.
- Use `python/rda/ida.py` and IDA's `_ea` functions, not the ones 9.5
  deprecates ([IDA notes](docs/IDA.md#the-api)).
- C++ analysis is `python/rda/cxx/`: `cxx.current()` is the model.
  Commands use it; they don't grow C++ APIs of their own.
- What a language adds goes through `lang.py`
  ([Languages](docs/ARCHITECTURE.md#languages)). Commands never import a
  language's module.
- A module that runs without IDA has its tests in
  `tests/py/test_MODULE.py`.

### Docs

- Each fact has one home; other pages link to it.

  | Page | Holds |
  |---|---|
  | `README.md` | what rda is and how to start |
  | `SECURITY.md` | what to report privately, and what runs with the user's rights |
  | `docs/INSTALL.md` | requirements, packages, the GUI plugin, upgrading |
  | `docs/GUIDE.md` | reverse engineering by task |
  | `docs/USAGE.md` | databases, IDA processes, failures, settings |
  | `docs/COMMANDS.md` | every command, its options and fields |
  | `docs/SYNTAX.md` | targets, filters, output formats, global options |
  | `docs/ARCHITECTURE.md` | how it works now, and why |
  | `docs/PASSES.md` | what each recovery pass does, and how it decides |
  | `docs/IDA.md` | what IDA and ida-nexus do that isn't documented |
  | `docs/PLAN.md` | what comes next, and what was declined |
  | `docs/RESEARCH.md` | what was measured |
  | `docs/img/` | the pictures, and the data and script that draw them |

- Pages say what is true now. What changed is in the releases' text and
  git's history.
- Plain sentences, a table for options and fields, examples with real
  output. Numbers are measured, with their date when they may change;
  another project's figures say whose they are.
- Diagrams are Mermaid. Charts, and the README's terminal, are drawn by
  `docs/img/charts.py` from `research.json` and `demo.txt` beside it:
  change the data or the script, never the SVG.
- A command, error or tip that changes also changes in the Guide's
  [Common mistakes](docs/GUIDE.md#common-mistakes) and [Quick
  reference](docs/GUIDE.md#quick-reference), where they name it.

## Commits and versions

- One commit per logical change, after the tests pass; every commit
  builds and passes on its own.
- Messages are conventional (`feat:`, `fix:`, `docs:`, `test:`,
  `chore:`), with a short body and no tool attribution.
- Never commit databases, scratch files, or binaries you may not
  redistribute.
- A change to a command's behaviour has a test. A change to what
  commands accept or print bumps the minor version and updates
  [Commands](docs/COMMANDS.md). `./scripts/dev.sh release X.Y.Z` puts
  the version in each file that has it, checks, commits and tags it
  `vX.Y.Z`: push with `git push --follow-tags`.
- The pushed tag makes a draft release on GitHub with the Linux binary
  (`./scripts/dev.sh dist` builds the same here). Write in it what a
  user notices, then publish it.
- A new ida-nexus release goes in `nexus::VERSION` and the docs together;
  a new protocol in `nexus::PROTOCOL`.

