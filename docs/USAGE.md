# Usage

How rda keeps databases and IDA processes, what it does when something
goes wrong, and its settings. [Commands](COMMANDS.md) covers every
option.

- [How it fits together](#how-it-fits-together)
- [Databases](#databases): [the first open](#the-first-open), [cleaning
  up](#cleaning-up-the-store)
- [The workspace](#the-workspace): [the workspace
  file](#the-workspace-file)
- [IDA processes](#ida-processes), and [IDA's GUI](#idas-gui)
- [Long commands](#long-commands): [timeouts](#timeouts), [a busy
  process](#a-busy-ida-process)
- [When something fails](#when-something-fails)
- [Kernelcaches](#kernelcaches) and [dyld shared
  caches](#dyld-shared-caches)
- [Configuration](#configuration): [settings](#settings), [environment
  variables](#environment-variables), [files](#files)

## How it fits together

`rda open` analyses a binary once. It keeps the database in rda's
**store**, and records an **alias** for it in the **workspace**, the
directory with your `.rda.toml`. From then on a command takes the alias
to the database, and asks the **IDA process** that has it open. When
there is none, rda starts one.

```mermaid
flowchart LR
    C["rda -d kext dec F"] --> A
    subgraph W [your workspace]
        A["the alias kext,<br>in .rda.toml"] --> B["the binary"]
    end
    subgraph S [rda's store]
        D[("its database,<br>an .i64")]
    end
    B -->|by its contents| D
    D <-->|loaded, saved| P["the IDA process<br>that answers"]
```

## Databases

A binary's database is in the store, in
`~/.local/share/rda/db/<name>-<sha256:8>/`, beside a copy of the binary.
rda never writes next to the input, and reuses a database only for the
same contents. An `.i64` you open is used where it is.

An alias whose input has moved or been deleted still opens its database,
with a note; building a new one needs the input back.

### The first open

The first open runs IDA's auto-analysis, then rda's [recovery
passes](PASSES.md#recovery-passes), which add what IDA leaves out:
functions, the targets of virtual calls, C++ types. A kext takes about
15 s.

- A newer rda runs its new or changed passes once on each database: at
  the next `rda open`, or just before the first command whose answer
  they could change. A line up front says which, and about how long.
- A pass that stops on an error costs only what it would have found. A
  note names it, and `rda info` keeps it (`passes_failed`).
- Once a kext or a cache's image is loaded, an open that fails keeps the
  database: the same command goes on from there.

### Cleaning up the store

`rda ls --all` lists every database in the store. Its last line says
what the store holds and what `rda prune` would free.

```sh
rda rm old               # a database, and its alias
rda prune                # what nothing needs: previous saves, failed first opens, old caches
rda prune --gone         # also databases whose input is gone: nothing can build them again
rda prune --unused 60    # also databases no command used for 60 days: one is built again
                         # when next used, if its input is still there
```

`rda prune` lists what would go and asks first. In a script, where
nobody can answer, it deletes nothing without `--yes`. A database that
is open stays, and so does one that holds work (what `rda export`
writes) unless you add `--force`. A database that was only read counts
as used. What was deleted is logged ([the
details](COMMANDS.md#rda-prune)).

## The workspace

`.rda.toml`, in the working directory or a parent, maps aliases to
databases and names the default, which commands without `-d` use. `rda
open` writes the alias: the file's name, or `--name` (an `.i64` gets one
only with `--name`). It makes a database the default only when there is
none, so opening another never changes what commands without `-d` use.

| Command | Does |
|---|---|
| `rda -d DB CMD` | runs one command on DB: an alias, a binary or an `.i64` (no `rda open` needed) |
| `rda use DB` | makes DB the default; `rda use` prints it |
| `rda ls` | lists the workspace's databases |
| `rda open FILE --no-alias` | opens FILE and records nothing: `-d FILE` names it |

- **From elsewhere**, `-d ALIAS` works once rda has used the workspace,
  when it can mean only one database. So does a database's name in the
  store (`SkyLight`).
- **In a shared directory** (`/tmp`), the file is for that directory
  alone, not for those below it.
- **In a linked git worktree**, an alias whose file isn't there names
  the main worktree's.
- **`.rda.local.toml`** beside `.rda.toml` takes the same keys and wins.
  When git tracks `.rda.toml`, or the local file exists, `open`, `use`,
  `rm` and `prune` write there, and the shared file stays as it is. Add
  it to `.gitignore`.

### The workspace file

```toml
limit = 200                      # any setting

[db]
default = "kext"                 # what commands use without -d
kext = "kexts/AGXG15C_1483.macho"
old = "/data/old.macho.i64"

# a kernelcache's kexts, with the kernel and their libraries
AGXG15C = { kernelcache = "kc/kc1483_mac15j.km", kext = "com.apple.AGXG15C" }
gpu = { kernelcache = "kc/kc1483_mac15j.km", kext = ["com.apple.A", "com.apple.B"] }

# a dyld shared cache's images, with what IDA loads for them
BiometricSupport = { dyld_cache = "dsc/dyld_shared_cache_arm64e", image = "/System/Library/PrivateFrameworks/BiometricSupport.framework/Versions/A/BiometricSupport" }

# a fat Mach-O's slice
tool_arm64 = { file = "bin/tool", arch = "arm64" }
```

Paths are relative to the file. Settings go before the first table, and
[fold rules](GUIDE.md#fold-inlined-idioms) in `[[fold]]` tables. When
rda records a value it changes that value only: comments and order stay.
A key nothing reads is an error (a mistyped setting, an alias outside
`[db]`), and so is a setting that names a program or a plugin: a folder
from elsewhere could bring its own.

## IDA processes

A command finds the IDA process holding its database through ida-nexus,
or starts one, headless, in under a second. The process stays up for the
next command. After 30 minutes without one (`worker.idle`) it exits, and
saves if something changed.

`rda status` lists the processes and what each runs. `rda save` saves a
database now, and `rda close` saves it and stops its process ([the
options](COMMANDS.md#rda-save-rda-close-rda-status)).

- **Saves are checked**: rda opens a copy of each with idalib, about 3 s
  for a kernelcache's, and keeps the save before it until then.
- **Unpacked files** (`.id0`, `.id1`, `.id2`, `.nam`, `.til`) sit beside
  the `.i64` while IDA has it open; a clean close removes them.
- **Memory**: a process takes about 150 MB and twice the `.i64`'s size.
  When memory is short for one more, idle ones rda started exit early,
  the longest idle first, and a note names them. One idle for under a
  minute stays, unless `worker.max` processes are up. One that is busy
  or used by another client always stays.
- **A slow start or save** is waited for while IDA works at it. A start
  that does nothing for `timeout.launch` seconds is stopped. `rda close
  --timeout SECS` ends the wait, not the save.
- **A database open in another IDA** without ida-nexus (a GUI without
  rda's plugin) is refused, rather than opened twice.

## IDA's GUI

With [rda's plugin](INSTALL.md#idas-gui), rda works on the database open
in a GUI, through the GUI:

- What rda writes shows in the GUI at once, and the other way round.
  `rda undo` reverts either's.
- The GUI freezes while a command runs, and keeps its own Hex-Rays
  settings.
- `rda close` is refused: close the database in the GUI. Recovery passes
  wait for `rda open`.

## Long commands

A long command shows its progress on a terminal. In a pipe only `open`,
`export`, `diff prog` and `dec` over many functions do, a line every
30 s. Scans run in slices of a quarter second, so they never block a GUI
or another client for long.

Ctrl-C stops the operation in IDA (exit 130), and a write it cuts short
is undone; a second one exits at once. SIGTERM, which `timeout 60 rda …`
sends, stops the command alone: an index, `find c`'s C or the recovery
passes go on [in the background](COMMANDS.md#background-builds), and the
next command that needs them goes on from there.

### Timeouts

| Limit | On | Changed with |
|---|---|---|
| 100 s | a command's time in IDA | `--timeout SECS` (0: no limit), or the `timeout.call` setting |
| 1800 s | the analysis and passes of `rda open`, `export`, `diff prog`'s matching | the `timeout.open` setting only: `RDA_TIMEOUT_OPEN=5400 rda open …` |
| 60 s | each function, in a pass over many | |

- A command that runs out says how far it got and keeps what it did:
  run again, it goes on from there.
- A search's index and `find c`'s C go on being built in the background
  ([Background builds](COMMANDS.md#background-builds)).
- A function Hex-Rays can't finish fails with `decompile_timeout`.

> [!WARNING]
> Bound a command with `--timeout`, not by killing rda (`timeout 60 rda
> …`): out of its own time, a search prints the rows it has and says how
> far it got. SIGKILL (`timeout -s KILL`) loses the work, too.

### A busy IDA process

An IDA process runs one command at a time. A command that finds it busy
waits up to `--timeout`, and says after 3 s what it is waiting for. Then
it fails, and says whether IDA is working (wait, or `--timeout 0`) or
stuck.

A process is **stuck** when work waits on its main thread and that has
used no CPU for a minute. Commands then fail at once, and it stops
itself after `worker.idle` seconds. `rda close --force` stops it now,
which can take 3 minutes: don't wrap it in a shorter `timeout`.

## When something fails

A failure loses at most what was not saved, since rda checks each save
and keeps the one before it. Keep an export of your work too ([Keep your
work across rebuilds](GUIDE.md#keep-your-work-across-rebuilds)).

| What happened | What rda does | What you do |
|---|---|---|
| The IDA process is stuck | commands fail saying so; its threads' stacks go to its ida-nexus log | `rda close --force` |
| The IDA process died | the next command reopens the last save (`rda open` starts again if there is none), and says what the process was running and where the unsaved state went (`DB.i64.crash-<secs>/`) | replay your last export if work is missing |
| A save you asked for can't be read back | an error; the previous save is put back, and the process still has the database in memory | `rda export --out FILE` keeps the work |
| The save an idle exit made can't be opened | it saves again; if that fails too, the save goes to `DB.i64.damaged-<secs>/`, the previous one comes back, and the next command says what was lost | replay your last export: the message gives the `batch` |
| A save can't be opened and there is no earlier one | the error gives IDA's reason (`Database is empty`, `CRC32 mismatch`) | `rda open ALIAS --fresh` builds it again (the old one moves to `DB.i64.replaced-<secs>/`), then `rda -d ALIAS batch FILE --keep-going` |
| The open database has no root node (the record of its input file, processor and hashes): once saved, it wouldn't open again | a process rda started is replaced before any command runs | for one rda didn't start: `rda export --out FILE`, then `rda close --no-save` |

`rda ls --check` tests every save. `rda ls` counts the copies set aside
beside each (`aside`), and `rda prune --unused DAYS` deletes the old
ones.

## Kernelcaches

```sh
rda open kc.km --kext com.apple.AGXG15C      # or --kext AGXG15C
```

A kernelcache is Apple's kernel and its extensions (kexts) in one file.
One database holds the kernel, the kext, and the kexts it links against
directly. Every call into another image lands on a named function, and
the C++ analysis sees the kernel's classes.

```mermaid
flowchart LR
    KC[kernelcache] -->|once, about 3 min| K[(the kernel's database)]
    K -->|copy, load the kext and its libraries, about 2 min| S[(AGXG15C's database)]
    DSC[dyld shared cache] -->|once, about 5 s| H[(the header's database)]
    H -->|copy, load the images and libobjc, about 50 s| I[(BiometricSupport's database)]
```

- **Input**: the decompressed Mach-O (an `MH_FILESET`). `img4tool -e`
  unpacks an `.im4p`.
- **The kernel's database** is made once per kernelcache (`rda open KC`
  alone makes it), and copied for each set of kexts. `rda ls --all`
  marks it `kernel`; once it is deleted, the next set of kexts analyses
  the kernel again. It loads kexts from the store's copy of the
  kernelcache, so a copy of the database elsewhere can't.
- **Rows carry `image`**, the bundle id, and `-f 'image =
  com.apple.AGXG15C'` keeps one image's; a scan then reads only that.
- **An address this database lacks** gets an error naming the
  workspace's database that has it, or the kext to load.

## Dyld shared caches

```sh
rda open dyld_shared_cache_arm64e --image BiometricSupport   # or its install path
```

A dyld shared cache holds the system libraries of macOS or iOS, its
images. One database holds an image and what IDA loads for it:
selector stubs, GOTs, branch mappings and libobjc. Calls into other
images land on named stubs. It is built as a kernelcache's is: the
header's database once per cache, then a copy for each set of images.
BiometricSupport's is 273 MB.

- **Input**: the top-level file, with its subcaches beside it (`.01`,
  `.25.dylddata`, … , `.symbols`), as `ipsw` extracts them. The store
  links to the subcaches, so the cache must stay where it is while
  images are loaded. Databases you have already made work without the
  cache, but for what the last point here says.
- **Rows carry `image`**: `BiometricSupport`, `libobjc.A`, or the stub
  or GOT region a row is in. An address in an image not loaded names it,
  for `--image`.
- **Of libobjc's `__OBJC_RO`** (124 MB: every image's selectors, and the
  Objective-C tables) the database has the pages that the images rda
  loaded refer to. `find str` and `find bytes` search those; `mem read`
  gets any other from the cache, or says that the cache is gone or of
  another build.

## Configuration

Nothing needs configuring. `rda cfg` shows every setting, its value and
where it came from. The first of these that sets a key wins:

1. flags: `-o`, `--limit`, `--timeout`, …
2. environment: `RDA_<KEY>`, upper case, `.` as `_` (`timeout.call` is
   `RDA_TIMEOUT_CALL`)
3. the workspace: `.rda.local.toml`, then `.rda.toml`
4. the global file: `~/.config/rda/config.toml`

```sh
rda cfg set timeout.call 120     # in the global config.toml
rda cfg set limit 200 --local    # in the workspace's .rda.toml
rda cfg unset timeout.call
```

Dotted keys are TOML tables (`[timeout] call = 120`). Paths expand `~`
and are relative to the file holding them.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `format` | `auto` | the output format: `auto` is a table on a terminal and `compact` in a pipe; `jsonl` suits scripts |
| `limit` | `100` | rows a list over the database shows; `0` = all. The default counts on a terminal only; one you set, in a pipe too |
| `timeout.call` | `100` | seconds of IDA's time for one command; `0` = no limit |
| `timeout.open` | `1800` | seconds for `rda open`'s analysis and recovery passes, `export` and `diff prog`'s matching |
| `timeout.launch` | `120` | an IDA process that does nothing for this many seconds as it starts is stopped |
| `worker.idle` | `1800` | seconds an IDA process rda started waits for a command before it exits; stuck that long, it is stopped without saving |
| `worker.max` | `0` | with this many IDA processes up, starting one closes the longest idle first; `0` = only when memory is short |
| `nexus.cmd` | `ida-nexus` | the ida-nexus program; like the next three, not from a workspace |
| `diff.bindiff` | `bindiff` | the BinDiff program |
| `diff.binexport` | `/opt/bindiff/plugins/idapro/binexport12_ida.so` | BinExport's IDA plugin |
| `patch.llvm_mc` | `llvm-mc` | LLVM's assembler, for `patch asm` |
| `scripts_dir` | | a directory `rda py -F NAME` finds scripts in and `rda py` code imports from |

### Environment variables

| Variable | Effect |
|---|---|
| `RDA_<KEY>` | a setting |
| `IDAUSR` | IDA's user directory: the GUI plugin and the nexus state go there |
| `IDA_NEXUS_STATE_DIR` | ida-nexus's registry (default `$IDAUSR/nexus`, else `~/.idapro/nexus`); one of its own isolates rda's IDA processes from other clients' |
| `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME` | rda's directories; used only when absolute |
| `NO_COLOR`, `TERM=dumb`, `CLICOLOR_FORCE` | colors in help: the first two turn them off, the last on |
| `COLUMNS` | the table width, on a terminal that reports none |

### Files

**The store**, `~/.local/share/rda/`:

| Path | Holds |
|---|---|
| `db/<name>-<sha256:8>/` | a binary's copy and its `.i64` |
| `db/…/<name>.i64.prev` | the save before, until the last one is checked |
| `db/…/<name>.i64.used` | nothing: its time says when a command last used the database, to the hour |
| `db/…/<name>.i64.{crash,damaged,replaced}-<secs>/` | what a process that died had not saved; a save IDA could not open; a database `open --fresh` replaced |
| `db/…/<cache>.<image>.i64.images` | the images a cache's database was opened for |
| `db/index.json` | the inputs' hashes and paths |
| `deleted.jsonl` | what `rda prune` and `rda rm` deleted |
| `workspaces/` | the workspaces rda used, so their aliases work from elsewhere |

**The cache**, `~/.cache/rda/`. Anything in it can be deleted.

| Path | Holds |
|---|---|
| `py/<hash>/` | rda's Python package |
| `maps/`, `sites/` | each database's segments and virtual call sites |
| `ctext/`, `operands/`, `text/`, `accesses/` | the C `find c` decompiled and the code's indexes, by save |
| `diff/`, `export/` | pairs of databases' matches, and a cache's BinExport files, by save |
| `check/`, `fresh/` | scratch copies: a save being checked, a fresh analysis for `export --fresh` |
| `workers/`, `jobs/` | what each IDA process runs, and each background build |
