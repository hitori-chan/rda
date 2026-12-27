# Architecture

How rda works inside, and the decisions behind it.
[Contributing](../CONTRIBUTING.md) has the rules for changing it, and
[Research](RESEARCH.md) the measurements.

```text
rda (Rust, per call)                    IDA process (resident, one per database)
  clap → plan → session  ── HTTP ──▶      ida-nexus worker (idalib), or IDA's GUI + rda's plugin
  render                 ◀── JSON ──      rda_<hash>: rda's Python package
                                            handlers, caches, IDB hooks, C++ model, recovery passes
```

- **ida-nexus keeps the IDA processes**: one per database, shared with
  the GUI and other nexus clients, with leases and cancellation.
- **Rust speaks [its protocol](IDA.md#ida-nexuss-protocol)**, with std
  only: a call from a new process takes less time than Python needs to
  start ([measured](RESEARCH.md#what-a-call-costs)).
- **The work runs in IDA**, in a Python package on IDAPython's `ida_*`
  modules.
- **Every request names its database.** There is no "current program" to
  leave on the wrong image.

The words used here: a **database** is IDA's `.i64`, and a **save** the
file as it is on disk. An **IDA process** holds one database open, as a
headless ida-nexus **worker** or as IDA's GUI. The **package** is rda's
Python in that process; its **keeper** is the thread that keeps a worker
up while it is used. The **passes** add what IDA's analysis leaves out.
The **baseline** is the database as they left it, and what a person
changed since is **work**.

**Contents**

- The system: [one call](#one-call), [the package
  contract](#the-package-contract), [long work](#long-work), [IDA
  processes](#ida-processes), [revisions and
  caches](#revisions-and-caches), [the baseline](#the-baseline)
- By subject: [languages](#languages) ([C++](#c-model),
  [Objective-C](#objective-c-sends), [Go](#go-programs)),
  [kernelcaches and dyld shared
  caches](#kernelcaches-and-dyld-shared-caches), [diff](#diff), [the GUI
  plugin](#gui-plugin)
- To look up: [decisions](#decisions), [source layout](#source-layout)

Two subjects have a page of their own: the [recovery passes](PASSES.md),
and what was [learned of IDA](IDA.md).

## One call

```mermaid
sequenceDiagram
    participant C as rda, one command
    participant R as ida-nexus registry
    participant W as IDA process
    participant P as rda's package, in IDA
    C->>R: the database's record (its flock and pid)
    opt no process holds it
        C->>W: start ida-nexus worker INPUT --managed
    end
    C->>W: open a lease
    loop while the reply says continue
        C->>W: POST /execute_python
        W->>P: call(request), on IDA's main thread
        P-->>C: rows, data, text or an error, and notes
    end
    C->>W: release the lease
```

1. **Resolve the database** (`app.rs`, `store/`): `-d`, else the
   workspace's default, to an `.i64`.
2. **Find its IDA process** in the nexus registry. When none holds it,
   rda takes the spawn lock and starts a worker under `setsid`, in `/`
   (`nexus/`): IDA's Python doesn't start in a folder with a
   `sitecustomize.py`, as another's may have. It gets IDA's switches for
   a new database (`-R`, a cache's `-T` loader, a raw image's `-p` and
   `-b`). It takes the record of the process it started or of the
   database it asked for, never one by its name alone. A record of
   another protocol is refused.
3. **Lease and call.** One `POST /execute_python` imports the package
   once per process and calls `rda_<hash>.call(request)`. The server is
   Python in IDA, so it can't answer while IDA's main thread runs
   another client's command. A command waits for its turn up to
   `--timeout`, and says after 3 s what it waits for. Once its call
   runs, it gives up 30 s past its own time.
4. **Reply.** Rows, an object, text or an error. `continue` asks for the
   next slice; notes go to stderr.

`batch` and `diff` hold one session per database for the whole run.

## The package contract

The CLI and the package are one build, and speak JSON. `build.rs` embeds
`python/rda/**/*.py` and hashes it, and the binary writes the files once
to `$XDG_CACHE_HOME/rda/py/<hash>/rda_<hash>/`. So an upgraded rda never
talks to old code, and no versions are compared.

```text
→ {"cmd": "xref_to", "args": {"target": "F", "filter": "boot", "limit": 100},
   "limits": {"timeout": 100}, "keeper": {"port": …, "token": …, "idle": 1800},
   "op": "rda-op-…", "origin": {"pid": …, "argv": "rda xref to F"},
   "record": "$XDG_CACHE_HOME/rda/workers/PID.json"}
← {"rows": […], "total": 12, "truncated": false, "notes": ["…"]}
← {"data": {…}}  |  {"text": "…"}  |  {"value": …}
← {"error": {"code": "not_found", "msg": "…", "hint": "…", "address": "…"}}
← {"continue": {…}, "progress": "3/19 segments"}
← {"recover_first": ["types"], "due_seconds": 66}   the passes to run before this answer
← … "due": ["types"], "due_seconds": 9             in a GUI: the passes still to run
```

- **Handlers** are `@command("name") def f(args) -> dict`
  (`registry.py`), and raise `err.Err(code, msg, hint)`. The codes:
  `bad_args`, `not_found`, `not_mapped`, `rejected` (a write IDA
  refused), `internal` (with a trace), and a few command-specific ones.
  An error's reply keeps what the command printed before it.
- **Values.** Addresses and 64-bit values are strings; numbers are only
  for counts and sizes. Text from the binary is escaped and never run.
- **Time.** `limits.timeout` is what is left of the command's time, its
  slices together. ida-nexus stops a call sent without a timeout at 60
  s, so "no limit" is sent as 10⁹ s.
- **Queued analysis.** Before a command runs, the package runs what
  IDA's analysis queued, up to 2 s (`recover.drain`): a headless worker
  runs nothing else after the first analysis.
- **Writes** (`write: true`, `session::WRITES`) make one undo point,
  wait for the reanalysis they queued, and have ida-nexus flush the
  database. They are never retried.
- **Passes first.** `recover_first` names the passes that an upgraded
  rda changed and that could change this answer (`recover.CHANGES`
  against `rda.READS`). The CLI says what runs, runs them, and asks
  again. A GUI's process answers at once, and names them in `due`.
  `export`, `rm` and `prune` don't wait: they compare with the baseline,
  which the passes move along. Of the queued analysis they run only a
  script's. `export --fresh`'s comparison waits for every pass.

## Long work

IDA runs one operation at a time on its main thread, and a GUI freezes
while it runs. So scans, index builds and decompiles of many functions
run in slices of 0.25 s (`ctx.slice`): each returns
`{continue, progress}` with a token, and the client calls again with it.
That gives a progress line, lets Ctrl-C stop between slices
(`/cancel_operation`), and never starves another client.

The recovery passes run one a call, and one that decompiles is a generator:
a step a function, as many as the slice has time for (`recover._run`).

One decompile can't be sliced. Hex-Rays gets what is left of the
command's time (`set_decompiler_timeout`). In a pass over many functions
each has 60 s at most (`decomp.EACH`), so one that never settles doesn't
hold up the rest.

**Builds that outlast their command** (`background.rs`). When a build
runs out of the command's time, or SIGTERM stops the command, and it has
under 30 minutes left, the command starts a detached `rda` that attaches
to the same IDA process and calls on with the token. After SIGTERM the
recovery passes go on so, too: they are recorded once all of them ran,
so under a `timeout` shorter than that each command would start them
over. A command that needs them waits for that process
(`Session::await_passes`) and doesn't run them again if it came to its
end (`recover.ENDED`); if it was stopped, the command fails rather than
take them over, or `rda close` would wait for it. What the passes said
there is kept in the database for the next command that prints notes
(`recover.untold`). A database made for one command, or thrown away when
it stops, leaves nothing behind (`Session::stays`). It records its progress in
`$XDG_CACHE_HOME/rda/jobs/PID.json`, which `rda status` reads. The same
command run again joins it. `rda close` stops it first, since ida-nexus
closes a worker only when its last lease goes.

## IDA processes

A database has one IDA process, started by the first command that needs
it and ended when idle. The rest of this section is how that process is
kept from getting lost, stuck, or saved wrong.

```mermaid
stateDiagram-v2
    [*] --> idle: started, under a second
    idle --> busy: a command's call
    busy --> idle: the call returns
    busy --> stuck: work waits, its main thread uses no CPU for a minute
    idle --> [*]: worker.idle without a call, a change saved first
    stuck --> [*]: worker.idle stuck, killed, the next command reopens the last save
    busy --> [*]: close --force, SIGTERM saves, SIGKILL if its main thread stays idle
```

**The keeper** (`keeper.py`). A managed worker exits when its last lease
goes, so the package holds one on its own server, and releases it after
`worker.idle` seconds without an rda call, counted from a call's end. So
another client that releases its lease with no grace doesn't stop the
worker. One gone anyway is started again by the next call; everything
the package caches can be made again.

**What a process runs.** A busy process answers nothing until its
command ends. So the package keeps a record of what it runs, and waiting
commands and `rda status` read that (`worker.py`, `worker.rs`;
`$XDG_CACHE_HOME/rda/workers/PID.json`). It has the client's command
line and pid, its operation, what in it may take long, and the main
thread's CPU time, which the keeper samples every 5 s. The file has two
fixed halves, one per writer, so neither waits.

**Starts and stops take what they take.** While IDA opens a database, or
saves one as it exits, ida-nexus answers nothing, for minutes on a
machine that swaps. `worker::Moving` watches the main thread's CPU time,
page faults, disk waits and the process's I/O instead of a clock. A
start that shows none for `timeout.launch` is killed; an exit that shows
none for a minute is reported. A refused connection from a live process
means that it is on its way out (`Error::Leaving`): the command waits,
then starts another.

**Room for one more** (`room.rs`). Before a spawn, while memory is short
or `worker.max` processes are up, idle ones are asked to exit
(`keeper_leave`), the longest idle first, with the checks and the save
of an idle exit. A process takes [about 150 MB and twice its
`.i64`](RESEARCH.md#what-an-ida-process-takes); memory is short when
less than that and a sixteenth of the machine's is available. One idle
for under a minute is likely between two commands: it goes only when
`worker.max` is reached.

### A stuck process

A process is stuck when work waits on its main thread and that uses no
CPU for a minute (half of `worker.idle` if less). No answer ever comes,
and ida-nexus closes a worker only between operations. So:

- commands fail at once;
- the keeper writes the threads' stacks to the ida-nexus log (fd 2);
- once stuck for `worker.idle`, it records why and SIGKILLs its process,
  and the next command says why.

**ida-nexus's interrupt race** is one way to get there: a deadline or a
cancel that meets the end of a call leaves the main thread waiting on a
lock it holds itself
([how](RESEARCH.md#ida-nexus-deadlocks-on-an-interrupt-as-a-call-ends)).
rda's calls end close to their deadline by design, so `guard.py`
replaces ida-nexus's `_interrupt_thread`: once an rda call has returned
nothing is injected, and one injected before is raised in rda's frame.

### Stopping a process

`rda close --force` tries the usual close for 5 s, then signals the
worker through a pidfd, once its command line shows it is the record's:
SIGTERM, on which ida-nexus saves as it exits, then SIGKILL once its
main thread uses no CPU for 10 s, or after 2 minutes.

**A close without saving never saves**: `close --no-save`, and a process
without a root node, ask for `close_database(False)`. With `--force`,
when that close fails (or at once for a stuck process), they get
SIGKILL, never the SIGTERM that saves. Nothing sets `DBFL_KILL`: saving
with it deletes the files the open database uses.

### Saves

- **Checked** (`idacheck.rs`). ida-nexus reports only "Failed to open
  database", so rda opens the `.i64` with idalib in a child process and
  reads IDA's own log (`-L`): through a hard link in a folder of its
  own, since IDA only reads that file and unpacks beside it. It does so
  after every save it asks for, when a worker fails to open a database,
  and in `ls --check`.
- **The save before is kept** as `<idb>.i64.prev` until the new one
  opens: a hard link, since IDA writes each save to a new file and
  renames it.
- **The idle exit saves only a change.** A hook on every IDB event marks
  one (not IDA's own inside a save), and each call but the read-only
  ones. What Hex-Rays changes as rda decompiles is no change
  (`hooks.hexrays()`, and the analysis it queued, `hooks.analysis()`):
  the next process makes it again. If IDA can't open the save, the
  keeper saves once more; if that is no good either, it goes aside as
  `.damaged-<secs>/` and the one before it comes back.
- **When another client holds a lease**, the process saves as it exits,
  unchecked. The next open puts `.prev` back if IDA can't open that
  save, and `rda prune` deletes the `.prev`s no command came back for.
- **An upgraded rda's first command** retires the older package in a
  live process, and its keeper takes over what the old one knew
  (`keeper.take_over`): a change it saw, or could not tell, is saved.
- **What the save lacks is listed** in `<idb>.unsaved` (`unsaved.py`,
  `store/unsaved.rs`), since a killed process can't say. Each change is
  written there before IDA makes it, with the stamp of the save there is
  then: it is lost if the save on disk still is that one, or is again,
  put back for one IDA can't open. `rda py`'s code is listed as what may
  have changed something, unless an IDB event says that it did; so is
  another program's change, by its event. The list goes when the process
  closes the database and nothing is lost.
- **A killed worker** leaves IDA's unpacked files beside the `.i64`, and
  nothing holding the `.id0`'s `flock`. If the list says that the save
  lacks nothing, rda deletes them. Else, or with no list, it moves them
  to `<idb>.crash-<secs>/`, so IDA reopens the last save cleanly; or
  analyses the file again, when it was killed before its first save.
- **A database without its root node.** The root node is the record of a
  database that says what it is of: the input file, its hashes, the
  processor. A database can come up without it. All else is there and
  works, but once saved, it opens no more: "Database is empty". So rda
  asks each process it starts whether the record is there before any
  command runs; if not, it stops that process without saving, waits two
  seconds and starts another. The file was never written, so nothing is
  lost. A save is checked the same way before the one before it goes.
  A process found in that state answers only `export` (and the
  `sym_unrecorded` before it) and `keeper_stop`.

## Revisions and caches

A cache records the revision it was built at, and is rebuilt when that
has moved. `hooks.py` installs IDB and IDP hooks once per process, which
move the revisions on any client's change, the GUI's too. A change moves
its revision and those after it: a rename drops the C++ model and keeps
the code index.

```mermaid
flowchart LR
    i["<b>insns_revision</b><br/>instructions,<br/>bytes, segments"] --> f["<b>code_revision</b><br/>functions"] --> n["<b>revision</b><br/>data, names"] --> t["<b>types_revision</b><br/>types,<br/>prototypes"] --> c["<b>c_revision</b><br/>all but Hex-Rays'<br/>own changes"]
    i -.- k2[(code index)]
    f -.- k3[(computed<br/>accesses)]
    n -.- k4[(C++ model)]
    c -.- k5[(the C of every<br/>function)]
```

| Revision | Moves on |
|---|---|
| `insns_revision()` | instructions made or gone, bytes patched, segments |
| `flow_revision()` | those, and functions made or gone, or with other bounds |
| `code_revision()` | those, and functions' flags, frames and prototypes; not data made or typed |
| `bytes_revision()` | bytes patched, segments added, deleted or moved |
| `revision()` | what `code_revision()` does, data, and names (a segment's too) |
| `types_revision()` | those, and types and prototypes |
| `c_revision()` | `types_revision()`, but what Hex-Rays changes as rda decompiles, and a write to the C of a few functions (`c_edits(since)`) |
| `local_types_revision()` | the local types (which there are, by name) |
| `text_revision()` | `insns_revision()`, and what changes how many instructions print; a few are logged instead (`edits(since)`) |

| Cache | Built by | Kept while |
|---|---|---|
| code index (`codeindex.py`, `operands.py`): instruction text, operand values | the first `find insn` or `find const` | `text_revision()`, `insns_revision()`; on disk |
| text in memory (`rawtext.py`): runs of 4 or more printable characters | the first `find str` the defined strings don't answer | `bytes_revision()` |
| C++ model (`cxx/model.py`) | the first use after a rename: 0.5 s | `revision()` |
| virtual call sites | on open: 6.5 s on a kext | on disk, keyed by the package and the indirect branches |
| every function's C (`ctext.py`) | the first `find c` | `c_revision()`; on disk |
| what a command read in a function's C (`decomp.OfC`): member accesses, call arguments, call trees, a class's members, accesses through a global | the first query of each | that function's C |
| computed accesses (`addrs.py`) | the first `xref to` data, or `'*($p + N)'` | `flow_revision()`; on disk |
| segment maps | `open` | for the error naming the database that has an address |

**Writes redo only what they change.**

- A local variable's name or type, and a comment in the C, change one
  function's C with no event the hooks count: `lvar` and `cmt` log it
  (`decomp.changed(f)`).
- A name, a prototype or a data item's type shows in the C of the
  functions referring to it: `hooks.referrers` logs those, through
  thunks and pointer slots, three deep, up to 2,000 functions, once the
  process holds the C (`hooks.hold_c`). Past that, and for a local
  type's change, a segment's name or an undo, the C revision moves.
- The index's lines an edit shows in are redone the same way, up to
  50,000.
- A build in slices goes on when IDA's analysis moved a revision between
  two of them, and starts over when a command did (`hooks.writes()`).
- No event tells what a script (`rda py`) changes of Hex-Rays' own
  settings of a function: the script calls `rda.hooks.edited(F)`.
- An undo moves every revision. It also takes back the process's
  Hex-Rays settings, and the local types Hex-Rays added since the write
  it undoes: `decomp.ready()` and `hooks.put_back()` set them again
  ([IDA notes](IDA.md#hex-rays)).

**A first `find c`** reads the functions that use the pattern's numbers
and names first (`ctext._likely`, from the operands' and the accesses'
indexes of the functions searched, made for at most 15 s). It is an
order, not a filter: the C holds sums no instruction does. Out of its
time, the client asks again with `so_far`, which gives the rows of the C
there is (`session::SO_FAR`, `Reply::cut`).

**Settling.** Hex-Rays changes, as it decompiles a function, what other
functions' C uses: its guessed prototype, a data item, a callee made
noreturn. A caller decompiled before shows the older guess, and so does
the function itself, whose decompile began with it. So the hooks log
each such change (`settling`), and once a build's functions are done
`find c` makes again the C it shows in, up to three rounds
(`ctext._settle`). A few functions still differ from a rebuild ([by how
much, and what it costs](RESEARCH.md#find-c)). C read from disk was
settled as it was built, and isn't settled again.

### Kept past the process

An IDA process takes its caches along when it exits, and the next one
would decompile everything again. So `persist.py` keeps the C and the
code's indexes on disk, by the save they are of.

- **Written** when the database in memory is a save on disk (the
  keeper's `on_disk`): at the idle exit and after `rda save`.
  `rda close` has it written before IDA writes the `.i64`, as pending;
  the CLI stamps it once it has checked the save. The files are `zlib`'d
  `marshal`, in parts, and need no IDA API: at an idle exit the keeper's
  thread writes them.
- **The key** is the `.i64`'s size, modification time and inode, and
  what the content depends on beside it: the package, IDA, Hex-Rays,
  Python.
- **Carried over** to the next save when only a few functions or lines
  changed: they are listed (`edits`), and the next process that searches
  makes those again.
- **What Hex-Rays gave up on** is kept with the time it had, and tried
  again only with half as long again or more.
- `rda prune` deletes what is of a save no longer its database's.

## The baseline

The baseline is how rda tells what a person did in a database from what
IDA and rda made of it: `rda export` writes what differs from it, and
`rda rm` and `rda prune` keep a database that differs.

After the passes rda records the names, prototypes, data types, local
types and comments as CRC32s, and the functions' ends (`annot.py`,
netnode `$ rda baseline`). It decompiles one function first, so the
types Hex-Rays adds on a database's first decompile are in it
(`_prime_decompiler`). For an item of now, the first line that holds
decides:

| The item | Then |
|---|---|
| is as the baseline has it | IDA's or rda's: left out |
| was changed by IDA alone since, by the record (`origin.idas`) | IDA's: left out |
| is a name another image's symbols give (`sym copy`, or a kernelcache's symbol at that address) | written, and no work |
| is a type IDA guessed, a library's, or only declared (`annot.idas`) | IDA's: left out |
| changed in a database rda watched since IDA made it (`origin.seen`) | a person's work |
| reads as IDA's: a comment naming a call's argument, a Go call's tuple | IDA's: left out |
| is anything else | a person's work |

- **Passes of a newer rda, and images loaded into a copy**, fold their
  changes into it: the database as it is goes in a blob first
  (`annot.before_passes`), until they are done (`settle`). An open cut
  short leaves it for the next one.
- **The record of IDA's changes** is kept beside the baseline
  (`origin.py`, netnode `$ rda ida's`). While Hex-Rays runs, or IDA's
  analysis of what a command queued (`origin.watching`), events give
  each item's value before its first change and after its last. An item
  is IDA's when those changes alone took it from the baseline to the
  present. A type a person applies is theirs though IDA had guessed the
  same (`origin.claim`). The names `sym copy` gives are recorded too
  (`origin.copied`).
- **A script's changes are a person's**, but for Hex-Rays' own as the
  script decompiles, and the comments analysis puts on calls' arguments.
- **A person's functions** stay when a newer rda's passes run over them:
  each pass asks before it deletes one (`annot.persons`), and none goes
  that they made, named, typed, tagged or commented, or whose variables
  or C they worked on. In a database IDA's window made, that is each
  with a name, a type or a comment as rda first opened it, which the
  baseline lists for later opens. No pass makes a function where they
  removed one, and one that IDA's analysis makes there goes again, as
  Hex-Rays reads a caller too (`annot.removed`); one they gave its end
  gets that back (`annot._put_back`).
- **What rda didn't see**: what Hex-Rays did while IDA's GUI had the
  database open, and all that was done in one an older rda or another
  tool made. Only in such a database does an item's look count.
- **What can't be told counts as work**, since deleting a database rests
  on this. `export`'s reply has `unread` (a variable's settings where
  Hex-Rays gives no C) and `untold` (operands' forms, stack variables
  and bytes that a script or the GUI changed, how a function's C is
  shown, comments that may be IDA's, a late baseline).
- **A missing baseline**: when an `open` was stopped before it, the next
  write records it first. A database an older rda saved without one, or
  another tool made, gets it **late**, over what a person may have done,
  and says so (`late`); `export --fresh` compares with a fresh analysis
  instead.

The baseline also tells a type someone applied from IDA's own
(`annot.applied`), which computed accesses take as an object's extent.

Tags live in `$ rda tags`. `$ rda patches` has the patch journal, and for
`patch rm` what was there before each patch and is otherwise since, item
by item (`before.py`, `giveback.py`, `patchnotes.py`). The baseline, the
journal and these notes are blobs: IDA cuts a netnode's other values at
1,024 bytes.

## Languages

What a language adds goes through one object per language
(`lang.Language`), which its module holds (`cxx/passes.py`, `objc.py`,
`golang.py`) and `lang.languages()` lists. Commands call the hooks of
the languages present, never a language's module.

| Hook | Called from | C++ | Objective-C | Go |
|---|---|---|---|---|
| `passes` | `recover.passes()`, before `dispatch` | `virtual`, `types`, `calls` | | `go` |
| `prepare(f)` | `decomp.decompile`, before Hex-Rays; what it returns runs after | | | parameters, the receiver |
| `annotate(line)` | `printed.lines` | | | durations |
| `folds(lines)` | `dec._units`, not with `--raw` | | | stack checks, atomics |
| `named(t)` | `xref to`, `find calls`, `cg callers`: a name no function has | | a selector's sends | |
| `calls(f)` | `xref to`, `cg callers`: calls IDA has no reference for | | a method's sends | |
| `leave_out(items)` | `xref to`, not with `--all` | | | Go's tables' references |
| `final()` | `rda open`, after IDA's last analysis | `this` again | | |

A new language is its module with a `language` object, a line in
`languages()`, and its tests. C++'s class model is rda's own, not a
hook's: the virtual calls `xref to`, `cg` and `dis` follow are its.

### C++ model

`python/rda/cxx/`, one model per revision (`cxx.current()`).

- **Classes** come from vtables (`_ZTV…` symbols, and the names IDA 9.5
  gives a stripped kernel's: `vtables.py`), IOKit's
  `OSMetaClass::OSMetaClass(…)` calls in the init array (`classes.py`),
  Itanium RTTI (`rtti.py`), Microsoft's (`msvc.py`: from the type
  descriptors to the vtables, whatever IDA named), and the methods a
  derived vtable holds of a base with neither (`Lineage.inherited`). A
  vtable's slots start after its typeinfo, which the offsets of a class
  with virtual bases push further from the symbol (`vtables.point`), and
  end at a zero word, the next name, an offset (another base's part), or
  a word pointing at data. Of classes that share a name, the second is
  `Impl_0` (`mangle.split_again`), and `Lineage.method_at` gives a method
  the one whose vtable holds it.
- **Call sites** (`sites.py`; AArch64 and x86-64): a load from the
  vtable pointer (in a pair too), an add of the slot offset (an
  immediate, or a register a `MOV` set), an indirect call or tail jump
  through it.
- **Methods** (`lineage.py`, `mangle.py`). An arm64e call's
  discriminator is a hash of the method's mangled name as first
  declared. The declaring class is found up the lineage of the classes
  whose vtables have that slot; the implementations a call reaches are
  those classes' entries.
- **Signed slots** (`Model.signed`). The compiler signs each slot with
  the same hash, which the words as linked keep. Where slots are signed
  they decide a call's targets, named or not. The names decide where
  they aren't: not arm64e, or a kext taken out of a kernelcache.
- **Another image's calls** (`xref to M --in OTHER`) use two IDA
  processes: the target's gives the method's slots, declarations'
  hashes, bases and address (`xref_keys`), and OTHER's keeps the calls
  that match them in its own class tree (`xref_in`).

### Objective-C sends

`objc.py`. A message send names a selector, and the receiver's class is
known only at run time, so the calls of `-[Cls sel]` are every send of
`sel`. The selector's name (`sel_save:`) and its references
(`selRef_save:`) lead to the functions using it:

- A small one with no call is a selector stub (`_objc_msgSend$save:`),
  whose callers are sends; `super` sends when it jumps to
  `objc_msgSendSuper2`, as a compiler outlines them.
- Elsewhere, each call of `objc_msgSend`'s family is a send when the
  selector register (`x1`, `rsi`) holds it, read back through moves and
  the jumps into each block, up to 48 instructions.

clap reads a `-[Cls sel]` word as flags, so the CLI parses again with
the positional values after `--` (`dash_values_last` in
`src/cli/parse/`), as for an address a shell printed as a negative
number.

### Go programs

`golang.py`, for a database with `runtime.morestack_noctxt` or a
`gopclntab` section. IDA's golang plugin names the functions and makes
the types; it types few functions.

- **Parameters** (the `go` pass). Before it calls `runtime.morestack`, a
  function of Go's register ABI (Go 1.17 on x86-64, 1.18 on arm64)
  stores every register argument to its slot, then reloads them. The
  stores, sorted by slot, give each parameter's size and whether it is a
  float's (`golang._prototypes`, `_exact`). `runtime.morestack` gets a
  `void ()` prototype, since IDA's own spoils every caller. Left as they
  are: a function with a stack argument or result, one whose pclntab
  record counts more than it spills, and prototypes someone set.
- **As a function is decompiled** (`golang.fit`). Hex-Rays saves a guess
  after each function, and widens a guessed prototype to the registers a
  call in it needs, so a wide guess spreads from callee to caller.
  Before each decompile, the function's prototype and its callees' go
  back to what they spill, or are cut to the words the pclntab record
  counts (`_cap`).
- **Receivers** (`golang.receiver`). A `pkg.(*T).m` gets `*pkg.T` as its
  first parameter as it is decompiled. Hex-Rays would retype it as its
  first member where the method passes that on, so the variable is typed
  too, by a setting `_after` takes back.
- **Tags.** A struct's members are read from its descriptor
  (`abi.StructType`), and a tag becomes the member's comment.
- **Folds** (`fold.go`), read from the printed C: a stack check is a
  `while` whose body is one call of the morestack functions and
  assignments; an atomic operation, `if (arm64HasATOMICS) {LSE} else
  {LL/SC loop}`, keeps the LSE branch's lines. One the code after
  depends on stays.
- **Durations** (`golang.durations`): whole milliseconds from a second
  to a year. IDA types no parameter `time.Duration`, and under a second
  a divisor would read as one.
- **References** (`golang.metadata`): those from pclntab, a type's
  method table and the stack check's jump back are left out of
  `xref to`.

## Kernelcaches and dyld shared caches

Both are built the same way (`open::build_images`): the shared part
once, then a copy of it for each set of kexts or images. A whole
kernelcache is [too big to
query](RESEARCH.md#kernelcaches-and-dyld-shared-caches).

```mermaid
flowchart LR
    F[a kernelcache or<br/>a dyld cache] -->|loaded once| B[("the shared part:<br/>the kernel, analysed,<br/>or the cache's header")]
    B -->|"copied, images loaded,<br/>analysed, passes run"| D1[("a kext and those it<br/>links against, or<br/>an image")]
    B -->|the same again| D2[("another set<br/>of images")]
```

| | Kernelcache (`kc.rs`, `kc.py`) | Dyld shared cache (`dsc.rs`, `dsc.py`) |
|---|---|---|
| IDA's plugin | kcu (`ida_kcu`) | dscu (`ida_dscu`) |
| The shared part | the kernel, analysed (`-T "Apple XNU kernelcache for ARM64e"`) | the cache's header (`-T "Apple DYLD shared cache for arm64e"`) |
| Added to a copy | the kext and its `OSBundleLibraries` (`load_kext`) | the image, with its stubs, GOTs, branch mappings and libobjc (`load_image`) |
| Segments | `bundle:SEG.section` | `image:SEG.section` |

- A lock file (`<idb>.i64.building`) keeps one build at a time.
- The segments' names give each row its `image` (`ida.image`) and the
  passes the section (`ida.section`).
- `locate_address` names the kext or image of an address the database
  did not load.
- IDA reads a dyld cache's subcaches from beside the file it opened, so
  the store holds a copy of the top-level file and links to the
  subcaches.
- One subcache holds what all images share: libobjc's `__OBJC_RO` (the
  Objective-C tables, every image's selectors: 124 MB) and a
  `__LINKEDIT` (55 MB). IDA would load both whole with any image. In its
  place the store has a stand-in, its header with the mapping cut to the
  16 KB before `__OBJC_RO` (`dsc::stand_in`), and a link to the file
  itself (`….whole`). IDA then makes the segment without bytes, and
  `dsc.fill` reads in the pages the loaded images refer to: at
  `loader_finished`, before the Objective-C plugin looks for a selector
  or a method's types. `mem read` gets any other page when asked for it,
  once the file's UUID is the stand-in's. A cache laid out another way
  has no stand-in, and loads whole.
- A header's database from before there was a stand-in holds that
  `__LINKEDIT`: the next build moves it aside and makes it again, unless
  it is open or holds work.

## Diff

The functions of two databases are matched by what rda reads of each, in
Rust that [gd](../README.md#also-try) shares (`crates/common`); what two
kernelcaches differ in is read from their files.

| Command | How |
|---|---|
| `diff prog` | each side's IDA writes its fingerprint (`builds.py`), and `rda_common::matching` matches them |
| `diff addr` | the function's match; the instructions paired inside it, or the nearest before; else the symbol, or what matched code refers to |
| `diff fn` | the decompiled C of both sides, through a Myers diff (`rda_common::textdiff`) |
| `diff data` | bytes compared in Rust |
| `diff images` | the two kernelcache files, read in Rust (`rda_common::kcdiff`): no IDA |

**`diff prog`.** A fingerprint has each function's symbols, each of its
instructions as a hash with addresses masked, what they refer to, the
function pointers the data holds, and the vtables' slots with their
discriminators (`fingerprint.rs` has the format). `changed` is that hash
of the whole function; a second one, with the numbers moved into
registers masked too, gives `numbers`. Most instructions are hashed by
their bytes; one with an address in it, and x86's, whose encoding depends
on how far a jump goes, by all that IDA decodes but the address. A number
is an address when the instruction refers to it, or completes what it
refers to, or, in a program linked at high addresses, when it is mapped:
in a file at address 0 any small number is.

Symbols pair functions first, then a slot signed with the same
discriminator in both vtables of a class. From there evidence is summed
for each pair still open, as log odds: the same code, matched callers
that call both at the same instruction, a table or a vtable that holds
both at one place, their neighbours, what both refer to. The surest pair
is taken first, and only when no other is nearly as good.

The fingerprint is read in slices and stays in the IDA process, so a
command stopped halfway goes on from there. Of a cache's database it is
of some images' functions alone; the others are what their code refers
to. A pair's matches (`matches.rs`) are kept for the saves they are of.

**`diff images`** takes a function to be its AArch64 instructions, from
`LC_FUNCTION_STARTS`, with what a link places masked:

- branches out of it, compared by the symbol they reach (a stub's is its
  slot's);
- pages (`ADRP`), and the low 12 bits in what uses one. Which registers
  hold a page is followed along the branches, joined by "any"; the way
  out of a call isn't one where a branch leads too, since the call may
  be to `panic`;
- not an object's offset, which is why each instruction's written
  registers are decoded (`after`): one missed would hide a member that
  moved.

A symbol both have pairs two functions, and so does code that one
function on each side has. The number a link gives a local symbol's copy
(`….4105`) pairs nothing. For an image with functions left on both sides
the file gives the fingerprint `diff prog` has from IDA (`program.rs`):
the same masked instructions, the calls through stubs, the texts and the
data an `ADRP` leads to, the function pointers and the signed slots of
the vtables that have a symbol. The same matcher finds the rest, and what
it is less sure of than 0.5 stays without a match. Copies of one code
left over are paired in order: that says nothing changed.

## GUI plugin

`plugin/rda_plugin.py` calls `ida_nexus.plugin.init/run/term`, so the
GUI's database registers with ida-nexus and rda talks to it as to a
worker. It does nothing in a headless process. In a GUI, `dec` turns
Hex-Rays' output into the headless form instead of changing the user's
settings.

## Decisions

Made on purpose; change them only with a reason.

### Commands and output

- **One name per command, with no aliases.** `rda str X` is no
  `rda str ls X`: a typo of `ls` would search for the typo.
- **In one format, a command prints the same on a terminal and in a
  pipe**, but for how many rows a list shows. `dec` prints the whole
  function, since a cap's note goes unseen in `| grep`.
- **A list over the database shows 100 rows on a terminal, and every row
  in a pipe**, where a cut would go unseen. Into a pipe the rows go in
  pages (100, 1,000, the rest; `cmds::List::pages`), and a page ends the
  search when the reader has gone, so `| head` costs no more.
- **One word per meaning in rows.** A category is `kind`, a C type
  `type`, a count of references `refs_to`, and every `end` the last
  address.
- **Arguments that parse but can't apply are errors**, before any IDA
  work (`cmds::inapplicable`).
- **`dec` prints the locals one line per type.** The types stay, since a
  `_DWORD *v5` is what makes `v5[3]` mean +12.
- **`fn mem --depth` puts in only what it knows.** A parameter that
  rests on a local keeps the callee's name, rather than show another
  function's local.

### The workspace and the store

- **A database becomes the default only when the workspace has none.** A
  moved default sends commands without `-d` to another build whose
  answers look right.
- **`-d` outside the workspace names a database only when one fits**
  (`app.rs`: `resolve_elsewhere`; `-v` says which). `rm` and `use` take
  only an alias here, or a path: neither acts on what a guess found.
- **In a git worktree, an alias's file that isn't there is the main
  worktree's** (`workspace::named`): `.rda.toml` is tracked, the
  binaries it names seldom are.
- **A workspace file in a shared directory is for it alone**
  (`workspace::find`). A default left in `/tmp` would hold in every
  directory made below it, and rda would write their aliases there.
- **A tracked `.rda.toml` isn't written**: aliases go in
  `.rda.local.toml`, so opening a binary leaves the checkout clean.
- **`rda prune` asks, and deletes only what it listed.** Without a
  terminal it lists and stops: a script that meets a question hangs or
  answers it blindly, and `--yes` is the word that deletes. `--force`
  (databases that hold work) is another decision, so it answers nothing.
  Every database and save deleted is logged.
- **A database is a cache of its input's analysis**: an unused one keeps
  its alias and is built again. One whose input is gone can't be, and
  a flag that says why deletes it (`--gone`, `--unused`), or its name.
- **Use is marked beside a database**, not in it, since the `.i64`'s
  time tells one save from another (`store::save_stamp`). A command that
  uses a database of the store writes `<idb>.used` again once that is an
  hour old (`store::mark_used`). `prune --unused` goes by the mark or
  the last save, whichever is later, and a cache's shared database by
  those of its copies too. Its own look for work leaves no mark.

### Analysis

- **A method's calls are its selector's sends** (Objective-C): rda
  doesn't guess receivers.
- **Every method takes a `this`.** Itanium mangling doesn't say static,
  and IDA's own prototypes give every method one.
- **rda never tries every class name it knows against a discriminator**:
  with thousands of names, a 16-bit hash matches by chance. The user
  names one (`xref to BASE::m`).
- **An argument's name and type live in the prototype**, so callers see
  them.
- **Names come from the database asked, or a file named**, never from
  whichever databases happen to be open.
- **IDA's parser gets every name that isn't C's in backquotes**
  (`cnames.quoted`), and an export has them so: `geo::Circle`,
  `Ring<Entry>`, `main.Hello`, any text.
- **An export makes a type after those it holds**, and declares ahead
  one it only points to: two structures may point to each other.

### What rda keeps and builds

- **What rda keeps in a database goes in netnodes named `$ rda …`**, so
  IDA's undo covers it.
- **Export is what differs from the baseline**, never IDA's own work.
  Patches are rda's own journal: IDA's list of patched bytes holds a
  kernelcache's 700,000 fixed-up bytes.
- **What `sym copy` gave is written, and is no work**: the kernelcache
  can give it again. A name nothing recorded is one of these only when a
  kernelcache rda has gives that address the same symbol
  (`cmds/images.rs`): evidence, where the name's form is none.
- **An export replays in the order it is written**: removals first, then
  names in an order that never gives one while another address has it, a
  ring of swapped names through one of rda's (`rda_swap_…`).
- **Two readers follow computed addresses**: AArch64's instructions
  (`a64.py`), and Hex-Rays' microcode for the rest (`micro/`). The
  microcode is one form for all processors, but takes twice the time on
  AArch64, and says less of pointer authentication, which is most of a
  kext's code. Both give the same tuples to one pass (`regflow.py`), and
  [retruth](../CONTRIBUTING.md#retruth)'s `offsets` programs hold them to
  the same answers.
- **An index is named after what made it** (`affine.Form.who`): compilers
  multiply by a record's size in steps (`i*3*8` is `i + i*2`, shifted),
  and only one name on both sides makes the sum `i*3`. The name ends
  where that instruction runs again, or a loop would add two turns'; a
  loaded value kept from the turn before is another for the same reason
  (`affine.OLDER`: `now - last` isn't 0). One that is a value on one way
  and a number on the other (`min(i, 2)`) is named after where they meet.
- **Values from one choice go together** (`affine.Form.alt`): of `x = c ?
  1 : 3`, `x*8 - x` is 7 or 21, never `1*8 - 3`.
- **An access belongs to the object it starts in** (`addrs._Object`), not
  the one its code names: compilers count a loop from the table's end,
  the next object's start. So an index has a range, down as well as up,
  and `affine.Form.begins` says the value at 0 is one the code has, a
  loop's first; without it, `table[i - 1]` starts below its table. An
  object file's undefined symbol has no size, so an access is its if the
  code names it, however far from it.
- **A function is read for an object if it refers to a place near it**
  (`addrs._candidates`): on x86 within 0x100 bytes, elsewhere 4 KB, for
  compilers reach several variables from the first one's address. x86's
  code is also searched for a number that is an address there, for [IDA
  makes no reference of it](IDA.md#x86), and one in the gap before a
  segment is its first table's: `table[c - 'a']`.
- **Whoever has a variable's address may change it**: from where the code
  makes an address in its frame, any call, and any store through a
  pointer that may be that one, ends what is known of the variable. The
  address may have gone by a register, a structure or a closure. A call
  given one also ends the constants above it, which may be the same
  structure's members. A pointer above it is kept: most are spills, and
  forgetting them loses where an argument is used.
- **What several commands may write at once has one writer at a time**:
  a lock on the folder, and the file written whole beside it and
  renamed.
- **Two signals within 0.1 s are one**: `timeout` signals its child, then
  the child's process group, and the second made rda exit with its
  operation still running in IDA.
- **A build goes on in the background only once a command started it**,
  never at `open`: an index costs minutes, for searches most databases
  never get.

## Source layout

```text
src/main.rs        parse → settings and workspace → run → print; mimalloc allocates
src/lib.rs         the crate: its modules; Linux only
src/cli/           clap definitions (mod, commands); the grouped --help, examples (help); argv fixes (parse), what an argument was meant for (parse/tips)
src/app.rs         flags, settings, workspace, output format, sessions; the database -d names
src/error.rs       errors, and the exit codes they map to
src/session/       one database's IDA process: spawn and lease (mod), calls and their slices, whose turn it is (watch), the recovery passes, the end of it (close), a database that doesn't open
src/say.rs         notes and messages on stderr, words as a shell reads them back
src/nexus/         ida-nexus protocol 11: registry (mod), HTTP (wire), leases, what is run and cancelled (run), claims, spawn
src/interrupt.rs   Ctrl-C, SIGTERM, SIGHUP: cancel the operation, then exit
src/pkg.rs         the embedded package, written once by content hash
src/store/         where databases live (mod); input hashes and last exports (index); crash leftovers and replaced databases (aside); what no save has (unsaved); size, last use, removal (files); all there are, the workspaces used (known); what is put beside one (prepare)
src/idacheck.rs    whether IDA can open a save: opened apart by idalib, IDA's log
src/workspace.rs   .rda.toml, .rda.local.toml
src/config.rs      settings: RDA_<KEY>, .rda.local.toml, .rda.toml, config.toml
src/kc.rs          kernelcaches: fileset entries, prelink plist, kext sets
src/dsc.rs         dyld shared caches: the images in the header, the subcaches
src/fat.rs         fat Mach-O files: their slices, one taken out (open --arch)
src/plan/          what IDA fetches against what the CLI filters, sorts (order), pages, shows (fields)
src/render/        output formats (mod): values as text, tables and key-value view, a row a line, C, assembly, hexdump, addr view, tree (code)
src/hex.rs         bytes as hex text, and back
src/background.rs  builds that go on after their command: jobs, status, stop
src/worker.rs      what an IDA process runs, from its record and /proc; busy or stuck; pidfd signals
src/room.rs        idle IDA processes closed early for one more, when memory is short
src/cmds/          handlers: open, read, write, exported (export's guard), images (whose an import's name is), diff, matches (two builds' functions paired, and kept), tools, gui, help, prune
build.rs           embeds python/rda and hashes it
crates/common/     what rda and gd share (`rda_common`), with nothing of IDA in it
  matching/        two builds' functions matched, from a fingerprint of each (`fingerprint.rs`)
  filter/          the filter language: rows tested, and what of it IDA can apply
  textdiff.rs      Myers diff (linear space), a unified diff's hunks
  git.rs           what a repository tracks and ignores, read from its files: git isn't run
  fat.rs           a fat Mach-O's slices
  macho.rs kc.rs   a Mach-O header's segments and symbols; a kernelcache's images
  kcdiff/          two kernelcaches compared by image, from the files (`diff images`)

python/rda/        the package in IDA
  __init__         call(): dispatch, notes, pending passes
  registry err ctx fmt   command table, errors, slices and notes, number forms
  ida names target paths hooks keeper   IDA helpers, names, targets, cache paths, revisions, keeper lease and watch
  unsaved          what the process changed that the save on disk lacks, listed beside the database
  persist          long builds kept on disk past the process, by save
  worker guard     the record of what the process runs; the guard on ida-nexus's interrupts
  decomp printed   Hex-Rays: set up, its time, its caches; the C as lines of text
  dec cases omitted   the dec command; --case; what of the code the C leaves out
  info code refs reftree funcs xrefs fields derefs addrs callargs ctext data layout
  a64 micro/       what a function accesses through addresses it computes, for addrs: from AArch64's instructions, from Hex-Rays' microcode, read as short steps (steps), then followed (follow)
  syms search rawtext   more read commands
  codeindex operands   the indexes find insn and find const search: instruction text, operand values
  edit ltypes lvars tags patch   the writes
  asm              patch asm: instructions as llvm-mc takes them
  before giveback fact patchnotes later   for patch rm: what a patch changes around it as it is made, and taken back; each such fact, the notes of them, what is read into the code later
  frames           stack frames, read and made anew
  annot origin     the baseline; what IDA changed by itself since
  export           rda export: the commands that make what the baseline hasn't
  imports          another image's code as this database knows it: stubs, symbols, rda sym copy; a library's own stubs and GOT cells
  lang             what a language adds: the hooks commands call, the languages
  classes cxx/     C++: vtables, registrations, RTTI, sites, lineage, types; its passes (cxx/passes)
  objc             Objective-C message sends
  golang           Go programs: the go pass, receivers, durations, Go's tables' references
  recover/         the recovery passes: their list and order (__init__)
    flow           branches, calls and the linker's stubs, which the others read
    memory functions unwind uncalled pointers execs   the passes, by what they are of
    outlined       code a compiler outlined, and the stack of the functions that call it
    unreferenced   the uncalled pass where nothing refers to a function: by where it lies
    gaps insns     the code no function holds; where it goes on from an instruction, on each processor
    noreturn       the noreturn pass, and what shows that a call never returns
    moved          the unwind pass on Windows: moved parts given back to their functions
    dispatch systables   the dispatch pass: IOKit's external methods; a kernel's system calls, traps, MIG routines
  relocs           an object file's relocations and functions
  linux            the Linux kernel: static keys, warnings, traced functions, in the code and the C
  linuxtypes btftypes   its own types (BTF): the btf pass, and the types made in IDA
  variadic variadic_arm64   functions with a variable number of arguments: the variadic pass, and what keeps its prototypes
  kc dsc pyexec    kernelcaches, dyld shared caches, rda py
  builds           what diff prog, diff addr and export --for read of a database: its fingerprint, where an address went
  affine regflow demangled ehframe pdata elf btf fold cnames   no IDA imports (tests/py): computed addresses, the pass over a function's blocks that follows them, names, unwind tables (ELF, Windows), object files, BTF, fold rules, names in C text
plugin/rda_plugin.py   the GUI plugin
```
